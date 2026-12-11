"""Console client of Alice and Bob (contract, sections 5.15 and 5.17 of the master plan;
design in section 6.8).

The state file, state/<user>.json, is written atomically (a temporary file and then
os.replace), so a copy taken at any moment is consistent:

    {
      "version": 2,
      "user": "bob",
      "identity": IdentityKeyPair.to_dict(),
      "prekeys": PreKeyStore.to_dict(),
      "sessions": {"alice": Session.to_dict()},
      "archived_sessions": {"alice": [Session.to_dict()]},
      "seen_msg_ids": [1, 2, 3, 6, 8],
      "sent_msg_ids": [4, 5],
      "known_identities": {"alice": IdentityPublicKey.to_dict()}
    }

sessions holds the active session with each contact, the one used to send, and
archived_sessions the previous ones, the most recent first, so that a message of an
earlier session still decrypts (rule of section 5.6). seen_msg_ids are the messages
already processed and sent_msg_ids the ones sent with Eve's ok; the attacker takes the
moment of the theft from the maximum of both. Persistence rules (section 6.8): R1, save
before sending; R2, decrypt, save and only then ack; R3, discard duplicates by msg_id.

Command line, from the repository root:

    python -m e2echat.client USER --server ws://192.168.x.y:8765 [--state-dir state]

Console commands: plain text goes to the current contact; /chat NAME, /safety NAME,
/state, /help and /quit.
"""

import argparse
import asyncio
import json
import os
import sys
import threading
import time
from pathlib import Path

from websockets.asyncio.client import ClientConnection
from websockets.asyncio.client import connect as open_connection
from websockets.exceptions import ConnectionClosed, WebSocketException

from e2echat import fingerprint
from e2echat.encoding import b64e
from e2echat.errors import E2EChatError, ProtocolError, SignatureError
from e2echat.keys import IdentityKeyPair, IdentityPublicKey, PreKeyBundle, PreKeyStore
from e2echat.protocol import decode_message, encode_message
from e2echat.session import Session, WireMessage

STATE_VERSION = 2
# Previous sessions kept per contact. Two clients that start a session at the same time
# need one; the rest cover a peer that starts over several times in a row.
MAX_ARCHIVED_SESSIONS = 5
# One-time prekeys created with a new identity and at each replenishment.
ONE_TIME_PREKEYS = 20
# On Windows, os.replace fails while another process holds the state file open (a copy
# to a USB stick, an antivirus), so a save retries for about one second.
REPLACE_ATTEMPTS = 50
REPLACE_PAUSE = 0.02  # seconds
# Replies that answer the request in flight; everything else Eve sends on its own.
REPLY_TYPES = frozenset({"ok", "bundle", "identity", "error"})


def _prekey_list(prekeys: list[tuple[int, bytes]]) -> list[dict]:
    """One-time prekeys as they travel in register and upload_prekeys (section 5.8)."""
    return [{"id": prekey_id, "public": b64e(public)} for prekey_id, public in prekeys]


class ChatClient:
    """One user's client: state file, connection to Eve and a receiving task."""

    def __init__(self, user: str, server_url: str, state_dir: Path) -> None:
        """Load state_dir/<user>.json, or create the identity and prekeys and save them.

        A state file of another user or of another version raises ValueError: it is never
        replaced in silence, because that would throw away keys and sessions.
        """
        self.user = user
        self.server_url = server_url
        self.state_path = Path(state_dir) / f"{user}.json"
        self.sessions: dict[str, Session] = {}  # the active session with each contact
        self.archived_sessions: dict[str, list[Session]] = {}  # the most recent first
        self.seen_msg_ids: set[int] = set()
        self.sent_msg_ids: set[int] = set()
        self.known_identities: dict[str, IdentityPublicKey] = {}
        # A new identity is registered on connect even if Eve knows the user (see connect).
        self._new_identity = not self.state_path.exists()
        if not self._new_identity:
            self._load()
        else:
            self.identity = IdentityKeyPair.generate()
            self.store = PreKeyStore()
            self.store.new_signed_prekey(self.identity)
            self.store.new_one_time_prekeys(ONE_TIME_PREKEYS)
            self._save()

        # Network side, set by connect.
        self._websocket: ClientConnection | None = None
        self._receiver: asyncio.Task | None = None
        self._replenisher: asyncio.Task | None = None
        self._lock = asyncio.Lock()  # one request at a time
        self._pending: asyncio.Future | None = None  # reply of the request in flight
        self._inbox: asyncio.Queue[tuple[str, str]] = asyncio.Queue()  # filled by _on_deliver

    # ------------------------------------------------------------------ state file

    def _load(self) -> None:
        """Read the state file written by _save."""
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        if (
            not isinstance(data, dict)
            or data.get("version") != STATE_VERSION
            or data.get("user") != self.user
        ):
            raise ValueError(
                f"{self.state_path} is not a version {STATE_VERSION} state of {self.user}"
            )
        self.identity = IdentityKeyPair.from_dict(data["identity"])
        self.store = PreKeyStore.from_dict(data["prekeys"])
        self.sessions = {peer: Session.from_dict(s) for peer, s in data["sessions"].items()}
        self.archived_sessions = {
            peer: [Session.from_dict(s) for s in archived]
            for peer, archived in data["archived_sessions"].items()
        }
        self.seen_msg_ids = set(data["seen_msg_ids"])
        self.sent_msg_ids = set(data["sent_msg_ids"])
        self.known_identities = {
            peer: IdentityPublicKey.from_dict(key) for peer, key in data["known_identities"].items()
        }

    def _save(self) -> None:
        """Write the state atomically: a temporary file, then os.replace (section 6.8).

        It runs without awaiting anything, so no other task changes the state halfway.
        """
        state = {
            "version": STATE_VERSION,
            "user": self.user,
            "identity": self.identity.to_dict(),
            "prekeys": self.store.to_dict(),
            "sessions": {peer: session.to_dict() for peer, session in self.sessions.items()},
            "archived_sessions": {
                peer: [session.to_dict() for session in archived]
                for peer, archived in self.archived_sessions.items()
            },
            "seen_msg_ids": sorted(self.seen_msg_ids),
            "sent_msg_ids": sorted(self.sent_msg_ids),
            "known_identities": {
                peer: key.to_dict() for peer, key in self.known_identities.items()
            },
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_name(self.state_path.name + ".tmp")
        with temporary.open("w", encoding="utf-8", newline="\n") as file:
            json.dump(state, file, ensure_ascii=False, indent=2)
            file.write("\n")
        for attempt in range(REPLACE_ATTEMPTS):
            try:
                os.replace(temporary, self.state_path)
                return
            except PermissionError:
                if attempt == REPLACE_ATTEMPTS - 1:
                    raise
                time.sleep(REPLACE_PAUSE)

    # ------------------------------------------------------------------ connection

    async def connect(self) -> None:
        """Open the connection, start the receiving task and send hello.

        Registers the bundle if Eve does not know the user (new user or Eve restarted),
        and also if the identity was just created: after the state folder is emptied with
        the same Eve running, she still holds the bundle of the deleted state, and a peer
        that fetched it would encrypt for keys that no longer exist.
        """
        self._websocket = await open_connection(self.server_url)
        self._receiver = asyncio.create_task(self._receive())
        reply = await self._request({"type": "hello", "user": self.user})
        if self._new_identity or not reply.get("registered"):
            await self._request(self._registration())
            self._new_identity = False

    def _registration(self) -> dict:
        """The register message: public identity and prekeys, bytes in base64 (section 5.8)."""
        signed_id, signed_public, signature = self.store.public_signed_prekey()
        return {
            "type": "register",
            "user": self.user,
            "identity": self.identity.public().to_dict(),
            "signed_prekey": {
                "id": signed_id,
                "public": b64e(signed_public),
                "signature": b64e(signature),
            },
            "one_time_prekeys": _prekey_list(self.store.public_one_time_prekeys()),
        }

    async def _request(self, message: dict) -> dict:
        """Send one request and wait for its reply; requests go out one at a time.

        An error from Eve raises ProtocolError with its reason, and a lost connection
        raises ConnectionError, instead of waiting forever.
        """
        async with self._lock:
            if self._receiver is None or self._receiver.done():
                raise ConnectionError("not connected to Eve")
            self._pending = asyncio.get_running_loop().create_future()
            try:
                await self._websocket.send(encode_message(message))
                reply = await self._pending
            except ConnectionClosed as exc:
                raise ConnectionError("lost the connection to Eve") from exc
            finally:
                self._pending = None
        if reply["type"] == "error":
            raise ProtocolError(reply["reason"])
        return reply

    async def _receive(self) -> None:
        """Read the connection until it closes: replies, deliveries and prekeys_low."""
        try:
            async for raw in self._websocket:
                try:
                    message = decode_message(raw)
                except ProtocolError:
                    continue  # a malformed message from Eve is ignored
                kind = message["type"]
                if kind == "deliver":
                    await self._on_deliver(message)
                elif kind == "prekeys_low":
                    self._start_replenishing()
                elif kind in REPLY_TYPES:
                    if kind == "ok" and message["request"] == "hello":
                        if not message.get("registered"):
                            self._on_new_eve()
                    if self._pending is not None and not self._pending.done():
                        self._pending.set_result(message)
        except ConnectionClosed:
            # Eve killed or the laptop off the hotspot: the connection ends without a
            # close frame. A clean close just ends the loop above.
            pass
        finally:
            if self._pending is not None and not self._pending.done():
                self._pending.set_exception(ConnectionError("lost the connection to Eve"))

    def _on_new_eve(self) -> None:
        """Eve does not know this user: it is a new Eve, whose msg_id count starts at 1.

        The msg_ids seen with the previous Eve would make R3 drop the new messages, and
        none of the old ones can come back (a new Eve has empty queues), so they are
        forgotten. So are the ones sent: they belong to the old log and would place the
        theft wrongly in the new one. It runs in the receiving task, before the
        deliveries that follow.
        """
        if self.seen_msg_ids or self.sent_msg_ids:
            self.seen_msg_ids.clear()
            self.sent_msg_ids.clear()
            self._save()

    # ------------------------------------------------------------------ messages

    async def _on_deliver(self, message: dict) -> None:
        """Decrypt a delivered message with rules R2 and R3 (section 6.8).

        R3: a msg_id already processed is acknowledged and dropped in silence. A message
        that the core rejects (any E2EChatError) is reported, marked as seen and
        acknowledged; the sessions stay as they were, because decryption is transactional.
        R2: a readable message is saved before its ack, then queued for next_message.
        """
        msg_id, sender = message["msg_id"], message["from"]
        if msg_id in self.seen_msg_ids:
            await self._ack(msg_id)
            return

        try:
            wire = WireMessage.from_dict(message["message"])
            session, plaintext, skipped_before = self._decrypt_from(sender, wire)
        except E2EChatError as exc:
            self._show(f"Aviso: se descarta el mensaje {msg_id} de {sender}: {exc}")
            self.seen_msg_ids.add(msg_id)
            self._save()
            await self._ack(msg_id)
            return

        self.seen_msg_ids.add(msg_id)
        self._save()
        await self._ack(msg_id)  # R2: only once the save is done

        text = plaintext.decode("utf-8", errors="replace")
        self._inbox.put_nowait((sender, text))
        self._show(f"{sender}: {text}")
        missing = session.ratchet.summary()["skipped"] - skipped_before
        if missing == 1:
            self._show(f"Aviso: falta 1 mensaje de {sender}; su clave queda guardada.")
        elif missing > 1:
            self._show(
                f"Aviso: faltan {missing} mensajes de {sender}; sus claves quedan guardadas."
            )

    def _decrypt_from(self, sender: str, wire: WireMessage) -> tuple[Session, bytes, int]:
        """Decrypt a message of sender with the rule of section 5.6.

        A message with an initial header goes to the session that header created, active
        or archived, and to a new session (Session.accept) when none of them did. A
        message without one tries the active session and then the archived ones, the most
        recent first. The session that decrypts becomes the active one.

        Returns that session, the plaintext and the skipped keys the session held before.
        When nothing decrypts it raises the E2EChatError of the active session, or of
        accept; a session that fails stays as it was, because decryption is transactional.
        """
        candidates = self._sessions_with(sender)
        if wire.initial is not None:
            # At most one session can match: the initial header names the X3DH it comes from.
            candidates = [s for s in candidates if s.matches_initial(wire.initial)]
        if not candidates:
            # No session yet, or an initial header of none of them: a new session.
            # Without an initial header, accept raises ProtocolError.
            session, plaintext = Session.accept(self.identity, self.store, wire)
            self._activate(sender, session)
            return session, plaintext, 0

        failure = None
        for session in candidates:
            skipped_before = session.ratchet.summary()["skipped"]
            try:
                plaintext = session.decrypt(wire)
            except E2EChatError as exc:
                if failure is None:
                    failure = exc  # the error of the active session, if it was tried
                continue
            self._activate(sender, session)
            return session, plaintext, skipped_before
        raise failure

    def _sessions_with(self, peer: str) -> list[Session]:
        """The sessions with peer in the order they are tried: active, then archived."""
        active = self.sessions.get(peer)
        return ([active] if active is not None else []) + self.archived_sessions.get(peer, [])

    def _activate(self, peer: str, session: Session) -> None:
        """Make session the active one with peer; the one it replaces goes to the archive.

        So both clients end up in the same session after starting one at the same time:
        each one switches to the session of the last message it decrypted. The archive
        keeps the MAX_ARCHIVED_SESSIONS most recent. The identity of the new active
        session is remembered, with a warning if it changed. The caller saves the state.
        """
        active = self.sessions.get(peer)
        if session is active:
            return
        archived = [s for s in self.archived_sessions.get(peer, []) if s is not session]
        if active is not None:
            archived.insert(0, active)
        if archived:
            self.archived_sessions[peer] = archived[:MAX_ARCHIVED_SESSIONS]
        else:
            self.archived_sessions.pop(peer, None)
        self.sessions[peer] = session
        self._remember_identity(peer, session.peer_identity())

    async def _ack(self, msg_id: int) -> None:
        """Confirm a message to Eve. An ack has no reply, so it skips _request."""
        await self._websocket.send(encode_message({"type": "ack", "msg_id": msg_id}))

    def _remember_identity(self, peer: str, identity: IdentityPublicKey) -> None:
        """Keep the identity of each contact and warn when a new session brings another.

        The new identity replaces the old one, so each change is reported once, as
        Signal does. The caller saves the state.
        """
        known = self.known_identities.get(peer)
        if known is not None and known != identity:
            self._show(
                f"Aviso: la identidad de {peer} cambió. "
                f"Comparen los números de seguridad con /safety {peer}."
            )
        self.known_identities[peer] = identity

    def _show(self, line: str) -> None:
        """Write a received message or a warning to the console.

        The console of step Santiago 10 may replace it to redraw its prompt.
        """
        print(line, flush=True)

    # ------------------------------------------------------------------ prekeys

    def _start_replenishing(self) -> None:
        """Answer prekeys_low in a task of its own: the receiving task cannot wait for ok.

        Eve repeats prekeys_low with every bundle while fewer than 5 are left, so a
        warning that arrives during a replenishment is ignored.
        """
        if self._replenisher is None or self._replenisher.done():
            self._replenisher = asyncio.create_task(self._replenish_prekeys())

    async def _replenish_prekeys(self) -> None:
        """Create new one-time prekeys, save them and only then publish them.

        Saving first, as rule R1 does before sending: prekeys published but lost by a
        crash would make the first message of whoever used them unreadable.
        """
        created = self.store.new_one_time_prekeys(ONE_TIME_PREKEYS)
        self._save()
        try:
            await self._request(
                {"type": "upload_prekeys", "one_time_prekeys": _prekey_list(created)}
            )
        except (ConnectionError, ProtocolError):
            pass  # they stay in the store; Eve gets them if the user registers again

    # ------------------------------------------------------------------ public interface

    async def send_text(self, to: str, text: str) -> None:
        """Encrypt text with the active session with to, save, send it and wait for Eve's ok.

        Creates the session from Eve's bundle when there is none with to. The msg_id of
        Eve's ok goes to sent_msg_ids, saved again. Raises ProtocolError if Eve does not
        know to, SignatureError (with no session created) if the bundle does not verify,
        and ConnectionError if not connected.
        """
        if self._receiver is None or self._receiver.done():
            # Checked before encrypting: a key spent on a message that never leaves
            # would look like a missing message to the peer.
            raise ConnectionError("not connected to Eve")
        await self._ensure_session(to)
        wire = self.sessions[to].encrypt(text.encode("utf-8"))
        self._save()  # R1: the advanced sending chain is on disk before the message leaves
        reply = await self._request({"type": "send", "to": to, "message": wire.to_dict()})
        # With it, the attacker knows that a copy of the state taken from now on comes
        # after this message, whose key was already deleted (section 5.15).
        msg_id = reply.get("msg_id")
        if isinstance(msg_id, int):
            self.sent_msg_ids.add(msg_id)
            self._save()

    async def _ensure_session(self, to: str) -> None:
        """Create the session with to from Eve's bundle, unless there is one already.

        Raises ProtocolError if Eve does not know to, and SignatureError (with no session
        created) if the bundle does not verify.
        """
        if to in self.sessions:
            return
        reply = await self._request({"type": "fetch_bundle", "user": to})
        bundle = PreKeyBundle.from_dict({k: v for k, v in reply.items() if k != "type"})
        if to not in self.sessions:  # unless the peer wrote first in the meantime
            self._activate(to, Session.start(self.identity, bundle))
            self._save()

    async def next_message(self) -> tuple[str, str]:
        """Wait for the next decrypted message, as (sender, plaintext)."""
        return await self._inbox.get()

    async def safety_number(self, peer: str) -> str:
        """Safety number with peer, as 12 groups of 5 digits (section 6.6).

        The peer's identity is the one of the session, if there is one, and otherwise
        the one Eve returns to fetch_identity. Under swap-bundle, Alice's session holds
        the forged identity and Bob gets Alice's real one: their numbers differ.
        """
        session = self.sessions.get(peer)
        if session is not None:
            other = session.peer_identity()
        else:
            reply = await self._request({"type": "fetch_identity", "user": peer})
            other = IdentityPublicKey.from_dict(reply["identity"])
        number = fingerprint.safety_number(
            self.user, self.identity.public().to_bytes(), peer, other.to_bytes()
        )
        return fingerprint.format_safety_number(number)

    async def close(self) -> None:
        """Save the state and close the connection."""
        self._save()
        if self._replenisher is not None and not self._replenisher.done():
            # Its new prekeys are already saved; only the upload is left unfinished.
            self._replenisher.cancel()
            await asyncio.gather(self._replenisher, return_exceptions=True)
        if self._websocket is not None:
            await self._websocket.close()
        if self._receiver is not None:
            await self._receiver


# ---------------------------------------------------------------------- console

PROMPT = "> "
HELP = """Órdenes:
  texto sin barra   lo envía al contacto actual
  /chat NOMBRE      elige contacto y crea la sesión si no la hay
  /safety NOMBRE    número de seguridad con NOMBRE, para compararlo en persona
  /state            estado del trinquete con el contacto actual
  /help             esta lista
  /quit             guarda y sale"""


class _ConsoleInput:
    """Console lines read in a daemon thread and handed to the event loop.

    Not asyncio.to_thread(input): asyncio waits for its worker threads when it stops,
    so after Ctrl+C the program would hang until a line is typed. A daemon thread does
    not hold the exit. The thread asks for a line only when readline is awaited, so the
    prompt never shows up before the output of the previous command.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._lines: asyncio.Queue[str | None] = asyncio.Queue()
        self._wanted = threading.Semaphore(0)
        self.waiting = False  # True while the prompt is on screen
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        while True:
            self._wanted.acquire()
            self.waiting = True
            try:
                line = input(PROMPT)
            except EOFError:
                line = None  # end of input (Ctrl+Z and Enter): like /quit
            self.waiting = False
            self._loop.call_soon_threadsafe(self._lines.put_nowait, line)
            if line is None:
                return

    async def readline(self) -> str | None:
        """The next line typed, or None at the end of input."""
        self._wanted.release()
        return await self._lines.get()

    def show(self, line: str) -> None:
        """Print a message that arrives while the prompt waits, and draw the prompt again."""
        if self.waiting:
            print(f"\r{line}\n{PROMPT}", end="", flush=True)
        else:
            print(line, flush=True)


def _format_summary(summary: dict) -> str:
    """The keys of ratchet.summary(), as the panel and the attacker name them."""
    return "  ".join(
        f"{key}={'null' if value is None else value}" for key, value in summary.items()
    )


async def _console(client: ChatClient, console: _ConsoleInput) -> None:
    """Read and run commands until /quit or the end of input."""
    contact = None
    while True:
        line = await console.readline()
        if line is None:
            return
        line = line.strip()
        if not line:
            continue
        if line.startswith("/"):
            command, _, argument = line.partition(" ")
            argument = argument.strip()
        else:
            command, argument = None, ""  # plain text for the current contact
        target = argument or contact  # whose bundle a SignatureError is about
        try:
            if command is None:
                if contact is None:
                    print("Elige primero un contacto con /chat NOMBRE.")
                else:
                    await client.send_text(contact, line)
            elif command == "/quit":
                return
            elif command == "/help":
                print(HELP)
            elif command == "/chat":
                if not argument:
                    print("Uso: /chat NOMBRE")
                    continue
                contact = argument
                try:
                    await client._ensure_session(contact)
                    print(f"Hablas con {contact}.")
                except ProtocolError as exc:
                    # The contact stays chosen: the session is created at the next send.
                    print(f"Hablas con {contact}, pero Eve respondió: {exc}.")
                    print("La sesión se creará al enviar el primer mensaje.")
            elif command == "/safety":
                if not argument:
                    print("Uso: /safety NOMBRE")
                    continue
                number = await client.safety_number(argument)
                print(f"Número de seguridad con {argument}:")
                print(f"  {number}")
            elif command == "/state":
                if contact is None or contact not in client.sessions:
                    print("Todavía no hay sesión con el contacto actual.")
                else:
                    print(_format_summary(client.sessions[contact].ratchet.summary()))
            else:
                print(f"Orden desconocida: {command}. /help da la lista.")
        except SignatureError as exc:
            print(f"Aviso: el paquete de {target} no verifica ({exc}).")
            print("No se creó la sesión ni se envió nada.")
        except ProtocolError as exc:
            print(f"Eve: {exc}")
        except ConnectionError:
            print("Se perdió la conexión con Eve. Sal con /quit y vuelve a entrar.")
        except E2EChatError as exc:
            print(f"Error: {exc}")


async def _run(user: str, server: str, state_dir: Path) -> int:
    """Connect, run the console and always close; the exit code of the program."""
    client = ChatClient(user, server, state_dir)
    console = _ConsoleInput(asyncio.get_running_loop())
    client._show = console.show
    try:
        await client.connect()
    except (OSError, WebSocketException) as exc:
        print(f"No se pudo conectar con Eve en {server}: {exc}")
        return 1
    print(f"Conectado a Eve como {user}. /help da la lista de órdenes.")
    try:
        await _console(client, console)
    finally:
        # Also on Ctrl+C. Nothing is lost anyway: every change was already saved.
        await client.close()
        if console.waiting:
            print()  # leave the line of the prompt
        print("Estado guardado.")
    return 0


def main(argv: list[str] | None = None) -> None:
    """Command line of the clients of Alice and Bob."""
    parser = argparse.ArgumentParser(
        prog="python -m e2echat.client",
        description="Cliente de consola del chat cifrado de extremo a extremo.",
    )
    parser.add_argument("user", help="tu nombre de usuario: alice o bob")
    parser.add_argument(
        "--server", required=True, help="dirección de Eve, por ejemplo ws://192.168.43.10:8765"
    )
    parser.add_argument(
        "--state-dir",
        type=Path,
        default=Path("state"),
        help="carpeta del estado; la escena del intermediario usa state-mitm",
    )
    args = parser.parse_args(argv)
    try:
        code = asyncio.run(_run(args.user, args.server, args.state_dir))
    except KeyboardInterrupt:
        code = 0  # Ctrl+C: _run already closed and saved
    if code:
        sys.exit(code)


if __name__ == "__main__":
    main()
