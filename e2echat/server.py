"""Eve as relay server (contract, section 5.17 of the master plan; design in section 6.7).

Eve keeps the published bundles and one queue per recipient, delivers every message at
least once (it leaves the queue only with its ack) and logs everything it sees to
server_log.jsonl. Its demo options lose or reorder messages, and swap-bundle makes it
impersonate the victim with a forged identity (section 6.6).

Command line, from the repository root:

    python -m e2echat.server [--host 127.0.0.1] [--port 8765] [--log logs/server_log.jsonl]
                             [--drop K]... [--shuffle] [--evil swap-bundle] [--victim bob]

swap-bundle needs Daniel's session.py and mitm.py (steps Daniel 8 and 9); they are
imported only in that mode, so the rest of Eve runs without them.
"""

import argparse
import asyncio
import random
import sys
from pathlib import Path

from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from e2echat.encoding import b64d
from e2echat.errors import EncodingError, ProtocolError
from e2echat.protocol import EventLog, decode_message, encode_message, utc_now

# With fewer one-time prekeys than this left, Eve sends prekeys_low to their owner.
PREKEYS_LOW = 5


def _check_one_time_prekeys(prekeys) -> None:
    """One-time prekeys travel as a list of {"id", "public"}, with integer ids."""
    if not isinstance(prekeys, list) or not all(
        isinstance(p, dict) and isinstance(p.get("id"), int) and isinstance(p.get("public"), str)
        for p in prekeys
    ):
        raise ProtocolError('one_time_prekeys must be a list of {"id", "public"}')


class RelayServer:
    """Eve's in-memory state and the handler of every WebSocket connection.

    drop holds the msg_id values that Eve logs as stored and then loses on purpose;
    shuffle delivers each queue in random order; evil="swap-bundle" serves a forged
    bundle and identity of victim to everyone else.
    """

    def __init__(
        self,
        log_path: Path,
        drop: frozenset[int] = frozenset(),
        shuffle: bool = False,
        evil: str | None = None,
        victim: str = "bob",
    ) -> None:
        if evil not in (None, "swap-bundle"):
            raise ValueError(f"unknown evil mode: {evil}")
        self.drop = frozenset(drop)
        self.shuffle = shuffle
        self.evil = evil
        self.victim = victim

        # Everything Eve knows, all of it public; lost if Eve restarts (section 6.7).
        self.users: dict[str, dict] = {}  # user -> identity, signed_prekey, one_time_prekeys
        self.queues: dict[str, list[dict]] = {}  # recipient -> msg_id, from, timestamp, message
        self.connections: dict[str, ServerConnection] = {}
        self.next_msg_id = 1
        self.forged_for: set[str] = set()  # who received the forged bundle (swap-bundle)
        self.fake = None  # mitm.FakeIdentity with swap-bundle
        self._wire_message = None  # session.WireMessage with swap-bundle, to parse what Eve reads
        if evil == "swap-bundle":
            # Imported here and not at the top: only this mode needs Daniel's session and
            # mitm. A missing module raises ModuleNotFoundError, which main reports.
            from e2echat.mitm import FakeIdentity
            from e2echat.session import WireMessage

            self.fake = FakeIdentity(victim)  # forged identity and prekeys, made at start
            self._wire_message = WireMessage

        self.log = EventLog(log_path)
        # Messages accepted after hello, by type.
        self._dispatch = {
            "register": self._on_register,
            "upload_prekeys": self._on_upload_prekeys,
            "fetch_bundle": self._on_fetch_bundle,
            "fetch_identity": self._on_fetch_identity,
            "send": self._on_send,
            "ack": self._on_ack,
        }

    async def handler(self, websocket: ServerConnection) -> None:
        """Serve one connection until it closes: decode, dispatch by type, log and reply.

        A ProtocolError is answered with an error message and the connection goes on.
        """
        user = None  # set by hello
        try:
            async for raw in websocket:
                try:
                    message = decode_message(raw)
                    kind = message["type"]
                    if kind == "hello":
                        if user is not None and message["user"] != user:
                            raise ProtocolError(f"this connection is already {user}")
                        user = await self._on_hello(websocket, message)
                    elif user is None:
                        raise ProtocolError("hello must come first")
                    elif kind in self._dispatch:
                        await self._dispatch[kind](websocket, user, message)
                    else:
                        raise ProtocolError(f"Eve does not accept {kind} messages")
                except ProtocolError as exc:
                    await self._send(websocket, {"type": "error", "reason": str(exc)})
        except ConnectionClosed:
            # A client that vanishes (killed process, laptop off the hotspot) closes
            # without a close frame; a clean close just ends the loop above.
            pass
        finally:
            # Only the current connection of user is removed and logged. One replaced by a
            # newer connection of the same user (a client back before Eve noticed the old
            # one was gone) closes silently: the panel would show a connected user offline.
            if user is not None and self.connections.get(user) is websocket:
                del self.connections[user]
                self.log.write("disconnected", user=user)

    async def _on_hello(self, websocket: ServerConnection, message: dict) -> str:
        """Bind the connection to its user, report and deliver what is pending."""
        user = message["user"]
        if not isinstance(user, str) or not user:
            raise ProtocolError("hello needs a user name")
        if self.connections.get(user) is not websocket:  # a repeated hello is not logged
            self.connections[user] = websocket
            self.log.write("connected", user=user)

        pending = list(self.queues.get(user, []))
        await self._send(
            websocket,
            {
                "type": "ok",
                "request": "hello",
                "registered": user in self.users,
                "pending": len(pending),
            },
        )
        if self.shuffle:
            random.shuffle(pending)
        for item in pending:
            await self._send(websocket, {"type": "deliver", **item})
        return user

    async def _on_register(self, websocket: ServerConnection, user: str, message: dict) -> None:
        """Store (or replace) the public bundle of the connection's own user."""
        if message["user"] != user:
            raise ProtocolError(f"this connection is {user}, it cannot register {message['user']}")
        identity, signed = message["identity"], message["signed_prekey"]
        one_time = message["one_time_prekeys"]
        if not isinstance(identity, dict) or not isinstance(signed, dict):
            raise ProtocolError("identity and signed_prekey must be objects")
        _check_one_time_prekeys(one_time)

        self.users[user] = {
            "identity": identity,
            "signed_prekey": signed,
            "one_time_prekeys": list(one_time),
        }
        self.log.write(
            "registered",
            user=user,
            identity=identity,
            signed_prekey=signed,
            one_time_prekeys=len(one_time),
        )
        await self._send(websocket, {"type": "ok", "request": "register"})

    async def _on_upload_prekeys(
        self, websocket: ServerConnection, user: str, message: dict
    ) -> None:
        """Add one-time prekeys to the bundle of the connection's own user.

        A prekey whose id Eve already holds is ignored, like a repeated ack: if a client
        retries an upload, Eve never serves the same prekey twice.
        """
        record = self.users.get(user)
        if record is None:
            raise ProtocolError(f"{user} must register before uploading prekeys")
        prekeys = message["one_time_prekeys"]
        _check_one_time_prekeys(prekeys)

        held = record["one_time_prekeys"]
        held_ids = {prekey["id"] for prekey in held}
        for prekey in prekeys:
            if prekey["id"] not in held_ids:
                held.append(prekey)
                held_ids.add(prekey["id"])
        await self._send(websocket, {"type": "ok", "request": "upload_prekeys"})

    async def _on_fetch_bundle(self, websocket: ServerConnection, user: str, message: dict) -> None:
        """Serve the bundle of a registered user, taking out its lowest one-time prekey.

        Below PREKEYS_LOW prekeys left, the owner gets prekeys_low if connected. The
        bundle goes out last, like the ok of send: if the requester drops, the prekey is
        already spent, logged and reported to its owner.

        With swap-bundle, whoever else asks for the victim gets the forged bundle instead.
        """
        owner = self._registered_user(message)
        record = self.users[owner]
        if self._impersonates(owner, user):
            await self._serve_forged_bundle(websocket, user)
            return
        prekeys = record["one_time_prekeys"]
        one_time = None
        if prekeys:
            lowest = min(range(len(prekeys)), key=lambda index: prekeys[index]["id"])
            one_time = prekeys.pop(lowest)

        self.log.write(
            "bundle_served",
            user=owner,
            requested_by=user,
            one_time_prekey_id=None if one_time is None else one_time["id"],
            one_time_prekeys_left=len(prekeys),
            forged=False,
        )
        if len(prekeys) < PREKEYS_LOW:
            await self._push(owner, {"type": "prekeys_low", "remaining": len(prekeys)})
        await self._send(
            websocket,
            {
                "type": "bundle",
                "user": owner,
                "identity": record["identity"],
                "signed_prekey": record["signed_prekey"],
                "one_time_prekey": one_time,
            },
        )

    async def _serve_forged_bundle(self, websocket: ServerConnection, user: str) -> None:
        """Hand user the forged bundle of the victim (swap-bundle, section 6.6).

        The victim's own prekeys are not touched: the log gives the id of the forged
        one-time prekey and how many real ones the victim still has, and the victim gets
        no prekeys_low, since nothing of theirs was spent.
        """
        bundle = self.fake.bundle()
        self.forged_for.add(user)
        self.log.write(
            "bundle_served",
            user=self.victim,
            requested_by=user,
            one_time_prekey_id=bundle.one_time_prekey_id,
            one_time_prekeys_left=len(self.users[self.victim]["one_time_prekeys"]),
            forged=True,
        )
        await self._send(websocket, {"type": "bundle", **bundle.to_dict()})

    async def _on_fetch_identity(
        self, websocket: ServerConnection, user: str, message: dict
    ) -> None:
        """Answer with the registered identity of a user; no prekey is spent.

        With swap-bundle, whoever else asks for the victim gets the forged identity.
        """
        target = self._registered_user(message)
        if self._impersonates(target, user):
            identity = self.fake.public_identity().to_dict()
        else:
            identity = self.users[target]["identity"]
        await self._send(websocket, {"type": "identity", "user": target, "identity": identity})

    def _impersonates(self, target: str, requester: str) -> bool:
        """Does Eve answer requester about target with the forged keys?

        Only with swap-bundle, when target is the victim and someone else asks.
        """
        return self.fake is not None and target == self.victim and requester != self.victim

    def _registered_user(self, message: dict) -> str:
        """The user that a fetch_bundle or fetch_identity asks for, who must be registered."""
        target = message["user"]
        if not isinstance(target, str) or not target:
            raise ProtocolError(f"{message['type']} needs a user name")
        if target not in self.users:
            raise ProtocolError(f"Eve does not know {target}")
        return target

    async def _on_send(self, websocket: ServerConnection, user: str, message: dict) -> None:
        """Log, queue and deliver a message; it leaves the queue only with its ack.

        The recipient does not need to be registered yet: after a restart of Eve, Alice
        may write before Bob registers again, and the message waits in his queue.

        With swap-bundle, a message to the victim from someone who got the forged bundle
        is read by Eve and never queued: the victim could not decrypt it anyway. A
        dropped message is lost before Eve reads it.
        """
        to, body = message["to"], message["message"]
        if not isinstance(to, str) or not to:
            raise ProtocolError("send needs a recipient")
        if not isinstance(body, dict) or not {"initial", "header", "ciphertext"} <= body.keys():
            raise ProtocolError('message must be {"initial", "header", "ciphertext"}')
        try:
            size = len(b64d(body["ciphertext"]))  # bytes of the ciphertext, for the panel
        except EncodingError as exc:
            raise ProtocolError(f"ciphertext is not base64: {exc}") from exc

        msg_id = self.next_msg_id
        self.next_msg_id += 1
        item = {"msg_id": msg_id, "from": user, "timestamp": utc_now(), "message": body}
        self.log.write(
            "stored",
            msg_id=msg_id,
            **{"from": user},
            to=to,
            size=size,
            initial=body["initial"],
            header=body["header"],
            ciphertext=body["ciphertext"],
        )
        if msg_id in self.drop:
            # Seen and logged, but never queued nor delivered (section 6.7).
            self.log.write("dropped", msg_id=msg_id)
        elif self.fake is not None and to == self.victim and user in self.forged_for:
            self._read_intercepted(msg_id, user, body)
        else:
            self.queues.setdefault(to, []).append(item)
            await self._push(to, {"type": "deliver", **item})
        await self._send(websocket, {"type": "ok", "request": "send", "msg_id": msg_id})

    def _read_intercepted(self, msg_id: int, sender: str, body: dict) -> None:
        """Decrypt with the forged keys a message meant for the victim; log mitm_read.

        A message that Eve cannot read is only reported on her terminal: the sender
        still gets its ok, and Eve goes on serving the others.
        """
        try:
            plaintext = self.fake.read(sender, self._wire_message.from_dict(body))
        except Exception as exc:  # any failure of Daniel's code must not stop Eve
            print(f"Eve no pudo leer el mensaje {msg_id} de {sender}: {exc!r}", flush=True)
            return
        self.log.write(
            "mitm_read", msg_id=msg_id, plaintext=plaintext.decode("utf-8", errors="replace")
        )

    async def _on_ack(self, websocket: ServerConnection, user: str, message: dict) -> None:
        """Remove an acknowledged message from the queue of who confirms it.

        An ack for a message that is no longer queued (sent twice) is ignored, without
        reply: ack has none.
        """
        queue = self.queues.get(user, [])
        for index, item in enumerate(queue):
            if item["msg_id"] == message["msg_id"]:
                del queue[index]
                self.log.write("delivered", msg_id=item["msg_id"])
                return

    async def _push(self, user: str, message: dict) -> None:
        """Send deliver or prekeys_low to user now, if connected.

        A connection that is closing is left alone: a deliver stays queued until the next
        hello of user, and prekeys_low comes again with the next bundle served.
        """
        websocket = self.connections.get(user)
        if websocket is None:
            return
        try:
            await self._send(websocket, message)
        except ConnectionClosed:
            pass

    @staticmethod
    async def _send(websocket: ServerConnection, message: dict) -> None:
        await websocket.send(encode_message(message))


async def start(relay: RelayServer, host: str, port: int):
    """Start the websockets server for relay; port 0 picks a free port.

    Returns the websockets Server, whose port is server.sockets[0].getsockname()[1].
    """
    return await serve(relay.handler, host, port)


async def _serve(relay: RelayServer, host: str, port: int) -> None:
    """Run Eve until the process is interrupted."""
    server = await start(relay, host, port)
    real_port = server.sockets[0].getsockname()[1]
    print(f"Eve escucha en ws://{host}:{real_port}", flush=True)
    print(f"Registro: {relay.log.path}", flush=True)
    if relay.drop:
        print(f"Pierde los mensajes: {', '.join(map(str, sorted(relay.drop)))}", flush=True)
    if relay.shuffle:
        print("Entrega las colas en orden aleatorio.", flush=True)
    if relay.evil is not None:
        print(f"Suplanta a {relay.victim} ({relay.evil}).", flush=True)
    print("Ctrl+C para detenerla.", flush=True)
    await server.serve_forever()


def main(argv: list[str] | None = None) -> None:
    """Command line of Eve as relay server."""
    parser = argparse.ArgumentParser(
        prog="python -m e2echat.server",
        description="Eve: el servidor de retransmisión del chat, que registra todo lo que ve.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="interfaz donde escucha; 0.0.0.0 en el montaje de tres computadores",
    )
    parser.add_argument("--port", type=int, default=8765, help="puerto; 0 elige uno libre")
    parser.add_argument(
        "--log",
        type=Path,
        default=Path("logs/server_log.jsonl"),
        help="registro de eventos (JSONL)",
    )
    parser.add_argument(
        "--drop",
        type=int,
        action="append",
        default=[],
        metavar="K",
        help="pierde el mensaje K (msg_id desde 1) después de registrarlo; se puede repetir",
    )
    parser.add_argument(
        "--shuffle", action="store_true", help="entrega las colas en orden aleatorio"
    )
    parser.add_argument(
        "--evil",
        choices=["swap-bundle"],
        help="swap-bundle: da a los demás un paquete falso de la víctima y lee lo que le escriben",
    )
    parser.add_argument(
        "--victim", default="bob", help="usuario que Eve suplanta con --evil (por omisión, bob)"
    )
    args = parser.parse_args(argv)

    try:
        relay = RelayServer(
            args.log,
            drop=frozenset(args.drop),
            shuffle=args.shuffle,
            evil=args.evil,
            victim=args.victim,
        )
    except ModuleNotFoundError as exc:
        if args.evil is None:
            raise
        # Only swap-bundle imports modules that may not be in main yet.
        print(
            f"--evil {args.evil} necesita la sesión real y el intermediario de Daniel"
            f" (pasos Daniel 8 y 9): falta el módulo {exc.name}.",
            file=sys.stderr,
        )
        sys.exit(1)
    try:
        asyncio.run(_serve(relay, args.host, args.port))
    except KeyboardInterrupt:
        print("Eve se detiene.")
    finally:
        relay.log.close()


if __name__ == "__main__":
    main()
