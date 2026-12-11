"""Eve as attacker (contract, section 5.17 of the master plan; design in section 6.9).

Eve replays the stolen state of the victim over the traffic recorded in server_log.jsonl.
The decryption logic is Juan's PassiveMirror (mirror.py): this module reads the log,
loads the stolen state, gives one mirror to each session the victim had with the peer
(the active one and the archived ones), tells them what they need and writes what Eve
could read.
The comparison columns come from Juan's baselines.py, imported only with a script.

Command line, from the repository root:

    python -m e2echat.attacker --state robado/bob.json --log logs/server_log.jsonl
                               --victim bob --peer alice
                               [--follow] [--out logs/attack_log.jsonl]
                               [--comparison demo/guion.json]

Without --follow it prints the table of what Eve recorded so far. With --follow it also
attacks each new message as soon as Eve logs it and writes attack_log.jsonl for the panel.
"""

import argparse
import json
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

from e2echat.encoding import b64d
from e2echat.envelope import Header
from e2echat.errors import E2EChatError, EncodingError
from e2echat.mirror import Attempt, PassiveMirror
from e2echat.protocol import EventLog, read_events
from e2echat.session import Session

STATE_VERSION = 2  # section 5.15 of the master plan
POLL = 0.2  # seconds between two reads of Eve's log in follow mode
DEFAULT_OUT = Path("logs/attack_log.jsonl")

# The explanation of each reason: the same texts as the panel (section 11 of
# Santiago's plan). A reason outside the contract is printed as it came.
REASON_TEXTS = {
    "skipped_key": "clave saltada que Bob tenía guardada",
    "sending_chain": "cadena de envío robada",
    "receiving_chain": "cadena de recepción robada",
    "stolen_ratchet_key": "Diffie-Hellman con la clave de trinquete robada",
    "deleted_key": "su clave se borró antes del robo",
    "new_ratchet_key": "par de trinquete generado después del robo",
}
REASON_WIDTH = max(len(text) for text in REASON_TEXTS.values())


@dataclass(frozen=True)
class AttackRow:
    """One recorded message and what Eve got from it."""

    msg_id: int
    sender: str
    readable: bool
    plaintext: str | None
    reason: str  # one of mirror.REASONS


# ---------------------------------------------------------------------- the attack


def _load_state(path: Path, victim: str, peer: str) -> dict:
    """The stolen state file, checked against section 5.15 (criterion C2).

    Raises ValueError, with the problem said for the person at the terminal.
    """
    try:
        state = json.loads(Path(path).read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path} no es un archivo de estado: {exc}") from exc
    if not isinstance(state, dict) or state.get("version") != STATE_VERSION:
        raise ValueError(f"{path} no es un estado de la versión {STATE_VERSION}.")
    if state.get("user") != victim:
        raise ValueError(f"El estado robado es de {state.get('user')}, no de {victim}.")
    sessions = state.get("sessions")
    if not isinstance(sessions, dict) or peer not in sessions:
        raise ValueError(f"El estado robado de {victim} no tiene una sesión con {peer}.")
    archived = state.get("archived_sessions")
    by_peer = isinstance(archived, dict) and all(isinstance(old, list) for old in archived.values())
    if not by_peer:
        raise ValueError(f"El estado robado de {victim} no tiene el campo archived_sessions.")
    for name in ("seen_msg_ids", "sent_msg_ids"):
        msg_ids = state.get(name)
        if not isinstance(msg_ids, list) or not all(isinstance(m, int) for m in msg_ids):
            raise ValueError(f"El estado robado de {victim} no tiene la lista {name}.")
    return state


class _Attacker:
    """The stolen state and the mirrors over it: what attack and follow share."""

    def __init__(self, state_path: Path, victim: str, peer: str) -> None:
        state = _load_state(state_path, victim, peer)
        try:
            # The active session first, then the archived ones, the most recent first:
            # the order in which the victim's client tries them (section 5.6).
            sessions = [Session.from_dict(state["sessions"][peer])] + [
                Session.from_dict(data) for data in state["archived_sessions"].get(peer, [])
            ]
        except (E2EChatError, KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                f"Una sesión de {victim} con {peer} en el estado robado está dañada: {exc!r}"
            ) from exc
        self.mirrors = [PassiveMirror(session.ratchet, session.ad) for session in sessions]
        self.victim = victim
        self.peer = peer
        # The moment of the theft: a message is after it when its msg_id is greater than
        # every msg_id the victim had processed or sent (section 5.15).
        self.theft = max([*state["seen_msg_ids"], *state["sent_msg_ids"]], default=0)
        self.count = 0  # messages of the conversation so far, for the script's labels
        self.last_msg_id = 0

    def theft_line(self) -> str:
        """The moment of the theft, said for the person at the terminal."""
        if self.theft == 0:
            return f"Estado robado de {self.victim}: no había procesado ningún mensaje."
        return f"Estado robado de {self.victim}: había procesado hasta el mensaje {self.theft}."

    def process(self, event: dict) -> tuple[int, AttackRow | None] | None:
        """Attack one event of Eve's log.

        Returns None when the event is not a stored message between victim and peer
        (criterion C1). Otherwise returns its position in the conversation, from 1, which
        gives its label in the script, and its row; the row is None when the recorded
        header or ciphertext cannot be decoded, because Eve does not validate the header
        (criterion C3). Raises ValueError if a msg_id does not grow, which means that Eve
        was restarted on the same log (criterion C8).
        """
        if event.get("event") != "stored":
            return None
        if {event["from"], event["to"]} != {self.victim, self.peer}:
            return None
        msg_id = event["msg_id"]
        if msg_id <= self.last_msg_id:
            raise ValueError(
                f"El mensaje {msg_id} aparece después del {self.last_msg_id}: Eve se reinició"
                " sobre el mismo registro. Aparta los registros viejos y empieza con uno nuevo."
            )
        self.last_msg_id = msg_id
        self.count += 1
        try:
            header = Header.from_bytes(b64d(event["header"]))
            ciphertext = b64d(event["ciphertext"])
        except EncodingError as exc:
            print(f"Aviso: el mensaje {msg_id} trae un encabezado ilegible ({exc}).", flush=True)
            return self.count, None
        result = self._attempt(
            header,
            ciphertext,
            sent_by_victim=event["from"] == self.victim,
            after_theft=msg_id > self.theft,
        )
        plaintext = None
        if result.readable and result.plaintext is not None:
            plaintext = result.plaintext.decode("utf-8", errors="replace")
        return self.count, AttackRow(
            msg_id, event["from"], result.readable, plaintext, result.reason
        )

    def _attempt(self, header: Header, ciphertext: bytes, **context: bool) -> Attempt:
        """Try one message with each stolen session, the active one first.

        The first mirror that reads it gives the row. A mirror that fails stays as it
        was, so the next ones try a clean copy; when none reads the message, the reason
        is the one of the active session.
        """
        first = None
        for mirror in self.mirrors:
            result = mirror.attempt(header, ciphertext, **context)
            if result.readable:
                return result
            if first is None:
                first = result
        return first


def _attack_recorded(attacker: _Attacker, log_path: Path) -> list[AttackRow]:
    """Every stored message of the conversation that Eve's log has now."""
    rows = []
    # With one Eve per log, the file is in msg_id order (criterion C8): Eve logs each
    # stored as soon as it gives the msg_id, also with --shuffle. The mirror needs it.
    for event in read_events(log_path):
        result = attacker.process(event)
        if result is not None and result[1] is not None:
            rows.append(result[1])
    return rows


def attack(state_path: Path, log_path: Path, victim: str, peer: str) -> list[AttackRow]:
    """Try every stored message between victim and peer, in msg_id order.

    A message is after the theft when its msg_id is greater than every value of
    seen_msg_ids and sent_msg_ids in the stolen state.
    """
    return _attack_recorded(_Attacker(state_path, victim, peer), log_path)


# ---------------------------------------------------------------------- follow mode


class _Tail:
    """The complete lines that Eve's log gained since the last read."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.offset = 0  # bytes already read

    def read(self) -> list[dict]:
        """New events of the log, in file order."""
        with self.path.open("rb") as file:
            file.seek(self.offset)
            data = file.read()
        # Only complete lines, split as bytes as read_events does: a line still being
        # written, or a UTF-8 character cut in half, waits for the next read.
        end = data.rfind(b"\n") + 1
        self.offset += end
        return [
            json.loads(line.decode("utf-8")) for line in data[:end].split(b"\n") if line.strip()
        ]


def _comparison(script_path: Path, victim: str, peer: str) -> tuple[list[str], dict]:
    """The labels of the script in order and its comparison rows by label.

    The script must be about the same conversation, or its labels would not match the
    messages of the log (criterion C6).
    """
    # Imported here: only the comparison needs Juan's baselines.py (step Juan 11).
    from e2echat.baselines import load_script, run_comparison

    script = load_script(script_path)
    if script["victim"] != victim or script["peer"] != peer:
        raise ValueError(
            f"El guion es de la conversación de {script['victim']} con {script['peer']},"
            f" no de la de {victim} con {peer}: sus etiquetas no casarían con el registro."
        )
    labels = [message["label"] for message in script["messages"]]
    return labels, {row.label: row for row in run_comparison(script)}


def follow(
    state_path: Path,
    log_path: Path,
    victim: str,
    peer: str,
    out_path: Path,
    script_path: Path | None = None,
    stop: threading.Event | None = None,
) -> None:
    """Demo mode: watch the log and attack each new stored message as it arrives.

    Writes state_loaded and one attempt per message to out_path; with script_path, also
    the two baseline events (static and symmetric) of each label. Ends with Ctrl+C or
    when stop is set.
    """
    attacker = _Attacker(state_path, victim, peer)
    labels: list[str] = []
    comparison: dict = {}
    if script_path is not None:
        labels, comparison = _comparison(script_path, victim, peer)
    if not Path(log_path).is_file():
        raise FileNotFoundError(f"No existe el registro de Eve {log_path}.")
    tail = _Tail(log_path)
    stop = stop if stop is not None else threading.Event()

    # Append mode: a restarted attacker repeats its attempts, and the panel replaces them.
    log = EventLog(out_path)
    try:
        log.write("state_loaded", victim=victim)
        print(attacker.theft_line(), flush=True)
        print(_table_header(), flush=True)
        while True:
            for event in tail.read():
                result = attacker.process(event)
                if result is None:
                    continue
                position, row = result
                if row is not None:
                    _log_attempt(log, row)
                    print(_format_row(row), flush=True)
                # The k-th message of the conversation has the k-th label of the script,
                # the rule of the panel; its two cells go right after its attempt.
                label = labels[position - 1] if position <= len(labels) else None
                cells = comparison.get(label)
                if cells is not None:
                    log.write("baseline", mode="static", label=label, readable=cells.static)
                    log.write("baseline", mode="symmetric", label=label, readable=cells.symmetric)
            if stop.wait(POLL):
                break
    finally:
        log.close()


def _log_attempt(log: EventLog, row: AttackRow) -> None:
    """The attempt event of section 5.9, with plaintext only when Eve read it."""
    fields: dict = {"msg_id": row.msg_id, "readable": row.readable}
    if row.plaintext is not None:
        fields["plaintext"] = row.plaintext
    fields["reason"] = row.reason
    log.write("attempt", **fields)


# ---------------------------------------------------------------------- console


def _table_header() -> str:
    return f"{'#':>4}  {'de':<8}  {'resultado':<9}  {'motivo':<{REASON_WIDTH}}  texto"


def _format_row(row: AttackRow) -> str:
    """One line of the console table: msg_id, sender, verdict, reason and text read."""
    verdict = "Legible" if row.readable else "Ilegible"
    reason = REASON_TEXTS.get(row.reason, row.reason)
    text = f'"{row.plaintext}"' if row.plaintext is not None else ""
    line = f"{row.msg_id:>4}  {row.sender:<8}  {verdict:<9}  {reason:<{REASON_WIDTH}}  {text}"
    return line.rstrip()


def _argument_problem(args: argparse.Namespace) -> str | None:
    """What keeps the attacker from starting, said for the person at the terminal."""
    if not args.follow and (args.out is not None or args.comparison is not None):
        return "--out y --comparison solo van con --follow: sin él, el atacante solo imprime."
    if not args.state.is_file():
        return f"No existe el estado robado {args.state}."
    if not args.log.is_file():
        return f"No existe el registro de Eve {args.log}."
    if args.comparison is not None and not args.comparison.is_file():
        return f"No existe el guion {args.comparison}."
    return None


def _print_recorded(args: argparse.Namespace) -> None:
    """Without --follow: the table of everything Eve recorded so far."""
    attacker = _Attacker(args.state, args.victim, args.peer)
    print(attacker.theft_line())
    print(_table_header())
    for row in _attack_recorded(attacker, args.log):
        print(_format_row(row))


def _follow_from_console(args: argparse.Namespace) -> None:
    """With --follow: the options in use, then follow until Ctrl+C."""
    out = args.out if args.out is not None else DEFAULT_OUT
    print(f"Registro de Eve: {args.log}", flush=True)
    print(f"Registro del atacante: {out}", flush=True)
    if args.comparison is not None:
        print(f"Comparación con el guion {args.comparison}.", flush=True)
    print("Ctrl+C para detenerlo.", flush=True)
    try:
        follow(args.state, args.log, args.victim, args.peer, out, args.comparison)
    except KeyboardInterrupt:
        print("El atacante se detiene.", flush=True)


def main(argv: list[str] | None = None) -> None:
    """Command line of Eve as attacker."""
    parser = argparse.ArgumentParser(
        prog="python -m e2echat.attacker",
        description="Eve como atacante: con el estado robado, intenta leer lo que grabó.",
    )
    parser.add_argument("--state", type=Path, required=True, help="copia robada del estado")
    parser.add_argument("--log", type=Path, required=True, help="registro de Eve (JSONL)")
    parser.add_argument("--victim", required=True, help="usuario al que se le robó el estado")
    parser.add_argument("--peer", required=True, help="contacto de la víctima")
    parser.add_argument(
        "--follow",
        action="store_true",
        help="sigue el registro, intenta cada mensaje nuevo y escribe el registro del atacante",
    )
    parser.add_argument(
        "--out", type=Path, help=f"registro del atacante con --follow (por omisión, {DEFAULT_OUT})"
    )
    parser.add_argument(
        "--comparison",
        type=Path,
        help="guion de la demostración, para las columnas de la comparación (con --follow)",
    )
    args = parser.parse_args(argv)
    problem = _argument_problem(args)
    if problem:
        print(problem, file=sys.stderr)
        sys.exit(1)
    try:
        if args.follow:
            _follow_from_console(args)
        else:
            _print_recorded(args)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
