"""Eve as attacker (contract, section 5.17 of the master plan; design in section 6.9).

Eve replays the stolen state of the victim over the traffic recorded in server_log.jsonl.
The decryption logic is Juan's PassiveMirror (mirror.py): this module reads the log,
loads the stolen state, tells the mirror what it needs and writes what Eve could read.
"""

import threading
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AttackRow:
    """One recorded message and what Eve got from it."""

    msg_id: int
    sender: str
    readable: bool
    plaintext: str | None
    reason: str  # one of mirror.REASONS


def attack(state_path: Path, log_path: Path, victim: str, peer: str) -> list[AttackRow]:
    """Try every stored message between victim and peer, in msg_id order.

    A message is after the theft when its msg_id is greater than the largest
    seen_msg_ids value of the stolen state.
    """
    raise NotImplementedError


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
    raise NotImplementedError
