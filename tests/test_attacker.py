"""Eve as attacker: attack, follow and the command line, over a log written here.

Contract in sections 5.9, 5.15 and 5.17 of the master plan; design in its section 6.9; the
criteria fixed in steps Santiago 14 and 15 in section 10 of Santiago's plan. Catalog in
section 10 of Juan's plan.

The demo script is played in one process with two real Sessions, and Eve's log is written
here as she would write it (section 5.9): no relay and no clients are needed. Bob's state
file is copied after A6, with the shape of section 5.15. The expected reasons and columns
are written by hand (section 7 of Juan's plan and section 6.9 of the master plan).
"""

import base64
import contextlib
import copy
import json
import re
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from dataclasses import FrozenInstanceError, dataclass
from pathlib import Path

import pytest

from e2echat.attacker import AttackRow, attack, follow, main
from e2echat.encoding import b64e
from e2echat.keys import IdentityKeyPair, PreKeyStore
from e2echat.mirror import Attempt
from e2echat.session import Session, WireMessage

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "demo" / "guion.json"

TIMEOUT = 5.0  # seconds to wait for something the attacker must write
POLL = 0.2  # the attacker reads Eve's log every 0.2 s (criteria of step Santiago 15)

# Section 7 of Juan's plan: the reason of each message of demo/guion.json, with Bob's state
# stolen after A6, in Eve's msg_id order. Written by hand.
LABELS = "A1 A2 A3 B1 B2 A4 A5 A6 B3 B4 A7 B5 A8 B6".split()
EXPECTED_REASONS = {
    "A1": "deleted_key",
    "A2": "deleted_key",
    "A3": "deleted_key",
    "B1": "deleted_key",
    "B2": "deleted_key",
    "A4": "deleted_key",
    "A5": "skipped_key",
    "A6": "deleted_key",
    "B3": "sending_chain",
    "B4": "sending_chain",
    "A7": "stolen_ratchet_key",
    "B5": "new_ratchet_key",
    "A8": "new_ratchet_key",
    "B6": "new_ratchet_key",
}
READABLE_REASONS = {"skipped_key", "sending_chain", "receiving_chain", "stolen_ratchet_key"}
# Section 6.9 of the master plan: the two baseline columns, in the order of LABELS.
STATIC_COLUMN = "T T T T T T T T T T T T T T".split()
SYMMETRIC_COLUMN = "F F F F F F T F T T T T T T".split()
# Bob processed A1 to A4 and A6 before the theft: msg_id 1, 2, 3, 6 and 8 (A5 is 7, lost).
SEEN_BEFORE_THEFT = [1, 2, 3, 6, 8]
# And he sent B1 and B2, msg_id 4 and 5, with Eve's ok.
SENT_BEFORE_THEFT = [4, 5]

# Section 10 of Santiago's plan: the console text of each reason, by hand.
REASON_TEXTS = {
    "skipped_key": "clave saltada que Bob tenía guardada",
    "sending_chain": "cadena de envío robada",
    "receiving_chain": "cadena de recepción robada",
    "stolen_ratchet_key": "Diffie-Hellman con la clave de trinquete robada",
    "deleted_key": "su clave se borró antes del robo",
    "new_ratchet_key": "par de trinquete generado después del robo",
}

# Section 5.9 of the master plan: the fields of attack_log.jsonl, besides "time" and "event".
ATTEMPT_FIELDS = {"msg_id", "readable", "reason"}
BASELINE_FIELDS = {"mode", "label", "readable"}


# ------------------------------------------------------------------ the recording


def event_time(second: int) -> str:
    """A time in the format of Eve's logs; the attacker does not look at it."""
    return f"2026-12-10T12:{second // 60:02d}:{second % 60:02d}.000+00:00"


def bob_receives(
    session: Session | None, identity: IdentityKeyPair, store: PreKeyStore, message: WireMessage
) -> tuple[Session, bytes]:
    """The client's rule of section 5.6: accept a new initial header, decrypt otherwise."""
    if session is None or (
        message.initial is not None and not session.matches_initial(message.initial)
    ):
        return Session.accept(identity, store, message)
    return session, session.decrypt(message)


@dataclass
class Recording:
    """Eve's log of the demo script and Bob's state file copied after A6."""

    events: list[dict]  # server_log.jsonl, in file order
    state: dict  # state/bob.json at the theft (section 5.15)
    texts: dict[str, str]  # the script's text of each label

    def write_log(self, path: Path, events: list[dict] | None = None) -> Path:
        """Write the events as Eve does: one JSON object per line, UTF-8."""
        lines = [json.dumps(ev, ensure_ascii=False) for ev in (events or self.events)]
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        return path

    def write_state(self, path: Path, **changes) -> Path:
        """Write the stolen state, with some top-level fields changed."""
        state = {**copy.deepcopy(self.state), **changes}
        path.write_text(json.dumps(state), encoding="utf-8")
        return path

    def stored(self) -> list[dict]:
        """The stored events, in log order."""
        return [ev for ev in self.events if ev["event"] == "stored"]


@pytest.fixture
def recording(script, alice_identity, bob_identity, bob_store, bob_bundle) -> Recording:
    """The demo script through Eve, A5 dropped, Bob's state copied right after A6."""
    assert (script["victim"], script["peer"]) == ("bob", "alice")
    clock = iter(range(10_000))
    events: list[dict] = []

    def log(event: str, **fields) -> None:
        events.append({"time": event_time(next(clock)), "event": event, **fields})

    spk_id, spk, spk_signature = bob_store.public_signed_prekey()
    log(
        "registered",
        user="bob",
        identity=bob_identity.public().to_dict(),
        signed_prekey={"id": spk_id, "public": b64e(spk), "signature": b64e(spk_signature)},
        one_time_prekeys=len(bob_store.public_one_time_prekeys()),
    )
    log("connected", user="alice")
    log(
        "bundle_served",
        user="bob",
        requested_by="alice",
        one_time_prekey_id=1,
        one_time_prekeys_left=4,
        forged=False,
    )

    alice = Session.start(alice_identity, bob_bundle)
    bob: Session | None = None
    seen: list[int] = []
    sent_ids: list[int] = []
    state = None
    for msg_id, line in enumerate(script["messages"], start=1):
        label, sender, text = line["label"], line["from"], line["text"]
        session = alice if sender == "alice" else bob
        assert session is not None, "Bob never writes before Alice in the script"
        sent = session.encrypt(text.encode())
        wire = sent.to_dict()
        receiver = "bob" if sender == "alice" else "alice"
        log(
            "stored",
            msg_id=msg_id,
            **{"from": sender},
            to=receiver,
            size=len(sent.ciphertext),  # bytes of the ciphertext, as Eve logs it
            **wire,
        )
        if sender == "bob":
            sent_ids.append(msg_id)  # Bob's client records the msg_id of Eve's ok
        if label in script["drop"]:
            log("dropped", msg_id=msg_id)
        else:
            message = WireMessage.from_dict(wire)
            if sender == "alice":
                bob, plaintext = bob_receives(bob, bob_identity, bob_store, message)
                seen.append(msg_id)
            else:
                plaintext = alice.decrypt(message)
            assert plaintext == text.encode()
            log("delivered", msg_id=msg_id)
        if label == script["steal_after"]:
            assert bob is not None
            state = json.loads(
                json.dumps(
                    {
                        "version": 2,
                        "user": "bob",
                        "identity": bob_identity.to_dict(),
                        "prekeys": bob_store.to_dict(),
                        "sessions": {"alice": bob.to_dict()},
                        "archived_sessions": {},
                        "seen_msg_ids": seen,
                        "sent_msg_ids": sent_ids,
                        "known_identities": {"alice": alice_identity.public().to_dict()},
                    }
                )
            )
    assert state is not None
    assert state["seen_msg_ids"] == SEEN_BEFORE_THEFT
    assert state["sent_msg_ids"] == SENT_BEFORE_THEFT
    texts = {line["label"]: line["text"] for line in script["messages"]}
    return Recording(events, state, texts)


@pytest.fixture
def paths(tmp_path) -> dict[str, Path]:
    """Where the test puts Eve's log, the stolen state and the attacker's log."""
    return {
        "log": tmp_path / "logs" / "server_log.jsonl",
        "state": tmp_path / "robado" / "bob.json",
        "out": tmp_path / "logs" / "attack_log.jsonl",
    }


@pytest.fixture
def written(recording, paths) -> dict[str, Path]:
    """The whole recording written to disk: Eve's log and the stolen state."""
    for path in paths.values():
        path.parent.mkdir(parents=True, exist_ok=True)
    recording.write_log(paths["log"])
    recording.write_state(paths["state"])
    return paths


# ------------------------------------------------------------------ follow helpers


def read_lines(path: Path) -> list[dict]:
    """The complete lines of a JSONL file; none if it does not exist."""
    if not path.exists():
        return []
    data = path.read_bytes()
    return [json.loads(line) for line in data.split(b"\n")[:-1] if line.strip()]


def wait_for_lines(path: Path, count: int) -> list[dict]:
    """Poll the attacker's log until it has at least count events."""
    deadline = time.monotonic() + TIMEOUT
    while True:
        events = read_lines(path)
        if len(events) >= count:
            return events
        if time.monotonic() > deadline:
            pytest.fail(f"{path.name} has {len(events)} events after {TIMEOUT} s, not {count}")
        time.sleep(0.02)


@contextlib.contextmanager
def following(paths: dict[str, Path], script_path: Path | None = None) -> Iterator[None]:
    """Run follow in a thread; on exit set stop, join it and re-raise what it raised."""
    stop = threading.Event()
    errors: list[BaseException] = []

    def run() -> None:
        try:
            follow(paths["state"], paths["log"], "bob", "alice", paths["out"], script_path, stop)
        except BaseException as exc:  # handed to the test thread
            errors.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join(TIMEOUT)
    assert not thread.is_alive(), "follow did not stop after stop was set"
    if errors:
        raise errors[0]


def attempts(events: list[dict]) -> list[dict]:
    return [ev for ev in events if ev["event"] == "attempt"]


def column(values: list[bool]) -> list[str]:
    return ["T" if value else "F" for value in values]


# ------------------------------------------------------------------ attack


def test_attack_rows_match_table(recording, written):
    """attack() gives one row per message, in msg_id order, with the reasons of the table."""
    rows = attack(written["state"], written["log"], "bob", "alice")

    assert [row.msg_id for row in rows] == list(range(1, 15))
    assert [row.sender for row in rows] == [
        "alice" if label.startswith("A") else "bob" for label in LABELS
    ]
    assert {label: row.reason for label, row in zip(LABELS, rows, strict=True)} == (
        EXPECTED_REASONS
    )
    for label, row in zip(LABELS, rows, strict=True):
        assert isinstance(row, AttackRow)
        assert row.readable == (row.reason in READABLE_REASONS), label
        assert row.plaintext == (recording.texts[label] if row.readable else None), label


def test_theft_point_from_seen_and_sent_msg_ids(recording, written, paths):
    """A message is after the theft when its msg_id is greater than every seen or sent one."""

    def reasons(seen: list[int], sent: list[int] = SENT_BEFORE_THEFT) -> list[str]:
        recording.write_state(paths["state"], seen_msg_ids=seen, sent_msg_ids=sent)
        return [row.reason for row in attack(paths["state"], paths["log"], "bob", "alice")]

    # The largest, not the last nor the count: the list may come in any order.
    assert reasons([8, 6, 3, 2, 1]) == [EXPECTED_REASONS[label] for label in LABELS]
    # B5 is msg_id 12: with 12 seen it is before the theft, and its key was deleted.
    later = [EXPECTED_REASONS[label] for label in LABELS]
    later[11] = "deleted_key"
    assert reasons([*SEEN_BEFORE_THEFT, 12]) == later
    # The same if B5 is the largest msg_id because Bob sent it before the theft.
    assert reasons(SEEN_BEFORE_THEFT, [*SENT_BEFORE_THEFT, 12]) == later
    # With nothing processed nor sent, every unreadable message is after the theft.
    everything_after = [
        "new_ratchet_key" if EXPECTED_REASONS[label] == "deleted_key" else EXPECTED_REASONS[label]
        for label in LABELS
    ]
    assert reasons([], []) == everything_after
    # Bob's own messages place the theft too: with only B1 and B2, A1 to B2 come before it.
    sent_only = ["deleted_key"] * 5 + everything_after[5:]
    assert reasons([], SENT_BEFORE_THEFT) == sent_only


def with_other_conversation(recording: Recording, before: int) -> list[dict]:
    """Eve's log with Carol and Alice writing to each other before msg_id `before`.

    Eve numbers every message, so the two of them take msg_id `before` and `before` + 1,
    and the conversation's messages from there on move two places.
    """
    template = recording.stored()[0]
    others = [
        {"time": event_time(0), "event": "connected", "user": "carol"},
        {**template, "msg_id": before, "from": "carol", "to": "alice"},
        {"time": event_time(0), "event": "delivered", "msg_id": before},
        {**template, "msg_id": before + 1, "from": "alice", "to": "carol"},
    ]
    events = []
    for event in recording.events:
        if event["event"] == "stored" and event["msg_id"] == before:
            events.extend(others)
        if "msg_id" in event and event["msg_id"] >= before:
            event = {**event, "msg_id": event["msg_id"] + 2}
        events.append(event)
    return events


def test_attack_ignores_other_events_and_conversations(recording, written, paths):
    """Only stored messages between victim and peer reach the mirror (criterion C1)."""
    recording.write_log(paths["log"], with_other_conversation(recording, before=6))
    # Bob processed A1 to A3, A4 and A6, now msg_id 1, 2, 3, 8 and 10.
    recording.write_state(paths["state"], seen_msg_ids=[1, 2, 3, 8, 10])

    rows = attack(paths["state"], paths["log"], "bob", "alice")
    assert [row.msg_id for row in rows] == [1, 2, 3, 4, 5] + list(range(8, 17))
    assert [row.reason for row in rows] == [EXPECTED_REASONS[label] for label in LABELS]


def test_attack_skips_unreadable_header(recording, written, paths, capsys):
    """A stored message whose header is not base64 gets no row; the rest are unchanged."""
    events = [
        {**ev, "header": "no es base64!"} if ev["event"] == "stored" and ev["msg_id"] == 2 else ev
        for ev in recording.events
    ]
    recording.write_log(paths["log"], events)

    rows = attack(paths["state"], paths["log"], "bob", "alice")
    assert [row.msg_id for row in rows] == [1] + list(range(3, 15))
    assert [row.reason for row in rows] == [
        EXPECTED_REASONS[label] for label in LABELS if label != "A2"
    ]
    assert "2" in capsys.readouterr().out  # the attacker warns at the terminal


@pytest.mark.parametrize(
    ("field", "value"),
    [("ciphertext", "no es base64!"), ("header", base64.b64encode(bytes(39)).decode())],
    ids=["ciphertext-not-base64", "header-of-39-bytes"],
)
def test_attack_skips_undecodable_ciphertext_or_header(
    recording, written, paths, capsys, field, value
):
    """No row either for a ciphertext that is not base64 or a header that is not 40 bytes."""
    events = [
        {**ev, field: value} if ev["event"] == "stored" and ev["msg_id"] == 2 else ev
        for ev in recording.events
    ]
    recording.write_log(paths["log"], events)

    rows = attack(paths["state"], paths["log"], "bob", "alice")
    assert [row.msg_id for row in rows] == [1] + list(range(3, 15))
    assert [row.reason for row in rows] == [
        EXPECTED_REASONS[label] for label in LABELS if label != "A2"
    ]
    assert "Aviso: el mensaje 2" in capsys.readouterr().out


@pytest.mark.parametrize("repeated", [1, 14], ids=["from-one", "same-as-last"])
def test_attack_rejects_restarted_eve(recording, written, paths, repeated):
    """A msg_id of the conversation that does not grow means Eve restarted on the log."""
    again = {**recording.stored()[0], "msg_id": repeated, "time": event_time(999)}
    recording.write_log(paths["log"], [*recording.events, again])
    with pytest.raises(ValueError):
        attack(paths["state"], paths["log"], "bob", "alice")


@pytest.mark.parametrize(
    "changes",
    [
        {"version": 1},
        {"user": "alice"},
        {"sessions": {}},
        {"sessions": {"carol": {}}},
        {"archived_sessions": None},
        {"archived_sessions": {"alice": {}}},
        {"seen_msg_ids": None},
        {"seen_msg_ids": ["8"]},
        {"sent_msg_ids": None},
        {"sent_msg_ids": ["4"]},
        {"sessions": {"alice": {"version": 1}}},
        {"archived_sessions": {"alice": [{"version": 1}]}},
    ],
    ids=[
        "version-1",
        "user",
        "no-sessions",
        "no-session-with-peer",
        "no-archived-dict",
        "archived-not-list",
        "no-seen-list",
        "seen-not-int",
        "no-sent-list",
        "sent-not-int",
        "damaged-session",
        "damaged-archived-session",
    ],
)
def test_attack_rejects_bad_state(recording, written, paths, changes):
    """The stolen state is checked against section 5.15 when loaded (criterion C2)."""
    recording.write_state(paths["state"], **changes)
    with pytest.raises(ValueError):
        attack(paths["state"], paths["log"], "bob", "alice")


@pytest.mark.parametrize("field", ["archived_sessions", "seen_msg_ids", "sent_msg_ids"])
def test_attack_rejects_missing_field(recording, written, paths, field):
    """A state without one of these fields gives ValueError, not KeyError (criterion C2)."""
    state = copy.deepcopy(recording.state)
    del state[field]
    paths["state"].write_text(json.dumps(state), encoding="utf-8")
    with pytest.raises(ValueError):
        attack(paths["state"], paths["log"], "bob", "alice")


def test_attack_leaves_stolen_state_unchanged(written):
    """attack() reads the stolen file and never writes it back."""
    before = written["state"].read_bytes()
    attack(written["state"], written["log"], "bob", "alice")
    attack(written["state"], written["log"], "bob", "alice")
    assert written["state"].read_bytes() == before


def test_attack_decodes_plaintext_with_replace(session_pair, tmp_path):
    """Bytes that are not UTF-8 are read with errors="replace", as in the client."""
    alice, bob = session_pair
    state = {
        "version": 2,
        "user": "bob",
        "sessions": {"alice": json.loads(json.dumps(bob.to_dict()))},
        "archived_sessions": {},
        "seen_msg_ids": [1],
        "sent_msg_ids": [],
    }
    sent = bob.encrypt(b"caf\xc3\xa9 \xff")
    stored = {
        "time": event_time(1),
        "event": "stored",
        "msg_id": 2,
        "from": "bob",
        "to": "alice",
        "size": len(sent.ciphertext),
        **sent.to_dict(),
    }
    (tmp_path / "bob.json").write_text(json.dumps(state), encoding="utf-8")
    (tmp_path / "log.jsonl").write_text(json.dumps(stored) + "\n", encoding="utf-8")

    rows = attack(tmp_path / "bob.json", tmp_path / "log.jsonl", "bob", "alice")
    assert rows == [AttackRow(2, "bob", True, "café �", "sending_chain")]


def stored_event(msg_id: int, sender: str, sent: WireMessage) -> dict:
    """The stored event that Eve logs for one message between Alice and Bob (section 5.9)."""
    return {
        "time": event_time(msg_id),
        "event": "stored",
        "msg_id": msg_id,
        "from": sender,
        "to": "alice" if sender == "bob" else "bob",
        "size": len(sent.ciphertext),
        **sent.to_dict(),
    }


def write_attack_input(
    folder: Path,
    active: Session,
    archived: list[Session],
    seen: list[int],
    sent: list[int],
    events: list[dict],
) -> tuple[Path, Path]:
    """Write a stolen state of Bob, with only what the attacker reads, and Eve's log."""
    state = {
        "version": 2,
        "user": "bob",
        "sessions": {"alice": active.to_dict()},
        "archived_sessions": {"alice": [s.to_dict() for s in archived]} if archived else {},
        "seen_msg_ids": seen,
        "sent_msg_ids": sent,
    }
    state_path, log_path = folder / "bob.json", folder / "log.jsonl"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    log_path.write_text("".join(json.dumps(ev) + "\n" for ev in events), encoding="utf-8")
    return state_path, log_path


def test_theft_point_counts_sent_messages(session_pair, tmp_path):
    """A message the victim sent before the theft is deleted_key, also after his last received.

    Bob receives msg_id 1, sends 2 and only then is robbed; 3 leaves after the theft on the
    same sending chain. Without 2 in sent_msg_ids, Eve would place it after the theft.
    """
    alice, bob = session_pair  # Bob accepted Alice's first message, msg_id 1
    before = bob.encrypt(b"antes del robo")  # msg_id 2
    stolen = Session.from_dict(bob.to_dict())  # the copy of the state, right now
    after = bob.encrypt("después del robo".encode())  # msg_id 3
    events = [stored_event(2, "bob", before), stored_event(3, "bob", after)]

    state, log = write_attack_input(tmp_path, stolen, [], [1], [2], events)
    assert attack(state, log, "bob", "alice") == [
        AttackRow(2, "bob", False, None, "deleted_key"),
        AttackRow(3, "bob", True, "después del robo", "sending_chain"),
    ]
    # With only seen_msg_ids, the theft would be at 1 and msg_id 2 after it, wrongly.
    state, log = write_attack_input(tmp_path, stolen, [], [1], [], events)
    assert attack(state, log, "bob", "alice")[0].reason == "new_ratchet_key"


def test_attack_reads_archived_session(
    alice_identity, bob_identity, bob_store, bob_bundle, bob_bundle_no_opk, tmp_path
):
    """A message of an archived session is read with it, as the client would (section 5.6).

    Bob had a first session with Alice and then a second one, now the active one. After the
    theft Alice writes on both, and Eve reads both messages.
    """
    old_alice = Session.start(alice_identity, bob_bundle)
    old_bob, _ = Session.accept(bob_identity, bob_store, old_alice.encrypt(b"uno"))  # msg_id 1
    new_alice = Session.start(alice_identity, bob_bundle_no_opk)
    new_bob, _ = Session.accept(bob_identity, bob_store, new_alice.encrypt(b"dos"))  # msg_id 2
    events = [
        stored_event(3, "alice", old_alice.encrypt("por la sesión vieja".encode())),
        stored_event(4, "alice", new_alice.encrypt("por la sesión nueva".encode())),
    ]

    state, log = write_attack_input(tmp_path, new_bob, [old_bob], [1, 2], [], events)
    assert attack(state, log, "bob", "alice") == [
        AttackRow(3, "alice", True, "por la sesión vieja", "receiving_chain"),
        AttackRow(4, "alice", True, "por la sesión nueva", "receiving_chain"),
    ]
    # Without the archived session, Eve reads only the message of the active one.
    state, log = write_attack_input(tmp_path, new_bob, [], [1, 2], [], events)
    assert [row.readable for row in attack(state, log, "bob", "alice")] == [False, True]


def test_attack_row_is_frozen():
    """AttackRow is a frozen dataclass with the fields of section 5.17."""
    row = AttackRow(msg_id=7, sender="alice", readable=True, plaintext="x", reason="skipped_key")
    with pytest.raises(FrozenInstanceError):
        row.readable = False  # type: ignore[misc]


# ------------------------------------------------------------------ follow


def test_attack_log_events(recording, written):
    """state_loaded, one attempt per message and, with the script, its two baselines."""
    with following(written, SCRIPT_PATH):
        wait_for_lines(written["out"], 1 + 3 * len(LABELS))
    events = read_lines(written["out"])
    assert len(events) == 1 + 3 * len(LABELS)

    assert {key for key in events[0] if key != "time"} == {"event", "victim"}
    assert (events[0]["event"], events[0]["victim"]) == ("state_loaded", "bob")
    statics, symmetrics = [], []
    for index, label in enumerate(LABELS):
        attempt, static, symmetric = events[1 + 3 * index : 4 + 3 * index]
        assert all("time" in event for event in (attempt, static, symmetric))
        reason = EXPECTED_REASONS[label]
        readable = reason in READABLE_REASONS
        assert attempt["event"] == "attempt"
        expected_fields = ATTEMPT_FIELDS | ({"plaintext"} if readable else set())
        assert set(attempt) - {"time", "event"} == expected_fields, label
        assert (attempt["msg_id"], attempt["readable"], attempt["reason"]) == (
            index + 1,
            readable,
            reason,
        )
        if readable:
            assert attempt["plaintext"] == recording.texts[label]
        for event, mode in ((static, "static"), (symmetric, "symmetric")):
            assert event["event"] == "baseline"
            assert set(event) - {"time", "event"} == BASELINE_FIELDS
            assert (event["mode"], event["label"]) == (mode, label)
        statics.append(static["readable"])
        symmetrics.append(symmetric["readable"])
    assert column(statics) == STATIC_COLUMN
    assert column(symmetrics) == SYMMETRIC_COLUMN


def test_attack_log_without_script_has_no_baselines(written):
    """Without --comparison, follow writes state_loaded and the attempts only."""
    with following(written):
        wait_for_lines(written["out"], 1 + len(LABELS))
    events = read_lines(written["out"])
    assert [event["event"] for event in events] == ["state_loaded"] + ["attempt"] * len(LABELS)
    assert [event["reason"] for event in events[1:]] == [EXPECTED_REASONS[lb] for lb in LABELS]


def test_follow_picks_new_lines(recording, written, paths):
    """follow attacks each line Eve appends, and only once the line is complete."""
    events = recording.events
    after_a6 = events.index(recording.stored()[8])  # B3, the first after the theft
    after_a7 = events.index(recording.stored()[11])  # B5, the first with a new key

    def append(part: list[dict]) -> None:
        with paths["log"].open("a", encoding="utf-8") as file:
            file.write("".join(json.dumps(ev, ensure_ascii=False) + "\n" for ev in part))

    recording.write_log(paths["log"], events[:after_a6])
    with following(paths):
        assert len(attempts(wait_for_lines(paths["out"], 1 + 8))) == 8
        append(events[after_a6:after_a7])
        assert len(attempts(wait_for_lines(paths["out"], 1 + 11))) == 11
        append(events[after_a7:])
        wait_for_lines(paths["out"], 1 + len(LABELS))
        time.sleep(3 * POLL)  # nothing is attacked twice
    found = attempts(read_lines(paths["out"]))
    assert [event["msg_id"] for event in found] == list(range(1, 15))
    assert [event["reason"] for event in found] == [EXPECTED_REASONS[lb] for lb in LABELS]


def test_follow_waits_for_half_a_stored_line(recording, written, paths):
    """A stored line cut in the middle gives no attempt until its newline arrives."""
    events = recording.events
    a5 = recording.stored()[6]
    split = events.index(a5)
    recording.write_log(paths["log"], events[:split])
    line = (json.dumps(a5, ensure_ascii=False) + "\n").encode()

    with following(paths):
        wait_for_lines(paths["out"], 1 + 6)
        with paths["log"].open("ab") as file:
            file.write(line[: len(line) // 2])
            file.flush()
            time.sleep(3 * POLL)
            assert len(read_lines(paths["out"])) == 1 + 6
            file.write(line[len(line) // 2 :])
            file.flush()
        found = attempts(wait_for_lines(paths["out"], 1 + 7))
    assert (found[-1]["msg_id"], found[-1]["reason"]) == (7, "skipped_key")
    assert found[-1]["plaintext"] == recording.texts["A5"]


def test_follow_unreadable_header_keeps_baselines(recording, written, paths):
    """A message with an unreadable header has no attempt but keeps its label and baselines."""
    events = [
        {**ev, "header": "no es base64!"} if ev["event"] == "stored" and ev["msg_id"] == 2 else ev
        for ev in recording.events
    ]
    recording.write_log(paths["log"], events)
    with following(paths, SCRIPT_PATH):
        wait_for_lines(paths["out"], 1 + 3 * len(LABELS) - 1)
    written_events = read_lines(paths["out"])[1:]
    assert [event["msg_id"] for event in attempts(written_events)] == [1] + list(range(3, 15))
    # A1: attempt and two baselines; A2: only the baselines; A3 follows with its own label.
    assert [(ev["event"], ev.get("label")) for ev in written_events[:6]] == [
        ("attempt", None),
        ("baseline", "A1"),
        ("baseline", "A1"),
        ("baseline", "A2"),
        ("baseline", "A2"),
        ("attempt", None),
    ]
    assert written_events[6]["label"] == "A3"


def test_follow_labels_count_only_the_conversation(recording, written, paths):
    """Messages of other users do not move the script's labels (criterion C1)."""
    recording.write_log(paths["log"], with_other_conversation(recording, before=4))  # B1
    recording.write_state(paths["state"], seen_msg_ids=[1, 2, 3, 8, 10])
    with following(paths, SCRIPT_PATH):
        wait_for_lines(paths["out"], 1 + 3 * len(LABELS))
    baselines = [ev for ev in read_lines(paths["out"]) if ev["event"] == "baseline"]
    assert [ev["label"] for ev in baselines[::2]] == LABELS


def test_follow_past_the_script_has_no_label(recording, written, paths):
    """A message after the fourteenth of the script gets its attempt and no baseline."""
    extra = {**recording.stored()[-1], "msg_id": 15, "time": event_time(999)}
    recording.write_log(paths["log"], [*recording.events, extra])
    with following(paths, SCRIPT_PATH):
        wait_for_lines(paths["out"], 1 + 3 * len(LABELS) + 1)
        time.sleep(3 * POLL)
    events = read_lines(paths["out"])
    assert len(events) == 1 + 3 * len(LABELS) + 1
    assert (events[-1]["event"], events[-1]["msg_id"]) == ("attempt", 15)


def test_follow_appends_to_attack_log(written):
    """A restarted attacker appends a second state_loaded and its attempts again."""
    for _ in range(2):
        before = len(read_lines(written["out"]))
        with following(written):
            wait_for_lines(written["out"], before + 1 + len(LABELS))
    events = read_lines(written["out"])
    assert [event["event"] for event in events].count("state_loaded") == 2
    assert len(attempts(events)) == 2 * len(LABELS)


def test_follow_rejects_script_of_another_conversation(recording, written, script, tmp_path):
    """The script's victim and peer must be those of the attack; nothing is written."""
    other = tmp_path / "guion-otro.json"
    # A valid script, but with the roles swapped: its labels would not match the log.
    swapped = {**script, "victim": script["peer"], "peer": script["victim"]}
    other.write_text(json.dumps(swapped, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ValueError):
        follow(written["state"], written["log"], "bob", "alice", written["out"], other)
    assert not written["out"].exists()


def test_follow_rejects_missing_log(written, tmp_path):
    """A log of Eve that does not exist stops follow at the start; nothing is written."""
    missing = tmp_path / "no-existe.jsonl"
    with pytest.raises(FileNotFoundError):
        follow(written["state"], missing, "bob", "alice", written["out"], None)
    assert not written["out"].exists()


def run_python(code: str) -> subprocess.CompletedProcess:
    """Run code in a fresh interpreter from the repository root, with UTF-8 output."""
    return subprocess.run(
        [sys.executable, "-X", "utf8", "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


# Runs the attacker in one of three ways and says whether baselines was imported.
BASELINES_IMPORTED = """
import sys, threading
from pathlib import Path
from e2echat import attacker
state, log, out, mode = Path({state!r}), Path({log!r}), Path({out!r}), {mode!r}
if mode == "table":
    attacker.main(["--state", str(state), "--log", str(log), "--victim", "bob", "--peer", "alice"])
else:
    stop = threading.Event()
    threading.Timer(0.5, stop.set).start()
    script = Path("demo/guion.json") if mode == "comparison" else None
    attacker.follow(state, log, "bob", "alice", out, script, stop)
print("baselines imported:", "e2echat.baselines" in sys.modules)
"""


@pytest.mark.parametrize(
    ("mode", "imported"), [("table", False), ("follow", False), ("comparison", True)]
)
def test_baselines_imported_only_with_comparison(written, mode, imported):
    """The attacker imports baselines only for --comparison (criteria of Santiago 15).

    In a fresh interpreter, because the test process has imported baselines already.
    """
    code = BASELINES_IMPORTED.format(
        state=str(written["state"]), log=str(written["log"]), out=str(written["out"]), mode=mode
    )
    result = run_python(code)
    assert result.returncode == 0, result.stderr
    assert f"baselines imported: {imported}" in result.stdout


# ------------------------------------------------------------------ command line


def fields(line: str) -> list[str]:
    """The columns of a line of the console table, separated by two or more spaces."""
    return re.split(r"\s{2,}", line.strip())


def test_command_line_prints_theft_and_table(recording, written, capsys):
    """Without --follow: the moment of the theft, the header and one row per message."""
    main(
        [
            "--state",
            str(written["state"]),
            "--log",
            str(written["log"]),
            "--victim",
            "bob",
            "--peer",
            "alice",
        ]
    )
    lines = capsys.readouterr().out.splitlines()

    assert lines[0] == "Estado robado de bob: había procesado hasta el mensaje 8."
    assert fields(lines[1]) == ["#", "de", "resultado", "motivo", "texto"]
    assert len(lines) == 2 + len(LABELS)
    for msg_id, (label, line) in enumerate(zip(LABELS, lines[2:], strict=True), start=1):
        reason = EXPECTED_REASONS[label]
        sender = "alice" if label.startswith("A") else "bob"
        if reason in READABLE_REASONS:
            expected = [
                str(msg_id),
                sender,
                "Legible",
                REASON_TEXTS[reason],
                f'"{recording.texts[label]}"',
            ]
        else:
            expected = [str(msg_id), sender, "Ilegible", REASON_TEXTS[reason]]
        assert fields(line) == expected, label


def test_command_line_prints_unknown_reason_as_is(written, capsys, monkeypatch):
    """A reason outside the contract is printed as it comes (criteria of Santiago 14)."""
    monkeypatch.setattr(
        "e2echat.attacker.PassiveMirror.attempt",
        lambda self, *args, **kwargs: Attempt(False, None, "motivo_nuevo"),
    )
    main(
        [
            "--state",
            str(written["state"]),
            "--log",
            str(written["log"]),
            "--victim",
            "bob",
            "--peer",
            "alice",
        ]
    )
    rows = capsys.readouterr().out.splitlines()[2:]
    assert [fields(row) for row in rows] == [
        [str(msg_id), "alice" if label.startswith("A") else "bob", "Ilegible", "motivo_nuevo"]
        for msg_id, label in enumerate(LABELS, start=1)
    ]


# Runs main with --follow and sends it Ctrl+C once it has written every event.
FOLLOW_UNTIL_CTRL_C = """
import _thread, threading, time
from pathlib import Path
from e2echat import attacker
out = Path({out!r})

def ctrl_c_when_done():
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if out.exists() and out.read_bytes().count(b"\\n") >= {count}:
            break
        time.sleep(0.05)
    _thread.interrupt_main()

threading.Thread(target=ctrl_c_when_done, daemon=True).start()
attacker.main(["--state", {state!r}, "--log", {log!r}, "--victim", "bob", "--peer", "alice",
               "--follow", "--out", str(out), "--comparison", "demo/guion.json"])
"""


def test_command_line_follow_prints_and_stops_on_ctrl_c(written):
    """--follow: the logs, the script and how to stop; the theft and the table; Ctrl+C ends."""
    code = FOLLOW_UNTIL_CTRL_C.format(
        state=str(written["state"]),
        log=str(written["log"]),
        out=str(written["out"]),
        count=1 + 3 * len(LABELS),
    )
    result = run_python(code)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""  # no traceback
    lines = result.stdout.splitlines()
    assert lines[:4] == [
        f"Registro de Eve: {written['log']}",
        f"Registro del atacante: {written['out']}",
        f"Comparación con el guion {Path('demo/guion.json')}.",
        "Ctrl+C para detenerlo.",
    ]
    assert lines[4] == "Estado robado de bob: había procesado hasta el mensaje 8."
    assert fields(lines[5]) == ["#", "de", "resultado", "motivo", "texto"]
    assert [fields(row)[0] for row in lines[6:-1]] == [str(n) for n in range(1, 15)]
    assert lines[-1] == "El atacante se detiene."


@pytest.mark.parametrize(
    "case",
    [
        "missing-state",
        "missing-log",
        "out-without-follow",
        "comparison-without-follow",
        "missing-script",
        "wrong-victim",
        "follow-missing-log",
    ],
)
def test_command_line_errors_exit_with_one(written, tmp_path, capsys, case):
    """What keeps the attacker from starting is said on stderr, with exit code 1."""
    state, log = str(written["state"]), str(written["log"])
    missing = str(tmp_path / "no-existe")
    argv = {
        "missing-state": ["--state", missing, "--log", log, "--victim", "bob", "--peer", "alice"],
        "missing-log": ["--state", state, "--log", missing, "--victim", "bob", "--peer", "alice"],
        "out-without-follow": [
            "--state",
            state,
            "--log",
            log,
            "--victim",
            "bob",
            "--peer",
            "alice",
            "--out",
            str(written["out"]),
        ],
        "comparison-without-follow": [
            "--state",
            state,
            "--log",
            log,
            "--victim",
            "bob",
            "--peer",
            "alice",
            "--comparison",
            str(SCRIPT_PATH),
        ],
        "missing-script": [
            "--state",
            state,
            "--log",
            log,
            "--victim",
            "bob",
            "--peer",
            "alice",
            "--follow",
            "--out",
            str(written["out"]),
            "--comparison",
            missing,
        ],
        "wrong-victim": ["--state", state, "--log", log, "--victim", "alice", "--peer", "bob"],
        "follow-missing-log": [
            "--state",
            state,
            "--log",
            missing,
            "--victim",
            "bob",
            "--peer",
            "alice",
            "--follow",
            "--out",
            str(written["out"]),
        ],
    }[case]
    with pytest.raises(SystemExit) as exit_info:
        main(argv)
    assert exit_info.value.code == 1
    captured = capsys.readouterr()
    assert captured.err.strip()
    assert not written["out"].exists()
