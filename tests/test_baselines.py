"""Tests for the comparison baselines (catalog in section 10 of Juan's plan).

Contract: master plan, section 5.14; expected columns in section 6.9 and in section 8 of
Juan's plan. The known answers were computed with the cryptography library alone, never
with the code under test; the expected tables are written by hand.
"""

import copy
import json
from dataclasses import FrozenInstanceError

import pytest

from e2echat.baselines import (
    ComparisonRow,
    StaticKeySession,
    SymmetricRatchetSession,
    load_script,
    run_comparison,
)
from e2echat.errors import DecryptionError, E2EChatError, EncodingError, TooManySkippedError
from e2echat.ratchet import MAX_SKIP, MAX_SKIPPED_TOTAL

SK = bytes(range(32))  # 00..1f

# StaticKeySession(SK): nonce 60..6b, b"hi Bob", no associated data.
STATIC_BLOB = bytes.fromhex("606162636465666768696a6b6e50b06825b8ee3d24e3a845ab6a3250656277c3ffc3")

# SymmetricRatchetSession(SK): Alice's first two messages and Bob's first one.
SYMMETRIC_A0 = (
    bytes.fromhex("00000000"),
    bytes.fromhex("5bd061a3e8cdc7f214acfdad42501c08ea564f1cb70d"),
)
SYMMETRIC_A1 = (
    bytes.fromhex("00000001"),
    bytes.fromhex("5feed857b09ac459f485a81716e63dd2079c51fbbb"),
)
SYMMETRIC_B0 = (
    bytes.fromhex("00000000"),
    bytes.fromhex("1119801dea02e6c25c3cd145814712e4186c5d318e4ad283"),
)

NONCE_LEN = 12
TAG_LEN = 16

# Section 8 of Juan's plan: (static, symmetric, double) per label of demo/guion.json.
T, F = True, False
EXPECTED_COLUMNS = {
    "A1": (T, F, F),
    "A2": (T, F, F),
    "A3": (T, F, F),
    "B1": (T, F, F),
    "B2": (T, F, F),
    "A4": (T, F, F),
    "A5": (T, T, T),
    "A6": (T, F, F),
    "B3": (T, T, T),
    "B4": (T, T, T),
    "A7": (T, T, T),
    "B5": (T, T, F),
    "A8": (T, T, F),
    "B6": (T, T, F),
}
SCRIPT_LABELS = ["A1", "A2", "A3", "B1", "B2", "A4", "A5", "A6", "B3", "B4", "A7", "B5", "A8", "B6"]


def symmetric_pair(sk: bytes = SK) -> tuple[SymmetricRatchetSession, SymmetricRatchetSession]:
    """Alice's and Bob's symmetric-only sessions over the same SK."""
    return SymmetricRatchetSession(sk, is_alice=True), SymmetricRatchetSession(sk, is_alice=False)


def symmetric_state(session: SymmetricRatchetSession) -> tuple:
    """Everything a symmetric-only session keeps, to check that nothing changed."""
    return (session.CKs, session.CKr, session.Ns, session.Nr, dict(session.skipped))


def columns(rows: list[ComparisonRow]) -> dict[str, tuple[bool, bool, bool]]:
    """The three readable columns of each row, by label."""
    return {row.label: (row.static, row.symmetric, row.double) for row in rows}


def write_script(tmp_path, data) -> object:
    """Write a script file in UTF-8 and return its path."""
    path = tmp_path / "guion.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


# ---------------------------------------------------------------- static key


def test_static_roundtrip():
    """Both sides derive the same key from SK, so each reads what the other encrypts."""
    alice, bob = StaticKeySession(SK), StaticKeySession(SK)
    assert bob.decrypt(alice.encrypt(b"hi Bob")) == b"hi Bob"
    assert alice.decrypt(bob.encrypt(b"hi Alice")) == b"hi Alice"
    assert bob.decrypt(bob.encrypt(b"")) == b""


def test_static_known_answer():
    """The key is HKDF(SK, salt 0^32, "E2EChat_Static", 32) and the data is nonce || AES-GCM."""
    assert StaticKeySession(SK).decrypt(STATIC_BLOB) == b"hi Bob"


def test_static_nonce_is_random():
    """Each encryption takes a fresh 12-byte nonce, so the same text never repeats."""
    session = StaticKeySession(SK)
    first, second = session.encrypt(b"same text"), session.encrypt(b"same text")
    assert len(first) == NONCE_LEN + len(b"same text") + TAG_LEN
    assert first[:NONCE_LEN] != second[:NONCE_LEN]
    assert first != second


def test_static_rejects_tampering():
    """A changed nonce, ciphertext or tag, a short blob or another SK give DecryptionError."""
    session = StaticKeySession(SK)
    for position in (0, NONCE_LEN, len(STATIC_BLOB) - 1):
        tampered = bytearray(STATIC_BLOB)
        tampered[position] ^= 0x01
        with pytest.raises(DecryptionError):
            session.decrypt(bytes(tampered))
    for short in (b"", STATIC_BLOB[:NONCE_LEN], STATIC_BLOB[: NONCE_LEN + TAG_LEN - 1]):
        with pytest.raises(DecryptionError):
            session.decrypt(short)
    with pytest.raises(DecryptionError):
        StaticKeySession(bytes(32)).decrypt(STATIC_BLOB)


def test_static_attempt_reads_everything():
    """A thief of the static key reads the past and the future, and None for garbage."""
    alice, bob = StaticKeySession(SK), StaticKeySession(SK)
    before = alice.encrypt(b"before the theft")
    stolen = bob.copy()
    after = bob.encrypt(b"after the theft")
    assert stolen.attempt(before) == b"before the theft"
    assert stolen.attempt(after) == b"after the theft"
    assert stolen.attempt(b"\x00" * 40) is None
    assert stolen.attempt(b"") is None


# ---------------------------------------------------------------- symmetric ratchet only


def test_symmetric_roundtrip():
    """Each direction has its own chain; interleaved messages all decrypt in order."""
    alice, bob = symmetric_pair()
    for i in range(3):
        header, ciphertext = alice.encrypt(f"a{i}".encode())
        assert bob.decrypt(header, ciphertext) == f"a{i}".encode()
        header, ciphertext = bob.encrypt(f"b{i}".encode())
        assert alice.decrypt(header, ciphertext) == f"b{i}".encode()
    assert (alice.Ns, alice.Nr, bob.Ns, bob.Nr) == (3, 3, 3, 3)


def test_symmetric_known_answer():
    """Chains from HKDF(SK, 0^32, "E2EChat_Symmetric", 64), kdf_ck, seal and u32(n) as AD."""
    alice, bob = symmetric_pair()
    assert alice.encrypt(b"hi Bob") == SYMMETRIC_A0
    assert alice.encrypt(b"again") == SYMMETRIC_A1
    assert bob.encrypt(b"hi Alice") == SYMMETRIC_B0
    assert bob.decrypt(*SYMMETRIC_A0) == b"hi Bob"
    assert alice.decrypt(*SYMMETRIC_B0) == b"hi Alice"


def test_symmetric_header_is_u32_counter():
    """The header is the message number as a 4-byte big-endian counter."""
    alice, _ = symmetric_pair()
    headers = [alice.encrypt(b"x")[0] for _ in range(3)]
    assert headers == [b"\x00\x00\x00\x00", b"\x00\x00\x00\x01", b"\x00\x00\x00\x02"]


def test_symmetric_skipped_key():
    """A message that arrives late decrypts with its stored key, used only once."""
    alice, bob = symmetric_pair()
    sent = [alice.encrypt(f"m{i}".encode()) for i in range(4)]
    assert bob.decrypt(*sent[2]) == b"m2"
    assert sorted(bob.skipped) == [0, 1]
    assert bob.decrypt(*sent[0]) == b"m0"
    assert bob.decrypt(*sent[3]) == b"m3"
    assert bob.decrypt(*sent[1]) == b"m1"
    assert bob.skipped == {}
    with pytest.raises(DecryptionError):
        bob.decrypt(*sent[1])


def test_symmetric_replay_is_rejected():
    """The same message twice fails the second time without changing the state."""
    alice, bob = symmetric_pair()
    message = alice.encrypt(b"once")
    assert bob.decrypt(*message) == b"once"
    before = symmetric_state(bob)
    with pytest.raises(DecryptionError):
        bob.decrypt(*message)
    assert symmetric_state(bob) == before


def test_symmetric_tampering_keeps_state():
    """A tampered message ahead in the chain changes nothing, and the real one decrypts."""
    alice, bob = symmetric_pair()
    sent = [alice.encrypt(f"m{i}".encode()) for i in range(3)]
    before = symmetric_state(bob)
    header, ciphertext = sent[2]
    tampered = bytes([ciphertext[0] ^ 0x01]) + ciphertext[1:]
    with pytest.raises(DecryptionError):
        bob.decrypt(header, tampered)
    with pytest.raises(DecryptionError):
        bob.decrypt(b"\x00\x00\x00\x01", ciphertext)
    assert symmetric_state(bob) == before
    assert bob.decrypt(*sent[2]) == b"m2"


def test_symmetric_bad_header():
    """A header that is not 4 bytes gives EncodingError and changes nothing."""
    alice, bob = symmetric_pair()
    _, ciphertext = alice.encrypt(b"x")
    before = symmetric_state(bob)
    for header in (b"", b"\x00\x00\x00", b"\x00" * 5):
        with pytest.raises(EncodingError):
            bob.decrypt(header, ciphertext)
    assert symmetric_state(bob) == before


def test_symmetric_too_many_skipped():
    """More than MAX_SKIP keys skipped in the chain raise TooManySkippedError; MAX_SKIP is fine."""
    alice, bob = symmetric_pair()
    _, ciphertext = alice.encrypt(b"x")
    before = symmetric_state(bob)
    with pytest.raises(TooManySkippedError):
        bob.decrypt((MAX_SKIP + 1).to_bytes(4, "big"), ciphertext)
    assert symmetric_state(bob) == before

    for _ in range(MAX_SKIP - 1):  # "x" was message 0
        alice.encrypt(b"lost")
    header, ciphertext = alice.encrypt(b"far")
    assert header == MAX_SKIP.to_bytes(4, "big")
    assert bob.decrypt(header, ciphertext) == b"far"
    assert len(bob.skipped) == MAX_SKIP


def test_symmetric_caps_skipped_keys_per_session():
    """Stored skipped keys never pass MAX_SKIPPED_TOTAL, even in jumps of MAX_SKIP or less."""
    alice, bob = symmetric_pair()
    sent = [alice.encrypt(b"m") for _ in range(MAX_SKIPPED_TOTAL + 4)]
    assert bob.decrypt(*sent[MAX_SKIP]) == b"m"  # stores 0 .. MAX_SKIP - 1
    assert bob.decrypt(*sent[MAX_SKIPPED_TOTAL + 1]) == b"m"  # another MAX_SKIP: at the cap
    assert len(bob.skipped) == MAX_SKIPPED_TOTAL
    before = symmetric_state(bob)
    with pytest.raises(TooManySkippedError):
        bob.decrypt(*sent[MAX_SKIPPED_TOTAL + 3])  # one more key would pass the cap
    assert symmetric_state(bob) == before


def test_symmetric_attempt_past_and_future():
    """A thief of the state reads only skipped keys from the past, and the whole future."""
    alice, bob = symmetric_pair()
    a0, a1, a2 = (alice.encrypt(f"a{i}".encode()) for i in range(3))
    b0 = bob.encrypt(b"b0")
    bob.decrypt(*a0)
    bob.decrypt(*a2)  # a1 stays skipped
    alice.decrypt(*b0)

    stolen = bob.copy()
    before = symmetric_state(stolen)
    b1 = bob.encrypt(b"b1")
    a3 = alice.encrypt(b"a3")

    assert stolen.attempt(*a0, sent_by_owner=False) is None
    assert stolen.attempt(*a2, sent_by_owner=False) is None
    assert stolen.attempt(*b0, sent_by_owner=True) is None
    assert stolen.attempt(*a1, sent_by_owner=False) == b"a1"
    assert stolen.attempt(*b1, sent_by_owner=True) == b"b1"
    assert stolen.attempt(*a3, sent_by_owner=False) == b"a3"
    assert stolen.attempt(*b1, sent_by_owner=False) is None  # wrong direction
    assert stolen.attempt(b"\x00", b"garbage", sent_by_owner=True) is None
    assert symmetric_state(stolen) == before
    assert bob.decrypt(*a1) == b"a1"  # the victim is not affected either


def test_symmetric_attempt_caps_sending_chain():
    """The thief follows the stolen sending chain at most MAX_SKIP messages ahead."""
    _, bob = symmetric_pair()
    stolen = bob.copy()
    sent = [bob.encrypt(f"b{i}".encode()) for i in range(MAX_SKIP + 2)]
    assert stolen.attempt(*sent[MAX_SKIP], sent_by_owner=True) == f"b{MAX_SKIP}".encode()
    assert stolen.attempt(*sent[MAX_SKIP + 1], sent_by_owner=True) is None
    assert stolen.attempt(*sent[0], sent_by_owner=True) == b"b0"  # nothing was consumed


def test_errors_are_e2echat_errors():
    """Every error the baselines raise is an E2EChatError, as the core rule asks (5.10)."""
    for error in (DecryptionError, EncodingError, TooManySkippedError):
        assert issubclass(error, E2EChatError)


# ---------------------------------------------------------------- script and comparison


def test_comparison_row_is_frozen():
    """ComparisonRow is a frozen dataclass with the fields of 5.14."""
    row = ComparisonRow(label="A1", after_theft=False, static=True, symmetric=False, double=False)
    with pytest.raises(FrozenInstanceError):
        row.double = True  # type: ignore[misc]


def test_load_script(script):
    """The demo script: 14 messages, unique labels, A5 dropped and the theft after A6."""
    assert (script["victim"], script["peer"]) == ("bob", "alice")
    assert [message["label"] for message in script["messages"]] == SCRIPT_LABELS
    assert script["drop"] == ["A5"]
    assert script["steal_after"] == "A6"
    assert script["messages"][7]["text"] == "¿Te llegó todo?"


def test_load_script_reads_utf8(tmp_path, script):
    """A script written in UTF-8 is read back unchanged."""
    assert load_script(write_script(tmp_path, script)) == script


def _duplicate_label(data):
    data["messages"][1]["label"] = "A1"


def _unknown_drop(data):
    data["drop"] = ["A9"]


def _drop_not_a_list(data):
    data["drop"] = "A5"


def _drop_is_an_object(data):
    data["drop"] = {"A5": True}


def _unknown_steal_after(data):
    data["steal_after"] = "Z1"


def _third_sender(data):
    data["messages"][0]["from"] = "carol"


def _missing_text(data):
    del data["messages"][0]["text"]


def _missing_steal_after(data):
    del data["steal_after"]


def _victim_is_peer(data):
    data["peer"] = "bob"
    for message in data["messages"]:
        message["from"] = "bob"


def _no_messages(data):
    data["messages"] = []


@pytest.mark.parametrize(
    "spoil",
    [
        _duplicate_label,
        _unknown_drop,
        _drop_not_a_list,
        _drop_is_an_object,
        _unknown_steal_after,
        _third_sender,
        _missing_text,
        _missing_steal_after,
        _victim_is_peer,
        _no_messages,
    ],
)
def test_load_script_rejects_invalid(tmp_path, script, spoil):
    """An invalid script raises ValueError."""
    data = copy.deepcopy(script)
    spoil(data)
    with pytest.raises(ValueError):
        load_script(write_script(tmp_path, data))


def test_load_script_rejects_bad_json(tmp_path):
    """A file that is not JSON, or not a JSON object, raises ValueError."""
    path = tmp_path / "guion.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_script(path)
    for not_an_object in ("[]", "5", '"guion"', "null"):
        path.write_text(not_an_object, encoding="utf-8")
        with pytest.raises(ValueError):
            load_script(path)


def test_run_comparison_matches_table(script):
    """The demo script gives the three columns of section 6.9 of the master plan."""
    rows = run_comparison(script)
    assert [row.label for row in rows] == SCRIPT_LABELS
    assert columns(rows) == EXPECTED_COLUMNS


def test_run_comparison_after_theft(script):
    """after_theft is false up to steal_after (A6) and true from the next message on."""
    rows = run_comparison(script)
    assert [row.after_theft for row in rows] == [False] * 8 + [True] * 6


def test_run_comparison_without_drop(script):
    """If A5 is delivered, its key is deleted before the theft: only the static key reads it."""
    data = copy.deepcopy(script)
    data["drop"] = []
    assert columns(run_comparison(data)) == {**EXPECTED_COLUMNS, "A5": (T, F, F)}


def test_run_comparison_victim_sends_first():
    """The first sender starts the session, even when it is the victim."""
    data = {
        "victim": "bob",
        "peer": "alice",
        "drop": [],
        "steal_after": "B1",
        "messages": [
            {"label": "B1", "from": "bob", "text": "first"},
            {"label": "A1", "from": "alice", "text": "reply"},
            {"label": "B2", "from": "bob", "text": "healed"},
        ],
    }
    assert columns(run_comparison(data)) == {
        "B1": (T, F, F),
        "A1": (T, T, T),
        "B2": (T, T, F),
    }


def test_run_comparison_rejects_invalid_script(script):
    """run_comparison checks the script as load_script does: ValueError, not KeyError."""
    data = copy.deepcopy(script)
    data["steal_after"] = "Z1"
    with pytest.raises(ValueError):
        run_comparison(data)
    del data["steal_after"]
    with pytest.raises(ValueError):
        run_comparison(data)


def test_run_comparison_leaves_script_unchanged(script):
    """run_comparison only reads the script."""
    before = copy.deepcopy(script)
    run_comparison(script)
    assert script == before
