"""Tests for the attacker's passive mirror (catalog in section 10 of Juan's plan).

Contract: master plan, section 5.13; reasons in section 5.9; expected table in section 6.9
and in section 7 of Juan's plan. Every scenario is played with two real DoubleRatchets:
Alice is the peer, Bob is the victim whose state Eve steals. The expected reasons are
written by hand, never computed with the code under test.
"""

import json
import random
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from e2echat.envelope import Header
from e2echat.mirror import REASONS, Attempt, PassiveMirror
from e2echat.primitives import public_bytes
from e2echat.ratchet import MAX_SKIP, MAX_SKIPPED_TOTAL, DoubleRatchet

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "demo" / "guion.json"
AD = b"AD for the mirror tests"


def steal(victim):
    """A copy of the victim's ratchet, as Eve gets it from the stolen state file."""
    return DoubleRatchet.from_dict(victim.to_dict())


def mirror_of(victim):
    """A mirror over a stolen copy of the victim's ratchet."""
    return PassiveMirror(steal(victim), AD)


def send(sender, text: bytes) -> tuple[Header, bytes]:
    """Encrypt text with the shared AD."""
    return sender.encrypt(text, AD)


def deliver(receiver, message: tuple[Header, bytes]) -> bytes:
    """Decrypt a message with the shared AD."""
    return receiver.decrypt(*message, AD)


def assert_read(attempt, plaintext: bytes, reason: str) -> None:
    """Eve read the message, with the given reason."""
    assert (attempt.readable, attempt.plaintext, attempt.reason) == (True, plaintext, reason)


def assert_unread(attempt, reason: str) -> None:
    """Eve could not read the message, for the given reason."""
    assert (attempt.readable, attempt.plaintext, attempt.reason) == (False, None, reason)


# ------------------------------------------------------------------ the constant


def test_reasons_constant():
    """REASONS has the six values of section 5.9, in the contract's order."""
    assert REASONS == (
        "skipped_key",
        "sending_chain",
        "receiving_chain",
        "stolen_ratchet_key",
        "deleted_key",
        "new_ratchet_key",
    )


def test_attempt_is_frozen():
    """Attempt is a frozen dataclass with readable, plaintext and reason."""
    attempt = Attempt(readable=True, plaintext=b"x", reason="skipped_key")
    assert (attempt.readable, attempt.plaintext, attempt.reason) == (True, b"x", "skipped_key")
    with pytest.raises(FrozenInstanceError):
        attempt.readable = False


# ------------------------------------------------------------- one test per reason


def test_skipped_key(ratchet_pair):
    """A message lost before the theft is read with the key Bob stored: skipped_key."""
    alice, bob = ratchet_pair
    a0, a1, a2 = (send(alice, text) for text in (b"a0", b"a1", b"a2"))
    deliver(bob, a0)
    deliver(bob, a2)  # a1 is lost: Bob stores its key
    mirror = mirror_of(bob)
    assert_read(mirror.attempt(*a1, sent_by_victim=False, after_theft=False), b"a1", "skipped_key")


def test_receiving_chain(ratchet_pair):
    """A message of Alice on Bob's current receiving chain, after the theft: receiving_chain."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    a1 = send(alice, b"a1")
    assert_read(
        mirror.attempt(*a1, sent_by_victim=False, after_theft=True), b"a1", "receiving_chain"
    )


def test_sending_chain(ratchet_pair):
    """Bob's messages on the stolen sending chain: sending_chain."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    b0, b1 = send(bob, b"b0"), send(bob, b"b1")
    assert_read(mirror.attempt(*b0, sent_by_victim=True, after_theft=True), b"b0", "sending_chain")
    assert_read(mirror.attempt(*b1, sent_by_victim=True, after_theft=True), b"b1", "sending_chain")


def test_stolen_ratchet_key(ratchet_pair):
    """Alice's reply to Bob's stolen ratchet key: stolen_ratchet_key."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    deliver(alice, send(bob, b"b0"))
    a1 = send(alice, b"a1")
    assert_read(
        mirror.attempt(*a1, sent_by_victim=False, after_theft=True), b"a1", "stolen_ratchet_key"
    )


def test_deleted_key(ratchet_pair):
    """Messages Bob processed or sent before the theft, keys deleted: deleted_key."""
    alice, bob = ratchet_pair
    a0 = send(alice, b"a0")
    deliver(bob, a0)
    b0 = send(bob, b"b0")
    deliver(alice, b0)
    deliver(bob, send(alice, b"a1"))  # Bob's DH step: the chain of b0 is gone
    mirror = mirror_of(bob)
    assert_unread(mirror.attempt(*a0, sent_by_victim=False, after_theft=False), "deleted_key")
    assert_unread(mirror.attempt(*b0, sent_by_victim=True, after_theft=False), "deleted_key")


def test_new_ratchet_key(ratchet_pair):
    """After Bob's fresh pair, his messages and Alice's replies: new_ratchet_key."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    b0 = send(bob, b"b0")
    deliver(alice, b0)
    a1 = send(alice, b"a1")
    deliver(bob, a1)  # Bob generates a pair Eve never saw
    b1 = send(bob, b"b1")
    deliver(alice, b1)
    a2 = send(alice, b"a2")
    # Eve sees everything in order, as the attacker feeds the log.
    assert_read(mirror.attempt(*b0, sent_by_victim=True, after_theft=True), b"b0", "sending_chain")
    assert_read(
        mirror.attempt(*a1, sent_by_victim=False, after_theft=True), b"a1", "stolen_ratchet_key"
    )
    assert_unread(mirror.attempt(*b1, sent_by_victim=True, after_theft=True), "new_ratchet_key")
    assert_unread(mirror.attempt(*a2, sent_by_victim=False, after_theft=True), "new_ratchet_key")


# -------------------------------------------------------------- non-interference


def test_does_not_modify_stolen_state(ratchet_pair):
    """The stolen ratchet's to_dict() is the same after attempts of every reason."""
    alice, bob = ratchet_pair
    a0, a1, a2 = (send(alice, text) for text in (b"a0", b"a1", b"a2"))
    deliver(bob, a0)
    deliver(bob, a2)
    stolen = steal(bob)
    before = stolen.to_dict()
    mirror = PassiveMirror(stolen, AD)
    a3 = send(alice, b"a3")
    b0 = send(bob, b"b0")
    deliver(alice, b0)
    a4 = send(alice, b"a4")
    deliver(bob, a4)
    b1 = send(bob, b"b1")
    attempts = [
        (a0, False, False),  # deleted_key
        (a1, False, False),  # skipped_key
        (a3, False, True),  # receiving_chain
        (b0, True, True),  # sending_chain
        (a4, False, True),  # stolen_ratchet_key
        (b1, True, True),  # new_ratchet_key
    ]
    reasons = [mirror.attempt(*m, sent_by_victim=v, after_theft=t).reason for m, v, t in attempts]
    assert reasons == [
        "deleted_key",
        "skipped_key",
        "receiving_chain",
        "sending_chain",
        "stolen_ratchet_key",
        "new_ratchet_key",
    ]
    assert stolen.to_dict() == before


def test_does_not_affect_the_victim(ratchet_pair):
    """While Eve reads, Alice and Bob keep talking as if she were not there."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    b0 = send(bob, b"b0")
    assert mirror.attempt(*b0, sent_by_victim=True, after_theft=True).readable
    assert deliver(alice, b0) == b"b0"
    a1 = send(alice, b"a1")
    assert mirror.attempt(*a1, sent_by_victim=False, after_theft=True).readable
    assert deliver(bob, a1) == b"a1"


# -------------------------------------------------------------- the victim's sends


def test_sending_chain_out_of_order(ratchet_pair):
    """Bob's messages read in any order: the mirror keeps the sending keys it skipped."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    b0, b1, b2 = (send(bob, text) for text in (b"b0", b"b1", b"b2"))
    for message, text in ((b2, b"b2"), (b0, b"b0"), (b1, b"b1")):
        attempt = mirror.attempt(*message, sent_by_victim=True, after_theft=True)
        assert_read(attempt, text, "sending_chain")


def test_sending_chain_key_is_used_once(ratchet_pair):
    """A message of Bob tried twice is read once: its key is gone, as in the client."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    b0, b1 = send(bob, b"b0"), send(bob, b"b1")
    assert mirror.attempt(*b1, sent_by_victim=True, after_theft=True).readable  # b0 skipped
    for message in (b0, b1):
        assert mirror.attempt(*message, sent_by_victim=True, after_theft=True).readable is (
            message is b0
        )
        assert_unread(
            mirror.attempt(*message, sent_by_victim=True, after_theft=True), "new_ratchet_key"
        )


def test_sending_chain_with_messages_sent_before_the_theft(ratchet_pair):
    """The stolen sending chain starts at Bob's Ns: an earlier message of it is deleted."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    b0 = send(bob, b"b0")  # sent before the theft: its key is gone
    mirror = mirror_of(bob)
    b1 = send(bob, b"b1")
    assert_unread(mirror.attempt(*b0, sent_by_victim=True, after_theft=False), "deleted_key")
    assert_read(mirror.attempt(*b1, sent_by_victim=True, after_theft=True), b"b1", "sending_chain")


def test_sending_chain_caps_skipped_keys(ratchet_pair):
    """Bob's message past MAX_SKIP skipped keys is unreadable, and nothing is stored."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    b0 = send(bob, b"b0")
    for _ in range(MAX_SKIP):
        send(bob, b"never recorded")
    far = send(bob, b"far")
    assert far[0].n == MAX_SKIP + 1
    assert_unread(mirror.attempt(*far, sent_by_victim=True, after_theft=True), "new_ratchet_key")
    assert_read(mirror.attempt(*b0, sent_by_victim=True, after_theft=True), b"b0", "sending_chain")


def test_sending_chain_caps_skipped_keys_per_session(ratchet_pair):
    """The mirror stores at most MAX_SKIPPED_TOTAL skipped sending keys, like the ratchet."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    readable = []
    for _ in range(MAX_SKIPPED_TOTAL // MAX_SKIP + 1):
        for _ in range(MAX_SKIP):
            send(bob, b"never recorded")
        message = send(bob, b"after a gap")
        readable.append(mirror.attempt(*message, sent_by_victim=True, after_theft=True).readable)
    assert readable == [True, True, False]  # 1000, 2000, then 3000 keys stored: too many


def test_sending_chain_at_max_skip_is_read(ratchet_pair):
    """Exactly MAX_SKIP sending keys skipped is still within the cap."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    for _ in range(MAX_SKIP):
        send(bob, b"never recorded")
    last = send(bob, b"last")
    assert last[0].n == MAX_SKIP
    assert_read(
        mirror.attempt(*last, sent_by_victim=True, after_theft=True), b"last", "sending_chain"
    )


def test_victim_without_sending_chain(ratchet_pair):
    """Stolen before Bob could send: a message claiming his key is unreadable, no exception."""
    _, bob = ratchet_pair
    mirror = mirror_of(bob)  # init_bob: no sending chain yet
    header = Header(public_bytes(bob.DHs), 0, 0)
    assert_unread(
        mirror.attempt(header, bytes(40), sent_by_victim=True, after_theft=True), "new_ratchet_key"
    )


# -------------------------------------------------------- failures leave no trace


def test_tampered_received_message_keeps_mirror_state(ratchet_pair):
    """A tampered message to Bob is unreadable, and the genuine one is still read after it."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    header, ciphertext = send(alice, b"a1")
    tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
    assert_unread(
        mirror.attempt(header, tampered, sent_by_victim=False, after_theft=True), "new_ratchet_key"
    )
    assert_read(
        mirror.attempt(header, ciphertext, sent_by_victim=False, after_theft=True),
        b"a1",
        "receiving_chain",
    )


def test_tampered_sent_message_keeps_mirror_state(ratchet_pair):
    """Tampered messages of Bob are unreadable, and the genuine ones are still read after."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    b0, b1, b2 = (send(bob, text) for text in (b"b0", b"b1", b"b2"))
    assert mirror.attempt(*b1, sent_by_victim=True, after_theft=True).readable  # b0 skipped
    for (header, ciphertext), text in ((b0, b"b0"), (b2, b"b2")):  # a skipped key, a new one
        tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        assert_unread(
            mirror.attempt(header, tampered, sent_by_victim=True, after_theft=True),
            "new_ratchet_key",
        )
        assert_read(
            mirror.attempt(header, ciphertext, sent_by_victim=True, after_theft=True),
            text,
            "sending_chain",
        )


def test_garbage_is_unreadable_without_exception(ratchet_pair):
    """Headers Eve never validated (criterion C3) give an unreadable attempt, not an error."""
    alice, bob = ratchet_pair
    deliver(bob, send(alice, b"a0"))
    mirror = mirror_of(bob)
    rng = random.Random(10)
    for after_theft, reason in ((False, "deleted_key"), (True, "new_ratchet_key")):
        for sent_by_victim in (False, True):
            header = Header(rng.randbytes(32), rng.randrange(2**32), rng.randrange(2**32))
            attempt = mirror.attempt(
                header, rng.randbytes(30), sent_by_victim=sent_by_victim, after_theft=after_theft
            )
            assert_unread(attempt, reason)
    zero_key = Header(bytes(32), 0, 0)  # small-order point: dh refuses it
    assert_unread(
        mirror.attempt(zero_key, bytes(30), sent_by_victim=False, after_theft=True),
        "new_ratchet_key",
    )


# --------------------------------------------------------------- the demo script

# Expected reasons for demo/guion.json (section 7 of Juan's plan), written by hand.
SCRIPT_REASONS = {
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


def test_demo_script_reasons(ratchet_pair):
    """The whole demo script, A5 lost and Bob stolen after A6, gives the table of 6.9."""
    script = json.loads(SCRIPT_PATH.read_text(encoding="utf-8"))
    assert (script["victim"], script["peer"]) == ("bob", "alice")
    alice, bob = ratchet_pair
    parties = {"alice": alice, "bob": bob}
    recorded = []  # (label, sender, header, ciphertext, after_theft), as Eve's log has it
    stolen = None
    for message in script["messages"]:
        sender = message["from"]
        receiver = "bob" if sender == "alice" else "alice"
        header, ciphertext = parties[sender].encrypt(message["text"].encode(), AD)
        recorded.append((message["label"], sender, header, ciphertext, stolen is not None))
        if message["label"] not in script["drop"]:
            parties[receiver].decrypt(header, ciphertext, AD)
        if message["label"] == script["steal_after"]:
            stolen = steal(bob)
    assert stolen is not None

    mirror = PassiveMirror(stolen, AD)
    texts = {message["label"]: message["text"].encode() for message in script["messages"]}
    reasons = {}
    for label, sender, header, ciphertext, after_theft in recorded:
        attempt = mirror.attempt(
            header, ciphertext, sent_by_victim=sender == "bob", after_theft=after_theft
        )
        reasons[label] = attempt.reason
        assert attempt.readable == (attempt.plaintext is not None)
        if attempt.readable:
            assert attempt.plaintext == texts[label]
    assert reasons == SCRIPT_REASONS
