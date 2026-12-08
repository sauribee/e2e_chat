"""Security properties of the whole core (catalog in section 10 of Juan's plan).

Master plan, section 7.4: forward secrecy, post-compromise security, the comparison,
integrity, replay, the signed prekey, the bundle without a one-time prekey and the
intermediary. The expected tables are written by hand (section 6.9 of the master plan and
section 7 of Juan's plan); the message keys looked for in the state are derived here with
HMAC from the chain key, as section 6.3 defines them, not with the ratchet.
"""

import base64
import binascii
import dataclasses
import json
from typing import Any

import pytest

from e2echat.baselines import run_comparison
from e2echat.envelope import HEADER_LEN, Header, concat, open_sealed
from e2echat.errors import (
    DecryptionError,
    E2EChatError,
    SignatureError,
    TooManySkippedError,
    UnknownPreKeyError,
)
from e2echat.fingerprint import safety_number
from e2echat.keys import IdentityKeyPair, PreKeyStore
from e2echat.mirror import PassiveMirror
from e2echat.mitm import FakeIdentity
from e2echat.primitives import generate_dh, hmac_sha256, public_bytes
from e2echat.ratchet import DoubleRatchet
from e2echat.session import Session, WireMessage

AD = b"AD for the security tests"
MESSAGE_KEY_BYTE = b"\x01"  # MK = HMAC(CK, 0x01), section 6.3 of the master plan


def state_bytes(state: dict[str, Any]) -> bytes:
    """Every byte the serialized state holds: its JSON text and each base64 field decoded."""
    parts = [json.dumps(state).encode()]

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str):
            try:
                parts.append(base64.b64decode(value, validate=True))
            except binascii.Error:
                pass

    walk(state)
    return b"\x00".join(parts)


def steal(ratchet: DoubleRatchet) -> DoubleRatchet:
    """A copy of a ratchet through its serialized state, as Eve takes it."""
    return DoubleRatchet.from_dict(json.loads(json.dumps(ratchet.to_dict())))


def sending_chain_key(ratchet: DoubleRatchet) -> bytes:
    """The current sending chain key, read from the serialized state."""
    return base64.b64decode(ratchet.to_dict()["CKs"])


# ------------------------------------------------------------- forward secrecy


def test_forward_secrecy_keys_not_in_state(ratchet_pair):
    """After a message is decrypted, neither its key nor its chain key is left in any state."""
    alice, bob = ratchet_pair
    parties = {"alice": (alice, bob), "bob": (bob, alice)}
    turns = [("alice", 3), ("bob", 2), ("alice", 2), ("bob", 1), ("alice", 1)]
    for name, count in turns:
        sender, receiver = parties[name]
        for number in range(count):
            text = f"{name} {number}".encode()
            chain_key = sending_chain_key(sender)
            message_key = hmac_sha256(chain_key, MESSAGE_KEY_BYTE)
            header, ciphertext = sender.encrypt(text, AD)
            # The key looked for is the one that opens the message: the search is not vacuous.
            assert open_sealed(message_key, ciphertext, concat(AD, header)) == text
            assert receiver.decrypt(header, ciphertext, AD) == text

            for party in (sender, receiver):
                blob = state_bytes(party.to_dict())
                assert message_key not in blob
                assert chain_key not in blob
            with pytest.raises(DecryptionError):
                steal(receiver).decrypt(header, ciphertext, AD)
            received = PassiveMirror(steal(receiver), AD).attempt(
                header, ciphertext, sent_by_victim=False, after_theft=False
            )
            sent = PassiveMirror(steal(sender), AD).attempt(
                header, ciphertext, sent_by_victim=True, after_theft=False
            )
            assert (received.readable, received.reason) == (False, "deleted_key")
            assert (sent.readable, sent.reason) == (False, "deleted_key")


def test_skipped_key_is_the_only_exception(ratchet_pair):
    """A lost message's key stays in the state until it arrives, and then it is gone."""
    alice, bob = ratchet_pair
    bob.decrypt(*alice.encrypt(b"delivered first", AD), AD)
    lost_key = hmac_sha256(sending_chain_key(alice), MESSAGE_KEY_BYTE)
    lost = alice.encrypt(b"lost for a while", AD)
    bob.decrypt(*alice.encrypt(b"delivered after", AD), AD)

    assert lost_key in state_bytes(bob.to_dict())
    attempt = PassiveMirror(steal(bob), AD).attempt(*lost, sent_by_victim=False, after_theft=False)
    assert (attempt.readable, attempt.plaintext, attempt.reason) == (
        True,
        b"lost for a while",
        "skipped_key",
    )

    assert bob.decrypt(*lost, AD) == b"lost for a while"
    assert lost_key not in state_bytes(bob.to_dict())
    attempt = PassiveMirror(steal(bob), AD).attempt(*lost, sent_by_victim=False, after_theft=False)
    assert (attempt.readable, attempt.reason) == (False, "deleted_key")


# ------------------------------------------------------ post-compromise security

# Section 7 of Juan's plan: why Eve reads, or does not read, each message of demo/guion.json
# with Bob's state stolen after A6. Written by hand.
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


def bob_receives(
    session: Session | None, identity: IdentityKeyPair, store: PreKeyStore, message: WireMessage
) -> tuple[Session, bytes]:
    """The client's rule of section 5.6: accept a new initial header, decrypt otherwise."""
    if session is None or (
        message.initial is not None and not session.matches_initial(message.initial)
    ):
        return Session.accept(identity, store, message)
    return session, session.decrypt(message)


def test_post_compromise_reasons(script, alice_identity, bob_identity, bob_store, bob_bundle):
    """The demo script with two Sessions, Bob stolen after A6: the reason of each message."""
    assert (script["victim"], script["peer"]) == ("bob", "alice")
    alice = Session.start(alice_identity, bob_bundle)
    bob: Session | None = None
    recorded = []  # (label, sender, message as logged by Eve, after_theft)
    stolen = None
    for line in script["messages"]:
        label, sender, text = line["label"], line["from"], line["text"].encode()
        session = alice if sender == "alice" else bob
        assert session is not None, "Bob never writes before Alice in the script"
        logged = session.encrypt(text).to_dict()
        recorded.append((label, sender, logged, stolen is not None))
        if label not in script["drop"]:
            message = WireMessage.from_dict(logged)
            if sender == "alice":
                bob, plaintext = bob_receives(bob, bob_identity, bob_store, message)
            else:
                plaintext = alice.decrypt(message)
            assert plaintext == text
        if label == script["steal_after"]:
            assert bob is not None
            stolen = Session.from_dict(json.loads(json.dumps(bob.to_dict())))
    assert stolen is not None

    mirror = PassiveMirror(stolen.ratchet, stolen.ad)
    texts = {line["label"]: line["text"].encode() for line in script["messages"]}
    reasons = {}
    for label, sender, logged, after_theft in recorded:
        message = WireMessage.from_dict(logged)
        attempt = mirror.attempt(
            message.header,
            message.ciphertext,
            sent_by_victim=sender == "bob",
            after_theft=after_theft,
        )
        reasons[label] = attempt.reason
        assert attempt.readable == (attempt.reason in READABLE_REASONS)
        assert attempt.plaintext == (texts[label] if attempt.readable else None)
    assert reasons == EXPECTED_REASONS


# ------------------------------------------------------------------ comparison

# Section 6.9 of the master plan, one letter per message in the order of demo/guion.json:
#                A1 A2 A3 B1 B2 A4 A5 A6 B3 B4 A7 B5 A8 B6
SCRIPT_ORDER = "A1 A2 A3 B1 B2 A4 A5 A6 B3 B4 A7 B5 A8 B6".split()
STATIC_COLUMN = "T  T  T  T  T  T  T  T  T  T  T  T  T  T".split()
SYMMETRIC_COLUMN = "F  F  F  F  F  F  T  F  T  T  T  T  T  T".split()
DOUBLE_COLUMN = "F  F  F  F  F  F  T  F  T  T  T  F  F  F".split()


def test_comparison_columns(script):
    """run_comparison gives the three columns of section 6.9: past and future, per design."""
    rows = run_comparison(script)
    assert [row.label for row in rows] == SCRIPT_ORDER

    def column(values: list[bool]) -> list[str]:
        return ["T" if value else "F" for value in values]

    assert column([row.static for row in rows]) == STATIC_COLUMN
    assert column([row.symmetric for row in rows]) == SYMMETRIC_COLUMN
    assert column([row.double for row in rows]) == DOUBLE_COLUMN


# ------------------------------------------------------------------ integrity

PATHS = ["current_chain", "new_chain", "skipped"]


def received_case(path: str, session_pair) -> tuple[Session, WireMessage, bytes]:
    """(receiver, message, plaintext) where the message takes the given decryption path."""
    alice, bob = session_pair
    if path == "current_chain":
        return bob, alice.encrypt(b"same chain as the first"), b"same chain as the first"
    if path == "new_chain":
        return alice, bob.encrypt(b"Bob's first reply"), b"Bob's first reply"
    lost = alice.encrypt(b"lost for a while")
    assert bob.decrypt(alice.encrypt(b"overtakes it")) == b"overtakes it"
    return bob, lost, b"lost for a while"


def with_header(message: WireMessage, header_bytes: bytes) -> WireMessage:
    """The message with its header replaced."""
    return WireMessage(message.initial, Header.from_bytes(header_bytes), message.ciphertext)


def with_ciphertext(message: WireMessage, ciphertext: bytes) -> WireMessage:
    """The message with its ciphertext replaced."""
    return WireMessage(message.initial, message.header, ciphertext)


@pytest.mark.parametrize("path", PATHS)
def test_header_tampering_each_byte(path, session_pair):
    """Changing any of the 40 header bytes makes decryption fail and leaves the state as it was."""
    receiver, message, plaintext = received_case(path, session_pair)
    header = message.header.to_bytes()
    assert len(header) == HEADER_LEN == 40
    before = receiver.to_dict()
    for position in range(40):
        for flip in (0x01, 0x80):
            changed = bytearray(header)
            changed[position] ^= flip
            with pytest.raises((DecryptionError, TooManySkippedError)):
                receiver.decrypt(with_header(message, bytes(changed)))
            assert receiver.to_dict() == before, (position, flip)
    assert receiver.decrypt(message) == plaintext


@pytest.mark.parametrize("path", PATHS)
def test_ciphertext_tampering(path, session_pair):
    """A changed, cut or lengthened ciphertext fails and leaves the state as it was."""
    receiver, message, plaintext = received_case(path, session_pair)
    ciphertext = message.ciphertext
    assert len(ciphertext) == len(plaintext) + 16
    spoiled = []
    for position in range(len(ciphertext)):
        changed = bytearray(ciphertext)
        changed[position] ^= 0x01
        spoiled.append(bytes(changed))
    spoiled += [ciphertext[:-1], ciphertext + b"\x00", ciphertext[:16], b""]
    before = receiver.to_dict()
    for bad in spoiled:
        with pytest.raises(DecryptionError):
            receiver.decrypt(with_ciphertext(message, bad))
        assert receiver.to_dict() == before
    assert receiver.decrypt(message) == plaintext


def test_message_bound_to_associated_data(ratchet_pair):
    """A message cannot be moved to a conversation with other identities: other AD, it fails."""
    alice, bob = ratchet_pair
    header, ciphertext = alice.encrypt(b"for this conversation only", AD)
    before = bob.to_dict()
    with pytest.raises(DecryptionError):
        bob.decrypt(header, ciphertext, b"AD of another pair of identities")
    assert bob.to_dict() == before
    assert bob.decrypt(header, ciphertext, AD) == b"for this conversation only"


# ------------------------------------------------------------------ replay


def test_replay_message_and_initial(alice_identity, bob_identity, bob_store, bob_bundle):
    """The same message twice, and the same first message twice: the second time fails."""
    alice = Session.start(alice_identity, bob_bundle)
    first = alice.encrypt(b"first, with the initial header")
    bob, plaintext = Session.accept(bob_identity, bob_store, first)
    assert plaintext == b"first, with the initial header"

    # The first message again, with accept: its one-time prekey is gone.
    prekeys_before = bob_store.to_dict()
    with pytest.raises(UnknownPreKeyError):
        Session.accept(bob_identity, bob_store, first)
    assert bob_store.to_dict() == prekeys_before

    # The first message again, as the client handles it: its session exists, decrypt fails.
    assert first.initial is not None and bob.matches_initial(first.initial)
    state_before = bob.to_dict()
    with pytest.raises(DecryptionError):
        bob.decrypt(first)
    assert bob.to_dict() == state_before

    # A later message twice.
    second = alice.encrypt(b"second")
    assert bob.decrypt(second) == b"second"
    state_before = bob.to_dict()
    with pytest.raises(DecryptionError):
        bob.decrypt(second)
    assert bob.to_dict() == state_before
    assert bob.decrypt(alice.encrypt(b"third")) == b"third"


# ------------------------------------------------------------------ the bundle


def eve_signed_prekey(bundle):
    """Bob's bundle with a signed prekey that Eve made and signed with her own identity."""
    eve_store = PreKeyStore()
    _, public, signature = eve_store.new_signed_prekey(IdentityKeyPair.generate())
    return dataclasses.replace(bundle, signed_prekey=public, signed_prekey_signature=signature)


def swapped_signed_prekey(bundle):
    """Bob's bundle with another signed prekey and Bob's old signature."""
    return dataclasses.replace(bundle, signed_prekey=public_bytes(generate_dh()))


def changed_signature(bundle):
    """Bob's bundle with one byte of the prekey signature changed."""
    signature = bytearray(bundle.signed_prekey_signature)
    signature[0] ^= 0x01
    return dataclasses.replace(bundle, signed_prekey_signature=bytes(signature))


@pytest.mark.parametrize(
    "spoil", [swapped_signed_prekey, eve_signed_prekey, changed_signature], ids=lambda f: f.__name__
)
def test_swapped_signed_prekey_aborts(spoil, alice_identity, bob_bundle):
    """A signed prekey that Bob's identity did not sign aborts Session.start."""
    with pytest.raises(SignatureError):
        Session.start(alice_identity, spoil(bob_bundle))


def test_bundle_without_one_time_prekey(alice_identity, bob_identity, bob_store, bob_bundle_no_opk):
    """Without a one-time prekey the session is set up with three DH and works both ways."""
    alice = Session.start(alice_identity, bob_bundle_no_opk)
    first = alice.encrypt(b"three DH only")
    assert first.initial is not None and first.initial.one_time_prekey_id is None
    bob, plaintext = Session.accept(bob_identity, bob_store, first)
    assert plaintext == b"three DH only"
    assert bob_store.one_time_prekey_count() == 5  # none was used
    assert alice.decrypt(bob.encrypt(b"reply")) == b"reply"
    following = alice.encrypt(b"after the reply")
    assert following.initial is None
    assert bob.decrypt(following) == b"after the reply"


# ------------------------------------------------------------------ intermediary


def test_intermediary_detected(alice_identity, bob_identity, bob_store):
    """With FakeIdentity Eve reads Alice's first message, and the safety numbers differ."""
    fake = FakeIdentity("bob")
    alice = Session.start(alice_identity, fake.bundle())
    message = WireMessage.from_dict(alice.encrypt(b"Hola Bob").to_dict())

    assert fake.read("alice", message) == b"Hola Bob"
    with pytest.raises(E2EChatError):
        Session.accept(bob_identity, bob_store, message)  # the real Bob cannot read it

    alice_sees = safety_number(
        "alice", alice_identity.public().to_bytes(), "bob", alice.peer_identity().to_bytes()
    )
    bob_sees = safety_number(
        "bob", bob_identity.public().to_bytes(), "alice", alice_identity.public().to_bytes()
    )
    assert alice_sees != bob_sees
