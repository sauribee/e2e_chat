"""Session: X3DH plus the Double Ratchet (catalog in section 10 of Juan's plan).

Contract: master plan, section 5.6 (Session, WireMessage and the client's rule on receipt)
and 5.8 (the "message" JSON). Design: section 10 of Daniel's plan and section 6.4 of the
master plan (the initial header repeated until Bob's first reply).
"""

import base64
import dataclasses
import itertools
import json

import pytest

from e2echat.envelope import HEADER_LEN, Header
from e2echat.errors import DecryptionError, ProtocolError, UnknownPreKeyError
from e2echat.keys import IdentityKeyPair, PreKeyStore
from e2echat.ratchet import DoubleRatchet
from e2echat.session import Session, WireMessage

AD_LEN = 130  # Encode(IK_dh) || IK_sig, 65 bytes, for each side: section 5.6
MESSAGE_FIELDS = {"initial", "header", "ciphertext"}  # section 5.8
SESSION_FIELDS = {"version", "peer", "ad", "initial_ek", "pending_initial", "ratchet"}


def receive(
    me: IdentityKeyPair, store: PreKeyStore, session: Session | None, message: WireMessage
) -> tuple[Session, bytes]:
    """The client's rule on receipt (section 5.6 of the master plan): accept or decrypt."""
    if session is None or (
        message.initial is not None and not session.matches_initial(message.initial)
    ):
        return Session.accept(me, store, message)
    return session, session.decrypt(message)


def tampered(message: WireMessage) -> WireMessage:
    """The same message with the last byte of its ciphertext flipped."""
    ciphertext = message.ciphertext[:-1] + bytes([message.ciphertext[-1] ^ 1])
    return dataclasses.replace(message, ciphertext=ciphertext)


def one_time_ids(store: PreKeyStore) -> list[int]:
    """The ids of the unconsumed one-time prekeys."""
    return [prekey_id for prekey_id, _ in store.public_one_time_prekeys()]


def through_json(session: Session) -> Session:
    """A session rebuilt from its serialized state, as the client reloads it from disk."""
    return Session.from_dict(json.loads(json.dumps(session.to_dict())))


# --------------------------------------------------------------- first messages


@pytest.mark.parametrize("order", list(itertools.permutations(range(3))))
def test_three_messages_any_order(order, alice_identity, bob_identity, bob_store, bob_bundle):
    """A1, A2 and A3 sent while Bob is offline are read in any of the six orders."""
    alice = Session.start(alice_identity, bob_bundle)
    texts = [b"A1", b"A2", b"A3"]
    sent = [alice.encrypt(text) for text in texts]

    bob = None
    for index in order:
        bob, plaintext = receive(bob_identity, bob_store, bob, sent[index])
        assert plaintext == texts[index]
    assert bob_store.one_time_prekey_count() == 4  # consumed once, by the first accepted

    reply = bob.encrypt(b"B1")
    assert alice.decrypt(reply) == b"B1"


def test_repeated_initial_matches(alice_identity, bob_identity, bob_store, bob_bundle):
    """The second message repeats the initial header, which matches, and decrypt reads it."""
    alice = Session.start(alice_identity, bob_bundle)
    first, second = alice.encrypt(b"A1"), alice.encrypt(b"A2")
    assert second.initial == first.initial

    bob, _ = Session.accept(bob_identity, bob_store, first)
    assert bob.matches_initial(second.initial)
    assert bob.decrypt(second) == b"A2"


def test_initial_dropped_after_first_reply(session_pair):
    """Alice's messages carry the initial header until Bob's first reply arrives."""
    alice, bob = session_pair
    before = alice.encrypt(b"before the reply")
    assert before.initial is not None
    assert bob.decrypt(before) == b"before the reply"

    reply = bob.encrypt(b"reply")
    assert reply.initial is None  # Bob never carries one
    assert alice.decrypt(reply) == b"reply"

    after = alice.encrypt(b"after the reply")
    assert after.initial is None
    assert bob.decrypt(after) == b"after the reply"


def test_failed_decrypt_keeps_initial(session_pair):
    """A tampered reply does not count as Bob's answer: Alice keeps the initial header."""
    alice, bob = session_pair
    reply = bob.encrypt(b"reply")
    with pytest.raises(DecryptionError):
        alice.decrypt(tampered(reply))
    assert alice.encrypt(b"still waiting").initial is not None

    assert alice.decrypt(reply) == b"reply"
    assert alice.encrypt(b"answered").initial is None


@pytest.mark.parametrize("part", ["ciphertext", "header"])
def test_opk_consumed_only_after_success(part, alice_identity, bob_identity, bob_store, bob_bundle):
    """A tampered first message raises DecryptionError and keeps the OPK; the good one uses it."""
    alice = Session.start(alice_identity, bob_bundle)
    first = alice.encrypt(b"A1")
    if part == "ciphertext":
        bad = tampered(first)
    else:
        header = first.header
        bad = dataclasses.replace(first, header=Header(header.dh, header.pn, header.n + 1))
    opk_id = bob_bundle.one_time_prekey_id
    assert first.initial.one_time_prekey_id == opk_id

    with pytest.raises(DecryptionError):
        Session.accept(bob_identity, bob_store, bad)
    assert opk_id in one_time_ids(bob_store)
    assert bob_store.one_time_prekey_count() == 5

    _, plaintext = Session.accept(bob_identity, bob_store, first)
    assert plaintext == b"A1"
    assert opk_id not in one_time_ids(bob_store)
    assert bob_store.one_time_prekey_count() == 4


def test_accept_twice_raises(alice_identity, bob_identity, bob_store, bob_bundle):
    """Accepting the same first message twice fails: its one-time prekey is gone."""
    alice = Session.start(alice_identity, bob_bundle)
    first = alice.encrypt(b"A1")
    Session.accept(bob_identity, bob_store, first)
    with pytest.raises(UnknownPreKeyError):
        Session.accept(bob_identity, bob_store, first)


def test_accept_without_initial_raises(session_pair, bob_identity, bob_store):
    """A message without an initial header cannot create a session."""
    alice, bob = session_pair
    alice.decrypt(bob.encrypt(b"reply"))
    message = alice.encrypt(b"no initial any more")
    assert message.initial is None
    before = bob_store.to_dict()
    with pytest.raises(ProtocolError):
        Session.accept(bob_identity, bob_store, message)
    assert bob_store.to_dict() == before


def test_accept_without_one_time_prekey(alice_identity, bob_identity, bob_store, bob_bundle_no_opk):
    """A bundle without an OPK gives a working session and consumes nothing."""
    alice = Session.start(alice_identity, bob_bundle_no_opk)
    first = alice.encrypt(b"A1")
    assert first.initial.one_time_prekey_id is None
    bob, plaintext = Session.accept(bob_identity, bob_store, first)
    assert plaintext == b"A1"
    assert bob_store.one_time_prekey_count() == 5
    assert alice.decrypt(bob.encrypt(b"B1")) == b"B1"


# ------------------------------------------------------------ matches_initial


def test_matches_initial_checks_ephemeral_key(
    alice_identity, bob_identity, bob_store, bob_bundle, bob_bundle_no_opk
):
    """A new session from the same sender has a new EK_A: it does not match, accept takes it."""
    old = Session.start(alice_identity, bob_bundle)
    bob, _ = Session.accept(bob_identity, bob_store, old.encrypt(b"old session"))

    new = Session.start(alice_identity, bob_bundle_no_opk)
    message = new.encrypt(b"new session")
    assert message.initial.ephemeral_key != old.encrypt(b"x").initial.ephemeral_key
    assert not bob.matches_initial(message.initial)

    bob, plaintext = receive(bob_identity, bob_store, bob, message)
    assert plaintext == b"new session"
    assert new.decrypt(bob.encrypt(b"reply")) == b"reply"


def test_matches_initial_checks_identity(session_pair):
    """The same EK_A under another identity does not match."""
    alice, bob = session_pair
    initial = alice.encrypt(b"A2").initial
    assert bob.matches_initial(initial)

    carol = IdentityKeyPair.generate().public()
    assert not bob.matches_initial(dataclasses.replace(initial, identity=carol))
    other_ek = bytes(32) if initial.ephemeral_key != bytes(32) else b"\x01" * 32
    assert not bob.matches_initial(dataclasses.replace(initial, ephemeral_key=other_ek))


# ------------------------------------------------------- identities and state


def test_peer_identity(session_pair, alice_identity, bob_identity):
    """Alice sees Bob's identity and Bob sees Alice's."""
    alice, bob = session_pair
    assert alice.peer_identity() == bob_identity.public()
    assert bob.peer_identity() == alice_identity.public()


def test_associated_data_is_alice_first(session_pair, alice_identity, bob_identity):
    """Both sides hold the same 130-byte AD, with Alice's identity first."""
    alice, bob = session_pair
    expected = alice_identity.public().to_bytes() + bob_identity.public().to_bytes()
    assert len(expected) == AD_LEN
    assert alice.ad == expected
    assert bob.ad == expected


def test_ratchet_starts_from_signed_prekey(session_pair, bob_bundle):
    """Bob's signed prekey is Alice's first DHr (section 10 of Daniel's plan)."""
    alice, bob = session_pair
    assert isinstance(alice.ratchet, DoubleRatchet)
    assert isinstance(bob.ratchet, DoubleRatchet)
    # Bob has already stepped his ratchet on A1: his DHs is new, his DHr is Alice's.
    assert alice.ratchet.summary()["DHr"] == bob_bundle.signed_prekey.hex()[:8]
    assert bob.ratchet.summary()["DHr"] == alice.ratchet.summary()["DHs"]
    assert bob.ratchet.summary()["DHs"] != bob_bundle.signed_prekey.hex()[:8]


def test_wire_message_dict_roundtrip(session_pair):
    """WireMessage survives to_dict, JSON and from_dict, with and without initial header."""
    alice, bob = session_pair
    with_initial = alice.encrypt(b"with initial")
    without_initial = bob.encrypt(b"without initial")
    assert without_initial.initial is None

    for message in (with_initial, without_initial):
        data = json.loads(json.dumps(message.to_dict()))
        assert set(data) == MESSAGE_FIELDS
        assert len(base64.b64decode(data["header"], validate=True)) == HEADER_LEN
        assert base64.b64decode(data["ciphertext"], validate=True) == message.ciphertext
        assert WireMessage.from_dict(data) == message
    assert without_initial.to_dict()["initial"] is None
    assert with_initial.to_dict()["initial"] == with_initial.initial.to_dict()


def test_session_dict_roundtrip(session_pair):
    """The conversation goes on after both sessions are serialized and rebuilt."""
    alice, bob = session_pair
    alice = through_json(alice)  # still waiting for Bob's reply
    pending = alice.encrypt(b"A2")
    assert pending.initial is not None

    bob = through_json(bob)
    assert bob.matches_initial(pending.initial)
    assert bob.decrypt(pending) == b"A2"
    assert alice.decrypt(bob.encrypt(b"B1")) == b"B1"

    alice, bob = through_json(alice), through_json(bob)
    message = alice.encrypt(b"A3")
    assert message.initial is None
    assert bob.decrypt(message) == b"A3"
    assert alice.decrypt(bob.encrypt(b"B2")) == b"B2"
    assert through_json(alice).to_dict() == alice.to_dict()


def test_session_dict_shape(session_pair):
    """to_dict has the fields of section 10 of Daniel's plan, version 1."""
    alice, bob = session_pair
    for session in (alice, bob):
        data = session.to_dict()
        assert set(data) == SESSION_FIELDS
        assert data["version"] == 1
        assert base64.b64decode(data["ad"], validate=True) == session.ad
    assert alice.to_dict()["pending_initial"] is not None
    assert bob.to_dict()["pending_initial"] is None
    assert alice.to_dict()["initial_ek"] == bob.to_dict()["initial_ek"]
