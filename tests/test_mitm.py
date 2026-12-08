"""Tests for Eve's forged identity, the swap-bundle scene (catalog in section 10 of Juan's plan).

Contract: master plan, section 5.12 (FakeIdentity), 5.6 (Session) and 5.7 (safety numbers);
the scene is in section 6.6. Alice talks to the forged bundle exactly as the client does;
every message reaches Eve through WireMessage.to_dict and from_dict, as in her log.
"""

import pytest

from e2echat.errors import DecryptionError, E2EChatError
from e2echat.fingerprint import safety_number
from e2echat.keys import IdentityKeyPair, PreKeyBundle
from e2echat.mitm import FakeIdentity
from e2echat.session import Session, WireMessage


def through_eve(message: WireMessage) -> WireMessage:
    """The message as Eve parses it from the JSON of the send request (section 5.8)."""
    return WireMessage.from_dict(message.to_dict())


def tampered(message: WireMessage) -> WireMessage:
    """The same message with the first byte of its ciphertext changed."""
    ciphertext = bytes([message.ciphertext[0] ^ 0x01]) + message.ciphertext[1:]
    return WireMessage(message.initial, message.header, ciphertext)


def alice_number(alice_identity: IdentityKeyPair, session: Session) -> str:
    """What /safety bob shows Alice: her identity and the one of her session (section 6.8)."""
    return safety_number(
        "alice", alice_identity.public().to_bytes(), "bob", session.peer_identity().to_bytes()
    )


def bob_number(bob_identity: IdentityKeyPair, alice_identity: IdentityKeyPair) -> str:
    """What /safety alice shows Bob, with Alice's real identity from fetch_identity."""
    return safety_number(
        "bob", bob_identity.public().to_bytes(), "alice", alice_identity.public().to_bytes()
    )


# ------------------------------------------------------------------ the bundle


def test_fake_bundle_verifies(alice_identity):
    """The forged bundle passes every check Alice can make: she cannot notice it."""
    fake = FakeIdentity("bob")
    bundle = fake.bundle()
    bundle.verify()
    PreKeyBundle.from_dict(bundle.to_dict()).verify()  # as the client reads it from Eve
    session = Session.start(alice_identity, bundle)
    assert session.peer_identity() == fake.public_identity()


def test_fake_bundle_uses_victim_name(bob_identity):
    """The bundle carries the victim's name with Eve's identity, not the victim's."""
    fake = FakeIdentity("bob")
    bundle = fake.bundle()
    assert bundle.user_id == "bob"
    assert bundle.identity == fake.public_identity()
    assert bundle.identity != bob_identity.public()
    fake.public_identity().verify_binding()
    assert FakeIdentity("carol").bundle().user_id == "carol"


def test_each_bundle_has_new_one_time_prekey():
    """Every call hands out a one-time prekey never handed out before, with the same SPK."""
    fake = FakeIdentity("bob")
    bundles = [fake.bundle() for _ in range(25)]  # more than the 20 made at the start
    assert all(bundle.one_time_prekey is not None for bundle in bundles)
    assert len({bundle.one_time_prekey_id for bundle in bundles}) == 25
    assert len({bundle.one_time_prekey for bundle in bundles}) == 25
    assert len({bundle.signed_prekey for bundle in bundles}) == 1


def test_small_supply_of_one_time_prekeys_is_refilled():
    """Asked for more bundles than it made, the fake identity still gives a new one each time."""
    fake = FakeIdentity("bob", one_time_prekeys=2)
    bundles = [fake.bundle() for _ in range(5)]
    assert all(bundle.one_time_prekey is not None for bundle in bundles)
    assert len({bundle.one_time_prekey_id for bundle in bundles}) == 5


def test_fake_identities_are_fresh():
    """Each FakeIdentity makes its own keys."""
    assert FakeIdentity("bob").public_identity() != FakeIdentity("bob").public_identity()


# ------------------------------------------------------------------ reading


def test_read_first_and_following_messages(alice_identity):
    """Eve reads Alice's first message and the next ones, which repeat its initial header."""
    fake = FakeIdentity("bob")
    alice = Session.start(alice_identity, fake.bundle())
    texts = [b"Hola Bob", "¿Me lees?".encode(), b"Tercer mensaje"]
    messages = [alice.encrypt(text) for text in texts]
    assert all(message.initial is not None for message in messages)
    for message, text in zip(messages, texts, strict=True):
        assert fake.read("alice", through_eve(message)) == text


def test_read_out_of_order(alice_identity):
    """The second message may set up Eve's session; the first is read with a skipped key."""
    fake = FakeIdentity("bob")
    alice = Session.start(alice_identity, fake.bundle())
    first, second, third = (alice.encrypt(text) for text in (b"one", b"two", b"three"))
    assert fake.read("alice", through_eve(second)) == b"two"
    assert fake.read("alice", through_eve(first)) == b"one"
    assert fake.read("alice", through_eve(third)) == b"three"


def test_read_new_session_from_same_sender(alice_identity):
    """A new initial header from the same sender (Alice started over) opens a new session."""
    fake = FakeIdentity("bob")
    old = Session.start(alice_identity, fake.bundle())
    assert fake.read("alice", through_eve(old.encrypt(b"old session"))) == b"old session"
    new = Session.start(alice_identity, fake.bundle())
    assert fake.read("alice", through_eve(new.encrypt(b"new session"))) == b"new session"
    assert fake.read("alice", through_eve(new.encrypt(b"still new"))) == b"still new"


def test_read_two_senders(alice_identity):
    """Eve keeps one session per sender."""
    carol_identity = IdentityKeyPair.generate()
    fake = FakeIdentity("bob")
    alice = Session.start(alice_identity, fake.bundle())
    carol = Session.start(carol_identity, fake.bundle())
    for round_ in range(2):
        for name, sender in (("alice", alice), ("carol", carol)):
            text = f"{name} {round_}".encode()
            assert fake.read(name, through_eve(sender.encrypt(text))) == text


def test_read_failure_raises_and_keeps_keys(alice_identity):
    """A tampered first message raises; the forged prekeys stay, so the real one reads."""
    fake = FakeIdentity("bob")
    alice = Session.start(alice_identity, fake.bundle())
    message = alice.encrypt(b"Hola Bob")
    with pytest.raises(DecryptionError):
        fake.read("alice", through_eve(tampered(message)))
    assert fake.read("alice", through_eve(message)) == b"Hola Bob"


def test_read_failure_of_following_message_raises(alice_identity):
    """A tampered message on Eve's existing session raises too, and the session goes on."""
    fake = FakeIdentity("bob")
    alice = Session.start(alice_identity, fake.bundle())
    assert fake.read("alice", through_eve(alice.encrypt(b"first"))) == b"first"
    second = alice.encrypt(b"second")
    with pytest.raises(DecryptionError):
        fake.read("alice", through_eve(tampered(second)))
    assert fake.read("alice", through_eve(second)) == b"second"


def test_victim_cannot_read_intercepted_message(alice_identity, bob_identity, bob_store):
    """What Alice encrypted for Eve's keys is useless to the real Bob."""
    alice = Session.start(alice_identity, FakeIdentity("bob").bundle())
    message = through_eve(alice.encrypt(b"Hola Bob"))
    prekeys_before = bob_store.to_dict()
    with pytest.raises(E2EChatError):
        Session.accept(bob_identity, bob_store, message)
    assert bob_store.to_dict() == prekeys_before


# ------------------------------------------------------------------ safety numbers


def test_safety_numbers_differ(alice_identity, bob_identity):
    """Alice with the forged identity and Bob with Alice's real one see different numbers."""
    alice = Session.start(alice_identity, FakeIdentity("bob").bundle())
    assert alice_number(alice_identity, alice) != bob_number(bob_identity, alice_identity)


def test_safety_numbers_match_without_intermediary(alice_identity, bob_identity, bob_bundle):
    """Control: with Bob's real bundle the two numbers are the same."""
    alice = Session.start(alice_identity, bob_bundle)
    assert alice_number(alice_identity, alice) == bob_number(bob_identity, alice_identity)
