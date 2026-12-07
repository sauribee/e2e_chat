"""Tests of ratchet.py (master plan, sections 5.5, 6.3, 6.4 and 7.2; Juan's plan, section 6)."""

import json
import random

import pytest

from e2echat import ratchet as ratchet_module
from e2echat.encoding import b64d
from e2echat.envelope import Header
from e2echat.errors import (
    DecryptionError,
    E2EChatError,
    EncodingError,
    ProtocolError,
    TooManySkippedError,
)
from e2echat.primitives import (
    generate_dh,
    hkdf_sha256,
    hmac_sha256,
    load_dh_private,
    private_bytes,
    public_bytes,
)
from e2echat.ratchet import (
    MAX_CHAIN_AGE,
    MAX_SKIP,
    MAX_SKIPPED_TOTAL,
    DoubleRatchet,
    kdf_ck,
    kdf_rk,
)

# Stand-in for the 130-byte associated data that X3DH gives (master plan, 5.4).
AD = b"\xad" * 130

# Known answers, computed once with the cryptography library alone (not with e2echat).
# kdf_rk: rk = 00 01 .. 1f, dh_out = 20 21 .. 3f.
KAT_RK = bytes(range(32))
KAT_DH_OUT = bytes(range(32, 64))
KAT_RK_NEXT = bytes.fromhex("3bd04978b7a4d31016e0527ff31f955561966a89dd76821384600bbd2fd842fb")
KAT_RK_CHAIN = bytes.fromhex("9aaae07c1e93dd9d70318174096fd4931ed6afe134b1251b282871f489054a8e")
# kdf_ck: ck = 00 01 .. 1f.
KAT_CK = bytes(range(32))
KAT_CK_NEXT = bytes.fromhex("4304c22c84a53755ab08ead8d97a8d429be5efa480682d7ad1da27f73e1fbe1d")
KAT_CK_MK = bytes.fromhex("9b4c8120a4823a95f47cde17a244f4507244ee6e3957d1fab9fa29b44d3829b7")
# A two-message conversation with fixed keys: SK = 00 .. 1f, AD = b"AD", Bob's signed prekey
# 40 .. 5f, Alice's first ratchet pair 60 .. 7f, Bob's first own ratchet pair 80 .. 9f.
KAT_SK = bytes(range(32))
KAT_BOB_SPK = bytes(range(64, 96))
KAT_ALICE_PAIR = bytes(range(96, 128))
KAT_BOB_PAIR = bytes(range(128, 160))
KAT_ALICE_PUB = bytes.fromhex("675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f")
KAT_BOB_PUB = bytes.fromhex("493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d")
KAT_A1 = bytes.fromhex("2f038779b7ed71c712037e4a758e335eab6065b6c089")  # b"hi Bob"
KAT_B1 = bytes.fromhex("bf479699e10671682e69d28a627b3a80f0cb599698014457")  # b"hi Alice"

SUMMARY_KEYS = {"Ns", "Nr", "PN", "skipped", "dh_steps", "DHs", "DHr", "RK", "CKs", "CKr"}
DICT_KEYS = SUMMARY_KEYS - {"skipped"} | {"version", "MKSKIPPED"}

Message = tuple[Header, bytes]


def _send(sender: DoubleRatchet, count: int, label: str = "m") -> list[Message]:
    """Encrypt count messages labelled label0, label1, ... and return them in order."""
    return [sender.encrypt(f"{label}{i}".encode(), AD) for i in range(count)]


def _recv(receiver: DoubleRatchet, message: Message) -> bytes:
    """Decrypt one message with the shared AD."""
    header, ciphertext = message
    return receiver.decrypt(header, ciphertext, AD)


def _turn(sender: DoubleRatchet, receiver: DoubleRatchet, count: int = 1) -> None:
    """One turn: sender sends count messages and receiver gets them all, in order."""
    for i, message in enumerate(_send(sender, count)):
        assert _recv(receiver, message) == f"m{i}".encode()


def _flip(data: bytes, index: int = 0) -> bytes:
    """data with one bit of byte index flipped."""
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]


# ---------------------------------------------------------------- derivation functions


def test_constants():
    """The caps of section 6.4: 1000 per chain, 2000 per session, 5 DH steps of age."""
    assert MAX_SKIP == 1000
    assert MAX_SKIPPED_TOTAL == 2000
    assert MAX_CHAIN_AGE == 5


def test_kdf_rk_salt_is_root_key():
    """kdf_rk(rk, d) is HKDF with salt rk and input d, not with the roles swapped."""
    new_rk, ck = kdf_rk(KAT_RK, KAT_DH_OUT)
    assert (new_rk, ck) == (KAT_RK_NEXT, KAT_RK_CHAIN)
    okm = hkdf_sha256(KAT_DH_OUT, KAT_RK, b"E2EChat_Ratchet", 64)
    assert new_rk + ck == okm
    swapped = hkdf_sha256(KAT_RK, KAT_DH_OUT, b"E2EChat_Ratchet", 64)
    assert new_rk + ck != swapped
    assert len(new_rk) == len(ck) == 32


def test_kdf_ck_constants():
    """kdf_ck(ck) = (HMAC(ck, 0x02), HMAC(ck, 0x01)): next chain key, then message key."""
    next_ck, mk = kdf_ck(KAT_CK)
    assert (next_ck, mk) == (KAT_CK_NEXT, KAT_CK_MK)
    assert next_ck == hmac_sha256(KAT_CK, b"\x02")
    assert mk == hmac_sha256(KAT_CK, b"\x01")
    assert next_ck != mk


# ---------------------------------------------------------------- initialization and turns


def test_conversation_known_answer(monkeypatch):
    """With fixed keys, Alice's first message and Bob's reply match the reference bytes."""
    # The third pair is the one Alice draws on reading the reply; it does not show here.
    seeds = [KAT_ALICE_PAIR, KAT_BOB_PAIR, bytes(range(160, 192))]
    pairs = iter([load_dh_private(seed) for seed in seeds])
    # ratchet.py draws its fresh pairs through its own generate_dh name.
    monkeypatch.setattr(ratchet_module, "generate_dh", lambda: next(pairs))
    bob_spk = load_dh_private(KAT_BOB_SPK)
    alice = DoubleRatchet.init_alice(KAT_SK, public_bytes(bob_spk))
    bob = DoubleRatchet.init_bob(KAT_SK, bob_spk)

    header, ciphertext = alice.encrypt(b"hi Bob", b"AD")
    assert header == Header(KAT_ALICE_PUB, 0, 0)
    assert ciphertext == KAT_A1
    assert bob.decrypt(header, ciphertext, b"AD") == b"hi Bob"

    header, ciphertext = bob.encrypt(b"hi Alice", b"AD")
    assert header == Header(KAT_BOB_PUB, 0, 0)
    assert ciphertext == KAT_B1
    assert alice.decrypt(header, ciphertext, b"AD") == b"hi Alice"


def test_first_message_alice_to_bob(ratchet_pair):
    """Alice's first message carries her ratchet key with pn = n = 0 and Bob decrypts it."""
    alice, bob = ratchet_pair
    header, ciphertext = alice.encrypt(b"hello Bob", AD)
    assert header == Header(public_bytes(alice.DHs), 0, 0)
    assert len(ciphertext) == len(b"hello Bob") + 16
    assert bob.decrypt(header, ciphertext, AD) == b"hello Bob"


def test_bob_cannot_send_first(ratchet_pair):
    """Bob has no sending chain until Alice's first message arrives: ProtocolError."""
    _, bob = ratchet_pair
    with pytest.raises(ProtocolError):
        bob.encrypt(b"too early", AD)


def test_roundtrip_100_messages_random_turns(ratchet_pair):
    """One hundred messages in turns of random length (fixed seed), all decrypted."""
    rng = random.Random(100)
    alice, bob = ratchet_pair
    sender, receiver = alice, bob
    sent = 0
    while sent < 100:
        count = min(rng.randint(1, 6), 100 - sent)
        for _ in range(count):
            text = rng.randbytes(rng.randint(0, 64))
            assert _recv(receiver, sender.encrypt(text, AD)) == text
        sent += count
        sender, receiver = receiver, sender
    assert sent == 100


def test_header_carries_pn_and_n(ratchet_pair):
    """pn and n along a known script: A sends 3, B sends 2, A sends 1, B sends 4, A sends 2."""
    alice, bob = ratchet_pair
    turns = [(alice, bob, 3), (bob, alice, 2), (alice, bob, 1), (bob, alice, 4), (alice, bob, 2)]
    seen = []
    for sender, receiver, count in turns:
        for message in _send(sender, count):
            seen.append((message[0].pn, message[0].n))
            _recv(receiver, message)
    # fmt: off
    expected = [
        (0, 0), (0, 1), (0, 2),  # Alice, first chain
        (0, 0), (0, 1),  # Bob, first chain
        (3, 0),  # Alice, second chain: the previous one had 3
        (2, 0), (2, 1), (2, 2), (2, 3),  # Bob, second chain: the previous one had 2
        (1, 0), (1, 1),  # Alice, third chain: the previous one had 1
    ]
    # fmt: on
    assert seen == expected


def test_new_ratchet_key_each_turn(ratchet_pair):
    """Within a turn every header has the same dh; each new turn brings a dh never seen."""
    rng = random.Random(6)
    alice, bob = ratchet_pair
    sender, receiver = alice, bob
    used: set[bytes] = set()
    for _ in range(10):
        keys = set()
        for message in _send(sender, rng.randint(1, 4)):
            keys.add(message[0].dh)
            _recv(receiver, message)
        assert len(keys) == 1
        assert not keys & used
        used |= keys
        sender, receiver = receiver, sender
    assert len(used) == 10


def test_out_of_order_within_chain(ratchet_pair):
    """Alice sends three messages; Bob reads them as 3, 1, 2, replies, and Alice reads it."""
    alice, bob = ratchet_pair
    m = _send(alice, 3)
    assert [_recv(bob, m[2]), _recv(bob, m[0]), _recv(bob, m[1])] == [b"m2", b"m0", b"m1"]
    assert bob.summary()["skipped"] == 0
    assert _recv(alice, bob.encrypt(b"reply", AD)) == b"reply"


def test_lost_message_from_previous_chain(ratchet_pair):
    """Section 6.4's example: B2 is late, B3 (pn = 2) stores its key and B2 still opens."""
    alice, bob = ratchet_pair
    _turn(alice, bob)
    b1, b2 = _send(bob, 2, "b")
    assert _recv(alice, b1) == b"b0"
    _turn(alice, bob)  # Alice's next turn makes Bob ratchet
    b3 = bob.encrypt(b"b3", AD)
    assert (b3[0].pn, b3[0].n) == (2, 0)
    assert _recv(alice, b3) == b"b3"
    assert (b2[0].dh, 1) in alice.MKSKIPPED
    assert _recv(alice, b2) == b"b1"
    assert alice.MKSKIPPED == {}


# ---------------------------------------------------------------- transactional decryption


def _assert_rejected_untouched(
    receiver: DoubleRatchet, header: Header, ciphertext: bytes, ad: bytes, error: type
) -> None:
    """decrypt raises error and to_dict() is the same before and after."""
    before = receiver.to_dict()
    with pytest.raises(error):
        receiver.decrypt(header, ciphertext, ad)
    assert receiver.to_dict() == before


def test_tampered_message_leaves_state_unchanged(ratchet_pair):
    """Any altered message raises DecryptionError and to_dict() stays identical."""
    alice, bob = ratchet_pair
    _turn(alice, bob, 2)
    _turn(bob, alice, 2)
    header, ciphertext = alice.encrypt(b"new chain for Bob", AD)  # would make Bob ratchet
    other_dh = public_bytes(generate_dh())
    for bad_header, bad_ciphertext, bad_ad in [
        (header, _flip(ciphertext), AD),  # ciphertext
        (header, _flip(ciphertext, len(ciphertext) - 1), AD),  # tag
        (header, ciphertext, _flip(AD)),  # associated data
        (Header(header.dh, header.pn, header.n + 3), ciphertext, AD),  # n: would skip keys
        (Header(header.dh, header.pn + 1, header.n), ciphertext, AD),  # pn
        (Header(other_dh, header.pn, header.n), ciphertext, AD),  # dh: would ratchet
    ]:
        _assert_rejected_untouched(bob, bad_header, bad_ciphertext, bad_ad, DecryptionError)
    assert bob.decrypt(header, ciphertext, AD) == b"new chain for Bob"


def test_tampered_skipped_message_keeps_its_key(ratchet_pair):
    """A forged copy of a skipped message fails without using up the stored key."""
    alice, bob = ratchet_pair
    m0, m1 = _send(alice, 2)
    _recv(bob, m1)
    _assert_rejected_untouched(bob, m0[0], _flip(m0[1]), AD, DecryptionError)
    assert bob.decrypt_explained(m0[0], m0[1], AD) == (b"m0", "skipped")


def test_message_without_receiving_chain_is_rejected(ratchet_pair):
    """A message on Bob's signed prekey reaches Alice before she has a receiving chain."""
    alice, _ = ratchet_pair
    header = Header(alice.DHr, 0, 0)
    _assert_rejected_untouched(alice, header, bytes(16), AD, ProtocolError)


# ---------------------------------------------------------------- skipped keys and their caps


def test_too_many_skipped_per_chain(ratchet_pair):
    """n beyond Nr + MAX_SKIP raises TooManySkippedError; exactly MAX_SKIP is accepted."""
    alice, bob = ratchet_pair
    messages = _send(alice, MAX_SKIP + 2)
    far = messages[MAX_SKIP + 1]  # needs MAX_SKIP + 1 skipped keys
    _assert_rejected_untouched(bob, far[0], far[1], AD, TooManySkippedError)
    assert _recv(bob, messages[MAX_SKIP]) == f"m{MAX_SKIP}".encode()
    assert len(bob.MKSKIPPED) == MAX_SKIP


def test_too_many_skipped_per_previous_chain(ratchet_pair):
    """A new chain whose pn would skip more than MAX_SKIP keys of the old one is rejected."""
    alice, bob = ratchet_pair
    _recv(bob, alice.encrypt(b"first", AD))
    _turn(bob, alice)
    messages = _send(alice, 1)
    header, ciphertext = messages[0]
    forged = Header(header.dh, MAX_SKIP + 2, header.n)
    _assert_rejected_untouched(bob, forged, ciphertext, AD, TooManySkippedError)


def test_too_many_skipped_per_session(ratchet_pair):
    """Skipped keys of several chains add up; past MAX_SKIPPED_TOTAL: TooManySkippedError."""
    alice, bob = ratchet_pair
    for _ in range(2):  # two chains of Alice, each with MAX_SKIP keys left behind
        last = _send(alice, MAX_SKIP + 1)[-1]
        _recv(bob, last)
        _turn(bob, alice)
    assert len(bob.MKSKIPPED) == MAX_SKIPPED_TOTAL
    m0, m1 = _send(alice, 2)  # one more skipped key would pass the session cap
    _assert_rejected_untouched(bob, m1[0], m1[1], AD, TooManySkippedError)
    assert _recv(bob, m0) == b"m0"  # nothing to skip: still accepted


def test_skipped_keys_expire_after_five_steps(ratchet_pair):
    """A skipped key survives four more DH steps and is deleted on the fifth."""
    alice, bob = ratchet_pair
    m0, m1, m2 = _send(alice, 3)
    _recv(bob, m2)  # Bob's first DH step; keys of m0 and m1 are stored
    assert bob.dh_steps == 1
    for _ in range(MAX_CHAIN_AGE - 1):
        _turn(bob, alice)
        _turn(alice, bob)
    assert bob.dh_steps == MAX_CHAIN_AGE
    assert bob.decrypt_explained(m0[0], m0[1], AD) == (b"m0", "skipped")
    assert (m1[0].dh, 1) in bob.MKSKIPPED
    _turn(bob, alice)
    _turn(alice, bob)
    assert bob.dh_steps == MAX_CHAIN_AGE + 1
    assert bob.MKSKIPPED == {}
    _assert_rejected_untouched(bob, m1[0], m1[1], AD, DecryptionError)


def test_skipped_key_used_once(ratchet_pair):
    """A skipped message decrypts once; delivered again it raises DecryptionError."""
    alice, bob = ratchet_pair
    m0, m1 = _send(alice, 2)
    _recv(bob, m1)
    assert _recv(bob, m0) == b"m0"
    _assert_rejected_untouched(bob, m0[0], m0[1], AD, DecryptionError)


def test_replayed_message_is_rejected(ratchet_pair):
    """A message of the current chain delivered twice fails the second time."""
    alice, bob = ratchet_pair
    message = alice.encrypt(b"once", AD)
    assert _recv(bob, message) == b"once"
    _assert_rejected_untouched(bob, message[0], message[1], AD, DecryptionError)


# ---------------------------------------------------------------- decrypt_explained


def test_decrypt_explained_paths(ratchet_pair):
    """The three paths: "new_chain", then "current_chain", then "skipped"."""
    alice, bob = ratchet_pair
    m0, m1, m2 = _send(alice, 3)
    assert bob.decrypt_explained(m1[0], m1[1], AD) == (b"m1", "new_chain")
    assert bob.decrypt_explained(m2[0], m2[1], AD) == (b"m2", "current_chain")
    assert bob.decrypt_explained(m0[0], m0[1], AD) == (b"m0", "skipped")
    reply = bob.encrypt(b"r", AD)
    assert alice.decrypt_explained(reply[0], reply[1], AD) == (b"r", "new_chain")


# ---------------------------------------------------------------- serialization and summary


def test_dict_roundtrip_mid_conversation(ratchet_pair):
    """Both sides serialized to JSON halfway, skipped keys included, and the talk goes on."""
    alice, bob = ratchet_pair
    _turn(alice, bob, 2)
    _turn(bob, alice, 3)
    m0, m1 = _send(alice, 2)
    _recv(bob, m1)
    alice = DoubleRatchet.from_dict(json.loads(json.dumps(alice.to_dict())))
    bob = DoubleRatchet.from_dict(json.loads(json.dumps(bob.to_dict())))
    assert _recv(bob, m0) == b"m0"
    for _ in range(3):
        _turn(bob, alice, 2)
        _turn(alice, bob, 2)


def test_dict_roundtrip_is_identity(ratchet_pair):
    """from_dict(to_dict()) gives back the same dictionary, for both sides at every stage."""
    alice, bob = ratchet_pair
    stages = [alice.to_dict(), bob.to_dict()]
    m0, m1 = _send(alice, 2)
    _recv(bob, m1)
    _turn(bob, alice)
    stages += [alice.to_dict(), bob.to_dict()]
    for data in stages:
        assert DoubleRatchet.from_dict(data).to_dict() == data


def test_to_dict_shape(ratchet_pair):
    """to_dict() has the fields of Juan's plan, section 6, in base64, private key included."""
    alice, bob = ratchet_pair
    m0, m1 = _send(alice, 2)
    _recv(bob, m1)
    data = bob.to_dict()
    assert set(data) == DICT_KEYS
    assert data["version"] == 1
    assert b64d(data["DHs"]) == private_bytes(bob.DHs)
    assert b64d(data["DHr"]) == m1[0].dh
    for name in ("RK", "CKs", "CKr"):
        assert len(b64d(data[name])) == 32
    assert (data["Ns"], data["Nr"], data["PN"], data["dh_steps"]) == (0, 2, 0, 1)
    assert data["MKSKIPPED"] == [
        {"dh": data["DHr"], "n": 0, "mk": data["MKSKIPPED"][0]["mk"], "step": 1}
    ]
    assert len(b64d(data["MKSKIPPED"][0]["mk"])) == 32
    assert alice.to_dict()["CKr"] is None
    assert json.loads(json.dumps(data)) == data


def test_from_dict_rejects_bad_state(ratchet_pair):
    """A missing field, a wrong version or a short key raise EncodingError."""
    alice, _ = ratchet_pair
    good = alice.to_dict()
    bad_states = [
        {k: v for k, v in good.items() if k != "RK"},
        {**good, "version": 2},
        {**good, "RK": good["RK"][:8]},
        {**good, "MKSKIPPED": [{"dh": good["DHr"], "n": 0}]},
    ]
    for bad in bad_states:
        with pytest.raises(EncodingError):
            DoubleRatchet.from_dict(bad)


def test_summary_fields(ratchet_pair):
    """summary() has exactly the agreed keys, 8-hex prefixes and no private key."""
    alice, bob = ratchet_pair
    fresh = bob.summary()
    assert set(fresh) == SUMMARY_KEYS
    assert (fresh["DHr"], fresh["CKs"], fresh["CKr"]) == (None, None, None)

    m0, m1 = _send(alice, 2)
    _recv(bob, m1)
    summary = bob.summary()
    assert set(summary) == SUMMARY_KEYS
    assert (summary["Ns"], summary["Nr"], summary["PN"]) == (0, 2, 0)
    assert (summary["skipped"], summary["dh_steps"]) == (1, 1)
    assert summary["DHs"] == public_bytes(bob.DHs).hex()[:8]
    assert summary["DHr"] == m1[0].dh.hex()[:8]
    for name in ("DHs", "DHr", "RK", "CKs", "CKr"):
        assert isinstance(summary[name], str)
        assert len(summary[name]) == 8
        int(summary[name], 16)
    assert private_bytes(bob.DHs).hex()[:8] not in summary.values()
    assert json.dumps(summary)


def test_errors_are_e2echat_errors(ratchet_pair):
    """Everything decrypt raises on bad input is an E2EChatError, for the client to catch."""
    alice, bob = ratchet_pair
    header, ciphertext = alice.encrypt(b"x", AD)
    for bad_header in [Header(header.dh, 0, MAX_SKIP + 1), Header(bytes(32), 0, 0)]:
        with pytest.raises(E2EChatError):
            bob.decrypt(bad_header, ciphertext, AD)
