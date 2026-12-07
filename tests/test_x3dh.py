"""Tests of x3dh.py (contract in section 5.4 of the master plan, design in 6.2).

Both sides reach the same SK and AD, with four or three Diffie-Hellman outputs in the
order of the X3DH specification; every forged signature aborts with SignatureError;
and Bob's side leaves the one-time prekey in the store (section 3.4 of X3DH).
"""

import json
import random
from dataclasses import replace

import pytest

from e2echat.errors import EncodingError, SignatureError, UnknownPreKeyError
from e2echat.keys import IdentityKeyPair
from e2echat.primitives import dh, generate_dh, hkdf_sha256, public_bytes
from e2echat.x3dh import (
    X3DH_F,
    X3DH_INFO,
    X3DH_SALT,
    InitialHeader,
    associated_data,
    kdf_x3dh,
    x3dh_initiate,
    x3dh_respond,
)


def _flip_first_byte(data: bytes) -> bytes:
    """The same bytes with the first one changed."""
    return bytes([data[0] ^ 0x01]) + data[1:]


# ------------------------------------------------------------- same SK and AD


def test_same_sk_with_one_time_prekey(alice_identity, bob_identity, bob_store, bob_bundle):
    """Alice and Bob derive the same SK and AD with four Diffie-Hellman outputs."""
    sk_alice, ad_alice, header = x3dh_initiate(alice_identity, bob_bundle)
    sk_bob, ad_bob = x3dh_respond(bob_identity, bob_store, header)
    assert sk_alice == sk_bob
    assert ad_alice == ad_bob


def test_same_sk_without_one_time_prekey(
    alice_identity, bob_identity, bob_store, bob_bundle_no_opk
):
    """Alice and Bob derive the same SK and AD with three Diffie-Hellman outputs."""
    sk_alice, ad_alice, header = x3dh_initiate(alice_identity, bob_bundle_no_opk)
    assert header.one_time_prekey_id is None
    sk_bob, ad_bob = x3dh_respond(bob_identity, bob_store, header)
    assert sk_alice == sk_bob
    assert ad_alice == ad_bob


def test_lengths(alice_identity, bob_bundle):
    """SK has 32 bytes, AD 130 and the ephemeral key 32."""
    sk, ad, header = x3dh_initiate(alice_identity, bob_bundle)
    assert len(sk) == 32
    assert len(ad) == 130
    assert len(header.ephemeral_key) == 32


def test_ad_puts_initiator_first(alice_identity, bob_identity, bob_store, bob_bundle):
    """AD starts with Alice's 65-byte identity on both sides, then Bob's."""
    alice_bytes = alice_identity.public().to_bytes()
    bob_bytes = bob_identity.public().to_bytes()

    _, ad_alice, header = x3dh_initiate(alice_identity, bob_bundle)
    _, ad_bob = x3dh_respond(bob_identity, bob_store, header)
    assert ad_alice == alice_bytes + bob_bytes
    assert ad_bob == alice_bytes + bob_bytes

    alice_public, bob_public = alice_identity.public(), bob_identity.public()
    assert associated_data(alice_public, bob_public) == alice_bytes + bob_bytes
    assert associated_data(bob_public, alice_public) == bob_bytes + alice_bytes


def test_initial_header_names_bundle_prekeys(alice_identity, bob_bundle, bob_bundle_no_opk):
    """The InitialHeader carries IK_A and the ids of the SPK and the OPK it used."""
    for bundle in (bob_bundle, bob_bundle_no_opk):
        _, _, header = x3dh_initiate(alice_identity, bundle)
        assert header.identity == alice_identity.public()
        assert header.signed_prekey_id == bundle.signed_prekey_id
        assert header.one_time_prekey_id == bundle.one_time_prekey_id


# -------------------------------------------------------------------- the KDF


def test_kdf_x3dh_uses_f_and_zero_salt():
    """kdf_x3dh(xs) is HKDF of F || DH1 || ... with a zero salt and info E2EChat_X3DH."""
    assert X3DH_F == b"\xff" * 32
    assert X3DH_SALT == bytes(32)
    assert X3DH_INFO == b"E2EChat_X3DH"

    rng = random.Random(5)
    for count in (3, 4):
        xs = [rng.randbytes(32) for _ in range(count)]
        expected = hkdf_sha256(b"\xff" * 32 + b"".join(xs), bytes(32), b"E2EChat_X3DH", 32)
        assert kdf_x3dh(xs) == expected


def test_sk_follows_spec_dh_order(bob_identity, bob_store, alice_identity, bob_bundle):
    """SK is kdf_x3dh of DH1 = (IK_A, SPK), DH2 = (EK_A, IK_B), DH3 = (EK_A, SPK), DH4 = OPK."""
    sk, _, header = x3dh_initiate(alice_identity, bob_bundle)
    spk = bob_store.signed_prekey(header.signed_prekey_id)
    opk = bob_store.one_time_prekey(header.one_time_prekey_id)
    outputs = [
        dh(spk, alice_identity.public().dh),
        dh(bob_identity.dh_private, header.ephemeral_key),
        dh(spk, header.ephemeral_key),
        dh(opk, header.ephemeral_key),
    ]
    assert sk == hkdf_sha256(b"\xff" * 32 + b"".join(outputs), bytes(32), b"E2EChat_X3DH", 32)


# ------------------------------------------------------------------ signatures


def test_initiate_rejects_bad_signed_prekey_signature(alice_identity, bob_bundle):
    """A changed SPK signature, or another SPK under the old one: SignatureError."""
    bad_signature = replace(
        bob_bundle, signed_prekey_signature=_flip_first_byte(bob_bundle.signed_prekey_signature)
    )
    with pytest.raises(SignatureError):
        x3dh_initiate(alice_identity, bad_signature)

    swapped = replace(bob_bundle, signed_prekey=public_bytes(generate_dh()))
    with pytest.raises(SignatureError):
        x3dh_initiate(alice_identity, swapped)


def test_initiate_rejects_bad_binding(alice_identity, bob_bundle):
    """Bob's signing key paired with Eve's DH key in the bundle: SignatureError."""
    forged_identity = replace(bob_bundle.identity, dh=public_bytes(generate_dh()))
    with pytest.raises(SignatureError):
        x3dh_initiate(alice_identity, replace(bob_bundle, identity=forged_identity))


def test_respond_rejects_bad_binding(alice_identity, bob_identity, bob_store, bob_bundle):
    """Alice's signing key paired with Eve's DH key in the header: SignatureError."""
    _, _, header = x3dh_initiate(alice_identity, bob_bundle)
    forged_identity = replace(header.identity, dh=public_bytes(generate_dh()))
    with pytest.raises(SignatureError):
        x3dh_respond(bob_identity, bob_store, replace(header, identity=forged_identity))


# ------------------------------------------------------------------- Bob's side


def test_sk_changes_with_each_key(alice_identity, bob_identity, bob_store, bob_bundle):
    """SK changes if Alice's identity, the ephemeral key, the SPK or the OPK changes."""
    _, _, header = x3dh_initiate(alice_identity, bob_bundle)
    sk, _ = x3dh_respond(bob_identity, bob_store, header)
    assert x3dh_respond(bob_identity, bob_store, header)[0] == sk

    other_spk_id, _, _ = bob_store.new_signed_prekey(bob_identity)
    other_opk_id = bob_store.public_one_time_prekeys()[1][0]
    variants = {
        "identity": replace(header, identity=IdentityKeyPair.generate().public()),
        "ephemeral": replace(header, ephemeral_key=public_bytes(generate_dh())),
        "signed prekey": replace(header, signed_prekey_id=other_spk_id),
        "one-time prekey": replace(header, one_time_prekey_id=other_opk_id),
    }
    for name, variant in variants.items():
        assert x3dh_respond(bob_identity, bob_store, variant)[0] != sk, name


def test_respond_does_not_consume_one_time_prekey(
    alice_identity, bob_identity, bob_store, bob_bundle
):
    """After x3dh_respond the OPK is still in the store; Session.accept deletes it."""
    _, _, header = x3dh_initiate(alice_identity, bob_bundle)
    x3dh_respond(bob_identity, bob_store, header)
    assert bob_store.one_time_prekey_count() == 5
    assert header.one_time_prekey_id in [i for i, _ in bob_store.public_one_time_prekeys()]
    bob_store.one_time_prekey(header.one_time_prekey_id)


def test_respond_unknown_prekey_raises(alice_identity, bob_identity, bob_store, bob_bundle):
    """An OPK already consumed, or an unknown SPK id: UnknownPreKeyError."""
    _, _, header = x3dh_initiate(alice_identity, bob_bundle)
    bob_store.consume_one_time_prekey(header.one_time_prekey_id)
    with pytest.raises(UnknownPreKeyError):
        x3dh_respond(bob_identity, bob_store, header)

    with pytest.raises(UnknownPreKeyError):
        x3dh_respond(bob_identity, bob_store, replace(header, signed_prekey_id=999))


# ---------------------------------------------------------------- dict forms


def test_initial_header_dict_roundtrip(alice_identity, bob_bundle, bob_bundle_no_opk):
    """from_dict(to_dict()) gives the same header, with and without one_time_prekey_id."""
    for bundle in (bob_bundle, bob_bundle_no_opk):
        _, _, header = x3dh_initiate(alice_identity, bundle)
        data = json.loads(json.dumps(header.to_dict()))
        assert InitialHeader.from_dict(data) == header


def test_initial_header_dict_matches_wire_shape(alice_identity, bob_bundle, bob_bundle_no_opk):
    """The "initial" JSON of section 5.8 has the identity flattened into three fields."""
    _, _, header = x3dh_initiate(alice_identity, bob_bundle)
    data = header.to_dict()
    assert set(data) == {
        "identity_dh",
        "identity_sig",
        "binding_signature",
        "ephemeral_key",
        "signed_prekey_id",
        "one_time_prekey_id",
    }
    identity = alice_identity.public().to_dict()
    assert data["identity_dh"] == identity["dh"]
    assert data["identity_sig"] == identity["sig"]
    assert data["binding_signature"] == identity["binding_signature"]
    assert data["signed_prekey_id"] == bob_bundle.signed_prekey_id
    assert data["one_time_prekey_id"] == bob_bundle.one_time_prekey_id

    _, _, header_no_opk = x3dh_initiate(alice_identity, bob_bundle_no_opk)
    assert header_no_opk.to_dict()["one_time_prekey_id"] is None


def test_initial_header_from_dict_rejects_missing_field(alice_identity, bob_bundle):
    """An "initial" JSON without one of its fields: EncodingError, not KeyError."""
    _, _, header = x3dh_initiate(alice_identity, bob_bundle)
    data = header.to_dict()
    for field in data:
        incomplete = {k: v for k, v in data.items() if k != field}
        with pytest.raises(EncodingError):
            InitialHeader.from_dict(incomplete)
