"""Tests of keys.py (contract in section 5.3 of the master plan, unit tests in 7.2).

The identity binding (deviation D1), the prekey bundle signatures, the prekey store
counters and the dict round trips of the state file and of the "bundle" JSON (5.8).
"""

import json
from dataclasses import replace

import pytest

from e2echat.encoding import b64e
from e2echat.errors import EncodingError, SignatureError, UnknownPreKeyError
from e2echat.keys import IdentityKeyPair, IdentityPublicKey, PreKeyBundle, PreKeyStore
from e2echat.primitives import generate_dh, public_bytes


def _json_roundtrip(data: dict) -> dict:
    """Pass a dict through JSON, as the state file and the wire do."""
    return json.loads(json.dumps(data))


def _flip_first_byte(data: bytes) -> bytes:
    """The same bytes with the first one changed."""
    return bytes([data[0] ^ 0x01]) + data[1:]


# -------------------------------------------------------------------- identity


def test_binding_signature_verifies(alice_identity):
    """verify_binding passes on a freshly generated identity."""
    alice_identity.public().verify_binding()


def test_binding_fails_if_dh_key_changed(alice_identity):
    """Pairing the signing key with another DH key breaks the binding (deviation D1)."""
    forged = replace(alice_identity.public(), dh=public_bytes(generate_dh()))
    with pytest.raises(SignatureError):
        forged.verify_binding()


def test_identity_to_bytes_is_65_bytes(alice_identity):
    """The public identity is 0x05, IK_dh and IK_sig: 65 bytes (section 5.2)."""
    public = alice_identity.public()
    data = public.to_bytes()
    assert len(data) == 65
    assert data[0] == 0x05
    assert data == b"\x05" + public.dh + public.sig


def test_identity_public_lengths(alice_identity):
    """IK_dh and IK_sig have 32 bytes and the binding signature 64."""
    public = alice_identity.public()
    assert len(public.dh) == 32
    assert len(public.sig) == 32
    assert len(public.binding_signature) == 64


# ---------------------------------------------------------------------- bundle


def test_bundle_verify_ok(bob_bundle, bob_bundle_no_opk):
    """A well-formed bundle verifies, with and without a one-time prekey."""
    bob_bundle.verify()
    bob_bundle_no_opk.verify()


def test_bundle_rejects_swapped_signed_prekey(bob_bundle):
    """Another SPK under the old signature: SignatureError."""
    swapped = replace(bob_bundle, signed_prekey=public_bytes(generate_dh()))
    with pytest.raises(SignatureError):
        swapped.verify()


def test_bundle_rejects_bad_signature(bob_bundle):
    """One byte of the SPK signature changed: SignatureError."""
    tampered = replace(
        bob_bundle, signed_prekey_signature=_flip_first_byte(bob_bundle.signed_prekey_signature)
    )
    with pytest.raises(SignatureError):
        tampered.verify()


def test_bundle_rejects_bad_binding(bob_bundle):
    """Bob's signing key paired with Eve's DH key: SignatureError, though the SPK verifies."""
    forged_identity = replace(bob_bundle.identity, dh=public_bytes(generate_dh()))
    with pytest.raises(SignatureError):
        replace(bob_bundle, identity=forged_identity).verify()


# ----------------------------------------------------------------------- store


def test_one_time_prekey_ids_never_reused():
    """Ids start at 1 and keep growing, also after consuming, creating more and reloading."""
    store = PreKeyStore()
    assert [i for i, _ in store.new_one_time_prekeys(3)] == [1, 2, 3]

    store.consume_one_time_prekey(3)
    store.consume_one_time_prekey(1)
    assert [i for i, _ in store.new_one_time_prekeys(2)] == [4, 5]
    assert [i for i, _ in store.public_one_time_prekeys()] == [2, 4, 5]

    for prekey_id in (2, 4, 5):
        store.consume_one_time_prekey(prekey_id)
    assert store.one_time_prekey_count() == 0
    assert [i for i, _ in store.new_one_time_prekeys(1)] == [6]

    store.consume_one_time_prekey(6)  # the reloaded counter cannot come from what is left
    reloaded = PreKeyStore.from_dict(_json_roundtrip(store.to_dict()))
    assert [i for i, _ in reloaded.new_one_time_prekeys(2)] == [7, 8]


def test_signed_prekey_ids_start_at_one(bob_identity):
    """The first signed prekey has id 1 and becomes the current one."""
    store = PreKeyStore()
    prekey_id, public, signature = store.new_signed_prekey(bob_identity)
    assert prekey_id == 1
    assert len(public) == 32
    assert len(signature) == 64
    assert store.current_signed_prekey_id() == 1
    assert store.public_signed_prekey() == (1, public, signature)


def test_one_time_prekey_does_not_delete(bob_store):
    """one_time_prekey reads the private key without deleting it."""
    prekey_id, public = bob_store.public_one_time_prekeys()[0]
    assert public_bytes(bob_store.one_time_prekey(prekey_id)) == public
    assert public_bytes(bob_store.one_time_prekey(prekey_id)) == public
    assert bob_store.one_time_prekey_count() == 5


def test_consume_twice_raises(bob_store):
    """consume_one_time_prekey deletes for good; the second time, UnknownPreKeyError."""
    prekey_id, _ = bob_store.public_one_time_prekeys()[0]
    bob_store.consume_one_time_prekey(prekey_id)
    assert bob_store.one_time_prekey_count() == 4
    assert prekey_id not in [i for i, _ in bob_store.public_one_time_prekeys()]
    with pytest.raises(UnknownPreKeyError):
        bob_store.one_time_prekey(prekey_id)
    with pytest.raises(UnknownPreKeyError):
        bob_store.consume_one_time_prekey(prekey_id)


def test_unknown_signed_prekey_raises(bob_store):
    """A signed prekey id that does not exist: UnknownPreKeyError."""
    with pytest.raises(UnknownPreKeyError):
        bob_store.signed_prekey(999)


def test_unknown_one_time_prekey_raises(bob_store):
    """A one-time prekey id that was never created: UnknownPreKeyError."""
    with pytest.raises(UnknownPreKeyError):
        bob_store.one_time_prekey(999)


def test_public_prekeys_match_private(bob_store):
    """Each public prekey the store publishes belongs to the private key it keeps."""
    one_time = bob_store.public_one_time_prekeys()
    assert len(one_time) == 5
    for prekey_id, public in one_time:
        assert public_bytes(bob_store.one_time_prekey(prekey_id)) == public

    signed_id, signed_public, _ = bob_store.public_signed_prekey()
    assert public_bytes(bob_store.signed_prekey(signed_id)) == signed_public


# ------------------------------------------------------------------ dict forms


def test_dict_roundtrips(alice_identity, bob_store, bob_bundle, bob_bundle_no_opk):
    """to_dict and from_dict are inverses for the identity, the store and the bundle."""
    public = alice_identity.public()
    assert IdentityPublicKey.from_dict(_json_roundtrip(public.to_dict())) == public

    reloaded_identity = IdentityKeyPair.from_dict(_json_roundtrip(alice_identity.to_dict()))
    assert reloaded_identity.public() == public

    reloaded_store = PreKeyStore.from_dict(_json_roundtrip(bob_store.to_dict()))
    assert reloaded_store.to_dict() == bob_store.to_dict()
    assert reloaded_store.public_signed_prekey() == bob_store.public_signed_prekey()
    assert reloaded_store.public_one_time_prekeys() == bob_store.public_one_time_prekeys()
    for prekey_id, prekey_public in bob_store.public_one_time_prekeys():
        assert public_bytes(reloaded_store.one_time_prekey(prekey_id)) == prekey_public

    for bundle in (bob_bundle, bob_bundle_no_opk):
        assert PreKeyBundle.from_dict(_json_roundtrip(bundle.to_dict())) == bundle


def test_identity_dict_matches_wire_shape(alice_identity):
    """IdentityPublicKey.to_dict is {"dh", "sig", "binding_signature"} in base64 (5.8)."""
    public = alice_identity.public()
    assert public.to_dict() == {
        "dh": b64e(public.dh),
        "sig": b64e(public.sig),
        "binding_signature": b64e(public.binding_signature),
    }


def test_bundle_dict_matches_wire_shape(bob_bundle, bob_bundle_no_opk):
    """The "bundle" JSON of section 5.8, with one_time_prekey null when there is none."""
    assert bob_bundle.to_dict() == {
        "user": "bob",
        "identity": bob_bundle.identity.to_dict(),
        "signed_prekey": {
            "id": bob_bundle.signed_prekey_id,
            "public": b64e(bob_bundle.signed_prekey),
            "signature": b64e(bob_bundle.signed_prekey_signature),
        },
        "one_time_prekey": {
            "id": bob_bundle.one_time_prekey_id,
            "public": b64e(bob_bundle.one_time_prekey),
        },
    }
    assert bob_bundle_no_opk.to_dict()["one_time_prekey"] is None


def test_from_dict_rejects_bad_lengths(alice_identity, bob_store, bob_bundle):
    """A key of 31 bytes in any dict form: EncodingError."""
    short_key = b64e(bytes(31))

    public = alice_identity.public().to_dict()
    for field in ("dh", "sig"):
        with pytest.raises(EncodingError):
            IdentityPublicKey.from_dict({**public, field: short_key})
    with pytest.raises(EncodingError):
        IdentityPublicKey.from_dict({**public, "binding_signature": b64e(bytes(63))})

    pair = alice_identity.to_dict()
    for field in ("dh_private", "sig_private"):
        with pytest.raises(EncodingError):
            IdentityKeyPair.from_dict({**pair, field: short_key})

    store = bob_store.to_dict()
    bad_one_time = [{**store["one_time"][0], "private": short_key}, *store["one_time"][1:]]
    with pytest.raises(EncodingError):
        PreKeyStore.from_dict({**store, "one_time": bad_one_time})

    bundle = bob_bundle.to_dict()
    with pytest.raises(EncodingError):
        PreKeyBundle.from_dict({**bundle, "identity": {**public, "dh": short_key}})
    with pytest.raises(EncodingError):
        PreKeyBundle.from_dict(
            {**bundle, "signed_prekey": {**bundle["signed_prekey"], "public": short_key}}
        )
    with pytest.raises(EncodingError):
        PreKeyBundle.from_dict(
            {**bundle, "one_time_prekey": {**bundle["one_time_prekey"], "public": short_key}}
        )


def test_from_dict_rejects_missing_field(alice_identity):
    """A public identity without one of its fields: EncodingError, not KeyError."""
    public = alice_identity.public().to_dict()
    for field in public:
        incomplete = {k: v for k, v in public.items() if k != field}
        with pytest.raises(EncodingError):
            IdentityPublicKey.from_dict(incomplete)
