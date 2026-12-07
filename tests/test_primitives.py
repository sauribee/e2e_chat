"""Tests of primitives.py (contract in section 5.1 of the master plan).

Known vectors of section 7.1 of the master plan, with the values of section 6 of
Daniel's plan, written by hand: they pin the order of the arguments, the encoding and
the lengths of every wrapper over the cryptography library.
"""

import ast
import os
from pathlib import Path

import pytest

from e2echat.errors import DecryptionError, EncodingError, SignatureError
from e2echat.primitives import (
    CURVE_TYPE,
    KEY_LEN,
    aead_decrypt,
    aead_encrypt,
    decode_pk,
    dh,
    encode_pk,
    generate_dh,
    generate_signing_key,
    hkdf_sha256,
    hmac_sha256,
    load_dh_private,
    load_signing_private,
    private_bytes,
    public_bytes,
    sha512,
    sign,
    verify,
)

PACKAGE = Path(__file__).resolve().parent.parent / "e2echat"

# RFC 7748, section 6.1
X25519_ALICE_PRIVATE = bytes.fromhex(
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
)
X25519_ALICE_PUBLIC = bytes.fromhex(
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
)
X25519_BOB_PRIVATE = bytes.fromhex(
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
)
X25519_BOB_PUBLIC = bytes.fromhex(
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
)
X25519_SHARED = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

# RFC 8032, section 7.1, test 1 (empty message)
ED25519_SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
ED25519_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
ED25519_SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
    "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)

# RFC 5869, appendix A.1
HKDF_IKM = b"\x0b" * 22
HKDF_SALT = bytes.fromhex("000102030405060708090a0b0c")
HKDF_INFO = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
HKDF_OKM = bytes.fromhex(
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
)

# RFC 4231, test case 2
HMAC_KEY = b"Jefe"
HMAC_DATA = b"what do ya want for nothing?"
HMAC_TAG = bytes.fromhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

# FIPS 180, SHA-512 of "abc"
SHA512_ABC = bytes.fromhex(
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
)


# ---------------------------------------------------------------------- X25519


def test_x25519_rfc7748_public_keys():
    """The two public keys of RFC 7748 section 6.1 come from their private keys."""
    assert public_bytes(load_dh_private(X25519_ALICE_PRIVATE)) == X25519_ALICE_PUBLIC
    assert public_bytes(load_dh_private(X25519_BOB_PRIVATE)) == X25519_BOB_PUBLIC


def test_x25519_rfc7748_shared_secret():
    """dh gives the shared secret of RFC 7748 in both directions."""
    alice = load_dh_private(X25519_ALICE_PRIVATE)
    bob = load_dh_private(X25519_BOB_PRIVATE)
    assert dh(alice, X25519_BOB_PUBLIC) == X25519_SHARED
    assert dh(bob, X25519_ALICE_PUBLIC) == X25519_SHARED


def test_dh_rejects_wrong_length():
    """A 31-byte or 33-byte public key raises EncodingError."""
    private = generate_dh()
    with pytest.raises(EncodingError):
        dh(private, X25519_BOB_PUBLIC[:31])
    with pytest.raises(EncodingError):
        dh(private, X25519_BOB_PUBLIC + b"\x00")


def test_dh_rejects_zero_public_key():
    """The all-zero public key, which gives a null shared secret, raises EncodingError."""
    with pytest.raises(EncodingError):
        dh(generate_dh(), bytes(32))


def test_encode_decode_pk():
    """decode_pk inverts encode_pk; a bad prefix or length raises EncodingError."""
    encoded = encode_pk(X25519_BOB_PUBLIC)
    assert CURVE_TYPE == b"\x05"
    assert len(encoded) == 33
    assert encoded == b"\x05" + X25519_BOB_PUBLIC
    assert decode_pk(encoded) == X25519_BOB_PUBLIC
    with pytest.raises(EncodingError):
        decode_pk(b"\x06" + X25519_BOB_PUBLIC)
    with pytest.raises(EncodingError):
        decode_pk(encoded[:32])
    with pytest.raises(EncodingError):
        decode_pk(encoded + b"\x00")
    with pytest.raises(EncodingError):
        encode_pk(X25519_BOB_PUBLIC[:31])


# --------------------------------------------------------------------- Ed25519


def test_ed25519_rfc8032_test1():
    """Public key and signature of the empty message, RFC 8032 test 1."""
    key = load_signing_private(ED25519_SECRET)
    assert public_bytes(key) == ED25519_PUBLIC
    assert sign(key, b"") == ED25519_SIGNATURE
    verify(ED25519_PUBLIC, ED25519_SIGNATURE, b"")


def test_verify_raises_signature_error():
    """A changed signature or message, or a bad key or signature length: SignatureError."""
    key = generate_signing_key()
    public = public_bytes(key)
    signature = sign(key, b"message")
    assert len(signature) == 64
    verify(public, signature, b"message")
    tampered = bytes([signature[0] ^ 1]) + signature[1:]
    with pytest.raises(SignatureError):
        verify(public, tampered, b"message")
    with pytest.raises(SignatureError):
        verify(public, signature, b"messagf")
    with pytest.raises(SignatureError):
        verify(public, signature[:63], b"message")
    with pytest.raises(SignatureError):
        verify(public[:31], signature, b"message")


# ------------------------------------------------------------ hashes and KDFs


def test_hkdf_rfc5869_a1():
    """The 42 bytes of RFC 5869 appendix A.1, with the material first and the salt second."""
    assert hkdf_sha256(HKDF_IKM, HKDF_SALT, HKDF_INFO, 42) == HKDF_OKM


def test_hmac_rfc4231_case2():
    """Test case 2 of RFC 4231 (key "Jefe")."""
    assert hmac_sha256(HMAC_KEY, HMAC_DATA) == HMAC_TAG


def test_sha512_abc():
    """SHA-512 of "abc", the example of FIPS 180."""
    assert sha512(b"abc") == SHA512_ABC


# --------------------------------------------------------------------- AES-GCM


def test_aead_roundtrip_and_length():
    """aead_decrypt inverts aead_encrypt and the output is the plaintext plus 16 bytes."""
    key, nonce = os.urandom(32), os.urandom(12)
    for plaintext in (b"", b"hola", bytes(1000)):
        ciphertext = aead_encrypt(key, nonce, plaintext, b"associated")
        assert len(ciphertext) == len(plaintext) + 16
        assert aead_decrypt(key, nonce, ciphertext, b"associated") == plaintext


def test_aead_tampering_raises_decryption_error():
    """A changed ciphertext, associated data or nonce raises DecryptionError."""
    key, nonce = os.urandom(32), os.urandom(12)
    ciphertext = aead_encrypt(key, nonce, b"secret", b"ad")
    with pytest.raises(DecryptionError):
        aead_decrypt(key, nonce, bytes([ciphertext[0] ^ 1]) + ciphertext[1:], b"ad")
    with pytest.raises(DecryptionError):
        aead_decrypt(key, nonce, ciphertext, b"ae")
    with pytest.raises(DecryptionError):
        aead_decrypt(key, bytes([nonce[0] ^ 1]) + nonce[1:], ciphertext, b"ad")


# --------------------------------------------------------- private keys on disk


def test_private_bytes_roundtrip():
    """load_dh_private and load_signing_private give back keys with the same public key."""
    assert KEY_LEN == 32
    dh_key = generate_dh()
    raw = private_bytes(dh_key)
    assert len(raw) == 32
    assert len(public_bytes(dh_key)) == 32
    assert public_bytes(load_dh_private(raw)) == public_bytes(dh_key)

    signing_key = generate_signing_key()
    raw = private_bytes(signing_key)
    assert len(raw) == 32
    assert public_bytes(load_signing_private(raw)) == public_bytes(signing_key)


# ----------------------------------------------------------------- the one rule


def _imports_cryptography(source: str) -> bool:
    """Whether a module's source imports the cryptography library anywhere."""
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        else:
            continue
        if any(name == "cryptography" or name.startswith("cryptography.") for name in names):
            return True
    return False


def test_only_primitives_imports_cryptography():
    """No module of e2echat/ but primitives.py imports cryptography."""
    offenders = [
        path.relative_to(PACKAGE).as_posix()
        for path in sorted(PACKAGE.rglob("*.py"))
        if path.name != "primitives.py"
        and _imports_cryptography(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []
    assert _imports_cryptography((PACKAGE / "primitives.py").read_text(encoding="utf-8"))
