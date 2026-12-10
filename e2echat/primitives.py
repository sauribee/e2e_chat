"""Thin wrappers over the cryptography library: X25519, Ed25519, HKDF, HMAC, AES-GCM, SHA-512.

Contract: master plan, sections 5.1 and 5.2. Design: Daniel's plan, section 6.
This is the only module that imports cryptography: every other module calls these functions,
so the byte formats live in one place and the library's exceptions are translated here to
the ones in errors.py.
"""

import hashlib

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from e2echat.errors import DecryptionError, EncodingError, SignatureError

KEY_LEN = 32  # X25519 keys, root keys, chain keys, message keys
CURVE_TYPE = b"\x05"  # first byte of Encode(PK), as in libsignal (deviation D4)
_NONCE_LEN = 12


def generate_dh() -> X25519PrivateKey:
    """A fresh X25519 key pair."""
    return X25519PrivateKey.generate()


def public_bytes(private_key: X25519PrivateKey | Ed25519PrivateKey) -> bytes:
    """The raw public key of an X25519 or Ed25519 private key, 32 bytes."""
    return private_key.public_key().public_bytes_raw()


def private_bytes(private_key: X25519PrivateKey | Ed25519PrivateKey) -> bytes:
    """The raw private key, 32 bytes: only for to_dict and the owner's state file."""
    return private_key.private_bytes_raw()


def load_dh_private(data: bytes) -> X25519PrivateKey:
    """Inverse of private_bytes for X25519; EncodingError if data is not 32 bytes."""
    try:
        return X25519PrivateKey.from_private_bytes(data)
    except ValueError as exc:
        raise EncodingError("Invalid X25519 private key") from exc


def load_signing_private(data: bytes) -> Ed25519PrivateKey:
    """Inverse of private_bytes for Ed25519; EncodingError if data is not 32 bytes."""
    try:
        return Ed25519PrivateKey.from_private_bytes(data)
    except ValueError as exc:
        raise EncodingError("Invalid Ed25519 private key") from exc


def dh(private_key: X25519PrivateKey, public_key: bytes) -> bytes:
    """X25519 shared secret, 32 bytes.

    EncodingError if public_key is not 32 bytes or the result is null, which is what a key
    of small order gives: the library then raises ValueError.
    """
    if len(public_key) != KEY_LEN:
        raise EncodingError("X25519 public key must be 32 bytes")
    try:
        pub = X25519PublicKey.from_public_bytes(public_key)
        return private_key.exchange(pub)
    except ValueError as exc:
        raise EncodingError("Invalid X25519 public key or low-order output") from exc


def encode_pk(public_key: bytes) -> bytes:
    """Encode(PK) = CURVE_TYPE || public_key, 33 bytes (section 5.2, deviation D4)."""
    if len(public_key) != KEY_LEN:
        raise EncodingError("Public key must be 32 bytes")
    return CURVE_TYPE + public_key


def decode_pk(data: bytes) -> bytes:
    """Inverse of encode_pk; EncodingError if data is not 33 bytes starting with 0x05."""
    if len(data) != KEY_LEN + 1 or data[:1] != CURVE_TYPE:
        raise EncodingError("Invalid encoded public key")
    return data[1:]


def generate_signing_key() -> Ed25519PrivateKey:
    """A fresh Ed25519 signing key, the IK_sig of an identity (deviation D1)."""
    return Ed25519PrivateKey.generate()


def sign(private_key: Ed25519PrivateKey, message: bytes) -> bytes:
    """Ed25519 signature of message, 64 bytes."""
    return private_key.sign(message)


def verify(public_key: bytes, signature: bytes, message: bytes) -> None:
    """Check an Ed25519 signature; raises SignatureError on any failure.

    A bad signature and a key or signature of the wrong length are the same error for the
    caller: the signature does not verify.
    """
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError) as exc:
        raise SignatureError("Signature verification failed") from exc


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF with SHA-256 (RFC 5869): length bytes from the input key material ikm.

    The salt is always explicit in the project; None is refused instead of meaning zeros.
    """
    if salt is None:
        raise EncodingError("HKDF salt must be explicit bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA-256 of data under key, 32 bytes."""
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, ad: bytes) -> bytes:
    """AES-256-GCM: ciphertext || 16-byte tag, authenticating ad too (deviation D2).

    EncodingError if the key is not 32 bytes or the nonce not 12.
    """
    if len(key) != KEY_LEN:
        raise EncodingError("AEAD key must be 32 bytes")
    if len(nonce) != _NONCE_LEN:
        raise EncodingError("AEAD nonce must be 12 bytes")
    return AESGCM(key).encrypt(nonce, plaintext, ad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, ad: bytes) -> bytes:
    """Inverse of aead_encrypt; DecryptionError if the tag does not verify.

    EncodingError if the key is not 32 bytes or the nonce not 12.
    """
    if len(key) != KEY_LEN:
        raise EncodingError("AEAD key must be 32 bytes")
    if len(nonce) != _NONCE_LEN:
        raise EncodingError("AEAD nonce must be 12 bytes")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, ad)
    except InvalidTag as exc:
        raise DecryptionError("AEAD authentication tag verification failed") from exc


def sha512(data: bytes) -> bytes:
    """SHA-512 of data, 64 bytes, for the safety numbers."""
    return hashlib.sha512(data).digest()
