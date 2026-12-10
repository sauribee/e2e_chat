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

KEY_LEN = 32
CURVE_TYPE = b"\x05"
_NONCE_LEN = 12


def generate_dh() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def public_bytes(key: X25519PrivateKey | Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def private_bytes(key: X25519PrivateKey | Ed25519PrivateKey) -> bytes:
    return key.private_bytes_raw()


def load_dh_private(data: bytes) -> X25519PrivateKey:
    try:
        return X25519PrivateKey.from_private_bytes(data)
    except ValueError as exc:
        raise EncodingError("Invalid X25519 private key") from exc


def load_signing_private(data: bytes) -> Ed25519PrivateKey:
    try:
        return Ed25519PrivateKey.from_private_bytes(data)
    except ValueError as exc:
        raise EncodingError("Invalid Ed25519 private key") from exc


def dh(private_key: X25519PrivateKey, public_key: bytes) -> bytes:
    if len(public_key) != KEY_LEN:
        raise EncodingError("X25519 public key must be 32 bytes")
    try:
        pub = X25519PublicKey.from_public_bytes(public_key)
        return private_key.exchange(pub)
    except ValueError as exc:
        raise EncodingError("Invalid X25519 public key or low-order output") from exc


def encode_pk(pub: bytes) -> bytes:
    if len(pub) != KEY_LEN:
        raise EncodingError("Public key must be 32 bytes")
    return CURVE_TYPE + pub


def decode_pk(data: bytes) -> bytes:
    if len(data) != KEY_LEN + 1 or data[:1] != CURVE_TYPE:
        raise EncodingError("Invalid encoded public key")
    return data[1:]


def generate_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def sign(private_key: Ed25519PrivateKey, msg: bytes) -> bytes:
    return private_key.sign(msg)


def verify(pub: bytes, sig: bytes, msg: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
    except (InvalidSignature, ValueError) as exc:
        raise SignatureError("Signature verification failed") from exc


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if salt is None:
        raise EncodingError("HKDF salt must be explicit bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def aead_encrypt(key: bytes, nonce: bytes, pt: bytes, ad: bytes) -> bytes:
    if len(key) != KEY_LEN:
        raise EncodingError("AEAD key must be 32 bytes")
    if len(nonce) != _NONCE_LEN:
        raise EncodingError("AEAD nonce must be 12 bytes")
    return AESGCM(key).encrypt(nonce, pt, ad)


def aead_decrypt(key: bytes, nonce: bytes, ct: bytes, ad: bytes) -> bytes:
    if len(key) != KEY_LEN:
        raise EncodingError("AEAD key must be 32 bytes")
    if len(nonce) != _NONCE_LEN:
        raise EncodingError("AEAD nonce must be 12 bytes")
    try:
        return AESGCM(key).decrypt(nonce, ct, ad)
    except InvalidTag as exc:
        raise DecryptionError("AEAD authentication tag verification failed") from exc


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()