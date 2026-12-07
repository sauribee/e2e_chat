"""Message envelope: ratchet header, associated data and per-message AEAD.

Contract: master plan, section 5.5 (signatures) and section 5.2 (byte formats).
Design: master plan, section 6.5, and deviations D2 (AES-GCM) and D3 (nonce derived from MK).
Pure core: no network, no disk, no print; errors are raised for the caller to handle.
"""

from __future__ import annotations

from dataclasses import dataclass

from e2echat.encoding import read_u32, u16, u32
from e2echat.errors import EncodingError
from e2echat.primitives import KEY_LEN, aead_decrypt, aead_encrypt, hkdf_sha256

HEADER_LEN = 40

_MESSAGE_KEYS_INFO = b"E2EChat_MessageKeys"
_AES_KEY_LEN = 32
_NONCE_LEN = 12


@dataclass(frozen=True)
class Header:
    """Double Ratchet header sent in the clear but authenticated as associated data (5.2)."""

    dh: bytes  # sender's current ratchet public key, 32 bytes
    pn: int  # number of messages in the sender's previous sending chain
    n: int  # message number in the current sending chain

    def to_bytes(self) -> bytes:
        """Serialize as dh || pn || n, the counters as u32 big endian (40 bytes)."""
        if len(self.dh) != KEY_LEN:
            raise EncodingError(f"header dh of {len(self.dh)} bytes instead of {KEY_LEN}")
        return bytes(self.dh) + u32(self.pn) + u32(self.n)

    @staticmethod
    def from_bytes(data: bytes) -> Header:
        """Parse a 40-byte header; raise EncodingError on any other length."""
        if len(data) != HEADER_LEN:
            raise EncodingError(f"header of {len(data)} bytes instead of {HEADER_LEN}")
        data = bytes(data)
        return Header(data[:KEY_LEN], read_u32(data, KEY_LEN), read_u32(data, KEY_LEN + 4))


def concat(ad: bytes, header: Header) -> bytes:
    """CONCAT(ad, header) = u16(len(ad)) || ad || header (Double Ratchet spec, 3.1).

    The length prefix makes the encoding injective even though ad is not self-delimiting.
    """
    return u16(len(ad)) + bytes(ad) + header.to_bytes()


def message_keys(mk: bytes) -> tuple[bytes, bytes]:
    """Derive (AES-256 key, 12-byte nonce) from a message key with HKDF (6.5, deviation D3)."""
    okm = hkdf_sha256(mk, bytes(32), _MESSAGE_KEYS_INFO, _AES_KEY_LEN + _NONCE_LEN)
    return okm[:_AES_KEY_LEN], okm[_AES_KEY_LEN:]


def seal(mk: bytes, plaintext: bytes, associated: bytes) -> bytes:
    """Encrypt with AES-GCM under the keys derived from mk; returns ciphertext || tag (6.5)."""
    key, nonce = message_keys(mk)
    return aead_encrypt(key, nonce, plaintext, associated)


def open_sealed(mk: bytes, ciphertext: bytes, associated: bytes) -> bytes:
    """Decrypt and authenticate a sealed message; DecryptionError propagates on failure (6.5)."""
    key, nonce = message_keys(mk)
    return aead_decrypt(key, nonce, ciphertext, associated)
