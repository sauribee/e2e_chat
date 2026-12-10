"""Format helpers used by every module: base64 and big-endian unsigned integers.

Contract: master plan, section 5.1. Design: Daniel's plan, section 7.
Standard library only; every malformed input raises EncodingError.
"""

import base64
import binascii

from e2echat.errors import EncodingError


def b64e(data: bytes) -> str:
    """Standard base64 with padding, as text: the form of every binary field in JSON."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Inverse of b64e; EncodingError if text is not a str or not valid base64."""
    if not isinstance(text, str):
        raise EncodingError("Base64 input must be a string")
    try:
        # validate=True rejects characters outside the alphabet instead of skipping them.
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EncodingError("Invalid base64 data") from exc


def u16(n: int) -> bytes:
    """n as 2 bytes big endian; EncodingError if n is not an int in [0, 2^16 - 1]."""
    # bool is a subclass of int, but True is never a valid length or counter.
    if isinstance(n, bool) or not isinstance(n, int) or not (0 <= n < (1 << 16)):
        raise EncodingError("Value out of range for u16")
    return n.to_bytes(2, "big")


def u32(n: int) -> bytes:
    """n as 4 bytes big endian; EncodingError if n is not an int in [0, 2^32 - 1]."""
    if isinstance(n, bool) or not isinstance(n, int) or not (0 <= n < (1 << 32)):
        raise EncodingError("Value out of range for u32")
    return n.to_bytes(4, "big")


def read_u32(data: bytes, offset: int = 0) -> int:
    """The u32 big endian at data[offset:offset + 4]; EncodingError if fewer bytes remain."""
    if offset < 0 or offset + 4 > len(data):
        raise EncodingError("Not enough bytes to read u32")
    return int.from_bytes(data[offset : offset + 4], "big")
