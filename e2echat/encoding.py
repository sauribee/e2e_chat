import base64
import binascii

from e2echat.errors import EncodingError


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise EncodingError("Base64 input must be a string")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EncodingError("Invalid base64 data") from exc


def u16(n: int) -> bytes:
    if isinstance(n, bool) or not isinstance(n, int) or not (0 <= n < (1 << 16)):
        raise EncodingError("Value out of range for u16")
    return n.to_bytes(2, "big")


def u32(n: int) -> bytes:
    if isinstance(n, bool) or not isinstance(n, int) or not (0 <= n < (1 << 32)):
        raise EncodingError("Value out of range for u32")
    return n.to_bytes(4, "big")


def read_u32(data: bytes, offset: int = 0) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise EncodingError("Not enough bytes to read u32")
    return int.from_bytes(data[offset : offset + 4], "big")