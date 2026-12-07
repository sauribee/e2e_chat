"""Tests of encoding.py (contract at the end of section 5.1 of the master plan)."""

import pytest

from e2echat.encoding import b64d, b64e, read_u32, u16, u32
from e2echat.errors import EncodingError


def test_b64_roundtrip():
    """b64d inverts b64e, which is standard base64 with padding, as text."""
    assert b64e(b"") == ""
    assert b64e(b"\x00") == "AA=="
    assert b64e(b"\xfb\xff") == "+/8="
    for data in (b"", b"\x00", b"\xfb\xff", bytes(range(256))):
        encoded = b64e(data)
        assert isinstance(encoded, str)
        assert b64d(encoded) == data


def test_b64d_rejects_garbage():
    """Text that is not valid padded base64, or that is not a str, raises EncodingError."""
    for garbage in ("not base64!", "AA=", "A", "AA==AA==x", "-_8="):
        with pytest.raises(EncodingError):
            b64d(garbage)
    for not_text in (b"AA==", None, 7):
        with pytest.raises(EncodingError):
            b64d(not_text)


def test_u16_u32_are_big_endian():
    """u16 and u32 are unsigned big-endian integers of 2 and 4 bytes."""
    assert u16(1) == b"\x00\x01"
    assert u16(0x1234) == b"\x12\x34"
    assert u16(0xFFFF) == b"\xff\xff"
    assert u32(1) == b"\x00\x00\x00\x01"
    assert u32(0xDEADBEEF) == b"\xde\xad\xbe\xef"
    assert u32(0xFFFFFFFF) == b"\xff\xff\xff\xff"
    assert u32(0) == b"\x00\x00\x00\x00"


def test_u16_u32_reject_out_of_range():
    """A negative number or one that does not fit raises EncodingError."""
    for n in (-1, 0x10000):
        with pytest.raises(EncodingError):
            u16(n)
    for n in (-1, 0x100000000):
        with pytest.raises(EncodingError):
            u32(n)


def test_read_u32_offset_and_short_input():
    """read_u32 reads 4 big-endian bytes at the offset, or raises EncodingError if fewer remain."""
    data = bytes.fromhex("ff00011170ee")
    assert read_u32(data, 1) == 70000
    assert read_u32(data, 0) == 0xFF000111
    assert read_u32(data, 2) == 0x011170EE
    assert read_u32(u32(70000), 0) == 70000
    with pytest.raises(EncodingError):
        read_u32(data, 3)
    with pytest.raises(EncodingError):
        read_u32(b"\x00\x00\x00", 0)
