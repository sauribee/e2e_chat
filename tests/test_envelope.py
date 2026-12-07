"""Tests of envelope.py (master plan, sections 5.2, 5.5 and 6.5)."""

import dataclasses
import random

import pytest

from e2echat.envelope import (
    HEADER_LEN,
    Header,
    concat,
    message_keys,
    open_sealed,
    seal,
)
from e2echat.errors import DecryptionError, EncodingError
from e2echat.primitives import hkdf_sha256

# Known-answer vector, computed once with the cryptography library alone (not with e2echat):
# MK = 00 01 .. 1f, header dh = 20 21 .. 3f, pn = 1, n = 2, AD = b"AD", plaintext b"hi Bob".
KAT_MK = bytes(range(32))
KAT_KEY = bytes.fromhex("1338e20c8b95b5bf3427c308849b8cf32f2c772bf8f19846da75520bc2a71b0f")
KAT_NONCE = bytes.fromhex("44f9f158b8c238d49aded379")
KAT_DH = bytes(range(32, 64))
KAT_ASSOCIATED = b"\x00\x02" + b"AD" + KAT_DH + b"\x00\x00\x00\x01" + b"\x00\x00\x00\x02"
KAT_PLAINTEXT = b"hi Bob"
KAT_CIPHERTEXT = bytes.fromhex("1adc519d4d5f8e952349dd50c2096365bc625e1ad168")


def _random_header(rng: random.Random) -> Header:
    """A header with random fields, drawn from a seeded generator."""
    return Header(rng.randbytes(32), rng.randrange(1 << 32), rng.randrange(1 << 32))


def _parse_concat(data: bytes) -> tuple[bytes, Header]:
    """Inverse of CONCAT written from section 5.2, independent of envelope.concat."""
    ad_len = int.from_bytes(data[:2], "big")
    assert len(data) == 2 + ad_len + 40
    rest = data[2 + ad_len :]
    header = Header(rest[:32], int.from_bytes(rest[32:36], "big"), int.from_bytes(rest[36:], "big"))
    return data[2 : 2 + ad_len], header


def test_header_len_constant():
    """HEADER_LEN is 40: a 32-byte ratchet key and two 4-byte counters."""
    assert HEADER_LEN == 40


def test_header_roundtrip():
    """Header.from_bytes(h.to_bytes()) == h, including the extreme counter values."""
    rng = random.Random(4)
    headers = [
        Header(bytes(32), 0, 0),
        Header(b"\xff" * 32, 0xFFFFFFFF, 0xFFFFFFFF),
        *(_random_header(rng) for _ in range(50)),
    ]
    for h in headers:
        data = h.to_bytes()
        assert len(data) == 40
        assert Header.from_bytes(data) == h


def test_header_layout():
    """40 bytes: dh, pn and n in that order, the counters big endian."""
    h = Header(bytes(range(32)), 0x01020304, 0xA0B0C0D0)
    assert h.to_bytes() == bytes(range(32)) + bytes.fromhex("01020304") + bytes.fromhex("a0b0c0d0")
    assert Header(bytes(32), 1, 2).to_bytes() == bytes(32) + b"\x00\x00\x00\x01\x00\x00\x00\x02"
    parsed = Header.from_bytes(b"\x07" * 32 + b"\x00\x00\x01\x00" + b"\x00\x01\x00\x00")
    assert parsed == Header(b"\x07" * 32, 256, 65536)


def test_header_rejects_wrong_length():
    """from_bytes with 39 or 41 bytes (or none) raises EncodingError."""
    for size in (0, 39, 41, 80):
        with pytest.raises(EncodingError):
            Header.from_bytes(bytes(size))


def test_header_to_bytes_rejects_bad_fields():
    """to_bytes raises EncodingError if dh is not 32 bytes or a counter does not fit in u32."""
    for bad in (
        Header(bytes(31), 0, 0),
        Header(bytes(33), 0, 0),
        Header(bytes(32), -1, 0),
        Header(bytes(32), 0, 1 << 32),
    ):
        with pytest.raises(EncodingError):
            bad.to_bytes()


def test_header_is_frozen_and_hashable():
    """Equal fields give equal headers, usable as dict keys; fields cannot be reassigned."""
    a = Header(b"\x01" * 32, 3, 4)
    b = Header(b"\x01" * 32, 3, 4)
    assert a == b
    assert hash(a) == hash(b)
    assert {a: "x"}[b] == "x"
    assert a != Header(b"\x01" * 32, 3, 5)
    with pytest.raises(dataclasses.FrozenInstanceError):
        a.n = 5  # type: ignore[misc]


def test_concat_has_length_prefix():
    """The first two bytes are u16(len(ad)), big endian."""
    h = Header(bytes(32), 0, 0)
    assert concat(b"", h)[:2] == b"\x00\x00"
    assert concat(b"AD", h)[:2] == b"\x00\x02"
    assert concat(bytes(130), h)[:2] == b"\x00\x82"
    assert concat(bytes(0x1234), h)[:2] == b"\x12\x34"


def test_concat_layout():
    """CONCAT is the length prefix, ad and the header: 2 + |ad| + 40 bytes."""
    assert concat(b"AD", Header(KAT_DH, 1, 2)) == KAT_ASSOCIATED
    ad = bytes(130)
    out = concat(ad, Header(KAT_DH, 0, 7))
    assert len(out) == 2 + 130 + 40
    assert out == b"\x00\x82" + ad + KAT_DH + b"\x00\x00\x00\x00" + b"\x00\x00\x00\x07"


def test_concat_is_injective():
    """Distinct (ad, header) pairs never give the same bytes, even when one ad prefixes another."""
    rng = random.Random(17)
    base = _random_header(rng)
    hb = base.to_bytes()
    pairs = [
        # ad2 extends ad1 with the first bytes of the header: without the prefix these could
        # be read as the same stream split at another point.
        (b"", base),
        (b"A", base),
        (b"AB", base),
        (b"A" + hb[:1], Header(hb[1:33], base.pn, base.n)),
        (b"A" + hb[:4], Header(hb[4:36], base.pn, base.n)),
        (b"\x00", Header(bytes(32), 0, 0)),
        (b"", Header(b"\x00" + bytes(31), 0, 0)),
    ]
    for _ in range(200):
        ad = rng.randbytes(rng.randrange(0, 140))
        pairs.append((ad, _random_header(rng)))
        pairs.append((ad[: rng.randrange(len(ad) + 1)], _random_header(rng)))
    distinct = {(ad, h) for ad, h in pairs}
    outputs = {concat(ad, h) for ad, h in distinct}
    assert len(outputs) == len(distinct)
    for ad, h in distinct:
        assert _parse_concat(concat(ad, h)) == (ad, h)


def test_message_keys_split():
    """32 and 12 bytes, equal to hkdf_sha256(mk, bytes(32), b"E2EChat_MessageKeys", 44) split."""
    rng = random.Random(8)
    for _ in range(10):
        mk = rng.randbytes(32)
        key, nonce = message_keys(mk)
        okm = hkdf_sha256(mk, bytes(32), b"E2EChat_MessageKeys", 44)
        assert len(key) == 32
        assert len(nonce) == 12
        assert (key, nonce) == (okm[:32], okm[32:])


def test_message_keys_known_answer():
    """The key and nonce for MK = 00..1f match the vector computed with cryptography alone."""
    assert message_keys(KAT_MK) == (KAT_KEY, KAT_NONCE)


def test_seal_known_answer():
    """seal gives the AES-GCM vector computed with cryptography alone; open_sealed reads it."""
    associated = concat(b"AD", Header(KAT_DH, 1, 2))
    assert seal(KAT_MK, KAT_PLAINTEXT, associated) == KAT_CIPHERTEXT
    assert open_sealed(KAT_MK, KAT_CIPHERTEXT, associated) == KAT_PLAINTEXT


def test_seal_open_roundtrip():
    """open_sealed inverts seal; the ciphertext is the plaintext length plus a 16-byte tag."""
    rng = random.Random(23)
    for size in (0, 1, 15, 16, 17, 1000):
        mk = rng.randbytes(32)
        plaintext = rng.randbytes(size)
        associated = concat(rng.randbytes(130), _random_header(rng))
        ciphertext = seal(mk, plaintext, associated)
        assert len(ciphertext) == size + 16
        assert open_sealed(mk, ciphertext, associated) == plaintext


def test_seal_is_deterministic():
    """The nonce comes from MK (deviation D3): same inputs, same ciphertext; another MK differs."""
    associated = concat(b"AD", Header(KAT_DH, 1, 2))
    assert seal(KAT_MK, b"same", associated) == seal(KAT_MK, b"same", associated)
    other_mk = bytes(31) + b"\x01"
    assert seal(other_mk, b"same", associated) != seal(KAT_MK, b"same", associated)


def test_open_rejects_tampering():
    """A changed ciphertext, tag or associated data, or a wrong key, raises DecryptionError."""
    associated = KAT_ASSOCIATED
    for i in range(len(KAT_CIPHERTEXT)):
        tampered = bytearray(KAT_CIPHERTEXT)
        tampered[i] ^= 0x01
        with pytest.raises(DecryptionError):
            open_sealed(KAT_MK, bytes(tampered), associated)
    for bad_ciphertext in (b"", KAT_CIPHERTEXT[:15], KAT_CIPHERTEXT[:-1], KAT_CIPHERTEXT + b"\x00"):
        with pytest.raises(DecryptionError):
            open_sealed(KAT_MK, bad_ciphertext, associated)
    for i in range(len(associated)):
        tampered = bytearray(associated)
        tampered[i] ^= 0x80
        with pytest.raises(DecryptionError):
            open_sealed(KAT_MK, KAT_CIPHERTEXT, bytes(tampered))
    with pytest.raises(DecryptionError):
        open_sealed(bytes(31) + b"\x01", KAT_CIPHERTEXT, associated)


def test_open_rejects_changed_header_fields():
    """Eve cannot change the ratchet key, pn or n, nor move the message to another AD (6.5)."""
    h = Header(KAT_DH, 1, 2)
    ciphertext = seal(KAT_MK, KAT_PLAINTEXT, concat(b"AD", h))
    for forged_ad, forged in (
        (b"AD", Header(bytes(32), 1, 2)),
        (b"AD", Header(KAT_DH, 0, 2)),
        (b"AD", Header(KAT_DH, 1, 3)),
        (b"AE", h),
        (b"ADX", h),
        (b"", h),
    ):
        with pytest.raises(DecryptionError):
            open_sealed(KAT_MK, ciphertext, concat(forged_ad, forged))
