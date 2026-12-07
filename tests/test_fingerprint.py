"""Tests of fingerprint.py (contract in section 5.7 of the master plan, design in 6.6).

The libsignal vector fingerprint_test_v1 (section 7.1), with the 33-byte identities of
section 11 of Daniel's plan, and the properties that make the number comparable aloud.
"""

from e2echat.fingerprint import (
    ITERATIONS,
    VERSION,
    fingerprint,
    format_safety_number,
    safety_number,
)
from e2echat.keys import IdentityKeyPair

# libsignal, fingerprint_test_v1: 33-byte identities, 5200 iterations
LIBSIGNAL_ALICE_ID = "+14152222222"
LIBSIGNAL_ALICE_IDENTITY = bytes.fromhex(
    "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868"
)
LIBSIGNAL_BOB_ID = "+14153333333"
LIBSIGNAL_BOB_IDENTITY = bytes.fromhex(
    "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b"
)
LIBSIGNAL_SAFETY_NUMBER = "300354477692869396892869876765458257569162576843440918079131"
LIBSIGNAL_FORMATTED = "30035 44776 92869 39689 28698 76765 45825 75691 62576 84344 09180 79131"


def test_constants():
    """5200 iterations and version 0x0000, as in libsignal."""
    assert ITERATIONS == 5200
    assert VERSION == b"\x00\x00"


def test_libsignal_vector():
    """The safety number of libsignal's fingerprint_test_v1, from either side."""
    assert (
        safety_number(
            LIBSIGNAL_ALICE_ID, LIBSIGNAL_ALICE_IDENTITY, LIBSIGNAL_BOB_ID, LIBSIGNAL_BOB_IDENTITY
        )
        == LIBSIGNAL_SAFETY_NUMBER
    )
    assert (
        safety_number(
            LIBSIGNAL_BOB_ID, LIBSIGNAL_BOB_IDENTITY, LIBSIGNAL_ALICE_ID, LIBSIGNAL_ALICE_IDENTITY
        )
        == LIBSIGNAL_SAFETY_NUMBER
    )


def test_libsignal_halves_are_the_fingerprints():
    """Each 30-digit half of the libsignal number is one party's fingerprint."""
    halves = {LIBSIGNAL_SAFETY_NUMBER[:30], LIBSIGNAL_SAFETY_NUMBER[30:]}
    alice = fingerprint(LIBSIGNAL_ALICE_ID.encode("utf-8"), LIBSIGNAL_ALICE_IDENTITY)
    bob = fingerprint(LIBSIGNAL_BOB_ID.encode("utf-8"), LIBSIGNAL_BOB_IDENTITY)
    assert {alice, bob} == halves


def test_same_number_both_ways(alice_identity, bob_identity):
    """Alice and Bob compute the same 60 digits from their two sides."""
    alice = alice_identity.public().to_bytes()
    bob = bob_identity.public().to_bytes()
    assert safety_number("alice", alice, "bob", bob) == safety_number("bob", bob, "alice", alice)


def test_smaller_half_first(alice_identity, bob_identity):
    """The number is the two fingerprints with the smaller one first."""
    alice = alice_identity.public().to_bytes()
    bob = bob_identity.public().to_bytes()
    number = safety_number("alice", alice, "bob", bob)
    halves = sorted([fingerprint(b"alice", alice), fingerprint(b"bob", bob)])
    assert number == halves[0] + halves[1]


def test_changes_with_either_identity(alice_identity, bob_identity):
    """Replacing either identity, as Eve does in the MITM scene, changes the number."""
    alice = alice_identity.public().to_bytes()
    bob = bob_identity.public().to_bytes()
    eve = IdentityKeyPair.generate().public().to_bytes()
    number = safety_number("alice", alice, "bob", bob)
    assert safety_number("alice", alice, "bob", eve) != number
    assert safety_number("alice", eve, "bob", bob) != number


def test_fingerprint_is_30_digits(alice_identity, bob_identity):
    """A fingerprint has 30 decimal digits and a safety number 60."""
    alice = alice_identity.public().to_bytes()
    bob = bob_identity.public().to_bytes()
    one = fingerprint(b"alice", alice)
    assert len(one) == 30
    assert one.isdigit()
    number = safety_number("alice", alice, "bob", bob)
    assert len(number) == 60
    assert number.isdigit()


def test_format_has_twelve_groups():
    """format_safety_number gives twelve groups of five digits separated by spaces."""
    formatted = format_safety_number(LIBSIGNAL_SAFETY_NUMBER)
    assert formatted == LIBSIGNAL_FORMATTED
    groups = formatted.split(" ")
    assert len(groups) == 12
    assert all(len(group) == 5 for group in groups)
