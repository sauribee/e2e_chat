"""Safety numbers: a short digest of two identities that Alice and Bob compare in person.

Contract: master plan, section 5.7. Design: master plan, section 6.6, and Daniel's plan,
section 11. The algorithm is libsignal's (fingerprint version 1), checked against its test
vector in test_fingerprint.py.
"""

from e2echat.errors import EncodingError
from e2echat.primitives import sha512

VERSION = b"\x00\x00"
ITERATIONS = 5200  # as in libsignal


def fingerprint(
    stable_id: bytes,
    identity: bytes,
    iterations: int = ITERATIONS,
) -> str:
    """The 30 digits of one party, from its stable id and its public identity in bytes.

    H_0 = SHA-512(VERSION || identity || stable_id || identity) and
    H_i = SHA-512(H_(i-1) || identity), for 5200 hashes in all. The first 30 bytes of the
    last one give six blocks of 5 bytes, each written as 5 digits modulo 100000.
    """
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise EncodingError("iterations must be a positive integer")

    h = sha512(VERSION + identity + stable_id + identity)
    for _ in range(iterations - 1):
        h = sha512(h + identity)

    chunks = [f"{int.from_bytes(h[i : i + 5], 'big') % 100000:05d}" for i in range(0, 30, 5)]
    return "".join(chunks)


def safety_number(
    local_id: str,
    local_identity: bytes,
    remote_id: str,
    remote_identity: bytes,
    iterations: int = ITERATIONS,
) -> str:
    """The 60 digits shown to both parties: the two fingerprints, the smaller one first.

    Sorting makes the number independent of who computes it, so Alice and Bob see the same.
    The ids are encoded in UTF-8 as the stable ids.
    """
    fp_local = fingerprint(local_id.encode("utf-8"), local_identity, iterations)
    fp_remote = fingerprint(remote_id.encode("utf-8"), remote_identity, iterations)
    # Both halves have 30 digits, so comparing them as text compares them as numbers.
    first, second = sorted((fp_local, fp_remote))
    return first + second


def format_safety_number(number: str) -> str:
    """The 60 digits in twelve groups of five, separated by spaces, as /safety shows them."""
    if len(number) != 60 or not number.isdigit():
        raise EncodingError("Safety number must be 60 digits")
    return " ".join(number[i : i + 5] for i in range(0, 60, 5))
