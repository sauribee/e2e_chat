from e2echat.errors import EncodingError
from e2echat.primitives import sha512

VERSION = b"\x00\x00"
ITERATIONS = 5200


def fingerprint(
    stable_id: bytes,
    identity: bytes,
    iterations: int = ITERATIONS,
) -> str:
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise EncodingError("iterations must be a positive integer")

    h = sha512(VERSION + identity + stable_id + identity)
    for _ in range(iterations - 1):
        h = sha512(h + identity)

    chunks = [
        f"{int.from_bytes(h[i : i + 5], 'big') % 100000:05d}"
        for i in range(0, 30, 5)
    ]
    return "".join(chunks)


def safety_number(
    local_id: str,
    local_identity: bytes,
    remote_id: str,
    remote_identity: bytes,
    iterations: int = ITERATIONS,
) -> str:
    fp_local = fingerprint(local_id.encode("utf-8"), local_identity, iterations)
    fp_remote = fingerprint(remote_id.encode("utf-8"), remote_identity, iterations)
    first, second = sorted((fp_local, fp_remote))
    return first + second


def format_safety_number(number: str) -> str:
    if len(number) != 60 or not number.isdigit():
        raise EncodingError("Safety number must be 60 digits")
    return " ".join(number[i : i + 5] for i in range(0, 60, 5))