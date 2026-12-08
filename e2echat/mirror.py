"""Eve's passive mirror: the victim's receiving logic replayed over a stolen state.

Contract: master plan, section 5.13 (signatures) and 5.9 (reasons). Design: master plan,
section 6.9, and Juan's plan, section 7. The mirror never injects anything and never
modifies the stolen ratchet it is given: it works on its own copies.
Pure core: no network, no disk, no print.
"""

from __future__ import annotations

from dataclasses import dataclass

from e2echat.envelope import Header, concat, open_sealed
from e2echat.errors import E2EChatError
from e2echat.primitives import public_bytes
from e2echat.ratchet import (
    MAX_SKIP,
    MAX_SKIPPED_TOTAL,
    PATH_CURRENT_CHAIN,
    PATH_NEW_CHAIN,
    PATH_SKIPPED,
    DoubleRatchet,
    kdf_ck,
)

REASONS = (
    "skipped_key",
    "sending_chain",
    "receiving_chain",
    "stolen_ratchet_key",
    "deleted_key",
    "new_ratchet_key",
)

# The path of decrypt_explained, for a message the victim received, as a reason (5.9).
_PATH_REASONS = {
    PATH_SKIPPED: "skipped_key",
    PATH_CURRENT_CHAIN: "receiving_chain",
    PATH_NEW_CHAIN: "stolen_ratchet_key",
}


@dataclass(frozen=True)
class Attempt:
    """What Eve got from one recorded message (5.13)."""

    readable: bool
    plaintext: bytes | None
    reason: str  # one of REASONS


class PassiveMirror:
    """The victim's receiving logic over a stolen ratchet, in both directions (6.9).

    Keeps two things apart (Juan's plan, section 7): a private copy of the stolen ratchet,
    for what the victim receives, and the stolen sending chain (public DHs, CKs and Ns,
    plus its own skipped sending keys), for what the victim sends.
    """

    def __init__(self, stolen: DoubleRatchet, ad: bytes) -> None:
        self.ad = ad
        self._recv = DoubleRatchet.from_dict(stolen.to_dict())
        self._send_dh = public_bytes(stolen.DHs)
        self._send_ck = stolen.CKs
        self._send_n = stolen.Ns
        self._send_skipped: dict[int, bytes] = {}

    def attempt(
        self, header: Header, ciphertext: bytes, *, sent_by_victim: bool, after_theft: bool
    ) -> Attempt:
        """Try one recorded message; never raises for a message Eve cannot read.

        An unreadable message is new_ratchet_key after the theft and deleted_key before.
        """
        if sent_by_victim:
            plaintext = self._open_sent(header, ciphertext)
            if plaintext is not None:
                return Attempt(True, plaintext, "sending_chain")
        else:
            try:
                plaintext, path = self._recv.decrypt_explained(header, ciphertext, self.ad)
            except E2EChatError:
                pass
            else:
                return Attempt(True, plaintext, _PATH_REASONS[path])
        return Attempt(False, None, "new_ratchet_key" if after_theft else "deleted_key")

    def _open_sent(self, header: Header, ciphertext: bytes) -> bytes | None:
        """Open a message of the victim with the stolen sending chain, or return None.

        Transactional like decrypt: the chain advances, storing the keys it skips within
        MAX_SKIP and MAX_SKIPPED_TOTAL, only if the envelope opens.
        """
        if header.dh != self._send_dh or self._send_ck is None:
            return None
        ck, n, skipped = self._send_ck, self._send_n, dict(self._send_skipped)
        mk = skipped.pop(header.n, None)
        if mk is None:
            missing = header.n - n
            if missing < 0 or missing > MAX_SKIP or len(skipped) + missing > MAX_SKIPPED_TOTAL:
                return None
            while n < header.n:
                ck, skipped[n] = kdf_ck(ck)
                n += 1
            ck, mk = kdf_ck(ck)
            n += 1
        try:
            plaintext = open_sealed(mk, ciphertext, concat(self.ad, header))
        except E2EChatError:
            return None
        self._send_ck, self._send_n, self._send_skipped = ck, n, skipped
        return plaintext
