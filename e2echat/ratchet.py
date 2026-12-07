"""Double Ratchet: symmetric chains, DH ratchet, skipped keys and transactional decryption.

Contract: master plan, section 5.5 (signatures). Design: master plan, sections 6.3 and 6.4,
and Juan's plan, section 6 (state, caps, key age, summary and serialization).
Spec: signal.org/docs/specifications/doubleratchet/, sections 3.2 to 3.5 and 8.4.
Pure core: no network, no disk, no print; errors are raised for the caller to handle.
"""

from __future__ import annotations

from typing import Any

from e2echat.encoding import b64d, b64e
from e2echat.envelope import Header, concat, open_sealed, seal
from e2echat.errors import EncodingError, ProtocolError, TooManySkippedError
from e2echat.primitives import (
    KEY_LEN,
    X25519PrivateKey,
    dh,
    generate_dh,
    hkdf_sha256,
    hmac_sha256,
    load_dh_private,
    private_bytes,
    public_bytes,
)

MAX_SKIP = 1000  # per chain
MAX_SKIPPED_TOTAL = 2000  # per session
MAX_CHAIN_AGE = 5  # DH steps after which a chain's skipped keys are deleted

STATE_VERSION = 1

_RATCHET_INFO = b"E2EChat_Ratchet"
_MESSAGE_KEY_CONSTANT = b"\x01"
_CHAIN_KEY_CONSTANT = b"\x02"

# Paths reported by decrypt_explained (Juan's plan, section 6).
PATH_SKIPPED = "skipped"
PATH_CURRENT_CHAIN = "current_chain"
PATH_NEW_CHAIN = "new_chain"

# MKSKIPPED maps (ratchet public key, message number) to (message key, DH step when stored).
SkippedKeys = dict[tuple[bytes, int], tuple[bytes, int]]


def kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    """KDF_RK: HKDF with salt = rk and input = dh_out; returns (new root key, chain key) (6.3)."""
    okm = hkdf_sha256(dh_out, rk, _RATCHET_INFO, 2 * KEY_LEN)
    return okm[:KEY_LEN], okm[KEY_LEN:]


def kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    """KDF_CK: returns (HMAC(ck, 0x02), HMAC(ck, 0x01)) = (next chain key, message key) (6.3)."""
    return hmac_sha256(ck, _CHAIN_KEY_CONSTANT), hmac_sha256(ck, _MESSAGE_KEY_CONSTANT)


def _prefix(data: bytes | None) -> str | None:
    """First 8 hex digits of a key, or None: what summary() shows."""
    return None if data is None else data.hex()[:8]


class DoubleRatchet:
    """One party's Double Ratchet state (spec 3.2; master plan, 6.3).

    Field names follow the spec: DHs, DHr, RK, CKs, CKr, Ns, Nr, PN and MKSKIPPED, plus
    dh_steps, the number of receiving DH steps, which dates the skipped keys (8.4).
    """

    def __init__(
        self,
        *,
        dhs: X25519PrivateKey,
        dhr: bytes | None,
        rk: bytes,
        cks: bytes | None,
        ckr: bytes | None,
        ns: int = 0,
        nr: int = 0,
        pn: int = 0,
        skipped: SkippedKeys | None = None,
        dh_steps: int = 0,
    ) -> None:
        self.DHs = dhs
        self.DHr = dhr
        self.RK = rk
        self.CKs = cks
        self.CKr = ckr
        self.Ns = ns
        self.Nr = nr
        self.PN = pn
        self.MKSKIPPED: SkippedKeys = {} if skipped is None else skipped
        self.dh_steps = dh_steps

    # ------------------------------------------------------------ initialization (spec 3.3)

    @classmethod
    def init_alice(cls, sk: bytes, bob_ratchet_public: bytes) -> DoubleRatchet:
        """Alice starts with a fresh pair, Bob's signed prekey as DHr and a sending chain."""
        dhs = generate_dh()
        rk, cks = kdf_rk(sk, dh(dhs, bob_ratchet_public))
        return cls(dhs=dhs, dhr=bob_ratchet_public, rk=rk, cks=cks, ckr=None)

    @classmethod
    def init_bob(cls, sk: bytes, bob_ratchet_pair: X25519PrivateKey) -> DoubleRatchet:
        """Bob starts with his signed prekey as DHs, RK = SK and no chains yet."""
        return cls(dhs=bob_ratchet_pair, dhr=None, rk=sk, cks=None, ckr=None)

    # ------------------------------------------------------------ encryption (spec 3.4)

    def encrypt(self, plaintext: bytes, ad: bytes) -> tuple[Header, bytes]:
        """Advance the sending chain and seal plaintext; ProtocolError before a sending chain."""
        if self.CKs is None:
            raise ProtocolError("no sending chain yet: wait for the peer's first message")
        self.CKs, mk = kdf_ck(self.CKs)
        header = Header(public_bytes(self.DHs), self.PN, self.Ns)
        self.Ns += 1
        return header, seal(mk, plaintext, concat(ad, header))

    # ------------------------------------------------------------ decryption (spec 3.5)

    def decrypt(self, header: Header, ciphertext: bytes, ad: bytes) -> bytes:
        """Decrypt a message; transactional: on any exception the state is left untouched."""
        return self.decrypt_explained(header, ciphertext, ad)[0]

    def decrypt_explained(self, header: Header, ciphertext: bytes, ad: bytes) -> tuple[bytes, str]:
        """Like decrypt, also returning the path: "skipped", "current_chain" or "new_chain".

        Every change is made on a copy, adopted only if the envelope opens (master plan, 6.3).
        """
        work = self._copy()
        mk = work._skipped_key(header)
        if mk is not None:
            path = PATH_SKIPPED
        else:
            if header.dh != work.DHr:
                work._skip_message_keys(header.pn)  # keys still missing from the old chain
                work._dh_ratchet(header)
                path = PATH_NEW_CHAIN
            else:
                path = PATH_CURRENT_CHAIN
            work._skip_message_keys(header.n)  # keys still missing from this chain
            if work.CKr is None:
                raise ProtocolError("message on a ratchet key without a receiving chain")
            work.CKr, mk = kdf_ck(work.CKr)
            work.Nr += 1
        plaintext = open_sealed(mk, ciphertext, concat(ad, header))  # raises DecryptionError
        self._commit(work)
        return plaintext, path

    def _skipped_key(self, header: Header) -> bytes | None:
        """Pop the stored key of (header.dh, header.n), if any; on the copy, so it is undoable."""
        entry = self.MKSKIPPED.pop((header.dh, header.n), None)
        return None if entry is None else entry[0]

    def _skip_message_keys(self, until: int) -> None:
        """Store the receiving chain's keys up to message until, within both caps (6.4)."""
        missing = until - self.Nr
        if missing > MAX_SKIP:
            raise TooManySkippedError(f"{missing} skipped keys in one chain (max {MAX_SKIP})")
        if len(self.MKSKIPPED) + missing > MAX_SKIPPED_TOTAL:
            raise TooManySkippedError(
                f"{len(self.MKSKIPPED) + missing} skipped keys in the session "
                f"(max {MAX_SKIPPED_TOTAL})"
            )
        if self.CKr is not None and self.DHr is not None:
            while self.Nr < until:
                self.CKr, mk = kdf_ck(self.CKr)
                self.MKSKIPPED[(self.DHr, self.Nr)] = (mk, self.dh_steps)
                self.Nr += 1

    def _dh_ratchet(self, header: Header) -> None:
        """DH ratchet step: new receiving chain, fresh pair, new sending chain; then purge (8.4).

        A skipped key survives four more DH steps and is deleted on the fifth.
        """
        self.PN, self.Ns, self.Nr = self.Ns, 0, 0
        self.DHr = header.dh
        self.RK, self.CKr = kdf_rk(self.RK, dh(self.DHs, self.DHr))
        self.DHs = generate_dh()  # the healing step: a pair the thief never saw
        self.RK, self.CKs = kdf_rk(self.RK, dh(self.DHs, self.DHr))
        self.dh_steps += 1
        self.MKSKIPPED = {
            key: (mk, step)
            for key, (mk, step) in self.MKSKIPPED.items()
            if self.dh_steps - step < MAX_CHAIN_AGE
        }

    def _copy(self) -> DoubleRatchet:
        """A full, independent copy, through the serialized form."""
        return DoubleRatchet.from_dict(self.to_dict())

    def _commit(self, work: DoubleRatchet) -> None:
        """Adopt the state of a copy after a successful decryption."""
        self.__dict__.update(work.__dict__)

    # ------------------------------------------------------------ inspection and storage

    def summary(self) -> dict[str, Any]:
        """Counters and 8-hex key prefixes for the client's /state; never a private key.

        The keys are agreed with Santiago (fake_session.py returns the same ones).
        """
        return {
            "Ns": self.Ns,
            "Nr": self.Nr,
            "PN": self.PN,
            "skipped": len(self.MKSKIPPED),
            "dh_steps": self.dh_steps,
            "DHs": _prefix(public_bytes(self.DHs)),
            "DHr": _prefix(self.DHr),
            "RK": _prefix(self.RK),
            "CKs": _prefix(self.CKs),
            "CKr": _prefix(self.CKr),
        }

    def to_dict(self) -> dict[str, Any]:
        """The whole state in base64, DHs private key and skipped keys included (5.15).

        It is what a phone keeps on disk and what Eve steals. MKSKIPPED goes as a list,
        sorted by (dh, n), because JSON keys cannot be tuples.
        """
        return {
            "version": STATE_VERSION,
            "DHs": b64e(private_bytes(self.DHs)),
            "DHr": None if self.DHr is None else b64e(self.DHr),
            "RK": b64e(self.RK),
            "CKs": None if self.CKs is None else b64e(self.CKs),
            "CKr": None if self.CKr is None else b64e(self.CKr),
            "Ns": self.Ns,
            "Nr": self.Nr,
            "PN": self.PN,
            "dh_steps": self.dh_steps,
            "MKSKIPPED": [
                {"dh": b64e(dh_pub), "n": n, "mk": b64e(mk), "step": step}
                for (dh_pub, n), (mk, step) in sorted(self.MKSKIPPED.items())
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DoubleRatchet:
        """Inverse of to_dict; EncodingError on a missing field, a bad version or a bad key."""
        try:
            if data["version"] != STATE_VERSION:
                raise EncodingError(f"ratchet state version {data['version']!r}")
            skipped: SkippedKeys = {}
            for item in data["MKSKIPPED"]:
                key = (_key(item["dh"]), _counter(item["n"]))
                skipped[key] = (_key(item["mk"]), _counter(item["step"]))
            return cls(
                dhs=load_dh_private(_key(data["DHs"])),
                dhr=_optional_key(data["DHr"]),
                rk=_key(data["RK"]),
                cks=_optional_key(data["CKs"]),
                ckr=_optional_key(data["CKr"]),
                ns=_counter(data["Ns"]),
                nr=_counter(data["Nr"]),
                pn=_counter(data["PN"]),
                skipped=skipped,
                dh_steps=_counter(data["dh_steps"]),
            )
        except (KeyError, TypeError) as exc:
            raise EncodingError(f"ratchet state without {exc}") from exc


def _key(text: str) -> bytes:
    """Decode a base64 key and check it has KEY_LEN bytes."""
    data = b64d(text)
    if len(data) != KEY_LEN:
        raise EncodingError(f"key of {len(data)} bytes instead of {KEY_LEN}")
    return data


def _optional_key(text: str | None) -> bytes | None:
    """_key, or None for a missing chain or ratchet key."""
    return None if text is None else _key(text)


def _counter(value: Any) -> int:
    """Check a counter is a non-negative int (bool excluded)."""
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise EncodingError(f"bad counter {value!r}")
    return value
