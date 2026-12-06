"""Stand-in session without cryptography (contract, section 5.11 of the master plan).

FakeSession has the interface of session.Session (section 5.6), so Eve and the clients
can be tested over the network before the real session exists; the swap is one import
line in client.py. Nothing here is secret: the "ciphertext" is the plaintext with the
prefix FAKE:.

The header has the size of the real one, 40 bytes: a fake ratchet key of 32 bytes, then
pn and n in 4 bytes each. The fake ratchet key is the SHA-256 of the owner's public
identity and of its turn number, so it changes at each change of turn, as the real one
does, and the panel already draws one color per turn. The counters follow the real
Double Ratchet, skipped messages included, so /state and the client's warning about
missing messages already work.
"""

import hashlib
import secrets
from dataclasses import dataclass

from e2echat.encoding import b64d, b64e, read_u32, u32
from e2echat.errors import DecryptionError, EncodingError, ProtocolError
from e2echat.keys import IdentityKeyPair, IdentityPublicKey, PreKeyBundle, PreKeyStore

HEADER_LEN = 40
PREFIX = b"FAKE:"


def _ratchet_key(identity: bytes, turn: int) -> bytes:
    """Fake ratchet public key of one party for one turn: 32 bytes."""
    return hashlib.sha256(identity + u32(turn)).digest()


@dataclass
class FakeWireMessage:
    """What travels in send and deliver, with the shape of session.WireMessage."""

    initial: dict | None  # {"fake": true, "token", "identity"} until Alice gets a reply
    header: bytes  # fake ratchet key (32 bytes) || pn (4 bytes) || n (4 bytes)
    ciphertext: bytes  # PREFIX || plaintext

    def to_dict(self) -> dict:
        """The "message" JSON of section 5.8: {"initial", "header", "ciphertext"}."""
        return {
            "initial": self.initial,
            "header": b64e(self.header),
            "ciphertext": b64e(self.ciphertext),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FakeWireMessage":
        """Inverse of to_dict. Raises EncodingError on a missing field or a bad header."""
        try:
            initial = data["initial"]
            header = b64d(data["header"])
            ciphertext = b64d(data["ciphertext"])
        except (KeyError, TypeError) as exc:
            raise EncodingError(f"message without {exc}") from exc
        if len(header) != HEADER_LEN:
            raise EncodingError(f"header of {len(header)} bytes instead of {HEADER_LEN}")
        if initial is not None and not (
            isinstance(initial, dict)
            and initial.get("fake") is True
            and "token" in initial
            and "identity" in initial
        ):
            raise EncodingError("the initial header is not a fake one")
        return cls(initial, header, ciphertext)


class FakeRatchet:
    """Counters of a Double Ratchet without keys: what summary() and the panel need.

    It follows the real algorithm (sections 3.4 and 3.5 of the specification): a new
    ratchet key from the peer starts a new receiving chain and a new turn for us, and
    every message number that is jumped over is kept as skipped until it arrives.
    Like the real one, decrypt is transactional: on any exception nothing changes.
    """

    def __init__(self, identity: bytes, turn: int) -> None:
        self.identity = identity  # own public identity, 65 bytes: seed of the fake keys
        self.turn = turn  # own sending turn; 0 means no sending chain yet
        self.dhr: bytes | None = None  # peer's current fake ratchet key
        self.ns = 0
        self.nr = 0
        self.pn = 0
        self.dh_steps = 0
        self.skipped: set[tuple[bytes, int]] = set()  # (peer ratchet key, n) not yet seen
        self.old_dhr: set[bytes] = set()  # peer ratchet keys of finished chains

    @classmethod
    def init_alice(cls, identity: bytes) -> "FakeRatchet":
        """Alice can send at once, as with init_alice."""
        return cls(identity, turn=1)

    @classmethod
    def init_bob(cls, identity: bytes) -> "FakeRatchet":
        """Bob sends only after his first receiving step, as with init_bob."""
        return cls(identity, turn=0)

    @property
    def dhs(self) -> bytes:
        """Own current fake ratchet key."""
        return _ratchet_key(self.identity, self.turn)

    def encrypt(self, plaintext: bytes) -> tuple[bytes, bytes]:
        """Return (header, ciphertext) and advance the sending counter."""
        if self.turn == 0:
            raise ProtocolError("no sending chain yet: receive a message first")
        header = self.dhs + u32(self.pn) + u32(self.ns)
        self.ns += 1
        return header, PREFIX + plaintext

    def decrypt(self, header: bytes, ciphertext: bytes) -> bytes:
        """Return the plaintext and update the counters, or raise and change nothing."""
        if len(header) != HEADER_LEN:
            raise EncodingError(f"header of {len(header)} bytes instead of {HEADER_LEN}")
        if not ciphertext.startswith(PREFIX):
            raise DecryptionError("not a fake ciphertext")
        dh, pn, n = header[:32], read_u32(header, 32), read_u32(header, 36)

        work = FakeRatchet.from_dict(self.to_dict())  # all changes go to a copy first
        if (dh, n) in work.skipped:
            work.skipped.remove((dh, n))
        elif dh == work.dhr and n < work.nr:
            raise DecryptionError("message already received: its key was deleted")
        elif dh in work.old_dhr:
            raise DecryptionError("message of a finished chain that was not skipped")
        else:
            if dh != work.dhr:
                work._skip(pn)  # missing messages of the peer's previous chain
                work._new_turn(dh)
            work._skip(n)
            work.nr = n + 1
        self.__dict__.update(work.__dict__)  # only now the state changes
        return ciphertext[len(PREFIX) :]

    def _skip(self, until: int) -> None:
        """Keep as skipped every message number of the receiving chain below until."""
        if self.dhr is None:
            return
        for missing in range(self.nr, until):
            self.skipped.add((self.dhr, missing))
        self.nr = max(self.nr, until)

    def _new_turn(self, dh: bytes) -> None:
        """Diffie-Hellman step seen from outside: new receiving chain, new own key."""
        if self.dhr is not None:
            self.old_dhr.add(self.dhr)
        self.pn, self.ns, self.nr = self.ns, 0, 0
        self.dhr = dh
        self.turn += 1
        self.dh_steps += 1

    def summary(self) -> dict:
        """Same keys as DoubleRatchet.summary(); a fake session has no chain keys."""
        return {
            "Ns": self.ns,
            "Nr": self.nr,
            "PN": self.pn,
            "skipped": len(self.skipped),
            "dh_steps": self.dh_steps,
            "DHs": self.dhs.hex()[:8] if self.turn else None,
            "DHr": self.dhr.hex()[:8] if self.dhr else None,
            "RK": None,
            "CKs": None,
            "CKr": None,
        }

    def to_dict(self) -> dict:
        return {
            "identity": b64e(self.identity),
            "turn": self.turn,
            "DHr": b64e(self.dhr) if self.dhr else None,
            "Ns": self.ns,
            "Nr": self.nr,
            "PN": self.pn,
            "dh_steps": self.dh_steps,
            "skipped": [{"dh": b64e(dh), "n": n} for dh, n in sorted(self.skipped)],
            "old_DHr": [b64e(dh) for dh in sorted(self.old_dhr)],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FakeRatchet":
        try:
            ratchet = cls(b64d(data["identity"]), data["turn"])
            ratchet.dhr = b64d(data["DHr"]) if data["DHr"] else None
            ratchet.ns, ratchet.nr, ratchet.pn = data["Ns"], data["Nr"], data["PN"]
            ratchet.dh_steps = data["dh_steps"]
            ratchet.skipped = {(b64d(item["dh"]), item["n"]) for item in data["skipped"]}
            ratchet.old_dhr = {b64d(dh) for dh in data["old_DHr"]}
        except (KeyError, TypeError) as exc:
            raise EncodingError(f"fake ratchet state without {exc}") from exc
        return ratchet


class FakeSession:
    """One conversation with one contact, with the interface of session.Session."""

    def __init__(
        self,
        ratchet: FakeRatchet,
        ad: bytes,
        peer: IdentityPublicKey,
        initial_token: str,
        pending_initial: dict | None,
    ) -> None:
        self.ratchet = ratchet
        self.ad = ad  # 130 bytes, Alice's identity first, as in the real session
        self.peer = peer
        self.initial_token = initial_token  # stands for EK_A in matches_initial
        self.pending_initial = pending_initial

    @classmethod
    def start(cls, me: IdentityKeyPair, bundle: PreKeyBundle) -> "FakeSession":
        """Alice's side: no X3DH, only a fake initial header that names her."""
        own = me.public()
        token = secrets.token_hex(16)
        initial = {"fake": True, "token": token, "identity": own.to_dict()}
        return cls(
            FakeRatchet.init_alice(own.to_bytes()),
            own.to_bytes() + bundle.identity.to_bytes(),
            bundle.identity,
            token,
            initial,
        )

    @classmethod
    def accept(
        cls, me: IdentityKeyPair, store: PreKeyStore, message: FakeWireMessage
    ) -> tuple["FakeSession", bytes]:
        """Bob's side. Raises ProtocolError without an initial header.

        store is not used: a fake session consumes no prekey.
        """
        if message.initial is None:
            raise ProtocolError("first message without an initial header")
        own = me.public()
        peer = IdentityPublicKey.from_dict(message.initial["identity"])
        session = cls(
            FakeRatchet.init_bob(own.to_bytes()),
            peer.to_bytes() + own.to_bytes(),
            peer,
            message.initial["token"],
            None,
        )
        plaintext = session.decrypt(message)
        return session, plaintext

    def encrypt(self, plaintext: bytes) -> FakeWireMessage:
        """Alice adds the fake initial header until she receives a reply."""
        header, ciphertext = self.ratchet.encrypt(plaintext)
        return FakeWireMessage(self.pending_initial, header, ciphertext)

    def decrypt(self, message: FakeWireMessage) -> bytes:
        """Ignores a repeated initial header, as the real session does."""
        plaintext = self.ratchet.decrypt(message.header, message.ciphertext)
        self.pending_initial = None  # a message from the peer arrived
        return plaintext

    def matches_initial(self, initial: dict) -> bool:
        """Was this session created by this same fake initial header?"""
        return (
            initial.get("token") == self.initial_token
            and initial.get("identity") == self.peer.to_dict()
        )

    def peer_identity(self) -> IdentityPublicKey:
        return self.peer

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "fake": True,
            "peer": self.peer.to_dict(),
            "ad": b64e(self.ad),
            "initial_token": self.initial_token,
            "pending_initial": self.pending_initial,
            "ratchet": self.ratchet.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "FakeSession":
        try:
            return cls(
                FakeRatchet.from_dict(data["ratchet"]),
                b64d(data["ad"]),
                IdentityPublicKey.from_dict(data["peer"]),
                data["initial_token"],
                data["pending_initial"],
            )
        except (KeyError, TypeError) as exc:
            raise EncodingError(f"fake session state without {exc}") from exc
