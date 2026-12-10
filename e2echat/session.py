from dataclasses import dataclass
from typing import Any

from e2echat.encoding import b64d, b64e
from e2echat.envelope import Header
from e2echat.errors import EncodingError, ProtocolError
from e2echat.keys import IdentityKeyPair, IdentityPublicKey, PreKeyBundle, PreKeyStore
from e2echat.primitives import KEY_LEN
from e2echat.ratchet import DoubleRatchet
from e2echat.x3dh import InitialHeader, x3dh_initiate, x3dh_respond

_SESSION_VERSION = 1
_AD_LEN = 130


@dataclass(frozen=True)
class WireMessage:
    initial: InitialHeader | None
    header: Header
    ciphertext: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "initial": self.initial.to_dict() if self.initial is not None else None,
            "header": b64e(self.header.to_bytes()),
            "ciphertext": b64e(self.ciphertext),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WireMessage":
        if not isinstance(data, dict):
            raise EncodingError("WireMessage data must be a dict")
        try:
            raw_initial = data["initial"]
            header_bytes = b64d(data["header"])
            ciphertext = b64d(data["ciphertext"])
        except KeyError as exc:
            raise EncodingError(f"Missing WireMessage field: {exc}") from exc

        initial = (
            InitialHeader.from_dict(raw_initial) if raw_initial is not None else None
        )
        header = Header.from_bytes(header_bytes)
        return cls(initial=initial, header=header, ciphertext=ciphertext)


class Session:
    def __init__(
        self,
        ratchet: DoubleRatchet,
        ad: bytes,
        peer: IdentityPublicKey,
        pending_initial: InitialHeader | None,
        initial_ek: bytes,
    ) -> None:
        self.ratchet = ratchet
        self.ad = ad
        self.peer = peer
        self.pending_initial = pending_initial
        self.initial_ek = initial_ek

    @classmethod
    def start(cls, me: IdentityKeyPair, bundle: PreKeyBundle) -> "Session":
        sk, ad, initial = x3dh_initiate(me, bundle)
        ratchet = DoubleRatchet.init_alice(sk, bundle.signed_prekey)
        return cls(
            ratchet=ratchet,
            ad=ad,
            peer=bundle.identity,
            pending_initial=initial,
            initial_ek=initial.ephemeral_key,
        )

    @classmethod
    def accept(
        cls,
        me: IdentityKeyPair,
        store: PreKeyStore,
        message: WireMessage,
    ) -> tuple["Session", bytes]:
        if message.initial is None:
            raise ProtocolError("Initial message must include an InitialHeader")

        initial = message.initial
        sk, ad = x3dh_respond(me, store, initial)
        spk = store.signed_prekey(initial.signed_prekey_id)
        ratchet = DoubleRatchet.init_bob(sk, spk)
        plaintext = ratchet.decrypt(message.header, message.ciphertext, ad)

        if initial.one_time_prekey_id is not None:
            store.consume_one_time_prekey(initial.one_time_prekey_id)

        session = cls(
            ratchet=ratchet,
            ad=ad,
            peer=initial.identity,
            pending_initial=None,
            initial_ek=initial.ephemeral_key,
        )
        return session, plaintext

    def encrypt(self, plaintext: bytes) -> WireMessage:
        header, ciphertext = self.ratchet.encrypt(plaintext, self.ad)
        return WireMessage(
            initial=self.pending_initial,
            header=header,
            ciphertext=ciphertext,
        )

    def decrypt(self, message: WireMessage) -> bytes:
        plaintext = self.ratchet.decrypt(message.header, message.ciphertext, self.ad)
        self.pending_initial = None
        return plaintext

    def matches_initial(self, initial: InitialHeader) -> bool:
        return (
            initial.ephemeral_key == self.initial_ek
            and initial.identity == self.peer
        )

    def peer_identity(self) -> IdentityPublicKey:
        return self.peer

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": _SESSION_VERSION,
            "peer": self.peer.to_dict(),
            "ad": b64e(self.ad),
            "initial_ek": b64e(self.initial_ek),
            "pending_initial": (
                self.pending_initial.to_dict()
                if self.pending_initial is not None
                else None
            ),
            "ratchet": self.ratchet.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Session":
        if not isinstance(data, dict):
            raise EncodingError("Session data must be a dict")
        try:
            version = data["version"]
            peer = IdentityPublicKey.from_dict(data["peer"])
            ad = b64d(data["ad"])
            initial_ek = b64d(data["initial_ek"])
            raw_pending = data["pending_initial"]
            ratchet = DoubleRatchet.from_dict(data["ratchet"])
        except KeyError as exc:
            raise EncodingError(f"Missing Session field: {exc}") from exc

        if version != _SESSION_VERSION or isinstance(version, bool):
            raise EncodingError(f"Unsupported session version: {version}")
        if len(ad) != _AD_LEN:
            raise EncodingError("Invalid associated data length")
        if len(initial_ek) != KEY_LEN:
            raise EncodingError("Invalid initial_ek length")

        pending_initial = (
            InitialHeader.from_dict(raw_pending) if raw_pending is not None else None
        )
        return cls(
            ratchet=ratchet,
            ad=ad,
            peer=peer,
            pending_initial=pending_initial,
            initial_ek=initial_ek,
        )