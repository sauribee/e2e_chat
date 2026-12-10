"""Identity keys, prekeys and the bundle that Eve serves for each user.

Contract: master plan, sections 5.2 and 5.3. Design: master plan, section 6.1, and
Daniel's plan, section 8. Deviation D1: each identity has two keys, IK_dh (X25519) for the
Diffie-Hellman and IK_sig (Ed25519) for the signatures, bound by Sig(IK_sig, Encode(IK_dh)).
Pure core: no network, no disk, no print; errors are raised for the caller to handle.
"""

from dataclasses import dataclass
from typing import Any

from e2echat.encoding import b64d, b64e
from e2echat.errors import EncodingError, UnknownPreKeyError
from e2echat.primitives import (
    KEY_LEN,
    Ed25519PrivateKey,
    X25519PrivateKey,
    encode_pk,
    generate_dh,
    generate_signing_key,
    load_dh_private,
    load_signing_private,
    private_bytes,
    public_bytes,
    sign,
    verify,
)

_SIG_LEN = 64


def _is_int(value: Any) -> bool:
    """True for an int that is not a bool, as JSON ids and counters must be."""
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class IdentityPublicKey:
    """The public half of an identity: what enters AD and the safety numbers."""

    dh: bytes  # IK_dh, X25519, 32 bytes
    sig: bytes  # IK_sig, Ed25519, 32 bytes
    binding_signature: bytes  # Sig(IK_sig, Encode(IK_dh)), 64 bytes

    def to_bytes(self) -> bytes:
        """Encode(dh) || sig, the 65-byte public identity of section 5.2."""
        if len(self.sig) != KEY_LEN:
            raise EncodingError("Signing public key must be 32 bytes")
        return encode_pk(self.dh) + self.sig

    def verify_binding(self) -> None:
        """Check that sig signed Encode(dh); raises SignatureError otherwise (deviation D1).

        Without it, Eve could pair Bob's signing key with a Diffie-Hellman key of her own.
        """
        verify(self.sig, self.binding_signature, encode_pk(self.dh))

    def to_dict(self) -> dict[str, str]:
        """{"dh", "sig", "binding_signature"} in base64, as it travels (section 5.8)."""
        return {
            "dh": b64e(self.dh),
            "sig": b64e(self.sig),
            "binding_signature": b64e(self.binding_signature),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IdentityPublicKey":
        """Inverse of to_dict; EncodingError on a missing field or a wrong length.

        It does not verify the binding signature: whoever uses the identity decides.
        """
        if not isinstance(data, dict):
            raise EncodingError("IdentityPublicKey data must be a dict")
        try:
            dh = b64d(data["dh"])
            sig = b64d(data["sig"])
            binding_signature = b64d(data["binding_signature"])
        except KeyError as exc:
            raise EncodingError(f"Missing identity field: {exc}") from exc

        if len(dh) != KEY_LEN or len(sig) != KEY_LEN or len(binding_signature) != _SIG_LEN:
            raise EncodingError("Invalid identity key or binding signature length")

        return cls(dh=dh, sig=sig, binding_signature=binding_signature)


@dataclass(frozen=True)
class IdentityKeyPair:
    """A user's own identity with its private halves. Lives only on the owner's device."""

    dh_private: X25519PrivateKey
    sig_private: Ed25519PrivateKey
    binding_signature: bytes

    @classmethod
    def generate(cls) -> "IdentityKeyPair":
        """A fresh IK_dh and IK_sig, with IK_sig signing Encode(IK_dh) (deviation D1)."""
        dh_private = generate_dh()
        sig_private = generate_signing_key()
        binding_signature = sign(sig_private, encode_pk(public_bytes(dh_private)))
        return cls(
            dh_private=dh_private,
            sig_private=sig_private,
            binding_signature=binding_signature,
        )

    def public(self) -> IdentityPublicKey:
        """The public identity: both public keys and the binding signature."""
        return IdentityPublicKey(
            dh=public_bytes(self.dh_private),
            sig=public_bytes(self.sig_private),
            binding_signature=self.binding_signature,
        )

    def to_dict(self) -> dict[str, str]:
        """The private halves in base64: only for the owner's state file."""
        return {
            "dh_private": b64e(private_bytes(self.dh_private)),
            "sig_private": b64e(private_bytes(self.sig_private)),
            "binding_signature": b64e(self.binding_signature),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IdentityKeyPair":
        """Inverse of to_dict; verifies the binding signature to catch a corrupt file."""
        if not isinstance(data, dict):
            raise EncodingError("IdentityKeyPair data must be a dict")
        try:
            dh_private = load_dh_private(b64d(data["dh_private"]))
            sig_private = load_signing_private(b64d(data["sig_private"]))
            binding_signature = b64d(data["binding_signature"])
        except KeyError as exc:
            raise EncodingError(f"Missing identity keypair field: {exc}") from exc

        if len(binding_signature) != _SIG_LEN:
            raise EncodingError("Invalid binding signature length")

        pair = cls(
            dh_private=dh_private,
            sig_private=sig_private,
            binding_signature=binding_signature,
        )
        pair.public().verify_binding()
        return pair


@dataclass(frozen=True)
class PreKeyBundle:
    """What Alice needs to start a session with a user, as Eve serves it.

    Eve builds it with what the user registered; the client reads it with from_dict and
    must call verify before using it.
    """

    user_id: str
    identity: IdentityPublicKey
    signed_prekey_id: int
    signed_prekey: bytes  # SPK, X25519, 32 bytes
    signed_prekey_signature: bytes  # Sig(IK_sig, Encode(SPK)), 64 bytes
    one_time_prekey_id: int | None = None
    one_time_prekey: bytes | None = None  # OPK, X25519, 32 bytes; None when Eve ran out

    def verify(self) -> None:
        """Check the binding and the SPK signature (SignatureError) and the OPK fields.

        The OPK id and key come both or neither (EncodingError otherwise).
        """
        self.identity.verify_binding()
        verify(
            self.identity.sig,
            self.signed_prekey_signature,
            encode_pk(self.signed_prekey),
        )
        if (self.one_time_prekey_id is None) != (self.one_time_prekey is None):
            raise EncodingError("one_time_prekey_id and one_time_prekey must both be set or None")
        if self.one_time_prekey is not None and len(self.one_time_prekey) != KEY_LEN:
            raise EncodingError("one_time_prekey must be 32 bytes")

    def to_dict(self) -> dict[str, Any]:
        """The "bundle" JSON of section 5.8, with "one_time_prekey" null when there is none."""
        if (self.one_time_prekey_id is None) != (self.one_time_prekey is None):
            raise EncodingError("one_time_prekey_id and one_time_prekey must both be set or None")

        opk = (
            None
            if self.one_time_prekey_id is None or self.one_time_prekey is None
            else {
                "id": self.one_time_prekey_id,
                "public": b64e(self.one_time_prekey),
            }
        )
        return {
            "user": self.user_id,
            "identity": self.identity.to_dict(),
            "signed_prekey": {
                "id": self.signed_prekey_id,
                "public": b64e(self.signed_prekey),
                "signature": b64e(self.signed_prekey_signature),
            },
            "one_time_prekey": opk,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PreKeyBundle":
        """Inverse of to_dict; EncodingError on a missing field, a bad id or a wrong length.

        It does not verify the signatures: that is verify, before the bundle is used.
        """
        if not isinstance(data, dict):
            raise EncodingError("PreKeyBundle data must be a dict")
        try:
            user_id = data["user"]
            identity = IdentityPublicKey.from_dict(data["identity"])
            spk = data["signed_prekey"]
            if not isinstance(spk, dict):
                raise EncodingError("signed_prekey must be a dict")
            spk_id = spk["id"]
            spk_pub = b64d(spk["public"])
            spk_sig = b64d(spk["signature"])
            opk = data.get("one_time_prekey")
        except KeyError as exc:
            raise EncodingError(f"Missing bundle field: {exc}") from exc

        if not isinstance(user_id, str) or not _is_int(spk_id):
            raise EncodingError("Invalid user or signed_prekey id")
        if len(spk_pub) != KEY_LEN or len(spk_sig) != _SIG_LEN:
            raise EncodingError("Invalid signed_prekey or signature length")

        opk_id: int | None = None
        opk_pub: bytes | None = None
        if opk is not None:
            if not isinstance(opk, dict):
                raise EncodingError("one_time_prekey must be a dict or None")
            try:
                opk_id = opk["id"]
                opk_pub = b64d(opk["public"])
            except KeyError as exc:
                raise EncodingError(f"Missing one_time_prekey field: {exc}") from exc
            if not _is_int(opk_id) or len(opk_pub) != KEY_LEN:
                raise EncodingError("Invalid one_time_prekey id or key length")

        return cls(
            user_id=user_id,
            identity=identity,
            signed_prekey_id=spk_id,
            signed_prekey=spk_pub,
            signed_prekey_signature=spk_sig,
            one_time_prekey_id=opk_id,
            one_time_prekey=opk_pub,
        )


class PreKeyStore:
    """Private halves of the owner's prekeys. Lives only on the owner's device.

    Ids start at 1 and never go back, so a consumed one-time prekey id is never reused.
    In the project the signed prekey is not rotated: one is created at registration.
    """

    def __init__(self) -> None:
        """An empty store, with both counters at 1."""
        self._signed: dict[int, tuple[X25519PrivateKey, bytes]] = {}  # id: (private, signature)
        self._current_signed_id: int | None = None
        self._one_time: dict[int, X25519PrivateKey] = {}  # unconsumed only
        self._next_signed_id: int = 1
        self._next_one_time_id: int = 1

    def new_signed_prekey(self, identity: IdentityKeyPair) -> tuple[int, bytes, bytes]:
        """Create a signed prekey, signed by IK_sig over Encode(SPK), and make it current.

        Returns (id, public, signature). Earlier signed prekeys, if any, are kept.
        """
        priv = generate_dh()
        pub = public_bytes(priv)
        signature = sign(identity.sig_private, encode_pk(pub))
        key_id = self._next_signed_id
        self._next_signed_id += 1
        self._signed[key_id] = (priv, signature)
        self._current_signed_id = key_id
        return key_id, pub, signature

    def current_signed_prekey_id(self) -> int:
        """Id of the current signed prekey; UnknownPreKeyError if there is none yet."""
        if self._current_signed_id is None:
            raise UnknownPreKeyError("No signed prekey available")
        return self._current_signed_id

    def public_signed_prekey(self) -> tuple[int, bytes, bytes]:
        """(id, public, signature) of the current signed prekey, as the client registers it."""
        key_id = self.current_signed_prekey_id()
        if key_id not in self._signed:
            raise UnknownPreKeyError(f"Signed prekey {key_id} not found")
        priv, signature = self._signed[key_id]
        return key_id, public_bytes(priv), signature

    def new_one_time_prekeys(self, count: int) -> list[tuple[int, bytes]]:
        """Create count one-time prekeys with consecutive new ids; returns [(id, public)]."""
        if not _is_int(count) or count < 0:
            raise EncodingError("count must be a non-negative integer")
        created: list[tuple[int, bytes]] = []
        for _ in range(count):
            priv = generate_dh()
            key_id = self._next_one_time_id
            self._next_one_time_id += 1
            self._one_time[key_id] = priv
            created.append((key_id, public_bytes(priv)))
        return created

    def public_one_time_prekeys(self) -> list[tuple[int, bytes]]:
        """Every unconsumed (id, public), by id: what the client uploads to a new Eve."""
        return [(key_id, public_bytes(self._one_time[key_id])) for key_id in sorted(self._one_time)]

    def signed_prekey(self, prekey_id: int) -> X25519PrivateKey:
        """The private signed prekey with this id; UnknownPreKeyError if it does not exist."""
        if prekey_id not in self._signed:
            raise UnknownPreKeyError(f"Unknown signed prekey: {prekey_id}")
        return self._signed[prekey_id][0]

    def one_time_prekey(self, prekey_id: int) -> X25519PrivateKey:
        """The private one-time prekey with this id, without deleting it.

        UnknownPreKeyError if it does not exist: consumed, never created or from another store.
        """
        if prekey_id not in self._one_time:
            raise UnknownPreKeyError(f"Unknown one-time prekey: {prekey_id}")
        return self._one_time[prekey_id]

    def consume_one_time_prekey(self, prekey_id: int) -> None:
        """Delete a one-time prekey for good; a second call raises UnknownPreKeyError.

        Session.accept calls it only after the first message decrypts (X3DH spec, 3.4).
        """
        if prekey_id not in self._one_time:
            raise UnknownPreKeyError(f"Unknown one-time prekey: {prekey_id}")
        del self._one_time[prekey_id]

    def one_time_prekey_count(self) -> int:
        """How many one-time prekeys are left unconsumed."""
        return len(self._one_time)

    def to_dict(self) -> dict[str, Any]:
        """The store for the owner's state file, private halves included.

        The prekeys go in lists of objects, because JSON keys can only be text.
        """
        return {
            "next_signed_id": self._next_signed_id,
            "next_one_time_id": self._next_one_time_id,
            "current_signed_id": self._current_signed_id,
            "signed": [
                {
                    "id": key_id,
                    "private": b64e(private_bytes(self._signed[key_id][0])),
                    "signature": b64e(self._signed[key_id][1]),
                }
                for key_id in sorted(self._signed)
            ],
            "one_time": [
                {
                    "id": key_id,
                    "private": b64e(private_bytes(self._one_time[key_id])),
                }
                for key_id in sorted(self._one_time)
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PreKeyStore":
        """Inverse of to_dict; EncodingError on a missing field, a bad id or a bad key."""
        if not isinstance(data, dict):
            raise EncodingError("PreKeyStore data must be a dict")
        store = cls()
        try:
            next_signed_id = data["next_signed_id"]
            next_one_time_id = data["next_one_time_id"]
            current_signed_id = data["current_signed_id"]
            signed_list = data["signed"]
            one_time_list = data["one_time"]
        except KeyError as exc:
            raise EncodingError(f"Missing PreKeyStore field: {exc}") from exc

        if not _is_int(next_signed_id) or not _is_int(next_one_time_id):
            raise EncodingError("Invalid prekey ID counters")
        if current_signed_id is not None and not _is_int(current_signed_id):
            raise EncodingError("Invalid current_signed_id")
        if not isinstance(signed_list, list) or not isinstance(one_time_list, list):
            raise EncodingError("signed and one_time must be lists")

        store._next_signed_id = next_signed_id
        store._next_one_time_id = next_one_time_id
        store._current_signed_id = current_signed_id

        for entry in signed_list:
            if not isinstance(entry, dict):
                raise EncodingError("Signed prekey entry must be a dict")
            try:
                key_id = entry["id"]
                priv = load_dh_private(b64d(entry["private"]))
                signature = b64d(entry["signature"])
            except KeyError as exc:
                raise EncodingError(f"Missing signed prekey field: {exc}") from exc
            if not _is_int(key_id) or len(signature) != _SIG_LEN:
                raise EncodingError("Invalid signed prekey entry")
            store._signed[key_id] = (priv, signature)

        for entry in one_time_list:
            if not isinstance(entry, dict):
                raise EncodingError("One-time prekey entry must be a dict")
            try:
                key_id = entry["id"]
                priv = load_dh_private(b64d(entry["private"]))
            except KeyError as exc:
                raise EncodingError(f"Missing one-time prekey field: {exc}") from exc
            if not _is_int(key_id):
                raise EncodingError("Invalid one-time prekey id")
            store._one_time[key_id] = priv

        return store
