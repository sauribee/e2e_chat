"""X3DH: the initial key agreement that gives Alice and Bob the shared secret SK and AD.

Contract: master plan, section 5.4. Design: master plan, section 6.2, and Daniel's plan,
section 9 (the exact order of the Diffie-Hellman). Spec: signal.org/docs/specifications/x3dh/,
sections 2.2 and 3.
Pure core: no network, no disk, no print; errors are raised for the caller to handle.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from e2echat.encoding import b64d, b64e
from e2echat.errors import EncodingError
from e2echat.keys import IdentityKeyPair, IdentityPublicKey, PreKeyBundle, PreKeyStore
from e2echat.primitives import KEY_LEN, dh, generate_dh, hkdf_sha256, public_bytes

X3DH_F = b"\xff" * 32  # domain separator of section 2.2 of the X3DH specification
X3DH_SALT = b"\x00" * 32
X3DH_INFO = b"E2EChat_X3DH"


def _is_int(value: Any) -> bool:
    """True for an int that is not a bool, as JSON ids must be."""
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class InitialHeader:
    """X3DH part of Alice's first messages: what Bob needs to derive SK."""

    identity: IdentityPublicKey  # IK_A
    ephemeral_key: bytes  # EK_A, 32 bytes
    signed_prekey_id: int
    one_time_prekey_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """The "initial" JSON of section 5.8, with Alice's identity flattened."""
        return {
            "identity_dh": b64e(self.identity.dh),
            "identity_sig": b64e(self.identity.sig),
            "binding_signature": b64e(self.identity.binding_signature),
            "ephemeral_key": b64e(self.ephemeral_key),
            "signed_prekey_id": self.signed_prekey_id,
            "one_time_prekey_id": self.one_time_prekey_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "InitialHeader":
        """Inverse of to_dict; EncodingError on a missing field, a bad id or a wrong length."""
        if not isinstance(data, dict):
            raise EncodingError("InitialHeader data must be a dict")
        try:
            identity = IdentityPublicKey.from_dict(
                {
                    "dh": data["identity_dh"],
                    "sig": data["identity_sig"],
                    "binding_signature": data["binding_signature"],
                }
            )
            ephemeral_key = b64d(data["ephemeral_key"])
            signed_prekey_id = data["signed_prekey_id"]
            one_time_prekey_id = data["one_time_prekey_id"]
        except KeyError as exc:
            raise EncodingError(f"Missing InitialHeader field: {exc}") from exc

        if len(ephemeral_key) != KEY_LEN:
            raise EncodingError("Invalid ephemeral_key length")
        if not _is_int(signed_prekey_id):
            raise EncodingError("signed_prekey_id must be an int")
        if one_time_prekey_id is not None and not _is_int(one_time_prekey_id):
            raise EncodingError("one_time_prekey_id must be an int or None")

        return cls(
            identity=identity,
            ephemeral_key=ephemeral_key,
            signed_prekey_id=signed_prekey_id,
            one_time_prekey_id=one_time_prekey_id,
        )


def kdf_x3dh(dh_outputs: Iterable[bytes]) -> bytes:
    """SK = HKDF(salt = 32 zero bytes, ikm = F || DH1 || DH2 || ..., info), 32 bytes.

    F keeps the domain separation of the specification, although with two identity keys
    (deviation D1) there is no XEdDSA to separate from.
    """
    return hkdf_sha256(X3DH_F + b"".join(dh_outputs), X3DH_SALT, X3DH_INFO, KEY_LEN)


def associated_data(initiator: IdentityPublicKey, responder: IdentityPublicKey) -> bytes:
    """AD = id(A) || id(B), 130 bytes, always with the initiator (Alice) first."""
    return initiator.to_bytes() + responder.to_bytes()


def x3dh_initiate(
    identity: IdentityKeyPair,
    bundle: PreKeyBundle,
) -> tuple[bytes, bytes, InitialHeader]:
    """Alice's side. Returns (sk, ad, initial_header).

    Raises SignatureError if the binding or the prekey signature fails, before computing
    anything. The ephemeral private key and the DH outputs are dropped before returning.
    """
    bundle.verify()

    ek = generate_dh()
    ek_pub = public_bytes(ek)

    # DH1 = DH(IK_A, SPK_B) and DH2 = DH(EK_A, IK_B) give mutual authentication;
    # DH3 = DH(EK_A, SPK_B) and DH4 = DH(EK_A, OPK_B) give forward secrecy (spec, 3.3).
    dh_outputs = [
        dh(identity.dh_private, bundle.signed_prekey),
        dh(ek, bundle.identity.dh),
        dh(ek, bundle.signed_prekey),
    ]
    if bundle.one_time_prekey is not None:
        dh_outputs.append(dh(ek, bundle.one_time_prekey))

    sk = kdf_x3dh(dh_outputs)
    ad = associated_data(identity.public(), bundle.identity)
    header = InitialHeader(
        identity=identity.public(),
        ephemeral_key=ek_pub,
        signed_prekey_id=bundle.signed_prekey_id,
        one_time_prekey_id=bundle.one_time_prekey_id,
    )

    # Deviation D5: in Python, deleting a key is dropping the last reference to it.
    del ek, dh_outputs
    return sk, ad, header


def x3dh_respond(
    identity: IdentityKeyPair,
    store: PreKeyStore,
    header: InitialHeader,
) -> tuple[bytes, bytes]:
    """Bob's side. Returns (sk, ad).

    Checks Alice's binding signature. A missing prekey raises UnknownPreKeyError: the
    message is a replay or too old. Does not delete the one-time prekey: Session.accept
    does it only after the first message decrypts, as section 3.4 of the X3DH
    specification requires.
    """
    header.identity.verify_binding()

    spk = store.signed_prekey(header.signed_prekey_id)
    opk = (
        store.one_time_prekey(header.one_time_prekey_id)
        if header.one_time_prekey_id is not None
        else None
    )

    # The same four DH as Alice's, with the roles swapped, in the same order.
    dh_outputs = [
        dh(spk, header.identity.dh),
        dh(identity.dh_private, header.ephemeral_key),
        dh(spk, header.ephemeral_key),
    ]
    if opk is not None:
        dh_outputs.append(dh(opk, header.ephemeral_key))

    sk = kdf_x3dh(dh_outputs)
    ad = associated_data(header.identity, identity.public())

    del dh_outputs
    return sk, ad
