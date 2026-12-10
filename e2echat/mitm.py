"""Eve's forged identity and prekeys, to impersonate one user in the intermediary scene.

Contract: master plan, section 5.12. Design: master plan, section 6.6 (the scene), and
Daniel's plan, section 12. Uses only keys and session: Eve reads with the same
Session.accept that the victim would use, but with her own keys.
"""

from e2echat.keys import (
    IdentityKeyPair,
    IdentityPublicKey,
    PreKeyBundle,
    PreKeyStore,
)
from e2echat.session import Session, WireMessage

_REFILL_COUNT = 20


class FakeIdentity:
    """Eve's forged identity and prekeys, used to impersonate one user."""

    def __init__(self, impersonated_user: str, one_time_prekeys: int = 20) -> None:
        """A fresh identity and store with one signed prekey and one_time_prekeys OPKs."""
        self.impersonated_user = impersonated_user
        self.identity = IdentityKeyPair.generate()
        self.store = PreKeyStore()
        self.store.new_signed_prekey(self.identity)
        self.store.new_one_time_prekeys(one_time_prekeys)
        self.sessions: dict[str, Session] = {}  # by sender
        # OPK ids already in a served bundle: the store keeps them until a session uses them.
        self._handed_out: set[int] = set()

    def public_identity(self) -> IdentityPublicKey:
        """The forged public identity, served in place of the victim's."""
        return self.identity.public()

    def bundle(self) -> PreKeyBundle:
        """A forged bundle under the victim's name, with an OPK never served before.

        Everything is signed by the forged identity, so verify passes: the sender cannot
        tell. When every OPK has been served, 20 new ones are created.
        """
        spk_id, spk_pub, spk_sig = self.store.public_signed_prekey()

        available = [
            (key_id, pub)
            for key_id, pub in self.store.public_one_time_prekeys()
            if key_id not in self._handed_out
        ]
        if not available:
            available = self.store.new_one_time_prekeys(_REFILL_COUNT)

        opk_id, opk_pub = available[0]
        self._handed_out.add(opk_id)

        return PreKeyBundle(
            user_id=self.impersonated_user,
            identity=self.public_identity(),
            signed_prekey_id=spk_id,
            signed_prekey=spk_pub,
            signed_prekey_signature=spk_sig,
            one_time_prekey_id=opk_id,
            one_time_prekey=opk_pub,
        )

    def read(self, sender: str, message: WireMessage) -> bytes:
        """What sender wrote to the victim, decrypted with the forged keys.

        Same rule as the client (section 5.6): a new session with Session.accept if there is
        none with sender or the initial is another one; otherwise decrypt. Errors propagate.
        """
        session = self.sessions.get(sender)
        if session is None or (
            message.initial is not None and not session.matches_initial(message.initial)
        ):
            session, plaintext = Session.accept(self.identity, self.store, message)
            self.sessions[sender] = session
            return plaintext
        return session.decrypt(message)
