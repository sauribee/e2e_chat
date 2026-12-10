from e2echat.keys import (
    IdentityKeyPair,
    IdentityPublicKey,
    PreKeyBundle,
    PreKeyStore,
)
from e2echat.session import Session, WireMessage

_REFILL_COUNT = 20


class FakeIdentity:
    def __init__(self, impersonated_user: str, one_time_prekeys: int = 20) -> None:
        self.impersonated_user = impersonated_user
        self.identity = IdentityKeyPair.generate()
        self.store = PreKeyStore()
        self.store.new_signed_prekey(self.identity)
        self.store.new_one_time_prekeys(one_time_prekeys)
        self.sessions: dict[str, Session] = {}
        self._handed_out: set[int] = set()

    def public_identity(self) -> IdentityPublicKey:
        return self.identity.public()

    def bundle(self) -> PreKeyBundle:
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
        session = self.sessions.get(sender)
        if session is None or (
            message.initial is not None
            and not session.matches_initial(message.initial)
        ):
            session, plaintext = Session.accept(self.identity, self.store, message)
            self.sessions[sender] = session
            return plaintext
        return session.decrypt(message)