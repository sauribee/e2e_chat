"""Permuted, lossy and duplicated delivery (master plan, section 7.3; Juan's plan, section 10).

A simulator driven by random.Random(seed): at each step one party sends (Bob only after he
has received something) or one in-flight message, chosen at random, reaches its receiver;
that gives the permutation. A delivery is lost with probability 0.1 and delivered twice
with probability 0.05. Nobody replies to what they have not received, so causality holds.

The simulator keeps its own model of the conversation, written from the spec and not from
ratchet.py: each party's sending chain ("epoch"), the pn and n every header must carry,
and the path decrypt_explained must report. Every assertion checks the code against it.
"""

import os
import random
from collections import Counter
from dataclasses import dataclass, field, replace

import pytest

from e2echat.envelope import Header
from e2echat.errors import DecryptionError
from e2echat.primitives import generate_dh, public_bytes
from e2echat.ratchet import DoubleRatchet

# Stand-in for the 130-byte associated data that X3DH gives (master plan, 5.4).
AD = b"\xad" * 130

SEEDS = range(300)
STEPS = 200  # actions per seed: gaps stay far below MAX_SKIP = 1000, as 7.3 asks
SEND = 0.5  # probability of sending rather than delivering, when something is in flight
LOSS = 0.1
DUPLICATE = 0.05
# MAX_CHAIN_AGE of the contract, written by hand: the skipped keys of the peer's chain c
# are deleted when the receiver enters the peer's chain c + 5 (Juan's plan, section 6).
CHAIN_AGE = 5


@dataclass
class Message:
    """A message on the wire, with what the model says about it."""

    receiver: str
    epoch: int  # the sender's sending chain, counted by the model
    pn: int
    n: int
    header: Header
    ciphertext: bytes
    plaintext: bytes
    duplicate: bool = False  # True for the second copy of a message already delivered


@dataclass
class Party:
    """One side: its ratchet and the model's view of its chains."""

    name: str
    ratchet: DoubleRatchet
    epoch: int  # own sending chain; Bob's first one is 1, made when he first receives
    peer_epoch: int  # newest peer chain received; Alice starts on Bob's prekey, chain 0
    next_n: int = 0  # Nr of the model: next n expected on the peer's newest chain
    ns: int = 0  # messages sent on the own chain
    pn: int = 0  # messages sent on the previous own chain
    received: bool = False


@dataclass
class Stats:
    """What a run exercised, to check that the simulator is not vacuous."""

    paths: Counter = field(default_factory=Counter)
    sent: int = 0
    lost: int = 0
    duplicates: int = 0
    forced: int = 0  # deliveries brought forward so that a key does not expire


def _pair() -> tuple[DoubleRatchet, DoubleRatchet]:
    """Alice's and Bob's ratchets from a random SK (same as the ratchet_pair fixture)."""
    sk = os.urandom(32)
    bob_ratchet_pair = generate_dh()
    alice = DoubleRatchet.init_alice(sk, public_bytes(bob_ratchet_pair))
    bob = DoubleRatchet.init_bob(sk, bob_ratchet_pair)
    return alice, bob


class Simulation:
    """The random conversation of one seed (master plan, 7.3)."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)
        alice, bob = _pair()
        self.parties = {
            "alice": Party("alice", alice, epoch=0, peer_epoch=0, received=True),
            "bob": Party("bob", bob, epoch=0, peer_epoch=-1),
        }
        self.in_flight: list[Message] = []
        self.stats = Stats()

    def peer(self, party: Party) -> Party:
        """The other side."""
        return self.parties["bob" if party.name == "alice" else "alice"]

    # -------------------------------------------------------------------- sending

    def send(self, party: Party) -> Message:
        """party encrypts a fresh text; the header must carry the model's pn and n."""
        plaintext = f"{party.name} {self.stats.sent} ".encode() + self.rng.randbytes(
            self.rng.randint(0, 32)
        )
        header, ciphertext = party.ratchet.encrypt(plaintext, AD)
        assert (header.pn, header.n) == (party.pn, party.ns)
        message = Message(
            receiver=self.peer(party).name,
            epoch=party.epoch,
            pn=party.pn,
            n=party.ns,
            header=header,
            ciphertext=ciphertext,
            plaintext=plaintext,
        )
        party.ns += 1
        self.stats.sent += 1
        self.in_flight.append(message)
        return message

    # ----------------------------------------------------------------- delivering

    def deliver_random(self) -> None:
        """Take any in-flight message: lose it, deliver it, or deliver it and keep a copy."""
        message = self.in_flight.pop(self.rng.randrange(len(self.in_flight)))
        draw = self.rng.random()
        if not message.duplicate and draw < LOSS:
            self.stats.lost += 1
            return
        self.deliver(message)
        if not message.duplicate and draw < LOSS + DUPLICATE:
            self.stats.duplicates += 1
            # The second copy arrives at a random later step.
            self.in_flight.append(replace(message, duplicate=True))

    def deliver(self, message: Message) -> None:
        """Deliver one message and check the outcome against the model."""
        receiver = self.parties[message.receiver]
        if message.duplicate:
            self.check_duplicate(receiver, message)
            return
        if message.epoch > receiver.peer_epoch:
            # Each chain is seen in order: the peer cannot open chain e + 1 before the
            # receiver has answered chain e.
            assert message.epoch == receiver.peer_epoch + 1
            self.bring_forward(receiver, message.epoch)
        plaintext, path = receiver.ratchet.decrypt_explained(message.header, message.ciphertext, AD)
        assert plaintext == message.plaintext
        assert path == self.expected_path(receiver, message)
        self.stats.paths[path] += 1

    def bring_forward(self, receiver: Party, new_epoch: int) -> None:
        """Before receiver enters new_epoch, deliver what would expire there (7.3)."""
        stale = [
            m
            for m in self.in_flight
            if m.receiver == receiver.name and not m.duplicate and m.epoch <= new_epoch - CHAIN_AGE
        ]
        for message in stale:
            self.in_flight.remove(message)
            self.stats.forced += 1
            self.deliver(message)

    def expected_path(self, receiver: Party, message: Message) -> str:
        """The path of the spec (3.5), and the model's update after a good delivery."""
        receiver.received = True
        if message.epoch > receiver.peer_epoch:  # DH ratchet step
            receiver.peer_epoch = message.epoch
            receiver.next_n = message.n + 1
            receiver.epoch += 1
            receiver.pn, receiver.ns = receiver.ns, 0
            return "new_chain"
        if message.epoch == receiver.peer_epoch and message.n >= receiver.next_n:
            receiver.next_n = message.n + 1
            return "current_chain"
        return "skipped"

    def check_duplicate(self, receiver: Party, message: Message) -> None:
        """The second copy raises DecryptionError and leaves the state as it was."""
        before = receiver.ratchet.to_dict()
        with pytest.raises(DecryptionError):
            receiver.ratchet.decrypt(message.header, message.ciphertext, AD)
        assert receiver.ratchet.to_dict() == before

    # ----------------------------------------------------------------------- run

    def run(self) -> Stats:
        """STEPS random actions, then every message left in flight, then one exchange."""
        for _ in range(STEPS):
            senders = [p for p in self.parties.values() if p.received]
            if self.in_flight and self.rng.random() >= SEND:
                self.deliver_random()
            else:
                self.send(self.rng.choice(senders))
        while self.in_flight:
            self.deliver_random()
        # The session still works both ways, whatever was lost (7.3).
        for name in ("alice", "bob"):
            message = self.send(self.parties[name])
            self.in_flight.remove(message)
            self.deliver(message)
        return self.stats


# ------------------------------------------------------------------------- tests


@pytest.mark.parametrize("seed", SEEDS)
def test_permuted_delivery(seed):
    """Over 300 seeds, every delivered message gives back its plaintext."""
    stats = Simulation(seed).run()
    assert stats.paths.total() >= 2  # at least the final exchange


def test_simulation_exercises_every_case():
    """Across the first 50 seeds: the three paths, losses, duplicates and forced delivery."""
    total = Stats()
    for seed in range(50):
        stats = Simulation(seed).run()
        total.paths.update(stats.paths)
        total.lost += stats.lost
        total.duplicates += stats.duplicates
        total.forced += stats.forced
    assert set(total.paths) == {"skipped", "current_chain", "new_chain"}
    assert min(total.paths.values()) >= 100
    assert total.lost >= 100
    assert total.duplicates >= 50
    assert total.forced >= 1


def _send(sender, count, tag):
    """count messages from sender, with texts tag0, tag1, ..."""
    return [(sender.encrypt(f"{tag}{i}".encode(), AD), f"{tag}{i}".encode()) for i in range(count)]


def _deliver(receiver, message):
    """Deliver one (header, ciphertext) and return (plaintext, path)."""
    (header, ciphertext), _ = message
    return receiver.decrypt_explained(header, ciphertext, AD)


def _assert_duplicate_rejected(receiver, message):
    """A second delivery raises DecryptionError and to_dict() does not change."""
    (header, ciphertext), _ = message
    before = receiver.to_dict()
    with pytest.raises(DecryptionError):
        receiver.decrypt(header, ciphertext, AD)
    assert receiver.to_dict() == before


def test_duplicate_fails_without_state_change(ratchet_pair):
    """A second delivery raises DecryptionError and the state does not change, on every path."""
    alice, bob = ratchet_pair
    a0, a1, a2 = _send(alice, 3, "a")
    assert _deliver(bob, a0) == (b"a0", "new_chain")
    _assert_duplicate_rejected(bob, a0)  # first message of a chain
    assert _deliver(bob, a2) == (b"a2", "current_chain")
    _assert_duplicate_rejected(bob, a2)  # current chain, after a skip
    assert _deliver(bob, a1) == (b"a1", "skipped")
    _assert_duplicate_rejected(bob, a1)  # skipped key, already used
    b0, b1 = _send(bob, 2, "b")
    assert _deliver(alice, b1) == (b"b1", "new_chain")
    assert _deliver(alice, b0) == (b"b0", "skipped")
    a3 = _send(alice, 1, "c")[0]
    assert _deliver(bob, a3) == (b"c0", "new_chain")
    _assert_duplicate_rejected(bob, a0)  # message of an old chain
    _assert_duplicate_rejected(alice, b1)
    # Nothing broke: the conversation goes on both ways.
    assert _deliver(alice, _send(bob, 1, "d")[0]) == (b"d0", "new_chain")
    assert _deliver(bob, _send(alice, 1, "e")[0]) == (b"e0", "new_chain")


def test_session_survives_loss(ratchet_pair):
    """After lost messages, including whole turns and chain openers, both ways still work."""
    alice, bob = ratchet_pair
    a0, _a1_lost, a2 = _send(alice, 3, "a")
    assert _deliver(bob, a0) == (b"a0", "new_chain")
    assert _deliver(bob, a2) == (b"a2", "current_chain")
    _b0_lost, b1 = _send(bob, 2, "b")  # the opener of Bob's chain is lost
    assert _deliver(alice, b1) == (b"b1", "new_chain")
    _send(alice, 2, "c")  # a whole turn of Alice is lost
    _send(alice, 1, "d")  # and the next message too
    b2 = _send(bob, 1, "e")[0]  # Bob answers on the same chain, never having heard back
    assert _deliver(alice, b2) == (b"e0", "current_chain")
    a5 = _send(alice, 1, "f")[0]
    assert _deliver(bob, a5) == (b"f0", "new_chain")
    assert _deliver(alice, _send(bob, 1, "g")[0]) == (b"g0", "new_chain")
    assert _deliver(bob, _send(alice, 1, "h")[0]) == (b"h0", "new_chain")
