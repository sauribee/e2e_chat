"""Comparison baselines: a static key and the symmetric ratchet alone, against the Double Ratchet.

Contract: master plan, section 5.14 (signatures) and 5.16 (demo script). Design: master plan,
section 6.9 (expected columns), and Juan's plan, section 8. The three columns say what a
thief of the victim's state reads: the symmetric ratchet protects the past, the
Diffie-Hellman ratchet heals the future. No network; only load_script reads the disk.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from e2echat.encoding import read_u32, u32
from e2echat.envelope import Header, open_sealed, seal
from e2echat.errors import DecryptionError, E2EChatError, EncodingError, TooManySkippedError
from e2echat.mirror import PassiveMirror
from e2echat.primitives import (
    KEY_LEN,
    aead_decrypt,
    aead_encrypt,
    generate_dh,
    hkdf_sha256,
    public_bytes,
)
from e2echat.ratchet import MAX_SKIP, MAX_SKIPPED_TOTAL, DoubleRatchet, kdf_ck

_STATIC_INFO = b"E2EChat_Static"
_SYMMETRIC_INFO = b"E2EChat_Symmetric"
_NONCE_LEN = 12
_TAG_LEN = 16
_COUNTER_LEN = 4
_COMPARISON_AD = b"E2EChat_Comparison"  # associated data of the Double Ratchet column


class StaticKeySession:
    """One key derived from SK for every message, in both directions (6.9, first column).

    Whoever steals it reads everything, before and after the theft.
    """

    def __init__(self, sk: bytes) -> None:
        self.key = hkdf_sha256(sk, bytes(32), _STATIC_INFO, KEY_LEN)

    def encrypt(self, plaintext: bytes) -> bytes:
        """Random 12-byte nonce || AES-GCM ciphertext and tag, no associated data."""
        nonce = os.urandom(_NONCE_LEN)
        return nonce + aead_encrypt(self.key, nonce, plaintext, b"")

    def decrypt(self, data: bytes) -> bytes:
        """Open nonce || ciphertext; DecryptionError if it is short or does not authenticate."""
        if len(data) < _NONCE_LEN + _TAG_LEN:
            raise DecryptionError(f"static message of {len(data)} bytes is too short")
        return aead_decrypt(self.key, data[:_NONCE_LEN], data[_NONCE_LEN:], b"")

    def attempt(self, data: bytes) -> bytes | None:
        """What a thief of this state reads: the plaintext, or None."""
        try:
            return self.decrypt(data)
        except E2EChatError:
            return None

    def copy(self) -> StaticKeySession:
        """An independent copy, as a thief gets it."""
        stolen = object.__new__(StaticKeySession)
        stolen.key = self.key
        return stolen


class SymmetricRatchetSession:
    """The two symmetric chains without the Diffie-Hellman ratchet (6.9, second column).

    HKDF(SK) gives Alice's chain to Bob and Bob's chain to Alice; each message advances its
    chain with kdf_ck and is sealed with u32(n) as header and associated data. Skipped keys
    are stored within MAX_SKIP and MAX_SKIPPED_TOTAL. A thief reads only the skipped keys of
    the past, and the whole future, because nothing new ever enters the chains.
    """

    def __init__(self, sk: bytes, is_alice: bool) -> None:
        okm = hkdf_sha256(sk, bytes(32), _SYMMETRIC_INFO, 2 * KEY_LEN)
        alice_to_bob, bob_to_alice = okm[:KEY_LEN], okm[KEY_LEN:]
        self.CKs, self.CKr = (
            (alice_to_bob, bob_to_alice) if is_alice else (bob_to_alice, alice_to_bob)
        )
        self.Ns = 0
        self.Nr = 0
        self.skipped: dict[int, bytes] = {}  # message number -> message key

    def encrypt(self, plaintext: bytes) -> tuple[bytes, bytes]:
        """Return (u32(n), ciphertext), sealed with the next key of the sending chain."""
        header = u32(self.Ns)
        self.CKs, mk = kdf_ck(self.CKs)
        self.Ns += 1
        return header, seal(mk, plaintext, header)

    def decrypt(self, header: bytes, ciphertext: bytes) -> bytes:
        """Decrypt a message of the peer; transactional: on any exception nothing changes."""
        n = _counter(header)
        work = self.copy()
        mk = work.skipped.pop(n, None)
        if mk is None:
            if n < work.Nr:
                raise DecryptionError(f"no key left for message {n}")
            work._skip_message_keys(n)
            work.CKr, mk = kdf_ck(work.CKr)
            work.Nr += 1
        plaintext = open_sealed(mk, ciphertext, bytes(header))  # raises DecryptionError
        self.__dict__.update(work.__dict__)
        return plaintext

    def _skip_message_keys(self, until: int) -> None:
        """Store the receiving chain's keys up to message until, within both caps."""
        missing = until - self.Nr
        if missing > MAX_SKIP:
            raise TooManySkippedError(f"{missing} skipped keys in one chain (max {MAX_SKIP})")
        if len(self.skipped) + missing > MAX_SKIPPED_TOTAL:
            raise TooManySkippedError(
                f"{len(self.skipped) + missing} skipped keys in the session "
                f"(max {MAX_SKIPPED_TOTAL})"
            )
        while self.Nr < until:
            self.CKr, self.skipped[self.Nr] = kdf_ck(self.CKr)
            self.Nr += 1

    def attempt(self, header: bytes, ciphertext: bytes, *, sent_by_owner: bool) -> bytes | None:
        """What a thief of this state reads: the plaintext, or None; never changes the state.

        A message of the owner is tried with the stolen sending chain, at most MAX_SKIP
        messages ahead; one of the peer, as the owner would receive it, on a copy.
        """
        if not sent_by_owner:
            try:
                return self.copy().decrypt(header, ciphertext)
            except E2EChatError:
                return None
        try:
            n = _counter(header)
        except EncodingError:
            return None
        missing = n - self.Ns
        if missing < 0 or missing > MAX_SKIP:
            return None
        ck = self.CKs
        for _ in range(missing):
            ck, _ = kdf_ck(ck)
        _, mk = kdf_ck(ck)
        try:
            return open_sealed(mk, ciphertext, bytes(header))
        except E2EChatError:
            return None

    def copy(self) -> SymmetricRatchetSession:
        """An independent copy, as a thief gets it."""
        stolen = object.__new__(SymmetricRatchetSession)
        stolen.__dict__.update(self.__dict__)
        stolen.skipped = dict(self.skipped)
        return stolen


def _counter(header: bytes) -> int:
    """The message number of a symmetric-only header; EncodingError if it is not 4 bytes."""
    if len(header) != _COUNTER_LEN:
        raise EncodingError(f"symmetric header of {len(header)} bytes instead of {_COUNTER_LEN}")
    return read_u32(bytes(header), 0)


@dataclass(frozen=True)
class ComparisonRow:
    """One label of the script and whether Eve reads it under each design (5.14)."""

    label: str  # "A1", "B3", ...
    after_theft: bool
    static: bool  # readable by Eve with a static key
    symmetric: bool  # readable with the symmetric ratchet alone
    double: bool  # readable with the Double Ratchet


def load_script(path: Path) -> dict:
    """Read demo/guion.json in UTF-8 and check it (5.16); ValueError if it is invalid."""
    script = json.loads(Path(path).read_text(encoding="utf-8"))  # JSONDecodeError is ValueError
    _check_script(script)
    return script


def _check_script(script: Any) -> None:
    """The shape of 5.16: two distinct users, unique labels, drop and steal_after among them."""
    if not isinstance(script, dict):
        raise ValueError("El guion no es un objeto JSON.")
    for field in ("victim", "peer", "drop", "steal_after", "messages"):
        if field not in script:
            raise ValueError(f"Al guion le falta el campo {field!r}.")
    victim, peer = script["victim"], script["peer"]
    if not isinstance(victim, str) or not isinstance(peer, str) or victim == peer:
        raise ValueError("victim y peer del guion deben ser dos usuarios distintos.")
    messages = script["messages"]
    if not isinstance(messages, list) or not messages:
        raise ValueError("El guion no tiene mensajes.")
    labels: list[str] = []
    for message in messages:
        if not isinstance(message, dict) or not all(
            isinstance(message.get(field), str) for field in ("label", "from", "text")
        ):
            raise ValueError(f"Mensaje del guion sin label, from o text: {message!r}.")
        if message["from"] not in (victim, peer):
            raise ValueError(
                f"El mensaje {message['label']} es de {message['from']}, que no es"
                f" {victim} ni {peer}."
            )
        labels.append(message["label"])
    if len(set(labels)) != len(labels):
        raise ValueError("El guion repite etiquetas.")
    drop = script["drop"]
    if not isinstance(drop, list) or not all(label in labels for label in drop):
        raise ValueError(f"drop debe ser una lista de etiquetas del guion, no {drop!r}.")
    if script["steal_after"] not in labels:
        raise ValueError(f"steal_after ({script['steal_after']!r}) no es una etiqueta del guion.")


@dataclass(frozen=True)
class _Recorded:
    """One message as Eve records it, in the three designs."""

    label: str
    sent_by_victim: bool
    after_theft: bool
    static: bytes
    symmetric: tuple[bytes, bytes]
    double: tuple[Header, bytes]


def run_comparison(script: dict) -> list[ComparisonRow]:
    """Play the whole script in one process, theft included; one row per label (6.9).

    The first sender starts the three sessions. A dropped message is recorded but never
    delivered. Right after steal_after, the victim's three states are copied; at the end
    every recorded message is tried with the three stolen copies.
    """
    _check_script(script)
    victim, peer = script["victim"], script["peer"]
    drop = set(script["drop"])
    initiator = script["messages"][0]["from"]
    responder = peer if initiator == victim else victim

    sk = os.urandom(KEY_LEN)
    responder_pair = generate_dh()
    static = {victim: StaticKeySession(sk), peer: StaticKeySession(sk)}
    symmetric = {
        initiator: SymmetricRatchetSession(sk, is_alice=True),
        responder: SymmetricRatchetSession(sk, is_alice=False),
    }
    double = {
        initiator: DoubleRatchet.init_alice(sk, public_bytes(responder_pair)),
        responder: DoubleRatchet.init_bob(sk, responder_pair),
    }

    recorded: list[_Recorded] = []
    stolen: tuple[StaticKeySession, SymmetricRatchetSession, PassiveMirror] | None = None
    for message in script["messages"]:
        sender = message["from"]
        receiver = peer if sender == victim else victim
        text = message["text"].encode("utf-8")
        record = _Recorded(
            label=message["label"],
            sent_by_victim=sender == victim,
            after_theft=stolen is not None,
            static=static[sender].encrypt(text),
            symmetric=symmetric[sender].encrypt(text),
            double=double[sender].encrypt(text, _COMPARISON_AD),
        )
        recorded.append(record)
        if record.label not in drop:
            static[receiver].decrypt(record.static)
            symmetric[receiver].decrypt(*record.symmetric)
            double[receiver].decrypt(*record.double, _COMPARISON_AD)
        if record.label == script["steal_after"]:
            stolen_double = DoubleRatchet.from_dict(double[victim].to_dict())
            stolen = (
                static[victim].copy(),
                symmetric[victim].copy(),
                PassiveMirror(stolen_double, _COMPARISON_AD),
            )
    assert stolen is not None  # _check_script: steal_after is a label of the script

    stolen_static, stolen_symmetric, mirror = stolen
    rows = []
    for record in recorded:
        double_attempt = mirror.attempt(
            *record.double, sent_by_victim=record.sent_by_victim, after_theft=record.after_theft
        )
        rows.append(
            ComparisonRow(
                label=record.label,
                after_theft=record.after_theft,
                static=stolen_static.attempt(record.static) is not None,
                symmetric=stolen_symmetric.attempt(
                    *record.symmetric, sent_by_owner=record.sent_by_victim
                )
                is not None,
                double=double_attempt.readable,
            )
        )
    return rows
