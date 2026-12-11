"""The demo script end to end: in one process, and over the network with the attacker.

Integration plan in section 7.5 of the master plan; the script in its section 5.16 and the
attacker's table in its section 6.9. Catalog in section 10 of Juan's plan.

The first test is the one of milestone 2: two real Sessions and a list that plays Eve. The
second plays demo/guion.json through a real Eve on 127.0.0.1 with two clients, copies Bob's
state file after A6 as the USB stick does, and runs attack() on Eve's log. The expected
values are written by hand.
"""

import asyncio
import json
import shutil

from e2echat.attacker import attack
from e2echat.session import Session, WireMessage

TIMEOUT = 5.0  # seconds to wait for a message a client must receive

# Section 7 of Juan's plan: the reason of each message of demo/guion.json, with Bob's state
# stolen after A6, in Eve's msg_id order. Written by hand.
LABELS = "A1 A2 A3 B1 B2 A4 A5 A6 B3 B4 A7 B5 A8 B6".split()
EXPECTED_REASONS = {
    "A1": "deleted_key",
    "A2": "deleted_key",
    "A3": "deleted_key",
    "B1": "deleted_key",
    "B2": "deleted_key",
    "A4": "deleted_key",
    "A5": "skipped_key",
    "A6": "deleted_key",
    "B3": "sending_chain",
    "B4": "sending_chain",
    "A7": "stolen_ratchet_key",
    "B5": "new_ratchet_key",
    "A8": "new_ratchet_key",
    "B6": "new_ratchet_key",
}
READABLE = {"A5", "B3", "B4", "A7"}
# A5 is the seventh message Eve stores (msg_id 7), the one she loses.
DROP_MSG_IDS = frozenset({7})
# What each one decrypts, with A5 lost and Bob offline until he answers.
BOB_RECEIVES = "A1 A2 A3 A4 A6 A7 A8".split()
ALICE_RECEIVES = "B1 B2 B3 B4 B5 B6".split()


def receive_in_process(session, identity, store, message: WireMessage):
    """The client's rule of section 5.6: accept a new initial header, decrypt otherwise."""
    if session is None or (
        message.initial is not None and not session.matches_initial(message.initial)
    ):
        return Session.accept(identity, store, message)
    return session, session.decrypt(message)


def test_one_process_script(script, alice_identity, bob_identity, bob_store, bob_bundle):
    """The script with two Sessions and a list as Eve, A5 lost: the test of milestone 2."""
    messages = script["messages"]
    assert script["drop"] == ["A5"]
    sessions = {"alice": Session.start(alice_identity, bob_bundle), "bob": None}
    online = {"alice": True, "bob": False}  # Bob connects when he first answers
    eve: list[tuple[str, str, str, str]] = []  # (recipient, sender, label, message as JSON)
    received = {"alice": [], "bob": []}
    skipped_at = {}  # Bob's stored skipped keys after each message he reads

    def deliver() -> None:
        """Eve hands every queued message to its recipient if online, in order."""
        for item in [item for item in eve if online[item[0]]]:
            eve.remove(item)
            recipient, sender, label, text = item
            wire = WireMessage.from_dict(json.loads(text))
            if recipient == "bob":
                sessions["bob"], plaintext = receive_in_process(
                    sessions["bob"], bob_identity, bob_store, wire
                )
                skipped_at[label] = sessions["bob"].ratchet.summary()["skipped"]
            else:
                plaintext = sessions["alice"].decrypt(wire)
            received[recipient].append((label, sender, plaintext.decode("utf-8")))

    for message in messages:
        sender, label = message["from"], message["label"]
        recipient = "bob" if sender == "alice" else "alice"
        if not online[sender]:
            online[sender] = True
            deliver()
        wire = sessions[sender].encrypt(message["text"].encode("utf-8"))
        if label not in script["drop"]:  # Eve loses A5
            eve.append((recipient, sender, label, json.dumps(wire.to_dict())))
        deliver()

    texts = {m["label"]: m["text"] for m in messages}
    assert eve == []
    assert received["bob"] == [(label, "alice", texts[label]) for label in BOB_RECEIVES]
    assert received["alice"] == [(label, "bob", texts[label]) for label in ALICE_RECEIVES]
    # Bob keeps the key of A5 from the moment A6 arrives.
    assert (skipped_at["A4"], skipped_at["A6"]) == (0, 1)


async def test_network_script_and_attacker(script, make_relay, make_client, tmp_path):
    """Eve with drop {7}, two clients, the script over the network, the theft after A6 and
    attack() on the log: the fourteen reasons of the table."""
    messages = script["messages"]
    eve = await make_relay(drop=DROP_MSG_IDS)
    bob_state = tmp_path / "state-bob"
    stolen = tmp_path / "robado" / "bob.json"

    # As before the demo: Bob registers with this Eve and leaves.
    bob = await make_client("bob", url=eve.url)
    await bob.close()
    clients = {"alice": await make_client("alice", url=eve.url), "bob": None}
    waiting_for_bob = []  # what Bob must read when he connects

    for message in messages:
        sender, label, text = message["from"], message["label"], message["text"]
        recipient = "bob" if sender == "alice" else "alice"
        if clients[sender] is None:  # Bob connects to answer, and gets his queue first
            clients[sender] = await make_client(sender, state_dir=bob_state, url=eve.url)
            for expected in waiting_for_bob:
                assert await asyncio.wait_for(clients[sender].next_message(), TIMEOUT) == expected
        await clients[sender].send_text(recipient, text)
        if label not in script["drop"]:
            if clients[recipient] is None:
                waiting_for_bob.append((sender, text))
            else:
                got = await asyncio.wait_for(clients[recipient].next_message(), TIMEOUT)
                assert got == (sender, text)
        if label == script["steal_after"]:  # Bob saved A6 before handing it over
            stolen.parent.mkdir()
            shutil.copyfile(bob_state / "bob.json", stolen)

    rows = attack(stolen, eve.log_path, "bob", "alice")
    texts = {m["label"]: m["text"] for m in messages}
    assert [row.msg_id for row in rows] == list(range(1, 15))
    assert {label: row.reason for label, row in zip(LABELS, rows, strict=True)} == (
        EXPECTED_REASONS
    )
    for label, row in zip(LABELS, rows, strict=True):
        assert row.sender == ("alice" if label.startswith("A") else "bob")
        assert row.readable == (label in READABLE)
        assert row.plaintext == (texts[label] if label in READABLE else None)
