"""The clients of Alice and Bob over a real Eve on 127.0.0.1, with the make_client fixture.

Contract in sections 5.15 and 5.17 of the master plan; design in its section 6.8; the
criteria fixed in steps Santiago 8 to 10 in section 9 of Santiago's plan. Catalog in
section 10 of Juan's plan.

The clients use the real Session (step Santiago 13). What a client did is read from its
state file and from Eve's log, written by hand where a value is expected.
"""

import asyncio
import base64
import json
import re
from pathlib import Path

import pytest

TIMEOUT = 5.0  # seconds to wait for something a client or Eve must do
QUIET = 0.2  # seconds of silence that count as "nothing arrived"

# Section 5.15 of the master plan: the fields of a state file.
STATE_FIELDS = {
    "version",
    "user",
    "identity",
    "prekeys",
    "sessions",
    "archived_sessions",
    "seen_msg_ids",
    "sent_msg_ids",
    "known_identities",
}
# Section 6.6 of the master plan: twelve groups of five digits.
SAFETY_FORMAT = re.compile(r"^\d{5}( \d{5}){11}$")
# One-time prekeys of a new client (section 9 of Santiago's plan).
NEW_CLIENT_PREKEYS = 20
# Previous sessions a client keeps per contact (section 5.15 of the master plan).
ARCHIVED_PER_CONTACT = 5


# ------------------------------------------------------------------ helpers


def read_log(path: Path) -> list[dict]:
    """Eve's log, one JSON object per complete line."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def events(path: Path, kind: str) -> list[dict]:
    """The events of one kind in Eve's log, in file order."""
    return [event for event in read_log(path) if event["event"] == kind]


async def wait_event(path: Path, kind: str, **fields) -> dict:
    """Wait until Eve logs an event of kind with these fields; fail after TIMEOUT."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + TIMEOUT
    while True:
        for event in events(path, kind):
            if all(event.get(name) == value for name, value in fields.items()):
                return event
        if loop.time() > deadline:
            pytest.fail(f"Eve never logged {kind} with {fields}")
        await asyncio.sleep(0.02)


def read_state(client) -> dict:
    """The client's state file as JSON."""
    return json.loads(client.state_path.read_text(encoding="utf-8"))


def header_counter(message: dict) -> int:
    """The counter n of a message's 40-byte header: dh, then pn and n as u32 big endian."""
    header = base64.b64decode(message["header"])
    assert len(header) == 40
    return int.from_bytes(header[36:40], "big")


async def receive(client) -> tuple[str, str]:
    """The next decrypted message of client; fails the test if none comes within TIMEOUT."""
    return await asyncio.wait_for(client.next_message(), TIMEOUT)


async def send_crossed(first, second, first_text: str, second_text: str) -> None:
    """Both clients encrypt and save a message before either one is delivered.

    As when both people press Enter within the network delay: each message goes out with
    the active session its sender had, and they cross on the way.
    """
    outgoing = []
    for client, peer, text in ((first, second, first_text), (second, first, second_text)):
        wire = client.sessions[peer.user].encrypt(text.encode("utf-8"))
        client._save()  # R1
        outgoing.append({"type": "send", "to": peer.user, "message": wire.to_dict()})
    await asyncio.gather(first._request(outgoing[0]), second._request(outgoing[1]))


def warnings(shown: list[str]) -> list[str]:
    """The warnings among the lines a client showed."""
    return [line for line in shown if line.startswith("Aviso")]


async def nothing_received(client) -> None:
    """No decrypted message reaches client for QUIET seconds."""
    with pytest.raises(TimeoutError):
        extra = await asyncio.wait_for(client.next_message(), QUIET)
        pytest.fail(f"{client.user} received {extra}")


# ------------------------------------------------------------------ tests


async def test_registers_on_first_connect(make_client, relay):
    """The first connect registers the user's bundle; a reconnection does not."""
    alice = await make_client("alice")
    (registered,) = events(relay.log_path, "registered")
    assert registered["user"] == "alice"
    assert registered["identity"] == alice.identity.public().to_dict()
    assert registered["one_time_prekeys"] == NEW_CLIENT_PREKEYS
    await alice.close()

    await make_client("alice", state_dir=alice.state_path.parent)
    assert [e["user"] for e in events(relay.log_path, "connected")] == ["alice", "alice"]
    assert len(events(relay.log_path, "registered")) == 1


async def test_message_to_offline_peer(make_client, tmp_path):
    """Alice writes while Bob is offline; Bob connects and gets it with next_message."""
    bob = await make_client("bob")  # registers, so that Eve can serve his bundle
    await bob.close()

    alice = await make_client("alice")
    await alice.send_text("bob", "Hola Bob, te escribo aunque estés desconectado.")

    bob = await make_client("bob", state_dir=tmp_path / "state-bob")
    assert await receive(bob) == ("alice", "Hola Bob, te escribo aunque estés desconectado.")
    await bob.send_text("alice", "Hola Alice, ya me conecté.")
    assert await receive(alice) == ("bob", "Hola Alice, ya me conecté.")


async def test_restart_both_clients(make_client, relay):
    """Both clients close and reopen on the same state files, and the conversation goes on."""
    alice = await make_client("alice")
    bob = await make_client("bob")
    await alice.send_text("bob", "uno")
    assert await receive(bob) == ("alice", "uno")
    await bob.send_text("alice", "dos")
    assert await receive(alice) == ("bob", "dos")
    await alice.close()
    await bob.close()

    alice = await make_client("alice", state_dir=alice.state_path.parent)
    bob = await make_client("bob", state_dir=bob.state_path.parent)
    await bob.send_text("alice", "tres")
    assert await receive(alice) == ("bob", "tres")
    await alice.send_text("bob", "cuatro")
    assert await receive(bob) == ("alice", "cuatro")
    # The sessions came back from the files: nobody fetched a bundle again.
    assert len(events(relay.log_path, "bundle_served")) == 1


async def test_r1_state_saved_before_send(make_client, relay):
    """If the send fails after the save, the saved Ns is already advanced: no key repeats."""
    alice = await make_client("alice")
    bob = await make_client("bob")
    await alice.send_text("bob", "uno")  # n = 0
    assert await receive(bob) == ("alice", "uno")

    real_request = alice._request
    lost = []

    async def connection_lost_on_send(message: dict) -> dict:
        """The connection drops just as a send leaves; other requests go through."""
        if message["type"] == "send":
            lost.append(message["message"])
            raise ConnectionError("lost the connection to Eve")
        return await real_request(message)

    alice._request = connection_lost_on_send
    with pytest.raises(ConnectionError):
        await alice.send_text("bob", "dos")
    assert header_counter(lost[0]) == 1
    # On disk, the sending chain is already past the message that never left.
    assert read_state(alice)["sessions"]["bob"]["ratchet"]["Ns"] == 2
    assert len(events(relay.log_path, "stored")) == 1

    alice._request = real_request
    await alice.close()
    alice = await make_client("alice", state_dir=alice.state_path.parent)
    await alice.send_text("bob", "tres")
    assert header_counter(events(relay.log_path, "stored")[-1]) == 2  # a new key, not n = 1
    assert await receive(bob) == ("alice", "tres")


async def test_r3_duplicate_discarded(make_client, relay):
    """A deliver repeated with the same msg_id is acknowledged and dropped without error."""
    alice = await make_client("alice")
    bob = await make_client("bob")
    await alice.send_text("bob", "uno")
    assert await receive(bob) == ("alice", "uno")

    async def ack_lost(msg_id: int) -> None:
        """The ack never reaches Eve, so she keeps the message queued."""

    bob._ack = ack_lost
    await alice.send_text("bob", "dos")  # msg_id 2
    assert await receive(bob) == ("alice", "dos")
    await bob.close()

    bob = await make_client("bob", state_dir=bob.state_path.parent, connect=False)
    shown = []
    bob._show = shown.append
    await bob.connect()  # Eve delivers msg_id 2 again
    await wait_event(relay.log_path, "delivered", msg_id=2)  # the repeat was acknowledged
    await nothing_received(bob)
    assert shown == []  # no warning: it was never decrypted a second time
    assert read_state(bob)["seen_msg_ids"] == [1, 2]

    await alice.send_text("bob", "tres")
    assert await receive(bob) == ("alice", "tres")


async def test_reregisters_after_server_restart(make_client, make_relay, relay):
    """With a new Eve the client registers again, empties seen_msg_ids and talks on."""
    alice = await make_client("alice")
    bob = await make_client("bob")
    for text in ("uno", "dos"):
        await alice.send_text("bob", text)
        assert await receive(bob) == ("alice", text)
    # The msg_id of each ok is saved as soon as send_text returns.
    assert read_state(alice)["sent_msg_ids"] == [1, 2]
    await bob.send_text("alice", "tres")
    assert await receive(alice) == ("bob", "tres")
    assert (read_state(bob)["seen_msg_ids"], read_state(bob)["sent_msg_ids"]) == ([1, 2], [3])
    await alice.close()
    await bob.close()

    new_eve = await make_relay()
    bob = await make_client("bob", state_dir=bob.state_path.parent, url=new_eve.url)
    assert [e["user"] for e in events(new_eve.log_path, "registered")] == ["bob"]
    assert (read_state(bob)["seen_msg_ids"], read_state(bob)["sent_msg_ids"]) == ([], [])

    alice = await make_client("alice", state_dir=alice.state_path.parent, url=new_eve.url)
    await alice.send_text("bob", "cuatro")
    # The new Eve numbers from 1 again: without emptying seen_msg_ids, R3 would drop it.
    assert [e["msg_id"] for e in events(new_eve.log_path, "stored")] == [1]
    assert await receive(bob) == ("alice", "cuatro")
    await bob.send_text("alice", "cinco")
    assert await receive(alice) == ("bob", "cinco")
    assert (read_state(bob)["seen_msg_ids"], read_state(bob)["sent_msg_ids"]) == ([1], [2])


async def test_reregisters_with_new_state(make_client, relay, tmp_path):
    """A client with an empty state folder registers again although Eve knows the user.

    Otherwise Eve keeps serving the bundle of the deleted state, and the first message
    of the peer, encrypted for keys that no longer exist, could not be decrypted.
    """
    bob = await make_client("bob")
    await bob.close()
    alice = await make_client("alice")

    bob = await make_client("bob", state_dir=tmp_path / "state-bob-new")
    registered = events(relay.log_path, "registered")
    assert [e["user"] for e in registered] == ["bob", "alice", "bob"]
    assert registered[-1]["identity"] == bob.identity.public().to_dict()

    await alice.send_text("bob", "uno")
    assert await receive(bob) == ("alice", "uno")
    await bob.send_text("alice", "dos")
    assert await receive(alice) == ("bob", "dos")


async def test_simultaneous_start_converges(make_client):
    """Alice and Bob start a session at the same time and their messages cross twice.

    Each one accepts the session of the other and archives its own; every message
    decrypts, and the first exchange that does not cross leaves both in the same session
    (rule of section 5.6).
    """
    alice = await make_client("alice")
    bob = await make_client("bob")
    shown = []
    alice._show = bob._show = shown.append
    await alice._ensure_session("bob")  # both use /chat at the same time
    await bob._ensure_session("alice")

    await send_crossed(alice, bob, "A1", "B1")
    assert await receive(bob) == ("alice", "A1")
    assert await receive(alice) == ("bob", "B1")
    await send_crossed(alice, bob, "A2", "B2")
    assert await receive(bob) == ("alice", "A2")
    assert await receive(alice) == ("bob", "B2")
    await alice.send_text("bob", "A3")
    assert await receive(bob) == ("alice", "A3")
    await bob.send_text("alice", "B3")
    assert await receive(alice) == ("bob", "B3")

    # The same session on both sides: the same X3DH, so the same EK_A.
    assert alice.sessions["bob"].initial_ek == bob.sessions["alice"].initial_ek
    assert len(read_state(alice)["archived_sessions"]["bob"]) == 1
    assert len(read_state(bob)["archived_sessions"]["alice"]) == 1
    assert warnings(shown) == []  # nothing discarded and no identity changed


async def test_archive_keeps_five_sessions(make_client, tmp_path):
    """Alice starts over seven times; Bob keeps her five previous sessions, newest first."""
    bob = await make_client("bob")
    shown = []
    bob._show = shown.append
    alices = []
    for number in range(ARCHIVED_PER_CONTACT + 2):
        alice = await make_client("alice", state_dir=tmp_path / f"state-alice-{number}")
        await alice.send_text("bob", f"hola {number}")
        assert await receive(bob) == ("alice", f"hola {number}")
        await alice.close()
        alices.append(alice)

    identities = [alice.identity.public().to_dict() for alice in alices]
    state = read_state(bob)
    assert state["sessions"]["alice"]["peer"] == identities[-1]
    archived = [session["peer"] for session in state["archived_sessions"]["alice"]]
    assert archived == identities[-2 : -2 - ARCHIVED_PER_CONTACT : -1]
    assert len(warnings(shown)) == len(alices) - 1  # each new identity, once


async def test_rejects_state_of_version_1(make_client):
    """A state file of version 1 raises ValueError and is left as it was (section 5.15)."""
    bob = await make_client("bob")
    await bob.close()
    state = read_state(bob)
    state["version"] = 1
    del state["archived_sessions"], state["sent_msg_ids"]
    bob.state_path.write_text(json.dumps(state), encoding="utf-8")
    before = bob.state_path.read_bytes()

    with pytest.raises(ValueError):
        await make_client("bob", state_dir=bob.state_path.parent, connect=False)
    assert bob.state_path.read_bytes() == before


async def test_state_file_is_valid_json(make_client):
    """The state file has the shape of section 5.15, and no temporary file is left."""
    alice = await make_client("alice")
    bob = await make_client("bob")
    await alice.send_text("bob", "uno")
    assert await receive(bob) == ("alice", "uno")
    await bob.send_text("alice", "dos")
    assert await receive(alice) == ("bob", "dos")
    await bob.close()

    raw = bob.state_path.read_bytes()
    assert b"\r" not in raw  # LF line ends, two-space indentation
    assert raw.startswith(b'{\n  "version": 2,\n')
    assert raw.endswith(b"}\n")
    state = json.loads(raw.decode("utf-8"))
    assert set(state) == STATE_FIELDS
    assert (state["version"], state["user"]) == (2, "bob")
    assert set(state["sessions"]) == {"alice"}
    assert state["archived_sessions"] == {}
    assert (state["seen_msg_ids"], state["sent_msg_ids"]) == ([1], [2])
    assert state["known_identities"] == {"alice": alice.identity.public().to_dict()}
    assert [p.name for p in bob.state_path.parent.iterdir()] == ["bob.json"]


async def test_safety_numbers_match(make_client):
    """safety_number gives the same twelve groups in both clients, before and after a session."""
    alice = await make_client("alice")
    bob = await make_client("bob")
    before = await alice.safety_number("bob")  # no session yet: fetch_identity
    assert SAFETY_FORMAT.match(before)
    assert await bob.safety_number("alice") == before

    await alice.send_text("bob", "uno")
    assert await receive(bob) == ("alice", "uno")
    assert await alice.safety_number("bob") == before  # from the session now
    assert await bob.safety_number("alice") == before
