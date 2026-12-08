"""Eve as relay server, over raw WebSocket connections and without ChatClient.

Contract in sections 5.8, 5.9 and 5.17 of the master plan; design in its section 6.7; the
criteria fixed in steps Santiago 7 and 16 in section 8 of Santiago's plan. Catalog in
section 10 of Juan's plan.

Eve never checks the keys she relays, so most tests publish placeholder bundles built here
with the standard library. Only the swap-bundle tests use real keys and sessions, because
Eve must read what Alice writes with the forged ones.
"""

import asyncio
import base64
import contextlib
import json
import re
from pathlib import Path

import pytest
from websockets.asyncio.client import ClientConnection, connect

# Seconds to wait for a message that Eve must send.
TIMEOUT = 5.0
# Seconds of silence that count as "Eve sent nothing". Whatever Eve sends because of a
# request is written before her reply to it, so by then it is already on its way.
QUIET = 0.2

# utc_now() of section 6 of Santiago's plan: ISO 8601 in UTC with milliseconds.
TIME_FORMAT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+00:00$")

# Section 5.9 of the master plan: the fields of every server_log.jsonl event, by hand.
SERVER_EVENT_FIELDS = {
    "registered": {"user", "identity", "signed_prekey", "one_time_prekeys"},
    "connected": {"user"},
    "disconnected": {"user"},
    "bundle_served": {
        "user",
        "requested_by",
        "one_time_prekey_id",
        "one_time_prekeys_left",
        "forged",
    },
    "stored": {"msg_id", "from", "to", "size", "initial", "header", "ciphertext"},
    "delivered": {"msg_id"},
    "dropped": {"msg_id"},
    "mitm_read": {"msg_id", "plaintext"},
}


# ------------------------------------------------------------------ placeholders


def b64(data: bytes) -> str:
    """Standard base64 with padding, as every binary field travels (section 5.8)."""
    return base64.b64encode(data).decode("ascii")


def placeholder_identity(seed: int) -> dict:
    """A public identity of the right shape and lengths; Eve does not verify it."""
    return {
        "dh": b64(bytes([seed]) * 32),
        "sig": b64(bytes([seed + 1]) * 32),
        "binding_signature": b64(bytes([seed + 2]) * 64),
    }


def placeholder_signed_prekey(seed: int) -> dict:
    """A signed prekey as it travels in register: {"id", "public", "signature"}."""
    return {"id": 1, "public": b64(bytes([seed]) * 32), "signature": b64(bytes([seed]) * 64)}


def placeholder_prekeys(ids: list[int], seed: int = 0) -> list[dict]:
    """One-time prekeys as they travel: a list of {"id", "public"}, a distinct key per id."""
    return [{"id": i, "public": b64(bytes([(seed + i) % 256]) * 32)} for i in ids]


def placeholder_message(number: int) -> dict:
    """A message as it travels in send: {"initial", "header", "ciphertext"}."""
    return {
        "initial": None,
        "header": b64(bytes([number % 256]) * 40),
        "ciphertext": b64(f"ciphertext {number}".encode()),
    }


def placeholder_register(user: str) -> dict:
    """The fields of a register message for user, without its type."""
    return {
        "user": user,
        "identity": placeholder_identity(1),
        "signed_prekey": placeholder_signed_prekey(4),
        "one_time_prekeys": placeholder_prekeys([1]),
    }


# ------------------------------------------------------------------ connections


class Line:
    """One raw WebSocket connection to Eve, speaking the JSON of section 5.8."""

    def __init__(self, websocket: ClientConnection) -> None:
        self.websocket = websocket

    async def send(self, **message) -> None:
        await self.websocket.send(json.dumps(message))

    async def send_raw(self, text: str) -> None:
        await self.websocket.send(text)

    async def recv(self) -> dict:
        """The next message from Eve; fails the test if none comes within TIMEOUT."""
        return json.loads(await asyncio.wait_for(self.websocket.recv(), TIMEOUT))

    async def expect(self, kind: str) -> dict:
        """The next message from Eve, which must be of type kind."""
        message = await self.recv()
        assert message["type"] == kind, message
        return message

    async def silent(self) -> None:
        """Eve sends nothing on this connection for QUIET seconds."""
        with pytest.raises(TimeoutError):
            # Cancelling recv loses nothing: the next recv would still return the message.
            extra = await asyncio.wait_for(self.websocket.recv(), QUIET)
            pytest.fail(f"Eve sent {extra}")

    async def hello(self, user: str) -> dict:
        """Say hello as user and return Eve's ok; the deliver messages come after it."""
        await self.send(type="hello", user=user)
        return await self.expect("ok")

    async def register(self, user: str, prekey_ids: list[int], seed: int = 10) -> dict:
        """Publish a placeholder bundle for user and return the register message sent."""
        message = {
            "type": "register",
            "user": user,
            "identity": placeholder_identity(seed),
            "signed_prekey": placeholder_signed_prekey(seed + 3),
            "one_time_prekeys": placeholder_prekeys(prekey_ids, seed + 4),
        }
        await self.send(**message)
        assert await self.recv() == {"type": "ok", "request": "register"}
        return message

    async def fetch_bundle(self, user: str) -> dict:
        await self.send(type="fetch_bundle", user=user)
        return await self.expect("bundle")

    async def send_message(self, to: str, message: dict) -> int:
        """Send message to to and return the msg_id that Eve gives it."""
        await self.send(type="send", to=to, message=message)
        ok = await self.expect("ok")
        assert ok["request"] == "send"
        return ok["msg_id"]

    async def close(self) -> None:
        await self.websocket.close()


@pytest.fixture
async def dial():
    """Factory of raw connections: await dial(url, user) connects and, with user, says hello."""
    lines = []

    async def _dial(url: str, user: str | None = None) -> Line:
        line = Line(await connect(url))
        lines.append(line)
        if user is not None:
            await line.hello(user)
        return line

    try:
        yield _dial
    finally:
        for line in lines:
            with contextlib.suppress(Exception):  # a test may already have closed it
                await line.close()


# ------------------------------------------------------------------ log helpers


def read_log(log_path: Path) -> list[dict]:
    """Every event of a JSONL log, parsed here and not with the code under test."""
    lines = log_path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def events(log_path: Path, name: str) -> list[dict]:
    """The events called name, in log order."""
    return [event for event in read_log(log_path) if event["event"] == name]


async def wait_for_event(log_path: Path, name: str, count: int = 1) -> None:
    """Wait until the log holds count events called name (disconnected comes late)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + TIMEOUT
    while len(events(log_path, name)) < count:
        assert loop.time() < deadline, f"no {name} event in {TIMEOUT} s"
        await asyncio.sleep(0.01)


def position(log: list[dict], name: str, msg_id: int) -> int:
    """Index in log of the only event called name about msg_id."""
    found = [i for i, e in enumerate(log) if e["event"] == name and e.get("msg_id") == msg_id]
    assert len(found) == 1, (name, msg_id, found)
    return found[0]


# ------------------------------------------------------------------ hello and bundles


async def test_hello_reports_registered(relay, dial):
    """ok to hello has registered false for a new user and true after register."""
    alice = await dial(relay.url)
    assert await alice.hello("alice") == {
        "type": "ok",
        "request": "hello",
        "registered": False,
        "pending": 0,
    }
    await alice.register("alice", [1, 2, 3])
    assert (await alice.hello("alice"))["registered"] is True

    again = await dial(relay.url)
    assert (await again.hello("alice"))["registered"] is True


async def test_fetch_bundle_pops_one_time_prekey(relay, dial):
    """Each bundle has a different OPK, the lowest id first, and Eve no longer holds it."""
    bob = await dial(relay.url, "bob")
    registration = await bob.register("bob", [3, 1, 2])
    await bob.close()
    alice = await dial(relay.url, "alice")

    prekeys = {p["id"]: p for p in registration["one_time_prekeys"]}
    for expected_id in (1, 2, 3):
        assert await alice.fetch_bundle("bob") == {
            "type": "bundle",
            "user": "bob",
            "identity": registration["identity"],
            "signed_prekey": registration["signed_prekey"],
            "one_time_prekey": prekeys[expected_id],
        }

    served = events(relay.log_path, "bundle_served")
    assert [(e["one_time_prekey_id"], e["one_time_prekeys_left"]) for e in served] == [
        (1, 2),
        (2, 1),
        (3, 0),
    ]
    assert all(e["user"] == "bob" and e["requested_by"] == "alice" for e in served)
    assert all(e["forged"] is False for e in served)


async def test_bundle_without_one_time_prekeys(relay, dial):
    """Once the OPKs run out, one_time_prekey is null and the signed prekey still comes."""
    bob = await dial(relay.url, "bob")
    registration = await bob.register("bob", [1])
    await bob.close()
    alice = await dial(relay.url, "alice")

    assert (await alice.fetch_bundle("bob"))["one_time_prekey"]["id"] == 1
    empty = await alice.fetch_bundle("bob")
    assert empty["one_time_prekey"] is None
    assert empty["signed_prekey"] == registration["signed_prekey"]
    assert empty["identity"] == registration["identity"]

    last = events(relay.log_path, "bundle_served")[-1]
    assert last["one_time_prekey_id"] is None
    assert last["one_time_prekeys_left"] == 0


async def test_prekeys_low_below_five(relay, dial):
    """The connected owner gets prekeys_low with every bundle that leaves fewer than 5."""
    bob = await dial(relay.url, "bob")
    await bob.register("bob", [1, 2, 3, 4, 5, 6])
    alice = await dial(relay.url, "alice")

    await alice.fetch_bundle("bob")  # 5 left: not fewer than 5
    await bob.silent()
    await alice.fetch_bundle("bob")
    assert await bob.recv() == {"type": "prekeys_low", "remaining": 4}
    await alice.fetch_bundle("bob")
    assert await bob.recv() == {"type": "prekeys_low", "remaining": 3}
    await alice.silent()  # the requester never gets it


async def test_upload_prekeys_ignores_known_ids(relay, dial):
    """upload_prekeys adds OPKs; one whose id Eve holds is ignored (Santiago 7)."""
    bob = await dial(relay.url, "bob")
    registration = await bob.register("bob", [1])
    await bob.send(type="upload_prekeys", one_time_prekeys=placeholder_prekeys([1, 2], seed=99))
    assert await bob.recv() == {"type": "ok", "request": "upload_prekeys"}
    await bob.close()
    alice = await dial(relay.url, "alice")

    first = await alice.fetch_bundle("bob")
    assert first["one_time_prekey"] == registration["one_time_prekeys"][0]  # not replaced
    second = await alice.fetch_bundle("bob")
    assert second["one_time_prekey"] == placeholder_prekeys([2], seed=99)[0]
    assert (await alice.fetch_bundle("bob"))["one_time_prekey"] is None


async def test_fetch_identity_does_not_consume(relay, dial):
    """fetch_identity answers the registered identity and leaves the OPKs alone."""
    bob = await dial(relay.url, "bob")
    registration = await bob.register("bob", [1])
    alice = await dial(relay.url, "alice")

    await alice.send(type="fetch_identity", user="bob")
    assert await alice.recv() == {
        "type": "identity",
        "user": "bob",
        "identity": registration["identity"],
    }
    assert events(relay.log_path, "bundle_served") == []
    assert (await alice.fetch_bundle("bob"))["one_time_prekey"]["id"] == 1


# ------------------------------------------------------------------ delivery


async def test_deliver_to_connected_user(relay, dial):
    """A message to a connected user comes at once as deliver, with its msg_id and sender."""
    bob = await dial(relay.url, "bob")
    alice = await dial(relay.url, "alice")
    message = placeholder_message(1)

    assert await alice.send_message("bob", message) == 1
    deliver = await bob.expect("deliver")
    assert set(deliver) == {"type", "msg_id", "from", "timestamp", "message"}
    assert deliver["msg_id"] == 1
    assert deliver["from"] == "alice"
    assert TIME_FORMAT.match(deliver["timestamp"])
    assert deliver["message"] == message


async def test_queue_for_offline_user(relay, dial):
    """What is sent to a user who is offline comes after their hello, in order."""
    alice = await dial(relay.url, "alice")
    sent = [placeholder_message(n) for n in (1, 2)]
    assert [await alice.send_message("bob", m) for m in sent] == [1, 2]

    bob = await dial(relay.url)
    assert await bob.hello("bob") == {
        "type": "ok",
        "request": "hello",
        "registered": False,
        "pending": 2,
    }
    for msg_id, message in zip((1, 2), sent, strict=True):
        deliver = await bob.expect("deliver")
        assert (deliver["msg_id"], deliver["from"], deliver["message"]) == (
            msg_id,
            "alice",
            message,
        )
    await bob.silent()


async def test_message_stays_until_ack(relay, dial):
    """Without ack a reconnection delivers the message again; after the ack it is gone."""
    alice = await dial(relay.url, "alice")
    bob = await dial(relay.url, "bob")
    msg_id = await alice.send_message("bob", placeholder_message(1))
    first = await bob.expect("deliver")
    await bob.close()  # no ack

    bob = await dial(relay.url)
    assert (await bob.hello("bob"))["pending"] == 1
    again = await bob.expect("deliver")
    assert again == first
    await bob.send(type="ack", msg_id=msg_id)
    await bob.send(type="ack", msg_id=msg_id)  # a repeated ack is ignored
    # Neither ack has a reply, so the next message is the ok to this hello.
    assert (await bob.hello("bob"))["pending"] == 0
    await bob.silent()
    await bob.close()

    bob = await dial(relay.url)
    assert (await bob.hello("bob"))["pending"] == 0
    await bob.silent()
    assert [e["msg_id"] for e in events(relay.log_path, "delivered")] == [msg_id]


async def test_drop_logs_before_dropping(make_relay, dial):
    """With drop, the log has stored and then dropped, and the message never arrives."""
    eve = await make_relay(drop=frozenset({2}))
    alice = await dial(eve.url, "alice")
    assert [await alice.send_message("bob", placeholder_message(n)) for n in (1, 2, 3)] == [
        1,
        2,
        3,
    ]

    bob = await dial(eve.url)
    assert (await bob.hello("bob"))["pending"] == 2
    assert [(await bob.expect("deliver"))["msg_id"] for _ in range(2)] == [1, 3]
    await bob.silent()

    log = read_log(eve.log_path)
    assert position(log, "stored", 2) < position(log, "dropped", 2)
    assert [e["msg_id"] for e in events(eve.log_path, "dropped")] == [2]
    assert [e["msg_id"] for e in events(eve.log_path, "stored")] == [1, 2, 3]


async def test_shuffle_delivers_everything(make_relay, dial):
    """With shuffle, every queued message arrives, each once, in a new order."""
    eve = await make_relay(shuffle=True)
    alice = await dial(eve.url, "alice")
    sent = {n: placeholder_message(n) for n in range(1, 21)}
    for n, message in sent.items():
        assert await alice.send_message("bob", message) == n

    bob = await dial(eve.url)
    assert (await bob.hello("bob"))["pending"] == 20
    delivered = [await bob.expect("deliver") for _ in range(20)]
    await bob.silent()

    order = [d["msg_id"] for d in delivered]
    assert sorted(order) == list(range(1, 21))
    assert all(d["message"] == sent[d["msg_id"]] for d in delivered)
    # The arrival order comes back by chance only once in 20! (about 4e-19) runs.
    assert order != list(range(1, 21))


# ------------------------------------------------------------------ log


async def test_log_events_have_time(make_relay, dial):
    """Every log event has time and exactly the fields of section 5.9, in time order."""
    eve = await make_relay(drop=frozenset({2}))
    bob = await dial(eve.url, "bob")
    registration = await bob.register("bob", [1, 2, 3, 4, 5, 6])  # no prekeys_low
    alice = await dial(eve.url, "alice")
    await alice.fetch_bundle("bob")
    sent = placeholder_message(1)
    await alice.send_message("bob", sent)
    await alice.send_message("bob", placeholder_message(2))
    await bob.send(type="ack", msg_id=(await bob.expect("deliver"))["msg_id"])
    await bob.hello("bob")  # its ok comes after Eve handled the ack
    await bob.close()
    await wait_for_event(eve.log_path, "disconnected")

    log = read_log(eve.log_path)
    assert {e["event"] for e in log} == {
        "registered",
        "connected",
        "bundle_served",
        "stored",
        "dropped",
        "delivered",
        "disconnected",
    }
    for event in log:
        assert TIME_FORMAT.match(event["time"]), event
        assert set(event) == {"time", "event"} | SERVER_EVENT_FIELDS[event["event"]], event
    times = [e["time"] for e in log]
    assert times == sorted(times)

    (registered,) = events(eve.log_path, "registered")
    assert registered["user"] == "bob"
    assert registered["identity"] == registration["identity"]
    assert registered["signed_prekey"] == registration["signed_prekey"]
    assert registered["one_time_prekeys"] == 6  # how many, not the keys
    stored = events(eve.log_path, "stored")[0]
    assert (stored["msg_id"], stored["from"], stored["to"]) == (1, "alice", "bob")
    assert stored["size"] == len(b"ciphertext 1")  # bytes of the ciphertext
    assert stored["initial"] is None
    assert (stored["header"], stored["ciphertext"]) == (sent["header"], sent["ciphertext"])
    assert [e["user"] for e in events(eve.log_path, "connected")] == ["bob", "alice"]
    assert [e["user"] for e in events(eve.log_path, "disconnected")] == ["bob"]


# ------------------------------------------------------------------ errors


async def test_unknown_type_returns_error(relay, dial):
    """An unknown type, bad JSON, a missing field or a type only Eve sends: error, and on."""
    line = await dial(relay.url, "alice")
    bad = [
        '{"type": "nada"}',
        "no es JSON",
        '["hello", "alice"]',
        '{"type": "send", "to": "bob"}',
        json.dumps({"type": "ok", "request": "hello"}),
        json.dumps(
            {"type": "deliver", "msg_id": 1, "from": "bob", "timestamp": "t", "message": {}}
        ),
    ]
    for text in bad:
        await line.send_raw(text)
        reply = await line.recv()
        assert set(reply) == {"type", "reason"}, text
        assert reply["type"] == "error", text
        assert isinstance(reply["reason"], str) and reply["reason"], text

    assert (await line.hello("alice"))["request"] == "hello"  # the connection goes on


async def test_hello_must_come_first(relay, dial):
    """Before hello every request is an error, and nothing is stored."""
    line = await dial(relay.url)
    await line.send(type="send", to="bob", message=placeholder_message(1))
    assert (await line.recv())["type"] == "error"
    await line.send(type="register", **placeholder_register("alice"))
    assert (await line.recv())["type"] == "error"

    assert (await line.hello("alice"))["registered"] is False
    assert [e["event"] for e in read_log(relay.log_path)] == ["connected"]


async def test_bad_requests_return_error(relay, dial):
    """Requests that break the rules of Santiago 7 get error, and Eve's state is unchanged."""
    line = await dial(relay.url, "alice")
    requests = [
        {"type": "register", **placeholder_register("bob")},  # another user's bundle
        {"type": "register", **{**placeholder_register("alice"), "one_time_prekeys": [1]}},
        {"type": "upload_prekeys", "one_time_prekeys": placeholder_prekeys([1])},  # unknown
        {"type": "fetch_bundle", "user": "carol"},  # not registered
        {"type": "fetch_identity", "user": "carol"},
        {"type": "send", "to": "", "message": placeholder_message(1)},
        {"type": "send", "to": "bob", "message": {"header": "AAAA", "ciphertext": "AAAA"}},
        {"type": "send", "to": "bob", "message": {**placeholder_message(1), "ciphertext": "*"}},
        {"type": "hello", "user": "bob"},  # this connection is already alice
    ]
    for request in requests:
        await line.send(**request)
        assert (await line.recv())["type"] == "error", request

    assert (await line.hello("alice"))["registered"] is False
    assert [e["event"] for e in read_log(relay.log_path)] == ["connected"]


# ------------------------------------------------------------------ swap-bundle


class RealUser:
    """A user with real keys (Daniel's keys.py), to talk to Eve under swap-bundle."""

    def __init__(self, name: str, prekeys: int) -> None:
        from e2echat.keys import IdentityKeyPair, PreKeyStore

        self.name = name
        self.identity = IdentityKeyPair.generate()
        self.store = PreKeyStore()
        self.store.new_signed_prekey(self.identity)
        self.store.new_one_time_prekeys(prekeys)

    def register_fields(self) -> dict:
        """The register message of section 5.8, built from the real keys."""
        spk_id, spk, spk_signature = self.store.public_signed_prekey()
        return {
            "type": "register",
            "user": self.name,
            "identity": self.identity.public().to_dict(),
            "signed_prekey": {"id": spk_id, "public": b64(spk), "signature": b64(spk_signature)},
            "one_time_prekeys": [
                {"id": i, "public": b64(p)} for i, p in self.store.public_one_time_prekeys()
            ],
        }

    async def join(self, dial, url: str) -> Line:
        line = await dial(url, self.name)
        await line.send(**self.register_fields())
        assert (await line.recv())["type"] == "ok"
        return line


def parse_bundle(message: dict):
    """The PreKeyBundle in a bundle message, as the client reads it."""
    from e2echat.keys import PreKeyBundle

    return PreKeyBundle.from_dict({k: v for k, v in message.items() if k != "type"})


async def test_swap_bundle_serves_forged(make_relay, dial):
    """Alice gets a forged bundle of Bob, and Eve reads her message instead of Bob."""
    from e2echat.session import Session

    eve = await make_relay(evil="swap-bundle")
    bob_user, alice_user = RealUser("bob", prekeys=3), RealUser("alice", prekeys=3)
    bob = await bob_user.join(dial, eve.url)
    alice = await alice_user.join(dial, eve.url)

    reply = await alice.fetch_bundle("bob")
    bundle = parse_bundle(reply)
    bundle.verify()  # Alice cannot notice
    assert bundle.user_id == "bob"
    assert reply["identity"] != bob_user.identity.public().to_dict()

    session = Session.start(alice_user.identity, bundle)
    text = "Hola Bob, ¿me lees?"
    msg_id = await alice.send_message("bob", session.encrypt(text.encode()).to_dict())

    (served,) = events(eve.log_path, "bundle_served")
    assert served == {
        "time": served["time"],
        "event": "bundle_served",
        "user": "bob",
        "requested_by": "alice",
        "one_time_prekey_id": bundle.one_time_prekey_id,
        "one_time_prekeys_left": 3,  # Bob's real prekeys are untouched
        "forged": True,
    }
    (read,) = events(eve.log_path, "mitm_read")
    assert read == {"time": read["time"], "event": "mitm_read", "msg_id": msg_id, "plaintext": text}
    await bob.silent()  # neither the message nor prekeys_low for the forged bundle
    assert (await bob.hello("bob"))["pending"] == 0
    assert events(eve.log_path, "delivered") == []


async def test_swap_bundle_victim_and_others_see_real_keys(make_relay, dial):
    """Others get the forged identity of the victim; the victim gets everything real."""
    eve = await make_relay(evil="swap-bundle")
    bob_user, alice_user = RealUser("bob", prekeys=6), RealUser("alice", prekeys=6)
    bob = await bob_user.join(dial, eve.url)
    alice = await alice_user.join(dial, eve.url)

    # The forged identity, even before Alice asks for the bundle (Santiago 16).
    await alice.send(type="fetch_identity", user="bob")
    forged_identity = (await alice.expect("identity"))["identity"]
    assert forged_identity != bob_user.identity.public().to_dict()
    assert (await alice.fetch_bundle("bob"))["identity"] == forged_identity

    await bob.send(type="fetch_identity", user="bob")
    assert (await bob.expect("identity"))["identity"] == bob_user.identity.public().to_dict()
    own = await bob.fetch_bundle("bob")
    assert own["identity"] == bob_user.identity.public().to_dict()
    assert own["one_time_prekey"]["id"] == 1  # the forged bundle did not spend it

    await bob.send(type="fetch_identity", user="alice")
    assert (await bob.expect("identity"))["identity"] == alice_user.identity.public().to_dict()
    assert parse_bundle(await bob.fetch_bundle("alice")).identity == alice_user.identity.public()

    forged = [e["forged"] for e in events(eve.log_path, "bundle_served")]
    assert forged == [True, False, False]


async def test_swap_bundle_drop_comes_first(make_relay, dial, capsys):
    """A dropped message is not read; one Eve cannot read gets ok, no event, and Eve goes on."""
    from e2echat.session import Session

    eve = await make_relay(evil="swap-bundle", drop=frozenset({1}))
    bob_user, alice_user = RealUser("bob", prekeys=3), RealUser("alice", prekeys=3)
    bob = await bob_user.join(dial, eve.url)
    alice = await alice_user.join(dial, eve.url)
    session = Session.start(alice_user.identity, parse_bundle(await alice.fetch_bundle("bob")))

    assert await alice.send_message("bob", session.encrypt(b"perdido").to_dict()) == 1
    assert await alice.send_message("bob", placeholder_message(2)) == 2  # unreadable
    assert await alice.send_message("bob", session.encrypt(b"leido").to_dict()) == 3

    assert [e["msg_id"] for e in events(eve.log_path, "dropped")] == [1]
    reads = events(eve.log_path, "mitm_read")
    assert [(e["msg_id"], e["plaintext"]) for e in reads] == [(3, "leido")]
    captured = capsys.readouterr()
    assert captured.out or captured.err  # reported on Eve's terminal only
    await bob.silent()


async def test_swap_bundle_relays_other_senders(make_relay, dial):
    """A sender who never got the forged bundle reaches the victim as usual."""
    eve = await make_relay(evil="swap-bundle")
    bob = await RealUser("bob", prekeys=3).join(dial, eve.url)
    carol = await dial(eve.url, "carol")

    message = placeholder_message(1)
    await carol.send_message("bob", message)
    deliver = await bob.expect("deliver")
    assert (deliver["from"], deliver["message"]) == ("carol", message)
    assert events(eve.log_path, "mitm_read") == []
