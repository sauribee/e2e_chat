"""Shared fixtures (catalog in section 10 of Juan's plan).

Each fixture imports its modules inside its body, so that a module that is not in main
yet only breaks the tests that use it, never the collection of the whole suite.
"""

import contextlib
import os
from pathlib import Path
from typing import NamedTuple

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "demo" / "guion.json"


# ------------------------------------------------------------------ keys and X3DH


@pytest.fixture
def alice_identity():
    """A fresh identity key pair for Alice."""
    from e2echat.keys import IdentityKeyPair

    return IdentityKeyPair.generate()


@pytest.fixture
def bob_identity():
    """A fresh identity key pair for Bob."""
    from e2echat.keys import IdentityKeyPair

    return IdentityKeyPair.generate()


@pytest.fixture
def bob_store(bob_identity):
    """Bob's prekey store with his signed prekey and five one-time prekeys."""
    from e2echat.keys import PreKeyStore

    store = PreKeyStore()
    store.new_signed_prekey(bob_identity)
    store.new_one_time_prekeys(5)
    return store


def _bundle(identity, store, with_one_time_prekey: bool):
    """Bob's bundle as Eve would serve it, with his first one-time prekey or none."""
    from e2echat.keys import PreKeyBundle

    spk_id, spk, spk_signature = store.public_signed_prekey()
    opk_id, opk = store.public_one_time_prekeys()[0] if with_one_time_prekey else (None, None)
    return PreKeyBundle(
        user_id="bob",
        identity=identity.public(),
        signed_prekey_id=spk_id,
        signed_prekey=spk,
        signed_prekey_signature=spk_signature,
        one_time_prekey_id=opk_id,
        one_time_prekey=opk,
    )


@pytest.fixture
def bob_bundle(bob_identity, bob_store):
    """Bob's bundle with one one-time prekey."""
    return _bundle(bob_identity, bob_store, with_one_time_prekey=True)


@pytest.fixture
def bob_bundle_no_opk(bob_identity, bob_store):
    """Bob's bundle without a one-time prekey, as when Eve has run out of them."""
    return _bundle(bob_identity, bob_store, with_one_time_prekey=False)


# ------------------------------------------------------------- ratchet and session


@pytest.fixture
def ratchet_pair():
    """Alice's and Bob's DoubleRatchet from a random SK, as (alice, bob)."""
    from e2echat.primitives import generate_dh, public_bytes
    from e2echat.ratchet import DoubleRatchet

    sk = os.urandom(32)
    bob_ratchet_pair = generate_dh()
    alice = DoubleRatchet.init_alice(sk, public_bytes(bob_ratchet_pair))
    bob = DoubleRatchet.init_bob(sk, bob_ratchet_pair)
    return alice, bob


@pytest.fixture
def session_pair(alice_identity, bob_identity, bob_store, bob_bundle):
    """Two established Sessions, as (alice, bob): Alice sent and Bob accepted."""
    from e2echat.session import Session

    alice = Session.start(alice_identity, bob_bundle)
    first = alice.encrypt(b"first message")
    bob, plaintext = Session.accept(bob_identity, bob_store, first)
    assert plaintext == b"first message"
    return alice, bob


@pytest.fixture
def script():
    """The demo script, demo/guion.json, loaded with load_script."""
    from e2echat.baselines import load_script

    return load_script(SCRIPT_PATH)


# ---------------------------------------------------------------- network: Eve


class RelayInfo(NamedTuple):
    """What the relay fixture gives: Eve's URL and the path of her log."""

    url: str
    log_path: Path


@pytest.fixture
async def make_relay(tmp_path):
    """Factory of Eves on 127.0.0.1, each on a free port and with her own log in tmp_path.

    make_relay(**options) passes options (drop, shuffle, evil, victim) to RelayServer
    (section 5.17 of the master plan) and gives a RelayInfo. The first Eve logs to
    tmp_path/"server_log.jsonl", the next ones to "server_log-2.jsonl" and so on. At
    teardown every Eve stops, her handlers finish and then her log is closed.
    """
    from e2echat.server import RelayServer, start

    started = []

    async def _make(**options) -> RelayInfo:
        number = len(started) + 1
        name = "server_log.jsonl" if number == 1 else f"server_log-{number}.jsonl"
        log_path = tmp_path / name
        relay_server = RelayServer(log_path, **options)
        try:
            server = await start(relay_server, "127.0.0.1", 0)
        except BaseException:
            relay_server.log.close()
            raise
        started.append((server, relay_server))
        port = server.sockets[0].getsockname()[1]
        return RelayInfo(f"ws://127.0.0.1:{port}", log_path)

    try:
        yield _make
    finally:
        for server, relay_server in reversed(started):
            server.close()
            await server.wait_closed()  # the handlers log "disconnected" before this returns
            relay_server.log.close()


@pytest.fixture
async def relay(make_relay):
    """A RelayServer on 127.0.0.1, port 0, logging to tmp_path; gives (url, log_path)."""
    return await make_relay()


@pytest.fixture
async def make_client(relay, tmp_path):
    """Factory of ChatClients connected to relay, each with its state folder in tmp_path.

    make_client(user) uses tmp_path/"state-<user>"; pass state_dir to reopen a client
    on the same state files, connect=False to get it unconnected, and url to connect it
    to another Eve made with make_relay instead of relay.
    """
    from e2echat.client import ChatClient

    clients = []

    async def _make(
        user: str, state_dir: Path | None = None, connect: bool = True, url: str | None = None
    ):
        folder = state_dir if state_dir is not None else tmp_path / f"state-{user}"
        folder.mkdir(parents=True, exist_ok=True)
        client = ChatClient(user, url if url is not None else relay.url, folder)
        clients.append(client)
        if connect:
            await client.connect()
        return client

    try:
        yield _make
    finally:
        for client in clients:
            with contextlib.suppress(Exception):  # a test may already have closed it
                await client.close()
