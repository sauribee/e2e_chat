"""Eve's web panel: event order, follow, replay and the HTTP routes with Server-Sent Events.

Contract in sections 5.9 and 5.17 of the master plan; design in its section 6.10; the
criteria fixed in step Santiago 11 in section 11 of Santiago's plan. Catalog in section 10
of Juan's plan.

The logs are written here by hand, with their times, and the expected order is written by
hand too. The panel is reached over raw sockets, so the tests see the exact bytes of the
event stream and can tell a quiet open stream from a closed one.
"""

import contextlib
import json
import queue
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from e2echat import dashboard
from e2echat.dashboard import iter_events, main, make_server, replay_events

ROOT = Path(__file__).resolve().parent.parent
PAGE_DIR = ROOT / "dashboard"
HOST = "127.0.0.1"

TIMEOUT = 5.0  # seconds to wait for something the panel must send
POLL = 0.2  # the panel reads the logs every 0.2 s (criteria of step Santiago 11)
QUIET = 3 * POLL  # seconds of silence that count as "the panel sent nothing"

SERVER_LOG = "server_log.jsonl"
ATTACK_LOG = "attack_log.jsonl"


def at(seconds: float) -> str:
    """A time in the format of the logs, `seconds` after 12:00:00 UTC."""
    whole, millis = divmod(round(seconds * 1000), 1000)
    return f"2026-12-10T12:{whole // 60:02d}:{whole % 60:02d}.{millis:03d}+00:00"


# Each event carries "n", a name for the test only: the panel passes every field through.
# On a tie of time, Eve's events come first, and within one log the order of the file.
SERVER_EVENTS = [
    {"time": at(0), "event": "connected", "user": "alice", "n": "s1"},
    {"time": at(1), "event": "stored", "msg_id": 1, "from": "alice", "to": "bob", "n": "s2"},
    {"time": at(1), "event": "delivered", "msg_id": 1, "n": "s3"},
    {"time": at(3), "event": "mitm_read", "msg_id": 2, "plaintext": "¿Te llegó?\nSí", "n": "s4"},
]
ATTACK_EVENTS = [
    {"time": at(0.5), "event": "state_loaded", "victim": "bob", "n": "a1"},
    {"time": at(1), "event": "attempt", "msg_id": 1, "readable": False, "n": "a2"},
    {"time": at(2), "event": "baseline", "mode": "static", "label": "A1", "n": "a3"},
]
EXPECTED_ORDER = [
    ("server", "s1"),
    ("attack", "a1"),
    ("server", "s2"),
    ("server", "s3"),
    ("attack", "a2"),
    ("attack", "a3"),
    ("server", "s4"),
]


def line(event: dict) -> bytes:
    """One line of a log as Eve and the attacker write it: compact JSON, UTF-8, LF."""
    return (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def write_log(path: Path, events: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(line(event) for event in events))
    return path


def append(path: Path, data: bytes) -> None:
    with path.open("ab") as file:
        file.write(data)


def names(events: list[dict]) -> list[tuple[str, str]]:
    return [(event["source"], event["n"]) for event in events]


@pytest.fixture
def logs(tmp_path) -> Path:
    """A logs folder with both logs of SERVER_EVENTS and ATTACK_EVENTS."""
    folder = tmp_path / "logs"
    write_log(folder / SERVER_LOG, SERVER_EVENTS)
    write_log(folder / ATTACK_LOG, ATTACK_EVENTS)
    return folder


# ------------------------------------------------------------------ iter_events


@pytest.mark.parametrize("attack_first", [False, True], ids=["server-first", "attack-first"])
def test_iter_events_in_order(logs, attack_first):
    """By time; on a tie Eve's event first; each event with its source and all its fields."""
    paths = [logs / SERVER_LOG, logs / ATTACK_LOG]
    if attack_first:
        paths.reverse()
    events = list(iter_events(paths))
    assert names(events) == EXPECTED_ORDER
    by_name = {event["n"]: event for event in SERVER_EVENTS + ATTACK_EVENTS}
    for event in events:
        assert {key: value for key, value in event.items() if key != "source"} == (
            by_name[event["n"]]
        )


def test_iter_events_missing_attack_log(tmp_path):
    """Before the attacker starts there is no attack_log.jsonl: only Eve's events come."""
    server = write_log(tmp_path / SERVER_LOG, SERVER_EVENTS)
    events = list(iter_events([server, tmp_path / ATTACK_LOG]))
    assert names(events) == [("server", "s1"), ("server", "s2"), ("server", "s3"), ("server", "s4")]


def test_iter_events_skips_incomplete_line(logs):
    """A last line without its newline is still being written and does not come out."""
    append(logs / SERVER_LOG, line({"time": at(9), "event": "dropped", "msg_id": 3})[:-5])
    assert names(list(iter_events([logs / SERVER_LOG, logs / ATTACK_LOG]))) == EXPECTED_ORDER


@contextlib.contextmanager
def consuming(source: Iterator[dict], count: int) -> Iterator[queue.Queue]:
    """Take `count` events from an endless iterator in a daemon thread, into a queue."""
    found: queue.Queue = queue.Queue()

    def run() -> None:
        for index, event in enumerate(source, start=1):
            found.put(event)
            if index == count:
                return

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    yield found
    thread.join(TIMEOUT)
    assert not thread.is_alive(), "the consumer did not get all its events"


def take(found: queue.Queue) -> dict:
    try:
        return found.get(timeout=TIMEOUT)
    except queue.Empty:
        pytest.fail(f"no event after {TIMEOUT} s")


def test_iter_events_follow(tmp_path):
    """With follow: what is there, then each new complete line; attack_log may come later."""
    server, attack = tmp_path / SERVER_LOG, tmp_path / ATTACK_LOG
    write_log(server, SERVER_EVENTS[:1])
    with consuming(iter_events([server, attack], follow=True), count=4) as found:
        assert names([take(found)]) == [("server", "s1")]

        write_log(attack, ATTACK_EVENTS[:1])  # the attacker starts
        assert names([take(found)]) == [("attack", "a1")]

        # Half of a line, cut inside the two bytes of "¿": it waits for the rest.
        data = line(SERVER_EVENTS[3])
        cut = data.index("¿".encode()) + 1
        append(server, data[:cut])
        time.sleep(QUIET)
        assert found.empty()
        append(server, data[cut:])
        event = take(found)
        assert names([event]) == [("server", "s4")]
        assert event["plaintext"] == "¿Te llegó?\nSí"

        append(attack, line(ATTACK_EVENTS[2]))
        assert names([take(found)]) == [("attack", "a3")]
    assert found.empty()


def test_iter_events_follow_sorts_each_read(tmp_path):
    """With follow, the new lines of one read come in time order among themselves."""
    server, attack = tmp_path / SERVER_LOG, tmp_path / ATTACK_LOG
    write_log(server, SERVER_EVENTS[:1])
    with consuming(iter_events([server, attack], follow=True), count=3) as found:
        assert names([take(found)]) == [("server", "s1")]
        # Right after a read, both lines land well inside the next 0.2 s. The attacker's
        # log is read first, so its later event would come first without the sort.
        append(server, line({"time": at(4), "event": "delivered", "msg_id": 1, "n": "s2"}))
        append(attack, line({"time": at(5), "event": "state_loaded", "victim": "bob", "n": "a1"}))
        assert names([take(found), take(found)]) == [("server", "s2"), ("attack", "a1")]


def test_iter_events_attempt_never_before_its_stored(tmp_path, monkeypatch):
    """An attempt never comes before its stored, because each read starts with attack_log.

    Eve writes the stored and the attacker its attempt right after the first read of a
    round, the worst moment: read in the other order, the attempt would come a round
    before its stored. The hook goes on the reader of one log, which the panel keeps
    private; the paths are passed in the order of the contract, Eve's log first.
    """
    server, attack = tmp_path / SERVER_LOG, tmp_path / ATTACK_LOG
    write_log(server, SERVER_EVENTS[:1])
    write_log(attack, ATTACK_EVENTS[:1])
    original_read = dashboard._Tail.read
    reads = []

    def read_then_write(self) -> list[dict]:
        events = original_read(self)
        reads.append(self.source)
        if len(reads) == 3:  # the first read of the second round
            append(server, line({"time": at(1), "event": "stored", "msg_id": 1, "n": "s2"}))
            append(attack, line({"time": at(1), "event": "attempt", "msg_id": 1, "n": "a2"}))
        return events

    monkeypatch.setattr(dashboard._Tail, "read", read_then_write)
    with consuming(iter_events([server, attack], follow=True), count=4) as found:
        events = [take(found) for _ in range(4)]
    assert names(events) == [("server", "s1"), ("attack", "a1"), ("server", "s2"), ("attack", "a2")]


# ------------------------------------------------------------------ replay


def test_replay_keeps_order(logs):
    """The rehearsal comes in time order, with the gaps between events divided by speed."""
    speed = 10.0
    # perf_counter, not monotonic: on Windows, Python 3.12 builds monotonic() on
    # GetTickCount64, which moves in ticks of 1/64 s, coarser than the tolerance. The
    # panel times its own sleeps with monotonic(), so an event may still come up to one
    # tick early: hence 0.02 s.
    start = time.perf_counter()
    arrivals = []
    events = []
    for event in replay_events(logs, speed):
        arrivals.append(time.perf_counter() - start)
        events.append(event)
    assert names(events) == EXPECTED_ORDER
    # Seconds after the first event, by hand: s1 0, a1 0.5, s2 1, s3 1, a2 1, a3 2, s4 3.
    expected = [0, 0.5, 1, 1, 1, 2, 3]
    for name, arrival, due in zip(EXPECTED_ORDER, arrivals, expected, strict=True):
        assert arrival >= due / speed - 0.02, name
    assert arrivals[-1] < 3 / speed + 1.0  # the gaps do not add up


def test_replay_without_attack_log(tmp_path):
    """In a replay, a missing attack_log.jsonl counts as empty."""
    write_log(tmp_path / SERVER_LOG, SERVER_EVENTS)
    events = list(replay_events(tmp_path, speed=1000))
    assert [event["n"] for event in events] == ["s1", "s2", "s3", "s4"]
    assert {event["source"] for event in events} == {"server"}


@pytest.mark.parametrize("speed", [0, -1])
def test_replay_rejects_non_positive_speed(logs, speed):
    """A speed that is not positive is an error."""
    with pytest.raises(ValueError):
        list(replay_events(logs, speed))


# ------------------------------------------------------------------ the web server


@pytest.fixture
def start_panel(tmp_path):
    """Factory of panels on 127.0.0.1, port 0, each serving in a thread; stopped at teardown.

    start_panel(logs_dir, script_path=..., replay=..., speed=...) gives the server.
    """
    servers = []

    def _start(logs_dir: Path, script_path: Path | None = None, **options):
        if script_path is None:
            script_path = ROOT / "demo" / "guion.json"
        server = make_server(logs_dir, script_path, port=0, **options)
        servers.append(server)
        # A short poll interval, so that shutdown() at teardown returns at once.
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        return server

    try:
        yield _start
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


def port_of(server) -> int:
    return server.server_address[1]


class Response:
    """An HTTP exchange over a raw socket: status, headers and the reader of the body."""

    def __init__(self, port: int, path: str) -> None:
        self.sock = socket.create_connection((HOST, port), timeout=TIMEOUT)
        self.sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n\r\n".encode())
        self.file = self.sock.makefile("rb")
        self.status = int(self.file.readline().split()[1])
        self.headers: dict[str, str] = {}
        while (header := self.file.readline()) not in (b"\r\n", b"\n", b""):
            name, _, value = header.decode("latin-1").partition(":")
            self.headers[name.strip().lower()] = value.strip()

    def body(self) -> bytes:
        return self.file.read(int(self.headers["content-length"]))

    def next_block(self) -> bytes:
        """One Server-Sent Event: the line "data: <JSON>" and the blank line after it."""
        data, blank = self.file.readline(), self.file.readline()
        assert data.startswith(b"data: ") and data.endswith(b"\n"), data
        assert blank == b"\n", blank
        return data

    def next_event(self) -> dict:
        return json.loads(self.next_block()[len(b"data: ") :].decode("utf-8"))

    def is_open_and_quiet(self, seconds: float) -> bool:
        """True if nothing comes and the server does not close the stream for `seconds`."""
        self.sock.settimeout(seconds)
        try:
            self.file.readline()  # b"" if closed, a line if something came
        except TimeoutError:
            return True
        return False

    def close(self) -> None:
        self.file.close()
        self.sock.close()


@contextlib.contextmanager
def get(port: int, path: str) -> Iterator[Response]:
    response = Response(port, path)
    try:
        yield response
    finally:
        response.close()


@pytest.mark.parametrize(
    ("path", "content_type", "file"),
    [
        ("/", "text/html", PAGE_DIR / "index.html"),
        ("/panel.css", "text/css", PAGE_DIR / "panel.css"),
        ("/panel.js", "text/javascript", PAGE_DIR / "panel.js"),
        ("/guion.json", "application/json", None),
        ("/?reload=1", "text/html", PAGE_DIR / "index.html"),
        ("/panel.js?v=2", "text/javascript", PAGE_DIR / "panel.js"),
    ],
)
def test_routes_return_200(logs, tmp_path, start_panel, path, content_type, file):
    """The page, its two files and the script, as UTF-8 and not cached; ?query is ignored."""
    script = tmp_path / "guion.json"
    script.write_text('{"victim": "bob", "peer": "alice", "nota": "guion, ñ"}', "utf-8")
    server = start_panel(logs, script)
    with get(port_of(server), path) as response:
        assert response.status == 200
        media, _, parameters = response.headers["content-type"].partition(";")
        assert media.strip() == content_type
        assert parameters.strip().lower() == "charset=utf-8"
        assert response.headers["cache-control"] == "no-cache"
        assert response.body() == (file or script).read_bytes()


@pytest.mark.parametrize(
    "path",
    [
        "/index.html",
        "/dashboard.py",
        "/../e2echat/server.py",
        "/%2e%2e/pyproject.toml",
        "/panel.js/x",
        "/events/x",
        "/server_log.jsonl",
    ],
)
def test_other_routes_return_404(logs, start_panel, path):
    """Only the five routes are served; nothing else of the computer, ../ included."""
    server = start_panel(logs)
    with get(port_of(server), path) as response:
        assert response.status == 404


def test_sse_format(logs, start_panel):
    """/events: each event as "data: {...}" and a blank line, live, and it never ends."""
    server = start_panel(logs)
    with get(port_of(server), "/events") as stream:
        assert stream.status == 200
        assert stream.headers["content-type"] == "text/event-stream"
        assert stream.headers["cache-control"] == "no-cache"

        blocks = [stream.next_block() for _ in EXPECTED_ORDER]
        events = [json.loads(block[len(b"data: ") :]) for block in blocks]
        assert names(events) == EXPECTED_ORDER
        # UTF-8 without escapes, and the newline of the text stays inside the JSON.
        assert "¿Te llegó?".encode() in blocks[-1]
        assert events[-1]["plaintext"] == "¿Te llegó?\nSí"

        # A new line of a log comes through the same open stream.
        new = {"time": at(4), "event": "dropped", "msg_id": 5, "n": "s5"}
        append(logs / SERVER_LOG, line(new))
        assert stream.next_event() == {**new, "source": "server"}
        assert stream.is_open_and_quiet(QUIET)


def test_sse_each_connection_starts_from_the_beginning(logs, start_panel):
    """A second browser, or a reload, receives every event again from the first one."""
    server = start_panel(logs)
    port = port_of(server)
    with get(port, "/events") as first:
        assert names([first.next_event() for _ in EXPECTED_ORDER]) == EXPECTED_ORDER
        with get(port, "/events") as second:
            assert names([second.next_event() for _ in EXPECTED_ORDER]) == EXPECTED_ORDER


def test_sse_replay_stays_open(logs, tmp_path, start_panel):
    """With replay, the stream sends the rehearsal and then stays open and quiet."""
    server = start_panel(tmp_path / "vacia", replay=logs, speed=100)
    with get(port_of(server), "/events") as stream:
        assert names([stream.next_event() for _ in EXPECTED_ORDER]) == EXPECTED_ORDER
        assert stream.is_open_and_quiet(QUIET)


def test_binds_only_localhost(logs, start_panel):
    """The panel listens on 127.0.0.1 only, with daemon threads."""
    server = start_panel(logs)
    assert server.server_address[0] == HOST
    assert server.daemon_threads is True
    with get(port_of(server), "/") as response:
        assert response.status == 200
    # Another address of this same computer is not answered.
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.2", port_of(server)), timeout=1).close()


def test_make_server_refuses_taken_port(logs, start_panel):
    """A second panel on the port of a running one fails with OSError."""
    server = start_panel(logs)
    with pytest.raises(OSError):
        make_server(logs, ROOT / "demo" / "guion.json", port=port_of(server))


def test_requests_are_not_logged(logs, start_panel, capfd):
    """The panel's terminal does not print a line for each request, served or not."""
    server = start_panel(logs)
    capfd.readouterr()
    for path in ("/", "/panel.js", "/no-existe"):
        with get(port_of(server), path) as response:
            assert response.status in (200, 404)
            if response.status == 200:
                response.body()
    time.sleep(QUIET)
    assert capfd.readouterr() == ("", "")


# ------------------------------------------------------------------ the command line


@pytest.mark.parametrize(
    "case", ["missing-script", "replay-without-server-log", "speed-zero", "taken-port"]
)
def test_command_line_errors_exit_with_one(logs, tmp_path, start_panel, capsys, case):
    """What keeps the panel from starting is said at the terminal, with exit code 1."""
    script = str(ROOT / "demo" / "guion.json")
    argv = {
        "missing-script": ["--logs", str(logs), "--script", str(tmp_path / "no-existe.json")],
        "replay-without-server-log": ["--script", script, "--replay", str(tmp_path / "vacia")],
        "speed-zero": ["--script", script, "--replay", str(logs), "--speed", "0"],
        "taken-port": [
            "--logs",
            str(logs),
            "--script",
            script,
            "--port",
            str(port_of(start_panel(logs))),
        ],
    }[case]
    if case != "taken-port":
        argv += ["--port", "0"]  # if it started anyway, it would not take a real port
    with pytest.raises(SystemExit) as exit_info:
        main(argv)
    assert exit_info.value.code == 1
    assert capsys.readouterr().out.strip()
