"""Eve's web panel (contract, section 5.17 of the master plan; design in section 6.10).

Serves the page of dashboard/ and streams both logs as Server-Sent Events. The panel only
draws Eve's logs; the demo script is shown labelled as unknown to Eve. Standard library
only.

Command line, from the repository root:

    python -m e2echat.dashboard [--logs logs] [--script demo/guion.json] [--port 8080]
                                [--replay ensayo] [--speed 2]
"""

import argparse
import functools
import json
import sys
import time
from collections.abc import Callable, Iterator
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

HOST = "127.0.0.1"  # never the hotspot: nobody else may open the panel
SERVER_LOG = "server_log.jsonl"
ATTACK_LOG = "attack_log.jsonl"
POLL = 0.2  # seconds between two reads of the logs in follow mode
PAGE_DIR = Path(__file__).resolve().parent.parent / "dashboard"
# Files of the page: route, file in dashboard/ and its content type.
PAGE_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/panel.css": ("panel.css", "text/css; charset=utf-8"),
    "/panel.js": ("panel.js", "text/javascript; charset=utf-8"),
}


# ---------------------------------------------------------------------- events


class _Tail:
    """The complete lines that one log gained since the last read."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        # The attacker's log is attack_log.jsonl; any other log is Eve's as server.
        self.source = "attack" if self.path.name == ATTACK_LOG else "server"
        self.offset = 0  # bytes already read

    def read(self) -> list[dict]:
        """New events, each with "source"; none if the log does not exist yet."""
        try:
            with self.path.open("rb") as file:
                file.seek(self.offset)
                data = file.read()
        except FileNotFoundError:
            return []  # attack_log.jsonl appears when the attacker starts
        # Only complete lines, split as bytes as read_events does: a line still being
        # written, or a UTF-8 character cut in half, waits for the next read.
        end = data.rfind(b"\n") + 1
        self.offset += end
        return [
            {**json.loads(line.decode("utf-8")), "source": self.source}
            for line in data[:end].split(b"\n")
            if line.strip()
        ]


def _moment(event: dict) -> datetime:
    return datetime.fromisoformat(event["time"])


def _time_order(event: dict) -> tuple[datetime, bool]:
    """Sort key: time, and on a tie Eve's event before the attacker's."""
    return _moment(event), event["source"] == "attack"


def iter_events(log_paths: list[Path], follow: bool = False) -> Iterator[dict]:
    """Events of both logs in "time" order, each with "source" set to "server" or "attack".

    Within one log, events with the same time keep the order of the file. With follow,
    keep waiting for new lines, and for attack_log.jsonl to appear: every POLL seconds
    the new events come out, in time order among themselves.
    """
    tails = [_Tail(path) for path in log_paths]
    # The attacker's log is read before Eve's. An attempt is written after the stored
    # event it is about, so the stored event of any attempt found here is already in
    # Eve's log when that one is read. The other way round, a stored event written
    # between both reads would come one round later than its attempt.
    tails.sort(key=lambda tail: tail.source != "attack")
    while True:
        batch = [event for tail in tails for event in tail.read()]
        yield from sorted(batch, key=_time_order)
        if not follow:
            return
        time.sleep(POLL)


def replay_events(folder: Path, speed: float = 1.0) -> Iterator[dict]:
    """Events of both logs of a rehearsal folder, marked with "source" as in iter_events.

    They come in "time" order, keeping the gaps between them divided by speed.
    """
    if not speed > 0:
        raise ValueError("speed must be positive")
    folder = Path(folder)
    events = list(iter_events([folder / SERVER_LOG, folder / ATTACK_LOG]))
    if not events:
        return
    first, start = _moment(events[0]), time.monotonic()
    for event in events:
        # Against the start, so the time spent by the reader does not add up.
        due = start + (_moment(event) - first).total_seconds() / speed
        time.sleep(max(due - time.monotonic(), 0))
        yield event


# ---------------------------------------------------------------------- web server


class _PanelServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that refuses a port already taken.

    On Windows, SO_REUSEADDR lets a second server listen on the port of another one, so
    an old panel left open would keep answering the browser.
    """

    allow_reuse_address = sys.platform != "win32"
    daemon_threads = True  # a browser left open does not hold the exit


class _PanelHandler(BaseHTTPRequestHandler):
    """Routes of the panel: the page, the script and the event stream."""

    def __init__(
        self, *args, script_path: Path, open_stream: Callable[[], Iterator[dict]], **kwargs
    ) -> None:
        # Set before the base class, which handles the request inside __init__.
        self.script_path = script_path
        self.open_stream = open_stream
        super().__init__(*args, **kwargs)

    def do_GET(self) -> None:
        route = urlsplit(self.path).path  # a ?query is ignored
        if route == "/events":
            self._send_events()
        elif route == "/guion.json":
            self._send_file(self.script_path, "application/json; charset=utf-8")
        elif route in PAGE_FILES:
            name, content_type = PAGE_FILES[route]
            self._send_file(PAGE_DIR / name, content_type)
        else:
            self.send_error(404)  # nothing else is served, ../ included

    def _send_file(self, path: Path, content_type: str) -> None:
        try:
            body = path.read_bytes()
        except OSError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")  # a reload takes the latest page
        self.end_headers()
        self.wfile.write(body)

    def _send_events(self) -> None:
        """Every event from the start, then the new ones; the stream never ends by itself.

        If it ended, EventSource would reconnect on its own and a replay would start over.
        A browser that goes away makes a write fail, which ends this thread.
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        try:
            for event in self.open_stream():
                data = json.dumps(event, ensure_ascii=False)
                self.wfile.write(f"data: {data}\n\n".encode())
                self.wfile.flush()
            while True:  # a replay that ended stays open and quiet
                time.sleep(3600)
        except OSError:
            pass  # the browser closed the connection

    def log_message(self, format: str, *args) -> None:
        """Quiet: the panel's terminal only says where it listens and what fails."""


def make_server(
    logs_dir: Path,
    script_path: Path,
    port: int = 8080,
    replay: Path | None = None,
    speed: float = 1.0,
) -> ThreadingHTTPServer:
    """HTTP server bound to 127.0.0.1 only, with daemon threads.

    Routes: / (dashboard/index.html), /panel.css, /panel.js, /guion.json and /events,
    the Server-Sent Events stream, which sends every event from the start to each browser:
    the live logs of logs_dir or, with replay, the rehearsal of that folder. Raises
    OSError if the port is taken.
    """
    logs = [Path(logs_dir) / SERVER_LOG, Path(logs_dir) / ATTACK_LOG]

    def open_stream() -> Iterator[dict]:
        if replay is not None:
            return replay_events(Path(replay), speed)
        return iter_events(logs, follow=True)

    handler = functools.partial(
        _PanelHandler, script_path=Path(script_path), open_stream=open_stream
    )
    return _PanelServer((HOST, port), handler)


# ---------------------------------------------------------------------- command line


def _argument_problem(args: argparse.Namespace) -> str | None:
    """What makes the panel unable to start, said for the person at the terminal."""
    if not args.script.is_file():
        return f"No existe el guion {args.script}."
    if args.replay is not None and not (args.replay / SERVER_LOG).is_file():
        return f"La carpeta {args.replay} no tiene {SERVER_LOG}: no es un ensayo guardado."
    if not args.speed > 0:
        return "La velocidad de --speed tiene que ser positiva."
    return None


def main(argv: list[str] | None = None) -> None:
    """Command line of the panel."""
    parser = argparse.ArgumentParser(
        prog="python -m e2echat.dashboard",
        description="El panel web de Eve: dibuja en el navegador sus dos registros.",
    )
    parser.add_argument(
        "--logs", type=Path, default=Path("logs"), help="carpeta de los registros en vivo"
    )
    parser.add_argument(
        "--script",
        type=Path,
        default=Path("demo/guion.json"),
        help="guion de la demostración, rotulado en el panel como algo que Eve no conoce",
    )
    parser.add_argument(
        "--port", type=int, default=8080, help="puerto en 127.0.0.1; 0 elige uno libre"
    )
    parser.add_argument(
        "--replay",
        type=Path,
        help="carpeta de un ensayo guardado, que se repite en lugar de los registros en vivo",
    )
    parser.add_argument(
        "--speed", type=float, default=1.0, help="velocidad de la repetición; 2 es el doble"
    )
    args = parser.parse_args(argv)
    problem = _argument_problem(args)
    if problem:
        print(problem)
        sys.exit(1)
    try:
        server = make_server(args.logs, args.script, args.port, args.replay, args.speed)
    except OSError as exc:
        print(f"No se pudo abrir el puerto {args.port} en {HOST}: {exc}")
        sys.exit(1)

    print(f"Panel en http://{HOST}:{server.server_address[1]}", flush=True)
    if args.replay is not None:
        print(f"Repite el ensayo de {args.replay} a velocidad {args.speed:g}.", flush=True)
    else:
        print(f"Registros: {args.logs}", flush=True)
    print("Ctrl+C para detenerlo.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("El panel se detiene.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
