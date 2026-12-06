"""Network messages and log events (contract, sections 5.8 and 5.9 of the master plan).

Every network message is a JSON object with a "type" field, and every binary field travels
in base64. Every log is a JSONL file, one event per line, each with "time" and "event".
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from e2echat.errors import ProtocolError

# Section 5.8: the message types and the fields each one must carry.
# "bundle" carries the fields of PreKeyBundle.to_dict() next to "type".
# "ok" may add "registered" and "pending" (to hello) or "msg_id" (to send).
MESSAGE_TYPES = frozenset(
    {
        "hello",
        "register",
        "upload_prekeys",
        "fetch_bundle",
        "bundle",
        "fetch_identity",
        "identity",
        "send",
        "deliver",
        "ack",
        "prekeys_low",
        "ok",
        "error",
    }
)

REQUIRED_FIELDS: dict[str, tuple[str, ...]] = {
    "hello": ("user",),
    "register": ("user", "identity", "signed_prekey", "one_time_prekeys"),
    "upload_prekeys": ("one_time_prekeys",),
    "fetch_bundle": ("user",),
    "bundle": ("user", "identity", "signed_prekey", "one_time_prekey"),
    "fetch_identity": ("user",),
    "identity": ("user", "identity"),
    "send": ("to", "message"),
    "deliver": ("msg_id", "from", "timestamp", "message"),
    "ack": ("msg_id",),
    "prekeys_low": ("remaining",),
    "ok": ("request",),
    "error": ("reason",),
}

# Section 5.9: events of logs/server_log.jsonl, written by Eve as relay server.
# In "registered", one_time_prekeys is how many were published, not the keys.
SERVER_EVENTS: dict[str, tuple[str, ...]] = {
    "registered": ("user", "identity", "signed_prekey", "one_time_prekeys"),
    "connected": ("user",),
    "disconnected": ("user",),
    "bundle_served": (
        "user",
        "requested_by",
        "one_time_prekey_id",
        "one_time_prekeys_left",
        "forged",
    ),
    "stored": ("msg_id", "from", "to", "size", "initial", "header", "ciphertext"),
    "delivered": ("msg_id",),
    "dropped": ("msg_id",),
    "mitm_read": ("msg_id", "plaintext"),
}

# Section 5.9: events of logs/attack_log.jsonl, written by Eve as attacker.
# "attempt" adds "plaintext" only when the message was readable.
ATTACK_EVENTS: dict[str, tuple[str, ...]] = {
    "state_loaded": ("victim",),
    "attempt": ("msg_id", "readable", "reason"),
    "baseline": ("mode", "label", "readable"),
}


def _to_json(value: dict) -> str:
    """Compact JSON that keeps non-ASCII text as it is (the logs carry Spanish text)."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def encode_message(message: dict) -> str:
    """Serialize a message as compact JSON, keeping non-ASCII text as it is."""
    return _to_json(message)


def decode_message(text: str) -> dict:
    """Parse a message and check it against MESSAGE_TYPES and REQUIRED_FIELDS.

    Raises errors.ProtocolError on invalid JSON, a value that is not an object,
    an unknown "type" or a missing field. Fields beyond the required ones are kept,
    because "ok" carries different ones depending on the request.
    """
    try:
        message = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise ProtocolError(f"invalid JSON: {exc}") from exc
    if not isinstance(message, dict):
        raise ProtocolError("a message must be a JSON object")

    kind = message.get("type")
    # The isinstance check comes first: a list or a dict cannot be looked up in a frozenset.
    if not isinstance(kind, str) or kind not in MESSAGE_TYPES:
        raise ProtocolError(f"unknown message type: {kind!r}")

    missing = [field for field in REQUIRED_FIELDS[kind] if field not in message]
    if missing:
        raise ProtocolError(f"{kind} without {', '.join(missing)}")
    return message


def utc_now() -> str:
    """Current time in UTC, ISO 8601 with milliseconds: 2026-12-05T21:31:07.123+00:00."""
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class EventLog:
    """Append-only JSONL log, read by the attacker and the panel while Eve writes it."""

    def __init__(self, path: Path) -> None:
        """Create the parent folder and open the file in append mode, as UTF-8."""
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # newline="\n" keeps one LF per event on Windows too.
        self._file = self.path.open("a", encoding="utf-8", newline="\n")

    def write(self, event: str, **fields) -> dict:
        """Write one line with "time", "event" and fields, flush it and return the event."""
        record = {"time": utc_now(), "event": event, **fields}
        # One write call per complete line, so a reader never sees half of two events.
        self._file.write(_to_json(record) + "\n")
        self._file.flush()
        return record

    def close(self) -> None:
        """Close the file."""
        self._file.close()


def read_events(path: Path) -> list[dict]:
    """Every event of a JSONL log, in file order.

    A last line without its newline is an event still being written: it is left for
    the next read instead of failing. Lines are split as bytes, so a UTF-8 character
    cut in half by the writer is never decoded.
    """
    data = Path(path).read_bytes()
    complete = data.split(b"\n")[:-1]  # the piece after the last newline is incomplete
    return [json.loads(line.decode("utf-8")) for line in complete if line.strip()]
