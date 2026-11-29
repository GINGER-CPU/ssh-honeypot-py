"""Structured JSON-lines event logging.

Every value that comes from the network is attacker-controlled. Two things keep
the log trustworthy:

* values are truncated, so a single login attempt cannot fill the disk;
* events are serialised with ``json.dumps`` (ASCII-only), which escapes control
  characters. A username such as ``"root\\nFAKE LOG LINE"`` therefore stays on
  one physical line and can never forge a second event.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, TextIO

MAX_FIELD_LEN = 256


def sanitize(value: Any, max_len: int = MAX_FIELD_LEN) -> Any:
    """Return a log-safe version of ``value``.

    ``bytes`` are decoded with replacement characters and strings longer than
    ``max_len`` are cut, with a marker saying how much was dropped. Other types
    (ints, bools, None) pass through untouched.
    """
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if isinstance(value, str) and len(value) > max_len:
        dropped = len(value) - max_len
        return f"{value[:max_len]}...[+{dropped} chars]"
    return value


class EventLogger:
    """Write one JSON object per line to stdout and, optionally, to a file."""

    def __init__(self, stream: Optional[TextIO] = None, path: Optional[Path] = None):
        self._stream = stream
        self._file: Optional[TextIO] = None
        if path is not None:
            path = Path(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            # Logs hold captured credentials: owner-only permissions.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self._file = os.fdopen(fd, "a", encoding="utf-8")

    @classmethod
    def to_stdout(cls, path: Optional[Path] = None) -> "EventLogger":
        return cls(stream=sys.stdout, path=path)

    def emit(self, event: str, **fields: Any) -> dict:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
        }
        for key, value in fields.items():
            record[key] = sanitize(value)
        line = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
        for sink in (self._stream, self._file):
            if sink is not None:
                sink.write(line + "\n")
                sink.flush()
        return record

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
