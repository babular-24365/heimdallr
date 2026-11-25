"""Where the bridge writes.

* ``JsonlWriter``: append-only JSON lines. Used for Watchtower findings
  (``/var/log/ragnar/heimdallr.jsonl``; Watchtower tails every ``*.jsonl`` there
  and handles rotation) and for the full frame log
  (``/var/lib/heimdallr/frames.jsonl``, deliberately outside Watchtower's folder).
  Optional size-based rotation keeps the frame log bounded.
* ``StatusFile``: a small JSON snapshot of the bridge and node, rewritten
  atomically, for people and (later) Ragnar's UI to read.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Optional, TextIO


class JsonlWriter:
    def __init__(self, path: str, max_bytes: int = 0, backups: int = 2) -> None:
        self.path = Path(path)
        self.max_bytes = int(max_bytes)
        self.backups = max(1, int(backups))
        self._fh: Optional[TextIO] = None

    def _open(self) -> TextIO:
        if self._fh is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._fh = open(self.path, "a", encoding="utf-8")
        return self._fh

    def touch(self) -> None:
        """Create the file now if it doesn't exist. Watchtower skips whatever a
        file already holds the first time it sees it, so the findings file must
        exist (empty) before the first finding is written, or that finding is lost."""
        self._open()

    def _rotate(self) -> None:
        self.close()
        for i in range(self.backups - 1, 0, -1):
            older = self.path.with_name("%s.%d" % (self.path.name, i))
            if older.exists():
                os.replace(older, self.path.with_name("%s.%d" % (self.path.name, i + 1)))
        if self.path.exists():
            os.replace(self.path, self.path.with_name(self.path.name + ".1"))

    def write(self, record: dict) -> None:
        line = json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n"
        if self.max_bytes and self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
            self._rotate()
        fh = self._open()
        fh.write(line)
        fh.flush()

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None


class StdoutWriter:
    """Prints records instead of writing a file (for trying the bridge out)."""

    def __init__(self, prefix: str = "") -> None:
        self.prefix = prefix

    def write(self, record: dict) -> None:
        sys.stdout.write(self.prefix + json.dumps(record, ensure_ascii=False) + "\n")
        sys.stdout.flush()

    def close(self) -> None:
        pass


class NullWriter:
    def write(self, record: dict) -> None:
        pass

    def close(self) -> None:
        pass


class StatusFile:
    def __init__(self, path: Optional[str]) -> None:
        self.path = Path(path) if path else None

    def write(self, status: dict) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(status, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)
