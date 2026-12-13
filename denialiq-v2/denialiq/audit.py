"""Tamper-evident audit log (HIPAA 164.312(b) audit controls).

Each JSONL entry stores the SHA-256 of the previous entry, forming a hash
chain. Editing or deleting any past line breaks verification. Entries hold
tokens and decisions only, never PHI.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def _hash(prev: str, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path, guard=None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.guard = guard
        self._lock = threading.Lock()
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with open(self.path) as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def log(self, event: str, actor: str = "denialiq-agent", **fields) -> dict:
        body = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "event": event, "actor": actor, **fields}
        if self.guard is not None:
            # Check fields only; the timestamp itself is not patient data.
            self.guard.assert_clean({k: v for k, v in body.items() if k != "ts"}, "audit entry")
        with self._lock:
            entry = {**body, "prev_hash": self._prev}
            entry["hash"] = _hash(self._prev, body)
            with open(self.path, "a") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            self._prev = entry["hash"]
        return entry


def verify(path: str | Path) -> tuple[bool, int, int | None]:
    """Return (ok, entries_checked, first_bad_line_number)."""
    prev, n = GENESIS, 0
    with open(path) as fh:
        for n, line in enumerate((l for l in fh if l.strip()), start=1):
            entry = json.loads(line)
            body = {k: v for k, v in entry.items() if k not in ("hash", "prev_hash")}
            if entry.get("prev_hash") != prev or entry.get("hash") != _hash(prev, body):
                return False, n, n
            prev = entry["hash"]
    return True, n, None
