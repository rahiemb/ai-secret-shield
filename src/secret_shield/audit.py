"""
Audit logging for AI Secret Shield.

Format: newline-delimited JSON (JSONL), one record per blocked access.
Each record contains a `chain_hash` field — the SHA-256 of the *previous*
record's raw JSON line — creating a tamper-evident chain.  If any record
is deleted or modified, subsequent hashes will not match.

Default log path: ~/.local/share/secret-shield/audit.jsonl  (XDG / platformdirs)

Public API
----------
  get_audit_log() -> AuditLog          singleton for the current process
  AuditLog.record(event)               append one BlockedEvent
  AuditLog.tail(n, severity)           read last N records
  AuditLog.export_sqlite(path)         write to SQLite
  AuditLog.export_csv(path)            write to CSV
"""
from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Literal, Optional

from platformdirs import user_data_dir

_APP_NAME = "secret-shield"
_LOG_FILENAME = "audit.jsonl"

SeverityLevel = Literal["BLOCK", "WARN", "INFO"]


# ── Event model ────────────────────────────────────────────────────────────────

@dataclass
class BlockedEvent:
    """A single intercepted-access event."""

    timestamp: str                   # ISO-8601 UTC
    severity: SeverityLevel
    operation: str                   # e.g. "open", "subprocess.Popen", "mcp:bash"
    path: str                        # the sensitive path that was attempted
    rule_fired: str                  # the pattern that matched
    suggestion: str = ""
    extra: dict = field(default_factory=dict)   # arbitrary extension fields

    @classmethod
    def now(
        cls,
        severity: SeverityLevel,
        operation: str,
        path: str,
        rule_fired: str,
        suggestion: str = "",
        **extra,
    ) -> "BlockedEvent":
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            severity=severity,
            operation=operation,
            path=path,
            rule_fired=rule_fired,
            suggestion=suggestion,
            extra=extra,
        )

    def to_dict(self) -> dict:
        d = asdict(self)
        # Flatten extra into the top level for readability in JSONL
        extra = d.pop("extra", {})
        d.update(extra)
        return d


# ── Audit log ──────────────────────────────────────────────────────────────────

class AuditLog:
    """
    Thread-safe, append-only JSONL audit log with tamper-evident chaining.
    """

    def __init__(self, log_path: Path | None = None) -> None:
        self._path = log_path or self._default_path()
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    # ── write ──────────────────────────────────────────────────────────────

    def record(self, event: BlockedEvent) -> None:
        """Append one event to the log, computing the chain hash."""
        with self._lock:
            prev_hash = self._last_line_hash()
            record_dict = event.to_dict()
            record_dict["chain_hash"] = prev_hash
            line = json.dumps(record_dict, separators=(",", ":"), ensure_ascii=False)
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    # ── read ───────────────────────────────────────────────────────────────

    def tail(
        self,
        n: int = 50,
        severity: Optional[SeverityLevel] = None,
    ) -> list[dict]:
        """Return up to *n* most recent records, optionally filtered by severity."""
        records = list(self._iter_records(severity=severity))
        return records[-n:]

    def verify_chain(self) -> tuple[bool, Optional[str]]:
        """
        Walk the full log and verify the hash chain.
        Returns (True, None) if intact, (False, error_message) otherwise.
        """
        prev_hash = _sentinel_hash()
        for i, (raw_line, record) in enumerate(self._iter_raw()):
            stored_hash = record.get("chain_hash", "")
            if stored_hash != prev_hash:
                return False, (
                    f"Chain broken at record {i + 1}: "
                    f"expected chain_hash={prev_hash!r}, got {stored_hash!r}"
                )
            # The hash for the *next* record is the hash of this raw line
            # (without the chain_hash field, to keep things deterministic)
            prev_hash = _hash_line(raw_line)
        return True, None

    # ── export ─────────────────────────────────────────────────────────────

    def export_sqlite(self, dest: Path, severity: Optional[SeverityLevel] = None) -> int:
        """Write all (or filtered) records to a SQLite database. Returns row count."""
        dest.parent.mkdir(parents=True, exist_ok=True)
        records = list(self._iter_records(severity=severity))
        if not records:
            return 0

        # Determine columns from all known fields
        all_keys: list[str] = list(
            dict.fromkeys(k for r in records for k in r)
        )

        with sqlite3.connect(dest) as conn:
            cols_def = ", ".join(f'"{c}" TEXT' for c in all_keys)
            conn.execute(f'CREATE TABLE IF NOT EXISTS audit ({cols_def})')
            for rec in records:
                placeholders = ", ".join("?" for _ in all_keys)
                values = [str(rec.get(k, "")) for k in all_keys]
                conn.execute(
                    f'INSERT INTO audit ({", ".join(f"{chr(34)}{c}{chr(34)}" for c in all_keys)}) '
                    f'VALUES ({placeholders})',
                    values,
                )
            conn.commit()
        return len(records)

    def export_csv(self, dest: Path, severity: Optional[SeverityLevel] = None) -> int:
        """Write all (or filtered) records to a CSV file. Returns row count."""
        dest.parent.mkdir(parents=True, exist_ok=True)
        records = list(self._iter_records(severity=severity))
        if not records:
            return 0

        all_keys: list[str] = list(
            dict.fromkeys(k for r in records for k in r)
        )

        with dest.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=all_keys, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(records)
        return len(records)

    # ── internals ──────────────────────────────────────────────────────────

    @staticmethod
    def _default_path() -> Path:
        return Path(user_data_dir(_APP_NAME)) / _LOG_FILENAME

    def _last_line_hash(self) -> str:
        """Hash of the last raw line in the log, or the sentinel if empty."""
        if not self._path.exists() or self._path.stat().st_size == 0:
            return _sentinel_hash()
        # Read last non-empty line without loading the whole file
        last_line = ""
        with self._path.open("rb") as fh:
            # Seek to up-to 4096 bytes from end
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 4096))
            tail = fh.read()
        lines = tail.decode("utf-8", errors="replace").splitlines()
        for ln in reversed(lines):
            if ln.strip():
                last_line = ln.strip()
                break
        return _hash_line(last_line) if last_line else _sentinel_hash()

    def _iter_raw(self) -> Iterator[tuple[str, dict]]:
        """Yield (raw_line, parsed_dict) for every line in the log."""
        if not self._path.exists():
            return
        with self._path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                raw_line = raw_line.rstrip("\n")
                if not raw_line.strip():
                    continue
                try:
                    yield raw_line, json.loads(raw_line)
                except json.JSONDecodeError:
                    continue

    def _iter_records(
        self, severity: Optional[SeverityLevel] = None
    ) -> Iterator[dict]:
        for _, record in self._iter_raw():
            if severity is None or record.get("severity") == severity:
                yield record


# ── Hash helpers ───────────────────────────────────────────────────────────────

def _sentinel_hash() -> str:
    """Hash of an empty string — marks the start of the chain."""
    return hashlib.sha256(b"").hexdigest()


def _hash_line(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


# ── Process-level singleton ────────────────────────────────────────────────────

_singleton: Optional[AuditLog] = None
_singleton_lock = threading.Lock()


def get_audit_log(log_path: Path | None = None) -> AuditLog:
    """Return (or create) the process-level AuditLog singleton."""
    global _singleton
    with _singleton_lock:
        if _singleton is None:
            _singleton = AuditLog(log_path)
    return _singleton
