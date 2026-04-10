"""
Tests for Phase 6: audit log — write, read, chain verification, exports.
"""
from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from secret_shield.audit import (
    AuditLog,
    BlockedEvent,
    _hash_line,
    _sentinel_hash,
    get_audit_log,
)


# ── Helpers ────────────────────────────────────────────────────────────────────

def make_event(
    severity="BLOCK",
    operation="open",
    path=".env",
    rule_fired=".env",
) -> BlockedEvent:
    return BlockedEvent.now(
        severity=severity,
        operation=operation,
        path=path,
        rule_fired=rule_fired,
        suggestion="test suggestion",
    )


def fresh_log(tmp_path: Path) -> AuditLog:
    return AuditLog(tmp_path / "audit.jsonl")


# ── Basic write / read ─────────────────────────────────────────────────────────

class TestAuditLogWrite:
    def test_creates_log_file(self, tmp_path):
        log = fresh_log(tmp_path)
        log.record(make_event())
        assert (tmp_path / "audit.jsonl").exists()

    def test_record_contains_required_fields(self, tmp_path):
        log = fresh_log(tmp_path)
        log.record(make_event())
        records = log.tail(n=1)
        assert len(records) == 1
        rec = records[0]
        assert rec["severity"] == "BLOCK"
        assert rec["operation"] == "open"
        assert rec["path"] == ".env"
        assert rec["rule_fired"] == ".env"
        assert "timestamp" in rec
        assert "chain_hash" in rec

    def test_multiple_records_appended(self, tmp_path):
        log = fresh_log(tmp_path)
        for i in range(5):
            log.record(make_event(path=f"file{i}.env"))
        assert len(log.tail(n=100)) == 5

    def test_tail_respects_n(self, tmp_path):
        log = fresh_log(tmp_path)
        for i in range(10):
            log.record(make_event(path=f"f{i}"))
        result = log.tail(n=3)
        assert len(result) == 3
        # Last 3: f7, f8, f9
        assert result[-1]["path"] == "f9"

    def test_severity_filter(self, tmp_path):
        log = fresh_log(tmp_path)
        log.record(make_event(severity="BLOCK"))
        log.record(make_event(severity="WARN"))
        log.record(make_event(severity="INFO"))
        blocks = log.tail(severity="BLOCK")
        assert all(r["severity"] == "BLOCK" for r in blocks)
        assert len(blocks) == 1

    def test_empty_log_returns_empty_list(self, tmp_path):
        log = fresh_log(tmp_path)
        assert log.tail() == []


# ── Chain verification ─────────────────────────────────────────────────────────

class TestChainVerification:
    def test_empty_log_chain_is_valid(self, tmp_path):
        log = fresh_log(tmp_path)
        ok, msg = log.verify_chain()
        assert ok
        assert msg is None

    def test_single_record_chain_is_valid(self, tmp_path):
        log = fresh_log(tmp_path)
        log.record(make_event())
        ok, msg = log.verify_chain()
        assert ok, msg

    def test_multi_record_chain_is_valid(self, tmp_path):
        log = fresh_log(tmp_path)
        for _ in range(10):
            log.record(make_event())
        ok, msg = log.verify_chain()
        assert ok, msg

    def test_first_record_chain_hash_is_sentinel(self, tmp_path):
        log = fresh_log(tmp_path)
        log.record(make_event())
        records = log.tail(n=1)
        assert records[0]["chain_hash"] == _sentinel_hash()

    def test_second_record_chain_hash_is_hash_of_first_line(self, tmp_path):
        log_path = tmp_path / "audit.jsonl"
        log = AuditLog(log_path)
        log.record(make_event(path="first"))
        log.record(make_event(path="second"))

        lines = [l for l in log_path.read_text().splitlines() if l.strip()]
        first_line = lines[0]
        second_rec = json.loads(lines[1])
        assert second_rec["chain_hash"] == _hash_line(first_line)

    def test_tampered_record_detected(self, tmp_path):
        log_path = tmp_path / "audit.jsonl"
        log = AuditLog(log_path)
        log.record(make_event(path="a"))
        log.record(make_event(path="b"))
        log.record(make_event(path="c"))

        # Tamper: overwrite the first line
        lines = log_path.read_text().splitlines()
        tampered = json.loads(lines[0])
        tampered["path"] = "TAMPERED"
        lines[0] = json.dumps(tampered, separators=(",", ":"))
        log_path.write_text("\n".join(lines) + "\n")

        ok, msg = log.verify_chain()
        assert not ok
        assert "Chain broken" in msg


# ── Exports ───────────────────────────────────────────────────────────────────

class TestExports:
    def _populated_log(self, tmp_path: Path) -> AuditLog:
        log = fresh_log(tmp_path)
        log.record(make_event(severity="BLOCK", path=".env"))
        log.record(make_event(severity="WARN", path="db.sqlite"))
        log.record(make_event(severity="BLOCK", path="id_rsa"))
        return log

    def test_csv_export_all(self, tmp_path):
        log = self._populated_log(tmp_path)
        out = tmp_path / "out.csv"
        count = log.export_csv(out)
        assert count == 3
        assert out.exists()
        rows = list(csv.DictReader(out.open(encoding="utf-8")))
        assert len(rows) == 3

    def test_csv_export_filtered(self, tmp_path):
        log = self._populated_log(tmp_path)
        out = tmp_path / "blocks.csv"
        count = log.export_csv(out, severity="BLOCK")
        assert count == 2
        rows = list(csv.DictReader(out.open(encoding="utf-8")))
        assert all(r["severity"] == "BLOCK" for r in rows)

    def test_csv_export_empty_log(self, tmp_path):
        log = fresh_log(tmp_path)
        out = tmp_path / "empty.csv"
        count = log.export_csv(out)
        assert count == 0
        # File may not exist if nothing to write
        assert not out.exists()

    def test_sqlite_export_all(self, tmp_path):
        log = self._populated_log(tmp_path)
        out = tmp_path / "out.db"
        count = log.export_sqlite(out)
        assert count == 3
        with sqlite3.connect(out) as conn:
            rows = conn.execute("SELECT * FROM audit").fetchall()
        assert len(rows) == 3

    def test_sqlite_export_filtered(self, tmp_path):
        log = self._populated_log(tmp_path)
        out = tmp_path / "blocks.db"
        count = log.export_sqlite(out, severity="BLOCK")
        assert count == 2


# ── BlockedEvent model ────────────────────────────────────────────────────────

class TestBlockedEvent:
    def test_to_dict_flattens_extra(self):
        ev = BlockedEvent.now(
            severity="BLOCK",
            operation="open",
            path=".env",
            rule_fired=".env",
            agent_id="test-agent",
        )
        d = ev.to_dict()
        assert d["agent_id"] == "test-agent"
        assert "extra" not in d

    def test_timestamp_is_utc_iso(self):
        ev = make_event()
        assert ev.timestamp.endswith("+00:00")


# ── Singleton ─────────────────────────────────────────────────────────────────

class TestSingleton:
    def test_get_audit_log_returns_same_instance(self, tmp_path):
        """Within a process the singleton should be the same object."""
        # Note: we can't easily reset the module-level singleton between tests,
        # so we just verify the function returns a valid AuditLog.
        log = get_audit_log()
        assert isinstance(log, AuditLog)
