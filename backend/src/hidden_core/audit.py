"""Hash-chain audit storage with bounded memory and optional durable SQLite mode.

SQLite persistence survives process restarts but is not an immutable/WORM store.
Use signed external checkpoints and independently controlled backups for stronger
tamper evidence and retention guarantees.
"""
from __future__ import annotations

import hashlib
from contextlib import closing
import json
import os
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_ZERO_HASH = "0" * 64


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _event_hash(event: dict[str, Any]) -> str:
    payload = {key: value for key, value in event.items() if key != "event_hash"}
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


class AuditChain:
    """Hash chain using bounded memory by default or durable SQLite when configured."""

    def __init__(
        self,
        max_events: int | None = None,
        database_path: str | Path | None = None,
    ) -> None:
        configured = int(os.getenv("HC_AUDIT_MAX_EVENTS", "10000"))
        self.max_events = max(100, max_events if max_events is not None else configured)
        configured_path = os.getenv("HC_AUDIT_SQLITE_PATH")
        selected_path = database_path if database_path is not None else configured_path
        self.database_path = Path(selected_path).expanduser() if selected_path else None
        self._events: list[dict[str, Any]] = []
        self._anchor_sequence = 0
        self._anchor_hash = _ZERO_HASH
        self._lock = threading.RLock()
        if self.database_path is not None:
            if str(self.database_path) == ":memory:":
                raise ValueError("Use the in-memory AuditChain mode instead of SQLite :memory:")
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_database()

    def _connect(self) -> sqlite3.Connection:
        if self.database_path is None:
            raise RuntimeError("SQLite audit storage is not configured")
        connection = sqlite3.connect(str(self.database_path), timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 15000")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _initialize_database(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS hc_audit_events (
                    sequence INTEGER PRIMARY KEY,
                    event_json TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                )
                """
            )
        try:
            self.database_path.chmod(0o600)
        except OSError:
            # File permissions are deployment-specific; operators must protect the volume.
            pass

    def append(
        self,
        *,
        subject: str,
        action: str,
        resource: str,
        decision: str,
    ) -> dict[str, Any]:
        with self._lock:
            if self.database_path is not None:
                return self._append_sqlite(
                    subject=subject, action=action, resource=resource, decision=decision
                )
            previous_hash = self._events[-1]["event_hash"] if self._events else self._anchor_hash
            sequence = self._anchor_sequence + len(self._events) + 1
            event = self._new_event(sequence, previous_hash, subject, action, resource, decision)
            self._events.append(event)
            if len(self._events) > self.max_events:
                evicted = self._events.pop(0)
                self._anchor_sequence = evicted["sequence"]
                self._anchor_hash = evicted["event_hash"]
            return event.copy()

    @staticmethod
    def _new_event(
        sequence: int,
        previous_hash: str,
        subject: str,
        action: str,
        resource: str,
        decision: str,
    ) -> dict[str, Any]:
        event = {
            "sequence": sequence,
            "timestamp": datetime.now(UTC).isoformat(),
            "subject": subject,
            "action": action,
            "resource": resource,
            "decision": decision,
            "previous_hash": previous_hash,
        }
        event["event_hash"] = _event_hash(event)
        return event

    def _append_sqlite(self, **fields: str) -> dict[str, Any]:
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT sequence, event_hash FROM hc_audit_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            sequence = int(row["sequence"]) + 1 if row else 1
            previous_hash = str(row["event_hash"]) if row else _ZERO_HASH
            event = self._new_event(sequence, previous_hash, **fields)
            connection.execute(
                "INSERT INTO hc_audit_events(sequence, event_json, event_hash) VALUES (?, ?, ?)",
                (sequence, json.dumps(event, sort_keys=True, separators=(",", ":")),
                 event["event_hash"]),
            )
            connection.commit()
            return event.copy()

    def verify(self) -> bool:
        with self._lock:
            if self.database_path is not None:
                return self._verify_sqlite()
            previous_hash = self._anchor_hash
            expected_sequence = self._anchor_sequence + 1
            for event in self._events:
                if event["sequence"] != expected_sequence or event["previous_hash"] != previous_hash:
                    return False
                if _event_hash(event) != event["event_hash"]:
                    return False
                previous_hash = event["event_hash"]
                expected_sequence += 1
            return True

    def _verify_sqlite(self) -> bool:
        try:
            with closing(self._connect()) as connection:
                rows = connection.execute(
                    "SELECT sequence, event_json, event_hash "
                    "FROM hc_audit_events ORDER BY sequence ASC"
                ).fetchall()
            previous_hash = _ZERO_HASH
            expected_sequence = 1
            for row in rows:
                event = json.loads(row["event_json"])
                if (
                    int(row["sequence"]) != expected_sequence
                    or event.get("sequence") != expected_sequence
                    or event.get("previous_hash") != previous_hash
                    or event.get("event_hash") != row["event_hash"]
                    or _event_hash(event) != row["event_hash"]
                ):
                    return False
                previous_hash = str(row["event_hash"])
                expected_sequence += 1
            return True
        except (sqlite3.Error, ValueError, TypeError, KeyError, json.JSONDecodeError):
            return False

    def list_events(self) -> list[dict[str, Any]]:
        with self._lock:
            if self.database_path is not None:
                with closing(self._connect()) as connection:
                    rows = connection.execute(
                        "SELECT event_json FROM hc_audit_events ORDER BY sequence ASC"
                    ).fetchall()
                return [json.loads(row["event_json"]) for row in rows]
            return [event.copy() for event in self._events]
