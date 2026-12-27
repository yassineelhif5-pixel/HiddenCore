"""Durable SQLite outbox for at-least-once alert delivery."""
from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from hidden_core.alerts import AlertRecord, DeliveryResult, NotificationDispatcher


class AlertOutbox:
    """SQLite-backed per-channel queue with leases, exponential retries and DLQ."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        max_attempts: int = 5,
        poll_seconds: float = 1.0,
        lease_seconds: int = 60,
        max_backoff_seconds: int = 300,
    ) -> None:
        self.path = Path(database_path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_attempts = max(1, max_attempts)
        self.poll_seconds = max(0.1, poll_seconds)
        self.lease_seconds = max(10, lease_seconds)
        self.max_backoff_seconds = max(1, max_backoff_seconds)
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS hc_alert_records (
                    alert_id TEXT PRIMARY KEY,
                    created_at REAL NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hc_alert_deliveries (
                    delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT NOT NULL REFERENCES hc_alert_records(alert_id) ON DELETE CASCADE,
                    channel TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    available_at REAL NOT NULL,
                    lease_until REAL,
                    last_error TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL,
                    UNIQUE(alert_id, channel)
                );
                CREATE INDEX IF NOT EXISTS ix_hc_alert_due
                    ON hc_alert_deliveries(state, available_at, lease_until);
            """)
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(str(self.path), timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def enqueue(self, alert: AlertRecord) -> None:
        now = time.time()
        payload = alert.model_dump_json()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT OR IGNORE INTO hc_alert_records(alert_id, created_at, payload) VALUES (?, ?, ?)",
                (alert.alert_id, now, payload),
            )
            for channel in alert.channels:
                db.execute(
                    """INSERT OR IGNORE INTO hc_alert_deliveries
                       (alert_id, channel, state, available_at, updated_at)
                       VALUES (?, ?, 'pending', ?, ?)""",
                    (alert.alert_id, channel, now, now),
                )
            db.commit()

    def claim(self) -> dict[str, Any] | None:
        now = time.time()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT d.delivery_id, d.alert_id, d.channel, d.attempts, r.payload
                   FROM hc_alert_deliveries d
                   JOIN hc_alert_records r ON r.alert_id=d.alert_id
                   WHERE (d.state='pending' AND d.available_at<=?)
                      OR (d.state='processing' AND d.lease_until<=?)
                   ORDER BY d.delivery_id LIMIT 1""",
                (now, now),
            ).fetchone()
            if row is None:
                db.commit()
                return None
            db.execute(
                """UPDATE hc_alert_deliveries
                   SET state='processing', attempts=attempts+1, lease_until=?, updated_at=?
                   WHERE delivery_id=?""",
                (now + self.lease_seconds, now, row["delivery_id"]),
            )
            db.commit()
        return {
            "delivery_id": row["delivery_id"],
            "alert": AlertRecord.model_validate_json(row["payload"]),
            "channel": row["channel"],
            "attempt": row["attempts"] + 1,
        }

    def complete(self, delivery_id: int, result: DeliveryResult, attempt: int) -> None:
        now = time.time()
        if result.status in {"sent", "skipped"}:
            state, available_at, error = result.status, now, result.detail
        elif attempt >= self.max_attempts:
            state, available_at, error = "dead", now, result.detail or "delivery_failed"
        else:
            state = "pending"
            delay = min(self.max_backoff_seconds, 2 ** min(attempt, 16))
            available_at, error = now + delay, result.detail or "delivery_failed"
        with closing(self._connect()) as db:
            db.execute(
                """UPDATE hc_alert_deliveries
                   SET state=?, available_at=?, lease_until=NULL, last_error=?, updated_at=?
                   WHERE delivery_id=?""",
                (state, available_at, error[:300], now, delivery_id),
            )
            db.commit()

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT payload FROM hc_alert_records ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
            output = []
            for row in rows:
                payload = json.loads(row["payload"])
                alert_id = payload["alert_id"]
                deliveries = db.execute(
                    """SELECT channel, state, attempts, last_error FROM hc_alert_deliveries
                       WHERE alert_id=? ORDER BY delivery_id""",
                    (alert_id,),
                ).fetchall()
                payload["deliveries"] = [
                    {
                        "channel": item["channel"],
                        "status": (
                            item["state"] if item["state"] in {"sent", "skipped"}
                            else "failed" if item["state"] == "dead"
                            else "failed" if item["state"] == "pending" and item["attempts"] > 0
                            else "skipped" if item["state"] == "pending" and item["attempts"] == 0
                            else "skipped"
                        ),
                        "detail": item["last_error"] or (
                            "queued" if item["state"] in {"pending", "processing"} else ""
                        ),
                        "state": item["state"],
                        "attempts": item["attempts"],
                    }
                    for item in deliveries
                ]
                output.append(payload)
        return output

    def stats(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT state, COUNT(*) AS amount FROM hc_alert_deliveries GROUP BY state"
            ).fetchall()
        counts = {row["state"]: row["amount"] for row in rows}
        return {
            "pending": counts.get("pending", 0),
            "processing": counts.get("processing", 0),
            "sent": counts.get("sent", 0),
            "skipped": counts.get("skipped", 0),
            "dead": counts.get("dead", 0),
        }

    async def run(self, dispatcher: NotificationDispatcher, stop: asyncio.Event) -> None:
        while not stop.is_set():
            item = await asyncio.to_thread(self.claim)
            if item is None:
                try:
                    await asyncio.wait_for(stop.wait(), timeout=self.poll_seconds)
                except asyncio.TimeoutError:
                    pass
                continue
            alert = item["alert"].model_copy(update={"channels": [item["channel"]]})
            try:
                results = await dispatcher.dispatch(alert)
                result = results[0] if results else DeliveryResult(
                    channel=item["channel"], status="failed", detail="no_delivery_result"
                )
            except Exception as exc:  # worker must survive provider adapter faults
                result = DeliveryResult(
                    channel=item["channel"], status="failed", detail=type(exc).__name__
                )
            await asyncio.to_thread(
                self.complete, item["delivery_id"], result, item["attempt"]
            )


def build_alert_outbox() -> AlertOutbox | None:
    path = os.getenv("HC_ALERT_SQLITE_PATH", "").strip()
    if not path:
        return None
    return AlertOutbox(
        path,
        max_attempts=int(os.getenv("HC_ALERT_MAX_ATTEMPTS", "5")),
        poll_seconds=float(os.getenv("HC_ALERT_POLL_SECONDS", "1")),
        lease_seconds=int(os.getenv("HC_ALERT_LEASE_SECONDS", "60")),
        max_backoff_seconds=int(os.getenv("HC_ALERT_MAX_BACKOFF_SECONDS", "300")),
    )
