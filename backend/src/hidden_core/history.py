"""Small bounded SQLite JSON history shared by HC-TRACE stores.

This provides process-restart durability, not cryptographic tamper evidence.
"""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
from typing import Any


class SQLiteHistory:
    """Bounded, multi-process-safe JSON history backed by a local SQLite file."""

    ALLOWED_TABLES = frozenset({"hc_trace_telemetry", "hc_trace_risk"})

    def __init__(self, database_path: str | Path, table_name: str, max_items: int) -> None:
        if table_name not in self.ALLOWED_TABLES:
            raise ValueError("Unsupported history table")
        self.database_path = Path(database_path).expanduser()
        if str(self.database_path) == ":memory:":
            raise ValueError("Use the in-memory store instead of SQLite :memory:")
        self.table_name = table_name
        self.max_items = max(100, max_items)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                f"""
                CREATE TABLE IF NOT EXISTS {self.table_name} (
                    item_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """  # nosec B608 - table name is selected from ALLOWED_TABLES above.
            )
        try:
            self.database_path.chmod(0o600)
        except OSError:
            # The deployment operator remains responsible for volume permissions.
            pass

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.database_path), timeout=15)
        connection.execute("PRAGMA busy_timeout = 15000")
        connection.execute("PRAGMA synchronous = FULL")
        return connection

    def add(self, item_id: str, created_at: str, payload: dict[str, Any]) -> None:
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                f"INSERT INTO {self.table_name}(item_id, created_at, payload) VALUES (?, ?, ?)",  # nosec B608 - allowlisted table identifier; values are parameterized.
                (item_id, created_at, serialized),
            )
            connection.execute(
                f"""
                DELETE FROM {self.table_name}
                WHERE item_id NOT IN (
                    SELECT item_id FROM {self.table_name}
                    ORDER BY rowid DESC LIMIT ?
                )
                """,  # nosec B608 - allowlisted table identifier; values are parameterized.
                (self.max_items,),
            )
            connection.commit()

    def list(self, limit: int | None = None) -> list[dict[str, Any]]:
        selected_limit = self.max_items if limit is None else max(0, min(limit, self.max_items))
        with closing(self._connect()) as connection:
            rows = connection.execute(
                f"SELECT payload FROM {self.table_name} ORDER BY rowid DESC LIMIT ?",  # nosec B608 - allowlisted table identifier; values are parameterized.
                (selected_limit,),
            )
            results = rows.fetchall()
        return [json.loads(row[0]) for row in results]

    def count(self) -> int:
        with closing(self._connect()) as connection:
            row = connection.execute(
                f"SELECT COUNT(*) FROM {self.table_name}"  # nosec B608 - table name is selected from ALLOWED_TABLES above.
            ).fetchone()
        return int(row[0])
