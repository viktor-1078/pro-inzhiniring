from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class QueueStore:
    """Small durable SQLite store for task payloads and public task records."""

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path.resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(
            self.database_path,
            timeout=30,
            check_same_thread=False,
        )
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS queue_tasks (
                task_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                record_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL
            )
            """
        )
        self.connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_queue_tasks_created "
            "ON queue_tasks(created_at_utc)"
        )
        self.connection.commit()

    def load_all(self) -> list[tuple[dict, dict]]:
        rows = self.connection.execute(
            "SELECT payload_json, record_json FROM queue_tasks ORDER BY created_at_utc, task_id"
        ).fetchall()
        result = []
        for row in rows:
            task = json.loads(row["payload_json"])
            record = json.loads(row["record_json"])
            result.append((task, record))
        return result

    def save(self, task: dict, record: dict) -> None:
        task_id = record["id"]
        created_at = record.get("created_at_utc") or utc_now()
        updated_at = utc_now()
        self.connection.execute(
            """
            INSERT INTO queue_tasks (
                task_id, payload_json, record_json, created_at_utc, updated_at_utc
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                payload_json=excluded.payload_json,
                record_json=excluded.record_json,
                updated_at_utc=excluded.updated_at_utc
            """,
            (
                task_id,
                json.dumps(task, ensure_ascii=False, separators=(",", ":")),
                json.dumps(record, ensure_ascii=False, separators=(",", ":")),
                created_at,
                updated_at,
            ),
        )
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()
