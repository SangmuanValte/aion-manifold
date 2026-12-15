from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class EventStore:
    """SQLite append-only event store with a locally verifiable SHA-256 chain."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(self.database)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        return con

    def _initialize(self) -> None:
        with self.connect() as con:
            con.execute("PRAGMA journal_mode = WAL")
            con.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE
                )
            """)
            con.execute("""
                CREATE TRIGGER IF NOT EXISTS events_no_update
                BEFORE UPDATE ON events
                BEGIN SELECT RAISE(ABORT, 'append-only event log'); END
            """)
            con.execute("""
                CREATE TRIGGER IF NOT EXISTS events_no_delete
                BEFORE DELETE ON events
                BEGIN SELECT RAISE(ABORT, 'append-only event log'); END
            """)

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self.connect() as con:
            row = con.execute(
                "SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            previous_hash = row["event_hash"] if row else GENESIS_HASH
            event = {
                "event_id": str(uuid.uuid4()),
                "event_type": event_type,
                "occurred_at": utc_now(),
                "payload": payload,
                "previous_hash": previous_hash,
            }
            event_hash = hashlib.sha256(canonical_json(event).encode("utf-8")).hexdigest()
            con.execute(
                """INSERT INTO events
                   (event_id, event_type, occurred_at, payload_json, previous_hash, event_hash)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    event["event_id"], event_type, event["occurred_at"],
                    canonical_json(payload), previous_hash, event_hash,
                ),
            )
            return {**event, "event_hash": event_hash}

    def read(self, event_type: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as con:
            if event_type:
                rows = con.execute(
                    "SELECT * FROM events WHERE event_type=? ORDER BY seq", (event_type,)
                ).fetchall()
            else:
                rows = con.execute("SELECT * FROM events ORDER BY seq").fetchall()
        return [
            {
                "seq": row["seq"],
                "event_id": row["event_id"],
                "event_type": row["event_type"],
                "occurred_at": row["occurred_at"],
                "payload": json.loads(row["payload_json"]),
                "previous_hash": row["previous_hash"],
                "event_hash": row["event_hash"],
            }
            for row in rows
        ]

    def verify(self) -> tuple[bool, str]:
        previous = GENESIS_HASH
        events = self.read()
        for item in events:
            body = {
                "event_id": item["event_id"],
                "event_type": item["event_type"],
                "occurred_at": item["occurred_at"],
                "payload": item["payload"],
                "previous_hash": item["previous_hash"],
            }
            expected = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            if item["previous_hash"] != previous:
                return False, f"Broken chain link at event sequence {item['seq']}."
            if item["event_hash"] != expected:
                return False, f"Hash mismatch at event sequence {item['seq']}."
            previous = item["event_hash"]
        return True, f"Verified {len(events)} local events; external custody is not established."
