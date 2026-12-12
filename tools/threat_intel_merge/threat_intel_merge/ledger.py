from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .models import MergedEvent, SourceEvent, utc_now

WEEK_SECONDS = 7 * 24 * 60 * 60

_SCHEMA = """
CREATE TABLE IF NOT EXISTS observations (
    source_id TEXT NOT NULL,
    observation_key TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    PRIMARY KEY (source_id, observation_key)
);

CREATE INDEX IF NOT EXISTS observations_canonical_idx
    ON observations(canonical_key);

CREATE TABLE IF NOT EXISTS events (
    canonical_key TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    event_type TEXT NOT NULL,
    threat_level_id INTEGER NOT NULL,
    confidence REAL NOT NULL,
    priority TEXT NOT NULL,
    priority_score REAL NOT NULL,
    independent_source_count INTEGER NOT NULL,
    observation_count INTEGER NOT NULL,
    last_seen REAL NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS aliases (
    alias_kind TEXT NOT NULL,
    alias_value TEXT NOT NULL,
    canonical_key TEXT NOT NULL,
    PRIMARY KEY (alias_kind, alias_value)
);
"""


class DedupLedger:
    """Durable idempotency and seven-day retention ledger."""

    def __init__(
        self,
        path: str = ":memory:",
        *,
        retention_seconds: float = WEEK_SECONDS,
        clock: Any = utc_now,
    ) -> None:
        self.path = path
        self.retention_seconds = float(retention_seconds)
        self._clock = clock
        self._lock = threading.RLock()
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(
            path,
            check_same_thread=False,
            timeout=5.0,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._connection.executescript(_SCHEMA)
        self._connection.commit()

    def now(self) -> float:
        return float(self._clock())

    def record_observation(
        self,
        event: SourceEvent,
        canonical_key: str,
        now: float | None = None,
    ) -> None:
        timestamp = self.now() if now is None else float(now)
        payload = json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True)
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO observations (
                    source_id, observation_key, canonical_key,
                    payload_json, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_id, observation_key) DO UPDATE SET
                    canonical_key = excluded.canonical_key,
                    payload_json = excluded.payload_json,
                    last_seen = excluded.last_seen
                """,
                (
                    event.source_id,
                    event.observation_key,
                    canonical_key,
                    payload,
                    timestamp,
                    timestamp,
                ),
            )
            self._connection.commit()

    def get_observation(
        self,
        source_id: str,
        observation_key: str,
    ) -> sqlite3.Row | None:
        with self._lock:
            return self._connection.execute(
                """
                SELECT * FROM observations
                WHERE source_id = ? AND observation_key = ?
                """,
                (source_id, observation_key),
            ).fetchone()

    def load_observations(self) -> list[sqlite3.Row]:
        with self._lock:
            return list(
                self._connection.execute(
                    "SELECT * FROM observations ORDER BY first_seen, source_id"
                ).fetchall()
            )

    def upsert_event(self, event: MergedEvent) -> None:
        payload = json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True)
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO events (
                    canonical_key, title, event_type, threat_level_id,
                    confidence, priority, priority_score,
                    independent_source_count, observation_count,
                    last_seen, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(canonical_key) DO UPDATE SET
                    title = excluded.title,
                    event_type = excluded.event_type,
                    threat_level_id = excluded.threat_level_id,
                    confidence = excluded.confidence,
                    priority = excluded.priority,
                    priority_score = excluded.priority_score,
                    independent_source_count = excluded.independent_source_count,
                    observation_count = excluded.observation_count,
                    last_seen = excluded.last_seen,
                    payload_json = excluded.payload_json
                """,
                (
                    event.canonical_key,
                    event.title,
                    event.event_type,
                    event.threat_level_id,
                    event.confidence,
                    event.priority,
                    event.priority_score,
                    event.independent_source_count,
                    event.observation_count,
                    event.last_seen,
                    payload,
                ),
            )
            self._connection.commit()

    def add_alias(self, alias_kind: str, alias_value: str | None, canonical_key: str) -> None:
        if not alias_value:
            return
        with self._lock:
            self._connection.execute(
                """
                INSERT OR IGNORE INTO aliases (alias_kind, alias_value, canonical_key)
                VALUES (?, ?, ?)
                """,
                (alias_kind, alias_value, canonical_key),
            )
            self._connection.commit()

    def find_alias(self, alias_kind: str, alias_value: str) -> str | None:
        with self._lock:
            row = self._connection.execute(
                """
                SELECT canonical_key FROM aliases
                WHERE alias_kind = ? AND alias_value = ?
                """,
                (alias_kind, alias_value),
            ).fetchone()
        return str(row["canonical_key"]) if row else None

    def reassign_observations(self, old_key: str, new_key: str) -> None:
        with self._lock:
            self._connection.execute(
                "UPDATE observations SET canonical_key = ? WHERE canonical_key = ?",
                (new_key, old_key),
            )
            self._connection.execute(
                "UPDATE aliases SET canonical_key = ? WHERE canonical_key = ?",
                (new_key, old_key),
            )
            self._connection.execute(
                "DELETE FROM events WHERE canonical_key = ?",
                (old_key,),
            )
            self._connection.commit()

    def purge_expired(self, now: float | None = None) -> list[tuple[str, str, str]]:
        timestamp = self.now() if now is None else float(now)
        cutoff = timestamp - self.retention_seconds
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT source_id, observation_key, canonical_key
                FROM observations WHERE last_seen < ?
                """,
                (cutoff,),
            ).fetchall()
            deleted = [(str(row[0]), str(row[1]), str(row[2])) for row in rows]
            self._connection.execute(
                "DELETE FROM observations WHERE last_seen < ?",
                (cutoff,),
            )
            self._connection.execute(
                "DELETE FROM events WHERE last_seen < ?",
                (cutoff,),
            )
            self._connection.commit()
        return deleted

    def observation_count(self) -> int:
        with self._lock:
            return int(
                self._connection.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            )

    def event_count(self) -> int:
        with self._lock:
            return int(
                self._connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            )

    def close(self) -> None:
        with self._lock:
            self._connection.close()
