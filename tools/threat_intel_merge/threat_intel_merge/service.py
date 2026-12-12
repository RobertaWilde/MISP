from __future__ import annotations

import json
import threading
from time import perf_counter

from .ledger import DedupLedger, WEEK_SECONDS
from .merger import MergeEngine, merge_observations
from .models import MergeResult, MergedEvent, SourceEvent, utc_now
from .priority import sort_merged_events


class ThreadSafeMergeService:
    """Stateful merge service with one critical section per batch.

    The lock makes the read-match-write sequence atomic. SQLite provides a
    durable observation ledger so repeated deliveries and restarts cannot
    create a second canonical event inside the retention window.
    """

    def __init__(
        self,
        ledger_path: str = ":memory:",
        *,
        retention_seconds: float = WEEK_SECONDS,
        clock=utc_now,
        engine: MergeEngine | None = None,
    ) -> None:
        self.ledger = DedupLedger(
            ledger_path,
            retention_seconds=retention_seconds,
            clock=clock,
        )
        self.engine = engine or MergeEngine()
        self._lock = threading.RLock()
        self._clusters: dict[str, list[SourceEvent]] = {}
        self._observation_canonical: dict[tuple[str, str], str] = {}
        self._rebuild_from_ledger()

    def ingest(
        self,
        events: list[SourceEvent] | list[dict],
        *,
        now: float | None = None,
    ) -> MergeResult:
        started = perf_counter()
        timestamp = utc_now() if now is None else float(now)
        received_count = len(events)
        duplicate_count = 0
        batch_observation_keys: set[tuple[str, str]] = set()

        with self._lock:
            for raw_event in events:
                event = (
                    raw_event
                    if isinstance(raw_event, SourceEvent)
                    else SourceEvent.from_dict(raw_event)
                )
                observation_key = (event.source_id, event.observation_key)
                is_duplicate = (
                    observation_key in batch_observation_keys
                    or observation_key in self._observation_canonical
                )
                batch_observation_keys.add(observation_key)
                if is_duplicate:
                    duplicate_count += 1

                canonical_key = self._observation_canonical.get(observation_key)
                if canonical_key is None:
                    row = self.ledger.get_observation(*observation_key)
                    if row is not None:
                        canonical_key = str(row["canonical_key"])
                        self._observation_canonical[observation_key] = canonical_key

                if canonical_key is not None:
                    cluster = self._clusters.setdefault(canonical_key, [])
                    self._replace_observation(cluster, event)
                    self.ledger.record_observation(event, canonical_key, timestamp)
                    continue

                matching_keys = self._matching_clusters(event)
                if matching_keys:
                    canonical_key = matching_keys[0]
                    for obsolete_key in matching_keys[1:]:
                        self._clusters[canonical_key].extend(
                            self._clusters.pop(obsolete_key)
                        )
                        self.ledger.reassign_observations(obsolete_key, canonical_key)
                    self._clusters[canonical_key].append(event)
                else:
                    canonical_key = self._new_canonical_key(event)
                    self._clusters[canonical_key] = [event]

                self._observation_canonical[observation_key] = canonical_key
                self.ledger.record_observation(event, canonical_key, timestamp)
                self.ledger.add_alias(
                    "uuid",
                    event.event_uuid.strip().lower() if event.event_uuid else None,
                    canonical_key,
                )
                if event.external_id:
                    self.ledger.add_alias(
                        "source_external",
                        f"{event.source_id}:{event.external_id.strip()}",
                        canonical_key,
                    )

            merged_events = self.snapshot_locked()
            for merged_event in merged_events:
                self.ledger.upsert_event(merged_event)

            deleted = self.ledger.purge_expired(timestamp)
            for source_id, observation_key, canonical_key in deleted:
                self._observation_canonical.pop((source_id, observation_key), None)
                cluster = self._clusters.get(canonical_key)
                if cluster is not None:
                    cluster[:] = [
                        event
                        for event in cluster
                        if (event.source_id, event.observation_key)
                        != (source_id, observation_key)
                    ]
                    if not cluster:
                        self._clusters.pop(canonical_key, None)

            elapsed_ms = (perf_counter() - started) * 1000.0
            return MergeResult(
                events=merged_events,
                sources=[],
                received_count=received_count,
                duplicate_count=duplicate_count,
                elapsed_ms=elapsed_ms,
            )

    def snapshot(self) -> list[MergedEvent]:
        with self._lock:
            return self.snapshot_locked()

    def snapshot_locked(self) -> list[MergedEvent]:
        merged = [
            self.engine.build_merged_event(
                canonical_key=canonical_key,
                events=cluster,
            )
            for canonical_key, cluster in self._clusters.items()
            if cluster
        ]
        return sort_merged_events(merged)

    def close(self) -> None:
        with self._lock:
            self.ledger.close()

    def _rebuild_from_ledger(self) -> None:
        for row in self.ledger.load_observations():
            event = SourceEvent.from_dict(json.loads(str(row["payload_json"])))
            canonical_key = str(row["canonical_key"])
            self._clusters.setdefault(canonical_key, []).append(event)
            self._observation_canonical[
                (event.source_id, event.observation_key)
            ] = canonical_key

    def _matching_clusters(self, event: SourceEvent) -> list[str]:
        return [
            canonical_key
            for canonical_key, cluster in self._clusters.items()
            if cluster and self.engine.clusterer.matches_any(cluster, event)
        ]

    @staticmethod
    def _replace_observation(cluster: list[SourceEvent], event: SourceEvent) -> None:
        observation_key = (event.source_id, event.observation_key)
        for index, current in enumerate(cluster):
            if (current.source_id, current.observation_key) == observation_key:
                cluster[index] = merge_observations(current, event)
                return
        cluster.append(event)

    @staticmethod
    def _new_canonical_key(event: SourceEvent) -> str:
        if event.event_uuid and event.event_uuid.strip():
            return f"uuid:{event.event_uuid.strip().lower()}"
        return f"content:{event.content_hash}"
