from __future__ import annotations

from time import perf_counter
from dataclasses import replace

from .confidence import fuse_evidence
from .identity import IdentityCluster, IdentityClusterer
from .models import (
    MergeResult,
    MergedEvent,
    SourceEvent,
    SourceHealth,
)
from .priority import priority_for, sort_merged_events


def merge_observations(existing: SourceEvent, incoming: SourceEvent) -> SourceEvent:
    """Merge two records carrying the same source observation identity."""
    base = incoming if incoming.observed_at >= existing.observed_at else existing
    indicator_by_fingerprint: dict[str, object] = {}
    for indicator in (*existing.indicators, *incoming.indicators):
        indicator_by_fingerprint.setdefault(indicator.fingerprint, indicator)
    indicators = tuple(
        indicator_by_fingerprint[fingerprint]
        for fingerprint in sorted(indicator_by_fingerprint)
    )
    return replace(
        base,
        title=base.title or incoming.title or existing.title,
        event_type=base.event_type or incoming.event_type or existing.event_type,
        confidence=max(existing.confidence, incoming.confidence),
        threat_level_id=min(existing.threat_level_id, incoming.threat_level_id),
        source_reliability=max(existing.source_reliability, incoming.source_reliability),
        indicators=indicators,
    )


def collapse_observations(
    events: list[SourceEvent],
) -> tuple[list[SourceEvent], int]:
    collapsed: dict[tuple[str, str], SourceEvent] = {}
    duplicate_count = 0
    for event in events:
        key = (event.source_id, event.observation_key)
        if key in collapsed:
            collapsed[key] = merge_observations(collapsed[key], event)
            duplicate_count += 1
        else:
            collapsed[key] = event
    return list(collapsed.values()), duplicate_count


class MergeEngine:
    def __init__(self, clusterer: IdentityClusterer | None = None) -> None:
        self.clusterer = clusterer or IdentityClusterer()

    def merge(
        self,
        events: list[SourceEvent],
        *,
        source_health: list[SourceHealth] | None = None,
    ) -> MergeResult:
        started = perf_counter()
        received_count = len(events)
        clusters = self.clusterer.cluster(list(events))
        merged_events = [self.build_cluster(cluster) for cluster in clusters]
        merged_events = sort_merged_events(merged_events)
        elapsed_ms = (perf_counter() - started) * 1000.0

        health = list(source_health or [])
        warnings: list[str] = []
        degraded = [source.source_id for source in health if source.degraded]
        if degraded:
            warnings.append(
                "degraded sources excluded from fusion: " + ", ".join(degraded)
            )

        duplicate_count = sum(event.duplicate_count for event in merged_events)
        return MergeResult(
            events=merged_events,
            sources=health,
            received_count=received_count,
            duplicate_count=duplicate_count,
            elapsed_ms=elapsed_ms,
            warnings=warnings,
        )

    def build_cluster(self, cluster: IdentityCluster) -> MergedEvent:
        observations, duplicate_count = collapse_observations(cluster.events)
        canonical_key = self.canonical_key(cluster.events)
        return self.build_merged_event(
            canonical_key=canonical_key,
            events=observations,
            duplicate_count=duplicate_count,
        )

    def build_merged_event(
        self,
        canonical_key: str,
        events: list[SourceEvent],
        *,
        duplicate_count: int = 0,
    ) -> MergedEvent:
        if not events:
            raise ValueError("cannot merge an empty event cluster")

        anchor = IdentityClusterer.choose_anchor(events)
        indicator_by_fingerprint: dict[str, object] = {}
        for event in events:
            for indicator in event.indicators:
                indicator_by_fingerprint.setdefault(indicator.fingerprint, indicator)
        indicators = tuple(
            indicator_by_fingerprint[fingerprint]
            for fingerprint in sorted(indicator_by_fingerprint)
        )

        confidence, evidence_groups = fuse_evidence(events)
        priority, priority_score = priority_for(
            min(event.threat_level_id for event in events),
            confidence,
        )
        source_ids = tuple(sorted({event.source_id for event in events}))

        return MergedEvent(
            canonical_key=canonical_key,
            title=anchor.title,
            event_type=self._dominant_event_type(events),
            threat_level_id=min(event.threat_level_id for event in events),
            confidence=confidence,
            priority=priority,
            priority_score=priority_score,
            independent_source_count=len(evidence_groups),
            observation_count=len(events),
            duplicate_count=duplicate_count,
            source_ids=source_ids,
            evidence_groups=evidence_groups,
            indicators=indicators,
            first_seen=min(event.observed_at for event in events),
            last_seen=max(event.observed_at for event in events),
        )

    @staticmethod
    def canonical_key(events: list[SourceEvent]) -> str:
        uuid_values = sorted(
            {
                event.event_uuid.strip().lower()
                for event in events
                if event.event_uuid and event.event_uuid.strip()
            }
        )
        if uuid_values:
            return f"uuid:{uuid_values[0]}"
        anchor = IdentityClusterer.choose_anchor(events)
        return f"content:{anchor.content_hash}"

    @staticmethod
    def _dominant_event_type(events: list[SourceEvent]) -> str:
        counts: dict[str, int] = {}
        for event in events:
            event_type = event.event_type or "unknown"
            counts[event_type] = counts.get(event_type, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def merge_events(
    events: list[SourceEvent],
    *,
    source_health: list[SourceHealth] | None = None,
) -> MergeResult:
    return MergeEngine().merge(events, source_health=source_health)
