from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cached_property
from typing import Any, Iterable


def utc_now() -> float:
    return datetime.now(timezone.utc).timestamp()


def unit_interval(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number between 0 and 1")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError(f"{name} must be a finite value in [0, 1]")
    return number


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.type, str) or not self.type.strip():
            raise ValueError("indicator type is required")
        if not isinstance(self.value, str) or not self.value.strip():
            raise ValueError("indicator value is required")

    @cached_property
    def fingerprint(self) -> str:
        from .normalization import indicator_fingerprint

        return indicator_fingerprint(self.type, self.value)

    def to_dict(self) -> dict[str, str]:
        return {"type": self.type, "value": self.value}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Indicator":
        return cls(type=str(data["type"]), value=str(data["value"]))


@dataclass(frozen=True)
class SourceEvent:
    source_id: str
    title: str
    observed_at: float = field(default_factory=utc_now)
    event_type: str = "unknown"
    confidence: float = 0.5
    threat_level_id: int = 4
    source_reliability: float = 1.0
    external_id: str | None = None
    event_uuid: str | None = None
    provenance_group: str | None = None
    indicators: tuple[Indicator, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise ValueError("source_id is required")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("title is required")
        if isinstance(self.observed_at, bool) or not isinstance(
            self.observed_at, (int, float)
        ):
            raise ValueError("observed_at must be a Unix timestamp")
        if not math.isfinite(float(self.observed_at)):
            raise ValueError("observed_at must be finite")
        if isinstance(self.threat_level_id, bool) or not isinstance(
            self.threat_level_id, int
        ):
            raise ValueError("threat_level_id must be an integer")
        if not 1 <= self.threat_level_id <= 4:
            raise ValueError("threat_level_id must be in [1, 2, 3, 4]")

        object.__setattr__(self, "confidence", unit_interval(self.confidence, "confidence"))
        object.__setattr__(
            self,
            "source_reliability",
            unit_interval(self.source_reliability, "source_reliability"),
        )

        normalized_indicators: list[Indicator] = []
        for indicator in self.indicators:
            if isinstance(indicator, Indicator):
                normalized_indicators.append(indicator)
            elif isinstance(indicator, dict):
                normalized_indicators.append(Indicator.from_dict(indicator))
            elif isinstance(indicator, (tuple, list)) and len(indicator) == 2:
                normalized_indicators.append(Indicator(str(indicator[0]), str(indicator[1])))
            else:
                raise ValueError("indicators must be Indicator objects or [type, value]")
        object.__setattr__(self, "indicators", tuple(normalized_indicators))

    @cached_property
    def content_hash(self) -> str:
        from .normalization import event_content_hash

        return event_content_hash(self.title, self.event_type, self.indicators)

    @cached_property
    def fingerprint_set(self) -> set[str]:
        from .normalization import indicator_fingerprints

        return indicator_fingerprints(self.indicators)

    @property
    def observation_key(self) -> str:
        if self.external_id is not None and str(self.external_id).strip():
            return f"external:{str(self.external_id).strip()}"
        if self.event_uuid:
            return f"uuid:{self.event_uuid.strip().lower()}"
        return f"content:{self.content_hash}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "title": self.title,
            "observed_at": float(self.observed_at),
            "event_type": self.event_type,
            "confidence": self.confidence,
            "threat_level_id": self.threat_level_id,
            "source_reliability": self.source_reliability,
            "external_id": self.external_id,
            "event_uuid": self.event_uuid,
            "provenance_group": self.provenance_group,
            "indicators": [indicator.to_dict() for indicator in self.indicators],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SourceEvent":
        return cls(**data)


@dataclass(frozen=True)
class EvidenceGroup:
    group_id: str
    source_ids: tuple[str, ...]
    observation_count: int
    calibrated_confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "source_ids": list(self.source_ids),
            "observation_count": self.observation_count,
            "calibrated_confidence": self.calibrated_confidence,
        }


@dataclass(frozen=True)
class MergedEvent:
    canonical_key: str
    title: str
    event_type: str
    threat_level_id: int
    confidence: float
    priority: str
    priority_score: float
    independent_source_count: int
    observation_count: int
    duplicate_count: int
    source_ids: tuple[str, ...]
    evidence_groups: tuple[EvidenceGroup, ...]
    indicators: tuple[Indicator, ...]
    first_seen: float
    last_seen: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_key": self.canonical_key,
            "title": self.title,
            "event_type": self.event_type,
            "threat_level_id": self.threat_level_id,
            "confidence": self.confidence,
            "priority": self.priority,
            "priority_score": self.priority_score,
            "independent_source_count": self.independent_source_count,
            "observation_count": self.observation_count,
            "duplicate_count": self.duplicate_count,
            "source_ids": list(self.source_ids),
            "evidence_groups": [group.to_dict() for group in self.evidence_groups],
            "indicators": [indicator.to_dict() for indicator in self.indicators],
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass(frozen=True)
class SourceHealth:
    source_id: str
    available: bool
    fetched_count: int
    elapsed_ms: float
    error: str | None = None

    @property
    def degraded(self) -> bool:
        return not self.available

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "available": self.available,
            "fetched_count": self.fetched_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "error": self.error,
            "degraded": self.degraded,
        }


@dataclass
class MergeResult:
    events: list[MergedEvent]
    sources: list[SourceHealth]
    received_count: int
    duplicate_count: int
    elapsed_ms: float
    warnings: list[str] = field(default_factory=list)

    @property
    def degraded_sources(self) -> list[str]:
        return [source.source_id for source in self.sources if source.degraded]

    @property
    def event_count(self) -> int:
        return len(self.events)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_count": self.event_count,
            "received_count": self.received_count,
            "duplicate_count": self.duplicate_count,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "degraded_sources": self.degraded_sources,
            "warnings": self.warnings,
            "sources": [source.to_dict() for source in self.sources],
            "events": [event.to_dict() for event in self.events],
        }


def ensure_events(events: Iterable[SourceEvent]) -> list[SourceEvent]:
    return [event if isinstance(event, SourceEvent) else SourceEvent.from_dict(event)
            for event in events]
