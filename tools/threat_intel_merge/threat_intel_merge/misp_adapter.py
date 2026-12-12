from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import Indicator, SourceEvent, utc_now


def _timestamp_from_misp_event(raw: dict[str, Any]) -> float:
    timestamp = raw.get("timestamp")
    if timestamp not in (None, ""):
        try:
            return float(timestamp)
        except (TypeError, ValueError):
            pass

    date_value = raw.get("date")
    if isinstance(date_value, str) and len(date_value) >= 10:
        try:
            return (
                datetime.strptime(date_value[:10], "%Y-%m-%d")
                .replace(tzinfo=timezone.utc)
                .timestamp()
            )
        except ValueError:
            pass
    return utc_now()


def event_from_misp(
    payload: dict[str, Any],
    *,
    source_id: str,
    confidence: float = 0.60,
    source_reliability: float = 1.0,
    provenance_group: str | None = None,
) -> SourceEvent:
    if isinstance(payload, dict) and isinstance(payload.get("Event"), dict):
        raw = payload["Event"]
    elif isinstance(payload, dict):
        raw = payload
    else:
        raise TypeError("MISP event payload must be a mapping")
    if not isinstance(raw, dict):
        raise TypeError("MISP Event payload must be a mapping")

    attributes = raw.get("Attribute") or raw.get("attributes") or []
    indicators: list[Indicator] = []
    for attribute in attributes:
        if not isinstance(attribute, dict):
            continue
        indicator_type = attribute.get("type")
        indicator_value = attribute.get("value")
        if not indicator_type or indicator_value is None:
            continue
        if isinstance(indicator_value, (dict, list)):
            continue
        indicators.append(Indicator(str(indicator_type), str(indicator_value)))

    try:
        threat_level_id = int(raw.get("threat_level_id", 4))
    except (TypeError, ValueError):
        threat_level_id = 4
    if not 1 <= threat_level_id <= 4:
        threat_level_id = 4

    event_id = raw.get("id")
    return SourceEvent(
        source_id=source_id,
        title=str(raw.get("info") or raw.get("uuid") or "MISP event"),
        observed_at=_timestamp_from_misp_event(raw),
        event_type=str(raw.get("event_type") or raw.get("category") or "unknown"),
        confidence=confidence,
        threat_level_id=threat_level_id,
        source_reliability=source_reliability,
        external_id=str(event_id) if event_id is not None else None,
        event_uuid=str(raw["uuid"]) if raw.get("uuid") else None,
        provenance_group=provenance_group,
        indicators=tuple(indicators),
    )


def load_misp_payload(payload: Any, *, source_id: str, **kwargs: Any) -> list[SourceEvent]:
    if isinstance(payload, list):
        candidates = payload
    elif isinstance(payload, dict) and isinstance(payload.get("Event"), list):
        candidates = payload["Event"]
    else:
        candidates = [payload]
    return [
        event_from_misp(candidate, source_id=source_id, **kwargs)
        for candidate in candidates
    ]


def load_misp_file(path: str | Path, *, source_id: str, **kwargs: Any) -> list[SourceEvent]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return load_misp_payload(payload, source_id=source_id, **kwargs)
