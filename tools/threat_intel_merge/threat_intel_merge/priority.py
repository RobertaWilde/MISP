from __future__ import annotations

from .models import MergedEvent

PRIORITY_TIERS = ("P1", "P2", "P3", "P4")
SEVERITY_WEIGHT = {
    1: 1.00,
    2: 0.78,
    3: 0.52,
    4: 0.25,
}


def priority_for(threat_level_id: int, confidence: float) -> tuple[str, float]:
    severity = SEVERITY_WEIGHT.get(int(threat_level_id), SEVERITY_WEIGHT[4])
    score = min(1.0, max(0.0, confidence * severity))

    if score >= 0.80 or (threat_level_id == 1 and confidence >= 0.90):
        tier = "P1"
    elif score >= 0.55 or (threat_level_id in (1, 2) and confidence >= 0.70):
        tier = "P2"
    elif score >= 0.25 or (threat_level_id <= 3 and confidence >= 0.45):
        tier = "P3"
    else:
        tier = "P4"
    return tier, round(score, 6)


def sort_merged_events(events: list[MergedEvent]) -> list[MergedEvent]:
    return sorted(
        events,
        key=lambda event: (
            PRIORITY_TIERS.index(event.priority),
            -event.priority_score,
            -event.last_seen,
            event.canonical_key,
        ),
    )
