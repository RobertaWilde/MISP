from __future__ import annotations

from .models import EvidenceGroup, SourceEvent


def calibrated_weight(event: SourceEvent) -> float:
    return min(1.0, max(0.0, float(event.confidence) * float(event.source_reliability)))


def fuse_evidence(events: list[SourceEvent]) -> tuple[float, tuple[EvidenceGroup, ...]]:
    """Fuse independent provenance groups without counting repeats.

    Repeated delivery from one source and republished copies in one
    provenance group are not independent evidence. Each group contributes
    its strongest calibrated observation; independent groups are combined
    with a noisy-OR rule so corroboration raises confidence monotonically.
    """
    grouped: dict[str, dict[str, object]] = {}
    for event in events:
        group_id = event.provenance_group or f"source:{event.source_id}"
        group = grouped.setdefault(
            group_id,
            {"source_ids": set(), "count": 0, "weight": 0.0},
        )
        group["source_ids"].add(event.source_id)
        group["count"] = int(group["count"]) + 1
        group["weight"] = max(float(group["weight"]), calibrated_weight(event))

    if not grouped:
        return 0.0, ()

    groups = tuple(
        EvidenceGroup(
            group_id=group_id,
            source_ids=tuple(sorted(str(source_id) for source_id in group["source_ids"])),
            observation_count=int(group["count"]),
            calibrated_confidence=round(float(group["weight"]), 12),
        )
        for group_id, group in sorted(grouped.items())
    )

    if len(groups) == 1:
        fused = groups[0].calibrated_confidence
    else:
        unresolved = 1.0
        for group in groups:
            unresolved *= 1.0 - group.calibrated_confidence
        fused = 1.0 - unresolved

    return min(1.0, max(0.0, round(fused, 12))), groups
