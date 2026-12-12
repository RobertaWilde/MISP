"""Multi-source threat intelligence merging with deterministic identity."""

from .confidence import fuse_evidence
from .misp_adapter import event_from_misp, load_misp_payload
from .merger import MergeEngine, merge_events
from .models import (
    EvidenceGroup,
    Indicator,
    MergeResult,
    MergedEvent,
    SourceEvent,
    SourceHealth,
)
from .priority import PRIORITY_TIERS, priority_for, sort_merged_events
from .service import ThreadSafeMergeService
from .sources import SourceSpec, collect_sources, merge_sources

__version__ = "1.0.0"

__all__ = [
    "EvidenceGroup",
    "Indicator",
    "event_from_misp",
    "MergeEngine",
    "MergeResult",
    "MergedEvent",
    "PRIORITY_TIERS",
    "SourceEvent",
    "SourceHealth",
    "SourceSpec",
    "ThreadSafeMergeService",
    "collect_sources",
    "fuse_evidence",
    "load_misp_payload",
    "merge_events",
    "merge_sources",
    "priority_for",
    "sort_merged_events",
]
