#!/usr/bin/env python3
"""Minimal alert-pipeline hook using the confidence decay component."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intelligence_confidence import ConfidenceDecayEngine, DecayConfig, SourceTrust


def route_result(result) -> str:
    if not result.accepted:
        return "reject_and_record"
    if result.conflict and result.alert:
        return "analyst_review"
    if result.alert:
        return "create_alert"
    return "suppress_noise"


def main() -> int:
    sample_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("sample_iocs.json")
    payload = json.loads(sample_path.read_text(encoding="utf-8"))
    records = payload if isinstance(payload, list) else [payload]
    engine = ConfidenceDecayEngine(
        DecayConfig(lifetime_days=365.0, alert_threshold=0.5, cache_max_entries=4096),
        sources={
            "official-feed": SourceTrust(trust=0.95),
            "conservative-source": SourceTrust(trust=0.9),
            "src-a": SourceTrust(trust=0.9),
            "src-b": SourceTrust(trust=0.9),
        },
    )
    batch = engine.evaluate_many(records, now="2026-12-10T00:00:00Z")
    decisions = [
        {
            "ioc": result.ioc_key,
            "confidence": result.confidence,
            "alert_level": result.alert_level,
            "conflict": result.conflict,
            "route": route_result(result),
            "rejection_code": result.rejection_code,
        }
        for result in batch.results
    ]
    print(json.dumps(decisions, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
