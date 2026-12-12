from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .ledger import WEEK_SECONDS
from .models import Indicator, SourceEvent
from .service import ThreadSafeMergeService
from .sources import SourceSpec, merge_sources

SHANGHAI = timezone(timedelta(hours=8))
START_TIMESTAMP = datetime(2026, 12, 5, 0, 0, 0, tzinfo=SHANGHAI).timestamp()
INCIDENT_DOMAIN = "phantom-c2.example.net"
INCIDENT_HASH = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def incident_batch(iteration: int) -> list[SourceEvent]:
    current = START_TIMESTAMP + iteration * 3600.0
    shared_indicators = (
        Indicator("domain", INCIDENT_DOMAIN),
        Indicator("sha256", INCIDENT_HASH),
        Indicator("cve", "CVE-2026-4242"),
    )
    alpha = SourceEvent(
        source_id="feed-alpha",
        title="Finance phishing kit uses phantom C2",
        observed_at=current,
        event_type="phishing",
        confidence=0.88,
        threat_level_id=1,
        source_reliability=0.95,
        external_id="alpha-inc-4242",
        indicators=shared_indicators,
    )
    beta = SourceEvent(
        source_id="feed-beta",
        title="Banking credential phishing campaign INC-4242",
        observed_at=current + 60.0,
        event_type="phishing",
        confidence=0.74,
        threat_level_id=2,
        source_reliability=0.90,
        external_id="BETA/INC-4242",
        indicators=shared_indicators + (
            Indicator("url", f"https://{INCIDENT_DOMAIN}/panel"),
        ),
    )
    gamma = SourceEvent(
        source_id="feed-gamma",
        title="Phishing infrastructure cluster report",
        observed_at=current + 120.0,
        event_type="phishing-campaign",
        confidence=0.62,
        threat_level_id=1,
        source_reliability=0.85,
        external_id="gamma-4242",
        indicators=shared_indicators,
    )
    return [alpha, alpha, beta, gamma]


def degradation_demo() -> dict:
    healthy = SourceEvent(
        source_id="healthy-feed",
        title="Degradation drill incident",
        observed_at=START_TIMESTAMP,
        event_type="malware",
        confidence=0.80,
        threat_level_id=1,
        external_id="healthy-inc-1",
        indicators=(
            Indicator("sha256", INCIDENT_HASH),
            Indicator("domain", "degrade-demo.example.net"),
        ),
    )

    def unavailable_source():
        raise ConnectionError("source connection refused")

    result = merge_sources(
        [
            SourceSpec(
                source_id="healthy-feed",
                fetch=lambda: [healthy],
                reliability=0.90,
            ),
            SourceSpec(
                source_id="broken-feed",
                fetch=unavailable_source,
                timeout_seconds=0.20,
            ),
        ]
    )
    event = result.events[0] if result.events else None
    return {
        "event_count": result.event_count,
        "degraded_sources": result.degraded_sources,
        "source_health": [source.to_dict() for source in result.sources],
        "confidence": event.confidence if event else None,
        "priority": event.priority if event else None,
    }


def run_seven_day_drill() -> dict:
    service = ThreadSafeMergeService(
        ":memory:",
        retention_seconds=WEEK_SECONDS,
    )
    event_counts: list[int] = []
    canonical_keys: set[str] = set()
    try:
        for iteration in range(7 * 24):
            result = service.ingest(
                incident_batch(iteration),
                now=START_TIMESTAMP + iteration * 3600.0,
            )
            event_counts.append(result.event_count)
            canonical_keys.update(event.canonical_key for event in result.events)

        final_event = service.snapshot()[0]
        evidence = {
            "duration_days": 7,
            "hourly_iterations": 7 * 24,
            "records_submitted": 7 * 24 * 4,
            "max_event_count_per_merge": max(event_counts),
            "final_canonical_event_count": len(service.snapshot()),
            "canonical_keys": sorted(canonical_keys),
            "ledger_observation_count": service.ledger.observation_count(),
            "ledger_event_count": service.ledger.event_count(),
            "final_confidence": final_event.confidence,
            "final_priority": final_event.priority,
            "independent_source_count": final_event.independent_source_count,
            "degradation_demo": degradation_demo(),
        }
    finally:
        service.close()

    if evidence["max_event_count_per_merge"] != 1:
        raise AssertionError("seven-day drill produced more than one event")
    if evidence["final_canonical_event_count"] != 1:
        raise AssertionError("seven-day drill did not retain one canonical event")
    if evidence["ledger_observation_count"] != 3:
        raise AssertionError("source observations were repeatedly counted")
    if evidence["degradation_demo"]["degraded_sources"] != ["broken-feed"]:
        raise AssertionError("source degradation was not isolated")
    return evidence


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run seven-day uniqueness drill")
    parser.add_argument("--out", type=str, default="")
    args = parser.parse_args(argv)
    evidence = run_seven_day_drill()
    rendered = json.dumps(evidence, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        output_path = Path(args.out)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
