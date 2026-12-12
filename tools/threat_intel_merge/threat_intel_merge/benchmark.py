from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from pathlib import Path

from .merger import MergeEngine
from .models import Indicator, SourceEvent

DEFAULT_SOURCES = ("feed-alpha", "feed-beta", "feed-gamma", "feed-delta")


def generate_dataset(
    *,
    event_count: int = 5000,
    copies_per_campaign: int = 8,
    sources: tuple[str, ...] = DEFAULT_SOURCES,
    start_timestamp: float = 1_797_000_000.0,
) -> list[SourceEvent]:
    campaigns = max(1, (event_count + copies_per_campaign - 1) // copies_per_campaign)
    events: list[SourceEvent] = []
    for campaign in range(campaigns):
        domain = f"campaign-{campaign:05d}.example.net"
        artifact = hashlib.sha256(f"threat-campaign-{campaign}".encode()).hexdigest()
        for copy in range(copies_per_campaign):
            source_id = sources[copy % len(sources)]
            report_index = copy // len(sources)
            confidence = 0.55 + ((campaign + copy) % 4) * 0.1
            events.append(
                SourceEvent(
                    source_id=source_id,
                    title=f"Campaign {campaign:05d} phishing report {copy}",
                    observed_at=start_timestamp + campaign * 60.0 + copy,
                    event_type="phishing",
                    confidence=min(0.95, confidence),
                    threat_level_id=1 + (campaign % 4),
                    source_reliability=0.85 + (copy % 3) * 0.05,
                    external_id=(
                        f"{source_id}-camp-{campaign:05d}-report-{report_index}"
                    ),
                    indicators=(
                        Indicator("domain", domain),
                        Indicator("sha256", artifact),
                        Indicator("url", f"https://{domain}/login"),
                    ),
                )
            )
    return events[:event_count]


def percentile(values: list[float], percent: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * percent / 100.0
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def run_benchmark(
    *,
    event_count: int = 5000,
    rounds: int = 5,
    max_ms: float = 1000.0,
) -> dict:
    events = generate_dataset(event_count=event_count)
    engine = MergeEngine()
    durations: list[float] = []
    merged_counts: list[int] = []
    for _ in range(rounds):
        result = engine.merge(events)
        durations.append(result.elapsed_ms)
        merged_counts.append(result.event_count)

    evidence = {
        "event_count": len(events),
        "rounds": rounds,
        "merge_duration_ms": {
            "p50": round(percentile(durations, 50), 3),
            "p95": round(percentile(durations, 95), 3),
            "max": round(max(durations), 3),
        },
        "threshold_max_ms": max_ms,
        "all_rounds_within_threshold": all(duration <= max_ms for duration in durations),
        "merged_event_count_each_round": merged_counts,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }
    return evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure merge latency")
    parser.add_argument("--events", type=int, default=5000)
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--max-ms", type=float, default=1000.0)
    parser.add_argument("--out", type=str, default="")
    args = parser.parse_args(argv)

    evidence = run_benchmark(
        event_count=args.events,
        rounds=args.rounds,
        max_ms=args.max_ms,
    )
    rendered = json.dumps(evidence, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        output_path = Path(args.out)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered + "\n", encoding="utf-8")
    return 0 if evidence["all_rounds_within_threshold"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
