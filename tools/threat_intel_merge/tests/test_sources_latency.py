from __future__ import annotations

import time
import unittest

from threat_intel_merge.benchmark import generate_dataset, run_benchmark
from threat_intel_merge.merger import MergeEngine
from threat_intel_merge.models import Indicator, SourceEvent
from threat_intel_merge.sources import SourceSpec, merge_sources


class SourceDegradationTests(unittest.TestCase):
    def test_failing_source_is_isolated_and_healthy_source_still_merges(self) -> None:
        healthy_event = SourceEvent(
            source_id="healthy",
            title="Healthy source incident",
            observed_at=1_797_000_000.0,
            confidence=0.80,
            threat_level_id=1,
            external_id="healthy-1",
            indicators=(Indicator("sha256", "a" * 64),),
        )

        def failing_fetch():
            raise ConnectionError("connection refused")

        result = merge_sources(
            [
                SourceSpec("healthy", lambda: [healthy_event], reliability=0.90),
                SourceSpec("broken", failing_fetch, timeout_seconds=0.2),
            ]
        )

        self.assertEqual(result.event_count, 1)
        self.assertEqual(result.degraded_sources, ["broken"])
        broken_health = next(source for source in result.sources if source.source_id == "broken")
        self.assertFalse(broken_health.available)
        self.assertIn("ConnectionError", broken_health.error or "")
        self.assertIn("degraded sources", result.warnings[0])
        self.assertAlmostEqual(result.events[0].confidence, 0.72, places=12)

    def test_slow_source_times_out_without_blocking_merge(self) -> None:
        def slow_fetch():
            time.sleep(0.25)
            return []

        started = time.perf_counter()
        result = merge_sources(
            [SourceSpec("slow", slow_fetch, timeout_seconds=0.05)]
        )
        elapsed = time.perf_counter() - started

        self.assertEqual(result.event_count, 0)
        self.assertEqual(result.degraded_sources, ["slow"])
        self.assertLess(elapsed, 0.5)
        self.assertIn("SourceTimeout", result.sources[0].error or "")


class LatencyTests(unittest.TestCase):
    def test_merge_1000_events_stays_under_one_second(self) -> None:
        events = generate_dataset(event_count=1000, copies_per_campaign=8)
        result = MergeEngine().merge(events)
        self.assertLess(result.elapsed_ms, 1000.0)
        self.assertGreater(result.event_count, 0)

    def test_benchmark_evidence_reports_threshold_pass(self) -> None:
        evidence = run_benchmark(event_count=200, rounds=2, max_ms=1000.0)
        self.assertEqual(evidence["event_count"], 200)
        self.assertTrue(evidence["all_rounds_within_threshold"])
        self.assertLessEqual(evidence["merge_duration_ms"]["max"], 1000.0)


if __name__ == "__main__":
    unittest.main()
