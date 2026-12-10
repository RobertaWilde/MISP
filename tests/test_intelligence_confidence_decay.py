from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from intelligence_confidence.decay import (  # noqa: E402
    ConfidenceDecayEngine,
    DecayConfig,
    SourceTrust,
)

NOW = datetime(2026, 12, 10, 0, 0, 0, tzinfo=timezone.utc).timestamp()
DAY = 86_400.0


def make_engine(**config_overrides: object) -> ConfidenceDecayEngine:
    config = DecayConfig(**config_overrides)  # type: ignore[arg-type]
    sources = {
        "official-feed": SourceTrust(trust=0.95),
        "high-trust": SourceTrust(trust=0.9),
        "conservative-source": SourceTrust(trust=0.9),
        "src-a": SourceTrust(trust=0.9),
        "src-b": SourceTrust(trust=0.9),
        "spoofed": SourceTrust(trust=0.2),
    }
    return ConfidenceDecayEngine(config=config, sources=sources)


class FourIntelligenceClassesTests(unittest.TestCase):
    def test_new_ioc_retains_high_confidence(self) -> None:
        engine = make_engine()
        result = engine.evaluate(
            {
                "ioc": "203.0.113.10",
                "confidence": 0.95,
                "source": "official-feed",
                "observed_at": NOW - 3_600,
                "lifetime_days": 365,
            },
            now=NOW,
        )
        expected = 0.95 * 0.95 * (1.0 - 3_600 / (365 * DAY))
        self.assertTrue(result.accepted)
        self.assertAlmostEqual(result.confidence, expected, places=10)
        self.assertGreater(result.confidence, 0.8)
        self.assertTrue(result.alert)
        self.assertEqual(result.action, "alert")
        self.assertEqual(result.time_state, "new")

    def test_three_year_old_ioc_does_not_keep_highest_priority(self) -> None:
        engine = make_engine()
        result = engine.evaluate(
            {
                "ioc": "old-three-years.example",
                "confidence": 1.0,
                "source": "official-feed",
                "observed_at": NOW - 1095 * DAY,
                "lifetime_days": 365,
            },
            now=NOW,
        )
        self.assertTrue(result.accepted)
        self.assertEqual(result.confidence, 0.0)
        self.assertFalse(result.alert)
        self.assertEqual(result.action, "suppress")
        self.assertIn(result.time_state, {"old", "expired"})
        self.assertLess(result.confidence, DecayConfig().alert_threshold)

    def test_decay_is_monotonic_for_age(self) -> None:
        engine = make_engine(cache_time_resolution_seconds=0.0)
        scores = []
        for age_days in (0.0, 30.0, 180.0, 365.0, 400.0):
            result = engine.evaluate(
                {
                    "ioc": f"age-{age_days}.example",
                    "confidence": 1.0,
                    "source": "high-trust",
                    "observed_at": NOW - age_days * DAY,
                    "lifetime_days": 365,
                },
                now=NOW,
            )
            scores.append(result.confidence)
        for earlier, later in zip(scores, scores[1:]):
            self.assertGreaterEqual(earlier, later)
        self.assertEqual(scores[-1], 0.0)

    def test_missing_time_uses_same_decay_formula_conservatively(self) -> None:
        engine = make_engine()
        result = engine.evaluate(
            {
                "ioc": "missing-time.example",
                "confidence": 1.0,
                "source": "conservative-source",
                "lifetime_days": 365,
            },
            now=NOW,
        )
        expected_age = DecayConfig().missing_time_age_days * DAY
        expected = 0.9 * (1.0 - expected_age / (365 * DAY))
        self.assertTrue(result.accepted)
        self.assertEqual(result.time_state, "missing_time")
        self.assertEqual(result.assumed_age_seconds, expected_age)
        self.assertAlmostEqual(result.confidence, expected, places=10)
        self.assertLess(result.confidence, DecayConfig().alert_threshold)
        self.assertFalse(result.alert)
        self.assertIn("missing_timestamp_uses_conservative_age", result.warnings)

    def test_missing_time_is_stable_across_engines(self) -> None:
        record = {
            "ioc": "stable-missing.example",
            "confidence": "88%",
            "source": "high-trust",
        }
        first = make_engine().evaluate(record, now=NOW)
        second = make_engine().evaluate(record, now=NOW)
        self.assertEqual(first.to_dict(), second.to_dict())

    def test_maps_existing_misp_decaying_model_parameters(self) -> None:
        config = DecayConfig.from_misp_parameters(
            {"lifetime": 30, "decay_speed": 0.5, "threshold": 30}
        )
        self.assertEqual(config.lifetime_days, 30.0)
        self.assertEqual(config.decay_speed, 0.5)
        self.assertEqual(config.alert_threshold, 0.3)
        engine = ConfidenceDecayEngine(config=config, sources={"official-feed": SourceTrust(1.0)})
        fresh = engine.evaluate(
            {"ioc": "misp-fresh.example", "confidence": 80, "source": "official-feed", "observed_at": NOW},
            now=NOW,
        )
        aged = engine.evaluate(
            {"ioc": "misp-aged.example", "confidence": 80, "source": "official-feed", "observed_at": NOW - 31 * DAY},
            now=NOW,
        )
        self.assertAlmostEqual(fresh.confidence, 0.8, places=10)
        self.assertEqual(aged.confidence, 0.0)

    def test_conflicting_verdicts_are_aggregated_deterministically(self) -> None:
        engine = make_engine()
        payload = {
            "ioc": "conflict.example",
            "reports": [
                {
                    "confidence": 0.95,
                    "source": "src-a",
                    "verdict": "malicious",
                    "observed_at": NOW - 3_600,
                    "lifetime_days": 365,
                },
                {
                    "confidence": 0.95,
                    "source": "src-b",
                    "verdict": "false_positive",
                    "observed_at": NOW - 3_600,
                    "lifetime_days": 365,
                },
            ],
        }
        result = engine.evaluate(payload, now=NOW)
        self.assertTrue(result.accepted)
        self.assertTrue(result.conflict)
        self.assertEqual(result.report_count, 2)
        self.assertEqual(result.accepted_report_count, 2)
        self.assertEqual(result.confidence, 0.0)
        self.assertFalse(result.alert)
        self.assertEqual(result.action, "suppress")

    def test_conflict_majority_is_penalized_below_alert_threshold(self) -> None:
        engine = make_engine()
        reports = []
        for index in range(3):
            reports.append(
                {
                    "confidence": 0.95,
                    "source": "src-a",
                    "verdict": "malicious",
                    "observed_at": NOW - 3_600,
                    "lifetime_days": 365,
                }
            )
        reports.append(
            {
                "confidence": 0.95,
                "source": "src-b",
                "verdict": "false_positive",
                "observed_at": NOW - 3_600,
                "lifetime_days": 365,
            }
        )
        result = engine.evaluate_ioc("majority-conflict.example", reports, now=NOW)
        self.assertTrue(result.conflict)
        self.assertLess(result.confidence, DecayConfig().alert_threshold)
        self.assertEqual(result.action, "suppress")


class MalformedAndAdversarialInputTests(unittest.TestCase):
    def test_future_timestamp_is_rejected_observably(self) -> None:
        engine = make_engine()
        result = engine.evaluate(
            {"ioc": "future.example", "confidence": 1, "source": "official-feed", "observed_at": NOW + 3_600},
            now=NOW,
        )
        self.assertFalse(result.accepted)
        self.assertEqual(result.rejection_code, "future_timestamp")
        self.assertEqual(result.confidence, 0.0)
        self.assertEqual(result.action, "reject")
        self.assertTrue(engine.rejection_log())
        self.assertIn("future_timestamp", [event.code for event in engine.rejection_log()])

    def test_future_timestamp_within_configured_skew_is_clamped(self) -> None:
        engine = make_engine(future_tolerance_seconds=3_600, cache_time_resolution_seconds=0.0)
        result = engine.evaluate(
            {"ioc": "skew.example", "confidence": 1, "source": "official-feed", "observed_at": NOW + 600},
            now=NOW,
        )
        self.assertTrue(result.accepted)
        self.assertEqual(result.age_seconds, 0.0)
        self.assertIn("future_timestamp_within_tolerance_clamped", result.warnings)

    def test_negative_validity_period_is_rejected(self) -> None:
        engine = make_engine()
        for field, value in (("validity_days", -1), ("ttl_seconds", -10), ("validity_period", "-2d")):
            with self.subTest(field=field):
                result = engine.evaluate(
                    {"ioc": f"negative-{field}.example", "source": "official-feed", field: value},
                    now=NOW,
                )
                self.assertFalse(result.accepted)
                self.assertEqual(result.rejection_code, "invalid_validity_period")

    def test_expiry_before_observation_is_rejected(self) -> None:
        engine = make_engine()
        result = engine.evaluate(
            {
                "ioc": "bad-expiry.example",
                "source": "official-feed",
                "observed_at": NOW - 10_000,
                "expires_at": NOW - 12_000,
            },
            now=NOW,
        )
        self.assertEqual(result.rejection_code, "invalid_validity_period")
        self.assertFalse(result.accepted)

    def test_forged_source_flag_is_rejected(self) -> None:
        engine = ConfidenceDecayEngine(
            config=DecayConfig(require_registered_sources=True),
            sources={"official-feed": SourceTrust(0.95)},
        )
        result = engine.evaluate(
            {
                "ioc": "forged.example",
                "source": "forged-feed",
                "source_verified": False,
                "confidence": 1,
            },
            now=NOW,
        )
        self.assertEqual(result.rejection_code, "forged_source")
        self.assertFalse(result.accepted)

    def test_unregistered_source_in_strict_mode_is_rejected(self) -> None:
        engine = ConfidenceDecayEngine(
            config=DecayConfig(require_registered_sources=True),
            sources={"official-feed": SourceTrust(0.95)},
        )
        result = engine.evaluate({"ioc": "unknown-source.example", "source": "mystery-feed"}, now=NOW)
        self.assertEqual(result.rejection_code, "unknown_source")

    def test_source_verifier_failure_and_exception_are_contained(self) -> None:
        rejected_engine = ConfidenceDecayEngine(
            sources={"official-feed": SourceTrust(0.9)},
            source_verifier=lambda record: record.get("source") != "fake-source",
        )
        rejected = rejected_engine.evaluate({"ioc": "fake.example", "source": "fake-source"}, now=NOW)
        self.assertEqual(rejected.rejection_code, "forged_source")

        broken_engine = ConfidenceDecayEngine(source_verifier=lambda record: (_ for _ in ()).throw(RuntimeError("boom")))
        broken = broken_engine.evaluate({"ioc": "verifier-broken.example", "source": "official-feed"}, now=NOW)
        self.assertEqual(broken.rejection_code, "source_verifier_error")
        self.assertFalse(broken.accepted)

    def test_self_reported_source_trust_cannot_elevate_registry_trust(self) -> None:
        engine = make_engine()
        result = engine.evaluate(
            {
                "ioc": "trust-spoof.example",
                "source": "spoofed",
                "source_trust": 1.0,
                "confidence": 1.0,
                "observed_at": NOW - 60,
            },
            now=NOW,
        )
        self.assertTrue(result.accepted)
        self.assertEqual(result.source_trust, 0.2)
        self.assertLess(result.confidence, 0.21)
        self.assertIn("self_reported_source_trust_ignored", result.warnings)

    def test_malformed_timestamp_and_missing_ioc_are_observable(self) -> None:
        engine = make_engine()
        bad_time = engine.evaluate(
            {"ioc": "bad-time.example", "observed_at": "not-a-timestamp"}, now=NOW
        )
        self.assertEqual(bad_time.rejection_code, "invalid_timestamp")
        missing_ioc = engine.evaluate({"confidence": 1}, now=NOW)
        self.assertEqual(missing_ioc.rejection_code, "missing_ioc")
        weird = engine.evaluate(object(), now=NOW)
        self.assertFalse(weird.accepted)
        self.assertEqual(weird.rejection_code, "invalid_intel")


class BoundedCacheTests(unittest.TestCase):
    def test_cache_has_hard_entry_cap(self) -> None:
        engine = make_engine(cache_max_entries=8, cache_time_resolution_seconds=0.0)
        for index in range(30):
            result = engine.evaluate(
                {
                    "ioc": f"unique-cache-{index}.example",
                    "confidence": 0.9,
                    "source": "official-feed",
                    "observed_at": NOW,
                },
                now=NOW,
            )
            self.assertTrue(result.accepted)
            self.assertLessEqual(engine.cache_size(), 8)
        self.assertEqual(engine.cache_size(), 8)
        self.assertGreaterEqual(engine.stats()["cache"]["evictions"], 22)

    def test_identical_evaluation_uses_cache(self) -> None:
        engine = make_engine(cache_max_entries=16)
        record = {"ioc": "cached.example", "confidence": 0.9, "source": "official-feed", "observed_at": NOW}
        first = engine.evaluate(record, now=NOW)
        second = engine.evaluate(record, now=NOW)
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertGreaterEqual(engine.stats()["cache"]["hits"], 1)

    def test_cache_can_be_disabled_and_invalid_cap_rejected(self) -> None:
        engine = make_engine(cache_max_entries=0)
        result = engine.evaluate({"ioc": "no-cache.example", "source": "official-feed"}, now=NOW)
        self.assertTrue(result.accepted)
        self.assertEqual(engine.cache_size(), 0)
        with self.assertRaises(Exception):
            DecayConfig(cache_max_entries=-1)


class ConcurrencyTests(unittest.TestCase):
    def test_1000_concurrent_evaluations_have_no_race_or_drift(self) -> None:
        engine = make_engine(cache_max_entries=256)
        key_count = 40
        records = [
            {
                "ioc": f"concurrent-{index % key_count}.example",
                "confidence": 0.92,
                "source": f"src-{index % 2}" if index % 2 else "official-feed",
                "observed_at": NOW - 3_600 * (index % 24),
                "lifetime_days": 365,
            }
            for index in range(key_count)
        ]
        thread_count = 1000
        barrier = threading.Barrier(thread_count)
        results: list[object] = [None] * thread_count
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def worker(index: int) -> None:
            try:
                barrier.wait(timeout=10)
                results[index] = engine.evaluate(records[index % key_count], now=NOW)
            except BaseException as exc:  # noqa: BLE001
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        self.assertEqual(errors, [])
        self.assertTrue(all(thread.is_alive() is False for thread in threads))
        by_key: dict[str, object] = {}
        for result in results:
            self.assertIsNotNone(result)
            current = result
            previous = by_key.get(current.ioc_key)
            if previous is None:
                by_key[current.ioc_key] = current
            else:
                self.assertEqual(current.confidence, previous.confidence)
                self.assertEqual(current.action, previous.action)
                self.assertEqual(current.alert, previous.alert)

        reference = make_engine(cache_max_entries=256)
        for record in records:
            expected = reference.evaluate(record, now=NOW)
            actual = by_key[record["ioc"]]
            self.assertEqual(actual.confidence, expected.confidence)
            self.assertEqual(actual.to_dict(), expected.to_dict())
        self.assertLessEqual(engine.cache_size(), 256)

    def test_concurrent_unique_keys_never_exceed_cache_cap(self) -> None:
        engine = make_engine(cache_max_entries=64, cache_time_resolution_seconds=0.0)
        thread_count = 1000
        barrier = threading.Barrier(thread_count)
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def worker(index: int) -> None:
            try:
                barrier.wait(timeout=10)
                engine.evaluate(
                    {
                        "ioc": f"race-cap-{index}.example",
                        "confidence": 0.8,
                        "source": "official-feed",
                        "observed_at": NOW,
                    },
                    now=NOW,
                )
            except BaseException as exc:  # noqa: BLE001
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(index,)) for index in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertLessEqual(engine.cache_size(), 64)
        self.assertGreater(engine.stats()["cache"]["evictions"], 0)


class CliTests(unittest.TestCase):
    def test_cli_processes_mixed_batch_and_rejections(self) -> None:
        payload = [
            {
                "ioc": "cli-new.example",
                "confidence": 0.95,
                "source": "official-feed",
                "observed_at": NOW - 3_600,
            },
            {
                "ioc": "cli-old.example",
                "confidence": 1.0,
                "source": "official-feed",
                "observed_at": NOW - 1095 * DAY,
                "lifetime_days": 365,
            },
            {"ioc": "cli-future.example", "observed_at": NOW + 100},
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump(payload, handle)
            input_path = handle.name
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "intelligence_confidence.cli",
                    "--input",
                    input_path,
                    "--now",
                    str(NOW),
                    "--sources-json",
                    json.dumps({"official-feed": 0.95}),
                    "--pretty",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            output = json.loads(proc.stdout)
            self.assertEqual(output["count"], 3)
            by_ioc = {result["ioc_key"]: result for result in output["results"]}
            self.assertGreater(by_ioc["cli-new.example"]["confidence"], 0.8)
            self.assertEqual(by_ioc["cli-old.example"]["confidence"], 0.0)
            self.assertEqual(by_ioc["cli-future.example"]["rejection_code"], "future_timestamp")
            self.assertIn("cache", output["stats"])
        finally:
            Path(input_path).unlink(missing_ok=True)

    def test_cli_fail_on_rejection_returns_observable_exit_code(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump([{"ioc": "bad.example", "validity_days": -1}], handle)
            input_path = handle.name
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "intelligence_confidence.cli",
                    "--input",
                    input_path,
                    "--fail-on-rejection",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 3)
            output = json.loads(proc.stdout)
            self.assertEqual(output["rejected_count"], 1)
        finally:
            Path(input_path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
