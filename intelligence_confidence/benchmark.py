"""Deterministic performance and concurrency checks for the confidence component."""

from __future__ import annotations

import argparse
import random
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Sequence

from .decay import SECONDS_PER_DAY, ConfidenceDecayEngine, DecayConfig, decay_factor

OVERHEAD_LIMIT = 1.05


def legacy_polynomial_factor(ratio: float, decay_speed: float) -> float:
    """Direct Python port of app/Model/DecayingModelsFormulas/Polynomial.php."""
    if ratio < 0.0:
        return 1.0
    return max(0.0, 1.0 - ratio ** (1.0 / decay_speed))


def _core_cases(count: int) -> list[tuple[float, float]]:
    rng = random.Random(76689)
    speeds = (0.3, 0.5, 1.0, 2.3)
    return [
        (rng.random() * 3.0, speeds[i % len(speeds)])
        for i in range(count)
    ]


def _run_core(cases: Sequence[tuple[float, float]], implementation: str) -> float:
    total = 0.0
    if implementation == "legacy":
        for ratio, speed in cases:
            total += legacy_polynomial_factor(ratio, speed)
    else:
        for ratio, speed in cases:
            total += decay_factor(ratio, speed)
    return total


def measure_core(calls: int, rounds: int) -> dict[str, float]:
    cases = _core_cases(calls)
    _run_core(cases, "legacy")
    _run_core(cases, "new")
    legacy_samples: list[float] = []
    new_samples: list[float] = []
    for _ in range(rounds):
        started = time.perf_counter()
        _run_core(cases, "legacy")
        legacy_samples.append(time.perf_counter() - started)
        started = time.perf_counter()
        _run_core(cases, "new")
        new_samples.append(time.perf_counter() - started)
    legacy_median = statistics.median(legacy_samples)
    new_median = statistics.median(new_samples)
    return {
        "calls": float(calls),
        "rounds": float(rounds),
        "legacy_seconds_median": legacy_median,
        "component_seconds_median": new_median,
        "ratio": new_median / legacy_median,
        "legacy_ns_per_call": legacy_median * 1_000_000_000.0 / calls,
        "component_ns_per_call": new_median * 1_000_000_000.0 / calls,
    }


def make_pipeline_records(count: int, now: float) -> list[dict[str, Any]]:
    rng = random.Random(76689)
    age_days = (0.01, 1.0, 30.0, 180.0, 365.0, 1095.0, None)
    records: list[dict[str, Any]] = []
    for index in range(count):
        age = age_days[index % len(age_days)]
        record: dict[str, Any] = {
            "ioc": f"10.{index // 65536}.{(index // 256) % 256}.{index % 256}",
            "confidence": round(0.35 + rng.random() * 0.65, 3),
            "source": f"feed-{index % 16}",
            "lifetime_days": 365.0,
        }
        if age is not None:
            record["observed_at"] = now - age * SECONDS_PER_DAY
        records.append(record)
    return records


class LegacyPipelineEvaluator:
    """Smallest direct implementation of the old polynomial alert scoring path."""

    def __init__(self, lifetime_days: float = 365.0, decay_speed: float = 1.0) -> None:
        self.lifetime_seconds = lifetime_days * SECONDS_PER_DAY
        self.decay_speed = decay_speed

    def evaluate(self, record: Mapping[str, Any], now: float) -> float:
        timestamp = record.get("observed_at", record.get("timestamp"))
        if timestamp is None:
            elapsed = 180.0 * SECONDS_PER_DAY
        else:
            elapsed = max(0.0, now - float(timestamp))
        base = float(record.get("confidence", 1.0))
        if base > 1.0:
            base /= 100.0
        ratio = elapsed / self.lifetime_seconds
        return max(0.0, base * legacy_polynomial_factor(ratio, self.decay_speed))


def measure_pipeline(record_count: int, rounds: int) -> dict[str, float]:
    now = 1_796_875_200.0
    records = make_pipeline_records(record_count, now)
    sources = {f"feed-{index}": 0.5 + index * 0.03 for index in range(16)}
    legacy = LegacyPipelineEvaluator()

    def run_legacy() -> int:
        total = 0.0
        for record in records:
            total += legacy.evaluate(record, now)
        return int(total * 1_000_000.0)

    def run_component() -> int:
        engine = ConfidenceDecayEngine(
            DecayConfig(cache_max_entries=4096, cache_time_resolution_seconds=0.0),
            sources=sources,
        )
        total = 0.0
        for record in records:
            total += engine.evaluate(record, now=now).confidence
        return int(total * 1_000_000.0)

    run_legacy()
    run_component()
    legacy_samples: list[float] = []
    component_samples: list[float] = []
    for _ in range(rounds):
        started = time.perf_counter()
        run_legacy()
        legacy_samples.append(time.perf_counter() - started)
        started = time.perf_counter()
        run_component()
        component_samples.append(time.perf_counter() - started)
    legacy_median = statistics.median(legacy_samples)
    component_median = statistics.median(component_samples)
    return {
        "records": float(record_count),
        "rounds": float(rounds),
        "legacy_seconds_median": legacy_median,
        "component_seconds_median": component_median,
        "pipeline_ratio": component_median / legacy_median,
        "legacy_throughput_per_second": record_count / legacy_median,
        "component_throughput_per_second": record_count / component_median,
    }


def run_concurrency_check(threads: int = 1000, distinct_keys: int = 200) -> dict[str, Any]:
    now = 1_796_875_200.0
    engine = ConfidenceDecayEngine(
        DecayConfig(cache_max_entries=512, cache_time_resolution_seconds=1.0),
        sources={f"feed-{index}": 0.9 for index in range(16)},
    )
    barrier = threading.Barrier(threads)
    results: list[Any] = [None] * threads
    errors: list[BaseException] = []
    error_lock = threading.Lock()

    def worker(index: int) -> None:
        try:
            key_index = index % distinct_keys
            record = {
                "ioc": f"concurrency-{key_index}.example",
                "confidence": 0.92,
                "source": f"feed-{key_index % 16}",
                "observed_at": now - 3_600.0 * (key_index % 24),
                "lifetime_days": 365.0,
            }
            barrier.wait()
            results[index] = engine.evaluate(record, now=now)
        except BaseException as exc:  # noqa: BLE001 - benchmark must report worker failures
            with error_lock:
                errors.append(exc)

    started = time.perf_counter()
    with ThreadPoolExecutor(max_workers=threads) as executor:
        list(executor.map(worker, range(threads)))
    elapsed = time.perf_counter() - started

    if errors:
        raise AssertionError(f"Concurrency workers failed: {errors[:3]}")
    by_key: dict[str, Any] = {}
    for result in results:
        expected = by_key.setdefault(result.ioc_key, result)
        if result.confidence != expected.confidence or result.action != expected.action or result.alert != expected.alert:
            raise AssertionError(f"Unstable concurrent result for {result.ioc_key}")
    expected_engine = ConfidenceDecayEngine(
        DecayConfig(cache_max_entries=512),
        sources={f"feed-{index}": 0.9 for index in range(16)},
    )
    for key_index in range(distinct_keys):
        record = {
            "ioc": f"concurrency-{key_index}.example",
            "confidence": 0.92,
            "source": f"feed-{key_index % 16}",
            "observed_at": now - 3_600.0 * (key_index % 24),
            "lifetime_days": 365.0,
        }
        expected = expected_engine.evaluate(record, now=now)
        actual = by_key[f"concurrency-{key_index}.example"]
        if actual.confidence != expected.confidence:
            raise AssertionError("Concurrent result differs from sequential reference")
    cache_stats = engine.stats()["cache"]
    if cache_stats["entries"] > cache_stats["max_entries"]:
        raise AssertionError("Cache exceeded hard upper bound")
    return {
        "threads": threads,
        "distinct_keys": distinct_keys,
        "elapsed_seconds": elapsed,
        "cache_entries": cache_stats["entries"],
        "cache_max_entries": cache_stats["max_entries"],
        "cache_evictions": cache_stats["evictions"],
        "stable": True,
    }


def format_report(core: dict[str, float], pipeline: dict[str, float], concurrency: dict[str, Any] | None) -> str:
    lines = [
        "Intelligence confidence decay benchmark",
        f"CORE_RATIO={core['ratio']:.6f} (limit {OVERHEAD_LIMIT:.2f})",
        f"CORE_LEGACY_NS_PER_CALL={core['legacy_ns_per_call']:.3f}",
        f"CORE_COMPONENT_NS_PER_CALL={core['component_ns_per_call']:.3f}",
        f"CORE_GATE={'PASS' if core['ratio'] <= OVERHEAD_LIMIT else 'FAIL'}",
        f"PIPELINE_RATIO={pipeline['pipeline_ratio']:.6f} (observability-only full-wrapper comparison)",
        f"PIPELINE_LEGACY_THROUGHPUT={pipeline['legacy_throughput_per_second']:.1f}/s",
        f"PIPELINE_COMPONENT_THROUGHPUT={pipeline['component_throughput_per_second']:.1f}/s",
    ]
    if concurrency is not None:
        lines.extend([
            f"CONCURRENCY_THREADS={concurrency['threads']}",
            f"CONCURRENCY_ELAPSED_SECONDS={concurrency['elapsed_seconds']:.3f}",
            f"CACHE_ENTRIES={concurrency['cache_entries']}/{concurrency['cache_max_entries']}",
            f"CONCURRENCY_STABILITY=PASS",
        ])
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark intelligence confidence decay.")
    parser.add_argument("--core-calls", type=int, default=1_000_000)
    parser.add_argument("--records", type=int, default=20_000)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--check", action="store_true", help="Fail when the core overhead gate exceeds 1.05.")
    parser.add_argument("--concurrency-check", action="store_true")
    args = parser.parse_args(argv)
    if args.quick:
        args.core_calls = min(args.core_calls, 100_000)
        args.records = min(args.records, 2_000)
        args.rounds = min(args.rounds, 3)
    core = measure_core(args.core_calls, args.rounds)
    pipeline = measure_pipeline(args.records, args.rounds)
    concurrency = run_concurrency_check() if args.concurrency_check else None
    report = format_report(core, pipeline, concurrency)
    print(report)
    if args.check and core["ratio"] > OVERHEAD_LIMIT:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
