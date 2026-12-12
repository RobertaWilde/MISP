from __future__ import annotations

import math
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from threat_intel_merge.acceptance import START_TIMESTAMP, incident_batch
from threat_intel_merge.models import Indicator, SourceEvent
from threat_intel_merge.service import ThreadSafeMergeService

SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


class SevenDayLedgerTests(unittest.TestCase):
    def test_168_hourly_batches_keep_one_canonical_event_and_survive_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            ledger_path = Path(temporary_directory) / "threat-intel.sqlite"
            service = ThreadSafeMergeService(str(ledger_path))

            for iteration in range(7 * 24):
                result = service.ingest(
                    incident_batch(iteration),
                    now=START_TIMESTAMP + iteration * 3600.0,
                )
                self.assertEqual(result.event_count, 1)

            snapshot = service.snapshot()
            self.assertEqual(len(snapshot), 1)
            event = snapshot[0]
            self.assertEqual(service.ledger.observation_count(), 3)
            self.assertEqual(service.ledger.event_count(), 1)
            canonical_key = event.canonical_key
            self.assertEqual(event.independent_source_count, 3)
            service.close()

            reopened = ThreadSafeMergeService(str(ledger_path))
            try:
                reopened_snapshot = reopened.snapshot()
                self.assertEqual(len(reopened_snapshot), 1)
                self.assertEqual(reopened_snapshot[0].canonical_key, canonical_key)
                self.assertEqual(reopened.ledger.observation_count(), 3)
                self.assertEqual(reopened.ledger.event_count(), 1)
            finally:
                reopened.close()


class ConcurrencyTests(unittest.TestCase):
    def test_distinct_concurrent_sources_merge_without_lost_updates(self) -> None:
        service = ThreadSafeMergeService(":memory:")
        worker_count = 24
        barrier = Barrier(worker_count)

        def ingest_from_source(index: int):
            barrier.wait(timeout=10)
            event = SourceEvent(
                source_id=f"source-{index:02d}",
                title="Concurrent same incident",
                observed_at=START_TIMESTAMP,
                event_type="phishing",
                confidence=0.80,
                threat_level_id=1,
                external_id=f"external-{index:02d}",
                indicators=(
                    Indicator("sha256", SHA256),
                    Indicator("domain", "concurrent.example.net"),
                ),
            )
            return service.ingest([event])

        try:
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                futures = [
                    executor.submit(ingest_from_source, index)
                    for index in range(worker_count)
                ]
                results = [future.result(timeout=15) for future in futures]

            snapshot = service.snapshot()
            self.assertEqual(len(snapshot), 1)
            event = snapshot[0]
            self.assertEqual(event.observation_count, worker_count)
            self.assertEqual(event.independent_source_count, worker_count)
            self.assertEqual(len(event.source_ids), worker_count)
            expected_confidence = 1.0 - 0.20**worker_count
            self.assertTrue(
                math.isclose(
                    event.confidence,
                    expected_confidence,
                    rel_tol=1e-12,
                    abs_tol=1e-12,
                )
            )
            self.assertTrue(all(result.event_count == 1 for result in results))
        finally:
            service.close()

    def test_concurrent_identical_redelivery_creates_one_observation(self) -> None:
        service = ThreadSafeMergeService(":memory:")
        worker_count = 32
        barrier = Barrier(worker_count)
        event = SourceEvent(
            source_id="same-source",
            title="Same redelivered event",
            observed_at=START_TIMESTAMP,
            event_type="phishing",
            confidence=0.9,
            threat_level_id=1,
            external_id="same-external",
            indicators=(Indicator("sha256", SHA256),),
        )

        def redeliver():
            barrier.wait(timeout=10)
            return service.ingest([event])

        try:
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                futures = [executor.submit(redeliver) for _ in range(worker_count)]
                for future in futures:
                    future.result(timeout=15)

            self.assertEqual(len(service.snapshot()), 1)
            self.assertEqual(service.ledger.observation_count(), 1)
            self.assertEqual(service.snapshot()[0].observation_count, 1)
        finally:
            service.close()


if __name__ == "__main__":
    unittest.main()
