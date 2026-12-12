from __future__ import annotations

import math
import unittest
from datetime import datetime, timedelta, timezone

from threat_intel_merge.confidence import fuse_evidence
from threat_intel_merge.merger import MergeEngine, merge_events
from threat_intel_merge.models import Indicator, SourceEvent
from threat_intel_merge.normalization import (
    normalize_indicator_value,
    text_similarity,
)
from threat_intel_merge.priority import priority_for, sort_merged_events

SHANGHAI = timezone(timedelta(hours=8))
T0 = datetime(2026, 12, 5, 0, 0, tzinfo=SHANGHAI).timestamp()
SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def incident_event(
    source_id: str,
    external_id: str,
    *,
    confidence: float = 0.8,
    threat_level_id: int = 1,
    reliability: float = 1.0,
    provenance_group: str | None = None,
    title: str = "Same phishing incident",
    observed_at: float = T0,
    event_type: str = "phishing",
) -> SourceEvent:
    return SourceEvent(
        source_id=source_id,
        title=title,
        observed_at=observed_at,
        event_type=event_type,
        confidence=confidence,
        threat_level_id=threat_level_id,
        source_reliability=reliability,
        external_id=external_id,
        provenance_group=provenance_group,
        indicators=(
            Indicator("sha256", SHA256),
            Indicator("domain", "phantom-c2.example.net"),
        ),
    )


class NormalizationTests(unittest.TestCase):
    def test_values_are_canonicalized(self) -> None:
        self.assertEqual(
            normalize_indicator_value("Domain", "EXAMPLE.COM."),
            "example.com",
        )
        self.assertEqual(
            normalize_indicator_value("url", "HTTP://Example.COM:80/login?B=2&A=1"),
            "http://example.com/login?a=1&b=2",
        )
        self.assertEqual(
            normalize_indicator_value("cve", "cve_2026_4242"),
            "CVE-2026-4242",
        )
        self.assertEqual(
            normalize_indicator_value("sha256", SHA256.upper()),
            SHA256,
        )

    def test_title_similarity_is_deterministic(self) -> None:
        self.assertEqual(text_similarity("Phishing Campaign", "phishing campaign"), 1.0)
        similarity = text_similarity(
            "Finance phishing wave",
            "Finance phishing campaign",
        )
        self.assertGreater(similarity, 0.5)


class IdentityAndConfidenceTests(unittest.TestCase):
    def test_repeated_source_records_count_once_and_do_not_dilute(self) -> None:
        events = [incident_event("feed-a", "a-1", confidence=0.9) for _ in range(3)]
        events.append(incident_event("feed-b", "b-1", confidence=0.5))

        result = merge_events(events)

        self.assertEqual(result.event_count, 1)
        self.assertEqual(result.received_count, 4)
        self.assertEqual(result.duplicate_count, 2)
        event = result.events[0]
        self.assertEqual(event.observation_count, 2)
        self.assertEqual(event.duplicate_count, 2)
        self.assertEqual(event.independent_source_count, 2)
        self.assertEqual(event.source_ids, ("feed-a", "feed-b"))
        self.assertAlmostEqual(event.confidence, 0.95, places=12)

    def test_repackaged_sources_in_one_group_are_not_independent(self) -> None:
        events = [
            incident_event(
                "repost-a", "r-a", confidence=0.90, provenance_group="upstream-osint"
            ),
            incident_event(
                "repost-b", "r-b", confidence=0.80, provenance_group="upstream-osint"
            ),
            incident_event("independent-c", "c-1", confidence=0.70),
        ]

        event = merge_events(events).events[0]

        self.assertEqual(event.independent_source_count, 2)
        self.assertEqual(event.source_ids, ("independent-c", "repost-a", "repost-b"))
        self.assertAlmostEqual(event.confidence, 0.97, places=12)
        self.assertEqual(len(event.evidence_groups), 2)

    def test_explicit_uuid_merges_records_without_shared_indicators(self) -> None:
        left = SourceEvent(
            source_id="source-a",
            title="Event from A",
            observed_at=T0,
            event_uuid="11111111-2222-3333-4444-555555555555",
            confidence=0.7,
            external_id="a-local",
            indicators=(),
        )
        right = SourceEvent(
            source_id="source-b",
            title="Same MISP UUID from B",
            observed_at=T0 + 10,
            event_uuid="11111111-2222-3333-4444-555555555555",
            confidence=0.8,
            external_id="b-local",
            indicators=(Indicator("ip-dst", "203.0.113.9"),),
        )

        result = merge_events([left, right])

        self.assertEqual(result.event_count, 1)
        self.assertTrue(result.events[0].canonical_key.startswith("uuid:"))
        self.assertEqual(result.events[0].observation_count, 2)

    def test_shared_generic_indicator_does_not_merge_unrelated_events(self) -> None:
        shared_ip = Indicator("ip-dst", "198.51.100.10")
        phishing = SourceEvent(
            source_id="feed-a",
            title="Phishing login page",
            observed_at=T0,
            event_type="phishing",
            confidence=0.8,
            threat_level_id=1,
            external_id="phish-1",
            indicators=(shared_ip,),
        )
        ransomware = SourceEvent(
            source_id="feed-b",
            title="Ransomware C2 beacon",
            observed_at=T0 + 30 * 24 * 60 * 60,
            event_type="ransomware",
            confidence=0.7,
            threat_level_id=2,
            external_id="ransom-1",
            indicators=(shared_ip,),
        )

        result = merge_events([phishing, ransomware])

        self.assertEqual(result.event_count, 2)

    def test_fusion_is_monotonic_for_independent_sources(self) -> None:
        first = incident_event("a", "a", confidence=0.4)
        second = incident_event("b", "b", confidence=0.4)
        third = incident_event("c", "c", confidence=0.4)

        confidence_one, _ = fuse_evidence([first])
        confidence_two, _ = fuse_evidence([first, second])
        confidence_three, _ = fuse_evidence([first, second, third])

        self.assertLess(confidence_one, confidence_two)
        self.assertLess(confidence_two, confidence_three)
        self.assertLessEqual(confidence_three, 1.0)


class PriorityTests(unittest.TestCase):
    def test_priority_tiers_follow_severity_and_fused_confidence(self) -> None:
        self.assertEqual(priority_for(1, 0.95)[0], "P1")
        self.assertEqual(priority_for(1, 0.65)[0], "P2")
        self.assertEqual(priority_for(3, 0.50)[0], "P3")
        self.assertEqual(priority_for(4, 0.20)[0], "P4")

    def test_sorted_order_is_deterministic(self) -> None:
        high = merge_events(
            [incident_event("a", "a", confidence=0.95, threat_level_id=1)]
        ).events[0]
        low_event = SourceEvent(
            source_id="low",
            title="Low confidence unrelated report",
            observed_at=T0,
            event_type="unknown",
            confidence=0.15,
            threat_level_id=4,
            external_id="low-1",
            indicators=(Indicator("sha256", "a" * 64),),
        )
        low = merge_events([low_event]).events[0]

        ordered = sort_merged_events([low, high])
        self.assertEqual([event.priority for event in ordered], ["P1", "P4"])
        self.assertEqual(ordered[0].canonical_key, high.canonical_key)

    def test_engine_rejects_empty_cluster(self) -> None:
        with self.assertRaises(ValueError):
            MergeEngine().build_merged_event("empty", [])


if __name__ == "__main__":
    unittest.main()
