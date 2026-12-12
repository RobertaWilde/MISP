from __future__ import annotations

import unittest

from threat_intel_merge import merge_events
from threat_intel_merge.misp_adapter import event_from_misp, load_misp_payload

SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
UUID = "11111111-2222-3333-4444-555555555555"


class MispAdapterTests(unittest.TestCase):
    def test_misp_event_shapes_convert_and_merge_by_uuid(self) -> None:
        first_payload = {
            "Event": {
                "id": "101",
                "uuid": UUID,
                "info": "MISP phishing event from instance A",
                "date": "2026-12-05",
                "threat_level_id": "1",
                "Attribute": [
                    {"type": "domain", "value": "phantom-c2.example.net"},
                    {"type": "sha256", "value": SHA256},
                ],
            }
        }
        second_payload = {
            "Event": {
                "id": "202",
                "uuid": UUID,
                "info": "MISP phishing event from instance B",
                "timestamp": "1797100060",
                "threat_level_id": "2",
                "Attribute": [
                    {"type": "domain", "value": "phantom-c2.example.net"},
                    {"type": "sha256", "value": SHA256},
                ],
            }
        }

        first = event_from_misp(
            first_payload,
            source_id="misp-instance-a",
            confidence=0.80,
        )
        second = event_from_misp(
            second_payload,
            source_id="misp-instance-b",
            confidence=0.60,
        )

        self.assertEqual(first.observed_at, 1796428800.0)
        self.assertEqual(second.observed_at, 1797100060.0)
        self.assertEqual(first.threat_level_id, 1)
        self.assertEqual({indicator.type for indicator in first.indicators}, {"domain", "sha256"})

        result = merge_events([first, second])
        self.assertEqual(result.event_count, 1)
        event = result.events[0]
        self.assertEqual(event.canonical_key, f"uuid:{UUID}")
        self.assertEqual(event.independent_source_count, 2)
        self.assertAlmostEqual(event.confidence, 0.92, places=12)
        self.assertEqual(event.threat_level_id, 1)

    def test_load_supports_event_list_wrapper(self) -> None:
        payload = {
            "Event": [
                {
                    "id": "1",
                    "uuid": UUID,
                    "info": "One",
                    "date": "2026-12-05",
                    "Attribute": [],
                }
            ]
        }
        events = load_misp_payload(payload, source_id="export-feed", confidence=0.5)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_uuid, UUID)
        self.assertEqual(events[0].source_id, "export-feed")


if __name__ == "__main__":
    unittest.main()
