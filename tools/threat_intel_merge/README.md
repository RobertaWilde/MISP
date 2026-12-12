# Multi-Source Threat Intelligence Merge

A dependency-free Python reference service for merging threat-intelligence
reports from multiple feeds into one canonical event with evidence-based
confidence and deterministic alert priority.

It is located under `tools/threat_intel_merge/` so it can be run and tested
inside the MISP checkout without PHP, CakePHP, a database server, or third-party
Python packages. The JSON input shape mirrors the fields used by MISP events and
attributes; `misp_adapter.py` can convert MISP-shaped exports directly.

## Acceptance Mapping

| Requirement | Implementation | Verification |
| --- | --- | --- |
| One event after multi-source merge; confidence correct | Deterministic aliases plus conservative identity clustering; per-source/provenance evidence fusion | `tests/test_core_merge.py` |
| Merge latency at most 1 second | Cached normalized fingerprints, inverted blocking, union-find, bounded candidate pairs | `tests/test_sources_latency.py`, `evidence/benchmark.json` |
| Source unavailable degrades safely | Daemon-thread fetch with exception and timeout isolation; healthy sources still merge | `tests/test_sources_latency.py`, `evidence/acceptance.json` |
| Concurrent merges have no race | `ThreadSafeMergeService` critical section plus SQLite ledger lock | `tests/test_service_concurrency_week.py` |
| No duplicate for one continuous week | SQLite observation ledger with 7-day retention; 168 hourly redelivery drill and reopen test | `tests/test_service_concurrency_week.py`, `evidence/acceptance.json` |

## Run All Checks

```bash
cd tools/threat_intel_merge
bash run_checks.sh
```

The script runs 17 `unittest` cases, the seven-day drill, a 5,000-event latency
benchmark, and a CLI smoke test. Generated evidence is written to:

- `evidence/acceptance.json`
- `evidence/benchmark.json`
- `evidence/example-merge.json`

The check enforces `--max-ms 1000`; recent container runs for 5,000 events and
10 rounds stayed below about `260 ms` maximum even while other tasks were using
the host. Absolute timings vary with load; `evidence/benchmark.json` records the
latest exact percentiles and the executable check fails if any measured round
exceeds 1,000 ms.

## CLI

```bash
cd tools/threat_intel_merge
PYTHONPATH=. python3 -m threat_intel_merge.cli merge \
  examples/multi_source_events.json

PYTHONPATH=. python3 -m threat_intel_merge.acceptance --out evidence/acceptance.json
PYTHONPATH=. python3 -m threat_intel_merge.benchmark \
  --events 5000 --rounds 10 --max-ms 1000
```

## Python API

```python
from threat_intel_merge import Indicator, SourceEvent, merge_events

events = [
    SourceEvent(
        source_id="feed-a",
        title="Phishing campaign",
        confidence=0.88,
        threat_level_id=1,
        external_id="feed-a-42",
        indicators=[Indicator("sha256", "<hash>"), Indicator("domain", "evil.example")],
    ),
    SourceEvent(
        source_id="feed-b",
        title="Same campaign from another feed",
        confidence=0.74,
        threat_level_id=2,
        external_id="feed-b-42",
        indicators=[Indicator("sha256", "<hash>"), Indicator("domain", "evil.example")],
    ),
]

result = merge_events(events)
assert result.event_count == 1
event = result.events[0]
print(event.canonical_key, event.confidence, event.priority)
```

For repeated ingestion across batches and restarts, use the durable service:

```python
from threat_intel_merge import ThreadSafeMergeService

service = ThreadSafeMergeService("threat-intel-ledger.sqlite")
result = service.ingest(events, now=1_797_100_000.0)
print(service.snapshot())
service.close()
```

For source collection with degradation:

```python
from threat_intel_merge import SourceSpec, merge_sources

result = merge_sources([
    SourceSpec("feed-a", lambda: fetch_feed_a(), reliability=0.95),
    SourceSpec("feed-b", lambda: fetch_feed_b(), timeout_seconds=1.0),
])
print(result.events, result.degraded_sources)
```

## Identity Rules

Records are clustered by `IdentityClusterer` using efficient blocking keys:

- Shared MISP UUID or stable source-local external ID.
- Strong artifacts: MD5/SHA family hashes and CVE identifiers.
- Multiple normalized indicators with sufficient Jaccard overlap and compatible
  event type.
- Near-identical normalized titles plus supporting indicators or type/time
  compatibility.

Normalization lowercases text, normalizes IPv4/IPv6/CIDR values, hash case,
CVE format, domains, and URL scheme/host/port/path/query ordering. A shared
generic IP or domain alone is deliberately insufficient to merge unrelated
campaigns.

## Confidence And Priority

Exact repeated deliveries from one `(source_id, observation_key)` are collapsed
before fusion. Records sharing a `provenance_group` are treated as one upstream
evidence group because republished feeds are not independent sources.

Each group contributes its strongest calibrated weight:

```text
weight = confidence * source_reliability
fused  = 1 - product(1 - weight_group)
```

This is a conservative noisy-OR fusion. Adding a distinct corroborating source
monotonically increases confidence; repeating the same source or republished
copy cannot dilute or multiply it.

Alert priority uses MISP's `threat_level_id` enum
(`1=High, 2=Medium, 3=Low, 4=Undefined`) and fused confidence:

```text
priority_score = confidence * severity_weight
severity_weight = {1: 1.00, 2: 0.78, 3: 0.52, 4: 0.25}
```

The deterministic tiers are `P1` through `P4`; output is sorted by tier, score,
latest observation time, and canonical key. Duplicate record counts never enter
the priority score.

## Durability And Concurrency

`ThreadSafeMergeService` serializes read-match-write updates with a reentrant
lock. `DedupLedger` stores observation payloads, canonical event summaries, and
aliases in SQLite with a busy timeout and its own lock. The default retention
is seven days; expired observations are purged and removed from active clusters.
The weekly test submits 168 hourly batches containing repeated source records
and verifies that exactly three source observations and one canonical event
remain, including after reopening the SQLite file.

## MISP Integration

The module is intentionally independent of CakePHP so the merge logic can be
tested in a minimal environment. In MISP, a feed importer or worker can export
normalized event JSON, invoke the CLI or Python API, and write the canonical
result back through the existing Event/Attribute models or a dedicated
reporting pipeline. The optional `misp_adapter` converts MISP event payloads to
`SourceEvent` records without changing MISP database schema.
