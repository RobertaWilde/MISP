# Verification Record

All checks are offline and use only the Python standard library.

## One-Command Check

```bash
cd tools/threat_intel_merge
bash run_checks.sh
```

Expected final line:

```text
ALL_THREAT_INTEL_MERGE_CHECKS_OK
```

## Covered Acceptance Criteria

- `19` `unittest` cases pass.
- Repeated source records and republished provenance groups collapse to one
  canonical event with noisy-OR confidence fusion.
- 24 concurrent distinct sources and 32 concurrent identical redeliveries
  complete without lost updates or duplicate observations.
- 168 hourly batches over seven days retain one canonical event and three
  source observations; the SQLite ledger survives reopen.
- A raising source and a timing-out source are marked degraded while healthy
  sources still merge.
- A 5,000-event / 10-round merge benchmark stays below 1,000 ms per measured
  round.
- The JSON CLI and MISP adapter smoke paths produce one canonical event.

## Generated Evidence

- `evidence/acceptance.json`: seven-day drill and source-degradation result.
- `evidence/benchmark.json`: latency percentiles and threshold verdict.
- `evidence/example-merge.json`: CLI output for the checked sample.
