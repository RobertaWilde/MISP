#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"
export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
PYTHON_BIN="${PYTHON:-python3}"

echo "[1/5] Byte-compiling package and tests"
"${PYTHON_BIN}" -m compileall -q threat_intel_merge tests

echo "[2/5] Running unit, concurrency, seven-day and degradation tests"
"${PYTHON_BIN}" -m unittest discover -s tests -v

echo "[3/5] Running 7-day / 168-hour uniqueness drill"
"${PYTHON_BIN}" -m threat_intel_merge.acceptance --out evidence/acceptance.json

echo "[4/5] Running latency benchmark (5000 events, 10 rounds)"
"${PYTHON_BIN}" -m threat_intel_merge.benchmark \
  --events "${BENCH_EVENTS:-5000}" \
  --rounds "${BENCH_ROUNDS:-10}" \
  --max-ms "${BENCH_MAX_MS:-1000}" \
  --out evidence/benchmark.json

echo "[5/5] Running JSON CLI smoke test"
"${PYTHON_BIN}" -m threat_intel_merge.cli merge \
  examples/multi_source_events.json > evidence/example-merge.json

echo "ALL_THREAT_INTEL_MERGE_CHECKS_OK"
