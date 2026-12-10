#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/artifacts/confidence-decay-checks"
mkdir -p "$OUT"

cd "$ROOT"

echo "[1/4] Python syntax compilation"
python3 -m compileall -q confidence_decay.py intelligence_confidence tests/test_intelligence_confidence_decay.py
python3 -c "import confidence_decay; assert confidence_decay.ConfidenceDecayEngine"
echo "COMPILE_OK"

echo "[2/4] Unit, adversarial-input, cache and 1000-thread tests"
python3 -m unittest tests.test_intelligence_confidence_decay -v 2>&1 | tee "$OUT/unittest.log"

echo "[3/4] Performance gate and 1000-thread stability benchmark"
python3 -m intelligence_confidence.benchmark --check --concurrency-check 2>&1 | tee "$OUT/benchmark.log"

echo "[4/4] CLI and alert-hook example"
SOURCES='{"official-feed":0.95,"conservative-source":0.9,"src-a":0.9,"src-b":0.9}'
python3 -m intelligence_confidence.cli \
  --input examples/intelligence_confidence/sample_iocs.json \
  --now 2026-12-10T00:00:00Z \
  --sources-json "$SOURCES" \
  --pretty > "$OUT/cli-sample.json"
python3 examples/intelligence_confidence/alert_hook_example.py > "$OUT/alert-hook-example.json"
python3 - <<'PY'
import json
from pathlib import Path
out = Path("artifacts/confidence-decay-checks")
cli = json.loads((out / "cli-sample.json").read_text(encoding="utf-8"))
by_ioc = {item["ioc_key"]: item for item in cli["results"]}
assert by_ioc["203.0.113.20"]["confidence"] > 0.8
assert by_ioc["old-c2.example"]["confidence"] == 0.0
assert by_ioc["untimed-domain.example"]["time_state"] == "missing_time"
assert by_ioc["conflicting-phish.example"]["conflict"] is True
assert by_ioc["future-timestamp.example"]["rejection_code"] == "future_timestamp"
assert by_ioc["negative-validity.example"]["rejection_code"] == "invalid_validity_period"
assert by_ioc["forged-source.example"]["rejection_code"] == "forged_source"
decisions = json.loads((out / "alert-hook-example.json").read_text(encoding="utf-8"))
routes = {item["ioc"]: item["route"] for item in decisions}
assert routes["203.0.113.20"] == "create_alert"
assert routes["old-c2.example"] == "suppress_noise"
assert routes["forged-source.example"] == "reject_and_record"
print("SAMPLE_ASSERTIONS_OK")
PY

echo "VERIFY_OK: $OUT"
