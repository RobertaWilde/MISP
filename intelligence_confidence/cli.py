"""Command-line JSON adapter for alert pipelines.

Examples:
    echo '{"ioc":"198.51.100.10","confidence":0.95,"source":"feed-a"}' \
        | python3 -m intelligence_confidence.cli --sources-json '{"feed-a":0.9}'

    python3 -m intelligence_confidence.cli --input iocs.json --pretty
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .decay import ConfidenceDecayEngine, DecayConfig, ConfigurationError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m intelligence_confidence.cli",
        description="Evaluate IOC confidence decay for an alert pipeline.",
    )
    parser.add_argument("input_positional", nargs="?", metavar="input", help="JSON file path; defaults to stdin.")
    parser.add_argument("--input", dest="input_option", help="JSON file path; alias for the positional input.")
    parser.add_argument("--now", help="Fixed evaluation time as epoch seconds or ISO-8601.")
    parser.add_argument("--lifetime-days", type=float, help="Default decay lifetime in days.")
    parser.add_argument("--decay-speed", type=float, help="Polynomial decay speed.")
    parser.add_argument("--alert-threshold", type=float, help="Confidence threshold for alerts.")
    parser.add_argument("--critical-threshold", type=float)
    parser.add_argument("--high-threshold", type=float)
    parser.add_argument("--medium-threshold", type=float)
    parser.add_argument("--missing-age-days", type=float, help="Conservative age for missing timestamps.")
    parser.add_argument("--conflict-penalty", type=float)
    parser.add_argument("--cache-max-entries", type=int, help="Hard LRU entry cap; 0 disables cache.")
    parser.add_argument("--cache-resolution-seconds", type=float)
    parser.add_argument("--default-source-trust", type=float)
    parser.add_argument("--strict-sources", action="store_true", help="Reject unregistered sources.")
    parser.add_argument("--sources-json", help='Source registry JSON, e.g. \'{"feed-a": 0.9}\'.')
    parser.add_argument("--sources-file", help="Source registry JSON file.")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    parser.add_argument("--fail-on-rejection", action="store_true", help="Exit 3 when any record is rejected.")
    return parser


def load_payload(path: str | None) -> Any:
    if path:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    return json.loads(sys.stdin.read())


def extract_records(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("records", "intelligence", "iocs", "items", "events"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        return [payload]
    raise ConfigurationError("Input JSON must be an object or an array of objects.")


def load_sources(args: argparse.Namespace) -> dict[str, Any] | None:
    raw: str | None = None
    if args.sources_file:
        raw = Path(args.sources_file).read_text(encoding="utf-8")
    elif args.sources_json:
        candidate = Path(args.sources_json)
        if candidate.is_file():
            raw = candidate.read_text(encoding="utf-8")
        else:
            raw = args.sources_json
    if raw is None:
        return None
    sources = json.loads(raw)
    if not isinstance(sources, dict):
        raise ConfigurationError("--sources-json must contain a JSON object.")
    return sources


def build_config(args: argparse.Namespace) -> DecayConfig:
    overrides: dict[str, Any] = {}
    mapping = {
        "lifetime_days": "lifetime_days",
        "decay_speed": "decay_speed",
        "alert_threshold": "alert_threshold",
        "critical_threshold": "critical_threshold",
        "high_threshold": "high_threshold",
        "medium_threshold": "medium_threshold",
        "missing_time_age_days": "missing_age_days",
        "conflict_penalty": "conflict_penalty",
        "cache_max_entries": "cache_max_entries",
        "cache_time_resolution_seconds": "cache_resolution_seconds",
        "default_source_trust": "default_source_trust",
    }
    for config_name, arg_name in mapping.items():
        value = getattr(args, arg_name)
        if value is not None:
            overrides[config_name] = value
    if args.strict_sources:
        overrides["require_registered_sources"] = True
    return DecayConfig(**overrides)


def run(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        input_path = args.input_option or args.input_positional
        payload = load_payload(input_path)
        records = extract_records(payload)
        config = build_config(args)
        sources = load_sources(args)
        engine = ConfidenceDecayEngine(config=config, sources=sources)
        batch = engine.evaluate_many(records, now=args.now)
        output = batch.to_dict()
        output["stats"] = engine.stats()
        output["rejection_events"] = [rejection.to_dict() for rejection in engine.rejection_log()]
        print(json.dumps(output, ensure_ascii=False, indent=2 if args.pretty else None, sort_keys=True))
        if args.fail_on_rejection and batch.rejected:
            return 3
        return 0
    except (OSError, json.JSONDecodeError, ConfigurationError, ValueError) as exc:
        print(
            json.dumps({"ok": False, "error_code": "cli_input_error", "error": str(exc)}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 2


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
