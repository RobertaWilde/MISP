from __future__ import annotations

import argparse
import json
from pathlib import Path

from .acceptance import main as drill_main
from .benchmark import main as benchmark_main
from .merger import merge_events
from .models import SourceEvent


def merge_file(path: str) -> int:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    raw_events = payload["events"] if isinstance(payload, dict) else payload
    events = [
        event if isinstance(event, SourceEvent) else SourceEvent.from_dict(event)
        for event in raw_events
    ]
    result = merge_events(events)
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="threat-intel-merge")
    subparsers = parser.add_subparsers(dest="command", required=True)

    merge_parser = subparsers.add_parser("merge", help="merge events from JSON")
    merge_parser.add_argument("input", help="JSON list or {'events': [...]}")

    benchmark_parser = subparsers.add_parser("benchmark", help="run latency benchmark")
    benchmark_parser.add_argument("--events", type=int, default=5000)
    benchmark_parser.add_argument("--rounds", type=int, default=5)
    benchmark_parser.add_argument("--max-ms", type=float, default=1000.0)
    benchmark_parser.add_argument("--out", type=str, default="")

    drill_parser = subparsers.add_parser("drill", help="run seven-day uniqueness drill")
    drill_parser.add_argument("--out", type=str, default="")

    args = parser.parse_args(argv)
    if args.command == "merge":
        return merge_file(args.input)
    if args.command == "benchmark":
        return benchmark_main(
            [
                "--events",
                str(args.events),
                "--rounds",
                str(args.rounds),
                "--max-ms",
                str(args.max_ms),
                *(["--out", args.out] if args.out else []),
            ]
        )
    if args.command == "drill":
        return drill_main([*(["--out", args.out] if args.out else [])])
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
