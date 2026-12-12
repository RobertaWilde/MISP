from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from threading import Thread
from time import perf_counter

from .merger import MergeEngine
from .models import MergeResult, SourceEvent, SourceHealth


@dataclass(frozen=True)
class SourceSpec:
    source_id: str
    fetch: Callable[[], Iterable[SourceEvent]]
    reliability: float = 1.0
    provenance_group: str | None = None
    timeout_seconds: float = 1.0

    def normalize_events(self, events: Iterable[SourceEvent]) -> Iterable[SourceEvent]:
        for event in events:
            source_event = (
                event
                if isinstance(event, SourceEvent)
                else SourceEvent.from_dict(event)
            )
            yield replace(
                source_event,
                source_id=self.source_id,
                source_reliability=self.reliability,
                provenance_group=source_event.provenance_group
                or self.provenance_group,
            )


def collect_sources(specs: list[SourceSpec]) -> tuple[list[SourceEvent], list[SourceHealth]]:
    boxes: dict[str, dict[str, object]] = {}
    threads: list[tuple[SourceSpec, Thread, dict[str, object]]] = []

    for spec in specs:
        box: dict[str, object] = {
            "events": [],
            "error": None,
            "elapsed_ms": 0.0,
        }
        boxes[spec.source_id] = box

        def worker(spec: SourceSpec = spec, box: dict[str, object] = box) -> None:
            started = perf_counter()
            try:
                raw_events = list(spec.fetch() or [])
                box["events"] = list(spec.normalize_events(raw_events))
            except Exception as exc:  # noqa: BLE001 - source failure must degrade
                box["error"] = f"{type(exc).__name__}: {exc}"
            finally:
                box["elapsed_ms"] = (perf_counter() - started) * 1000.0

        thread = Thread(
            target=worker,
            name=f"threat-intel-source-{spec.source_id}",
            daemon=True,
        )
        thread.start()
        threads.append((spec, thread, box))

    events: list[SourceEvent] = []
    health: list[SourceHealth] = []
    for spec, thread, box in threads:
        thread.join(max(0.01, spec.timeout_seconds))
        if thread.is_alive():
            health.append(
                SourceHealth(
                    source_id=spec.source_id,
                    available=False,
                    fetched_count=0,
                    elapsed_ms=spec.timeout_seconds * 1000.0,
                    error=(
                        f"SourceTimeout: fetch exceeded {spec.timeout_seconds:.3f}s"
                    ),
                )
            )
            continue

        error = box["error"]
        fetched = list(box["events"])  # type: ignore[arg-type]
        if error is not None:
            health.append(
                SourceHealth(
                    source_id=spec.source_id,
                    available=False,
                    fetched_count=0,
                    elapsed_ms=float(box["elapsed_ms"]),
                    error=str(error),
                )
            )
        else:
            health.append(
                SourceHealth(
                    source_id=spec.source_id,
                    available=True,
                    fetched_count=len(fetched),
                    elapsed_ms=float(box["elapsed_ms"]),
                )
            )
            events.extend(fetched)

    return events, health


def merge_sources(
    specs: list[SourceSpec],
    *,
    engine: MergeEngine | None = None,
) -> MergeResult:
    events, health = collect_sources(specs)
    active_engine = engine or MergeEngine()
    return active_engine.merge(events, source_health=health)
