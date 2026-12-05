"""Replay labelled traces without exposing ground truth to detectors."""

import json
from dataclasses import dataclass
from pathlib import Path

from .detectors import Alert, Detector
from .events import FileEvent, Operation


@dataclass(frozen=True, slots=True)
class TraceRecord:
    event: FileEvent
    damaged: bool = False


@dataclass(frozen=True, slots=True)
class Result:
    alert: Alert | None
    files_damaged_before_alert: int
    total_damaged_files: int


def load_trace(path: Path) -> list[TraceRecord]:
    records: list[TraceRecord] = []
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                event = FileEvent(
                    time_ms=item["time_ms"],
                    process_id=item["process_id"],
                    operation=Operation(item["operation"]),
                    path=item["path"],
                    size_bytes=item.get("size_bytes", 0),
                )
                records.append(TraceRecord(event, item.get("damaged", False)))
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise ValueError(f"{path}:{line_number}: invalid trace record: {exc}") from exc
    if any(a.event.time_ms > b.event.time_ms for a, b in zip(records, records[1:])):
        raise ValueError(f"{path}: trace must be ordered by time_ms")
    return records


def run_benchmark(records: list[TraceRecord], detector: Detector) -> Result:
    """Stop at first alert; a write that triggers it has already happened."""
    damaged: set[str] = set()
    total = {r.event.path for r in records if r.damaged}
    for record in records:
        if record.damaged:
            damaged.add(record.event.path)
        alert = detector.observe(record.event)
        if alert is not None:
            return Result(alert, len(damaged), len(total))
    return Result(None, len(damaged), len(total))

