"""Parse an ETW JSONL stream into detector events."""

import json
from typing import Iterable, Iterator

from .detectors import Alert, Detector
from .events import FileEvent, Operation


def parse_stream(lines: Iterable[str]) -> Iterator[FileEvent]:
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            yield FileEvent(
                time_ms=item["time_ms"],
                process_id=item["process_id"],
                operation=Operation(item["operation"]),
                path=item["path"],
                size_bytes=item.get("size_bytes", 0),
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError(f"line {line_number}: invalid event: {exc}") from exc


def detect_stream(events: Iterable[FileEvent], detector: Detector) -> Iterator[Alert]:
    for event in events:
        if event.process_id == 0:
            continue  # Unknown owner cannot support a process-level alert.
        alert = detector.observe(event)
        if alert is not None:
            yield alert
