"""Save process-scoped ETW metadata without adding ground-truth labels."""

import json
import os
from pathlib import Path
from typing import Iterable

from .stream import parse_stream


def record_stream(lines: Iterable[str], output_path: Path, process_id: int) -> dict:
    """Write a new JSONL trace and finalize it on EOF or Ctrl+C.

    The trace contains observed events only. Damage labels must come from an
    independent, team-owned test harness before it can enter an attack benchmark.
    """
    if process_id < 1:
        raise ValueError("process_id must be positive")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        raise FileExistsError(f"refusing to overwrite {output_path}")
    partial = output_path.with_name(output_path.name + ".partial")
    if partial.exists():
        raise FileExistsError(f"unfinished capture already exists: {partial}")
    count = 0
    first_ms = last_ms = None
    try:
        with partial.open("x", encoding="utf-8", newline="\n") as stream:
            try:
                for event in parse_stream(lines):
                    if event.process_id != process_id:
                        continue
                    if last_ms is not None and event.time_ms < last_ms:
                        raise ValueError("target-process events are not ordered by time_ms")
                    stream.write(json.dumps({
                        "time_ms": event.time_ms,
                        "process_id": event.process_id,
                        "operation": event.operation.value,
                        "path": event.path,
                        "size_bytes": event.size_bytes,
                    }, ensure_ascii=False) + "\n")
                    stream.flush()
                    count += 1
                    if first_ms is None:
                        first_ms = event.time_ms
                    last_ms = event.time_ms
            except KeyboardInterrupt:
                pass
        if count == 0:
            raise ValueError("no events from the selected process were captured")
        os.replace(partial, output_path)
    except BaseException:
        if partial.exists():
            partial.unlink()
        raise
    return {
        "process_id": process_id,
        "events_written": count,
        "first_time_ms": first_ms,
        "last_time_ms": last_ms,
        "output": str(output_path),
        "damage_labels_present": False,
    }
