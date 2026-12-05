"""Rolling, process-scoped features from observable file-I/O metadata."""

from collections import defaultdict, deque
from dataclasses import asdict, dataclass

from .events import FileEvent, Operation


@dataclass(frozen=True, slots=True)
class FeatureWindow:
    time_ms: int
    process_id: int
    window_ms: int
    event_count: int
    reads: int
    writes: int
    renames: int
    deletes: int
    unique_files: int
    unique_directories: int
    bytes_read: int
    bytes_written: int
    read_then_write_files: int
    operations_per_second: float

    def as_dict(self) -> dict[str, int | float]:
        return asdict(self)


class RollingFeatureExtractor:
    """Build a fresh feature window after each event for its owning process.

    Paths are compared case-insensitively because the first collector targets Windows.
    Ground-truth labels and file contents are never inputs to this extractor.
    """

    def __init__(self, window_ms: int = 10_000) -> None:
        if window_ms < 1:
            raise ValueError("window_ms must be positive")
        self.window_ms = window_ms
        self._events: dict[int, deque[FileEvent]] = defaultdict(deque)

    def observe(self, event: FileEvent) -> FeatureWindow:
        if event.process_id == 0:
            raise ValueError("process owner is unknown")
        recent = self._events[event.process_id]
        if recent and event.time_ms < recent[-1].time_ms:
            raise ValueError("events for a process must be ordered by time_ms")
        recent.append(event)
        cutoff = event.time_ms - self.window_ms
        while recent and recent[0].time_ms < cutoff:
            recent.popleft()

        reads = writes = renames = deletes = 0
        bytes_read = bytes_written = 0
        paths: set[str] = set()
        directories: set[str] = set()
        read_paths: set[str] = set()
        read_then_write: set[str] = set()
        for item in recent:
            path = item.path.replace("\\", "/").casefold()
            paths.add(path)
            directories.add(path.rpartition("/")[0])
            if item.operation == Operation.READ:
                reads += 1
                bytes_read += item.size_bytes
                read_paths.add(path)
            elif item.operation == Operation.WRITE:
                writes += 1
                bytes_written += item.size_bytes
                if path in read_paths:
                    read_then_write.add(path)
            elif item.operation == Operation.RENAME:
                renames += 1
            elif item.operation == Operation.DELETE:
                deletes += 1
        return FeatureWindow(
            time_ms=event.time_ms,
            process_id=event.process_id,
            window_ms=self.window_ms,
            event_count=len(recent),
            reads=reads,
            writes=writes,
            renames=renames,
            deletes=deletes,
            unique_files=len(paths),
            unique_directories=len(directories),
            bytes_read=bytes_read,
            bytes_written=bytes_written,
            read_then_write_files=len(read_then_write),
            operations_per_second=len(recent) * 1000 / self.window_ms,
        )
