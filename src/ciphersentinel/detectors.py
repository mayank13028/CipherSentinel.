"""Transparent baselines. A learned detector must beat these fairly."""

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Protocol

from .events import FileEvent, Operation


@dataclass(frozen=True, slots=True)
class Alert:
    time_ms: int
    process_id: int
    reason: str


class Detector(Protocol):
    def observe(self, event: FileEvent) -> Alert | None: ...


class RateDetector:
    """Alert after enough distinct writes in a rolling time window."""

    def __init__(self, writes: int = 5, window_ms: int = 1000) -> None:
        if writes < 1 or window_ms < 1:
            raise ValueError("writes and window_ms must be positive")
        self.writes = writes
        self.window_ms = window_ms
        self._recent: dict[int, deque[tuple[int, str]]] = defaultdict(deque)
        self._alerted: set[int] = set()

    def observe(self, event: FileEvent) -> Alert | None:
        if event.process_id in self._alerted or event.operation != Operation.WRITE:
            return None
        recent = self._recent[event.process_id]
        recent.append((event.time_ms, event.path))
        while recent and event.time_ms - recent[0][0] > self.window_ms:
            recent.popleft()
        if len({path for _, path in recent}) >= self.writes:
            self._alerted.add(event.process_id)
            return Alert(event.time_ms, event.process_id, "write rate")
        return None


class CanaryDetector:
    """Alert if a process modifies a designated decoy file."""

    def __init__(self, canary_paths: set[str]) -> None:
        self.canary_paths = {path.casefold() for path in canary_paths}
        self._alerted: set[int] = set()

    def observe(self, event: FileEvent) -> Alert | None:
        if (
            event.process_id not in self._alerted
            and event.operation in {Operation.WRITE, Operation.RENAME, Operation.DELETE}
            and event.path.casefold() in self.canary_paths
        ):
            self._alerted.add(event.process_id)
            return Alert(event.time_ms, event.process_id, "canary modified")
        return None


class ReadWriteSequenceDetector:
    """Non-ML sequence baseline: repeated read-then-write on different files."""

    def __init__(self, files: int = 3, window_ms: int = 60_000) -> None:
        if files < 1 or window_ms < 1:
            raise ValueError("files and window_ms must be positive")
        self.files = files
        self.window_ms = window_ms
        self._reads: dict[int, dict[str, int]] = defaultdict(dict)
        self._pairs: dict[int, deque[tuple[int, str]]] = defaultdict(deque)
        self._alerted: set[int] = set()

    def observe(self, event: FileEvent) -> Alert | None:
        pid = event.process_id
        if pid in self._alerted:
            return None
        reads = self._reads[pid]
        cutoff = event.time_ms - self.window_ms
        for path, time_ms in list(reads.items()):
            if time_ms < cutoff:
                del reads[path]
        if event.operation == Operation.READ:
            reads[event.path] = event.time_ms
            return None
        if event.operation != Operation.WRITE or event.path not in reads:
            return None
        pairs = self._pairs[pid]
        pairs.append((event.time_ms, event.path))
        while pairs and pairs[0][0] < cutoff:
            pairs.popleft()
        if len({path for _, path in pairs}) >= self.files:
            self._alerted.add(pid)
            return Alert(event.time_ms, pid, "repeated read-then-write sequence")
        return None
