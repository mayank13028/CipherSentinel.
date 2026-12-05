"""Portable file activity records used by collectors and the benchmark."""

from dataclasses import dataclass
from enum import Enum


class Operation(str, Enum):
    READ = "read"
    WRITE = "write"
    RENAME = "rename"
    DELETE = "delete"


@dataclass(frozen=True, slots=True)
class FileEvent:
    time_ms: int
    process_id: int
    operation: Operation
    path: str
    size_bytes: int = 0

    def __post_init__(self) -> None:
        if self.time_ms < 0 or self.process_id < 0 or self.size_bytes < 0:
            raise ValueError("time_ms, process_id and size_bytes must be nonnegative")
        if not self.path:
            raise ValueError("path must not be empty")

