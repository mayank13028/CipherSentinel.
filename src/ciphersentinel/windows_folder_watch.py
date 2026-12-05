"""Independent Windows directory notifications (no process attribution)."""

import ctypes
import os
import struct
import threading
import time
from ctypes import wintypes
from pathlib import Path
from typing import Callable

from .events import FileEvent, Operation


_FILE_LIST_DIRECTORY = 0x0001
_FILE_SHARE_ALL = 0x0001 | 0x0002 | 0x0004
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_NOTIFY_FILTER = 0x00000001 | 0x00000002 | 0x00000008 | 0x00000010
_INVALID_HANDLE = ctypes.c_void_p(-1).value


def _decode_notifications(data: bytes) -> list[tuple[int, str]]:
    """Decode FILE_NOTIFY_INFORMATION records from a Windows API buffer."""
    notifications: list[tuple[int, str]] = []
    offset = 0
    while offset + 12 <= len(data):
        next_offset, action, name_bytes = struct.unpack_from("<III", data, offset)
        end = offset + 12 + name_bytes
        if name_bytes % 2 or end > len(data):
            raise ValueError("invalid directory notification buffer")
        name = data[offset + 12 : end].decode("utf-16-le")
        notifications.append((action, name))
        if next_offset == 0:
            break
        if next_offset < 12 or offset + next_offset <= offset:
            raise ValueError("invalid directory notification offset")
        offset += next_offset
    return notifications


class WindowsFolderWatch:
    """Observe a folder without instrumenting the program that modifies it.

    The Windows directory API does not report the responsible PID or reads.
    `process_id=0` means unknown; these events must not drive process containment.
    """

    def __init__(self, root: Path, on_event: Callable[[FileEvent], None]) -> None:
        if os.name != "nt":
            raise OSError("WindowsFolderWatch requires Windows")
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("root must be a directory")
        self.on_event = on_event
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_api()
        self._handle: int | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._start_time = 0.0
        self.error: BaseException | None = None

    def _configure_api(self) -> None:
        api = self._kernel32
        api.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        api.CreateFileW.restype = wintypes.HANDLE
        api.ReadDirectoryChangesW.argtypes = [
            wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, wintypes.BOOL,
            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
            wintypes.LPVOID,
        ]
        api.ReadDirectoryChangesW.restype = wintypes.BOOL
        api.CancelIoEx.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
        api.CancelIoEx.restype = wintypes.BOOL
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        api.CloseHandle.restype = wintypes.BOOL

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("watcher already started")
        handle = self._kernel32.CreateFileW(
            str(self.root), _FILE_LIST_DIRECTORY, _FILE_SHARE_ALL, None,
            _OPEN_EXISTING, _FILE_FLAG_BACKUP_SEMANTICS, None,
        )
        if handle == _INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        self._handle = handle
        self._start_time = time.monotonic()
        self._thread = threading.Thread(target=self._run, name="CipherSentinelFolderWatch", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        assert self._handle is not None
        buffer = ctypes.create_string_buffer(64 * 1024)
        try:
            while not self._stop.is_set():
                count = wintypes.DWORD()
                success = self._kernel32.ReadDirectoryChangesW(
                    self._handle, buffer, len(buffer), False, _NOTIFY_FILTER,
                    ctypes.byref(count), None, None,
                )
                if not success:
                    if self._stop.is_set():
                        return
                    raise ctypes.WinError(ctypes.get_last_error())
                for action, name in _decode_notifications(buffer.raw[: count.value]):
                    if self._stop.is_set():
                        return
                    operation = {
                        1: Operation.WRITE,
                        2: Operation.DELETE,
                        3: Operation.WRITE,
                        4: Operation.RENAME,
                        5: Operation.RENAME,
                    }.get(action)
                    if operation is None:
                        continue
                    path = self.root / name
                    size = path.stat().st_size if path.is_file() else 0
                    self.on_event(FileEvent(
                        int((time.monotonic() - self._start_time) * 1000),
                        0, operation, str(path), size,
                    ))
        except BaseException as exc:
            self.error = exc

    def stop(self) -> None:
        self._stop.set()
        if self._handle is not None:
            self._kernel32.CancelIoEx(self._handle, None)
        if self._thread is not None:
            self._thread.join(timeout=5)
            if self._thread.is_alive():
                raise TimeoutError("directory watcher did not stop")
        if self._handle is not None:
            self._kernel32.CloseHandle(self._handle)
            self._handle = None
        if self.error is not None:
            raise RuntimeError("directory watcher failed") from self.error

    def __enter__(self) -> "WindowsFolderWatch":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop()
