"""Experimental suspension restricted to a child launched by this process."""

import ctypes
import os
import subprocess
from ctypes import wintypes

from .detectors import Alert


class OwnedProcessContainment:
    """Suspend only the exact Popen process handle supplied by the demo harness.

    This uses Windows' NtSuspendProcess entry point. It is not a general-purpose
    security actuator and must not be wired to arbitrary PIDs from ETW.
    """

    def __init__(self, process: subprocess.Popen[str]) -> None:
        if os.name != "nt":
            raise OSError("process suspension is currently Windows-only")
        self.process = process
        self._ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        self._ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
        self._ntdll.NtSuspendProcess.restype = wintypes.LONG
        self._ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
        self._ntdll.NtResumeProcess.restype = wintypes.LONG
        self.suspended = False

    def suspend_for_alert(self, alert: Alert) -> None:
        if alert.process_id != self.process.pid:
            raise ValueError("alert PID does not match the owned child process")
        if self.process.poll() is not None:
            raise RuntimeError("child process has already exited")
        if self.suspended:
            return
        # Popen retains the original Windows process handle; using it avoids
        # looking up an arbitrary PID that might later be reused by another app.
        handle = getattr(self.process, "_handle", None)
        if handle is None:
            raise RuntimeError("Windows child process handle is unavailable")
        status = self._ntdll.NtSuspendProcess(handle)
        if status != 0:
            raise OSError(f"NtSuspendProcess failed with NTSTATUS 0x{status & 0xffffffff:08x}")
        self.suspended = True

    def resume(self) -> None:
        if not self.suspended:
            return
        if self.process.poll() is None:
            status = self._ntdll.NtResumeProcess(self.process._handle)
            if status != 0:
                raise OSError(f"NtResumeProcess failed with NTSTATUS 0x{status & 0xffffffff:08x}")
        self.suspended = False
