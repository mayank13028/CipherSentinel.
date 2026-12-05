"""Live, process-owned demo; events come from the instrumented child."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from .benchmark import Result
from .containment import OwnedProcessContainment
from .detectors import Detector
from .events import FileEvent, Operation


def run_demo(mode: str, detector: Detector, containment: str = "terminate") -> Result:
    if mode not in {"fast", "slow", "benign"}:
        raise ValueError("mode must be fast, slow or benign")
    if containment not in {"terminate", "suspend"}:
        raise ValueError("containment must be terminate or suspend")
    with tempfile.TemporaryDirectory(prefix="ciphersentinel-") as directory:
        root = Path(directory)
        (root / ".ciphersentinel-demo").write_text("disposable\n", encoding="utf-8")
        for index in range(6):
            (root / f"sample-{index}.txt").write_text(
                f"CipherSentinel dummy document {index}\n", encoding="utf-8"
            )
        process = subprocess.Popen(
            [sys.executable, "-m", "ciphersentinel.demo_worker", "--root", str(root), "--mode", mode],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        actuator = None
        alert = None
        try:
            if containment == "suspend":
                actuator = OwnedProcessContainment(process)
            assert process.stdout is not None
            for line in process.stdout:
                item = json.loads(line)
                event = FileEvent(
                    item["time_ms"],
                    item["process_id"],
                    Operation(item["operation"]),
                    item["path"],
                    item["size_bytes"],
                )
                alert = detector.observe(event)
                if alert is not None:
                    if actuator is not None:
                        actuator.suspend_for_alert(alert)
                    else:
                        # Only this Popen handle can be stopped; no arbitrary PID is accepted.
                        process.terminate()
                    break
            if actuator is not None and actuator.suspended:
                # The process stays frozen while the observed damage is counted.
                damaged_count = sum(
                    (root / f"sample-{index}.txt").read_text(encoding="utf-8") == "DEMO-DAMAGED\n"
                    for index in range(6)
                )
                process.kill()
                process.wait(timeout=5)
                return Result(alert, damaged_count, 0 if mode == "benign" else 6)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if process.returncode != 0 and alert is None:
                assert process.stderr is not None
                raise RuntimeError(process.stderr.read())
            # Count files on disk after the child stops, including any write that
            # completed before termination but whose event was still in the pipe.
            damaged_count = sum(
                (root / f"sample-{index}.txt").read_text(encoding="utf-8") == "DEMO-DAMAGED\n"
                for index in range(6)
            )
            return Result(alert, damaged_count, 0 if mode == "benign" else 6)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            if actuator is not None:
                actuator.resume()
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()

