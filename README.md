# CipherSentinel

Early ransomware detection and containment research prototype. The goal is to measure **files damaged before an alert** and **false alarms on benign work**, comparing learned detection with transparent baselines on attack styles held out from training.

## Current state

The backend provides a portable file-event schema, three baseline detectors, deterministic JSONL replay, a live disposable-folder demo, an independent Windows folder observer, and an experimental ETW collector. The demo child emits its own attributed file events and is terminated on an alert. The folder observer sees actual filesystem changes, but Windows directory notifications provide **no process ID or read events**; it emits `process_id=0` and is for telemetry validation only. It must not drive process containment. The native ETW collector compiles on Windows and streams process-attributed JSONL to Python, but a live trace has **not been verified** in this environment because Windows Application Control blocks the locally compiled executable. The stream command alerts only; it never suspends a process. The demo uses harmless marker overwrites of freshly created dummy files rather than encryption. Generated traces and this instrumented demo are development aids, not evidence of real-world effectiveness.

The sequence baseline can false alarm on legitimate bulk editing (for example, resizing photos in place). The test suite records this failure deliberately; real benign workloads must be part of evaluation.

## Run

Python 3.10+ is sufficient; there are no runtime dependencies.

```powershell
$env:PYTHONPATH = "src"
python -m ciphersentinel.cli replay examples/slow-drip.jsonl
python -m ciphersentinel.cli demo --mode slow --detector sequence
python -m ciphersentinel.cli demo --mode benign --detector sequence
python -m ciphersentinel.cli watch . --seconds 10
Get-Content examples/slow-drip.jsonl | python -m ciphersentinel.cli detect-stream
python -m unittest discover -s tests -v
```

Each JSONL record contains `time_ms`, `process_id`, `operation` (`read`, `write`, `rename`, `delete`), `path`, optional `size_bytes`, and optional `damaged`. The `damaged` label is benchmark ground truth and is never passed to a detector. A triggering write counts as damaged because detection occurs after the event.

## Planned backend milestones

1. Validate the ETW collector in an elevated Windows development terminal and compare its events with the instrumented demo stream. ETW exposes operation metadata, not write payloads; content entropy requires a separate method and performance assessment.
2. Add a containment adapter that can suspend only explicitly launched test processes. The current demo terminates its owned child process.
3. Collect benign workloads and independently written, held-out attack styles. Freeze evaluation traces before tuning.
4. Train and evaluate a temporal model against rate, canary, and sequence baselines, then publish per-style files-damaged, detection latency, and false-positive results.

Only team-owned dummy files should be used for attack tests. No live ransomware or third-party data is needed.

## Experimental ETW sidecar

From the repository root, build with MinGW-w64:

```powershell
g++ -std=c++17 -O2 -municode -DUNICODE -D_UNICODE native/windows-etw/collector.cpp -o collector.exe -ladvapi32 -ltdh
```

In an elevated Windows terminal, observe only a team-owned test folder:

```powershell
$env:PYTHONPATH = "src"
./collector.exe C:\path\to\test-folder | python -m ciphersentinel.cli detect-stream
```

The collector subscribes to `Microsoft-Windows-Kernel-File`, maps file objects to paths, and filters events to the chosen folder. Events whose paths cannot be resolved are omitted. It does not capture write contents. The running ETW session is named for the collector process and stops on Ctrl+C. **This integration still needs a live validation run; compile success alone is not a detection result.**
