# CipherSentinel

Early ransomware detection and containment research prototype. The goal is to measure **files damaged before an alert** and **false alarms on benign work**, comparing learned detection with transparent baselines on attack styles held out from training.

## Current state

This first backend slice provides a portable file-event schema, three baseline detectors, and deterministic JSONL trace replay. **It does not yet collect live OS events or suspend processes.** Trace replay is a development aid; generated traces are not evidence of real-world effectiveness.

The sequence baseline can false alarm on legitimate bulk editing (for example, resizing photos in place). The test suite records this failure deliberately; real benign workloads must be part of evaluation.

## Run

Python 3.10+ is sufficient; there are no runtime dependencies.

```powershell
$env:PYTHONPATH = "src"
python -m ciphersentinel.cli replay examples/slow-drip.jsonl
python -m unittest discover -s tests -v
```

Each JSONL record contains `time_ms`, `process_id`, `operation` (`read`, `write`, `rename`, `delete`), `path`, optional `size_bytes`, and optional `damaged`. The `damaged` label is benchmark ground truth and is never passed to a detector. A triggering write counts as damaged because detection occurs after the event.

## Planned backend milestones

1. Choose one OS and add a live collector that can attribute file events to processes. On Windows, ETW file I/O events expose operation metadata, not write payloads; content entropy requires a separate method and performance assessment.
2. Add a confined test-folder harness and a containment adapter that can suspend only explicitly launched test processes.
3. Collect benign workloads and independently written, held-out attack styles. Freeze evaluation traces before tuning.
4. Train and evaluate a temporal model against rate, canary, and sequence baselines, then publish per-style files-damaged, detection latency, and false-positive results.

Only team-owned dummy files should be used for attack tests. No live ransomware or third-party data is needed.
