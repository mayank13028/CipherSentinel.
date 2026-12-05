# CipherSentinel

Early ransomware detection and containment research prototype. The goal is to measure **files damaged before an alert** and **false alarms on benign work**, comparing learned detection with transparent baselines on attack styles held out from training.

See [backend architecture](docs/architecture.md) for the data flow, split boundary, and current limits.

## Current state

The backend provides a portable file-event schema, three baseline detectors, rolling per-process features, deterministic JSONL replay, a live disposable-folder demo, an independent Windows folder observer, and an experimental ETW collector. The demo child emits its own attributed file events and is terminated on an alert by default. An experimental `--containment suspend` option uses the exact process handle of the demo child; it never accepts an arbitrary PID. The folder observer sees actual filesystem changes, but Windows directory notifications provide **no process ID or read events**; it emits `process_id=0` and is for telemetry validation only. It must not drive process containment. The native ETW collector compiles on Windows and streams process-attributed JSONL to Python, but a live trace has **not been verified** in this environment because Windows Application Control blocks the locally compiled executable. The stream command alerts only; it never suspends a process. The demo uses harmless marker overwrites of freshly created dummy files rather than encryption. Generated traces and this instrumented demo are development aids, not evidence of real-world effectiveness.

The sequence baseline can false alarm on legitimate bulk editing (for example, resizing photos in place). The test suite records this failure deliberately; real benign workloads must be part of evaluation.

## Run

Python 3.10+ is sufficient; there are no runtime dependencies.

```powershell
$env:PYTHONPATH = "src"
python -m ciphersentinel.cli replay examples/slow-drip.jsonl
python -m ciphersentinel.cli demo --mode slow --detector sequence
python -m ciphersentinel.cli demo --mode benign --detector sequence
python -m ciphersentinel.cli demo --mode slow --detector sequence --containment suspend
python -m ciphersentinel.cli watch . --seconds 10
Get-Content examples/slow-drip.jsonl | python -m ciphersentinel.cli detect-stream
Get-Content examples/slow-drip.jsonl | python -m ciphersentinel.cli features-stream --window-ms 10000
New-Item -ItemType Directory -Force data | Out-Null
python -m ciphersentinel.cli dataset-export examples/manifest.json data/features.jsonl
python -m unittest discover -s tests -v
```

Each JSONL record contains `time_ms`, `process_id`, `operation` (`read`, `write`, `rename`, `delete`), `path`, optional `size_bytes`, and optional `damaged`. The `damaged` label is benchmark ground truth and is never passed to a detector. A triggering write counts as damaged because detection occurs after the event.

## Planned backend milestones

1. Validate the ETW collector in an elevated Windows development terminal and compare its events with the instrumented demo stream. ETW exposes operation metadata, not write payloads; content entropy requires a separate method and performance assessment.
2. Validate the owned-child suspension option. It uses the Windows `NtSuspendProcess` entry point and remains experimental. ETW stream alerts are not connected to process suspension.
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

## Feature stream

`features-stream` accepts the same JSONL event schema as `detect-stream`. For each attributed event it emits a rolling feature window with operation counts, unique file and directory counts, byte counts, read-then-write file count, and operations per second. Unknown-owner events are omitted. These features use event metadata only; there is no file-content or entropy feature. They provide a stable input layer for a future learned model, which must be evaluated against the existing baselines on independently held-out workloads.

## Dataset manifest

`dataset-export` reads a JSON manifest with one entry per scenario and writes labelled feature windows. Each entry requires `id`, `split` (`train`, `validation`, `test`), `kind` (`attack` or `benign`), `style`, `source` (`synthetic` or `team-collected`), `trace`, and `process_id`. Attack entries also require `attack_start_ms`; windows before that time are labelled benign. `canary_paths` is optional; the canary baseline is reported as not configured when it is absent. The exporter refuses to place the same `(kind, style)` in different splits and excludes process IDs, paths, timestamps and damage labels from the model feature vector. This reduces obvious leakage, but it does not establish that the scenarios were independently collected.

`examples/manifest.json` and its trace are synthetic development examples. They are **not** a valid final test set. A teammate who does not tune the detector should author and freeze final test styles and collect benign work separately. Keep captured data under ignored `data/` until it has been reviewed for private paths or content before publishing.

## Temporal model

The optional ML commands require Python 3.11+ and PyTorch. Install them with `python -m pip install -e ".[ml]"` from the repository root. A real manifest needs train, validation and test scenarios; the supplied synthetic example has only a test scenario and cannot train a model.

```powershell
python -m ciphersentinel.cli model-train data/manifest.json data/gru.pt
python -m ciphersentinel.cli model-evaluate data/manifest.json data/gru.pt
```

Training fits a small GRU on rolling event windows from the training split and selects a checkpoint using validation loss. It does not read test traces. Evaluation loads that checkpoint once and compares it with rate, sequence and configured canary baselines on the test split. The report includes files damaged before alert, misses, latency and false alarms per scenario. A score from the synthetic example must not be presented as final effectiveness evidence. Only load checkpoints created by the team; the loader uses PyTorch's restricted `weights_only` mode.

## Capturing team traces

`record-stream` saves one selected process's ETW event metadata under a new filename. It refuses to overwrite an existing trace. Captures contain paths and process IDs, so keep them in ignored `data/` and review them before sharing. The recorder does **not** infer which writes damaged a file; attack ground truth must be supplied separately by the controlled test harness.

```powershell
$env:PYTHONPATH = "src"
./collector.exe C:\path\to\team-owned-folder | python -m ciphersentinel.cli record-stream data/benign-backup.jsonl --pid 1234
```

Replace `1234` with the target workload process ID. Stop the collector with Ctrl+C after the workload ends. This workflow depends on live ETW collection, which remains unverified here.
