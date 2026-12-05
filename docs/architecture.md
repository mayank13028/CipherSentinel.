# Backend architecture

```mermaid
flowchart LR
    ETW[Windows ETW collector] -->|process-attributed JSONL| Events[FileEvent stream]
    Demo[Disposable demo worker] -->|instrumented JSONL| Events
    Events --> Features[Rolling per-process features]
    Events --> Baselines[Rate / canary / sequence baselines]
    Features --> GRU[Temporal GRU]
    GRU --> Alerts[Alert evidence]
    Baselines --> Alerts
    Alerts --> Bench[Files damaged / latency / false alarms]
    Alerts -. demo child only .-> Suspend[Experimental suspension]
```

The Windows folder watcher is a separate telemetry check. Its events have an unknown process owner, so they cannot drive per-process alerts or containment.

## Data flow and split boundary

1. Each scenario has a trace, target process ID, workload style, source, and train/validation/test split in a manifest.
2. `dataset-export` converts event metadata into rolling features. It excludes process IDs, paths, timestamps, and damage labels from the feature vector.
3. `model-train` opens only train and validation traces. Scaling statistics and class weights come from train data. The best epoch is selected by validation loss.
4. `model-evaluate` opens test traces and replays each detector from a fresh state. It reports results per style, including pre-attack and benign false alarms.

The manifest rejects any workload style that appears in more than one split. Independent authorship and realistic benign data still require a team protocol; code cannot certify those properties.

## Current limits

- ETW path correlation and live event delivery are not yet verified on an elevated machine.
- ETW supplies file-I/O metadata, not the bytes written. No entropy feature is claimed.
- The live ETW stream emits alerts only. It does not suspend an arbitrary process.
- The demo suspension adapter accepts only the exact child handle launched by the harness and remains unverified.
- The GRU code is ready for team-collected traces; no trained checkpoint or effectiveness result is supplied.
