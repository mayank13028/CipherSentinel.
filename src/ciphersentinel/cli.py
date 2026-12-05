"""Command line entry point for reproducible trace replay."""

import argparse
import json
import sys
import time
from pathlib import Path

from .benchmark import load_trace, run_benchmark
from .detectors import CanaryDetector, RateDetector, ReadWriteSequenceDetector
from .demo import run_demo
from .windows_folder_watch import WindowsFolderWatch
from .stream import detect_stream, parse_stream
from .features import RollingFeatureExtractor
from .dataset import export_dataset


def main() -> None:
    parser = argparse.ArgumentParser(prog="ciphersentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    replay = sub.add_parser("replay", help="compare baseline detectors on a JSONL trace")
    replay.add_argument("trace", type=Path)
    replay.add_argument("--canary", action="append", default=[])
    demo = sub.add_parser("demo", help="run a disposable live workload")
    demo.add_argument("--mode", choices=("fast", "slow", "benign"), default="slow")
    demo.add_argument("--detector", choices=("rate", "canary", "sequence"), default="sequence")
    demo.add_argument("--containment", choices=("terminate", "suspend"), default="terminate")
    watch = sub.add_parser("watch", help="observe Windows folder changes without PID attribution")
    watch.add_argument("folder", type=Path)
    watch.add_argument("--seconds", type=float, default=10)
    stream = sub.add_parser("detect-stream", help="read ETW JSONL from standard input; alert only")
    stream.add_argument("--detector", choices=("rate", "sequence"), default="sequence")
    features = sub.add_parser("features-stream", help="emit rolling features from ETW JSONL")
    features.add_argument("--window-ms", type=int, default=10_000)
    dataset = sub.add_parser("dataset-export", help="export labelled feature windows from a manifest")
    dataset.add_argument("manifest", type=Path)
    dataset.add_argument("output", type=Path)
    dataset.add_argument("--window-ms", type=int, default=10_000)
    train = sub.add_parser("model-train", help="train GRU on train/validation splits only")
    train.add_argument("manifest", type=Path)
    train.add_argument("checkpoint", type=Path)
    evaluate = sub.add_parser("model-evaluate", help="compare model and baselines on test split")
    evaluate.add_argument("manifest", type=Path)
    evaluate.add_argument("checkpoint", type=Path)
    capture = sub.add_parser("record-stream", help="save one process's ETW events to a trace")
    capture.add_argument("output", type=Path)
    capture.add_argument("--pid", type=int, required=True)
    args = parser.parse_args()
    if args.command == "replay":
        records = load_trace(args.trace)
        detectors = {
            "rate": RateDetector(),
            "canary": CanaryDetector(set(args.canary)),
            "sequence": ReadWriteSequenceDetector(),
        }
        output = {}
        for name, detector in detectors.items():
            result = run_benchmark(records, detector)
            output[name] = {
                "alert_time_ms": result.alert.time_ms if result.alert else None,
                "reason": result.alert.reason if result.alert else None,
                "files_damaged_before_alert": result.files_damaged_before_alert,
                "total_damaged_files": result.total_damaged_files,
            }
        print(json.dumps(output, indent=2))
    elif args.command == "demo":
        detectors = {
            "rate": RateDetector(),
            "canary": CanaryDetector({"sample-0.txt"}),
            "sequence": ReadWriteSequenceDetector(),
        }
        result = run_demo(args.mode, detectors[args.detector], args.containment)
        print(json.dumps({
            "mode": args.mode,
            "detector": args.detector,
            "alert_time_ms": result.alert.time_ms if result.alert else None,
            "reason": result.alert.reason if result.alert else None,
            "files_damaged_before_alert": result.files_damaged_before_alert,
            "containment": args.containment if result.alert else None,
        }, indent=2))
    elif args.command == "watch":
        if args.seconds <= 0:
            parser.error("--seconds must be positive")
        def show(event):
            print(json.dumps({
                "time_ms": event.time_ms,
                "process_id": event.process_id,
                "operation": event.operation.value,
                "path": event.path,
                "size_bytes": event.size_bytes,
            }), flush=True)
        with WindowsFolderWatch(args.folder, show):
            time.sleep(args.seconds)
    elif args.command == "detect-stream":
        detector = RateDetector() if args.detector == "rate" else ReadWriteSequenceDetector()
        for alert in detect_stream(parse_stream(sys.stdin), detector):
            print(json.dumps({
                "time_ms": alert.time_ms,
                "process_id": alert.process_id,
                "reason": alert.reason,
            }), flush=True)
    elif args.command == "features-stream":
        extractor = RollingFeatureExtractor(args.window_ms)
        for event in parse_stream(sys.stdin):
            if event.process_id != 0:
                print(json.dumps(extractor.observe(event).as_dict()), flush=True)
    elif args.command == "dataset-export":
        count = export_dataset(args.manifest, args.output, args.window_ms)
        print(json.dumps({"rows_written": count, "output": str(args.output)}))
    elif args.command == "model-train":
        from .temporal_model import train_model
        print(json.dumps(train_model(args.manifest, args.checkpoint), indent=2))
    elif args.command == "model-evaluate":
        from .evaluation import evaluate_test_split
        print(json.dumps(evaluate_test_split(args.manifest, args.checkpoint), indent=2))
    elif args.command == "record-stream":
        from .capture import record_stream
        print(json.dumps(record_stream(sys.stdin, args.output, args.pid), indent=2))


if __name__ == "__main__":
    main()

