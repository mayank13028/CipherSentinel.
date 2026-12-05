"""Command line entry point for reproducible trace replay."""

import argparse
import json
from pathlib import Path

from .benchmark import load_trace, run_benchmark
from .detectors import CanaryDetector, RateDetector, ReadWriteSequenceDetector


def main() -> None:
    parser = argparse.ArgumentParser(prog="ciphersentinel")
    sub = parser.add_subparsers(dest="command", required=True)
    replay = sub.add_parser("replay", help="compare baseline detectors on a JSONL trace")
    replay.add_argument("trace", type=Path)
    replay.add_argument("--canary", action="append", default=[])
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


if __name__ == "__main__":
    main()

