"""Disposable, instrumented file workloads for the live demo harness."""

import argparse
import json
import os
import time
import zipfile
from pathlib import Path


def emit(start: float, operation: str, path: Path, damaged: bool = False) -> None:
    print(
        json.dumps(
            {
                "time_ms": int((time.monotonic() - start) * 1000),
                "process_id": os.getpid(),
                "operation": operation,
                "path": path.name,
                "size_bytes": path.stat().st_size if path.exists() else 0,
                "damaged": damaged,
            }
        ),
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--mode", choices=("fast", "slow", "benign"), required=True)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if not (root / ".ciphersentinel-demo").is_file():
        raise SystemExit("not a CipherSentinel disposable demo directory")
    files = sorted(root.glob("sample-*.txt"))
    if len(files) != 6 or any(path.is_symlink() for path in files):
        raise SystemExit("expected six regular dummy files")
    start = time.monotonic()

    if args.mode == "benign":
        archive = root / "backup.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
            for path in files:
                emit(start, "read", path)
                output.write(path, path.name)
        emit(start, "write", archive)
        return

    for path in files:
        emit(start, "read", path)
        # The marker changes only files freshly created in this disposable folder.
        # This simulates damage without implementing encryption or using real data.
        path.write_text("DEMO-DAMAGED\n", encoding="utf-8")
        emit(start, "write", path, damaged=True)
        time.sleep(0.03 if args.mode == "fast" else 0.35)


if __name__ == "__main__":
    main()

