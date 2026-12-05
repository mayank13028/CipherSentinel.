"""Scenario manifests and leakage-aware feature exports for model development."""

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .benchmark import load_trace
from .features import RollingFeatureExtractor


MODEL_FEATURE_NAMES = (
    "event_count",
    "reads",
    "writes",
    "renames",
    "deletes",
    "unique_files",
    "unique_directories",
    "bytes_read",
    "bytes_written",
    "read_then_write_files",
    "operations_per_second",
)


@dataclass(frozen=True, slots=True)
class Scenario:
    scenario_id: str
    split: str
    kind: str
    style: str
    source: str
    trace_path: Path
    process_id: int
    attack_start_ms: int | None
    canary_paths: tuple[str, ...]


def load_manifest(path: Path) -> list[Scenario]:
    """Load scenarios and reject reused styles across train/validation/test."""
    base = path.resolve(strict=True).parent
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("scenarios"), list):
        raise ValueError("manifest requires a scenarios array")
    scenarios: list[Scenario] = []
    ids: set[str] = set()
    style_splits: dict[tuple[str, str], str] = {}
    for index, item in enumerate(raw["scenarios"], 1):
        if not isinstance(item, dict):
            raise ValueError(f"scenario {index} must be an object")
        try:
            scenario_id = item["id"]
            split = item["split"]
            kind = item["kind"]
            style = item["style"]
            source = item["source"]
            relative_trace = Path(item["trace"])
            process_id = item["process_id"]
            attack_start_ms = item.get("attack_start_ms")
            canary_paths = item.get("canary_paths", [])
        except (KeyError, TypeError) as exc:
            raise ValueError(f"scenario {index} is missing a required field") from exc
        if not isinstance(scenario_id, str) or not scenario_id.strip() or scenario_id in ids:
            raise ValueError(f"scenario {index} has an empty or duplicate id")
        if split not in {"train", "validation", "test"}:
            raise ValueError(f"scenario {scenario_id}: invalid split")
        if kind not in {"attack", "benign"} or not isinstance(style, str) or not style.strip():
            raise ValueError(f"scenario {scenario_id}: invalid kind or style")
        if source not in {"synthetic", "team-collected"}:
            raise ValueError(f"scenario {scenario_id}: invalid source")
        if type(process_id) is not int or process_id < 1:
            raise ValueError(f"scenario {scenario_id}: process_id must be positive")
        if kind == "attack" and (type(attack_start_ms) is not int or attack_start_ms < 0):
            raise ValueError(f"scenario {scenario_id}: attack_start_ms is required")
        if kind == "benign" and attack_start_ms is not None:
            raise ValueError(f"scenario {scenario_id}: benign scenario cannot have attack_start_ms")
        if not isinstance(canary_paths, list) or any(
            not isinstance(value, str) or not value for value in canary_paths
        ):
            raise ValueError(f"scenario {scenario_id}: canary_paths must be a string list")
        if relative_trace.is_absolute():
            raise ValueError(f"scenario {scenario_id}: trace path must be relative")
        trace_path = (base / relative_trace).resolve(strict=True)
        if not trace_path.is_relative_to(base):
            raise ValueError(f"scenario {scenario_id}: trace path leaves manifest directory")
        style_key = (kind, style.casefold())
        previous_split = style_splits.get(style_key)
        if previous_split is not None and previous_split != split:
            raise ValueError(f"scenario {scenario_id}: style {style!r} crosses dataset splits")
        style_splits[style_key] = split
        ids.add(scenario_id)
        scenarios.append(Scenario(
            scenario_id, split, kind, style, source, trace_path, process_id,
            attack_start_ms, tuple(canary_paths),
        ))
    if not scenarios:
        raise ValueError("manifest must contain at least one scenario")
    return scenarios


def feature_rows(scenarios: list[Scenario], window_ms: int = 10_000) -> Iterator[dict]:
    for scenario in scenarios:
        extractor = RollingFeatureExtractor(window_ms)
        for record in load_trace(scenario.trace_path):
            event = record.event
            if event.process_id != scenario.process_id:
                continue
            features = extractor.observe(event).as_dict()
            yield {
                "scenario_id": scenario.scenario_id,
                "split": scenario.split,
                "kind": scenario.kind,
                "style": scenario.style,
                "source": scenario.source,
                "time_ms": event.time_ms,
                "label": int(
                    scenario.kind == "attack" and event.time_ms >= scenario.attack_start_ms
                ),
                "features": {name: features[name] for name in MODEL_FEATURE_NAMES},
            }


def export_dataset(manifest_path: Path, output_path: Path, window_ms: int = 10_000) -> int:
    scenarios = load_manifest(manifest_path)
    if window_ms < 1:
        raise ValueError("window_ms must be positive")
    target = output_path.resolve()
    if target == manifest_path.resolve() or any(target == item.trace_path for item in scenarios):
        raise ValueError("output must not overwrite the manifest or an input trace")
    count = 0
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="\n", dir=output_path.parent,
            prefix=f".{output_path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            for row in feature_rows(scenarios, window_ms):
                stream.write(json.dumps(row, sort_keys=True) + "\n")
                count += 1
        os.replace(temporary, output_path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    return count
