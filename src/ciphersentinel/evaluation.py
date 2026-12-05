"""Held-out, per-scenario comparison of GRU and transparent baselines."""

from pathlib import Path

from .benchmark import load_trace, run_benchmark
from .dataset import load_manifest
from .detectors import CanaryDetector, RateDetector, ReadWriteSequenceDetector
from .temporal_model import GRUDetector, load_model


def evaluate_test_split(manifest_path: Path, checkpoint_path: Path) -> dict:
    scenarios = [item for item in load_manifest(manifest_path) if item.split == "test"]
    if not scenarios:
        raise ValueError("manifest has no held-out test scenarios")
    loaded = load_model(checkpoint_path)
    report: list[dict] = []
    totals = {
        name: {"attack_files_damaged": 0, "attack_misses": 0,
               "false_alarms": 0, "scenarios_evaluated": 0}
        for name in ("gru", "rate", "canary", "sequence")
    }
    for scenario in scenarios:
        records = [
            record for record in load_trace(scenario.trace_path)
            if record.event.process_id == scenario.process_id
        ]
        if not records:
            raise ValueError(f"test scenario {scenario.scenario_id} contains no target-process events")
        detectors = {
            "gru": GRUDetector(loaded),
            "rate": RateDetector(),
            "sequence": ReadWriteSequenceDetector(),
        }
        if scenario.canary_paths:
            detectors["canary"] = CanaryDetector(set(scenario.canary_paths))
        results = {}
        for name, detector in detectors.items():
            totals[name]["scenarios_evaluated"] += 1
            result = run_benchmark(records, detector)
            alert_time = result.alert.time_ms if result.alert else None
            pre_attack_alert = (
                scenario.kind == "attack" and alert_time is not None
                and alert_time < scenario.attack_start_ms
            )
            false_alarm = (scenario.kind == "benign" and alert_time is not None) or pre_attack_alert
            if scenario.kind == "attack":
                totals[name]["attack_files_damaged"] += result.files_damaged_before_alert
                totals[name]["attack_misses"] += int(alert_time is None or pre_attack_alert)
            totals[name]["false_alarms"] += int(false_alarm)
            results[name] = {
                "alert_time_ms": alert_time,
                "detection_latency_ms": (
                    alert_time - scenario.attack_start_ms
                    if scenario.kind == "attack" and alert_time is not None and not pre_attack_alert
                    else None
                ),
                "files_damaged_before_alert": result.files_damaged_before_alert,
                "total_damaged_files": result.total_damaged_files,
                "false_alarm": bool(false_alarm),
                "reason": result.alert.reason if result.alert else None,
            }
        if not scenario.canary_paths:
            results["canary"] = {"status": "not_configured"}
        report.append({
            "scenario_id": scenario.scenario_id,
            "kind": scenario.kind,
            "style": scenario.style,
            "source": scenario.source,
            "results": results,
        })
    return {"split": "test", "scenarios": report, "totals": totals}
