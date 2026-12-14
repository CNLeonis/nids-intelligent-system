"""Evaluate K1-K4 on labeled CIC-IDS2017 days.

Labels are read only after the rule engine has aggregated observable flow data.
Counts describe complete minute windows, not causal per-flow recall.
Run: python -m backend.evaluate_behavior_rules
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import orjson

from backend.knowledge import (
    AUTH_CONNECTIONS,
    AUTH_DISTINCT_SOURCE_PORTS,
    HTTP_CONNECTIONS,
    MAX_PORTS_FOR_SINGLE_SERVICE_BEHAVIOR,
    PORT_SCAN_DISTINCT_PORTS,
    SLOW_HTTP_DURATION_US,
    SLOW_HTTP_LONG_CONNECTIONS,
    BehaviorKnowledge,
    behavior_service,
)


DATA = Path("data/processed")
OUTPUT = Path("models/behavior_rule_evaluation.json")
FAMILY_LABELS = {
    "K1": {"Portscan", "Infiltration - Portscan"},
    "K2": {"FTP-Patator", "SSH-Patator"},
    "K3": {
        "DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest", "DoS Slowloris"
    },
    "K4": {"DoS Slowhttptest", "DoS Slowloris"},
}


def evaluate_day(path: Path) -> dict[str, Any]:
    """Score finished behavior windows against historical labels."""
    knowledge = BehaviorKnowledge()
    total_labels: Counter[str] = Counter()
    pair_labels: dict[tuple[str, str, str], Counter[str]] = defaultdict(Counter)
    service_labels: dict[tuple[str, str, str, int], Counter[str]] = defaultdict(Counter)
    previous_timestamp = ""
    order_reversals = 0
    with path.open("rb") as source:
        for line in source:
            record = orjson.loads(line)
            key = knowledge.add_flow(record)
            label = str(record["evaluation_label"])
            total_labels[label] += 1
            pair_labels[key][label] += 1
            protocol, port = behavior_service(record)
            if protocol == 6 and port is not None and port in (21, 22, 80):
                service_labels[(*key, port)][label] += 1
            timestamp = str(record["timestamp"])
            if previous_timestamp and timestamp < previous_timestamp:
                order_reversals += 1
            previous_timestamp = timestamp

    results: dict[str, dict[str, Any]] = {}
    for rule in FAMILY_LABELS:
        results[rule] = {
            "windows": 0,
            "same_family_windows": 0,
            "other_attack_windows": 0,
            "benign_only_windows": 0,
            "mixed_windows": 0,
            "labels_in_matched_windows": Counter(),
            "example": None,
        }
    for finding in knowledge.findings():
        rule = finding["rule"]
        key = (finding["window_start"], finding["src_ip"], finding["dst_ip"])
        labels = (
            pair_labels[key] if rule == "K1"
            else service_labels[(*key, finding["dst_port"])]
        )
        result = results[rule]
        result["windows"] += 1
        result["labels_in_matched_windows"].update(labels)
        same_family = sum(labels[name] for name in FAMILY_LABELS[rule])
        other_attack = sum(
            count for name, count in labels.items()
            if name != "BENIGN" and name not in FAMILY_LABELS[rule]
        )
        if same_family:
            result["same_family_windows"] += 1
            previous_example = result["example"]
            if previous_example is None or same_family > previous_example["same_family_flows"]:
                result["example"] = {
                    "window_start": finding["window_start"],
                    "src_ip": finding["src_ip"],
                    "dst_ip": finding["dst_ip"],
                    "dst_port": finding.get("dst_port"),
                    "evidence": finding["evidence"],
                    "same_family_flows": same_family,
                    "historical_labels": dict(labels),
                }
        elif other_attack:
            result["other_attack_windows"] += 1
        else:
            result["benign_only_windows"] += 1
        if labels["BENIGN"] and (same_family or other_attack):
            result["mixed_windows"] += 1
    for result in results.values():
        result["labels_in_matched_windows"] = dict(result["labels_in_matched_windows"])
    return {
        "day": path.stem,
        "flows": knowledge.flow_count,
        "labels": dict(total_labels),
        "timestamp_order_reversals": order_reversals,
        "rules": results,
    }


def main() -> None:
    """Write reproducible descriptive results for all five days."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    paths = sorted(args.data_dir.glob("*.jsonl"))
    if {path.stem for path in paths} != {"monday", "tuesday", "wednesday", "thursday", "friday"}:
        parser.error("Expected all five prepared daily files")
    days = []
    for path in paths:
        result = evaluate_day(path)
        days.append(result)
        print(path.stem, json.dumps(result["rules"], ensure_ascii=False), flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(
            {
                "scope": "exploratory_complete_windows_same_dataset_used_to_select_thresholds",
                "window_seconds": 60,
                "thresholds": {
                    "K1_distinct_dst_ports": PORT_SCAN_DISTINCT_PORTS,
                    "K2_connections": AUTH_CONNECTIONS,
                    "K2_distinct_src_ports": AUTH_DISTINCT_SOURCE_PORTS,
                    "K3_http_connections": HTTP_CONNECTIONS,
                    "K4_long_connections": SLOW_HTTP_LONG_CONNECTIONS,
                    "K4_min_duration_us": SLOW_HTTP_DURATION_US,
                    "single_service_max_dst_ports": MAX_PORTS_FOR_SINGLE_SERVICE_BEHAVIOR,
                },
                "days": days,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(args.output)


if __name__ == "__main__":
    main()
