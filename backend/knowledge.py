"""Small rule base for interpreting prepared CIC-IDS2017 flow records.

These rules describe data quality and the documented evaluation-label policy.
They do not infer an attack or raise an alert. Those actions require a model
and the later decision component.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any, Mapping


# Each rule has a stable identifier so a later component can cite its reason.
REQUIRED_FEATURES = ("flow_duration", "total_fwd_packet", "total_bwd_packets")
NONNEGATIVE_FEATURES = REQUIRED_FEATURES + (
    "packet_length_min", "packet_length_max"
)
EVALUATION_FAMILIES = {
    "BENIGN": "normal",
    "Botnet": "botnet",
    "DDoS": "denial_of_service",
    "DoS GoldenEye": "denial_of_service",
    "DoS Hulk": "denial_of_service",
    "DoS Slowhttptest": "denial_of_service",
    "DoS Slowloris": "denial_of_service",
    "FTP-Patator": "brute_force",
    "SSH-Patator": "brute_force",
    "Portscan": "port_scanning",
    "Infiltration": "infiltration",
    "Infiltration - Portscan": "infiltration",
    "Heartbleed": "heartbleed",
    "Web Attack - Brute Force": "web_attack",
    "Web Attack - SQL Injection": "web_attack",
    "Web Attack - XSS": "web_attack",
}


def inspect_flow(record: Mapping[str, Any]) -> dict[str, Any]:
    """Apply IF-THEN knowledge rules to one prepared flow record."""
    findings: list[dict[str, str]] = []

    for name in REQUIRED_FEATURES:
        if record.get(name) is None:
            findings.append({
                "rule": "K1",
                "reason": f"Brak wymaganej cechy: {name}",
            })

    for name in NONNEGATIVE_FEATURES:
        value = record.get(name)
        if value is None:
            continue
        invalid = (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
        )
        if invalid:
            findings.append({
                "rule": "K2",
                "reason": f"Niepoprawna wartość cechy: {name}",
            })

    minimum = record.get("packet_length_min")
    maximum = record.get("packet_length_max")
    if isinstance(minimum, (int, float)) and isinstance(
        maximum, (int, float)
    ):
        if not isinstance(minimum, bool) and not isinstance(maximum, bool):
            if (
                math.isfinite(minimum)
                and math.isfinite(maximum)
                and minimum > maximum
            ):
                findings.append({
                    "rule": "K3",
                    "reason": "Minimalna długość pakietu przekracza maksymalną",
                })

    # Labels occur only in historical data, never in model inputs.
    attempted = record.get("attempted_category")
    if attempted is not None and str(attempted).strip() != "-1":
        if record.get("evaluation_label") != "BENIGN":
            findings.append({
                "rule": "K4",
                "reason": "Niezgodna etykieta ewaluacyjna rekordu Attempted",
            })

    label = record.get("evaluation_label")
    reference_family = (
        EVALUATION_FAMILIES.get(label)
        if isinstance(label, str) else None
    )
    return {
        "rule_status": (
            "requires_review" if findings else "passes_basic_checks"
        ),
        "findings": findings,
        # Reference family is only available in labeled historical data.
        "reference_family": reference_family,
    }


def main() -> None:
    """Show rule findings for a few prepared records."""
    parser = argparse.ArgumentParser(
        description="Demonstrate the NIDS knowledge rules on JSONL flows."
    )
    parser.add_argument("jsonl", type=Path, help="Prepared JSONL file")
    parser.add_argument(
        "--limit", type=int, default=3,
        help="Number of records to inspect",
    )
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive")

    with args.jsonl.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if line_number > args.limit:
                break
            record = json.loads(line)
            result = {
                "line": line_number,
                "flow_id": record.get("flow_id"),
                **inspect_flow(record),
            }
            print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
