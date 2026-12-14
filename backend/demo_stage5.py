"""Demonstrate stage-5 reasoning using synthetic flows and explicit model scores."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.inference import POLICY_VERSION, BehaviorContext, decide


def scenarios() -> list[dict[str, Any]]:
    """Return reproducible examples; these are not model performance measurements."""
    normal = {
        "timestamp": "2026-12-14 10:00:00", "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2", "src_port": 40000, "dst_port": 443,
        "protocol": 6, "flow_duration": 1000,
    }
    scan = [{**normal, "dst_port": port} for port in range(1000, 1050)]
    damaged = {**normal, "timestamp": None}
    specifications: list[dict[str, Any]] = [
        {"name": "observation", "description": "Niski wynik ML, kompletne dane i brak reguł", "records": [normal], "score": 0.1},
        {"name": "model_alert", "description": "Atak wskazany tylko przez model", "records": [normal], "score": 0.9},
        {"name": "corroborated_alert", "description": "Model i K1 wskazują atak", "records": scan, "score": 0.9},
        {"name": "conflicting_evidence", "description": "Model wskazuje benign, a K1 skanowanie portów", "records": scan, "score": 0.1},
        {"name": "near_threshold", "description": "Wynik ML blisko progu; brak podstaw do jednoznacznego wniosku", "records": [normal], "score": 0.49},
        {"name": "missing_context", "description": "Brak czasu uniemożliwia ocenę reguł", "records": [damaged], "score": 0.1},
        {"name": "missing_model", "description": "Wynik ML jest niedostępny, brak pasujących reguł", "records": [normal], "score": None},
        {"name": "rules_without_model", "description": "K1 wystarcza do alarmu pomimo niedostępnego ML", "records": scan, "score": None},
        {"name": "imputed_feature", "description": "Niski wynik ML wykorzystuje imputowaną cechę", "records": [normal], "score": 0.1, "missing_features": ["flow_bytes_s"]},
        {"name": "unfinished_window", "description": "Okno jeszcze nie jest zamknięte", "records": scan, "score": 0.1, "complete": False},
    ]
    results = []
    for specification in specifications:
        records = specification["records"]
        complete = specification.get("complete", True)
        context = BehaviorContext.from_records(records, complete=complete)
        result = decide(
            records[0], specification["score"], context,
            missing_features=specification.get("missing_features", []),
        )
        results.append({
            "name": specification["name"], "description": specification["description"],
            "input_flow": records[0],
            "context_summary": {"flow_count": len(records), "complete": complete},
            "model_score_source": "simulated_for_demonstration",
            "result": result,
        })
    return results


def main() -> None:
    """Print or save the complete input-to-recommendation examples."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    report = {
        "policy_version": POLICY_VERSION,
        "scope": "synthetic decision scenarios; not an evaluation of ML accuracy",
        "scenarios": scenarios(),
    }
    content = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content + "\n", encoding="utf-8")
    print(content)


if __name__ == "__main__":
    main()
