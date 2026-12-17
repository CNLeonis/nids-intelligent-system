"""Compare ML, behavior rules and their joint decision on a complete JSONL day."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import joblib
import orjson
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.inference import POLICY_VERSION, BehaviorContext
from backend.prediction import predict_records
from backend.model_inputs import binary_target


def metrics(truth: list[int], predicted: list[int]) -> dict[str, Any]:
    """Use identical metrics and class order for all three decision paths."""
    return {
        "accuracy": float(accuracy_score(truth, predicted)),
        "balanced_accuracy": float(balanced_accuracy_score(truth, predicted)),
        "precision_attack": float(precision_score(truth, predicted, zero_division=0)),
        "recall_attack": float(recall_score(truth, predicted, zero_division=0)),
        "f1_attack": float(f1_score(truth, predicted, zero_division=0)),
        "confusion_matrix_benign_attack": confusion_matrix(
            truth, predicted, labels=[0, 1]
        ).tolist(),
    }


def evaluate_day(
    path: Path, artifact: dict[str, Any], *, batch_size: int = 5000,
) -> dict[str, Any]:
    """Score the same flows with ML, rules and ML OR rules after window completion."""
    if batch_size < 1:
        raise ValueError("Batch size must be positive")
    context = BehaviorContext.from_jsonl(path)
    truth: list[int] = []
    predictions: dict[str, list[int]] = {name: [] for name in ("ml", "rules", "hybrid")}
    by_label: dict[str, dict[str, Counter[str]]] = {
        name: defaultdict(Counter) for name in predictions
    }
    effects: Counter[str] = Counter({
        "changed_predictions": 0, "additional_detected_attacks": 0,
        "additional_false_alarms": 0,
    })
    sources: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    actions: Counter[str] = Counter()
    uncertainty_flags: Counter[str] = Counter()
    policy_rules: Counter[str] = Counter()
    unresolved: dict[str, int] = {name: 0 for name in predictions}
    review_by_label: Counter[str] = Counter()
    changed_examples: list[dict[str, Any]] = []
    batch: list[tuple[int, dict[str, Any]]] = []

    def flush_batch() -> None:
        if not batch:
            return
        results = predict_records([record for _, record in batch], artifact, context)
        for (line_number, record), result in zip(batch, results):
            # Historical truth is read only after inference has completed.
            target = binary_target(record.get("evaluation_label"))
            label = str(record["evaluation_label"])
            truth.append(target)
            decisions = {
                "ml": int(result["model_prediction"] == "attack"),
                "rules": int(result["rule_prediction"] == "attack"),
                "hybrid": int(result["final_prediction"] == "attack"),
            }
            unresolved["ml"] += int(result["model_prediction"] == "unavailable")
            unresolved["rules"] += int(result["rule_prediction"] == "unavailable")
            unresolved["hybrid"] += int(result["final_prediction"] == "inconclusive")
            for name, decision in decisions.items():
                predictions[name].append(decision)
                counts = by_label[name][label]
                counts["total"] += 1
                if target and decision:
                    counts["detected"] += 1
                elif target:
                    counts["missed"] += 1
                elif decision:
                    counts["false_alarms"] += 1
            sources[result["decision_source"]] += 1
            rules.update(result["matched_rules"])
            actions[result["decision"]] += 1
            policy_rules[result["inference"]["policy_rule"]] += 1
            uncertainty_flags.update(result["uncertainty"]["flags"])
            if result["decision"] == "review":
                review_by_label[label] += 1
            if result["rules_changed_prediction"]:
                effects["changed_predictions"] += 1
                effects["additional_detected_attacks" if target else "additional_false_alarms"] += 1
                if len(changed_examples) < 5:
                    changed_examples.append({
                        "line": line_number, "flow_id": record.get("flow_id"),
                        "evaluation_label": label, **result,
                    })
        batch.clear()

    with path.open("rb") as source:
        for line_number, line in enumerate(source, 1):
            record = orjson.loads(line)
            batch.append((line_number, record))
            if len(batch) >= batch_size:
                flush_batch()
    flush_batch()
    if not truth:
        raise ValueError("Cannot evaluate an empty JSONL file")

    comparison = {
        name: {
            "metrics": metrics(truth, predicted),
            "unresolved_count": unresolved[name],
            "resolved_fraction": (len(truth) - unresolved[name]) / len(truth),
            "by_evaluation_label": {
                label: dict(counts) for label, counts in sorted(by_label[name].items())
            },
        }
        for name, predicted in predictions.items()
    }
    return {
        "day": path.stem,
        "row_count": len(truth),
        "policy_version": POLICY_VERSION,
        "decision_policy": "attack if ML probability >= 0.5 OR a behavior rule matches",
        "metrics_scope": "hybrid",
        "binary_metric_definition": "attack indication versus no attack indication; review/unavailable counts as no alert, never as a confirmed benign verdict",
        **comparison["hybrid"],
        "comparison": comparison,
        "rule_effect": dict(effects),
        "decision_sources": dict(sorted(sources.items())),
        "decision_counts": dict(sorted(actions.items())),
        "policy_rule_counts": dict(sorted(policy_rules.items())),
        "uncertainty_counts": dict(sorted(uncertainty_flags.items())),
        "review_by_evaluation_label": dict(sorted(review_by_label.items())),
        "matched_flows_by_rule": dict(sorted(rules.items())),
        "changed_examples": changed_examples,
        "limitations": [
            "Retrospective per-flow decisions use completed minute windows, not live detection.",
            "Rule thresholds were selected after inspecting this dataset; hybrid results are exploratory.",
            "All flows of the matching pair (K1) or TCP service (K2-K4) inherit the window finding, including benign flows.",
            "No rule match means no evidence, not proof of benign traffic; rules-only metrics treat no match as no alarm.",
            "An alert requests review and does not confirm an attack or block traffic.",
        ],
    }


def main() -> None:
    """Write a comparison without overwriting earlier ML-only reports by default."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path)
    parser.add_argument("--model", type=Path, default=Path("models/selected_model.joblib"))
    parser.add_argument(
        "--output", type=Path,
        help="Output JSON path (default: models/<day>_hybrid.json)",
    )
    parser.add_argument("--batch-size", type=int, default=5000)
    args = parser.parse_args()
    if args.batch_size < 1:
        parser.error("--batch-size must be positive")
    output = args.output or Path("models") / f"{args.jsonl.stem}_hybrid.json"
    report = evaluate_day(args.jsonl, joblib.load(args.model), batch_size=args.batch_size)
    report["model"] = str(args.model)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    summary = {
        "row_count": report["row_count"],
        "comparison": report["comparison"],
        "rule_effect": report["rule_effect"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
