"""Evaluate a locally trained binary model on every record of one JSONL day."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

import joblib
import numpy as np
import orjson
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from train_baseline import feature_vector


def main() -> None:
    """Evaluate every record in a prepared daily file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path)
    parser.add_argument(
        "--model", type=Path, default=Path("models/selected_model.joblib")
    )
    parser.add_argument(
        "--output", type=Path,
        help="Output JSON path (default: models/<day>_full_day.json)",
    )
    parser.add_argument("--batch-size", type=int, default=5000)
    args = parser.parse_args()
    if args.batch_size < 1:
        parser.error("--batch-size must be positive")
    output = args.output or Path("models") / f"{args.jsonl.stem}_full_day.json"

    artifact = joblib.load(args.model)
    pipeline = artifact["pipeline"]
    features = artifact["feature_names"]
    truth: list[int] = []
    predicted: list[int] = []
    by_label: dict[str, Counter[str]] = defaultdict(Counter)
    vectors: list[np.ndarray] = []
    labels: list[str] = []

    def flush_batch() -> None:
        if not vectors:
            return
        batch_pred = pipeline.predict(np.stack(vectors))
        for label, decision in zip(labels, batch_pred):
            target = int(label != "BENIGN")
            decision = int(decision)
            truth.append(target)
            predicted.append(decision)
            by_label[label]["total"] += 1
            if target == 1 and decision == 1:
                by_label[label]["detected"] += 1
            elif target == 1:
                by_label[label]["missed"] += 1
            elif decision == 1:
                by_label[label]["false_alarms"] += 1
        vectors.clear()
        labels.clear()

    with args.jsonl.open("rb") as source:
        for line in source:
            record = orjson.loads(line)
            labels.append(record["evaluation_label"])
            vectors.append(feature_vector(record, features))
            if len(vectors) >= args.batch_size:
                flush_batch()
    flush_batch()

    report = {
        "day": args.jsonl.stem,
        "model": str(args.model),
        "row_count": len(truth),
        "metrics": {
            "accuracy": accuracy_score(truth, predicted),
            "balanced_accuracy": balanced_accuracy_score(truth, predicted),
            "precision_attack": precision_score(
                truth, predicted, zero_division=0
            ),
            "recall_attack": recall_score(truth, predicted, zero_division=0),
            "f1_attack": f1_score(truth, predicted, zero_division=0),
            "confusion_matrix_benign_attack": confusion_matrix(
                truth, predicted, labels=[0, 1]
            ).tolist(),
        },
        "by_evaluation_label": {
            name: dict(counts)
            for name, counts in sorted(by_label.items())
        },
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    summary = {
        "row_count": report["row_count"],
        "metrics": report["metrics"],
        "by_evaluation_label": report["by_evaluation_label"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
