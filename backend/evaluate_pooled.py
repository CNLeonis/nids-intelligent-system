"""Retrain a binary model on a grouped 80/20 split of all days.

Run from the repository root: python backend/evaluate_pooled.py
This is a retrospective, same-dataset experiment. Every Flow ID is assigned
to one partition, while attack scenarios from every day can occur in both.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import orjson
from sklearn.base import clone
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.train_baseline import feature_vector, reservoir_slot


SEED = 42


def is_test(flow_id: str) -> bool:
    """Keep every occurrence of one Flow ID in the same partition."""
    digest = hashlib.blake2b(flow_id.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % 5 == 0


def tally(counts: Counter[str], truth: int, prediction: int) -> None:
    """Update a binary confusion tally."""
    if truth:
        counts["tp" if prediction else "fn"] += 1
    else:
        counts["fp" if prediction else "tn"] += 1


def main() -> None:
    """Fit a fresh clone of the source pipeline and evaluate its full test split."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data/processed"))
    parser.add_argument(
        "--model-source", type=Path, default=Path("models/selected_model.joblib")
    )
    parser.add_argument(
        "--report", type=Path, default=Path("models/pooled_80_20_hgb.json")
    )
    parser.add_argument(
        "--output-model", type=Path,
        default=Path("models/pooled_80_20_hgb.joblib"),
    )
    parser.add_argument("--train-per-class", type=int, default=40_000)
    parser.add_argument("--batch-size", type=int, default=5_000)
    args = parser.parse_args()
    if args.train_per_class < 1 or args.batch_size < 1:
        parser.error("Sample sizes must be positive")

    paths = sorted(args.data_dir.glob("*.jsonl"))
    expected_days = {"monday", "tuesday", "wednesday", "thursday", "friday"}
    if {path.stem for path in paths} != expected_days:
        raise ValueError("Expected all five prepared daily files")

    # Load only the artifact produced locally by backend/tune_models.py.
    artifact: dict[str, Any] = joblib.load(args.model_source)
    features: list[str] = artifact["feature_names"]
    pipeline = clone(artifact["pipeline"])
    rng = random.Random(SEED)
    train: dict[int, list[np.ndarray]] = {0: [], 1: []}
    train_labels: dict[int, list[str]] = {0: [], 1: []}
    seen_train: Counter[int] = Counter()
    partition_counts: dict[str, Counter[str]] = defaultdict(Counter)

    for path in paths:
        with path.open("rb") as source:
            for line_number, line in enumerate(source, 1):
                record = orjson.loads(line)
                flow_id = record.get("flow_id")
                label = record.get("evaluation_label")
                if not flow_id or label is None:
                    raise ValueError(f"Missing Flow ID or label: {path}:{line_number}")
                target = int(label != "BENIGN")
                partition = "test" if is_test(str(flow_id)) else "train"
                partition_counts[path.stem][f"{partition}_{target}"] += 1
                if partition == "test":
                    continue
                seen_train[target] += 1
                slot = reservoir_slot(
                    seen_train[target], args.train_per_class, rng
                )
                if slot is not None:
                    vector = feature_vector(record, features)
                    if slot == len(train[target]):
                        train[target].append(vector)
                        train_labels[target].append(str(label))
                    else:
                        train[target][slot] = vector
                        train_labels[target][slot] = str(label)
        print(f"Sampled {path.name}", flush=True)

    if not all(train.values()):
        raise ValueError("Both training classes must be represented")
    x_train = np.stack(train[0] + train[1])
    sample_label_counts = dict(Counter(train_labels[0] + train_labels[1]))
    y_train = np.array(
        [0] * len(train[0]) + [1] * len(train[1]), dtype=np.uint8
    )
    print(f"Fitting {len(y_train):,} sampled training rows", flush=True)
    pipeline.fit(x_train, y_train)
    del x_train, y_train, train

    truth: list[int] = []
    probabilities: list[float] = []
    by_day: dict[str, Counter[str]] = defaultdict(Counter)
    by_label: dict[str, Counter[str]] = defaultdict(Counter)
    batch: list[tuple[str, str, np.ndarray]] = []

    def flush_batch() -> None:
        if not batch:
            return
        scores = pipeline.predict_proba(np.stack([item[2] for item in batch]))[:, 1]
        for (day, label, _), score in zip(batch, scores):
            target = int(label != "BENIGN")
            prediction = int(score >= 0.5)
            truth.append(target)
            probabilities.append(float(score))
            tally(by_day[day], target, prediction)
            tally(by_label[label], target, prediction)
        batch.clear()

    for path in paths:
        with path.open("rb") as source:
            for line_number, line in enumerate(source, 1):
                record = orjson.loads(line)
                flow_id = record.get("flow_id")
                label = record.get("evaluation_label")
                if not flow_id or label is None:
                    raise ValueError(f"Missing Flow ID or label: {path}:{line_number}")
                if is_test(str(flow_id)):
                    batch.append((
                        path.stem, str(label), feature_vector(record, features)
                    ))
                    if len(batch) >= args.batch_size:
                        flush_batch()
        flush_batch()
        print(f"Evaluated test rows from {path.name}", flush=True)

    expected_test = sum(
        counts["test_0"] + counts["test_1"]
        for counts in partition_counts.values()
    )
    if len(truth) != expected_test:
        raise AssertionError("Test count changed between passes")
    y_true = np.array(truth, dtype=np.uint8)
    scores = np.array(probabilities, dtype=np.float64)
    y_pred = (scores >= 0.5).astype(np.uint8)
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "precision_attack": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall_attack": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_attack": float(f1_score(y_true, y_pred, zero_division=0)),
        "average_precision_attack": float(average_precision_score(y_true, scores)),
        "confusion_matrix_benign_attack": confusion_matrix(
            y_true, y_pred, labels=[0, 1]
        ).tolist(),
    }
    report = {
        "task": "binary BENIGN versus attack classification",
        "model": type(pipeline.steps[-1][1]).__name__,
        "source_model": str(args.model_source),
        "data": "all five locally prepared CIC-IDS2017 improved days",
        "split": "80/20 by deterministic Flow ID hash across all five days",
        "train_sampling": f"{args.train_per_class:,} per class from pooled training partition",
        "test_sampling": "none; full 20% pooled test partition",
        "seed": SEED,
        "threshold": 0.5,
        "feature_count": len(features),
        "training_sample_counts": {
            "benign": int(min(seen_train[0], args.train_per_class)),
            "attack": int(min(seen_train[1], args.train_per_class)),
        },
        "training_sample_by_evaluation_label": dict(sorted(sample_label_counts.items())),
        "partition_counts_by_day": {
            day: dict(counts) for day, counts in sorted(partition_counts.items())
        },
        "test_row_count": len(truth),
        "metrics": metrics,
        "by_day": {day: dict(counts) for day, counts in sorted(by_day.items())},
        "by_evaluation_label": {
            label: dict(counts) for label, counts in sorted(by_label.items())
        },
        "limitations": [
            "Attack scenarios from each day can appear in both train and test.",
            "This tests new flows from known scenarios, not a fully unseen day.",
            "This dataset has been examined in earlier experiments; this is a retrospective comparison, not a pristine final holdout.",
            "Performance on a live network or novel attack families is unknown.",
        ],
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.output_model.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    joblib.dump(
        {"pipeline": pipeline, "feature_names": features}, args.output_model
    )
    print(json.dumps({
        "test_row_count": report["test_row_count"],
        "metrics": metrics,
        "by_day": report["by_day"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
