"""Reproducible binary NIDS baseline on the locally prepared CIC-IDS2017 data.

Run from the repository root: python backend/train_baseline.py
By default, the train/test partition is determined by the hash of flow_id, so
a repeated flow_id cannot appear in both parts. An optional whole-day holdout
provides a harder time-separated check. Training is class-balanced by
sampling; the held-out sample preserves its partition's class proportions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

import joblib
import numpy as np
import orjson
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import make_pipeline


SEED = 42


def reservoir_slot(seen: int, capacity: int, rng: random.Random) -> int | None:
    """Return a slot to insert/replace, or None when a row is not sampled."""
    if seen <= capacity:
        return seen - 1
    slot = rng.randrange(seen)
    return slot if slot < capacity else None


def feature_vector(
    record: Mapping[str, Any], feature_names: list[str]
) -> np.ndarray:
    """Read ordered numeric features, using NaN for missing values."""
    return np.fromiter(
        (
            np.nan if record.get(name) is None else float(record[name])
            for name in feature_names
        ),
        dtype=np.float64,
        count=len(feature_names),
    )


def test_partition(flow_id: str) -> bool:
    """Assign a flow ID deterministically to the held-out partition."""
    digest = hashlib.blake2b(flow_id.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % 5 == 0


def main() -> None:
    """Train the baseline and write its evaluation metrics."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-dir", type=Path, default=Path("data/processed")
    )
    parser.add_argument(
        "--audit", type=Path, default=Path("data/audit/monday.json")
    )
    parser.add_argument("--output-dir", type=Path, default=Path("models"))
    parser.add_argument("--train-per-class", type=int, default=40_000)
    parser.add_argument("--test-size", type=int, default=30_000)
    parser.add_argument(
        "--holdout-day",
        choices=["monday", "tuesday", "wednesday", "thursday", "friday"],
        help="Train on other days and test on this day before sampling",
    )
    args = parser.parse_args()
    if args.train_per_class < 1 or args.test_size < 1:
        parser.error("Sample sizes must be positive")

    audit = json.loads(args.audit.read_text(encoding="utf-8"))
    feature_names = [
        column["normalized_name"]
        for column in audit["columns"]
        if column["role"] == "candidate_feature"
    ]
    if not feature_names or len(feature_names) != len(set(feature_names)):
        raise ValueError("Invalid candidate feature list in audit")
    forbidden = {
        "label", "evaluation_label", "attempted_category", "flow_id",
        "id", "timestamp", "src_ip", "dst_ip", "src_port",
    }
    forbidden_features = forbidden.intersection(feature_names)
    if forbidden_features:
        raise ValueError(
            "Reference labels or metadata in model features: "
            f"{forbidden_features}"
        )
    paths = sorted(args.data_dir.glob("*.jsonl"))
    if not paths:
        raise FileNotFoundError(f"No prepared JSONL files in {args.data_dir}")
    if (
        args.holdout_day
        and args.holdout_day not in {path.stem for path in paths}
    ):
        raise FileNotFoundError(
            f"Holdout day {args.holdout_day} is missing from {args.data_dir}"
        )

    rng = random.Random(SEED)
    train: dict[int, list[np.ndarray]] = {0: [], 1: []}
    test: list[tuple[np.ndarray, int, str]] = []
    train_seen: Counter[int] = Counter()
    test_seen: Counter[int] = Counter()
    rows_by_file: Counter[str] = Counter()

    for path in paths:
        with path.open("rb") as source:
            for line_number, line in enumerate(source, start=1):
                record = orjson.loads(line)
                label = record.get("evaluation_label")
                if label is None:
                    raise ValueError(
                        f"Missing evaluation_label: {path}:{line_number}"
                    )
                target = int(label != "BENIGN")
                flow_id = record.get("flow_id")
                if not flow_id:
                    raise ValueError(f"Missing flow_id: {path}:{line_number}")
                rows_by_file[path.stem] += 1

                is_test = (
                    path.stem == args.holdout_day
                    if args.holdout_day
                    else test_partition(str(flow_id))
                )
                if is_test:
                    test_seen[target] += 1
                    slot = reservoir_slot(
                        sum(test_seen.values()), args.test_size, rng
                    )
                    if slot is not None:
                        item = (
                            feature_vector(record, feature_names),
                            target,
                            path.stem,
                        )
                        if slot == len(test):
                            test.append(item)
                        else:
                            test[slot] = item
                else:
                    train_seen[target] += 1
                    slot = reservoir_slot(
                        train_seen[target], args.train_per_class, rng
                    )
                    if slot is not None:
                        vector = feature_vector(record, feature_names)
                        if slot == len(train[target]):
                            train[target].append(vector)
                        else:
                            train[target][slot] = vector
        print(
            f"Read {path.name}: {rows_by_file[path.stem]:,} rows",
            flush=True,
        )

    if not all(train.values()) or len({item[1] for item in test}) < 2:
        raise ValueError(
            "Both classes must be represented in training and test samples"
        )

    x_train = np.stack(train[0] + train[1])
    y_train = np.array(
        [0] * len(train[0]) + [1] * len(train[1]), dtype=np.uint8
    )
    x_test = np.stack([item[0] for item in test])
    y_test = np.array([item[1] for item in test], dtype=np.uint8)

    pipeline = make_pipeline(
        SimpleImputer(strategy="median"),
        RandomForestClassifier(
            n_estimators=60,
            max_depth=14,
            min_samples_leaf=5,
            random_state=SEED,
            n_jobs=-1,
        ),
    )
    print(
        f"Training on {len(y_train):,} rows; "
        f"testing on {len(y_test):,} rows",
        flush=True,
    )
    pipeline.fit(x_train, y_train)
    probability = pipeline.predict_proba(x_test)[:, 1]
    prediction = (probability >= 0.5).astype(np.uint8)
    matrix = confusion_matrix(y_test, prediction, labels=[0, 1])

    results = {
        "task": "binary BENIGN versus attack classification",
        "source": "locally prepared CIC-IDS2017 improved JSONL",
        "target": "evaluation_label != BENIGN",
        "feature_count": len(feature_names),
        "feature_names": feature_names,
        "partition": (
            f"holdout day {args.holdout_day}; train on the other days"
            if args.holdout_day
            else "80/20 deterministic hash of flow_id; "
                 "same flow_id stays in one part"
        ),
        "sampling": (
            "uniform reservoir within each training class; "
            "uniform reservoir on whole test partition"
        ),
        "seed": SEED,
        "rows_by_file": dict(rows_by_file),
        "partition_counts": {
            "train": dict(train_seen),
            "test": dict(test_seen),
        },
        "sample_counts": {
            "train": {
                "benign": len(train[0]),
                "attack": len(train[1]),
            },
            "test": {
                "benign": int((y_test == 0).sum()),
                "attack": int((y_test == 1).sum()),
            },
        },
        "model": (
            "RandomForestClassifier(n_estimators=60, "
            "max_depth=14, min_samples_leaf=5)"
        ),
        "sklearn_version": sklearn.__version__,
        "metrics": {
            "accuracy": accuracy_score(y_test, prediction),
            "balanced_accuracy": balanced_accuracy_score(y_test, prediction),
            "precision_attack": precision_score(
                y_test, prediction, zero_division=0
            ),
            "recall_attack": recall_score(y_test, prediction, zero_division=0),
            "f1_attack": f1_score(y_test, prediction, zero_division=0),
            "average_precision_attack": average_precision_score(
                y_test, probability
            ),
            "confusion_matrix_benign_attack": matrix.tolist(),
        },
        "limitations": [
            "Training and test data come from the same historical dataset; "
            "real-network performance is unknown.",
            "The test set is a sample, not the complete held-out partition.",
            "Binary classification does not distinguish attack families "
            "or novel attacks.",
        ],
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    suffix = f"_{args.holdout_day}_holdout" if args.holdout_day else ""
    if not args.holdout_day:
        joblib.dump(
            {"pipeline": pipeline, "feature_names": feature_names},
            args.output_dir / "baseline.joblib",
        )
    (args.output_dir / f"baseline_metrics{suffix}.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(
        json.dumps(results["sample_counts"], ensure_ascii=False), flush=True
    )
    print(
        json.dumps(results["metrics"], ensure_ascii=False, indent=2),
        flush=True,
    )


if __name__ == "__main__":
    main()
