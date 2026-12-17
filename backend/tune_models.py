"""Compare scaling, Random Forest and gradient boosting.

Run from the repository root: python backend/tune_models.py
Thursday is held out as a whole day. Other days are partitioned by flow_id
into training and validation. Candidates are ranked by attack-class F1 on
validation only, then the selected pipeline is evaluated once on Thursday.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Any, TypedDict

import joblib
import numpy as np
import orjson
import sklearn
from sklearn.ensemble import (
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    fbeta_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import StandardScaler

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.train_baseline import feature_vector, reservoir_slot
from backend.model_inputs import binary_target, flow_identity, validate_feature_names


SEED = 42


class Metrics(TypedDict):
    """Classification metrics for the attack class."""

    accuracy: float
    balanced_accuracy: float
    precision_attack: float
    recall_attack: float
    f1_attack: float
    f2_attack: float
    average_precision_attack: float
    confusion_matrix_benign_attack: list[list[int]]


class SampleData(TypedDict):
    """Sampled arrays and source counts for model comparison."""

    arrays: dict[str, np.ndarray]
    counts_by_day: dict[str, int]
    partition_counts: dict[str, dict[int, int]]


def metrics(y: np.ndarray, probability: np.ndarray) -> Metrics:
    """Calculate binary metrics at the fixed 0.5 threshold."""
    prediction = (probability >= 0.5).astype(np.uint8)
    return {
        "accuracy": float(accuracy_score(y, prediction)),
        "balanced_accuracy": float(balanced_accuracy_score(y, prediction)),
        "precision_attack": float(
            precision_score(y, prediction, zero_division=0)
        ),
        "recall_attack": float(recall_score(y, prediction, zero_division=0)),
        "f1_attack": float(f1_score(y, prediction, zero_division=0)),
        "f2_attack": float(
            fbeta_score(y, prediction, beta=2, zero_division=0)
        ),
        "average_precision_attack": float(
            average_precision_score(y, probability)
        ),
        "confusion_matrix_benign_attack": confusion_matrix(
            y, prediction, labels=[0, 1]
        ).tolist(),
    }


def partition(flow_id: str) -> str:
    """Choose training or validation from a stable flow ID hash."""
    digest = hashlib.blake2b(flow_id.encode("utf-8"), digest_size=8).digest()
    return "validation" if int.from_bytes(digest, "big") % 5 == 0 else "train"


def sample_data(
    data_dir: Path, audit_path: Path, *, train_per_class: int = 40_000,
    validation_size: int = 25_000, test_size: int = 30_000,
) -> SampleData:
    """Sample training, validation and Thursday test records."""
    if min(train_per_class, validation_size, test_size) < 1:
        raise ValueError("Sample sizes must be positive")
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    features = validate_feature_names([
        column["normalized_name"]
        for column in audit["columns"]
        if column["role"] == "candidate_feature"
    ])
    paths = sorted(data_dir.glob("*.jsonl"))
    expected_days = {
        "monday", "tuesday", "wednesday", "thursday", "friday"
    }
    if {path.stem for path in paths} != expected_days:
        raise ValueError("Expected all five prepared daily files")

    # A test/validation row must not consume randomness used for training.
    generators = {name: random.Random(SEED + offset) for offset, name in enumerate(("train", "validation", "test"))}
    train: dict[int, list[np.ndarray]] = {0: [], 1: []}
    validation: list[tuple[np.ndarray, int]] = []
    test: list[tuple[np.ndarray, int]] = []
    seen: dict[str, Counter[int]] = {
        "train": Counter(),
        "validation": Counter(),
        "test": Counter(),
    }
    counts_by_day: Counter[str] = Counter()
    capacities = {"train": train_per_class, "validation": validation_size, "test": test_size}

    for path in paths:
        with path.open("rb") as source:
            for line_number, line in enumerate(source, 1):
                record = orjson.loads(line)
                try:
                    target = binary_target(record.get("evaluation_label"))
                    flow_id = flow_identity(record.get("flow_id"))
                except ValueError as error:
                    raise ValueError(f"{path}:{line_number}: {error}") from error
                part = (
                    "test" if path.stem == "thursday"
                    else partition(flow_id)
                )
                counts_by_day[path.stem] += 1
                seen[part][target] += 1

                if part == "train":
                    slot = reservoir_slot(
                        seen[part][target], capacities[part], generators[part]
                    )
                    if slot is not None:
                        vector = feature_vector(record, features)
                        if slot == len(train[target]):
                            train[target].append(vector)
                        else:
                            train[target][slot] = vector
                else:
                    destination = validation if part == "validation" else test
                    slot = reservoir_slot(
                        sum(seen[part].values()), capacities[part], generators[part]
                    )
                    if slot is not None:
                        item = (feature_vector(record, features), target)
                        if slot == len(destination):
                            destination.append(item)
                        else:
                            destination[slot] = item
        print(
            f"Read {path.name}: {counts_by_day[path.stem]:,} rows",
            flush=True,
        )

    if (
        not all(train.values())
        or len({y for _, y in validation}) < 2
        or len({y for _, y in test}) < 2
    ):
        raise ValueError("Both classes must be represented in all samples")
    arrays = {
        "X_train": np.stack(train[0] + train[1]),
        "y_train": np.array(
            [0] * len(train[0]) + [1] * len(train[1]), dtype=np.uint8
        ),
        "X_validation": np.stack([x for x, _ in validation]),
        "y_validation": np.array([y for _, y in validation], dtype=np.uint8),
        "X_test": np.stack([x for x, _ in test]),
        "y_test": np.array([y for _, y in test], dtype=np.uint8),
        "feature_names": np.array(features),
    }
    return {
        "arrays": arrays,
        "counts_by_day": dict(counts_by_day),
        "partition_counts": {k: dict(v) for k, v in seen.items()},
    }


def candidate_specs() -> list[tuple[str, bool, object]]:
    """Build the finite set of model configurations to compare."""
    def forest(trees: int, depth: int, leaf: int) -> RandomForestClassifier:
        return RandomForestClassifier(
            n_estimators=trees,
            max_depth=depth,
            min_samples_leaf=leaf,
            random_state=SEED,
            n_jobs=-1,
        )

    def boosting(
        iterations: int, leaves: int, rate: float
    ) -> HistGradientBoostingClassifier:
        return HistGradientBoostingClassifier(
            max_iter=iterations,
            max_leaf_nodes=leaves,
            learning_rate=rate,
            early_stopping=False,
            random_state=SEED,
        )

    return [
        ("rf_60_depth14_leaf5", False, forest(60, 14, 5)),
        ("rf_60_depth14_leaf5_scaled", True, forest(60, 14, 5)),
        ("rf_60_depth10_leaf5", False, forest(60, 10, 5)),
        ("rf_120_depth14_leaf5", False, forest(120, 14, 5)),
        ("rf_120_depth20_leaf2", False, forest(120, 20, 2)),
        ("hgb_100_leaf31_lr010", False, boosting(100, 31, 0.1)),
        ("hgb_100_leaf31_lr010_scaled", True, boosting(100, 31, 0.1)),
        ("hgb_200_leaf31_lr005", False, boosting(200, 31, 0.05)),
        ("hgb_150_leaf15_lr010", False, boosting(150, 15, 0.1)),
        (
            "logistic_scaled_c1", True,
            LogisticRegression(C=1.0, max_iter=1000, random_state=SEED),
        ),
    ]


def select_model(
    x_train: np.ndarray, y_train: np.ndarray,
    x_val: np.ndarray, y_val: np.ndarray, *,
    candidates: list[tuple[str, bool, object]] | None = None,
) -> tuple[str, Pipeline, list[dict[str, Any]]]:
    """Fit preprocessing on training only and select by validation; no test input."""
    comparisons: list[dict[str, Any]] = []
    selected = None
    best_key = None
    for name, scaled, estimator in (candidate_specs() if candidates is None else candidates):
        steps = [SimpleImputer(strategy="median")]
        if scaled:
            steps.append(StandardScaler())
        steps.append(estimator)
        pipeline = make_pipeline(*steps)
        pipeline.fit(x_train, y_train)
        val_metrics = metrics(y_val, pipeline.predict_proba(x_val)[:, 1])
        comparisons.append({
            "name": name,
            "scaled": scaled,
            "validation": val_metrics,
        })
        key = (
            val_metrics["f1_attack"],
            val_metrics["recall_attack"],
            val_metrics["precision_attack"],
        )
        if best_key is None or key > best_key:
            best_key = key
            selected = (name, pipeline)
        print(
            f"{name}: F1={val_metrics['f1_attack']:.5f} "
            f"recall={val_metrics['recall_attack']:.5f} "
            f"precision={val_metrics['precision_attack']:.5f}",
            flush=True,
        )

    if selected is None:
        raise ValueError("At least one model candidate is required")
    selected_name, selected_pipeline = selected
    return selected_name, selected_pipeline, comparisons


def main() -> None:
    """Select a model on validation and assess it on Thursday."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("data/processed"))
    parser.add_argument("--audit", type=Path, default=Path("data/audit/monday.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("models"))
    parser.add_argument("--train-per-class", type=int, default=40_000)
    parser.add_argument("--validation-size", type=int, default=25_000)
    parser.add_argument("--test-size", type=int, default=30_000)
    args = parser.parse_args()
    if min(args.train_per_class, args.validation_size, args.test_size) < 1:
        parser.error("Sample sizes must be positive")
    sample = sample_data(
        args.data_dir, args.audit, train_per_class=args.train_per_class,
        validation_size=args.validation_size, test_size=args.test_size,
    )
    arrays = sample["arrays"]
    source_counts = {key: sample[key] for key in ("counts_by_day", "partition_counts")}
    x_train, y_train = arrays["X_train"], arrays["y_train"]
    x_val, y_val = arrays["X_validation"], arrays["y_validation"]
    x_test, y_test = arrays["X_test"], arrays["y_test"]
    feature_names = arrays["feature_names"].tolist()
    print(f"Samples: train={len(y_train):,}, validation={len(y_val):,}, Thursday test={len(y_test):,}", flush=True)
    selected_name, selected_pipeline, comparisons = select_model(x_train, y_train, x_val, y_val)
    final_metrics = metrics(
        y_test, selected_pipeline.predict_proba(x_test)[:, 1]
    )
    result = {
        "task": "binary BENIGN versus attack classification",
        "source": "locally prepared CIC-IDS2017 improved JSONL",
        "feature_count": len(feature_names),
        "feature_names": feature_names,
        "seed": SEED,
        "sampling_rng_policy": "independent_train_validation_test_v1",
        "sampling_seeds": {"train": SEED, "validation": SEED + 1, "test": SEED + 2},
        "selection_rule": (
            "highest attack-class F1 on validation, then recall, "
            "then precision; threshold fixed at 0.5"
        ),
        "split": (
            "Thursday is a whole-day final test; other days split "
            "80/20 by deterministic flow_id hash into train/validation"
        ),
        "sampling": (
            f"{args.train_per_class:,} per class in train; {args.validation_size:,} natural-prevalence "
            f"validation; {args.test_size:,} natural-prevalence Thursday test"
        ),
        "sample_counts": {
            "train": {
                "benign": int((y_train == 0).sum()),
                "attack": int((y_train == 1).sum()),
            },
            "validation": {
                "benign": int((y_val == 0).sum()),
                "attack": int((y_val == 1).sum()),
            },
            "test": {
                "benign": int((y_test == 0).sum()),
                "attack": int((y_test == 1).sum()),
            },
        },
        "source_counts": source_counts,
        "sklearn_version": sklearn.__version__,
        "candidates": comparisons,
        "selected": selected_name,
        "thursday_test": final_metrics,
        "limitations": [
            "This is a finite candidate search, not proof of global "
            "optimality.",
            "Validation shares historical dataset conditions with "
            "training; Thursday is a different day but the same dataset.",
            "Performance on a live network or completely new attack "
            "families is not established.",
        ],
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {"pipeline": selected_pipeline, "feature_names": feature_names},
        args.output_dir / "selected_model.joblib",
    )
    (args.output_dir / "tuning_results.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print("Selected:", selected_name, flush=True)
    print(
        "Thursday test:",
        json.dumps(final_metrics, ensure_ascii=False),
        flush=True,
    )


if __name__ == "__main__":
    main()
