"""Shared ML input validation and stage-5 decisions for CLI and evaluation."""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

import numpy as np

from backend.inference import BehaviorContext, decide


FORBIDDEN_FEATURES = {
    "label", "evaluation_label", "attempted_category", "flow_id",
    "id", "timestamp", "src_ip", "dst_ip", "src_port",
}


def predict_records(
    records: Sequence[Mapping[str, Any]], artifact: Mapping[str, Any],
    context: BehaviorContext, *, threshold: float = 0.5,
    uncertainty_margin: float = 0.1,
) -> list[dict[str, Any]]:
    """Keep missing/imputed inputs visible and abstain if every feature is absent.

    A broken model artifact or a failing pipeline raises an error. Missing flow
    data and invalid per-row scores produce explicit uncertainty instead.
    """
    features = artifact["feature_names"]
    if (
        not isinstance(features, list) or not features
        or not all(isinstance(name, str) and name for name in features)
        or len(set(features)) != len(features)
        or FORBIDDEN_FEATURES.intersection(features)
    ):
        raise ValueError("Invalid model features: expected unique numeric feature names without labels or metadata")
    pipeline = artifact["pipeline"]
    classes = list(pipeline.classes_)
    if len(classes) != 2 or set(classes) != {0, 1}:
        raise ValueError("Expected binary model classes 0 (benign) and 1 (attack)")
    attack_column = classes.index(1)
    missing_by_row: list[list[str]] = []
    vectors = []
    scored_indices = []
    for index, record in enumerate(records):
        values = []
        missing = []
        for name in features:
            value = record.get(name)
            try:
                number = float(value) if value is not None and not isinstance(value, bool) else math.nan
            except (TypeError, ValueError, OverflowError):
                number = math.nan
            if not math.isfinite(number):
                number = math.nan
                missing.append(name)
            values.append(number)
        missing_by_row.append(missing)
        if len(missing) != len(features):
            vectors.append(values)
            scored_indices.append(index)
    scores: list[float | None] = [None] * len(records)
    problems: list[list[str]] = [[] for _ in records]
    if vectors:
        probabilities = np.asarray(pipeline.predict_proba(np.asarray(vectors, dtype=np.float64)))
        if probabilities.shape != (len(vectors), 2):
            raise ValueError("Unexpected predict_proba shape")
        for index, probabilities_row in zip(scored_indices, probabilities):
            if (
                np.isfinite(probabilities_row).all()
                and (probabilities_row >= 0).all() and (probabilities_row <= 1).all()
                and np.isclose(probabilities_row.sum(), 1)
            ):
                scores[index] = float(probabilities_row[attack_column])
            else:
                problems[index].append("invalid_model_score")
    results = []
    for index, record in enumerate(records):
        if len(missing_by_row[index]) == len(features):
            problems[index].append("all_model_features_missing")
        results.append(decide(
            record, scores[index], context, threshold=threshold,
            uncertainty_margin=uncertainty_margin,
            missing_features=missing_by_row[index], model_issues=problems[index],
        ))
    return results
