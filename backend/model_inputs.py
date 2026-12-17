"""Shared contracts for model features and historical training/evaluation truth."""

from __future__ import annotations

from typing import Any

from backend.data_ingestion import LABEL_COLUMNS, METADATA_COLUMNS, normalize_column


FORBIDDEN_FEATURES = LABEL_COLUMNS | METADATA_COLUMNS


def validate_feature_names(value: Any) -> list[str]:
    """Require ordered, unique normalized feature names without reference data."""
    if (
        not isinstance(value, list) or not value
        or not all(isinstance(name, str) and name and normalize_column(name) == name for name in value)
        or len(set(value)) != len(value)
        or FORBIDDEN_FEATURES.intersection(value)
    ):
        raise ValueError("Invalid model features: expected unique normalized names without labels or metadata")
    return [str(name) for name in value]


def binary_target(label: Any) -> int:
    """Missing or malformed truth must never be silently interpreted as attack."""
    if not isinstance(label, str) or not label.strip() or label != label.strip():
        raise ValueError("evaluation_label must be a nonempty, stripped string")
    return int(label != "BENIGN")


def flow_identity(value: Any) -> str:
    """Validate the grouping key before assigning a flow to a partition."""
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError("flow_id must be a nonempty, stripped string")
    return value
