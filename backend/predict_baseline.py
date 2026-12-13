"""Run the locally trained baseline on prepared JSONL flow records."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import orjson


def main() -> None:
    """Print predictions for prepared flow records."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path, help="Prepared JSONL file")
    parser.add_argument(
        "--model", type=Path, default=Path("models/baseline.joblib")
    )
    parser.add_argument("--limit", type=int, default=3)
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive")

    # Load only artifacts created locally by backend/train_baseline.py.
    artifact = joblib.load(args.model)
    pipeline = artifact["pipeline"]
    features = artifact["feature_names"]
    with args.jsonl.open("rb") as source:
        for line_number, line in enumerate(source, start=1):
            if line_number > args.limit:
                break
            record = orjson.loads(line)
            vector = np.array(
                [[
                    np.nan if record.get(name) is None else float(record[name])
                    for name in features
                ]],
                dtype=np.float64,
            )
            probability = float(pipeline.predict_proba(vector)[0, 1])
            result = {
                "line": line_number,
                "flow_id": record.get("flow_id"),
                "model_prediction": (
                    "attack" if probability >= 0.5 else "benign"
                ),
                "attack_probability": probability,
            }
            print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
