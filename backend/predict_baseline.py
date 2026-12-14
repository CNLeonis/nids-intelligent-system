"""Run ML and behavior rules together on prepared JSONL flow records."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import orjson

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.inference import BehaviorContext
from backend.prediction import predict_records


def main() -> None:
    """Print predictions for prepared flow records."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl", type=Path, help="Prepared JSONL file")
    parser.add_argument(
        "--model", type=Path, default=Path("models/baseline.joblib")
    )
    parser.add_argument("--limit", type=int, default=3, help="Results to print; context uses the entire file")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--uncertainty-margin", type=float, default=0.1)
    parser.add_argument("--incomplete-context", action="store_true", help="Input is a partial batch; do not treat rule windows as complete")
    args = parser.parse_args()
    if args.limit < 1:
        parser.error("--limit must be positive")
    if not 0 <= args.threshold <= 1 or not 0 <= args.uncertainty_margin <= 0.5:
        parser.error("Threshold must be in [0, 1] and uncertainty margin in [0, 0.5]")

    # Load only artifacts created locally by backend/train_baseline.py.
    artifact = joblib.load(args.model)
    context = BehaviorContext.from_jsonl(args.jsonl, complete=not args.incomplete_context)
    with args.jsonl.open("rb") as source:
        for line_number, line in enumerate(source, start=1):
            if line_number > args.limit:
                break
            record = orjson.loads(line)
            decision = predict_records(
                [record], artifact, context, threshold=args.threshold,
                uncertainty_margin=args.uncertainty_margin,
            )[0]
            result = {
                "line": line_number,
                "flow_id": record.get("flow_id"),
                **decision,
            }
            print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
