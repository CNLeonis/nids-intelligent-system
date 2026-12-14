"""Stage-1 acceptance: real CSV intake through ML/rules to explained CLI output.

Synthetic traffic and a tiny fitted tree verify component integration, not
attack detection quality. The experiment does not use or modify CIC-IDS2017.
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import joblib
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from sklearn.tree import DecisionTreeClassifier

from backend.data_ingestion import CsvIntakeError, audit_csv, export_jsonl
from backend.evaluate_day import evaluate_day
from backend.predict_baseline import main as predict_main


HEADER = [
    "Flow ID", "Timestamp", "Src IP", "Dst IP", "Src Port", "Dst Port",
    "Protocol", "Flow Duration", "Label", "Attempted Category",
]


def csv_row(
    flow_id: str, *, target: str = "10.0.0.2", port: int = 443,
    duration: str = "1000", label: str = "BENIGN", attempted: str = "-1",
) -> list[str]:
    return [
        flow_id, "2026-12-14 10:00:00", "10.0.0.1", target, "40000",
        str(port), "6", duration, label, attempted,
    ]


def write_csv(path: Path, rows: list[list[str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as destination:
        writer = csv.writer(destination)
        writer.writerow(HEADER)
        writer.writerows(rows)


class SystemPipelineTests(unittest.TestCase):
    def test_csv_to_model_rules_decision_and_user_output(self) -> None:
        rows = [
            csv_row(f"scan-{port}", port=port, label="SyntheticScan")
            for port in range(1000, 1050)
        ] + [
            csv_row("normal", target="10.0.0.3"),
            csv_row("model-alert", target="10.0.0.4", duration="100000", label="SyntheticAttack"),
            csv_row("missing-feature", target="10.0.0.5", duration=""),
            csv_row("nonfinite-feature", target="10.0.0.6", duration="Infinity", label="SyntheticAttempt", attempted="1"),
        ]
        pipeline = make_pipeline(SimpleImputer(), DecisionTreeClassifier(max_depth=1, random_state=42))
        pipeline.fit([[1000], [100000]], [0, 1])
        artifact = {"pipeline": pipeline, "feature_names": ["flow_duration"]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "flows.csv"
            processed = root / "flows.jsonl"
            model_path = root / "model.joblib"
            write_csv(source, rows)
            original = source.read_bytes()

            audit = audit_csv(source, label_column="Label")
            self.assertEqual(audit.row_count, 54)
            self.assertEqual(audit.malformed_row_count, 0)
            self.assertEqual(audit.empty_cell_count, 1)
            self.assertEqual(sum(column.nonfinite_values for column in audit.columns), 1)
            exported = export_jsonl(source, processed, audit, attempted_as_benign=True)
            self.assertEqual(exported["written_rows"], 54)
            self.assertEqual(exported["nonfinite_values_written_as_null"], 1)
            self.assertEqual(exported["attempted_relabelled_rows"], 1)
            self.assertEqual(source.read_bytes(), original)
            records = [json.loads(line) for line in processed.read_text(encoding="utf-8").splitlines()]
            self.assertIsNone(records[-1]["flow_duration"])
            self.assertEqual(records[-1]["label"], "SyntheticAttempt")
            self.assertEqual(records[-1]["evaluation_label"], "BENIGN")

            joblib.dump(artifact, model_path)
            output = io.StringIO()
            with patch("sys.argv", ["predict_baseline.py", str(processed), "--model", str(model_path), "--limit", "54"]), redirect_stdout(output):
                predict_main()
            results = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(len(results), 54)
            for result in results[:50]:
                self.assertEqual(result["model_prediction"], "benign")
                self.assertEqual(result["matched_rules"], ["K1"])
                self.assertEqual(result["decision"], "alert")
                self.assertTrue(result["rules_changed_prediction"])
            self.assertEqual(results[50]["decision"], "observe")
            self.assertEqual(results[51]["decision_source"], "model")
            self.assertEqual(results[51]["decision"], "alert")
            for result in results[52:]:
                self.assertEqual(result["model_prediction"], "unavailable")
                self.assertEqual(result["inference"]["conclusion"], "inconclusive")
                self.assertEqual(result["decision"], "review")
            for line_number, result in enumerate(results, 1):
                self.assertEqual(result["line"], line_number)
                self.assertEqual(result["flow_id"], rows[line_number - 1][0])
                self.assertTrue(result["reasons"])
                self.assertTrue(result["action_plan"])
                self.assertEqual(result["action_execution"], "recommendation_only")
            report = evaluate_day(processed, artifact, batch_size=7)
            self.assertEqual(report["row_count"], 54)
            self.assertEqual(report["decision_counts"], {"alert": 51, "observe": 1, "review": 2})
            self.assertEqual(report["rule_effect"]["changed_predictions"], 50)

    def test_bad_width_is_reported_and_source_cannot_be_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "flows.csv"
            processed = Path(directory) / "flows.jsonl"
            write_csv(source, [csv_row("valid"), ["malformed"]])
            original = source.read_bytes()
            audit = audit_csv(source, label_column="Label")
            self.assertEqual(audit.malformed_row_count, 1)
            result = export_jsonl(source, processed, audit, attempted_as_benign=True)
            self.assertEqual(result["skipped_malformed_rows"], 1)
            self.assertEqual(result["written_rows"], 1)
            with self.assertRaises(CsvIntakeError):
                export_jsonl(source, source, audit)
            self.assertEqual(source.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
