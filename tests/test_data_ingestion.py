"""Perception must preserve source data and make quality problems explicit."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from backend.data_ingestion import CsvIntakeError, audit_csv, export_jsonl, main


class DataIngestionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "flows.csv"
        self.output = self.root / "flows.jsonl"

    def write(self, header: list[str], rows: list[list[str]], *, delimiter: str = ",") -> None:
        with self.source.open("w", encoding="utf-8-sig", newline="") as destination:
            writer = csv.writer(destination, delimiter=delimiter)
            writer.writerow(header)
            writer.writerows(rows)

    def test_bom_separator_types_nulls_and_duplicate_reporting(self) -> None:
        self.write(["Flow Duration", "Flow Bytes/s", "Label", "Attempted Category"], [
            ["1000", "NaN", "Attack", "-1"],
            ["2000", "", "Attempted", "1"],
            ["1000", "NaN", "Attack", "-1"],
        ], delimiter=";")
        audit = audit_csv(self.source, "Label")
        result = export_jsonl(self.source, self.output, audit, attempted_as_benign=True)
        records = [json.loads(line) for line in self.output.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(audit.delimiter, ";")
        self.assertEqual(audit.duplicate_row_count, 1)
        self.assertEqual(audit.empty_cell_count, 1)
        self.assertEqual(result["nonfinite_values_written_as_null"], 2)
        self.assertEqual(len(records), 3)  # Duplicates are reported, not silently deleted.
        self.assertEqual(records[0]["flow_duration"], 1000)
        self.assertIsNone(records[0]["flow_bytes_s"])
        self.assertEqual(records[1]["label"], "Attempted")
        self.assertEqual(records[1]["evaluation_label"], "BENIGN")

    def test_ambiguous_headers_are_audited_but_not_exported(self) -> None:
        for header in (["A", "A", "A_2"], ["Flow Bytes/s", "Flow Bytes s"], ["", "value"]):
            with self.subTest(header=header):
                self.write(list(header), [["1"] * len(header)])
                audit = audit_csv(self.source)
                names = [column.normalized_name for column in audit.columns]
                self.assertEqual(len(names), len(set(names)))
                self.output.write_text("previous output", encoding="utf-8")
                with self.assertRaises(CsvIntakeError):
                    export_jsonl(self.source, self.output, audit)
                self.assertEqual(self.output.read_text(encoding="utf-8"), "previous output")

    def test_unselected_reference_labels_are_never_candidate_features(self) -> None:
        self.write(["Label", "Class", "Target", "Evaluation Label", "Flow Duration"], [["A", "B", "1", "C", "1000"]])
        for selected in (None, "Class"):
            audit = audit_csv(self.source, selected)
            self.assertEqual([column.normalized_name for column in audit.columns if column.role == "candidate_feature"], ["flow_duration"])

    def test_selected_label_is_used_when_other_reference_columns_exist(self) -> None:
        self.write(["Label", "Class", "Attempted Category"], [["First", "Selected", "-1"]])
        audit = audit_csv(self.source, "Class")
        export_jsonl(self.source, self.output, audit, attempted_as_benign=True)
        self.assertEqual(json.loads(self.output.read_text())["evaluation_label"], "Selected")

    def test_invalid_attempted_value_does_not_create_benign_or_partial_output(self) -> None:
        for value in ("", "NaN", "Infinity", "-Infinity", "unknown"):
            with self.subTest(value=value):
                self.write(["Value", "Label", "Attempted Category"], [["1", "Attack", "-1"], ["2", "Attack", value]])
                self.output.write_text("previous output", encoding="utf-8")
                with self.assertRaises(CsvIntakeError):
                    export_jsonl(self.source, self.output, audit_csv(self.source, "Label"), attempted_as_benign=True)
                self.assertEqual(self.output.read_text(encoding="utf-8"), "previous output")
                self.assertFalse(list(self.root.glob("*.tmp")))

    def test_missing_truth_or_reserved_output_label_is_not_silently_accepted(self) -> None:
        cases = [
            (["Label", "Attempted Category"], [["", "-1"]]),
            (["Label", "Evaluation Label", "Attempted Category"], [["Attack", "Original", "1"]]),
        ]
        for header, rows in cases:
            self.write(header, rows)
            with self.assertRaises(CsvIntakeError):
                export_jsonl(self.source, self.output, audit_csv(self.source, "Label"), attempted_as_benign=True)

    def test_changed_source_is_not_exported_using_stale_audit(self) -> None:
        self.write(["A", "B"], [["1", "2"]])
        audit = audit_csv(self.source)
        for header, row in [(["B", "A"], ["1", "2"]), (["A", "B"], ["9", "2"])]:
            self.write(header, [row])
            self.output.write_text("previous output", encoding="utf-8")
            with self.assertRaises(CsvIntakeError):
                export_jsonl(self.source, self.output, audit)
            self.assertEqual(self.output.read_text(encoding="utf-8"), "previous output")

    def test_invalid_rows_do_not_influence_feature_type(self) -> None:
        self.write(["Flow Duration", "Label"], [["1000", "BENIGN"], ["unexpected text", "Attack", "extra"]])
        audit = audit_csv(self.source, "Label")
        self.assertEqual(audit.malformed_row_count, 1)
        self.assertEqual(audit.columns[0].inferred_type, "numeric")
        self.assertEqual(audit.label_counts, {"BENIGN": 1})

    def test_cli_cannot_overwrite_source_or_mix_output_paths(self) -> None:
        self.write(["Value", "Label"], [["1", "BENIGN"]])
        original = self.source.read_bytes()
        for extra in (["--output", str(self.source)], ["--processed-output", str(self.source)], ["--output", str(self.output), "--processed-output", str(self.output)]):
            with patch("sys.argv", ["data_ingestion.py", str(self.source), *extra]), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main()
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(self.source.read_bytes(), original)

    def test_cli_creates_output_directories(self) -> None:
        self.write(["Value", "Label"], [["1", "BENIGN"]])
        report = self.root / "audit" / "day.json"
        processed = self.root / "processed" / "day.jsonl"
        with patch("sys.argv", ["data_ingestion.py", str(self.source), "--output", str(report), "--processed-output", str(processed)]):
            self.assertEqual(main(), 0)
        self.assertEqual(json.loads(report.read_text())["processing"]["written_rows"], 1)
        self.assertEqual(json.loads(processed.read_text())["value"], 1)

    def test_unlabeled_data_can_be_prepared_without_evaluation_policy(self) -> None:
        self.write(["Flow Duration", "Protocol"], [["1000", "6"]])
        audit = audit_csv(self.source)
        export_jsonl(self.source, self.output, audit)
        record = json.loads(self.output.read_text())
        self.assertNotIn("evaluation_label", record)
        self.assertEqual(record["protocol"], 6)

    def test_missing_empty_invalid_encoding_and_broken_csv_fail_explicitly(self) -> None:
        with self.assertRaises(CsvIntakeError):
            audit_csv(self.source)
        for content in (b"", b"\n", b"Value,Label\n\xff,BENIGN\n", b'Value,Label\n"unterminated'):
            with self.subTest(content=content):
                self.source.write_bytes(content)
                with self.assertRaises(CsvIntakeError):
                    audit_csv(self.source)

    def test_source_change_during_export_does_not_publish_output(self) -> None:
        self.write(["Value", "Label"], [["1", "BENIGN"]])
        audit = audit_csv(self.source)
        with patch("backend.data_ingestion._sha256", side_effect=[audit.sha256, "changed"]):
            with self.assertRaises(CsvIntakeError):
                export_jsonl(self.source, self.output, audit)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob("*.tmp")))


if __name__ == "__main__":
    unittest.main()
