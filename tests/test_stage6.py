"""Stage-6 acceptance: intake, real model, rules and a portable HTML result."""

import io
import json
from contextlib import redirect_stdout
from html.parser import HTMLParser
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline
from sklearn.tree import DecisionTreeClassifier

from backend.data_ingestion import audit_csv, export_jsonl
from backend.report_html import analyze, main, render_report
from test_system_pipeline import csv_row, write_csv


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.cards = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        if tag == "article":
            self.cards += 1
        for key, _ in attrs:
            if key.startswith("on"):
                raise AssertionError("Executable event attribute in report")


class Stage6Tests(unittest.TestCase):
    def test_csv_model_rules_to_html_and_incomplete_context(self) -> None:
        pipeline = make_pipeline(SimpleImputer(), DecisionTreeClassifier(random_state=42))
        pipeline.fit([[1000], [100000]], [0, 1])
        artifact = {"pipeline": pipeline, "feature_names": ["flow_duration"]}
        malicious = '<script>alert("test")</script>'
        rows = [csv_row(malicious, port=1000)] + [
            csv_row(f"scan-{p}", port=p) for p in range(1001, 1050)
        ] + [csv_row("normal", target="10.0.0.3"),
             csv_row("ml-alert", target="10.0.0.4", duration="100000"),
             csv_row("missing", target="10.0.0.5", duration="")]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, processed = root / "flows.csv", root / "flows.jsonl"
            write_csv(source, rows)
            export_jsonl(source, processed, audit_csv(source, label_column="Label"))
            # Even one displayed result must use all 50 scan flows as context.
            first = analyze(processed, artifact, limit=1)
            self.assertEqual(first[0]["result"]["matched_rules"], ["K1"])
            self.assertEqual(first[0]["result"]["decision"], "alert")
            partial = analyze(processed, artifact, limit=1, complete=False)
            self.assertEqual(partial[0]["result"]["decision"], "review")
            items = analyze(processed, artifact, limit=100)
            self.assertEqual([x["result"]["decision"] for x in items[-3:]], ["observe", "alert", "review"])
            page = render_report(items, '<img src=x onerror="bad()">')
            parsed = PageParser()
            parsed.feed(page)
            self.assertEqual(parsed.cards, 53)
            self.assertNotIn("script", parsed.tags)
            self.assertNotIn("img", parsed.tags)
            self.assertNotIn(malicious, page)
            self.assertIn("&lt;script&gt;", page)
            for label in ("Wynik ML", "Wniosek", "Decyzja", "Brak rozstrzygnięcia", "Nie blokuje ruchu"):
                self.assertIn(label, page)

    def test_cli_writes_self_contained_demo(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            with patch("sys.argv", ["report_html", "--demo", "--output", str(output)]), redirect_stdout(io.StringIO()):
                main()
            page = output.read_text(encoding="utf-8")
            parsed = PageParser()
            parsed.feed(page)
            self.assertEqual(parsed.cards, 10)
            self.assertIn("Wyniki ML są symulowane", page)
            self.assertIn("@media print", page)
            self.assertNotIn("link", parsed.tags)
            self.assertNotIn("script", parsed.tags)

    def test_cli_rejects_input_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "flows.html"
            original = json.dumps({"flow_id": "untouched"})
            source.write_text(original, encoding="utf-8")
            with patch("sys.argv", ["report_html", "--input", str(source), "--output", str(source)]), self.assertRaises(SystemExit), patch("sys.stderr", io.StringIO()):
                main()
            self.assertEqual(source.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
