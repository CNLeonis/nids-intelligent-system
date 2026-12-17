"""Document failure modes and verify that failed analysis cannot claim success."""

import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from backend.inference import BehaviorContext, decide
from backend.report_html import main
from test_behavior_knowledge import flow
from test_inference import ScoreModel


class Stage7Tests(unittest.TestCase):
    def test_authorized_scan_can_produce_false_alarm_but_not_automatic_block(self) -> None:
        # Ground truth is synthetic: an administrator authorized this scan.
        records = [flow(destination_port=p, label="BENIGN") for p in range(1000, 1050)]
        result = decide(records[0], 0.1, BehaviorContext.from_records(records))
        self.assertEqual(result["decision"], "alert")
        self.assertEqual(result["matched_rules"], ["K1"])
        self.assertEqual(result["inference"]["conclusion"], "suspected_attack")
        self.assertTrue(result["inference"]["requires_verification"])
        self.assertEqual(result["action_execution"], "recommendation_only")
        self.assertEqual(result["action_plan"], ["inspect_evidence", "verify_attack", "record_verdict"])

    def test_slow_scan_can_be_missed_and_observe_is_not_a_safety_verdict(self) -> None:
        # Fifty ports spread over two minutes do not satisfy K1 in either window.
        records = [flow(destination_port=1000 + p,
                        minute=f"2017-07-07 10:0{p // 25}", label="SyntheticAttack")
                   for p in range(50)]
        context = BehaviorContext.from_records(records)
        for record in records:
            result = decide(record, 0.1, context)
            self.assertEqual(result["matched_rules"], [])
            self.assertEqual(result["decision"], "observe")
            self.assertEqual(result["inference"]["conclusion"], "no_attack_indication")
            self.assertEqual(result["action_plan"], ["continue_observation"])

    def test_bad_input_or_broken_model_does_not_replace_previous_report(self) -> None:
        artifact = {"pipeline": ScoreModel(), "feature_names": ["score"]}
        with tempfile.TemporaryDirectory() as directory:
            source, output = Path(directory) / "flows.jsonl", Path(directory) / "report.html"
            old_report = "Previous report — not a result of the failed run"
            for content, broken_model, exception in [
                ("not json", False, ValueError),
                (json.dumps({**flow(), "score": 0.9}), True, RuntimeError),
            ]:
                with self.subTest(broken_model=broken_model):
                    source.write_text(content, encoding="utf-8")
                    output.write_text(old_report, encoding="utf-8")
                    captured = io.StringIO()
                    with patch("sys.argv", ["report_html", "--input", str(source), "--output", str(output)]), patch("backend.report_html.joblib.load", return_value=artifact), redirect_stdout(captured):
                        with patch.object(artifact["pipeline"], "predict_proba", side_effect=RuntimeError("Broken model")), self.assertRaises(exception):
                            main()
                    self.assertEqual(output.read_text(encoding="utf-8"), old_report)
                    self.assertNotIn("HTML report:", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
