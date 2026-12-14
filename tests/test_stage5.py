"""Stage-5 acceptance scenarios: uncertainty, conflict and explicit actions."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import numpy as np
from sklearn.dummy import DummyClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import make_pipeline

from backend.demo_stage5 import scenarios
from backend.evaluate_day import evaluate_day
from backend.inference import BehaviorContext, decide
from backend.predict_baseline import main as predict_main
from backend.prediction import predict_records
from test_behavior_knowledge import flow
from test_inference import ScoreModel


class Stage5Tests(unittest.TestCase):
    def test_requirements_demonstrator_has_expected_conclusions_and_actions(self) -> None:
        expected = {
            "observation": ("D4", "no_attack_indication", "observe"),
            "model_alert": ("D2", "suspected_attack", "alert"),
            "corroborated_alert": ("D1", "suspected_attack", "alert"),
            "conflicting_evidence": ("D2", "suspected_attack", "alert"),
            "near_threshold": ("D3", "inconclusive", "review"),
            "missing_context": ("D3", "inconclusive", "review"),
            "missing_model": ("D3", "inconclusive", "review"),
            "rules_without_model": ("D2", "suspected_attack", "alert"),
            "imputed_feature": ("D3", "inconclusive", "review"),
            "unfinished_window": ("D3", "inconclusive", "review"),
        }
        examples = scenarios()
        self.assertEqual({item["name"] for item in examples}, set(expected))
        for example in examples:
            with self.subTest(scenario=example["name"]):
                result = example["result"]
                self.assertEqual((result["inference"]["policy_rule"], result["inference"]["conclusion"], result["decision"]), expected[example["name"]])
                self.assertEqual(result["action_execution"], "recommendation_only")
                self.assertEqual(len(result["reasoning_trace"]), 4)
                self.assertTrue(result["reasons"])
                self.assertTrue(result["action_plan"])

    def test_uncertainty_boundaries_and_custom_threshold(self) -> None:
        record = flow()
        context = BehaviorContext.from_records([record])
        for score, action in [(0.3999, "observe"), (0.4, "review"), (0.4999, "review"), (0.5, "alert"), (0.6, "alert"), (0.6001, "alert")]:
            result = decide(record, score, context)
            self.assertEqual(result["decision"], action)
            self.assertEqual("near_threshold" in result["uncertainty"]["flags"], 0.4 <= score <= 0.6)
        result = decide(record, 0.65, context, threshold=0.7, uncertainty_margin=0.1)
        self.assertEqual(result["decision"], "review")
        for margin in (-0.1, 0.6, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                decide(record, 0.1, context, uncertainty_margin=margin)

    def test_conflict_is_explicit_but_absence_of_rules_is_not_conflict(self) -> None:
        records = [flow(destination_port=p) for p in range(1000, 1050)]
        context = BehaviorContext.from_records(records)
        result = decide(records[0], 0.1, context)
        self.assertIn("model_rule_conflict", result["uncertainty"]["flags"])
        self.assertEqual(result["priority"], "high")
        self.assertEqual(result["action_plan"], ["inspect_evidence", "verify_attack", "record_verdict"])
        no_rules = decide(flow(), 0.9, BehaviorContext.from_records([flow()]))
        self.assertNotIn("model_rule_conflict", no_rules["uncertainty"]["flags"])

    def test_bad_record_invalidates_only_its_known_window(self) -> None:
        first = [flow(destination_port=p) for p in range(1000, 1050)]
        second = [flow(target="10.0.0.3", destination_port=p) for p in range(1000, 1050)]
        broken = {**flow(), "dst_port": None}
        context = BehaviorContext.from_records(first + second + [broken])
        result = decide(first[0], 0.1, context)
        self.assertEqual(result["rule_prediction"], "unavailable")
        self.assertEqual(result["final_prediction"], "inconclusive")
        self.assertIn("invalid_dst_port", result["uncertainty"]["rule_context_issues"])
        self.assertEqual(decide(second[0], 0.1, context)["matched_rules"], ["K1"])

    def test_unknown_window_invalidates_context_and_does_not_hide_ml_alert(self) -> None:
        records = [flow(destination_port=p) for p in range(1000, 1050)]
        context = BehaviorContext.from_records(records + [{**flow(), "src_ip": None}])
        result = decide(records[0], 0.9, context)
        self.assertEqual(result["decision"], "alert")
        self.assertEqual(result["decision_source"], "model")
        self.assertEqual(result["rule_prediction"], "unavailable")
        self.assertIn("unassigned_invalid_flow", result["uncertainty"]["rule_context_issues"])

    def test_missing_service_fields_and_unseen_window_request_review(self) -> None:
        records = [flow() for _ in range(500)]
        for field in ("flow_duration", "protocol"):
            broken = {**flow(), field: None}
            context = BehaviorContext.from_records(records + [broken])
            self.assertEqual(decide(records[0], 0.1, context)["decision"], "review")
        missing_source_port = {**flow(destination_port=22), "src_port": None}
        context = BehaviorContext.from_records([missing_source_port])
        self.assertEqual(decide(missing_source_port, 0.1, context)["decision"], "review")
        context = BehaviorContext.from_records([flow()])
        result = decide(flow(minute="2017-07-07 10:01"), 0.1, context)
        self.assertIn("window_not_in_context", result["uncertainty"]["rule_context_issues"])

    def test_no_features_does_not_run_ml_or_claim_benign(self) -> None:
        record = flow()
        model = ScoreModel()
        artifact = {"pipeline": model, "feature_names": ["score"]}
        with patch.object(model, "predict_proba", side_effect=AssertionError("Must not score absent features")):
            result = predict_records([record], artifact, BehaviorContext.from_records([record]))[0]
        self.assertIsNone(result["attack_probability"])
        self.assertEqual(result["model_prediction"], "unavailable")
        self.assertEqual(result["final_prediction"], "inconclusive")
        self.assertEqual(result["action_plan"], ["complete_data", "repeat_inference", "record_verdict"])
        self.assertEqual(result["uncertainty"]["missing_features"], ["score"])

    def test_partial_features_are_imputed_but_visible_to_policy(self) -> None:
        pipeline = make_pipeline(SimpleImputer(), DummyClassifier(strategy="prior"))
        pipeline.fit([[1, 10], [2, 20], [3, 30], [4, 40]], [0, 0, 0, 1])
        record = {**flow(), "a": 1, "b": None}
        result = predict_records([record], {"pipeline": pipeline, "feature_names": ["a", "b"]}, BehaviorContext.from_records([record]))[0]
        self.assertEqual(result["attack_probability"], 0.25)
        self.assertEqual(result["decision"], "review")
        self.assertEqual(result["uncertainty"]["missing_features"], ["b"])

    def test_invalid_feature_values_and_invalid_model_scores_are_not_benign(self) -> None:
        artifact = {"pipeline": ScoreModel(), "feature_names": ["score"]}
        for value in (None, "invalid", float("nan"), float("inf"), True):
            record = {**flow(), "score": value}
            result = predict_records([record], artifact, BehaviorContext.from_records([record]))[0]
            self.assertEqual(result["decision"], "review")
        record = {**flow(), "score": 2.0}
        result = predict_records([record], artifact, BehaviorContext.from_records([record]))[0]
        self.assertIn("invalid_model_score", result["uncertainty"]["model_issues"])
        self.assertEqual(result["decision"], "review")

    def test_reference_labels_cannot_enter_model_features(self) -> None:
        for feature in ("label", "evaluation_label", "attempted_category", "flow_id"):
            with self.assertRaisesRegex(ValueError, "Invalid model features"):
                predict_records([flow()], {"pipeline": ScoreModel(), "feature_names": [feature]}, BehaviorContext([]))

    def test_class_order_is_respected(self) -> None:
        model = ScoreModel()
        model.classes_ = np.array([1, 0])
        record = {**flow(), "score": 0.1}
        result = predict_records([record], {"pipeline": model, "feature_names": ["score"]}, BehaviorContext.from_records([record]))[0]
        self.assertEqual(result["attack_probability"], 0.9)
        self.assertEqual(result["decision"], "alert")

    def test_cli_and_evaluation_do_not_hide_review_cases(self) -> None:
        records = [
            {**flow(label="Attack"), "score": 0.49},
            {**flow(target="10.0.0.3"), "score": 0.1},
            {**flow(target="10.0.0.4", label="Attack"), "score": 0.9},
            {**flow(target="10.0.0.5"), "score": None},
        ]
        artifact = {"pipeline": ScoreModel(), "feature_names": ["score"]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "flows.jsonl"
            path.write_text("\n".join(json.dumps(record) for record in records), encoding="utf-8")
            report = evaluate_day(path, artifact, batch_size=2)
            self.assertEqual(report["decision_counts"], {"alert": 1, "observe": 1, "review": 2})
            self.assertEqual(report["unresolved_count"], 2)
            self.assertEqual(report["resolved_fraction"], 0.5)
            self.assertEqual(report["metrics"]["recall_attack"], 0.5)
            output = io.StringIO()
            with patch("sys.argv", ["predict_baseline.py", str(path), "--limit", "1"]), patch("backend.predict_baseline.joblib.load", return_value=artifact), redirect_stdout(output):
                predict_main()
            result = json.loads(output.getvalue())
            self.assertEqual(result["model_prediction"], "benign")
            self.assertEqual(result["inference"]["conclusion"], "inconclusive")
            self.assertEqual(result["decision"], "review")

    def test_cli_partial_batch_requires_review_even_for_low_model_score(self) -> None:
        record = {**flow(), "score": 0.1}
        artifact = {"pipeline": ScoreModel(), "feature_names": ["score"]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "partial.jsonl"
            path.write_text(json.dumps(record), encoding="utf-8")
            output = io.StringIO()
            with patch("sys.argv", ["predict_baseline.py", str(path), "--incomplete-context"]), patch("backend.predict_baseline.joblib.load", return_value=artifact), redirect_stdout(output):
                predict_main()
            result = json.loads(output.getvalue())
            self.assertEqual(result["rule_prediction"], "unavailable")
            self.assertEqual(result["decision"], "review")
            self.assertIn("window_not_complete", result["uncertainty"]["rule_context_issues"])


if __name__ == "__main__":
    unittest.main()
