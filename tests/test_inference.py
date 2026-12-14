"""Verify actual rule overrides, context boundaries and comparable metrics."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import numpy as np

from backend.evaluate_day import evaluate_day
from backend.inference import BehaviorContext, decide
from backend.knowledge import BehaviorKnowledge
from backend.predict_baseline import main as predict_main
from test_behavior_knowledge import flow


def context_for(records: list[dict[str, object]]) -> BehaviorContext:
    engine = BehaviorKnowledge()
    for record in records:
        engine.add_flow(record)
    return BehaviorContext(engine.findings())


class ScoreModel:
    """Deterministic model double: the first feature is its attack score."""

    classes_ = np.array([0, 1])

    def predict_proba(self, vectors: np.ndarray) -> np.ndarray:
        return np.column_stack((1 - vectors[:, 0], vectors[:, 0]))


class InferenceTests(unittest.TestCase):
    def test_all_model_rule_combinations(self) -> None:
        scan = [flow(destination_port=port) for port in range(1000, 1050)]
        context = context_for(scan)
        cases = [
            (scan[0], 0.1, "attack", "rules", True),
            (scan[0], 0.9, "attack", "model_and_rules", False),
            (flow(target="10.0.0.3"), 0.9, "attack", "model", False),
            (flow(target="10.0.0.3"), 0.1, "benign", "none", False),
        ]
        for record, score, final, source, changed in cases:
            with self.subTest(source=source):
                result = decide(record, score, context)
                self.assertEqual(result["final_prediction"], final)
                self.assertEqual(result["decision_source"], source)
                self.assertEqual(result["rules_changed_prediction"], changed)
                self.assertEqual(result["attack_probability"], score)
                self.assertEqual(result["decision"], "alert" if final == "attack" else "observe")

    def test_each_rule_can_change_final_decision(self) -> None:
        cases = {
            "K1": [flow(destination_port=port) for port in range(1000, 1050)],
            "K2": [flow(destination_port=22, source_port=port) for port in range(40000, 40020)],
            "K3": [flow() for _ in range(500)],
            "K4": [flow(duration=30_000_000) for _ in range(30)],
        }
        for rule, records in cases.items():
            with self.subTest(rule=rule):
                result = decide(records[0], 0.01, context_for(records))
                self.assertEqual(result["matched_rules"], [rule])
                self.assertEqual(result["model_prediction"], "benign")
                self.assertEqual(result["final_prediction"], "attack")
                self.assertEqual(result["recommended_action"], "review")
                self.assertTrue(result["rule_findings"][0]["evidence"])

    def test_service_rule_does_not_spill_to_other_traffic(self) -> None:
        context = context_for([flow() for _ in range(500)])
        excluded = [
            flow(destination_port=443), flow(target="10.0.0.3"),
            flow(source="10.0.0.3"), flow(minute="2017-07-07 10:01"),
            {**flow(), "protocol": 17},
        ]
        for record in excluded:
            self.assertEqual(decide(record, 0.1, context)["matched_rules"], [])
        self.assertEqual(
            decide({**flow(), "protocol": "6", "dst_port": "80"}, 0.1, context)["matched_rules"],
            ["K3"],
        )

    def test_labels_and_input_order_do_not_affect_decisions(self) -> None:
        records = [flow(destination_port=p) for p in range(1000, 1050)]
        expected = decide(records[0], 0.1, context_for(records))
        for record in records:
            record.pop("evaluation_label")
            record.pop("attempted_category")
            record["label"] = "arbitrary"
        self.assertEqual(decide(records[0], 0.1, context_for(records[::-1])), expected)

    def test_threshold_boundary_and_invalid_scores(self) -> None:
        context = BehaviorContext([])
        self.assertEqual(decide(flow(), 0.5, context)["final_prediction"], "attack")
        for score in (-0.1, 1.1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                decide(flow(), score, context)

    def test_evaluation_counts_rule_benefits_and_costs_and_limit_keeps_context(self) -> None:
        records = [
            {**flow(destination_port=p, label="Portscan" if p < 1049 else "BENIGN"), "score": 0.1}
            for p in range(1000, 1050)
        ]
        records.append({**flow(target="10.0.0.3", label="OtherAttack"), "score": 0.9})
        records.append({**flow(target="10.0.0.4"), "score": 0.1})
        artifact = {"pipeline": ScoreModel(), "feature_names": ["score"]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "flows.jsonl"
            path.write_text("\n".join(json.dumps(record) for record in records), encoding="utf-8")
            report = evaluate_day(path, artifact, batch_size=7)
            self.assertEqual(report, evaluate_day(path, artifact, batch_size=100))
            comparison = report["comparison"]
            self.assertEqual(comparison["ml"]["metrics"]["confusion_matrix_benign_attack"], [[2, 0], [49, 1]])
            self.assertEqual(comparison["rules"]["metrics"]["confusion_matrix_benign_attack"], [[1, 1], [1, 49]])
            self.assertEqual(report["metrics"]["confusion_matrix_benign_attack"], [[1, 1], [0, 50]])
            self.assertEqual(report["rule_effect"], {
                "changed_predictions": 50, "additional_detected_attacks": 49,
                "additional_false_alarms": 1,
            })
            output = io.StringIO()
            with (
                patch("sys.argv", ["predict_baseline.py", str(path), "--limit", "1"]),
                patch("backend.predict_baseline.joblib.load", return_value=artifact),
                redirect_stdout(output),
            ):
                predict_main()
            results = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["matched_rules"], ["K1"])
            self.assertEqual(results[0]["final_prediction"], "attack")


if __name__ == "__main__":
    unittest.main()
