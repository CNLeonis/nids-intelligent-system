"""Domain knowledge has consistent inputs, window identity and service scope."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from backend.demo_stage3 import scenarios
from backend.evaluate_behavior_rules import evaluate_day, main as evaluate_rules_main
from backend.inference import BehaviorContext, decide
from backend.knowledge import BehaviorKnowledge, behavior_window_key
from test_behavior_knowledge import flow


class Stage3Tests(unittest.TestCase):
    def test_demonstrator_proves_each_rule_changes_a_decision_at_its_boundary(self) -> None:
        examples = scenarios()
        self.assertEqual(len(examples), 8)
        self.assertEqual({item["rule_under_test"] for item in examples}, {"K1", "K2", "K3", "K4"})
        for example in examples:
            with self.subTest(rule=example["rule_under_test"], case=example["case"]):
                result = example["result"]
                matched = example["case"] == "at_threshold"
                self.assertEqual(result["model_prediction"], "benign")
                self.assertEqual(result["matched_rules"], [example["rule_under_test"]] if matched else [])
                self.assertEqual(result["decision"], "alert" if matched else "observe")
                self.assertEqual(result["rules_changed_prediction"], matched)
                if matched:
                    self.assertTrue(result["rule_findings"][0]["evidence"])

    def test_authentication_counts_are_per_service_not_pooled_across_ports(self) -> None:
        records = [flow(destination_port=port, source_port=40000+i) for port in (21, 22) for i in range(10)]
        engine = BehaviorKnowledge()
        for record in records:
            engine.add_flow(record)
        self.assertEqual(list(engine.findings()), [])
        for record in records:
            engine.add_flow({**record, "src_port": record["src_port"] + 100})
        self.assertEqual([(item["rule"], item["dst_port"]) for item in engine.findings()], [("K2", 21), ("K2", 22)])

    def test_equivalent_numeric_service_representations_have_identical_findings(self) -> None:
        canonical = [flow(destination_port=22, source_port=p) for p in range(40000, 40020)]
        padded = [{**record, "protocol": "006", "dst_port": "00022", "src_port": f"0{record['src_port']}"} for record in canonical]
        first = BehaviorContext.from_records(canonical)
        second = BehaviorContext.from_records(padded)
        self.assertEqual(second.matching(padded[0]), first.matching(canonical[0]))
        self.assertEqual(decide(padded[0], 0.1, second)["matched_rules"], ["K2"])

    def test_direct_engine_and_context_agree_on_missing_or_invalid_rule_inputs(self) -> None:
        invalid = [
            {**flow(), "protocol": None}, {**flow(), "protocol": True},
            {**flow(), "dst_port": 65536}, {**flow(), "flow_duration": None},
            {**flow(), "flow_duration": -1},
            {**flow(destination_port=22), "src_port": None},
            {**flow(), "protocol": "006", "dst_port": "080", "flow_duration": None},
        ]
        for record in invalid:
            with self.subTest(record=record):
                engine = BehaviorKnowledge()
                with self.assertRaises(ValueError):
                    engine.add_flow(record)
                self.assertEqual(engine.flow_count, 0)
                self.assertEqual(list(engine.findings()), [])
                result = decide(record, 0.1, BehaviorContext.from_records([record]))
                self.assertEqual(result["rule_prediction"], "unavailable")
                self.assertEqual(result["decision"], "review")

    def test_window_identity_respects_offsets_and_does_not_guess_missing_timezone(self) -> None:
        def key(timestamp: str) -> tuple[str, str, str]:
            return behavior_window_key({**flow(), "timestamp": timestamp})

        self.assertEqual(key("2026-12-14T10:00:30+02:00"), key("2026-12-14T08:00:59Z"))
        self.assertNotEqual(key("2026-12-14T10:00:30+02:00"), key("2026-12-14T10:00:30Z"))
        self.assertNotEqual(key("2026-12-14T10:00:30"), key("2026-12-14T10:00:30Z"))

    def test_same_instant_with_different_offsets_contributes_to_one_window(self) -> None:
        records = [
            {**flow(destination_port=port), "timestamp": "2026-12-14T10:00:00+02:00" if port < 1025 else "2026-12-14T08:00:00Z"}
            for port in range(1000, 1050)
        ]
        context = BehaviorContext.from_records(records)
        self.assertEqual(context.matching(records[0])[0]["evidence"]["distinct_dst_ports"], 50)

    def test_label_model_score_and_record_order_do_not_change_any_behavior_rule(self) -> None:
        scenarios = [
            [flow(destination_port=p) for p in range(1000, 1050)],
            [flow(destination_port=21, source_port=p) for p in range(40000, 40020)],
            [flow() for _ in range(500)],
            [flow(duration=30_000_000) for _ in range(30)],
        ]
        for records in scenarios:
            expected = BehaviorContext.from_records(records).matching(records[0])
            for record in records:
                record["evaluation_label"] = "unrelated"
                record["label"] = "not evidence"
                record["attempted_category"] = "1"
                record["attack_probability"] = 1.0
            actual = BehaviorContext.from_records(reversed(records)).matching(records[0])
            self.assertEqual(actual, expected)

    def test_tcp_rule_evaluation_does_not_count_udp_flows_on_same_port(self) -> None:
        records = [flow(label="DoS Hulk") for _ in range(500)]
        records.append({**flow(label="BENIGN"), "protocol": 17})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "flows.jsonl"
            path.write_text("\n".join(json.dumps(record) for record in records), encoding="utf-8")
            result = evaluate_day(path)
        self.assertEqual(result["rules"]["K3"]["labels_in_matched_windows"], {"DoS Hulk": 500})
        self.assertEqual(result["rules"]["K3"]["mixed_windows"], 0)

    def test_missing_days_do_not_produce_a_misleading_evaluation_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            with (
                patch("sys.argv", ["evaluate_behavior_rules.py", "--data-dir", directory, "--output", str(output)]),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as error,
            ):
                evaluate_rules_main()
            self.assertEqual(error.exception.code, 2)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
