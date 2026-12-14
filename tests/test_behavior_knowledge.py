"""Behavior rules require context and must ignore historical labels."""

from __future__ import annotations

import unittest

from backend.knowledge import BehaviorKnowledge


def flow(
    *, minute: str = "2017-07-07 10:00", source: str = "10.0.0.1",
    target: str = "10.0.0.2", destination_port: int = 80,
    source_port: int = 40000, label: str = "BENIGN", duration: int = 0,
) -> dict[str, object]:
    return {
        "timestamp": f"{minute}:00",
        "src_ip": source,
        "dst_ip": target,
        "src_port": source_port,
        "dst_port": destination_port,
        "protocol": 6,
        "flow_duration": duration,
        "evaluation_label": label,
        "attempted_category": "-1",
    }


class BehaviorKnowledgeTests(unittest.TestCase):
    def test_port_scan_requires_many_ports_in_same_pair_and_minute(self) -> None:
        engine = BehaviorKnowledge()
        for port in range(1000, 1049):
            engine.add_flow(flow(destination_port=port))
        engine.add_flow(flow(destination_port=2000, target="10.0.0.3"))
        engine.add_flow(flow(destination_port=2001, minute="2017-07-07 10:01"))
        self.assertEqual(list(engine.findings()), [])
        engine.add_flow(flow(destination_port=1049))
        findings = list(engine.findings())
        self.assertEqual([item["rule"] for item in findings], ["K1"])
        self.assertEqual(findings[0]["evidence"]["distinct_dst_ports"], 50)

    def test_authentication_pattern_needs_distinct_source_ports(self) -> None:
        engine = BehaviorKnowledge()
        for _ in range(20):
            engine.add_flow(flow(destination_port=22, source_port=40000))
        self.assertEqual(list(engine.findings()), [])
        for port in range(40001, 40010):
            engine.add_flow(flow(destination_port=22, source_port=port))
        findings = list(engine.findings())
        self.assertEqual([item["rule"] for item in findings], ["K2"])
        self.assertEqual(findings[0]["evidence"]["distinct_src_ports"], 10)
        engine.add_flow(flow(destination_port=23))
        engine.add_flow(flow(destination_port=24))
        engine.add_flow(flow(destination_port=25))
        self.assertEqual(list(engine.findings()), [])

    def test_high_rate_http_is_separate_from_https(self) -> None:
        engine = BehaviorKnowledge()
        for _ in range(499):
            engine.add_flow(flow(destination_port=80))
        for _ in range(600):
            engine.add_flow(flow(destination_port=443, target="10.0.0.3"))
        self.assertEqual(list(engine.findings()), [])
        engine.add_flow(flow(destination_port=80))
        findings = list(engine.findings())
        self.assertEqual([item["rule"] for item in findings], ["K3"])
        self.assertEqual(findings[0]["evidence"]["connections"], 500)

    def test_slow_http_pattern_requires_many_long_connections(self) -> None:
        engine = BehaviorKnowledge()
        for _ in range(29):
            engine.add_flow(flow(duration=30_000_000))
        for _ in range(200):
            engine.add_flow(flow(duration=1_000_000))
        self.assertEqual(list(engine.findings()), [])
        engine.add_flow(flow(duration=30_000_000))
        findings = list(engine.findings())
        self.assertEqual([item["rule"] for item in findings], ["K4"])
        self.assertEqual(findings[0]["evidence"]["long_connections"], 30)

    def test_http_flood_takes_precedence_over_slow_http(self) -> None:
        engine = BehaviorKnowledge()
        for _ in range(500):
            engine.add_flow(flow(duration=30_000_000))
        self.assertEqual(
            [item["rule"] for item in engine.findings()],
            ["K3"],
        )

    def test_labels_do_not_change_behavior_findings(self) -> None:
        benign = BehaviorKnowledge()
        attacked = BehaviorKnowledge()
        for port in range(1000, 1050):
            benign.add_flow(flow(destination_port=port, label="BENIGN"))
            attacked.add_flow(flow(destination_port=port, label="Portscan"))
        self.assertEqual(list(benign.findings()), list(attacked.findings()))

    def test_invalid_context_fails_explicitly(self) -> None:
        engine = BehaviorKnowledge()
        bad = flow()
        bad["timestamp"] = "not-a-date"
        with self.assertRaisesRegex(ValueError, "timestamp"):
            engine.add_flow(bad)


if __name__ == "__main__":
    unittest.main()
