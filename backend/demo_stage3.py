"""Demonstrate every K1-K4 boundary and its effect on the system decision."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from backend.inference import BehaviorContext, decide
from backend.knowledge import (
    AUTH_CONNECTIONS,
    AUTH_DISTINCT_SOURCE_PORTS,
    HTTP_CONNECTIONS,
    PORT_SCAN_DISTINCT_PORTS,
    SLOW_HTTP_DURATION_US,
    SLOW_HTTP_LONG_CONNECTIONS,
)


def scenarios() -> list[dict[str, Any]]:
    """Use observable synthetic flows with no labels or model outputs in context."""
    base = {
        "timestamp": "2026-12-14 10:00:00", "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2", "src_port": 40000, "dst_port": 80,
        "protocol": 6, "flow_duration": 1000,
    }
    groups = {
        "K1": [{**base, "dst_port": 1000 + i} for i in range(PORT_SCAN_DISTINCT_PORTS)],
        "K2": [
            {**base, "dst_port": 22, "src_port": 40000 + i % AUTH_DISTINCT_SOURCE_PORTS}
            for i in range(AUTH_CONNECTIONS)
        ],
        "K3": [dict(base) for _ in range(HTTP_CONNECTIONS)],
        "K4": [
            {**base, "flow_duration": SLOW_HTTP_DURATION_US}
            for _ in range(SLOW_HTTP_LONG_CONNECTIONS)
        ],
    }
    examples = []
    for rule, full_window in groups.items():
        for at_threshold in (False, True):
            records = full_window if at_threshold else full_window[:-1]
            context = BehaviorContext.from_records(records)
            result = decide(records[0], 0.1, context)
            examples.append({
                "rule_under_test": rule,
                "case": "at_threshold" if at_threshold else "below_threshold",
                "description": "Warunek reguły spełniony" if at_threshold else "Jeden przepływ poniżej wymaganego progu",
                "window_flow_count": len(records),
                "input_flow": records[0],
                "model_score_source": "simulated_benign_score_0.1",
                "result": result,
            })
    return examples


def main() -> None:
    """Print or save eight reproducible knowledge-to-decision examples."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = {
        "scope": "synthetic complete-window examples, not ML performance measurements",
        "representation": "IF-THEN K1-K4 with observable minute-window facts",
        "examples": scenarios(),
    }
    content = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content + "\n", encoding="utf-8")
    print(content)


if __name__ == "__main__":
    main()
