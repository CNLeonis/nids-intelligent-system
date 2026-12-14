"""IF-THEN rules K1-K4 for attack behavior in one-minute flow windows.

Historical labels are never read when evaluating a rule. Findings describe
observable behavior and require confirmation before an operational decision.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import TextIOWrapper
from pathlib import Path
from typing import Any, Iterator, Mapping


# Exploratory defaults. A later deployment needs calibration on independent
# traffic; these values were inspected on CIC-IDS2017 and are not guarantees.
PORT_SCAN_DISTINCT_PORTS = 50
AUTH_CONNECTIONS = 20
AUTH_DISTINCT_SOURCE_PORTS = 10
HTTP_CONNECTIONS = 500
SLOW_HTTP_LONG_CONNECTIONS = 30
SLOW_HTTP_DURATION_US = 30_000_000
MAX_PORTS_FOR_SINGLE_SERVICE_BEHAVIOR = 3


@dataclass(slots=True)
class _ServiceWindow:
    connections: int = 0
    source_ports: set[int] = field(default_factory=set)
    long_connections: int = 0


@dataclass(slots=True)
class _HostWindow:
    flows: int = 0
    destination_ports: set[int] = field(default_factory=set)
    services: dict[int, _ServiceWindow] = field(default_factory=dict)


def _integer(value: Any, maximum: int) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.isdecimal():
        number = int(value)
    else:
        return None
    return number if 0 <= number <= maximum else None


def behavior_service(record: Mapping[str, Any]) -> tuple[int | None, int | None]:
    """Normalize protocol and destination port for aggregation and matching."""
    return _integer(record.get("protocol"), 255), _integer(record.get("dst_port"), 65535)


def behavior_input_issues(record: Mapping[str, Any]) -> list[str]:
    """Share K1-K4 input requirements with the hybrid inference adapter."""
    protocol, destination_port = behavior_service(record)
    issues = []
    if destination_port is None:
        issues.append("invalid_dst_port")
    if protocol is None:
        issues.append("invalid_protocol")
    if protocol == 6 and destination_port in (21, 22):
        if _integer(record.get("src_port"), 65535) is None:
            issues.append("invalid_src_port")
    if protocol == 6 and destination_port == 80:
        duration = record.get("flow_duration")
        if (
            not isinstance(duration, (int, float)) or isinstance(duration, bool)
            or not math.isfinite(duration) or duration < 0
        ):
            issues.append("invalid_flow_duration")
    return issues


def behavior_window_key(record: Mapping[str, Any]) -> tuple[str, str, str]:
    """Return the fixed one-minute window and source-target pair for a flow."""
    timestamp = record.get("timestamp")
    source = record.get("src_ip")
    target = record.get("dst_ip")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("Missing or invalid timestamp")
    if not isinstance(source, str) or not source:
        raise ValueError("Missing or invalid src_ip")
    if not isinstance(target, str) or not target:
        raise ValueError("Missing or invalid dst_ip")
    try:
        moment = datetime.fromisoformat(timestamp)
    except ValueError as error:
        raise ValueError("Invalid timestamp") from error
    if moment.tzinfo is None:
        # Dataset timestamps have no zone. Never invent one or merge them with UTC.
        minute = moment.strftime("%Y-%m-%d %H:%M")
    else:
        minute = moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M+00:00")
    return minute, source, target


class BehaviorKnowledge:
    """Aggregate flows and evaluate K1-K4 after each complete minute.

    Call ``add_flow`` for every flow, then ``findings`` once the batch is
    complete. To bound memory in a live process, create a fresh instance for
    each completed minute. No label, Attempted field, or model output is read.
    """

    def __init__(self) -> None:
        self._windows: dict[tuple[str, str, str], _HostWindow] = {}
        self.flow_count = 0

    def add_flow(self, record: Mapping[str, Any]) -> tuple[str, str, str]:
        """Collect only observable metadata needed by behavior rules."""
        if not isinstance(record, Mapping):
            raise ValueError("Every flow must be an object")
        key = behavior_window_key(record)
        issues = behavior_input_issues(record)
        if issues:
            raise ValueError("Invalid behavior input: " + ", ".join(issues))
        protocol, destination_port = behavior_service(record)
        assert destination_port is not None
        window = self._windows.get(key)
        if window is None:
            window = _HostWindow()
            self._windows[key] = window
        window.flows += 1
        window.destination_ports.add(destination_port)
        if protocol == 6 and destination_port in (21, 22, 80):
            service = window.services.get(destination_port)
            if service is None:
                service = _ServiceWindow()
                window.services[destination_port] = service
            service.connections += 1
            if destination_port in (21, 22):
                source_port = _integer(record.get("src_port"), 65535)
                if source_port is not None:
                    service.source_ports.add(source_port)
            if destination_port == 80:
                duration = record.get("flow_duration")
                if (
                    isinstance(duration, (int, float))
                    and not isinstance(duration, bool)
                    and math.isfinite(duration)
                    and duration >= SLOW_HTTP_DURATION_US
                ):
                    service.long_connections += 1
        self.flow_count += 1
        return key

    def findings(self) -> Iterator[dict[str, Any]]:
        """Yield evidence-backed behavior hypotheses for completed windows."""
        for (minute, source, target), window in sorted(self._windows.items()):
            common = {"window_start": minute, "src_ip": source, "dst_ip": target}
            distinct_ports = len(window.destination_ports)
            if distinct_ports >= PORT_SCAN_DISTINCT_PORTS:
                yield {
                    **common,
                    "rule": "K1",
                    "candidate_family": "port_scanning",
                    "reason": "Wiele różnych portów docelowych jednego hosta w ciągu minuty",
                    "evidence": {
                        "distinct_dst_ports": distinct_ports,
                        "flows": window.flows,
                    },
                }
            if distinct_ports > MAX_PORTS_FOR_SINGLE_SERVICE_BEHAVIOR:
                continue
            for destination_port, service in sorted(window.services.items()):
                if (
                    destination_port in (21, 22)
                    and service.connections >= AUTH_CONNECTIONS
                    and len(service.source_ports) >= AUTH_DISTINCT_SOURCE_PORTS
                ):
                    yield {
                        **common,
                        "rule": "K2",
                        "candidate_family": "brute_force",
                        "dst_port": destination_port,
                        "reason": "Wiele połączeń do usługi logowania z różnych portów źródłowych; możliwy brute force",
                        "evidence": {
                            "connections": service.connections,
                            "distinct_src_ports": len(service.source_ports),
                        },
                    }
                if destination_port == 80 and service.connections >= HTTP_CONNECTIONS:
                    yield {
                        **common,
                        "rule": "K3",
                        "candidate_family": "denial_of_service",
                        "dst_port": destination_port,
                        "reason": "Bardzo duża liczba połączeń HTTP z jednego źródła w ciągu minuty; możliwy DoS",
                        "evidence": {"connections": service.connections},
                    }
                if (
                    destination_port == 80
                    and service.connections < HTTP_CONNECTIONS
                    and service.long_connections >= SLOW_HTTP_LONG_CONNECTIONS
                ):
                    yield {
                        **common,
                        "rule": "K4",
                        "candidate_family": "slow_http_denial_of_service",
                        "dst_port": destination_port,
                        "reason": "Wiele długotrwałych połączeń HTTP z jednego źródła; możliwy powolny DoS",
                        "evidence": {
                            "connections": service.connections,
                            "long_connections": service.long_connections,
                            "minimum_duration_us": SLOW_HTTP_DURATION_US,
                        },
                    }


def main() -> None:
    """Print K1-K4 findings from complete windows in a JSONL file."""
    if isinstance(sys.stdout, TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(
        description="Detect attack-behavior patterns in complete one-minute windows."
    )
    parser.add_argument("jsonl", type=Path, help="Prepared JSONL file")
    parser.add_argument("--rule", choices=("K1", "K2", "K3", "K4"))
    parser.add_argument("--limit", type=int, default=0, help="Maximum findings to print (0: all)")
    args = parser.parse_args()
    if args.limit < 0:
        parser.error("--limit must not be negative")
    knowledge = BehaviorKnowledge()
    with args.jsonl.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            try:
                knowledge.add_flow(json.loads(line))
            except ValueError as error:
                parser.error(f"Invalid flow on line {line_number}: {error}")
    event_count = 0
    for finding in knowledge.findings():
        if args.rule is not None and finding["rule"] != args.rule:
            continue
        if args.limit and event_count >= args.limit:
            break
        print(json.dumps(finding, ensure_ascii=False))
        event_count += 1
    print(
        f"Analyzed {knowledge.flow_count} flows; printed {event_count} behavior findings",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
