"""Combine ML scores and completed behavior windows into explained decisions."""

from __future__ import annotations

import math
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping

import orjson

from backend.knowledge import BehaviorKnowledge, behavior_window_key


class BehaviorContext:
    """Index rule findings for a completed batch, independent of input order."""

    def __init__(self, findings: Iterable[dict[str, Any]]) -> None:
        self._findings: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
        for finding in findings:
            key = (finding["window_start"], finding["src_ip"], finding["dst_ip"])
            self._findings[key].append(finding)

    @classmethod
    def from_jsonl(cls, path: Path) -> BehaviorContext:
        """Read all flows before scoring; a display limit must not truncate context."""
        knowledge = BehaviorKnowledge()
        with path.open("rb") as source:
            for line_number, line in enumerate(source, 1):
                try:
                    knowledge.add_flow(orjson.loads(line))
                except ValueError as error:
                    raise ValueError(f"Invalid flow at {path}:{line_number}: {error}") from error
        return cls(knowledge.findings())

    def matching(self, record: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Apply K1 to the pair; apply K2-K4 only to the matching TCP service."""
        findings = self._findings.get(behavior_window_key(record), [])
        return [
            finding for finding in findings
            if finding["rule"] == "K1" or (
                record.get("protocol") in (6, "6")
                and record.get("dst_port") in (
                    finding["dst_port"], str(finding["dst_port"])
                )
            )
        ]


def decide(
    record: Mapping[str, Any], probability: float, context: BehaviorContext,
    *, threshold: float = 0.5,
) -> dict[str, Any]:
    """Raise an alert if ML OR a matching rule indicates an attack.

    No rule match is not evidence that a flow is benign. Rule hypotheses
    remain hypotheses; an alert requests human review, never traffic blocking.
    The probability is the original model score, not a hybrid probability.
    """
    if not math.isfinite(probability) or not 0 <= probability <= 1:
        raise ValueError("Attack probability must be finite and between 0 and 1")
    if not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Threshold must be finite and between 0 and 1")
    findings = context.matching(record)
    model_attack = probability >= threshold
    rule_attack = bool(findings)
    final_attack = model_attack or rule_attack
    source = (
        "model_and_rules" if model_attack and rule_attack
        else "model" if model_attack
        else "rules" if rule_attack
        else "none"
    )
    reasons = [finding["reason"] for finding in findings]
    if model_attack:
        reasons.insert(0, f"Wynik ML {probability:.6f} >= próg {threshold:g}")
    elif rule_attack:
        reasons.insert(0, "Reguły zmieniły decyzję ML z benign na attack")
    else:
        reasons.append("Wynik ML poniżej progu; brak pasujących reguł")
    return {
        "model_prediction": "attack" if model_attack else "benign",
        "attack_probability": probability,
        "model_threshold": threshold,
        "rule_prediction": "attack" if rule_attack else "no_match",
        "final_prediction": "attack" if final_attack else "benign",
        "decision": "alert" if final_attack else "observe",
        "recommended_action": "review" if final_attack else "none",
        "decision_source": source,
        "rules_changed_prediction": rule_attack and not model_attack,
        "matched_rules": [finding["rule"] for finding in findings],
        "candidate_families": sorted({finding["candidate_family"] for finding in findings}),
        "rule_findings": findings,
        "reasons": reasons,
        "context_scope": "completed_minute_windows",
    }
