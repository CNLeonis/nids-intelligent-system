"""Combine ML scores and completed behavior windows into explained decisions."""

from __future__ import annotations

import math
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping

import orjson

from backend.knowledge import BehaviorKnowledge, behavior_window_key


POLICY_VERSION = "stage5-v1"
WindowKey = tuple[str, str, str]


def _integer_in_range(value: Any, maximum: int) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    return isinstance(value, int) and 0 <= value <= maximum


def _context_issues(record: Mapping[str, Any]) -> list[str]:
    """Check only observable fields used by K1-K4, never historical labels."""
    issues = []
    if not _integer_in_range(record.get("dst_port"), 65535):
        issues.append("invalid_dst_port")
    if not _integer_in_range(record.get("protocol"), 255):
        issues.append("invalid_protocol")
    if record.get("protocol") in (6, "6"):
        if record.get("dst_port") in (21, 22, "21", "22"):
            if not _integer_in_range(record.get("src_port"), 65535):
                issues.append("invalid_src_port")
        if record.get("dst_port") in (80, "80"):
            duration = record.get("flow_duration")
            if (
                not isinstance(duration, (int, float)) or isinstance(duration, bool)
                or not math.isfinite(duration) or duration < 0
            ):
                issues.append("invalid_flow_duration")
    return issues


class BehaviorContext:
    """Index rule findings for a completed batch, independent of input order."""

    def __init__(
        self, findings: Iterable[dict[str, Any]], *, complete: bool = True,
        invalid_windows: Mapping[WindowKey, list[str]] | None = None,
        global_issues: Iterable[str] = (),
        known_windows: set[WindowKey] | None = None,
    ) -> None:
        self.complete = complete
        self._invalid_windows = dict(invalid_windows or {})
        self._global_issues = list(global_issues)
        self._known_windows = known_windows
        self._findings: dict[WindowKey, list[dict[str, Any]]] = defaultdict(list)
        for finding in findings:
            key = (finding["window_start"], finding["src_ip"], finding["dst_ip"])
            self._findings[key].append(finding)

    @classmethod
    def from_jsonl(cls, path: Path, *, complete: bool = True) -> BehaviorContext:
        """Read all flows before scoring; a display limit must not truncate context."""
        with path.open("rb") as source:
            return cls.from_records((orjson.loads(line) for line in source), complete=complete)

    @classmethod
    def from_records(
        cls, records: Iterable[Mapping[str, Any]], *, complete: bool = True,
    ) -> BehaviorContext:
        """Mark incomplete context explicitly instead of treating it as no match.

        A damaged record invalidates its pair-minute. If its pair-minute cannot
        be determined, no window in the batch can be declared complete.
        Invalid JSON/non-object records are input errors, not uncertain flows.
        """
        knowledge = BehaviorKnowledge()
        invalid_windows: dict[WindowKey, list[str]] = {}
        known_windows: set[WindowKey] = set()
        global_issues: set[str] = set()
        for record in records:
            if not isinstance(record, Mapping):
                raise ValueError("Every JSONL record must be an object")
            try:
                key = behavior_window_key(record)
            except ValueError:
                global_issues.add("unassigned_invalid_flow")
                continue
            known_windows.add(key)
            issues = _context_issues(record)
            if issues:
                invalid_windows[key] = sorted(set(invalid_windows.get(key, []) + issues))
                continue
            knowledge.add_flow(record)
        return cls(
            knowledge.findings(), complete=complete, invalid_windows=invalid_windows,
            global_issues=sorted(global_issues), known_windows=known_windows,
        )

    def assess(self, record: Mapping[str, Any]) -> dict[str, Any]:
        """Distinguish no matching rule from missing or unfinished context."""
        issues = self._global_issues + _context_issues(record)
        if not self.complete:
            issues.append("window_not_complete")
        try:
            key = behavior_window_key(record)
        except ValueError:
            issues.append("invalid_window_key")
            key = None
        if key is not None:
            issues.extend(self._invalid_windows.get(key, []))
            if self._known_windows is not None and key not in self._known_windows:
                issues.append("window_not_in_context")
        if issues:
            return {"status": "unavailable", "findings": [], "issues": sorted(set(issues))}
        return {"status": "complete", "findings": self._matching(record), "issues": []}

    def matching(self, record: Mapping[str, Any]) -> list[dict[str, Any]]:
        """Return only findings supported by usable, completed context."""
        assessment = self.assess(record)
        return list(assessment["findings"])

    def _matching(self, record: Mapping[str, Any]) -> list[dict[str, Any]]:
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
    record: Mapping[str, Any], probability: float | None, context: BehaviorContext,
    *, threshold: float = 0.5, uncertainty_margin: float = 0.1,
    missing_features: Iterable[str] = (), model_issues: Iterable[str] = (),
) -> dict[str, Any]:
    """Apply D1-D4: corroborated alert, single-source alert, review, observe.

    No rule match is not evidence that a flow is benign. Rule hypotheses
    remain hypotheses; an alert requests human review, never traffic blocking.
    The probability is the original model score, not a hybrid probability.
    """
    if probability is not None and (not math.isfinite(probability) or not 0 <= probability <= 1):
        raise ValueError("Attack probability must be finite and between 0 and 1")
    if not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Threshold must be finite and between 0 and 1")
    if not math.isfinite(uncertainty_margin) or not 0 <= uncertainty_margin <= 0.5:
        raise ValueError("Uncertainty margin must be finite and between 0 and 0.5")
    assessment = context.assess(record)
    findings = assessment["findings"]
    missing = sorted(set(missing_features))
    model_problems = sorted(set(model_issues))
    model_available = probability is not None
    model_attack = probability is not None and probability >= threshold
    rule_attack = bool(findings)
    final_attack = model_attack or rule_attack
    conflict = rule_attack and model_available and not model_attack
    near_threshold = probability is not None and (
        max(0.0, threshold - uncertainty_margin) <= probability
        <= min(1.0, threshold + uncertainty_margin)
    )
    uncertainty = []
    if near_threshold:
        uncertainty.append("near_threshold")
    if missing:
        uncertainty.append("missing_model_features")
    if not model_available:
        uncertainty.append("model_unavailable")
    if model_problems:
        uncertainty.append("model_input_or_output_issue")
    if assessment["status"] != "complete":
        uncertainty.append("rules_unavailable")
    if conflict:
        uncertainty.append("model_rule_conflict")
    source = (
        "model_and_rules" if model_attack and rule_attack
        else "model" if model_attack
        else "rules" if rule_attack
        else "none"
    )
    reasons = [finding["reason"] for finding in findings]
    if model_attack and probability is not None:
        reasons.insert(0, f"Wynik ML {probability:.6f} >= próg {threshold:g}")
    elif conflict:
        reasons.insert(0, "Reguły zmieniły decyzję ML z benign na attack")
    elif rule_attack:
        reasons.insert(0, "Reguła wskazuje podejrzenie ataku przy niedostępnym wyniku ML")
    elif uncertainty:
        reasons.append("Brak wystarczających podstaw do uznania ruchu za benign; potrzebna weryfikacja")
    else:
        reasons.append("Wynik ML poniżej progu; brak pasujących reguł")
    reason_by_flag = {
        "near_threshold": "Wynik ML leży w umownej strefie niepewności wokół progu",
        "missing_model_features": "Niektóre cechy modelu są brakujące lub niepoprawne",
        "model_unavailable": "Nie można wyznaczyć wyniku modelu",
        "model_input_or_output_issue": "Wykryto problem z danymi lub wynikiem modelu",
        "rules_unavailable": "Brak kompletnego kontekstu do oceny reguł",
        "model_rule_conflict": "Model wskazuje benign, a reguła wskazuje podejrzenie ataku",
    }
    reasons.extend(reason_by_flag[flag] for flag in uncertainty)

    if final_attack:
        policy_rule = "D1" if model_attack and rule_attack else "D2"
        conclusion, decision, priority = "suspected_attack", "alert", "high"
        action_plan = ["inspect_evidence", "verify_attack", "record_verdict"]
    elif uncertainty:
        policy_rule = "D3"
        conclusion, decision, priority = "inconclusive", "review", "medium"
        action_plan = (
            ["complete_data", "repeat_inference", "record_verdict"]
            if missing or not model_available or assessment["status"] != "complete" or model_problems
            else ["inspect_evidence", "verify_traffic", "record_verdict"]
        )
    else:
        policy_rule = "D4"
        conclusion, decision, priority = "no_attack_indication", "observe", "low"
        action_plan = ["continue_observation"]
    return {
        "policy_version": POLICY_VERSION,
        "model_prediction": "attack" if model_attack else "benign" if model_available else "unavailable",
        "attack_probability": probability,
        "score_interpretation": "uncalibrated_model_score",
        "model_threshold": threshold,
        "uncertainty_margin": uncertainty_margin,
        "rule_prediction": "attack" if rule_attack else "no_match" if assessment["status"] == "complete" else "unavailable",
        "final_prediction": "attack" if final_attack else "inconclusive" if uncertainty else "benign",
        "inference": {
            "conclusion": conclusion, "policy_rule": policy_rule,
            "evidence_source": source, "requires_verification": decision != "observe",
        },
        "decision": decision,
        "priority": priority,
        "recommended_action": "review" if decision != "observe" else "none",
        "action_plan": action_plan,
        "action_execution": "recommendation_only",
        "decision_source": source,
        "rules_changed_prediction": conflict,
        "uncertainty": {
            "flags": uncertainty, "missing_features": missing,
            "model_issues": model_problems, "rule_context_issues": assessment["issues"],
        },
        "reasoning_trace": [
            {"step": "model", "available": model_available, "attack_indicated": model_attack},
            {"step": "knowledge", "status": assessment["status"], "rules": [item["rule"] for item in findings]},
            {"step": "inference", "policy_rule": policy_rule, "conclusion": conclusion},
            {"step": "decision", "action": decision, "priority": priority},
        ],
        "matched_rules": [finding["rule"] for finding in findings],
        "candidate_families": sorted({finding["candidate_family"] for finding in findings}),
        "rule_findings": findings,
        "reasons": reasons,
        "context_scope": "completed_minute_windows" if context.complete else "incomplete_windows",
    }
