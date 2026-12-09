from __future__ import annotations

import json
import time
from typing import Dict, List

from shield_ai.core.intent_router import JarvisIntentRouter
from shield_ai.core.models import Finding, MissionBriefing, Severity
from shield_ai.core.tools import (
    audit_iam_least_privilege,
    audit_secrets_and_iac,
    triage_soc_alerts,
)

SEVERITY_PENALTY: Dict[Severity, int] = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 12,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

SEVERITY_RANK: Dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ShieldCopilot:
    """Jarvis-style Autonomous Cyber Defense Copilot orchestrator."""

    def __init__(self) -> None:
        self.router = JarvisIntentRouter()

    def ask(
        self,
        query: str,
        target_path: str = ".",
        fail_on: str = "high",
    ) -> MissionBriefing:
        t0 = time.perf_counter()
        plan = self.router.route(query, default_target=target_path)
        effective_target = target_path if target_path != "." else plan.target_hint

        all_findings: List[Finding] = []
        all_actions: List[str] = []

        for tool_name in plan.tools:
            if tool_name == "shield_audit_secrets_and_iac":
                f, a = audit_secrets_and_iac(effective_target)
            elif tool_name == "shield_audit_iam_least_privilege":
                f, a = audit_iam_least_privilege(effective_target)
            elif tool_name == "shield_triage_soc_alerts":
                f, a = triage_soc_alerts(effective_target)
            else:
                f, a = [], []
            all_findings.extend(f)
            all_actions.extend(a)

        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in all_findings)
        score = max(0, 100 - penalty)
        grade = self._grade(score)
        gate_status = self._evaluate_gate(all_findings, fail_on)
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        crit_count = sum(1 for f in all_findings if f.severity == Severity.CRITICAL)
        high_count = sum(1 for f in all_findings if f.severity == Severity.HIGH)
        med_count = sum(1 for f in all_findings if f.severity == Severity.MEDIUM)

        if not all_findings:
            summary = (
                f"All clear across {effective_target}. Zero security findings detected; "
                f"defense posture is {score}/100 ({grade})."
            )
        else:
            summary = (
                f"Detected {len(all_findings)} findings ({crit_count} CRITICAL, {high_count} HIGH, "
                f"{med_count} MEDIUM) on '{effective_target}'. Posture {score}/100 ({grade}) — Gate: {gate_status}."
            )

        dedup_actions = list(dict.fromkeys(all_actions))
        return MissionBriefing(
            query=query,
            intent=plan.intent,
            confidence=plan.confidence,
            tools_executed=plan.tools,
            security_score=score,
            grade=grade,
            gate_status=gate_status,
            duration_ms=duration_ms,
            summary=summary,
            findings=all_findings,
            recommended_actions=dedup_actions,
        )

    @staticmethod
    def _grade(score: int) -> str:
        if score >= 95:
            return "A+"
        if score >= 85:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    @staticmethod
    def _evaluate_gate(findings: List[Finding], fail_on: str) -> str:
        norm = fail_on.strip().lower()
        if norm == "none":
            return "PASS"
        threshold_map = {
            "medium": Severity.MEDIUM,
            "high": Severity.HIGH,
            "critical": Severity.CRITICAL,
        }
        threshold = threshold_map.get(norm, Severity.HIGH)
        min_rank = SEVERITY_RANK[threshold]
        for f in findings:
            if SEVERITY_RANK[f.severity] >= min_rank:
                return "BLOCKED"
        return "PASS"

    @staticmethod
    def to_json(briefing: MissionBriefing) -> str:
        data = {
            "query": briefing.query,
            "intent": briefing.intent,
            "confidence": briefing.confidence,
            "tools_executed": briefing.tools_executed,
            "security_score": briefing.security_score,
            "grade": briefing.grade,
            "gate_status": briefing.gate_status,
            "duration_ms": briefing.duration_ms,
            "summary": briefing.summary,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "target": f.target,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                    "framework_ref": f.framework_ref,
                }
                for f in briefing.findings
            ],
            "recommended_actions": briefing.recommended_actions,
        }
        return json.dumps(data, indent=2)

    @staticmethod
    def to_markdown(briefing: MissionBriefing) -> str:
        lines = [
            "# S.H.I.E.L.D. AI — Autonomous Mission Briefing",
            "",
            f"- **Query:** `{briefing.query}`",
            f"- **Intent:** `{briefing.intent}` (confidence `{briefing.confidence:.2f}`)",
            f"- **Tools Executed:** {', '.join(f'`{t}`' for t in briefing.tools_executed)}",
            f"- **Security Score:** **{briefing.security_score}/100 ({briefing.grade})**",
            f"- **Gate Status:** **{briefing.gate_status}**",
            f"- **Duration:** `{briefing.duration_ms} ms`",
            "",
            f"> {briefing.summary}",
            "",
        ]
        if briefing.findings:
            lines.append("## Findings")
            lines.append("")
            lines.append("| Rule | Severity | Title | Target | Framework |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for f in briefing.findings:
                lines.append(
                    f"| `{f.rule_id}` | **{f.severity.value}** | {f.title} | `{f.target}` | {f.framework_ref} |"
                )
            lines.append("")
        if briefing.recommended_actions:
            lines.append("## Immediate Containment Playbook")
            lines.append("")
            for idx, act in enumerate(briefing.recommended_actions, start=1):
                lines.append(f"{idx}. {act}")
            lines.append("")
        return "\n".join(lines)

    @staticmethod
    def to_terminal(briefing: MissionBriefing) -> str:
        lines = [
            "========================================================================",
            "  S.H.I.E.L.D. AI v1.0.0 — Autonomous Cyber Defense Copilot",
            "  Strategic Hazard Intelligence & Execution Layer for Defense",
            "========================================================================",
            f"  Query      : {briefing.query}",
            f"  Intent     : {briefing.intent} (confidence {briefing.confidence:.2f})",
            f"  Tools      : {', '.join(briefing.tools_executed)}",
            f"  Posture    : {briefing.security_score}/100 (Grade {briefing.grade}) | Gate: {briefing.gate_status}",
            f"  Duration   : {briefing.duration_ms} ms",
            "------------------------------------------------------------------------",
            f"  Briefing   : {briefing.summary}",
        ]
        if briefing.findings:
            lines.append("------------------------------------------------------------------------")
            lines.append(f"  FINDINGS ({len(briefing.findings)}):")
            for idx, f in enumerate(briefing.findings, start=1):
                lines.append(
                    f"  [{idx}] [{f.severity.value}] {f.rule_id} — {f.title}"
                )
                lines.append(f"      Target   : {f.target}")
                lines.append(f"      Evidence : {f.evidence}")
                lines.append(f"      Fix      : {f.remediation} ({f.framework_ref})")
        if briefing.recommended_actions:
            lines.append("------------------------------------------------------------------------")
            lines.append("  CONTAINMENT PLAYBOOK:")
            for idx, act in enumerate(briefing.recommended_actions, start=1):
                lines.append(f"  {idx}. {act}")
        lines.append("========================================================================")
        return "\n".join(lines)
