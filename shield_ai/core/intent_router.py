from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List


@dataclass
class RoutedPlan:
    intent: str
    confidence: float
    tools: List[str]
    target_hint: str


class JarvisIntentRouter:
    """Deterministic natural-language intent router for S.H.I.E.L.D. AI."""

    def route(self, query: str, default_target: str = ".") -> RoutedPlan:
        target = self._extract_path(query) or default_target
        q_clean = query.replace(target, "") if target != default_target else query
        q = q_clean.strip().lower()

        tools: List[str] = []
        intent = "full_mission_audit"
        confidence = 0.88

        if any(k in q for k in ("triage", "alert", "soc", "siem", "log", "incident", "attack")):
            tools.append("shield_triage_soc_alerts")
            intent = "soc_alert_triage"
            confidence = 0.96

        if any(k in q for k in ("iam", "policy", "privilege", "rbac", "least privilege", "wildcard")):
            tools.append("shield_audit_iam_least_privilege")
            intent = "iam_policy_audit" if not tools else "multi_domain_defense"
            confidence = 0.95

        if any(k in q for k in ("secret", "key", "token", "iac", "code", "repo", "scan", "audit", "vuln")):
            if "shield_audit_secrets_and_iac" not in tools:
                tools.append("shield_audit_secrets_and_iac")
            if intent == "full_mission_audit":
                intent = "code_and_iac_audit"
                confidence = 0.94

        if any(k in q for k in ("full", "all", "everything", "mission", "briefing", "status")):
            tools = [
                "shield_audit_secrets_and_iac",
                "shield_audit_iam_least_privilege",
                "shield_triage_soc_alerts",
            ]
            intent = "full_mission_audit"
            confidence = 0.98

        if not tools:
            tools = [
                "shield_audit_secrets_and_iac",
                "shield_audit_iam_least_privilege",
                "shield_triage_soc_alerts",
            ]
            intent = "full_mission_audit"
            confidence = 0.85

        return RoutedPlan(intent=intent, confidence=confidence, tools=tools, target_hint=target)

    @staticmethod
    def _extract_path(query: str) -> str:
        m = re.search(r"((?:\./|\.\./|/)?[A-Za-z0-9_.\-/]+(?:/[A-Za-z0-9_.\-/]+)+)", query)
        if m:
            return m.group(1)
        m2 = re.search(r"\b([A-Za-z0-9_\-]+\.(?:json|py|yaml|yml|tf))\b", query)
        if m2:
            return m2.group(1)
        return ""
