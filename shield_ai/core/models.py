from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    target: str
    evidence: str
    remediation: str
    framework_ref: str


@dataclass
class MissionBriefing:
    query: str
    intent: str
    confidence: float
    tools_executed: List[str]
    security_score: int
    grade: str
    gate_status: str
    duration_ms: float
    summary: str
    findings: List[Finding] = field(default_factory=list)
    recommended_actions: List[str] = field(default_factory=list)
