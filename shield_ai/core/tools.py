from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

from shield_ai.core.models import Finding, Severity

SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str], str]] = [
    (
        "SHIELD-SEC-001",
        "Hardcoded AWS Access Key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "CWE-798 / OWASP-A07",
    ),
    (
        "SHIELD-SEC-002",
        "Hardcoded GitHub Personal Access Token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "CWE-798 / NIST IA-5",
    ),
    (
        "SHIELD-SEC-003",
        "Hardcoded LLM / Cloud API Key",
        re.compile(r"\bsk-(?:proj-|ant-api03-)?[A-Za-z0-9_\-]{20,}\b"),
        "CWE-798 / OWASP-LLM06",
    ),
]

CODE_PATTERNS: List[Tuple[str, str, Severity, re.Pattern[str], str, str]] = [
    (
        "SHIELD-APP-001",
        "Dangerous Dynamic Code Execution (eval/exec)",
        Severity.HIGH,
        re.compile(r"\b(?:eval|exec)\s*\("),
        "Replace eval/exec with ast.literal_eval or strict allowlisted dispatch.",
        "CWE-94 / OWASP-A03",
    ),
    (
        "SHIELD-APP-002",
        "Command Injection Risk (subprocess shell=True)",
        Severity.CRITICAL,
        re.compile(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"),
        "Pass argument list with shell=False to prevent OS command injection.",
        "CWE-78 / MITRE T1059",
    ),
    (
        "SHIELD-IAC-001",
        "Unrestricted Public Ingress (0.0.0.0/0)",
        Severity.HIGH,
        re.compile(r"0\.0\.0\.0/0"),
        "Restrict CIDR ingress to corporate VPN or specific security group IDs.",
        "CIS-AWS-5.2 / NIST SC-7",
    ),
]

TECHNIQUE_MAP: Dict[str, Tuple[str, Severity, str]] = {
    "T1110": ("Credential Brute Force Burst", Severity.HIGH, "Lock account, enforce FIDO2 MFA, block source IP at WAF."),
    "T1078": ("Impossible Travel / Valid Account Abuse", Severity.CRITICAL, "Revoke active OAuth/JWT sessions and force password reset."),
    "T1059.001": ("Encoded PowerShell Execution", Severity.CRITICAL, "Isolate endpoint via EDR, capture volatile memory, kill parent PID."),
    "T1071": ("Suspected C2 Beaconing", Severity.HIGH, "Sinkhole destination domain/IP at perimeter firewall and inspect host."),
}


def _iter_files(target: Path, suffixes: Tuple[str, ...]) -> List[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in suffixes else []
    results: List[Path] = []
    for p in sorted(target.rglob("*")):
        if p.is_file() and p.suffix.lower() in suffixes and ".git" not in p.parts:
            results.append(p)
    return results


def audit_secrets_and_iac(target_path: str) -> Tuple[List[Finding], List[str]]:
    target = Path(target_path)
    findings: List[Finding] = []
    actions: List[str] = []
    files = _iter_files(target, (".py", ".tf", ".yaml", ".yml", ".env", ".json"))

    for fpath in files:
        try:
            lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = str(fpath)
        for lineno, line in enumerate(lines, start=1):
            for rule_id, title, rx, fw in SECRET_PATTERNS:
                m = rx.search(line)
                if m:
                    tok = m.group(0)
                    masked = f"{tok[:6]}...{tok[-4:]}"
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            severity=Severity.CRITICAL,
                            target=f"{rel}:{lineno}",
                            evidence=f"Exposed secret ({masked})",
                            remediation="Rotate credential immediately and move to Vault / AWS Secrets Manager.",
                            framework_ref=fw,
                        )
                    )
                    actions.append(f"Rotate compromised credential {masked} in {rel}:{lineno}")

            for rule_id, title, sev, rx, rem, fw in CODE_PATTERNS:
                if rx.search(line):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            severity=sev,
                            target=f"{rel}:{lineno}",
                            evidence=line.strip()[:80],
                            remediation=rem,
                            framework_ref=fw,
                        )
                    )
                    actions.append(f"Patch {rule_id} at {rel}:{lineno}")
    return findings, actions


def audit_iam_least_privilege(target_path: str) -> Tuple[List[Finding], List[str]]:
    target = Path(target_path)
    findings: List[Finding] = []
    actions: List[str] = []
    files = _iter_files(target, (".json",))

    for fpath in files:
        if "alert" in fpath.name.lower():
            continue
        try:
            data = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        statements = data.get("Statement", [])
        if not isinstance(statements, list):
            continue
        rel = str(fpath)
        for idx, stmt in enumerate(statements, start=1):
            if not isinstance(stmt, dict):
                continue
            effect = stmt.get("Effect", "")
            action = stmt.get("Action", "")
            resource = stmt.get("Resource", "")
            condition = stmt.get("Condition", {})
            actions_list = action if isinstance(action, list) else [action]
            res_list = resource if isinstance(resource, list) else [resource]

            if effect == "Allow" and ("*" in actions_list or "*:*" in actions_list) and "*" in res_list:
                findings.append(
                    Finding(
                        rule_id="SHIELD-IAM-001",
                        title="Wildcard Admin Policy (*:* on *)",
                        severity=Severity.CRITICAL,
                        target=f"{rel}:Statement[{idx}]",
                        evidence=f"Effect=Allow, Action={action}, Resource={resource}",
                        remediation="Scope Action and Resource to explicit service ARNs under least privilege.",
                        framework_ref="CIS-IAM-1.16 / NIST AC-6",
                    )
                )
                actions.append(f"Replace wildcard admin statement in {rel}:Statement[{idx}]")

            if effect == "Allow" and not condition and ("sts:AssumeRole" in actions_list or "*" in actions_list):
                findings.append(
                    Finding(
                        rule_id="SHIELD-IAM-002",
                        title="Privileged Role/Action Without MFA Condition",
                        severity=Severity.HIGH,
                        target=f"{rel}:Statement[{idx}]",
                        evidence="Missing aws:MultiFactorAuthPresent condition",
                        remediation="Enforce Condition: Bool: aws:MultiFactorAuthPresent = true.",
                        framework_ref="NIST SP 800-207 / RBI CSF",
                    )
                )
                actions.append(f"Enforce MFA condition on {rel}:Statement[{idx}]")
    return findings, actions


def triage_soc_alerts(target_path: str) -> Tuple[List[Finding], List[str]]:
    target = Path(target_path)
    findings: List[Finding] = []
    actions: List[str] = []
    files = _iter_files(target, (".json",))

    for fpath in files:
        try:
            data = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        alerts = data.get("alerts") if isinstance(data, dict) else data
        if not isinstance(alerts, list):
            continue
        rel = str(fpath)
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            tech = str(alert.get("mitre_technique", ""))
            host = str(alert.get("host", "unknown-host"))
            src_ip = str(alert.get("source_ip", "0.0.0.0"))
            user = str(alert.get("user", "unknown"))
            title, sev, playbook = TECHNIQUE_MAP.get(
                tech,
                ("Anomalous Security Event", Severity.MEDIUM, "Inspect host telemetry and validate user session."),
            )
            findings.append(
                Finding(
                    rule_id=f"SHIELD-SOC-{tech or 'GEN'}",
                    title=f"{title} ({tech or 'Anomaly'})",
                    severity=sev,
                    target=f"{rel} [{host}]",
                    evidence=f"user={user}, src_ip={src_ip}, summary={alert.get('summary', 'alert triggered')}",
                    remediation=playbook,
                    framework_ref=f"MITRE ATT&CK {tech or 'TA0001'} / NIST SP 800-61",
                )
            )
            actions.append(f"[{sev.value}] {host} ({user}): {playbook}")
    return findings, actions
