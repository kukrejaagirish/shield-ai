# S.H.I.E.L.D. AI v1.0.0

**Strategic Hazard Intelligence & Execution Layer for Defense** — A zero-dependency, Jarvis-style **Autonomous Cyber Defense Copilot** & **MCP (Model Context Protocol) Security Server** built in pure Python.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)
[![MCP JSON-RPC 2.0](https://img.shields.io/badge/MCP-JSON--RPC%202.0-brightgreen.svg)](#mcp-security-server)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-success.svg)](pyproject.toml)

[![S.H.I.E.L.D. AI MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/kukrejaagirish/shield-ai/badges/card.svg)](https://glama.ai/mcp/servers/kukrejaagirish/shield-ai)

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Live Operational Screenshots](#live-operational-screenshots)
- [Quickstart](#quickstart)
- [MCP Security Server](#mcp-security-server)
- [Detection & Triage Matrix](#detection--triage-matrix)
- [Testing](#testing)
- [Author](#author)

---

## Overview

**S.H.I.E.L.D. AI** turns natural-language security instructions into deterministic, auditable defensive execution across three core domains:

1. **Secrets, Code & IaC Audit (`shield_audit_secrets_and_iac`)** — Detects hardcoded AWS/GitHub/LLM credentials, `eval`/`exec`, `subprocess(..., shell=True)` command injection, and `0.0.0.0/0` unrestricted public ingress.
2. **IAM Least-Privilege Audit (`shield_audit_iam_least_privilege`)** — Flags wildcard admin policies (`*:*` on `*`) and privileged `sts:AssumeRole` statements missing `aws:MultiFactorAuthPresent` conditions.
3. **MITRE ATT&CK SOC Alert Triage (`shield_triage_soc_alerts`)** — Correlates SIEM/SOC JSON feeds against MITRE ATT&CK (`T1110`, `T1078`, `T1059.001`, `T1071`) and outputs immediate containment playbooks.

Every mission produces a **0–100 Security Posture Score**, **Letter Grade (A+ to F)**, and a CI/CD **Gate Status (`PASS` / `BLOCKED`)**.

---

## Architecture

```text
  Natural Language Query / MCP Client (Claude Desktop, Cursor, CI/CD)
                 │
                 ├──► JarvisIntentRouter (deterministic path + intent extraction)
                 │         ├── soc_alert_triage
                 │         ├── iam_policy_audit
                 │         ├── code_and_iac_audit
                 │         └── full_mission_audit
                 │
                 ├──► ShieldMCPServer (JSON-RPC 2.0 stdio: initialize, tools/list, tools/call)
                 │
                 └──► ShieldCopilot (Scoring, Grading, Gate Enforcement, Briefing Engine)
```

---

## Live Operational Screenshots

### 1. Full Autonomous Mission Briefing (`shield ask`)
![Full Autonomous Mission Briefing](docs/images/01-shield-ask-mission.svg)

### 2. MITRE ATT&CK SOC Alert Triage
![MITRE ATT&CK SOC Alert Triage](docs/images/02-shield-soc-triage.svg)

### 3. JSON-RPC 2.0 Stdio MCP Security Server
![JSON-RPC 2.0 Stdio MCP Server](docs/images/03-shield-mcp-server.svg)

### 4. Unit Test Suite (6/6 Passing) & Hardened Mission Verification
![Unit Tests and Hardened Mission Pass](docs/images/04-shield-tests-hardened.svg)

---

## Quickstart

```bash
git clone https://github.com/kukrejaagirish/shield-ai.git
cd shield-ai
pip install -e .
```

Run a natural-language mission briefing:

```bash
shield ask "Run full mission briefing on samples/vulnerable_mission"
shield ask "Triage SOC alerts in samples/vulnerable_mission" --format markdown
shield ask "Run full mission briefing on samples/hardened_mission" --fail-on high
```

Launch the interactive Jarvis-style defense copilot:

```bash
shield copilot --target samples/vulnerable_mission
```

---

## MCP Security Server

Start S.H.I.E.L.D. AI as a standard **JSON-RPC 2.0 stdio MCP server** for Claude Desktop, Cursor, or custom agent runtimes:

```bash
shield mcp
```

Exposed MCP tools:
- `shield_audit_secrets_and_iac`
- `shield_audit_iam_least_privilege`
- `shield_triage_soc_alerts`

Example `claude_desktop_config.json` / `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "shield-ai": {
      "command": "shield",
      "args": ["mcp"]
    }
  }
}
```

---

## Detection & Triage Matrix

| Rule ID | Category | Severity | Framework Mapping |
| :--- | :--- | :--- | :--- |
| `SHIELD-SEC-001` | Hardcoded AWS Access Key ID | CRITICAL | CWE-798 / OWASP-A07 |
| `SHIELD-SEC-002` | Hardcoded GitHub Personal Access Token | CRITICAL | CWE-798 / NIST IA-5 |
| `SHIELD-SEC-003` | Hardcoded LLM / Cloud API Key | CRITICAL | CWE-798 / OWASP-LLM06 |
| `SHIELD-APP-001` | Dangerous Dynamic Code Execution (`eval`/`exec`) | HIGH | CWE-94 / OWASP-A03 |
| `SHIELD-APP-002` | Command Injection (`subprocess shell=True`) | CRITICAL | CWE-78 / MITRE T1059 |
| `SHIELD-IAC-001` | Unrestricted Public Ingress (`0.0.0.0/0`) | HIGH | CIS-AWS-5.2 / NIST SC-7 |
| `SHIELD-IAM-001` | Wildcard Admin Policy (`*:*` on `*`) | CRITICAL | CIS-IAM-1.16 / NIST AC-6 |
| `SHIELD-IAM-002` | Privileged Role/Action Without MFA Condition | HIGH | NIST SP 800-207 / RBI CSF |
| `SHIELD-SOC-*` | MITRE ATT&CK Alert Triage (`T1110`, `T1078`, `T1059.001`, `T1071`) | HIGH | CRITICAL | MITRE ATT&CK / NIST SP 800-61 |

---

## Testing

```bash
python3 -m unittest discover -s tests -v
```

---

## Author

**Mr. Girish Ramesh Kukreja** — Cybersecurity Researcher  
LinkedIn: [girish-ramesh-kukreja-a12b37365](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)  
GitHub: [kukrejaagirish](https://github.com/kukrejaagirish)
