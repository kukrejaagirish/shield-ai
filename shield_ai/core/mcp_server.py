from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from shield_ai import __version__
from shield_ai.core.models import Finding
from shield_ai.core.tools import (
    audit_iam_least_privilege,
    audit_secrets_and_iac,
    triage_soc_alerts,
)


def _finding_to_dict(f: Finding) -> Dict[str, Any]:
    return {
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity.value,
        "target": f.target,
        "evidence": f.evidence,
        "remediation": f.remediation,
        "framework_ref": f.framework_ref,
    }


class ShieldMCPServer:
    """JSON-RPC 2.0 stdio Model Context Protocol (MCP) server for S.H.I.E.L.D. AI."""

    PROTOCOL_VERSION = "2024-11-05"

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "shield_audit_secrets_and_iac",
                "description": "Scan source code and IaC manifests for hardcoded secrets, command injection, eval/exec, and unrestricted public ingress.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_path": {
                            "type": "string",
                            "description": "File or directory path to audit.",
                        }
                    },
                    "required": ["target_path"],
                },
            },
            {
                "name": "shield_audit_iam_least_privilege",
                "description": "Audit IAM JSON policies for wildcard admin privileges (*:* on *) and missing MFA conditions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_path": {
                            "type": "string",
                            "description": "File or directory path containing IAM policy JSONs.",
                        }
                    },
                    "required": ["target_path"],
                },
            },
            {
                "name": "shield_triage_soc_alerts",
                "description": "Triage SOC/SIEM alert JSON feeds against MITRE ATT&CK techniques and generate containment playbooks.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_path": {
                            "type": "string",
                            "description": "File or directory path containing SOC alert JSONs.",
                        }
                    },
                    "required": ["target_path"],
                },
            },
        ]

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        target_path = str(arguments.get("target_path", "."))
        if name == "shield_audit_secrets_and_iac":
            findings, actions = audit_secrets_and_iac(target_path)
        elif name == "shield_audit_iam_least_privilege":
            findings, actions = audit_iam_least_privilege(target_path)
        elif name == "shield_triage_soc_alerts":
            findings, actions = triage_soc_alerts(target_path)
        else:
            raise ValueError(f"Unknown tool: {name}")

        payload = {
            "tool": name,
            "target_path": target_path,
            "finding_count": len(findings),
            "findings": [_finding_to_dict(f) for f in findings],
            "recommended_actions": actions,
        }
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(payload, indent=2),
                }
            ],
            "isError": False,
        }

    def handle_request(self, req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "shield-ai-mcp",
                        "version": __version__,
                    },
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            try:
                result = self.call_tool(tool_name, arguments)
                return {"jsonrpc": "2.0", "id": req_id, "result": result}
            except ValueError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": str(exc)},
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def run_stdio(self) -> None:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
                continue

            resp = self.handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
