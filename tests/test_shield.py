from __future__ import annotations

import json
import unittest
from pathlib import Path

from shield_ai.core import (
    ShieldCopilot,
    Severity,
    ShieldMCPServer,
)
from shield_ai.core.intent_router import JarvisIntentRouter
from shield_ai.core.tools import (
    audit_iam_least_privilege,
    audit_secrets_and_iac,
    triage_soc_alerts,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
VULN_DIR = str(REPO_ROOT / "samples" / "vulnerable_mission")
HARDENED_DIR = str(REPO_ROOT / "samples" / "hardened_mission")


class TestShieldAI(unittest.TestCase):
    def test_intent_router_routes_soc_and_full_mission(self) -> None:
        router = JarvisIntentRouter()
        soc_plan = router.route("Triage SOC alerts in samples/vulnerable_mission")
        self.assertEqual(soc_plan.intent, "soc_alert_triage")
        self.assertEqual(soc_plan.tools, ["shield_triage_soc_alerts"])
        self.assertEqual(soc_plan.target_hint, "samples/vulnerable_mission")

        full_plan = router.route("Run full mission briefing on samples/vulnerable_mission")
        self.assertEqual(full_plan.intent, "full_mission_audit")
        self.assertEqual(len(full_plan.tools), 3)

    def test_audit_secrets_and_iac_detects_vulnerable_patterns(self) -> None:
        findings, actions = audit_secrets_and_iac(VULN_DIR)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SHIELD-SEC-001", rule_ids)
        self.assertIn("SHIELD-SEC-003", rule_ids)
        self.assertIn("SHIELD-APP-001", rule_ids)
        self.assertIn("SHIELD-APP-002", rule_ids)
        self.assertIn("SHIELD-IAC-001", rule_ids)
        self.assertGreaterEqual(len(actions), 5)

    def test_audit_iam_least_privilege_detects_wildcard_and_missing_mfa(self) -> None:
        findings, _ = audit_iam_least_privilege(VULN_DIR)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SHIELD-IAM-001", rule_ids)
        self.assertIn("SHIELD-IAM-002", rule_ids)

    def test_triage_soc_alerts_maps_mitre_techniques(self) -> None:
        findings, actions = triage_soc_alerts(VULN_DIR)
        self.assertEqual(len(findings), 3)
        self.assertTrue(any(f.severity == Severity.CRITICAL for f in findings))
        self.assertEqual(len(actions), 3)

    def test_copilot_blocks_vulnerable_and_passes_hardened(self) -> None:
        copilot = ShieldCopilot()
        vuln_brief = copilot.ask("Run full mission briefing", target_path=VULN_DIR, fail_on="high")
        self.assertEqual(vuln_brief.gate_status, "BLOCKED")
        self.assertLess(vuln_brief.security_score, 50)

        hardened_brief = copilot.ask("Run full mission briefing", target_path=HARDENED_DIR, fail_on="high")
        self.assertEqual(hardened_brief.gate_status, "PASS")
        self.assertEqual(hardened_brief.security_score, 100)
        self.assertEqual(hardened_brief.grade, "A+")

    def test_mcp_server_jsonrpc_initialize_list_and_call(self) -> None:
        server = ShieldMCPServer()
        init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "shield-ai-mcp")

        list_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_resp is not None
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "shield_audit_secrets_and_iac",
                "shield_audit_iam_least_privilege",
                "shield_triage_soc_alerts",
            ],
        )

        call_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "shield_triage_soc_alerts",
                    "arguments": {"target_path": VULN_DIR},
                },
            }
        )
        assert call_resp is not None
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(payload["finding_count"], 3)


if __name__ == "__main__":
    unittest.main()
