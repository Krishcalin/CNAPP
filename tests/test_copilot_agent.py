#!/usr/bin/env python3
"""Agentic copilot engine (engine/aws_copilot_agent.py).

The planner routes a question to a read-only tool; the agent calls the injected tool
callables and composes a grounded, cited answer; and it falls back to the RAG answerer
(aws_copilot) when no tool fits. Pure — fake tool callables, no hub, no AWS.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_copilot_agent as agent
from engine import aws_copilot


class TestPlanner(unittest.TestCase):
    def _tool(self, q):
        calls = agent.plan(q)
        return calls[0]["tool"] if calls else None

    def test_routing(self):
        self.assertEqual(self._tool("what is internet-facing in my account?"), "external_surface")
        self.assertEqual(self._tool("which images would the gate block?"), "image_assurance")
        self.assertEqual(self._tool("who is exploiting our CVEs?"), "threat_intel")
        self.assertEqual(self._tool("show me the attack paths to crown data"), "attack_paths")
        self.assertEqual(self._tool("list my KEV vulnerabilities"), "vulns")
        self.assertEqual(self._tool("what's our security posture?"), "summary")
        self.assertEqual(self._tool("top findings please"), "findings")

    def test_blast_radius_needs_a_node(self):
        self.assertEqual(self._tool("blast radius of arn:aws:ec2:us-east-1:111111111111:instance/i-abc12345"),
                         "blast_radius")
        # "what can reach" with no node → no blast tool (falls through to RAG)
        self.assertIsNone(self._tool("what can reach my data"))

    def test_vuln_filters(self):
        calls = agent.plan("show critical reachable KEV cves")
        self.assertEqual(calls[0]["tool"], "vulns")
        a = calls[0]["args"]
        self.assertTrue(a["kev"] and a["on_path"])
        self.assertEqual(a["min_band"], "CRITICAL")

    def test_available_filter_drops_unrunnable_tool(self):
        # org scope offers no blast_radius → planner drops it
        calls = agent.plan("blast radius of i-abc12345", available={"external_surface"})
        self.assertEqual(calls, [])

    def test_offtopic_plans_nothing(self):
        self.assertEqual(agent.plan("what is the capital of France?"), [])


class TestAgentAnswer(unittest.TestCase):
    def test_calls_tool_and_composes(self):
        tools = {"external_surface": lambda: {
            "counts": {"total": 3, "validated_paths": 1},
            "assets": [{"id": "eni-1", "label": "web", "kind": "NetworkInterface",
                        "validated_exploit_path": True, "exposure": {"basis": "4-gate"},
                        "paths": {"reaches_crown": True}}]}}
        out = agent.answer("what is internet-facing?", tools=tools)
        self.assertEqual(out["mode"], "agentic")
        self.assertEqual(len(out["tool_calls"]), 1)
        self.assertEqual(out["tool_calls"][0]["tool"], "external_surface")
        self.assertIn("internet-facing", out["answer"])
        self.assertIn("eni-1", out["citations"])
        self.assertFalse(out["abstained"])

    def test_tool_returning_none_falls_back_to_rag(self):
        corpus = aws_copilot.build_corpus(
            findings=[{"check_id": "S3-01", "section": "DATA", "severity": "HIGH", "status": "FAIL",
                       "risk": "A bucket is public.", "steps": ["Block public access."],
                       "compliance": {}, "count": 1, "distinct": 1, "affected": []}],
            paths=[], chokes=[])
        tools = {"external_surface": lambda: None}        # tool yields nothing
        out = agent.answer("what is internet-facing?", tools=tools, corpus=corpus)
        self.assertNotEqual(out["mode"], "agentic")        # fell back
        self.assertEqual(out["tool_calls"], [])

    def test_no_tool_match_uses_rag(self):
        corpus = aws_copilot.build_corpus(
            findings=[{"check_id": "S3-01", "section": "DATA", "severity": "HIGH", "status": "FAIL",
                       "risk": "A bucket is public and readable by anyone.",
                       "steps": ["Block public access."], "compliance": {},
                       "count": 1, "distinct": 1, "affected": []}],
            paths=[], chokes=[])
        out = agent.answer("how do I fix S3-01?", tools={}, corpus=corpus)
        self.assertEqual(out["tool_calls"], [])
        self.assertIn("S3-01", out["answer"])

    def test_vulns_tool_passes_filters(self):
        seen = {}
        def vulns(**f):
            seen.update(f)
            return [{"cve": "CVE-2021-44228", "priority_band": "CRITICAL", "package": "log4j",
                     "kev": True, "ti_actively_exploited": True, "on_attack_path": True}]
        out = agent.answer("list my KEV cves", tools={"vulns": vulns})
        self.assertTrue(seen.get("kev"))
        self.assertEqual(out["mode"], "agentic")
        self.assertIn("CVE-2021-44228", out["citations"])

    def test_blast_radius_missing_node(self):
        out = agent.answer("blast radius of 'nope-not-here'",
                           tools={"blast_radius": lambda node: {"exists": False, "label": node}})
        self.assertEqual(out["mode"], "agentic")
        self.assertIn("No node", out["answer"])


# ── hub wiring (service-level; reuses the ingest-service harness) ─────────────
class TestCopilotAgentHub(unittest.TestCase):
    def test_account_copilot_routes_to_external_surface(self):
        from test_ingest_service import _svc, ACCT      # graph: internet→eni→…→crown
        out = _svc().copilot_answer(ACCT, "what is internet-facing in this account?")
        self.assertEqual(out["mode"], "agentic")
        self.assertTrue(out["tool_calls"])
        self.assertEqual(out["tool_calls"][0]["tool"], "external_surface")

    def test_account_copilot_rag_fallback_for_fix_question(self):
        from test_ingest_service import _svc, ACCT
        out = _svc().copilot_answer(ACCT, "how do I remediate a public bucket?")
        self.assertEqual(out["tool_calls"], [])          # no tool matched → RAG

    def test_copilot_none_without_scan(self):
        from test_ingest_service import _svc
        self.assertIsNone(_svc(with_graph=False).copilot_answer("111122223333", "anything?"))

    def test_org_copilot_routes_to_a_tool(self):
        from test_ingest_service import _svc, ACCT       # one active account
        out = _svc().org_copilot_answer("which images would the gate block across the org?")
        self.assertEqual(out["tool_calls"][0]["tool"], "image_assurance")


if __name__ == "__main__":
    unittest.main()
