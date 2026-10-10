#!/usr/bin/env python3
"""Remediation WRITE-MODE (engine/aws_remediate_apply.py + store + hub + API).

Safety is the spec: opt-in (off by default), dry-run/plan first, attributed+justified
approval before apply, scoped allow-list of reversible actions, the real write behind an
injected executor that is dormant by default (apply 503s when absent), and a full ledger.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_remediate_apply as ra


# ── engine (pure allow-list + candidates) ─────────────────────────────────────
class TestEngine(unittest.TestCase):
    def test_applyable_and_not(self):
        self.assertTrue(ra.is_applyable("EXPOSURE-02"))      # sg_scope_ingress
        self.assertTrue(ra.is_applyable("S3-01"))            # s3_block_public
        self.assertTrue(ra.is_applyable("IAMPE-07"))         # prefix -> iam_boundary
        self.assertFalse(ra.is_applyable("VULN-02"))         # patch_cve is advise-only
        self.assertFalse(ra.is_applyable("CW-03"))           # no mapping
        self.assertFalse(ra.is_applyable(None))

    def test_candidate_is_reversible_with_cli(self):
        c = ra.candidate("EXPOSURE-02", "sg-123", severity="HIGH")
        self.assertEqual(c["fix_key"], "sg_scope_ingress")
        self.assertTrue(c["reversible"])
        self.assertIn("revoke-security-group-ingress", c["cli"])
        self.assertIsNone(ra.candidate("VULN-02", "i-1"))

    def test_propose_dedups_and_filters(self):
        catalog = [
            {"check_id": "EXPOSURE-02", "status": "FAIL", "severity": "HIGH", "affected": ["sg-1", "sg-1", "sg-2"]},
            {"check_id": "VULN-02", "status": "FAIL", "severity": "CRITICAL", "affected": ["i-9"]},   # not applyable
            {"check_id": "S3-01", "status": "PASS", "severity": "LOW", "affected": ["b-1"]},          # not FAIL
        ]
        out = ra.propose(catalog)
        self.assertEqual({(c["check_id"], c["resource"]) for c in out},
                         {("EXPOSURE-02", "sg-1"), ("EXPOSURE-02", "sg-2")})

    def test_remediation_id_is_stable(self):
        a = ra.remediation_id("111", "EXPOSURE-02", "sg-1")
        b = ra.remediation_id("111", "EXPOSURE-02", "sg-1")
        self.assertEqual(a, b)
        self.assertNotEqual(a, ra.remediation_id("111", "EXPOSURE-02", "sg-2"))

    def test_apply_spec_shape(self):
        s = ra.apply_spec(ra.candidate("S3-01", "arn:aws:s3:::b"))
        self.assertEqual(s["fix_key"], "s3_block_public")
        self.assertEqual(s["resource"], "arn:aws:s3:::b")
        self.assertTrue(s["reversible"])


# ── store ─────────────────────────────────────────────────────────────────────
class TestStore(unittest.TestCase):
    def _state(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        reg = AccountRegistry.open(":memory:")
        return aws_state.StateStore(reg._be)

    def test_insert_once_and_transition(self):
        st = self._state()
        ok = st.insert_remediation("111", "rem-1",
                                   {"check_id": "EXPOSURE-02", "resource": "sg-1",
                                    "action_type": "sg_scope_ingress", "fix_key": "sg_scope_ingress",
                                    "severity": "HIGH", "plan_json": "{}", "dry_run_json": "{}"}, 1000)
        self.assertTrue(ok)
        self.assertFalse(st.insert_remediation("111", "rem-1", {}, 2000))   # create-once
        st.update_remediation("111", "rem-1", status="approved", approver="alice",
                              justification="j" * 20, approved_epoch=1500)
        row = st.get_remediation("111", "rem-1")
        self.assertEqual(row["status"], "approved")
        self.assertEqual(row["approver"], "alice")
        self.assertEqual(len(st.list_remediations("111")), 1)
        self.assertEqual(len(st.list_remediations("111", status="proposed")), 0)


# ── hub + API (the safe state machine) ─────────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False


def _fake_executor(spec, *, dry_run):
    if "revert" in spec:
        return {"ok": True, "detail": "reverted"}
    if dry_run:
        return {"ok": True, "detail": "would apply", "would_change": True}
    return {"ok": True, "detail": "applied", "revert": {"undo": spec.get("fix_key")}}


@unittest.skipUnless(_HAVE_FASTAPI, "fastapi not installed")
class TestApi(unittest.TestCase):
    T0 = 1_700_000_000
    WS = "ws-a"
    A1 = "111111111111"

    def _svc(self, *, executor=None):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from hub.cnapp_workspace import WorkspaceStore
        reg = AccountRegistry.open(":memory:")
        return PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
            state=aws_state.StateStore(reg._be), workspaces=WorkspaceStore(reg._be),
            applications=None, remediation_executor=executor, clock=lambda: self.T0)

    def _client(self, svc):
        from hub.cnapp_api import Principal
        TestClient = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient
        sup = Principal(subject="root", is_superadmin=True)
        return TestClient(cnapp_api.create_app(svc, current_principal=lambda: sup))

    def _account(self, svc, c):
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        svc.registry.upsert_account(self.A1, now_epoch=self.T0)
        svc.registry.set_onboarding_status(self.A1, "active", self.T0)
        svc.registry.bind_account(self.A1, self.WS, self.T0)
        svc.results.put(self.A1, {"account": self.A1, "finding_catalog": [
            {"check_id": "EXPOSURE-02", "section": "EXPOSURE", "severity": "HIGH", "status": "FAIL",
             "affected": ["sg-0abc"], "remediation_cmd": "aws ec2 revoke-security-group-ingress ...",
             "compliance": {}, "count": 1, "distinct": 1}], "attack_paths": [], "results": []})

    def _hdr(self):
        return {"X-Workspace-Id": self.WS}

    def _plan(self, c):
        r = c.post(f"/accounts/{self.A1}/remediation/plan", headers=self._hdr())
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["remediations"][0]["remediation_id"]

    def _bg(self):
        return {"break_glass": {"actor": "alice@corp", "expires_epoch": self.T0 + 3600,
                                "justification": "approved per change CR-123 to close exposure",
                                "ticket": "CR-123"}}

    def test_plan_proposes_reversible_action(self):
        svc = self._svc(); c = self._client(svc); self._account(svc, c)
        r = c.post(f"/accounts/{self.A1}/remediation/plan", headers=self._hdr())
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["proposed"], 1)
        self.assertEqual(r.json()["remediations"][0]["fix_key"], "sg_scope_ingress")
        self.assertEqual(r.json()["remediations"][0]["status"], "proposed")

    def test_approve_403_until_entitled(self):
        svc = self._svc(); c = self._client(svc); self._account(svc, c)
        rid = self._plan(c)
        r = c.post(f"/accounts/{self.A1}/remediation/{rid}/approve", headers=self._hdr(), json=self._bg())
        self.assertEqual(r.status_code, 403)             # write-mode opt-in, off by default

    def test_approve_requires_a_real_break_glass(self):
        svc = self._svc(); c = self._client(svc); self._account(svc, c)
        c.put(f"/workspaces/{self.WS}/entitlements/remediation-write", json={"enabled": True}, headers=self._hdr())
        rid = self._plan(c)
        r = c.post(f"/accounts/{self.A1}/remediation/{rid}/approve", headers=self._hdr(),
                   json={"break_glass": {"actor": "a", "justification": "too short", "expires_epoch": 0}})
        self.assertEqual(r.status_code, 400)             # justification<20 / no expiry

    def test_apply_503_without_executor_even_when_approved(self):
        svc = self._svc(executor=None); c = self._client(svc); self._account(svc, c)
        c.put(f"/workspaces/{self.WS}/entitlements/remediation-write", json={"enabled": True}, headers=self._hdr())
        rid = self._plan(c)
        self.assertEqual(c.post(f"/accounts/{self.A1}/remediation/{rid}/approve", headers=self._hdr(), json=self._bg()).status_code, 200)
        r = c.post(f"/accounts/{self.A1}/remediation/{rid}/apply", headers=self._hdr())
        self.assertEqual(r.status_code, 503)             # approved but HELD — no executor

    def test_full_flow_with_executor(self):
        svc = self._svc(executor=_fake_executor); c = self._client(svc); self._account(svc, c)
        c.put(f"/workspaces/{self.WS}/entitlements/remediation-write", json={"enabled": True}, headers=self._hdr())
        rid = self._plan(c)
        ap = c.post(f"/accounts/{self.A1}/remediation/{rid}/approve", headers=self._hdr(), json=self._bg())
        self.assertEqual(ap.status_code, 200, ap.text)
        self.assertEqual(ap.json()["status"], "approved")
        self.assertEqual(ap.json()["approver"], "alice@corp")
        r = c.post(f"/accounts/{self.A1}/remediation/{rid}/apply", headers=self._hdr())
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["status"], "applied")
        self.assertTrue(json.loads(r.json()["revert_json"]))      # revert captured
        rv = c.post(f"/accounts/{self.A1}/remediation/{rid}/revert", headers=self._hdr())
        self.assertEqual(rv.status_code, 200, rv.text)
        self.assertEqual(rv.json()["status"], "reverted")

    def test_cannot_apply_unapproved(self):
        svc = self._svc(executor=_fake_executor); c = self._client(svc); self._account(svc, c)
        c.put(f"/workspaces/{self.WS}/entitlements/remediation-write", json={"enabled": True}, headers=self._hdr())
        rid = self._plan(c)
        r = c.post(f"/accounts/{self.A1}/remediation/{rid}/apply", headers=self._hdr())
        self.assertEqual(r.status_code, 400)             # proposed, not approved


if __name__ == "__main__":
    unittest.main()
