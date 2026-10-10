#!/usr/bin/env python3
"""Custom compliance-framework builder (per-workspace; P2 #4c).

A user-authored framework is a NEW, read-time artifact: its controls reference existing
checks / saved controls and it is scored against the account's findings — it never enters
COMPLIANCE_MAP / crosswalk.json / the frozen NIST universe. Pure engine: effective_check_ids,
evaluate (pass/fail/unmapped), warnings. Store: the custom_frameworks CRUD round-trip +
name-uniqueness + workspace isolation. Hub + API: admin-write / auditor-read, 501 when
disabled, and a scorecard that reflects the account's failing findings.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_customframework as cf

ACCT = "111122223333"


def _fw(**kw):
    d = {"id": "fw-1", "name": "ACME Baseline", "version": "1.0", "controls": [
        {"id": "AC-1", "title": "No public buckets", "check_ids": ["S3-01"], "control_ids": []},
        {"id": "AC-2", "title": "Encrypt data", "check_ids": ["RDS-02", "S3-09"], "control_ids": []},
        {"id": "AC-3", "title": "Custom rule", "check_ids": [], "control_ids": ["c-abc"]}]}
    d.update(kw)
    return d


# ── engine ────────────────────────────────────────────────────────────────────────
class TestEngine(unittest.TestCase):
    def test_effective_check_ids_maps_controls(self):
        c = {"check_ids": ["S3-01"], "control_ids": ["c-abc"]}
        self.assertEqual(cf.effective_check_ids(c), ["S3-01", "CONTROL-c-abc"])

    def test_evaluate_pass_fail(self):
        card = cf.evaluate(_fw(), failing_check_ids={"S3-01", "CONTROL-c-abc"})
        self.assertEqual(card["controls_total"], 3)
        self.assertEqual(card["controls_failed"], 2)          # AC-1 (S3-01) + AC-3 (CONTROL-c-abc)
        self.assertEqual(card["controls_passed"], 1)          # AC-2 (neither RDS-02 nor S3-09 failing)
        self.assertEqual(sorted(card["failed_controls"]), ["AC-1", "AC-3"])
        self.assertEqual(card["pass_rate"], 33.3)
        self.assertTrue(card["custom"])
        det = {d["id"]: d for d in card["failed_detail"]}
        self.assertEqual(det["AC-1"]["failing"], ["S3-01"])

    def test_evaluate_all_pass_when_nothing_failing(self):
        card = cf.evaluate(_fw(), failing_check_ids=set())
        self.assertEqual(card["controls_failed"], 0)
        self.assertEqual(card["pass_rate"], 100.0)

    def test_unmapped_control_counts_but_never_fails(self):
        fw = {"controls": [{"id": "X", "title": "empty", "check_ids": [], "control_ids": []}]}
        card = cf.evaluate(fw, failing_check_ids={"S3-01"})
        self.assertEqual(card["unmapped_controls"], 1)
        self.assertEqual(card["controls_failed"], 0)

    def test_warnings_flags_unknown_refs(self):
        fw = {"controls": [
            {"id": "A", "title": "ok", "check_ids": ["S3-01"], "control_ids": []},
            {"id": "B", "title": "bad", "check_ids": ["NOPE-99"], "control_ids": ["missing"]},
            {"id": "C", "title": "inert", "check_ids": [], "control_ids": []}]}
        w = cf.warnings(fw, known_check_ids={"S3-01"}, known_control_ids={"c-abc"})
        joined = " ".join(w)
        self.assertIn("NOPE-99", joined)
        self.assertIn("missing", joined)
        self.assertIn("never fail", joined)                   # the inert control C
        self.assertNotIn("'A'", joined)                       # A is fully known → no warning


# ── store ────────────────────────────────────────────────────────────────────────
class TestStore(unittest.TestCase):
    def _store(self):
        from store import aws_state  # noqa: F401 (ensures DDL present)
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_customframework import CustomFrameworkStore
        reg = AccountRegistry.open(":memory:")
        return CustomFrameworkStore(reg._be, now=lambda: 1000)

    def test_crud_roundtrip_and_isolation(self):
        st = self._store()
        created = st.create("ws-a", {"name": "ACME", "version": "1.0", "controls": [
            {"title": "No public buckets", "check_ids": ["S3-01"]}]}, created_by="u1")
        self.assertEqual(created["name"], "ACME")
        self.assertEqual(len(created["controls"]), 1)
        self.assertEqual(created["controls"][0]["check_ids"], ["S3-01"])
        # workspace isolation: ws-b cannot see ws-a's framework
        self.assertEqual(st.list("ws-b"), [])
        self.assertIsNone(st.get("ws-b", created["id"]))
        # update + name-uniqueness within a workspace
        st.create("ws-a", {"name": "Other", "controls": []})
        with self.assertRaises(Exception):
            st.update("ws-a", created["id"], {"name": "Other"})   # name clash
        upd = st.update("ws-a", created["id"], {"version": "2.0"})
        self.assertEqual(upd["version"], "2.0")
        # a DIFFERENT workspace may reuse the name
        st.create("ws-b", {"name": "ACME", "controls": []})
        self.assertTrue(st.delete("ws-a", created["id"]))
        self.assertIsNone(st.get("ws-a", created["id"]))

    def test_validate_rejects_bad_shape(self):
        from hub.cnapp_customframework import FrameworkError
        st = self._store()
        with self.assertRaises(FrameworkError):
            st.create("ws-a", {"controls": []})                   # no name
        with self.assertRaises(FrameworkError):
            st.create("ws-a", {"name": "x", "controls": [{"requirement": "no title"}]})


# ── hub + API ──────────────────────────────────────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False


@unittest.skipUnless(_HAVE_FASTAPI, "fastapi not installed")
class TestApi(unittest.TestCase):
    T0 = 1_700_000_000
    WS = "ws-a"

    def _svc(self, with_builder=True):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from hub.cnapp_workspace import WorkspaceStore
        from hub.cnapp_customframework import CustomFrameworkStore
        reg = AccountRegistry.open(":memory:")
        self.reg = reg
        return PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
            state=aws_state.StateStore(reg._be), workspaces=WorkspaceStore(reg._be),
            custom_frameworks=CustomFrameworkStore(reg._be) if with_builder else None,
            applications=None, clock=lambda: self.T0)

    def _client(self, svc):
        from hub.cnapp_api import Principal
        TestClient = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient
        sup = Principal(subject="root", is_superadmin=True)
        return TestClient(cnapp_api.create_app(svc, current_principal=lambda: sup))

    def _hdr(self):
        return {"X-Workspace-Id": self.WS}

    def _onboard(self, svc, c, *, findings=None):
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        svc.registry.upsert_account(ACCT, now_epoch=self.T0)
        svc.registry.set_onboarding_status(ACCT, "active", self.T0)
        svc.registry.bind_account(ACCT, self.WS, self.T0)
        svc.results.put(ACCT, {"finding_catalog": findings or []})

    def test_501_when_builder_disabled(self):
        svc = self._svc(with_builder=False); c = self._client(svc); self._onboard(svc, c)
        self.assertEqual(c.get("/compliance/custom-frameworks", headers=self._hdr()).status_code, 501)

    def test_admin_write_auditor_read_and_scorecard(self):
        # S3-01 is FAILING in the account; RDS-02 is not → AC-1 fails, AC-2 passes
        findings = [{"check_id": "S3-01", "status": "FAIL", "severity": "HIGH"},
                    {"check_id": "RDS-02", "status": "PASS"}]
        svc = self._svc(); c = self._client(svc); self._onboard(svc, c, findings=findings)
        r = c.post("/compliance/custom-frameworks", headers=self._hdr(), json={
            "name": "ACME Baseline", "version": "1.0", "controls": [
                {"id": "AC-1", "title": "No public buckets", "check_ids": ["S3-01"]},
                {"id": "AC-2", "title": "Encrypt data", "check_ids": ["RDS-02"]}]})
        self.assertEqual(r.status_code, 201, r.text)
        fwid = r.json()["id"]
        # auditor can read the definition list
        lst = c.get("/compliance/custom-frameworks", headers=self._hdr()).json()
        self.assertEqual(len(lst), 1)
        # the scorecard reflects the account's failing finding
        card = c.get(f"/accounts/{ACCT}/compliance/custom", headers=self._hdr()).json()
        fw = card["frameworks"][0]
        self.assertEqual(fw["controls_total"], 2)
        self.assertEqual(fw["controls_failed"], 1)
        self.assertEqual(fw["failed_controls"], ["AC-1"])
        self.assertEqual(fw["pass_rate"], 50.0)
        # org roll-up sees it too
        org = c.get("/org/compliance/custom", headers=self._hdr()).json()
        self.assertEqual(org["frameworks"][0]["controls_failed"], 1)
        # delete
        self.assertEqual(c.delete(f"/compliance/custom-frameworks/{fwid}", headers=self._hdr()).status_code, 204)

    def test_warnings_surface_on_unknown_check(self):
        svc = self._svc(); c = self._client(svc); self._onboard(svc, c)
        r = c.post("/compliance/custom-frameworks", headers=self._hdr(), json={
            "name": "Has unknowns", "controls": [
                {"id": "Z", "title": "bad", "check_ids": ["TOTALLY-NOT-A-CHECK"]}]})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertTrue(any("TOTALLY-NOT-A-CHECK" in w for w in r.json()["warnings"]))


if __name__ == "__main__":
    unittest.main()
