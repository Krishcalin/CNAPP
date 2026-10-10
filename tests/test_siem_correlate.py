#!/usr/bin/env python3
"""SIEM correlation lane (per-workspace rules -> correlated cases; P2 #4d).

A correlation rule stitches several detections sharing an entity within a time window into
one case. Pure engine: parse_match (the closed matcher DSL, write-time boundary), matches,
evaluate (cross-source clustering + window + thresholds + group_by). Store: the
correlation_rules CRUD round-trip + isolation. Hub + API: admin-write / auditor-read, 501
when disabled, and cases that reflect the account's stored detections. Read-time over
cdr_detections; never touches the frozen attack-path enumerator.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_siem_correlate as sc

ACCT = "111122223333"


def _det(did, source, epoch, *, node_key="i-dev", band="High", type="t", on_path=False):
    return {"detection_id": did, "source": source, "type": type, "title": f"{source} {did}",
            "node_key": node_key, "node_kind": "EC2Instance", "band": band,
            "on_attack_path": on_path, "last_seen_epoch": epoch, "first_seen_epoch": epoch}


_MATCH = {"op": "and", "clauses": [{"field": "band", "op": "in", "value": ["Critical", "High"]}]}


def _rule(**kw):
    d = {"id": "cr-1", "name": "multi-source", "severity": "HIGH", "group_by": "node_key",
         "window_seconds": 3600, "min_count": 2, "min_distinct_sources": 2,
         "match": _MATCH, "enabled": True}
    d.update(kw)
    return d


# ── engine: parse_match ─────────────────────────────────────────────────────────
class TestParseMatch(unittest.TestCase):
    def test_valid(self):
        m = sc.parse_match({"op": "or", "clauses": [
            {"field": "source", "op": "eq", "value": "guardduty"},
            {"field": "on_attack_path", "op": "is_true"}]})
        self.assertEqual(m["op"], "or")
        self.assertEqual(len(m["clauses"]), 2)

    def test_rejects_unknown_field_and_op(self):
        with self.assertRaises(sc.MatchError):
            sc.parse_match({"clauses": [{"field": "prompt", "op": "eq", "value": "x"}]})
        with self.assertRaises(sc.MatchError):
            sc.parse_match({"clauses": [{"field": "band", "op": "regex", "value": "x"}]})
        with self.assertRaises(sc.MatchError):
            sc.parse_match({"clauses": []})                      # empty
        with self.assertRaises(sc.MatchError):
            sc.parse_match({"clauses": [{"field": "band", "op": "in", "value": "High"}]})  # in needs list


# ── engine: matches + evaluate ────────────────────────────────────────────────────
class TestEvaluate(unittest.TestCase):
    def test_matches(self):
        m = sc.parse_match(_MATCH)
        self.assertTrue(sc.matches(_det("a", "guardduty", 100), m))
        self.assertFalse(sc.matches(_det("a", "guardduty", 100, band="Low"), m))

    def test_cross_source_case(self):
        # two DIFFERENT sources on the same entity within the window -> one case
        dets = [_det("a", "guardduty", 100), _det("b", "owned-sensor", 200)]
        cases = sc.evaluate(_rule(), dets)
        self.assertEqual(len(cases), 1)
        c = cases[0]
        self.assertEqual(c["entity"], "i-dev")
        self.assertEqual(c["detection_count"], 2)
        self.assertEqual(c["distinct_sources"], ["guardduty", "owned-sensor"])
        self.assertEqual(c["sources_count"], 2)
        self.assertEqual(c["severity"], "HIGH")

    def test_single_source_fails_distinct_threshold(self):
        dets = [_det("a", "guardduty", 100), _det("b", "guardduty", 200)]
        self.assertEqual(sc.evaluate(_rule(min_distinct_sources=2), dets), [])
        # but min_distinct_sources=1 with min_count=2 raises a case
        self.assertEqual(len(sc.evaluate(_rule(min_distinct_sources=1), dets)), 1)

    def test_window_excludes_far_apart(self):
        dets = [_det("a", "guardduty", 100), _det("b", "owned-sensor", 100 + 99999)]
        self.assertEqual(sc.evaluate(_rule(window_seconds=3600), dets), [])

    def test_group_by_separates_entities(self):
        dets = [_det("a", "guardduty", 100, node_key="i-1"),
                _det("b", "owned-sensor", 150, node_key="i-2")]
        self.assertEqual(sc.evaluate(_rule(), dets), [])          # different entities, no case

    def test_disabled_rule_yields_nothing(self):
        dets = [_det("a", "guardduty", 100), _det("b", "owned-sensor", 200)]
        self.assertEqual(sc.evaluate(_rule(enabled=False), dets), [])


# ── store ────────────────────────────────────────────────────────────────────────
class TestStore(unittest.TestCase):
    def _store(self):
        from store import aws_state  # noqa: F401
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_correlationrule import CorrelationRuleStore
        reg = AccountRegistry.open(":memory:")
        return CorrelationRuleStore(reg._be, now=lambda: 1000)

    def test_crud_roundtrip_and_isolation(self):
        st = self._store()
        r = st.create("ws-a", {"name": "multi-source", "match": _MATCH,
                               "min_distinct_sources": 2}, created_by="u1")
        self.assertEqual(r["name"], "multi-source")
        self.assertEqual(r["match"]["clauses"][0]["field"], "band")
        self.assertEqual(st.list("ws-b"), [])                    # workspace isolation
        with self.assertRaises(Exception):
            st.create("ws-a", {"name": "multi-source", "match": _MATCH})  # name clash
        upd = st.update("ws-a", r["id"], {"severity": "CRITICAL", "enabled": False})
        self.assertEqual(upd["severity"], "CRITICAL")
        self.assertEqual(st.list("ws-a", enabled_only=True), [])  # disabled filtered out
        self.assertTrue(st.delete("ws-a", r["id"]))

    def test_validate_rejects_bad_matcher(self):
        from hub.cnapp_correlationrule import CorrelationRuleError
        st = self._store()
        with self.assertRaises(CorrelationRuleError):
            st.create("ws-a", {"name": "bad", "match": {"clauses": [{"field": "nope", "op": "eq", "value": "x"}]}})
        with self.assertRaises(CorrelationRuleError):
            st.create("ws-a", {"name": "x", "match": _MATCH, "window_seconds": 5})  # below MIN_WINDOW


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

    def _svc(self, with_lane=True):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from hub.cnapp_workspace import WorkspaceStore
        from hub.cnapp_correlationrule import CorrelationRuleStore
        reg = AccountRegistry.open(":memory:")
        self.state = aws_state.StateStore(reg._be)
        return PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
            state=self.state, workspaces=WorkspaceStore(reg._be),
            correlation_rules=CorrelationRuleStore(reg._be) if with_lane else None,
            applications=None, clock=lambda: self.T0)

    def _client(self, svc):
        from hub.cnapp_api import Principal
        TestClient = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient
        sup = Principal(subject="root", is_superadmin=True)
        return TestClient(cnapp_api.create_app(svc, current_principal=lambda: sup))

    def _hdr(self):
        return {"X-Workspace-Id": self.WS}

    def _onboard(self, svc, c):
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        svc.registry.upsert_account(ACCT, now_epoch=self.T0)
        svc.registry.set_onboarding_status(ACCT, "active", self.T0)
        svc.registry.bind_account(ACCT, self.WS, self.T0)
        # two detections from different sources on the same entity, inside the window
        svc.state.upsert_cdr_detection(ACCT, {"id": "d1", "source": "guardduty", "type": "t",
                                              "title": "gd", "node_key": "i-dev", "band": "High",
                                              "priority_score": 5}, self.T0)
        svc.state.upsert_cdr_detection(ACCT, {"id": "d2", "source": "owned-sensor", "type": "t",
                                              "title": "sensor", "node_key": "i-dev", "band": "High",
                                              "priority_score": 5}, self.T0 + 100)

    def test_501_when_lane_disabled(self):
        svc = self._svc(with_lane=False); c = self._client(svc); self._onboard(svc, c)
        self.assertEqual(c.get("/correlation-rules", headers=self._hdr()).status_code, 501)

    def test_admin_write_auditor_read_and_cases(self):
        svc = self._svc(); c = self._client(svc); self._onboard(svc, c)
        r = c.post("/correlation-rules", headers=self._hdr(), json={
            "name": "multi-source on one workload", "severity": "HIGH", "group_by": "node_key",
            "window_seconds": 3600, "min_count": 2, "min_distinct_sources": 2,
            "match": {"op": "and", "clauses": [{"field": "band", "op": "in", "value": ["Critical", "High"]}]}})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(len(c.get("/correlation-rules", headers=self._hdr()).json()), 1)
        cases = c.get(f"/accounts/{ACCT}/correlated", headers=self._hdr()).json()
        self.assertEqual(cases["case_count"], 1)
        case = cases["cases"][0]
        self.assertEqual(case["entity"], "i-dev")
        self.assertEqual(sorted(case["distinct_sources"]), ["guardduty", "owned-sensor"])
        org = c.get("/org/correlated", headers=self._hdr()).json()
        self.assertEqual(org["case_count"], 1)
        self.assertEqual(org["cases"][0]["account"], ACCT)

    def test_bad_matcher_is_400(self):
        svc = self._svc(); c = self._client(svc); self._onboard(svc, c)
        r = c.post("/correlation-rules", headers=self._hdr(), json={
            "name": "bad", "match": {"clauses": [{"field": "prompt", "op": "eq", "value": "x"}]}})
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
