#!/usr/bin/env python3
"""K8s admission-control decision engine (engine/aws_admission.py).

Pure-engine tests: the escape-primitive deny rules, the softer warn rules, policy modes
(enforce blocks / warn + dryrun admit-but-surface), workload-template extraction, and the
AdmissionReview response shape. No cluster, no network.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_admission as adm


def _pod(**sc_or_spec):
    c = {"name": "app", "image": "registry.example.com/app@sha256:" + "a" * 64,
         "securityContext": sc_or_spec.pop("sc", {"runAsNonRoot": True, "readOnlyRootFilesystem": True},),
         "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}}}
    spec = {"containers": [c], "automountServiceAccountToken": False}
    spec.update(sc_or_spec)
    return {"kind": "Pod", "metadata": {"name": "p1", "namespace": "prod"}, "spec": spec}


class TestDenyRules(unittest.TestCase):
    def test_clean_pod_is_admitted(self):
        d = adm.evaluate(_pod())
        self.assertTrue(d["allowed"])
        self.assertEqual(d["denials"], [])

    def test_privileged_denied(self):
        d = adm.evaluate(_pod(sc={"privileged": True}))
        self.assertFalse(d["allowed"])
        self.assertTrue(any("privileged" in x for x in d["denials"]))

    def test_host_namespace_denied(self):
        self.assertFalse(adm.evaluate(_pod(hostPID=True))["allowed"])
        self.assertFalse(adm.evaluate(_pod(hostNetwork=True))["allowed"])

    def test_hostpath_denied(self):
        d = adm.evaluate(_pod(volumes=[{"name": "v", "hostPath": {"path": "/"}}]))
        self.assertFalse(d["allowed"])

    def test_dangerous_cap_denied(self):
        d = adm.evaluate(_pod(sc={"capabilities": {"add": ["SYS_ADMIN"]}}))
        self.assertFalse(d["allowed"])
        self.assertTrue(any("SYS_ADMIN" in x for x in d["denials"]))

    def test_registry_allowlist_denies_outsider(self):
        d = adm.evaluate({"kind": "Pod", "metadata": {}, "spec": {"containers": [
            {"name": "x", "image": "evil.io/x:1"}]}},
            {"allowed_registries": ["registry.example.com"]})
        self.assertFalse(d["allowed"])


class TestWarnRules(unittest.TestCase):
    def test_soft_rules_warn_not_deny(self):
        pod = {"kind": "Pod", "metadata": {}, "spec": {"containers": [
            {"name": "x", "image": "app:latest"}]}}      # latest + no limits + root + writable fs
        d = adm.evaluate(pod)
        self.assertTrue(d["allowed"])                    # none of these BLOCK
        self.assertTrue(any("not pinned" in w for w in d["warnings"]))
        self.assertTrue(any("resource limits" in w for w in d["warnings"]))
        self.assertTrue(any("runAsNonRoot" in w for w in d["warnings"]))


class TestModes(unittest.TestCase):
    def test_warn_mode_admits_would_be_denials(self):
        d = adm.evaluate(_pod(sc={"privileged": True}), {"mode": "warn"})
        self.assertTrue(d["allowed"])
        self.assertEqual(d["denials"], [])
        self.assertTrue(any("privileged" in w for w in d["warnings"]))

    def test_dryrun_admits(self):
        self.assertTrue(adm.evaluate(_pod(hostPID=True), {"mode": "dryrun"})["allowed"])

    def test_bad_policy_rejected(self):
        with self.assertRaises(ValueError):
            adm.normalize_policy({"mode": "nuke"})
        with self.assertRaises(ValueError):
            adm.normalize_policy({"bogus": 1})


class TestTemplateExtraction(unittest.TestCase):
    def test_deployment_template(self):
        obj = {"kind": "Deployment", "metadata": {"name": "d", "namespace": "ns"},
               "spec": {"template": {"spec": {"containers": [
                   {"name": "c", "image": "x", "securityContext": {"privileged": True}}]}}}}
        d = adm.evaluate(obj)
        self.assertFalse(d["allowed"])
        self.assertEqual(d["kind"], "Deployment")

    def test_cronjob_template(self):
        obj = {"kind": "CronJob", "metadata": {},
               "spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [
                   {"name": "c", "image": "x", "securityContext": {"privileged": True}}]}}}}}}
        self.assertFalse(adm.evaluate(obj)["allowed"])


class TestResponse(unittest.TestCase):
    def test_admission_review_response_shape(self):
        review = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                  "request": {"uid": "abc-123", "object": _pod(sc={"privileged": True})}}
        resp = adm.admission_response(review)
        self.assertEqual(resp["response"]["uid"], "abc-123")
        self.assertFalse(resp["response"]["allowed"])
        self.assertIn("DENIED", resp["response"]["status"]["message"])

    def test_clean_response_allows(self):
        review = {"request": {"uid": "u1", "object": _pod()}}
        resp = adm.admission_response(review)
        self.assertTrue(resp["response"]["allowed"])
        self.assertNotIn("status", resp["response"])


# ── store ─────────────────────────────────────────────────────────────────────
class TestStore(unittest.TestCase):
    def _state(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        reg = AccountRegistry.open(":memory:")
        return aws_state.StateStore(reg._be)

    def test_record_and_list(self):
        st = self._state()
        st.record_admission_decision({"cluster": "c1", "namespace": "prod", "kind": "Pod",
                                      "name": "p1", "decision": "deny", "policy_mode": "enforce",
                                      "reasons": ["privileged"]}, 1000)
        st.record_admission_decision({"cluster": "c2", "decision": "warn", "reasons": ["latest"]}, 2000)
        rows = st.list_admission_decisions()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["cluster"], "c2")        # newest first
        self.assertEqual(rows[0]["reasons"], ["latest"])
        self.assertEqual(len(st.list_admission_decisions(cluster="c1")), 1)

    def test_workspace_isolation(self):
        # One tenant must never read another's admission decisions (cluster/workload names +
        # reasons leak topology). The workspace_id filter is the guard.
        st = self._state()
        st.record_admission_decision({"workspace_id": "ws-a", "cluster": "ca", "decision": "deny",
                                      "reasons": ["privileged"]}, 1000)
        st.record_admission_decision({"workspace_id": "ws-b", "cluster": "cb", "decision": "deny",
                                      "reasons": ["hostPID"]}, 2000)
        a = st.list_admission_decisions(workspace_id="ws-a")
        self.assertEqual([r["cluster"] for r in a], ["ca"])              # only ws-a's
        self.assertEqual(len(st.list_admission_decisions(workspace_id="ws-b")), 1)
        self.assertEqual(len(st.list_admission_decisions()), 2)          # None = global (superadmin)


# ── hub + API (opt-in gate, decide, audit) ─────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False


@unittest.skipUnless(_HAVE_FASTAPI, "fastapi not installed")
class TestApi(unittest.TestCase):
    T0 = 1_700_000_000
    WS = "ws-a"
    CLUSTER = "eks-prod"

    def _svc(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from hub.cnapp_workspace import WorkspaceStore
        reg = AccountRegistry.open(":memory:")
        return PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
            state=aws_state.StateStore(reg._be), workspaces=WorkspaceStore(reg._be),
            applications=None, clock=lambda: self.T0)

    def _client(self, svc):
        from hub.cnapp_api import Principal
        TestClient = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient
        sup = Principal(subject="root", is_superadmin=True)
        return TestClient(cnapp_api.create_app(svc, current_principal=lambda: sup))

    def _hdr(self):
        return {"X-Workspace-Id": self.WS}

    def _review(self, obj):
        return {"review": {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                           "request": {"uid": "u1", "object": obj}}}

    def _priv_pod(self):
        return {"kind": "Pod", "metadata": {"name": "bad", "namespace": "prod"},
                "spec": {"containers": [{"name": "c", "image": "x", "securityContext": {"privileged": True}}]}}

    def _enable(self, c):
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        return c.put(f"/workspaces/{self.WS}/entitlements/admission-webhook",
                     json={"enabled": True}, headers=self._hdr())

    def test_review_403_until_enabled(self):
        svc = self._svc(); c = self._client(svc)
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        r = c.post(f"/clusters/{self.CLUSTER}/admission/review", headers=self._hdr(),
                   json=self._review(self._priv_pod()))
        self.assertEqual(r.status_code, 403)

    def test_privileged_denied_and_audited(self):
        svc = self._svc(); c = self._client(svc)
        self.assertEqual(self._enable(c).status_code, 200)
        r = c.post(f"/clusters/{self.CLUSTER}/admission/review", headers=self._hdr(),
                   json=self._review(self._priv_pod()))
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()["response"]["allowed"])
        self.assertIn("DENIED", r.json()["response"]["status"]["message"])
        dec = c.get("/admission/decisions", headers=self._hdr())
        self.assertEqual(dec.json()["summary"]["deny"], 1)
        self.assertEqual(dec.json()["decisions"][0]["cluster"], self.CLUSTER)

    def test_clean_pod_admitted_not_audited(self):
        svc = self._svc(); c = self._client(svc); self._enable(c)
        clean = {"kind": "Pod", "metadata": {"name": "ok"}, "spec": {"containers": [
            {"name": "c", "image": "r@sha256:" + "a" * 64,
             "securityContext": {"runAsNonRoot": True, "readOnlyRootFilesystem": True},
             "resources": {"limits": {"cpu": "1", "memory": "1Gi"}}}],
            "automountServiceAccountToken": False}}
        r = c.post(f"/clusters/{self.CLUSTER}/admission/review", headers=self._hdr(), json=self._review(clean))
        self.assertTrue(r.json()["response"]["allowed"])
        self.assertEqual(c.get("/admission/decisions", headers=self._hdr()).json()["summary"]["total"], 0)

    def test_warn_mode_admits_and_audits_warn(self):
        svc = self._svc(); c = self._client(svc); self._enable(c)
        body = self._review(self._priv_pod()); body["policy"] = {"mode": "warn"}
        r = c.post(f"/clusters/{self.CLUSTER}/admission/review", headers=self._hdr(), json=body)
        self.assertTrue(r.json()["response"]["allowed"])      # warn mode admits
        self.assertEqual(c.get("/admission/decisions", headers=self._hdr()).json()["summary"]["warn"], 1)


if __name__ == "__main__":
    unittest.main()


# ── review 2026-11-29, CB-17: the 500-row cap is declared and the roll-up is a count ──
def _admission_service():
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    return PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), clock=lambda: 5000)


def test_the_admission_roll_up_counts_the_ledger_not_the_page():
    svc = _admission_service()
    for i in range(520):
        svc.state.record_admission_decision(
            {"cluster": "prod", "kind": "Pod", "name": f"p{i}",
             "decision": "deny" if i % 4 else "warn", "reasons": ["privileged"]}, 1000 + i)
    out = svc.admission_decisions()
    assert len(out["decisions"]) == 500                       # the page
    assert out["decisions_total"] == 520 and out["decisions_truncated"] is True
    assert out["summary"] == {"total": 520, "deny": 390, "warn": 130}
    assert out["decisions"][0]["name"] == "p519"              # newest first


def test_a_small_admission_ledger_is_whole_and_says_so():
    svc = _admission_service()
    svc.state.record_admission_decision({"workspace_id": "ws-a", "cluster": "ca",
                                         "decision": "deny", "reasons": ["x"]}, 1000)
    svc.state.record_admission_decision({"workspace_id": "ws-b", "cluster": "cb",
                                         "decision": "warn", "reasons": ["y"]}, 2000)
    out = svc.admission_decisions()
    assert out["decisions_total"] == 2 and out["decisions_truncated"] is False
    assert out["summary"] == {"total": 2, "deny": 1, "warn": 1}
    # the count is isolated exactly as the list is
    assert svc.state.count_admission_decisions(workspace_id="ws-a") == {"deny": 1}
    assert svc.state.count_admission_decisions(cluster="cb") == {"warn": 1}
    assert svc.state.count_admission_decisions(workspace_id="ws-none") == {}
