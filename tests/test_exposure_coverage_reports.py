"""Internet-exposed pods on Kubernetes paths, MTTR and digests for every cloud, running-image
coverage, SageMaker deployment, Nuclei import and the dashboard summary report.

What must hold:

* A LoadBalancer Service with a global IP, or an Ingress in front of a Service, exposes the
  pods the Service selects; a host-name-only address is a CONDITIONED exposure (D34: names
  are not resolved); a private IP exposes nothing; unread Services or pods claim nothing.
  An exposed pod's path to cluster-admin starts at the internet.
* A scope scan sends one drift digest, and a scope has MTTR and drift routes.
* Image coverage says, per running image, whether its CVEs were read and by what.
* A SageMaker model is deployed only when an endpoint serves it, not deployed only when
  every endpoint was read, and otherwise not established.
* A Nuclei JSON export keeps no request, response or query string.
* The dashboard summary is organization-wide and states what it could not establish.
"""
import os
import sys
from unittest.mock import MagicMock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import cnapp_dast, k8s_exposure as X                         # noqa: E402
from engine import k8s_checks as K, k8s_source as S                      # noqa: E402

POD = f"k8s:{F.UID}:app:Pod:web-0"


def _svc(name, *, ip=None, host=None, kind="LoadBalancer", selector=None, ns="app"):
    points = ([{"ip": ip}] if ip else []) + ([{"hostname": host}] if host else [])
    return {"metadata": {"name": name, "namespace": ns},
            "spec": {"type": kind, "selector": selector if selector is not None else {"app": "web"}},
            "status": {"loadBalancer": {"ingress": points}}}


def _pod(name="web-0", labels=None):
    p = F.pod(name, "app", sa="web")
    p["metadata"]["labels"] = labels if labels is not None else {"app": "web"}
    return p


# ── 1. exposure ──────────────────────────────────────────────────────────────
def test_who_the_internet_reaches_and_how_sure_that_is():
    pods = [_pod(), _pod("db-0", {"app": "db"})]
    e = X.exposed_pods([_svc("public", ip="35.190.20.30")], [], pods)
    assert set(e) == {("app", "web-0")} and e[("app", "web-0")][0]["conditioned"] is False
    host = X.exposed_pods([_svc("byname", host="lb.example.com")], [], pods)
    assert host[("app", "web-0")][0]["conditioned"] is True
    assert X.exposed_pods([_svc("private", ip="10.0.0.5")], [], pods) == {}
    assert X.exposed_pods([_svc("cip", ip="35.190.20.30", kind="ClusterIP")], [], pods) == {}
    ing = {"metadata": {"name": "front", "namespace": "app"},
           "spec": {"rules": [{"http": {"paths": [{"backend": {"service": {"name": "inner"}}}]}}]},
           "status": {"loadBalancer": {"ingress": [{"ip": "34.120.10.20"}]}}}
    via = X.exposed_pods([_svc("inner", kind="ClusterIP")], [ing], pods)
    assert via[("app", "web-0")][0]["via"] == "ingress"
    assert X.exposed_pods(None, [], pods) is None and X.exposed_pods([], [], None) is None


def test_an_exposed_pods_path_starts_at_the_internet():
    est = F.merge(F.builtins(), F.population_grants())
    est["pods"] = [_pod() if p["metadata"]["name"] == "web-0" else p for p in est["pods"]]
    est["services"] = [_svc("public", ip="35.190.20.30")]
    t = F.FakeApiServer(est, issuer="https://issuer.example")
    sc = K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))
    (edge,) = sc.graph.out_edges(X.INTERNET, {"EXPOSED_TO"})
    assert edge["dst"] == POD and edge["props"]["conditioned"] is False
    assert any(p.nodes[0] == X.INTERNET and p.nodes[1] == POD for p in sc.attack_paths)
    assert not any(p.nodes[0] == POD for p in sc.attack_paths)


# ── 6. every cloud's MTTR, drift and digest ─────────────────────────────────
def test_a_scope_scan_sends_a_digest_and_has_mttr_and_drift():
    from test_clusters_fleet import Hub, ROOT
    hub = Hub()
    sent = []
    hub.svc.connectors = hub.svc.connectors or MagicMock()
    hub.svc.notify_digest = lambda uid, drift, **kw: sent.append((uid, kw["scan_id"]))
    hub.scan()
    assert sent and sent[0][0] == ROOT
    c = hub.client("ws-a")
    assert c.get(f"/scopes/{ROOT}/mttr").status_code == 200
    drift = c.get(f"/scopes/{ROOT}/drift")
    assert drift.status_code == 200 and "scan_id" in drift.json()


# ── 8. running-image coverage ────────────────────────────────────────────────
def test_image_coverage_says_what_read_each_image():
    from test_clusters_fleet import Hub, ROOT
    hub = Hub()
    payload = hub.scan()
    inv = dict(payload.get("cluster_inventory") or {})
    inv["running_images"] = {"images": [
        {"ref": "h/a@sha256:aaa", "digest": "sha256:aaa", "pods": ["app/a"], "pods_total": 1},
        {"ref": "h/b@sha256:bbb", "digest": "sha256:bbb", "pods": ["app/b"], "pods_total": 1}],
        "images_total": 2, "images_truncated": False, "no_digest": 1}
    hub.svc.results.put(ROOT, {**payload, "cluster_inventory": inv})
    row = hub.svc.create_registry({"name": "R", "type": "harbor", "host": "h.corp",
                                   "enabled": True, "images": ["a:1"]}, workspace_id="ws-a")
    hub.svc.registry_admin.put_scan(row["connector_id"], "ws-a", {"images": [
        {"digest": "sha256:aaa", "index_digest": None, "ok": True}], "gaps": [], "notes": []},
        trigger="manual", now=1)
    cov = hub.svc.cluster_detail(ROOT)["image_coverage"]
    assert (cov["by_registry"], cov["unknown"], cov["no_digest"]) == (1, 1, 1)
    assert cov["unknown_images"] == ["h/b@sha256:bbb"]
    assert hub.svc.image_coverage(ROOT, {"counts": {}})["read"] is False


# ── 10. SageMaker deployment ─────────────────────────────────────────────────
def test_a_sagemaker_model_is_deployed_only_when_an_endpoint_serves_it():
    from test_inventory_and_running import _scanner
    sm = MagicMock()
    sm.list_models.return_value = {"Models": [{"ModelName": "served"}, {"ModelName": "idle"}]}
    sm.list_endpoints.return_value = {"Endpoints": [{"EndpointName": "ep1",
                                                     "EndpointStatus": "InService"}]}
    sm.describe_endpoint.return_value = {"EndpointConfigName": "cfg1"}
    sm.describe_endpoint_config.return_value = {"ProductionVariants": [{"ModelName": "served"}]}
    s = _scanner({"sagemaker": sm}, ["SAGEMAKER"])
    s._sm_inventory(sm)
    got = {m["name"]: m["deployed"] for m in s._ai_inv.to_dict()["sagemaker_models"]}
    assert got == {"served": True, "idle": False}
    sm.describe_endpoint.side_effect = RuntimeError("ThrottlingException")
    s = _scanner({"sagemaker": sm}, ["SAGEMAKER"])
    s._sm_inventory(sm)
    got = {m["name"]: m["deployed"] for m in s._ai_inv.to_dict()["sagemaker_models"]}
    assert got == {"served": None, "idle": None}               # not established
    assert not [r for r in s.results if r.check_id.startswith("SM-")]


# ── 10. Nuclei ───────────────────────────────────────────────────────────────
def test_a_nuclei_export_keeps_no_request_response_or_query():
    doc = [{"template-id": "CVE-2021-44228", "info": {"name": "Log4Shell", "severity": "critical"},
            "type": "http", "host": "app.example.com",
            "url": "https://app.example.com/api?token=secret", "matched-at":
            "https://app.example.com/api?token=secret", "request": "GET /api?token=secret",
            "response": "HTTP/1.1 200", "curl-command": "curl ...", "timestamp": "2026-11-29T00:00:00Z"},
           {"template-id": "odd", "info": {"name": "Odd", "severity": "unknown"}}]
    rep = cnapp_dast.parse_report(doc)
    assert rep["tool"] == "Nuclei" and rep["unrated"] == 1
    f = rep["findings"][0]
    assert (f["severity"], f["endpoint"], f["method"]) == ("CRITICAL",
                                                          "https://app.example.com/api", None)
    import json
    assert "secret" not in json.dumps(rep) and "HTTP/1.1" not in json.dumps(rep)
    assert cnapp_dast.summarize([("s", rep)])["by_severity"]["CRITICAL"] == 1


# ── 10. the dashboard summary report ─────────────────────────────────────────
def test_the_dashboard_summary_is_organization_wide_and_says_what_it_lacks():
    import pytest
    from engine import cnapp_report
    from test_clusters_fleet import Hub
    hub = Hub()
    hub.scan()
    out = hub.svc.build_report("dashboard-summary", "docx", workspace_id="ws-a")
    assert out and out["filename"].endswith(".docx")
    inputs = hub.svc.report_inputs("dashboard-summary", workspace_id="ws-a")
    doc = cnapp_report.build_document("dashboard-summary", inputs, scope_label="org",
                                      generated_at="t")
    text = " ".join(str(getattr(b, "text", "")) for b in doc.blocks)
    assert "not established: no registry holds a stored scan" in text
    with pytest.raises(cnapp_report.ReportError):
        hub.svc.report_inputs("dashboard-summary", account_id="111111111111")
