"""The organization dashboard's hub views (hub/cnapp_dashboard, D38).

What must hold:

* Coverage says, per source, whether it is connected and how much a scan reached; a source
  this hub has no store for says why, never "none".
* Compliance by framework covers every cloud, names each framework's edition, and ranks
  scopes by failure rate with the counts beside it.
* Trends come from the lifecycle store, for every cloud; a scope with no scan in the
  window says so, never "no change".
* Runtime analytics group detections in the window and say which pods a PROPOSED (audit)
  policy covers; nothing is called blocked.
* An Overview layout is the caller's own, validated, and can be reset.
* An imported DAST report keeps no query string, parameter, attack or evidence, takes its
  severity from ZAP's documented riskdesc, and leaves an unknown risk unrated.
* Secrets in connected code keep a preview only and are never verified.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_k8s as F                                                    # noqa: E402
from engine import cnapp_dast, k8s_kubearmor                             # noqa: E402
from hub import cnapp_dashboard as DB                                    # noqa: E402
from test_clusters_fleet import ROOT, T0, Hub                            # noqa: E402

ACCT = "210987654321"
KEY = "AKIA" + "Q" * 16          # matches the content pattern; not a real key


def _aws(hub, payload=None):
    reg = hub.svc.registry
    reg.upsert_account(ACCT, now_epoch=1)
    reg.set_onboarding_status(ACCT, "active", 1)
    reg.bind_account(ACCT, "ws-a", now_epoch=1)
    if payload is not None:
        hub.svc.results.put(ACCT, payload)


def _zap(**alert):
    a = {"pluginid": "40012", "alert": "Cross Site Scripting (Reflected)",
         "riskdesc": "High (Medium)", "cweid": "79",
         "instances": [{"uri": "https://app.example.com/search?q=<script>&session=abc",
                        "method": "GET", "param": "q", "attack": "<script>alert(1)</script>",
                        "evidence": "<script>alert(1)</script>"}]}
    a.update(alert)
    return {"@version": "2.15.0", "@generated": "Thu, 26 Nov 2026 10:00:00",
            "site": [{"@name": "https://app.example.com", "alerts": [a]}]}


# ── coverage ─────────────────────────────────────────────────────────────────
def test_coverage_names_what_is_connected_and_what_is_not():
    hub = Hub()
    src = {s["source"]: s for s in hub.client("ws-a").get("/org/coverage").json()["sources"]}
    assert src["cloud:kubernetes"]["connected"] is True and src["cloud:kubernetes"]["scanned"] == 0
    assert src["cloud:gcp"]["connected"] is False
    assert src["code-scanners"]["count"] == 0 and "not enabled" in src["code-scanners"]["why"]
    assert src["dast"]["connected"] is False and src["repositories"]["connected"] is False
    hub.scan()
    src = {s["source"]: s for s in hub.client("ws-a").get("/org/coverage").json()["sources"]}
    assert src["cloud:kubernetes"]["scanned"] == 1
    assert hub.client("ws-b").get("/org/coverage").json()["sources"][0]["count"] == 0


# ── compliance by framework ──────────────────────────────────────────────────
def test_compliance_by_framework_across_clouds_with_editions_and_rates():
    hub = Hub()
    hub.scan()
    out = hub.client("ws-a").get("/org/compliance/frameworks").json()
    rows = {r["framework"]: r for r in out["frameworks"]}
    k = rows["CIS-K8S"]
    assert (k["name"], k["version"]) == ("CIS Kubernetes Benchmark", "2.0")
    assert k["providers"] == ["kubernetes"] and k["scopes"] == 1
    assert k["rate"] == DB.rate(k["failed"], k["passed"])
    assert k["worst"][0]["scope_uid"] == ROOT
    assert out["scopes_scanned"] == 1


def test_rates_rank_by_share_not_by_size():
    rows = DB.compliance_by_framework(
        [("big", "aws", {"X": {"controls_passed": 900, "controls_failed": 100}}),
         ("small", "gcp", {"X": {"controls_passed": 5, "controls_failed": 5}}),
         ("none", "azure", {"X": {"controls_passed": 0, "controls_failed": 0,
                                  "controls_not_evaluated": 3}})], {})
    (x,) = rows
    assert [w["scope_uid"] for w in x["worst"]] == ["small", "big"]
    assert x["unevaluated_scopes"] == 1 and x["rate"] == round(100 * 105 / 1010, 1)


# ── trends ───────────────────────────────────────────────────────────────────
def test_trends_from_the_lifecycle_store_for_every_cloud():
    hub = Hub()
    _aws(hub, {"posture_score": 60.0, "results": []})
    r = lambda st, n: {"status": st, "check_id": "S3-01", "section": "S3",   # noqa: E731
                       "resource": f"b{n}", "message": "m", "severity": "HIGH"}
    hub.svc.record_lifecycle(ACCT, {"posture_score": 60.0, "results": [r("FAIL", 1),
                                                                       r("FAIL", 2)]},
                             scan_id="s1", scan_epoch=T0 - 10 * 86400)
    hub.svc.record_lifecycle(ACCT, {"posture_score": 70.0, "results": [r("FAIL", 1),
                                                                       r("FAIL", 3)]},
                             scan_id="s2", scan_epoch=T0 - 86400)
    a = hub.client("ws-a")
    out = a.get("/org/trends", params={"days": 7}).json()
    rows = {r["provider"]: r for r in out["accounts"]}
    w = rows["aws"]["window"]
    assert (w["scans"], w["new"], w["resolved"], w["open"]) == (1, 1, 1, 2)
    assert (w["posture_from"], w["posture_to"]) == (60.0, 70.0)
    # a cluster with no scan yet says so; it is never "no change"
    assert rows["kubernetes"]["window"] is None
    assert rows["kubernetes"]["why"] == "no scan finished in the window"
    assert out["not_recorded"] == []
    hub.scan()                                        # a scope scan now feeds the store
    out = a.get("/org/trends", params={"days": 7}).json()
    k = {r["provider"]: r for r in out["accounts"]}["kubernetes"]
    assert k["window"]["scans"] == 1 and k["window"]["first_scan_in_window"] is True
    assert out["totals"]["scans"] == 2
    assert a.get("/org/trends", params={"days": 5}).status_code == 400
    assert DB.trend_window([{"ts_epoch": 1}], since=10) is None


# ── runtime analytics ────────────────────────────────────────────────────────
def test_runtime_groups_and_names_pods_a_proposed_policy_covers():
    hub = Hub()
    p = hub.scan()
    pod = f"k8s:{F.UID}:app:Pod:priv"
    hub.svc.results.put(ROOT, {**p, "runtime_policies": [
        {"metadata": {"name": k8s_kubearmor.policy_name(pod), "namespace": "app"}}]})
    be = hub.svc.state._be
    for i, (node, age) in enumerate(((pod, 600), (pod, 1200), (f"k8s:{F.UID}:web:Pod:x", 600),
                                     (pod, 40 * 86400))):
        be.execute("INSERT INTO cdr_detections(account, detection_id, source, band, node_id, "
                   "node_kind, incident, first_seen_epoch, last_seen_epoch) "
                   "VALUES(?,?,?,?,?,?,?,?,?)",
                   (ROOT, f"d{i}", "falco", "HIGH", node, "KubePod", int(i == 0),
                    T0 - age, T0 - age))
    out = hub.client("ws-a").get("/org/runtime", params={"window_hours": 24}).json()
    assert out["detections"] == 3 and out["incidents"] == 1 and out["mode"] == "audit"
    top = out["workloads"][0]
    assert (top["node_id"], top["count"], top["proposed_policy"]) == (pod, 2, True)
    assert {n["namespace"]: n["count"] for n in out["namespaces"]} == {"app": 2, "web": 1}
    assert out["covered_by_proposed_policy"] == 1
    assert "block" not in json.dumps(out).lower()


# ── the arrangeable Overview ─────────────────────────────────────────────────
def test_a_layout_is_the_callers_own_and_validated():
    hub = Hub()
    a, b = hub.client("ws-a"), hub.client("ws-b")
    assert a.get("/me/overview-layout").json()["saved"] is False
    panels = [{"id": "top-attack-paths"}, {"id": "dast", "hidden": True}]
    r = a.put("/me/overview-layout", json={"panels": panels})
    assert r.status_code == 200 and r.json()["panels"] == [
        {"id": "top-attack-paths", "hidden": False}, {"id": "dast", "hidden": True}]
    assert b.get("/me/overview-layout").json()["saved"] is False
    for bad in ([{"id": "Bad Id"}], [{"id": "x1"}, {"id": "x1"}], [{"id": "ok", "hidden": 1}]):
        assert a.put("/me/overview-layout", json={"panels": bad}).status_code == 400, bad
    assert a.delete("/me/overview-layout").json()["saved"] is False


# ── imported DAST ────────────────────────────────────────────────────────────
def test_a_zap_report_keeps_only_what_the_dashboard_shows():
    rep = cnapp_dast.parse_zap_traditional(_zap())
    (f,) = rep["findings"]
    assert f["severity"] == "HIGH" and f["confidence"] == "Medium" and f["cwe"] == "CWE-79"
    assert f["endpoint"] == "https://app.example.com/search" and f["method"] == "GET"
    text = json.dumps(rep)
    assert "<script>" not in text and "session=abc" not in text and '"param"' not in text
    odd = cnapp_dast.parse_zap_traditional(_zap(riskdesc="Severe (High)"))
    assert odd["findings"][0]["severity"] is None and odd["unrated"] == 1
    with pytest.raises(cnapp_dast.DastError):
        cnapp_dast.parse_zap_traditional({"runs": []})


def test_dast_import_route_summary_and_isolation():
    hub = Hub()
    a = hub.client("ws-a")
    r = a.post(f"/scopes/{ROOT}/dast", json=_zap())
    assert r.status_code == 200 and r.json()["findings"] == 1
    assert a.post(f"/scopes/{ROOT}/dast", json={"site": "x"}).status_code == 400
    assert hub.client("ws-b").post(f"/scopes/{ROOT}/dast", json=_zap()).status_code == 404
    assert a.get(f"/scopes/{ROOT}/dast").json()["imported"] is True
    s = a.get("/org/dast").json()
    assert s["by_severity"]["HIGH"] == 1 and s["by_method"] == {"GET": 1}
    assert s["top_endpoints"][0]["endpoint"] == "https://app.example.com/search"
    assert s["mode"] == "imported"
    assert hub.client("ws-b").get("/org/dast").json()["findings"] == 0
    src = {x["source"]: x for x in a.get("/org/coverage").json()["sources"]}
    assert src["dast"]["connected"] is True


# ── secrets in connected code ────────────────────────────────────────────────
def test_secrets_in_connected_code_keep_a_preview_only():
    hub = Hub()
    _aws(hub, {"posture_score": 50.0, "results": []})
    hub.svc.connect_iac_source(ACCT, repo="acme/infra", ref="main", files={
        "main.tf": f'provider "aws" {{\n  access_key = "{KEY}"\n}}\n',
        "README.md": "nothing here\n"})
    out = hub.client("ws-a").get("/org/code-secrets").json()
    assert out["repositories"] == 1 and out["files"] == 2 and out["verified"] is False
    (f,) = out["findings"]
    assert (f["kind"], f["path"], f["line"], f["repo"]) == ("aws-access-key", "main.tf", 2,
                                                            "acme/infra")
    assert KEY not in json.dumps(out) and f["preview"].startswith("AKIA")
    assert hub.client("ws-b").get("/org/code-secrets").json()["findings"] == []
