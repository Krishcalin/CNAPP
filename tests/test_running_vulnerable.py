"""A failed AgentCore listing is not a clean one, and the running images with known
vulnerabilities.

What must hold:

* An AgentCore list read that fails for a reason other than a refusal leaves the region
  NOT EVALUATED, never "No AgentCore resources in this region".
* A registry image row counts its known-exploited (KEV) CVEs and those with a public
  exploit, from the scan's own matches.
* The ranked view lists only images a pod in a scanned cluster runs (a digest match) that
  carry a known vulnerability; known exploited first, then a pod on one of the cluster's
  stored attack paths. An image whose running state is unknown is counted apart, never as
  not running. It adds no finding and changes no score.
"""
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_agentcore                                         # noqa: E402
from hub import aws_registry_connectors as RC                            # noqa: E402
from test_inventory_and_running import _scanner                          # noqa: E402


# ── 1. a failed AgentCore listing ────────────────────────────────────────────
def test_a_failed_agentcore_listing_is_not_evaluated_never_none():
    ac = MagicMock()
    for op, _key, _kind in aws_agentcore.LIST_OPERATIONS:
        getattr(ac, op).side_effect = RuntimeError("ThrottlingException")
    ac.list_registries.return_value = {"registries": []}
    s = _scanner({"bedrock-agentcore-control": ac}, ["AGENTCORE"])
    s._check_agentcore()
    rows = [r for r in s.results if r.check_id == "AGC-00"]
    assert rows and not any("No AgentCore resources" in r.message for r in rows)
    assert any(r.status == "WARN" and "NOT EVALUATED" in r.message for r in rows)
    assert "us-east-1" in s._ai_inv.to_dict()["listed"]["agentcore"]["unread"]


def test_a_refusal_keeps_its_own_message():
    ac = MagicMock()
    for op, _key, _kind in aws_agentcore.LIST_OPERATIONS:
        getattr(ac, op).side_effect = RuntimeError("AccessDeniedException")
    ac.list_registries.return_value = {"registries": []}
    s = _scanner({"bedrock-agentcore-control": ac}, ["AGENTCORE"])
    s._check_agentcore()
    assert any("only partly listed" in r.message for r in s.results if r.check_id == "AGC-00")


# ── 4. running images with known vulnerabilities ─────────────────────────────
def test_an_image_row_counts_known_exploited_and_exploitable_cves():
    m = lambda sev, kev=False, ex=None: SimpleNamespace(severity=sev, kev=kev,      # noqa: E731
                                                        exploit_available=ex)
    res = SimpleNamespace(vulns=[m("CRITICAL", kev=True), m("HIGH", ex="YES"), m("LOW")])
    assert RC._severity_counts(res) == {"vuln_count": 3, "critical": 1, "high": 1, "kev": 1,
                                        "exploit_available": 1}


def _image(digest, *, kev=0, critical=0, high=0, ok=True):
    return {"connector_id": "", "repository": f"team/{digest[-3:]}", "tags": ["1.0"],
            "digest": digest, "index_digest": None, "ok": ok, "critical": critical,
            "high": high, "kev": kev, "exploit_available": 0, "vuln_count": critical + high,
            "deployed": False}


def test_running_vulnerable_images_are_ranked_and_unknown_is_apart():
    from test_clusters_fleet import F, Hub, ROOT
    hub = Hub()
    payload = hub.scan()
    pod = f"k8s:{F.UID}:app:Pod:web-1"
    inv = dict(payload.get("cluster_inventory") or {})
    inv["running_images"] = {"images": [
        {"ref": f"h/team/{d[-3:]}@{d}", "digest": d, "pods": ["app/web-1"], "pods_total": 1}
        for d in ("sha256:aaa", "sha256:bbb", "sha256:ccc")],
        "images_total": 3, "images_truncated": False, "no_digest": 0}
    hub.svc.results.put(ROOT, {**payload, "cluster_inventory": inv,
                               "attack_paths": [{"nodes": ["internet", pod]}]})
    svc = hub.svc
    row = svc.create_registry({"name": "H", "type": "harbor", "host": "h.corp",
                               "enabled": True, "images": ["team/x:1"]}, workspace_id="ws-a")
    cid = row["connector_id"]
    images = [_image("sha256:aaa", critical=2),              # running, critical, on a path
              _image("sha256:bbb", kev=1, high=1),           # running, known exploited
              _image("sha256:ccc"),                          # running, nothing known
              _image("sha256:ddd", critical=5)]              # not running anywhere
    for im in images:
        im["connector_id"] = cid
    svc.registry_admin.put_scan(cid, "ws-a", {"images": images, "notes": [], "gaps": []},
                                trigger="manual", now=svc.clock())
    out = svc.org_running_vulnerable_images(workspace_id="ws-a")
    assert [r["digest"] for r in out["images"]] == ["sha256:bbb", "sha256:aaa"]
    first, second = out["images"]
    assert first["kev"] == 1 and second["on_attack_path"] == [f"{ROOT}/app/web-1"]
    assert out["running_unknown"] == 0 and out["registries_scanned"] == 1
    assert svc.org_running_vulnerable_images(workspace_id="ws-b")["images"] == []
    r = hub.client("ws-a").get("/org/running-vulnerable-images")
    assert r.status_code == 200 and r.json()["images_total"] == 2
