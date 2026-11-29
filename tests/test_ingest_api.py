"""B6 — ingest API routes on cnapp_api: RBAC (admin upload / viewer read), the
upload→own→rank flow over the real FastAPI app, and error mapping (400 unparseable,
404 unknown CVE). Skips if fastapi is absent."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_api
from hub import cnapp_connectors as cc

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI,
                                reason="fastapi not installed (deploy-time dep)")

from store import aws_state
from engine.aws_graph import SecurityGraph
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService

ACCT = "111122223333"
INST = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-1"
ROLE = f"arn:aws:iam::{ACCT}:role/r-1"
PROF = f"arn:aws:iam::{ACCT}:instance-profile/p-1"
BUCKET = "arn:aws:s3:::crown-data"
BUNDLE = {"records": [{"id": "CVE-2021-44228", "database_specific": {"severity": "CRITICAL"},
                       "severity": [{"score": 10.0}]}],
          "epss": {"CVE-2021-44228": 0.975}, "kev": {"CVE-2021-44228"},
          "exploits": {"CVE-2021-44228"}}


def _graph():
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("eni-1", "NetworkInterface")
    g.add_node(INST, "EC2Instance", instance_id="i-1")
    g.add_edge("internet", "eni-1", "EXPOSED_TO")
    g.add_edge("eni-1", INST, "ATTACHED_TO")
    g.add_node(PROF, "InstanceProfile"); g.add_edge(INST, PROF, "HAS_INSTANCE_PROFILE")
    g.add_node(ROLE, "IAMRole"); g.add_edge(PROF, ROLE, "HAS_ROLE")
    g.add_node(BUCKET, "S3Bucket", crown_jewel=True)
    g.add_edge(ROLE, BUCKET, "CAN_READ_DATA", conditioned=False)
    return g


def _svc():
    reg = AccountRegistry.open(":memory:")
    state = aws_state.StateStore(reg._be)
    results = InMemoryResultStore()
    results.put(ACCT, {"account": ACCT, "graph_full": _graph().to_dict(),
                       "attack_paths": [], "finding_catalog": [], "results": []})
    reg.upsert_account(ACCT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCT, "active", 1000)
    return PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=state, vuln_bundle=BUNDLE,
        clock=lambda: 5000)


def _client(role="admin", svc=None):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc or _svc(), current_role=lambda: role))


def _sarif():
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Trivy", "rules": [{
            "id": "CVE-2021-44228", "properties": {"security-severity": "10.0"}}]}},
        "results": [{"ruleId": "CVE-2021-44228", "level": "error",
                     "message": {"text": "Package: log4j-core\nInstalled Version: 2.14.1"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": INST}}}]}]}]}


def test_viewer_cannot_ingest():
    c = _client("viewer")
    r = c.post(f"/accounts/{ACCT}/ingest", json={"doc": _sarif(), "target_resource": INST})
    assert r.status_code == 403


def test_admin_ingest_then_viewer_reads_ranked_inventory():
    svc = _svc()
    admin = _client("admin", svc)
    r = admin.post(f"/accounts/{ACCT}/ingest", json={"doc": _sarif(), "target_resource": INST})
    assert r.status_code == 200
    body = r.json()
    assert body["mapping_status"] == "resolved" and body["finding_count"] == 1

    viewer = _client("viewer", svc)
    rows = viewer.get(f"/accounts/{ACCT}/vulns").json()
    assert rows[0]["cve"] == "CVE-2021-44228" and rows[0]["priority_band"] == "CRITICAL"
    assert rows[0]["on_attack_path"] is True
    # facets
    assert viewer.get(f"/accounts/{ACCT}/vulns", params={"kev": True}).json()[0]["kev"] is True
    assert viewer.get(f"/accounts/{ACCT}/vulns", params={"on_path": True}).json()
    # detail + docs ledger
    assert viewer.get(f"/accounts/{ACCT}/vulns/CVE-2021-44228").status_code == 200
    assert len(viewer.get(f"/accounts/{ACCT}/ingest/docs").json()) == 1
    # org roll-up
    assert viewer.get("/org/vulns").json()[0]["account"] == ACCT


def _many_vulns(svc, n, account=ACCT):
    for k in range(n):
        svc.state.upsert_ingested_vuln({
            "account": account, "node_id": INST, "cve": "CVE-2099-%04d" % k,
            "node_kind": "EC2Instance", "package": "p", "installed_version": "1",
            "fixed_version": None, "severity": "LOW", "cvss_base": 1.0, "kev": False,
            "sources": ["ingest:trivy"], "suppressed": False, "priority_score": k,
            "priority_band": "LOW", "last_seen_epoch": 5000, "doc_id": "d"})


def test_vulns_declare_states_the_cut_and_the_bare_list_keeps_its_shape():
    """CA-4: the list route cuts at ``limit`` and its bare list cannot say so.
    ``declare=1`` returns the same rows with the total and whether any were dropped."""
    svc = _svc()
    _many_vulns(svc, 5)
    c = _client("viewer", svc)
    bare = c.get(f"/accounts/{ACCT}/vulns", params={"limit": 3}).json()
    assert isinstance(bare, list) and len(bare) == 3          # existing callers unchanged
    d = c.get(f"/accounts/{ACCT}/vulns", params={"limit": 3, "declare": 1}).json()
    assert [r["cve"] for r in d["vulns"]] == [r["cve"] for r in bare]
    assert d["vulns_total"] == 5 and d["vulns_truncated"] is True
    whole = c.get(f"/accounts/{ACCT}/vulns", params={"declare": 1}).json()
    assert len(whole["vulns"]) == 5 and whole["vulns_total"] == 5
    assert whole["vulns_truncated"] is False
    # a filter narrows the total it is declared against
    none = c.get(f"/accounts/{ACCT}/vulns", params={"declare": 1, "kev": True}).json()
    assert (none["vulns"], none["vulns_total"], none["vulns_truncated"]) == ([], 0, False)


def test_org_vulns_declare_cuts_once_over_all_accounts():
    svc = _svc()
    other = "222222222222"
    svc.registry.upsert_account(other, now_epoch=1000)
    svc.registry.set_onboarding_status(other, "active", 1000)
    _many_vulns(svc, 4)
    _many_vulns(svc, 4, account=other)
    c = _client("viewer", svc)
    d = c.get("/org/vulns", params={"limit": 3, "declare": 1}).json()
    assert d["vulns_total"] == 8 and d["vulns_truncated"] is True and len(d["vulns"]) == 3
    scores = [r["priority_score"] for r in d["vulns"]]
    assert scores == sorted(scores, reverse=True)
    assert {r["account"] for r in d["vulns"]} <= {ACCT, other}
    assert isinstance(c.get("/org/vulns").json(), list)


def test_unparseable_doc_is_400():
    c = _client("admin")
    r = c.post(f"/accounts/{ACCT}/ingest", json={"doc": {"nope": 1}})
    assert r.status_code == 400


def test_unknown_cve_detail_is_404():
    c = _client("viewer")
    r = c.get(f"/accounts/{ACCT}/vulns/CVE-9999-1")
    assert r.status_code == 404


def test_refresh_requires_admin():
    assert _client("viewer").post(f"/accounts/{ACCT}/vulns/refresh").status_code == 403
    assert _client("admin").post(f"/accounts/{ACCT}/vulns/refresh").status_code == 200
