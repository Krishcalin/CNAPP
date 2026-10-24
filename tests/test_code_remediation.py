"""Closed-loop code-to-cloud remediation: hub service + API.

connect_iac_source attaches the provisioning repo's IaC to an account; code_remediations
turns applyable findings into PR proposals (provenance + diff + PR envelope) via the pure
engine; open_code_remediation_pr opens the PR behind the SAME opt-in as write-mode
remediation (off by default) and, with no VCS opener wired, returns the would-open payload
rather than a phantom success. The engine itself is covered by test_pr_remediation.py.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from hub.cnapp_workspace import WorkspaceStore

ACCT = "111122223333"
WS = "ws-a"
T0 = 1_700_000_000

TF_MAIN = ('resource "aws_s3_bucket" "data" {\n  bucket = "acme-data"\n}\n\n'
           'resource "aws_db_instance" "primary" {\n  identifier          = "acme-db"\n'
           '  publicly_accessible = true\n}\n')
IAC = {"main.tf": TF_MAIN}

CATALOG = [
    {"check_id": "S3-01", "section": "Data", "severity": "CRITICAL", "status": "FAIL",
     "affected": ["acme-data"], "risk": "Bucket is public.", "steps": ["Block public access."],
     "remediation_cmd": "", "compliance": {}, "count": 1, "distinct": 1},
    {"check_id": "RDS-02", "section": "Exposure", "severity": "HIGH", "status": "FAIL",
     "affected": ["acme-db"], "risk": "DB is public.", "steps": ["Make private."],
     "remediation_cmd": "", "compliance": {}, "count": 1, "distinct": 1},
]


def _fake_opener(pr, *, repo, secret_ref=None):
    return {"ok": True, "url": f"https://github.com/{repo}/pull/7", "number": 7}


def _svc(*, opener=None, scan=True):
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    workspaces = WorkspaceStore(reg._be)
    workspaces.create_workspace(WS, name=WS, now_epoch=T0)
    if scan:
        results.put(ACCT, {"account": ACCT, "finding_catalog": CATALOG,
                           "attack_paths": [], "results": []})
    reg.upsert_account(ACCT, now_epoch=T0)
    reg.set_onboarding_status(ACCT, "active", T0)
    reg.bind_account(ACCT, WS, T0)
    return PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), workspaces=workspaces,
        vcs_pr_opener=opener, clock=lambda: T0)


# ── service ──────────────────────────────────────────────────────────────────────
def test_code_remediations_none_without_scan():
    assert _svc(scan=False).code_remediations(ACCT) is None


def test_connect_none_without_scan():
    assert _svc(scan=False).connect_iac_source(ACCT, repo="acme/infra", files=IAC) is None


def test_code_remediations_without_repo_lists_not_deliverable():
    out = _svc().code_remediations(ACCT)
    assert out["iac_connected"] is False
    assert out["counts"]["findings"] == 2
    assert out["counts"]["deliverable"] == 0
    assert all("no IaC source" in p["reason"] for p in out["proposals"])
    assert out["vcs_opener_wired"] is False


def test_connect_then_code_remediations_is_deliverable():
    svc = _svc()
    r = svc.connect_iac_source(ACCT, repo="acme/infra", ref="main", files=IAC)
    assert r["file_count"] == 1 and r["repo"] == "acme/infra"
    out = svc.code_remediations(ACCT)
    assert out["iac_connected"] is True and out["repo"] == "acme/infra"
    assert out["counts"]["deliverable"] == 2
    s3 = next(p for p in out["proposals"] if p["check_id"] == "S3-01")
    assert s3["deliverable"] and s3["provenance"]["file"] == "main.tf"
    assert "aws_s3_bucket_public_access_block" in s3["patch"]["diff"]
    assert s3["pr"]["branch"].startswith("overwatch/fix-s3-01-")


def test_open_pr_requires_entitlement():
    svc = _svc()
    svc.connect_iac_source(ACCT, repo="acme/infra", files=IAC)
    pid = svc.code_remediations(ACCT)["proposals"][0]["proposal_id"]
    with pytest.raises(PermissionError):
        svc.open_code_remediation_pr(ACCT, pid, workspace_id=WS)


def test_open_pr_would_open_without_opener():
    svc = _svc()
    svc.set_remediation_write_entitlement(WS, True)
    svc.connect_iac_source(ACCT, repo="acme/infra", files=IAC)
    pid = next(p["proposal_id"] for p in svc.code_remediations(ACCT)["proposals"] if p["deliverable"])
    res = svc.open_code_remediation_pr(ACCT, pid, workspace_id=WS)
    assert res["status"] == "would_open" and res["opener_wired"] is False
    assert res["pr"]["title"] and res["repo"] == "acme/infra"


def test_open_pr_delegates_to_opener():
    svc = _svc(opener=_fake_opener)
    svc.set_remediation_write_entitlement(WS, True)
    svc.connect_iac_source(ACCT, repo="acme/infra", files=IAC)
    pid = next(p["proposal_id"] for p in svc.code_remediations(ACCT)["proposals"] if p["deliverable"])
    res = svc.open_code_remediation_pr(ACCT, pid, workspace_id=WS)
    assert res["status"] == "opened" and res["number"] == 7
    assert res["url"].endswith("/acme/infra/pull/7")


def test_open_pr_unknown_proposal_raises_keyerror():
    svc = _svc()
    svc.set_remediation_write_entitlement(WS, True)
    svc.connect_iac_source(ACCT, repo="acme/infra", files=IAC)
    with pytest.raises(KeyError):
        svc.open_code_remediation_pr(ACCT, "pr-deadbeef", workspace_id=WS)


# ── API ────────────────────────────────────────────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False

api = pytest.mark.skipif(not _HAVE_FASTAPI, reason="fastapi not installed")


def _client(svc):
    from hub.cnapp_api import Principal
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    sup = Principal(subject="root", is_superadmin=True)
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: sup))


HDR = {"X-Workspace-Id": WS}


@api
def test_route_code_remediations_404_and_200():
    miss = _client(_svc(scan=False)).get(f"/accounts/{ACCT}/code-remediations", headers=HDR)
    assert miss.status_code == 404
    ok = _client(_svc()).get(f"/accounts/{ACCT}/code-remediations", headers=HDR)
    assert ok.status_code == 200 and ok.json()["counts"]["findings"] == 2


@api
def test_route_connect_iac_and_deliverable():
    svc = _svc()
    c = _client(svc)
    r = c.post(f"/accounts/{ACCT}/iac-source", headers=HDR,
               json={"repo": "acme/infra", "ref": "main", "files": IAC})
    assert r.status_code == 200 and r.json()["file_count"] == 1
    out = c.get(f"/accounts/{ACCT}/code-remediations", headers=HDR).json()
    assert out["counts"]["deliverable"] == 2


@api
def test_route_open_pr_403_until_entitled_then_would_open():
    svc = _svc()
    c = _client(svc)
    c.post(f"/accounts/{ACCT}/iac-source", headers=HDR,
           json={"repo": "acme/infra", "files": IAC})
    pid = next(p["proposal_id"] for p in
               c.get(f"/accounts/{ACCT}/code-remediations", headers=HDR).json()["proposals"]
               if p["deliverable"])
    blocked = c.post(f"/accounts/{ACCT}/code-remediations/{pid}/pr", headers=HDR)
    assert blocked.status_code == 403
    c.put(f"/workspaces/{WS}/entitlements/remediation-write", json={"enabled": True}, headers=HDR)
    ok = c.post(f"/accounts/{ACCT}/code-remediations/{pid}/pr", headers=HDR)
    assert ok.status_code == 200 and ok.json()["status"] == "would_open"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
