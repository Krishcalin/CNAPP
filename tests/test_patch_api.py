"""GET /accounts/{id}/patch and GET /org/patch — the Patch Management read plane.

The screen derives every KPI/heatmap/bar from the raw instance+patch records, so the
only thing the backend owes it is the stored `patch_compliance` slice, merged across
accounts for the org view. These pin: the slice round-trips, a scan without patch data
is an honest empty (not a 404), no scan at all is a 404, and the org merge unions the
active accounts and takes the most-recent as_of.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_api
from hub.cnapp_api import Principal

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI,
                                reason="fastapi not installed")

from store import aws_state  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402

SUPER = Principal(subject="root", is_superadmin=True)
T0 = 1_700_000_000
WS = "ws-a"
A1 = "111111111111"
A2 = "222222222222"


def _svc():
    reg = AccountRegistry.open(":memory:")
    return PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
        workspaces=WorkspaceStore(reg._be), applications=None, clock=lambda: T0)


def _client(svc):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: SUPER))


def _hdr():
    return {"X-Workspace-Id": WS}


def _account(svc, c, acct, payload_extra=None):
    c.post("/workspaces", json={"workspace_id": WS, "name": WS})
    svc.registry.upsert_account(acct, now_epoch=T0)
    svc.registry.set_onboarding_status(acct, "active", T0)
    svc.registry.bind_account(acct, WS, T0)
    payload = {"account": acct, "scan_id": f"s-{acct}", "finding_catalog": []}
    if payload_extra:
        payload.update(payload_extra)
    svc.results.put(acct, payload)


def _patch(sev):
    return {"id": "p", "title": "t", "severity": sev, "classification": "Security",
            "released_epoch": T0 - 100 * 86400, "cve": None}


def _inst(iid, acct, state="NON_COMPLIANT", missing=None):
    return {"id": iid, "name": iid, "account": acct, "environment": "Production",
            "os_family": "RHEL 9", "patch_group": "g", "state": state,
            "last_scan_epoch": T0, "reboot_pending": False, "note": None,
            "missing": missing or []}


def _ds(as_of, *instances):
    return {"as_of_epoch": as_of, "instances": list(instances)}


def test_account_patch_round_trips_the_stored_slice():
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1, {"patch_compliance": _ds(
        T0, _inst("i-1", A1, missing=[_patch("CRITICAL"), _patch("HIGH")]))})
    r = c.get(f"/accounts/{A1}/patch", headers=_hdr())
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["as_of_epoch"] == T0
    assert len(d["instances"]) == 1
    assert len(d["instances"][0]["missing"]) == 2


def test_account_with_no_scan_is_404():
    svc = _svc()
    c = _client(svc)
    svc.registry.upsert_account(A1, now_epoch=T0)
    svc.registry.set_onboarding_status(A1, "active", T0)
    r = c.get(f"/accounts/{A1}/patch", headers=_hdr())
    assert r.status_code == 404


def test_scan_without_patch_data_is_empty_not_404():
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1)  # scan payload, but no patch_compliance key
    r = c.get(f"/accounts/{A1}/patch", headers=_hdr())
    assert r.status_code == 200
    assert r.json()["instances"] == []


def test_org_patch_merges_active_accounts_and_takes_latest_as_of():
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1, {"patch_compliance": _ds(
        T0, _inst("i-1", A1, missing=[_patch("HIGH")]))})
    _account(svc, c, A2, {"patch_compliance": _ds(
        T0 + 500,
        _inst("i-2", A2, missing=[_patch("CRITICAL")]),
        _inst("i-3", A2, state="COMPLIANT"))})
    r = c.get("/org/patch", headers=_hdr())
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["as_of_epoch"] == T0 + 500               # most-recent scan wins
    assert sorted(i["id"] for i in d["instances"]) == ["i-1", "i-2", "i-3"]


def test_org_patch_is_empty_with_no_accounts():
    svc = _svc()
    c = _client(svc)
    c.post("/workspaces", json={"workspace_id": WS, "name": WS})
    r = c.get("/org/patch", headers=_hdr())
    assert r.status_code == 200
    assert r.json() == {"as_of_epoch": 0, "instances": []}
