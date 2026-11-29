"""GET /accounts/{id}/patch and GET /org/patch — the Patch Management read plane.

The screen derives every KPI/heatmap/bar from the raw instance+patch records, so the
only thing the backend owes it is the stored `patch_compliance` slice, merged across
accounts for the org view. These pin: the slice round-trips, a scan without patch data
answers ``collected: false`` with its reason (never an empty fleet, CA-1), a scan whose
reads failed carries the gap, no scan at all is a 404, and the org merge unions the
active accounts, stamps each instance with its own account's as_of, and declares the
accounts it does not cover.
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


def test_scan_without_patch_data_says_not_collected():
    """CA-1: a scan with neither key was made before collection existed. The answer is
    'not collected' with a reason, not a fleet of zero instances."""
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1)  # scan payload, but no patch_compliance key
    r = c.get(f"/accounts/{A1}/patch", headers=_hdr())
    assert r.status_code == 200
    d = r.json()
    assert d["collected"] is False
    assert d["instances"] == []
    assert "did not read AWS Systems Manager Patch Manager" in d["reason"]
    assert "gap" not in d


def test_collected_with_zero_instances_is_a_stated_zero():
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1, {"patch_compliance": _ds(T0)})
    d = c.get(f"/accounts/{A1}/patch", headers=_hdr()).json()
    assert d["collected"] is True and d["instances"] == [] and d["as_of_epoch"] == T0
    assert "reason" not in d and "gap" not in d


GAP = {"reason": "ssm:DescribeInstancePatchStates was denied in every region.",
       "missing_actions": ["ssm:DescribeInstancePatchStates"],
       "regions": ["us-east-1", "eu-west-1"]}


def test_gap_alone_is_not_collected_with_the_gaps_reason():
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1, {"patch_compliance_gap": GAP})
    d = c.get(f"/accounts/{A1}/patch", headers=_hdr()).json()
    assert d["collected"] is False
    assert d["reason"] == GAP["reason"]
    assert d["gap"] == GAP
    assert d["instances"] == []


def test_gap_beside_data_is_collected_and_carries_the_gap():
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1, {
        "patch_compliance": _ds(T0, _inst("i-1", A1, state="COMPLIANT")),
        "patch_compliance_gap": {**GAP, "regions": ["eu-west-1"]}})
    d = c.get(f"/accounts/{A1}/patch", headers=_hdr()).json()
    assert d["collected"] is True
    assert len(d["instances"]) == 1
    assert d["gap"]["regions"] == ["eu-west-1"]
    assert d["gap"]["missing_actions"] == GAP["missing_actions"]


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
    assert d["collected"] is True and d["accounts_collected"] == 2
    assert d["as_of_epoch"] == T0 + 500               # most-recent scan wins
    assert sorted(i["id"] for i in d["instances"]) == ["i-1", "i-2", "i-3"]
    # CA-9: each instance's ages are measured against ITS account's scan.
    assert {i["id"]: i["as_of_epoch"] for i in d["instances"]} == {
        "i-1": T0, "i-2": T0 + 500, "i-3": T0 + 500}


def test_org_patch_declares_the_accounts_it_does_not_cover():
    """CA-1 / CA-6: an unscanned account, a scan without patch data, a scan whose reads
    all failed and a partly read one are each named. None of them reads as patched."""
    A3, A4, A5 = "333333333333", "444444444444", "555555555555"
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1, {"patch_compliance": _ds(T0, _inst("i-1", A1))})
    _account(svc, c, A2)                                   # scanned, nothing collected
    _account(svc, c, A3, {"patch_compliance_gap": GAP})    # every read failed
    _account(svc, c, A4, {"patch_compliance": _ds(T0, _inst("i-4", A4)),
                          "patch_compliance_gap": {**GAP, "regions": ["eu-west-1"]}})
    svc.registry.upsert_account(A5, now_epoch=T0)          # active, never scanned
    svc.registry.set_onboarding_status(A5, "active", T0)
    svc.registry.bind_account(A5, WS, T0)
    d = c.get("/org/patch", headers=_hdr()).json()
    assert d["collected"] is True and d["accounts_collected"] == 2
    assert sorted(i["id"] for i in d["instances"]) == ["i-1", "i-4"]
    assert d["accounts_without_scan"] == [A5] and d["accounts_without_scan_total"] == 1
    nc = {r["account"]: r for r in d["accounts_not_collected"]}
    assert set(nc) == {A2, A3} and d["accounts_not_collected_total"] == 2
    assert "did not read" in nc[A2]["reason"] and "gap" not in nc[A2]
    assert nc[A3]["reason"] == GAP["reason"] and nc[A3]["gap"] == GAP
    assert d["accounts_partial"] == [{"account": A4, "gap": {**GAP, "regions": ["eu-west-1"]}}]


def test_org_patch_with_nothing_collected_is_not_an_empty_fleet():
    svc = _svc()
    c = _client(svc)
    _account(svc, c, A1)
    d = c.get("/org/patch", headers=_hdr()).json()
    assert d["collected"] is False and d["instances"] == []
    assert "collected patch compliance" in d["reason"]
    assert [r["account"] for r in d["accounts_not_collected"]] == [A1]


def test_org_patch_with_no_accounts_says_so():
    svc = _svc()
    c = _client(svc)
    c.post("/workspaces", json={"workspace_id": WS, "name": WS})
    r = c.get("/org/patch", headers=_hdr())
    assert r.status_code == 200
    d = r.json()
    assert d["collected"] is False and d["instances"] == [] and d["as_of_epoch"] == 0
    assert "no active AWS account" in d["reason"]
    assert d["accounts_without_scan"] == [] and d["accounts_not_collected"] == []
