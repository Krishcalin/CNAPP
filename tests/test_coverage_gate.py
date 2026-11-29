"""cnapp_coverage_gate and GET /org/coverage-gate: what the headline figures rest on.

A score from a scan that could not read a tenth of its checks reads the same on screen as
one from a scan that read everything. The gate gives each account one verdict from the two
records the scan already stores, and the tests pin the ways it could reassure wrongly:

  * a scan with no coverage record counted as complete
  * an empty unexamined-regions list read as "every region was examined"
  * a grade the risk model withheld or marked provisional shown as merely partial
  * an unscanned account counted among the figures, or missing from the list
  * another workspace's accounts in the roll-up
  * a threshold of the gate's own, deciding what the risk model already decided
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_coverage_gate as gate  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _payload(*, complete=False, not_evaluated=None, unscanned=(), scanned=("us-east-1",),
             provisional=False, withheld=False, evaluated=90, grade="C", **cov_over):
    ne = {"IAM-04": "the credential report could not be read"} if not_evaluated is None else not_evaluated
    return {
        "posture_grade": None if withheld else grade,
        "coverage": {"complete": complete, "scanned_regions": list(scanned),
                     "unscanned_regions": list(unscanned), "not_evaluated": ne,
                     "missing_actions": [], "enumerated": [], "not_enumerable": {}, **cov_over},
        "posture_coverage": {"posture_grade_provisional": provisional,
                             "posture_grade_withheld": withheld, "checks_evaluated": evaluated,
                             "checks_not_evaluated": len(ne),
                             "coverage_pct": round(100.0 * evaluated / (evaluated + len(ne)), 1) if evaluated + len(ne) else 0.0,
                             "worst_case_score": 41.0, "caveat": "the model's own words"},
    }


# ── one scan ────────────────────────────────────────────────────────────────

def test_no_scan_and_no_record_are_different_and_neither_is_qualified():
    none = gate.verdict(None)
    assert none["state"] == "not_scanned" and none["qualified"] is False
    bare = gate.verdict({"posture_grade": "B", "summary": {"PASS": 3}})
    assert bare["state"] == "no_record" and bare["qualified"] is False
    assert "unknown" in bare["headline"]


def test_a_complete_scan_is_the_only_qualified_one():
    v = gate.verdict(_payload(complete=True, not_evaluated={}))
    assert v["state"] == "complete" and v["qualified"] is True
    for kw in ({}, {"provisional": True}, {"withheld": True}):
        assert gate.verdict(_payload(**kw))["qualified"] is False


def test_the_risk_models_own_verdict_outranks_partial():
    assert gate.verdict(_payload())["state"] == "partial"
    assert gate.verdict(_payload(provisional=True))["state"] == "provisional"
    assert gate.verdict(_payload(withheld=True))["state"] == "withheld"
    # withheld wins when the model set both
    assert gate.verdict(_payload(provisional=True, withheld=True))["state"] == "withheld"


def test_the_headline_counts_what_was_withheld():
    v = gate.verdict(_payload(not_evaluated={"A-1": "denied", "A-2": "denied", "B-1": "throttled"},
                              unscanned=("eu-west-1", "ap-south-1"), provisional=True))
    assert v["headline"] == ("3 of 93 checks were not evaluated. 2 regions were not examined. "
                             "The grade is provisional.")
    assert v["checks"] == {"evaluated": 90, "not_evaluated": 3, "coverage_pct": 96.8,
                           "worst_case_score": 41.0}
    assert v["caveat"] == "the model's own words"


def test_the_reasons_are_grouped_and_what_is_cut_is_counted():
    ne = {f"C-{i}": r for i, r in enumerate(["a", "a", "a", "b", "b", "c", "d", "e"])}
    r = gate.verdict(_payload(not_evaluated=ne))["reasons"]
    assert r["shown"] == [{"reason": "a", "checks": 3}, {"reason": "b", "checks": 2},
                          {"reason": "c", "checks": 1}]
    assert r["total"] == 5 and r["truncated"] is True


# ── regions: stated only as far as the record states them ───────────────────

def test_an_empty_unexamined_list_is_not_every_region_examined():
    r = gate.verdict(_payload())["regions"]
    assert r["established"] is False
    assert r["statement"] == "1 region examined. The record does not say whether other regions exist."


def test_listed_unexamined_regions_are_counted():
    r = gate.verdict(_payload(unscanned=("eu-west-1",)))["regions"]
    assert r["established"] is True and r["unexamined"] == ["eu-west-1"]
    assert r["statement"] == "1 region examined, 1 not examined."


def test_a_recorded_region_scope_is_believed():
    all_r = gate.verdict(_payload(scanned=("us-east-1", "eu-west-1"), region_scope="all"))["regions"]
    assert all_r["established"] is True
    assert all_r["statement"] == "Every enabled region was examined (2)."
    one = gate.verdict(_payload(region_scope="single"))["regions"]
    assert one["established"] is True and "that region only" in one["statement"]


def test_an_unread_region_list_is_said_and_never_established():
    r = gate.verdict(_payload(region_scope="all",
                              not_enumerable={"regions": "ec2:DescribeRegions failed"}))["regions"]
    assert r["established"] is False and "could not be read" in r["statement"]


# ── the roll-up ─────────────────────────────────────────────────────────────

def test_the_rollup_counts_each_state_and_says_it_in_a_sentence():
    vs = [gate.verdict(p) for p in (
        _payload(complete=True, not_evaluated={}), _payload(), _payload(provisional=True),
        _payload(withheld=True), {"posture_grade": "B"}, None)]
    r = gate.rollup(vs)
    assert r["total"] == 6 and r["scanned"] == 5 and r["qualified"] == 1 and r["caveated"] == 3
    assert r["counts"] == {"not_scanned": 1, "no_record": 1, "withheld": 1, "provisional": 1,
                           "partial": 1, "complete": 1}
    assert r["headline"] == (
        "The figures draw on 5 scanned accounts. 3 of them rest on a scan that did not see "
        "everything: 1 with the grade withheld, 1 with a provisional grade, 1 with checks not "
        "evaluated. 1 carry no coverage record, so what they examined is unknown. 1 account "
        "has never been scanned and is in no figure.")


def test_a_fully_covered_estate_says_so_and_an_unscanned_one_claims_nothing():
    full = gate.rollup([gate.verdict(_payload(complete=True, not_evaluated={}))] * 2)
    assert full["headline"] == ("The figures draw on 2 scanned accounts. Every one of those "
                                "scans withheld nothing.")
    assert gate.rollup([gate.verdict(None)])["headline"].startswith("No account has a completed scan")
    assert gate.rollup([])["headline"] == "No account is connected."


def test_the_gate_holds_no_threshold_of_its_own():
    src = open(os.path.join(ROOT, "engine", "cnapp_coverage_gate.py"), encoding="utf-8").read()
    code = "\n".join(line.split("#")[0] for line in src.split('"""')[2::2])
    # a comparison against a number would be a coverage floor the risk model does not own
    assert not re.search(r"(<=|>=|<|>)\s*\d", code), "the gate compares against a literal number"
    assert "http" not in src


# ── the route ───────────────────────────────────────────────────────────────

def _svc():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    return PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                           cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                           secret_reader=lambda r: "x", workspaces=WorkspaceStore(reg._be),
                           clock=lambda: 1_700_000_000)


def _client(svc, principal):
    from hub import cnapp_api
    from fastapi.testclient import TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))


def test_the_route_lists_every_active_account_with_its_verdict_and_stays_in_the_workspace():
    from hub import cnapp_api
    if not cnapp_api._HAVE_FASTAPI:
        pytest.skip("fastapi not installed")
    from hub.cnapp_api import Principal
    svc = _svc()
    root = Principal(subject="root", is_superadmin=True)
    c = _client(svc, root)
    for ws in ("ws-a", "ws-b"):
        c.post("/workspaces", json={"workspace_id": ws, "name": ws})
    plan = {"111111111111": ("ws-a", _payload(complete=True, not_evaluated={})),
            "222222222222": ("ws-a", _payload(withheld=True)),
            "333333333333": ("ws-a", None),
            "444444444444": ("ws-b", _payload())}
    for acct, (ws, payload) in plan.items():
        svc.registry.upsert_account(acct, now_epoch=1)
        svc.registry.set_onboarding_status(acct, "active", 1)
        svc.registry.bind_account(acct, ws, 1)
        if payload:
            svc.results.put(acct, payload)
    d = c.get("/org/coverage-gate", headers={"X-Workspace-Id": "ws-a"}).json()
    assert [(a["account"], a["state"]) for a in d["accounts"]] == [
        ("333333333333", "not_scanned"), ("222222222222", "withheld"), ("111111111111", "complete")]
    assert d["accounts_total"] == 3 and d["accounts_truncated"] is False
    assert d["summary"]["scanned"] == 2 and d["summary"]["qualified"] == 1
    assert [s["id"] for s in d["states"]] == list(gate.STATES)
    other = c.get("/org/coverage-gate", headers={"X-Workspace-Id": "ws-b"}).json()
    assert [a["account"] for a in other["accounts"]] == ["444444444444"]
    auditor = Principal(subject="al", memberships={"ws-a": "auditor"})
    assert _client(svc, auditor).get("/org/coverage-gate", headers={"X-Workspace-Id": "ws-a"}).status_code == 200
    stranger = Principal(subject="st", memberships={"ws-b": "admin"})
    assert _client(svc, stranger).get("/org/coverage-gate", headers={"X-Workspace-Id": "ws-a"}).status_code in (403, 404)
