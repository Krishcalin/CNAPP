"""The external surface says what it could not see (attack surface feature 1).

An empty surface used to read "nothing is externally reachable" whatever the scan had
read. Under CLAUDE.md rule 2 an empty list is "no internet-facing asset among what was
read", and only that. Held here:

* ``aws_easm.surface_coverage`` lists every NOT EVALUATED / UNDETERMINED result of a
  check that decides exposure, every such check the coverage ledger marks not evaluated,
  and every region the scan skipped; ``complete`` is True only when none of those exist
  AND the exposure checks ran at all;
* the check names it matches are the ones real AWS, Azure and Google Cloud scans emit
  (read from real scans over the test estates, not assumed);
* a provider with no exposure model (Kubernetes) says so and is never complete;
* the account and fleet routes carry it, and the fleet view names unscanned accounts;
* the assistant's answer only claims "nothing reachable" for a complete surface.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_copilot_agent as agent, aws_easm   # noqa: E402

GOLDEN = os.path.join(HERE, "golden", "exposed", "hub.serialized.json")


def _row(cid, status, message, resource="r"):
    return {"check_id": cid, "status": status, "message": message, "resource": resource}


# ── the rules ──────────────────────────────────────────────────────────────────────
def test_a_clean_read_is_complete():
    cov = aws_easm.surface_coverage(
        "aws", [_row("EXPOSURE-02", "PASS", "No internet-reachable workloads")],
        {"unscanned_regions": [], "not_evaluated": {}})
    assert cov["complete"] is True and cov["exposure_read"] is True and cov["not_read"] == []


def test_a_failed_exposure_read_is_listed_with_its_reason():
    rows = [_row("EXPOSURE-02", "PASS", "ok"),
            _row("EXPOSURE-03", "INFO",
                 "NOT EVALUATED — Could not enumerate ALB/NLB in us-east-1: denied", "elbv2"),
            _row("R53-06", "WARN", "NOT EVALUATED — could not list records: x", "zone.com"),
            # a real R53-06 finding is not a failed read
            _row("R53-06", "WARN", "CNAME a.zone.com -> missing bucket (dangling)", "a.zone.com"),
            # a failed read of a check that does not decide exposure is not listed
            _row("IAM-04", "WARN", "IAM-04 NOT EVALUATED — denied")]
    cov = aws_easm.surface_coverage("aws", rows, {})
    assert cov["complete"] is False
    assert [(r["check_id"], r["resource"]) for r in cov["not_read"]] == [
        ("EXPOSURE-03", "elbv2"), ("R53-06", "zone.com")]
    assert "denied" in cov["not_read"][0]["reason"]


def test_the_undetermined_aggregate_counts_as_not_read():
    rows = [_row("EXPOSURE-02", "WARN", "No DIRECTLY internet-reachable workloads ... "
                 "could not be evaluated (UNDETERMINED)", "all-enis")]
    assert aws_easm.surface_coverage("aws", rows, {})["not_read_total"] == 1


def test_the_coverage_ledger_adds_what_the_rows_do_not_name():
    cov = aws_easm.surface_coverage(
        "aws", [_row("EXPOSURE-02", "PASS", "ok")],
        {"not_evaluated": {"EXPOSURE-01": "AccessDenied: ec2:DescribeNetworkInterfaces",
                           "IAM-04": "AccessDenied"}})
    assert cov["not_read"] == [{"check_id": "EXPOSURE-01", "resource": "",
                                "reason": "AccessDenied: ec2:DescribeNetworkInterfaces"}]


def test_an_unscanned_region_makes_it_incomplete():
    cov = aws_easm.surface_coverage("aws", [_row("EXPOSURE-02", "PASS", "ok")],
                                    {"unscanned_regions": ["us-west-2", "eu-west-1"]})
    assert cov["complete"] is False and cov["unscanned_regions"] == ["eu-west-1", "us-west-2"]


def test_a_scan_where_the_exposure_checks_did_not_run_is_not_clean():
    cov = aws_easm.surface_coverage("aws", [_row("IAM-01", "PASS", "ok")], {})
    assert cov["complete"] is False and cov["exposure_read"] is False
    assert "did not run" in cov["notes"][0]


def test_kubernetes_says_its_exposure_is_not_modelled():
    cov = aws_easm.surface_coverage("kubernetes", [_row("K8S-RBAC-01", "PASS", "ok")], {})
    assert cov["complete"] is False and "not modelled" in cov["notes"][0]


def test_the_list_is_capped_and_says_so():
    rows = [_row("EXPOSURE-02", "PASS", "ok")] + [
        _row("EXPOSURE-03", "INFO", f"NOT EVALUATED — lb {i}", f"lb-{i}")
        for i in range(aws_easm.NOT_READ_CAP + 5)]
    cov = aws_easm.surface_coverage("aws", rows, {})
    assert len(cov["not_read"]) == aws_easm.NOT_READ_CAP
    assert cov["not_read_total"] == aws_easm.NOT_READ_CAP + 5 and cov["not_read_truncated"]


# ── the names are the ones real scans emit ─────────────────────────────────────────
def test_the_golden_aws_scan_reads_as_complete():
    import json
    with open(GOLDEN, encoding="utf-8") as fh:
        p = json.load(fh)
    cov = aws_easm.surface_coverage("aws", p["results"], p["coverage"])
    assert cov["exposure_read"] is True
    assert cov["complete"] is True, cov


def test_a_real_azure_scan_emits_the_exposure_checks():
    import _fake_azure as A
    from engine import azure_checks, azure_inventory as I
    from hub.cnapp_service import serialize_scanner
    sc = azure_checks.evaluate(I.collect(A.FakeResourceGraph(A.exposed_estate()), A.SCOPE))
    p = serialize_scanner(sc)
    assert aws_easm.surface_coverage("azure", p["results"], p.get("coverage"))[
        "exposure_read"] is True


def test_a_real_google_cloud_scan_emits_the_exposure_checks():
    import _fake_gcp as F
    from engine import gcp_checks, gcp_inventory
    from hub.cnapp_service import serialize_scanner
    snap = gcp_inventory.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE,
                                 clock=lambda: F.COLLECTED_AT)
    p = serialize_scanner(gcp_checks.evaluate(snap))
    assert aws_easm.surface_coverage("gcp", p["results"], p.get("coverage"))[
        "exposure_read"] is True


# ── the hub carries it ─────────────────────────────────────────────────────────────
def _svc():
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
        workspaces=WorkspaceStore(reg._be), applications=None, clock=lambda: 1)
    for acct in ("111111111111", "222222222222", "333333333333"):
        reg.upsert_account(acct, now_epoch=1)
        reg.set_onboarding_status(acct, "active", 1)
    return svc


def test_the_account_surface_carries_its_coverage_even_without_a_graph():
    svc = _svc()
    svc.results.put("111111111111", {"account": "111111111111", "results": [
        _row("EXPOSURE-02", "INFO", "NOT EVALUATED — DescribeNetworkInterfaces failed")]})
    s = svc.get_external_surface("111111111111")
    assert s["assets"] == [] and s["coverage"]["complete"] is False
    assert s["coverage"]["not_read_total"] == 1


def test_the_fleet_surface_names_incomplete_and_unscanned_accounts():
    svc = _svc()
    svc.results.put("111111111111", {"account": "111111111111", "results": [
        _row("EXPOSURE-02", "PASS", "ok")], "coverage": {}})
    svc.results.put("222222222222", {"account": "222222222222", "results": [
        _row("EXPOSURE-02", "PASS", "ok")], "coverage": {"unscanned_regions": ["us-west-2"]}})
    s = svc.org_external_surface()
    cov = s["coverage"]
    assert cov["complete"] is False
    assert [a["account"] for a in cov["incomplete_accounts"]] == ["222222222222"]
    assert cov["unscanned_accounts"] == ["333333333333"]


# ── the assistant ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("cov,says,never", [
    ({"complete": True}, "every exposure check completed", "incomplete"),
    ({"complete": False, "exposure_read": True, "not_read_total": 2,
      "unscanned_regions": ["us-west-2"], "notes": []},
     "2 exposure read(s) failed; 1 region(s) were not scanned", "every exposure check"),
    (None, "is not stated", "nothing is externally reachable"),
])
def test_the_assistant_claims_nothing_reachable_only_for_a_complete_surface(cov, says, never):
    text, _ = agent._c_external_surface({"assets": [], "counts": {}, "coverage": cov})
    assert says in text and never not in text
