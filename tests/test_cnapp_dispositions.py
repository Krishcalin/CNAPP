"""Module disposition, first half (docs/MULTICLOUD_ROADMAP.md section 6.6):
``engine/cnapp_dispositions``.

Four capabilities were built for AWS. On another cloud none of those modules runs, and a
screen that shows nothing for them reads as "nothing wrong". These pin the statement
that replaces the silence:

  * every capability has a statement for every provider that has a plugin;
  * every check a statement cites exists in that provider's catalogue;
  * a statement that is not "covered" says what is missing;
  * a capability whose checks reached no verdict in a scan is not established, never
    clean;
  * an AWS account's summary is untouched.
"""
import importlib
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_dispositions as D                               # noqa: E402


def _catalogue(provider):
    """Every check id the provider declares, from its own modules."""
    mods = {"gcp": ["engine.gcp_checks"],
            "kubernetes": ["engine.k8s_checks"],
            "azure": ["engine.azure_checks", "engine.azure_entra", "engine.azure_cis",
                      "engine.azure_graph", "engine.azure_public_data"]}[provider]
    ids = set()
    for name in mods:
        defs = getattr(importlib.import_module(name), "DEFS", {})
        ids |= set(defs) if isinstance(defs, dict) else {d.id for d in defs}
    return ids


def test_every_capability_has_a_statement_for_every_provider_with_a_plugin():
    want = {(m, p) for m in D.MODULES for p in D.PROVIDERS}
    assert {(d.module, d.provider) for d in D.TABLE} == want
    assert len(D.TABLE) == len(want), "one statement each, no duplicates"


@pytest.mark.parametrize("provider", D.PROVIDERS)
def test_every_cited_check_exists_in_that_providers_catalogue(provider):
    have = _catalogue(provider)
    assert len(have) > 5
    for d in D.TABLE:
        if d.provider == provider:
            assert set(d.checks) <= have, (d.module, set(d.checks) - have)


def test_a_statement_says_what_it_establishes_and_what_it_does_not():
    for d in D.TABLE:
        assert d.state in (D.COVERED, D.PARTIAL, D.NOT_ESTABLISHED), d
        if d.state == D.NOT_ESTABLISHED:
            assert not d.checks and not d.establishes and len(d.missing) > 40, d
        else:
            assert d.checks and d.establishes, d
        if d.state == D.PARTIAL:
            assert len(d.missing) > 40, d


def test_a_scan_whose_checks_found_something_says_which():
    rows = D.for_scope("gcp", [{"check_id": "GCP-IAM-08", "status": "FAIL"},
                               {"check_id": "GCP-IAM-07", "status": "PASS"},
                               {"check_id": "GCP-NET-01", "status": "FAIL"}])
    by = {r["module"]: r for r in rows}
    assert list(by) == list(D.MODULES)
    mi = by["machine_identity"]
    assert mi["state"] == D.PARTIAL and mi["failing"] == ["GCP-IAM-08"]
    assert mi["evaluated"] == ["GCP-IAM-07", "GCP-IAM-08"]
    assert "owner" in mi["missing"] and mi["establishes"]


def test_checks_that_reached_no_verdict_are_not_established_and_never_clean():
    """INFO is "not evaluated" or "nothing to judge". A capability whose every check is
    INFO, or absent, established nothing in this scan."""
    for results in ([], None, [{"check_id": "GCP-IAM-07", "status": "INFO"},
                               {"check_id": "GCP-IAM-08", "status": "INFO"}]):
        mi = {r["module"]: r for r in D.for_scope("gcp", results)}["machine_identity"]
        assert mi["state"] == D.NOT_ESTABLISHED and mi["evaluated"] == [] and mi["failing"] == []
        assert mi["establishes"] == "" and "reached a verdict" in mi["missing"]


def test_a_capability_with_no_check_is_not_established_whatever_the_scan_found():
    rows = D.for_scope("azure", [{"check_id": "AZ-ENT-07", "status": "PASS"}])
    by = {r["module"]: r for r in rows}
    assert by["unused_access"]["state"] == D.NOT_ESTABLISHED
    assert "Sign-in activity is not read" in by["unused_access"]["missing"]
    assert by["machine_identity"]["state"] == D.PARTIAL


def test_an_aws_scope_and_an_unknown_provider_get_no_rows():
    assert D.for_scope("aws", [{"check_id": "NHI-01", "status": "FAIL"}]) == []
    assert D.for_scope("oracle", []) == []


# ── the hub serves it on a non-AWS scope's summary, and only there ───────────
def test_the_scope_summary_carries_the_statements_for_a_scanned_non_aws_scope():
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_registry import AccountRegistry
    results = InMemoryResultStore()
    svc = PlatformService(registry=AccountRegistry.open(":memory:"), results=results,
                          hub_role_arn="a", cfn_template_url="b",
                          secret_writer=lambda a, v: "x", secret_reader=lambda r: "x")
    uid = "gcp.project.acme-prod"
    results.put(uid, {"account": uid, "results": [{"check_id": "GCP-IAM-08", "status": "FAIL"}],
                      "finding_catalog": [], "summary": {}})
    out = svc.scope_summary(uid)
    assert out["scanned"] is True and out["provider"] == "gcp"
    assert [r["module"] for r in out["capabilities"]] == list(D.MODULES)
    assert out["capabilities"][0]["failing"] == ["GCP-IAM-08"]
    # an unscanned scope has no statements: nothing was established or not established
    assert "capabilities" not in svc.scope_summary("gcp.project.other-prod")
    # an AWS account's summary is exactly what it was
    results.put("111111111111", {"account": "111111111111", "results": [], "finding_catalog": []})
    assert "capabilities" not in svc.scope_summary("111111111111")
