"""Review 2026-11-22, K-7: CIS GCP 4.2 is cited only for the default service account.

GCP-VM-02 failed any instance whose service account had the cloud-platform scope and cited
CIS GCP 4.2 for all of them. 4.2 is about the Compute Engine default service account. A
row's CIS citation is its check's (``gcp_common.define`` reads ``gcp_cis_map.homes()``,
and ``gcp_checks._result`` copies the definition's controls onto every row), so one check
id cannot cite 4.2 on some rows and not on others. The check id is split:

  * GCP-VM-02: the Compute Engine default service account with the scope. Cites 4.2.
  * GCP-VM-39: any other service account with the scope. Cites no CIS recommendation.

Between them they report every instance the old check did. An account whose email the
record does not state is reported by GCP-VM-39 (the scope is there whichever account it
is), and GCP-VM-02 answers WARN: whether it is the default account is not established.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import cnapp_iac, cnapp_iac_gcp, cnapp_iac_rulemap           # noqa: E402
from engine import gcp_checks as C, gcp_cis_map, gcp_common as G         # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from store import aws_state                                              # noqa: E402

FULL = "https://www.googleapis.com/auth/cloud-platform"
NARROW = "https://www.googleapis.com/auth/logging.write"
DEDICATED = "app-sa@acme-prod.iam.gserviceaccount.com"
APP_ENGINE = f"{F.PROJECT_ID}@appspot.gserviceaccount.com"


def _record(cid, row):
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={"instances": [row]}, projects=[F.PROJECT],
                      collected_at=F.COLLECTED_AT)
    return C.CHECKS[cid][1](I.normalize(snap)["instances"][0])


def _both(row):
    return _record("GCP-VM-02", row)[0], _record("GCP-VM-39", row)[0]


def _with_accounts(*accounts):
    row = F.instance("v")
    row["resource"]["data"]["serviceAccounts"] = list(accounts)
    return row


# ── the citation ─────────────────────────────────────────────────────────────

def test_only_the_default_account_check_cites_cis_4_2():
    assert gcp_cis_map.checks_for("4.2") == ("GCP-VM-02",)
    assert C.DEFS["GCP-VM-02"].compliance["CIS-GCP"] == "4.2"
    assert "CIS-GCP" not in C.DEFS["GCP-VM-39"].compliance
    assert "GCP-VM-39" not in gcp_cis_map.homes()


def test_the_new_check_carries_the_other_frameworks_and_the_same_severity():
    old, new = C.DEFS["GCP-VM-02"], C.DEFS["GCP-VM-39"]
    assert new.severity == old.severity == "MEDIUM"
    assert dict(new.compliance) == {k: v for k, v in old.compliance.items() if k != "CIS-GCP"}
    assert C.CHECKS["GCP-VM-39"][0] == C.CHECKS["GCP-VM-02"][0] == "instances"


# ── which check reports which account ────────────────────────────────────────

def test_the_default_account_with_the_scope_fails_the_cited_check_only():
    row = F.instance("v", sa=F.DEFAULT_SA, scopes=(FULL,))
    assert _both(row) == ("FAIL", "PASS")
    assert F.DEFAULT_SA in _record("GCP-VM-02", row)[1]


def test_a_dedicated_account_with_the_scope_fails_the_uncited_check_only():
    row = F.instance("v", sa=DEDICATED, scopes=(FULL,))
    assert _both(row) == ("PASS", "FAIL")
    assert DEDICATED in _record("GCP-VM-39", row)[1]


def test_the_app_engine_default_account_is_not_the_account_4_2_names():
    """``gcp_common.is_default_service_account`` takes both default accounts. 4.2 names the
    Compute Engine one, so the App Engine account's scope is the uncited check's."""
    assert G.is_default_service_account(APP_ENGINE)
    assert not G.is_compute_default_service_account(APP_ENGINE)
    assert _both(F.instance("v", sa=APP_ENGINE, scopes=(FULL,))) == ("PASS", "FAIL")


def test_the_default_account_is_recognised_as_the_existing_check_recognises_it():
    assert G.is_compute_default_service_account(F.DEFAULT_SA)
    assert G.is_compute_default_service_account(F.DEFAULT_SA.upper())
    assert G.COMPUTE_DEFAULT_SA_SUFFIX in G.DEFAULT_SA_SUFFIXES
    for other in (DEDICATED, "compute@developer.gserviceaccount.com.example.com",
                  f"{F.PROJECT}-compute@acme-prod.iam.gserviceaccount.com", "", None):
        assert not G.is_compute_default_service_account(other), other


def test_narrow_scopes_pass_both_whatever_the_account():
    for sa in (F.DEFAULT_SA, DEDICATED):
        assert _both(F.instance("v", sa=sa, scopes=(NARROW,))) == ("PASS", "PASS")


def test_an_instance_with_no_account_passes_both():
    assert _both(F.instance("v", sa=None)) == ("PASS", "PASS")
    bare = F.asset("compute.googleapis.com/Instance",
                   "//compute.googleapis.com/x/instances/v", {"name": "v"})
    assert _both(bare) == ("PASS", "PASS")


def test_both_accounts_on_one_instance_fail_both():
    row = _with_accounts({"email": F.DEFAULT_SA, "scopes": [FULL]},
                         {"email": DEDICATED, "scopes": [FULL]})
    assert _both(row) == ("FAIL", "FAIL")
    assert DEDICATED not in _record("GCP-VM-02", row)[1]
    assert F.DEFAULT_SA not in _record("GCP-VM-39", row)[1]


def test_no_instance_the_old_check_failed_is_lost():
    """The old check failed any account with the scope. Every such instance still fails one
    of the two, the unnamed account included."""
    for accounts in ([{"email": F.DEFAULT_SA, "scopes": [FULL]}],
                     [{"email": DEDICATED, "scopes": [FULL]}],
                     [{"email": APP_ENGINE, "scopes": [FULL]}],
                     [{"scopes": [FULL]}],
                     [{"email": DEDICATED, "scopes": [NARROW]},
                      {"email": F.DEFAULT_SA, "scopes": [NARROW, FULL]}]):
        assert "FAIL" in _both(_with_accounts(*accounts)), accounts


# ── the account the record does not name ─────────────────────────────────────

def test_an_account_with_no_stated_email_is_not_established_for_4_2_and_still_reported():
    row = _with_accounts({"scopes": [FULL]})
    status, message = _record("GCP-VM-02", row)
    assert status == "WARN" and "not established" in message
    status, message = _record("GCP-VM-39", row)
    assert status == "FAIL" and "email is not stated" in message


def test_the_not_established_row_is_marked_and_fails_no_control():
    snap = I.collect(F.FakeAssets({"instances": [_with_accounts({"scopes": [FULL]})]}),
                     F.SCOPE, clock=lambda: F.COLLECTED_AT)
    rows = {r.check_id: r for r in C.evaluate(snap).results
            if r.check_id in ("GCP-VM-02", "GCP-VM-39")}
    assert rows["GCP-VM-02"].status == "WARN"
    assert aws_state.is_not_evaluated(rows["GCP-VM-02"])
    assert rows["GCP-VM-39"].status == "FAIL"
    assert "CIS-GCP" not in rows["GCP-VM-39"].compliance


def test_a_named_default_account_beside_an_unnamed_one_is_a_failure_not_a_warning():
    row = _with_accounts({"scopes": [FULL]}, {"email": F.DEFAULT_SA, "scopes": [FULL]})
    assert _both(row) == ("FAIL", "FAIL")


# ── the rows a scan emits ────────────────────────────────────────────────────

def test_a_scan_puts_4_2_on_the_default_accounts_row_and_on_no_other():
    snap = I.collect(F.FakeAssets({"instances": [
        F.instance("legacy", sa=F.DEFAULT_SA, scopes=(FULL,)),
        F.instance("app", sa=DEDICATED, scopes=(FULL,))]}), F.SCOPE,
        clock=lambda: F.COLLECTED_AT)
    fails = [(r.check_id, r.resource.rsplit("/", 1)[1], r.compliance.get("CIS-GCP"))
             for r in C.evaluate(snap).results
             if r.status == "FAIL" and r.check_id in ("GCP-VM-02", "GCP-VM-39")]
    assert sorted(fails) == [("GCP-VM-02", "legacy", "4.2"), ("GCP-VM-39", "app", None)]


# ── Terraform, and the other engines' rules ──────────────────────────────────

def test_terraform_decides_both_checks():
    ids = {c.id for c in cnapp_iac.checks_for(cnapp_iac.TERRAFORM) if c.provider == "gcp"}
    assert {"GCP-VM-02", "GCP-VM-39"} <= ids
    assert "GCP-VM-39" in cnapp_iac_gcp.FAMILY_CHECKS["instances"]


def test_a_rule_that_fires_for_any_account_is_filed_under_neither_check():
    """Checkov's rule decides the default account (or none named), which is GCP-VM-02. The
    KICS query fires on the scope whatever the account, so a hit does not say which of the
    two checks failed, and it keeps its own id."""
    assert cnapp_iac_rulemap.overwatch_ids("checkov", "CKV_GCP_31") == ("GCP-VM-02",)
    assert cnapp_iac_rulemap.overwatch_ids(
        "kics", "bc280331-27b9-4acb-a010-018e8098aa5d") == ()
    assert cnapp_iac_rulemap.equivalents("GCP-VM-39") == {}
