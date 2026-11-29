"""The governance slice (engine/gcp_checks_governance, the effective-policy hook in
engine/gcp_checks_org, the VPC Service Controls conditioning in engine/gcp_graph).

The effective organization policy turns a "not established" WARN into Google's own
verdict; Access Approval, 2-step verification and super-admin use are decided from the
declared reads and say what would make them run when they did not; a perimeter that
restricts a store's service conditions an outside identity's read and the public setting,
never drops them, and never touches a database's public address.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
import _fake_gcp_ext_reads as XR                                         # noqa: E402
from engine import gcp_checks as C                                       # noqa: E402
from engine import gcp_checks_governance as GOV                          # noqa: E402
from engine import gcp_checks_org as ORG                                 # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from engine import gcp_reads as R                                        # noqa: E402

KEYS = "iam.disableServiceAccountKeyCreation"
PROJECT_RES = f"//cloudresourcemanager.googleapis.com/projects/{F.PROJECT}"


def _snap(estate=None, scope=F.SCOPE):
    return I.collect(F.FakeAssets(estate if estate is not None else F.hardened_estate()), scope,
                     clock=lambda: F.COLLECTED_AT)


def _rows(scan, cid):
    return [(r.status, r.resource, r.message) for r in scan.results if r.check_id == cid]


def _scan(snap, reads=None, workspace=None, customer=""):
    R.collect_all(reads, snap, workspace=workspace, customer=customer)
    return C.evaluate(snap)


# ── the effective organization policy ────────────────────────────────────────────────
def test_effective_verdict_reads_v2_rules_through_the_v1_judgement():
    assert ORG.effective_verdict(XR.effective_policy(KEYS, enforce=True), "boolean", KEYS) is True
    assert ORG.effective_verdict(XR.effective_policy(KEYS, enforce=False), "boolean", KEYS) is False
    # no rule at all is the default: not enforced for a boolean, allow all for a list
    assert ORG.effective_verdict(XR.effective_policy(KEYS), "boolean", KEYS) is False
    assert ORG.effective_verdict(XR.effective_policy("x"), "deny_all", "x") is False
    assert ORG.effective_verdict(XR.effective_policy("x", deny_all=True), "deny_all", "x") is True
    assert ORG.effective_verdict(XR.effective_policy("x", allowed=["C0123"]), "allow_list", "x") is True
    assert ORG.effective_verdict(XR.effective_policy("x", allow_all=True), "allow_list", "x") is False
    # a rule under a condition decides nothing
    assert ORG.effective_verdict(XR.effective_policy(KEYS, enforce=True, condition="resource.x==1"),
                                 "boolean", KEYS) is None
    # the defect-when-enforced kind reads the other way
    assert ORG.effective_verdict(XR.effective_policy("cloudbuild.useBuildServiceAccount", enforce=True),
                                 "boolean_off", "cloudbuild.useBuildServiceAccount") is False


def test_a_not_established_constraint_takes_the_effective_policys_verdict():
    estate = F.hardened_estate()
    # drop every set policy for the key-creation constraint: nothing visible decides it
    estate["org_policies"] = [a for a in estate["org_policies"]
                              if all(KEYS not in str(p.get("constraint")) for p in a.get("orgPolicy", []))]
    snap = _snap(estate)
    before = _rows(C.evaluate(snap), "GCP-ORG-01")
    assert before[0][0] == "WARN" and "not established" in before[0][2]
    enforced = XR.FakeReads({"effective_org_policy": {f"{F.PROJECT}/{KEYS}": XR.effective_policy(KEYS, enforce=True)}},
                            default={"effective_org_policy": XR.effective_policy("x", enforce=True)})
    after = _rows(_scan(_snap(estate), enforced), "GCP-ORG-01")
    assert after[0][0] == "PASS" and "getEffectivePolicy" in after[0][2]
    off = XR.FakeReads({"effective_org_policy": {f"{F.PROJECT}/{KEYS}": XR.effective_policy(KEYS, enforce=False)}},
                       default={"effective_org_policy": XR.effective_policy("x", enforce=True)})
    assert _rows(_scan(_snap(estate), off), "GCP-ORG-01")[0][0] == "FAIL"
    conditioned = XR.FakeReads({"effective_org_policy": {f"{F.PROJECT}/{KEYS}": XR.effective_policy(
        KEYS, enforce=True, condition="resource.matchTag('x','y')")}},
        default={"effective_org_policy": XR.effective_policy("x", enforce=True)})
    row = _rows(_scan(_snap(estate), conditioned), "GCP-ORG-01")[0]
    assert row[0] == "WARN" and "only under a condition" in row[2]


def test_a_refused_effective_policy_read_is_a_warn_that_names_the_refusal_and_the_ledger_records_it():
    estate = F.hardened_estate()
    estate["org_policies"] = [a for a in estate["org_policies"]
                              if all(KEYS not in str(p.get("constraint")) for p in a.get("orgPolicy", []))]
    snap = _snap(estate)
    scan = _scan(snap, XR.FakeReads(deny={"effective_org_policy"}))
    row = _rows(scan, "GCP-ORG-01")[0]
    assert row[0] == "WARN" and "could not be read" in row[2] and "refused" in row[2]
    assert snap.denied["effective_org_policy"] == "orgpolicy.policy.get"
    assert scan._coverage.not_enumerable.get("effective_org_policy") == "orgpolicy.policy.get"
    assert not scan._coverage.complete


def test_a_set_policy_still_wins_over_the_effective_read():
    """The hardened estate enforces the constraint at the organization; the read is not
    consulted for it (and the fake would answer 'not enforced')."""
    snap = _snap()
    off = XR.FakeReads(default={"effective_org_policy": XR.effective_policy("x", enforce=False)})
    row = _rows(_scan(snap, off), "GCP-ORG-01")[0]
    assert row[0] == "PASS" and "enforced at " in row[2] and "getEffectivePolicy" not in row[2]


# ── Access Approval ──────────────────────────────────────────────────────────────────
def test_access_approval_is_decided_from_the_read_and_says_so_when_not_read():
    snap = _snap()
    assert _rows(C.evaluate(snap), "GCP-GOV-01") == [("WARN", PROJECT_RES, _rows(C.evaluate(snap), "GCP-GOV-01")[0][2])]
    assert "no API read source" in _rows(C.evaluate(snap), "GCP-GOV-01")[0][2]
    enrolled = _scan(_snap(), XR.hardened_reads())
    assert _rows(enrolled, "GCP-GOV-01")[0][0] == "PASS"
    inherited = _scan(_snap(), XR.FakeReads({"access_approval_settings": {F.PROJECT: XR.approval_settings(
        F.PROJECT, enrolled=False, inherited=True)}}, default={"effective_org_policy": XR.effective_policy("x", enforce=True)}))
    assert _rows(inherited, "GCP-GOV-01")[0] == ("PASS", PROJECT_RES, "Access Approval enrolled (inherited from an ancestor)")
    not_enrolled = _scan(_snap(), XR.FakeReads({"access_approval_settings": {F.PROJECT: XR.approval_settings(
        F.PROJECT, enrolled=False)}}, default={"effective_org_policy": XR.effective_policy("x", enforce=True)}))
    assert _rows(not_enrolled, "GCP-GOV-01")[0][0] == "FAIL"
    refused = _scan(_snap(), XR.FakeReads(deny={"access_approval_settings"},
                                         default={"effective_org_policy": XR.effective_policy("x", enforce=True)}))
    row = _rows(refused, "GCP-GOV-01")[0]
    assert row[0] == "WARN" and "refused" in row[2]


# ── the Workspace directory ──────────────────────────────────────────────────────────
def test_two_step_verification_is_judged_per_organizational_unit_and_says_how_to_opt_in():
    snap = _snap()
    row = _rows(C.evaluate(snap), "GCP-GOV-02")[0]
    assert row[0] == "WARN" and "workspace_customer_id" in row[2] and "opt-in" in row[2]
    scan = _scan(_snap(), XR.hardened_reads(), workspace=XR.exposed_reads(), customer=XR.CUSTOMER)
    rows = {r.rsplit("/orgUnits", 1)[-1]: (st, msg) for st, r, msg in _rows(scan, "GCP-GOV-02")}
    assert rows["/"][0] == "PASS" and rows["/contractors"][0] == "FAIL"
    assert "carol@acme.com" in rows["/contractors"][1]
    suspended = XR.FakeReads({"workspace_users": {XR.CUSTOMER: [XR.user("gone@acme.com", two_step=False, suspended=True),
                                                                XR.user("here@acme.com")]}})
    scan2 = _scan(_snap(), None, workspace=suspended, customer=XR.CUSTOMER)
    assert [st for st, _r, _m in _rows(scan2, "GCP-GOV-02")] == ["PASS"], "a suspended account is not a sign-in"


def test_a_super_administrator_who_also_administers_cloud_is_a_fail_per_account():
    scan = _scan(_snap(F.exposed_estate(), F.ORG_SCOPE), XR.exposed_reads(), workspace=XR.exposed_reads(),
                 customer=XR.CUSTOMER)
    rows = {r.rsplit("/users/", 1)[-1]: (st, msg) for st, r, msg in _rows(scan, "GCP-GOV-03")}
    assert rows["alice@acme.com"][0] == "PASS"
    assert rows["someone@gmail.com"][0] == "FAIL" and "roles/owner" in rows["someone@gmail.com"][1]
    # emitted once per scan, not once per project
    assert len(_rows(scan, "GCP-GOV-03")) == 2 and len(scan.snapshot.projects) > 1


def test_the_two_workspace_checks_are_a_warn_when_the_read_itself_failed():
    scan = _scan(_snap(), None, workspace=XR.FakeReads(deny={"workspace_users"}), customer=XR.CUSTOMER)
    for cid in ("GCP-GOV-02", "GCP-GOV-03"):
        rows = _rows(scan, cid)
        assert len(rows) == 1 and rows[0][0] == "WARN" and "could not be read" in rows[0][2], cid


# ── VPC Service Controls ─────────────────────────────────────────────────────────────
def test_perimeters_by_project_reads_enforced_configurations_only():
    recs = [I._record(XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT], ["bigquery.googleapis.com"])),
            I._record(XR.perimeter(XR.DEV_PERIMETER, [F.DEV], ["storage.googleapis.com"], enforced=False))]
    by = GOV.perimeters_by_project(recs)
    assert by == {F.PROJECT: {XR.PROD_PERIMETER: {"bigquery.googleapis.com"}}}
    assert GOV._dry_run_only(recs[0]) == ("PASS", "the perimeter is enforced")
    assert GOV._dry_run_only(recs[1])[0] == "FAIL"


def test_classified_stores_are_judged_against_the_perimeter_that_restricts_their_service():
    scan = C.evaluate(_snap(F.exposed_estate(), F.ORG_SCOPE))
    rows = {r.rsplit("/", 1)[-1]: (st, msg) for st, r, msg in _rows(scan, "GCP-VPCSC-01")}
    assert rows["pii-analytics"][0] == "PASS" and XR.PROD_PERIMETER in rows["pii-analytics"][1]
    assert rows["acme-pii"][0] == "FAIL" and "does not restrict storage.googleapis.com" in rows["acme-pii"][1]
    assert rows["dev-pii-key"][0] == "FAIL" and "no VPC Service Controls perimeter protects" in rows["dev-pii-key"][1]
    v2 = {r.rsplit("/", 1)[-1]: st for st, r, _m in _rows(scan, "GCP-VPCSC-02")}
    assert v2["prod"] == "PASS" and v2["dev-dry-run"] == "FAIL"


def test_a_perimeter_conditions_an_outside_identitys_read_and_the_public_setting_but_not_a_database():
    # a classified dataset inside a perimeter restricting BigQuery; an identity whose home
    # project is outside holds dataViewer on the project through the organization
    estate = F.hardened_estate()
    estate["projects"].append(F.project(F.DEV, F.DEV_ID))
    estate["bq_datasets"] = [XR.classified_dataset("pii")]
    estate["service_accounts"] = [F.in_project(F.service_account("outsider@acme-dev.iam.gserviceaccount.com"), F.DEV),
                                  F.service_account("insider@acme-prod.iam.gserviceaccount.com")]
    estate["resource_manager_iam"] = [F.project_iam(
        ("roles/bigquery.dataViewer", "serviceAccount:outsider@acme-dev.iam.gserviceaccount.com",
         "serviceAccount:insider@acme-prod.iam.gserviceaccount.com"))]
    snap = _snap(estate, F.ORG_SCOPE)
    b = GG.build(snap, I.normalize(snap))
    reads = {(s, d): p for (s, d), p in GG_edges(b.graph, "CAN_READ_DATA").items()}
    pii = f"//bigquery.googleapis.com/projects/{F.PROJECT_ID}/datasets/pii"
    outsider = GG.sa_node("outsider@acme-dev.iam.gserviceaccount.com")
    insider = GG.sa_node("insider@acme-prod.iam.gserviceaccount.com")
    assert reads[(outsider, pii)]["conditioned"] is True and reads[(outsider, pii)]["perimeter"] == XR.PROD_PERIMETER
    assert reads[(insider, pii)]["conditioned"] is False
    # a public classified dataset inside a perimeter whose ingress rules admit no
    # unauthenticated request from outside: the binding grants nothing from the internet
    estate["bq_datasets"] = [XR.classified_dataset("pii")]
    estate["bq_datasets"][0]["resource"]["data"]["access"] = [{"role": "READER", "specialGroup": "allAuthenticatedUsers"}]
    snap2 = _snap(estate, F.ORG_SCOPE)
    an = GG.analyze(snap2, I.normalize(snap2))
    row = next((st, msg) for st, cid, res, msg in an.rows if cid == "GCP-PATH-04" and res == pii)
    assert row[0] == "PASS" and "no ingress rule admits unauthenticated requests" in row[1]
    # a public classified database inside a perimeter restricting sqladmin still FAILs
    estate["service_perimeters"] = [XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT], ["sqladmin.googleapis.com"])]
    estate["sql_instances"] = [XG.classified_sql("pii-db")]
    snap3 = _snap(estate, F.ORG_SCOPE)
    an3 = GG.analyze(snap3, I.normalize(snap3))
    assert any(st == "FAIL" and cid == "GCP-PATH-07" and res.endswith("/pii-db") for st, cid, res, _m in an3.rows)


def GG_edges(g, kind):
    return {(e["src"], e["dst"]): e["props"] for e in g.edges(kind)}


# ── the gate still holds with the governance families present ────────────────────────
def test_the_declarations_cite_the_cis_rows_they_own():
    from engine import gcp_cis_map as M
    homes = M.homes()
    assert homes.get("GCP-GOV-01") == "2.16" and homes.get("GCP-GOV-02") == "1.3" and homes.get("GCP-GOV-03") == "1.1.2"
    for cid in ("GCP-GOV-01", "GCP-GOV-02", "GCP-GOV-03"):
        assert C.DEFS[cid].compliance["CIS-GCP"] == homes[cid]
