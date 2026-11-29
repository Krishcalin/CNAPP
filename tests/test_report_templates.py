"""engine/cnapp_report — what the four report templates SAY (P0.6).

The renderers decide how a report looks; this module decides what it claims, and the
claims are where a report can mislead. Each group below pins one of the product's
rules as it applies to a document that leaves the building:

  * a withheld grade is printed as "withheld: <reason>", never as a letter, a dash or 0;
  * an unmeasured figure (no score, no assessed control, no EPSS, no CVE data for an
    image) reads "not established: <reason>", never 0;
  * an input the hub does not have (IaC gate records, stored CI gate decisions, a state
    store) reads "not available: <reason>", never an empty table that looks clean;
  * a capped table says it is capped, with the total, and totals count every row;
  * DOCX and PDF render ONE model, so their text cannot disagree.
"""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import aws_riskscore  # noqa: E402
from engine import cnapp_doc as D  # noqa: E402
from engine import cnapp_docx, cnapp_pdf  # noqa: E402
from engine import cnapp_report as R  # noqa: E402
import _report_readers as RR  # noqa: E402

WHEN = "2026-11-10T09:30:00Z"
LABEL = "AWS account 111111111111"


def _qual(**kw):
    q = {"posture_score": 72.0, "posture_grade": None, "posture_grade_provisional": False,
         "posture_grade_withheld": True, "checks_evaluated": 17, "checks_not_evaluated": 3,
         "coverage_pct": 85.0, "unassessed_penalty": 20.0,
         "unassessed_penalty_is_lower_bound": False, "unassessed_unknown_severity": 0,
         "worst_case_score": 52.0, "caveat": "3 of 20 checks were not evaluated (85% coverage)."}
    q.update(kw)
    return q


def _summary(**kw):
    s = {"account": "111111111111", "region": "us-east-1", "posture_score": 72.0,
         "posture_grade": None, "posture_coverage": _qual(),
         "summary": {"PASS": 17, "FAIL": 2, "WARN": 1, "INFO": 3},
         "coverage": {"complete": False, "scanned_regions": ["us-east-1"],
                      "unscanned_regions": [], "missing_actions": ["iam:ListAccessKeys"],
                      "not_evaluated": {"IAM-14": "iam:ListAccessKeys denied"}},
         "attack_paths": [{"entry": "internet", "terminal": "admin", "terminal_kind": "admin",
                           "nodes": ["internet", "arn:aws:ec2:x:1:instance/i-1", "admin"],
                           "score": 90, "severity": "CRITICAL"}],
         "attack_paths_total": 1, "choke_points": [], "choke_points_total": 0}
    s.update(kw)
    return s


def _finding(i=0, sev="CRITICAL", **kw):
    e = {"check_id": "IAM-%03d" % i, "section": "IAM", "severity": sev, "status": "FAIL",
         "remediation_cmd": "aws iam do-thing", "affected": ["r%d" % i], "count": 1,
         "distinct": 1}
    e.update(kw)
    return e


def _doc(template, inputs, label=LABEL):
    return R.build_document(template, inputs, scope_label=label, generated_at=WHEN)


def _text(doc):
    return "\n".join(D.plain_text(doc))


def _rows(doc, first_col):
    """{first cell: rest of row} for every table row whose first cell is ``first_col``."""
    out = []
    for b in doc.blocks:
        if isinstance(b, D.Table):
            out += [r for r in b.rows if r[0] == first_col]
    return out


def _table_named(doc, first, last):
    """{first cell: row} of the one table whose header starts ``first``, ends ``last``."""
    (t,) = [b for b in doc.blocks if isinstance(b, D.Table)
            and b.columns[0] == first and b.columns[-1] == last]
    return {r[0]: r for r in t.rows}


def _cell(doc, label):
    (row,) = _rows(doc, label)
    return row[1]


# ── posture ──────────────────────────────────────────────────────────────────

def test_the_floor_is_the_engines():
    assert R.COVERAGE_FLOOR_PCT == round(aws_riskscore.POSTURE_COVERAGE_FLOOR * 100) == 90


def test_a_withheld_grade_prints_its_reason_not_a_letter():
    doc = _doc("posture", {"scope": "account", "summary": _summary(), "catalog": []})
    grade = _cell(doc, "Grade")
    assert grade.startswith("withheld: 85.0% of checks were evaluated (3 checks not evaluated)")
    assert "below the 90% floor" in grade
    assert not re.search(r"\b[A-F]\b", grade.split(":")[0])
    assert _cell(doc, "Posture score") == "72.0 / 100"
    assert any(isinstance(b, D.Paragraph) and b.tone == "withheld" and "Grade withheld" in b.text
               for b in doc.blocks)


def test_a_withheld_grade_without_coverage_still_gives_a_reason():
    s = _summary(posture_coverage=None)
    doc = _doc("posture", {"scope": "account", "summary": s, "catalog": []})
    assert _cell(doc, "Grade") == ("withheld: 1 check could not be evaluated. The score counts "
                                   "only what was observed")
    s = _summary(posture_coverage=None, coverage=None)
    grade = _cell(_doc("posture", {"scope": "account", "summary": s, "catalog": []}), "Grade")
    assert grade.startswith("withheld: the hub withheld the grade and did not record its reason")


def test_a_letter_that_travels_beside_a_withheld_flag_is_still_withheld():
    """An older or hand-assembled payload can carry both. The qualification wins."""
    s = _summary(posture_grade="C")              # posture_coverage still says withheld
    grade = _cell(_doc("posture", {"scope": "account", "summary": s, "catalog": []}), "Grade")
    assert grade.startswith("withheld: ") and grade != "C"


def test_no_scan_summary_prints_no_severity_zeros():
    doc = _doc("posture", {"scope": "account", "summary": {}, "catalog": []})
    assert "not available: no scan summary was recorded for this scope" in _text(doc)
    assert not [b for b in doc.blocks if isinstance(b, D.Table) and b.columns == ("Severity", "Checks")]


def test_the_score_interval_is_stated_when_checks_were_unassessed():
    doc = _doc("posture", {"scope": "account", "summary": _summary(), "catalog": []})
    assert _cell(doc, "Score interval").startswith("between 52.0 and 72.0")


def test_an_unscored_scan_is_not_established_never_zero():
    s = _summary(posture_score=None, posture_grade=None, posture_coverage=None)
    doc = _doc("posture", {"scope": "account", "summary": s, "catalog": []})
    assert _cell(doc, "Posture score").startswith("not established: this scan carries no "
                                                  "posture score")
    assert _cell(doc, "Grade").startswith("not established:")
    assert "0.0 / 100" not in _text(doc)


def test_a_graded_scan_shows_the_letter_and_a_provisional_note():
    s = _summary(posture_grade="C", posture_coverage=_qual(
        posture_grade="C", posture_grade_withheld=False, posture_grade_provisional=True,
        coverage_pct=95.0, checks_not_evaluated=1))
    doc = _doc("posture", {"scope": "account", "summary": s, "catalog": []})
    assert _cell(doc, "Grade") == "C (provisional)"
    assert "Provisional: 1 check not evaluated (95.0% coverage)." in _text(doc)


def test_a_grade_with_no_recorded_coverage_says_it_is_unqualified():
    s = _summary(posture_grade="B", posture_coverage=None)
    doc = _doc("posture", {"scope": "account", "summary": s, "catalog": []})
    assert _cell(doc, "Grade") == "B"
    assert _cell(doc, "Check coverage").startswith("not available:")
    assert "not qualified by it" in _text(doc)


def test_an_absent_coverage_manifest_is_stated_not_rendered_as_clean():
    doc = _doc("posture", {"scope": "account", "summary": _summary(coverage=None),
                           "catalog": []})
    assert "not available: this scan did not record a coverage manifest" in _text(doc)


def _org_inputs(states, *, unscanned=()):
    accounts = []
    for i, st in enumerate(states):
        if st == "graded":
            s = _summary(posture_grade="B", posture_score=85.0, posture_coverage=_qual(
                posture_grade="B", posture_grade_withheld=False, coverage_pct=100.0,
                checks_not_evaluated=0, unassessed_penalty=0.0))
        elif st == "withheld":
            s = _summary()
        else:
            s = _summary(posture_score=None, posture_coverage=None)
        accounts.append({"account": "%012d" % (i + 1), "summary": s})
    scores = [a["summary"]["posture_score"] for a in accounts
              if a["summary"]["posture_score"] is not None]
    ov = {"accounts_scanned": len(accounts),
          "org_posture_score": round(sum(scores) / len(scores), 1) if scores else None,
          "org_posture_reason": None if scores else "no scanned account carries a posture score",
          "top_attack_paths": [], "top_attack_paths_total": 0,
          "top_choke_points": [], "top_choke_points_total": 0}
    return {"scope": "org", "overview": ov, "accounts": accounts, "org_grade": "B",
            "accounts_without_scan": list(unscanned), "catalog": [],
            "unavailable": {"scorecards": "scorecards need the application registry"}}


def test_the_org_grade_shows_only_when_every_account_is_graded():
    doc = _doc("posture", _org_inputs(["graded", "graded"]))
    assert _cell(doc, "Organisation grade") == "B"


def test_one_withheld_account_withholds_the_org_letter_even_though_the_hub_sent_one():
    doc = _doc("posture", _org_inputs(["graded", "withheld"]))
    grade = _cell(doc, "Organisation grade")
    assert grade.startswith("withheld: 1 of 2 scanned accounts has no qualified grade")
    assert grade != "B"


def test_an_account_that_never_scanned_withholds_the_org_letter():
    doc = _doc("posture", _org_inputs(["graded"], unscanned=["999999999999"]))
    assert "1 active account has never completed a scan" in _cell(doc, "Organisation grade")
    assert _cell(doc, "Active accounts with no completed scan") == "1: 999999999999"


def test_critical_paths_per_account_count_the_full_list_not_the_summarys_top_ten():
    inputs = _org_inputs(["graded", "withheld"])
    inputs["overview"]["accounts"] = [{"account": "000000000001", "critical_paths": 17}]
    inputs["accounts"][1]["summary"].update(attack_paths_total=40, attack_paths_truncated=True)
    rows = _table_named(_doc("posture", inputs), "Account", "Critical paths")
    assert rows["000000000001"][-1] == "17"
    assert rows["000000000002"][-1] == (
        "at least 1 (the summary carries the top 1 of 40 paths)")


@pytest.mark.parametrize("template", sorted(R.TEMPLATES))
def test_an_org_with_no_scanned_account_states_nothing_rather_than_a_clean_estate(template):
    doc = _doc(template, {"scope": "org", "scanned": [], "accounts_without_scan": ["5", "4"],
                          "catalog": [], "vulns": [], "image_assurance": {"images": []}})
    text = _text(doc)
    assert "not available: no active account in this scope has a completed scan" in text
    assert "\n4\n5\n" in text + "\n"                      # the waiting accounts, listed
    for clean in ("No ranked attack path", "No CRITICAL or HIGH", "No registry image",
                  "No vulnerability check", "No CVE has been matched"):
        assert clean not in text, clean


@pytest.mark.parametrize("template", ["vulnerability-summary", "compliance-mapping",
                                      "pipeline-security"])
def test_an_org_report_names_the_accounts_it_does_not_cover(template):
    doc = _doc(template, {"scope": "org", "scanned": ["1"], "accounts_without_scan": ["9"],
                          "catalog": [], "vulns": []})
    assert ("Not covered by this report: 1 active account with no completed scan (9). "
            "Nothing in it describes it.") in _text(doc)


def test_an_org_with_no_score_says_why():
    doc = _doc("posture", _org_inputs(["unscored"]))
    assert _cell(doc, "Organisation score") == (
        "not established: no scanned account carries a posture score")


def test_scorecards_that_cannot_be_built_say_why():
    assert ("not available: scorecards need the application registry"
            in _text(_doc("posture", _org_inputs(["graded"]))))


# ── compliance ───────────────────────────────────────────────────────────────

NATIVE = {"CIS": {"controls_total": 4, "controls_passed": 2, "controls_failed": 1,
                  "controls_not_evaluated": 1, "pass_rate": 66.7, "failed_controls": ["2.1"],
                  "not_evaluated_controls": ["2.2"]},
          "HIPAA": {"controls_total": 3, "controls_passed": 0, "controls_failed": 0,
                    "controls_not_evaluated": 3, "pass_rate": 0.0, "failed_controls": [],
                    "not_evaluated_controls": ["a", "b", "c"]}}
DERIVED = {"ISO-27001-2022": {
    "controls_total": 5, "controls_passed": 3, "controls_failed": 2,
    "controls_not_evaluated": 0, "pass_rate": 60.0, "failed_controls": ["A.8.20", "A.5.15"],
    "derived": True, "via": "NIST-800-53",
    "confidence_mix": {"high": 3, "medium": 2, "low": 0},
    "control_provenance": {"A.8.20": {"control": "A.8.20", "via_nist": ["SC-7"], "failed_via": ["SC-7"],
                                      "confidence": "high"},
                           "A.5.15": {"control": "A.5.15", "via_nist": ["AC-2", "AC-3"],
                                      "failed_via": ["AC-2", "AC-3"],
                                      "confidence": "medium"}}}}


def _comp(native=NATIVE, derived=DERIVED):
    return {"scope": "account", "frameworks": [
        {"id": "CIS", "name": "CIS AWS Foundations", "version": "v7.0.0", "native": True},
        {"id": "ISO-27001-2022", "name": "ISO/IEC 27001", "version": "2022"}],
        "compliance": {"native": native, "derived": derived, "crosswalk_version": "sha256:ab"}}


def test_a_framework_with_nothing_assessed_has_no_pass_rate_not_zero():
    doc = _doc("compliance-mapping", _comp())
    card = _table_named(doc, "Framework", "Pass rate")
    assert card["HIPAA"][-1] == "not established: no control was assessed"
    assert card["CIS AWS Foundations v7.0.0"][-1] == "66.7%"


def test_derived_controls_carry_their_nist_provenance():
    doc = _doc("compliance-mapping", _comp())
    text = _text(doc)
    assert "failed via NIST 800-53 SC-7 (crosswalk)" in text
    assert "failed via NIST 800-53 AC-2, AC-3 (crosswalk)" in text
    assert "satisfied via NIST 800-53" in text and "(crosswalk)" in text


def test_the_assessor_disclaimer_is_present_and_marked_as_one():
    doc = _doc("compliance-mapping", _comp())
    (disc,) = [b for b in doc.blocks if isinstance(b, D.Paragraph) and b.tone == "disclaimer"]
    assert "informational — confirm with your assessor" in disc.text


def test_no_crosswalk_is_stated_and_the_native_frameworks_still_render():
    doc = _doc("compliance-mapping", _comp(derived={}))
    assert "not available: no framework was derived" in _text(doc)
    assert _rows(doc, "CIS AWS Foundations v7.0.0")


def test_a_compliance_input_the_hub_could_not_build_is_not_available():
    doc = _doc("compliance-mapping", {"scope": "account",
                                      "unavailable": {"compliance": "no scan"}})
    assert "not available: no scan" in _text(doc)


# ── vulnerabilities ──────────────────────────────────────────────────────────

def _vuln(i, **kw):
    v = {"account": "111111111111", "node_id": "arn:aws:ec2:x:1:instance/i-%d" % i,
         "cve": "CVE-2026-%05d" % i, "package": "openssl", "installed_version": "1.0",
         "fixed_version": "1.1", "severity": "HIGH", "epss": 0.5, "kev": False,
         "on_attack_path": False, "reachable_from_internet": False, "suppressed": False,
         "priority_score": i % 100, "priority_band": "HIGH"}
    v.update(kw)
    return v


def test_no_state_store_is_not_available_not_zero_cves():
    doc = _doc("vulnerability-summary", {"scope": "account", "catalog": [],
                                         "unavailable": {"vulns": "this hub has no state store"}})
    assert "not available: this hub has no state store" in _text(doc)
    assert not _rows(doc, "CVE findings (resource x CVE)")


def test_an_empty_inventory_says_it_is_not_a_clean_bill():
    doc = _doc("vulnerability-summary", {"scope": "account", "catalog": [], "vulns": []})
    assert _cell(doc, "CVE findings (resource x CVE)") == "0"
    assert "not that the workloads are free of vulnerabilities" in _text(doc)


def test_a_missing_epss_is_not_stated_not_zero():
    doc = _doc("vulnerability-summary", {"scope": "account", "catalog": [],
                                         "vulns": [_vuln(1, epss=None), _vuln(2)]})
    assert _cell(doc, "With an EPSS score").startswith("1 of 2")
    (row,) = _rows(doc, "CVE-2026-00001")
    assert "not stated" in row


def test_a_truncated_read_makes_totals_lower_bounds():
    doc = _doc("vulnerability-summary", {
        "scope": "account", "catalog": [], "vulns": [_vuln(1)], "read_limit": 1,
        "truncated_reads": {"vulns": ["111111111111"]}})
    assert _cell(doc, "CVE findings (resource x CVE)") == "at least 1"
    assert "stopped at its 1-row limit for 111111111111" in _text(doc)


def test_vulnerability_checks_from_the_scan_are_listed():
    cat = [_finding(1, check_id="VULN-02", section="VULN"),
           _finding(2, check_id="S3-01", section="S3")]
    doc = _doc("vulnerability-summary", {"scope": "account", "catalog": cat, "vulns": []})
    assert _rows(doc, "VULN-02") and not _rows(doc, "S3-01")


# ── pipeline ─────────────────────────────────────────────────────────────────

def test_inputs_the_hub_does_not_have_are_stated_not_invented():
    doc = _doc("pipeline-security", {"scope": "account", "unavailable": {
        k: "no state store" for k in ("ingest_docs", "sast", "sbom_estate", "sbom_subjects",
                                      "license_findings", "vex")}, "image_assurance": None})
    text = _text(doc)
    assert "not available: the IaC gate (aws_offline_scanner --policy) runs inside" in text
    assert "not available: each image-gate decision" in text
    assert text.count("not available: no state store") == 6


def test_an_image_with_no_cve_data_is_not_established_not_a_pass():
    ia = {"policy": {"fail_on": "HIGH"}, "images": [
        {"image": "a:1", "passed": True, "scan_sources": ["ingest:trivy"], "deployed": True},
        {"image": "b:1", "passed": True, "scan_sources": [], "deployed": False},
        {"image": "c:1", "passed": False, "violations": ["CVE-1 KEV"],
         "scan_sources": ["ecr-native-scan"], "deployed": True}]}
    doc = _doc("pipeline-security", {"scope": "account", "image_assurance": ia})
    (a,), (b,), (c,) = _rows(doc, "a:1"), _rows(doc, "b:1"), _rows(doc, "c:1")
    assert a[-1] == "pass"
    assert b[-1].startswith("not established: no scanner has reported CVE data")
    assert c[-1] == "fail: CVE-1 KEV"
    assert _cell(doc, "Not established (no CVE data)") == "1"


def test_an_image_the_gate_did_not_evaluate_is_not_established_with_the_hubs_reason():
    """CA-2: the hub marks an image with no ingested document ``evaluated: false``. The
    report states that, whatever scan_sources the graph lists for the image."""
    ia = {"policy": {"fail_on": "HIGH"}, "images": [
        {"image": "n:1", "evaluated": False, "passed": None, "violations": [],
         "reason": "No SBOM or scanner document has been ingested for this image.",
         "scan_sources": ["ecr-native-scan"], "deployed": True},
        {"image": "p:1", "evaluated": True, "passed": True, "scan_sources": [],
         "deployed": False}]}
    doc = _doc("pipeline-security", {"scope": "account", "image_assurance": ia})
    (n,), (p,) = _rows(doc, "n:1"), _rows(doc, "p:1")
    assert n[-1] == "not established: No SBOM or scanner document has been ingested for this image"
    assert p[-1] == "pass"
    assert _cell(doc, "Not established (no CVE data)") == "1"
    assert _cell(doc, "Pass") == "1"


def test_sbom_coverage_with_no_workload_is_not_established():
    est = {"services": [], "totals": {"workloads_total": 0, "workloads_with_sbom": 0,
                                      "coverage_pct": None, "sbom_subjects": 0,
                                      "components": 0, "managed_resources": 0}}
    doc = _doc("pipeline-security", {"scope": "account", "sbom_estate": est})
    assert _cell(doc, "Workload SBOM coverage") == (
        "not established: no inspectable workload in this scope")


def test_no_sast_is_not_a_clean_result():
    doc = _doc("pipeline-security", {"scope": "account", "sast": []})
    assert "That is not a clean result" in _text(doc)


# ── caps: a 10,000-finding account ───────────────────────────────────────────

def test_ten_thousand_findings_are_capped_with_the_total_stated():
    cat = [_finding(i) for i in range(10000)]
    doc = _doc("posture", {"scope": "account", "summary": _summary(), "catalog": cat})
    rows = _rows_of(doc, "Check")
    assert len(rows) == R.ROWS_FINDINGS
    assert ("Showing the first %d of 10000 CRITICAL and HIGH findings" % R.ROWS_FINDINGS
            in _text(doc))
    by_sev = _table_named(doc, "Severity", "Checks")
    assert by_sev["CRITICAL"][1] == "10000", (
        "the severity total must count every finding, not the shown rows")


def _rows_of(doc, first_header):
    for b in doc.blocks:
        if isinstance(b, D.Table) and b.columns[0] == first_header and len(b.rows) > 5:
            return b.rows
    raise AssertionError("no table headed %r" % first_header)


def test_ten_thousand_cves_are_capped_and_both_formats_stay_usable():
    vulns = [_vuln(i, kev=(i % 10 == 0)) for i in range(10000)]
    inputs = {"scope": "account", "catalog": [], "vulns": vulns}
    doc = _doc("vulnerability-summary", inputs)
    assert _cell(doc, "CVE findings (resource x CVE)") == "10000"
    assert _cell(doc, "Known exploited (CISA KEV)") == "1000"
    assert "Showing the first %d of 10000 CVE findings" % R.ROWS_VULNS in _text(doc)
    pdf = R.render_report("vulnerability-summary", "pdf", inputs, scope_label=LABEL,
                          generated_at=WHEN)
    RR.pdf_objects(pdf)
    assert cnapp_pdf.page_count(pdf) < 40
    docx = R.render_report("vulnerability-summary", "docx", inputs, scope_label=LABEL,
                           generated_at=WHEN)
    assert len(docx) < 2_000_000


# ── every cell says something ────────────────────────────────────────────────

def _all_inputs():
    full_pipeline = {
        "scope": "account",
        "image_assurance": {"policy": {"fail_on": "HIGH", "enforcement": {"prod": "block"}},
                            "images": [{"image": "", "passed": False, "scan_sources": ["x"],
                                        "violations": []}]},
        "sbom_estate": {"services": [{"service": "S3", "category": "managed", "resources": 2,
                                      "with_sbom": 0, "components": 0, "status": "managed"}],
                        "totals": {"coverage_pct": None}},
        "sbom_subjects": [{"subject_key": "s", "snapshots": 1, "latest_epoch": None}],
        "license_findings": [{"name": "n", "verdict": "deny"}],
        "vex": [{"cve": "CVE-1", "status": "not_affected"}],
        "ingest_docs": [{"source_format": "sarif", "status": "ingested"}],
        "sast": [{"rule_id": "r", "priority_band": None}],
    }
    sparse = {"check_id": "X-1", "severity": "HIGH", "status": "FAIL"}
    return [
        ("posture", {"scope": "account", "summary": _summary(), "catalog": [sparse]}),
        ("posture", {"scope": "account", "summary": {}, "catalog": []}),
        ("posture", _org_inputs(["graded", "withheld", "unscored"], unscanned=["9"])),
        ("vulnerability-summary", {"scope": "account", "catalog": [sparse],
                                   "vulns": [{"cve": "CVE-1"}]}),
        ("vulnerability-summary", {"scope": "org", "catalog": [], "vulns": [{}]}),
        ("compliance-mapping", _comp()),
        ("compliance-mapping", {"scope": "org", "compliance": {"native": {"CIS": {}},
                                                               "derived": {"X": {}}}}),
        ("pipeline-security", full_pipeline),
        ("pipeline-security", dict(full_pipeline, scope="org")),
        ("aspm", {"scope": "account", "aspm": _aspm_view()}),
        ("aspm", {"scope": "org", "aspm": _aspm_view()}),
        ("aspm", {"scope": "account", "aspm": _aspm_sparse()}),
        ("aspm", {"scope": "account", "unavailable": {"aspm": "no state store"}}),
    ]


def _aspm_view():
    """A real view: the engine's own assembly over one open, one stale and one resolved
    finding, one unverified attestation and one stale runtime scan (P1.8 / P1.10)."""
    from engine import cnapp_aspm as M
    from engine.aws_graph import SecurityGraph
    now, day, repo = 1_800_000_000, 86_400, "github.com/acme/api"
    g = SecurityGraph()
    g.add_node("t", "ECSFargateTask")
    g.add_node("img@sha256:" + "1" * 64, "ECRImage", digest="sha256:" + "1" * 64)
    g.add_edge("t", "img@sha256:" + "1" * 64, "RUNS_IMAGE")
    rows = [{"account": "1", "node_id": "n", "weakness_id": w, "severity": s,
             "source_tool": "opengrep", "sources": ["ingest:opengrep"], "rule_id": "r",
             "first_ingested_epoch": now - d * day}
            for w, s, d in (("a", "CRITICAL", 3), ("b", "HIGH", 60), ("c", "LOW", 2))]
    sights = [{"account": "1", "node_id": "n", "weakness_id": w, "repo": r, "commit": "a" * 40,
               "ref": "", "first_epoch": e, "last_epoch": e}
              for w, r, e in (("a", repo, now - 3 * day), ("b", "github.com/acme/old",
                                                           now - 60 * day))]
    scans = [{"account": "1", "repo": repo, "tool": "opengrep", "last_epoch": now - 3 * day,
              "complete": True},
             {"account": "1", "repo": "github.com/acme/old", "tool": "opengrep",
              "last_epoch": now - 60 * day, "complete": True}]
    att = [{"status": "unverified", "reason": "a bare in-toto statement carries no signature",
            "attestation_id": "x", "builder_id": "b",
            "subjects": [{"digest": "sha256:" + "1" * 64}],
            "sources": [{"repo": repo, "commit": "a" * 40, "admitted": False}]}]
    views = [M.runtime_view("1", g.to_dict(), observed_epoch=now - 30 * day, now=now)]
    out = M.assemble(rows, sights, scans, att, views, now=now)
    out["findings_total"] = len(out["findings"])
    out["fixed_but_running_total"] = len(out["fixed_but_running"])
    out["trust"] = {"configured": False, "keys": []}
    return out


def _aspm_sparse():
    return {"tiers": [{"label": "running"}], "findings": [{"rank": 1, "verified": None}],
            "findings_total": 1,
            "repos": [{"repo": "r", "oldest_open_days": None,
                       "last_complete_scan_epoch": None}],
            "sla": {"policy_days": {"CRITICAL": 15}, "by_state": {"within": 1},
                    "mttr": {"bands": [{"severity": "CRITICAL", "mean_days": None,
                                        "median_days": None, "oldest_open_days": None}]}},
            "kra": {"metrics": [{"label": "x", "value": None, "verdict": "NOT_ESTABLISHED",
                                 "population": {}}]},
            "runtime": [{"account": "1", "observed_epoch": None, "fresh": False}],
            "trust": {"configured": True, "keys": [{"name": "ci"}]}}


def test_the_aspm_kra_table_gives_not_established_its_own_column():
    doc = _doc("aspm", {"scope": "account", "aspm": _aspm_view()})
    (kra,) = [b for b in doc.blocks if isinstance(b, D.Table) and "Not established" in b.columns]
    assert kra.columns[2:5] == ("Met", "Not met", "Not established")
    by = {r[0]: r for r in kra.rows}
    for r in kra.rows:                                  # exactly one verdict column speaks
        assert sum(c != "no" for c in r[2:5]) == 1, r
    # an open critical inside its window is not closed in SLA: NOT MET survives the unknown
    assert by["Critical code findings closed within SLA"][3] == "yes"
    # every open finding is provenance-unknown: running-on-path is NOT ESTABLISHED, a reason
    b = by["Code findings running on an attack path"]
    assert b[2] == "no" and b[3] == "no" and "unevaluated remainder" in b[4]
    assert "not available: no attestation trust root" in _text(doc)


def test_the_aspm_findings_table_declares_its_cap():
    view = _aspm_view()
    view["findings_total"] = 999
    text = _text(_doc("aspm", {"scope": "account", "aspm": view}))
    assert "Showing the first 3 of 999 code findings" in text


def test_an_aspm_scope_with_no_code_finding_says_it_is_not_clean():
    text = _text(_doc("aspm", {"scope": "account", "aspm": {"findings": [],
                                                            "findings_total": 0}}))
    assert "That is not a clean result: no pipeline has posted one." in text


@pytest.mark.parametrize("template,inputs", _all_inputs())
def test_no_cell_is_blank_or_a_dash(template, inputs):
    doc = _doc(template, inputs)
    for b in doc.blocks:
        if isinstance(b, D.Table):
            for r in b.rows:
                for c in r:
                    assert c.strip() not in ("", "-", "—", "–", "None", "nan"), (
                        template, b.columns, r)


# ── DOCX and PDF render the same model ───────────────────────────────────────

def _strip(s):
    return re.sub(r"\s+", "", s)


@pytest.mark.parametrize("template,inputs", _all_inputs())
def test_docx_and_pdf_carry_every_string_of_the_model(template, inputs):
    doc = _doc(template, inputs)
    docx = cnapp_docx.render(doc)
    pdf = cnapp_pdf.render(doc, created=WHEN)
    model = [s for s in D.plain_text(doc)]
    # DOCX: one paragraph per title / heading / paragraph / cell / bullet, in order
    paras = [p for p in RR.docx_paragraphs(docx) if p]
    assert paras == [cnapp_docx.visible(s) for s in model[:-1] if s]
    # PDF: every string appears, in order, in the shown text (wrapping only adds spaces)
    shown = _strip("".join(RR.pdf_strings(pdf, drop={doc.footer})))
    pos = 0
    for s in model[:-1]:
        want = _strip(cnapp_pdf.winansi_text(s))
        at = shown.find(want, pos)
        assert at >= 0, "PDF lost %r" % s
        pos = at + len(want)


# ── the public surface ───────────────────────────────────────────────────────

def test_render_report_is_deterministic_for_both_formats():
    inputs = {"scope": "account", "summary": _summary(), "catalog": [_finding(1)]}
    for fmt in R.FORMATS:
        a = R.render_report("posture", fmt, inputs, scope_label=LABEL, generated_at=WHEN)
        b = R.render_report("posture", fmt, inputs, scope_label=LABEL, generated_at=WHEN)
        assert a == b


@pytest.mark.parametrize("template,fmt", [("nope", "pdf"), ("posture", "xlsx"),
                                          ("posture", ""), ("", "docx")])
def test_unknown_templates_and_formats_are_refused(template, fmt):
    with pytest.raises(R.ReportError):
        R.render_report(template, fmt, {}, scope_label=LABEL, generated_at=WHEN)


def test_the_filename_is_safe_for_a_header():
    name = R.filename("posture", "pdf", scope_slug='a"b\r\nc/../d', generated_at=WHEN)
    assert re.fullmatch(r"[A-Za-z0-9._-]+", name)
    assert name == "overwatch-a-b-c-..-d-posture-20261110.pdf"
    assert R.filename("posture", "docx", scope_slug="org", generated_at="") == \
        "overwatch-org-posture-undated.docx"


def test_the_templates_read_no_clock():
    src = open(os.path.join(os.path.dirname(HERE), "engine", "cnapp_report.py"),
               encoding="utf-8").read()
    # datetime.timezone contains "time.time", so these are patterns, not substrings
    for banned in (r"\btime\.time\(", r"\.now\(", r"utcnow", r"date\.today", r"^import time"):
        assert not re.search(banned, src, re.M), banned


# ── a findings row says what was found, not only how to fix it ───────────────
def test_a_findings_row_says_what_was_found_on_the_first_resource():
    e = {"check_id": "S3-01", "severity": "HIGH", "status": "FAIL", "distinct": 3,
         "evidence": [{"resource": "arn:aws:s3:::logs", "status": "FAIL",
                       "message": "public read through the bucket policy"},
                      {"resource": "arn:aws:s3:::b2", "status": "FAIL", "message": "m2"}]}
    assert R._found(e) == "logs: public read through the bucket policy (and 2 more resources)"
    # an account-level result names no resource
    assert R._found({"distinct": 0, "evidence": [
        {"resource": "", "status": "FAIL", "message": "root has no MFA"}]}) == "root has no MFA"


def test_a_findings_row_with_no_evidence_says_so_rather_than_showing_a_blank():
    assert R._found({"check_id": "POLICY-01", "distinct": 2}).startswith("not established")
    blocks = R._findings_section([{"check_id": "S3-01", "severity": "HIGH", "status": "FAIL",
                                   "section": "S3", "distinct": 1, "remediation_cmd": "aws ..."}],
                                 False)
    table = next(b for b in blocks if isinstance(b, D.Table))
    assert "What was found" in [str(c) for c in table.columns]
