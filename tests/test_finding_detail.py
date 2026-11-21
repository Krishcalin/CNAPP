"""Tests for the detailed finding write-ups (aws_finding_detail) and their rendering into
the JSON (finding_catalog) + HTML (detailed cards, light theme) reports."""
import json
import os
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_finding_detail as D
from test_live_scanner import make_scanner
from engine import aws_live_scanner as A


# ── module coverage + shape ───────────────────────────────────────────────────
def test_every_actionable_check_has_detail():
    # every check with a one-line remediation (i.e. every FAIL-able check) has a full write-up
    missing = [c for c in A.REMEDIATION_MAP if c not in D.FINDING_DETAIL]
    assert missing == [], f"checks missing detail: {missing}"


def test_every_detail_is_well_formed():
    for cid, d in D.FINDING_DETAIL.items():
        assert isinstance(d.get("risk"), str) and len(d["risk"]) > 40, cid
        assert isinstance(d.get("impact"), str) and len(d["impact"]) > 15, cid
        assert isinstance(d.get("steps"), list) and len(d["steps"]) >= 3, cid
        assert all(isinstance(s, str) and s.strip() for s in d["steps"]), cid


def test_detail_content_is_unescaped_not_html_entities():
    # the authoring pass HTML-escaped some CLI; the module must hold RAW text so the HTML
    # renderer escapes exactly once (no &lt; / &gt; double-escape).
    for cid, d in D.FINDING_DETAIL.items():
        blob = d["risk"] + d["impact"] + " ".join(d["steps"])
        assert "&lt;" not in blob and "&gt;" not in blob, cid


def test_get_detail_lookup():
    assert D.get_detail("DSPM-02") is not None
    assert D.get_detail("NOPE-99") is None
    assert D.steps_for("IAM-01") and D.steps_for("NOPE-99") == []


# ── finding_catalog builder ───────────────────────────────────────────────────
def _scanner_with(findings):
    s = make_scanner(sections=["IAM"])
    s.account = "123456789012"
    for st, cid, sec, res, msg in findings:
        s._add(st, cid, sec, res, msg)
    return s


def test_catalog_dedups_and_counts():
    s = _scanner_with([("FAIL", "DSPM-02", "DATA", "db1", "x"),
                       ("FAIL", "DSPM-02", "DATA", "db2", "y"),
                       ("PASS", "KMS-01", "KMS", "all", "ok")])
    cat = s._build_finding_catalog()
    ids = [e["check_id"] for e in cat]
    assert ids == ["DSPM-02"]                 # deduped; PASS excluded
    e = cat[0]
    assert e["count"] == 2 and set(e["affected"]) == {"db1", "db2"}
    assert e["risk"] and len(e["steps"]) >= 3 and "SC-7" in str(e["compliance"])


def test_catalog_is_severity_ranked():
    s = _scanner_with([("FAIL", "DSPM-01", "DATA", "a", "med"),      # MEDIUM
                       ("FAIL", "IAM-01", "IAM", "root", "crit"),    # CRITICAL
                       ("FAIL", "DSPM-02", "DATA", "b", "high")])    # HIGH
    order = [e["check_id"] for e in s._build_finding_catalog()]
    assert order == ["IAM-01", "DSPM-02", "DSPM-01"]   # CRITICAL, HIGH, MEDIUM


def test_an_entry_is_its_checks_verdict_not_its_first_rows():
    """A WARN is forced to LOW. The entry used to keep its FIRST row's status and
    severity, so a HIGH check whose first result was a WARN was catalogued, ranked and
    routed to connectors as a LOW warning (the golden 'exposed' estate's S3-01 was)."""
    s = _scanner_with([("WARN", "DSPM-02", "DATA", "a", "undetermined"),
                       ("FAIL", "DSPM-02", "DATA", "b", "high"),
                       ("FAIL", "DSPM-01", "DATA", "c", "med")])
    cat = s._build_finding_catalog()
    e = next(x for x in cat if x["check_id"] == "DSPM-02")
    assert (e["status"], e["severity"]) == ("FAIL", "HIGH")
    assert e["count"] == 2 and set(e["affected"]) == {"a", "b"}
    assert [x["check_id"] for x in cat] == ["DSPM-02", "DSPM-01"]   # HIGH ranks first
    # and an all-WARN check stays a WARN
    w = _scanner_with([("WARN", "DSPM-02", "DATA", "a", "w")])._build_finding_catalog()[0]
    assert (w["status"], w["severity"]) == ("WARN", "LOW")


def test_catalog_only_fail_and_warn():
    s = _scanner_with([("WARN", "EXPOSURE-02", "EXPOSURE", "r", "w"),
                       ("INFO", "PATHS-01", "CORRELATE", "s", "i"),
                       ("PASS", "IAM-03", "IAM", "root", "p")])
    ids = [e["check_id"] for e in s._build_finding_catalog()]
    assert ids == ["EXPOSURE-02"]             # WARN kept; INFO/PASS dropped


# ── JSON + HTML rendering ─────────────────────────────────────────────────────
def _render(findings):
    s = _scanner_with(findings)
    jp = tempfile.mktemp(suffix=".json")
    hp = tempfile.mktemp(suffix=".html")
    with patch("builtins.print"):
        s.save_json(jp)
        s.save_html(hp)
    data = json.load(open(jp, encoding="utf-8"))
    html = open(hp, encoding="utf-8").read()
    os.unlink(jp); os.unlink(hp)
    return data, html


def test_json_includes_finding_catalog_with_detail():
    data, _ = _render([("FAIL", "DSPM-02", "DATA", "customers-db", "public RDS")])
    assert "finding_catalog" in data
    e = data["finding_catalog"][0]
    assert e["check_id"] == "DSPM-02" and e["risk"] and len(e["steps"]) >= 3
    assert e["severity"] == "HIGH" and e["compliance"]


def test_html_is_light_and_detailed():
    _, html = _render([("FAIL", "IAM-01", "IAM", "root", "root MFA off"),
                       ("FAIL", "DSPM-02", "DATA", "customers-db", "public RDS")])
    assert "#eef3fb" in html and "#0d1117" not in html            # light, not the old dark
    assert "Business impact" in html and "step by step" in html   # detailed cards
    assert "flbl risk" in html and "fcard" in html
    assert "IAM-01" in html and "DSPM-02" in html
    assert "Detailed findings" in html and "All findings" in html # both sections


def test_html_falls_back_to_cli_when_no_detail():
    # a check present in the maps but absent from FINDING_DETAIL still renders (one-line CLI)
    saved = D.FINDING_DETAIL.pop("DSPM-02")
    try:
        _, html = _render([("FAIL", "DSPM-02", "DATA", "db", "x")])
        assert "DSPM-02" in html and "Remediation" in html
    finally:
        D.FINDING_DETAIL["DSPM-02"] = saved


def test_html_clean_when_no_findings():
    _, html = _render([("PASS", "IAM-03", "IAM", "root", "ok")])
    assert "No FAIL or WARN findings" in html


# ── remediation-content regressions (adversarial-verify findings) ─────────────
def test_no_known_invalid_cli_tokens():
    # these exact tokens shipped wrong (verified against the botocore service model) and were
    # fixed — a real AWS CLI aborts on them. Never reintroduce them into any write-up.
    BANNED = {
        "update-function-code-signing-config": "not a Lambda op; use put-function-code-signing-config",
        "--encrypt-at-rest-options": "OpenSearch flag is --encryption-at-rest-options",
    }
    for cid, d in D.FINDING_DETAIL.items():
        blob = d["risk"] + d["impact"] + " ".join(d["steps"])
        for bad, why in BANNED.items():
            assert bad not in blob, f"{cid} uses invalid CLI token {bad!r} ({why})"


def test_notebook_delete_remediations_back_up_first():
    # deleting a SageMaker notebook instance permanently destroys its ML storage volume, so every
    # delete-and-recreate write-up must tell the operator to back up (or migrate) content first.
    covered = []
    for cid, d in D.FINDING_DETAIL.items():
        steps = d["steps"]
        di = next((i for i, s in enumerate(steps) if "delete-notebook-instance" in s), None)
        if di is None:
            continue
        covered.append(cid)
        upto = " ".join(steps[: di + 1]).lower()     # the delete step + everything before it
        assert "back up" in upto or "migrate" in upto, \
            f"{cid} deletes a notebook instance without a prior back-up/migrate step"
    assert {"SM-01", "SM-03", "SM-04"} <= set(covered)   # the guard actually exercises these


def test_more_counts_distinct_resources_not_findings():
    # regression: the detailed-card '+N more' must count DISTINCT affected resources, not the
    # total FAIL/WARN finding count. 100 findings on one resource -> distinct 1 -> no '+N more'.
    data, html = _render([("FAIL", "DSPM-02", "DATA", "the-only-db", f"f{i}") for i in range(100)])
    e = data["finding_catalog"][0]
    assert e["count"] == 100 and e["distinct"] == 1
    assert "+99 more" not in html                        # old count-based code rendered this
    # a genuinely multi-resource check summarizes by distinct resources (6 shown, +remainder)
    data2, html2 = _render([("FAIL", "DSPM-02", "DATA", f"db{i}", "x") for i in range(10)])
    e2 = data2["finding_catalog"][0]
    assert e2["count"] == 10 and e2["distinct"] == 10
    assert "+4 more" in html2                             # 10 distinct - 6 shown


def test_catalog_says_what_was_found_on_each_resource():
    """Risk, impact and steps are the same text for every estate. The entry now also
    carries each resource's own message, which is what tells a remediation team what
    is wrong with THIS resource. The JSON report, the HTML card and the hub's catalog
    all read this entry."""
    s = _scanner_with([("FAIL", "DSPM-02", "DATA", "db1", "publicly accessible on 5432"),
                       ("FAIL", "DSPM-02", "DATA", "db2", "publicly accessible on 3306"),
                       ("PASS", "DSPM-02", "DATA", "db3", "private")])
    e = s._build_finding_catalog()[0]
    assert [(x["resource"], x["status"], x["message"].split(" | ")[0]) for x in e["evidence"]] == [
        ("db1", "FAIL", "publicly accessible on 5432"),
        ("db2", "FAIL", "publicly accessible on 3306")]
    assert [x["resource"] for x in e["evidence"]] == e["affected"]


def test_html_card_shows_what_was_found(tmp_path):
    s = _scanner_with([("FAIL", "DSPM-02", "DATA", "db1", "publicly accessible on 5432 <b>")])
    out = tmp_path / "r.html"
    s.save_html(str(out))
    html = out.read_text(encoding="utf-8")
    assert "What was found" in html
    assert "publicly accessible on 5432 &lt;b&gt;" in html      # escaped, never raw
