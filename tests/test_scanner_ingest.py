"""Commercial code-scanner findings on one vendor-neutral record (AccuKnox parity P1.9;
decisions D13 and D31): the pure normaliser (engine/cnapp_scanner_ingest) and the SARIF a
vendor exports, read through aws_ingest.parse_sarif. No network, no clock."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ingest
from engine import cnapp_scanner_ingest as SI
from hub import cnapp_connectors as cc
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from store import aws_state

ACCT = "123456789012"
KICS_QUERY = "12944ec4-1fa0-47be-8b17-42a034f937c2"      # cnapp_iac_rulemap: AZ-STG-02


# ── severity: a declared table, and the basis travels ────────────────────────
def test_sonarqube_legacy_critical_is_lowered_and_says_so():
    band, basis = SI.map_severity("sonarqube.severity", "CRITICAL")
    assert band == "HIGH" and "lowered by name" in basis
    assert SI.map_severity("sonarqube.severity", "BLOCKER")[0] == "CRITICAL"
    assert SI.map_severity("sonarqube.impact", "BLOCKER")[0] == "CRITICAL"
    assert SI.map_severity("snyk", "critical") == ("CRITICAL", "snyk 'critical' -> CRITICAL")


def test_a_label_the_table_does_not_hold_is_stated_never_guessed():
    band, basis = SI.map_severity("snyk", "catastrophic")
    assert band == "MEDIUM" and "not in the declared table" in basis


def test_info_is_raised_to_low_and_says_so():
    for table, label in (("sonarqube.impact", "INFO"), ("snyk", "info"), ("sarif.level", "none")):
        band, basis = SI.map_severity(table, label)
        assert band == "LOW" and "raised" in basis


# ── SonarQube records ────────────────────────────────────────────────────────
def _sonar(**kw):
    rec = {"key": "AX-1", "rule": "python:S3649", "message": "SQL injection (CWE-89)",
           "component": "acme:web:src/app.py", "project": "acme:web", "line": 12,
           "severity": "CRITICAL", "status": "OPEN", "updateDate": "2024-01-02T03:04:05+0000"}
    rec.update(kw)
    return rec


def test_sonarqube_issue_on_the_neutral_record():
    i, note = SI.normalize("sonarqube.issue", _sonar(), project="acme:web")
    assert note == "" and i.vendor == "sonarqube" and i.issue_key == "AX-1"
    assert i.rule_id == "python:S3649" and i.lane == "sast"
    assert i.location == "src/app.py" and i.start_line == 12 and i.cwe == "CWE-89"
    assert i.vendor_severity == "CRITICAL" and i.severity == "HIGH"
    assert i.status == "open" and i.is_open and i.updated_epoch == 1704164645


def test_sonarqube_security_impact_wins_over_the_legacy_severity():
    i, _ = SI.normalize("sonarqube.issue", _sonar(impacts=[
        {"softwareQuality": "MAINTAINABILITY", "severity": "LOW"},
        {"softwareQuality": "SECURITY", "severity": "BLOCKER"}]))
    assert i.severity == "CRITICAL" and i.vendor_severity == "BLOCKER"
    assert "sonarqube.impact" in i.severity_basis


def test_sonarqube_statuses_map_and_none_of_the_closed_ones_is_open():
    cases = [({"issueStatus": "ACCEPTED"}, "wont_fix"),
             ({"issueStatus": "FALSE_POSITIVE"}, "false_positive"),
             ({"issueStatus": "FIXED"}, "resolved"),
             ({"status": "RESOLVED", "resolution": "WONTFIX"}, "wont_fix"),
             ({"status": "RESOLVED", "resolution": "FALSE-POSITIVE"}, "false_positive"),
             ({"status": "CLOSED", "resolution": "FIXED"}, "resolved"),
             ({"status": "CLOSED"}, "closed")]
    for patch, want in cases:
        i, _ = SI.normalize("sonarqube.issue", _sonar(**patch))
        assert i.status == want and not i.is_open, (patch, i.status)
    for patch in ({"status": "REOPENED"}, {"issueStatus": "CONFIRMED"}):
        assert SI.normalize("sonarqube.issue", _sonar(**patch))[0].is_open


def test_a_state_the_tables_do_not_know_is_unknown_and_stays_visible():
    i, _ = SI.normalize("sonarqube.issue", _sonar(issueStatus="IN_SANDBOX"))
    assert i.status == "unknown" and i.vendor_status == "IN_SANDBOX"
    assert i.is_open, "hiding what MonitorCloud cannot classify would be a false clean"
    j, _ = SI.normalize("sonarqube.issue", _sonar(status="RESOLVED", resolution="NEW-WORD"))
    assert j.status == "unknown" and j.is_open


def test_sonarqube_lane_comes_from_the_rule_repository():
    assert SI.normalize("sonarqube.issue", _sonar(rule="terraform:S6265"))[0].lane == "iac"
    assert SI.normalize("sonarqube.issue", _sonar(rule="secrets:S6290"))[0].lane == "secret"


def test_a_hotspot_is_a_review_candidate_and_reads_as_one():
    rec = {"key": "H-1", "ruleKey": "java:S2092", "message": "cookie without secure",
           "component": "acme:web:src/A.java", "project": "acme:web", "line": 3,
           "vulnerabilityProbability": "HIGH", "status": "TO_REVIEW",
           "securityCategory": "insecure-conf"}
    h, _ = SI.normalize("sonarqube.hotspot", rec, project="acme:web")
    assert h.status == "open" and h.severity == "HIGH"
    assert "not a confirmed vulnerability" in h.severity_basis
    assert h.rule_name.startswith("Security hotspot to review")
    safe, _ = SI.normalize("sonarqube.hotspot", dict(rec, status="REVIEWED", resolution="SAFE"))
    assert safe.status == "false_positive" and not safe.is_open
    ack, _ = SI.normalize("sonarqube.hotspot",
                          dict(rec, status="REVIEWED", resolution="ACKNOWLEDGED"))
    assert ack.is_open, "an acknowledged hotspot is a real risk still to fix"


def test_an_unreadable_record_is_a_note_never_a_crash_or_a_finding():
    for rec in (None, "x", [], {}, {"key": "k"}, {"rule": "r"}):
        issue, note = SI.normalize("sonarqube.issue", rec)
        assert issue is None and note
    assert SI.normalize("snyk.issue", {"attributes": {"type": "code"}}) == (
        None, "snyk issue without an id")


# ── Snyk records ─────────────────────────────────────────────────────────────
def _snyk(**attrs):
    a = {"title": "SQL Injection", "type": "code", "effective_severity_level": "high",
         "status": "open", "ignored": False, "updated_at": "2024-01-02T03:04:05Z",
         "problems": [{"id": "javascript/Sqli", "type": "rule"}],
         "classes": [{"id": "CWE-89", "source": "CWE"}],
         "coordinates": [{"representations": [{"sourceLocation": {
             "file": "src/a.js", "region": {"start": {"line": 7}}}}]}]}
    a.update(attrs)
    return {"id": "11111111-1111-4111-8111-111111111111", "type": "issue", "attributes": a}


def test_snyk_issue_on_the_neutral_record():
    i, _ = SI.normalize("snyk.issue", _snyk(), project="p")
    assert (i.vendor, i.lane, i.rule_id, i.cwe) == ("snyk", "sast", "javascript/Sqli", "CWE-89")
    assert (i.location, i.start_line, i.severity, i.status) == ("src/a.js", 7, "HIGH", "open")


def test_snyk_ignored_and_resolved_are_not_open():
    ign, _ = SI.normalize("snyk.issue", _snyk(ignored=True))
    assert ign.status == "suppressed" and not ign.is_open and "ignored" in ign.vendor_status
    res, _ = SI.normalize("snyk.issue", _snyk(status="resolved"))
    assert res.status == "resolved" and not res.is_open
    odd, _ = SI.normalize("snyk.issue", _snyk(status="pending"))
    assert odd.status == "unknown" and odd.is_open


def test_snyk_sca_and_non_code_types_are_declined_with_the_reason():
    for kind in ("package_vulnerability", "license"):
        issue, note = SI.normalize("snyk.issue", _snyk(type=kind))
        assert issue is None and "not pulled" in note
    issue, note = SI.normalize("snyk.issue", _snyk(type="cloud"))
    assert issue is None and "not a code finding" in note
    assert SI.normalize("snyk.issue", _snyk(type="config"))[0].lane == "iac"


def test_snyk_cursor_is_read_out_of_the_link_never_the_link_itself():
    items, has_next, cur = SI.snyk_page({"data": [{"id": "a"}], "links": {
        "next": "https://evil.example/rest/orgs/x/issues?starting_after=abc&limit=10"}})
    assert has_next and cur == "abc" and len(items) == 1
    assert SI.snyk_page({"data": [], "links": {"next": {"href": "/x?starting_after=z"}}})[2] == "z"
    assert SI.snyk_page({"data": [], "links": {"next": "/x?limit=10"}})[1:] == (True, None)
    assert SI.snyk_page({"data": []})[1:] == (False, None)


def test_a_200_without_the_result_list_is_not_a_result_page():
    assert SI.is_result_page({"issues": []}, "sonarqube.page", "issues")
    for bad in ({}, [], None, "x", {"issues": None}, {"issues": {}}, {"errors": [{"msg": "x"}]}):
        assert not SI.is_result_page(bad, "sonarqube.page", "issues")
    assert not SI.is_result_page({"errors": []}, "snyk.page", "items")


# ── SARIF: which vendor wrote the run ────────────────────────────────────────
def test_every_named_vendor_is_recognised_by_its_driver():
    want = {"SnykCode": ("snyk", "sast"), "Snyk IaC": ("snyk", "iac"),
            "Snyk Open Source": ("snyk", "sca"), "Snyk Container": ("snyk", "sca"),
            "Checkmarx One": ("checkmarx", ""),
            "Veracode Static Analysis Pipeline Scan": ("veracode", "sast"),
            "Fortify SCA": ("fortify", "sast"), "SonarQube": ("sonarqube", "")}
    for driver, (vendor, lane) in want.items():
        p = SI.sarif_profile(driver)
        assert p and (p.vendor, p.lane) == (vendor, lane), driver
    assert {v for v, _ in want.values()} | set(SI.PULL_ONLY_VENDORS) == set(SI.VENDORS)
    for other in ("", "Trivy", "CodeQL", "Semgrep OSS"):
        assert SI.sarif_profile(other) is None


def _run(driver, results, rules=None):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": driver, "rules": rules or []}}, "results": results}]}


def _res(rule, uri="src/app.py", line=4, **kw):
    r = {"ruleId": rule, "level": "error", "message": {"text": "finding"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                             "region": {"startLine": line}}}]}
    r.update(kw)
    return r


def test_checkmarx_one_run_is_split_by_engine_per_result():
    doc = _run("Checkmarx One", [
        _res("SQL_Injection (sast)"),
        _res(f"Storage Account Not Forcing HTTPS - {KICS_QUERY} (kics)", uri="main.tf"),
        _res("CVE-2021-44228 (sca)", uri="pom.xml",
             message={"text": "Package: log4j-core\nInstalled Version: 2.14.1"}),
        _res("Generic Secret (sscs-secret-detection)", uri="cfg.yml")],
        rules=[{"id": "SQL_Injection (sast)",
                "properties": {"tags": ["security", "checkmarx", "sast"]}}])
    p = aws_ingest.parse_sarif(doc, "d1")
    by_lane = {}
    for s in p.sast:
        by_lane.setdefault(s.lane, []).append(s)
    assert set(by_lane) == {"sast", "iac", "secret"}
    assert all(s.vendor == "checkmarx" for s in p.sast)
    iac = by_lane["iac"][0]
    assert iac.rule_id == "AZ-STG-02" and iac.iac_control == "AZ-STG-02"
    assert KICS_QUERY in iac.rule_name, "the vendor's rule id is kept in the rule name"
    assert by_lane["sast"][0].rule_id == "SQL_Injection (sast)"
    assert [f.cve for f in p.findings] == ["CVE-2021-44228"]


def test_an_unmapped_kics_query_keeps_the_vendor_id_never_a_guessed_control():
    doc = _run("Checkmarx One", [
        _res("Some Query - 00000000-0000-4000-8000-000000000000 (kics)", uri="main.tf")])
    (s,) = aws_ingest.parse_sarif(doc, "d").sast
    assert s.rule_id.startswith("Some Query") and s.iac_control == "" and s.lane == "iac"


def test_sarif_disposition_reads_what_the_document_says():
    d = SI.sarif_disposition
    assert d({"baselineState": "absent"})[0] == "resolved"
    assert d({"suppressions": [{"kind": "inSource"}]})[0] == "suppressed"
    assert d({"suppressions": [{"kind": "external", "status": "accepted",
                                "properties": {"category": "wont-fix"}}]})[0] == "wont_fix"
    assert d({"suppressions": [{"properties": {"category": "not-vulnerable"}}]})[0] == \
        "false_positive"
    for pending in ("underReview", "rejected"):
        st, why = d({"suppressions": [{"kind": "external", "status": pending}]})
        assert st == "open" and pending in why
    # one accepted and one under review: not a suppression
    assert d({"suppressions": [{"status": "accepted"}, {"status": "underReview"}]})[0] == "open"
    assert d({"suppressions": ["junk"]})[0] == "open"
    assert d({"suppressions": []}) == ("open", "")
    for state in ("new", "unchanged", "updated"):
        assert d({"baselineState": state})[0] == "open"
    assert d({}) == ("open", "")


def test_a_suppressed_vendor_result_is_parsed_not_open_with_its_basis():
    doc = _run("Veracode Static Analysis Pipeline Scan", [
        _res("89"), _res("79", suppressions=[{"kind": "external", "status": "accepted"}]),
        _res("22", baselineState="absent")])
    by_rule = {s.rule_id: s for s in aws_ingest.parse_sarif(doc, "d").sast}
    assert by_rule["89"].status == "open" and not by_rule["89"].suppressed
    assert by_rule["79"].status == "suppressed" and by_rule["79"].suppressed
    assert by_rule["22"].status == "resolved" and by_rule["22"].suppressed
    assert by_rule["89"].vendor == "veracode" and by_rule["89"].severity == "HIGH"
    assert "no level above 'error'" in by_rule["89"].severity_basis


def test_snyk_sca_sarif_suppression_reaches_the_cve_lane():
    doc = _run("Snyk Open Source", [
        _res("SNYK-JAVA-LOG4J-1", uri="pom.xml", suppressions=[{"kind": "external"}],
             message={"text": "CVE-2021-44228 in org.apache:log4j-core@2.14.1"})])
    p = aws_ingest.parse_sarif(doc, "d")
    assert p.findings and all(f.suppressed and f.status == "suppressed" for f in p.findings)


def test_a_secret_lane_result_in_a_vendor_run_is_rebuilt_without_its_content():
    planted = "AKIAIOSFODNN7EXAMPLE"
    doc = _run("Checkmarx One", [
        _res("Generic Secret (sscs-secret-detection)", uri="cfg.yml",
             message={"text": f"found {planted}"},
             suppressions=[{"kind": "external", "status": "accepted",
                            "justification": f"rotated {planted}"}]),
        _res("SQL_Injection (sast)", message={"text": "tainted query"})])
    doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["snippet"] = {
        "text": planted}
    out = aws_ingest.redact_sarif_for_ingest(doc)
    assert planted not in json.dumps(out)
    kept = out["runs"][0]["results"][0]
    assert kept["suppressions"] == [{"kind": "external", "status": "accepted"}], \
        "the disposition survives the rebuild; the free-text justification does not"
    (secret,) = [s for s in aws_ingest.parse_sarif(out, "d").sast if s.lane == "secret"]
    assert secret.suppressed


def test_other_tools_runs_are_unchanged_by_the_vendor_profiles():
    doc = _run("CodeQL", [_res("py/sql-injection")])
    (s,) = aws_ingest.parse_sarif(doc, "d").sast
    assert (s.lane, s.vendor, s.status) == ("sast", "", "open")
    trivy = _run("Trivy", [_res("CVE-2021-44228", message={
        "text": "Package: log4j-core\nInstalled Version: 2.14.1\nFixed Version: 2.17.1"})])
    p = aws_ingest.parse_sarif(trivy, "d")
    assert not p.sast and [f.status for f in p.findings] == ["open"]


# ── the service: a SARIF upload keeps the document's disposition ─────────────
def _svc():
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(ACCT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCT, "active", 1000)
    return PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, val: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        clock=lambda: 5000)


def test_ingest_stores_a_suppressed_result_suppressed_and_out_of_the_catalog():
    svc = _svc()
    arn = f"arn:aws:lambda:us-east-1:{ACCT}:function:api"
    doc = _run("Fortify SCA", [
        _res("sql-injection", line=4),
        _res("xss", line=9, suppressions=[{"kind": "external", "status": "accepted"}])])
    out = svc.ingest_document(ACCT, doc=doc, target_resource=arn)
    assert out["sast_count"] == 2 and out["not_open"] == {"findings": 0, "sast": 1}
    rows = {r["rule_id"]: r for r in svc.get_sast_findings(ACCT)}
    assert rows["sql-injection"]["status"] == "open" and not rows["sql-injection"]["suppressed"]
    assert rows["xss"]["status"] == "suppressed" and rows["xss"]["suppressed"]
    assert rows["xss"]["vendor"]["vendor"] == "fortify"
    assert rows["xss"]["vendor"]["vendor_status"].startswith("SARIF suppression")
    assert "sarif.level" in rows["sql-injection"]["vendor"]["severity_basis"]
    open_rows = svc.state.list_sast_findings(ACCT, include_suppressed=False)
    assert [r["rule_id"] for r in open_rows] == ["sql-injection"]


def test_a_row_written_before_v44_reads_with_a_status():
    svc = _svc()
    svc.state._be.execute(
        "INSERT INTO sast_findings(account,node_id,weakness_id,rule_id,source_tool,suppressed,"
        "first_ingested_epoch,last_seen_epoch) VALUES(?,?,?,'r','t',?,?,?)",
        (ACCT, "n", "w-open", 0, 1, 1))
    svc.state._be.execute(
        "INSERT INTO sast_findings(account,node_id,weakness_id,rule_id,source_tool,suppressed,"
        "first_ingested_epoch,last_seen_epoch) VALUES(?,?,?,'r','t',?,?,?)",
        (ACCT, "n", "w-supp", 1, 1, 1))
    got = {r["weakness_id"]: (r["status"], r["vendor"]) for r in svc.state.account_sast_rows(ACCT)}
    assert got == {"w-open": ("open", {}), "w-supp": ("suppressed", {})}
