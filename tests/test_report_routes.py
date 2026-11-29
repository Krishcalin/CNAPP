"""The DOCX/PDF report routes and the service step behind them (P0.6).

    GET /accounts/{account_id}/reports/{template}.{docx|pdf}
    GET /org/reports/{template}.{docx|pdf}

They carry the same gates as their JSON siblings: auditor and up, the account gate on
the account route (another tenant's account is the same 404 as an unknown one), and
the org route reads only the caller's workspace. The bytes come from
``PlatformService.build_report``, which gathers ``report_inputs`` from the service
methods the JSON routes serve and hands them to the pure ``cnapp_report.render_report``
a scheduler can call directly.
"""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import cnapp_doc, cnapp_report  # noqa: E402
from hub import cnapp_api  # noqa: E402
from hub import cnapp_connectors as cc  # noqa: E402
from hub.cnapp_api import Principal  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402
from store import aws_state  # noqa: E402
import _report_readers as RR  # noqa: E402

A, B, C = "111111111111", "222222222222", "333333333333"
CLOCK = 1_793_000_000                      # 2026-10-26T07:33:20Z, fixed
DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"


def _payload(account, *, score=72.0, grade=None, withheld=True):
    return {
        "account": account, "region": "us-east-1", "posture_score": score,
        "posture_grade": grade,
        "posture_coverage": {
            "posture_score": score, "posture_grade": grade, "posture_grade_provisional": False,
            "posture_grade_withheld": withheld, "checks_evaluated": 17,
            "checks_not_evaluated": 3 if withheld else 0,
            "coverage_pct": 85.0 if withheld else 100.0, "unassessed_penalty": 0.0,
            "unassessed_penalty_is_lower_bound": False, "unassessed_unknown_severity": 0,
            "worst_case_score": score, "caveat": ""},
        "summary": {"PASS": 10, "FAIL": 2, "WARN": 1, "INFO": 0},
        "compliance_scorecard": {"NIST": {"controls_total": 2, "controls_passed": 1,
                                          "controls_failed": 1, "controls_not_evaluated": 0,
                                          "pass_rate": 50.0, "failed_controls": ["SC-7"],
                                          "not_evaluated_controls": []}},
        "graph": {"nodes": 1, "edges": 0, "node_kinds": {}}, "graph_full": {"nodes": [], "edges": []},
        "coverage": {"complete": False, "scanned_regions": ["us-east-1"], "unscanned_regions": [],
                     "not_evaluated": {"IAM-14": "denied"}, "missing_actions": []},
        "attack_paths": [], "choke_points": [],
        "finding_catalog": [{"check_id": "S3-01", "section": "S3", "severity": "HIGH",
                             "status": "FAIL", "remediation_cmd": "aws s3api put-x",
                             "affected": ["bucket-of-" + account], "count": 1, "distinct": 1}],
        "results": [],
    }


@pytest.fixture()
def hub():
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    results = InMemoryResultStore()
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws, clock=lambda: CLOCK)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    for acct, w in ((A, "ws-a"), (B, "ws-b"), (C, "ws-a")):
        reg.upsert_account(acct, now_epoch=1)
        reg.set_onboarding_status(acct, "active", 1)
        reg.bind_account(acct, w, now_epoch=1)
    results.put(A, _payload(A))
    results.put(B, _payload(B, score=95.0, grade="A", withheld=False))
    return svc


def _client(svc, ws, role="auditor"):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    p = Principal(subject="u@" + ws, memberships={ws: role} if role else {})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": ws})
    return c


# ── the account route ────────────────────────────────────────────────────────

@pytest.mark.parametrize("template", sorted(set(cnapp_report.TEMPLATES) - cnapp_report.ORG_ONLY))
@pytest.mark.parametrize("fmt", ["pdf", "docx"])
def test_every_template_renders_in_both_formats(hub, template, fmt):
    r = _client(hub, "ws-a").get("/accounts/%s/reports/%s.%s" % (A, template, fmt))
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == ("application/pdf" if fmt == "pdf" else DOCX)
    assert r.headers["content-disposition"] == (
        'attachment; filename="overwatch-%s-%s-20261026.%s"' % (A, template, fmt))
    assert r.headers["cache-control"] == "no-store"
    if fmt == "pdf":
        RR.pdf_objects(r.content)
    else:
        assert RR.docx_paragraphs(r.content)[0] == cnapp_report.TEMPLATES[template]


@pytest.mark.parametrize("template", sorted(cnapp_report.ORG_ONLY))
def test_an_organization_only_report_is_refused_at_account_scope_with_why(hub, template):
    r = _client(hub, "ws-a").get("/accounts/%s/reports/%s.pdf" % (A, template))
    assert r.status_code == 400 and "organization-wide" in r.json()["detail"]
    r = _client(hub, "ws-a").get("/org/reports/%s.docx" % template)
    assert r.status_code == 200
    assert RR.docx_paragraphs(r.content)[0] == cnapp_report.TEMPLATES[template]


def test_the_posture_pdf_withholds_the_grade_with_its_reason(hub):
    r = _client(hub, "ws-a").get("/accounts/%s/reports/posture.pdf" % A)
    text = " ".join(RR.pdf_strings(r.content))
    assert "withheld: 85.0% of checks were evaluated" in text
    assert "AWS account %s" % A in text


def test_another_tenants_account_is_a_404_whatever_the_template(hub):
    c = _client(hub, "ws-b", role="admin")
    for path in ("posture.pdf", "posture.docx", "nope.pdf", "posture.xlsx"):
        r = c.get("/accounts/%s/reports/%s" % (A, path))
        assert r.status_code == 404, path
        assert "ws-a" not in r.text


def test_an_unknown_template_or_format_is_a_404(hub):
    c = _client(hub, "ws-a")
    for path in ("nope.pdf", "posture.xlsx", "posture.PDF", "posture"):
        assert c.get("/accounts/%s/reports/%s" % (A, path)).status_code == 404, path


def test_an_account_with_no_scan_is_a_404(hub):
    r = _client(hub, "ws-a").get("/accounts/%s/reports/posture.pdf" % C)
    assert r.status_code == 404 and "no scan results" in r.text


def test_no_role_is_refused(hub):
    r = _client(hub, "ws-a", role="").get("/accounts/%s/reports/posture.pdf" % A)
    assert r.status_code in (403, 404)
    r = _client(hub, "ws-a", role="").get("/org/reports/posture.pdf")
    assert r.status_code == 403


def test_the_same_scan_and_clock_give_the_same_bytes(hub):
    c = _client(hub, "ws-a")
    for fmt in ("pdf", "docx"):
        a = c.get("/accounts/%s/reports/compliance-mapping.%s" % (A, fmt)).content
        b = c.get("/accounts/%s/reports/compliance-mapping.%s" % (A, fmt)).content
        assert a == b


# ── the org route ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("template", sorted(cnapp_report.TEMPLATES))
def test_the_org_report_reads_only_the_callers_workspace(hub, template):
    r = _client(hub, "ws-a").get("/org/reports/%s.pdf" % template)
    assert r.status_code == 200
    assert r.headers["content-disposition"].startswith('attachment; filename="overwatch-org-')
    text = " ".join(RR.pdf_strings(r.content))
    assert B not in text and "bucket-of-" + B not in text
    assert "Organisation: workspace ws-a" in text


def test_the_org_posture_names_the_account_that_never_scanned(hub):
    r = _client(hub, "ws-a").get("/org/reports/posture.docx")
    paras = RR.docx_paragraphs(r.content)
    assert "1: %s" % C in paras
    assert any(p.startswith("withheld: ") for p in paras)


def test_the_org_route_rejects_an_unknown_template(hub):
    assert _client(hub, "ws-a").get("/org/reports/nope.pdf").status_code == 404


# ── the service step a scheduler calls ───────────────────────────────────────

def test_render_report_on_report_inputs_is_what_the_route_serves(hub):
    when = "2026-10-26T07:33:20Z"
    out = hub.build_report("posture", "pdf", account_id=A, generated_at=when)
    inputs = hub.report_inputs("posture", account_id=A)
    direct = cnapp_report.render_report("posture", "pdf", inputs,
                                        scope_label="AWS account %s" % A, generated_at=when)
    assert out["content"] == direct
    assert out["filename"] == "overwatch-%s-posture-20261026.pdf" % A
    assert out["media_type"] == "application/pdf"


def test_build_report_stamps_the_service_clock_not_the_wall_clock(hub):
    out = hub.build_report("posture", "pdf", account_id=A)
    assert out["generated_at"] == "2026-10-26T07:33:20Z"
    assert b"/CreationDate (D:20261026073320Z)" in out["content"]


def test_without_a_state_store_the_stateful_inputs_are_named_unavailable(hub):
    hub.state = None
    inputs = hub.report_inputs("pipeline-security", account_id=A)
    assert set(inputs["unavailable"]) == {"ingest_docs", "sast", "sbom_estate",
                                          "sbom_subjects", "license_findings", "vex"}
    assert "no state store" in inputs["unavailable"]["vex"]
    v = hub.report_inputs("vulnerability-summary", account_id=A)
    assert "vulns" in v["unavailable"] and "vulns" not in v


def test_a_read_that_reaches_the_limit_is_recorded_as_truncated(hub, monkeypatch):
    monkeypatch.setattr(PlatformService, "REPORT_READ_LIMIT", 2)
    for i in range(3):
        hub.state.upsert_ingested_vuln({
            "account": A, "node_id": "n%d" % i, "cve": "CVE-2026-%04d" % i,
            "sources": ["ingest:trivy"], "first_ingested_epoch": 1, "last_seen_epoch": 1})
    inputs = hub.report_inputs("vulnerability-summary", account_id=A)
    assert len(inputs["vulns"]) == 2
    assert inputs["truncated_reads"] == {"vulns": [A]}
    doc = cnapp_report.build_document("vulnerability-summary", inputs, scope_label="x",
                                      generated_at="")
    assert "at least 2" in "\n".join(cnapp_doc.plain_text(doc))


def test_scorecards_that_need_a_registry_are_named_unavailable(hub):
    inputs = hub.report_inputs("posture", workspace_id="ws-a")
    assert "application registry" in inputs["unavailable"]["scorecards"]
    assert [a["account"] for a in inputs["accounts"]] == [A]
    assert inputs["accounts_without_scan"] == [C]


def test_an_unknown_template_is_refused_before_anything_is_read(hub):
    hub.results = None                       # any read would raise AttributeError
    with pytest.raises(cnapp_report.ReportError):
        hub.build_report("nope", "pdf", account_id=A)
    with pytest.raises(cnapp_report.ReportError):
        hub.build_report("posture", "rtf", account_id=A)


def test_the_filename_never_carries_a_header_breaking_character(hub):
    out = hub.build_report("posture", "docx", account_id=A, generated_at="x\r\ny")
    assert re.fullmatch(r"[A-Za-z0-9._-]+", out["filename"])


# ── the console names the same templates ─────────────────────────────────────

def test_the_console_offers_exactly_the_hubs_templates_and_formats():
    """frontend/src/lib/reportFiles.ts builds the download paths. A template the console
    offers and the hub does not render is a button that always 404s; one the hub renders
    and the console omits is a report nobody can reach."""
    src = open(os.path.join(os.path.dirname(HERE), "frontend", "src", "lib", "reportFiles.ts"),
               encoding="utf-8").read()
    block = src.split("export const REPORT_TEMPLATES = [", 1)[1].split("] as const", 1)[0]
    assert re.findall(r"id: '([^']+)'", block) == list(cnapp_report.TEMPLATES)
    fmts = re.search(r"REPORT_FORMATS = \[([^\]]*)\]", src).group(1)
    assert sorted(re.findall(r"'([a-z]+)'", fmts)) == sorted(cnapp_report.FORMATS)
    for fmt, media in cnapp_report.FORMATS.items():
        assert "%s: '%s'" % (fmt, media) in src


def test_an_org_whose_accounts_never_scanned_gets_a_notice_not_a_clean_report(hub):
    hub.workspaces.create_workspace("ws-c", name="Gamma", now_epoch=1)
    hub.registry.upsert_account("444444444444", now_epoch=1)
    hub.registry.set_onboarding_status("444444444444", "active", 1)
    hub.registry.bind_account("444444444444", "ws-c", now_epoch=1)
    r = _client(hub, "ws-c").get("/org/reports/vulnerability-summary.pdf")
    assert r.status_code == 200
    text = " ".join(RR.pdf_strings(r.content))
    assert "not available: no active account in this scope has a completed scan" in text
    assert "444444444444" in text and "No vulnerability check" not in text


def test_the_org_overview_letter_follows_the_org_reports_rule(hub):
    """The console reads org_posture_grade; the report decides the org grade itself. They
    must agree: here account A's own grade is withheld, so neither may print a letter."""
    ov = hub.org_overview(workspace_id="ws-a")
    assert ov["org_posture_grade"] is None
    assert "no qualified grade" in ov["org_posture_grade_reason"]
    assert ov["accounts_without_scan"] == [C], "C is active in ws-a and never scanned"
    r = _client(hub, "ws-a").get("/org/reports/posture.pdf")
    assert "Organisation grade withheld" in " ".join(RR.pdf_strings(r.content))
    # workspace B's only account is fully graded and scanned: a letter is fine there
    ovb = hub.org_overview(workspace_id="ws-b")
    assert ovb["org_posture_grade"] == "A" and ovb["org_posture_grade_reason"] is None
