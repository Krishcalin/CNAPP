"""The Semgrep AppSec Platform inbound connector, and KICS's SARIF profile.

Read from Semgrep's own OpenAPI: GET /api/v1/deployments (the deployment the token reads),
GET /api/v1/deployments/{slug}/projects/{name} (``{"project": {"name": ...}}``) and GET
/api/v1/deployments/{slug}/findings (issue_type, repos, page from 0, page_size 100..3000),
with "Authorization: Bearer <token>" on semgrep.dev.

What must hold, as for SonarQube and Snyk:
* a project the token cannot see is a FAILED pull, never an empty one;
* a 200 that is not a findings page is not a clean page;
* the token goes only to semgrep.dev, in a header;
* an ignored finding keeps its triage reason and is never counted open.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import cnapp_scanner_ingest as SI                            # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub import cnapp_scanner_pull as SP                                 # noqa: E402
from test_scanner_pull import ACCT, FakeScanner                          # noqa: E402

SLUG = "acme"
REPO = "acme/web-api"
TOKEN = "sgp_SUPER-SECRET-TOKEN"


def _conn(**cfg):
    config = {"deployment_slug": SLUG, "bindings": [{"project": REPO, "account": ACCT}]}
    config.update(cfg)
    cc.validate_config("semgrep", config)
    return cc.Connector("c3", "semgrep", "Semgrep", True, config, secret_ref="ssm://x")


def _finding(n, **kw):
    rec = {"id": n, "rule": {"name": "python.lang.security.sqli", "message": "SQL from input",
                             "cwe_names": ["CWE-89: SQL Injection"]},
           "severity": "high", "status": "open", "location": {"file_path": f"app/f{n}.py",
                                                               "line": n},
           "repository": {"name": REPO}, "relevant_since": "2026-11-01 10:00:00+00:00"}
    rec.update(kw)
    return rec


def _fake(findings, *, project=REPO, wrap=False):
    f = FakeScanner()
    f.routes[f"/api/v1/deployments/{SLUG}/projects/{REPO.replace('/', '%2F')}"] = \
        lambda q: (200, {"project": {"name": project}})

    def page(q):
        p, ps = int(q["page"]), int(q["page_size"])
        items = findings[p * ps:(p + 1) * ps]
        return 200, ({"sastFindings": {"findings": items}} if wrap else {"findings": items})
    f.routes[f"/api/v1/deployments/{SLUG}/findings"] = page
    f.routes["/api/v1/deployments"] = lambda q: (200, {"deployments": [{"slug": SLUG}]})
    return f


def _pull(fake):
    return SP.pull_binding(_conn(), {"project": REPO, "account": ACCT}, http_post=fake,
                           secret=TOKEN, mode="full")


def test_a_full_pull_reads_every_page_and_only_semgrep_dev_with_a_bearer_header():
    n = SP.SEMGREP_PAGE_SIZE + 3
    fake = _fake([_finding(i) for i in range(n)])
    out = _pull(fake)
    assert out.complete and not out.failed and len(out.issues) == n and out.pages == 2
    assert {c["host"] for c in fake.calls} == {"semgrep.dev"}
    assert all(c["headers"]["Authorization"] == f"Bearer {TOKEN}" for c in fake.calls)
    assert all(TOKEN not in c["url"] for c in fake.calls)
    q = [c["q"] for c in fake.calls if c["path"].endswith("/findings")][0]
    assert (q["issue_type"], q["repos"], q["page"]) == ("sast", REPO, "0")


def test_the_openapi_response_shape_is_read_too():
    out = _pull(_fake([_finding(1)], wrap=True))
    assert out.complete and len(out.issues) == 1


def test_a_project_the_token_cannot_see_is_a_failed_pull_never_an_empty_one():
    out = _pull(_fake([], project="someone/else"))
    assert out.failed and not out.complete and "did not name the bound project" in out.gap


def test_a_200_that_is_not_a_findings_page_is_not_clean():
    fake = _fake([_finding(1)])
    fake.routes[f"/api/v1/deployments/{SLUG}/findings"] = lambda q: (200, {"oops": []})
    out = _pull(fake)
    assert not out.complete and "without a findings list" in out.gap


def test_statuses_and_triage_reasons():
    def st(**kw):
        issue, _ = SI.normalize("semgrep.finding", _finding(1, **kw), project=REPO)
        return issue.status
    assert st(status="open") == "open" and st(status="reviewing") == "open"
    assert st(status="fixed") == "resolved"
    assert st(status="ignored", triage_reason="false_positive") == "false_positive"
    assert st(status="ignored", triage_reason="acceptable_risk") == "wont_fix"
    assert st(status="ignored") == "suppressed"
    assert st(status="provisionally_ignored") == "suppressed"
    assert st(status="new-thing") == "unknown"
    issue, _ = SI.normalize("semgrep.finding", _finding(1), project=REPO)
    assert (issue.cwe, issue.severity, issue.location, issue.start_line) == \
        ("CWE-89", "HIGH", "app/f1.py", 1)
    assert SI.normalize("semgrep.finding", {"rule": {"name": "x"}})[0] is None


def test_the_connection_probe_names_the_deployment():
    conn = _conn()
    req = cc._probe_request(conn, TOKEN)
    assert req.url == "https://semgrep.dev/api/v1/deployments"
    assert req.headers["Authorization"] == f"Bearer {TOKEN}"
    resp_ok = cc.HttpResp(200, '{"deployments": [{"slug": "acme"}]}')
    resp_no = cc.HttpResp(200, '{"deployments": [{"slug": "other"}]}')
    assert cc._interpret_probe(conn, resp_ok).ok is True
    bad = cc._interpret_probe(conn, resp_no)
    assert bad.ok is False and "does not read deployment" in bad.error


def test_a_bad_config_is_refused():
    import pytest
    with pytest.raises(cc.ConnectorConfigError):
        cc.validate_config("semgrep", {"bindings": [{"project": REPO, "account": ACCT}]})
    with pytest.raises(cc.ConnectorConfigError):
        cc.validate_config("semgrep", {"deployment_slug": "a b", "bindings": [
            {"project": REPO, "account": ACCT}]})


def test_kics_sarif_is_filed_as_iac_by_its_exact_name():
    p = SI.sarif_profile("KICS")
    assert (p.vendor, p.product, p.lane) == ("checkmarx", "kics", "iac")
    assert SI.sarif_profile("not-kics-at-all") is None
