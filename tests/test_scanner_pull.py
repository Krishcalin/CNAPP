"""Inbound code-scanner connectors: the SonarQube / Snyk API pull (AccuKnox parity P1.9;
decisions D12, D13, D31). Every request goes through a fake of the connector egress seam:
no socket is opened. Covers the pull itself, the coverage-gated resolution in the service,
tenancy, the API routes, the worker hook and the schema step (v44)."""
import json
import os
import sqlite3
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_scanner_ingest as SI
from hub import cnapp_api
from hub import cnapp_connectors as cc
from hub import cnapp_scanner_pull as SP
from hub import cnapp_worker
from hub.cnapp_api import Principal
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from hub.cnapp_workspace import WorkspaceStore
from store import aws_state, aws_state_dialect

ACCT = "123456789012"
OTHER = "210987654321"
TOKEN = "squ_SUPER-SECRET-TOKEN-999"
SONAR = "https://sonar.example.com"
PROJECT = "acme:web"
ORG = "11111111-2222-4333-8444-555555555555"
SNYK_PROJECT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


# ── the fake scanner behind the seam ─────────────────────────────────────────
class FakeScanner:
    """Stands where ``cnapp_connectors.default_http_post`` stands."""

    def __init__(self):
        self.calls = []
        self.routes = {}

    def __call__(self, url, *, headers, json_body=None, data=None, timeout=8.0,
                 method="POST", max_bytes=None):
        u = urlsplit(url)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        self.calls.append({"method": method, "host": u.netloc, "path": u.path, "q": q,
                           "url": url, "headers": dict(headers or {}), "body": json_body,
                           "max_bytes": max_bytes})
        h = self.routes.get(u.path)
        if h is None:
            return cc.HttpResp(404, "{}")
        status, obj = h(q)
        return cc.HttpResp(status, obj if isinstance(obj, str) else json.dumps(obj))

    def paths(self):
        return [c["path"] for c in self.calls]


def _issue(n, **kw):
    rec = {"key": f"K{n}", "rule": "python:S3649", "message": "SQL injection (CWE-89)",
           "component": f"{PROJECT}:src/f{n}.py", "project": PROJECT, "line": n + 1,
           "severity": "BLOCKER", "status": "OPEN"}
    rec.update(kw)
    return rec


def sonar_fake(issues, *, project=PROJECT, hotspots=None, total=None):
    f = FakeScanner()
    f.issues = list(issues)

    def search(q):
        p, ps = int(q["p"]), int(q["ps"])
        page = f.issues[(p - 1) * ps:p * ps]
        return 200, {"paging": {"pageIndex": p, "pageSize": ps,
                                "total": len(f.issues) if total is None else total},
                     "issues": page, "components": []}

    def hot(q):
        p, ps = int(q["p"]), int(q["ps"])
        rows = hotspots or []
        return 200, {"paging": {"pageIndex": p, "pageSize": ps, "total": len(rows)},
                     "hotspots": rows[(p - 1) * ps:p * ps]}

    f.routes["/api/components/show"] = lambda q: (
        (200, {"component": {"key": project}}) if q.get("component") == project
        else (404, {"errors": [{"msg": "Component key not found"}]}))
    f.routes["/api/issues/search"] = search
    f.routes["/api/hotspots/search"] = hot
    return f


def _sonar_conn(**cfg):
    config = {"base_url": SONAR, "bindings": [{"project": PROJECT, "account": ACCT}]}
    config.update(cfg)
    cc.validate_config("sonarqube", config)
    return cc.Connector("c1", "sonarqube", "Sonar", True, config, secret_ref="ssm://x")


def _snyk_issue(n, **attrs):
    a = {"title": f"Issue {n}", "type": "code", "effective_severity_level": "high",
         "status": "open", "ignored": False,
         "problems": [{"id": "javascript/Sqli", "type": "rule"}]}
    a.update(attrs)
    return {"id": f"00000000-0000-4000-8000-{n:012d}", "type": "issue", "attributes": a}


def snyk_fake(pages, *, project=SNYK_PROJECT, next_host="https://evil.example"):
    """``pages``: {issue type: [page, ...]}; each page a list of records."""
    f = FakeScanner()

    def issues(q):
        rows = pages.get(q["type"], [[]])
        idx = int(q.get("starting_after", "0"))
        body = {"data": rows[idx] if idx < len(rows) else []}
        if idx + 1 < len(rows):
            body["links"] = {"next": f"{next_host}/rest/orgs/{ORG}/issues?"
                                     f"starting_after={idx + 1}&limit=100"}
        return 200, body

    f.routes[f"/rest/orgs/{ORG}/projects/{project}"] = lambda q: (
        200, {"data": {"id": project, "type": "project"}})
    f.routes[f"/rest/orgs/{ORG}/issues"] = issues
    return f


def _snyk_conn(**cfg):
    config = {"org_id": ORG, "bindings": [{"project_id": SNYK_PROJECT, "account": ACCT}]}
    config.update(cfg)
    cc.validate_config("snyk", config)
    return cc.Connector("c2", "snyk", "Snyk", True, config, secret_ref="ssm://x")


def _pull(conn, fake, **kw):
    kw.setdefault("mode", "full")
    return SP.pull_binding(conn, conn.config["bindings"][0], http_post=fake, secret=TOKEN, **kw)


# ── SonarQube: every page, read-only, the token in a header only ─────────────
def test_sonarqube_pull_reads_every_page_and_only_reads():
    fake = sonar_fake([_issue(n) for n in range(1203)])
    res = _pull(_sonar_conn(), fake)
    assert res.complete and not res.failed and res.gap == "" and res.mode == "full"
    assert len(res.issues) == 1203 and res.pages == 3
    assert {c["method"] for c in fake.calls} == {"GET"}
    assert {c["host"] for c in fake.calls} == {"sonar.example.com"}
    assert all(c["body"] is None and c["max_bytes"] == SP.MAX_PAGE_BYTES for c in fake.calls)
    assert all(c["headers"]["Authorization"] == f"Bearer {TOKEN}" for c in fake.calls)
    assert all(TOKEN not in c["url"] for c in fake.calls)
    search = [c["q"] for c in fake.calls if c["path"] == "/api/issues/search"]
    assert [q["p"] for q in search] == ["1", "2", "3"]
    assert all(q["types"] == "VULNERABILITY" and q["componentKeys"] == PROJECT for q in search)


def test_sonarqube_basic_scheme_and_cloud_origin():
    conn = _sonar_conn(auth="basic")
    assert cc.scanner_headers(conn, TOKEN)["Authorization"].startswith("Basic ")
    cloud = cc.Connector("c", "sonarqube", "n", True, {"edition": "cloud", "organization": "acme"})
    assert cc.scanner_base_url(cloud) == "https://sonarcloud.io"


def test_a_project_the_token_cannot_see_is_a_failed_pull_never_an_empty_one():
    """SonarQube answers a search over an unknown or unbrowsable project with 200 and zero
    issues. Read as complete, that would resolve every finding imported so far."""
    fake = sonar_fake([], project="some:other")
    res = _pull(_sonar_conn(), fake)
    assert res.failed and not res.complete and "project check" in res.gap
    assert "/api/issues/search" not in fake.paths()
    # the scanner names a DIFFERENT project in its answer: also refused
    fake = sonar_fake([])
    fake.routes["/api/components/show"] = lambda q: (200, {"component": {"key": "x:y"}})
    assert _pull(_sonar_conn(), fake).failed
    fake.routes["/api/components/show"] = lambda q: (200, [])
    assert _pull(_sonar_conn(), fake).failed


def test_a_200_that_is_not_a_result_page_is_not_a_clean_page():
    for body in ({}, [], {"errors": [{"msg": "nope"}]}, {"issues": None}):
        fake = sonar_fake([])
        fake.routes["/api/issues/search"] = lambda q, b=body: (200, b)
        res = _pull(_sonar_conn(), fake)
        assert not res.complete and "not read as an empty page" in res.gap, body
    fake = sonar_fake([])
    fake.routes["/api/issues/search"] = lambda q: (200, "<html>sign in</html>")
    res = _pull(_sonar_conn(), fake)
    assert not res.complete and "not JSON" in res.gap


def test_sonarqube_window_is_a_stated_partial_never_a_silent_stop():
    fake = sonar_fake([_issue(n) for n in range(10_000)], total=12_345)
    res = _pull(_sonar_conn(), fake)
    assert not res.complete and not res.failed
    assert "at most the first 10000" in res.gap and "read 10000 of 12345" in res.gap
    assert len(res.issues) == 10_000


def test_sonarqube_stopping_short_of_its_own_total_is_partial():
    fake = sonar_fake([_issue(n) for n in range(3)], total=40)
    res = _pull(_sonar_conn(), fake)
    assert not res.complete and "3 of 40" in res.gap


def test_sonarqube_answering_another_page_stops_the_pull():
    fake = sonar_fake([_issue(n) for n in range(600)])
    fake.routes["/api/issues/search"] = lambda q: (200, {
        "paging": {"pageIndex": 1, "total": 600}, "issues": [_issue(1)] * 500})
    res = _pull(_sonar_conn(), fake)
    assert not res.complete and "answered page 1" in res.gap


def test_a_failing_later_page_is_partial_and_a_failing_first_page_is_failed():
    fake = sonar_fake([_issue(n) for n in range(700)])
    real = fake.routes["/api/issues/search"]
    fake.routes["/api/issues/search"] = lambda q: real(q) if q["p"] == "1" else (500, "boom")
    res = _pull(_sonar_conn(), fake)
    assert not res.complete and not res.failed and len(res.issues) == 500
    assert "issues page 2: HTTP 500" in res.gap
    fake.routes["/api/issues/search"] = lambda q: (401, "")
    res = _pull(_sonar_conn(), fake)
    assert res.failed and "refused the credential" in res.gap


def test_hotspots_are_pulled_only_on_opt_in():
    hot = [{"key": "H1", "ruleKey": "java:S2092", "message": "m", "project": PROJECT,
            "component": f"{PROJECT}:A.java", "vulnerabilityProbability": "HIGH",
            "status": "TO_REVIEW"}]
    fake = sonar_fake([_issue(1)], hotspots=hot)
    assert "/api/hotspots/search" not in (_pull(_sonar_conn(), fake), fake.paths())[1]
    fake = sonar_fake([_issue(1)], hotspots=hot)
    res = _pull(_sonar_conn(hotspots=True), fake)
    assert res.complete and [i.kind for i in res.issues] == ["sonarqube.issue",
                                                              "sonarqube.hotspot"]


def test_an_unreadable_record_on_a_page_keeps_the_pull_from_being_complete():
    fake = sonar_fake([_issue(1), {"message": "no key, no rule"}])
    res = _pull(_sonar_conn(), fake)
    assert len(res.issues) == 1 and res.unread_records == 1
    assert not res.complete and "could not be read" in res.gap


def test_notes_are_capped_and_the_count_is_kept():
    fake = sonar_fake([{"message": "x"}] * 300)
    res = _pull(_sonar_conn(), fake)
    assert res.unread_records == 300 and len(res.notes) == SP.MAX_NOTES


def test_no_error_text_carries_the_token():
    fake = sonar_fake([_issue(1)])

    def boom(url, **kw):
        raise RuntimeError(f"connect failed with Authorization: Bearer {TOKEN}")
    res = SP.pull_binding(_sonar_conn(), {"project": PROJECT, "account": ACCT},
                          http_post=boom, secret=TOKEN, mode="full")
    assert res.failed and TOKEN not in res.gap
    fake.routes["/api/issues/search"] = lambda q: (502, f"upstream said {TOKEN}")
    res = _pull(_sonar_conn(), fake)
    assert TOKEN not in res.gap and "HTTP 502" in res.gap


# ── Snyk ─────────────────────────────────────────────────────────────────────
def test_snyk_pull_follows_the_cursor_on_its_own_host_only():
    fake = snyk_fake({"code": [[_snyk_issue(1), _snyk_issue(2)], [_snyk_issue(3)]],
                      "config": [[_snyk_issue(4, type="config")]]})
    res = _pull(_snyk_conn(), fake)
    assert res.complete and [i.issue_key[-1] for i in res.issues] == ["1", "2", "3", "4"]
    assert {c["host"] for c in fake.calls} == {"api.snyk.io"}, \
        "the server's next link named another host; only its cursor may be used"
    assert {c["method"] for c in fake.calls} == {"GET"}
    assert all(c["headers"]["Authorization"] == f"token {TOKEN}" for c in fake.calls)
    q = [c["q"] for c in fake.calls if c["path"].endswith("/issues")]
    assert all(x["scan_item.id"] == SNYK_PROJECT and x["version"] == cc.SNYK_API_VERSION
               for x in q)
    assert "updated_after" not in q[0]


def test_a_snyk_token_is_only_ever_sent_to_snyk():
    conn = cc.Connector("c", "snyk", "n", True, {
        "org_id": ORG, "region": "eu-01", "base_url": "https://evil.example",
        "bindings": [{"project_id": SNYK_PROJECT, "account": ACCT}]})
    assert cc.scanner_base_url(conn) == "https://api.eu.snyk.io"
    with pytest.raises(cc.ConnectorConfigError, match="region"):
        cc.validate_config("snyk", dict(conn.config, region="evil.example"))


def test_snyk_project_outside_the_org_is_a_failed_pull():
    fake = snyk_fake({"code": [[]]}, project="ffffffff-ffff-4fff-8fff-ffffffffffff")
    res = _pull(_snyk_conn(), fake)
    assert res.failed and "project check" in res.gap
    assert not any(p.endswith("/issues") for p in fake.paths())


def test_snyk_a_repeated_cursor_ends_the_pull_partial():
    fake = snyk_fake({})
    fake.routes[f"/rest/orgs/{ORG}/issues"] = lambda q: (200, {
        "data": [_snyk_issue(1)], "links": {"next": "/x?starting_after=same"}})
    res = _pull(_snyk_conn(types=["code"]), fake)
    assert not res.complete and "already given" in res.gap and res.pages == 2


def test_snyk_a_next_link_without_a_cursor_is_partial():
    fake = snyk_fake({})
    fake.routes[f"/rest/orgs/{ORG}/issues"] = lambda q: (200, {
        "data": [_snyk_issue(1)], "links": {"next": "/x?limit=100"}})
    res = _pull(_snyk_conn(types=["code"]), fake)
    assert not res.complete and "no cursor" in res.gap


def test_snyk_page_budget_is_a_stated_partial():
    fake = snyk_fake({})
    fake.routes[f"/rest/orgs/{ORG}/issues"] = lambda q: (200, {
        "data": [], "links": {"next": f"/x?starting_after={int(q.get('starting_after', 0)) + 1}"}})
    res = _pull(_snyk_conn(types=["code"]), fake)
    assert not res.complete and res.pages == SP.MAX_PAGES and "page budget" in res.gap


def test_snyk_delta_asks_for_what_changed_since_the_watermark_less_the_skew():
    fake = snyk_fake({"code": [[_snyk_issue(1)]]})
    res = _pull(_snyk_conn(types=["code"]), fake, mode="delta", since_epoch=1_700_000_000)
    assert res.mode == "delta" and res.complete
    (q,) = [c["q"] for c in fake.calls if c["path"].endswith("/issues")]
    assert q["updated_after"] == "2023-11-14T22:13:20Z"


def test_pull_mode_and_due():
    snyk, sonar = _snyk_conn(), _sonar_conn()
    assert SP.pull_mode(sonar, {"watermark_epoch": 1, "last_full_epoch": 1}, now_epoch=2) == \
        ("full", None), "SonarQube has no updated-since filter: every pull is full"
    assert SP.pull_mode(snyk, None, now_epoch=10) == ("full", None)
    st = {"watermark_epoch": 10_000, "last_full_epoch": 10_000}
    assert SP.pull_mode(snyk, st, now_epoch=10_100) == ("delta", 10_000 - SP.DELTA_SKEW_SECONDS)
    assert SP.pull_mode(snyk, st, now_epoch=10_100, force_full=True) == ("full", None)
    assert SP.pull_mode(snyk, st, now_epoch=10_000 + 24 * 3600) == ("full", None)
    assert SP.pull_mode(snyk, {"watermark_epoch": 5, "last_full_epoch": None},
                        now_epoch=6) == ("full", None)
    assert SP.is_due(snyk, None, now_epoch=1)
    assert not SP.is_due(snyk, {"last_attempt_epoch": 1000}, now_epoch=1000 + 3599)
    assert SP.is_due(snyk, {"last_attempt_epoch": 1000}, now_epoch=1000 + 3600)


# ── configuration: validated before anything is stored ───────────────────────
def test_inbound_config_is_refused_for_what_it_cannot_be():
    bad = [
        ("sonarqube", {"base_url": "http://sonar.example.com",
                       "bindings": [{"project": PROJECT, "account": ACCT}]}, "https"),
        ("sonarqube", {"base_url": SONAR}, "bindings is required"),
        ("sonarqube", {"base_url": SONAR, "bindings": [{"project": PROJECT, "account": "x"}]},
         "12-digit AWS account or a scope uid"),
        ("sonarqube", {"base_url": SONAR, "digest": {"enabled": True},
                       "bindings": [{"project": PROJECT, "account": ACCT}]},
         "does not apply to an inbound connector"),
        ("sonarqube", {"edition": "cloud", "bindings": [{"project": PROJECT, "account": ACCT}]},
         "organization"),
        ("snyk", {"org_id": ORG, "types": ["package_vulnerability"],
                  "bindings": [{"project_id": SNYK_PROJECT, "account": ACCT}]}, "SCA"),
        ("snyk", {"org_id": "not-a-uuid",
                  "bindings": [{"project_id": SNYK_PROJECT, "account": ACCT}]}, "org_id"),
        ("snyk", {"org_id": ORG, "pull_interval_minutes": 1,
                  "bindings": [{"project_id": SNYK_PROJECT, "account": ACCT}]},
         "pull_interval_minutes"),
        ("snyk", {"org_id": ORG, "bindings": [
            {"project_id": SNYK_PROJECT, "account": ACCT, "target_resource": "a\nb"}]},
         "single-line"),
    ]
    for t, cfg, needle in bad:
        with pytest.raises(cc.ConnectorConfigError, match=needle):
            cc.validate_config(t, cfg)
    too_many = [{"project": f"p{i}", "account": ACCT} for i in range(cc.MAX_SCANNER_BINDINGS + 1)]
    with pytest.raises(cc.ConnectorConfigError, match="at most"):
        cc.validate_config("sonarqube", {"base_url": SONAR, "bindings": too_many})


def test_an_inbound_connector_needs_its_token_and_is_in_the_type_list():
    assert set(cc.INBOUND_TYPES) == {"sonarqube", "snyk", "semgrep"}
    assert set(cc.INBOUND_TYPES) <= set(aws_state.CONNECTOR_TYPES)
    assert all(cc.requires_secret(t) for t in cc.INBOUND_TYPES)


# ── an inbound connector delivers nothing ────────────────────────────────────
def test_every_outbound_path_refuses_an_inbound_connector():
    conn = _sonar_conn()
    sent = []

    def http(url, **kw):
        sent.append(url)
        return cc.HttpResp(200, "{}")
    f = cc.EnrichedFinding(
        check_id="S3-01", section="S3", severity="HIGH", status="FAIL", compliance={},
        remediation_cmd="", risk="", impact="", steps=[], affected=["b"], count=1,
        distinct=1, account=ACCT)
    res = cc.dispatch(conn, f, http_post=http, secret_reader=lambda r: TOKEN, now_epoch=1)
    assert not res.ok and "delivers nothing" in res.error and sent == []
    assert cc._digest_opt_in(cc.Connector("c", "snyk", "n", True, {
        "digest": {"enabled": True}}), ACCT) is False
    rule = cc.ConnectorRule(id=1, connector_id="c1", name="all", min_severity="LOW")
    assert cc.match_finding([rule], f, {"c1": conn}) == []
    slack = cc.Connector("c1", "slack", "s", True, {})
    assert cc.match_finding([rule], f, {"c1": slack}), "the rule itself matches"


# ── the service: import, coverage-gated resolution, the ledger ───────────────
class Clock:
    def __init__(self, t=100_000):
        self.t = t

    def __call__(self):
        return self.t


def _svc(fake, *, multitenant=False, clock=None):
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be) if multitenant else None
    for a in (ACCT, OTHER):
        reg.upsert_account(a, now_epoch=1, role_arn="r", external_id_ref="ssm://x")
        reg.set_onboarding_status(a, "active", 1)
    if multitenant:
        ws.create_workspace("ws-a", name="Acme", now_epoch=1)
        ws.create_workspace("ws-b", name="Beta", now_epoch=1)
        reg.bind_account(ACCT, "ws-a", now_epoch=1)
        reg.bind_account(OTHER, "ws-b", now_epoch=1)
    secrets = {}

    def writer(cid, val):
        secrets[f"secretsmanager://ow/{cid}"] = val
        return f"secretsmanager://ow/{cid}"
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=writer, secret_reader=lambda r: secrets[r],
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws, http_post=fake, clock=clock or Clock())
    svc._secrets = secrets
    return svc


def _sonar_connector(svc, *, workspace_id=None, account=ACCT, enable=True, **cfg):
    config = {"base_url": SONAR, "bindings": [{"project": PROJECT, "account": account}]}
    config.update(cfg)
    c = svc.create_connector(type="sonarqube", name=f"sonar-{account}", config=config,
                             secret=TOKEN, workspace_id=workspace_id)
    if enable:
        svc.set_connector_enabled(c["connector_id"], True)
    return c["connector_id"]


def _rows(svc, account=ACCT):
    return {r["vendor"].get("issue_key"): r for r in svc.state.account_sast_rows(account)}


def test_a_complete_pull_imports_with_the_vendor_status_and_provenance():
    fake = sonar_fake([_issue(1), _issue(2, status="RESOLVED", resolution="FALSE-POSITIVE"),
                       _issue(3, severity="CRITICAL")])
    svc = _svc(fake)
    cid = _sonar_connector(svc)
    out = svc.pull_scanner_connectors()
    assert (out["bindings"], out["complete"], out["imported"], out["resolved"]) == (1, 1, 3, 0)
    rows = _rows(svc)
    assert rows["K1"]["status"] == "open" and not rows["K1"]["suppressed"]
    assert rows["K2"]["status"] == "false_positive" and rows["K2"]["suppressed"]
    assert rows["K3"]["severity"] == "HIGH"
    v = rows["K3"]["vendor"]
    assert v["vendor"] == "sonarqube" and v["vendor_severity"] == "CRITICAL"
    assert "lowered by name" in v["severity_basis"] and v["connector_id"] == cid
    assert rows["K1"]["sources"] == ["pull:sonarqube"] and rows["K1"]["rule_id"] == "python:S3649"
    # a not-open issue is not an open code finding anywhere downstream
    assert {r["vendor"]["issue_key"] for r in
            svc.state.list_sast_findings(ACCT, include_suppressed=False)} == {"K1", "K3"}
    (led,) = svc.connector_pulls(cid)
    assert led["last_status"] == "complete" and led["last_mode"] == "full"
    assert led["watermark_epoch"] == led["last_full_epoch"] == 100_000
    assert led["counts"] == {"open": 2, "false_positive": 1} and led["gap"] is None
    assert TOKEN not in json.dumps(out) and TOKEN not in json.dumps(svc.connector_pulls(cid))


def test_only_a_complete_full_pull_resolves_and_a_reappearance_reopens_the_row():
    fake = sonar_fake([_issue(1), _issue(2)])
    clock = Clock()
    svc = _svc(fake, clock=clock)
    _sonar_connector(svc)
    svc.pull_scanner_connectors()
    fake.issues = [_issue(1)]                              # K2 is fixed and gone
    clock.t += 7200
    out = svc.pull_scanner_connectors()
    assert out["resolved"] == 1
    rows = _rows(svc)
    assert rows["K2"]["status"] == "resolved" and rows["K2"]["suppressed"]
    assert "no longer reported by sonarqube" in rows["K2"]["vendor"]["vendor_status"]
    assert rows["K1"]["status"] == "open"
    fake.issues = [_issue(1), _issue(2)]                   # it comes back
    clock.t += 7200
    assert svc.pull_scanner_connectors()["resolved"] == 0
    rows = _rows(svc)
    assert len(rows) == 2 and rows["K2"]["status"] == "open" and not rows["K2"]["suppressed"]


def test_a_partial_pull_resolves_nothing_and_does_not_move_the_watermark():
    fake = sonar_fake([_issue(n) for n in range(700)])
    clock = Clock()
    svc = _svc(fake, clock=clock)
    cid = _sonar_connector(svc)
    svc.pull_scanner_connectors()
    real = fake.routes["/api/issues/search"]
    fake.issues = fake.issues[:600]
    fake.routes["/api/issues/search"] = lambda q: real(q) if q["p"] == "1" else (503, "")
    clock.t += 7200
    out = svc.pull_scanner_connectors()
    assert (out["partial"], out["resolved"], out["complete"]) == (1, 0, 0)
    assert all(r["status"] == "open" for r in _rows(svc).values()) and len(_rows(svc)) == 700
    (led,) = svc.connector_pulls(cid)
    assert led["last_status"] == "partial" and "page 2" in led["gap"]
    assert led["watermark_epoch"] == 100_000 and led["last_attempt_epoch"] == 107_200


def test_a_lost_permission_never_resolves_the_estate():
    """The regression for the false clean: the token loses Browse (or the key is renamed),
    SonarQube answers the search with zero issues, and a complete empty pull would have
    marked every imported finding resolved."""
    fake = sonar_fake([_issue(1), _issue(2)])
    clock = Clock()
    svc = _svc(fake, clock=clock)
    cid = _sonar_connector(svc)
    svc.pull_scanner_connectors()
    fake.issues = []
    fake.routes["/api/components/show"] = lambda q: (403, {"errors": [{"msg": "denied"}]})
    clock.t += 7200
    out = svc.pull_scanner_connectors()
    assert (out["failed"], out["resolved"], out["imported"]) == (1, 0, 0)
    assert all(r["status"] == "open" for r in _rows(svc).values())
    (led,) = svc.connector_pulls(cid)
    assert led["last_status"] == "failed" and "refused the credential" in led["gap"]
    assert led["watermark_epoch"] == 100_000


def test_one_binding_never_resolves_another_bindings_rows():
    fake = sonar_fake([_issue(1)])
    fake.routes["/api/components/show"] = lambda q: (200, {"component": {"key": q["component"]}})
    clock = Clock()
    svc = _svc(fake, clock=clock)
    _sonar_connector(svc, bindings=[{"project": PROJECT, "account": ACCT},
                                    {"project": "acme:api", "account": ACCT}])
    svc.pull_scanner_connectors()
    rows = svc.state.account_sast_rows(ACCT)
    assert len(rows) == 2, "the same vendor key in two projects is two rows"
    assert {r["vendor"]["project"] for r in rows} == {PROJECT, "acme:api"}
    real = fake.routes["/api/issues/search"]
    fake.routes["/api/issues/search"] = lambda q: (
        (200, {"paging": {"pageIndex": 1, "total": 0}, "issues": []})
        if q["componentKeys"] == "acme:api" else real(q))
    clock.t += 7200
    assert svc.pull_scanner_connectors()["resolved"] == 1
    by_project = {r["vendor"]["project"]: r["status"] for r in svc.state.account_sast_rows(ACCT)}
    assert by_project == {PROJECT: "open", "acme:api": "resolved"}


def test_the_interval_gates_the_worker_and_force_overrides_it():
    fake = sonar_fake([_issue(1)])
    clock = Clock()
    svc = _svc(fake, clock=clock)
    cid = _sonar_connector(svc)
    assert cnapp_worker.pull_code_scanners(svc)["bindings"] == 1
    n = len(fake.calls)
    again = cnapp_worker.pull_code_scanners(svc)
    assert again["bindings"] == 0 and again["not_due"] == 1 and len(fake.calls) == n
    assert svc.pull_scanner_connectors(connector_id=cid, force=True)["bindings"] == 1
    clock.t += 3600
    assert cnapp_worker.pull_code_scanners(svc)["bindings"] == 1


def test_the_worker_hook_is_fail_open_and_absent_without_a_store():
    class Broken:
        connectors = state = object()

        def pull_scanner_connectors(self):
            raise RuntimeError("boom")
    logged = []
    assert "RuntimeError" in cnapp_worker.pull_code_scanners(Broken(), log=logged.append)["error"]
    assert logged

    class Bare:
        connectors = None
        state = None
    assert cnapp_worker.pull_code_scanners(Bare()) is None


def test_a_disabled_connector_is_never_pulled():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake)
    cid = _sonar_connector(svc, enable=False)
    assert svc.pull_scanner_connectors()["connectors"] == 0 and fake.calls == []
    with pytest.raises(ValueError, match="enable the connector"):
        svc.pull_scanner_connectors(connector_id=cid, force=True)
    assert fake.calls == []


def test_an_unreadable_secret_is_a_failed_pull_that_names_no_secret():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake)
    cid = _sonar_connector(svc)
    svc._secrets.clear()
    out = svc.pull_scanner_connectors()
    assert out["failed"] == 1 and fake.calls == []
    assert "secret unavailable" in svc.connector_pulls(cid)[0]["gap"]


def test_the_secret_is_stored_as_a_reference_only_and_required():
    fake = sonar_fake([])
    svc = _svc(fake)
    cid = _sonar_connector(svc)
    stored = svc.connectors.get_connector(cid)
    assert stored.secret_ref.startswith("secretsmanager://") and TOKEN not in json.dumps(
        stored.config)
    assert "secret_ref" not in svc.get_connector(cid) and svc.get_connector(cid)[
        "secret_configured"] is True
    with pytest.raises(ValueError, match="needs its secret"):
        svc.create_connector(type="snyk", name="s", config={
            "org_id": ORG, "bindings": [{"project_id": SNYK_PROJECT, "account": ACCT}]})


def test_a_delivery_rule_cannot_be_attached_and_delete_clears_the_ledger():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake)
    cid = _sonar_connector(svc)
    with pytest.raises(ValueError, match="delivers nothing"):
        svc.create_rule(cid, {"name": "r", "min_severity": "LOW"})
    svc.pull_scanner_connectors()
    assert svc.connector_pulls(cid)
    svc.delete_connector(cid)
    assert svc.connectors.list_pulls(cid) == []


def test_a_cross_account_target_resource_imports_nothing():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake)
    cid = _sonar_connector(svc, bindings=[{
        "project": PROJECT, "account": ACCT,
        "target_resource": f"arn:aws:lambda:us-east-1:{OTHER}:function:api"}])
    out = svc.pull_scanner_connectors()
    assert out["failed"] == 1 and out["imported"] == 0
    assert svc.state.account_sast_rows(ACCT) == [] and svc.state.account_sast_rows(OTHER) == []
    assert "nothing imported" in svc.connector_pulls(cid)[0]["gap"]


def test_snyk_delta_then_full_through_the_service():
    pages = {"code": [[_snyk_issue(1), _snyk_issue(2)]], "config": [[]]}
    fake = snyk_fake(pages)
    clock = Clock()
    svc = _svc(fake, clock=clock)
    c = svc.create_connector(type="snyk", name="snyk", secret=TOKEN, config={
        "org_id": ORG, "bindings": [{"project_id": SNYK_PROJECT, "account": ACCT}]})
    cid = c["connector_id"]
    svc.set_connector_enabled(cid, True)
    assert svc.pull_scanner_connectors()["results"][0]["mode"] == "full"
    # a delta that returns nothing resolves nothing: absence from a delta is not absence
    pages["code"] = [[]]
    clock.t += 3600
    out = svc.pull_scanner_connectors()
    assert out["results"][0]["mode"] == "delta" and out["resolved"] == 0
    assert all(r["status"] == "open" for r in svc.state.account_sast_rows(ACCT))
    sent = [c["q"] for c in fake.calls if c["path"].endswith("/issues")][-1]
    assert sent["updated_after"] == "1970-01-02T03:41:40Z"       # 100000 - 300
    # the delta reports the issue as resolved by Snyk itself
    pages["code"] = [[_snyk_issue(2, status="resolved")]]
    clock.t += 3600
    svc.pull_scanner_connectors()
    by = {r["vendor"]["issue_key"][-1]: r["status"] for r in svc.state.account_sast_rows(ACCT)}
    assert by == {"1": "open", "2": "resolved"}
    # the daily full re-sync resolves what Snyk no longer reports at all
    pages["code"] = [[]]
    out = svc.pull_scanner_connectors(connector_id=cid, force=True, full=True)
    assert out["results"][0]["mode"] == "full" and out["resolved"] == 1
    assert {r["status"] for r in svc.state.account_sast_rows(ACCT)} == {"resolved"}


# ── tenancy ──────────────────────────────────────────────────────────────────
def test_a_binding_must_name_an_account_of_the_connectors_workspace():
    svc = _svc(sonar_fake([]), multitenant=True)
    with pytest.raises(ValueError, match="not an active account or scope"):
        _sonar_connector(svc, workspace_id="ws-a", account=OTHER)
    assert svc.connectors.list_connectors() == [], "refused before anything was stored"
    assert svc._secrets == {}, "and before the token was written to the secret store"
    cid = _sonar_connector(svc, workspace_id="ws-a", account=ACCT)
    with pytest.raises(ValueError, match="not an active account or scope"):
        svc.update_connector(cid, config={
            "base_url": SONAR, "bindings": [{"project": PROJECT, "account": OTHER}]})


def test_an_account_that_left_the_workspace_stops_receiving_findings():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake, multitenant=True)
    cid = _sonar_connector(svc, workspace_id="ws-a", account=ACCT)
    # an account cannot be re-bound through the store (the isolation invariant), so the
    # binding row is moved directly: the pull must re-check and not trust the save-time check
    svc.registry._be.execute("UPDATE workspace_accounts SET workspace_id='ws-b' "
                             "WHERE account_id=?", (ACCT,))
    assert svc.workspaces.workspace_of_account(ACCT) == "ws-b"
    out = svc.pull_scanner_connectors()
    assert out["failed"] == 1 and out["imported"] == 0 and fake.calls == []
    assert svc.state.account_sast_rows(ACCT) == []
    assert "not an active account" in svc.connector_pulls(cid)[0]["gap"]


def test_an_inactive_account_receives_nothing():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake, multitenant=True)
    _sonar_connector(svc, workspace_id="ws-a", account=ACCT)
    svc.registry.set_onboarding_status(ACCT, "denied", 2)
    assert svc.pull_scanner_connectors()["failed"] == 1 and fake.calls == []


# ── the API ──────────────────────────────────────────────────────────────────
needs_fastapi = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")


def _client(svc, principal=None, role="admin"):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    if principal is not None:
        return TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))
    return TestClient(cnapp_api.create_app(svc, current_role=lambda: role))


@needs_fastapi
def test_api_create_pull_and_ledger_never_show_the_token():
    fake = sonar_fake([_issue(1), _issue(2)])
    svc = _svc(fake)
    c = _client(svc)
    r = c.post("/connectors", json={"type": "sonarqube", "name": "Sonar", "secret": TOKEN,
                                    "config": {"base_url": SONAR, "bindings": [
                                        {"project": PROJECT, "account": ACCT}]}})
    assert r.status_code == 201, r.text
    cid = r.json()["connector_id"]
    assert r.json()["enabled"] is False
    assert c.post(f"/connectors/{cid}/pull").status_code == 400, "disabled: nothing is pulled"
    assert fake.calls == []
    assert c.post(f"/connectors/{cid}/enable", json={"enabled": True}).status_code == 200
    r = c.post(f"/connectors/{cid}/pull", json={"full": True})
    assert r.status_code == 200 and r.json()["imported"] == 2
    led = c.get(f"/connectors/{cid}/pulls")
    assert led.status_code == 200 and led.json()[0]["last_status"] == "complete"
    for resp in (r, led, c.get("/connectors"), c.get(f"/connectors/{cid}")):
        assert TOKEN not in resp.text
    assert c.post(f"/connectors/{cid}/rules", json={"spec": {"name": "r"}}).status_code == 400


@needs_fastapi
def test_api_refuses_bad_config_and_pulling_an_outbound_connector():
    svc = _svc(sonar_fake([]))
    c = _client(svc)
    r = c.post("/connectors", json={"type": "snyk", "name": "S", "secret": TOKEN,
                                    "config": {"org_id": ORG, "types": ["license"], "bindings": [
                                        {"project_id": SNYK_PROJECT, "account": ACCT}]}})
    assert r.status_code in (400, 422) and svc._secrets == {}
    slack = c.post("/connectors", json={"type": "slack", "name": "Sl", "config": {},
                                        "secret": "xoxb-12345678"}).json()["connector_id"]
    assert c.post(f"/connectors/{slack}/pull").status_code == 400
    assert c.post("/connectors/conn-nope/pull").status_code == 404


@needs_fastapi
def test_api_pull_needs_admin():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake)
    cid = _sonar_connector(svc)
    for role in ("viewer", "ingest", "auditor"):
        assert _client(svc, role=role).post(f"/connectors/{cid}/pull").status_code == 403, role
    assert fake.calls == []
    assert _client(svc, role="viewer").get(f"/connectors/{cid}/pulls").status_code == 200


@needs_fastapi
def test_api_another_tenant_can_neither_pull_nor_read_the_ledger():
    fake = sonar_fake([_issue(1)])
    svc = _svc(fake, multitenant=True)
    cid = _sonar_connector(svc, workspace_id="ws-a", account=ACCT)
    svc.pull_scanner_connectors()
    n = len(fake.calls)
    b = _client(svc, Principal(subject="b@x", memberships={"ws-b": "admin"}))
    hb = {"X-Workspace-Id": "ws-b"}
    assert b.post(f"/connectors/{cid}/pull", headers=hb).status_code == 404
    assert b.get(f"/connectors/{cid}/pulls", headers=hb).status_code == 404
    assert len(fake.calls) == n
    a = _client(svc, Principal(subject="a@x", memberships={"ws-a": "admin"}))
    ha = {"X-Workspace-Id": "ws-a"}
    assert a.get(f"/connectors/{cid}/pulls", headers=ha).json()[0]["account"] == ACCT
    r = a.post("/connectors", headers=ha, json={
        "type": "sonarqube", "name": "steal", "secret": TOKEN,
        "config": {"base_url": SONAR, "bindings": [{"project": PROJECT, "account": OTHER}]}})
    assert r.status_code in (400, 404, 422)
    assert svc.state.account_sast_rows(OTHER) == []


# ── the seam: the byte cap ───────────────────────────────────────────────────
class _Resp:
    status = 200

    def __init__(self, body):
        self._b = body

    def read(self, n=-1):
        return self._b if n is None or n < 0 else self._b[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_the_seam_refuses_a_response_past_the_byte_cap(monkeypatch):
    import urllib.request

    class Opener:
        def __init__(self, body):
            self.body = body

        def open(self, req, timeout=None):
            return _Resp(self.body)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener(b"x" * 101))
    monkeypatch.setattr(cc, "_is_blocked_host", lambda h: False)
    with pytest.raises(ValueError, match="larger than 100 bytes"):
        cc.default_http_post("https://sonar.example.com/api", headers={}, method="GET",
                             max_bytes=100)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener(b"x" * 100))
    assert cc.default_http_post("https://sonar.example.com/api", headers={}, method="GET",
                                max_bytes=100).text == "x" * 100


def test_the_seam_still_refuses_plaintext_and_metadata_addresses():
    for url in ("http://sonar.example.com/api/issues/search",
                "https://169.254.169.254/api/issues/search"):
        with pytest.raises(Exception):
            cc.default_http_post(url, headers={}, method="GET", max_bytes=10)


# ── egress and decisions ─────────────────────────────────────────────────────
def test_the_pull_module_opens_no_socket_of_its_own():
    import ast
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    banned = {"socket", "ssl", "http", "http.client", "urllib.request", "requests", "httpx",
              "urllib3", "aiohttp", "boto3", "botocore"}
    for rel in ("hub/cnapp_scanner_pull.py", "engine/cnapp_scanner_ingest.py"):
        tree = ast.parse(open(os.path.join(here, rel), encoding="utf-8").read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                mods.add(n.module or "")
        assert not mods & banned, (rel, mods & banned)
    src = open(os.path.join(here, "engine/cnapp_scanner_ingest.py"), encoding="utf-8").read()
    for host in list(cc.SNYK_API_HOSTS.values()) + ["sonarcloud.io"]:
        assert host not in src, "D13: the vendor-neutral record names no host"


def test_network_md_and_the_decision_name_every_scanner_host():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    net = open(os.path.join(here, "NETWORK.md"), encoding="utf-8").read()
    for host in list(cc.SNYK_API_HOSTS.values()) + [urlsplit(cc.SONARCLOUD_URL).hostname]:
        assert f"`{host}`" in net, host
    assert "cnapp_scanner_pull" in net
    dec = open(os.path.join(here, "docs", "DECISIONS.md"), encoding="utf-8").read()
    assert "## D31 " in dec and "cnapp_scanner_pull" in dec


# ── schema v44 ───────────────────────────────────────────────────────────────
def test_schema_step_is_v44_and_both_dialects_carry_it():
    assert aws_state.SCHEMA_VERSION >= 44
    pg = "\n".join(aws_state_dialect.POSTGRES_DDL)
    assert "CREATE TABLE IF NOT EXISTS scanner_pulls" in pg
    assert pg.index("CREATE TABLE IF NOT EXISTS connectors(") < pg.index("scanner_pulls(")
    alters = "\n".join(aws_state_dialect.POSTGRES_ALTERS)
    for col in ("status", "vendor_json"):
        assert f"ALTER TABLE sast_findings ADD COLUMN IF NOT EXISTS {col} TEXT" in alters
    for t in cc.INBOUND_TYPES:
        assert f"'{t}'" in pg, "the Postgres CHECK on connectors.type admits the inbound types"


def test_an_older_sqlite_database_gains_the_columns_and_the_ledger(tmp_path):
    path = str(tmp_path / "old.db")
    AccountRegistry.open(path)._be.raw.close()
    raw = sqlite3.connect(path)
    raw.execute("DROP TABLE scanner_pulls")
    raw.execute("ALTER TABLE sast_findings DROP COLUMN status")
    raw.execute("ALTER TABLE sast_findings DROP COLUMN vendor_json")
    raw.execute("INSERT INTO sast_findings(account,node_id,weakness_id,rule_id,source_tool,suppressed,"
                "first_ingested_epoch,last_seen_epoch) VALUES('a','n','w','r','t',1,1,1)")
    raw.commit()
    assert aws_state_dialect.sqlite_missing_sast_v44_columns(raw) == list(
        aws_state_dialect.SAST_V44_COLUMNS)
    assert aws_state_dialect.sqlite_needs_scanner_pulls(raw)
    raw.close()
    reg = AccountRegistry.open(path)
    assert aws_state_dialect.sqlite_missing_sast_v44_columns(reg._be.raw) == []
    assert not aws_state_dialect.sqlite_needs_scanner_pulls(reg._be.raw)
    (row,) = aws_state.StateStore(reg._be).account_sast_rows("a")
    assert row["status"] == "suppressed" and row["vendor"] == {}
