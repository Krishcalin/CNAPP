"""AccuKnox parity P0.1 — ServiceNow, Freshservice, ConnectWise, GitHub Issues, Microsoft
Teams and email, plus Jira custom-field mapping and configuration validation.

WHAT THESE TESTS ARE FOR
------------------------
Each vendor fails in its own quiet way, and the tests that matter most pin those:

* ServiceNow can answer 200 with an HTML login page (an expired instance, an SSO
  redirect): success needs a ``result.sys_id``, never just the status.
* Freshservice renders the description as HTML, so a resource name is escaped.
* ConnectWise refuses a request without its ``clientId`` header and authenticates
  ``company+publicKey:privateKey``.
* GitHub turns ``@name`` into a notification: customer data goes inside a code fence.
* Teams' retired connector reported failures inside a 200; only an empty body, ``1`` or
  a 202 is success.
* Email: no plaintext SMTP, a header cannot be injected through a finding, and the
  message is deterministic so a retry sends the same bytes.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_connectors as C  # noqa: E402
from store import aws_state, aws_state_dialect  # noqa: E402

NOW = 1_700_000_000


def finding(**kw):
    base = dict(check_id="S3-01", section="S3", severity="CRITICAL", status="FAIL",
                compliance={"CIS": "2.1.5"}, remediation_cmd="aws s3api put-public-access-block",
                risk="The bucket is public. Anyone can list it.", impact="Data exposure.",
                steps=["Enable Block Public Access", "Re-scan"],
                affected=["arn:aws:s3:::a", "arn:aws:s3:::b"], count=2, distinct=2,
                account="111111111111", on_attack_path=True)
    base.update(kw)
    return C.EnrichedFinding(**base)


CONFIGS = {
    "servicenow": {"instance_url": "https://acme.service-now.com", "username": "ow"},
    "freshservice": {"base_url": "https://acme.freshservice.com",
                     "requester_email": "secops@acme.example"},
    "connectwise": {"site_url": "https://api-na.myconnectwise.net", "company_id": "acme",
                    "public_key": "pub", "board": "Security", "company_identifier": "Acme",
                    "client_id": "6f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"},
    "github": {"repo": "acme/infra"},
    "teams": {},
    "email": {"smtp_host": "smtp.acme.example", "from_addr": "overwatch@acme.example",
              "to": ["secops@acme.example"]},
}


def conn(t, enabled=True, **cfg):
    base = dict(CONFIGS.get(t, {}))
    base.update(cfg)
    return C.Connector(connector_id="c1", type=t, name=t, enabled=enabled, config=base,
                       secret_ref="ssm://k")


class FakeHttp:
    """Records every call; answers from a list (the last answer repeats)."""

    def __init__(self, *responses):
        self.calls = []
        self.responses = list(responses) or [C.HttpResp(200, "")]

    def __call__(self, url, *, headers, json_body=None, data=None, timeout=8.0,
                 method="POST"):
        self.calls.append({"url": url, "headers": dict(headers), "json": json_body,
                           "data": data, "method": method})
        r = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        return r


# ── the type list is one list ────────────────────────────────────────────────

def test_every_new_type_is_known_to_the_engine_and_both_checks():
    for t in ("servicenow", "freshservice", "connectwise", "github", "teams", "email",
              "syslog", "qradar", "sentinel", "sumologic", "elastic"):
        assert t in C._CONNECTOR_TYPES
        assert t in C.RENDERERS
        assert f"'{t}'" in aws_state._DDL
        assert f"'{t}'" in " ".join(aws_state_dialect.POSTGRES_ALTERS)
    assert C._CONNECTOR_TYPES is aws_state.CONNECTOR_TYPES


def test_an_old_database_that_already_had_sdp_still_widens(tmp_path):
    """The probe used to look for 'sdp' alone: a database that had ServiceDesk Plus
    would never have admitted any later type, and the symptom is a connector that
    cannot be created at all."""
    from store import cnapp_backend
    db = str(tmp_path / "old.db")
    raw = sqlite3.connect(db)
    raw.executescript(aws_state._DDL.replace(
        aws_state.connector_type_check(),
        "CHECK(type IN ('jira','slack','pagerduty','splunk','webhook','sdp'))"))
    raw.execute("INSERT INTO connectors(connector_id,type,name,enabled,config_json,"
                "created_at,updated_at) VALUES('c0','sdp','old',0,'{}',1,1)")
    raw.execute("INSERT INTO connector_rules(connector_id,name,created_at,updated_at) "
                "VALUES('c0','keep me',1,1)")
    raw.execute("DROP TABLE ticket_status")
    raw.execute(f"PRAGMA user_version={aws_state.SCHEMA_VERSION}")
    raw.commit()
    raw.close()
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    store = C.ConnectorStore(be)
    store.upsert_connector("c1", now_epoch=NOW, type="servicenow", name="SN")
    assert store.get_connector("c1").type == "servicenow"
    assert [r.name for r in store.list_rules("c0")] == ["keep me"], "rebuild lost a rule"
    assert be.query_one("SELECT name FROM sqlite_master WHERE name='ticket_status'")


# ── validation: fails when the operator saves, not at 3am ────────────────────

@pytest.mark.parametrize("t,needle", [
    ("servicenow", "instance_url is required"),
    ("freshservice", "requester_email is required"),
    ("connectwise", "client_id is required"),
    ("github", "repo is required"),
    ("email", "smtp_host is required"),
])
def test_an_empty_config_names_what_is_missing(t, needle):
    with pytest.raises(C.ConnectorConfigError) as e:
        C.validate_config(t, {})
    assert needle in str(e.value)


@pytest.mark.parametrize("t", ["jira", "slack", "pagerduty", "splunk", "webhook", "sdp", "teams"])
def test_types_that_always_saved_with_an_empty_config_still_do(t):
    C.validate_config(t, {})


def test_every_new_type_accepts_its_documented_config():
    for t, cfg in CONFIGS.items():
        C.validate_config(t, cfg)


@pytest.mark.parametrize("url", ["http://acme.service-now.com", "https://u:p@acme.example",
                                 "https://acme.example/?x=1", "ftp://acme.example"])
def test_plaintext_or_credential_bearing_urls_are_refused(url):
    with pytest.raises(C.ConnectorConfigError):
        C.validate_config("servicenow", {"instance_url": url, "username": "u"})


def test_plaintext_smtp_is_refused():
    with pytest.raises(C.ConnectorConfigError, match="plaintext SMTP"):
        C.validate_config("email", {**CONFIGS["email"], "security": "none"})


def test_servicenow_table_and_auth_are_checked():
    with pytest.raises(C.ConnectorConfigError, match="table"):
        C.validate_config("servicenow", {**CONFIGS["servicenow"], "table": "incident;drop"})
    with pytest.raises(C.ConnectorConfigError, match="auth"):
        C.validate_config("servicenow", {**CONFIGS["servicenow"], "auth": "ntlm"})
    C.validate_config("servicenow", {"instance_url": "https://a.service-now.com", "auth": "oauth"})


def test_status_sync_is_for_ticketing_connectors_only():
    with pytest.raises(C.ConnectorConfigError, match="status_sync"):
        C.validate_config("slack", {"status_sync": True})
    C.validate_config("github", {**CONFIGS["github"], "status_sync": True})


def test_field_map_cannot_overwrite_what_overwatch_writes():
    with pytest.raises(C.ConnectorConfigError, match="summary"):
        C.validate_config("jira", {"field_map": {"summary": "x"}})
    with pytest.raises(C.ConnectorConfigError, match="correlation_id"):
        C.validate_config("servicenow", {**CONFIGS["servicenow"],
                                         "field_map": {"correlation_id": "x"}})
    with pytest.raises(C.ConnectorConfigError, match="by_severity"):
        C.validate_config("jira", {"field_map": {"customfield_1": {"by_severity": {"SEV1": 1}}}})
    C.validate_config("jira", {"field_map": {"customfield_10020": {"by_severity": {
        "CRITICAL": {"value": "Sev1"}}}, "customfield_10021": "${account}"}})


def test_the_service_validates_before_writing_the_secret():
    """A config that cannot work must not leave an orphaned credential behind."""
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    writes = []
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b",
                          secret_writer=lambda k, v: writes.append(k) or "ssm://x",
                          secret_reader=lambda r: "x", connectors=C.ConnectorStore(reg._be),
                          clock=lambda: NOW)
    with pytest.raises(ValueError):
        svc.create_connector(type="servicenow", name="SN", config={}, secret="password123")
    assert writes == []
    out = svc.create_connector(type="servicenow", name="SN", config=CONFIGS["servicenow"],
                               secret="password123")
    assert writes and out["type"] == "servicenow"
    assert [r["srs"] for r in out["baseline_rules"]], "a ticketing type gets the AR-002 rules"
    with pytest.raises(ValueError):
        svc.update_connector(out["connector_id"], config={"instance_url": "http://x"})
    # a type whose secret is its endpoint or only credential cannot be saved without it
    with pytest.raises(ValueError, match="needs its secret"):
        svc.create_connector(type="teams", name="T", config={})
    assert svc.create_connector(type="email", name="E", config=CONFIGS["email"])["type"] == "email"
    assert svc.create_connector(type="slack", name="S", config={})["type"] == "slack", \
        "the original types keep their latitude"


# ── Jira custom fields ───────────────────────────────────────────────────────

def test_jira_field_map_templates_by_severity_and_literals():
    c = conn("jira", site="https://acme.atlassian.net", field_map={
        "customfield_10020": {"by_severity": {"CRITICAL": {"value": "Sev1"}}},
        "customfield_10021": "${account}/${check_id}",
        "customfield_10022": {"value": "Cloud"},
        "summary": "ignored: protected",
    })
    fields = C.render_jira(c, finding())["fields"]
    assert fields["customfield_10020"] == {"value": "Sev1"}
    assert fields["customfield_10021"] == "111111111111/S3-01"
    assert fields["customfield_10022"] == {"value": "Cloud"}
    assert fields["summary"].startswith("[MonitorCloud]")
    low = C.render_jira(c, finding(severity="LOW"))["fields"]
    assert "customfield_10020" not in low, "an unnamed severity omits the field"


def test_jira_without_a_field_map_is_unchanged():
    c = conn("jira", site="https://acme.atlassian.net")
    assert set(C.render_jira(c, finding())["fields"]) == {
        "project", "issuetype", "summary", "description", "labels", "priority"}


# ── ServiceNow ───────────────────────────────────────────────────────────────

def test_servicenow_record_maps_severity_and_carries_the_identity():
    b = C.render_servicenow(conn("servicenow", assignment_group="SecOps"), finding())
    assert (b["impact"], b["urgency"]) == ("1", "1")
    assert b["correlation_id"] == "overwatch:111111111111:S3-01"
    assert b["assignment_group"] == "SecOps"
    assert len(b["short_description"]) <= 160 and "\n" not in b["short_description"]
    low = C.render_servicenow(conn("servicenow"), finding(severity="LOW"))
    assert (low["impact"], low["urgency"]) == ("2", "3")


def test_servicenow_description_is_capped_and_says_so():
    f = finding(steps=["x" * 900] * 20)
    d = C.render_servicenow(conn("servicenow"), f)["description"]
    assert len(d) <= 4000 and d.endswith("the full finding is in MonitorCloud)")


def test_servicenow_request_basic_and_oauth():
    c = conn("servicenow", table="sn_si_incident")
    req = C.request_for(c, C.render_servicenow(c, finding()), "pw")
    assert req.url == "https://acme.service-now.com/api/now/table/sn_si_incident"
    assert req.headers["Authorization"].startswith("Basic ")
    o = conn("servicenow", auth="oauth")
    assert C.request_for(o, {}, "tok").headers["Authorization"] == "Bearer tok"
    assert "pw" not in json.dumps(req.json_body)


def test_servicenow_200_without_a_record_is_not_success():
    """An instance behind SSO answers 200 with its login page."""
    c = conn("servicenow")
    assert not C.interpret_response(c, C.HttpResp(200, "<html>Log in</html>")).ok
    ok = C.interpret_response(c, C.HttpResp(201, json.dumps(
        {"result": {"sys_id": "abc123", "number": "INC0010001"}})))
    assert ok.ok and ok.external_ref == "abc123" and ok.detail.startswith("INC0010001 ")
    assert "nav_to.do?uri=incident.do%3Fsys_id%3Dabc123" in ok.detail
    bad = C.interpret_response(c, C.HttpResp(400, json.dumps(
        {"error": {"message": "Invalid table", "detail": "x"}, "status": "failure"})))
    assert not bad.ok and "Invalid table" in bad.error


# ── Freshservice ─────────────────────────────────────────────────────────────

def test_freshservice_escapes_customer_data_in_its_html_description():
    f = finding(affected=["<img src=x onerror=alert(1)>"], distinct=1)
    b = C.render_freshservice(conn("freshservice"), f)
    assert "<img" not in b["description"] and "&lt;img" in b["description"]
    assert b["email"] == "secops@acme.example" and b["status"] == 2 and b["priority"] == 4


def test_freshservice_auth_is_the_key_as_user_and_custom_fields_map():
    c = conn("freshservice", group_id=7, field_map={"cf_source": "MonitorCloud ${severity}"})
    b = C.render_freshservice(c, finding())
    assert b["group_id"] == 7 and b["custom_fields"] == {"cf_source": "MonitorCloud CRITICAL"}
    req = C.request_for(c, b, "apikey123")
    import base64
    assert base64.b64decode(req.headers["Authorization"].split()[1]) == b"apikey123:X"
    assert req.url == "https://acme.freshservice.com/api/v2/tickets"


def test_freshservice_responses():
    c = conn("freshservice")
    ok = C.interpret_response(c, C.HttpResp(201, json.dumps({"ticket": {"id": 42}})))
    assert ok.ok and ok.external_ref == "42" and ok.detail.endswith("/helpdesk/tickets/42")
    bad = C.interpret_response(c, C.HttpResp(400, json.dumps({
        "description": "Validation failed",
        "errors": [{"field": "email", "message": "It should be a valid email", "code": "x"}]})))
    assert not bad.ok and "email: It should be a valid email" in bad.error


# ── ConnectWise ──────────────────────────────────────────────────────────────

def test_connectwise_headers_and_bounded_summary():
    c = conn("connectwise", priority_map={"CRITICAL": "Priority 1 - Emergency"})
    b = C.render_connectwise(c, finding())
    assert len(b["summary"]) <= 100
    assert b["board"] == {"name": "Security"} and b["company"] == {"identifier": "Acme"}
    assert b["priority"] == {"name": "Priority 1 - Emergency"}
    assert "priority" not in C.render_connectwise(c, finding(severity="LOW"))
    req = C.request_for(c, b, "privkey")
    assert req.headers["clientId"] == CONFIGS["connectwise"]["client_id"]
    import base64
    assert base64.b64decode(req.headers["Authorization"].split()[1]) == b"acme+pub:privkey"
    assert req.url == "https://api-na.myconnectwise.net/v4_6_release/apis/3.0/service/tickets"


def test_connectwise_responses():
    c = conn("connectwise")
    ok = C.interpret_response(c, C.HttpResp(201, json.dumps({"id": 9001})))
    assert ok.ok and ok.external_ref == "9001"
    bad = C.interpret_response(c, C.HttpResp(400, json.dumps({
        "code": "InvalidObject", "message": "ticket object is invalid",
        "errors": [{"code": "Required", "message": "The company field is required."}]})))
    assert not bad.ok and "company field is required" in bad.error


# ── GitHub Issues ────────────────────────────────────────────────────────────

def test_github_puts_customer_data_inside_code_fences():
    f = finding(account="@security-team", affected=["@octocat bucket", "x```y"], distinct=2)
    body = C.render_github(conn("github"), f)["body"]
    outside = body
    import re
    fenced = re.findall(r"(`{3,})(?:[a-z]*)\n(.*?)\n\1", body, flags=re.S)
    inside = "\n".join(b for _f, b in fenced)
    for _f, b in fenced:
        outside = outside.replace(b, "")
    assert "@security-team" in inside and "@octocat" in inside
    assert "@security-team" not in outside and "@octocat" not in outside
    assert "````" in body, "a value containing ``` gets a longer fence"


def test_github_labels_assignees_and_enterprise_api():
    c = conn("github", labels=["sec"], assignees=["alice"],
             api_url="https://ghe.acme.example/api/v3")
    b = C.render_github(c, finding())
    assert b["labels"] == ["overwatch", "severity:critical", "attack-path", "sec"]
    assert b["assignees"] == ["alice"]
    req = C.request_for(c, b, "ghp_token")
    assert req.url == "https://ghe.acme.example/api/v3/repos/acme/infra/issues"
    assert req.headers["Authorization"] == "Bearer ghp_token"
    assert req.headers["X-GitHub-Api-Version"] == "2022-11-28"
    default = C.request_for(conn("github"), b, "t")
    assert default.url.startswith("https://api.github.com/repos/acme/infra/issues")


def test_github_responses():
    c = conn("github")
    ok = C.interpret_response(c, C.HttpResp(201, json.dumps(
        {"number": 7, "html_url": "https://github.com/acme/infra/issues/7"})))
    assert ok.ok and ok.external_ref == "7" and ok.detail.endswith("/issues/7")
    gone = C.interpret_response(c, C.HttpResp(410, "{}"))
    assert not gone.ok and "disabled" in gone.error
    bad = C.interpret_response(c, C.HttpResp(422, json.dumps(
        {"message": "Validation Failed", "errors": [{"code": "invalid", "field": "assignees"}]})))
    assert not bad.ok and "Validation Failed" in bad.error


def test_github_test_reads_the_repository_and_files_nothing():
    http = FakeHttp(C.HttpResp(200, json.dumps({"full_name": "acme/infra", "has_issues": True})))
    res = C.test_ping(conn("github"), http_post=http, secret_reader=lambda r: "tok",
                      now_epoch=NOW)
    assert res.ok and [c["method"] for c in http.calls] == ["GET"]
    http = FakeHttp(C.HttpResp(200, json.dumps({"full_name": "acme/infra", "has_issues": False})))
    res = C.test_ping(conn("github"), http_post=http, secret_reader=lambda r: "tok",
                      now_epoch=NOW)
    assert not res.ok and "disabled" in res.error


@pytest.mark.parametrize("t,path", [
    ("servicenow", "/api/now/table/incident?sysparm_limit=1"),
    ("freshservice", "/api/v2/tickets?per_page=1"),
    ("connectwise", "/v4_6_release/apis/3.0/system/info"),
])
def test_ticketing_tests_are_read_only(t, path):
    http = FakeHttp(C.HttpResp(200, "{}"))
    res = C.test_ping(conn(t), http_post=http, secret_reader=lambda r: "secretvalue",
                      now_epoch=NOW)
    assert res.ok and len(http.calls) == 1
    assert http.calls[0]["method"] == "GET" and path in http.calls[0]["url"]
    http = FakeHttp(C.HttpResp(401, "bad secretvalue"))
    res = C.test_ping(conn(t), http_post=http, secret_reader=lambda r: "secretvalue",
                      now_epoch=NOW)
    assert not res.ok and "secretvalue" not in res.error


# ── Microsoft Teams ──────────────────────────────────────────────────────────

def test_teams_sends_an_adaptive_card_to_the_secret_url():
    c = conn("teams")
    b = C.render_teams(c, finding(), hub_base="https://ow.acme.example")
    att = b["attachments"][0]
    assert b["type"] == "message"
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = att["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
    assert "$schema" not in card, "an optional schema URL would be a hardcoded host"
    assert card["actions"][0]["url"].startswith("https://ow.acme.example/findings/S3-01")
    url = "https://prod-01.westus.logic.azure.com/workflows/abc/triggers/manual?sig=s"
    req = C.request_for(c, b, url)
    assert req.url == url and req.json_body is b


@pytest.mark.parametrize("sc,text,ok", [
    (202, "", True), (200, "1", True), (200, "", True),
    (200, "Microsoft Teams endpoint returned HTTP error 429", False),
    (400, "Bad payload", False)])
def test_teams_success_is_202_or_an_empty_or_literal_one_200(sc, text, ok):
    assert C.interpret_response(conn("teams"), C.HttpResp(sc, text)).ok is ok


# ── Email ────────────────────────────────────────────────────────────────────

def test_email_is_deterministic_and_carries_no_injected_header():
    c = conn("email", to=["a@acme.example", "b@acme.example"])
    f = finding(risk="Public bucket\r\nBcc: attacker@evil.example. More.")
    m1 = C.render_email(c, f, event_id="ow_evt_1", now_epoch=NOW)
    m2 = C.render_email(c, f, event_id="ow_evt_1", now_epoch=NOW)
    assert m1 == m2, "a retry must send the same message"
    head = m1.split(b"\r\n\r\n", 1)[0].decode()
    assert not any(line.lower().startswith("bcc:") for line in head.split("\r\n")), \
        "a finding's text must never become a header"
    assert "To: a@acme.example, b@acme.example" in head
    assert "Message-ID: <ow_evt_1.1700000000@acme.example>" in head
    assert "Auto-Submitted: auto-generated" in head
    assert "X-OverWatch-Check: S3-01" in head
    assert b"\r\n" in m1


def test_email_goes_through_the_smtp_seam_with_the_secret_as_password():
    sent = {}

    def smtp(**kw):
        sent.update(kw)
        return {}
    c = conn("email", username="relay-user", smtp_port=2525)
    res = C.dispatch(c, finding(), http_post=FakeHttp(), secret_reader=lambda r: "smtp-pass",
                     now_epoch=NOW, event_id="e1", smtp_send=smtp)
    assert res.ok and "accepted by smtp.acme.example" in res.detail
    assert sent["password"] == "smtp-pass" and sent["username"] == "relay-user"
    assert sent["security"] == "starttls" and sent["port"] == 2525
    assert sent["to_addrs"] == ["secops@acme.example"]
    assert isinstance(sent["message"], bytes)


def test_email_refused_recipients_and_missing_transport_are_failures():
    c = conn("email")
    res = C.dispatch(c, finding(), http_post=FakeHttp(), secret_reader=lambda r: None,
                     now_epoch=NOW, smtp_send=lambda **k: {"secops@acme.example": "550"})
    assert not res.ok and "refused" in res.error
    res = C.dispatch(c, finding(), http_post=FakeHttp(), secret_reader=lambda r: None,
                     now_epoch=NOW)
    assert not res.ok and "no SMTP transport" in res.error


def test_an_smtp_error_never_carries_the_password():
    def boom(**kw):
        raise RuntimeError(f"535 auth failed for {kw['password']}")
    res = C.dispatch(conn("email"), finding(), http_post=FakeHttp(),
                     secret_reader=lambda r: "smtp-pass-123", now_epoch=NOW, smtp_send=boom)
    assert not res.ok and "smtp-pass-123" not in res.error and "***" in res.error


def test_the_default_smtp_seam_refuses_plaintext():
    with pytest.raises(ValueError, match="plaintext"):
        C.default_smtp_send(host="smtp.acme.example", port=25, security="none",
                            username=None, password=None, from_addr="a@b.example",
                            to_addrs=["c@d.example"], message=b"x")


def test_resolve_email_says_how_it_was_verified():
    m = C.render_email(conn("email"), finding(), event_id="e", now_epoch=NOW,
                       event_action="resolve").decode()
    assert "RESOLVED S3-01" in m and "rescan" in m


# ── digests: every type renders one (ServiceDesk Plus used to raise) ─────────

DIGEST = C.build_drift_digest(
    account="111111111111", scan_id="s1", scan_epoch=NOW,
    drift={"new": ["S3-01|arn:aws:s3:::a"], "resolved": [], "reopened": [], "mutated": []},
    trend=[], mttr={}, catalog_by_check={"S3-01": {"severity": "CRITICAL"}},
    onpath={"S3-01"}, window_id="s1")


@pytest.mark.parametrize("t", ["sdp", "servicenow", "freshservice", "connectwise", "github",
                               "teams", "email"])
def test_every_ticketing_and_message_type_renders_a_digest(t):
    c = conn(t, base_url="https://sdp.internal.example") if t == "sdp" else conn(t)
    out = C.render_digest(c, DIGEST, event_id="ow_dig_1", now_epoch=NOW)
    text = out.decode() if isinstance(out, bytes) else json.dumps(out)
    assert "S3-01" in text


def test_an_sdp_digest_now_delivers():
    http = FakeHttp(C.HttpResp(200, json.dumps(
        {"response_status": {"status_code": 2000}, "request": {"id": "5"}})))
    c = C.Connector(connector_id="c1", type="sdp", name="SDP", enabled=True,
                    config={"base_url": "https://sdp.internal.example"}, secret_ref="ssm://k")
    res = C.dispatch_digest(c, DIGEST, http_post=http, secret_reader=lambda r: "tok",
                            now_epoch=NOW, event_id="e")
    assert res.ok, res.error


# ── baseline rules reach the new destinations ────────────────────────────────

def test_new_ticketing_types_get_all_five_baseline_rules():
    for t in ("servicenow", "freshservice", "connectwise", "github"):
        assert len(C.baseline_rules_for(t)) == 5
    assert [r["srs"] for r in C.baseline_rules_for("teams")] == ["OW2-AR-002(c)",
                                                                 "OW2-AR-002(d)"]
    assert [r["srs"] for r in C.baseline_rules_for("email")] == ["OW2-AR-002(d)"]
