"""AccuKnox parity P0.1 (ticket status read-back) and P0.10 (the connector resolve
defects found beside it).

THE RULE THESE TESTS DEFEND
---------------------------
A ticket's state is ANNOTATION. A ticket closed in ServiceNow, Jira or GitHub does not
resolve the finding, does not free the delivery ledger row and does not enter the
lifecycle store: only a rescan that covered the check and no longer sees the finding can
do that (review R-04). What the read-back adds is visibility of the disagreement.

The two resolve defects pinned at the bottom are the mirror image: the connector plane
was resolving tickets for findings that were still present (a false RESOLVE), and could
never resolve tickets for the hub's synthetic checks once they cleared (a false OPEN).
"""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_connectors as C  # noqa: E402
from store import aws_state  # noqa: E402

NOW = 1_700_000_000
ACCT = "111111111111"


def finding(check="S3-01", severity="CRITICAL", status="FAIL", account=ACCT):
    return C.EnrichedFinding(
        check_id=check, section="S3", severity=severity, status=status,
        compliance={}, remediation_cmd="", risk="Public bucket. x", impact="", steps=[],
        affected=["arn:aws:s3:::a"], count=1, distinct=1, account=account,
        on_attack_path=False)


class FakeHttp:
    def __init__(self, router):
        self.calls = []
        self.router = router

    def __call__(self, url, *, headers, json_body=None, data=None, timeout=8.0,
                 method="POST"):
        self.calls.append({"url": url, "method": method, "headers": dict(headers),
                           "json": json_body})
        return self.router(method, url)


def _store():
    return C.ConnectorStore.open(":memory:")


def _connector(store, cid="c1", t="github", enabled=True, **cfg):
    base = {"github": {"repo": "acme/infra", "status_sync": True},
            "servicenow": {"instance_url": "https://acme.service-now.com", "username": "u",
                           "status_sync": True},
            "slack": {}}[t]
    base.update(cfg)
    store.upsert_connector(cid, now_epoch=NOW, type=t, name=cid, config=base,
                           secret_ref="ssm://k", enabled=enabled)
    return store.get_connector(cid)


def _deliver(store, cid="c1", check="S3-01", ref="7"):
    """A sent ledger row, as run_rules would leave it."""
    a = C.ConnectorAction(connector_id=cid, rule_id=1, account=ACCT, check_id=check,
                          identity=f"{ACCT}|{check}",
                          dedup_key=C.dedup_key(cid, f"{ACCT}|{check}"), fingerprint="fp",
                          severity="CRITICAL")
    up = C.LedgerUpsert(action=a, is_new=True, state="open", kind="new", fingerprint="fp",
                        notify_epoch=NOW, notify_count=1)
    nid = store.claim_notification(up, now_epoch=NOW)
    store.mark_sent(nid, C.DispatchResult(True, 201, external_ref=ref), NOW)
    return a.dedup_key


def _gh(state, reason=None, sc=200):
    def route(method, url):
        assert method == "GET", "status sync is read-only"
        return C.HttpResp(sc, json.dumps({"state": state, "state_reason": reason}))
    return route


# ── the pure mappings ────────────────────────────────────────────────────────

@pytest.mark.parametrize("t,cfg,body,state,raw", [
    ("jira", {"site": "https://a.atlassian.net"},
     {"fields": {"status": {"name": "To Do", "statusCategory": {"key": "new"}}}}, "open", "To Do"),
    ("jira", {"site": "https://a.atlassian.net"},
     {"fields": {"status": {"name": "Done", "statusCategory": {"key": "done"}},
                 "resolution": {"name": "Won't Do"}}}, "resolved", "Done"),
    ("jira", {"site": "https://a.atlassian.net"},
     {"fields": {"status": {"name": "Closed", "statusCategory": {"key": "done"}},
                 "resolution": None}}, "closed", "Closed"),
    ("servicenow", {"instance_url": "https://a.service-now.com"},
     {"result": {"state": {"value": "6", "display_value": "Resolved"}}}, "resolved", "Resolved"),
    ("servicenow", {"instance_url": "https://a.service-now.com", "table": "sn_si_incident"},
     {"result": {"state": {"value": "18", "display_value": "Contain"}}}, "in_progress", "Contain"),
    ("servicenow", {"instance_url": "https://a.service-now.com", "table": "u_custom"},
     {"result": {"state": {"value": "42", "display_value": "Awaiting Vendor"}}}, "unknown",
     "Awaiting Vendor"),
    ("freshservice", {"base_url": "https://a.freshservice.com"},
     {"ticket": {"status": 5}}, "closed", "5"),
    ("freshservice", {"base_url": "https://a.freshservice.com"},
     {"ticket": {"status": 99}}, "unknown", "99"),
    ("connectwise", {"site_url": "https://a.example"},
     {"closedFlag": True, "status": {"name": ">Closed"}}, "closed", ">Closed"),
    ("connectwise", {"site_url": "https://a.example"},
     {"closedFlag": False, "status": {"name": "Waiting on Client"}}, "open", "Waiting on Client"),
    ("github", {"repo": "a/b"}, {"state": "closed", "state_reason": "not_planned"}, "closed",
     "closed (not_planned)"),
    ("github", {"repo": "a/b"}, {"state": "closed", "state_reason": "completed"}, "resolved",
     "closed (completed)"),
    ("sdp", {"base_url": "https://sdp.internal"},
     {"response_status": {"status_code": 2000}, "request": {"status": {"name": "On Hold"}}},
     "in_progress", "On Hold"),
])
def test_tracker_states_map_onto_five_and_unknown_is_never_guessed(t, cfg, body, state, raw):
    c = C.Connector(connector_id="c", type=t, name="c", enabled=True, config=cfg)
    st = C.interpret_status(c, C.HttpResp(200, json.dumps(body)))
    assert (st.state, st.raw, st.error) == (state, raw, None)


def test_a_missing_or_unreadable_ticket_is_an_error_not_a_state():
    c = C.Connector(connector_id="c", type="github", name="c", enabled=True,
                    config={"repo": "a/b"})
    gone = C.interpret_status(c, C.HttpResp(404, "{}"))
    assert gone.state == "unknown" and "not found" in gone.error
    assert C.interpret_status(c, C.HttpResp(503, "busy")).error == "busy"


def test_status_requests_are_gets_against_the_ticket():
    c = C.Connector(connector_id="c", type="servicenow", name="c", enabled=True,
                    config={"instance_url": "https://a.service-now.com", "username": "u"})
    req = C.status_request(c, "abc/../x", "pw")
    assert req.method == "GET"
    assert req.url.startswith("https://a.service-now.com/api/now/table/incident/abc%2F..%2Fx?")
    with pytest.raises(ValueError):
        C.status_request(C.Connector(connector_id="s", type="slack", name="s", enabled=True,
                                     config={}), "1", "x")


def test_the_discrepancies():
    assert C.ticket_discrepancy("closed", True) == "ticket_closed_finding_open"
    assert C.ticket_discrepancy("resolved", True) == "ticket_closed_finding_open"
    assert C.ticket_discrepancy("open", False) == "finding_resolved_ticket_open"
    assert C.ticket_discrepancy("open", True) is None
    assert C.ticket_discrepancy("unknown", True) is None


# ── the orchestrator ─────────────────────────────────────────────────────────

def test_sync_reads_only_opted_in_enabled_ticketing_connectors():
    s = _store()
    _connector(s, "c1")
    _connector(s, "c2", status_sync=False)
    _connector(s, "c3", enabled=False)
    for cid in ("c1", "c2", "c3"):
        _deliver(s, cid)
    http = FakeHttp(_gh("open"))
    out = C.sync_ticket_status(s, http_post=http, secret_reader=lambda r: "tok",
                               now_epoch=NOW)
    assert out == {"connectors": 1, "synced": 1, "errors": 0, "held": 0}
    assert [c["url"] for c in http.calls] == [
        "https://api.github.com/repos/acme/infra/issues/7"]
    assert http.calls[0]["headers"]["Authorization"] == "Bearer tok"


def test_a_closed_ticket_never_resolves_its_finding():
    s = _store()
    _connector(s)
    dk = _deliver(s)
    C.sync_ticket_status(s, http_post=FakeHttp(_gh("closed", "completed")),
                         secret_reader=lambda r: "tok", now_epoch=NOW)
    assert s.list_ticket_status()[0]["state"] == "resolved"
    row = s.ledger_snapshot(["c1"])[dk]
    assert (row.state, row.status) == ("open", "sent"), "the ledger is untouched"
    # and the next notify run, with the finding still present, keeps it open too
    res = C.run_rules(s, [finding()], {(ACCT, "S3-01")},
                      http_post=FakeHttp(lambda m, u: C.HttpResp(201, "{}")),
                      secret_reader=lambda r: "tok", now_epoch=NOW + 60)
    assert res.resolved == 0
    assert s.ledger_snapshot(["c1"])[dk].state == "open"


def test_a_failed_read_keeps_the_last_known_state():
    s = _store()
    _connector(s)
    _deliver(s)
    C.sync_ticket_status(s, http_post=FakeHttp(_gh("open")), secret_reader=lambda r: "tok",
                         now_epoch=NOW)
    out = C.sync_ticket_status(s, http_post=FakeHttp(_gh("x", sc=502)),
                               secret_reader=lambda r: "tok", now_epoch=NOW + 3600)
    row = s.list_ticket_status()[0]
    assert out["errors"] == 1
    assert row["state"] == "open" and row["error"] and row["synced_at"] == NOW + 3600


def test_errors_never_carry_the_credential():
    s = _store()
    _connector(s)
    _deliver(s)

    def boom(method, url):
        raise RuntimeError("401 for token ghp_secret_value")
    C.sync_ticket_status(s, http_post=FakeHttp(boom), secret_reader=lambda r: "ghp_secret_value",
                         now_epoch=NOW)
    assert "ghp_secret_value" not in s.list_ticket_status()[0]["error"]


def test_the_budget_is_shared_and_the_stalest_tickets_go_first():
    s = _store()
    _connector(s)
    for i in range(5):
        _deliver(s, check=f"S3-0{i}", ref=str(i))
    http = FakeHttp(_gh("open"))
    C.sync_ticket_status(s, http_post=http, secret_reader=lambda r: "t", now_epoch=NOW,
                         limit=3)
    first = {c["url"].rsplit("/", 1)[1] for c in http.calls}
    http2 = FakeHttp(_gh("open"))
    C.sync_ticket_status(s, http_post=http2, secret_reader=lambda r: "t",
                         now_epoch=NOW + 1, limit=3)
    second = [c["url"].rsplit("/", 1)[1] for c in http2.calls]
    assert len(first) == 3 and set(second[:2]) == {"0", "1", "2", "3", "4"} - first


def test_deleting_a_connector_takes_its_ticket_rows():
    s = _store()
    _connector(s)
    _deliver(s)
    C.sync_ticket_status(s, http_post=FakeHttp(_gh("open")), secret_reader=lambda r: "t",
                         now_epoch=NOW)
    s.delete_connector("c1")
    assert s.list_ticket_status() == []


# ── the service view: a ticket beside its finding ────────────────────────────

def _svc(catalog):
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    results.put(ACCT, {"account": ACCT, "finding_catalog": catalog, "results": []})
    return PlatformService(registry=reg, results=results, hub_role_arn="a",
                           cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                           secret_reader=lambda r: "tok", connectors=C.ConnectorStore(reg._be),
                           http_post=FakeHttp(_gh("closed", "not_planned")),
                           clock=lambda: NOW)


def test_account_tickets_flags_a_closed_ticket_on_a_present_finding():
    svc = _svc([{"check_id": "S3-01", "severity": "CRITICAL", "status": "FAIL"}])
    _connector(svc.connectors)
    _deliver(svc.connectors)
    assert svc.sync_ticket_status()["synced"] == 1
    view = svc.account_tickets(ACCT)
    t = view["tickets"][0]
    assert (t["state"], t["finding_present"], t["discrepancy"]) == (
        "closed", True, "ticket_closed_finding_open")
    assert view["discrepancies"] == 1 and t["connector_type"] == "github"


# ── P0.10: the resolve defects ───────────────────────────────────────────────

def _routed(store, rule=None, sev="HIGH"):
    store.upsert_connector("c1", now_epoch=NOW, type="slack", name="s", config={},
                           secret_ref="ssm://k", enabled=True)
    rid = store.upsert_rule("c1", now_epoch=NOW, spec=rule or {
        "min_severity": sev, "notify_on_resolve": True})
    return rid


def _ok(method, url):
    return C.HttpResp(200, "ok")


def test_a_present_finding_whose_rule_was_disabled_is_not_resolved():
    """It used to be: no action meant "absent", the ledger row was resolved and a
    resolve notification went out for a bucket that was still public."""
    s = _store()
    rid = _routed(s)
    C.run_rules(s, [finding()], {(ACCT, "S3-01")}, http_post=FakeHttp(_ok),
                secret_reader=lambda r: "https://hooks.slack.com/x", now_epoch=NOW)
    s.upsert_rule("c1", now_epoch=NOW, rule_id=rid, spec={"enabled": False})
    http = FakeHttp(_ok)
    res = C.run_rules(s, [finding()], {(ACCT, "S3-01")}, http_post=http,
                      secret_reader=lambda r: "https://hooks.slack.com/x", now_epoch=NOW + 60)
    assert res.resolved == 0 and http.calls == []
    assert [r.state for r in s.open_rows()] == ["open"]


def test_a_finding_that_drops_below_the_floor_is_not_resolved():
    s = _store()
    _routed(s, sev="HIGH")
    C.run_rules(s, [finding(severity="HIGH")], {(ACCT, "S3-01")}, http_post=FakeHttp(_ok),
                secret_reader=lambda r: "https://hooks.slack.com/x", now_epoch=NOW)
    res = C.run_rules(s, [finding(severity="MEDIUM")], {(ACCT, "S3-01")},
                      http_post=FakeHttp(_ok),
                      secret_reader=lambda r: "https://hooks.slack.com/x", now_epoch=NOW + 60)
    assert res.resolved == 0 and len(s.open_rows()) == 1


def test_a_finding_that_is_really_gone_still_resolves():
    s = _store()
    _routed(s)
    C.run_rules(s, [finding()], {(ACCT, "S3-01")}, http_post=FakeHttp(_ok),
                secret_reader=lambda r: "https://hooks.slack.com/x", now_epoch=NOW)
    http = FakeHttp(_ok)
    res = C.run_rules(s, [], {(ACCT, "S3-01")}, http_post=http,
                      secret_reader=lambda r: "https://hooks.slack.com/x", now_epoch=NOW + 60)
    assert res.resolved == 1 and s.open_rows() == []
    assert len(http.calls) == 1, "the rule asked for a resolve notification"


def test_present_keys_cover_every_connector_including_disabled_ones():
    keys = C.present_dedup_keys(["a", "b"], [finding()])
    assert keys == {C.dedup_key("a", f"{ACCT}|S3-01"), C.dedup_key("b", f"{ACCT}|S3-01")}


def test_synthetic_plane_checks_are_covered_when_the_planes_were_read():
    """VULN-ING and friends were covered only while PRESENT: once the last reachable CVE
    was patched, the check was 'not inspected' forever and its ticket never resolved."""
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    results.put(ACCT, {"account": ACCT, "finding_catalog": [], "results": []})
    kw = dict(registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
              secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
              connectors=C.ConnectorStore(reg._be), clock=lambda: NOW)
    with_state = PlatformService(state=aws_state.StateStore(reg._be), **kw)
    _f, cov = with_state._enriched_findings(ACCT)
    for cid in ("VULN-ING-KEV", "VULN-ING", "THREAT-ING-KEV", "THREAT-ING", "MAL-01", "EDR-02"):
        assert (ACCT, cid) in cov
    without = PlatformService(**kw)
    _f, cov = without._enriched_findings(ACCT)
    assert (ACCT, "VULN-ING") not in cov, "a plane that was never read is not coverage"


# ── the worker reads back hourly, and fails open ─────────────────────────────

def test_the_worker_sync_is_a_no_op_without_connectors_and_survives_a_failure():
    from hub import cnapp_worker

    class NoConnectors:
        connectors = None
    assert cnapp_worker.sync_tickets(NoConnectors()) is None

    class Broken:
        connectors = object()

        def sync_ticket_status(self):
            raise RuntimeError("tracker down")
    logs = []
    out = cnapp_worker.sync_tickets(Broken(), log=logs.append)
    assert "tracker down" in out["error"] and "FAILED" in logs[0]


def test_the_routes_exist_and_are_gated():
    pytest.importorskip("fastapi")
    from hub import cnapp_api
    app = cnapp_api.create_app(_svc([]))
    routes = {(m, r.path) for r in app.routes for m in getattr(r, "methods", ())}
    assert ("POST", "/tickets/sync") in routes
    assert ("GET", "/accounts/{account_id}/tickets") in routes
    assert ("GET", "/connectors/{connector_id}/tickets") in routes


# ── review 2026-11-29, CB-3: "a rescan resolved the finding" needs a scan that looked ──
def test_ticket_discrepancy_is_none_where_nothing_was_established():
    assert C.ticket_discrepancy("open", None) is None
    assert C.ticket_discrepancy("closed", None) is None


def test_finding_presence_is_three_valued():
    assert C.finding_presence("S3-01", None) == (None, "no scan of this account is stored")
    assert C.finding_presence("S3-01", {}) == (None, "no scan of this account is stored")
    cat = {"finding_catalog": [{"check_id": "S3-01"}], "results": []}
    assert C.finding_presence("S3-01", cat) == (True, "")
    assert C.finding_presence(None, cat)[0] is None
    passed = {"finding_catalog": [], "results": [{"check_id": "S3-01", "status": "PASS"}]}
    assert C.finding_presence("S3-01", passed) == (False, "")
    denied = {"finding_catalog": [], "results": [
        {"check_id": "S3-01", "status": "INFO",
         "message": "NOT EVALUATED — AccessDenied on s3:GetBucketPolicy"}]}
    assert C.finding_presence("S3-01", denied) == (
        None, "the latest scan could not evaluate this check")
    # one bucket passed and another could not be read: still not established
    mixed = {"finding_catalog": [], "results": denied["results"] + passed["results"]}
    assert C.finding_presence("S3-01", mixed)[0] is None
    absent = {"finding_catalog": [], "results": [{"check_id": "IAM-01", "status": "PASS"}]}
    assert C.finding_presence("S3-01", absent)[0] is None


def _open_ticket_view(payload):
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    if payload is not None:
        results.put(ACCT, payload)
    svc = PlatformService(registry=reg, results=results, hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                          secret_reader=lambda r: "tok", connectors=C.ConnectorStore(reg._be),
                          http_post=FakeHttp(_gh("open")), clock=lambda: NOW)
    _connector(svc.connectors)
    _deliver(svc.connectors)
    assert svc.sync_ticket_status()["synced"] == 1
    return svc.account_tickets(ACCT)


def test_an_open_ticket_on_an_account_never_scanned_is_not_called_resolved():
    view = _open_ticket_view(None)
    (t,) = view["tickets"]
    assert view["scanned"] is False and t["state"] == "open"
    assert t["finding_present"] is None and t["discrepancy"] is None
    assert t["finding_reason"] == "no scan of this account is stored"
    assert view["discrepancies"] == 0


def test_an_open_ticket_whose_check_was_not_evaluated_is_not_called_resolved():
    view = _open_ticket_view({"account": ACCT, "finding_catalog": [], "results": [
        {"check_id": "S3-01", "status": "INFO", "severity": "INFO", "resource": "s3",
         "message": "NOT EVALUATED — AccessDenied on s3:GetBucketPolicy"}]})
    (t,) = view["tickets"]
    assert view["scanned"] is True
    assert t["finding_present"] is None and t["discrepancy"] is None
    assert "could not evaluate" in t["finding_reason"] and view["discrepancies"] == 0


def test_an_open_ticket_whose_check_passed_is_the_disagreement():
    view = _open_ticket_view({"account": ACCT, "finding_catalog": [], "results": [
        {"check_id": "S3-01", "status": "PASS", "severity": "INFO", "resource": "s3",
         "message": "ok"}]})
    (t,) = view["tickets"]
    assert t["finding_present"] is False
    assert t["discrepancy"] == "finding_resolved_ticket_open" and view["discrepancies"] == 1
