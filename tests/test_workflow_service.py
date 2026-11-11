"""The finding workflow through the store and the service (parity plan P0.5).

Rules act once per (rule, action, finding), the preview is the run's own plan, tickets and
notifications go through the connector's delivery entry point under claim-then-send, a
rule and an annotation in one workspace are inert in another, snoozes expire by
themselves, and the schema arrives on an existing database.
"""
import os
import sqlite3
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _workflow_estate as E                                               # noqa: E402
from hub import cnapp_connectors as cc                                      # noqa: E402
from hub import cnapp_workflow as W                                         # noqa: E402
from hub.cnapp_workflow_store import WorkflowStore                          # noqa: E402
from store import aws_state, aws_state_dialect, cnapp_backend                # noqa: E402

A, B, DAY = E.A, E.B, E.DAY


def _status(svc, ws="ws-a", name="Triaged"):
    return svc.create_workflow_status(ws, {"name": name}, created_by="admin@a")["id"]


def _rule(svc, ws="ws-a", **body):
    body.setdefault("name", "crit to secops")
    body.setdefault("match", {"severities": ["CRITICAL"]})
    body.setdefault("actions", [{"type": "assign", "assignee": "team:secops"}])
    return svc.create_workflow_rule(ws, body, created_by="admin@a")


def _ann(svc, acct, check):
    return next((a for a in svc.workflow_annotations(acct)["annotations"]
                 if a["check_id"] == check), None)


# ── store CRUD and isolation ─────────────────────────────────────────────────────
def test_statuses_and_rules_are_per_workspace():
    svc, *_ = E.hub()
    sid = _status(svc)
    _status(svc, "ws-b")                                  # the same name in another tenant
    assert [s["name"] for s in svc.list_workflow_statuses(workspace_id="ws-b")] == ["Triaged"]
    with pytest.raises(W.WorkflowError, match="already exists"):
        _status(svc, name="triaged")                      # case-insensitive within a tenant
    assert svc.get_workflow_status("ws-b", sid) is None
    r = _rule(svc)
    assert svc.get_workflow_rule("ws-b", r["id"]) is None
    assert not svc.delete_workflow_rule("ws-b", r["id"])
    assert svc.update_workflow_rule("ws-b", r["id"], {"enabled": False}) is None
    assert svc.get_workflow_rule("ws-a", r["id"])["enabled"] is True


def test_a_rule_cannot_name_another_workspace_s_connector_or_status():
    svc, *_ = E.hub()
    slack_b = svc.test_ids["slack"]
    with pytest.raises(W.WorkflowError, match="connector of this workspace"):
        _rule(svc, actions=[{"type": "notify", "connector_id": slack_b}])
    sid_b = _status(svc, "ws-b")
    with pytest.raises(W.WorkflowError, match="defined in this workspace"):
        _rule(svc, actions=[{"type": "set_status", "status_id": sid_b}])
    with pytest.raises(W.WorkflowError, match="defined in this workspace"):
        svc.annotate_finding(A, "S3-01", {"status_id": sid_b, "reason": "x"}, actor="u")


def test_a_closure_status_is_refused_by_the_store_too():
    svc, *_ = E.hub()
    for name in ("Resolved", "Closed", "Risk accepted", "won't fix"):
        with pytest.raises(W.WorkflowError):
            _status(svc, name=name)
    sid = _status(svc)
    with pytest.raises(W.WorkflowError):
        svc.update_workflow_status("ws-a", sid, {"name": "Fixed"})
    assert svc.get_workflow_status("ws-a", sid)["name"] == "Triaged"


def test_a_status_in_use_is_not_deleted():
    svc, *_ = E.hub()
    sid = _status(svc)
    r = _rule(svc, actions=[{"type": "set_status", "status_id": sid}])
    with pytest.raises(W.WorkflowInUse, match="crit to secops"):
        svc.delete_workflow_status("ws-a", sid)
    svc.run_workflow(A)
    svc.delete_workflow_rule("ws-a", r["id"])
    with pytest.raises(W.WorkflowInUse, match="1 finding"):
        svc.delete_workflow_status("ws-a", sid)
    svc.annotate_finding(A, "S3-01", {"status_id": "", "reason": "untriage"}, actor="u")
    assert svc.delete_workflow_status("ws-a", sid) is True


# ── the run ─────────────────────────────────────────────────────────────────────
def test_a_run_applies_every_annotation_action_and_audits_it():
    svc, http, clock = E.hub()
    sid = _status(svc)
    r = _rule(svc, match={"check_globs": ["S3-*"]}, actions=[
        {"type": "assign", "assignee": "team:secops"},
        {"type": "label", "add": ["pci", "crown"]},
        {"type": "set_status", "status_id": sid},
        {"type": "snooze", "days": 3}])
    out = svc.run_workflow(A, scan_id="scan-7")
    assert out["counts"]["applied"] == 4 and http.calls == []
    a = _ann(svc, A, "S3-01")
    assert a["assignee"] == "team:secops" and a["assignee_kind"] == "team"
    assert a["labels"] == ["crown", "pci"]
    assert a["custom_status"] == {"id": sid, "name": "Triaged"}
    assert a["snoozed"] and a["snoozed_until"] == clock.t + 3 * DAY
    assert _ann(svc, A, "EC2-07") is None                 # not matched
    ev = svc.finding_workflow(A, "S3-01")["events"]
    assert {e["field"] for e in ev} == {"assignee", "labels", "status", "snooze"}
    assert all(e["source"] == "rule" and e["actor"] == f"rule:{r['id']}"
               and e["scan_id"] == "scan-7" and "crit to secops" in e["reason"] for e in ev)


def test_re_running_the_same_scan_changes_nothing():
    svc, http, _ = E.hub()
    _rule(svc, actions=[{"type": "assign", "assignee": "alice"},
                        {"type": "label", "add": ["pci"]},
                        {"type": "ticket", "connector_id": svc.test_ids["jira"]}])
    first = svc.run_workflow(A, scan_id="s1")
    assert first["counts"]["applied"] == 2 and first["counts"]["sent"] == 1
    events = len(svc.finding_workflow(A, "S3-01")["events"])
    for _ in range(3):
        again = svc.run_workflow(A, scan_id="s1")
        assert again["applied"] == [] and again["counts"]["sent"] == 0
    assert len(http.calls) == 1
    assert len(svc.finding_workflow(A, "S3-01")["events"]) == events


def test_a_person_s_later_change_is_not_overwritten_by_the_next_scan():
    svc, *_ = E.hub()
    _rule(svc, actions=[{"type": "assign", "assignee": "alice"}])
    svc.run_workflow(A, scan_id="s1")
    svc.annotate_finding(A, "S3-01", {"assignee": "bob"}, actor="lead@a")
    svc.run_workflow(A, scan_id="s2")
    assert _ann(svc, A, "S3-01")["assignee"] == "bob"


def test_editing_an_action_lets_it_act_once_more_editing_the_match_does_not():
    svc, *_ = E.hub()
    r = _rule(svc, actions=[{"type": "assign", "assignee": "alice"}])
    svc.run_workflow(A)
    svc.annotate_finding(A, "S3-01", {"assignee": "bob"}, actor="lead@a")
    svc.update_workflow_rule("ws-a", r["id"], {"match": {"min_severity": "HIGH"}})
    svc.run_workflow(A)
    assert _ann(svc, A, "S3-01")["assignee"] == "bob"     # same action, already acted
    assert _ann(svc, A, "EC2-07")["assignee"] == "alice"  # newly matched finding
    svc.update_workflow_rule("ws-a", r["id"], {"actions": [{"type": "assign", "assignee": "carol"}]})
    svc.run_workflow(A)
    assert _ann(svc, A, "S3-01")["assignee"] == "carol"


def test_the_preview_is_the_run_s_own_plan():
    svc, http, _ = E.hub()
    sid = _status(svc)
    _rule(svc, name="r1", priority=5, match={"min_severity": "HIGH"},
          actions=[{"type": "assign", "assignee": "alice"}, {"type": "set_status", "status_id": sid},
                   {"type": "ticket", "connector_id": svc.test_ids["jira"]}])
    _rule(svc, name="r2", priority=9, match={"check_globs": ["*"]},
          actions=[{"type": "assign", "assignee": "bob"}, {"type": "label", "add": ["triage"]},
                   {"type": "snooze", "days": 7}])
    preview = svc.preview_workflow(A)
    before = (len(http.calls), svc.workflow_annotations(A)["annotations"], svc.workflow_actions(A))
    assert before == (0, [], [])                          # the preview wrote and sent nothing
    run = svc.run_workflow(A)
    strip = lambda d: {k: v for k, v in d.items() if k != "result"}
    assert [strip(a) for a in run["applied"]] == [p for p in preview["actions"]
                                                  if p["outcome"] == "apply"]
    assert preview["counts"]["superseded"] == run["plan_counts"]["superseded"] > 0
    # and after the run, the preview says every one of them is done
    assert {p["outcome"] for p in svc.preview_workflow(A)["actions"]} == {"done"}


def test_a_draft_preview_validates_and_persists_nothing():
    svc, *_ = E.hub()
    out = svc.preview_workflow(A, draft={"name": "draft", "match": {"sections": ["EC2"]},
                                         "actions": [{"type": "label", "add": ["net"]}]})
    assert out["draft"] and [(p["check_id"], p["outcome"]) for p in out["actions"]] == [
        ("EC2-07", "apply")]
    assert svc.list_workflow_rules(workspace_id="ws-a") == []
    with pytest.raises(W.WorkflowError):
        svc.preview_workflow(A, draft={"name": "x", "match": {}, "actions": []})


# ── tickets and notifications ───────────────────────────────────────────────────
def test_a_ticket_goes_through_the_connector_and_is_recorded_once():
    svc, http, _ = E.hub()
    _rule(svc, actions=[{"type": "ticket", "connector_id": svc.test_ids["jira"]}])
    out = svc.run_workflow(A, scan_id="s1")
    assert out["counts"]["sent"] == 1
    (call,) = http.calls
    assert call["url"] == "https://acme.atlassian.net/rest/api/3/issue"
    (row,) = svc.workflow_actions(A)
    assert (row["outcome"], row["external_ref"], row["check_id"]) == ("sent", "SEC-1", "S3-01")


def test_a_failed_delivery_is_retried_by_the_next_run_and_a_sent_one_is_not():
    svc, http, _ = E.hub()
    _rule(svc, actions=[{"type": "ticket", "connector_id": svc.test_ids["jira"]}])
    http.status = 500
    assert svc.run_workflow(A)["counts"]["failed"] == 1
    http.status = 201
    assert svc.run_workflow(A)["counts"]["sent"] == 1
    assert svc.run_workflow(A)["counts"]["sent"] == 0
    assert len(http.calls) == 2
    (row,) = svc.workflow_actions(A)
    assert row["outcome"] == "sent" and row["attempts"] == 2


def test_a_connector_that_left_the_workspace_is_never_used():
    """A rule written while the connector was ws-a's; the binding later says otherwise.
    The run re-reads the workspace's connectors and sends nothing."""
    svc, http, _ = E.hub()
    jira = svc.test_ids["jira"]
    _rule(svc, actions=[{"type": "ticket", "connector_id": jira}])
    svc.registry._be.execute("UPDATE connector_workspace SET workspace_id='ws-b' "
                             "WHERE connector_id=?", (jira,))
    out = svc.run_workflow(A)
    assert out["counts"]["skipped"] == 1 and http.calls == [] and svc.workflow_actions(A) == []
    # and a disabled connector is skipped the same way
    svc.registry._be.execute("UPDATE connector_workspace SET workspace_id='ws-a' "
                             "WHERE connector_id=?", (jira,))
    svc.set_connector_enabled(jira, False)
    assert svc.run_workflow(A)["counts"]["skipped"] == 1 and http.calls == []


def test_a_finding_a_routing_rule_already_ticketed_is_not_ticketed_again():
    svc, http, _ = E.hub()
    jira = svc.test_ids["jira"]
    svc.create_rule(jira, {"name": "route crits", "min_severity": "CRITICAL"})
    svc.notify_account(A)
    assert len(http.calls) == 1
    _rule(svc, actions=[{"type": "ticket", "connector_id": jira}])
    out = svc.run_workflow(A)
    assert len(http.calls) == 1 and out["counts"]["recorded"] == 1
    (row,) = svc.workflow_actions(A)
    assert row["outcome"] == "noop" and "already delivered" in row["detail"]


def _ledger(svc, cid):
    return [dict(r) for r in svc.registry._be.query_all(
        "SELECT * FROM notification_log WHERE connector_id=?", (cid,))]


def test_a_workflow_ticket_is_a_row_of_the_connectors_own_ledger():
    """The reverse of the test above. A workflow ticket used to live only in the workflow
    ledger, so a routing rule added later filed a SECOND ticket for the same finding, and
    ticket status sync and the account's ticket list never saw the first."""
    svc, http, _ = E.hub()
    jira = svc.test_ids["jira"]
    _rule(svc, actions=[{"type": "ticket", "connector_id": jira}])
    assert svc.run_workflow(A)["counts"]["sent"] == 1
    (row,) = _ledger(svc, jira)
    assert (row["account"], row["check_id"], row["status"], row["external_ref"],
            row["state"], row["rule_id"]) == (A, "S3-01", "sent", "SEC-1", "open", None)
    # a routing rule matching the same finding now finds it delivered: no second ticket
    svc.create_rule(jira, {"name": "route crits", "min_severity": "CRITICAL"})
    svc.notify_account(A)
    assert len(http.calls) == 1 and len(_ledger(svc, jira)) == 1
    # and ticket status sync reads it back, so it is listed beside its finding like a
    # routed ticket (the list is what sync recorded)
    svc.update_connector(jira, config={"site": "https://acme.atlassian.net",
                                       "project_key": "SEC", "email": "x@acme.example",
                                       "status_sync": True})
    reads = []

    def tracker(url, *, headers, json_body=None, data=None, timeout=8.0, method="POST"):
        reads.append((method, url))
        return cc.HttpResp(200, '{"key": "SEC-1", "fields": {"status": {"name": "Done", '
                                '"statusCategory": {"key": "done"}}}}')
    svc._http_post = tracker                                # the injected outbound seam
    svc.sync_ticket_status(workspace_id="ws-a")
    assert reads and all(m == "GET" and "/rest/api/3/issue/SEC-1?" in url for m, url in reads)
    (t,) = svc.account_tickets(A)["tickets"]
    assert (t["check_id"], t["external_ref"], t["connector_id"]) == ("S3-01", "SEC-1", jira)
    assert t["state"] == "closed" and t["discrepancy"]       # closed, finding still present


def test_a_second_workflow_rule_does_not_ticket_the_same_finding_again():
    svc, http, _ = E.hub()
    jira = svc.test_ids["jira"]
    _rule(svc, "ws-a", name="first", actions=[{"type": "ticket", "connector_id": jira}])
    _rule(svc, "ws-a", name="second", actions=[{"type": "ticket", "connector_id": jira}])
    out = svc.run_workflow(A)
    assert len(http.calls) == 1 and out["counts"]["sent"] == 1
    assert len(_ledger(svc, jira)) == 1
    outcomes = sorted(r["outcome"] for r in svc.workflow_actions(A))
    assert outcomes == ["noop", "sent"]


def test_a_failed_workflow_ticket_retries_its_own_ledger_row():
    svc, http, _ = E.hub()
    jira = svc.test_ids["jira"]
    _rule(svc, actions=[{"type": "ticket", "connector_id": jira}])
    http.status = 500
    svc.run_workflow(A)
    (row,) = _ledger(svc, jira)
    assert row["status"] == "failed"
    http.status = 201
    assert svc.run_workflow(A)["counts"]["sent"] == 1
    (row,) = _ledger(svc, jira)                         # the same row, now sent
    assert row["status"] == "sent" and row["external_ref"] == "SEC-2"


def test_a_ledger_row_another_delivery_holds_is_never_sent_over():
    """Planned while the connector ledger held nothing sent, but another delivery holds the
    row (pending) by the time the ticket is filed: a noop naming that, never a send."""
    svc, http, _ = E.hub()
    jira = svc.test_ids["jira"]
    _rule(svc, actions=[{"type": "ticket", "connector_id": jira}])
    svc.registry._be.execute(
        "INSERT INTO notification_log(connector_id, dedup_key, account, check_id, state, "
        "status, created_at) VALUES(?,?,?,?,?,?,?)",
        (jira, cc.dedup_key(jira, f"{A}|S3-01"), A, "S3-01", "open", "pending", 1))
    svc.run_workflow(A)
    assert http.calls == []
    (row,) = svc.workflow_actions(A)
    assert row["outcome"] == "noop" and "status pending" in row["detail"]


# ── isolation ──────────────────────────────────────────────────────────────────
def test_a_rule_acts_only_on_its_own_workspace_s_accounts():
    svc, http, _ = E.hub()
    _rule(svc, match={"check_globs": ["S3-01"]}, actions=[{"type": "label", "add": ["a-only"]}])
    _rule(svc, "ws-b", match={"check_globs": ["S3-01"]}, actions=[{"type": "label", "add": ["b-only"]}])
    svc.run_workflow(A)
    svc.run_workflow(B)
    assert _ann(svc, A, "S3-01")["labels"] == ["a-only"]
    assert _ann(svc, B, "S3-01")["labels"] == ["b-only"]
    rows = svc.workflow.annotations(None)
    assert {(r["workspace_id"], r["account"]) for r in rows} == {("ws-a", A), ("ws-b", B)}


def test_an_unconnected_scope_belongs_to_nobody_and_nothing_acts_on_it():
    svc, *_ = E.hub()
    _rule(svc, match={"check_globs": ["*"]})
    out = svc.run_workflow("gcp.org.999999999999")
    assert out["applied"] == [] and out["findings_evaluated"] == 0
    assert svc.annotate_finding("gcp.org.999999999999", "S3-01", {"assignee": "x"}, actor="u") is None


def test_single_tenant_rules_act_on_every_account():
    svc, *_ = E.hub(multi_tenant=False)
    _rule(svc, "ws-default", match={"check_globs": ["S3-01"]}, actions=[{"type": "label", "add": ["x"]}])
    svc.run_workflow(A)
    svc.run_workflow(B)
    assert _ann(svc, A, "S3-01")["labels"] == ["x"] and _ann(svc, B, "S3-01")["labels"] == ["x"]


# ── snooze ─────────────────────────────────────────────────────────────────────
def test_a_rule_snooze_expires_by_itself_and_is_not_renewed():
    svc, _, clock = E.hub()
    _rule(svc, actions=[{"type": "snooze", "days": 3}])
    svc.run_workflow(A, scan_id="s1")
    v = svc.workflow_annotations(A)
    assert v["counts"] == {"findings": 3, "snoozed": 1, "assigned": 0, "with_status": 0,
                           "labelled": 0}
    clock.t += 3 * DAY
    v = svc.workflow_annotations(A)
    a = _ann(svc, A, "S3-01")
    assert not a["snoozed"] and a["snooze_expired"] and v["counts"]["snoozed"] == 0
    svc.run_workflow(A, scan_id="s2")                     # the next scan does not re-snooze
    assert not _ann(svc, A, "S3-01")["snoozed"]


def test_a_person_s_snooze_is_bounded_reasoned_and_clearable():
    svc, _, clock = E.hub()
    with pytest.raises(W.WorkflowError, match="at most 90 days"):
        svc.annotate_finding(A, "S3-01", {"snooze_until": clock.t + 91 * DAY, "reason": "r"},
                             actor="u")
    out = svc.annotate_finding(A, "S3-01", {"snooze_days": 7, "reason": "vendor patch due"},
                               actor="lead@a")
    assert out["annotation"]["snoozed"] and out["changed"] == ["snooze"]
    ev = out["events"][0]
    assert (ev["actor"], ev["source"], ev["reason"], ev["field"]) == (
        "lead@a", "user", "vendor patch due", "snooze")
    out = svc.annotate_finding(A, "S3-01", {"snooze_days": 0, "reason": "patched early"},
                               actor="lead@a")
    assert not out["annotation"]["snoozed"] and out["annotation"]["snoozed_until"] is None


def test_annotating_a_finding_the_latest_scan_does_not_hold_is_refused():
    svc, *_ = E.hub()
    assert svc.annotate_finding(A, "IAM-99", {"assignee": "x"}, actor="u") is None   # a PASS
    assert svc.annotate_finding(A, "NOPE-01", {"assignee": "x"}, actor="u") is None


def test_updating_a_rule_without_resending_a_past_snooze_date_still_works():
    svc, _, clock = E.hub()
    r = _rule(svc, actions=[{"type": "snooze", "until": clock.t + 2 * DAY}])
    clock.t += 5 * DAY
    out = svc.update_workflow_rule("ws-a", r["id"], {"enabled": False})
    assert out["enabled"] is False and out["actions"] == r["actions"]
    with pytest.raises(W.WorkflowError, match="future"):
        svc.update_workflow_rule("ws-a", r["id"], {"actions": r["actions"]})


def test_deleting_a_rule_keeps_the_history_it_wrote():
    svc, *_ = E.hub()
    r = _rule(svc, actions=[{"type": "label", "add": ["pci"]}])
    svc.run_workflow(A)
    assert svc.delete_workflow_rule("ws-a", r["id"])
    assert svc.workflow_actions(A) == []
    assert _ann(svc, A, "S3-01")["labels"] == ["pci"]
    assert svc.finding_workflow(A, "S3-01")["events"]


def test_org_annotations_are_the_caller_s_workspace_only():
    svc, *_ = E.hub()
    for acct in (A, B):
        svc.annotate_finding(acct, "S3-01", {"assignee": f"owner-of-{acct}"}, actor="u")
    org = svc.org_workflow_annotations(workspace_id="ws-a")
    assert [a["account"] for a in org["annotations"]] == [A]
    assert org["counts"]["findings"] == 3


# ── the worker ─────────────────────────────────────────────────────────────────
def test_the_worker_runs_the_workflow_after_a_scan_and_survives_its_failure():
    import test_cnapp_worker as TW
    from hub.cnapp_worker import run_scan_job
    for boom in (False, True):
        svc, reg = TW._svc()
        TW._active(reg, TW.ACCT)
        svc.workflow = WorkflowStore(reg._be)
        calls = []

        def run(acct, *, scan_id=None, boom=boom):
            calls.append((acct, scan_id))
            if boom:
                raise RuntimeError("a rule blew up")
        svc.run_workflow = run
        jid = svc.trigger_scan([TW.ACCT])[0]
        term = run_scan_job(svc, reg.get_scan_job(jid))
        assert term["status"] == "done", term
        assert calls == [(TW.ACCT, jid)]


# ── schema ────────────────────────────────────────────────────────────────────
def test_schema_is_at_least_v38_and_the_tables_arrive_on_an_existing_database(tmp_path):
    assert aws_state.SCHEMA_VERSION >= 38          # v38 brought the workflow tables
    path = str(tmp_path / "hub.db")
    be = cnapp_backend.backend_for(path)
    for t in aws_state_dialect.WORKFLOW_TABLES:
        be.raw.execute(f"DROP TABLE {t}")
    be.raw.commit()
    be.close()
    con = sqlite3.connect(path)
    assert con.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION
    con.close()
    be2 = cnapp_backend.backend_for(path)                 # keyed on existence, not the stamp
    assert not aws_state_dialect.sqlite_needs_workflow(be2.raw)
    be2.close()


def test_every_workflow_table_has_a_postgres_twin_with_bigint_epochs():
    import re
    pg = aws_state_dialect.POSTGRES_DDL
    for t in aws_state_dialect.WORKFLOW_TABLES:
        (stmt,) = [s for s in pg if f"CREATE TABLE IF NOT EXISTS {t}(" in s]
        assert not re.search(r"(_at|_until|_epoch)\s+INTEGER", stmt), stmt[:60]
        assert "AUTOINCREMENT" not in stmt and "REFERENCES" not in stmt
    sqlite_tables = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\(", aws_state.WORKFLOW_DDL))
    assert sqlite_tables == set(aws_state_dialect.WORKFLOW_TABLES)
    from hub import cnapp_workflow_store
    assert set(cnapp_workflow_store.TABLES) == sqlite_tables


def test_a_failed_delivery_the_connector_path_later_delivered_settles_as_a_noop():
    """A workflow ticket failed; a connector routing rule then delivered the finding. The
    next run must record that rather than leave the row failed and re-plan it forever."""
    svc, http, _ = E.hub()
    jira = svc.test_ids["jira"]
    _rule(svc, actions=[{"type": "ticket", "connector_id": jira}])
    http.status = 500
    assert svc.run_workflow(A)["counts"]["failed"] == 1
    http.status = 201
    svc.create_rule(jira, {"name": "route crits", "min_severity": "CRITICAL"})
    svc.notify_account(A)
    calls = len(http.calls)
    out = svc.run_workflow(A)
    assert out["counts"]["recorded"] == 1 and len(http.calls) == calls
    (row,) = svc.workflow_actions(A)
    assert row["outcome"] == "noop" and "already delivered" in row["detail"]
    assert {p["outcome"] for p in svc.preview_workflow(A)["actions"]} == {"done"}
