"""Scheduled report delivery (AccuKnox parity P0.6, the "delivery goes through
connectors" half).

What is pinned:
* a report goes out once per calendar window however many workers run, and a failed
  send is retried rather than lost;
* an account with no scan is a SKIPPED delivery with its reason, never an empty report;
* only a connector that can carry a file is accepted, and a report over the attachment
  cap is refused rather than truncated;
* the attachment is the hub's own report, byte for byte;
* a schedule is invisible and inert across workspaces;
* a connector a schedule still uses cannot be deleted from under it.
"""
import email
import email.policy
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api  # noqa: E402
from hub import cnapp_connectors as cc  # noqa: E402
from hub import cnapp_report_schedule as rs  # noqa: E402
from hub.cnapp_api import Principal  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402
from store import aws_state  # noqa: E402

A, B, C = "111111111111", "222222222222", "333333333333"
T0 = 1_793_000_000                      # 2026-10-26T07:33:20Z (a Monday)
EMAIL_CFG = {"smtp_host": "smtp.acme.example", "from_addr": "ow@acme.example",
             "to": ["secops@acme.example"]}


def _payload(account):
    return {"account": account, "posture_score": 80.0, "posture_grade": "B",
            "summary": {"PASS": 3, "FAIL": 1, "WARN": 0, "INFO": 0},
            "finding_catalog": [{"check_id": "S3-01", "section": "S3", "severity": "HIGH",
                                 "status": "FAIL", "affected": ["b"], "count": 1,
                                 "distinct": 1}],
            "results": [], "attack_paths": [], "choke_points": [],
            "graph_full": {"nodes": [], "edges": []}}


class Hub:
    def __init__(self):
        self.now = T0
        self.sent = []
        self.fail_next = 0
        reg = AccountRegistry.open(":memory:")
        self.ws = WorkspaceStore(reg._be)
        self.results = InMemoryResultStore()
        self.svc = PlatformService(
            registry=reg, results=self.results, hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "smtp-pass-9",
            connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
            workspaces=self.ws, smtp_send=self._smtp, clock=lambda: self.now)
        self.ws.create_workspace("ws-a", name="Acme", now_epoch=1)
        self.ws.create_workspace("ws-b", name="Beta", now_epoch=1)
        for acct, w in ((A, "ws-a"), (B, "ws-b"), (C, "ws-a")):
            reg.upsert_account(acct, now_epoch=1)
            reg.set_onboarding_status(acct, "active", 1)
            reg.bind_account(acct, w, now_epoch=1)
        self.results.put(A, _payload(A))

    def _smtp(self, **kw):
        if self.fail_next:
            self.fail_next -= 1
            raise OSError("relay unavailable")
        self.sent.append(kw)
        return {}

    def email_connector(self, ws="ws-a", enabled=True):
        c = self.svc.create_connector(type="email", name="mail-" + ws, config=EMAIL_CFG,
                                      secret="smtp-pass-9", workspace_id=ws)
        if enabled:
            self.svc.set_connector_enabled(c["connector_id"], True)
        return c["connector_id"]

    def schedule(self, cid, *, account=A, cadence="daily", ws="ws-a", fmt="pdf"):
        return self.svc.create_report_schedule(
            name="weekly posture", template="posture", fmt=fmt, cadence=cadence,
            connector_id=cid, account_id=account, workspace_id=ws)


@pytest.fixture()
def hub():
    return Hub()


# ── windows ──────────────────────────────────────────────────────────────────

def test_windows_are_calendar_units_in_utc():
    assert rs.window_id("daily", T0) == "d20261026"
    assert rs.window_id("weekly", T0) == "w2026-44"
    assert rs.window_id("monthly", T0) == "m202610"
    # 1 Jan 2027 is a Friday: it belongs to ISO week 53 of 2026
    assert rs.window_id("weekly", 1_798_761_600) == "w2026-53"
    with pytest.raises(ValueError):
        rs.window_id("hourly", T0)


# ── exactly once per window, retried on failure ──────────────────────────────

def test_a_report_goes_out_once_per_window(hub):
    hub.schedule(hub.email_connector())
    assert hub.svc.run_report_schedules()["sent"] == 1
    assert hub.svc.run_report_schedules() == {"sent": 0, "failed": 0, "skipped": 0, "due": 0}
    hub.now += 3600
    assert hub.svc.run_report_schedules()["due"] == 0, "same day, same window"
    hub.now += 86400
    assert hub.svc.run_report_schedules()["sent"] == 1
    assert len(hub.sent) == 2


def test_two_workers_cannot_both_claim_a_window(hub):
    s = hub.schedule(hub.email_connector())
    store = hub.svc.report_schedules
    sched = store.get(s["schedule_id"])
    assert store.claim(sched, "d20261026", T0) is True
    assert store.claim(sched, "d20261026", T0) is False


def test_a_failed_send_is_retried_on_the_next_pass(hub):
    s = hub.schedule(hub.email_connector())
    hub.fail_next = 1
    out = hub.svc.run_report_schedules()
    assert out["failed"] == 1 and hub.sent == []
    row = hub.svc.report_schedules.get(s["schedule_id"])
    assert row.last_status == "failed" and "relay unavailable" in row.last_detail
    assert row.last_window is None, "the window was given back"
    hub.now += 3600
    assert hub.svc.run_report_schedules()["sent"] == 1


def test_an_account_with_no_scan_is_skipped_with_its_reason(hub):
    s = hub.schedule(hub.email_connector(), account=C)             # onboarded, never scanned
    out = hub.svc.run_report_schedules()
    assert out == {"sent": 0, "failed": 0, "skipped": 1, "due": 1} and hub.sent == []
    row = hub.svc.report_schedules.get(s["schedule_id"])
    assert row.last_status == "skipped" and "no stored scan" in row.last_detail


def test_a_disabled_connector_is_skipped_not_failed_and_sends_once_enabled(hub):
    cid = hub.email_connector(enabled=False)
    s = hub.schedule(cid)
    out = hub.svc.run_report_schedules()
    assert out == {"sent": 0, "failed": 0, "skipped": 1, "due": 1} and hub.sent == []
    row = hub.svc.report_schedules.get(s["schedule_id"])
    assert row.last_status == "skipped" and "connector is disabled" in row.last_detail
    assert row.last_window is None, "the window was given back"
    hub.svc.set_connector_enabled(cid, True)
    hub.now += 3600                                                 # same day, same window
    assert hub.svc.run_report_schedules()["sent"] == 1 and len(hub.sent) == 1
    now = hub.svc.send_report_now(s["schedule_id"], workspace_id="ws-a")
    assert now["status"] == "sent" and "retry" not in now


def test_a_disabled_schedule_sends_nothing(hub):
    s = hub.schedule(hub.email_connector())
    hub.svc.set_report_schedule_enabled(s["schedule_id"], False, workspace_id="ws-a")
    assert hub.svc.run_report_schedules()["due"] == 0 and hub.sent == []


# ── the attachment is the hub's report ───────────────────────────────────────

def test_the_attachment_is_the_reports_own_bytes(hub):
    hub.schedule(hub.email_connector(), fmt="pdf")
    hub.svc.run_report_schedules()
    msg = email.message_from_bytes(hub.sent[0]["message"], policy=email.policy.default)
    parts = [p for p in msg.iter_attachments()]
    assert len(parts) == 1
    att = parts[0]
    expected = hub.svc.build_report("posture", "pdf", account_id=A, workspace_id="ws-a")
    assert att.get_content_type() == "application/pdf"
    assert att.get_filename() == expected["filename"]
    assert att.get_content() == expected["content"]
    assert hub.sent[0]["password"] == "smtp-pass-9"
    assert msg["Subject"].startswith("[MonitorCloud] posture report")


def test_the_message_is_deterministic_for_a_retry():
    c = cc.Connector(connector_id="c", type="email", name="m", enabled=True, config=EMAIL_CFG)
    rep = {"content": b"%PDF-1.4 x", "media_type": "application/pdf",
           "filename": "r.pdf", "generated_at": "2026-10-26T07:33:20Z"}
    a = cc.render_report_email(c, rep, scope_label="AWS account 1", template="posture",
                               event_id="e", now_epoch=T0)
    b = cc.render_report_email(c, rep, scope_label="AWS account 1", template="posture",
                               event_id="e", now_epoch=T0)
    assert a == b and b"=_ow_" in a


def test_only_a_file_carrier_is_accepted_and_the_cap_refuses_not_truncates(hub):
    slack = hub.svc.create_connector(type="slack", name="s", config={},
                                     workspace_id="ws-a")["connector_id"]
    with pytest.raises(ValueError, match="cannot carry a report file"):
        hub.schedule(slack)
    c = cc.Connector(connector_id="c", type="email", name="m", enabled=True, config=EMAIL_CFG)
    big = {"content": b"x" * (cc.REPORT_ATTACHMENT_CAP + 1), "media_type": "application/pdf",
           "filename": "r.pdf"}
    res = cc.deliver_report(c, big, secret_reader=lambda r: None, smtp_send=lambda **k: {},
                            now_epoch=T0, event_id="e", scope_label="x", template="posture")
    assert not res.ok and "attachment limit" in res.error


def test_bad_templates_formats_and_cadences_are_refused(hub):
    cid = hub.email_connector()
    for kw, needle in (({"template": "nope"}, "template"), ({"fmt": "xlsx"}, "format"),
                       ({"cadence": "hourly"}, "cadence")):
        args = dict(name="x", template="posture", fmt="pdf", cadence="daily",
                    connector_id=cid, account_id=A, workspace_id="ws-a")
        args.update(kw)
        with pytest.raises(ValueError):
            hub.svc.create_report_schedule(**args)


# ── tenancy ──────────────────────────────────────────────────────────────────

def test_another_workspaces_connector_account_and_schedule_are_not_found(hub):
    a_conn = hub.email_connector("ws-a")
    with pytest.raises(ValueError, match="connector not found"):
        hub.schedule(a_conn, ws="ws-b", account=None)
    b_conn = hub.email_connector("ws-b")
    with pytest.raises(ValueError, match="account not found"):
        hub.schedule(b_conn, ws="ws-b", account=A)
    s = hub.schedule(a_conn)
    assert hub.svc.list_report_schedules(workspace_id="ws-b") == []
    assert hub.svc.send_report_now(s["schedule_id"], workspace_id="ws-b") is None
    assert hub.svc.delete_report_schedule(s["schedule_id"], workspace_id="ws-b") is False
    assert hub.sent == []


def test_a_connector_in_use_cannot_be_deleted(hub):
    cid = hub.email_connector()
    s = hub.schedule(cid)
    with pytest.raises(ValueError, match="report schedule"):
        hub.svc.delete_connector(cid)
    hub.svc.delete_report_schedule(s["schedule_id"], workspace_id="ws-a")
    hub.svc.delete_connector(cid)


# ── routes ───────────────────────────────────────────────────────────────────

def _client(svc, ws, role):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    p = Principal(subject="u@" + ws, memberships={ws: role})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": ws})
    return c


def test_the_routes(hub):
    cid = hub.email_connector()
    admin = _client(hub.svc, "ws-a", "admin")
    r = admin.post("/report-schedules", json={"name": "Monday posture", "template": "posture",
                                              "fmt": "pdf", "cadence": "weekly",
                                              "connector_id": cid, "account_id": A})
    assert r.status_code == 201, r.text
    sid = r.json()["schedule_id"]
    assert [s["schedule_id"] for s in _client(hub.svc, "ws-a", "auditor")
            .get("/report-schedules").json()] == [sid]
    assert _client(hub.svc, "ws-a", "auditor").post(
        "/report-schedules/%s/send-now" % sid).status_code == 403
    sent = admin.post("/report-schedules/%s/send-now" % sid)
    assert sent.status_code == 200 and sent.json()["status"] == "sent"
    other = _client(hub.svc, "ws-b", "admin")
    for method, path in (("post", "/report-schedules/%s/send-now" % sid),
                         ("delete", "/report-schedules/%s" % sid)):
        resp = getattr(other, method)(path) if method == "delete" else other.post(path)
        assert resp.status_code == 404 and "ws-a" not in resp.text
    assert other.get("/report-schedules").json() == []
    assert admin.delete("/connectors/%s" % cid).status_code == 409
    assert admin.delete("/report-schedules/%s" % sid).status_code == 204


def test_the_worker_pass_is_fail_open():
    from hub import cnapp_worker

    class NoConnectors:
        connectors = None
    assert cnapp_worker.deliver_scheduled_reports(NoConnectors()) is None

    class Broken:
        connectors = object()

        def run_report_schedules(self):
            raise RuntimeError("db gone")
    logs = []
    assert "db gone" in cnapp_worker.deliver_scheduled_reports(Broken(), log=logs.append)["error"]
    assert "FAILED" in logs[0]
