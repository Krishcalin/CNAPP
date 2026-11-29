"""Workspace status is enforced (adversarial review 2026-11-22, A-3; decided 2026-11-29).

``suspended`` and ``archived`` were stored and enforced nowhere. What holds now:

* suspended: the workspace stays readable. Every write and every scan is refused, the
  scheduler and the worker start nothing for it, and nothing is delivered from it.
* archived: everything is refused, reads included, except the platform administrator's
  workspace management routes, which is how it is restored.
* a platform administrator is not exempt inside the workspace.

THE WALK DISCOVERS ITS ROUTES (the ``tests/test_api_v2.py`` pattern). It reads the app's
own route table, so a route added later is exercised the day it lands: a route that does
not refuse in an archived workspace, or a write that does not refuse in a suspended one,
fails here unless it is named in ``PLATFORM_ROUTES`` with the reason.
"""
import os
import re
import sys
import tempfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api, cnapp_workspace                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

from test_cnapp_scopes import _api, _azure                                # noqa: E402
from hub import cnapp_connectors as cc                                    # noqa: E402
from hub import cnapp_worker                                              # noqa: E402
from hub.cnapp_api import Principal                                       # noqa: E402

A_ACCT, B_ACCT = "111111111111", "222222222222"
LOCKED = cnapp_api.WORKSPACE_STATUS_CODE

#: Routes that belong to no workspace: the platform administrator's own. Each answers a
#: workspace admin 403, which the walk checks, so nothing workspace-scoped can hide here.
PLATFORM_ROUTES = {
    ("POST", "/workspaces"): "creates a workspace",
    ("GET", "/workspaces"): "the listing a platform administrator restores from",
    ("PUT", "/workspaces/{ws_id}"): "changes the status: this is the restore route",
    ("DELETE", "/workspaces/{ws_id}"): "workspace management",
    ("GET", "/admin/platform-admins"): "platform administrators",
    ("POST", "/admin/platform-admins"): "platform administrators",
    ("DELETE", "/admin/platform-admins/{principal}"): "platform administrators",
    ("GET", "/admin/usage"): "hub-wide usage",
    ("POST", "/admin/usage/reconcile"): "hub-wide usage",
    ("POST", "/org/vulndb/refresh"): "the hub's signature database",
    ("POST", "/org/threatintel/refresh"): "the hub's threat intelligence",
}
#: The one route with no session, and so no workspace until its handler has verified the
#: delivery's signature: ``ScmService.receive_webhook`` enforces the status itself
#: (``test_a_verified_scm_delivery_is_refused_for_a_suspended_workspace``).
SELF_AUTHENTICATED = ("POST", "/scm/{provider}/webhook")
#: The one route with a rule of its own: a member cannot read an archived workspace's
#: record, the platform administrator can (they need it to restore the workspace).
WORKSPACE_RECORD = ("GET", "/workspaces/{ws_id}")


@pytest.fixture
def hub():
    """ws-a holds an AWS account and an Azure subscription; ws-b holds an AWS account."""
    client = _api()
    from store import aws_state
    client.service.state = aws_state.StateStore(client.service.registry._be)
    client.service.connectors = cc.ConnectorStore(client.service.registry._be)
    conn = client("ws-a").post("/connections", json=_azure()).json()
    client.scope_uid = conn["root_scope_uid"]
    client.connection_id = conn["connection_id"]
    # an onboarding claim of ws-a's (A-6), for the /claims/{claim_id} routes
    client.claim_id = client("ws-a").post("/accounts", json={
        "account_id": "444444444444"}).json()["claim"]["claim_id"]
    return client


def _set(client, ws, status):
    client.service.update_workspace(ws, status=status)


def _client(client, principal, ws=None):
    """A client that answers a route's own failure as a 500 rather than raising it: the
    walk calls every route with no body and made-up ids, and only the status matters."""
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    c = TestClient(cnapp_api.create_app(client.service, current_principal=lambda: principal),
                   raise_server_exceptions=False)
    if ws:
        c.headers.update({"X-Workspace-Id": ws})
    return c


def _super(client, ws=None):
    return _client(client, Principal(subject="root", is_superadmin=True), ws)


def _member(client, ws="ws-a", role="admin"):
    return _client(client, Principal(subject="u@x", memberships={ws: role}), ws)


def _routes(app):
    out = []
    for r in app.routes:
        path = getattr(r, "path", "")
        for m in sorted(getattr(r, "methods", ()) or ()):
            if m not in ("HEAD", "OPTIONS") and path:
                out.append((m, path))
    return sorted(set(out))


def _fill(path, client):
    values = {"account_id": A_ACCT, "scope_uid": client.scope_uid, "ws_id": "ws-a",
              "workspace_id": "ws-a", "connection_id": client.connection_id,
              "claim_id": client.claim_id}
    # any other id: the status is refused before the object is looked up
    return re.sub(r"{(\w+)}", lambda m: values.get(m.group(1), "1"), path)


def _owned(path):
    return any("{%s}" % n in path for n in
               ("account_id", "scope_uid", "ws_id", "workspace_id", "connection_id",
                "claim_id"))


# ── the walk ─────────────────────────────────────────────────────────────────
def test_the_walk_sees_the_whole_route_table(hub):
    routes = _routes(hub("ws-a").app)
    assert len(routes) > 300 and ("POST", "/scans") in routes
    assert ("GET", "/scopes/{scope_uid}") in routes and WORKSPACE_RECORD in routes
    missing = [r for r in PLATFORM_ROUTES if r not in routes]
    assert not missing, f"PLATFORM_ROUTES names routes that no longer exist: {missing}"


def test_every_platform_route_is_refused_to_a_workspace_admin(hub):
    """So ``PLATFORM_ROUTES`` cannot become a list of workspace routes that skip the walk."""
    a = hub("ws-a")
    for method, path in sorted(PLATFORM_ROUTES):
        r = a.request(method, _fill(path, hub))
        assert r.status_code == 403 and "platform superadmin" in r.text, (method, path, r.text)


def test_the_read_only_posts_are_real_routes(hub):
    routes = _routes(hub("ws-a").app)
    for path in cnapp_api.READ_ONLY_POSTS:
        assert ("POST", path) in routes, f"READ_ONLY_POSTS names {path}, which is not a route"
    assert cnapp_api.READ_ONLY_POSTS == {
        "/accounts/{account_id}/graph/query", "/accounts/{account_id}/paths/whatif",
        "/controls/preview", "/connectors/rules/preview", "/registries/patterns/test",
        "/accounts/{account_id}/workflow/preview", "/accounts/{account_id}/digest/preview"}, \
        "a POST added to the read-only set needs a review: it must write nothing and call nothing"


@pytest.mark.parametrize("who", ["member", "superadmin", "superadmin-unselected"])
def test_every_mutating_route_refuses_in_a_suspended_workspace(hub, who):
    _set(hub, "ws-a", "suspended")
    c = {"member": lambda: _member(hub), "superadmin": lambda: _super(hub, "ws-a"),
         "superadmin-unselected": lambda: _super(hub)}[who]()
    walked = 0
    for method, path in _routes(c.app):
        if (method, path) in PLATFORM_ROUTES or (method, path) == SELF_AUTHENTICATED:
            continue
        if who == "superadmin-unselected" and not _owned(path):
            continue        # no workspace selected and none named: it is not ws-a's request
        r = c.request(method, _fill(path, hub))
        if cnapp_api.is_write_request(method, path):
            assert r.status_code == LOCKED, \
                f"{method} {path}: a write in a suspended workspace answered {r.status_code}"
            assert r.json()["detail"].startswith("workspace suspended"), (method, path, r.text)
            assert r.headers[cnapp_api.WORKSPACE_STATUS_HEADER] == "suspended"
            walked += 1
        else:
            assert r.status_code != LOCKED, \
                f"{method} {path}: a read was refused in a suspended workspace: {r.text}"
    assert walked > (40 if who == "superadmin-unselected" else 80),         f"only {walked} writes were walked"


@pytest.mark.parametrize("who", ["member", "superadmin", "superadmin-unselected"])
def test_every_route_refuses_in_an_archived_workspace(hub, who):
    _set(hub, "ws-a", "archived")
    c = {"member": lambda: _member(hub), "superadmin": lambda: _super(hub, "ws-a"),
         "superadmin-unselected": lambda: _super(hub)}[who]()
    walked = 0
    for method, path in _routes(c.app):
        if (method, path) in PLATFORM_ROUTES or (method, path) == SELF_AUTHENTICATED:
            continue
        if who == "superadmin-unselected" and not _owned(path):
            continue
        r = c.request(method, _fill(path, hub))
        if (method, path) == WORKSPACE_RECORD and who != "member":
            assert r.status_code == 200 and r.json()["status"] == "archived"
            continue
        assert r.status_code == LOCKED, \
            f"{method} {path}: an archived workspace answered {r.status_code}"
        assert r.json()["detail"].startswith("workspace archived"), (method, path, r.text)
        walked += 1
    assert walked > (300 if who != "superadmin-unselected" else 150), walked


def test_an_active_workspace_is_never_refused_for_its_status(hub):
    a = _member(hub)
    for method, path in _routes(a.app):
        if method == "GET":
            assert a.get(_fill(path, hub)).status_code != LOCKED, path


# ── who learns what ──────────────────────────────────────────────────────────
def test_another_tenant_learns_nothing_about_a_workspaces_status(hub):
    _set(hub, "ws-a", "archived")
    b = hub("ws-b")
    assert b.get(f"/accounts/{A_ACCT}").status_code == 404
    assert b.get(f"/scopes/{hub.scope_uid}").status_code == 404
    assert b.get("/workspaces/ws-a").status_code == 404
    assert b.get("/accounts").status_code == 200            # its own workspace is untouched
    assert b.post("/scans", json={"all": True}).status_code == 202
    # naming the archived workspace without being a member is the usual 403
    b.headers.update({"X-Workspace-Id": "ws-a"})
    r = b.get("/accounts")
    assert r.status_code == 403 and "archived" not in r.text


def test_a_suspended_workspace_is_readable_and_says_it_is_suspended(hub):
    _set(hub, "ws-a", "suspended")
    a = hub("ws-a")
    r = a.get("/accounts")
    assert r.status_code == 200 and A_ACCT in [x["account_id"] for x in r.json()]
    assert r.headers[cnapp_api.WORKSPACE_STATUS_HEADER] == "suspended"
    assert a.get(f"/scopes/{hub.scope_uid}").status_code == 200
    assert a.get("/workspaces/ws-a").json()["status"] == "suspended"
    # a read-only POST still answers
    assert a.post(f"/accounts/{A_ACCT}/graph/query", json={"query": "x"}).status_code != LOCKED
    # an auditor's write is refused for the status, not answered as a role problem
    r = hub("ws-a", role="auditor").post("/scans", json={"all": True})
    assert r.status_code == LOCKED and "workspace suspended" in r.json()["detail"]
    assert cnapp_api.WORKSPACE_STATUS_HEADER not in hub("ws-b").get("/accounts").headers


def test_only_a_platform_administrator_restores_and_then_everything_works(hub):
    _set(hub, "ws-a", "archived")
    a, root = hub("ws-a"), _super(hub)
    assert a.put("/workspaces/ws-a", json={"status": "active"}).status_code == 403
    assert a.get("/workspaces/ws-a").status_code == LOCKED
    assert "ws-a" in {w["workspace_id"]: w["status"] for w in root.get("/workspaces").json()}
    assert root.get("/workspaces/ws-a").json()["status"] == "archived"
    # the platform administrator is not exempt inside it
    assert _super(hub, "ws-a").get("/accounts").status_code == LOCKED
    assert root.get(f"/accounts/{A_ACCT}").status_code == LOCKED
    assert root.post(f"/accounts/{A_ACCT}/validate").status_code == LOCKED
    assert root.put("/workspaces/ws-a", json={"status": "active"}).status_code == 200
    assert a.get("/accounts").status_code == 200
    assert a.post("/scans", json={"all": True}).status_code == 202


def test_the_all_workspaces_view_leaves_an_archived_workspace_out(hub):
    root = _super(hub)
    assert {x["account_id"] for x in root.get("/accounts").json()} >= {A_ACCT, B_ACCT}
    assert hub.scope_uid in root.get("/scopes").text
    _set(hub, "ws-a", "archived")
    assert {x["account_id"] for x in root.get("/accounts").json()} == {B_ACCT}
    assert hub.scope_uid not in root.get("/scopes").text
    _set(hub, "ws-a", "suspended")                           # suspended stays readable
    assert {x["account_id"] for x in root.get("/accounts").json()} >= {A_ACCT, B_ACCT}


def test_a_superadmins_sweep_names_the_accounts_it_did_not_scan(hub):
    _set(hub, "ws-a", "suspended")
    r = _super(hub).post("/scans", json={"all": True})
    assert r.status_code == 202
    body = r.json()
    assert len(body["job_ids"]) == 1
    assert [h["account_id"] for h in body["held"]] == [A_ACCT]
    assert "workspace suspended" in body["held"][0]["reason"]
    svc = hub.service
    assert [j["account_id"] for j in svc.registry.list_scan_jobs()] == [B_ACCT]
    # an explicit id is not queued either, and is named
    r = _super(hub).post("/scans", json={"account_ids": [A_ACCT]})
    assert r.json()["job_ids"] == [] and r.json()["held"][0]["account_id"] == A_ACCT


def test_a_write_with_no_workspace_selected_is_refused_when_the_default_is_suspended(hub):
    _set(hub, "ws-default", "suspended")
    r = _super(hub).post("/trusted-ranges", json={"cidr": "10.0.0.0/8", "label": "x"})
    assert r.status_code == LOCKED and "workspace suspended" in r.json()["detail"]
    assert _super(hub).get("/accounts").status_code == 200


# ── the scheduler and the worker ─────────────────────────────────────────────
def test_the_scheduler_queues_nothing_for_a_suspended_workspace_and_says_so(hub):
    svc = hub.service
    for acct in (A_ACCT, B_ACCT):
        svc.set_scan_schedule(acct, "hourly")
    svc.scopes.set_connection_health(hub.connection_id, health="healthy", status="active")
    svc.scopes.set_scan_schedule(hub.scope_uid, "hourly")
    _set(hub, "ws-a", "suspended")
    held = svc.scans_held_by_workspace()
    assert {h["scope_uid"] for h in held} == {A_ACCT, hub.scope_uid}
    assert all(h["reason"].startswith("not scanned: workspace suspended") for h in held)
    queued = svc.schedule_due_scans()
    assert [svc.registry.get_scan_job(j)["account_id"] for j in queued] == [B_ACCT]
    assert svc.schedule_due_scope_scans() == []
    assert svc.scopes.list_scans(hub.scope_uid) == []
    # the schedule itself says why it is not running, to a caller who can still read it
    a = hub("ws-a")
    for uid in (A_ACCT, hub.scope_uid):
        state = a.get(f"/scopes/{uid}/schedule").json()
        assert state["next_due_at"] is None
        assert state["held"].startswith("not scanned: workspace suspended"), state
    _set(hub, "ws-a", "active")
    assert svc.scans_held_by_workspace() == []
    assert [svc.registry.get_scan_job(j)["account_id"]
            for j in svc.schedule_due_scans()] == [A_ACCT]
    assert len(svc.schedule_due_scope_scans()) == 1


def test_the_scheduler_tick_reports_what_it_held(hub):
    svc = hub.service
    svc.set_scan_schedule(A_ACCT, "hourly")
    _set(hub, "ws-a", "archived")
    tick = cnapp_worker.scheduler_tick(svc)
    assert tick["enqueued"] == [] and tick["ran"] == []
    assert [h["scope_uid"] for h in tick["held"]] == [A_ACCT]
    assert "workspace archived" in tick["held"][0]["reason"]


def test_a_job_queued_before_the_suspension_fails_with_the_reason_and_stores_nothing(hub):
    """Rule 2: a scan that did not run is a failed job that says why. It is never a
    finished scan, and it never replaces the stored result with an empty one."""
    svc = hub.service
    ran = []
    svc.session_factory = lambda aid: ran.append(aid)
    svc.scan_runner = lambda *a, **k: ran.append("scan")
    before = svc.results.get_latest(A_ACCT)
    jid = svc.trigger_scan([A_ACCT])[0]
    _set(hub, "ws-a", "suspended")
    done = cnapp_worker.drain_once(svc)
    assert [j["job_id"] for j in done] == [jid]
    assert done[0]["status"] == "error"
    assert done[0]["error"].startswith("not scanned: workspace suspended")
    assert ran == [], "the worker opened a session for a suspended workspace"
    assert svc.results.get_latest(A_ACCT) == before
    assert svc.registry.get_account(A_ACCT)["onboarding_status"] == "active", \
        "a suspension says nothing about the customer's trust"
    assert svc.registry.get_account(A_ACCT)["last_scan_at"] is None


def test_a_scope_job_queued_before_the_suspension_fails_with_the_reason(hub):
    svc = hub.service
    opened = []
    svc.scope_session_factory = lambda plugin, conn, uid: opened.append(uid)
    job = svc.trigger_scope_scan(hub.scope_uid, workspace_id="ws-a")
    _set(hub, "ws-a", "archived")
    done = cnapp_worker.drain_once(svc)
    assert done[0]["job_id"] == job["job_id"] and done[0]["status"] == "error"
    assert done[0]["error"].startswith("not scanned: workspace archived")
    assert opened == [] and svc.results.get_latest(hub.scope_uid) is None
    conn = svc.scopes.get_connection("ws-a", hub.connection_id)
    assert (conn["status"], conn["health"]) == ("pending", "unknown")
    with pytest.raises(ValueError, match="not scanned: workspace archived"):
        svc.trigger_scope_scan(hub.scope_uid, workspace_id="ws-a")


def test_a_denied_account_is_not_revalidated_while_its_workspace_is_suspended(hub):
    svc = hub.service
    calls = []
    svc.session_factory = lambda aid: calls.append(aid)
    svc.registry.set_onboarding_status(A_ACCT, "denied", 1)
    _set(hub, "ws-a", "suspended")
    out = cnapp_worker.revalidate_denied(svc)
    assert out == {"restored": [], "still_denied": []} and calls == []


# ── nothing is delivered ─────────────────────────────────────────────────────
def _with_connectors(hub):
    svc = hub.service
    sent = []
    svc._http_post = lambda *a, **k: sent.append((a, k)) or {"status": 200, "body": "{}"}
    return svc, sent


def test_a_verified_scm_delivery_is_refused_for_a_suspended_workspace():
    """The webhook has no session: its handler enforces the status, after the signature
    (an unsigned caller learns nothing) and before anything is written or dispatched."""
    import test_scm_hub as T
    from hub import cnapp_scm
    env = T.Env()
    conn = env.github()
    env.bind(conn)
    env.svc.update_workspace(T.WS_A, status="suspended")
    before = len(env.fake.calls)
    headers, body = T.gh_pr()
    with pytest.raises(cnapp_scm.ScmHeld, match="workspace suspended"):
        env.scm.receive_webhook("github", conn["connection_id"], headers, body)
    bad, _ = T.gh_pr(secret="some-other-secret-entirely")
    with pytest.raises(cnapp_scm.S.WebhookRejected):
        env.scm.receive_webhook("github", conn["connection_id"], bad, body)
    assert env.scm.store.deliveries(None) == [] and env.scm.store.runs(None) == []
    assert len(env.fake.calls) == before
    r = env.client().post(f"/scm/github/webhook?connection={conn['connection_id']}",
                          content=body, headers=headers)
    assert r.status_code == LOCKED and "workspace suspended" in r.json()["detail"]
    env.svc.update_workspace(T.WS_A, status="active")
    assert env.scm.receive_webhook("github", conn["connection_id"], headers, body) == {
        "outcome": "triggered", "runs": 1}
    # an open run of a workspace suspended afterwards is not closed or decorated
    env.svc.update_workspace(T.WS_A, status="suspended")
    env.now[0] += 86400
    calls = len(env.fake.calls)
    assert env.scm.sweep()["timed_out"] == 0 and len(env.fake.calls) == calls
    env.svc.update_workspace(T.WS_A, status="active")
    assert env.scm.sweep()["timed_out"] == 1


def test_no_notification_or_digest_leaves_a_suspended_workspace(hub):
    svc, sent = _with_connectors(hub)
    _set(hub, "ws-a", "suspended")
    out = svc.notify_account(A_ACCT)
    assert out["sent"] == 0 and out["held"].startswith("not delivered: workspace suspended")
    out = svc.notify_digest(A_ACCT, {"new": [], "resolved": []}, scan_id="s", scan_epoch=1)
    assert out["digested"] == 0 and "workspace suspended" in out["held"]
    assert sent == []
    assert "held" not in svc.notify_account(B_ACCT)


def test_a_report_schedule_is_skipped_with_the_reason_and_keeps_its_window(hub):
    svc, sent = _with_connectors(hub)
    from hub import cnapp_report_schedule as rs
    sched = rs.ReportSchedule(schedule_id="rs-1", workspace_id="ws-a", name="weekly",
                              template="executive", fmt="pdf", cadence="weekly",
                              connector_id="c-1", account_id=A_ACCT, enabled=True,
                              created_at=1, updated_at=1)
    _set(hub, "ws-a", "archived")
    out = svc._deliver_schedule(sched, event_id="e")
    assert out["status"] == "skipped" and out["retry"] is True
    assert out["detail"].startswith("not delivered: workspace archived")
    assert sent == []


def test_ticket_sync_and_scanner_pulls_make_no_call_for_a_suspended_workspace(hub):
    svc, sent = _with_connectors(hub)
    store = svc.connectors
    with svc.registry._be.transaction():
        store.upsert_connector("c-jira", now_epoch=1, type="jira", name="jira",
                               enabled=True, workspace_id="ws-a",
                               config={"base_url": "https://jira.example.invalid",
                                       "project": "SEC", "status_sync": True})
        svc.workspaces.bind_connector("c-jira", "ws-a", 1)
        store.upsert_connector("c-sonar", now_epoch=1, type="sonarqube", name="sonar",
                               enabled=True, workspace_id="ws-a",
                               config={"base_url": "https://sonar.example.invalid",
                                       "bindings": [{"account": A_ACCT, "project": "p"}]})
        svc.workspaces.bind_connector("c-sonar", "ws-a", 1)
    _set(hub, "ws-a", "suspended")
    out = svc.sync_ticket_status()
    assert out["held"] == 1 and out["connectors"] == 0
    out = svc.pull_scanner_connectors()
    assert out["held"] == 1 and out["connectors"] == 0 and out["results"] == []
    with pytest.raises(ValueError, match="not pulled: workspace suspended"):
        svc.pull_scanner_connectors(connector_id="c-sonar", force=True)
    assert sent == []


# ── the store and the local-accounts gate ────────────────────────────────────
def test_status_refusal_is_fail_closed_for_a_status_it_does_not_know():
    R = cnapp_workspace.status_refusal
    assert R("active", write=True) is None and R(None, write=True) is None
    assert R("suspended", write=False) is None
    assert R("suspended", write=True).startswith("workspace suspended")
    assert R("archived", write=False).startswith("workspace archived")
    assert R("frozen", write=False).startswith("workspace frozen")


def test_the_store_reads_the_status(hub):
    ws = hub.service.workspaces
    assert ws.status_of("ws-a") == "active" and ws.status_of("ws-nope") is None
    assert ws.inactive_workspaces() == {}
    _set(hub, "ws-a", "suspended")
    _set(hub, "ws-b", "archived")
    assert ws.inactive_workspaces() == {"ws-a": "suspended", "ws-b": "archived"}
    assert hub.service.workspace_block("ws-a", write=False) is None
    assert hub.service.owner_block("account_id", A_ACCT).startswith("workspace suspended")
    assert hub.service.owner_block("connection_id", hub.connection_id).startswith(
        "workspace suspended")
    assert hub.service.owner_block("account_id", B_ACCT, write=False).startswith(
        "workspace archived")


def test_local_accounts_are_not_managed_in_a_suspended_workspace(monkeypatch):
    """hub/cnapp_authn_api has its own workspace gate, so it has its own enforcement."""
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    from hub import cnapp_authn, cnapp_authn_api, cnapp_registry, cnapp_service
    from hub.cnapp_service import InMemoryResultStore
    from hub.cnapp_workspace import WorkspaceStore
    from store import aws_state, cnapp_backend
    root, password = "root@example", "CorrectHorseBattery9"
    path = os.path.join(tempfile.mkdtemp(), "users.db")
    be = cnapp_backend.backend_for(f"sqlite:///{path}", check_same_thread=False)
    store, workspaces = cnapp_authn.UserStore(be), WorkspaceStore(be)
    none = lambda *a, **k: None                                           # noqa: E731
    service = cnapp_service.PlatformService(
        registry=cnapp_registry.AccountRegistry(be), results=InMemoryResultStore(),
        hub_role_arn="", cfn_template_url="", secret_writer=none, secret_reader=none,
        state=aws_state.StateStore(be), workspaces=workspaces)
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_USER", root)
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_PASSWORD", password)
    cnapp_authn.bootstrap_admin(store, workspaces)
    app = cnapp_api.create_hosted_app(
        service, static_dir=None,
        current_principal=cnapp_authn_api.session_principal_dependency(store, workspaces),
        configure_api=lambda api: cnapp_authn_api.add_auth_routes(api, store, workspaces))
    workspaces.create_workspace("ws-a", name="ws-a", now_epoch=1)
    c = TestClient(app)
    assert c.post("/api/auth/login", json={"username": root,
                                           "password": password}).status_code == 200
    new = {"username": "new@a.example", "workspace_id": "ws-a", "role": "auditor"}
    workspaces.update_workspace("ws-a", status="suspended", now_epoch=2)
    r = c.post("/api/auth/users", json=new)
    assert r.status_code == LOCKED and "workspace suspended" in r.json()["detail"]
    assert c.get("/api/auth/users", params={"workspace_id": "ws-a"}).status_code == 200
    workspaces.update_workspace("ws-a", status="archived", now_epoch=3)
    r = c.get("/api/auth/users", params={"workspace_id": "ws-a"})
    assert r.status_code == LOCKED and "workspace archived" in r.json()["detail"]
    workspaces.update_workspace("ws-a", status="active", now_epoch=4)
    assert c.post("/api/auth/users", json=new).status_code == 201
