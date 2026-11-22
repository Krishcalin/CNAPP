"""Regression tests for the adversarial review of 2026-11-22.

One section per area, in the order the review filed them:

  * tenancy        a non-AWS scope resolves to the workspace that connected it
                   (connectors, notifications, authored controls); a credential_ref is a
                   workspace's own; a report schedule is one workspace's
  * identity       creating a pre-granted username, the must-change-password lock, the
                   unknown-user sign-in cost, a visibility restriction for a non-member
  * input, egress  the Grype message regex, a deeply nested SARIF document, a layer of
                   empty tar headers, an uncapped connector response
  * checks         Azure AZ-AGW-02 and flow-log retention, Kubernetes system namespaces
                   and K8S-RBAC-02, the report's "and N more resources"

The scorecard waiver fixes of the same review are covered in test_scorecards_api.py and
test_scorecard.py. Nothing here opens a socket: the hub is in memory, the HTTP seam is a
recorder, and the one test of the real HTTP helper swaps urllib's opener for a fake.
"""
import io
import json
import os
import sys
import tarfile
import tempfile
import time
import zlib
from types import SimpleNamespace

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as FA                                                  # noqa: E402
import _fake_k8s as FK                                                    # noqa: E402
from engine import aws_ingest, aws_sidescan, cnapp_report                 # noqa: E402
from engine import k8s_checks, k8s_core, k8s_source                       # noqa: E402
from engine.aws_graph import SecurityGraph                                # noqa: E402
from hub import cnapp_api, cnapp_application, cnapp_authn                 # noqa: E402
from hub import cnapp_connectors as cc                                    # noqa: E402
from hub import cnapp_customcontrol, cnapp_scopes                         # noqa: E402
from hub.cnapp_api import Principal                                       # noqa: E402
from hub.cnapp_registry import AccountRegistry                            # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService        # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                            # noqa: E402
from store import aws_state, cnapp_backend                                # noqa: E402

needs_fastapi = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

A_A, A_B, A_D = "111111111111", "222222222222", "999999999999"
SUB_A = "0b1f6471-1bf0-4dda-aec3-aaaa00000001"
SUB_NOBODY = "0b1f6471-1bf0-4dda-aec3-eeee00000005"
S_A = f"azure.sub.{SUB_A}"                  # an Azure subscription ws-a connected
S_NOBODY = f"azure.sub.{SUB_NOBODY}"        # a scope no workspace connected
TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
HOOK_A, HOOK_DEFAULT = "https://hooks.a.example/x", "https://hooks.default-tenant.example/x"


# ── a three-workspace hub, in memory ─────────────────────────────────────────
def _payload(owner, mark):
    """A stored scan: one FAIL finding and a graph with one role for a control to match."""
    role = (f"arn:aws:iam::{owner}:role/{mark}-role" if owner.isdigit()
            else f"//{owner}/identities/{mark}-identity")
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node(role, "IAMRole", name=f"{mark}-role")
    finding = {"check_id": "IAM-01", "severity": "HIGH", "status": "FAIL",
               "title": f"{mark} finding", "section": "IAM", "affected": [role], "count": 1,
               "distinct": 1, "compliance": {"NIST": "AC-2"}, "risk": f"{mark} risk text"}
    return {"account": owner, "region": "us-east-1", "posture_score": 70,
            "posture_grade": "C", "summary": {"PASS": 1, "FAIL": 1, "WARN": 0, "INFO": 0},
            "finding_catalog": [finding], "attack_paths": [], "choke_points": [],
            "graph_full": g.to_dict(), "graph": {"nodes": 2, "edges": 0},
            "results": [{"status": "FAIL", "check_id": "IAM-01", "section": "IAM",
                         "resource": role, "message": f"{mark} | role", "severity": "HIGH"}],
            "compliance_scorecard": {}, "coverage": {"complete": True}}


@pytest.fixture()
def hub():
    """ws-default, ws-a and ws-b with one AWS account each; ws-a also connected an Azure
    subscription (``S_A``). ``hub.sent`` records every outbound connector request."""
    reg = AccountRegistry.open(":memory:")
    be = reg._be
    ws = WorkspaceStore(be)
    for w in ("ws-default", "ws-a", "ws-b"):
        if ws.get_workspace(w) is None:
            ws.create_workspace(w, name=w, now_epoch=1)
    results = InMemoryResultStore()
    for acct, w, mark in ((A_A, "ws-a", "amark"), (A_B, "ws-b", "bmark"),
                          (A_D, "ws-default", "dmark")):
        reg.upsert_account(acct, now_epoch=1, alias=f"{mark}-alias")
        reg.set_onboarding_status(acct, "active", 1)
        reg.bind_account(acct, w, now_epoch=1)
        results.put(acct, _payload(acct, mark))

    sent, secrets_db = [], {}

    def http_post(url, *, headers, json_body=None, data=None, timeout=8.0, **kw):
        sent.append(url)
        return cc.HttpResp(200, "{}")

    def writer(name, val):
        secrets_db[f"secretsmanager://ow/{name}"] = val
        return f"secretsmanager://ow/{name}"

    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=writer, secret_reader=lambda r: secrets_db.get(r, "s3cr3t-value-xyz"),
        connectors=cc.ConnectorStore(be), state=aws_state.StateStore(be), workspaces=ws,
        http_post=http_post, smtp_send=lambda *a, **k: None,
        applications=cnapp_application.ApplicationStore(be, now=lambda: 1),
        custom_controls=cnapp_customcontrol.CustomControlStore(be, now=lambda: 1),
        scopes=cnapp_scopes.ScopeStore(be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1),
        clock=lambda: 5000)
    svc.scopes.create_connection("ws-a", {
        "provider": "azure", "environment": "public", "root_scope_kind": "sub",
        "root_scope_native_id": SUB_A, "auth_method": "federated_credential",
        "trust_binding": {"tenant_id": TENANT}, "display_name": "a-sub"})
    results.put(S_A, _payload(S_A, "ascope"))

    def client(subject, memberships=None, ws_id=None, superadmin=False):
        TestClient = pytest.importorskip("fastapi.testclient").TestClient
        p = Principal(subject=subject, memberships=memberships or {}, is_superadmin=superadmin)
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        if ws_id:
            c.headers.update({"X-Workspace-Id": ws_id})
        return c

    return SimpleNamespace(
        svc=svc, ws=ws, results=results, sent=sent, client=client,
        a_admin=lambda: client("alice", {"ws-a": "admin"}, "ws-a"),
        b_admin=lambda: client("bob", {"ws-b": "admin"}, "ws-b"),
        d_admin=lambda: client("dan", {"ws-default": "admin"}, "ws-default"),
        root=lambda ws_id=None: client("root", {}, ws_id, superadmin=True))


def _webhook_with_rule(admin, name, url):
    """An enabled webhook connector that routes every finding; returns its id."""
    r = admin.post("/connectors", json={"type": "webhook", "name": name,
                                        "config": {"url": url}, "secret": f"{name}-secret"})
    assert r.status_code == 201, r.text
    cid = r.json()["connector_id"]
    assert admin.post(f"/connectors/{cid}/enable", json={"enabled": True}).status_code == 200
    r = admin.post(f"/connectors/{cid}/rules",
                   json={"spec": {"name": "everything", "min_severity": "LOW"}})
    assert r.status_code == 201, r.text
    return cid


def _email_connector(admin, name):
    host = f"smtp.{name}.example"
    r = admin.post("/connectors", json={
        "type": "email", "name": name, "secret": "smtp-password-123",
        "config": {"smtp_host": host, "smtp_port": 587, "from_addr": f"ow@{host}",
                   "to": [f"soc@{name}.example"], "to_addrs": [f"soc@{name}.example"],
                   "recipients": [f"soc@{name}.example"]}})
    assert r.status_code == 201, r.text
    return r.json()["connector_id"]


def _schedule(connector_id, account_id=None, name="weekly posture"):
    return {"name": name, "template": "posture", "fmt": "pdf", "cadence": "daily",
            "connector_id": connector_id, "account_id": account_id}


# ── tenancy: a non-AWS scope belongs to the workspace that connected it ──────
@needs_fastapi
def test_a_rule_preview_for_an_azure_scope_names_only_its_own_workspaces_connector(hub):
    """A non-AWS scope resolved to ws-default, so the preview returned ws-default's connector."""
    default_cid = _webhook_with_rule(hub.d_admin(), "default-siem", HOOK_DEFAULT)
    own_cid = _webhook_with_rule(hub.a_admin(), "a-siem", HOOK_A)

    r = hub.a_admin().post("/connectors/rules/preview", json={"account_id": S_A})

    assert r.status_code == 200, r.text
    assert {row["connector_id"] for row in r.json()} == {own_cid}
    assert default_cid not in r.text and "default-siem" not in r.text


@needs_fastapi
def test_notifying_an_azure_scope_sends_nothing_through_ws_defaults_connector(hub):
    """The scope's findings were delivered through ws-default's webhook, signed with its secret."""
    _webhook_with_rule(hub.d_admin(), "default-siem", HOOK_DEFAULT)
    _webhook_with_rule(hub.a_admin(), "a-siem", HOOK_A)
    del hub.sent[:]

    r = hub.a_admin().post(f"/accounts/{S_A}/notify")

    assert r.status_code == 200, r.text
    assert hub.sent == [HOOK_A]                       # its own workspace's, and only that
    assert r.json()["sent"] == 1


@needs_fastapi
def test_an_azure_scope_with_no_connector_of_its_own_notifies_nobody(hub):
    """With no connector in ws-a, the scope's notification still went out through ws-default's."""
    _webhook_with_rule(hub.d_admin(), "default-siem", HOOK_DEFAULT)
    del hub.sent[:]
    admin = hub.a_admin()

    assert admin.post("/connectors/rules/preview", json={"account_id": S_A}).json() == []
    r = admin.post(f"/accounts/{S_A}/notify")

    assert r.status_code == 200, r.text
    assert r.json()["sent"] == 0 and hub.sent == []


@needs_fastapi
def test_a_scope_no_workspace_connected_resolves_to_no_connectors_at_all(hub):
    """An unconnected scope fell back to ws-default too, and used every connector it had."""
    _webhook_with_rule(hub.d_admin(), "default-siem", HOOK_DEFAULT)
    _webhook_with_rule(hub.a_admin(), "a-siem", HOOK_A)
    hub.results.put(S_NOBODY, _payload(S_NOBODY, "orphan"))
    del hub.sent[:]

    ws = hub.svc._account_ws(S_NOBODY)

    assert ws is not None, "None means EVERY workspace's connectors to the store"
    assert hub.svc._require_connectors().list_connectors(workspace_id=ws) == []
    assert hub.svc.preview_rules(S_NOBODY) == []
    assert hub.svc.notify_account(S_NOBODY)["sent"] == 0 and hub.sent == []


def test_an_azure_scope_resolves_to_the_workspace_that_connected_it(hub):
    """`_account_ws` looked a scope uid up in the accounts table and answered ws-default."""
    assert hub.svc._account_ws(S_A) == "ws-a"
    assert hub.svc._account_ws(A_A) == "ws-a"          # an AWS account: unchanged
    assert hub.svc._account_ws(A_D) == "ws-default"


@needs_fastapi
def test_another_workspaces_authored_control_never_reaches_an_azure_scopes_findings(hub):
    """ws-b's control (name, description, runbook) was applied to and returned with ws-a's scope."""
    r = hub.b_admin().post("/controls", json={
        "name": "B-INTERNAL-crown-roles", "query": {"kind": "IAMRole"}, "severity": "CRITICAL",
        "description": "tenant-B private note: project falcon roles",
        "remediation_cmd": "run b-internal-runbook.sh"})
    assert r.status_code == 201, r.text
    theirs = r.json()["id"]

    r = hub.client("audrey", {"ws-a": "auditor"}, "ws-a").get(f"/accounts/{S_A}/findings")

    assert r.status_code == 200, r.text
    assert "ascope finding" in r.text                  # the scope's own scan is what is read
    for leaked in ("B-INTERNAL", "tenant-B private", "b-internal-runbook", theirs):
        assert leaked not in r.text
    assert [f["check_id"] for f in r.json()] == ["IAM-01"]


@needs_fastapi
def test_an_azure_scopes_own_workspaces_authored_control_still_applies(hub):
    """Guards the fix above: the scope's own workspace's control must still be evaluated."""
    r = hub.a_admin().post("/controls", json={
        "name": "A-OWN-roles", "query": {"kind": "IAMRole"}, "severity": "HIGH",
        "description": "tenant-A own note"})
    assert r.status_code == 201, r.text
    own = r.json()["id"]
    theirs = hub.b_admin().post("/controls", json={
        "name": "B-INTERNAL-crown-roles", "query": {"kind": "IAMRole"},
        "severity": "CRITICAL"}).json()["id"]

    r = hub.client("audrey", {"ws-a": "auditor"}, "ws-a").get(f"/accounts/{S_A}/findings")

    assert r.status_code == 200, r.text
    by_id = {f["check_id"]: f for f in r.json()}
    assert by_id[f"CONTROL-{own}"]["risk"] == "tenant-A own note"
    assert f"CONTROL-{theirs}" not in by_id


@needs_fastapi
def test_a_scope_no_workspace_connected_gets_no_authored_control(hub):
    """An unresolved workspace read EVERY workspace's authored controls."""
    for who, ws_id in ((hub.a_admin, "ws-a"), (hub.b_admin, "ws-b")):
        assert who().post("/controls", json={
            "name": f"{ws_id}-control", "query": {"kind": "IAMRole"}}).status_code == 201

    names = {c.get("name") for c in hub.svc._controls_for_workspace_of(S_NOBODY)}

    assert not names & {"ws-a-control", "ws-b-control"}
    assert "ws-a-control" in {c.get("name") for c in hub.svc._controls_for_workspace_of(S_A)}


# ── tenancy: a credential_ref is the workspace's own ─────────────────────────
def _gcp_connection(project, ref):
    return {"provider": "gcp", "root_scope_kind": "project", "root_scope_native_id": project,
            "auth_method": "service_account_key", "credential_ref": ref,
            "trust_binding": {"service_account_email":
                              f"overwatch-reader@{project}.iam.gserviceaccount.com"}}


HUB_SECRET = "secretsmanager://overwatch/gcp-project-acme-prod"


@needs_fastapi
def test_a_workspace_admin_cannot_name_a_secret_in_the_hubs_own_namespace(hub):
    """Only the scheme was checked, so a tenant admin could scan with a secret minted for another."""
    r = hub.b_admin().post("/connections", json=_gcp_connection("acme-data", HUB_SECRET))

    assert r.status_code == 400, r.text
    assert hub.svc.scopes.list_connections("ws-b") == []


@needs_fastapi
def test_a_workspace_admin_cannot_name_a_secret_another_workspaces_connection_uses(hub):
    """A ref ws-a connected with was accepted for a ws-b connection, which then scanned as ws-a."""
    mine = "secretsmanager://ow/mine"
    assert hub.a_admin().post("/connections",
                              json=_gcp_connection("a-prod", mine)).status_code == 201

    r = hub.b_admin().post("/connections", json=_gcp_connection("b-data", mine))

    assert r.status_code == 400, r.text
    assert hub.svc.scopes.list_connections("ws-b") == []


@needs_fastapi
def test_both_credential_ref_refusals_read_the_same(hub):
    """A different message for a ref in use would tell a tenant which secrets exist."""
    mine = "secretsmanager://ow/mine"
    hub.a_admin().post("/connections", json=_gcp_connection("a-prod", mine))
    bob = hub.b_admin()

    in_use = bob.post("/connections", json=_gcp_connection("b-data", mine))
    reserved = bob.post("/connections", json=_gcp_connection("b-data", HUB_SECRET))

    assert in_use.status_code == reserved.status_code == 400
    assert in_use.json()["detail"] == reserved.json()["detail"]


@needs_fastapi
def test_a_workspace_admin_may_still_name_a_secret_of_their_own(hub):
    """Guards the refusals above: a ref of the workspace's own, new or reused, is accepted."""
    mine = "secretsmanager://ow/mine"
    alice = hub.a_admin()

    first = alice.post("/connections", json=_gcp_connection("a-prod", mine))
    again = alice.post("/connections", json=_gcp_connection("a-staging", mine))

    assert first.status_code == 201, first.text
    assert again.status_code == 201, again.text
    assert len(hub.svc.scopes.list_connections("ws-a", provider="gcp")) == 2


@needs_fastapi
def test_a_superadmin_is_not_restricted_in_the_credential_ref_they_name(hub):
    """Guards the refusals above: the platform operator wires the hub's own secrets by hand."""
    assert hub.a_admin().post("/connections", json=_gcp_connection(
        "a-prod", "secretsmanager://ow/mine")).status_code == 201
    root = hub.root("ws-b")

    reserved = root.post("/connections", json=_gcp_connection("b-data", HUB_SECRET))
    in_use = root.post("/connections",
                       json=_gcp_connection("b-other", "secretsmanager://ow/mine"))

    assert reserved.status_code == 201, reserved.text
    assert in_use.status_code == 201, in_use.text


# ── tenancy: a report schedule is one workspace's ────────────────────────────
@needs_fastapi
def test_a_superadmin_with_no_workspace_cannot_mix_two_workspaces_in_a_schedule(hub):
    """ws-b's report was scheduled through ws-a's mailbox under ws-default, visible to neither."""
    mailbox = _email_connector(hub.a_admin(), "a-mail")

    r = hub.root().post("/report-schedules", json=_schedule(mailbox, A_B))

    assert r.status_code == 400, r.text
    assert hub.svc.list_report_schedules(workspace_id=None) == []


@needs_fastapi
def test_a_superadmin_with_no_workspace_cannot_schedule_through_another_workspaces_connector(hub):
    """With no workspace selected the schedule was filed under ws-default with ws-a's connector."""
    mailbox = _email_connector(hub.a_admin(), "a-mail")
    root = hub.root()

    same_ws_account = root.post("/report-schedules", json=_schedule(mailbox, A_A))
    organisation = root.post("/report-schedules", json=_schedule(mailbox))

    assert same_ws_account.status_code == 400, same_ws_account.text
    assert organisation.status_code == 400, organisation.text
    assert hub.svc.list_report_schedules(workspace_id=None) == []


@needs_fastapi
def test_a_superadmin_with_no_workspace_cannot_send_another_workspaces_report_from_ws_default(hub):
    """A ws-default connector could carry ws-b's account report, on a schedule ws-b never saw."""
    mailbox = _email_connector(hub.d_admin(), "default-mail")

    r = hub.root().post("/report-schedules", json=_schedule(mailbox, A_B))

    assert r.status_code == 400, r.text
    assert hub.svc.list_report_schedules(workspace_id=None) == []


@needs_fastapi
def test_a_schedule_inside_one_workspace_still_works(hub):
    """Guards the refusals above: connector and account of one workspace are a valid schedule."""
    alice = hub.a_admin()
    mailbox = _email_connector(alice, "a-mail")
    default_mailbox = _email_connector(hub.d_admin(), "default-mail")

    own = alice.post("/report-schedules", json=_schedule(mailbox, A_A))
    own_scope = alice.post("/report-schedules", json=_schedule(mailbox, S_A, "azure posture"))
    selected = hub.root("ws-a").post("/report-schedules", json=_schedule(mailbox, A_A, "by root"))
    unselected = hub.root().post("/report-schedules",
                                 json=_schedule(default_mailbox, A_D, "default"))

    for r in (own, own_scope, selected, unselected):
        assert r.status_code == 201, r.text
    listed = {s["schedule_id"] for s in alice.get("/report-schedules").json()}
    assert {own.json()["schedule_id"], own_scope.json()["schedule_id"],
            selected.json()["schedule_id"]} <= listed
    assert unselected.json()["schedule_id"] not in listed


# ── identity: a visibility restriction names a real member ───────────────────
@pytest.fixture()
def restricting(hub):
    """ws-a with an admin, the auditor ``dave`` and one visibility group."""
    hub.ws.add_member("ws-a", "root-admin", role="admin", now_epoch=1)
    hub.ws.add_member("ws-a", "dave", role="auditor", now_epoch=1)
    admin = hub.client("root-admin", {"ws-a": "admin"}, "ws-a")
    g = admin.post("/workspaces/ws-a/visibility-groups",
                   json={"name": "team-vis", "members": [A_A]})
    assert g.status_code == 201, g.text
    return SimpleNamespace(hub=hub, admin=admin, group=g.json()["group_id"])


def _restricted(admin):
    rows = admin.get("/workspaces/ws-a/visibility-restrictions").json()
    return json.dumps(rows)


@needs_fastapi
@pytest.mark.parametrize("name", ["Dave", "DAVE", "nobody-at-all"])
def test_a_restriction_for_somebody_who_is_not_a_member_is_refused(restricting, name):
    """'Dave' for the member 'dave' answered 200 and restricted nobody: it failed open."""
    r = restricting.admin.put(f"/workspaces/ws-a/visibility-restrictions/{name}",
                              json={"group_ids": [restricting.group]})

    assert 400 <= r.status_code < 500, r.text
    assert name not in _restricted(restricting.admin)
    # ... and the real member is as unrestricted as before
    dave = restricting.hub.client("dave", {"ws-a": "auditor"}, "ws-a")
    assert dave.get(f"/accounts/{S_A}/findings").status_code == 200       # outside the group


@needs_fastapi
def test_a_restriction_for_a_real_member_still_works(restricting):
    """Guards the refusal above: the exact member name is restricted to the group."""
    r = restricting.admin.put("/workspaces/ws-a/visibility-restrictions/dave",
                              json={"group_ids": [restricting.group]})

    assert r.status_code == 200, r.text
    assert "dave" in _restricted(restricting.admin)
    dave = restricting.hub.client("dave", {"ws-a": "auditor"}, "ws-a")
    assert dave.get(f"/accounts/{A_A}/findings").status_code == 200       # in the group
    assert dave.get(f"/accounts/{S_A}/findings").status_code == 404       # outside it


# ── identity: local accounts ─────────────────────────────────────────────────
ROOT_USER, ROOT_PASSWORD = "root@example", "CorrectHorseBattery9"
ALICE, ALICE_PASSWORD = "alice@a.example", "AVeryLongPassword12"


@pytest.fixture()
def signin(monkeypatch):
    """A hosted hub with local sign-in: a platform superadmin, and ``alice`` who
    administers ws-a only. ``login(user, password)`` returns a signed-in client."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from hub import cnapp_authn_api, cnapp_registry, cnapp_service
    path = os.path.join(tempfile.mkdtemp(), "users.db")
    be = cnapp_backend.backend_for(f"sqlite:///{path}", check_same_thread=False)
    store, workspaces = cnapp_authn.UserStore(be), WorkspaceStore(be)
    unavailable = lambda *a, **k: None                        # noqa: E731
    service = cnapp_service.PlatformService(
        registry=cnapp_registry.AccountRegistry(be), results=InMemoryResultStore(),
        hub_role_arn="", cfn_template_url="", secret_writer=unavailable,
        secret_reader=unavailable, state=aws_state.StateStore(be), workspaces=workspaces)
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_USER", ROOT_USER)
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_PASSWORD", ROOT_PASSWORD)
    cnapp_authn.bootstrap_admin(store, workspaces)
    app = cnapp_api.create_hosted_app(
        service, static_dir=None,
        current_principal=cnapp_authn_api.session_principal_dependency(store, workspaces),
        configure_api=lambda api: cnapp_authn_api.add_auth_routes(api, store, workspaces))
    for w in ("ws-a", "ws-b"):
        workspaces.create_workspace(w, name=w, now_epoch=1)
    store.create_new_user(ALICE, ALICE_PASSWORD)
    # alice has chosen her own password: an admin on an issued one manages nobody
    # (review 2026-11-22 follow-up, RF-2)
    store.set_password(ALICE, ALICE_PASSWORD)
    workspaces.add_member("ws-a", ALICE, role="admin", added_by=ROOT_USER, now_epoch=1)

    def login(username, password):
        c = TestClient(app)
        r = c.post("/api/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        return c

    return SimpleNamespace(app=app, store=store, workspaces=workspaces, login=login)


def _create(client, username, workspace_id="ws-a", role="auditor"):
    return client.post("/api/auth/users", json={
        "username": username, "workspace_id": workspace_id, "role": role})


def test_creating_a_username_that_holds_a_role_in_another_workspace_is_refused(signin):
    """A workspace admin created the account, got its password, and with it ws-b's admin role."""
    signin.workspaces.add_member("ws-b", "carol@b.example", role="admin",
                                 added_by=ROOT_USER, now_epoch=1)

    r = _create(signin.login(ALICE, ALICE_PASSWORD), "carol@b.example")

    assert r.status_code == 409, r.text
    assert "password" not in r.json()
    assert signin.store.get_user("carol@b.example") is None
    assert "ws-a" not in signin.workspaces.principal_memberships("carol@b.example")
    assert "ws-b" not in r.text                        # the caller is not in that workspace


def test_creating_a_username_that_holds_a_platform_admin_row_is_refused(signin):
    """A platform-admin row with no account yet made its creator a platform superadmin."""
    signin.workspaces.add_platform_admin("ops@platform.example", now_epoch=1)

    r = _create(signin.login(ALICE, ALICE_PASSWORD), "ops@platform.example")

    assert r.status_code == 409, r.text
    assert "password" not in r.json()
    assert signin.store.get_user("ops@platform.example") is None


def test_a_username_with_no_prior_grant_is_still_created(signin):
    """Guards the refusals above: a fresh name, and one pre-granted in the admin's own workspace."""
    signin.workspaces.add_member("ws-a", "invited@a.example", role="auditor",
                                 added_by=ALICE, now_epoch=1)
    alice = signin.login(ALICE, ALICE_PASSWORD)

    fresh = _create(alice, "priya@a.example", role="analyst")
    invited = _create(alice, "invited@a.example")

    assert fresh.status_code == 201, fresh.text
    assert invited.status_code == 201, invited.text
    assert signin.workspaces.principal_memberships("priya@a.example") == {"ws-a": "analyst"}
    signin.login("priya@a.example", fresh.json()["password"])


def test_a_superadmin_may_create_a_username_that_already_holds_a_grant(signin):
    """Guards the refusals above: a platform superadmin is who the refusal sends people to."""
    signin.workspaces.add_member("ws-b", "carol@b.example", role="admin",
                                 added_by=ROOT_USER, now_epoch=1)

    r = _create(signin.login(ROOT_USER, ROOT_PASSWORD), "carol@b.example")

    assert r.status_code == 201, r.text


def test_an_account_that_must_change_its_password_reaches_no_gated_route(signin):
    """Only the console locked the account to the change form; the API served its full role."""
    issued = _create(signin.login(ALICE, ALICE_PASSWORD), "priya@a.example",
                     role="admin").json()["password"]
    priya = signin.login("priya@a.example", issued)
    priya.headers.update({"X-Workspace-Id": "ws-a"})

    me = priya.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["must_change_password"] is True
    for method, path in (("GET", "/api/roles"), ("GET", "/api/accounts"),
                         ("GET", "/api/connectors"), ("GET", "/api/workspaces/ws-a/members")):
        r = priya.request(method, path)
        assert r.status_code in (401, 403), f"{method} {path} -> {r.status_code} {r.text[:200]}"
    # an admin write, which the issued role would otherwise allow
    assert priya.post("/api/workspaces/ws-a/members",
                      json={"principal": "mallory", "role": "admin"}).status_code in (401, 403)
    assert "mallory" not in signin.workspaces.principal_memberships("mallory")
    assert signin.workspaces.member_role("ws-a", "mallory") is None


def test_changing_the_password_opens_the_gated_routes(signin):
    """Guards the lock above: the same account, on the same route, once the password is its own."""
    issued = _create(signin.login(ALICE, ALICE_PASSWORD), "priya@a.example",
                     role="analyst").json()["password"]
    priya = signin.login("priya@a.example", issued)
    priya.headers.update({"X-Workspace-Id": "ws-a"})
    assert priya.get("/api/roles").status_code in (401, 403)

    own = "MyOwnLongPassword42"
    assert priya.post("/api/auth/password", json={
        "username": "priya@a.example", "current_password": issued,
        "new_password": own}).status_code == 200
    priya = signin.login("priya@a.example", own)
    priya.headers.update({"X-Workspace-Id": "ws-a"})

    assert priya.get("/api/auth/me").json()["must_change_password"] is False
    assert priya.get("/api/roles").status_code == 200


def test_an_unknown_user_costs_one_password_verification_and_no_fresh_hash(monkeypatch):
    """An unknown name hashed a dummy AND verified it on every attempt: twice a known name's time."""
    path = os.path.join(tempfile.mkdtemp(), "t.db")
    store = cnapp_authn.UserStore(cnapp_backend.backend_for(f"sqlite:///{path}"))
    store.create_user("realuser", "correct-horse-battery-staple")
    monkeypatch.setattr(cnapp_authn, "_DUMMY_HASH", None, raising=False)
    calls = {"hash": 0, "verify": 0}
    real_hash = cnapp_authn.aws_authn.hash_password
    real_verify = cnapp_authn.aws_authn.verify_password

    def counting_hash(*a, **k):
        calls["hash"] += 1
        return real_hash(*a, **k)

    def counting_verify(*a, **k):
        calls["verify"] += 1
        return real_verify(*a, **k)

    monkeypatch.setattr(cnapp_authn.aws_authn, "hash_password", counting_hash)
    monkeypatch.setattr(cnapp_authn.aws_authn, "verify_password", counting_verify)

    for attempt in (1, 2):
        with pytest.raises(cnapp_authn.AuthError):
            store.authenticate("nosuchuser", "wrong-password-000")
        assert calls["verify"] == attempt              # the work factor, once per attempt
    assert calls["hash"] <= 1                          # the dummy is made once per process

    # the same cost as a known user with a wrong password: one verification, no hash
    calls.update(hash=0, verify=0)
    with pytest.raises(cnapp_authn.AuthError):
        store.authenticate("realuser", "wrong-password-000")
    assert calls == {"hash": 0, "verify": 1}


# ── input: the Grype message, a deep document, a layer of empty headers ──────
def _grype_sarif(message):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Grype", "rules": [{"id": "CVE-2021-23337-lodash"}]}},
        "results": [{"ruleId": "CVE-2021-23337-lodash", "message": {"text": message}}]}]}


def test_a_message_of_repeated_package_markers_parses_in_linear_time():
    """`[^,]+` rescanned to the end from every "package:": 320 KB took 20 s with the GIL held."""
    hostile = "package:" * 40_000
    began = time.perf_counter()

    aws_ingest._sarif_pkg_generic({"message": {"text": hostile}}, {})
    aws_ingest.parse_document(_grype_sarif(hostile))

    assert time.perf_counter() - began < 2.0


def test_a_normal_grype_message_still_yields_the_package_and_its_version():
    """Guards the bound above: the one-line Grype shape is still read."""
    msg = "A high vulnerability in npm package: lodash, version 4.17.15 was found"

    name, installed, _fixed = aws_ingest._sarif_pkg_generic({"message": {"text": msg}}, {})

    assert (name, installed) == ("lodash", "4.17.15")


def _nested(depth):
    doc = leaf = {}
    for _ in range(depth):
        leaf["properties"] = {}
        leaf = leaf["properties"]
    return doc


def _deep_sarif(depth=3000):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "deep", "rules": []}},
        "results": [{"ruleId": "X", "message": {"text": "m"}, "properties": _nested(depth)}]}]}


def test_a_deeply_nested_document_is_a_value_error_not_a_recursion_error(hub):
    """A SARIF nested ~3000 deep raised RecursionError out of ingest: a 503, not a 400."""
    with pytest.raises(ValueError):
        hub.svc.ingest_document(A_A, doc=_deep_sarif())


def test_a_layer_of_empty_tar_headers_stops_at_the_entry_cap(monkeypatch):
    """`getmembers()` built a TarInfo for every header before the cap was looked at (450 MiB)."""
    ti = tarfile.TarInfo("a")
    ti.size = 0
    header = ti.tobuf(tarfile.USTAR_FORMAT)
    n = 200_000
    co = zlib.compressobj(6, zlib.DEFLATED, 31)                   # gzip framing
    blob = co.compress(header * n) + co.compress(b"\0" * 1024) + co.flush()
    listed, read = [], []
    real_getmembers, real_next = tarfile.TarFile.getmembers, tarfile.TarFile.next

    def getmembers(self):
        listed.append(1)
        return real_getmembers(self)

    def next_(self):
        read.append(1)
        return real_next(self)

    monkeypatch.setattr(tarfile.TarFile, "getmembers", getmembers)
    monkeypatch.setattr(tarfile.TarFile, "next", next_)
    stats = {}
    began = time.perf_counter()

    aws_sidescan.merge_layers([blob], max_entries=1000, stats=stats)

    assert stats.get("truncated") is True
    assert listed == [], "every header of the layer was materialised before the cap"
    assert len(read) <= 1000 + 2, f"{len(read)} headers read for a cap of 1000"
    assert time.perf_counter() - began < 5.0


def test_a_layer_under_the_entry_cap_is_still_merged_whole():
    """Guards the streaming read above: an ordinary layer keeps every file, untruncated."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (("etc/os-release", b"ID=alpine\n"), ("app/main.py", b"print(1)\n")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    stats = {}

    merged = aws_sidescan.merge_layers([buf.getvalue()], max_entries=1000, stats=stats)

    assert merged == {"/etc/os-release": b"ID=alpine\n", "/app/main.py": b"print(1)\n"}
    assert not stats.get("truncated")


# ── egress: a connector response is never read whole ─────────────────────────
class _Body:
    """A response that would never end: it records how much each read asked for."""
    status = 200

    def __init__(self):
        self.asked = []

    def read(self, n=None):
        self.asked.append(n)
        return b"x" * (64 if n is None else min(int(n), 64))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


def _fake_opener(monkeypatch, opened):
    """Swap urllib's opener for one that answers with ``opened(request)``; no socket."""
    import urllib.request
    monkeypatch.setattr(cc, "_is_blocked_host", lambda host: False)       # no DNS lookup
    monkeypatch.setattr(urllib.request, "build_opener",
                        lambda *handlers: SimpleNamespace(open=lambda req, timeout=None:
                                                          opened(req)))


def test_a_connector_response_is_read_to_one_mebibyte_when_no_cap_is_named(monkeypatch):
    """With no max_bytes the body was buffered whole: an endless reply was held in memory."""
    body = _Body()
    _fake_opener(monkeypatch, lambda req: body)

    resp = cc.default_http_post("https://hooks.a.example/x", headers={}, json_body={"a": 1})

    assert resp.status_code == 200
    assert body.asked == [1 << 20]


def test_a_connector_error_body_is_read_to_one_mebibyte_when_no_cap_is_named(monkeypatch):
    """A 4xx/5xx body was read whole too; it is the same tenant-chosen endpoint."""
    import urllib.error
    body = _Body()

    def refuse(req):
        raise urllib.error.HTTPError(req.full_url, 500, "boom", {}, body)

    _fake_opener(monkeypatch, refuse)

    resp = cc.default_http_post("https://hooks.a.example/x", headers={}, json_body={"a": 1})

    assert resp.status_code == 500
    assert body.asked == [1 << 20]


def test_a_callers_own_response_cap_is_still_enforced(monkeypatch):
    """Guards the default above: an explicit max_bytes still refuses a larger body."""
    body = _Body()
    _fake_opener(monkeypatch, lambda req: body)

    with pytest.raises(ValueError):
        cc.default_http_post("https://hooks.a.example/x", headers={}, json_body={},
                             max_bytes=16)
    assert body.asked == [17]


# ── checks: Azure ────────────────────────────────────────────────────────────
def _azure_rows(estate, check_id):
    """Evaluate a fake subscription holding ``estate``; (status, message) per row of one check."""
    from engine import azure_arm, azure_checks, azure_inventory
    snap = azure_inventory.collect(FA.FakeResourceGraph(estate, subscriptions=(FA.SUB,)),
                                   FA.SCOPE, clock=lambda: 1793750400.0)
    azure_arm.collect(FA.FakeArm({}), snap)
    return [(r.status, r.message) for r in azure_checks.evaluate(snap).results
            if r.check_id == check_id]


def _gateway_with_ssl_profile(listed_min_version=None):
    """A gateway whose listener names the SSL profile ``strict``; the record lists that
    profile only when a minimum protocol version is given."""
    gw = FA.app_gateway("gw")
    pid = FA.agw_id("gw", "sslProfiles", "strict")
    for listener in gw["properties"]["httpListeners"]:
        listener["properties"]["sslProfile"] = {"id": pid}
    if listed_min_version:
        gw["properties"]["sslProfiles"] = [{"id": pid, "name": "strict", "properties": {
            "sslPolicy": {"policyType": "Custom", "minProtocolVersion": listed_min_version}}}]
    return gw


def test_a_gateway_whose_listeners_name_an_unlisted_ssl_profile_is_not_evaluated():
    """The unread profile was dropped, no policy was left, and `min()` of nothing raised out of the scope's evaluation."""
    gw = _gateway_with_ssl_profile()
    assert not gw["properties"].get("sslProfiles")

    rows = _azure_rows({"app_gateway": [gw]}, "AZ-AGW-02")

    assert [status for status, _ in rows] == ["WARN"]
    assert "NOT EVALUATED" in rows[0][1] and "strict" in rows[0][1]


def test_a_gateway_with_a_listed_ssl_profile_is_still_judged():
    """Guards the WARN above: a profile the record DOES carry is read, weak or strong."""
    strong = _azure_rows({"app_gateway": [_gateway_with_ssl_profile("TLSv1_2")]}, "AZ-AGW-02")
    weak = _azure_rows({"app_gateway": [_gateway_with_ssl_profile("TLSv1_0")]}, "AZ-AGW-02")

    assert [status for status, _ in strong] == ["PASS"]
    assert [status for status, _ in weak] == ["FAIL"]


def _nsg_flow_log(**kw):
    return FA.flow_log("f", FA.rid("Microsoft.Network/networkSecurityGroups", "nsg-a"), **kw)


def test_a_flow_log_with_no_retention_policy_reported_is_not_evaluated():
    """An absent retentionPolicy read as "no policy, kept forever": a PASS the record never stated."""
    fl = _nsg_flow_log()
    del fl["properties"]["retentionPolicy"]

    rows = _azure_rows({"flow_logs": [fl]}, "AZ-NET-01")

    assert [status for status, _ in rows] == ["WARN"]
    assert "NOT EVALUATED" in rows[0][1] and "retentionPolicy" in rows[0][1]


def test_a_flow_log_whose_retention_policy_is_disabled_still_passes():
    """Guards the WARN above: a REPORTED policy that is off keeps the records, which is a PASS."""
    bare = _nsg_flow_log()
    bare["properties"]["retentionPolicy"] = {"enabled": False}
    with_days = _nsg_flow_log(days=7, retention=False)

    assert [s for s, _ in _azure_rows({"flow_logs": [bare]}, "AZ-NET-01")] == ["PASS"]
    assert [s for s, _ in _azure_rows({"flow_logs": [with_days]}, "AZ-NET-01")] == ["PASS"]


# ── checks: Kubernetes ───────────────────────────────────────────────────────
def _k8s_scan(objects):
    t = FK.FakeApiServer(objects)
    return k8s_checks.evaluate(k8s_source.collect(t),
                               k8s_source.ClusterInfo(FK.UID, "v1.30.4", "generic"))


def _k8s(sc, cid, status):
    return {r.resource for r in sc.results if r.check_id == cid and r.status == status}


@pytest.mark.parametrize("namespace, system", [
    ("kube-system", True), ("kube-public", True), ("kube-node-lease", True),
    ("kube-monitoring", False), ("kube-", False), ("kube-system-2", False),
    ("default", False), ("", False), (None, False)])
def test_only_kubernetes_three_namespaces_are_system_namespaces(namespace, system):
    """Any `kube-` prefix counted, so an operator's `kube-monitoring` was skipped by every check."""
    assert k8s_core.is_system_namespace(namespace) is system


def test_a_privileged_hostpath_pod_in_an_operators_kube_namespace_fails_the_pod_check():
    """A privileged hostPath pod in `kube-monitoring` left K8S-POD-01 a PASS."""
    agent = FK.pod("agent", "kube-monitoring", host_network=True, host_pid=True,
                   privileged=True, volumes=[{"name": "h", "hostPath": {"path": "/"}}])
    sc = _k8s_scan(FK.merge(FK.builtins(), {
        "namespaces": [FK.ns("kube-monitoring"), FK.ns("app")],
        "pods": [agent, FK.hardened("web", "app")]}))

    failed = _k8s(sc, "K8S-POD-01", "FAIL")

    assert failed == {f"k8s:{FK.UID}:kube-monitoring:Pod:agent"}
    # Kubernetes' own privileged pod in kube-system is still not the operator's finding
    assert not any(":kube-system:" in r for r in failed)


def _cluster_admin_binding(*extra_subjects):
    estate = FK.builtins()
    estate["clusterrolebindings"][0] = FK.crb(
        "cluster-admin", "cluster-admin", FK.group("system:masters"), *extra_subjects,
        builtin=True)
    assert estate["clusterrolebindings"][0]["metadata"]["labels"] == \
        {"kubernetes.io/bootstrapping": "rbac-defaults"}
    return estate


def test_a_user_added_to_the_builtin_cluster_admin_binding_is_found():
    """The bootstrap label hid the whole binding, so a user added to it was never reported."""
    sc = _k8s_scan(_cluster_admin_binding(FK.user("eve@example.com")))

    rows = [r for r in sc.results if r.check_id == "K8S-RBAC-02" and r.status == "FAIL"]

    assert {r.resource for r in rows} == {f"k8s:{FK.UID}:_:ClusterRoleBinding:cluster-admin"}
    assert any("eve@example.com" in r.message for r in rows)
    assert not any("system:masters" in r.message for r in rows)


def test_the_unmodified_builtin_cluster_admin_binding_is_not_a_finding():
    """Guards the finding above: Kubernetes' own system:masters grant stays unreported."""
    sc = _k8s_scan(_cluster_admin_binding())

    assert _k8s(sc, "K8S-RBAC-02", "FAIL") == set()


# ── the report: "and N more resources" ───────────────────────────────────────
def _evidence(*resources):
    return [{"resource": r, "message": f"finding on {r or 'the account'}"} for r in resources]


def test_an_account_level_first_row_is_not_counted_as_one_of_the_resources():
    """The row shown named no resource but was subtracted anyway: "and 2 more" with 3 left."""
    text = cnapp_report._found({"distinct": 3, "evidence": _evidence(
        None, "arn:aws:s3:::one", "arn:aws:s3:::two", "arn:aws:s3:::three")})

    assert "and 3 more resources" in text


def test_a_first_row_that_names_a_resource_is_one_of_the_distinct_count():
    """Guards the count above: the resource shown is not also counted as "more"."""
    text = cnapp_report._found({"distinct": 3, "evidence": _evidence(
        "arn:aws:s3:::one", "arn:aws:s3:::two", "arn:aws:s3:::three")})

    assert "and 2 more resources" in text


def test_without_a_distinct_count_the_named_rows_are_what_is_counted():
    """With no `distinct`, every row but the first counted, account-level rows included."""
    account_first = cnapp_report._found({"evidence": _evidence(
        None, "arn:aws:s3:::one", "arn:aws:s3:::two", "arn:aws:s3:::three")})
    resource_first = cnapp_report._found({"evidence": _evidence(
        "arn:aws:s3:::one", None, "arn:aws:s3:::two")})

    assert "and 3 more resources" in account_first
    assert "and 1 more resource)" in resource_first
