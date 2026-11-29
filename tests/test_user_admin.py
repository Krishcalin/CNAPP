"""Creating a local account and granting it a role — the half that was missing.

Before this, a role could be granted to any principal string and that principal
had no way to sign in: nothing exposed `UserStore.create_user`, and
`bootstrap_admin` runs once against an empty table. Authorisation was complete
and identity was a dead end, so the RBAC granted authority to people who could
not arrive.
"""
from __future__ import annotations

import os
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state
from hub import cnapp_api
from hub import cnapp_authn
from hub import cnapp_authn_api
from store import cnapp_backend
from hub import cnapp_registry
from hub import cnapp_service
from hub import cnapp_workspace

ROOT_USER, ROOT_PASSWORD = "root@example", "CorrectHorseBattery9"


@pytest.fixture()
def hub(monkeypatch):
    path = os.path.join(tempfile.mkdtemp(), "users.db")
    be = cnapp_backend.backend_for(f"sqlite:///{path}", check_same_thread=False)
    store = cnapp_authn.UserStore(be)
    workspaces = cnapp_workspace.WorkspaceStore(be)
    unavailable = lambda *a, **k: None                        # noqa: E731
    service = cnapp_service.PlatformService(
        registry=cnapp_registry.AccountRegistry(be),
        results=cnapp_service.InMemoryResultStore(),
        hub_role_arn="", cfn_template_url="",
        secret_writer=unavailable, secret_reader=unavailable,
        state=aws_state.StateStore(be), workspaces=workspaces)

    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_USER", ROOT_USER)
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_PASSWORD", ROOT_PASSWORD)
    cnapp_authn.bootstrap_admin(store, workspaces)

    app = cnapp_api.create_hosted_app(
        service, static_dir=None,
        current_principal=cnapp_authn_api.session_principal_dependency(
            store, workspaces),
        configure_api=lambda api: cnapp_authn_api.add_auth_routes(
            api, store, workspaces))
    return app, store, workspaces


def _admin(app) -> TestClient:
    client = TestClient(app)
    assert client.post("/api/auth/login", json={
        "username": ROOT_USER, "password": ROOT_PASSWORD}).status_code == 200
    return client


# ── the whole point: an account AND a role, in one act ──────────────────────
def test_creating_a_person_grants_the_role_in_the_same_call(hub):
    app, _store, _ws = hub
    client = _admin(app)
    r = client.post("/api/auth/users", json={
        "username": "priya@acme.example", "role": "analyst",
        "display_name": "Priya"})
    assert r.status_code == 201
    body = r.json()
    assert body["role"] == "analyst"
    assert body["must_change_password"] is True
    assert body["password"]


def test_the_new_person_can_actually_sign_in(hub):
    """THE GAP THIS CLOSES. A role granted to somebody who cannot authenticate
    is authority handed to nobody."""
    app, _store, _ws = hub
    created = _admin(app).post("/api/auth/users", json={
        "username": "priya@acme.example", "role": "analyst"}).json()

    theirs = TestClient(app)
    assert theirs.post("/api/auth/login", json={
        "username": "priya@acme.example",
        "password": created["password"]}).status_code == 200
    me = theirs.get("/api/auth/me").json()
    assert me["memberships"] == {"ws-default": "analyst"}
    assert me["must_change_password"] is True


def test_the_new_person_has_exactly_their_role(hub):
    app, _store, _ws = hub
    created = _admin(app).post("/api/auth/users", json={
        "username": "priya@acme.example", "role": "analyst"}).json()
    theirs = TestClient(app)
    theirs.post("/api/auth/login", json={"username": "priya@acme.example",
                                         "password": created["password"]})
    # The issued password is somebody else's knowledge until its owner changes it, and
    # the server now holds the account to that (adversarial review 2026-11-22): no role
    # is exercised before the change. The role is theirs once they have picked their own.
    assert theirs.get("/api/roles").status_code == 403
    own = "MyOwnLongPassword42"
    assert theirs.post("/api/auth/password", json={
        "username": "priya@acme.example", "current_password": created["password"],
        "new_password": own}).status_code == 200
    theirs = TestClient(app)
    theirs.post("/api/auth/login", json={"username": "priya@acme.example", "password": own})
    assert theirs.get("/api/roles").status_code == 200          # can read
    # cannot create users: that is admin, and this is the boundary the whole
    # feature turns on.
    assert theirs.post("/api/auth/users", json={
        "username": "someone@else.example", "role": "admin"}).status_code == 403


# ── the instance-wide username hazard ───────────────────────────────────────
def test_creating_an_existing_username_is_refused_not_upserted(hub):
    """`UserStore.create_user` is an UPSERT keyed on username, and usernames are
    INSTANCE-WIDE while workspaces are not. Reusing it here would let one
    workspace's admin silently RESET another workspace's user's password and
    take their account."""
    app, _store, _ws = hub
    client = _admin(app)
    first = client.post("/api/auth/users", json={
        "username": "priya@acme.example", "role": "analyst"}).json()
    again = client.post("/api/auth/users", json={
        "username": "priya@acme.example", "role": "admin"})
    assert again.status_code == 409
    assert "already exists" in again.json()["detail"]

    # and the original password still works — nothing was overwritten
    theirs = TestClient(app)
    assert theirs.post("/api/auth/login", json={
        "username": "priya@acme.example",
        "password": first["password"]}).status_code == 200


def test_create_new_user_refuses_a_duplicate_at_the_store(hub):
    app, store, _ws = hub
    store.create_new_user("dup@example", "AVeryLongPassword12")
    with pytest.raises(ValueError):
        store.create_new_user("dup@example", "AnotherLongPassword12")


# ── half-states are rolled back, not left behind ────────────────────────────
def test_a_failed_grant_rolls_the_account_back(hub, monkeypatch):
    """No transaction spans the two stores, and the half-state is the worse
    one: an account with no role signs in and sees nothing, while the
    operator's obvious retry hits the duplicate-username refusal and reads as a
    different fault entirely."""
    app, store, workspaces = hub

    def explode(*_a, **_k):
        raise RuntimeError("workspace store is down")

    monkeypatch.setattr(workspaces, "add_member", explode)
    r = _admin(app).post("/api/auth/users", json={
        "username": "ghost@acme.example", "role": "analyst"})
    assert r.status_code == 500
    assert "was removed again" in r.json()["detail"]
    assert store.get_user("ghost@acme.example") is None


# ── validation and the self-lockout guards ──────────────────────────────────
def test_an_unknown_role_is_refused_with_the_options(hub):
    r = _admin(hub[0]).post("/api/auth/users", json={
        "username": "x@y.example", "role": "wizard"})
    assert r.status_code == 400
    assert "auditor" in r.json()["detail"]


def test_a_username_is_required(hub):
    assert _admin(hub[0]).post("/api/auth/users", json={
        "username": "  ", "role": "auditor"}).status_code == 400


def test_you_cannot_disable_your_own_account(hub):
    """The API would allow it and the result is an administrator who cannot
    sign in to undo it."""
    r = _admin(hub[0]).post(f"/api/auth/users/{ROOT_USER}/status",
                            json={"status": "disabled"})
    assert r.status_code == 400
    assert "your own account" in r.json()["detail"]


def test_disabling_someone_else_works_and_stops_their_login(hub):
    app, _store, _ws = hub
    client = _admin(app)
    created = client.post("/api/auth/users", json={
        "username": "priya@acme.example", "role": "auditor"}).json()
    assert client.post("/api/auth/users/priya@acme.example/status",
                       json={"status": "disabled"}).status_code == 200
    assert TestClient(app).post("/api/auth/login", json={
        "username": "priya@acme.example",
        "password": created["password"]}).status_code != 200


def test_status_must_be_active_or_disabled(hub):
    assert _admin(hub[0]).post(f"/api/auth/users/{ROOT_USER}/status",
                               json={"status": "banished"}).status_code == 400


def test_an_unknown_user_is_a_404_not_a_silent_success(hub):
    assert _admin(hub[0]).post("/api/auth/users/nobody@example/status",
                               json={"status": "disabled"}).status_code == 404


# ── password reset ──────────────────────────────────────────────────────────
def test_a_reset_issues_a_working_password_that_must_be_changed(hub):
    app, store, _ws = hub
    client = _admin(app)
    client.post("/api/auth/users", json={"username": "priya@acme.example",
                                         "role": "auditor"})
    reset = client.post("/api/auth/users/priya@acme.example/password").json()

    theirs = TestClient(app)
    assert theirs.post("/api/auth/login", json={
        "username": "priya@acme.example",
        "password": reset["password"]}).status_code == 200
    # An administrator has SEEN this credential, so it is not yet the user's
    # own account. set_password clears the flag; the admin path puts it back.
    assert theirs.get("/api/auth/me").json()["must_change_password"] is True


def test_a_reset_revokes_the_users_existing_sessions(hub):
    """A password is reset because it may be known to somebody else. Leaving
    that somebody's session alive makes the reset theatre."""
    app, _store, _ws = hub
    admin = _admin(app)
    created = admin.post("/api/auth/users", json={
        "username": "priya@acme.example", "role": "auditor"}).json()
    theirs = TestClient(app)
    theirs.post("/api/auth/login", json={"username": "priya@acme.example",
                                         "password": created["password"]})
    assert theirs.get("/api/auth/me").status_code == 200

    admin.post("/api/auth/users/priya@acme.example/password")
    assert theirs.get("/api/auth/me").status_code == 401


# ── who may do any of this ──────────────────────────────────────────────────
def test_an_unauthenticated_caller_is_refused(hub):
    client = TestClient(hub[0])
    assert client.get("/api/auth/users").status_code in (401, 403)
    assert client.post("/api/auth/users", json={
        "username": "x@y.example", "role": "admin"}).status_code in (401, 403)


def test_the_listing_shows_who_has_no_role_here(hub):
    """An account with no membership can sign in and see nothing. That is a
    real state and the screen should show it rather than hide the row."""
    app, store, _ws = hub
    store.create_new_user("orphan@acme.example", "AVeryLongPassword12")
    rows = {u["username"]: u["role"] for u in
            _admin(app).get("/api/auth/users").json()}
    assert rows["orphan@acme.example"] is None


def test_a_generated_password_satisfies_the_policy():
    """It is fed straight into create_user, which enforces the policy — a
    generator that produced a rejected password would fail at creation."""
    from engine import aws_authn

    for _ in range(20):
        aws_authn.check_password_policy(cnapp_authn.issue_initial_password())


def test_generated_passwords_avoid_ambiguous_characters():
    """A credential an administrator reads aloud or copies from a terminal
    should not fail on a character nobody can tell apart."""
    joined = "".join(cnapp_authn.issue_initial_password() for _ in range(40))
    for ambiguous in "O0lI1":
        assert ambiguous not in joined


def test_two_generated_passwords_differ():
    assert cnapp_authn.issue_initial_password() != cnapp_authn.issue_initial_password()


# ── C2: the instance-wide username hazard, on reset/status this time ─────────
def test_ws_admin_cannot_manage_other_tenants_or_the_superadmin(hub):
    """A workspace admin authorises on a body-supplied workspace_id but the target
    is an instance-wide path username. Without a membership check that is
    cross-tenant account takeover (reset another tenant's user, receive their new
    password) and privilege escalation (reset/disable the platform superadmin).
    A ws admin may act only on a member of their OWN workspace, never a platform
    admin; a superadmin may still act on anyone.
    """
    import time
    app, store, workspaces = hub
    now = int(time.time())
    pw = "AVeryLongPassword12"

    workspaces.create_workspace("ws-a", now_epoch=now)
    workspaces.create_workspace("ws-b", now_epoch=now)
    store.create_new_user("alice@a.example", pw)
    store.set_password("alice@a.example", pw)            # her own, not an issued one
    workspaces.add_member("ws-a", "alice@a.example", role="admin",
                          added_by=ROOT_USER, now_epoch=now)
    store.create_new_user("carol@b.example", pw)          # another tenant only
    workspaces.add_member("ws-b", "carol@b.example", role="auditor",
                          added_by=ROOT_USER, now_epoch=now)
    store.create_new_user("bob@a.example", pw)            # alice's own member
    workspaces.add_member("ws-a", "bob@a.example", role="auditor",
                          added_by=ROOT_USER, now_epoch=now)

    alice = TestClient(app)
    assert alice.post("/api/auth/login", json={
        "username": "alice@a.example", "password": pw}).status_code == 200

    # cross-tenant takeover attempts, scoped to the workspace alice DOES admin
    assert alice.post("/api/auth/users/carol@b.example/password",
                      json={"workspace_id": "ws-a"}).status_code == 403
    assert alice.post("/api/auth/users/carol@b.example/status",
                      json={"workspace_id": "ws-a",
                            "status": "disabled"}).status_code == 403
    # privilege escalation against the platform superadmin
    assert alice.post(f"/api/auth/users/{ROOT_USER}/password",
                      json={"workspace_id": "ws-a"}).status_code == 403
    assert alice.post(f"/api/auth/users/{ROOT_USER}/status",
                      json={"workspace_id": "ws-a",
                            "status": "disabled"}).status_code == 403
    # neither victim was touched
    assert TestClient(app).post("/api/auth/login", json={
        "username": "carol@b.example", "password": pw}).status_code == 200

    # control: a ws admin may still manage a member of their OWN workspace
    assert alice.post("/api/auth/users/bob@a.example/password",
                      json={"workspace_id": "ws-a"}).status_code == 200


def test_ws_admin_cannot_reset_a_member_who_also_belongs_to_another_workspace(hub):
    """Review R-01 follow-up: usernames are instance-wide, so whoever resets a password
    controls every workspace that account belongs to. Dave is a member of ws-a (which
    alice administers) AND an admin of ws-b (which she does not): resetting him would
    hand alice ws-b. A superadmin, or an admin of both, may still do it."""
    import time
    app, store, workspaces = hub
    now = int(time.time())
    pw = "AVeryLongPassword12"
    workspaces.create_workspace("ws-a", now_epoch=now)
    workspaces.create_workspace("ws-b", now_epoch=now)
    store.create_new_user("alice@a.example", pw)
    store.set_password("alice@a.example", pw)            # her own, not an issued one
    workspaces.add_member("ws-a", "alice@a.example", role="admin",
                          added_by=ROOT_USER, now_epoch=now)
    store.create_new_user("dave@shared.example", pw)
    workspaces.add_member("ws-a", "dave@shared.example", role="auditor",
                          added_by=ROOT_USER, now_epoch=now)
    workspaces.add_member("ws-b", "dave@shared.example", role="admin",
                          added_by=ROOT_USER, now_epoch=now)

    alice = TestClient(app)
    assert alice.post("/api/auth/login", json={
        "username": "alice@a.example", "password": pw}).status_code == 200
    r = alice.post("/api/auth/users/dave@shared.example/password",
                   json={"workspace_id": "ws-a"})
    assert r.status_code == 403 and "ws-b" not in r.text
    assert alice.post("/api/auth/users/dave@shared.example/status",
                      json={"workspace_id": "ws-a", "status": "disabled"}).status_code == 403
    assert TestClient(app).post("/api/auth/login", json={
        "username": "dave@shared.example", "password": pw}).status_code == 200

    # an admin of BOTH workspaces may manage him
    workspaces.add_member("ws-b", "alice@a.example", role="admin",
                          added_by=ROOT_USER, now_epoch=now)
    assert alice.post("/api/auth/users/dave@shared.example/password",
                      json={"workspace_id": "ws-a"}).status_code == 200


def test_r65_list_users_shows_only_members_to_a_workspace_admin(hub):
    """Review R-65 (audit M3): GET /auth/users returned EVERY account on the instance to
    any workspace admin (cross-tenant directory enumeration: username, email, activity).
    A workspace admin now sees only members of their own workspace; a superadmin still
    sees everyone."""
    import time
    app, store, workspaces = hub
    now = int(time.time())
    pw = "AVeryLongPassword12"
    workspaces.create_workspace("ws-a", now_epoch=now)
    workspaces.create_workspace("ws-b", now_epoch=now)
    store.create_new_user("alice@a.example", pw)
    store.set_password("alice@a.example", pw)            # her own, not an issued one
    workspaces.add_member("ws-a", "alice@a.example", role="admin",
                          added_by=ROOT_USER, now_epoch=now)
    store.create_new_user("carol@b.example", pw)          # another tenant's user
    workspaces.add_member("ws-b", "carol@b.example", role="auditor",
                          added_by=ROOT_USER, now_epoch=now)

    alice = TestClient(app)
    assert alice.post("/api/auth/login", json={
        "username": "alice@a.example", "password": pw}).status_code == 200
    names = {r["username"] for r in
             alice.get("/api/auth/users", params={"workspace_id": "ws-a"}).json()}
    assert "alice@a.example" in names
    assert "carol@b.example" not in names                 # another tenant is not disclosed

    # the platform superadmin still sees the whole directory
    root_names = {r["username"] for r in
                  _admin(app).get("/api/auth/users", params={"workspace_id": "ws-a"}).json()}
    assert "carol@b.example" in root_names


# ── review 2026-11-29: AU-6, AU-9, AU-10 ─────────────────────────────────────
PW = "AVeryLongPassword12"


def _tenants(hub):
    """ws-a with its admin anna, ws-b with victor, and anna signed in.
    Returns (app, store, workspaces, anna's client, root's client)."""
    import time
    app, store, workspaces = hub
    now = int(time.time())
    for ws in ("ws-a", "ws-b"):
        workspaces.create_workspace(ws, now_epoch=now)
    for name, ws, role in (("anna", "ws-a", "admin"), ("victor", "ws-b", "auditor")):
        store.create_user(name, PW, display_name=name.title())
        workspaces.add_member(ws, name, role=role, added_by=ROOT_USER, now_epoch=now)
    anna = TestClient(app)
    assert anna.post("/api/auth/login", json={"username": "anna",
                                              "password": PW}).status_code == 200
    return app, store, workspaces, anna, _admin(app)


def _grant(workspaces, ws, name, role="auditor", by="anna"):
    import time
    workspaces.add_member(ws, name, role=role, added_by=by, now_epoch=int(time.time()))


def test_au6_a_workspace_admin_cannot_re_enable_an_account(hub):
    """The superadmin disabled mallory and removed her. A workspace admin makes any name
    a member by typing it, and could then switch the account back on with the password
    mallory still knows."""
    app, store, workspaces, anna, root = _tenants(hub)
    store.create_user("mallory", PW)
    _grant(workspaces, "ws-a", "mallory", by=ROOT_USER)
    assert root.post("/api/auth/users/mallory/status",
                     json={"workspace_id": "ws-a", "status": "disabled"}).status_code == 200
    workspaces.remove_member("ws-a", "mallory")
    _grant(workspaces, "ws-a", "mallory", role="admin")           # anna adds her back
    r = anna.post("/api/auth/users/mallory/status",
                  json={"workspace_id": "ws-a", "status": "active"})
    assert r.status_code == 403 and "platform superadmin" in r.json()["detail"]
    assert store.get_user("mallory")["status"] == "disabled"
    assert TestClient(app).post("/api/auth/login", json={
        "username": "mallory", "password": PW}).status_code == 401


def test_au6_a_superadmin_re_enables_and_a_workspace_admin_still_disables(hub):
    """What stays allowed: a workspace admin disables a colleague (that only takes access
    away) and resets a password; the superadmin, bootstrap account included, re-enables."""
    app, store, workspaces, anna, root = _tenants(hub)
    created = anna.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "pat",
                                                 "role": "analyst"})
    assert created.status_code == 201, created.text
    assert anna.post("/api/auth/users/pat/status",
                     json={"workspace_id": "ws-a", "status": "disabled"}).status_code == 200
    assert store.get_user("pat")["status"] == "disabled"
    # "active" for an account that IS active changes nothing and is not a re-enable
    assert anna.post("/api/auth/users/anna/status",
                     json={"workspace_id": "ws-a", "status": "active"}).status_code == 200
    assert anna.post("/api/auth/users/pat/password",
                     json={"workspace_id": "ws-a"}).status_code == 200
    assert store.get_user("pat")["status"] == "disabled", "a reset does not enable"
    r = root.post("/api/auth/users/pat/status",
                  json={"workspace_id": "ws-a", "status": "active"})
    assert r.status_code == 200 and store.get_user("pat")["status"] == "active"


def test_au9_adding_another_tenants_account_does_not_list_its_details(hub):
    """Membership was the directory filter, and a workspace admin grants membership to
    any name. The superadmin and another tenant's user, once added, were listed with
    their display name, status and sign-in times."""
    app, store, workspaces, anna, root = _tenants(hub)
    for name in ("victor", ROOT_USER):
        _grant(workspaces, "ws-a", name)
    rows = {r["username"]: r for r in
            anna.get("/api/auth/users", params={"workspace_id": "ws-a"}).json()}
    assert set(rows) == {"anna", "victor", ROOT_USER}
    for name in ("victor", ROOT_USER):
        assert set(rows[name]) == {"username", "role", "withheld"}, rows[name]
        assert rows[name]["role"] == "auditor"
        assert rows[name]["withheld"] == cnapp_authn_api.ACCOUNT_WITHHELD
        assert "ws-b" not in rows[name]["withheld"]
    # the row never says which of the two reasons applies
    assert rows["victor"]["withheld"] == rows[ROOT_USER]["withheld"]


def test_au9_a_workspace_admin_still_sees_their_own_people_in_full(hub):
    """The legitimate listing: the admin's own row, a colleague of this workspace alone,
    and one who belongs to two workspaces the admin administers both of. A superadmin
    sees every account in full."""
    app, store, workspaces, anna, root = _tenants(hub)
    _grant(workspaces, "ws-b", "anna", role="admin", by=ROOT_USER)
    assert anna.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "pat",
                                              "role": "analyst"}).status_code == 201
    _grant(workspaces, "ws-a", "victor")                 # victor: ws-a and ws-b, both anna's
    rows = {r["username"]: r for r in
            anna.get("/api/auth/users", params={"workspace_id": "ws-a"}).json()}
    for name in ("anna", "pat", "victor"):
        assert "withheld" not in rows[name], name
        assert rows[name]["status"] == "active" and "created_at" in rows[name]
    assert rows["victor"]["display_name"] == "Victor"
    full = root.get("/api/auth/users", params={"workspace_id": "ws-a"}).json()
    assert all("withheld" not in r and "status" in r for r in full)
    assert {r["username"] for r in full} >= {"anna", "pat", "victor", ROOT_USER}


def test_au9_an_admins_own_row_is_never_withheld_from_them(hub):
    """anna is also a plain auditor of ws-b, which she does not administer. Her own row
    in ws-a's listing is still hers to read."""
    app, store, workspaces, anna, root = _tenants(hub)
    _grant(workspaces, "ws-b", "anna", role="auditor", by=ROOT_USER)
    rows = {r["username"]: r for r in
            anna.get("/api/auth/users", params={"workspace_id": "ws-a"}).json()}
    assert "withheld" not in rows["anna"] and rows["anna"]["status"] == "active"


def test_au9_create_gives_a_workspace_admin_one_refusal_for_every_taken_name(hub):
    """Three replies sorted any name into "no account", "an account with no role" and
    "an account with a role elsewhere". Now there are two: created, or not available."""
    app, store, workspaces, anna, root = _tenants(hub)
    store.create_user("idle", PW)                         # an account that holds no role
    replies = {name: anna.post("/api/auth/users",
                               json={"workspace_id": "ws-a", "username": name})
               for name in ("victor", ROOT_USER, "idle", "anna")}
    for name, r in replies.items():
        assert r.status_code == 409, (name, r.text)
        assert r.json()["detail"] == cnapp_authn_api.USERNAME_NOT_AVAILABLE, name
    assert store.get_user("idle")["must_change_password"] == 0     # untouched
    # a superadmin is told what is actually wrong
    r = root.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "idle"})
    assert r.status_code == 409 and "already exists" in r.json()["detail"]
    # and a free name is still created
    assert anna.post("/api/auth/users", json={"workspace_id": "ws-a",
                                              "username": "fresh1"}).status_code == 201


@pytest.mark.parametrize("name", [
    "a b", "tab\tname", "x" * 65, "x" * 5000, "rоot", "../x", "a/b", "-dash",
    ".dot", "@at", "a:b", "a%2fb", "line\nbreak", "na\x00me", "café", "a,b", "a;b",
    "<b>",
])
def test_au10_a_new_username_must_match_the_pattern(hub, name):
    app, store, _ws = hub
    before = store.user_count()
    r = _admin(app).post("/api/auth/users", json={"username": name, "role": "auditor"})
    assert r.status_code == 400, (name, r.text)
    assert "1 to 64 characters" in r.json()["detail"]
    assert store.user_count() == before
    with pytest.raises(cnapp_authn.InvalidUsername):
        cnapp_authn.check_new_username(name)


@pytest.mark.parametrize("name, stored", [
    ("priya@acme.example", "priya@acme.example"), ("a", "a"), ("x" * 64, "x" * 64),
    ("first.last+ops@corp-1.example", "first.last+ops@corp-1.example"),
    ("svc_scanner-2", "svc_scanner-2"), ("  Priya@Acme.Example ", "priya@acme.example"),
    ("7of9", "7of9"),
])
def test_au10_an_ordinary_username_is_still_accepted(hub, name, stored):
    app, store, _ws = hub
    r = _admin(app).post("/api/auth/users", json={"username": name, "role": "auditor"})
    assert r.status_code == 201, r.text
    assert r.json()["username"] == stored and store.get_user(stored) is not None


def test_au10_an_account_that_predates_the_pattern_still_signs_in_and_is_managed(hub):
    """The pattern is for NEW names. An account already called something else (made
    before it, or by the bootstrap) keeps signing in, and can be reset and disabled."""
    import time
    app, store, workspaces = hub
    old = "Old Name With Spaces"
    store.create_user(old, PW)                             # the upsert path: no pattern
    workspaces.add_member("ws-default", old.lower(), role="auditor",
                          added_by=ROOT_USER, now_epoch=int(time.time()))
    c = TestClient(app)
    assert c.post("/api/auth/login", json={"username": old, "password": PW}).status_code == 200
    assert c.get("/api/auth/me").json()["username"] == old.lower()
    root = _admin(app)
    assert old.lower() in {r["username"] for r in root.get("/api/auth/users").json()}
    r = root.post(f"/api/auth/users/{old.lower()}/password", json={})
    assert r.status_code == 200 and r.json()["password"]
    assert root.post(f"/api/auth/users/{old.lower()}/status",
                     json={"status": "disabled"}).status_code == 200
    assert store.get_user(old)["status"] == "disabled"


def test_au10_the_bootstrap_administrator_is_not_held_to_the_pattern():
    """ROOT_USER here is ``root@example``, which matches. The bootstrap path must also
    keep taking a name that does not, because an install made before the pattern may
    start again on an empty table with the same variables."""
    path = os.path.join(tempfile.mkdtemp(), "boot.db")
    be = cnapp_backend.backend_for(f"sqlite:///{path}", check_same_thread=False)
    store = cnapp_authn.UserStore(be)
    workspaces = cnapp_workspace.WorkspaceStore(be)
    env = {"MONITORCLOUD_BOOTSTRAP_USER": "Ops Admin", "MONITORCLOUD_BOOTSTRAP_PASSWORD": PW}
    assert cnapp_authn.bootstrap_admin(store, workspaces, env=env) == "ops admin"
    assert workspaces.is_platform_admin("ops admin")
    assert store.authenticate("Ops Admin", PW)


def test_au10_single_sign_on_names_are_created_by_their_own_path_only():
    path = os.path.join(tempfile.mkdtemp(), "sso.db")
    store = cnapp_authn.UserStore(
        cnapp_backend.backend_for(f"sqlite:///{path}", check_same_thread=False))
    with pytest.raises(cnapp_authn.ReservedUsername):
        store.create_new_user("sso:abcdefghijklmnopqrstuvwxyz", PW)
    assert store.create_sso_user("sso:abcdefghijklmnopqrstuvwxyz")["status"] == "active"
