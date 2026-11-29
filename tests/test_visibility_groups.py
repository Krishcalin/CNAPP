"""P0.4 — visibility groups inside a workspace (``hub/cnapp_visibility.py``).

The route walk (tests/test_visibility_route_walk.py) proves every route keeps to a
restricted member's groups. This file holds the rules underneath it:

* the selectors, and the ones refused: a tag selector (the hub stores no tags), a glob
  that matches every account, a group that selects nothing;
* resolution: explicit members, account globs, providers, a scope bringing its
  descendants, an unparseable id never visible;
* the store: a deleted group narrows a restriction and never widens it, a group of
  another workspace cannot be named, a group a single sign-on mapping names cannot be
  deleted, a workspace delete takes its groups with it;
* schema v36 in both dialects, created on an open that finds the tables missing;
* the API: restricted and unrestricted members side by side, the subset declared, a
  restriction set or lifted on a live session, the last unrestricted admin protected,
  a superadmin never restricted;
* the estate: a restricted member's estate is computed over their groups and cached
  under its own key, so neither member is ever served the other's;
* single sign-on: a mapping assigns groups of its own workspace only, the most
  restrictive matching mapping wins, a restriction set by hand is left alone.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_visibility as V                                    # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state, aws_state_dialect as dia, cnapp_backend     # noqa: E402

A1, A2, A3 = "111111111111", "123456789012", "333333333333"
TENANT = "azure.tenant.72f988bf-86f1-41af-91ab-2d7cd011db47"
SUB = "azure.sub.0b1f6471-1bf0-4dda-aec3-aaaa00000001"


# ── selectors ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("glob", ["*", "????????????", "[0-9]*", "[0-9][0-9]*", "*?*",
                                  "[!5]*"])
def test_a_glob_that_matches_every_account_is_refused(glob):
    problem = V.glob_problem(glob)
    assert problem and "every AWS account" in problem
    with pytest.raises(V.VisibilityError, match="every AWS account"):
        V.validate_group({"name": "g", "account_globs": [glob]})


@pytest.mark.parametrize("glob, why", [("111111111111", "no wildcard"),
                                       ("11*[0-9", "unbalanced"),
                                       ("acct-*", "only digits")])
def test_a_malformed_glob_is_refused(glob, why):
    assert why in V.glob_problem(glob)


@pytest.mark.parametrize("glob", ["1111*", "*9012", "12345678901?", "[12]*0"])
def test_a_glob_naming_a_literal_digit_is_accepted(glob):
    assert V.glob_problem(glob) is None


@pytest.mark.parametrize("key", ["tags", "labels"])
def test_a_tag_or_label_selector_is_declined_with_the_reason(key):
    """The hub stores no tag on an account or a scope, so the selector is refused rather
    than stored as one that can never match anything."""
    with pytest.raises(V.VisibilityError, match="not supported") as e:
        V.validate_group({"name": "g", key: [{"key": "team", "value": "a"}]})
    assert "stores no" in str(e.value)
    assert set(V.DECLINED_SELECTORS) == {"tags", "labels"}


def test_a_group_must_select_something_and_name_known_things():
    with pytest.raises(V.VisibilityError, match="select something"):
        V.validate_group({"name": "empty"})
    with pytest.raises(V.VisibilityError, match="providers"):
        V.validate_group({"name": "g", "providers": ["aws", "digitalocean"]})
    with pytest.raises(V.VisibilityError, match="members"):
        V.validate_group({"name": "g", "members": ["not-a-scope"]})
    with pytest.raises(V.VisibilityError, match="unknown field"):
        V.validate_group({"name": "g", "providers": ["aws"], "owner": "x"})
    with pytest.raises(V.VisibilityError, match="name"):
        V.validate_group({"providers": ["aws"]})
    g = V.validate_group({"name": " g ", "members": [A2, A1, A1], "providers": ["gcp"]})
    assert g["name"] == "g" and g["members"] == [A1, A2] and g["account_globs"] == []


# ── resolution ───────────────────────────────────────────────────────────────
def _vis(*groups, ancestors=None):
    compiled = tuple(V.compile_group({"group_id": f"vg-{i:012x}", "workspace_id": "ws-a",
                                      "name": f"g{i}", **g}) for i, g in enumerate(groups))
    return V.Visibility("ws-a", "alice", compiled,
                        ancestors=ancestors or (lambda uid: (uid,)))


def test_each_selector_grants_what_it_names_and_nothing_else():
    tree = {SUB: (SUB, TENANT), TENANT: (TENANT,)}
    v = _vis({"members": [A1, TENANT]}, {"account_globs": ["12345*"]},
             {"providers": ["gcp"]}, ancestors=lambda uid: tree.get(uid, (uid,)))
    assert v.sees(A1) and v.sees(A2) and not v.sees(A3)
    assert v.sees(TENANT) and v.sees(SUB), "a tenant brings its subscriptions"
    assert v.sees("gcp.project.my-proj") and not v.sees("kubernetes.cluster.abc")
    for junk in ("", None, "x", "azure", "arn:aws:iam::111111111111:role/r"):
        assert not v.sees(junk)


def test_a_child_does_not_bring_its_parent():
    tree = {SUB: (SUB, TENANT), TENANT: (TENANT,)}
    v = _vis({"members": [SUB]}, ancestors=lambda uid: tree.get(uid, (uid,)))
    assert v.sees(SUB) and not v.sees(TENANT)


def test_an_ancestry_lookup_that_fails_fails_closed():
    def broken(uid):
        raise RuntimeError("store down")
    v = _vis({"members": [TENANT]}, ancestors=broken)
    assert v.sees(TENANT) and not v.sees(SUB)


def test_no_groups_sees_nothing():
    assert not _vis().sees(A1)


def test_the_digest_follows_the_definitions_not_the_member():
    a = _vis({"members": [A1]})
    b = V.Visibility("ws-a", "bob", a.groups)
    assert a.digest() == b.digest(), "two members with the same groups share a view"
    assert a.digest() != _vis({"members": [A2]}).digest()
    assert a.digest() != V.Visibility("ws-b", "alice", a.groups).digest()


def test_names_hidden_account_and_scrub():
    v = _vis({"members": [A1]})
    assert v.names_hidden_account(f"arn:aws:iam::{A3}:role/x")
    assert not v.names_hidden_account(f"arn:aws:iam::{A1}:role/x")
    out = v.scrub({"rules": [{"account_globs": [A1, A3, "33*"]}], "note": f"see {A3}",
                   "n": 3})
    assert out == {"rules": [{"account_globs": [A1, "33*"]}], "note": "", "n": 3}


def test_most_restrictive_mapping_wins():
    m = [{"workspace_id": "ws-a", "group_ids": []},
         {"workspace_id": "ws-a", "group_ids": ["vg-2", "vg-1"]},
         {"workspace_id": "ws-a", "group_ids": ["vg-3"]},
         {"workspace_id": "ws-b", "group_ids": []}]
    assert V.visibility_for_mappings(m) == {"ws-a": ["vg-1", "vg-2", "vg-3"], "ws-b": None}


# ── the store ────────────────────────────────────────────────────────────────
@pytest.fixture()
def store():
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    for w in ("ws-a", "ws-b"):
        ws.create_workspace(w, name=w, now_epoch=1)
    return ws


def test_groups_are_named_once_per_workspace(store):
    v = store.visibility
    v.create_group("ws-a", {"name": "team", "members": [A1]})
    with pytest.raises(V.VisibilityConflict):
        v.create_group("ws-a", {"name": "team", "providers": ["aws"]})
    assert v.create_group("ws-b", {"name": "team", "members": [A1]})["workspace_id"] == "ws-b"


def test_a_restriction_cannot_name_another_workspaces_group(store):
    v = store.visibility
    theirs = v.create_group("ws-b", {"name": "theirs", "providers": ["aws"]})
    with pytest.raises(V.VisibilityError, match="no such group in this workspace"):
        v.set_restriction("ws-a", "alice", [theirs["group_id"]])
    assert v.restriction("ws-a", "alice") is None


def test_resolve_counts_only_the_workspaces_own_groups(store):
    """Even a row that somehow names another workspace's group grants nothing from it."""
    v = store.visibility
    mine = v.create_group("ws-a", {"name": "mine", "members": [A1]})
    theirs = v.create_group("ws-b", {"name": "theirs", "providers": ["aws"]})
    v.set_restriction("ws-a", "alice", [mine["group_id"]])
    store._be.execute("INSERT INTO visibility_restriction_groups(workspace_id, principal, "
                      "group_id) VALUES(?,?,?)", ("ws-a", "alice", theirs["group_id"]))
    vis = v.resolve("ws-a", "alice")
    assert vis.sees(A1) and not vis.sees(A2)


def test_deleting_a_group_narrows_a_restriction_and_never_widens_it(store):
    v = store.visibility
    g = v.create_group("ws-a", {"name": "only", "members": [A1]})
    v.set_restriction("ws-a", "alice", [g["group_id"]])
    assert v.delete_group("ws-a", g["group_id"])
    vis = v.resolve("ws-a", "alice")
    assert vis is not None, "the restriction survives its last group"
    assert not vis.sees(A1) and not vis.sees(A2)


def test_an_update_is_validated_like_a_create(store):
    v = store.visibility
    g = v.create_group("ws-a", {"name": "g", "members": [A1]})
    with pytest.raises(V.VisibilityError, match="select something"):
        v.update_group("ws-a", g["group_id"], {"members": []})
    with pytest.raises(V.VisibilityError, match="every AWS account"):
        v.update_group("ws-a", g["group_id"], {"account_globs": ["*"]})
    out = v.update_group("ws-a", g["group_id"], {"account_globs": ["1234*"]})
    assert out["members"] == [A1] and out["account_globs"] == ["1234*"]
    assert v.update_group("ws-b", g["group_id"], {"name": "x"}) is None


def test_a_workspace_delete_takes_its_groups_and_restrictions(store):
    v = store.visibility
    g = v.create_group("ws-b", {"name": "g", "members": [A1]})
    v.set_restriction("ws-b", "alice", [g["group_id"]])
    store.delete_workspace("ws-b")
    assert v.list_groups("ws-b") == [] and v.list_restrictions("ws-b") == []


# ── schema v36 ───────────────────────────────────────────────────────────────
def test_v36_tables_exist_in_both_dialects():
    pg = "\n".join(dia.POSTGRES_DDL)
    for t in dia.VISIBILITY_TABLES:
        assert f"CREATE TABLE IF NOT EXISTS {t}(" in aws_state.VISIBILITY_DDL
        assert f"CREATE TABLE IF NOT EXISTS {t}(" in pg
    assert aws_state.SCHEMA_VERSION >= 39          # v39 brought the visibility tables
    assert "mapping_id BIGINT NOT NULL REFERENCES sso_group_mapping" in pg
    assert "created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL" in pg.split(
        "visibility_groups(", 1)[1]


def test_the_v36_tables_are_created_on_an_open_that_finds_them_missing(tmp_path):
    url = f"sqlite:///{tmp_path / 'old.db'}"
    be = cnapp_backend.backend_for(url)
    be.raw.executescript("DROP TABLE sso_mapping_visibility; "
                         "DROP TABLE visibility_restriction_groups; "
                         "DROP TABLE visibility_restrictions; DROP TABLE visibility_groups;")
    be.raw.execute(f"PRAGMA user_version={aws_state.SCHEMA_VERSION}")   # stamped, tables gone
    be.raw.commit()
    be.close()
    be = cnapp_backend.backend_for(url)
    names = {r[0] for r in be.raw.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert set(dia.VISIBILITY_TABLES) <= names
    assert be.raw.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION
    be.close()


# ── the API ──────────────────────────────────────────────────────────────────
fastapi = pytest.importorskip("fastapi")
import test_visibility_route_walk as W                                   # noqa: E402
from hub import cnapp_api                                                # noqa: E402


@pytest.fixture()
def hub():
    return W.Hub()


def test_the_restricted_and_unrestricted_member_see_different_workspaces(hub):
    alice, bob = hub.client("alice", "auditor"), hub.client("bob", "auditor")
    assert {a["account_id"] for a in alice.get("/accounts").json()} == {W.A_VIS}
    assert {a["account_id"] for a in bob.get("/accounts").json()} == {W.A_VIS, W.A_HID}
    assert {s["scope_uid"] for s in alice.get("/scopes").json()} == {W.A_VIS, W.S_VIS}
    ov_a, ov_b = alice.get("/org/overview").json(), bob.get("/org/overview").json()
    assert len(ov_a["accounts"]) == 1 and len(ov_b["accounts"]) == 2


def test_a_view_over_a_subset_says_so_and_a_whole_one_does_not(hub):
    alice, bob = hub.client("alice", "auditor"), hub.client("bob", "auditor")
    for url in ("/org/overview", "/org/attack-paths", "/org/clouds", "/org/compliance",
                "/admission/decisions", f"/projects/proj-a"):
        a = alice.get(url)
        assert a.status_code == 200, (url, a.text)
        block = a.json()["visibility"]
        assert block["restricted"] is True and block["groups"][0]["name"] == "team-vis"
        assert "not a workspace total" in block["note"]
        assert "visibility" not in bob.get(url).json()
    me = alice.get("/me/visibility").json()
    assert me["restricted"] is True and [g["name"] for g in me["groups"]] == ["team-vis"]
    assert bob.get("/me/visibility").json()["restricted"] is False


def test_admission_decisions_are_withheld_and_the_reason_given(hub):
    out = hub.client("alice", "auditor").get("/admission/decisions").json()
    assert out["decisions"] == [] and "cluster label" in out["withheld"]
    assert hub.client("bob", "auditor").get("/admission/decisions").json()["decisions"]


def test_a_hidden_account_404s_exactly_like_one_that_does_not_exist(hub):
    alice = hub.client("alice", "auditor")
    hidden, unknown = alice.get(f"/accounts/{W.A_HID}"), alice.get("/accounts/999999999999")
    assert hidden.status_code == unknown.status_code == 404
    assert hidden.json() == unknown.json()
    other_tenant = alice.get(f"/accounts/{W.A_OTHER}")
    assert other_tenant.json() == hidden.json()


def test_a_restriction_applies_to_a_session_already_open(hub):
    bob = hub.client("bob", "auditor")                  # one live client throughout
    assert bob.get(f"/accounts/{W.A_HID}/summary").status_code == 200
    v = hub.svc.workspaces.visibility
    v.set_restriction(W.WS, "bob", [hub.group["group_id"]], set_by="root")
    assert bob.get(f"/accounts/{W.A_HID}/summary").status_code == 404
    assert bob.get("/accounts").headers[V.HEADER] == V.RESTRICTED
    v.clear_restriction(W.WS, "bob")
    assert bob.get(f"/accounts/{W.A_HID}/summary").status_code == 200
    assert V.HEADER not in bob.get("/accounts").headers


def test_editing_a_group_moves_the_view_at_once(hub):
    alice = hub.client("alice", "auditor")
    v = hub.svc.workspaces.visibility
    assert alice.get(f"/accounts/{W.A_HID}").status_code == 404
    v.update_group(W.WS, hub.group["group_id"], {"account_globs": ["3333*"]})
    assert alice.get(f"/accounts/{W.A_HID}").status_code == 200


def test_a_superadmin_is_never_restricted(hub):
    hub.svc.workspaces.visibility.set_restriction(W.WS, "root", [hub.group["group_id"]])
    p = cnapp_api.Principal(subject="root", is_superadmin=True)
    from fastapi.testclient import TestClient
    c = TestClient(cnapp_api.create_app(hub.svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": W.WS})
    assert c.get(f"/accounts/{W.A_HID}").status_code == 200
    assert {a["account_id"] for a in c.get("/accounts").json()} == {W.A_VIS, W.A_HID}


def test_group_management_is_an_unrestricted_admins(hub):
    root, carol = hub.client("root-admin", "admin"), hub.client("carol", "admin")
    url = f"/workspaces/{W.WS}/visibility-groups"
    r = root.post(url, json={"name": "hid-team", "members": [W.A_HID],
                             "account_globs": ["1111*"]})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["selects"]["accounts"] == sorted([W.A_VIS, W.A_HID])
    assert root.post(url, json={"name": "x", "tags": ["a"]}).status_code == 400
    assert root.post(url, json={"name": "hid-team", "members": [W.A_VIS]}).status_code == 409
    # a restricted admin can neither read nor change groups, members or restrictions
    for method, path in (("GET", url), ("POST", url),
                         ("GET", f"/workspaces/{W.WS}/members"),
                         ("PUT", f"/workspaces/{W.WS}/visibility-restrictions/carol"),
                         ("DELETE", f"/workspaces/{W.WS}/visibility-restrictions/carol")):
        r = carol.request(method, path, json={"group_ids": [body["group_id"]],
                                              "name": "x", "members": [W.A_HID]})
        assert r.status_code == 403 and r.json()["detail"] == \
            cnapp_api.UNRESTRICTED_ADMIN_REQUIRED, (method, path, r.text)


def test_restrict_and_lift_through_the_api(hub):
    root = hub.client("root-admin", "admin")
    hub.svc.workspaces.add_member(W.WS, "erin", role="auditor", now_epoch=1)
    url = f"/workspaces/{W.WS}/visibility-restrictions/erin"
    assert root.put(url, json={"group_ids": []}).status_code == 422
    assert root.put(url, json={"group_ids": ["vg-000000000000"]}).status_code == 400
    r = root.put(url, json={"group_ids": [hub.group["group_id"]]})
    assert r.status_code == 200 and r.json()["set_by"] == "root-admin"
    listed = root.get(f"/workspaces/{W.WS}/visibility-restrictions").json()
    assert "erin" in {x["principal"] for x in listed}
    assert root.delete(url).status_code == 204
    assert root.delete(url).status_code == 404


def test_the_last_unrestricted_admin_cannot_be_restricted(hub):
    ws = hub.svc.workspaces
    ws.add_member(W.WS, "root-admin", role="admin", now_epoch=1)
    root = hub.client("root-admin", "admin")
    r = root.put(f"/workspaces/{W.WS}/visibility-restrictions/root-admin",
                 json={"group_ids": [hub.group["group_id"]]})
    assert r.status_code == 409 and "last unrestricted admin" in r.text
    ws.add_member(W.WS, "frank", role="admin", now_epoch=1)
    r = root.put(f"/workspaces/{W.WS}/visibility-restrictions/root-admin",
                 json={"group_ids": [hub.group["group_id"]]})
    assert r.status_code == 200


def test_a_group_a_single_sign_on_mapping_names_cannot_be_deleted(hub):
    be = hub.be
    be.execute("INSERT INTO sso_idp(idp_id, issuer, client_id, client_secret_ref, "
               "redirect_uri, created_at, updated_at) VALUES('okta','https://i','c',"
               "'secretsmanager://x','https://h/auth/sso/okta/callback',1,1)")
    mid = be.insert_returning_id(
        "INSERT INTO sso_group_mapping(idp_id, claim, value, workspace_id, role, created_at) "
        "VALUES('okta','groups','team-a',?, 'auditor', 1)", (W.WS,), id_col="mapping_id")
    hub.svc.workspaces.visibility.set_mapping_groups(mid, W.WS, [hub.group["group_id"]])
    r = hub.client("root-admin", "admin").delete(
        f"/workspaces/{W.WS}/visibility-groups/{hub.group['group_id']}")
    assert r.status_code == 409 and "single sign-on" in r.text


# ── the estate: computed over the groups, cached under its own key ───────────
import test_crossaccount as X                                            # noqa: E402


def _estate_hub():
    """test_crossaccount's DEV -> PROD path, both accounts in ws-a; alice sees DEV only."""
    svc = X._svc_with({X.DEV: X._dev_graph(), X.PROD: X._prod_graph()})
    ws = WorkspaceStore(svc.registry._be)
    ws.create_workspace("ws-a", name="a", now_epoch=1)
    for acct in (X.DEV, X.PROD):
        svc.registry.bind_account(acct, "ws-a", now_epoch=1)
    svc.workspaces = ws
    g = ws.visibility.create_group("ws-a", {"name": "dev", "members": [X.DEV]})
    ws.visibility.set_restriction("ws-a", "alice", [g["group_id"]])
    return svc, ws.visibility.resolve("ws-a", "alice")


@pytest.mark.parametrize("restricted_first", [True, False])
def test_neither_member_is_served_the_others_cached_estate(restricted_first):
    svc, vis = _estate_hub()
    order = [vis, None] if restricted_first else [None, vis]
    seen = {}
    for v in order:
        seen[v is None] = svc.org_attack_paths(workspace_id="ws-a", visible=v)
    whole, part = seen[True], seen[False]
    assert whole["paths"] and X.PROD_BUCKET in json.dumps(whole)
    assert part["accounts"] == [X.DEV] and part["paths"] == []
    assert X.PROD not in json.dumps(part) and "prod-crown" not in json.dumps(part), \
        "the path crossing into the hidden account named what is there"


def test_a_restricted_estate_is_keyed_apart_and_recomputed_on_a_group_edit():
    svc, vis = _estate_hub()
    assert svc._estate_key("ws-a", vis) != svc._estate_key("ws-a", None) == "ws-a"
    svc.org_attack_paths(workspace_id="ws-a", visible=vis)
    v = svc.workspaces.visibility
    g = v.list_groups("ws-a")[0]
    v.update_group("ws-a", g["group_id"], {"members": [X.DEV, X.PROD]})
    wider = v.resolve("ws-a", "alice")
    assert svc._estate_key("ws-a", wider) != svc._estate_key("ws-a", vis)
    assert svc.org_attack_paths(workspace_id="ws-a", visible=wider)["paths"]


# ── single sign-on assigns groups ────────────────────────────────────────────
pytest.importorskip("cryptography")
import test_sso as S                                                     # noqa: E402


def _sso_hub(tmp_path):
    h = S.Hub(tmp_path)
    vis = h.ws.visibility
    h.group_a = vis.create_group("ws-a", {"name": "team-a", "members": [A1]})
    h.group_b = vis.create_group("ws-b", {"name": "team-b", "members": [A2]})
    return h


def _map(h, value, ws, role, groups=None, idp_id="okta"):
    body = {"value": value, "workspace_id": ws, "role": role}
    if groups is not None:
        body["group_ids"] = groups
    return h.admin.post(f"/api/admin/sso/idps/{idp_id}/mappings", json=body)


def _user(c):
    return c.get("/api/auth/me").json()["username"]


def test_a_mapping_assigns_groups_of_its_own_workspace_only(tmp_path):
    h = _sso_hub(tmp_path)
    h.configure(mappings=())
    r = _map(h, "team-a", "ws-a", "analyst", [h.group_b["group_id"]])
    assert r.status_code == 400 and "no such group in this workspace" in r.text
    r = _map(h, "team-a", "ws-a", "analyst", [h.group_a["group_id"]])
    assert r.status_code == 201 and r.json()["group_ids"] == [h.group_a["group_id"]]
    listed = h.admin.get("/api/admin/sso/idps/okta/mappings").json()
    assert listed[0]["group_ids"] == [h.group_a["group_id"]]


def test_sign_in_restricts_and_the_most_restrictive_mapping_wins(tmp_path):
    h = _sso_hub(tmp_path)
    h.configure(mappings=(("everyone", "ws-a", "auditor"),))
    assert _map(h, "team-a", "ws-a", "analyst", [h.group_a["group_id"]]).status_code == 201
    _, c = h.sign_in(claims={"groups": ["everyone", "team-a"]})
    user = _user(c)
    assert h.ws.principal_memberships(user) == {"ws-a": "analyst"}
    r = h.ws.visibility.restriction("ws-a", user)
    assert r["group_ids"] == [h.group_a["group_id"]] and r["set_by"] == "sso:okta"
    # in "everyone" alone, the person is unrestricted again on the next sign-in
    h.sign_in(claims={"groups": ["everyone"]})
    assert h.ws.visibility.restriction("ws-a", user) is None


def test_a_restriction_set_by_hand_is_not_touched_by_the_sync(tmp_path):
    h = _sso_hub(tmp_path)
    h.configure(mappings=(("everyone", "ws-a", "auditor"),))
    _, c = h.sign_in(claims={"groups": ["everyone"]})
    user = _user(c)
    h.ws.visibility.set_restriction("ws-a", user, [h.group_a["group_id"]], set_by="root")
    h.sign_in(claims={"groups": ["everyone"]})
    assert h.ws.visibility.restriction("ws-a", user)["set_by"] == "root"


def test_losing_the_mapping_drops_the_restriction_single_sign_on_set(tmp_path):
    h = _sso_hub(tmp_path)
    h.configure(mappings=())
    assert _map(h, "team-a", "ws-a", "analyst", [h.group_a["group_id"]]).status_code == 201
    h.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": True})
    _, c = h.sign_in(claims={"groups": ["team-a"]})
    user = _user(c)
    assert h.ws.visibility.restriction("ws-a", user) is not None
    cb, _ = h.sign_in(claims={"groups": []})
    assert S._error(cb) == "unmapped"
    assert h.ws.visibility.restriction("ws-a", user) is None
    assert h.ws.principal_memberships(user) == {}


def test_deleting_a_mapping_or_its_provider_clears_the_link(tmp_path):
    h = _sso_hub(tmp_path)
    h.configure(mappings=(), enable=False)
    mid = _map(h, "team-a", "ws-a", "analyst", [h.group_a["group_id"]]).json()["mapping_id"]
    assert h.ws.visibility.mappings_naming(h.group_a["group_id"]) == 1
    assert h.admin.delete(f"/api/admin/sso/idps/okta/mappings/{mid}").status_code == 204
    assert h.ws.visibility.mappings_naming(h.group_a["group_id"]) == 0
    _map(h, "team-a", "ws-a", "analyst", [h.group_a["group_id"]])
    assert h.admin.delete("/api/admin/sso/idps/okta").status_code == 204
    assert h.ws.visibility.mappings_naming(h.group_a["group_id"]) == 0


# ── local accounts: a restricted admin cannot mint an unrestricted colleague ─
def test_a_restricted_admin_cannot_create_users_or_reset_passwords(tmp_path):
    """Creating a user grants an UNRESTRICTED role, and resetting a colleague's password
    is signing in as them: either would lift the restriction the admin is under."""
    h = _sso_hub(tmp_path)
    for name in ("ada", "ben"):
        h.users.create_user(name, S.PW)
        h.ws.add_member("ws-a", name, role="admin", now_epoch=S.T0)
    h.ws.visibility.set_restriction("ws-a", "ada", [h.group_a["group_id"]], set_by="root")
    ada = h.client()
    assert h.password_login(ada, "ada").status_code == 200
    r = ada.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "eve",
                                           "role": "admin"})
    assert r.status_code == 403 and "unrestricted workspace admin" in r.text
    assert h.users.get_user("eve") is None
    r = ada.post("/api/auth/users/ben/password", json={"workspace_id": "ws-a"})
    assert r.status_code == 403
    assert ada.get("/api/auth/users", params={"workspace_id": "ws-a"}).status_code == 403
    # the same admin, unrestricted, may
    h.ws.visibility.clear_restriction("ws-a", "ada")
    r = ada.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "eve",
                                           "role": "auditor"})
    assert r.status_code == 201, r.text


def _two_workspace_admin(tmp_path):
    """xavier: unrestricted admin of ws-a, admin of ws-b restricted to one group.
    tara: the unrestricted admin of ws-b. Returns (hub, xavier's client)."""
    h = _sso_hub(tmp_path)
    for name, spaces in (("xavier", ("ws-a", "ws-b")), ("tara", ("ws-b",))):
        h.users.create_user(name, S.PW)
        for ws in spaces:
            h.ws.add_member(ws, name, role="admin", now_epoch=S.T0)
    h.ws.visibility.set_restriction("ws-b", "xavier", [h.group_b["group_id"]], set_by="tara")
    x = h.client()
    assert h.password_login(x, "xavier").status_code == 200
    return h, x


def test_a_restricted_admin_cannot_reset_a_colleague_through_another_workspace(tmp_path):
    """AU-1. The account is instance-wide: resetting tara through ws-a is signing in as
    the unrestricted admin of ws-b, who can lift xavier's restriction there."""
    h, x = _two_workspace_admin(tmp_path)
    h.ws.add_member("ws-a", "tara", role="auditor", added_by="xavier", now_epoch=S.T0)
    before = h.users.get_user("tara")["password_hash"]
    r = x.post("/api/auth/users/tara/password", json={"workspace_id": "ws-a"})
    assert r.status_code == 403 and "password" not in r.json(), r.text
    assert "ws-b" not in r.text                       # the other workspace is not named
    assert h.users.get_user("tara")["password_hash"] == before
    r = x.post("/api/auth/users/tara/status",
               json={"workspace_id": "ws-a", "status": "disabled"})
    assert r.status_code == 403
    assert h.users.get_user("tara")["status"] == "active"
    assert h.ws.visibility.restriction("ws-b", "xavier") is not None


def test_a_restricted_admin_cannot_create_an_account_holding_a_role_where_they_are_restricted(
        tmp_path):
    """AU-1, the create side: a role can be granted to a name before its account exists,
    and whoever creates the account receives its password."""
    h, x = _two_workspace_admin(tmp_path)
    h.ws.add_member("ws-b", "newhire", role="admin", added_by="tara", now_epoch=S.T0)
    r = x.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "newhire",
                                         "role": "auditor"})
    assert r.status_code == 409 and "password" not in r.json(), r.text
    assert h.users.get_user("newhire") is None


def test_an_admin_unrestricted_in_both_workspaces_still_manages_across_them(tmp_path):
    """The legitimate case AU-1 must not lock out: nothing restricts xavier, so a person
    who belongs to both of his workspaces is his to reset and to create."""
    h, x = _two_workspace_admin(tmp_path)
    h.ws.visibility.clear_restriction("ws-b", "xavier")
    h.ws.add_member("ws-a", "tara", role="auditor", added_by="xavier", now_epoch=S.T0)
    r = x.post("/api/auth/users/tara/password", json={"workspace_id": "ws-a"})
    assert r.status_code == 200 and r.json()["password"], r.text
    h.ws.add_member("ws-b", "newhire", role="analyst", added_by="tara", now_epoch=S.T0)
    r = x.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "newhire",
                                         "role": "auditor"})
    assert r.status_code == 201, r.text


def test_a_restriction_elsewhere_does_not_stop_user_management_at_home(tmp_path):
    """xavier stays restricted in ws-b. A colleague who belongs to ws-a ALONE is still
    his to create, reset and disable there."""
    h, x = _two_workspace_admin(tmp_path)
    r = x.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "pat",
                                         "role": "analyst"})
    assert r.status_code == 201, r.text
    assert x.post("/api/auth/users/pat/password",
                  json={"workspace_id": "ws-a"}).status_code == 200
    assert x.post("/api/auth/users/pat/status",
                  json={"workspace_id": "ws-a", "status": "disabled"}).status_code == 200


def test_a_restriction_is_per_workspace(hub):
    """alice is restricted in ws-a; in ws-b, where nobody restricted her, she sees all."""
    from fastapi.testclient import TestClient
    hub.svc.workspaces.visibility  # the same store backs both workspaces
    p = cnapp_api.Principal(subject="alice", memberships={W.WS: "auditor", "ws-b": "auditor"})
    c = TestClient(cnapp_api.create_app(hub.svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": "ws-b"})
    r = c.get(f"/accounts/{W.A_OTHER}")
    assert r.status_code == 200 and V.HEADER not in r.headers
    c.headers.update({"X-Workspace-Id": W.WS})
    assert c.get(f"/accounts/{W.A_HID}").status_code == 404


def test_another_workspaces_group_is_not_found_through_this_one(hub):
    theirs = hub.svc.workspaces.visibility.create_group("ws-b", {"name": "b",
                                                                 "providers": ["aws"]})
    root = hub.client("root-admin", "admin")
    for method in ("GET", "PUT", "DELETE"):
        r = root.request(method, f"/workspaces/{W.WS}/visibility-groups/{theirs['group_id']}",
                         json={"name": "renamed"})
        assert r.status_code == 404, (method, r.text)
    assert hub.svc.workspaces.visibility.get_group("ws-b", theirs["group_id"])["name"] == "b"
