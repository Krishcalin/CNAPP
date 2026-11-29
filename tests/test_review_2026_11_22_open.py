"""Regression tests for the findings the 2026-11-22 adversarial review left open and a
later slice closed (docs/reviews/2026-11-22-adversarial-review.md): A-4, A-8, I-6, C-18.

Each test fails on the tree the review read. Where a fix narrows what a restricted or
foreign caller reads, a twin proves the entitled caller still reads it.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

pytest.importorskip("fastapi")

from hub import cnapp_visibility as V                                    # noqa: E402
from test_visibility_route_walk import (A_HID, A_VIS, S_HID, S_VIS,      # noqa: E402
                                        SUB_HID, SUB_VIS, WS, Hub)

# ── A-4: the visibility scrub knows the workspace's hidden non-AWS scopes ────
GCP_VIS, GCP_HID = "gcp.project.pay-app-eu", "gcp.project.pay-app"
K8S_HID_UID = "5f0c1a3e-9d2b-4c77-8e15-0123456789ab"
OCID_HID = "ocid1.tenancy.oc1..aaaaaaaexampleuniqueid"
RULES = "conn-a4"


def _vis(scopes, members):
    group = V.compile_group({"group_id": "vg-000000000001", "workspace_id": WS, "name": "g",
                             "members": members})
    return V.Visibility(WS, "alice", (group,), scopes=scopes)


def test_a4_a_hidden_scope_is_recognised_by_uid_and_by_native_id():
    pairs = [(S_VIS, SUB_VIS), (S_HID, SUB_HID),
             (f"k8s.cluster.{K8S_HID_UID}", K8S_HID_UID),
             (f"oracle.tenancy.{OCID_HID}", OCID_HID)]
    v = _vis(lambda: pairs, [A_VIS, S_VIS])
    for text in (S_HID, SUB_HID, SUB_HID.upper(),
                 f"/subscriptions/{SUB_HID}/resourceGroups/rg/providers/x/y",
                 f"cluster {K8S_HID_UID} is unreachable", f"k8s.cluster.{K8S_HID_UID}",
                 OCID_HID, f"oracle.tenancy.{OCID_HID}"):
        assert v.names_hidden_scope(text), text
        assert v.names_hidden_account(text), text
    for text in (S_VIS, f"/subscriptions/{SUB_VIS}/resourceGroups/rg", "no scope here", "",
                 SUB_HID[:-1], f"x{SUB_HID}"):
        assert not v.names_hidden_scope(text), text
    out = v.scrub({"account_glob": S_HID, "account_globs": [S_VIS, S_HID, SUB_HID.upper()],
                   "note": f"see {SUB_HID}", "n": 1})
    assert out == {"account_glob": "", "account_globs": [S_VIS], "note": "", "n": 1}


def test_a4_a_hidden_id_inside_a_visible_scopes_longer_id_is_not_a_mention():
    """``pay-app`` is hidden and ``pay-app-eu`` is visible: naming the visible project
    must not be scrubbed, and naming the hidden one still is."""
    pairs = [(GCP_VIS, "pay-app-eu"), (GCP_HID, "pay-app")]
    v = _vis(lambda: pairs, [GCP_VIS])
    assert not v.names_hidden_scope("projects/pay-app-eu/zones/europe-west1-b")
    assert not v.names_hidden_scope(GCP_VIS)
    assert v.names_hidden_scope("projects/pay-app/zones/us-central1-a")
    assert v.names_hidden_scope(GCP_HID)
    assert v.names_hidden_scope("projects/pay-app-eu and projects/pay-app")
    assert not v.names_hidden_scope("projects/pay-application")


def test_a4_an_unreadable_scope_store_fails_closed():
    def broken():
        raise RuntimeError("store down")
    v = _vis(broken, [A_VIS])
    assert v.names_hidden_scope("anything at all")
    assert v.scrub({"globs": ["a", "b"], "note": "x"}) == {"globs": [], "note": ""}


def test_a4_the_scopes_are_read_once_and_only_when_a_scrub_needs_them():
    calls = []

    def scopes():
        calls.append(1)
        return [(S_HID, SUB_HID)]
    v = _vis(scopes, [A_VIS])
    assert v.sees(A_VIS) and not calls
    assert v.names_hidden_scope(SUB_HID) and v.names_hidden_scope(S_HID)
    assert len(calls) == 1


@pytest.fixture(scope="module")
def hub():
    h = Hub()
    store = h.svc.connectors
    store.upsert_connector(RULES, now_epoch=1, type="webhook", name="a4-hook",
                           config={"url": "https://hooks.example.test/a4"},
                           secret_ref="secretsmanager://a4", enabled=True)
    h.svc.workspaces.bind_connector(RULES, WS, 1)
    store.upsert_rule(RULES, now_epoch=1, spec={
        "name": "non-aws", "account_glob": S_HID,
        "account_globs": [S_VIS, S_HID, SUB_HID.upper()]})
    h.svc.applications.create(WS, {
        "name": "Ledger", "owner": "owner@corp.example", "criticality": "high",
        "accounts": [A_VIS],
        "resource_arns": [
            f"/subscriptions/{SUB_VIS}/resourceGroups/rg/providers/Microsoft.Sql/servers/v",
            f"/subscriptions/{SUB_HID.upper()}/resourceGroups/rg/providers/"
            "Microsoft.Sql/servers/h"]})
    return h


def _names_hidden_sub(text: str) -> bool:
    return SUB_HID in text.lower()


@pytest.mark.parametrize("url", [f"/connectors/{RULES}/rules", "/applications"])
def test_a4_a_restricted_member_reads_no_hidden_scope_id(hub, url):
    """The review's reproduction: connector rules and application resource ids named a
    hidden Azure subscription and were served whole, because the scrub looked only for
    12 digits."""
    r = hub.client("alice", "auditor").get(url)
    assert r.status_code == 200, r.text
    assert not _names_hidden_sub(r.text), url
    assert SUB_VIS in r.text, "the visible subscription is still named"
    assert A_HID not in r.text


@pytest.mark.parametrize("url", [f"/connectors/{RULES}/rules", "/applications"])
def test_a4_an_unrestricted_member_still_reads_it(hub, url):
    r = hub.client("root", "auditor").get(url)
    assert r.status_code == 200, r.text
    assert _names_hidden_sub(r.text), url


def test_a4_the_hub_hands_the_scrub_the_stores_own_native_ids(hub):
    vis = hub.svc.visibility_for("alice", WS)
    hidden, seen = vis._scope_ids()
    assert set(hidden) == {S_HID, SUB_HID} and set(seen) == {S_VIS, SUB_VIS}
    assert hub.svc.visibility_for("root", WS) is None


# ── I-6: a request body is capped before authentication ──────────────────────
import asyncio                                                           # noqa: E402
import json                                                              # noqa: E402

from fastapi.testclient import TestClient                                # noqa: E402

from hub import cnapp_api, cnapp_body_limit as BL                        # noqa: E402

MIB = 1024 * 1024


def _anonymous(hub) -> TestClient:
    """The API with no principal wired: every route denies. What an unauthenticated
    caller meets."""
    return TestClient(cnapp_api.create_app(hub.svc), raise_server_exceptions=False)


def test_i6_every_limit_names_a_real_route(hub):
    app = cnapp_api.create_app(hub.svc)
    declared = {(m, r.path) for r in app.routes for m in (getattr(r, "methods", None) or ())}
    missing = sorted(set(BL.ROUTE_LIMITS) - declared)
    assert not missing, f"ROUTE_LIMITS names routes the API does not have: {missing}"
    assert all(limit > BL.DEFAULT_MAX_BYTES for limit in BL.ROUTE_LIMITS.values())


def test_i6_each_limit_is_the_bound_the_code_already_holds():
    from engine import cnapp_attest, cnapp_ctl, cnapp_outside_in, cnapp_scm
    from hub.cnapp_service import PlatformService
    assert BL.UPLOAD_MAX_BYTES == cnapp_ctl.MAX_INPUT_BYTES
    assert BL.DAST_MAX_BYTES == PlatformService.DAST_MAX_BYTES
    assert BL.OUTSIDE_IN_MAX_BYTES == 2 * cnapp_outside_in.MAX_BYTES
    assert BL.ATTESTATION_MAX_BYTES == 2 * cnapp_attest.MAX_PAYLOAD_BYTES
    assert BL.SCM_WEBHOOK_MAX_BYTES == cnapp_scm.MAX_BODY_BYTES


def test_i6_the_resolver_matches_a_route_and_nothing_wider():
    limit = BL.limit_resolver()
    assert limit("POST", "/accounts/111111111111/ingest") == BL.UPLOAD_MAX_BYTES
    assert limit("POST", "/scopes/azure.sub.x/dast") == BL.DAST_MAX_BYTES
    for method, path in (("POST", "/accounts"), ("PUT", "/accounts/111111111111/ingest"),
                         ("POST", "/accounts/111111111111/ingest/extra"),
                         ("POST", "/accounts/1/2/ingest"), ("POST", "/x/accounts/1/ingest"),
                         ("GET", "/scopes/azure.sub.x/dast"), ("POST", "/auth/login")):
        assert limit(method, path) == BL.DEFAULT_MAX_BYTES, (method, path)


def _drive(chunks, *, headers=(), method="POST", path="/accounts", app=None):
    """Run the middleware over a hand-fed request. Returns (status, chunks the
    middleware pulled from the wire, bytes the application was handed)."""
    pulled, handed, sent = [], [], []
    feed = list(chunks)

    async def receive():
        pulled.append(1)
        body = feed.pop(0)
        return {"type": "http.request", "body": body, "more_body": bool(feed)}

    async def send(message):
        sent.append(message)

    async def drain(scope, recv, snd):
        while True:
            m = await recv()
            if m["type"] != "http.request":
                break
            handed.append(len(m["body"]))
            if not m.get("more_body"):
                break
        await snd({"type": "http.response.start", "status": 200, "headers": []})
        await snd({"type": "http.response.body", "body": b"ok"})

    scope = {"type": "http", "method": method, "path": path, "root_path": "",
             "headers": list(headers)}
    asyncio.run(BL.BodyLimitMiddleware(app or drain)(scope, receive, send))
    starts = [m for m in sent if m["type"] == "http.response.start"]
    assert len(starts) == 1, sent
    return starts[0]["status"], len(pulled), sum(handed)


def test_i6_a_declared_oversize_body_is_refused_before_one_byte_is_read():
    over = str(BL.DEFAULT_MAX_BYTES + 1).encode()
    status, pulled, handed = _drive([b"x"], headers=[(b"content-length", over)])
    assert (status, pulled, handed) == (413, 0, 0)
    status, pulled, handed = _drive([b"x" * 10], headers=[(b"Content-Length", b"10")])
    assert (status, pulled, handed) == (200, 1, 10)


def test_i6_a_chunked_body_is_refused_at_the_limit_and_read_no_further():
    """No Content-Length: ten 300 KiB chunks. The fourth crosses 1 MiB. The middleware
    stops there, and the application never holds more than the limit."""
    chunks = [b"x" * (300 * 1024)] * 10
    status, pulled, handed = _drive(chunks)
    assert status == 413 and pulled == 4
    assert handed == 3 * 300 * 1024 <= BL.DEFAULT_MAX_BYTES


def test_i6_a_body_longer_than_it_declared_is_refused_too():
    chunks = [b"x" * (600 * 1024)] * 3
    status, pulled, _ = _drive(chunks, headers=[(b"content-length", b"100")])
    assert status == 413 and pulled == 2


def test_i6_an_application_that_fails_on_the_cut_stream_still_answers_413():
    async def raises(scope, recv, snd):
        while (await recv())["type"] == "http.request":
            pass
        raise RuntimeError("client disconnected")
    status, _, _ = _drive([b"x" * MIB, b"x" * MIB], app=raises)
    assert status == 413


def test_i6_an_upload_route_takes_more_than_the_default_and_no_more_than_its_own():
    status, pulled, handed = _drive([b"x" * MIB] * 3, path="/accounts/111111111111/ingest")
    assert (status, pulled, handed) == (200, 3, 3 * MIB)
    over = str(BL.UPLOAD_MAX_BYTES + 1).encode()
    assert _drive([b"x"], path="/accounts/111111111111/ingest",
                  headers=[(b"content-length", over)])[0] == 413


def test_i6_an_unauthenticated_caller_gets_413_not_a_parse(hub):
    """The review's reproduction: the body was read and parsed, then the gate answered.
    Now the oversized body is refused first, whatever the route."""
    c = _anonymous(hub)
    big = b'{"account_id":"' + b"1" * (BL.DEFAULT_MAX_BYTES + 1) + b'"}'
    for method, url in (("POST", "/accounts"), ("PUT", "/controls/x"),
                        ("POST", "/connections"), ("POST", f"/scopes/{S_HID}/scans"),
                        ("POST", "/no/such/route")):
        r = c.request(method, url, content=big, headers={"content-type": "application/json"})
        assert r.status_code == 413, (method, url, r.status_code)
        assert "too large" in r.json()["detail"]
    small = c.post("/accounts", json={"account_id": A_VIS})
    assert small.status_code == 403, "a body under the cap still meets the gate"


def test_i6_a_chunked_upload_through_the_real_app_is_refused(hub):
    def chunks():
        for _ in range(5):
            yield b"x" * (300 * 1024)
    r = _anonymous(hub).post("/accounts", content=chunks(),
                             headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_i6_a_document_route_still_takes_a_large_document(hub):
    doc = {"doc": {"pad": "x" * (2 * MIB)}, "source_tool": "trivy"}
    r = hub.client("root", "admin").post(f"/accounts/{A_VIS}/ingest", json=doc)
    assert r.status_code != 413, r.text[:200]
    r = hub.client("root", "admin").post(f"/scopes/{S_VIS}/dast", json={"pad": "x" * (2 * MIB)})
    assert r.status_code == 400, "over the default, under the route's own limit: parsed"


def test_i6_the_cap_holds_under_the_hosted_mount(hub):
    """In production the API is mounted at /api: the route limits must still be found."""
    p = cnapp_api.Principal(subject="root", memberships={WS: "admin"})
    c = TestClient(cnapp_api.create_hosted_app(hub.svc, current_principal=lambda: p),
                   raise_server_exceptions=False)
    c.headers.update({"X-Workspace-Id": WS})
    doc = json.dumps({"doc": {"pad": "x" * (2 * MIB)}, "source_tool": "trivy"})
    h = {"content-type": "application/json"}
    assert c.post(f"/api/accounts/{A_VIS}/ingest", content=doc, headers=h).status_code != 413
    assert c.post("/api/accounts", content=doc, headers=h).status_code == 413
    assert c.get("/api/accounts").status_code == 200


# ── A-8: a connector's name is unique inside its workspace (schema v59) ──────
import sqlite3                                                           # noqa: E402

from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state, aws_state_dialect as dia, cnapp_backend     # noqa: E402

HOOK = {"type": "webhook", "config": {"url": "https://hooks.example.test/a8"},
        "secret": "s3cret-value"}


def _admin_of(hub, ws: str) -> TestClient:
    p = cnapp_api.Principal(subject=f"admin-{ws}", memberships={ws: "admin"})
    c = TestClient(cnapp_api.create_app(hub.svc, current_principal=lambda: p),
                   raise_server_exceptions=False)
    c.headers.update({"X-Workspace-Id": ws})
    return c


def test_a8_another_tenants_connector_name_cannot_be_tested_for(hub):
    """The review's reproduction: ws-b creating a connector named like one of ws-a's was
    told "connector name already in use", which says the name exists in a workspace the
    caller is not in. Each workspace now has its own names."""
    a, b = _admin_of(hub, WS), _admin_of(hub, "ws-b")
    first = a.post("/connectors", json={**HOOK, "name": "pager"})
    assert first.status_code == 201, first.text
    second = b.post("/connectors", json={**HOOK, "name": "pager"})
    assert second.status_code == 201, second.text
    assert first.json()["connector_id"] != second.json()["connector_id"]
    # the fixture's own connectors of ws-a ("hook", "a4-hook") are free in ws-b too
    assert b.post("/connectors", json={**HOOK, "name": "hook"}).status_code == 201
    # inside one workspace the name is still taken, and says so
    again = a.post("/connectors", json={**HOOK, "name": "pager"})
    assert again.status_code == 400 and "already in use" in again.text
    assert [c["name"] for c in b.get("/connectors").json()] == ["hook", "pager"]
    assert "pager" in [c["name"] for c in a.get("/connectors").json()]


def test_a8_a_rename_is_checked_inside_the_workspace_only(hub):
    a, b = _admin_of(hub, WS), _admin_of(hub, "ws-b")
    mine = a.post("/connectors", json={**HOOK, "name": "rename-me"}).json()["connector_id"]
    assert a.post("/connectors", json={**HOOK, "name": "taken-here"}).status_code == 201
    assert b.post("/connectors", json={**HOOK, "name": "only-in-b"}).status_code == 201
    # another tenant's name is free, and the answer does not differ from any other rename
    r = a.put(f"/connectors/{mine}", json={"name": "only-in-b"})
    assert r.status_code == 200 and r.json()["name"] == "only-in-b"
    # a name this workspace already uses is a clean 400 (it was an unhandled error)
    r = a.put(f"/connectors/{mine}", json={"name": "taken-here"})
    assert r.status_code == 400 and "already in use" in r.text
    assert a.get(f"/connectors/{mine}").json()["name"] == "only-in-b"


def test_a8_a_failed_create_leaves_nothing_behind(hub):
    a = _admin_of(hub, WS)
    assert a.post("/connectors", json={**HOOK, "name": "once"}).status_code == 201
    before = hub.be.scalar("SELECT COUNT(*) FROM connectors")
    assert a.post("/connectors", json={**HOOK, "name": "once"}).status_code == 400
    assert hub.be.scalar("SELECT COUNT(*) FROM connectors") == before
    assert hub.be.scalar("SELECT COUNT(*) FROM connectors c WHERE NOT EXISTS (SELECT 1 FROM "
                         "connector_workspace w WHERE w.connector_id = c.connector_id "
                         "AND w.workspace_id = c.workspace_id)") == 0


def test_a8_an_unbound_connector_counts_as_the_default_workspaces():
    """A single-tenant hub binds nothing at create time and the seed binds every unbound
    connector to ws-default on the next open. The index counts it there from the start,
    so that bind can never collide and names stay unique on a single-tenant hub."""
    be = cnapp_backend.backend_for(":memory:", check_same_thread=False)
    store, ws = cc.ConnectorStore(be), WorkspaceStore(be)
    ws.create_workspace("ws-x", name="x", now_epoch=1)
    store.upsert_connector("c1", now_epoch=1, type="webhook", name="n")
    with pytest.raises(Exception) as e:
        store.upsert_connector("c2", now_epoch=1, type="webhook", name="n")
    assert cc._is_unique_violation(e.value)
    with pytest.raises(Exception) as e:
        store.upsert_connector("c3", now_epoch=1, type="webhook", name="n",
                               workspace_id="ws-default")
    assert cc._is_unique_violation(e.value)
    store.upsert_connector("c4", now_epoch=1, type="webhook", name="n", workspace_id="ws-x")
    ws.bind_connector("c4", "ws-x", 1)
    # insert first, bind after (what the tests and the seed do): the bind carries it over
    store.upsert_connector("c5", now_epoch=1, type="webhook", name="m")
    ws.bind_connector("c5", "ws-x", 1)
    assert dict(be.query_one("SELECT workspace_id FROM connectors WHERE connector_id='c5'")
                )["workspace_id"] == "ws-x"
    store.upsert_connector("c6", now_epoch=1, type="webhook", name="m")     # free again
    # an update never moves a connector's workspace
    store.upsert_connector("c4", now_epoch=2, name="n2", workspace_id="ws-default")
    assert dict(be.query_one("SELECT workspace_id FROM connectors WHERE connector_id='c4'")
                )["workspace_id"] == "ws-x"


def _v58_database(path: str) -> None:
    """A database as schema v58 left it: connectors with no workspace_id, the hub-wide
    name index, two workspaces' connectors and one bound to none."""
    old = aws_state._DDL.replace(",\n  workspace_id TEXT);", ");")
    assert old != aws_state._DDL, "the v58 shape could not be rebuilt from _DDL"
    raw = sqlite3.connect(path)
    raw.executescript(old)
    raw.execute("CREATE UNIQUE INDEX ix_conn_name ON connectors(name)")
    for wsid in ("ws-default", "ws-a", "ws-b"):
        raw.execute("INSERT INTO workspaces(workspace_id,name,slug,status,created_at,"
                    "updated_at) VALUES(?,?,?,?,1,1)", (wsid, wsid, wsid, "active"))
    for cid, name, wsid in (("c-a", "alpha", "ws-a"), ("c-b", "beta", "ws-b"),
                            ("c-free", "gamma", None)):
        raw.execute("INSERT INTO connectors(connector_id,type,name,enabled,config_json,"
                    "created_at,updated_at) VALUES(?,'webhook',?,0,'{}',1,1)", (cid, name))
        if wsid:
            raw.execute("INSERT INTO connector_workspace(connector_id,workspace_id,"
                        "created_at) VALUES(?,?,1)", (cid, wsid))
    raw.execute("INSERT INTO connector_rules(connector_id,name,created_at,updated_at) "
                "VALUES('c-a','keep me',1,1)")
    raw.execute("PRAGMA user_version=58")
    raw.commit()
    raw.close()


def _indexes(be) -> set:
    return {r[0] for r in be.raw.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='connectors'")}


def test_a8_a_v58_database_is_migrated_and_keeps_its_rows(tmp_path):
    assert aws_state.SCHEMA_VERSION >= 59
    db = str(tmp_path / "v58.db")
    _v58_database(db)
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    assert be.raw.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION
    names = _indexes(be)
    assert "ix_conn_ws_name" in names and "ix_conn_name" not in names
    rows = {r[0]: (r[1], r[2]) for r in be.raw.execute(
        "SELECT connector_id, name, workspace_id FROM connectors")}
    # the unbound one is bound to ws-default by the seed, and its column follows
    assert rows == {"c-a": ("alpha", "ws-a"), "c-b": ("beta", "ws-b"),
                    "c-free": ("gamma", "ws-default")}
    store = cc.ConnectorStore(be)
    assert [r.name for r in store.list_rules("c-a")] == ["keep me"]
    # ws-b may now use ws-a's name, ws-a may not repeat its own, and the default
    # workspace may not repeat the unbound connector's
    store.upsert_connector("c-new", now_epoch=2, type="webhook", name="alpha",
                           workspace_id="ws-b")
    for cid, name, wsid in (("c-dup", "alpha", "ws-a"), ("c-dup2", "gamma", "ws-default"),
                            ("c-dup3", "gamma", None)):
        with pytest.raises(Exception) as e:
            store.upsert_connector(cid, now_epoch=2, type="webhook", name=name,
                                   workspace_id=wsid)
        assert cc._is_unique_violation(e.value), (cid, e.value)
    be.close()
    # a second open changes nothing
    be =cnapp_backend.backend_for(db, check_same_thread=False)
    assert not dia.sqlite_needs_connector_name_upgrade(be.raw)
    assert not dia.sqlite_needs_connector_workspace_column(be.raw)
    assert _indexes(be) == names
    be.close()


def test_a8_a_database_stamped_v59_without_the_index_still_gets_it(tmp_path):
    """The upgrade is keyed on the stored schema, not on the version stamp."""
    db = str(tmp_path / "stamped.db")
    _v58_database(db)
    raw = sqlite3.connect(db)
    raw.execute(f"PRAGMA user_version={aws_state.SCHEMA_VERSION}")
    raw.commit()
    raw.close()
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    assert "ix_conn_ws_name" in _indexes(be) and "ix_conn_name" not in _indexes(be)
    assert "workspace_id" in [r[1] for r in be.raw.execute("PRAGMA table_info(connectors)")]


def test_a8_the_type_rebuild_keeps_the_column_and_the_new_index(tmp_path):
    """A v58 database that also predates a connector type: the column is added before
    the rebuild copies the table, and the rebuild recreates the per-workspace index."""
    db = str(tmp_path / "old-types.db")
    _v58_database(db)
    raw = sqlite3.connect(db)
    sql = raw.execute("SELECT sql FROM sqlite_master WHERE name='connectors'").fetchone()[0]
    narrowed = sql.replace(aws_state.connector_type_check(),
                           "CHECK(type IN ('jira','slack','pagerduty','splunk','webhook'))")
    assert narrowed != sql
    raw.execute("PRAGMA writable_schema=ON")
    raw.execute("UPDATE sqlite_master SET sql=? WHERE name='connectors'", (narrowed,))
    raw.commit()
    raw.close()
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    store = cc.ConnectorStore(be)
    store.upsert_connector("c-sn", now_epoch=2, type="servicenow", name="SN")
    assert _indexes(be) >= {"ix_conn_ws_name"} and "ix_conn_name" not in _indexes(be)
    assert dict(be.query_one("SELECT workspace_id FROM connectors WHERE connector_id='c-a'")
                )["workspace_id"] == "ws-a"
    assert [r.name for r in store.list_rules("c-a")] == ["keep me"]


def test_a8_postgres_gets_the_same_upgrade_and_it_can_be_repeated():
    alters = list(dia.POSTGRES_ALTERS)
    add = "ALTER TABLE connectors ADD COLUMN IF NOT EXISTS workspace_id TEXT"
    assert add in alters
    at = alters.index(add)
    assert alters[at + 1:at + 1 + len(dia.CONNECTOR_NAME_UPGRADE)] == dia.CONNECTOR_NAME_UPGRADE, \
        "the column is added first, then the same statements SQLite runs"
    assert "DROP INDEX IF EXISTS ix_conn_name" in dia.CONNECTOR_NAME_UPGRADE
    assert dia.CONNECTOR_NAME_INDEX_SQL.startswith("CREATE UNIQUE INDEX IF NOT EXISTS")
    assert dia.CONNECTOR_NAME_INDEX_SQL in dia.SQLITE_CONNECTOR_TYPE_REBUILD
    for ddl in ("\n".join(dia.POSTGRES_DDL), aws_state._DDL):
        assert "ix_conn_name ON" not in ddl, "the hub-wide index must not be created again"
        assert "CREATE UNIQUE INDEX IF NOT EXISTS ix_conn_ws_name" not in ddl, \
            "the index cannot be in the base DDL: it runs before the column exists"
    pg_table = next(s for s in dia.POSTGRES_DDL
                    if s.startswith("CREATE TABLE IF NOT EXISTS connectors("))
    assert "workspace_id TEXT" in pg_table


@pytest.mark.skipif(not os.environ.get("CNAPP_TEST_POSTGRES_URL"),
                    reason="set CNAPP_TEST_POSTGRES_URL to check v59 on a real Postgres")
def test_a8_v59_on_a_real_postgres():
    url = os.environ["CNAPP_TEST_POSTGRES_URL"]
    be = cnapp_backend.backend_for(url)
    try:
        # put the database back to v58 for connectors, then migrate again
        with be._conn() as c:
            c.execute("DROP INDEX IF EXISTS ix_conn_ws_name")
            c.execute("DELETE FROM connector_workspace WHERE connector_id LIKE 'a8-%'")
            c.execute("DELETE FROM connectors WHERE connector_id LIKE 'a8-%'")
            c.execute("ALTER TABLE connectors DROP COLUMN IF EXISTS workspace_id")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ix_conn_name ON connectors(name)")
            c.commit()
        store, ws = cc.ConnectorStore(be), WorkspaceStore(be)
        for wsid in ("a8-ws-a", "a8-ws-b"):
            if ws.get_workspace(wsid) is None:
                ws.create_workspace(wsid, name=wsid, now_epoch=1)
        be.execute("INSERT INTO connectors(connector_id,type,name,enabled,config_json,"
                   "created_at,updated_at) VALUES('a8-old','webhook','a8-alpha',0,'{}',1,1)")
        be.execute("INSERT INTO connector_workspace(connector_id,workspace_id,created_at) "
                   "VALUES('a8-old','a8-ws-a',1)")
        be.migrate()
        be.migrate()                                  # repeatable
        idx = {dict(r)["indexname"] for r in be.query_all(
            "SELECT indexname FROM pg_indexes WHERE tablename='connectors'")}
        assert "ix_conn_ws_name" in idx and "ix_conn_name" not in idx
        assert dict(be.query_one("SELECT workspace_id FROM connectors WHERE "
                                 "connector_id='a8-old'"))["workspace_id"] == "a8-ws-a"
        store.upsert_connector("a8-new", now_epoch=2, type="webhook", name="a8-alpha",
                               workspace_id="a8-ws-b")
        with pytest.raises(Exception) as e:
            store.upsert_connector("a8-dup", now_epoch=2, type="webhook", name="a8-alpha",
                                   workspace_id="a8-ws-a")
        assert cc._is_unique_violation(e.value)
    finally:
        for stmt in ("DELETE FROM connector_workspace WHERE connector_id LIKE 'a8-%'",
                     "DELETE FROM connectors WHERE connector_id LIKE 'a8-%'"):
            be.execute(stmt)
        be.close()


# ── C-18: a store whose encryption is not stated is served as a third state ──
from engine import aws_dspm                                              # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402

C18 = "444444444444"


def _c18_graph() -> SecurityGraph:
    g = SecurityGraph()
    for nid, name, props in (
            ("arn:aws:s3:::yes", "yes", {"encrypted": True}),
            ("arn:aws:s3:::no", "no", {"encrypted": False}),
            ("arn:aws:dynamodb:us-east-1:444444444444:table/unstated", "unstated", {}),
            ("arn:aws:s3:::null", "null", {"encrypted": None}),
            ("arn:aws:secretsmanager:us-east-1:444444444444:secret:s", "s", {"secret": True})):
        g.add_node(nid, "S3Bucket", name=name, crown_jewel=True, sensitivity="pii", **props)
    return g


def test_c18_unknown_encryption_is_none_with_a_reason_never_false():
    """The review's reproduction: a store with no ``encrypted`` fact was served
    ``encrypted: false``, which is the value a store that IS unencrypted gets."""
    inv = aws_dspm.compute_inventory(_c18_graph(), account=C18)
    by = {s["label"]: s for s in inv["stores"]}
    assert by["yes"]["encrypted"] is True and by["yes"]["encrypted_reason"] is None
    assert by["no"]["encrypted"] is False and by["no"]["encrypted_reason"] is None
    assert by["s"]["encrypted"] is True, "a Secrets Manager secret is always encrypted"
    for name in ("unstated", "null"):
        assert by[name]["encrypted"] is None, name
        assert by[name]["encrypted_reason"] == aws_dspm.ENCRYPTION_NOT_STATED
        assert by[name]["exposure_rank"] == 0, "not ranked as a known-unencrypted store"
    assert inv["unencrypted"] == 1 and inv["encryption_unknown"] == 2
    assert inv["total"] == 5
    assert "does not state" in aws_dspm.ENCRYPTION_NOT_STATED


def test_c18_the_api_serves_the_third_state_and_the_org_view_counts_it(hub):
    reg = hub.svc.registry
    reg.upsert_account(C18, now_epoch=1, alias="c18")
    reg.set_onboarding_status(C18, "active", 1)
    reg.bind_account(C18, WS, now_epoch=1)
    hub.svc.results.put(C18, {"account": C18, "graph_full": _c18_graph().to_dict()})
    c = hub.client("root", "auditor")
    r = c.get(f"/accounts/{C18}/data/inventory")
    assert r.status_code == 200, r.text
    body = r.json()
    states = {s["label"]: (s["encrypted"], s["encrypted_reason"]) for s in body["stores"]}
    assert states["unstated"] == (None, aws_dspm.ENCRYPTION_NOT_STATED)
    assert states["no"] == (False, None) and states["yes"] == (True, None)
    assert body["unencrypted"] == 1 and body["encryption_unknown"] == 2
    org = c.get("/org/data/inventory").json()
    row = next(a for a in org["accounts"] if a["account"] == C18)
    assert row["unencrypted"] == 1 and row["encryption_unknown"] == 2
    assert org["overall"]["encryption_unknown"] >= 2
