"""F4 of docs/MULTICLOUD_ROADMAP.md — schema v27 (cloud_connections, scopes, scope_closure,
workspace_scopes), hub/cnapp_scopes.ScopeStore, and the /connections + /scopes routes.

AWS accounts stay in `accounts` and are projected as scopes at read time; these tables
hold every other provider, so non-AWS estates can be stored without touching the AWS
account lifecycle.
"""
import os
import re
import sqlite3
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state
from store import aws_state_dialect as dia
from store import cnapp_backend
from hub import cnapp_scopes as S
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_workspace import WorkspaceStore

V27_TABLES = ("cloud_connections", "scopes", "scope_closure", "workspace_scopes")
SUB = "0b1f6471-1bf0-4dda-aec3-111122223333"
AZ_UID = f"azure.sub.{SUB}"
#: What a hub configured for AWS Secrets Manager resolves.
SM = ("secretsmanager://",)


def _azure(**over):
    body = {"provider": "azure", "environment": "public", "root_scope_kind": "sub",
            "root_scope_native_id": SUB, "auth_method": "federated_credential",
            "trust_binding": {"tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47"},
            "display_name": "prod-sub"}
    body.update(over)
    return body


def _store():
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    ids = iter("conn-%012x" % i for i in range(1, 100))
    return S.ScopeStore(reg._be, resolvable_schemes=SM, now=lambda: 1000,
                        id_gen=lambda: next(ids)), reg


# ── schema ────────────────────────────────────────────────────────────────────
def _tables_in(text):
    return re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", text)


def test_v27_tables_exist_in_both_dialects():
    sqlite_tables = set(_tables_in(aws_state._DDL))
    pg_tables = set(_tables_in("\n".join(dia.POSTGRES_DDL)))
    for t in V27_TABLES:
        assert t in sqlite_tables and t in pg_tables, t
    assert aws_state.SCHEMA_VERSION >= 27


def test_every_postgres_reference_points_at_an_earlier_table():
    """Postgres resolves REFERENCES at CREATE time; SQLite only at insert. So a table
    listed before the one it references migrates fine on SQLite (every offline test)
    and fails on the first fresh Postgres. v27 was first written exactly that way."""
    created = set()
    for stmt in dia.POSTGRES_DDL:
        m = re.search(r"CREATE TABLE IF NOT EXISTS (\w+)", stmt)
        if not m:
            continue
        table = m.group(1)
        for ref in re.findall(r"REFERENCES (\w+)", stmt):
            assert ref == table or ref in created, \
                f"{table} references {ref}, which POSTGRES_DDL creates later"
        created.add(table)


def test_a_v26_database_gains_the_v27_tables_and_keeps_its_accounts():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "state.db")
        be = cnapp_backend.backend_for(path)
        be.execute("INSERT INTO accounts(account_id, onboarding_method, first_seen_at, "
                   "updated_at) VALUES('123456789012','single',1,1)")
        for t in reversed(V27_TABLES):                      # roll back to a v26 shape
            be.execute(f"DROP TABLE {t}")
        be.raw.execute("PRAGMA user_version=26")
        be.raw.commit()
        be.raw.close()
        be2 = cnapp_backend.backend_for(path)
        names = {r[0] for r in be2.raw.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert set(V27_TABLES) <= names
        assert be2.raw.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION
        assert be2.scalar("SELECT COUNT(*) FROM accounts") == 1
        be2.raw.close()


def test_the_database_refuses_an_aws_scope():
    """AWS accounts live in `accounts`; a second record of one would be a second source
    of truth. The CHECK makes that structural, not a convention."""
    store, reg = _store()
    store.create_connection("ws-a", _azure())
    with pytest.raises(sqlite3.IntegrityError):
        reg._be.execute(
            "INSERT INTO scopes(scope_uid, provider, kind, native_id, connection_id, "
            "first_seen_at, updated_at) VALUES('123456789012','aws','account',"
            "'123456789012','conn-000000000001',1,1)")


# ── writes are validated ──────────────────────────────────────────────────────
def test_create_connection_stores_the_connection_and_its_root_scope():
    store, _ = _store()
    c = store.create_connection("ws-a", _azure(), created_by="admin@x")
    assert c["connection_id"] == "conn-000000000001"
    assert c["root_scope_uid"] == AZ_UID and c["status"] == "pending"
    assert c["credential_class"] == "keyless" and c["credential_configured"] is False
    assert "credential_ref" not in c, "the ref is masked like an account's ExternalId ref"
    s = store.get_scope(AZ_UID)
    assert (s["provider"], s["kind"], s["native_id"]) == ("azure", "sub", SUB)
    assert s["lifecycle"] == "in_scope" and s["connection_id"] == c["connection_id"]
    assert store.workspace_of_scope(AZ_UID) == "ws-a"


@pytest.mark.parametrize("over,needle", [
    ({"provider": "aws"}, "POST /accounts"),
    ({"provider": "nimbus"}, "provider must be"),
    ({"environment": "mars"}, "environment must be"),
    ({"auth_method": "password"}, "auth_method must be"),
    ({"root_scope_kind": "vm"}, "root scope"),
    ({"root_scope_native_id": "has space"}, "root scope"),
    ({"credential_ref": "secretsmanager://x"}, "keyless"),
    ({"auth_method": "client_secret"}, "needs a credential_ref"),
    ({"auth_method": "client_secret", "credential_ref": "s3cr3t-value"}, "never stored"),
    ({"trust_binding": {"client_secret": "abc"}}, "names a secret"),
    ({"trust_binding": {"nested": {"a": 1}}}, "scalar values"),
])
def test_invalid_connections_are_refused(over, needle):
    store, _ = _store()
    with pytest.raises(S.ScopeError) as e:
        store.create_connection("ws-a", _azure(**over))
    assert needle in str(e.value)


def test_a_shared_secret_is_accepted_with_a_warning():
    store, _ = _store()
    c = store.create_connection("ws-a", _azure(auth_method="client_secret",
                                               credential_ref="secretsmanager://ow/az"))
    assert c["credential_class"] == "shared_secret" and c["credential_configured"]
    assert any("DEGRADED" in w for w in S.connection_warnings(c))


def test_a_root_scope_cannot_be_connected_twice():
    store, _ = _store()
    store.create_connection("ws-a", _azure())
    with pytest.raises(S.ScopeConflict):
        store.create_connection("ws-b", _azure())


@pytest.mark.parametrize("body,uid", [
    ({"provider": "gcp", "root_scope_kind": "org", "root_scope_native_id": "1234567",
      "auth_method": "workload_identity_federation"}, "gcp.org.1234567"),
    ({"provider": "oracle", "environment": "oc1", "root_scope_kind": "tenancy",
      "root_scope_native_id": "ocid1.tenancy.oc1..aaaa", "auth_method": "api_key",
      "credential_ref": "secretsmanager://ow/oci"}, "oracle.tenancy.ocid1.tenancy.oc1..aaaa"),
    ({"provider": "alibaba", "environment": "international", "root_scope_kind": "account",
      "root_scope_native_id": "1234567890123456", "auth_method": "oidc_role"},
     "ali.account.1234567890123456"),
    ({"provider": "kubernetes", "root_scope_kind": "cluster",
      "root_scope_native_id": "4f1c-uid", "auth_method": "collector"}, "k8s.cluster.4f1c-uid"),
])
def test_every_non_aws_provider_can_be_stored(body, uid):
    store, _ = _store()
    assert store.create_connection("ws-a", body)["root_scope_uid"] == uid
    assert store.get_scope(uid) is not None


# ── the hierarchy and isolation ───────────────────────────────────────────────
def test_a_child_scope_inherits_its_ancestors_workspace_through_the_closure():
    store, _ = _store()
    store.create_connection("ws-a", _azure(root_scope_kind="mg", root_scope_native_id="root-mg"))
    store.add_child_scope("azure.mg.root-mg", "mg", "platform")
    child = store.add_child_scope("azure.mg.platform", "sub", SUB, display_name="prod")
    assert child["parent_uid"] == "azure.mg.platform" and child["lifecycle"] == "discovered"
    assert store.ancestors(AZ_UID) == [AZ_UID, "azure.mg.platform", "azure.mg.root-mg"]
    assert store.workspace_of_scope(AZ_UID) == "ws-a"
    assert {s["scope_uid"] for s in store.list_scopes("ws-a")} == {
        "azure.mg.root-mg", "azure.mg.platform", AZ_UID}
    assert store.list_scopes("ws-b") == []


def test_a_child_scope_cannot_cross_providers_or_duplicate():
    store, _ = _store()
    store.create_connection("ws-a", _azure(root_scope_kind="mg", root_scope_native_id="m"))
    with pytest.raises(S.ScopeError):
        store.add_child_scope("azure.mg.m", "project", "1")          # a GCP kind
    store.add_child_scope("azure.mg.m", "sub", SUB)
    with pytest.raises(S.ScopeConflict):
        store.add_child_scope("azure.mg.m", "sub", SUB)


def test_connections_are_listed_per_workspace():
    store, _ = _store()
    a = store.create_connection("ws-a", _azure())
    store.create_connection("ws-b", _azure(root_scope_native_id="0b1f6471-1bf0-4dda-aec3-999999999999"))
    assert [c["connection_id"] for c in store.list_connections("ws-a")] == [a["connection_id"]]
    assert store.get_connection("ws-b", a["connection_id"]) is None
    assert len(store.list_connections(None)) == 2


# ── the API ───────────────────────────────────────────────────────────────────
def _api(with_scopes=True):
    from hub import cnapp_api
    if not cnapp_api._HAVE_FASTAPI:
        pytest.skip("fastapi not installed")
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    from hub.cnapp_api import Principal
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    results = InMemoryResultStore()
    for acct, w in (("111111111111", "ws-a"), ("222222222222", "ws-b")):
        reg.upsert_account(acct, now_epoch=1, alias=f"aws-{w}")
        reg.set_onboarding_status(acct, "active", 1)
        reg.bind_account(acct, w, now_epoch=1)
    results.put("111111111111", {"account": "111111111111", "results": [
        {"status": "FAIL", "check_id": "S3-01", "section": "S3", "resource": "b",
         "message": "public | b", "severity": "HIGH", "compliance": {},
         "remediation_cmd": "aws s3api put-public-access-block ..."}]})
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x", workspaces=ws,
        scopes=(S.ScopeStore(reg._be, resolvable_schemes=SM, now=lambda: 1000)
                if with_scopes else None),
        clock=lambda: 5000)

    def client(ws_id, role="admin"):
        p = Principal(subject="u@x", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    client.service = svc          # for tests that seed it directly
    return client


def test_api_creates_and_reads_a_connection():
    client = _api()
    a = client("ws-a")
    r = a.post("/connections", json=_azure())
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["root_scope_uid"] == AZ_UID and "warnings" in body
    assert a.get(f"/connections/{body['connection_id']}").status_code == 200
    assert [c["connection_id"] for c in a.get("/connections").json()] == [body["connection_id"]]


def test_api_maps_refusals_to_400_and_409():
    a = _api()("ws-a")
    assert a.post("/connections", json=_azure(provider="aws")).status_code == 400
    assert a.post("/connections", json=_azure(auth_method="client_secret",
                                              credential_ref="raw")).status_code == 400
    assert a.post("/connections", json=_azure()).status_code == 201
    assert a.post("/connections", json=_azure()).status_code == 409


def test_api_writes_need_admin_and_reads_need_only_auditor():
    client = _api()
    assert client("ws-a", role="auditor").post("/connections", json=_azure()).status_code == 403
    assert client("ws-a", role="auditor").get("/scopes").status_code == 200


def test_api_lists_aws_accounts_and_stored_scopes_as_one_set():
    client = _api()
    a = client("ws-a")
    a.post("/connections", json=_azure())
    rows = {s["scope_uid"]: s for s in a.get("/scopes").json()}
    assert set(rows) == {"111111111111", AZ_UID}, "ws-b's account must not appear"
    assert rows["111111111111"]["provider"] == "aws" and rows["111111111111"]["status"] == "active"
    assert rows[AZ_UID]["provider"] == "azure" and rows[AZ_UID]["status"] == "pending"


def test_api_hides_another_workspaces_scopes():
    client = _api()
    client("ws-a").post("/connections", json=_azure())
    b = client("ws-b")
    assert b.get(f"/scopes/{AZ_UID}").status_code == 404
    assert b.get("/scopes/111111111111").status_code == 404
    assert b.get(f"/scopes/{AZ_UID}/findings").status_code == 404
    assert b.get("/scopes/not-a-scope").status_code == 404
    conn_id = client("ws-a").get("/connections").json()[0]["connection_id"]
    assert b.get(f"/connections/{conn_id}").status_code == 404


def test_api_findings_are_v2_and_say_whether_the_scope_was_scanned():
    client = _api()
    a = client("ws-a")
    out = a.get("/scopes/111111111111/findings").json()
    assert out["scanned"] is True and out["provider"] == "aws"
    (f,) = out["findings"]
    assert (f["provider"], f["scope_uid"], f["location"]) == ("aws", "111111111111", None)
    assert f["check_id"] == "S3-01" and f["status"] == "FAIL"
    a.post("/connections", json=_azure())
    never = a.get(f"/scopes/{AZ_UID}/findings").json()
    # contract v2: the head carries the scope's environment and path too
    assert never == {"provider": "azure", "environment": "public", "scope_uid": AZ_UID,
                     "scope_path": [AZ_UID], "scanned": False,
                     "findings": []}, "an unscanned scope must not read as clean"


def test_api_connections_are_501_when_the_feature_is_not_wired():
    a = _api(with_scopes=False)("ws-a")
    assert a.post("/connections", json=_azure()).status_code == 501
    assert a.get("/connections").status_code == 501
    assert {s["provider"] for s in a.get("/scopes").json()} == {"aws"}


# ── F13: a credential_ref must be one THIS hub can resolve ───────────────────
def _secret(ref):
    return _azure(auth_method="client_secret", credential_ref=ref)


def test_the_resolvable_schemes_are_the_configured_backends():
    from hub import cnapp_secrets
    for name in ("aws-secrets-manager", "secretsmanager", "aws", " AWS "):
        assert cnapp_secrets.resolvable_schemes({"CNAPP_SECRETS_BACKEND": name}) == SM
        assert cnapp_secrets.is_configured({"CNAPP_SECRETS_BACKEND": name})
    for env in ({}, {"CNAPP_SECRETS_BACKEND": ""}, {"CNAPP_SECRETS_BACKEND": "vault"}):
        assert cnapp_secrets.resolvable_schemes(env) == ()
        assert not cnapp_secrets.is_configured(env)


@pytest.mark.parametrize("schemes, ref, says", [
    (SM, "ssm://ow/azure", "cannot resolve a 'ssm' one"),
    ((), "secretsmanager://ow/azure", "no secret backend configured"),
    (SM, "s3cr3t-value", "never stored"),
    ((), "s3cr3t-value", "never stored"),
])
def test_a_ref_this_hub_cannot_resolve_is_refused_without_echoing_it(schemes, ref, says):
    with pytest.raises(S.ScopeError) as exc:
        S._validate_connection(_secret(ref), schemes)
    assert says in str(exc.value) and ref not in str(exc.value)


def test_a_resolvable_ref_and_a_keyless_method_are_accepted():
    assert S._validate_connection(_secret("secretsmanager://ow/az"), SM)[
        "credential_ref"] == "secretsmanager://ow/az"
    assert S._validate_connection(_azure(), ())["credential_class"] == "keyless"


def test_the_store_has_no_default_set_of_schemes():
    reg = AccountRegistry.open(":memory:")
    with pytest.raises(TypeError):
        S.ScopeStore(reg._be)


@pytest.mark.parametrize("backend, accepted", [("", False), ("aws-secrets-manager", True)])
def test_build_service_checks_refs_against_the_deployments_backend(
        tmp_path, monkeypatch, backend, accepted):
    from hub import cnapp_server
    monkeypatch.setenv("CNAPP_DB_URL", "sqlite:///%s" % (tmp_path / "ow.db"))
    monkeypatch.setenv("CNAPP_SECRETS_BACKEND", backend)
    svc = cnapp_server.build_service()
    body = _secret("secretsmanager://ow/az")
    if accepted:
        assert svc.scopes.create_connection("ws-default", body)["credential_configured"]
    else:
        with pytest.raises(S.ScopeError, match="no secret backend configured"):
            svc.scopes.create_connection("ws-default", body)
