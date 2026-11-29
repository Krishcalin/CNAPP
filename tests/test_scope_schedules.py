"""Scheduled scans for non-AWS scopes (schema v52, hub/cnapp_scopes.py).

An Azure subscription, a Google Cloud project, a Kubernetes cluster or an Oracle tenancy
now takes a cadence like an AWS account: the worker's tick queues the scopes that are
due and drains them in the same pass. A schedule the scheduler will not act on says why,
so a held schedule never reads as a scope that is being watched.
"""
import os
import sqlite3
import sys
import tempfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_azure as F                                                  # noqa: E402
from hub import cnapp_scopes as S, cnapp_worker                          # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from providers import azure_plugin                                       # noqa: E402
from store import aws_state, cnapp_backend                               # noqa: E402

SM = ("secretsmanager://",)
TENANT = "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
SCOPE = F.SCOPE
T0 = 1_800_000_000


class Hub:
    def __init__(self):
        from fastapi.testclient import TestClient
        from hub.cnapp_api import Principal
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        self.now = T0
        reg = AccountRegistry.open(":memory:")
        ws = WorkspaceStore(reg._be)
        ws.create_workspace("ws-a", name="Acme", now_epoch=1)
        ws.create_workspace("ws-b", name="Beta", now_epoch=1)
        ids = iter(range(1, 10 ** 6))

        def session(plugin, conn, scope_uid):
            return azure_plugin.AzureSession(
                conn["environment"], scope_uid, F.FakeResourceGraph(F.exposed_estate()),
                container_source=F.FakeBlobContainers(), arm_source=F.FakeArm(F.exposed_arm()))
        self.svc = PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
            workspaces=ws, scopes=S.ScopeStore(reg._be, resolvable_schemes=SM,
                                               now=lambda: self.now),
            scope_session_factory=session, clock=lambda: self.now,
            job_id_gen=lambda: "job-%d" % next(ids))

        def client(ws_id, role="admin"):
            p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
            c = TestClient(cnapp_api.create_app(self.svc, current_principal=lambda: p))
            c.headers.update({"X-Workspace-Id": ws_id})
            return c
        self.client = client
        r = client("ws-a").post("/connections", json={
            "provider": "azure", "environment": "public", "root_scope_kind": "sub",
            "root_scope_native_id": F.SUB, "auth_method": "client_secret",
            "credential_ref": "secretsmanager://ow/az", "display_name": "prod",
            "trust_binding": {"tenant_id": TENANT,
                              "client_id": "11111111-2222-3333-4444-555555555555"}})
        assert r.status_code == 201, r.text
        self.cid = r.json()["connection_id"]

    def activate(self, health="healthy"):
        self.svc.scopes.set_connection_health(self.cid, health=health, status="active",
                                              now=self.now)


@pytest.fixture()
def hub():
    return Hub()


# ── setting and reading a cadence ────────────────────────────────────────────
def test_a_scope_takes_a_cadence_and_says_when_it_is_next_due(hub):
    a = hub.client("ws-a")
    assert a.get(f"/scopes/{SCOPE}/schedule").json()["held"] == \
        "scanned on demand only: no cadence is set"
    hub.activate()
    r = a.put(f"/scopes/{SCOPE}/schedule", json={"schedule": "daily"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scan_schedule"] == "daily" and body["held"] is None
    assert body["next_due_at"] == T0, "never scanned: due now"
    assert a.get(f"/scopes/{SCOPE}/schedule").json()["scan_schedule"] == "daily"
    off = a.put(f"/scopes/{SCOPE}/schedule", json={"schedule": "off"}).json()
    assert off["scan_schedule"] == "off" and off["next_due_at"] is None
    assert hub.svc.scopes._be.query_one("SELECT COUNT(*) AS n FROM scope_schedules")["n"] == 0


def test_a_bad_cadence_an_aws_account_and_another_workspace_are_refused(hub):
    a = hub.client("ws-a")
    assert a.put(f"/scopes/{SCOPE}/schedule", json={"schedule": "fortnightly"}).status_code == 400
    assert a.put(f"/scopes/{SCOPE}/schedule",
                 json={"schedule": "interval:0"}).status_code == 400
    assert hub.svc.scopes.scan_schedule(SCOPE) == "off", "nothing was stored"
    b = hub.client("ws-b")
    assert b.get(f"/scopes/{SCOPE}/schedule").status_code == 404
    assert b.put(f"/scopes/{SCOPE}/schedule", json={"schedule": "daily"}).status_code == 404
    assert hub.client("ws-a", role="auditor").put(
        f"/scopes/{SCOPE}/schedule", json={"schedule": "daily"}).status_code == 403
    with pytest.raises(KeyError):
        hub.svc.set_scope_scan_schedule("123456789012", "daily", is_superadmin=True)


def test_an_aws_account_reads_and_sets_the_cadence_its_account_row_holds(hub):
    """One store, not two: the scope route writes accounts.scan_schedule, the value
    PUT /accounts/{id}/schedule writes and the AWS scheduler reads."""
    acct = "210987654321"
    reg = hub.svc.registry
    reg.upsert_account(acct, now_epoch=1)
    reg.set_onboarding_status(acct, "active", 1)
    reg.bind_account(acct, "ws-a", now_epoch=1)
    a = hub.client("ws-a")
    r = a.put(f"/scopes/{acct}/schedule", json={"schedule": "weekly"})
    assert r.status_code == 200, r.text
    assert reg.get_account(acct)["scan_schedule"] == "weekly"
    body = a.get(f"/scopes/{acct}/schedule").json()
    assert body["scan_schedule"] == "weekly" and body["next_due_at"] == T0
    assert hub.svc.scopes._be.query_one("SELECT COUNT(*) AS n FROM scope_schedules")["n"] == 0
    assert hub.client("ws-b").get(f"/scopes/{acct}/schedule").status_code == 404


def test_a_provider_with_no_plugin_cannot_be_scheduled(hub, monkeypatch):
    # Every provider has a plugin now, so this runs on a hub whose registry lacks one.
    from engine import cnapp_provider
    from hub import cnapp_service
    full = cnapp_service.provider_registry()
    monkeypatch.setattr(cnapp_service, "_PROVIDERS", cnapp_provider.ProviderRegistry(
        [full.get(n) for n in full.names() if n != "alibaba"]))
    a = hub.client("ws-a")
    r = a.post("/connections", json={
        "provider": "alibaba", "environment": "international", "root_scope_kind": "rd",
        "root_scope_native_id": "rd-demo", "auth_method": "oidc_role", "display_name": "ali",
        "trust_binding": {"role_arn": "acs:ram::1234567890:role/overwatch-reader"}})
    assert r.status_code == 201, r.text
    uid = r.json()["root_scope_uid"]
    r = a.put(f"/scopes/{uid}/schedule", json={"schedule": "daily"})
    assert r.status_code == 400 and "alibaba" in r.text.lower()
    assert a.put(f"/scopes/{uid}/schedule", json={"schedule": "off"}).status_code == 200


# ── the scheduler ────────────────────────────────────────────────────────────
def test_a_pending_connection_holds_the_schedule_and_says_why(hub):
    a = hub.client("ws-a")
    a.put(f"/scopes/{SCOPE}/schedule", json={"schedule": "hourly"})
    state = a.get(f"/scopes/{SCOPE}/schedule").json()
    assert state["next_due_at"] is None and "not been validated" in state["held"]
    assert hub.svc.schedule_due_scope_scans() == []


def test_a_due_scope_is_queued_once_per_interval_and_the_tick_runs_it(hub):
    hub.activate()
    a = hub.client("ws-a")
    a.put(f"/scopes/{SCOPE}/schedule", json={"schedule": "hourly"})
    out = cnapp_worker.scheduler_tick(hub.svc)
    assert out["enqueued_scopes"] == ["job-1"] and out["scope_schedule_error"] is None
    assert [r["status"] for r in out["ran"]] == ["done"], "queued and drained in one tick"
    scans = a.get(f"/scopes/{SCOPE}/scans").json()
    assert scans[0]["requested_by"] == "scheduler"
    hub.now += 1800
    assert hub.svc.schedule_due_scope_scans() == [], "half an hour: not due"
    assert a.get(f"/scopes/{SCOPE}/schedule").json()["next_due_at"] == T0 + 3600
    hub.now += 1800
    assert hub.svc.schedule_due_scope_scans() == ["job-2"]
    held = a.get(f"/scopes/{SCOPE}/schedule").json()
    assert held["held"] == "a scan is already queued or running"
    assert hub.svc.schedule_due_scope_scans() == [], "one outstanding scan per scope"


def test_a_failed_scan_is_retried_after_an_interval_not_every_tick(hub):
    hub.activate()
    hub.svc.scope_session_factory = lambda *a: (_ for _ in ()).throw(RuntimeError("down"))
    hub.client("ws-a").put(f"/scopes/{SCOPE}/schedule", json={"schedule": "hourly"})
    out = cnapp_worker.scheduler_tick(hub.svc)
    assert out["enqueued_scopes"] and out["ran"][0]["status"] == "error"
    hub.now += 600
    assert cnapp_worker.scheduler_tick(hub.svc)["enqueued_scopes"] == []
    hub.now += 3000
    assert cnapp_worker.scheduler_tick(hub.svc)["enqueued_scopes"] != []


@pytest.mark.parametrize("status,health,why", [
    ("disabled", "healthy", "the connection is disabled"),
    ("denied", "healthy", "different tenant"),
    ("active", "unauthorized", "credential was refused"),
])
def test_a_stopped_connection_is_never_scheduled(hub, status, health, why):
    hub.client("ws-a").put(f"/scopes/{SCOPE}/schedule", json={"schedule": "hourly"})
    hub.svc.scopes.set_connection_health(hub.cid, health=health, status=status, now=hub.now)
    assert hub.svc.schedule_due_scope_scans() == []
    assert why in hub.client("ws-a").get(f"/scopes/{SCOPE}/schedule").json()["held"]


def test_the_sweep_is_scoped_to_a_workspace(hub):
    hub.activate()
    hub.client("ws-a").put(f"/scopes/{SCOPE}/schedule", json={"schedule": "hourly"})
    assert hub.svc.schedule_due_scope_scans(workspace_id="ws-b") == []
    assert hub.svc.schedule_due_scope_scans(workspace_id="ws-a") == ["job-1"]


def test_a_scheduling_failure_does_not_cost_the_tick_its_scans(hub):
    def boom(**kw):
        raise RuntimeError("store down")
    hub.svc.schedule_due_scope_scans = boom
    out = cnapp_worker.scheduler_tick(hub.svc)
    assert out["enqueued_scopes"] == [] and "store down" in out["scope_schedule_error"]


def test_the_worker_log_counts_scheduled_scope_scans(hub):
    hub.activate()
    hub.client("ws-a").put(f"/scopes/{SCOPE}/schedule", json={"schedule": "hourly"})
    lines = []
    cnapp_worker.run_forever(hub.svc, ticks=1, sleep=lambda s: None, log=lines.append)
    assert any(line.startswith("tick 1: enqueued 0, ran 1, 1 scope scan(s) scheduled")
               for line in lines), lines


# ── the schema ───────────────────────────────────────────────────────────────
def test_v52_creates_the_table_on_a_database_that_lacks_it():
    assert aws_state.SCHEMA_VERSION >= 52
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "old.db")
        reg = AccountRegistry.open(path)
        reg._be.raw.execute("DROP TABLE scope_schedules")
        reg._be.raw.commit()
        reg._be.raw.close()
        be = cnapp_backend.SqliteBackend(sqlite3.connect(path, check_same_thread=False))
        be.migrate()
        have = {r[0] for r in be.raw.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        be.raw.close()
        assert "scope_schedules" in have


def test_setting_a_cadence_takes_the_scopes_lock_first_on_postgres():
    """DELETE then INSERT: two concurrent calls for one scope both deleted, and the second
    INSERT failed on scope_schedules_pkey (measured on PostgreSQL 16: 40 of 40 pairs)."""
    from fake_psycopg import FakeConn
    from hub import cnapp_scopes
    from store.aws_state_dialect import PG_ADVISORY_LOCK, PG_LOCK_CLASS
    fc = FakeConn()
    store = cnapp_scopes.ScopeStore(cnapp_backend.PostgresBackend(fc), resolvable_schemes=())
    store.get_scope = lambda uid: {"scope_uid": uid}
    assert store.set_scan_schedule("azure.sub.1", "daily", now=5) == "daily"
    assert fc.first_in_txn() == [
        (PG_ADVISORY_LOCK, (PG_LOCK_CLASS, "scope-schedule:azure.sub.1"))]
    assert fc.sql_log[fc.txn_starts[0] + 1].startswith("DELETE FROM scope_schedules")
