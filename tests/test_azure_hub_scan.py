"""Phase 1, Azure slice 2: the hub scans an Azure connection (docs/MULTICLOUD_ROADMAP.md).

End to end through the API and the worker: a scan is requested, claimed, run through the
Azure plugin over a Resource Graph fake, stored per scope and served as v2 findings, and
the connection's health says what the scan learned. Then what each failure does to the
connection, and the lease (schema v28) that keeps a dead worker from stranding a scope.
"""
import os
import sqlite3
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_azure as F                                                  # noqa: E402
from engine.cnapp_provider import IdentityMismatch                       # noqa: E402
from hub import cnapp_registry, cnapp_scopes as S, cnapp_worker          # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from providers import azure_plugin                                       # noqa: E402

SM = ("secretsmanager://",)
TENANT = "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
SCOPE = F.SCOPE


def _hub(session_factory=None, *, estate=None, **rg):
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    clock = iter(range(1000, 10 ** 6, 10))

    def fake_session(plugin, conn, scope_uid):
        # A session as open_session builds it carries a container source (path #8) and a
        # Resource Manager reader; without them those reads would go unread, honestly
        # degraded.
        return azure_plugin.AzureSession(conn["environment"], scope_uid,
                                         F.FakeResourceGraph(estate or F.exposed_estate(), **rg),
                                         container_source=F.FakeBlobContainers(),
                                         arm_source=F.FakeArm(F.exposed_arm()))
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        workspaces=ws, scopes=S.ScopeStore(reg._be, resolvable_schemes=SM, now=lambda: 1000),
        scope_session_factory=session_factory or fake_session, clock=lambda: next(clock))

    def client(ws_id, role="admin"):
        p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    a = client("ws-a")
    conn = a.post("/connections", json={
        "provider": "azure", "environment": "public", "root_scope_kind": "sub",
        "root_scope_native_id": F.SUB, "auth_method": "client_secret",
        "credential_ref": "secretsmanager://ow/az", "display_name": "prod",
        "trust_binding": {"tenant_id": TENANT, "client_id": "11111111-2222-3333-4444-555555555555"}})
    assert conn.status_code == 201, conn.text
    return svc, client, conn.json()["connection_id"]


def _conn(svc, cid):
    return svc.scopes.get_connection(None, cid)


# ── end to end ───────────────────────────────────────────────────────────────
def test_a_requested_scan_is_run_stored_and_served():
    svc, client, cid = _hub()
    a = client("ws-a")
    job = a.post(f"/scopes/{SCOPE}/scans")
    assert job.status_code == 202 and job.json()["status"] == "queued"
    assert a.post(f"/scopes/{SCOPE}/scans").json()["job_id"] == job.json()["job_id"], \
        "a second request while one is queued returns that one"
    ran = cnapp_worker.drain_once(svc)
    assert [r["status"] for r in ran] == ["done"] and ran[0]["findings_count"] > 0
    scans = a.get(f"/scopes/{SCOPE}/scans").json()
    assert scans[0]["status"] == "done" and scans[0]["heartbeat_at"] is not None
    findings = a.get(f"/scopes/{SCOPE}/findings").json()
    assert findings["scanned"] is True and findings["provider"] == "azure"
    assert any(f["check_id"] == "AZ-STG-04" for f in findings["findings"])
    assert any(f["check_id"] == "AZ-PATH-01" and f["status"] == "FAIL"
               for f in findings["findings"]), "the attack path reaches the hub's findings"
    c = _conn(svc, cid)
    assert (c["status"], c["health"]) == ("active", "healthy")


def test_an_incomplete_scan_completes_but_says_the_connection_is_degraded():
    svc, client, cid = _hub(deny={"storage"})
    client("ws-a").post(f"/scopes/{SCOPE}/scans")
    (job,) = cnapp_worker.drain_once(svc)
    c = _conn(svc, cid)
    assert job["status"] == "done" and (c["status"], c["health"]) == ("active", "degraded")
    assert "not evaluated" in c["health_detail"]


def test_a_root_scope_scan_serves_entra_findings_too():
    def with_directory(plugin, conn, scope_uid):
        return azure_plugin.AzureSession(
            conn["environment"], scope_uid, F.FakeResourceGraph(F.exposed_estate()),
            directory=F.FakeGraph(F.entra_estate()), tenant_id=F.TENANT,
            container_source=F.FakeBlobContainers(), arm_source=F.FakeArm(F.exposed_arm()))
    svc, client, cid = _hub(with_directory)
    a = client("ws-a")
    a.post(f"/scopes/{SCOPE}/scans")
    (job,) = cnapp_worker.drain_once(svc)
    findings = {f["check_id"] for f in a.get(f"/scopes/{SCOPE}/findings").json()["findings"]}
    assert job["status"] == "done" and {"AZ-ENT-01", "AZ-ENT-08"} <= findings
    assert _conn(svc, cid)["health"] == "healthy"


# ── what a failure does to the connection ────────────────────────────────────
def _failing(exc):
    def factory(plugin, conn, scope_uid):
        raise exc
    return factory


@pytest.mark.parametrize("exc, status, health", [
    (IdentityMismatch("token for tenant x, not the connection's"), "denied", "unauthorized"),
    (type("ClientAuthenticationError", (Exception,), {})("AADSTS7000215"), "pending",
     "unauthorized"),
    (ConnectionError("network unreachable"), "pending", "degraded"),
    (type("ReadThrottled", (Exception,), {})("429"), "pending", "degraded"),
])
def test_a_failed_session_marks_the_connection_by_what_failed(exc, status, health):
    """Only a wrong tenant denies the connection; a throttle never does."""
    svc, client, cid = _hub(_failing(exc))
    client("ws-a").post(f"/scopes/{SCOPE}/scans")
    (job,) = cnapp_worker.drain_once(svc)
    c = _conn(svc, cid)
    assert job["status"] == "error" and (c["status"], c["health"]) == (status, health)
    assert svc.results.get_latest(SCOPE) is None, "a failed scan stores nothing"


def test_the_default_session_opener_hands_the_plugin_the_unmasked_connection(monkeypatch):
    seen = {}

    def opener(connection, secret_reader, **kw):
        seen.update(conn=connection, reader=secret_reader, **kw)
        return azure_plugin.AzureSession("public", kw["scope_uid"],
                                         F.FakeResourceGraph(F.exposed_estate()))
    monkeypatch.setattr(azure_plugin, "open_session", opener)
    svc, client, cid = _hub()
    svc.scope_session_factory = svc._open_scope_session
    client("ws-a").post(f"/scopes/{SCOPE}/scans")
    (job,) = cnapp_worker.drain_once(svc)
    assert job["status"] == "done" and seen["scope_uid"] == SCOPE
    assert seen["conn"]["credential_ref"] == "secretsmanager://ow/az"
    assert seen["reader"] is svc.secret_reader


@pytest.mark.parametrize("target, says", [
    ("111111111111", "POST /scans"),
    ("ali.account.1234567890123456", "no alibaba provider plugin"),
])
def test_a_scope_this_hub_cannot_scan_is_refused(target, says, monkeypatch):
    svc, client, cid = _hub()
    if target.startswith("ali."):
        # Every provider has a plugin now, so the refusal is proven on a hub whose
        # registry lacks the Alibaba one.
        from engine import cnapp_provider
        from hub import cnapp_service
        full = cnapp_service.provider_registry()
        monkeypatch.setattr(cnapp_service, "_PROVIDERS", cnapp_provider.ProviderRegistry(
            [full.get(n) for n in full.names() if n != "alibaba"]))
        svc.scopes._be.execute(
            "INSERT INTO cloud_connections(connection_id, workspace_id, provider, environment,"
            " root_scope_uid, auth_method, created_at, updated_at) VALUES"
            " ('conn-0000000000ff','ws-a','alibaba','international',?,'oidc_role',1,1)",
            (target,))
        ref = S.cnapp_ref.parse_scope_uid(target)
        svc.scopes._insert_scope(target, ref, parent_uid=None, connection_id="conn-0000000000ff",
                                 display_name="", lifecycle="in_scope", ts=1)
        svc.scopes._be.execute("INSERT INTO workspace_scopes VALUES (?, 'ws-a', 1)", (target,))
    else:
        svc.registry.upsert_account(target, now_epoch=1)
        svc.registry.bind_account(target, "ws-a", now_epoch=1)
    r = client("ws-a").post(f"/scopes/{target}/scans")
    assert r.status_code == 400 and says in r.json()["detail"]


def test_a_disabled_connection_is_not_scanned():
    svc, client, cid = _hub()
    svc.scopes.set_connection_health(cid, health="unknown", status="disabled")
    assert client("ws-a").post(f"/scopes/{SCOPE}/scans").status_code == 400


def test_scanning_needs_admin_and_reading_scans_needs_only_auditor():
    svc, client, cid = _hub()
    auditor = client("ws-a", role="auditor")
    assert auditor.post(f"/scopes/{SCOPE}/scans").status_code == 403
    assert auditor.get(f"/scopes/{SCOPE}/scans").status_code == 200


# ── the lease ────────────────────────────────────────────────────────────────
def test_a_running_scan_renews_its_lease(monkeypatch):
    monkeypatch.setattr(cnapp_registry, "HEARTBEAT_SECONDS", 0.01)
    beat = threading.Event()

    def slow_session(plugin, conn, scope_uid):
        assert beat.wait(5), "no heartbeat arrived while the scan ran"
        return azure_plugin.AzureSession("public", scope_uid,
                                         F.FakeResourceGraph(F.exposed_estate()))
    svc, client, cid = _hub(slow_session)
    real = svc.scopes.heartbeat_scan

    def heartbeat(job_id, now):
        ok = real(job_id, now)
        beat.set()
        return ok
    svc.scopes.heartbeat_scan = heartbeat
    client("ws-a").post(f"/scopes/{SCOPE}/scans")
    (job,) = cnapp_worker.drain_once(svc)
    assert job["status"] == "done" and job["heartbeat_at"] > job["started_at"]


def test_the_reaper_frees_an_aws_account_a_dead_worker_stranded():
    """THE BUG: a worker killed mid-scan left its job running, and scans_due skipped that
    account forever. The tick now reaps first, so the job is a failed scan and the account
    is scheduled again once the failed-scan retry backoff has passed."""
    svc, client, cid = _hub()
    acct = "210987654321"
    svc.registry.upsert_account(acct, now_epoch=1, scan_schedule="hourly")
    svc.registry.set_onboarding_status(acct, "active", 1)
    svc.registry.record_scan_job(acct, "job-dead", "running", now_epoch=1, started_at=1)
    assert svc.schedule_due_scans() == [], "stranded: the running job blocks it"
    svc.scan_runner = lambda session, spec: (_ for _ in ()).throw(RuntimeError("no AWS here"))
    out = cnapp_worker.scheduler_tick(svc)
    assert out["reaped"]["scan_jobs"] == ["job-dead"]
    dead = svc.registry.get_scan_job("job-dead")
    assert dead["status"] == "error" and "stopped renewing its lease" in dead["error"]
    later = dead["finished_at"] + cnapp_registry._SCAN_RETRY_BASE + 1
    svc.clock = lambda: later
    assert [a["account_id"] for a in svc.registry.scans_due(later)] == [acct],         "no longer stranded: due again after the retry backoff"


def test_a_fresh_lease_is_not_reaped_and_a_reaped_scan_keeps_its_verdict():
    svc, client, cid = _hub()
    client("ws-a").post(f"/scopes/{SCOPE}/scans")
    job = svc.claim_next_scope_scan()
    now = job["started_at"]
    assert svc.scopes.reap_stale_scans(now + 10) == []
    assert svc.scopes.reap_stale_scans(now + cnapp_registry.LEASE_SECONDS + 1) == [job["job_id"]]
    late = svc.scopes.finish_scan(job["job_id"], "done", now=now + 2000)
    assert late["status"] == "error", "a worker that wakes after the reaper cannot overwrite it"


def test_r31_a_stale_outstanding_read_cannot_queue_a_second_scope_scan(monkeypatch):
    """enqueue_scan's "one outstanding scan per scope" was a read inside a transaction,
    which on a pooled Postgres does not see another request's uncommitted job. With the
    read stale, the v32 unique index still refuses the second job."""
    svc, client, cid = _hub()
    first = svc.scopes.enqueue_scan(SCOPE, "job-first", now=1000)
    real, reads = svc.scopes._be.query_one, []

    def stale(sql, params=()):
        if "FROM scope_jobs WHERE scope_uid" in sql and not reads:
            reads.append(sql)
            return None                                  # the other job is not visible yet
        return real(sql, params)
    monkeypatch.setattr(svc.scopes._be, "query_one", stale)
    again = svc.scopes.enqueue_scan(SCOPE, "job-second", now=1001)
    assert reads and again["job_id"] == first["job_id"]
    assert [s["job_id"] for s in svc.scopes.list_scans(SCOPE)] == [first["job_id"]]


def test_r30_a_scope_scan_reaped_mid_scan_stores_nothing():
    """finish_scan was already guarded; results.put and the connection's health were not.
    Another worker's reaper fails the job while this one scans: it must store no payload,
    leave the connection alone and keep the reaper's verdict."""
    svc, client, cid = _hub()
    client("ws-a").post(f"/scopes/{SCOPE}/scans")
    before = _conn(svc, cid)
    real = svc.scopes.heartbeat_scan

    def reaped_then_beat(job_id, now):
        svc.scopes.reap_stale_scans(now + 10 * cnapp_registry.LEASE_SECONDS)
        return real(job_id, now)
    svc.scopes.heartbeat_scan = reaped_then_beat
    (job,) = cnapp_worker.drain_once(svc)
    assert job["status"] == "error" and "stopped renewing its lease" in job["error"]
    assert svc.results.get_latest(SCOPE) is None
    after = _conn(svc, cid)
    assert (after["status"], after["health"]) == (before["status"], before["health"])


def test_a_v27_database_gains_the_lease_column_and_the_scope_queue(tmp_path):
    """A real v27 database: today's schema with what v28 added taken away again."""
    path = str(tmp_path / "v27.db")
    AccountRegistry.open(path).close()
    con = sqlite3.connect(path)
    con.executescript("ALTER TABLE scan_jobs DROP COLUMN heartbeat_at; "
                      "DROP TABLE scope_jobs; PRAGMA user_version=27;")
    con.close()
    reg = AccountRegistry.open(path)
    cols = {r[1] for r in reg._c.execute("PRAGMA table_info(scan_jobs)")}
    tables = {r[0] for r in reg._c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    version = reg._c.execute("PRAGMA user_version").fetchone()[0]
    from store import aws_state
    assert "heartbeat_at" in cols and "scope_jobs" in tables
    assert version == aws_state.SCHEMA_VERSION


@pytest.mark.skipif(not os.environ.get("CNAPP_TEST_POSTGRES_URL"),
                    reason="set CNAPP_TEST_POSTGRES_URL to check v28 on a real Postgres")
def test_on_a_real_postgres_v28_migrates_and_the_scope_queue_claims_and_reaps():
    """Against the local stack (deploy/local). Writes rows under its own prefix only, and
    deletes them afterwards."""
    import secrets
    reg = AccountRegistry.open(os.environ["CNAPP_TEST_POSTGRES_URL"])
    be = reg._be
    cols = {dict(r)["column_name"] for r in be.query_all(
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'scan_jobs'")}
    assert "heartbeat_at" in cols and be.scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'scope_jobs'") == 1
    tag = secrets.token_hex(4)
    store = S.ScopeStore(be, resolvable_schemes=SM, now=lambda: 1000,
                         id_gen=lambda: f"conn-{tag}{tag[:4]}")
    conn = store.create_connection("ws-default", {
        "provider": "azure", "root_scope_kind": "sub",
        "root_scope_native_id": f"{tag}-0000-4000-8000-{tag}{tag[:4]}",
        "auth_method": "federated_credential"})
    uid = conn["root_scope_uid"]
    try:
        job = store.enqueue_scan(uid, f"pgprobe-{tag}", now=1000)
        assert store.enqueue_scan(uid, f"pgprobe-{tag}-2", now=1001)["job_id"] == job["job_id"]
        mine = None
        while (c := store.claim_next_scan(1000)) is not None:
            if c["job_id"] == job["job_id"]:
                mine = c
                break
        assert mine and mine["heartbeat_at"] == 1000 and store.heartbeat_scan(mine["job_id"], 1100)
        assert job["job_id"] in store.reap_stale_scans(1100 + cnapp_registry.LEASE_SECONDS + 1)
    finally:
        with be.transaction():
            be.execute("DELETE FROM scope_jobs WHERE scope_uid = ?", (uid,))
            be.execute("DELETE FROM workspace_scopes WHERE scope_uid = ?", (uid,))
            be.execute("DELETE FROM scope_closure WHERE descendant_uid = ?", (uid,))
            be.execute("DELETE FROM scopes WHERE scope_uid = ?", (uid,))
            be.execute("DELETE FROM cloud_connections WHERE connection_id = ?",
                       (conn["connection_id"],))
        reg.close()
