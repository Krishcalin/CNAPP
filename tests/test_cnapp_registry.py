"""Offline tests for cnapp_registry.AccountRegistry — schema parity, the preserve-
on-reonboard upsert guarantee, connection-health cadence rows, scan jobs + the
account FK, all on :memory: sqlite with an injected clock."""
import os
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state
from store import aws_state_dialect
from hub.cnapp_registry import (ACCT_COLS, ACCT_UPDATE, AccountRegistry)
from hub.cnapp_validate import ConnectionHealth, ValidationResult, CheckResult, cadence

ACCT = "210987654321"


def _reg():
    return AccountRegistry.open(":memory:")


def test_new_tables_created():
    r = _reg()
    tabs = {row[0] for row in r._c.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"accounts", "scan_jobs", "connection_health"} <= tabs


def test_ddl_dialect_parity():
    """The sqlite DDL and its Postgres twin describe the same 3 tables; the only
    difference on the epoch/*_at columns is INTEGER -> BIGINT."""
    sq = " ".join(aws_state_dialect.SqliteDialect().ddl())
    pg = " ".join(aws_state_dialect.PostgresDialect().ddl())
    for tbl in ("accounts", "scan_jobs", "connection_health"):
        assert f"CREATE TABLE IF NOT EXISTS {tbl}" in sq
        assert f"CREATE TABLE IF NOT EXISTS {tbl}" in pg
    assert "first_seen_at BIGINT" in pg and "first_seen_at INTEGER" in sq
    assert "next_due_epoch BIGINT" in pg and "next_due_epoch INTEGER" in sq


def test_upsert_preserves_lifecycle_on_reonboard():
    r = _reg()
    r.upsert_account(ACCT, now_epoch=1000, alias="prod", onboarding_method="org",
                     enabled_regions=["us-east-1", "us-west-2"])
    r.set_onboarding_status(ACCT, "active", 1500)
    r.set_health(ACCT, "healthy", "ok", 1500)
    # re-onboard: refresh config, advance clock
    r.upsert_account(ACCT, now_epoch=3000, alias="prod-renamed")
    a = r.get_account(ACCT)
    assert a["alias"] == "prod-renamed"                 # updated column changed
    assert a["updated_at"] == 3000
    assert a["onboarding_status"] == "active"           # preserved
    assert a["health"] == "healthy"                     # preserved
    assert a["first_seen_at"] == 1000                   # preserved (NOT reset)
    assert a["enabled_regions"] == ["us-east-1", "us-west-2"]


def test_upsert_uses_on_conflict_do_update_not_replace():
    """Guard the exact SQL: build_upsert must render ON CONFLICT DO UPDATE (which
    preserves omitted cols), never INSERT OR REPLACE (which resets them)."""
    sql = aws_state_dialect.build_upsert("accounts", ACCT_COLS, ["account_id"],
                                         ACCT_UPDATE, ph="?")
    assert "ON CONFLICT (account_id) DO UPDATE SET" in sql
    assert "INSERT OR REPLACE" not in sql
    # preserved columns must NOT appear in the SET list
    for preserved in ("onboarding_status", "health", "first_seen_at", "last_scan_at"):
        assert f"{preserved}=EXCLUDED" not in sql


def _vr(health, *, observed=ACCT, err=None):
    checks = [CheckResult("assume_role", "fail" if err else "ok", "x", error_code=err)]
    return ValidationResult(expected_account_id=ACCT, role_arn="r", region="us-east-1",
                            org_mode=False, observed_account_id=observed, checks=checks,
                            health=health, summary="s")


def test_record_health_cadence_and_backoff():
    r = _reg()
    r.upsert_account(ACCT, now_epoch=100)
    # healthy -> cf 0, due in 6h
    rec = r.record_health(ACCT, "r", _vr(ConnectionHealth.HEALTHY), 100)
    assert rec["consecutive_failures"] == 0
    assert rec["next_due_epoch"] == 100 + cadence(ConnectionHealth.HEALTHY)
    # two unauthorized in a row -> cf increments, backoff grows
    r.record_health(ACCT, "r", _vr(ConnectionHealth.UNAUTHORIZED, err="AccessDenied"), 200)
    rec2 = r.record_health(ACCT, "r", _vr(ConnectionHealth.UNAUTHORIZED, err="AccessDenied"), 300)
    assert rec2["consecutive_failures"] == 2
    assert rec2["next_due_epoch"] == 300 + cadence(ConnectionHealth.UNAUTHORIZED, 2)
    # denormalized onto the account row
    assert r.get_account(ACCT)["health"] == "unauthorized"


def test_health_due_filters_and_orders():
    r = _reg()
    for aid, due_now in [("111111111111", 50), ("222222222222", 5000)]:
        r.upsert_account(aid, now_epoch=10)
    # one due (validating, 60s from t=0 -> due 60), one far future
    r.record_health("111111111111", "r", _vr(ConnectionHealth.VALIDATING, err="Throttling"), 0)
    r.record_health("222222222222", "r", _vr(ConnectionHealth.HEALTHY), 0)
    due = r.health_due(100)
    assert [d["account"] for d in due] == ["111111111111"]
    assert r.health_due(10 ** 9)[0]["next_due_epoch"] <= r.health_due(10 ** 9)[-1]["next_due_epoch"]


def test_scan_job_lifecycle_and_last_scan_stamp():
    r = _reg()
    r.upsert_account(ACCT, now_epoch=10)
    r.record_scan_job(ACCT, "job-1", "queued", now_epoch=20)
    r.record_scan_job(ACCT, "job-1", "running", now_epoch=30, started_at=30)
    r.record_scan_job(ACCT, "job-1", "done", now_epoch=90, finished_at=88, findings_count=7)
    j = r.get_scan_job("job-1")
    assert j["status"] == "done" and j["findings_count"] == 7
    assert r.get_account(ACCT)["last_scan_at"] == 88     # stamped from finished_at


def test_scan_job_fk_requires_account():
    r = _reg()
    with pytest.raises(sqlite3.IntegrityError):
        r.record_scan_job("999999999999", "job-x", "queued", now_epoch=1)


def test_list_accounts_filters():
    r = _reg()
    r.upsert_account("111111111111", now_epoch=1)
    r.upsert_account("222222222222", now_epoch=1)
    r.set_onboarding_status("222222222222", "active", 2)
    assert [a["account_id"] for a in r.list_accounts(onboarding_status="active")] == ["222222222222"]
    assert len(r.list_accounts()) == 2


def test_postgres_url_deferred():
    with pytest.raises(aws_state_dialect.StateBackendUnavailable):
        AccountRegistry.open("postgresql://cnapp-nohost.invalid/cnapp")


# ── regression: record_health publishes the authoritative next_due to result ──
def test_record_health_aligns_result_next_revalidation():
    r = _reg()
    r.upsert_account(ACCT, now_epoch=100)
    res = _vr(ConnectionHealth.UNAUTHORIZED, err="AccessDenied")
    r.record_health(ACCT, "role", res, 200)                    # cf -> 1
    res2 = _vr(ConnectionHealth.UNAUTHORIZED, err="AccessDenied")
    rec = r.record_health(ACCT, "role", res2, 300)             # cf -> 2
    # the ValidationResult's field now matches the persisted schedule (not cf=0)
    assert res2.next_revalidation_epoch == rec["next_due_epoch"] == 300 + cadence(
        ConnectionHealth.UNAUTHORIZED, 2)


# ── regression: last_scan_at stamped only on a successful (done) scan ─────────
def test_last_scan_at_not_stamped_on_error():
    r = _reg()
    r.upsert_account(ACCT, now_epoch=10)
    r.record_scan_job(ACCT, "job-e", "error", now_epoch=50, finished_at=50, error="boom")
    assert r.get_account(ACCT)["last_scan_at"] is None         # failed attempt doesn't count
    r.record_scan_job(ACCT, "job-d", "done", now_epoch=90, finished_at=88)
    assert r.get_account(ACCT)["last_scan_at"] == 88


# ── regression: list_scan_jobs is newest-first ───────────────────────────────
def test_list_scan_jobs_newest_first():
    # One account per job: an account holds at most one running job (v32, review R-31).
    r = _reg()
    for n, (jid, t) in enumerate([("old", 100), ("new", 300), ("mid", 200)]):
        aid = f"{int(ACCT) + n:012d}"
        r.upsert_account(aid, now_epoch=1)
        r.record_scan_job(aid, jid, "running", now_epoch=t, started_at=t)
    assert [j["job_id"] for j in r.list_scan_jobs()] == ["new", "mid", "old"]


# ── regression: partial re-upsert with NO config is still valid SQL ──────────
def test_noconfig_reupsert_is_valid():
    r = _reg()
    r.upsert_account(ACCT, now_epoch=1, alias="a", enabled_regions=["us-east-1"])
    r.upsert_account(ACCT, now_epoch=2)                        # nothing but updated_at
    a = r.get_account(ACCT)
    assert a["alias"] == "a" and a["enabled_regions"] == ["us-east-1"] and a["updated_at"] == 2


# ── regression: concurrent same-account record_health serializes the backoff ──
def test_concurrent_record_health_counts_every_failure():
    import threading
    r = _reg()
    r.upsert_account(ACCT, now_epoch=0)
    N = 25
    barrier = threading.Barrier(N)

    def worker(i):
        barrier.wait()                                        # maximize contention
        r.record_health(ACCT, "role", _vr(ConnectionHealth.UNAUTHORIZED, err="AccessDenied"),
                        now_epoch=1000 + i)
    threads = [threading.Thread(target=worker, args=(i,)) for i in range(N)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    row = r._one("SELECT consecutive_failures FROM connection_health WHERE account=?", (ACCT,))
    assert row["consecutive_failures"] == N                   # no lost update under the lock


def test_concurrent_distinct_account_writes_all_persist():
    import threading
    r = _reg()
    ids = [f"{i:012d}" for i in range(1, 41)]

    def worker(aid):
        r.upsert_account(aid, now_epoch=1)
        r.record_scan_job(aid, "job-" + aid, "done", now_epoch=2, finished_at=2)
    threads = [threading.Thread(target=worker, args=(a,)) for a in ids]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(r.list_accounts()) == 40
    assert len(r.list_scan_jobs()) == 40


# ── F11: a queued job is claimed atomically, by exactly one worker ───────────
def _queue(r, *job_ids, status="queued"):
    """Each job on an account of its own (ACCT, ACCT+1, ...): since v32 an account holds
    at most one queued-or-running job (review R-31), and these tests are about jobs."""
    for jid in job_ids:
        aid = f"{int(ACCT) + len(r.list_accounts()):012d}"
        r.upsert_account(aid, now_epoch=1)
        assert r.record_scan_job(aid, jid, status, now_epoch=1)


def test_claim_takes_each_queued_job_once_then_returns_none():
    r = _reg()
    _queue(r, "job-b", "job-a")
    _queue(r, "job-done", status="done")
    _queue(r, "job-running", status="running")
    first, second = r.claim_next_job(50), r.claim_next_job(60)
    assert (first["job_id"], first["status"], first["started_at"]) == ("job-a", "running", 50)
    assert (second["job_id"], second["started_at"]) == ("job-b", 60)
    assert r.claim_next_job(70) is None
    assert r.get_scan_job("job-done")["status"] == "done"
    assert r.get_scan_job("job-running")["started_at"] is None     # never re-stamped


def test_a_claim_that_loses_the_race_moves_on_to_the_next_job(monkeypatch):
    """SQLite: another writer takes job-a between this claim's SELECT and its
    compare-and-set. The CAS must miss and the claim move on to job-b; a CAS without
    ``AND status='queued'`` would re-stamp job-a and two workers would scan it."""
    r = _reg()
    _queue(r, "job-a", "job-b")
    real = r._be.query_one

    def read_then_lose(sql, params=()):
        row = real(sql, params)
        if "status='queued'" in sql and row is not None and dict(row)["job_id"] == "job-a":
            r._be.execute("UPDATE scan_jobs SET status='running', started_at=7 "
                          "WHERE job_id='job-a'")
        return row
    monkeypatch.setattr(r._be, "query_one", read_then_lose)
    assert r.claim_next_job(50)["job_id"] == "job-b"
    assert r.get_scan_job("job-a")["started_at"] == 7             # the winner's stamp stands


def test_the_postgres_claim_is_one_skip_locked_statement():
    """Postgres pool connections are autocommit and a SELECT-then-UPDATE across two
    statements is the race itself, so the claim must be ONE statement that locks the
    row it picks and skips rows another worker holds."""
    import contextlib
    seen = []

    class PgFake:
        dialect = aws_state_dialect.PostgresDialect()
        raw = None
        @contextlib.contextmanager
        def transaction(self):
            yield
        def query_one(self, sql, params=()):
            seen.append(sql)
            if sql.startswith("SELECT * FROM scan_jobs"):
                return {"job_id": params[0], "status": "running"}
            return {"job_id": "job-a"} if len(seen) == 1 else None
    r = AccountRegistry(PgFake())
    assert r.claim_next_job(50)["job_id"] == "job-a"
    assert r.claim_next_job(60) is None
    claim = seen[0]
    assert claim.startswith("UPDATE scan_jobs SET status='running'")
    assert "FOR UPDATE SKIP LOCKED" in claim and "RETURNING job_id" in claim
    assert [s for s in seen if s.startswith("UPDATE")] == [seen[0], seen[2]]


def test_concurrent_claimers_on_separate_connections_take_each_job_once(tmp_path):
    """Separate connections to one SQLite file, as separate worker processes would
    hold: every job is claimed exactly once and none is left queued."""
    import collections
    import threading
    path = str(tmp_path / "jobs.db")
    setup = AccountRegistry.open(path)
    _queue(setup, *[f"job-{i:03d}" for i in range(30)])
    claims, lock = collections.Counter(), threading.Lock()
    barrier = threading.Barrier(6)

    def worker(n):
        reg = AccountRegistry.open(path)
        barrier.wait()
        while (job := reg.claim_next_job(100 + n)) is not None:
            with lock:
                claims[job["job_id"]] += 1
        reg.close()
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(claims) == 30 and set(claims.values()) == {1}
    assert setup.list_scan_jobs(status="queued") == []


def test_a_finished_job_keeps_the_time_it_started():
    """The done/error record does not carry started_at; it must not null the stamp
    the claim (or a direct 'running' record) set."""
    r = _reg()
    _queue(r, "job-1", "job-2")
    r.claim_next_job(30)
    r.record_scan_job(ACCT, "job-1", "done", now_epoch=90, finished_at=88)
    r.record_scan_job(ACCT, "job-2", "running", now_epoch=40, started_at=40)
    r.record_scan_job(ACCT, "job-2", "error", now_epoch=95, finished_at=95, error="x")
    assert (r.get_scan_job("job-1")["started_at"], r.get_scan_job("job-2")["started_at"]) \
        == (30, 40)
    assert [j["job_id"] for j in r.list_scan_jobs()] == ["job-2", "job-1"]


@pytest.mark.skipif(not os.environ.get("CNAPP_TEST_POSTGRES_URL"),
                    reason="set CNAPP_TEST_POSTGRES_URL to race claimers on a real Postgres")
def test_concurrent_claimers_on_a_real_postgres_take_each_job_once():
    """The live proof of FOR UPDATE SKIP LOCKED: one pool per claimer, as one per worker
    process. Run against the local stack (deploy/local), for example
    CNAPP_TEST_POSTGRES_URL=postgresql://overwatch:overwatch-local-only@127.0.0.1:5432/overwatch.
    Writes only rows under its own prefix and deletes them afterwards."""
    import collections
    import secrets
    import threading
    url = os.environ["CNAPP_TEST_POSTGRES_URL"]
    tag = secrets.token_hex(3)
    # One account per job: an account holds at most one outstanding job (v32, R-31).
    accts = [f"7{i:02d}" + str(int(tag, 16)).zfill(9)[-9:] for i in range(40)]
    setup = AccountRegistry.open(url)
    try:
        jobs = [f"f11probe-{tag}-{i:03d}" for i in range(40)]
        for acct, jid in zip(accts, jobs):
            setup.upsert_account(acct, now_epoch=1)
            assert setup.record_scan_job(acct, jid, "queued", now_epoch=1)
        claims, lock = collections.Counter(), threading.Lock()

        def worker(n):
            reg = AccountRegistry.open(url)
            try:
                while (job := reg.claim_next_job(100 + n)) is not None:
                    with lock:
                        claims[job["job_id"]] += 1
            finally:
                reg.close()
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        mine = {j: c for j, c in claims.items() if j.startswith(f"f11probe-{tag}-")}
        assert len(mine) == 40 and set(mine.values()) == {1}
    finally:
        with setup._be.transaction():
            for acct in accts:
                setup._be.execute("DELETE FROM scan_jobs WHERE account_id=?", (acct,))
                setup._be.execute("DELETE FROM workspace_accounts WHERE account_id=?", (acct,))
                setup._be.execute("DELETE FROM accounts WHERE account_id=?", (acct,))
        setup.close()


# ── R-30 (2026-11-09 review): a terminal write only finishes a RUNNING job ───────
def test_r30_terminal_writes_only_finish_a_running_job():
    r = _reg()
    _queue(r, "job-1")
    r.claim_next_job(100)
    assert r.reap_stale_jobs(100 + 10 ** 4) == ["job-1"]
    before = r.get_scan_job("job-1")
    assert r.record_scan_job(ACCT, "job-1", "done", now_epoch=200, finished_at=200,
                             findings_count=9) is False
    assert r.record_scan_job(ACCT, "job-1", "running", now_epoch=200, started_at=200) is False
    assert r.record_scan_job(ACCT, "job-1", "queued", now_epoch=200) is False
    assert r.get_scan_job("job-1") == before, "the reaper's verdict stands"
    assert r.get_account(ACCT)["last_scan_at"] is None, "a failed scan stamped last_scan_at"
    # and a finished job is not finished twice
    _queue(r, "job-2")
    aid = r.get_scan_job("job-2")["account_id"]
    r.claim_next_job(300)
    assert r.record_scan_job(aid, "job-2", "done", now_epoch=310, finished_at=310) is True
    assert r.record_scan_job(aid, "job-2", "error", now_epoch=320, finished_at=320,
                             error="late") is False
    assert r.get_scan_job("job-2")["status"] == "done"
    assert r.get_account(aid)["last_scan_at"] == 310


# ── R-31 (2026-11-09 review): one outstanding job per account, held by the DB ────
def test_r31_the_database_refuses_a_second_outstanding_job():
    r = _reg()
    r.upsert_account(ACCT, now_epoch=1)
    assert r.enqueue_scan_job(ACCT, "job-1", now_epoch=1) == ("job-1", True)
    assert r.enqueue_scan_job(ACCT, "job-2", now_epoch=2) == ("job-1", False)
    with pytest.raises(sqlite3.IntegrityError):              # the constraint, not a read
        r._c.execute("INSERT INTO scan_jobs(job_id, account_id, status) "
                     "VALUES('job-x', ?, 'queued')", (ACCT,))
    r._c.rollback()                                          # close the raw implicit txn
    r.claim_next_job(10)
    assert r.enqueue_scan_job(ACCT, "job-3", now_epoch=11) == ("job-1", False)   # running
    r.record_scan_job(ACCT, "job-1", "done", now_epoch=20, finished_at=20)
    assert r.enqueue_scan_job(ACCT, "job-4", now_epoch=21) == ("job-4", True)
    assert [j["job_id"] for j in r.list_scan_jobs(account_id=ACCT)
            if j["status"] in ("queued", "running")] == ["job-4"]
    r.claim_next_job(22)
    r.record_scan_job(ACCT, "job-4", "error", now_epoch=23, finished_at=23, error="x")
    with pytest.raises(ValueError):
        r.enqueue_scan_job(ACCT, "job-1", now_epoch=30)        # an id already used


def test_r31_the_v32_upgrade_fails_duplicate_outstanding_jobs(tmp_path):
    """A live pre-v32 database already holding the duplicates the race created: the
    upgrade must not fail on them, and must keep the job a worker is on."""
    path = str(tmp_path / "v31.db")
    AccountRegistry.open(path).close()
    con = sqlite3.connect(path)                                # foreign keys off
    con.executescript(
        "DROP INDEX ux_scan_job_outstanding; DROP INDEX ux_scope_job_outstanding;"
        "INSERT INTO accounts(account_id, first_seen_at, updated_at) VALUES"
        " ('111111111111', 1, 1), ('222222222222', 1, 1);"
        "INSERT INTO scan_jobs(job_id, account_id, status, started_at, heartbeat_at) VALUES"
        " ('a-1', '111111111111', 'queued', NULL, NULL),"
        " ('a-2', '111111111111', 'running', 50, 90),"
        " ('a-3', '111111111111', 'running', 60, 70),"
        " ('a-4', '111111111111', 'done', 10, 20),"
        " ('b-2', '222222222222', 'queued', NULL, NULL),"
        " ('b-1', '222222222222', 'queued', NULL, NULL);"
        "INSERT INTO scope_jobs(job_id, scope_uid, status, queued_at) VALUES"
        " ('s-2', 'gcp:project/p', 'queued', 5), ('s-1', 'gcp:project/p', 'queued', 6);"
        "PRAGMA user_version=31;")
    con.close()
    r = AccountRegistry.open(path)
    status = {row["job_id"]: row["status"] for row in r._be.query_all(
        "SELECT job_id, status FROM scan_jobs UNION ALL SELECT job_id, status FROM scope_jobs")}
    assert status == {"a-1": "error", "a-2": "running", "a-3": "error", "a-4": "done",
                      "b-1": "queued", "b-2": "error", "s-1": "queued", "s-2": "error"}
    errors = {row["error"] for row in r._be.query_all(
        "SELECT error FROM scan_jobs WHERE job_id IN ('a-1','a-3','b-2')")}
    assert errors == {aws_state_dialect.DUPLICATE_JOB_ERROR}
    indexes = {row[0] for row in r._c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"ux_scan_job_outstanding", "ux_scope_job_outstanding"} <= indexes
    assert r._c.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION >= 32


def test_r31_postgres_upgrade_runs_after_the_lease_column_in_one_guarded_block():
    alters = aws_state_dialect.POSTGRES_ALTERS
    heartbeat = alters.index("ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS heartbeat_at BIGINT")
    for table, key, index in aws_state_dialect.OUTSTANDING_JOB_INDEXES:
        (pos,) = [i for i, s in enumerate(alters) if index in s]
        stmt = alters[pos]
        assert pos > heartbeat
        assert stmt.startswith("DO $$") and f"to_regclass('{index}') IS NULL" in stmt
        lock, dedup, create = (stmt.index(f"LOCK TABLE {table}"),
                               stmt.index(f"UPDATE {table} SET status = 'error'"),
                               stmt.index(f"CREATE UNIQUE INDEX IF NOT EXISTS {index} "
                                          f"ON {table}({key}) "
                                          f"WHERE status IN ('queued','running')"))
        assert lock < dedup < create
