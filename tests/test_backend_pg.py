"""Offline tests for cnapp_backend — the dual-dialect Backend. The sqlite path's
byte-identity is guarded by the full existing suite; here we exercise the Postgres
path with an injected fake psycopg3 connection (no live server), the
StateBackendUnavailable contract, and the drift-reset self-check."""
import os
import sys
from contextlib import contextmanager

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # for fake_psycopg

from store import aws_state as S
from store import aws_state_dialect as D
from store import cnapp_backend as B
from hub.cnapp_registry import (ACCT_COLS, ACCT_UPDATE, AccountRegistry)
from hub.cnapp_validate import CheckResult, ConnectionHealth, ValidationResult, cadence
from fake_psycopg import FakeConn

ACCT = "210987654321"


def _pg(fc=None):
    return B.PostgresBackend(fc or FakeConn())


# ── PostgresBackend primitives ───────────────────────────────────────────────
def test_qmark_converted_to_pyformat():
    fc = FakeConn()
    _pg(fc).execute("SELECT x FROM t WHERE a=? AND b=?", ("1", "k"))
    sql, params = fc.execute_log[-1]
    assert "%s" in sql and "?" not in sql and params == ("1", "k")


def test_upsert_is_on_conflict_with_pyformat_and_resets():
    fc = FakeConn()
    _pg(fc).upsert("scans", S.SCAN_COLS, ["scan_id"], S.SCAN_UPDATE,
                   tuple(range(len(S.SCAN_COLS))), reset_cols=S.SCAN_COUNTER_RESET)
    sql = fc.execute_log[-1][0]
    assert "ON CONFLICT (scan_id) DO UPDATE SET" in sql
    assert "posture_score=EXCLUDED.posture_score" in sql
    for counter in S.SCAN_COUNTER_RESET:
        assert f"{counter}=0" in sql
    assert "%s" in sql and "?" not in sql


def test_upsert_many_do_nothing():
    fc = FakeConn()
    _pg(fc).upsert_many("scan_coverage", S.COVERAGE_COLS, S.COVERAGE_COLS, None,
                        [("s", ACCT, "global", "S3-01")])
    sql = fc.execute_log[-1][0]
    assert "ON CONFLICT (scan_id, account, region, check_id) DO NOTHING" in sql


def test_scalar_and_hybrid_rows():
    fc = FakeConn()
    fc.stub("COUNT(*)", ["count"], [(7,)])
    assert _pg(fc).scalar("SELECT COUNT(*) FROM findings WHERE a=?", ("x",)) == 7
    fc.stub("FROM accounts", ["account_id", "alias"], [(ACCT, "prod")])
    row = _pg(fc).query_one("SELECT * FROM accounts WHERE account_id=?", (ACCT,))
    assert row[0] == ACCT and row["alias"] == "prod" and dict(row)["alias"] == "prod"


def test_migrate_runs_postgres_ddl_not_pragma():
    fc = FakeConn()
    fc.stub("MAX(version)", ["m"], [(0,)])
    _pg(fc).migrate()
    log = fc.sql_log
    assert sum(1 for s in log if "CREATE TABLE" in s) >= 9
    assert any("schema_migrations" in s and "INSERT" in s for s in log)
    assert not any("PRAGMA" in s or "executescript" in s for s in log)


def test_migrate_is_serialised_by_an_advisory_lock():
    """The local stack's first boot: app + worker migrate one fresh database at once,
    both pass CREATE INDEX IF NOT EXISTS's existence check, and the loser crashes on
    pg_class_relname_nsp_index. The lock is taken before the first DDL statement and
    released after the last."""
    fc = FakeConn()
    fc.stub("MAX(version)", ["m"], [(0,)])
    _pg(fc).migrate()
    log = fc.sql_log
    assert "pg_advisory_lock" in log[0], f"DDL ran before the lock: {log[0]!r}"
    assert "pg_advisory_unlock" in log[-1]
    locks = [p for s, p in fc.execute_log if "pg_advisory" in s]
    assert locks and all(p == (B.MIGRATION_LOCK_KEY,) for p in locks)


def test_migrate_releases_the_lock_when_a_statement_fails():
    """A leaked session lock on a pooled connection would block every later migrate."""
    fc = FakeConn()
    real = fc.execute

    def boom(sql, params=None):
        if "CREATE TABLE" in sql:
            raise RuntimeError("ddl failed")
        return real(sql, params) if params is not None else real(sql)
    fc.execute = boom
    with pytest.raises(RuntimeError):
        _pg(fc).migrate()
    assert any("pg_advisory_unlock" in s for s in fc.sql_log)


def test_insert_returning_id_appends_returning():
    fc = FakeConn()
    fc.stub("RETURNING id", ["id"], [(42,)])
    wid = _pg(fc).insert_returning_id(
        "INSERT INTO waivers(match_type) VALUES(?)", ("exact",), id_col="id")
    assert wid == 42 and fc.execute_log[-1][0].rstrip().endswith("RETURNING id")


def test_transaction_commit_and_rollback():
    fc = FakeConn()
    be = _pg(fc)
    c0 = fc.commits
    with be.transaction():
        be.execute("UPDATE t SET a=? WHERE b=?", ("x", "y"))
        assert fc.commits == c0                 # not committed mid-transaction
    assert fc.commits == c0 + 1                  # one commit on clean exit
    c1, r0 = fc.commits, fc.rollbacks
    with pytest.raises(RuntimeError):
        with be.transaction():
            be.execute("UPDATE t SET a=?", ("z",))
            raise RuntimeError("boom")
    assert fc.rollbacks == r0 + 1 and fc.commits == c1     # rolled back, no commit


# ── StateBackendUnavailable contract (never silent sqlite fallback) ──────────
def test_driver_absent_raises_backend_unavailable(monkeypatch):
    monkeypatch.setitem(sys.modules, "psycopg", None)       # -> import psycopg fails
    with pytest.raises(D.StateBackendUnavailable):
        B.PostgresBackend.connect("postgresql://cnapp-nohost.invalid/cnapp")


def test_unreachable_server_raises_backend_unavailable():
    # no PG listening in the test env -> connect fails -> StateBackendUnavailable
    with pytest.raises(D.StateBackendUnavailable):
        B.PostgresBackend.connect("postgresql://cnapp-nohost.invalid:5432/cnapp", connect_timeout=1)


def test_state_open_postgres_raises():
    with pytest.raises(D.StateBackendUnavailable):
        S.StateStore.open("postgresql://cnapp-nohost.invalid:5432/cnapp")


# ── AccountRegistry driven on a Postgres backend (fake) ──────────────────────
def _registry_on(fc):
    """AccountRegistry over an injected PostgresBackend — no migrate (fake)."""
    return AccountRegistry(B.PostgresBackend(fc))


def test_registry_upsert_account_preserves_via_on_conflict():
    fc = FakeConn()
    _registry_on(fc).upsert_account(ACCT, now_epoch=1, alias="prod",
                                    enabled_regions=["us-east-1"])
    sql = fc.execute_log[-1][0]
    assert "ON CONFLICT (account_id) DO UPDATE SET" in sql
    # preserve-on-reonboard: lifecycle columns must NOT be in the SET list
    for preserved in ("onboarding_status", "health", "first_seen_at", "last_scan_at"):
        assert f"{preserved}=EXCLUDED" not in sql
    assert "%s" in sql and "?" not in sql


def test_registry_record_health_pyformat_and_txn():
    fc = FakeConn()
    fc.stub("consecutive_failures FROM connection_health", ["consecutive_failures"], [(0,)])
    reg = _registry_on(fc)
    res = ValidationResult(expected_account_id=ACCT, role_arn="r", region="us-east-1",
                           org_mode=False, observed_account_id=ACCT,
                           checks=[CheckResult("assume_role", "ok", "x")],
                           health=ConnectionHealth.HEALTHY, summary="ok")
    reg.record_health(ACCT, "r", res, 100)
    assert all("?" not in s for s in fc.sql_log)             # all converted
    assert any("ON CONFLICT (account, role_arn) DO UPDATE SET" in s for s in fc.sql_log)
    assert fc.commits == 1                                   # single txn commit
    assert res.next_revalidation_epoch == 100 + cadence(ConnectionHealth.HEALTHY)
    # review PG-5: the hub and the worker are two processes, and serialized() is a lock
    # inside one. The count is read under an advisory lock on the connection's key, taken
    # as the first statement of the transaction.
    assert fc.first_in_txn() == [
        (D.PG_ADVISORY_LOCK, (D.PG_LOCK_CLASS, "connection-health:%s|r" % ACCT))]
    assert "consecutive_failures FROM connection_health" in fc.sql_log[fc.txn_starts[0] + 1]


def test_registry_record_hub_health_counts_under_a_lock_on_the_component():
    """Review PG-5: ten failing observations from each of two processes counted ten."""
    fc = FakeConn()
    fc.stub("FROM hub_health", ["component", "status", "detail", "failing_since",
                                "consecutive_failures", "updated_epoch"],
            [("secrets", "failing", "x", 5, 3, 5)])
    row = _registry_on(fc).record_hub_health("secrets", ok=False, detail="x", now_epoch=9)
    assert row["consecutive_failures"] == 4 and row["failing_since"] == 5
    assert fc.first_in_txn() == [
        (D.PG_ADVISORY_LOCK, (D.PG_LOCK_CLASS, "hub-health:secrets"))]
    assert "FROM hub_health WHERE component=%s" in fc.sql_log[fc.txn_starts[0] + 1]


def test_classify_and_diff_takes_the_accounts_lock_first():
    """Review PG-6: two scans of one account classified at once both found a finding
    absent and both inserted it; the loser's whole scan rolled back on findings_pkey.
    SQLite's BEGIN IMMEDIATE serialises the two; on Postgres the per-account advisory
    lock, which was defined and never taken, is the transaction's first statement."""
    from types import SimpleNamespace as NS
    fc = FakeConn()
    fc.stub("SELECT COUNT(*) FROM findings", ["n"], [(1,)])
    st = S.StateStore(_pg(fc))
    rows = [NS(check_id="S3-001", resource="b", status="FAIL", severity="HIGH",
               message="m", section="S3")]
    st.classify_and_diff(ACCT, "s1", S.make_scan_ts(1000), rows)
    lock = (D.PG_ADVISORY_LOCK, (D.PG_LOCK_CLASS, ACCT))
    assert lock in fc.first_in_txn()
    at = fc.execute_log.index(lock)
    touched = [i for i, s in enumerate(fc.sql_log) if "findings" in s]
    assert touched and min(touched) > at, "a finding was read before the account's lock"


def test_registry_list_scan_jobs_uses_backend_operational_error():
    """The NULLS-LAST fallback must catch self._be.OperationalError (psycopg's), not
    a hardcoded sqlite3 class — else PG would never fall back."""
    fc = FakeConn()
    fc.stub("FROM scan_jobs", ["job_id", "started_at"], [("j1", 100)])
    reg = _registry_on(fc)
    rows = reg.list_scan_jobs()
    assert rows and rows[0]["job_id"] == "j1"
    assert reg._be.OperationalError is __import__("psycopg").errors.OperationalError


# ── drift-reset self-check (the one PG/sqlite divergence risk) ───────────────
def test_scan_counter_reset_matches_defaulted_columns():
    """SCAN_COUNTER_RESET must equal exactly the `scans` columns that carry a
    DEFAULT and are OMITTED from the 13-col insert — so the PG ON CONFLICT reset
    replicates sqlite's INSERT OR REPLACE. Fails loudly if a defaulted column is
    added without being reset."""
    import sqlite3
    conn = sqlite3.connect(":memory:")
    conn.executescript(S._DDL)
    cols = conn.execute("PRAGMA table_info(scans)").fetchall()
    defaulted = {c[1] for c in cols if c[4] is not None}    # dflt_value not null
    omitted = set(defaulted) - set(S.SCAN_COLS)
    assert set(S.SCAN_COUNTER_RESET.keys()) == omitted


# ── regression (adversarial): pooled connect + configure forces autocommit ───
def test_connect_builds_pool_configure_forces_autocommit(monkeypatch):
    """connect() now builds a psycopg_pool.ConnectionPool; its per-connection
    `configure` MUST force autocommit=True (the pool defaults to False) — else a
    depth-0 read leaks 'idle in transaction' and a failed statement poisons the conn."""
    import psycopg_pool
    captured = {}

    class FakePool:
        def __init__(self, **kw):
            captured.update(kw)

        def open(self, **kw):
            captured["opened"] = True
            captured["open_kw"] = kw

        @staticmethod
        def check_connection(conn):
            pass

    monkeypatch.setattr(psycopg_pool, "ConnectionPool", FakePool)
    be = B.PostgresBackend.connect("postgresql://u@h/db")
    assert be.pool is not None and captured.get("opened") is True
    assert captured["open"] is False and "configure" in captured
    # run the configure callback on a fake conn: it must force autocommit + a row factory
    fc = FakeConn()
    captured["configure"](fc)
    assert fc.autocommit is True and fc.row_factory is not None
    # review PG-7: a connection is tested before it is handed out (after a database
    # restart every pooled one is dead), and a statement waits for a free connection for
    # the pool's own timeout, not the 3-second connect timeout.
    assert captured["check"] is not None
    assert captured["check"] == FakePool.check_connection
    assert captured["timeout"] == B.POOL_WAIT_SECONDS == 30
    assert captured["open_kw"] == {"wait": True, "timeout": 3}   # startup still fails fast
    monkeypatch.setenv("CNAPP_DB_POOL_TIMEOUT", "7.5")
    B.PostgresBackend.connect("postgresql://u@h/db")
    assert captured["timeout"] == 7.5
    for bad in ("0", "-1", "soon"):
        monkeypatch.setenv("CNAPP_DB_POOL_TIMEOUT", bad)
        with pytest.raises(D.StateBackendUnavailable):
            B.PostgresBackend.connect("postgresql://u@h/db")


def test_the_pool_check_is_the_installed_pools_own():
    """The name is read from the installed psycopg_pool, not from memory."""
    import psycopg_pool
    assert callable(psycopg_pool.ConnectionPool.check_connection)


def test_transaction_goes_through_psycopg_transaction_cm():
    """Atomic blocks use conn.transaction() (explicit BEGIN/COMMIT under
    autocommit), never a manual BEGIN — proven via the fake's counter."""
    fc = FakeConn()
    be = _pg(fc)
    with be.transaction():
        be.execute("UPDATE t SET a=? WHERE b=?", ("x", "y"))
    assert fc.transactions == 1
    assert not any("BEGIN" in s for s in fc.sql_log)     # no manual BEGIN emitted


def test_reads_do_not_open_a_transaction():
    """query_* at depth 0 must not open a transaction (autocommit handles it)."""
    fc = FakeConn()
    fc.stub("FROM accounts", ["account_id"], [(ACCT,)])
    _pg(fc).query_one("SELECT * FROM accounts WHERE account_id=?", (ACCT,))
    assert fc.transactions == 0 and fc.rollbacks == 0


# ── pooled path: ops borrow a connection; a transaction checks out ONE conn ───
class _FakePool:
    """A minimal psycopg_pool.ConnectionPool stand-in over one FakeConn."""
    def __init__(self, conn):
        self._c = conn
        self.closed = False

    @contextmanager
    def connection(self):
        yield self._c

    def close(self):
        self.closed = True


def test_pooled_backend_borrows_and_transaction_uses_one_conn():
    fc = FakeConn()
    be = B.PostgresBackend(pool=_FakePool(fc))
    assert be.pool is not None and be.raw is None
    be.execute("UPDATE t SET a=? WHERE b=?", ("x", "y"))     # non-txn: borrow + commit
    c0 = fc.commits
    assert c0 >= 1
    with be.transaction():                                    # one conn for the whole block
        be.execute("UPDATE t SET a=?", ("z",))
        assert fc.commits == c0                               # not committed mid-transaction
    assert fc.commits == c0 + 1 and fc.transactions == 1      # conn.transaction() committed once
    be.close()
    assert be.pool.closed is True                             # close() closes the pool


# ── regression: SQLite >= 3.24 guard is centralized in backend_for ───────────
def test_backend_for_guards_old_sqlite(monkeypatch):
    monkeypatch.setattr(B.sqlite3, "sqlite_version_info", (3, 23, 0))
    with pytest.raises(D.StateBackendUnavailable):
        B.backend_for(":memory:")


# ── regression: wrapping a raw sqlite3.Connection sets row_factory ───────────
def test_sqlite_backend_wrap_sets_row_factory():
    import sqlite3
    raw = sqlite3.connect(":memory:")
    be = B.SqliteBackend(raw)
    assert raw.row_factory is sqlite3.Row
    be.migrate()
    be.execute("INSERT INTO accounts(account_id,alias,onboarding_method,onboarding_status,"
               "role_arn,enabled_regions,health,first_seen_at,updated_at) "
               "VALUES('210987654321','p','single','pending','','[]','unknown',1,1)")
    row = be.query_one("SELECT * FROM accounts WHERE account_id=?", (ACCT,))
    assert row["alias"] == "p" and dict(row)["account_id"] == ACCT


def test_statestore_legacy_raw_conn_path_works():
    """The advertised StateStore(raw_conn) compat path must yield by-name rows."""
    import sqlite3
    st = S.StateStore(sqlite3.connect(":memory:"))
    st._migrate()
    assert st.open_findings("acct") == []          # dict(row) access must not raise


# ── review PG-2: a NUL character in stored text ──────────────────────────────
NUL = chr(0)
REPL = chr(0xFFFD)


def test_nul_is_replaced_in_every_parameter_path_on_postgres():
    """Postgres refuses U+0000 in TEXT, so one such string was a 500, and inside
    classify_and_diff it aborted the transaction and none of the scan was stored. Every
    way a parameter reaches the driver replaces it."""
    fc = FakeConn()
    fc.stub("RETURNING id", ["id"], [(7,)])
    be = _pg(fc)
    bad, good = "a" + NUL + "b", "a" + REPL + "b"
    be.execute("UPDATE t SET a=? WHERE b=?", (bad, 1))
    be.executemany("INSERT INTO t(a) VALUES(?)", [(bad,), ("plain",)])
    be.query_one("SELECT 1 FROM t WHERE a=?", [bad])
    be.query_all("SELECT 1 FROM t WHERE a=?", (bad,))
    be.scalar("SELECT 1 FROM t WHERE a=?", (bad,))
    be.upsert("t", ["k", "v"], ["k"], ["v"], (bad, b"\x00raw"))
    be.upsert_many("t", ["k", "v"], ["k"], ["v"], [(bad, 2)])
    be.insert_returning_id("INSERT INTO t(a) VALUES(?)", (bad,))
    with be.transaction():
        be.lock_key(bad)
    assert len(fc.execute_log) == 10
    for sql, params in fc.execute_log:
        assert not any(isinstance(p, str) and NUL in p for p in params), sql
    assert [p for _, ps in fc.execute_log for p in ps if isinstance(p, str)].count(good) == 9
    assert (fc.execute_log[6][1][1]) == b"\x00raw"       # bytes are not text: untouched


def test_nul_is_replaced_the_same_way_on_sqlite_and_clean_parameters_are_untouched():
    """Both engines store the same text. A parameter list with no NUL is passed through
    as the very same object, so nothing changes for an ordinary statement."""
    params = ("plain", 1, None, b"\x00")
    assert S.clean_params(params) is params
    assert S.clean_params({"a": "x"}) == {"a": "x"}
    assert S.clean_params({"a": "x" + NUL}) == {"a": "x" + REPL}
    assert S.clean_params(["x" + NUL, 2]) == ("x" + REPL, 2)
    be = B.backend_for(":memory:")
    try:
        be.execute("INSERT INTO workspaces(workspace_id,name,slug,status,created_at,updated_at) "
                   "VALUES(?,?,?,?,?,?)", ("ws-1", "prod" + NUL, "ws-1", "active", 1, 1))
        assert be.scalar("SELECT name FROM workspaces WHERE name=?",
                         ("prod" + NUL,)) == "prod" + REPL
    finally:
        be.close()


def test_a_scan_with_a_nul_in_a_message_or_a_resource_keeps_its_findings():
    """The finding key is computed in Python and compared with the key read back from
    the row, so the key replaces the character exactly as the stored parameter does:
    a second identical scan must report nothing new and nothing resolved."""
    from types import SimpleNamespace as NS
    st = S.StateStore(B.backend_for(":memory:"))
    rows = [NS(check_id="S3-001", resource="bucket-1", status="FAIL", severity="HIGH",
               message="tag value a" + NUL + "b", section="S3"),
            NS(check_id="S3-002", resource="bucket" + NUL + "2", status="FAIL",
               severity="HIGH", message="m", section="S3")]
    assert S.finding_key("S3-002", "bucket" + NUL + "2") == "S3-002|bucket" + REPL + "2"
    ts = S.make_scan_ts(1000)
    st.record_scan("111111111111", "s1", ts, 50.0, {})
    d1 = st.classify_and_diff("111111111111", "s1", ts, rows)
    assert len(d1["new"]) == 2
    ts2 = S.make_scan_ts(2000)
    st.record_scan("111111111111", "s2", ts2, 50.0, {})
    d2 = st.classify_and_diff("111111111111", "s2", ts2, rows)
    assert d2["new"] == [] and d2["resolved"] == [] and d2["still_open"] == 2
    stored = {f["finding_key"]: f for f in st.open_findings("111111111111")}
    assert set(stored) == {"S3-001|bucket-1", "S3-002|bucket" + REPL + "2"}
    assert stored["S3-001|bucket-1"]["message"] == "tag value a" + REPL + "b"


# ── review PG-3: a CHECK is replaced in one statement, and only when it differs ──
def test_no_check_upgrade_drops_a_constraint_in_a_statement_of_its_own():
    """DROP CONSTRAINT and ADD CONSTRAINT were two autocommit statements on every start:
    when the ADD failed the DROP had committed and the table had no CHECK at all."""
    upgrades = [s for s in D.POSTGRES_ALTERS if "DROP CONSTRAINT" in s]
    assert len(upgrades) == 2
    for stmt, (table, name) in zip(upgrades, (
            ("workspace_members", "workspace_members_role_check"),
            ("connectors", "connectors_type_check"))):
        assert stmt.count(";") == 2 and stmt.endswith("END IF; END $$")   # one ALTER inside
        assert (f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {name}, "
                f"ADD CONSTRAINT {name} CHECK (") in stmt
        assert stmt.startswith("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint")
        assert f"to_regclass('{table}')" in stmt and f"conname = '{name}'" in stmt
    assert not any(s.lstrip().upper().startswith("ALTER TABLE") and "DROP CONSTRAINT" in s
                   for s in D.POSTGRES_ALTERS)


def test_the_guard_compares_the_definition_as_postgres_returns_it():
    """The text pg_get_constraintdef returned on PostgreSQL 16.16 for the role CHECK. The
    guard skips the ALTER (and its ACCESS EXCLUSIVE lock) when the stored text is this."""
    want = ("CHECK ((role = ANY (ARRAY['auditor'::text, 'viewer'::text, 'ingest'::text, "
            "'analyst'::text, 'admin'::text])))")
    assert D.postgres_in_check_def("role", D.WORKSPACE_ROLES) == want
    stmt = D.postgres_check_upgrade("workspace_members", "workspace_members_role_check",
                                    "role", D.WORKSPACE_ROLES)
    assert "pg_get_constraintdef(oid) = '" + want.replace("'", "''") + "'" in stmt
    # the same roles the table is created with, on both engines
    listed = "CHECK(role IN (%s))" % ",".join("'%s'" % r for r in D.WORKSPACE_ROLES)
    assert listed in " ".join(D.POSTGRES_DDL) and listed in S._DDL
    # every connector type is in the guard and in the constraint
    conn = D.postgres_check_upgrade("connectors", "connectors_type_check", "type",
                                    S.CONNECTOR_TYPES)
    guard, added = conn.split("ADD CONSTRAINT")
    for t in S.CONNECTOR_TYPES:
        assert guard.count("''%s''::text" % t) == 1 and added.count("'%s'" % t) == 1
