#!/usr/bin/env python3
"""
cnapp_backend.py — dual-dialect DB backend behind StateStore + AccountRegistry
(CNAPP Phase 9: live PostgresBackend wiring).

Both `aws_state.StateStore` and `cnapp_registry.AccountRegistry` used to hold a
raw ``sqlite3.Connection`` and issue qmark SQL + explicit ``.commit()`` directly.
They now route every read/write through a `Backend`, so a `postgresql://` URL runs
the same code on Postgres.

* **`SqliteBackend`** keeps today's sqlite path BYTE-IDENTICAL — identity dialect
  (qmark ``?``), the same PRAGMAs + ``sqlite3.Row`` row factory, ``BEGIN IMMEDIATE``
  transactions, and the ``PRAGMA user_version`` migration gate.
* **`PostgresBackend`** is additive — real psycopg3 + the already-tested
  ``aws_state_dialect`` (``?`` → ``%s`` conversion, ``ON CONFLICT`` upserts,
  ``RETURNING`` ids, a ``schema_migrations`` table + ``hybrid_row_factory`` so a
  row supports positional ``[0]`` AND by-name ``['col']`` / ``dict(row)``).

A missing psycopg driver OR an unreachable server raises `StateBackendUnavailable`
— NEVER a silent sqlite fallback (a shared team Postgres must not split into a
local file). psycopg and aws_state are imported LAZILY inside methods, so importing
this module never needs the driver and never cycles with aws_state.

Placeholder discipline (subtle, load-bearing): inline qmark SQL written in the
callers is normalized once via ``dialect.convert`` in ``execute``/``query_*``.
Upsert SQL from ``dialect.upsert`` is ALREADY rendered in the dialect's native
placeholder (``?`` on sqlite, ``%s`` on Postgres), so `upsert`/`upsert_many`
execute it WITHOUT a second convert — re-converting would double the ``%`` in a
Postgres ``%s`` and corrupt the statement.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, List, Optional, Sequence

from store.aws_state_dialect import (PG_ADVISORY_LOCK, PG_LOCK_CLASS, PostgresDialect,
                               SqliteDialect, StateBackendUnavailable, build_upsert,
                               hybrid_row_factory, parse_state_url)
from store.aws_state import clean_params


@dataclass
class ExecResult:
    lastrowid: Optional[int]
    rowcount: int


class Backend(ABC):
    """Owns the dialect + a connection strategy.

    * **Single-connection path** (sqlite, or an injected test connection): every
      operation serializes on one reentrant lock over one connection — today's exact
      behavior, byte-identical.
    * **Pooled path** (production Postgres): each operation BORROWS a connection from a
      ``psycopg_pool.ConnectionPool`` (no global lock, real concurrency), and a
      ``transaction()`` checks out ONE connection for its whole duration via a
      thread-local so nested ops reuse it and different threads run in parallel.

    ``execute``/``executemany``/``upsert`` commit iff NOT inside a ``transaction()``."""

    dialect: Any
    raw: Any
    pool: Any
    OperationalError: type

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self._local = threading.local()   # .conn = the txn's checked-out connection (per thread)
        self.pool = None                  # set by a pooled PostgresBackend; else single-connection

    # ── connection strategy ─────────────────────────────────────────────────
    @contextmanager
    def _conn(self):
        """Yield the connection an operation should use. Inside a transaction the
        thread-local checked-out conn is reused; pooled ⇒ borrow+return; else ⇒ the
        single connection under the reentrant lock (sqlite / injected test conn)."""
        active = getattr(self._local, "conn", None)
        if active is not None:            # inside transaction() on this thread
            yield active
        elif self.pool is not None:       # pooled: borrow one, return on exit
            with self.pool.connection() as c:
                yield c
        else:                             # single connection, serialized on the lock
            with self.lock:
                yield self.raw

    def _in_txn(self) -> bool:
        return getattr(self._local, "conn", None) is not None

    # ── subclass primitives (operate on the passed-in connection) ───────────
    @abstractmethod
    def _exec(self, conn, sql: str, params: Sequence): ...      # -> DBAPI cursor
    @abstractmethod
    def _execmany(self, conn, sql: str, seq: List[Sequence]) -> None: ...
    @abstractmethod
    def _txn_cm(self, conn):                                    # -> a context manager
        """Return a context manager that BEGINs on enter, COMMITs on a clean exit,
        and ROLLBACKs on an exception, on the GIVEN connection (sqlite: BEGIN
        IMMEDIATE/COMMIT/ROLLBACK; Postgres: ``conn.transaction()``)."""
    @abstractmethod
    def migrate(self) -> None: ...
    @abstractmethod
    def insert_returning_id(self, sql: str, params: Sequence, id_col: str = "id") -> int: ...

    # ── shared surface (identical behavior on both engines) ─────────────────
    def execute(self, sql: str, params: Sequence = ()) -> ExecResult:
        with self._conn() as c:
            cur = self._exec(c, self.dialect.convert(sql), clean_params(params))
            if not self._in_txn():
                c.commit()
            return ExecResult(getattr(cur, "lastrowid", None),
                              getattr(cur, "rowcount", -1))

    def executemany(self, sql: str, seq: Iterable[Sequence]) -> None:
        with self._conn() as c:
            self._execmany(c, self.dialect.convert(sql), [clean_params(p) for p in seq])
            if not self._in_txn():
                c.commit()

    def query_one(self, sql: str, params: Sequence = ()):
        with self._conn() as c:
            return self._exec(c, self.dialect.convert(sql), clean_params(params)).fetchone()

    def query_all(self, sql: str, params: Sequence = ()) -> list:
        with self._conn() as c:
            return self._exec(c, self.dialect.convert(sql), clean_params(params)).fetchall()

    def scalar(self, sql: str, params: Sequence = ()) -> Any:
        row = self.query_one(sql, params)
        return None if row is None else row[0]

    @property
    def _ph(self) -> str:
        return "%s" if self.dialect.paramstyle == "pyformat" else "?"

    def upsert(self, table, cols, conflict_cols, update_cols, params, *,
               reset_cols=None, returning=None):
        # ON CONFLICT DO UPDATE on BOTH engines (SQLite >= 3.24) — the ONLY form
        # that PRESERVES omitted columns (partial re-onboard) while still resetting
        # the explicit reset_cols. Rendered with the dialect's native placeholder,
        # so it is executed WITHOUT a second convert.
        sql = build_upsert(table, cols, conflict_cols, update_cols, reset_cols,
                           returning, ph=self._ph)
        with self._conn() as c:
            cur = self._exec(c, sql, clean_params(params))
            row = cur.fetchone() if returning else None
            if not self._in_txn():
                c.commit()
            return row

    def upsert_many(self, table, cols, conflict_cols, update_cols, seq, *,
                    reset_cols=None) -> None:
        sql = build_upsert(table, cols, conflict_cols, update_cols, reset_cols,
                           ph=self._ph)
        with self._conn() as c:
            self._execmany(c, sql, [clean_params(p) for p in seq])
            if not self._in_txn():
                c.commit()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        if self._in_txn():                # nested on this thread → reuse, no new BEGIN
            yield
            return
        if self.pool is not None:         # pooled: ONE connection for the whole block
            with self.pool.connection() as c:
                self._local.conn = c
                try:
                    with self._txn_cm(c):
                        yield
                finally:
                    self._local.conn = None
        else:                             # single connection under the lock (sqlite / test conn)
            with self.lock:
                self._local.conn = self.raw
                try:
                    with self._txn_cm(self.raw):
                        yield
                finally:
                    self._local.conn = None

    def lock_key(self, name: str) -> None:
        """Take a lock named ``name`` that every process sharing this database honours,
        held until the surrounding ``transaction()`` ends. Call it FIRST inside the
        transaction, before the read of a read-modify-write: a second caller with the
        same name then waits and reads what the first one committed.

        SQLite needs nothing: ``BEGIN IMMEDIATE`` already holds the one write lock.
        Postgres runs READ COMMITTED with no row lock on a plain SELECT (and no row to
        lock before the first insert), so it takes ``pg_advisory_xact_lock`` on the name.
        Two names that hash alike only wait for each other, and the lock is released by
        COMMIT or ROLLBACK, never by hand."""
        conn = getattr(self._local, "conn", None)
        if conn is None:
            # Outside a transaction the Postgres lock would be released as soon as the
            # statement that took it finished, and so would protect nothing.
            raise RuntimeError("lock_key() must be called inside transaction()")
        self._lock_key(conn, str(name))

    def _lock_key(self, conn, name: str) -> None:
        """The engine's side of ``lock_key``. Nothing by default (SQLite)."""

    @contextmanager
    def serialized(self) -> Iterator[None]:
        """Serialize a read-modify-write across the threads of THIS process only. It is
        a ``threading.RLock``: it excludes two threads on two pooled connections, and it
        does nothing about another process on the same database (the hub and the scan
        worker are two). A read-modify-write that must hold across processes takes
        ``lock_key`` as the first statement of its transaction instead. On the
        single-connection path this is the same lock the ops already take (a reentrant
        no-op)."""
        with self.lock:
            yield

    def close(self) -> None:
        try:
            if self.pool is not None:
                self.pool.close()
            elif getattr(self, "raw", None) is not None:
                self.raw.close()
        except Exception:
            pass


class SqliteBackend(Backend):
    def __init__(self, conn: sqlite3.Connection) -> None:
        super().__init__()
        conn.row_factory = sqlite3.Row      # honor the wrapped-raw-connection contract
        self.raw = conn
        self.dialect = SqliteDialect()
        self.OperationalError = sqlite3.OperationalError

    @classmethod
    def connect(cls, path: str, *, check_same_thread: bool = True) -> "SqliteBackend":
        conn = sqlite3.connect(path, check_same_thread=check_same_thread)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        return cls(conn)

    def _exec(self, conn, sql, params):
        return conn.execute(sql, params)

    def _execmany(self, conn, sql, seq):
        conn.executemany(sql, seq)

    @contextmanager
    def _txn_cm(self, conn):
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        else:
            conn.execute("COMMIT")

    def insert_returning_id(self, sql, params, id_col="id") -> int:
        with self._conn() as c:
            cur = self._exec(c, self.dialect.convert(sql), clean_params(params))
            if not self._in_txn():
                c.commit()
            return cur.lastrowid

    def migrate(self) -> None:
        from store import aws_state
        from store import aws_state_dialect
        # single-threaded at startup — use the one connection directly.
        ver = self.raw.execute("PRAGMA user_version").fetchone()[0]
        if ver < aws_state.SCHEMA_VERSION:
            self.raw.executescript(aws_state._DDL)
            self.raw.execute(f"PRAGMA user_version={aws_state.SCHEMA_VERSION}")
            self.raw.commit()
        # v14: widen workspace_members.role. Checked on EVERY open and keyed on
        # the stored schema rather than the version stamp — CREATE TABLE IF NOT
        # EXISTS never touches an existing table, so a database created before
        # v14 keeps its old CHECK however it is stamped, and the symptom is a
        # role that silently cannot be granted.
        if aws_state_dialect.sqlite_needs_role_upgrade(self.raw):
            for stmt in aws_state_dialect.SQLITE_ROLE_REBUILD:
                self.raw.execute(stmt)
            self.raw.commit()
        # v19: add sast_findings.code_reachable to a pre-v19 database (ADD COLUMN cannot
        # be reached by CREATE TABLE IF NOT EXISTS). Guarded on the stored schema.
        if aws_state_dialect.sqlite_needs_sast_code_reachable(self.raw):
            self.raw.execute("ALTER TABLE sast_findings ADD COLUMN code_reachable INTEGER")
            self.raw.commit()
        # v20: opt-in owned-sensor SKU entitlement on an existing workspaces table.
        if aws_state_dialect.sqlite_needs_owned_sensor_entitlement(self.raw):
            self.raw.execute(
                "ALTER TABLE workspaces ADD COLUMN owned_sensor_enabled INTEGER NOT NULL DEFAULT 0")
            self.raw.commit()
        # v21: opt-in remediation write-mode entitlement on an existing workspaces table.
        if aws_state_dialect.sqlite_needs_remediation_write_entitlement(self.raw):
            self.raw.execute(
                "ALTER TABLE workspaces ADD COLUMN remediation_write_enabled INTEGER NOT NULL DEFAULT 0")
            self.raw.commit()
        # v22: opt-in admission-webhook entitlement on an existing workspaces table.
        if aws_state_dialect.sqlite_needs_admission_webhook_entitlement(self.raw):
            self.raw.execute(
                "ALTER TABLE workspaces ADD COLUMN admission_webhook_enabled INTEGER NOT NULL DEFAULT 0")
            self.raw.commit()
        # v23: opt-in deep-content DSPM entitlement on an existing workspaces table.
        if aws_state_dialect.sqlite_needs_deep_dspm_entitlement(self.raw):
            self.raw.execute(
                "ALTER TABLE workspaces ADD COLUMN deep_dspm_enabled INTEGER NOT NULL DEFAULT 0")
            self.raw.commit()
        # v24: opt-in AI-runtime-detection verdict-lane entitlement on an existing workspaces table.
        if aws_state_dialect.sqlite_needs_aidr_ingest_entitlement(self.raw):
            self.raw.execute(
                "ALTER TABLE workspaces ADD COLUMN aidr_ingest_enabled INTEGER NOT NULL DEFAULT 0")
            self.raw.commit()
        # v28: the scan-job lease on an existing scan_jobs table.
        if aws_state_dialect.sqlite_needs_scan_job_heartbeat(self.raw):
            self.raw.execute("ALTER TABLE scan_jobs ADD COLUMN heartbeat_at INTEGER")
            self.raw.commit()
        # v60 (review 2026-11-22, A-6): onboarding_claims. Additive, keyed on the table's
        # existence; its rows for existing accounts are written by
        # backfill_onboarding_claims, on every open.
        if aws_state_dialect.sqlite_needs_onboarding_claims(self.raw):
            self.raw.executescript(aws_state.ONBOARDING_CLAIMS_DDL)
            self.raw.commit()
        # v33 (review R-54): hub_health. Additive, and keyed on the table's existence.
        if aws_state_dialect.sqlite_needs_hub_health(self.raw):
            self.raw.executescript(aws_state.HUB_HEALTH_DDL)
            self.raw.commit()
        # v34 (AccuKnox parity P0.1): ticket_status. Additive, keyed on the table's existence.
        if aws_state_dialect.sqlite_needs_ticket_status(self.raw):
            self.raw.executescript(aws_state.TICKET_STATUS_DDL)
            self.raw.commit()
        # v35 (P0.3): single sign-on. Additive, and keyed on the tables' existence.
        if aws_state_dialect.sqlite_needs_sso_tables(self.raw):
            self.raw.executescript(aws_state.SSO_DDL)
            self.raw.commit()
        # v36 (AccuKnox parity P0.6): report_schedules. Additive, keyed on the table's existence.
        if aws_state_dialect.sqlite_needs_report_schedules(self.raw):
            self.raw.executescript(aws_state.REPORT_SCHEDULES_DDL)
            self.raw.commit()
        # v37 (P0.11 follow-up): pushed Kubernetes audit activity. Keyed on the tables' existence.
        if aws_state_dialect.sqlite_needs_k8s_audit(self.raw):
            self.raw.executescript(aws_state.K8S_AUDIT_DDL)
            self.raw.commit()
        # v41 (P7.4): firewall / proxy log feed coverage. Keyed on the table's existence.
        if aws_state_dialect.sqlite_needs_netlog(self.raw):
            self.raw.executescript(aws_state.NETLOG_DDL)
            self.raw.commit()
        # v38 (parity plan P0.5): the finding workflow. Additive, and keyed on the tables'
        # existence, like hub_health.
        if aws_state_dialect.sqlite_needs_workflow(self.raw):
            self.raw.executescript(aws_state.WORKFLOW_DDL)
            self.raw.commit()
        # v39 (P0.4): visibility groups. Additive, keyed on the tables' existence, and
        # after the SSO block (sso_mapping_visibility references sso_group_mapping).
        if aws_state_dialect.sqlite_needs_visibility_tables(self.raw):
            self.raw.executescript(aws_state.VISIBILITY_DDL)
            self.raw.commit()
        # v45 (AccuKnox parity P2.4): the in-cluster runner's reduced reports. Additive,
        # keyed on the table's existence.
        if aws_state_dialect.sqlite_needs_k8s_runner(self.raw):
            self.raw.executescript(aws_state.K8S_RUNNER_DDL)
            self.raw.commit()
        # v47 / v48 (attack surface features 4 and 5): surface history and outside-in
        # observations. Additive, keyed on the tables' existence.
        if aws_state_dialect.sqlite_needs_surface_history(self.raw):
            self.raw.executescript(aws_state.SURFACE_HISTORY_DDL)
            self.raw.commit()
        if aws_state_dialect.sqlite_needs_outside_in(self.raw):
            self.raw.executescript(aws_state.OUTSIDE_IN_DDL)
            self.raw.commit()
        # v49 (attack surface feature 9): KEV exposure events. Additive, keyed on the table.
        if aws_state_dialect.sqlite_needs_kev_exposure(self.raw):
            self.raw.executescript(aws_state.KEV_EXPOSURE_DDL)
            self.raw.commit()
        # v50 (attack surface feature 6): held addresses. Additive, keyed on the table.
        if aws_state_dialect.sqlite_needs_held_addresses(self.raw):
            self.raw.executescript(aws_state.HELD_ADDRESSES_DDL)
            self.raw.commit()
        # v51 (attack surface feature 8, second part): trusted ranges. Additive, keyed on
        # the table.
        if aws_state_dialect.sqlite_needs_trusted_ranges(self.raw):
            self.raw.executescript(aws_state.TRUSTED_RANGES_DDL)
            self.raw.commit()
        # v52: a non-AWS scope's scan cadence. Additive, keyed on the table.
        if aws_state_dialect.sqlite_needs_scope_schedules(self.raw):
            self.raw.executescript(aws_state.SCOPE_SCHEDULES_DDL)
            self.raw.commit()
        # v55 and v56: Overview layouts and imported DAST reports. Additive.
        if aws_state_dialect.sqlite_needs_overview_layouts(self.raw):
            self.raw.executescript(aws_state.OVERVIEW_LAYOUTS_DDL)
            self.raw.commit()
        if aws_state_dialect.sqlite_needs_dast_reports(self.raw):
            self.raw.executescript(aws_state.DAST_REPORTS_DDL)
            self.raw.commit()
        # v57: registries added in the console, and every registry's latest scan. Additive.
        if aws_state_dialect.sqlite_needs_registry_admin(self.raw):
            self.raw.executescript(aws_state.REGISTRY_ADMIN_DDL)
            self.raw.commit()
        # v58 (D39): request counts from the runtime AI control. Additive.
        if aws_state_dialect.sqlite_needs_aidr_traffic(self.raw):
            self.raw.executescript(aws_state.AIDR_TRAFFIC_DDL)
            self.raw.commit()
        # v54: a connection's history. Additive, keyed on the table.
        if aws_state_dialect.sqlite_needs_connection_events(self.raw):
            self.raw.executescript(aws_state.CONNECTION_EVENTS_DDL)
            self.raw.commit()
        # v53: an operator's labels on any scope. Additive, keyed on the table.
        if aws_state_dialect.sqlite_needs_scope_tags(self.raw):
            self.raw.executescript(aws_state.SCOPE_TAGS_DDL)
            self.raw.commit()
        # v40 (parity plan P6.2): ingested OpenAPI specs. Additive, keyed on the table.
        if aws_state_dialect.sqlite_needs_api_specs(self.raw):
            self.raw.executescript(aws_state.API_SPECS_DDL)
            self.raw.commit()
        # v42 (parity plan P1.5 / P1.6): the SCM integration. Additive, keyed on the tables.
        if aws_state_dialect.sqlite_needs_scm_tables(self.raw):
            self.raw.executescript(aws_state.SCM_DDL)
            self.raw.commit()
        # v43 (AccuKnox parity P1.8 / P1.10): code provenance. Additive, keyed on the
        # tables' existence.
        if aws_state_dialect.sqlite_needs_aspm_tables(self.raw):
            self.raw.executescript(aws_state.ASPM_DDL)
            self.raw.commit()
        # v44 (AccuKnox parity P1.9): sast_findings.status / vendor_json and the
        # scanner_pulls ledger. Additive, keyed on the stored schema.
        for col, typ in aws_state_dialect.sqlite_missing_sast_v44_columns(self.raw):
            self.raw.execute(f"ALTER TABLE sast_findings ADD COLUMN {col} {typ}")
            self.raw.commit()
        if aws_state_dialect.sqlite_needs_scanner_pulls(self.raw):
            self.raw.executescript(aws_state.SCANNER_PULLS_DDL)
            self.raw.commit()
        # v32: at most one queued-or-running job per account / scope (review R-31). The
        # duplicates a live database may hold are failed first, in the SAME transaction as
        # the index (BEGIN IMMEDIATE keeps another process from adding one in between).
        # Keyed on the stored schema, so a database stamped v32 without it still gets it.
        for table, key, index in aws_state_dialect.OUTSTANDING_JOB_INDEXES:
            if aws_state_dialect.sqlite_needs_outstanding_job_index(self.raw, table, index):
                with self._txn_cm(self.raw):
                    self.raw.execute(aws_state_dialect.outstanding_job_dedup_sql(table, key))
                    self.raw.execute(
                        aws_state_dialect.outstanding_job_index_sql(table, key, index))
        # v59 (review 2026-11-22, A-8): a connector's name is unique inside its workspace.
        # The column first (ADD COLUMN cannot be reached by CREATE TABLE IF NOT EXISTS),
        # then the index swap, in one transaction so no open ever sees a connectors table
        # with no name index. Both keyed on the stored schema, and both BEFORE the type
        # rebuild below, whose copy names the column.
        if aws_state_dialect.sqlite_needs_connector_workspace_column(self.raw):
            self.raw.execute("ALTER TABLE connectors ADD COLUMN workspace_id TEXT")
            self.raw.commit()
        if aws_state_dialect.sqlite_needs_connector_name_upgrade(self.raw):
            with self._txn_cm(self.raw):
                for stmt in aws_state_dialect.CONNECTOR_NAME_UPGRADE:
                    self.raw.execute(stmt)
        # Widen the connectors type CHECK to aws_state.CONNECTOR_TYPES (ServiceDesk
        # Plus first, then the AccuKnox-parity types). Same stored-schema test as the
        # role upgrade, and for the same reason.
        if aws_state_dialect.sqlite_needs_connector_type_upgrade(self.raw):
            # connector_rules cascades on a connectors delete, so the rebuild
            # must run with foreign keys off or it takes every rule with it.
            fk = self.raw.execute("PRAGMA foreign_keys").fetchone()[0]
            self.raw.execute("PRAGMA foreign_keys=OFF")
            try:
                for stmt in aws_state_dialect.SQLITE_CONNECTOR_TYPE_REBUILD:
                    self.raw.execute(stmt)
                self.raw.commit()
            finally:
                self.raw.execute("PRAGMA foreign_keys=%d" % (1 if fk else 0))


#: The pg_advisory_lock key that serialises PostgresBackend.migrate() across every
#: process sharing a database (hub app, scan worker, MCP server). Any stable 64-bit
#: integer works; this one spells "OWMIGR".
MIGRATION_LOCK_KEY = 0x4F574D494752

#: Seconds a statement waits for a free pooled connection unless CNAPP_DB_POOL_TIMEOUT
#: says otherwise (psycopg_pool's own default).
POOL_WAIT_SECONDS = 30.0


class PostgresBackend(Backend):
    """Pooled psycopg3 in production (a ``psycopg_pool.ConnectionPool`` built by
    ``connect()``), or a single injected connection in tests. A ``transaction()``
    checks out ONE pooled connection for its whole duration; every other operation
    borrows a connection and returns it — real concurrency, no process-wide lock."""

    def __init__(self, conn=None, *, pool=None) -> None:
        super().__init__()
        self.raw = conn                          # single injected conn (tests); None when pooled
        self.pool = pool                         # psycopg_pool.ConnectionPool in production
        self.dialect = PostgresDialect()
        import psycopg
        self.OperationalError = psycopg.errors.OperationalError

    @classmethod
    def connect(cls, dsn: str, *, connect_timeout: int = 3) -> "PostgresBackend":
        try:
            import psycopg        # noqa: F401  (also proves the driver is importable)
            import psycopg_pool
        except Exception as e:          # driver absent -> fail loud, never sqlite
            raise StateBackendUnavailable(
                f"postgresql:// backend needs psycopg + psycopg-pool: {e}")

        def _configure(conn):
            # per-connection setup the single-conn path did inline. CRITICAL: psycopg_pool
            # builds connections autocommit=FALSE by default; forcing True keeps a depth-0
            # statement (every read + each non-txn write) from leaving the connection "idle
            # in transaction", and lets conn.transaction() do explicit BEGINs for atomic blocks.
            conn.autocommit = True
            conn.row_factory = hybrid_row_factory

        try:
            min_size = int(os.getenv("CNAPP_DB_POOL_MIN", "2"))
            max_size = max(min_size, int(os.getenv("CNAPP_DB_POOL_MAX", "10")))
            # How long a statement waits for a free pooled connection. It was the 3-second
            # CONNECT timeout, so a burst of more slow statements than the pool holds
            # failed with PoolTimeout after 3 seconds (review PG-7). Reaching the server
            # at startup keeps the short timeout below.
            wait = float(os.getenv("CNAPP_DB_POOL_TIMEOUT", "") or POOL_WAIT_SECONDS)
            if not 0 < wait < float("inf"):
                raise ValueError("CNAPP_DB_POOL_TIMEOUT must be a positive number of seconds")
            pool = psycopg_pool.ConnectionPool(
                conninfo=dsn, min_size=min_size, max_size=max_size,
                timeout=wait, open=False, configure=_configure,
                # Test a connection before handing it out. A database restart, a failover
                # or a proxy's idle timeout leaves every pooled connection dead, and
                # without this the next statement on each one failed.
                check=psycopg_pool.ConnectionPool.check_connection)
            pool.open(wait=True, timeout=connect_timeout)   # fail loud at startup if unreachable
        except StateBackendUnavailable:
            raise
        except Exception as e:          # unreachable / auth / pool timeout -> fail loud, never sqlite
            raise StateBackendUnavailable(f"postgres backend unavailable: {e}")
        return cls(pool=pool)

    def _exec(self, conn, sql, params):
        return conn.execute(sql, params)         # psycopg3 Connection.execute -> cursor

    def _execmany(self, conn, sql, seq):
        cur = conn.cursor()                      # psycopg3 has no conn.executemany
        cur.executemany(sql, list(seq))

    def _txn_cm(self, conn):
        return conn.transaction()                # psycopg's own BEGIN/COMMIT/ROLLBACK

    def _lock_key(self, conn, name):
        conn.execute(PG_ADVISORY_LOCK, clean_params((PG_LOCK_CLASS, name)))

    def insert_returning_id(self, sql, params, id_col="id") -> int:
        rsql = self.dialect.convert(sql) + f" RETURNING {id_col}"
        with self._conn() as c:
            row = c.execute(rsql, clean_params(params)).fetchone()
            if not self._in_txn():
                c.commit()
            return row[0]

    def migrate(self) -> None:
        """Bring the schema to ``SCHEMA_VERSION``, serialised across processes.

        ``IF NOT EXISTS`` is not concurrency-safe in Postgres: two sessions creating the
        same index at once both pass the existence check and the loser fails on
        ``pg_class_relname_nsp_index``. The local stack hit exactly that on its first
        boot — the app and the worker share one database and migrate on connect, so
        the app crashed once and was restarted by ``restart: unless-stopped``. A
        session-level advisory lock (the pool runs autocommit, so a transaction-level
        one would release after the first statement) makes the second migrator wait,
        then find every object already there."""
        from store import aws_state
        with self._conn() as c:                  # one connection for the whole migration
            c.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))
            try:
                for stmt in self.dialect.ddl():      # POSTGRES_DDL, all IF NOT EXISTS
                    c.execute(stmt)
                # Idempotent constraint upgrades. A widened CHECK cannot reach an
                # existing table through CREATE TABLE IF NOT EXISTS — see
                # POSTGRES_ALTERS for the bug that taught us.
                for stmt in getattr(self.dialect, "alters", list)():
                    c.execute(stmt)
                row = c.execute(
                    "SELECT COALESCE(MAX(version),0) FROM schema_migrations").fetchone()
                if row[0] < aws_state.SCHEMA_VERSION:
                    c.execute(
                        "INSERT INTO schema_migrations(version,applied_epoch) "
                        "VALUES(%s,%s) ON CONFLICT (version) DO NOTHING",
                        (aws_state.SCHEMA_VERSION, 0))
                c.commit()
            finally:
                # A failed unlock means the session is already gone, and the server
                # released the lock with it; never let it mask the migration's error.
                try:
                    c.execute("SELECT pg_advisory_unlock(%s)", (MIGRATION_LOCK_KEY,))
                except Exception:                # noqa: BLE001
                    pass


def _seed_default_workspace(be: Backend) -> None:
    """Idempotently ensure the ``ws-default`` workspace exists and every pre-existing
    account is bound to it — the v6->v7 backfill. This is DML (not DDL), so it lives
    here at the single connect chokepoint rather than in ``migrate()`` (which only runs
    DDL + a version stamp). Runs on every open (cheap; ``ON CONFLICT DO NOTHING``),
    independent of the version gate, on both engines. Seeding must NEVER make
    ``backend_for`` fail to open, so it fails open."""
    try:
        with be.transaction():
            be.execute(
                "INSERT INTO workspaces(workspace_id,name,slug,status,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT (workspace_id) DO NOTHING",
                ("ws-default", "Default", "ws-default", "active", 0, 0))
            be.execute(
                # WHERE 1=1 disambiguates the ON CONFLICT upsert clause from a join ON
                # clause for the sqlite parser on an INSERT..SELECT (valid on PG too).
                "INSERT INTO workspace_accounts(account_id, workspace_id, created_at) "
                "SELECT account_id, 'ws-default', 0 FROM accounts WHERE 1=1 "
                "ON CONFLICT (account_id) DO NOTHING")
            be.execute(
                # v9: bind every pre-existing (global) connector to ws-default, so a
                # single-tenant hub and the whole test suite behave identically.
                "INSERT INTO connector_workspace(connector_id, workspace_id, created_at) "
                "SELECT connector_id, 'ws-default', 0 FROM connectors WHERE 1=1 "
                "ON CONFLICT (connector_id) DO NOTHING")
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        pass
    try:
        # v59 (review 2026-11-22, A-8): connectors.workspace_id follows the binding the
        # statement above just made for an unbound connector. The name index already
        # counted that connector as ws-default's, so this cannot collide. Its own
        # statement, so it can never roll back the seeding above.
        from store import aws_state_dialect
        be.execute(aws_state_dialect.CONNECTOR_NAME_UPGRADE[0])
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        pass
    try:
        # v32 (review R-29): the admission ledger is keyed by (workspace_id, cluster); a
        # legacy row with no workspace is the default workspace's, never a row that belongs
        # to no tenant. Its own statement, so it can never roll back the seeding above.
        be.execute("UPDATE admission_decisions SET workspace_id='ws-default' "
                   "WHERE workspace_id IS NULL")
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        pass


# ── v60: onboarding claims for what was onboarded before claims existed ───────
#: How long a pending onboarding claim lasts before it expires, in hours, and the
#: setting that changes it. Seven days: long enough for a change-controlled stack
#: deployment, short enough that a claim nobody proved does not sit there for a quarter.
CLAIM_TTL_ENV = "MONITORCLOUD_CLAIM_TTL_HOURS"
CLAIM_TTL_DEFAULT_HOURS = 168
CLAIM_TTL_MIN_HOURS, CLAIM_TTL_MAX_HOURS = 1, 24 * 90


def claim_ttl_seconds(env=None) -> int:
    """The pending-claim lifetime in seconds, from ``MONITORCLOUD_CLAIM_TTL_HOURS``
    (default 168). A value that is not a whole number of hours between 1 and 2160 is a
    ValueError: a typo must not silently become "claims never expire"."""
    raw = ((os.environ if env is None else env).get(CLAIM_TTL_ENV) or "").strip()
    if not raw:
        return CLAIM_TTL_DEFAULT_HOURS * 3600
    if not raw.isdigit() or not CLAIM_TTL_MIN_HOURS <= int(raw) <= CLAIM_TTL_MAX_HOURS:
        raise ValueError(f"{CLAIM_TTL_ENV} must be a whole number of hours from "
                         f"{CLAIM_TTL_MIN_HOURS} to {CLAIM_TTL_MAX_HOURS}, not {raw!r}")
    return int(raw) * 3600


#: Bindings that have no claim row yet, each with whether the hub has in fact reached it.
#: An AWS account counts as validated when it is active (only a successful validation
#: makes it so), has a successful scan, or has a healthy validation on record. Another
#: cloud's root scope counts when its connection is active or one of its scans finished.
#: Anything else is a claim nobody proved, and starts pending.
_UNCLAIMED_ACCOUNTS = (
    "SELECT wa.account_id AS subject, wa.workspace_id AS workspace_id, "
    "CASE WHEN a.onboarding_status = 'active' OR a.last_scan_at IS NOT NULL "
    "  OR EXISTS (SELECT 1 FROM scan_jobs j WHERE j.account_id = a.account_id "
    "             AND j.status = 'done') "
    "  OR EXISTS (SELECT 1 FROM connection_health h WHERE h.account = a.account_id "
    "             AND h.health = 'healthy') "
    "THEN 1 ELSE 0 END AS proved "
    "FROM workspace_accounts wa JOIN accounts a ON a.account_id = wa.account_id "
    "WHERE NOT EXISTS (SELECT 1 FROM onboarding_claims c WHERE c.subject = wa.account_id "
    "                  AND c.workspace_id = wa.workspace_id)")
_UNCLAIMED_SCOPES = (
    "SELECT c.root_scope_uid AS subject, c.workspace_id AS workspace_id, "
    "c.provider AS provider, c.connection_id AS connection_id, "
    "CASE WHEN c.status = 'active' "
    "  OR EXISTS (SELECT 1 FROM scope_jobs j JOIN scopes s ON s.scope_uid = j.scope_uid "
    "             WHERE s.connection_id = c.connection_id AND j.status = 'done') "
    "THEN 1 ELSE 0 END AS proved "
    "FROM cloud_connections c "
    "WHERE NOT EXISTS (SELECT 1 FROM onboarding_claims k WHERE k.subject = c.root_scope_uid "
    "                  AND k.workspace_id = c.workspace_id)")


def backfill_onboarding_claims(be: Backend, *, now: Optional[int] = None,
                               ttl: Optional[int] = None,
                               subject: Optional[str] = None) -> int:
    """Write a claim for every bound account and every connection that has none (the
    v59 -> v60 data migration), and return how many were written.

    A binding the hub has in fact reached becomes a ``validated`` claim; any other
    becomes ``pending`` with a fresh expiry, so an account that was only ever named keeps
    working for its workspace and no longer keeps another workspace out. Safe to repeat:
    a binding that has a claim row, in any status, is left alone. ``subject`` narrows it
    to one id (the hub calls it for a binding made outside onboarding)."""
    import uuid
    ts = int(time.time()) if now is None else int(now)
    life = claim_ttl_seconds() if ttl is None else int(ttl)
    written = 0
    for sql, col in ((_UNCLAIMED_ACCOUNTS, "wa.account_id"),
                     (_UNCLAIMED_SCOPES, "c.root_scope_uid")):
        args: tuple = ()
        if subject is not None:
            sql, args = f"{sql} AND {col} = ?", (subject,)
        for row in be.query_all(sql, args):
            r = dict(row)
            proved = bool(r["proved"])
            material = ({"connection_id": r["connection_id"]} if r.get("connection_id")
                        else {})
            res = be.execute(
                "INSERT INTO onboarding_claims(claim_id, subject, provider, workspace_id, "
                "status, reason, expires_at, material_json, created_by, created_at, "
                "updated_at, validated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT DO NOTHING",
                ("clm-" + uuid.uuid4().hex[:12], r["subject"], r.get("provider") or "aws",
                 r["workspace_id"], "validated" if proved else "pending", None,
                 None if proved else ts + life, json.dumps(material), None, ts, ts,
                 ts if proved else None))
            written += int(res.rowcount == 1)
    return written


def _backfill_claims_on_open(be: Backend) -> None:
    """Run the v60 backfill at the connect chokepoint, like the default-workspace seed:
    it is DML, it is idempotent, and it must never make ``backend_for`` fail to open."""
    try:
        with be.transaction():
            backfill_onboarding_claims(be)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:
        pass


def backend_for(url: str, *, check_same_thread: bool = True) -> Backend:
    """Connect + migrate the right backend for a state URL. Postgres failures
    (driver or server) surface as `StateBackendUnavailable`; sqlite keeps the
    0700-dir / 0600-file tightening around connect."""
    scheme, dsn = parse_state_url(url)
    if scheme == "postgres":
        be = PostgresBackend.connect(url)
        be.migrate()
        _seed_default_workspace(be)
        _backfill_claims_on_open(be)
        return be
    # ON CONFLICT upserts (record_scan/coverage/usage + the whole registry) need
    # SQLite >= 3.24 (2018). Fail LOUD + pre-flight here rather than with an opaque
    # "near ON: syntax error" on the first write mid-scan.
    if sqlite3.sqlite_version_info < (3, 24, 0):
        raise StateBackendUnavailable(
            f"sqlite backend needs SQLite >= 3.24 for ON CONFLICT upserts; found "
            f"{sqlite3.sqlite_version}")
    if dsn != ":memory:":
        try:
            os.makedirs(os.path.dirname(os.path.abspath(dsn)), mode=0o700, exist_ok=True)
        except Exception:
            pass
    be = SqliteBackend.connect(dsn, check_same_thread=check_same_thread)
    be.migrate()
    if dsn != ":memory:":
        try:
            os.chmod(dsn, 0o600)
        except Exception:
            pass
    _seed_default_workspace(be)
    _backfill_claims_on_open(be)
    return be
