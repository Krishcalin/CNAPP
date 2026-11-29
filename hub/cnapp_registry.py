#!/usr/bin/env python3
"""
cnapp_registry.py — onboarding-plane persistence for the hosted CNAPP (Phase 8).

The multi-account control plane: which accounts are connected, how they were
onboarded, their connection health + re-validation schedule, and the scan-job
queue. It lives in the SAME state store as findings (aws_state) and reuses its
dual-dialect machinery verbatim (build_upsert ON CONFLICT, the schema migration,
epoch-int/text columns) so a later Postgres cutover is a URL change.

READ-ONLY of customer workloads: this stores METADATA ONLY (account ids, role
ARNs, secret *references* — never the ExternalId value, never workload data).

Design invariants
-----------------
* **Preserve-on-reonboard** — ``upsert_account`` uses ``ON CONFLICT DO UPDATE`` with
  ``onboarding_status`` / ``health`` / ``first_seen_at`` / ``last_scan_at`` EXCLUDED
  from the update set, so re-running onboarding for an existing account refreshes
  its config without resetting its lifecycle (never ``INSERT OR REPLACE``, which
  delete+reinserts and wipes those columns).
* **Injected clock** — every ``*_at`` / ``*_epoch`` is a caller-supplied
  ``now_epoch``, so the whole module is deterministic on ``:memory:``.
* **Postgres-deferred, fail-loud** — a ``postgresql://`` URL raises
  ``StateBackendUnavailable`` (like StateStore) rather than silently using sqlite.
"""

from __future__ import annotations

import json
from typing import Dict, List, Optional, Tuple

from store.aws_state import make_scan_ts
from hub.cnapp_validate import ConnectionHealth, cadence, scan_interval

# ── column orders (single source of truth; update sets EXCLUDE preserved cols) ──
ACCT_COLS = ["account_id", "alias", "org_id", "onboarding_method", "onboarding_status",
             "role_arn", "external_id_ref", "enabled_regions", "scan_schedule",
             "health", "health_detail", "last_scan_at", "first_seen_at", "updated_at"]
# preserved by omission: onboarding_status, health, health_detail, last_scan_at, first_seen_at
ACCT_UPDATE = ["alias", "org_id", "onboarding_method", "role_arn", "external_id_ref",
               "enabled_regions", "scan_schedule", "updated_at"]

JOB_COLS = ["job_id", "account_id", "status", "started_at", "finished_at",
            "findings_count", "error"]
# started_at is set once, when the job starts (claim_next_job, or a direct "running"
# record), and the terminal done/error record does not touch it. An upsert of
# EXCLUDED.started_at once nulled it on every finished job, so the newest-first job
# list and every job duration were wrong; record_scan_job now UPDATEs only the columns
# a transition owns.

CONN_COLS = ["account", "role_arn", "region", "org_mode", "health", "observed_account",
             "last_error_code", "last_detail", "consecutive_failures",
             "last_validated_epoch", "last_validated_iso", "next_due_epoch"]
CONN_UPDATE = CONN_COLS[2:]     # everything except the (account, role_arn) PK

_ONBOARDING_STATUSES = {"pending", "active", "denied", "disabled"}
_ACCOUNT_HEALTHS = {"unknown", "validating", "healthy", "degraded", "unauthorized"}

# Failed scheduled scans back off exponentially (mirrors cnapp_validate.cadence for
# connection re-validation) so a persistently-broken account is not re-scanned every
# tick forever — which would defeat the cadence, amplify cost, and trip AWS throttling.
_SCAN_RETRY_BASE = 900          # 15 min after the first failure
_SCAN_RETRY_CAP = 86400         # capped at 24h, reached from the 8th consecutive failure
# The exponent is clamped only to keep the arithmetic bounded. It must clamp ABOVE the
# cap (900 * 2**7 = 115200 > 86400) so the cap is what binds: clamped at 6 the backoff
# plateaued at 900 * 2**6 = 16h and the documented 24h was unreachable (review R-81).
_SCAN_RETRY_MAX_EXP = 7


class AccountRegistry:
    """Registry for accounts, scan jobs, and connection health, over a
    `cnapp_backend` Backend (sqlite by default, Postgres via ``postgresql://``).
    The backend owns the connection + the reentrant lock that serializes all
    access (FastAPI serves sync routes from a threadpool), so each multi-statement
    write is wrapped in ``self._be.transaction()`` to stay atomic."""

    def __init__(self, backend):
        self._be = backend
        self._c = backend.raw          # compat alias (tests use r._c.execute(sqlite_master))

    # ── lifecycle ─────────────────────────────────────────────────────────────
    @classmethod
    def open(cls, url: str = ":memory:") -> "AccountRegistry":
        """Open (creating + migrating if needed) the registry DB. Shares the schema
        + migration with StateStore via `cnapp_backend.backend_for`. A
        ``postgresql://`` URL selects the live Postgres backend; if the driver is
        absent or the server unreachable it raises `StateBackendUnavailable`."""
        from store import cnapp_backend
        # check_same_thread=False: the sqlite connection is touched from the FastAPI
        # threadpool; the backend lock serializes every access. The SQLite>=3.24
        # (ON CONFLICT) guard + the postgres driver/reachability check both live in
        # backend_for, so a bad backend fails loudly + pre-flight here.
        return cls(cnapp_backend.backend_for(url, check_same_thread=False))

    def close(self) -> None:
        self._be.close()

    # ── connection helpers (delegate to the lock-owning backend) ──────────────
    def _write(self, sql: str, params=()) -> None:
        self._be.execute(sql, params)

    def _one(self, sql: str, params=()):
        return self._be.query_one(sql, params)

    def _all(self, sql: str, params=()):
        return self._be.query_all(sql, params)

    # ── accounts ──────────────────────────────────────────────────────────────
    def upsert_account(self, account_id: str, *, now_epoch: int, alias: Optional[str] = None,
                       org_id: Optional[str] = None, onboarding_method: Optional[str] = None,
                       role_arn: Optional[str] = None, external_id_ref: Optional[str] = None,
                       enabled_regions: Optional[List[str]] = None,
                       scan_schedule: Optional[str] = None) -> None:
        """Insert or refresh an account.

        On conflict, ONLY the config columns the caller actually supplied are
        updated (plus ``updated_at``); every unmentioned column — including the
        lifecycle set (onboarding_status, health, first_seen_at, last_scan_at) AND
        untouched config (e.g. enabled_regions when you only change the alias) — is
        preserved. A first insert fills sensible defaults for anything omitted."""
        provided: Dict[str, object] = {}
        if alias is not None:
            provided["alias"] = alias
        if org_id is not None:
            provided["org_id"] = org_id
        if onboarding_method is not None:
            provided["onboarding_method"] = onboarding_method
        if role_arn is not None:
            provided["role_arn"] = role_arn
        if external_id_ref is not None:
            provided["external_id_ref"] = external_id_ref
        if enabled_regions is not None:
            provided["enabled_regions"] = json.dumps(list(enabled_regions))
        if scan_schedule is not None:
            provided["scan_schedule"] = scan_schedule

        insert = {
            "account_id": account_id,
            "alias": provided.get("alias", ""),
            "org_id": provided.get("org_id"),
            "onboarding_method": provided.get("onboarding_method", "manual"),
            "onboarding_status": "pending",
            "role_arn": provided.get("role_arn", ""),
            "external_id_ref": provided.get("external_id_ref"),
            "enabled_regions": provided.get("enabled_regions", "[]"),
            "scan_schedule": provided.get("scan_schedule"),
            "health": "unknown", "health_detail": None, "last_scan_at": None,
            "first_seen_at": int(now_epoch), "updated_at": int(now_epoch),
        }
        update_cols = list(provided.keys()) + ["updated_at"]
        self._be.upsert("accounts", ACCT_COLS, ["account_id"], update_cols,
                        [insert[c] for c in ACCT_COLS])

    def get_account(self, account_id: str) -> Optional[Dict]:
        return _account_row(self._one("SELECT * FROM accounts WHERE account_id=?",
                                      (account_id,)))

    def bind_account(self, account_id: str, workspace_id: str, now_epoch: int) -> None:
        """Bind an account to a workspace (workspace_accounts; account_id PK => exactly
        one workspace per account). A re-bind to a DIFFERENT workspace is refused — an
        account must never be silently moved across tenants (the isolation invariant);
        re-binding to the SAME workspace is an idempotent no-op. Callers wrap this in the
        same txn as upsert_account so onboarding is atomic."""
        existing = self._one("SELECT workspace_id FROM workspace_accounts WHERE account_id=?",
                             (account_id,))
        if existing:
            cur = dict(existing)["workspace_id"]
            if cur != workspace_id:
                # Never name the other workspace: the caller is, by definition, not in it.
                raise ValueError(f"account {account_id} is already bound to another "
                                 f"workspace")
            return
        self._write("INSERT INTO workspace_accounts(account_id, workspace_id, created_at) "
                    "VALUES(?,?,?)", (account_id, workspace_id, int(now_epoch)))

    def list_accounts(self, *, onboarding_status: Optional[str] = None,
                      health: Optional[str] = None,
                      workspace_id: Optional[str] = None) -> List[Dict]:
        sql = "SELECT * FROM accounts a"
        clauses, params = [], []
        if onboarding_status:
            clauses.append("a.onboarding_status=?"); params.append(onboarding_status)
        if health:
            clauses.append("a.health=?"); params.append(health)
        if workspace_id is not None:        # tenant filter (None => global, unit-test compatible)
            clauses.append("EXISTS (SELECT 1 FROM workspace_accounts wa "
                           "WHERE wa.account_id=a.account_id AND wa.workspace_id=?)")
            params.append(workspace_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY a.account_id"
        return [_account_row(r) for r in self._all(sql, params)]

    def set_onboarding_status(self, account_id: str, status: str, now_epoch: int) -> None:
        if status not in _ONBOARDING_STATUSES:
            raise ValueError(f"invalid onboarding_status {status!r}")
        self._write("UPDATE accounts SET onboarding_status=?, updated_at=? WHERE account_id=?",
                    (status, int(now_epoch), account_id))

    def set_health(self, account_id: str, health: str, health_detail: Optional[str],
                   now_epoch: int) -> None:
        if health not in _ACCOUNT_HEALTHS:
            raise ValueError(f"invalid account health {health!r}")
        self._write("UPDATE accounts SET health=?, health_detail=?, updated_at=? "
                    "WHERE account_id=?", (health, health_detail, int(now_epoch), account_id))

    # ── connection health (validation cadence) ────────────────────────────────
    def record_health(self, account: str, role_arn: str, result, now_epoch: int, *,
                      region: str = "us-east-1", org_mode: bool = False) -> Dict:
        """Persist a ValidationResult into connection_health, computing the
        consecutive-failure backoff, denormalize health onto the accounts row, and
        publish the authoritative next-due back onto the result so the API response
        and the scheduler agree. The whole read-modify-write is atomic (locked)."""
        health = result.health
        ts = make_scan_ts(now_epoch)
        err_code = next((c.error_code for c in result.checks
                         if c.status == "fail" and c.error_code), None)
        # The consecutive_failures increment is a read-modify-write; a pooled transaction()
        # alone gives per-row atomicity but not mutual exclusion, so two concurrent
        # UNAUTHORIZED validations on two connections would each read N and write N+1 (lost
        # update). serialized() orders the threads of this process, and lock_key orders the
        # PROCESSES sharing the database (the hub and the scan worker both validate): on
        # Postgres it is an advisory lock on this connection's key, held to the end of the
        # transaction (review PG-5). On sqlite both are no-ops. record_health is infrequent
        # (validation cadence), so serializing it does not touch the scan/findings path.
        with self._be.serialized(), self._be.transaction():   # atomic read-modify-write
            self._be.lock_key("connection-health:%s|%s" % (account, role_arn))
            prev = self._be.query_one("SELECT consecutive_failures FROM connection_health "
                                      "WHERE account=? AND role_arn=?", (account, role_arn))
            prev_cf = int(prev["consecutive_failures"]) if prev else 0
            if health == ConnectionHealth.HEALTHY:
                cf = 0
            elif health == ConnectionHealth.UNAUTHORIZED:
                cf = prev_cf + 1
            else:                               # validating / degraded — hold prior count
                cf = prev_cf
            next_due = int(now_epoch) + cadence(health, cf)
            vals = [account, role_arn, region, 1 if org_mode else 0, health.value,
                    result.observed_account_id, err_code, result.summary, cf,
                    ts.epoch, ts.iso, next_due]
            self._be.upsert("connection_health", CONN_COLS, ["account", "role_arn"],
                            CONN_UPDATE, vals)
            # denormalize onto the accounts row (best-effort; UPDATE no-ops if absent)
            self._be.execute("UPDATE accounts SET health=?, health_detail=?, updated_at=? "
                             "WHERE account_id=?", (health.value, result.summary, ts.epoch, account))
        # the persisted schedule is authoritative — align the returned result to it
        try:
            result.next_revalidation_epoch = next_due
        except Exception:
            pass
        return {k: v for k, v in zip(CONN_COLS, vals)}

    def health_due(self, now_epoch: int, *,
                   onboarding_status: Optional[str] = None) -> List[Dict]:
        """Every connection due for re-validation (next_due_epoch <= now), soonest
        first, optionally only those of accounts in one onboarding status.
        ``cnapp_worker.revalidate_denied`` reads the denied ones on every tick, so a
        denied account is retried on the ``cadence`` backoff instead of never (R-54)."""
        if onboarding_status is None:
            return [dict(r) for r in self._all(
                "SELECT * FROM connection_health WHERE next_due_epoch<=? "
                "ORDER BY next_due_epoch", (int(now_epoch),))]
        return [dict(r) for r in self._all(
            "SELECT ch.* FROM connection_health ch JOIN accounts a "
            "ON a.account_id=ch.account AND a.onboarding_status=? "
            "WHERE ch.next_due_epoch<=? ORDER BY ch.next_due_epoch, ch.account",
            (onboarding_status, int(now_epoch)))]

    def denied_without_health(self) -> List[str]:
        """Denied accounts that have no connection_health row, and so no re-validation
        date. Before v33 the worker denied without writing one, so an account denied by
        an earlier hub-side fault is retried once from here and is on the backoff after."""
        return [r["account_id"] for r in self._all(
            "SELECT a.account_id FROM accounts a WHERE a.onboarding_status='denied' "
            "AND NOT EXISTS (SELECT 1 FROM connection_health ch "
            "WHERE ch.account=a.account_id) ORDER BY a.account_id")]

    # ── the hub's own side of a connection (v33, review R-54) ─────────────────
    def record_hub_health(self, component: str, *, ok: bool, detail: Optional[str],
                          now_epoch: int) -> Dict:
        """Record whether a hub-side component works. A failure keeps the time it began
        and counts consecutive failing observations; a success clears both."""
        with self._be.serialized(), self._be.transaction():
            # Across processes too, as record_health (review PG-5).
            self._be.lock_key("hub-health:%s" % component)
            prev = self._be.query_one("SELECT * FROM hub_health WHERE component=?",
                                      (component,))
            prev = dict(prev) if prev else {}
            if ok:
                row = [component, "ok", detail, None, 0, int(now_epoch)]
            else:
                failing = prev.get("status") == "failing"
                row = [component, "failing", detail,
                       prev.get("failing_since") if failing else int(now_epoch),
                       (int(prev.get("consecutive_failures") or 0) if failing else 0) + 1,
                       int(now_epoch)]
            cols = ["component", "status", "detail", "failing_since",
                    "consecutive_failures", "updated_epoch"]
            self._be.upsert("hub_health", cols, ["component"], cols[1:], row)
        return dict(zip(cols, row))

    def hub_health(self, component: Optional[str] = None) -> List[Dict]:
        """The recorded hub-side health, one row per component."""
        if component is not None:
            return [dict(r) for r in self._all(
                "SELECT * FROM hub_health WHERE component=?", (component,))]
        return [dict(r) for r in self._all("SELECT * FROM hub_health ORDER BY component")]

    def scans_due(self, now_epoch: int, *, workspace_id: Optional[str] = None) -> List[Dict]:
        """Active, healthily-connected accounts with a scan cadence whose interval has
        elapsed since ``last_scan_at`` — and which have NO queued/running job. The SQL
        NOT EXISTS only filters; it is a read, so two schedulers can both pass it. The
        no-double-enqueue guard is the v32 partial unique index that ``enqueue_scan_job``
        yields to (review R-31). next-due is DERIVED from
        ``last_scan_at + interval`` (a pure function of a static interval), so no
        ``next_scan_due`` column / ALTER on the hot accounts table is needed. A
        never-scanned scheduled account is due now."""
        ws_clause = ("  AND EXISTS (SELECT 1 FROM workspace_accounts wa "
                     "WHERE wa.account_id=a.account_id AND wa.workspace_id=?) "
                     if workspace_id is not None else "")
        rows = self._all(
            "SELECT * FROM accounts a "
            "WHERE a.onboarding_status='active' AND a.health!='unauthorized' "
            "  AND a.scan_schedule IS NOT NULL AND a.scan_schedule NOT IN ('','off') "
            "  AND NOT EXISTS (SELECT 1 FROM scan_jobs j WHERE j.account_id=a.account_id "
            "                  AND j.status IN ('queued','running')) "
            + ws_clause +
            "ORDER BY (a.last_scan_at IS NULL), a.last_scan_at, a.account_id",
            ([workspace_id] if workspace_id is not None else ()))
        out = []
        for r in rows:
            try:
                iv = scan_interval(r["scan_schedule"])
            except ValueError:
                continue                              # a malformed schedule never scans
            if iv is None:
                continue
            hold = self._error_backoff_until(r["account_id"])
            if hold is not None and hold > int(now_epoch):
                continue                              # recent failures — backing off
            last = r["last_scan_at"]
            if last is None or int(last) + iv <= int(now_epoch):
                out.append(_account_row(r))
        return out

    def _error_backoff_until(self, account_id: str) -> Optional[int]:
        """If the account's most recent terminal scan FAILED, the epoch until which to
        hold off re-scanning (exponential backoff over consecutive trailing failures).
        None when the last terminal scan succeeded / there are none — no backoff."""
        jobs = self._all(
            "SELECT status, finished_at FROM scan_jobs WHERE account_id=? "
            "AND status IN ('done','error') "
            "ORDER BY (finished_at IS NULL), finished_at DESC, job_id DESC LIMIT 20",
            (account_id,))
        if not jobs or jobs[0]["status"] != "error" or jobs[0]["finished_at"] is None:
            return None
        n = 0
        for j in jobs:
            if j["status"] != "error":
                break
            n += 1
        backoff = min(_SCAN_RETRY_BASE * (2 ** min(n - 1, _SCAN_RETRY_MAX_EXP)),
                      _SCAN_RETRY_CAP)
        return int(jobs[0]["finished_at"]) + backoff

    # ── scan jobs ─────────────────────────────────────────────────────────────
    def record_scan_job(self, account_id: str, job_id: str, status: str, *,
                        now_epoch: int, started_at: Optional[int] = None,
                        finished_at: Optional[int] = None, findings_count: int = 0,
                        error: Optional[str] = None) -> bool:
        """Insert/advance a scan job (atomic with the account stamp), and say whether the
        write applied. On a SUCCESSFUL terminal status (done) the parent account's
        last_scan_at is stamped — last_scan_at means 'last successful scan', so a failing
        scan does NOT refresh it (an errored attempt is visible on the job row itself).

        EVERY TRANSITION IS GUARDED BY THE STATE IT LEAVES (review R-30). This used to be
        an unconditional upsert, so a worker whose job the reaper had already failed
        turned it back to ``done`` when it woke, and stamped ``last_scan_at`` from a scan
        the platform had called failed while another worker scanned the account again.

          * ``queued`` only creates a job: never over an existing job_id, and never while
            the account has a queued or running job (``enqueue_scan_job``, R-31).
          * ``running`` only advances a QUEUED job (or creates one in a single step).
          * ``done`` / ``error`` only finish a RUNNING job (or record one in a single step).

        A refused write returns False and changes nothing, last_scan_at included. There is
        no separate lease owner: a job enters ``running`` once, by the compare-and-set out
        of ``queued`` (``claim_next`` or here), and nothing returns a scan job to
        ``queued``, so its job_id while it is running IS the lease."""
        now = int(now_epoch)
        with self._be.transaction():
            if status in ("done", "error"):
                res = self._be.execute(
                    "UPDATE scan_jobs SET status=?, finished_at=?, findings_count=?, error=? "
                    "WHERE job_id=? AND status='running'",
                    (status, finished_at, int(findings_count or 0), error, job_id))
            elif status == "running":
                res = self._be.execute(
                    "UPDATE scan_jobs SET status='running', "
                    "started_at=COALESCE(?, started_at) WHERE job_id=? AND status='queued'",
                    (started_at, job_id))
            elif status == "queued":
                res = None
            else:
                raise ValueError(f"invalid scan job status {status!r}")
            if res is None or res.rowcount != 1:
                # Nothing to advance: record the job in one step only when it does not
                # exist. ON CONFLICT DO NOTHING (no target) also yields to the partial unique
                # index, so a second outstanding job for the account is never created.
                res = self._be.execute(
                    "INSERT INTO scan_jobs(%s) VALUES(%s) ON CONFLICT DO NOTHING"
                    % (", ".join(JOB_COLS), ", ".join("?" * len(JOB_COLS))),
                    (job_id, account_id, status, started_at, finished_at,
                     int(findings_count or 0), error))
                if res.rowcount != 1:
                    return False
            if status == "done":
                stamp = int(finished_at if finished_at is not None else now)
                self._be.execute("UPDATE accounts SET last_scan_at=?, updated_at=? "
                                 "WHERE account_id=?", (stamp, now, account_id))
        return True

    def enqueue_scan_job(self, account_id: str, job_id: str, *,
                         now_epoch: int) -> Tuple[str, bool]:
        """Queue a scan of ``account_id`` unless one is already queued or running, and
        return ``(job_id, created)``: the new job, or the outstanding one.

        THE GUARD IS THE DATABASE (review R-31). The scheduler's ``NOT EXISTS`` read, and
        ``trigger_scan``'s absence of any read, let two schedulers (every ``--interval``
        worker is one) or two API calls queue two jobs for one account, and the workers
        claimed and scanned both. A partial unique index on
        ``scan_jobs(account_id) WHERE status IN ('queued','running')`` (schema v32) now
        refuses the second, and this treats the refusal as "already queued"."""
        for _ in range(3):
            if self.record_scan_job(account_id, job_id, "queued", now_epoch=now_epoch):
                return job_id, True
            row = self._one("SELECT job_id FROM scan_jobs WHERE account_id=? AND status IN "
                            "('queued','running') ORDER BY job_id LIMIT 1", (account_id,))
            if row is not None:
                return dict(row)["job_id"], False
            if self.get_scan_job(job_id) is not None:
                raise ValueError(f"scan job id {job_id!r} is already used")
            # the outstanding job finished between the refused insert and the read: retry
        raise RuntimeError(f"could not queue a scan of {account_id}")

    def get_scan_job(self, job_id: str) -> Optional[Dict]:
        row = self._one("SELECT * FROM scan_jobs WHERE job_id=?", (job_id,))
        return dict(row) if row else None

    def claim_next_job(self, now_epoch: int) -> Optional[Dict]:
        """Atomically move one queued job to ``running`` and return it, or None when the
        queue is empty (F11 of docs/MULTICLOUD_ROADMAP.md). Jobs are taken in job_id
        order, the order the list-then-run drain used; scan_jobs carries no enqueue
        time, so this is not FIFO, and nothing relies on it being FIFO.

        THE RACE THIS CLOSES. The worker used to LIST the queued jobs and then run each
        one, marking it running as it started. Two workers — a second replica, or a
        cron tick that fires while the previous drain is still going — listed the same
        rows and both scanned the same account, twice the API calls against the
        customer and two results racing to be the latest.

        * Postgres: one ``UPDATE … WHERE job_id = (SELECT … FOR UPDATE SKIP LOCKED)``,
          so concurrent workers each take a DIFFERENT job and none waits on another's
          lock. This is how a hub scales its scanning: more worker processes.
        * SQLite: a compare-and-set on ``status`` inside one transaction; SQLite's single
          writer makes it atomic. SQLite is single-worker mode — it serialises writes, so
          a second worker would add contention, not throughput."""
        job_id = claim_next(self._be, "scan_jobs", now_epoch)
        return self.get_scan_job(job_id) if job_id else None

    def heartbeat(self, job_id: str, now_epoch: int) -> bool:
        """Renew a running job's lease (see LEASE_SECONDS)."""
        return heartbeat_job(self._be, "scan_jobs", job_id, now_epoch)

    def reap_stale_jobs(self, now_epoch: int, lease: int = None) -> List[str]:
        """Fail every running AWS scan job whose lease lapsed (see ``reap_stale``)."""
        return reap_stale(self._be, "scan_jobs", now_epoch,
                          LEASE_SECONDS if lease is None else lease)

    def list_scan_jobs(self, *, account_id: Optional[str] = None,
                       status: Optional[str] = None) -> List[Dict]:
        where, params = "", []
        clauses = []
        if account_id:
            clauses.append("account_id=?"); params.append(account_id)
        if status:
            clauses.append("status=?"); params.append(status)
        if clauses:
            where = " WHERE " + " AND ".join(clauses)
        base = "SELECT * FROM scan_jobs" + where
        try:
            rows = self._be.query_all(
                base + " ORDER BY started_at DESC NULLS LAST, job_id", params)
        except self._be.OperationalError:
            # older sqlite lacks NULLS LAST — emulate it while PRESERVING DESC
            # (a naive strip of 'DESC NULLS LAST' would invert to ascending).
            rows = self._be.query_all(
                base + " ORDER BY (started_at IS NULL), started_at DESC, job_id", params)
        return [dict(r) for r in rows]


# ── the job queue, shared by scan_jobs (AWS) and scope_jobs (every other cloud) ──
#: How often a worker renews the lease on the job it is running, and how long a lease
#: lasts without renewal. A scan that is merely slow keeps renewing, so its length does
#: not matter; only a dead or hung worker's lease lapses, after ten missed heartbeats.
HEARTBEAT_SECONDS = 60
LEASE_SECONDS = 600
_JOB_TABLES = ("scan_jobs", "scope_jobs")


def _job_table(table: str) -> str:
    if table not in _JOB_TABLES:
        raise ValueError(f"not a job table: {table!r}")
    return table


def claim_next(be, table: str, now_epoch: int) -> Optional[str]:
    """Atomically move one queued job in ``table`` to ``running``, stamping its start and
    its first heartbeat, and return its id (None when the queue is empty). Postgres: one
    ``FOR UPDATE SKIP LOCKED`` statement; SQLite: a compare-and-set on ``status``. See
    ``AccountRegistry.claim_next_job`` for the race this closes."""
    from store.aws_state_dialect import PostgresDialect
    t, now = _job_table(table), int(now_epoch)
    if isinstance(getattr(be, "dialect", None), PostgresDialect):
        with be.transaction():
            row = be.query_one(
                f"UPDATE {t} SET status='running', started_at=?, heartbeat_at=? "
                f"WHERE job_id = (SELECT job_id FROM {t} WHERE status='queued' "
                f"ORDER BY job_id LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING job_id",
                (now, now))
        return dict(row)["job_id"] if row else None
    while True:
        with be.transaction():
            row = be.query_one(
                f"SELECT job_id FROM {t} WHERE status='queued' ORDER BY job_id LIMIT 1")
            if row is None:
                return None
            job_id = dict(row)["job_id"]
            res = be.execute(
                f"UPDATE {t} SET status='running', started_at=?, heartbeat_at=? "
                f"WHERE job_id=? AND status='queued'", (now, now, job_id))
        if res.rowcount == 1:
            return job_id
        # another writer claimed it between the read and the CAS: take the next one


def heartbeat_job(be, table: str, job_id: str, now_epoch: int) -> bool:
    """Renew a running job's lease. False when the job is no longer running (it finished,
    or the reaper already failed it)."""
    res = be.execute(f"UPDATE {_job_table(table)} SET heartbeat_at=? "
                     f"WHERE job_id=? AND status='running'", (int(now_epoch), job_id))
    return res.rowcount == 1


def reap_stale(be, table: str, now_epoch: int, lease: int) -> List[str]:
    """Fail every running job in ``table`` whose lease lapsed, and return their ids.

    THE BUG THIS ENDS. A worker killed mid-scan (an OOM, a pod eviction) left its job
    ``running`` forever, and ``scans_due`` skips any account with a running job, so that
    account was never scanned again and nothing said so. A lapsed job is FAILED, not
    requeued: if its worker was only hung and wakes up, it must not race a fresh worker
    over the same scope. The scope becomes due again through the normal schedule.

    A job claimed before v28 has no heartbeat, so its start time stands in; one with
    neither (a pre-v28 ``running`` row) is reaped at once, which is what it needed."""
    t, now = _job_table(table), int(now_epoch)
    cutoff = now - int(lease)
    stale = [dict(r)["job_id"] for r in be.query_all(
        f"SELECT job_id FROM {t} WHERE status='running' "
        f"AND COALESCE(heartbeat_at, started_at, 0) < ?", (cutoff,))]
    reaped = []
    for job_id in stale:
        res = be.execute(
            f"UPDATE {t} SET status='error', finished_at=?, error=? WHERE job_id=? "
            f"AND status='running' AND COALESCE(heartbeat_at, started_at, 0) < ?",
            (now, f"the worker running this job stopped renewing its lease (none for over "
                  f"{int(lease)}s). The job was marked failed so that the scope can be "
                  f"scanned again",
             job_id, cutoff))
        if res.rowcount == 1:              # a heartbeat that landed in between wins
            reaped.append(job_id)
    return reaped


def _account_row(row) -> Optional[Dict]:
    """sqlite Row -> plain dict with enabled_regions parsed back to a list."""
    if row is None:
        return None
    d = dict(row)
    raw = d.get("enabled_regions")
    try:
        d["enabled_regions"] = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        d["enabled_regions"] = []
    return d
