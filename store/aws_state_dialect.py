#!/usr/bin/env python3
"""
aws_state_dialect.py — Postgres/SQLite dialect layer for the aws_state finding-
lifecycle store (CNAPP Phase 6). PURE (string -> string): the SQL is already
~95% ANSI-portable, so this module isolates the handful of sqlite-specific
constructs and renders the Postgres translation as a TESTED ARTIFACT without
requiring psycopg in CI. The live PostgresBackend + the StateStore refactor are
DEFERRED (Phase 7); only the DDL/upsert/dialect generators + URL parsing + the
migration skeleton ship here.

Keep epoch=BIGINT and iso=TEXT and flags=INTEGER 0/1 (NEVER timestamptz/BOOLEAN)
so ``dict(row)`` / JSON / MTTR output stays byte-identical across backends. The
waiver glob stays in Python (fnmatchcase) — a GLOB->regex translation risks a
false suppression (the worst class), so it is NEVER pushed into SQL.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional, Tuple

from store.aws_state import CONNECTOR_TYPES, connector_type_check


class StateBackendUnavailable(RuntimeError):
    """A requested state backend (e.g. postgresql://) cannot be served — the
    driver is missing or the DB is unreachable. The scanner catches this and runs
    stateless; a postgresql:// URL MUST NEVER silently fall back to a local
    sqlite file (that would split a shared team store)."""


# ── URL parsing ───────────────────────────────────────────────────────────────
def parse_state_url(url: str) -> Tuple[str, str]:
    """('postgres'|'sqlite', dsn). A bare path or sqlite:/// stays sqlite (today's
    behavior); postgresql:// | postgres:// selects the Postgres backend."""
    if not url:
        return ("sqlite", url)
    low = url.lower()
    if low.startswith("postgresql://") or low.startswith("postgres://"):
        return ("postgres", url)
    if low.startswith("sqlite:///"):
        return ("sqlite", url[len("sqlite:///"):])
    if low.startswith("sqlite://"):
        return ("sqlite", url[len("sqlite://"):])
    return ("sqlite", url)   # bare path or ':memory:'


# ── qmark ('?') -> pyformat ('%s') conversion (string-literal aware) ─────────
def qmark_to_pyformat(sql: str) -> str:
    """Convert sqlite '?' placeholders to psycopg '%s', doubling any literal '%'
    (psycopg treats '%' specially). Skips characters inside string literals."""
    out: List[str] = []
    in_str: Optional[str] = None
    for ch in sql:
        if in_str is not None:
            out.append("%%" if ch == "%" else ch)
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"'):
                in_str = ch
                out.append(ch)
            elif ch == "?":
                out.append("%s")
            elif ch == "%":
                out.append("%%")
            else:
                out.append(ch)
    return "".join(out)


# ── upsert builder ────────────────────────────────────────────────────────────
def build_upsert(table: str, cols: List[str], conflict_cols: List[str],
                 update_cols: Optional[List[str]], reset_cols: Optional[Dict[str, str]] = None,
                 returning: Optional[str] = None, ph: str = "%s") -> str:
    """Postgres ON CONFLICT upsert.

    * ``update_cols=None`` -> ``ON CONFLICT DO NOTHING`` (== sqlite INSERT OR IGNORE).
    * else ``ON CONFLICT(pk) DO UPDATE SET col=EXCLUDED.col`` (== INSERT OR REPLACE).

    ``reset_cols`` resets columns to a literal on conflict — CRITICAL for the
    ``scans`` row: sqlite INSERT OR REPLACE deletes+reinserts and thus resets the
    5 drift counters to their DEFAULT 0; a naive DO UPDATE would leave STALE
    counts, so those columns must be passed here as ``{col: '0'}``.
    """
    placeholders = ",".join([ph] * len(cols))
    sql = f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({placeholders})"
    # None OR an empty list -> DO NOTHING. (An empty update list must not render
    # "DO UPDATE SET " with nothing after SET, which is invalid SQL.)
    if not update_cols and not reset_cols:
        sql += f" ON CONFLICT ({', '.join(conflict_cols)}) DO NOTHING"
    else:
        sets = [f"{c}=EXCLUDED.{c}" for c in update_cols]
        for c, v in (reset_cols or {}).items():
            sets.append(f"{c}={v}")
        sql += (f" ON CONFLICT ({', '.join(conflict_cols)}) DO UPDATE SET "
                + ", ".join(sets))
    if returning:
        sql += f" RETURNING {returning}"
    return sql


# ── hybrid row (mimics sqlite3.Row: positional AND by-name AND dict()) ───────
class _Row:
    """Supports row[0], row['col'], row.get('col'), row.keys(), dict(row) — the
    single most load-bearing compatibility piece, since aws_state uses BOTH
    positional (COUNT(*).fetchone()[0]) and by-name access."""

    __slots__ = ("_cols", "_vals", "_map")

    def __init__(self, cols, vals):
        self._cols = list(cols)
        self._vals = list(vals)
        self._map = {c: i for i, c in enumerate(self._cols)}

    def __getitem__(self, k):
        if isinstance(k, int):
            return self._vals[k]
        return self._vals[self._map[k]]

    def get(self, k, d=None):
        i = self._map.get(k)
        return self._vals[i] if i is not None else d

    def keys(self):
        return list(self._cols)

    def __len__(self):
        return len(self._vals)

    def __iter__(self):
        return iter(self._vals)


def hybrid_row_factory(cur) -> Callable:
    """psycopg row_factory: build _Row from the cursor description."""
    cols = [c.name for c in (cur.description or [])]

    def make(values):
        return _Row(cols, values)
    return make


# ── DDL translation (Postgres) ────────────────────────────────────────────────
# Rendered per-dialect. Epoch=BIGINT (avoids the 2038 int32 problem), flags/counts
# INTEGER, posture_score DOUBLE PRECISION, AUTOINCREMENT -> GENERATED BY DEFAULT AS
# IDENTITY (BY DEFAULT so a migration can copy historical ids verbatim), PRAGMA
# user_version -> a schema_migrations table.
#: v60 (review 2026-11-22, A-6): the Postgres twin of aws_state.ONBOARDING_CLAIMS_DDL.
#: Only diff: the epoch columns are BIGINT. Named so the test can read it on its own.
ONBOARDING_CLAIMS_POSTGRES: List[str] = [
    """CREATE TABLE IF NOT EXISTS onboarding_claims(
       claim_id TEXT PRIMARY KEY,
       subject TEXT NOT NULL,
       provider TEXT NOT NULL,
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       status TEXT NOT NULL DEFAULT 'pending'
              CHECK(status IN ('pending','validated','refused','expired','released')),
       reason TEXT,
       expires_at BIGINT,
       material_json TEXT NOT NULL DEFAULT '{}',
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
       validated_at BIGINT)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ix_claim_validated ON onboarding_claims(subject)
       WHERE status = 'validated'""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ix_claim_live
       ON onboarding_claims(subject, workspace_id) WHERE status IN ('pending','validated')""",
    "CREATE INDEX IF NOT EXISTS ix_claim_ws ON onboarding_claims(workspace_id)",
    "CREATE INDEX IF NOT EXISTS ix_claim_subject ON onboarding_claims(subject)",
]

POSTGRES_DDL: List[str] = [
    """CREATE TABLE IF NOT EXISTS schema_migrations(
       version INTEGER PRIMARY KEY, applied_epoch BIGINT)""",
    """CREATE TABLE IF NOT EXISTS findings(
       account TEXT NOT NULL, finding_key TEXT NOT NULL, key_version INTEGER NOT NULL DEFAULT 1,
       region TEXT NOT NULL DEFAULT 'global', check_id TEXT NOT NULL, section TEXT,
       resource TEXT NOT NULL, message TEXT, severity TEXT NOT NULL, result_status TEXT NOT NULL,
       status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved')),
       first_seen_scan TEXT, first_seen_epoch BIGINT NOT NULL, first_seen_iso TEXT NOT NULL,
       last_seen_scan TEXT, last_seen_epoch BIGINT NOT NULL, last_seen_iso TEXT NOT NULL,
       resolved_epoch BIGINT, times_seen INTEGER NOT NULL DEFAULT 1,
       reopen_count INTEGER NOT NULL DEFAULT 0, last_scan_id TEXT NOT NULL, fingerprint TEXT,
       PRIMARY KEY(account, finding_key))""",
    "CREATE INDEX IF NOT EXISTS ix_find_status ON findings(account,status)",
    "CREATE INDEX IF NOT EXISTS ix_find_scope ON findings(account,region,check_id)",
    """CREATE TABLE IF NOT EXISTS finding_events(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, account TEXT NOT NULL,
       finding_key TEXT NOT NULL, scan_id TEXT NOT NULL, ts_epoch BIGINT NOT NULL,
       from_status TEXT, to_status TEXT NOT NULL, severity TEXT, note TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_evt_key ON finding_events(account,finding_key,ts_epoch)",
    """CREATE TABLE IF NOT EXISTS waivers(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       match_type TEXT NOT NULL CHECK(match_type IN ('exact','glob')),
       finding_key TEXT, account TEXT NOT NULL DEFAULT '*', region TEXT NOT NULL DEFAULT '*',
       check_glob TEXT, resource_glob TEXT, approver TEXT NOT NULL, reason TEXT NOT NULL,
       created_epoch BIGINT NOT NULL, expires_epoch BIGINT, revoked INTEGER NOT NULL DEFAULT 0)""",
    "CREATE INDEX IF NOT EXISTS ix_waiver_live ON waivers(revoked,expires_epoch)",
    """CREATE TABLE IF NOT EXISTS scans(
       scan_id TEXT PRIMARY KEY, account TEXT NOT NULL, region TEXT, ts_epoch BIGINT NOT NULL,
       ts_iso TEXT NOT NULL, posture_score DOUBLE PRECISION NOT NULL, grade TEXT,
       crit INTEGER DEFAULT 0, high INTEGER DEFAULT 0, med INTEGER DEFAULT 0,
       low INTEGER DEFAULT 0, info INTEGER DEFAULT 0, total_open INTEGER DEFAULT 0,
       new_count INTEGER DEFAULT 0, resolved_count INTEGER DEFAULT 0,
       reopened_count INTEGER DEFAULT 0, suppressed_count INTEGER DEFAULT 0, scanner_version TEXT)""",
    """CREATE TABLE IF NOT EXISTS scan_coverage(
       scan_id TEXT NOT NULL, account TEXT NOT NULL, region TEXT NOT NULL, check_id TEXT NOT NULL,
       PRIMARY KEY(scan_id,account,region,check_id))""",
    # sqlite twin in aws_state._DDL. Only diff: created_at/updated_at are BIGINT.
    """CREATE TABLE IF NOT EXISTS applications(
       app_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       name TEXT NOT NULL,
       owner TEXT NOT NULL DEFAULT '',
       portfolio TEXT NOT NULL DEFAULT '',
       criticality TEXT NOT NULL DEFAULT 'unclassified'
         CHECK(criticality IN ('crown-jewel','high','standard','unclassified')),
       accounts_json TEXT NOT NULL DEFAULT '[]',
       tag_selectors_json TEXT NOT NULL DEFAULT '[]',
       resource_arns_json TEXT NOT NULL DEFAULT '[]',
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ix_app_ws_name ON applications(workspace_id, name)""",
    """CREATE INDEX IF NOT EXISTS ix_app_ws ON applications(workspace_id)""",
    # sqlite twin in aws_state._DDL. Only diff: created_at/updated_at are BIGINT.
    """CREATE TABLE IF NOT EXISTS custom_controls(
       control_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       name TEXT NOT NULL,
       description TEXT NOT NULL DEFAULT '',
       section TEXT NOT NULL DEFAULT '',
       severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
       query_json TEXT NOT NULL,
       compliance_json TEXT NOT NULL DEFAULT '{}',
       remediation_cmd TEXT NOT NULL DEFAULT '',
       enabled INTEGER NOT NULL DEFAULT 1,
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ix_cc_ws_name ON custom_controls(workspace_id, name)""",
    """CREATE INDEX IF NOT EXISTS ix_cc_ws ON custom_controls(workspace_id)""",
    # v25: user-authored custom compliance frameworks (per-workspace). sqlite twin in
    # aws_state._DDL. Evaluated at read-time; never enters COMPLIANCE_MAP / crosswalk.
    """CREATE TABLE IF NOT EXISTS custom_frameworks(
       framework_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       name TEXT NOT NULL,
       description TEXT NOT NULL DEFAULT '',
       version TEXT NOT NULL DEFAULT '',
       controls_json TEXT NOT NULL DEFAULT '[]',
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ix_cf_ws_name ON custom_frameworks(workspace_id, name)""",
    """CREATE INDEX IF NOT EXISTS ix_cf_ws ON custom_frameworks(workspace_id)""",
    # v26: user-authored SIEM correlation rules (per-workspace). sqlite twin in aws_state._DDL.
    # Evaluated at read-time over cdr_detections; never touches the frozen attack-path enumerator.
    """CREATE TABLE IF NOT EXISTS correlation_rules(
       rule_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       name TEXT NOT NULL,
       description TEXT NOT NULL DEFAULT '',
       severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
       window_seconds INTEGER NOT NULL DEFAULT 3600,
       group_by TEXT NOT NULL DEFAULT 'node_key',
       min_count INTEGER NOT NULL DEFAULT 2,
       min_distinct_sources INTEGER NOT NULL DEFAULT 1,
       match_json TEXT NOT NULL DEFAULT '{}',
       enabled INTEGER NOT NULL DEFAULT 1,
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ix_corr_ws_name ON correlation_rules(workspace_id, name)""",
    """CREATE INDEX IF NOT EXISTS ix_corr_ws ON correlation_rules(workspace_id)""",
    # sqlite twin in aws_state._DDL. Only diff: the *_epoch columns are BIGINT.
    """CREATE TABLE IF NOT EXISTS mcp_surface(
       account TEXT NOT NULL, gateway_arn TEXT NOT NULL, gateway_name TEXT,
       fingerprint TEXT NOT NULL, federated_endpoints TEXT NOT NULL DEFAULT '[]',
       target_count INTEGER NOT NULL DEFAULT 0,
       first_seen_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL,
       last_changed_epoch BIGINT, change_count INTEGER NOT NULL DEFAULT 0,
       last_scan_id TEXT,
       PRIMARY KEY(account,gateway_arn))""",
    """CREATE INDEX IF NOT EXISTS ix_mcp_acct ON mcp_surface(account)""",
    """CREATE TABLE IF NOT EXISTS principal_usage(
       account TEXT NOT NULL, arn TEXT NOT NULL, source TEXT, last_used_epoch BIGINT,
       last_used_iso TEXT, dormant INTEGER, granted_services INTEGER, used_services INTEGER,
       unused_services_json TEXT, unused_actions_json TEXT, window_days INTEGER,
       collected_epoch BIGINT, slad_job_status TEXT, error_json TEXT,
       PRIMARY KEY(account,arn))""",
    # ── onboarding plane (Phase 8) — sqlite twins in aws_state._DDL. Only diff:
    # the *_at / *_epoch columns are BIGINT here (INTEGER on sqlite). ────────────
    """CREATE TABLE IF NOT EXISTS accounts(
       account_id TEXT PRIMARY KEY CHECK(length(account_id)=12),
       alias TEXT NOT NULL DEFAULT '', org_id TEXT,
       onboarding_method TEXT NOT NULL DEFAULT 'manual' CHECK(onboarding_method IN ('single','org','manual')),
       onboarding_status TEXT NOT NULL DEFAULT 'pending' CHECK(onboarding_status IN ('pending','active','denied','disabled')),
       role_arn TEXT NOT NULL DEFAULT '', external_id_ref TEXT,
       enabled_regions TEXT NOT NULL DEFAULT '[]', scan_schedule TEXT,
       health TEXT NOT NULL DEFAULT 'unknown' CHECK(health IN ('unknown','validating','healthy','degraded','unauthorized')),
       health_detail TEXT,
       last_scan_at BIGINT, first_seen_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_acct_org ON accounts(org_id)",
    "CREATE INDEX IF NOT EXISTS ix_acct_health ON accounts(health)",
    """CREATE TABLE IF NOT EXISTS scan_jobs(
       job_id TEXT PRIMARY KEY,
       account_id TEXT NOT NULL REFERENCES accounts(account_id),
       status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','error')),
       started_at BIGINT, finished_at BIGINT, findings_count INTEGER NOT NULL DEFAULT 0, error TEXT,
       heartbeat_at BIGINT)""",
    "CREATE INDEX IF NOT EXISTS ix_job_acct ON scan_jobs(account_id, started_at)",
    "CREATE INDEX IF NOT EXISTS ix_job_status ON scan_jobs(status)",
    """CREATE TABLE IF NOT EXISTS connection_health(
       account TEXT NOT NULL, role_arn TEXT NOT NULL, region TEXT NOT NULL DEFAULT 'us-east-1',
       org_mode INTEGER NOT NULL DEFAULT 0,
       health TEXT NOT NULL CHECK(health IN ('validating','healthy','degraded','unauthorized')),
       observed_account TEXT, last_error_code TEXT, last_detail TEXT,
       consecutive_failures INTEGER NOT NULL DEFAULT 0,
       last_validated_epoch BIGINT NOT NULL, last_validated_iso TEXT NOT NULL, next_due_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, role_arn))""",
    "CREATE INDEX IF NOT EXISTS ix_conn_due ON connection_health(next_due_epoch)",
    # v33 (review R-54): the hub's own side of a connection. Twin of aws_state.HUB_HEALTH_DDL.
    """CREATE TABLE IF NOT EXISTS hub_health(
       component TEXT PRIMARY KEY,
       status TEXT NOT NULL CHECK(status IN ('ok','failing')),
       detail TEXT,
       failing_since BIGINT,
       consecutive_failures INTEGER NOT NULL DEFAULT 0,
       updated_epoch BIGINT NOT NULL)""",
    # ── connector framework (Phase-2 workflow plane) — sqlite twins in aws_state._DDL.
    # Only diff: *_at/*_epoch are BIGINT here and AUTOINCREMENT -> IDENTITY. ─────────
    """CREATE TABLE IF NOT EXISTS connectors(
       connector_id TEXT PRIMARY KEY,
       type TEXT NOT NULL """ + connector_type_check() + """,
       name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
       config_json TEXT NOT NULL DEFAULT '{}', secret_ref TEXT, created_by TEXT,
       last_test_at BIGINT, last_test_status TEXT, last_test_detail TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
       workspace_id TEXT)""",
    # v59: the per-workspace name index is created in POSTGRES_ALTERS
    # (CONNECTOR_NAME_UPGRADE), after workspace_id reaches an existing table.
    """CREATE TABLE IF NOT EXISTS connector_rules(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       connector_id TEXT NOT NULL REFERENCES connectors(connector_id) ON DELETE CASCADE,
       name TEXT, enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 100,
       min_severity TEXT NOT NULL DEFAULT 'HIGH' CHECK(min_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
       check_glob TEXT, section TEXT, account_glob TEXT NOT NULL DEFAULT '*',
       on_attack_path INTEGER, status_filter TEXT NOT NULL DEFAULT 'FAIL',
       dedup_window_sec INTEGER, options_json TEXT NOT NULL DEFAULT '{}',
       created_by TEXT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_rule_conn ON connector_rules(connector_id, enabled)",
    """CREATE TABLE IF NOT EXISTS notification_log(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
       dedup_key TEXT NOT NULL, rule_id BIGINT, account TEXT NOT NULL, check_id TEXT,
       finding_key TEXT,
       state TEXT NOT NULL DEFAULT 'open' CHECK(state IN ('open','resolved')),
       kind TEXT, fingerprint TEXT,
       first_notified_epoch BIGINT, last_notified_epoch BIGINT,
       notify_count INTEGER NOT NULL DEFAULT 0,
       status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sent','failed','skipped')),
       attempts INTEGER NOT NULL DEFAULT 0, http_status INTEGER, error TEXT, external_ref TEXT,
       created_at BIGINT NOT NULL, sent_at BIGINT)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_notify_dedup ON notification_log(connector_id, dedup_key)",
    "CREATE INDEX IF NOT EXISTS ix_notify_status ON notification_log(connector_id, status)",
    "CREATE INDEX IF NOT EXISTS ix_notify_acct ON notification_log(account)",
    "CREATE INDEX IF NOT EXISTS ix_notify_created ON notification_log(created_at)",
    # ── drift-digest delivery ledger — sqlite twin in aws_state._DDL ──────────────
    """CREATE TABLE IF NOT EXISTS digest_log(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
       digest_key TEXT NOT NULL, account TEXT NOT NULL, scan_id TEXT NOT NULL, window_id TEXT NOT NULL,
       new_count INTEGER NOT NULL DEFAULT 0, resolved_count INTEGER NOT NULL DEFAULT 0,
       reopened_count INTEGER NOT NULL DEFAULT 0, posture_delta DOUBLE PRECISION,
       material INTEGER NOT NULL DEFAULT 0,
       status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sent','failed','skipped')),
       attempts INTEGER NOT NULL DEFAULT 0, http_status INTEGER, error TEXT, external_ref TEXT,
       created_at BIGINT NOT NULL, sent_at BIGINT)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_digest_dedup ON digest_log(connector_id, digest_key)",
    "CREATE INDEX IF NOT EXISTS ix_digest_acct ON digest_log(account)",
    "CREATE INDEX IF NOT EXISTS ix_digest_created ON digest_log(created_at)",
    # v34 (AccuKnox parity P0.1): a ticket's state read back from the operator's tracker.
    # Twin of aws_state.TICKET_STATUS_DDL; an annotation only, never a resolution.
    """CREATE TABLE IF NOT EXISTS ticket_status(
       connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
       dedup_key TEXT NOT NULL,
       external_ref TEXT NOT NULL,
       account TEXT NOT NULL,
       check_id TEXT,
       state TEXT NOT NULL DEFAULT 'unknown'
         CHECK(state IN ('open','in_progress','resolved','closed','unknown')),
       raw_status TEXT,
       synced_at BIGINT NOT NULL,
       error TEXT,
       PRIMARY KEY(connector_id, dedup_key))""",
    "CREATE INDEX IF NOT EXISTS ix_ticket_acct ON ticket_status(account)",
    # v36 (AccuKnox parity P0.6): scheduled report delivery. Twin of
    # aws_state.REPORT_SCHEDULES_DDL.
    """CREATE TABLE IF NOT EXISTS report_schedules(
       schedule_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       name TEXT NOT NULL,
       template TEXT NOT NULL,
       fmt TEXT NOT NULL CHECK(fmt IN ('pdf','docx')),
       account_id TEXT,
       connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
       cadence TEXT NOT NULL CHECK(cadence IN ('daily','weekly','monthly')),
       enabled INTEGER NOT NULL DEFAULT 1,
       last_window TEXT,
       last_status TEXT CHECK(last_status IS NULL OR last_status IN ('sending','sent','failed','skipped')),
       last_detail TEXT,
       last_sent_at BIGINT,
       created_by TEXT,
       created_at BIGINT NOT NULL,
       updated_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_rsched_ws ON report_schedules(workspace_id)",
    # v37 (P0.11 follow-up): pushed Kubernetes audit activity, reduced. Twins of
    # aws_state.K8S_AUDIT_DDL.
    """CREATE TABLE IF NOT EXISTS k8s_audit_activity(
       scope_uid TEXT NOT NULL,
       subject_kind TEXT NOT NULL CHECK(subject_kind IN ('sa','binding')),
       subject_key TEXT NOT NULL,
       last_seen BIGINT NOT NULL,
       PRIMARY KEY(scope_uid, subject_kind, subject_key))""",
    """CREATE TABLE IF NOT EXISTS k8s_audit_coverage(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       scope_uid TEXT NOT NULL,
       window_start BIGINT NOT NULL,
       window_end BIGINT NOT NULL,
       complete INTEGER NOT NULL DEFAULT 0,
       received_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_k8s_audit_cov ON k8s_audit_coverage(scope_uid, window_start)",
    # v41 (P7.4): the windows a firewall / proxy log feed covered. Twin of
    # aws_state.NETLOG_DDL.
    """CREATE TABLE IF NOT EXISTS netlog_coverage(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       scope_uid TEXT NOT NULL,
       format TEXT NOT NULL,
       feed TEXT NOT NULL,
       window_start BIGINT NOT NULL,
       window_end BIGINT NOT NULL,
       complete INTEGER NOT NULL DEFAULT 0,
       lines BIGINT NOT NULL DEFAULT 0,
       unread BIGINT NOT NULL DEFAULT 0,
       detections BIGINT NOT NULL DEFAULT 0,
       received_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_netlog_cov ON netlog_coverage(scope_uid, format, feed, window_end)",
    # v45 (P2.4): the in-cluster runner's reduced reports. Twin of aws_state.K8S_RUNNER_DDL.
    """CREATE TABLE IF NOT EXISTS k8s_runner_reports(
       scope_uid TEXT NOT NULL,
       kind TEXT NOT NULL CHECK(kind IN ('cluster','node','image')),
       subject TEXT NOT NULL,
       node_ip TEXT,
       window_start BIGINT NOT NULL,
       window_end BIGINT NOT NULL,
       interval_s BIGINT NOT NULL,
       complete INTEGER NOT NULL DEFAULT 0,
       facts_json TEXT NOT NULL,
       received_at BIGINT NOT NULL,
       PRIMARY KEY(scope_uid, kind, subject))""",
    # v47 (attack surface feature 4): surface history. Twin of aws_state.SURFACE_HISTORY_DDL.
    """CREATE TABLE IF NOT EXISTS surface_assets(
       scope_uid TEXT NOT NULL,
       asset_id TEXT NOT NULL,
       kind TEXT NOT NULL DEFAULT '',
       label TEXT NOT NULL DEFAULT '',
       first_seen BIGINT NOT NULL,
       last_seen BIGINT NOT NULL,
       ports TEXT NOT NULL DEFAULT '',
       sensitive TEXT NOT NULL DEFAULT '',
       state TEXT NOT NULL CHECK(state IN ('open','closed','not_seen')),
       changed_at BIGINT NOT NULL,
       baseline INTEGER NOT NULL DEFAULT 0,
       PRIMARY KEY(scope_uid, asset_id))""",
    """CREATE TABLE IF NOT EXISTS surface_events(
       scope_uid TEXT NOT NULL,
       scan_id TEXT NOT NULL,
       at BIGINT NOT NULL,
       event TEXT NOT NULL CHECK(event IN ('newly_internet_facing','newly_opened_sensitive_port',
                                           'no_longer_exposed','not_seen')),
       asset_id TEXT NOT NULL,
       label TEXT NOT NULL DEFAULT '',
       kind TEXT NOT NULL DEFAULT '',
       detail TEXT NOT NULL DEFAULT '',
       PRIMARY KEY(scope_uid, scan_id, event, asset_id))""",
    "CREATE INDEX IF NOT EXISTS ix_surface_events_at ON surface_events(scope_uid, at)",
    # v48 (attack surface feature 5): outside-in observations. Twin of aws_state.OUTSIDE_IN_DDL.
    """CREATE TABLE IF NOT EXISTS outside_observations(
       scope_uid TEXT NOT NULL,
       doc_id TEXT NOT NULL,
       tool TEXT NOT NULL,
       format TEXT NOT NULL CHECK(format IN ('nmap_xml','nuclei_jsonl','httpx_jsonl','csv')),
       host TEXT NOT NULL DEFAULT '',
       address TEXT NOT NULL DEFAULT '',
       port BIGINT NOT NULL DEFAULT 0,
       proto TEXT NOT NULL DEFAULT '',
       state TEXT NOT NULL CHECK(state IN ('open','closed','filtered','unknown')),
       service TEXT NOT NULL DEFAULT '',
       detail TEXT NOT NULL DEFAULT '',
       observed_at BIGINT,
       received_at BIGINT NOT NULL,
       PRIMARY KEY(scope_uid, doc_id, host, address, port, proto))""",
    "CREATE INDEX IF NOT EXISTS ix_outside_obs_scope ON outside_observations(scope_uid, received_at)",
    # v49 (attack surface feature 9): a CVE that joined KEV between scans, on an
    # internet-reachable resource. Twin of aws_state.KEV_EXPOSURE_DDL.
    """CREATE TABLE IF NOT EXISTS kev_exposure_events(
       scope_uid TEXT NOT NULL,
       refresh_id TEXT NOT NULL,
       at BIGINT NOT NULL,
       node_id TEXT NOT NULL,
       node_kind TEXT NOT NULL DEFAULT '',
       cves TEXT NOT NULL DEFAULT '',
       PRIMARY KEY(scope_uid, refresh_id, node_id))""",
    "CREATE INDEX IF NOT EXISTS ix_kev_exposure_at ON kev_exposure_events(scope_uid, at)",
    # v50 (attack surface feature 6): the public addresses each scope's scans held.
    # Twin of aws_state.HELD_ADDRESSES_DDL.
    """CREATE TABLE IF NOT EXISTS held_addresses(
       scope_uid TEXT NOT NULL,
       address TEXT NOT NULL,
       first_seen BIGINT NOT NULL,
       last_seen BIGINT NOT NULL,
       state TEXT NOT NULL DEFAULT 'held',
       changed_at BIGINT NOT NULL,
       PRIMARY KEY(scope_uid, address))""",
    "CREATE INDEX IF NOT EXISTS ix_held_addresses_state ON held_addresses(scope_uid, state)",
    # v51 (attack surface feature 8, second part): a workspace's trusted ranges.
    # Twin of aws_state.TRUSTED_RANGES_DDL.
    """CREATE TABLE IF NOT EXISTS trusted_ranges(
       range_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       cidr TEXT NOT NULL,
       label TEXT NOT NULL DEFAULT '',
       created_by TEXT NOT NULL DEFAULT '',
       created_at BIGINT NOT NULL,
       UNIQUE(workspace_id, cidr))""",
    # v52: a non-AWS scope's scan cadence. Twin of aws_state.SCOPE_SCHEDULES_DDL.
    """CREATE TABLE IF NOT EXISTS scope_schedules(
       scope_uid TEXT PRIMARY KEY,
       scan_schedule TEXT NOT NULL,
       updated_by TEXT NOT NULL DEFAULT '',
       updated_at BIGINT NOT NULL)""",
    # v55: which Overview panels a user shows. Twin of aws_state.OVERVIEW_LAYOUTS_DDL.
    """CREATE TABLE IF NOT EXISTS overview_layouts(
       subject TEXT NOT NULL,
       workspace_id TEXT NOT NULL,
       layout_json TEXT NOT NULL,
       updated_at BIGINT NOT NULL,
       PRIMARY KEY(subject, workspace_id))""",
    # v56: the latest imported DAST report per scope. Twin of aws_state.DAST_REPORTS_DDL.
    """CREATE TABLE IF NOT EXISTS dast_reports(
       scope_uid TEXT PRIMARY KEY,
       tool TEXT NOT NULL,
       generated TEXT NOT NULL DEFAULT '',
       imported_by TEXT NOT NULL DEFAULT '',
       imported_at BIGINT NOT NULL,
       findings_json TEXT NOT NULL)""",
    # v57: registries added in the console, and every registry's latest scan. Twins of
    # aws_state.REGISTRY_ADMIN_DDL.
    """CREATE TABLE IF NOT EXISTS registry_connections(
       connector_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       definition_json TEXT NOT NULL,
       secret_ref TEXT,
       description TEXT NOT NULL DEFAULT '',
       labels_json TEXT NOT NULL DEFAULT '[]',
       created_by TEXT NOT NULL DEFAULT '',
       created_at BIGINT NOT NULL,
       updated_by TEXT NOT NULL DEFAULT '',
       updated_at BIGINT NOT NULL)""",
    # v58 (D39): request counts from the runtime AI control. Twin of
    # aws_state.AIDR_TRAFFIC_DDL.
    """CREATE TABLE IF NOT EXISTS aidr_traffic(
       account TEXT NOT NULL,
       target TEXT NOT NULL DEFAULT '',
       window_start_epoch BIGINT NOT NULL,
       window_end_epoch BIGINT NOT NULL,
       requests BIGINT NOT NULL,
       blocked BIGINT NOT NULL DEFAULT 0,
       flagged BIGINT NOT NULL DEFAULT 0,
       received_at BIGINT NOT NULL,
       PRIMARY KEY(account, target, window_start_epoch, window_end_epoch))""",
    """CREATE TABLE IF NOT EXISTS registry_scans(
       connector_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       scanned_at BIGINT NOT NULL,
       status TEXT NOT NULL,
       scan_trigger TEXT NOT NULL DEFAULT 'manual',
       result_json TEXT NOT NULL)""",
    # v54: a connection's status and health changes. Twin of
    # aws_state.CONNECTION_EVENTS_DDL.
    """CREATE TABLE IF NOT EXISTS connection_events(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       connection_id TEXT NOT NULL,
       at BIGINT NOT NULL,
       status_from TEXT, status_to TEXT NOT NULL,
       health_from TEXT, health_to TEXT NOT NULL,
       detail TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_conn_events ON connection_events(connection_id, at)",
    # v53: an operator's labels on any scope. Twin of aws_state.SCOPE_TAGS_DDL.
    """CREATE TABLE IF NOT EXISTS scope_tags(
       scope_uid TEXT NOT NULL,
       tag TEXT NOT NULL,
       created_by TEXT NOT NULL DEFAULT '',
       created_at BIGINT NOT NULL,
       PRIMARY KEY(scope_uid, tag))""",
    # ── external-vuln ingest plane — sqlite twins in aws_state._DDL ───────────────
    """CREATE TABLE IF NOT EXISTS ingest_docs(
       doc_id TEXT PRIMARY KEY, account TEXT NOT NULL,
       source_format TEXT NOT NULL CHECK(source_format IN ('sarif','cyclonedx','spdx')),
       source_tool TEXT, target_resource TEXT, resolved_node TEXT,
       finding_count INTEGER NOT NULL DEFAULT 0,
       status TEXT NOT NULL DEFAULT 'ingested'
         CHECK(status IN ('ingested','unmapped','rejected')),
       error TEXT, ingested_epoch BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_ingdoc_acct ON ingest_docs(account, ingested_epoch)",
    """CREATE TABLE IF NOT EXISTS ingested_vulns(
       account TEXT NOT NULL, node_id TEXT NOT NULL, cve TEXT NOT NULL,
       node_kind TEXT, package TEXT, installed_version TEXT, fixed_version TEXT,
       severity TEXT, cvss_base DOUBLE PRECISION, epss DOUBLE PRECISION,
       kev INTEGER NOT NULL DEFAULT 0,
       exploit_available TEXT, sources_json TEXT NOT NULL DEFAULT '[]',
       suppressed INTEGER NOT NULL DEFAULT 0,
       reachable_from_internet INTEGER NOT NULL DEFAULT 0,
       on_attack_path INTEGER NOT NULL DEFAULT 0,
       reaches_crown INTEGER NOT NULL DEFAULT 0,
       terminal_kinds_json TEXT NOT NULL DEFAULT '[]',
       priority_score INTEGER NOT NULL DEFAULT 0, priority_band TEXT,
       driving_path TEXT, mapping_status TEXT NOT NULL DEFAULT 'resolved',
       first_ingested_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL, doc_id TEXT,
       PRIMARY KEY(account, node_id, cve))""",
    "CREATE INDEX IF NOT EXISTS ix_ingv_rank    ON ingested_vulns(account, priority_score)",
    "CREATE INDEX IF NOT EXISTS ix_ingv_kevpath ON ingested_vulns(account, kev, on_attack_path)",
    """CREATE TABLE IF NOT EXISTS sast_findings(
       account TEXT NOT NULL, node_id TEXT NOT NULL, weakness_id TEXT NOT NULL,
       node_kind TEXT, rule_id TEXT NOT NULL, rule_name TEXT, message TEXT,
       severity TEXT, cvss_base DOUBLE PRECISION, cwe TEXT, location TEXT, start_line INTEGER,
       source_tool TEXT NOT NULL, sources_json TEXT NOT NULL DEFAULT '[]',
       suppressed INTEGER NOT NULL DEFAULT 0,
       reachable_from_internet INTEGER NOT NULL DEFAULT 0,
       on_attack_path INTEGER NOT NULL DEFAULT 0,
       reaches_crown INTEGER NOT NULL DEFAULT 0,
       priority_score INTEGER NOT NULL DEFAULT 0, priority_band TEXT,
       mapping_status TEXT NOT NULL DEFAULT 'resolved',
       first_ingested_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL, doc_id TEXT,
       code_reachable INTEGER,
       status TEXT, vendor_json TEXT,
       PRIMARY KEY(account, node_id, weakness_id))""",
    "CREATE INDEX IF NOT EXISTS ix_sast_rank ON sast_findings(account, priority_score)",
    "CREATE INDEX IF NOT EXISTS ix_sast_cwe  ON sast_findings(account, cwe)",
    """CREATE TABLE IF NOT EXISTS cdr_detections(
       account TEXT NOT NULL, detection_id TEXT NOT NULL,
       source TEXT NOT NULL, type TEXT, title TEXT,
       node_id TEXT, node_kind TEXT, node_key TEXT,
       mapping_status TEXT NOT NULL DEFAULT 'resolved',
       severity DOUBLE PRECISION, band TEXT,
       on_attack_path INTEGER NOT NULL DEFAULT 0,
       reaches_crown INTEGER NOT NULL DEFAULT 0,
       hits_crown INTEGER NOT NULL DEFAULT 0,
       reachable_from_internet INTEGER NOT NULL DEFAULT 0,
       incident INTEGER NOT NULL DEFAULT 0,
       priority_score INTEGER NOT NULL DEFAULT 0, priority_band TEXT,
       driving_path TEXT, archived INTEGER NOT NULL DEFAULT 0,
       first_seen_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, detection_id))""",
    "CREATE INDEX IF NOT EXISTS ix_cdr_rank     ON cdr_detections(account, priority_score)",
    "CREATE INDEX IF NOT EXISTS ix_cdr_incident ON cdr_detections(account, incident)",
    # ── multi-tenancy plane (Phase-4 Slice-1) — BIGINT epoch twins ──────────────
    """CREATE TABLE IF NOT EXISTS workspaces(
       workspace_id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', slug TEXT,
       status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','archived')),
       plan TEXT, owned_sensor_enabled INTEGER NOT NULL DEFAULT 0,
       remediation_write_enabled INTEGER NOT NULL DEFAULT 0,
       admission_webhook_enabled INTEGER NOT NULL DEFAULT 0,
       deep_dspm_enabled INTEGER NOT NULL DEFAULT 0,
       aidr_ingest_enabled INTEGER NOT NULL DEFAULT 0,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_ws_slug ON workspaces(slug)",
    """CREATE TABLE IF NOT EXISTS workspace_members(
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       principal TEXT NOT NULL,
       role TEXT NOT NULL DEFAULT 'auditor'
       CHECK(role IN ('auditor','viewer','ingest','analyst','admin')),
       status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','invited','disabled')),
       added_by TEXT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
       PRIMARY KEY(workspace_id, principal))""",
    "CREATE INDEX IF NOT EXISTS ix_wsmem_principal ON workspace_members(principal)",
    """CREATE TABLE IF NOT EXISTS workspace_accounts(
       account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       created_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_wsacct_ws ON workspace_accounts(workspace_id)",
    # v60 (review 2026-11-22, A-6): onboarding claims. Twin of
    # aws_state.ONBOARDING_CLAIMS_DDL; here because `workspaces` is created just above.
    *ONBOARDING_CLAIMS_POSTGRES,
    # v9: connector→workspace binding (multi-tenancy)
    """CREATE TABLE IF NOT EXISTS connector_workspace(
       connector_id TEXT PRIMARY KEY REFERENCES connectors(connector_id) ON DELETE CASCADE,
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       created_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_connws_ws ON connector_workspace(workspace_id)",
    """CREATE TABLE IF NOT EXISTS platform_admins(
       principal TEXT PRIMARY KEY, created_at BIGINT NOT NULL)""",
    # v11: local authentication. Twin of the sqlite DDL — see aws_state.py for why the
    # session table holds a token FINGERPRINT rather than the token.
    """CREATE TABLE IF NOT EXISTS app_user(
       username TEXT PRIMARY KEY,
       password_hash TEXT NOT NULL,
       display_name TEXT NOT NULL DEFAULT '',
       status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
       must_change_password INTEGER NOT NULL DEFAULT 0,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
       last_login_at BIGINT)""",
    """CREATE TABLE IF NOT EXISTS app_session(
       fingerprint TEXT PRIMARY KEY,
       username TEXT NOT NULL,
       created_at BIGINT NOT NULL,
       expires_at BIGINT NOT NULL,
       last_seen_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_session_user ON app_session(username)",
    "CREATE INDEX IF NOT EXISTS ix_session_exp  ON app_session(expires_at)",
    # v12: TOTP second factor. Separate tables rather than columns on app_user — see
    # aws_state.py for why (IF NOT EXISTS adds tables, never columns).
    """CREATE TABLE IF NOT EXISTS app_totp(
       username TEXT PRIMARY KEY,
       secret TEXT NOT NULL,
       enabled INTEGER NOT NULL DEFAULT 0,
       last_counter BIGINT NOT NULL DEFAULT -1,
       enrolled_at BIGINT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS app_recovery_code(
       fingerprint TEXT PRIMARY KEY,
       username TEXT NOT NULL,
       used_at BIGINT,
       created_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_recovery_user ON app_recovery_code(username)",
    """CREATE TABLE IF NOT EXISTS usage_events(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       workspace_id TEXT NOT NULL, account_id TEXT,
       metric TEXT NOT NULL, event_key TEXT NOT NULL,
       quantity INTEGER NOT NULL DEFAULT 1,
       period TEXT NOT NULL, event_epoch BIGINT NOT NULL, event_iso TEXT NOT NULL,
       meta_json TEXT NOT NULL DEFAULT '{}')""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_usage_dedup  ON usage_events(workspace_id, metric, event_key)",
    "CREATE INDEX IF NOT EXISTS ix_usage_rollup ON usage_events(workspace_id, period, metric)",
    "CREATE INDEX IF NOT EXISTS ix_usage_epoch  ON usage_events(workspace_id, event_epoch)",

    # ── supply-chain ingest (Phase 4 Slice 4). BIGINT epoch twins of aws_state._DDL. ──
    """CREATE TABLE IF NOT EXISTS sbom_snapshots(
       snapshot_id TEXT PRIMARY KEY,
       account TEXT NOT NULL, node_id TEXT NOT NULL, subject_key TEXT NOT NULL,
       source_format TEXT NOT NULL, source_tool TEXT,
       component_count INTEGER NOT NULL DEFAULT 0, ingested_epoch BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_sbom_subject ON sbom_snapshots(account, subject_key, ingested_epoch)",
    """CREATE TABLE IF NOT EXISTS sbom_components(
       snapshot_id TEXT NOT NULL REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
       purl_identity TEXT NOT NULL,
       name TEXT, version TEXT, ecosystem TEXT, origin TEXT, purl TEXT,
       license_raw TEXT, license_spdx TEXT, license_category TEXT,
       PRIMARY KEY(snapshot_id, purl_identity))""",
    "CREATE INDEX IF NOT EXISTS ix_sbomc_lic ON sbom_components(snapshot_id, license_category)",
    """CREATE TABLE IF NOT EXISTS sbom_snapshot_cves(
       snapshot_id TEXT NOT NULL REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
       cve TEXT NOT NULL, purl_identity TEXT NOT NULL DEFAULT '*', fixed_version TEXT,
       PRIMARY KEY(snapshot_id, cve, purl_identity))""",
    # v46: twins of aws_state._DDL (no epoch column, so nothing to widen)
    """CREATE TABLE IF NOT EXISTS sbom_snapshot_meta(
       snapshot_id TEXT PRIMARY KEY REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
       meta_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS sbom_component_detail(
       snapshot_id TEXT NOT NULL REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
       purl_identity TEXT NOT NULL, detail_json TEXT NOT NULL,
       PRIMARY KEY(snapshot_id, purl_identity))""",
    """CREATE TABLE IF NOT EXISTS vex_statements(
       account TEXT NOT NULL, node_id TEXT NOT NULL, cve TEXT NOT NULL,
       purl_identity TEXT NOT NULL DEFAULT '*',
       status TEXT NOT NULL CHECK(status IN ('not_affected','affected','fixed','under_investigation')),
       justification TEXT, vex_format TEXT NOT NULL CHECK(vex_format IN ('openvex','csaf','cyclonedx')),
       doc_id TEXT NOT NULL, first_seen_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, node_id, cve, purl_identity))""",
    "CREATE INDEX IF NOT EXISTS ix_vex_lookup ON vex_statements(account, node_id, cve)",
    """CREATE TABLE IF NOT EXISTS edr_sensors(
       account TEXT NOT NULL, vendor TEXT NOT NULL, sensor_key TEXT NOT NULL,
       instance_id TEXT, resource_arn TEXT, ecs_task_arn TEXT,
       pod_name TEXT, pod_namespace TEXT, hostname TEXT,
       sensor_id TEXT, status TEXT, reported_last_seen TEXT,
       first_seen_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, vendor, sensor_key))""",
    "CREATE INDEX IF NOT EXISTS ix_edr_fresh ON edr_sensors(account, last_seen_epoch)",
    # v20: enrolled OWNED eBPF runtime sensors (opt-in SKU). BIGINT epoch twins.
    """CREATE TABLE IF NOT EXISTS owned_sensors(
       account TEXT NOT NULL, sensor_id TEXT NOT NULL, workspace_id TEXT,
       hostname TEXT, platform TEXT, version TEXT, status TEXT,
       node_key TEXT, token_fingerprint TEXT,
       enrolled_epoch BIGINT NOT NULL, first_seen_epoch BIGINT NOT NULL,
       last_seen_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, sensor_id))""",
    "CREATE INDEX IF NOT EXISTS ix_owned_sensor_fresh ON owned_sensors(account, last_seen_epoch)",
    # v21: remediation write-mode ledger (opt-in). BIGINT epoch twins.
    """CREATE TABLE IF NOT EXISTS remediations(
       account TEXT NOT NULL, remediation_id TEXT NOT NULL, workspace_id TEXT,
       check_id TEXT, resource TEXT, action_type TEXT, fix_key TEXT, severity TEXT,
       status TEXT NOT NULL DEFAULT 'proposed'
         CHECK(status IN ('proposed','approved','applied','failed','reverted','skipped')),
       plan_json TEXT, dry_run_json TEXT, result_json TEXT, revert_json TEXT,
       approver TEXT, justification TEXT,
       proposed_epoch BIGINT NOT NULL, approved_epoch BIGINT,
       applied_epoch BIGINT, reverted_epoch BIGINT,
       PRIMARY KEY(account, remediation_id))""",
    "CREATE INDEX IF NOT EXISTS ix_remed_status ON remediations(account, status)",
    # v22: K8s admission decision ledger (opt-in). AUTOINCREMENT -> IDENTITY, BIGINT epoch.
    """CREATE TABLE IF NOT EXISTS admission_decisions(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, workspace_id TEXT,
       cluster TEXT NOT NULL, namespace TEXT, kind TEXT, name TEXT, decision TEXT NOT NULL,
       policy_mode TEXT, reasons_json TEXT NOT NULL DEFAULT '[]', decided_epoch BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_admission_recent ON admission_decisions(cluster, decided_epoch)",
    # v32 (review R-29): the ledger is keyed by (workspace_id, cluster). Twin of the sqlite DDL.
    """CREATE INDEX IF NOT EXISTS ix_admission_ws_cluster
       ON admission_decisions(workspace_id, cluster, decided_epoch)""",
    # v23: deep-content DSPM classifications (opt-in). BIGINT epoch twins.
    """CREATE TABLE IF NOT EXISTS dspm_content(
       account TEXT NOT NULL, resource TEXT NOT NULL, workspace_id TEXT, node_id TEXT,
       sampled INTEGER NOT NULL DEFAULT 0, confidence TEXT,
       data_types_json TEXT NOT NULL DEFAULT '[]', hits_json TEXT NOT NULL DEFAULT '[]',
       first_seen_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, resource))""",
    "CREATE INDEX IF NOT EXISTS ix_dspm_content_fresh ON dspm_content(account, last_seen_epoch)",
    # v24: AI-runtime-detection verdict ledger (opt-in, content-blind). BIGINT epoch twins.
    """CREATE TABLE IF NOT EXISTS aidr_decisions(
       account TEXT NOT NULL, detection_id TEXT NOT NULL, workspace_id TEXT,
       detector TEXT, rule TEXT, verdict TEXT NOT NULL, severity TEXT, category TEXT,
       target TEXT, principal TEXT, reached_model INTEGER NOT NULL DEFAULT 0,
       control_held INTEGER NOT NULL DEFAULT 0, count INTEGER NOT NULL DEFAULT 1,
       first_seen TEXT, last_seen TEXT,
       first_seen_epoch BIGINT NOT NULL, last_seen_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, detection_id))""",
    "CREATE INDEX IF NOT EXISTS ix_aidr_fresh ON aidr_decisions(account, last_seen_epoch)",
    # v13: the latest scan payload per account. Twin of the sqlite DDL — see
    # aws_state.py for why this is one row per account rather than per scan.
    """CREATE TABLE IF NOT EXISTS scan_results(
       account_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL,
       scan_id TEXT, updated_at BIGINT NOT NULL)""",
    # v27: the multi-cloud scope model. sqlite twin (and the why) in aws_state._DDL.
    # LAST in the list on purpose: Postgres resolves a REFERENCES at CREATE time, so
    # these must follow `workspaces` (sqlite only checks at insert, and would not notice).
    # Only diff: the *_at epochs are BIGINT.
    """CREATE TABLE IF NOT EXISTS cloud_connections(
       connection_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       provider TEXT NOT NULL CHECK(provider IN ('azure','gcp','oracle','alibaba','kubernetes')),
       environment TEXT NOT NULL,
       root_scope_uid TEXT NOT NULL,
       display_name TEXT NOT NULL DEFAULT '',
       auth_method TEXT NOT NULL,
       credential_ref TEXT,
       trust_binding_json TEXT NOT NULL DEFAULT '{}',
       status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','denied','disabled')),
       health TEXT NOT NULL DEFAULT 'unknown'
              CHECK(health IN ('unknown','validating','healthy','degraded','unauthorized')),
       health_detail TEXT,
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ix_conn_root ON cloud_connections(root_scope_uid)""",
    """CREATE INDEX IF NOT EXISTS ix_conn_ws ON cloud_connections(workspace_id)""",
    """CREATE TABLE IF NOT EXISTS scopes(
       scope_uid TEXT PRIMARY KEY,
       provider TEXT NOT NULL CHECK(provider IN ('azure','gcp','oracle','alibaba','kubernetes')),
       kind TEXT NOT NULL,
       native_id TEXT NOT NULL,
       parent_uid TEXT REFERENCES scopes(scope_uid),
       connection_id TEXT NOT NULL REFERENCES cloud_connections(connection_id),
       display_name TEXT NOT NULL DEFAULT '',
       lifecycle TEXT NOT NULL DEFAULT 'in_scope'
                 CHECK(lifecycle IN ('discovered','in_scope','excluded','gone')),
       billable INTEGER NOT NULL DEFAULT 1,
       first_seen_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS ix_scope_conn ON scopes(connection_id)""",
    """CREATE INDEX IF NOT EXISTS ix_scope_parent ON scopes(parent_uid)""",
    """CREATE TABLE IF NOT EXISTS scope_closure(
       ancestor_uid TEXT NOT NULL REFERENCES scopes(scope_uid),
       descendant_uid TEXT NOT NULL REFERENCES scopes(scope_uid),
       depth INTEGER NOT NULL,
       PRIMARY KEY(ancestor_uid, descendant_uid))""",
    """CREATE INDEX IF NOT EXISTS ix_closure_desc ON scope_closure(descendant_uid)""",
    """CREATE TABLE IF NOT EXISTS workspace_scopes(
       scope_uid TEXT PRIMARY KEY REFERENCES scopes(scope_uid),
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       created_at BIGINT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS ix_wsscope_ws ON workspace_scopes(workspace_id)""",
    # v28: scan jobs for non-AWS scopes, after `scopes` (REFERENCES resolves at CREATE).
    """CREATE TABLE IF NOT EXISTS scope_jobs(
       job_id TEXT PRIMARY KEY,
       scope_uid TEXT NOT NULL REFERENCES scopes(scope_uid),
       status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','error')),
       requested_by TEXT,
       queued_at BIGINT NOT NULL, started_at BIGINT, finished_at BIGINT, heartbeat_at BIGINT,
       findings_count INTEGER NOT NULL DEFAULT 0, error TEXT)""",
    """CREATE INDEX IF NOT EXISTS ix_scope_job_scope ON scope_jobs(scope_uid, queued_at)""",
    """CREATE INDEX IF NOT EXISTS ix_scope_job_status ON scope_jobs(status)""",
    # v29: admin-consent requests (the state nonces), after `workspaces`.
    """CREATE TABLE IF NOT EXISTS consent_requests(
       state TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       provider TEXT NOT NULL CHECK(provider IN ('azure','gcp','oracle','alibaba','kubernetes')),
       environment TEXT NOT NULL,
       created_by TEXT,
       created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
       used_at BIGINT, connection_id TEXT)""",
    """CREATE INDEX IF NOT EXISTS ix_consent_ws ON consent_requests(workspace_id)""",
    # v30: graph rows and the materialised estate (hub/cnapp_estate.py).
    """CREATE TABLE IF NOT EXISTS graph_scopes(
       scope_uid TEXT PRIMARY KEY,
       version BIGINT NOT NULL, digest TEXT NOT NULL,
       node_count INTEGER NOT NULL, edge_count INTEGER NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS graph_nodes(
       scope_uid TEXT NOT NULL, node_id TEXT NOT NULL, kind TEXT NOT NULL,
       props_json TEXT NOT NULL DEFAULT '{}',
       PRIMARY KEY(scope_uid, node_id))""",
    """CREATE TABLE IF NOT EXISTS graph_edges(
       scope_uid TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL,
       props_json TEXT NOT NULL DEFAULT '{}',
       PRIMARY KEY(scope_uid, src, dst, kind))""",
    """CREATE TABLE IF NOT EXISTS estate_results(
       workspace_id TEXT PRIMARY KEY,
       fingerprint TEXT NOT NULL, computed_at BIGINT NOT NULL, payload_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS estate_jobs(
       workspace_id TEXT PRIMARY KEY,
       status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','error')),
       requested_seq BIGINT NOT NULL DEFAULT 1, claimed_seq BIGINT NOT NULL DEFAULT 0,
       requested_at BIGINT NOT NULL, started_at BIGINT, heartbeat_at BIGINT,
       finished_at BIGINT, error TEXT)""",
    """CREATE INDEX IF NOT EXISTS ix_estate_job_status ON estate_jobs(status)""",
    # v31: failed sign-ins (hub/cnapp_authn.py). Twin of the sqlite DDL.
    """CREATE TABLE IF NOT EXISTS app_auth_throttle(
       key TEXT PRIMARY KEY,
       failures BIGINT NOT NULL DEFAULT 0,
       window_start BIGINT NOT NULL,
       locked_until BIGINT NOT NULL DEFAULT 0,
       strikes BIGINT NOT NULL DEFAULT 0,
       updated_at BIGINT NOT NULL)""",
    # ── v35: single sign-on (hub/cnapp_sso.py, P0.3). Twin of aws_state.SSO_DDL — see
    # there for what each table holds and why. Kept as one block at the END, so every
    # REFERENCES (sso_idp, workspaces) names a table already created above it.
    """CREATE TABLE IF NOT EXISTS sso_idp(
       idp_id TEXT PRIMARY KEY,
       protocol TEXT NOT NULL DEFAULT 'oidc' CHECK(protocol IN ('oidc')),
       display_name TEXT NOT NULL DEFAULT '',
       issuer TEXT NOT NULL,
       client_id TEXT NOT NULL,
       client_secret_ref TEXT NOT NULL,
       token_auth_method TEXT NOT NULL DEFAULT 'client_secret_basic'
            CHECK(token_auth_method IN ('client_secret_basic','client_secret_post')),
       redirect_uri TEXT NOT NULL,
       scopes TEXT NOT NULL DEFAULT '',
       groups_claim TEXT NOT NULL DEFAULT 'groups',
       allowed_algs TEXT NOT NULL DEFAULT 'RS256',
       clock_skew_seconds INTEGER NOT NULL DEFAULT 120,
       enabled INTEGER NOT NULL DEFAULT 0,
       created_by TEXT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS sso_group_mapping(
       mapping_id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       idp_id TEXT NOT NULL REFERENCES sso_idp(idp_id),
       claim TEXT NOT NULL,
       value TEXT NOT NULL,
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       role TEXT NOT NULL CHECK(role IN ('auditor','ingest','analyst','admin')),
       created_by TEXT, created_at BIGINT NOT NULL,
       UNIQUE(idp_id, claim, value, workspace_id))""",
    "CREATE INDEX IF NOT EXISTS ix_sso_map_idp ON sso_group_mapping(idp_id)",
    """CREATE TABLE IF NOT EXISTS sso_identity(
       issuer TEXT NOT NULL,
       subject TEXT NOT NULL,
       idp_id TEXT NOT NULL,
       username TEXT NOT NULL UNIQUE,
       created_at BIGINT NOT NULL, last_login_at BIGINT,
       PRIMARY KEY(issuer, subject))""",
    "CREATE INDEX IF NOT EXISTS ix_sso_ident_idp ON sso_identity(idp_id)",
    """CREATE TABLE IF NOT EXISTS sso_login_state(
       state_fp TEXT PRIMARY KEY,
       idp_id TEXT NOT NULL,
       binding_fp TEXT NOT NULL,
       return_to TEXT NOT NULL DEFAULT '/',
       source TEXT,
       created_at BIGINT NOT NULL,
       expires_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_sso_state_exp ON sso_login_state(expires_at)",
    "CREATE INDEX IF NOT EXISTS ix_sso_state_src ON sso_login_state(source)",
    """CREATE TABLE IF NOT EXISTS sso_policy(
       policy_id INTEGER PRIMARY KEY CHECK(policy_id = 1),
       sso_required INTEGER NOT NULL DEFAULT 0,
       break_glass_json TEXT NOT NULL DEFAULT '[]',
       updated_by TEXT, updated_at BIGINT NOT NULL)""",
    # v38 (parity plan P0.5): the finding workflow. Twins of aws_state.WORKFLOW_DDL; only
    # diff: epochs are BIGINT and AUTOINCREMENT -> IDENTITY. No REFERENCES: every query is
    # scoped by workspace_id in hub/cnapp_workflow_store.py, and none of these tables is
    # read by the lifecycle, scoring, compliance or connector-ledger paths.
    """CREATE TABLE IF NOT EXISTS workflow_statuses(
       status_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       name TEXT NOT NULL,
       name_key TEXT NOT NULL,
       description TEXT NOT NULL DEFAULT '',
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ux_wfs_ws_name ON workflow_statuses(workspace_id, name_key)""",
    """CREATE TABLE IF NOT EXISTS workflow_rules(
       rule_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       name TEXT NOT NULL,
       name_key TEXT NOT NULL,
       description TEXT NOT NULL DEFAULT '',
       priority INTEGER NOT NULL DEFAULT 100,
       enabled INTEGER NOT NULL DEFAULT 1,
       stop_on_match INTEGER NOT NULL DEFAULT 0,
       match_json TEXT NOT NULL DEFAULT '{}',
       actions_json TEXT NOT NULL DEFAULT '[]',
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ux_wfr_ws_name ON workflow_rules(workspace_id, name_key)""",
    """CREATE TABLE IF NOT EXISTS finding_workflow(
       workspace_id TEXT NOT NULL,
       account TEXT NOT NULL,
       check_id TEXT NOT NULL,
       assignee TEXT,
       labels_json TEXT NOT NULL DEFAULT '[]',
       status_id TEXT,
       snoozed_until BIGINT,
       updated_by TEXT,
       updated_at BIGINT NOT NULL,
       PRIMARY KEY(workspace_id, account, check_id))""",
    """CREATE TABLE IF NOT EXISTS finding_workflow_events(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       account TEXT NOT NULL,
       check_id TEXT NOT NULL,
       field TEXT NOT NULL CHECK(field IN ('assignee','labels','status','snooze')),
       old_value TEXT,
       new_value TEXT,
       actor TEXT NOT NULL,
       source TEXT NOT NULL CHECK(source IN ('user','rule')),
       rule_id TEXT,
       scan_id TEXT,
       reason TEXT NOT NULL DEFAULT '',
       created_at BIGINT NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS ix_fwe_finding ON finding_workflow_events(workspace_id, account, check_id, id)""",
    """CREATE TABLE IF NOT EXISTS workflow_actions(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       rule_id TEXT NOT NULL,
       action_key TEXT NOT NULL,
       action_type TEXT NOT NULL,
       account TEXT NOT NULL,
       check_id TEXT NOT NULL,
       outcome TEXT NOT NULL CHECK(outcome IN ('applied','noop','superseded','pending','sent','failed')),
       detail TEXT NOT NULL DEFAULT '',
       connector_id TEXT,
       external_ref TEXT,
       attempts INTEGER NOT NULL DEFAULT 0,
       scan_id TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE UNIQUE INDEX IF NOT EXISTS ux_wfa_once ON workflow_actions(workspace_id, rule_id, action_key, account, check_id)""",
    """CREATE INDEX IF NOT EXISTS ix_wfa_ws_acct ON workflow_actions(workspace_id, account)""",
    # ── v39: visibility groups inside a workspace (hub/cnapp_visibility.py, P0.4). Twin
    # of aws_state.VISIBILITY_DDL — see there for what each table holds. After the SSO
    # block, because sso_mapping_visibility references sso_group_mapping.
    """CREATE TABLE IF NOT EXISTS visibility_groups(
       group_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       name TEXT NOT NULL,
       description TEXT NOT NULL DEFAULT '',
       members_json TEXT NOT NULL DEFAULT '[]',
       account_globs_json TEXT NOT NULL DEFAULT '[]',
       providers_json TEXT NOT NULL DEFAULT '[]',
       created_by TEXT,
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_visgroup_ws_name ON visibility_groups(workspace_id, name)",
    """CREATE TABLE IF NOT EXISTS visibility_restrictions(
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       principal TEXT NOT NULL,
       set_by TEXT NOT NULL DEFAULT '',
       created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
       PRIMARY KEY(workspace_id, principal))""",
    """CREATE TABLE IF NOT EXISTS visibility_restriction_groups(
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       principal TEXT NOT NULL,
       group_id TEXT NOT NULL REFERENCES visibility_groups(group_id),
       PRIMARY KEY(workspace_id, principal, group_id),
       FOREIGN KEY(workspace_id, principal)
         REFERENCES visibility_restrictions(workspace_id, principal))""",
    "CREATE INDEX IF NOT EXISTS ix_visrg_group ON visibility_restriction_groups(group_id)",
    """CREATE TABLE IF NOT EXISTS sso_mapping_visibility(
       mapping_id BIGINT NOT NULL REFERENCES sso_group_mapping(mapping_id),
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       group_id TEXT NOT NULL REFERENCES visibility_groups(group_id),
       PRIMARY KEY(mapping_id, group_id))""",
    "CREATE INDEX IF NOT EXISTS ix_ssomapvis_group ON sso_mapping_visibility(group_id)",
    # v40 (parity plan P6.2): ingested OpenAPI / Swagger specs, reduced. Twin of
    # aws_state.API_SPECS_DDL; only diff: the epoch is BIGINT.
    """CREATE TABLE IF NOT EXISTS api_specs(
       account TEXT NOT NULL,
       doc_id TEXT NOT NULL,
       source_format TEXT NOT NULL,
       title TEXT NOT NULL DEFAULT '',
       version TEXT NOT NULL DEFAULT '',
       source_tool TEXT,
       target_resource TEXT,
       operation_count INTEGER NOT NULL DEFAULT 0,
       reduced_json TEXT NOT NULL,
       ingested_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, doc_id))""",
    "CREATE INDEX IF NOT EXISTS ix_api_specs_acct ON api_specs(account, ingested_epoch)",
    # v42 (parity plan P1.5 / P1.6): the SCM integration. Twins of aws_state.SCM_DDL; only
    # diffs: epochs and the pull request number are BIGINT, the ledger id is an identity.
    """CREATE TABLE IF NOT EXISTS scm_connections(
       connection_id TEXT PRIMARY KEY,
       workspace_id TEXT NOT NULL,
       provider TEXT NOT NULL CHECK(provider IN ('github','gitlab','bitbucket')),
       name TEXT NOT NULL,
       api_url TEXT NOT NULL,
       host TEXT NOT NULL,
       app_id TEXT NOT NULL DEFAULT '',
       webhook_mode TEXT NOT NULL CHECK(webhook_mode IN ('hmac','signing','token')),
       credential_ref TEXT NOT NULL,
       webhook_secret_ref TEXT NOT NULL,
       created_by TEXT,
       created_at BIGINT NOT NULL,
       updated_at BIGINT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS ix_scmconn_ws ON scm_connections(workspace_id)",
    """CREATE TABLE IF NOT EXISTS scm_bindings(
       binding_id TEXT PRIMARY KEY,
       connection_id TEXT NOT NULL REFERENCES scm_connections(connection_id),
       workspace_id TEXT NOT NULL,
       provider TEXT NOT NULL,
       host TEXT NOT NULL,
       repo TEXT NOT NULL,
       repo_key TEXT NOT NULL,
       installation_id TEXT NOT NULL,
       account_id TEXT NOT NULL,
       config_json TEXT NOT NULL,
       trigger_ref TEXT,
       enabled INTEGER NOT NULL DEFAULT 1,
       created_by TEXT,
       created_at BIGINT NOT NULL,
       updated_at BIGINT NOT NULL)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_scmbind_repo ON scm_bindings(provider, host, repo_key)",
    "CREATE INDEX IF NOT EXISTS ix_scmbind_conn ON scm_bindings(connection_id)",
    "CREATE INDEX IF NOT EXISTS ix_scmbind_ws ON scm_bindings(workspace_id)",
    """CREATE TABLE IF NOT EXISTS scm_deliveries(
       id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
       connection_id TEXT NOT NULL,
       workspace_id TEXT NOT NULL,
       provider TEXT NOT NULL,
       delivery_id TEXT NOT NULL,
       body_sha256 TEXT NOT NULL,
       event TEXT,
       repo TEXT,
       binding_id TEXT,
       account_id TEXT,
       run_id TEXT,
       outcome TEXT NOT NULL,
       detail TEXT,
       received_at BIGINT NOT NULL)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_scmdel_id ON scm_deliveries(connection_id, delivery_id)",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_scmdel_body ON scm_deliveries(connection_id, body_sha256)",
    "CREATE INDEX IF NOT EXISTS ix_scmdel_ws ON scm_deliveries(workspace_id, received_at)",
    """CREATE TABLE IF NOT EXISTS scm_runs(
       run_id TEXT PRIMARY KEY,
       binding_id TEXT NOT NULL,
       workspace_id TEXT NOT NULL,
       account_id TEXT NOT NULL,
       provider TEXT NOT NULL,
       repo TEXT NOT NULL,
       event TEXT NOT NULL,
       ref TEXT NOT NULL,
       base_branch TEXT NOT NULL,
       head_sha TEXT NOT NULL,
       pr_number BIGINT,
       mode TEXT NOT NULL,
       fail_on TEXT NOT NULL,
       status TEXT NOT NULL CHECK(status IN ('dispatched','dispatch_failed','completed','timed_out')),
       dispatch_detail TEXT,
       summary_json TEXT,
       verdict_json TEXT,
       check_ref TEXT,
       comment_ref TEXT,
       decoration_status TEXT,
       decoration_detail TEXT,
       created_at BIGINT NOT NULL,
       updated_at BIGINT NOT NULL,
       completed_at BIGINT)""",
    "CREATE INDEX IF NOT EXISTS ix_scmrun_bind ON scm_runs(binding_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_scmrun_status ON scm_runs(status, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_scmrun_ws ON scm_runs(workspace_id, created_at)",
    """CREATE TABLE IF NOT EXISTS scm_run_docs(
       run_id TEXT NOT NULL REFERENCES scm_runs(run_id),
       engine TEXT NOT NULL,
       doc_id TEXT NOT NULL,
       source_tool TEXT,
       lane TEXT,
       complete INTEGER NOT NULL,
       findings_json TEXT NOT NULL,
       dropped INTEGER NOT NULL DEFAULT 0,
       received_at BIGINT NOT NULL,
       PRIMARY KEY(run_id, engine))""",
    # ── v43 (AccuKnox parity P1.8 / P1.10): code provenance. Twins of
    # aws_state.ASPM_DDL; only the epochs differ (BIGINT).
    """CREATE TABLE IF NOT EXISTS code_scans(
       account TEXT NOT NULL, doc_id TEXT NOT NULL, tool TEXT NOT NULL,
       repo TEXT NOT NULL, commit_sha TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '',
       complete INTEGER NOT NULL DEFAULT 0, finding_count INTEGER NOT NULL DEFAULT 0,
       first_epoch BIGINT NOT NULL, last_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, doc_id, tool, repo, commit_sha))""",
    "CREATE INDEX IF NOT EXISTS ix_code_scans_repo ON code_scans(account, repo, tool)",
    """CREATE TABLE IF NOT EXISTS code_sightings(
       account TEXT NOT NULL, node_id TEXT NOT NULL, weakness_id TEXT NOT NULL,
       repo TEXT NOT NULL, commit_sha TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '',
       first_epoch BIGINT NOT NULL, last_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, node_id, weakness_id, repo, commit_sha, ref))""",
    "CREATE INDEX IF NOT EXISTS ix_code_sight_commit ON code_sightings(account, repo, commit_sha)",
    """CREATE TABLE IF NOT EXISTS attestations(
       account TEXT NOT NULL, attestation_id TEXT NOT NULL,
       envelope TEXT NOT NULL, statement_type TEXT NOT NULL, predicate_type TEXT NOT NULL,
       slsa_version TEXT NOT NULL, builder_id TEXT NOT NULL DEFAULT '',
       build_type TEXT NOT NULL DEFAULT '',
       subjects_json TEXT NOT NULL DEFAULT '[]', sources_json TEXT NOT NULL DEFAULT '[]',
       signatures INTEGER NOT NULL DEFAULT 0, verified_key TEXT,
       unverified_reason TEXT NOT NULL DEFAULT '', notes_json TEXT NOT NULL DEFAULT '[]',
       first_epoch BIGINT NOT NULL, last_epoch BIGINT NOT NULL,
       PRIMARY KEY(account, attestation_id))""",
    # v44 (AccuKnox parity P1.9): the inbound code-scanner pull ledger. Twin of
    # aws_state.SCANNER_PULLS_DDL; only diff: the epochs are BIGINT.
    """CREATE TABLE IF NOT EXISTS scanner_pulls(
       connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
       account TEXT NOT NULL,
       project TEXT NOT NULL,
       last_attempt_epoch BIGINT,
       last_mode TEXT CHECK(last_mode IN ('full','delta')),
       last_status TEXT CHECK(last_status IN ('complete','partial','failed')),
       gap TEXT,
       watermark_epoch BIGINT,
       last_full_epoch BIGINT,
       pages INTEGER NOT NULL DEFAULT 0,
       items INTEGER NOT NULL DEFAULT 0,
       counts_json TEXT NOT NULL DEFAULT '{}',
       PRIMARY KEY(connector_id, account, project))""",
    "CREATE INDEX IF NOT EXISTS ix_scanner_pulls_acct ON scanner_pulls(account)",
]


# ── v32: one outstanding job per account / scope (review R-31) ─────────────────
# The no-double-enqueue guard used to be a NOT EXISTS read. A read is not mutual
# exclusion across pooled Postgres connections, nor across worker processes, and every
# `--interval` worker schedules, so two ticks queued two scans of one account and two
# workers scanned it. The guard is now a partial unique index on each job table.
#
# A live database may already hold such duplicates, and CREATE UNIQUE INDEX would fail on
# them, so each index is created after failing all but ONE outstanding job per key. The
# one kept is a running job if there is one (a worker is on it), the most recently alive
# of those, then the lowest job_id (the job `claim_next` would take first). The others
# end as `error` with DUPLICATE_JOB_ERROR. A worker still running a failed duplicate
# cannot finish it: terminal writes only apply to a running job (review R-30).
#: (table, key column, index name)
OUTSTANDING_JOB_INDEXES = (("scan_jobs", "account_id", "ux_scan_job_outstanding"),
                           ("scope_jobs", "scope_uid", "ux_scope_job_outstanding"))
DUPLICATE_JOB_ERROR = ("failed by the schema v32 upgrade: another queued or running job for "
                       "the same account or scope was kept, and only one may be outstanding")


def outstanding_job_dedup_sql(table: str, key: str) -> str:
    """Fail every queued/running job in ``table`` that another outstanding job with the same
    ``key`` outranks (see the comment above). Portable: the same text runs on both engines.
    The keeper is never failed and stays outstanding, so every other row sees it however
    the engine orders the update."""
    run_j = f"(CASE WHEN {table}.status = 'running' THEN 1 ELSE 0 END)"
    run_k = "(CASE WHEN k.status = 'running' THEN 1 ELSE 0 END)"
    beat_j = f"COALESCE({table}.heartbeat_at, {table}.started_at, 0)"
    beat_k = "COALESCE(k.heartbeat_at, k.started_at, 0)"
    return (f"UPDATE {table} SET status = 'error', error = '{DUPLICATE_JOB_ERROR}' "
            f"WHERE status IN ('queued','running') AND EXISTS ("
            f"SELECT 1 FROM {table} k WHERE k.{key} = {table}.{key} "
            f"AND k.job_id <> {table}.job_id AND k.status IN ('queued','running') AND ("
            f"{run_k} > {run_j} "
            f"OR ({run_k} = {run_j} AND {beat_k} > {beat_j}) "
            f"OR ({run_k} = {run_j} AND {beat_k} = {beat_j} AND k.job_id < {table}.job_id)))")


def outstanding_job_index_sql(table: str, key: str, index: str) -> str:
    return (f"CREATE UNIQUE INDEX IF NOT EXISTS {index} ON {table}({key}) "
            f"WHERE status IN ('queued','running')")


def postgres_outstanding_job_upgrade(table: str, key: str, index: str) -> str:
    """One DO block, so the de-duplication and the index run in ONE transaction under a lock
    that keeps writers out between them (the migration connection is autocommit). Skipped
    entirely once the index exists, so a normal start takes no lock."""
    return (f"DO $$ BEGIN IF to_regclass('{index}') IS NULL THEN "
            f"LOCK TABLE {table} IN SHARE ROW EXCLUSIVE MODE; "
            f"{outstanding_job_dedup_sql(table, key)}; "
            f"{outstanding_job_index_sql(table, key, index)}; "
            f"END IF; END $$")


def sqlite_needs_outstanding_job_index(conn, table: str, index: str) -> bool:
    """True when ``table`` exists without its v32 outstanding-job index. Keyed on the stored
    schema, not the version stamp, like the other SQLite upgrades here."""
    if not conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                        (table,)).fetchone():
        return False
    return conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name=?",
                        (index,)).fetchone() is None


# ── constraint upgrades (v14) ────────────────────────────────────────────────
# `CREATE TABLE IF NOT EXISTS` is a no-op on a table that already exists, so a
# widened CHECK reaches a FRESH database and no existing one. That is exactly
# how the `ingest` tier came to be grantable in code and impossible in the
# database — ranked in cnapp_api, allowed by cnapp_workspace, rejected by a
# constraint written before it existed.
#
# So widening a CHECK needs a real statement, and it must be idempotent because
# `migrate()` runs on every open.

def postgres_in_check_def(column: str, values) -> str:
    """``CHECK(column IN (values))`` as PostgreSQL stores and returns it from
    ``pg_get_constraintdef``. Read off PostgreSQL 16.16 for both constraints below
    (review PG-3). If another server version words it differently the guard in
    ``postgres_check_upgrade`` simply does not match and the constraint is replaced, in
    one statement, as it was on every start before the guard existed."""
    return "CHECK ((%s = ANY (ARRAY[%s])))" % (
        column, ", ".join("'%s'::text" % v for v in values))


def postgres_check_upgrade(table: str, name: str, column: str, values) -> str:
    """Bring ``table``'s CHECK ``name`` to ``column IN (values)``.

    It was two statements, DROP CONSTRAINT IF EXISTS then ADD CONSTRAINT, each committed
    on its own by the autocommit migration connection and run on every start. When the
    ADD failed (an older binary's narrower list against a row a newer one had stored) the
    DROP had already committed and the table was left with no CHECK at all; and every
    start took ACCESS EXCLUSIVE on a hot table twice (review PG-3).

    Now ONE ``ALTER TABLE`` drops and adds, so a failed ADD restores the old constraint,
    inside a DO block that skips it when the stored definition is already the wanted one,
    so on a normal start this statement takes no lock on the table. (The ``ADD COLUMN IF
    NOT EXISTS`` statements in ``POSTGRES_ALTERS`` still take one on every start: measured
    on PostgreSQL 16, they wait behind an open reader even when the column exists.)"""
    values = list(values)
    want = postgres_in_check_def(column, values).replace("'", "''")
    check = "CHECK (%s IN (%s))" % (column, ",".join("'%s'" % v for v in values))
    return (f"DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_constraint "
            f"WHERE conrelid = to_regclass('{table}') AND conname = '{name}' "
            f"AND pg_get_constraintdef(oid) = '{want}') THEN "
            f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {name}, "
            f"ADD CONSTRAINT {name} {check}; "
            f"END IF; END $$")


#: workspace_members.role, as both dialects' CREATE TABLE writes it.
WORKSPACE_ROLES = ("auditor", "viewer", "ingest", "analyst", "admin")

# ── v59: a connector's name is unique inside its workspace (review 2026-11-22, A-8) ──
# The name was unique across the hub, so "connector name already in use" told one tenant
# that another tenant held that name. ``connectors.workspace_id`` is the workspace the
# connector was bound to. A binding never moves (``WorkspaceStore.bind_connector``), so
# the copy cannot drift from ``connector_workspace``. A connector with no binding is the
# default workspace's: the hub binds every unbound connector to ``ws-default`` on open
# (``cnapp_backend._seed_default_workspace``), and the index counts it there from the
# start, so that bind can never collide.
#
# The same three statements on both engines, each safe to repeat. Every name was unique
# across the hub before this, so the new index can never fail on existing rows.
CONNECTOR_NAME_INDEX_SQL = (
    "CREATE UNIQUE INDEX IF NOT EXISTS ix_conn_ws_name "
    "ON connectors((COALESCE(workspace_id, 'ws-default')), name)")
CONNECTOR_NAME_UPGRADE: List[str] = [
    "UPDATE connectors SET workspace_id = (SELECT cw.workspace_id FROM connector_workspace cw "
    "WHERE cw.connector_id = connectors.connector_id) WHERE workspace_id IS NULL",
    "DROP INDEX IF EXISTS ix_conn_name",
    CONNECTOR_NAME_INDEX_SQL,
]

POSTGRES_ALTERS: List[str] = [
    # v28: the scan-job lease on an existing scan_jobs table.
    "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS heartbeat_at BIGINT",
    # v19: code reachability on SAST findings (NULL=unknown, 0=not reachable, 1=reachable).
    "ALTER TABLE sast_findings ADD COLUMN IF NOT EXISTS code_reachable INTEGER",
    # v44 (P1.9): the vendor-neutral status and the vendor provenance of a SAST finding.
    "ALTER TABLE sast_findings ADD COLUMN IF NOT EXISTS status TEXT",
    "ALTER TABLE sast_findings ADD COLUMN IF NOT EXISTS vendor_json TEXT",
    # v20: opt-in owned-sensor SKU entitlement on an existing workspaces table.
    "ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS owned_sensor_enabled INTEGER NOT NULL DEFAULT 0",
    # v21: opt-in remediation write-mode entitlement on an existing workspaces table.
    "ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS remediation_write_enabled INTEGER NOT NULL DEFAULT 0",
    # v22: opt-in admission-webhook entitlement on an existing workspaces table.
    "ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS admission_webhook_enabled INTEGER NOT NULL DEFAULT 0",
    # v23: opt-in deep-content DSPM entitlement on an existing workspaces table.
    "ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS deep_dspm_enabled INTEGER NOT NULL DEFAULT 0",
    # v24: opt-in AI-runtime-detection verdict-lane entitlement on an existing workspaces table.
    "ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS aidr_ingest_enabled INTEGER NOT NULL DEFAULT 0",
    postgres_check_upgrade("workspace_members", "workspace_members_role_check", "role",
                           WORKSPACE_ROLES),
    # Same bug, second occurrence: a database created before ServiceDesk Plus
    # keeps the five-type CHECK, so an 'sdp' connector cannot be created at all.
    # Unlike the sqlite side, Postgres can replace a CHECK in place, so there is no
    # table rebuild and nothing for connector_rules to cascade off. Generated from
    # aws_state.CONNECTOR_TYPES, so a new type widens every existing database.
    postgres_check_upgrade("connectors", "connectors_type_check", "type", CONNECTOR_TYPES),
    # v32: one queued-or-running job per account / scope, after failing duplicates (R-31).
    # Last, so scan_jobs.heartbeat_at (v28, above) exists for the de-duplication's ranking.
    *(postgres_outstanding_job_upgrade(t, k, i) for t, k, i in OUTSTANDING_JOB_INDEXES),
    # v59 (review 2026-11-22, A-8): a connector's name is unique inside its workspace.
    "ALTER TABLE connectors ADD COLUMN IF NOT EXISTS workspace_id TEXT",
    *CONNECTOR_NAME_UPGRADE,
]

#: SQLite cannot drop a CHECK constraint, so the table is rebuilt: create the
#: replacement, copy, drop, rename — the sequence SQLite's own documentation
#: prescribes. Guarded by a probe (see `sqlite_needs_role_upgrade`) so it runs
#: once rather than on every open.
SQLITE_ROLE_REBUILD: List[str] = [
    """CREATE TABLE workspace_members__v14(
       workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
       principal TEXT NOT NULL,
       role TEXT NOT NULL DEFAULT 'auditor'
         CHECK(role IN ('auditor','viewer','ingest','analyst','admin')),
       status TEXT NOT NULL DEFAULT 'active'
         CHECK(status IN ('active','invited','disabled')),
       added_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
       PRIMARY KEY(workspace_id, principal))""",
    """INSERT INTO workspace_members__v14
       SELECT workspace_id, principal, role, status, added_by, created_at,
              updated_at FROM workspace_members""",
    "DROP TABLE workspace_members",
    "ALTER TABLE workspace_members__v14 RENAME TO workspace_members",
    "CREATE INDEX IF NOT EXISTS ix_wsmem_principal "
    "ON workspace_members(principal)",
]


SQLITE_CONNECTOR_TYPE_REBUILD: List[str] = [
    """CREATE TABLE connectors__sdp(
       connector_id TEXT PRIMARY KEY,
       type TEXT NOT NULL
         """ + connector_type_check() + """,
       name TEXT NOT NULL,
       enabled INTEGER NOT NULL DEFAULT 0,
       config_json TEXT NOT NULL DEFAULT '{}',
       secret_ref TEXT,
       created_by TEXT,
       last_test_at INTEGER, last_test_status TEXT, last_test_detail TEXT,
       created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
       workspace_id TEXT)""",
    # workspace_id is v59. The backend adds it to an older table BEFORE this rebuild
    # runs, so the copy can always name it.
    """INSERT INTO connectors__sdp
       SELECT connector_id, type, name, enabled, config_json, secret_ref,
              created_by, last_test_at, last_test_status, last_test_detail,
              created_at, updated_at, workspace_id FROM connectors""",
    # connector_rules has ON DELETE CASCADE against connectors, so the drop runs
    # with foreign keys OFF (the caller disables them) -- otherwise the rebuild
    # deletes every rule attached to every connector.
    "DROP TABLE connectors",
    "ALTER TABLE connectors__sdp RENAME TO connectors",
    # the drop took the name index with it
    CONNECTOR_NAME_INDEX_SQL,
]


def sqlite_needs_connector_workspace_column(conn) -> bool:
    """True when the live ``connectors`` table predates v59 and has no ``workspace_id``."""
    cols = [r[1] for r in conn.execute("PRAGMA table_info(connectors)").fetchall()]
    return bool(cols) and "workspace_id" not in cols


def sqlite_needs_connector_name_upgrade(conn) -> bool:
    """True when the hub-wide name index is still there, or the per-workspace one is not
    (v59). Keyed on the stored schema, so a database stamped v59 without it still gets
    it, and a fresh one gets its index here (it cannot be in ``_DDL``)."""
    names = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name IN "
        "('ix_conn_name', 'ix_conn_ws_name')").fetchall()}
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='connectors'"
                    ).fetchone() is None:
        return False                       # table not created yet
    return names != {"ix_conn_ws_name"}


def sqlite_needs_connector_type_upgrade(conn) -> bool:
    """True when the live table refuses ANY type in ``aws_state.CONNECTOR_TYPES``.

    Same reasoning as the role upgrade below: CREATE TABLE IF NOT EXISTS never
    touches an existing table, so a database created before ServiceDesk Plus
    keeps the old five-type CHECK however it is stamped. The symptom is a
    connector that cannot be created, reported -- before this was fixed -- as a
    NAME COLLISION, because sqlite3.IntegrityError covers both.

    The probe used to look for 'sdp' alone, which would have left every later type
    refused by a database that already had ServiceDesk Plus. It now asks for every
    type, so each new one triggers the rebuild exactly once.
    """
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' "
        "AND name='connectors'").fetchone()
    if not row or not row[0]:
        return False                       # table not created yet; DDL covers it
    return any("'%s'" % t not in row[0] for t in CONNECTOR_TYPES)


def sqlite_needs_k8s_audit(conn) -> bool:
    """True when either v37 Kubernetes audit table is absent (P0.11 follow-up)."""
    names = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
        "('k8s_audit_activity','k8s_audit_coverage')").fetchall()}
    return len(names) < 2


def sqlite_needs_netlog(conn) -> bool:
    """True when the v41 firewall / proxy log coverage table is absent (P7.4)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='netlog_coverage'"
    ).fetchone() is None


def sqlite_needs_surface_history(conn) -> bool:
    """True when the v47 surface history tables are absent (attack surface feature 4)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='surface_events'"
    ).fetchone() is None


def sqlite_needs_outside_in(conn) -> bool:
    """True when the v48 outside-in observation table is absent (attack surface feature 5)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='outside_observations'"
    ).fetchone() is None


def sqlite_needs_kev_exposure(conn) -> bool:
    """True when the v49 KEV exposure event table is absent (attack surface feature 9)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='kev_exposure_events'"
    ).fetchone() is None


def sqlite_needs_held_addresses(conn) -> bool:
    """True when the v50 held-address table is absent (attack surface feature 6)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='held_addresses'"
    ).fetchone() is None


def sqlite_needs_trusted_ranges(conn) -> bool:
    """True when the v51 trusted-range table is absent (attack surface feature 8)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='trusted_ranges'"
    ).fetchone() is None


def sqlite_needs_overview_layouts(conn) -> bool:
    """True when the v55 Overview-layout table is absent."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='overview_layouts'"
    ).fetchone() is None


def sqlite_needs_dast_reports(conn) -> bool:
    """True when the v56 DAST-report table is absent."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='dast_reports'"
    ).fetchone() is None


def sqlite_needs_registry_admin(conn) -> bool:
    """True when either v57 registry table is absent."""
    have = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
        "('registry_connections', 'registry_scans')").fetchall()}
    return have != {"registry_connections", "registry_scans"}


def sqlite_needs_aidr_traffic(conn) -> bool:
    """True when the v58 traffic-count table is absent."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='aidr_traffic'"
    ).fetchone() is None


def sqlite_needs_connection_events(conn) -> bool:
    """True when the v54 connection-history table is absent."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='connection_events'"
    ).fetchone() is None


def sqlite_needs_scope_tags(conn) -> bool:
    """True when the v53 scope-tag table is absent (labels on any scope)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='scope_tags'"
    ).fetchone() is None


def sqlite_needs_scope_schedules(conn) -> bool:
    """True when the v52 scope-schedule table is absent (scheduled non-AWS scans)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='scope_schedules'"
    ).fetchone() is None


def sqlite_needs_k8s_runner(conn) -> bool:
    """True when the v45 in-cluster runner table is absent (AccuKnox parity P2.4)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='k8s_runner_reports'"
    ).fetchone() is None


def sqlite_needs_report_schedules(conn) -> bool:
    """True when the v36 report_schedules table is absent (AccuKnox parity P0.6)."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='report_schedules'"
    ).fetchone() is None


def sqlite_needs_ticket_status(conn) -> bool:
    """True when the v34 ticket_status table is absent. Keyed on the stored schema,
    like ``sqlite_needs_hub_health``, so a database stamped v34 by another branch's
    migration still gets it."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='ticket_status'"
    ).fetchone() is None


def sqlite_needs_role_upgrade(conn) -> bool:
    """True when the live table still carries the two-role CHECK.

    Read from the stored schema rather than from a version number: a database
    stamped v14 by a partially-applied migration would otherwise be skipped
    forever, and the symptom — a role that cannot be granted — is silent.
    """
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' "
        "AND name='workspace_members'").fetchone()
    if not row or not row[0]:
        return False                       # table not created yet; DDL covers it
    return "'analyst'" not in row[0]


def sqlite_needs_sast_code_reachable(conn) -> bool:
    """True when sast_findings exists but lacks the v19 code_reachable column — an ADD
    COLUMN that CREATE TABLE IF NOT EXISTS cannot reach on an existing table. Read from
    the stored schema (PRAGMA) rather than a version stamp, same discipline as the role
    upgrade, so a partially-stamped DB is still fixed."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='sast_findings'").fetchone()
    if not row:
        return False                       # table not created yet; DDL covers it
    cols = {r[1] for r in conn.execute("PRAGMA table_info(sast_findings)").fetchall()}
    return "code_reachable" not in cols


#: v44 (P1.9): the columns sast_findings gained, in the order they are added.
SAST_V44_COLUMNS = (("status", "TEXT"), ("vendor_json", "TEXT"))


def sqlite_missing_sast_v44_columns(conn) -> List[Tuple[str, str]]:
    """The v44 sast_findings columns an existing table lacks. Read from the stored schema
    (PRAGMA), not the version stamp, like the v19 column above."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='sast_findings'").fetchone()
    if not row:
        return []                          # table not created yet; DDL covers it
    cols = {r[1] for r in conn.execute("PRAGMA table_info(sast_findings)").fetchall()}
    return [c for c in SAST_V44_COLUMNS if c[0] not in cols]


def sqlite_needs_scanner_pulls(conn) -> bool:
    """True when the v44 scanner_pulls table is absent (P1.9). Keyed on the stored schema."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='scanner_pulls'"
    ).fetchone() is None


def sqlite_needs_owned_sensor_entitlement(conn) -> bool:
    """True when workspaces exists but lacks the v20 owned_sensor_enabled column — an ADD
    COLUMN that CREATE TABLE IF NOT EXISTS cannot reach on an existing table. Same
    stored-schema (PRAGMA) discipline as the other guarded ALTERs."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='workspaces'").fetchone()
    if not row:
        return False                       # table not created yet; DDL covers it
    cols = {r[1] for r in conn.execute("PRAGMA table_info(workspaces)").fetchall()}
    return "owned_sensor_enabled" not in cols


def sqlite_needs_remediation_write_entitlement(conn) -> bool:
    """True when workspaces exists but lacks the v21 remediation_write_enabled column."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='workspaces'").fetchone()
    if not row:
        return False
    cols = {r[1] for r in conn.execute("PRAGMA table_info(workspaces)").fetchall()}
    return "remediation_write_enabled" not in cols


def sqlite_needs_admission_webhook_entitlement(conn) -> bool:
    """True when workspaces exists but lacks the v22 admission_webhook_enabled column."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='workspaces'").fetchone()
    if not row:
        return False
    cols = {r[1] for r in conn.execute("PRAGMA table_info(workspaces)").fetchall()}
    return "admission_webhook_enabled" not in cols


def sqlite_needs_deep_dspm_entitlement(conn) -> bool:
    """True when workspaces exists but lacks the v23 deep_dspm_enabled column."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='workspaces'").fetchone()
    if not row:
        return False
    cols = {r[1] for r in conn.execute("PRAGMA table_info(workspaces)").fetchall()}
    return "deep_dspm_enabled" not in cols


def sqlite_needs_scan_job_heartbeat(conn) -> bool:
    """True when scan_jobs exists but lacks the v28 heartbeat_at column (the lease)."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='scan_jobs'").fetchone()
    if not row:
        return False
    cols = {r[1] for r in conn.execute("PRAGMA table_info(scan_jobs)").fetchall()}
    return "heartbeat_at" not in cols


def sqlite_needs_onboarding_claims(conn) -> bool:
    """True when the v60 onboarding_claims table is absent (review 2026-11-22, A-6). Keyed
    on the stored schema rather than the version stamp, like hub_health."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='onboarding_claims'"
    ).fetchone() is None


def sqlite_needs_hub_health(conn) -> bool:
    """True when the v33 hub_health table is absent (review R-54). Keyed on the stored
    schema rather than the version stamp, so a database stamped v33 by another branch's
    migration still gets the table."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='hub_health'"
    ).fetchone() is None


def sqlite_needs_sso_tables(conn) -> bool:
    """True when any v35 single sign-on table is absent (P0.3). Keyed on the stored
    schema rather than the version stamp, for the same reason as hub_health."""
    have = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'sso_%'").fetchall()}
    return not {"sso_idp", "sso_group_mapping", "sso_identity", "sso_login_state",
                "sso_policy"} <= have
#: The v38 finding-workflow tables (aws_state.WORKFLOW_DDL).
WORKFLOW_TABLES = ("workflow_statuses", "workflow_rules", "finding_workflow",
                   "finding_workflow_events", "workflow_actions")


def sqlite_needs_workflow(conn) -> bool:
    """True when any v38 finding-workflow table is absent (parity plan P0.5). Keyed on the
    stored schema rather than the version stamp, like hub_health: a database stamped v38
    by another branch's migration still gets the tables, and the script is all
    IF NOT EXISTS, so re-running it over the tables that do exist changes nothing."""
    have = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    return not set(WORKFLOW_TABLES) <= have


#: The v36 visibility tables (P0.4), in creation order.
VISIBILITY_TABLES = ("visibility_groups", "visibility_restrictions",
                     "visibility_restriction_groups", "sso_mapping_visibility")


def sqlite_needs_visibility_tables(conn) -> bool:
    """True when any v36 visibility table is absent (P0.4). Keyed on the stored schema
    rather than the version stamp, for the same reason as the SSO tables."""
    have = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    return not set(VISIBILITY_TABLES) <= have


#: The v42 SCM tables (aws_state.SCM_DDL), in creation order.
SCM_TABLES = ("scm_connections", "scm_bindings", "scm_deliveries", "scm_runs",
              "scm_run_docs")


def sqlite_needs_scm_tables(conn) -> bool:
    """True when any v42 SCM table is absent (parity plan P1.5 / P1.6). Keyed on the
    stored schema rather than the version stamp, like hub_health: a database stamped v42
    by another branch's migration still gets the tables."""
    have = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    return not set(SCM_TABLES) <= have


def sqlite_needs_api_specs(conn) -> bool:
    """True when the v40 api_specs table is absent (parity plan P6.2). Keyed on the stored
    schema rather than the version stamp, like hub_health."""
    return conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='api_specs'"
    ).fetchone() is None


#: The v43 code-provenance tables (P1.8 / P1.10, aws_state.ASPM_DDL).
ASPM_TABLES = ("code_scans", "code_sightings", "attestations")


def sqlite_needs_aspm_tables(conn) -> bool:
    """True when any v43 code-provenance table is absent. Keyed on the stored schema
    rather than the version stamp, like hub_health: a database another branch stamped
    v43 still gets them, and the script is all IF NOT EXISTS."""
    have = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    return not set(ASPM_TABLES) <= have


def sqlite_needs_aidr_ingest_entitlement(conn) -> bool:
    """True when workspaces exists but lacks the v24 aidr_ingest_enabled column."""
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='workspaces'").fetchone()
    if not row:
        return False
    cols = {r[1] for r in conn.execute("PRAGMA table_info(workspaces)").fetchall()}
    return "aidr_ingest_enabled" not in cols


# Per-account advisory lock replacing sqlite's whole-DB BEGIN IMMEDIATE (different
# accounts scan in parallel — strictly better than sqlite).
PG_ADVISORY_LOCK = "SELECT pg_advisory_xact_lock(%s, hashtext(%s))"
PG_LOCK_CLASS = 0x434E   # 'CN'


class PostgresDialect:
    """Renders the aws_state SQL for Postgres. paramstyle 'pyformat'."""
    paramstyle = "pyformat"

    def ddl(self) -> List[str]:
        return list(POSTGRES_DDL)

    def alters(self) -> List[str]:
        """Idempotent statements run after the DDL. See POSTGRES_ALTERS."""
        return list(POSTGRES_ALTERS)

    def convert(self, sql: str) -> str:
        return qmark_to_pyformat(sql)

    def upsert(self, table, cols, conflict_cols, update_cols, reset_cols=None,
               returning=None) -> str:
        return build_upsert(table, cols, conflict_cols, update_cols, reset_cols,
                            returning, ph="%s")


class SqliteDialect:
    """Identity dialect: today's sqlite SQL is passed through unchanged."""
    paramstyle = "qmark"

    def ddl(self) -> List[str]:
        from store import aws_state
        return [s.strip() for s in aws_state._DDL.split(";") if s.strip()]

    def alters(self) -> List[str]:
        """SQLite's upgrades are conditional, so they are applied by the
        backend rather than returned blindly. See sqlite_needs_role_upgrade."""
        return []

    def convert(self, sql: str) -> str:
        return sql

    def upsert(self, table, cols, conflict_cols, update_cols, reset_cols=None,
               returning=None) -> str:
        # sqlite path uses INSERT OR REPLACE / OR IGNORE inline in aws_state today;
        # provided for API symmetry.
        verb = "INSERT OR IGNORE" if update_cols is None else "INSERT OR REPLACE"
        placeholders = ",".join(["?"] * len(cols))
        return f"{verb} INTO {table} ({', '.join(cols)}) VALUES ({placeholders})"


def dialect_for(scheme: str):
    if scheme == "postgres":
        return PostgresDialect()
    return SqliteDialect()


# ── migration skeleton (DEFERRED live path) ──────────────────────────────────
def migrate_sqlite_to_postgres(sqlite_path: str, pg_url: str, batch: int = 1000) -> None:
    """Copy an existing sqlite state.db into a fresh Postgres store (pure row copy;
    GENERATED BY DEFAULT AS IDENTITY lets historical ids be inserted verbatim, then
    setval past MAX(id)). Requires psycopg — raises StateBackendUnavailable if it
    is absent, so this is a no-op on a CI box without the driver."""
    try:
        import psycopg  # noqa: F401
    except Exception as e:   # pragma: no cover - exercised only where psycopg absent
        raise StateBackendUnavailable(
            f"migration requires psycopg (postgresql:// backend): {e}")
    raise NotImplementedError(
        "live sqlite->postgres migration is deferred to Phase 7 (needs a live PG)")
