#!/usr/bin/env python3
"""
aws_state.py — Persistent finding lifecycle, drift, waivers & posture history
(Phase 5B). Pure stdlib ``sqlite3`` — NO boto3, NO print.

Gives the scanner *memory*: across runs it tracks each finding's lifecycle
(open -> resolved -> reopened), records config drift (severity bump / message
change = MUTATED), computes MTTR and a posture trend, and lets an operator waive
a finding (approver + expiry) so it stops failing the build without being hidden
or deleted.

Design invariants
-----------------
* **Pure** — stdlib sqlite3 only; every timestamp is *caller-supplied* UTC
  (``ScanTs``) so behavior is deterministic and testable (``:memory:``).
* **Two-axis lifecycle** (AWS Security Hub model): the stored ``status`` is only
  ``open`` | ``resolved``. ``NEW`` is a read-time projection (first seen this
  scan) and ``SUPPRESSED`` is a *live* overlay computed from waivers at gate/score
  time — nothing is stored as suppressed, which is what gives free
  auto-reactivation the instant a waiver expires (zero DB mutation).
* **Coverage-gated resolve** — a finding is only auto-resolved if THIS scan
  actually inspected its (account, region, check_id). A ``--sections`` /
  single-region run therefore never mass-resolves everything it did not look at.
* **Fail-open** — when no state DB is supplied the scanner runs exactly as before;
  this module is only engaged behind an explicit ``--state`` flag.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections import namedtuple
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

# v32: the admission ledger is keyed by (workspace_id, cluster) (review R-29), and an
# account / scope can hold only one queued-or-running scan job (review R-31).
# v33: hub_health, where a refusal the HUB caused is recorded instead of denying every
# customer account it touched (review R-54). Created on every open when absent.
# v34 (AccuKnox parity P0.1/P0.2): eleven more connector types (the connectors CHECK is
# now generated from CONNECTOR_TYPES) and ticket_status, the read-back of a ticket's
# state from the operator's own tracker. Both are applied on any open that finds them
# missing, whatever the version stamp says.
# v35: single sign-on (hub/cnapp_sso.py, P0.3): sso_idp, sso_group_mapping, sso_identity,
# sso_login_state, sso_policy. Created on every open when absent, like hub_health.
# v36 (AccuKnox parity P0.6): report_schedules, scheduled report delivery through an email
# connector. Created on every open when absent.
# v37 (AccuKnox parity, P0.11 follow-up): k8s_audit_activity + k8s_audit_coverage, the
# reduced facts of Kubernetes audit events a forwarder pushes (never the raw events).
# v38: the finding workflow (hub/cnapp_workflow_store.py, parity plan P0.5): custom
# statuses, workflow rules, the per-finding annotation, its audit trail and the rule
# ledger. Created on every open when absent (WORKFLOW_DDL), like hub_health.
# v39: visibility groups inside a workspace (hub/cnapp_visibility.py, P0.4):
# visibility_groups, visibility_restrictions, visibility_restriction_groups,
# sso_mapping_visibility. Created on every open when absent, like the SSO tables.
# v40 (parity plan P6.2): api_specs, ingested OpenAPI / Swagger specs reduced to what spec
# posture needs. Created on every open when absent (API_SPECS_DDL), like hub_health.
# v41 (AccuKnox parity P7.4, hub/cnapp_netlog_feed.py): netlog_coverage, the windows a
# scope's firewall / proxy log feed covered (never the lines). Created on every open when
# absent (NETLOG_DDL), like the k8s audit tables.
# v42 (parity plan P1.5 / P1.6): the SCM integration (hub/cnapp_scm.py): scm_connections,
# scm_bindings, scm_deliveries, scm_runs, scm_run_docs. Created on every open when absent
# (SCM_DDL), like hub_health.
# v43 (AccuKnox parity P1.8 / P1.10): code provenance. code_scans (each engine's scan of
# a repository at a commit, complete or not), code_sightings (which commits a code
# finding was reported at) and attestations (the reduced facts of in-toto / SLSA
# provenance). Created on every open when absent (ASPM_DDL), like hub_health.
# v44 (AccuKnox parity P1.9, commercial scanner connectors): sast_findings gains `status`
# (open, resolved, closed, wont_fix, false_positive, suppressed, unknown) and `vendor_json`
# (vendor, issue key, raw status and severity, how the band was reached); scanner_pulls is
# the per-(connector, account, project) pull ledger (SCANNER_PULLS_DDL). Both are applied
# on any open that finds them missing, whatever the version stamp says.
# v45 (AccuKnox parity P2.4): k8s_runner_reports, the latest REDUCED report the in-cluster
# runner pushed per cluster scope and subject (the cluster, a node, an image digest).
# Created on every open when absent (K8S_RUNNER_DDL), like the audit tables.
# v47 (attack surface feature 4): surface_assets and surface_events (SURFACE_HISTORY_DDL).
# v48 (attack surface feature 5): outside_observations (OUTSIDE_IN_DDL). Both created on
# any open that finds them missing.
# v49 (attack surface feature 9): kev_exposure_events (KEV_EXPOSURE_DDL), likewise.
# v50 (attack surface feature 6): held_addresses (HELD_ADDRESSES_DDL), likewise.
# v51 (attack surface feature 8, second part): trusted_ranges (TRUSTED_RANGES_DDL), likewise.
# v52 (scheduled scans for non-AWS scopes): scope_schedules (SCOPE_SCHEDULES_DDL), likewise.
# v53 (labels on any scope): scope_tags (SCOPE_TAGS_DDL), likewise.
# v54 (connection history): connection_events (CONNECTION_EVENTS_DDL), likewise.
# v55 (an Overview you can arrange): overview_layouts (OVERVIEW_LAYOUTS_DDL), likewise.
# v56 (imported DAST results): dast_reports (DAST_REPORTS_DDL), likewise.
# v57 (registries managed in the console): registry_connections and registry_scans
# (REGISTRY_ADMIN_DDL), likewise.
# v58 (D39, request counts from the runtime AI control): aidr_traffic (AIDR_TRAFFIC_DDL),
# likewise.
# v59 (adversarial review 2026-11-22, A-8): a connector's name is unique inside its
# workspace, not across the hub. connectors gains workspace_id (the workspace it was bound
# to, which never changes), the hub-wide ix_conn_name is dropped and ix_conn_ws_name takes
# its place. Applied on any open that finds the column or the index missing
# (aws_state_dialect.CONNECTOR_NAME_UPGRADE), whatever the version stamp says. The index
# is NOT in _DDL: _DDL runs before the column is added to an existing table.
# v60 (adversarial review 2026-11-22, A-6): onboarding_claims (ONBOARDING_CLAIMS_DDL).
# An account id or a root scope uid is CLAIMED at onboarding and bound only once the
# connection validates. Created on every open when absent, like hub_health; the rows for
# accounts and connections that already exist are written by
# cnapp_backend.backfill_onboarding_claims on every open.
SCHEMA_VERSION = 60
KEY_VERSION = 1

#: Every connector type the hub can route findings to, and the ONE place the list lives.
#: The sqlite and Postgres CHECK constraints, the migration probe that widens an existing
#: table, the API's request model and ``cnapp_connectors`` all derive from it. A literal
#: copy anywhere else is how ServiceDesk Plus came to be refused by databases created
#: before it existed (the connector-type rebuild in ``aws_state_dialect``).
CONNECTOR_TYPES: Tuple[str, ...] = (
    "jira", "slack", "pagerduty", "splunk", "webhook", "sdp",
    # P0.1 ticketing + notification
    "servicenow", "freshservice", "connectwise", "github", "teams", "email",
    # P0.2 SIEM
    "syslog", "qradar", "sentinel", "sumologic", "elastic",
    # P1.9: INBOUND code-scanner connectors. They read findings from the operator's
    # scanner and deliver nothing (cnapp_connectors.INBOUND_TYPES keeps them out of every
    # outbound path: rules, digests, reports, ticket sync).
    "sonarqube", "snyk", "semgrep",
)


def connector_type_check() -> str:
    """The ``CHECK(type IN (...))`` clause both dialects put on ``connectors.type``."""
    return "CHECK(type IN (%s))" % ",".join("'%s'" % t for t in CONNECTOR_TYPES)

#: The workspace every pre-tenancy row belongs to (hub/cnapp_service.DEFAULT_WORKSPACE; the
#: store imports nothing from the hub, so the literal is repeated here and in cnapp_backend).
DEFAULT_WORKSPACE_ID = "ws-default"

# Caller-injected scan timestamp (one per run). epoch = arithmetic column,
# iso = display column.
ScanTs = namedtuple("ScanTs", ["epoch", "iso"])


def make_scan_ts(epoch: int) -> ScanTs:
    """Build a ScanTs from an injected UTC epoch (seconds)."""
    iso = datetime.fromtimestamp(int(epoch), tz=timezone.utc).isoformat()
    return ScanTs(int(epoch), iso)


#: What a NUL character is stored as. Postgres refuses U+0000 in TEXT ("text fields cannot
#: contain NUL (0x00) bytes") and SQLite accepts it, so the backend replaces it on both and
#: the two engines hold the same text (review PG-2).
NUL_REPLACEMENT = "\ufffd"


def clean_text(value):
    """``value`` with every NUL character replaced, when it is a ``str`` that holds one;
    anything else is returned as it is (the same object)."""
    if type(value) is str and "\x00" in value:
        return value.replace("\x00", NUL_REPLACEMENT)
    return value


def clean_params(params):
    """A statement's parameters as the database will store them (``clean_text`` on each).
    The same object is returned when nothing changes, which is every ordinary call."""
    if isinstance(params, dict):
        if any(type(v) is str and "\x00" in v for v in params.values()):
            return {k: clean_text(v) for k, v in params.items()}
        return params
    if isinstance(params, (list, tuple)):
        if any(type(v) is str and "\x00" in v for v in params):
            return tuple(clean_text(v) for v in params)
    return params


def int4_or_none(value) -> Optional[int]:
    """``value`` when it fits a 32-bit INTEGER column, else None. SQLite's type affinity
    stores any integer (and any text) in such a column; PostgreSQL refuses a value out
    of range, so the same row must be storable on both (review PG-8)."""
    if isinstance(value, int) and not isinstance(value, bool) and -2 ** 31 <= value < 2 ** 31:
        return value
    return None


def real_or_none(value) -> Optional[float]:
    """``value`` as a finite float for a REAL / DOUBLE PRECISION column, else None.
    SQLite stores the text 'HIGH' in a REAL column unchanged; PostgreSQL refuses it."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number and abs(number) != float("inf") else None


def canonicalize_resource(resource: str) -> str:
    """Stabilize a resource identifier so the finding key is reproducible across
    scans. Intentionally minimal (strip only) — the key must stay stable, and a
    lossy normalization would collapse distinct resources. A NUL character is replaced
    exactly as the backend replaces it in a stored parameter, so the key computed here
    equals the key read back from the row."""
    return clean_text(resource or "").strip()


#: The longest key stored in an indexed column, in UTF-8 bytes. A PostgreSQL B-tree index
#: row is limited to 2704 bytes ("index row size ... exceeds btree version 4 maximum
#: 2704"), so one long resource name failed the INSERT and with it the whole scan's
#: transaction (review PG-4). SQLite has no such limit; the bound is applied on both so a
#: key means the same row on either engine.
KEY_MAX_BYTES = 2000
#: What marks a bounded key: the SHA-256 of the whole value follows it.
KEY_DIGEST_MARK = "~sha256:"


def bound_key(value: str, limit: int = KEY_MAX_BYTES) -> str:
    """``value`` as it is stored in an indexed column: unchanged when it fits in
    ``limit`` UTF-8 bytes (so every existing row keeps its identity), otherwise its
    leading bytes followed by the SHA-256 of the whole value. Two long values that
    differ anywhere get different keys, and the result is never over ``limit`` bytes.
    The full value belongs in a column that is not indexed."""
    raw = value.encode("utf-8", "surrogatepass")
    if len(raw) <= limit:
        return value
    tail = KEY_DIGEST_MARK + hashlib.sha256(raw).hexdigest()
    return raw[:limit - len(tail)].decode("utf-8", "ignore") + tail


def finding_key(check_id: str, resource: str) -> str:
    """Stable finding identity — mirrors ``aws_live_scanner.finding_key`` format
    (``check_id|resource``) with a canonicalized resource. ``KEY_VERSION`` is
    persisted so any future canonicalization change is a migration, never an
    in-place hash swap. A key over ``KEY_MAX_BYTES`` is bounded (``bound_key``): the
    check id still leads it, and the whole resource stays in the row's ``resource``
    column."""
    return bound_key(f"{check_id}|{canonicalize_resource(resource)}")


#: The fingerprint scheme. A stored fingerprint without this prefix was computed by an
#: older scheme, and is RE-BASELINED on the next scan rather than compared, because the
#: two hash different text. v1 hashed ``severity||message`` (review R-55). v2 hashed
#: the same fields as v3, but over the AWS scan messages as they were worded before
#: they were rewritten in plain English: the new wording would make every open finding
#: look changed. During a re-baseline, a change in severity or in status (FAIL/WARN) is
#: still reported as MUTATED, because both are stored beside the fingerprint.
FINGERPRINT_VERSION = "v3"

#: Volatile quantities in a finding's prose, replaced before the message is hashed:
#:  * a timestamp (an ISO-8601 date, with or without a time);
#:  * a duration: a number tied to a time unit ("is 212 days old", "stopped for 34
#:    days", "unused 50d", "age=120d", "expires in 23d", "90-day"). The engine states
#:    ages this way, measured against the scan's own clock, so the text moves on every
#:    scan of an unchanged estate. A configured duration is normalised with them
#:    ("retention=3d"): a retention that changes and still fails is not MUTATED, but its
#:    severity or status changing still is, and that is the drift a digest is for;
#:  * a tally in the engine's "N thing(s)" idiom ("3 package update(s) available").
#: A bare number stays (a port, a CIDR, a version, an account id, a CVE id, an AZ such
#: as "us-east-1d"): that is what the finding is about, and changing it is drift.
_VOLATILE = [
    (re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
                r"(?:Z|[+-]\d{2}:?\d{2})?)?\b"), "<time>"),
    (re.compile(r"(?<![-\w.])\d+(?:\.\d+)?(?:\s*|-)(?:years?|yrs?|y|months?|weeks?|w|"
                r"days?|d|hours?|hrs?|h|minutes?|mins?|min|m|seconds?|secs?|s)\b",
                re.IGNORECASE), "<age>"),
    (re.compile(r"\b\d+(?=\s+(?:[\w-]+\s+){0,2}[\w-]+\(s\))"), "<n>"),
]


def normalize_message(message: str) -> str:
    """A finding's message with its volatile quantities replaced (see ``_VOLATILE``)."""
    text = message or ""
    for pattern, token in _VOLATILE:
        text = pattern.sub(token, text)
    return text


def _fingerprint(severity: str, message: str, result_status: str = "") -> str:
    """Hash of what a finding IS: its severity, its status (FAIL/WARN) and its message
    with the volatile quantities normalised away. A change means config drift on an
    existing exposure (severity bump, policy widened), emitted as MUTATED rather than
    resolve+recreate.

    WHY NORMALISED (review R-55). The message is the only place a check states the
    substance of its finding (which ports, which principals, which volumes), so a
    severity-and-status-only fingerprint would miss real drift. But many messages also
    say how OLD the thing is ("is 212 days old", "stopped for 34 days"), and that text
    changes on every scan of an unchanged estate: every such finding was MUTATED on
    every scan, and a digest set to ``only_on_material_change`` fired every time."""
    raw = f"{severity or ''}||{result_status or ''}||{normalize_message(message)}"
    return f"{FINGERPRINT_VERSION}:" + hashlib.sha1(
        raw.encode("utf-8", "replace")).hexdigest()


def _is_current_fingerprint(fp: Optional[str]) -> bool:
    return bool(fp) and str(fp).startswith(FINGERPRINT_VERSION + ":")


#: The phrase every engine NOT-EVALUATED marker carries ("NOT EVALUATED - <reason>",
#: "<CHECK> NOT EVALUATED - ...", "Tag policies NOT EVALUATED - ..."). Such a row is the
#: engine stating it could NOT judge the check (a denied or failed read, a setting it
#: could not resolve): a coverage statement, never a finding and never evidence that
#: the check ran.
NOT_EVALUATED_MARK = "NOT EVALUATED"

#: ``record_scan``'s default: no qualified grade was supplied, derive one from the score.
GRADE_FROM_SCORE = object()
#: What the grade column holds when the scan's grade was withheld. A word, not a letter
#: and not a dash, so "grade withheld" is what every reader of the column prints.
GRADE_WITHHELD = "withheld"
#: ``AWSLiveScanner.run`` catches a section that raises and records it as
#: ``FAIL <SECTION>`` (check_id == section) with this message. The rows the section
#: emitted before it raised are a PARTIAL evaluation of its checks.
SECTION_ABORT_PREFIX = "Unhandled error in section"
#: The lifecycle partition of a scan that swept EVERY enabled region: the hosted fold
#: (``cnapp_service.HOSTED_REGION``) and the CLI's ``--all-regions``
#: (``aws_live_scanner.lifecycle_region``). Result rows carry no region, so a sweep's
#: regional findings are filed under this label rather than under the region the
#: scanner started in; filed there, a later scan of that one region resolved findings in
#: regions it never looked at. A sweep's coverage reaches EVERY regional partition,
#: because it looked at every region (``_covers``); a one-region scan's reaches only its
#: own, and never this one, because it cannot tell which of a sweep's findings are its.
#: A sweep that could not list the regions ran in one, and is filed as a one-region scan.
ALL_REGIONS = "all"


def _covers(coverage_region: str, finding_region: str) -> bool:
    """Whether a scan's coverage under ``coverage_region`` speaks for a finding filed
    under ``finding_region``: its own partition, and for a full sweep every regional
    partition (never ``global``, which global sections own)."""
    return (coverage_region == finding_region
            or (coverage_region == ALL_REGIONS and finding_region != "global"))


def _field(r, name: str) -> str:
    v = r.get(name, "") if isinstance(r, dict) else getattr(r, name, "")
    return "" if v is None else str(v)


def is_section_abort(r) -> bool:
    cid = _field(r, "check_id")
    return (bool(cid) and cid == _field(r, "section")
            and _field(r, "message").startswith(SECTION_ABORT_PREFIX))


def is_not_evaluated(r) -> bool:
    """A row that says a check was NOT evaluated, rather than what it found.

    Matched in any letter case: several engine markers read "NOT evaluated" or "not
    evaluated", and an exact-case match let those rows count as coverage, so a failed
    read resolved the check's open findings after all (the R-04 defect, at the sites
    the first fix could not see)."""
    return (NOT_EVALUATED_MARK.lower() in _field(r, "message").lower()
            or is_section_abort(r))


def coverage_exclusions(results: Sequence, not_evaluated: Optional[Iterable] = None) -> set:
    """The check ids this scan must NOT count as covered, even though rows carry them.

    Coverage gates auto-resolution: an open finding of a covered check that the scan did
    not re-observe is resolved. Counting every row's check_id as coverage resolved
    findings the scan never looked at, three ways:

      * a check the coverage ledger records as not evaluated (``not_evaluated``, the
        payload's ``coverage.not_evaluated``: check_id -> reason);
      * a check with any NOT-EVALUATED marker row (the denial helpers emit the denied
        check's OWN id, as INFO or WARN). A marker excludes the whole check: most name a
        generic resource ("ec2", "all-buckets", "coverage"), and a hosted fold merges
        regions, so a per-resource exclusion would still resolve the region it missed.
        The cost is conservative (a marker that recurs holds that check's other
        findings open until it clears), never a false resolve. It is per SCAN, not per
        region: a result row carries no region, so in a multi-region sweep a read
        denied in us-east-1 also holds open the findings of a clean eu-west-1
        evaluation of the same check. Resolving those would need the region the
        rows do not carry, and would resolve us-east-1's with them
        (tests/test_review_followups.py pins it);
      * every check of a section that aborted part-way (``FAIL <SECTION>``): the rows it
        emitted before raising cover a prefix of its resources, not all of them.
    """
    excl = {str(c) for c in (not_evaluated or ()) if c}
    aborted = set()
    for r in results:
        cid = _field(r, "check_id")
        if not cid:
            continue
        if is_section_abort(r):
            aborted.add(_field(r, "section"))
            excl.add(cid)
        elif is_not_evaluated(r):
            excl.add(cid)
    if aborted:
        excl |= {_field(r, "check_id") for r in results
                 if _field(r, "section") in aborted and _field(r, "check_id")}
    return excl


#: The engine's grammar for a listing that SUCCEEDED and came back empty: "No Lambda
#: functions in this region", "No EFS file systems found". Only an INFO/WARN row in this
#: form is read as one; a FAIL ("No AWS Config recorders found") is a finding about the
#: thing that is missing, never a statement that an inventory is empty.
EMPTY_INVENTORY_RE = re.compile(r"^No\s.*?(?:\sfound\b|\sin this region\b)")


def is_empty_inventory(r) -> bool:
    """A row stating the scan LISTED an inventory and found it empty (review R-80)."""
    return (_field(r, "status") in ("INFO", "WARN") and not is_not_evaluated(r)
            and bool(EMPTY_INVENTORY_RE.match(_field(r, "message"))))


def vacuous_coverage(results: Sequence, covers, unevaluated: Iterable = ()) -> set:
    """The check ids an empty inventory decided without emitting a row of their own.

    Review R-80. Most sections answer an empty listing with ONE row ("No Lambda
    functions in this region", under LMB-01) and return, so every other check that
    iterates that listing emits nothing. Coverage is per check id present, so those
    checks were never covered, and a finding on the last function of a region stayed
    open forever after the function was deleted.

    ``covers`` is the engine's declaration (``aws_live_scanner.EMPTY_INVENTORY_COVERS``,
    passed in like ``global_sections``; the store never imports the engine): the check
    id of an empty-listing row -> the checks that only ever run over that listing. It
    is a declaration rather than a family-prefix rule because a prefix is not an
    inventory: "No RDS instances" says nothing about RDS snapshots, and several
    sections read a second inventory whose failures are silent.

    An empty listing counts only when nothing in the scan says the listing, or any
    check it would decide, went unread. The group (the row's own check id plus what it
    covers) contributes nothing when, anywhere in the scan:
      * a member is in ``unevaluated`` (``coverage_exclusions``: the ledger, a NOT
        EVALUATED marker, an aborted section);
      * a member carries a "not evaluated" row in any letter case (several engine
        markers are written "NOT evaluated" or "not evaluated");
      * the row's section aborted;
      * a row of the same check id names the same generic resource ("eks", "elb") and
        is NOT itself an empty listing. That is how a listing that failed in another
        region reads in a hosted fold, which merges regions: an unmarked
        ``WARN EKS-01 eks <error>`` beside ``INFO EKS-01 eks No EKS clusters`` means
        one region could not list, so the empty one cannot speak for the account.
    Returns ``{(section, check_id)}``."""
    if not covers:
        return set()
    excl = set(unevaluated or ())
    aborted = {_field(r, "section") for r in results if is_section_abort(r)}
    groups = {}
    for r in results:
        cid = _field(r, "check_id")
        if cid in covers and is_empty_inventory(r):
            groups.setdefault((_field(r, "section"), cid), set()).add(_field(r, "resource"))
    if not groups:
        return set()
    marked = {_field(r, "check_id") for r in results
              if "not evaluated" in _field(r, "message").lower()}
    out = set()
    for (section, cid), resources in groups.items():
        members = {cid} | set(covers[cid])
        if section in aborted or members & excl or members & marked:
            continue
        if any(_field(r, "check_id") == cid and _field(r, "resource") in resources
               and not is_empty_inventory(r) for r in results):
            continue
        out |= {(section, c) for c in covers[cid]}
    return out


def severity_counts(results: Sequence) -> Dict[str, int]:
    """Count FAIL results by severity for a scan-summary row."""
    c = {"crit": 0, "high": 0, "med": 0, "low": 0, "info": 0}
    bucket = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med",
              "LOW": "low", "INFO": "info"}
    for r in results:
        if getattr(r, "status", "") == "FAIL":
            k = bucket.get(getattr(r, "severity", ""), None)
            if k:
                c[k] += 1
    return c


_DDL = """
CREATE TABLE IF NOT EXISTS findings(
  account TEXT NOT NULL, finding_key TEXT NOT NULL, key_version INTEGER NOT NULL DEFAULT 1,
  region TEXT NOT NULL DEFAULT 'global', check_id TEXT NOT NULL, section TEXT,
  resource TEXT NOT NULL, message TEXT, severity TEXT NOT NULL, result_status TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved')),
  first_seen_scan TEXT, first_seen_epoch INTEGER NOT NULL, first_seen_iso TEXT NOT NULL,
  last_seen_scan  TEXT, last_seen_epoch  INTEGER NOT NULL, last_seen_iso  TEXT NOT NULL,
  resolved_epoch INTEGER, times_seen INTEGER NOT NULL DEFAULT 1, reopen_count INTEGER NOT NULL DEFAULT 0,
  last_scan_id TEXT NOT NULL, fingerprint TEXT,
  PRIMARY KEY(account, finding_key));
CREATE INDEX IF NOT EXISTS ix_find_status ON findings(account,status);
CREATE INDEX IF NOT EXISTS ix_find_scope  ON findings(account,region,check_id);

CREATE TABLE IF NOT EXISTS finding_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, account TEXT NOT NULL, finding_key TEXT NOT NULL,
  scan_id TEXT NOT NULL, ts_epoch INTEGER NOT NULL, from_status TEXT, to_status TEXT NOT NULL,
  severity TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS ix_evt_key ON finding_events(account,finding_key,ts_epoch);

CREATE TABLE IF NOT EXISTS waivers(
  id INTEGER PRIMARY KEY AUTOINCREMENT, match_type TEXT NOT NULL CHECK(match_type IN ('exact','glob')),
  finding_key TEXT, account TEXT NOT NULL DEFAULT '*', region TEXT NOT NULL DEFAULT '*',
  check_glob TEXT, resource_glob TEXT, approver TEXT NOT NULL, reason TEXT NOT NULL,
  created_epoch INTEGER NOT NULL, expires_epoch INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_waiver_live ON waivers(revoked,expires_epoch);

CREATE TABLE IF NOT EXISTS scans(
  scan_id TEXT PRIMARY KEY, account TEXT NOT NULL, region TEXT, ts_epoch INTEGER NOT NULL, ts_iso TEXT NOT NULL,
  posture_score REAL NOT NULL, grade TEXT, crit INTEGER DEFAULT 0, high INTEGER DEFAULT 0,
  med INTEGER DEFAULT 0, low INTEGER DEFAULT 0, info INTEGER DEFAULT 0, total_open INTEGER DEFAULT 0,
  new_count INTEGER DEFAULT 0, resolved_count INTEGER DEFAULT 0, reopened_count INTEGER DEFAULT 0,
  suppressed_count INTEGER DEFAULT 0, scanner_version TEXT);

CREATE TABLE IF NOT EXISTS scan_coverage(
  scan_id TEXT NOT NULL, account TEXT NOT NULL, region TEXT NOT NULL, check_id TEXT NOT NULL,
  PRIMARY KEY(scan_id,account,region,check_id));

-- ── MCP tool surface (slice 3.3) ─────────────────────────────────────────────
-- One row per AgentCore Gateway: a digest of everything CONFIGURATION says decides
-- the agent's tool surface. A change to the digest between scans is a change to who
-- supplies the tools, which is the half of a rug pull the account can see. The half
-- it cannot -- the same server serving different tools -- is why MCP-04 exists, and
-- why this table is an anchor rather than an answer.
CREATE TABLE IF NOT EXISTS applications(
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
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
-- Name uniqueness is PER WORKSPACE, mirroring custom_controls: two tenants may
-- each run an application called "Payments" and neither should block the other.
CREATE UNIQUE INDEX IF NOT EXISTS ix_app_ws_name ON applications(workspace_id, name);
CREATE INDEX IF NOT EXISTS ix_app_ws ON applications(workspace_id);

CREATE TABLE IF NOT EXISTS custom_controls(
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
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
-- Name uniqueness is PER WORKSPACE, not global: two tenants may each have a
-- control called "Public buckets" and neither should block the other.
CREATE UNIQUE INDEX IF NOT EXISTS ix_cc_ws_name ON custom_controls(workspace_id, name);
CREATE INDEX IF NOT EXISTS ix_cc_ws ON custom_controls(workspace_id);

-- v25: user-authored custom compliance FRAMEWORKS (per-workspace). A framework is a named
-- set of controls; each control references existing checks (native check_ids) and/or saved
-- custom controls (control_ids). Evaluated at READ TIME against the account's findings — it
-- never enters COMPLIANCE_MAP / crosswalk.json / the frozen NIST universe, and never moves a
-- native/derived framework number. controls_json holds the control list.
CREATE TABLE IF NOT EXISTS custom_frameworks(
  framework_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  controls_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
-- Name uniqueness is PER WORKSPACE (two tenants may each ship an "ACME Baseline").
CREATE UNIQUE INDEX IF NOT EXISTS ix_cf_ws_name ON custom_frameworks(workspace_id, name);
CREATE INDEX IF NOT EXISTS ix_cf_ws ON custom_frameworks(workspace_id);

-- v26: user-authored SIEM-style correlation RULES (per-workspace). A rule stitches several
-- detections sharing an entity (group_by) within a time window (window_seconds) into one
-- correlated CASE, when the cluster meets min_count + min_distinct_sources and the matcher.
-- Evaluated at READ TIME over cdr_detections; display-only (surfaces cases, never moves the
-- FAIL-only posture score), and it never touches the byte-frozen attack-path enumerator.
CREATE TABLE IF NOT EXISTS correlation_rules(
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
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ix_corr_ws_name ON correlation_rules(workspace_id, name);
CREATE INDEX IF NOT EXISTS ix_corr_ws ON correlation_rules(workspace_id);

-- v27: the multi-cloud scope model (docs/MULTICLOUD_ROADMAP.md F4, hub/cnapp_scopes.py).
-- A SCOPE is the unit MonitorCloud scans and bills: an Azure subscription, a GCP project, an
-- OCI tenancy, an Alibaba account, a Kubernetes cluster. AWS accounts are scopes too, but
-- they stay in `accounts` and are PROJECTED as scopes at read time: one source of truth,
-- and the account lifecycle (onboarding, health, workspace_accounts) is untouched. So
-- these tables hold every OTHER provider, and the CHECKs say so.
--
-- A CONNECTION is how MonitorCloud reaches a root scope: provider + sovereign environment +
-- auth method + a credential held only as a secret REF (never a value). scope_closure
-- holds every ancestor/descendant pair so "everything under this management group" is
-- one indexed lookup; workspace_scopes binds a scope (and, through the closure, its
-- subtree) to exactly one workspace. BIGINT twins in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS cloud_connections(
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
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ix_conn_root ON cloud_connections(root_scope_uid);
CREATE INDEX IF NOT EXISTS ix_conn_ws ON cloud_connections(workspace_id);

CREATE TABLE IF NOT EXISTS scopes(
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
  first_seen_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_scope_conn ON scopes(connection_id);
CREATE INDEX IF NOT EXISTS ix_scope_parent ON scopes(parent_uid);

CREATE TABLE IF NOT EXISTS scope_closure(
  ancestor_uid TEXT NOT NULL REFERENCES scopes(scope_uid),
  descendant_uid TEXT NOT NULL REFERENCES scopes(scope_uid),
  depth INTEGER NOT NULL,
  PRIMARY KEY(ancestor_uid, descendant_uid));
CREATE INDEX IF NOT EXISTS ix_closure_desc ON scope_closure(descendant_uid);

CREATE TABLE IF NOT EXISTS workspace_scopes(
  scope_uid TEXT PRIMARY KEY REFERENCES scopes(scope_uid),
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_wsscope_ws ON workspace_scopes(workspace_id);

-- v28: scan jobs for non-AWS scopes. scan_jobs stays keyed to `accounts` (AWS keeps its
-- own lifecycle, as in v27), so another cloud's scope queues here. heartbeat_at is the
-- lease, on both tables: a worker renews it while it scans, and a job whose heartbeat
-- stopped is failed by the reaper, so a worker that died mid-scan no longer strands its
-- scope (before v28, scans_due skipped an account with a 'running' job forever).
CREATE TABLE IF NOT EXISTS scope_jobs(
  job_id TEXT PRIMARY KEY,
  scope_uid TEXT NOT NULL REFERENCES scopes(scope_uid),
  status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','error')),
  requested_by TEXT,
  queued_at INTEGER NOT NULL, started_at INTEGER, finished_at INTEGER, heartbeat_at INTEGER,
  findings_count INTEGER NOT NULL DEFAULT 0, error TEXT);
CREATE INDEX IF NOT EXISTS ix_scope_job_scope ON scope_jobs(scope_uid, queued_at);
CREATE INDEX IF NOT EXISTS ix_scope_job_status ON scope_jobs(status);
-- v32: ux_scope_job_outstanding, UNIQUE(scope_uid) WHERE status IN ('queued','running'),
-- created by cnapp_backend.migrate after de-duplication, like ux_scan_job_outstanding.

-- v29: an admin-consent request (hub/cnapp_consent.py). `state` is the nonce the consent
-- redirect carries back; it is the ONLY thing that binds a tenant to a workspace, so it is
-- single-use (used_at), expires, and belongs to the workspace that asked for it.
CREATE TABLE IF NOT EXISTS consent_requests(
  state TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  provider TEXT NOT NULL CHECK(provider IN ('azure','gcp','oracle','alibaba','kubernetes')),
  environment TEXT NOT NULL,
  created_by TEXT,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  used_at INTEGER, connection_id TEXT);
CREATE INDEX IF NOT EXISTS ix_consent_ws ON consent_requests(workspace_id);

-- v30: every scope's graph as rows (hub/cnapp_estate.py), so the estate is read without
-- parsing whole scan payloads. A scope's rows are replaced whole when its graph changes;
-- `version` moves only then (`digest` says whether it did), and a materialised estate
-- records the versions it was computed from. scope_uid is an AWS account id or a
-- cnapp_ref scope uid, so there is no foreign key: AWS accounts are not in `scopes`.
CREATE TABLE IF NOT EXISTS graph_scopes(
  scope_uid TEXT PRIMARY KEY,
  version INTEGER NOT NULL, digest TEXT NOT NULL,
  node_count INTEGER NOT NULL, edge_count INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS graph_nodes(
  scope_uid TEXT NOT NULL, node_id TEXT NOT NULL, kind TEXT NOT NULL,
  props_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(scope_uid, node_id));
CREATE TABLE IF NOT EXISTS graph_edges(
  scope_uid TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL,
  props_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(scope_uid, src, dst, kind));

-- v30: the materialised estate, one row per workspace ('*' on a single-tenant hub), and
-- the job that recomputes it. The job row coalesces: a scan that lands while the job
-- runs bumps requested_seq past claimed_seq, so the job runs once more when it finishes
-- instead of once per scan.
CREATE TABLE IF NOT EXISTS estate_results(
  workspace_id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL, computed_at INTEGER NOT NULL, payload_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS estate_jobs(
  workspace_id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','error')),
  requested_seq INTEGER NOT NULL DEFAULT 1, claimed_seq INTEGER NOT NULL DEFAULT 0,
  requested_at INTEGER NOT NULL, started_at INTEGER, heartbeat_at INTEGER,
  finished_at INTEGER, error TEXT);
CREATE INDEX IF NOT EXISTS ix_estate_job_status ON estate_jobs(status);

-- v31: failed sign-ins (hub/cnapp_authn.py, review R-03). One row per throttle key:
-- "user:<username>" for an account (known or not, so the reply never depends on
-- whether it exists) and "src:<address>" for a client. Checked BEFORE any credential
-- is verified, so a locked key gets the same reply whether the password is right or
-- wrong. strikes escalates an account's lock; a source's lock does not escalate.
CREATE TABLE IF NOT EXISTS app_auth_throttle(
  key TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL,
  locked_until INTEGER NOT NULL DEFAULT 0,
  strikes INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS mcp_surface(
  account TEXT NOT NULL, gateway_arn TEXT NOT NULL, gateway_name TEXT,
  fingerprint TEXT NOT NULL, federated_endpoints TEXT NOT NULL DEFAULT '[]',
  target_count INTEGER NOT NULL DEFAULT 0,
  first_seen_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL,
  last_changed_epoch INTEGER, change_count INTEGER NOT NULL DEFAULT 0,
  last_scan_id TEXT,
  PRIMARY KEY(account, gateway_arn));
CREATE INDEX IF NOT EXISTS ix_mcp_acct ON mcp_surface(account);

CREATE TABLE IF NOT EXISTS principal_usage(
  account TEXT NOT NULL, arn TEXT NOT NULL, source TEXT,
  last_used_epoch INTEGER, last_used_iso TEXT, dormant INTEGER,
  granted_services INTEGER, used_services INTEGER, unused_services_json TEXT, unused_actions_json TEXT,
  window_days INTEGER, collected_epoch INTEGER, slad_job_status TEXT, error_json TEXT,
  PRIMARY KEY(account,arn));

-- ── onboarding plane (Phase 8): the hosted multi-account control plane ────────
-- These hold METADATA ONLY (never customer workload data) and are managed by
-- cnapp_registry.AccountRegistry, not StateStore. All *_at/*_epoch are epoch
-- seconds (BIGINT twins in aws_state_dialect.POSTGRES_DDL).
CREATE TABLE IF NOT EXISTS accounts(
  account_id TEXT PRIMARY KEY CHECK(length(account_id)=12),
  alias TEXT NOT NULL DEFAULT '', org_id TEXT,
  onboarding_method TEXT NOT NULL DEFAULT 'manual' CHECK(onboarding_method IN ('single','org','manual')),
  onboarding_status TEXT NOT NULL DEFAULT 'pending' CHECK(onboarding_status IN ('pending','active','denied','disabled')),
  role_arn TEXT NOT NULL DEFAULT '', external_id_ref TEXT,
  enabled_regions TEXT NOT NULL DEFAULT '[]', scan_schedule TEXT,
  health TEXT NOT NULL DEFAULT 'unknown' CHECK(health IN ('unknown','validating','healthy','degraded','unauthorized')),
  health_detail TEXT,
  last_scan_at INTEGER, first_seen_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_acct_org ON accounts(org_id);
CREATE INDEX IF NOT EXISTS ix_acct_health ON accounts(health);

CREATE TABLE IF NOT EXISTS scan_jobs(
  job_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(account_id),
  status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','error')),
  started_at INTEGER, finished_at INTEGER, findings_count INTEGER NOT NULL DEFAULT 0, error TEXT,
  heartbeat_at INTEGER);
CREATE INDEX IF NOT EXISTS ix_job_acct ON scan_jobs(account_id, started_at);
CREATE INDEX IF NOT EXISTS ix_job_status ON scan_jobs(status);
-- v32 (review R-31): ux_scan_job_outstanding, UNIQUE(account_id) WHERE status IN
-- ('queued','running'), so two schedulers can never queue two scans of one account. It
-- is NOT created here: on a database that already holds such duplicates this script would
-- fail. cnapp_backend.migrate fails all but one of them, then creates it (both tables,
-- see aws_state_dialect.OUTSTANDING_JOB_INDEXES).

CREATE TABLE IF NOT EXISTS connection_health(
  account TEXT NOT NULL, role_arn TEXT NOT NULL, region TEXT NOT NULL DEFAULT 'us-east-1',
  org_mode INTEGER NOT NULL DEFAULT 0,
  health TEXT NOT NULL CHECK(health IN ('validating','healthy','degraded','unauthorized')),
  observed_account TEXT, last_error_code TEXT, last_detail TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  last_validated_epoch INTEGER NOT NULL, last_validated_iso TEXT NOT NULL, next_due_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, role_arn));
CREATE INDEX IF NOT EXISTS ix_conn_due ON connection_health(next_due_epoch);

-- ── connector framework (Phase-2 workflow plane): outbound notifications to the ──
-- OPERATOR'S OWN tools (Jira/Slack/PagerDuty/Splunk/webhook). Metadata ONLY —
-- connector settings + a secret REFERENCE (never plaintext) + a delivery audit
-- log. Makes NO AWS call against any scanned account (read-only-on-targets holds).
-- Managed by cnapp_connectors.ConnectorStore. BIGINT twins in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS connectors(
  connector_id TEXT PRIMARY KEY,
  type TEXT NOT NULL __CONNECTOR_TYPE_CHECK__,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  config_json TEXT NOT NULL DEFAULT '{}',
  secret_ref TEXT,
  created_by TEXT,
  last_test_at INTEGER, last_test_status TEXT, last_test_detail TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  workspace_id TEXT);
-- v59: the name is unique per workspace. Its index (ix_conn_ws_name) is created by
-- aws_state_dialect.CONNECTOR_NAME_UPGRADE on every open, after workspace_id is added
-- to a table that predates it. The hub-wide ix_conn_name is dropped there.

CREATE TABLE IF NOT EXISTS connector_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_id TEXT NOT NULL REFERENCES connectors(connector_id) ON DELETE CASCADE,
  name TEXT, enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 100,
  min_severity TEXT NOT NULL DEFAULT 'HIGH' CHECK(min_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
  check_glob TEXT, section TEXT, account_glob TEXT NOT NULL DEFAULT '*',
  on_attack_path INTEGER, status_filter TEXT NOT NULL DEFAULT 'FAIL',
  dedup_window_sec INTEGER, options_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_rule_conn ON connector_rules(connector_id, enabled);

CREATE TABLE IF NOT EXISTS notification_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
  dedup_key TEXT NOT NULL, rule_id INTEGER, account TEXT NOT NULL, check_id TEXT,
  finding_key TEXT,
  state TEXT NOT NULL DEFAULT 'open' CHECK(state IN ('open','resolved')),
  kind TEXT, fingerprint TEXT,
  first_notified_epoch INTEGER, last_notified_epoch INTEGER,
  notify_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sent','failed','skipped')),
  attempts INTEGER NOT NULL DEFAULT 0, http_status INTEGER, error TEXT, external_ref TEXT,
  created_at INTEGER NOT NULL, sent_at INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS ix_notify_dedup ON notification_log(connector_id, dedup_key);
CREATE INDEX IF NOT EXISTS ix_notify_status ON notification_log(connector_id, status);
CREATE INDEX IF NOT EXISTS ix_notify_acct ON notification_log(account);
CREATE INDEX IF NOT EXISTS ix_notify_created ON notification_log(created_at);

-- ── drift-digest delivery ledger (continuous scheduled scanning) ──────────────
-- One row per (connector, account, window) summary sent — exactly-once via the
-- UNIQUE index (claim-then-send), SEPARATE from the per-finding notification_log so
-- its hot queries (plan/resolve_stale) stay digest-unaware. BIGINT twins in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS digest_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
  digest_key TEXT NOT NULL, account TEXT NOT NULL, scan_id TEXT NOT NULL, window_id TEXT NOT NULL,
  new_count INTEGER NOT NULL DEFAULT 0, resolved_count INTEGER NOT NULL DEFAULT 0,
  reopened_count INTEGER NOT NULL DEFAULT 0, posture_delta REAL, material INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sent','failed','skipped')),
  attempts INTEGER NOT NULL DEFAULT 0, http_status INTEGER, error TEXT, external_ref TEXT,
  created_at INTEGER NOT NULL, sent_at INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS ix_digest_dedup ON digest_log(connector_id, digest_key);
CREATE INDEX IF NOT EXISTS ix_digest_acct ON digest_log(account);
CREATE INDEX IF NOT EXISTS ix_digest_created ON digest_log(created_at);

-- ── external-vuln ingest plane (SARIF/CycloneDX/SPDX) ─────────────────────────
-- Durable, own-once inventory of externally-reported CVEs, ranked by ACTUAL
-- attack-path reachability (not raw CVSS). Read-only on scanned targets: rows are
-- built purely from uploaded docs + the account's stored graph_full. One owned row
-- per (account, node_id, cve); N reporters = a sources set-union. BIGINT twins in
-- aws_state_dialect.POSTGRES_DDL. Managed by StateStore (ingest_* helpers).
CREATE TABLE IF NOT EXISTS ingest_docs(
  doc_id TEXT PRIMARY KEY, account TEXT NOT NULL,
  source_format TEXT NOT NULL CHECK(source_format IN ('sarif','cyclonedx','spdx')),
  source_tool TEXT, target_resource TEXT, resolved_node TEXT,
  finding_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ingested'
    CHECK(status IN ('ingested','unmapped','rejected')),
  error TEXT, ingested_epoch INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_ingdoc_acct ON ingest_docs(account, ingested_epoch);

CREATE TABLE IF NOT EXISTS ingested_vulns(
  account TEXT NOT NULL, node_id TEXT NOT NULL, cve TEXT NOT NULL,
  node_kind TEXT, package TEXT, installed_version TEXT, fixed_version TEXT,
  severity TEXT, cvss_base REAL, epss REAL, kev INTEGER NOT NULL DEFAULT 0,
  exploit_available TEXT, sources_json TEXT NOT NULL DEFAULT '[]',
  suppressed INTEGER NOT NULL DEFAULT 0,
  reachable_from_internet INTEGER NOT NULL DEFAULT 0,
  on_attack_path INTEGER NOT NULL DEFAULT 0,
  reaches_crown INTEGER NOT NULL DEFAULT 0,
  terminal_kinds_json TEXT NOT NULL DEFAULT '[]',
  priority_score INTEGER NOT NULL DEFAULT 0, priority_band TEXT,
  driving_path TEXT, mapping_status TEXT NOT NULL DEFAULT 'resolved',
  first_ingested_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL, doc_id TEXT,
  PRIMARY KEY(account, node_id, cve));
CREATE INDEX IF NOT EXISTS ix_ingv_rank    ON ingested_vulns(account, priority_score);
CREATE INDEX IF NOT EXISTS ix_ingv_kevpath ON ingested_vulns(account, kev, on_attack_path);

-- ── SAST ingest (CodeQL / Semgrep SARIF). A code-level weakness, not an advisory:
-- keyed by (account, node_id, weakness_id) where weakness_id is tool+rule+location.
-- Bound to the resource the code DEPLOYS to via the same resolve_owner path the CVE
-- lane uses. Verdict columns (on_attack_path/reaches_crown/...) are written AFTER the
-- reachability re-run, exactly like ingested_vulns. BIGINT twins in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS sast_findings(
  account TEXT NOT NULL, node_id TEXT NOT NULL, weakness_id TEXT NOT NULL,
  node_kind TEXT, rule_id TEXT NOT NULL, rule_name TEXT, message TEXT,
  severity TEXT, cvss_base REAL, cwe TEXT, location TEXT, start_line INTEGER,
  source_tool TEXT NOT NULL, sources_json TEXT NOT NULL DEFAULT '[]',
  suppressed INTEGER NOT NULL DEFAULT 0,
  reachable_from_internet INTEGER NOT NULL DEFAULT 0,
  on_attack_path INTEGER NOT NULL DEFAULT 0,
  reaches_crown INTEGER NOT NULL DEFAULT 0,
  priority_score INTEGER NOT NULL DEFAULT 0, priority_band TEXT,
  mapping_status TEXT NOT NULL DEFAULT 'resolved',
  first_ingested_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL, doc_id TEXT,
  code_reachable INTEGER,
  status TEXT, vendor_json TEXT,
  PRIMARY KEY(account, node_id, weakness_id));
CREATE INDEX IF NOT EXISTS ix_sast_rank ON sast_findings(account, priority_score);
CREATE INDEX IF NOT EXISTS ix_sast_cwe  ON sast_findings(account, cwe);

-- ── CDR-lite detection ingest (GuardDuty / Security Hub ASFF / CloudTrail anomaly) ──
-- Durable, dedup-by-id store of live detection events folded onto the account's stored
-- graph_full as THREAT_ON annotations, ranked by ACTUAL attack-path reachability. A
-- detection ON an internet→crown/admin path or directly on a crown store is an
-- incident. Read-only on scanned targets. One row per (account, detection_id);
-- re-streaming preserves first_seen (MIN). BIGINT twins in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS cdr_detections(
  account TEXT NOT NULL, detection_id TEXT NOT NULL,
  source TEXT NOT NULL, type TEXT, title TEXT,
  node_id TEXT, node_kind TEXT, node_key TEXT,
  mapping_status TEXT NOT NULL DEFAULT 'resolved',
  severity REAL, band TEXT,
  on_attack_path INTEGER NOT NULL DEFAULT 0,
  reaches_crown INTEGER NOT NULL DEFAULT 0,
  hits_crown INTEGER NOT NULL DEFAULT 0,
  reachable_from_internet INTEGER NOT NULL DEFAULT 0,
  incident INTEGER NOT NULL DEFAULT 0,
  priority_score INTEGER NOT NULL DEFAULT 0, priority_band TEXT,
  driving_path TEXT, archived INTEGER NOT NULL DEFAULT 0,
  first_seen_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, detection_id));
CREATE INDEX IF NOT EXISTS ix_cdr_rank     ON cdr_detections(account, priority_score);
CREATE INDEX IF NOT EXISTS ix_cdr_incident ON cdr_detections(account, incident);

-- ── multi-tenancy plane (Phase-4 Slice-1): workspaces + membership + binding ──
-- A workspace is a tenant org (the MSSP unit of isolation). Every account is bound to
-- exactly one workspace via workspace_accounts (account_id PK). workspace_members is a
-- directory of who belongs to a workspace (the injected current_principal hook is the
-- request-time RBAC authority — IdP claims — but this table backs member management +
-- a DB fallback). platform_admins are platform (MSSP) operators who transcend tenants.
-- A ws-default workspace is seeded in backend_for and every pre-existing account
-- backfilled into it (single-tenant deployments keep working unchanged). BIGINT twins
-- in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS workspaces(
  workspace_id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  slug TEXT,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','archived')),
  plan TEXT,
  -- v20: opt-in entitlement for the owned eBPF runtime-sensor SKU (0=off, the default).
  owned_sensor_enabled INTEGER NOT NULL DEFAULT 0,
  -- v21: opt-in entitlement for remediation WRITE-MODE (0=off, the default). Crosses the
  -- read-only charter, so it is off unless a workspace admin deliberately enables it.
  remediation_write_enabled INTEGER NOT NULL DEFAULT 0,
  -- v22: opt-in entitlement for the K8s admission webhook (in-cluster component; 0=off).
  admission_webhook_enabled INTEGER NOT NULL DEFAULT 0,
  -- v23: opt-in entitlement for DEEP-CONTENT DSPM (a scoped sampler reads object bytes;
  -- crosses the read-only charter, so 0=off unless a workspace admin enables it).
  deep_dspm_enabled INTEGER NOT NULL DEFAULT 0,
  -- v24: opt-in entitlement for the AI-runtime-detection VERDICT lane (a sibling runtime
  -- detector pushes content-blind verdicts inbound; 0=off unless a workspace admin enables it).
  aidr_ingest_enabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ix_ws_slug ON workspaces(slug);

CREATE TABLE IF NOT EXISTS workspace_members(
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  principal TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'auditor'
       CHECK(role IN ('auditor','viewer','ingest','analyst','admin')),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','invited','disabled')),
  added_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(workspace_id, principal));
CREATE INDEX IF NOT EXISTS ix_wsmem_principal ON workspace_members(principal);

CREATE TABLE IF NOT EXISTS workspace_accounts(
  account_id TEXT PRIMARY KEY REFERENCES accounts(account_id),
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_wsacct_ws ON workspace_accounts(workspace_id);

-- v9: connector→workspace binding (multi-tenancy). connector_id PK => exactly one
-- workspace per connector; connector_rules/notification_log/digest_log inherit it via
-- their connector_id FK. Backfilled to ws-default in _seed_default_workspace.
CREATE TABLE IF NOT EXISTS connector_workspace(
  connector_id TEXT PRIMARY KEY REFERENCES connectors(connector_id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_connws_ws ON connector_workspace(workspace_id);

CREATE TABLE IF NOT EXISTS platform_admins(
  principal TEXT PRIMARY KEY, created_at INTEGER NOT NULL);

-- ── v11: local authentication (authn only; authz stays workspace_members ──────
-- `app_user.username` IS the `principal` string used by workspace_members and
-- platform_admins, deliberately: a login must not introduce a second identity
-- concept that has to be kept in step with the directory that already decides what
-- a caller may do.
--
-- app_session stores the SHA-256 FINGERPRINT of the bearer token, never the token.
-- A dump of this table — a backup, a support export, a read-only SQL grant — then
-- yields nothing anyone can present as a live session. Same reasoning as a password
-- hash, applied to the credential that is actually sent on every request.
CREATE TABLE IF NOT EXISTS app_user(
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
  must_change_password INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  last_login_at INTEGER);

CREATE TABLE IF NOT EXISTS app_session(
  fingerprint TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_session_user ON app_session(username);
CREATE INDEX IF NOT EXISTS ix_session_exp  ON app_session(expires_at);

-- ── v12: TOTP second factor ──────────────────────────────────────────────────
-- SEPARATE TABLES, not columns on app_user, deliberately. `migrate()` replays the
-- DDL with CREATE TABLE IF NOT EXISTS, which adds tables to an existing database
-- but never adds a COLUMN to one that already exists — so bolting these onto
-- app_user would work on a fresh install and silently do nothing on an upgrade.
-- A new table needs no ALTER machinery and keeps the second factor separable from
-- the credential, which is also the better model: disabling 2FA is a DELETE.
--
-- last_counter is the replay guard. A TOTP code stays valid for its whole time
-- step, so without recording the counter that was accepted, the same six digits
-- work again for up to 90 seconds — long enough for someone who read them over a
-- shoulder.
CREATE TABLE IF NOT EXISTS app_totp(
  username TEXT PRIMARY KEY,
  secret TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  last_counter INTEGER NOT NULL DEFAULT -1,
  enrolled_at INTEGER,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);

-- Single-use fallbacks for a lost or wiped phone. Stored as SHA-256 fingerprints,
-- like session tokens and for the same reason. Without these, losing the phone
-- locks the account permanently — and for the FIRST administrator there is nobody
-- to ask for a reset.
CREATE TABLE IF NOT EXISTS app_recovery_code(
  fingerprint TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_recovery_user ON app_recovery_code(username);

-- ── usage metering ledger (append-only, exactly-once via UNIQUE) ──────────────
-- Billable dimension = accounts under management (account.active gauge, one row per
-- account per billing period); account.onboarded + scan.completed recorded for
-- observability. `period` = 'YYYY-MM' (stored, so GROUP BY is pure ANSI). Fail-open:
-- a metering write never breaks a scan/onboard/ingest; dropped rows self-heal via the
-- idempotent reconcile job. BIGINT twins in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS usage_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id TEXT NOT NULL, account_id TEXT,
  metric TEXT NOT NULL, event_key TEXT NOT NULL,
  quantity INTEGER NOT NULL DEFAULT 1,
  period TEXT NOT NULL, event_epoch INTEGER NOT NULL, event_iso TEXT NOT NULL,
  meta_json TEXT NOT NULL DEFAULT '{}');
CREATE UNIQUE INDEX IF NOT EXISTS ix_usage_dedup  ON usage_events(workspace_id, metric, event_key);
CREATE INDEX        IF NOT EXISTS ix_usage_rollup ON usage_events(workspace_id, period, metric);
CREATE INDEX        IF NOT EXISTS ix_usage_epoch  ON usage_events(workspace_id, event_epoch);

-- ── supply-chain ingest (Phase 4 Slice 4). Built purely from uploaded SBOM/VEX docs;
-- zero AWS calls, zero new IAM grant. Managed by StateStore (sbom_*/vex_* helpers).
-- A snapshot is a durable, diffable component set of one subject over time; its CVE set
-- is captured immutably so a diff never touches the mutable ingested_vulns merge. BIGINT
-- twins in aws_state_dialect.POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS sbom_snapshots(
  snapshot_id TEXT PRIMARY KEY,               -- = doc_content_id (idempotent, time-ordered)
  account TEXT NOT NULL, node_id TEXT NOT NULL, subject_key TEXT NOT NULL,
  source_format TEXT NOT NULL, source_tool TEXT,
  component_count INTEGER NOT NULL DEFAULT 0, ingested_epoch INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_sbom_subject ON sbom_snapshots(account, subject_key, ingested_epoch);

CREATE TABLE IF NOT EXISTS sbom_components(
  snapshot_id TEXT NOT NULL REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
  purl_identity TEXT NOT NULL,                -- purl minus version, canonicalized; or name@ecosystem
  name TEXT, version TEXT, ecosystem TEXT, origin TEXT, purl TEXT,
  license_raw TEXT, license_spdx TEXT, license_category TEXT,
  PRIMARY KEY(snapshot_id, purl_identity));
CREATE INDEX IF NOT EXISTS ix_sbomc_lic ON sbom_components(snapshot_id, license_category);

CREATE TABLE IF NOT EXISTS sbom_snapshot_cves(   -- immutable per-snapshot CVE set -> correct diff
  snapshot_id TEXT NOT NULL REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
  cve TEXT NOT NULL, purl_identity TEXT NOT NULL DEFAULT '*', fixed_version TEXT,
  PRIMARY KEY(snapshot_id, cve, purl_identity));

-- v46: what a CycloneDX document states beyond name/version/purl/license. Side tables,
-- so a snapshot stored before v46 simply has no row here (not stated, never empty).
CREATE TABLE IF NOT EXISTS sbom_snapshot_meta(
  snapshot_id TEXT PRIMARY KEY REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
  meta_json TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS sbom_component_detail(
  snapshot_id TEXT NOT NULL REFERENCES sbom_snapshots(snapshot_id) ON DELETE CASCADE,
  purl_identity TEXT NOT NULL, detail_json TEXT NOT NULL,
  PRIMARY KEY(snapshot_id, purl_identity));

CREATE TABLE IF NOT EXISTS vex_statements(       -- durable, bidirectional, subcomponent-scoped
  account TEXT NOT NULL, node_id TEXT NOT NULL, cve TEXT NOT NULL,
  purl_identity TEXT NOT NULL DEFAULT '*',       -- '*' = product-wide
  status TEXT NOT NULL CHECK(status IN ('not_affected','affected','fixed','under_investigation')),
  justification TEXT, vex_format TEXT NOT NULL CHECK(vex_format IN ('openvex','csaf','cyclonedx')),
  doc_id TEXT NOT NULL, first_seen_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, node_id, cve, purl_identity));
CREATE INDEX IF NOT EXISTS ix_vex_lookup ON vex_statements(account, node_id, cve);

-- ── runtime-sensor coverage inventory (EDR/CWPP) ────────────────────────────────
-- Which workloads have a healthy runtime sensor RIGHT NOW (CrowdStrike / Falco /
-- GuardDuty-Runtime / OCSF). DISTINCT from cdr_detections (a quiet, covered host fires
-- no detection): this is the coverage feed that stamps runtime_monitored on the graph
-- at read time and surfaces the workloads the EDR is blind to. One row per
-- (account, vendor, sensor_key); re-reporting bumps last_seen (idempotent). Read-only
-- on scanned targets; push-ingest only. BIGINT twins in POSTGRES_DDL.
CREATE TABLE IF NOT EXISTS edr_sensors(
  account TEXT NOT NULL, vendor TEXT NOT NULL, sensor_key TEXT NOT NULL,
  instance_id TEXT, resource_arn TEXT, ecs_task_arn TEXT,
  pod_name TEXT, pod_namespace TEXT, hostname TEXT,
  sensor_id TEXT, status TEXT, reported_last_seen TEXT,
  first_seen_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, vendor, sensor_key));
CREATE INDEX IF NOT EXISTS ix_edr_fresh ON edr_sensors(account, last_seen_epoch);

-- v20: enrolled OWNED eBPF runtime sensors (the opt-in agent SKU). Distinct from
-- edr_sensors (which models a THIRD-PARTY sensor's coverage); this is MonitorCloud's own
-- enrolled agent identity + heartbeat. token_fingerprint is a hash, never the token.
CREATE TABLE IF NOT EXISTS owned_sensors(
  account TEXT NOT NULL, sensor_id TEXT NOT NULL, workspace_id TEXT,
  hostname TEXT, platform TEXT, version TEXT, status TEXT,
  node_key TEXT, token_fingerprint TEXT,
  enrolled_epoch INTEGER NOT NULL, first_seen_epoch INTEGER NOT NULL,
  last_seen_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, sensor_id));
CREATE INDEX IF NOT EXISTS ix_owned_sensor_fresh ON owned_sensors(account, last_seen_epoch);

-- v21: remediation WRITE-MODE ledger (opt-in). The durable audit of every proposed /
-- approved / applied / reverted fix: who approved (approver + justification), when
-- (epochs), the plan, the dry-run, the result, and the revert spec. The real boto3 write
-- happens in the injected executor; this table is the system of record for it.
CREATE TABLE IF NOT EXISTS remediations(
  account TEXT NOT NULL, remediation_id TEXT NOT NULL, workspace_id TEXT,
  check_id TEXT, resource TEXT, action_type TEXT, fix_key TEXT, severity TEXT,
  status TEXT NOT NULL DEFAULT 'proposed'
    CHECK(status IN ('proposed','approved','applied','failed','reverted','skipped')),
  plan_json TEXT, dry_run_json TEXT, result_json TEXT, revert_json TEXT,
  approver TEXT, justification TEXT,
  proposed_epoch INTEGER NOT NULL, approved_epoch INTEGER,
  applied_epoch INTEGER, reverted_epoch INTEGER,
  PRIMARY KEY(account, remediation_id));
CREATE INDEX IF NOT EXISTS ix_remed_status ON remediations(account, status);

-- v22: K8s admission-webhook decision ledger (opt-in). Append-only audit of DENY/WARN
-- admission decisions (ALLOW is the norm and not stored). The in-cluster webhook forwards
-- the object; the hub decides + records here so the console shows what was blocked.
CREATE TABLE IF NOT EXISTS admission_decisions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id TEXT, cluster TEXT NOT NULL,
  namespace TEXT, kind TEXT, name TEXT, decision TEXT NOT NULL, policy_mode TEXT,
  reasons_json TEXT NOT NULL DEFAULT '[]', decided_epoch INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_admission_recent ON admission_decisions(cluster, decided_epoch);
-- v32 (review R-29): a cluster id is a label the webhook was deployed with, unique only
-- within a workspace, so the ledger is keyed by (workspace_id, cluster). Every read a tenant
-- makes filters on both. Legacy NULL-workspace rows are backfilled to ws-default in
-- cnapp_backend._seed_default_workspace, and record_admission_decision never writes one.
CREATE INDEX IF NOT EXISTS ix_admission_ws_cluster
  ON admission_decisions(workspace_id, cluster, decided_epoch);

-- v23: deep-content DSPM classifications (opt-in). One row per sampled datastore. The
-- scoped sampler reads object bytes, classifies them LOCALLY (engine.aws_dspm_content),
-- and pushes only the RESULT here — data types, per-class hit counts, and a REDACTED
-- example. Raw object content never reaches the hub. Overlays the tag/Macie inventory so
-- a bucket shows CONFIRMED (content-sampled) data classes, not merely tagged ones.
CREATE TABLE IF NOT EXISTS dspm_content(
  account TEXT NOT NULL, resource TEXT NOT NULL, workspace_id TEXT, node_id TEXT,
  sampled INTEGER NOT NULL DEFAULT 0, confidence TEXT,
  data_types_json TEXT NOT NULL DEFAULT '[]', hits_json TEXT NOT NULL DEFAULT '[]',
  first_seen_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, resource));
CREATE INDEX IF NOT EXISTS ix_dspm_content_fresh ON dspm_content(account, last_seen_epoch);

-- v24: AI-runtime-detection VERDICT ledger (opt-in). CONTENT-BLIND by construction: a
-- sibling runtime detector pushes the verdict (BLOCKED/FLAGGED/ALLOWED) + category + the
-- content-blind identity it parsed via aws_ingest_aidr — never a prompt or matched string.
-- One row per (account, detection_id); a re-push of a rolling window updates in place.
CREATE TABLE IF NOT EXISTS aidr_decisions(
  account TEXT NOT NULL, detection_id TEXT NOT NULL, workspace_id TEXT,
  detector TEXT, rule TEXT, verdict TEXT NOT NULL, severity TEXT, category TEXT,
  target TEXT, principal TEXT, reached_model INTEGER NOT NULL DEFAULT 0,
  control_held INTEGER NOT NULL DEFAULT 0, count INTEGER NOT NULL DEFAULT 1,
  first_seen TEXT, last_seen TEXT,
  first_seen_epoch INTEGER NOT NULL, last_seen_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, detection_id));
CREATE INDEX IF NOT EXISTS ix_aidr_fresh ON aidr_decisions(account, last_seen_epoch);

-- v13: the LATEST scan payload per account.
--
-- Before this the payload lived only in an InMemoryResultStore, so every screen
-- that renders a scan — Findings, Overview, Attack Paths, Inventory, Identity,
-- Compliance, Remediation, Reports — went blank when the hub restarted and
-- stayed blank until the next scan. Cloud Accounts and Vulnerabilities kept
-- working, because those two read tables, which is exactly the asymmetry that
-- made the bug hard to see.
--
-- ONE ROW PER ACCOUNT, not per scan. That matches what the in-memory store
-- always did (`get_latest`), and keeping every historical payload is a
-- different feature with a different storage answer — `scans` already holds the
-- per-scan history that the trend and MTTR screens need.
CREATE TABLE IF NOT EXISTS scan_results(
    account_id   TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    scan_id      TEXT,
    updated_at   INTEGER NOT NULL
);

"""

#: v33 (review R-54): the health of the HUB's own side of a connection, one row per
#: component (``aws.assume_role``). An ``AccessDenied`` from ``sts:AssumeRole`` reads the
#: same whether the customer's trust policy or the hub's own identity policy refused it.
#: When every account the worker tries is refused, the worker records the problem here,
#: against the hub, and leaves every customer's onboarding status alone. Kept as its own
#: script so ``cnapp_backend.migrate`` can create it on any open that finds it missing,
#: whatever the stored version stamp says.
HUB_HEALTH_DDL = """
CREATE TABLE IF NOT EXISTS hub_health(
  component TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK(status IN ('ok','failing')),
  detail TEXT,
  failing_since INTEGER,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  updated_epoch INTEGER NOT NULL);
"""
_DDL += HUB_HEALTH_DDL

#: v60 (adversarial review 2026-11-22, A-6; decided 2026-11-29): who has CLAIMED an AWS
#: account id or a root scope uid (``subject``), and whether the claim was proved.
#:
#: Onboarding used to bind the id to the first workspace that named it, with no proof of
#: control and no way to give it up. A claim is now ``pending`` until the connection
#: validates (the hub assumes the role, or reads the scope, with the trust the customer
#: deployed), and only a ``validated`` claim keeps another workspace out: the first
#: partial unique index is that rule. A pending claim that does not validate becomes
#: ``expired``; one that lost to another workspace's validation becomes ``refused``; one
#: its workspace gave up is ``released``. ``reason`` says why for all three.
#:
#: ``material_json`` is what a claim that is not the id's current holder needs in order
#: to validate later: secret REFERENCES and non-secret configuration, never a value.
#: Kept as its own script so ``cnapp_backend.migrate`` creates it on any open that finds
#: it missing, whatever the stored version stamp says. BIGINT twin in POSTGRES_DDL.
ONBOARDING_CLAIMS_DDL = """
CREATE TABLE IF NOT EXISTS onboarding_claims(
  claim_id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  provider TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  status TEXT NOT NULL DEFAULT 'pending'
         CHECK(status IN ('pending','validated','refused','expired','released')),
  reason TEXT,
  expires_at INTEGER,
  material_json TEXT NOT NULL DEFAULT '{}',
  created_by TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  validated_at INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS ix_claim_validated ON onboarding_claims(subject)
  WHERE status = 'validated';
CREATE UNIQUE INDEX IF NOT EXISTS ix_claim_live ON onboarding_claims(subject, workspace_id)
  WHERE status IN ('pending','validated');
CREATE INDEX IF NOT EXISTS ix_claim_ws ON onboarding_claims(workspace_id);
CREATE INDEX IF NOT EXISTS ix_claim_subject ON onboarding_claims(subject);
"""
_DDL += ONBOARDING_CLAIMS_DDL

#: v35 (P0.3, hub/cnapp_sso.py): single sign-on. Kept as its own script, like
#: HUB_HEALTH_DDL, so ``cnapp_backend.migrate`` creates it on any open that finds it
#: missing whatever the stored version stamp says (another branch may stamp v35 too).
#:
#:   sso_idp            an OpenID Connect provider. The client secret is a REFERENCE
#:                      (``secretsmanager://`` / ``ssm://``), never the value.
#:   sso_group_mapping  an IdP claim value -> one role in one workspace. The role CHECK
#:                      admits the four workspace roles and nothing else: no mapping can
#:                      grant platform superadmin, by schema as well as by code.
#:   sso_identity       (issuer, subject) -> the local username. ``sub`` is unique only
#:                      per issuer, so the issuer is part of the key: re-pointing a
#:                      provider at another tenant can never hand one tenant's subject
#:                      another tenant's account.
#:   sso_login_state    one row per sign-in in flight, keyed by the state's FINGERPRINT
#:                      and bound to the browser by the binding token's fingerprint. The
#:                      PKCE verifier and nonce are derived from the binding, never
#:                      stored, so a copy of this table finishes nobody's sign-in.
#:   sso_policy         one row: whether password sign-in is limited to break-glass
#:                      accounts.
SSO_DDL = """
CREATE TABLE IF NOT EXISTS sso_idp(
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
  created_by TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sso_group_mapping(
  mapping_id INTEGER PRIMARY KEY AUTOINCREMENT,
  idp_id TEXT NOT NULL REFERENCES sso_idp(idp_id),
  claim TEXT NOT NULL,
  value TEXT NOT NULL,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  role TEXT NOT NULL CHECK(role IN ('auditor','ingest','analyst','admin')),
  created_by TEXT, created_at INTEGER NOT NULL,
  UNIQUE(idp_id, claim, value, workspace_id));
CREATE INDEX IF NOT EXISTS ix_sso_map_idp ON sso_group_mapping(idp_id);
CREATE TABLE IF NOT EXISTS sso_identity(
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  idp_id TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL, last_login_at INTEGER,
  PRIMARY KEY(issuer, subject));
CREATE INDEX IF NOT EXISTS ix_sso_ident_idp ON sso_identity(idp_id);
CREATE TABLE IF NOT EXISTS sso_login_state(
  state_fp TEXT PRIMARY KEY,
  idp_id TEXT NOT NULL,
  binding_fp TEXT NOT NULL,
  return_to TEXT NOT NULL DEFAULT '/',
  source TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_sso_state_exp ON sso_login_state(expires_at);
CREATE INDEX IF NOT EXISTS ix_sso_state_src ON sso_login_state(source);
CREATE TABLE IF NOT EXISTS sso_policy(
  policy_id INTEGER PRIMARY KEY CHECK(policy_id = 1),
  sso_required INTEGER NOT NULL DEFAULT 0,
  break_glass_json TEXT NOT NULL DEFAULT '[]',
  updated_by TEXT, updated_at INTEGER NOT NULL);
"""
_DDL += SSO_DDL
#: v34 (AccuKnox parity P0.1): what the operator's ticket tracker says about a ticket a
#: connector filed. One row per delivered ticket, keyed like the ledger row it reads back.
#:
#: It is an ANNOTATION and nothing else. A ticket closed in ServiceNow does not resolve a
#: finding, does not free the notification ledger row and does not enter the lifecycle
#: store: resolution stays coverage-gated, verified by a rescan that no longer sees the
#: finding (review R-04's doctrine). What this table makes visible is the disagreement --
#: "ticket closed, finding still present" -- which is the useful thing to know.
TICKET_STATUS_DDL = """
CREATE TABLE IF NOT EXISTS ticket_status(
  connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
  dedup_key TEXT NOT NULL,
  external_ref TEXT NOT NULL,
  account TEXT NOT NULL,
  check_id TEXT,
  state TEXT NOT NULL DEFAULT 'unknown'
    CHECK(state IN ('open','in_progress','resolved','closed','unknown')),
  raw_status TEXT,
  synced_at INTEGER NOT NULL,
  error TEXT,
  PRIMARY KEY(connector_id, dedup_key));
CREATE INDEX IF NOT EXISTS ix_ticket_acct ON ticket_status(account);
"""
_DDL += TICKET_STATUS_DDL

#: v36 (AccuKnox parity P0.6): one row per scheduled report (hub/cnapp_report_schedule.py).
#: account_id NULL is the organisation report over the workspace. last_window is the
#: calendar window last claimed: one compare-and-set UPDATE claims it, so two workers never
#: send the same report twice; a failed send gives the window back for a retry.
REPORT_SCHEDULES_DDL = """
CREATE TABLE IF NOT EXISTS report_schedules(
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
  last_sent_at INTEGER,
  created_by TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_rsched_ws ON report_schedules(workspace_id);
"""
_DDL += REPORT_SCHEDULES_DDL

#: v37 (P0.11 follow-up, hub/cnapp_k8s_audit.py): what a cluster's pushed audit log says,
#: REDUCED on arrival. k8s_audit_activity keeps one last-seen time per subject (a
#: service account <ns>/<name>, or a binding <kind>/<ns>/<name>);
#: k8s_audit_coverage keeps the window each batch declared and whether the forwarder
#: said it was complete. Raw events are never stored: they can carry Secret data.
K8S_AUDIT_DDL = """
CREATE TABLE IF NOT EXISTS k8s_audit_activity(
  scope_uid TEXT NOT NULL,
  subject_kind TEXT NOT NULL CHECK(subject_kind IN ('sa','binding')),
  subject_key TEXT NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY(scope_uid, subject_kind, subject_key));
CREATE TABLE IF NOT EXISTS k8s_audit_coverage(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope_uid TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  window_end INTEGER NOT NULL,
  complete INTEGER NOT NULL DEFAULT 0,
  received_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_k8s_audit_cov ON k8s_audit_coverage(scope_uid, window_start);
"""
_DDL += K8S_AUDIT_DDL
#: v45 (P2.4, hub/cnapp_k8s_runner.py): the in-cluster runner's latest report per cluster
#: scope and subject ('cluster', a node name, an image manifest digest). ``facts_json`` is
#: what ``engine.k8s_runner.reduce_batch`` rebuilt field by field from an allowlist: never
#: a file, a certificate or a response body. A new report for a subject replaces the old.
K8S_RUNNER_DDL = """
CREATE TABLE IF NOT EXISTS k8s_runner_reports(
  scope_uid TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('cluster','node','image')),
  subject TEXT NOT NULL,
  node_ip TEXT,
  window_start INTEGER NOT NULL,
  window_end INTEGER NOT NULL,
  interval_s INTEGER NOT NULL,
  complete INTEGER NOT NULL DEFAULT 0,
  facts_json TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY(scope_uid, kind, subject));
"""
_DDL += K8S_RUNNER_DDL
#: v47 (attack surface feature 4, hub/cnapp_surface_history.py): each scope's internet-
#: facing assets across scans. ``surface_assets`` holds one row per asset ever seen: when it
#: was first and last seen, its ports and sensitive services, and its state: ``open``,
#: ``closed`` (a later scan read the gates shut: its surface was complete) or ``not_seen``
#: (a later scan did not list it, but its surface was incomplete, so whether it closed is
#: not established). ``surface_events`` is what changed at each scan, for the digest.
#: ``baseline`` marks rows from a scope's first tracked scan: they are not "new".
SURFACE_HISTORY_DDL = """
CREATE TABLE IF NOT EXISTS surface_assets(
  scope_uid TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  ports TEXT NOT NULL DEFAULT '',
  sensitive TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('open','closed','not_seen')),
  changed_at INTEGER NOT NULL,
  baseline INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(scope_uid, asset_id));
CREATE TABLE IF NOT EXISTS surface_events(
  scope_uid TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  event TEXT NOT NULL CHECK(event IN ('newly_internet_facing','newly_opened_sensitive_port',
                                      'no_longer_exposed','not_seen')),
  asset_id TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(scope_uid, scan_id, event, asset_id));
CREATE INDEX IF NOT EXISTS ix_surface_events_at ON surface_events(scope_uid, at);
"""
_DDL += SURFACE_HISTORY_DDL
#: v48 (attack surface feature 5, hub/cnapp_outside_in.py): what an outside-in scan the
#: CUSTOMER ran saw (nmap, Nuclei, httpx, or a CSV export), uploaded as a file. The hub
#: sends no packet. One row per (upload, host, address, port, protocol); ``port`` 0 is an
#: observation with no port (a Nuclei hit on a URL whose port is not stated is given its
#: scheme's port instead). It corroborates configuration and never overrides it.
OUTSIDE_IN_DDL = """
CREATE TABLE IF NOT EXISTS outside_observations(
  scope_uid TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  format TEXT NOT NULL CHECK(format IN ('nmap_xml','nuclei_jsonl','httpx_jsonl','csv')),
  host TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 0,
  proto TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL CHECK(state IN ('open','closed','filtered','unknown')),
  service TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  observed_at INTEGER,
  received_at INTEGER NOT NULL,
  PRIMARY KEY(scope_uid, doc_id, host, address, port, proto));
CREATE INDEX IF NOT EXISTS ix_outside_obs_scope ON outside_observations(scope_uid, received_at);
"""
_DDL += OUTSIDE_IN_DDL
#: v49 (attack surface feature 9, hub/cnapp_surface_history.py): a resource the latest
#: scan proved reachable from the internet carries a CVE that joined the known-exploited
#: list at a signature refresh, between scans. One row per (scope, refresh, resource);
#: ``cves`` is the comma-separated list that joined.
KEV_EXPOSURE_DDL = """
CREATE TABLE IF NOT EXISTS kev_exposure_events(
  scope_uid TEXT NOT NULL,
  refresh_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  node_id TEXT NOT NULL,
  node_kind TEXT NOT NULL DEFAULT '',
  cves TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(scope_uid, refresh_id, node_id));
CREATE INDEX IF NOT EXISTS ix_kev_exposure_at ON kev_exposure_events(scope_uid, at);
"""
_DDL += KEV_EXPOSURE_DDL
#: v50 (attack surface feature 6, hub/cnapp_surface_history.py): the public addresses each
#: scope's scans held. ``state`` is ``held`` (the latest scan holds it), ``released`` (a
#: scan that read every address list whole no longer holds it) or ``not_seen`` (absent
#: from a scan that did not read them whole: whether it was released is not established).
HELD_ADDRESSES_DDL = """
CREATE TABLE IF NOT EXISTS held_addresses(
  scope_uid TEXT NOT NULL,
  address TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'held',
  changed_at INTEGER NOT NULL,
  PRIMARY KEY(scope_uid, address));
CREATE INDEX IF NOT EXISTS ix_held_addresses_state ON held_addresses(scope_uid, state);
"""
_DDL += HELD_ADDRESSES_DDL
#: v51 (attack surface feature 8, second part, hub/cnapp_trusted_ranges.py): public
#: address ranges a workspace says are its own. They label the "Limited exposure" list;
#: they never remove a row or change a finding.
TRUSTED_RANGES_DDL = """
CREATE TABLE IF NOT EXISTS trusted_ranges(
  range_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  cidr TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE(workspace_id, cidr));
"""
_DDL += TRUSTED_RANGES_DDL
#: v52 (hub/cnapp_scopes.py): a non-AWS scope's scan cadence, the twin of
#: ``accounts.scan_schedule``. Its own table rather than a column, so ``scopes`` is not
#: altered; a scope with no row is scanned on demand only. No foreign key, like
#: held_addresses: the row is keyed by the scope uid the scope store validates.
SCOPE_SCHEDULES_DDL = """
CREATE TABLE IF NOT EXISTS scope_schedules(
  scope_uid TEXT PRIMARY KEY,
  scan_schedule TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL);
"""
_DDL += SCOPE_SCHEDULES_DDL
#: v53 (hub/cnapp_scopes.py): an operator's labels on any scope, an AWS account included
#: (keyed by the scope uid, so no foreign key), for filtering and grouping. A label
#: describes the scope; it never changes what a scan reads or how a finding is judged.
SCOPE_TAGS_DDL = """
CREATE TABLE IF NOT EXISTS scope_tags(
  scope_uid TEXT NOT NULL,
  tag TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  PRIMARY KEY(scope_uid, tag));
"""
_DDL += SCOPE_TAGS_DDL
#: v54 (hub/cnapp_scopes.py): every change of a connection's status or health, as it was
#: recorded (when, from, to, and what said so), so a connection's history can be read: when
#: it went unreachable, and for how long. A record is written only when something changed.
CONNECTION_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS connection_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  connection_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  status_from TEXT, status_to TEXT NOT NULL,
  health_from TEXT, health_to TEXT NOT NULL,
  detail TEXT);
CREATE INDEX IF NOT EXISTS ix_conn_events ON connection_events(connection_id, at);
"""
_DDL += CONNECTION_EVENTS_DDL
#: v55 (hub/cnapp_dashboard.py): which Overview panels a user shows, in what order, per
#: workspace. Only panel ids and their order: never data.
OVERVIEW_LAYOUTS_DDL = """
CREATE TABLE IF NOT EXISTS overview_layouts(
  subject TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  layout_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(subject, workspace_id));
"""
_DDL += OVERVIEW_LAYOUTS_DDL
#: v56 (hub/cnapp_dashboard.py, D38): the latest DAST report imported for a scope (an AWS
#: account id or a scope uid), parsed into findings. Imported only: MonitorCloud never
#: probes an application itself (D20).
DAST_REPORTS_DDL = """
CREATE TABLE IF NOT EXISTS dast_reports(
  scope_uid TEXT PRIMARY KEY,
  tool TEXT NOT NULL,
  generated TEXT NOT NULL DEFAULT '',
  imported_by TEXT NOT NULL DEFAULT '',
  imported_at INTEGER NOT NULL,
  findings_json TEXT NOT NULL);
"""
_DDL += DAST_REPORTS_DDL
#: v57 (hub/cnapp_registries.py): registries added in the console, and every registry's
#: latest scan. ``definition_json`` is what ``aws_registry_connectors.parse_connector``
#: reads, never a secret: the credential is ``secret_ref`` (a secretsmanager:// or ssm://
#: reference). A hub-config registry (CNAPP_REGISTRIES) has a registry_scans row only.
REGISTRY_ADMIN_DDL = """
CREATE TABLE IF NOT EXISTS registry_connections(
  connector_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  definition_json TEXT NOT NULL,
  secret_ref TEXT,
  description TEXT NOT NULL DEFAULT '',
  labels_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS registry_scans(
  connector_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  scanned_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  scan_trigger TEXT NOT NULL DEFAULT 'manual',
  result_json TEXT NOT NULL);
"""
_DDL += REGISTRY_ADMIN_DDL
#: v58 (D39): how many requests a runtime AI control checked, blocked and flagged, per
#: account, target and time window, as the control reported them. Counts only.
AIDR_TRAFFIC_DDL = """
CREATE TABLE IF NOT EXISTS aidr_traffic(
  account TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  window_start_epoch INTEGER NOT NULL,
  window_end_epoch INTEGER NOT NULL,
  requests INTEGER NOT NULL,
  blocked INTEGER NOT NULL DEFAULT 0,
  flagged INTEGER NOT NULL DEFAULT 0,
  received_at INTEGER NOT NULL,
  PRIMARY KEY(account, target, window_start_epoch, window_end_epoch));
"""
_DDL += AIDR_TRAFFIC_DDL
#: v39 (AccuKnox parity P0.4, hub/cnapp_visibility.py): visibility groups inside a
#: workspace. Groups control what a member SEES; their role still controls what they DO.
#: Kept as its own script, like SSO_DDL, so ``cnapp_backend.migrate`` creates it on any
#: open that finds it missing whatever the version stamp says.
#:
#:   visibility_groups              a named set of the workspace's accounts and scopes:
#:                                  explicit members, account-id globs, providers. The
#:                                  selectors are JSON; ``cnapp_visibility.validate_group``
#:                                  is the only writer and refuses a tag selector (the hub
#:                                  stores no tags) and a glob that matches every account.
#:   visibility_restrictions        a member restricted to groups. No row is unrestricted,
#:                                  today's behaviour. ``set_by`` is the actor; single
#:                                  sign-on writes ``sso:<idp>`` and never changes a row an
#:                                  administrator set by hand. Not keyed on membership: a
#:                                  restriction survives the member being removed and
#:                                  re-added, because the safe default of a re-add is the
#:                                  narrower view.
#:   visibility_restriction_groups  the groups of one restriction. Deleting a group deletes
#:                                  these rows and leaves the restriction: the member sees
#:                                  less, never more.
#:   sso_mapping_visibility         the groups a single sign-on mapping assigns, in the
#:                                  mapping's own workspace only.
VISIBILITY_DDL = """
CREATE TABLE IF NOT EXISTS visibility_groups(
  group_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  members_json TEXT NOT NULL DEFAULT '[]',
  account_globs_json TEXT NOT NULL DEFAULT '[]',
  providers_json TEXT NOT NULL DEFAULT '[]',
  created_by TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ix_visgroup_ws_name ON visibility_groups(workspace_id, name);
CREATE TABLE IF NOT EXISTS visibility_restrictions(
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  principal TEXT NOT NULL,
  set_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(workspace_id, principal));
CREATE TABLE IF NOT EXISTS visibility_restriction_groups(
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  principal TEXT NOT NULL,
  group_id TEXT NOT NULL REFERENCES visibility_groups(group_id),
  PRIMARY KEY(workspace_id, principal, group_id),
  FOREIGN KEY(workspace_id, principal)
    REFERENCES visibility_restrictions(workspace_id, principal));
CREATE INDEX IF NOT EXISTS ix_visrg_group ON visibility_restriction_groups(group_id);
CREATE TABLE IF NOT EXISTS sso_mapping_visibility(
  mapping_id INTEGER NOT NULL REFERENCES sso_group_mapping(mapping_id),
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  group_id TEXT NOT NULL REFERENCES visibility_groups(group_id),
  PRIMARY KEY(mapping_id, group_id));
CREATE INDEX IF NOT EXISTS ix_ssomapvis_group ON sso_mapping_visibility(group_id);
"""
_DDL += VISIBILITY_DDL
_DDL = _DDL.replace("__CONNECTOR_TYPE_CHECK__", connector_type_check())
#: v38 (parity plan P0.5): the finding workflow. Everything here is an ANNOTATION beside a
#: finding: none of these tables is read by the lifecycle fold, the posture score, the
#: compliance scorecard, --fail-on gating or the connector ledger, and nothing in them can
#: resolve, close or suppress a finding (that stays coverage-gated, review R-04). Every
#: table is keyed by workspace. Kept as its own script so ``cnapp_backend.migrate`` can
#: create it on any open that finds it missing, whatever the stored version stamp says.
#: Postgres twins in aws_state_dialect.POSTGRES_DDL.
WORKFLOW_DDL = """
CREATE TABLE IF NOT EXISTS workflow_statuses(
  status_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  name TEXT NOT NULL,
  name_key TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  created_by TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_wfs_ws_name ON workflow_statuses(workspace_id, name_key);
CREATE TABLE IF NOT EXISTS workflow_rules(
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
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_wfr_ws_name ON workflow_rules(workspace_id, name_key);
CREATE TABLE IF NOT EXISTS finding_workflow(
  workspace_id TEXT NOT NULL,
  account TEXT NOT NULL,
  check_id TEXT NOT NULL,
  assignee TEXT,
  labels_json TEXT NOT NULL DEFAULT '[]',
  status_id TEXT,
  snoozed_until INTEGER,
  updated_by TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY(workspace_id, account, check_id));
CREATE TABLE IF NOT EXISTS finding_workflow_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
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
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_fwe_finding ON finding_workflow_events(workspace_id, account, check_id, id);
CREATE TABLE IF NOT EXISTS workflow_actions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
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
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_wfa_once ON workflow_actions(workspace_id, rule_id, action_key, account, check_id);
CREATE INDEX IF NOT EXISTS ix_wfa_ws_acct ON workflow_actions(workspace_id, account);
"""
_DDL += WORKFLOW_DDL
#: v40 (parity plan P6.2): ingested OpenAPI / Swagger specs, REDUCED on arrival to what
#: spec posture needs (operations, their effective security, deprecated flags, query
#: parameter names, servers, schemes). The binding to an API and the posture are computed
#: on READ against the account's latest scan, so a spec posted before its API was scanned
#: is bound by the scan that finds it. Keyed by (account, doc_id): the same document
#: posted to two accounts is two rows. Created on every open when absent.
API_SPECS_DDL = """
CREATE TABLE IF NOT EXISTS api_specs(
  account TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  source_format TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  source_tool TEXT,
  target_resource TEXT,
  operation_count INTEGER NOT NULL DEFAULT 0,
  reduced_json TEXT NOT NULL,
  ingested_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, doc_id));
CREATE INDEX IF NOT EXISTS ix_api_specs_acct ON api_specs(account, ingested_epoch);
"""
_DDL += API_SPECS_DDL
#: v44 (AccuKnox parity P1.9): one row per (connector, account, project) an inbound
#: code-scanner connector pulls. It is the delta pull's memory and the coverage gate on
#: resolution: ``watermark_epoch`` advances only on a COMPLETE pull, ``last_full_epoch``
#: only on a complete FULL re-sync, and only such a re-sync may resolve an issue the
#: vendor no longer reports. ``gap`` says what a partial or failed pull did not read.
SCANNER_PULLS_DDL = """
CREATE TABLE IF NOT EXISTS scanner_pulls(
  connector_id TEXT NOT NULL REFERENCES connectors(connector_id),
  account TEXT NOT NULL,
  project TEXT NOT NULL,
  last_attempt_epoch INTEGER,
  last_mode TEXT CHECK(last_mode IN ('full','delta')),
  last_status TEXT CHECK(last_status IN ('complete','partial','failed')),
  gap TEXT,
  watermark_epoch INTEGER,
  last_full_epoch INTEGER,
  pages INTEGER NOT NULL DEFAULT 0,
  items INTEGER NOT NULL DEFAULT 0,
  counts_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(connector_id, account, project));
CREATE INDEX IF NOT EXISTS ix_scanner_pulls_acct ON scanner_pulls(account);
"""
_DDL += SCANNER_PULLS_DDL

#: v41 (AccuKnox parity P7.4, hub/cnapp_netlog_feed.py): the windows a scope's firewall
#: and proxy log feed has covered. One row per declared window (contiguous complete
#: windows folded together), with how many lines were read, unread and turned into
#: detections. The lines themselves are never stored; the detections they become live in
#: cdr_detections like any other. Without this a forwarder that stopped sending and a
#: firewall that saw no attack would be the same empty incident list.
NETLOG_DDL = """
CREATE TABLE IF NOT EXISTS netlog_coverage(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope_uid TEXT NOT NULL,
  format TEXT NOT NULL,
  feed TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  window_end INTEGER NOT NULL,
  complete INTEGER NOT NULL DEFAULT 0,
  lines INTEGER NOT NULL DEFAULT 0,
  unread INTEGER NOT NULL DEFAULT 0,
  detections INTEGER NOT NULL DEFAULT 0,
  received_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_netlog_cov ON netlog_coverage(scope_uid, format, feed, window_end);
"""
_DDL += NETLOG_DDL
#: v42 (AccuKnox parity P1.5 / P1.6, hub/cnapp_scm.py): the SCM integration. A connection
#: is one workspace's own GitHub App, GitLab or Bitbucket credentials (secret refs only); a
#: binding maps ONE repository to one workspace and account, with its per-branch rules;
#: the delivery ledger remembers each webhook by its delivery id AND its signed body, so a
#: replayed body under a fresh delivery id is still a duplicate; a run is one dispatch of
#: the customer's own pipeline and the verdict decided from what it delivered; a run doc
#: is one engine's reduced findings for that run (never a secret's value). Created on every
#: open when absent, like hub_health.
SCM_DDL = """
CREATE TABLE IF NOT EXISTS scm_connections(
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
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ix_scmconn_ws ON scm_connections(workspace_id);
CREATE TABLE IF NOT EXISTS scm_bindings(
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
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_scmbind_repo ON scm_bindings(provider, host, repo_key);
CREATE INDEX IF NOT EXISTS ix_scmbind_conn ON scm_bindings(connection_id);
CREATE INDEX IF NOT EXISTS ix_scmbind_ws ON scm_bindings(workspace_id);
CREATE TABLE IF NOT EXISTS scm_deliveries(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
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
  received_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_scmdel_id ON scm_deliveries(connection_id, delivery_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_scmdel_body ON scm_deliveries(connection_id, body_sha256);
CREATE INDEX IF NOT EXISTS ix_scmdel_ws ON scm_deliveries(workspace_id, received_at);
CREATE TABLE IF NOT EXISTS scm_runs(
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
  pr_number INTEGER,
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
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  completed_at INTEGER);
CREATE INDEX IF NOT EXISTS ix_scmrun_bind ON scm_runs(binding_id, created_at);
CREATE INDEX IF NOT EXISTS ix_scmrun_status ON scm_runs(status, created_at);
CREATE INDEX IF NOT EXISTS ix_scmrun_ws ON scm_runs(workspace_id, created_at);
CREATE TABLE IF NOT EXISTS scm_run_docs(
  run_id TEXT NOT NULL REFERENCES scm_runs(run_id),
  engine TEXT NOT NULL,
  doc_id TEXT NOT NULL,
  source_tool TEXT,
  lane TEXT,
  complete INTEGER NOT NULL,
  findings_json TEXT NOT NULL,
  dropped INTEGER NOT NULL DEFAULT 0,
  received_at INTEGER NOT NULL,
  PRIMARY KEY(run_id, engine));
"""
_DDL += SCM_DDL

#: v43 (AccuKnox parity P1.8 / P1.10, engine/cnapp_aspm.py): code provenance. Push-ingest
#: tables keyed on the account (StateStore.INGEST_TABLES), REDUCED on arrival:
#:
#:   code_scans      one row per (ingested document, engine): the repository and commit
#:                   an engine scanned and whether its run COMPLETED. A complete run that
#:                   no longer reports a finding is what verifies its remediation; an
#:                   incomplete one never clears anything.
#:   code_sightings  the commits a code finding was reported at (the join key into
#:                   attestations). Never the source text: repository, commit, branch.
#:   attestations    in-toto / SLSA provenance reduced to subject digests, git sources,
#:                   builder and build type, and the fingerprint of the configured key
#:                   that verified it (NULL when none did). Never the envelope itself;
#:                   the verdict is re-judged against the trust root on every read.
#:
#: Kept as its own script so ``cnapp_backend.migrate`` creates it on any open that finds
#: it missing, whatever the stored version stamp says. Postgres twins in
#: aws_state_dialect.POSTGRES_DDL.
ASPM_DDL = """
CREATE TABLE IF NOT EXISTS code_scans(
  account TEXT NOT NULL, doc_id TEXT NOT NULL, tool TEXT NOT NULL,
  repo TEXT NOT NULL, commit_sha TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '',
  complete INTEGER NOT NULL DEFAULT 0, finding_count INTEGER NOT NULL DEFAULT 0,
  first_epoch INTEGER NOT NULL, last_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, doc_id, tool, repo, commit_sha));
CREATE INDEX IF NOT EXISTS ix_code_scans_repo ON code_scans(account, repo, tool);
CREATE TABLE IF NOT EXISTS code_sightings(
  account TEXT NOT NULL, node_id TEXT NOT NULL, weakness_id TEXT NOT NULL,
  repo TEXT NOT NULL, commit_sha TEXT NOT NULL DEFAULT '', ref TEXT NOT NULL DEFAULT '',
  first_epoch INTEGER NOT NULL, last_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, node_id, weakness_id, repo, commit_sha, ref));
CREATE INDEX IF NOT EXISTS ix_code_sight_commit ON code_sightings(account, repo, commit_sha);
CREATE TABLE IF NOT EXISTS attestations(
  account TEXT NOT NULL, attestation_id TEXT NOT NULL,
  envelope TEXT NOT NULL, statement_type TEXT NOT NULL, predicate_type TEXT NOT NULL,
  slsa_version TEXT NOT NULL, builder_id TEXT NOT NULL DEFAULT '',
  build_type TEXT NOT NULL DEFAULT '',
  subjects_json TEXT NOT NULL DEFAULT '[]', sources_json TEXT NOT NULL DEFAULT '[]',
  signatures INTEGER NOT NULL DEFAULT 0, verified_key TEXT,
  unverified_reason TEXT NOT NULL DEFAULT '', notes_json TEXT NOT NULL DEFAULT '[]',
  first_epoch INTEGER NOT NULL, last_epoch INTEGER NOT NULL,
  PRIMARY KEY(account, attestation_id));
"""
_DDL += ASPM_DDL


# ── upsert column sets (Phase 9: routed through the Backend abstraction) ──────
# scans: the 13 columns record_scan writes. The 5 drift counters are OMITTED from
# the insert and therefore DEFAULT to 0 — INSERT OR REPLACE (sqlite) resets them
# on a re-scan, and reset_cols replicates that explicitly on Postgres.
SCAN_COLS = ["scan_id", "account", "region", "ts_epoch", "ts_iso", "posture_score",
             "grade", "crit", "high", "med", "low", "info", "scanner_version"]
SCAN_UPDATE = SCAN_COLS[1:]
SCAN_COUNTER_RESET = {"total_open": "0", "new_count": "0", "resolved_count": "0",
                      "reopened_count": "0", "suppressed_count": "0"}
COVERAGE_COLS = ["scan_id", "account", "region", "check_id"]
MCP_COLS = ["account", "gateway_arn", "gateway_name", "fingerprint",
            "federated_endpoints", "target_count", "first_seen_epoch",
            "last_seen_epoch", "last_changed_epoch", "change_count", "last_scan_id"]
#: first_seen_epoch is NOT in the update set -- it is the one column that must survive
#: every later scan, and including it would reset the age of every gateway on each run.
MCP_UPDATE = [c for c in MCP_COLS[2:] if c != "first_seen_epoch"]

USAGE_COLS = ["account", "arn", "source", "last_used_epoch", "last_used_iso", "dormant",
              "granted_services", "used_services", "unused_services_json",
              "unused_actions_json", "window_days", "collected_epoch", "slad_job_status",
              "error_json"]
USAGE_UPDATE = USAGE_COLS[2:]


class StateStore:
    """Finding lifecycle / drift / waiver / posture store, over a `cnapp_backend`
    Backend (sqlite by default, Postgres when opened with a ``postgresql://`` URL)."""

    def __init__(self, backend):
        # Tolerant of a legacy raw sqlite3.Connection (wrapped in a SqliteBackend)
        # so any old ``StateStore(conn)`` caller keeps working.
        from store import cnapp_backend
        self._be = (backend if isinstance(backend, cnapp_backend.Backend)
                    else cnapp_backend.SqliteBackend(backend))
        self._c = self._be.raw          # compat alias — keeps ``store._c.execute`` working

    # ── lifecycle: open / migrate ─────────────────────────────────────────────
    @classmethod
    def open(cls, path: str) -> "StateStore":
        """Open (creating if needed) a state DB at ``path``. ``':memory:'`` for
        tests. A bare path or ``sqlite:///...`` opens the sqlite store (default,
        0700 dir / 0600 file); a ``postgresql://`` URL selects the live Postgres
        backend (Phase 9) — if the driver is absent or the server is unreachable it
        raises ``StateBackendUnavailable`` so the scanner cleanly runs stateless and
        NEVER silently falls back to a local sqlite file."""
        from store import cnapp_backend
        return cls(cnapp_backend.backend_for(path))

    def _migrate(self) -> None:
        self._be.migrate()

    def close(self) -> None:
        self._be.close()

    # ── scan + coverage rows ──────────────────────────────────────────────────
    def record_scan(self, account: str, scan_id: str, ts: ScanTs, score: float,
                    counts: Dict[str, int], region: str = "global",
                    scanner_version: str = "", grade=GRADE_FROM_SCORE) -> str:
        """Insert the scan-summary row (score + severity counts). Drift-derived
        columns are filled later by :meth:`record_posture`.

        ``grade`` is the scan's QUALIFIED letter (``qualified_posture().grade``). None
        means the grade was withheld, and is stored as ``GRADE_WITHHELD``: the trend row,
        the drift card and every digest then say so. Deriving a letter from the bare
        score here gave a scan that was refused nearly every read an "A" in all three
        (quality review 2026-11-20). A caller that passes nothing gets the old letter."""
        c = counts or {}
        letter = (_grade(score) if grade is GRADE_FROM_SCORE
                  else (grade or GRADE_WITHHELD))
        self._be.upsert(
            "scans", SCAN_COLS, ["scan_id"], SCAN_UPDATE,
            (scan_id, account, region, ts.epoch, ts.iso, float(score),
             letter, c.get("crit", 0), c.get("high", 0), c.get("med", 0),
             c.get("low", 0), c.get("info", 0), scanner_version),
            reset_cols=SCAN_COUNTER_RESET)
        return scan_id

    def record_coverage(self, scan_id: str, account: str,
                        tuples: Iterable[Tuple[str, str, str]]) -> None:
        """Record which (account, region, check_id) triples this scan inspected —
        the gate that scopes auto-resolution to what was actually looked at.
        The account column is forced to ``account`` regardless of each tuple's
        first element, so coverage always partitions by the scanning account."""
        rows = {(account, t[1], t[2]) for t in tuples}
        self._be.upsert_many(
            "scan_coverage", COVERAGE_COLS, COVERAGE_COLS, None,
            [(scan_id, a, r, cid) for (a, r, cid) in rows])

    def record_posture(self, account: str, scan_id: str, drift: Dict) -> None:
        """Fill the scan row's drift columns from a completed classify pass."""
        self._be.execute(
            "UPDATE scans SET total_open=?, new_count=?, resolved_count=?, "
            "reopened_count=?, suppressed_count=? WHERE scan_id=?",
            (drift.get("still_open", 0) + len(drift.get("new", [])),
             len(drift.get("new", [])), len(drift.get("resolved", [])),
             len(drift.get("reopened", [])), drift.get("suppressed_count", 0),
             scan_id))

    # ── classification / drift ────────────────────────────────────────────────
    def classify_and_diff(self, account: str, scan_id: str, ts: ScanTs,
                          results: Sequence, region: str = "global",
                          global_sections: Optional[set] = None,
                          not_evaluated: Optional[Iterable] = None,
                          empty_inventory_covers=None) -> Dict:
        """Fold this scan's FAIL/WARN results into the lifecycle table and return
        a drift dict: ``{new, resolved, reopened, mutated, still_open,
        suppressed, suppressed_count, posture_delta}``.

        ``global_sections`` — sections whose resources are region-independent
        (IAM, S3, …); their findings are stored under a stable ``'global'`` region
        so they resolve regardless of which region label the scan carried. All
        other findings keep the scan's ``region`` (region-gated resolve, so a
        single-region scan never mass-resolves another region's findings). A scan
        that swept every region passes ``ALL_REGIONS``; its coverage reaches every
        regional partition, a one-region scan's only its own (``_covers``).

        ``not_evaluated`` - the scan's coverage ledger (``coverage.not_evaluated``, or
        any iterable of check ids). Those checks, any check with a NOT-EVALUATED marker
        row, and every check of a section that aborted are left OUT of this scan's
        coverage, so a scan that could not look never resolves what it did not see
        (``coverage_exclusions``). Marker rows are not findings either: a "could not
        evaluate" WARN neither opens a finding nor overwrites a real one under the same
        key.

        ``empty_inventory_covers`` - the engine's map of empty-listing rows to the checks
        they decide (``vacuous_coverage``). A listing positively observed empty resolves
        the open findings of those checks; it is NOT written to ``scan_coverage``, whose
        per-scan count is the trend's coverage denominator and must not swing with how
        many findings happened to be open.

        Deterministic & idempotent: re-running an unchanged scan yields empty
        new/resolved/reopened/mutated (only STILL_OPEN events)."""
        gsecs = global_sections or set()
        unevaluated = coverage_exclusions(results, not_evaluated)

        def _region_of(r) -> str:
            return "global" if getattr(r, "section", "") in gsecs else region

        cur: Dict[str, object] = {}
        for r in results:
            if getattr(r, "status", "") not in ("FAIL", "WARN"):
                continue
            if is_not_evaluated(r):
                continue  # "could not evaluate" is not a finding (see the docstring)
            k = finding_key(r.check_id, r.resource)
            cur[k] = r  # last-write-wins on duplicate key within a scan

        # Coverage: every (account, region, check_id) this scan inspected. A
        # check that ran emits at least one result (PASS/INFO included), so the
        # set of check_ids present == the checks that executed, EXCEPT the checks
        # the scan says it could not evaluate. Region is per section so a global
        # finding is covered under 'global'.
        cov = {(account, _region_of(r), r.check_id)
               for r in results
               if getattr(r, "check_id", "") and r.check_id not in unevaluated}
        self.record_coverage(scan_id, account, cov)
        vacuous = {("global" if sec in gsecs else region, cid)
                   for sec, cid in vacuous_coverage(results, empty_inventory_covers,
                                                    unevaluated)}

        # One atomic transaction (BEGIN IMMEDIATE on sqlite / a psycopg txn on PG);
        # transaction() commits on clean exit, rolls back + re-raises on error.
        with self._be.transaction():
            # One classification per account at a time. Each finding is read and then
            # inserted or updated; on Postgres two scans of one account both found a row
            # absent, both inserted it, and the loser's whole scan rolled back on
            # findings_pkey (review PG-6). Other accounts still classify in parallel.
            self._be.lock_key(account)
            new_keys, reopened, mutated = [], [], []
            for k, r in cur.items():
                fp = _fingerprint(r.severity, r.message, r.status)
                row = self._be.query_one(
                    "SELECT status, fingerprint, first_seen_epoch, first_seen_iso, "
                    "first_seen_scan, severity, result_status FROM findings "
                    "WHERE account=? AND finding_key=?",
                    (account, k))
                if row is None:
                    self._be.execute(
                        "INSERT INTO findings(account,finding_key,key_version,region,"
                        "check_id,section,resource,message,severity,result_status,status,"
                        "first_seen_scan,first_seen_epoch,first_seen_iso,last_seen_scan,"
                        "last_seen_epoch,last_seen_iso,times_seen,reopen_count,last_scan_id,"
                        "fingerprint) VALUES(?,?,?,?,?,?,?,?,?,?,'open',?,?,?,?,?,?,1,0,?,?)",
                        (account, k, KEY_VERSION, _region_of(r), r.check_id,
                         getattr(r, "section", ""), r.resource, r.message,
                         r.severity, r.status, scan_id, ts.epoch, ts.iso, scan_id,
                         ts.epoch, ts.iso, scan_id, fp))
                    new_keys.append(k)
                    self._event(account, k, scan_id, ts.epoch, None, "NEW", r.severity)
                elif row["status"] == "resolved":
                    self._be.execute(
                        "UPDATE findings SET status='open', resolved_epoch=NULL, "
                        "last_seen_scan=?, last_seen_epoch=?, last_seen_iso=?, "
                        "times_seen=times_seen+1, reopen_count=reopen_count+1, "
                        "severity=?, message=?, result_status=?, last_scan_id=?, "
                        "fingerprint=?, region=? WHERE account=? AND finding_key=?",
                        (scan_id, ts.epoch, ts.iso, r.severity, r.message, r.status,
                         scan_id, fp, _region_of(r), account, k))
                    reopened.append(k)
                    self._event(account, k, scan_id, ts.epoch, "resolved", "REOPENED", r.severity)
                else:  # already open
                    self._be.execute(
                        "UPDATE findings SET last_seen_scan=?, last_seen_epoch=?, "
                        "last_seen_iso=?, times_seen=times_seen+1, severity=?, "
                        "message=?, result_status=?, last_scan_id=?, fingerprint=?, "
                        "region=? WHERE account=? AND finding_key=?",
                        (scan_id, ts.epoch, ts.iso, r.severity, r.message, r.status,
                         scan_id, fp, _region_of(r), account, k))
                    self._event(account, k, scan_id, ts.epoch, "open", "STILL_OPEN", r.severity)
                    # A fingerprint from an older scheme hashes different text, so it is
                    # re-baselined (overwritten above), never compared: the first scan
                    # after an upgrade must not report every open finding as drift. The
                    # severity and status are stored as plain columns, so a change in
                    # either is still drift on that scan.
                    if _is_current_fingerprint(row["fingerprint"]):
                        drift = row["fingerprint"] != fp
                    else:
                        drift = ((row["severity"] or r.severity) != r.severity
                                 or (row["result_status"] or r.status) != r.status)
                    if drift:
                        mutated.append(k)
                        self._event(account, k, scan_id, ts.epoch, "open", "MUTATED",
                                    r.severity, note="config drift")

            # Coverage-gated resolve: open findings this scan covered but did not
            # re-observe. The coverage join is what prevents a partial scan from
            # mass-resolving checks it never ran.
            resolved = []
            open_rows = list(self._be.query_all(
                "SELECT f.finding_key, f.severity FROM findings f "
                "JOIN scan_coverage sc ON sc.scan_id=? AND sc.account=f.account "
                "AND sc.region=f.region AND sc.check_id=f.check_id "
                "WHERE f.account=? AND f.status='open'",
                (scan_id, account)))
            if region == ALL_REGIONS:
                # A sweep also speaks for the findings a one-region scan filed under its
                # own region (``_covers``). A separate query, so every other scan's join,
                # and its order, is exactly what it was.
                open_rows += self._be.query_all(
                    "SELECT f.finding_key, f.severity FROM findings f "
                    "JOIN scan_coverage sc ON sc.scan_id=? AND sc.account=f.account "
                    "AND sc.region=? AND sc.check_id=f.check_id "
                    "WHERE f.account=? AND f.status='open' AND f.region<>? "
                    "AND f.region<>'global'",
                    (scan_id, ALL_REGIONS, account, ALL_REGIONS))
            for orow in open_rows:
                k = orow["finding_key"]
                if k in cur:
                    continue
                self._be.execute(
                    "UPDATE findings SET status='resolved', resolved_epoch=?, "
                    "last_scan_id=? WHERE account=? AND finding_key=?",
                    (ts.epoch, scan_id, account, k))
                resolved.append(k)
                self._event(account, k, scan_id, ts.epoch, "open", "RESOLVED", orow["severity"])
            # An inventory listed and found empty decides the checks that iterate it
            # (review R-80), so their open findings resolve too. Recorded with a note so
            # the event says the resource is gone rather than that it was fixed.
            if vacuous:
                done = set(resolved)
                for orow in self._be.query_all(
                        "SELECT finding_key, severity, region, check_id FROM findings "
                        "WHERE account=? AND status='open'", (account,)):
                    k = orow["finding_key"]
                    decided = ((orow["region"], orow["check_id"]) in vacuous
                               or (_covers(ALL_REGIONS, orow["region"])
                                   and (ALL_REGIONS, orow["check_id"]) in vacuous))
                    if k in cur or k in done or not decided:
                        continue
                    self._be.execute(
                        "UPDATE findings SET status='resolved', resolved_epoch=?, "
                        "last_scan_id=? WHERE account=? AND finding_key=?",
                        (ts.epoch, scan_id, account, k))
                    resolved.append(k)
                    done.add(k)
                    self._event(account, k, scan_id, ts.epoch, "open", "RESOLVED",
                                orow["severity"], note="empty inventory")

            # Suppression overlay (live waivers) — logged once per scan, finding
            # stays 'open'.
            suppressed = []
            for k, r in cur.items():
                wid = self._match_waiver(account, region, k, r.check_id, r.resource, ts.epoch)
                if wid is not None:
                    suppressed.append(k)
                    self._event(account, k, scan_id, ts.epoch, "open", "SUPPRESSED",
                                r.severity, note=f"waiver:{wid}")

            still_open = self._be.scalar(
                "SELECT COUNT(*) FROM findings WHERE account=? AND status='open'",
                (account,))
            prev = self._be.query_one(
                "SELECT posture_score FROM scans WHERE account=? AND scan_id!=? "
                "ORDER BY ts_epoch DESC LIMIT 1", (account, scan_id))
            this = self._be.query_one(
                "SELECT posture_score FROM scans WHERE scan_id=?", (scan_id,))
            posture_delta = None
            if prev is not None and this is not None:
                posture_delta = round(this["posture_score"] - prev["posture_score"], 1)

        return {
            "new": sorted(new_keys),
            "resolved": sorted(resolved),
            "reopened": sorted(reopened),
            "mutated": sorted(mutated),
            "still_open": still_open - len(new_keys),  # STILL_OPEN excludes brand-new
            "suppressed": sorted(suppressed),
            "suppressed_count": len(suppressed),
            "posture_delta": posture_delta,
        }

    def _event(self, account: str, key: str, scan_id: str, ts_epoch: int,
               from_status: Optional[str], to_status: str,
               severity: str = "", note: str = "") -> None:
        self._be.execute(
            "INSERT INTO finding_events(account,finding_key,scan_id,ts_epoch,"
            "from_status,to_status,severity,note) VALUES(?,?,?,?,?,?,?,?)",
            (account, key, scan_id, ts_epoch, from_status, to_status, severity, note))

    # ── waivers / suppression ─────────────────────────────────────────────────
    def apply_waiver(self, match: Dict, approver: str, reason: str,
                     created_epoch: int, expires_epoch: Optional[int] = None) -> int:
        """Insert a waiver. ``match`` is either
        ``{'type':'exact','finding_key':..,'account':..,'region':..}`` or
        ``{'type':'glob','check_glob':..,'resource_glob':..,'account':..,'region':..}``.
        Returns the waiver id."""
        mt = match.get("type", "exact")
        return self._be.insert_returning_id(
            "INSERT INTO waivers(match_type,finding_key,account,region,check_glob,"
            "resource_glob,approver,reason,created_epoch,expires_epoch,revoked) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,0)",
            (mt, match.get("finding_key"), match.get("account", "*"),
             match.get("region", "*"), match.get("check_glob"),
             match.get("resource_glob"), approver, reason, created_epoch,
             expires_epoch), id_col="id")

    def revoke_waiver(self, waiver_id: int) -> None:
        self._be.execute("UPDATE waivers SET revoked=1 WHERE id=?", (waiver_id,))

    def list_waivers(self, account: str, scan_epoch: Optional[int] = None) -> List[Dict]:
        """All waivers applicable to ``account`` (or global '*'), annotated with a
        live/expired/revoked state (relative to ``scan_epoch`` if given)."""
        rows = self._be.query_all(
            "SELECT * FROM waivers WHERE account='*' OR account=? ORDER BY id",
            (account,))
        out = []
        for w in rows:
            d = dict(w)
            if w["revoked"]:
                d["state"] = "revoked"
            elif (scan_epoch is not None and w["expires_epoch"] is not None
                  and w["expires_epoch"] <= scan_epoch):
                d["state"] = "expired"
            else:
                d["state"] = "active"
            out.append(d)
        return out

    def _match_waiver(self, account: str, region: str, key: str, check_id: str,
                      resource: str, scan_epoch: int) -> Optional[int]:
        """Return the id of a LIVE waiver matching this finding, else None.
        Expiry is evaluated against the scan-supplied epoch, so an expired waiver
        deterministically stops matching (auto-reactivation is a pure predicate)."""
        row = self._be.query_all(
            "SELECT id, match_type, finding_key, check_glob, resource_glob "
            "FROM waivers WHERE revoked=0 "
            "AND (expires_epoch IS NULL OR expires_epoch > ?) "
            "AND (account='*' OR account=?) AND (region='*' OR region=?)",
            (scan_epoch, account, region))
        for w in row:
            if w["match_type"] == "exact":
                if w["finding_key"] == key:
                    return w["id"]
            else:  # glob
                cg = w["check_glob"] or "*"
                rg = w["resource_glob"] or "*"
                if _glob(cg, check_id) and _glob(rg, canonicalize_resource(resource)):
                    return w["id"]
        return None

    def filter_suppressed(self, account: str, results: Sequence, scan_epoch: int,
                          region: str = "global") -> Tuple[List, List]:
        """Split ``results`` into (gating, suppressed). A FAIL/WARN result matched
        by a live waiver moves to ``suppressed`` (still open & tracked in the DB);
        everything else stays in ``gating``. Pure read — no DB mutation, so an
        expired waiver re-enters gating automatically on the next scan."""
        gating, suppressed = [], []
        for r in results:
            if getattr(r, "status", "") in ("FAIL", "WARN"):
                k = finding_key(r.check_id, r.resource)
                if self._match_waiver(account, region, k, r.check_id, r.resource,
                                      scan_epoch) is not None:
                    suppressed.append(r)
                    continue
            gating.append(r)
        return gating, suppressed

    # ── reporting: MTTR / trend / open findings ───────────────────────────────
    def mttr(self, account: str, by_severity: bool = False,
             sla_days: Optional[int] = None, now_epoch: Optional[int] = None) -> Dict:
        """Mean-time-to-remediate over resolved findings. Episode-based: pairs
        each NEW/REOPENED event with its next RESOLVED per key (so a reopen does
        not span the dormant gap). Returns mean/median seconds overall and, when
        ``by_severity``, per severity; plus ``open_over_sla`` when ``sla_days``
        and ``now_epoch`` are given."""
        events = self._be.query_all(
            "SELECT finding_key, ts_epoch, to_status, severity FROM finding_events "
            "WHERE account=? AND to_status IN ('NEW','REOPENED','RESOLVED') "
            "ORDER BY finding_key, ts_epoch, id", (account,))
        durations: List[int] = []
        by_sev: Dict[str, List[int]] = {}
        open_start: Dict[str, Tuple[int, str]] = {}
        for e in events:
            k = e["finding_key"]
            if e["to_status"] in ("NEW", "REOPENED"):
                if k not in open_start:  # first open of the current episode
                    open_start[k] = (e["ts_epoch"], e["severity"] or "")
            elif e["to_status"] == "RESOLVED" and k in open_start:
                start, sev = open_start.pop(k)
                dur = max(0, e["ts_epoch"] - start)
                durations.append(dur)
                by_sev.setdefault(sev, []).append(dur)

        out: Dict[str, object] = {
            "resolved_count": len(durations),
            "mean_seconds": round(sum(durations) / len(durations), 1) if durations else None,
            "median_seconds": _median(durations),
        }
        if by_severity:
            out["by_severity"] = {
                s: {"count": len(v), "mean_seconds": round(sum(v) / len(v), 1),
                    "median_seconds": _median(v)}
                for s, v in sorted(by_sev.items())}
        if sla_days is not None and now_epoch is not None:
            cutoff = now_epoch - sla_days * 86400
            out["open_over_sla"] = self._be.scalar(
                "SELECT COUNT(*) FROM findings WHERE account=? AND status='open' "
                "AND first_seen_epoch < ?", (account, cutoff))
            out["sla_days"] = sla_days
        return out

    def trend(self, account: str) -> List[Dict]:
        """Posture history for ``account``, oldest first, each row annotated with
        the score delta from the previous scan."""
        rows = self._be.query_all(
            "SELECT scan_id,ts_epoch,ts_iso,posture_score,grade,crit,high,med,low,"
            "info,total_open,new_count,resolved_count,reopened_count,suppressed_count,"
            "region "
            "FROM scans WHERE account=? ORDER BY ts_epoch, scan_id", (account,))
        out, prev = [], None
        for row in rows:
            d = dict(row)
            d["delta"] = None if prev is None else round(d["posture_score"] - prev, 1)
            prev = d["posture_score"]
            out.append(d)
        return out

    def coverage_counts(self, account: str) -> Dict[str, int]:
        """``{scan_id: distinct check_ids that executed}`` for ``account``.

        The denominator half of a trend point's honesty. ``scan_coverage`` records
        one row per (account, region, check_id) a scan inspected, and a check that
        ran emits at least one result, so a distinct count is the number of checks
        that actually executed. A scan that reached half the estate — throttled,
        AccessDenied across a region, a section that raised — lands materially
        below its neighbours, which is what lets `aws_trend` exclude it rather than
        fit a line through it.

        Returned per scan rather than as a ratio because the denominator is a
        judgement the caller has to make and defend; see
        ``cnapp_service.get_forecast``.
        """
        rows = self._be.query_all(
            "SELECT scan_id, COUNT(DISTINCT check_id) AS n FROM scan_coverage "
            "WHERE account=? GROUP BY scan_id", (account,))
        return {r["scan_id"]: int(r["n"]) for r in rows}

    def open_findings(self, account: str) -> List[Dict]:
        rows = self._be.query_all(
            "SELECT * FROM findings WHERE account=? AND status='open' "
            "ORDER BY severity, finding_key", (account,))
        return [dict(r) for r in rows]

    def findings_for_period(self, account: str,
                            since_epoch: Optional[int] = None) -> List[Dict]:
        """Open findings PLUS those resolved since ``since_epoch``.

        `open_findings` alone is the wrong input for a scorecard: OW2-KM-001(a)
        measures the share of findings CLOSED within SLA, so a set containing no
        closures reports 0% for a team that closed everything. That is wrong in the
        pessimistic direction rather than the flattering one, which makes it no more
        acceptable -- a scorecard that understates an owner's work gets ignored, and
        an ignored scorecard measures nothing.

        ``since_epoch=None`` returns every resolved finding ever, which is the right
        default for a first scorecard and the wrong one for a monthly cadence; the
        caller passes the period start.
        """
        sql = ("SELECT * FROM findings WHERE account=? AND (status='open' OR "
               "(status='resolved'")
        args: List = [account]
        if since_epoch is not None:
            sql += " AND resolved_epoch >= ?"
            args.append(int(since_epoch))
        sql += ")) ORDER BY severity, finding_key"
        return [dict(r) for r in self._be.query_all(sql, args)]

    # ── unused-access persistence (Phase 5C) ──────────────────────────────────
    # ── MCP tool surface (v15, slice 3.3) ────────────────────────────────────
    def get_mcp_surface(self, account: str, gateway_arn: str) -> Optional[Dict]:
        """The previously-recorded surface for one gateway, or None if never seen."""
        row = self._be.query_one(
            "SELECT * FROM mcp_surface WHERE account=? AND gateway_arn=?",
            (account, gateway_arn))
        return dict(row) if row else None

    def record_mcp_surface(self, account: str, gateway_arn: str, *, name: str,
                           fingerprint: str, endpoints: Sequence[str],
                           target_count: int, ts: ScanTs,
                           scan_id: str = "") -> Dict:
        """Record this scan's surface and report what changed since the last one.

        Returns ``{"first_seen","changed","previous_fingerprint","added","removed"}``.
        ``first_seen`` and ``changed`` are deliberately distinct: a gateway seen for the
        first time has not *changed*, and reporting it as a rug pull would fire on every
        gateway in the account the first time a state DB is used -- the same reason
        aws_state's own lifecycle projects NEW rather than storing it."""
        prev = self.get_mcp_surface(account, gateway_arn)
        now = list(endpoints or [])
        before = []
        if prev:
            try:
                before = list(json.loads(prev.get("federated_endpoints") or "[]"))
            except (TypeError, ValueError):
                before = []
        first_seen = prev is None
        changed = bool(prev) and prev.get("fingerprint") != fingerprint
        self._be.upsert(
            "mcp_surface", MCP_COLS, ["account", "gateway_arn"], MCP_UPDATE,
            (account, gateway_arn, name, fingerprint,
             json.dumps(sorted(now), separators=(",", ":")), int(target_count),
             ts.epoch, ts.epoch,
             ts.epoch if changed else (prev or {}).get("last_changed_epoch"),
             int((prev or {}).get("change_count") or 0) + (1 if changed else 0),
             scan_id))
        return {
            "first_seen": first_seen,
            "changed": changed,
            "previous_fingerprint": (prev or {}).get("fingerprint", ""),
            "added": sorted(set(now) - set(before)),
            "removed": sorted(set(before) - set(now)),
            "change_count": int((prev or {}).get("change_count") or 0) + (1 if changed else 0),
        }

    def record_usage(self, account: str, arn: str, sig: Dict, collected_epoch: int) -> None:
        """Persist a right-sizing signal (24h TTL keyed by collected_epoch)."""
        self._be.upsert(
            "principal_usage", USAGE_COLS, ["account", "arn"], USAGE_UPDATE,
            (account, arn, sig.get("source"), sig.get("last_used_epoch"),
             sig.get("last_used_iso"),
             None if sig.get("dormant") is None else int(bool(sig.get("dormant"))),
             sig.get("granted_services"), sig.get("used_services"),
             sig.get("unused_services_json"), sig.get("unused_actions_json"),
             sig.get("window_days"), collected_epoch, sig.get("slad_job_status"),
             sig.get("error_json")))

    def get_usage(self, account: str, arn: str, fresh_after_epoch: int) -> Optional[Dict]:
        """Return a cached usage row if collected at/after ``fresh_after_epoch``
        (TTL gate), else None so the caller re-collects."""
        row = self._be.query_one(
            "SELECT * FROM principal_usage WHERE account=? AND arn=? "
            "AND collected_epoch >= ?", (account, arn, fresh_after_epoch))
        return dict(row) if row else None

    #: Every table a push-ingest route writes, keyed on the account (review R-57). The
    #: SBOM snapshot children are cleared through their snapshot, not listed here.
    INGEST_TABLES = ("ingested_vulns", "ingest_docs", "sast_findings", "vex_statements",
                     "sbom_snapshots", "cdr_detections", "edr_sensors", "owned_sensors",
                     "dspm_content", "aidr_decisions",
                     # v43 (P1.8): code provenance, pushed by pipelines like the rest
                     "code_scans", "code_sightings", "attestations")

    def purge_ingest(self, account: str) -> Dict[str, int]:
        """Delete every push-ingested row keyed on ``account``; returns the rows removed
        per table. The hub calls it when an account is bound to a workspace for the
        FIRST time (``PlatformService.init_onboarding``): whatever is stored against it
        then was written while it belonged to no tenant, by whoever held an ingest token
        and guessed the id, and must not surface as the new owner's findings (review
        R-57). One choke point rather than a filter on every read path, because a read
        path that forgot the filter would reopen the hole."""
        removed: Dict[str, int] = {}
        snaps = "SELECT snapshot_id FROM sbom_snapshots WHERE account=?"
        with self._be.transaction():
            for child in ("sbom_snapshot_cves", "sbom_components",
                          "sbom_snapshot_meta", "sbom_component_detail"):
                removed[child] = int(self._be.scalar(
                    f"SELECT COUNT(*) FROM {child} WHERE snapshot_id IN ({snaps})",
                    (account,)) or 0)
                self._be.execute(f"DELETE FROM {child} WHERE snapshot_id IN ({snaps})",
                                 (account,))
            for table in self.INGEST_TABLES:
                removed[table] = int(self._be.scalar(
                    f"SELECT COUNT(*) FROM {table} WHERE account=?", (account,)) or 0)
                self._be.execute(f"DELETE FROM {table} WHERE account=?", (account,))
        return {t: n for t, n in removed.items() if n}

    # ── external-vuln ingest plane (v5) ───────────────────────────────────────
    _INGV_OWNED_COLS = ["account", "node_id", "cve", "node_kind", "package",
                        "installed_version", "fixed_version", "severity", "cvss_base",
                        "epss", "kev", "exploit_available", "sources_json", "suppressed",
                        "mapping_status", "first_ingested_epoch", "last_seen_epoch", "doc_id"]

    def upsert_ingest_doc(self, account: str, doc_id: str, source_format: str,
                          source_tool: Optional[str], target_resource: Optional[str],
                          resolved_node: Optional[str], finding_count: int, status: str,
                          error: Optional[str], epoch: int) -> None:
        """Record an upload in the audit ledger. ``doc_id`` is the content hash, so
        re-uploading identical content is a stable no-op refresh (idempotent)."""
        self._be.upsert(
            "ingest_docs",
            ["doc_id", "account", "source_format", "source_tool", "target_resource",
             "resolved_node", "finding_count", "status", "error", "ingested_epoch"],
            ["doc_id"],
            ["account", "source_format", "source_tool", "target_resource",
             "resolved_node", "finding_count", "status", "error", "ingested_epoch"],
            (doc_id, account, source_format, source_tool, target_resource,
             resolved_node, int(finding_count), status, error, int(epoch)))

    def get_ingest_doc(self, doc_id: str) -> Optional[Dict]:
        row = self._be.query_one("SELECT * FROM ingest_docs WHERE doc_id=?", (doc_id,))
        return dict(row) if row else None

    def list_ingest_docs(self, account: str, limit: int = 200) -> List[Dict]:
        rows = self._be.query_all(
            "SELECT * FROM ingest_docs WHERE account=? ORDER BY ingested_epoch DESC "
            "LIMIT ?", (account, int(limit)))
        return [dict(r) for r in rows]

    # ── v40 (parity plan P6.2): ingested OpenAPI / Swagger specs ──────────────────
    def upsert_api_spec(self, account: str, doc_id: str, *, source_format: str,
                        title: str, version: str, source_tool: Optional[str],
                        target_resource: Optional[str], reduced: Dict,
                        epoch: int) -> None:
        """Store one spec's REDUCED form. ``doc_id`` is the content hash, so re-posting
        the same document refreshes its row instead of adding a second one."""
        self._be.upsert(
            "api_specs",
            ["account", "doc_id", "source_format", "title", "version", "source_tool",
             "target_resource", "operation_count", "reduced_json", "ingested_epoch"],
            ["account", "doc_id"],
            ["source_format", "title", "version", "source_tool", "target_resource",
             "operation_count", "reduced_json", "ingested_epoch"],
            (account, doc_id, source_format, title or "", version or "", source_tool,
             target_resource, int(reduced.get("operations_total") or 0),
             json.dumps(reduced, sort_keys=True, separators=(",", ":")), int(epoch)))

    def list_api_specs(self, account: str) -> List[Dict]:
        """Every spec ingested for ``account``, newest first, with ``reduced`` decoded."""
        rows = self._be.query_all(
            "SELECT * FROM api_specs WHERE account=? ORDER BY ingested_epoch DESC, doc_id",
            (account,))
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["reduced"] = json.loads(d.pop("reduced_json") or "{}")
            except ValueError:
                d["reduced"] = {}
            out.append(d)
        return out

    def delete_api_spec(self, account: str, doc_id: str) -> bool:
        cur = self._be.execute("DELETE FROM api_specs WHERE account=? AND doc_id=?",
                               (account, doc_id))
        return bool(getattr(cur, "rowcount", 0))

    def upsert_ingested_vuln(self, row: Dict) -> None:
        """Upsert the OWNED facts for one (account, node_id, cve). N reporters =
        a ``sources`` set-union; ``first_ingested_epoch`` keeps the MIN. Verdict
        (reachability) columns are NOT written here — ``write_ingested_verdict``
        does that AFTER the re-run, so a verdict is never reset to 0 mid-flight."""
        acct, node, cve = row["account"], row["node_id"], row["cve"]
        sources = set(row.get("sources") or [])
        first = int(row["last_seen_epoch"])
        existing = self._be.query_one(
            "SELECT sources_json, first_ingested_epoch FROM ingested_vulns "
            "WHERE account=? AND node_id=? AND cve=?", (acct, node, cve))
        if existing:
            e = dict(existing)
            sources |= set(_load_json_list(e.get("sources_json")))
            if e.get("first_ingested_epoch") is not None:
                first = min(first, int(e["first_ingested_epoch"]))
        self._be.upsert(
            "ingested_vulns", self._INGV_OWNED_COLS, ["account", "node_id", "cve"],
            self._INGV_OWNED_COLS[3:],
            (acct, node, cve, row.get("node_kind"), row.get("package"),
             row.get("installed_version"), row.get("fixed_version"), row.get("severity"),
             row.get("cvss_base"), row.get("epss"), int(bool(row.get("kev"))),
             row.get("exploit_available"), json.dumps(sorted(sources)),
             int(bool(row.get("suppressed"))), row.get("mapping_status", "resolved"),
             first, int(row["last_seen_epoch"]), row.get("doc_id")))

    def write_ingested_verdict(self, account: str, node_id: str, cve: str, v: Dict) -> None:
        self._be.execute(
            "UPDATE ingested_vulns SET reachable_from_internet=?, on_attack_path=?, "
            "reaches_crown=?, terminal_kinds_json=?, priority_score=?, priority_band=?, "
            "driving_path=? WHERE account=? AND node_id=? AND cve=?",
            (int(bool(v.get("reachable_from_internet"))), int(bool(v.get("on_attack_path"))),
             int(bool(v.get("reaches_crown"))), json.dumps(v.get("terminal_kinds") or []),
             int(v.get("priority_score") or 0), v.get("priority_band"),
             v.get("driving_path"), account, node_id, cve))

    def set_ingested_suppressed(self, account: str, node_id: str, cve: str, suppressed: bool) -> None:
        """Flip the VEX ``suppressed`` flag on an owned (account,node,cve) row — a suppressed
        row emits no HAS_VULN edge on the next verdict re-run, so it gets an empty path."""
        self._be.execute(
            "UPDATE ingested_vulns SET suppressed=? WHERE account=? AND node_id=? AND cve=?",
            (int(bool(suppressed)), account, node_id, cve))

    def account_ingested_rows(self, account: str) -> List[Dict]:
        """Every owned row for an account (unfiltered) — the verdict recompute
        reads these to rebuild reachability against the latest graph."""
        return [self._ingv_row(dict(r)) for r in self._be.query_all(
            "SELECT * FROM ingested_vulns WHERE account=?", (account,))]

    def list_ingested_vulns(self, account: str, *, min_band: Optional[str] = None,
                            kev: Optional[bool] = None, on_path: Optional[bool] = None,
                            source: Optional[str] = None, node: Optional[str] = None,
                            include_suppressed: bool = True, sort: str = "priority",
                            limit: int = 2000) -> List[Dict]:
        sql = ["SELECT * FROM ingested_vulns WHERE account=?"]
        params: List = [account]
        if kev is not None:
            sql.append("AND kev=?"); params.append(int(bool(kev)))
        if on_path is not None:
            sql.append("AND on_attack_path=?"); params.append(int(bool(on_path)))
        if node:
            sql.append("AND node_id=?"); params.append(node)
        if not include_suppressed:
            sql.append("AND suppressed=0")
        # A leading "(col IS NULL)" term is NULLS-LAST on BOTH engines (sqlite sorts the
        # 0/1 ASC, Postgres sorts the boolean FALSE-first) — priority_score is NOT NULL,
        # but epss/cvss_base are nullable and would otherwise order differently per engine.
        order = {"priority": "priority_score DESC",
                 "epss": "(epss IS NULL), epss DESC",
                 "severity": "(cvss_base IS NULL), cvss_base DESC"}.get(sort, "priority_score DESC")
        # min_band (derived from priority_band) and source (a JSON set) are filtered in
        # Python, so the LIMIT is applied AFTER them — never truncating before filtering.
        sql.append(f"ORDER BY {order}, cve")
        rows = [self._ingv_row(dict(r))
                for r in self._be.query_all(" ".join(sql), tuple(params))]
        if min_band:
            floor = _BAND_ORDER.get(min_band.upper(), 0)
            rows = [r for r in rows
                    if _BAND_ORDER.get((r.get("priority_band") or "").upper(), 0) >= floor]
        if source:
            rows = [r for r in rows if source in (r.get("sources") or [])]
        return rows[:int(limit)]

    def get_ingested_cve(self, account: str, cve: str) -> List[Dict]:
        rows = self._be.query_all(
            "SELECT * FROM ingested_vulns WHERE account=? AND cve=? "
            "ORDER BY priority_score DESC", (account, cve))
        return [self._ingv_row(dict(r)) for r in rows]

    @staticmethod
    def _ingv_row(r: Dict) -> Dict:
        r["sources"] = _load_json_list(r.get("sources_json"))
        r["terminal_kinds"] = _load_json_list(r.get("terminal_kinds_json"))
        for f in ("kev", "suppressed", "reachable_from_internet",
                  "on_attack_path", "reaches_crown"):
            r[f] = bool(r.get(f))
        return r

    # ── SAST findings (CodeQL / Semgrep ingest lane, v18) ────────────────────────
    _SAST_OWNED_COLS = ["account", "node_id", "weakness_id", "node_kind", "rule_id",
                        "rule_name", "message", "severity", "cvss_base", "cwe",
                        "location", "start_line", "source_tool", "sources_json",
                        "suppressed", "mapping_status", "first_ingested_epoch",
                        "last_seen_epoch", "doc_id", "code_reachable", "status",
                        "vendor_json"]

    def upsert_sast_finding(self, row: Dict) -> None:
        """Upsert the OWNED facts for one (account, node_id, weakness_id). N reporting
        tools = a ``sources`` set-union; ``first_ingested_epoch`` keeps the MIN. Verdict
        (reachability) columns are written by ``write_sast_verdict`` AFTER the re-run, so
        they are never reset to 0 mid-flight — identical discipline to ingested_vulns."""
        acct, node, wid = row["account"], row["node_id"], row["weakness_id"]
        sources = set(row.get("sources") or [])
        first = int(row["last_seen_epoch"])
        existing = self._be.query_one(
            "SELECT sources_json, first_ingested_epoch FROM sast_findings "
            "WHERE account=? AND node_id=? AND weakness_id=?", (acct, node, wid))
        if existing:
            e = dict(existing)
            sources |= set(_load_json_list(e.get("sources_json")))
            if e.get("first_ingested_epoch") is not None:
                first = min(first, int(e["first_ingested_epoch"]))
        self._be.upsert(
            "sast_findings", self._SAST_OWNED_COLS, ["account", "node_id", "weakness_id"],
            self._SAST_OWNED_COLS[3:],
            (acct, node, wid, row.get("node_kind"), row.get("rule_id"),
             row.get("rule_name"), row.get("message"), row.get("severity"),
             row.get("cvss_base"), row.get("cwe"), row.get("location"),
             int4_or_none(row.get("start_line")), row.get("source_tool"),
             json.dumps(sorted(sources)),
             int(bool(row.get("suppressed"))), row.get("mapping_status", "resolved"),
             first, int(row["last_seen_epoch"]), row.get("doc_id"),
             (None if row.get("code_reachable") is None else int(bool(row.get("code_reachable")))),
             row.get("status") or ("suppressed" if row.get("suppressed") else "open"),
             json.dumps({k: v for k, v in (row.get("vendor") or {}).items()
                         if v not in (None, "")}, sort_keys=True)))

    def resolve_pulled_sast(self, account: str, keys: Iterable[Tuple[str, str]], *,
                            vendor_status: str, epoch: int) -> int:
        """Mark pulled SAST rows ``resolved`` (and so suppressed): the vendor no longer
        reports them. The CALLER is the coverage gate: only a complete full re-sync may
        pass keys here (hub/cnapp_scanner_pull). The row is kept, with its history and the
        reason in ``vendor_json``, so a reappearance reopens the same row."""
        n = 0
        for node, wid in keys:
            row = self._be.query_one(
                "SELECT vendor_json FROM sast_findings WHERE account=? AND node_id=? "
                "AND weakness_id=?", (account, node, wid))
            if not row:
                continue
            vendor = _load_json_obj(dict(row).get("vendor_json"))
            vendor["vendor_status"] = vendor_status
            self._be.execute(
                "UPDATE sast_findings SET status='resolved', suppressed=1, last_seen_epoch=?, "
                "vendor_json=? WHERE account=? AND node_id=? AND weakness_id=?",
                (int(epoch), json.dumps(vendor, sort_keys=True), account, node, wid))
            n += 1
        return n

    def write_sast_verdict(self, account: str, node_id: str, weakness_id: str, v: Dict) -> None:
        self._be.execute(
            "UPDATE sast_findings SET reachable_from_internet=?, on_attack_path=?, "
            "reaches_crown=?, priority_score=?, priority_band=? "
            "WHERE account=? AND node_id=? AND weakness_id=?",
            (int(bool(v.get("reachable_from_internet"))), int(bool(v.get("on_attack_path"))),
             int(bool(v.get("reaches_crown"))), int(v.get("priority_score") or 0),
             v.get("priority_band"), account, node_id, weakness_id))

    def account_sast_rows(self, account: str) -> List[Dict]:
        """Every owned SAST row for an account — the verdict recompute reads these to
        rebuild reachability against the latest graph."""
        return [self._sast_row(dict(r)) for r in self._be.query_all(
            "SELECT * FROM sast_findings WHERE account=?", (account,))]

    def list_sast_findings(self, account: str, *, min_band: Optional[str] = None,
                           on_path: Optional[bool] = None, cwe: Optional[str] = None,
                           node: Optional[str] = None, tool: Optional[str] = None,
                           include_suppressed: bool = True, limit: int = 2000) -> List[Dict]:
        sql = ["SELECT * FROM sast_findings WHERE account=?"]
        params: List = [account]
        if on_path is not None:
            sql.append("AND on_attack_path=?"); params.append(int(bool(on_path)))
        if cwe:
            sql.append("AND cwe=?"); params.append(cwe)
        if node:
            sql.append("AND node_id=?"); params.append(node)
        if tool:
            sql.append("AND source_tool=?"); params.append(tool)
        if not include_suppressed:
            sql.append("AND suppressed=0")
        sql.append("ORDER BY priority_score DESC, weakness_id")
        rows = [self._sast_row(dict(r)) for r in self._be.query_all(" ".join(sql), tuple(params))]
        if min_band:
            floor = _BAND_ORDER.get(min_band.upper(), 0)
            rows = [r for r in rows
                    if _BAND_ORDER.get((r.get("priority_band") or "").upper(), 0) >= floor]
        return rows[:int(limit)]

    @staticmethod
    def _sast_row(r: Dict) -> Dict:
        r["sources"] = _load_json_list(r.get("sources_json"))
        for f in ("suppressed", "reachable_from_internet", "on_attack_path", "reaches_crown"):
            r[f] = bool(r.get(f))
        cr = r.get("code_reachable")
        r["code_reachable"] = None if cr is None else bool(cr)   # tri-state: unknown/False/True
        # v44 (P1.9): a row written before v44 has no status; the boolean decides it.
        r["status"] = r.get("status") or ("suppressed" if r["suppressed"] else "open")
        r["vendor"] = _load_json_obj(r.pop("vendor_json", None))
        return r

    # ── code provenance (v43, AccuKnox parity P1.8 / P1.10) ──────────────────────
    _CODE_SCAN_COLS = ["account", "doc_id", "tool", "repo", "commit_sha", "ref", "complete",
                       "finding_count", "first_epoch", "last_epoch"]
    _SIGHT_COLS = ["account", "node_id", "weakness_id", "repo", "commit_sha", "ref",
                   "first_epoch", "last_epoch"]
    _ATT_COLS = ["account", "attestation_id", "envelope", "statement_type", "predicate_type",
                 "slsa_version", "builder_id", "build_type", "subjects_json", "sources_json",
                 "signatures", "verified_key", "unverified_reason", "notes_json",
                 "first_epoch", "last_epoch"]

    def record_code_scan(self, row: Dict) -> None:
        """One engine's run over a repository, from one ingested document. Idempotent by
        (account, doc_id, tool, repo, commit): a re-post refreshes ``last_epoch`` and keeps
        the first. The repository and commit are in the key because the document's content
        hash need not change between commits (a scan with identical results), and the
        same document posted for two commits is two scans."""
        self._be.upsert(
            "code_scans", self._CODE_SCAN_COLS,
            ["account", "doc_id", "tool", "repo", "commit_sha"],
            ["ref", "complete", "finding_count", "last_epoch"],
            (row["account"], row["doc_id"], row["tool"], row["repo"],
             row.get("commit") or "", row.get("ref") or "", int(bool(row.get("complete"))),
             int(row.get("finding_count") or 0), int(row["epoch"]), int(row["epoch"])))

    def upsert_code_sighting(self, row: Dict) -> None:
        """A code finding reported at a commit. ``first_epoch`` survives every later report."""
        self._be.upsert(
            "code_sightings", self._SIGHT_COLS,
            ["account", "node_id", "weakness_id", "repo", "commit_sha", "ref"], ["last_epoch"],
            (row["account"], row["node_id"], row["weakness_id"], row["repo"],
             row.get("commit") or "", row.get("ref") or "", int(row["epoch"]),
             int(row["epoch"])))

    def list_code_scans(self, account: str) -> List[Dict]:
        rows = self._be.query_all(
            "SELECT * FROM code_scans WHERE account=? ORDER BY repo, tool, last_epoch, doc_id",
            (account,))
        out = []
        for r in rows:
            d = dict(r)
            d["commit"] = d.pop("commit_sha", "") or ""
            d["complete"] = bool(d.get("complete"))
            out.append(d)
        return out

    def list_code_sightings(self, account: str) -> List[Dict]:
        rows = self._be.query_all(
            "SELECT * FROM code_sightings WHERE account=? "
            "ORDER BY node_id, weakness_id, repo, commit_sha, ref", (account,))
        out = []
        for r in rows:
            d = dict(r)
            d["commit"] = d.pop("commit_sha", "") or ""
            out.append(d)
        return out

    def upsert_attestation(self, account: str, att: Dict, epoch: int) -> Dict:
        """Record an attestation's reduced facts (``cnapp_attest.Attestation.to_row``).

        Verification is MONOTONIC across uploads of the same statement: once a configured
        key has verified it, a later upload whose signatures do not verify (a stripped or
        re-signed copy, posted by anyone holding an ingest token) does not erase that.
        Revocation is not this method's job: ``cnapp_attest.evaluate`` re-judges the
        stored fingerprint against the trust root on every read, so removing the key
        takes effect without touching this row. Returns the stored row."""
        prev = self._be.query_one(
            "SELECT verified_key, unverified_reason, first_epoch FROM attestations "
            "WHERE account=? AND attestation_id=?", (account, att["attestation_id"]))
        key = att.get("verified_key")
        reason = att.get("unverified_reason") or ""
        first = int(epoch)
        if prev:
            p = dict(prev)
            first = min(first, int(p.get("first_epoch") or first))
            if not key and p.get("verified_key"):
                key, reason = p["verified_key"], ""
        self._be.upsert(
            "attestations", self._ATT_COLS, ["account", "attestation_id"],
            self._ATT_COLS[2:],
            (account, att["attestation_id"], att["envelope"], att["statement_type"],
             att["predicate_type"], att["slsa_version"], att.get("builder_id") or "",
             att.get("build_type") or "", json.dumps(att.get("subjects") or []),
             json.dumps(att.get("sources") or []), int(att.get("signatures") or 0), key,
             reason, json.dumps(att.get("notes") or []), first, int(epoch)))
        return self.get_attestation(account, att["attestation_id"])

    def get_attestation(self, account: str, attestation_id: str) -> Optional[Dict]:
        row = self._be.query_one("SELECT * FROM attestations WHERE account=? AND "
                                 "attestation_id=?", (account, attestation_id))
        return self._att_row(dict(row)) if row else None

    def list_attestations(self, account: str, limit: Optional[int] = None) -> List[Dict]:
        """Newest first. ``limit`` bounds the read; a caller that passes one must state
        ``count_attestations`` beside what it read, or the prefix reads as the whole."""
        sql = ("SELECT * FROM attestations WHERE account=? ORDER BY last_epoch DESC, "
               "attestation_id")
        params: List = [account]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(max(0, int(limit)))
        return [self._att_row(dict(r)) for r in self._be.query_all(sql, tuple(params))]

    def count_attestations(self, account: str) -> int:
        row = self._be.query_one("SELECT COUNT(*) AS n FROM attestations WHERE account=?",
                                 (account,))
        return int(dict(row)["n"]) if row else 0

    @staticmethod
    def _att_row(r: Dict) -> Dict:
        r["subjects"] = _load_json_list(r.pop("subjects_json", None))
        r["sources"] = _load_json_list(r.pop("sources_json", None))
        r["notes"] = _load_json_list(r.pop("notes_json", None))
        return r

    # ── supply-chain: SBOM snapshots + components + immutable CVE set + VEX (v8) ──
    _SBOM_SNAP_COLS = ["snapshot_id", "account", "node_id", "subject_key",
                       "source_format", "source_tool", "component_count", "ingested_epoch"]
    _SBOM_COMP_COLS = ["snapshot_id", "purl_identity", "name", "version", "ecosystem",
                       "origin", "purl", "license_raw", "license_spdx", "license_category"]
    _VEX_COLS = ["account", "node_id", "cve", "purl_identity", "status", "justification",
                 "vex_format", "doc_id", "first_seen_epoch", "last_seen_epoch"]

    def record_sbom_snapshot(self, row: Dict) -> None:
        """Idempotent by snapshot_id (= doc_content_id): re-uploading the same SBOM is a
        no-op refresh. Caller writes components + CVE set in the same transaction."""
        self._be.upsert(
            "sbom_snapshots", self._SBOM_SNAP_COLS, ["snapshot_id"], self._SBOM_SNAP_COLS[1:],
            (row["snapshot_id"], row["account"], row["node_id"], row["subject_key"],
             row.get("source_format", ""), row.get("source_tool"),
             int(row.get("component_count", 0)), int(row["ingested_epoch"])))

    def insert_sbom_components(self, snapshot_id: str, components: Iterable[Dict]) -> None:
        seq = [(snapshot_id, c["purl_identity"], c.get("name"), c.get("version"),
                c.get("ecosystem"), c.get("origin"), c.get("purl"),
                c.get("license_raw"), c.get("license_spdx"), c.get("license_category"))
               for c in components]
        if seq:
            self._be.upsert_many("sbom_components", self._SBOM_COMP_COLS,
                                 ["snapshot_id", "purl_identity"], self._SBOM_COMP_COLS[2:], seq)

    def put_sbom_document(self, snapshot_id: str, meta: Optional[Dict],
                          details: Dict[str, Dict]) -> None:
        """What the source document states about itself (``meta``) and about each
        component (``details``, by purl_identity). REPLACE-SET, like the CVE rows: a
        re-ingest of the same snapshot leaves exactly what the latest read kept. Nothing
        is written for a document, or a component, that states nothing."""
        self._be.execute("DELETE FROM sbom_snapshot_meta WHERE snapshot_id=?", (snapshot_id,))
        self._be.execute("DELETE FROM sbom_component_detail WHERE snapshot_id=?", (snapshot_id,))
        if meta:
            self._be.execute(
                "INSERT INTO sbom_snapshot_meta(snapshot_id, meta_json) VALUES(?,?)",
                (snapshot_id, json.dumps(meta, sort_keys=True)))
        seq = [(snapshot_id, pid, json.dumps(d, sort_keys=True))
               for pid, d in sorted(details.items()) if d]
        if seq:
            self._be.upsert_many("sbom_component_detail",
                                 ["snapshot_id", "purl_identity", "detail_json"],
                                 ["snapshot_id", "purl_identity"], ["detail_json"], seq)

    def get_sbom_meta(self, snapshot_id: str) -> Optional[Dict]:
        """The stored document metadata, or None when the snapshot's source stated none
        (or was stored before it was kept)."""
        r = self._be.query_one(
            "SELECT meta_json FROM sbom_snapshot_meta WHERE snapshot_id=?", (snapshot_id,))
        if not r:
            return None
        try:
            got = json.loads(r[0])
        except (TypeError, ValueError):
            return None
        return got if isinstance(got, dict) else None

    def get_component_details(self, snapshot_id: str) -> Dict[str, Dict]:
        """{purl_identity: detail} for the components of a snapshot that have one."""
        out: Dict[str, Dict] = {}
        for r in self._be.query_all(
                "SELECT purl_identity, detail_json FROM sbom_component_detail "
                "WHERE snapshot_id=?", (snapshot_id,)):
            try:
                d = json.loads(r[1])
            except (TypeError, ValueError):
                continue
            if isinstance(d, dict):
                out[r[0]] = d
        return out

    def insert_snapshot_cves(self, snapshot_id: str, cves: Iterable[Dict]) -> None:
        # REPLACE-SET (not upsert-accumulate): a re-sweep of the SAME image (same snapshot_id
        # = SBOM content hash) against a NEWER vuln feed may match a DIFFERENT CVE set. Clear
        # the snapshot's existing CVE rows first so a fixed/withdrawn CVE doesn't linger.
        # Called inside the ingest transaction, so the clear + insert are atomic.
        seq = [(snapshot_id, c["cve"], c.get("purl_identity", "*"), c.get("fixed_version"))
               for c in cves]
        self._be.execute("DELETE FROM sbom_snapshot_cves WHERE snapshot_id=?", (snapshot_id,))
        if seq:
            self._be.upsert_many("sbom_snapshot_cves",
                                 ["snapshot_id", "cve", "purl_identity", "fixed_version"],
                                 ["snapshot_id", "cve", "purl_identity"], ["fixed_version"], seq)

    def list_sbom_subjects(self, account: str) -> List[Dict]:
        """Diffable subjects: subject_key + snapshot count + latest epoch (newest first)."""
        rows = self._be.query_all(
            "SELECT subject_key, COUNT(*) AS snapshots, MAX(ingested_epoch) AS latest_epoch "
            "FROM sbom_snapshots WHERE account=? GROUP BY subject_key "
            "ORDER BY latest_epoch DESC", (account,))
        return [dict(r) for r in rows]

    def list_sbom_snapshots(self, account: str, subject_key: Optional[str] = None,
                            limit: int = 200) -> List[Dict]:
        sql = "SELECT * FROM sbom_snapshots WHERE account=?"
        params: List = [account]
        if subject_key:
            sql += " AND subject_key=?"; params.append(subject_key)
        sql += " ORDER BY ingested_epoch DESC LIMIT ?"; params.append(int(limit))
        return [dict(r) for r in self._be.query_all(sql, tuple(params))]

    def get_sbom_snapshot(self, snapshot_id: str) -> Optional[Dict]:
        r = self._be.query_one("SELECT * FROM sbom_snapshots WHERE snapshot_id=?", (snapshot_id,))
        return dict(r) if r else None

    def get_snapshot_components(self, snapshot_id: str) -> List[Dict]:
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM sbom_components WHERE snapshot_id=? ORDER BY name, purl_identity",
            (snapshot_id,))]

    def get_snapshot_cves(self, snapshot_id: str) -> List[Dict]:
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM sbom_snapshot_cves WHERE snapshot_id=?", (snapshot_id,))]

    @staticmethod
    def _components_from(account: str, snapshot_id: Optional[str],
                         license_category: Optional[str]):
        """The FROM and WHERE of a component read, and its parameters: one snapshot, or
        (default) the LATEST snapshot of every subject. Both branches are account-scoped
        (a snapshot from another tenant returns nothing)."""
        if snapshot_id:
            # JOIN + account predicate so a cross-account snapshot id reads nothing.
            sql = ["FROM sbom_components c JOIN sbom_snapshots s "
                   "ON c.snapshot_id=s.snapshot_id WHERE c.snapshot_id=? AND s.account=?"]
            params: List = [snapshot_id, account]
        else:
            # exactly ONE latest snapshot per subject — tie-break on snapshot_id so two
            # snapshots sharing a (second-resolution) epoch never merge into a union.
            sql = ["FROM sbom_components c JOIN sbom_snapshots s "
                   "ON c.snapshot_id=s.snapshot_id WHERE s.account=? AND s.snapshot_id=("
                   "  SELECT s2.snapshot_id FROM sbom_snapshots s2 "
                   "  WHERE s2.account=s.account AND s2.subject_key=s.subject_key "
                   "  ORDER BY s2.ingested_epoch DESC, s2.snapshot_id DESC LIMIT 1)"]
            params = [account]
        if license_category:
            sql.append("AND c.license_category=?"); params.append(license_category)
        return " ".join(sql), params

    def list_components(self, account: str, snapshot_id: Optional[str] = None,
                        license_category: Optional[str] = None,
                        limit: Optional[int] = 5000) -> List[Dict]:
        """Components for one snapshot, or (default) the LATEST snapshot of every subject.
        Both branches are account-scoped (a snapshot from another tenant returns nothing).

        ``limit`` is a DISPLAY cap: the rows sort by license category, so the cut removes
        the categories that sort last. A caller that decides something over the components
        (the license policy) passes ``limit=None`` and reads them all; a caller that lists
        them reads ``count_components`` beside the list and says when it is cut."""
        frm, params = self._components_from(account, snapshot_id, license_category)
        sql = "SELECT c.* " + frm + " ORDER BY c.license_category, c.name"
        if limit is not None:
            sql += " LIMIT ?"; params.append(int(limit))
        return [dict(r) for r in self._be.query_all(sql, tuple(params))]

    def count_components(self, account: str, snapshot_id: Optional[str] = None,
                         license_category: Optional[str] = None) -> int:
        """How many components ``list_components`` would return with no limit."""
        frm, params = self._components_from(account, snapshot_id, license_category)
        r = self._be.query_one("SELECT COUNT(*) AS n " + frm, tuple(params))
        return int(dict(r)["n"]) if r else 0

    def upsert_vex_statement(self, row: Dict) -> None:
        """Durable VEX ledger. PK (account,node_id,cve,purl_identity); '*'=product-wide.
        Re-ingest bumps last_seen, preserves first_seen (MIN)."""
        acct, node, cve = row["account"], row["node_id"], row["cve"]
        pid = row.get("purl_identity") or "*"
        last = int(row["last_seen_epoch"])
        first = last
        existing = self._be.query_one(
            "SELECT first_seen_epoch FROM vex_statements "
            "WHERE account=? AND node_id=? AND cve=? AND purl_identity=?", (acct, node, cve, pid))
        if existing and dict(existing).get("first_seen_epoch") is not None:
            first = min(first, int(dict(existing)["first_seen_epoch"]))
        self._be.upsert(
            "vex_statements", self._VEX_COLS, ["account", "node_id", "cve", "purl_identity"],
            self._VEX_COLS[4:],
            (acct, node, cve, pid, row["status"], row.get("justification"),
             row.get("vex_format", "openvex"), row.get("doc_id", ""), first, last))

    def vex_lookup(self, account: str, node_id: str, cve: str,
                   purl_identity: Optional[str] = None) -> Optional[Dict]:
        """The governing VEX statement for a (node,cve[,purl]): an exact purl match wins
        over a product-wide '*' statement. Returns None if unstated. (The caller decides
        suppression — only 'not_affected'/'fixed' suppress.)"""
        rows = [dict(r) for r in self._be.query_all(
            "SELECT * FROM vex_statements WHERE account=? AND node_id=? AND cve=? "
            "AND purl_identity IN (?, '*')", (account, node_id, cve, purl_identity or "*"))]
        if not rows:
            return None
        exact = [r for r in rows if purl_identity and r["purl_identity"] == purl_identity]
        return (exact or rows)[0]

    def list_vex_statements(self, account: str, node_id: Optional[str] = None,
                            cve: Optional[str] = None) -> List[Dict]:
        sql = ["SELECT * FROM vex_statements WHERE account=?"]
        params: List = [account]
        if node_id:
            sql.append("AND node_id=?"); params.append(node_id)
        if cve:
            sql.append("AND cve=?"); params.append(cve)
        sql.append("ORDER BY cve")
        return [dict(r) for r in self._be.query_all(" ".join(sql), tuple(params))]

    # ── CDR-lite detection ingest (v6) ────────────────────────────────────────
    _CDR_COLS = ["account", "detection_id", "source", "type", "title", "node_id",
                 "node_kind", "node_key", "mapping_status", "severity", "band",
                 "on_attack_path", "reaches_crown", "hits_crown", "reachable_from_internet",
                 "incident", "priority_score", "priority_band", "driving_path", "archived",
                 "first_seen_epoch", "last_seen_epoch"]

    def upsert_cdr_detection(self, account: str, v: Dict, epoch: int) -> None:
        """Upsert one detection verdict (PK = account + detection_id). Re-streaming
        the same detection bumps ``last_seen`` and preserves ``first_seen`` (MIN),
        so a re-stream is an idempotent refresh, never a duplicate."""
        did = v["id"]
        first = int(epoch)
        existing = self._be.query_one(
            "SELECT first_seen_epoch FROM cdr_detections WHERE account=? AND detection_id=?",
            (account, did))
        if existing and dict(existing).get("first_seen_epoch") is not None:
            first = min(first, int(dict(existing)["first_seen_epoch"]))
        self._be.upsert(
            "cdr_detections", self._CDR_COLS, ["account", "detection_id"],
            self._CDR_COLS[2:],
            (account, did, v.get("source"), v.get("type"), v.get("title"),
             v.get("node_id"), v.get("node_kind"), v.get("node_key"),
             v.get("mapping_status", "resolved"), real_or_none(v.get("severity")),
             v.get("band"),
             int(bool(v.get("on_attack_path"))), int(bool(v.get("reaches_crown"))),
             int(bool(v.get("hits_crown_node"))), int(bool(v.get("reachable_from_internet"))),
             int(bool(v.get("incident"))), int(v.get("priority_score") or 0),
             v.get("priority_band"), v.get("driving_path"), int(bool(v.get("archived"))),
             first, int(epoch)))

    def archive_cdr_detection(self, account: str, detection_id: str, epoch: int) -> bool:
        """Close a stored detection its source has resolved or muted: archived, and no
        longer an incident. False when nothing was stored under that id."""
        row = self._be.query_one(
            "SELECT detection_id FROM cdr_detections WHERE account=? AND detection_id=?",
            (account, detection_id))
        if not row:
            return False
        self._be.execute(
            "UPDATE cdr_detections SET archived=1, incident=0, last_seen_epoch=? "
            "WHERE account=? AND detection_id=?", (int(epoch), account, detection_id))
        return True

    def count_cdr_detections(self, account: str, *, since: int) -> Dict[str, int]:
        """How many of the scope's open detections were last seen at or after ``since``,
        and how many of those are incidents (the Clusters screen's alert window)."""
        r = self._be.query_one(
            "SELECT COUNT(*) AS n, COALESCE(SUM(incident), 0) AS i FROM cdr_detections "
            "WHERE account=? AND archived=0 AND last_seen_epoch>=?", (account, int(since)))
        r = dict(r) if r else {}
        return {"detections": int(r.get("n") or 0), "incidents": int(r.get("i") or 0)}

    def list_cdr_detections(self, account: str, *, incidents_only: bool = False,
                            source: Optional[str] = None, limit: int = 2000) -> List[Dict]:
        sql = ["SELECT * FROM cdr_detections WHERE account=?"]
        params: List = [account]
        if incidents_only:
            sql.append("AND incident=1 AND archived=0")
        if source:
            sql.append("AND source=?"); params.append(source)
        sql.append("ORDER BY priority_score DESC, detection_id LIMIT ?")
        params.append(int(limit))
        return [self._cdr_row(dict(r)) for r in self._be.query_all(" ".join(sql), tuple(params))]

    @staticmethod
    def _cdr_row(r: Dict) -> Dict:
        for f in ("on_attack_path", "reaches_crown", "hits_crown",
                  "reachable_from_internet", "incident", "archived"):
            if f in r:
                r[f] = bool(r.get(f))
        return r

    # ── runtime-sensor coverage inventory (v10) ───────────────────────────────
    _EDR_SENSOR_COLS = ["account", "vendor", "sensor_key", "instance_id", "resource_arn",
                        "ecs_task_arn", "pod_name", "pod_namespace", "hostname", "sensor_id",
                        "status", "reported_last_seen", "first_seen_epoch", "last_seen_epoch"]

    def upsert_edr_sensor(self, account: str, sensor_key: str, vendor: str, ident: Dict,
                          epoch: int) -> None:
        """Upsert one 'workload has a healthy sensor' fact (PK = account + vendor +
        sensor_key). Re-reporting bumps ``last_seen`` and preserves ``first_seen`` (MIN),
        so a stale sensor ages out of coverage once the customer stops pushing it."""
        first = int(epoch)
        existing = self._be.query_one(
            "SELECT first_seen_epoch FROM edr_sensors WHERE account=? AND vendor=? AND sensor_key=?",
            (account, vendor, sensor_key))
        if existing and dict(existing).get("first_seen_epoch") is not None:
            first = min(first, int(dict(existing)["first_seen_epoch"]))
        self._be.upsert(
            "edr_sensors", self._EDR_SENSOR_COLS, ["account", "vendor", "sensor_key"],
            self._EDR_SENSOR_COLS[3:],
            (account, vendor, sensor_key, ident.get("instance_id"), ident.get("resource_arn"),
             ident.get("ecs_task_arn"), ident.get("pod_name"), ident.get("pod_namespace"),
             ident.get("hostname"), ident.get("sensor_id"), ident.get("status"),
             ident.get("reported_last_seen"), first, int(epoch)))

    def list_edr_sensors(self, account: str, *, fresh_since_epoch: Optional[int] = None,
                         limit: int = 100000) -> List[Dict]:
        """Sensor inventory rows for an account, optionally only those refreshed at or after
        ``fresh_since_epoch`` (the freshness window — a sensor not re-reported within the
        window is treated as gone, so coverage reflects the LIVE fleet)."""
        sql = ["SELECT * FROM edr_sensors WHERE account=?"]
        params: List = [account]
        if fresh_since_epoch is not None:
            sql.append("AND last_seen_epoch>=?"); params.append(int(fresh_since_epoch))
        sql.append("ORDER BY last_seen_epoch DESC, sensor_id LIMIT ?")
        params.append(int(limit))
        return [dict(r) for r in self._be.query_all(" ".join(sql), tuple(params))]

    # ── owned eBPF runtime sensors (opt-in SKU, v20) ─────────────────────────────
    _OWNED_SENSOR_COLS = ["account", "sensor_id", "workspace_id", "hostname", "platform",
                          "version", "status", "node_key", "token_fingerprint",
                          "enrolled_epoch", "first_seen_epoch", "last_seen_epoch"]

    def upsert_owned_sensor(self, account: str, sensor_id: str, fields: Dict, epoch: int) -> None:
        """Enroll or heartbeat one owned sensor (PK = account + sensor_id). ``enrolled_epoch``
        and ``first_seen_epoch`` keep their MIN across re-reports; ``last_seen_epoch`` bumps,
        so a sensor that stops reporting ages out of the live fleet like an EDR sensor."""
        first = int(epoch)
        enrolled = int(fields.get("enrolled_epoch") or epoch)
        existing = self._be.query_one(
            "SELECT first_seen_epoch, enrolled_epoch FROM owned_sensors "
            "WHERE account=? AND sensor_id=?", (account, sensor_id))
        if existing:
            e = dict(existing)
            if e.get("first_seen_epoch") is not None:
                first = min(first, int(e["first_seen_epoch"]))
            if e.get("enrolled_epoch") is not None:
                enrolled = min(enrolled, int(e["enrolled_epoch"]))
        self._be.upsert(
            "owned_sensors", self._OWNED_SENSOR_COLS, ["account", "sensor_id"],
            self._OWNED_SENSOR_COLS[2:],
            (account, sensor_id, fields.get("workspace_id"), fields.get("hostname"),
             fields.get("platform"), fields.get("version"), fields.get("status"),
             fields.get("node_key"), fields.get("token_fingerprint"),
             enrolled, first, int(epoch)))

    def list_owned_sensors(self, account: str, *, fresh_since_epoch: Optional[int] = None,
                           limit: int = 100000) -> List[Dict]:
        """Enrolled owned sensors for an account, newest-heartbeat first. ``fresh_since_epoch``
        limits to sensors that reported within the freshness window."""
        sql = ["SELECT * FROM owned_sensors WHERE account=?"]
        params: List = [account]
        if fresh_since_epoch is not None:
            sql.append("AND last_seen_epoch>=?"); params.append(int(fresh_since_epoch))
        sql.append("ORDER BY last_seen_epoch DESC LIMIT ?")
        params.append(int(limit))
        return [dict(r) for r in self._be.query_all(" ".join(sql), tuple(params))]

    # ── remediation write-mode ledger (opt-in, v21) ─────────────────────────────
    _REMED_COLS = ["account", "remediation_id", "workspace_id", "check_id", "resource",
                   "action_type", "fix_key", "severity", "status", "plan_json",
                   "dry_run_json", "result_json", "revert_json", "approver", "justification",
                   "proposed_epoch", "approved_epoch", "applied_epoch", "reverted_epoch"]

    def insert_remediation(self, account: str, remediation_id: str, fields: Dict,
                           epoch: int) -> bool:
        """Record a PROPOSED remediation. Create-once: ON CONFLICT DO NOTHING, so
        re-proposing the same (account, remediation_id) never clobbers one already
        approved/applied. Returns True if a new row was written."""
        existing = self._be.query_one(
            "SELECT 1 FROM remediations WHERE account=? AND remediation_id=?",
            (account, remediation_id))
        if existing:
            return False
        self._be.upsert(
            "remediations", self._REMED_COLS, ["account", "remediation_id"], [],
            (account, remediation_id, fields.get("workspace_id"), fields.get("check_id"),
             fields.get("resource"), fields.get("action_type"), fields.get("fix_key"),
             fields.get("severity"), "proposed", fields.get("plan_json"),
             fields.get("dry_run_json"), None, None, None, None,
             int(epoch), None, None, None))
        return True

    def update_remediation(self, account: str, remediation_id: str, **fields) -> None:
        """Transition/annotate a remediation (status + approver/justification + the
        result/revert JSON + the transition epoch). Only the named columns change."""
        allowed = {"status", "plan_json", "dry_run_json", "result_json", "revert_json",
                   "approver", "justification", "approved_epoch", "applied_epoch",
                   "reverted_epoch"}
        sets, params = [], []
        for k, v in fields.items():
            if k in allowed:
                sets.append(f"{k}=?"); params.append(v)
        if not sets:
            return
        params += [account, remediation_id]
        self._be.execute(
            f"UPDATE remediations SET {', '.join(sets)} WHERE account=? AND remediation_id=?",
            tuple(params))

    def get_remediation(self, account: str, remediation_id: str) -> Optional[Dict]:
        r = self._be.query_one(
            "SELECT * FROM remediations WHERE account=? AND remediation_id=?",
            (account, remediation_id))
        return dict(r) if r else None

    # ── K8s admission decision ledger (opt-in webhook, v22) ──────────────────────
    def record_admission_decision(self, row: Dict, epoch: int) -> None:
        """Append one DENY/WARN admission decision. Append-only (id auto-assigned).

        The ledger is namespaced by workspace: a decision is keyed by (workspace_id,
        cluster), because a cluster id is a label its webhook was deployed with and two
        tenants may use the same one (review R-29). A row is never stored without a
        namespace; one written without a workspace is the pre-tenancy default
        workspace's, which is also where v32 puts every legacy NULL row."""
        self._be.execute(
            "INSERT INTO admission_decisions(workspace_id, cluster, namespace, kind, name, "
            "decision, policy_mode, reasons_json, decided_epoch) VALUES(?,?,?,?,?,?,?,?,?)",
            (row.get("workspace_id") or DEFAULT_WORKSPACE_ID, row.get("cluster"), row.get("namespace"),
             row.get("kind"), row.get("name"), row.get("decision"), row.get("policy_mode"),
             json.dumps(row.get("reasons") or []), int(epoch)))

    def list_admission_decisions(self, *, cluster: Optional[str] = None,
                                 workspace_id: Optional[str] = None,
                                 limit: int = 500) -> List[Dict]:
        sql = ["SELECT * FROM admission_decisions"]
        where: List[str] = []
        params: List = []
        if cluster:
            where.append("cluster=?"); params.append(cluster)
        # Workspace isolation: a tenant must never read another tenant's admission
        # decisions (cluster/namespace/workload names + reasons leak topology). None
        # (single-tenant, or superadmin with no workspace) stays global.
        if workspace_id:
            where.append("workspace_id=?"); params.append(workspace_id)
        if where:
            sql.append("WHERE " + " AND ".join(where))
        sql.append("ORDER BY decided_epoch DESC, id DESC LIMIT ?")
        params.append(int(limit))
        rows = []
        for r in self._be.query_all(" ".join(sql), tuple(params)):
            d = dict(r)
            d["reasons"] = _load_json_list(d.pop("reasons_json", None))
            rows.append(d)
        return rows

    def count_admission_decisions(self, *, cluster: Optional[str] = None,
                                  workspace_id: Optional[str] = None) -> Dict[str, int]:
        """How many decisions ``list_admission_decisions`` would return with no limit, by
        decision: ``{"deny": n, "warn": n, ...}``. The list is cut at its limit; a roll-up
        counted over the list would be a count of the page, not of the ledger."""
        sql = ["SELECT decision, COUNT(*) AS n FROM admission_decisions"]
        where: List[str] = []
        params: List = []
        if cluster:
            where.append("cluster=?"); params.append(cluster)
        if workspace_id:                       # the same isolation as the list
            where.append("workspace_id=?"); params.append(workspace_id)
        if where:
            sql.append("WHERE " + " AND ".join(where))
        sql.append("GROUP BY decision")
        return {str(dict(r)["decision"]): int(dict(r)["n"])
                for r in self._be.query_all(" ".join(sql), tuple(params))}

    # ── deep-content DSPM classifications (opt-in, v23) ──────────────────────────
    _DSPM_CONTENT_COLS = ["account", "resource", "workspace_id", "node_id", "sampled",
                          "confidence", "data_types_json", "hits_json",
                          "first_seen_epoch", "last_seen_epoch"]

    def upsert_dspm_content(self, account: str, resource: str, fields: Dict,
                            epoch: int) -> None:
        """Record one datastore's content classification (PK = account + resource). A
        re-sample overwrites the classification and bumps ``last_seen_epoch`` while
        ``first_seen_epoch`` keeps its MIN, so the asset ages like the owned-sensor fleet."""
        first = int(epoch)
        existing = self._be.query_one(
            "SELECT first_seen_epoch FROM dspm_content WHERE account=? AND resource=?",
            (account, resource))
        if existing and dict(existing).get("first_seen_epoch") is not None:
            first = min(first, int(dict(existing)["first_seen_epoch"]))
        self._be.upsert(
            "dspm_content", self._DSPM_CONTENT_COLS, ["account", "resource"],
            self._DSPM_CONTENT_COLS[2:],
            (account, resource, fields.get("workspace_id"), fields.get("node_id"),
             int(fields.get("sampled") or 0), fields.get("confidence"),
             json.dumps(fields.get("data_types") or []),
             json.dumps(fields.get("hits") or []), first, int(epoch)))

    def list_dspm_content(self, account: str, *, limit: int = 100000) -> List[Dict]:
        """Content classifications for an account, newest-sample first. The JSON columns
        are decoded back to ``data_types`` (list) and ``hits`` (list of dicts)."""
        rows = []
        for r in self._be.query_all(
                "SELECT * FROM dspm_content WHERE account=? "
                "ORDER BY last_seen_epoch DESC, resource LIMIT ?", (account, int(limit))):
            d = dict(r)
            d["data_types"] = _load_json_list(d.pop("data_types_json", None))
            d["hits"] = _load_json_list(d.pop("hits_json", None))
            rows.append(d)
        return rows

    # ── AI-runtime-detection verdict ledger (opt-in, v24) ────────────────────────
    _AIDR_COLS = ["account", "detection_id", "workspace_id", "detector", "rule",
                  "verdict", "severity", "category", "target", "principal",
                  "reached_model", "control_held", "count", "first_seen", "last_seen",
                  "first_seen_epoch", "last_seen_epoch"]

    def upsert_aidr_decision(self, account: str, fields: Dict, epoch: int) -> None:
        """Record one content-blind AI-runtime-detection verdict (PK = account + detection_id).
        A re-push overwrites the verdict and bumps ``last_seen_epoch`` while ``first_seen_epoch``
        keeps its MIN, so the console ages a verdict stream like the other opt-in ledgers."""
        did = str(fields.get("detection_id"))
        first = int(epoch)
        existing = self._be.query_one(
            "SELECT first_seen_epoch FROM aidr_decisions WHERE account=? AND detection_id=?",
            (account, did))
        if existing and dict(existing).get("first_seen_epoch") is not None:
            first = min(first, int(dict(existing)["first_seen_epoch"]))
        self._be.upsert(
            "aidr_decisions", self._AIDR_COLS, ["account", "detection_id"],
            self._AIDR_COLS[2:],
            (account, did, fields.get("workspace_id"), fields.get("detector"),
             fields.get("rule"), fields.get("verdict"), fields.get("severity"),
             fields.get("category"), fields.get("target"), fields.get("principal"),
             int(fields.get("reached_model") or 0), int(fields.get("control_held") or 0),
             int(fields.get("count") or 1), fields.get("first_seen"), fields.get("last_seen"),
             first, int(epoch)))

    def upsert_aidr_traffic(self, account: str, rows, received_at: int) -> int:
        """Record a runtime AI control's request counts (D39). A re-push of one (target,
        window) replaces it rather than adding to it."""
        n = 0
        with self._be.transaction():
            for r in rows or ():
                self._be.execute(
                    "DELETE FROM aidr_traffic WHERE account=? AND target=? AND "
                    "window_start_epoch=? AND window_end_epoch=?",
                    (account, r["target"], r["window_start_epoch"], r["window_end_epoch"]))
                self._be.execute(
                    "INSERT INTO aidr_traffic(account, target, window_start_epoch, "
                    "window_end_epoch, requests, blocked, flagged, received_at) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (account, r["target"], r["window_start_epoch"], r["window_end_epoch"],
                     int(r["requests"]), int(r["blocked"]), int(r["flagged"]),
                     int(received_at)))
                n += 1
        return n

    def list_aidr_traffic(self, account: str, *, since: int = 0) -> List[Dict]:
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM aidr_traffic WHERE account=? AND window_end_epoch>=? "
            "ORDER BY window_start_epoch, target", (account, int(since)))]

    def list_aidr_decisions(self, account: str, *, limit: int = 100000) -> List[Dict]:
        """AI-runtime-detection verdicts for an account, newest first."""
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM aidr_decisions WHERE account=? "
            "ORDER BY last_seen_epoch DESC, detection_id LIMIT ?", (account, int(limit)))]

    def list_remediations(self, account: str, *, status: Optional[str] = None,
                          limit: int = 2000) -> List[Dict]:
        sql = ["SELECT * FROM remediations WHERE account=?"]
        params: List = [account]
        if status:
            sql.append("AND status=?"); params.append(status)
        sql.append("ORDER BY proposed_epoch DESC, remediation_id LIMIT ?")
        params.append(int(limit))
        return [dict(r) for r in self._be.query_all(" ".join(sql), tuple(params))]


# ── module helpers ───────────────────────────────────────────────────────────
_BAND_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _load_json_list(raw) -> List:
    if not raw:
        return []
    try:
        v = json.loads(raw)
        return v if isinstance(v, list) else []
    except Exception:
        return []


def _load_json_obj(raw) -> Dict:
    if not raw:
        return {}
    try:
        v = json.loads(raw)
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _grade(score: float) -> str:
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    return "F"


def _glob(pattern: str, value: str) -> bool:
    """SQLite-GLOB-style case-sensitive glob (via fnmatch translate would be
    case-insensitive on some platforms, so use fnmatchcase)."""
    import fnmatch as _fn
    return _fn.fnmatchcase(value or "", pattern or "*")


def _median(xs: Sequence[int]):
    if not xs:
        return None
    s = sorted(xs)
    n = len(s)
    mid = n // 2
    return float(s[mid]) if n % 2 else round((s[mid - 1] + s[mid]) / 2, 1)


def open(path: str) -> StateStore:  # noqa: A001 - deliberate module-level facade
    """Module-level convenience: ``aws_state.open(path)`` -> StateStore."""
    return StateStore.open(path)
