"""The finding workflow's hard invariants (parity plan P0.5, §8, review R-04).

A workflow rule or a custom status can NEVER close, resolve or suppress a finding, never
free a connector ledger row, never enter --fail-on gating, the posture score or the
compliance scorecard, and never create a waiver. Snooze hides from a default view only,
is bounded, expires by itself and stays counted.

Two kinds of proof, because each covers the other's blind spot:

  * BEHAVIOUR: every table outside the five workflow tables, the stored scan payload, the
    finding catalog, the account summary and the compliance scorecard are byte-identical
    before and after a workspace runs every kind of rule and a person uses every kind of
    annotation, including statuses that sound like progress and a snooze;
  * SOURCE: every SQL statement in the workflow store names only the workflow tables, the
    pure core contains no SQL and imports nothing but the standard library, and the
    service's workflow methods call none of the methods that resolve, waive, re-score or
    touch the connector ledger. A future edit that adds such a call fails here before any
    behaviour test would have to notice it.
"""
import ast
import copy
import inspect
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import _workflow_estate as E                                               # noqa: E402
from engine import aws_live_scanner as als                                  # noqa: E402
from hub import cnapp_service, cnapp_workflow, cnapp_workflow_store         # noqa: E402
from store import aws_state_dialect                                         # noqa: E402
import _source_cache as SC                                                # noqa: E402

A, DAY = E.A, E.DAY
WORKFLOW_TABLES = set(aws_state_dialect.WORKFLOW_TABLES)


def _dump(be):
    """Every row of every table the workflow does not own.

    One exception, checked on its own in the test that uses this: a TICKET the workflow
    files is also a row of the connector's delivery ledger (rule_id NULL), so a routing
    rule never files the same finding twice and ticket status sync reads it back. Those
    rows, and the ledger's AUTOINCREMENT counter they move, are set aside here; every
    other ledger row is still compared byte for byte."""
    out = {}
    names = [r[0] for r in be.raw.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()]
    for t in names:
        if t in WORKFLOW_TABLES:
            continue
        where = " WHERE rule_id IS NOT NULL" if t == "notification_log" else ""
        rows = [tuple(r) for r in be.raw.execute(f"SELECT * FROM {t}{where}").fetchall()]
        if t == "sqlite_sequence":                      # the AUTOINCREMENT counters
            rows = [r for r in rows if r[0] not in WORKFLOW_TABLES | {"notification_log"}]
        out[t] = sorted(rows, key=repr)
    return out


def _workflow_ticket_rows(be):
    return [dict(r) for r in be.query_all(
        "SELECT * FROM notification_log WHERE rule_id IS NULL ORDER BY id")]


def _observable(svc):
    """Everything that counts a finding, scores it, gates on it or resolves it."""
    return {
        "payload": copy.deepcopy(svc.results.get_latest(A)),
        "catalog": copy.deepcopy(svc.get_finding_catalog(A)),
        "org_findings": copy.deepcopy(svc.org_findings(workspace_id="ws-a")),
        "summary": copy.deepcopy(svc.get_account_summary(A)),
        "compliance": copy.deepcopy(svc.get_account_compliance(A)),
        "fail_on_high": als.fails_threshold(
            [_R(r) for r in svc.results.get_latest(A)["results"]], "HIGH"),
        "drift": copy.deepcopy(svc.get_drift(A)),
        "waivers": svc.state.list_waivers(A, scan_epoch=E.T0 + 400 * DAY),
        "open": sorted((f["finding_key"], f["status"])
                       for f in svc.state.findings_for_period(A)),
        "tables": _dump(svc.registry._be),
    }


class _R:
    def __init__(self, d):
        self.status, self.severity = d.get("status"), d.get("severity")
        self.check_id = d.get("check_id")


def _route(svc):
    """A connector routing rule that has already delivered S3-01: an OPEN, SENT row in the
    connector ledger, which the workflow must neither free nor duplicate."""
    svc.create_rule(svc.test_ids["jira"], {"name": "route crits", "min_severity": "CRITICAL"})
    svc.notify_account(A)


def _everything(svc):
    """Every rule action, every annotation, every closure-adjacent honest status."""
    statuses = {n: svc.create_workflow_status("ws-a", {"name": n})["id"] for n in (
        "Triaged", "in remediation", "risk accepted pending approval", "awaiting rescan",
        "waiver requested")}
    jira = svc.test_ids["jira"]
    svc.create_workflow_rule("ws-a", {
        "name": "everything", "match": {"check_globs": ["*"]}, "actions": [
            {"type": "assign", "assignee": "team:secops"},
            {"type": "label", "add": ["pci", "triage"]},
            {"type": "set_status", "status_id": statuses["risk accepted pending approval"]},
            {"type": "snooze", "days": 90},
            {"type": "ticket", "connector_id": jira},
            {"type": "notify", "connector_id": jira}]})
    svc.create_workflow_rule("ws-a", {
        "name": "second", "priority": 200, "match": {"labels_any": ["pci"]},
        "actions": [{"type": "set_status", "status_id": statuses["awaiting rescan"]},
                    {"type": "label", "remove": ["pci"]}]})
    svc.preview_workflow(A)
    for scan in ("s1", "s1", "s2"):
        svc.run_workflow(A, scan_id=scan)
    for check in ("S3-01", "EC2-07", "LOG-02"):
        svc.annotate_finding(A, check, {"status_id": statuses["awaiting rescan"],
                                        "snooze_days": 30, "assignee": "bob",
                                        "labels_add": ["sox"], "reason": "rescan Friday"},
                             actor="lead@acme")
    return statuses


def test_the_workflow_changes_nothing_that_counts_scores_gates_or_resolves():
    svc, http, clock = E.hub()
    _route(svc)
    before = _observable(svc)
    assert before["tables"]["notification_log"], "no connector ledger row to protect"
    _everything(svc)
    # the workflow DID act (or this test would prove nothing) ...
    assert svc.workflow_annotations(A)["counts"]["snoozed"] == 3
    assert any(a["outcome"] == "sent" for a in svc.workflow_actions(A))
    # ... and nothing outside its own five tables moved
    after = _observable(svc)
    for key in before:
        assert after[key] == before[key], f"the workflow changed {key}"
    # The one thing it adds outside them: each ticket it filed, as the connector-ledger
    # twin of its own ledger row (same finding, same reference), open and new. Nothing
    # else: no row for a notify, none for the finding the routing rule already holds.
    be = svc.registry._be
    assert not _workflow_ticket_rows(be) == [], "the workflow filed no ticket"
    sent = {(a["check_id"], a["external_ref"]) for a in svc.workflow_actions(A)
            if a["action_type"] == "ticket" and a["outcome"] == "sent"}
    rows = _workflow_ticket_rows(be)
    assert {(r["check_id"], r["external_ref"]) for r in rows} == sent
    assert all((r["account"], r["state"], r["kind"], r["status"]) == (A, "open", "new", "sent")
               for r in rows)
    assert "S3-01" not in {r["check_id"] for r in rows}      # the routed row stayed alone


def test_a_snoozed_finding_stays_counted_and_its_state_untouched_until_and_after_expiry():
    svc, _, clock = E.hub()
    svc.create_workflow_rule("ws-a", {"name": "snooze all", "match": {"check_globs": ["*"]},
                                      "actions": [{"type": "snooze", "days": 2}]})
    catalog = copy.deepcopy(svc.get_finding_catalog(A))
    svc.run_workflow(A)
    view = svc.workflow_annotations(A)
    assert view["counts"]["findings"] == 3 and view["counts"]["snoozed"] == 3
    assert svc.get_finding_catalog(A) == catalog
    assert len(svc.org_findings(workspace_id="ws-a")) == len(catalog)
    clock.t += 2 * DAY
    view = svc.workflow_annotations(A)
    assert view["counts"]["snoozed"] == 0 and view["counts"]["findings"] == 3
    assert all(a["snooze_expired"] for a in view["annotations"])


def test_a_status_never_reads_as_the_finding_s_state_in_any_response():
    svc, *_ = E.hub()
    sid = svc.create_workflow_status("ws-a", {"name": "Triaged"})["id"]
    out = svc.annotate_finding(A, "S3-01", {"status_id": sid, "reason": "seen"}, actor="u")
    ann = out["annotation"]
    assert "status" not in ann and ann["custom_status"]["name"] == "Triaged"
    assert ann["annotation"] is True
    assert cnapp_workflow.ANNOTATION_NOTE in (out["note"],)
    assert "rescan" in out["note"] and "waiver" in out["note"]
    (entry,) = [e for e in svc.get_finding_catalog(A) if e["check_id"] == "S3-01"]
    assert entry["status"] == "FAIL" and "custom_status" not in entry and "workflow" not in entry


# ── SOURCE: the store names only its own tables ────────────────────────────────
_SQL_TABLE = re.compile(r"\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|FROM|JOIN|INTO)\s+(\w+)",
                        re.IGNORECASE)
_SQL_START = re.compile(r"^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)\b", re.IGNORECASE)


def _strings(tree):
    """Every string constant, with an f-string's literal parts joined (so the table name
    after an interpolated column list is still seen)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            yield "".join(v.value if isinstance(v, ast.Constant) else " x "
                          for v in node.values)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value


def _store_tree():
    return ast.parse(inspect.getsource(cnapp_workflow_store))


def test_every_sql_statement_in_the_workflow_store_names_only_workflow_tables():
    named, statements = set(), 0
    for s in _strings(_store_tree()):
        if not _SQL_START.search(s):
            continue
        statements += 1
        named |= {t.lower() for t in _SQL_TABLE.findall(s)}
    assert statements >= 15, "the walk found suspiciously few SQL statements"
    assert named and named <= WORKFLOW_TABLES, f"the store touches {sorted(named - WORKFLOW_TABLES)}"


def test_every_upsert_in_the_workflow_store_targets_a_workflow_table():
    targets = []
    for node in ast.walk(_store_tree()):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("upsert", "upsert_many")):
            arg = node.args[0]
            assert isinstance(arg, ast.Constant), "an upsert target must be a literal"
            targets.append(arg.value)
    assert targets and set(targets) <= WORKFLOW_TABLES


def test_the_pure_core_holds_no_sql_and_imports_only_the_standard_library():
    tree = ast.parse(inspect.getsource(cnapp_workflow))
    assert not [s for s in _strings(tree) if _SQL_START.search(s) and _SQL_TABLE.search(s)]
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] in {"__future__", "hashlib", "json", "re",
                                                         "uuid", "dataclasses", "datetime",
                                                         "typing"}, node.module
        elif isinstance(node, ast.Import):
            for a in node.names:
                assert a.name in {"hashlib", "json", "re", "uuid"}, a.name


#: Methods that resolve, waive, re-score, re-store a scan or touch the connector ledger.
FORBIDDEN = {
    "record_scan", "record_coverage", "record_posture", "classify_and_diff", "apply_waiver",
    "revoke_waiver", "filter_suppressed", "set_ingested_suppressed", "record_lifecycle",
    "claim_notification", "bump_notification", "mark_sent", "mark_failed", "resolve_ledger",
    "resolve_stale", "run_rules", "claim_digest", "mark_digest_sent", "mark_digest_failed",
    "put", "upsert_finding", "set_onboarding_status", "record_scan_job",
}


def _workflow_methods():
    out = []
    for name, fn in inspect.getmembers(cnapp_service.PlatformService, inspect.isfunction):
        if "workflow" in name or "annotat" in name:
            out.append((name, fn))
    return out


def test_the_service_s_workflow_methods_call_nothing_that_resolves_waives_or_rescores():
    methods = _workflow_methods()
    assert len(methods) >= 20, "the walk found suspiciously few workflow methods"
    for name, fn in methods:
        tree = ast.parse("if True:\n" + inspect.getsource(fn))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN, f"{name} calls {node.func.attr}"
            if isinstance(node, ast.Attribute) and node.attr in ("_be", "raw"):
                pytest.fail(f"{name} reaches the database directly ({node.attr})")


def test_the_store_calls_nothing_that_resolves_waives_or_rescores():
    for node in ast.walk(_store_tree()):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in FORBIDDEN, node.func.attr


def test_no_other_module_queries_the_workflow_tables():
    """The other half of "an annotation never counts": no module that scores, gates,
    resolves, reports or exports reads these tables, so an annotation cannot leak into any
    of them. Only the store that owns them (and the two DDL modules) may name them in SQL."""
    allowed = {"store/aws_state.py", "store/aws_state_dialect.py", "hub/cnapp_workflow_store.py"}
    offenders, scanned = [], 0
    for pkg in ("engine", "hub", "store", "providers", "scripts"):
        top = os.path.join(ROOT, pkg)
        for name in sorted(os.listdir(top)):
            if not name.endswith(".py"):
                continue
            rel = f"{pkg}/{name}"
            scanned += 1
            if rel in allowed:
                continue
            tree = SC.tree(os.path.join(top, name))
            for s in _strings(tree):
                hit = {t.lower() for t in _SQL_TABLE.findall(s)} & WORKFLOW_TABLES
                if hit:
                    offenders.append((rel, sorted(hit)))
    assert scanned > 200, "the walk found suspiciously few modules"
    assert offenders == [], f"modules outside the workflow store query its tables: {offenders}"
