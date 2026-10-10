#!/usr/bin/env python3
"""cnapp_correlationrule.py — user-authored SIEM correlation RULES as persisted objects.

A correlation rule turns several detections into one offense: a matcher over detection
facets + a time window + an entity grouping key + thresholds (min_count,
min_distinct_sources). `aws_siem_correlate` is the pure evaluator; this is the authoring +
persistence half, a first-class per-workspace CRUD object — the exact sibling of
`cnapp_customcontrol` / `cnapp_customframework`.

THE SECURITY BOUNDARY IS AT WRITE TIME
---------------------------------------
The matcher is a closed, typed DSL. `aws_siem_correlate.parse_match` rejects any unknown
field/op/shape, and this module calls it on write, so a malformed rule is a 400 at authoring
time rather than a rule that silently matches everything (or nothing). The stored form is
the parsed matcher.

WHY A CORRELATION RULE CANNOT MOVE THE POSTURE SCORE
----------------------------------------------------
Correlated cases are computed at read-time and surface in their own console; they are not
FAIL findings, and the posture score is baked from FAIL findings at scan time. Like custom
controls and policies, a correlation rule SURFACES, it does not grade.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Dict, List, Optional

from engine import aws_siem_correlate

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
MAX_NAME = 120
MAX_DESCRIPTION = 2000
MIN_WINDOW = 60                 # 1 minute
MAX_WINDOW = 7 * 24 * 3600      # 7 days
MAX_COUNT = 100
MAX_SOURCES = 20
MAX_RULES_PER_WORKSPACE = 300


class CorrelationRuleError(ValueError):
    """A rejected correlation rule. Carries a message meant for the author."""


def _clean(value, field: str, limit: int, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise CorrelationRuleError(f"{field} must be a string")
    value = value.strip()
    if required and not value:
        raise CorrelationRuleError(f"{field} is required")
    if len(value) > limit:
        raise CorrelationRuleError(f"{field} exceeds {limit} characters")
    return value


def _int(value, field: str, lo: int, hi: int, default: int) -> int:
    if value is None or value == "":
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise CorrelationRuleError(f"{field} must be an integer")
    if n < lo or n > hi:
        raise CorrelationRuleError(f"{field} must be between {lo} and {hi}")
    return n


def validate(body: dict, *, rule_id: Optional[str] = None) -> dict:
    """Normalize + validate an authored correlation rule. Raises CorrelationRuleError on
    anything malformed — including a matcher aws_siem_correlate.parse_match rejects. Returns
    the stored shape (the same shape aws_siem_correlate.evaluate reads)."""
    if not isinstance(body, dict):
        raise CorrelationRuleError("rule must be an object")
    name = _clean(body.get("name"), "name", MAX_NAME, required=True)
    description = _clean(body.get("description"), "description", MAX_DESCRIPTION)
    severity = body.get("severity") or "HIGH"
    if severity not in SEVERITIES:
        raise CorrelationRuleError(f"severity must be one of {', '.join(SEVERITIES)}")
    group_by = body.get("group_by") or "node_key"
    if group_by not in aws_siem_correlate.GROUP_KEYS:
        raise CorrelationRuleError(
            f"group_by must be one of {', '.join(aws_siem_correlate.GROUP_KEYS)}")
    window_seconds = _int(body.get("window_seconds"), "window_seconds", MIN_WINDOW, MAX_WINDOW, 3600)
    min_count = _int(body.get("min_count"), "min_count", 1, MAX_COUNT, 2)
    min_distinct_sources = _int(body.get("min_distinct_sources"), "min_distinct_sources",
                                1, MAX_SOURCES, 1)
    try:
        match = aws_siem_correlate.parse_match(body.get("match"))
    except aws_siem_correlate.MatchError as e:
        raise CorrelationRuleError(f"match is not valid: {e}") from e
    return {
        "id": rule_id or ("cr-" + uuid.uuid4().hex[:12]),
        "name": name,
        "description": description,
        "severity": severity,
        "group_by": group_by,
        "window_seconds": window_seconds,
        "min_count": min_count,
        "min_distinct_sources": min_distinct_sources,
        "match": match,
        "enabled": bool(body.get("enabled", True)),
    }


class CorrelationRuleStore:
    """Workspace-scoped CRUD over authored correlation rules. Mirrors CustomControlStore /
    CustomFrameworkStore: an injected backend, no ambient tenant, every method explicit about
    its workspace (a rule leaking across a boundary would surface one tenant's cases in
    another's console)."""

    def __init__(self, backend, *, now=None) -> None:
        self._be = backend
        self._now = now or (lambda: int(time.time()))

    _COLS = ("rule_id, workspace_id, name, description, severity, window_seconds, group_by, "
             "min_count, min_distinct_sources, match_json, enabled, created_by, created_at, "
             "updated_at")

    # ── read ────────────────────────────────────────────────────────────────
    def list(self, workspace_id: Optional[str], *, enabled_only: bool = False) -> List[dict]:
        sql = f"SELECT {self._COLS} FROM correlation_rules"
        args: List = []
        clauses = []
        if workspace_id is not None:
            clauses.append("workspace_id = ?"); args.append(workspace_id)
        if enabled_only:
            clauses.append("enabled = 1")
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY name, rule_id"
        return [self._row(dict(r)) for r in self._be.query_all(sql, args)]

    def get(self, workspace_id: Optional[str], rule_id: str) -> Optional[dict]:
        for r in self.list(workspace_id):
            if r["id"] == rule_id:
                return r
        return None

    # ── write ───────────────────────────────────────────────────────────────
    def create(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        rule = validate(body)
        existing = self.list(workspace_id)
        if len(existing) >= MAX_RULES_PER_WORKSPACE:
            raise CorrelationRuleError(
                f"workspace already has {len(existing)} rules (limit {MAX_RULES_PER_WORKSPACE})")
        if any(r["name"].lower() == rule["name"].lower() for r in existing):
            raise CorrelationRuleError(f"a rule named {rule['name']!r} already exists")
        ts = self._now()
        self._be.execute(
            "INSERT INTO correlation_rules(rule_id, workspace_id, name, description, severity, "
            "window_seconds, group_by, min_count, min_distinct_sources, match_json, enabled, "
            "created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rule["id"], workspace_id, rule["name"], rule["description"], rule["severity"],
             rule["window_seconds"], rule["group_by"], rule["min_count"],
             rule["min_distinct_sources"], json.dumps(rule["match"], separators=(",", ":")),
             1 if rule["enabled"] else 0, created_by, ts, ts))
        return self.get(workspace_id, rule["id"])

    def update(self, workspace_id: str, rule_id: str, body: dict) -> Optional[dict]:
        current = self.get(workspace_id, rule_id)
        if current is None:
            return None
        merged = {**current, **{k: v for k, v in (body or {}).items() if v is not None}}
        rule = validate(merged, rule_id=rule_id)
        clash = [r for r in self.list(workspace_id)
                 if r["name"].lower() == rule["name"].lower() and r["id"] != rule_id]
        if clash:
            raise CorrelationRuleError(f"a rule named {rule['name']!r} already exists")
        self._be.execute(
            "UPDATE correlation_rules SET name=?, description=?, severity=?, window_seconds=?, "
            "group_by=?, min_count=?, min_distinct_sources=?, match_json=?, enabled=?, "
            "updated_at=? WHERE rule_id=? AND workspace_id=?",
            (rule["name"], rule["description"], rule["severity"], rule["window_seconds"],
             rule["group_by"], rule["min_count"], rule["min_distinct_sources"],
             json.dumps(rule["match"], separators=(",", ":")), 1 if rule["enabled"] else 0,
             self._now(), rule_id, workspace_id))
        return self.get(workspace_id, rule_id)

    def delete(self, workspace_id: str, rule_id: str) -> bool:
        r = self._be.execute(
            "DELETE FROM correlation_rules WHERE rule_id=? AND workspace_id=?",
            (rule_id, workspace_id))
        return r.rowcount > 0

    # ── row -> the shape aws_siem_correlate.evaluate consumes ───────────────
    @staticmethod
    def _row(r: dict) -> dict:
        try:
            match = json.loads(r["match_json"]) if r["match_json"] else {}
            if not isinstance(match, dict):
                match = {}
        except (TypeError, ValueError):
            match = {}                    # unreadable JSON degrades to an inert rule
        return {
            "id": r["rule_id"], "workspace_id": r["workspace_id"], "name": r["name"],
            "description": r["description"], "severity": r["severity"],
            "window_seconds": r["window_seconds"], "group_by": r["group_by"],
            "min_count": r["min_count"], "min_distinct_sources": r["min_distinct_sources"],
            "match": match, "enabled": bool(r["enabled"]),
            "created_by": r["created_by"], "created_at": r["created_at"],
            "updated_at": r["updated_at"], "source": "custom",
        }
