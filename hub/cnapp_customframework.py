#!/usr/bin/env python3
"""cnapp_customframework.py — user-authored compliance FRAMEWORKS as persisted objects.

WHAT THIS ADDS
--------------
MonitorCloud ships frozen native + crosswalk-derived frameworks. This lets a customer author
THEIR OWN: a named framework (e.g. "ACME Baseline v1") whose controls each point at the
MonitorCloud checks and/or their own saved WQL Controls that satisfy them. `aws_customframework`
scores it at read time against an account's findings; this module is the authoring +
persistence half, a first-class per-workspace CRUD object — the exact sibling of
`cnapp_customcontrol`.

WHY IT CANNOT MOVE A NATIVE/DERIVED FRAMEWORK NUMBER
----------------------------------------------------
A custom framework is a separate, read-time artifact. It never enters `COMPLIANCE_MAP`,
`crosswalk.json`, or the frozen NIST universe; it is evaluated from the account's findings
and emitted under its own endpoint. So the shipped compliance figures do not move, and a
customer's own framework grades only their own posture in their own language.

VALIDATION IS AT WRITE TIME
---------------------------
Control refs are bounded and typed here; existence of each referenced check/control is a
non-fatal WARNING surfaced with the saved object (the Applications pattern), not a hard
error — a framework that references a check that does not fire is inert, not invalid, and
the author should be told at save time rather than left to infer it.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Dict, List, Optional

MAX_NAME = 120
MAX_DESCRIPTION = 2000
MAX_VERSION = 40
MAX_TITLE = 200
MAX_REQUIREMENT = 2000
MAX_REF = 120
MAX_CONTROLS_PER_FRAMEWORK = 300
MAX_REFS_PER_CONTROL = 200
MAX_FRAMEWORKS_PER_WORKSPACE = 100


class FrameworkError(ValueError):
    """A rejected framework definition. Carries a message meant for the author."""


def _clean(value, field: str, limit: int, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise FrameworkError(f"{field} must be a string")
    value = value.strip()
    if required and not value:
        raise FrameworkError(f"{field} is required")
    if len(value) > limit:
        raise FrameworkError(f"{field} exceeds {limit} characters")
    return value


def _ref_list(value, field: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise FrameworkError(f"{field} must be a list of strings")
    if len(value) > MAX_REFS_PER_CONTROL:
        raise FrameworkError(f"{field} exceeds {MAX_REFS_PER_CONTROL} entries")
    out: List[str] = []
    for v in value:
        if not isinstance(v, str):
            raise FrameworkError(f"{field} entries must be strings")
        v = v.strip()
        if not v:
            continue
        if len(v) > MAX_REF:
            raise FrameworkError(f"{field} entry exceeds {MAX_REF} characters")
        if v not in out:
            out.append(v)
    return out


def _control(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise FrameworkError("each control must be an object")
    title = _clean(raw.get("title"), "control.title", MAX_TITLE, required=True)
    requirement = _clean(raw.get("requirement"), "control.requirement", MAX_REQUIREMENT)
    check_ids = _ref_list(raw.get("check_ids"), "control.check_ids")
    control_ids = _ref_list(raw.get("control_ids"), "control.control_ids")
    cid = raw.get("id")
    cid = cid.strip() if isinstance(cid, str) and cid.strip() else ("fc-" + uuid.uuid4().hex[:8])
    if len(cid) > 60:
        raise FrameworkError("control id is capped at 60 characters")
    return {"id": cid, "title": title, "requirement": requirement,
            "check_ids": check_ids, "control_ids": control_ids}


def validate(body: dict, *, framework_id: Optional[str] = None) -> dict:
    """Normalize and validate an authored framework. Raises FrameworkError on anything
    malformed. Returns the stored shape (the same shape aws_customframework.evaluate reads)."""
    if not isinstance(body, dict):
        raise FrameworkError("framework must be an object")
    name = _clean(body.get("name"), "name", MAX_NAME, required=True)
    description = _clean(body.get("description"), "description", MAX_DESCRIPTION)
    version = _clean(body.get("version"), "version", MAX_VERSION)
    raw_controls = body.get("controls")
    if raw_controls is None:
        raw_controls = []
    if not isinstance(raw_controls, list):
        raise FrameworkError("controls must be a list")
    if len(raw_controls) > MAX_CONTROLS_PER_FRAMEWORK:
        raise FrameworkError(f"a framework is capped at {MAX_CONTROLS_PER_FRAMEWORK} controls")
    controls = [_control(c) for c in raw_controls]
    ids = [c["id"] for c in controls]
    if len(ids) != len(set(ids)):
        raise FrameworkError("control ids must be unique within a framework")
    return {
        "id": framework_id or ("fw-" + uuid.uuid4().hex[:12]),
        "name": name,
        "description": description,
        "version": version,
        "controls": controls,
    }


class CustomFrameworkStore:
    """Workspace-scoped CRUD over authored compliance frameworks. Mirrors
    CustomControlStore: an injected backend, no ambient tenant, every method explicit about
    its workspace (a framework leaking across a boundary would grade one tenant's posture in
    another's console)."""

    def __init__(self, backend, *, now=None) -> None:
        self._be = backend
        self._now = now or (lambda: int(time.time()))

    # ── read ────────────────────────────────────────────────────────────────
    def list(self, workspace_id: Optional[str]) -> List[dict]:
        sql = ("SELECT framework_id, workspace_id, name, description, version, "
               "controls_json, created_by, created_at, updated_at FROM custom_frameworks")
        args: List = []
        if workspace_id is not None:
            sql += " WHERE workspace_id = ?"
            args.append(workspace_id)
        sql += " ORDER BY name, framework_id"
        return [self._row(dict(r)) for r in self._be.query_all(sql, args)]

    def get(self, workspace_id: Optional[str], framework_id: str) -> Optional[dict]:
        for f in self.list(workspace_id):
            if f["id"] == framework_id:
                return f
        return None

    # ── write ───────────────────────────────────────────────────────────────
    def create(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        fw = validate(body)
        existing = self.list(workspace_id)
        if len(existing) >= MAX_FRAMEWORKS_PER_WORKSPACE:
            raise FrameworkError(
                f"workspace already has {len(existing)} frameworks "
                f"(limit {MAX_FRAMEWORKS_PER_WORKSPACE})")
        if any(f["name"].lower() == fw["name"].lower() for f in existing):
            raise FrameworkError(f"a framework named {fw['name']!r} already exists")
        ts = self._now()
        self._be.execute(
            "INSERT INTO custom_frameworks(framework_id, workspace_id, name, description, "
            "version, controls_json, created_by, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (fw["id"], workspace_id, fw["name"], fw["description"], fw["version"],
             json.dumps(fw["controls"], separators=(",", ":")), created_by, ts, ts))
        return self.get(workspace_id, fw["id"])

    def update(self, workspace_id: str, framework_id: str, body: dict) -> Optional[dict]:
        current = self.get(workspace_id, framework_id)
        if current is None:
            return None
        merged = {**current, **{k: v for k, v in (body or {}).items() if v is not None}}
        fw = validate(merged, framework_id=framework_id)
        clash = [f for f in self.list(workspace_id)
                 if f["name"].lower() == fw["name"].lower() and f["id"] != framework_id]
        if clash:
            raise FrameworkError(f"a framework named {fw['name']!r} already exists")
        self._be.execute(
            "UPDATE custom_frameworks SET name=?, description=?, version=?, controls_json=?, "
            "updated_at=? WHERE framework_id=? AND workspace_id=?",
            (fw["name"], fw["description"], fw["version"],
             json.dumps(fw["controls"], separators=(",", ":")), self._now(),
             framework_id, workspace_id))
        return self.get(workspace_id, framework_id)

    def delete(self, workspace_id: str, framework_id: str) -> bool:
        r = self._be.execute(
            "DELETE FROM custom_frameworks WHERE framework_id=? AND workspace_id=?",
            (framework_id, workspace_id))
        return r.rowcount > 0

    # ── row -> the shape aws_customframework.evaluate consumes ──────────────
    @staticmethod
    def _row(r: dict) -> dict:
        try:
            controls = json.loads(r["controls_json"]) if r["controls_json"] else []
            if not isinstance(controls, list):
                controls = []
        except (TypeError, ValueError):
            controls = []                 # unreadable JSON degrades to an inert framework
        return {
            "id": r["framework_id"], "workspace_id": r["workspace_id"], "name": r["name"],
            "description": r["description"], "version": r["version"], "controls": controls,
            "created_by": r["created_by"], "created_at": r["created_at"],
            "updated_at": r["updated_at"], "source": "custom",
        }
