#!/usr/bin/env python3
"""cnapp_workflow_store.py — persistence for the finding workflow (schema v38).

Five tables, every one keyed by workspace, and nothing else is written:

  * ``workflow_statuses``        the workspace's custom status vocabulary;
  * ``workflow_rules``           the authored rules (match + ordered actions);
  * ``finding_workflow``         one annotation row per (workspace, account, check_id):
                                 assignee, labels, custom status, snooze end;
  * ``finding_workflow_events``  the append-only audit trail: who changed which field,
                                 from what to what, when and why (a person or a rule);
  * ``workflow_actions``         the rule ledger: each (rule, action, finding) at most
                                 once, and the claim-then-send record of a ticket or
                                 notification.

THE BOUNDARY. This store never reads or writes the lifecycle tables (``findings``,
``scans``, ``scan_coverage``), the waivers, or the connector ledgers (``notification_log``,
``digest_log``). ``tests/test_workflow_invariants.py`` parses every SQL statement in this
file and fails if one names a table outside the five above. A workflow annotation is a
note beside a finding, and the only way it could become more than that is a write this
file does not contain.

An annotation is keyed by the workspace that OWNS the account at write time, so an
account that moves to another workspace leaves its annotations behind, invisible and
inert, rather than carrying one tenant's triage into another's console.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Dict, List, Optional, Tuple

from hub import cnapp_workflow as W

#: The tables this store owns. The invariant test holds every statement in this file to it.
TABLES = ("workflow_statuses", "workflow_rules", "finding_workflow",
          "finding_workflow_events", "workflow_actions")

MAX_EVENTS = 500


def _j(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _load(raw, default):
    try:
        v = json.loads(raw) if raw else default
    except (TypeError, ValueError):
        return default
    return v if isinstance(v, type(default)) else default


class WorkflowStore:
    """Workspace-scoped CRUD + the rule ledger + the annotation audit trail. Every method
    names its workspace; there is no ambient tenant."""

    def __init__(self, backend, *, now=None) -> None:
        self._be = backend
        self._now = now or (lambda: int(time.time()))

    # ── custom statuses ──────────────────────────────────────────────────────
    def list_statuses(self, workspace_id: Optional[str]) -> List[dict]:
        sql = ("SELECT status_id, workspace_id, name, description, created_by, created_at, "
               "updated_at FROM workflow_statuses")
        args: list = []
        if workspace_id is not None:
            sql += " WHERE workspace_id=?"
            args.append(workspace_id)
        sql += " ORDER BY name, status_id"
        return [self._status_row(dict(r)) for r in self._be.query_all(sql, args)]

    def get_status(self, workspace_id: Optional[str], status_id: str) -> Optional[dict]:
        return next((s for s in self.list_statuses(workspace_id) if s["id"] == status_id), None)

    def status_names(self, workspace_id: Optional[str]) -> Dict[str, str]:
        return {s["id"]: s["name"] for s in self.list_statuses(workspace_id)}

    def create_status(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        if not isinstance(body, dict):
            raise W.WorkflowError("status must be an object")
        name = W.check_status_name(body.get("name"))
        description = W._clean_text(body.get("description"), "description", W.MAX_DESCRIPTION)
        existing = self.list_statuses(workspace_id)
        if len(existing) >= W.MAX_STATUSES_PER_WORKSPACE:
            raise W.WorkflowError(
                f"workspace already has {len(existing)} statuses (limit "
                f"{W.MAX_STATUSES_PER_WORKSPACE})")
        if any(s["name"].lower() == name.lower() for s in existing):
            raise W.WorkflowError(f"a status named {name!r} already exists")
        sid = "fs-" + uuid.uuid4().hex[:12]
        ts = self._now()
        self._be.execute(
            "INSERT INTO workflow_statuses(status_id, workspace_id, name, name_key, description, "
            "created_by, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
            (sid, workspace_id, name, name.lower(), description, created_by, ts, ts))
        return self.get_status(workspace_id, sid)

    def update_status(self, workspace_id: str, status_id: str, body: dict) -> Optional[dict]:
        cur = self.get_status(workspace_id, status_id)
        if cur is None:
            return None
        body = body or {}
        name = W.check_status_name(body["name"]) if body.get("name") is not None else cur["name"]
        description = (W._clean_text(body.get("description"), "description", W.MAX_DESCRIPTION)
                       if body.get("description") is not None else cur["description"])
        if any(s["name"].lower() == name.lower() and s["id"] != status_id
               for s in self.list_statuses(workspace_id)):
            raise W.WorkflowError(f"a status named {name!r} already exists")
        self._be.execute(
            "UPDATE workflow_statuses SET name=?, name_key=?, description=?, updated_at=? "
            "WHERE status_id=? AND workspace_id=?",
            (name, name.lower(), description, self._now(), status_id, workspace_id))
        return self.get_status(workspace_id, status_id)

    def status_in_use(self, workspace_id: str, status_id: str) -> Tuple[List[str], int]:
        """(rules that name it, findings that carry it). A status in use is not deleted:
        removing it would rewrite triage history and silently disarm a rule."""
        rules = [r["name"] for r in self.list_rules(workspace_id)
                 if status_id in r["match"].get("custom_statuses", [])
                 or any(a.get("status_id") == status_id for a in r["actions"])]
        n = self._be.scalar(
            "SELECT COUNT(*) FROM finding_workflow WHERE workspace_id=? AND status_id=?",
            (workspace_id, status_id)) or 0
        return rules, int(n)

    def delete_status(self, workspace_id: str, status_id: str) -> bool:
        r = self._be.execute("DELETE FROM workflow_statuses WHERE status_id=? AND workspace_id=?",
                             (status_id, workspace_id))
        return r.rowcount > 0

    @staticmethod
    def _status_row(r: dict) -> dict:
        return {"id": r["status_id"], "workspace_id": r["workspace_id"], "name": r["name"],
                "description": r["description"], "created_by": r["created_by"],
                "created_at": r["created_at"], "updated_at": r["updated_at"],
                "kind": "annotation"}

    # ── rules ────────────────────────────────────────────────────────────────
    _RULE_COLS = ("rule_id, workspace_id, name, description, priority, enabled, stop_on_match, "
                  "match_json, actions_json, created_by, created_at, updated_at")

    def list_rules(self, workspace_id: Optional[str], *, enabled_only: bool = False) -> List[dict]:
        sql = f"SELECT {self._RULE_COLS} FROM workflow_rules"
        clauses, args = [], []
        if workspace_id is not None:
            clauses.append("workspace_id=?")
            args.append(workspace_id)
        if enabled_only:
            clauses.append("enabled=1")
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY priority, rule_id"
        return [self._rule_row(dict(r)) for r in self._be.query_all(sql, args)]

    def get_rule(self, workspace_id: Optional[str], rule_id: str) -> Optional[dict]:
        return next((r for r in self.list_rules(workspace_id) if r["id"] == rule_id), None)

    def create_rule(self, workspace_id: str, rule: dict, *, created_by: str = "") -> dict:
        """``rule`` is already validated (``cnapp_workflow.validate_rule``): the service
        validates against the workspace's statuses and connectors, which it alone can read."""
        existing = self.list_rules(workspace_id)
        if len(existing) >= W.MAX_RULES_PER_WORKSPACE:
            raise W.WorkflowError(
                f"workspace already has {len(existing)} rules (limit {W.MAX_RULES_PER_WORKSPACE})")
        if any(r["name"].lower() == rule["name"].lower() for r in existing):
            raise W.WorkflowError(f"a rule named {rule['name']!r} already exists")
        ts = self._now()
        self._be.execute(
            "INSERT INTO workflow_rules(rule_id, workspace_id, name, name_key, description, "
            "priority, enabled, stop_on_match, match_json, actions_json, created_by, created_at, "
            "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rule["id"], workspace_id, rule["name"], rule["name"].lower(), rule["description"],
             rule["priority"], 1 if rule["enabled"] else 0, 1 if rule["stop_on_match"] else 0,
             _j(rule["match"]), _j(rule["actions"]), created_by, ts, ts))
        return self.get_rule(workspace_id, rule["id"])

    def update_rule(self, workspace_id: str, rule_id: str, rule: dict) -> Optional[dict]:
        if self.get_rule(workspace_id, rule_id) is None:
            return None
        if any(r["name"].lower() == rule["name"].lower() and r["id"] != rule_id
               for r in self.list_rules(workspace_id)):
            raise W.WorkflowError(f"a rule named {rule['name']!r} already exists")
        self._be.execute(
            "UPDATE workflow_rules SET name=?, name_key=?, description=?, priority=?, enabled=?, "
            "stop_on_match=?, match_json=?, actions_json=?, updated_at=? "
            "WHERE rule_id=? AND workspace_id=?",
            (rule["name"], rule["name"].lower(), rule["description"], rule["priority"],
             1 if rule["enabled"] else 0, 1 if rule["stop_on_match"] else 0, _j(rule["match"]),
             _j(rule["actions"]), self._now(), rule_id, workspace_id))
        return self.get_rule(workspace_id, rule_id)

    def delete_rule(self, workspace_id: str, rule_id: str) -> bool:
        """Delete a rule. Its ledger rows go with it (they are the rule's memory, nothing
        else's); the annotations and audit events it produced stay, because they are the
        findings' history."""
        with self._be.transaction():
            r = self._be.execute("DELETE FROM workflow_rules WHERE rule_id=? AND workspace_id=?",
                                 (rule_id, workspace_id))
            if r.rowcount > 0:
                self._be.execute(
                    "DELETE FROM workflow_actions WHERE rule_id=? AND workspace_id=?",
                    (rule_id, workspace_id))
        return r.rowcount > 0

    @staticmethod
    def _rule_row(r: dict) -> dict:
        return {"id": r["rule_id"], "workspace_id": r["workspace_id"], "name": r["name"],
                "description": r["description"], "priority": int(r["priority"]),
                "enabled": bool(r["enabled"]), "stop_on_match": bool(r["stop_on_match"]),
                "match": _load(r["match_json"], {}), "actions": _load(r["actions_json"], []),
                "created_by": r["created_by"], "created_at": r["created_at"],
                "updated_at": r["updated_at"]}

    # ── annotations ──────────────────────────────────────────────────────────
    _ANN_COLS = ("workspace_id, account, check_id, assignee, labels_json, status_id, "
                 "snoozed_until, updated_by, updated_at")

    def annotations(self, workspace_id: Optional[str], account: Optional[str] = None
                    ) -> List[dict]:
        sql = f"SELECT {self._ANN_COLS} FROM finding_workflow"
        clauses, args = [], []
        if workspace_id is not None:
            clauses.append("workspace_id=?")
            args.append(workspace_id)
        if account is not None:
            clauses.append("account=?")
            args.append(account)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY account, check_id"
        return [self._ann_row(dict(r)) for r in self._be.query_all(sql, args)]

    def annotation(self, workspace_id: str, account: str, check_id: str) -> Optional[dict]:
        row = self._be.query_one(
            f"SELECT {self._ANN_COLS} FROM finding_workflow "
            "WHERE workspace_id=? AND account=? AND check_id=?",
            (workspace_id, account, check_id))
        return self._ann_row(dict(row)) if row else None

    @staticmethod
    def _ann_row(r: dict) -> dict:
        return {"workspace_id": r["workspace_id"], "account": r["account"],
                "check_id": r["check_id"], "assignee": r["assignee"] or None,
                "labels": sorted(_load(r["labels_json"], [])),
                "status_id": r["status_id"] or None,
                "snoozed_until": int(r["snoozed_until"]) if r["snoozed_until"] else None,
                "updated_by": r["updated_by"], "updated_at": r["updated_at"]}

    def _write_changes(self, workspace_id: str, account: str, check_id: str, changes: dict, *,
                       actor: str, source: str, reason: str = "", rule_id: Optional[str] = None,
                       scan_id: Optional[str] = None) -> List[dict]:
        """Apply ``changes`` (field -> new value) to one annotation and append one audit
        event per field that actually changed. Call inside a transaction."""
        cur = self.annotation(workspace_id, account, check_id) or {
            "assignee": None, "labels": [], "status_id": None, "snoozed_until": None}
        new = dict(cur)
        events = []
        for fld, val in changes.items():
            old = cur.get(fld)
            if fld == "labels":
                val = sorted(set(val))
                old = sorted(old or [])
            if val == old:
                continue
            new[fld] = val
            events.append({"field": {"assignee": "assignee", "labels": "labels",
                                     "status_id": "status", "snoozed_until": "snooze"}[fld],
                           "old": old, "new": val})
        if not events:
            return []
        ts = self._now()
        self._be.upsert(
            "finding_workflow",
            ["workspace_id", "account", "check_id", "assignee", "labels_json", "status_id",
             "snoozed_until", "updated_by", "updated_at"],
            ["workspace_id", "account", "check_id"],
            ["assignee", "labels_json", "status_id", "snoozed_until", "updated_by",
             "updated_at"],
            (workspace_id, account, check_id, new.get("assignee"), _j(new.get("labels") or []),
             new.get("status_id"), new.get("snoozed_until"), actor, ts))
        for e in events:
            self._be.execute(
                "INSERT INTO finding_workflow_events(workspace_id, account, check_id, field, "
                "old_value, new_value, actor, source, rule_id, scan_id, reason, created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (workspace_id, account, check_id, e["field"], _j(e["old"]), _j(e["new"]),
                 actor, source, rule_id, scan_id, reason[:W.MAX_REASON], ts))
        return events

    def change_annotation(self, workspace_id: str, account: str, check_id: str, changes: dict,
                          *, actor: str, reason: str = "") -> List[dict]:
        """A PERSON's change (the console's triage panel). Atomic."""
        with self._be.transaction():
            return self._write_changes(workspace_id, account, check_id, changes, actor=actor,
                                       source="user", reason=reason)

    def events(self, workspace_id: str, account: str, check_id: str,
               limit: int = MAX_EVENTS) -> List[dict]:
        rows = self._be.query_all(
            "SELECT id, field, old_value, new_value, actor, source, rule_id, scan_id, reason, "
            "created_at FROM finding_workflow_events "
            "WHERE workspace_id=? AND account=? AND check_id=? ORDER BY id DESC LIMIT ?",
            (workspace_id, account, check_id, int(limit)))
        return [{"id": r["id"], "field": r["field"], "old": _load_any(r["old_value"]),
                 "new": _load_any(r["new_value"]), "actor": r["actor"], "source": r["source"],
                 "rule_id": r["rule_id"], "scan_id": r["scan_id"], "reason": r["reason"],
                 "created_at": r["created_at"]} for r in rows]

    # ── the rule ledger ──────────────────────────────────────────────────────
    def done_keys(self, workspace_id: str, account: str) -> set:
        """(rule_id, action_key, account, check_id) for every recorded action on the
        account EXCEPT a failed delivery, which the next run retries."""
        rows = self._be.query_all(
            "SELECT rule_id, action_key, account, check_id FROM workflow_actions "
            "WHERE workspace_id=? AND account=? AND outcome <> 'failed'",
            (workspace_id, account))
        return {(r["rule_id"], r["action_key"], r["account"], r["check_id"]) for r in rows}

    def _claim(self, workspace_id: str, p: W.Planned, outcome: str, *, scan_id: Optional[str],
               detail: str = "", connector_id: Optional[str] = None) -> Optional[int]:
        """Insert this (rule, action, finding)'s ledger row, or take over a FAILED one for a
        retry. Returns the row id when this call owns the action, None when another run
        already recorded it (the action is then not repeated)."""
        ts = self._now()
        r = self._be.execute(
            "INSERT INTO workflow_actions(workspace_id, rule_id, action_key, action_type, "
            "account, check_id, outcome, detail, connector_id, attempts, scan_id, created_at, "
            "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT (workspace_id, rule_id, action_key, account, check_id) DO NOTHING",
            (workspace_id, p.rule_id, p.action_key, p.action_type, p.account, p.check_id,
             outcome, detail[:500], connector_id, 0, scan_id, ts, ts))
        row = self._be.query_one(
            "SELECT id, outcome FROM workflow_actions WHERE workspace_id=? AND rule_id=? AND "
            "action_key=? AND account=? AND check_id=?",
            (workspace_id, p.rule_id, p.action_key, p.account, p.check_id))
        if row is None:
            return None
        if r.rowcount == 1:
            return int(row["id"])
        if row["outcome"] == "failed":
            # A failed delivery is the one recorded outcome a later run may replace: by a
            # retry (pending), or by what the plan now says (a connector routing rule has
            # delivered it meanwhile: noop). The compare-and-set keeps two runs from both
            # taking it over.
            took = self._be.execute(
                "UPDATE workflow_actions SET outcome=?, detail=?, updated_at=?, scan_id=? "
                "WHERE id=? AND outcome='failed'",
                (outcome, detail[:500], ts, scan_id, row["id"]))
            return int(row["id"]) if took.rowcount == 1 else None
        return None

    def record(self, workspace_id: str, p: W.Planned, *, scan_id: Optional[str]) -> bool:
        """Record a ``noop`` / ``superseded`` outcome so the rule does not act on this
        finding later. True when this call recorded it."""
        with self._be.transaction():
            return self._claim(workspace_id, p, p.outcome, scan_id=scan_id,
                               detail=p.note) is not None

    def apply_annotation_action(self, workspace_id: str, p: W.Planned, *,
                                scan_id: Optional[str]) -> bool:
        """Apply one planned assign / label / set_status / snooze, exactly once. The
        ledger claim and the annotation write share one transaction, so a crash leaves
        either both or neither. True when this call applied it."""
        changes = {"assign": lambda e: {"assignee": e["assignee"]},
                   "set_status": lambda e: {"status_id": e["status_id"]},
                   "snooze": lambda e: {"snoozed_until": e["snoozed_until"]}}
        with self._be.transaction():
            if self._claim(workspace_id, p, "applied", scan_id=scan_id) is None:
                return False
            if p.action_type == "label":
                cur = set((self.annotation(workspace_id, p.account, p.check_id) or {})
                          .get("labels") or ())
                ch = {"labels": sorted((cur | set(p.effect["add"])) - set(p.effect["remove"]))}
            else:
                ch = changes[p.action_type](p.effect)
            self._write_changes(workspace_id, p.account, p.check_id, ch,
                                actor=f"rule:{p.rule_id}", source="rule",
                                reason=f"workflow rule '{p.rule_name}'", rule_id=p.rule_id,
                                scan_id=scan_id)
        return True

    def claim_delivery(self, workspace_id: str, p: W.Planned, *,
                       scan_id: Optional[str]) -> Optional[int]:
        """Claim-then-send for a ticket / notify action: the row is ``pending`` until the
        delivery is marked. A pending row is never re-sent (at most once); a failed one is
        retried by the next run."""
        with self._be.transaction():
            return self._claim(workspace_id, p, "pending", scan_id=scan_id,
                               connector_id=p.effect.get("connector_id"))

    def mark_delivery(self, action_id: int, *, ok: bool, detail: str = "",
                      external_ref: Optional[str] = None) -> None:
        self._be.execute(
            "UPDATE workflow_actions SET outcome=?, detail=?, external_ref=?, "
            "attempts=attempts+1, updated_at=? WHERE id=?",
            ("sent" if ok else "failed", (detail or "")[:500], external_ref, self._now(),
             action_id))

    def mark_delivery_noop(self, action_id: int, *, detail: str,
                           external_ref: Optional[str] = None) -> None:
        """The delivery was not made because the destination already holds it (the
        connector's delivery ledger has this finding for this connector)."""
        self._be.execute(
            "UPDATE workflow_actions SET outcome='noop', detail=?, external_ref=?, "
            "updated_at=? WHERE id=?",
            ((detail or "")[:500], external_ref, self._now(), action_id))

    def actions(self, workspace_id: str, account: str, check_id: Optional[str] = None,
                limit: int = 1000) -> List[dict]:
        sql = ("SELECT id, rule_id, action_key, action_type, account, check_id, outcome, detail, "
               "connector_id, external_ref, attempts, scan_id, created_at, updated_at "
               "FROM workflow_actions WHERE workspace_id=? AND account=?")
        args: list = [workspace_id, account]
        if check_id is not None:
            sql += " AND check_id=?"
            args.append(check_id)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        return [dict(r) for r in self._be.query_all(sql, args)]


def _load_any(raw):
    try:
        return json.loads(raw) if raw is not None else None
    except (TypeError, ValueError):
        return raw
