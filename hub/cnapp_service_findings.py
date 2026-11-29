#!/usr/bin/env python3
"""cnapp_service_findings.py: the finding workflow of the hub service (parity plan P0.5).

Mixed into ``cnapp_service.PlatformService``. What lives here: custom statuses, workflow
rules, the plan / preview / run of a workflow and its deliveries, the ticket ledger claim,
annotations per finding, account and org, ``incident_detail``, the detection escalation
refresh and the detection-plane finding entries.

Everything here writes only through ``hub/cnapp_workflow_store`` and delivers only
through ``cnapp_connectors.dispatch``. It never touches the lifecycle tables.

``_NETLOG_SOURCES`` moved here with its only user; ``cnapp_service`` re-exports it.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from engine import aws_cdr, aws_cdr_incident, aws_edr, aws_malware, cnapp_netlog, cnapp_ref
from hub import cnapp_connectors as cc
from hub.cnapp_service_shared import DEFAULT_WORKSPACE, capped


#: The detection sources the firewall / proxy log adapter writes (cnapp_netlog.FORMATS).
_NETLOG_SOURCES = frozenset(cnapp_netlog.FORMATS)


class FindingWorkflowService:
    """The finding-workflow methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``_trail_reader``,
    ``applications``, ``clock``, ``connectors``, ``hub_base``, ``results``, ``scopes``,
    ``secret_reader``, ``state``, ``workflow``, ``workspaces``.

    And these methods or properties defined elsewhere on it: ``_detection_verdicts``,
    ``_reachability_summary``, ``_remap_netlog``, ``_scoped_ws``, ``_ws_accounts``,
    ``connector_in_scope``, ``get_finding_catalog``, ``get_graph``, ``http_post``.
    """

    # ── finding workflow (parity plan P0.5): rules, custom statuses, annotations ──
    # Everything below writes ONLY through hub/cnapp_workflow_store (the five v34 tables)
    # and delivers only through cnapp_connectors.dispatch. It never touches the lifecycle
    # store, the waivers, the connector ledgers, the stored scan payload or the finding
    # catalog, so a rule or a custom status cannot close, resolve, suppress, re-score or
    # waive a finding (tests/test_workflow_invariants.py). The preview and the run are the
    # same evaluation (_workflow_plan); the run applies the entries it marks `apply`.
    def _require_workflow(self):
        if self.workflow is None:
            raise ValueError("the finding workflow is not enabled on this deployment")
        return self.workflow

    def _workflow_ws(self, account_id: str) -> Optional[str]:
        """The workspace that OWNS an account's (or another cloud's scope's) workflow: its
        rules act on the account and its annotations are keyed by it. Single-tenant: the
        default workspace. A non-AWS scope no workspace has connected belongs to nobody, and
        then no rule acts on it and nothing can be annotated."""
        if self.workspaces is None:
            return DEFAULT_WORKSPACE
        if (cnapp_ref.is_scope_uid(account_id)
                and cnapp_ref.provider_of_scope(account_id) != "aws"):
            return self.scopes.workspace_of_scope(account_id) if self.scopes is not None else None
        return self.workspaces.workspace_of_account(account_id) or DEFAULT_WORKSPACE

    def _workflow_connectors(self, workspace_id: Optional[str]) -> Dict[str, tuple]:
        """The workspace's OWN connectors, id -> (type, enabled). A rule can name nothing
        else, and the run re-checks the binding before it sends."""
        if self.connectors is None or workspace_id is None:
            return {}
        return {c.connector_id: (c.type, bool(c.enabled))
                for c in self.connectors.list_connectors(workspace_id=self._scoped_ws(workspace_id))}

    def list_workflow_statuses(self, *, workspace_id: Optional[str]) -> List[dict]:
        return self._require_workflow().list_statuses(workspace_id)

    def get_workflow_status(self, workspace_id: Optional[str], status_id: str) -> Optional[dict]:
        return self._require_workflow().get_status(workspace_id, status_id)

    def create_workflow_status(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        return self._require_workflow().create_status(workspace_id, body, created_by=created_by)

    def update_workflow_status(self, workspace_id: str, status_id: str, body: dict) -> Optional[dict]:
        return self._require_workflow().update_status(workspace_id, status_id, body)

    def delete_workflow_status(self, workspace_id: str, status_id: str) -> bool:
        """A status a rule names, or a finding carries, is not deleted: that would rewrite
        triage history and silently disarm the rule."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        if store.get_status(workspace_id, status_id) is None:
            return False
        rules, findings = store.status_in_use(workspace_id, status_id)
        if rules or findings:
            parts = ([f"rule(s) {', '.join(sorted(rules))}"] if rules else []) + (
                [f"{findings} finding(s)"] if findings else [])
            raise W.WorkflowInUse(f"the status is in use by {' and '.join(parts)}. "
                                  f"Change those first")
        return store.delete_status(workspace_id, status_id)

    def list_workflow_rules(self, *, workspace_id: Optional[str]) -> List[dict]:
        return self._require_workflow().list_rules(workspace_id)

    def get_workflow_rule(self, workspace_id: Optional[str], rule_id: str) -> Optional[dict]:
        return self._require_workflow().get_rule(workspace_id, rule_id)

    def _validate_workflow_rule(self, workspace_id: str, body: dict, *,
                                rule_id: Optional[str] = None,
                                trusted_actions: Optional[list] = None) -> dict:
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        conns = {cid: t for cid, (t, _on) in self._workflow_connectors(workspace_id).items()}
        return W.validate_rule(body, statuses=store.status_names(workspace_id),
                               connectors=conns, now_epoch=self.clock(), rule_id=rule_id,
                               trusted_actions=trusted_actions)

    def create_workflow_rule(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        rule = self._validate_workflow_rule(workspace_id, body)
        return self._require_workflow().create_rule(workspace_id, rule, created_by=created_by)

    def update_workflow_rule(self, workspace_id: str, rule_id: str, body: dict) -> Optional[dict]:
        """A partial update. Actions not resent are kept as stored rather than re-validated,
        so disabling a rule whose snooze date has since passed does not fail."""
        store = self._require_workflow()
        cur = store.get_rule(workspace_id, rule_id)
        if cur is None:
            return None
        body = {k: v for k, v in (body or {}).items() if v is not None}
        merged = {**cur, **body}
        rule = self._validate_workflow_rule(
            workspace_id, merged, rule_id=rule_id,
            trusted_actions=None if "actions" in body else cur["actions"])
        return store.update_rule(workspace_id, rule_id, rule)

    def delete_workflow_rule(self, workspace_id: str, rule_id: str) -> bool:
        return self._require_workflow().delete_rule(workspace_id, rule_id)

    def _workflow_entries(self, account_id: str) -> Dict[str, dict]:
        """The account's finding-catalog entries by check id (the catalog is one entry per
        check per account; a duplicate id keeps its first entry). READ ONLY: nothing here
        writes the catalog or the stored payload."""
        out: Dict[str, dict] = {}
        for e in self.get_finding_catalog(account_id):
            cid = str(e.get("check_id") or "")
            if cid and cid not in out:
                out[cid] = e
        return out

    def _workflow_views(self, account_id: str, workspace_id: str,
                        entries: Dict[str, dict]) -> List[dict]:
        """The predicate input per finding: scan facts + the annotation SNAPSHOT + the
        applications it is attributed to (explicit pin or whole-account ownership; the tag
        tier needs resource tags the catalog does not carry, and an AMBIGUOUS resource
        attributes to nobody rather than to a guess)."""
        from engine import aws_ownership
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        payload = self.results.get_latest(account_id) or {}
        onpath = {str(df).split(":")[0] for ap in payload.get("attack_paths", []) or []
                  for df in ap.get("driving_findings", []) or []}
        anns = {a["check_id"]: a for a in store.annotations(workspace_id, account_id)}
        apps = (self.applications.applications(self._scoped_ws(workspace_id))
                if self.applications is not None else [])
        views = []
        for cid, e in entries.items():
            ids, owners = set(), set()
            for res in (list(e.get("affected") or []) or [""]):
                att = aws_ownership.attribute(str(res), None, account_id, apps)
                if att.attributed:
                    ids.add(att.app_id)
                    owner = aws_ownership.owner_of(att.app_id, apps)
                    if owner:
                        owners.add(owner)
            views.append(W.finding_view(
                e, account_id, on_attack_path=bool(e.get("on_attack_path")) or cid in onpath,
                annotation=anns.get(cid), apps=ids, owners=owners))
        return views

    def _workflow_delivered(self, workspace_id: str):
        """Whether a finding was already delivered to a connector, read from the
        connector ledger: by a routing rule, or by a workflow ticket, which claims a
        ledger row of its own (``_claim_ticket_ledger``). One ticket per finding per
        tracker, whichever path files it first."""
        if self.connectors is None:
            return lambda cid, acct, check: False
        snap = self.connectors.ledger_snapshot(list(self._workflow_connectors(workspace_id)))

        def delivered(cid: str, acct: str, check: str) -> bool:
            row = snap.get(cc.dedup_key(cid, f"{acct}|{check}"))
            return bool(row and row.state == "open" and row.status == "sent")
        return delivered

    def _workflow_plan(self, account_id: str, *, draft: Optional[dict] = None):
        """THE evaluation. Returns (workspace_id, planned, entries). The preview returns
        ``planned``; the run applies its ``apply`` entries; nothing else differs."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        if ws is None:
            return None, [], {}
        entries = self._workflow_entries(account_id)
        views = self._workflow_views(account_id, ws, entries)
        rules = [draft] if draft is not None else store.list_rules(ws, enabled_only=True)
        done = store.done_keys(ws, account_id) if draft is None else set()
        planned = W.plan(rules, views, is_done=lambda r, k, a, c: (r, k, a, c) in done,
                         now_epoch=self.clock(), statuses=store.status_names(ws),
                         connectors=self._workflow_connectors(ws),
                         delivered=self._workflow_delivered(ws))
        return ws, planned, entries

    def preview_workflow(self, account_id: str, *, draft: Optional[dict] = None) -> dict:
        """Dry run: what the workspace's enabled rules (or one unsaved ``draft`` rule) WOULD
        do to the account's findings now. Zero writes, zero outbound HTTP. The same
        ``_workflow_plan`` the run uses, so what it shows as ``apply`` is what a run with
        the same state applies."""
        from hub import cnapp_workflow as W
        rule = None
        if draft is not None:
            ws = self._workflow_ws(account_id)
            if ws is None:
                raise W.WorkflowError("the account belongs to no workspace")
            rule = self._validate_workflow_rule(ws, draft, rule_id="draft")
        _ws, planned, entries = self._workflow_plan(account_id, draft=rule)
        return {"account": account_id, "dry_run": True, "draft": rule is not None,
                "findings_evaluated": len(entries), "evaluated_at": self.clock(),
                "counts": W.summarize(planned), "actions": [p.to_dict() for p in planned],
                "note": W.ANNOTATION_NOTE}

    def run_workflow(self, account_id: str, *, scan_id: Optional[str] = None) -> dict:
        """Apply the workspace's enabled rules to the account's latest findings (after each
        scan, and on demand). Idempotent: each (rule, action, finding) acts at most once,
        so re-running the same scan applies nothing."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws, planned, entries = self._workflow_plan(account_id)
        applied: List[dict] = []
        counts = {"applied": 0, "recorded": 0, "sent": 0, "failed": 0, "skipped": 0}
        for p in planned:
            if p.outcome in ("noop", "superseded"):
                if store.record(ws, p, scan_id=scan_id):
                    counts["recorded"] += 1
                continue
            if p.outcome != "apply":
                if p.outcome == "skip":
                    counts["skipped"] += 1
                continue
            if p.action_type in ("ticket", "notify"):
                result = self._workflow_deliver(ws, p, entries.get(p.check_id) or {}, scan_id)
                if result in ("sent", "failed"):
                    counts[result] += 1
                    applied.append({**p.to_dict(), "result": result})
                else:
                    counts["skipped"] += 1
            elif store.apply_annotation_action(ws, p, scan_id=scan_id):
                counts["applied"] += 1
                applied.append({**p.to_dict(), "result": "applied"})
        return {"account": account_id, "dry_run": False, "scan_id": scan_id,
                "findings_evaluated": len(entries), "evaluated_at": self.clock(),
                "counts": counts, "plan_counts": W.summarize(planned), "applied": applied,
                "note": W.ANNOTATION_NOTE}

    def _workflow_deliver(self, workspace_id: str, p, entry: dict,
                          scan_id: Optional[str]) -> str:
        """File a ticket / send a notification through the connector's own delivery entry
        point (cnapp_connectors.dispatch: SSRF guard, transient secret, scrubbed errors).
        The connector must still belong to the rule's workspace and be enabled; the ledger
        row is claimed BEFORE the send, so two runs cannot both send it."""
        import hashlib
        store = self._require_workflow()
        cid = p.effect.get("connector_id")
        c = self.connectors.get_connector(cid) if (self.connectors is not None and cid) else None
        if (c is None or not c.enabled
                or not self.connector_in_scope(cid, workspace_id=self._scoped_ws(workspace_id))):
            return "skipped"
        nid = store.claim_delivery(workspace_id, p, scan_id=scan_id)
        if nid is None:
            return "already"
        finding = cc.to_finding(entry, p.account, bool(entry.get("on_attack_path")))
        # A TICKET is also a row of the connector's own delivery ledger, claimed before the
        # send under the key a connector routing rule uses for the same finding and
        # destination. Without it a routing rule matching later files a second ticket, and
        # ticket status sync and /accounts/{id}/tickets never see this one.
        ledger_id = None
        if p.action_type == "ticket":
            ledger_id, held = self._claim_ticket_ledger(cid, p, finding)
            if ledger_id is None:
                store.mark_delivery_noop(
                    nid, external_ref=(held or {}).get("external_ref"),
                    detail="this finding is already in the connector's delivery ledger "
                           "(status %s). A ticket is not filed twice"
                           % ((held or {}).get("status") or "unknown"))
                return "noop"
        # the full digest: an event id the receiver dedups on, never a truncated list
        evt = "ow_wf_" + hashlib.sha1("|".join(
            (workspace_id, p.rule_id, p.action_key, p.account, p.check_id)).encode()).hexdigest()
        res = cc.dispatch(c, finding, http_post=self.http_post, secret_reader=self.secret_reader,
                          now_epoch=self.clock(), event_id=evt, hub_base=self.hub_base)
        if ledger_id is not None:
            (self.connectors.mark_sent if res.ok else self.connectors.mark_failed)(
                ledger_id, res, self.clock())
        store.mark_delivery(nid, ok=res.ok, detail=(res.error or res.detail or ""),
                            external_ref=res.external_ref)
        return "sent" if res.ok else "failed"

    def _claim_ticket_ledger(self, connector_id: str, p, finding):
        """(row id, None) when this workflow ticket owns the connector-ledger row for its
        finding: a fresh claim, or a take-over of a FAILED row for a retry. (None, row)
        when the ledger already holds the finding otherwise (sent, or pending in another
        delivery), so nothing is sent."""
        ident = f"{p.account}|{p.check_id}"
        dk = cc.dedup_key(connector_id, ident)
        now = int(self.clock())
        fp = cc.fingerprint(finding)
        up = cc.LedgerUpsert(
            action=cc.ConnectorAction(
                connector_id=connector_id, rule_id=None, account=p.account,
                check_id=p.check_id, identity=ident, dedup_key=dk, fingerprint=fp,
                severity=finding.severity, kind="new", finding=finding),
            is_new=True, state="open", kind="new", fingerprint=fp, notify_epoch=now,
            notify_count=1)
        fkey = cc.finding_key(p.check_id, finding.affected[0] if finding.affected else "")
        rid = self.connectors.claim_notification(up, now_epoch=now, finding_key_str=fkey)
        if rid is None:
            rid = self.connectors.take_failed_notification(connector_id, dk)
        if rid is not None:
            return rid, None
        return None, self.connectors.notification(connector_id, dk)

    def _annotation_view(self, a: dict, statuses: Dict[str, str], now: int,
                         present: Optional[set] = None) -> dict:
        """One annotation as the API shows it. The custom status is ``custom_status`` and
        never ``status``: the finding's ``status`` stays its scan-verified FAIL/WARN."""
        from hub import cnapp_workflow as W
        sid = a.get("status_id")
        until = a.get("snoozed_until")
        return {"account": a["account"], "check_id": a["check_id"], "annotation": True,
                "assignee": a.get("assignee"), "assignee_kind": W.assignee_kind(a.get("assignee")),
                "labels": list(a.get("labels") or []),
                "custom_status": ({"id": sid, "name": statuses.get(sid, "(deleted status)")}
                                  if sid else None),
                "snoozed_until": until, "snoozed": W.is_snoozed(a, now_epoch=now),
                "snooze_expired": bool(until) and not W.is_snoozed(a, now_epoch=now),
                "finding_present": None if present is None else a["check_id"] in present,
                "updated_by": a.get("updated_by"), "updated_at": a.get("updated_at")}

    def workflow_annotations(self, account_id: str) -> dict:
        """Every annotation on the account's findings, with the counts that stay honest: a
        snoozed finding is in ``findings`` like any other, and ``snoozed`` only says how
        many a default view hides."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        now = self.clock()
        present = set(self._workflow_entries(account_id))
        statuses = store.status_names(ws) if ws else {}
        rows = [self._annotation_view(a, statuses, now, present)
                for a in (store.annotations(ws, account_id) if ws else [])]
        live = [r for r in rows if r["finding_present"]]
        return {"account": account_id, "evaluated_at": now, "annotations": rows,
                "statuses": store.list_statuses(ws) if ws else [],
                "counts": {"findings": len(present),
                           "snoozed": sum(1 for r in live if r["snoozed"]),
                           "assigned": sum(1 for r in live if r["assignee"]),
                           "with_status": sum(1 for r in live if r["custom_status"]),
                           "labelled": sum(1 for r in live if r["labels"])},
                "note": W.ANNOTATION_NOTE}

    def org_workflow_annotations(self, *, workspace_id: Optional[str] = None,
                                 visible=None) -> dict:
        """The annotations of every active account in the caller's workspace that the
        caller may see (P0.4); the counts are over the same accounts."""
        from hub import cnapp_workflow as W
        out: List[dict] = []
        counts = {"findings": 0, "snoozed": 0, "assigned": 0, "with_status": 0, "labelled": 0}
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            view = self.workflow_annotations(a["account_id"])
            out.extend(view["annotations"])
            for k in counts:
                counts[k] += view["counts"][k]
        return {"evaluated_at": self.clock(), "annotations": out, "counts": counts,
                "statuses": self._require_workflow().list_statuses(workspace_id),
                "note": W.ANNOTATION_NOTE}

    def finding_workflow(self, account_id: str, check_id: str) -> dict:
        """One finding's annotation, its audit trail and what rules did to it."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        now = self.clock()
        statuses = store.status_names(ws) if ws else {}
        a = store.annotation(ws, account_id, check_id) if ws else None
        a = a or {"account": account_id, "check_id": check_id, "assignee": None, "labels": [],
                  "status_id": None, "snoozed_until": None, "updated_by": None,
                  "updated_at": None}
        present = check_id in self._workflow_entries(account_id)
        return {"account": account_id, "check_id": check_id, "finding_present": present,
                "annotation": self._annotation_view(a, statuses, now),
                "events": store.events(ws, account_id, check_id) if ws else [],
                "rule_actions": store.actions(ws, account_id, check_id) if ws else [],
                "statuses": store.list_statuses(ws) if ws else [],
                "note": W.ANNOTATION_NOTE}

    def annotate_finding(self, account_id: str, check_id: str, body: dict, *,
                         actor: str) -> Optional[dict]:
        """A person's change to one finding's assignee / labels / custom status / snooze.
        None when the finding is not in the account's latest catalog (nothing to annotate).
        A status or snooze change carries a reason into the audit trail."""
        from hub import cnapp_workflow as W
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        if ws is None or check_id not in self._workflow_entries(account_id):
            return None
        cur = store.annotation(ws, account_id, check_id) or {}
        changes, reason = W.validate_annotation_change(
            body, statuses=store.status_names(ws), current=cur, now_epoch=self.clock())
        events = store.change_annotation(ws, account_id, check_id, changes,
                                         actor=actor or "unknown", reason=reason)
        out = self.finding_workflow(account_id, check_id)
        out["changed"] = [e["field"] for e in events]
        return out

    def workflow_actions(self, account_id: str) -> List[dict]:
        """The rule ledger for an account: what each rule did, to which finding, when."""
        store = self._require_workflow()
        ws = self._workflow_ws(account_id)
        return store.actions(ws, account_id) if ws else []

    def incident_detail(self, account_id: str, incident_id: str) -> Optional[dict]:
        """One incident, enriched to detection-and-response parity: ATT&CK technique(s),
        an incident timeline (route in + detection + correlated CloudTrail activity +
        related findings), and an advise-only Contain/Eradicate/Recover runbook. The
        CloudTrail activity uses the same read-only ``_trail_reader`` seam as the
        forensics view (fail-open: no seam/no node ARN → the narrative is still complete
        from path + detection + findings). None (→404) if the detection is not stored."""
        if self.state is None:
            return None
        row = next((r for r in self.state.list_cdr_detections(account_id, limit=100000)
                    if r.get("detection_id") == incident_id or r.get("id") == incident_id), None)
        if row is None:
            return None
        events = None
        node = row.get("node_id")
        if self._trail_reader is not None and str(node or "").startswith("arn:"):
            try:
                events = self._trail_reader(account_id, node, None, None, 200)
            except Exception:
                events = None
        return aws_cdr_incident.enrich_incident(
            row, graph_dict=self.get_graph(account_id),
            catalog=self.get_finding_catalog(account_id), trail_events=events)

    def refresh_detection_escalation(self, account_id: str) -> dict:
        """Re-run detection reachability against the latest ``graph_full`` (after a
        native scan lands a fresh graph) — re-escalates / de-escalates stored
        detections without re-POSTing events. Fail-open on no state / no detections."""
        if self.state is None:
            return {"reevaluated": 0}
        state = self.state
        # A detection its source closed (archived) stays closed: re-ranking it would make
        # a resolved threat an incident again.
        rows = [r for r in state.list_cdr_detections(account_id, limit=100000)
                if not r.get("archived")]
        if not rows:
            return {"reevaluated": 0}
        dets = [aws_cdr.NormalizedDetection(
                    id=r["detection_id"], source=r["source"], type=r.get("type") or "",
                    title=r.get("title") or "", severity=r.get("severity") or 0.0,
                    band=r.get("band") or "Unknown", node_kind=r.get("node_kind"),
                    # restored so unmapped GuardDuty/EC2/IAM detections, and SCC findings (whose
                    # node_key is the resource's CAI name), re-map once the graph grows
                    node_key=r.get("node_key"),
                    resource_arn=(r["node_id"]
                                  if str(r.get("node_id") or "").startswith(
                                      ("arn:", "//", "ow:", "/subscriptions/"))
                                  else None))
                for r in rows]
        # A firewall / proxy detection maps through the scope's address index, which the
        # latest scan rebuilt: an unmapped recent one may map now (_remap_netlog).
        self._remap_netlog(account_id, [d for d in dets if d.source in _NETLOG_SOURCES],
                           {r["detection_id"]: r for r in rows})
        verdicts, incidents, _ = self._detection_verdicts(account_id, dets)
        now = self.clock()
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(account_id, v, now)
        return {"reevaluated": len(verdicts), "incident_count": len(incidents),
                **self._reachability_summary(verdicts)}

    def _detection_finding_entries(self, account_id: str) -> List[dict]:
        """Two synthetic finding_catalog entries from the account's escalated CDR
        incidents — ``THREAT-ING-KEV`` (CRITICAL) / ``THREAT-ING`` (HIGH) — so live
        detections route through the existing on_attack_path connector rules + the
        Findings UI. Check-level (per-detection detail rides ``affected``); the
        ``NIST 800-53`` compliance key is intentionally OUTSIDE COMPLIANCE_MAP, so it
        is exempt from the frozen-universe test (like the vuln-ingest entries)."""
        if self.state is None:
            return []
        incidents = self.state.list_cdr_detections(account_id, incidents_only=True, limit=5000)
        if not incidents:
            return []
        # segment by source class so each is labeled honestly: MALWARE (aws_malware) → MAL-xx
        # "Malware" section, RUNTIME (aws_edr) → EDR-02 "Runtime", the rest → THREAT-ING cloud.
        malware = [r for r in incidents if r.get("source") in aws_malware.MALWARE_SOURCES]
        runtime = [r for r in incidents if r.get("source") in aws_edr.RUNTIME_SOURCES]
        cloud = [r for r in incidents if r.get("source") not in aws_malware.MALWARE_SOURCES
                 and r.get("source") not in aws_edr.RUNTIME_SOURCES]
        crit = [r for r in cloud if (r.get("priority_band") or "").upper() == "CRITICAL"]
        rest = [r for r in cloud if (r.get("priority_band") or "").upper() != "CRITICAL"]
        buckets = (("THREAT-ING-KEV", "CRITICAL", crit,
                    "on a critical attack path from the internet to the most sensitive data"),
                   ("THREAT-ING", "HIGH", rest, "on an attack path or on a store of the most sensitive data"))
        out: List[dict] = []
        if malware:
            # MAL-03 (malware IN a crown/sensitive store — the malware∩DSPM win) > MAL-01
            # (malware on a critical-path workload) > MAL-02 (malware on a reachable workload).
            mal_crown = [r for r in malware if r.get("hits_crown")]
            mal_crit = [r for r in malware if not r.get("hits_crown")
                        and (r.get("priority_band") or "").upper() == "CRITICAL"]
            mal_rest = [r for r in malware if not r.get("hits_crown")
                        and (r.get("priority_band") or "").upper() != "CRITICAL"]
            for check_id, band, rows, blurb in (
                    ("MAL-03", "CRITICAL", mal_crown,
                     "a malicious object detected IN a store of the most sensitive data or of sensitive data"),
                    ("MAL-01", "CRITICAL", mal_crit,
                     "malware on a workload on a critical attack path from the internet to the most "
                     "sensitive data or to admin access"),
                    ("MAL-02", "HIGH", mal_rest, "confirmed malware on a reachable workload")):
                if not rows:
                    continue
                out.append({
                    "check_id": check_id, "section": "Malware", "severity": band, "status": "FAIL",
                    "compliance": {"NIST 800-53": "SI-3"},
                    "remediation_cmd": ("Isolate or quarantine the affected resource. Take a snapshot of it for "
                                        "forensics. Remove the malicious file and rotate any "
                                        "credentials it held. Scan again to confirm."),
                    "risk": (f"{len(rows)} confirmed malware detection(s) {blurb}. An attacker "
                             f"already runs code on an important resource. The detection is placed on "
                             f"the attack-path graph by what an attacker can reach."),
                    "impact": "Confirmed malware on a reachable resource that leads to the most sensitive "
                              "data is an active compromise, not a theoretical misconfiguration.",
                    "steps": [f"Open /accounts/{account_id}/incidents (malware rows, ranked by reachability).",
                              "Isolate the resource and take a snapshot of it for forensics.",
                              "Remove the malware, rotate credentials, and re-scan to confirm."],
                    **capped([f"{r['source']}:{str(r.get('node_id') or '').split('/')[-1]}"
                              for r in rows], 200, "affected"),
                    "count": len(rows), "distinct": len(rows),
                })
        if runtime:
            r_crit = any((r.get("priority_band") or "").upper() == "CRITICAL" for r in runtime)
            out.append({
                "check_id": "EDR-02", "section": "Runtime",
                "severity": "CRITICAL" if r_crit else "HIGH", "status": "FAIL",
                "compliance": {"NIST 800-53": "SI-4"},
                "remediation_cmd": ("Triage the runtime detection on the affected workload, "
                                    "contain or isolate the host, and rotate any credentials it "
                                    "held. Scan again to confirm the attack path is cut."),
                "risk": (f"{len(runtime)} live runtime detection(s) from your endpoint sensor "
                         f"are on a reachable workload that is on an attack path. This is an incident in "
                         f"progress on a host that an attacker can use to move to other resources."),
                "impact": "A runtime alert on an internet-reachable workload that leads to the most sensitive "
                          "data is an active incident. It is matched to the attack-path graph by what an "
                          "attacker can reach.",
                "steps": [f"Open /accounts/{account_id}/incidents (runtime rows, ranked by reachability).",
                          "Contain the affected workload and rotate its credentials.",
                          "Scan again to confirm the attack path is cut."],
                **capped([f"{r['source']}:{str(r.get('node_id') or '').split('/')[-1]}"
                          for r in runtime], 200, "affected"),
                "count": len(runtime), "distinct": len(runtime),
            })
        for check_id, band, rows, blurb in buckets:
            if not rows:
                continue
            out.append({
                "check_id": check_id, "section": "Threats", "severity": band,
                "status": "FAIL", "compliance": {"NIST 800-53": "SI-4"},
                "remediation_cmd": ("Triage the live detection, contain the affected resource, "
                                    "and rotate any credentials it held. Run the scan again to "
                                    "confirm the path is cut."),
                "risk": (f"{len(rows)} live detection(s) {blurb}. This is a sign of an active attacker, "
                         f"placed on the attack-path graph. Triage it now."),
                "impact": "A live detection on a reachable resource that leads to the most sensitive data is "
                          "an incident in progress, not a theoretical misconfiguration.",
                "steps": [f"Open /accounts/{account_id}/incidents (ranked by reachability).",
                          "Contain the affected resource and rotate its credentials.",
                          "Scan again to confirm the attack path is cut."],
                **capped([f"{r['source']}:{str(r.get('node_id') or '').split('/')[-1]}"
                          for r in rows], 200, "affected"),
                "count": len(rows), "distinct": len(rows),
            })
        return out
