#!/usr/bin/env python3
"""cnapp_service_connectors.py: the outbound workflow plane of the hub service.

Mixed into ``cnapp_service.PlatformService``. What lives here:

  * **connectors**: create, list, read, update, enable, rotate, delete and test, and the
    inbound code-scanner connectors (SonarQube, Snyk) with their binding checks;
  * **notification rules** and what they act on: the enriched findings of a scan, the
    ingest-plane entries, the preview, ``notify_account`` and the delivery ledger;
  * **ticket status read-back**, which annotates and never resolves;
  * **scanner pulls**: findings pulled from the operators' code scanners and persisted;
  * **drift digests**: built, previewed, sent and listed.

``_SYNTHETIC_PLANE_CHECKS``, ``_ingest_digest_items`` and ``_rule_dict`` moved here with
their only users; ``cnapp_service`` re-exports them.
"""
from __future__ import annotations

from typing import List, Optional

from engine import aws_ingest, cnapp_scanner_ingest
from hub import cnapp_connectors as cc, cnapp_scanner_pull
from store import aws_state
from hub.cnapp_service_shared import DEFAULT_WORKSPACE, SLA_DAYS, capped


#: The check ids the hub synthesises from the ingest plane (_ingested_finding_entries) and
#: the detection plane (_detection_finding_entries). Covered whenever those planes were
#: read, present or not, so their connector tickets can resolve (P0.10).
_SYNTHETIC_PLANE_CHECKS = ("VULN-ING-KEV", "VULN-ING", "THREAT-ING-KEV", "THREAT-ING",
                           "MAL-01", "MAL-02", "MAL-03", "EDR-02")


def _ingest_digest_items(became_reachable: List[dict]) -> List[dict]:
    """Shape ingest ``became_reachable`` deltas into digest ``newly_on_path`` items —
    ``{check_id: "VULN-ING[-KEV]:<cve>", severity, on_attack_path: True}`` — so a
    newly-REACHABLE KEV renders in every digest with zero new renderer code."""
    out = []
    for it in became_reachable or []:
        kev = bool(it.get("kev"))
        out.append({
            "check_id": f"{'VULN-ING-KEV' if kev else 'VULN-ING'}:{it.get('cve', '')}",
            "severity": "CRITICAL" if kev else (it.get("severity") or "HIGH"),
            "resource": str(it.get("node_id", "")).split("/")[-1],
            "on_attack_path": True,
        })
    return out


def _rule_dict(r) -> dict:
    """Serialize a ConnectorRule for the API (no secrets involved — rules are config)."""
    if r is None:
        return {}
    return {
        "id": r.id, "connector_id": r.connector_id, "name": r.name, "enabled": r.enabled,
        "priority": r.priority, "min_severity": r.min_severity, "severities": r.severities,
        "sections": r.sections, "check_globs": r.check_globs, "not_check_globs": r.not_check_globs,
        "account_globs": r.account_globs, "on_attack_path": r.on_attack_path,
        "statuses": r.statuses, "frameworks": r.frameworks, "controls": r.controls,
        "min_count": r.min_count, "min_distinct": r.min_distinct, "dedup_mode": r.dedup_mode,
        "throttle_seconds": r.throttle_seconds, "renotify_on_escalation": r.renotify_on_escalation,
        "notify_on_resolve": r.notify_on_resolve, "stop_on_match": r.stop_on_match,
        "connector_ids": r.connector_ids, "tags": r.tags, "message_template": r.message_template,
        "severity_override": r.severity_override, "created_by": r.created_by,
    }


class ConnectorsService:
    """The connector, rule, delivery, scanner-pull and digest methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``clock``,
    ``connector_id_gen``, ``connectors``, ``hub_base``, ``results``, ``secret_reader``,
    ``secret_writer``, ``state``, ``workspaces``.

    And these methods or properties defined elsewhere on it: ``_account_ws``,
    ``_detection_finding_entries``, ``_recompute_sast_verdicts``, ``_scoped_ws``,
    ``account_accepts_ingest``, ``get_graph``, ``http_post``, ``report_schedules``,
    ``smtp_send``, ``surface_history``, ``syslog_send``.
    """

    # ── connector framework (Phase-2 workflow plane) ────────────────────────────
    def _require_connectors(self):
        if self.connectors is None:
            raise RuntimeError("connector store not configured on this service")
        return self.connectors

    def create_connector(self, *, type: str, name: str, config: dict,
                         secret: Optional[str] = None, created_by: str = "",
                         workspace_id: Optional[str] = None,
                         seed_baseline: bool = True) -> dict:
        """Create a connector. The one-time plaintext ``secret`` is handed to the
        injected secret_writer and only the returned ref is persisted; the response
        is masked (secret_configured bool). enabled defaults to 0 (safe by default).
        In a multi-tenant hub the connector is BOUND to the caller's workspace in the
        same transaction (single-tenant / no WorkspaceStore ⇒ unbound, global)."""
        store = self._require_connectors()
        # Validate BEFORE the secret is written: a config that cannot work must not leave
        # an orphaned credential in the secret store (P0.1/P0.2 types are checked in full).
        cc.validate_config(type, config or {})
        if type in cc.INBOUND_TYPES:
            # the workspace the connector is about to be bound to (below): a None here on a
            # multi-tenant hub would read as "unscoped" and admit any account
            self._check_scanner_bindings(
                config or {}, (workspace_id or DEFAULT_WORKSPACE)
                if self.workspaces is not None else None)
        if cc.requires_secret(type) and not secret:
            raise ValueError(f"a {type} connector needs its secret to deliver anything. "
                             "Supply it when you create the connector")
        now = self.clock()
        cid = self.connector_id_gen()
        ref = cc.store_secret(cid, secret, secret_writer=self.secret_writer) if secret else None
        try:
            with store._be.transaction():
                store.upsert_connector(
                    cid, now_epoch=now, type=type, name=name, config=config or {},
                    secret_ref=ref, enabled=False, created_by=created_by,
                    # v59: the name is checked against this workspace's connectors only
                    workspace_id=((workspace_id or DEFAULT_WORKSPACE)
                                  if self.workspaces is not None else None))
                if self.workspaces is not None:
                    self.workspaces.bind_connector(cid, workspace_id or DEFAULT_WORKSPACE, now)
                if seed_baseline:
                    # OW2-AR-002: the baseline rules "shall ship enabled". They are
                    # seeded ENABLED here -- and nothing fires, because the connector
                    # itself defaults to disabled two lines above. Both properties
                    # hold at once: the rules exist and are on, and turning the
                    # connector on is still a deliberate act.
                    for rule in cc.baseline_rules_for(type):
                        store.upsert_rule(
                            cid, now_epoch=now,
                            spec=cc.baseline_rule_spec(rule, created_by="baseline"))
        except Exception as e:
            # A connector's name is unique inside its workspace (schema v59, review
            # 2026-11-22 A-8). It was unique across the hub, so this answer told one
            # tenant that another held the name. A collision is now always with one of
            # the caller's own connectors: a clean 400, never an opaque 500.
            if cc._is_unique_violation(e):
                raise ValueError("connector name already in use")
            raise
        out = cc.ConnectorStore._mask_connector(store.get_connector(cid))
        # What was armed travels back with the object: a rule the operator cannot
        # see is a rule they cannot disable, and two of the five carry a stated gap
        # between what AR-002 asks for and what the connector plane can do.
        out["baseline_rules"] = [
            {"srs": r["srs"], "name": r["name"], "gap": r["gap"] or None}
            for r in (cc.baseline_rules_for(type) if seed_baseline else [])]
        return out

    def list_connectors(self, *, workspace_id: Optional[str] = None) -> List[dict]:
        store = self._require_connectors()
        return [cc.ConnectorStore._mask_connector(c)
                for c in store.list_connectors(workspace_id=self._scoped_ws(workspace_id))]

    def get_connector(self, connector_id: str) -> Optional[dict]:
        c = self._require_connectors().get_connector(connector_id)
        return cc.ConnectorStore._mask_connector(c) if c else None

    def update_connector(self, connector_id: str, *, name: Optional[str] = None,
                        config: Optional[dict] = None) -> dict:
        """Partial update of NON-secret fields only. Never accepts/rotates the secret."""
        store = self._require_connectors()
        existing = store.get_connector(connector_id)
        if not existing:
            raise KeyError(f"connector {connector_id} not found")
        if config is not None:
            cc.validate_config(existing.type, config)
            if existing.type in cc.INBOUND_TYPES:
                self._check_scanner_bindings(config, self._connector_ws(connector_id))
        try:
            # In a transaction, so a refused rename is rolled back and the connection is
            # left clean for the next write.
            with store._be.transaction():
                store.upsert_connector(connector_id, now_epoch=self.clock(), name=name,
                                       config=config)
        except Exception as e:
            # A rename onto a name the same workspace already uses. Before v59 this was
            # an unhandled error, and it fired on another tenant's name too.
            if name is not None and cc._is_unique_violation(e):
                raise ValueError("connector name already in use") from None
            raise
        return cc.ConnectorStore._mask_connector(store.get_connector(connector_id))

    # ── P1.9: inbound code-scanner connectors (SonarQube, Snyk) ─────────────────
    def _connector_ws(self, connector_id: str) -> Optional[str]:
        """The workspace a connector belongs to: None on a single-tenant hub."""
        if self.workspaces is None:
            return None
        return self.workspaces.workspace_of_connector(connector_id) or DEFAULT_WORKSPACE

    def _scanner_binding_refusal(self, account: str, workspace_id: Optional[str]
                                 ) -> Optional[str]:
        """Why findings from a connector of ``workspace_id`` may NOT land on ``account``,
        or None. The same gate an ingest token passes (``account_accepts_ingest``): the
        account must be an onboarded, active account (or a scope) of that workspace."""
        if self.account_accepts_ingest(account, workspace_id=workspace_id):
            return None
        return (f"account {account} is not an active account or scope of this connector's "
                "workspace")

    def _check_scanner_bindings(self, config: dict, workspace_id: Optional[str]) -> None:
        bad = [r for r in (self._scanner_binding_refusal(b.get("account", ""), workspace_id)
                           for b in (config.get("bindings") or []) if isinstance(b, dict))
               if r]
        if bad:
            raise ValueError("; ".join(sorted(set(bad))))

    def set_connector_enabled(self, connector_id: str, enabled: bool) -> dict:
        store = self._require_connectors()
        if not store.get_connector(connector_id):
            raise KeyError(f"connector {connector_id} not found")
        store.set_enabled(connector_id, enabled, self.clock())
        return cc.ConnectorStore._mask_connector(store.get_connector(connector_id))

    def rotate_connector_secret(self, connector_id: str, secret: str) -> dict:
        store = self._require_connectors()
        if not store.get_connector(connector_id):
            raise KeyError(f"connector {connector_id} not found")
        ref = cc.store_secret(connector_id, secret, secret_writer=self.secret_writer)
        store.rotate_secret(connector_id, ref, self.clock())
        return cc.ConnectorStore._mask_connector(store.get_connector(connector_id))

    def delete_connector(self, connector_id: str) -> None:
        """Delete a connector, unless a report schedule still delivers through it: deleting
        it would silently cancel those reports, so the operator repoints or removes them
        first (the API's 409)."""
        users = self.report_schedules.list(connector_id=connector_id)
        if users:
            raise ValueError("connector is used by %d report schedule(s) (%s). Delete them or "
                             "point them at another connector first" % (len(users), ", ".join(
                                 s.name for s in users)))
        self._require_connectors().delete_connector(connector_id)

    def test_connector(self, connector_id: str) -> dict:
        """Send the one harmless test through the injected http_post; record the
        outcome. Surfaces the raw operator error (invalid_auth/channel_not_found/…)
        but never a secret."""
        store = self._require_connectors()
        c = store.get_connector(connector_id)
        if not c:
            raise KeyError(f"connector {connector_id} not found")
        now = self.clock()
        res = cc.test_ping(c, http_post=self.http_post, secret_reader=self.secret_reader,
                           now_epoch=now, smtp_send=self.smtp_send,
                           syslog_send=self.syslog_send)
        store.record_test(connector_id, "ok" if res.ok else "failed",
                          res.detail or res.error or "", now)
        return {"ok": res.ok, "http_status": res.http_status, "detail": res.detail,
                "error": res.error, "external_ref": res.external_ref}

    # ── rules ───────────────────────────────────────────────────────────────────
    def list_rules(self, connector_id: str) -> List[dict]:
        return [_rule_dict(r) for r in self._require_connectors().list_rules(connector_id)]

    def create_rule(self, connector_id: str, spec: dict, *, created_by: str = "") -> dict:
        store = self._require_connectors()
        c = store.get_connector(connector_id)
        if not c:
            raise KeyError(f"connector {connector_id} not found")
        if c.type in cc.INBOUND_TYPES:
            raise ValueError(f"a {c.type} connector reads findings and delivers nothing. A "
                             "delivery rule cannot be attached to it")
        spec = dict(spec or {}); spec["created_by"] = created_by
        rid = store.upsert_rule(connector_id, now_epoch=self.clock(), spec=spec)
        return _rule_dict(store.get_rule(rid))

    def update_rule(self, connector_id: str, rule_id: int, spec: dict) -> dict:
        store = self._require_connectors()
        rule = store.get_rule(rule_id)
        # the rule MUST belong to this connector — else the scoped UPDATE below matches 0 rows
        # yet the trailing get_rule would return the OTHER connector's rule body (a cross-read).
        if not rule or rule.connector_id != connector_id:
            raise KeyError(f"rule {rule_id} not found")
        store.upsert_rule(connector_id, now_epoch=self.clock(), rule_id=rule_id, spec=spec or {})
        return _rule_dict(store.get_rule(rule_id))

    def delete_rule(self, connector_id: str, rule_id: int) -> None:
        self._require_connectors().delete_rule(connector_id, rule_id)

    # ── notify + preview + deliveries ───────────────────────────────────────────
    def _enriched_findings(self, account_id: str):
        """Latest catalog → EnrichedFinding[], plus real scan coverage (every check
        that emitted any result) and the on-attack-path check-id overlay."""
        p = self.results.get_latest(account_id) or {}
        onpath = set()
        for ap in p.get("attack_paths", []):
            for df in ap.get("driving_findings", []):
                onpath.add(str(df).split(":")[0])
        findings = [cc.to_finding(e, account_id, e.get("check_id") in onpath)
                    for e in p.get("finding_catalog", [])]
        # Append the ingest plane's reachable survivors as two CHECK-LEVEL aggregates
        # (VULN-ING-KEV / VULN-ING) so they route through the existing VULN-* +
        # on_attack_path rules — SEPARATE check_ids so ingested/native never mix.
        for e in self._ingested_finding_entries(account_id):
            findings.append(cc.to_finding(e, account_id, True))
        # CDR-lite: escalated live detections ride the same on_attack_path rule engine
        for e in self._detection_finding_entries(account_id):
            findings.append(cc.to_finding(e, account_id, True))
        # The same exclusions the lifecycle fold applies (aws_state.coverage_exclusions):
        # a check the scan could not evaluate must not auto-resolve its ticket.
        results = p.get("results", []) or []
        unevaluated = aws_state.coverage_exclusions(
            results, (p.get("coverage") or {}).get("not_evaluated") or {})
        coverage = {(account_id, r.get("check_id")) for r in results
                    if r.get("check_id") and r.get("check_id") not in unevaluated}
        coverage |= {(account_id, f.check_id) for f in findings
                     if f.check_id not in unevaluated}
        # The ingest and detection planes are EVALUATED whenever the state store is wired:
        # the two reads above ran (an error would have raised out of here). Their
        # synthetic checks used to count as covered only while PRESENT, so once the last
        # reachable CVE was patched or the last incident cleared, the check was "not
        # inspected" forever and its ticket could never auto-resolve (a false-open).
        if self.state is not None:
            coverage |= {(account_id, cid) for cid in _SYNTHETIC_PLANE_CHECKS
                         if cid not in unevaluated}
        return findings, coverage

    def _ingested_finding_entries(self, account_id: str) -> List[dict]:
        """Two synthetic finding_catalog entries from the account's REACHABLE,
        non-suppressed ingested survivors: ``VULN-ING-KEV`` (CRITICAL, reachable KEV)
        and ``VULN-ING`` (HIGH, reachable non-KEV). Per-CVE detail rides ``affected``;
        per-CVE notifications are deliberately not sent (the plane is check-level)."""
        if self.state is None:
            return []
        survivors = self.state.list_ingested_vulns(
            account_id, on_path=True, include_suppressed=False, limit=5000)
        buckets = (("VULN-ING-KEV", "CRITICAL", [r for r in survivors if r.get("kev")],
                    "known-exploited (KEV)"),
                   ("VULN-ING", "HIGH", [r for r in survivors if not r.get("kev")],
                    "exploitable"))
        out: List[dict] = []
        for check_id, band, rows, blurb in buckets:
            if not rows:
                continue
            out.append({
                "check_id": check_id, "section": "Vulnerabilities", "severity": band,
                "status": "FAIL", "compliance": {"NIST 800-53": "RA-5", "CIS": "7.x"},
                "remediation_cmd": ("Upgrade the affected package to its fixed version and "
                                    "rebuild and redeploy the image. Scan again to confirm the path "
                                    "is cut."),
                "risk": (f"{len(rows)} externally-reported {blurb} CVE(s) on internet-reachable "
                         f"resources with a path to the most sensitive data."),
                "impact": "Reachable, exploitable vulnerability on an attack path to sensitive data.",
                "steps": [f"Open /accounts/{account_id}/vulns (ranked by reachability).",
                          "Patch to fixed_version. Scan again to confirm the path is cut."],
                **capped([f"{r['cve']}@{str(r['node_id']).split('/')[-1]}"
                          for r in rows], 200, "affected"),
                "count": len(rows), "distinct": len(rows),
            })
        return out

    def preview_rules(self, account_id: str) -> List[dict]:
        """Dry-run: which findings WOULD fire which connectors — zero outbound HTTP,
        zero AWS contact. The safe way to author rules. SCOPED to the account's workspace
        exactly like the real send path (run_rules) — else the dry-run would leak another
        tenant's connector ids/names + rule ids."""
        store = self._require_connectors()
        ws = self._account_ws(account_id)
        connectors = {c.connector_id: c for c in store.list_connectors(workspace_id=ws)}
        rules = store.list_rules(enabled_only=True, workspace_id=ws)
        findings, _ = self._enriched_findings(account_id)
        out = []
        for f in findings:
            for a in cc.match_finding(rules, f, connectors):
                c = connectors.get(a.connector_id)
                out.append({"connector_id": a.connector_id,
                            "connector_name": c.name if c else a.connector_id,
                            "rule_id": a.rule_id, "check_id": a.check_id,
                            "account": a.account, "severity": a.severity})
        return out

    def notify_account(self, account_id: str) -> dict:
        """Fire the rule engine over the account's latest scan → real outbound sends
        to the operator's tools (admin). Idempotent per (connector, finding)."""
        store = self._require_connectors()
        why = self.scope_block(account_id)
        if why:
            # Nothing leaves a suspended or archived workspace (A-3), and the answer says
            # so: zero sent with no reason would read as "nothing to send".
            return {"sent": 0, "suppressed": 0, "resolved": 0, "failed": 0, "digested": 0,
                    "held": f"not delivered: {why}"}
        findings, coverage = self._enriched_findings(account_id)
        res = cc.run_rules(store, findings, coverage, http_post=self.http_post,
                           secret_reader=self.secret_reader, now_epoch=self.clock(),
                           hub_base=self.hub_base, workspace_id=self._account_ws(account_id),
                           smtp_send=self.smtp_send, syslog_send=self.syslog_send)
        return {"sent": res.sent, "suppressed": res.suppressed, "resolved": res.resolved,
                "failed": res.failed, "digested": res.digested}

    # ── ticket status read-back (P0.1) — annotates, never resolves ──────────────
    def sync_ticket_status(self, *, workspace_id: Optional[str] = None,
                           limit: int = 200) -> dict:
        """Read back the state of delivered tickets for every opted-in ticketing
        connector (``config.status_sync``) in the workspace. Read-only toward the
        tracker; writes only ticket_status."""
        store = self._require_connectors()
        return cc.sync_ticket_status(store, http_post=self.http_post,
                                     secret_reader=self.secret_reader, now_epoch=self.clock(),
                                     workspace_id=self._scoped_ws(workspace_id), limit=limit,
                                     held=lambda c: self.workspace_block(
                                         self._connector_ws(c.connector_id)))

    # ── P1.9: pull findings from the operators' code scanners ───────────────────
    def pull_scanner_connectors(self, *, workspace_id: Optional[str] = None,
                                connector_id: Optional[str] = None, force: bool = False,
                                full: bool = False) -> dict:
        """Pull every DUE binding of every enabled inbound connector (SonarQube, Snyk) in
        the workspace, or of one connector (``connector_id``; ``force`` ignores the
        interval, ``full`` forces a full re-sync). Read-only toward the scanner; writes the
        SAST store and the pull ledger. A binding whose account is not an active account
        of the CONNECTOR's workspace imports nothing, checked at every pull because an
        account can move after the connector was saved."""
        store = self._require_connectors()
        if self.state is None:
            raise RuntimeError("scanner pulls need a state store")
        now = int(self.clock())
        out = {"connectors": 0, "bindings": 0, "complete": 0, "partial": 0, "failed": 0,
               "not_due": 0, "imported": 0, "resolved": 0, "held": 0, "results": []}
        for c in store.list_connectors(workspace_id=self._scoped_ws(workspace_id)):
            if connector_id and c.connector_id != connector_id:
                continue
            if c.type not in cc.INBOUND_TYPES:
                continue
            if not c.enabled:
                if connector_id:
                    raise ValueError("enable the connector before pulling")
                continue
            ws = self._connector_ws(c.connector_id)
            why = self.workspace_block(ws)
            if why:
                # A suspended or archived workspace pulls nothing and stores nothing
                # (A-3). Counted, so the pass does not read as "nothing was due".
                if connector_id:
                    raise ValueError(f"not pulled: {why}")
                out["held"] += 1
                continue
            out["connectors"] += 1
            secret, secret_error = None, None
            try:
                secret = cc._resolve_secret(c, self.secret_reader)
            except Exception as e:                      # noqa: BLE001
                secret_error = f"secret unavailable: {type(e).__name__}"
            if not secret and not secret_error:
                secret_error = "no secret configured"
            for b in [x for x in (c.config or {}).get("bindings") or [] if isinstance(x, dict)]:
                account = str(b.get("account") or "")
                project = cnapp_scanner_pull.binding_project(c, b)
                prev = store.pull_state(c.connector_id, account, project)
                if not force and not cnapp_scanner_pull.is_due(c, prev, now_epoch=now):
                    out["not_due"] += 1
                    continue
                out["bindings"] += 1
                mode, since = cnapp_scanner_pull.pull_mode(c, prev, now_epoch=now,
                                                           force_full=full)
                refusal = self._scanner_binding_refusal(account, ws) or secret_error
                if refusal:
                    res = cnapp_scanner_pull.PullResult(mode=mode, failed=True,
                                                        gap=refusal + "; nothing imported")
                else:
                    try:
                        res = cnapp_scanner_pull.pull_binding(
                            c, b, http_post=self.http_post, secret=secret, mode=mode,
                            since_epoch=since)
                    except Exception as e:              # noqa: BLE001 — fail open, per binding
                        res = cnapp_scanner_pull.PullResult(
                            mode=mode, failed=True,
                            gap=cc._scrub(f"{type(e).__name__}: {e}", secret) or "pull failed")
                row = self._persist_scanner_pull(c, b, account, project, res, now)
                out[row["status"]] += 1
                out["imported"] += row["imported"]
                out["resolved"] += row["resolved"]
                out["results"].append(row)
        return out

    def _persist_scanner_pull(self, c, binding: dict, account: str, project: str,
                              res, now: int) -> dict:
        """Write one binding's pull: every issue read is upserted with the vendor's status
        (a resolved, closed, won't-fix, false-positive or ignored issue is stored
        suppressed, never open); then, ONLY after a complete FULL pull, the rows this
        connector imported for this project that the vendor no longer reports are resolved.
        A delta, partial or failed pull resolves nothing. The ledger row records what was
        and was not read."""
        state, store = self.state, self.connectors
        imported = resolved = 0
        gap = res.gap
        failed = res.failed
        if not failed:
            graph_dict = self.get_graph(account)
            g = aws_ingest.SecurityGraph.from_dict(graph_dict or {})
            try:
                node_id, node_kind, mapping_status = aws_ingest.resolve_owner(
                    g, account, binding.get("target_resource"), f"{c.type}:{project}")
            except ValueError as e:                     # a target ARN of another account
                failed, gap = True, f"{e}; nothing imported"
        if not failed:
            origin = f"{c.connector_id}:{project}"
            seen = set()
            with state._be.transaction():
                state._be.lock_key("ingest:" + account)     # as ingest_document: the sources union
                for i in res.issues:
                    wid = aws_ingest.pulled_weakness_id(i, origin)
                    seen.add((node_id, wid))
                    state.upsert_sast_finding({
                        "account": account, "node_id": node_id, "weakness_id": wid,
                        "node_kind": node_kind, "rule_id": i.rule_id,
                        "rule_name": i.rule_name, "message": i.message,
                        "severity": i.severity, "cvss_base": None, "cwe": i.cwe,
                        "location": i.location, "start_line": i.start_line,
                        "source_tool": i.vendor, "sources": [f"pull:{i.vendor}"],
                        "suppressed": not i.is_open, "status": i.status,
                        "vendor": {"vendor": i.vendor, "lane": i.lane,
                                   "issue_key": i.issue_key, "project": project,
                                   "connector_id": c.connector_id,
                                   "vendor_status": i.vendor_status,
                                   "vendor_severity": i.vendor_severity,
                                   "severity_basis": i.severity_basis},
                        "mapping_status": mapping_status, "code_reachable": None,
                        "last_seen_epoch": now, "doc_id": f"pull:{c.connector_id}"})
                    imported += 1
                if res.complete and res.mode == "full":
                    stale = [(r["node_id"], r["weakness_id"])
                             for r in state.account_sast_rows(account)
                             if (r.get("vendor") or {}).get("connector_id") == c.connector_id
                             and (r.get("vendor") or {}).get("project") == project
                             and (r["node_id"], r["weakness_id"]) not in seen
                             and r.get("status") not in ("resolved", "closed")]
                    resolved = state.resolve_pulled_sast(
                        account, stale, epoch=now,
                        vendor_status=f"no longer reported by {c.type} (full re-sync)")
                self._recompute_sast_verdicts(account, graph_dict)
        status = "failed" if failed else ("complete" if res.complete else "partial")
        counts = cnapp_scanner_ingest.summarize(res.issues)
        if resolved:
            counts["no_longer_reported"] = resolved
        store.record_pull(
            c.connector_id, account, project, now_epoch=now, mode=res.mode, status=status,
            gap=gap or None, pages=res.pages, items=len(res.issues), counts=counts,
            watermark_epoch=(now if status == "complete" else None),
            full_epoch=(now if status == "complete" and res.mode == "full" else None))
        return {"connector_id": c.connector_id, "account": account, "project": project,
                "mode": res.mode, "status": status, "gap": gap or None, "pages": res.pages,
                "items": len(res.issues), "imported": imported, "resolved": resolved,
                "counts": counts, "unread_records": res.unread_records,
                **capped(res.notes, 20, "notes")}

    def connector_pulls(self, connector_id: str) -> List[dict]:
        """The pull ledger of one inbound connector: per binding, the last attempt, its
        mode and outcome, what it did not read, and the watermark a delta starts from."""
        return self._require_connectors().list_pulls(connector_id)

    def account_tickets(self, account_id: str) -> dict:
        """The tickets MonitorCloud filed for an account, each beside its finding.

        ``finding_present`` is read from the latest scan (``cc.finding_presence``): True
        for a finding in its catalog, False only when the scan evaluated the check and it
        passed, None with ``finding_reason`` when no scan established it either way.
        ``discrepancy`` names a disagreement between the tracker and the scan, and there
        is none where the scan established nothing. Nothing here changes a finding: a
        closed ticket on a present finding is reported, not obeyed."""
        store = self._require_connectors()
        ws = self._account_ws(account_id)
        conns = {c.connector_id: c for c in store.list_connectors(workspace_id=ws)}
        p = self.results.get_latest(account_id) or {}
        rows = []
        for r in store.list_ticket_status(account=account_id, workspace_id=ws):
            c = conns.get(r["connector_id"])
            if c is None:
                continue
            fp, why = cc.finding_presence(r.get("check_id"), p)
            rows.append({"connector_id": r["connector_id"], "connector_name": c.name,
                         "connector_type": c.type, "check_id": r.get("check_id"),
                         "external_ref": r.get("external_ref"), "state": r.get("state"),
                         "raw_status": r.get("raw_status"), "synced_at": r.get("synced_at"),
                         "error": r.get("error"), "finding_present": fp,
                         "finding_reason": why,
                         "discrepancy": cc.ticket_discrepancy(r.get("state") or "", fp)})
        return {"account": account_id, "scanned": bool(p), "tickets": rows,
                "discrepancies": sum(1 for x in rows if x["discrepancy"])}

    def list_deliveries(self, connector_id: Optional[str] = None, *,
                       account: Optional[str] = None, status: Optional[str] = None,
                       workspace_id: Optional[str] = None) -> List[dict]:
        return self._require_connectors().list_deliveries(
            connector_id, account=account, status=status,
            workspace_id=self._scoped_ws(workspace_id))

    # ── drift digests ───────────────────────────────────────────────────────────
    def _build_digest(self, account_id: str, drift: dict, *, scan_id: str, scan_epoch: int,
                     prev_payload: Optional[dict] = None, frequency: str = "per_scan",
                     became_reachable: Optional[List[dict]] = None) -> dict:
        """Assemble the pure drift-digest inputs from the stored payload + the state
        store (trend/mttr) + the crosswalk-native compliance delta. Pure builder call.
        ``became_reachable`` (from the ingest reachability re-run) is shaped into the
        digest's ``newly_on_path`` per-CVE signal."""
        p = self.results.get_latest(account_id) or {}
        onpath = {str(df).split(":")[0] for ap in p.get("attack_paths", [])
                  for df in ap.get("driving_findings", [])}
        mttr = (self.state.mttr(account_id, by_severity=True, sla_days=SLA_DAYS,
                                now_epoch=scan_epoch) if self.state is not None else {})
        trend = self.state.trend(account_id) if self.state is not None else []
        return cc.build_drift_digest(
            account=account_id, scan_id=scan_id, scan_epoch=scan_epoch, drift=drift,
            trend=trend, mttr=mttr,
            catalog_by_check={e.get("check_id"): e for e in p.get("finding_catalog", [])},
            onpath=onpath,
            compliance_delta=cc.compliance_delta((prev_payload or {}).get("compliance_scorecard"),
                                                 p.get("compliance_scorecard")),
            extra_newly_on_path=_ingest_digest_items(became_reachable or []),
            surface_changes=self._surface_changes(account_id, scan_id),
            window_id=cc.digest_window(frequency, scan_id, scan_epoch), hub_base=self.hub_base)

    def _surface_changes(self, scope_uid: str, scan_id: str) -> Optional[dict]:
        """What this scan changed on the scope's surface (feature 4), for the digest.
        None when no history is recorded for it."""
        try:
            ev = self.surface_history.events(scope_uid, scan_id)
        except Exception:                             # noqa: BLE001
            return None
        return ev if any(ev.values()) else None

    def notify_digest(self, account_id: str, drift: dict, *, scan_id: str, scan_epoch: int,
                     prev_payload: Optional[dict] = None, frequency: str = "per_scan",
                     became_reachable: Optional[List[dict]] = None) -> dict:
        """Deliver ONE drift digest per (account, window) through the opted-in connectors
        (real outbound). Idempotent per window. A no-op when no connectors/state wired."""
        if self.connectors is None or self.state is None:
            return {"digested": 0}
        why = self.scope_block(account_id)
        if why:
            return {"digested": 0, "failed": 0, "held": f"not delivered: {why}"}
        digest = self._build_digest(account_id, drift, scan_id=scan_id, scan_epoch=scan_epoch,
                                    prev_payload=prev_payload, frequency=frequency,
                                    became_reachable=became_reachable)
        res = cc.run_digest(self.connectors, digest, http_post=self.http_post,
                            secret_reader=self.secret_reader, now_epoch=self.clock(),
                            hub_base=self.hub_base, workspace_id=self._account_ws(account_id),
                            smtp_send=self.smtp_send, syslog_send=self.syslog_send)
        return {"digested": res.digested, "failed": res.failed}

    def preview_digest(self, account_id: str) -> Optional[dict]:
        """Build (do NOT send) the drift digest from the account's latest persisted
        drift — the safe way to see what a digest would say. None if no scan/state."""
        if self.state is None:
            return None
        drift = self._latest_drift(account_id)
        if drift is None:
            return None
        return self._build_digest(account_id, drift, scan_id="preview", scan_epoch=self.clock())

    def _latest_drift(self, account_id: str) -> Optional[dict]:
        """Reconstruct the classify_and_diff-shaped drift for the latest scan from the
        stored scan-row counters + open findings (preview only)."""
        rows = self.state.trend(account_id)
        if not rows:
            return None
        r = rows[-1]
        return {"new": [], "resolved": [], "reopened": [], "mutated": [],
                "still_open": r.get("total_open", 0), "suppressed_count": r.get("suppressed_count", 0),
                "posture_delta": r.get("delta")}

    def list_digests(self, connector_id: Optional[str] = None, *,
                    account: Optional[str] = None, status: Optional[str] = None,
                    workspace_id: Optional[str] = None) -> List[dict]:
        return self._require_connectors().list_digests(
            connector_id, account=account, status=status,
            workspace_id=self._scoped_ws(workspace_id))
