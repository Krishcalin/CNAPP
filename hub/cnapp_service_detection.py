#!/usr/bin/env python3
"""cnapp_service_detection.py: detection and log ingest for the hub service.

Mixed into ``cnapp_service.PlatformService``. What lives here:

  * **CDR-lite**: streaming detection ingest (GuardDuty / ASFF / CloudTrail, malware,
    behaviour), the reachability fold, detections and incidents per account and org;
  * **the SIEM correlation lane**: per-workspace rules and the correlated cases;
  * **EDR and the owned runtime sensor**: ingest, enrolment, entitlement, coverage;
  * **audit logs pushed by a forwarder**: Kubernetes, Azure and Google Cloud, with the
    coverage view that says what was and was not read;
  * **firewall and proxy logs** as detection sources, mapped onto the graph through the
    address index a scan stored.

The detection half of the finding workflow (``incident_detail``,
``refresh_detection_escalation``, ``_detection_finding_entries``) sits under the finding
workflow header and lives in ``cnapp_service_findings``.
"""
from __future__ import annotations

import re
import secrets
from typing import Dict, List, Optional, Tuple

from engine import (
    aws_cdr, aws_cdr_incident, aws_cdr_rules, aws_edr, aws_graph, aws_malware,
    aws_runtime_rules, aws_sensor, aws_siem_correlate, aws_threatintel, azure_cdr,
    cnapp_netlog, cnapp_ref, cnapp_signals, gcp_cdr)
from hub.cnapp_service_shared import capped


class DetectionService:
    """The detection, correlation, sensor and log-ingest methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``clock``,
    ``correlation_rules``, ``registry``, ``results``, ``scopes``, ``state``, ``workspaces``.

    And these methods or properties defined elsewhere on it: ``_require_state``,
    ``_scoped_ws``, ``_threat_feed``, ``_ws_accounts``, ``_ws_scopes``, ``edr_coverage``,
    ``get_graph``.
    """

    # ── CDR-lite: streaming detection ingest (GuardDuty / ASFF / CloudTrail) ─────
    # The runtime-sensor (EDR/CWPP) normalizers register alongside the cloud ones, so a
    # runtime detection flows through the IDENTICAL fold->reachability->incident path.
    _CDR_NORMALIZERS = {"guardduty": aws_cdr.normalize_guardduty,
                        "securityhub": aws_cdr.normalize_asff,
                        "cloudtrail": aws_cdr.normalize_cloudtrail_anomaly,
                        "scc": gcp_cdr.normalize_scc,
                        **aws_edr.NORMALIZERS, **aws_malware.NORMALIZERS,
                        **aws_sensor.NORMALIZERS}

    def ingest_detection(self, account_id: str, *, events, source: str) -> dict:
        """Fold live detection events onto the account's stored ``graph_full`` as
        THREAT_ON annotations and rank each by ACTUAL attack-path reachability. A
        detection ON an internet→crown/admin path or directly on a crown store is
        escalated to an incident. PUSH-only and read-only on the scanned account
        (works off the uploaded events + stored graph). ``source`` picks the
        normalizer. A malformed event is noted, never crashes. Raises ValueError on
        a cross-account detection ARN (→ 400)."""
        state = self._require_state()
        now = self.clock()
        norm = self._CDR_NORMALIZERS.get(source)
        if norm is None:
            from hub import cnapp_audit_feed
            if source in cnapp_audit_feed.ALL_SOURCES:
                raise ValueError(f"{source!r} records are an audit-log feed: post them in "
                                 f"windowed batches to /scopes/<uid>/cloud-audit")
            raise ValueError(f"unknown detection source {source!r}")
        # A detection source belongs to a cloud (cnapp_signals.SOURCES): GuardDuty findings
        # posted to a GCP scope, or Security Command Center findings to an AWS account, would
        # resolve onto nothing and read as unmapped noise rather than as the mistake they are.
        provider = self._scope_provider(account_id)
        owner = cnapp_signals.SOURCES.get(source)
        if owner not in (None, getattr(cnapp_signals, "SHARED", "shared"), provider):
            raise ValueError(f"detection source {source!r} is a {owner} signal, but {account_id} is a "
                             f"{provider} scope")
        raw = events if isinstance(events, list) else [events]
        detections, notes = [], []
        if source == "cloudtrail":
            # The CloudTrail control-plane RULE PACK (ATT&CK-mapped signatures + per-principal
            # bursts). One event can trip several rules, so it is a batch engine, not a
            # per-event normalizer. Internally per-row resilient. The legacy single-event
            # anomaly normalizer stays available (unit-tested) but the rule pack is the depth.
            try:
                detections = aws_cdr_rules.run(raw)
            except Exception as e:                       # whole-batch failure -> note, never crash
                notes.append(f"cloudtrail rule pack failed: {e}")
        else:
            for ev in raw:
                try:
                    d = norm(ev)
                except gcp_cdr.MalformedEnvelope as e:
                    # A Pub/Sub push delivery that does not decode: refuse the batch (400) so
                    # Pub/Sub retries or dead-letters it. A 200 with nothing normalised would
                    # make Pub/Sub acknowledge, and lose, the finding.
                    raise ValueError(f"undecodable {source} push delivery: {e}") from e
                except Exception as e:                   # malformed row -> note, never crash
                    notes.append(f"skipped malformed {source} event: {e}")
                    continue
                if d is not None:
                    detections.append(d)
            if source == "owned-sensor":
                # ALSO run MonitorCloud's OWN runtime rule pack over the raw telemetry: the
                # normalizer only folds events that already carry a vendor verdict, so raw
                # process/file/network events need our behavioral rules to become detections.
                # Dedup by id against the normalizer output.
                try:
                    seen = {d.id for d in detections}
                    for d in aws_runtime_rules.run(raw):
                        if d.id not in seen:
                            detections.append(d)
                            seen.add(d.id)
                except Exception as e:                   # noqa: BLE001 — never fail the batch
                    notes.append(f"runtime rule pack failed: {e}")
        # cross-account ARN -> ValueError -> 400 (one account can't fold onto another's node)
        verdicts, incidents, _ = self._detection_verdicts(account_id, detections)
        closed = []
        if source == "scc":
            closed = sorted({c for c in (gcp_cdr.closed_scc_id(ev) for ev in raw
                                         if isinstance(ev, dict)) if c})
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(account_id, v, now)
            n_closed = sum(1 for c in closed if state.archive_cdr_detection(account_id, c, now))
        if closed:
            notes.append(f"{len(closed)} finding(s) reported INACTIVE or MUTED. "
                         f"{n_closed} stored detection(s) closed")
        return {"accepted": len(raw), "normalized": len(detections),
                "mapped": sum(1 for v in verdicts.values()
                              if v["mapping_status"] == "resolved"),
                "incident_count": len(incidents),
                **capped(incidents, 20, "incidents"),
                **self._reachability_summary(verdicts),
                "notes": notes, "top": state.list_cdr_detections(account_id, limit=10)}

    @staticmethod
    def _reachability_summary(verdicts: Dict[str, dict]) -> dict:
        """How many verdicts the bounded path search could not settle, from an engine
        that says so (``reachability_complete``, gcp_cdr). Absent for an engine that
        does not report it: a count of zero there would be a claim nobody checked."""
        if not any("reachability_complete" in v for v in verdicts.values()):
            return {}
        open_ = sorted(v["id"] for v in verdicts.values()
                       if v.get("reachability_complete") is False)
        return {"reachability": {"complete": not open_, **capped(open_, 20, "unsettled")}}

    def ingest_malware(self, account_id: str, *, source: str, events) -> dict:
        """Ingest a malware-scan finding batch (GuardDuty Malware Protection / ClamAV / YARA) →
        fold as THREAT_ON → reachability-rank → escalate a malware hit on a reachable/crown-bound
        resource to an incident (MAL-xx). PUSH-only + read-only; reuses the shared detection
        verdict path. Raises ValueError (→400) on an unknown malware source / cross-account ARN."""
        if source not in aws_malware.MALWARE_SOURCES:
            raise ValueError(f"unknown malware source {source!r} "
                             f"(known: {sorted(aws_malware.MALWARE_SOURCES)})")
        return self.ingest_detection(account_id, events=events, source=source)

    def ingest_behavior(self, account_id: str, *, cloudtrail=None, flow=None,
                        split_epoch: Optional[int] = None) -> dict:
        """UEBA-lite: baseline the supplied CloudTrail + VPC flow-log window, flag behavioural
        deviations (new region/service/source-IP, off-hours, access-denied enumeration, new
        external peer / fan-out), and fold each as a ``ueba`` detection onto the stored graph —
        reachability-ranked into an incident exactly like a GuardDuty/runtime detection, with
        ATT&CK + timeline + containment for free. PUSH-only + read-only; requires a state store."""
        if self.state is None:
            raise RuntimeError("behavioral analysis requires a state store")
        from engine import aws_ueba
        anomalies = aws_ueba.analyze(cloudtrail or [], flow or [], split_epoch=split_epoch)
        detections = [aws_ueba.normalize(a) for a in anomalies]
        now = self.clock()
        graph_dict = self.get_graph(account_id)
        verdicts, incidents, _ = aws_cdr.compute_detection_verdicts(
            graph_dict, detections, account=account_id)
        state = self.state
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(account_id, v, now)
        return {"analyzed": {"cloudtrail": len(cloudtrail or []), "flow": len(flow or [])},
                "anomalies": len(anomalies),
                "anomaly_types": sorted({a.anomaly_type for a in anomalies}),
                "incident_count": len(incidents),
                **capped(incidents, 20, "incidents")}

    @staticmethod
    def _scope_provider(account_id: str) -> str:
        """The cloud an account or scope id belongs to; anything that is not a scope uid is
        an AWS account (the only kind there was before the plugin contract)."""
        try:
            return cnapp_ref.provider_of_scope(account_id)
        except ValueError:
            return "aws"

    def _detection_verdicts(self, account_id: str, detections):
        """Fold detections onto the stored graph and rank them by reachability, with the
        engine the scope's graph was drawn for: the frozen AWS enumerator for an AWS
        account, the shared engine with the GCP vocabulary (every project admin a
        terminal) for a GCP scope, and with the Azure vocabulary (every subscription
        admin a terminal) for an Azure scope (P7.1; an Azure scope's detections used to
        fall through to the AWS enumerator, which joins by ARN and found nothing)."""
        graph_dict = self.get_graph(account_id)
        provider = self._scope_provider(account_id)
        if provider == "gcp":
            return gcp_cdr.compute_verdicts(graph_dict, detections)
        if provider == "azure":
            return azure_cdr.compute_verdicts(graph_dict, detections)
        return aws_cdr.compute_detection_verdicts(graph_dict, detections, account=account_id)

    def list_detections(self, account_id: str, **filters) -> List[dict]:
        # Reads fail OPEN: no state store yet = nothing streamed (empty), never a 500.
        return [] if self.state is None else self.state.list_cdr_detections(account_id, **filters)

    def list_incidents(self, account_id: str, limit: int = 200) -> List[dict]:
        if self.state is None:
            return []
        # Label each row with its ATT&CK technique(s) (cheap; no timeline/runbook).
        return aws_cdr_incident.attach_attack(
            self.state.list_cdr_detections(account_id, incidents_only=True, limit=limit))

    def org_incidents(self, limit: int = 200, *, workspace_id: Optional[str] = None,
                      visible=None) -> List[dict]:
        """Org-wide ranked incidents, each row account-tagged + ATT&CK-labelled (SOC view).

        Every cloud's (review R-77): the active AWS accounts AND the workspace's non-AWS
        scopes, whose detections are stored under the scope uid. A scope is listed by
        ``ScopeStore.list_scopes``, which decides membership by the nearest bound
        ancestor exactly as ``scope_in_scope`` gates ``/scopes/{uid}/incidents``, so a
        caller never sees another workspace's scope here either. A scope the operator
        excluded, or that is gone, is left out, as an inactive account is."""
        if self.state is None:
            return []
        ws = self._scoped_ws(workspace_id)
        owners = [(a["account_id"], "aws") for a in
                  self._ws_accounts(ws, visible, onboarding_status="active")]
        if self.scopes is not None:
            owners += [(s["scope_uid"], s["provider"]) for s in self._ws_scopes(ws, visible)
                       if s.get("lifecycle") not in ("excluded", "gone")]
        out: List[dict] = []
        for owner, provider in owners:
            for r in self.state.list_cdr_detections(owner, incidents_only=True, limit=limit):
                r["account"] = owner
                r["provider"] = provider
                out.append(r)
        out.sort(key=lambda r: -(r.get("priority_score") or 0))
        return aws_cdr_incident.attach_attack(out[:limit])

    # ── SIEM correlation lane (per-workspace rules -> correlated cases; P2 #4d) ──
    # A correlation rule stitches several detections sharing an entity within a window into
    # one case. Read-time over list_cdr_detections; display-only (surfaces cases, never moves
    # the posture score); never touches the byte-frozen attack-path enumerator.
    def list_correlation_rules(self, *, workspace_id: Optional[str]) -> List[dict]:
        if self.correlation_rules is None:
            return []
        return self.correlation_rules.list(workspace_id)

    def get_correlation_rule(self, workspace_id: Optional[str], rule_id: str) -> Optional[dict]:
        return self.correlation_rules.get(workspace_id, rule_id) if self.correlation_rules else None

    def create_correlation_rule(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        if self.correlation_rules is None:
            raise RuntimeError("the correlation lane is not enabled on this deployment")
        return self.correlation_rules.create(workspace_id, body, created_by=created_by)

    def update_correlation_rule(self, workspace_id: str, rule_id: str, body: dict) -> Optional[dict]:
        if self.correlation_rules is None:
            raise RuntimeError("the correlation lane is not enabled on this deployment")
        return self.correlation_rules.update(workspace_id, rule_id, body)

    def delete_correlation_rule(self, workspace_id: str, rule_id: str) -> bool:
        return bool(self.correlation_rules and self.correlation_rules.delete(workspace_id, rule_id))

    def _enabled_correlation_rules(self, workspace_id: Optional[str]) -> List[dict]:
        if self.correlation_rules is None:
            return []
        try:
            return self.correlation_rules.list(workspace_id, enabled_only=True)
        except Exception:
            return []

    def correlated_cases(self, account_id: str, *, workspace_id: Optional[str] = None) -> dict:
        """Run the workspace's enabled correlation rules over the account's detection store and
        return the correlated cases (hottest first). Read-time + fail-safe per rule."""
        ws = workspace_id
        if ws is None and getattr(self, "workspaces", None) is not None:
            try:
                ws = self.workspaces.workspace_of_account(account_id)
            except Exception:
                ws = None
        rules = self._enabled_correlation_rules(ws)
        dets = self.state.list_cdr_detections(account_id) if self.state is not None else []
        cases: List[dict] = []
        for rule in rules:
            try:
                cases += aws_siem_correlate.evaluate(rule, dets)
            except Exception:
                continue                       # a malformed rule is inert, never fatal
        cases.sort(key=lambda c: (-c.get("sources_count", 0), -c.get("detection_count", 0),
                                  -c.get("last_epoch", 0)))
        return {"account": account_id, "cases": cases,
                "rules_evaluated": len(rules), "case_count": len(cases)}

    def org_correlated_cases(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org roll-up: each active account's correlated cases, account-tagged (SOC view)."""
        rules = self._enabled_correlation_rules(workspace_id)
        if not rules or self.state is None:
            return {"cases": [], "rules_evaluated": len(rules), "case_count": 0}
        cases: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            dets = self.state.list_cdr_detections(a["account_id"])
            for rule in rules:
                try:
                    for c in aws_siem_correlate.evaluate(rule, dets):
                        c["account"] = a["account_id"]
                        cases.append(c)
                except Exception:
                    continue
        cases.sort(key=lambda c: (-c.get("sources_count", 0), -c.get("detection_count", 0),
                                  -c.get("last_epoch", 0)))
        return {"cases": cases, "rules_evaluated": len(rules), "case_count": len(cases)}

    # ── EDR / runtime-sensor ingest + coverage ──────────────────────────────────
    _EDR_FRESH_SECONDS = 7 * 24 * 3600     # a sensor not re-reported within 7d is treated as gone

    @staticmethod
    def _sensor_key(s: dict) -> Optional[str]:
        """A stable per-workload identity key for the coverage row (strongest first)."""
        ns, pod = s.get("pod_namespace"), s.get("pod_name")
        return (s.get("instance_id") or s.get("ecs_task_arn") or s.get("resource_arn")
                or (f"{ns}/{pod}" if pod else None) or s.get("hostname") or s.get("sensor_id"))

    def _edr_sensor_records(self, account_id: str) -> List:
        """Fresh sensor inventory as aws_edr.SensorRecord[] (freshness-gated so a fleet that
        stopped reporting ages out of coverage)."""
        if self.state is None:
            return []
        fresh_since = self.clock() - self._EDR_FRESH_SECONDS
        return [aws_edr.SensorRecord(
                    vendor=r.get("vendor", ""), instance_id=r.get("instance_id"),
                    resource_arn=r.get("resource_arn"), ecs_task_arn=r.get("ecs_task_arn"),
                    pod_name=r.get("pod_name"), pod_namespace=r.get("pod_namespace"),
                    hostname=r.get("hostname"), sensor_id=r.get("sensor_id"),
                    status=r.get("status"), last_seen=r.get("reported_last_seen"))
                for r in self.state.list_edr_sensors(account_id, fresh_since_epoch=fresh_since)]

    def ingest_edr(self, account_id: str, *, vendor: str, sensors=None, detections=None) -> dict:
        """Ingest a runtime-sensor push: ``sensors`` (inventory → coverage / runtime_monitored)
        and/or ``detections`` (threats → THREAT_ON → ranked incidents, via the SHARED CDR verdict
        path). PUSH-only + read-only on the scanned account. ``vendor`` must be a known runtime
        source. Raises ValueError (→400) on an unknown vendor or a cross-account detection ARN."""
        state = self._require_state()
        if vendor not in aws_edr.RUNTIME_SOURCES:
            raise ValueError(f"unknown runtime vendor {vendor!r} "
                             f"(known: {sorted(aws_edr.RUNTIME_SOURCES)})")
        now = self.clock()
        upserted = 0
        with state._be.transaction():
            for s in (sensors or []):
                if not isinstance(s, dict):
                    continue
                key = self._sensor_key(s)
                if not key:
                    continue                                # a sensor row with no identity is dropped
                state.upsert_edr_sensor(account_id, str(key), vendor, s, now)
                upserted += 1
        det = (self.ingest_detection(account_id, events=detections, source=vendor)
               if detections else {"accepted": 0, "normalized": 0, "mapped": 0, "incident_count": 0})
        cov = self.edr_coverage(account_id) or {}
        return {"vendor": vendor, "sensors_upserted": upserted,
                "detections": {k: det.get(k) for k in ("accepted", "normalized", "mapped", "incident_count")},
                "coverage": cov.get("overall")}

    # ── owned eBPF runtime sensor (opt-in SKU, v20) ─────────────────────────────
    def owned_sensor_entitled(self, workspace_id: Optional[str]) -> bool:
        """True only when the workspace has the owned-sensor SKU enabled (off by default).
        Fail-closed: no workspace store, or an un-enabled workspace, reads False."""
        return bool(self.workspaces and self.workspaces.owned_sensor_enabled(workspace_id))

    def set_owned_sensor_entitlement(self, workspace_id: str, enabled: bool) -> dict:
        """Admin: turn the owned-sensor SKU on/off for a workspace."""
        if self.workspaces is None:
            raise RuntimeError("workspace store not configured")
        ws = self.workspaces.set_owned_sensor_enabled(workspace_id, enabled, now_epoch=self.clock())
        return {"workspace_id": workspace_id, "owned_sensor_enabled": bool(ws and ws.get("owned_sensor_enabled"))}

    def _ensure_owned_sensor(self, workspace_id: Optional[str]) -> None:
        if not self.owned_sensor_entitled(workspace_id):
            raise PermissionError(
                "the owned eBPF runtime-sensor SKU is not enabled for this workspace. "
                "A workspace admin must enable it (it is opt-in and off by default)")

    def enroll_sensor(self, account_id: str, *, workspace_id: Optional[str], enroll: dict) -> dict:
        """Enroll an owned sensor against an account (SKU-gated). Returns the sensor's
        durable identity; the raw enrollment token is hashed to a fingerprint and never
        stored. Idempotent on sensor_id."""
        self._ensure_owned_sensor(workspace_id)
        state = self._require_state()
        now = self.clock()
        sid = str(enroll.get("sensor_id") or ("sensor-" + secrets.token_hex(8)))
        fields = aws_sensor.enrollment_fields(enroll, workspace_id=workspace_id, epoch=now)
        state.upsert_owned_sensor(account_id, sid, fields, now)
        return {"sensor_id": sid, "account": account_id, "enrolled_epoch": now,
                "platform": fields["platform"], "status": fields["status"],
                "node_key": fields["node_key"], "token_fingerprint": fields["token_fingerprint"]}

    def ingest_owned_sensor(self, account_id: str, *, workspace_id: Optional[str],
                            sensors=None, detections=None) -> dict:
        """Owned-sensor telemetry push (SKU-gated): ``sensors`` (heartbeat/inventory →
        the owned_sensors fleet) and/or ``detections`` (runtime events → THREAT_ON →
        ranked incidents, via the SHARED CDR path, source 'owned-sensor'). PUSH-only,
        read-only on the scanned account."""
        self._ensure_owned_sensor(workspace_id)
        state = self._require_state()
        now = self.clock()
        upserted = 0
        with state._be.transaction():
            for s in (sensors or []):
                if not isinstance(s, dict) or not s.get("sensor_id"):
                    continue
                fields = aws_sensor.enrollment_fields(s, workspace_id=workspace_id, epoch=now)
                state.upsert_owned_sensor(account_id, str(s["sensor_id"]), fields, now)
                upserted += 1
        det = (self.ingest_detection(account_id, events=detections,
                                     source=aws_sensor.OWNED_SENSOR_SOURCE)
               if detections else {"accepted": 0, "normalized": 0, "mapped": 0, "incident_count": 0})
        return {"sensors_upserted": upserted,
                "detections": {k: det.get(k) for k in ("accepted", "normalized", "mapped", "incident_count")}}

    def list_sensors(self, account_id: str) -> dict:
        """Enrolled owned sensors for an account + a health roll-up (read-only; auditor).
        Not SKU-gated on read — an account that never enabled it simply shows an empty
        fleet, which is the honest state."""
        now = self.clock()
        rows = self.state.list_owned_sensors(account_id) if self.state is not None else []
        return {"sensors": aws_sensor.decorate(rows, now_epoch=now),
                "summary": aws_sensor.summarize(rows, now_epoch=now)}

    def org_sensors(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        now = self.clock()
        rows: List[dict] = []
        if self.state is not None:
            for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
                for r in self.state.list_owned_sensors(a["account_id"]):
                    rows.append({**r, "account": a["account_id"]})
        return {"sensors": aws_sensor.decorate(rows, now_epoch=now),
                "summary": aws_sensor.summarize(rows, now_epoch=now)}

    # ── Kubernetes audit activity pushed by a forwarder (P0.11 follow-up) ───────
    @property
    def k8s_audit(self):
        """The audit-activity store, on the registry's backend (one database)."""
        if getattr(self, "_k8s_audit", None) is None:
            from hub import cnapp_k8s_audit
            self._k8s_audit = cnapp_k8s_audit.K8sAuditStore(self.registry._be)
        return self._k8s_audit

    @staticmethod
    def _k8s_cluster_uid(scope_uid: str) -> str:
        from engine import cnapp_ref
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        if ref.provider != "kubernetes":
            raise ValueError("audit activity is for Kubernetes cluster scopes only")
        return ref.native_id

    def ingest_k8s_audit(self, scope_uid: str, *, events, start: int, end: int,
                         complete: bool) -> dict:
        """Reduce one pushed batch of audit.k8s.io/v1 events to activity facts and keep
        those, never the events (they can carry Secret data). ``complete`` is the
        forwarder's word that the batch holds every request in [start, end]."""
        from hub import cnapp_k8s_audit
        cluster = self._k8s_cluster_uid(scope_uid)
        activity = cnapp_k8s_audit.reduce_batch(cluster, events, start=start, end=end,
                                                complete=complete)
        out = self.k8s_audit.record(scope_uid, activity, complete=complete,
                                    received_at=self.clock())
        return {"scope_uid": scope_uid, "events": len(events), **out}

    def k8s_audit_activity(self, scope_uid: str):
        """The assembled AuditActivity a scan of this cluster reads (``unread`` when no
        forwarder has pushed anything, which leaves the checks exactly as before)."""
        return self.k8s_audit.activity(scope_uid, self._k8s_cluster_uid(scope_uid))

    def k8s_audit_coverage(self, scope_uid: str) -> dict:
        from engine import cnapp_ref
        if cnapp_ref.provider_of_scope(scope_uid) != "kubernetes":
            return {"scope_uid": scope_uid, "state": "not_applicable",
                    "reason": "an API-server audit feed applies to Kubernetes cluster scopes"}
        a = self.k8s_audit_activity(scope_uid)
        return {"scope_uid": scope_uid, "state": a.state, "start": a.start, "end": a.end,
                "reason": a.reason, "service_accounts_seen": len(a.service_accounts),
                "bindings_seen": len(a.bindings), "source": a.source}

    # ── Azure / Google Cloud audit logs pushed by a forwarder (AccuKnox parity P7.1) ─
    @property
    def audit_feed(self):
        """The declared-window ledger of the cloud audit feeds, on the registry's backend
        (the Kubernetes audit feed's table; hub/cnapp_audit_feed)."""
        if getattr(self, "_audit_feed", None) is None:
            from hub import cnapp_audit_feed
            self._audit_feed = cnapp_audit_feed.CloudAuditStore(self.registry._be)
        return self._audit_feed

    def _azure_root(self, scope_uid: str) -> Tuple[bool, Optional[str], str]:
        """(is the connection's root scope, the root scope uid, the tenant id lowercased).
        Tenant-level records (Entra; Activity Log records with no subscription) belong to
        the root scope alone, the one whose scan reads the directory."""
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        conn = None
        if self.scopes is not None:
            s = self.scopes.get_scope(scope_uid)
            if s:
                conn = self.scopes.get_connection(None, s["connection_id"])
        if conn:
            tenant = str((conn.get("trust_binding") or {}).get("tenant_id") or "").lower()
            root_uid = conn.get("root_scope_uid")
            return root_uid == scope_uid, root_uid, tenant or (
                ref.native_id.lower() if ref.kind == "tenant" else "")
        return ref.kind == "tenant", None, ref.native_id.lower() if ref.kind == "tenant" else ""

    def _azure_audit_scope(self, scope_uid: str, g):
        """What the Azure rule pack places a record against: the scope's subscriptions (its
        own for a subscription scope; those its last scan drew for a tenant or management
        group, None before a scan), whether it is the root, and the tenant."""
        from engine import azure_cdr_rules
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        root, _root_uid, tenant = self._azure_root(scope_uid)
        if ref.kind == "sub":
            subs, exact = frozenset({ref.native_id.lower()}), True
        else:
            prefix = "ow:azure:admin:azure.sub."
            found = {n["id"][len(prefix):].lower() for n in g.nodes("AdminCapability")
                     if n["id"].startswith(prefix)}
            subs, exact = (frozenset(found) if found else None), False
        return azure_cdr_rules.AzureScope(subscriptions=subs, root=root, tenant=tenant,
                                          exact=exact)

    def _gcp_audit_scope(self, scope_uid: str, g):
        """The GCP scope as the rule pack places an entry against it: its kind and native
        id, and the projects (ids and numbers) its last scan drew. An audit log names a
        project by its ID; a graph that predates the project id on its admin nodes can
        place nothing, so it is None ("rescan"), never a guess."""
        from engine import gcp_cdr_rules
        ref = cnapp_ref.parse_scope_uid(scope_uid)
        prefix = "ow:gcp:admin:gcp.project."
        numbers, ids, folders = set(), set(), set()
        for n in g.nodes("AdminCapability"):
            if n["id"].startswith(prefix):
                numbers.add(n["id"][len(prefix):].lower())
                props = n.get("props") or {}
                if props.get("project_id"):
                    ids.add(str(props["project_id"]).lower())
                folders.update(str(f).lower() for f in props.get("folders") or [])
        return gcp_cdr_rules.GcpScope(kind=ref.kind, native=ref.native_id.lower(),
                                      projects=frozenset(numbers | ids) if ids else None,
                                      folders=frozenset(folders))

    def _admins_without_mfa(self, scope_uid: str) -> Optional[frozenset]:
        """The administrators the scope's last scan found with no MFA method registered
        (AZ-ENT-09 FAIL rows, by user object id); None when AZ-ENT-09 was not evaluated,
        so the sign-in rule says it could not judge rather than calling nobody an admin."""
        p = self.results.get_latest(scope_uid) or {}
        rows = [r for r in p.get("results") or [] if r.get("check_id") == "AZ-ENT-09"]
        judged = [r for r in rows if not str(r.get("message") or "").startswith("NOT EVALUATED")
                  or r.get("status") == "WARN"]
        if not judged:
            return None
        return frozenset(str(r.get("resource") or "").lower() for r in rows
                         if r.get("status") == "FAIL" and r.get("resource"))

    def _audit_coverage_view(self, scope_uid: str, source: str) -> dict:
        from hub import cnapp_audit_feed
        segs, total = self.audit_feed.segments(scope_uid, source)
        a = cnapp_audit_feed.assess(source, segs)
        gaps = [{"start": s, "end": e} for s, e in a.pop("gaps")]
        partial = [{"start": s, "end": e} for s, e in a.pop("partial_windows")]
        return {**a, **capped(gaps, 50, "gaps"), **capped(partial, 50, "partial_windows"),
                "batches_total": total, "older_batches_not_assessed": total - len(segs)}

    def ingest_cloud_audit(self, scope_uid: str, *, source: str, events, start: int,
                           end: int, complete: bool) -> dict:
        """Run one pushed batch of Azure Activity Log / Entra / Cloud Audit Logs records
        through its cloud's rule pack, fold the detections onto the scope's graph with
        that cloud's engine, keep the verdict rows and the batch's window, and never the
        records. ``complete`` is the forwarder's word that the batch holds every record
        of [start, end]; the hub records it as complete only when it could also read and
        place every record (a malformed or unplaceable record may have been this scope's).
        Raises ValueError (-> 400) on a source of another cloud, a bad window, an oversized
        batch or a delivery that does not decode; RuntimeError (-> 503) with no state."""
        from engine import azure_cdr_rules, gcp_cdr_rules
        from engine import cnapp_cloud_audit as CA
        from hub import cnapp_audit_feed as F
        provider = self._scope_provider(scope_uid)
        F.check_source(provider, source)
        F.check_window(start, end, self.clock())
        if not isinstance(events, list):
            raise F.CloudAuditError("events must be a list of audit records")
        if len(events) > CA.MAX_EVENTS_PER_BATCH:
            raise F.CloudAuditError(f"a batch holds at most {CA.MAX_EVENTS_PER_BATCH} "
                                    f"records. Split it")
        state = self._require_state()
        g = aws_graph.SecurityGraph.from_dict(self.get_graph(scope_uid) or {})
        window = (int(start), int(end))
        if provider == "azure":
            scope = self._azure_audit_scope(scope_uid, g)
            if source == azure_cdr_rules.SOURCE_ENTRA and not scope.root:
                _root, root_uid, _t = self._azure_root(scope_uid)
                raise F.CloudAuditError(
                    f"Entra logs belong to the tenant: post them to the connection's root "
                    f"scope{' ' + root_uid if root_uid else ''}")
            admins = (self._admins_without_mfa(scope_uid)
                      if source == azure_cdr_rules.SOURCE_ENTRA else None)
            batch = azure_cdr_rules.run(source, events, scope=scope, window=window,
                                        known=azure_cdr.known(g), admins_without_mfa=admins)
        else:
            batch = gcp_cdr_rules.run(events, scope=self._gcp_audit_scope(scope_uid, g),
                                      window=window, known=gcp_cdr_rules.known(g))
        # A re-posted record keeps its detection id; a later copy must not LOWER what an
        # earlier one recorded (the rule P7.4 set for every pushed source).
        self._fold_stored(scope_uid, batch.detections)
        verdicts, incidents, _ = self._detection_verdicts(scope_uid, batch.detections)
        now = self.clock()
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(scope_uid, v, now)
        st = batch.stats
        unread = st.malformed + st.unverified + st.rule_errors
        recorded = bool(complete) and unread == 0
        self.audit_feed.record(scope_uid, source, start=window[0], end=window[1],
                               complete=recorded, received_at=now)
        stats = st.to_dict()
        homes = [{"home": h, "records": n} for h, n in sorted(stats.pop("foreign_homes").items())]
        return {"scope_uid": scope_uid, "source": source,
                "window": {"start": window[0], "end": window[1],
                           "complete_declared": bool(complete), "complete_recorded": recorded,
                           "why_not_complete": (None if recorded or not complete else
                                                f"{unread} record(s) could not be read or "
                                                f"placed against this scope")},
                **stats, **capped(homes, 20, "foreign_homes"),
                "detections": len(batch.detections),
                "mapped": sum(1 for v in verdicts.values() if v["mapping_status"] == "resolved"),
                "incident_count": len(incidents), **capped(incidents, 20, "incidents"),
                **self._reachability_summary(verdicts),
                "coverage": self._audit_coverage_view(scope_uid, source)}

    def cloud_audit_coverage(self, scope_uid: str) -> dict:
        """What the pushed audit feeds have established for a scope, source by source: a
        window no batch covered is a gap, never "no detections"."""
        from hub import cnapp_audit_feed as F
        provider = self._scope_provider(scope_uid)
        sources = F.SOURCES_BY_PROVIDER.get(provider)
        if not sources:
            return {"scope_uid": scope_uid, "provider": provider, "state": "not_applicable",
                    "reason": "cloud audit-log feeds apply to Azure and Google Cloud scopes"}
        feeds = []
        for source in sources:
            if source == "entra":
                root, root_uid, _t = self._azure_root(scope_uid)
                if not root:
                    feeds.append({"source": source, "state": "not_applicable",
                                  "reason": "Entra logs belong to the tenant. They are read "
                                            "on the connection's root scope"
                                            + (f" ({root_uid})" if root_uid else "")})
                    continue
            feeds.append(self._audit_coverage_view(scope_uid, source))
        return {"scope_uid": scope_uid, "provider": provider, "feeds": feeds}
    # ── firewall and proxy logs as detection sources (AccuKnox parity P7.4) ─────
    # A customer-side forwarder pushes FortiGate / PAN-OS / Squid lines; engine/cnapp_netlog
    # keeps the few with a security verdict and drops every line. The detections join the
    # scope's others in cdr_detections and are ranked by the same verdict path; the
    # windows the batches covered go to netlog_coverage (hub/cnapp_netlog_feed).
    @property
    def netlog_feed(self):
        """The feed-coverage ledger, on the registry's backend (one database)."""
        if getattr(self, "_netlog_feed", None) is None:
            from hub import cnapp_netlog_feed
            self._netlog_feed = cnapp_netlog_feed.NetlogFeedStore(self.registry._be)
        return self._netlog_feed

    def _netlog_provider(self, scope_uid: str) -> str:
        """A firewall's logs attach to the cloud scope whose network it protects: one whose
        scan indexes its workloads' addresses. Anything else is refused, never accepted
        into a scope where no address could ever map."""
        provider = self._scope_provider(scope_uid)
        if provider not in cnapp_netlog.PROVIDERS:
            raise ValueError(
                f"firewall and proxy logs attach to the cloud scope whose network the "
                f"device protects (an AWS account, an Azure subscription, a Google Cloud "
                f"project), but {scope_uid} is a {provider} scope")
        return provider

    def _address_index(self, scope_uid: str):
        """(the scope's address index or None, its graph) from its latest scan."""
        payload = self.results.get_latest(scope_uid) or {}
        return (cnapp_netlog.AddressIndex.from_block(payload.get("net_index")),
                payload.get("graph_full"))

    def _map_netlog(self, scope_uid: str, dets) -> Dict[str, int]:
        """Point firewall / proxy detections at their workload's node through THIS scope's
        index and graph, or leave them unmapped; returns why each unmapped one is."""
        if not dets:
            return {}
        index, graph_dict = self._address_index(scope_uid)
        g = aws_graph.SecurityGraph.from_dict(graph_dict or {})
        return cnapp_netlog.resolve_detections(dets, index, lambda nid: g.node(nid) is not None)

    def _remap_netlog(self, scope_uid: str, dets, rows: Dict[str, dict]) -> None:
        """A refresh. A firewall / proxy detection that resolved STAYS on the node it
        resolved to: addresses are reused, and the next scan giving its address to another
        workload must not move an old attack onto that one. An unmapped one is mapped again
        through the latest index while it is recent (``cnapp_netlog.REMAP_SECONDS``), so a
        hit posted before the first scan maps once the scan lands; an older one stays
        unmapped rather than landing on whoever holds the address now."""
        now = self.clock()
        fresh = []
        for d in dets:
            row = rows.get(d.id) or {}
            d.node_kind = None
            if row.get("mapping_status") == "resolved" and row.get("node_id"):
                d.resource_arn = row["node_id"]
            elif now - int(row.get("last_seen_epoch") or 0) <= cnapp_netlog.REMAP_SECONDS:
                fresh.append(d)
            else:
                d.resource_arn = None
        self._map_netlog(scope_uid, fresh)

    def _fold_stored(self, scope_uid: str, dets) -> None:
        """A detection id is one signature on one workload on one day, and the store keeps
        one row for it that each batch overwrites. A later batch of the same day must not
        LOWER what an earlier one recorded: a blocked retry, or one forged low-severity
        copy, would erase the record that the exploit got through. So the row keeps the
        worst severity seen and the "not blocked" mark once set."""
        be = self.state._be
        for d in dets:
            row = be.query_one("SELECT severity, band, title FROM cdr_detections "
                               "WHERE account=? AND detection_id=?", (scope_uid, d.id))
            if row is None:
                continue
            row = dict(row)
            if float(row.get("severity") or 0.0) > float(d.severity):
                d.severity, d.band = float(row["severity"]), row.get("band") or d.band
            mark = cnapp_netlog.NOT_BLOCKED
            if str(row.get("title") or "").endswith(mark) and not d.title.endswith(mark):
                d.title += mark

    def _ioc_matcher(self):
        """host -> the indicator it matches in the hub's threat-intel feed, or None; None
        when the feed holds no domain or network indicator (a Squid line is then skipped
        and the response says why)."""
        try:
            feed = self._threat_feed()
        except Exception:                            # noqa: BLE001 — an unreadable feed
            return None
        if not (feed.get("domains") or feed.get("cidrs")):
            return None
        seen: Dict[str, Optional[str]] = {}

        def match(host: str) -> Optional[str]:
            if host not in seen:
                seen[host] = (aws_threatintel.match_cidr(feed, host)
                              if cnapp_netlog.norm_ip(host) else
                              aws_threatintel.match_domain(feed, host))
            return seen[host]
        return match

    def ingest_netlog(self, scope_uid: str, *, fmt: str, feed: str, lines, start: int,
                      end: int, complete: bool) -> dict:
        """Reduce one pushed batch of firewall / proxy lines to detections, rank them with
        the scope's other detections, and record the window. The lines are never kept.
        Raises ValueError (a 400) for a scope no firewall log can attach to or a batch the
        adapter will not take; RuntimeError (a 503) with no detection store."""
        self._netlog_provider(scope_uid)
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", str(feed or "")):
            raise ValueError("feed must be 1-64 characters of [A-Za-z0-9._-]")
        now = self.clock()
        cnapp_netlog.check_batch(fmt, lines, start, end, now)
        state = self._require_state()
        index, _ = self._address_index(scope_uid)
        red = cnapp_netlog.reduce(fmt, lines, start=start, end=end, complete=complete,
                                  known=index.knows if index is not None else None,
                                  ioc=self._ioc_matcher() if fmt == "squid" else None,
                                  now=now)
        dets = cnapp_netlog.detections(red)
        unmapped = self._map_netlog(scope_uid, dets)
        self._fold_stored(scope_uid, dets)
        verdicts: Dict[str, dict] = {}
        incidents: List[dict] = []
        if dets:
            verdicts, incidents, _ = self._detection_verdicts(scope_uid, dets)
        with state._be.transaction():
            for v in verdicts.values():
                state.upsert_cdr_detection(scope_uid, v, now)
        self.netlog_feed.record(scope_uid, fmt, feed, start=start, end=end,
                                complete=red.complete, lines=red.lines,
                                unread=sum(red.unread.values()), detections=len(dets),
                                received_at=now)
        return {"scope_uid": scope_uid, "format": fmt, "feed": feed,
                "window": {"start": start, "end": end, "declared_complete": bool(complete),
                           "complete": red.complete, "why_partial": red.why_partial()},
                "accepted": red.lines, "read": red.read,
                "unread": dict(sorted(red.unread.items())),
                "not_security_relevant": dict(sorted(red.skipped.items())),
                "outside_window": red.outside_window, "undated": red.undated,
                "normalized": len(dets), "withheld": red.withheld,
                "mapped": sum(1 for v in verdicts.values()
                              if v["mapping_status"] == "resolved"),
                "unmapped": dict(sorted(unmapped.items())),
                "address_index": index is not None,
                "incident_count": len(incidents), **capped(incidents, 20, "incidents"),
                **self._reachability_summary(verdicts)}

    def netlog_coverage(self, scope_uid: str) -> dict:
        """How far the scope's firewall / proxy log feed reaches, and whether its latest
        scan carries the address index the detections map through."""
        provider = self._scope_provider(scope_uid)
        if provider not in cnapp_netlog.PROVIDERS:
            return {"scope_uid": scope_uid, "provider": provider, "state": "not_applicable",
                    "reason": "firewall and proxy logs attach to an AWS, Azure or Google "
                              "Cloud scope"}
        from hub import cnapp_netlog_feed
        feeds = self.netlog_feed.coverage(scope_uid, now=self.clock())
        state, reason = cnapp_netlog_feed.overall(feeds)
        block = (self.results.get_latest(scope_uid) or {}).get("net_index")
        if isinstance(block, dict):
            index = {"present": True, "addresses": block.get("addresses_total"),
                     "truncated": bool(block.get("addresses_truncated")),
                     "gaps": list(block.get("gaps") or [])}
        else:
            index = {"present": False,
                     "reason": "the scope's latest scan carries no address index (there is no scan "
                               "yet, or the scan was made before the index existed). Firewall detections stay "
                               "unmapped, and so never become incidents, until the next scan"}
        return {"scope_uid": scope_uid, "provider": provider, "state": state,
                "reason": reason, "formats": list(cnapp_netlog.FORMATS), "feeds": feeds,
                "address_index": index}
