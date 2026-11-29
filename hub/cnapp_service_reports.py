#!/usr/bin/env python3
"""cnapp_service_reports.py: what the hub service hands out as a document.

Mixed into ``cnapp_service.PlatformService``. What lives here:

  * **scheduled report delivery**: the schedules, their scope check, one delivery,
    ``send_report_now`` and the scheduler tick ``run_report_schedules``;
  * **the signed evidence bundle** the console exports;
  * **formatted reports** (DOCX / PDF): ``report_inputs`` gathers what the JSON routes
    already serve and ``build_report`` renders it. A read that was cut says so.
"""
from __future__ import annotations

import time
from typing import Callable, Dict, Iterable, List, Optional

from hub import cnapp_connectors as cc
from hub.cnapp_service_shared import DEFAULT_WORKSPACE


class ReportsService:
    """The scheduled-report, evidence-bundle and formatted-report methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``clock``, ``registry``,
    ``results``, ``secret_reader``, ``state``, ``workspaces``.

    And these methods or properties defined elsewhere on it: ``_aspm_view``,
    ``_get_crosswalk``, ``_require_connectors``, ``_scanned_estate``, ``_scoped_ws``,
    ``_workflow_ws``, ``_ws_accounts``, ``account_in_scope``, ``get_account_compliance``,
    ``get_account_summary``, ``get_finding_catalog``, ``image_assurance``,
    ``list_compliance_frameworks``, ``list_license_findings``, ``list_sbom_subjects``,
    ``list_vex_statements``, ``list_vulns``, ``org_ai_posture``, ``org_ai_runtime``,
    ``org_compliance``, ``org_compliance_frameworks``, ``org_coverage``, ``org_findings``,
    ``org_image_assurance``, ``org_overview``, ``org_running_vulnerable_images``,
    ``org_sbom_estate``, ``org_trends``, ``sbom_estate``, ``scorecards``, ``smtp_send``.
    """

    # ── scheduled report delivery (AccuKnox parity P0.6) ────────────────────────
    @property
    def report_schedules(self):
        """The schedule store, on the connector store's backend (one database)."""
        store = self._require_connectors()
        if getattr(self, "_report_schedules", None) is None:
            from hub import cnapp_report_schedule
            self._report_schedules = cnapp_report_schedule.ReportScheduleStore(store._be)
        return self._report_schedules

    def _schedule_in_scope(self, schedule_id: str, workspace_id: Optional[str]):
        """The schedule, or None when it does not exist or belongs to another workspace
        (the API's 404 either way: existence is not disclosed across tenants)."""
        s = self.report_schedules.get(schedule_id)
        if s is None:
            return None
        ws = self._scoped_ws(workspace_id)
        if ws is not None and s.workspace_id != ws:
            return None
        return s

    def create_report_schedule(self, *, name: str, template: str, fmt: str, cadence: str,
                               connector_id: str, account_id: Optional[str] = None,
                               created_by: str = "", workspace_id: Optional[str] = None,
                               is_superadmin: bool = False) -> dict:
        """Validate everything before writing: the template and format, the cadence, a
        connector in the caller's workspace that can CARRY a file, and an account the caller
        may see. Anything else is a 400 rather than a schedule that fails every window."""
        from engine import cnapp_report
        from hub import cnapp_report_schedule as rs
        import secrets as _secrets
        try:
            cnapp_report.check(template, fmt)
        except Exception as e:                        # noqa: BLE001 - ReportError -> 400
            raise ValueError(str(e))
        if account_id and template in cnapp_report.ORG_ONLY:
            raise ValueError("the %s report is organization-wide: schedule it without an "
                             "account" % template)
        if cadence not in rs.CADENCES:
            raise ValueError("cadence must be one of %s" % ", ".join(rs.CADENCES))
        if not (name or "").strip() or len(name) > 120:
            raise ValueError("name is required (at most 120 characters)")
        visible = {c.connector_id: c for c in self._require_connectors().list_connectors(
            workspace_id=self._scoped_ws(workspace_id))}
        conn = visible.get(connector_id)
        if conn is None:
            raise ValueError("connector not found")
        if conn.type not in cc.REPORT_CARRIERS:
            raise ValueError("a %s connector cannot carry a report file. Use an email "
                             "connector" % conn.type)
        if account_id is not None and not self.account_in_scope(
                account_id, workspace_id=workspace_id, is_superadmin=is_superadmin):
            raise ValueError("account not found")
        # The schedule, its connector and its account are ONE workspace's. A platform
        # administrator with no workspace selected sees every connector and every account,
        # and could file a standing delivery of one tenant's report through another
        # tenant's mailbox under ws-default, visible to neither (adversarial review
        # 2026-11-22).
        if self.workspaces is not None:
            sched_ws = workspace_id or DEFAULT_WORKSPACE
            conn_ws = self.workspaces.workspace_of_connector(connector_id) or DEFAULT_WORKSPACE
            if conn_ws != sched_ws:
                raise ValueError("select the connector's workspace before scheduling a "
                                 "report through it")
            if account_id is not None and self._workflow_ws(account_id) != sched_ws:
                raise ValueError("the account and the connector belong to different "
                                 "workspaces")
        now = self.clock()
        sched = rs.ReportSchedule(
            schedule_id="rsch-" + _secrets.token_hex(6),
            workspace_id=workspace_id or DEFAULT_WORKSPACE, name=name.strip(),
            template=template, fmt=fmt, account_id=account_id, connector_id=connector_id,
            cadence=cadence, enabled=True, created_by=created_by, created_at=now,
            updated_at=now)
        return self.report_schedules.create(sched).view()

    def list_report_schedules(self, *, workspace_id: Optional[str] = None) -> List[dict]:
        return [s.view() for s in self.report_schedules.list(
            workspace_id=self._scoped_ws(workspace_id))]

    def delete_report_schedule(self, schedule_id: str, *,
                               workspace_id: Optional[str] = None) -> bool:
        if self._schedule_in_scope(schedule_id, workspace_id) is None:
            return False
        self.report_schedules.delete(schedule_id)
        return True

    def set_report_schedule_enabled(self, schedule_id: str, enabled: bool, *,
                                    workspace_id: Optional[str] = None) -> Optional[dict]:
        if self._schedule_in_scope(schedule_id, workspace_id) is None:
            return None
        self.report_schedules.set_enabled(schedule_id, enabled, self.clock())
        return self.report_schedules.get(schedule_id).view()

    def _deliver_schedule(self, sched, *, event_id: str) -> dict:
        """Render and send one schedule's report; return the outcome (not yet recorded).
        A disabled connector is a skip, not a failure: nothing went wrong, the operator
        turned delivery off. It carries ``retry`` so the caller gives the window back and
        enabling the connector later in the same window still sends that window's report."""
        why = self.workspace_block(sched.workspace_id)
        if why:
            # Nothing leaves a suspended or archived workspace (A-3). A skip that gives
            # the window back, so restoring the workspace inside it still sends.
            return {"status": "skipped", "retry": True, "detail": f"not delivered: {why}"}
        conn = self._require_connectors().get_connector(sched.connector_id)
        if conn is None:
            return {"status": "failed", "detail": "the connector no longer exists"}
        if not conn.enabled:
            return {"status": "skipped", "retry": True,
                    "detail": "the connector is disabled, so nothing was sent; enable it to "
                              "resume delivery"}
        report = self.build_report(sched.template, sched.fmt, account_id=sched.account_id,
                                   workspace_id=sched.workspace_id)
        if report is None:
            return {"status": "skipped",
                    "detail": "the account has no stored scan, so nothing was sent instead "
                              "of an empty report"}
        res = cc.deliver_report(
            conn, report, secret_reader=self.secret_reader, smtp_send=self.smtp_send,
            now_epoch=self.clock(), event_id=event_id,
            scope_label=self._report_scope_label(sched.account_id, sched.workspace_id),
            template=sched.template)
        return ({"status": "sent", "detail": "%s · %s" % (report["filename"], res.detail)}
                if res.ok else {"status": "failed", "detail": res.error or res.detail})

    def send_report_now(self, schedule_id: str, *,
                        workspace_id: Optional[str] = None) -> Optional[dict]:
        """Deliver a schedule's report immediately, outside its window (the window is left
        alone, so the scheduled send still happens)."""
        sched = self._schedule_in_scope(schedule_id, workspace_id)
        if sched is None:
            return None
        now = self.clock()
        out = self._deliver_schedule(sched, event_id="ow_rpt_%s_now%d" % (sched.schedule_id, now))
        out.pop("retry", None)
        self.report_schedules.record(sched.schedule_id, status=out["status"],
                                     detail=out["detail"], now_epoch=now)
        return {"schedule_id": schedule_id, **out}

    def run_report_schedules(self) -> dict:
        """The worker's hourly pass: claim each enabled schedule's current window, deliver,
        record. A failed delivery gives the window back so the next pass retries it."""
        from hub import cnapp_report_schedule as rs
        now = self.clock()
        results = []
        for sched in self.report_schedules.list():
            if not sched.enabled:
                continue
            window = rs.window_id(sched.cadence, now)
            previous = sched.last_window
            if not self.report_schedules.claim(sched, window, now):
                continue
            try:
                out = self._deliver_schedule(
                    sched, event_id="ow_rpt_%s_%s" % (sched.schedule_id, window))
            except Exception as e:                    # noqa: BLE001 - recorded, retried
                out = {"status": "failed", "detail": "%s: %s" % (type(e).__name__, e)}
            if out.pop("retry", False) or out["status"] == "failed":
                self.report_schedules.record(sched.schedule_id, status=out["status"],
                                             detail=out["detail"], now_epoch=now,
                                             release_window_to=previous)
            else:
                self.report_schedules.record(sched.schedule_id, status=out["status"],
                                             detail=out["detail"], now_epoch=now)
            results.append({"schedule_id": sched.schedule_id, **out})
        return rs.summary(results)

    # ── signed evidence bundle (console export) ─────────────────────────────────
    def build_evidence_bundle(self, account_id: str, *, generated_at: str,
                              seed: Optional[bytes] = None) -> Optional[dict]:
        """Assemble -- and, if a key is configured, sign -- an evidence bundle for one
        account's latest scan. None when the account has no scan.

        SIGNING HAPPENS HERE, NOT IN THE BROWSER. The Reports screen builds every other
        export client-side from data it already holds, which is fine for a JSON dump and
        catastrophic for a signature: it would put the private key in a web page. The
        console asks for a bundle; the key never leaves this process.

        A NOTE ON WHAT THIS BUNDLE CANNOT CARRY. The scanner's coverage manifest -- which
        checks were skipped, which regions went unread, which reads were denied -- is
        produced at scan time and is not persisted in the stored payload. So a
        console-built bundle records that the manifest is ABSENT rather than emitting an
        empty one, because an empty coverage section reads as "nothing was missed". The
        complete artifact is the scanner's own `ai_compliance_evidence.json`; this is the
        same pack assembled from what the hub kept.
        """
        from engine import aws_evidence
        from engine import aws_evidence_bundle

        payload = self.results.get_latest(account_id)
        if not payload:
            return None
        xw, frameworks, digest = self._get_crosswalk()
        meta = list(frameworks.values()) if isinstance(frameworks, dict) else frameworks
        try:
            from engine import aws_live_scanner
            compliance_map = aws_live_scanner.COMPLIANCE_MAP
        except Exception:                       # pragma: no cover - import guard
            compliance_map = {}

        pack = aws_evidence.build_pack(
            xw, compliance_map, payload.get("results") or payload.get("finding_catalog"),
            coverage=payload.get("coverage"), framework_meta=meta)
        pack["account"] = account_id
        pack["crosswalk_digest"] = digest

        return aws_evidence_bundle.build_bundle(
            pack,
            coverage=payload.get("coverage"),
            scope={"account": account_id,
                   "scan_id": payload.get("scan_id"),
                   "crosswalk_digest": digest},
            producer={"tool": "MonitorCloud console",
                      "source": "stored scan payload",
                      "bundle_version": aws_evidence_bundle.BUNDLE_VERSION},
            generated_at=generated_at,
            seed=seed,
        )

    # ── formatted reports (P0.6): DOCX / PDF over what the JSON routes serve ───────
    #: The row limit for the store reads a report makes. A read that reaches it is named
    #: in the report as a lower bound (``truncated_reads``), never passed off as a total.
    REPORT_READ_LIMIT = 100_000

    _NO_STATE = ("this hub has no state store configured, so it keeps no ingested CVEs, "
                 "SBOMs, licence verdicts, VEX statements or SAST results")

    def _report_scope_label(self, account_id: Optional[str],
                            workspace_id: Optional[str], visible=None) -> str:
        if account_id is None:
            label = ("Organisation: workspace %s" % workspace_id if workspace_id
                     else "Organisation: every workspace")
            if visible is not None:
                # The cover states the subset: an org report over a member's visibility
                # groups must never read as the whole workspace (P0.4).
                names = [g["name"] for g in visible.describe()["groups"]]
                label += ", restricted to visibility group%s %s" % (
                    "" if len(names) == 1 else "s", ", ".join(names) or "(none)")
            return label
        aws = len(account_id) == 12 and account_id.isdigit()
        alias = ((self.registry.get_account(account_id) or {}).get("alias")
                 if aws else None)
        return "%s %s%s" % ("AWS account" if aws else "Scope", account_id,
                            (" (%s)" % alias) if alias else "")

    def _report_reads(self, inputs: dict, key: str, accounts: List[str],
                      read: Callable[[str], Iterable[dict]]) -> List[dict]:
        """``read(account)`` for every account, each row tagged with its account at org
        scope. An account whose read reached REPORT_READ_LIMIT is recorded in
        ``truncated_reads``, so the report states its figures as lower bounds."""
        out: List[dict] = []
        for acct in accounts:
            rows = list(read(acct) or [])
            if len(rows) >= self.REPORT_READ_LIMIT:
                inputs.setdefault("truncated_reads", {}).setdefault(key, []).append(acct)
            if inputs["scope"] == "org":
                rows = [dict(r, account=r.get("account") or acct) for r in rows]
            out.extend(rows)
        return out

    def report_inputs(self, template: str, *, account_id: Optional[str] = None,
                      workspace_id: Optional[str] = None, visible=None) -> Optional[dict]:
        """Everything ``cnapp_report.build_document`` needs for one report, gathered from
        the same service methods the JSON routes serve. ``account_id=None`` is the
        organisation report over ``workspace_id``'s active accounts, narrowed to
        ``visible`` for a member restricted to visibility groups (P0.4); such a report
        carries a ``visibility`` input naming the groups, so it says it is a subset.

        None for an account with no stored scan (the route's 404, like its siblings).
        An input the hub cannot supply is named in ``unavailable`` with its reason rather
        than passed as an empty list, because an empty list reads as a clean result."""
        from engine import aws_live_scanner as als
        from engine import cnapp_report
        if template not in cnapp_report.TEMPLATES:
            raise cnapp_report.ReportError("unknown report template %r" % (template,))
        if account_id is not None and template in cnapp_report.ORG_ONLY:
            raise cnapp_report.ReportError(
                "the %s report is organization-wide: request it without an account"
                % template)
        org = account_id is None
        if org:
            active = [a["account_id"] for a in self._ws_accounts(
                workspace_id, visible, onboarding_status="active")]
            scanned = [a for a in active if self.results.get_latest(a)]
        else:
            if not self.results.get_latest(account_id):
                return None
            active = scanned = [account_id]
        unavailable: Dict[str, str] = {}
        # `scanned` and `accounts_without_scan` travel with every report, so an org report
        # names the accounts it does not describe instead of reading as their clean bill.
        inputs: dict = {"scope": "org" if org else "account", "unavailable": unavailable,
                        "read_limit": self.REPORT_READ_LIMIT, "scanned": list(scanned),
                        "accounts_without_scan": [a for a in active if a not in scanned]}
        if org and visible is not None:
            inputs["visibility"] = visible.describe()
        limit = self.REPORT_READ_LIMIT

        if template == "posture":
            if org:
                ov = self.org_overview(workspace_id=workspace_id, visible=visible)
                inputs["overview"] = ov
                inputs["accounts"] = [{"account": a, "summary": self.get_account_summary(a)}
                                      for a in scanned]
                if ov.get("org_posture_score") is not None:
                    inputs["org_grade"] = als.score_to_grade(ov["org_posture_score"])
                inputs["catalog"] = self.org_findings(workspace_id=workspace_id, visible=visible)
                # The /scorecards route answers 501 for the same ValueError; a report
                # states the reason in the section instead of failing the whole document.
                try:
                    inputs["scorecards"] = self.scorecards(workspace_id=workspace_id, visible=visible)
                except (ValueError, RuntimeError) as e:
                    unavailable["scorecards"] = str(e)
            else:
                inputs["summary"] = self.get_account_summary(account_id)
                inputs["catalog"] = self.get_finding_catalog(account_id)

        elif template == "vulnerability-summary":
            inputs["catalog"] = (self.org_findings(workspace_id=workspace_id, visible=visible)
                                 if org
                                 else self.get_finding_catalog(account_id))
            if self.state is None:
                unavailable["vulns"] = self._NO_STATE
            else:
                inputs["vulns"] = self._report_reads(
                    inputs, "vulns", scanned, lambda a: self.list_vulns(a, limit=limit))

        elif template == "compliance-mapping":
            inputs["compliance"] = (self.org_compliance(workspace_id=workspace_id, visible=visible)
                                    if org
                                    else self.get_account_compliance(account_id))
            inputs["frameworks"] = self.list_compliance_frameworks().get("frameworks") or []

        elif template == "pipeline-security":
            inputs["image_assurance"] = (self.org_image_assurance(workspace_id=workspace_id,
                                                               visible=visible)
                                         if org else self.image_assurance(account_id))
            if self.state is None:
                for k in ("ingest_docs", "sast", "sbom_estate", "sbom_subjects",
                          "license_findings", "vex"):
                    unavailable[k] = self._NO_STATE
            else:
                inputs["sbom_estate"] = (self.org_sbom_estate(workspace_id=workspace_id,
                                                           visible=visible)
                                         if org else self.sbom_estate(account_id))
                inputs["ingest_docs"] = self._report_reads(
                    inputs, "ingest_docs", scanned,
                    lambda a: self.state.list_ingest_docs(a, limit))
                inputs["sast"] = self._report_reads(
                    inputs, "sast", scanned,
                    lambda a: self.state.list_sast_findings(a, limit=limit))
                inputs["sbom_subjects"] = self._report_reads(
                    inputs, "sbom_subjects", scanned, self.list_sbom_subjects)
                inputs["license_findings"] = self._report_reads(
                    inputs, "license_findings", scanned, self.list_license_findings)
                inputs["vex"] = self._report_reads(inputs, "vex", scanned,
                                                   self.list_vex_statements)

        elif template == "dashboard-summary":
            # The organization dashboard, every cloud: org scope only. Its "scanned" is
            # every scanned scope of every cloud, so an estate with no AWS account is not
            # reported as having nothing scanned.
            inputs["scanned"] = [uid for uid, _, _ in self._scanned_estate(workspace_id,
                                                                           visible)]
            inputs["coverage"] = self.org_coverage(workspace_id=workspace_id, visible=visible)
            inputs["compliance_frameworks"] = self.org_compliance_frameworks(
                workspace_id=workspace_id, visible=visible)
            inputs["trends"] = self.org_trends(workspace_id=workspace_id, visible=visible,
                                               days=7)
            inputs["ai_posture"] = self.org_ai_posture(workspace_id=workspace_id,
                                                       visible=visible)
            inputs["ai_runtime"] = self.org_ai_runtime(days=30, workspace_id=workspace_id,
                                                       visible=visible)
            if visible is not None:
                unavailable["running_images"] = ("registries are workspace-wide, and this "
                                                 "report is limited to visibility groups")
            else:
                inputs["running_images"] = self.org_running_vulnerable_images(
                    workspace_id=workspace_id)

        elif template == "aspm":
            # P1.8 / P1.10: over the SAME accounts every other section of an org report
            # describes (the scanned ones, inside the caller's visibility), so the code ->
            # runtime join never reaches an account the report says it does not cover.
            if self.state is None:
                unavailable["aspm"] = self._NO_STATE
            else:
                inputs["aspm"] = self._aspm_view(list(scanned),
                                                 scope="org" if org else "account")
        return inputs

    def build_report(self, template: str, fmt: str, *, account_id: Optional[str] = None,
                     workspace_id: Optional[str] = None, visible=None,
                     generated_at: Optional[str] = None) -> Optional[dict]:
        """A rendered report: ``{content, media_type, filename, generated_at}``, or None
        when the account has no stored scan. Raises ``cnapp_report.ReportError`` for an
        unknown template or format, before anything is read.

        ``generated_at`` defaults to the service clock; a scheduler that wants a
        reproducible artefact passes its own and gets identical bytes. The rendering
        itself is ``cnapp_report.render_report``, which a scheduler may also call
        directly with ``report_inputs``' result."""
        from engine import cnapp_report
        cnapp_report.check(template, fmt)
        inputs = self.report_inputs(template, account_id=account_id, workspace_id=workspace_id,
                                    visible=visible)
        if inputs is None:
            return None
        when = generated_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock()))
        content = cnapp_report.render_report(
            template, fmt, inputs,
            scope_label=self._report_scope_label(account_id, workspace_id, visible),
            generated_at=when)
        return {"content": content, "media_type": cnapp_report.FORMATS[fmt],
                "generated_at": when,
                "filename": cnapp_report.filename(template, fmt,
                                                  scope_slug=account_id or "org",
                                                  generated_at=when)}
