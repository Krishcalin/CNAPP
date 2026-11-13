#!/usr/bin/env python3
"""cnapp_aspm_service.py — the hub side of ASPM (AccuKnox parity P1.8 / P1.10).

Mixed into ``cnapp_service.PlatformService``. Three things live here:

  * **the code-provenance ledger**, written inside ``ingest_document``'s transaction:
    each SAST / IaC / secrets run is a ``code_scans`` row (repository, commit, engine,
    complete or not) and each finding it reported a ``code_sightings`` row;
  * **attestation ingest** (``POST /accounts/{id}/attestations``): the document is
    verified against the operator's trust root (``CNAPP_ATTESTATION_TRUST``, keys only,
    never fetched) and reduced to its facts by ``engine/cnapp_attest``;
  * **the ASPM view** (``GET /accounts/{id}/aspm``, ``GET /org/aspm`` and the ``aspm``
    report template): ``engine/cnapp_aspm.assemble`` over the stored facts and each
    account's LATEST scan graph, with every list capped and the cap declared.

Nothing here is persisted from the join. Tiers are recomputed on every read, so a
workload that has gone stops counting as soon as a scan says so, and an attestation
whose key was removed from the trust root stops counting as verified on the next read.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from engine import aws_ingest, cnapp_aspm, cnapp_attest


class AspmService:
    """The ASPM methods of PlatformService. Expects ``state``, ``results``, ``registry``,
    ``clock`` and ``_ws_accounts`` from the class it is mixed into."""

    #: Findings an ASPM view lists, ranked; the rest are counted and declared.
    ASPM_FINDINGS_CAP = 500
    #: Workloads listed per finding; declared the same way.
    ASPM_WORKLOADS_CAP = 20
    #: Attestations read per account, newest first, by the list route and by the join.
    #: An ingest token can post them without end, and each is up to 32 sources x 1000
    #: subjects of build facts on every read. What was not read is counted and declared,
    #: and a finding the join could not place then says the cap may be why.
    ATTESTATIONS_CAP = 5000
    #: The freshness bounds (days). A runtime view older than the first does not make a
    #: finding "running"; a repository no complete scan reached within the second has
    #: verified no remediation.
    aspm_runtime_max_age_days = cnapp_aspm.RUNTIME_MAX_AGE_DAYS
    aspm_stream_max_age_days = cnapp_aspm.STREAM_MAX_AGE_DAYS

    @property
    def attestation_trust(self) -> cnapp_attest.TrustRoot:
        t = getattr(self, "_attestation_trust", None)
        return t if isinstance(t, cnapp_attest.TrustRoot) else cnapp_attest.TrustRoot(())

    # ── the ledger, written by ingest_document ───────────────────────────────
    @staticmethod
    def _record_code_provenance(state, account_id: str, parsed, doc_id: str,
                                node_id: str, now: int) -> List[dict]:
        """Inside the ingest transaction: one code_scans row per SAST-lane run that names
        a repository, one code_sightings row per finding it reported. A run with no
        repository is not a scan of anything this ledger can place, and is skipped (the
        finding is then "provenance unknown", and its remediation cannot be verified)."""
        recorded = []
        for run in parsed.code_runs:
            if not run.get("repo"):
                continue
            state.record_code_scan({
                "account": account_id, "doc_id": doc_id, "tool": run["tool"],
                "repo": run["repo"], "commit": run.get("commit") or "",
                "ref": run.get("ref") or "", "complete": bool(run.get("complete")),
                "finding_count": int(run.get("results") or 0), "epoch": now})
            recorded.append({"tool": run["tool"], "repo": run["repo"],
                             "commit": run.get("commit") or "", "ref": run.get("ref") or "",
                             "complete": bool(run.get("complete"))})
        for sf in parsed.sast:
            if not sf.repo:
                continue
            state.upsert_code_sighting({
                "account": account_id, "node_id": node_id,
                "weakness_id": aws_ingest.sast_weakness_id(sf), "repo": sf.repo,
                "commit": sf.commit or "", "ref": sf.ref or "", "epoch": now})
        return recorded

    # ── attestations ─────────────────────────────────────────────────────────
    def ingest_attestation(self, account_id: str, *, doc) -> dict:
        """Verify and record one attestation. Raises ``cnapp_attest.AttestationError`` (a
        ValueError, the API's 400) for anything that is not SLSA provenance, and
        RuntimeError (503) without a state store."""
        state = self._require_state()
        trust = self.attestation_trust
        att = cnapp_attest.parse(doc, trust)
        row = state.upsert_attestation(account_id, att.to_row(), int(self.clock()))
        out = self._public_attestation(cnapp_attest.evaluate(row, trust))
        # what THIS upload proved, beside the stored verdict (which may rest on an earlier one)
        out["this_upload"] = {"verified": att.verified,
                              "reason": att.unverified_reason or "",
                              "signatures": att.signatures}
        return out

    @staticmethod
    def _public_attestation(ev: dict) -> dict:
        keep = ("attestation_id", "envelope", "statement_type", "predicate_type",
                "slsa_version", "builder_id", "build_type", "subjects", "sources",
                "signatures", "status", "reason", "verified_by", "verified_key", "notes",
                "first_epoch", "last_epoch", "account")
        return {k: ev.get(k) for k in keep if k in ev}

    def list_attestations(self, account_id: str) -> dict:
        """The account's newest attestations, judged against today's trust root:
        ``{attestations, attestations_total, attestations_truncated}``. The total is the
        stored count, so a capped list never reads as the whole."""
        state = self._require_state()
        trust = self.attestation_trust
        cap = int(self.ATTESTATIONS_CAP)
        rows = [self._public_attestation(dict(cnapp_attest.evaluate(r, trust),
                                              account=account_id))
                for r in state.list_attestations(account_id, limit=cap)]
        total = max(len(rows), state.count_attestations(account_id))
        return {"attestations": rows, "attestations_total": total,
                "attestations_truncated": total > len(rows)}

    # ── the view ─────────────────────────────────────────────────────────────
    def aspm(self, account_id: str) -> dict:
        """One account's ASPM view: its code findings, its attestations and its own latest
        scan graph. RuntimeError without a state store (503)."""
        self._require_state()
        return self._aspm_view([account_id], scope="account")

    def org_aspm(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """The organisation view over the workspace's ACTIVE accounts, narrowed to what
        ``visible`` grants (P0.4). An attestation posted to one account joins an image
        running in another only inside this set: the join never crosses the caller's
        visibility, and never a workspace."""
        self._require_state()
        accounts = [a["account_id"] for a in self._ws_accounts(
            workspace_id, visible, onboarding_status="active")]
        out = self._aspm_view(accounts, scope="org")
        if visible is not None:
            out["visibility"] = visible.describe()
        return out

    def _aspm_view(self, accounts: List[str], *, scope: str) -> dict:
        from hub.cnapp_service import capped
        state = self.state
        trust = self.attestation_trust
        now = int(self.clock())
        rows: List[dict] = []
        sightings: List[dict] = []
        scans: List[dict] = []
        atts: List[dict] = []
        views: List[cnapp_aspm.RuntimeView] = []
        cap = int(self.ATTESTATIONS_CAP)
        stored = 0
        for a in accounts:
            rows.extend(dict(r, account=r.get("account") or a)
                        for r in state.account_sast_rows(a))
            sightings.extend(state.list_code_sightings(a))
            scans.extend(state.list_code_scans(a))
            mine = state.list_attestations(a, limit=cap)
            stored += max(len(mine), state.count_attestations(a))
            atts.extend(dict(cnapp_attest.evaluate(r, trust), account=a) for r in mine)
            p = self.results.get_latest(a) or {}
            acct = (self.registry.get_account(a) or {}) if self.registry else {}
            views.append(cnapp_aspm.runtime_view(
                a, p.get("graph_full"), attack_paths=p.get("attack_paths"),
                observed_epoch=acct.get("last_scan_at"), now=now,
                max_age_days=self.aspm_runtime_max_age_days))
        out = cnapp_aspm.assemble(rows, sightings, scans, atts, views, now=now,
                                  stream_max_age_days=self.aspm_stream_max_age_days,
                                  runtime_max_age_days=self.aspm_runtime_max_age_days,
                                  unread_attestations=max(0, stored - len(atts)))
        findings = out.pop("findings")
        # ``total`` and the verified / unverified split describe the attestations READ.
        # ``stored`` is every one on record, and ``truncated`` says the two differ.
        at = out["attestations"]
        at["cap_per_account"] = cap
        if at["truncated"]:
            # The engine already refused "not running" for every finding an unread
            # attestation could place (cnapp_aspm.provenance); this says so once, in words.
            at["statement"] = ("Only the newest %d of %d attestations were read (cap %d per "
                               "account). No finding is shown as built and not running while "
                               "that holds: an unread attestation may name the image that "
                               "runs." % (len(atts), stored, cap))
        for f in findings:
            f.update(capped(f.pop("workloads"), self.ASPM_WORKLOADS_CAP, "workloads"))
        out.update(capped(findings, self.ASPM_FINDINGS_CAP, "findings"))
        out.update(capped(out.pop("fixed_but_running"), self.ASPM_FINDINGS_CAP,
                          "fixed_but_running"))
        out.update(scope=scope, accounts=list(accounts),
                   accounts_without_scan=[v.account for v in views if not v.has_graph],
                   trust=trust.describe(),
                   ordering=("open findings first; then by provenance tier (running on an "
                             "attack path, running, unknown, built but not seen running), "
                             "severity and priority score"))
        return out
