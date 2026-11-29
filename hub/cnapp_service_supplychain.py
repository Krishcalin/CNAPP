#!/usr/bin/env python3
"""cnapp_service_supplychain.py: the supply-chain side of the hub service.

Mixed into ``cnapp_service.PlatformService``. What lives here:

  * **the image-assurance CI gate** and the image assurance views;
  * **SBOMs**: snapshot persistence with license verdicts, subjects / snapshots /
    components / diff, one SBOM document and its CycloneDX form, estate SBOM coverage;
  * **registries**: the agentless ECR views, the non-AWS registry connectors, running
    images with known vulnerabilities, and the registries managed in the console;
  * **standalone VEX** (OpenVEX / CSAF), and the readers that sit under the same header
    in the original file: the threat feed and its status / refresh, the ingested
    vulnerability lists (``list_vulns``, ``get_vuln``, ``org_vulns``), the ingest
    documents and ``refresh_vuln_reachability``.

The signature-DB refresh and the one-CVE view stay in ``cnapp_service``.
"""
from __future__ import annotations

import secrets
from typing import Dict, List, Optional

from engine import (
    aws_guardrail, aws_image_assurance, aws_ingest, aws_license, aws_reachability,
    aws_sbom_coverage, aws_sbom_diff, aws_threatintel, aws_vex)
from hub import aws_registry_connectors, cnapp_connectors as cc
from hub.cnapp_service_shared import DEFAULT_WORKSPACE, capped


class SupplyChainService:
    """The image-assurance, SBOM, registry and VEX methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``_registry_scan_cache``,
    ``_threat_intel_data``, ``_threat_intel_pubkey``, ``_threatintel_refresher``, ``clock``,
    ``registry``, ``registry_connector_rejections``, ``registry_connectors``, ``results``,
    ``scopes``, ``secret_reader``, ``secret_writer``, ``state``, ``workspaces``.

    And these methods or properties defined elsewhere on it: ``_osv_feed``,
    ``_recompute_account_verdicts``, ``_require_state``, ``_scoped_ws``,
    ``_summed_scope_payloads``, ``_vuln_bundle``, ``_ws_accounts``, ``get_graph``,
    ``ingest_document``, ``k8s_runner_facts``.
    """

    # ── image-assurance CI gate (P1 #5) ─────────────────────────────────────────
    @property
    def image_policy(self) -> dict:
        """The image-assurance gate policy. Defaults to the shipped strict-but-
        shift-left default; an operator may override via ``service._image_policy``
        (settings.yaml). Evaluated on read, like the license policy."""
        return aws_image_assurance.normalize_policy(getattr(self, "_image_policy", None))

    def _license_denies(self, account_id: str) -> List[dict]:
        return [lf for lf in self.list_license_findings(account_id)
                if lf.get("verdict") == "deny"]

    @staticmethod
    def _break_glass_from(bg: Optional[dict]) -> Optional["aws_guardrail.BreakGlass"]:
        """Build a BreakGlass from a request body, all-or-nothing. A malformed or
        partial override raises ValueError (→ 400) rather than silently not applying
        — an override the operator thinks is in effect but isn't is the worst case."""
        if not bg:
            return None
        return aws_guardrail.BreakGlass(
            actor=bg.get("actor") or "", justification=bg.get("justification") or "",
            expires_epoch=int(bg.get("expires_epoch") or 0), ticket=bg.get("ticket") or "")

    def gate_image(self, account_id: str, *, doc: dict, source_tool: Optional[str] = None,
                   target_resource: Optional[str] = None, policy: Optional[dict] = None,
                   environment: str = "production",
                   break_glass: Optional[dict] = None) -> dict:
        """The CI image-assurance gate: ingest the image's SBOM (binds it to the
        ECRImage node, enriches CVEs, applies VEX + license), then decide a pass/fail
        verdict the pipeline can exit on. Reuses ingest_document + aws_guardrail; the
        returned ``exit_code`` is the shell's (0 pass / 1 blocked / 2 unverified).
        Raises ValueError (→400) on a bad doc/policy/override."""
        pol = aws_image_assurance.normalize_policy(policy if policy is not None
                                                   else getattr(self, "_image_policy", None))
        bg = self._break_glass_from(break_glass)
        res = self.ingest_document(account_id, doc=doc, source_tool=source_tool,
                                   target_resource=target_resource)
        node = res.get("resolved_node")
        vulns = (self.state.list_ingested_vulns(account_id, node=node)
                 if (self.state is not None and node) else [])
        denies = self._license_denies(account_id) if pol["block_license_deny"] else []
        image_ref = target_resource or node or res.get("doc_id") or "image"
        verdict = aws_image_assurance.gate(
            pol, environment or "production", image_ref=image_ref, vulns=vulns,
            license_denies=denies, break_glass=bg, now_epoch=int(self.clock()))
        return {"verdict": verdict.audit_record(), "exit_code": verdict.exit_code,
                "image": image_ref, "policy": pol, "ingest": res}

    def _image_gate_documents(self, account_id: str) -> set:
        """The nodes an ingested SBOM or scanner document resolved to. An image in this
        set was put before the gate even when the document named no CVE."""
        if self.state is None:
            return set()
        return {d["resolved_node"] for d in self.state.list_ingest_docs(account_id, 100000)
                if d.get("status") == "ingested" and d.get("resolved_node")}

    def _image_license_denies(self, account_id: str, node: Optional[str]) -> Optional[List[dict]]:
        """The denied-license components of THIS image's latest ingested SBOM, or None
        when no SBOM of the image is stored (the license rule then has no input: it is
        not evaluated, which is not the same as no denied license)."""
        if self.state is None or not node:
            return None
        snaps = [sn for sn in self.state.list_sbom_snapshots(
                     account_id, subject_key=aws_ingest.subject_key(node, "ECRImage"),
                     limit=100000)
                 if sn.get("node_id") == node]
        if not snaps:
            return None
        policy = self.license_policy
        return [c for c in self.state.list_components(account_id,
                                                      snapshot_id=snaps[0]["snapshot_id"])
                if aws_license.evaluate_license(c.get("license_spdx") or "UNKNOWN",
                                                c.get("license_category") or "unknown",
                                                policy) == "deny"]

    @staticmethod
    def _image_not_evaluated_reason(img: dict) -> str:
        """Why the gate has no verdict on a registry image, naming what the scan graph
        holds on it so a reader does not take 'not evaluated' for 'nothing known'."""
        base = ("No SBOM or scanner document has been ingested for this image, so the "
                "gate has nothing to evaluate. This is not a pass.")
        n = int(img.get("vuln_count") or 0)
        if not n:
            return base
        src = ", ".join(img.get("scan_sources") or []) or "the scan"
        return ("%s The scan graph holds %d CVE%s on it (%d critical, %d high) from %s; "
                "the gate does not read those." % (
                    base, n, "" if n == 1 else "s", int(img.get("critical") or 0),
                    int(img.get("high") or 0), src))

    @staticmethod
    def _image_counts(rows: List[dict]) -> dict:
        passed = sum(1 for x in rows if x.get("evaluated") and x["passed"])
        failed = sum(1 for x in rows if x.get("evaluated") and not x["passed"])
        return {"total": len(rows), "passed": passed, "failed": failed,
                "not_evaluated": len(rows) - passed - failed}

    def image_assurance(self, account_id: str, *, policy: Optional[dict] = None) -> Optional[dict]:
        """Per-image gate posture for the Image Assurance screen: evaluate the gate
        policy over each registry image's CURRENT ingested CVEs (read-only, no ingest).
        None (→404) when the account has no scan.

        Each image is in one of three states. The gate reads only ingested rows
        (``ingest_document``); the CVE counts beside an image come from the scan graph's
        HAS_VULN edges, which the gate does not read. So an image with no ingested
        document is ``evaluated: false`` with a reason and ``passed: None``: it is not a
        pass (rule 2), and it is counted under ``not_evaluated``. The graph's edges are
        deliberately NOT fed to the gate: they carry a severity but none of the KEV,
        fix or reachability facts the policy also decides on, so a verdict over them
        would claim rules it never ran.

        The denied-license rule is evaluated over the image's own latest SBOM;
        ``license_evaluated: false`` says no SBOM of the image is stored."""
        p = self.results.get_latest(account_id)
        if not p:
            return None
        pol = aws_image_assurance.normalize_policy(policy) if policy is not None else self.image_policy
        images = self.list_registry_images(account_id)
        documented = self._image_gate_documents(account_id)
        out = []
        for img in images:
            node = img.get("node_id")
            vulns = (self.state.list_ingested_vulns(account_id, node=node)
                     if (self.state is not None and node) else [])
            image_ref = img.get("image_uri") or node or "image"
            common = {"node_id": node, "repository": img.get("repository"),
                      "digest": img.get("digest"), "deployed": img.get("deployed"),
                      "scan_sources": img.get("scan_sources"),
                      "vuln_count": img.get("vuln_count"), "critical": img.get("critical"),
                      "high": img.get("high")}
            denies = self._image_license_denies(account_id, node)
            if not vulns and node not in documented and denies is None:
                out.append({"image": image_ref, "evaluated": False, "passed": None,
                            "violation_count": 0, "violations": [],
                            "license_evaluated": False,
                            "reason": self._image_not_evaluated_reason(img), **common})
                continue
            s = aws_image_assurance.summarize(pol, image_ref=image_ref, vulns=vulns,
                                              license_denies=denies or [])
            out.append({**s, "evaluated": True, "license_evaluated": denies is not None,
                        **common})
        return {"policy": pol, "images": out, "counts": self._image_counts(out)}

    def org_image_assurance(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Fleet image-assurance posture: every active AWS account's registry images,
        each tagged with its account. Default policy across the estate. The active
        accounts with no stored scan are declared (``accounts_without_scan``): their
        images are not in the list."""
        pol = self.image_policy
        images: List[dict] = []
        unscanned: List[str] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            r = self.image_assurance(a["account_id"])
            if not r:
                unscanned.append(a["account_id"])
                continue
            for img in r["images"]:
                images.append({**img, "account": a["account_id"]})
        return {"policy": pol, "images": images, "counts": self._image_counts(images),
                **capped(unscanned, 50, "accounts_without_scan")}

    def _recompute_sast_verdicts(self, account_id: str, graph_dict) -> None:
        """Re-rank every owned SAST finding of an account against the latest graph_full.
        Read-only; derives each finding's rank from its owning node's reachability."""
        state = self.state
        rows = state.account_sast_rows(account_id)
        owned = [{"node_id": r["node_id"], "weakness_id": r["weakness_id"],
                  "finding": aws_ingest.SastFinding(
                      rule_id=r.get("rule_id") or "", rule_name=r.get("rule_name") or "",
                      message=r.get("message") or "", severity=r.get("severity") or "",
                      cvss_base=r.get("cvss_base"), location=r.get("location") or "",
                      start_line=r.get("start_line"), cwe=r.get("cwe"),
                      source_tool=r.get("source_tool") or "",
                      code_reachable=r.get("code_reachable"))}
                 for r in rows]
        verdicts = aws_ingest.compute_sast_verdicts(graph_dict, owned)
        for (node, wid), v in verdicts.items():
            state.write_sast_verdict(account_id, node, wid, v)

    # ── supply chain: SBOM snapshot persistence + license verdicts (Phase 4 S4) ──
    @property
    def license_policy(self) -> dict:
        """The license policy (allow/review/deny by category). Defaults to the strict
        shipped policy; an operator may override via ``service._license_policy`` (from
        settings.yaml). Verdicts are computed ON READ so a change needs no re-ingest."""
        return getattr(self, "_license_policy", None) or aws_license.DEFAULT_POLICY

    def _persist_sbom_snapshot(self, state, account_id: str, node_id: str, node_kind: str,
                               parsed, owned, doc_id: str, tool: str, now: int) -> None:
        """Persist an inventory-lane SBOM as a durable, diffable snapshot: header + FULL
        component set (with normalized license) + this scan's immutable CVE set. Called
        inside the ingest transaction; read-only (derived from the uploaded doc only)."""
        policy = self.license_policy
        # One row per component the document states. The storage key is the version-
        # stripped purl identity, so two versions of one package used to share it: the
        # second was dropped, and its CVEs were pinned to the first, which the export then
        # called affected at a version past the fix (review 2026-11-22 follow-up, SB-1).
        # A further version of a package already held is keyed with its version; the
        # first keeps the plain identity, so a snapshot diff reads as before.
        comps: dict = {}
        details: dict = {}
        key_of: dict = {}                        # (name, version) -> the row's storage key
        for c in parsed.components:
            key = c.purl_identity
            if key in comps and comps[key]["version"] != c.version:
                key = f"{c.purl_identity}@{c.version}"
            if key in comps:
                key_of.setdefault((c.name, c.version), key)
                continue                          # the same component stated twice
            key_of[(c.name, c.version)] = key
            if getattr(c, "detail", None):
                details[key] = c.detail
            a = aws_license.assess(c.license_raw, policy)
            comps[key] = {"purl_identity": key, "name": c.name, "version": c.version,
                                      "ecosystem": c.ecosystem, "origin": c.origin, "purl": c.purl,
                                      "license_raw": c.license_raw, "license_spdx": a["spdx_id"],
                                      "license_category": a["category"]}
        comp_list = list(comps.values())
        # attribute each matched CVE to a component identity (name+version → name → '*')
        by_nv = key_of
        by_name: dict = {}
        for c in parsed.components:
            by_name.setdefault(c.name, key_of.get((c.name, c.version), c.purl_identity))
        cves, seen = [], set()
        for m, _sup in owned:
            pid = by_nv.get((m.package, m.installed_version)) or by_name.get(m.package) or "*"
            if (m.cve, pid) in seen:
                continue
            seen.add((m.cve, pid))
            cves.append({"cve": m.cve, "purl_identity": pid, "fixed_version": m.fixed_version})
        # account-scope the snapshot identity so two tenants uploading the same SBOM content
        # never collide on the content-hash primary key.
        snap_id = f"{account_id}:{doc_id}"
        state.record_sbom_snapshot({
            "snapshot_id": snap_id, "account": account_id, "node_id": node_id,
            "subject_key": aws_ingest.subject_key(node_id, node_kind),
            "source_format": parsed.source_format, "source_tool": tool,
            "component_count": len(comp_list), "ingested_epoch": now})
        state.insert_sbom_components(snap_id, comp_list)
        # what the document states beyond those columns: kept as stated, or not at all
        state.put_sbom_document(snap_id, getattr(parsed, "sbom_meta", None), details)
        state.insert_snapshot_cves(snap_id, cves)

    def list_license_findings(self, account_id: str) -> List[dict]:
        """Read-time license verdicts over the account's LATEST SBOM components: every
        deny/review row per the (overridable) policy. Fail-open (no state / no SBOM = [])."""
        if self.state is None:
            return []
        policy = self.license_policy
        out = []
        # Every component, never the display cap: the list sorts permissive first, so a
        # capped read dropped exactly the denied and unknown rows (review 2026-11-29, CB-2).
        for c in self.state.list_components(account_id, limit=None):
            cat = c.get("license_category") or "unknown"
            spdx = c.get("license_spdx") or "UNKNOWN"
            verdict = aws_license.evaluate_license(spdx, cat, policy)
            if verdict == "allow":
                continue
            deny = verdict == "deny"
            out.append({
                "purl_identity": c.get("purl_identity"), "name": c.get("name"),
                "version": c.get("version"), "purl": c.get("purl"), "license_spdx": spdx,
                "license_category": cat, "verdict": verdict,
                "check_id": "LIC-DENY" if deny else "LIC-REVIEW",
                "severity": "HIGH" if deny else "MEDIUM",
                # display-only chips (NOT the crosswalk scorecard) — in the frozen 38-control
                # universe: CM-7 (least functionality / unauthorized software) for a deny,
                # CM-8 (component inventory) for a review.
                "compliance": {"NIST 800-53": "CM-7" if deny else "CM-8"},
            })
        return out

    # ── supply chain: SBOM subjects / snapshots / diff / components (read) ───────
    def list_sbom_subjects(self, account_id: str) -> List[dict]:
        return [] if self.state is None else self.state.list_sbom_subjects(account_id)

    def list_sbom_snapshots(self, account_id: str, subject: Optional[str] = None) -> List[dict]:
        return [] if self.state is None else self.state.list_sbom_snapshots(account_id, subject_key=subject)

    def list_sbom_components(self, account_id: str, snapshot: Optional[str] = None,
                            license: Optional[str] = None) -> List[dict]:
        return ([] if self.state is None
                else self.state.list_components(account_id, snapshot_id=snapshot, license_category=license))

    #: How many components ``sbom_components_view`` lists; the total beside them is a count.
    SBOM_COMPONENTS_CAP = 5000

    def sbom_components_view(self, account_id: str, snapshot: Optional[str] = None,
                             license: Optional[str] = None) -> dict:
        """``list_sbom_components`` with its cut declared: ``components``,
        ``components_total`` (a COUNT over every component, not the length of the list)
        and ``components_truncated``. The bare list above answers at most 5,000 rows and
        cannot say so; the console's Components tab reads this one (CB-2)."""
        if self.state is None:
            return capped([], self.SBOM_COMPONENTS_CAP, "components")
        rows = self.state.list_components(account_id, snapshot_id=snapshot,
                                          license_category=license,
                                          limit=self.SBOM_COMPONENTS_CAP)
        total = self.state.count_components(account_id, snapshot_id=snapshot,
                                            license_category=license)
        return {"components": rows, "components_total": max(total, len(rows)),
                "components_truncated": total > len(rows)}

    # ── one SBOM document: what it states, and the same as a CycloneDX file ──────
    #: How many components and CVE rows one document view lists. The counts beside the
    #: lists are over all of them, and each list says when it is cut (``capped``).
    SBOM_DOCUMENT_COMPONENTS_CAP = 5000
    SBOM_DOCUMENT_VULNS_CAP = 2000

    def _sbom_parts(self, account_id: str, snapshot_id: str) -> Optional[dict]:
        """A snapshot of THIS account with everything stored against it, or None. The
        account predicate is the tenancy boundary: a snapshot id from another account
        reads as not found."""
        if self.state is None or not snapshot_id:
            return None
        snap = self.state.get_sbom_snapshot(snapshot_id)
        if not snap or str(snap.get("account")) != str(account_id):
            return None
        details = self.state.get_component_details(snapshot_id)
        comps = self.state.get_snapshot_components(snapshot_id)
        for c in comps:
            c["detail"] = details.get(c["purl_identity"])
        return {"snapshot": snap, "components": comps,
                "meta": self.state.get_sbom_meta(snapshot_id),
                "cves": self.state.get_snapshot_cves(snapshot_id),
                "vex": self.state.list_vex_statements(account_id, node_id=snap.get("node_id"))}

    def sbom_document(self, account_id: str, snapshot_id: str) -> Optional[dict]:
        """One stored SBOM, read as a document: what its source says about itself, how
        many components carry each field, the components with everything kept for them,
        and the CVEs matched to it. None for a snapshot this account does not have.

        ``meta`` is None when the source stated nothing about itself or the snapshot
        predates v46: the console says "not stated", it does not draw empty fields."""
        from engine import cnapp_cyclonedx
        p = self._sbom_parts(account_id, snapshot_id)
        if p is None:
            return None
        comps, meta = p["components"], p["meta"]
        vex_by = {(v.get("cve"), v.get("purl_identity") or "*"): v.get("status")
                  for v in p["vex"]}
        vulns = [{"cve": r.get("cve"), "purl_identity": r.get("purl_identity"),
                  "fixed_version": r.get("fixed_version"),
                  "vex_status": (vex_by.get((r.get("cve"), r.get("purl_identity") or "*"))
                                 or vex_by.get((r.get("cve"), "*")))}
                 for r in sorted(p["cves"], key=lambda r: (str(r.get("cve")),
                                                           str(r.get("purl_identity"))))]
        categories: Dict[str, int] = {}
        ecosystems: Dict[str, int] = {}
        for c in comps:
            cat = c.get("license_category") or "unknown"
            categories[cat] = categories.get(cat, 0) + 1
            eco = c.get("ecosystem") or c.get("origin") or ""
            ecosystems[eco] = ecosystems.get(eco, 0) + 1
        deps = (meta or {}).get("dependencies")
        return {
            "snapshot": p["snapshot"],
            "meta": ({k: v for k, v in meta.items() if k != "dependencies"}
                     if meta is not None else None),
            "coverage": cnapp_cyclonedx.field_coverage(comps),
            "license_categories": dict(sorted(categories.items())),
            "ecosystems": dict(sorted(ecosystems.items())),
            # None: the source declared no dependency graph. An empty graph is a statement
            # ("nothing depends on anything"); an absent one is not.
            "dependencies": (None if deps is None else {
                "entries": len(deps),
                "edges": sum(len(d.get("depends_on") or []) for d in deps)}),
            "cve_count": len({v["cve"] for v in vulns}),
            **capped(vulns, self.SBOM_DOCUMENT_VULNS_CAP, "vulnerabilities"),
            **capped(comps, self.SBOM_DOCUMENT_COMPONENTS_CAP, "components"),
        }

    def sbom_cyclonedx(self, account_id: str, snapshot_id: str) -> Optional[dict]:
        """The stored snapshot as a CycloneDX 1.6 document (``cnapp_cyclonedx.export``):
        every component, never a capped list. None for a snapshot this account does not
        have."""
        from engine import aws_live_scanner
        from engine import cnapp_cyclonedx
        p = self._sbom_parts(account_id, snapshot_id)
        if p is None:
            return None
        return cnapp_cyclonedx.export(
            p["snapshot"], p["meta"], p["components"], p["cves"], p["vex"],
            now_epoch=self.clock(), producer_version=aws_live_scanner.VERSION)

    # ── estate-wide SBOM detection coverage (Detected/Estate tab) ────────────────
    def _account_node_kinds(self, account_id: str) -> dict:
        """kind -> count from the account's latest stored scan graph summary ({} if none)."""
        p = self.results.get_latest(account_id) or {}
        return (p.get("graph") or {}).get("node_kinds") or {}

    def sbom_estate(self, account_id: str) -> dict:
        """Per-AWS-service SBOM detection coverage for one account: which running workloads
        MonitorCloud has detected an SBOM for, and which services are managed gaps (no SBOM
        possible). Read-only — joins the stored graph node_kinds with persisted snapshots."""
        if self.state is None:
            return aws_sbom_coverage.build_estate({}, [])
        snaps = self.state.list_sbom_snapshots(account_id, limit=100000)
        return aws_sbom_coverage.build_estate(self._account_node_kinds(account_id), snaps)

    def org_sbom_estate(self, *, workspace_id: Optional[str] = None, visible=None) -> dict:
        """Org-wide SBOM detection coverage: node_kinds summed and snapshots unioned across
        active accounts, then rolled up once (same shape as the per-account view)."""
        if self.state is None:
            return aws_sbom_coverage.build_estate({}, [])
        kinds: List[dict] = []
        snaps: List[dict] = []
        unscanned: List[str] = []
        accounts = self._ws_accounts(workspace_id, visible, onboarding_status="active")
        for a in accounts:
            if not self.results.get_latest(a["account_id"]):
                unscanned.append(a["account_id"])
            kinds.append(self._account_node_kinds(a["account_id"]))
            snaps.extend(self.state.list_sbom_snapshots(a["account_id"], limit=100000))
        out = aws_sbom_coverage.build_estate(aws_sbom_coverage.merge_node_kinds(kinds), snaps)
        # An account with no stored scan adds no workload to the sums above, so the
        # coverage figure is over the scanned accounts only. Name the ones left out
        # (review 2026-11-29, CB-16).
        out["accounts_total"] = len(accounts)
        out.update(capped(sorted(unscanned), 50, "accounts_without_scan"))
        return out

    # ── Slice-5: agentless ECR registry views (derived from the persisted scan) ──
    def list_registry_images(self, account_id: str, repo: Optional[str] = None) -> List[dict]:
        """ECR registry images from the latest scan graph — each with its repo, digest, the
        scan_source(s) that found its CVEs (ecr-native-scan / ecr-sidescan / ingest:<tool>), a
        **deployed** vs **registry-only** flag (an inbound RUNS_IMAGE edge marks a deployed
        image), CVE counts, and its ``subject_key`` for deep-linking into the SBOM diff /
        components / VEX tabs. Read-only — works purely off the persisted ``graph_full``."""
        g = self.get_graph(account_id) or {}
        runners: set = set()
        vulns: dict = {}
        for e in g.get("edges", []):
            k = e.get("kind")
            if k == "RUNS_IMAGE":
                runners.add(e.get("target"))
            elif k == "HAS_VULN":
                v = vulns.setdefault(e.get("source"),
                                     {"sources": set(), "count": 0, "critical": 0, "high": 0})
                if e.get("scan_source"):
                    v["sources"].add(e["scan_source"])
                v["count"] += 1
                sev = (e.get("severity") or "").upper()
                if sev == "CRITICAL":
                    v["critical"] += 1
                elif sev == "HIGH":
                    v["high"] += 1
        out = []
        for n in g.get("nodes", []):
            if n.get("kind") != "ECRImage":
                continue
            if not (n.get("digest") or ""):
                continue                              # skip tag-only placeholder nodes (dedupe)
            nid = n.get("id") or ""
            rname, ruri = n.get("repository") or "", n.get("image_uri") or ""
            if repo and repo not in (rname, ruri):
                continue
            v = vulns.get(nid, {})
            out.append({
                "node_id": nid, "repository": rname, "image_uri": ruri,
                "digest": n.get("digest") or "",
                "subject_key": aws_ingest.subject_key(nid, "ECRImage"),
                "deployed": nid in runners,
                "scan_sources": sorted(v.get("sources", set())),
                "vuln_count": v.get("count", 0),
                "critical": v.get("critical", 0), "high": v.get("high", 0),
            })
        out.sort(key=lambda x: (x["repository"], x["digest"]))
        return out

    # per-repo posture checks (NOT CNT-02, which is a per-CVE finding, and NOT the
    # registry-wide CNT-06 whose resource is 'registry'/'ecr').
    _REPO_POSTURE = ("CNT-01", "CNT-03", "CNT-04", "CNT-05")

    def list_registry_repos(self, account_id: str) -> List[dict]:
        """ECR repositories with image count, deployed/registry-only split, aggregate CVE
        counts, and per-repo posture findings (CNT-01/03/04/05). A repo with a bad posture
        but no CVE-enriched image node still surfaces (seeded from the posture keys), so the
        worst-misconfigured repos are never hidden. Read-only."""
        imgs = self.list_registry_images(account_id)
        p = self.results.get_latest(account_id) or {}
        posture: dict = {}
        for r in p.get("results", []):
            if (r.get("check_id") or "") not in self._REPO_POSTURE or r.get("status") not in ("FAIL", "WARN"):
                continue
            rn = (r.get("resource") or "").split(":")[0]
            if rn in ("", "registry", "ecr"):         # registry-wide, not attributable to one repo
                continue
            posture.setdefault(rn, []).append(
                {"check_id": r["check_id"], "status": r["status"],
                 "severity": r.get("severity"), "message": r.get("message")})
        repos: dict = {}
        for im in imgs:
            rn = im["repository"]
            d = repos.setdefault(rn, {"repository": rn, "image_uri": im["image_uri"],
                                      "images": 0, "deployed": 0,
                                      "critical": 0, "high": 0, "vuln_count": 0})
            d["images"] += 1
            d["deployed"] += 1 if im["deployed"] else 0
            d["critical"] += im["critical"]
            d["high"] += im["high"]
            d["vuln_count"] += im["vuln_count"]
        for rn in posture:                            # posture-only repos (no image node) still surface
            repos.setdefault(rn, {"repository": rn, "image_uri": "", "images": 0,
                                  "deployed": 0, "critical": 0, "high": 0, "vuln_count": 0})
        out = []
        for rn, d in sorted(repos.items()):
            d["findings"] = posture.get(rn, [])
            out.append(d)
        return out

    # ── Batch 6: non-AWS registry connectors (org-level, config-driven, no schema) ──
    # v57 (hub/cnapp_registries.py): registries added in the console sit beside the
    # hub-config ones (CNAPP_REGISTRIES), parsed by the same parse_connector, and every
    # registry's latest scan is stored, so "last scan" survives a restart.
    @property
    def registry_admin(self):
        """The v57 store, or None on a hub whose account registry has no database."""
        if getattr(self, "_registry_admin", None) is None:
            be = getattr(self.registry, "_be", None)
            if be is None:
                return None
            from hub.cnapp_registries import RegistryAdminStore
            self._registry_admin = RegistryAdminStore(be)
        return self._registry_admin

    def _console_registries(self):
        """(connectors, rejections, rows by id) for the registries added in the console. A
        stored definition the parser now refuses is listed as not scanning, with why."""
        store = self.registry_admin
        if store is None:
            return [], [], {}
        rows = {r["connector_id"]: r for r in store.connections()}
        hub_ids = ({rc.connector_id for rc in self.registry_connectors}
                   | {r["connector_id"] for r in self.registry_connector_rejections})
        defs = [{**r["definition"], "connector_id": cid, "workspace_id": r["workspace_id"],
                 "secret_ref": r["secret_ref"]}
                for cid, r in rows.items() if cid not in hub_ids]
        rejected: List[dict] = []
        live = aws_registry_connectors.load_connectors(defs, rejected=rejected)
        return live, rejected, rows

    def _all_registries(self):
        """Every registry the hub knows: (live connectors, rejected entries, console rows)."""
        live, rejected, rows = self._console_registries()
        return (list(self.registry_connectors) + live,
                list(self.registry_connector_rejections) + rejected, rows)

    def _get_registry_connector(self, connector_id: str):
        for rc in self._all_registries()[0]:
            if rc.connector_id == connector_id:
                return rc
        return None

    @property
    def registry_request(self):
        """The Registry v2 control seam (token/manifest). Lazily bound to aws_layer_fetch (the sole
        allowlisted egress file) so offline tests inject a fake and never import it."""
        if self._registry_request is None:
            from engine import aws_layer_fetch
            self._registry_request = aws_layer_fetch.registry_request
        return self._registry_request

    @property
    def registry_blob_get(self):
        """The Registry v2 layer-blob seam. Lazily bound to aws_layer_fetch (SSRF-guarded redirect)."""
        if self._registry_blob_get is None:
            from engine import aws_layer_fetch
            self._registry_blob_get = aws_layer_fetch.registry_blob_get
        return self._registry_blob_get

    @staticmethod
    def _registry_ws(rc) -> str:
        """The workspace a registry connector belongs to; an unbound (legacy) entry counts as
        ws-default — the same rule ``connector_in_scope`` applies to delivery connectors."""
        return rc.workspace_id or DEFAULT_WORKSPACE

    def _registry_connectors_in_scope(self, workspace_id: Optional[str]) -> List:
        """The registry connectors a caller scoped to ``workspace_id`` may see (review R-28).
        Single-tenant (no WorkspaceStore) and the superadmin's all-workspaces view see all."""
        ws = self._scoped_ws(workspace_id)
        return [rc for rc in self._all_registries()[0]
                if ws is None or self._registry_ws(rc) == ws]

    def registry_connector_in_scope(self, connector_id: str, *,
                                    workspace_id: Optional[str] = None,
                                    is_superadmin: bool = False) -> bool:
        """Tenant-isolation gate for a registry connector (the registry twin of
        ``connector_in_scope``). An id no configuration declares is False for EVERY caller,
        so the API answers an unknown and another tenant's connector with the same 404 and a
        tenant cannot probe which registry ids exist. A console registry whose stored
        definition is now refused is still in scope for its own workspace, so it can be
        fixed or removed."""
        rc = self._get_registry_connector(connector_id)
        if rc is not None:
            ws = self._registry_ws(rc)
        else:
            store = self.registry_admin
            row = store.connection(connector_id) if store is not None else None
            if row is None:
                return False
            ws = row["workspace_id"]
        if is_superadmin or workspace_id is None or self.workspaces is None:
            return True
        return ws == workspace_id

    def _registry_last_scan(self, connector_id: str) -> Optional[dict]:
        """The latest scan of a registry: the stored one (v57), else this process's cache."""
        store = self.registry_admin
        got = store.scan(connector_id) if store is not None else None
        if got is None:
            cached = self._registry_scan_cache.get(connector_id)
            if cached:
                from hub.cnapp_registries import scan_status
                got = {**cached, "status": scan_status(cached), "trigger": "manual"}
        return got

    def list_registry_connectors(self, *, workspace_id: Optional[str] = None,
                                 label: Optional[str] = None) -> List[dict]:
        """The caller's workspace's non-AWS registries (SECRET-MASKED): the hub-config ones
        and the ones added in the console, each with its source, description, labels and
        last-scan summary. ``label`` keeps the registries that carry it. Read-only: no
        network, no scan."""
        live, rejected, rows = self._all_registries()
        hub_ids = {rc.connector_id for rc in self.registry_connectors}

        def meta(row: dict, cid: str) -> dict:
            r = rows.get(cid)
            row["source"] = "console" if r is not None else "hub-config"
            row["description"] = r["description"] if r else ""
            row["labels"] = list(r["labels"]) if r else []
            row["jfrog_cloud"] = (r["definition"].get("jfrog_cloud") if r else None)
            if r:
                row["updated_by"], row["updated_at"] = r["updated_by"], r["updated_at"]
            return row

        out = []
        for rc in self._registry_connectors_in_scope(workspace_id):
            row = meta(aws_registry_connectors.mask_connector(rc), rc.connector_id)
            last = self._registry_last_scan(rc.connector_id)
            row["last_scan"] = (
                {"scanned_epoch": last["scanned_epoch"], "status": last["status"],
                 "trigger": last.get("trigger", "manual"), "images": len(last["images"]),
                 "ok": sum(1 for im in last["images"] if im["ok"]),
                 "critical": sum(im["critical"] for im in last["images"]),
                 "high": sum(im["high"] for im in last["images"]),
                 "gaps": len(last.get("gaps", [])),
                 # scanned images whose packages were matched short, or not at all
                 "unmatched": sum(1 for im in last["images"]
                                  if im["ok"] and im.get("matched") is False),
                 "running": sum(1 for im in self._annotate_running(
                     [dict(i) for i in last["images"]], workspace_id)
                     if (im.get("running") or {}).get("state") == "running"),
                 **capped(last["notes"], 20, "notes")}
                if last else None)
            out.append(row)
        # A connector the configuration rejected (a bad regex, an unknown kind, a host the kind
        # refuses) is listed disabled WITH its error, so the operator learns why it is not
        # scanning instead of watching it vanish. Scoped like a live connector; a malformed
        # workspace binding is shown only to an unscoped view, never widened to a tenant.
        ws = self._scoped_ws(workspace_id)
        listed = {rc.connector_id for rc in live}
        for r in rejected:
            row = aws_registry_connectors.mask_rejection(r)
            if row["connector_id"] in listed:
                continue                              # a twin of a live id is never a second row
            if ws is not None and (not r["binding_ok"]
                                   or (r["workspace_id"] or DEFAULT_WORKSPACE) != ws):
                continue
            listed.add(row["connector_id"])
            row = meta(row, row["connector_id"] if row["connector_id"] not in hub_ids else "")
            if row["source"] == "console":
                row["name"] = (rows[row["connector_id"]]["definition"].get("name")
                               or row["connector_id"])
            row["last_scan"] = None
            out.append(row)
        if label:
            out = [r for r in out if label in r.get("labels", [])]
        return out

    def scan_registry_connector(self, connector_id: str, *, request=None, blob_get=None,
                                trigger: str = "manual") -> dict:
        """Agentlessly pull + side-scan every image an ENABLED connector declares/enumerates,
        reusing the shared SBOM/OSV engine. The only impure registry entrypoint: it binds the real
        egress seams (or injected fakes) + the existing secret_reader + the same vuln bundle the
        native side-scan uses. The result is stored as the registry's latest scan (v57, with
        its status) and returned as source-agnostic image rows. NEVER touches posture/attack-path
        (aws_correlate stays frozen). A disabled/unknown connector returns an empty result
        rather than an error (safe-by-default), and is not stored as a scan."""
        rc = self._get_registry_connector(connector_id)
        if rc is None or not rc.enabled:
            why = "connector disabled"
            if rc is None:
                rej = next((r for r in self._all_registries()[1]
                            if r["connector_id"] == connector_id), None)
                why = (f"connector rejected by its configuration: {rej['error']}" if rej
                       else "unknown connector")
            return {"connector_id": connector_id, "images": [], "notes": [why], "gaps": [],
                    "complete": False, "scanned_epoch": self.clock()}
        bundle = self._vuln_bundle()
        feed = self._osv_feed(bundle)
        notes: List[str] = []
        gaps: List[dict] = []
        enumeration: dict = {}
        index_digests: Dict[str, str] = {}
        results = aws_registry_connectors.scan_connector(
            rc, request=(request or self.registry_request),
            blob_get=(blob_get or self.registry_blob_get),
            secret_reader=self.secret_reader, feed=feed, epss=bundle["epss"],
            kev=bundle["kev"], exploits=bundle["exploits"], notes=notes, gaps=gaps,
            stats=enumeration, index_digests=index_digests)
        images = [aws_registry_connectors.registry_image_view(
                      rc, ref, res, index_digest=index_digests.get(res.node_id))
                  for ref, res in results]
        # Never a false clean: an image is "matched" only when signatures were loaded and
        # the engine skipped no part of its inventory. A hub holding no signature at all
        # says so once as a gap, so the scan is not "completed" and no row reads
        # "no known CVE" for a match that never ran.
        from hub import cnapp_registries
        have_signatures = len(bundle["records"]) > 0
        for im, (_ref, res) in zip(images, results):
            im.update(cnapp_registries.match_state(
                bool(res.ok), getattr(getattr(res, "result", None), "notes", None),
                have_signatures))
        if not have_signatures:
            gaps.append({"connector_id": connector_id, "stage": "vulnerability-match",
                         "target": "signature database",
                         "reason": cnapp_registries.NO_SIGNATURES})
        # ``complete`` is False whenever enumeration fell short (a refused or empty catalog, a
        # failed tag listing, an unreadable credential): an empty ``images`` with a gap is "we
        # could not look", never "there is nothing there".
        now = int(self.clock())
        entry = {"connector_id": connector_id, "images": images, "notes": notes,
                 "gaps": gaps, "complete": not gaps, "enumeration": enumeration,
                 "scanned_epoch": now}
        self._registry_scan_cache[connector_id] = entry
        from hub.cnapp_registries import scan_status
        status = scan_status(entry)
        store = self.registry_admin
        if store is not None:
            status = store.put_scan(connector_id, self._registry_ws(rc), entry,
                                    trigger=trigger, now=now)
        return {**entry, "status": status, "trigger": trigger,
                "images": self._annotate_running([dict(i) for i in images],
                                                 self._registry_ws(rc))}

    def list_registry_connector_images(self, connector_id: Optional[str] = None, *,
                                       workspace_id: Optional[str] = None) -> List[dict]:
        """The image rows of the latest scan of the caller's workspace's registries (stored,
        v57), each saying whether a pod in a scanned cluster runs it (``running``).
        Read-only — returns [] until a scan has run (never blocks on a live pull), and [] for
        a connector id that is unknown or another tenant's."""
        mine = [rc.connector_id for rc in self._registry_connectors_in_scope(workspace_id)]
        cids = [c for c in mine if c == connector_id] if connector_id else mine
        out: List[dict] = []
        for cid in cids:
            last = self._registry_last_scan(cid)
            if last:
                out.extend(dict(im) for im in last["images"])
        return self._annotate_running(out, workspace_id)

    def _running_image_index(self, workspace_id: Optional[str]):
        """(digest -> [where it runs], clusters whose running images are stored, clusters
        scanned without them) over the workspace's scanned Kubernetes clusters."""
        idx: Dict[str, List[dict]] = {}
        read = unread = 0
        for uid, prov, p in self._summed_scope_payloads(workspace_id, None):
            if prov != "kubernetes":
                continue
            ri = (p.get("cluster_inventory") or {}).get("running_images")
            if not isinstance(ri, dict):
                unread += 1
                continue
            read += 1
            for img in ri.get("images") or ():
                idx.setdefault(img.get("digest"), []).append(
                    {"scope_uid": uid, "ref": img.get("ref"), "pods": img.get("pods") or [],
                     "pods_total": img.get("pods_total") or 0})
        return idx, read, unread

    def _annotate_running(self, rows: List[dict], workspace_id: Optional[str]) -> List[dict]:
        """Mark each registry image row ``running`` (and ``deployed``) only on a digest match
        with a pod a cluster scan read; otherwise say what is known and why, never "not
        deployed" from an absence the hub cannot vouch for."""
        if not rows:
            return rows
        idx, read, unread = self._running_image_index(workspace_id)
        for im in rows:
            keys = [d for d in (im.get("digest"), im.get("index_digest"))
                    if isinstance(d, str) and d.startswith("sha256:")]
            hits, seen = [], set()
            for k in keys:
                for h in idx.get(k, ()):
                    if (h["scope_uid"], h["ref"]) not in seen:
                        seen.add((h["scope_uid"], h["ref"]))
                        hits.append(h)
            if hits:
                im["deployed"] = True
                im["running"] = {"state": "running",
                                 "clusters": len({h["scope_uid"] for h in hits}),
                                 "pods": sum(h["pods_total"] for h in hits),
                                 **capped(hits, 20, "where")}
            elif not read:
                im["running"] = {"state": "unknown",
                                 "why": "no cluster scan holds the images its pods run, so "
                                        "whether this image runs is not known"}
            elif "index_digest" not in im:
                im["running"] = {"state": "unknown",
                                 "why": "this image was scanned before its index digest was "
                                        "kept, so a multi-platform image cannot be matched: "
                                        "scan the registry again"}
            else:
                im["running"] = {"state": "not_seen", "clusters_read": read,
                                 "why": (f"no pod in the {read} scanned cluster(s) whose pods "
                                         f"were read runs this digest"
                                         + (f"; {unread} cluster(s) were scanned without the "
                                            f"list of running images" if unread else ""))}
        return rows

    def _scope_registries(self, scope_uid: str) -> list:
        ws = None
        if self.scopes is not None and callable(getattr(self.scopes, "workspace_of_scope", None)):
            ws = self.scopes.workspace_of_scope(scope_uid)
        return self._registry_connectors_in_scope(ws)

    def image_coverage(self, scope_uid: str, inv) -> dict:
        """For every image the cluster's pods run (the stored scan's ``running_images``),
        whether its CVEs were read: by the in-cluster runner (a scanned report from a node
        the cluster vouches for, the rule ``engine/k8s_image_vulns`` draws paths by), by a
        registry scan in the workspace (a scanned image with that digest or manifest-list
        digest), by both, or by neither. An image neither read is unknown, so a path with no
        vulnerable image is never mistaken for one whose images were all read."""
        ri = (inv or {}).get("running_images") if isinstance(inv, dict) else None
        if not isinstance(ri, dict):
            return {"read": False,
                    "why": "this scan holds no list of running images: scan the cluster again"
                    if isinstance(inv, dict) else "scanned before the inventory was stored"}
        try:
            facts = self.k8s_runner_facts(scope_uid)
        except Exception:                                 # noqa: BLE001
            facts = None
        vouched = ({n for n, v in facts.nodes.items() if v.report is not None}
                   if facts is not None and facts.state == "read" else set())
        reg = set()
        for rc in self._scope_registries(scope_uid):
            for im in (self._registry_last_scan(rc.connector_id) or {}).get("images") or ():
                if im.get("ok"):
                    reg |= {d for d in (im.get("digest"), im.get("index_digest"))
                            if isinstance(d, str) and d.startswith("sha256:")}
        counts = {"runner": 0, "registry": 0, "both": 0, "unknown": 0}
        unknown = []
        for img in ri.get("images") or ():
            d = img.get("digest")
            rep = facts.image(d) if facts is not None and facts.state == "read" else None
            by_runner = bool(rep is not None and rep.facts.get("node") in vouched
                             and rep.facts.get("state") == "scanned")
            by_reg = d in reg
            key = ("both" if by_runner and by_reg else "runner" if by_runner
                   else "registry" if by_reg else "unknown")
            counts[key] += 1
            if key == "unknown":
                unknown.append(img.get("ref"))
        listed = len(ri.get("images") or [])
        return {"read": True, "images": listed, "images_total": ri.get("images_total", listed),
                "images_truncated": bool(ri.get("images_truncated")),
                "by_runner": counts["runner"], "by_registry": counts["registry"],
                "by_both": counts["both"], "unknown": counts["unknown"],
                "no_digest": int(ri.get("no_digest") or 0),
                "runner_state": facts.state if facts is not None else "unread",
                **capped(sorted(unknown), 20, "unknown_images")}

    def registry_image_vulns(self, scope_uid: str) -> dict:
        """digest -> {"sources", "vulns"} from the latest scans of the registries in the
        scope's workspace (each image under its platform digest and, when it was resolved
        from a manifest list, that list's digest), for a cluster scan's attack paths
        (engine/k8s_image_vulns). A row scanned before its vulnerabilities were kept adds
        nothing."""
        ws = None
        if self.scopes is not None and callable(getattr(self.scopes, "workspace_of_scope", None)):
            ws = self.scopes.workspace_of_scope(scope_uid)
        out: Dict[str, dict] = {}
        for rc in self._registry_connectors_in_scope(ws):
            last = self._registry_last_scan(rc.connector_id)
            for im in (last or {}).get("images") or ():
                vulns = im.get("top_vulns")
                if not im.get("ok") or not vulns:
                    continue
                for d in (im.get("digest"), im.get("index_digest")):
                    if isinstance(d, str) and d.startswith("sha256:"):
                        e = out.setdefault(d, {"sources": [], "vulns": []})
                        src = f"registry:{rc.connector_id}"
                        if src not in e["sources"]:
                            e["sources"].append(src)
                        known = {v.get("id") for v in e["vulns"]}
                        e["vulns"] += [dict(v) for v in vulns if v.get("id") not in known]
        return out

    # ── running images with known vulnerabilities ────────────────────────────
    def org_running_vulnerable_images(self, *, workspace_id: Optional[str] = None,
                                      top: int = 50) -> dict:
        """Registry images a pod in a scanned cluster runs (``_annotate_running``: a digest
        match) that carry a critical or high CVE, a known-exploited CVE (CISA KEV) or one
        with a public exploit, ranked: known exploited first, then a pod on one of the
        cluster's stored attack paths, then critical, high and pod counts.

        A view over stored data, not a check: it adds no finding to a scan and does not
        change a posture score. An image whose running state is unknown is counted apart,
        never as not running."""
        rows, unknown, scanned = [], 0, 0
        paths = {}
        for uid, prov, p in self._summed_scope_payloads(workspace_id, None):
            if prov == "kubernetes":
                paths[uid] = {n for ap in (p.get("attack_paths") or ())
                              for n in (ap.get("nodes") or ())}
        for rc in self._registry_connectors_in_scope(workspace_id):
            last = self._registry_last_scan(rc.connector_id)
            if not last:
                continue
            scanned += 1
            for im in self._annotate_running([dict(i) for i in last["images"]], workspace_id):
                run = im.get("running") or {}
                if run.get("state") == "unknown":
                    unknown += 1
                if run.get("state") != "running" or not im.get("ok"):
                    continue
                kev, crit, high = (int(im.get("kev") or 0), int(im.get("critical") or 0),
                                   int(im.get("high") or 0))
                expl = int(im.get("exploit_available") or 0)
                if not (kev or crit or high or expl):
                    continue
                on_path = []
                for w in run.get("where") or ():
                    native = w["scope_uid"].split("k8s.cluster.", 1)[-1]
                    for pod in w.get("pods") or ():
                        ns, _, name = pod.partition("/")
                        if f"k8s:{native}:{ns}:Pod:{name}" in paths.get(w["scope_uid"], ()):
                            on_path.append(f"{w['scope_uid']}/{pod}")
                rows.append({"connector_id": rc.connector_id, "registry": rc.name,
                             "repository": im.get("repository"),
                             "tag": (im.get("tags") or [None])[0], "digest": im.get("digest"),
                             "kev": kev, "exploit_available": expl, "critical": crit,
                             "high": high, "pods": run.get("pods", 0),
                             "clusters": run.get("clusters", 0), "where": run.get("where"),
                             "on_attack_path": sorted(on_path),
                             "kev_known": "kev" in im,
                             # what fixes it (item 5): absent on a row scanned before
                             # fixes were kept, which the console says
                             "fixes": im.get("fixes"), "fixes_total": im.get("fixes_total"),
                             "fixes_truncated": im.get("fixes_truncated")})
        rows.sort(key=lambda r: (-r["kev"], -len(r["on_attack_path"]), -r["critical"],
                                 -r["high"], -r["exploit_available"], -r["pods"],
                                 str(r["repository"])))
        return {"computed_at": self.clock(), "registries_scanned": scanned,
                "running_unknown": unknown,
                "why_unknown": ("their running state is unknown: no cluster scan holds the "
                                "images its pods run, or the image was scanned before its "
                                "index digest was kept") if unknown else None,
                **capped(rows, top, "images")}

    # ── registries managed in the console (v57) ──────────────────────────────
    def _registry_store_or_refuse(self):
        from hub.cnapp_registries import RegistryAdminError
        store = self.registry_admin
        if store is None:
            raise RegistryAdminError("this hub has no database, so registries are declared "
                                     "in CNAPP_REGISTRIES only")
        return store

    def _save_registry(self, connector_id: str, body: dict, *, row: Optional[dict],
                       workspace_id: str, actor: str) -> dict:
        """Validate a console request in full BEFORE any credential is written, then store
        the credential (only its reference is kept) and the definition."""
        from hub import cnapp_registries as RA
        definition = RA.definition_from(body, previous=row["definition"] if row else None)
        definition.setdefault("auth", "anonymous")
        definition.setdefault("scan_interval_hours", 24)
        description = RA.check_description(body["description"] if "description" in body
                                           else (row["description"] if row else ""))
        labels = RA.check_labels(body["labels"] if "labels" in body
                                 else (row["labels"] if row else []))
        secret = body.get("secret")
        if secret is not None and not isinstance(secret, str):
            raise RA.RegistryAdminError("secret must be text")
        auth = str(definition.get("auth") or "anonymous").lower()
        old_ref = row["secret_ref"] if row else None
        if auth == "anonymous":
            if secret:
                raise RA.RegistryAdminError("an anonymous registry takes no password or token")
            check_ref = None
        else:
            check_ref = "secretsmanager://pending-check" if secret else old_ref
            if not check_ref:
                raise RA.RegistryAdminError(
                    "a password is required for basic auth (a token for token auth)")
        try:
            aws_registry_connectors.parse_connector(
                {**definition, "connector_id": connector_id, "workspace_id": workspace_id,
                 "secret_ref": check_ref})
        except aws_registry_connectors.RegistryConnectorError as e:
            raise RA.RegistryAdminError(str(e)) from None
        ref = None
        if auth != "anonymous":
            ref = old_ref
            if secret:
                try:
                    ref = cc.store_secret(f"registry-{connector_id}", secret,
                                          secret_writer=self.secret_writer)
                except ValueError as e:
                    raise RA.RegistryAdminError(f"the credential was not stored: {e}") from None
        self.registry_admin.put_connection(
            connector_id, workspace_id, definition, secret_ref=ref, description=description,
            labels=labels, actor=actor, now=int(self.clock()))
        return next(r for r in self.list_registry_connectors()
                    if r["connector_id"] == connector_id)

    def create_registry(self, body: dict, *, workspace_id: Optional[str],
                        actor: str = "") -> dict:
        self._registry_store_or_refuse()
        connector_id = "reg-" + secrets.token_hex(6)
        return self._save_registry(connector_id, body, row=None,
                                   workspace_id=workspace_id or DEFAULT_WORKSPACE, actor=actor)

    def _console_registry_row(self, connector_id: str) -> dict:
        from hub.cnapp_registries import RegistryReadOnly
        row = self._registry_store_or_refuse().connection(connector_id)
        if row is None:
            raise RegistryReadOnly("this registry is declared in the hub's configuration "
                                   "(CNAPP_REGISTRIES): change it there")
        return row

    def update_registry(self, connector_id: str, body: dict, *, actor: str = "") -> dict:
        row = self._console_registry_row(connector_id)
        return self._save_registry(connector_id, body, row=row,
                                   workspace_id=row["workspace_id"], actor=actor)

    def delete_registry(self, connector_id: str) -> dict:
        row = self._console_registry_row(connector_id)
        self.registry_admin.delete_connection(connector_id)
        self._registry_scan_cache.pop(connector_id, None)
        return {"connector_id": connector_id, "deleted": True,
                "credential": ("the reference to the stored credential is removed; the secret "
                               "itself stays in your secret store until you delete it there")
                if row["secret_ref"] else None}

    @staticmethod
    def test_registry_patterns(body) -> dict:
        """Which patterns keep or drop one ``repository[:tag]``. Pure: nothing is read."""
        from hub import aws_registry_kinds as K
        from hub.cnapp_registries import RegistryAdminError
        if not isinstance(body, dict):
            raise RegistryAdminError("the request body must be an object")
        try:
            patterns = K.compile_patterns({k: body.get(k) for k in ("include", "exclude")})
            return K.explain(patterns, body.get("name"))
        except K.KindConfigError as e:
            raise RegistryAdminError(str(e)) from None

    def scan_due_registries(self, *, limit: int = 1, log=None) -> List[dict]:
        """Scan up to ``limit`` enabled registries whose interval has passed since their last
        stored scan (the worker calls it every tick). A registry with interval 0 is scanned
        only when someone asks."""
        from hub.cnapp_registries import is_due
        store = self.registry_admin
        if store is None:
            return []
        last = store.scanned_at()
        now = int(self.clock())
        due = [rc for rc in self._all_registries()[0]
               if rc.enabled and is_due(last.get(rc.connector_id), rc.scan_interval_hours, now)
               # a suspended or archived workspace's registry is not scanned (A-3)
               and not self.workspace_block(self._registry_ws(rc))]
        due.sort(key=lambda rc: (last.get(rc.connector_id) or 0, rc.connector_id))
        out = []
        for rc in due[:max(0, limit)]:
            r = self.scan_registry_connector(rc.connector_id, trigger="scheduled")
            out.append({"connector_id": rc.connector_id, "status": r.get("status"),
                        "images": len(r.get("images") or [])})
            if log:
                log("registry %s scanned on schedule: %s, %d image(s)"
                    % (rc.connector_id, r.get("status"), len(r.get("images") or [])))
        return out

    def sbom_diff(self, account_id: str, from_id: Optional[str] = None,
                  to_id: Optional[str] = None, subject: Optional[str] = None) -> Optional[dict]:
        """Diff two SBOM snapshots (A=from/older, B=to/newer). Explicit ids win; else the
        latest two of ``subject`` (or of the account's most-recent subject). Account-scoped:
        a snapshot id from another account never diffs (→ None → 404). Fail-open: < 2
        snapshots → None."""
        if self.state is None:
            return None
        if not (from_id and to_id):
            if not subject:
                recent = self.state.list_sbom_snapshots(account_id, limit=1)
                if not recent:
                    return None
                subject = recent[0]["subject_key"]
            snaps = self.state.list_sbom_snapshots(account_id, subject_key=subject)
            if len(snaps) < 2:
                return None
            to_id = to_id or snaps[0]["snapshot_id"]        # newest-first
            from_id = from_id or snaps[1]["snapshot_id"]
        a = self.state.get_sbom_snapshot(from_id)
        b = self.state.get_sbom_snapshot(to_id)
        if not a or not b or a["account"] != account_id or b["account"] != account_id:
            return None                                     # cross-account / missing → isolate
        d = aws_sbom_diff.diff_snapshots(
            self.state.get_snapshot_components(from_id), self.state.get_snapshot_cves(from_id),
            self.state.get_snapshot_components(to_id), self.state.get_snapshot_cves(to_id),
            account=account_id, subject_key=b.get("subject_key", ""),
            from_snapshot=from_id, to_snapshot=to_id,
            from_epoch=a.get("ingested_epoch", 0), to_epoch=b.get("ingested_epoch", 0))
        return aws_sbom_diff.to_dict(d)

    # ── standalone VEX (OpenVEX / CSAF) — durable, bidirectional suppression ─────
    def _vex_for(self, account_id: str, node_id: str, cve: str) -> Optional[dict]:
        """The governing VEX statement for an owned (node, cve) row. ingested_vulns is keyed
        (account,node,cve) with NO purl dimension, so ONLY a PRODUCT-WIDE ('*') statement
        auto-suppresses — a subcomponent-scoped statement is recorded + shown but never
        over-suppresses an unrelated finding on the same node. Among product-wide statements,
        a suppressing one (not_affected/fixed) wins, so the verdict is order-independent."""
        stmts = [s for s in self.state.list_vex_statements(account_id, node_id, cve)
                 if s.get("purl_identity") == "*"]
        supp = [s for s in stmts if s["status"] in aws_vex.SUPPRESSING]
        return supp[0] if supp else (stmts[0] if stmts else None)

    def _vex_suppresses(self, account_id: str, node_id: str, cve: str) -> bool:
        gov = self._vex_for(account_id, node_id, cve)
        return bool(gov and gov["status"] in aws_vex.SUPPRESSING)

    def _ingest_vex(self, account_id: str, parsed, doc_id: str,
                    target_resource: Optional[str], g, graph_dict, now: int) -> dict:
        """Own a standalone VEX doc: resolve each statement's product to an owned node,
        persist the durable statement, then RE-APPLY suppression to any already-ingested
        (node, cve) rows and re-run reachability. Read-only on the scanned account."""
        state = self._require_state()
        affected = set()
        with state._be.transaction():
            for st in parsed.vex_statements:
                node_id, _kind, _ms = aws_ingest.resolve_owner(
                    g, account_id, target_resource, st.product)
                pid = aws_ingest.purl_identity(st.purl) if st.purl else "*"
                state.upsert_vex_statement({
                    "account": account_id, "node_id": node_id, "cve": st.cve,
                    "purl_identity": pid, "status": st.status, "justification": st.justification,
                    "vex_format": parsed.source_format, "doc_id": doc_id, "last_seen_epoch": now})
                affected.add((node_id, st.cve))
            suppressed = 0
            for node_id, cve in affected:
                supp = self._vex_suppresses(account_id, node_id, cve)
                state.set_ingested_suppressed(account_id, node_id, cve, supp)   # bidirectional
                suppressed += int(supp)
            self._recompute_account_verdicts(account_id, graph_dict)
        return {"doc_id": doc_id, "resolved_node": None, "node_kind": "vex",
                "mapping_status": "resolved", "lane": "vex", "finding_count": len(parsed.vex_statements),
                "vex_applied": len(parsed.vex_statements), "vex_suppressed": suppressed,
                "notes": parsed.notes, "newly_reachable_kev": [], "top": []}

    def list_vex_statements(self, account_id: str) -> List[dict]:
        return [] if self.state is None else self.state.list_vex_statements(account_id)

    def _threat_feed(self) -> dict:
        """The loaded, normalized threat-intel feed (cached). A dict is normalized; a
        path is loaded (optionally Ed25519-verified); None → the curated default pack."""
        if self._threat_intel_base is None:
            src = self._threat_intel_data
            if callable(src):
                src = src()
            if isinstance(src, dict):
                self._threat_intel_base = aws_threatintel.normalize_feed(
                    src, source=aws_threatintel.OPERATOR_FEED)
            else:
                self._threat_intel_base = aws_threatintel.load_feed(
                    src, self._threat_intel_pubkey)
        # What the live sources hold is laid over the pack, and re-laid whenever a refresh
        # changes it (the refresher's digest says when), so a screen never needs a restart
        # to see new intelligence.
        ref = self._threatintel_refresher
        sha = ref.feed_sha() if ref is not None else None
        if self._threat_intel_cache is None or sha != self._threat_intel_live_sha:
            live = ref.feed() if ref is not None else None
            self._threat_intel_cache = aws_threatintel.merge_feeds(
                self._threat_intel_base,
                aws_threatintel.normalize_feed(live) if live else None)
            self._threat_intel_live_sha = sha
        return self._threat_intel_cache

    def threat_intel_status(self) -> dict:
        """Where the threat intelligence comes from and how fresh it is. A hub that did not
        opt into live sources says so (``enabled: false``) and still names the pack it has."""
        from hub import cnapp_threatintel_refresh
        ref = self._threatintel_refresher
        out = ref.status() if ref is not None else cnapp_threatintel_refresh.dormant_status()
        feed = self._threat_feed()
        base = self._threat_intel_base or {}
        return {**out,
                "pack": {"name": (aws_threatintel.OPERATOR_FEED if self._threat_intel_data
                                  else aws_threatintel.CURATED_PACK),
                         "curated_through": base.get("curated_through"),
                         "cves": len(base.get("cve") or {}),
                         "indicators": (len(base.get("domains") or ()) + len(base.get("hashes") or ())
                                        + len(base.get("cidrs") or ()))},
                "total": {"cves": len(feed.get("cve") or {}),
                          "indicators": (len(feed.get("domains") or ()) + len(feed.get("hashes") or ())
                                         + len(feed.get("cidrs") or ()))}}

    def threat_intel_refresh(self, *, triggered_by: str = "") -> dict:
        """Ask the live sources again. RuntimeError when the hub has none configured (the
        API answers 409 with how to configure them)."""
        if self._threatintel_refresher is None:
            raise RuntimeError(
                "live threat intelligence is not enabled on this hub. Set "
                "CNAPP_THREATINTEL_LIVE_FETCH=1 and at least one source "
                "(CNAPP_THREATINTEL_MISP_FEEDS or CNAPP_THREATINTEL_OPENCTI_URL)")
        self._threatintel_refresher.refresh(triggered_by=triggered_by)
        return self.threat_intel_status()

    def list_vulns(self, account_id: str, **filters) -> List[dict]:
        # Reads fail OPEN: no state store yet = nothing ingested (empty), never a 500.
        # Threat-intel is stamped as a read-time overlay (actor/campaign/ransomware +
        # actively_exploited), mirroring the license-verdict overlay — no re-ingest.
        if self.state is None:
            return []
        feed = self._threat_feed()
        return [aws_reachability.stamp_code_to_cloud(aws_threatintel.enrich_vuln(feed, r))
                for r in self.state.list_ingested_vulns(account_id, **filters)]

    #: A limit no account's inventory reaches: "every row", for a view that then cuts
    #: the list itself and says so. The store applies its limit after reading the rows.
    VULN_VIEW_ALL = 10 ** 9

    def list_vulns_view(self, account_id: str, *, limit: int = 2000, **filters) -> dict:
        """``list_vulns`` under a DECLARED cap: ``vulns`` (at most ``limit`` rows, in the
        requested order), ``vulns_total`` (how many matched the filters) and
        ``vulns_truncated``. The bare list cannot say it was cut at ``limit``; a screen
        that counts it would present the first 2000 as the whole."""
        return capped(self.list_vulns(account_id, limit=self.VULN_VIEW_ALL, **filters),
                      limit, "vulns")

    def org_vulns_view(self, *, workspace_id: Optional[str] = None, visible=None,
                       limit: int = 2000, **filters) -> dict:
        """``org_vulns`` under a declared cap, over every active account's rows: the cap
        is applied once, after the rows of all accounts are ranked together."""
        return capped(self.org_vulns(workspace_id=workspace_id, visible=visible,
                                     limit=self.VULN_VIEW_ALL, **filters), limit, "vulns")

    def get_vuln(self, account_id: str, cve: str) -> List[dict]:
        if self.state is None:
            return []
        feed = self._threat_feed()
        return [aws_reachability.stamp_code_to_cloud(aws_threatintel.enrich_vuln(feed, r))
                for r in self.state.get_ingested_cve(account_id, cve)]

    def list_ingest_docs(self, account_id: str, limit: int = 200) -> List[dict]:
        return [] if self.state is None else self.state.list_ingest_docs(account_id, limit)

    def refresh_vuln_reachability(self, account_id: str) -> dict:
        """Force a verdict re-run against the latest graph_full (no new doc) — the
        cadence hook after a native scan lands a fresh graph. Returns the deltas."""
        state = self._require_state()
        graph_dict = self.get_graph(account_id)
        with state._be.transaction():
            became, gone = self._recompute_account_verdicts(account_id, graph_dict)
        return {"became_reachable": became, "became_unreachable": gone}

    def org_vulns(self, *, workspace_id: Optional[str] = None, visible=None, **filters) -> List[dict]:
        """Org-wide ranked owned inventory, each row account-tagged."""
        if self.state is None:
            return []
        feed = self._threat_feed()
        out: List[dict] = []
        for a in self._ws_accounts(workspace_id, visible, onboarding_status="active"):
            for r in self.state.list_ingested_vulns(a["account_id"], **filters):
                r = aws_reachability.stamp_code_to_cloud(aws_threatintel.enrich_vuln(feed, r))
                r["account"] = a["account_id"]
                out.append(r)
        out.sort(key=lambda r: -(r.get("priority_score") or 0))
        return out
