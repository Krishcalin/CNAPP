#!/usr/bin/env python3
"""cnapp_service_clusters.py: the Clusters screen of the hub service.

Mixed into ``cnapp_service.PlatformService``. What lives here:

  * **the cluster fleet** (``org_clusters``): one row per connected cluster, with its
    alert windows and what the in-cluster runner last reported;
  * **one cluster's detail page** (``cluster_detail``), its check states, and the
    namespace and workload lists, each capped with the cap declared.

The scope scan job methods that follow in the original file (``list_scope_scans``,
``claim_next_scope_scan``, ``reap_stale_jobs``) stay in ``cnapp_service``.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from engine import cnapp_ref
from hub.cnapp_service_shared import capped


class ClustersService:
    """The cluster fleet and cluster detail methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``clock``, ``registry``,
    ``results``, ``scopes``, ``state``.

    And these methods or properties defined elsewhere on it: ``_ws_scopes``,
    ``connection_history``, ``image_coverage``, ``k8s_runner_coverage``, ``scope_fields``,
    ``scope_tag_store``.
    """

    # ── the cluster fleet (the Clusters screen) ──────────────────────────────
    #: The alert windows the Clusters screen offers, in hours.
    CLUSTER_WINDOWS = (24, 168, 720)
    #: A manual cluster is stale when its last scan is older than this.
    CLUSTER_STALE_MANUAL = 7 * 86400

    def _clusters(self, workspace_id, visible):
        if self.scopes is None:
            return []
        return [s for s in self._ws_scopes(workspace_id, visible)
                if s.get("provider") == "kubernetes"]

    def _runner_last(self, scope_uid: str) -> Optional[int]:
        r = self.registry._be.query_one(
            "SELECT MAX(received_at) AS at FROM k8s_runner_reports WHERE scope_uid = ?",
            (scope_uid,))
        at = dict(r)["at"] if r else None
        return int(at) if at is not None else None

    def org_clusters(self, *, workspace_id: Optional[str] = None, visible=None,
                     window_hours: int = 24) -> dict:
        """One row per Kubernetes cluster the caller sees: its connection, when it was
        onboarded, last scanned and last reported by its runner, its cadence and whether it
        is STALE, what its latest scan holds (namespaces, workloads, pods, nodes, findings,
        CIS, attack paths), its runtime detections in the window, the policies the scan
        proposed, and its labels. A figure the hub does not hold is None with the reason
        beside it, never 0: a cluster no scan has reached is not an empty cluster."""
        if int(window_hours) not in self.CLUSTER_WINDOWS:
            raise ValueError(f"window_hours must be one of {list(self.CLUSTER_WINDOWS)}")
        now = int(self.clock())
        clusters = self._clusters(workspace_id, visible)
        tags = self.scope_tag_store.tags_for([s["scope_uid"] for s in clusters])
        rows = [self._cluster_row(s, now, int(window_hours), tags.get(s["scope_uid"], []))
                for s in clusters]
        rows.sort(key=lambda r: (not r["stale"], -(r["critical_paths"] or 0), r["name"]))
        return {**capped(rows, 500, "clusters"), "window_hours": int(window_hours),
                "admission": ("admission decisions are kept under the webhook's own cluster "
                              "label, which is not tied to a connection, so they are not "
                              "counted here (Admission screen)"),
                "computed_at": now}

    def _cluster_row(self, s: dict, now: int, window_hours: int, tags: List[str]) -> dict:
        """One cluster's row: the Clusters screen's, and the head of its detail page."""
        from hub.cnapp_validate import scan_interval
        since = now - int(window_hours) * 3600
        uid = s["scope_uid"]
        conn = self.scopes.get_connection(None, s["connection_id"]) or {}
        p = self.results.get_latest(uid)
        sched = self.scopes.schedule_state(uid, now) or {}
        jobs = self.scopes.list_scans(uid, limit=1)
        last = sched.get("last_scan_at")
        try:
            interval = scan_interval(sched.get("scan_schedule") or "off")
        except ValueError:
            interval = None
        limit = 2 * interval if interval else self.CLUSTER_STALE_MANUAL
        if not p:
            stale, why = True, "no scan has reached this cluster yet"
        elif last is None:
            stale, why = True, "the time of its stored scan is not recorded"
        elif now - int(last) > limit:
            stale, why = True, (f"its last scan is older than "
                                f"{'twice its cadence' if interval else 'seven days'}")
        else:
            stale, why = False, None
        inv = (p or {}).get("cluster_inventory")
        counts, counts_why = {}, {}
        for k in ("namespaces", "workloads", "pods", "nodes"):
            if not p:
                counts[k], counts_why[k] = None, "not scanned"
            elif not isinstance(inv, dict):
                counts[k], counts_why[k] = None, ("scanned before the inventory was "
                                                  "stored: scan again")
            else:
                counts[k] = inv["counts"].get(k)
                if counts[k] is None:
                    src = "pods" if k == "workloads" else k
                    counts_why[k] = inv.get("gaps", {}).get(src, "not read")
        sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        cis = 0
        for e in (p or {}).get("finding_catalog", []):
            if e.get("severity") in sev:
                sev[e["severity"]] += 1
            if e.get("status") == "FAIL" and "CIS-K8S" in (e.get("compliance") or {}):
                cis += 1
        paths = (p or {}).get("attack_paths", [])
        if self.state is None:
            alerts = {"detections": None, "incidents": None,
                      "why": "this hub has no detection store"}
        else:
            alerts = self.state.count_cdr_detections(uid, since=since)
        policies = list((p or {}).get("runtime_policies") or [])
        return {
            "scope_uid": uid, "name": s.get("display_name") or uid,
            "distro": (conn.get("trust_binding") or {}).get("distro"),
            "status": conn.get("status"), "health": conn.get("health"),
            "health_detail": conn.get("health_detail"),
            "onboarded_at": conn.get("created_at"),
            "last_scan_at": last,
            "last_scan_status": jobs[0]["status"] if jobs else None,
            "scan_schedule": sched.get("scan_schedule"),
            "next_due_at": sched.get("next_due_at"), "held": sched.get("held"),
            "stale": stale, "stale_reason": why,
            "runner_last_report_at": self._runner_last(uid),
            "counts": counts, "counts_why": counts_why,
            "nodes": (inv or {}).get("nodes") if isinstance(inv, dict) else None,
            "findings": sev if p else None, "cis_failing": cis if p else None,
            "attack_paths": len(paths) if p else None,
            "critical_paths": sum(1 for a in paths if a.get("severity") == "CRITICAL")
            if p else None,
            "alerts": {**alerts, "window_hours": int(window_hours)},
            "policies": {"proposed": len(policies) if p else None, "mode": "audit",
                         "applied": 0},
            "tags": list(tags)}

    # ── one cluster's detail page ────────────────────────────────────────────
    #: The workload hygiene checks the Overview shows as tiles, in order.
    HYGIENE = ("K8S-WL-01", "K8S-WL-02", "K8S-WL-03", "K8S-WL-04", "K8S-WL-05",
               "K8S-WL-06", "K8S-WL-07")
    #: The frameworks the cluster checks are mapped to, as the mapping itself names them.
    CLUSTER_FRAMEWORKS = ("CIS-K8S", "DISA-STIG-K8S")

    @staticmethod
    def _check_states(results: List[dict]) -> Dict[str, str]:
        """check id -> FAIL / PASS / NOT EVALUATED / NOT ESTABLISHED / INFO, from one
        scan's stored rows: any FAIL fails; an INFO "NOT EVALUATED" is not evaluated; a
        WARN is not established; otherwise PASS when anything passed."""
        out: Dict[str, str] = {}
        for r in results:
            cid, st = r.get("check_id"), r.get("status")
            msg = str(r.get("message") or "")
            cur = out.get(cid)
            if st == "FAIL":
                out[cid] = "FAIL"
            elif cur == "FAIL":
                continue
            elif st == "INFO" and msg.startswith("NOT EVALUATED"):
                out[cid] = "NOT EVALUATED"
            elif st == "WARN" and cur != "NOT EVALUATED":
                out[cid] = "NOT ESTABLISHED"
            elif st == "PASS" and cur in (None, "INFO"):
                out[cid] = "PASS"
            elif cur is None:
                out[cid] = "INFO"
        return out

    def cluster_detail(self, scope_uid: str, *, window_hours: int = 24) -> dict:
        """Everything the cluster's detail page shows, read from ONE stored scan and stamped
        with that scan's time (``as_of``), so no two figures can come from different
        scans. A cluster no scan has reached says so; another kind of scope answers that
        it is not a cluster. Figures the scan does not hold carry their reason."""
        from engine import aws_checkdef as D
        head = {**self.scope_fields(scope_uid)}
        if cnapp_ref.provider_of_scope(scope_uid) != "kubernetes" or self.scopes is None:
            return {**head, "applies": False, "scanned": False,
                    "reason": "this scope is not a Kubernetes cluster"}
        if int(window_hours) not in self.CLUSTER_WINDOWS:
            raise ValueError(f"window_hours must be one of {list(self.CLUSTER_WINDOWS)}")
        s = self.scopes.get_scope(scope_uid)
        now = int(self.clock())
        row = self._cluster_row(s, now, int(window_hours),
                                self.scope_tag_store.tags(scope_uid))
        history = self.connection_history(s["connection_id"]) or {"events": [],
                                                                   "events_total": 0,
                                                                   "events_truncated": False}
        p = self.results.get_latest(scope_uid)
        out = {**head, "applies": True, "scanned": bool(p), "as_of": row["last_scan_at"],
               "cluster": row, "history": history}
        if not p:
            return out
        results = list(p.get("results") or [])
        states = self._check_states(results)
        defs = D.for_provider("kubernetes")

        hygiene = []
        for cid in self.HYGIENE:
            d = defs.get(cid)
            rows = [r for r in results if r.get("check_id") == cid]
            fails = [r for r in rows if r.get("status") == "FAIL"]
            tile = {"check_id": cid, "severity": d.severity if d else None,
                    "title": (d.risk.split(". ")[0] + ".") if d else cid}
            if not rows:
                tile.update(failing=None, why="this check is newer than the stored scan: "
                                              "scan again")
            elif states.get(cid) == "NOT EVALUATED":
                tile.update(failing=None, why=str(rows[0].get("message") or ""))
            else:
                tile.update(failing=len(fails), why=None,
                            **capped(sorted({str(r.get("resource")) for r in fails}), 10,
                                     "affected"))
            hygiene.append(tile)

        frameworks = []
        for fw in self.CLUSTER_FRAMEWORKS:
            mapped = sorted(cid for cid, d in defs.items() if fw in (d.compliance or {}))
            if not mapped:
                continue
            count = {"FAIL": 0, "PASS": 0, "NOT EVALUATED": 0, "NOT ESTABLISHED": 0,
                     "not in this scan": 0, "INFO": 0}
            failing = []
            for cid in mapped:
                st = states.get(cid, "not in this scan")
                count[st] = count.get(st, 0) + 1
                if st == "FAIL":
                    failing.append({"check_id": cid, "control": defs[cid].compliance[fw]})
            frameworks.append({"framework": fw, "mapped": len(mapped), "failing": count["FAIL"],
                               "passing": count["PASS"],
                               "not_evaluated": count["NOT EVALUATED"],
                               "not_established": count["NOT ESTABLISHED"],
                               "not_applicable": count["INFO"],
                               "not_in_scan": count["not in this scan"],
                               "failing_checks": failing})

        since = now - int(window_hours) * 3600
        if self.state is None:
            detections = {"items": None, "why": "this hub has no detection store"}
        else:
            items = [d for d in self.state.list_cdr_detections(scope_uid, limit=2000)
                     if int(d.get("last_seen_epoch") or 0) >= since and not d.get("archived")]
            detections = {**capped(items, 20, "items"), "why": None}
        try:
            runner = self.k8s_runner_coverage(scope_uid)
        except Exception as e:                            # noqa: BLE001
            runner = {"state": "unread", "reason": f"{type(e).__name__}: {e}"}
        policies = [{"name": ((x.get("metadata") or {}).get("name")),
                     "namespace": ((x.get("metadata") or {}).get("namespace"))}
                    for x in (p.get("runtime_policies") or []) if isinstance(x, dict)]
        inv = p.get("cluster_inventory")
        out["image_coverage"] = self.image_coverage(scope_uid, inv)
        out.update(
            hygiene=hygiene, frameworks=frameworks,
            runtime={"window_hours": int(window_hours), "detections": detections,
                     "runner": runner,
                     "policies": {"mode": "audit", "applied": 0, "proposed": policies}},
            inventory=inv if isinstance(inv, dict) else None,
            inventory_why=None if isinstance(inv, dict) else
            "scanned before the inventory was stored: scan again")
        return out

    def _cluster_lists(self, key: str, workspace_id, visible, limit: int) -> dict:
        rows, missing, cut = [], [], []
        for s in self._clusters(workspace_id, visible):
            uid = s["scope_uid"]
            p = self.results.get_latest(uid)
            inv = (p or {}).get("cluster_inventory")
            if not p:
                missing.append({"scope_uid": uid, "why": "not scanned"})
                continue
            if not isinstance(inv, dict):
                missing.append({"scope_uid": uid, "why": "scanned before the inventory was "
                                                         "stored: scan again"})
                continue
            if inv.get("gaps", {}).get("pods") and key == "workloads":
                missing.append({"scope_uid": uid, "why": inv["gaps"]["pods"]})
            if inv.get(f"{key}_truncated"):
                cut.append({"scope_uid": uid, "total": inv.get(f"{key}_total")})
            name = s.get("display_name") or uid
            rows.extend({**r, "scope_uid": uid, "cluster": name} for r in inv.get(key, []))
        rows.sort(key=lambda r: (-(r.get("failing") or 0), r["cluster"],
                                 r.get("namespace") or r.get("name") or "",
                                 r.get("name") or ""))
        return {**capped(rows, limit, key), "not_inventoried": missing,
                "cut_by_scan": cut}

    def org_cluster_namespaces(self, *, workspace_id: Optional[str] = None,
                               visible=None) -> dict:
        """Every cluster's namespaces with their pods, workloads and failing results."""
        return self._cluster_lists("namespaces", workspace_id, visible, 2000)

    def org_cluster_workloads(self, *, workspace_id: Optional[str] = None,
                              visible=None) -> dict:
        """Every cluster's workloads (a pod's controller) with their pods and failing
        results."""
        return self._cluster_lists("workloads", workspace_id, visible, 2000)
