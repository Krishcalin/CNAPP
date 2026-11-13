#!/usr/bin/env python3
"""cnapp_k8s_runner.py — what a cluster's in-cluster runner pushed, kept reduced (AccuKnox
parity P2.4, with P5.7).

The runner (``deploy/helm/overwatch-cluster-runner``) POSTs to
``/scopes/{uid}/k8s-runner`` on the ``ingest`` tier; it is the only direction traffic
flows. ``engine.k8s_runner.reduce_batch`` rebuilds each batch field by field from an
allowlist before anything is stored, and this store keeps the LATEST report per
(scope, kind, subject): a node's report replaces its previous one, so the hub holds
one current picture per cluster rather than a growing log.

A batch is refused (the API's 400) when it does not parse, names another cluster, or
exceeds a bound; a refused batch leaves nothing behind. The scan reads ``facts`` (an
``engine.k8s_runner.RunnerFacts``) assembled as of the worker's clock.
"""
from __future__ import annotations

import json
from typing import List

from engine import k8s_runner


class K8sRunnerStore:
    """Persistence over a ``cnapp_backend.Backend`` (``k8s_runner_reports``, schema v45)."""

    def __init__(self, backend):
        self._be = backend

    def record(self, scope_uid: str, report: k8s_runner.Report, *, received_at: int) -> dict:
        facts = json.dumps(report.facts, sort_keys=True, separators=(",", ":"))
        bound = {"node": k8s_runner.MAX_NODES, "image": k8s_runner.MAX_IMAGES}.get(report.kind)
        with self._be.transaction():
            # A report older than the longest freshness window can never be used again
            # (``assemble`` judges on received_at): drop it, or every image digest the
            # cluster ever ran stays stored and is read by every scan.
            self._be.execute(
                "DELETE FROM k8s_runner_reports WHERE scope_uid=? AND received_at<?",
                (scope_uid, int(received_at) - k8s_runner.MAX_FRESH))
            if bound is not None and self._be.query_one(
                    "SELECT 1 AS held FROM k8s_runner_reports WHERE scope_uid=? AND kind=? "
                    "AND subject=?", (scope_uid, report.kind, report.subject)) is None:
                held = int(self._be.scalar(
                    "SELECT COUNT(*) FROM k8s_runner_reports WHERE scope_uid=? AND kind=?",
                    (scope_uid, report.kind)) or 0)
                if held >= bound:
                    raise k8s_runner.RunnerBatchError(
                        f"the hub already holds {bound} {report.kind} reports for this "
                        f"cluster, its bound; this one is not kept")
            self._be.upsert(
                "k8s_runner_reports",
                ["scope_uid", "kind", "subject", "node_ip", "window_start", "window_end",
                 "interval_s", "complete", "facts_json", "received_at"],
                ["scope_uid", "kind", "subject"],
                ["node_ip", "window_start", "window_end", "interval_s", "complete",
                 "facts_json", "received_at"],
                [scope_uid, report.kind, report.subject, report.node or None,
                 int(report.window_start), int(report.window_end), int(report.interval),
                 1 if report.complete else 0, facts, int(received_at)])
        return {"kind": report.kind, "subject": report.subject,
                "window": [report.window_start, report.window_end],
                "complete": report.complete, "stored_bytes": len(facts)}

    def reports(self, scope_uid: str) -> List[k8s_runner.Report]:
        out = []
        for r in self._be.query_all(
                "SELECT kind, subject, node_ip, window_start, window_end, interval_s, complete, "
                "facts_json, received_at FROM k8s_runner_reports WHERE scope_uid=? "
                "ORDER BY kind, subject", (scope_uid,)):
            try:
                facts = json.loads(r["facts_json"])
            except (TypeError, ValueError):
                continue                      # an unreadable row is no report, never a clean one
            out.append(k8s_runner.Report(
                kind=str(r["kind"]), subject=str(r["subject"]),
                window_start=int(r["window_start"]), window_end=int(r["window_end"]),
                interval=int(r["interval_s"]), complete=bool(r["complete"]),
                facts=facts if isinstance(facts, dict) else {}, node=str(r["node_ip"] or ""),
                received_at=int(r["received_at"])))
        return out

    def facts(self, scope_uid: str, now: int) -> k8s_runner.RunnerFacts:
        return k8s_runner.assemble(self.reports(scope_uid), now)
