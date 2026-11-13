#!/usr/bin/env python3
"""cnapp_k8s_audit.py — Kubernetes API-server audit activity pushed to the hub
(AccuKnox parity, follow-up to P0.11).

K8S-KIEM-03 (unused service account) and K8S-KIEM-05 (binding never used) need to know
what the API server saw, and the Kubernetes API does not serve its own audit log. So a
customer-side forwarder (an audit webhook backend, a log shipper, a CronJob over the log
file) POSTs ``audit.k8s.io/v1`` events here in batches, each batch stating the window it
covers and whether it holds EVERY request in that window.

WHAT IS KEPT, AND WHAT IS NOT
-----------------------------
An audit event can carry the request and response objects — a Secret's data, a
ConfigMap, a token — so raw events are NEVER stored. A batch is reduced on arrival
(``engine.k8s_unused.activity_from_events``) to two kinds of fact: "this service account
was used at time t" and "this binding was credited with allowing a request at time t",
plus the window the batch covered. That is all the checks need.

COMPLETENESS IS THE FORWARDER'S WORD, AND SAID SO
-------------------------------------------------
Only the forwarder can know whether it dropped events. A batch marked complete is taken
at its word; the assembled activity is ``read`` only over the latest CONTIGUOUS run of
complete windows, and the check messages name the forwarder as the source of that claim.
Anything else is ``partial``: use it shows stands, absence proves nothing. No feed at all
leaves the checks exactly as they were (pods only, the rest "not established").
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from engine import k8s_unused

#: A batch larger than this is refused (the forwarder splits it), so one request cannot
#: hold the hub's memory hostage.
MAX_EVENTS_PER_BATCH = 50_000
#: Two complete windows closer than this are contiguous (clock skew between batches).
CONTIGUITY_SLACK = 60
SOURCE = ("API-server audit events pushed by the cluster's forwarder (completeness as "
          "the forwarder declared it)")


class AuditBatchError(ValueError):
    """A batch the hub cannot accept; the message says why."""


@dataclass(frozen=True)
class Segment:
    start: int
    end: int
    complete: bool


def _key_sa(ns: str, name: str) -> str:
    return f"{ns}/{name}"


def _key_binding(kind: str, ns: Optional[str], name: str) -> str:
    return f"{kind}/{ns or ''}/{name}"


def _parse_binding(key: str) -> Tuple[str, Optional[str], str]:
    kind, ns, name = key.split("/", 2)
    return kind, (ns or None), name


def reduce_batch(cluster_uid: str, events: Sequence, *, start: int, end: int,
                 complete: bool) -> k8s_unused.AuditActivity:
    """PURE. Validate a batch and reduce it to activity facts. Raises AuditBatchError."""
    if not isinstance(events, (list, tuple)):
        raise AuditBatchError("events must be a list of audit.k8s.io/v1 Event objects")
    if len(events) > MAX_EVENTS_PER_BATCH:
        raise AuditBatchError(f"a batch holds at most {MAX_EVENTS_PER_BATCH} events; "
                              f"split it")
    if not (isinstance(start, int) and isinstance(end, int)) or start <= 0 or end < start:
        raise AuditBatchError("window.start and window.end must be epoch seconds, start <= end")
    return k8s_unused.activity_from_events(cluster_uid, list(events), start=start, end=end,
                                           complete=bool(complete), source=SOURCE)


def latest_complete_run(segments: Iterable[Segment]) -> Optional[Tuple[int, int]]:
    """PURE. The latest contiguous run of complete windows, as (start, end), or None.
    A partial window, or a gap wider than the slack, ends a run."""
    runs: List[Tuple[int, int]] = []
    cur: Optional[List[int]] = None
    for s in sorted(segments, key=lambda s: (s.start, s.end)):
        if not s.complete:
            if cur:
                runs.append((cur[0], cur[1]))
            cur = None
            continue
        if cur is not None and s.start <= cur[1] + CONTIGUITY_SLACK:
            cur[1] = max(cur[1], s.end)
        else:
            if cur:
                runs.append((cur[0], cur[1]))
            cur = [s.start, s.end]
    if cur:
        runs.append((cur[0], cur[1]))
    return max(runs, key=lambda r: r[1]) if runs else None


def assemble(cluster_uid: str, segments: Sequence[Segment],
             service_accounts: Dict[Tuple[str, str], int],
             bindings: Dict[Tuple[str, Optional[str], str], int]) -> k8s_unused.AuditActivity:
    """PURE. The AuditActivity the checks read, from what the hub holds for one cluster."""
    if not segments:
        return k8s_unused.AuditActivity(
            cluster_uid=cluster_uid, state="unread", source=SOURCE,
            reason="no audit events have been pushed for this cluster "
                   "(POST /scopes/{uid}/k8s-audit)")
    run = latest_complete_run(segments)
    later_partial = run is not None and any(
        (not s.complete) and s.end > run[1] for s in segments)
    if run is not None and not later_partial:
        return k8s_unused.AuditActivity(
            cluster_uid=cluster_uid, state="read", start=run[0], end=run[1], source=SOURCE,
            service_accounts=dict(service_accounts), bindings=dict(bindings))
    start = min(s.start for s in segments)
    end = max(s.end for s in segments)
    why = ("no batch was marked complete" if run is None else
           "a later batch was not marked complete, so the log has a hole after "
           "the last complete window")
    return k8s_unused.AuditActivity(
        cluster_uid=cluster_uid, state="partial", start=start, end=end, source=SOURCE,
        service_accounts=dict(service_accounts), bindings=dict(bindings),
        reason=f"the pushed audit log is partial: {why}")


class K8sAuditStore:
    """Persistence over a ``cnapp_backend.Backend``: ``k8s_audit_activity`` (last-seen per
    subject) and ``k8s_audit_coverage`` (the windows batches declared). Never raw events."""

    def __init__(self, backend):
        self._be = backend

    def record(self, scope_uid: str, activity: k8s_unused.AuditActivity, *,
               complete: bool, received_at: int) -> dict:
        facts = ([("sa", _key_sa(ns, name), t)
                  for (ns, name), t in activity.service_accounts.items()]
                 + [("binding", _key_binding(*k), t) for k, t in activity.bindings.items()])
        with self._be.transaction():
            for kind, key, t in facts:
                row = self._be.query_one(
                    "SELECT last_seen FROM k8s_audit_activity WHERE scope_uid=? AND "
                    "subject_kind=? AND subject_key=?", (scope_uid, kind, key))
                if row is None or int(row["last_seen"]) < int(t):
                    self._be.upsert("k8s_audit_activity",
                                    ["scope_uid", "subject_kind", "subject_key", "last_seen"],
                                    ["scope_uid", "subject_kind", "subject_key"], ["last_seen"],
                                    [scope_uid, kind, key, int(t)])
            self._be.execute(
                "INSERT INTO k8s_audit_coverage(scope_uid, window_start, window_end, "
                "complete, received_at) VALUES(?,?,?,?,?)",
                (scope_uid, int(activity.start), int(activity.end), 1 if complete else 0,
                 int(received_at)))
        return {"service_accounts": len(activity.service_accounts),
                "bindings": len(activity.bindings), "window": [activity.start, activity.end],
                "complete": bool(complete)}

    def segments(self, scope_uid: str) -> List[Segment]:
        return [Segment(int(r["window_start"]), int(r["window_end"]), bool(r["complete"]))
                for r in self._be.query_all(
                    "SELECT window_start, window_end, complete FROM k8s_audit_coverage "
                    "WHERE scope_uid=? ORDER BY window_start", (scope_uid,))]

    def activity(self, scope_uid: str, cluster_uid: str) -> k8s_unused.AuditActivity:
        sas: Dict[Tuple[str, str], int] = {}
        bindings: Dict[Tuple[str, Optional[str], str], int] = {}
        for r in self._be.query_all(
                "SELECT subject_kind, subject_key, last_seen FROM k8s_audit_activity "
                "WHERE scope_uid=?", (scope_uid,)):
            if r["subject_kind"] == "sa":
                ns, name = str(r["subject_key"]).split("/", 1)
                sas[(ns, name)] = int(r["last_seen"])
            else:
                bindings[_parse_binding(str(r["subject_key"]))] = int(r["last_seen"])
        return assemble(cluster_uid, self.segments(scope_uid), sas, bindings)
