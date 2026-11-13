#!/usr/bin/env python3
"""cnapp_audit_feed.py — Azure and Google Cloud audit logs pushed to the hub (AccuKnox
parity P7.1): the batch contract, and the coverage statement that keeps a quiet feed from
reading as a clean one.

A customer-side forwarder (``deploy/cloud-audit``) POSTs batches to
``/scopes/{uid}/cloud-audit``, each naming its ``source`` (``azure-activity``, ``entra``
or ``gcp-audit``), the WINDOW of event time it covers, and whether it holds every record
of that window. The rule packs (``engine/azure_cdr_rules``, ``engine/gcp_cdr_rules``)
turn the batch into detections; the hub stores the verdict rows (``cdr_detections``) and
the window. It stores no record: a record can carry a request body, a token's claim set,
a user agent.

COVERAGE IS A STATEMENT, NOT AN ABSENCE
---------------------------------------
"No detections" is a claim about a window the hub has read. A window no batch covered is a
GAP, and the coverage view lists the gaps by name; a batch the forwarder did not mark
complete is PARTIAL. Completeness is the forwarder's word (only it knows whether it dropped
records), and it is reported as such, the way ``cnapp_k8s_audit`` reports the API-server
audit feed. The windows are kept in that feed's ledger table, ``k8s_audit_coverage``,
under the key ``<scope uid>|<source>`` (no scope uid can contain ``|``,
``cnapp_ref._NATIVE``): no schema change, and the Kubernetes feed, keyed by the bare
scope uid, never sees these rows.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from hub.cnapp_k8s_audit import CONTIGUITY_SLACK, Segment, latest_complete_run

#: provider -> the audit sources a scope of that cloud takes.
SOURCES_BY_PROVIDER: Dict[str, Tuple[str, ...]] = {
    "azure": ("azure-activity", "entra"),
    "gcp": ("gcp-audit",),
}
ALL_SOURCES = frozenset(s for ss in SOURCES_BY_PROVIDER.values() for s in ss)
#: Where each source's records come from, as the coverage statement names it.
FEED = {
    "azure-activity": "Azure Activity Log (and Key Vault AuditEvent) records, pushed by the "
                      "customer's forwarder",
    "entra": "Microsoft Entra sign-in and audit logs, pushed by the customer's forwarder",
    "gcp-audit": "Cloud Audit Logs entries, pushed by the customer's forwarder",
}
_SEP = "|"
#: The coverage view reads at most this many of a feed's most recent windows (a forwarder
#: batching every five minutes declares about this many in two and a half weeks).
MAX_SEGMENTS = 5000


class CloudAuditError(ValueError):
    """A batch the hub cannot accept; the message says why."""


def check_source(provider: str, source: str) -> None:
    """A source belongs to one cloud: an Entra batch posted to a GCP scope would resolve
    onto nothing and read as unmapped noise rather than as the mistake it is."""
    if source not in ALL_SOURCES:
        raise CloudAuditError(f"unknown audit source {source!r} "
                              f"(known: {', '.join(sorted(ALL_SOURCES))})")
    if source not in SOURCES_BY_PROVIDER.get(provider, ()):
        owner = next(p for p, ss in SOURCES_BY_PROVIDER.items() if source in ss)
        raise CloudAuditError(f"audit source {source!r} is a {owner} log; this is a "
                              f"{provider} scope")


#: The bounds the firewall-log feed puts on a declared window (engine/cnapp_netlog), for
#: the same reason: coverage is read off these windows, so one batch must not be able to
#: declare years of it.
MAX_WINDOW_SECONDS = 86_400
CLOCK_SLACK = 300
MAX_BACKFILL_SECONDS = 30 * 86_400
MAX_EPOCH = 4_102_444_800


def check_window(start, end, now: Optional[int] = None) -> None:
    """Refuse a window that is not one. With ``now`` (the hub's clock), also one that ends
    in the future or begins more than MAX_BACKFILL_SECONDS ago: a window years ahead would
    read as fresh coverage for years, hiding a feed that has since gone quiet."""
    if not (isinstance(start, int) and isinstance(end, int)) or isinstance(start, bool) \
            or isinstance(end, bool) or start <= 0 or end < start or end > MAX_EPOCH:
        raise CloudAuditError("window.start and window.end must be epoch seconds, "
                              "start <= end")
    if end - start > MAX_WINDOW_SECONDS:
        raise CloudAuditError(f"a batch's window covers at most {MAX_WINDOW_SECONDS} "
                              f"seconds; split it")
    if now is not None and end > now + CLOCK_SLACK:
        raise CloudAuditError("the window ends in the future by the hub's clock; check "
                              "the forwarder's clock")
    if now is not None and start < now - MAX_BACKFILL_SECONDS:
        raise CloudAuditError(f"the window begins more than "
                              f"{MAX_BACKFILL_SECONDS // 86400} days ago; the hub takes no "
                              f"older backfill")


def _gaps(segments: Sequence[Segment]) -> List[Tuple[int, int]]:
    """The stretches between the earliest and the latest received window that no batch
    covered (wider than the contiguity slack)."""
    out: List[Tuple[int, int]] = []
    end: Optional[int] = None
    for s in sorted(segments, key=lambda s: (s.start, s.end)):
        if end is not None and s.start > end + CONTIGUITY_SLACK:
            out.append((end, s.start))
        end = s.end if end is None else max(end, s.end)
    return out


def assess(source: str, segments: Sequence[Segment]) -> dict:
    """PURE. The coverage statement for one source of one scope, from the windows its
    batches declared: ``unread`` (nothing pushed), ``read`` (the latest contiguous run of
    complete windows, with nothing partial after it) or ``partial``; the gaps between
    received windows; and the sentence a reader needs so "no detections" is never read
    over a window nobody pushed."""
    feed = FEED.get(source, source)
    if not segments:
        return {"source": source, "state": "unread", "start": None, "end": None,
                "batches": 0, "gaps": [], "partial_windows": [],
                "statement": f"No {source} batch has been pushed for this scope. Nothing is "
                             f"established from this feed: an empty detection list here "
                             f"means the hub has not looked, not that nothing happened."}
    run = latest_complete_run(segments)
    later_partial = run is not None and any(
        (not s.complete) and s.end > run[1] for s in segments)
    gaps = _gaps(segments)
    partial = sorted((s.start, s.end) for s in segments if not s.complete)
    first, last = min(s.start for s in segments), max(s.end for s in segments)
    base = {"source": source, "batches": len(segments), "gaps": gaps,
            "partial_windows": partial, "received_from": first, "received_to": last}
    if run is not None and not later_partial:
        return {**base, "state": "read", "start": run[0], "end": run[1],
                "statement": f"Detections from {source} are established over "
                             f"[{run[0]}, {run[1]}]: {feed}, every window of it declared "
                             f"complete by the forwarder (its word, not the hub's). Outside "
                             f"that run, and in each listed gap, nothing was read."}
    why = ("no batch was marked complete" if run is None else
           "a later batch was not marked complete, so the feed has a hole after the last "
           "complete window")
    return {**base, "state": "partial", "start": first, "end": last,
            "statement": f"The {source} feed is partial ({why}). A detection it holds "
                         f"stands; the absence of one proves nothing, in the partial "
                         f"windows or in the listed gaps."}


class CloudAuditStore:
    """The declared windows, per (scope, source), on the ``k8s_audit_coverage`` ledger
    (see the module docstring). Never a record."""

    def __init__(self, backend):
        self._be = backend

    @staticmethod
    def key(scope_uid: str, source: str) -> str:
        if _SEP in scope_uid or _SEP in source:
            raise CloudAuditError("a scope uid or source cannot contain '|'")
        return f"{scope_uid}{_SEP}{source}"

    def record(self, scope_uid: str, source: str, *, start: int, end: int, complete: bool,
               received_at: int) -> None:
        self._be.execute(
            "INSERT INTO k8s_audit_coverage(scope_uid, window_start, window_end, complete, "
            "received_at) VALUES(?,?,?,?,?)",
            (self.key(scope_uid, source), int(start), int(end), 1 if complete else 0,
             int(received_at)))

    def segments(self, scope_uid: str, source: str,
                 limit: int = 0) -> Tuple[List[Segment], int]:
        """The most recent ``limit`` (default MAX_SEGMENTS) declared windows, oldest first,
        and how many there are in all. Older windows are left out of the assessment, which
        can only shorten the run it reports (never lengthen it), and the view says so."""
        key = self.key(scope_uid, source)
        row = self._be.query_one(
            "SELECT COUNT(*) AS n FROM k8s_audit_coverage WHERE scope_uid=?", (key,))
        total = int(dict(row)["n"]) if row else 0
        rows = self._be.query_all(
            "SELECT window_start, window_end, complete FROM k8s_audit_coverage WHERE "
            "scope_uid=? ORDER BY window_end DESC, window_start DESC LIMIT ?",
            (key, int(limit or MAX_SEGMENTS)))
        segs = [Segment(int(r["window_start"]), int(r["window_end"]), bool(r["complete"]))
                for r in rows]
        return sorted(segs, key=lambda s: (s.start, s.end)), total
