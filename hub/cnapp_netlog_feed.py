#!/usr/bin/env python3
"""cnapp_netlog_feed.py — what a scope's firewall and proxy log feed has covered
(AccuKnox parity P7.4).

A customer-side forwarder posts batches of FortiGate, PAN-OS or Squid lines to
``POST /scopes/{uid}/netlog``; ``engine/cnapp_netlog`` reduces each batch to detections,
which the hub stores and ranks with every other detection. Detections are positive
signals, so their absence says nothing on its own: a firewall that saw no attack and a
forwarder that stopped sending look the same in the incident list. This ledger is what
tells them apart. It keeps, per scope, format and feed, the windows the batches declared,
whether each was complete, and how many lines were read, unread and turned into
detections, so ``GET /scopes/{uid}/netlog`` can say how far the feed reaches and where it
has holes.

WHAT IS KEPT, AND WHAT IS NOT
-----------------------------
Counts and windows. Never a line: the batch is reduced in memory and dropped.

COMPLETENESS IS THE FORWARDER'S WORD, AND SAID SO
-------------------------------------------------
As with the Kubernetes audit feed (``cnapp_k8s_audit``), only the forwarder knows whether
it dropped lines. A batch it marks complete is taken at its word, unless the hub itself
could not read a line, found one outside the window, or held detections back, which
makes the batch partial whatever was declared. The latest contiguous run of complete
windows is what the coverage view reports as read.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from hub.cnapp_k8s_audit import CONTIGUITY_SLACK, Segment, latest_complete_run

#: Rows kept per (scope, format, feed). Contiguous complete windows are folded into one
#: row, so this bounds the number of HOLES remembered, not the history covered.
MAX_ROWS_PER_FEED = 500
SOURCE = ("firewall / proxy lines pushed by the customer's forwarder (completeness as the "
          "forwarder declared it, unless the hub could not read every line)")


class NetlogFeedStore:
    """Persistence over a ``cnapp_backend.Backend``: ``netlog_coverage`` (v40)."""

    def __init__(self, backend):
        self._be = backend

    def record(self, scope_uid: str, fmt: str, feed: str, *, start: int, end: int,
               complete: bool, lines: int, unread: int, detections: int,
               received_at: int) -> None:
        """One batch's window. A complete window contiguous with the feed's latest
        complete row extends that row instead of adding one."""
        with self._be.transaction():
            last = self._be.query_one(
                "SELECT id, window_start, window_end, complete FROM netlog_coverage "
                "WHERE scope_uid=? AND format=? AND feed=? "
                "ORDER BY window_end DESC, id DESC LIMIT 1", (scope_uid, fmt, feed))
            if (last is not None and complete and int(last["complete"])
                    and int(last["window_start"]) <= start
                    <= int(last["window_end"]) + CONTIGUITY_SLACK):
                self._be.execute(
                    "UPDATE netlog_coverage SET window_end=?, lines=lines+?, "
                    "unread=unread+?, detections=detections+?, received_at=? WHERE id=?",
                    (max(int(last["window_end"]), int(end)), int(lines), int(unread),
                     int(detections), int(received_at), int(last["id"])))
            else:
                self._be.execute(
                    "INSERT INTO netlog_coverage(scope_uid, format, feed, window_start, "
                    "window_end, complete, lines, unread, detections, received_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (scope_uid, fmt, feed, int(start), int(end), 1 if complete else 0,
                     int(lines), int(unread), int(detections), int(received_at)))
            rows = self._be.query_all(
                "SELECT id FROM netlog_coverage WHERE scope_uid=? AND format=? AND feed=? "
                "ORDER BY window_end DESC, id DESC", (scope_uid, fmt, feed))
            for r in rows[MAX_ROWS_PER_FEED:]:
                self._be.execute("DELETE FROM netlog_coverage WHERE id=?", (int(r["id"]),))

    def coverage(self, scope_uid: str, *, now: int) -> List[dict]:
        """Per (format, feed): the latest contiguous complete run, whether a later batch
        was partial, and the totals over the rows kept."""
        groups: Dict[Tuple[str, str], List[dict]] = {}
        for r in self._be.query_all(
                "SELECT format, feed, window_start, window_end, complete, lines, unread, "
                "detections, received_at FROM netlog_coverage WHERE scope_uid=? "
                "ORDER BY format, feed, window_start", (scope_uid,)):
            groups.setdefault((str(r["format"]), str(r["feed"])), []).append(dict(r))
        return [_feed_view(fmt, feed, rows, now) for (fmt, feed), rows in sorted(groups.items())]


def _feed_view(fmt: str, feed: str, rows: List[dict], now: int) -> dict:
    segs = [Segment(int(r["window_start"]), int(r["window_end"]), bool(r["complete"]))
            for r in rows]
    run = latest_complete_run(segs)
    last_end = max(s.end for s in segs)
    later_partial = run is not None and any((not s.complete) and s.end > run[1]
                                            for s in segs)
    if run is not None and not later_partial:
        state, reason = "read", None
    else:
        state = "partial"
        reason = ("no batch has been complete" if run is None else
                  "a batch after the last complete window was partial, so the feed has "
                  "a hole after it")
    return {"format": fmt, "feed": feed, "state": state, "reason": reason,
            "complete_run": list(run) if run else None,
            "first_window_start": min(s.start for s in segs), "last_window_end": last_end,
            "seconds_since_last_window": max(0, int(now) - last_end),
            "lines": sum(int(r["lines"]) for r in rows),
            "unread": sum(int(r["unread"]) for r in rows),
            "detections": sum(int(r["detections"]) for r in rows),
            "last_received_at": max(int(r["received_at"]) for r in rows),
            # the totals are over the windows kept; a feed with more holes than the cap
            # has forgotten its oldest ones, and says so
            "windows": len(rows), "windows_cap": MAX_ROWS_PER_FEED,
            "source": SOURCE}


def overall(feeds: List[dict]) -> Tuple[str, Optional[str]]:
    """One state for a scope's feeds: unread with none, read only when every feed is."""
    if not feeds:
        return "unread", ("no firewall or proxy lines have been pushed for this scope "
                          "(POST /scopes/{uid}/netlog): an empty incident list here is "
                          "not evidence of anything")
    if all(f["state"] == "read" for f in feeds):
        return "read", None
    return "partial", "; ".join(f"{f['format']}/{f['feed']}: {f['reason']}"
                                for f in feeds if f["state"] != "read")
