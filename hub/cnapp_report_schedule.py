#!/usr/bin/env python3
"""cnapp_report_schedule.py — scheduled report delivery (AccuKnox parity P0.6).

A schedule renders one of the ``engine/cnapp_report`` templates (posture, vulnerability
summary, compliance mapping, pipeline security) as PDF or DOCX, for one account or for
the whole workspace, on a daily, weekly or monthly cadence, and delivers it as an
attachment through an email connector (``cnapp_connectors.REPORT_CARRIERS``).

EXACTLY ONCE PER WINDOW, AT LEAST ONCE ON FAILURE
-------------------------------------------------
A window is the cadence's calendar unit in UTC (a day, an ISO week, a month). The hourly
worker claims a schedule's current window with one compare-and-set UPDATE — only the
process whose UPDATE changed a row sends — so two workers never send the same report
twice. A failed send gives the window back, so the next tick retries it.

NOTHING HERE DECIDES WHAT A REPORT SAYS
---------------------------------------
The report is ``PlatformService.build_report``'s, byte for byte: the same coverage
qualifiers, the same withheld figures with their reasons. An account with no scan is a
``skipped`` delivery with that reason, never an empty report mailed as if it were one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional

CADENCES = ("daily", "weekly", "monthly")
FORMATS = ("pdf", "docx")
STATUSES = ("sending", "sent", "failed", "skipped")
_ID = re.compile(r"^rsch-[0-9a-f]{12}$")

COLS = ["schedule_id", "workspace_id", "name", "template", "fmt", "account_id",
        "connector_id", "cadence", "enabled", "last_window", "last_status", "last_detail",
        "last_sent_at", "created_by", "created_at", "updated_at"]


def window_id(cadence: str, now_epoch: int) -> str:
    """PURE. The calendar window ``now_epoch`` falls in, in UTC."""
    d = datetime.fromtimestamp(int(now_epoch), tz=timezone.utc)
    if cadence == "daily":
        return d.strftime("d%Y%m%d")
    if cadence == "weekly":
        y, w, _ = d.isocalendar()
        return f"w{y}-{w:02d}"
    if cadence == "monthly":
        return d.strftime("m%Y%m")
    raise ValueError(f"unknown cadence {cadence!r}")


@dataclass(frozen=True)
class ReportSchedule:
    schedule_id: str
    workspace_id: str
    name: str
    template: str
    fmt: str
    account_id: Optional[str]          # None: the organisation report over the workspace
    connector_id: str
    cadence: str
    enabled: bool
    last_window: Optional[str] = None
    last_status: Optional[str] = None
    last_detail: Optional[str] = None
    last_sent_at: Optional[int] = None
    created_by: Optional[str] = None
    created_at: int = 0
    updated_at: int = 0

    def view(self) -> dict:
        return {c: getattr(self, c) for c in COLS}


def _hydrate(row) -> Optional[ReportSchedule]:
    if row is None:
        return None
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    return ReportSchedule(**{c: d.get(c) for c in COLS})


class ReportScheduleStore:
    """Persistence over a ``cnapp_backend.Backend`` (table ``report_schedules``)."""

    def __init__(self, backend):
        self._be = backend

    def create(self, sched: ReportSchedule) -> ReportSchedule:
        if not _ID.match(sched.schedule_id):
            raise ValueError("bad schedule id")
        vals = [getattr(sched, c) for c in COLS]
        vals[COLS.index("enabled")] = 1 if sched.enabled else 0
        self._be.execute(f"INSERT INTO report_schedules({','.join(COLS)}) "
                         f"VALUES({','.join(['?'] * len(COLS))})", vals)
        return self.get(sched.schedule_id)

    def get(self, schedule_id: str) -> Optional[ReportSchedule]:
        return _hydrate(self._be.query_one(
            "SELECT * FROM report_schedules WHERE schedule_id=?", (schedule_id,)))

    def list(self, *, workspace_id: Optional[str] = None,
             connector_id: Optional[str] = None) -> List[ReportSchedule]:
        sql, clauses, params = "SELECT * FROM report_schedules", [], []
        if workspace_id is not None:
            clauses.append("workspace_id=?"); params.append(workspace_id)
        if connector_id is not None:
            clauses.append("connector_id=?"); params.append(connector_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY name, schedule_id"
        return [_hydrate(r) for r in self._be.query_all(sql, params)]

    def set_enabled(self, schedule_id: str, enabled: bool, now_epoch: int) -> None:
        self._be.execute("UPDATE report_schedules SET enabled=?, updated_at=? "
                         "WHERE schedule_id=?", (1 if enabled else 0, int(now_epoch), schedule_id))

    def delete(self, schedule_id: str) -> None:
        self._be.execute("DELETE FROM report_schedules WHERE schedule_id=?", (schedule_id,))

    def claim(self, sched: ReportSchedule, window: str, now_epoch: int) -> bool:
        """Claim ``window`` for this schedule. True only for the caller whose UPDATE
        changed the row; a schedule already claimed (or sent) in this window is False."""
        res = self._be.execute(
            "UPDATE report_schedules SET last_window=?, last_status='sending', updated_at=? "
            "WHERE schedule_id=? AND enabled=1 AND (last_window IS NULL OR last_window<>?)",
            (window, int(now_epoch), sched.schedule_id, window))
        return getattr(res, "rowcount", 0) == 1

    def record(self, schedule_id: str, *, status: str, detail: str, now_epoch: int,
               release_window_to: Optional[str] = "__keep__") -> None:
        """Record an outcome. A FAILED send, or one skipped because its connector is
        disabled, gives the window back (``release_window_to`` = the window before the
        claim) so the next tick retries; everything else keeps it."""
        if status not in STATUSES:
            raise ValueError(f"bad status {status!r}")
        sent = int(now_epoch) if status == "sent" else None
        if release_window_to != "__keep__":
            self._be.execute(
                "UPDATE report_schedules SET last_status=?, last_detail=?, last_window=?, "
                "updated_at=? WHERE schedule_id=?",
                (status, (detail or "")[:500], release_window_to, int(now_epoch), schedule_id))
        elif sent is not None:
            self._be.execute(
                "UPDATE report_schedules SET last_status=?, last_detail=?, last_sent_at=?, "
                "updated_at=? WHERE schedule_id=?",
                (status, (detail or "")[:500], sent, int(now_epoch), schedule_id))
        else:
            self._be.execute(
                "UPDATE report_schedules SET last_status=?, last_detail=?, updated_at=? "
                "WHERE schedule_id=?",
                (status, (detail or "")[:500], int(now_epoch), schedule_id))


def summary(results: List[dict]) -> dict:
    """Counts per outcome for a scheduler run (the worker logs it)."""
    out = {s: 0 for s in ("sent", "failed", "skipped")}
    for r in results:
        if r.get("status") in out:
            out[r["status"]] += 1
    out["due"] = len(results)
    return out
