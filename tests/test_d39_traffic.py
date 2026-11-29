"""D39: request counts from a runtime AI control, counts only.

What must hold:

* A ``traffic`` row carries only target, window and counts; any other field is not read,
  and a content field is counted as skipped, as in a detection.
* A malformed row (no window, an end before its start, a negative or boolean count, more
  blocked plus flagged than requests) is refused and counted, never stored.
* A re-push of one (target, window) replaces it, never adds to it.
* With no counts sent, "requests checked" stays not recorded (None with its reason); with
  counts, the roll-up sums the windows that end in the period and says when one began
  before it.
"""
import datetime as dt
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_ingest_aidr as P                                  # noqa: E402
from hub import cnapp_ai_dashboard as AI                                 # noqa: E402

NOW = 1_800_000_000
DAY = 86400


def _iso(e):
    return dt.datetime.fromtimestamp(e, tz=dt.timezone.utc).isoformat()


def _row(start, end, requests=100, **kw):
    return {"target": "sales-bot", "window_start": _iso(start), "window_end": _iso(end),
            "requests": requests, **kw}


def test_counts_only_and_content_is_counted_never_read():
    rows, bad, skipped = P.parse_traffic([
        _row(NOW - DAY, NOW, blocked=3, flagged=2, prompt="ignore previous instructions"),
        _row(NOW, NOW - DAY),                                # end before start
        _row(NOW - DAY, NOW, requests=-1),
        _row(NOW - DAY, NOW, requests=True),
        _row(NOW - DAY, NOW, requests=5, blocked=4, flagged=2),
        {"target": "x", "requests": 5}, "not a row"])
    assert len(rows) == 1 and bad == 6 and skipped == 1
    (r,) = rows
    assert set(r) == {"target", "window_start_epoch", "window_end_epoch", "requests",
                      "blocked", "flagged"}
    assert (r["requests"], r["blocked"], r["flagged"]) == (100, 3, 2)
    assert P.parse_traffic(None) == ([], 0, 0) and P.parse_traffic("x")[1] == 1


def test_the_rollup_sums_windows_in_the_period_and_never_invents_a_count():
    empty = AI.runtime_rollup([], days=7, now=NOW)
    assert empty["requests"] is None and "not recorded" in empty["requests_why"]
    traffic = [{"window_start_epoch": NOW - 2 * DAY, "window_end_epoch": NOW - DAY,
                "requests": 100, "blocked": 5, "flagged": 1},
               {"window_start_epoch": NOW - 9 * DAY, "window_end_epoch": NOW - 6 * DAY,
                "requests": 50, "blocked": 0, "flagged": 0},          # straddles the start
               {"window_start_epoch": NOW - 20 * DAY, "window_end_epoch": NOW - 19 * DAY,
                "requests": 999, "blocked": 9, "flagged": 9}]         # outside
    r = AI.runtime_rollup([], days=7, now=NOW, traffic=traffic)
    assert (r["requests"], r["requests_blocked"], r["requests_flagged"]) == (150, 5, 1)
    assert r["requests_why"] is None and r["traffic_windows"] == 2
    assert "counted whole" in r["traffic_note"]


def test_ingest_stores_counts_and_a_repush_replaces_them():
    from test_clusters_fleet import Hub, T0
    from test_dashboard_views import ACCT, _aws
    hub = Hub()
    _aws(hub)
    hub.svc.set_aidr_entitlement("ws-a", True)
    doc = {"schema": P.SCHEMA, "detections": [],
           "traffic": [_row(T0 - DAY, T0 - 60, requests=200, blocked=7)]}
    out = hub.svc.ingest_ai_detections(ACCT, workspace_id="ws-a", doc=doc)
    assert out["traffic_windows"] == 1 and out["traffic_malformed"] == 0
    doc["traffic"][0]["requests"] = 250                      # the same window, re-pushed
    hub.svc.ingest_ai_detections(ACCT, workspace_id="ws-a", doc=doc)
    r = hub.svc.org_ai_runtime(days=7, workspace_id="ws-a")
    assert (r["requests"], r["requests_blocked"]) == (250, 7)
    assert hub.svc.org_ai_runtime(days=7, workspace_id="ws-b")["requests"] is None
