"""cnapp_threatintel_refresh — keep the hub's threat intelligence current from MISP feeds and
an OpenCTI platform (opt-in, operator-configured, off by default; D33).

The Threat Intel screen read one curated pack shipped with the release, so what it said about
who exploits a CVE was as old as the build. This holds what the configured sources say NOW,
merges it over that pack, and refreshes on demand or on a timer.

THE RULES IT KEEPS
------------------
* **Off unless asked for.** ``from_env`` returns None without ``CNAPP_THREATINTEL_LIVE_FETCH=1``
  and at least one source. An air-gapped hub leaves both unset and keeps the offline pack.
* **A source that fails does not empty the screen.** Each source's last GOOD pull is kept on
  its own. A failed refresh leaves that pull in place, marks the source ``stale`` and says why;
  it never replaces intelligence with nothing, and it never reports a failure as fresh.
* **Every bound is said.** A source's row carries how many events, relationships and
  indicators it read out of how many the source holds.
* **No secret leaves through the status.** A source is described by its name and host. The
  OpenCTI token is read from the environment and travels only in the request header.
* **The persisted copy is a cache, not a signed artefact.** Unlike the vulnerability bundle it
  is not signed: it is written and read only by this hub, under ``CNAPP_THREATINTEL_OUT``.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from typing import Callable, List, Optional

from engine import aws_vulnfeed_fetch
from engine import cnapp_threatfeed
from engine import cnapp_threatfeed_fetch as fetch

FORMAT_VERSION = 1
#: Never refresh more often than this on the timer, whatever the environment says: a public
#: feed is somebody else's server.
MIN_AUTO_MINUTES = 15


def dormant_status() -> dict:
    """What a hub without live threat intelligence reports, so the screen can say how to
    turn it on instead of drawing a button that cannot work."""
    return {"enabled": False, "refreshing": False, "last_error": None, "fetched_at_epoch": None,
            "triggered_by": "", "auto_refresh_minutes": None, "feed_sha256": None,
            "counts": {"cves": 0, "actors": 0, "domains": 0, "cidrs": 0, "hashes": 0},
            "sources": [], "reports": [], "reports_total": 0, "reports_truncated": False,
            "any_source_failed": False}


class ThreatIntelRefresher:
    """Holds each source's last good pull and the feed merged from them. Thread-safe (FastAPI
    serves sync routes from a threadpool, and the timer runs on its own thread)."""

    #: How many report rows the status carries. The total beside them is the true one.
    STATUS_REPORTS = 50

    def __init__(self, sources, *, out_path: Optional[str] = None,
                 fetcher: Optional[Callable[..., dict]] = None,
                 clock: Callable[[], float] = time.time,
                 auto_minutes: Optional[int] = None):
        self._sources = list(sources)
        self._out_path = out_path or None
        self._fetch = fetcher or self._default_fetch
        self._clock = clock
        self._auto_minutes = auto_minutes
        self._lock = threading.RLock()
        self._per_source: dict = {}       # name -> {"feed", "result", "reports", "fetched_at"}
        self._merged: Optional[dict] = None
        self._sha: Optional[str] = None
        self._fetched_at: Optional[int] = None
        self._triggered_by = ""
        self._last_error: Optional[str] = None
        self._refreshing = False
        self._timer: Optional[threading.Timer] = None
        self._load_persisted()

    @staticmethod
    def _default_fetch(sources, **kw) -> dict:
        return fetch.fetch_all(sources, http_get=aws_vulnfeed_fetch.http_get,
                               http_post_json=aws_vulnfeed_fetch.http_post_json, **kw)

    # ── what the service reads ────────────────────────────────────────────────────────
    def feed(self) -> Optional[dict]:
        """The merged raw feed (``aws_threatintel.normalize_feed``'s input), or None before
        any source has ever answered."""
        with self._lock:
            return self._merged

    def feed_sha(self) -> Optional[str]:
        with self._lock:
            return self._sha

    # ── refresh ───────────────────────────────────────────────────────────────────────
    def refresh(self, *, triggered_by: str = "") -> dict:
        """Ask every source again. A source that answers replaces its own last pull; one that
        does not keeps it and is marked stale. Raises nothing for a failed source."""
        with self._lock:
            if self._refreshing:
                return self.status()
            self._refreshing = True
        try:
            now = int(self._clock())
            pulls = []
            for src in self._sources:
                try:
                    got = self._fetch([src])
                except Exception as e:                # noqa: BLE001 - recorded per source
                    got = {"feed": cnapp_threatfeed.empty_feed(), "reports": [],
                           "sources": [{"name": src.name, "kind": src.kind,
                                        "host": fetch.host_of(src.url), "ok": False,
                                        "detail": (str(e) or type(e).__name__)[:300],
                                        "cves": 0, "indicators": 0}]}
                pulls.append((src, got))
            with self._lock:
                for src, got in pulls:
                    result = dict((got.get("sources") or [{}])[0])
                    held = self._per_source.get(src.name)
                    if result.get("ok") and result.get("partial") and held is not None \
                            and held.get("fetched_at") is not None and not held.get("partial"):
                        # Part of the source could not be read. Stored, it replaced the last
                        # full pull: a failed relationships query erased every CVE the source
                        # held, and the row read green (review 2026-11-22 follow-up, TF-2).
                        # D33: a source that fails keeps its last good pull.
                        held["failed"] = ("the latest pull was partial (" +
                                          str(result.get("detail") or "")[:240] +
                                          "); the last full pull is kept")
                        continue
                    if result.get("ok"):
                        self._per_source[src.name] = {
                            "partial": bool(result.get("partial")),
                            "feed": got.get("feed") or cnapp_threatfeed.empty_feed(),
                            "reports": list(got.get("reports") or []),
                            "result": result, "fetched_at": now, "failed": None}
                    else:
                        held = self._per_source.get(src.name)
                        if held is None:
                            self._per_source[src.name] = {
                                "feed": cnapp_threatfeed.empty_feed(), "reports": [],
                                "result": result, "fetched_at": None,
                                "failed": result.get("detail") or "the source did not answer"}
                        else:
                            held["failed"] = result.get("detail") or "the source did not answer"
                self._rebuild()
                # "Last refreshed" is the last time a source answered. Set on every
                # attempt, it read "just now" over a 30-day-old pull when every source
                # had failed (review 2026-11-22 follow-up, TF-5). The attempt is kept apart.
                self._attempted_at = now
                if any(self._per_source.get(s.name, {}).get("fetched_at") == now
                       for s, _g in pulls):
                    self._fetched_at = now
                self._triggered_by = triggered_by or ""
                self._last_error = self._persist() if self._out_path else None
            return self.status()
        finally:
            with self._lock:
                self._refreshing = False

    def _rebuild(self) -> None:
        feeds = [self._per_source[s.name]["feed"] for s in self._sources if s.name in self._per_source]
        merged = cnapp_threatfeed.merge_raw(feeds)
        self._merged = merged if self._per_source else None
        data = json.dumps(merged, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self._sha = hashlib.sha256(data).hexdigest()

    # ── status ────────────────────────────────────────────────────────────────────────
    def _source_rows(self) -> List[dict]:
        rows = []
        for src in self._sources:
            held = self._per_source.get(src.name)
            base = {"name": src.name, "kind": src.kind, "host": fetch.host_of(src.url)}
            if held is None:
                rows.append({**base, "provenance": "never fetched", "ok": True, "detail": "",
                             "fetched_at_epoch": None, "cves": 0, "indicators": 0})
                continue
            r = held["result"]
            failed = held.get("failed")
            feed = held["feed"]
            rows.append({
                **base,
                # `stale`: this is the last good pull, and the latest attempt failed
                "provenance": ("unavailable" if held["fetched_at"] is None
                               else "stale" if failed
                               else "partial" if held.get("partial")
                               else held.get("provenance", "live")),
                # a partial pull with nothing better held is shown, and is not "ok"
                "ok": not failed and not held.get("partial"),
                "detail": (f"the last attempt failed: {failed}" if failed and held["fetched_at"]
                           else failed or r.get("detail", "")),
                "last_good_detail": r.get("detail", "") if held["fetched_at"] else "",
                "fetched_at_epoch": held["fetched_at"],
                "cves": len(feed.get("cve") or {}),
                "indicators": sum(len(v) for v in (feed.get("ioc") or {}).values()),
                "skipped": r.get("skipped") or {},
                "unparsed_patterns": r.get("unparsed_patterns", 0),
            })
        return rows

    def status(self) -> dict:
        with self._lock:
            merged = self._merged or cnapp_threatfeed.empty_feed()
            reports = sorted((r for s in self._sources if s.name in self._per_source
                              for r in self._per_source[s.name]["reports"]),
                             key=lambda r: (-int(r.get("timestamp") or 0), r.get("title") or ""))
            actors = {a for e in merged["cve"].values() for a in e.get("actors") or []}
            rows = self._source_rows()
            return {
                "enabled": True, "refreshing": self._refreshing, "last_error": self._last_error,
                "fetched_at_epoch": self._fetched_at, "triggered_by": self._triggered_by,
                "attempted_at_epoch": getattr(self, "_attempted_at", None),
                "auto_refresh_minutes": self._auto_minutes, "feed_sha256": self._sha,
                "persist_path": self._out_path,
                "counts": {"cves": len(merged["cve"]), "actors": len(actors),
                           "domains": len(merged["ioc"]["domains"]),
                           "cidrs": len(merged["ioc"]["cidrs"]),
                           "hashes": len(merged["ioc"]["hashes"])},
                "sources": rows,
                "any_source_failed": any(not r["ok"] for r in rows),
                # a cut list says so: the newest STATUS_REPORTS of reports_total
                "reports": reports[:self.STATUS_REPORTS], "reports_total": len(reports),
                "reports_truncated": len(reports) > self.STATUS_REPORTS,
            }

    # ── persistence: a restart does not blank the screen until the next refresh ──────
    def _persist(self) -> Optional[str]:
        """Write the per-source pulls. Returns the error text on failure, else None."""
        try:
            doc = {"format_version": FORMAT_VERSION, "fetched_at_epoch": self._fetched_at,
                   "triggered_by": self._triggered_by, "per_source": self._per_source}
            tmp = self._out_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            os.replace(tmp, self._out_path)
            return None
        except Exception as e:                        # noqa: BLE001
            return f"the refreshed intelligence is held in memory only; it could not be saved: {e}"[:500]

    def _load_persisted(self) -> None:
        if not self._out_path or not os.path.exists(self._out_path):
            return
        try:
            with open(self._out_path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            if doc.get("format_version") != FORMAT_VERSION or not isinstance(doc.get("per_source"), dict):
                raise ValueError("not a threat-intelligence cache this hub wrote")
            names = {s.name for s in self._sources}
            # a source the operator removed is dropped with its intelligence
            for name, held in doc["per_source"].items():
                if name in names and isinstance(held, dict) and isinstance(held.get("feed"), dict):
                    self._per_source[name] = {
                        "feed": held["feed"], "reports": list(held.get("reports") or []),
                        "result": dict(held.get("result") or {}),
                        "fetched_at": held.get("fetched_at"), "failed": held.get("failed"),
                        "provenance": "persisted"}
            self._fetched_at = doc.get("fetched_at_epoch")
            self._triggered_by = doc.get("triggered_by") or ""
            if self._per_source:
                self._rebuild()
        except Exception as e:                        # noqa: BLE001 - a bad cache is not fatal
            self._per_source = {}
            self._last_error = f"the saved intelligence could not be read and was ignored: {e}"[:500]

    # ── the timer ─────────────────────────────────────────────────────────────────────
    def start_auto(self) -> bool:
        """Refresh every ``auto_minutes`` on a daemon thread. Returns whether it started."""
        if not self._auto_minutes or self._auto_minutes < MIN_AUTO_MINUTES:
            return False

        def tick() -> None:
            try:
                self.refresh(triggered_by="schedule")
            except Exception as e:                    # noqa: BLE001 - the timer never dies
                with self._lock:
                    self._last_error = (str(e) or type(e).__name__)[:500]
            finally:
                self._arm(tick)

        self._arm(tick, first=True)
        return True

    def _arm(self, tick, first: bool = False) -> None:
        # the first run is soon after start when nothing is held yet, else a full interval
        delay = 20.0 if (first and not self._per_source) else float(self._auto_minutes) * 60.0
        t = threading.Timer(delay, tick)
        t.daemon = True
        t.start()
        self._timer = t


def _int(value, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def sources_from_env(e) -> list:
    """The sources an environment names.

      CNAPP_THREATINTEL_MISP_FEEDS      one or more MISP feed directory URLs, separated by
                                        commas. ``name=url`` names one (the name may hold
                                        spaces); a bare URL is named after its host.
      CNAPP_THREATINTEL_MISP_MAX_EVENTS how many of each feed's newest events to read (50).
      CNAPP_THREATINTEL_OPENCTI_URL     the platform's base URL (``/graphql`` is appended).
      CNAPP_THREATINTEL_OPENCTI_TOKEN   its API token. Never logged or returned.
      CNAPP_THREATINTEL_OPENCTI_NAME    what to call it on screen ("OpenCTI").
    """
    out: list = []
    max_events = _int(e.get("CNAPP_THREATINTEL_MISP_MAX_EVENTS"),
                      fetch.DEFAULT_MISP_MAX_EVENTS, 1, 2000)
    seen = set()
    items: list = []
    for chunk in (e.get("CNAPP_THREATINTEL_MISP_FEEDS") or "").replace("\n", ",").split(","):
        chunk = chunk.strip()
        name, sep, url = chunk.partition("=")
        if sep and url.strip().lower().startswith("http"):
            items.append((name.strip(), url.strip()))        # "CIRCL OSINT=https://..."
        else:
            items.extend(("", u) for u in chunk.split())     # bare URLs, space separated
    for name, url in items:
        if not url.lower().startswith("https://"):
            continue                                  # https only; the fetch would refuse it
        name = (name.strip() or f"MISP feed ({fetch.host_of(url)})")
        if name in seen:
            name = f"{name} {len(seen) + 1}"
        seen.add(name)
        out.append(fetch.MispFeed(name=name, url=url, max_events=max_events))
    octi = (e.get("CNAPP_THREATINTEL_OPENCTI_URL") or "").strip()
    if octi.lower().startswith("https://"):
        # Sources are held by name, so the platform's name must not be a feed's: a MISP
        # feed named "OpenCTI" and the platform shared one slot, and one source's
        # intelligence was lost (review 2026-11-22 follow-up, TF-6).
        oname = (e.get("CNAPP_THREATINTEL_OPENCTI_NAME") or "OpenCTI").strip() or "OpenCTI"
        if oname in seen:
            oname = f"{oname} (OpenCTI)" if f"{oname} (OpenCTI)" not in seen else f"{oname} {len(seen) + 1}"
        out.append(fetch.OpenCti(
            name=oname,
            url=octi, token=(e.get("CNAPP_THREATINTEL_OPENCTI_TOKEN") or "").strip(),
            max_relationships=_int(e.get("CNAPP_THREATINTEL_OPENCTI_MAX_RELATIONSHIPS"),
                                   fetch.DEFAULT_OPENCTI_MAX_RELATIONSHIPS, 1, 50000),
            max_indicators=_int(e.get("CNAPP_THREATINTEL_OPENCTI_MAX_INDICATORS"),
                                fetch.DEFAULT_OPENCTI_MAX_INDICATORS, 1, 200000)))
    return out


def from_env(env: Optional[dict] = None,
             fetcher: Optional[Callable[..., dict]] = None) -> Optional[ThreatIntelRefresher]:
    """A refresher built from the environment, or None when live threat intelligence is not
    opted into (no flag, or no source).

      CNAPP_THREATINTEL_LIVE_FETCH       "1"/"true" to enable.
      CNAPP_THREATINTEL_OUT              where to keep the last pulls across a restart.
      CNAPP_THREATINTEL_REFRESH_MINUTES  refresh on a timer this often (at least 15); unset
                                         or 0 means only when an administrator asks.
    and the sources of ``sources_from_env``.
    """
    e = env if env is not None else os.environ
    if (e.get("CNAPP_THREATINTEL_LIVE_FETCH") or "").strip().lower() not in ("1", "true", "yes", "on"):
        return None
    sources = sources_from_env(e)
    if not sources:
        return None
    minutes = _int(e.get("CNAPP_THREATINTEL_REFRESH_MINUTES"), 0, 0, 7 * 24 * 60)
    return ThreatIntelRefresher(
        sources, out_path=(e.get("CNAPP_THREATINTEL_OUT") or None), fetcher=fetcher,
        auto_minutes=(max(MIN_AUTO_MINUTES, minutes) if minutes else None))
