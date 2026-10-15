"""cnapp_vulndb_refresh — the OPT-IN "update the vulnerability signature database" orchestrator.

Ties the live-fetch seam (``engine.aws_vulnfeed_fetch``) to the hub's existing hot-swap path:
``cnapp_service`` already accepts ``vuln_bundle`` as a CALLABLE and re-keys its OSV-feed cache
on the records-list identity, so returning a fresh records list from the callable makes the
next scan/enrichment use the new signatures with no restart.

Posture (see engine/aws_vulnfeed_fetch for the full rationale):
  * Constructed ONLY when the deployment opts in (``CNAPP_VULNDB_LIVE_FETCH=1``). When it is
    not, the hub passes no refresher and the whole live-fetch path is dormant — the offline
    signed-bundle flow (``--vuln-db`` / ``CNAPP_VULN_DB``) is untouched and remains the default.
  * The refresh itself is gated at the API as a platform-superadmin action (it reaches the
    internet and updates a platform-global signature DB shared by every workspace).
  * Optional on-disk persistence (+ Ed25519 signature) so a refreshed DB survives a hub
    restart and can be pinned/verified exactly like a build-host bundle.

This module imports NO network primitive itself; the socket lives in aws_vulnfeed_fetch (the
allowlisted egress file). The fetcher is injected, so tests exercise the orchestrator with a
fake fetch and touch no network.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Callable, Optional

from engine import aws_ed25519
from engine import aws_vulnfeed_fetch


class VulnDbRefresher:
    """Holds the current live-fetched vuln bundle + its refresh metadata, and performs a
    refresh on demand. Thread-safe (FastAPI serves sync routes from a threadpool)."""

    def __init__(self, *,
                 sources: Optional[aws_vulnfeed_fetch.FeedSources] = None,
                 ecosystems: Optional[set] = None,
                 out_path: Optional[str] = None,
                 sign_key_hex: Optional[str] = None,
                 fetcher: Optional[Callable[..., aws_vulnfeed_fetch.FetchResult]] = None,
                 clock: Callable[[], float] = time.time):
        self._sources = sources
        self._ecosystems = ecosystems
        self._out_path = out_path or None
        self._sign_key_hex = (sign_key_hex or "").strip() or None
        self._fetch = fetcher or aws_vulnfeed_fetch.fetch_feed
        self._clock = clock
        self._lock = threading.RLock()
        self._current: Optional[dict] = None
        self._manifest: Optional[dict] = None
        self._last_error: Optional[str] = None
        self._refreshing = False
        # Warm-start from a previously persisted feed so a hub restart does not blank the
        # signature DB until the next manual refresh.
        self._load_persisted()

    # ── the seam the service consumes: vuln_bundle=refresher.bundle_callable ──────
    def bundle_callable(self) -> Optional[dict]:
        """Return the current feed dict (or None). Passed as ``vuln_bundle`` to the service,
        which re-keys its OSV cache on ``records`` identity — so a refresh takes effect at the
        next read without a restart."""
        with self._lock:
            return self._current

    # ── refresh ──────────────────────────────────────────────────────────────────
    def refresh(self, *, triggered_by: str = "") -> dict:
        """Fetch all public feeds, swap in the new bundle, persist+sign if configured, and
        return the new status. Raises nothing for a partial fetch (recorded in the manifest);
        raises only if the fetch itself blows up entirely."""
        with self._lock:
            self._refreshing = True
        try:
            result = self._fetch(self._sources, self._ecosystems, now=self._clock)
            manifest = dict(result.manifest)
            manifest["triggered_by"] = triggered_by or ""
            if self._out_path:
                manifest["persisted_to"] = self._persist(result.feed)
            with self._lock:
                self._current = result.feed
                self._manifest = manifest
                self._last_error = None
            return self.status()
        except Exception as e:
            with self._lock:
                self._last_error = str(e)[:500]
            raise
        finally:
            with self._lock:
                self._refreshing = False

    def status(self) -> dict:
        """Current signature-DB state for the UI: counts, when it was last refreshed, per-source
        outcomes, and whether a persisted/signed copy exists. ``enabled`` is always True for a
        constructed refresher (the hub only builds one when live-fetch is opted in)."""
        with self._lock:
            m = dict(self._manifest) if self._manifest else None
            return {
                "enabled": True,
                "refreshing": self._refreshing,
                "has_signatures": self._current is not None,
                "last_error": self._last_error,
                "persist_path": self._out_path,
                "signed": bool(self._sign_key_hex),
                "fetched_at_epoch": (m or {}).get("fetched_at_epoch"),
                "record_count": (m or {}).get("record_count", 0),
                "epss_count": (m or {}).get("epss_count", 0),
                "kev_count": (m or {}).get("kev_count", 0),
                "feed_sha256": (m or {}).get("feed_sha256"),
                "any_source_failed": (m or {}).get("any_source_failed", False),
                "sources": (m or {}).get("sources", []),
                "triggered_by": (m or {}).get("triggered_by", ""),
            }

    # ── persistence (optional) ─────────────────────────────────────────────────────
    def _persist(self, feed: dict) -> str:
        """Write the feed as reproducible compact JSON (+ a detached Ed25519 ``.sig`` and a
        manifest) to ``out_path``. Mirrors scripts/overwatch_vulndb.py so a live-refreshed DB is
        byte-identical in shape to a build-host bundle and verifiable with the same pubkey."""
        data = json.dumps(feed, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("utf-8")
        tmp = self._out_path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, self._out_path)              # atomic swap (never a half-written feed)
        if self._sign_key_hex:
            try:
                seed = bytes.fromhex(self._sign_key_hex)
                sig = aws_ed25519.sign(seed, data)
                with open(self._out_path + ".sig", "w", encoding="utf-8") as fh:
                    fh.write(sig.hex() + "\n")
            except Exception:
                pass                                 # a signing failure must not fail the refresh
        return self._out_path

    def _load_persisted(self) -> None:
        if not self._out_path or not os.path.exists(self._out_path):
            return
        try:
            with open(self._out_path, "rb") as fh:
                feed = json.loads(fh.read().decode("utf-8"))
            if not isinstance(feed, dict):
                return
            self._current = feed
            mpath = self._out_path + ".manifest.json"
            if os.path.exists(mpath):
                with open(mpath, encoding="utf-8") as fh:
                    self._manifest = json.loads(fh.read())
            else:
                self._manifest = {
                    "record_count": len(feed.get("records") or []),
                    "epss_count": len(feed.get("epss") or {}),
                    "kev_count": len(feed.get("kev") or []),
                    "fetched_at_epoch": int(os.path.getmtime(self._out_path)),
                    "sources": [], "any_source_failed": False,
                }
        except Exception as e:
            self._last_error = f"could not load persisted feed: {str(e)[:200]}"


def dormant_status() -> dict:
    """The status a hub without live-fetch reports: the capability exists but is not enabled,
    so the UI can explain how to turn it on rather than showing a broken button."""
    return {
        "enabled": False,
        "refreshing": False,
        "has_signatures": False,
        "last_error": None,
        "fetched_at_epoch": None,
        "record_count": 0, "epss_count": 0, "kev_count": 0,
        "feed_sha256": None, "any_source_failed": False, "sources": [],
        "triggered_by": "",
    }


def from_env(env: Optional[dict] = None,
             fetcher: Optional[Callable[..., aws_vulnfeed_fetch.FetchResult]] = None
             ) -> Optional[VulnDbRefresher]:
    """Build a refresher from environment, or None when live-fetch is NOT opted in.

    Env:
      CNAPP_VULNDB_LIVE_FETCH   "1"/"true" to enable (otherwise returns None).
      CNAPP_VULNDB_OUT          optional path to persist the refreshed feed (survives restart).
      CNAPP_VULNDB_SIGN_KEY     optional Ed25519 private-seed hex to sign the persisted feed.
      CNAPP_VULNDB_OSV_BASE     optional OSV mirror base URL.
      CNAPP_VULNDB_EPSS_URL     optional EPSS mirror URL.
      CNAPP_VULNDB_KEV_URL      optional KEV mirror URL.
    """
    e = env if env is not None else os.environ
    flag = (e.get("CNAPP_VULNDB_LIVE_FETCH") or "").strip().lower()
    if flag not in ("1", "true", "yes", "on"):
        return None
    base = aws_vulnfeed_fetch.FeedSources()
    sources = aws_vulnfeed_fetch.FeedSources(
        osv_base=(e.get("CNAPP_VULNDB_OSV_BASE") or base.osv_base),
        osv_ecosystems=base.osv_ecosystems,
        epss_url=(e.get("CNAPP_VULNDB_EPSS_URL") or base.epss_url),
        kev_url=(e.get("CNAPP_VULNDB_KEV_URL") or base.kev_url),
    )
    return VulnDbRefresher(
        sources=sources,
        out_path=(e.get("CNAPP_VULNDB_OUT") or None),
        sign_key_hex=(e.get("CNAPP_VULNDB_SIGN_KEY") or None),
        fetcher=fetcher,
    )
