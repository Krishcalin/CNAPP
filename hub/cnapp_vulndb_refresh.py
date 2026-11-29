"""cnapp_vulndb_refresh - the OPT-IN "update the vulnerability signature database" orchestrator.

Ties the live-fetch seam (``engine.aws_vulnfeed_fetch``) to the hub's existing hot-swap path:
``cnapp_service`` already accepts ``vuln_bundle`` as a CALLABLE and re-keys its OSV-feed cache
on the records-list identity, so returning a fresh records list from the callable makes the
next scan/enrichment use the new signatures with no restart.

Posture (see engine/aws_vulnfeed_fetch for the full rationale):
  * Constructed ONLY when the deployment opts in (``CNAPP_VULNDB_LIVE_FETCH=1``). When it is
    not, the hub passes no refresher and the whole live-fetch path is dormant - the offline
    signed-bundle flow (``--vuln-db`` / ``CNAPP_VULN_DB``) is untouched and remains the default.
  * The refresh itself is gated at the API as a platform-superadmin action (it reaches the
    internet and updates a platform-global signature DB shared by every workspace).
  * Optional on-disk persistence (+ Ed25519 signature) so a refreshed DB survives a hub
    restart and can be pinned/verified exactly like a build-host bundle. With signing
    configured the warm start VERIFIES the persisted feed against the pinned public key and
    refuses it on a missing or bad signature, and ``status()["signed"]`` is True only for a
    signature that holds (review R-35).

Feed catalogue + per-feed refresh
---------------------------------
The signature DB is assembled from three independent public feeds (CISA KEV, FIRST.org EPSS,
and the OSV advisory archives). ``status()`` reports each one as its own catalogue row - name,
provider, licence, record count, freshness and provenance - and ``refresh(only={...})`` can
update just one of them (the small KEV catalog refreshes in a second; the heavy OSV archives
need not be re-pulled to do it). This mirrors the per-feed "Update" control the console shows.

How the feed is held
--------------------
A persisted feed is read through an on-disk index (``engine/cnapp_vulnstore``) built beside
the JSON, so the OSV records and the NVD map stay on disk and are read per query. The whole
feed parsed into memory is about four times its size on disk, in the hub and in every worker.
``status()["store"]`` says which of the two a hub is doing and, for "memory", why. The feed is
held in memory when there is no ``out_path``, when the index cannot be built or read, when
the JSON has a shape the index does not hold, and on a hub that verifies its feed against a
pinned key (the signature covers the JSON, not the index). In none of these is an unreadable
index read as an empty feed.

This module imports NO network primitive itself; the socket lives in aws_vulnfeed_fetch (the
allowlisted egress file). The fetcher is injected, so tests exercise the orchestrator with a
fake fetch and touch no network.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from typing import Callable, Optional

from engine import aws_ed25519
from engine import aws_vulndb
from engine import aws_vulnfeed_fetch
from engine import cnapp_vulnstore


# -- the feed catalogue: static facts about each public feed, grouped for the console ----------
# Each entry is a logical feed the matcher consumes. record_count / freshness / provenance are
# filled in at runtime from the live or persisted bundle; everything else is fixed metadata the
# UI renders even when the feed has never been fetched (so the screen is never a blank table).
FEED_CATALOG = [
    {
        "key": "kev",
        "name": "CISA Known Exploited Vulnerabilities",
        "provider": "Cybersecurity & Infrastructure Security Agency (CISA)",
        "description": "Flags which CVEs across all feeds are actively exploited in the wild.",
        "licence": "U.S. Government work - public domain",
        "group": "Cross-cutting (exploitation & scoring)",
    },
    {
        "key": "epss",
        "name": "FIRST EPSS scores",
        "provider": "FIRST.org Exploit Prediction Scoring System",
        "description": "Probability each CVE will be exploited in the next 30 days; prioritises matches.",
        "licence": "Creative Commons Attribution (CC BY 4.0)",
        "group": "Cross-cutting (exploitation & scoring)",
    },
    {
        "key": "nvd",
        "name": "NVD recent CVEs",
        "provider": "NIST National Vulnerability Database (CVE API 2.0)",
        "description": "CVSS vectors, CWE and descriptions that enrich matched CVEs. Paged via the CVE API 2.0; set CNAPP_VULNDB_NVD_API_KEY to lift the request rate (50/30s vs 5/30s).",
        "licence": "U.S. Government work - public domain",
        "group": "Cross-cutting (exploitation & scoring)",
    },
    {
        "key": "cwe",
        "name": "MITRE CWE weakness catalogue",
        "provider": "MITRE Common Weakness Enumeration (CWE List, comprehensive view 2000)",
        "description": "Weakness names and descriptions behind the CWE ids findings carry (e.g. CWE-89).",
        "licence": "MITRE CWE Terms of Use (free to use with attribution)",
        "group": "Cross-cutting (exploitation & scoring)",
    },
    {
        "key": "osv",
        "name": "OSV vulnerability database",
        "provider": "OSV.dev (open-source vulnerability database)",
        "description": "Linux distro + language-ecosystem advisories; matched against installed package versions.",
        "licence": "Creative Commons Attribution (CC BY 4.0)",
        "group": "Software & OS advisories",
    },
]

# The count field on the aggregate manifest that reports each logical feed's size.
_COUNT_KEY = {"kev": "kev_count", "epss": "epss_count", "osv": "record_count",
              "nvd": "nvd_count", "cwe": "cwe_count"}


def _catalog_rows(runtime: Optional[dict] = None) -> list:
    """Merge the static catalogue with per-feed runtime metadata (``runtime[key] -> meta``).
    Always returns one row per catalogue feed, so the console renders the full table whether or
    not anything has been fetched."""
    runtime = runtime or {}
    rows = []
    for cat in FEED_CATALOG:
        m = runtime.get(cat["key"], {})
        rows.append({
            **cat,
            "record_count": int(m.get("record_count", 0)),
            "fetched_at_epoch": m.get("fetched_at_epoch"),
            "provenance": m.get("provenance", "unavailable"),
            "ok": bool(m.get("ok", True)),
            "detail": m.get("detail", ""),
        })
    return rows


class VulnDbRefresher:
    """Holds the current live-fetched vuln bundle + its refresh metadata, and performs a
    refresh on demand (all feeds, or a single one via ``only``). Thread-safe (FastAPI serves
    sync routes from a threadpool)."""

    def __init__(self, *,
                 sources: Optional[aws_vulnfeed_fetch.FeedSources] = None,
                 ecosystems: Optional[set] = None,
                 out_path: Optional[str] = None,
                 sign_key_hex: Optional[str] = None,
                 pubkey: Optional[str] = None,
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
        self._feeds: dict = {}                 # per logical feed -> runtime metadata
        self._feed_sha256: Optional[str] = None
        self._fetched_at: Optional[int] = None
        self._triggered_by: str = ""
        self._any_source_failed: bool = False
        self._sources_detail: list = []        # last manifest's per-source list (back-compat)
        self._last_error: Optional[str] = None
        self._refreshing = False
        # True only while the bundle held carries a signature that holds: verified against the
        # pinned key on warm start, or signed by this hub with the pinned key when persisted.
        # It used to be ``bool(sign_key_hex)``, which reported a tampered, unverified or
        # never-signed feed as signed (review R-35).
        self._signed = False
        # How the bundle is held: "indexed" (read on demand from the SQLite index beside
        # the persisted feed, engine/cnapp_vulnstore) or "memory" (parsed whole), and why.
        self._store_mode: Optional[str] = None
        self._store_detail: str = ""
        #: the index file the warm start opened (a Windows generation, or the index)
        self._indexed_path: str = ""
        self._pin, self._signing_key_pub, self._key_error = self._resolve_keys(pubkey)
        # Signing is configured (a seed or a pinned key): a persisted feed must then verify
        # before it is loaded, so nothing on disk is trusted on the strength of a file write.
        self._verify_required = bool(self._sign_key_hex or (pubkey or "").strip())
        self._last_error = self._key_error
        # Warm-start from a previously persisted feed so a hub restart does not blank the
        # signature DB until the next manual refresh.
        self._load_persisted()

    def _resolve_keys(self, pubkey_spec: Optional[str]):
        """The PINNED public key a persisted feed must verify against, the public half of the
        signing seed, and the configuration problem with them (or None).

        The pin is ``CNAPP_VULNDB_PUBKEY`` when the operator gives one (a hex key or a ``.pub``
        path, parsed by ``aws_vulndb.resolve_pubkey`` exactly as ``--vuln-db-pubkey`` is), else
        the public half of ``CNAPP_VULNDB_SIGN_KEY``: the hub verifies what it signed itself."""
        spec = (pubkey_spec or "").strip() or None
        pinned = aws_vulndb.resolve_pubkey(spec) if spec else None
        if pinned is not None and len(pinned) != 32:
            pinned = None
        own = None
        problems = []
        if spec and pinned is None:
            problems.append("CNAPP_VULNDB_PUBKEY does not resolve to a 32-byte Ed25519 public "
                            "key (need 64 hex characters or a readable .pub file)")
        if self._sign_key_hex:
            try:
                own = aws_ed25519.publickey(bytes.fromhex(self._sign_key_hex))
            except Exception:
                problems.append("CNAPP_VULNDB_SIGN_KEY is not a 32-byte Ed25519 seed in hex, "
                                "so nothing this hub persists can be signed")
        if pinned is not None and own is not None and own != pinned:
            problems.append("CNAPP_VULNDB_SIGN_KEY does not match CNAPP_VULNDB_PUBKEY: a feed "
                            "this hub signs would be rejected at its next start")
        pin = pinned if spec else own
        return pin, own, ("; ".join(problems) or None)

    def last_applied(self) -> set:
        """The logical feeds the most recent refresh actually replaced (a feed whose
        fetch failed or came back empty is not in it). Empty before any refresh."""
        with self._lock:
            return set(getattr(self, "_last_applied", ()) or ())

    # -- the seam the service consumes: vuln_bundle=refresher.bundle_callable --------
    def bundle_callable(self) -> Optional[dict]:
        with self._lock:
            return self._current

    # -- refresh (all feeds, or a single one) --------------------------------------
    def refresh(self, *, triggered_by: str = "", only: Optional[set] = None) -> dict:
        """Fetch the requested public feed(s), swap/merge the new bundle, persist+sign if
        configured, and return the new status. ``only`` (a subset of the logical feeds:
        kev, epss, osv, nvd, cwe) refreshes just those feeds and merges them onto the current
        bundle; the default refreshes all of them. Raises nothing for a partial fetch (recorded per source); raises
        only if the fetch itself blows up entirely."""
        want = {f.lower() for f in only} if only else None
        if want is not None:
            bad = want - set(aws_vulnfeed_fetch.LOGICAL_FEEDS)
            if bad or not want:
                raise ValueError(f"unknown feed(s): {sorted(bad) or '(none given)'}")
        with self._lock:
            self._refreshing = True
        try:
            # Full refresh calls the fetcher with its historical signature (no ``only`` kwarg),
            # so an injected fetcher that predates per-feed refresh keeps working unchanged.
            if want is None:
                result = self._fetch(self._sources, self._ecosystems, now=self._clock)
            else:
                result = self._fetch(self._sources, self._ecosystems, only=want, now=self._clock)
            with self._lock:
                self._apply(result, want)
                self._triggered_by = triggered_by or ""
                # A fresh fetch held only in memory carries no signature; a persisted one is
                # signed only if _persist says so, and its failure is the error the UI shows.
                self._signed = False
                self._last_error = self._persist() if self._out_path else None
                held = self._current
            # Outside the lock (it reads the feed back from disk): hand the records to the
            # index, so the hub does not hold the whole feed in memory until its next start.
            self._index_current(held)
            return self.status()
        except Exception as e:
            with self._lock:
                self._last_error = str(e)[:500]
            raise
        finally:
            with self._lock:
                self._refreshing = False

    def _apply(self, result, want: Optional[set]) -> None:
        """Install a fetch result. A full fetch replaces the bundle; a per-feed fetch merges
        the refreshed component(s) onto the current bundle and keeps the rest.

        NON-REGRESSIVE: a feed whose fetch came back EMPTY (a failure, a timeout, or a truncated
        page - NVD's large pages do this intermittently) keeps the data already held rather than
        erasing it. Only a feed that returned usable data replaces the current component and has
        its per-feed metadata (count/freshness/provenance) refreshed."""
        manifest = dict(result.manifest or {})
        new = result.feed or {}
        cur = self._current or {"records": [], "epss": {}, "kev": [], "exploits": [],
                                "nvd": {}, "cwe": {}}
        comp_key = {"osv": "records", "epss": "epss", "kev": "kev", "nvd": "nvd", "cwe": "cwe"}
        applied: set = set()

        def _pick(key):
            ck = comp_key[key]
            in_scope = (want is None) or (key in want)
            nv = new.get(ck)
            if in_scope and nv:                 # fetched something usable -> take it
                applied.add(key)
                return nv
            return cur.get(ck)                  # not fetched, or empty/failed -> keep current

        merged = aws_vulndb.assemble(
            _pick("osv"), _pick("epss"), _pick("kev"), cur.get("exploits", []),
            nvd=_pick("nvd"), cwe=_pick("cwe"))
        self._current = merged
        indexed = getattr(merged.get("records"), "stored", False)
        self._store_mode = "indexed" if indexed else "memory"
        self._store_detail = "refreshed; the new feed is not indexed yet"
        self._last_applied = set(applied)
        # The digest of the canonical form, taken a piece at a time: the same bytes
        # json.dumps gives, without a second copy of the feed in memory.
        digest = hashlib.sha256()
        for chunk in cnapp_vulnstore.canonical_chunks(merged):
            digest.update(chunk)
        self._feed_sha256 = digest.hexdigest()
        self._fetched_at = int(manifest.get("fetched_at_epoch") or self._clock() or 0) \
            if applied else (self._fetched_at or int(manifest.get("fetched_at_epoch") or self._clock()))
        self._sources_detail = list(manifest.get("sources", []))
        self._any_source_failed = bool(manifest.get("any_source_failed", False))

        by_name = {s.get("name"): s for s in manifest.get("sources", []) if isinstance(s, dict)}
        for key in applied:                     # refresh metadata ONLY for feeds that updated
            src = by_name.get(key, {})
            self._feeds[key] = {
                "record_count": int(manifest.get(_COUNT_KEY[key], 0)),
                "fetched_at_epoch": int(manifest.get("fetched_at_epoch") or self._clock()),
                "provenance": "live",
                "ok": bool(src.get("ok", True)),
                "detail": src.get("detail", ""),
            }
        # A feed this refresh asked for and did not get keeps the data it held, and its row
        # says the update failed. The row used to stay as it was, so "one or more feeds
        # could not be reached" named none of them (review 2026-11-29, CB-18).
        asked = set(comp_key) if want is None else set(want)
        for key in sorted(asked - applied):
            src = by_name.get(key)
            if src is None or src.get("ok", True):
                continue                        # not attempted, or fetched and simply empty
            held = dict(self._feeds.get(key) or {})
            held.update(ok=False, detail=("the last update failed: "
                                          + (str(src.get("detail") or "no reason given"))
                                          + "; the data shown is what was held before"))
            self._feeds[key] = held

    # -- status --------------------------------------------------------------------
    def status(self) -> dict:
        """Current signature-DB state for the UI: aggregate counts + freshness, the per-feed
        catalogue, and whether a persisted/signed copy exists. ``enabled`` is always True for a
        constructed refresher (the hub only builds one when live-fetch is opted in)."""
        with self._lock:
            cur = self._current or {}
            return {
                "enabled": True,
                "refreshing": self._refreshing,
                "has_signatures": self._current is not None,
                "last_error": self._last_error,
                "persist_path": self._out_path,
                "signed": self._signed,
                "fetched_at_epoch": self._fetched_at,
                "record_count": len(cur.get("records", [])),
                "epss_count": len(cur.get("epss", {})),
                "kev_count": len(cur.get("kev", [])),
                "feed_sha256": self._feed_sha256,
                "any_source_failed": self._any_source_failed,
                "sources": list(self._sources_detail),
                "triggered_by": self._triggered_by,
                "feeds": _catalog_rows(self._feeds),
                # None while no bundle is held. "memory" on a hub that could have used the
                # index says why it did not.
                "store": ({"mode": self._store_mode, "detail": self._store_detail}
                          if self._current is not None and self._store_mode else None),
            }

    # -- persistence (optional) ----------------------------------------------------
    def _persist(self) -> Optional[str]:
        """Write the feed as reproducible compact JSON (+ a detached Ed25519 ``.sig``) to
        ``out_path``. Mirrors scripts/overwatch_vulndb.py so a live-refreshed DB is
        byte-identical in shape to a build-host bundle and verifiable with the same pubkey.

        Returns None, or the reason the persisted copy is NOT signed by the pinned key. A
        signing failure still does not fail the refresh (the bundle in memory is fresh), but it
        is reported rather than swallowed, ``signed`` stays False, and no stale ``.sig`` is left
        beside the new feed."""
        tmp = self._out_path + ".tmp"
        data = b""
        if self._sign_key_hex:
            # Signing needs the bytes whole. A hub that signs holds its feed in memory.
            data = json.dumps(self._current, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=True).encode("utf-8")
            with open(tmp, "wb") as fh:
                fh.write(data)
        else:
            # The same bytes, written a piece at a time (and read from the index where the
            # records are held there), so persisting needs no second copy of the feed.
            with open(tmp, "wb") as fh:
                for chunk in cnapp_vulnstore.canonical_chunks(self._current):
                    fh.write(chunk)
        os.replace(tmp, self._out_path)              # atomic swap (never a half-written feed)
        sig_path = self._out_path + ".sig"
        if not self._sign_key_hex:
            self._discard(sig_path)                  # an older signature covers other bytes
            if self._verify_required:
                return ("feed persisted UNSIGNED: no CNAPP_VULNDB_SIGN_KEY, so the pinned "
                        "CNAPP_VULNDB_PUBKEY will reject it at the next start")
            return None
        try:
            sig = aws_ed25519.sign(bytes.fromhex(self._sign_key_hex), data)
            with open(sig_path + ".tmp", "w", encoding="utf-8") as fh:
                fh.write(sig.hex() + "\n")
            os.replace(sig_path + ".tmp", sig_path)
        except Exception as e:                       # noqa: BLE001
            self._discard(sig_path)
            return (f"feed persisted UNSIGNED: CNAPP_VULNDB_SIGN_KEY could not sign it "
                    f"({type(e).__name__}); it will be rejected at the next start")
        if self._pin is None or self._signing_key_pub != self._pin:
            return self._key_error or "feed signed with a key that is not the pinned one"
        self._signed = True
        return None

    @staticmethod
    def _discard(path: str) -> None:
        try:
            os.remove(path)
        except OSError:
            pass

    def _load_persisted(self) -> None:
        """Warm-start from the persisted feed. When signing is configured the feed is loaded
        ONLY if ``<out_path>.sig`` verifies against the pinned key (``aws_vulndb.verify_detached``,
        the check ``--vuln-db-pubkey`` runs): a tampered feed, or one with no signature, is
        refused and the reason is ``last_error`` (review R-35). A deployment that signs nothing
        loads its unsigned feed as before, and reports it unsigned."""
        if not self._out_path or not os.path.exists(self._out_path):
            return
        try:
            feed, sha256 = self._open_indexed()
            if feed is None:
                with open(self._out_path, "rb") as fh:
                    raw = fh.read()
                if self._verify_required:
                    if self._pin is None:
                        self._last_error = ("persisted feed NOT loaded: it cannot be verified ("
                                            + (self._key_error or "no usable public key") + ")")
                        return
                    if not aws_vulndb.verify_detached(raw, self._out_path + ".sig", self._pin):
                        self._last_error = (
                            "persisted feed REJECTED: " + os.path.basename(self._out_path)
                            + ".sig is missing or does not verify against the pinned Ed25519 "
                            "key; refresh the signatures to rebuild it")
                        return
                feed = json.loads(raw.decode("utf-8"))
                if not isinstance(feed, dict):
                    return
                sha256 = hashlib.sha256(raw).hexdigest()
                del raw
                self._store_mode = "memory"
            else:
                self._store_mode = "indexed"
                self._store_detail = self._indexed_path or cnapp_vulnstore.index_path(self._out_path)
            self._current = feed
            self._signed = self._verify_required
            self._feed_sha256 = sha256
            fetched_at = int(os.path.getmtime(self._out_path))
            mpath = self._out_path + ".manifest.json"
            if os.path.exists(mpath):
                with open(mpath, encoding="utf-8") as fh:
                    manifest = json.loads(fh.read())
                fetched_at = int(manifest.get("fetched_at_epoch") or fetched_at)
            self._fetched_at = fetched_at
            # A persisted feed survived a restart: its provenance is the local persisted copy,
            # not a fresh live fetch, and each feed's count comes from the bundle itself.
            counts = {"kev": len(feed.get("kev") or []),
                      "epss": len(feed.get("epss") or {}),
                      "osv": len(feed.get("records") or []),
                      "nvd": len(feed.get("nvd") or {}),
                      "cwe": len(feed.get("cwe") or {})}
            for key, n in counts.items():
                self._feeds[key] = {
                    "record_count": n, "fetched_at_epoch": fetched_at,
                    "provenance": "persisted", "ok": True, "detail": "from persisted bundle",
                }
        except Exception as e:
            self._last_error = f"could not load persisted feed: {str(e)[:200]}"

    def _open_indexed(self):
        """The persisted feed through its on-disk index (``engine/cnapp_vulnstore``), built
        from the JSON on the first start that finds none: ``(feed, sha256)``, or
        ``(None, None)`` when the feed must be parsed whole instead. Never raises, and never
        answers an empty feed for one it could not index (rule 2): any failure is the
        whole-file load in ``_load_persisted``, with everything that load reports.

        A hub that verifies its feed (R-35) does not use the index. The signature covers the
        JSON bytes, not a file derived from them, so that hub keeps the feed it verified in
        memory."""
        if self._verify_required:
            self._store_detail = ("the feed is verified against a pinned key, and the index "
                                  "is not signed")
            return None, None
        try:
            stored = cnapp_vulnstore.load(self._out_path)
        except Exception as e:                       # noqa: BLE001
            self._store_detail = (f"the feed could not be indexed "
                                  f"({type(e).__name__}: {str(e)[:160]})")
            return None, None
        self._indexed_path = stored.path              # a Windows generation, or the index
        return stored.bundle, stored.source_sha256

    def _index_current(self, held) -> None:
        """After a refresh persisted ``held``: index the file just written and hold the feed
        through the index instead. The swap happens only when the index was built from the
        very bytes this refresh hashed and ``held`` is still the current feed. Otherwise the
        feed stays in memory, which is correct and only larger."""
        if held is None or not self._out_path or self._verify_required:
            return
        with self._lock:
            sha256 = self._feed_sha256
        try:
            stored = cnapp_vulnstore.load(self._out_path, expect_sha256=sha256,
                                          canonical=True)
        except Exception as e:                       # noqa: BLE001
            with self._lock:
                if self._current is held:
                    self._store_detail = (f"the refreshed feed could not be indexed "
                                          f"({type(e).__name__}: {str(e)[:160]})")
            return
        with self._lock:
            if self._current is held and stored.source_sha256 == self._feed_sha256:
                self._current = stored.bundle
                self._store_mode, self._store_detail = "indexed", stored.path


def dormant_status(bundle: Optional[dict] = None, source: Optional[dict] = None) -> dict:
    """The status a hub without live-fetch reports: the capability exists but is not enabled,
    so the UI can explain how to turn it on rather than showing a broken button. The feed
    catalogue is still listed (greyed, zero counts) so the screen is never an empty table.

    ``bundle`` is the static bundle the hub holds (the one ``CNAPP_VULN_DB`` loaded, or the
    one a caller constructed the service with) and ``source`` is what
    ``offline_bundle_from_env`` said about the file. ``has_signatures`` is True only when
    that bundle holds at least one vulnerability record: with none, no CVE is matched."""
    b = bundle or {}
    records = b.get("records") or b.get("osv") or []
    src = dict(source) if source else None
    return {
        "enabled": False,
        "refreshing": False,
        "has_signatures": len(records) > 0,
        "last_error": (src or {}).get("error"),
        "fetched_at_epoch": None,
        "record_count": len(records), "epss_count": len(b.get("epss") or {}),
        "kev_count": len(b.get("kev") or ()),
        "feed_sha256": (src or {}).get("sha256"), "any_source_failed": False, "sources": [],
        "triggered_by": "",
        "feeds": _catalog_rows(None),
        "signed": bool((src or {}).get("signed")),
        # None on a hub with no CNAPP_VULN_DB: {path, loaded, signed, error, ignored, sha256}
        "offline_bundle": src,
    }


def offline_bundle_from_env(env: Optional[dict] = None):
    """The static signature bundle named by ``CNAPP_VULN_DB``: ``(bundle, source)``.

    The file is the JSON ``scripts/overwatch_vulndb.py`` builds and the scanner's
    ``--vuln-db`` reads: an object with ``records`` (or ``osv``), ``epss``, ``kev``,
    ``exploits`` and optionally ``nvd`` and ``cwe``, or a bare list of OSV records. When
    ``CNAPP_VULNDB_PUBKEY`` is set the file is loaded only if ``<path>.sig`` verifies against
    that key (``aws_vulndb.verify_detached``, the check ``--vuln-db-pubkey`` runs); with no
    key an unsigned file loads and is reported unsigned.

    ``(None, None)`` when the setting is absent. Otherwise ``source`` always says what
    happened: ``{path, loaded, signed, error, ignored, sha256}``. A file that cannot be
    read, parsed or verified loads nothing and ``error`` says why (rule 2: the hub then
    reports that it holds no signature, never an empty match). With
    ``CNAPP_VULNDB_LIVE_FETCH`` on, the live-fetched feed is the hub's bundle and the file
    is not read (``ignored``)."""
    e = env if env is not None else os.environ
    path = (e.get("CNAPP_VULN_DB") or "").strip()
    if not path:
        return None, None
    src = {"path": path, "loaded": False, "signed": False, "error": None, "ignored": None,
           "sha256": None}
    if (e.get("CNAPP_VULNDB_LIVE_FETCH") or "").strip().lower() in ("1", "true", "yes", "on"):
        src["ignored"] = ("CNAPP_VULNDB_LIVE_FETCH is on: the hub uses the feed it fetches, "
                          "and CNAPP_VULN_DB is not read")
        return None, src
    spec = (e.get("CNAPP_VULNDB_PUBKEY") or "").strip()
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        if spec:
            pub = aws_vulndb.resolve_pubkey(spec)
            if pub is None or len(pub) != 32:
                src["error"] = ("CNAPP_VULN_DB NOT loaded: CNAPP_VULNDB_PUBKEY does not "
                                "resolve to a 32-byte Ed25519 public key")
                return None, src
            if not aws_vulndb.verify_detached(raw, path + ".sig", pub):
                src["error"] = ("CNAPP_VULN_DB REJECTED: " + os.path.basename(path)
                                + ".sig is missing or does not verify against "
                                "CNAPP_VULNDB_PUBKEY")
                return None, src
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, list):
            data = {"records": data}
        if not isinstance(data, dict):
            raise ValueError("the bundle is neither an object nor a list of records")
        bundle = aws_vulndb.assemble(
            list(data.get("records") or data.get("osv") or []), dict(data.get("epss") or {}),
            list(data.get("kev") or []), list(data.get("exploits") or []),
            nvd=data.get("nvd") or {}, cwe=data.get("cwe") or {})
    except Exception as ex:                          # noqa: BLE001
        src["error"] = f"CNAPP_VULN_DB could not be loaded: {type(ex).__name__}: {str(ex)[:200]}"
        return None, src
    src.update(loaded=True, signed=bool(spec), sha256=hashlib.sha256(raw).hexdigest())
    return bundle, src


def from_env(env: Optional[dict] = None,
             fetcher: Optional[Callable[..., aws_vulnfeed_fetch.FetchResult]] = None
             ) -> Optional[VulnDbRefresher]:
    """Build a refresher from environment, or None when live-fetch is NOT opted in.

    Env:
      CNAPP_VULNDB_LIVE_FETCH   "1"/"true" to enable (otherwise returns None).
      CNAPP_VULNDB_OUT          optional path to persist the refreshed feed (survives restart).
      CNAPP_VULNDB_SIGN_KEY     optional Ed25519 private-seed hex to sign the persisted feed.
                                Once set, a persisted feed is loaded at start ONLY if its .sig
                                verifies (fail-closed).
      CNAPP_VULNDB_PUBKEY       optional pinned Ed25519 PUBLIC key (64 hex chars or a .pub
                                path) the persisted feed must verify against; defaults to the
                                public half of CNAPP_VULNDB_SIGN_KEY. Set it alone on a process
                                that only reads the feed (a worker), so it holds no private key.
      CNAPP_VULNDB_OSV_BASE     optional OSV mirror base URL.
      CNAPP_VULNDB_EPSS_URL     optional EPSS mirror URL.
      CNAPP_VULNDB_KEV_URL      optional KEV mirror URL.
    """
    e = env if env is not None else os.environ
    flag = (e.get("CNAPP_VULNDB_LIVE_FETCH") or "").strip().lower()
    if flag not in ("1", "true", "yes", "on"):
        return None
    base = aws_vulnfeed_fetch.FeedSources()
    try:
        window = int(e.get("CNAPP_VULNDB_NVD_WINDOW_DAYS") or base.nvd_window_days)
    except ValueError:
        window = base.nvd_window_days
    sources = aws_vulnfeed_fetch.FeedSources(
        osv_base=(e.get("CNAPP_VULNDB_OSV_BASE") or base.osv_base),
        osv_ecosystems=base.osv_ecosystems,
        epss_url=(e.get("CNAPP_VULNDB_EPSS_URL") or base.epss_url),
        kev_url=(e.get("CNAPP_VULNDB_KEV_URL") or base.kev_url),
        nvd_base=(e.get("CNAPP_VULNDB_NVD_BASE") or base.nvd_base),
        nvd_api_key=(e.get("CNAPP_VULNDB_NVD_API_KEY") or ""),
        nvd_window_days=window,
        cwe_url=(e.get("CNAPP_VULNDB_CWE_URL") or base.cwe_url),
    )
    return VulnDbRefresher(
        sources=sources,
        out_path=(e.get("CNAPP_VULNDB_OUT") or None),
        sign_key_hex=(e.get("CNAPP_VULNDB_SIGN_KEY") or None),
        pubkey=(e.get("CNAPP_VULNDB_PUBKEY") or None),
        fetcher=fetcher,
    )
