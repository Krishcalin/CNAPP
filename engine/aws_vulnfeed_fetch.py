"""aws_vulnfeed_fetch — the OPT-IN, off-by-default live fetch of PUBLIC vulnerability feeds.

WHY THIS FILE EXISTS, AND WHY IT IS A DELIBERATE CHARTER DECISION
----------------------------------------------------------------
MonitorCloud's default posture is the signed OFFLINE vuln bundle: a connected build host runs
``scripts/build_vulndb_bundle.sh`` and the air-gapped runtime only LOADS the result (see
NETWORK.md). That stays the recommended path for air-gapped installs and remains the default.

This module adds a SECOND, operator-chosen path for CONNECTED hubs: a one-click "update the
signature database" that fetches the same three public feeds the build-host script already
curls — CISA KEV, FIRST.org EPSS, and the OSV bulk archives — directly, over HTTPS, and
assembles them into the exact ``{records, epss, kev, exploits}`` bundle the matcher consumes.

It is INGRESS of PUBLIC data (CVE ids, EPSS scores, OSV records), never telemetry: nothing
about the operator's estate leaves. But it IS a new egress destination, so it is fenced
exactly like every other MonitorCloud seam:

  * **OFF by default.** The hub constructs a refresher only when ``CNAPP_VULNDB_LIVE_FETCH=1``.
    An air-gapped or offline-only deployment never imports a fetcher and never calls one.
  * **HTTPS-only + per-call host allowlist**, re-checked on every redirect — reusing the exact
    hardened primitive (``_AllowlistRedirect`` / ``_host_allowed`` / ``_read_capped``) that the
    ECR/registry layer pull is built on (``aws_layer_fetch``). An off-allowlist host is refused;
    there is no "any https".
  * **SSRF-guarded**: the default feed hosts are public, and any operator-overridden mirror host
    is refused if it resolves to cloud-metadata / link-local / loopback / private space.
  * **Byte-capped + timed out + TLS-verified** against the system trust store.
  * **Fail-soft per source**: a feed that is unreachable is recorded in the manifest and the
    others still assemble (a partial refresh is honest, never a silent empty DB).

The three default hosts are pinned in ``tests/test_zero_telemetry.py:_ALLOWED_HOSTS`` and in
NETWORK.md, and THIS file is the fourth entry in that test's ``EGRESS_ALLOWLIST`` — adding it
was the review signal the tripwire exists to force.
"""
from __future__ import annotations

import hashlib
import json
import os
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional
from urllib.parse import quote

from engine import aws_vulndb
# Reuse the ONE hardened egress implementation rather than cloning its SSRF/TLS/cap logic.
# These are PURE helpers (no network primitive of their own); the socket is opened here.
from engine.aws_layer_fetch import (
    LayerFetchError, _AllowlistRedirect, _host, _host_allowed, _is_https, _read_capped,
)

# Per-response ceilings. OSV bulk ``all.zip`` archives are the large ones; EPSS/KEV are small.
MAX_OSV_BYTES = 256 * 1024 * 1024          # 256 MiB — an OSV ecosystem all.zip
MAX_META_BYTES = 128 * 1024 * 1024         # EPSS csv.gz / KEV json
DEFAULT_TIMEOUT = 60.0
MAX_NVD_PAGE_BYTES = 64 * 1024 * 1024       # one NVD CVE API 2.0 page (<=2000 CVEs)
MAX_CWE_BYTES = 64 * 1024 * 1024            # the MITRE CWE catalogue .xml.zip
NVD_PAGE_SIZE = 500                         # small pages (~2-3 MB) finish within the timeout on a slow link
NVD_TIMEOUT = 120.0                         # NVD pages get a longer read timeout than the default feed one
NVD_WINDOW_DAYS = 30                        # "recent CVEs": the rolling lastModified window
NVD_MAX_PAGES = 60                          # hard stop so a runaway total cannot loop forever
NVD_PAGE_RETRIES = 4                         # per-page retries on a transient timeout / short read

# The three public feeds the offline build-host script (scripts/build_vulndb_bundle.sh) curls.
# Operators may override any URL via config/env (a self-hosted mirror); the HOST of whatever
# URL is used is added to that call's allowlist, and still SSRF-checked.
OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
# FIRST.org EPSS moved its published scores off epss.cyentia.com (that host now 301-redirects
# here), so the default points at the current canonical host directly; an operator mirror still
# overrides it via CNAPP_VULNDB_EPSS_URL.
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# NVD CVE API 2.0 (CVSS vectors + CWE ids + descriptions that enrich matched CVEs) and the
# MITRE CWE catalogue (the weakness NAMES behind those CWE ids). Both are new public-feed
# INGRESS; their hosts are pinned in tests/test_zero_telemetry.py and NETWORK.md and recorded
# as a decision in docs/DECISIONS.md. An operator may point either at an internal mirror.
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"

# The OSV GCS bucket directory names (NOT lowercased — the bucket paths are case-sensitive)
# for the ecosystems the matcher can hit. Mirrors build_vulndb_bundle.sh's DEFAULT_ECOS.
OSV_ECOSYSTEM_DIRS = (
    "Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux", "Red Hat", "Amazon Linux",
    "openSUSE", "SUSE", "npm", "PyPI", "Go", "RubyGems", "crates.io", "Maven",
)


@dataclass(frozen=True)
class FeedSources:
    """Where to fetch from. Every field defaults to the canonical public feed; an operator
    may point any of them at an internal mirror (its host is allowlisted + SSRF-checked)."""
    osv_base: str = OSV_BASE
    osv_ecosystems: tuple = OSV_ECOSYSTEM_DIRS
    epss_url: str = EPSS_URL
    kev_url: str = KEV_URL
    nvd_base: str = NVD_BASE
    nvd_api_key: str = ""                  # optional; lifts the NVD rate limit (50 vs 5 / 30s)
    nvd_window_days: int = NVD_WINDOW_DAYS
    cwe_url: str = CWE_URL


@dataclass
class SourceResult:
    """Per-source outcome recorded in the manifest so a partial refresh is legible."""
    name: str
    ok: bool
    detail: str = ""
    bytes: int = 0


@dataclass
class FetchResult:
    feed: dict
    manifest: dict
    sources: List[SourceResult] = field(default_factory=list)


# ── the sole socket-opening primitive in this file (host-allowlisted, SSRF-checked) ──
def http_get(url: str, *, allowed_hosts, max_bytes: int, timeout: float = DEFAULT_TIMEOUT,
             headers: Optional[Dict[str, str]] = None) -> bytes:
    """Fetch one feed URL. HTTPS + per-call host allowlist (re-checked on every redirect),
    byte-capped, timed out, TLS verified, short-read fail-closed. ``allowed_hosts`` is
    REQUIRED (there is no ``.amazonaws.com`` default and no "any https"). Raises
    ``LayerFetchError`` on any deviation — identical posture to aws_layer_fetch.http_get."""
    if not _host_allowed(url, allowed_hosts):
        if not _is_https(url):
            raise LayerFetchError(f"feed URL must be https: {url!r}")
        raise LayerFetchError(f"feed host not allowed: {_host(url)!r}")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _AllowlistRedirect(allowed_hosts), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, method="GET", headers=headers or {})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return _read_capped(resp, max_bytes)
    except LayerFetchError:
        raise
    except Exception as e:                           # urllib HTTPError/URLError/timeout/etc.
        raise LayerFetchError(f"feed fetch failed: {e}")


def http_post_json(url: str, body: dict, *, allowed_hosts, max_bytes: int,
                   timeout: float = DEFAULT_TIMEOUT,
                   headers: Optional[Dict[str, str]] = None) -> bytes:
    """POST one JSON document and return the answer's bytes, under ``http_get``'s guards:
    HTTPS only, the per-call host allowlist (re-checked on every redirect), byte-capped,
    timed out, TLS verified. Its one caller is the opt-in threat-intelligence refresh
    (``cnapp_threatfeed_fetch``), which asks an operator-configured OpenCTI platform a
    fixed GraphQL query: a question, with nothing about the estate in it (D33).

    A redirect is NOT followed with the body: ``_AllowlistRedirect`` re-checks the host, and
    urllib re-issues a redirected POST as a GET, so an ``Authorization`` header never
    travels to a host the caller did not name."""
    if not _host_allowed(url, allowed_hosts):
        if not _is_https(url):
            raise LayerFetchError(f"feed URL must be https: {url!r}")
        raise LayerFetchError(f"feed host not allowed: {_host(url)!r}")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _AllowlistRedirect(allowed_hosts), urllib.request.HTTPSHandler(context=ctx))
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 **(headers or {})})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return _read_capped(resp, max_bytes)
    except LayerFetchError:
        raise
    except Exception as e:                           # urllib HTTPError/URLError/timeout/etc.
        raise LayerFetchError(f"feed request failed: {e}")


HttpGet = Callable[..., bytes]


def _allow(url: str) -> set:
    """The single-host allowlist for a feed URL — its own host. (SSRF is then re-checked
    inside http_get's redirect handler, and the host is verified https there too.)"""
    return {_host(url)}


# ── staged fetchers (each writes the raw feed into a staging dir, then aws_vulndb parses) ──
LOGICAL_FEEDS = ("osv", "epss", "kev", "nvd", "cwe")


def _iso_nvd(ts: float) -> str:
    """NVD CVE API 2.0 wants an ISO-8601 instant with milliseconds, e.g. 2024-01-01T00:00:00.000.
    Built by offset from the epoch (not utcfromtimestamp, which is deprecated and rejects a
    negative timestamp on Windows) and clamped at 0 so a tiny test clock never raises."""
    import datetime
    dt = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=max(0, int(ts)))
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def _fetch_nvd(srcs, stage, *, http_get, timeout, clock, results) -> dict:
    """Page the NVD CVE API 2.0 across the recent lastModified window into staged JSON pages,
    then parse them. Each page is retried a few times on a transient error (a timeout or a
    short read on NVD's ~10 MB pages is common and usually clears on retry); only after the
    retries are exhausted does paging stop, keeping what was already fetched. An ``apiKey``
    lifts the request rate (50 vs 5 per 30s); without one the loop sleeps between pages. Only
    ever runs in the REAL fetch_feed - tests inject a fetcher that replaces it."""
    import json as _json
    import time as _time
    end = clock()
    start = end - max(1, int(srcs.nvd_window_days)) * 86400
    headers = {"apiKey": srcs.nvd_api_key} if srcs.nvd_api_key else {}
    host = {_host(srcs.nvd_base)}
    nvd_dir = os.path.join(stage, "nvd")
    os.makedirs(nvd_dir, exist_ok=True)
    pause = 0.7 if srcs.nvd_api_key else 6.5
    total_bytes = 0
    pages = 0
    start_index = 0
    err = ""
    while pages < NVD_MAX_PAGES:
        url = (f"{srcs.nvd_base}?resultsPerPage={NVD_PAGE_SIZE}&startIndex={start_index}"
               f"&lastModStartDate={quote(_iso_nvd(start))}"
               f"&lastModEndDate={quote(_iso_nvd(end))}")
        blob = None
        for attempt in range(NVD_PAGE_RETRIES):
            try:
                blob = http_get(url, allowed_hosts=host, max_bytes=MAX_NVD_PAGE_BYTES,
                                timeout=max(timeout, NVD_TIMEOUT), headers=headers)
                err = ""
                break
            except Exception as e:               # timeout / short read / transient 5xx
                err = str(e)[:200]
                if attempt + 1 < NVD_PAGE_RETRIES:
                    _time.sleep(pause)            # back off, then retry the SAME page
        if blob is None:                          # the page failed every retry - stop, keep rest
            break
        with open(os.path.join(nvd_dir, f"nvd_{pages}.json"), "wb") as fh:
            fh.write(blob)
        total_bytes += len(blob)
        pages += 1
        try:
            doc = _json.loads(blob.decode("utf-8"))
        except Exception:
            break
        total = int(doc.get("totalResults") or 0)
        got = len(doc.get("vulnerabilities") or [])
        start_index += got
        if got == 0 or start_index >= total:
            break
        _time.sleep(pause)                        # rate limit between pages
    nvd = aws_vulndb.load_nvd(nvd_dir)
    ok = (pages > 0) and not err
    detail = err or f"{len(nvd)} CVEs / {pages} page(s)"
    results.append(SourceResult("nvd", ok, detail, total_bytes))
    return nvd


def _fetch_cwe(srcs, stage, *, http_get, timeout, results) -> dict:
    """Fetch the MITRE CWE catalogue (.xml.zip) and parse id -> weakness name. Fail-soft."""
    url = srcs.cwe_url
    host = {_host(url)}
    try:
        blob = http_get(url, allowed_hosts=host, max_bytes=MAX_CWE_BYTES, timeout=timeout)
    except Exception as e:
        results.append(SourceResult("cwe", False, str(e)[:200]))
        return {}
    path = os.path.join(stage, "cwe.xml.zip" if url.endswith(".zip") else "cwe.xml")
    with open(path, "wb") as fh:
        fh.write(blob)
    cwe = aws_vulndb.load_cwe(path)
    results.append(SourceResult("cwe", bool(cwe), f"{len(cwe)} weaknesses", len(blob)))
    return cwe


def fetch_feed(sources: Optional[FeedSources] = None,
               ecosystems: Optional[set] = None, *,
               only: Optional[set] = None,
               http_get: HttpGet = http_get,
               timeout: float = DEFAULT_TIMEOUT,
               now: Optional[Callable[[], float]] = None) -> FetchResult:
    """Fetch + assemble a fresh bundle from the public feeds. ``http_get`` is injectable so
    tests (and any dry run) drive it with NO real socket. Fail-soft: a source that errors is
    recorded in ``manifest['sources']`` and the rest still assemble.

    The bundle is ``{records, epss, kev, exploits, nvd, cwe}``: OSV advisories matched against
    the inventory, EPSS/KEV exploitation signals, and the two ENRICHMENT feeds - NVD (CVSS
    vectors + CWE ids + descriptions for matched CVEs) and the MITRE CWE catalogue (the weakness
    names behind those ids).

    ``only`` restricts the fetch to a subset of the logical feeds (``LOGICAL_FEEDS``) so a
    caller can refresh just one - e.g. the small KEV catalog, or the fast-moving NVD window -
    without re-pulling the heavy OSV archives. Components not requested come back empty for the
    caller to merge; the manifest records which feeds were fetched in ``fetched_feeds``. Default
    (``None``) fetches all five."""
    srcs = sources or FeedSources()
    ecos = ecosystems if ecosystems is not None else aws_vulndb.DEFAULT_ECOSYSTEMS
    clock = now or time.time
    want = {f.lower() for f in only} if only else set(LOGICAL_FEEDS)
    results: List[SourceResult] = []

    records: list = []
    epss: dict = {}
    kev: list = []
    nvd: dict = {}
    cwe: dict = {}

    with tempfile.TemporaryDirectory(prefix="ow-vulnfeed-") as stage:
        # 1) OSV bulk archives, one per ecosystem directory (a missing one is skipped, as in
        #    the build-host script - not every ecosystem has a bucket directory).
        if "osv" in want:
            osv_dir = os.path.join(stage, "osv")
            os.makedirs(osv_dir, exist_ok=True)
            osv_bytes = 0
            osv_ok = 0
            for eco in srcs.osv_ecosystems:
                url = f"{srcs.osv_base}/{quote(eco)}/all.zip"
                try:
                    blob = http_get(url, allowed_hosts=_allow(url), max_bytes=MAX_OSV_BYTES,
                                    timeout=timeout)
                    safe = eco.replace(" ", "_").replace("/", "_")
                    with open(os.path.join(osv_dir, f"{safe}.zip"), "wb") as fh:
                        fh.write(blob)
                    osv_bytes += len(blob)
                    osv_ok += 1
                except Exception as e:               # one ecosystem failing is not fatal
                    results.append(SourceResult(f"osv:{eco}", False, str(e)[:200]))
            results.append(SourceResult("osv", osv_ok > 0,
                                         f"{osv_ok}/{len(srcs.osv_ecosystems)} ecosystems", osv_bytes))
            records = aws_vulndb.load_osv(osv_dir, ecos) if osv_ok else []

        # 2) EPSS scores (csv or csv.gz).
        if "epss" in want:
            try:
                blob = http_get(srcs.epss_url, allowed_hosts=_allow(srcs.epss_url),
                                max_bytes=MAX_META_BYTES, timeout=timeout)
                # Name the staged file by the CONTENT, not the URL: an operator mirror may
                # serve uncompressed CSV at a ``.gz`` URL (or vice-versa). The loader sniffs
                # the gzip magic again, so a mislabelled extension can never make it mis-parse.
                is_gz = blob[:2] == b"\x1f\x8b"
                path = os.path.join(stage, "epss.csv.gz" if is_gz else "epss.csv")
                with open(path, "wb") as fh:
                    fh.write(blob)
                results.append(SourceResult("epss", True, "fetched", len(blob)))
                epss = aws_vulndb.load_epss(path)
            except Exception as e:
                results.append(SourceResult("epss", False, str(e)[:200]))

        # 3) CISA KEV catalog.
        if "kev" in want:
            kev_path = os.path.join(stage, "kev.json")
            try:
                blob = http_get(srcs.kev_url, allowed_hosts=_allow(srcs.kev_url),
                                max_bytes=MAX_META_BYTES, timeout=timeout)
                with open(kev_path, "wb") as fh:
                    fh.write(blob)
                results.append(SourceResult("kev", True, "fetched", len(blob)))
                kev = aws_vulndb.load_kev(kev_path)
            except Exception as e:
                results.append(SourceResult("kev", False, str(e)[:200]))

        # 4) NVD recent CVEs (CVSS + CWE + description enrichment).
        if "nvd" in want:
            nvd = _fetch_nvd(srcs, stage, http_get=http_get, timeout=timeout,
                             clock=clock, results=results)

        # 5) MITRE CWE weakness catalogue (id -> name).
        if "cwe" in want:
            cwe = _fetch_cwe(srcs, stage, http_get=http_get, timeout=timeout, results=results)

        feed = aws_vulndb.assemble(records, epss, kev, [], nvd=nvd, cwe=cwe)

    data = json.dumps(feed, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    manifest = {
        "format_version": aws_vulndb.FORMAT_VERSION,
        "fetched_at_epoch": int(clock()),
        "record_count": len(feed["records"]),
        "epss_count": len(feed["epss"]),
        "kev_count": len(feed["kev"]),
        "nvd_count": len(feed.get("nvd") or {}),
        "cwe_count": len(feed.get("cwe") or {}),
        "exploit_count": len(feed["exploits"]),
        "feed_bytes": len(data),
        "feed_sha256": hashlib.sha256(data).hexdigest(),
        "fetched_feeds": sorted(want),
        "sources": [vars(r) for r in results],
        "any_source_failed": any(not r.ok for r in results if r.name in want),
    }
    return FetchResult(feed=feed, manifest=manifest, sources=results)
