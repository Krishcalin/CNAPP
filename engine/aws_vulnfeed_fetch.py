"""aws_vulnfeed_fetch — the OPT-IN, off-by-default live fetch of PUBLIC vulnerability feeds.

WHY THIS FILE EXISTS, AND WHY IT IS A DELIBERATE CHARTER DECISION
----------------------------------------------------------------
OverWatch's default posture is the signed OFFLINE vuln bundle: a connected build host runs
``scripts/build_vulndb_bundle.sh`` and the air-gapped runtime only LOADS the result (see
NETWORK.md). That stays the recommended path for air-gapped installs and remains the default.

This module adds a SECOND, operator-chosen path for CONNECTED hubs: a one-click "update the
signature database" that fetches the same three public feeds the build-host script already
curls — CISA KEV, FIRST.org EPSS, and the OSV bulk archives — directly, over HTTPS, and
assembles them into the exact ``{records, epss, kev, exploits}`` bundle the matcher consumes.

It is INGRESS of PUBLIC data (CVE ids, EPSS scores, OSV records), never telemetry: nothing
about the operator's estate leaves. But it IS a new egress destination, so it is fenced
exactly like every other OverWatch seam:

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

# The three public feeds the offline build-host script (scripts/build_vulndb_bundle.sh) curls.
# Operators may override any URL via config/env (a self-hosted mirror); the HOST of whatever
# URL is used is added to that call's allowlist, and still SSRF-checked.
OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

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


HttpGet = Callable[..., bytes]


def _allow(url: str) -> set:
    """The single-host allowlist for a feed URL — its own host. (SSRF is then re-checked
    inside http_get's redirect handler, and the host is verified https there too.)"""
    return {_host(url)}


# ── staged fetchers (each writes the raw feed into a staging dir, then aws_vulndb parses) ──
def fetch_feed(sources: Optional[FeedSources] = None,
               ecosystems: Optional[set] = None, *,
               http_get: HttpGet = http_get,
               timeout: float = DEFAULT_TIMEOUT,
               now: Optional[Callable[[], float]] = None) -> FetchResult:
    """Fetch + assemble a fresh ``{records, epss, kev, exploits}`` bundle from the public
    feeds. ``http_get`` is injectable so tests (and any dry run) drive it with NO real socket.
    Fail-soft: a source that errors is recorded in ``manifest['sources']`` and the rest still
    assemble. Returns a ``FetchResult`` (feed + manifest + per-source results)."""
    srcs = sources or FeedSources()
    ecos = ecosystems if ecosystems is not None else aws_vulndb.DEFAULT_ECOSYSTEMS
    clock = now or time.time
    results: List[SourceResult] = []

    with tempfile.TemporaryDirectory(prefix="ow-vulnfeed-") as stage:
        osv_dir = os.path.join(stage, "osv")
        os.makedirs(osv_dir, exist_ok=True)

        # 1) OSV bulk archives, one per ecosystem directory (a missing one is skipped, as in
        #    the build-host script — not every ecosystem has a bucket directory).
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
            except Exception as e:                   # one ecosystem failing is not fatal
                results.append(SourceResult(f"osv:{eco}", False, str(e)[:200]))
        results.append(SourceResult("osv", osv_ok > 0,
                                     f"{osv_ok}/{len(srcs.osv_ecosystems)} ecosystems", osv_bytes))

        # 2) EPSS scores (csv or csv.gz).
        epss_path = os.path.join(stage, "epss.csv.gz")
        epss_ok = False
        try:
            blob = http_get(srcs.epss_url, allowed_hosts=_allow(srcs.epss_url),
                            max_bytes=MAX_META_BYTES, timeout=timeout)
            # Name the staged file by the CONTENT, not the URL: an operator mirror may serve
            # uncompressed CSV at a ``.gz`` URL (or vice-versa). The loader then sniffs the
            # gzip magic again, so a mislabelled extension can never make it mis-parse.
            is_gz = blob[:2] == b"\x1f\x8b"
            path = os.path.join(stage, "epss.csv.gz" if is_gz else "epss.csv")
            with open(path, "wb") as fh:
                fh.write(blob)
            epss_path = path
            epss_ok = True
            results.append(SourceResult("epss", True, "fetched", len(blob)))
        except Exception as e:
            results.append(SourceResult("epss", False, str(e)[:200]))

        # 3) CISA KEV catalog.
        kev_path = os.path.join(stage, "kev.json")
        kev_ok = False
        try:
            blob = http_get(srcs.kev_url, allowed_hosts=_allow(srcs.kev_url),
                            max_bytes=MAX_META_BYTES, timeout=timeout)
            with open(kev_path, "wb") as fh:
                fh.write(blob)
            kev_ok = True
            results.append(SourceResult("kev", True, "fetched", len(blob)))
        except Exception as e:
            results.append(SourceResult("kev", False, str(e)[:200]))

        # Parse whatever staged successfully (aws_vulndb is pure/offline).
        records = aws_vulndb.load_osv(osv_dir, ecos) if osv_ok else []
        epss = aws_vulndb.load_epss(epss_path) if epss_ok and os.path.exists(epss_path) else {}
        kev = aws_vulndb.load_kev(kev_path) if kev_ok and os.path.exists(kev_path) else []
        feed = aws_vulndb.assemble(records, epss, kev, [])

    data = json.dumps(feed, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    manifest = {
        "format_version": aws_vulndb.FORMAT_VERSION,
        "fetched_at_epoch": int(clock()),
        "record_count": len(feed["records"]),
        "epss_count": len(feed["epss"]),
        "kev_count": len(feed["kev"]),
        "exploit_count": len(feed["exploits"]),
        "feed_bytes": len(data),
        "feed_sha256": hashlib.sha256(data).hexdigest(),
        "sources": [vars(r) for r in results],
        "any_source_failed": any(not r.ok for r in results
                                 if r.name in ("osv", "epss", "kev")),
    }
    return FetchResult(feed=feed, manifest=manifest, sources=results)
