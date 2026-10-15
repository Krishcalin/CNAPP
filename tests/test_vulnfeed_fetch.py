"""The OPT-IN live vuln-signature fetch seam (engine/aws_vulnfeed_fetch).

Two things to pin:
  * the egress GUARDS reject before a socket is ever opened (https-only + per-call host
    allowlist) — reusing aws_layer_fetch's hardened primitive, re-proven here by name;
  * the ORCHESTRATION (fetch -> stage -> aws_vulndb parse -> assemble) builds the exact
    {records,epss,kev,exploits} bundle the matcher consumes, is fail-soft per source, and
    stamps an honest manifest.

Every test drives an INJECTED fake ``http_get`` — no real network, no sockets. Pure/offline."""
import io
import json
import os
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_vulnfeed_fetch as VF
from engine.aws_layer_fetch import LayerFetchError
from engine.aws_sidescan import OSVFeed


def _osv(cid, eco, name):
    return {"id": cid, "affected": [{"package": {"ecosystem": eco, "name": name},
            "ranges": [{"type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "9.9"}]}]}]}


def _zip_of(*records) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for r in records:
            z.writestr(f"{r['id']}.json", json.dumps(r))
    return buf.getvalue()


# ── the fake fetcher: a dispatch over URL -> bytes, so no socket is opened ──────
def _fake_feeds(**overrides):
    kev = overrides.get("kev", {"vulnerabilities": [{"cveID": "CVE-2021-1"}]})
    epss = overrides.get("epss", "cve,epss,percentile\nCVE-2021-1,0.97,0.99\n")
    osv = overrides.get("osv", {"Debian": [_osv("CVE-2021-1", "Debian:12", "openssl")]})

    def fake_get(url, *, allowed_hosts, max_bytes, timeout=None, headers=None):
        if url.endswith("/all.zip"):
            # .../<ecosystem>/all.zip
            eco = url.split("/")[-2].replace("%20", " ")
            recs = osv.get(eco)
            if recs is None:
                raise LayerFetchError("404 not found")       # ecosystem w/o a bucket dir
            return _zip_of(*recs)
        if "epss" in url:
            if epss is None:
                raise LayerFetchError("timed out")
            return epss.encode("utf-8")
        if "known_exploited" in url or "kev" in url:
            if kev is None:
                raise LayerFetchError("503")
            return json.dumps(kev).encode("utf-8")
        raise AssertionError(f"unexpected url {url}")
    return fake_get


_ONE_ECO = VF.FeedSources(osv_ecosystems=("Debian",))


# ── A. guards refuse before any socket ─────────────────────────────────────────
def test_http_get_refuses_non_https():
    with pytest.raises(LayerFetchError):
        VF.http_get("http://www.cisa.gov/x", allowed_hosts={"www.cisa.gov"}, max_bytes=10)


def test_http_get_refuses_off_allowlist_host():
    with pytest.raises(LayerFetchError):
        VF.http_get("https://evil.example.com/x", allowed_hosts={"www.cisa.gov"}, max_bytes=10)


def test_default_hosts_are_the_three_public_feeds():
    # the hosts pinned in tests/test_zero_telemetry.py:_ALLOWED_HOSTS and NETWORK.md
    from engine.aws_layer_fetch import _host
    assert _host(VF.KEV_URL) == "www.cisa.gov"
    assert _host(VF.EPSS_URL) == "epss.cyentia.com"
    assert _host(VF.OSV_BASE + "/Debian/all.zip") == "osv-vulnerabilities.storage.googleapis.com"


# ── B. orchestration assembles a matcher-consumable bundle ─────────────────────
def test_fetch_assembles_matcher_consumable_feed():
    r = VF.fetch_feed(_ONE_ECO, http_get=_fake_feeds(), now=lambda: 1700000000)
    assert {rec["id"] for rec in r.feed["records"]} == {"CVE-2021-1"}
    assert r.feed["epss"] == {"CVE-2021-1": 0.97}
    assert r.feed["kev"] == ["CVE-2021-1"]
    # the real engine can index + query the fetched records (byte-exact ecosystem preserved)
    hits = OSVFeed.from_records(r.feed["records"]).query("Debian:12", "openssl")
    assert len(hits) == 1 and hits[0]["id"] == "CVE-2021-1"


def test_manifest_counts_and_timestamp():
    r = VF.fetch_feed(_ONE_ECO, http_get=_fake_feeds(), now=lambda: 1700000000)
    assert r.manifest["record_count"] == 1
    assert r.manifest["epss_count"] == 1
    assert r.manifest["kev_count"] == 1
    assert r.manifest["fetched_at_epoch"] == 1700000000
    assert len(r.manifest["feed_sha256"]) == 64
    assert r.manifest["any_source_failed"] is False


# ── C. fail-soft: a dead source is recorded, the rest still assemble ───────────
def test_kev_source_failure_is_soft():
    r = VF.fetch_feed(_ONE_ECO, http_get=_fake_feeds(kev=None), now=lambda: 1)
    assert r.feed["kev"] == []                      # KEV empty
    assert {rec["id"] for rec in r.feed["records"]} == {"CVE-2021-1"}   # OSV still present
    assert r.feed["epss"] == {"CVE-2021-1": 0.97}
    kev_src = [s for s in r.manifest["sources"] if s["name"] == "kev"][0]
    assert kev_src["ok"] is False
    assert r.manifest["any_source_failed"] is True


def test_missing_ecosystem_bucket_is_soft():
    # only "Debian" has a bucket dir; "Ubuntu" 404s -> recorded, Debian still assembles
    srcs = VF.FeedSources(osv_ecosystems=("Debian", "Ubuntu"))
    r = VF.fetch_feed(srcs, http_get=_fake_feeds(), now=lambda: 1)
    assert {rec["id"] for rec in r.feed["records"]} == {"CVE-2021-1"}
    osv_src = [s for s in r.manifest["sources"] if s["name"] == "osv"][0]
    assert osv_src["detail"].startswith("1/2")       # 1 of 2 ecosystems fetched


def test_plain_csv_epss_without_gzip_still_parses():
    # an operator mirror may serve uncompressed CSV; the loader sniffs gzip, so plain works
    r = VF.fetch_feed(_ONE_ECO, http_get=_fake_feeds(
        epss="cve,epss,percentile\nCVE-2021-1,0.5,0.6\n"), now=lambda: 1)
    assert r.feed["epss"] == {"CVE-2021-1": 0.5}
