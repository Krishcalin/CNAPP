"""The opt-in "update signatures" orchestrator (hub/cnapp_vulndb_refresh) and its service +
API wiring.

Pins: off by default (no refresher => dormant status, refresh raises => API 409); a refresh
hot-swaps the service's vuln bundle via the records-identity cache with no restart; optional
persist+sign round-trips with the runtime verifier; the status is honest about partial fetches.
Every refresh is driven by an INJECTED fake fetcher — no network. Pure/offline."""
import io
import json
import os
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ed25519
from engine import aws_vulnfeed_fetch as VF
from hub import cnapp_vulndb_refresh as R


def _osv(cid, eco="Debian:12", name="openssl"):
    return {"id": cid, "affected": [{"package": {"ecosystem": eco, "name": name},
            "ranges": [{"type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "9.9"}]}]}]}


def _fake_fetcher(records_by_run):
    """A fetcher whose returned record-set changes per call, so we can prove the service
    picks up a refreshed records list. ``records_by_run`` is a list of record-id lists."""
    calls = {"n": 0}

    def fetch(sources=None, ecosystems=None, *, now=None):
        ids = records_by_run[min(calls["n"], len(records_by_run) - 1)]
        calls["n"] += 1
        feed = {"records": [_osv(c) for c in ids],
                "epss": {c: 0.5 for c in ids}, "kev": sorted(ids), "exploits": []}
        data = json.dumps(feed, sort_keys=True, separators=(",", ":")).encode()
        import hashlib
        manifest = {"format_version": 1, "fetched_at_epoch": (now or (lambda: 1))(),
                    "record_count": len(ids), "epss_count": len(ids), "kev_count": len(ids),
                    "exploit_count": 0, "feed_bytes": len(data),
                    "feed_sha256": hashlib.sha256(data).hexdigest(),
                    "sources": [{"name": "osv", "ok": True, "detail": "", "bytes": len(data)},
                                {"name": "epss", "ok": True, "detail": "", "bytes": 1},
                                {"name": "kev", "ok": True, "detail": "", "bytes": 1}],
                    "any_source_failed": False}
        return VF.FetchResult(feed=feed, manifest=manifest, sources=[])
    return fetch


# ── off by default ─────────────────────────────────────────────────────────────
def test_from_env_disabled_by_default():
    assert R.from_env({}) is None
    assert R.from_env({"CNAPP_VULNDB_LIVE_FETCH": "0"}) is None


def test_from_env_enabled_opt_in():
    r = R.from_env({"CNAPP_VULNDB_LIVE_FETCH": "1"}, fetcher=_fake_fetcher([["CVE-1"]]))
    assert isinstance(r, R.VulnDbRefresher)
    assert r.status()["enabled"] is True
    assert r.status()["has_signatures"] is False       # nothing fetched yet


def test_from_env_mirror_urls_are_wired():
    r = R.from_env({"CNAPP_VULNDB_LIVE_FETCH": "1",
                    "CNAPP_VULNDB_KEV_URL": "https://mirror.internal/kev.json"},
                   fetcher=_fake_fetcher([["CVE-1"]]))
    assert r._sources.kev_url == "https://mirror.internal/kev.json"


def test_dormant_status_shape():
    d = R.dormant_status()
    assert d["enabled"] is False and d["has_signatures"] is False and d["record_count"] == 0


# ── refresh swaps the bundle ─────────────────────────────────────────────────────
def test_refresh_updates_status_and_bundle():
    r = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1", "CVE-2"]]), clock=lambda: 42)
    assert r.bundle_callable() is None
    st = r.refresh(triggered_by="alice")
    assert st["record_count"] == 2 and st["kev_count"] == 2
    assert st["fetched_at_epoch"] == 42
    assert st["triggered_by"] == "alice"
    assert {rec["id"] for rec in r.bundle_callable()["records"]} == {"CVE-1", "CVE-2"}


def test_refresh_returns_a_new_records_identity():
    """The service re-keys its OSV cache on ``records`` identity, so a refresh MUST hand back
    a different list object or the new signatures never take effect."""
    r = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"], ["CVE-1", "CVE-9"]]))
    r.refresh()
    first = r.bundle_callable()["records"]
    r.refresh()
    second = r.bundle_callable()["records"]
    assert first is not second
    assert {x["id"] for x in second} == {"CVE-1", "CVE-9"}


# ── persist + sign round-trips with the runtime verifier ────────────────────────
def test_persist_and_sign_round_trip(tmp_path):
    seed = bytes.fromhex("77" * 32)
    out = str(tmp_path / "overwatch-vulndb.json")
    r = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]), out_path=out,
                          sign_key_hex=seed.hex(), clock=lambda: 1)
    st = r.refresh()
    assert st["signed"] is True and st["persist_path"] == out
    assert os.path.exists(out) and os.path.exists(out + ".sig")
    data = open(out, "rb").read()
    sig = bytes.fromhex(open(out + ".sig").read().strip())
    assert aws_ed25519.verify(aws_ed25519.publickey(seed), data, sig) is True


def test_warm_start_from_persisted_feed(tmp_path):
    out = str(tmp_path / "feed.json")
    R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]), out_path=out).refresh()
    # a NEW refresher (restart) with no fetch yet must load the persisted DB
    r2 = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-X"]]), out_path=out)
    assert r2.bundle_callable() is not None
    assert {x["id"] for x in r2.bundle_callable()["records"]} == {"CVE-1"}


# ── service + API wiring ─────────────────────────────────────────────────────────
def _service(**kw):
    from test_cnapp_service import _svc           # the shared service factory -> (svc, reg)
    svc, _reg = _svc(**kw)
    return svc


def test_service_dormant_without_refresher():
    svc = _service()
    assert svc.vulndb_status()["enabled"] is False
    with pytest.raises(RuntimeError):
        svc.vulndb_refresh()


def test_service_refresh_hot_swaps_feed():
    r = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]))
    svc = _service(vulndb_refresher=r)
    assert svc.vulndb_status()["has_signatures"] is False
    out = svc.vulndb_refresh(triggered_by="bob")
    assert out["record_count"] == 1
    # the service's own bundle view now reflects the refreshed signatures
    assert "CVE-1" in svc._vuln_bundle()["kev"]
