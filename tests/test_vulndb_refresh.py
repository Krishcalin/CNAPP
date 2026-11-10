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


# -- per-feed catalogue + single-feed refresh -------------------------------------------------
def _fake_fetcher_feeds():
    """A fetcher that HONOURS ``only`` so per-feed refresh can be exercised. Each feed carries a
    distinct, recognisable payload, so a merge that drops or overwrites the wrong one is caught."""
    def fetch(sources=None, ecosystems=None, *, only=None, now=None):
        want = {f.lower() for f in only} if only else {"osv", "epss", "kev"}
        records = [_osv("CVE-OSV")] if "osv" in want else []
        epss = {"CVE-EPSS": 0.7} if "epss" in want else {}
        kev = ["CVE-KEV"] if "kev" in want else []
        feed = {"records": records, "epss": epss, "kev": sorted(kev), "exploits": []}
        data = json.dumps(feed, sort_keys=True, separators=(",", ":")).encode()
        import hashlib
        manifest = {"format_version": 1, "fetched_at_epoch": int((now or (lambda: 1))()),
                    "record_count": len(records), "epss_count": len(epss), "kev_count": len(kev),
                    "exploit_count": 0, "feed_bytes": len(data),
                    "feed_sha256": hashlib.sha256(data).hexdigest(),
                    "fetched_feeds": sorted(want),
                    "sources": [{"name": n, "ok": True, "detail": "", "bytes": 1} for n in sorted(want)],
                    "any_source_failed": False}
        return VF.FetchResult(feed=feed, manifest=manifest, sources=[])
    return fetch


def test_status_lists_the_feed_catalogue_before_any_fetch():
    feeds = {f["key"]: f for f in R.VulnDbRefresher(fetcher=_fake_fetcher_feeds()).status()["feeds"]}
    assert set(feeds) == {"kev", "epss", "nvd", "cwe", "osv"}
    assert "CISA" in feeds["kev"]["provider"] and feeds["kev"]["licence"]
    assert "NVD" in feeds["nvd"]["name"] and "MITRE" in feeds["cwe"]["provider"]
    assert feeds["kev"]["provenance"] == "unavailable" and feeds["kev"]["record_count"] == 0


def test_full_refresh_marks_every_feed_live():
    r = R.VulnDbRefresher(fetcher=_fake_fetcher_feeds(), clock=lambda: 100)
    r.refresh()
    feeds = {f["key"]: f for f in r.status()["feeds"]}
    assert all(feeds[k]["provenance"] == "live" for k in ("kev", "epss", "osv"))
    assert feeds["kev"]["record_count"] == 1 and feeds["osv"]["record_count"] == 1
    assert feeds["kev"]["fetched_at_epoch"] == 100


def test_single_feed_refresh_merges_and_keeps_the_rest():
    r = R.VulnDbRefresher(fetcher=_fake_fetcher_feeds(), clock=lambda: 1)
    r.refresh()                                   # full: records + epss + kev all present
    before = r.bundle_callable()
    assert before["records"] and before["epss"] and before["kev"]
    r.refresh(only={"kev"})                       # refresh ONLY kev
    after = r.bundle_callable()
    assert after["records"] == before["records"]  # OSV untouched by a kev-only refresh
    assert after["epss"] == before["epss"]        # EPSS untouched
    assert after["kev"] == ["CVE-KEV"]
    feeds = {f["key"]: f for f in r.status()["feeds"]}
    assert feeds["osv"]["record_count"] == 1 and feeds["kev"]["record_count"] == 1


def test_unknown_feed_is_rejected():
    r = R.VulnDbRefresher(fetcher=_fake_fetcher_feeds())
    with pytest.raises(ValueError):
        r.refresh(only={"nope"})


def test_failed_feed_refresh_does_not_erase_existing_data():
    """A per-feed refresh that comes back EMPTY (a timeout, or NVD's intermittently-truncated
    pages) must keep the data already held, not wipe it."""
    r = R.VulnDbRefresher(fetcher=_fake_fetcher_feeds())
    r.refresh()                                   # seed a good bundle
    assert r.bundle_callable()["kev"] == ["CVE-KEV"]

    def empty_fetch(sources=None, ecosystems=None, *, only=None, now=None):
        feed = {"records": [], "epss": {}, "kev": [], "exploits": [], "nvd": {}, "cwe": {}}
        import hashlib
        data = json.dumps(feed, sort_keys=True).encode()
        m = {"format_version": 1, "fetched_at_epoch": 1, "record_count": 0, "epss_count": 0,
             "kev_count": 0, "nvd_count": 0, "cwe_count": 0, "exploit_count": 0,
             "feed_bytes": len(data), "feed_sha256": hashlib.sha256(data).hexdigest(),
             "fetched_feeds": ["kev"],
             "sources": [{"name": "kev", "ok": False, "detail": "timed out", "bytes": 0}],
             "any_source_failed": True}
        return VF.FetchResult(feed=feed, manifest=m, sources=[])
    r._fetch = empty_fetch
    r.refresh(only={"kev"})                       # a FAILED kev refresh
    assert r.bundle_callable()["kev"] == ["CVE-KEV"]   # preserved, not wiped


def test_service_single_feed_refresh():
    r = R.VulnDbRefresher(fetcher=_fake_fetcher_feeds())
    svc = _service(vulndb_refresher=r)
    out = svc.vulndb_refresh(triggered_by="carol", feed="kev")
    feeds = {f["key"]: f for f in out["feeds"]}
    assert feeds["kev"]["provenance"] == "live"
    assert "CVE-KEV" in svc._vuln_bundle()["kev"]


# ── R-35 (2026-11-09 review): the warm start verifies, and "signed" means verified ──────
_R35_SEED = bytes.fromhex("5a" * 32)


def _r35_signed_feed(tmp_path):
    out = str(tmp_path / "feed.json")
    st = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1", "CVE-2"]]), out_path=out,
                           sign_key_hex=_R35_SEED.hex(), clock=lambda: 1).refresh()
    assert st["signed"] is True
    return out


def _r35_restart(out, **kw):
    kw.setdefault("sign_key_hex", _R35_SEED.hex())
    return R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-X"]]), out_path=out, **kw)


def _r35_rejected(r):
    st = r.status()
    assert r.bundle_callable() is None
    assert st["has_signatures"] is False and st["signed"] is False
    assert st["record_count"] == 0 and st["last_error"]
    return st


def test_r35_signed_feed_warm_starts_verified(tmp_path):
    r = _r35_restart(_r35_signed_feed(tmp_path))
    st = r.status()
    assert {x["id"] for x in r.bundle_callable()["records"]} == {"CVE-1", "CVE-2"}
    assert st["signed"] is True and st["last_error"] is None


def test_r35_tampered_persisted_feed_is_refused_on_warm_start(tmp_path):
    out = _r35_signed_feed(tmp_path)
    blank = {"records": [], "kev": [], "epss": {}, "exploits": [], "nvd": {}, "cwe": {}}
    with open(out, "wb") as fh:                    # a hub-local file write blanks the CVE engine
        fh.write(json.dumps(blank, sort_keys=True, separators=(",", ":")).encode())
    st = _r35_rejected(_r35_restart(out))
    assert "REJECTED" in st["last_error"]


def test_r35_persisted_feed_without_a_signature_is_refused(tmp_path):
    out = _r35_signed_feed(tmp_path)
    os.remove(out + ".sig")
    _r35_rejected(_r35_restart(out))


def test_r35_pinned_public_key_alone_verifies_the_feed(tmp_path):
    """A process that only reads the feed (the worker) pins the PUBLIC key and holds no seed."""
    out = _r35_signed_feed(tmp_path)
    pub = aws_ed25519.publickey(_R35_SEED)
    r = _r35_restart(out, sign_key_hex=None, pubkey=pub.hex())
    assert r.bundle_callable() is not None and r.status()["signed"] is True
    (tmp_path / "pin.pub").write_text(pub.hex() + "\n")
    assert _r35_restart(out, sign_key_hex=None, pubkey=str(tmp_path / "pin.pub")).status()["signed"]
    other = aws_ed25519.publickey(bytes.fromhex("6b" * 32))
    _r35_rejected(_r35_restart(out, sign_key_hex=None, pubkey=other.hex()))
    _r35_rejected(_r35_restart(out, sign_key_hex=None, pubkey="ab" * 31 + "c"))   # unresolvable


def test_r35_signing_failure_is_reported_and_not_signed(tmp_path):
    out = str(tmp_path / "feed.json")
    (tmp_path / "feed.json.sig").write_text("00" * 64)        # a stale signature from before
    r = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]), out_path=out,
                          sign_key_hex="deadbeef")            # 4 bytes: cannot sign
    st = r.refresh()
    assert st["signed"] is False and "CNAPP_VULNDB_SIGN_KEY" in (st["last_error"] or "")
    assert st["record_count"] == 1                            # the fresh bundle is still served
    assert not os.path.exists(out + ".sig")                   # no stale signature beside it
    _r35_rejected(_r35_restart(out, sign_key_hex="deadbeef"))


def test_r35_sign_key_that_is_not_the_pinned_key_is_not_signed(tmp_path):
    out = str(tmp_path / "feed.json")
    other = aws_ed25519.publickey(bytes.fromhex("6b" * 32))
    r = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]), out_path=out,
                          sign_key_hex=_R35_SEED.hex(), pubkey=other.hex())
    st = r.refresh()
    assert st["signed"] is False and "does not match" in st["last_error"]


def test_r35_unsigned_deployment_loads_and_says_unsigned(tmp_path):
    """No key at all: the persisted feed loads as before, and is reported as UNSIGNED."""
    out = str(tmp_path / "feed.json")
    st = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]), out_path=out).refresh()
    assert st["signed"] is False and st["last_error"] is None
    r = _r35_restart(out, sign_key_hex=None)
    assert r.bundle_callable() is not None
    assert r.status()["signed"] is False and r.status()["last_error"] is None
    # an in-memory refresh with a key but nowhere to persist is not signed either
    mem = R.VulnDbRefresher(fetcher=_fake_fetcher([["CVE-1"]]), sign_key_hex=_R35_SEED.hex())
    assert mem.refresh()["signed"] is False


def test_r35_from_env_pins_the_public_key(tmp_path):
    out = _r35_signed_feed(tmp_path)
    pub = aws_ed25519.publickey(_R35_SEED).hex()
    env = {"CNAPP_VULNDB_LIVE_FETCH": "1", "CNAPP_VULNDB_OUT": out}
    assert R.from_env({**env, "CNAPP_VULNDB_PUBKEY": pub}).status()["signed"] is True
    wrong = aws_ed25519.publickey(bytes.fromhex("6b" * 32)).hex()
    _r35_rejected(R.from_env({**env, "CNAPP_VULNDB_PUBKEY": wrong}))
