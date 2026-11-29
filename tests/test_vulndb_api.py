"""GET /org/vulndb/status + POST /org/vulndb/refresh — the "update signatures" API.

Pins the RBAC + opt-in posture that makes the live-fetch safe to ship: any authenticated
reader may see how current the signature DB is; the refresh (public-internet egress updating
a platform-global DB) is superadmin-only; and when live-fetch is NOT enabled the refresh is a
clean 409 with guidance, never a silent no-op. The fetch is an injected fake — no network."""
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_api
from hub.cnapp_api import Principal

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

from engine import aws_vulnfeed_fetch as VF          # noqa: E402
from hub import cnapp_vulndb_refresh as R            # noqa: E402
from hub.cnapp_registry import AccountRegistry       # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore       # noqa: E402

SUPER = Principal(subject="root", is_superadmin=True)
AUDITOR = Principal(subject="viewer", memberships={"ws-default": "auditor"})


def _fetcher():
    # Honours ``only`` so a per-feed refresh (?feed=kev) can be exercised without a socket.
    def fetch(sources=None, ecosystems=None, *, only=None, now=None):
        want = {f.lower() for f in only} if only else {"osv", "epss", "kev"}
        records = [{"id": "CVE-2021-1", "affected": [{"package":
                   {"ecosystem": "Debian:12", "name": "openssl"}}]}] if "osv" in want else []
        epss = {"CVE-2021-1": 0.9} if "epss" in want else {}
        kev = ["CVE-2021-1"] if "kev" in want else []
        feed = {"records": records, "epss": epss, "kev": kev, "exploits": []}
        data = json.dumps(feed, sort_keys=True).encode()
        return VF.FetchResult(feed=feed, manifest={
            "format_version": 1, "fetched_at_epoch": 1700000000, "record_count": len(records),
            "epss_count": len(epss), "kev_count": len(kev), "exploit_count": 0,
            "feed_bytes": len(data), "feed_sha256": hashlib.sha256(data).hexdigest(),
            "fetched_feeds": sorted(want),
            "sources": [{"name": n, "ok": True, "detail": "", "bytes": 1} for n in sorted(want)],
            "any_source_failed": False}, sources=[])
    return fetch


def _svc(with_refresher: bool):
    reg = AccountRegistry.open(":memory:")
    kw = dict(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
              cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
              secret_reader=lambda r: "x", workspaces=WorkspaceStore(reg._be),
              clock=lambda: 1700000000)
    if with_refresher:
        kw["vulndb_refresher"] = R.VulnDbRefresher(fetcher=_fetcher())
    return PlatformService(**kw)


def _client(svc, principal=SUPER):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))


def test_status_dormant_when_not_enabled():
    c = _client(_svc(False))
    r = c.get("/org/vulndb/status")
    assert r.status_code == 200
    assert r.json()["enabled"] is False and r.json()["has_signatures"] is False


def test_refresh_409_when_not_enabled():
    c = _client(_svc(False))
    r = c.post("/org/vulndb/refresh")
    assert r.status_code == 409
    assert "CNAPP_VULNDB_LIVE_FETCH" in r.json()["detail"]


def test_refresh_then_status_reflect_the_fetch():
    svc = _svc(True)
    c = _client(svc)
    r = c.post("/org/vulndb/refresh")
    assert r.status_code == 200
    body = r.json()
    assert body["record_count"] == 1 and body["kev_count"] == 1
    assert body["triggered_by"] == "root"
    st = c.get("/org/vulndb/status").json()
    assert st["enabled"] is True and st["has_signatures"] is True


def test_status_is_readable_by_auditor():
    c = _client(_svc(True), principal=AUDITOR)
    assert c.get("/org/vulndb/status").status_code == 200


def test_refresh_is_denied_to_non_superadmin():
    c = _client(_svc(True), principal=AUDITOR)
    assert c.post("/org/vulndb/refresh").status_code == 403


def test_status_lists_the_feed_catalogue():
    st = _client(_svc(True)).get("/org/vulndb/status").json()
    feeds = {f["key"]: f for f in st["feeds"]}
    assert set(feeds) == {"kev", "epss", "nvd", "cwe", "osv"}
    assert "CISA" in feeds["kev"]["provider"] and feeds["kev"]["licence"]
    assert "NVD" in feeds["nvd"]["name"] and "CWE" in feeds["cwe"]["name"]


def test_refresh_single_feed_via_query():
    c = _client(_svc(True))
    r = c.post("/org/vulndb/refresh?feed=kev")
    assert r.status_code == 200
    feeds = {f["key"]: f for f in r.json()["feeds"]}
    assert feeds["kev"]["provenance"] == "live" and feeds["kev"]["record_count"] == 1
    # OSV/EPSS were not part of this refresh, so they stay unavailable (nothing merged in).
    assert feeds["osv"]["provenance"] == "unavailable"


def test_every_feed_the_status_lists_can_be_refreshed_on_its_own():
    """The console draws an Update button per feed in the status. The route kept its own
    list of three, so the NVD and CWE buttons were answered 400 "unknown feed"."""
    c = _client(_svc(True))
    listed = [f["key"] for f in c.get("/org/vulndb/status").json()["feeds"]]
    assert set(listed) == set(VF.LOGICAL_FEEDS)
    for key in listed:
        assert c.post(f"/org/vulndb/refresh?feed={key}").status_code == 200, key


def test_refresh_unknown_feed_is_400():
    assert _client(_svc(True)).post("/org/vulndb/refresh?feed=bogus").status_code == 400


# ── CNAPP_VULN_DB: the static bundle the hub's documentation names is really loaded ──
def _bundle_file(tmp_path, data=None, name="feed.json"):
    p = tmp_path / name
    p.write_bytes(json.dumps(data if data is not None else {
        "records": [{"id": "CVE-2021-1", "affected": []}], "epss": {"CVE-2021-1": 0.5},
        "kev": ["CVE-2021-1"], "exploits": []}).encode())
    return str(p)


def _plain_kw():
    reg = AccountRegistry.open(":memory:")
    return dict(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                secret_reader=lambda r: "x", workspaces=WorkspaceStore(reg._be),
                clock=lambda: 1700000000)


def test_cnapp_vuln_db_unset_is_no_bundle_and_no_source():
    assert R.offline_bundle_from_env({}) == (None, None)


def test_cnapp_vuln_db_loads_the_documented_bundle(tmp_path):
    path = _bundle_file(tmp_path)
    bundle, src = R.offline_bundle_from_env({"CNAPP_VULN_DB": path})
    assert len(bundle["records"]) == 1 and bundle["kev"] == ["CVE-2021-1"]
    assert src["loaded"] is True and src["signed"] is False and src["error"] is None
    # a bare list of OSV records is the other form --vuln-db reads
    path2 = _bundle_file(tmp_path, [{"id": "CVE-2021-2"}], name="list.json")
    assert len(R.offline_bundle_from_env({"CNAPP_VULN_DB": path2})[0]["records"]) == 1


def test_cnapp_vuln_db_that_cannot_be_read_is_no_bundle_with_the_reason(tmp_path):
    bundle, src = R.offline_bundle_from_env({"CNAPP_VULN_DB": str(tmp_path / "absent.json")})
    assert bundle is None and src["loaded"] is False and "could not be loaded" in src["error"]
    bad = _bundle_file(tmp_path, 7, name="bad.json")
    bundle, src = R.offline_bundle_from_env({"CNAPP_VULN_DB": bad})
    assert bundle is None and "neither an object" in src["error"]


def test_cnapp_vuln_db_is_verified_when_a_key_is_pinned(tmp_path):
    from engine import aws_ed25519
    seed = bytes(range(32))
    pub = aws_ed25519.publickey(seed).hex()
    path = _bundle_file(tmp_path)
    env = {"CNAPP_VULN_DB": path, "CNAPP_VULNDB_PUBKEY": pub}
    bundle, src = R.offline_bundle_from_env(env)                 # no .sig beside it
    assert bundle is None and "REJECTED" in src["error"]
    raw = open(path, "rb").read()
    with open(path + ".sig", "w", encoding="utf-8") as fh:
        fh.write(aws_ed25519.sign(seed, raw).hex())
    bundle, src = R.offline_bundle_from_env(env)
    assert bundle is not None and src["signed"] is True and src["error"] is None
    bundle, src = R.offline_bundle_from_env({**env, "CNAPP_VULNDB_PUBKEY": "zz"})
    assert bundle is None and "does not resolve" in src["error"]


def test_cnapp_vuln_db_is_not_read_when_live_fetch_is_on(tmp_path):
    bundle, src = R.offline_bundle_from_env(
        {"CNAPP_VULN_DB": _bundle_file(tmp_path), "CNAPP_VULNDB_LIVE_FETCH": "1"})
    assert bundle is None and src["loaded"] is False and "not read" in src["ignored"]


def test_status_says_whether_the_static_bundle_holds_signatures(tmp_path):
    bundle, src = R.offline_bundle_from_env({"CNAPP_VULN_DB": _bundle_file(tmp_path)})
    st = _client(PlatformService(vuln_bundle=bundle, vuln_bundle_source=src,
                                 **_plain_kw())).get("/org/vulndb/status").json()
    assert st["enabled"] is False and st["has_signatures"] is True
    assert st["record_count"] == 1 and st["kev_count"] == 1
    assert st["offline_bundle"]["loaded"] is True
    # a file that did not load: no signatures, and the reason is the status's error
    bundle, src = R.offline_bundle_from_env({"CNAPP_VULN_DB": str(tmp_path / "nope.json")})
    st = _client(PlatformService(vuln_bundle=bundle, vuln_bundle_source=src,
                                 **_plain_kw())).get("/org/vulndb/status").json()
    assert st["has_signatures"] is False and "could not be loaded" in st["last_error"]


def test_build_service_reads_cnapp_vuln_db(tmp_path, monkeypatch):
    from hub import cnapp_server
    monkeypatch.setenv("CNAPP_DB_URL", "sqlite:///" + str(tmp_path / "hub.db"))
    monkeypatch.setenv("CNAPP_VULN_DB", _bundle_file(tmp_path))
    monkeypatch.delenv("CNAPP_VULNDB_LIVE_FETCH", raising=False)
    monkeypatch.delenv("CNAPP_VULNDB_PUBKEY", raising=False)
    built = cnapp_server.build_service()
    svc = built[0] if isinstance(built, tuple) else built
    assert len(svc._vuln_bundle()["records"]) == 1
    assert svc.vulndb_status()["has_signatures"] is True


# ── CB-18: a feed whose update failed is marked on its own row ────────────────
def test_a_failed_feed_keeps_its_data_and_its_row_says_the_update_failed():
    ok = _fetcher()

    def flaky(sources=None, ecosystems=None, *, only=None, now=None):
        res = ok(sources, ecosystems, only=only, now=now)
        res.feed["kev"] = []                                   # KEV could not be fetched
        res.manifest["kev_count"] = 0
        res.manifest["any_source_failed"] = True
        res.manifest["sources"] = [
            {"name": n, "ok": n != "kev", "detail": "timed out" if n == "kev" else "", "bytes": 1}
            for n in ("epss", "kev", "osv")]
        return res

    calls = {"n": 0}

    def fetch(sources=None, ecosystems=None, *, only=None, now=None):
        calls["n"] += 1
        return (ok if calls["n"] == 1 else flaky)(sources, ecosystems, only=only, now=now)

    r = R.VulnDbRefresher(fetcher=fetch)
    first = {f["key"]: f for f in r.refresh()["feeds"]}
    assert first["kev"]["ok"] is True and first["kev"]["record_count"] == 1
    st = r.refresh()
    rows = {f["key"]: f for f in st["feeds"]}
    assert st["any_source_failed"] is True and st["kev_count"] == 1      # the held data stays
    assert rows["kev"]["ok"] is False and rows["kev"]["record_count"] == 1
    assert "the last update failed: timed out" in rows["kev"]["detail"]
    assert rows["osv"]["ok"] is True and rows["epss"]["ok"] is True
    # the next good refresh clears the mark
    calls["n"] = 0
    assert {f["key"]: f for f in r.refresh()["feeds"]}["kev"]["ok"] is True
