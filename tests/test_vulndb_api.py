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
