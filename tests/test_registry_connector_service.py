"""Batch 6 · R3 — PlatformService non-AWS registry connector wiring: list (secret-masked),
scan (agentless pull + side-scan via injected egress seams), cached image rows, and the
/registries* routes. The egress seams (registry_request / registry_blob_get) are injected fakes,
so no socket is touched and the whole flow is offline. Config-driven — no DB schema."""
import io
import json
import os
import sys
import tarfile
from urllib.parse import urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state
from hub import cnapp_connectors as cc
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService

_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_GZIP_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"


def _layer(files):
    buf = io.BytesIO()
    tf = tarfile.open(fileobj=buf, mode="w:gz")
    for path, data in files.items():
        ti = tarfile.TarInfo(path)
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    tf.close()
    return buf.getvalue()


# A root filesystem whose OS the side-scan identifies and inventories, and a signature
# bundle with one record: with both, a scan is one whose CVE match really ran (CB-1).
_DEBIAN = b'ID=debian\nVERSION_ID="12"\n'
_DPKG = (b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1\n"
         b"Architecture: amd64\n\n")
_OS_FILES = {"etc/os-release": _DEBIAN, "var/lib/dpkg/status": _DPKG}
SIGNATURES = {"records": [{"id": "CVE-2099-1", "affected": [
    {"package": {"ecosystem": "Debian:12", "name": "zlib1g"}, "versions": ["0"]}]}],
    "epss": {}, "kev": set(), "exploits": set()}


class _Reg:
    """Anonymous mock registry (one Debian image with a lodash package) for the injected
    seams."""
    def __init__(self):
        layer = _layer({**_OS_FILES, "app/node_modules/lodash/package.json":
                        b'{"name":"lodash","version":"4.17.20"}'})
        man = {"mediaType": _MANIFEST, "layers": [{"mediaType": _GZIP_LAYER, "digest": "sha256:L1"}]}
        self._man = (man, "sha256:img")
        self._blob = layer

    def request(self, url, *, allowed_hosts, headers=None, method="GET", data=None,
                max_bytes=None, timeout=None):
        path = urlparse(url).path
        if path == "/v2/":
            return 200, {}, b""
        if "/manifests/" in path:
            man, digest = self._man
            return 200, {"docker-content-digest": digest}, json.dumps(man).encode()
        return 404, {}, b""

    def blob_get(self, url, *, headers=None, allowed_hosts, max_bytes=None, timeout=None):
        return self._blob


GHCR_CONN = {"connector_id": "ghcr-main", "type": "ghcr", "enabled": True,
             "secret_ref": "ssm://ghcr", "images": ["org/app:v1"]}
PUB_CONN = {"connector_id": "pub", "type": "harbor", "host": "harbor.corp", "enabled": True,
            "images": ["team/api:1.0"]}
DISABLED_CONN = {"connector_id": "off", "type": "dockerhub", "images": ["library/nginx"]}


def _svc(connectors, *, reg=None):
    r = AccountRegistry.open(":memory:")
    reg = reg or _Reg()
    return PlatformService(
        registry=r, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "x", secret_reader=lambda ref: "tok",
        connectors=cc.ConnectorStore(r._be), state=aws_state.StateStore(r._be),
        registry_connectors=connectors, vuln_bundle=SIGNATURES,
        registry_request=reg.request, registry_blob_get=reg.blob_get, clock=lambda: 5000)


# ── list (secret-masked, config-driven) ───────────────────────────────────────
def test_list_connectors_masks_secret_and_precedes_scan():
    svc = _svc([GHCR_CONN, DISABLED_CONN])
    rows = {r["connector_id"]: r for r in svc.list_registry_connectors()}
    assert rows["ghcr-main"]["secret_configured"] is True
    assert "secret_ref" not in rows["ghcr-main"] and "ssm://ghcr" not in str(rows)
    assert rows["ghcr-main"]["host"] == "ghcr.io"
    assert rows["ghcr-main"]["last_scan"] is None                 # nothing scanned yet
    assert rows["off"]["enabled"] is False


def test_bad_connector_dropped_on_load():
    # An unknown type never pulls — but it is LISTED with its config error, disabled, so the
    # operator learns why it is not scanning instead of watching it silently vanish.
    svc = _svc([GHCR_CONN, {"connector_id": "x", "type": "bogus"}])
    rows = {r["connector_id"]: r for r in svc.list_registry_connectors()}
    assert set(rows) == {"ghcr-main", "x"}
    assert "config_error" not in rows["ghcr-main"]
    assert rows["x"]["enabled"] is False and "unknown registry type" in rows["x"]["config_error"]
    assert rows["x"]["images"] == [] and rows["x"]["last_scan"] is None
    assert [rc.connector_id for rc in svc.registry_connectors] == ["ghcr-main"]
    res = svc.scan_registry_connector("x")
    assert res["images"] == [] and any("rejected" in n for n in res["notes"])


def test_a_bad_regex_is_listed_with_its_message_and_never_pulls():
    bad = {"connector_id": "rx", "type": "harbor", "host": "harbor.corp", "enabled": True,
           "repositories": ["team/app"], "include": {"tags": ["(a+)+"]}}
    svc = _svc([bad])
    row = svc.list_registry_connectors()[0]
    assert row["connector_id"] == "rx" and "include.tags[0]" in row["config_error"]
    assert svc.scan_registry_connector("rx")["images"] == []


def test_a_rejected_entry_is_shown_only_to_its_own_workspace():
    svc = _svc([{"connector_id": "a", "type": "bogus", "workspace_id": "ws-a"},
                {"connector_id": "b", "type": "bogus", "workspace_id": "ws-b"},
                {"connector_id": "z", "type": "bogus", "workspace_id": 7}])
    svc.workspaces = object()                     # a multi-tenant hub
    assert [r["connector_id"] for r in svc.list_registry_connectors(workspace_id="ws-a")] == ["a"]
    assert [r["connector_id"] for r in svc.list_registry_connectors(workspace_id="ws-b")] == ["b"]
    # a malformed binding is never widened to a tenant; only the unscoped view sees it
    assert {r["connector_id"] for r in svc.list_registry_connectors()} == {"a", "b", "z"}


def test_a_duplicate_id_is_not_listed_twice():
    # a second definition of a live id — valid or not — is recorded, never listed as a twin row
    svc = _svc([GHCR_CONN, dict(GHCR_CONN, name="dup"), dict(GHCR_CONN, type="bogus")])
    assert [r["connector_id"] for r in svc.list_registry_connectors()] == ["ghcr-main"]
    errors = [r["error"] for r in svc.registry_connector_rejections]
    assert len(errors) == 2 and "duplicate" in errors[0] and "unknown registry type" in errors[1]


def test_scan_entry_reports_enumeration_gaps():
    conn = {"connector_id": "disc", "type": "generic", "host": "reg.corp", "enabled": True,
            "discover": True}
    svc = _svc([conn])                            # _Reg serves no /v2/_catalog -> 404
    res = svc.scan_registry_connector("disc")
    assert res["images"] == [] and res["complete"] is False
    assert res["gaps"][0]["stage"] == "catalog" and "404" in res["gaps"][0]["reason"]
    assert svc.list_registry_connectors()[0]["last_scan"]["gaps"] == 1


def test_a_clean_scan_is_complete():
    res = _svc([GHCR_CONN]).scan_registry_connector("ghcr-main")
    assert res["complete"] is True and res["gaps"] == []


# ── scan (agentless pull + side-scan via injected seams) ──────────────────────
def test_scan_connector_pulls_and_sidescans():
    svc = _svc([GHCR_CONN])
    res = svc.scan_registry_connector("ghcr-main")
    assert len(res["images"]) == 1
    im = res["images"][0]
    assert im["ok"] is True and im["deployed"] is False
    assert im["scan_sources"] == ["oci-sidescan:ghcr"]
    assert im["components"] >= 1 and im["digest"] == "sha256:img"
    # cached: a subsequent list carries the last-scan summary + images endpoint returns the row
    rows = {r["connector_id"]: r for r in svc.list_registry_connectors()}
    assert rows["ghcr-main"]["last_scan"]["images"] == 1
    assert svc.list_registry_connector_images("ghcr-main")[0]["node_id"] == im["node_id"]


def test_scan_unknown_connector_is_safe_noop():
    svc = _svc([GHCR_CONN])
    res = svc.scan_registry_connector("nope")
    assert res["images"] == [] and any("unknown" in n for n in res["notes"])


def test_scan_disabled_connector_is_safe_noop():
    svc = _svc([DISABLED_CONN])
    res = svc.scan_registry_connector("off")
    assert res["images"] == [] and any("disabled" in n for n in res["notes"])


def test_images_empty_before_scan():
    assert _svc([GHCR_CONN]).list_registry_connector_images() == []


# ── API routes ────────────────────────────────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False

api = pytest.mark.skipif(not _HAVE_FASTAPI, reason="fastapi not installed")


def _client(svc, role="admin"):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_role=lambda: role))


@api
def test_route_registries_list_and_scan():
    c = _client(_svc([GHCR_CONN]))
    r = c.get("/registries")
    assert r.status_code == 200 and r.json()[0]["connector_id"] == "ghcr-main"
    s = c.post("/registries/ghcr-main/scan")
    assert s.status_code == 200 and len(s.json()["images"]) == 1
    imgs = c.get("/registries/images")
    assert imgs.status_code == 200 and imgs.json()[0]["scan_sources"] == ["oci-sidescan:ghcr"]


@api
def test_route_scan_requires_admin():
    c = _client(_svc([GHCR_CONN]), role="viewer")
    assert c.post("/registries/ghcr-main/scan").status_code == 403
    assert c.get("/registries").status_code == 200          # viewer may list


# ── CB-1: a scan that matched nothing against any CVE is never "no known CVE" ──
class _OsReg(_Reg):
    """One image whose root filesystem is ``files``."""
    def __init__(self, files):
        super().__init__()
        self._blob = _layer(files)


def _svc_with(files, bundle):
    r = AccountRegistry.open(":memory:")
    reg = _OsReg(files)
    return PlatformService(
        registry=r, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "x", secret_reader=lambda ref: "tok",
        connectors=cc.ConnectorStore(r._be), state=aws_state.StateStore(r._be),
        registry_connectors=[GHCR_CONN], vuln_bundle=bundle,
        registry_request=reg.request, registry_blob_get=reg.blob_get, clock=lambda: 5000)


def test_a_scan_with_no_signatures_is_a_gap_and_no_image_is_matched():
    svc = _svc_with(_OS_FILES, None)                   # a hub that holds no signature
    res = svc.scan_registry_connector("ghcr-main")
    (im,) = res["images"]
    assert im["ok"] is True and im["vuln_count"] == 0
    assert im["matched"] is False and "no vulnerability signatures" in im["match_note"]
    assert res["complete"] is False and res["status"] == "incomplete"
    assert [g["stage"] for g in res["gaps"]] == ["vulnerability-match"]
    ls = svc.list_registry_connectors()[0]["last_scan"]
    assert ls["status"] == "incomplete" and ls["gaps"] == 1 and ls["unmatched"] == 1
    # the stored row says it too, so the Images tab cannot draw a green chip later
    assert svc.list_registry_connector_images("ghcr-main")[0]["matched"] is False


def test_an_image_whose_os_inventory_was_skipped_is_not_matched():
    files = {"etc/os-release": b'ID=wolfi\nVERSION_ID="1"\n'}
    svc = _svc_with(files, SIGNATURES)
    res = svc.scan_registry_connector("ghcr-main")
    (im,) = res["images"]
    assert im["ok"] is True and im["vuln_count"] == 0 and im["matched"] is False
    assert "unknown distro 'wolfi'" in im["match_note"]
    assert res["gaps"] == [] and res["status"] == "incomplete"
    ls = svc.list_registry_connectors()[0]["last_scan"]
    assert ls["unmatched"] == 1 and ls["notes_total"] >= 1
    assert any("wolfi" in n for n in ls["notes"])


def test_an_image_that_was_inventoried_and_matched_says_so():
    svc = _svc_with(_OS_FILES, SIGNATURES)
    res = svc.scan_registry_connector("ghcr-main")
    (im,) = res["images"]
    assert im["matched"] is True and im["match_note"] == "", im
    assert res["status"] == "completed" and res["complete"] is True
    assert svc.list_registry_connectors()[0]["last_scan"]["unmatched"] == 0


def test_scan_status_reads_a_row_stored_before_matched_existed_as_it_was():
    from hub import cnapp_registries as RA
    assert RA.scan_status({"images": [{"ok": True}], "gaps": []}) == "completed"
    assert RA.scan_status({"images": [{"ok": True, "matched": False}], "gaps": []}) == "incomplete"
    assert RA.match_state(False, ["x"], True) == {"matched": False, "match_note": ""}
