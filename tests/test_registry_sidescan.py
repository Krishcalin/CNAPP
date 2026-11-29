"""Phase-4 Slice-5 · B5 — the _scan_registry_images orchestrator (Tier-B layer-pull).

Two-key gate (off by default), CWPP-05/06 emission, native+sidescan convergence on one
ECRImage node, and fail-open on a denied pull.
"""
import io
import json
import os
import sys
import tarfile
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import aws_sidescan
from test_live_scanner import make_scanner, MockPaginator

_URI = "1.dkr.ecr.us-east-1.amazonaws.com/app"
_NODE = f"{_URI}@sha256:img"

_REPO = {"repositoryName": "app", "repositoryUri": _URI,
         "imageScanningConfiguration": {"scanOnPush": True},
         "encryptionConfiguration": {"encryptionType": "AES256"}}

# lodash 4.17.20 is < fixed 4.17.21 -> vulnerable
_LODASH_OSV = {"id": "CVE-2024-2", "aliases": ["CVE-2024-2"],
               "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                             "ranges": [{"type": "SEMVER",
                                         "events": [{"introduced": "4.0.0"},
                                                    {"fixed": "4.17.21"}]}]}],
               "severity": [{"type": "CVSS_V3", "score": "7.5"}]}


def _layer(files):
    buf = io.BytesIO()
    tf = tarfile.open(fileobj=buf, mode="w:gz")
    for path, data in files.items():
        ti = tarfile.TarInfo(path)
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    tf.close()
    return buf.getvalue()


_LODASH_LAYER = _layer({"app/node_modules/lodash/package.json":
                        b'{"name":"lodash","version":"4.17.20"}'})


def _ecr(native_findings, images=None, layer_digest="sha256:L1"):
    images = images or [{"imageDigest": "sha256:img", "imageTags": ["v1"], "imagePushedAt": 1}]
    ecr = MagicMock()
    ecr.describe_repositories.return_value = {"repositories": [_REPO]}
    ecr.get_paginator.return_value = MockPaginator("imageDetails", images)
    ecr.describe_image_scan_findings.return_value = {"imageScanFindings": native_findings}
    manifest = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "digest": layer_digest}]})
    ecr.batch_get_image.return_value = {"images": [{"imageManifest": manifest}]}
    ecr.get_download_url_for_layer.return_value = {"downloadUrl": "https://layer"}
    return ecr


def _scanner(ecr, *, images_on=False, feed_recs=(_LODASH_OSV,), kev=frozenset()):
    s = make_scanner(["ECR"])
    s._clients["ecr:us-east-1"] = ecr
    if images_on:
        s.side_scan_images = True
        s._layer_get = lambda u: _LODASH_LAYER
        feed = aws_sidescan.OSVFeed.from_records(list(feed_recs))
        s._vuln_db_bundle = (feed, {}, set(kev), set())
        s._vuln_db_loaded = True
    return s


def test_registry_sidescan_off_by_default():
    ecr = _ecr({"findings": []})
    s = _scanner(ecr, images_on=False)
    s._check_ecr()
    assert not any(r.check_id in ("CWPP-05", "CWPP-06") for r in s.results)
    ecr.batch_get_image.assert_not_called()               # no layer pull without the flag


def test_registry_sidescan_emits_and_converges_on_one_node():
    ecr = _ecr({"findings": [{"name": "CVE-NATIVE-1", "severity": "HIGH"}]})
    s = _scanner(ecr, images_on=True)
    s._check_ecr()
    # Tier-B own-SBOM CVE surfaces as CWPP-05
    assert any(r.check_id == "CWPP-05" and "CVE-2024-2" in r.message for r in s.results)
    # native (CNT-02) + sidescan both landed HAS_VULN on the SAME ECRImage node
    hv = [e for e in s.graph.to_dict()["edges"]
          if e["kind"] == "HAS_VULN" and e["source"] == _NODE]
    sources = {e.get("scan_source") for e in hv}
    assert "ecr-native-scan" in sources and "ecr-sidescan" in sources


def test_registry_sidescan_kev_is_critical_cwpp06():
    ecr = _ecr({"findings": []})
    s = _scanner(ecr, images_on=True, kev={"CVE-2024-2"})
    s._check_ecr()
    assert any(r.check_id == "CWPP-06" and r.severity == "CRITICAL" for r in s.results)
    assert not any(r.check_id == "CWPP-05" for r in s.results)   # KEV routes to 06, not 05


def test_registry_sidescan_pull_denied_fails_open():
    ecr = _ecr({"findings": []})
    ecr.get_download_url_for_layer.side_effect = RuntimeError("AccessDenied")
    s = _scanner(ecr, images_on=True)
    s._check_ecr()
    assert not any(r.check_id in ("CWPP-05", "CWPP-06") for r in s.results)   # no false CVE
    assert any(r.check_id == "CWPP-04" and r.status == "INFO"
               and "skipped" in r.message for r in s.results)


_LODASH_MED = {"id": "CVE-2024-9", "aliases": ["CVE-2024-9"],
               "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                             "ranges": [{"type": "SEMVER",
                                         "events": [{"introduced": "4.0.0"},
                                                    {"fixed": "4.17.21"}]}]}],
               "severity": [{"type": "CVSS_V3", "score": "5.0"}]}   # -> MEDIUM band


def test_registry_sidescan_filters_low_medium_non_kev():
    # a MEDIUM, non-KEV registry CVE must NOT emit a CWPP finding (matches Tier-A's CRIT/HIGH law).
    ecr = _ecr({"findings": []})
    s = _scanner(ecr, images_on=True, feed_recs=(_LODASH_MED,))
    s._check_ecr()
    assert not any(r.check_id in ("CWPP-05", "CWPP-06") for r in s.results)


def test_registry_only_image_stays_off_attack_path():
    # A registry-only image (no inbound RUNS_IMAGE from a reachable workload, no EXPOSED_TO)
    # carries HAS_VULN but can NEVER enter an attack path: nothing routes INTO it via an
    # E_PATH edge, and there is no internet source. So aws_correlate stays byte-frozen and a
    # registry KEV never becomes a false CRITICAL — it ranks shift-left.
    from engine import aws_correlate
    ecr = _ecr({"findings": []})
    s = _scanner(ecr, images_on=True, kev={"CVE-2024-2"})       # even a KEV image
    s._check_ecr()
    edges = s.graph.to_dict()["edges"]
    assert any(e["kind"] == "HAS_VULN" and e["source"] == _NODE for e in edges)   # KEV is on the node
    inbound_path_edges = [e for e in edges
                          if e["target"] == _NODE and e["kind"] in aws_correlate.E_PATH]
    assert inbound_path_edges == []                             # nothing routes INTO the image
    assert s.graph.node("internet") is None                    # no entry seed -> no path at all


# ── SS-2: a layer member the overlay cannot keep is stated, never a silent zero ──
from engine import aws_registry_sbom

_DEB12 = b'ID=debian\nVERSION_ID="12"\n'
_STATUS = (b"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\n"
           b"Version: 3.0.1\n\n")
_OPENSSL_OSV = {"id": "CVE-2099-0001", "aliases": ["CVE-2099-0001"],
                "database_specific": {"severity": "CRITICAL"},
                "affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl"},
                              "ranges": [{"type": "ECOSYSTEM",
                                          "events": [{"introduced": "0"}, {"fixed": "9.0"}]}]}]}


def _layer2(files=None, symlinks=(), hardlinks=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, data in (files or {}).items():
            ti = tarfile.TarInfo(path)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for kind, pairs in ((tarfile.SYMTYPE, symlinks), (tarfile.LNKTYPE, hardlinks)):
            for path, target in pairs:
                ti = tarfile.TarInfo(path)
                ti.type, ti.linkname = kind, target
                tf.addfile(ti)
    return buf.getvalue()


def _pulled(layers, notes=None):
    return aws_registry_sbom.scan_pulled_layers(
        layers, repo="app", repo_uri=_URI, digest="sha256:img", tags=["v1"], node_id=_NODE,
        feed=aws_sidescan.OSVFeed.from_records([_OPENSSL_OSV]), epss={}, kev=set(),
        notes=notes if notes is not None else [])


def test_a_small_package_database_is_read_and_matched():
    r = _pulled([_layer2({"etc/os-release": _DEB12, "var/lib/dpkg/status": _STATUS})])
    assert r.ok and [v.cve for v in r.result.vulns] == ["CVE-2099-0001"]


def test_a_package_database_over_the_file_cap_fails_closed_never_zero_packages():
    """It used to be skipped with a bare continue: ok=True, no package, no CVE, no note."""
    big = _STATUS + b"#" * 10_000_001
    notes = []
    r = _pulled([_layer2({"etc/os-release": _DEB12, "var/lib/dpkg/status": big})], notes)
    assert not r.ok and r.result is None
    assert r.note == "package-db-unread: /var/lib/dpkg/status"
    assert any("per-file cap" in n and "/var/lib/dpkg/status" in n for n in notes)


def test_the_ecr_scan_reports_an_unread_package_database_as_a_skipped_image():
    big = _STATUS + b"#" * 10_000_001
    ecr = _ecr({"findings": []})
    s = _scanner(ecr, images_on=True)
    s._layer_get = lambda u: _layer2({"etc/os-release": _DEB12, "var/lib/dpkg/status": big})
    s._check_ecr()
    rows = [r for r in s.results if r.check_id == "CWPP-04"]
    assert any(r.status == "INFO" and "skipped" in r.message
               and "package-db-unread: /var/lib/dpkg/status" in r.message for r in rows)
    assert not any(r.check_id in ("CWPP-05", "CWPP-06") for r in s.results)
    assert s.registry_sboms == []


def test_a_skipped_file_that_is_no_package_database_is_a_note_on_the_result():
    notes = []
    r = _pulled([_layer2({"etc/os-release": _DEB12, "var/lib/dpkg/status": _STATUS,
                          "opt/model.bin": b"\x00" * 10_000_001})], notes)
    assert r.ok and len(r.result.packages) == 1
    assert any("1 image file(s) not read" in n and "/opt/model.bin" in n
               for n in r.result.notes)
    assert any("/opt/model.bin" in n for n in notes)


def test_a_package_database_behind_a_directory_symlink_is_read():
    r = _pulled([_layer2({"etc/os-release": _DEB12, "usr/share/dpkgdb/status": _STATUS},
                         symlinks=[("var/lib/dpkg", "../../usr/share/dpkgdb")])])
    assert r.ok and [p.name for p in r.result.packages] == ["openssl"]


def test_a_directory_symlink_loop_on_the_way_to_a_package_database_fails_closed():
    r = _pulled([_layer2({"etc/os-release": _DEB12},
                         symlinks=[("var/lib/dpkg", "../../srv/a"), ("srv/a", "../var/lib/dpkg")])])
    assert not r.ok and r.note.startswith("package-db-unread")


def test_files_past_the_total_cap_are_counted_and_named():
    stats, notes = {}, []
    merged = aws_sidescan.merge_layers(
        [_layer2({"big/blob": b"x" * 2000}),
         _layer2({"etc/os-release": _DEB12, "var/lib/dpkg/status": _STATUS})],
        max_total_bytes=1000, notes=notes, stats=stats)
    assert sorted(merged) == ["/big/blob"]
    assert stats == {"skipped_total_cap": 2,
                     "skipped_package_db": ["/etc/os-release", "/var/lib/dpkg/status"]}
    assert len(notes) == 1 and "2 image file(s) not read" in notes[0] and "whole image" in notes[0]


def test_a_hard_link_to_a_lower_layer_file_resolves_and_one_to_nowhere_is_counted():
    stats, notes = {}, []
    merged = aws_sidescan.merge_layers(
        [_layer2({"usr/lib/a": _STATUS}),
         _layer2(hardlinks=[("var/lib/dpkg/status", "usr/lib/a"), ("opt/x", "no/such/file")])],
        notes=notes, stats=stats)
    assert merged["/var/lib/dpkg/status"] == _STATUS and "/opt/x" not in merged
    assert stats == {"unresolved_links": 1}
    assert len(notes) == 1 and "/opt/x" in notes[0]

    stats = {}
    aws_sidescan.merge_layers([_layer2(hardlinks=[("var/lib/dpkg/status", "gone")])], stats=stats)
    assert stats == {"unresolved_links": 1, "skipped_package_db": ["/var/lib/dpkg/status"]}


def test_a_skipped_file_hides_the_lower_layers_copy_and_an_upper_file_replaces_a_skip():
    big = b"#" * 2000
    # the upper layer's oversize status must not leave the base layer's stale one in place
    stats = {}
    merged = aws_sidescan.merge_layers(
        [_layer2({"var/lib/dpkg/status": _STATUS}), _layer2({"var/lib/dpkg/status": big})],
        max_file_bytes=1000, stats=stats)
    assert "/var/lib/dpkg/status" not in merged
    assert stats == {"skipped_oversize": 1, "skipped_package_db": ["/var/lib/dpkg/status"]}
    # the other way round, the final filesystem holds the readable file: nothing was skipped
    stats, notes = {}, []
    merged = aws_sidescan.merge_layers(
        [_layer2({"var/lib/dpkg/status": big}), _layer2({"var/lib/dpkg/status": _STATUS})],
        max_file_bytes=1000, notes=notes, stats=stats)
    assert merged["/var/lib/dpkg/status"] == _STATUS and stats == {} and notes == []


def test_a_known_distribution_with_no_package_read_says_so():
    r = _pulled([_layer2({"etc/os-release": _DEB12, "app/x": b"1"})])
    assert r.ok and r.result.packages == []
    assert any("dpkg distribution" in n and "not a clean result" in n for n in r.result.notes)
    # a database that could not be decoded has its own note, not this one as well
    ext = aws_sidescan.DictExtractor({"/etc/os-release": b"ID=centos\nVERSION_ID=7\n",
                                      "/var/lib/rpm/Packages": b"\x00bdb"})
    notes = aws_sidescan.sidescan_filesystem(ext, None, {}, set()).notes
    assert any("not decodable" in n for n in notes)
    assert not any("not a clean result" in n for n in notes)


# ── the ECR path reports what a scanned image did NOT read ───────────────────
def test_the_ecr_scan_emits_the_notes_of_an_image_it_did_scan():
    """The notes were collected into a throwaway list, so a partly read image had no row."""
    ecr = _ecr({"findings": []})
    s = _scanner(ecr, images_on=True)
    s._layer_get = lambda u: _layer2({"etc/os-release": _DEB12,
                                      "app/node_modules/lodash/package.json":
                                      b'{"name":"lodash","version":"4.17.20"}',
                                      "opt/model.bin": b"\x00" * 10_000_001})
    s._check_ecr()
    assert any(r.check_id == "CWPP-05" for r in s.results)            # it was scanned
    infos = [r.message for r in s.results if r.check_id == "CWPP-04" and r.status == "INFO"]
    assert any("not a clean result" in m and "app@sha256:img" in m for m in infos), infos
    assert any("1 image file(s) not read" in m and "/opt/model.bin" in m for m in infos), infos
    assert not any("no vulnerability feed" in m for m in infos)


def test_the_ecr_scan_reports_a_zstd_layer_as_an_image_not_scanned():
    ecr = _ecr({"findings": []})
    manifest = json.loads(ecr.batch_get_image.return_value["images"][0]["imageManifest"])
    manifest["layers"].append({"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                               "digest": "sha256:Z"})
    ecr.batch_get_image.return_value = {"images": [{"imageManifest": json.dumps(manifest)}]}
    s = _scanner(ecr, images_on=True)
    s._check_ecr()
    assert any(r.check_id == "CWPP-04" and r.status == "INFO" and "skipped" in r.message
               and "zstd" in r.message for r in s.results)
    assert not any(r.check_id in ("CWPP-05", "CWPP-06") for r in s.results)


def test_the_notes_of_one_image_are_not_copied_onto_the_result_of_the_next():
    shared = []
    first = _pulled([_layer2({"etc/os-release": _DEB12, "var/lib/dpkg/status": _STATUS,
                              "opt/model.bin": b"\x00" * 10_000_001})], shared)
    second = _pulled([_layer2({"etc/os-release": _DEB12, "var/lib/dpkg/status": _STATUS})], shared)
    assert any("/opt/model.bin" in n for n in first.result.notes)
    assert not any("/opt/model.bin" in n for n in second.result.notes)
