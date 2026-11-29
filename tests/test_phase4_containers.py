"""Phase 4 (container-image + Lambda dependency scanning). Batch A: the OCI/Docker
layer overlay (merge_layers + ImageLayerExtractor) that presents a merged image
rootfs through the FilesystemExtractor Protocol and feeds the UNCHANGED Phase-3
side-scan pipeline. Pure/offline: synthetic tar.gz layers, no AWS, no disk."""
import io
import os
import sys
import tarfile
import zipfile
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
from engine import aws_sidescan as ss
from engine import aws_sidescan_lambda as lam
from engine import aws_sidescan_image as img
from engine import aws_graph


def _zip(files):
    buf = io.BytesIO()
    zf = zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED)
    for path, data in files.items():
        zf.writestr(path, data)
    zf.close()
    return buf.getvalue()


_LODASH_OSV = {"id": "CVE-2024-2", "aliases": ["CVE-2024-2"],
               "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                             "ranges": [{"type": "SEMVER",
                                         "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]}]}],
               "severity": [{"type": "CVSS_V3", "score": "7.5"}]}


def _layer(files=None, whiteouts=(), opaque_dirs=(), symlinks=()):
    """Build one gzip-tar image layer (bytes) from {relpath: bytes} + markers."""
    buf = io.BytesIO()
    tf = tarfile.open(fileobj=buf, mode="w:gz")
    for path, data in (files or {}).items():
        ti = tarfile.TarInfo(path)
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    for wo in whiteouts:
        d, _, b = wo.rpartition("/")
        marker = (d + "/.wh." + b) if d else ".wh." + b
        ti = tarfile.TarInfo(marker)
        ti.size = 0
        tf.addfile(ti, io.BytesIO(b""))
    for od in opaque_dirs:
        ti = tarfile.TarInfo(od.rstrip("/") + "/.wh..wh..opq")
        ti.size = 0
        tf.addfile(ti, io.BytesIO(b""))
    for link, target in symlinks:
        ti = tarfile.TarInfo(link)
        ti.type = tarfile.SYMTYPE
        ti.linkname = target
        tf.addfile(ti)
    tf.close()
    return buf.getvalue()


def test_merge_layers_overlay_upper_wins():
    m = ss.merge_layers([_layer({"etc/motd": b"lower", "app/keep": b"k"}),
                         _layer({"etc/motd": b"upper"})])
    assert m["/etc/motd"] == b"upper" and m["/app/keep"] == b"k"


def test_merge_layers_whiteout_deletes_lower():
    m = ss.merge_layers([_layer({"app/gone": b"x", "app/stay": b"y"}),
                         _layer(whiteouts=["app/gone"])])
    assert "/app/gone" not in m and m["/app/stay"] == b"y"


def test_merge_layers_opaque_dir_clears_lower_subtree():
    m = ss.merge_layers([_layer({"data/a": b"1", "data/sub/b": b"2", "other/c": b"3"}),
                         _layer({"data/new": b"n"}, opaque_dirs=["data"])])
    assert "/data/a" not in m and "/data/sub/b" not in m       # opaque cleared subtree
    assert m["/data/new"] == b"n" and m["/other/c"] == b"3"    # own file + sibling dir kept


def test_merge_layers_whiteout_applies_to_lower_only():
    # a whiteout + a re-add of the same path in the SAME layer -> the re-add wins
    m = ss.merge_layers([_layer({"x/f": b"old"}),
                         _layer({"x/f": b"new"}, whiteouts=["x/f"])])
    assert m["/x/f"] == b"new"


def test_merge_layers_symlink_baked():
    m = ss.merge_layers([_layer({"real/config": b"data"},
                                symlinks=[("link/config", "../real/config")])])
    assert m.get("/link/config") == b"data"


def test_merge_layers_bad_layer_fail_open():
    notes = []
    m = ss.merge_layers([b"not-a-tar-blob", _layer({"a": b"1"})], notes=notes)
    assert m["/a"] == b"1" and notes                          # bad layer noted, good kept


def test_merge_layers_traversal_guard():
    m = ss.merge_layers([_layer({"../escape": b"bad", "ok/file": b"good"})])
    assert not any("escape" in k for k in m) and m["/ok/file"] == b"good"


def test_merge_layers_file_size_cap():
    big = _layer({"huge": b"x" * 2000})
    m = ss.merge_layers([big], max_file_bytes=1000)
    assert "/huge" not in m                                    # oversize file skipped


def test_image_extractor_is_filesystem_extractor():
    ext = ss.ImageLayerExtractor([_layer({"etc/os-release": b"ID=alpine\nVERSION_ID=3.19\n"})])
    assert ext.read_file("/etc/os-release").startswith(b"ID=alpine")
    assert ext.exists("/etc/os-release") and not ext.exists("/nope")
    assert "/etc/os-release" in list(ext.walk("/etc", 100))


# ── installed-package metadata (no lockfile) — the recall lever ──────────────
def test_parse_node_package_json():
    pkgs = ss.parse_node_package_json(b'{"name":"lodash","version":"4.17.20"}')
    assert (pkgs[0].name, pkgs[0].version, pkgs[0].origin) == ("lodash", "4.17.20", "npm")
    assert ss.parse_node_package_json(b'{"name":"x"}') == []          # no version


def test_parse_python_metadata():
    meta = b"Metadata-Version: 2.1\nName: Django\nVersion: 3.2.0\nSummary: x\n\nbody\n"
    pkgs = ss.parse_python_metadata(meta)
    assert (pkgs[0].name, pkgs[0].version) == ("django", "3.2.0")     # PEP503-normalized


def test_parse_gemspec_name():
    assert ss.parse_gemspec_name("x/specifications/rails-7.0.0.gemspec")[0].name == "rails"
    nk = ss.parse_gemspec_name("specifications/nokogiri-1.15.0-x86_64-linux.gemspec")
    assert (nk[0].name, nk[0].version) == ("nokogiri", "1.15.0")      # platform ignored


def test_image_installed_metadata_no_lockfile():
    # a distroless-style image: no lockfile, just the installed trees
    layer = _layer({
        "app/node_modules/lodash/package.json": b'{"name":"lodash","version":"4.17.20"}',
        "usr/lib/python3.11/site-packages/django-3.2.0.dist-info/METADATA":
            b"Name: Django\nVersion: 3.2.0\n\n",   # under /usr/lib -> not a default root
        "opt/lib/ruby/gems/3.2.0/specifications/rails-7.0.0.gemspec": b"# ruby",
    })
    pkgs = ss.collect_app_packages(ss.ImageLayerExtractor([layer]))
    names = {(p.name, p.origin) for p in pkgs}
    assert ("lodash", "npm") in names               # node_modules/*/package.json
    assert ("rails", "gem") in names                # gemspec under /opt (a default root)


def test_image_end_to_end_app_dependency_cve():
    base = _layer({"etc/os-release": b"ID=ubuntu\nVERSION_ID=22.04\n",
                   "var/lib/dpkg/status": b""})
    app = _layer({"app/package-lock.json":
                  b'{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}'})
    ext = ss.ImageLayerExtractor([base, app])
    feed = ss.OSVFeed.from_records([{"id": "CVE-2024-2", "aliases": ["CVE-2024-2"],
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                      "ranges": [{"type": "SEMVER",
                                  "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]}]}],
        "severity": [{"type": "CVSS_V3", "score": "7.5"}]}])
    res = ss.sidescan_filesystem(ext, feed, {}, set())
    assert any(p.name == "lodash" for p in res.packages)
    assert any(v.cve == "CVE-2024-2" for v in res.vulns)      # image CVE via unchanged pipeline


# ── Lambda artifact extractor (LMB-07) ───────────────────────────────────────
def test_merge_lambda_artifact_roots():
    fn = _zip({"index.js": b"x", "node_modules/lodash/package.json":
               b'{"name":"lodash","version":"1.0.0"}'})
    layer = _zip({"nodejs/node_modules/ws/package.json": b'{"name":"ws","version":"8.0.0"}'})
    m = lam.merge_lambda_artifact(fn, [layer])
    assert "/var/task/index.js" in m                         # function code -> /var/task
    assert "/opt/nodejs/node_modules/ws/package.json" in m   # layer -> /opt


def test_merge_lambda_layer_overwrites_earlier():
    m = lam.merge_lambda_artifact(None, [_zip({"nodejs/x": b"L1"}), _zip({"nodejs/x": b"L2"})])
    assert m["/opt/nodejs/x"] == b"L2"                        # later layer wins


def test_lambda_artifact_end_to_end():
    fn = _zip({"node_modules/lodash/package.json": b'{"name":"lodash","version":"4.17.20"}'})
    ext = lam.LambdaArtifactExtractor(fn)
    feed = ss.OSVFeed.from_records([_LODASH_OSV])
    res = ss.sidescan_filesystem(ext, feed, {}, set())
    assert any(v.cve == "CVE-2024-2" for v in res.vulns)     # Lambda dep CVE via unchanged pipeline


def test_lambda_artifact_bad_zip_fail_open():
    notes = []
    m = lam.merge_lambda_artifact(b"not-a-zip", notes=notes)
    assert m == {} and notes


def test_lambda_artifact_traversal_guard():
    m = lam.merge_lambda_artifact(_zip({"../evil": b"x", "ok.py": b"y"}))
    assert "/var/task/ok.py" in m and not any("evil" in k for k in m)


def test_fetch_lambda_artifact_zip():
    lmb = MagicMock()
    lmb.get_function.return_value = {
        "Configuration": {"PackageType": "Zip", "Layers": [{"Arn": "arn:layer:1"}]},
        "Code": {"Location": "https://code"}}
    lmb.get_layer_version_by_arn.return_value = {"Content": {"Location": "https://layer"}}
    blobs = {"https://code": b"CODEZIP", "https://layer": b"LAYERZIP"}
    fz, lz, pt = lam.fetch_lambda_artifact(lmb, "fn", http_get=lambda u: blobs[u])
    assert fz == b"CODEZIP" and lz == [b"LAYERZIP"] and pt == "Zip"


def test_fetch_lambda_image_packagetype_routes_to_ecr():
    lmb = MagicMock()
    lmb.get_function.return_value = {"Configuration": {"PackageType": "Image"},
                                     "Code": {"ImageUri": "1.dkr.ecr..."}}
    fz, lz, pt = lam.fetch_lambda_artifact(lmb, "fn", http_get=lambda u: b"")
    assert pt == "Image" and fz is None and lz == []


def test_fetch_lambda_get_function_error_raises():
    lmb = MagicMock()
    lmb.get_function.side_effect = RuntimeError("AccessDenied")
    try:
        lam.fetch_lambda_artifact(lmb, "fn", http_get=lambda u: b"")
        assert False, "should raise LambdaArtifactUnavailable"
    except lam.LambdaArtifactUnavailable:
        pass


# ── live ECR layer-fetch bridge (mock-testable up to the network) ────────────
def test_fetch_ecr_layers_single_manifest_skips_config():
    ecr = MagicMock()
    manifest = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:cfg"},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:l1"},
                   {"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": "sha256:l2"}]})
    ecr.batch_get_image.return_value = {"images": [{"imageManifest": manifest}]}
    ecr.get_download_url_for_layer.side_effect = \
        lambda repositoryName, layerDigest: {"downloadUrl": f"https://{layerDigest}"}
    blobs = {"https://sha256:l1": b"L1", "https://sha256:l2": b"L2"}
    layers = img.fetch_ecr_layers(ecr, "app", {"imageDigest": "sha256:d"}, http_get=lambda u: blobs[u])
    assert layers == [b"L1", b"L2"]                         # config not fetched, order preserved


def test_fetch_ecr_layers_manifest_list_selects_amd64():
    ecr = MagicMock()
    index = json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
                      {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}}]})
    child = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:cl"}]})

    def _bgi(repositoryName, imageIds, acceptedMediaTypes):
        if imageIds[0].get("imageDigest") == "sha256:amd":
            return {"images": [{"imageManifest": child}]}
        return {"images": [{"imageManifest": index}]}
    ecr.batch_get_image.side_effect = _bgi
    ecr.get_download_url_for_layer.return_value = {"downloadUrl": "https://cl"}
    layers = img.fetch_ecr_layers(ecr, "app", {"imageDigest": "sha256:top"}, http_get=lambda u: b"CL")
    assert layers == [b"CL"]                                # amd64 child selected


def _ecr_with_layers(layers):
    ecr = MagicMock()
    manifest = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "layers": layers})
    ecr.batch_get_image.return_value = {"images": [{"imageManifest": manifest}]}
    ecr.get_download_url_for_layer.return_value = {"downloadUrl": "https://good"}
    return ecr


_GZ = "application/vnd.oci.image.layer.v1.tar+gzip"


def test_fetch_ecr_layers_skips_a_foreign_layer():
    ecr = _ecr_with_layers([
        {"mediaType": "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip", "digest": "sha256:f"},
        {"mediaType": _GZ, "digest": "sha256:good"}])
    layers = img.fetch_ecr_layers(ecr, "app", {"imageDigest": "d"}, http_get=lambda u: b"GOOD")
    assert layers == [b"GOOD"]


def test_fetch_ecr_layers_refuses_a_zstd_layer_rather_than_scan_a_partial_rootfs():
    """It used to skip the layer with a note the ECR caller threw away, and the rest of
    the image was scanned as if it were the whole of it."""
    import pytest
    ecr = _ecr_with_layers([
        {"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": "sha256:z"},
        {"mediaType": _GZ, "digest": "sha256:good"}])
    with pytest.raises(img.ImageFetchUnavailable, match="zstd"):
        img.fetch_ecr_layers(ecr, "app", {"imageDigest": "d"}, http_get=lambda u: b"GOOD")


def test_fetch_ecr_layers_refuses_more_layers_than_it_will_pull():
    import pytest
    ecr = _ecr_with_layers([{"mediaType": _GZ, "digest": f"sha256:{i}"} for i in range(4)])
    with pytest.raises(img.ImageFetchUnavailable, match="4 layers"):
        img.fetch_ecr_layers(ecr, "app", {"imageDigest": "d"}, http_get=lambda u: b"L",
                             max_layers=3)
    assert len(img.fetch_ecr_layers(ecr, "app", {"imageDigest": "d"}, http_get=lambda u: b"L",
                                    max_layers=4)) == 4


def test_fetch_ecr_layers_refuses_a_layer_with_no_digest():
    import pytest
    ecr = _ecr_with_layers([{"mediaType": _GZ}, {"mediaType": _GZ, "digest": "sha256:good"}])
    with pytest.raises(img.ImageFetchUnavailable, match="no digest"):
        img.fetch_ecr_layers(ecr, "app", {"imageDigest": "d"}, http_get=lambda u: b"L")


def test_merge_layers_many_whiteouts_are_applied_in_one_pass():
    """Each whiteout used to scan the whole merged map: 20,000 of them over 20,000 files
    was 400 million comparisons. No timing is asserted; the semantics are."""
    n = 20000
    files = {f"d/f{i:05d}": b"x" for i in range(n)}
    files.update({"d/keep": b"k", "e/sub/a": b"1", "e/subway": b"2"})
    upper = _layer(whiteouts=[f"d/f{i:05d}" for i in range(n)] + ["e/sub"])
    m = ss.merge_layers([_layer(files), upper])
    assert sorted(m) == ["/d/keep", "/e/subway"]          # a name sharing a prefix is kept


def test_merge_layers_root_opaque_clears_everything_below():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        tf.addfile(tarfile.TarInfo(".wh..wh..opq"))
        ti = tarfile.TarInfo("new")
        ti.size = 1
        tf.addfile(ti, io.BytesIO(b"n"))
    m = ss.merge_layers([_layer({"a/b": b"1", "c": b"2"}), buf.getvalue()])
    assert sorted(m) == ["/new"]


def test_lambda_artifact_entry_that_cannot_be_read_is_counted_and_named():
    stored = io.BytesIO()
    with zipfile.ZipFile(stored, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("ok.py", b"y" * 64)
        zf.writestr("node_modules/lodash/package.json", b'{"name":"lodash","version":"4.17.20"}')
    blob = bytearray(stored.getvalue())
    at = bytes(blob).index(b'{"name"')
    blob[at + 2] ^= 0xFF                                  # the CRC of the entry no longer holds
    notes = []
    m = lam.merge_lambda_artifact(bytes(blob), notes=notes)
    assert sorted(m) == ["/var/task/ok.py"]
    assert len(notes) == 1 and "1 lambda artifact entry could not be read" in notes[0]
    assert "node_modules/lodash/package.json" in notes[0] and "NOT scanned" in notes[0]


def test_lambda_artifact_oversize_entries_count_toward_the_total_cap():
    files = {f"big{i}.bin": b"x" * 2000 for i in range(5)}
    files["z_last/requirements.txt"] = b"requests==2.19.0"
    notes = []
    m = lam.merge_lambda_artifact(_zip(files), max_file_bytes=1000, max_total_bytes=3000,
                                  notes=notes)
    assert m == {}                                        # the cap stopped it before the last
    assert any("total cap 3000 reached" in n for n in notes)


def test_lambda_artifact_entry_count_is_capped_and_said():
    notes = []
    m = lam.merge_lambda_artifact(_zip({f"f{i}": b"x" for i in range(10)}), max_entries=4,
                                  notes=notes)
    assert len(m) == 4 and any("entry cap 4 reached" in n for n in notes)


def test_fetch_ecr_layers_image_not_found_raises():
    ecr = MagicMock()
    ecr.batch_get_image.return_value = {"images": []}
    try:
        img.fetch_ecr_layers(ecr, "app", {"imageDigest": "x"}, http_get=lambda u: b"")
        assert False, "should raise ImageFetchUnavailable"
    except img.ImageFetchUnavailable:
        pass


def test_emit_node_vuln_edges_ecr_image():
    g = aws_graph.SecurityGraph()
    matches = [ss.EnrichedMatch(cve="CVE-1", osv_id="OSV-1", package="lodash",
               installed_version="4.17.20", fixed_version="4.17.21", severity="HIGH",
               cvss_base=7.5, epss=0.1, kev=False, exploit_available=None, ecosystem="npm")]
    n = ss.emit_node_vuln_edges(g, "img@sha256:x", "ECRImage", matches, repository="app")
    st = g.stats()
    assert n == 1 and "ECRImage" in st["node_kinds"] and "HAS_VULN" in st["edge_kinds"]


def test_fetch_to_extractor_end_to_end_image_cve():
    base = _layer({"etc/os-release": b"ID=ubuntu\nVERSION_ID=22.04\n", "var/lib/dpkg/status": b""})
    app = _layer({"app/package-lock.json":
                  b'{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}'})
    ecr = MagicMock()
    manifest = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": [
        {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:base"},
        {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:app"}]})
    ecr.batch_get_image.return_value = {"images": [{"imageManifest": manifest}]}
    ecr.get_download_url_for_layer.side_effect = \
        lambda repositoryName, layerDigest: {"downloadUrl": f"https://{layerDigest}"}
    blobs = {"https://sha256:base": base, "https://sha256:app": app}
    layers = img.fetch_ecr_layers(ecr, "app", {"imageDigest": "sha256:top"}, http_get=lambda u: blobs[u])
    res = ss.sidescan_filesystem(ss.ImageLayerExtractor(layers),
                                 ss.OSVFeed.from_records([_LODASH_OSV]), {}, set())
    assert any(v.cve == "CVE-2024-2" for v in res.vulns)    # ECR image -> layers -> CVE
