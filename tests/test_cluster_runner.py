"""The MonitorCloud in-cluster runner (AccuKnox parity P2.4, with P5.7):
engine/cnapp_cluster_runner, deploy/helm/overwatch-cluster-runner and deploy/cluster-runner.

Nothing here runs in a real cluster: the host is a temporary directory tree, the API server
a fake transport, and every network peer a loopback server this test starts. Pinned here:

* the node scan reads the HOST's files through its mounts, re-rooting every symbolic link
  under them (an absolute link never lands in the runner image's own filesystem), and a
  path outside the mounts is unreadable, never absent;
* the kubelet's unit, environment files and config become the reduced CIS facts; the
  kubeconfig is stat'ed, never read;
* an image is read from containerd's content store layer by layer, read-only, and joins by
  manifest, index and config digest; a zstd layer, a missing layer or an over-size image is
  a stated failure, never an empty clean inventory;
* the TLS probe completes a handshake with the server it was given and nothing else, and
  tells plaintext HTTP from TLS; the AI GET follows no redirect and sends no body;
* every batch the runner writes is one the hub accepts (engine/k8s_runner.reduce_batch), it
  refuses to post to another scope's cluster, and the token appears in no log line;
* the chart's RBAC is exactly the runner's declared reads, the node scan holds no API token
  and no privilege beyond read-only hostPath, and the image carries exactly the runner's
  import closure.
"""
import ast
import gzip
import hashlib
import http.server
import io
import json
import os
import re
import socket
import ssl
import sys
import tarfile
import threading
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from engine import cnapp_cluster_runner as R                            # noqa: E402
from engine import k8s_node_cis as N, k8s_probe, k8s_runner              # noqa: E402
from engine.k8s_source import Response                                  # noqa: E402
import _os_caps as OSC                                                  # noqa: E402

UID = "6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b"
SCOPE = f"k8s.cluster.{UID}"
TOKEN = "ow-ingest-token-9f8e7d6c5b4a"
CHART = os.path.join(ROOT, "deploy", "helm", "overwatch-cluster-runner")

DPKG_STATUS = (b"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\n"
               b"Version: 3.0.11-1~deb12u1\n\n"
               b"Package: bash\nStatus: install ok installed\nArchitecture: amd64\n"
               b"Version: 5.2.15-2+b2\n\n")
OS_RELEASE = b'PRETTY_NAME="Fake Host"\nID=debian\nVERSION_ID="12"\n'
KUBEADM_DROPIN = (b"[Service]\nEnvironment=\"KUBELET_KUBECONFIG_ARGS=--kubeconfig=/etc/kubernetes/"
                  b"kubelet.conf\"\nEnvironment=\"KUBELET_CONFIG_ARGS=--config=/var/lib/kubelet/"
                  b"config.yaml\"\nEnvironmentFile=-/var/lib/kubelet/kubeadm-flags.env\n"
                  b"ExecStart=\nExecStart=/usr/bin/kubelet $KUBELET_KUBECONFIG_ARGS "
                  b"$KUBELET_CONFIG_ARGS $KUBELET_KUBEADM_ARGS\n")
KUBELET_CONFIG = (b"apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n"
                  b"authentication:\n  anonymous:\n    enabled: false\n  x509:\n"
                  b"    clientCAFile: /etc/kubernetes/pki/ca.crt\nauthorization:\n  mode: Webhook\n"
                  b"readOnlyPort: 0\nstaticPodPath: /etc/kubernetes/manifests\n")
KUBECONFIG_SECRET = b"client-key-data: LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t"


def _write(root, path, data, mode=0o644):
    full = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as fh:
        fh.write(data)
    os.chmod(full, mode)
    return full


def _link(root, path, target):
    full = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    OSC.symlink(target, full)


@pytest.fixture
def host(tmp_path):
    """A kubeadm-shaped worker node: /var/lib/kubelet's two files are reached through
    single-file mounts, as the chart mounts them."""
    h = str(tmp_path / "host")
    for d in ("etc", "lib", "usr/lib", "var/lib"):
        os.makedirs(os.path.join(h, d), exist_ok=True)
    _write(h, "/usr/lib/os-release", OS_RELEASE)
    _link(h, "/etc/os-release", "/usr/lib/os-release")         # ABSOLUTE, as on many hosts
    _write(h, "/var/lib/dpkg/status", DPKG_STATUS)
    _write(h, "/etc/systemd/system/kubelet.service.d/10-kubeadm.conf", KUBEADM_DROPIN)
    _write(h, "/usr/lib/systemd/system/kubelet.service",
           b"[Service]\nExecStart=/usr/bin/kubelet\n")
    _write(h, "/etc/kubernetes/kubelet.conf", KUBECONFIG_SECRET, 0o600)
    _write(h, "/etc/kubernetes/pki/ca.crt", b"-----BEGIN CERTIFICATE-----\n", 0o644)
    files = {
        "/var/lib/kubelet/config.yaml": _write(str(tmp_path / "f"), "/0", KUBELET_CONFIG, 0o644),
        "/var/lib/kubelet/kubeadm-flags.env": _write(
            str(tmp_path / "f"), "/1", b'KUBELET_KUBEADM_ARGS="--read-only-port=10255"\n'),
    }
    return R.HostFS(h, files=files)


# ── the host, through its mounts ─────────────────────────────────────────────
def test_an_absolute_link_is_rerooted_under_the_mounts_never_into_the_runner_image(host):
    data, state, _r = host.read("/etc/os-release")
    assert state == N.FOUND and data == OS_RELEASE, "read the HOST's os-release, not the image's"


def test_a_link_cannot_climb_out_of_the_host_root(host):
    _link(host.root, "/etc/evil", "../../../../../../usr/lib/os-release")
    assert host.read("/etc/evil")[0] == OS_RELEASE


def test_a_path_outside_the_mounts_is_unreadable_never_absent(host):
    data, state, reason = host.read("/home/kubernetes/kubelet-config.yaml")
    assert data is None and state == N.UNREADABLE and "outside" in reason
    assert host.read("/etc/nope")[1] == N.ABSENT


def test_permission_denied_is_unreadable(host, monkeypatch):
    real = os.lstat

    def lstat(p, *a, **k):
        if p.endswith("/var/lib/secret"):
            raise PermissionError(13, "denied")
        return real(p, *a, **k)
    monkeypatch.setattr(R.os, "lstat", lstat)
    assert host.stat_fact("/var/lib/secret/x")["state"] == N.UNREADABLE


def test_the_node_cis_facts_come_from_the_unit_env_and_config_and_never_a_kubeconfigs_content(host):
    cis = R.node_cis(host)
    k = cis["kubelet"]
    assert k["flags_state"] == N.FOUND and k["config_state"] == N.FOUND
    assert k["flags"] == {"kubeconfig": "/etc/kubernetes/kubelet.conf",
                          "config": "/var/lib/kubelet/config.yaml", "read-only-port": "10255"}
    assert k["config"]["authentication.anonymous.enabled"] is False
    assert "staticPodPath" not in k["config"]
    f = cis["files"]
    assert f["kubelet_kubeconfig"]["state"] == N.FOUND and f["kubelet_kubeconfig"]["mode"] == 0o600
    assert f["client_ca"]["path"] == "/etc/kubernetes/pki/ca.crt"
    assert f["proxy_kubeconfig"]["state"] == N.ABSENT
    assert KUBECONFIG_SECRET.decode() not in json.dumps(cis)
    # and the hub judges them: the env file's flag beats the config's readOnlyPort: 0
    assert N.evaluate_kubelet("4.2.4", k)[0] == "FAIL"
    assert N.evaluate_kubelet("4.2.1", k)[0] == "PASS"


def test_an_unreadable_environment_file_makes_the_flags_unreadable_not_silent(host, monkeypatch):
    # Without its single-file mount, kubeadm-flags.env sits under /var/lib/kubelet, which is
    # 0750 root on a real node: an unprivileged reader cannot traverse it.
    del host.files["/var/lib/kubelet/kubeadm-flags.env"]
    os.makedirs(os.path.join(host.root, "var/lib/kubelet"), exist_ok=True)
    real = os.lstat

    def lstat(p, *a, **k):
        if p.rstrip("/").endswith("var/lib/kubelet"):
            raise PermissionError(13, "denied")
        return real(p, *a, **k)
    monkeypatch.setattr(R.os, "lstat", lstat)
    k = R.node_cis(host)["kubelet"]
    assert k["flags_state"] == N.UNREADABLE and "kubeadm-flags.env" in k["reason"]
    # and every verdict a flag could reverse is then a WARN, never a PASS
    assert N.evaluate_kubelet("4.2.1", k)[0] == "WARN"


def test_an_absent_optional_environment_file_is_not_a_gap(host):
    del host.files["/var/lib/kubelet/kubeadm-flags.env"]
    k = R.node_cis(host)["kubelet"]
    assert k["flags_state"] == N.FOUND and "read-only-port" not in k["flags"]


def test_node_packages_come_from_the_hosts_own_database(host):
    os_, pkgs = R.node_packages(host)
    assert os_["ecosystem"] == "Debian:12" and pkgs["state"] == "read"
    assert {r[0] for r in pkgs["items"]} == {"openssl", "bash"}
    assert pkgs["items_total"] == 2 and pkgs["items_truncated"] is False


def test_a_missing_package_database_is_unread_never_an_empty_inventory(host):
    os.remove(os.path.join(host.root, "var/lib/dpkg/status"))
    _os, pkgs = R.node_packages(host)
    assert pkgs["state"] == "unread" and "dpkg" in pkgs["reason"]


# ── containerd's content store ───────────────────────────────────────────────
def _tar(entries, *, gz=True):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in entries:
            if data is None:                                         # a whiteout
                ti = tarfile.TarInfo(name)
                ti.size = 0
                t.addfile(ti)
            elif isinstance(data, tuple):                            # a symlink
                ti = tarfile.TarInfo(name)
                ti.type, ti.linkname = tarfile.SYMTYPE, data[1]
                t.addfile(ti)
            else:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    return gzip.compress(raw) if gz else raw


def _blob(store, data):
    d = hashlib.sha256(data).hexdigest()
    _write(store, f"/blobs/sha256/{d}", data, 0o444)
    return "sha256:" + d


@pytest.fixture
def content(host):
    store = os.path.join(host.root, "var/lib/containerd/io.containerd.content.v1.content")
    base = _tar([("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
                 ("var/lib/dpkg/status", DPKG_STATUS),
                 ("usr/share/doc/big.txt", b"x" * 200_000),
                 ("app/old.txt", b"gone")])
    app = _tar([("app/.wh.old.txt", None),
                ("app/requirements.txt", b"requests==2.19.0\n")], gz=False)
    layers = [_blob(store, base), _blob(store, app)]
    config = _blob(store, json.dumps({"os": "linux", "architecture": "amd64"}).encode())
    manifest = json.dumps({"schemaVersion": 2,
                           "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "config": {"digest": config},
                           "layers": [{"digest": d} for d in layers]}).encode()
    mdig = _blob(store, manifest)
    index = json.dumps({"schemaVersion": 2,
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "manifests": [{"digest": mdig, "platform": {"os": "linux",
                                                                     "architecture": "amd64"}}]})
    idig = _blob(store, index.encode())
    return types.SimpleNamespace(store=store, manifest=mdig, index=idig, config=config,
                                 root="/var/lib/containerd/io.containerd.content.v1.content")


def test_an_image_is_read_from_the_content_store_into_its_packages(host, content):
    section, images = R.node_images(host, content.root, max_images=10,
                                    max_image_bytes=10 ** 9, deadline=10 ** 12)
    assert section["state"] == "read"
    (img,) = images
    assert img["digest"] == content.manifest
    assert set(img["aliases"]) == {content.index, content.config}
    names = {r[0]: r[7] for r in img["components"]["items"]}
    assert names == {"openssl": "dpkg", "bash": "dpkg", "requests": "pypi"}
    assert img["components"]["state"] == "read"


def test_a_missing_layer_and_a_zstd_layer_are_stated_failures(host, content):
    zstd = _blob(content.store, b"\x28\xb5\x2f\xfd" + b"\x00" * 64)
    m_z = _blob(content.store, json.dumps({"config": {"digest": content.config},
                                           "layers": [{"digest": zstd}]}).encode())
    m_gone = _blob(content.store, json.dumps({"config": {"digest": content.config},
                                              "layers": [{"digest": "sha256:" + "9" * 64}]}).encode())
    section, images = R.node_images(host, content.root, max_images=10,
                                    max_image_bytes=10 ** 9, deadline=10 ** 12)
    by = {m["digest"]: m for m in section["manifests"]}
    assert by[m_z]["state"] == "failed" and "zstd" in by[m_z]["reason"]
    assert by[m_gone]["state"] == "failed" and "not in the content store" in by[m_gone]["reason"]
    assert [i["digest"] for i in images] == [content.manifest]


def test_an_over_size_image_fails_closed(host, content):
    section, images = R.node_images(host, content.root, max_images=10,
                                    max_image_bytes=50_000, deadline=10 ** 12)
    assert images == [] and "byte bound" in section["manifests"][0]["reason"]


def test_images_beyond_the_limit_are_declared_not_dropped(host, content):
    section, images = R.node_images(host, content.root, max_images=0,
                                    max_image_bytes=10 ** 9, deadline=10 ** 12)
    assert images == [] and section["manifests"][0]["state"] == "skipped"
    assert "per-run limit" in section["manifests"][0]["reason"]


def test_review_a_layer_of_endless_links_is_refused_not_held_in_memory(monkeypatch):
    monkeypatch.setattr(R, "MAX_KEPT_ENTRIES", 50)
    layer = _tar([(f"l{i}", ("sym", "/etc/os-release")) for i in range(60)])
    with pytest.raises(R.ImageTooLarge, match="links and whiteouts"):
        R.filtered_layer(io.BytesIO(layer), [10 ** 9])


def test_review_a_gzip_bomb_is_cut_by_the_byte_bound():
    big = _tar([("usr/share/zero", b"\0" * 5_000_000)])
    assert len(big) < 50_000
    with pytest.raises(R.ImageTooLarge):
        R.filtered_layer(io.BytesIO(big), [1_000_000])


def test_review_a_server_that_drips_its_answer_is_cut_off(monkeypatch):
    import time as _time
    monkeypatch.setattr(R, "HTTP_DEADLINE", 0.5)

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):                                   # noqa: N802
            self.send_response(200)
            self.send_header("Content-Length", "100000")
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    _time.sleep(0.05)
            except OSError:
                pass

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    t0 = _time.monotonic()
    try:
        status, body, _e = R._default_http_get("127.0.0.1", srv.server_address[1], "/v",
                                               tls=False, host="x")
    finally:
        srv.shutdown()
        srv.server_close()
    assert status == 200 and len(body) < 100 and _time.monotonic() - t0 < 3


def test_no_content_store_is_unread_with_the_reason(host):
    section, images = R.node_images(host, "/var/lib/containerd/nope", max_images=10,
                                    max_image_bytes=10 ** 9, deadline=10 ** 12)
    assert section["state"] == "unread" and "no containerd content store" in section["reason"]


# ── the network primitives, against loopback peers ───────────────────────────
@pytest.fixture
def pki(tmp_path):
    from test_scan_runner import _pki
    return _pki(str(tmp_path))


def _tls_server(pki, *, minimum=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki["leaf.pem"], pki["leaf.key"])
    if minimum:
        ctx.minimum_version = minimum
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                s = ctx.wrap_socket(c, server_side=True)
                s.recv(1)
                s.close()
            except (ssl.SSLError, OSError):
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv


def test_the_tls_probe_completes_a_handshake_and_returns_the_certificate(pki):
    srv = _tls_server(pki)
    try:
        r = R._default_tls_probe("127.0.0.1", srv.getsockname()[1], sni="web.app.svc",
                                 timeout=5)
    finally:
        srv.close()
    assert r["state"] == "tls" and r["version"].startswith("TLSv1.")
    facts = k8s_probe.certificate_facts(r["der"])
    assert facts["subject_cn"] == "127.0.0.1" and facts["issuer_cn"] == "overwatch test CA"


def test_a_version_the_server_refuses_is_refused_or_untestable_never_accepted(pki):
    srv = _tls_server(pki, minimum=ssl.TLSVersion.TLSv1_2)
    try:
        r = R._default_tls_probe("127.0.0.1", srv.getsockname()[1], sni="x", version="TLSv1",
                                 timeout=5)
    finally:
        srv.close()
    assert r["state"] in ("refused", "client_cannot")
    assert R._verdict(r) in (k8s_probe.REFUSED, k8s_probe.UNTESTED)


def test_plaintext_http_is_told_apart_from_tls():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):                                   # noqa: N802
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        r = R._default_tls_probe("127.0.0.1", srv.server_address[1], sni="x", timeout=5)
    finally:
        srv.shutdown()
        srv.server_close()
    assert r["state"] == "plaintext_http"


def test_a_closed_port_is_closed():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert R._default_tls_probe("127.0.0.1", port, sni="x", timeout=2)["state"] == "closed"


def test_a_target_is_probed_once_per_version_and_weak_family_and_no_more():
    calls = []

    def fake(addr, port, *, sni, version=None, ciphers=None, timeout=0):
        calls.append((version, ciphers))
        if version is None:
            return {"state": "tls", "version": "TLSv1.3", "cipher": "X", "der": b""}
        return {"state": "refused"}
    t = k8s_probe.Target("app", "web", 443, "https", "10.96.0.20", "cluster-ip")
    out = R.probe_target(t, tls_probe=fake)
    assert len(calls) == 1 + len(k8s_probe.LEGACY_VERSIONS) + len(k8s_probe.WEAK_SUITES)
    assert out["legacy"] == {"TLSv1": "refused", "TLSv1_1": "refused"}
    assert set(out["weak"].values()) == {"refused"} and out["cert"] is None


def test_the_ai_get_sends_no_body_and_follows_no_redirect():
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):                                   # noqa: N802
            seen.append((self.command, self.path, self.headers.get("Content-Length")))
            self.send_response(302)
            self.send_header("Location", "http://198.51.100.1/steal")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, body, err = R._default_http_get("127.0.0.1", srv.server_address[1],
                                                "/api/version", tls=False, host="o.ai.svc")
    finally:
        srv.shutdown()
        srv.server_close()
    assert status == 302 and seen == [("GET", "/api/version", None)]


def test_an_ai_server_is_confirmed_and_judged_on_its_listing_with_two_gets_at_most():
    gets = []

    def fake(addr, port, path, *, tls, host):
        gets.append((addr, port, path, host))
        return {"/api/version": (200, b'{"version": "0.3.6"}', ""),
                "/api/tags": (200, b'{"models": [{"name": "llama3"}, {"name": "x"}]}', "")}[path]
    cand = {"kind": "ollama", "namespace": "ai", "pod": "ollama-0", "owner": "", "container": "o",
            "image": "ollama/ollama", "declared": False,
            "reach": [{"address": "10.96.5.5", "port": 80, "via": "service", "service": "ai/ollama"}]}
    f = R.probe_ai(cand, namespace="overwatch", http_get=fake)
    assert gets == [("10.96.5.5", 80, "/api/version", "ollama.ai.svc"),
                    ("10.96.5.5", 80, "/api/tags", "ollama.ai.svc")]
    assert f["confirmed"] and f["version"] == "0.3.6" and f["unauthenticated"] is True
    assert f["models"] == 2 and "llama3" not in json.dumps(f), "a count leaves, never a name"


# ── posting to the hub ───────────────────────────────────────────────────────
class _Hub:
    def __init__(self, pki, status=200, headers=None):
        self.requests = []
        hub = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):                              # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                hub.requests.append((self.path, dict(self.headers), self.rfile.read(n)))
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pki["leaf.pem"], pki["leaf.key"])
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"https://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def test_a_batch_is_posted_over_verified_https_with_the_token_in_one_header(pki):
    hub = _Hub(pki)
    try:
        h = R.Hub(R.validate_hub(hub.url, SCOPE), TOKEN, cafile=pki["ca.pem"])
        assert h.send({"kind": "cluster", "facts": {}})
    finally:
        hub.close()
    (path, headers, body), = hub.requests
    assert path == f"/api/scopes/{SCOPE}/k8s-runner"
    assert headers["Authorization"] == f"Bearer {TOKEN}" and TOKEN.encode() not in body


def test_a_redirect_is_not_followed_and_the_token_is_in_no_failure_message(pki):
    hub = _Hub(pki, status=307, headers={"Location": "https://198.51.100.1/x"})
    try:
        h = R.Hub(R.validate_hub(hub.url, SCOPE), TOKEN, cafile=pki["ca.pem"])
        assert not h.send({"kind": "cluster", "facts": {}})
    finally:
        hub.close()
    assert len(hub.requests) == 1 and "307" in h.failures[0]
    assert all(TOKEN not in f for f in h.failures)


def test_an_unverified_hub_is_a_failure_not_a_fallback(pki):
    hub = _Hub(pki)
    try:
        h = R.Hub(R.validate_hub(hub.url, SCOPE), TOKEN, cafile=None)   # the system store
        assert not h.send({"kind": "cluster", "facts": {}})
    finally:
        hub.close()
    assert hub.requests == []
    assert "URLError" in h.failures[0] or "SSL" in h.failures[0]


@pytest.mark.parametrize("url, scope", [("http://hub.example", SCOPE),
                                        ("https://u:p@hub.example", SCOPE),
                                        ("https://hub.example?x=1", SCOPE),
                                        ("https://hub.example", "111111111111")])
def test_the_hub_url_and_scope_are_checked_before_anything_runs(url, scope):
    with pytest.raises(R.PostRefused):
        R.validate_hub(url, scope)


def test_the_token_is_scrubbed_from_any_error():
    assert TOKEN not in R.scrub(f"boom {TOKEN} bang", TOKEN)


# ── whole runs, against the hub's own contract ───────────────────────────────
class _Api:
    """A fake API server for the runner's reads: the declared paths only."""

    def __init__(self, items, *, uid=UID, deny=()):
        self.items, self.uid, self.deny, self.calls = items, uid, set(deny), []

    def __call__(self, path, params):
        self.calls.append(path)
        if path == "/api/v1/namespaces/kube-system":
            return Response(200, {"metadata": {"uid": self.uid}})
        for name, (_g, _r, p) in R.READS.items():
            if p == path:
                if name in self.deny:
                    return Response(403)
                return Response(200, {"items": self.items.get(name, []), "metadata": {}})
        return Response(404)


def _cluster_objects():
    from test_k8s_probe import node, pod, slice_, svc
    return {"nodes": [node("n1", "10.0.0.11")],
            "pods": [pod("web-1", "app", "10.244.1.5"),
                     pod("ollama-0", "ai", "10.244.2.9", image="ollama/ollama:0.3.6",
                         ports=(11434,))],
            "services": [svc("web", "app", "10.96.0.20", [("https", 443)]),
                         svc("ext", "app", "", [], type_="ExternalName")],
            "endpointslices": [slice_("web", "app", ["10.244.1.5"], [("https", 8443)])]}


def _args(**kw):
    a = dict(scope_uid=SCOPE, namespace="overwatch", cluster_domain="cluster.local",
             node_scan=True, tls=True, ai=True, max_targets=100, concurrency=2,
             deadline=60, interval=86400)
    a.update(kw)
    return types.SimpleNamespace(**a)


class _Sink(R.Hub):
    def __init__(self):
        super().__init__("https://hub.example/api/scopes/x/k8s-runner", TOKEN,
                         post=self._post)
        self.batches = []

    def _post(self, url, body, headers, *, timeout, cafile):
        self.batches.append(json.loads(body))
        return 200, b"{}"


def test_a_cluster_run_writes_a_batch_the_hub_accepts():
    sink = _Sink()
    tls = lambda a, p, **k: {"state": "tls", "version": "TLSv1.3", "cipher": "X",   # noqa: E731
                             "der": b""} if not k.get("version") else {"state": "refused"}
    http_get = lambda a, p, path, **k: (401, b"", "") if path == "/api/tags" else (  # noqa: E731
        200, b'{"version": "0.3.6"}', "")
    code = R.run_cluster(_args(), transport=_Api(_cluster_objects()), hub=sink,
                         tls_probe=tls, http_get=http_get)
    assert code == R.EXIT_OK
    (batch,) = sink.batches
    report = k8s_runner.reduce_batch(UID, batch)
    tls_f = report.facts["tls"]
    assert [t["service"] for t in tls_f["targets"]] == ["app/web"]
    assert any("ExternalName" in s["reason"] for s in tls_f["skipped"])
    (ai,) = report.facts["ai"]["servers"]
    assert ai["kind"] == "ollama" and ai["unauthenticated"] is False and ai["confirmed"]
    assert report.facts["nodes"][0]["internal_ips"] == ["10.0.0.11"]


def test_a_runner_pointed_at_another_scope_posts_nothing():
    sink = _Sink()
    code = R.run_cluster(_args(), transport=_Api(_cluster_objects(), uid="0" * 8 + UID[8:]),
                         hub=sink)
    assert code == R.EXIT_INCOMPLETE and sink.batches == []


def test_a_denied_read_is_incomplete_and_said():
    sink = _Sink()
    code = R.run_cluster(_args(), transport=_Api(_cluster_objects(), deny={"endpointslices"}),
                         hub=sink, tls_probe=lambda *a, **k: {"state": "closed"},
                         http_get=lambda *a, **k: (None, b"", "x"))
    assert code == R.EXIT_INCOMPLETE
    facts = k8s_runner.reduce_batch(UID, sink.batches[0]).facts
    assert facts["tls"]["state"] == "unread" and "endpointslices denied" in facts["tls"]["reason"]
    assert facts["reads"]["endpointslices"].startswith("denied")


def test_the_runner_reads_only_what_it_declares():
    api = _Api(_cluster_objects())
    R.run_cluster(_args(), transport=api, hub=_Sink(),
                  tls_probe=lambda *a, **k: {"state": "closed"},
                  http_get=lambda *a, **k: (None, b"", "x"))
    declared = {p for _g, _r, p in R.READS.values()} | {g[3] for g in R.GETS}
    assert set(api.calls) == declared


def test_a_node_run_writes_batches_the_hub_accepts(host, content, capsys):
    sink = _Sink()
    args = types.SimpleNamespace(node_name="n1", host_ip="10.0.0.11", images=True,
                                 content_store=content.root, max_images=10,
                                 max_image_bytes=10 ** 9, deadline=60, interval=86400)
    code = R.run_node(args, fs=host, hub=sink)
    assert code == R.EXIT_OK, capsys.readouterr().err
    kinds = [b["kind"] for b in sink.batches]
    assert kinds == ["node", "image"]
    node = k8s_runner.reduce_batch(UID, sink.batches[0])
    img = k8s_runner.reduce_batch(UID, sink.batches[1])
    assert node.subject == "n1" and node.node == "10.0.0.11"
    assert img.subject == content.manifest and content.index in img.facts["aliases"]
    assert TOKEN not in capsys.readouterr().err


# ── the chart and the image ──────────────────────────────────────────────────
def _template_docs(name):
    """A chart template as YAML, with every template directive removed (the rules blocks
    and security contexts these tests read carry none)."""
    yaml = pytest.importorskip("yaml")
    with open(os.path.join(CHART, "templates", name), encoding="utf-8") as fh:
        src = fh.read()
    src = re.sub(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", "", src, flags=re.S)
    lines = [ln for ln in src.splitlines() if not re.match(r"^\s*\{\{.*\}\}\s*$", ln)]
    text = re.sub(r"\{\{[^}]*\}\}", "X", "\n".join(lines))
    return [d for d in yaml.safe_load_all(text) if d]


def test_the_cluster_role_grants_exactly_the_reads_the_runner_makes():
    (role,) = [d for d in _template_docs("rbac.yaml") if d["kind"] == "ClusterRole"]
    granted = set()
    for rule in role["rules"]:
        for g in rule["apiGroups"]:
            for r in rule["resources"]:
                for v in rule["verbs"]:
                    granted.add((g, r, v, tuple(rule.get("resourceNames") or ())))
    needed = {(g, r, "list", ()) for g, r, _p in R.READS.values()} | {
        (g, r, "get", (name,)) for g, r, name, _p in R.GETS}
    assert granted == needed
    for rule in role["rules"]:
        assert set(rule["verbs"]) <= {"get", "list"}
        assert not {"secrets", "nodes/proxy", "pods/exec", "pods/log", "configmaps", "*"} & \
            set(rule["resources"])


def test_only_the_cluster_runner_is_bound_and_neither_account_mounts_a_token_by_default():
    docs = _template_docs("rbac.yaml")
    sas = [d for d in docs if d["kind"] == "ServiceAccount"]
    assert len(sas) == 2 and all(d["automountServiceAccountToken"] is False for d in sas)
    (crb,) = [d for d in docs if d["kind"] == "ClusterRoleBinding"]
    assert len(crb["subjects"]) == 1 and not [d for d in docs if d["kind"] in ("Role", "RoleBinding")]


def test_the_node_scan_asks_for_read_only_host_paths_and_nothing_else():
    (ds,) = _template_docs("daemonset.yaml")
    spec = ds["spec"]["template"]["spec"]
    assert spec["automountServiceAccountToken"] is False
    assert (spec["hostPID"], spec["hostIPC"], spec["hostNetwork"]) == (False, False, False)
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    with open(os.path.join(CHART, "templates", "_helpers.tpl"), encoding="utf-8") as fh:
        helpers = fh.read()
    block = helpers.split('define "owcr.containerSecurity"')[1].split("{{- end -}}")[0]
    assert "allowPrivilegeEscalation: false" in block and "privileged: false" in block
    assert "readOnlyRootFilesystem: true" in block and 'drop: ["ALL"]' in block
    assert "add:" not in block
    with open(os.path.join(CHART, "templates", "daemonset.yaml"), encoding="utf-8") as fh:
        src = fh.read()
    host_mounts = re.findall(r"name: host-(?:dir|file)-\{\{ \$i \}\}\n\s+mountPath: [^\n]+\n"
                             r"\s+readOnly: (\w+)", src)
    assert host_mounts == ["true", "true"]
    assert re.findall(r"hostPath:\n\s+path: [^\n]+\n\s+type: (\w+)", src) == \
        ["Directory", "File"], "typed hostPath only: the runtime must never create a path"
    assert src.count("hostPath:") == 2


def test_the_schema_refuses_root_and_a_tag():
    with open(os.path.join(CHART, "values.schema.json"), encoding="utf-8") as fh:
        schema = json.load(fh)
    assert schema["properties"]["nodeScan"]["properties"]["runAsUser"]["minimum"] == 1
    assert schema["properties"]["image"]["properties"]["digest"]["pattern"] == \
        "^(sha256:[0-9a-f]{64})?$"
    assert "^(https://" in schema["properties"]["hub"]["properties"]["url"]["pattern"]
    with open(os.path.join(CHART, "values.yaml"), encoding="utf-8") as fh:
        values = __import__("yaml").safe_load(fh)
    assert values["nodeScan"]["enabled"] is False, "the node scan is opt-in"
    assert values["nodeScan"]["tolerations"] == [], "control-plane nodes are not scanned"
    assert values["networkPolicy"]["enabled"] is True and "tag" not in values["image"]


def test_the_network_policies_admit_no_ingress():
    docs = _template_docs("networkpolicy.yaml")
    assert len(docs) == 2
    for d in docs:
        assert d["spec"]["ingress"] == [] and set(d["spec"]["policyTypes"]) == {"Ingress", "Egress"}


def test_the_cluster_runner_pod_meets_pod_security_restricted():
    (cj,) = _template_docs("cronjob.yaml")
    spec = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    sc = spec["securityContext"]
    assert sc["runAsNonRoot"] is True and sc["seccompProfile"]["type"] == "RuntimeDefault"
    assert cj["spec"]["concurrencyPolicy"] == "Forbid"
    with open(os.path.join(CHART, "templates", "cronjob.yaml"), encoding="utf-8") as fh:
        src = fh.read()
    with open(os.path.join(CHART, "templates", "_helpers.tpl"), encoding="utf-8") as fh:
        volumes = fh.read().split('define "owcr.hubVolumes"')[1].split("{{- end -}}")[0]
    assert "hostPath" not in src and "hostPath" not in volumes
    assert "owcr.containerSecurity" in src


def _closure():
    seen, todo = set(), ["cnapp_cluster_runner"]
    while todo:
        m = todo.pop()
        if m in seen:
            continue
        seen.add(m)
        with open(os.path.join(ROOT, "engine", f"{m}.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and n.module == "engine":
                todo += [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom) and (n.module or "").startswith("engine."):
                todo.append(n.module.split(".", 1)[1])
            elif isinstance(n, ast.Import):
                todo += [a.name.split(".", 1)[1] for a in n.names if a.name.startswith("engine.")]
    return seen


def test_the_image_carries_exactly_the_runners_import_closure():
    with open(os.path.join(ROOT, "deploy", "cluster-runner", "modules.txt"), encoding="utf-8") as fh:
        listed = {ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")}
    assert listed == _closure()


def test_the_image_is_built_from_a_pinned_base_and_runs_non_root():
    with open(os.path.join(ROOT, "deploy", "cluster-runner", "Dockerfile"), encoding="utf-8") as fh:
        src = fh.read()
    assert re.search(r"^ARG BASE_IMAGE=\S+@sha256:[0-9a-f]{64}$", src, re.M)
    assert "USER 65532:65532" in src and "sha256sum --check --strict" in src
    assert "--no-index" in src and "curl" not in src and "wget" not in src


def test_network_md_states_the_runners_connections():
    with open(os.path.join(ROOT, "NETWORK.md"), encoding="utf-8") as fh:
        doc = fh.read()
    assert "cnapp_cluster_runner._default_tls_probe" in doc
    assert "your own Services" in doc


def test_d32_records_the_runners_bounds_with_a_verdict():
    with open(os.path.join(ROOT, "docs", "DECISIONS.md"), encoding="utf-8") as fh:
        doc = fh.read()
    head = re.search(r"^## D32 .*$", doc, re.M).group(0)
    assert "—" in head and "TAKEN" in head.split("—")[-1]
    table = doc.split("## Status at a glance")[1].split("\n\n")[1]
    assert "**D32**" in table
    for must in ("never a prompt", "typed", "exactly the reads", "corroborates"):
        assert must in doc.split("## D32")[1], must
