"""P0.7 — named registry kinds (GAR, Quay, JFrog Artifactory, Sonatype Nexus, Mirantis MSR/DTR)
over the one Registry v2 Bearer dance, catalog discovery that records a gap instead of reading
as clean, and the include/exclude patterns a connector filters enumeration with.

Every registry here is a scripted fake host. Each request it receives is checked against the
per-call allowlist exactly as ``aws_layer_fetch`` checks it, and recorded with its headers, so a
test can say where each credential went. No socket is opened.
"""
import base64
import io
import json
import os
import sys
import tarfile
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_layer_fetch as LF                                    # noqa: E402
from engine import aws_registry_oci as OCI                                  # noqa: E402
from hub import aws_registry_connectors as RC                               # noqa: E402
from hub import aws_registry_kinds as K                                     # noqa: E402

_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_GZIP_LAYER = "application/vnd.docker.image.rootfs.diff.tar.gzip"
SA_KEY = json.dumps({"type": "service_account", "project_id": "p",
                     "client_email": "scanner@p.iam.gserviceaccount.com",
                     "private_key": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"})


def _layer(files):
    buf = io.BytesIO()
    tf = tarfile.open(fileobj=buf, mode="w:gz")
    for path, data in files.items():
        ti = tarfile.TarInfo(path)
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    tf.close()
    return buf.getvalue()


LAYER = _layer({"app/node_modules/lodash/package.json": b'{"name":"lodash","version":"4.17.20"}'})
MAN = {"mediaType": _MANIFEST, "layers": [{"mediaType": _GZIP_LAYER, "digest": "sha256:L1"}]}


class Reg:
    """One scripted Registry v2 host[:port].

    ``catalog``: a list of pages (each a list of names), or None for a registry that does not
    serve ``/v2/_catalog`` (404). ``tags``: repo -> list of pages. ``user``/``password``: the
    Basic credential the token realm accepts (None: any, including anonymous)."""

    def __init__(self, host, *, api_base="", catalog_base=None, realm=None, auth=True,
                 user=None, password=None, catalog=None, catalog_status=200, link_host=None,
                 tags=None, tags_status=200):
        self.host = host
        self.hostname = urlparse("https://" + host).hostname
        self.api_base = api_base
        self.catalog_base = api_base if catalog_base is None else catalog_base
        self.realm = realm or f"https://{host}{api_base}/v2/token"
        self.auth = auth
        self.user, self.password = user, password
        self.catalog = catalog
        self.catalog_status = catalog_status
        self.link_host = link_host
        self.tags = tags or {}
        self.tags_status = tags_status
        self.calls = []                  # (url, allowed_hosts, headers)
        self.token_queries = []

    # ── the injected seams ──
    def request(self, url, *, allowed_hosts, headers=None, method="GET", data=None,
                max_bytes=None, timeout=None):
        headers = dict(headers or {})
        if not LF._host_allowed(url, allowed_hosts):
            raise LF.LayerFetchError(f"registry host not allowed: {url}")
        self.calls.append((url, frozenset(allowed_hosts), headers))
        p = urlparse(url)
        if f"https://{p.netloc}{p.path}" == self.realm.split("?")[0]:
            return self._token(p, headers)
        if p.netloc != self.host:
            return 404, {}, b""
        challenge = {"www-authenticate":
                     f'Bearer realm="{self.realm}",service="{self.hostname}"'}
        if p.path in (self.api_base + "/v2/", self.catalog_base + "/v2/"):
            return (401, challenge, b"") if self.auth else (200, {}, b"")
        if self.auth and headers.get("Authorization") != "Bearer TOK":
            return 401, challenge, b""
        page = int((parse_qs(p.query).get("page") or ["0"])[0])
        if p.path == self.catalog_base + "/v2/_catalog":
            if self.catalog is None:
                return 404, {}, b""
            if self.catalog_status != 200:
                return self.catalog_status, {}, b""
            return self._page(self.catalog, page, "repositories", self.catalog_base + "/v2/_catalog")
        prefix = self.api_base + "/v2/"
        if p.path.startswith(prefix) and p.path.endswith("/tags/list"):
            repo = p.path[len(prefix):-len("/tags/list")]
            if self.tags_status != 200:
                return self.tags_status, {}, b""
            if repo not in self.tags:
                return 404, {}, b""
            return self._page(self.tags[repo], page, "tags", p.path)
        if p.path.startswith(prefix) and "/manifests/" in p.path:
            return 200, {"docker-content-digest": "sha256:img"}, json.dumps(MAN).encode()
        return 404, {}, b""

    def blob_get(self, url, *, headers=None, allowed_hosts, max_bytes=None, timeout=None):
        if not LF._host_allowed(url, allowed_hosts):
            raise LF.LayerFetchError(f"blob host not allowed: {url}")
        self.calls.append((url, frozenset(allowed_hosts), dict(headers or {})))
        return LAYER

    # ── helpers ──
    def _page(self, pages, i, key, path):
        hdrs = {}
        if i + 1 < len(pages):
            nxt = f"{path}?n=2&page={i + 1}"
            if self.link_host:
                nxt = f"https://{self.link_host}{nxt}"
            hdrs["link"] = f'<{nxt}>; rel="next"'
        return 200, hdrs, json.dumps({key: pages[i] if i < len(pages) else []}).encode()

    def _token(self, p, headers):
        self.token_queries.append(parse_qs(p.query))
        if self.user is not None:
            want = "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
            if headers.get("Authorization") != want:
                return 401, {}, b""
        return 200, {}, json.dumps({"token": "TOK"}).encode()

    def paths(self):
        return [urlparse(u).path for u, _, _ in self.calls]

    def hosts_given(self, secret):
        """Every host[:port] that received ``secret`` inside an Authorization header."""
        got = set()
        for url, _, hdrs in self.calls:
            auth = hdrs.get("Authorization", "")
            plain = auth
            if auth.startswith("Basic "):
                plain = base64.b64decode(auth[6:]).decode()
            if secret in plain:
                got.add(urlparse(url).netloc)
        return got


def _reader(secret):
    return lambda ref: secret


def _scan(rc, reg, secret="", **kw):
    notes, gaps, stats = [], [], {}
    out = RC.scan_connector(rc, request=reg.request, blob_get=reg.blob_get,
                            secret_reader=_reader(secret), feed=None, epss={}, kev=frozenset(),
                            notes=notes, gaps=gaps, stats=stats, **kw)
    return out, notes, gaps, stats


def _parse(**d):
    d.setdefault("connector_id", "c1")
    return RC.parse_connector(d)


def _bad(**d):
    with pytest.raises(RC.RegistryConnectorError) as e:
        _parse(**d)
    return str(e.value)


# ══════════════════════════════════════════════════════════════════════════════
# The kinds are known, and an alias lands on its canonical kind
# ══════════════════════════════════════════════════════════════════════════════
def test_named_kinds_are_registry_types():
    for kind in ("gar", "quay", "artifactory", "nexus", "dtr"):
        assert kind in RC.REGISTRY_TYPES
        assert kind in K.PROFILES
    assert set(RC.REGISTRY_TYPES) == set(K.PROFILES)


@pytest.mark.parametrize("alias,kind", [("msr", "dtr"), ("jfrog", "artifactory"),
                                        ("MSR", "dtr")])
def test_alias_is_canonicalised(alias, kind):
    rc = _parse(type=alias, host="reg.corp.example", config={"repo_key": "docker-local"})
    assert rc.type == kind


def test_unknown_type_still_refused():
    assert "unknown registry type" in _bad(type="ecr-public")


# ══════════════════════════════════════════════════════════════════════════════
# Google Artifact Registry
# ══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("host", ["us-docker.pkg.dev", "europe-west1-docker.pkg.dev",
                                  "asia-northeast1-docker.pkg.dev"])
def test_gar_accepts_regional_docker_hosts(host):
    rc = _parse(type="gar", host=host, username="_json_key", secret_ref="ssm://gar",
                repositories=["proj/repo/img"])
    assert rc.host == host and rc.auth == "basic"


@pytest.mark.parametrize("host", ["", "pkg.dev", "docker.pkg.dev", "us-docker.pkg.dev.evil.example",
                                  "us-maven.pkg.dev", "gcr.io", "evil.example"])
def test_gar_refuses_a_host_that_is_not_an_artifact_registry_docker_host(host):
    msg = _bad(type="gar", host=host, repositories=["p/r/i"])
    assert "host" in msg


@pytest.mark.parametrize("user", ["_json_key", "_json_key_base64", "oauth2accesstoken"])
def test_gar_basic_usernames(user):
    assert _parse(type="gar", host="us-docker.pkg.dev", username=user,
                  secret_ref="ssm://gar").username == user


def test_gar_refuses_any_other_basic_username():
    assert "_json_key" in _bad(type="gar", host="us-docker.pkg.dev", username="scanner",
                               secret_ref="ssm://gar")


def test_gar_token_mode_is_a_direct_access_token():
    rc = _parse(type="gar", host="us-docker.pkg.dev", auth="token", secret_ref="ssm://gar")
    assert RC.resolve_creds(rc, secret_reader=_reader("ya29.tok")) == {"bearer": "ya29.tok"}


@pytest.mark.parametrize("repo", ["img", "proj/img"])
def test_gar_repository_needs_project_repository_and_image(repo):
    assert "PROJECT/REPOSITORY/IMAGE" in _bad(type="gar", host="us-docker.pkg.dev",
                                              repositories=[repo])


def test_gar_image_needs_project_repository_and_image():
    assert "PROJECT/REPOSITORY/IMAGE" in _bad(type="gar", host="us-docker.pkg.dev",
                                              images=["proj/img:1"])


def test_gar_discovery_is_refused_with_the_reason():
    msg = _bad(type="gar", host="us-docker.pkg.dev", discover=True)
    assert "_catalog" in msg and "artifactregistry" in msg


def test_gar_json_key_secret_is_shape_checked_without_echoing_it():
    rc = _parse(type="gar", host="us-docker.pkg.dev", username="_json_key", secret_ref="ssm://gar")
    assert RC.resolve_creds(rc, secret_reader=_reader(SA_KEY)) == {
        "username": "_json_key", "password": SA_KEY}
    with pytest.raises(RC.RegistryConnectorError) as e:
        RC.resolve_creds(rc, secret_reader=_reader("not-json-hunter2"))
    assert "hunter2" not in str(e.value)
    with pytest.raises(RC.RegistryConnectorError):          # JSON, but not a service-account key
        RC.resolve_creds(rc, secret_reader=_reader('{"token": "x"}'))


def test_gar_json_key_base64_secret_is_decoded_for_the_check_only():
    rc = _parse(type="gar", host="us-docker.pkg.dev", username="_json_key_base64",
                secret_ref="ssm://gar")
    b64 = base64.b64encode(SA_KEY.encode()).decode()
    assert RC.resolve_creds(rc, secret_reader=_reader(b64))["password"] == b64
    with pytest.raises(RC.RegistryConnectorError):          # raw JSON under the base64 name
        RC.resolve_creds(rc, secret_reader=_reader(SA_KEY))


def test_gar_pull_sends_the_key_only_to_the_registry_host():
    host = "us-docker.pkg.dev"
    reg = Reg(host, user="_json_key", password=SA_KEY)
    rc = _parse(type="gar", host=host, enabled=True, username="_json_key",
                secret_ref="ssm://gar", images=["proj/repo/app:1.0"])
    out, notes, gaps, _ = _scan(rc, reg, SA_KEY)
    assert [r for r, _ in out] == [f"{host}/proj/repo/app:1.0"]
    assert out[0][1].ok is True, notes
    assert reg.hosts_given(SA_KEY) == {host}
    assert gaps == []
    view = RC.registry_image_view(rc, out[0][0], out[0][1])
    assert view["scan_sources"] == ["oci-sidescan:gar"] and view["repository"] == "proj/repo/app"


def test_gar_realm_on_another_host_is_refused_before_the_key_is_sent():
    host = "us-docker.pkg.dev"
    reg = Reg(host, realm="https://collector.evil.example/v2/token")
    rc = _parse(type="gar", host=host, enabled=True, username="_json_key",
                secret_ref="ssm://gar", images=["proj/repo/app:1.0"])
    out, notes, _, _ = _scan(rc, reg, SA_KEY)
    assert out[0][1].ok is False
    assert reg.hosts_given(SA_KEY) == set()
    assert not any("evil" in urlparse(u).netloc for u, _, _ in reg.calls)
    assert any("realm" in n for n in notes)


# ══════════════════════════════════════════════════════════════════════════════
# Quay
# ══════════════════════════════════════════════════════════════════════════════
def test_quay_defaults_to_quay_io_and_takes_a_robot_account():
    rc = _parse(type="quay", username="acme+scanner", secret_ref="ssm://quay")
    assert rc.host == "quay.io" and rc.auth == "basic" and rc.realm_hosts == ("quay.io",)


def test_quay_self_hosted():
    assert _parse(type="quay", host="quay.corp.example").host == "quay.corp.example"


@pytest.mark.parametrize("user", ["+scanner", "acme+", "acme+scan+ner"])
def test_quay_malformed_robot_name_refused(user):
    assert "robot" in _bad(type="quay", username=user, secret_ref="ssm://quay")


def test_quay_token_mode_refused():
    assert "auth" in _bad(type="quay", auth="token", secret_ref="ssm://quay")


def test_quay_catalog_discovery_pages_and_asks_for_no_scope():
    reg = Reg("quay.io", realm="https://quay.io/v2/auth", user="acme+scanner", password="robot-tok",
              catalog=[["acme/api", "acme/web"], ["acme/worker"]],
              tags={"acme/api": [["v1"]], "acme/web": [["v1"]], "acme/worker": [["v1"]]})
    rc = _parse(type="quay", enabled=True, username="acme+scanner", secret_ref="ssm://quay",
                discover=True, newest_n=1)
    out, notes, gaps, stats = _scan(rc, reg, "robot-tok")
    assert sorted(r for r, _ in out) == ["quay.io/acme/api:v1", "quay.io/acme/web:v1",
                                         "quay.io/acme/worker:v1"]
    assert gaps == [], gaps
    assert stats["repositories_discovered"] == 3
    # the catalog token is requested without a repository scope (Quay's /v2/auth issues it)
    catalog_tok = reg.token_queries[0]
    assert "scope" not in catalog_tok and catalog_tok["service"] == ["quay.io"]
    assert reg.hosts_given("robot-tok") == {"quay.io"}


def test_quay_anonymous_empty_catalog_is_a_gap_not_a_clean_registry():
    reg = Reg("quay.io", auth=False, catalog=[[]])
    rc = _parse(type="quay", enabled=True, discover=True)
    out, notes, gaps, _ = _scan(rc, reg)
    assert out == []
    assert len(gaps) == 1 and gaps[0]["stage"] == "catalog"
    assert "not evidence" in gaps[0]["reason"]


# ══════════════════════════════════════════════════════════════════════════════
# JFrog Artifactory
# ══════════════════════════════════════════════════════════════════════════════
def test_artifactory_repository_path_layout_needs_the_repo_key():
    assert "repo_key" in _bad(type="artifactory", host="art.corp.example")


@pytest.mark.parametrize("key", ["../x", "a/b", "", "-lead", "x" * 200, "a b"])
def test_artifactory_bad_repo_key_refused(key):
    assert "repo_key" in _bad(type="artifactory", host="art.corp.example",
                              config={"repo_key": key})


def test_artifactory_repository_path_entries_carry_the_key():
    msg = _bad(type="artifactory", host="art.corp.example", config={"repo_key": "docker-local"},
               repositories=["team/app"])
    assert "docker-local/" in msg
    rc = _parse(type="artifactory", host="art.corp.example", config={"repo_key": "docker-local"},
                repositories=["docker-local/team/app"], images=["docker-local/team/api:1"])
    assert rc.api_base == "" and rc.repo_prefix == "docker-local/"
    assert rc.catalog_base == "/artifactory/api/docker/docker-local"


def test_artifactory_repository_path_discovers_through_the_rest_catalog():
    reg = Reg("acme.jfrog.example", catalog_base="/artifactory/api/docker/docker-local",
              user="svc", password="art-tok", catalog=[["team/app"]],
              tags={"docker-local/team/app": [["1.0", "1.1"]]})
    rc = _parse(type="artifactory", host="acme.jfrog.example", enabled=True, username="svc",
                secret_ref="ssm://art", config={"repo_key": "docker-local"}, discover=True,
                newest_n=1)
    out, notes, gaps, _ = _scan(rc, reg, "art-tok")
    assert [r for r, _ in out] == ["acme.jfrog.example/docker-local/team/app:1.1"], (notes, gaps)
    assert out[0][1].ok is True
    assert "/artifactory/api/docker/docker-local/v2/_catalog" in reg.paths()
    assert "/v2/docker-local/team/app/tags/list" in reg.paths()      # pulls at the root /v2/
    assert reg.hosts_given("art-tok") == {"acme.jfrog.example"}


def test_artifactory_api_layout_puts_every_call_under_the_api_path():
    base = "/artifactory/api/docker/docker-local"
    reg = Reg("art.corp.example", api_base=base, user="svc", password="art-tok",
              tags={"team/app": [["2.0"]]})
    rc = _parse(type="artifactory", host="art.corp.example", enabled=True, username="svc",
                secret_ref="ssm://art", config={"repo_key": "docker-local", "layout": "api"},
                repositories=["team/app"])
    out, notes, gaps, _ = _scan(rc, reg, "art-tok")
    assert out and out[0][1].ok is True, (notes, gaps)
    v2 = [p for p in reg.paths() if "/v2/" in p and not p.endswith("/v2/token")]
    assert v2 and all(p.startswith(base + "/v2/") for p in v2), v2
    # the node identity names where the image was pulled from, api path included
    assert out[0][1].node_id.startswith("art.corp.example" + base + "/team/app")


def test_artifactory_realm_on_its_base_url_host_needs_an_explicit_realm_host():
    # Artifactory writes its configured base URL into the realm; behind a proxy that can be a
    # different hostname from the one the hub reaches. That is allowed only when named.
    reg = Reg("art-internal.corp.example", user="svc", password="art-tok",
              realm="https://artifactory.corp.example/v2/token", tags={"docker-local/app": [["1"]]})
    base = dict(type="artifactory", host="art-internal.corp.example", enabled=True,
                username="svc", secret_ref="ssm://art", repositories=["docker-local/app"])
    _, _, gaps, _ = _scan(_parse(config={"repo_key": "docker-local"}, **base), reg, "art-tok")
    assert gaps and "realm" in gaps[0]["reason"]
    assert reg.hosts_given("art-tok") == set()
    named = _parse(config={"repo_key": "docker-local",
                           "realm_hosts": ["artifactory.corp.example"]}, **base)
    out, _, gaps, _ = _scan(named, reg, "art-tok")
    assert gaps == [] and len(out) == 1


def test_realm_hosts_also_pins_an_original_kind():
    learned = _parse(type="harbor", host="harbor.corp.example")
    assert learned.realm_hosts is None                           # unchanged: learned at runtime
    pinned = _parse(type="harbor", host="harbor.corp.example:8443",
                    config={"realm_hosts": ["Auth.Corp.Example"]})
    assert pinned.realm_hosts == ("auth.corp.example", "harbor.corp.example")


@pytest.mark.parametrize("bad", [["https://x.example"], ["x.example/path"], "x.example", [""]])
def test_realm_hosts_must_be_bare_hosts(bad):
    assert "realm_hosts" in _bad(type="artifactory", host="art.corp.example",
                                 config={"repo_key": "k", "realm_hosts": bad})


# ══════════════════════════════════════════════════════════════════════════════
# Sonatype Nexus
# ══════════════════════════════════════════════════════════════════════════════
def test_nexus_port_connector_layout_is_the_default():
    reg = Reg("nexus.corp.example:8443", catalog=[["team/app"]], tags={"team/app": [["1"]]},
              user="svc", password="nx")
    rc = _parse(type="nexus", host="nexus.corp.example:8443", enabled=True, username="svc",
                secret_ref="ssm://nx", discover=True)
    assert rc.layout == "port" and rc.api_base == ""
    out, notes, gaps, _ = _scan(rc, reg, "nx")
    assert [r for r, _ in out] == ["nexus.corp.example:8443/team/app:1"], (notes, gaps)
    assert reg.hosts_given("nx") == {"nexus.corp.example:8443"}
    # a host:port colon is part of the image URI (it used to be cut at the port)
    view = RC.registry_image_view(rc, out[0][0], out[0][1])
    assert view["image_uri"] == "nexus.corp.example:8443/team/app"
    assert view["repository"] == "team/app"


def test_nexus_repository_layout_uses_the_repository_path():
    base = "/repository/docker-hosted"
    reg = Reg("nexus.corp.example", api_base=base, catalog=[["team/app"]],
              tags={"team/app": [["1"]]})
    rc = _parse(type="nexus", host="nexus.corp.example", enabled=True, discover=True,
                config={"layout": "repository", "repo_name": "docker-hosted"})
    out, notes, gaps, _ = _scan(rc, reg)
    assert len(out) == 1 and out[0][1].ok, (notes, gaps)
    assert base + "/v2/_catalog" in reg.paths()


def test_nexus_path_routing_entries_carry_the_repository_name_and_cannot_discover():
    assert "docker-hosted/" in _bad(type="nexus", host="nexus.corp.example",
                                    config={"layout": "path", "repo_name": "docker-hosted"},
                                    repositories=["team/app"])
    assert "_catalog" in _bad(type="nexus", host="nexus.corp.example", discover=True,
                              config={"layout": "path", "repo_name": "docker-hosted"})


def test_unknown_layout_refused():
    assert "layout" in _bad(type="nexus", host="n.example", config={"layout": "subdomain"})


# ══════════════════════════════════════════════════════════════════════════════
# Mirantis Secure Registry / Docker Trusted Registry
# ══════════════════════════════════════════════════════════════════════════════
def test_dtr_requires_a_host():
    assert "host" in _bad(type="dtr")


def test_dtr_catalog_refused_to_a_non_admin_is_a_gap_naming_the_privilege():
    reg = Reg("msr.corp.example", realm="https://msr.corp.example/auth/token",
              catalog=[["team/app"]], catalog_status=403)
    rc = _parse(type="msr", host="msr.corp.example", enabled=True, username="ci",
                secret_ref="ssm://msr", discover=True)
    out, notes, gaps, _ = _scan(rc, reg, "pw")
    assert out == []
    assert gaps and gaps[0]["stage"] == "catalog" and "403" in gaps[0]["reason"]
    assert "admin" in gaps[0]["reason"]


# ══════════════════════════════════════════════════════════════════════════════
# Catalog discovery in general: every failure is a gap, never an empty clean
# ══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("kind", ["ghcr", "dockerhub"])
def test_discovery_refused_where_the_catalog_is_not_served(kind):
    assert "_catalog" in _bad(type=kind, discover=True)


def test_catalog_not_served_is_a_gap():
    reg = Reg("reg.corp.example", catalog=None)
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True)
    out, _, gaps, _ = _scan(rc, reg)
    assert out == [] and gaps and "404" in gaps[0]["reason"]


def test_catalog_truncated_at_the_bound_is_a_gap():
    reg = Reg("reg.corp.example", catalog=[["a/1", "a/2"], ["a/3", "a/4"]],
              tags={f"a/{i}": [["v1"]] for i in range(1, 5)})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True,
                max_repositories=3)
    out, _, gaps, _ = _scan(rc, reg)
    assert len(out) == 3
    assert gaps and "truncated" in gaps[0]["reason"]


def test_catalog_next_link_to_another_host_is_not_followed():
    reg = Reg("reg.corp.example", catalog=[["a/1"], ["a/2"]], link_host="evil.example",
              tags={"a/1": [["v1"]], "a/2": [["v1"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True)
    out, _, gaps, _ = _scan(rc, reg)
    assert [r for r, _ in out] == ["reg.corp.example/a/1:v1"]
    assert gaps and "host" in gaps[0]["reason"]
    assert all(urlparse(u).hostname == "reg.corp.example" for u, _, _ in reg.calls)


def test_catalog_entries_that_are_not_repository_names_are_skipped_and_counted():
    reg = Reg("reg.corp.example", catalog=[["a/ok", "../etc", "a//b", "x?y", "@evil.example/x",
                                            "a/./b", ""]],
              tags={"a/ok": [["v1"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True)
    out, _, gaps, _ = _scan(rc, reg)
    assert [r for r, _ in out] == ["reg.corp.example/a/ok:v1"]
    assert gaps and "6" in gaps[0]["reason"] and "invalid" in gaps[0]["reason"]


def test_discovered_and_configured_repositories_are_not_scanned_twice():
    reg = Reg("reg.corp.example", catalog=[["a/1", "a/2"]],
              tags={"a/1": [["v1"]], "a/2": [["v1"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True,
                repositories=["a/1"])
    out, _, _, _ = _scan(rc, reg)
    assert sorted(r for r, _ in out) == ["reg.corp.example/a/1:v1", "reg.corp.example/a/2:v1"]


def test_acr_catalog_token_asks_for_the_catalog_scope():
    reg = Reg("acme.azurecr.example", realm="https://acme.azurecr.example/oauth2/token",
              catalog=[["app"]], tags={"app": [["v1"]]})
    rc = _parse(type="acr", host="acme.azurecr.example", enabled=True, username="sp",
                secret_ref="ssm://acr", discover=True)
    _scan(rc, reg, "pw")
    assert reg.token_queries[0]["scope"] == ["registry:catalog:*"]


def test_a_credential_the_registry_never_asked_for_marks_the_catalog_incomplete():
    reg = Reg("reg.corp.example", auth=False, catalog=[["a/1"]], tags={"a/1": [["v1"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True,
                username="u", secret_ref="ssm://r")
    out, _, gaps, _ = _scan(rc, reg, "pw")
    assert len(out) == 1
    assert gaps and "anonymous" in gaps[0]["reason"]


# ══════════════════════════════════════════════════════════════════════════════
# Tag listing: paged, validated, and a failure is a gap
# ══════════════════════════════════════════════════════════════════════════════
def test_tag_listing_follows_pages():
    reg = Reg("reg.corp.example", tags={"a/1": [["v1", "v2"], ["v3"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, repositories=["a/1"],
                newest_n=1)
    out, _, gaps, _ = _scan(rc, reg)
    assert [r for r, _ in out] == ["reg.corp.example/a/1:v3"] and gaps == []


def test_invalid_tags_are_dropped():
    reg = Reg("reg.corp.example", tags={"a/1": [["v1", "../x", "a/b", "-x", "ok:no"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, repositories=["a/1"],
                newest_n=10)
    out, _, _, stats = _scan(rc, reg)
    assert [r for r, _ in out] == ["reg.corp.example/a/1:v1"]
    assert stats["tags_invalid"] == 4


def test_tag_listing_refused_is_a_gap():
    reg = Reg("reg.corp.example", tags={"a/1": [["v1"]]}, tags_status=403)
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, repositories=["a/1"])
    out, _, gaps, _ = _scan(rc, reg)
    assert out == [] and gaps and gaps[0]["stage"] == "tags" and gaps[0]["target"] == "a/1"


def test_a_repository_with_no_tags_is_a_note_not_a_gap():
    reg = Reg("reg.corp.example", tags={"a/1": [[]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, repositories=["a/1"])
    out, notes, gaps, _ = _scan(rc, reg)
    assert out == [] and gaps == [] and any("no tags" in n for n in notes)


def test_unreadable_credential_is_a_gap():
    rc = _parse(type="quay", enabled=True, username="acme+bot", secret_ref="ssm://q",
                repositories=["acme/app"])
    out, _, gaps, _ = _scan(rc, Reg("quay.io"), "")
    assert out == [] and gaps and gaps[0]["stage"] == "credential"


# ══════════════════════════════════════════════════════════════════════════════
# Include / exclude patterns
# ══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("pat", ["team/.*", r"v[0-9]+\.[0-9]+\.[0-9]+", r".*-rc[0-9]*",
                                 "(api|web)-.*", r"v[0-9]+(\.[0-9]+)?", r"(?!.*-dev$).*",
                                 r"[a-z]{1,8}/[a-z0-9._-]+"])
def test_safe_patterns_compile(pat):
    K.compile_patterns({"include": {"tags": [pat]}})


@pytest.mark.parametrize("pat,why", [
    ("(a+)+", "nested"), (r"(\d+)*", "nested"), (r"(.*)*x", "nested"),
    (r"(\.[0-9]+){2,}", "nested"), ("(a|ab)*", "alternation"), ("(?:foo|bar)+", "alternation"),
    (r"(a)\1", "backreference"), ("(?P<x>a)(?P=x)", "backreference"),
    (".*a.*b.*c.*", "unbounded"),
])
def test_catastrophic_patterns_are_refused(pat, why):
    with pytest.raises(K.KindConfigError) as e:
        K.compile_patterns({"include": {"tags": [pat]}})
    assert why in str(e.value) and "include.tags[0]" in str(e.value)


@pytest.mark.parametrize("pat,why", [
    # an OPTIONAL in a counted group is as ambiguous as a star in a star: (a?){n}a{n} is the
    # textbook exponential case, and it has no unbounded repetition at all
    (r"(a?){30}a{30}", "nested"), (r"(?:[0-9]{1,3}\.){3}", "nested"),
    ("a?" * 7 + "a", "optional"), ("(a|b1)(c|d1)(e|f1)(g|h1)(i|j1)(k|l1)(m|n1)", "optional"),
])
def test_ambiguity_without_unbounded_repetition_is_refused(pat, why):
    with pytest.raises(K.KindConfigError) as e:
        K.compile_patterns({"include": {"tags": [pat]}})
    assert why in str(e.value)


@pytest.mark.parametrize("pat", ["team/.*", r"v[0-9]+\.[0-9]+\.[0-9]+", r".*-rc[0-9]*",
                                 "(api|web)-.*", r"v[0-9]+(\.[0-9]+)?", r"(?!.*-dev$).*",
                                 r"[a-z]{1,8}/[a-z0-9._-]+", r".*a.*b.*", "a?" * 6 + ".*"])
def test_an_accepted_pattern_stays_fast_on_a_hostile_name(pat):
    # A tag is written by whoever can push. Every shape the guard accepts must still answer a
    # name built to make it backtrack — the longest legal repository:tag — quickly.
    import time
    t = K.PatternTally(K.compile_patterns({"include": {"tags": [pat]}}))
    repo = "/".join(["a" * 50] * 5)                              # 254 characters
    hostile = ["a" * 127 + "!", "0" * 127 + "!", ".-" * 63 + "!", "a1" * 63 + "!"]
    start = time.perf_counter()
    for tag in hostile:
        t.keep_tag(repo, tag)
    assert time.perf_counter() - start < 2.0, pat


def test_pattern_limits():
    with pytest.raises(K.KindConfigError, match="longer than"):
        K.compile_patterns({"exclude": {"repositories": ["a" * (K.MAX_PATTERN_LEN + 1)]}})
    with pytest.raises(K.KindConfigError, match="at most"):
        K.compile_patterns({"exclude": {"tags": ["a"] * (K.MAX_PATTERNS + 1)}})
    with pytest.raises(K.KindConfigError, match="empty"):
        K.compile_patterns({"exclude": {"tags": [""]}})


@pytest.mark.parametrize("cfg,where", [
    ({"include": {"tags": ["(unclosed"]}}, "include.tags[0]"),
    ({"include": ["team/.*"]}, "include"),                       # a bare list is ambiguous
    ({"include": {"tag": ["x"]}}, "include"),                    # unknown key
    ({"exclude": {"tags": "x"}}, "exclude.tags"),                # not a list
    ({"exclude": {"tags": [7]}}, "exclude.tags[0]"),
])
def test_malformed_pattern_config_is_a_clear_config_error(cfg, where):
    with pytest.raises(K.KindConfigError) as e:
        K.compile_patterns(cfg)
    assert where in str(e.value)


def test_a_bad_pattern_rejects_the_connector_at_load_with_the_message():
    rejected = []
    got = RC.load_connectors([{"connector_id": "r", "type": "generic", "host": "reg.example",
                               "repositories": ["a/1"], "include": {"tags": ["(a+)+"]}}],
                             rejected=rejected)
    assert got == []
    assert rejected and rejected[0]["connector_id"] == "r"
    assert "include.tags[0]" in rejected[0]["error"]


def test_patterns_are_anchored_to_the_whole_name():
    p = K.compile_patterns({"include": {"tags": ["team/app:v1"]}})
    t = K.PatternTally(p)
    assert t.keep_tag("team/app", "v1") is True
    assert t.keep_tag("team/app", "v10") is False                # fullmatch, not a prefix
    assert t.keep_tag("other/team/app", "v1") is False           # not a substring either


def test_exclude_wins_over_include():
    t = K.PatternTally(K.compile_patterns({"include": {"repositories": ["team/.*"]},
                                           "exclude": {"repositories": [".*/scratch"]}}))
    assert t.keep_repository("team/api") is True
    assert t.keep_repository("team/scratch") is False
    assert t.keep_repository("other/api") is False


def test_tag_patterns_apply_before_the_newest_n_cut():
    tags = [f"v{i}" for i in range(1, 10)] + ["latest"]
    reg = Reg("reg.corp.example", tags={"a/1": [tags]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, repositories=["a/1"],
                newest_n=2, include={"tags": ["a/1:v[0-9]+"]})
    out, _, _, stats = _scan(rc, reg)
    assert [r for r, _ in out] == ["reg.corp.example/a/1:v9", "reg.corp.example/a/1:v8"]
    assert stats["tags_filtered"] == 1                           # 'latest'


def test_repository_patterns_filter_discovery():
    reg = Reg("reg.corp.example", catalog=[["team/api", "team/scratch", "other/x"]],
              tags={"team/api": [["v1"]], "team/scratch": [["v1"]], "other/x": [["v1"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True,
                include={"repositories": ["team/.*"]}, exclude={"repositories": [".*/scratch"]})
    out, _, _, stats = _scan(rc, reg)
    assert [r for r, _ in out] == ["reg.corp.example/team/api:v1"]
    assert stats["repositories_discovered"] == 3 and stats["repositories_filtered"] == 2


def test_patterns_that_keep_no_discovered_repository_say_so():
    reg = Reg("reg.corp.example", catalog=[["team/api", "team/web"]])
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, discover=True,
                exclude={"repositories": ["team/.*"]})
    out, notes, gaps, _ = _scan(rc, reg)
    assert out == [] and gaps == []
    assert any("kept none of the 2 discovered" in n for n in notes)


def test_a_pattern_that_matches_nothing_is_said_out_loud():
    reg = Reg("reg.corp.example", tags={"a/1": [["v1", "v2"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, repositories=["a/1"],
                include={"tags": ["v1"]})                        # forgot the repository part
    out, notes, _, stats = _scan(rc, reg)
    assert out == []
    assert stats["unmatched_include"] == ["include.tags[0] 'v1'"]
    assert any("include.tags[0] 'v1' matched none" in n for n in notes)


def test_explicit_images_are_never_filtered():
    reg = Reg("reg.corp.example", auth=False, tags={"a/1": [["v1"]]})
    rc = _parse(type="generic", host="reg.corp.example", enabled=True, images=["a/2:dev"],
                repositories=["a/1"], exclude={"tags": [".*:dev"]})
    out, _, _, _ = _scan(rc, reg)
    assert sorted(r for r, _ in out) == ["reg.corp.example/a/1:v1", "reg.corp.example/a/2:dev"]


def test_repository_patterns_without_discovery_are_refused():
    assert "discover" in _bad(type="generic", host="reg.example", repositories=["a/1"],
                              include={"repositories": ["a/.*"]})


def test_patterns_with_nothing_to_filter_are_refused():
    assert "nothing" in _bad(type="generic", host="reg.example", images=["a/1:v1"],
                             include={"tags": [".*"]})


def test_a_configured_repository_the_exclude_list_names_is_a_contradiction():
    assert "a/1" in _bad(type="generic", host="reg.example", discover=True,
                         repositories=["a/1"], exclude={"repositories": ["a/.*"]})


def test_mask_shows_the_patterns_and_layout_but_no_secret():
    rc = _parse(type="artifactory", host="art.example", username="svc", secret_ref="ssm://art",
                config={"repo_key": "docker-local"}, discover=True,
                include={"tags": [".*:v.*"]})
    m = RC.mask_connector(rc)
    assert m["patterns"] == {"include": {"repositories": [], "tags": [".*:v.*"]},
                             "exclude": {"repositories": [], "tags": []}}
    assert m["layout"] == "repository_path" and m["discover"] is True
    assert "ssm://art" not in json.dumps(m)


# ══════════════════════════════════════════════════════════════════════════════
# The engine-side primitives
# ══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("name,ok", [("a/b", True), ("Org/App", True), ("a.b-c_d/e", True),
                                     ("../x", False), ("a//b", False), ("/a", False),
                                     ("a/", False), ("a/./b", False), ("x?y", False),
                                     ("a b", False), ("a" * 256, False), ("", False)])
def test_valid_repository(name, ok):
    assert OCI.valid_repository(name) is ok


@pytest.mark.parametrize("bad", ["artifactory", "/a/../b", "/a//b", "/a?x", "/a b", "//x"])
def test_api_base_is_validated_in_the_engine_too(bad):
    with pytest.raises(OCI.RegistryAuthError):
        OCI.obtain_bearer("reg.example", "a", None, request=Reg("reg.example").request,
                          api_base=bad)


def test_a_full_page_with_no_next_link_is_not_called_the_whole_catalog():
    # A registry that honours ?n= but signals further pages some other way stops after one page.
    reg = Reg("reg.example", auth=False, catalog=[["a/1", "a/2"]])
    got = OCI.enumerate_catalog("reg.example", None, request=reg.request, page_size=2)
    assert got.items == ["a/1", "a/2"] and "may be truncated" in got.gap
    short = OCI.enumerate_catalog("reg.example", None, request=reg.request, page_size=3)
    assert short.gap is None                                     # a short page is the last page


def test_obtain_bearer_realm_pin_is_checked_before_any_credential_moves():
    reg = Reg("reg.example", realm="https://other.example/token")
    with pytest.raises(OCI.RegistryAuthError, match="realm"):
        OCI.obtain_bearer("reg.example", "a", {"username": "u", "password": "pw"},
                          request=reg.request, realm_hosts={"reg.example"})
    assert reg.hosts_given("pw") == set()
    # without a pin the legacy behaviour stands (the realm host is learned at runtime)
    assert OCI.obtain_bearer("reg.example", "a", {"username": "u", "password": "pw"},
                             request=reg.request) == "TOK"
