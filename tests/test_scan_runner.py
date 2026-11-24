"""The overwatch-scan runner (AccuKnox parity P1.1 / P1.4), end to end and unit by unit.

The conformance half runs ``engine/cnapp_scan_runner.main`` exactly as the image does,
with two substitutions and nothing else: the engines are FIXTURES (real output captured
from the pinned engines over the tree ``_tree`` writes, in tests/fixtures/scan_runner/),
and the hub is a loopback HTTPS server with a test CA. The pipeline auditor is the one
engine that runs for real, because it is in this repository.

What it holds:
  * every engine's output is normalised and posted to the ingest route exactly once;
  * an engine that fails, times out or is missing is a coverage gap
    (``executionSuccessful: false`` naming it) and the run exits 2;
  * no planted secret appears in any posted body, any --out file, or any log line,
    and the hub stores none of them either (the hub-side defence is tested on its own);
  * posting refuses http:// before anything runs, never follows a redirect, verifies
    TLS, and the bearer token appears nowhere but the Authorization header.

The planted credentials are random strings made up for this test. The ones shaped like a
provider's token are assembled from pieces, so this file and the fixtures never hold
them whole (a push-protection scanner has no business stopping the commit).
"""
from __future__ import annotations

import contextlib
import datetime
import http.server
import io
import json
import os
import ssl
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_scan_runner as R  # noqa: E402
import _os_caps as OSC  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FX = os.path.join(ROOT, "tests", "fixtures", "scan_runner")
RULES = os.path.join(ROOT, "deploy", "scan-runner", "rules")

GH = "gh" + "p_9lbKSaoJkFaWkNCdikH5B2" + "JrJbNbZBXm4RtV"
AKID = "AK" + "IAI7ZE53ZEPRGDR6IJ"
AKSECRET = "dpg50K2hG4DASrrC" + "PPZqcEnfqRceYjWe7EfwKPGF"
STRIPE = "sk" + "_live_" + "51Hx9QaZK8mP2nR4tV6wY8bC"
CM_PASSWORD = "Pr0d-Passw0rd-9f8e7d6c"
TF_PASSWORD = "SuperSecretDbPass123!"
K8S_B64 = "c3VwZXItc2VjcmV0LWFwaS1rZXktMTIzNDU2Nzg5MA=="
K8S_PLAIN = "super-secret-api-key-1234567890"
PLANTED = (GH, AKID, AKSECRET, STRIPE, CM_PASSWORD, TF_PASSWORD, K8S_B64, K8S_PLAIN)

TOKEN = "ow-ingest-TEST-TOKEN-7f3a9c1e5b"
SALT = "workspace-salt-for-tests"
ACCOUNT = "123456789012"


def _tree(root):
    """The source tree the fixtures were captured from, byte for byte (gitleaks' line and
    column numbers point into it)."""
    files = {
        "app/main.py": (
            "import subprocess, yaml, pickle, requests\n"
            f'TOKEN = "{GH}"\n'
            "def run(cmd):\n    subprocess.run(cmd, shell=True)\n"
            "def load(doc):\n    return yaml.load(doc)\n"
            "def get(u):\n    return requests.get(u, verify=False)\n"
            "def q(cur, name):\n    cur.execute(\"SELECT * FROM t WHERE n = '%s'\" % name)\n"),
        "app/config.env": (f"aws_access_key_id = {AKID}\n"
                           f"aws_secret_access_key = {AKSECRET}\n"),
        "app/requirements.txt": "requests==2.19.0\npyyaml==5.3\n",
        "k8s/cm.yaml": (
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-config\ndata:\n"
            "  DB_HOST: db.internal\n"
            f'  DB_PASSWORD: "{CM_PASSWORD}"\n'
            "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: app-secret\n"
            "type: Opaque\ndata:\n"
            f"  api_key: {K8S_B64}\n"),
        "infra/main.tf": (
            'resource "aws_s3_bucket" "b" {\n  bucket = "my-bucket"\n'
            '  acl    = "public-read"\n}\n'
            'resource "aws_db_instance" "db" {\n  engine   = "mysql"\n'
            f'  username = "admin"\n  password = "{TF_PASSWORD}"\n}}\n'),
        "Dockerfile": f"FROM python:3.12\nENV API_TOKEN={STRIPE}\nCOPY . /app\n",
        ".github/workflows/ci.yml": (
            "on: pull_request_target\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@v4\n        with:\n"
            "          ref: ${{ github.event.pull_request.head.sha }}\n"
            '      - run: echo "${{ github.event.pull_request.title }}"\n'),
    }
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    return root


def _fixture(name, target):
    with open(os.path.join(FX, name), encoding="utf-8") as fh:
        text = fh.read()
    for ph, val in (("@@GH@@", GH), ("@@AKID@@", AKID), ("@@AKSECRET@@", AKSECRET),
                    ("@@STRIPE@@", STRIPE)):
        text = text.replace(ph, val)
    # the fixtures were captured with the tree mounted at /src. Every replacement lands
    # inside a JSON string, so the path goes in JSON-escaped: a Windows temp path's
    # backslashes pasted raw made each report invalid JSON and every engine a gap.
    esc = json.dumps(target)[1:-1]
    return text.replace("/src/", esc + "/").replace('"/src"', json.dumps(target)) \
        .replace('"src/', '"' + esc.lstrip("/") + "/")


FIXTURE_FOR = {
    "gitleaks": "gitleaks.json", "opengrep": "opengrep.sarif",
    "trivy-config": "trivy-config.sarif", "checkov": "checkov.sarif",
    "trivy-fs": "trivy-fs.cdx.json", "syft": "syft.cdx.json",
    "trivy-image": "trivy-image.cdx.json", "trivy-image-secrets": "trivy-image-secrets.json",
    "syft-image": "syft-image.cdx.json",
}


class FakeEngines:
    """The exec seam: writes each engine's captured output where the runner asked for it,
    and runs the in-repo pipeline auditor for real."""

    def __init__(self, target, fail=(), timeout=(), missing=()):
        self.target, self.fail, self.timeout, self.missing = target, set(fail), set(timeout), set(missing)
        self.calls = []

    def __call__(self, engine, argv, *, timeout, env, out):
        self.calls.append((engine, list(argv), dict(env)))
        if engine in self.missing:
            return R.ExecResult(None, missing=True)
        if engine in self.timeout:
            return R.ExecResult(None, timed_out=True)
        if engine in self.fail:
            return R.ExecResult(3, stderr_tail="boom")
        if engine == "pipeline-audit":                  # stdout discarded, as the runner does
            from engine import cnapp_pipeline_audit as P
            with contextlib.redirect_stdout(io.StringIO()):
                rc = P.main([self.target, "--sarif", out, "--fail-on", "CRITICAL"])
            return R.ExecResult(rc)
        path = os.path.join(out, "results_sarif.sarif") if engine == "checkov" else out
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(_fixture(FIXTURE_FOR[engine], self.target))
        return R.ExecResult(0)


# ── a loopback HTTPS hub with its own CA ──────────────────────────────────────
def _pki(tmp):
    cryptography = pytest.importorskip("cryptography")  # noqa: F841
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "overwatch test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                         critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.DNSName("localhost")]),
                critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                           critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .sign(ca_key, hashes.SHA256()))
    paths = {n: os.path.join(tmp, n) for n in ("ca.pem", "leaf.pem", "leaf.key")}
    with open(paths["ca.pem"], "wb") as fh:
        fh.write(ca.public_bytes(serialization.Encoding.PEM))
    with open(paths["leaf.pem"], "wb") as fh:
        fh.write(leaf.public_bytes(serialization.Encoding.PEM))
    with open(paths["leaf.key"], "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    return paths


class Hub:
    """A recording hub. ``respond(path) -> (status, headers, body)`` decides each answer."""

    def __init__(self, pki=None, respond=None):
        self.requests = []
        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):                          # noqa: N802 - stdlib name
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n)
                hub.requests.append((self.path, {k: v for k, v in self.headers.items()}, body))
                status, hdrs, out = (respond or Hub.ok)(self.path)
                self.send_response(status)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):                  # keep the test output clean
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.scheme = "http"
        if pki:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pki["leaf.pem"], pki["leaf.key"])
            self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
            self.scheme = "https"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    @staticmethod
    def ok(path):
        return 200, {"Content-Type": "application/json"}, b'{"lane":"sast","doc_id":"x"}'

    @property
    def url(self):
        return f"{self.scheme}://127.0.0.1:{self.srv.server_address[1]}"

    def bodies(self):
        return [json.loads(b) for _, _, b in self.requests]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def pki(tmp_path):
    return _pki(str(tmp_path))


@pytest.fixture
def repo(tmp_path):
    return _tree(str(tmp_path / "src"))


@pytest.fixture
def archive(tmp_path):
    p = tmp_path / "image.tar"
    p.write_bytes(b"not read by the fake engines")
    return str(p)


def _run(target, hub_url, ca=None, extra=(), fake=None, environ=None, post=None):
    fake = fake or FakeEngines(target)
    args = ["--target", target, "--hub-url", hub_url, "--account-id", ACCOUNT,
            "--workspace-id", "ws-acme", "--rules-dir", RULES, *extra]
    if ca:
        args += ["--hub-ca-file", ca]
    env = {"OW_TOKEN": TOKEN, "OW_SECRET_SALT": SALT, "PATH": os.environ.get("PATH", "")}
    env.update(environ or {})
    kw = {"post": post} if post else {}
    return R.main(args, execute=fake, environ=env, **kw), fake


# ═══════════════════════════════════════════════════════════════════════════════
#  Conformance: the runner end to end
# ═══════════════════════════════════════════════════════════════════════════════
def test_every_engine_is_normalised_and_posted_exactly_once(repo, archive, pki, capsys):
    hub = Hub(pki)
    try:
        rc, fake = _run(repo, hub.url, pki["ca.pem"], extra=["--image-archive", archive])
    finally:
        hub.close()
    assert rc == 0, capsys.readouterr().err
    ran = [c[0] for c in fake.calls]
    assert ran == ["gitleaks", "opengrep", "trivy-config", "checkov", "pipeline-audit",
                   "trivy-fs", "syft", "trivy-image", "trivy-image-secrets", "syft-image"]
    assert len(hub.requests) == 11                     # + overwatch-secrets, in-process
    for path, headers, _ in hub.requests:
        assert path == f"/api/accounts/{ACCOUNT}/ingest"
        assert headers["Authorization"] == f"Bearer {TOKEN}"
        assert headers["X-Workspace-Id"] == "ws-acme"
        assert headers["Content-Type"] == "application/json"
    by_tool = {}
    for b in hub.bodies():
        by_tool.setdefault(b["source_tool"], []).append(b["doc"])
    assert sorted(by_tool) == sorted(["gitleaks", "overwatch-secrets", "opengrep",
                                      "trivy-misconfig", "checkov", "overwatch-pipeline-audit",
                                      "trivy", "syft", "trivy-secret"])
    assert len(by_tool["trivy"]) == 2 and len(by_tool["syft"]) == 2
    for tool in ("gitleaks", "overwatch-secrets", "opengrep", "trivy-misconfig", "checkov",
                 "overwatch-pipeline-audit", "trivy-secret"):
        (doc,) = by_tool[tool]
        assert doc["version"] == "2.1.0"
        assert doc["runs"][0]["tool"]["driver"]["name"] == tool
        assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is True
        assert doc["runs"][0]["results"], f"{tool} posted no results"
    for doc in by_tool["trivy"]:
        assert doc["bomFormat"] == "CycloneDX" and isinstance(doc["vulnerabilities"], list)
    for doc in by_tool["syft"]:
        assert doc["bomFormat"] == "CycloneDX" and "vulnerabilities" not in doc
    summary = json.loads(capsys.readouterr().out)
    assert summary["complete"] is True and summary["exit_code"] == 0
    assert all(e["posted"] is True and e["http_status"] == 200 for e in summary["engines"])


def test_no_planted_secret_reaches_the_hub_the_disk_or_the_log(repo, pki, tmp_path, capsys):
    out = tmp_path / "out"
    hub = Hub(pki)
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--out", str(out)])
    finally:
        hub.close()
    assert rc == 0
    captured = capsys.readouterr()
    written = "".join(open(os.path.join(out, f), encoding="utf-8").read()
                      for f in os.listdir(out))
    posted = b"".join(b for _, _, b in hub.requests).decode("utf-8")
    for value in PLANTED:
        for where, text in (("posted body", posted), ("--out file", written),
                            ("stdout", captured.out), ("stderr", captured.err)):
            assert value not in text, f"a planted secret reached the {where}"
    # …while what the runner may keep is there: previews, lengths, salted fingerprints
    docs = {b["source_tool"]: b["doc"] for b in (json.loads(x) for _, _, x in hub.requests)}
    gl = docs["gitleaks"]["runs"][0]["results"]
    pat = next(r for r in gl if r["ruleId"] == "github-pat")
    assert pat["properties"]["secret"]["preview"] == GH[:4] + "…" + GH[-4:]
    assert pat["properties"]["secret"]["length"] == 40
    assert pat["partialFingerprints"]["overwatchSecret/v1"].startswith("hmac-sha256:")
    assert pat["properties"]["secret"]["fingerprint_scope"] == "salt"
    for r in gl:
        assert "snippet" not in json.dumps(r)
    # the Checkov fixture carries every planted value in its snippets; none survive
    assert all("snippet" not in json.dumps(r) for r in docs["checkov"]["runs"][0]["results"])


def test_a_failing_engine_is_a_coverage_gap_and_the_run_exits_2(repo, pki, capsys):
    hub = Hub(pki)
    fake = FakeEngines(repo, fail={"checkov"}, timeout={"syft"}, missing={"opengrep"})
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], fake=fake)
    finally:
        hub.close()
    assert rc == R.EXIT_INCOMPLETE
    docs = {b["source_tool"]: b["doc"] for b in hub.bodies()}
    for tool, engine, why in (("checkov", "checkov", "exited with status 3"),
                              ("syft", "syft", "timed out"),
                              ("opengrep", "opengrep", "not installed")):
        run = docs[tool]["runs"][0]
        assert run["results"] == []
        inv = run["invocations"][0]
        assert inv["executionSuccessful"] is False
        text = inv["toolExecutionNotifications"][0]["message"]["text"]
        assert f"engine {engine}" in text and why in text and "NOT EVALUATED" in text
    summary = json.loads(capsys.readouterr().out)
    assert summary["complete"] is False
    gaps = {e["engine"] for e in summary["engines"] if not e["complete"]}
    assert gaps == {"checkov", "syft", "opengrep"}


def test_an_engine_that_reports_an_incomplete_run_is_a_gap_too(repo, pki):
    os.makedirs(os.path.join(repo, ".github", "workflows"), exist_ok=True)
    with open(os.path.join(repo, ".github", "workflows", "broken.yml"), "w") as fh:
        fh.write("on: [push\njobs: {\n")                # the auditor cannot parse it
    hub = Hub(pki)
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--engines", "pipeline-audit"])
    finally:
        hub.close()
    assert rc == R.EXIT_INCOMPLETE
    (body,) = hub.bodies()
    assert body["doc"]["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_fail_on_turns_findings_into_exit_1(repo, pki):
    hub = Hub(pki)
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--fail-on", "CRITICAL"])
    finally:
        hub.close()
    assert rc == R.EXIT_FINDINGS                       # github-pat is CRITICAL


def test_an_http_hub_is_refused_before_any_engine_runs(repo):
    plain = Hub(None)
    try:
        rc, fake = _run(repo, plain.url)
    finally:
        plain.close()
    assert rc == R.EXIT_INCOMPLETE
    assert plain.requests == [] and fake.calls == []


def test_a_redirect_is_never_followed(repo, pki, capsys):
    thief = Hub(pki)

    def redirect(path):
        return 307, {"Location": thief.url + "/steal"}, b""
    hub = Hub(pki, respond=redirect)
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--engines", "gitleaks,opengrep"])
    finally:
        hub.close()
        thief.close()
    assert rc == R.EXIT_INCOMPLETE
    assert len(hub.requests) == 2 and thief.requests == []
    err = capsys.readouterr().err
    assert "redirect refused" in err and TOKEN not in err


def test_tls_is_verified_against_the_system_store_without_a_ca_file(repo, pki):
    hub = Hub(pki)
    try:
        rc, _ = _run(repo, hub.url, ca=None, extra=["--engines", "gitleaks"])
    finally:
        hub.close()
    assert rc == R.EXIT_INCOMPLETE and hub.requests == []


def test_the_token_never_appears_in_output_argv_or_an_engine_environment(repo, pki, capsys,
                                                                        tmp_path):
    hub = Hub(pki)
    try:
        rc, fake = _run(repo, hub.url, pki["ca.pem"], extra=["--out", str(tmp_path / "o")])
    finally:
        hub.close()
    assert rc == 0
    cap = capsys.readouterr()
    assert TOKEN not in cap.out and TOKEN not in cap.err
    for engine, argv, env in fake.calls:
        assert TOKEN not in " ".join(argv), engine
        assert "OW_TOKEN" not in env and "OW_SECRET_SALT" not in env, engine
        assert TOKEN not in json.dumps(env) and SALT not in json.dumps(env), engine
        assert env["SYFT_CHECK_FOR_APP_UPDATE"] == "false"
    for _, _, body in hub.requests:
        assert TOKEN.encode() not in body
    for f in os.listdir(tmp_path / "o"):
        assert TOKEN not in open(os.path.join(tmp_path, "o", f), encoding="utf-8").read()


def test_the_token_can_come_from_a_file_and_a_missing_token_refuses(repo, pki, tmp_path):
    tok = tmp_path / "token"
    tok.write_text(TOKEN + "\n")
    hub = Hub(pki)
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--token-file", str(tok),
                                                          "--engines", "gitleaks"],
                     environ={"OW_TOKEN": ""})
        rc2, fake2 = _run(repo, hub.url, pki["ca.pem"], extra=["--engines", "gitleaks"],
                          environ={"OW_TOKEN": ""})
    finally:
        hub.close()
    assert rc == 0 and rc2 == R.EXIT_INCOMPLETE and fake2.calls == []
    assert len(hub.requests) == 1


def test_a_rejected_post_is_undelivered_and_exit_2(repo, pki, capsys):
    def reject(path):
        return 403, {"Content-Type": "application/json"}, b'{"detail":"account not bound"}'
    hub = Hub(pki, respond=reject)
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--engines", "gitleaks"])
    finally:
        hub.close()
    assert rc == R.EXIT_INCOMPLETE
    assert "HTTP 403" in capsys.readouterr().err


def test_an_undelivered_run_that_found_a_breach_is_still_exit_1(repo, pki):
    """D5 (docs/GUARDRAIL_FAILURE_MODE.md §3.4): "an incomplete evaluation that found a
    breach is still a breach". Pinned because the CI wrappers' READMEs depend on it: a
    pipeline that allows exit 1 to let findings through would also pass THIS run, so they
    tell operators to use --fail-on none instead (observed live in P1.2 with the hub
    unreachable)."""
    def reject(path):
        return 503, {"Content-Type": "application/json"}, b'{"detail":"down"}'
    hub = Hub(pki, respond=reject)
    try:
        rc, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--fail-on", "HIGH"])
        rc_none, _ = _run(repo, hub.url, pki["ca.pem"], extra=["--fail-on", "none"])
    finally:
        hub.close()
    assert rc == R.EXIT_FINDINGS and rc_none == R.EXIT_INCOMPLETE


def test_local_mode_writes_documents_without_a_hub(repo, tmp_path):
    out = tmp_path / "out"
    rc = R.main(["--target", repo, "--out", str(out), "--rules-dir", RULES],
                execute=FakeEngines(repo), environ={"PATH": os.environ.get("PATH", "")})
    assert rc == 0
    names = sorted(os.listdir(out))
    assert "summary.json" in names and "gitleaks.sarif.json" in names
    assert "syft.cdx.json" in names
    summary = json.load(open(out / "summary.json"))
    assert all(e["posted"] is None for e in summary["engines"])


@pytest.mark.parametrize("argv", [
    [],                                                     # nothing to scan
    ["--target", "/nonexistent-dir-for-test"],
    ["--target", ".", "--engines", "nope", "--out", "x"],  # unknown engine
    ["--target", ".", "--skip-engines", ",".join(R.ENGINE_NAMES), "--out", "x"],
    ["--target", "."],                                      # nowhere to deliver
])
def test_configuration_errors_exit_2_and_run_nothing(argv):
    fake = FakeEngines(".")
    assert R.main(argv, execute=fake, environ={}) == R.EXIT_INCOMPLETE
    assert fake.calls == []


# ═══════════════════════════════════════════════════════════════════════════════
#  The hub: the runner's documents land in the right lanes and store no secret
# ═══════════════════════════════════════════════════════════════════════════════
def _svc():
    from store import aws_state
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    state = aws_state.StateStore(reg._be)
    reg.upsert_account(ACCOUNT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCOUNT, "active", 1000)
    return PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=state,
        vuln_bundle={"records": [], "epss": {}, "kev": set(), "exploits": set()},
        clock=lambda: 5000), reg


def _all_stored_text(reg):
    be = reg._be
    tables = [dict(r)["name"] for r in be.query_all(
        "SELECT name FROM sqlite_master WHERE type='table'", ())]
    chunks = []
    for t in tables:
        for row in be.query_all(f"SELECT * FROM {t}", ()):   # noqa: S608 - test-only, own names
            chunks.append(json.dumps(dict(row), default=str))
    return "\n".join(chunks)


def _capture_posts(repo, archive=None, fake=None):
    posted = []

    def post(url, body, headers, *, timeout, cafile):
        posted.append(json.loads(body))
        return 200, b"{}"
    extra = ["--image-archive", archive] if archive else []
    rc, _ = _run(repo, "https://hub.overwatch.local", extra=extra, fake=fake, post=post)
    return rc, posted


def test_the_runners_documents_land_in_their_lanes_and_store_no_secret(repo, archive):
    rc, posted = _capture_posts(repo, archive)
    assert rc == 0
    svc, reg = _svc()
    lanes = {}
    for b in posted:
        r = svc.ingest_document(ACCOUNT, doc=b["doc"], source_tool=b["source_tool"])
        lanes.setdefault(b["source_tool"], set()).add(r["lane"])
        assert r["complete"] is True
    assert lanes == {
        "gitleaks": {"sast"}, "overwatch-secrets": {"sast"}, "trivy-secret": {"sast"},
        "opengrep": {"sast"}, "trivy-misconfig": {"sast"}, "checkov": {"sast"},
        "overwatch-pipeline-audit": {"sast"},
        "trivy": {"findings"},                         # Trivy's CVEs stay in the CVE lane
        "syft": {"inventory"},
    }
    stored = _all_stored_text(reg)
    for value in PLANTED:
        assert value not in stored
    tools = {r["source_tool"] for r in svc.get_sast_findings(ACCOUNT)}
    assert {"gitleaks", "overwatch-secrets", "opengrep", "checkov", "trivy-misconfig",
            "trivy-secret", "overwatch-pipeline-audit"} <= tools


def test_a_gap_document_is_recorded_as_incomplete_by_the_hub(repo):
    rc, posted = _capture_posts(repo, fake=FakeEngines(repo, fail={"syft"}))
    assert rc == R.EXIT_INCOMPLETE
    svc, reg = _svc()
    (gap,) = [b for b in posted if b["source_tool"] == "syft"]
    r = svc.ingest_document(ACCOUNT, doc=gap["doc"], source_tool="syft")
    assert r["complete"] is False and "engine syft did not complete" in r["coverage_gaps"][0]
    row = dict(reg._be.query_one("SELECT status, error FROM ingest_docs WHERE doc_id=?",
                                 (r["doc_id"],)))
    assert row["error"].startswith("INCOMPLETE") and "engine syft did not complete" in row["error"]


def test_the_hub_strips_a_raw_gitleaks_sarif_posted_directly():
    """A CI step that posts gitleaks' OWN SARIF (no runner, no --redact) still leaves no
    trace of the value in the hub: gitleaks puts the secret in region.snippet.text, its
    commit metadata in partialFingerprints, and other tools quote it in the message."""
    raw = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "gitleaks", "rules": [
                {"id": "github-pat", "name": "GitHub Personal Access Token",
                 "shortDescription": {"text": "GitHub PAT"}}]}},
            "artifacts": [{"location": {"uri": "app/main.py"}, "contents": {"text": GH}}],
            "results": [{
                "ruleId": "github-pat",
                "message": {"text": f"github-pat has detected secret {GH} for file app/main.py."},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app/main.py"},
                    "region": {"startLine": 2, "snippet": {"text": GH}},
                    "contextRegion": {"snippet": {"text": f'TOKEN = "{GH}"'}}}}],
                "partialFingerprints": {"commitSha": "abc", "email": "dev@example.org",
                                        "commitMessage": f"add {GH}"},
                "fingerprints": {"raw": GH},
                "properties": {"match": GH, "secret": {"preview": GH, "length": 40}},
            }],
        }],
    }
    svc, reg = _svc()
    r = svc.ingest_document(ACCOUNT, doc=raw)
    assert r["lane"] == "sast" and r["sast_count"] == 1
    stored = _all_stored_text(reg)
    assert GH not in stored and GH[4:20] not in stored
    assert "dev@example.org" not in stored
    assert GH not in json.dumps(r)


def test_the_hub_drops_snippets_from_every_tool_and_keeps_its_findings():
    from engine import aws_ingest
    doc = json.loads(_fixture("checkov.sarif", "/src"))
    assert CM_PASSWORD in json.dumps(doc)               # the raw Checkov output carries it
    clean = aws_ingest.redact_sarif_for_ingest(doc)
    assert CM_PASSWORD not in json.dumps(clean) and STRIPE not in json.dumps(clean)
    assert len(clean["runs"][0]["results"]) == len(doc["runs"][0]["results"])
    assert aws_ingest.redact_sarif_for_ingest(clean) == clean        # idempotent
    parsed = aws_ingest.parse_document(doc)
    assert parsed.lane == "sast" and len(parsed.sast) == len(doc["runs"][0]["results"])


def test_the_ledger_summary_of_a_gap_declares_any_truncation():
    from engine import aws_ingest
    assert aws_ingest.coverage_gap_summary([]) is None
    short = aws_ingest.coverage_gap_summary(["syft: the run did not complete"])
    assert short == "INCOMPLETE (1 run(s) did not complete): syft: the run did not complete"
    long = aws_ingest.coverage_gap_summary(["x" * 400] * 5, limit=1000)
    assert len(long) <= 1000 and long.startswith("INCOMPLETE (5 run(s)")
    assert long.endswith("coverage_gaps has all of it)")


def test_the_hub_keeps_only_a_preview_shaped_preview():
    from engine import aws_ingest
    keep = aws_ingest._safe_preview({"preview": "ghp_…4RtV", "length": 40, "entropy": 4.82})
    assert keep == {"preview": "ghp_…4RtV", "length": 40, "entropy": 4.82}
    assert "preview" not in aws_ingest._safe_preview({"preview": GH, "length": 40})
    assert "preview" not in aws_ingest._safe_preview({"preview": "abcd…wxyz", "length": 12})
    assert aws_ingest._safe_preview({"preview": "…", "value": GH}) == {"preview": "…"}


def test_trivy_and_the_new_tools_route_as_intended():
    from engine import aws_ingest
    for t in ("opengrep", "gitleaks", "overwatch-secrets", "trivy-secret", "trivy-misconfig",
              "checkov", "kics", "overwatch-pipeline-audit"):
        assert aws_ingest._is_sast_tool(t), t
    assert not aws_ingest._is_sast_tool("trivy") and not aws_ingest._is_sast_tool("grype")
    assert aws_ingest.is_secret_tool("gitleaks") and not aws_ingest.is_secret_tool("checkov")
    trivy_vuln_sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Trivy",
        "rules": [{"id": "CVE-2018-18074"}]}}, "results": [{"ruleId": "CVE-2018-18074",
        "message": {"text": "Package: requests\nInstalled Version: 2.19.0"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "req.txt"}}}]}]}]}
    assert aws_ingest.parse_document(trivy_vuln_sarif).lane == "findings"


# ═══════════════════════════════════════════════════════════════════════════════
#  Units: secret material
# ═══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("value,expected", [
    ("abcdefgh", "…"),                                 # under ten characters: nothing shown
    ("abcdefghijkl", "a…l"),                           # twelve: one each side
    ("abcdefghijklmnopqrst", "ab…st"),
    ("x" * 40, "xxxx…xxxx"),
    ("y" * 400, "yyyy…yyyy"),                          # never more than four each side
])
def test_a_preview_shows_at_most_a_fifth_and_four_each_side(value, expected):
    assert R.secret_preview(value) == expected
    assert (len(R.secret_preview(value)) - 1) * 5 <= len(value)


def test_the_fingerprint_is_salted():
    a = R.secret_fingerprint(GH, b"one")
    assert a == R.secret_fingerprint(GH, b"one") != R.secret_fingerprint(GH, b"two")
    assert GH not in a and a.startswith("hmac-sha256:")


@pytest.mark.parametrize("value,reported", [
    (GH, 4.8153114), (AKID, 3.6841838), (STRIPE, 4.875), (CM_PASSWORD, 3.788755),
])
def test_entropy_matches_what_gitleaks_reported(value, reported):
    assert abs(R.gitleaks_entropy(value) - reported) < 1e-4


@OSC.POSIX_SCAN_RUNNER
def test_every_redacted_gitleaks_finding_is_recovered_from_the_real_report(repo):
    report = json.loads(_fixture("gitleaks.json", repo))
    known = R.KnownSecrets()
    hits, notes = R.normalise_gitleaks(report, root=repo, salt=b"s", known=known)
    assert notes == []
    assert all(h.recovered for h in hits), [(h.rule_id, h.path) for h in hits if not h.recovered]
    got = {(h.rule_id, h.path, h.start_line): h for h in hits}
    assert got[("github-pat", "app/main.py", 2)].preview == R.secret_preview(GH)
    assert got[("aws-access-token", "app/config.env", 1)].length == len(AKID)   # first-line columns
    assert got[("stripe-access-token", "Dockerfile", 2)].length == len(STRIPE)
    assert got[("kubernetes-secret-yaml", "k8s/cm.yaml", 10)].start_line == 10   # multi-line
    assert got[("generic-api-key", "k8s/cm.yaml", 7)].fingerprint == \
        R.secret_fingerprint(CM_PASSWORD, b"s")
    assert len(known) == len(hits)
    assert R.gitleaks_severity("github-pat") == "CRITICAL"
    assert R.gitleaks_severity("generic-api-key") == "MEDIUM"


def test_an_unrecoverable_value_is_reported_without_a_preview_never_guessed(repo):
    report = json.loads(_fixture("gitleaks.json", repo))
    with open(os.path.join(repo, "app", "main.py"), "w") as fh:
        fh.write("# the file changed since gitleaks read it\n")
    hits, _ = R.normalise_gitleaks(report, root=repo, salt=b"s", known=R.KnownSecrets())
    pat = next(h for h in hits if h.rule_id == "github-pat")
    assert pat.recovered is False and pat.preview == "" and pat.length is None
    assert pat.fingerprint.startswith("hmac-sha256:")


def test_a_shift_by_one_with_the_same_entropy_is_not_accepted():
    """The real case that shaped the rule: on a later line gitleaks' column is the index
    plus two, and the candidate one to the right (``hp_…RtV"``) has the SAME entropy as the
    token, because one unique character left and another arrived."""
    line = f'TOKEN = "{GH}"'
    shifted = line[10:50]
    assert abs(R.gitleaks_entropy(shifted) - R.gitleaks_entropy(GH)) < 1e-9
    ent = R.gitleaks_entropy(GH)
    assert R.recover_redacted_secret(["x", line], 2, 2, 11, 50, "REDACTED", ent) == GH
    assert R.recover_redacted_secret(["x", line], 2, 2, 12, 51, "REDACTED", ent) != shifted
    assert R.recover_redacted_secret([line], 1, 1, 10, 49, "REDACTED", ent) == GH   # line 1


def test_a_value_gitleaks_did_not_redact_is_still_never_posted(tmp_path):
    report = [{"RuleID": "github-pat", "File": str(tmp_path / "a.py"), "StartLine": 1,
               "EndLine": 1, "StartColumn": 1, "EndColumn": 40, "Match": GH, "Secret": GH,
               "Entropy": 4.8153114}]
    known = R.KnownSecrets()
    hits, notes = R.normalise_gitleaks(report, root=str(tmp_path), salt=b"s", known=known)
    assert "NOT redacted" in notes[0]
    doc = R.build_secret_sarif("gitleaks", "8", hits)
    assert GH not in json.dumps(doc) and known.found_in(GH)


def test_the_known_secret_sweep_redacts_any_document():
    known = R.KnownSecrets()
    known.add(TF_PASSWORD)
    known.add("short")                                 # under the minimum: never swept
    doc = {"runs": [{"results": [{"message": {"text": f"password = {TF_PASSWORD}"}}]}]}
    clean, n = known.scrub(doc)
    assert n == 1 and TF_PASSWORD not in json.dumps(clean)
    assert repr(known) == "<KnownSecrets n=1>"


def test_trivy_secrets_keep_location_and_drop_the_masked_match():
    report = json.loads(_fixture("trivy-image-secrets.json", "/src"))
    hits = R.normalise_trivy_secrets(report, salt=b"s", image="img.tar")
    assert {(h.rule_id, h.path) for h in hits} == {
        ("github-pat", "app/app.sh"), ("aws-access-key-id", "root/.aws/credentials"),
        ("aws-secret-access-key", "root/.aws/credentials")}
    assert all(h.preview == "" and not h.recovered and h.layer.startswith("sha256:")
               for h in hits)
    assert next(h for h in hits if h.rule_id == "github-pat").length == 40
    assert "****" not in json.dumps(R.build_secret_sarif("trivy-secret", "", hits))


# ── MonitorCloud's own secret rules ──────────────────────────────────────────────
def _write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def test_own_rules_find_each_context(tmp_path):
    pytest.importorskip("yaml")
    root = str(tmp_path)
    _write(root, "k8s/all.yaml",
           "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata:\n"
           "  DB_HOST: db\n  db_password: Zx9-Qw7-Er5-Ty3\n  password_file: /etc/p\n"
           "  token: ${TOKEN}\n---\n"
           "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData:\n  api_key: Kq81-mzP0-77aa\n"
           "---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec:\n"
           "  template:\n    spec:\n      containers:\n      - name: app\n        env:\n"
           "        - name: CLIENT_SECRET\n          value: Hy7-Lp2-Qe9-Wm4\n"
           "        - name: CLIENT_SECRET_REF\n          valueFrom: {secretKeyRef: {name: s, key: k}}\n")
    _write(root, "chart/Chart.yaml", "apiVersion: v2\nname: c\n")
    _write(root, "chart/values.yaml", "db:\n  password: Vb6-Nm3-Kj8-Hg1\n  user: app\n")
    _write(root, "compose.yaml", "services:\n  web:\n    environment:\n"
                                 "      - API_TOKEN=Tq2-Wx5-Ec8-Rv1\n      - DEBUG=1\n")
    _write(root, "infra/vars.tf", 'variable "db_password" {\n  type = string\n'
                                  '  default = "Df4-Gh7-Jk1-Lz0"\n}\n'
                                  'resource "x" "y" {\n  secret = var.db_password\n}\n')
    _write(root, "cfn/stack.yaml",
           "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  DbPass:\n    Type: String\n"
           "    NoEcho: true\n    Default: Cv3-Bn6-Mq9-Wr2\nResources:\n  Db:\n"
           "    Type: AWS::RDS::DBInstance\n    Properties:\n      MasterUserPassword: Xs1-Dc4-Fv7-Gb0\n"
           "      MasterUsername: !Ref User\n")
    _write(root, "build/Dockerfile", "FROM x\nARG GITHUB_TOKEN=Pm8-On5-Iu2-Yt7\nENV LOG_LEVEL=info\n")
    known = R.KnownSecrets()
    hits, gaps, notes = R.scan_overwatch_secrets(root, salt=b"s", known=known)
    assert gaps == []
    got = sorted((h.rule_id, h.path, h.start_line) for h in hits)
    assert got == [
        ("OW-SEC-01", "k8s/all.yaml", 14),
        ("OW-SEC-02", "k8s/all.yaml", 6),
        ("OW-SEC-03", "infra/vars.tf", 3),
        ("OW-SEC-04", "cfn/stack.yaml", 6),
        ("OW-SEC-04", "cfn/stack.yaml", 11),
        ("OW-SEC-05", "build/Dockerfile", 2),
        ("OW-SEC-06", "chart/values.yaml", 2),
        ("OW-SEC-07", "compose.yaml", 4),
        ("OW-SEC-07", "k8s/all.yaml", 26),
    ]
    doc = R.build_secret_sarif("overwatch-secrets", "1", hits, rule_specs=R.OW_SECRET_RULES)
    text = json.dumps(doc)
    for v in ("Zx9-Qw7-Er5-Ty3", "Kq81-mzP0-77aa", "Hy7-Lp2-Qe9-Wm4", "Vb6-Nm3-Kj8-Hg1",
              "Tq2-Wx5-Ec8-Rv1", "Df4-Gh7-Jk1-Lz0", "Cv3-Bn6-Mq9-Wr2", "Xs1-Dc4-Fv7-Gb0",
              "Pm8-On5-Iu2-Yt7"):
        assert v not in text and known.found_in(v)
    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert "external/cwe/cwe-312" in rules["OW-SEC-02"]["properties"]["tags"]


@pytest.mark.parametrize("key,ok", [
    ("DB_PASSWORD", True), ("api_key", True), ("clientSecret", True), ("auth_token", True),
    ("password_file", False), ("secretName", False), ("access_key_id", False),
    ("tokenUrl", False), ("hostname", False), ("secretKeyRef", False),
])
def test_secretish_keys(key, ok):
    assert R.secretish_key(key) is ok


@pytest.mark.parametrize("value,ok", [
    ("Zx9-Qw7-Er5-Ty3", True), ("changeme", False), ("${DB_PASSWORD}", False),
    ("{{ .Values.pw }}", False), ("<your-password>", False), ("aaaaaaaaaaaa", False),
    ("arn:aws:secretsmanager:us-east-1:1:secret:x", False), ("!Ref DbPass", False),
    ("short", False), (12345678, False),
])
def test_literal_credentials(value, ok):
    assert R.literal_credential(value) is ok


def test_a_templated_yaml_file_is_a_note_not_a_gap(tmp_path):
    pytest.importorskip("yaml")
    _write(str(tmp_path), "chart/templates/cm.yaml",
           "kind: ConfigMap\ndata:\n  password: {{ .Values.pw | quote }}\n  x: {{- if }}\n")
    hits, gaps, notes = R.scan_overwatch_secrets(str(tmp_path), salt=b"s", known=R.KnownSecrets())
    assert hits == [] and gaps == [] and notes and "not parsed as YAML" in notes[0]


def test_a_pathological_manifest_is_a_gap_not_a_crash(tmp_path):
    pytest.importorskip("yaml")
    _write(str(tmp_path), "deep.yaml", "kind: ConfigMap\ndata: " + "[" * 5000 + "]" * 5000 + "\n")
    _write(str(tmp_path), "ok.tf", 'password = "Df4-Gh7-Jk1-Lz0"\n')
    hits, gaps, _ = R.scan_overwatch_secrets(str(tmp_path), salt=b"s", known=R.KnownSecrets())
    assert [h.path for h in hits] == ["ok.tf"]                   # the rest of the tree is read
    assert len(gaps) == 1 and gaps[0].startswith("deep.yaml: not evaluated")


def test_an_engine_that_raises_is_a_gap_and_exit_2_never_a_traceback(repo, tmp_path,
                                                                      monkeypatch):
    def boom(*a, **k):
        raise TypeError("normaliser bug")
    monkeypatch.setattr(R, "normalise_cyclonedx", boom)
    out = tmp_path / "out"
    rc = R.main(["--target", repo, "--out", str(out), "--rules-dir", RULES,
                 "--engines", "syft,gitleaks"],
                execute=FakeEngines(repo), environ={"PATH": os.environ.get("PATH", "")})
    assert rc == R.EXIT_INCOMPLETE
    doc = json.load(open(out / "syft.sarif.json"))
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert "runner failed on this engine (TypeError)" in json.dumps(doc)


def test_the_file_budget_is_a_gap(tmp_path):
    for i in range(3):
        _write(str(tmp_path), f"t{i}.tf", 'x = "y"\n')
    _, gaps, _ = R.scan_overwatch_secrets(str(tmp_path), salt=b"s", known=R.KnownSecrets(),
                                          max_files=2)
    assert len(gaps) == 1 and "file budget" in gaps[0]


def test_reconcile_one_secret_one_finding():
    def hit(rule, fp, recovered=True, line=7):
        return R.SecretHit(rule, rule, "HIGH", "k8s/cm.yaml", line, line, "", 1, 1.0, fp, recovered)
    gl = [hit("generic-api-key", "A"), hit("github-pat", "B", line=9), hit("x", "Z", False, 11)]
    ow = [hit("OW-SEC-02", "A"), hit("OW-SEC-05", "B", line=9), hit("OW-SEC-03", "C", line=11),
          hit("OW-SEC-03", "D", line=12)]
    g2, o2 = R.reconcile_secret_hits(gl, ow)
    assert [h.rule_id for h in g2] == ["github-pat", "x"]        # generic gives way
    assert [h.rule_id for h in o2] == ["OW-SEC-02", "OW-SEC-03"]  # named gitleaks rule wins;
    assert o2[1].start_line == 12                                 # a blind line suppresses


# ── SARIF / CycloneDX normalisation ──────────────────────────────────────────
@OSC.POSIX_SCAN_RUNNER
def test_opengrep_is_renamed_reprefixed_and_stripped():
    raw = json.loads(_fixture("opengrep.sarif", "/src"))
    doc = R.normalise_sarif(raw, tool="opengrep", root="/src", strip_rule_prefix=True,
                            engine="opengrep")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "opengrep"
    assert run["tool"]["driver"]["version"] == "1.33.0"
    assert all(r["ruleId"].startswith("overwatch.python.") for r in run["results"])
    assert all(r["id"].startswith("overwatch.") for r in run["tool"]["driver"]["rules"])
    text = json.dumps(doc)
    assert "snippet" not in text and "matchBasedId" not in text
    assert {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in run["results"]} == {"app/main.py"}
    assert all("overwatchRunner/v1" in r["partialFingerprints"] for r in run["results"])
    # the level lives on the rule in Opengrep's SARIF; the result inherits it
    sql = next(r for r in run["results"] if r["ruleId"].endswith("sql-string-built"))
    assert sql["level"] == "error" and R.severity_counts(doc)["HIGH"] >= 1


@OSC.POSIX_SCAN_RUNNER
def test_code_flows_survive_as_locations_only():
    raw = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [{
        "ruleId": "r", "message": {"text": "m"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/w/a.py"},
                                            "region": {"startLine": 3}}}],
        "codeFlows": [{"threadFlows": [{"locations": [{"location": {
            "physicalLocation": {"artifactLocation": {"uri": "/w/a.py"},
                                 "region": {"startLine": 1, "snippet": {"text": "src()"}}},
            "message": {"text": "tainted"}}}]}]}]}]}]}
    doc = R.normalise_sarif(raw, tool="opengrep", root="/w")
    res = doc["runs"][0]["results"][0]
    assert res["codeFlows"] == [{"threadFlows": [{"locations": [{"location": {
        "physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 1}}}}]}]}]
    from engine import aws_reachability
    assert aws_reachability.is_dataflow_reachable(res) is True


@OSC.POSIX_SCAN_RUNNER
def test_trivy_and_checkov_paths_are_made_relative(tmp_path):
    root = str(tmp_path / "src")
    os.makedirs(os.path.join(root, "k8s"))
    open(os.path.join(root, "Dockerfile"), "w").close()
    assert R.rel_uri("Dockerfile", root) == "Dockerfile"                       # Trivy
    assert R.rel_uri(root.lstrip("/") + "/k8s/cm.yaml", root) == "k8s/cm.yaml"  # Checkov
    assert R.rel_uri(root + "/app/main.py", root) == "app/main.py"            # Opengrep
    assert R.rel_uri("file://" + root + "/x.py", root) == "x.py"
    assert R.rel_uri("./y.py", root) == "y.py"


def test_a_vulnerability_cyclonedx_always_states_its_verdict():
    clean = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    assert R.normalise_cyclonedx(clean, vulnerability_report=True)["vulnerabilities"] == []
    sbom = dict(clean, vulnerabilities=[])
    assert "vulnerabilities" not in R.normalise_cyclonedx(sbom, vulnerability_report=False)
    with pytest.raises(ValueError):
        R.normalise_cyclonedx({"spdxVersion": "x"}, vulnerability_report=True)
    with pytest.raises(ValueError):
        R.normalise_sarif({"nope": 1}, tool="x")


def test_severity_counts_read_rules_levels_and_ratings():
    doc = R.build_secret_sarif("gitleaks", "", [R.SecretHit(
        "github-pat", "t", "CRITICAL", "a", 1, 1, "", None, None, "f", False)])
    assert R.severity_counts(doc)["CRITICAL"] == 1
    cdx = json.loads(_fixture("trivy-fs.cdx.json", "/src"))
    assert sum(R.severity_counts(cdx).values()) == len(cdx["vulnerabilities"])


def test_a_gap_document_cannot_read_as_clean():
    doc = R.gap_sarif("syft", "syft", "1.55.0", "timed out after 900s")
    run = doc["runs"][0]
    assert run["results"] == [] and run["invocations"][0]["executionSuccessful"] is False
    assert run["tool"]["driver"]["name"] == "syft"
    assert "NOT EVALUATED: engine syft did not complete: timed out" in \
        run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


# ── command lines, environment, hub validation ───────────────────────────────
def _ctx(**kw):
    base = dict(target="/src", image=None, image_archive=None, work="/w", rules_dir="/r")
    base.update(kw)
    return R.RunContext(**base)


def _spec(name):
    return next(e for e in R.ENGINES if e.name == name)


@OSC.POSIX_SCAN_RUNNER
def test_engine_command_lines_carry_the_safety_flags():
    gl = R.engine_argv(_spec("gitleaks"), _ctx(), "/w/o")
    assert "--redact" in gl and gl[gl.index("--config") + 1] == "/r/gitleaks/overwatch.toml"
    assert gl[gl.index("--exit-code") + 1] == "0"
    og = R.engine_argv(_spec("opengrep"), _ctx(extra_opengrep_rules=("/mine",)), "/w/o")
    assert "--disable-version-check" in og and og.count("--config") == 2
    assert og[og.index("--config") + 1] == "/r/opengrep"
    for name in ("trivy-config", "trivy-fs"):
        tv = R.engine_argv(_spec(name), _ctx(), "/w/o")
        for flag in ("--skip-version-check", "--disable-telemetry", "--skip-check-update"):
            assert flag in tv, (name, flag)
        assert "--skip-db-update" not in tv
    assert "--offline-scan" in R.engine_argv(_spec("trivy-fs"), _ctx(), "/w/o")
    # `trivy config` reads no vulnerability database and rejects every database flag
    cfg = R.engine_argv(_spec("trivy-config"), _ctx(offline=True, trivy_db_repository="m/db"), "/w/o")
    assert not {"--offline-scan", "--skip-db-update", "--skip-java-db-update",
                "--db-repository"} & set(cfg)
    off = R.engine_argv(_spec("trivy-image"), _ctx(offline=True, image_archive="/i.tar"), "/w/o")
    assert "--skip-db-update" in off and off[-2:] == ["--input", "/i.tar"]
    ck = R.engine_argv(_spec("checkov"), _ctx(), "/w/o")
    assert "--skip-download" in ck and "secrets" in ck
    assert R.engine_argv(_spec("syft-image"), _ctx(image="r/x:1"), "/w/o")[2] == "registry:r/x:1"
    for e in R.ENGINES:
        if e.binary:
            argv = R.engine_argv(e, _ctx(image="r/x:1"), "/w/o")
            assert all(isinstance(a, str) for a in argv)


def _subcommand(argv):
    if argv[0] in ("trivy", "gitleaks", "opengrep", "syft"):
        return f"{argv[0]} {argv[1]}"
    return argv[0]


@pytest.mark.parametrize("ctx", [
    dict(), dict(offline=True), dict(trivy_db_repository="mirror.example/trivy-db:2"),
    dict(image="registry.example/app:1"), dict(image_archive="/i.tar", offline=True),
    dict(extra_opengrep_rules=("/mine",)),
    dict(trivy_cache_dir="/cache"), dict(trivy_cache_dir="/cache", offline=True,
                                         image_archive="/i.tar"),
], ids=["default", "offline", "db-mirror", "image", "archive-offline", "own-rules",
        "cache-dir", "cache-dir-offline-archive"])
def test_every_flag_the_runner_passes_is_one_the_pinned_engine_accepts(ctx):
    """The regression that found `trivy config` rejecting --offline-scan: the flags each
    pinned engine accepts were read from its --help inside the built image
    (fixtures/scan_runner/engine_flags.json); every long flag the runner passes must be
    one of them. An unknown flag is exit 1 for the engine, a coverage gap in every run."""
    accepted = json.load(open(os.path.join(FX, "engine_flags.json"), encoding="utf-8"))
    c = _ctx(**ctx)
    for e in R.ENGINES:
        if not e.binary or e.binary == "python3":
            continue
        if e.mode == "image" and not (c.image or c.image_archive):
            continue
        argv = R.engine_argv(e, c, "/w/o")
        flags = {a.split("=", 1)[0] for a in argv if a.startswith("--")}
        unknown = flags - set(accepted[_subcommand(argv)])
        assert not unknown, f"{e.name}: {_subcommand(argv)} does not accept {sorted(unknown)}"


def test_engine_env_removes_the_token_and_salt_and_quiets_every_engine():
    env = R.engine_env({"OW_TOKEN": TOKEN, "OW_SECRET_SALT": SALT, "PATH": "/bin",
                        "OPENGREP_ENABLE_VERSION_CHECK": "1", "SYFT_CHECK_FOR_APP_UPDATE": "true"})
    assert "OW_TOKEN" not in env and "OW_SECRET_SALT" not in env
    assert "OPENGREP_ENABLE_VERSION_CHECK" not in env and env["PATH"] == "/bin"
    assert env["SYFT_CHECK_FOR_APP_UPDATE"] == "false" and env["BC_SKIP_MAPPING"] == "TRUE"


@pytest.mark.parametrize("url,acct,ws,token,why", [
    ("http://hub.overwatch.local", ACCOUNT, None, TOKEN, "https"),
    ("https://u:p@hub.overwatch.local", ACCOUNT, None, TOKEN, "credentials"),
    ("https://hub.overwatch.local/?x=1", ACCOUNT, None, TOKEN, "query"),
    ("https://hub.overwatch.local", "1234", None, TOKEN, "12 digits"),
    ("https://hub.overwatch.local", ACCOUNT, "ws\r\nX-Evil: 1", TOKEN, "workspace"),
    ("https://hub.overwatch.local", ACCOUNT, None, "", "token"),
    ("https://hub.overwatch.local", ACCOUNT, None, "has space token", "token"),
])
def test_hub_validation_refuses(url, acct, ws, token, why):
    with pytest.raises(R.PostRefused, match=why):
        R.validate_hub(url, acct, ws, token)


def test_hub_validation_builds_the_ingest_route():
    assert R.validate_hub("https://hub.overwatch.local/", ACCOUNT, "ws", TOKEN) == \
        f"https://hub.overwatch.local/api/accounts/{ACCOUNT}/ingest"


def test_the_default_post_refuses_http_before_connecting():
    with pytest.raises(R.PostRefused):
        R._default_post("http://127.0.0.1:9/api", b"{}", {}, timeout=1, cafile=None)


def test_engine_versions_are_read_from_the_lock():
    v = R.read_engine_versions(os.path.join(ROOT, "deploy", "scan-runner", "engines.lock"))
    assert v["gitleaks"] == "8.30.1" and v["trivy"] == "0.76.1"
    assert R.read_engine_versions(os.path.join(ROOT, "nope.lock")) == {}


def test_list_engines_and_version(capsys):
    assert R.main(["--list-engines"], environ={}) == 0
    out = capsys.readouterr().out
    assert all(name in out for name in R.ENGINE_NAMES)


# ═══════════════════════════════════════════════════════════════════════════════
#  The CI contract (AccuKnox parity P1.2): what the deploy/ci wrappers rely on
# ═══════════════════════════════════════════════════════════════════════════════
#: Every setting a CI wrapper passes through the environment, and the namespace field it
#: lands in. tests/test_ci_wrappers.py checks each wrapper sets only names from here.
CI_ENV = {
    "OW_TARGET": "target", "OW_IMAGE": "image", "OW_IMAGE_ARCHIVE": "image_archive",
    "OW_ENGINES": "engines", "OW_SKIP_ENGINES": "skip_engines", "OW_HUB_URL": "hub_url",
    "OW_ACCOUNT": "account_id", "OW_WORKSPACE": "workspace_id",
    "OW_TARGET_RESOURCE": "target_resource", "OW_HUB_CA_FILE": "hub_ca_file",
    "OW_OUT": "out", "OW_FAIL_ON": "fail_on", "OW_OFFLINE": "offline",
    "OW_TRIVY_DB_REPOSITORY": "trivy_db_repository", "OW_TRIVY_CACHE_DIR": "trivy_cache_dir",
    "OW_OPENGREP_RULES": "opengrep_rules",
}


@OSC.POSIX_SCAN_RUNNER
def test_every_ci_setting_reads_its_environment_variable():
    env = {k: f"v-{k.lower()}" for k in CI_ENV}
    env.update(OW_FAIL_ON="high", OW_OFFLINE="true", OW_OPENGREP_RULES="/a:/b")
    ns = R.build_parser(env).parse_args([])
    for var, field in CI_ENV.items():
        got = getattr(ns, field)
        if var == "OW_FAIL_ON":
            assert got == "HIGH"
        elif var == "OW_OFFLINE":
            assert R.parse_bool(got, var) is True
        elif var == "OW_OPENGREP_RULES":
            assert got == ["/a", "/b"]
        else:
            assert got == env[var], var
    # a flag still wins over its variable
    assert R.build_parser(env).parse_args(["--hub-url", "https://h"]).hub_url == "https://h"


def test_an_empty_setting_means_not_set(repo, pki):
    """A template passes every setting unconditionally; an empty one must behave exactly
    as an absent one (and argparse's own exclusion would count `--image ""` as given)."""
    hub = Hub(pki)
    try:
        rc, fake = _run(repo, hub.url, pki["ca.pem"], extra=[
            "--image", "", "--image-archive", "", "--target-resource", "",
            "--trivy-db-repository", "", "--trivy-cache-dir", "", "--engines", "",
            "--skip-engines", "", "--opengrep-rules", "", "--out", "", "--offline=",
            "--fail-on", "none"])
    finally:
        hub.close()
    assert rc == 0
    ran = {engine for engine, _, _ in fake.calls}
    assert ran and not ran & {"trivy-image", "trivy-image-secrets", "syft-image"}
    og = next(argv for engine, argv, _ in fake.calls if engine == "opengrep")
    assert og.count("--config") == 1                   # the empty rules path was dropped


@pytest.mark.parametrize("argv,environ", [
    ([], {"OW_FAIL_ON": "hihg"}),
    ([], {"OW_OFFLINE": "maybe"}),
    (["--offline=sometimes"], {}),
    (["--image-archive", "x.tar"], {"OW_IMAGE": "registry.example/app:1"}),
    ([], {"OW_RUNNER_IMAGE": "registry.example/overwatch-scan:1.0.0"}),
    ([], {"OW_RUNNER_IMAGE": "registry.example/overwatch-scan@sha256:abc"}),
    ([], {"OW_SECRET_SALT": "$(OVERWATCH_SECRET_SALT)"}),
    (["--opengrep-rules", "/nonexistent-rules-for-test"], {}),
    (["--trivy-cache-dir", "/nonexistent-cache-for-test"], {}),
], ids=["fail-on-typo", "offline-typo", "offline-flag-typo", "image-and-archive",
        "runner-image-tag", "runner-image-short-digest", "salt-unresolved",
        "rules-missing", "cache-missing"])
def test_an_unreadable_ci_setting_is_a_configuration_error(repo, tmp_path, argv, environ):
    """OW_FAIL_ON=hihg used to reach exit_code_for as an unknown severity and switch the
    gate off silently: an unreadable gate is not 'no gate'. Every value that arrives
    through the environment is checked, and the run stops before any engine starts."""
    (tmp_path / "x.tar").write_bytes(b"x")
    fake = FakeEngines(repo)
    env = {"PATH": os.environ.get("PATH", ""), **environ}
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        rc = R.main(["--target", repo, "--out", str(tmp_path / "o"), "--rules-dir", RULES,
                     *argv], execute=fake, environ=env)
    finally:
        os.chdir(cwd)
    assert rc == R.EXIT_INCOMPLETE and fake.calls == []


def test_a_pinned_runner_image_is_accepted(repo, tmp_path):
    env = {"PATH": os.environ.get("PATH", ""),
           "OW_RUNNER_IMAGE": "registry.example/overwatch-scan@sha256:" + "a" * 64}
    rc = R.main(["--target", repo, "--out", str(tmp_path / "o"), "--rules-dir", RULES],
                execute=FakeEngines(repo), environ=env)
    assert rc == 0


@pytest.mark.parametrize("ref", [
    "$(OVERWATCH_INGEST_TOKEN)", "${OVERWATCH_INGEST_TOKEN}", "$OVERWATCH_INGEST_TOKEN",
    "$[[ inputs.token ]]", '<+secrets.getValue("overwatch_ingest_token")>',
    "((overwatch-token))", "%OVERWATCH_INGEST_TOKEN%",
])
def test_an_unresolved_token_reference_is_refused_before_anything_runs(repo, ref, capsys):
    """Azure DevOps leaves a missing secret variable as the literal "$(NAME)", which passes
    the printable-token check: it would have been posted as the bearer token, refused with
    a 401, and read as a hub outage."""
    with pytest.raises(R.PostRefused, match="unresolved"):
        R.validate_hub("https://hub.overwatch.local", ACCOUNT, None, ref)
    fake = FakeEngines(repo)
    rc = R.main(["--target", repo, "--hub-url", "https://hub.overwatch.local",
                 "--account-id", ACCOUNT, "--rules-dir", RULES], execute=fake,
                environ={"OW_TOKEN": ref, "PATH": os.environ.get("PATH", "")})
    assert rc == R.EXIT_INCOMPLETE and fake.calls == []
    assert "unresolved" in capsys.readouterr().err


@pytest.mark.parametrize("token", [
    "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJjaSJ9.c2lnbmF0dXJl", "0123456789abcdef" * 3,
    "ow-ingest-TEST-TOKEN-7f3a9c1e5b", "a$b(c)d{e}",
])
def test_real_token_shapes_are_not_mistaken_for_references(token):
    assert R.validate_hub("https://hub.overwatch.local", ACCOUNT, None, token).endswith("/ingest")


def test_engines_run_in_the_private_work_dir_never_the_callers(tmp_path):
    """A GitLab job starts the runner in the checkout, and Trivy reads trivy.yaml and
    .trivyignore from its working directory: a committed trivy.yaml that skipped every .tf
    file made `trivy config` report a COMPLETE, clean run over seven HIGH findings
    (reproduced with the pinned 0.76.1 in the real image). Every engine now starts in the
    runner's own 0700 work directory."""
    if os.name == "nt":
        pytest.skip("needs a POSIX shell")
    work = tmp_path / "work"
    work.mkdir()
    probe = tmp_path / "probe.sh"
    probe.write_text('#!/bin/sh\npwd -P > "$1"\n')
    probe.chmod(0o755)
    out = str(work / "probe.out")
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    cwd = os.getcwd()
    os.chdir(checkout)
    try:
        res = R._default_exec("probe", [str(probe), out], timeout=10,
                              env={"PATH": os.environ.get("PATH", "")}, out=out)
    finally:
        os.chdir(cwd)
    assert res.returncode == 0
    assert open(out).read().strip() == os.path.realpath(str(work))


def test_every_path_handed_to_an_engine_is_absolute(repo, tmp_path):
    """The corollary of running engines in the work directory: a relative --image-archive,
    --opengrep-rules or --trivy-cache-dir would otherwise resolve against the wrong place."""
    (tmp_path / "img.tar").write_bytes(b"x")
    (tmp_path / "mine.yml").write_text("rules: []\n")
    (tmp_path / "cache").mkdir()
    fake = FakeEngines(repo)
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        R.main(["--target", repo, "--out", "o", "--rules-dir", RULES,
                "--image-archive", "img.tar", "--opengrep-rules", "mine.yml",
                "--trivy-cache-dir", "cache"], execute=fake,
               environ={"PATH": os.environ.get("PATH", "")})
    finally:
        os.chdir(cwd)
    argvs = {engine: argv for engine, argv, _ in fake.calls}
    assert str(tmp_path / "img.tar") in argvs["trivy-image"]
    assert str(tmp_path / "mine.yml") in argvs["opengrep"]
    fs = argvs["trivy-fs"]
    assert fs[fs.index("--cache-dir") + 1] == str(tmp_path / "cache")


def test_an_unwritable_out_is_a_configuration_error_before_any_engine(repo, tmp_path):
    blocked = tmp_path / "a-file"
    blocked.write_text("not a directory")
    fake = FakeEngines(repo)
    rc = R.main(["--target", repo, "--out", str(blocked), "--rules-dir", RULES],
                execute=fake, environ={"PATH": os.environ.get("PATH", "")})
    assert rc == R.EXIT_INCOMPLETE and fake.calls == []


def test_out_lost_during_the_run_is_incomplete_not_a_traceback(repo, tmp_path):
    """Before P1.2 an unwritable --out raised past main(); Python exits 1 on a traceback,
    which a pipeline reads as findings."""
    out = tmp_path / "o"

    class Vanishing(FakeEngines):
        def __call__(self, engine, argv, **kw):
            if out.is_dir():
                import shutil
                shutil.rmtree(out)
                out.write_text("replaced by a file mid-run")
            return super().__call__(engine, argv, **kw)
    rc = R.main(["--target", repo, "--out", str(out), "--rules-dir", RULES],
                execute=Vanishing(repo), environ={"PATH": os.environ.get("PATH", "")})
    assert rc == R.EXIT_INCOMPLETE


def test_the_process_entry_point_turns_an_unanticipated_failure_into_exit_2(monkeypatch,
                                                                             capsys):
    def boom(argv=None, **kw):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(R, "main", boom)
    assert R.cli([]) == R.EXIT_INCOMPLETE
    assert "INCOMPLETE" in capsys.readouterr().err
