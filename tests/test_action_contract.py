"""Phase-4 Slice-4 · B7 — the CI/CD image-scan Action's contract: shell-only (no committed
Python under .github/), SSRF-safe single POST, fail-closed on an empty token, and a body the
hub's inventory lane actually accepts."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ingest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTION = os.path.join(ROOT, ".github", "actions", "overwatch-image-scan")
ENTRY = open(os.path.join(ACTION, "entrypoint.sh"), encoding="utf-8").read()
YML = open(os.path.join(ACTION, "action.yml"), encoding="utf-8").read()


def test_action_dir_has_no_python():
    # zero-telemetry: the tripwire scans **/*.py and does NOT exclude .github/ — the Action
    # is shell-only so it carries no importable network primitive.
    pys = [f for _d, _s, fs in os.walk(ACTION) for f in fs if f.endswith(".py")]
    assert pys == []


def test_entrypoint_is_ssrf_safe_and_fail_closed():
    assert "--proto '=https'" in ENTRY and "--max-redirs 0" in ENTRY   # https-only, no redirect
    assert ':?' in ENTRY and "OW_TOKEN" in ENTRY                       # fail closed on empty token
    assert 'case "$OW_HUB_URL" in' in ENTRY and "https://*)" in ENTRY  # hub must be https
    assert "/api/accounts/${OW_ACCOUNT}/${ROUTE}" in ENTRY             # ingest OR ingest/gate
    assert 'ROUTE="ingest"' in ENTRY and 'ROUTE="ingest/gate"' in ENTRY
    assert "set -euo pipefail" in ENTRY


def test_gate_mode_exits_on_the_hub_verdict():
    # fail-on turns the scan into a GATE: it POSTs to /ingest/gate and exits on the
    # verdict's exit_code (0 pass / 1 blocked / 2 unverified), the same 0/1/2 contract
    # the IaC gate ships. Empty fail-on stays fire-and-forget ingest.
    assert "fail-on:" in YML and "OW_FAIL_ON: ${{ inputs.fail-on }}" in YML
    assert 'GATE=false; [ -n "$OW_FAIL_ON" ] && GATE=true' in ENTRY
    assert ".exit_code" in ENTRY                                       # reads the verdict
    for code in ("exit 0", "exit 1", "exit 2"):
        assert code in ENTRY
    # the gate POST reuses the same SSRF-safe single curl (no second network primitive)
    assert ENTRY.count("curl -sS --proto '=https' --max-redirs 0") == 1


def test_action_yml_is_composite_and_takes_hub_from_input():
    assert "using: composite" in YML
    for inp in ("image:", "account-id:", "hub-url:", "token:"):
        assert inp in YML
    # hub-url comes from an input, never a hardcoded host — the executable builds the URL
    # from the env var, so the destination is always the operator's own hub.
    assert "OW_HUB_URL: ${{ inputs.hub-url }}" in YML
    assert "${OW_HUB_URL%/}/api/accounts/" in ENTRY


def test_r89_trivy_is_installed_from_a_pinned_verified_tarball_not_a_piped_script():
    """Review R-89: the action piped install.sh from the `main` branch of a third-party
    repo into `sh`, with the hub's bearer token in the environment."""
    assert "install.sh" not in ENTRY and "raw.githubusercontent.com" not in ENTRY
    assert "| sh" not in ENTRY and "| bash" not in ENTRY
    assert "/releases/download/v${OW_TRIVY_VERSION}/" in ENTRY        # an immutable release
    assert "OW_TRIVY_SHA256" in ENTRY and "^[0-9a-f]{64}$" in ENTRY
    assert "^[0-9]+\\.[0-9]+\\.[0-9]+$" in ENTRY                       # exact version only
    assert "--proto-redir '=https'" in ENTRY                            # redirects stay https
    # the checksum is an operator-pinned input with NO default: the action refuses to run
    # an install until it is set, rather than shipping an unverifiable value
    assert "trivy-sha256:" in YML and "OW_TRIVY_SHA256: ${{ inputs.trivy-sha256 }}" in YML
    block = YML.split("trivy-sha256:", 1)[1].split("\n  offline:", 1)[0]
    assert 'default: ""' in block


def _run_entrypoint(tmp_path, *, sha):
    """Run the entrypoint with fake curl/trivy on PATH; return (exit code, markers)."""
    import hashlib
    import shutil
    import subprocess
    import tarfile
    bash = shutil.which("bash")
    if bash is None or os.name == "nt":
        import pytest
        pytest.skip("needs a POSIX bash")
    fake = tmp_path / "bin"
    fake.mkdir()
    marks = tmp_path / "marks"
    marks.mkdir()
    payload = tmp_path / "payload"
    payload.mkdir()
    trivy = payload / "trivy"
    trivy.write_text(
        "#!/bin/sh\n"
        f"touch '{marks}/trivy-ran'\n"
        "while [ $# -gt 0 ]; do [ \"$1\" = --output ] && { shift; printf '{}' > \"$1\"; }; "
        "shift; done\n")
    tgz = tmp_path / "trivy.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        tf.add(trivy, arcname="trivy")
    digest = hashlib.sha256(tgz.read_bytes()).hexdigest()
    curl = fake / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        "out=''; url=''\n"
        "while [ $# -gt 0 ]; do case \"$1\" in -o) shift; out=\"$1\";; https://*) url=\"$1\";; "
        "esac; shift; done\n"
        "case \"$url\" in\n"
        f"  *releases/download*) touch '{marks}/downloaded'; cp '{tgz}' \"$out\";;\n"
        f"  *) touch '{marks}/posted'; printf '{{}}' > \"$out\"; printf 200;;\n"
        "esac\n")
    for f in (curl,):
        f.chmod(0o755)
    env = {"PATH": f"{fake}:/usr/local/bin:/usr/bin:/bin", "HOME": str(tmp_path),
           "OW_IMAGE": "app:1", "OW_ACCOUNT": "123456789012",
           "OW_HUB_URL": "https://hub.example", "OW_TOKEN": "t0k3n",
           "OW_TARGET": "", "OW_WORKSPACE": "", "OW_OFFLINE": "false",
           "OW_TRIVY_VERSION": "0.58.1",
           "OW_TRIVY_SHA256": {"right": digest, "wrong": "0" * 64, "none": ""}[sha]}
    # A Windows checkout (core.autocrlf) holds the script with CRLF; git hands the runner LF.
    script = tmp_path / "entrypoint.sh"
    script.write_bytes(ENTRY.replace("\r\n", "\n").encode("utf-8"))
    rc = subprocess.run([bash, str(script)], env=env,
                        capture_output=True, text=True, timeout=60).returncode
    return rc, {p.name for p in marks.iterdir()}


def test_r89_no_checksum_refuses_before_any_download(tmp_path):
    rc, marks = _run_entrypoint(tmp_path, sha="none")
    assert rc == 1 and marks == set()


def test_r89_checksum_mismatch_fails_closed_and_runs_nothing(tmp_path):
    rc, marks = _run_entrypoint(tmp_path, sha="wrong")
    assert rc == 1 and marks == {"downloaded"}          # fetched, never run, never posted


def test_r89_verified_tarball_installs_and_the_scan_proceeds(tmp_path):
    rc, marks = _run_entrypoint(tmp_path, sha="right")
    assert rc == 0 and marks == {"downloaded", "trivy-ran", "posted"}


def test_hub_accepts_the_trivy_cyclonedx_the_action_posts():
    # a Trivy CycloneDX SBOM (no vulnerabilities[]) → the hub's INVENTORY lane (snapshot +
    # own-CVE derivation), which is exactly what the Action emits with --format cyclonedx.
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "metadata": {"component": {"purl": "pkg:oci/app"}, "tools": {"components": [{"name": "trivy"}]}},
           "components": [{"bom-ref": "c1", "name": "log4j-core", "version": "2.14.1",
                           "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                           "licenses": [{"license": {"id": "Apache-2.0"}}]}]}
    parsed = aws_ingest.parse_document(doc)
    assert parsed.lane == "inventory" and len(parsed.components) == 1
    assert parsed.components[0].license_raw == "Apache-2.0"
