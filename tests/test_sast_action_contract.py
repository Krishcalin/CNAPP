"""The overwatch-sast-scan Action's contract: shell-only (no committed Python under .github/),
SSRF-safe single POST, fail-closed on an empty token, and a SARIF body the hub routes to the
SAST lane. Mirrors tests/test_action_contract.py (the image-scan action).

P1.2 changed what the action is. It defaulted to running Semgrep with the registry ruleset
`p/security-audit`, whose rules are under the Semgrep Rules License: MonitorCloud must neither
ship them nor default to them (docs/SCAN_RUNNER_LICENSES.md). It now runs no scanner at all
and posts a SARIF file that already exists; scanning is .github/actions/overwatch-scan's job,
which runs the overwatch-scan runner (Opengrep with MonitorCloud-authored rules). It also
passed the bearer token on curl's command line; it now hands curl a 0600 header file."""
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ingest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTION = os.path.join(ROOT, ".github", "actions", "overwatch-sast-scan")
ENTRY = open(os.path.join(ACTION, "entrypoint.sh"), encoding="utf-8").read()
YML = open(os.path.join(ACTION, "action.yml"), encoding="utf-8").read()
TOKEN = "ow-ingest-sast-token-9c2f4a"


def _code(text):
    return "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))


def test_action_dir_has_no_python():
    # zero-telemetry: the tripwire scans **/*.py and does NOT exclude .github/ — the Action
    # is shell-only so it carries no importable network primitive.
    pys = [f for _d, _s, fs in os.walk(ACTION) for f in fs if f.endswith(".py")]
    assert pys == []


def test_entrypoint_is_ssrf_safe_and_fail_closed():
    assert "--proto '=https'" in ENTRY and "--max-redirs 0" in ENTRY   # https-only, no redirect
    assert '[ -n "${OW_TOKEN:-}" ] || fail' in ENTRY                   # fail closed on empty token
    assert 'case "$OW_HUB_URL" in' in ENTRY and "https://*)" in ENTRY  # hub must be https
    assert "/api/accounts/${OW_ACCOUNT}/ingest" in ENTRY               # the ingest endpoint
    assert "set -Eeuo pipefail" in ENTRY and "exit 2' ERR" in ENTRY   # D5: never exit 1 by accident


def test_the_action_runs_no_scanner_and_names_no_registry_ruleset():
    """No Semgrep, no install, no registry config, in the script or as an input default."""
    code = _code(ENTRY)
    for banned in ("semgrep scan", "semgrep --", "pip install", "--config", "|| true"):
        assert banned not in code, banned
    assert not [ln for ln in code.splitlines() if ln.strip().startswith(("semgrep", "python"))]
    assert "p/security-audit" not in YML and "default: \"p/" not in YML
    block = YML.split("semgrep-config:", 1)[1].split("\n  semgrep-version:")[0]
    assert "deprecationMessage" in block and 'default: ""' in block


def test_action_yml_is_composite_and_takes_hub_from_input():
    assert "using: composite" in YML
    for inp in ("account-id:", "hub-url:", "token:", "target-resource:", "sarif-file:"):
        assert inp in YML
    assert "OW_HUB_URL: ${{ inputs.hub-url }}" in YML
    assert "${OW_HUB_URL%/}/api/accounts/" in ENTRY


def _run(tmp_path, *, sarif=True, scanner="", http="200", token=TOKEN, broken=()):
    bash = shutil.which("bash")
    if bash is None or os.name == "nt":
        pytest.skip("needs a POSIX bash")
    fake = tmp_path / "bin"
    fake.mkdir()
    for tool in broken:                                # a tool that fails unexpectedly
        (fake / tool).write_text("#!/bin/sh\nexit 1\n")
        (fake / tool).chmod(0o755)
    diag = tmp_path / "diag"
    diag.mkdir()
    curl = fake / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$*\" >> '{diag}/argv'\n"
        "out=''; hdr=''\n"
        "while [ $# -gt 0 ]; do case \"$1\" in -o) shift; out=\"$1\";; "
        "-H) shift; case \"$1\" in @*) hdr=\"${1#@}\";; esac;; esac; shift; done\n"
        f"[ -n \"$hdr\" ] && cp \"$hdr\" '{diag}/header' && stat -c %a \"$hdr\" > '{diag}/mode'\n"
        f"printf '{{}}' > \"$out\"; printf {http}\n")
    curl.chmod(0o755)
    sarif_file = tmp_path / "codeql.sarif"
    sarif_file.write_text('{"version":"2.1.0","runs":[]}')
    env = {"PATH": f"{fake}:/usr/local/bin:/usr/bin:/bin", "HOME": str(tmp_path),
           "OW_ACCOUNT": "123456789012", "OW_HUB_URL": "https://hub.example",
           "OW_TOKEN": token, "OW_TARGET": "", "OW_WORKSPACE": "", "OW_SCANNER": scanner,
           "OW_SARIF_FILE": str(sarif_file) if sarif else ""}
    script = tmp_path / "entrypoint.sh"
    script.write_bytes(ENTRY.replace("\r\n", "\n").encode("utf-8"))
    cp = subprocess.run([bash, str(script)], env=env, capture_output=True, text=True,
                        timeout=60)
    return cp.returncode, cp.stdout + cp.stderr, {p.name: p.read_text() for p in diag.iterdir()}


@pytest.mark.parametrize("scanner,pointer", [
    ("", "overwatch-scan"), ("semgrep", "Semgrep Rules License"), ("codeql", "overwatch-scan"),
])
def test_scanner_mode_is_refused_with_a_pointer_and_exit_2(tmp_path, scanner, pointer):
    """Without a SARIF to post there is nothing this action can do any more: it fails
    (exit 2, incomplete) and names what to use instead, rather than passing silently."""
    rc, out, diag = _run(tmp_path, sarif=False, scanner=scanner)
    assert rc == 2 and pointer in out
    assert "argv" not in diag                         # nothing was posted


def test_a_sarif_file_is_posted_with_the_token_in_a_header_file_never_in_argv(tmp_path):
    rc, _, diag = _run(tmp_path, scanner="codeql")
    assert rc == 0
    assert TOKEN not in diag["argv"] and "Authorization" not in diag["argv"]
    assert diag["header"] == f"Authorization: Bearer {TOKEN}\n"
    assert diag["mode"].strip() == "600"
    assert '-H "Authorization' not in ENTRY


def test_an_unexpected_failure_is_exit_2_never_the_failing_commands_status(tmp_path):
    """Under `set -e` a failing mktemp ended the step with ITS status, 1, which reads as a
    finding. The ERR trap makes every unplanned stop an incomplete run."""
    rc, out, diag = _run(tmp_path, broken=("mktemp",))
    assert rc == 2 and "stopped unexpectedly" in out and "argv" not in diag


@pytest.mark.parametrize("http", ["401", "302", "500", "000"])
def test_a_delivery_the_hub_did_not_accept_is_exit_2(tmp_path, http):
    rc, _, _ = _run(tmp_path, http=http)
    assert rc == 2


@pytest.mark.parametrize("token", ["short", "has space-in-it", "line\nX-Evil: 1"])
def test_a_token_that_could_split_a_header_is_refused_before_posting(tmp_path, token):
    rc, _, diag = _run(tmp_path, token=token)
    assert rc == 2 and "argv" not in diag


def test_the_pipeline_audit_action_still_posts_through_this_entrypoint():
    pa = open(os.path.join(ROOT, ".github", "actions", "overwatch-pipeline-audit",
                           "entrypoint.sh"), encoding="utf-8").read()
    assert "overwatch-sast-scan/entrypoint.sh" in pa and "OW_SARIF_FILE=" in pa


def test_hub_routes_the_semgrep_sarif_the_action_posts_to_the_sast_lane():
    # a Semgrep SARIF (ruleId, no CVE) → the hub's SAST lane: what a team that runs Semgrep
    # under its own licence posts with sarif-file. The binding to a deployed resource happens
    # hub-side from target_resource.
    doc = {"version": "2.1.0", "$schema": "sarif-2.1.0", "runs": [{
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [{
            "id": "python.lang.security.audit.dangerous-exec",
            "properties": {"cwe": ["CWE-95: eval injection"]}}]}},
        "results": [{"ruleId": "python.lang.security.audit.dangerous-exec", "level": "warning",
                     "message": {"text": "exec() on user input"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "svc/run.py"}, "region": {"startLine": 7}}}]}],
    }]}
    parsed = aws_ingest.parse_document(doc)
    assert parsed.lane == "sast" and len(parsed.sast) == 1
    assert parsed.sast[0].cwe == "CWE-95"
