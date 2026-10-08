"""The CI/CD SAST-scan Action's contract: shell-only (no committed Python under .github/),
SSRF-safe single POST, fail-closed on an empty token, and a SARIF body the hub routes to the
SAST lane. Mirrors tests/test_action_contract.py (the image-scan action) for the sibling SAST
action added with the Code/ASPM pillar."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ingest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTION = os.path.join(ROOT, ".github", "actions", "overwatch-sast-scan")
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
    assert "/api/accounts/${OW_ACCOUNT}/ingest" in ENTRY               # the ingest endpoint
    assert "set -euo pipefail" in ENTRY


def test_entrypoint_never_fails_the_build_on_findings():
    # the gate is the hub's (reachability-ranked), not a raw local finding count — so the
    # semgrep invocation must not carry --error, and a non-zero scanner exit is tolerated
    # before the POST. Check the actual command line, not the surrounding prose.
    cmd = next(ln for ln in ENTRY.splitlines() if ln.strip().startswith("semgrep scan"))
    assert "--error" not in cmd
    assert cmd.rstrip().endswith("|| true")


def test_action_yml_is_composite_and_takes_hub_from_input():
    assert "using: composite" in YML
    for inp in ("account-id:", "hub-url:", "token:", "target-resource:"):
        assert inp in YML
    assert "OW_HUB_URL: ${{ inputs.hub-url }}" in YML
    assert "${OW_HUB_URL%/}/api/accounts/" in ENTRY


def test_hub_routes_the_semgrep_sarif_the_action_posts_to_the_sast_lane():
    # a Semgrep SARIF (ruleId, no CVE) → the hub's SAST lane, which is exactly what the Action
    # emits with --sarif. The binding to a deployed resource happens hub-side from target_resource.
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
