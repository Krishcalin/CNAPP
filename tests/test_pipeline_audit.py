"""AccuKnox parity P1.7 — the CI/CD pipeline auditor (engine/cnapp_pipeline_audit.py).

Each rule is pinned with the case that must fire AND the nearest case that must not, so
a rule cannot pass by flagging everything. The honesty rules are pinned too: a file that
cannot be parsed is a gap and the audit exits 2, never 0. And the auditor's first job —
running over MonitorCloud's own pipelines — is a ratchet: they stay clean.
"""
from __future__ import annotations

import ast
import json
import os
import sys
import textwrap

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_pipeline_audit as P  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def gha(src):
    return P.audit_github_workflow(textwrap.dedent(src), ".github/workflows/x.yml")


def ids(findings):
    return sorted(f.rule_id for f in findings)


def only(findings, rid):
    return [f for f in findings if f.rule_id == rid]


# Indented like the templates it prefixes, so textwrap.dedent strips both together.
PERMS = "    permissions:\n      contents: read\n"


# ── GHA-01 pwn request ───────────────────────────────────────────────────────

def test_pull_request_target_checking_out_the_head_is_critical():
    f = gha(PERMS + """
    on: pull_request_target
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              ref: ${{ github.event.pull_request.head.sha }}
          - run: npm ci && npm test
    """)
    hit = only(f, "GHA-01")
    assert len(hit) == 1 and hit[0].severity == "CRITICAL" and hit[0].line == 9


@pytest.mark.parametrize("trigger,ref", [
    ("pull_request", "${{ github.event.pull_request.head.sha }}"),   # no secrets, read token
    ("pull_request_target", "${{ github.sha }}"),                      # the BASE commit
])
def test_the_nearest_safe_cases_do_not_fire(trigger, ref):
    f = gha(PERMS + f"""
    on: {trigger}
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            with:
              ref: {ref}
    """)
    assert only(f, "GHA-01") == []


def test_on_is_read_as_the_trigger_key_not_yaml_boolean_true():
    """PyYAML's safe_load turns the key `on` into True; the auditor reads nodes."""
    assert P._triggers(P._compose("on:\n  pull_request_target: {}\njobs: {}\n")) == [
        "pull_request_target"]


# ── GHA-02 script injection ──────────────────────────────────────────────────

@pytest.mark.parametrize("expr", [
    "github.event.issue.title", "github.event.pull_request.body", "github.head_ref",
    "github.event.comment.body", "github.event.head_commit.message",
    "github.event.pull_request.head.ref", "github.event.commits[0].author.email",
    "github.event.workflow_run.head_branch", "toJSON(github.event.issue)",
])
def test_untrusted_context_in_run_is_injection(expr):
    f = gha(PERMS + f"""
    on: issues
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - run: echo "${{{{ {expr} }}}}"
    """)
    hit = only(f, "GHA-02")
    assert len(hit) == 1 and hit[0].severity == "HIGH" and hit[0].line == 9


def test_the_env_indirection_and_safe_contexts_are_not_injection():
    f = gha(PERMS + """
    on: issues
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - env:
              TITLE: ${{ github.event.issue.title }}
            run: echo "$TITLE"
          - run: echo "${{ github.event.issue.number }} ${{ github.sha }} ${{ github.repository }}"
    """)
    assert only(f, "GHA-02") == []


def test_github_script_body_and_composite_actions_are_checked():
    f = gha(PERMS + """
    on: issue_comment
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
            with:
              script: console.log("${{ github.event.comment.body }}")
    """)
    assert ids(f).count("GHA-02") == 1
    act = P.audit_github_action(textwrap.dedent("""
    name: x
    runs:
      using: composite
      steps:
        - shell: bash
          run: echo "${{ github.event.pull_request.title }}"
    """), ".github/actions/x/action.yml")
    assert ids(act) == ["GHA-02"]


# ── GHA-03 pinning ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("uses,sev", [
    ("some-org/deploy-action@v2", "MEDIUM"),
    ("some-org/deploy-action@main", "MEDIUM"),
    ("some-org/deploy-action", "MEDIUM"),
    ("actions/cache@v4", "LOW"),
    ("docker://alpine:3.20", "MEDIUM"),
    ("some-org/deploy-action@11d5960a326750d5838078e36cf38b85af677262", None),
    ("docker://alpine@sha256:" + "a" * 64, None),
    ("./.github/actions/local", None),
])
def test_actions_must_be_pinned_to_a_sha(uses, sev):
    f = gha(PERMS + f"""
    on: push
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - uses: {uses}
    """)
    hit = only(f, "GHA-03")
    assert [h.severity for h in hit] == ([sev] if sev else [])


def test_a_reusable_workflow_call_must_be_pinned_too():
    f = gha(PERMS + """
    on: push
    jobs:
      call:
        uses: some-org/workflows/.github/workflows/deploy.yml@main
    """)
    assert [h.severity for h in only(f, "GHA-03")] == ["MEDIUM"]


# ── GHA-04 / GHA-05 token permissions ────────────────────────────────────────

def test_write_all_and_writes_under_untrusted_triggers():
    f = gha("""
    on: push
    permissions: write-all
    jobs:
      j: {runs-on: ubuntu-latest, steps: [{run: make}]}
    """)
    assert [h.severity for h in only(f, "GHA-04")] == ["HIGH"]
    f = gha("""
    on: pull_request_target
    permissions:
      contents: read
    jobs:
      j:
        runs-on: ubuntu-latest
        permissions:
          pull-requests: write
          contents: write
        steps: [{run: make}]
    """)
    hit = only(f, "GHA-04")
    assert len(hit) == 1 and "contents, pull-requests" in hit[0].message
    f = gha("""
    on: push
    permissions:
      contents: write
    jobs:
      j: {runs-on: ubuntu-latest, steps: [{run: make}]}
    """)
    assert only(f, "GHA-04") == [], "a push-only workflow may write"


def test_missing_permissions_is_not_established_but_a_job_block_counts():
    none = gha("""
    on: push
    jobs:
      j: {runs-on: ubuntu-latest, steps: [{run: make}]}
    """)
    hit = only(none, "GHA-05")
    assert len(hit) == 1 and "not established" in hit[0].message
    job = gha("""
    on: push
    jobs:
      j:
        runs-on: ubuntu-latest
        permissions: {contents: read}
        steps: [{run: make}]
    """)
    assert only(job, "GHA-05") == []


# ── GHA-06 .. GHA-10 ─────────────────────────────────────────────────────────

def test_self_hosted_runners_on_pull_requests():
    f = gha(PERMS + """
    on: [push, pull_request]
    jobs:
      j:
        runs-on: [self-hosted, linux]
        steps: [{run: make}]
    """)
    assert [h.severity for h in only(f, "GHA-06")] == ["HIGH"]
    f = gha(PERMS + """
    on: push
    jobs:
      j: {runs-on: self-hosted, steps: [{run: make}]}
    """)
    assert only(f, "GHA-06") == []


def test_workflow_run_artifact_poisoning():
    src = PERMS + """
    on:
      workflow_run:
        workflows: [ci]
        types: [completed]
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/download-artifact@fa0a91b85d4f404e444e00e005971372dc801d16
            with:
              {extra}
    """
    assert ids(gha(src.format(extra="run-id: ${{ github.event.workflow_run.id }}"))).count("GHA-07") == 1
    assert only(gha(src.format(extra="name: dist")), "GHA-07") == []


def test_unsecure_commands_at_any_level():
    f = gha(PERMS + """
    on: push
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: true
    jobs:
      j:
        runs-on: ubuntu-latest
        env: {ACTIONS_ALLOW_UNSECURE_COMMANDS: "false"}
        steps:
          - run: make
            env: {ACTIONS_ALLOW_UNSECURE_COMMANDS: "yes"}
    """)
    assert len(only(f, "GHA-08")) == 2


@pytest.mark.parametrize("script,fires", [
    ("curl -fsSL https://get.example.sh | sh", True),
    ("curl -s https://x.example/i.sh | sudo -E bash", True),
    ("bash <(curl -s https://x.example/i.sh)", True),
    ("wget -qO- https://x.example/i.sh | bash -s -- --yes", True),
    ("curl -fsSLo tool.tgz https://x.example/t.tgz && sha256sum -c sums", False),
])
def test_pipe_to_shell(script, fires):
    f = gha(PERMS + f"""
    on: push
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - run: {json.dumps(script)}
    """)
    assert bool(only(f, "GHA-09")) is fires


def test_checkout_credentials_uploaded_with_the_workspace():
    src = PERMS + """
    on: push
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
            {extra}
          - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
            with: {{path: .}}
    """
    assert ids(gha(src.format(extra=""))).count("GHA-10") == 1
    assert only(gha(src.format(extra="with: {persist-credentials: false}")), "GHA-10") == []


# ── GitLab CI ────────────────────────────────────────────────────────────────

def gl(src):
    return P.audit_gitlab_ci(textwrap.dedent(src), ".gitlab-ci.yml")


def test_gitlab_includes_must_be_pinned():
    f = gl("""
    include:
      - remote: https://example.com/ci/template.yml
      - remote: https://example.com/ci/other.yml
        integrity: sha256-abc
      - project: group/templates
        ref: main
        file: /ci.yml
      - project: group/templates
        ref: 11d5960a326750d5838078e36cf38b85af677262
        file: /ci.yml
      - project: group/templates
        file: /ci.yml
    build: {script: [make]}
    """)
    msgs = [h.message for h in only(f, "GL-01")]
    assert len(msgs) == 3
    assert any("no integrity" in m for m in msgs) and any("`main`" in m for m in msgs)
    assert any("default branch" in m for m in msgs)


def test_gitlab_images_debug_trace_and_pipe_to_shell():
    f = gl("""
    image: python:latest
    variables:
      CI_DEBUG_TRACE: "true"
    build:
      image: node:20
      script:
        - curl -sL https://x.example/install.sh | bash
    test:
      image: alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000
      variables:
        CI_DEBUG_TRACE:
          value: "true"
      script: [make test]
    .template:
      script: ["wget -qO- https://x.example/i.sh | sh"]
    """)
    gl02 = sorted(h.severity for h in only(f, "GL-02"))
    assert gl02 == ["LOW", "MEDIUM"], "latest is worse than a tag; a digest is clean"
    assert len(only(f, "GL-04")) == 2
    assert len(only(f, "GL-03")) == 2, "hidden templates are scanned too"


# ── Jenkins ──────────────────────────────────────────────────────────────────

def jk(src):
    return P.audit_jenkinsfile(textwrap.dedent(src), "Jenkinsfile")


def test_jenkins_credential_and_param_interpolation():
    f = jk('''
    @Library('shared-pipeline') _
    @Library('pinned@v1.4.0') _
    pipeline {
      agent any
      stages {
        stage('deploy') {
          steps {
            withCredentials([string(credentialsId: 'tok', variable: 'TOKEN')]) {
              sh "curl -H 'Authorization: ${TOKEN}' https://api.example"
              sh 'curl -H "Authorization: $TOKEN" https://api.example'
              sh "echo \\$TOKEN"
            }
            sh script: "deploy --branch ${params.BRANCH}"
            sh "echo build ${env.BUILD_NUMBER}"
            sh """curl -s https://x.example/i.sh | bash"""
          }
        }
      }
    }
    ''')
    jk01 = only(f, "JK-01")
    assert len(jk01) == 2
    assert {("credential" in h.message) for h in jk01} == {True, False}
    assert len(only(f, "JK-02")) == 1 and "shared-pipeline" in only(f, "JK-02")[0].message
    assert len(only(f, "JK-03")) == 1


# ── honesty: gaps, exit codes, discovery ─────────────────────────────────────

def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    return str(tmp_path)


def test_an_unparseable_file_is_a_gap_and_never_a_pass(tmp_path):
    root = _tree(tmp_path, {".github/workflows/bad.yml": "on: push\njobs: [unclosed\n"})
    res = P.audit_tree(root)
    assert res.files_scanned == [] and len(res.gaps) == 1
    assert P.exit_code(res, "HIGH") == 2
    sarif = P.to_sarif(res)
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert "NOT EVALUATED" in sarif["runs"][0]["invocations"][0][
        "toolExecutionNotifications"][0]["message"]["text"]


def test_without_pyyaml_the_yaml_formats_are_gaps(tmp_path, monkeypatch):
    root = _tree(tmp_path, {".github/workflows/ok.yml": "on: push\njobs: {}\n",
                            "Jenkinsfile": "pipeline { }\n"})

    def no_yaml(_text):
        raise P.YamlUnavailable("PyYAML is not installed")
    monkeypatch.setattr(P, "_compose", no_yaml)
    res = P.audit_tree(root)
    assert res.files_scanned == ["Jenkinsfile"]
    assert [g.reason for g in res.gaps] == ["PyYAML is not installed"]
    assert P.exit_code(res) == 2


def test_exit_codes_follow_the_threshold(tmp_path):
    root = _tree(tmp_path, {".github/workflows/w.yml": """
    on: push
    jobs:
      j: {runs-on: ubuntu-latest, steps: [{uses: some-org/x@v1}]}
    """})
    res = P.audit_tree(root)
    assert P.exit_code(res, "HIGH") == 0 and P.exit_code(res, "MEDIUM") == 1


def test_discovery_finds_the_formats_and_skips_vendored_trees(tmp_path):
    root = _tree(tmp_path, {
        ".github/workflows/a.yaml": "on: push\njobs: {}\n",
        ".github/actions/x/action.yml": "runs: {using: composite, steps: []}\n",
        ".gitlab-ci.yml": "build: {script: [make]}\n",
        ".gitlab/ci/deploy.gitlab-ci.yml": "deploy: {script: [make]}\n",
        "Jenkinsfile": "pipeline {}\n", "ci/release.jenkinsfile": "pipeline {}\n",
        "node_modules/pkg/.github/workflows/b.yml": "on: push\njobs: {}\n",
        "config/app.yml": "a: 1\n",
    })
    files, gaps = P.discover(root)
    assert sorted(f for _k, f in files) == [
        ".github/actions/x/action.yml", ".github/workflows/a.yaml",
        ".gitlab-ci.yml", ".gitlab/ci/deploy.gitlab-ci.yml", "Jenkinsfile",
        "ci/release.jenkinsfile"] and gaps == []


# ── into the hub: SARIF lands in the SAST lane ──────────────────────────────

def test_the_sarif_is_routed_to_the_hubs_sast_lane(tmp_path):
    from engine import aws_ingest
    root = _tree(tmp_path, {".github/workflows/w.yml": """
    on: issues
    jobs:
      j:
        runs-on: ubuntu-latest
        steps:
          - run: echo "${{ github.event.issue.title }}"
    """})
    sarif = P.to_sarif(P.audit_tree(root))
    parsed = aws_ingest.parse_sarif(sarif, doc_id="d1")
    assert parsed.lane == "sast"
    by_rule = {s.rule_id: s for s in parsed.sast}
    assert by_rule["GHA-02"].cwe == "CWE-78" and by_rule["GHA-02"].start_line == 7
    assert by_rule["GHA-02"].severity == "HIGH"


# ── the auditor's own rules ──────────────────────────────────────────────────

def test_the_module_stands_alone():
    """The GitHub Action runs this one FILE from a checkout; an engine import would break
    it there and nowhere else."""
    tree = ast.parse(open(os.path.join(ROOT, "engine", "cnapp_pipeline_audit.py"),
                          encoding="utf-8").read())
    mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {
        a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert not any(m and m.split(".")[0] in ("engine", "hub", "store", "providers")
                   for m in mods)


def test_every_rule_is_complete():
    for rid, r in P.RULES.items():
        assert r["severity"] in P.SEVERITIES and r["cwe"].startswith("CWE-")
        assert r["name"] and r["help"] and r["fix"], rid


def test_overwatchs_own_pipelines_are_clean():
    """The auditor's first run, over this repository, found unpinned actions and two
    workflows with no permissions block. They were fixed; this keeps them fixed."""
    res = P.audit_tree(ROOT)
    assert res.gaps == []
    assert [f"{f.rule_id} {f.file}:{f.line}" for f in res.findings] == []
    assert ".github/workflows/suite.yml" in res.files_scanned


def test_the_action_passes_inputs_through_env_only():
    text = open(os.path.join(ROOT, ".github", "actions", "overwatch-pipeline-audit",
                             "action.yml"), encoding="utf-8").read()
    run_lines = [ln for ln in text.splitlines() if ln.strip().startswith("run:")]
    assert run_lines == ['      run: bash "${{ github.action_path }}/entrypoint.sh"']
