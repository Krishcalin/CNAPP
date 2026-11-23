"""The CI wrappers around the overwatch-scan runner (AccuKnox parity P1.2), held to one
contract by reading every template and running what it runs.

Each wrapper is a thin way for one CI platform to start the runner image
(deploy/scan-runner, engine/cnapp_scan_runner.py). The plan asks for "a conformance test
[that] runs each template's command line against a fake hub". For every wrapper under
deploy/ci/ and the GitHub action .github/actions/overwatch-scan, this file:

  * PARSES the template (YAML with PyYAML; Groovy by careful text extraction), renders its
    placeholders the way its platform would (GitLab ``$[[ inputs ]]``, Azure DevOps
    ``${{ parameters }}`` and ``$(macros)``, CircleCI ``<< parameters >>``, Cloud Build
    ``${_SUBSTITUTIONS}``, Harness ``<+input>``, Jenkins' ``withEnv`` list), feeding the
    token through a model of the platform's own secret store;
  * RUNS what the template runs, under a real POSIX shell, with fake ``docker``,
    ``overwatch-scan`` and ``aws`` executables that record their argv, environment and
    stdin (a platform whose template has no shell, Cloud Build and the Bitbucket Pipe, is
    read as the argv and environment it hands the image);
  * PARSES the runner command line that comes out with the runner's own argument parser
    (``cnapp_scan_runner.build_parser``), translating container paths back through the
    recorded mounts, and requires every wrapper to produce the same flags and the same
    settings;
  * RUNS that invocation with ``cnapp_scan_runner.main``: engines faked as in
    test_scan_runner.py, the hub a loopback HTTPS server with a test CA, and every document
    must arrive with the token from the platform's secret store in its Authorization
    header and nowhere else;
  * and asserts the contract's invariants statically as well: the token never in argv or
    in a template input, the image pinned by digest, no exit-code masking, no host but the
    operator's own, the offline options offered, every embedded copy of the shared
    docker-run script byte-identical to deploy/ci/common/overwatch-docker-run.sh.

A wrapper added under deploy/ci/ (or a runner action under .github/actions/) without an
entry in WRAPPERS fails test_every_wrapper_is_registered.

What this cannot prove is that GitLab, Jenkins, Azure DevOps, Bitbucket, CircleCI, AWS
CodeBuild, Cloud Build or Harness interpret their template the way the renderers here model
them. No real CI platform runs in this suite; deploy/ci/README.md says what has run where.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_pipeline_audit as PA  # noqa: E402
from engine import cnapp_scan_runner as R  # noqa: E402
from test_scan_runner import (ACCOUNT, RULES, SALT, TOKEN, FakeEngines, Hub,  # noqa: E402
                              _pki, _tree)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CI = os.path.join(ROOT, "deploy", "ci")
CANONICAL = os.path.join(CI, "common", "overwatch-docker-run.sh")
GH_ACTIONS = os.path.join(ROOT, ".github", "actions")
GH_ACTION = os.path.join(GH_ACTIONS, "overwatch-scan")

PINNED = "registry.example.internal/overwatch-scan@sha256:" + "ab" * 32
TARGET_RESOURCE = "arn:aws:lambda:eu-west-1:123456789012:function:orders"
MIRROR = "mirror.example.internal/trivy-db:2"
HUB_PLACEHOLDER = "https://overwatch.example.internal"

# ── the registry: every wrapper and every file it ships ──────────────────────────
#: platform -> (kind, files relative to the repository root). kind: "docker-run" runs the
#: shared script on a host with a Docker daemon; "in-image" runs inside the runner image.
WRAPPERS = {
    "common": ("shared", ["deploy/ci/common/overwatch-docker-run.sh"]),
    "github": ("docker-run", [".github/actions/overwatch-scan/action.yml",
                              ".github/actions/overwatch-scan/README.md"]),
    "gitlab": ("in-image", ["deploy/ci/gitlab/templates/overwatch-scan.yml",
                            "deploy/ci/gitlab/README.md"]),
    "jenkins": ("docker-run", ["deploy/ci/jenkins/vars/overwatchScan.groovy",
                               "deploy/ci/jenkins/vars/overwatchScan.txt",
                               "deploy/ci/jenkins/resources/io/overwatch/ci/overwatch-docker-run.sh",
                               "deploy/ci/jenkins/README.md"]),
    "azure-devops": ("docker-run", ["deploy/ci/azure-devops/overwatch-scan.yml",
                                    "deploy/ci/azure-devops/README.md"]),
    "bitbucket": ("in-image", ["deploy/ci/bitbucket/pipe.yml",
                               "deploy/ci/bitbucket/bitbucket-pipelines.yml",
                               "deploy/ci/bitbucket/README.md"]),
    "circleci": ("docker-run", ["deploy/ci/circleci/orb.yml", "deploy/ci/circleci/README.md"]),
    "aws-codebuild": ("docker-run", ["deploy/ci/aws-codebuild/buildspec.yml",
                                     "deploy/ci/aws-codebuild/README.md"]),
    "google-cloud-build": ("in-image", ["deploy/ci/google-cloud-build/cloudbuild.yaml",
                                        "deploy/ci/google-cloud-build/README.md"]),
    "harness": ("in-image", ["deploy/ci/harness/overwatch-scan-step.yaml",
                             "deploy/ci/harness/README.md"]),
}
TOP_LEVEL = ["deploy/ci/README.md"]
#: The actions under .github/actions that are NOT runner wrappers (each has its own
#: contract test). A new action directory must be in one list or the other.
OTHER_ACTIONS = {"overwatch-iac-gate", "overwatch-image-scan", "overwatch-pipeline-audit",
                 "overwatch-sast-scan"}
PLATFORMS = [p for p in WRAPPERS if p != "common"]
DOCKER_RUN = [p for p in PLATFORMS if WRAPPERS[p][0] == "docker-run"]

#: The runner flags every wrapper that passes a command line passes, in this order. The
#: Bitbucket Pipe cannot pass one (Bitbucket runs the image's entrypoint bare) and sets the
#: same five through their OW_* variables instead.
CANONICAL_FLAGS = ["--target", "--hub-url", "--account-id", "--fail-on", "--offline"]
CANONICAL_FLAG_ENV = ["OW_TARGET", "OW_HUB_URL", "OW_ACCOUNT", "OW_FAIL_ON", "OW_OFFLINE"]
#: Names wrappers use between themselves and the runner, never read by the runner itself.
WRAPPER_ONLY_ENV = {"OW_SRC", "OW_DOCKER_RUN", "OW_TOKEN_VARIABLE", "OW_SALT_VARIABLE"}
#: The wrappers that offer the dedup salt from their secret store. CodeBuild, Cloud Build
#: and Harness fetch a secret that must then exist, so their READMEs show how to add it.
SALT_SUPPORTED = {"github", "gitlab", "jenkins", "azure-devops", "bitbucket", "circleci"}


def _read(rel):
    with io.open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def _yaml():
    return pytest.importorskip("yaml")


def _runner_env_names():
    """Every OW_* variable the runner itself reads, from its source."""
    src = _read("engine/cnapp_scan_runner.py")
    return set(re.findall(r'env\("(OW_[A-Z_]+)"\)', src)) | \
        set(re.findall(r'environ\.get\("(OW_[A-Z_]+)"\)', src))


# ═══════════════════════════════════════════════════════════════════════════════
#  Registration
# ═══════════════════════════════════════════════════════════════════════════════
def test_every_wrapper_is_registered():
    """A wrapper added later without an entry here fails: every file under deploy/ci/ is
    named, every directory is a registered platform, and every action under
    .github/actions/ is either a registered runner wrapper or a known other action."""
    registered = {f for _, files in WRAPPERS.values() for f in files} | set(TOP_LEVEL)
    found = set()
    for dirpath, _dirs, files in os.walk(CI):
        for f in files:
            found.add(os.path.relpath(os.path.join(dirpath, f), ROOT).replace(os.sep, "/"))
    found |= {os.path.relpath(os.path.join(GH_ACTION, f), ROOT).replace(os.sep, "/")
              for f in os.listdir(GH_ACTION)}
    assert found == registered, (
        f"unregistered: {sorted(found - registered)}; missing: {sorted(registered - found)}")
    dirs = {d for d in os.listdir(CI) if os.path.isdir(os.path.join(CI, d))}
    assert dirs == set(WRAPPERS) - {"github"}
    actions = set(os.listdir(GH_ACTIONS))
    assert actions == OTHER_ACTIONS | {"overwatch-scan"}, (
        f"a new action under .github/actions must be registered: {actions - OTHER_ACTIONS}")


def test_every_platform_has_a_readme_that_says_how_to_wire_the_secret_and_the_digest():
    for p in PLATFORMS:
        readme = next(f for f in WRAPPERS[p][1] if f.endswith("README.md"))
        text = _read(readme)
        assert "sha256" in text and ("secret" in text.lower()), readme
        assert "exit" in text.lower() and "2" in text, readme


# ═══════════════════════════════════════════════════════════════════════════════
#  The shared docker-run script
# ═══════════════════════════════════════════════════════════════════════════════
def _canonical():
    with open(CANONICAL, encoding="utf-8", newline="") as fh:
        return fh.read()


def _dedent_block(text, start_marker, end_marker):
    lines = text.splitlines()
    i = next(n for n, ln in enumerate(lines) if ln.strip() == start_marker)
    j = next(n for n in range(i + 1, len(lines)) if lines[n].strip() == end_marker)
    block = lines[i + 1:j]
    ind = min(len(ln) - len(ln.lstrip()) for ln in block if ln.strip())
    return "\n".join(ln[ind:] for ln in block) + "\n"


def _embedded_copies():
    yaml = _yaml()
    out = {"jenkins": _read("deploy/ci/jenkins/resources/io/overwatch/ci/overwatch-docker-run.sh")}
    ado = yaml.safe_load(_read("deploy/ci/azure-devops/overwatch-scan.yml"))
    out["azure-devops"] = ado["steps"][0]["bash"]
    cb = yaml.safe_load(_read("deploy/ci/aws-codebuild/buildspec.yml"))
    out["aws-codebuild"] = _dedent_block(cb["phases"]["build"]["commands"][0], "(", ")")
    orb = yaml.safe_load(_read("deploy/ci/circleci/orb.yml"))
    out["circleci"] = _dedent_block(orb["commands"]["scan"]["steps"][0]["run"]["command"],
                                    "(", ")")
    return out


def test_every_embedded_copy_is_the_canonical_script_byte_for_byte():
    """Five platforms run the same docker-run logic; four carry it inside their template
    (Jenkins as a library resource). A fix to one copy that misses the others is the drift
    this stops."""
    canon = _canonical().replace("\r\n", "\n")
    for platform, text in _embedded_copies().items():
        assert text.replace("\r\n", "\n") == canon, f"{platform}'s copy differs from {CANONICAL}"
    action = _yaml().safe_load(_read(".github/actions/overwatch-scan/action.yml"))
    run = action["runs"]["steps"][0]["run"]
    assert run == 'sh "${{ github.action_path }}/../../../deploy/ci/common/overwatch-docker-run.sh"'


def test_the_shared_script_holds_nothing_a_template_engine_would_rewrite():
    """It is embedded in Azure DevOps YAML, which rewrites `$(name)` macros in a script,
    and in a CircleCI orb, which rewrites `<< ... >>`."""
    canon = _canonical()
    assert not re.search(r"\$\([A-Za-z0-9_.-]+\)", canon), "an Azure DevOps macro shape"
    assert "<<" not in canon and "${{" not in canon and "$[[" not in canon


@pytest.mark.parametrize("breakage", ["date", "mkdir", "src-missing", "ca-missing",
                                      "path-with-comma"])
def test_the_shared_script_stops_with_2_never_1_when_something_unexpected_fails(
        breakage, sandbox, tmp_path):
    """Under `set -e` a command that fails unexpectedly ends the script with its own status,
    usually 1, which reads as 'findings'. Each one is guarded: the run is incomplete, 2,
    and docker is never called."""
    repo = _tree(str(tmp_path / "checkout"))
    env = {"OW_RUNNER_IMAGE": PINNED, "OW_SRC": repo, "OW_HUB_URL": HUB_PLACEHOLDER,
           "OW_ACCOUNT": ACCOUNT, "OW_TOKEN": TOKEN}
    if breakage in ("date", "mkdir"):
        p = sandbox / "fakebin" / breakage
        p.write_text("#!/bin/sh\nexit 1\n")
        p.chmod(0o755)
        env["OW_OUT"] = str(tmp_path / "results")
    elif breakage == "src-missing":
        env["OW_SRC"] = str(tmp_path / "nope")
    elif breakage == "ca-missing":
        env["OW_HUB_CA_FILE"] = str(tmp_path / "no-ca.pem")
    else:
        os.makedirs(str(tmp_path / "a,b"))
        env["OW_SRC"] = str(tmp_path / "a,b")
    code, recs, err = _execute({"env": env, "shell": ["sh"], "script": _canonical()},
                               sandbox, repo)
    assert code == 2, err
    assert not [r for r in recs if r["tool"] == "docker"]


# ═══════════════════════════════════════════════════════════════════════════════
#  Rendering: one model per platform of how it turns inputs into what runs
# ═══════════════════════════════════════════════════════════════════════════════
KEBAB = {"runner_image": "runner-image", "path": "path", "hub_url": "hub-url",
         "account": "account-id", "workspace": "workspace-id",
         "target_resource": "target-resource", "hub_ca_file": "hub-ca-file",
         "fail_on": "fail-on", "offline": "offline", "trivy_db_repository": "trivy-db-repository",
         "trivy_cache_dir": "trivy-cache-dir", "image": "image", "image_archive": "image-archive",
         "engines": "engines", "skip_engines": "skip-engines", "opengrep_rules": "opengrep-rules",
         "out": "out"}
CAMEL = {k: re.sub(r"-(\w)", lambda m: m.group(1).upper(), v) for k, v in KEBAB.items()}
ENVNAME = {"runner_image": "OW_RUNNER_IMAGE", "path": "OW_SRC", "hub_url": "OW_HUB_URL",
           "account": "OW_ACCOUNT", "workspace": "OW_WORKSPACE",
           "target_resource": "OW_TARGET_RESOURCE", "hub_ca_file": "OW_HUB_CA_FILE",
           "fail_on": "OW_FAIL_ON", "offline": "OW_OFFLINE",
           "trivy_db_repository": "OW_TRIVY_DB_REPOSITORY", "trivy_cache_dir": "OW_TRIVY_CACHE_DIR",
           "image": "OW_IMAGE", "image_archive": "OW_IMAGE_ARCHIVE", "engines": "OW_ENGINES",
           "skip_engines": "OW_SKIP_ENGINES", "opengrep_rules": "OW_OPENGREP_RULES",
           "out": "OW_OUT"}


class Refused(Exception):
    """The platform itself refuses the inputs (an input regex, an allowed-values list, a
    Groovy check) before anything runs."""


def _sval(v):
    return ("true" if v else "false") if isinstance(v, bool) else str(v)


def _re2_search(pattern, value):
    """A platform's (RE2 / Java) `$` matches only at the end of the text; Python's also
    matches before a final newline, which would let "image@sha256:<64>\\n" through."""
    return re.search(re.sub(r"\$$", r"\\Z", pattern), value)


def _render_github(sc, secrets):
    yaml = _yaml()
    action = yaml.safe_load(_read(".github/actions/overwatch-scan/action.yml"))
    values = {KEBAB[k]: _sval(v) for k, v in sc.items()}
    values["token"], values["secret-salt"] = secrets["token"], secrets["salt"]
    inputs = action["inputs"]
    for name, spec in inputs.items():
        if spec.get("required") and not values.get(name):
            raise Refused(f"input {name} is required")
    step = action["runs"]["steps"][0]

    def sub(text):
        def one(m):
            name = m.group(1)
            return values.get(name, inputs[name].get("default", ""))
        return re.sub(r"\$\{\{\s*inputs\.([\w-]+)\s*\}\}", one, text)
    env = {k: sub(v) for k, v in step["env"].items()}
    run = step["run"].replace("${{ github.action_path }}", GH_ACTION)
    assert step["shell"] == "sh"
    return {"env": env, "shell": ["sh", "-e"], "script": run}


def _render_gitlab(sc, secrets):
    yaml = _yaml()
    head, body = _read("deploy/ci/gitlab/templates/overwatch-scan.yml").split("\n---\n", 1)
    spec = yaml.safe_load(head)["spec"]["inputs"]
    values = {KEBAB[k]: v for k, v in sc.items()}
    rendered = {}
    for name, rule in spec.items():
        if name in values:
            v = values[name]
        elif "default" in rule:
            v = rule["default"]
        else:
            raise Refused(f"input {name} has no value and no default")
        if rule.get("type") == "boolean":
            if not isinstance(v, bool):
                raise Refused(f"{name} must be a boolean")
        sv = _sval(v)
        if "regex" in rule and not _re2_search(rule["regex"], sv):
            raise Refused(f"{name}={sv!r} does not match {rule['regex']}")
        if "options" in rule and sv not in [str(o) for o in rule["options"]]:
            raise Refused(f"{name}={sv!r} is not one of {rule['options']}")
        rendered[name] = sv
    unknown = set(values) - set(spec)
    assert not unknown, f"the component has no input {unknown}"
    text = re.sub(r"\$\[\[\s*inputs\.([\w-]+)\s*\]\]", lambda m: rendered[m.group(1)], body)
    job = yaml.safe_load(text)["overwatch-scan"]
    env = {k: str(v) for k, v in job["variables"].items()}
    # the secret store: masked CI/CD variables in project or group settings
    env.update({"OW_TOKEN": secrets["token"], "OW_SECRET_SALT": secrets["salt"],
                "CI_PROJECT_DIR": secrets["cwd"]})
    return {"env": env, "shell": ["sh", "-e"], "script": "\n".join(job["script"]),
            "image": job["image"]["name"], "job": job}


def _jenkins_eval(expr, config, launcher):
    expr = expr.strip()
    if expr == "launcher":
        return launcher
    if expr == "runnerImage":
        return str(config.get("runnerImage") or "")
    m = re.fullmatch(r"config\.(\w+) \?: '([^']*)'", expr)
    if m:
        v = config.get(m.group(1))
        return str(v) if v else m.group(2)
    m = re.fullmatch(r"config\.(\w+) == null \? '([^']*)' : config\.(\w+)", expr)
    if m and m.group(1) == m.group(3):
        v = config.get(m.group(1))
        return m.group(2) if v is None else _sval(v)
    raise AssertionError(f"teach the Jenkins model this expression: {expr!r}")


def _render_jenkins(sc, secrets):
    groovy = _read("deploy/ci/jenkins/vars/overwatchScan.groovy")
    config = {CAMEL[k]: v for k, v in sc.items()}
    config["tokenCredentialsId"] = "overwatch-ingest-token"
    config["saltCredentialsId"] = "overwatch-secret-salt"
    store = {"overwatch-ingest-token": secrets["token"], "overwatch-secret-salt": secrets["salt"]}
    known = re.search(r"List known = \[(.*?)\]", groovy, re.S).group(1)
    known = re.findall(r"'(\w+)'", known)
    for k in config:
        if k not in known:
            raise Refused(f"unknown setting {k}")
    pin = re.search(r"runnerImage ==~ /([^/]+)/", groovy).group(1)
    if not re.fullmatch(pin, str(config.get("runnerImage") or "")):
        raise Refused("runnerImage is not pinned by digest")
    launcher = os.path.join(secrets["tmp"], "overwatch-docker-run.sh")
    shutil.copy(os.path.join(ROOT, "deploy/ci/jenkins/resources/io/overwatch/ci/"
                                   "overwatch-docker-run.sh"), launcher)
    env = {}
    for name, expr in re.findall(r'"(OW_[A-Z_]+)=\$\{([^}]*)\}"', groovy):
        env[name] = _jenkins_eval(expr, config, launcher)
    for key, var in re.findall(r"string\(credentialsId: config\.(\w+), variable: '(\w+)'\)",
                               groovy):
        if config.get(key):
            env[var] = store[config[key]]
    script = re.search(r"sh\(script: '([^']*)', returnStatus: true", groovy).group(1)
    return {"env": env, "shell": ["sh", "-xe"], "script": script}   # Jenkins' sh: /bin/sh -xe


def _ado_macros(text, variables):
    return re.sub(r"\$\(([A-Za-z0-9_.]+)\)",
                  lambda m: variables.get(m.group(1), m.group(0)), text)


def _render_azure_devops(sc, secrets):
    yaml = _yaml()
    doc = yaml.safe_load(_read("deploy/ci/azure-devops/overwatch-scan.yml"))
    params = {p["name"]: p for p in doc["parameters"]}
    values = {CAMEL[k]: v for k, v in sc.items()}
    values["tokenVariable"], values["saltVariable"] = "OVERWATCH_INGEST_TOKEN", "OVERWATCH_SECRET_SALT"
    rendered = {}
    for name, p in params.items():
        if name in values:
            v = values[name]
        elif "default" in p:
            v = p["default"]
        else:
            raise Refused(f"parameter {name} is required")
        if p.get("type") == "boolean":
            v = "True" if v in (True, "true", "True") else "False"     # how ADO renders it
        if "values" in p and str(v) not in [str(x) for x in p["values"]]:
            raise Refused(f"{name}={v!r} is not one of {p['values']}")
        rendered[name] = str(v)
    assert not set(values) - set(params)
    step = doc["steps"][0]
    variables = {"Build.SourcesDirectory": secrets["cwd"],
                 "OVERWATCH_INGEST_TOKEN": secrets["token"],
                 "OVERWATCH_SECRET_SALT": secrets["salt"]}

    def expr(text):
        return re.sub(r"\$\{\{\s*parameters\.(\w+)\s*\}\}", lambda m: rendered[m.group(1)], text)
    env = {}
    for k, v in step["env"].items():
        m = re.fullmatch(r"\$\{\{\s*if ne\(parameters\.(\w+), ''\)\s*\}\}", k)
        if m:
            if rendered[m.group(1)] != "":
                env.update({k2: _ado_macros(expr(v2), variables) for k2, v2 in v.items()})
            continue
        env[k] = _ado_macros(expr(str(v)), variables)
    assert "continueOnError" not in step
    return {"env": env, "shell": ["bash", "--noprofile", "--norc"], "script": step["bash"]}


def _render_circleci(sc, secrets):
    yaml = _yaml()
    orb = yaml.safe_load(_read("deploy/ci/circleci/orb.yml"))
    cmd = orb["commands"]["scan"]
    params = cmd["parameters"]
    values = {KEBAB[k]: v for k, v in sc.items()}
    values["token-variable"], values["salt-variable"] = "OVERWATCH_INGEST_TOKEN", "OVERWATCH_SECRET_SALT"
    rendered = {}
    for name, p in params.items():
        if name in values:
            v = values[name]
        elif "default" in p:
            v = p["default"]
        else:
            raise Refused(f"parameter {name} is required")
        if p["type"] == "boolean" and not isinstance(v, bool):
            raise Refused(f"{name} must be a boolean")
        if p["type"] == "enum" and v not in p["enum"]:
            raise Refused(f"{name}={v!r} is not one of {p['enum']}")
        if p["type"] == "env_var_name" and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", str(v)):
            raise Refused(f"{name} is not an environment variable name")
        rendered[name] = _sval(v)
    assert not set(values) - set(params)
    run = cmd["steps"][0]["run"]

    def sub(text):
        return re.sub(r"<<\s*parameters\.([\w-]+)\s*>>", lambda m: rendered[m.group(1)], text)
    env = {k: sub(str(v)) for k, v in run["environment"].items()}
    # the secret store: a context (or project settings) exports these to every step
    env["OVERWATCH_INGEST_TOKEN"], env["OVERWATCH_SECRET_SALT"] = secrets["token"], secrets["salt"]
    return {"env": env, "shell": ["bash", "-eo", "pipefail"], "script": sub(run["command"])}


def _render_codebuild(sc, secrets):
    yaml = _yaml()
    spec = yaml.safe_load(_read("deploy/ci/aws-codebuild/buildspec.yml"))
    env = {k: str(v) for k, v in spec["env"]["variables"].items()}
    # project environment variables override the buildspec's
    env.update({ENVNAME[k]: _sval(v) for k, v in sc.items()})
    store = {"overwatch/ingest-token": secrets["token"]}
    for var, ref in spec["env"]["secrets-manager"].items():
        env[var] = store[ref.split(":", 1)[0]]
    assert spec["env"]["shell"] == "bash"
    return {"env": env, "shell": ["bash"], "script": spec["phases"]["build"]["commands"][0],
            "pre_build": spec["phases"]["pre_build"]["commands"][0]}


def _render_cloud_build(sc, secrets):
    yaml = _yaml()
    doc = yaml.safe_load(_read("deploy/ci/google-cloud-build/cloudbuild.yaml"))
    subs = {k: str(v) for k, v in doc["substitutions"].items()}
    user = {("_OW_PATH" if k == "path" else "_" + ENVNAME[k]): _sval(v) for k, v in sc.items()}
    unknown = set(user) - set(subs)
    assert not unknown, f"cloudbuild.yaml declares no substitution {unknown}"
    subs.update(user)
    subs["PROJECT_ID"] = "acme-ci"

    def sub(text):
        return re.sub(r"\$\{(\w+)\}", lambda m: subs[m.group(1)], text)
    step = doc["steps"][0]
    for key in ("allowFailure", "allowExitCodes", "entrypoint"):
        assert key not in step, f"the step must not set {key}"
    if not sub(step["name"]).strip():
        raise Refused("Cloud Build refuses a step with no image name")
    env = dict(e.split("=", 1) for e in (sub(x) for x in step["env"]))
    store = {"projects/acme-ci/secrets/overwatch-ingest-token/versions/latest": secrets["token"]}
    for s in doc["availableSecrets"]["secretManager"]:
        if s["env"] in step["secretEnv"]:
            env[s["env"]] = store[sub(s["versionName"])]
    return {"env": env, "argv": [sub(a) for a in step["args"]], "image": sub(step["name"]),
            "mount": ("/workspace", secrets["cwd"])}


def _harness_input(expr, value):
    m = re.fullmatch(r"<\+input>(?:\.regex\((.*)\)|\.allowedValues\((.*)\))?", expr)
    if not m:
        raise AssertionError(f"teach the Harness model this expression: {expr!r}")
    if m.group(1) and not _re2_search(m.group(1), value):
        raise Refused(f"{value!r} does not match {m.group(1)}")
    if m.group(2) and value not in m.group(2).split(","):
        raise Refused(f"{value!r} is not one of {m.group(2)}")
    return value


def _render_harness(sc, secrets):
    yaml = _yaml()
    t = yaml.safe_load(_read("deploy/ci/harness/overwatch-scan-step.yaml"))["template"]
    assert "failureStrategies" not in t["spec"] and "failureStrategies" not in t["spec"]["spec"]
    run = t["spec"]["spec"]
    image = _harness_input(run["image"], sc["runner_image"])
    values = {ENVNAME[k]: _sval(v) for k, v in sc.items()}
    store = {"overwatch_ingest_token": secrets["token"]}
    env = {}
    for k, v in run["envVariables"].items():
        v = str(v)
        sm = re.fullmatch(r'<\+secrets\.getValue\("([\w.]+)"\)>', v)
        if sm:
            env[k] = store[sm.group(1)]
        elif v.startswith("<+input>"):
            env[k] = _harness_input(v, values.get(k, ""))
        elif v == "":
            # an optional setting: a field of the template the operator sets in their own
            # template version (Harness has no optional runtime input with an empty default)
            env[k] = values.get(k, "")
        else:
            env[k] = v
    return {"env": env, "shell": ["sh", "-e"], "script": run["command"], "image": image,
            "mount": ("/harness", secrets["cwd"])}


def _render_bitbucket(sc, secrets):
    yaml = _yaml()
    pipe = yaml.safe_load(_read("deploy/ci/bitbucket/pipe.yml"))
    example = yaml.safe_load(_read("deploy/ci/bitbucket/bitbucket-pipelines.yml"))
    step = example["pipelines"]["default"][0]["step"]["script"][0]
    declared = {v["name"] for v in pipe["variables"]}
    variables = dict(step["variables"])
    assert set(variables) <= declared
    # the example's values are placeholders; the scenario's take their place, by name
    for k, v in sc.items():
        name = "OW_TARGET" if k == "path" else ENVNAME[k]
        if k != "runner_image":
            assert name in declared, f"pipe.yml does not declare {name}"
            variables[name] = _sval(v)
    repo_vars = {"BITBUCKET_CLONE_DIR": secrets["cwd"],
                 "OVERWATCH_INGEST_TOKEN": secrets["token"],
                 "OVERWATCH_SECRET_SALT": secrets["salt"]}
    env = {k: re.sub(r"\$(\w+)", lambda m: repo_vars.get(m.group(1), m.group(0)), str(v))
           for k, v in variables.items()}
    if sc["path"] == ".":
        env["OW_TARGET"] = secrets["cwd"]
    return {"env": env, "argv": [], "image": step["pipe"].split("docker://", 1)[1],
            "pipe_image": pipe["image"]}


RENDER = {"github": _render_github, "gitlab": _render_gitlab, "jenkins": _render_jenkins,
          "azure-devops": _render_azure_devops, "circleci": _render_circleci,
          "aws-codebuild": _render_codebuild, "google-cloud-build": _render_cloud_build,
          "harness": _render_harness, "bitbucket": _render_bitbucket}


# ═══════════════════════════════════════════════════════════════════════════════
#  Running: fake executables that record, and the translation back to host paths
# ═══════════════════════════════════════════════════════════════════════════════
_FAKE = r'''#!{python}
import json, os, sys
name = os.path.basename(sys.argv[0])
rec = {{"tool": name, "argv": sys.argv[1:], "env": dict(os.environ), "cwd": os.getcwd()}}
if name == "docker" and sys.argv[1:2] == ["login"]:
    rec["stdin"] = sys.stdin.read()
with open(os.environ["FAKE_LOG"], "a") as fh:
    fh.write(json.dumps(rec) + "\n")
if name == "aws":
    print("ecr-password-not-for-argv")
    sys.exit(0)
if name == "docker" and sys.argv[1:2] == ["cp"]:
    dest = sys.argv[3]
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "summary.json"), "w") as fh:
        fh.write("{{}}")
    sys.exit(0)
if name == "docker" and sys.argv[1:2] in (["rm"], ["login"]):
    sys.exit(0)
sys.exit(int(os.environ.get("FAKE_RC", "0")))
'''


@pytest.fixture
def sandbox(tmp_path):
    if os.name == "nt" or not shutil.which("sh") or not shutil.which("bash"):
        pytest.skip("needs a POSIX sh and bash")
    fake = tmp_path / "fakebin"
    fake.mkdir()
    for tool in ("docker", "overwatch-scan", "aws"):
        p = fake / tool
        p.write_text(_FAKE.format(python=sys.executable))
        p.chmod(0o755)
    return tmp_path


def _execute(rendered, sandbox, cwd, rc=0, script_key="script"):
    """Run what the template runs; return (exit code, records, stderr)."""
    log = sandbox / f"log-{rc}.jsonl"
    if log.exists():
        log.unlink()
    env = {"PATH": f"{sandbox / 'fakebin'}:/usr/local/bin:/usr/bin:/bin",
           "HOME": str(sandbox), "LANG": "C.UTF-8", "FAKE_LOG": str(log), "FAKE_RC": str(rc)}
    env.update(rendered["env"])
    script = rendered[script_key]
    path = sandbox / "step.sh"
    path.write_text(script)
    shell = rendered["shell"]
    if shell[0] == "sh" and "-xe" in shell:                          # Jenkins: sh -xe -c
        argv = [*shell, "-c", script]
    else:
        argv = [*shell, str(path)]
    cp = subprocess.run(argv, env=env, cwd=cwd, capture_output=True, text=True, timeout=60,
                        stdin=subprocess.DEVNULL)
    recs = [json.loads(ln) for ln in log.read_text().splitlines()] if log.exists() else []
    return cp.returncode, recs, cp.stderr


_DOCKER_VALUE_OPTS = {"--name", "--cap-drop", "--security-opt", "--mount", "-e"}


def _parse_docker_run(argv, host_env):
    """The container the shared script asks for: its options, environment, mounts, image
    and the runner's command line. Any option the contract does not know fails."""
    assert argv[0] == "run"
    opts, env, mounts, names = {}, {}, {}, []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in _DOCKER_VALUE_OPTS:
            v = argv[i + 1]
            i += 2
            if a == "-e":
                names.append(v)
                if "=" in v:
                    k, val = v.split("=", 1)
                    assert k not in ("OW_TOKEN", "OW_SECRET_SALT"), "a secret by value"
                    env[k] = val
                elif v in host_env:
                    env[v] = host_env[v]
            elif a == "--mount":
                fields = dict(f.split("=", 1) if "=" in f else (f, True) for f in v.split(","))
                assert fields["type"] == "bind"
                mounts[fields["target"]] = (fields["source"], "readonly" in fields)
            else:
                opts.setdefault(a, []).append(v)
            continue
        assert not a.startswith("-"), f"the docker-run contract does not know option {a}"
        return opts, env, mounts, names, a, argv[i + 1:]
    raise AssertionError("no image in the docker run command line")


def _translate(value, mounts):
    for target, (source, _ro) in sorted(mounts.items(), key=lambda kv: -len(kv[0])):
        if value == target or value.startswith(target + "/"):
            return source + value[len(target):]
    return value


def _invocation(platform, rendered, sandbox, cwd, rc=0):
    """(argv, env, cwd, exit code, records) of the runner as the wrapper started it, with
    container paths translated back to the host."""
    if "script" not in rendered:                                     # no shell: argv + env
        argv, env = list(rendered["argv"]), dict(rendered["env"])
        mounts = {}
        if "mount" in rendered:
            mounts[rendered["mount"][0]] = (rendered["mount"][1], False)
        argv = [_translate(a, mounts) for a in argv]
        env = {k: _translate(v, mounts) for k, v in env.items()}
        return argv, env, cwd, None, []
    code, recs, err = _execute(rendered, sandbox, cwd, rc)
    if WRAPPERS[platform][0] == "docker-run":
        runs = [r for r in recs if r["tool"] == "docker" and r["argv"][:1] == ["run"]]
        assert len(runs) == 1, (platform, code, err)
        opts, env, mounts, names, image, argv = _parse_docker_run(runs[0]["argv"], runs[0]["env"])
        mounts.setdefault("/tmp/overwatch-out", (str(sandbox / "container-out"), False))
        argv = [_translate(a, mounts) for a in argv]
        env = {k: _translate(v, mounts) for k, v in env.items()}
        return argv, env, cwd, code, recs
    runs = [r for r in recs if r["tool"] == "overwatch-scan"]
    assert len(runs) == 1, (platform, code, err)
    mounts = {}
    if "mount" in rendered:
        mounts[rendered["mount"][0]] = (rendered["mount"][1], False)
    argv = [_translate(a, mounts) for a in runs[0]["argv"]]
    env = {k: _translate(v, mounts) for k, v in runs[0]["env"].items()}
    return argv, env, runs[0]["cwd"], code, recs


# ═══════════════════════════════════════════════════════════════════════════════
#  The conformance run: every wrapper, the same runner invocation, a real (loopback) post
# ═══════════════════════════════════════════════════════════════════════════════
def _scenario(hub_url, ca, out, **over):
    sc = {"runner_image": PINNED, "path": ".", "hub_url": hub_url, "account": ACCOUNT,
          "workspace": "ws-acme", "target_resource": TARGET_RESOURCE, "hub_ca_file": ca,
          "fail_on": "HIGH", "offline": False, "trivy_db_repository": MIRROR,
          "trivy_cache_dir": "", "image": "", "image_archive": "", "engines": "",
          "skip_engines": "", "opengrep_rules": "", "out": out}
    sc.update(over)
    return sc


def _secrets(sandbox, cwd):
    return {"token": TOKEN, "salt": SALT, "cwd": cwd, "tmp": str(sandbox)}


def _flags(argv):
    return [a.split("=", 1)[0] for a in argv if a.startswith("--")]


def _container_env(env):
    """The runner image's own ENV (deploy/scan-runner/Dockerfile) that matters here."""
    return {"OW_RULES_DIR": RULES, **env}


@pytest.mark.parametrize("platform", PLATFORMS)
def test_every_wrapper_starts_the_same_runner_invocation_and_it_posts(platform, sandbox,
                                                                      tmp_path):
    repo = _tree(str(tmp_path / "checkout"))
    pki = _pki(str(tmp_path))
    out = str(tmp_path / "results")
    hub = Hub(pki)
    try:
        sc = _scenario(hub.url, pki["ca.pem"], out)
        rendered = RENDER[platform](sc, _secrets(sandbox, repo))
        argv, env, cwd, code, recs = _invocation(platform, rendered, sandbox, repo)
        env = _container_env(env)

        # the same command line, through the runner's own parser
        if platform == "bitbucket":
            assert argv == [], "a Pipe runs the image's entrypoint with no arguments"
            assert all(env.get(v) not in (None, "") for v in CANONICAL_FLAG_ENV[:4])
        else:
            assert _flags(argv) == CANONICAL_FLAGS, argv
        ns = R.build_parser(env).parse_args(argv)
        assert os.path.realpath(os.path.join(cwd, ns.target)) == os.path.realpath(repo)
        assert ns.hub_url == hub.url and ns.account_id == ACCOUNT
        assert ns.workspace_id == "ws-acme" and ns.target_resource == TARGET_RESOURCE
        assert os.path.realpath(ns.hub_ca_file) == os.path.realpath(pki["ca.pem"])
        assert ns.fail_on == "HIGH" and R.parse_bool(ns.offline, "offline") is False
        assert ns.trivy_db_repository == MIRROR and ns.out
        assert not ns.image and not ns.image_archive and not ns.engines
        assert env.get("OW_RUNNER_IMAGE", PINNED) == PINNED

        # the token reached the runner through its environment, and nothing else did
        assert env["OW_TOKEN"] == TOKEN
        if platform in SALT_SUPPORTED:
            assert env["OW_SECRET_SALT"] == SALT
        assert TOKEN not in json.dumps(argv) and SALT not in json.dumps(argv)
        for r in recs:
            assert TOKEN not in json.dumps(r["argv"]) and SALT not in json.dumps(r["argv"])

        # and the runner, given exactly that, posts every document to the hub
        here = os.getcwd()
        os.chdir(cwd)
        try:
            rc = R.main(argv, execute=FakeEngines(repo), environ=env)
        finally:
            os.chdir(here)
        assert rc == R.EXIT_FINDINGS                     # fail-on HIGH, and there are HIGHs
        assert len(hub.requests) == len([e for e in R.ENGINES if e.mode == "repo"])
        for path, headers, body in hub.requests:
            assert path == f"/api/accounts/{ACCOUNT}/ingest"
            assert headers["Authorization"] == f"Bearer {TOKEN}"
            assert headers["X-Workspace-Id"] == "ws-acme"
            assert TOKEN.encode() not in body
            assert json.loads(body)["target_resource"] == TARGET_RESOURCE
    finally:
        hub.close()


@pytest.mark.parametrize("platform", PLATFORMS)
def test_every_wrapper_offers_the_air_gapped_options(platform, sandbox, tmp_path):
    """--offline, a Trivy database copied in (trivy-cache-dir), a mirror, and an image
    archive instead of a registry pull: each reaches the runner from every wrapper."""
    repo = _tree(str(tmp_path / "checkout"))
    pki = _pki(str(tmp_path))
    cache = tmp_path / "trivy-cache"
    cache.mkdir()
    archive = tmp_path / "image.tar"
    archive.write_bytes(b"not read by the fake engines")
    rules = tmp_path / "my-rules.yml"
    rules.write_text("rules: []\n")
    hub = Hub(pki)
    try:
        sc = _scenario(hub.url, pki["ca.pem"], "", offline=True,
                       trivy_cache_dir=str(cache), image_archive=str(archive),
                       opengrep_rules=str(rules), trivy_db_repository="", fail_on="none")
        rendered = RENDER[platform](sc, _secrets(sandbox, repo))
        argv, env, cwd, code, _ = _invocation(platform, rendered, sandbox, repo)
        env = _container_env(env)
        ns = R.build_parser(env).parse_args(argv)
        assert R.parse_bool(ns.offline, "offline") is True
        assert os.path.realpath(ns.trivy_cache_dir) == os.path.realpath(str(cache))
        assert os.path.realpath(ns.image_archive) == os.path.realpath(str(archive))
        assert [os.path.realpath(p) for p in ns.opengrep_rules] == [os.path.realpath(str(rules))]
        here = os.getcwd()
        os.chdir(cwd)
        try:
            fake = FakeEngines(repo)
            rc = R.main(argv, execute=fake, environ=env)
        finally:
            os.chdir(here)
        assert rc == R.EXIT_OK
        ran = {engine: argv for engine, argv, _ in fake.calls}
        assert {"trivy-image", "syft-image"} <= set(ran)            # the archive was scanned
        assert "--skip-db-update" in ran["trivy-fs"]                 # and nothing was fetched
        fs = ran["trivy-fs"]
        assert os.path.realpath(fs[fs.index("--cache-dir") + 1]) == os.path.realpath(str(cache))
        assert len(hub.requests) == len(fake.calls) + 1             # + overwatch-secrets
    finally:
        hub.close()


# ═══════════════════════════════════════════════════════════════════════════════
#  Exit codes pass through; nothing masks them
# ═══════════════════════════════════════════════════════════════════════════════
SHELL_PLATFORMS = [p for p in PLATFORMS if p not in ("google-cloud-build", "bitbucket")]


@pytest.mark.parametrize("platform", SHELL_PLATFORMS)
def test_the_runners_exit_code_is_the_steps_exit_code(platform, sandbox, tmp_path):
    """D5: 0 complete, 1 findings at or above fail-on, 2 INCOMPLETE. The step's exit is the
    runner's, and a docker failure (125: the daemon refused, 127: no docker) is an
    incomplete evaluation, 2, never 0 and never 1."""
    repo = _tree(str(tmp_path / "checkout"))
    sc = _scenario(HUB_PLACEHOLDER, "", "")
    rendered = RENDER[platform](sc, _secrets(sandbox, repo))
    for rc in (0, 1, 2):
        code, _, err = _execute(rendered, sandbox, repo, rc)
        assert code == rc, (platform, rc, err)
    code, _, _ = _execute(rendered, sandbox, repo, 125)
    assert code == (2 if platform in DOCKER_RUN else 125)


def test_jenkins_turns_every_non_zero_exit_into_a_failed_build():
    """`sh(returnStatus: true)` is the one place a status is captured rather than raised;
    every non-zero value must then reach error(), and nothing may catch it."""
    groovy = _read("deploy/ci/jenkins/vars/overwatchScan.groovy")
    code = "\n".join(ln.split("//", 1)[0] for ln in groovy.splitlines())
    assert code.count("returnStatus: true") == 1
    assert re.search(r"if \(rc == 0\) \{\s*return 0\s*\}", code)
    assert re.search(r"if \(rc == 1\) \{\s*error\(", code)
    assert re.search(r"if \(rc == 2\) \{\s*error\(", code)
    tail = code[code.rindex("if (rc == 2)"):]
    assert re.search(r"\}\s*error\(\"overwatchScan: exit \$\{rc\}\"\)\s*\}\s*$", tail)
    for banned in ("catchError", "unstable", "currentBuild.result", "try {", "catch ("):
        assert banned not in code, banned


_MASKING = [
    (r"\|\|\s*true\b", "|| true"), (r"\|\|\s*:(\s|$)", "|| :"),
    (r"\|\|\s*exit\s+0\b", "|| exit 0"), (r"\|\|\s*echo\b", "|| echo"),
    (r"\bset\s+\+e\b", "set +e"), (r";\s*true\s*$", "; true"),
    (r"\ballow_failure\s*:\s*(?!false\b)", "allow_failure"),
    (r"\bcontinueOnError\s*:\s*true", "continueOnError"),
    (r"\bcontinue-on-error\s*:\s*true", "continue-on-error"),
    (r"\bcatchError\b", "catchError"), (r"\bunstable\s*\(", "unstable()"),
    (r"currentBuild\.result", "currentBuild.result"), (r"\ballowFailure\b", "allowFailure"),
    (r"\ballowExitCodes\b", "allowExitCodes"), (r"\bignoreFailure\b", "ignoreFailure"),
    (r"\bon-failure\s*:", "on-failure"), (r"\bfailureStrategies\b", "failureStrategies"),
    (r"\bexit_codes\b", "exit_codes"),
]


def _executable_files():
    for p in [*PLATFORMS, "common"]:
        for f in WRAPPERS[p][1]:
            if not f.endswith((".md", ".txt")):
                yield p, f


def _code_lines(rel):
    """Lines that are not comments (YAML/shell `#`, Groovy `//`)."""
    for n, ln in enumerate(_read(rel).splitlines(), 1):
        s = ln.strip()
        if s.startswith("#") or s.startswith("//"):
            continue
        yield n, ln


@pytest.mark.parametrize("platform,rel", list(_executable_files()))
def test_no_wrapper_masks_an_exit_code(platform, rel):
    hits = [(n, label) for n, ln in _code_lines(rel) for rx, label in _MASKING
            if re.search(rx, ln)]
    assert not hits, f"{rel}: exit-code masking {hits}"


# ═══════════════════════════════════════════════════════════════════════════════
#  The token: from the secret store, by environment, never argv, never an input value
# ═══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("platform,rel", list(_executable_files()))
def test_no_wrapper_puts_a_credential_on_a_command_line(platform, rel):
    code = "\n".join(ln for _, ln in _code_lines(rel))
    for banned in ("--token", "Authorization", "Bearer", "-e OW_TOKEN=", "-e OW_SECRET_SALT=",
                   "--password ", "-p $", "--env-file"):
        assert banned not in code, f"{rel}: {banned!r}"


def test_each_platform_takes_the_token_from_its_secret_store():
    yaml = _yaml()
    # GitHub: an input fed from `secrets`, mapped into the step's environment
    action = yaml.safe_load(_read(".github/actions/overwatch-scan/action.yml"))
    assert action["runs"]["steps"][0]["env"]["OW_TOKEN"] == "${{ inputs.token }}"
    assert "default" not in action["inputs"]["token"] or action["inputs"]["token"]["default"] == ""
    # GitLab: never an input (inputs are visible in the merged configuration) and never set
    # in YAML; it is a masked CI/CD variable the job inherits
    head, body = _read("deploy/ci/gitlab/templates/overwatch-scan.yml").split("\n---\n", 1)
    inputs = yaml.safe_load(head)["spec"]["inputs"]
    assert not [i for i in inputs if "token" in i or "salt" in i or "secret" in i]
    job = yaml.safe_load(re.sub(r"\$\[\[[^\]]*\]\]", "x", body))["overwatch-scan"]
    assert "OW_TOKEN" not in job["variables"] and "OW_SECRET_SALT" not in job["variables"]
    # Jenkins: a credentials binding, by id
    groovy = _read("deploy/ci/jenkins/vars/overwatchScan.groovy")
    assert "string(credentialsId: config.tokenCredentialsId, variable: 'OW_TOKEN')" in groovy
    assert '"OW_TOKEN=' not in groovy
    # Azure DevOps: a named secret variable, mapped explicitly into env
    ado = yaml.safe_load(_read("deploy/ci/azure-devops/overwatch-scan.yml"))
    assert ado["steps"][0]["env"]["OW_TOKEN"] == "$(${{ parameters.tokenVariable }})"
    # CircleCI: the parameter names an environment variable; its VALUE never enters config
    orb = yaml.safe_load(_read("deploy/ci/circleci/orb.yml"))
    assert orb["commands"]["scan"]["parameters"]["token-variable"]["type"] == "env_var_name"
    assert "OW_TOKEN" not in orb["commands"]["scan"]["steps"][0]["run"]["environment"]
    # CodeBuild: Secrets Manager, never a plaintext variable
    cb = yaml.safe_load(_read("deploy/ci/aws-codebuild/buildspec.yml"))
    assert "OW_TOKEN" in cb["env"]["secrets-manager"] and "OW_TOKEN" not in cb["env"]["variables"]
    # Cloud Build: Secret Manager through secretEnv, never env, args or substitutions
    gcb = yaml.safe_load(_read("deploy/ci/google-cloud-build/cloudbuild.yaml"))
    step = gcb["steps"][0]
    assert step["secretEnv"] == ["OW_TOKEN"]
    assert not [e for e in step["env"] if e.startswith(("OW_TOKEN=", "OW_SECRET_SALT="))]
    assert not [s for s in gcb["substitutions"] if s in ("_OW_TOKEN", "_TOKEN")]
    # Harness: the secret manager's expression
    h = yaml.safe_load(_read("deploy/ci/harness/overwatch-scan-step.yaml"))
    assert h["template"]["spec"]["spec"]["envVariables"]["OW_TOKEN"].startswith("<+secrets.getValue(")
    # Bitbucket: a (secured) variable reference, never a literal
    bb = yaml.safe_load(_read("deploy/ci/bitbucket/bitbucket-pipelines.yml"))
    v = bb["pipelines"]["default"][0]["step"]["script"][0]["variables"]
    assert v["OW_TOKEN"] == "$OVERWATCH_INGEST_TOKEN" and v["OW_SECRET_SALT"].startswith("$")


def test_a_registry_login_sends_the_password_on_stdin(sandbox, tmp_path):
    """CodeBuild's pre_build logs in to ECR for the runner image: the password reaches
    docker on stdin, never in argv."""
    repo = _tree(str(tmp_path / "checkout"))
    sc = _scenario(HUB_PLACEHOLDER, "", "",
                   runner_image="123456789012.dkr.ecr.eu-west-1.amazonaws.com/"
                                            "overwatch-scan@sha256:" + "ab" * 32)
    rendered = _render_codebuild(sc, _secrets(sandbox, repo))
    code, recs, err = _execute(rendered, sandbox, repo, script_key="pre_build")
    assert code == 0, err
    aws = [r for r in recs if r["tool"] == "aws"]
    login = [r for r in recs if r["tool"] == "docker" and r["argv"][:1] == ["login"]]
    assert aws and aws[0]["argv"][:2] == ["ecr", "get-login-password"]
    assert aws[0]["argv"][aws[0]["argv"].index("--region") + 1] == "eu-west-1"
    assert login and "--password-stdin" in login[0]["argv"]
    assert "ecr-password-not-for-argv" in login[0]["stdin"]
    assert not any("ecr-password-not-for-argv" in json.dumps(r["argv"]) for r in recs)
    # and a registry that is not ECR is left to the platform's own credentials
    rendered = _render_codebuild(_scenario(HUB_PLACEHOLDER, "", ""), _secrets(sandbox, repo))
    code, recs, _ = _execute(rendered, sandbox, repo, script_key="pre_build")
    assert code == 0 and recs == []


# ═══════════════════════════════════════════════════════════════════════════════
#  The image: pinned by digest, or nothing runs
# ═══════════════════════════════════════════════════════════════════════════════
_DIGEST = "@sha256:" + "ab" * 32
UNPINNED = {
    "latest": "registry.example.internal/overwatch-scan:latest",
    "tag": "registry.example.internal/overwatch-scan:1.1.0",
    "bare": "registry.example.internal/overwatch-scan",
    "short": "registry.example.internal/overwatch-scan@sha256:abc123",
    "upper": "registry.example.internal/overwatch-scan@sha256:" + "AB" * 32,
    "empty": "",
    # read by docker as an option: `-v=/:/host` would mount the host's root
    "option": "-v=/:/host" + _DIGEST,
    # a second line that is a valid pin: grep and Python's `$` match line by line
    "newline": "registry.example.internal/overwatch-scan:latest\nx" + _DIGEST,
    "trailing-newline": "registry.example.internal/overwatch-scan" + _DIGEST + "\n",
}


@pytest.mark.parametrize("platform", PLATFORMS)
@pytest.mark.parametrize("image", UNPINNED.values(), ids=UNPINNED.keys())
def test_an_unpinned_runner_image_never_runs(platform, image, sandbox, tmp_path):
    """Refused by the platform (an input regex, a Groovy check, a required input) or, at
    the latest, by the wrapper before docker is called or by the runner itself through
    OW_RUNNER_IMAGE before any engine runs. Never a scan."""
    repo = _tree(str(tmp_path / "checkout"))
    sc = _scenario(HUB_PLACEHOLDER, "", "", runner_image=image)
    if platform == "bitbucket":
        pytest.skip("the pin is the `pipe:` line of the user's own pipeline; see the static check")
    try:
        rendered = RENDER[platform](sc, _secrets(sandbox, repo))
    except Refused:
        return                                            # the platform refused it
    if "script" in rendered:
        code, recs, _ = _execute(rendered, sandbox, repo)
        assert code == 2, (platform, image)
        assert not [r for r in recs if r["tool"] in ("overwatch-scan",) or
                    (r["tool"] == "docker" and r["argv"][:1] == ["run"])]
        return
    # a platform with no shell (Cloud Build): the runner refuses OW_RUNNER_IMAGE
    argv, env, cwd, _, _ = _invocation(platform, rendered, sandbox, repo)
    fake = FakeEngines(repo)
    here = os.getcwd()
    os.chdir(cwd)
    try:
        rc = R.main(argv, execute=fake, environ=_container_env(env))
    finally:
        os.chdir(here)
    assert rc == R.EXIT_INCOMPLETE and fake.calls == [], (platform, image)


def test_every_platform_checks_the_pin_where_it_declares_the_image_with_the_runners_rule():
    """Defence in depth must not hide a missing first layer: the runner's OW_RUNNER_IMAGE
    check would still refuse a tag if a template lost its own, so each template's rule is
    read directly and must agree with cnapp_scan_runner.PINNED_IMAGE on every case."""
    yaml = _yaml()
    rules = {}
    head = _read("deploy/ci/gitlab/templates/overwatch-scan.yml").split("\n---\n", 1)[0]
    gl = yaml.safe_load(head)["spec"]["inputs"]["runner-image"]
    assert "default" not in gl
    rules["gitlab"] = gl["regex"]
    h = yaml.safe_load(_read("deploy/ci/harness/overwatch-scan-step.yaml"))["template"]
    run = h["spec"]["spec"]
    for field in (run["image"], run["envVariables"]["OW_RUNNER_IMAGE"]):
        m = re.fullmatch(r"<\+input>\.regex\((.*)\)", field)
        assert m, f"the Harness image input carries no .regex(): {field}"
        rules.setdefault("harness", m.group(1))
        assert m.group(1) == rules["harness"]
    groovy = _read("deploy/ci/jenkins/vars/overwatchScan.groovy")
    rules["jenkins"] = "^" + re.search(r"runnerImage ==~ /([^/]+)/", groovy).group(1) + "$"
    canon = _canonical()
    rules["docker-run"] = re.search(r"grep -Eq '([^']+)'", canon).group(1)
    corpus = [PINNED, "a" + _DIGEST, "123456789012.dkr.ecr.eu-west-1.amazonaws.com/x" + _DIGEST,
              *UNPINNED.values()]
    for name, rule in rules.items():
        for value in corpus:
            if name == "docker-run" and re.search(r"\s|^-", value):
                continue                     # refused by the script's `case` before grep
            assert bool(_re2_search(rule, value)) == bool(R.PINNED_IMAGE.match(value)), \
                (name, rule, value)
    # the others: a required input with no default, then the shared script or the runner
    action = yaml.safe_load(_read(".github/actions/overwatch-scan/action.yml"))
    assert action["inputs"]["runner-image"]["required"] is True
    assert "default" not in action["inputs"]["runner-image"]
    ado = yaml.safe_load(_read("deploy/ci/azure-devops/overwatch-scan.yml"))
    assert "default" not in next(p for p in ado["parameters"] if p["name"] == "runnerImage")
    orb = yaml.safe_load(_read("deploy/ci/circleci/orb.yml"))
    for scope in (orb["commands"]["scan"], orb["jobs"]["scan"]):
        assert "default" not in scope["parameters"]["runner-image"]
    gcb = yaml.safe_load(_read("deploy/ci/google-cloud-build/cloudbuild.yaml"))
    step = gcb["steps"][0]
    assert step["name"] == "${_OW_RUNNER_IMAGE}"
    assert "OW_RUNNER_IMAGE=${_OW_RUNNER_IMAGE}" in step["env"]


def test_the_bitbucket_pipe_and_its_example_name_a_digest():
    yaml = _yaml()
    pipe = yaml.safe_load(_read("deploy/ci/bitbucket/pipe.yml"))
    example = yaml.safe_load(_read("deploy/ci/bitbucket/bitbucket-pipelines.yml"))
    ref = example["pipelines"]["default"][0]["step"]["script"][0]["pipe"]
    assert ref.startswith("docker://")
    for image in (pipe["image"], ref[len("docker://"):]):
        assert R.PINNED_IMAGE.match(image), image
    assert "placeholder" in _read("deploy/ci/bitbucket/pipe.yml")


@pytest.mark.parametrize("platform,rel", list(_executable_files()))
def test_no_wrapper_names_a_movable_image(platform, rel):
    """No `:latest`, and no default runner image at all: MonitorCloud publishes no image, so
    every reference is the operator's own build, given as an input (decision D27)."""
    text = _read(rel)
    assert not re.search(r":latest\b", text), rel
    for m in re.finditer(r"[\w.-]+\.[\w.-]+/[\w./-]*overwatch-scan(?![\w-])([@:][^\s\"']*)?", text):
        ref = m.group(0)
        assert "@sha256:" in ref, f"{rel}: {ref} is not pinned by digest"


# ═══════════════════════════════════════════════════════════════════════════════
#  Egress: nothing beyond the runner's own
# ═══════════════════════════════════════════════════════════════════════════════
_EXAMPLE_HOSTS = {"overwatch.example.internal"}
_FETCHERS = ("curl", "wget", "pip install", "pip3 install", "apt-get", "apk add", "npm ",
             "git clone", "Invoke-WebRequest", "iwr ", "docker pull", "gcloud ", "az ")


@pytest.mark.parametrize("platform,rel", list(_executable_files()))
def test_no_wrapper_adds_egress(platform, rel):
    """The runner's egress is one POST per document to the operator's hub plus its engines'
    (NETWORK.md, Plane B). A wrapper adds none: no URL but documentation placeholders, and
    no downloader. The platform pulling the runner image from the operator's registry is
    the only network act of its own, and CodeBuild's ECR login is that act."""
    text = _read(rel)
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", text))
    assert hosts <= _EXAMPLE_HOSTS, f"{rel}: hosts {hosts - _EXAMPLE_HOSTS}"
    code = "\n".join(ln for _, ln in _code_lines(rel))
    for f in _FETCHERS:
        assert f not in code, f"{rel}: {f!r}"
    if platform != "aws-codebuild":
        assert "aws " not in code, rel


def test_every_variable_a_wrapper_sets_is_one_the_runner_reads(sandbox, tmp_path):
    """A misspelt variable (OW_ACCOUNT_ID) is a setting silently not applied."""
    runner = _runner_env_names()
    repo = _tree(str(tmp_path / "checkout"))
    for platform in PLATFORMS:
        rendered = RENDER[platform](_scenario(HUB_PLACEHOLDER, "", ""), _secrets(sandbox, repo))
        names = {k for k in rendered["env"] if k.startswith("OW_")}
        stray = names - runner - WRAPPER_ONLY_ENV - {"OW_TOKEN", "OW_SECRET_SALT"}
        assert not stray, f"{platform} sets {stray}, which the runner never reads"
    canon = _canonical()
    passed = set(re.findall(r"-e (OW_[A-Z_]+)\b", canon))
    assert passed - {"OW_TOKEN", "OW_SECRET_SALT"} <= runner


def test_the_runner_documents_every_variable_it_reads():
    readme = _read("deploy/scan-runner/README.md")
    missing = sorted(n for n in _runner_env_names() if f"`{n}`" not in readme)
    assert not missing, f"deploy/scan-runner/README.md does not document {missing}"


def test_network_md_declares_the_ci_wrappers_and_their_one_network_act():
    net = _read("NETWORK.md")
    row = next((ln for ln in net.splitlines() if ln.startswith("| Plane B (CI) |")), "")
    assert "deploy/ci/" in row and "none of their own" in row and "ECR" in row


def test_no_readme_advises_tolerating_exit_1():
    """D5 gives a breach precedence over incompleteness, so a run that found something and
    failed to deliver exits 1 (tests/test_scan_runner.py pins it). Advice to allow exit 1
    'to tolerate findings' would pass that run; every README says fail-on none instead."""
    for p in PLATFORMS:
        for f in WRAPPERS[p][1]:
            if not f.endswith("README.md"):
                continue
            text = _read(f)
            for advice in ("allow exit `1`", "tolerate findings only", "only for exit 1"):
                assert advice not in text, f"{f}: {advice!r}"
    top = _read("deploy/ci/README.md")
    assert "set `fail-on` to `none`. Do not allow exit `1`." in top


# ═══════════════════════════════════════════════════════════════════════════════
#  Cross-checks: MonitorCloud's own pipeline auditor (P1.7) over the templates it reads
# ═══════════════════════════════════════════════════════════════════════════════
def test_the_pipeline_auditor_finds_nothing_in_the_templates_it_understands():
    pytest.importorskip("yaml")
    gl = _read("deploy/ci/gitlab/templates/overwatch-scan.yml").split("\n---\n", 1)[1]
    assert PA.audit_gitlab_ci(gl, "deploy/ci/gitlab/templates/overwatch-scan.yml") == []
    groovy = _read("deploy/ci/jenkins/vars/overwatchScan.groovy")
    assert PA.audit_jenkinsfile(groovy, "deploy/ci/jenkins/vars/overwatchScan.groovy") == []
    action = _read(".github/actions/overwatch-scan/action.yml")
    assert PA.audit_github_action(action, ".github/actions/overwatch-scan/action.yml") == []


def test_every_value_reaches_the_shell_through_the_environment_never_the_script():
    """The pipeline auditor's GHA-02 and JK-01 in one rule: a value spliced into script
    source can inject commands; a value expanded from the environment cannot."""
    yaml = _yaml()
    action = yaml.safe_load(_read(".github/actions/overwatch-scan/action.yml"))
    assert "inputs." not in action["runs"]["steps"][0]["run"]
    _, body = _read("deploy/ci/gitlab/templates/overwatch-scan.yml").split("\n---\n", 1)
    job = yaml.safe_load(re.sub(r"\$\[\[[^\]]*\]\]", "x", body))["overwatch-scan"]
    raw_job = body[body.index("script:"):body.index("artifacts:")]
    assert "$[[" not in raw_job
    ado = yaml.safe_load(_read("deploy/ci/azure-devops/overwatch-scan.yml"))
    assert "${{" not in ado["steps"][0]["bash"]
    orb = yaml.safe_load(_read("deploy/ci/circleci/orb.yml"))
    assert "<<" not in orb["commands"]["scan"]["steps"][0]["run"]["command"]
    h = yaml.safe_load(_read("deploy/ci/harness/overwatch-scan-step.yaml"))
    assert "<+" not in h["template"]["spec"]["spec"]["command"]
    groovy = _read("deploy/ci/jenkins/vars/overwatchScan.groovy")
    assert re.search(r"sh\(script: '[^'$]*\$OW_DOCKER_RUN[^']*'", groovy)
    assert job["script"] and job["image"]["entrypoint"] == [""]
