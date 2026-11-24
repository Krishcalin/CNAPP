"""The overwatch-scan image's supply chain, read from the files that define it.

Plane B's rule (docs/ACCUKNOX_PARITY_PLAN.md §4): engines are pinned, open source and
checksum-verified, and the R-89 lesson applies: never pipe a mutable script into a shell.
These hold that true of deploy/scan-runner without building anything:

  * every artefact is pinned by an exact version, an https URL and a sha256, and has a
    row in docs/SCAN_RUNNER_LICENSES.md;
  * the base image is pinned by digest, the build verifies every artefact BEFORE it
    unpacks or makes anything executable, and installs nothing from an index;
  * nothing in the directory pipes into a shell;
  * the Opengrep rules are MonitorCloud's own (the Semgrep rules may not ship) and each one
    names its CWE;
  * the orchestrator's engines and the lock agree.
"""
from __future__ import annotations

import os
import re

import pytest

import _os_caps as OSC
from engine import cnapp_scan_runner as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIR = os.path.join(ROOT, "deploy", "scan-runner")


def _read(*p):
    with open(os.path.join(*p), encoding="utf-8") as fh:
        return fh.read()


def _lock():
    rows = []
    for line in _read(DIR, "engines.lock").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        rows.append(line.split())
    return rows


def test_every_artefact_is_pinned_by_version_https_and_sha256():
    rows = _lock()
    assert rows, "engines.lock is empty"
    names = set()
    for row in rows:
        assert len(row) == 6, row
        name, version, kind, sha, fname, url = row
        assert name not in names, f"{name} pinned twice"
        names.add(name)
        assert re.fullmatch(r"\d+\.\d+\.\d+", version), f"{name}: '{version}' is not exact"
        assert kind in {"binary", "tar.gz", "zip", "wheel", "license"}, row
        assert re.fullmatch(r"[0-9a-f]{64}", sha), f"{name}: sha256 malformed"
        assert url.startswith("https://"), f"{name}: not https"
        assert version in url, f"{name}: the URL does not name the pinned version"
        if kind != "license":
            assert url.rsplit("/", 1)[-1] == fname, f"{name}: file name and URL disagree"
        assert "latest" not in url and "/main/" not in url and "/master/" not in url


def test_every_engine_the_runner_starts_is_pinned_and_licensed():
    pinned = {r[0]: r[1] for r in _lock()}
    licences = _read(ROOT, "docs", "SCAN_RUNNER_LICENSES.md")
    binaries = {e.binary for e in R.ENGINES if e.binary and e.binary != "python3"}
    assert binaries == {"gitleaks", "opengrep", "trivy", "checkov", "syft"}
    for b in binaries | {"pyyaml"}:
        assert b in pinned, f"{b} is started by the runner but not pinned"
    for name, version in pinned.items():
        if name.endswith("-license"):
            continue
        row = next((ln for ln in licences.splitlines()
                    if ln.startswith("| ") and name.lower() in ln.lower()), None)
        assert row, f"{name} has no row in docs/SCAN_RUNNER_LICENSES.md"
        assert version in row, f"{name}: the licence row does not name pinned version {version}"
    for decision in ("Semgrep Rules License", "Commons Clause", "KICS",
                     "MonitorCloud-authored rules only", "Written offer"):
        assert decision in licences, decision


def test_every_copyleft_engine_ships_its_licence_text():
    pinned = {r[0] for r in _lock()}
    assert {"opengrep-license", "checkov-license", "pyyaml-license"} <= pinned
    docker = _read(DIR, "Dockerfile")
    for tarball_licence in ("gitleaks-LICENSE", "trivy-LICENSE", "syft-LICENSE"):
        assert tarball_licence in docker


def test_the_dockerfile_pins_the_base_and_verifies_before_it_unpacks():
    docker = _read(DIR, "Dockerfile")
    m = re.search(r"^ARG BASE_IMAGE=(\S+)$", docker, re.M)
    assert m and re.search(r"@sha256:[0-9a-f]{64}$", m.group(1)), "base image not pinned by digest"
    froms = re.findall(r"^FROM\s+(\S+)", docker, re.M)
    assert froms and all(f == "${BASE_IMAGE}" for f in froms), froms
    assert not re.search(r"^#\s*syntax=", docker, re.M), \
        "a syntax directive makes BuildKit fetch a frontend image; the offline build cannot"
    verify = docker.index("sha256sum --check --strict")
    for unpack in ("tar -x", "zipfile", "chmod 0755", "pip install"):
        assert docker.index(unpack) > verify, f"{unpack!r} runs before the checksum check"
    assert "--no-index" in docker and "--no-deps" in docker
    instructions = "\n".join(ln for ln in docker.splitlines() if not ln.lstrip().startswith("#"))
    for banned in ("curl", "wget", "apt-get", "apk add", "ADD http", "git clone"):
        assert banned not in instructions, f"the image build must not fetch anything ({banned})"
    assert re.search(r"^USER overwatch$", docker, re.M), "the runner must not run as root"
    assert 'ENTRYPOINT ["/usr/local/bin/overwatch-scan"]' in docker


def test_the_image_has_no_default_command():
    """P1.2: a CI platform that starts the image with no arguments (a Bitbucket Pipe, a
    Cloud Build step whose args were lost) must reach the runner, which then reads its
    OW_* settings or exits 2. `CMD ["--help"]` printed the usage and exited 0 instead: a
    green build that scanned nothing. Setting ENTRYPOINT in the runtime stage also clears
    the CMD the base image declares, so none is inherited."""
    docker = _read(DIR, "Dockerfile")
    lines = [ln for ln in docker.splitlines() if ln and not ln.lstrip().startswith("#")]
    runtime = lines[max(i for i, ln in enumerate(lines) if ln.startswith("FROM ")):]
    assert not [ln for ln in runtime if re.match(r"^CMD\b", ln)], "the image must not set a CMD"
    assert any(ln.startswith("ENTRYPOINT ") for ln in runtime)


def test_every_pinned_artefact_is_the_one_the_dockerfile_installs():
    docker = _read(DIR, "Dockerfile")
    for name, version, kind, sha, fname, url in _lock():
        if kind == "wheel":
            assert f"{name}-{version}-" in docker, name
        else:
            assert fname in docker, f"{fname} is pinned but the Dockerfile never uses it"


def test_nothing_in_the_runner_directory_pipes_into_a_shell():
    """Every file that EXECUTES: the Dockerfile and the shell scripts. (A rule message that
    quotes `curl evil | sh` as the attack it detects is not one.)"""
    pipe = re.compile(r"\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b")
    seen = 0
    for dirpath, dirs, files in os.walk(DIR):
        dirs[:] = [d for d in dirs if d not in ("artefacts", "context")]
        for f in files:
            if not (f == "Dockerfile" or f.endswith(".sh")):
                continue
            seen += 1
            text = _read(dirpath, f)
            for i, line in enumerate(text.splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                assert not pipe.search(line), f"{f}:{i} pipes into a shell: {line.strip()}"
    assert seen == 4, "Dockerfile, entrypoint.sh, fetch_artefacts.sh, build.sh"


def test_the_fetch_script_fails_closed():
    fetch = _read(DIR, "fetch_artefacts.sh")
    assert "set -euo pipefail" in fetch
    assert "--proto '=https'" in fetch and "--proto-redir '=https'" in fetch
    assert fetch.index('[ "$got" != "$sha" ]') < fetch.index('mv "${TMP}/${file}"'), \
        "an artefact is moved into place before its checksum is compared"
    assert "MISMATCH" in fetch and "exit 1" in fetch


def test_the_build_script_stages_only_what_the_image_needs_and_can_build_offline():
    build = _read(DIR, "build.sh")
    assert "--network=none" in build
    assert "engine/cnapp_scan_runner.py" in build and "engine/cnapp_pipeline_audit.py" in build
    assert "missing artefact" in build                  # refuses to build without them
    gi = _read(DIR, ".gitignore")
    assert "artefacts/" in gi and "context/" in gi


def test_the_entrypoint_runs_the_orchestrator_isolated_and_private():
    ep = _read(DIR, "entrypoint.sh")
    assert "umask 077" in ep
    assert "exec python3 -I /opt/overwatch/cnapp_scan_runner.py" in ep


def test_gitleaks_runs_the_pinned_default_config_with_redaction():
    cfg = _read(DIR, "rules", "gitleaks", "overwatch.toml")
    assert re.search(r"^\[extend\]\s*\nuseDefault = true", cfg, re.M)
    assert "[[rules]]" not in cfg and "[allowlist" not in cfg.lower()


def _opengrep_rules():
    yaml = pytest.importorskip("yaml")
    path = os.path.join(DIR, "rules", "opengrep", "overwatch-sast.yaml")
    return _read(path), yaml.safe_load(_read(path))["rules"]


def test_the_opengrep_rules_are_overwatchs_own():
    text, rules = _opengrep_rules()
    assert "NOT derived from the Semgrep registry" in " ".join(text.replace("#", " ").split())
    assert len(rules) >= 10
    for low in ("semgrep.dev", "r2c", "semgrep-rules", "opengrep-rules"):
        body = text.split("rules:", 1)[1].lower()
        assert low not in body, f"a rule references {low}"
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    for r in rules:
        assert r["id"].startswith("overwatch."), r["id"]
        assert r["severity"] in ("ERROR", "WARNING", "INFO"), r["id"]
        assert re.fullmatch(r"CWE-\d+", r["metadata"]["cwe"]), r["id"]
        assert len(r["message"]) >= 60, f"{r['id']}: say how it is exploited"
        assert r["languages"], r["id"]


@OSC.POSIX_SCAN_RUNNER
def test_the_runner_never_points_opengrep_at_a_registry():
    ctx = R.RunContext(target="/src", image=None, image_archive=None, work="/w",
                       rules_dir="/opt/overwatch/rules")
    argv = R.engine_argv(next(e for e in R.ENGINES if e.name == "opengrep"), ctx, "/w/o")
    configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
    assert configs == ["/opt/overwatch/rules/opengrep"]
    assert not any(c in ("auto",) or c.startswith(("p/", "r/", "http")) for c in configs)


def test_the_build_inputs_are_pinned_to_lf_line_endings():
    """This repository is worked on with core.autocrlf=true. A CRLF checkout of these files
    would build an image whose entrypoint shebang ends in a CR, and a lock whose last field
    does; .gitattributes pins them."""
    attrs = _read(ROOT, ".gitattributes")
    for pattern in ("deploy/scan-runner/*.sh", "deploy/scan-runner/Dockerfile",
                    "deploy/scan-runner/engines.lock"):
        assert re.search(rf"^{re.escape(pattern)}\s+text eol=lf$", attrs, re.M), pattern
    for f in ("entrypoint.sh", "build.sh", "fetch_artefacts.sh", "Dockerfile", "engines.lock"):
        with open(os.path.join(DIR, f), "rb") as fh:
            assert b"\r" not in fh.read(), f
