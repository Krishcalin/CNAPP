"""P5.3 — the CI path: the overwatch-scan runner's ``model-scan`` engine.

``--models DIR`` runs ``engine/cnapp_modelscan.py`` by path (``python3 -I``), exactly as
the pipeline auditor runs, over a model or artefact directory, and posts its SARIF to the
hub's existing SAST lane. These hold that:

  * the engine runs only when asked (a repository scan is unchanged without ``--models``);
  * its command line is an argument list running the file by path in isolated mode, and
    the real file, run that way through the runner's own process seam, works;
  * a finding gates ``--fail-on``, and a model that was not fully evaluated makes the run
    INCOMPLETE (exit 2), never a pass;
  * the posted document lands in the hub's SAST lane with its CWE, and a gap is recorded
    as INCOMPLETE in the ingest ledger;
  * the image stages the file.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _model_fixtures as F  # noqa: E402
from engine import cnapp_modelscan as MS  # noqa: E402
from engine import cnapp_scan_runner as R  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "deploy", "scan-runner", "rules")
ACCOUNT = "123456789012"
TOKEN = "ow-ingest-TEST-TOKEN-7f3a9c1e5b"


def _models(tmp_path, *files):
    d = tmp_path / "models"
    d.mkdir()
    for name, data in files:
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return str(d)


class InProcess:
    """The exec seam: runs the in-repo model scanner for real, in process, writing where
    the runner asked (its argv is ``python -I <path> DIR --sarif OUT --fail-on SEV``)."""

    def __init__(self):
        self.calls = []

    def __call__(self, engine, argv, *, timeout, env, out):
        self.calls.append((engine, list(argv)))
        assert engine == "model-scan", engine
        with contextlib.redirect_stdout(io.StringIO()):
            rc = MS.main(argv[3:])
        return R.ExecResult(rc)


def _run(args, fake=None, post=None):
    fake = fake or InProcess()
    env = {"OW_TOKEN": TOKEN, "PATH": os.environ.get("PATH", "")}
    kw = {"post": post} if post else {}
    return R.main([*args, "--rules-dir", RULES], execute=fake, environ=env, **kw), fake


# ── selection and command line ──────────────────────────────────────────────
def test_the_engine_runs_only_when_asked():
    names = [e.name for e in R.select_engines("/src", True, [], [])]
    assert "model-scan" not in names
    names = [e.name for e in R.select_engines("/src", False, [], [], "/models")]
    assert names[-1] == "model-scan"
    assert [e.name for e in R.select_engines(None, False, [], [], "/models")] == ["model-scan"]
    assert R.select_engines("/src", False, ["model-scan"], []) == []


def test_the_command_line_runs_the_file_by_path_isolated():
    spec = next(e for e in R.ENGINES if e.name == "model-scan")
    assert (spec.tool, spec.binary, spec.mode, spec.output) == \
        ("overwatch-modelscan", "python3", "models", "sarif")
    ctx = R.RunContext(target=None, image=None, image_archive=None, work="/w",
                       rules_dir="/r", models="/models", modelscan="/opt/overwatch/m.py")
    assert R.engine_argv(spec, ctx, "/w/o") == [
        sys.executable, "-I", "/opt/overwatch/m.py", "/models", "--sarif", "/w/o",
        "--fail-on", "CRITICAL"]


# ── end to end ──────────────────────────────────────────────────────────────
def test_models_alone_are_a_complete_run(tmp_path, capsys):
    d = _models(tmp_path, ("ok.safetensors", F.safetensors()), ("ok.pt", F.torch_zip(
        F.torch_data_pkl())), ("README.md", b"x"))
    out = tmp_path / "out"
    rc, fake = _run(["--models", d, "--out", str(out)])
    assert rc == R.EXIT_OK, capsys.readouterr().err
    assert [c[0] for c in fake.calls] == ["model-scan"]
    doc = json.loads((out / "model-scan.sarif.json").read_text())
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "overwatch-modelscan"
    assert run["invocations"][0]["executionSuccessful"] is True
    assert {r["ruleId"] for r in run["results"]} == {"OW-MDL-17"}
    summary = json.loads(capsys.readouterr().out)
    assert summary["complete"] is True


def test_a_malicious_model_gates_the_build_with_a_relative_location(tmp_path, capsys):
    d = _models(tmp_path, ("sub/evil.pkl", F.evil_system()))
    out = tmp_path / "out"
    rc, _ = _run(["--models", d, "--out", str(out), "--fail-on", "HIGH"])
    assert rc == R.EXIT_FINDINGS
    doc = json.loads((out / "model-scan.sarif.json").read_text())
    res = doc["runs"][0]["results"][0]
    assert res["ruleId"] == "OW-MDL-01" and res["properties"]["severity"] == "CRITICAL"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "sub/evil.pkl"
    assert not os.path.exists(F.MARKER)
    capsys.readouterr()


def test_a_model_not_fully_evaluated_is_an_incomplete_run(tmp_path, capsys):
    d = _models(tmp_path, ("legacy.h5", F.fake_h5(F.keras_config([F.DENSE]))))
    out = tmp_path / "out"
    rc, _ = _run(["--models", d, "--out", str(out)])
    assert rc == R.EXIT_INCOMPLETE
    doc = json.loads((out / "model-scan.sarif.json").read_text())
    inv = doc["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert any("HDF5" in n["message"]["text"] for n in inv["toolExecutionNotifications"])
    capsys.readouterr()


def test_a_missing_models_path_is_a_configuration_error(tmp_path, capsys):
    rc, fake = _run(["--models", str(tmp_path / "nope"), "--out", str(tmp_path)])
    assert rc == R.EXIT_INCOMPLETE and not fake.calls
    assert "does not exist" in capsys.readouterr().err


def test_the_real_engine_runs_through_the_runners_process_seam(tmp_path):
    """No fake: the runner's own _default_exec starts the real file by path under -I,
    with the runner's scrubbed environment, and it writes SARIF the runner can read."""
    d = _models(tmp_path, ("evil.pkl", F.evil_open()))
    out = str(tmp_path / "o.sarif")
    ctx = R.RunContext(target=None, image=None, image_archive=None, work=str(tmp_path),
                       rules_dir=RULES, models=d,
                       modelscan=os.path.join(ROOT, "engine", "cnapp_modelscan.py"))
    spec = next(e for e in R.ENGINES if e.name == "model-scan")
    env = R.engine_env({"PATH": os.environ.get("PATH", ""), "OW_TOKEN": TOKEN})
    res = R._default_exec("model-scan", R.engine_argv(spec, ctx, out), timeout=120, env=env,
                          out=out)
    assert res.returncode == 1 and not res.missing and not res.timed_out, res.stderr_tail
    doc = R.normalise_sarif(json.loads(open(out, encoding="utf-8").read()),
                            tool=spec.tool, root=d, engine=spec.name)
    assert doc["runs"][0]["results"][0]["ruleId"] == "OW-MDL-01"
    assert not os.path.exists(tmp_path / F.MARKER) and not os.path.exists(F.MARKER)


# ── the hub ─────────────────────────────────────────────────────────────────
def _svc():
    from store import aws_state
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(ACCOUNT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCOUNT, "active", 1000)
    return PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        vuln_bundle={"records": [], "epss": {}, "kev": set(), "exploits": set()},
        clock=lambda: 5000), reg


def test_the_posted_documents_land_in_the_sast_lane(tmp_path, capsys):
    posted = []

    def post(url, body, headers, *, timeout, cafile):
        posted.append(json.loads(body))
        return 200, b"{}"
    d = _models(tmp_path, ("evil.pkl", F.evil_system()), ("ssti.gguf", F.gguf(
        [("tokenizer.chat_template", "str", F.SSTI_TEMPLATE)])))
    rc, _ = _run(["--models", d, "--hub-url", "https://hub.overwatch.local",
                  "--account-id", ACCOUNT], post=post)
    assert rc == R.EXIT_OK
    (body,) = posted
    assert body["source_tool"] == "overwatch-modelscan"
    svc, _ = _svc()
    r = svc.ingest_document(ACCOUNT, doc=body["doc"], source_tool=body["source_tool"])
    assert r["lane"] == "sast" and r["complete"] is True
    rows = [x for x in svc.get_sast_findings(ACCOUNT) if x["source_tool"] == "overwatch-modelscan"]
    assert {x["rule_id"] for x in rows} >= {"OW-MDL-01", "OW-MDL-13"}
    assert {x["cwe"] for x in rows} >= {"CWE-502", "CWE-1336"}
    capsys.readouterr()


def test_a_gap_is_recorded_as_incomplete_by_the_hub(tmp_path, capsys):
    posted = []

    def post(url, body, headers, *, timeout, cafile):
        posted.append(json.loads(body))
        return 200, b"{}"
    d = _models(tmp_path, ("w.h5", F.fake_h5(None)))
    rc, _ = _run(["--models", d, "--hub-url", "https://hub.overwatch.local",
                  "--account-id", ACCOUNT], post=post)
    assert rc == R.EXIT_INCOMPLETE
    svc, reg = _svc()
    r = svc.ingest_document(ACCOUNT, doc=posted[0]["doc"], source_tool="overwatch-modelscan")
    assert r["complete"] is False and "HDF5" in " ".join(r["coverage_gaps"])
    capsys.readouterr()


def test_the_hub_routes_the_tool_to_the_sast_lane():
    from engine import aws_ingest
    assert aws_ingest._is_sast_tool("overwatch-modelscan")
    assert not aws_ingest.is_secret_tool("overwatch-modelscan")


# ── the image ───────────────────────────────────────────────────────────────
def _read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as fh:
        return fh.read()


def test_the_image_stages_the_model_scanner_and_documents_it():
    build = _read("deploy", "scan-runner", "build.sh")
    assert "engine/cnapp_modelscan.py" in build
    readme = _read("deploy", "scan-runner", "README.md")
    assert "--models" in readme and "model-scan" in readme
    assert "cnapp_modelscan.py" in _read("docs", "SCAN_RUNNER_LICENSES.md")


def test_list_engines_names_it(capsys):
    assert R.main(["--list-engines"]) == R.EXIT_OK
    assert "model-scan" in capsys.readouterr().out
