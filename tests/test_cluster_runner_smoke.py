"""What running the in-cluster runner in a REAL cluster found, and the smoke run that proves it
again (deploy/cluster-runner/smoke.sh, .github/workflows/cluster-runner-smoke.yml).

Nothing here reaches a cluster or the network: the smoke run itself is CI's, on a path filter.
Pinned here, each one a defect the first real run (k3s v1.31.4, 2026-11-29) showed:

* a node scan that could not deliver waited a whole interval (a day) before trying again,
  while its pod stayed Running: it now retries after five minutes, doubling up to the interval;
* a node whose os-release names no distribution (k3s's node image) was reported as "no
  os-release was readable", which sends the operator after a permission that is not missing;
* ``GET /scopes/{uid}/k8s-runner`` showed a node whose scan read nothing as a bare
  ``reported: true`` with no gap: it now carries ``complete`` and what was ``unread``;

and the smoke harness itself: its hub launcher is deny-all for an unknown token and refuses to
start unarmed, the cluster image is pinned by digest, and the workflow is read-only, pinned
and runs when the runner changes.
"""
import os
import re
import stat
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "deploy", "cluster-runner"))

from engine import cnapp_cluster_runner as R                            # noqa: E402
from engine import k8s_runner                                           # noqa: E402
import smoke_hub                                                        # noqa: E402

SMOKE_SH = os.path.join(ROOT, "deploy", "cluster-runner", "smoke.sh")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "cluster-runner-smoke.yml")
DAY = 86400


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# ── the node scan retries a failed delivery soon ─────────────────────────────
def test_a_delivered_run_sleeps_the_interval_and_a_failed_one_backs_off_from_five_minutes():
    assert R.loop_delay(DAY, 0) == DAY
    assert [R.loop_delay(DAY, n) for n in (1, 2, 3, 4)] == [300, 600, 1200, 2400]
    assert R.loop_delay(DAY, 50) == DAY                 # never longer than the interval
    assert R.loop_delay(600, 3) == 600
    assert R.loop_delay(10, 0) == 300                   # the floor the loop always had


class _Stop(BaseException):
    """Ends the endless node loop from inside a fake run. A BaseException, so the loop's own
    ``except Exception`` (a run that raised is a failed run, not the end) cannot swallow it."""


_ARGV = ["node", "--loop", "--hub-url", "https://hub.example.internal",
         "--scope-uid", "k8s.cluster.6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b",
         "--node-name", "n1", "--host-ip", "10.0.0.11", "--interval", str(DAY)]


def _loop(monkeypatch, outcomes):
    """Run the node loop over ``outcomes`` and return the sleeps it asked for, jitter taken
    out. An outcome is ``"delivered"``, ``"incomplete"`` (delivered, but the node could not
    read everything), ``"undelivered"`` or an Exception the run raises."""
    sleeps, runs = [], iter(outcomes)

    def run_node(args, *, fs=None, hub=None):
        try:
            outcome = next(runs)
        except StopIteration:
            raise _Stop() from None
        if isinstance(outcome, Exception):
            raise outcome
        if outcome == "undelivered":
            hub.failures.append("node-n1.json: URLError: [Errno 113] No route to host")
        return R.EXIT_OK if outcome == "delivered" else R.EXIT_INCOMPLETE

    monkeypatch.setattr(R, "run_node", run_node)
    monkeypatch.setattr(R.random, "uniform", lambda a, b: 1.0)
    monkeypatch.setattr(R.time, "sleep", sleeps.append)
    monkeypatch.setenv("OW_TOKEN", "ow-ingest-token-9f8e7d6c5b4a")
    monkeypatch.setenv("OW_TOKEN_FILE", os.path.join(HERE, "no-such-token-file"))
    with pytest.raises(_Stop):
        R.main(_ARGV)
    return sleeps


def test_the_node_loop_retries_an_undelivered_run_in_minutes_not_a_day(monkeypatch, capsys):
    sleeps = _loop(monkeypatch, ["undelivered", "undelivered", RuntimeError("boom"),
                                 "delivered", "undelivered"])
    assert sleeps == [300, 600, 1200, DAY, 300]
    err = capsys.readouterr().err
    assert "not delivered 2 time(s) in a row; trying again in about 600 seconds" in err
    assert "ow-ingest-token" not in err


def test_a_run_that_delivered_an_incomplete_batch_is_not_retried_early(monkeypatch):
    """Incomplete is the node's state (a file it cannot read), not a delivery failure: the
    hub has the report and its gaps, and posting it again every five minutes changes nothing."""
    assert _loop(monkeypatch, ["incomplete", "incomplete"]) == [DAY, DAY]


# ── an os-release that names no distribution ─────────────────────────────────
def test_an_os_release_without_an_id_is_said_so_not_called_unreadable(tmp_path):
    h = tmp_path / "host"
    (h / "etc").mkdir(parents=True)
    (h / "etc" / "os-release").write_bytes(b'PRETTY_NAME="K3s v1.31.4+k3s1"\n')   # k3s's own
    os_fact, packages = R.node_packages(R.HostFS(str(h), dirs=["/etc"]))
    assert os_fact is None
    assert packages["state"] == "unread"                 # never an empty, clean inventory
    assert "names no distribution" in packages["reason"] and "no ID" in packages["reason"]
    assert "readable" not in packages["reason"]


def test_an_os_release_that_is_not_there_still_says_none_was_readable(tmp_path):
    h = tmp_path / "host"
    (h / "etc").mkdir(parents=True)
    _os, packages = R.node_packages(R.HostFS(str(h), dirs=["/etc"]))
    assert packages["state"] == "unread" and "no os-release was readable" in packages["reason"]


# ── the coverage route says when a node's report was incomplete ──────────────
def _node_report(*, complete, packages, images, kubelet):
    return k8s_runner.Report(
        kind="node", subject="n1", window_start=100, window_end=200, interval=DAY,
        complete=complete, node="10.0.0.11", received_at=1000,
        facts={"node": "n1", "packages": packages, "images": images,
               "cis": {"state": "read", "kubelet": kubelet}})


def _summary(node):
    cluster = k8s_runner.Report(
        kind="cluster", subject="cluster", window_start=100, window_end=200, interval=DAY,
        complete=True, received_at=1000,
        facts={"node_scan": True, "nodes": [{"name": "n1", "internal_ips": ["10.0.0.11"]}]})
    return k8s_runner.reports_summary(k8s_runner.assemble([cluster, node], now=1100))


def test_a_node_whose_scan_read_nothing_is_not_shown_as_a_bare_reported():
    """What the k3s run stored: the report arrived and was vouched for, and every part of
    it was unread. Before, the row was {"reported": true, "gap": ""} and nothing else."""
    row = _summary(_node_report(
        complete=False,
        packages={"state": "unread", "reason": "/etc/os-release names no distribution"},
        images={"state": "unread", "reason": "the content store could not be listed "
                                             "(/var/lib/rancher/k3s/agent: permission denied)"},
        kubelet={"config_state": "unreadable", "flags_state": "unreadable",
                 "reason": "/usr is outside the runner's host mounts"}))["nodes"][0]
    assert row["reported"] is True and row["gap"] == ""
    assert row["complete"] is False
    assert [u.split(":")[0] for u in row["unread"]] == [
        "packages", "images", "kubelet config", "kubelet flags"]
    assert "permission denied" in row["unread"][1]


def test_a_complete_node_report_lists_nothing_unread_and_images_off_is_not_a_gap():
    row = _summary(_node_report(
        complete=True, packages={"state": "read", "reason": ""},
        images={"state": "off", "reason": "nodeScan.images is false"},
        kubelet={"config_state": "found", "flags_state": "absent", "reason": ""}))["nodes"][0]
    assert row["complete"] is True and row["unread"] == []


def test_a_node_that_has_not_reported_has_no_completeness_to_show():
    cluster = k8s_runner.Report(
        kind="cluster", subject="cluster", window_start=100, window_end=200, interval=DAY,
        complete=True, received_at=1000,
        facts={"node_scan": True, "nodes": [{"name": "n1", "internal_ips": ["10.0.0.11"]}]})
    row = k8s_runner.reports_summary(k8s_runner.assemble([cluster], now=1100))["nodes"][0]
    assert row["reported"] is False and row["gap"]
    assert row["complete"] is None and row["unread"] == []


# ── the smoke hub launcher ───────────────────────────────────────────────────
_ENV = {"MC_SMOKE_ADMIN_TOKEN": "a" * 64, "MC_SMOKE_INGEST_TOKEN": "b" * 64,
        "MC_SMOKE_AUDITOR_TOKEN": "c" * 64}


def test_the_smoke_hub_maps_each_token_to_one_role_and_anything_else_to_nobody():
    tokens = smoke_hub.tokens_from_env(_ENV)
    assert smoke_hub.role_of("Bearer " + "b" * 64, tokens) == "ingest"
    assert smoke_hub.role_of("bearer " + "a" * 64, tokens) == "admin"
    for header in (None, "", "Bearer", "Bearer " + "d" * 64, "Basic " + "b" * 64, "b" * 64,
                   "Bearer " + "b" * 63):
        assert smoke_hub.role_of(header, tokens) is None, header


@pytest.mark.parametrize("env", [
    {**_ENV, "MC_SMOKE_INGEST_TOKEN": ""},
    {**_ENV, "MC_SMOKE_INGEST_TOKEN": "short"},
    {**_ENV, "MC_SMOKE_INGEST_TOKEN": "a" * 64},        # the admin's token again
])
def test_the_smoke_hub_refuses_a_missing_short_or_shared_token(env):
    with pytest.raises(ValueError):
        smoke_hub.tokens_from_env(env)


def test_the_smoke_hub_refuses_to_start_unarmed(monkeypatch):
    monkeypatch.delenv("MC_SMOKE_HUB", raising=False)
    for start in (smoke_hub.create_app, smoke_hub.build_service):
        with pytest.raises(RuntimeError, match="MC_SMOKE_HUB=1"):
            start()


def test_the_smoke_hubs_secret_file_round_trips_and_is_private(tmp_path):
    store = smoke_hub.FileSecrets(str(tmp_path / "secrets.json"))
    ref = store.write("k8s-abc", '{"token": "t"}')
    assert ref.startswith("secretsmanager://") and store.read(ref) == '{"token": "t"}'
    with pytest.raises(KeyError):
        store.read("secretsmanager://mc-smoke/another")
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600


# ── the script and the workflow ──────────────────────────────────────────────
def test_the_smoke_script_pins_its_images_by_digest_and_names_everything_mc_smoke():
    sh = _read(SMOKE_SH)
    for var in ("K3S_IMAGE", "HELM_IMAGE"):
        m = re.search(rf'^{var}="([^"]+)"$', sh, re.M)
        assert m and re.fullmatch(r"[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}", m.group(1)), var
    assert sh.startswith("#!/usr/bin/env bash\n") and "set -euo pipefail" in sh
    for var in ("NET", "HUB", "K3S", "RUNNER_IMAGE", "HUB_IMAGE_BUILT"):
        assert re.search(rf"^{var}=mc-smoke-", sh, re.M), var
    assert "trap cleanup EXIT" in sh and "docker rm -f -v" in sh
    # it publishes no host port (the hub and the cluster talk on their own network)
    assert not re.search(r"docker (run|create)[^\n]*\s(-p|--publish)\s", sh)


def test_the_smoke_script_installs_the_chart_and_the_reader_role_as_shipped():
    sh = _read(SMOKE_SH)
    assert '"$ROOT/deploy/kubernetes/overwatch-reader.yaml"' in sh
    assert "deploy/helm/overwatch-cluster-runner" in sh and '"$HERE/build.sh"' in sh
    # nothing in the chart is patched on the way in: values only
    assert "sed -i" not in sh and "kubectl patch" not in sh and "k patch" not in sh
    # the failure runs are asserted, not just run
    for needle in ("the hub answered HTTP 403", "NOT delivered", '"cluster":null',
                   "used but not granted", "granted but never used"):
        assert needle in sh, needle


def test_the_smoke_script_asserts_the_role_in_the_cluster_is_read_only():
    """Rule 1. The audit log shows what one run asked for; the ClusterRole the API server
    holds is what the runner COULD ask for. The script checks both, and asks the API server
    whether the runner's service account may write."""
    sh = _read(SMOKE_SH)
    assert 'k get clusterrole "${RELEASE}-overwatch-runner-cluster" -o json' in sh
    assert 'verbs <= {"get", "list", "watch"} and have == want' in sh
    assert 'k auth can-i $w --as="$SA_CLUSTER"' in sh
    for write in ("create pods", "delete pods", "update nodes", "create secrets"):
        assert f'"{write}"' in sh, write
    assert 'e.get("verb") not in ("get", "list")' in sh        # the audit log's own check


def test_the_charts_cluster_role_grants_read_verbs_only_and_exactly_the_runners_reads():
    """The same comparison the smoke run makes in the cluster, on the template, with no
    cluster: a verb added to rbac.yaml fails here before it is ever installed."""
    rbac = _read(os.path.join(ROOT, "deploy", "helm", "overwatch-cluster-runner",
                              "templates", "rbac.yaml"))
    role = rbac.split("kind: ClusterRole\n", 1)[1].split("\n---", 1)[0]
    verbs = {v for group in re.findall(r"verbs: \[([^\]]*)\]", role)
             for v in re.findall(r'"([^"]+)"', group)}
    assert verbs and verbs <= {"get", "list", "watch"}, verbs
    have = set()
    for rule in role.split("  - apiGroups: ")[1:]:
        lists = {k: re.findall(r'"([^"]*)"', v)
                 for k, v in re.findall(r"(\w+): \[([^\]]*)\]", "apiGroups: " + rule)}
        for v in lists["verbs"]:
            for g in lists["apiGroups"]:
                for r in lists["resources"]:
                    for n in lists.get("resourceNames") or [""]:
                        have.add((v, g, r, n))
    want = ({("list", g, r, "") for g, r, _p in R.READS.values()}
            | {("get", g, r, n) for g, r, n, _p in R.GETS})
    assert have == want


def test_the_workflow_is_read_only_pinned_and_runs_when_the_runner_changes():
    wf = _read(WORKFLOW)
    assert re.search(r"^permissions:\n  contents: read\n", wf, re.M)
    uses = re.findall(r"uses:\s*(\S+)", wf)
    assert uses and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert "workflow_dispatch" in wf and "runs-on: ubuntu-latest" in wf
    assert "deploy/cluster-runner/smoke.sh" in wf
    paths = re.findall(r'^\s+- "([^"]+)"$', wf, re.M)
    for needed in ("engine/cnapp_cluster_runner.py", "deploy/cluster-runner/**",
                   "deploy/helm/overwatch-cluster-runner/**", "hub/cnapp_k8s_runner.py",
                   ".github/workflows/cluster-runner-smoke.yml"):
        assert needed in paths, needed
    # a filter naming a file that no longer exists never errors: the job just stops running
    for p in paths:
        base = p.split("*")[0].rstrip("/")
        assert os.path.exists(os.path.join(ROOT, base)), p
    # the runner's whole import closure is on the filter
    with open(os.path.join(ROOT, "deploy", "cluster-runner", "modules.txt"), encoding="utf-8") as fh:
        mods = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    for mod in mods:
        assert f"engine/{mod}.py" in paths, mod
