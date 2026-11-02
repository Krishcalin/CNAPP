"""The estate job at scale (Platform slice of docs/MULTICLOUD_ROADMAP.md, and its Azure GA
gate: "the 1M-node budget is met").

The pipeline is the hub's own: per-account payloads stored through ``BackendResultStore``
(so the graphs land as rows), then the estate computed from those rows in a fresh process,
as the worker does, and checked against the synthetic estate's ground truth — every planted
cross-account path, and nothing else, with the search complete.

The 1M-node run takes minutes, so it is opt-in: ``CNAPP_PERF=1``. The smaller one runs
always. The budget and the measured numbers are recorded in the roadmap.
"""
import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _estate_bench as B                                                # noqa: E402

#: The budget for ~1M nodes: the estate job computed from stored rows, in its own process.
#: Measured 2026-11-02 on the development laptop: 1,011,710 nodes, 1,103,409 edges, 1,500
#: accounts, 71 s and 1,821 MB peak (and 3,158 s before the hub edges were bucketed once).
#: The budget leaves room for a slower or busier machine and still catches a regression.
BUDGET_SECONDS = 180
BUDGET_PEAK_MB = 3072


def _run(tmp_path, **size):
    db = str(tmp_path / "estate.db")
    built = B.build(db, seed=7, **size)
    proc = subprocess.run([sys.executable, os.path.join(HERE, "_estate_bench.py"), db],
                          capture_output=True, text=True, timeout=3600)
    assert proc.returncode == 0, proc.stderr[-2000:]
    return built, json.loads(proc.stdout.strip().splitlines()[-1])


def test_the_stored_estate_yields_every_cross_account_path_and_nothing_else(tmp_path):
    built, got = _run(tmp_path, accounts=120, planted=1200, decoys=1200)
    assert built["nodes"] > 10_000
    assert got["coverage"]["complete"] is True
    assert got["accounts"] == 120
    assert got["paths"] == built["expected"]
    assert built["expected"], "the estate plants cross-account paths to find"


@pytest.mark.skipif(not os.environ.get("CNAPP_PERF"),
                    reason="set CNAPP_PERF=1 to run the 1M-node budget (minutes)")
def test_the_one_million_node_estate_meets_its_budget(tmp_path):
    built, got = _run(tmp_path, accounts=1500, planted=93_000, decoys=93_000)
    print(f"\nestate: {built['nodes']} nodes, {built['edges']} edges, {built['accounts']} "
          f"accounts, stored in {built['store_seconds']} s; job: {got['seconds']} s, "
          f"peak {got['peak_mb']} MB, {len(got['paths'])} cross-account paths")
    assert built["nodes"] >= 1_000_000
    assert got["coverage"]["complete"] is True
    assert got["paths"] == built["expected"]
    assert got["seconds"] <= BUDGET_SECONDS
    assert got["peak_mb"] <= BUDGET_PEAK_MB
