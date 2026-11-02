"""The materialised estate in the hub (Platform slice): served warm, never stale.

What these pin:
  * a second request is served from the materialised estate, without recomputing;
  * any change to an input — a rescan with a different graph, an account leaving or
    joining — recomputes it, and a rescan that changed nothing does not;
  * a hub upgraded from before graph rows (payloads, no rows), and a payload written
    straight into scan_results (the demo seeder), are read correctly, not as unscanned
    or as an older scan;
  * a scan stored by the worker requests its workspace's estate, and the scheduler tick
    computes it, so the page finds it warm; a failed computation is recorded, not fatal;
  * the cross-account filter runs before the cap, and the cap is declared.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import test_crossaccount as X                                            # noqa: E402
from engine import cnapp_correlate as C                                  # noqa: E402
from hub import cnapp_estate as ES                                       # noqa: E402


def _svc(graphs, *, backend=False):
    """test_crossaccount's hub, optionally on the backend result store."""
    svc = X._svc_with(graphs)
    if backend:
        from hub.cnapp_service import BackendResultStore
        store = BackendResultStore(svc.registry._be)
        for acct, gd in graphs.items():
            store.put(acct, {"account": acct, "graph_full": gd, "attack_paths": [],
                             "finding_catalog": [], "results": []})
        svc.results = store
    return svc


def _counting(svc):
    calls = []
    real = svc._aws_estate_view

    def counted(graphs):
        calls.append(sorted(graphs))
        return real(graphs)
    svc._aws_estate_view = counted
    return calls


def _payload(acct, gd):
    return {"account": acct, "graph_full": gd, "attack_paths": [], "finding_catalog": [],
            "results": []}


GRAPHS = {X.DEV: X._dev_graph(), X.PROD: X._prod_graph()}


# ── served warm, never stale ─────────────────────────────────────────────────
@pytest.mark.parametrize("backend", [False, True], ids=["memory", "backend"])
def test_a_second_request_is_served_from_the_materialised_estate(backend):
    svc = _svc(GRAPHS, backend=backend)
    calls = _counting(svc)
    first = svc.org_attack_paths()
    second = svc.org_attack_paths()
    assert len(calls) == 1 and first == second and first["paths"]
    assert first["computed_at"] == 5000


@pytest.mark.parametrize("backend", [False, True], ids=["memory", "backend"])
def test_a_rescan_with_a_different_graph_recomputes(backend):
    svc = _svc(GRAPHS, backend=backend)
    calls = _counting(svc)
    assert svc.org_attack_paths()["paths"]
    cut = json.loads(json.dumps(X._prod_graph()))
    cut["edges"] = [e for e in cut["edges"] if e["kind"] != "CAN_ASSUME"]
    svc.results.put(X.PROD, _payload(X.PROD, cut))
    after = svc.org_attack_paths()
    assert len(calls) == 2 and after["paths"] == [], "the trust is gone, so is the path"


@pytest.mark.parametrize("backend", [False, True], ids=["memory", "backend"])
def test_a_rescan_that_changed_nothing_is_still_served_warm(backend):
    svc = _svc(GRAPHS, backend=backend)
    calls = _counting(svc)
    svc.org_attack_paths()
    svc.results.put(X.PROD, _payload(X.PROD, X._prod_graph()))
    svc.org_attack_paths()
    assert len(calls) == 1


def test_an_account_leaving_the_estate_recomputes_it():
    svc = _svc(GRAPHS)
    calls = _counting(svc)
    assert svc.org_attack_paths()["paths"]
    svc.registry.set_onboarding_status(X.PROD, "disabled", 6000)
    out = svc.org_attack_paths()
    assert len(calls) == 2 and out["paths"] == [] and "two scanned" in out["note"]


def test_force_recomputes_regardless():
    svc = _svc(GRAPHS)
    calls = _counting(svc)
    svc.estate()
    svc.estate(force=True)
    assert len(calls) == 2


# ── hubs that already hold payloads ──────────────────────────────────────────
def test_a_hub_upgraded_from_before_graph_rows_reads_its_payloads():
    """At v29 there were payloads and no rows; the first estate read writes them."""
    svc = _svc(GRAPHS, backend=True)
    be = svc.registry._be
    for t in ("graph_nodes", "graph_edges", "graph_scopes"):
        be.execute(f"DELETE FROM {t}")
    out = svc.org_attack_paths()
    assert out["paths"] and sorted(out["accounts"]) == sorted(GRAPHS)
    assert set(svc.results.graph_versions(list(GRAPHS))) == set(GRAPHS)


def test_a_payload_written_straight_into_scan_results_is_not_read_as_an_older_scan():
    """The demo seeder writes scan_results with SQL, not through the store."""
    svc = _svc(GRAPHS, backend=True)
    be = svc.registry._be
    assert svc.org_attack_paths()["paths"]
    cut = json.loads(json.dumps(X._prod_graph()))
    cut["edges"] = [e for e in cut["edges"] if e["kind"] != "CAN_ASSUME"]
    be.execute("UPDATE scan_results SET payload_json=?, updated_at=updated_at+7 WHERE "
               "account_id=?", (json.dumps(_payload(X.PROD, cut)), X.PROD))
    assert svc.org_attack_paths()["paths"] == []


# ── the worker keeps it warm ─────────────────────────────────────────────────
def test_the_scheduler_tick_computes_the_estate_a_scan_changed():
    from hub import cnapp_worker
    import test_cross_cloud_paths as CC
    svc, client = CC._hub()
    CC._connect_cluster(client)
    CC._connect_azure(client)
    for scope in (CC.CLUSTER_SCOPE, CC.A.SCOPE):
        client("ws-a").post(f"/scopes/{scope}/scans")
    out = cnapp_worker.scheduler_tick(svc)
    assert {e["workspace_id"] for e in out["estates"]} == {"ws-a", ES.ALL}
    assert all(e["status"] == "done" for e in out["estates"])
    # warm: serving it must not compute it again
    svc._cross_cloud_view = lambda parts: pytest.fail("the warm estate was recomputed")
    (path,) = CC._paths(client)["paths"]
    assert path["nodes"][0] == CC.POD_NODE


def test_a_failed_estate_is_recorded_and_the_tick_goes_on():
    from hub import cnapp_worker
    svc = _svc(GRAPHS)
    svc.request_estate(X.PROD)

    def boom(graphs):
        raise MemoryError("the estate did not fit")
    svc._aws_estate_view = boom
    out = cnapp_worker.scheduler_tick(svc)
    (e,) = out["estates"]
    assert e["status"] == "error" and "MemoryError" in e["error"]
    assert svc.estate_store.job(ES.ALL)["status"] == "error"


def test_a_scan_requests_the_estate_of_its_own_workspace():
    import test_cross_cloud_paths as CC
    svc, client = CC._hub()
    CC._connect_cluster(client)
    svc.request_estate(CC.CLUSTER_SCOPE)
    assert svc.estate_store.job("ws-a")["status"] == "queued"
    assert svc.estate_store.job(ES.ALL)["status"] == "queued"
    assert svc.estate_store.job("ws-b") is None


def test_a_request_never_fails_the_scan_that_stored_it(monkeypatch):
    from hub import cnapp_worker
    svc = _svc(GRAPHS)
    monkeypatch.setattr(svc, "request_estate",
                        lambda k: (_ for _ in ()).throw(RuntimeError("estate store down")))
    cnapp_worker._request_estate(svc, X.PROD)          # must not raise


# ── what the view says about itself ──────────────────────────────────────────
def test_the_cross_account_filter_runs_before_the_cap(monkeypatch):
    """Before, the cap took the top N of ALL paths and then kept the cross-account ones,
    so single-account paths could crowd every cross-account path out of it."""
    dev = json.loads(json.dumps(X._dev_graph()))
    dev["nodes"].append({"id": "arn:aws:s3:::dev-crown", "kind": "S3Bucket",
                         "crown_jewel": True, "public": True})
    dev["edges"].append({"source": "internet", "target": "arn:aws:s3:::dev-crown",
                         "kind": "EXPOSED_TO", "conditioned": False})
    monkeypatch.setattr(C, "TOP_N", 1)
    svc = _svc({X.DEV: dev, X.PROD: X._prod_graph()})
    out = svc.org_attack_paths()
    assert out["paths"], "the cross-account path survives a cap of one"
    p = out["paths"][0]
    assert X.DEV_INST in p["nodes"] and X.PROD_BUCKET in p["nodes"]
    assert out["paths_total"] >= 1 and out["paths_truncated"] == (out["paths_total"] > 1)


def test_the_view_says_when_its_search_was_cut_short(monkeypatch):
    monkeypatch.setattr(C, "STEP_BUDGET", 1)
    out = _svc(GRAPHS).org_attack_paths()
    assert out["coverage"]["complete"] is False
    assert out["coverage"]["truncated_components"] >= 1


def test_a_complete_search_says_so():
    out = _svc(GRAPHS).org_attack_paths()
    assert out["coverage"]["complete"] is True and out["coverage"]["searched"] >= 1
