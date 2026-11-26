"""One cluster's detail page, the workload hygiene checks, and connection history.

What must hold:

* K8S-WL-01..07 judge each app-namespace container (or pod) on the fields Kubernetes' Pod
  reference names, and pass a pod that sets them all.
* The detail page reads ONE stored scan and says when it was taken (``as_of``). A check
  the scan did not run says to scan again; one it could not evaluate says why; never 0.
* Each framework names its denominator: how many checks it maps, and how many of those
  failed, passed, were not evaluated or not established, so the counts add up.
* A connection's history records each change of status or health once, and nothing when
  nothing changed; another workspace cannot read it.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_k8s as F                                                    # noqa: E402
from engine import aws_checkdef as D, k8s_checks as K                    # noqa: E402
from test_clusters_fleet import ROOT, Hub                                # noqa: E402

WL = tuple(f"K8S-WL-0{i}" for i in range(1, 8))


def _good_pod():
    p = F.pod("good-7d9f8c6b5d-a", "app")
    c = p["spec"]["containers"][0]
    c.update(image="registry.example/app@sha256:" + "a" * 64,
             readinessProbe={"httpGet": {"path": "/ready", "port": 8080}},
             livenessProbe={"httpGet": {"path": "/live", "port": 8080}},
             resources={"limits": {"cpu": "500m", "memory": "256Mi"}})
    c["securityContext"]["readOnlyRootFilesystem"] = True
    p["metadata"]["ownerReferences"] = [{"kind": "ReplicaSet", "name": "good-7d9f8c6b5d",
                                         "controller": True}]
    return p


def _bad_pod():
    p = F.pod("bad", "app")
    p["spec"]["containers"][0]["image"] = "nginx"          # no tag: read as :latest
    return p


def _objects(*pods):
    return F.merge(F.builtins(), {"namespaces": [F.ns("app")], "pods": list(pods),
                                  "serviceaccounts": [F.sa("app", "app")]})


def _states(hub):
    return {r["check_id"]: r["status"] for r in hub.svc.results.get_latest(ROOT)["results"]
            if r["check_id"] in WL}


# ── the workload hygiene checks ──────────────────────────────────────────────
def test_a_pod_that_sets_every_field_passes_every_hygiene_check():
    hub = Hub(F.FakeApiServer(_objects(_good_pod())))
    hub.scan()
    assert _states(hub) == dict.fromkeys(WL, "PASS")


def test_a_bare_pod_fails_every_hygiene_check():
    hub = Hub(F.FakeApiServer(_objects(_bad_pod())))
    hub.scan()
    assert _states(hub) == dict.fromkeys(WL, "FAIL")


@pytest.mark.parametrize("image, mutable", [
    ("nginx", True), ("nginx:latest", True), ("registry:5000/app", True),
    ("nginx:1.25", False), ("registry:5000/app:v1", False),
    ("app@sha256:" + "b" * 64, False), ("", False)])
def test_mutable_image(image, mutable):
    assert K.mutable_image(image) is mutable


def test_the_hygiene_checks_claim_no_benchmark_number():
    for cid in WL:
        comp = D.for_provider("kubernetes")[cid].compliance
        assert "CIS-K8S" not in comp and "DISA-STIG-K8S" not in comp, cid


# ── the detail page ──────────────────────────────────────────────────────────
def test_the_detail_page_reads_one_scan_and_says_when():
    hub = Hub(F.FakeApiServer(_objects(_good_pod(), _bad_pod())))
    hub.scan()
    d = hub.client("ws-a").get(f"/scopes/{ROOT}/cluster").json()
    assert d["applies"] is True and d["scanned"] is True
    assert d["as_of"] == d["cluster"]["last_scan_at"] is not None
    tiles = {t["check_id"]: t for t in d["hygiene"]}
    assert set(tiles) == set(WL)
    assert all(t["failing"] == 1 for t in tiles.values()), tiles
    assert tiles["K8S-WL-07"]["affected"] == [f"k8s:{F.UID}:app:Pod:bad"]
    # every pod, the system namespaces' too (the fake's kube-proxy); the hygiene checks
    # judge only the two in app
    assert d["inventory"]["counts"]["pods"] == 3
    assert d["runtime"]["policies"]["mode"] == "audit"
    assert d["runtime"]["policies"]["applied"] == 0


def test_each_framework_names_its_denominator_and_the_counts_add_up():
    hub = Hub()
    hub.scan()
    d = hub.client("ws-a").get(f"/scopes/{ROOT}/cluster").json()
    fws = {f["framework"]: f for f in d["frameworks"]}
    defs = D.for_provider("kubernetes")
    for fw in ("CIS-K8S", "DISA-STIG-K8S"):
        f = fws[fw]
        assert f["mapped"] == sum(1 for x in defs.values() if fw in x.compliance)
        assert f["mapped"] == (f["failing"] + f["passing"] + f["not_evaluated"]
                               + f["not_established"] + f["not_applicable"]
                               + f["not_in_scan"]), f
        assert f["failing"] == len(f["failing_checks"])
    assert fws["DISA-STIG-K8S"]["mapped"] == 4


def test_a_scan_from_before_the_hygiene_checks_says_scan_again():
    hub = Hub()
    p = hub.scan()
    old = {**p, "results": [r for r in p["results"] if r["check_id"] not in WL]}
    hub.svc.results.put(ROOT, old)
    d = hub.client("ws-a").get(f"/scopes/{ROOT}/cluster").json()
    assert all(t["failing"] is None and "scan again" in t["why"] for t in d["hygiene"])


def test_an_unscanned_cluster_and_another_kind_of_scope():
    hub = Hub()
    d = hub.client("ws-a").get(f"/scopes/{ROOT}/cluster").json()
    assert d["scanned"] is False and "hygiene" not in d and d["history"]["events"]
    assert hub.svc.cluster_detail("123456789012")["applies"] is False
    assert hub.client("ws-a").get(f"/scopes/{ROOT}/cluster",
                                  params={"window_hours": 2}).status_code == 400
    assert hub.client("ws-b").get(f"/scopes/{ROOT}/cluster").status_code == 404


# ── connection history ───────────────────────────────────────────────────────
def test_history_records_each_change_once():
    hub = Hub()
    store = hub.svc.scopes
    cid = store.get_scope(ROOT)["connection_id"]
    (created,) = store.history(cid)
    assert (created["status_to"], created["health_to"], created["detail"]) == \
        ("pending", "unknown", "connection created")
    hub.scan()                                          # a scan proves the trust: active
    hub.now += 60
    hub.scan()                                          # the same state again: no record
    events = store.history(cid)
    assert len(events) == 2 and events[0]["status_from"] == "pending"
    hub.now += 60
    store.set_connection_health(cid, health="unauthorized", detail="401 token expired",
                                now=hub.now)
    top = store.history(cid)[0]
    assert (top["health_from"], top["health_to"], top["detail"]) == \
        (events[0]["health_to"], "unauthorized", "401 token expired")
    a = hub.client("ws-a").get(f"/connections/{cid}/history").json()
    assert a["events_total"] == 3 and a["events"][0]["health_to"] == "unauthorized"
    assert hub.client("ws-b").get(f"/connections/{cid}/history").status_code == 404


def test_v54_creates_the_history_table_on_a_database_that_lacks_it(tmp_path):
    import sqlite3
    from hub.cnapp_registry import AccountRegistry
    from store import aws_state, cnapp_backend
    assert aws_state.SCHEMA_VERSION >= 54
    path = str(tmp_path / "old.db")
    reg = AccountRegistry.open(path)
    reg._be.raw.execute("DROP TABLE connection_events")
    reg._be.raw.commit()
    reg._be.raw.close()
    be = cnapp_backend.SqliteBackend(sqlite3.connect(path, check_same_thread=False))
    be.migrate()
    have = {r[0] for r in be.raw.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    be.raw.close()
    assert "connection_events" in have
