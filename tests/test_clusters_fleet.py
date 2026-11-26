"""The cluster fleet: the Clusters screen's hub views, the stored inventory, the nodes read
(D37) and labels on any scope (schema v53).

What must hold:

* A scan stores each cluster's namespaces, workloads (a pod's controller; a Deployment is
  inferred from its ReplicaSet only by Kubernetes' documented naming) and nodes, with the
  failing results counted against the namespace and workload they name.
* A figure the hub does not hold is None with the reason beside it, never 0: an unscanned
  cluster, a cluster scanned before the inventory was stored, a list the token may not read.
* A cluster whose last scan is older than twice its cadence (seven days when manual) is
  stale and says why.
* Alerts are the cluster's runtime detections in the window; policies are the ones the
  scan proposed, in audit mode, never "active".
* Labels are validated, replace the whole set, work on an AWS account too, and another
  workspace sees none of it.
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
from engine import k8s_inventory as INV, k8s_source as S                 # noqa: E402
from hub import cnapp_scopes as SC, cnapp_worker                         # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from providers import k8s_plugin                                         # noqa: E402

SM = ("secretsmanager://",)
ROOT = S.cluster_scope_uid(F.UID)
T0 = 1_800_000_000
BODY = {"api_server": F.API, "ca_data": F.CA, "token": F.TOKEN, "display_name": "prod-east"}


def _owned(name, ns, kind, owner, labels=None):
    p = F.pod(name, ns)
    p["metadata"]["ownerReferences"] = [{"kind": kind, "name": owner, "controller": True}]
    if labels:
        p["metadata"]["labels"] = labels
    return p


def _node(name, ready="True", kubelet="v1.30.4", cordoned=False):
    n = {"metadata": {"name": name},
         "status": {"conditions": [{"type": "MemoryPressure", "status": "False"},
                                   {"type": "Ready", "status": ready}],
                    "nodeInfo": {"kubeletVersion": kubelet, "osImage": "x"},
                    "addresses": [{"type": "InternalIP", "address": "10.0.0.9"}]}}
    if cordoned:
        n["spec"] = {"unschedulable": True}
    return n


def _cluster():
    objects = F.exposed_cluster()
    objects["pods"] = objects["pods"] + [
        _owned("api-7d9f8c6b5d-x1", "app", "ReplicaSet", "api-7d9f8c6b5d",
               {"pod-template-hash": "7d9f8c6b5d"}),
        _owned("api-7d9f8c6b5d-x2", "app", "ReplicaSet", "api-7d9f8c6b5d",
               {"pod-template-hash": "7d9f8c6b5d"}),
        _owned("db-0", "app", "StatefulSet", "db"),
        _owned("odd-abc-1", "app", "ReplicaSet", "odd-abc", {"pod-template-hash": "zzz"})]
    objects["nodes"] = [_node("n1"), _node("n2", ready="False", kubelet="v1.29.8"),
                        _node("n3", ready="Unknown", cordoned=True)]
    return objects


class Hub:
    def __init__(self, server=None):
        from fastapi.testclient import TestClient
        from hub.cnapp_api import Principal
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from store import aws_state
        self.now = T0
        reg = AccountRegistry.open(":memory:")
        ws = WorkspaceStore(reg._be)
        ws.create_workspace("ws-a", name="Acme", now_epoch=1)
        ws.create_workspace("ws-b", name="Beta", now_epoch=1)
        self.server = server if server is not None else F.FakeApiServer(_cluster())
        secrets = {}

        def write(scope_id, value):
            secrets[scope_id] = value
            return f"secretsmanager://ow/{scope_id}"

        def session(plugin, conn, scope_uid):
            return k8s_plugin.open_session(conn, lambda ref: secrets[ref.rsplit("/", 1)[1]],
                                           transport=self.server, scope_uid=scope_uid)
        ids = iter(range(1, 10 ** 6))
        self.svc = PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=write, secret_reader=lambda r: secrets[r.rsplit("/", 1)[1]],
            workspaces=ws, scopes=SC.ScopeStore(reg._be, resolvable_schemes=SM,
                                                now=lambda: self.now),
            scope_session_factory=session, k8s_transport_factory=lambda a, p, t: self.server,
            clock=lambda: self.now, job_id_gen=lambda: "job-%d" % next(ids),
            state=aws_state.StateStore(reg._be))

        def client(ws_id, role="admin"):
            p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
            c = TestClient(cnapp_api.create_app(self.svc, current_principal=lambda: p))
            c.headers.update({"X-Workspace-Id": ws_id})
            return c
        self.client = client
        r = client("ws-a").post("/connections/kubernetes", json=BODY)
        assert r.status_code == 201, r.text

    def scan(self):
        self.client("ws-a").post(f"/scopes/{ROOT}/scans")
        (job,) = cnapp_worker.drain_once(self.svc)
        assert job["status"] == "done", job
        return self.svc.results.get_latest(ROOT)

    def row(self, **params):
        out = self.client("ws-a").get("/org/clusters", params=params).json()
        (row,) = out["clusters"]
        return row


@pytest.fixture()
def hub():
    return Hub()


# ── the stored inventory ─────────────────────────────────────────────────────
def test_workloads_are_a_pods_controller_and_a_deployment_only_by_its_documented_name():
    assert INV.workload_of(_owned("p", "app", "ReplicaSet", "api-7d9f8c6b5d",
                                  {"pod-template-hash": "7d9f8c6b5d"})) == \
        ("Deployment", "api", "ReplicaSet api-7d9f8c6b5d")
    assert INV.workload_of(_owned("p", "app", "ReplicaSet", "odd-abc",
                                  {"pod-template-hash": "zzz"})) == ("ReplicaSet", "odd-abc", None)
    assert INV.workload_of(_owned("p", "app", "StatefulSet", "db")) == ("StatefulSet", "db", None)
    assert INV.workload_of(F.pod("bare", "app")) == ("Pod", "bare", None)


def test_a_scan_stores_namespaces_workloads_and_nodes(hub):
    inv = hub.scan()["cluster_inventory"]
    assert inv["gaps"] == {}
    assert inv["counts"]["nodes"] == 3 and inv["counts"]["pods"] == len(_cluster()["pods"])
    assert inv["nodes"] == {"ready": 1, "not_ready": 1, "unknown": 1, "unschedulable": 1,
                            "kubelet_versions": {"v1.29.8": 1, "v1.30.4": 2}}
    wl = {(w["namespace"], w["kind"], w["name"]): w for w in inv["workloads"]}
    assert wl[("app", "Deployment", "api")]["pods"] == 2
    assert wl[("app", "Deployment", "api")]["inferred_from"] == "ReplicaSet api-7d9f8c6b5d"
    assert ("app", "ReplicaSet", "odd-abc") in wl and ("app", "StatefulSet", "db") in wl
    priv = wl[("app", "Pod", "priv")]
    assert priv["failing"] > 0 and sum(priv["findings"].values()) == priv["failing"]
    ns = {n["name"]: n for n in inv["namespaces"]}
    assert ns["app"]["failing"] >= priv["failing"] and ns["kube-system"]["system"] is True
    assert "addresses" not in repr(inv["nodes"]), "only the counts are kept of a node"


def test_a_refused_nodes_read_is_a_named_gap_never_zero_nodes():
    hub = Hub(F.FakeApiServer(_cluster(), deny=["nodes"]))
    inv = hub.scan()["cluster_inventory"]
    assert inv["counts"]["nodes"] is None and inv["nodes"] is None
    assert "nodes" in inv["gaps"] and "403" in inv["gaps"]["nodes"]
    row = hub.row()
    assert row["counts"]["nodes"] is None and "403" in row["counts_why"]["nodes"]
    probe = k8s_plugin.PROVIDER.probe(k8s_plugin.open_session(
        {"provider": "kubernetes", "environment": "default", "root_scope_uid": ROOT,
         "auth_method": "registered_token", "credential_ref": "x",
         "trust_binding": {"api_server": F.API}}, lambda ref: "{}",
        transport=F.FakeApiServer(_cluster(), deny=["nodes"]), scope_uid=ROOT))
    assert "list nodes" in probe["detail"]


# ── the cluster row ──────────────────────────────────────────────────────────
def test_an_unscanned_cluster_holds_no_figures_and_is_stale(hub):
    row = hub.row()
    assert row["stale"] is True and "no scan" in row["stale_reason"]
    assert row["counts"] == {"namespaces": None, "workloads": None, "pods": None, "nodes": None}
    assert row["findings"] is None and row["attack_paths"] is None
    assert row["policies"]["proposed"] is None and row["onboarded_at"] is not None


def test_a_scanned_cluster_row(hub):
    p = hub.scan()
    row = hub.row()
    assert row["stale"] is False and row["last_scan_status"] == "done"
    assert row["counts"]["nodes"] == 3 and row["counts"]["workloads"] > 0
    assert sum(row["findings"].values()) == len(p["finding_catalog"])
    assert row["cis_failing"] == sum(1 for e in p["finding_catalog"] if e["status"] == "FAIL"
                                     and "CIS-K8S" in e["compliance"])
    assert row["attack_paths"] == len(p["attack_paths"])
    assert row["policies"] == {"proposed": len(p.get("runtime_policies") or []),
                               "mode": "audit", "applied": 0}
    assert row["alerts"] == {"detections": 0, "incidents": 0, "window_hours": 24}


def test_a_cluster_goes_stale_after_twice_its_cadence_or_a_week(hub):
    hub.scan()
    hub.now += 8 * 86400
    row = hub.row()
    assert row["stale"] is True and "seven days" in row["stale_reason"]
    hub.svc.scopes.set_connection_health(
        hub.svc.scopes.get_scope(ROOT)["connection_id"], health="healthy", status="active",
        now=hub.now)
    hub.client("ws-a").put(f"/scopes/{ROOT}/schedule", json={"schedule": "hourly"})
    hub.scan()
    hub.now += 3 * 3600
    assert "twice its cadence" in hub.row()["stale_reason"]


def test_a_scan_from_before_the_inventory_says_scan_again(hub):
    p = hub.scan()
    old = {k: v for k, v in p.items() if k != "cluster_inventory"}
    hub.svc.results.put(ROOT, old)
    row = hub.row()
    assert row["counts"]["nodes"] is None and "scan again" in row["counts_why"]["nodes"]
    ns = hub.client("ws-a").get("/org/clusters/namespaces").json()
    assert ns["namespaces"] == [] and "scan again" in ns["not_inventoried"][0]["why"]


def test_alerts_are_the_detections_in_the_window(hub):
    hub.scan()
    be = hub.svc.state._be
    for i, (age, incident) in enumerate(((3600, 1), (3 * 86400, 0), (40 * 86400, 0))):
        be.execute("INSERT INTO cdr_detections(account, detection_id, source, incident, "
                   "first_seen_epoch, last_seen_epoch) VALUES(?,?,?,?,?,?)",
                   (ROOT, f"d{i}", "falco", incident, T0 - age, T0 - age))
    assert hub.row()["alerts"] == {"detections": 1, "incidents": 1, "window_hours": 24}
    assert hub.row(window_hours=168)["alerts"]["detections"] == 2
    assert hub.row(window_hours=720)["alerts"]["detections"] == 2
    r = hub.client("ws-a").get("/org/clusters", params={"window_hours": 5})
    assert r.status_code == 400


def test_namespaces_and_workloads_across_the_fleet_and_another_workspace_sees_none(hub):
    hub.scan()
    a, b = hub.client("ws-a"), hub.client("ws-b")
    ns = a.get("/org/clusters/namespaces").json()
    wl = a.get("/org/clusters/workloads").json()
    assert {n["scope_uid"] for n in ns["namespaces"]} == {ROOT}
    assert ns["namespaces"][0]["cluster"] == "prod-east"
    assert any(w["kind"] == "Deployment" and w["name"] == "api" for w in wl["workloads"])
    fails = [w["failing"] for w in wl["workloads"]]
    assert fails == sorted(fails, reverse=True)
    assert b.get("/org/clusters").json()["clusters"] == []
    assert b.get("/org/clusters/workloads").json()["workloads"] == []


# ── labels on any scope ──────────────────────────────────────────────────────
def test_tags_are_validated_replaced_whole_and_shown_on_the_row(hub):
    a = hub.client("ws-a")
    r = a.put(f"/scopes/{ROOT}/tags", json={"tags": ["env=prod", "team/payments", "env=prod"]})
    assert r.status_code == 200 and r.json()["tags"] == ["env=prod", "team/payments"]
    assert hub.row()["tags"] == ["env=prod", "team/payments"]
    for bad in (["has space"], ["x" * 64], [f"t{i}" for i in range(21)], ["semi;colon"]):
        assert a.put(f"/scopes/{ROOT}/tags", json={"tags": bad}).status_code == 400, bad
    assert a.get(f"/scopes/{ROOT}/tags").json()["tags"] == ["env=prod", "team/payments"]
    assert a.put(f"/scopes/{ROOT}/tags", json={"tags": []}).json()["tags"] == []
    assert hub.client("ws-a", role="auditor").put(
        f"/scopes/{ROOT}/tags", json={"tags": ["x"]}).status_code == 403
    assert hub.client("ws-b").get(f"/scopes/{ROOT}/tags").status_code == 404


def test_an_aws_account_takes_tags_too(hub):
    acct = "210987654321"
    reg = hub.svc.registry
    reg.upsert_account(acct, now_epoch=1)
    reg.set_onboarding_status(acct, "active", 1)
    reg.bind_account(acct, "ws-a", now_epoch=1)
    a = hub.client("ws-a")
    assert a.put(f"/scopes/{acct}/tags", json={"tags": ["env=prod"]}).json()["tags"] == ["env=prod"]
    assert hub.client("ws-b").put(f"/scopes/{acct}/tags",
                                  json={"tags": ["x"]}).status_code == 404


def test_v53_creates_the_tag_table_on_a_database_that_lacks_it(tmp_path):
    import sqlite3
    from store import aws_state, cnapp_backend
    assert aws_state.SCHEMA_VERSION >= 53
    path = str(tmp_path / "old.db")
    reg = AccountRegistry.open(path)
    reg._be.raw.execute("DROP TABLE scope_tags")
    reg._be.raw.commit()
    reg._be.raw.close()
    be = cnapp_backend.SqliteBackend(sqlite3.connect(path, check_same_thread=False))
    be.migrate()
    have = {r[0] for r in be.raw.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    be.raw.close()
    assert "scope_tags" in have
