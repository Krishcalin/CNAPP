"""The hub side of the in-cluster runner (AccuKnox parity P2.4, with P5.7):
POST/GET /scopes/{uid}/k8s-runner, hub/cnapp_k8s_runner, schema v45, and the worker
handing what the runner pushed to the cluster's scan.

Pinned here:
* the runner pushes on the ``ingest`` tier; an auditor reads but cannot push;
* a batch is refused with a 400 (not a cluster scope, another cluster's UID, a malformed or
  over-bound batch) and a refused batch leaves nothing behind;
* only the reduced facts are kept, one current report per subject;
* the worker attaches the assembled facts to the scan, and a store the hub cannot read is a
  stated gap on every runner check, never "no runner";
* the running-image SBOM is served as CycloneDX;
* a v39 database gains the v45 table on open.
"""
import json
import os
import sqlite3
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as K8                                                   # noqa: E402
from engine import k8s_runner as R                                       # noqa: E402
from engine import k8s_source as S                                       # noqa: E402
from engine.cnapp_provider import ScanRequest                            # noqa: E402

SCOPE = S.cluster_scope_uid(K8.UID)
NOW = 5000
DAY = 86400
MANIFEST = "sha256:" + "1" * 64
INDEX = "sha256:" + "2" * 64
SECRET = "-----BEGIN RSA PRIVATE KEY-----"


def _batch(kind, facts, **extra):
    b = {"kind": kind, "window": {"start": NOW - 600, "end": NOW - 60}, "interval": DAY,
         "complete": True, "facts": facts}
    b.update(extra)
    return b


CLUSTER = _batch("cluster", {
    "namespace": "overwatch", "node_scan": True,
    "nodes": [{"name": "n1", "internal_ips": ["10.0.0.11"]}],
    "tls": {"state": "read", "targets": [], "skipped": []},
    "ai": {"state": "read", "servers": [
        {"namespace": "ai", "pod": "ollama-0", "kind": "ollama", "confirmed": True,
         "reachable": True, "unauthenticated": True, "list_status": 200,
         "same_namespace": False, "address": "10.96.5.5", "port": 80}]}},
    cluster_uid=K8.UID)
IMAGE = _batch("image", {
    "digest": MANIFEST, "aliases": [INDEX], "state": "scanned", "node": "n1",
    "components": {"state": "read", "items": [
        ["openssl", "3.0.11-1", "amd64", "openssl", "3.0.11-1", "Debian:12",
         "pkg:deb/debian/openssl@3.0.11-1", "dpkg"]]},
    "raw_layer": SECRET})


@pytest.fixture
def hub():
    from test_cnapp_scopes import _api
    client = _api()
    svc = client.service
    svc.k8s_transport_factory = lambda api, pem, token: K8.FakeApiServer(K8.builtins())
    svc.secret_writer = lambda scope_id, value: f"secretsmanager://ow/{scope_id}"
    r = client("ws-a").post("/connections/kubernetes",
                            json={"api_server": K8.API, "ca_data": K8.CA, "token": K8.TOKEN})
    assert r.status_code == 201, r.text
    assert r.json()["root_scope_uid"] == SCOPE
    return client


def test_the_runner_pushes_on_the_ingest_tier_and_an_auditor_reads(hub):
    ingest, auditor = hub("ws-a", role="ingest"), hub("ws-a", role="auditor")
    assert auditor.post(f"/scopes/{SCOPE}/k8s-runner", json=CLUSTER).status_code == 403
    r = ingest.post(f"/scopes/{SCOPE}/k8s-runner", json=CLUSTER)
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "cluster" and r.json()["subject"] == "cluster"
    cov = auditor.get(f"/scopes/{SCOPE}/k8s-runner").json()
    assert cov["state"] == "read" and cov["cluster"]["ai_servers"] == 1
    assert cov["nodes"][0]["node"] == "n1" and cov["nodes"][0]["reported"] is False
    assert cov["nodes_total"] == 1 and cov["nodes_truncated"] is False


def test_another_tenant_cannot_push_into_the_cluster(hub):
    assert hub("ws-b", role="ingest").post(f"/scopes/{SCOPE}/k8s-runner",
                                           json=CLUSTER).status_code == 404


@pytest.mark.parametrize("body, says", [
    (None, "needs a kind"),
    ({**CLUSTER, "cluster_uid": K8.OTHER_UID}, "wrong scope"),
    ({**CLUSTER, "kind": "shell"}, "kind must be one of"),
    ({**CLUSTER, "interval": 1}, "interval"),
])
def test_a_refused_batch_is_a_400_and_leaves_nothing(hub, body, says):
    a = hub("ws-a", role="ingest")
    r = a.post(f"/scopes/{SCOPE}/k8s-runner", json=body) if body is not None else \
        a.post(f"/scopes/{SCOPE}/k8s-runner")
    assert r.status_code == 400 and says in r.json()["detail"]
    assert a.get(f"/scopes/{SCOPE}/k8s-runner").json()["state"] == "unread"


def test_a_non_cluster_scope_is_refused(hub):
    r = hub("ws-a", role="ingest").post("/scopes/111111111111/k8s-runner", json=CLUSTER)
    assert r.status_code == 400 and "Kubernetes" in r.json()["detail"]
    assert hub("ws-a").get("/scopes/111111111111/k8s-runner").json()["state"] == \
        "not_applicable"


def test_only_reduced_facts_are_kept_one_report_per_subject(hub):
    a = hub("ws-a", role="ingest")
    for _ in range(2):
        assert a.post(f"/scopes/{SCOPE}/k8s-runner", json=IMAGE).status_code == 200
    rows = hub.service.registry._be.query_all("SELECT * FROM k8s_runner_reports")
    assert len(rows) == 1 and rows[0]["subject"] == MANIFEST
    assert SECRET not in json.dumps([dict(r) for r in rows])


def test_the_running_image_sbom_is_served_as_cyclonedx(hub):
    a = hub("ws-a", role="ingest")
    a.post(f"/scopes/{SCOPE}/k8s-runner", json=IMAGE)
    lst = a.get(f"/scopes/{SCOPE}/k8s-runner/images").json()
    assert [i["digest"] for i in lst["images"]] == [MANIFEST] and lst["images_total"] == 1
    doc = a.get(f"/scopes/{SCOPE}/k8s-runner/images", params={"digest": INDEX}).json()
    assert doc["bomFormat"] == "CycloneDX" and doc["metadata"]["component"]["name"] == MANIFEST
    assert [c["name"] for c in doc["components"]] == ["openssl"]
    assert a.get(f"/scopes/{SCOPE}/k8s-runner/images",
                 params={"digest": "sha256:" + "9" * 64}).status_code == 404


# ── the scan reads it ────────────────────────────────────────────────────────
def _session():
    from providers import k8s_plugin as P
    t = K8.FakeApiServer(K8.merge(K8.exposed_cluster()))
    conn = {"provider": "kubernetes", "root_scope_uid": SCOPE,
            "trust_binding": {"api_server": K8.API, "ca_sha256": S.ca_fingerprint(K8.CA)}}
    return P, P.open_session(conn, lambda ref: json.dumps({"token": K8.TOKEN, "ca_pem": K8.CA}),
                             transport=t)


def test_the_plugin_without_runner_facts_runs_none_and_says_so():
    P, s = _session()
    sc = P.PROVIDER.scan(s, ScanRequest(scope_uid=SCOPE))
    assert not [r for r in sc.results if r.check_id == "K8S-SHAI-02"]
    assert any("no in-cluster runner has reported" in c for c in sc.caveats)


def test_the_worker_attaches_the_hubs_runner_facts_to_a_cluster_scan(hub):
    from hub import cnapp_worker
    hub("ws-a", role="ingest").post(f"/scopes/{SCOPE}/k8s-runner", json=CLUSTER)
    real = hub.service
    _P, session = _session()

    class Store:
        def get_scope(self, uid):
            return {"scope_uid": uid, "connection_id": "c1"}

        def connection_for_scan(self, cid):
            return {"connection_id": cid, "status": "active"}

        def set_connection_health(self, *a, **k):
            pass

        def finish_scan(self, job_id, status, **k):
            return {"job_id": job_id, "status": status, **k}

        def heartbeat_scan(self, job_id, now):
            return True

        def get_scan(self, job_id):
            return {"job_id": job_id, "status": "error"}

    class Results(dict):
        def put(self, key, payload):
            self[key] = payload

        def get_latest(self, key):
            return self.get(key)

    class Svc:
        scopes = Store()
        results = Results()
        clock = staticmethod(lambda: float(NOW))

        def scope_session_factory(self, plugin, conn, scope_uid):
            return session

        def k8s_runner_facts(self, uid):
            return real.k8s_runner_facts(uid)

    svc = Svc()
    out = cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": SCOPE})
    assert out["status"] == "done", out
    rows = [r for r in svc.results[SCOPE]["results"] if r["check_id"] == "K8S-SHAI-02"]
    assert [r["status"] for r in rows] == ["FAIL"]

    class Broken(Svc):
        def k8s_runner_facts(self, uid):
            raise RuntimeError("database is locked")

    broken = Broken()
    broken.results = Results()
    out = cnapp_worker.run_scope_job(broken, {"job_id": "j2", "scope_uid": SCOPE})
    assert out["status"] == "done", out
    rows = [r for r in broken.results[SCOPE]["results"] if r["check_id"] == "K8S-SHAI-02"]
    assert rows and all("could not read the runner's reports" in r["message"] for r in rows)
    assert "K8S-SHAI-02" in broken.results[SCOPE]["coverage"]["not_evaluated"]


def test_a_v39_database_gains_the_runner_table_on_open(tmp_path):
    from hub.cnapp_registry import AccountRegistry
    path = str(tmp_path / "hub.db")
    AccountRegistry.open(path)
    con = sqlite3.connect(path)
    con.execute("DROP TABLE k8s_runner_reports")
    con.execute("PRAGMA user_version=39")
    con.commit()
    con.close()
    reg = AccountRegistry.open(path)
    assert reg._be.query_all("SELECT name FROM sqlite_master WHERE name='k8s_runner_reports'")


def test_assembly_runs_on_the_hubs_clock(hub):
    hub("ws-a", role="ingest").post(f"/scopes/{SCOPE}/k8s-runner", json=CLUSTER)
    svc = hub.service
    assert svc.k8s_runner_facts(SCOPE).cluster is not None
    svc.clock = lambda: NOW + 10 * DAY
    facts = svc.k8s_runner_facts(SCOPE)
    assert facts.cluster is None and "10 day(s) ago" in facts.cluster_gap
    assert isinstance(facts, R.RunnerFacts)


def _image(n):
    return _batch("image", {"digest": "sha256:" + f"{n:064x}", "state": "scanned",
                            "node": "n1", "components": {"state": "read", "items": []}})


def test_the_hub_keeps_a_bounded_number_of_subjects_per_cluster(hub, monkeypatch):
    """An ingest token must not be able to grow the table (and every scan's read of it)
    without bound by inventing digests or node names."""
    monkeypatch.setattr(R, "MAX_IMAGES", 2)
    a = hub("ws-a", role="ingest")
    assert a.post(f"/scopes/{SCOPE}/k8s-runner", json=_image(1)).status_code == 200
    assert a.post(f"/scopes/{SCOPE}/k8s-runner", json=_image(2)).status_code == 200
    r = a.post(f"/scopes/{SCOPE}/k8s-runner", json=_image(3))
    assert r.status_code == 400 and "2 image reports" in r.json()["detail"]
    # a subject the hub already holds is still replaced, and another kind is not affected
    assert a.post(f"/scopes/{SCOPE}/k8s-runner", json=_image(2)).status_code == 200
    assert a.post(f"/scopes/{SCOPE}/k8s-runner", json=CLUSTER).status_code == 200
    rows = hub.service.registry._be.query_all("SELECT kind FROM k8s_runner_reports")
    assert sorted(r["kind"] for r in rows) == ["cluster", "image", "image"]


def test_a_report_too_old_to_ever_be_used_is_dropped_on_the_next_push(hub):
    """Image digests churn: without this every image a cluster ever ran stays stored."""
    a, svc = hub("ws-a", role="ingest"), hub.service
    t = svc.clock()
    assert a.post(f"/scopes/{SCOPE}/k8s-runner", json=_image(1)).status_code == 200
    svc.clock = lambda: t + R.MAX_FRESH + 1
    assert a.post(f"/scopes/{SCOPE}/k8s-runner", json=_image(2)).status_code == 200
    rows = svc.registry._be.query_all("SELECT subject FROM k8s_runner_reports")
    assert [r["subject"] for r in rows] == ["sha256:" + f"{2:064x}"]
