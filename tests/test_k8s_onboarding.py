"""Phase 1, Kubernetes slice 2: connecting a cluster through the hub, end to end.

POST /connections/kubernetes reaches the API server once, identifies the cluster by its
kube-system UID, stores the token and CA behind a secret reference, and roots the
connection at the cluster. Then validation, a scan through the worker, and the findings
served per scope. Nothing here reaches a network: the transport is a fake API server.
"""
import base64
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_source as S                                       # noqa: E402
from hub import cnapp_scopes as SC, cnapp_worker                         # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from providers import k8s_plugin                                         # noqa: E402

SM = ("secretsmanager://",)
ROOT = S.cluster_scope_uid(F.UID)
BODY = {"api_server": F.API, "ca_data": F.CA, "token": F.TOKEN, "display_name": "prod-east"}


def _hub(server=None, *, writer=None):
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    clock = iter(range(1000, 10 ** 6, 10))
    secrets, built = {}, []
    server = server if server is not None else F.FakeApiServer(F.exposed_cluster())

    def write(scope_id, value):
        secrets[scope_id] = value
        return f"secretsmanager://ow/{scope_id}"

    def factory(api, pem, token):
        built.append((api, pem, token))
        return server

    def session(plugin, conn, scope_uid):
        return k8s_plugin.open_session(conn, lambda ref: secrets[ref.rsplit("/", 1)[1]],
                                       transport=server, scope_uid=scope_uid)
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=writer or write, secret_reader=lambda r: secrets[r.rsplit("/", 1)[1]],
        workspaces=ws, scopes=SC.ScopeStore(reg._be, resolvable_schemes=SM, now=lambda: 1000),
        scope_session_factory=session, k8s_transport_factory=factory,
        clock=lambda: next(clock))

    def client(ws_id, role="admin"):
        p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    return svc, client, secrets, built


def _connect(client, ws="ws-a", **over):
    return client(ws).post("/connections/kubernetes", json={**BODY, **over})


# ── connecting ───────────────────────────────────────────────────────────────
def test_a_cluster_is_connected_by_its_own_uid_and_the_token_is_kept_out_of_sight():
    svc, client, secrets, built = _hub(F.FakeApiServer(F.builtins(), version="v1.30.4+k3s1"))
    r = _connect(client)
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["root_scope_uid"] == ROOT and c["provider"] == "kubernetes"
    assert (c["auth_method"], c["credential_class"], c["credential_configured"]) == \
        ("registered_token", "shared_secret", True)
    assert c["trust_binding"] == {"api_server": F.API, "ca_sha256": S.ca_fingerprint(F.CA),
                                  "distro": "k3s"}
    assert c["display_name"] == "prod-east" and c["status"] == "pending"
    assert any("DEGRADED" in w for w in c["warnings"])
    assert F.TOKEN not in r.text and "BEGIN CERTIFICATE" not in r.text
    assert json.loads(secrets[f"k8s-{F.UID}"]) == {"token": F.TOKEN, "ca_pem": F.CA}
    assert built == [(F.API, F.CA, F.TOKEN)]


def test_a_kubeconfigs_base64_ca_is_accepted():
    svc, client, secrets, _ = _hub(F.FakeApiServer(F.builtins()))
    b64 = base64.b64encode(F.CA.encode()).decode()
    assert _connect(client, ca_data=b64).status_code == 201
    assert json.loads(secrets[f"k8s-{F.UID}"])["ca_pem"] == F.CA


@pytest.mark.parametrize("api", [
    "http://10.0.0.5:6443", "https://127.0.0.1:6443", "https://169.254.169.254",
    "https://[fd00:ec2::254]", "https://2130706433", "https://metadata.google.internal",
    "https://user:pw@k8s.example.invalid", "https://k8s.example.invalid/?x=1", "",
])
def test_an_address_the_hub_must_not_reach_is_refused_before_anything_is_sent(api):
    svc, client, secrets, built = _hub()
    r = _connect(client, api_server=api)
    assert r.status_code == 400
    assert built == [] and secrets == {} and svc.scopes.list_connections("ws-a") == []


def test_a_private_address_is_accepted_for_an_on_premises_cluster():
    svc, client, _s, built = _hub(F.FakeApiServer(F.builtins()))
    assert _connect(client, api_server="https://10.20.30.40:6443").status_code == 201
    assert built[0][0] == "https://10.20.30.40:6443"


@pytest.mark.parametrize("over, says", [
    ({"ca_data": "not a certificate"}, "neither PEM nor base64"),
    ({"ca_data": base64.b64encode(b"hello").decode()}, "holds no PEM certificate"),
    ({"token": "  "}, "a token is required"),
])
def test_a_body_that_cannot_work_is_refused(over, says):
    svc, client, secrets, built = _hub()
    r = _connect(client, **over)
    assert r.status_code == 400 and says in r.json()["detail"]
    assert built == [] and secrets == {}


def test_a_token_the_cluster_refuses_is_explained_and_nothing_is_stored():
    svc, client, secrets, _ = _hub(F.FakeApiServer(refuse_identity=True))
    r = _connect(client)
    assert r.status_code == 400 and "overwatch-reader.yaml" in r.json()["detail"]
    assert secrets == {} and svc.scopes.list_connections("ws-a") == []


def test_an_api_server_that_does_not_answer_is_explained():
    class Silent:
        def __call__(self, path, params):
            return S.Response(0, None, "ConnectionRefusedError")
    svc, client, secrets, _ = _hub(Silent())
    r = _connect(client)
    assert r.status_code == 400 and "ConnectionRefusedError" in r.json()["detail"]
    assert secrets == {}


def test_a_cluster_connects_once_and_the_refusal_does_not_say_where():
    svc, client, secrets, _ = _hub(F.FakeApiServer(F.builtins()))
    assert _connect(client).status_code == 201
    # Since review A-6, only a connection the hub has reached keeps another workspace out.
    conn = svc.scopes.list_connections("ws-a")[0]
    svc.scopes.set_connection_health(conn["connection_id"], health="healthy",
                                     status="active")
    stored = dict(secrets)
    r = _connect(client, ws="ws-b", token="ws-b-token-not-real")
    assert r.status_code == 409 and "ws-a" not in r.text and "Acme" not in r.text
    assert secrets == stored, "the other workspace's attempt overwrote nothing"


def test_only_an_admin_may_connect_a_cluster():
    svc, client, secrets, built = _hub()
    assert client("ws-a", role="auditor").post("/connections/kubernetes",
                                               json=BODY).status_code == 403
    assert built == [] and secrets == {}


def test_a_hub_with_no_secret_store_refuses_rather_than_keeping_the_token():
    def unconfigured(*_a):
        raise RuntimeError("configure a secret store")
    svc, client, _s, _b = _hub(F.FakeApiServer(F.builtins()), writer=unconfigured)
    r = _connect(client)
    assert r.status_code == 400 and "could not be stored" in r.json()["detail"]
    assert F.TOKEN not in r.text and svc.scopes.list_connections("ws-a") == []


def test_a_cluster_connection_stored_by_hand_must_name_a_safe_address_and_pin_its_ca():
    svc, client, _s, _b = _hub()
    base = {"provider": "kubernetes", "root_scope_kind": "cluster", "root_scope_native_id": F.UID,
            "auth_method": "registered_token", "credential_ref": "secretsmanager://ow/x"}
    r = client("ws-a").post("/connections", json={**base, "trust_binding": {
        "api_server": "https://169.254.169.254", "ca_sha256": "sha256:ab"}})
    assert r.status_code == 400 and "api_server" in r.json()["detail"]
    r = client("ws-a").post("/connections", json={**base, "trust_binding": {
        "api_server": F.API}})
    assert r.status_code == 400 and "ca_sha256" in r.json()["detail"]


# ── validating and scanning ──────────────────────────────────────────────────
def _connected(server):
    svc, client, secrets, built = _hub(server)
    cid = _connect(client).json()["connection_id"]
    return svc, client, cid


def test_validation_checks_every_read_and_marks_the_connection_healthy():
    svc, client, cid = _connected(F.FakeApiServer(F.exposed_cluster()))
    r = client("ws-a").post(f"/connections/{cid}/validate")
    assert r.status_code == 200, r.text
    v = r.json()
    assert (v["health"], v["status"], v["cluster"], v["distro"]) == \
        ("healthy", "active", F.UID, "generic")
    assert "every read a scan makes is allowed" in v["detail"]


def test_validation_names_the_grants_the_token_lacks():
    svc, client, cid = _connected(F.FakeApiServer(F.exposed_cluster(), deny=["pods"]))
    v = client("ws-a").post(f"/connections/{cid}/validate").json()
    assert (v["health"], v["status"]) == ("degraded", "active")
    assert "list pods" in v["detail"]


def test_a_cluster_scan_runs_through_the_worker_and_its_findings_are_served():
    svc, client, cid = _connected(F.FakeApiServer(F.exposed_cluster()))
    a = client("ws-a")
    assert a.post(f"/scopes/{ROOT}/scans").status_code == 202
    (job,) = cnapp_worker.drain_once(svc)
    assert job["status"] == "done" and job["findings_count"] > 0, job
    c = svc.scopes.get_connection(None, cid)
    assert (c["status"], c["health"]) == ("active", "healthy")
    findings = a.get(f"/scopes/{ROOT}/findings").json()
    text = json.dumps(findings)
    assert "K8S-POD-01" in text and "CIS-K8S" in text
    assert client("ws-b").get(f"/scopes/{ROOT}/findings").status_code == 404


def test_a_scan_that_reaches_another_cluster_denies_the_connection():
    server = F.FakeApiServer(F.builtins())
    svc, client, cid = _connected(server)
    server.uid = F.OTHER_UID                       # the address now answers as another cluster
    client("ws-a").post(f"/scopes/{ROOT}/scans")
    (job,) = cnapp_worker.drain_once(svc)
    c = svc.scopes.get_connection(None, cid)
    assert job["status"] == "error" and (c["status"], c["health"]) == ("denied", "unauthorized")
    assert svc.results.get_latest(ROOT) is None


def test_an_incomplete_scan_completes_and_says_the_connection_is_degraded():
    svc, client, cid = _connected(F.FakeApiServer(F.exposed_cluster(), deny=["rolebindings"]))
    client("ws-a").post(f"/scopes/{ROOT}/scans")
    (job,) = cnapp_worker.drain_once(svc)
    c = svc.scopes.get_connection(None, cid)
    assert job["status"] == "done" and c["health"] == "degraded"
    assert "not evaluated" in c["health_detail"]


def test_the_default_session_opener_reads_the_secret_and_builds_the_real_transport(monkeypatch):
    from engine import aws_kube
    server = F.FakeApiServer(F.exposed_cluster())
    svc, client, cid = _connected(server)
    built = []
    monkeypatch.setattr(aws_kube, "bearer_transport",
                        lambda api, pem, token: built.append((api, pem, token)) or server)
    svc.scope_session_factory = svc._open_scope_session
    assert client("ws-a").post(f"/connections/{cid}/validate").json()["health"] == "healthy"
    assert built == [(F.API, F.CA, F.TOKEN)]
