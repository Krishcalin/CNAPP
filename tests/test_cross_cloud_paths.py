"""Phase 1, Kubernetes slice 3: the hub serves the paths that cross from a cluster into
Azure (docs/MULTICLOUD_ROADMAP.md; Azure toxic path #5, the workload-identity variant).

End to end through the API and the worker: a Kubernetes cluster and an Azure subscription
are connected in one workspace, each scanned through its own plugin over fakes, each
storing its own graph. ``GET /org/cross-cloud/attack-paths`` then unions those graphs,
stitches the workload-identity edge the Azure side proves, and returns the path

    pod -> ServiceAccount -> managed identity -> Owner of the subscription

Nothing here reaches a network. Also pinned: the join never crosses a workspace, and one
scanned scope on its own is not a cross-cloud picture.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_azure as A                                                  # noqa: E402
import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_source as S                                       # noqa: E402
from hub import cnapp_scopes as SC, cnapp_worker                         # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from providers import azure_plugin, k8s_plugin                           # noqa: E402

SM = ("secretsmanager://",)
TENANT = "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
ISSUER = "https://oidc.example.invalid/cluster"
SUBJECT = "system:serviceaccount:app:wi"
CLUSTER_SCOPE = S.cluster_scope_uid(F.UID)
MI_NODE = "ow:azure:principal:pid-mi"
SA_NODE = f"k8s:{F.UID}:app:ServiceAccount:wi"
POD_NODE = f"k8s:{F.UID}:app:Pod:wi-pod"
SUB_ADMIN = f"ow:azure:admin:azure.sub.{A.SUB}"


def _cluster_objects(sa_name="wi", injected=True):
    return F.merge(F.builtins(), {
        "namespaces": [F.ns("app")],
        "serviceaccounts": [F.sa(sa_name, "app", wi_client_id="client-mi-app")],
        "pods": [F.pod("wi-pod", "app", sa=sa_name,
                       volumes=[F.projected_token()] if injected else [])]})


#: User Access Administrator: reaches subscription admin (role-assignment writes) without
#: also granting run-command on every VM, so the cross-cloud path is just pod -> SA -> MI
#: -> Owner, not that plus a run-command fan-out through the estate's VMs.
_UAA = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"


def _azure_estate(*, fic_subject=SUBJECT):
    e = A.exposed_estate()
    e["managed_identity"] = [A.managed_identity("mi-app", principal="pid-mi")]
    e["role_assignments"] = list(e["role_assignments"]) + [
        A.role_assignment("pid-mi", _UAA, name="mi-uaa")]
    return e, {"mi-app": [A.fic("k8s", ISSUER, fic_subject)]}


def _hub(*, cluster_objects=None, issuer=ISSUER, fic_subject=SUBJECT, fic_deny=(),
         issuer_status=None):
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    clock = iter(range(1000, 10 ** 6, 10))
    secrets = {}
    estate, fics = _azure_estate(fic_subject=fic_subject)
    server = F.FakeApiServer(cluster_objects or _cluster_objects(), issuer=issuer,
                             issuer_status=issuer_status)

    def write(scope_id, value):
        secrets[scope_id] = value
        return f"secretsmanager://ow/{scope_id}"

    def session(plugin, conn, scope_uid):
        if conn["provider"] == "kubernetes":
            return k8s_plugin.open_session(
                conn, lambda ref: secrets[ref.rsplit("/", 1)[1]], transport=server,
                scope_uid=scope_uid)
        return azure_plugin.AzureSession(
            conn["environment"], scope_uid, A.FakeResourceGraph(estate),
            fic_source=A.FakeFederatedCredentials(fics, deny=fic_deny),
            container_source=A.FakeBlobContainers(), arm_source=A.FakeArm())

    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=write, secret_reader=lambda r: secrets[r.rsplit("/", 1)[1]],
        workspaces=ws, scopes=SC.ScopeStore(reg._be, resolvable_schemes=SM, now=lambda: 1000),
        scope_session_factory=session, k8s_transport_factory=lambda *a: server,
        clock=lambda: next(clock))

    def client(ws_id, role="admin"):
        p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    return svc, client


def _connect_cluster(client, ws="ws-a"):
    r = client(ws).post("/connections/kubernetes", json={
        "api_server": F.API, "ca_data": F.CA, "token": F.TOKEN, "display_name": "prod"})
    assert r.status_code == 201, r.text
    return r.json()["connection_id"]


def _connect_azure(client, ws="ws-a"):
    r = client(ws).post("/connections", json={
        "provider": "azure", "environment": "public", "root_scope_kind": "sub",
        "root_scope_native_id": A.SUB, "auth_method": "client_secret",
        "credential_ref": "secretsmanager://ow/az", "display_name": "prod-sub",
        "trust_binding": {"tenant_id": TENANT,
                          "client_id": "11111111-2222-3333-4444-555555555555"}})
    assert r.status_code == 201, r.text
    return r.json()["connection_id"]


def _scan_both(svc, client):
    a = client("ws-a")
    for scope in (CLUSTER_SCOPE, A.SCOPE):
        assert a.post(f"/scopes/{scope}/scans").status_code == 202
    jobs = []
    while True:
        done = cnapp_worker.drain_once(svc)
        if not done:
            break
        jobs += done
    assert [j["status"] for j in jobs] == ["done", "done"], jobs
    return jobs


def _paths(client, ws="ws-a"):
    r = client(ws).get("/org/cross-cloud/attack-paths")
    assert r.status_code == 200, r.text
    return r.json()


# ── the cross-cloud path ─────────────────────────────────────────────────────
def test_a_cluster_workload_reaching_a_subscriptions_owner_is_one_path():
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    out = _paths(client)
    assert out["scopes"] == sorted([CLUSTER_SCOPE, A.SCOPE]) and out["note"] == ""
    (edge,) = out["workload_identity_edges"]
    assert (edge["service_account"], edge["managed_identity"]) == (SA_NODE, MI_NODE)
    assert (edge["issuer"], edge["subject"], edge["fic_name"]) == (ISSUER, SUBJECT, "k8s")
    (path,) = out["paths"]
    assert path["nodes"] == [POD_NODE, SA_NODE, MI_NODE, SUB_ADMIN]
    assert path["terminal_kind"] == "admin" and path["severity"] in ("CRITICAL", "HIGH")


def test_the_azure_only_path_in_the_same_estate_is_not_reported_as_cross_cloud():
    """exposed_estate's internet -> NIC -> VM -> identity -> Owner stays on Azure's own
    screen; only paths that leave one cloud for another come back here."""
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    out = _paths(client)
    assert len(out["paths"]) == 1
    azure_scope = svc.scope_findings(A.SCOPE)
    assert any(f["check_id"] == "AZ-PATH-01" and f["status"] == "FAIL"
               for f in azure_scope["findings"]), "the Azure-only path is still reported there"


@pytest.mark.parametrize("over, why", [
    # ({"issuer": None}, ...) was a case here: an issuer the scan did not read drew nothing,
    # the false-clean review 2026-11-09 reported as R-26. It is now a conditioned path:
    # test_an_unread_issuer_is_a_conditioned_path_and_an_incomplete_view below.
    ({"fic_subject": "system:serviceaccount:app:other"}, "the trust names another account"),
    ({"cluster_objects": None, "fic_subject": "system:serviceaccount:other:wi"},
     "the trust names another namespace"),
])
def test_without_a_matching_cloud_side_trust_there_is_no_edge_and_no_path(over, why):
    svc, client = _hub(**over)
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    out = _paths(client)
    assert out["workload_identity_edges"] == [] and out["paths"] == [], why


def test_the_annotation_alone_never_makes_the_edge():
    """The service account claims the identity's client id, but no federated credential
    on the Azure side names it, so MonitorCloud draws nothing (decision #6)."""
    svc, client = _hub(fic_subject="system:serviceaccount:nope:nope")
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    sa_findings = svc.scope_findings(CLUSTER_SCOPE)["findings"]
    assert any(f["check_id"] == "K8S-WI-01" for f in sa_findings), "the hint is surfaced"
    assert _paths(client)["paths"] == [], "but it is not a path"


# ── isolation and honesty ────────────────────────────────────────────────────
def test_another_workspace_sees_none_of_it():
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    out = _paths(client, ws="ws-b")
    assert out["scopes"] == [] and out["paths"] == []
    assert "at least two scanned" in out["note"]


def test_one_scanned_scope_is_not_a_cross_cloud_picture():
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    assert client("ws-a").post(f"/scopes/{CLUSTER_SCOPE}/scans").status_code == 202
    cnapp_worker.drain_once(svc)
    out = _paths(client)
    assert out["paths"] == [] and out["scopes"] == [CLUSTER_SCOPE]
    assert "at least two scanned" in out["note"]


def test_an_unscanned_estate_says_so_rather_than_reporting_no_paths():
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    out = _paths(client)
    assert out["scopes"] == [] and "at least two scanned" in out["note"]


def test_an_auditor_may_read_the_cross_cloud_paths_and_no_secret_is_in_them():
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    r = client("ws-a", role="auditor").get("/org/cross-cloud/attack-paths")
    assert r.status_code == 200
    assert F.TOKEN not in r.text and "BEGIN CERTIFICATE" not in r.text
    assert json.loads(r.text)["paths"]


def test_halves_of_a_path_in_two_workspaces_are_never_stitched_together():
    """Decision #15: no stitching across workspaces, ever — not even for a caller that
    names no workspace (a platform-wide call), which would otherwise list every tenant's
    scopes at once. The join partitions by workspace itself, so this holds structurally."""
    svc, client = _hub()
    _connect_cluster(client, ws="ws-a")
    _connect_azure(client, ws="ws-b")
    assert client("ws-a").post(f"/scopes/{CLUSTER_SCOPE}/scans").status_code == 202
    assert client("ws-b").post(f"/scopes/{A.SCOPE}/scans").status_code == 202
    while cnapp_worker.drain_once(svc):
        pass
    for ws in ("ws-a", "ws-b"):
        assert _paths(client, ws=ws)["paths"] == []
    out = svc.cross_cloud_attack_paths(workspace_id=None)
    assert out["paths"] == [] and out["workload_identity_edges"] == []


def test_an_uninjected_pod_reports_the_path_as_conditioned_not_proven():
    svc, client = _hub(cluster_objects=_cluster_objects(injected=False))
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    (path,) = _paths(client)["paths"]
    assert path["conditioned"] is True and path["nodes"][0] == POD_NODE


# ── coverage ─────────────────────────────────────────────────────────────────
def test_a_joined_scope_that_could_not_be_read_makes_the_view_incomplete():
    """With the Azure side's federated credentials refused there is no edge to draw, and
    "no cross-cloud path" is a statement about what was read, not about the estate."""
    svc, client = _hub(fic_deny={"mi-app"})
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    out = _paths(client)
    assert out["paths"] == [] and out["coverage"]["complete"] is False
    assert A.SCOPE in out["coverage"]["incomplete_scopes"]


def test_the_view_names_no_incomplete_scope_when_both_were_read():
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    assert A.SCOPE not in _paths(client)["coverage"]["incomplete_scopes"]


# ── review 2026-11-09, R-26: an issuer the scan did not read ─────────────────
@pytest.mark.parametrize("over, gap", [
    ({"issuer_status": 403}, True),       # the discovery binding was removed (hardening)
    ({"issuer": None}, False),            # the API server serves no document (404)
], ids=["refused", "absent"])
def test_r26_an_unread_issuer_is_a_conditioned_path_and_says_so(over, gap):
    """The cloud states the trust for this exact subject; whether this cluster is the
    issuer it names is what the scan could not establish. That is a CONDITIONED path, not
    no path. A REFUSED read is also a gap, so the view is not complete; a server that
    answered that it serves no document is not a gap in the scan."""
    svc, client = _hub(**over)
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    out = _paths(client)
    (edge,) = out["workload_identity_edges"]
    assert (edge["service_account"], edge["managed_identity"]) == (SA_NODE, MI_NODE)
    assert edge["conditioned"] is True and "issuer" in edge["condition"]
    (path,) = out["paths"]
    assert path["nodes"] == [POD_NODE, SA_NODE, MI_NODE, SUB_ADMIN]
    assert path["conditioned"] is True
    assert (CLUSTER_SCOPE in out["coverage"]["incomplete_scopes"]) is gap
    wi = [f for f in svc.scope_findings(CLUSTER_SCOPE)["findings"]
          if f["check_id"] == "K8S-WI-01"]
    assert wi and all("CONDITIONED" in f["message"] for f in wi)
    if gap:
        assert out["coverage"]["complete"] is False


def test_r26_a_read_issuer_still_draws_an_unconditioned_edge():
    svc, client = _hub()
    _connect_cluster(client)
    _connect_azure(client)
    _scan_both(svc, client)
    (edge,) = _paths(client)["workload_identity_edges"]
    assert edge["conditioned"] is False and "condition" not in edge
