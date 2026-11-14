"""Review finding R-08 (2026-11-09): the /accounts/{account_id}/... routes are twins of the
/scopes/{uid}/... routes once {account_id} is another cloud's scope uid, and the account
gate used to treat any id with no workspace_accounts row as a legacy account bound to
ws-default. A non-AWS scope uid never has such a row, so every ws-default member could
read another tenant's Azure / GCP / Kubernetes scope through the account routes (and an
analyst could post forged detections onto it) while the /scopes/ routes correctly 404'd.

tests/test_api_v2.py walks only /connections and /scopes; this file walks EVERY route the
app registers under /accounts/{account_id}, with a non-AWS scope uid in the slot.
"""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient                               # noqa: E402

import _fake_gcp as F                                                    # noqa: E402
from engine import gcp_checks, gcp_inventory                             # noqa: E402
from hub import cnapp_api, cnapp_scopes                                  # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_api import Principal                                      # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import (DEFAULT_WORKSPACE, InMemoryResultStore,   # noqa: E402
                               PlatformService)
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state                                              # noqa: E402

BASTION = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/us-central1-a/instances/bastion-1"
UNCONNECTED = "gcp.org.999999999999"


def _finding(name="organizations/123456789012/sources/555/findings/f1", resource=BASTION):
    return {"name": name, "parent": "organizations/123456789012/sources/555",
            "resourceName": resource, "state": "ACTIVE", "category": "Malware: Bad IP",
            "severity": "HIGH", "mute": "UNDEFINED", "findingClass": "THREAT",
            "eventTime": "2026-01-01T00:00:00Z"}


@pytest.fixture(scope="module")
def hub():
    snap = gcp_inventory.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE,
                                 clock=lambda: F.COLLECTED_AT)
    graph = gcp_checks.evaluate(snap).graph.to_dict()
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="owns the GCP organization", now_epoch=1)
    ws.create_workspace(DEFAULT_WORKSPACE, name="default", now_epoch=1)
    results = InMemoryResultStore()
    results.put(F.ORG_SCOPE, {"account": F.ORG_SCOPE, "graph_full": graph,
                              "attack_paths": [], "finding_catalog": [], "results": [],
                              "summary": {"PASS": 1, "FAIL": 2, "WARN": 0, "INFO": 0}})
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws,
        scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1000),
        clock=lambda: 5000)
    from hub.cnapp_workflow_store import WorkflowStore     # the finding workflow (P0.5)
    svc.workflow = WorkflowStore(reg._be, now=lambda: 5000)
    svc.scopes.create_connection("ws-a", {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": F.ORG, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})

    def client(ws_id, role):
        p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c

    owner = client("ws-a", "admin")
    assert owner.post(f"/scopes/{F.ORG_SCOPE}/detections",
                      json={"events": [_finding()], "source": "scc"}).status_code == 200
    return svc, owner, client


def _account_routes(app):
    """Every (method, path) the app registers under /accounts/{account_id}."""
    out = []
    for route in app.routes:
        path = getattr(route, "path", "")
        if not path.startswith("/accounts/{account_id}"):
            continue
        for method in sorted(getattr(route, "methods", None) or ()):
            if method in ("HEAD", "OPTIONS"):
                continue
            out.append((method, path))
    return out


def _fill(path, account_id):
    return re.sub(r"\{[^}]+\}", "x", path.replace("{account_id}", account_id, 1))


def test_every_account_route_hides_another_tenants_scope(hub):
    svc, owner, client = hub
    stranger = client(DEFAULT_WORKSPACE, "admin")     # the strongest ws-default role
    routes = _account_routes(stranger.app)
    assert len(routes) > 40, "the walk found suspiciously few account routes"
    leaks = []
    for method, path in routes:
        r = stranger.request(method, _fill(path, F.ORG_SCOPE), json={})
        if r.status_code != 404:
            leaks.append((method, path, r.status_code))
    assert leaks == [], f"account routes that answered another tenant: {leaks}"


def test_the_walk_is_not_vacuous_the_owner_reads_its_scope_through_the_account_routes(hub):
    svc, owner, client = hub
    for path in ("summary", "detections", "incidents"):
        assert owner.get(f"/accounts/{F.ORG_SCOPE}/{path}").status_code == 200, path
    # the finding workflow reads another cloud's scope through the same twin (P0.5)
    view = owner.get(f"/accounts/{F.ORG_SCOPE}/workflow/annotations")
    assert view.status_code == 200 and view.json()["account"] == F.ORG_SCOPE


def test_a_forged_detection_cannot_be_posted_through_the_account_twin(hub):
    svc, owner, client = hub
    analyst = client(DEFAULT_WORKSPACE, "analyst")
    r = analyst.post(f"/accounts/{F.ORG_SCOPE}/detections", json={
        "events": [_finding("organizations/123456789012/sources/555/findings/forged")],
        "source": "scc"})
    assert r.status_code == 404
    ids = {d["detection_id"] for d in owner.get(f"/scopes/{F.ORG_SCOPE}/detections").json()}
    assert not any("forged" in i for i in ids)


def test_a_scope_no_tenant_has_connected_belongs_to_nobody(hub):
    """An unbound scope uid used to fall back to ws-default, so a ws-default member could
    seed detections onto a scope another tenant would connect later."""
    svc, owner, client = hub
    analyst = client(DEFAULT_WORKSPACE, "analyst")
    body = {"events": [_finding(resource="//compute.googleapis.com/projects/p/zones/z/instances/i")],
            "source": "scc"}
    assert analyst.post(f"/scopes/{UNCONNECTED}/detections", json=body).status_code == 404
    assert analyst.post(f"/accounts/{UNCONNECTED}/detections", json=body).status_code == 404
    assert not svc.scope_in_scope(UNCONNECTED, workspace_id=DEFAULT_WORKSPACE)
    assert svc.scope_in_scope(UNCONNECTED, workspace_id=DEFAULT_WORKSPACE, is_superadmin=True)


def test_aws_accounts_keep_the_legacy_ws_default_binding(hub):
    """Unchanged for AWS: a pre-tenancy account with no binding is ws-default's."""
    svc, owner, client = hub
    assert svc.account_in_scope("123456789012", workspace_id=DEFAULT_WORKSPACE)
    assert not svc.account_in_scope("123456789012", workspace_id="ws-a")
