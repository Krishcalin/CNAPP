"""One external attack surface across AWS, Azure and Google Cloud (attack surface feature 2).

The surface engine (``aws_easm``) read only AWS accounts in the fleet view, and nothing
showed that it worked on another cloud's graph. Held here, over REAL scans of the test
estates (not hand-built graphs):

* ``build_surface`` lists Azure and Google Cloud internet-facing assets and their
  validated paths; an edge without a basis of its own is "config-reachable" there, never
  AWS's "4-gate-reachable", and Google Cloud's own wording (``via``) travels with it;
* each provider's modelling limits are stated on its surface (``MODEL_LIMITS``);
* ``/scopes/{uid}/external-surface`` serves any cloud under the scope head, and a scope
  no scan has reached says so;
* ``/org/external-surface`` folds every scanned scope in with its provider, lists a
  connected root no scan has reached, and does not list a child scope covered by its
  root's scan.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as A                                                  # noqa: E402
import _fake_gcp as F                                                    # noqa: E402
from engine import aws_easm                                              # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient                               # noqa: E402

ACCOUNT = "111111111111"
AZ_SUB = "0b1f6471-1bf0-4dda-aec3-111122223333"
AZ_UID = f"azure.sub.{AZ_SUB}"


def _azure_payload():
    from engine import azure_checks, azure_inventory as I
    from hub.cnapp_service import serialize_scanner
    return serialize_scanner(azure_checks.evaluate(
        I.collect(A.FakeResourceGraph(A.exposed_estate()), A.SCOPE)))


def _gcp_payload():
    from engine import gcp_checks, gcp_inventory
    from hub.cnapp_service import serialize_scanner
    snap = gcp_inventory.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE,
                                 clock=lambda: F.COLLECTED_AT)
    return serialize_scanner(gcp_checks.evaluate(snap))


def _surface(payload, provider):
    return aws_easm.build_surface(SecurityGraph.from_dict(payload["graph_full"]),
                                  payload["attack_paths"], provider)


# ── the engine on real scans ───────────────────────────────────────────────────────
def test_an_azure_scan_has_a_surface_in_azure_terms():
    s = _surface(_azure_payload(), "azure")
    (nic,) = s["assets"]
    assert nic["kind"] == "AzureNetworkInterface" and nic["validated_exploit_path"]
    assert nic["exposure"]["basis"] == "config-reachable"
    assert "SSH" in nic["exposure"]["sensitive_services"]


def test_a_google_cloud_scan_has_a_surface_with_its_own_wording():
    s = _surface(_gcp_payload(), "gcp")
    assert s["counts"]["total"] >= 10 and s["counts"]["validated_paths"] >= 1
    assert {a["exposure"]["basis"] for a in s["assets"]} == {"config-reachable"}
    bucket = next(a for a in s["assets"] if a["kind"] == "GcsBucket"
                  and a["label"] == "acme-leak")
    assert bucket["exposure"]["via"] == "allUsers as roles/storage.objectViewer"


def test_aws_keeps_its_four_gate_basis():
    import json
    with open(os.path.join(HERE, "golden", "exposed", "hub.serialized.json"),
              encoding="utf-8") as fh:
        p = json.load(fh)
    s = _surface(p, "aws")
    gated = [a for a in s["assets"] if a["exposure"]["edge_kind"] == "EXPOSED_TO"
             and a["kind"] == "NetworkInterface"]
    assert gated and all(a["exposure"]["basis"] == "4-gate-reachable" for a in gated)


def test_each_provider_states_what_its_model_does_not_draw():
    assert aws_easm.surface_coverage("aws", [], {})["limits"] == []
    assert "Other internet-facing Azure services are not drawn" in \
        aws_easm.surface_coverage("azure", [], {})["limits"][0]
    assert "L7 fronts are not drawn" in aws_easm.surface_coverage("gcp", [], {})["limits"][0]


# ── the hub ────────────────────────────────────────────────────────────────────────
@pytest.fixture()
def hub():
    from store import aws_state
    from hub import cnapp_api, cnapp_scopes
    from hub import cnapp_connectors as cc
    from hub.cnapp_api import Principal
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="owns all", now_epoch=1)
    reg.upsert_account(ACCOUNT, now_epoch=1)
    reg.set_onboarding_status(ACCOUNT, "active", 1)
    reg.bind_account(ACCOUNT, "ws-a", 1)
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws,
        scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1000),
        clock=lambda: 5000)
    svc.scopes.create_connection("ws-a", {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": F.ORG, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})
    svc.scopes.create_connection("ws-a", {
        "provider": "azure", "environment": "public", "root_scope_kind": "sub",
        "root_scope_native_id": AZ_SUB, "auth_method": "federated_credential",
        "trust_binding": {"tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47"},
        "display_name": "prod-sub"})
    p = Principal(subject="admin@ws-a", memberships={"ws-a": "admin"})
    client = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    client.headers.update({"X-Workspace-Id": "ws-a"})
    return svc, client


def test_the_scope_route_serves_any_cloud_under_the_scope_head(hub):
    svc, client = hub
    svc.results.put(F.ORG_SCOPE, {**_gcp_payload(), "account": F.ORG_SCOPE})
    body = client.get(f"/scopes/{F.ORG_SCOPE}/external-surface").json()
    assert body["provider"] == "gcp" and body["scope_uid"] == F.ORG_SCOPE
    assert body["scanned"] is True and body["counts"]["total"] >= 10
    assert body["coverage"]["limits"] and body["coverage"]["exposure_read"] is True


def test_a_scope_no_scan_has_reached_says_so(hub):
    _, client = hub
    body = client.get(f"/scopes/{AZ_UID}/external-surface").json()
    assert body["scanned"] is False and body["assets"] == []
    assert body["coverage"]["complete"] is False
    assert body["coverage"]["notes"] == ["No scan of this scope has completed."]


def test_the_fleet_surface_holds_every_cloud_and_names_what_was_not_scanned(hub):
    svc, client = hub
    svc.results.put(F.ORG_SCOPE, {**_gcp_payload(), "account": F.ORG_SCOPE})
    body = client.get("/org/external-surface").json()
    providers = {a["provider"] for a in body["assets"]}
    assert providers == {"gcp"}
    assert all(a["account"] == F.ORG_SCOPE for a in body["assets"])
    cov = body["coverage"]
    # the AWS account and the Azure subscription (a connected root) were never scanned
    assert cov["unscanned_accounts"] == sorted([ACCOUNT, AZ_UID])
    assert cov["complete"] is False
    assert any("L7 fronts" in x for x in cov["limits"])


def test_a_child_scope_covered_by_its_roots_scan_is_neither_listed_nor_doubled(hub):
    svc, client = hub
    child = svc.scopes.add_child_scope(F.ORG_SCOPE, "project", "310987654321")["scope_uid"]
    payload = {**_gcp_payload(), "account": F.ORG_SCOPE}
    svc.results.put(F.ORG_SCOPE, payload)
    body = client.get("/org/external-surface").json()
    # unscanned, but covered by the organization's scan: not listed as unscanned
    assert child not in body["coverage"]["unscanned_accounts"]
    total = body["counts"]["total"]
    # a scan of the child holds the same resources: each is listed once, not twice
    svc.results.put(child, {**payload, "account": child})
    assert client.get("/org/external-surface").json()["counts"]["total"] == total


def test_the_assistant_names_what_is_not_modelled_on_an_empty_complete_surface():
    from engine import aws_copilot_agent as agent
    cov = aws_easm.surface_coverage("gcp", [{"check_id": "GCP-PATH-01", "status": "PASS",
                                             "message": "ok"}], {})
    assert cov["complete"] is True
    text, _ = agent._c_external_surface({"assets": [], "counts": {}, "coverage": cov})
    assert "among what MonitorCloud models" in text and "L7 fronts are not drawn" in text
