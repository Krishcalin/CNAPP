"""A scope scanned on its own UNDER a scope whose scan is also stored is read once.

An organisation's (or tenant's) scan already reads the projects (or subscriptions)
under it. When one of those is also scanned on its own, the hub holds two scans of
the same resources. Held here:

* the outward view lists each DNS record once: the ancestor's scan stands for the
  nested one (Google Cloud organisation + project, Azure tenant + subscription);
* a member who sees the nested scope but not its ancestor still gets its own scan;
* the posture by cloud counts both scopes as scanned and lists both, but sums the
  findings, paths and score once, and says how many it did not add again.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as FA                                                  # noqa: E402
import _fake_gcp as FG                                                    # noqa: E402
import test_azure_dns as AZ                                               # noqa: E402
import test_gcp_dns as GD                                                 # noqa: E402

AZ_ROOT = f"azure.tenant.{FA.TENANT}"


class _Sees:
    """A restricted member's view, shaped as hub/cnapp_visibility.Visibility."""

    def __init__(self, *uids):
        self.uids = set(uids)

    def sees(self, uid):
        return uid in self.uids

    def keep(self, rows, key="account_id"):
        return [r for r in rows if r.get(key) in self.uids]


@pytest.fixture()
def svc():
    from store import aws_state
    from hub import cnapp_scopes
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="a", now_epoch=1)
    s = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws,
        scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1000),
        clock=lambda: 5000)
    s.scopes.create_connection("ws-a", {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": FG.ORG, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})
    s.scopes.add_child_scope(FG.ORG_SCOPE, "project", FG.PROJECT)
    s.scopes.create_connection("ws-a", {
        "provider": "azure", "environment": "public", "root_scope_kind": "tenant",
        "root_scope_native_id": FA.TENANT, "auth_method": "federated_credential",
        "trust_binding": {"tenant_id": FA.TENANT}, "display_name": "contoso"})
    s.scopes.add_child_scope(AZ_ROOT, "sub", FA.SUB)
    return s


def _names(view, scope):
    return [(r["name"], r["target"]) for r in view["records"] if r["account"] == scope]


def test_google_cloud_org_and_project_records_are_listed_once(svc):
    svc.results.put(FG.ORG_SCOPE, GD._payload())
    svc.results.put(FG.SCOPE, GD._payload())
    v = svc.outside_estate(workspace_id="ws-a")
    assert _names(v, FG.SCOPE) == []
    names = _names(v, FG.ORG_SCOPE)
    assert ("old.example.com", GD.NOT_HELD) in names and len(names) == len(set(names))


def test_azure_tenant_and_subscription_records_are_listed_once(svc):
    svc.results.put(AZ_ROOT, AZ._payload())
    svc.results.put(FA.SCOPE, AZ._payload())
    v = svc.outside_estate(workspace_id="ws-a")
    assert _names(v, FA.SCOPE) == []
    names = _names(v, AZ_ROOT)
    assert ("old.contoso.com", AZ.OTHER_ADDR) in names and len(names) == len(set(names))


def test_a_member_who_sees_only_the_project_gets_its_own_scan(svc):
    svc.results.put(FG.ORG_SCOPE, GD._payload())
    svc.results.put(FG.SCOPE, GD._payload())
    v = svc.outside_estate(workspace_id="ws-a", visible=_Sees(FG.SCOPE))
    assert ("old.example.com", GD.NOT_HELD) in _names(v, FG.SCOPE)
    assert _names(v, FG.ORG_SCOPE) == []


def test_cloud_posture_sums_a_nested_scan_once_and_says_so(svc):
    p = GD._payload()
    svc.results.put(FG.ORG_SCOPE, p)
    once = {k: dict(v) if isinstance(v, dict) else v
            for k, v in svc.clouds(workspace_id="ws-a")["providers"][1].items()}
    svc.results.put(FG.SCOPE, GD._payload())
    gcp = next(c for c in svc.clouds(workspace_id="ws-a")["providers"]
               if c["provider"] == "gcp")
    assert once["provider"] == "gcp"
    assert gcp["scanned"] == 2 and gcp["nested_scans_not_summed"] == 1
    assert gcp["summary"] == once["summary"]
    assert gcp["severity_counts"] == once["severity_counts"]
    assert gcp["attack_paths"] == once["attack_paths"]
    assert gcp["posture_score"] == once["posture_score"]
    assert sum(gcp["summary"].values()) > 0
    assert {r["scope_uid"] for r in gcp["scopes_by_posture"]} == {FG.ORG_SCOPE, FG.SCOPE}
