"""providers/azure_plugin — the Azure provider, through the plugin conformance suite
(tests/_plugin_conformance.py) and the hub's own registry.

The harness is the Resource Graph fake (tests/_fake_azure.py) over the exposed estate:
every read refused for "denied is never PASS", one row per page for "every page is read".
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from _plugin_conformance import Outcome, violations                      # noqa: E402
from engine import azure_directory, azure_inventory                       # noqa: E402
from engine.cnapp_provider import ScanRequest                            # noqa: E402
from providers import azure_plugin                                       # noqa: E402


class AzureHarness:
    name = "azure/exposed"

    def scan(self, *, deny=False, paged=False) -> Outcome:
        size = 1 if paged else 0
        rg = F.FakeResourceGraph(F.exposed_estate(), deny_all=deny, page_size=size)
        graph = F.FakeGraph(F.entra_estate(), deny_all=deny, page_size=size)
        blobs = F.FakeBlobContainers(
            {"leakystore": [F.container("leakystore", "public", "Container")]},
            deny_all=deny)
        arm = F.FakeArm(F.exposed_arm(), deny_all=deny)
        session = azure_plugin.AzureSession("public", F.SCOPE, rg, directory=graph,
                                            tenant_id=F.TENANT, container_source=blobs,
                                            arm_source=arm)
        sc = azure_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE))
        return Outcome(rows=frozenset((r.check_id, r.resource, r.status) for r in sc.results),
                       calls=tuple(rg.calls) + tuple(f"graph:{c}" for c in graph.calls)
                       + tuple(f"containers:{c[2]}" for c in blobs.calls)
                       + tuple(f"arm:{c}" for c in arm.calls),
                       coverage_complete=sc._coverage.complete,
                       pages_split=rg.split + graph.split)

    def is_read(self, call: str) -> bool:
        # Every Resource Graph query is a read (Microsoft.ResourceGraph/resources/read),
        # every Graph call here is a GET under a .Read. permission, and a container listing
        # is a GET under .../blobServices/containers/read.
        if call.startswith("graph:"):
            return call[6:] in azure_directory.READS
        if call.startswith("containers:"):
            return True
        if call.startswith("arm:"):
            # A Resource Manager GET declared in engine/azure_arm, every one a .../read.
            from engine import azure_arm
            return call[4:].split(":", 1)[0] in azure_arm.READS
        return call == "subscriptions" or call in azure_inventory.QUERIES


def test_the_azure_plugin_passes_the_conformance_suite():
    h = AzureHarness()
    assert violations(h) == {}
    assert h.scan(paged=True).pages_split >= len(azure_inventory.QUERIES) + 1
    assert any(c.startswith("AZ-ENT-") for c, _r, _s in h.scan().rows)
    assert any(st == "PASS" for _c, _r, st in h.scan().rows), "nothing to lose under denial"
    assert ("AZ-STG-06", "FAIL") in {(c, s) for c, _r, s in h.scan().rows}, \
        "the container read is exercised, not skipped"


def test_open_session_builds_a_container_source_for_the_connections_environment():
    pytest.importorskip("azure.identity")
    from providers import azure_client
    s = azure_plugin.open_session(_CONN, lambda r: "s", credential=F.FakeCredential(TENANT))
    assert isinstance(s.container_source, azure_client.BlobContainerSource)
    assert s.container_source.host == "management.usgovcloudapi.net"


def test_the_hub_dispatches_an_azure_scope_to_the_azure_plugin():
    from hub import cnapp_service
    reg = cnapp_service.provider_registry()
    assert reg.for_scope(F.SCOPE) is azure_plugin.PROVIDER
    assert reg.for_scope("123456789012").name == "aws"


def test_the_default_runner_scans_an_azure_scope():
    from hub import cnapp_service
    session = azure_plugin.AzureSession("public", F.SCOPE,
                                        F.FakeResourceGraph(F.exposed_estate()))
    sc = cnapp_service.default_scan_runner(session, cnapp_service.ScanSpec(scope_uid=F.SCOPE))
    assert sc.account == F.SCOPE and any(r.status == "FAIL" for r in sc.results)


TENANT = "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
_CONN = {"environment": "usgov", "auth_method": "client_secret",
         "credential_ref": "secretsmanager://ow/az", "root_scope_uid": F.SCOPE,
         "trust_binding": {"tenant_id": TENANT,
                           "client_id": "11111111-2222-3333-4444-555555555555"}}


def test_open_session_resolves_the_secret_and_calls_nothing(monkeypatch):
    """The real credential, built from the resolved secret; only the token read that
    asserts the tenant is stubbed, so nothing leaves the machine."""
    pytest.importorskip("azure.identity")
    from _egress_replay import egress_replay
    from providers import azure_client
    monkeypatch.setattr(azure_client, "token_tenant", lambda cred, env: TENANT)
    seen_refs = []

    def reader(ref):
        seen_refs.append(ref)
        return "a-client-secret-value"
    with egress_replay() as seen:
        s = azure_plugin.open_session(_CONN, reader)
    assert seen == [] and seen_refs == ["secretsmanager://ow/az"]
    assert s.environment == "usgov" and s.resource_graph.base_url ==         "https://management.usgovcloudapi.net/"
    assert "a-client-secret-value" not in repr(vars(s)) + repr(vars(s.resource_graph))


def test_the_tenant_is_read_from_a_token_for_the_environments_resource_manager():
    pytest.importorskip("azure.identity")
    cred = F.FakeCredential(TENANT)
    azure_plugin.open_session(_CONN, lambda r: "unused", credential=cred)
    assert cred.scopes == ["https://management.core.usgovcloudapi.net/.default"]


def test_a_token_for_another_tenant_stops_the_session():
    """The confused-deputy hard stop: a multi-tenant app holds tokens for every tenant
    that consented to it, so the token's tenant must be the connection's own."""
    pytest.importorskip("azure.identity")
    from engine.cnapp_provider import IdentityMismatch
    with pytest.raises(IdentityMismatch, match="not the connection's tenant"):
        azure_plugin.open_session(_CONN, lambda r: "s",
                                  credential=F.FakeCredential("a-different-tenant"))


@pytest.mark.parametrize("exc_name, want", [
    ("ClientAuthenticationError", "unauthorized"), ("AzureClientError", "unauthorized"),
    ("ServiceRequestError", "transient"), ("ReadThrottled", "transient"),
])
def test_errors_are_classified_without_importing_the_sdk(exc_name, want):
    exc = type(exc_name, (Exception,), {})()
    assert azure_plugin.PROVIDER.classify_error(exc) == want


def test_the_directory_is_read_on_the_root_scope_only():
    """Entra belongs to the tenant: a subscription under a management-group connection is
    scanned for its resources, without repeating the tenant's Entra findings."""
    pytest.importorskip("azure.identity")
    from providers import azure_client
    conn = dict(_CONN, root_scope_uid="azure.mg.contoso-prod",
                trust_binding=dict(_CONN["trust_binding"], graph_host="dod-graph.microsoft.us"))
    root = azure_plugin.open_session(conn, lambda r: "s", credential=F.FakeCredential(TENANT))
    child = azure_plugin.open_session(conn, lambda r: "s", credential=F.FakeCredential(TENANT),
                                      scope_uid=F.SCOPE)
    assert isinstance(root.directory, azure_client.GraphSource)
    assert root.directory.host == "dod-graph.microsoft.us" and root.tenant_id == TENANT
    assert child.directory is None
