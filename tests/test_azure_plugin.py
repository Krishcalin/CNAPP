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
from engine import azure_inventory                                       # noqa: E402
from engine.cnapp_provider import ScanRequest                            # noqa: E402
from providers import azure_plugin                                       # noqa: E402


class AzureHarness:
    name = "azure/exposed"

    def scan(self, *, deny=False, paged=False) -> Outcome:
        rg = F.FakeResourceGraph(F.exposed_estate(), deny_all=deny, page_size=1 if paged else 0)
        session = azure_plugin.AzureSession("public", F.SCOPE, rg)
        sc = azure_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE))
        return Outcome(rows=frozenset((r.check_id, r.resource, r.status) for r in sc.results),
                       calls=tuple(rg.calls), coverage_complete=sc._coverage.complete,
                       pages_split=rg.split)

    def is_read(self, call: str) -> bool:
        # Every Resource Graph query is a read (Microsoft.ResourceGraph/resources/read).
        return call == "subscriptions" or call in azure_inventory.QUERIES


def test_the_azure_plugin_passes_the_conformance_suite():
    h = AzureHarness()
    assert violations(h) == {}
    assert h.scan(paged=True).pages_split == len(azure_inventory.QUERIES)
    assert any(st == "PASS" for _c, _r, st in h.scan().rows), "nothing to lose under denial"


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


def test_open_session_resolves_the_secret_and_does_not_keep_it(monkeypatch):
    pytest.importorskip("azure.identity")
    seen = []

    def reader(ref):
        seen.append(ref)
        return "a-client-secret-value"
    conn = {"environment": "usgov", "auth_method": "client_secret",
            "credential_ref": "secretsmanager://ow/az", "root_scope_uid": F.SCOPE,
            "trust_binding": {"tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47",
                              "client_id": "11111111-2222-3333-4444-555555555555"}}
    s = azure_plugin.open_session(conn, reader)
    assert seen == ["secretsmanager://ow/az"]
    assert s.environment == "usgov" and s.resource_graph.base_url == \
        "https://management.usgovcloudapi.net/"
    assert "a-client-secret-value" not in repr(vars(s)) + repr(vars(s.resource_graph))
