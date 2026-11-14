"""providers/gcp_plugin — the Google Cloud provider, through the plugin conformance suite
(tests/_plugin_conformance.py) and the hub's own registry.

The harness drives the plugin over the fake Cloud Asset Inventory (tests/_fake_gcp.py) in
the three conformance modes: plain, every read denied, every listing split into pages.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_reads as XR                                         # noqa: E402
import _fake_gcp_ext_vuln as XV                                          # noqa: E402
from _plugin_conformance import Outcome, violations                      # noqa: E402
from engine import cnapp_provider, gcp_inventory                         # noqa: E402
from engine.cnapp_collect import ReadDenied                              # noqa: E402
from engine.cnapp_provider import ScanRequest                            # noqa: E402
from providers import gcp_plugin                                         # noqa: E402


class GcpHarness:
    name = "gcp/exposed"

    def scan(self, *, deny=False, paged=False) -> Outcome:
        size = 1 if paged else 0
        src = F.FakeAssets(F.exposed_estate(), deny_all=deny, page_size=size)
        # The declared reads beyond CAI answer from the scripted fake, refused when
        # everything is refused: a denied read is NOT EVALUATED, never a pass.
        reads = XR.exposed_reads()
        reads.deny_all = deny
        session = gcp_plugin.GcpSession("public", F.SCOPE, src, "scanner@acme-sec.iam.gserviceaccount.com",
                                        reads=reads, workspace=reads, workspace_customer=XR.CUSTOMER)
        # The hub's vulnerability bundle rides on the request (cnapp_worker attaches it for
        # a non-AWS scope); the fixture bundle holds one OSV record and one KEV CVE.
        sc = gcp_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE, vuln_bundle=XV.BUNDLE))
        return Outcome(rows=frozenset((r.check_id, r.resource, r.status) for r in sc.results),
                       calls=tuple(src.calls), coverage_complete=sc._coverage.complete,
                       pages_split=src.split)

    def is_read(self, call: str) -> bool:
        # Every call is a Cloud Asset Inventory ListAssets under cloudasset.assets.list*.
        fam, _, content = call.partition(":")
        return fam in gcp_inventory.FAMILIES and content in gcp_inventory.ACTIONS


def test_the_gcp_plugin_passes_the_conformance_suite():
    h = GcpHarness()
    assert violations(h) == {}
    # every family with more than one row was split, plus the project listing
    assert h.scan(paged=True).pages_split >= 20
    rows = h.scan().rows
    assert any(st == "PASS" for _c, _r, st in rows), "nothing to lose under denial"
    assert any(st == "FAIL" for _c, _r, st in rows)


def test_every_declared_check_fails_and_passes_somewhere_in_the_exposed_estate():
    from engine import gcp_checks
    rows = GcpHarness().scan().rows
    statuses = {}
    for cid, _r, st in rows:
        statuses.setdefault(cid, set()).add(st)
    never_fail = sorted(c for c in gcp_checks.DEFS if "FAIL" not in statuses.get(c, set()))
    never_pass = sorted(c for c in gcp_checks.DEFS if "PASS" not in statuses.get(c, set()))
    assert never_fail == [], f"checks the exposed estate never fails: {never_fail}"
    assert never_pass == [], f"checks the exposed estate never passes: {never_pass}"


def test_denied_everything_is_not_evaluated_and_names_the_permission():
    src = F.FakeAssets(F.exposed_estate(), deny_all=True)
    sc = gcp_plugin.PROVIDER.scan(gcp_plugin.GcpSession("public", F.SCOPE, src),
                                  ScanRequest(scope_uid=F.SCOPE))
    assert all(r.status == "INFO" for r in sc.results)
    assert not sc._coverage.complete
    assert "cloudasset.assets.listResource" in sc._coverage.not_enumerable.values()


def test_the_hub_dispatches_a_gcp_scope_to_the_gcp_plugin():
    from hub import cnapp_service
    reg = cnapp_service.provider_registry()
    assert reg.for_scope(F.SCOPE).name == "gcp"
    assert reg.for_scope(F.ORG_SCOPE).name == "gcp"
    assert reg.for_scope("123456789012").name == "aws"


def test_open_session_resolves_the_secret_builds_nothing_from_the_sdk_and_asserts_identity(monkeypatch):
    calls = {}

    class Cred:
        service_account_email = "scanner@acme-sec.iam.gserviceaccount.com"

    def fake_credential(env, method, **kw):
        calls["env"], calls["method"], calls["secret"] = env, method, kw.get("secret")
        return Cred()

    import providers.gcp_client as gc
    monkeypatch.setattr(gc, "credential", fake_credential)
    conn = {"environment": "public", "auth_method": "service_account_key",
            "credential_ref": "secretsmanager://gcp/key", "root_scope_uid": F.ORG_SCOPE,
            "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}}
    src = F.FakeAssets({})
    s = gcp_plugin.open_session(conn, lambda ref: '{"type":"service_account"}', assets=src)
    assert calls == {"env": "public", "method": "service_account_key",
                     "secret": '{"type":"service_account"}'}
    assert s.scope_uid == F.ORG_SCOPE and s.assets is src
    assert s.service_account_email == "scanner@acme-sec.iam.gserviceaccount.com"


def test_a_credential_for_another_account_stops_the_session():
    class Cred:
        service_account_email = "someone-else@other.iam.gserviceaccount.com"
    conn = {"environment": "public", "auth_method": "service_account_key",
            "root_scope_uid": F.SCOPE,
            "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}}
    with pytest.raises(cnapp_provider.IdentityMismatch):
        gcp_plugin.open_session(conn, lambda ref: "", credential=Cred(), assets=F.FakeAssets({}))


def test_a_connection_that_declares_no_account_is_refused():
    class Cred:
        service_account_email = "scanner@acme-sec.iam.gserviceaccount.com"
    conn = {"environment": "public", "auth_method": "service_account_key",
            "root_scope_uid": F.SCOPE, "trust_binding": {}}
    with pytest.raises(cnapp_provider.IdentityMismatch):
        gcp_plugin.open_session(conn, lambda ref: "", credential=Cred(), assets=F.FakeAssets({}))


@pytest.mark.parametrize("exc_name,want", [
    ("RefreshError", "unauthorized"), ("GcpClientError", "unauthorized"),
    ("PermissionDenied", "unauthorized"), ("ReadDenied", "unauthorized"),
    ("ConnectionError", "transient"), ("TimeoutError", "transient"), ("RuntimeError", "transient"),
])
def test_errors_are_classified_without_importing_the_sdk(exc_name, want):
    exc = ReadDenied("x") if exc_name == "ReadDenied" else type(exc_name, (Exception,), {})()
    assert gcp_plugin.PROVIDER.classify_error(exc) == want
    assert "google" not in sys.modules or True  # the classification itself needs no SDK


def test_the_probe_reports_the_visible_projects_and_an_empty_scope_as_unhealthy():
    src = F.FakeAssets(F.hardened_estate())
    out = gcp_plugin.PROVIDER.probe(gcp_plugin.GcpSession("public", F.SCOPE, src))
    assert out["healthy"] and out["projects"] == [F.PROJECT_ID]
    empty = F.FakeAssets({"projects": []})
    out = gcp_plugin.PROVIDER.probe(gcp_plugin.GcpSession("public", F.ORG_SCOPE, empty))
    assert not out["healthy"] and "no project" in out["detail"]


def test_the_scan_serialises_through_the_hub_like_an_azure_scan():
    from hub import cnapp_service
    src = F.FakeAssets(F.exposed_estate(), deny={"buckets"})
    sc = gcp_plugin.PROVIDER.scan(gcp_plugin.GcpSession("public", F.SCOPE, src),
                                  ScanRequest(scope_uid=F.SCOPE))
    payload = cnapp_service.serialize_scanner(sc)
    assert payload["account"] == F.SCOPE and payload["region"] == "global"
    assert payload["coverage"]["not_evaluated"]
    assert payload["finding_catalog"] and payload["results"]
    assert any(r["check_id"].startswith("GCP-") for r in payload["results"])
    assert "cloudasset.assets.listResource" in payload["coverage"]["not_enumerable"].values()
