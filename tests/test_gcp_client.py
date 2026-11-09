"""providers/gcp_client — the one place a Google Cloud SDK object is built. Nothing here
reaches the network: credentials are judged on what they are built from, and the Asset
source is driven through a fake client that returns the SDK's own page objects."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_endpoints                                       # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable  # noqa: E402
from engine.cnapp_ratelimit import TokenBucket                           # noqa: E402
from providers import gcp_client as gc                                   # noqa: E402

SA = "scanner@acme-sec.iam.gserviceaccount.com"


def test_an_unknown_environment_or_method_is_refused_before_any_sdk_object_exists():
    with pytest.raises(gc.GcpClientError):
        gc.credential("mars", "service_account_key", secret="{}")
    with pytest.raises(gc.GcpClientError):
        gc.credential("public", "password", secret="x")


def test_a_key_connection_needs_a_service_account_key_and_nothing_else():
    with pytest.raises(gc.GcpClientError):
        gc.credential("public", "service_account_key", secret=None)
    with pytest.raises(gc.GcpClientError):
        gc.credential("public", "service_account_key", secret="not json")
    with pytest.raises(gc.GcpClientError):
        gc.credential("public", "service_account_key",
                      secret=json.dumps({"type": "authorized_user", "client_email": SA}))


def test_a_federation_connection_needs_the_assertion_the_audience_and_the_account():
    with pytest.raises(gc.GcpClientError):
        gc.credential("public", "workload_identity_federation")
    with pytest.raises(gc.GcpClientError):
        gc.credential("public", "workload_identity_federation", assertion=lambda: "t", audience="a")


def test_a_federation_credential_is_pinned_to_the_registry_hosts_and_the_read_scope():
    env = cnapp_endpoints.get("gcp", "public")
    cred = gc.credential("public", "workload_identity_federation", assertion=lambda: "aws-sigv4-blob",
                         audience="//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/aws",
                         service_account_email=SA)
    assert cred._token_url == f"https://{env.token[0]}/v1/token"
    assert cred._service_account_impersonation_url.startswith(f"https://{env.token[1]}/v1/projects/-/serviceAccounts/{SA}")
    assert gc.identity(cred) == SA
    assert list(cred.scopes or cred._scopes) == [gc.READ_SCOPE]


def test_identity_is_read_from_the_credential_not_the_network():
    class Key:
        service_account_email = SA
    assert gc.identity(Key()) == SA

    class Anonymous:
        service_account_email = "default"
    assert gc.identity(Anonymous()) == ""


# ── the Asset source over a fake client ────────────────────────────────────────
class _Pages:
    def __init__(self, page):
        self.pages = iter([page])


class _Page:
    def __init__(self, assets, token=""):
        self.assets, self.next_page_token = assets, token


def _asset(name):
    from google.cloud import asset_v1
    return asset_v1.Asset(name=name, asset_type="storage.googleapis.com/Bucket",
                          ancestors=["projects/1", "organizations/2"])


class FakeClient:
    def __init__(self, *, raise_=None, assets=(), token=""):
        self.raise_, self.assets, self.token = raise_, assets, token
        self.requests = []

    def list_assets(self, request):
        self.requests.append(request)
        if self.raise_ is not None:
            raise self.raise_
        return _Pages(_Page(list(self.assets), self.token))


def _source(client):
    return gc.AssetSource(None, "public", client=client, bucket=TokenBucket(100, 100))


def test_a_page_is_converted_to_cai_json_with_camel_case_keys_and_its_token_kept():
    src = _source(FakeClient(assets=[_asset("//storage.googleapis.com/b1")], token="next"))
    page = src.list_assets("projects/1", "RESOURCE", ["storage.googleapis.com/Bucket"])
    assert page.rows[0]["name"] == "//storage.googleapis.com/b1"
    assert page.rows[0]["assetType"] == "storage.googleapis.com/Bucket"
    assert page.rows[0]["ancestors"] == ["projects/1", "organizations/2"]
    assert page.next_token == "next" and not page.truncated


def test_the_request_names_the_parent_the_content_type_and_the_asset_types():
    client = FakeClient()
    _source(client).list_assets("organizations/2", "IAM_POLICY", ["a", "b"], page_token="t")
    r = client.requests[0]
    assert r["parent"] == "organizations/2" and r["content_type"] == "IAM_POLICY"
    assert r["asset_types"] == ["a", "b"] and r["page_token"] == "t" and r["page_size"] > 0


def test_permission_denied_is_a_read_denied_naming_the_cloudasset_permission():
    from google.api_core import exceptions as gexc
    with pytest.raises(ReadDenied) as e:
        _source(FakeClient(raise_=gexc.PermissionDenied("no"))).list_assets("projects/1", "IAM_POLICY", ["x"])
    assert e.value.action == "cloudasset.assets.listIamPolicy"


def test_resource_exhausted_is_retried_then_read_throttled():
    from google.api_core import exceptions as gexc
    client = FakeClient(raise_=gexc.ResourceExhausted("quota"))
    with pytest.raises(ReadThrottled):
        _source(client).list_assets("projects/1", "RESOURCE", ["x"])
    assert len(client.requests) == gc.RETRIES


def test_invalid_argument_is_read_unavailable_not_an_empty_page():
    from google.api_core import exceptions as gexc
    with pytest.raises(ReadUnavailable):
        _source(FakeClient(raise_=gexc.InvalidArgument("bad type"))).list_assets("projects/1", "RESOURCE", ["x"])


def test_the_client_is_built_for_the_registry_host_and_universe(monkeypatch):
    seen = {}

    class FakeServiceClient:
        def __init__(self, *, credentials, client_options):
            seen["endpoint"] = client_options.api_endpoint
            seen["universe"] = client_options.universe_domain
    monkeypatch.setattr(gc.asset_v1, "AssetServiceClient", FakeServiceClient)
    gc.AssetSource(object(), "public")
    assert seen == {"endpoint": "cloudasset.googleapis.com:443", "universe": "googleapis.com"}


def test_the_module_never_reaches_for_application_default_credentials():
    import ast
    tree = ast.parse(open(gc.__file__, encoding="utf-8").read())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == "default"]
    imports = [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
               and n.module == "google.auth" and any(a.name == "default" for a in n.names)]
    assert calls == [] and imports == []
