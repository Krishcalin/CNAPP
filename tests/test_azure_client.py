"""providers/azure_client — the Azure client factory (D15 rule 3; Phase 1, Azure A).

Pinned with the real SDK, offline:
  * each credential asks ONLY its own environment's login host for a token (no instance
    discovery reaching the public cloud from a sovereign tenant), shown by the egress
    replay refusing the request and recording where it went;
  * building clients makes no network call at all;
  * the Resource Graph endpoint comes from the connection's environment, ignores the
    ambient ``AZURE_CLOUD`` setting, and is refused if the SDK and the registry disagree;
  * SDK errors leave as ReadDenied / ReadThrottled, and every query is rate-limited.
"""
import datetime
import os
import sys
import time
import types

import pytest

pytest.importorskip("azure.identity")
pytest.importorskip("azure.mgmt.resourcegraph")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from azure.core.exceptions import HttpResponseError                     # noqa: E402

from _egress_replay import egress_replay                                 # noqa: E402
from engine import cnapp_endpoints                                       # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled               # noqa: E402
from providers import azure_client as C                                  # noqa: E402

TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
APP = "11111111-2222-3333-4444-555555555555"
SUB_SCOPE = "azure.sub.0b1f6471-1bf0-4dda-aec3-111122223333"


def _pem() -> str:
    """A throwaway self-signed certificate and key, as a certificate credential holds."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "overwatch-test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
            + cert.public_bytes(serialization.Encoding.PEM)).decode()


_METHODS = {"client_secret": lambda: {"secret": "s3cret"},
            "federated_credential": lambda: {"assertion": lambda: "signed.jwt.here"},
            "certificate": lambda: {"secret": _pem()}}


@pytest.mark.parametrize("environment", ["public", "usgov", "china"])
@pytest.mark.parametrize("method", sorted(_METHODS))
def test_a_token_is_requested_only_from_the_environments_own_login_host(
        environment, method, monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)        # the SDK's retry backoff
    cred = C.credential(environment, TENANT, APP, method, **_METHODS[method]())
    with egress_replay() as seen:
        with pytest.raises(Exception):
            cred.get_token("https://management.azure.com/.default")
    assert {h for _how, h in seen} == {cnapp_endpoints.get("azure", environment).token[0]}


def test_building_every_client_makes_no_network_call():
    with egress_replay() as seen:
        for env in C.CLOUDS:
            for method in sorted(_METHODS):
                cred = C.credential(env, TENANT, APP, method, **_METHODS[method]())
            C.ResourceGraphSource(cred, env, SUB_SCOPE)
    assert seen == []


@pytest.mark.parametrize("environment, base, scope", [
    ("public", "https://management.azure.com/", "https://management.azure.com/.default"),
    ("usgov", "https://management.usgovcloudapi.net/",
     "https://management.core.usgovcloudapi.net/.default"),
    ("china", "https://management.chinacloudapi.cn/",
     "https://management.chinacloudapi.cn/.default"),
])
def test_the_endpoint_follows_the_connection_not_the_ambient_cloud(
        environment, base, scope, monkeypatch):
    """azure.core.settings reads AZURE_CLOUD; a client left to it would follow the env."""
    monkeypatch.setenv("AZURE_CLOUD", "AzureChinaCloud" if environment != "china"
                       else "AzureCloud")
    src = C.ResourceGraphSource(C.credential(environment, TENANT, APP, "client_secret",
                                             secret="s"), environment, SUB_SCOPE)
    assert src.base_url == base
    assert list(src._client._config.credential_scopes) == [scope]


def test_an_sdk_endpoint_the_registry_does_not_know_is_refused(monkeypatch):
    real = cnapp_endpoints.get("azure", "usgov")
    fake = cnapp_endpoints.Environment("azure", "usgov", "us-gov", token=real.token,
                                       inventory=("management.example.us",))
    monkeypatch.setattr(C.cnapp_endpoints, "get", lambda p, n: fake)
    with pytest.raises(C.AzureClientError, match="refusing"):
        C.ResourceGraphSource(object(), "usgov", SUB_SCOPE)


@pytest.mark.parametrize("args, says", [
    (("public", TENANT, APP, "managed_identity"), "not available"),
    (("public", TENANT, APP, "password"), "not available"),
    (("public", "", APP, "client_secret"), "tenant_id and client_id"),
    (("public", TENANT, APP, "client_secret"), "needs the secret"),
    (("public", TENANT, APP, "certificate"), "needs the certificate"),
    (("public", TENANT, APP, "federated_credential"), "assertion provider"),
    (("germany", TENANT, APP, "client_secret"), "environment must be one of"),
])
def test_a_connection_the_factory_cannot_use_is_refused(args, says):
    with pytest.raises(C.AzureClientError, match=says):
        C.credential(*args)


class _Bucket:
    def __init__(self):
        self.taken = 0

    def acquire(self):
        self.taken += 1
        return 0.0


def _source(scope=SUB_SCOPE, bucket=None):
    return C.ResourceGraphSource(C.credential("public", TENANT, APP, "client_secret",
                                              secret="s"), "public", scope, bucket=bucket)


def _error(status, code=""):
    e = HttpResponseError(message="scripted")
    e.status_code = status
    e.error = types.SimpleNamespace(code=code)
    return e


@pytest.mark.parametrize("status, code, raised", [
    (403, "AuthorizationFailed", ReadDenied), (401, "", ReadDenied),
    (429, "RateLimiting", ReadThrottled), (500, "InternalError", HttpResponseError),
])
def test_sdk_errors_leave_as_collection_outcomes(status, code, raised, monkeypatch):
    src = _source()
    monkeypatch.setattr(src._client, "resources", lambda req: (_ for _ in ()).throw(
        _error(status, code)))
    with pytest.raises(raised):
        src.query("resources | take 1")


def test_a_page_carries_its_token_and_truncation_and_every_query_is_rate_limited(
        monkeypatch):
    bucket, sent = _Bucket(), []
    src = _source("azure.mg.contoso-prod", bucket)

    def answer(req):
        sent.append(req)
        return types.SimpleNamespace(data=[{"id": "x"}], skip_token="next",
                                     result_truncated="true")
    monkeypatch.setattr(src._client, "resources", answer)
    page = src.query("resources | take 1", skip_token="t1")
    assert (page.rows, page.next_token, page.truncated) == ([{"id": "x"}], "next", True)
    assert bucket.taken == 1
    req = sent[0]
    assert req.management_groups == ["contoso-prod"] and req.subscriptions is None
    assert req.options.skip_token == "t1" and req.options.top == C.PAGE_SIZE


def test_the_bucket_paces_queries_to_the_resource_graph_quota():
    from engine.cnapp_ratelimit import TokenBucket
    now = [0.0]
    bucket = TokenBucket(C.ARG_BURST, C.ARG_RATE, clock=lambda: now[0],
                         sleep=lambda s: now.__setitem__(0, now[0] + s))
    for _ in range(C.ARG_BURST + 15):
        bucket.acquire()
    assert now[0] == pytest.approx(15 / C.ARG_RATE)       # the burst, then 3 per second


# ── Microsoft Graph (Azure slice 4) ──────────────────────────────────────────
@pytest.mark.parametrize("environment, graph_host, want", [
    ("public", None, "graph.microsoft.com"),
    ("usgov", None, "graph.microsoft.us"),
    ("usgov", "dod-graph.microsoft.us", "dod-graph.microsoft.us"),
    ("china", None, "microsoftgraph.chinacloudapi.cn"),
])
def test_graph_is_pinned_to_the_environments_own_host(environment, graph_host, want):
    src = C.GraphSource(object(), environment, graph_host=graph_host)
    assert (src.host, src.base_url) == (want, f"https://{want}/v1.0")


def test_a_graph_host_the_environment_does_not_have_is_refused():
    with pytest.raises(C.AzureClientError, match="not a Graph host"):
        C.GraphSource(object(), "usgov", graph_host="graph.microsoft.com")


def test_graph_asks_for_a_token_for_its_own_host_and_calls_only_it(monkeypatch):
    from _fake_azure import FakeCredential
    monkeypatch.setattr(time, "sleep", lambda s: None)
    cred = FakeCredential("t")
    src = C.GraphSource(cred, "usgov")
    with egress_replay() as seen:
        with pytest.raises(Exception):
            src.get("/organization")
    assert set(cred.scopes) == {"https://graph.microsoft.us/.default"}
    assert {h for _how, h in seen} == {"graph.microsoft.us"}


def test_a_next_page_on_another_host_is_refused_before_any_call():
    src = C.GraphSource(object(), "public")
    with egress_replay() as seen:
        with pytest.raises(C.AzureClientError, match="another host"):
            src.get("/applications", next_link="https://graph.example.invalid/v1.0/x")
    assert seen == []


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


@pytest.mark.parametrize("status, code, raised", [
    (403, "Authorization_RequestDenied", ReadDenied),
    (403, "Authentication_RequestFromNonPremiumTenantOrB2CTenant", C.ReadUnavailable),
    (429, "TooManyRequests", ReadThrottled),
    (404, "Request_ResourceNotFound", C.ReadUnavailable),
    (500, "InternalServerError", HttpResponseError),
])
def test_graph_errors_leave_as_collection_outcomes(status, code, raised, monkeypatch):
    src = C.GraphSource(object(), "public", bucket=_Bucket())
    monkeypatch.setattr(src._client, "send_request",
                        lambda req: _Resp(status, {"error": {"code": code, "message": "x"}}))
    with pytest.raises(raised):
        src.get("/applications")


def test_a_graph_page_and_its_url(monkeypatch):
    bucket, sent = _Bucket(), []
    src = C.GraphSource(object(), "public", bucket=bucket)
    nxt = "https://graph.microsoft.com/v1.0/servicePrincipals?$skiptoken=x"

    def answer(req):
        sent.append(req.url)
        return _Resp(200, {"value": [{"id": "a"}], "@odata.nextLink": nxt})
    monkeypatch.setattr(src._client, "send_request", answer)
    page = src.get("/servicePrincipals", {"$filter": "appId eq 'g'", "$select": "id,appRoles"})
    assert page.rows == [{"id": "a"}] and page.next_token == nxt
    assert sent == ["https://graph.microsoft.com/v1.0/servicePrincipals"
                    "?$filter=appId%20eq%20'g'&$select=id,appRoles"]
    assert src.get("/policies/authorizationPolicy", single=True).rows == \
        [{"value": [{"id": "a"}], "@odata.nextLink": nxt}]
    assert bucket.taken == 2


# ── blob containers, through Resource Manager on azure-core (Azure path #8) ──
_SUB = "0b1f6471-1bf0-4dda-aec3-111122223333"


def _blobs(environment="public", bucket=None, cred=None):
    return C.BlobContainerSource(cred or object(), environment, bucket=bucket or _Bucket())


@pytest.mark.parametrize("environment, host, scope", [
    ("public", "management.azure.com", "https://management.azure.com/.default"),
    ("usgov", "management.usgovcloudapi.net",
     "https://management.core.usgovcloudapi.net/.default"),
    ("china", "management.chinacloudapi.cn", "https://management.chinacloudapi.cn/.default"),
])
def test_the_container_source_is_pinned_to_the_environments_resource_manager(
        environment, host, scope, monkeypatch):
    monkeypatch.setenv("AZURE_CLOUD", "AzureChinaCloud" if environment != "china"
                       else "AzureCloud")
    with egress_replay() as seen:
        src = _blobs(environment)
    assert seen == [] and (src.host, src.scope) == (host, scope)
    assert (host,) == cnapp_endpoints.get("azure", environment).inventory
    assert src.url(_SUB, "rg-app", "acct").startswith(
        f"https://{host}/subscriptions/{_SUB}/resourceGroups/rg-app/providers/"
        f"Microsoft.Storage/storageAccounts/acct/blobServices/default/containers?api-version=")


def test_a_resource_manager_the_registry_does_not_know_is_refused_for_containers(monkeypatch):
    real = cnapp_endpoints.get("azure", "usgov")
    fake = cnapp_endpoints.Environment("azure", "usgov", "us-gov", token=real.token,
                                       inventory=("management.example.us",))
    monkeypatch.setattr(C.cnapp_endpoints, "get", lambda p, n: fake)
    with pytest.raises(C.AzureClientError, match="refusing"):
        C.BlobContainerSource(object(), "usgov")


@pytest.mark.parametrize("sub, rg, account", [
    (_SUB, "..", "acct"), (_SUB, ".", "acct"), (_SUB, "rg/../other", "acct"),
    (_SUB, "rg", "acct?api-version=x"), (_SUB, "rg", "acct#x"), ("", "rg", "acct"),
    (_SUB, "rg.", "acct"), (_SUB, "rg", ""),
])
def test_a_url_is_never_built_from_a_segment_resource_manager_does_not_allow(sub, rg, account):
    with egress_replay() as seen:
        with pytest.raises(C.AzureClientError, match="not a resource name"):
            _blobs().list(sub, rg, account)
    assert seen == []


def test_a_resource_group_name_resource_manager_allows_is_kept_and_quoted():
    # Percent-encoded as the Azure SDK's own path serializer does (quote, safe='').
    assert "/resourceGroups/rg_App-1.%28prod%29/" in _blobs().url(_SUB, "rg_App-1.(prod)", "a")
    assert "/resourceGroups/r%C3%A9seau/" in _blobs().url(_SUB, "réseau", "a")


def test_the_containers_are_listed_with_get_and_every_page_on_the_same_host(monkeypatch):
    bucket, sent = _Bucket(), []
    src = _blobs(bucket=bucket)
    nxt = "https://management.azure.com/subscriptions/x/containers?$skiptoken=2"
    pages = iter([
        {"value": [{"id": "/c/a", "name": "a", "properties": {"publicAccess": "Container"}}],
         "nextLink": nxt},
        {"value": [{"id": "/c/b", "name": "b", "properties": {}}]}])

    def answer(req):
        sent.append((req.method, req.url))
        return _Resp(200, next(pages))
    monkeypatch.setattr(src._client, "send_request", answer)
    assert src.list(_SUB, "rg-app", "acct") == [
        {"id": "/c/a", "name": "a", "publicAccess": "Container"},
        {"id": "/c/b", "name": "b", "publicAccess": None}]
    assert [m for m, _ in sent] == ["GET", "GET"] and sent[1][1] == nxt
    assert bucket.taken == 2


def test_a_next_page_on_another_host_is_refused_for_containers(monkeypatch):
    src = _blobs()
    monkeypatch.setattr(src._client, "send_request", lambda req: _Resp(200, {
        "value": [], "nextLink": "https://management.example.invalid/next"}))
    with pytest.raises(C.AzureClientError, match="another host"):
        src.list(_SUB, "rg-app", "acct")


def test_a_listing_still_paging_at_the_limit_is_unavailable_not_partial(monkeypatch):
    src = _blobs()
    monkeypatch.setattr(src._client, "send_request", lambda req: _Resp(200, {
        "value": [{"id": "/c", "name": "c"}],
        "nextLink": "https://management.azure.com/next"}))
    with pytest.raises(C.ReadUnavailable, match="still paging"):
        src.list(_SUB, "rg-app", "acct")


@pytest.mark.parametrize("status, code, raised", [
    (403, "AuthorizationFailed", ReadDenied), (401, "", ReadDenied),
    (429, "TooManyRequests", ReadThrottled), (404, "ResourceNotFound", C.ReadUnavailable),
    (503, "ServiceUnavailable", C.ReadUnavailable),
    # One account's odd answer is that account's gap, not an aborted scan of every other.
    (400, "InvalidApiVersion", C.ReadUnavailable), (409, "AccountIsDisabled", C.ReadUnavailable),
])
def test_container_errors_leave_as_collection_outcomes(status, code, raised, monkeypatch):
    src = _blobs()
    monkeypatch.setattr(src._client, "send_request",
                        lambda req: _Resp(status, {"error": {"code": code}}))
    with pytest.raises(raised) as e:
        src.list(_SUB, "rg-app", "acct")
    if raised is ReadDenied:
        assert e.value.action == C.CONTAINERS_ACTION


def test_the_container_listing_asks_for_a_resource_manager_token_and_calls_only_it(
        monkeypatch):
    from _fake_azure import FakeCredential
    monkeypatch.setattr(time, "sleep", lambda s: None)
    cred = FakeCredential("t")
    src = _blobs("usgov", cred=cred)
    with egress_replay() as seen:
        with pytest.raises(Exception):
            src.list(_SUB, "rg-app", "acct")
    assert set(cred.scopes) == {"https://management.core.usgovcloudapi.net/.default"}
    assert {h for _how, h in seen} == {"management.usgovcloudapi.net"}


# ── federated identity credentials, through azure-mgmt-msi (K8s slice 3) ──────
pytest.importorskip("azure.mgmt.msi")

FIC_ROW = types.SimpleNamespace(
    name="k8s", id="/subscriptions/s/.../federatedIdentityCredentials/k8s",
    issuer="https://oidc.example.invalid/cluster",
    subject="system:serviceaccount:app:wi", audiences=["api://AzureADTokenExchange"])


class _FicOps:
    def __init__(self, exc=None, rows=()):
        self.exc, self.rows, self.calls = exc, list(rows), []

    @property
    def federated_identity_credentials(self):
        return self

    def list(self, resource_group, resource_name, **kw):
        self.calls.append((resource_group, resource_name))
        if self.exc is not None:
            raise self.exc
        return iter(self.rows)


def _fic_source(environment="public"):
    return C.FederatedCredentialSource(
        C.credential(environment, TENANT, APP, "client_secret", secret="s"), environment)


def test_building_the_federated_credential_source_makes_no_network_call():
    with egress_replay() as seen:
        for env in C.CLOUDS:
            _fic_source(env)
    assert seen == []


@pytest.mark.parametrize("environment, scope", [
    ("public", "https://management.azure.com/.default"),
    ("usgov", "https://management.core.usgovcloudapi.net/.default"),
    ("china", "https://management.chinacloudapi.cn/.default"),
])
def test_each_environment_asks_only_its_own_resource_manager(environment, scope, monkeypatch):
    """The SDK derives its endpoints from the cloud; a sovereign tenant's identity reads
    must not fall back to the public one, whatever the ambient setting says."""
    monkeypatch.setenv("AZURE_CLOUD", "AzureChinaCloud" if environment != "china"
                       else "AzureCloud")
    src = _fic_source(environment)
    client = src._client("0b1f6471-1bf0-4dda-aec3-111122223333")
    assert list(client._config.credential_scopes) == [scope]
    (host,) = cnapp_endpoints.get("azure", environment).inventory
    assert src._base_url.startswith(f"https://{host}")


def test_an_sdk_resource_manager_the_registry_does_not_know_is_refused(monkeypatch):
    real = cnapp_endpoints.get("azure", "usgov")
    fake = cnapp_endpoints.Environment("azure", "usgov", "us-gov", token=real.token,
                                       inventory=("management.example.us",))
    monkeypatch.setattr(C.cnapp_endpoints, "get", lambda p, n: fake)
    with pytest.raises(C.AzureClientError, match="refusing"):
        C.FederatedCredentialSource(object(), "usgov")


def test_the_credentials_of_one_identity_are_listed_as_plain_rows(monkeypatch):
    src = _fic_source()
    ops = _FicOps(rows=[FIC_ROW])
    monkeypatch.setattr(src, "_client", lambda sub: ops)
    assert src.list("sub-1", "rg-app", "mi-app") == [
        {"name": "k8s", "id": FIC_ROW.id, "issuer": FIC_ROW.issuer,
         "subject": FIC_ROW.subject, "audiences": ["api://AzureADTokenExchange"]}]
    assert ops.calls == [("rg-app", "mi-app")]


@pytest.mark.parametrize("status, code, raised", [
    (403, "AuthorizationFailed", ReadDenied), (401, "", ReadDenied),
    (429, "RateLimiting", ReadThrottled),
    # One identity deleted since the listing, or one outage: that identity's gap.
    (404, "ResourceNotFound", C.ReadUnavailable), (500, "InternalError", C.ReadUnavailable),
    (400, "BadRequest", HttpResponseError),
])
def test_a_refused_identity_read_leaves_as_a_collection_outcome(status, code, raised,
                                                                monkeypatch):
    src = _fic_source()
    monkeypatch.setattr(src, "_client", lambda sub: _FicOps(exc=_error(status, code)))
    with pytest.raises(raised) as e:
        src.list("sub-1", "rg-app", "mi-app")
    if raised is ReadDenied:
        assert e.value.action == C.FIC_ACTION


def test_one_client_is_built_per_subscription_and_reused():
    """Federated credentials are read per identity, so a tenant with many subscriptions
    would otherwise rebuild a client (and its token policy) on every read."""
    src = _fic_source()
    first = src._client("sub-a")
    assert src._client("sub-a") is first
    assert src._client("sub-b") is not first
    assert len(src._clients) == 2
