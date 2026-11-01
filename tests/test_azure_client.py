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
