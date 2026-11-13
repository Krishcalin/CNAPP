"""P0.8 — the two marketplace clients, in the provider modules D15 confines their SDKs to.

  * ``providers/azure_client.MarketplaceMeteringClient`` — a token from the Instance Metadata
    Service for the application's OWN managed identity (named by client id, never the node's
    ambient one), then one POST to the Marketplace Metering Service.
  * ``providers/gcp_client.MarketplaceReporter`` — Service Control ``check`` / ``report`` as
    the reporting service account Google Cloud Marketplace mounts, whose token endpoint must
    be Google's.

Offline: the transports are scripted, and the one test that lets a real SDK try the network
does it inside the egress replay, which refuses the connection and records where it went.
"""
import base64
import json
import os
import sys

import pytest

pytest.importorskip("azure.core")
pytest.importorskip("google.auth")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from _egress_replay import egress_replay                                 # noqa: E402
from hub import cnapp_marketplace_metering as mm                         # noqa: E402
from providers import azure_client as AZ                                 # noqa: E402
from providers import gcp_client as G                                    # noqa: E402

CLIENT_ID = "11111111-2222-3333-4444-555555555555"
EVENT = {"resourceUri": "/subscriptions/0/resourceGroups/rg/providers/Microsoft.ContainerService/"
                        "managedClusters/c/providers/Microsoft.KubernetesConfiguration/"
                        "extensions/overwatch",
         "quantity": 3.0, "dimension": mm.DIMENSION,
         "effectiveStartTime": "2023-11-14T22:00:00", "planId": "accounts-metered"}


# ══════════════════════════════════════════════════════════════════════════════
# Azure
# ══════════════════════════════════════════════════════════════════════════════
class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


def _azure(monkeypatch, answers, *, now=1_700_000_000):
    clk = {"t": now}
    c = AZ.MarketplaceMeteringClient(CLIENT_ID, clock=lambda: clk["t"])
    sent = []

    def send(req):
        sent.append(req)
        return answers.pop(0)
    monkeypatch.setattr(c._client, "send_request", send)
    return c, sent, clk


@pytest.mark.parametrize("bad", ["", None, "not-a-guid", "DONOTMODIFY"])
def test_the_azure_client_refuses_the_nodes_ambient_identity(bad):
    """IMDS without a client id answers for whatever identity the node has — the ambient
    behaviour D15 rule 2 bans. The application's own managed identity must be named."""
    with pytest.raises(AZ.AzureClientError):
        AZ.MarketplaceMeteringClient(bad)


def test_the_azure_client_gets_its_token_from_imds_for_its_own_identity(monkeypatch):
    c, sent, _ = _azure(monkeypatch, [
        _Resp(200, {"access_token": "tok-1", "expires_on": str(1_700_000_000 + 3600)}),
        _Resp(200, dict(EVENT, usageEventId="evt-1", status="Accepted"))])
    status, body = c.post_usage_event(EVENT)
    assert status == 200 and body["usageEventId"] == "evt-1"
    token_req, post = sent
    assert token_req.method == "GET"
    assert token_req.url == (
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01"
        f"&client_id={CLIENT_ID}&resource=20e940b3-4c77-4b0b-9a53-9e16a1b010a7")
    assert token_req.headers["Metadata"] == "true"
    assert post.method == "POST"
    assert post.url == "https://marketplaceapi.microsoft.com/api/usageEvent?api-version=2018-08-31"
    assert post.headers["Authorization"] == "Bearer tok-1"
    assert json.loads(post.content) == EVENT
    assert post.headers.get("x-ms-requestid")


def test_the_azure_token_is_reused_until_it_nears_expiry(monkeypatch):
    exp = 1_700_000_000 + 3600
    c, sent, clk = _azure(monkeypatch, [
        _Resp(200, {"access_token": "tok-1", "expires_on": str(exp)}),
        _Resp(200, {"status": "Accepted"}), _Resp(200, {"status": "Accepted"}),
        _Resp(200, {"access_token": "tok-2", "expires_on": str(exp + 3600)}),
        _Resp(200, {"status": "Accepted"})])
    c.post_usage_event(EVENT)
    clk["t"] += 600
    c.post_usage_event(EVENT)                       # cached
    clk["t"] = exp - 60                             # inside the refresh slack
    c.post_usage_event(EVENT)
    assert [r.method for r in sent] == ["GET", "POST", "POST", "GET", "POST"]
    assert sent[-1].headers["Authorization"] == "Bearer tok-2"


@pytest.mark.parametrize("answer", [_Resp(400, {"error": "invalid_request"}),
                                    _Resp(200, {"no_token": True}),
                                    _Resp(200, ValueError("not json"))])
def test_no_imds_token_means_no_usage_event(monkeypatch, answer):
    c, sent, _ = _azure(monkeypatch, [answer])
    with pytest.raises(AZ.AzureClientError):
        c.post_usage_event(EVENT)
    assert [r.method for r in sent] == ["GET"], "a usage event went out without a token"


def test_a_409_duplicate_comes_back_as_an_answer_not_an_exception(monkeypatch):
    dup = {"code": "Conflict", "additionalInfo": {"acceptedMessage": {"status": "Duplicate"}}}
    c, _, _ = _azure(monkeypatch, [_Resp(200, {"access_token": "t", "expires_on": "9999999999"}),
                                   _Resp(409, dup)])
    assert c.post_usage_event(EVENT) == (409, dup)


def test_the_azure_pipeline_follows_no_redirect():
    """A redirect would carry the bearer token to wherever it pointed."""
    from azure.core.pipeline.policies import RedirectPolicy
    c = AZ.MarketplaceMeteringClient(CLIENT_ID)
    policies = c._client._pipeline._impl_policies
    assert not any(isinstance(getattr(p, "_policy", p), RedirectPolicy) for p in policies)


def test_the_azure_client_reaches_only_imds_and_marketplaceapi():
    """Unscripted, inside the egress replay: the first and only destination is the
    link-local metadata service. Nothing is resolved by name before the token exists."""
    c = AZ.MarketplaceMeteringClient(CLIENT_ID)
    import time
    real_sleep = time.sleep
    time.sleep = lambda s: None                     # the retry policy's back-off
    try:
        with egress_replay() as seen:
            with pytest.raises(Exception):
                c.post_usage_event(EVENT)
    finally:
        time.sleep = real_sleep
    assert seen and {h for _, h in seen} == {"169.254.169.254"}


# ══════════════════════════════════════════════════════════════════════════════
# Google Cloud
# ══════════════════════════════════════════════════════════════════════════════
def _key(**over):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    info = {"type": "service_account", "project_id": "mp-reporting",
            "private_key_id": "k1", "private_key": pem,
            "client_email": "reporter@mp-reporting.iam.gserviceaccount.com",
            "client_id": "1", "token_uri": "https://oauth2.googleapis.com/token"}
    info.update(over)
    return info


class _GResp:
    def __init__(self, status, body, history=()):
        self.status_code, self._body, self.history = status, body, list(history)
        self.text = json.dumps(body) if isinstance(body, dict) else str(body)

    def json(self):
        if not isinstance(self._body, dict):
            raise ValueError("not json")
        return self._body


class _Session:
    def __init__(self, answers):
        self.answers, self.posts = list(answers), []

    def post(self, url, **kw):
        self.posts.append((url, kw))
        return self.answers.pop(0)


SVC = "overwatch.endpoints.example.cloud.goog"


def test_the_reporter_posts_check_and_report_to_service_control_only():
    s = _Session([_GResp(200, {"operationId": "x"}), _GResp(200, {})])
    r = G.MarketplaceReporter(_key(), session=s)
    op = {"operationId": "x"}
    assert r.check(SVC, op) == {"operationId": "x"}
    assert r.report(SVC, [op]) == {}
    (u1, k1), (u2, k2) = s.posts
    assert u1 == f"https://servicecontrol.googleapis.com/v1/services/{SVC}:check"
    assert u2 == f"https://servicecontrol.googleapis.com/v1/services/{SVC}:report"
    assert k1["json"] == {"operation": op} and k2["json"] == {"operations": [op]}
    assert k1["allow_redirects"] is False and k2["allow_redirects"] is False


@pytest.mark.parametrize("name", ["", "UPPER.example.com", "evil.example/x", "a",
                                  "x.example.com:report?y", "../x.example.com"])
def test_a_service_name_that_is_not_a_dns_name_is_refused(name):
    with pytest.raises(G.GcpClientError):
        G.MarketplaceReporter.url(name, "report")


@pytest.mark.parametrize("answer", [_GResp(302, {}), _GResp(200, {}, history=[object()]),
                                    _GResp(403, {"error": "denied"}), _GResp(200, "<html>")])
def test_redirects_errors_and_non_json_raise(answer):
    r = G.MarketplaceReporter(_key(), session=_Session([answer]))
    with pytest.raises(G.GcpClientError):
        r.report(SVC, [{}])


@pytest.mark.parametrize("over", [{"token_uri": "https://evil.example/token"},
                                  {"token_uri": None}, {"type": "authorized_user"},
                                  {"client_email": ""}, {"private_key": ""}])
def test_a_reporting_key_that_is_not_googles_is_refused(over):
    with pytest.raises(G.GcpClientError):
        G.MarketplaceReporter(_key(**over), session=_Session([]))


def test_the_mounted_reporting_key_is_decoded_once(tmp_path):
    """Kubernetes removes the Secret's own base64 layer when it mounts the file; what is
    left is the base64 of the key JSON (Google's billing-integration guide)."""
    key = _key()
    (tmp_path / "reporting-key").write_text(
        base64.b64encode(json.dumps(key).encode()).decode(), encoding="utf-8")
    r = G.MarketplaceReporter.from_secret_dir(str(tmp_path), session=_Session([]))
    assert r.service_account == key["client_email"]
    assert G.MarketplaceReporter.decode_reporting_key(json.dumps(key))["type"] == \
        "service_account"
    with pytest.raises(G.GcpClientError):
        G.MarketplaceReporter.decode_reporting_key("!!! not base64 json")


def test_the_reporter_credential_asks_only_for_the_servicecontrol_scope():
    r = G.MarketplaceReporter(_key())
    cred = r._session.credentials
    assert list(cred.scopes) == ["https://www.googleapis.com/auth/servicecontrol"]


def test_the_reporter_reaches_only_googles_token_endpoint_first():
    """Unscripted, inside the egress replay: the token is requested from Google's token
    endpoint before anything is sent, and nothing else is looked up."""
    r = G.MarketplaceReporter(_key())
    with egress_replay() as seen:
        with pytest.raises(Exception):
            r.report(SVC, [{"operationId": "x"}])
    assert seen and {h for _, h in seen} == {"oauth2.googleapis.com"}
