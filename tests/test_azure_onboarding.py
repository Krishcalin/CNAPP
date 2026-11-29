"""Phase 1, Azure slice 3: onboarding (docs/MULTICLOUD_ROADMAP.md §6.1).

A tenant is bound to a workspace only by the consent redirect's ``state``: issued to one
workspace, used once, expiring. Then the connection the redirect creates, how the hub
signs in as the MonitorCloud app with no secret (an AWS-signed JWT, checked here against
botocore's own model of the call, since no tenant is available to check it against), and
validation, which says what a connection can see right now.
"""
import datetime
import os
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_azure as F                                                  # noqa: E402
from engine import cnapp_endpoints                                       # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled               # noqa: E402
from engine.cnapp_provider import IdentityMismatch                       # noqa: E402
from hub import cnapp_consent as C, cnapp_federation as FED              # noqa: E402
from hub import cnapp_scopes as S                                        # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from providers import azure_plugin                                       # noqa: E402

TENANT = F.TENANT
APP = "5f1c3e2a-9b47-4d1e-8c0a-6e2f7b9d4a13"
REDIRECT = "https://console.overwatch.invalid/onboarding/azure"
SM = ("secretsmanager://",)


class Clock:
    def __init__(self, t=1000):
        self.t = t

    def __call__(self):
        return self.t


def _hub(*, session=None, apps=None, auth=None, assertion=None, consents=True):
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    clock = Clock()

    def fake_session(plugin, conn, scope_uid):
        if isinstance(session, BaseException):
            raise session
        return azure_plugin.AzureSession(conn["environment"], scope_uid,
                                         session or F.FakeResourceGraph())
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "pem",
        workspaces=ws, scopes=S.ScopeStore(reg._be, resolvable_schemes=SM, now=clock),
        consents=C.ConsentStore(reg._be, now=clock) if consents else None,
        azure_apps={"public": APP} if apps is None else apps,
        azure_consent_redirect=REDIRECT, azure_auth=auth, azure_assertion=assertion,
        scope_session_factory=fake_session, clock=clock)

    def client(ws_id, role="admin"):
        p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    return svc, client, clock


def _consent(client, ws="ws-a", **body):
    r = client(ws).post("/connections/azure/consent", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _complete(client, state, ws="ws-a", **over):
    body = {"state": state, "tenant": TENANT, "admin_consent": "True", **over}
    return client(ws).post("/connections/azure/consent/complete", json=body)


# ── the consent link ─────────────────────────────────────────────────────────
@pytest.mark.parametrize("env", cnapp_endpoints.names("azure"))
def test_the_consent_link_goes_to_that_clouds_own_login_host(env):
    e = cnapp_endpoints.get("azure", env)
    u = urlsplit(C.azure_consent_url(env, APP, REDIRECT, "st-1"))
    q = parse_qs(u.query)
    assert (u.scheme, u.netloc, u.path) == ("https", e.token[0],
                                            "/organizations/v2.0/adminconsent")
    assert q == {"client_id": [APP], "redirect_uri": [REDIRECT], "state": ["st-1"],
                 "scope": [f"https://{e.directory[0]}/.default"]}


def test_the_public_cloud_link_is_microsofts_public_login():
    """Pinned once by hand, so a wrong endpoint table cannot pass the test above alone."""
    assert C.azure_consent_url("public", APP, REDIRECT, "s").startswith(
        "https://login.microsoftonline.com/organizations/v2.0/adminconsent?")
    assert "scope=https%3A%2F%2Fgraph.microsoft.com%2F.default" in \
        C.azure_consent_url("public", APP, REDIRECT, "s")


def test_starting_consent_issues_a_fresh_state_bound_to_the_workspace():
    svc, client, clock = _hub()
    one, two = _consent(client), _consent(client)
    assert one["state"] != two["state"] and len(one["state"]) >= 40
    assert one["expires_at"] == clock.t + C.TTL_SECONDS
    assert parse_qs(urlsplit(one["consent_url"]).query)["state"] == [one["state"]]
    rec = svc.consents.get(one["state"])
    assert (rec["workspace_id"], rec["provider"], rec["environment"], rec["created_by"]) == \
        ("ws-a", "azure", "public", "admin@ws-a")


def test_starting_consent_says_what_the_administrator_will_grant():
    """The console shows this list before sending anyone to Microsoft, so it is the
    hub's, derived from the Graph reads, and every entry is a read."""
    from engine import azure_directory
    svc, client, _ = _hub()
    grants = _consent(client)["grants"]
    need = sorted(set(azure_directory.GRAPH_PERMISSIONS))
    assert "GroupMember.Read.All" in need                # the per-group membership read
    assert grants == {"graph_permissions": need, "arm_roles": ["Reader"]}
    assert all(".Read." in p and "Write" not in p for p in grants["graph_permissions"])


@pytest.mark.parametrize("hub_kw, body, code, says", [
    ({"apps": {}}, {}, 400, "CNAPP_AZURE_CLIENT_ID_PUBLIC"),
    ({}, {"environment": "usgov"}, 400, "CNAPP_AZURE_CLIENT_ID_USGOV"),
    ({}, {"environment": "mars"}, 400, "environment must be one of"),
    ({"consents": False}, {}, 501, "not enabled"),
])
def test_consent_cannot_start_without_what_it_needs(hub_kw, body, code, says):
    svc, client, _ = _hub(**hub_kw)
    r = client("ws-a").post("/connections/azure/consent", json=body)
    assert r.status_code == code and says in r.json()["detail"]


def test_only_an_admin_may_start_or_complete_consent():
    svc, client, _ = _hub()
    state = _consent(client)["state"]
    auditor = client("ws-a", role="auditor")
    assert auditor.post("/connections/azure/consent", json={}).status_code == 403
    assert auditor.post("/connections/azure/consent/complete",
                        json={"state": state, "tenant": TENANT}).status_code == 403
    assert svc.consents.get(state)["used_at"] is None


# ── completing it: the state is the binding ──────────────────────────────────
def test_completing_consent_connects_the_tenant_as_a_keyless_root():
    svc, client, _ = _hub()
    state = _consent(client)["state"]
    r = _complete(client, state, tenant=TENANT.upper())
    assert r.status_code == 201, r.text
    conn = r.json()
    assert conn["root_scope_uid"] == f"azure.tenant.{TENANT}"
    assert (conn["auth_method"], conn["environment"], conn["status"]) == \
        ("federated_credential", "public", "pending")
    full = svc.scopes.connection_for_scan(conn["connection_id"])
    assert full["trust_binding"] == {"tenant_id": TENANT, "client_id": APP}
    assert full["credential_ref"] is None
    assert svc.consents.get(state)["connection_id"] == conn["connection_id"]
    assert svc.scope_in_scope(f"azure.tenant.{TENANT}", workspace_id="ws-a")
    assert not svc.scope_in_scope(f"azure.tenant.{TENANT}", workspace_id="ws-b")


def test_a_state_is_used_once():
    svc, client, _ = _hub()
    state = _consent(client)["state"]
    assert _complete(client, state).status_code == 201
    r = _complete(client, state, tenant="11111111-2222-3333-4444-555555555555")
    assert r.status_code == 409 and "already been used" in r.json()["detail"]


def test_another_workspaces_state_is_unknown_and_stays_usable_by_its_owner():
    """ws-b holding ws-a's state learns nothing, and does not burn it."""
    svc, client, _ = _hub()
    state = _consent(client)["state"]
    r = _complete(client, state, ws="ws-b")
    assert r.status_code == 404 and r.json()["detail"] == "unknown consent request"
    assert _complete(client, "no-such-state", ws="ws-b").json() == r.json()
    assert svc.consents.get(state)["used_at"] is None
    assert _complete(client, state).status_code == 201


def test_a_state_expires():
    svc, client, clock = _hub()
    state = _consent(client)["state"]
    clock.t += C.TTL_SECONDS + 1
    r = _complete(client, state)
    assert r.status_code == 410 and "expired" in r.json()["detail"]
    assert svc.scopes.list_connections("ws-a") == []


def test_two_completions_racing_with_one_state_cannot_both_win():
    """The read says unused; another completion takes it before the update. The
    compare-and-set is what refuses the second, not the read."""
    svc, client, _ = _hub()
    state = _consent(client)["state"]
    store = svc.consents
    stale = store.get(state)
    store.take(state, "ws-a", provider="azure")
    store.get = lambda s: dict(stale)
    with pytest.raises(C.ConsentError) as e:
        store.take(state, "ws-a", provider="azure")
    assert e.value.status == 409


def test_a_state_issued_for_another_provider_is_unknown_to_azure():
    svc, client, _ = _hub()
    rec = svc.consents.create("ws-a", "gcp", "public")
    assert _complete(client, rec["state"]).status_code == 404
    assert svc.consents.get(rec["state"])["used_at"] is None


@pytest.mark.parametrize("over, says", [
    ({"error": "access_denied", "admin_consent": ""}, "did not consent (access_denied)"),
    ({"error": "<script>x</script>"}, "did not consent (scriptxscript)"),
    ({"admin_consent": "False"}, "did not report admin consent"),
    ({"admin_consent": ""}, "did not report admin consent"),
    ({"tenant": "contoso.onmicrosoft.com"}, "not a tenant id"),
    ({"tenant": ""}, "not a tenant id"),
])
def test_a_redirect_that_does_not_prove_consent_connects_nothing_and_burns_the_state(
        over, says):
    svc, client, _ = _hub()
    state = _consent(client)["state"]
    r = _complete(client, state, **over)
    assert r.status_code == 400 and says in r.json()["detail"]
    assert svc.scopes.list_connections("ws-a") == []
    assert _complete(client, state).status_code == 409, "a refused redirect is not retried"


def test_a_tenant_connects_once_and_the_refusal_does_not_say_where():
    svc, client, _ = _hub()
    assert _complete(client, _consent(client)["state"]).status_code == 201
    # Since review A-6, only a connection the hub has reached keeps another workspace out.
    conn = svc.scopes.list_connections("ws-a")[0]
    svc.scopes.set_connection_health(conn["connection_id"], health="healthy",
                                     status="active")
    r = _complete(client, _consent(client, ws="ws-b")["state"], ws="ws-b")
    assert r.status_code == 409 and "ws-a" not in r.text and "Acme" not in r.text


def test_a_certificate_hub_connects_with_its_certificate_ref():
    svc, client, _ = _hub(auth={"method": "certificate",
                                "credential_ref": "secretsmanager://ow/azure-app-cert"})
    r = _complete(client, _consent(client)["state"])
    assert r.status_code == 201, r.text
    full = svc.scopes.connection_for_scan(r.json()["connection_id"])
    assert (full["auth_method"], full["credential_ref"]) == \
        ("certificate", "secretsmanager://ow/azure-app-cert")


def test_a_certificate_hub_without_a_ref_it_can_resolve_connects_nothing():
    svc, client, _ = _hub(auth={"method": "certificate", "credential_ref": None})
    r = _complete(client, _consent(client)["state"])
    assert r.status_code == 400 and "needs a credential_ref" in r.json()["detail"]
    assert svc.scopes.list_connections("ws-a") == []


# ── the keyless credential: an AWS-signed JWT ────────────────────────────────
class FakeSts:
    def __init__(self, tokens=("jwt-1", "jwt-2", "jwt-3"), expires_in=900, clock=None):
        self.tokens, self.calls = list(tokens), []
        self.expires_in, self.clock = expires_in, clock

    def get_web_identity_token(self, **kw):
        self.calls.append(kw)
        out = {"WebIdentityToken": self.tokens.pop(0)}
        if self.expires_in is not None:
            out["Expiration"] = datetime.datetime.fromtimestamp(
                self.clock() + self.expires_in, tz=datetime.timezone.utc)
        return out


def test_the_assertion_asks_sts_for_an_entra_audience_token():
    clock = Clock(1_800_000_000)
    sts = FakeSts(clock=clock)
    assert FED.AwsWebIdentityAssertion(lambda: sts, clock=clock)() == "jwt-1"
    assert sts.calls == [{"Audience": ["api://AzureADTokenExchange"],
                          "SigningAlgorithm": "RS256", "DurationSeconds": 900}]


def test_the_assertion_is_reused_until_shortly_before_it_expires():
    clock = Clock(1_800_000_000)
    sts = FakeSts(clock=clock)
    a = FED.AwsWebIdentityAssertion(lambda: sts, clock=clock)
    assert a() == "jwt-1"
    clock.t += 900 - FED.REFRESH_MARGIN - 1
    assert a() == "jwt-1" and len(sts.calls) == 1
    clock.t += 1
    assert a() == "jwt-2" and len(sts.calls) == 2


def test_without_an_expiration_the_requested_duration_is_assumed():
    clock = Clock(1_800_000_000)
    sts = FakeSts(clock=clock, expires_in=None)
    a = FED.AwsWebIdentityAssertion(lambda: sts, clock=clock, duration=300)
    a()
    clock.t += 300 - FED.REFRESH_MARGIN
    assert a() == "jwt-2"


def test_no_token_from_sts_is_an_error_not_an_empty_assertion():
    class Empty:
        def get_web_identity_token(self, **kw):
            return {}
    with pytest.raises(RuntimeError, match="no web identity token"):
        FED.AwsWebIdentityAssertion(lambda: Empty())()


@pytest.mark.parametrize("duration", [59, 3601])
def test_a_duration_sts_would_refuse_is_refused_here(duration):
    with pytest.raises(ValueError):
        FED.AwsWebIdentityAssertion(lambda: None, duration=duration)


def test_the_request_is_one_botocores_model_of_sts_accepts():
    """The shape is checked by botocore's own service model (the Stubber validates the
    parameters against it), so a renamed or retyped parameter fails here, offline."""
    boto3 = pytest.importorskip("boto3")
    from botocore.stub import Stubber
    sts = boto3.client("sts", region_name="us-east-1", aws_access_key_id="testing",
                       aws_secret_access_key="testing")
    expires = datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc)
    with Stubber(sts) as stub:
        stub.add_response("get_web_identity_token",
                          {"WebIdentityToken": "jwt", "Expiration": expires},
                          {"Audience": [FED.ENTRA_AUDIENCE], "SigningAlgorithm": "RS256",
                           "DurationSeconds": FED.DURATION_SECONDS})
        a = FED.AwsWebIdentityAssertion(lambda: sts, clock=lambda: 1_800_000_000)
        assert a() == "jwt"
        stub.assert_no_pending_responses()
    model = sts.meta.service_model.operation_model("GetWebIdentityToken").input_shape
    assert set(model.required_members) == {"Audience", "SigningAlgorithm"}
    assert model.members["DurationSeconds"].metadata == {"min": 60, "max": 3600}


def test_a_federated_connection_is_opened_with_the_hubs_assertion(monkeypatch):
    seen = {}

    def opener(connection, secret_reader, **kw):
        seen.update(kw)
        return azure_plugin.AzureSession("public", kw["scope_uid"], F.FakeResourceGraph())
    monkeypatch.setattr(azure_plugin, "open_session", opener)
    assertion = lambda: "jwt"                                                    # noqa: E731
    svc, client, _ = _hub(assertion=assertion)
    cid = _complete(client, _consent(client)["state"]).json()["connection_id"]
    svc.scope_session_factory = svc._open_scope_session
    assert client("ws-a").post(f"/connections/{cid}/validate").status_code == 200
    assert seen["assertion"] is assertion


def test_a_certificate_connection_is_opened_without_one(monkeypatch):
    seen = {}

    def opener(connection, secret_reader, **kw):
        seen.update(kw)
        return azure_plugin.AzureSession("public", kw["scope_uid"], F.FakeResourceGraph())
    monkeypatch.setattr(azure_plugin, "open_session", opener)
    svc, client, _ = _hub(auth={"method": "certificate", "credential_ref": "secretsmanager://c"},
                          assertion=lambda: "jwt")
    cid = _complete(client, _consent(client)["state"]).json()["connection_id"]
    svc.scope_session_factory = svc._open_scope_session
    client("ws-a").post(f"/connections/{cid}/validate")
    assert "assertion" not in seen


def test_the_real_session_opener_builds_a_federated_credential_from_the_assertion(monkeypatch):
    """Down to the SDK's credential, with only the token call faked: the assertion the
    hub holds is what ClientAssertionCredential will present."""
    pytest.importorskip("azure.identity")
    from providers import azure_client
    built = {}
    monkeypatch.setattr(azure_client, "token_tenant", lambda cred, env: (
        built.setdefault("cred", cred), TENANT)[1])
    svc, client, _ = _hub(assertion=lambda: "jwt")
    cid = _complete(client, _consent(client)["state"]).json()["connection_id"]
    conn = svc.scopes.connection_for_scan(cid)
    plugin = azure_plugin.PROVIDER
    session = svc._open_scope_session(plugin, conn, conn["root_scope_uid"])
    assert type(built["cred"]).__name__ == "ClientAssertionCredential"
    assert session.tenant_id == TENANT and session.directory is not None


# ── validation ───────────────────────────────────────────────────────────────
def _connected(**hub_kw):
    svc, client, clock = _hub(**hub_kw)
    cid = _complete(client, _consent(client)["state"]).json()["connection_id"]
    return svc, client, cid


def _health(svc, cid):
    c = svc.scopes.get_connection(None, cid)
    return c["status"], c["health"], c["health_detail"]


def test_validation_lists_what_the_connection_can_see_and_marks_it_healthy():
    rg = F.FakeResourceGraph(subscriptions=[F.SUB.upper(), "9d0e1f2a-3b4c-4d5e-8f60-718293a4b5c6"],
                             page_size=1)
    svc, client, cid = _connected(session=rg)
    r = client("ws-a").post(f"/connections/{cid}/validate")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["subscriptions"] == sorted([F.SUB, "9d0e1f2a-3b4c-4d5e-8f60-718293a4b5c6"])
    assert (body["health"], body["status"]) == ("healthy", "active")
    assert rg.calls == ["subscriptions", "subscriptions"], "it pages, and reads nothing else"
    assert _health(svc, cid) == ("active", "healthy", "2 subscription(s) visible")


def test_a_connection_that_sees_no_subscription_works_but_says_what_is_missing():
    svc, client, cid = _connected(session=F.FakeResourceGraph(subscriptions=()))
    body = client("ws-a").post(f"/connections/{cid}/validate").json()
    assert (body["health"], body["status"], body["subscriptions"]) == \
        ("degraded", "active", [])
    assert "Assign Reader at the management group" in body["detail"]


@pytest.mark.parametrize("failure, status, health", [
    (IdentityMismatch("a token for tenant x, not the connection's"), "denied", "unauthorized"),
    (type("ClientAuthenticationError", (Exception,), {})("AADSTS700016"), "pending",
     "unauthorized"),
    (ConnectionError("network unreachable"), "pending", "degraded"),
])
def test_a_session_that_cannot_open_is_recorded_by_what_failed(failure, status, health):
    svc, client, cid = _connected(session=failure)
    r = client("ws-a").post(f"/connections/{cid}/validate")
    assert r.status_code == 200 and (r.json()["status"], r.json()["health"]) == (status, health)
    assert _health(svc, cid)[:2] == (status, health)


@pytest.mark.parametrize("rg, health", [
    (F.FakeResourceGraph(deny_all=True), "unauthorized"),
    (F.FakeResourceGraph(throttle=["subscriptions"]), "degraded"),
])
def test_a_refused_or_throttled_read_never_reads_as_healthy(rg, health):
    svc, client, cid = _connected(session=rg)
    body = client("ws-a").post(f"/connections/{cid}/validate").json()
    assert (body["status"], body["health"]) == ("pending", health)
    assert "subscriptions" not in body


def test_validation_is_for_the_connections_owner_and_an_admin():
    svc, client, cid = _connected()
    assert client("ws-b").post(f"/connections/{cid}/validate").status_code == 404
    assert client("ws-a", role="auditor").post(f"/connections/{cid}/validate").status_code == 403
    assert _health(svc, cid)[:2] == ("pending", "unknown")


def test_a_disabled_connection_is_not_validated_back_to_active():
    svc, client, cid = _connected()
    svc.scopes.set_connection_health(cid, health="unknown", status="disabled")
    r = client("ws-a").post(f"/connections/{cid}/validate")
    assert r.status_code == 400 and "disabled" in r.json()["detail"]
    assert _health(svc, cid)[0] == "disabled"


def test_a_provider_without_a_probe_cannot_be_validated(monkeypatch):
    # Every provider has a plugin now, so this runs on a hub whose registry lacks one.
    from engine import cnapp_provider
    from hub import cnapp_service
    full = cnapp_service.provider_registry()
    monkeypatch.setattr(cnapp_service, "_PROVIDERS", cnapp_provider.ProviderRegistry(
        [full.get(n) for n in full.names() if n != "alibaba"]))
    svc, client, _ = _hub()
    svc.scopes._be.execute(
        "INSERT INTO cloud_connections(connection_id, workspace_id, provider, environment,"
        " root_scope_uid, auth_method, created_at, updated_at) VALUES"
        " ('conn-0000000000ff','ws-a','alibaba','international','ali.account.1234567890123456',"
        "'oidc_role',1,1)")
    r = client("ws-a").post("/connections/conn-0000000000ff/validate")
    assert r.status_code == 400 and "no alibaba provider plugin" in r.json()["detail"]


def test_the_probe_reads_only_the_subscription_list():
    rg = F.FakeResourceGraph(F.exposed_estate())
    out = azure_plugin.PROVIDER.probe(azure_plugin.AzureSession("public", "azure.tenant.x", rg))
    assert out == {"subscriptions": [F.SUB], "healthy": True,
                   "detail": "1 subscription(s) visible"}
    assert rg.calls == ["subscriptions"]


def test_a_denied_probe_raises_what_classify_error_calls_unauthorized():
    rg = F.FakeResourceGraph(deny_all=True)
    with pytest.raises(ReadDenied) as e:
        azure_plugin.PROVIDER.probe(azure_plugin.AzureSession("public", "azure.tenant.x", rg))
    assert azure_plugin.PROVIDER.classify_error(e.value) == "unauthorized"
    assert azure_plugin.PROVIDER.classify_error(ReadThrottled("429")) == "transient"


# ── the hub's configuration ──────────────────────────────────────────────────
def test_build_service_reads_the_azure_onboarding_configuration(tmp_path, monkeypatch):
    from hub import cnapp_server
    monkeypatch.setenv("CNAPP_DB_URL", "sqlite:///%s" % (tmp_path / "ow.db"))
    monkeypatch.setenv("CNAPP_AZURE_CLIENT_ID_PUBLIC", APP)
    monkeypatch.setenv("CNAPP_AZURE_CLIENT_ID_USGOV", "6a2d4f3b-0c58-4e2f-9d1b-7f3a8c0e5b24")
    monkeypatch.delenv("CNAPP_AZURE_CLIENT_ID_CHINA", raising=False)
    monkeypatch.setenv("CNAPP_AZURE_CONSENT_REDIRECT_URI", REDIRECT)
    monkeypatch.delenv("CNAPP_AZURE_CREDENTIAL", raising=False)
    svc = cnapp_server.build_service()
    assert svc.azure_apps == {"public": APP, "usgov": "6a2d4f3b-0c58-4e2f-9d1b-7f3a8c0e5b24"}
    assert svc.azure_consent_redirect == REDIRECT
    assert svc.azure_auth == {"method": "federated_credential"}
    assert isinstance(svc.azure_assertion, FED.AwsWebIdentityAssertion)
    assert isinstance(svc.consents, C.ConsentStore)
    out = svc.start_azure_consent("public", workspace_id="ws-default")
    assert out["consent_url"].startswith("https://login.microsoftonline.com/")


def test_build_service_can_sign_in_with_a_certificate_instead(tmp_path, monkeypatch):
    from hub import cnapp_server
    monkeypatch.setenv("CNAPP_DB_URL", "sqlite:///%s" % (tmp_path / "ow.db"))
    monkeypatch.setenv("CNAPP_AZURE_CREDENTIAL", "certificate")
    monkeypatch.setenv("CNAPP_AZURE_CERT_REF", "secretsmanager://ow/azure-app-cert")
    svc = cnapp_server.build_service()
    assert svc.azure_auth == {"method": "certificate",
                              "credential_ref": "secretsmanager://ow/azure-app-cert"}
    assert svc.azure_assertion is None


# ── schema v29 ───────────────────────────────────────────────────────────────
def test_v29_adds_consent_requests_to_both_dialects():
    import re
    from store import aws_state, aws_state_dialect as dia
    tables = lambda text: set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", text))  # noqa: E731
    assert "consent_requests" in tables(aws_state._DDL)
    assert "consent_requests" in tables("\n".join(dia.POSTGRES_DDL))
    assert aws_state.SCHEMA_VERSION >= 29


def test_a_v28_database_gains_consent_requests(tmp_path):
    import sqlite3
    from store import aws_state
    path = str(tmp_path / "v28.db")
    AccountRegistry.open(path).close()
    con = sqlite3.connect(path)
    con.executescript("DROP TABLE consent_requests; PRAGMA user_version=28;")
    con.close()
    reg = AccountRegistry.open(path)
    tables = {r[0] for r in reg._c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "consent_requests" in tables
    assert reg._c.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION


def test_a_consent_request_names_a_workspace_that_exists():
    import sqlite3
    reg = AccountRegistry.open(":memory:")
    with pytest.raises(sqlite3.IntegrityError):
        C.ConsentStore(reg._be).create("ws-nobody", "azure", "public")


@pytest.mark.skipif(not os.environ.get("CNAPP_TEST_POSTGRES_URL"),
                    reason="set CNAPP_TEST_POSTGRES_URL to check v29 on a real Postgres")
def test_on_a_real_postgres_v29_migrates_and_a_state_is_taken_once():
    """Against the local stack (deploy/local). Deletes the one row it writes."""
    reg = AccountRegistry.open(os.environ["CNAPP_TEST_POSTGRES_URL"])
    be = reg._be
    assert be.scalar("SELECT COUNT(*) FROM information_schema.tables "
                     "WHERE table_name = 'consent_requests'") == 1
    store = C.ConsentStore(be, now=lambda: 1000)
    rec = store.create("ws-default", "azure", "public", created_by="pgprobe")
    try:
        with pytest.raises(C.ConsentError) as e:
            store.take(rec["state"], "ws-nobody", provider="azure")
        assert e.value.status == 404
        assert store.take(rec["state"], "ws-default", provider="azure")["used_at"] == 1000
        with pytest.raises(C.ConsentError) as e:
            store.take(rec["state"], "ws-default", provider="azure")
        assert e.value.status == 409
    finally:
        be.execute("DELETE FROM consent_requests WHERE state = ?", (rec["state"],))
        reg.close()
