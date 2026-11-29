"""Phase 2 of docs/MULTICLOUD_ROADMAP.md — Google Cloud onboarding: ``POST /connections/gcp``,
the hub's keyless credential to a workload identity pool (``hub/cnapp_federation``), and
the customer-side IaC in ``deploy/gcp``.

What these pin:
  * a keyless connection stores NOTHING secret, and a hub with no identity of its own
    refuses to create one it could never use;
  * a key is checked to belong to the named account BEFORE it is stored, is stored behind
    a secret reference, and is never returned;
  * the JWT the hub presents is minted for one pool provider, and that audience is the
    one the customer's provider lists (the IaC and the hub agree by construction);
  * the IaC grants the scanner account exactly what the collector and the declared reads
    need, derived from the code, not from a list kept beside it.
"""
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
pytest.importorskip("fastapi", reason="GCP onboarding is served by FastAPI")

import _fake_gcp as F                                                    # noqa: E402
from engine import gcp_reads                                             # noqa: E402
from hub import cnapp_api, cnapp_federation as FED                       # noqa: E402
from hub import cnapp_scopes as S                                        # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from providers import gcp_plugin                                         # noqa: E402

SM = ("secretsmanager://",)
EMAIL = "overwatch-scanner@acme-sec.iam.gserviceaccount.com"
AUD = ("//iam.googleapis.com/projects/123456789012/locations/global/"
       "workloadIdentityPools/overwatch/providers/overwatch-hub")
ORG = "999999999999"
KEY = json.dumps({"type": "service_account", "client_email": EMAIL,
                  "private_key": "-----BEGIN PRIVATE KEY-----\nNOT-A-KEY\n-----END PRIVATE KEY-----\n"})


class Sts:
    """What boto3's STS client answers GetWebIdentityToken with, and what it was asked."""
    def __init__(self):
        self.calls = []

    def get_web_identity_token(self, **kw):
        self.calls.append(kw)
        return {"WebIdentityToken": f"jwt-for-{kw['Audience'][0]}"}


def _hub(*, keyless=True, session=None):
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    stored = {}
    sts = Sts()

    def writer(scope_id, value):
        stored[scope_id] = value
        return f"secretsmanager://ow/{scope_id}"
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=writer, secret_reader=lambda r: KEY, workspaces=ws,
        scopes=S.ScopeStore(reg._be, resolvable_schemes=SM, now=lambda: 1000),
        gcp_assertion=FED.GcpAssertions(lambda: sts, clock=lambda: 1000) if keyless else None,
        **({"scope_session_factory": session} if session else {}), clock=lambda: 1000)

    def client(ws_id, role="admin"):
        p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    return svc, client, stored, sts


def _body(**over):
    return {"root_scope_kind": "org", "root_scope_native_id": ORG,
            "service_account_email": EMAIL, "audience": AUD, **over}


# ── keyless ──────────────────────────────────────────────────────────────────
def test_a_keyless_connection_stores_nothing_secret():
    svc, client, stored, _ = _hub()
    r = client("ws-a").post("/connections/gcp", json=_body())
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["provider"] == "gcp" and c["root_scope_uid"] == f"gcp.org.{ORG}"
    assert c["auth_method"] == "workload_identity_federation"
    assert c["credential_class"] == "keyless" and not c.get("credential_ref")
    assert c["trust_binding"] == {"audience": AUD, "service_account_email": EMAIL}
    assert c["status"] == "pending" and c["warnings"] == [] and stored == {}


def test_a_hub_with_no_identity_of_its_own_refuses_a_keyless_connection():
    """It would be stored and could never be used: every scan would fail for a reason the
    operator cannot see from the connection."""
    svc, client, stored, _ = _hub(keyless=False)
    r = client("ws-a").post("/connections/gcp", json=_body())
    assert r.status_code == 400 and "service account key" in r.json()["detail"]
    assert client("ws-a").get("/connections").json() == []


@pytest.mark.parametrize("over,needle", [
    ({"audience": ""}, "full resource name"),
    ({"audience": "https://iam.googleapis.com/projects/1/x"}, "full resource name"),
    ({"audience": AUD.replace("123456789012", "my-project")}, "full resource name"),
    ({"audience": AUD + "/extra"}, "full resource name"),
    ({"service_account_email": "someone@example.com"}, "service account"),
    ({"service_account_email": ""}, "service account"),
    ({"root_scope_kind": "tenant"}, "org, folder or project"),
    ({"root_scope_native_id": "acme.example"}, "by its number"),
    ({"root_scope_kind": "folder", "root_scope_native_id": "my-folder"}, "by its number"),
    ({"root_scope_kind": "project", "root_scope_native_id": "Bad_Id"}, "project id"),
    ({"auth_method": "ambient"}, "auth_method must be"),
    ({"workspace_customer_id": "my_customer", "workspace_admin_subject": "a@acme.example"},
     "domain-wide delegation"),
])
def test_what_the_caller_can_fix_is_a_400_that_says_what(over, needle):
    svc, client, stored, _ = _hub()
    r = client("ws-a").post("/connections/gcp", json=_body(**over))
    assert r.status_code == 400 and needle in r.json()["detail"], r.text
    assert stored == {} and client("ws-a").get("/connections").json() == []


@pytest.mark.parametrize("kind,native", [("project", "acme-prod-1"), ("project", "123456789012"),
                                          ("folder", "4455667788")])
def test_a_folder_and_a_project_can_be_the_root(kind, native):
    svc, client, _, _ = _hub()
    r = client("ws-a").post("/connections/gcp", json=_body(root_scope_kind=kind,
                                                           root_scope_native_id=native))
    assert r.status_code == 201 and r.json()["root_scope_uid"] == f"gcp.{kind}.{native}"


# ── a key (accepted, DEGRADED) ───────────────────────────────────────────────
def _key_body(**over):
    return _body(**{"auth_method": "service_account_key", "audience": "", "key_json": KEY,
                    **over})


def test_a_key_is_stored_behind_a_reference_and_never_returned():
    svc, client, stored, _ = _hub()
    r = client("ws-a").post("/connections/gcp", json=_key_body())
    assert r.status_code == 201, r.text
    c = r.json()
    assert c["credential_class"] == "shared_secret"
    kept = svc.scopes.connection_for_scan(c["connection_id"])
    assert kept["credential_ref"] == f"secretsmanager://ow/gcp-org-{ORG}"
    assert stored == {f"gcp-org-{ORG}": KEY}
    assert "PRIVATE KEY" not in r.text and "NOT-A-KEY" not in r.text
    assert "PRIVATE KEY" not in client("ws-a").get("/connections").text
    assert any("long-lived" in w for w in c["warnings"])
    assert c["trust_binding"] == {"service_account_email": EMAIL}


def test_a_key_for_another_account_is_refused_before_it_is_stored():
    svc, client, stored, _ = _hub()
    other = json.dumps({**json.loads(KEY), "client_email": "x@other.iam.gserviceaccount.com"})
    r = client("ws-a").post("/connections/gcp", json=_key_body(key_json=other))
    assert r.status_code == 400 and "another service account" in r.json()["detail"]
    assert stored == {} and "NOT-A-KEY" not in r.text


@pytest.mark.parametrize("raw,needle", [("not json", "not JSON"), ("[]", "not a service account key"),
                                        (json.dumps({"type": "authorized_user"}), "not a service account key")])
def test_something_that_is_not_a_key_is_refused(raw, needle):
    svc, client, stored, _ = _hub()
    r = client("ws-a").post("/connections/gcp", json=_key_body(key_json=raw))
    assert r.status_code == 400 and needle in r.json()["detail"] and stored == {}


def test_the_workspace_directory_is_an_opt_in_on_a_key_and_needs_both_halves():
    svc, client, stored, _ = _hub()
    half = client("ws-a").post("/connections/gcp", json=_key_body(workspace_customer_id="my_customer"))
    assert half.status_code == 400 and "both" in half.json()["detail"] and stored == {}
    r = client("ws-a").post("/connections/gcp", json=_key_body(
        workspace_customer_id="C01abcd23", workspace_admin_subject="admin@acme.example"))
    assert r.status_code == 201, r.text
    assert r.json()["trust_binding"] == {
        "service_account_email": EMAIL, "workspace_customer_id": "C01abcd23",
        "workspace_admin_subject": "admin@acme.example"}


def test_a_key_that_could_not_be_stored_creates_no_connection():
    svc, client, stored, _ = _hub()

    def broken(scope_id, value):
        raise RuntimeError("backend down")
    svc.secret_writer = broken
    r = client("ws-a").post("/connections/gcp", json=_key_body())
    assert r.status_code == 400 and "could not be stored" in r.json()["detail"]
    assert "NOT-A-KEY" not in r.text and client("ws-a").get("/connections").json() == []


# ── tenancy and roles ────────────────────────────────────────────────────────
def test_a_scope_another_workspace_connected_conflicts_without_naming_it():
    svc, client, stored, _ = _hub()
    assert client("ws-a").post("/connections/gcp", json=_key_body()).status_code == 201
    # Since review A-6, only a connection the hub has reached keeps another workspace out.
    conn = svc.scopes.list_connections("ws-a")[0]
    svc.scopes.set_connection_health(conn["connection_id"], health="healthy",
                                     status="active")
    before = dict(stored)
    r = client("ws-b").post("/connections/gcp", json=_key_body())
    assert r.status_code == 409 and "ws-a" not in r.text and "Acme" not in r.text
    assert stored == before, "the second key was stored for a connection that was refused"
    assert client("ws-b").get("/connections").json() == []


def test_only_an_admin_can_connect():
    svc, client, _, _ = _hub()
    assert client("ws-a", role="viewer").post("/connections/gcp", json=_body()).status_code == 403


# ── the hub's token ──────────────────────────────────────────────────────────
def test_the_token_is_minted_for_one_provider_and_that_is_its_audience():
    sts = Sts()
    make = FED.GcpAssertions(lambda: sts, clock=lambda: 1000)
    a = make(AUD)
    assert a() == f"jwt-for-https:{AUD}"
    assert sts.calls == [{"Audience": ["https:" + AUD], "SigningAlgorithm": "RS256",
                          "DurationSeconds": FED.DURATION_SECONDS}]
    assert make(AUD) is a, "one supplier (and one cached token) per provider"
    other = AUD.replace("overwatch-hub", "second-hub")
    assert make(other) is not a and make(other)() == f"jwt-for-https:{other}"


@pytest.mark.parametrize("bad", ["", "https:" + AUD, AUD.replace("//iam", "//evil.example/iam"),
                                 AUD.replace("/locations/global", "/locations/us")])
def test_a_token_is_never_minted_for_something_that_is_not_a_pool_provider(bad):
    sts = Sts()
    with pytest.raises(ValueError):
        FED.GcpAssertions(lambda: sts)(bad)
    assert sts.calls == []


def test_the_subject_token_type_is_the_one_google_auth_documents():
    """Read from the installed library, not from memory: an OIDC subject token."""
    import google.auth.external_account as ea
    assert FED.GCP_SUBJECT_TOKEN_TYPE in (ea.__doc__ or "") + (ea.Credentials.__init__.__doc__ or "") \
        + open(ea.__file__, encoding="utf-8").read().replace("“", "").replace("”", "")


def test_a_keyless_session_presents_the_hubs_token_for_the_connections_provider(monkeypatch):
    """The whole keyless chain, down to the credential: the supplier for THIS connection's
    audience, declared as a JWT, and the account the connection names."""
    from providers import gcp_client
    svc, client, _, sts = _hub()
    conn = client("ws-a").post("/connections/gcp", json=_body()).json()
    seen = {}

    class Cred:
        service_account_email = EMAIL

    def fake_credential(env, method, **kw):
        seen.update(env=env, method=method, **kw)
        return Cred()
    monkeypatch.setattr(gcp_client, "credential", fake_credential)
    monkeypatch.setattr(gcp_client, "AssetSource", lambda cred, env, **kw: F.FakeAssets({}))
    monkeypatch.setattr(gcp_client, "ApiReadSource", lambda cred, env, **kw: None)
    stored = svc.scopes.connection_for_scan(conn["connection_id"])
    session = svc._open_scope_session(gcp_plugin.GcpProvider(), stored, stored["root_scope_uid"])
    assert session.service_account_email == EMAIL
    assert seen["method"] == "workload_identity_federation" and seen["audience"] == AUD
    assert seen["subject_token_type"] == FED.GCP_SUBJECT_TOKEN_TYPE
    assert seen["service_account_email"] == EMAIL and seen["secret"] is None
    assert seen["assertion"]() == f"jwt-for-https:{AUD}"


def test_a_key_session_is_given_no_token_type(monkeypatch):
    from providers import gcp_client
    svc, client, _, sts = _hub()
    conn = client("ws-a").post("/connections/gcp", json=_key_body()).json()
    seen = {}

    class Cred:
        service_account_email = EMAIL

    monkeypatch.setattr(gcp_client, "credential",
                        lambda env, method, **kw: seen.update(kw) or Cred())
    monkeypatch.setattr(gcp_client, "AssetSource", lambda cred, env, **kw: F.FakeAssets({}))
    monkeypatch.setattr(gcp_client, "ApiReadSource", lambda cred, env, **kw: None)
    stored = svc.scopes.connection_for_scan(conn["connection_id"])
    svc._open_scope_session(gcp_plugin.GcpProvider(), stored, stored["root_scope_uid"])
    assert "subject_token_type" not in seen and seen["assertion"] is None
    assert seen["secret"] == KEY and sts.calls == []


# ── validation: the connection is proven by the plugin's probe ───────────────
def test_validate_proves_a_new_connection_and_marks_it_active():
    def session(plugin, conn, uid):
        return gcp_plugin.GcpSession(conn["environment"], uid, F.FakeAssets(F.exposed_estate()),
                                     service_account_email=EMAIL)
    svc, client, _, _ = _hub(session=session)
    a = client("ws-a")
    cid = a.post("/connections/gcp", json=_body(
        root_scope_kind="org", root_scope_native_id=F.ORG_SCOPE.rsplit(".", 1)[1])).json()["connection_id"]
    r = a.post(f"/connections/{cid}/validate")
    assert r.status_code == 200, r.text
    assert r.json()["health"] == "healthy" and r.json()["status"] == "active"
    assert client("ws-b").post(f"/connections/{cid}/validate").status_code == 404


def test_validate_says_so_when_the_account_can_see_no_project():
    def session(plugin, conn, uid):
        return gcp_plugin.GcpSession(conn["environment"], uid, F.FakeAssets({"projects": []}),
                                     service_account_email=EMAIL)
    svc, client, _, _ = _hub(session=session)
    cid = client("ws-a").post("/connections/gcp", json=_body()).json()["connection_id"]
    out = client("ws-a").post(f"/connections/{cid}/validate").json()
    assert out["health"] == "degraded" and out["detail"]


# ── the customer-side IaC ────────────────────────────────────────────────────
TF = os.path.join(REPO, "deploy", "gcp", "terraform")


def _tf(name):
    with open(os.path.join(TF, name), encoding="utf-8") as f:
        return f.read()


def _code(text):
    """Terraform without its comments, so a role named in prose is not a grant."""
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def test_the_module_grants_the_inventory_role_and_a_role_for_every_declared_read():
    """``read_roles`` maps each IAM permission ``engine/gcp_reads.READS`` declares to the
    role that carries it, no more and no fewer: a new read that needs a new permission
    fails here until the module grants it. (The Workspace directory read is an OAuth
    scope under domain-wide delegation, not an IAM permission, so no role carries it.)"""
    main = _code(_tf("main.tf"))
    block = re.search(r"read_roles\s*=\s*merge\((.*?)\n  \)", main, re.S)
    assert block, "the module declares its read roles in one map"
    carried = dict(re.findall(r'"([a-z]+\.[A-Za-z.]+)"\s*=\s*"(roles/[A-Za-z.]+)"', block.group(1)))
    declared = {r.permission for r in gcp_reads.READS.values() if r.role != "directory"}
    assert declared, "no declared read names an IAM permission: this test proves nothing"
    assert set(carried) == declared, set(carried) ^ declared
    granted = set(re.findall(r'"(roles/[A-Za-z.]+)"', main))
    assert granted == {"roles/cloudasset.viewer", "roles/iam.workloadIdentityUser",
                       *carried.values()}, granted
    # every role is read-only by name (Deny Reviewer: "permissions to read deny policies";
    # Dialogflow API Reader: "Dialogflow-specific read-only calls"), and the impersonation
    # role sits on the account only
    assert all(r.endswith(("viewer", "Viewer", "Reviewer", "reader", "workloadIdentityUser"))
               for r in granted)


def test_the_module_writes_nothing_but_identity_and_grants():
    """Read-only onboarding: the only resources are the account, its pool and provider,
    and the bindings. No key is ever created."""
    kinds = set(re.findall(r'^resource\s+"([a-z_]+)"', _code(_tf("main.tf")), re.M))
    assert "google_service_account_key" not in kinds
    assert kinds <= {
        "google_service_account", "google_iam_workload_identity_pool",
        "google_iam_workload_identity_pool_provider", "google_service_account_iam_member",
        "google_organization_iam_member", "google_folder_iam_member",
        "google_project_iam_member"}, kinds


def test_the_provider_trusts_one_issuer_one_subject_and_the_hubs_own_audience():
    """What makes the trust narrow: the hub's issuer, an attribute condition on the hub's
    subject, and the audience the hub mints its token for (``gcp_token_audience``), stated
    explicitly so nothing relies on a provider's default."""
    main = _code(_tf("main.tf"))
    assert "issuer_uri" in main and "var.hub_token_issuer" in main
    assert re.search(r"attribute_condition\s*=.*assertion\.sub\s*==", main)
    assert "var.hub_token_subject" in main
    assert re.search(r"allowed_audiences\s*=\s*\[local\.hub_token_audience\]", main)
    # the module's audience and the hub's are the same string for the same provider
    m = re.search(r'hub_token_audience\s*=\s*"(https:)\$\{local\.provider_audience\}"', main)
    assert m and FED.gcp_token_audience(AUD) == m.group(1) + AUD
    m = re.search(r'provider_audience\s*=\s*"(//iam\.googleapis\.com/)\$\{', main)
    assert m and AUD.startswith(m.group(1))
    # only the hub's subject may impersonate the scanner account
    assert re.search(r'role\s*=\s*"roles/iam\.workloadIdentityUser"', main)
    assert "/subject/${var.hub_token_subject}" in main


def test_the_issuer_and_subject_are_inputs_never_derived():
    """Neither is verified from a primary source here (roadmap section 13), so the module
    asks for them, as deploy/azure/hub-app does."""
    v = _tf("variables.tf")
    for name in ("hub_token_issuer", "hub_token_subject"):
        block = re.search(r'variable "%s" \{(.*?)\n\}' % name, v, re.S)
        assert block and "default" not in block.group(1), name


def test_the_outputs_are_what_the_console_form_asks_for():
    out = _tf("outputs.tf")
    for name in ("service_account_email", "audience", "root_scope_kind", "root_scope_native_id"):
        assert f'output "{name}"' in out, name
