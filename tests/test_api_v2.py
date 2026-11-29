"""F14 of docs/MULTICLOUD_ROADMAP.md — API v2: the /connections and /scopes routes, their
provider filter, and tenant isolation on every one of them.

THE ISOLATION RATCHET DISCOVERS ITS ROUTES. It walks the app's own route table rather than
a hand-kept list, so a v2 route added later is exercised the day it lands: a detail route
must answer its owner 200 and another tenant 404, a list route must show its owner's rows
and hide them from everyone else, and a route this test does not know how to call fails
it, which is the prompt to teach it.
"""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

from test_cnapp_scopes import AZ_UID, SUB, _api, _azure                  # noqa: E402
import _fake_azure as F                                                  # noqa: E402
import _fake_k8s as K8                                                   # noqa: E402
from hub import cnapp_consent                                            # noqa: E402
from providers import azure_plugin                                       # noqa: E402

#: The v2 surface. A new prefix joins this tuple when its first route lands.
V2_PREFIXES = ("/connections", "/scopes", "/workflow", "/claims")
MG = "contoso-prod"
MG_UID = f"azure.mg.{MG}"
CHILD_UID = f"azure.sub.{SUB}"


@pytest.fixture
def estate():
    """ws-a holds an AWS account, an Azure subscription connection, and an Azure
    management-group connection with a subscription discovered under it. The hub can
    onboard Azure tenants, and opens sessions over a Resource Graph fake."""
    client = _api()
    svc = client.service
    svc.consents = cnapp_consent.ConsentStore(svc.registry._be)
    svc.azure_apps = {"public": "5f1c3e2a-9b47-4d1e-8c0a-6e2f7b9d4a13"}
    svc.azure_consent_redirect = "https://console.overwatch.invalid/onboarding/azure"
    svc.scope_session_factory = lambda plugin, conn, uid: azure_plugin.AzureSession(
        conn["environment"], uid, F.FakeResourceGraph())
    svc.k8s_transport_factory = lambda api, pem, token: K8.FakeApiServer(K8.builtins())
    svc.secret_writer = lambda scope_id, value: f"secretsmanager://ow/{scope_id}"
    # the ingest state store, so the contract v2 list twins (vulns, sast, sbom...) are
    # read by the walk rather than answering 503 for a missing store
    from store import aws_state
    svc.state = aws_state.StateStore(svc.registry._be)
    a = client("ws-a")
    sub_conn = a.post("/connections", json=_azure(
        root_scope_native_id="0b1f6471-1bf0-4dda-aec3-999988887777")).json()
    mg_conn = a.post("/connections", json=_azure(root_scope_kind="mg",
                                                 root_scope_native_id=MG)).json()
    client.service.scopes.add_child_scope(MG_UID, "sub", SUB)
    # The finding workflow (parity plan P0.5): one custom status and one rule in ws-a.
    from hub.cnapp_workflow_store import WorkflowStore
    svc.workflow = WorkflowStore(svc.registry._be)
    sid = a.post("/workflow/statuses", json={"name": "Triaged"}).json()["id"]
    rid = a.post("/workflow/rules", json={
        "name": "crit triage", "match": {"severities": ["CRITICAL"]},
        "actions": [{"type": "set_status", "status_id": sid}]}).json()["id"]
    client.workflow_ids = {"status_id": [sid], "rule_id": [rid]}
    # An onboarding claim of ws-a's that nothing else in the walk depends on (A-6).
    svc.secret_writer = lambda scope_id, value: f"secretsmanager://ow/{scope_id}"
    client.claim_id = a.post("/accounts", json={"account_id": "444444444444"}).json()[
        "claim"]["claim_id"]
    return client, sub_conn, mg_conn


def _validated(svc, connection_id):
    """What a successful validation or scan leaves behind: the connection is active and
    its workspace's claim on the root scope is validated (hub/cnapp_service_claims.py)."""
    svc.scopes.set_connection_health(connection_id, health="healthy", status="active")
    svc.claim_validated(svc.scopes.connection_for_scan(connection_id)["root_scope_uid"])


def _claims_are_their_workspaces(claim_id):
    """The two claim actions: another tenant gets a 404 and changes nothing; the owner
    can release its claim."""
    def proof(a, b):
        for action in ("validate", "release"):
            r = b.post(f"/claims/{claim_id}/{action}")
            assert r.status_code == 404, f"{action}: another tenant got {r.status_code}"
        assert a.get(f"/claims/{claim_id}").json()["status"] == "pending"
        assert a.post(f"/claims/{claim_id}/release").json()["status"] == "released"
    return proof


def _workflow_objects_are_bound_to_their_workspace(ids):
    """The /workflow writes: another tenant's PUT / DELETE on a rule or a status is a 404
    and changes nothing, and its POST lands in its own workspace and cannot name the
    owner's status."""
    rid, sid = ids["rule_id"][0], ids["status_id"][0]

    def proof(a, b):
        for method, path, body in (("PUT", f"/workflow/rules/{rid}", {"enabled": False}),
                                   ("DELETE", f"/workflow/rules/{rid}", None),
                                   ("PUT", f"/workflow/statuses/{sid}", {"name": "Renamed"}),
                                   ("DELETE", f"/workflow/statuses/{sid}", None)):
            r = b.request(method, path, json=body)
            assert r.status_code == 404, f"{method} {path}: another tenant got {r.status_code}"
        assert a.get(f"/workflow/rules/{rid}").json()["enabled"] is True
        assert a.get(f"/workflow/statuses/{sid}").json()["name"] == "Triaged"
        assert b.post("/workflow/rules", json={
            "name": "steal", "match": {"severities": ["LOW"]},
            "actions": [{"type": "set_status", "status_id": sid}]}).status_code == 400
        theirs = b.post("/workflow/statuses", json={"name": "Triaged"})
        assert theirs.status_code == 201 and theirs.json()["id"] not in a.get("/workflow/statuses").text
        assert a.put(f"/workflow/rules/{rid}", json={"description": "owned"}).status_code == 200
        assert a.put(f"/workflow/statuses/{sid}", json={"description": "owned"}).status_code == 200
    return proof


def _v2_routes(app):
    out = []
    for r in app.routes:
        path = getattr(r, "path", "")
        if path.startswith(V2_PREFIXES):
            for m in sorted(getattr(r, "methods", ()) or ()):
                if m != "HEAD":
                    out.append((m, path))
    return sorted(set(out))


def _consent_is_bound_to_the_workspace_that_asked(a, b):
    """The two consent routes take no id, so a tenant is kept out by the state: one
    issued to one workspace is unknown to the other, and the other's attempt does not use
    it up. Both ways round, so a state bound to the wrong workspace cannot pass."""
    tenants = {id(a): F.TENANT, id(b): "6b7c8d9e-0f1a-4b2c-9d3e-4f5a6b7c8d9e"}
    for owner, other in ((a, b), (b, a)):
        state = owner.post("/connections/azure/consent", json={}).json()["state"]
        done = {"state": state, "tenant": tenants[id(owner)], "admin_consent": "True"}
        assert other.post("/connections/azure/consent/complete", json=done).status_code == 404
        assert owner.post("/connections/azure/consent/complete", json=done).status_code == 201


def _root_belongs_to_the_workspace_that_validated_it(svc, route, body, secret):
    """A connect route that takes no id: the root scope names itself. Connected in ws-a
    and not yet validated, the same root gives ws-b a pending CLAIM and nothing of
    ws-a's (A-6): no connection, no row in its list, no name. Once ws-a validates, ws-b's
    claim is refused and connecting again is a 409 that does not say who has it. The
    credential is never returned."""
    def proof(a, b):
        r = a.post(route, json=body)
        assert r.status_code == 201, r.text
        cid = r.json()["connection_id"]
        other = b.post(route, json=body)
        assert other.status_code == 201 and other.json()["pending_claim"] is True, other.text
        assert other.json()["connection_id"] is None
        for text in (other.text, b.get("/connections").text, b.get("/claims").text):
            assert cid not in text and "ws-a" not in text and "Acme" not in text
        assert secret not in r.text + other.text
        _validated(svc, cid)
        theirs = b.get(f"/claims/{other.json()['claim']['claim_id']}").json()
        assert theirs["status"] == "refused" and "ws-a" not in theirs["reason"]
        again = b.post(route, json=body)
        assert again.status_code == 409 and "ws-a" not in again.text and "Acme" not in again.text
        assert cid not in b.get("/connections").text
    return proof


def _cluster_proof(svc):
    """POST /connections/kubernetes: the cluster names itself, by its kube-system UID."""
    return _root_belongs_to_the_workspace_that_validated_it(
        svc, "/connections/kubernetes",
        {"api_server": K8.API, "ca_data": K8.CA, "token": K8.TOKEN}, K8.TOKEN)


def _gcp_proof(svc):
    """POST /connections/gcp names its own root."""
    import json as _json
    email = "overwatch-scanner@acme-sec.iam.gserviceaccount.com"
    return _root_belongs_to_the_workspace_that_validated_it(
        svc, "/connections/gcp",
        {"root_scope_kind": "org", "root_scope_native_id": "424242424242",
         "service_account_email": email, "auth_method": "service_account_key",
         "key_json": _json.dumps({"type": "service_account", "client_email": email,
                                  "private_key": "NOT-A-KEY"})}, "NOT-A-KEY")


def _oracle_proof(svc):
    """POST /connections/oracle names its own root, and the key is never returned."""
    pem = "-----BEGIN PRIVATE KEY-----\nNOT-A-REAL-KEY\n-----END PRIVATE KEY-----\n"
    return _root_belongs_to_the_workspace_that_validated_it(
        svc, "/connections/oracle",
        {"tenancy_ocid": "ocid1.tenancy.oc1..aaaaaaaawalk", "user_ocid":
         "ocid1.user.oc1..aaaaaaaascanner", "fingerprint": ":".join(["ab"] * 16),
         "region": "us-ashburn-1", "private_key_pem": pem}, "NOT-A-REAL-KEY")


def _scope_schedule_is_the_owners(scope_uids):
    """PUT /scopes/{scope_uid}/schedule: another tenant gets a 404 for every scope the
    owner holds and changes nothing; the owner's cadence is what a read returns."""
    def proof(a, b):
        for uid in scope_uids:
            p = f"/scopes/{uid}/schedule"
            before = a.get(p).json()["scan_schedule"]
            r = b.put(p, json={"schedule": "hourly"})
            assert r.status_code == 404, f"PUT {p}: another tenant got {r.status_code}"
            assert a.get(p).json()["scan_schedule"] == before, f"PUT {p}: changed by a 404"
            assert a.put(p, json={"schedule": "daily"}).status_code == 200, \
                f"PUT {p}: the owner was refused"
            assert a.get(p).json()["scan_schedule"] == "daily"
    return proof


def _scope_tags_are_the_owners(scope_uids):
    """PUT /scopes/{scope_uid}/tags: another tenant gets a 404 for every scope the owner
    holds and changes nothing; the owner's labels are what a read returns."""
    def proof(a, b):
        for uid in scope_uids:
            p = f"/scopes/{uid}/tags"
            before = a.get(p).json()["tags"]
            r = b.put(p, json={"tags": ["stolen"]})
            assert r.status_code == 404, f"PUT {p}: another tenant got {r.status_code}"
            assert a.get(p).json()["tags"] == before, f"PUT {p}: changed by a 404"
            assert a.put(p, json={"tags": ["env=prod"]}).status_code == 200
            assert a.get(p).json()["tags"] == ["env=prod"]
    return proof


def _fill(path, values):
    names = re.findall(r"{(\w+)}", path)
    unknown = [n for n in names if n not in values]
    assert not unknown, f"{path}: teach the isolation test a value for {unknown}"
    paths = [path]
    for n in names:
        paths = [p.replace("{%s}" % n, v) for p in paths for v in values[n]]
    return paths


# ── the provider filter ──────────────────────────────────────────────────────
def test_scopes_filter_by_provider(estate):
    client, *_ = estate
    a = client("ws-a")
    every = {s["scope_uid"] for s in a.get("/scopes").json()}
    azure = {s["scope_uid"] for s in a.get("/scopes", params={"provider": "azure"}).json()}
    aws = {s["scope_uid"] for s in a.get("/scopes", params={"provider": "aws"}).json()}
    # 444444444444 is the account the fixture onboarded for its claim (pending, unscanned)
    assert aws == {"111111111111", "444444444444"}
    assert MG_UID in azure and not aws & azure
    assert every == aws | azure
    assert a.get("/scopes", params={"provider": "gcp"}).json() == []


def test_connections_filter_by_provider_and_environment(estate):
    client, sub_conn, mg_conn = estate
    a = client("ws-a")
    a.post("/connections", json=_azure(environment="usgov", root_scope_kind="mg",
                                       root_scope_native_id="gov-mg"))
    ids = lambda **q: {c["connection_id"] for c in a.get("/connections", params=q).json()}
    public = {sub_conn["connection_id"], mg_conn["connection_id"]}
    assert ids(provider="azure", environment="public") == public
    assert len(ids(provider="azure", environment="usgov")) == 1
    assert ids(environment="usgov") == ids(provider="azure", environment="usgov")
    assert ids(provider="aws") == set(), "AWS accounts are not connections"


@pytest.mark.parametrize("route, params, says", [
    ("/scopes", {"provider": "azur"}, "provider must be one of"),
    ("/connections", {"provider": "Azure"}, "provider must be one of"),
    ("/connections", {"environment": "mars"}, "environment must be one of"),
    ("/connections", {"provider": "gcp", "environment": "usgov"}, "gcp environment"),
])
def test_a_filter_naming_nothing_this_hub_knows_is_a_400_not_an_empty_list(
        estate, route, params, says):
    client, *_ = estate
    r = client("ws-a").get(route, params=params)
    assert r.status_code == 400 and says in r.json()["detail"]


# ── tenant isolation on every v2 route ───────────────────────────────────────
def test_every_v2_route_is_isolated_between_tenants(estate):
    client, sub_conn, mg_conn = estate
    owned = {
        "scope_uid": ["111111111111", sub_conn["root_scope_uid"], MG_UID, CHILD_UID],
        "connection_id": [sub_conn["connection_id"], mg_conn["connection_id"]],
        "claim_id": [client.claim_id],
        **client.workflow_ids,
    }
    secrets_of_a = [v for vs in owned.values() for v in vs]
    a, b = client("ws-a"), client("ws-b")
    routes = _v2_routes(a.app)
    assert ("GET", "/scopes/{scope_uid}") in routes, "the route walk found nothing"
    #: Writes that take no id, and the proof that one tenant cannot reach another's
    #: through them. POST /connections has its own (the conflict test below).
    taught = {("POST", "/connections"): None,
              ("POST", "/connections/azure/consent"):
                  _consent_is_bound_to_the_workspace_that_asked,
              ("POST", "/connections/azure/consent/complete"):
                  _consent_is_bound_to_the_workspace_that_asked,
              ("POST", "/connections/kubernetes"): _cluster_proof(client.service),
              ("POST", "/connections/gcp"): _gcp_proof(client.service),
              ("POST", "/connections/oracle"): _oracle_proof(client.service),
              ("PUT", "/scopes/{scope_uid}/schedule"):
                  _scope_schedule_is_the_owners(owned["scope_uid"]),
              ("PUT", "/scopes/{scope_uid}/tags"):
                  _scope_tags_are_the_owners(owned["scope_uid"])}
    workflow_proof = _workflow_objects_are_bound_to_their_workspace(client.workflow_ids)
    for route in (("POST", "/workflow/rules"), ("PUT", "/workflow/rules/{rule_id}"),
                  ("DELETE", "/workflow/rules/{rule_id}"), ("POST", "/workflow/statuses"),
                  ("PUT", "/workflow/statuses/{status_id}"),
                  ("DELETE", "/workflow/statuses/{status_id}")):
        taught[route] = workflow_proof
    claim_proof = _claims_are_their_workspaces(client.claim_id)
    for route in (("POST", "/claims/{claim_id}/validate"),
                  ("POST", "/claims/{claim_id}/release")):
        taught[route] = claim_proof
    proved = set()
    for method, path in routes:
        if method == "GET" and "{" in path:
            for p in _fill(path, owned):
                assert a.get(p).status_code == 200, f"{p}: the owner cannot read it"
                r = b.get(p)
                assert r.status_code == 404, f"{p}: another tenant got {r.status_code}"
        elif method == "GET":
            assert any(s in a.get(path).text for s in secrets_of_a), \
                f"{path}: the owner's own rows are missing, so this check proves nothing"
            leaked = [s for s in secrets_of_a if s in b.get(path).text]
            assert not leaked, f"{path}: another tenant can see {leaked}"
        elif method == "POST" and "{" in path and (method, path) not in taught:
            # a write on a named object: another tenant cannot even learn it exists
            for p in _fill(path, owned):
                r = b.post(p)
                assert r.status_code == 404, f"POST {p}: another tenant got {r.status_code}"
                assert a.post(p).status_code in (200, 202, 400),                     f"POST {p}: the owner was refused"
        else:
            assert (method, path) in taught, (
                f"{method} {path} is a new v2 write: teach this test how a tenant "
                f"is kept out of it")
            proof = taught[(method, path)]
            if proof is not None and proof not in proved:
                proof(a, b)
                proved.add(proof)
    assert proved, "no taught write was exercised"


def test_connecting_another_tenants_scope_conflicts_without_naming_them(estate):
    """A scope another tenant has VALIDATED is a conflict that does not name them. One
    they only named is not theirs yet: the second workspace gets a pending claim (A-6)."""
    client, sub_conn, *_ = estate
    body = _azure(root_scope_native_id="0b1f6471-1bf0-4dda-aec3-999988887777")
    r = client("ws-b").post("/connections", json=body)
    assert r.status_code == 201 and r.json()["pending_claim"] is True
    assert "ws-a" not in r.text and "Acme" not in r.text
    assert sub_conn["connection_id"] not in r.text
    _validated(client.service, sub_conn["connection_id"])
    r = client("ws-b").post("/connections", json=body)
    assert r.status_code == 409 and "ws-a" not in r.text and "Acme" not in r.text


def test_onboarding_another_tenants_aws_account_does_not_name_them():
    """Pre-v2, but the same rule: the 409 is unavoidable while a VALIDATED account belongs
    to exactly one workspace, and naming that workspace is not."""
    r = _api()("ws-b").post("/accounts", json={"account_id": "111111111111"})
    assert r.status_code == 409 and "ws-a" not in r.text
    assert "another workspace" in r.json()["detail"]
