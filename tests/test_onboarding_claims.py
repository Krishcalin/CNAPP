"""Onboarding claims (adversarial review 2026-11-22, A-6; decided 2026-11-29; schema v60).

Onboarding used to bind an AWS account id, or another cloud's root scope uid, to the
first workspace that named it: no proof of control, and no way to give the id back. Now:

* a claim is PENDING until the connection validates, and only a validated claim keeps
  another workspace out;
* a pending claim expires (``MONITORCLOUD_CLAIM_TTL_HOURS``, default 168);
* when another workspace validates first, the earlier pending claim ends REFUSED with
  the reason;
* the owning workspace's administrator can RELEASE a claim, and what was stored under
  the id stays in the releasing workspace;
* a database from before v60 gets a claim for every existing binding: validated only
  when the hub has in fact reached it, otherwise pending with a fresh expiry.
"""
import json
import os
import sqlite3
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api                                                 # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_azure as F                                                   # noqa: E402
from test_azure_onboarding import TENANT, _complete, _consent, _hub       # noqa: E402
from hub import cnapp_claims, cnapp_scopes, cnapp_service_claims          # noqa: E402
from hub import cnapp_worker                                              # noqa: E402
from hub.cnapp_registry import AccountRegistry                            # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService        # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                            # noqa: E402
from providers import azure_plugin                                        # noqa: E402
from store import aws_state, aws_state_dialect, cnapp_backend             # noqa: E402

ACCT = "333333333333"
ROOT = f"azure.tenant.{TENANT}"
WEEK = 168 * 3600


class Boto(Exception):
    def __init__(self, code="AccessDenied"):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


@pytest.fixture
def hub():
    """Two workspaces on one hub. AWS: the customer's role trusts exactly one ExternalId
    (``hub.deployed``), as a real role does, so only the claim whose ExternalId was
    deployed validates. Azure: a session opens only for ``hub.reachable`` workspaces."""
    svc, client, clock = _hub()
    secrets_ = {}

    def writer(name, value):
        ref = f"secretsmanager://ow/{name}"
        secrets_[ref] = value
        return ref

    class Sts:
        def get_caller_identity(self):
            return {"Account": ACCT}

    class Ec2:
        def describe_regions(self):
            return {"Regions": []}

    deployed = {"external_id": None}

    def assume(role, external_id, session, region):
        if external_id is None or external_id != deployed["external_id"]:
            raise Boto()
        return {"k": "v"}
    reachable = {"ws-a", "ws-b"}
    opened = []

    def session(plugin, conn, scope_uid):
        opened.append(conn["workspace_id"])
        if conn["workspace_id"] not in reachable:
            raise type("ClientAuthenticationError", (Exception,), {})("AADSTS700016")
        return azure_plugin.AzureSession(conn["environment"], scope_uid,
                                         F.FakeResourceGraph())
    svc.secret_writer, svc.secret_reader = writer, lambda ref: secrets_[ref]
    svc.assume_role_fn = assume
    svc.client_factory = lambda creds, service, region: {"sts": Sts(), "ec2": Ec2()}[service]
    svc.scope_session_factory = session
    svc.state = aws_state.StateStore(svc.registry._be)
    client.svc, client.clock, client.secrets = svc, clock, secrets_
    client.deployed, client.reachable, client.opened = deployed, reachable, opened
    return client


def _onboard(hub, ws, account=ACCT):
    r = hub(ws).post("/accounts", json={"account_id": account})
    assert r.status_code == 201, r.text
    return r.json()


def _deploy(hub, onboarding):
    """The customer deploys the stack this onboarding answer described."""
    hub.deployed["external_id"] = hub.secrets[onboarding["external_id_ref"]]


def _claims(hub, ws):
    """The workspace's current claim per subject: its live one, else the one that ended
    last (a workspace that released a claim and made another has two rows)."""
    out = {}
    for c in hub(ws).get("/claims").json():
        mine = out.get(c["subject"])
        live = c["status"] in ("pending", "validated")
        if mine is None or live or (mine["status"] not in ("pending", "validated")
                                    and c["updated_at"] >= mine["updated_at"]):
            out[c["subject"]] = c
    return out


# ── AWS: pending until validated ─────────────────────────────────────────────
def test_onboarding_makes_a_pending_claim_that_expires_in_a_week_by_default(hub):
    out = _onboard(hub, "ws-a")
    claim = out["claim"]
    assert (claim["status"], claim["holder"], claim["provider"]) == ("pending", True, "aws")
    assert claim["expires_at"] == hub.clock() + WEEK
    assert "material_json" not in claim and "external_id" not in json.dumps(claim)
    assert _claims(hub, "ws-a")[ACCT]["claim_id"] == claim["claim_id"]
    assert hub("ws-a").get(f"/claims/{claim['claim_id']}").json()["status"] == "pending"
    assert hub.svc.registry.get_account(ACCT)["onboarding_status"] == "pending"


def test_onboarding_again_is_idempotent_and_reuses_the_external_id(hub):
    first = _onboard(hub, "ws-a")
    hub.clock.t += 3600
    again = _onboard(hub, "ws-a")
    assert again["reused"] is True and again["external_id_ref"] == first["external_id_ref"]
    assert again["cfn_launch_url"] == first["cfn_launch_url"]
    assert again["claim"]["claim_id"] == first["claim"]["claim_id"]
    assert again["claim"]["expires_at"] == hub.clock() + WEEK, "onboarding again renews it"
    assert len(hub("ws-a").get("/claims").json()) == 1


def test_validation_is_what_binds_the_account(hub):
    out = _onboard(hub, "ws-a")
    _deploy(hub, out)
    r = hub("ws-a").post(f"/accounts/{ACCT}/validate")
    assert r.status_code == 200 and r.json()["health"] == "healthy"
    claim = _claims(hub, "ws-a")[ACCT]
    assert claim["status"] == "validated" and claim["expires_at"] is None
    assert claim["validated_at"] == hub.clock()
    # and now, only now, another workspace is kept out, without being told by whom
    r = hub("ws-b").post("/accounts", json={"account_id": ACCT})
    assert r.status_code == 409 and "another workspace" in r.json()["detail"]
    assert "ws-a" not in r.text
    assert hub("ws-b").get("/claims").json() == []


def test_a_pending_claim_does_not_stop_another_workspace_from_onboarding(hub):
    a = _onboard(hub, "ws-a")
    b = _onboard(hub, "ws-b")
    assert b["claim"]["status"] == "pending" and b["claim"]["holder"] is False
    assert b["external_id_ref"] != a["external_id_ref"], "each claim has its own secret"
    assert hub.secrets[b["external_id_ref"]] != hub.secrets[a["external_id_ref"]]
    assert hub.secrets[a["external_id_ref"]] in a["cfn_launch_url"]
    assert hub.secrets[a["external_id_ref"]] not in json.dumps(b), \
        "the second claimant must never learn the first one's ExternalId"
    # the account's records are still the first workspace's alone
    assert hub("ws-a").get(f"/accounts/{ACCT}").status_code == 200
    assert hub("ws-b").get(f"/accounts/{ACCT}").status_code == 404
    assert [x["account_id"] for x in hub("ws-b").get("/accounts").json()] == []
    assert hub.svc.registry.get_account(ACCT)["external_id_ref"] == a["external_id_ref"]
    # onboarding again as the second claimant reuses its own ExternalId
    again = _onboard(hub, "ws-b")
    assert again["external_id_ref"] == b["external_id_ref"] and again["reused"] is True
    assert again["cfn_launch_url"] == b["cfn_launch_url"]


def test_the_workspace_that_proves_control_takes_the_account(hub):
    a, b = _onboard(hub, "ws-a"), _onboard(hub, "ws-b")
    svc = hub.svc
    # what the first, unproved claimant configured on the id
    assert hub("ws-a").put(f"/scopes/{ACCT}/tags", json={"tags": ["mine"]}).status_code == 200
    assert hub("ws-a").put(f"/accounts/{ACCT}/schedule",
                           json={"schedule": "hourly"}).status_code == 200
    _deploy(hub, b)                       # the account's real owner is ws-b
    # the first claimant cannot validate: the role does not trust its ExternalId
    r = hub("ws-a").post(f"/accounts/{ACCT}/validate")
    assert r.json()["health"] == "unauthorized"
    assert _claims(hub, "ws-a")[ACCT]["status"] == "pending"
    r = hub("ws-b").post(f"/accounts/{ACCT}/validate")
    assert r.status_code == 200, r.text
    assert r.json()["health"] == "healthy" and r.json()["claim"]["status"] == "validated"
    assert r.json()["claim"]["holder"] is True
    # the account is ws-b's now, written from ws-b's claim
    acct = svc.registry.get_account(ACCT)
    assert acct["onboarding_status"] == "active" and acct["health"] == "healthy"
    assert acct["external_id_ref"] == b["external_id_ref"] and acct["scan_schedule"] is None
    assert svc.workspaces.workspace_of_account(ACCT) == "ws-b"
    assert hub("ws-b").get(f"/accounts/{ACCT}").status_code == 200
    assert hub("ws-b").get(f"/scopes/{ACCT}/tags").json()["tags"] == []
    assert hub("ws-a").get(f"/accounts/{ACCT}").status_code == 404
    # the earlier claim is refused, with the reason, and can do nothing more
    lost = _claims(hub, "ws-a")[ACCT]
    assert lost["status"] == "refused" and "proved control" in lost["reason"]
    assert lost["holder"] is False
    r = hub("ws-a").post(f"/claims/{lost['claim_id']}/validate")
    assert r.status_code == 409 and "proved control" in r.json()["detail"]
    assert hub("ws-a").post("/accounts", json={"account_id": ACCT}).status_code == 409
    assert a["external_id_ref"] != acct["external_id_ref"]


def test_when_the_holder_validates_first_the_other_claim_is_refused(hub):
    a, b = _onboard(hub, "ws-a"), _onboard(hub, "ws-b")
    _deploy(hub, a)
    assert hub("ws-a").post(f"/accounts/{ACCT}/validate").json()["health"] == "healthy"
    lost = _claims(hub, "ws-b")[ACCT]
    assert lost["status"] == "refused" and "proved control" in lost["reason"]
    r = hub("ws-b").post(f"/accounts/{ACCT}/validate")
    assert r.status_code in (404, 409)
    assert hub.svc.workspaces.workspace_of_account(ACCT) == "ws-a"
    assert hub.svc.registry.get_account(ACCT)["external_id_ref"] == a["external_id_ref"]
    assert b["external_id_ref"] != a["external_id_ref"]


def test_a_failed_validation_of_a_second_claim_changes_nothing_of_the_holders(hub):
    a, b = _onboard(hub, "ws-a"), _onboard(hub, "ws-b")
    before = hub.svc.registry.get_account(ACCT)
    r = hub("ws-b").post(f"/accounts/{ACCT}/validate")      # nothing is deployed
    assert r.status_code == 200 and r.json()["health"] == "unauthorized"
    assert r.json()["claim"]["status"] == "pending"
    after = hub.svc.registry.get_account(ACCT)
    assert (after["onboarding_status"], after["health"], after["external_id_ref"]) == \
        (before["onboarding_status"], before["health"], a["external_id_ref"])
    assert hub.svc.workspaces.workspace_of_account(ACCT) == "ws-a"
    assert b["claim"]["holder"] is False


# ── expiry ───────────────────────────────────────────────────────────────────
def test_a_pending_claim_expires_and_is_renewed_by_onboarding_again(hub):
    a = _onboard(hub, "ws-a")
    _deploy(hub, a)
    hub.clock.t += WEEK + 1
    claim = _claims(hub, "ws-a")[ACCT]
    assert claim["status"] == "expired" and "expired" in claim["reason"]
    r = hub("ws-a").post(f"/accounts/{ACCT}/validate")
    assert r.status_code == 400 and "expired" in r.json()["detail"]
    assert hub.svc.registry.get_account(ACCT)["onboarding_status"] == "pending"
    r = hub("ws-a").post(f"/claims/{claim['claim_id']}/validate")
    assert r.status_code == 409
    again = _onboard(hub, "ws-a")
    assert again["reused"] is True and again["external_id_ref"] == a["external_id_ref"]
    assert again["claim"]["status"] == "pending"
    assert again["claim"]["claim_id"] != claim["claim_id"]
    assert hub("ws-a").post(f"/accounts/{ACCT}/validate").json()["health"] == "healthy"
    assert _claims(hub, "ws-a")[ACCT]["status"] == "validated"


def test_an_expired_claim_does_not_stop_another_workspace(hub):
    _onboard(hub, "ws-a")
    hub.clock.t += WEEK + 1
    b = _onboard(hub, "ws-b")
    _deploy(hub, b)
    assert hub("ws-b").post(f"/accounts/{ACCT}/validate").json()["health"] == "healthy"
    assert hub.svc.workspaces.workspace_of_account(ACCT) == "ws-b"
    statuses = sorted(c["status"] for c in hub("ws-a").get("/claims").json())
    assert statuses == ["expired"], "an expired claim stays expired; it is not refused twice"


def test_the_lifetime_is_a_setting(monkeypatch):
    assert cnapp_backend.claim_ttl_seconds({}) == WEEK
    assert cnapp_backend.claim_ttl_seconds({"MONITORCLOUD_CLAIM_TTL_HOURS": "24"}) == 86400
    monkeypatch.setenv("MONITORCLOUD_CLAIM_TTL_HOURS", "2")
    assert cnapp_backend.claim_ttl_seconds() == 7200
    for bad in ("0", "-1", "soon", "1.5", "99999"):
        with pytest.raises(ValueError, match="MONITORCLOUD_CLAIM_TTL_HOURS"):
            cnapp_backend.claim_ttl_seconds({"MONITORCLOUD_CLAIM_TTL_HOURS": bad})


def test_a_hub_configured_with_a_shorter_lifetime_uses_it(hub):
    hub.svc.claim_ttl_seconds = 3600
    out = _onboard(hub, "ws-a")
    assert out["claim"]["expires_at"] == hub.clock() + 3600
    hub.clock.t += 3601
    assert _claims(hub, "ws-a")[ACCT]["status"] == "expired"


def test_the_worker_does_not_validate_an_expired_claim_on_its_own(hub):
    """A denied account is re-validated by the worker; one whose claim expired is not."""
    a = _onboard(hub, "ws-a")
    svc = hub.svc
    svc.registry.set_onboarding_status(ACCT, "denied", 1)
    calls = []

    class Session:
        def client(self, service, **k):
            class C:
                def get_caller_identity(self):
                    return {"Account": ACCT}
            return C()
    svc.session_factory = lambda aid: calls.append(aid) or Session()
    hub.clock.t += WEEK + 1
    assert cnapp_worker.revalidate_denied(svc)["restored"] == [] and calls == []
    _onboard(hub, "ws-a")                                   # renewed
    assert cnapp_worker.revalidate_denied(svc)["restored"] == [ACCT]
    assert _claims(hub, "ws-a")[ACCT]["status"] == "validated"
    assert a["claim"]["status"] == "pending"


# ── release ──────────────────────────────────────────────────────────────────
def test_releasing_a_pending_claim_frees_the_account_for_another_workspace(hub):
    a = _onboard(hub, "ws-a")
    cid = a["claim"]["claim_id"]
    assert hub("ws-a", role="auditor").post(f"/claims/{cid}/release").status_code == 403
    r = hub("ws-a").post(f"/claims/{cid}/release")
    assert r.status_code == 200 and r.json()["status"] == "released"
    assert "released by its workspace" in r.json()["reason"]
    acct = hub.svc.registry.get_account(ACCT)
    assert acct["onboarding_status"] == "disabled" and acct["external_id_ref"] is None
    assert hub("ws-a").post(f"/claims/{cid}/release").status_code == 409, "already released"
    # the old trust is no longer something the hub will act on
    _deploy(hub, a)
    r = hub("ws-a").post(f"/accounts/{ACCT}/validate")
    assert r.status_code == 400 and "released" in r.json()["detail"]
    b = _onboard(hub, "ws-b")
    _deploy(hub, b)
    assert hub("ws-b").post(f"/accounts/{ACCT}/validate").json()["health"] == "healthy"
    assert hub.svc.workspaces.workspace_of_account(ACCT) == "ws-b"
    assert _claims(hub, "ws-a")[ACCT]["status"] == "released"


def test_releasing_a_validated_claim_keeps_its_findings_in_the_releasing_workspace(hub):
    a = _onboard(hub, "ws-a")
    _deploy(hub, a)
    hub("ws-a").post(f"/accounts/{ACCT}/validate")
    svc = hub.svc
    svc.results.put(ACCT, {"account": ACCT, "results": [
        {"status": "FAIL", "check_id": "S3-01", "section": "S3", "resource": "b",
         "message": "public | b", "severity": "HIGH", "compliance": {},
         "remediation_cmd": ""}]})
    svc.set_scan_schedule(ACCT, "hourly")
    cid = _claims(hub, "ws-a")[ACCT]["claim_id"]
    assert hub("ws-a").post(f"/claims/{cid}/release").json()["status"] == "released"
    acct = svc.registry.get_account(ACCT)
    assert acct["onboarding_status"] == "disabled" and acct["external_id_ref"] is None
    assert acct["scan_schedule"] is None
    assert svc.trigger_scan([ACCT]) == [] and svc.schedule_due_scans() == []
    # the findings and history stay where they were made, readable there
    r = hub("ws-a").get(f"/scopes/{ACCT}/findings")
    assert r.status_code == 200 and "S3-01" in r.text
    # and are never moved: another workspace cannot claim an id that still carries them
    r = hub("ws-b").post("/accounts", json={"account_id": ACCT})
    assert r.status_code == 409 and "another workspace" in r.json()["detail"]
    assert hub("ws-b").get(f"/accounts/{ACCT}/findings").status_code == 404
    # the releasing workspace can claim it again, with a NEW ExternalId to deploy
    again = _onboard(hub, "ws-a")
    assert again["reused"] is False and again["external_id_ref"] is not None
    assert hub.secrets[again["external_id_ref"]] != hub.deployed["external_id"]
    assert again["claim"]["status"] == "pending"
    assert svc.registry.get_account(ACCT)["onboarding_status"] == "pending"
    assert hub("ws-a").post(f"/accounts/{ACCT}/validate").json()["health"] == "unauthorized"
    _deploy(hub, again)
    assert hub("ws-a").post(f"/accounts/{ACCT}/validate").json()["health"] == "healthy"
    assert _claims(hub, "ws-a")[ACCT]["status"] == "validated"


def test_a_second_claimant_can_release_its_own_claim_and_nothing_else(hub):
    _onboard(hub, "ws-a")
    b = _onboard(hub, "ws-b")
    r = hub("ws-b").post(f"/claims/{b['claim']['claim_id']}/release")
    assert r.status_code == 200 and r.json()["status"] == "released"
    assert hub.svc.registry.get_account(ACCT)["onboarding_status"] == "pending"
    assert _claims(hub, "ws-a")[ACCT]["status"] == "pending"


# ── never across workspaces ──────────────────────────────────────────────────
def test_a_claim_is_its_workspaces_alone(hub):
    a = _onboard(hub, "ws-a")
    cid = a["claim"]["claim_id"]
    b = hub("ws-b")
    assert b.get("/claims").json() == []
    assert b.get(f"/claims/{cid}").status_code == 404
    assert b.post(f"/claims/{cid}/validate").status_code == 404
    assert b.post(f"/claims/{cid}/release").status_code == 404
    assert b.post(f"/accounts/{ACCT}/validate").status_code == 404
    assert _claims(hub, "ws-a")[ACCT]["status"] == "pending"
    assert hub("ws-a", role="auditor").get(f"/claims/{cid}").status_code == 200
    assert hub("ws-a", role="auditor").post(f"/claims/{cid}/validate").status_code == 403
    assert cid not in b.get("/accounts").text and ACCT not in b.get("/accounts").text


def test_a_single_tenant_hub_has_no_claims_and_onboards_as_before():
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                          secret_reader=lambda r: "x", clock=lambda: 5000)
    out = svc.init_onboarding(ACCT)
    assert "claim" not in out and svc.claims is None and svc.list_claims() == []
    assert svc.claim_allows_validation(ACCT) is None


# ── another cloud's root scope ───────────────────────────────────────────────
def _tenant(hub, ws):
    r = _complete(hub, _consent(hub, ws=ws)["state"], ws=ws)
    assert r.status_code == 201, r.text
    return r.json()


def test_a_root_scope_is_claimed_pending_and_bound_by_validation(hub):
    a = _tenant(hub, "ws-a")
    assert a["status"] == "pending" and a["claim"]["status"] == "pending"
    assert a["claim"]["holder"] is True and a["claim"]["connection_id"] == a["connection_id"]
    b = _tenant(hub, "ws-b")
    assert b["pending_claim"] is True and b["connection_id"] is None
    assert b["claim"]["status"] == "pending" and b["claim"]["holder"] is False
    assert b["root_scope_uid"] == ROOT and "credential_ref" not in json.dumps(b)
    # ws-b has a claim and no connection; the scope's records are ws-a's alone
    assert hub("ws-b").get("/connections").json() == []
    assert hub("ws-b").get(f"/scopes/{ROOT}").status_code == 404
    assert hub("ws-a").get(f"/scopes/{ROOT}").status_code == 200
    r = hub("ws-a").post(f"/connections/{a['connection_id']}/validate")
    assert r.status_code == 200 and r.json()["status"] == "active"
    assert _claims(hub, "ws-a")[ROOT]["status"] == "validated"
    lost = _claims(hub, "ws-b")[ROOT]
    assert lost["status"] == "refused" and "proved control" in lost["reason"]
    assert hub("ws-b").post(f"/claims/{lost['claim_id']}/validate").status_code == 409
    again = _complete(hub, _consent(hub, ws="ws-b")["state"], ws="ws-b")
    assert again.status_code == 409 and "ws-a" not in again.text


def test_the_workspace_that_can_read_the_scope_takes_it(hub):
    a = _tenant(hub, "ws-a")
    b = _tenant(hub, "ws-b")
    assert hub("ws-a").put(f"/scopes/{ROOT}/tags", json={"tags": ["mine"]}).status_code == 200
    hub.reachable.discard("ws-a")                # the tenant consented to ws-b's hub role only
    r = hub("ws-a").post(f"/connections/{a['connection_id']}/validate")
    assert (r.json()["status"], r.json()["health"]) == ("pending", "unauthorized")
    hub.opened.clear()
    r = hub("ws-b").post(f"/claims/{b['claim']['claim_id']}/validate")
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["status"], body["health"]) == ("active", "healthy")
    assert body["claim"]["status"] == "validated" and body["claim"]["holder"] is True
    assert hub.opened == ["ws-b"], "the session was opened with ws-b's claim, not the holder's"
    conns = hub("ws-b").get("/connections").json()
    assert [c["root_scope_uid"] for c in conns] == [ROOT] and conns[0]["status"] == "active"
    assert hub("ws-b").get(f"/scopes/{ROOT}/tags").json()["tags"] == []
    assert hub("ws-a").get("/connections").json() == []
    assert hub("ws-a").get(f"/scopes/{ROOT}").status_code == 404
    assert hub("ws-a").get(f"/connections/{a['connection_id']}").status_code == 404
    lost = _claims(hub, "ws-a")[ROOT]
    assert lost["status"] == "refused" and "proved control" in lost["reason"]
    assert hub.svc.scopes.workspace_of_scope(ROOT) == "ws-b"


def test_a_scope_claim_that_cannot_read_stays_pending_and_leaves_the_holder_alone(hub):
    a = _tenant(hub, "ws-a")
    b = _tenant(hub, "ws-b")
    hub.reachable.discard("ws-b")
    r = hub("ws-b").post(f"/claims/{b['claim']['claim_id']}/validate")
    assert r.status_code == 200
    assert (r.json()["status"], r.json()["health"]) == ("pending", "unauthorized")
    assert r.json()["claim"]["status"] == "pending" and r.json()["connection_id"] is None
    conn = hub.svc.scopes.get_connection("ws-a", a["connection_id"])
    assert (conn["status"], conn["health"]) == ("pending", "unknown")


def test_a_finished_scan_is_proof_too(hub):
    a = _tenant(hub, "ws-a")
    b = _tenant(hub, "ws-b")
    hub.svc.scopes.set_connection_health(a["connection_id"], health="healthy",
                                         status="active")
    hub.svc.claim_validated(ROOT)                # what run_scope_job does after a scan
    assert _claims(hub, "ws-a")[ROOT]["status"] == "validated"
    assert _claims(hub, "ws-b")[ROOT]["status"] == "refused"
    assert b["claim"]["status"] == "pending"


def test_releasing_a_validated_scope_keeps_it_readable_and_unclaimable_by_others(hub):
    a = _tenant(hub, "ws-a")
    hub("ws-a").post(f"/connections/{a['connection_id']}/validate")
    hub.svc.scopes.set_scan_schedule(ROOT, "hourly")
    cid = _claims(hub, "ws-a")[ROOT]["claim_id"]
    r = hub("ws-a").post(f"/claims/{cid}/release")
    assert r.status_code == 200 and r.json()["status"] == "released"
    conn = hub.svc.scopes.get_connection("ws-a", a["connection_id"])
    assert conn["status"] == "disabled"
    assert hub.svc.scopes.scan_schedule(ROOT) == "off"
    assert hub("ws-a").get(f"/scopes/{ROOT}").status_code == 200
    assert hub("ws-a").post(f"/scopes/{ROOT}/scans").status_code == 400
    r = _complete(hub, _consent(hub, ws="ws-b")["state"], ws="ws-b")
    assert r.status_code == 409 and "ws-a" not in r.text
    # the releasing workspace claims it again: the same connection, pending once more
    again = _tenant(hub, "ws-a")
    assert again["connection_id"] == a["connection_id"] and again["status"] == "pending"
    assert again["claim"]["status"] == "pending"
    assert hub("ws-a").post(f"/connections/{a['connection_id']}/validate").json()[
        "status"] == "active"


def test_releasing_a_pending_scope_lets_another_workspace_take_it(hub):
    a = _tenant(hub, "ws-a")
    hub("ws-a").post(f"/claims/{a['claim']['claim_id']}/release")
    r = hub("ws-a").post(f"/connections/{a['connection_id']}/validate")
    assert r.status_code == 400
    b = _tenant(hub, "ws-b")
    assert b["pending_claim"] is True
    r = hub("ws-b").post(f"/claims/{b['claim']['claim_id']}/validate")
    assert r.status_code == 200 and r.json()["status"] == "active"
    assert hub.svc.scopes.workspace_of_scope(ROOT) == "ws-b"


def test_a_connect_flow_never_overwrites_the_holders_secret(hub):
    """The connect flows name a secret after the scope. A second claimant's key goes
    under its own name, so the holder's connection can never scan with it."""
    email = "overwatch-scanner@acme-sec.iam.gserviceaccount.com"

    def body(marker):
        return {"root_scope_kind": "org", "root_scope_native_id": "424242424242",
                "service_account_email": email, "auth_method": "service_account_key",
                "key_json": json.dumps({"type": "service_account", "client_email": email,
                                        "private_key": marker})}
    a = hub("ws-a").post("/connections/gcp", json=body("KEY-OF-A"))
    assert a.status_code == 201, a.text
    b = hub("ws-b").post("/connections/gcp", json=body("KEY-OF-B"))
    assert b.status_code == 201 and b.json()["pending_claim"] is True
    held = hub.svc.scopes.connection_for_scan(a.json()["connection_id"])["credential_ref"]
    assert "KEY-OF-A" in hub.secrets[held]
    theirs = [ref for ref, v in hub.secrets.items() if "KEY-OF-B" in v]
    assert len(theirs) == 1 and theirs[0] != held
    assert "KEY-OF" not in a.text + b.text
    # the same workspace connecting the same scope twice is still a conflict
    assert hub("ws-a").post("/connections/gcp", json=body("AGAIN")).status_code == 409
    assert not [v for v in hub.secrets.values() if "AGAIN" in v], \
        "refused before the key was stored"


def test_a_claims_credential_reference_cannot_be_named_by_another_workspace(hub):
    from test_cnapp_scopes import _azure
    held = _azure()
    assert hub("ws-a").post("/connections", json=held).status_code == 201
    secret = {**_azure(), "auth_method": "client_secret",
              "credential_ref": "secretsmanager://tenant-b/azure-app"}
    r = hub("ws-b").post("/connections", json=secret)
    assert r.status_code == 201 and r.json()["pending_claim"] is True
    other = {**secret, "root_scope_native_id": "0b1f6471-1bf0-4dda-aec3-999988887777"}
    r = hub("ws-a").post("/connections", json=other)
    assert r.status_code == 400 and "cannot be used by this workspace" in r.json()["detail"]


# ── what a take-over clears ──────────────────────────────────────────────────
def test_the_tables_a_takeover_keeps_are_real_and_every_other_keyed_table_is_cleared(hub):
    be = hub.svc.registry._be
    keyed = cnapp_service_claims._keyed_tables(be)
    names = {t for t, _ in keyed}
    assert len(names) > 30 and {"findings", "scope_tags", "dast_reports", "scan_jobs"} <= names
    missing = set(cnapp_service_claims.PURGE_KEEP) - names
    assert not missing, f"PURGE_KEEP names tables that key nothing: {missing}"
    assert all(reason for reason in cnapp_service_claims.PURGE_KEEP.values())
    cleared = []
    real = be.execute

    def spy(sql, params=()):
        if sql.startswith("DELETE FROM ") and " WHERE " in sql:
            cleared.append(sql.split()[2])
        return real(sql, params)
    be.execute = spy
    try:
        hub.svc._purge_unproved([ACCT])
    finally:
        be.execute = real
    assert names - set(cnapp_service_claims.PURGE_KEEP) <= set(cleared)
    assert not set(cnapp_service_claims.PURGE_KEEP) & set(cleared)


def test_what_was_pushed_at_an_unproved_scope_is_not_inherited(hub):
    """An unproved holder can push data at the id (a DAST report, labels). The workspace
    that proves control must not find it waiting as its own."""
    _tenant(hub, "ws-a")
    b = _tenant(hub, "ws-b")
    svc = hub.svc
    svc.dast_store.put(ROOT, {"tool": "zap", "findings": [{"name": "planted"}],
                              "findings_total": 1, "findings_truncated": False,
                              "unrated": 0, "version": "1"}, imported_by="a", now=1)
    assert svc.dast_store.get(ROOT)
    hub.reachable.discard("ws-a")
    assert hub("ws-b").post(f"/claims/{b['claim']['claim_id']}/validate").status_code == 200
    assert not svc.dast_store.get(ROOT)


# ── the store ────────────────────────────────────────────────────────────────
def test_the_database_allows_one_validated_claim_per_id(hub):
    claims = hub.svc.claims
    claims.claim("x-1", "aws", "ws-a")
    claims.claim("x-1", "aws", "ws-b")
    assert claims.mark_validated("x-1", "aws", "ws-a")["status"] == "validated"
    with pytest.raises(cnapp_claims.ClaimConflict) as e:
        claims.mark_validated("x-1", "aws", "ws-b")
    assert "ws-a" not in str(e.value)
    with pytest.raises(cnapp_claims.ClaimConflict):
        claims.claim("x-1", "aws", "ws-b")
    be = hub.svc.registry._be
    with pytest.raises(Exception):                     # the index itself, not the pre-check
        be.execute("UPDATE onboarding_claims SET status = 'validated' WHERE subject = 'x-1'")
    assert claims.validated_owner("x-1") == "ws-a"
    assert claims.ever_validated("x-1", "ws-a") and not claims.ever_validated("x-1", "ws-b")
    assert set(cnapp_claims.ClaimStore.view(claims.live("x-1", "ws-a"))) >= {
        "claim_id", "status", "reason", "expires_at"}


# ── the migration (v59 -> v60) ───────────────────────────────────────────────
def _v59_database(path):
    """A database as schema v59 left it: no onboarding_claims, and accounts and
    connections in every state a live hub holds."""
    old = aws_state._DDL.replace(aws_state.ONBOARDING_CLAIMS_DDL, "")
    assert old != aws_state._DDL and "onboarding_claims" not in old
    raw = sqlite3.connect(path)
    raw.executescript(old)
    for ws in ("ws-default", "ws-a", "ws-b"):
        raw.execute("INSERT INTO workspaces(workspace_id,name,slug,status,created_at,"
                    "updated_at) VALUES(?,?,?,?,1,1)", (ws, ws, ws, "active"))
    accounts = (("100000000001", "ws-a", "active", None),     # validated and active
                ("100000000002", "ws-a", "pending", None),    # only ever named
                ("100000000003", "ws-b", "denied", 500),      # scanned once, denied since
                ("100000000004", "ws-b", "denied", None),     # refused, never reached
                ("100000000005", "ws-b", "pending", None))    # healthy validation on record
    for aid, ws, status, last in accounts:
        raw.execute("INSERT INTO accounts(account_id, alias, onboarding_method, "
                    "onboarding_status, role_arn, enabled_regions, health, last_scan_at, "
                    "first_seen_at, updated_at) VALUES(?, '', 'single', ?, 'r', '[]', "
                    "'unknown', ?, 1, 1)", (aid, status, last))
        raw.execute("INSERT INTO workspace_accounts(account_id, workspace_id, created_at) "
                    "VALUES(?,?,1)", (aid, ws))
    raw.execute("INSERT INTO connection_health(account, role_arn, region, org_mode, health, "
                "consecutive_failures, last_validated_epoch, last_validated_iso, "
                "next_due_epoch) VALUES('100000000005','r','us-east-1',0,'healthy',0,1,'x',2)")
    conns = (("conn-000000000001", "ws-a", "azure.sub.s-active", "active"),
             ("conn-000000000002", "ws-a", "azure.sub.s-pending", "pending"),
             ("conn-000000000003", "ws-b", "azure.sub.s-scanned", "disabled"))
    for cid, ws, root, status in conns:
        raw.execute("INSERT INTO cloud_connections(connection_id, workspace_id, provider, "
                    "environment, root_scope_uid, auth_method, status, created_at, "
                    "updated_at) VALUES(?,?,'azure','public',?,'federated_credential',?,1,1)",
                    (cid, ws, root, status))
        raw.execute("INSERT INTO scopes(scope_uid, provider, kind, native_id, connection_id, "
                    "first_seen_at, updated_at) VALUES(?,'azure','sub',?,?,1,1)",
                    (root, root.rsplit(".", 1)[1], cid))
        raw.execute("INSERT INTO scope_closure(ancestor_uid, descendant_uid, depth) "
                    "VALUES(?,?,0)", (root, root))
        raw.execute("INSERT INTO workspace_scopes(scope_uid, workspace_id, created_at) "
                    "VALUES(?,?,1)", (root, ws))
    raw.execute("INSERT INTO scope_jobs(job_id, scope_uid, status, queued_at) "
                "VALUES('j-1','azure.sub.s-scanned','done',1)")
    raw.execute("PRAGMA user_version=59")
    raw.commit()
    raw.close()


def _claim_rows(be):
    return {dict(r)["subject"]: dict(r) for r in be.query_all(
        "SELECT * FROM onboarding_claims ORDER BY subject")}


def test_a_v59_database_is_migrated_and_only_what_was_reached_is_validated(tmp_path):
    assert aws_state.SCHEMA_VERSION >= 60
    db = str(tmp_path / "v59.db")
    _v59_database(db)
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    assert be.raw.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION
    rows = _claim_rows(be)
    status = {s: (r["status"], r["workspace_id"]) for s, r in rows.items()}
    assert status == {
        "100000000001": ("validated", "ws-a"), "100000000002": ("pending", "ws-a"),
        "100000000003": ("validated", "ws-b"), "100000000004": ("pending", "ws-b"),
        "100000000005": ("validated", "ws-b"),
        "azure.sub.s-active": ("validated", "ws-a"),
        "azure.sub.s-pending": ("pending", "ws-a"),
        "azure.sub.s-scanned": ("validated", "ws-b")}
    for r in rows.values():
        if r["status"] == "pending":
            assert r["expires_at"] == r["created_at"] + WEEK and r["validated_at"] is None
        else:
            assert r["expires_at"] is None and r["validated_at"] == r["created_at"]
    assert rows["100000000001"]["provider"] == "aws"
    assert rows["azure.sub.s-active"]["provider"] == "azure"
    assert json.loads(rows["azure.sub.s-active"]["material_json"]) == {
        "connection_id": "conn-000000000001"}
    # nothing about the accounts themselves moved
    reg = AccountRegistry(be)
    assert reg.get_account("100000000001")["onboarding_status"] == "active"
    assert WorkspaceStore(be).workspace_of_account("100000000002") == "ws-a"
    be.close()
    # a second open writes nothing and changes nothing
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    assert not aws_state_dialect.sqlite_needs_onboarding_claims(be.raw)
    again = _claim_rows(be)
    assert {s: r["claim_id"] for s, r in again.items()} == \
        {s: r["claim_id"] for s, r in rows.items()}
    assert cnapp_backend.backfill_onboarding_claims(be) == 0
    be.close()


def test_existing_accounts_keep_working_after_the_migration(tmp_path):
    db = str(tmp_path / "v59.db")
    _v59_database(db)
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    reg, ws = AccountRegistry(be), WorkspaceStore(be)
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: f"ssm://{a}", secret_reader=lambda r: "x", workspaces=ws,
        scopes=cnapp_scopes.ScopeStore(be, resolvable_schemes=("secretsmanager://",)),
        assume_role_fn=lambda *a: {"k": "v"},
        client_factory=lambda c, s, r: type("C", (), {
            "get_caller_identity": lambda self: {"Account": "100000000002"},
            "describe_regions": lambda self: {"Regions": []}})(),
        clock=lambda: 10_000_000_000)
    # the active account scans; another workspace is still kept out of it
    assert len(svc.trigger_scan(["100000000001"], workspace_id="ws-a")) == 1
    with pytest.raises(ValueError, match="another workspace"):
        svc.init_onboarding("100000000001", workspace_id="ws-b")
    # the account that was only ever named no longer keeps another workspace out
    out = svc.init_onboarding("100000000002", workspace_id="ws-b")
    assert out["claim"]["status"] == "pending" and out["claim"]["holder"] is False
    # and its own workspace can still validate it, after renewing the expired claim
    with pytest.raises(ValueError, match="expired"):
        svc.validate_account("100000000002")
    svc.init_onboarding("100000000002", workspace_id="ws-a")
    assert svc.validate_account("100000000002")["health"] == "healthy"
    assert svc.claims.validated_owner("100000000002") == "ws-a"
    be.close()


def test_a_database_stamped_v60_without_the_table_still_gets_it(tmp_path):
    db = str(tmp_path / "stamped.db")
    _v59_database(db)
    raw = sqlite3.connect(db)
    raw.execute(f"PRAGMA user_version={aws_state.SCHEMA_VERSION}")
    raw.commit()
    raw.close()
    be = cnapp_backend.backend_for(db, check_same_thread=False)
    assert len(_claim_rows(be)) == 8
    be.close()


def test_postgres_gets_the_same_table_and_the_same_backfill():
    ddl = aws_state_dialect.ONBOARDING_CLAIMS_POSTGRES
    table = ddl[0]
    assert table.startswith("CREATE TABLE IF NOT EXISTS onboarding_claims(")
    for col in ("expires_at BIGINT", "created_at BIGINT NOT NULL", "validated_at BIGINT"):
        assert col in table
    assert "'pending','validated','refused','expired','released'" in table
    joined = "\n".join(ddl)
    assert "ix_claim_validated" in joined and "WHERE status = 'validated'" in joined
    assert "ix_claim_live" in joined and "WHERE status IN ('pending','validated')" in joined
    assert all(s.lstrip().startswith(("CREATE TABLE IF NOT EXISTS", "CREATE UNIQUE INDEX "
                                      "IF NOT EXISTS", "CREATE INDEX IF NOT EXISTS"))
               for s in ddl), "every statement can be repeated"
    pg = aws_state_dialect.POSTGRES_DDL
    at = pg.index(table)
    workspaces = next(i for i, s in enumerate(pg)
                      if s.startswith("CREATE TABLE IF NOT EXISTS workspaces("))
    assert workspaces < at, "the table references workspaces, so it is created after it"
    # the SQLite and Postgres columns are the same, in the same order
    def columns(text):
        body = text[text.index("(") + 1:]
        return [ln.split()[0] for ln in body.splitlines()
                if ln.strip() and ln.split()[0].islower()]
    assert columns(table) == columns(aws_state.ONBOARDING_CLAIMS_DDL.split(";")[0])
    # the backfill is the same statements on both engines, in the Postgres paramstyle
    dialect = aws_state_dialect.PostgresDialect()
    for sql in (cnapp_backend._UNCLAIMED_ACCOUNTS, cnapp_backend._UNCLAIMED_SCOPES):
        assert "?" not in dialect.convert(sql + " AND 1 = ?").replace("%s", "")
    insert = dialect.convert("INSERT INTO onboarding_claims(claim_id) VALUES(?) "
                             "ON CONFLICT DO NOTHING")
    assert "%s" in insert and "?" not in insert


@pytest.mark.skipif(not os.environ.get("CNAPP_TEST_POSTGRES_URL"),
                    reason="set CNAPP_TEST_POSTGRES_URL to check v60 on a real Postgres")
def test_v60_on_a_real_postgres():
    be = cnapp_backend.backend_for(os.environ["CNAPP_TEST_POSTGRES_URL"])
    try:
        ws = WorkspaceStore(be)
        for w in ("a6-ws-a", "a6-ws-b"):
            if ws.get_workspace(w) is None:
                ws.create_workspace(w, name=w, now_epoch=1)
        be.execute("DELETE FROM onboarding_claims WHERE subject LIKE '9906%'")
        be.execute("DELETE FROM workspace_accounts WHERE account_id LIKE '9906%'")
        be.execute("DELETE FROM accounts WHERE account_id LIKE '9906%'")
        reg = AccountRegistry(be)
        for aid, status in (("990600000001", "active"), ("990600000002", "pending")):
            reg.upsert_account(aid, now_epoch=1)
            reg.set_onboarding_status(aid, status, 1)
            reg.bind_account(aid, "a6-ws-a", now_epoch=1)
        be.migrate()
        be.migrate()                                  # repeatable
        assert cnapp_backend.backfill_onboarding_claims(be, now=100, ttl=50) == 2
        assert cnapp_backend.backfill_onboarding_claims(be, now=100, ttl=50) == 0
        rows = {dict(r)["subject"]: dict(r) for r in be.query_all(
            "SELECT * FROM onboarding_claims WHERE subject LIKE '9906%'")}
        assert rows["990600000001"]["status"] == "validated"
        assert (rows["990600000002"]["status"], rows["990600000002"]["expires_at"]) == \
            ("pending", 150)
        claims = cnapp_claims.ClaimStore(be, ttl=50, now=lambda: 120)
        claims.claim("990600000002", "aws", "a6-ws-b")
        assert claims.mark_validated("990600000002", "aws", "a6-ws-b")["status"] == "validated"
        assert claims.latest("990600000002", "a6-ws-a")["status"] == "refused"
        with pytest.raises(cnapp_claims.ClaimConflict):
            claims.mark_validated("990600000002", "aws", "a6-ws-a")
        assert len(cnapp_service_claims._keyed_tables(be)) > 30
    finally:
        be.close()
