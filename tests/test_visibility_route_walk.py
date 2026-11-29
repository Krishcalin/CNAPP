"""P0.4 — visibility groups inside a workspace: THE ROUTE WALK.

"Groups control visibility, roles control actions." A workspace member restricted to a
visibility group must see only the group's accounts and scopes, through every route the
API has, and a probe outside the group must answer exactly what a cross-tenant probe
answers: 404, never 403, never a hint of what is there.

THE WALK DISCOVERS ITS ROUTES from the app's own route table, as tests/test_api_v2.py and
tests/test_account_routes_scope_isolation.py do, so a route added later is exercised the day
it lands:

* every route under ``/accounts/{account_id}`` and ``/scopes/{scope_uid}``, every method,
  is probed by a restricted ADMIN (the strongest restricted role) with a hidden account and
  a hidden scope in the slot, and must 404 with the detail an unknown id gets;
* every other route is called by a restricted member, and no answer, whatever its status,
  may carry a hidden account id, a hidden scope uid, a hidden connection id or a hidden
  marker string;
* every GET without an account or scope in its path must be visibility-aware in its own
  source, or be named in ``NOT_ESTATE_DATA`` with the reason it carries no account data. A
  new list route that forgets the filter fails here even if the fixture holds nothing it
  would leak;
* every write without an account or scope in its path is refused to a restricted admin
  (it acts on the whole workspace), or is taught here with the proof that it keeps to the
  member's groups.

The fixture seeds the HIDDEN account and scope with data on every surface the hub reads
(scan payloads with findings, paths, graphs and patches; detections; deliveries, digests and
tickets; an application, a project, a control, a registry, an admission decision), so the
leak check has something to find. ``test_the_walk_is_not_vacuous`` proves the unrestricted
member does find it.
"""
import inspect
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient                               # noqa: E402

from engine.aws_graph import SecurityGraph                               # noqa: E402
from hub import cnapp_api, cnapp_application, cnapp_scopes               # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub import cnapp_visibility as V                                    # noqa: E402
from hub.cnapp_api import Principal                                      # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService       # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state                                              # noqa: E402

WS = "ws-a"
A_VIS, A_HID, A_OTHER = "111111111111", "333333333333", "222222222222"
SUB_VIS = "0b1f6471-1bf0-4dda-aec3-aaaa00000001"
SUB_HID = "0b1f6471-1bf0-4dda-aec3-bbbb00000002"
S_VIS, S_HID = f"azure.sub.{SUB_VIS}", f"azure.sub.{SUB_HID}"
VIS_MARK, HID_MARK = "vismark", "hidmark"
CONNECTOR = "conn-walk"


def _payload(owner: str, mark: str) -> dict:
    role = (f"arn:aws:iam::{owner}:role/{mark}-role" if owner.isdigit()
            else f"//{owner}/identities/{mark}-identity")
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node(role, "IAMRole", name=f"{mark}-role")
    finding = {"check_id": "IAM-01", "severity": "HIGH", "title": f"{mark} finding",
               "section": "IAM", "affected": [role], "count": 1, "distinct": 1,
               "compliance": {"NIST": "AC-2"}}
    return {
        "account": owner, "region": "us-east-1", "posture_score": 70, "posture_grade": "C",
        "summary": {"PASS": 1, "FAIL": 1, "WARN": 0, "INFO": 0},
        "finding_catalog": [finding],
        "attack_paths": [{"id": f"{mark}-path", "nodes": ["internet", role],
                          "severity": "CRITICAL", "score": 90, "terminal": role,
                          "terminal_kind": "admin", "driving_findings": ["IAM-01"]}],
        "choke_points": [{"node": role, "paths_severed": 1, "label": f"{mark}-choke"}],
        "graph_full": g.to_dict(), "graph": {"nodes": 2, "edges": 0},
        "results": [{"status": "FAIL", "check_id": "IAM-01", "section": "IAM",
                     "resource": role, "message": f"{mark} | role", "severity": "HIGH",
                     "compliance": {"NIST": "AC-2"}, "remediation_cmd": "aws iam get-role"}],
        "patch_compliance": {"as_of_epoch": 10,
                             "instances": [{"instance_id": f"i-{mark}", "missing": []}]},
        "compliance_scorecard": {}, "coverage": {"complete": True},
    }


def _azure(native: str, name: str) -> dict:
    return {"provider": "azure", "environment": "public", "root_scope_kind": "sub",
            "root_scope_native_id": native, "auth_method": "federated_credential",
            "trust_binding": {"tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47"},
            "display_name": name}


class Hub:
    """ws-a holds a visible and a hidden AWS account and a visible and a hidden Azure
    subscription, each with data on every surface; ws-b holds another tenant's account."""

    def __init__(self):
        reg = AccountRegistry.open(":memory:")
        be = reg._be
        self.be = be
        ws = WorkspaceStore(be)
        for w in (WS, "ws-b"):
            ws.create_workspace(w, name=w, now_epoch=1)
        results = InMemoryResultStore()
        for acct, w, mark in ((A_VIS, WS, VIS_MARK), (A_HID, WS, HID_MARK),
                              (A_OTHER, "ws-b", "othermark")):
            reg.upsert_account(acct, now_epoch=1, alias=f"{mark}-alias")
            reg.set_onboarding_status(acct, "active", 1)
            reg.bind_account(acct, w, now_epoch=1)
            results.put(acct, _payload(acct, mark))
        state = aws_state.StateStore(be)
        self.svc = svc = PlatformService(
            registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
            connectors=cc.ConnectorStore(be), state=state, workspaces=ws,
            applications=cnapp_application.ApplicationStore(be, now=lambda: 1),
            scopes=cnapp_scopes.ScopeStore(be, resolvable_schemes=("secretsmanager://",),
                                           now=lambda: 1),
            projects=[{"id": "proj-a", "name": "Proj", "tier": "HBI", "workspace_id": WS,
                       "match": {"accounts": [A_VIS, A_HID]}}],
            controls=[{"id": "roles", "name": "Roles", "query": {"kind": "IAMRole"}}],
            registry_connectors=[{"connector_id": "reg-a", "type": "harbor",
                                  "host": f"harbor.{HID_MARK}.example", "enabled": True,
                                  "images": ["a/app:1"], "workspace_id": WS}],
            clock=lambda: 5000)
        self.conn_vis = svc.scopes.create_connection(WS, _azure(SUB_VIS, "vis-sub"))
        self.conn_hid = svc.scopes.create_connection(WS, _azure(SUB_HID, f"{HID_MARK}-sub"))
        for uid, mark in ((S_VIS, VIS_MARK), (S_HID, HID_MARK)):
            results.put(uid, _payload(uid, mark))
        for owner, mark in ((A_VIS, VIS_MARK), (A_HID, HID_MARK), (S_VIS, VIS_MARK),
                            (S_HID, HID_MARK)):
            state.upsert_cdr_detection(owner, {
                "id": f"det-{mark}-{owner}", "source": "guardduty",
                "title": f"{mark} detection", "node_id": f"{mark}-node", "incident": True,
                "priority_score": 90, "severity": 8.0}, 100)
        for acct, jid in ((A_VIS, "job-vis"), (A_HID, "job-hid")):
            reg.enqueue_scan_job(acct, jid, now_epoch=1)
        # a delivery connector, its rule naming the hidden account, and its ledgers
        store = svc.connectors
        store.upsert_connector(CONNECTOR, now_epoch=1, type="webhook", name="hook",
                               config={"url": "https://hooks.example.test/x"},
                               secret_ref="secretsmanager://hook", enabled=True)
        ws.bind_connector(CONNECTOR, WS, 1)
        store.upsert_rule(CONNECTOR, now_epoch=1,
                          spec={"name": "named", "account_globs": [A_VIS, A_HID]})
        for acct, mark in ((A_VIS, VIS_MARK), (A_HID, HID_MARK)):
            be.execute("INSERT INTO notification_log(connector_id, dedup_key, account, "
                       "check_id, status, created_at, external_ref) VALUES(?,?,?,?,?,?,?)",
                       (CONNECTOR, f"k-{acct}", acct, "IAM-01", "sent", 100,
                        f"TICKET-{mark}"))
            be.execute("INSERT INTO digest_log(connector_id, digest_key, account, scan_id, "
                       "window_id, created_at) VALUES(?,?,?,?,?,?)",
                       (CONNECTOR, f"d-{acct}", acct, f"scan-{mark}", "w", 100))
            store.record_ticket_status(
                {"connector_id": CONNECTOR, "dedup_key": f"k-{acct}",
                 "external_ref": f"TICKET-{mark}", "account": acct, "check_id": "IAM-01"},
                cc.TicketStatus("open", raw=f"{mark}-status"), 100)
        svc.applications.create(WS, {
            "name": "Payments", "owner": "owner@corp.example", "criticality": "high",
            "accounts": [A_VIS, A_HID],
            "resource_arns": [f"arn:aws:iam::{A_HID}:role/{HID_MARK}-role"]})
        state.record_admission_decision({
            "workspace_id": WS, "cluster": f"{HID_MARK}-cluster", "namespace": "default",
            "kind": "Pod", "name": f"{HID_MARK}-pod", "decision": "deny",
            "policy_mode": "enforce", "reasons": ["privileged"]}, 100)
        # the group, and who is restricted to it
        vis = ws.visibility
        self.group = vis.create_group(WS, {"name": "team-vis", "members": [A_VIS, S_VIS]})
        for who in ("alice", "carol", "dave"):
            vis.set_restriction(WS, who, [self.group["group_id"]], set_by="root")
        self.hidden = [A_HID, S_HID, SUB_HID, self.conn_hid["connection_id"], HID_MARK,
                       "job-hid"]

    def client(self, subject: str, role: str) -> TestClient:
        p = Principal(subject=subject, memberships={WS: role})
        c = TestClient(cnapp_api.create_app(self.svc, current_principal=lambda: p),
                       raise_server_exceptions=False)
        c.headers.update({"X-Workspace-Id": WS})
        return c


@pytest.fixture(scope="module")
def hub():
    return Hub()


# ── the routes ───────────────────────────────────────────────────────────────
OBJECT_PARAMS = ("{account_id}", "{scope_uid}")


def _routes(app):
    out = []
    for r in app.routes:
        path = getattr(r, "path", "")
        for m in sorted(getattr(r, "methods", None) or ()):
            if m not in ("HEAD", "OPTIONS"):
                out.append((m, path, r))
    return out


def _leaks(hub, text: str) -> list:
    return [h for h in hub.hidden if h in text]


#: GETs with no account or scope in the path that carry NO per-account data, and why. A
#: route lands here only with a reason; anything else must read the caller's visibility.
NOT_ESTATE_DATA = {
    "/me/overview-layout": "the caller's own panel order: panel ids, no estate data",
    "/roles": "the role catalogue",
    "/compliance/frameworks": "the framework catalogue",
    "/compliance/crosswalk": "the crosswalk edges",
    "/org/vulndb/status": "the signature database's age, hub-wide",
    "/org/threatintel/status": "the threat-intelligence sources and their freshness, hub-wide",
    "/connectors/baseline-rules": "the AR-002 rule templates for a connector type",
    "/compliance/custom-frameworks": "framework definitions (check ids, not accounts)",
    "/compliance/custom-frameworks/{framework_id}": "one framework definition",
    "/correlation-rules": "rule definitions (detection facets, not accounts)",
    "/correlation-rules/{rule_id}": "one rule definition",
    "/workspaces/{ws_id}": "the workspace's own record",
    "/visibility/selectors": "the selector vocabulary",
    "/workflow/statuses": "the workspace's custom status names (name and description only)",
    "/workflow/statuses/{status_id}": "one custom status (name and description only)",
    "/trusted-ranges": "the workspace's own trusted address ranges (no account data)",
}

#: Tokens in an endpoint's own source that show it reads the caller's visibility. The
#: gate a route depends on does not count (``require`` resolves visibility for EVERY
#: route; what matters is whether this one uses it), except the two that close a route
#: to a restricted caller altogether.
_AWARE = ("scope.visibility", "visible(", "visible_rows(", "declared(", "_as_seen(")
_CLOSED_GATES = ("ws_admin_gate", "require_superadmin")


def _source(endpoint) -> str:
    try:
        return inspect.getsource(endpoint)
    except (OSError, TypeError):
        return ""


def _fill(path: str, values: dict) -> str:
    def sub(m):
        return values.get(m.group(1), "x")
    return re.sub(r"\{(\w+)(?::\w+)?\}", sub, path)


# ── 1. every account / scope route: a hidden object is a 404 ─────────────────
def test_every_account_and_scope_route_404s_a_hidden_object(hub):
    carol = hub.client("carol", "admin")              # restricted, the strongest role
    stranger = hub.client("someone", "admin")         # what an unknown id answers
    walked, wrong = 0, []
    for method, path, _r in _routes(carol.app):
        if not any(p in path for p in OBJECT_PARAMS):
            continue
        slot = "{account_id}" if "{account_id}" in path else "{scope_uid}"
        for hidden in (A_HID, S_HID):
            url = _fill(path.replace(slot, hidden, 1), {})
            r = carol.request(method, url, json={})
            walked += 1
            if r.status_code != 404:
                wrong.append((method, path, hidden, r.status_code))
                continue
            unknown = stranger.request(
                method, _fill(path.replace(slot, "999999999999" if hidden.isdigit()
                                           else "azure.sub.0b1f6471-1bf0-4dda-aec3-cccc00000009",
                                           1), {}), json={})
            if unknown.status_code == 404 and r.json() != unknown.json():
                wrong.append((method, path, hidden, "detail differs from an unknown id"))
            if _leaks(hub, r.text):
                wrong.append((method, path, hidden, "the 404 names it"))
    assert walked > 120, f"the walk found suspiciously few object routes ({walked})"
    assert wrong == [], f"routes that answered a hidden object: {wrong}"


def test_the_visible_object_is_still_served(hub):
    """Not vacuous: the same restricted admin reads its own group's account and scope."""
    carol = hub.client("carol", "admin")
    for url in (f"/accounts/{A_VIS}", f"/accounts/{A_VIS}/summary",
                f"/accounts/{A_VIS}/findings", f"/accounts/{A_VIS}/incidents",
                f"/scopes/{S_VIS}", f"/scopes/{S_VIS}/summary", f"/accounts/{A_VIS}/tickets"):
        r = carol.get(url)
        assert r.status_code == 200, (url, r.status_code, r.text)
        assert r.headers.get(V.HEADER) == V.RESTRICTED


# ── 2. every other route: nothing hidden in any answer ───────────────────────
def _values(hub):
    return {"connector_id": CONNECTOR, "job_id": "job-hid", "project_id": "proj-a",
            "app_id": hub.svc.applications.list(WS)[0]["id"],
            "connection_id": hub.conn_hid["connection_id"], "ws_id": WS,
            "workspace_id": WS, "group_id": hub.group["group_id"], "member": "bob",
            "cluster": f"{HID_MARK}-cluster", "rule_id": "1", "principal": "bob",
            # the workspace's onboarding claim on the HIDDEN account (review A-6)
            "claim_id": hub.svc.claims.claim(A_HID, "aws", WS)["claim_id"]}


def test_no_answer_to_a_restricted_member_names_anything_hidden(hub):
    walked, leaks = 0, []
    values = _values(hub)
    for role, subject in (("auditor", "alice"), ("analyst", "dave"), ("admin", "carol")):
        c = hub.client(subject, role)
        for method, path, _r in _routes(c.app):
            if any(p in path for p in OBJECT_PARAMS):
                continue                       # walked above, with the 404 rule
            r = c.request(method, _fill(path, values), json={})
            walked += 1
            found = _leaks(hub, r.text)
            if found:
                leaks.append((role, method, path, r.status_code, found))
            if r.status_code < 300 and r.headers.get(V.HEADER) != V.RESTRICTED \
                    and not path.startswith(("/admin/", "/workspaces")):
                leaks.append((role, method, path, "no visibility header on a 2xx"))
    assert walked > 150
    assert leaks == [], f"answers to a restricted member that name hidden things: {leaks}"


def test_the_walk_is_not_vacuous(hub):
    """The unrestricted member of the same workspace DOES see the hidden data on the
    surfaces that matter, so the leak check above has something to find."""
    bob = hub.client("bob", "auditor")
    must_show = ("/accounts", "/scopes", "/connections", "/org/findings", "/org/overview",
                 "/org/incidents", "/org/patch", "/notifications", "/digests",
                 f"/connectors/{CONNECTOR}/deliveries", f"/connectors/{CONNECTOR}/tickets",
                 f"/connectors/{CONNECTOR}/rules", "/applications", "/projects",
                 "/controls", "/registries", "/admission/decisions", "/org/attack-paths",
                 "/org/clouds", f"/scans/job-hid")
    blind = [u for u in must_show if not _leaks(hub, bob.get(u).text)]
    assert blind == [], f"the unrestricted member does not see the hidden data on {blind}"
    assert bob.get("/accounts").headers.get(V.HEADER) is None


# ── 3. a new list route must read the caller's visibility ────────────────────
def test_every_get_without_an_object_is_visibility_aware_or_declared(hub):
    app = hub.client("bob", "auditor").app
    unaware = []
    for method, path, route in _routes(app):
        if method != "GET" or any(p in path for p in OBJECT_PARAMS):
            continue
        if path in NOT_ESTATE_DATA:
            continue
        src = _source(route.endpoint)
        gates = " ".join(getattr(d.call, "__qualname__", "")
                         for d in route.dependant.dependencies)
        if not (any(t in src for t in _AWARE) or any(g in gates for g in _CLOSED_GATES)):
            unaware.append(path)
    assert unaware == [], (
        f"GET routes that neither read the caller's visibility nor are declared to carry "
        f"no account data: {unaware}. Filter them by scope.visibility, or add them to "
        "NOT_ESTATE_DATA with the reason.")


def test_not_estate_data_names_only_routes_that_exist(hub):
    app = hub.client("bob", "auditor").app
    paths = {p for _m, p, _r in _routes(app)}
    assert set(NOT_ESTATE_DATA) <= paths, set(NOT_ESTATE_DATA) - paths


# ── 4. writes on the whole workspace are an unrestricted admin's ─────────────
def _proof_scans_keep_to_the_group(hub):
    dave = hub.client("dave", "analyst")
    jobs = dave.post("/scans", json={"all": True}).json()["job_ids"]
    assert {hub.svc.registry.get_scan_job(j)["account_id"] for j in jobs} == {A_VIS}
    assert dave.post("/scans", json={"account_ids": [A_HID]}).json()["job_ids"] == []


def _proof_layout_is_the_callers_own(hub):
    """A restricted admin's Overview layout is theirs alone: saving and resetting it
    changes no one else's, and it holds panel ids only."""
    carol, dave = hub.client("carol", "admin"), hub.client("dave", "analyst")
    r = carol.put("/me/overview-layout", json={"panels": [{"id": "dast", "hidden": True}]})
    assert r.status_code == 200 and r.json()["panels"] == [{"id": "dast", "hidden": True}]
    assert dave.get("/me/overview-layout").json()["saved"] is False
    assert carol.delete("/me/overview-layout").json()["saved"] is False


def _proof_read_only(hub):
    """POST routes that read: their answer is walked for leaks above."""


def _proof_scm_webhook_takes_nothing_from_a_session(hub):
    """The SCM webhook has no session: a delivery authenticates itself with its
    connection's own secret. A restricted admin's session buys nothing there; an
    unverified delivery is refused and writes no ledger row."""
    carol = hub.client("carol", "admin")
    for provider in ("github", "gitlab", "bitbucket"):
        r = carol.post(f"/scm/{provider}/webhook?connection=scmc-none", json={})
        assert r.status_code == 401, (provider, r.status_code, r.text[:120])
    assert hub.svc.scm.list_deliveries(WS) == []


def _proof_claims_keep_to_the_group(hub):
    """The two claim actions name a claim, and a claim names an account or a scope. A
    restricted admin acting on the claim of an account outside their groups gets the 404
    of a claim that does not exist, and the claim is unchanged."""
    carol = hub.client("carol", "admin")
    claim_id = _values(hub)["claim_id"]
    before = hub.svc.claims.get(claim_id)
    for action in ("validate", "release"):
        r = carol.post(f"/claims/{claim_id}/{action}")
        assert r.status_code == 404 and not _leaks(hub, r.text), (action, r.status_code)
    assert hub.svc.claims.get(claim_id) == before


#: Non-GET routes without an account or scope in the path that a restricted caller MAY
#: reach, and the proof that they keep to the caller's groups.
TAUGHT_WRITES = {
    ("PUT", "/me/overview-layout"): _proof_layout_is_the_callers_own,
    ("DELETE", "/me/overview-layout"): _proof_layout_is_the_callers_own,
    ("POST", "/scans"): _proof_scans_keep_to_the_group,
    ("POST", "/org/copilot"): _proof_read_only,
    ("POST", "/controls/preview"): _proof_read_only,
    # pure: says which of the patterns in the request keep one name; reads no table
    ("POST", "/registries/patterns/test"): _proof_read_only,
    # the webhook forwards one object it already holds; the ledger it writes is withheld
    # from restricted members (GET /admission/decisions)
    ("POST", "/clusters/{cluster}/admission/review"): _proof_read_only,
    # unauthenticated by design (the providers hold no session); verified per delivery
    ("POST", "/scm/{provider}/webhook"): _proof_scm_webhook_takes_nothing_from_a_session,
    # object routes keyed by a claim id: a claim outside the caller's groups is a 404
    ("POST", "/claims/{claim_id}/validate"): _proof_claims_keep_to_the_group,
    ("POST", "/claims/{claim_id}/release"): _proof_claims_keep_to_the_group,
}


def test_every_workspace_wide_write_is_refused_to_a_restricted_admin(hub):
    carol = hub.client("carol", "admin")
    values = _values(hub)
    wrong, proved = [], set()
    for method, path, _r in _routes(carol.app):
        if method == "GET" or any(p in path for p in OBJECT_PARAMS):
            continue
        if (method, path) in TAUGHT_WRITES:
            proof = TAUGHT_WRITES[(method, path)]
            if proof not in proved:
                proof(hub)
                proved.add(proof)
            continue
        r = carol.request(method, _fill(path, values), json={})
        superadmin_only = r.status_code == 403 and "superadmin" in r.text
        if not superadmin_only and not (
                r.status_code == 403 and r.json().get("detail") == cnapp_api.UNRESTRICTED_ADMIN_REQUIRED):
            wrong.append((method, path, r.status_code, r.text[:120]))
    assert wrong == [], (
        f"workspace-wide writes a restricted admin reached: {wrong}. Refuse them "
        "(require('admin') does, unless object_scoped) or teach TAUGHT_WRITES the proof.")
    assert _proof_scans_keep_to_the_group in proved


def test_an_unrestricted_admin_is_not_refused(hub):
    root = hub.client("root-admin", "admin")
    r = root.post("/scans/schedule-tick")
    assert r.status_code == 200 and r.headers.get(V.HEADER) is None
    assert root.get(f"/workspaces/{WS}/visibility-groups").status_code == 200
