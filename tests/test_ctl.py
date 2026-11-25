"""overwatchctl, the platform CLI over the hub API (AccuKnox parity P10.2).

Three harnesses, each catching what the others cannot:

* **The real hub, in process.** Every verb runs against ``cnapp_api.create_hosted_app`` over
  a seeded ``PlatformService``, through an adapter that hands the CLI's request to Starlette's
  TestClient. A verb that names a route the hub does not serve, a method it does not accept, a
  body its model rejects, or an RBAC tier it does not grant fails here, so verb and route
  cannot drift. ``CNAPP_AUTH_MODE=idp`` is played by a bearer-token ``current_principal``
  (what an operator's identity proxy injects); local mode by the real session provider
  (``hub/cnapp_authn_api``).
* **The route table.** ``ROUTES`` is checked against the app's own route table, every leaf
  of the parser against ``VERB_ROUTES``, and each undeclared cap against the hub default it
  copies.
* **A loopback TLS hub with its own CA** (``cryptography``) for the one function that
  touches the network: TLS verified, a redirect never followed, a size cap and a timeout
  that refuse rather than cut, and the token in the Authorization header and nowhere else.
"""
from __future__ import annotations

import ast
import datetime
import http.server
import inspect
import io
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.parse

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import cnapp_ctl as C                                       # noqa: E402

ROOT = os.path.dirname(HERE)
WS = "ws-a"
A1, A2, A3 = "111111111111", "222222222222", "333333333333"
A_UNSCANNED = "444444444444"
GCP_ORG = "987654321098"
GCP_ROOT = f"gcp.org.{GCP_ORG}"
GCP_CHILD = "gcp.project.proj-a"
GCP_DISCOVERED = "gcp.project.proj-b"
INST = f"arn:aws:ec2:us-east-1:{A1}:instance/i-1"
HUB = "https://hub.test"

TOK_ADMIN = "ow-admin-TOKEN-0a1b2c3d4e5f"
TOK_ANALYST = "ow-analyst-TOKEN-1b2c3d4e5f6a"
TOK_AUDITOR = "ow-auditor-TOKEN-2c3d4e5f6a7b"
TOK_INGEST = "ow-ingest-TOKEN-3d4e5f6a7b8c"
TOK_RESTRICTED = "ow-carol-TOKEN-4e5f6a7b8c9d"
TOK_OTHER_WS = "ow-other-TOKEN-5f6a7b8c9d0e"
ALL_TOKENS = (TOK_ADMIN, TOK_ANALYST, TOK_AUDITOR, TOK_INGEST, TOK_RESTRICTED, TOK_OTHER_WS)
PASSWORD = "Correct-Horse-Battery-9"

fastapi = pytest.importorskip("fastapi")
from fastapi import Header                                               # noqa: E402
from fastapi.testclient import TestClient                               # noqa: E402

from engine.aws_graph import SecurityGraph                               # noqa: E402
from hub import cnapp_api, cnapp_authn, cnapp_authn_api, cnapp_scopes    # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub import cnapp_visibility                                         # noqa: E402
from hub.cnapp_api import Principal                                      # noqa: E402
from hub.cnapp_correlationrule import CorrelationRuleStore              # noqa: E402
from hub.cnapp_customcontrol import CustomControlStore                  # noqa: E402
from hub.cnapp_customframework import CustomFrameworkStore              # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService       # noqa: E402
from hub.cnapp_workflow_store import WorkflowStore                       # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state                                              # noqa: E402


# ═══════════════════════════════════════════════════════════════════════════════
#  The seeded hub
# ═══════════════════════════════════════════════════════════════════════════════
def _result(status, check, sev, resource, message="", section="IAM"):
    return {"status": status, "check_id": check, "section": section, "resource": resource,
            "message": message or f"{check} on {resource}", "severity": sev,
            "compliance": {"NIST": "AC-2"}, "remediation_cmd": "aws iam get-role"}


def _payload(owner, results, catalog):
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node(INST, "EC2Instance", instance_id="i-1")
    return {"account": owner, "region": "us-east-1", "posture_score": 70,
            "posture_grade": "C", "summary": {"PASS": 1, "FAIL": 2, "WARN": 1, "INFO": 0},
            "finding_catalog": catalog, "attack_paths": [], "choke_points": [],
            "graph_full": g.to_dict(), "graph": {"nodes": 2, "edges": 0},
            "results": results, "coverage": {"complete": True}}


A1_RESULTS = [
    _result("FAIL", "IAM-01", "HIGH", "role-a"),
    _result("FAIL", "S3-01", "CRITICAL", "bucket-a", section="S3"),
    _result("WARN", "EC2-02", "MEDIUM", "i-1", section="EC2"),
    _result("FAIL", "IAM-07", "LOW", "=HYPERLINK(\"http://x\")",
            message="\x1b[31mred\x1b[0m\rspoofed ‮evil"),
    _result("PASS", "IAM-02", "HIGH", "role-b"),
    _result("INFO", "IAM-00", "", "account"),
]
A1_CATALOG = [
    {"check_id": "IAM-01", "section": "IAM", "severity": "HIGH", "status": "FAIL",
     "affected": [f"role-{i}" for i in range(25)], "count": 30, "distinct": 30,
     "risk": "a role anyone can assume", "compliance": {"NIST": "AC-2"}},
    {"check_id": "S3-01", "section": "S3", "severity": "CRITICAL", "status": "FAIL",
     "affected": ["bucket-a"], "count": 1, "distinct": 1},
]
A2_RESULTS = [_result("FAIL", "IAM-01", "HIGH", "hidden-role")]


def _bearer_hook(table):
    """The operator's identity proxy, as injected in CNAPP_AUTH_MODE=idp: a bearer token
    maps to a principal; anything else is the empty, deny-all principal."""
    def current_principal(authorization: str = Header(default="")):
        if authorization.startswith("Bearer "):
            return table.get(authorization[len("Bearer "):], Principal())
        return Principal()
    return current_principal


class World:
    def __init__(self, *, unscanned_active=False):
        reg = AccountRegistry.open(":memory:")
        self.reg, be = reg, reg._be
        self.be = be
        ws = WorkspaceStore(be)
        for w in (WS, "ws-b"):
            ws.create_workspace(w, name=w, now_epoch=1)
        results = InMemoryResultStore()
        for acct, status in ((A1, "active"), (A2, "active"), (A3, "pending")):
            reg.upsert_account(acct, now_epoch=1, alias=f"alias-{acct[:3]}",
                               role_arn="r", external_id_ref="ssm://x")
            reg.set_onboarding_status(acct, status, 1)
            reg.bind_account(acct, WS, now_epoch=1)
        if unscanned_active:
            reg.upsert_account(A_UNSCANNED, now_epoch=1, role_arn="r", external_id_ref="ssm://x")
            reg.set_onboarding_status(A_UNSCANNED, "active", 1)
            reg.bind_account(A_UNSCANNED, WS, now_epoch=1)
        results.put(A1, _payload(A1, A1_RESULTS, A1_CATALOG))
        results.put(A2, _payload(A2, A2_RESULTS, []))
        self.state = aws_state.StateStore(be)
        self.svc = svc = PlatformService(
            registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
            connectors=cc.ConnectorStore(be), state=self.state, workspaces=ws,
            scopes=cnapp_scopes.ScopeStore(be, resolvable_schemes=("secretsmanager://",),
                                           now=lambda: 1),
            custom_controls=CustomControlStore(be, now=lambda: 1),
            custom_frameworks=CustomFrameworkStore(be, now=lambda: 1),
            correlation_rules=CorrelationRuleStore(be, now=lambda: 1),
            policies=[{"id": "s3-any", "name": "S3 anything",
                       "match": {"finding": {"check_id_glob": "S3-*"}}},
                      {"id": "never", "name": "Impossible",
                       "match": {"finding": {"check_id_glob": "ZZZ-*"}}}],
            vuln_bundle={"records": [], "epss": {}, "kev": set(), "exploits": set()},
            clock=lambda: 5000)
        svc.workflow = WorkflowStore(be, now=lambda: 5000)
        conn = svc.scopes.create_connection(WS, {
            "provider": "gcp", "environment": "public", "root_scope_kind": "org",
            "root_scope_native_id": GCP_ORG, "auth_method": "service_account_key",
            "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
            "trust_binding": {"service_account_email": "scanner@acme.iam.gserviceaccount.com"}})
        svc.scopes.set_connection_health(conn["connection_id"], health="healthy",
                                         status="active", now=1)
        svc.scopes.add_child_scope(GCP_ROOT, "project", "proj-a", lifecycle="in_scope")
        svc.scopes.add_child_scope(GCP_ROOT, "project", "proj-b", lifecycle="discovered")
        results.put(GCP_ROOT, _payload(GCP_ROOT, [_result("FAIL", "GCP-IAM-01", "HIGH",
                                                          "//iam/sa-1")], []))
        vis = ws.visibility
        group = vis.create_group(WS, {"name": "team", "members": [A1, GCP_ROOT]})
        vis.set_restriction(WS, "carol", [group["group_id"]], set_by="root")
        self.tokens = {
            TOK_ADMIN: Principal("admin@a", {WS: "admin"}),
            TOK_ANALYST: Principal("analyst@a", {WS: "analyst"}),
            TOK_AUDITOR: Principal("auditor@a", {WS: "auditor"}),
            TOK_INGEST: Principal("ci@a", {WS: "ingest"}),
            TOK_RESTRICTED: Principal("carol", {WS: "auditor"}),
            TOK_OTHER_WS: Principal("bob@b", {"ws-b": "admin"}),
        }
        self.app = cnapp_api.create_hosted_app(svc, current_principal=_bearer_hook(self.tokens))
        self.adapter = Adapter(self.app)


class Adapter:
    """The CLI's transport seam, served by the real app in process. Records every request
    (method, path, headers) and can inject a status for one path."""

    def __init__(self, app, host="hub.test"):
        self.client = TestClient(app, base_url=f"https://{host}", raise_server_exceptions=False)
        self.host = host
        self.calls = []
        self.inject = {}

    def __call__(self, method, url, headers, body, *, cafile, client_cert, timeout, max_time,
                 max_bytes):
        parts = urllib.parse.urlsplit(url)
        assert parts.scheme == "https" and parts.netloc == self.host, url
        self.calls.append((method, parts.path, dict(headers), body))
        if parts.path in self.inject:
            status, hdrs, data = self.inject[parts.path]
            return C.Response(status, hdrs, data)
        self.client.cookies.clear()                    # the CLI sends its own, or none
        r = self.client.request(method, parts.path + ("?" + parts.query if parts.query else ""),
                                headers=headers, content=body, follow_redirects=False)
        hdrs = {}
        for k, v in r.headers.multi_items():
            hdrs.setdefault(k.lower(), []).append(v)
        if len(r.content) > max_bytes:
            raise C.TransportError("too large")
        return C.Response(r.status_code, hdrs, r.content)


@pytest.fixture
def world():
    return World()


def _env(tmp_path, token=TOK_ADMIN, **extra):
    env = {"OW_HUB_URL": HUB, "OW_WORKSPACE": WS, "XDG_CONFIG_HOME": str(tmp_path / "cfg"),
           "HOME": str(tmp_path / "home")}
    if token:
        env["OW_TOKEN"] = token
    env.update(extra)
    return env


def run(world_or_transport, argv, tmp_path, *, token=TOK_ADMIN, env=None, stdin="",
        getpass=None, sleep=None, clock=None):
    transport = world_or_transport.adapter if isinstance(world_or_transport, World) \
        else world_or_transport
    out, err = io.StringIO(), io.StringIO()
    e = _env(tmp_path, token=token)
    e.update(env or {})
    code = C.main(argv, environ=e, transport=transport, stdin=io.StringIO(stdin), stdout=out,
                  stderr=err, sleep=sleep or (lambda s: None),
                  clock=clock or (lambda: 1_700_000_000.0),
                  getpass=getpass or (lambda p: pytest.fail("unexpected prompt: " + p)))
    return code, out.getvalue(), err.getvalue()


def _templates():
    return [(r.method, re.compile("^" + C.API_PREFIX +
                                  re.sub(r"\{[a-z_]+\}", "[^/]+", r.path) + "$"))
            for r in C.ROUTES.values()]


def _assert_declared(adapter):
    """Every request the CLI made is a route ROUTES declares, with that method."""
    tpl = _templates()
    for method, path, _h, _b in adapter.calls:
        assert any(m == method and rx.match(path) for m, rx in tpl), (method, path)


# ═══════════════════════════════════════════════════════════════════════════════
#  The route table, the verb table and the hub constants the CLI copies
# ═══════════════════════════════════════════════════════════════════════════════
def _app_routes(world):
    api = cnapp_api.create_app(world.svc)
    cnapp_authn_api.add_auth_routes(api, cnapp_authn.UserStore(world.be), world.svc.workspaces)
    return {(m, r.path) for r in api.routes for m in (getattr(r, "methods", None) or ())}


def test_every_route_the_cli_calls_exists_in_the_hub_with_its_method(world):
    served = _app_routes(world)
    missing = sorted((r.method, r.path) for r in C.ROUTES.values()
                     if (r.method, r.path) not in served)
    assert not missing, f"overwatchctl calls routes the hub does not serve: {missing}"


def _leaves(parser, prefix=()):
    for action in parser._actions:
        if isinstance(action, C.argparse._SubParsersAction):
            for name, sub in action.choices.items():
                if sub.get_default("func") is not None:
                    yield prefix + (name,)
                else:
                    yield from _leaves(sub, prefix + (name,))


def test_every_verb_names_its_routes_and_every_route_has_a_verb():
    leaves = set(_leaves(C.build_parser()))
    assert leaves == set(C.VERB_ROUTES), (
        f"parser leaves and VERB_ROUTES disagree: {leaves ^ set(C.VERB_ROUTES)}")
    used = {k for keys in C.VERB_ROUTES.values() for k in keys}
    assert used == set(C.ROUTES), f"routes no verb uses: {set(C.ROUTES) - used}"
    for keys in C.VERB_ROUTES.values():
        assert set(keys) <= set(C.ROUTES)


def test_each_undeclared_cap_is_the_hub_default_it_copies():
    from hub import cnapp_scopes as SC
    sig = inspect.signature
    assert sig(aws_state.StateStore.list_sbom_snapshots).parameters["limit"].default \
        == C.ROUTES["sbom.snapshots"].cap == 200
    assert sig(aws_state.StateStore.list_components).parameters["limit"].default \
        == C.ROUTES["sbom.components"].cap == 5000
    assert sig(SC.ScopeStore.list_scans).parameters["limit"].default \
        == C.ROUTES["scope_scans.list"].cap == 50
    # and the routes expose no limit to raise it, which is why the CLI must treat a full
    # page as possibly cut
    api = cnapp_api.create_app(World().svc)
    for key in ("sbom.snapshots", "sbom.components", "scope_scans.list"):
        route = next(r for r in api.routes if getattr(r, "path", "") == C.ROUTES[key].path
                     and "GET" in r.methods)
        assert "limit" not in sig(route.endpoint).parameters, key


def test_the_constants_the_cli_copies_from_the_hub_match():
    from engine import aws_live_scanner as L
    assert C.SESSION_COOKIE == cnapp_authn_api.SESSION_COOKIE
    assert C.VISIBILITY_HEADER == cnapp_visibility.HEADER.lower()
    assert C.VISIBILITY_RESTRICTED == cnapp_visibility.RESTRICTED
    assert C._SEV_RANK == L.SEVERITY_ORDER
    assert C.API_PREFIX == "/api"


def test_no_integer_bounded_slice_hides_a_truncation_in_the_cli():
    """The no-silent-cap rule (tests/test_declared_truncation.py) applied to the CLI: its
    one integer-bounded slice shortens an ERROR MESSAGE, and says so with an ellipsis."""
    tree = ast.parse(open(os.path.join(ROOT, "engine", "cnapp_ctl.py"), encoding="utf-8").read())
    owner = {}
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef):
            for n in ast.walk(fn):
                if hasattr(n, "lineno"):
                    owner.setdefault(n.lineno, fn.name)
    found = {(owner.get(n.lineno), n.slice.upper.value) for n in ast.walk(tree)
             if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice)
             and isinstance(n.slice.upper, ast.Constant)}
    assert found == {("_detail", 297)}


# ═══════════════════════════════════════════════════════════════════════════════
#  Verbs against the real hub (idp mode: a bearer token the operator's hook maps)
# ═══════════════════════════════════════════════════════════════════════════════
def test_whoami_reports_the_workspace_and_the_credential_kind(world, tmp_path):
    code, out, err = run(world, ["whoami"], tmp_path)
    assert code == C.EXIT_OK, err
    data = json.loads(out)
    assert data["workspace_id"] == WS and data["restricted"] is False
    assert data["credential"] == "token"
    _method, _path, headers, _b = world.adapter.calls[0]
    assert headers["Authorization"] == f"Bearer {TOK_ADMIN}"
    assert headers["X-Workspace-Id"] == WS


def test_accounts_and_scopes_list_and_get(world, tmp_path):
    code, out, _ = run(world, ["accounts", "list"], tmp_path, token=TOK_AUDITOR)
    assert code == 0 and {a["account_id"] for a in json.loads(out)} == {A1, A2, A3}
    code, out, _ = run(world, ["accounts", "list", "--status", "pending"], tmp_path)
    assert code == 0 and [a["account_id"] for a in json.loads(out)] == [A3]
    code, out, _ = run(world, ["accounts", "get", A1], tmp_path)
    assert code == 0 and json.loads(out)["account_id"] == A1
    assert "external_id_ref" not in out                   # the hub masks it; so do we
    code, out, _ = run(world, ["scopes", "list", "--provider", "gcp"], tmp_path)
    assert code == 0 and {s["scope_uid"] for s in json.loads(out)} == {
        GCP_ROOT, GCP_CHILD, GCP_DISCOVERED}
    code, out, _ = run(world, ["scopes", "get", GCP_ROOT], tmp_path)
    assert code == 0 and json.loads(out)["scope_uid"] == GCP_ROOT
    _assert_declared(world.adapter)


def test_a_missing_account_is_exit_5_and_another_tenants_is_the_same_404(world, tmp_path):
    code, _, err = run(world, ["accounts", "get", "999999999999"], tmp_path)
    assert code == C.EXIT_NOT_FOUND and "404" in err
    code, _, _ = run(world, ["accounts", "get", A1], tmp_path, token=TOK_OTHER_WS,
                     env={"OW_WORKSPACE": "ws-b"})
    assert code == C.EXIT_NOT_FOUND


# ── findings export ─────────────────────────────────────────────────────────
def test_export_issues_json_holds_every_fail_and_warn_and_states_the_count(world, tmp_path):
    dest = tmp_path / "f.json"
    code, out, err = run(world, ["findings", "export", "--account", A1, "-o", str(dest)],
                         tmp_path, token=TOK_AUDITOR)
    assert code == C.EXIT_OK, err
    doc = json.loads(dest.read_text(encoding="utf-8"))
    want = [r for r in A1_RESULTS if r["status"] in ("FAIL", "WARN")]
    assert doc["count"] == len(doc["findings"]) == len(want) == 4
    assert doc["complete"] is True and doc["incomplete"] == []
    assert doc["source"]["route"] == "GET /api/scopes/{scope_uid}/findings"
    assert {f["check_id"] for f in doc["findings"]} == {r["check_id"] for r in want}
    assert doc["visibility"] == "unrestricted"
    assert "exported 4 finding(s)" in err
    if os.name == "posix":
        assert (os.stat(dest).st_mode & 0o777) == 0o600
    _assert_declared(world.adapter)


@pytest.mark.parametrize("floor,blocking", [("CRITICAL", 1), ("HIGH", 2), ("MEDIUM", 2),
                                            ("LOW", 3)])
def test_fail_on_counts_fails_at_or_above_the_floor(world, tmp_path, floor, blocking):
    code, out, err = run(world, ["findings", "export", "--account", A1, "--fail-on", floor],
                         tmp_path)
    assert code == C.EXIT_FINDINGS
    assert json.loads(out)["blocking"] == blocking
    assert f"{blocking} FAIL finding(s) at or above {floor}" in err


def test_fail_on_ignores_warn_like_the_scanners(world, tmp_path):
    world.svc.results.put(A2, _payload(A2, [_result("WARN", "X-1", "CRITICAL", "r")], []))
    code, out, _ = run(world, ["findings", "export", "--account", A2, "--fail-on", "LOW"],
                       tmp_path)
    assert code == C.EXIT_OK and json.loads(out)["blocking"] == 0


def test_export_catalog_csv_declares_each_capped_affected_list(world, tmp_path):
    dest = tmp_path / "f.csv"
    code, _, err = run(world, ["findings", "export", "--scope", A1, "--view", "catalog",
                               "--format", "csv", "-o", str(dest)], tmp_path)
    assert code == C.EXIT_OK, err
    import csv
    rows = {r["check_id"]: r for r in csv.DictReader(io.StringIO(dest.read_text("utf-8")))}
    assert rows["IAM-01"]["affected_shown"] == "25"
    assert rows["IAM-01"]["affected_total"] == "30"
    assert rows["IAM-01"]["affected_truncated"] == "True"
    assert rows["S3-01"]["affected_truncated"] == "False"
    assert "fewer affected resources than it has" in err


def test_csv_neutralises_formulas_and_escape_sequences(world, tmp_path):
    dest = tmp_path / "f.csv"
    code, _, _ = run(world, ["findings", "export", "--account", A1, "--format", "csv",
                             "-o", str(dest)], tmp_path)
    assert code == 0
    text = dest.read_bytes().decode("utf-8")              # bytes: read_text folds \r
    assert "'=HYPERLINK" in text
    for ch in ("\x1b", "\r", "‮"):                     # escape, overwrite, bidi override
        assert ch not in text, repr(ch)
    assert not [n for n in os.listdir(tmp_path) if n.endswith(".tmp")]


def test_export_to_stdout_cannot_carry_a_raw_escape_sequence(world, tmp_path):
    code, out, err = run(world, ["findings", "export", "--account", A1], tmp_path)
    assert code == 0
    for ch in ("\x1b", "\r", "‮"):
        assert ch not in out and ch not in err
    assert json.loads(out)["count"] == 4                    # escaped, not dropped


def test_fail_on_over_the_catalog_judges_every_result_not_the_first(world, tmp_path):
    """Review finding: a catalog entry's status is the FIRST result's (the scanner's
    _build_finding_catalog), so a check emitting WARN then FAIL reads WARN there. A gate on
    it passed while a CRITICAL FAIL sat in the results."""
    world.svc.results.put(A2, _payload(A2, [
        _result("WARN", "ATTACK-01", "CRITICAL", "path-1"),
        _result("FAIL", "ATTACK-01", "CRITICAL", "path-2")], [
        {"check_id": "ATTACK-01", "section": "ATTACK", "severity": "CRITICAL",
         "status": "WARN", "affected": ["path-1", "path-2"], "count": 2, "distinct": 2}]))
    code, out, err = run(world, ["findings", "export", "--account", A2, "--view", "catalog",
                                 "--fail-on", "CRITICAL"], tmp_path)
    assert code == C.EXIT_FINDINGS, err
    doc = json.loads(out)
    assert doc["blocking"] == 1 and "first result" in doc["status_note"]
    assert [m for m, p, _h, _b in world.adapter.calls if p.endswith(f"{A2}/findings")]


def test_a_scope_the_cloud_refused_makes_the_org_export_incomplete(world, tmp_path):
    world.reg.set_onboarding_status(A2, "denied", 2)
    code, out, err = run(world, ["findings", "export", "--org"], tmp_path)
    assert code == C.EXIT_INCOMPLETE, err
    doc = json.loads(out)
    assert doc["complete"] is False and any("denied" in i for i in doc["incomplete"])
    assert f"{A2} (status denied)" in err and f"{A3} (status pending)" in err


def test_rows_of_an_unexpected_shape_are_never_dropped_silently(tmp_path):
    def fake(method, url, headers, body, **kw):
        page = {"scope_uid": A1, "provider": "aws", "scanned": True,
                "findings": [_result("FAIL", "X-1", "HIGH", "r"), "not-a-row",
                             {**_result("FAIL", "X-2", "HIGH", "r"), "status": "ERROR"}]}
        return C.Response(200, {}, json.dumps(page).encode())
    code, out, err = run(fake, ["findings", "export", "--account", A1], tmp_path)
    assert code == C.EXIT_INCOMPLETE
    doc = json.loads(out)
    assert doc["count"] == 2                                # an unknown status is kept
    assert any("not finding objects" in i for i in doc["incomplete"])


def test_the_scrubber_finds_a_secret_in_its_json_escaped_form():
    ctx = C.Ctx(env={}, out=io.StringIO(), err=io.StringIO(), stdin=None, transport=None,
                sleep=None, clock=None, getpass=None)
    tok = 'ab"cd\\ef-0123456789'
    ctx.secret(tok)
    ctx.emit({"echo": tok})
    assert "cd" not in ctx.out.getvalue() and "[redacted]" in ctx.out.getvalue()
    assert C._printable("a‮b\x1bc\x9bd") == "a?b?c?d"


def test_export_sarif_for_the_org_pages_every_scope_and_says_what_it_skipped(world, tmp_path):
    dest = tmp_path / "f.sarif"
    code, _, err = run(world, ["findings", "export", "--org", "--format", "sarif",
                               "-o", str(dest)], tmp_path)
    assert code == C.EXIT_OK, err
    sarif = json.loads(dest.read_text("utf-8"))
    run0 = sarif["runs"][0]
    meta = run0["properties"]["overwatch"]
    assert run0["invocations"][0]["executionSuccessful"] is True
    cov = meta["coverage"]
    assert cov["scopes_read"] == 3                          # A1, A2, the GCP organisation
    assert cov["covered_by_ancestor_scan"] == {GCP_CHILD: GCP_ROOT}
    assert {e["scope_uid"] for e in cov["excluded"]} == {A3, GCP_DISCOVERED}
    assert len(run0["results"]) == meta["count"] == 4 + 1 + 1
    levels = {r["ruleId"]: r["level"] for r in run0["results"]}
    assert levels["S3-01"] == "error" and levels["EC2-02"] == "warning"
    _assert_declared(world.adapter)


def test_a_scope_never_scanned_is_incomplete_not_clean(tmp_path):
    w = World(unscanned_active=True)
    dest = tmp_path / "f.json"
    code, _, err = run(w, ["findings", "export", "--org", "-o", str(dest)], tmp_path)
    assert code == C.EXIT_INCOMPLETE
    doc = json.loads(dest.read_text("utf-8"))
    assert doc["complete"] is False and doc["coverage"]["not_scanned"] == [A_UNSCANNED]
    assert "never been scanned" in err
    code, out, _ = run(w, ["findings", "export", "--account", A_UNSCANNED], tmp_path)
    assert code == C.EXIT_INCOMPLETE and json.loads(out)["count"] == 0


def test_a_failed_page_writes_no_file_unless_asked_and_is_never_exit_0(world, tmp_path):
    world.adapter.inject[f"/api/scopes/{A2}/findings"] = (503, {}, b'{"detail":"busy"}')
    dest = tmp_path / "f.json"
    code, _, err = run(world, ["findings", "export", "--org", "-o", str(dest)], tmp_path)
    assert code == C.EXIT_INCOMPLETE
    assert not dest.exists() and "nothing was written" in err
    code, _, err = run(world, ["findings", "export", "--org", "-o", str(dest),
                               "--partial-ok"], tmp_path)
    assert code == C.EXIT_INCOMPLETE
    doc = json.loads(dest.read_text("utf-8"))
    assert doc["complete"] is False
    assert [f["scope_uid"] for f in doc["coverage"]["failed"]] == [A2]
    # what WAS read already holds a CRITICAL FAIL: the block is decided either way
    code, _, _ = run(world, ["findings", "export", "--org", "--fail-on", "CRITICAL"],
                     tmp_path)
    assert code == C.EXIT_FINDINGS


def test_a_page_set_aborts_on_an_auth_refusal(world, tmp_path):
    world.adapter.inject[f"/api/scopes/{A2}/findings"] = (401, {}, b'{"detail":"expired"}')
    code, _, err = run(world, ["findings", "export", "--org"], tmp_path)
    assert code == C.EXIT_AUTH and "401" in err


def test_a_restricted_answer_is_announced_and_declared(world, tmp_path):
    dest = tmp_path / "f.json"
    code, _, err = run(world, ["findings", "export", "--org", "-o", str(dest)], tmp_path,
                       token=TOK_RESTRICTED)
    assert code == C.EXIT_OK, err
    assert "X-OverWatch-Visibility: restricted" in err and "SUBSET" in err
    doc = json.loads(dest.read_text("utf-8"))
    assert doc["visibility"] == "restricted"
    assert A2 not in json.dumps(doc) and "hidden-role" not in json.dumps(doc)
    code, _, err = run(world, ["accounts", "list"], tmp_path, token=TOK_RESTRICTED)
    assert code == 0 and err.count("restricted") >= 1


# ── scans ───────────────────────────────────────────────────────────────────
def test_scan_trigger_names_every_account_the_hub_silently_skipped(world, tmp_path):
    code, out, err = run(world, ["scan", "trigger", "--account", A1, "--account", A3,
                                 "--account", "999999999999"], tmp_path, token=TOK_ANALYST)
    assert code == C.EXIT_INCOMPLETE
    data = json.loads(out)
    assert [j["account_id"] for j in data["jobs"]] == [A1]
    assert data["not_queued"] == [A3, "999999999999"]
    assert f"account {A3} was NOT queued" in err


def test_scan_trigger_and_wait_until_done(world, tmp_path):
    def worker(_secs):
        for j in world.reg.list_scan_jobs(status="queued"):
            world.reg.record_scan_job(j["account_id"], j["job_id"], "running", now_epoch=2)
            world.reg.record_scan_job(j["account_id"], j["job_id"], "done", now_epoch=3,
                                      finished_at=3)
    code, out, err = run(world, ["scan", "trigger", "--account", A1, "--wait"], tmp_path,
                         token=TOK_ANALYST, sleep=worker)
    assert code == C.EXIT_OK, err
    assert json.loads(out)["jobs"][0]["status"] == "done"


def test_a_scan_that_errors_or_outlives_the_wait_is_not_a_pass(world, tmp_path):
    def failing(_secs):
        for j in world.reg.list_scan_jobs(status="queued"):
            world.reg.record_scan_job(j["account_id"], j["job_id"], "running", now_epoch=2)
            world.reg.record_scan_job(j["account_id"], j["job_id"], "error", now_epoch=3,
                                      error="AccessDenied")
    code, _, err = run(world, ["scan", "trigger", "--all", "--wait"], tmp_path,
                       token=TOK_ANALYST, sleep=failing)
    assert code == C.EXIT_INCOMPLETE and "AccessDenied" in err
    t = [0.0]

    def tick(secs):
        t[0] += secs
    code, _, err = run(world, ["scan", "trigger", "--account", A2, "--wait",
                               "--wait-timeout", "60", "--poll-interval", "20"], tmp_path,
                       token=TOK_ANALYST, sleep=tick, clock=lambda: t[0])
    assert code == C.EXIT_INCOMPLETE and "not a pass" in err


def test_scan_trigger_is_the_hubs_rbac_not_the_clis(world, tmp_path):
    code, _, err = run(world, ["scan", "trigger", "--account", A1], tmp_path,
                       token=TOK_AUDITOR)
    assert code == C.EXIT_AUTH and "requires analyst role" in err


def test_scope_scan_trigger_and_status(world, tmp_path):
    code, out, err = run(world, ["scan", "trigger", "--scope", GCP_ROOT], tmp_path)
    assert code == C.EXIT_OK, err
    job = json.loads(out)["jobs"][0]
    assert job["scope_uid"] == GCP_ROOT and job["status"] == "queued"
    code, out, _ = run(world, ["scan", "status", job["job_id"], "--scope", GCP_ROOT],
                       tmp_path, token=TOK_AUDITOR)
    assert code == C.EXIT_OK and json.loads(out)["job_id"] == job["job_id"]
    code, _, _ = run(world, ["scan", "status", "job-nope", "--scope", GCP_ROOT], tmp_path)
    assert code == C.EXIT_NOT_FOUND
    code, _, _ = run(world, ["scan", "status", "job-nope"], tmp_path)
    assert code == C.EXIT_NOT_FOUND
    _assert_declared(world.adapter)


# ── SBOM, ingest and the gate ───────────────────────────────────────────────
def _cdx(names):
    return {"bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"purl": "pkg:oci/app"}},
            "components": [{"bom-ref": n, "name": n, "version": "1.0", "purl": f"pkg:npm/{n}@1.0",
                            "licenses": [{"license": {"id": "MIT"}}]} for n in names]}


def _write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return str(p)


def test_ingest_then_sbom_subjects_snapshots_diff_and_export(world, tmp_path):
    for i, names in enumerate((["a", "b"], ["a", "c", "d"])):
        f = _write(tmp_path, f"sbom{i}.json", _cdx(names))
        code, out, err = run(world, ["ingest", "--account", A1, f, "--target-resource", INST],
                             tmp_path, token=TOK_INGEST)
        assert code == C.EXIT_OK, err
        assert json.loads(out)["lane"] == "inventory"
    code, out, _ = run(world, ["sbom", "subjects", "--account", A1], tmp_path,
                       token=TOK_AUDITOR)
    subjects = json.loads(out)
    assert code == 0 and subjects[0]["snapshots"] == 2
    code, out, _ = run(world, ["sbom", "snapshots", "--account", A1], tmp_path)
    assert code == 0 and len(json.loads(out)) == 2
    code, out, err = run(world, ["sbom", "diff", "--account", A1, "--subject",
                                 subjects[0]["subject_key"]], tmp_path)
    assert code == 0, err
    diff = json.dumps(json.loads(out))
    assert '"c"' in diff and '"d"' in diff
    dest = tmp_path / "bom.json"
    code, _, err = run(world, ["sbom", "export", "--account", A1, "--format", "cyclonedx",
                               "-o", str(dest)], tmp_path)
    assert code == 0, err
    bom = json.loads(dest.read_text("utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert sorted(c["name"] for c in bom["components"]) == ["a", "c", "d"]
    assert {"name": "overwatch:complete", "value": "true"} in bom["metadata"]["properties"]
    _assert_declared(world.adapter)


def test_a_list_at_the_hubs_undeclared_cap_is_possibly_truncated(world, tmp_path,
                                                                 monkeypatch):
    f = _write(tmp_path, "sbom.json", _cdx(["a", "b", "c"]))
    assert run(world, ["ingest", "--account", A1, f, "--target-resource", INST], tmp_path,
               token=TOK_INGEST)[0] == 0
    monkeypatch.setitem(C.ROUTES, "sbom.components",
                        C.Route("GET", "/accounts/{account_id}/components", cap=3))
    dest = tmp_path / "c.csv"
    code, _, err = run(world, ["sbom", "export", "--account", A1, "--format", "csv",
                               "-o", str(dest)], tmp_path)
    assert code == C.EXIT_INCOMPLETE and not dest.exists()
    assert "possibly truncated" in err
    code, _, err = run(world, ["sbom", "export", "--account", A1, "-o", str(dest),
                               "--partial-ok"], tmp_path)
    assert code == C.EXIT_INCOMPLETE
    assert json.loads(dest.read_text("utf-8"))["complete"] is False
    monkeypatch.setitem(C.ROUTES, "sbom.snapshots",
                        C.Route("GET", "/accounts/{account_id}/sbom/snapshots", cap=1))
    code, out, err = run(world, ["sbom", "snapshots", "--account", A1], tmp_path)
    assert code == C.EXIT_INCOMPLETE and len(json.loads(out)) == 1


def test_ingest_is_the_ingest_tier_and_an_auditor_cannot(world, tmp_path):
    f = _write(tmp_path, "sbom.json", _cdx(["a"]))
    code, _, err = run(world, ["ingest", "--account", A1, f], tmp_path, token=TOK_AUDITOR)
    assert code == C.EXIT_AUTH and "requires ingest role" in err


def test_an_upload_the_hub_records_incomplete_is_exit_2(world, tmp_path):
    gap = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "gitleaks", "rules": []}},
        "invocations": [{"executionSuccessful": False,
                         "toolExecutionNotifications": [{"message": {"text": "timed out"}}]}],
        "results": []}]}
    code, out, err = run(world, ["ingest", "--account", A1, _write(tmp_path, "g.sarif", gap)],
                         tmp_path, token=TOK_INGEST)
    assert code == C.EXIT_INCOMPLETE, err
    assert json.loads(out)["complete"] is False and "INCOMPLETE" in err


def test_a_malformed_document_is_refused_by_the_hub_as_usage(world, tmp_path):
    code, _, err = run(world, ["ingest", "--account", A1,
                               _write(tmp_path, "x.json", {"not": "a known format"})],
                       tmp_path, token=TOK_INGEST)
    assert code == C.EXIT_USAGE and "400" in err


def test_gate_exits_on_the_hubs_verdict(world, tmp_path):
    f = _write(tmp_path, "img.json", _cdx(["a"]))
    code, out, err = run(world, ["gate", "--account", A1, f, "--target-resource", INST],
                         tmp_path, token=TOK_INGEST)
    verdict = json.loads(out)
    assert code == verdict["exit_code"] and code in (0, 1, 2), err


@pytest.mark.parametrize("answer,expected", [
    ({"exit_code": 1}, C.EXIT_FINDINGS), ({"exit_code": 2}, C.EXIT_INCOMPLETE),
    ({"exit_code": True}, C.EXIT_INCOMPLETE), ({"verdict": "pass"}, C.EXIT_INCOMPLETE),
    ({"exit_code": 7}, C.EXIT_INCOMPLETE), ({"exit_code": 1.0}, C.EXIT_INCOMPLETE)])
def test_a_gate_answer_without_a_verdict_is_never_a_pass(tmp_path, answer, expected):
    def fake(method, url, headers, body, **kw):
        return C.Response(200, {}, json.dumps(answer).encode())
    f = _write(tmp_path, "img.json", _cdx(["a"]))
    assert run(fake, ["gate", "--account", A1, f], tmp_path)[0] == expected


# ── policies and rules ──────────────────────────────────────────────────────
def test_policies_list_and_get(world, tmp_path):
    code, out, _ = run(world, ["policies", "list"], tmp_path, token=TOK_AUDITOR)
    assert code == 0 and {p["id"] for p in json.loads(out)} == {"s3-any", "never"}
    code, out, _ = run(world, ["policies", "get", "s3-any"], tmp_path)
    assert code == 0 and json.loads(out)["status"] == "WARN"
    assert run(world, ["policies", "get", "nope"], tmp_path)[0] == C.EXIT_NOT_FOUND


RULE_BODIES = {
    "correlation": {"name": "burst", "match": {"op": "and", "clauses": [
        {"field": "source", "op": "eq", "value": "guardduty"}]}},
    "workflow": {"name": "assign", "match": {"min_severity": "HIGH"},
                 "actions": [{"type": "assign", "assignee": "secops"}]},
    "frameworks": {"name": "Our baseline", "controls": [
        {"id": "C-1", "title": "No public buckets", "check_ids": ["S3-01"]}]},
    "controls": {"name": "roles", "query": {"kind": "IAMRole"}},
}


@pytest.mark.parametrize("kind", sorted(RULE_BODIES))
def test_rules_apply_creates_then_updates_and_reads_back(world, tmp_path, kind):
    f = _write(tmp_path, "r.json", RULE_BODIES[kind])
    code, out, err = run(world, ["rules", "apply", "--kind", kind, "-f", f], tmp_path)
    assert code == C.EXIT_OK, err
    created = json.loads(out)[0]
    assert created["action"] == "create" and created["id"]
    code, out, err = run(world, ["rules", "get", "--kind", kind, created["id"]], tmp_path,
                         token=TOK_AUDITOR)
    assert code == C.EXIT_OK, err
    obj = json.loads(out)
    obj["name"] = obj["name"] + " v2"
    code, out, err = run(world, ["rules", "apply", "--kind", kind, "-f",
                                 _write(tmp_path, "r2.json", obj)], tmp_path)
    assert code == C.EXIT_OK, err
    assert json.loads(out)[0]["action"] == "update"
    code, out, _ = run(world, ["rules", "list", "--kind", kind], tmp_path)
    assert code == 0
    names = [o["name"] for o in json.loads(out)]
    assert names.count(RULE_BODIES[kind]["name"] + " v2") == 1, names
    _assert_declared(world.adapter)


def test_get_controls_lists_an_authored_control(world):
    """Hub regression found by `rules list --kind controls`: GET /controls evaluated the
    workspace's authored controls and then listed only the config file's."""
    c = TestClient(cnapp_api.create_app(world.svc, current_principal=lambda: world.tokens[
        TOK_ADMIN]))
    c.headers.update({"X-Workspace-Id": WS})
    made = c.post("/controls", json={"name": "roles", "query": {"kind": "IAMRole"}})
    assert made.status_code == 201
    listed = c.get("/controls").json()
    assert [x["id"] for x in listed] == [made.json()["id"]]


def test_rules_apply_is_gated_by_the_hub_and_never_creates_on_a_missing_id(world, tmp_path):
    f = _write(tmp_path, "r.json", RULE_BODIES["correlation"])
    code, _, err = run(world, ["rules", "apply", "--kind", "correlation", "-f", f], tmp_path,
                       token=TOK_AUDITOR)
    assert code == C.EXIT_AUTH and "requires admin role" in err
    ghost = _write(tmp_path, "g.json", [RULE_BODIES["correlation"],
                                        {**RULE_BODIES["correlation"], "id": "cr-ghost"},
                                        {**RULE_BODIES["correlation"], "name": "third"}])
    code, out, err = run(world, ["rules", "apply", "--kind", "correlation", "-f", ghost],
                         tmp_path)
    assert code == C.EXIT_INCOMPLETE and "applied 1 of 3" in err and "404" in err
    assert [d["action"] for d in json.loads(out)] == ["create"]
    names = [r["name"] for r in world.svc.list_correlation_rules(workspace_id=WS)]
    assert names == ["burst"]                               # the third was never sent


def test_rules_apply_dry_run_sends_nothing(world, tmp_path):
    f = _write(tmp_path, "r.json", [RULE_BODIES["workflow"],
                                    {**RULE_BODIES["workflow"], "id": "wf-1"}])
    code, out, _ = run(world, ["rules", "apply", "--kind", "workflow", "-f", f, "--dry-run"],
                       tmp_path)
    assert code == 0 and world.adapter.calls == []
    plan = json.loads(out)
    assert [p["route"] for p in plan] == ["POST /api/workflow/rules",
                                          "PUT /api/workflow/rules/{rule_id}"]


# ═══════════════════════════════════════════════════════════════════════════════
#  Usage, configuration and credentials: refused before anything is sent
# ═══════════════════════════════════════════════════════════════════════════════
def _never(*a, **k):
    pytest.fail("the transport must not be reached")


@pytest.mark.parametrize("argv,env", [
    (["whoami"], {"OW_HUB_URL": ""}),
    (["whoami"], {"OW_HUB_URL": "http://hub.test"}),
    (["whoami"], {"OW_HUB_URL": "https://user:pw@hub.test"}),
    (["whoami"], {"OW_HUB_URL": "https://hub.test/?x=1"}),
    (["whoami"], {"OW_TOKEN": ""}),
    (["whoami"], {"OW_TOKEN": "has space in it"}),
    (["whoami"], {"OW_WORKSPACE": "ws a"}),
    (["accounts", "get", "12345"], {}),
    (["scopes", "get", ".."], {}),
    (["findings", "export", "--account", "acct"], {}),
    (["findings", "export"], {}),
    (["findings", "export", "--account", A1, "--org"], {}),
    (["findings", "export", "--account", A1, "--format", "xml"], {}),
    (["nonsense"], {}),
    ([], {}),
    (["--token", TOK_ADMIN, "whoami"], {}),
    (["whoami", "--auth-header", "Host"], {}),
    (["whoami", "--auth-header", "Proxy-Authorization"], {}),   # the clear CONNECT request
    (["whoami", "--timeout", "0"], {}),
    (["whoami", "--max-time", "nan"], {}),                      # nan never times out
    (["scan", "trigger", "--all", "--wait", "--poll-interval", "0"], {}),   # a tight loop
    (["scan", "trigger", "--all", "--wait", "--wait-timeout", "nan"], {}),
    (["scan", "trigger", "--all", "--wait", "--poll-interval", "-5"], {}),
])
def test_usage_errors_are_exit_4_and_send_nothing(tmp_path, argv, env):
    code, out, err = run(_never, argv, tmp_path, env=env)
    assert code == C.EXIT_USAGE, (argv, err)
    for t in ALL_TOKENS:
        assert t not in out + err


def test_argparse_never_exits_2_which_means_incomplete_here(tmp_path):
    code, _, err = run(_never, ["scan", "trigger"], tmp_path)
    assert code == C.EXIT_USAGE and "one of the arguments" in err


def test_help_and_version_are_exit_0(tmp_path):
    code, out, _ = run(_never, ["--help"], tmp_path)
    assert code == 0 and "exit codes" in out
    for c in C.EXIT_CODES:
        assert f"  {c}  " in out
    code, out, _ = run(_never, ["--version"], tmp_path)
    assert code == 0 and C.VERSION in out


def test_the_token_file_must_be_private_and_comes_off_the_command_line(world, tmp_path):
    tf = tmp_path / "token"
    tf.write_text(TOK_ADMIN + "\n", encoding="utf-8")
    os.chmod(tf, 0o600)
    code, _, err = run(world, ["whoami", "--token-file", str(tf)], tmp_path, token=None)
    assert code == 0, err
    if os.name == "posix":
        os.chmod(tf, 0o644)
        code, _, err = run(world, ["whoami", "--token-file", str(tf)], tmp_path, token=None)
        assert code == C.EXIT_USAGE and "chmod 600" in err
    with pytest.raises(SystemExit):
        C.build_parser(io.StringIO(), io.StringIO()).parse_args(["whoami", "--token", "x"])


@pytest.mark.parametrize("argv", [
    ["whoami", "--token", "s3cr3t-pasted-value"],            # not an abbreviation of --token-file
    ["whoami", "--token=s3cr3t-pasted-value"],
    ["whoami", "--token-file", "s3cr3t-pasted-value"],       # the value where the path goes
    ["whoami", "s3cr3t-pasted-value"],
    ["s3cr3t-pasted-value"],
    ["--token", "s3cr3t-pasted'value", "whoami"],             # argparse switches to "..."
    ["login", "--password-stdin=s3cr3t-pasted-value"],         # "ignored explicit argument"
    ["whoami", "--timeout", "s3cr3t-pasted-value"],            # "invalid float value"
    ["scan", "status", "j", "--poll-interval", "s3cr3t-pasted-value"],
    ["findings", "export", "--org", "--format", "s3cr3t-pasted-value"],
    ["whoami", "--config", "s3cr3t-pasted-value"],
    ["whoami", "--ca-file", "s3cr3t-pasted-value"],
])
def test_a_secret_pasted_into_argv_is_never_echoed(tmp_path, argv):
    code, out, err = run(_never, argv, tmp_path, token=None)
    assert code == C.EXIT_USAGE, err
    assert "s3cr3t-pasted" not in out + err


def test_the_config_file_never_holds_a_credential(world, tmp_path):
    cfg = tmp_path / "ctl.json"
    cfg.write_text(json.dumps({"hub_url": HUB, "token": TOK_ADMIN}), encoding="utf-8")
    code, out, err = run(world, ["whoami", "--config", str(cfg)], tmp_path,
                         env={"OW_HUB_URL": ""})
    assert code == C.EXIT_USAGE and "must not be in that file" in err
    assert TOK_ADMIN not in out + err
    cfg.write_text(json.dumps({"hub_url": HUB, "workspace": WS, "hub": 1}), encoding="utf-8")
    assert run(world, ["whoami", "--config", str(cfg)], tmp_path)[0] == C.EXIT_USAGE
    cfg.write_text(json.dumps({"hub_url": HUB, "workspace": WS}), encoding="utf-8")
    code, _, err = run(world, ["whoami", "--config", str(cfg)], tmp_path,
                       env={"OW_HUB_URL": "", "OW_WORKSPACE": ""})
    assert code == 0, err


def test_a_custom_header_and_scheme_reach_the_proxy(tmp_path):
    seen = {}

    def fake(method, url, headers, body, **kw):
        seen.update(headers)
        return C.Response(200, {}, b'{"workspace_id":"ws-a","restricted":false}')
    code, _, _ = run(fake, ["whoami", "--auth-header", "cf-access-token", "--auth-scheme", ""],
                     tmp_path)
    assert code == 0 and seen["cf-access-token"] == TOK_ADMIN and "Authorization" not in seen


@pytest.mark.parametrize("status,body,code", [
    (401, b'{"detail":"nope"}', C.EXIT_AUTH),
    (403, b'{"detail":"requires admin role"}', C.EXIT_AUTH),
    (404, b'{"detail":"account not found"}', C.EXIT_NOT_FOUND),
    (409, b'{"detail":"conflict"}', C.EXIT_USAGE),
    (422, b'{"detail":[{"loc":["body","doc"],"msg":"field required"}]}', C.EXIT_USAGE),
    (429, b'', C.EXIT_INCOMPLETE),
    (500, b'Internal Server Error', C.EXIT_INCOMPLETE),
    (501, b'{"detail":"not enabled"}', C.EXIT_INCOMPLETE),
    (503, b'', C.EXIT_INCOMPLETE),
    (200, b'<!doctype html><title>MonitorCloud</title>', C.EXIT_INCOMPLETE),
    (200, b'{"not": "a list"}', C.EXIT_INCOMPLETE),
])
def test_each_hub_answer_maps_to_its_exit_code(tmp_path, status, body, code):
    def fake(method, url, headers, b, **kw):
        return C.Response(status, {}, body)
    got, out, err = run(fake, ["accounts", "list"], tmp_path)
    assert got == code, err
    assert out == "" and TOK_ADMIN not in err


def test_a_redirect_is_refused_and_names_only_the_host(tmp_path):
    def fake(method, url, headers, b, **kw):
        return C.Response(302, {"location": [f"https://evil.example/steal?t={TOK_ADMIN}"]}, b"")
    code, _, err = run(fake, ["accounts", "list"], tmp_path)
    assert code == C.EXIT_INCOMPLETE and "evil.example" in err and TOK_ADMIN not in err


def test_a_hub_detail_cannot_drive_the_terminal_or_echo_the_token(tmp_path):
    def fake(method, url, headers, b, **kw):
        return C.Response(400, {}, json.dumps(
            {"detail": f"\x1b]0;pwned\x07bad {headers.get('Authorization')}"}).encode())
    code, _, err = run(fake, ["accounts", "list"], tmp_path)
    assert code == C.EXIT_USAGE
    assert "\x1b" not in err and "\x07" not in err and TOK_ADMIN not in err
    assert "[redacted]" in err


def test_a_transport_failure_is_exit_2_and_never_a_traceback(tmp_path):
    def broken(*a, **k):
        raise C.TransportError("timed out after 30s")
    code, _, err = run(broken, ["accounts", "list"], tmp_path)
    assert code == C.EXIT_INCOMPLETE and "timed out" in err and "Traceback" not in err

    def crash(*a, **k):
        raise RuntimeError(f"boom {TOK_ADMIN}")
    code, _, err = run(crash, ["accounts", "list"], tmp_path)
    assert code == C.EXIT_INCOMPLETE and TOK_ADMIN not in err and "Traceback" not in err


def test_no_token_ever_appears_in_output_across_the_verbs(world, tmp_path):
    f = _write(tmp_path, "s.json", _cdx(["a"]))
    for argv in (["whoami"], ["accounts", "list"], ["findings", "export", "--org"],
                 ["scan", "trigger", "--account", A1], ["ingest", "--account", A1, f],
                 ["policies", "list"], ["rules", "list", "--kind", "workflow"],
                 ["accounts", "get", "999999999999"]):
        code, out, err = run(world, argv, tmp_path)
        assert TOK_ADMIN not in out + err, argv
    for _m, path, headers, body in world.adapter.calls:
        assert TOK_ADMIN not in path and TOK_ADMIN not in (body or b"").decode()
        assert [k for k, v in headers.items() if TOK_ADMIN in v] == ["Authorization"]


# ═══════════════════════════════════════════════════════════════════════════════
#  Local mode: the session cookie, the only credential the hub mints today
# ═══════════════════════════════════════════════════════════════════════════════
class LocalHub:
    def __init__(self, *, totp=False):
        self.world = World()
        be = self.world.be
        self.users = cnapp_authn.UserStore(be)
        self.users.create_user("alice", PASSWORD)
        self.world.svc.workspaces.add_member(WS, "alice", role="auditor", now_epoch=1)
        self.secret = None
        if totp:
            from engine import aws_totp
            self.secret = self.users.begin_totp_enrolment("alice")["secret"]
            be.execute("UPDATE app_totp SET enabled=1 WHERE username=?", ("alice",))
            self.code = aws_totp.code_now(self.secret)
        ws = self.world.svc.workspaces
        app = cnapp_api.create_hosted_app(
            self.world.svc,
            current_principal=cnapp_authn_api.session_principal_dependency(self.users, ws),
            configure_api=lambda api: cnapp_authn_api.add_auth_routes(api, self.users, ws))
        self.adapter = Adapter(app)


def test_login_keeps_a_private_session_bound_to_the_hub_and_logout_ends_it(tmp_path):
    hub = LocalHub()
    sess = tmp_path / "session"
    code, out, err = run(hub.adapter, ["login", "--username", "alice", "--password-stdin",
                                       "--session-file", str(sess)], tmp_path, token=None,
                         stdin=PASSWORD + "\n")
    assert code == C.EXIT_OK, err
    assert json.loads(out)["memberships"] == {WS: "auditor"}
    rec = json.loads(sess.read_text("utf-8"))
    assert rec["hub"] == "https://hub.test:443" and rec["session"]
    if os.name == "posix":
        assert (os.stat(sess).st_mode & 0o777) == 0o600
    assert PASSWORD not in out + err and rec["session"] not in out + err
    login_call = hub.adapter.calls[-1]
    assert "Authorization" not in login_call[2] and "Cookie" not in login_call[2]
    code, out, err = run(hub.adapter, ["whoami", "--session-file", str(sess)], tmp_path,
                         token=None)
    assert code == 0, err
    assert json.loads(out)["credential"] == "session"
    assert hub.adapter.calls[-1][2]["Cookie"] == f"overwatch_session={rec['session']}"
    code, _, err = run(hub.adapter, ["findings", "export", "--account", A1,
                                     "--session-file", str(sess)], tmp_path, token=None)
    assert code == 0, err
    code, _, err = run(hub.adapter, ["logout", "--session-file", str(sess)], tmp_path,
                       token=None)
    assert code == 0 and not sess.exists()
    assert hub.users.resolve_session(rec["session"]) is None        # killed server-side


def test_login_uses_the_default_session_path_and_whoami_finds_it(tmp_path):
    hub = LocalHub()
    code, _, err = run(hub.adapter, ["login", "--username", "alice", "--password-stdin"],
                       tmp_path, token=None, stdin=PASSWORD)
    assert code == 0, err
    assert (tmp_path / "cfg" / "overwatch" / "session").exists()
    code, out, err = run(hub.adapter, ["whoami"], tmp_path, token=None)
    assert code == 0 and json.loads(out)["credential"] == "session", err


def test_a_stored_session_is_never_sent_to_another_hub(tmp_path):
    hub = LocalHub()
    sess = tmp_path / "session"
    assert run(hub.adapter, ["login", "--username", "alice", "--password-stdin",
                             "--session-file", str(sess)], tmp_path, token=None,
               stdin=PASSWORD)[0] == 0
    code, _, err = run(_never, ["whoami", "--session-file", str(sess),
                                "--hub-url", "https://other.test"], tmp_path, token=None)
    assert code == C.EXIT_USAGE and "belongs to another hub" in err
    session = json.loads(sess.read_text("utf-8"))["session"]
    assert session not in err


def test_login_asks_for_the_authenticator_code_when_the_hub_needs_it(tmp_path):
    hub = LocalHub(totp=True)
    prompts = []

    def gp(prompt):
        prompts.append(prompt)
        return PASSWORD if prompt.startswith("password") else hub.code
    code, _, err = run(hub.adapter, ["login", "--username", "alice"], tmp_path, token=None,
                       getpass=gp)
    assert code == 0, err
    assert prompts == ["password: ", "authenticator code: "]
    assert hub.code not in err


def test_a_wrong_password_is_exit_3_and_is_never_echoed(tmp_path):
    hub = LocalHub()
    code, out, err = run(hub.adapter, ["login", "--username", "alice", "--password-stdin"],
                         tmp_path, token=None, stdin="Wrong-Password-12345")
    assert code == C.EXIT_AUTH and "Wrong-Password-12345" not in out + err


def test_login_against_an_idp_hub_says_there_is_no_local_sign_in(world, tmp_path):
    code, _, err = run(world, ["login", "--username", "alice", "--password-stdin"], tmp_path,
                       token=None, stdin=PASSWORD)
    assert code == C.EXIT_NOT_FOUND and "OW_TOKEN" in err


def test_no_credential_at_all_is_refused_before_sending(tmp_path):
    code, _, err = run(_never, ["whoami"], tmp_path, token=None)
    assert code == C.EXIT_USAGE and "login" in err


# ═══════════════════════════════════════════════════════════════════════════════
#  The real transport, over loopback TLS with a test CA
# ═══════════════════════════════════════════════════════════════════════════════
def _pki(tmp):
    pytest.importorskip("cryptography")
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "overwatchctl test CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False,
                                       False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                         critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False,
                                         False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    paths = {n: os.path.join(tmp, n) for n in ("ca.pem", "leaf.pem", "leaf.key")}
    with open(paths["ca.pem"], "wb") as fh:
        fh.write(ca.public_bytes(serialization.Encoding.PEM))
    with open(paths["leaf.pem"], "wb") as fh:
        fh.write(leaf.public_bytes(serialization.Encoding.PEM))
    with open(paths["leaf.key"], "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    return paths


class TlsHub:
    """A loopback HTTPS server. ``respond(path) -> (status, headers, body, delay)``."""

    def __init__(self, pki, respond):
        self.requests = []
        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                hub.requests.append((self.command, self.path, dict(self.headers.items()), body))
                answer = respond(self.path)
                if callable(answer):                    # a raw writer: drip-feed the bytes
                    try:
                        answer(self.wfile)
                    except OSError:
                        pass
                    return
                status, hdrs, out, delay = answer
                if delay:
                    time.sleep(delay)
                self.send_response(status)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(out)
                except OSError:
                    pass

            do_GET = do_POST = do_PUT = _serve                # noqa: N815

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.srv.daemon_threads = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pki["leaf.pem"], pki["leaf.key"])
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"https://127.0.0.1:{self.srv.server_address[1]}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def pki(tmp_path):
    return _pki(str(tmp_path))


def _json(obj, status=200, delay=0, extra=None):
    body = json.dumps(obj).encode()
    return status, {"Content-Type": "application/json", "Content-Length": str(len(body)),
                    **(extra or {})}, body, delay


def _real(argv, tmp_path, hub_url, ca=None, token=TOK_ADMIN):
    env = {"OW_HUB_URL": hub_url, "OW_WORKSPACE": WS}
    if ca:
        env["OW_HUB_CA_FILE"] = ca
    out, err = io.StringIO(), io.StringIO()
    e = _env(tmp_path, token=token)
    e.update(env)
    code = C.main(argv, environ=e, stdout=out, stderr=err, stdin=io.StringIO(""))
    return code, out.getvalue(), err.getvalue()


def test_real_transport_verifies_tls_against_the_ca_and_sends_the_token_only_in_a_header(
        pki, tmp_path):
    hub = TlsHub(pki, lambda p: _json([{"account_id": A1}], extra={
        C.VISIBILITY_HEADER: C.VISIBILITY_RESTRICTED}))
    try:
        code, out, err = _real(["accounts", "list", "--status", "active"], tmp_path, hub.url,
                               ca=pki["ca.pem"])
        assert code == C.EXIT_OK, err
        assert json.loads(out) == [{"account_id": A1}]
        assert "restricted" in err
        method, path, headers, _ = hub.requests[0]
        assert method == "GET" and path == "/api/accounts?onboarding_status=active"
        assert headers["Authorization"] == f"Bearer {TOK_ADMIN}"
        assert headers["X-Workspace-Id"] == WS
        assert TOK_ADMIN not in path
    finally:
        hub.close()


def test_real_transport_refuses_a_hub_it_cannot_verify(pki, tmp_path):
    hub = TlsHub(pki, lambda p: _json([]))
    try:
        code, _, err = _real(["accounts", "list"], tmp_path, hub.url)       # no CA file
        assert code == C.EXIT_INCOMPLETE and "TLS verification failed" in err
        assert hub.requests == [] and TOK_ADMIN not in err
    finally:
        hub.close()


def test_real_transport_never_follows_a_redirect(pki, tmp_path):
    second = TlsHub(pki, lambda p: _json([]))
    first = TlsHub(pki, lambda p: (302, {"Location": second.url + "/api/accounts",
                                         "Content-Length": "0"}, b"", 0))
    try:
        code, _, err = _real(["accounts", "list"], tmp_path, first.url, ca=pki["ca.pem"])
        assert code == C.EXIT_INCOMPLETE and "redirect" in err
        assert len(first.requests) == 1 and second.requests == []
    finally:
        first.close()
        second.close()


def test_real_transport_refuses_an_answer_over_the_cap_whole(pki, tmp_path):
    big = b"[" + b"1," * (700 * 1024) + b"1]"
    for headers in ({"Content-Length": str(len(big))}, {}):     # declared, and read to the end
        hub = TlsHub(pki, lambda p, h=headers: (200, h, big, 0))
        try:
            code, out, err = _real(["accounts", "list", "--max-response-mb", "1"], tmp_path,
                                   hub.url, ca=pki["ca.pem"])
            assert code == C.EXIT_INCOMPLETE and "larger than" in err and out == ""
        finally:
            hub.close()


def test_real_transport_times_out_rather_than_waiting_forever(pki, tmp_path):
    hub = TlsHub(pki, lambda p: _json([], delay=2))
    try:
        t0 = time.monotonic()
        code, _, err = _real(["accounts", "list", "--timeout", "0.3"], tmp_path, hub.url,
                             ca=pki["ca.pem"])
        assert code == C.EXIT_INCOMPLETE and "timed out" in err
        assert time.monotonic() - t0 < 2
    finally:
        hub.close()


@pytest.mark.parametrize("phase", ["headers", "body"])
def test_max_time_bounds_the_whole_request_against_a_drip_feed(pki, tmp_path, phase):
    """Review finding: the deadline was checked only between body reads, so a peer sending
    a byte per socket timeout (headers, or a body read that waits for 64 KiB) held the CLI
    far past --max-time. Each drip here is faster than --timeout."""
    def drip(wfile):
        if phase == "headers":
            wfile.write(b"HTTP/1.1 200 OK\r\n")
            for _ in range(40):
                wfile.write(b"X-Slow: a\r\n")
                wfile.flush()
                time.sleep(0.2)
        else:
            wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[")
            for _ in range(40):
                wfile.write(b"1,")
                wfile.flush()
                time.sleep(0.2)
    hub = TlsHub(pki, lambda p: drip)
    try:
        t0 = time.monotonic()
        code, out, err = _real(["accounts", "list", "--timeout", "1", "--max-time", "1.5"],
                               tmp_path, hub.url, ca=pki["ca.pem"])
        elapsed = time.monotonic() - t0
        assert code == C.EXIT_INCOMPLETE and "--max-time" in err and out == "", err
        assert elapsed < 4, elapsed
    finally:
        hub.close()


def test_the_transport_itself_refuses_http():
    with pytest.raises(C.TransportError):
        C._default_request("GET", "http://127.0.0.1:9/api/accounts", {}, None, cafile=None,
                           client_cert=None, timeout=1, max_time=1, max_bytes=10)


# ═══════════════════════════════════════════════════════════════════════════════
#  The record: D26
# ═══════════════════════════════════════════════════════════════════════════════
def test_d26_records_the_missing_api_token_and_the_cli_invents_no_auth_scheme():
    doc = open(os.path.join(ROOT, "docs", "DECISIONS.md"), encoding="utf-8").read()
    head = re.search(r"^## D26 .*$", doc, re.M)
    assert head and "—" in head.group(0) and "OPEN" in head.group(0)
    table = doc.split("## Status at a glance")[1].split("\n\n")[1]
    assert "**D26**" in table
    # the credential headers the CLI can send are exactly the two the deployments accept:
    # the proxy's token (a configurable header) and the local session cookie
    src = open(os.path.join(ROOT, "engine", "cnapp_ctl.py"), encoding="utf-8").read()
    assert 'auth["Cookie"] = f"{SESSION_COOKIE}={session}"' in src
    assert "auth[str(header)]" in src
    tree = ast.parse(src)
    writes = [n for n in ast.walk(tree) if isinstance(n, ast.Subscript)
              and isinstance(n.ctx, ast.Store) and isinstance(n.value, ast.Name)
              and n.value.id == "auth"]
    assert len(writes) == 2, "a third credential header is a new auth scheme: record it in D26"
