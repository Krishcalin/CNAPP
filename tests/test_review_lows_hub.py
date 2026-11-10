"""Regressions for LOW findings of the 2026-11-09 adversarial review
(docs/reviews/2026-11-09-adversarial-review.md) in the hub, the worker and the ingest tier.

R-77  ``GET /org/incidents`` iterated AWS accounts only, so a GCP, Azure or Kubernetes
      incident never reached the org SOC view.
R-81  the scheduled-scan backoff documented a 24 h cap it could never reach (16 h).
R-82  ``/openapi.json``, ``/docs`` and ``/redoc`` were served to anonymous callers.
R-84  nested CycloneDX ``components[]`` were walked recursively: a deep SBOM from an
      ingest-tier token raised RecursionError out of the parser.
(R-80 is in tests/test_r80_empty_inventory.py; R-89 in tests/test_action_contract.py.)
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ingest, aws_license, aws_vex
from hub import cnapp_api, cnapp_registry, cnapp_scopes
from hub import cnapp_connectors as cc
from hub.cnapp_api import Principal
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from hub.cnapp_workspace import WorkspaceStore
from store import aws_state

A, B = "111111111111", "222222222222"


def _svc(*, scopes=True):
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws, clock=lambda: 5000,
        scopes=(cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                        now=lambda: 1000) if scopes else None))
    for w, name in (("ws-a", "Acme"), ("ws-b", "Beta")):
        ws.create_workspace(w, name=name, now_epoch=1)
    for acct, w in ((A, "ws-a"), (B, "ws-b")):
        reg.upsert_account(acct, now_epoch=1)
        reg.set_onboarding_status(acct, "active", 1)
        reg.bind_account(acct, w, now_epoch=1)
    return svc


def _client(svc, principal, *, ws=None, **kw):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal, **kw))
    if ws:
        c.headers.update({"X-Workspace-Id": ws})
    return c


def _member(ws, role="admin"):
    return Principal(subject=f"u@{ws}", memberships={ws: role})


# ═══════════════════════════════════════════════════════════════════════════════
# R-77 · every cloud's incidents reach the org SOC view, inside the workspace
# ═══════════════════════════════════════════════════════════════════════════════
def _gcp_scope(svc, workspace, org):
    conn = svc.scopes.create_connection(workspace, {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": org, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": f"org {org}",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})
    return conn["root_scope_uid"]


def _incident(svc, owner, did, score):
    svc.state.upsert_cdr_detection(owner, {
        "id": did, "source": "scc", "type": "Malware: Bad IP", "title": did,
        "severity": 7.5, "band": "High", "incident": True, "priority_score": score}, 100)


def test_r77_org_incidents_include_the_workspaces_non_aws_scopes():
    svc = _svc()
    gcp_a = _gcp_scope(svc, "ws-a", "123456789012")
    _incident(svc, A, "aws-a", 60)
    _incident(svc, gcp_a, "gcp-a", 90)
    rows = svc.org_incidents(workspace_id="ws-a")
    assert [(r["detection_id"], r["account"], r["provider"]) for r in rows] == [
        ("gcp-a", gcp_a, "gcp"), ("aws-a", A, "aws")]


def test_r77_org_incidents_never_cross_workspaces():
    svc = _svc()
    gcp_a = _gcp_scope(svc, "ws-a", "123456789012")
    gcp_b = _gcp_scope(svc, "ws-b", "210987654321")
    _incident(svc, gcp_a, "gcp-a", 90)
    _incident(svc, gcp_b, "gcp-b", 95)
    a = _client(svc, _member("ws-a", "auditor"), ws="ws-a")
    b = _client(svc, _member("ws-b", "auditor"), ws="ws-b")
    assert [r["detection_id"] for r in a.get("/org/incidents").json()] == ["gcp-a"]
    assert [r["detection_id"] for r in b.get("/org/incidents").json()] == ["gcp-b"]
    # the per-scope route agrees with the org view on who owns what
    assert a.get(f"/scopes/{gcp_b}/incidents").status_code == 404


def test_r77_an_unbound_scope_is_nobodys_in_the_org_view():
    """A scope with no bound ancestor is refused by scope_in_scope; it must not appear
    in a workspace's org view either."""
    svc = _svc()
    gcp_a = _gcp_scope(svc, "ws-a", "123456789012")
    svc.scopes._be.execute("DELETE FROM workspace_scopes WHERE scope_uid=?", (gcp_a,))
    _incident(svc, gcp_a, "orphan", 99)
    assert svc.org_incidents(workspace_id="ws-a") == []


def test_r77_without_a_scope_store_the_aws_view_is_unchanged():
    svc = _svc(scopes=False)
    _incident(svc, A, "aws-a", 60)
    assert [r["detection_id"] for r in svc.org_incidents(workspace_id="ws-a")] == ["aws-a"]


# ═══════════════════════════════════════════════════════════════════════════════
# R-81 · the backoff reaches the cap it documents
# ═══════════════════════════════════════════════════════════════════════════════
def test_r81_scheduled_scan_backoff_reaches_the_documented_24h_cap():
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(A, now_epoch=1)
    seen = []
    t = 1000
    for n in range(1, 12):
        t += 10
        reg.record_scan_job(A, f"j{n}", "error", now_epoch=t, finished_at=t, error="boom")
        seen.append(reg._error_backoff_until(A) - t)
    assert seen[0] == 900
    assert all(x <= y for x, y in zip(seen, seen[1:]))
    assert max(seen) == cnapp_registry._SCAN_RETRY_CAP == 24 * 3600
    assert seen[7] == 24 * 3600 and seen[-1] == 24 * 3600   # from the 8th failure on


# ═══════════════════════════════════════════════════════════════════════════════
# R-82 · the API docs are not public
# ═══════════════════════════════════════════════════════════════════════════════
_DOCS = ("/openapi.json", "/docs", "/redoc")


def test_r82_docs_are_off_by_default(monkeypatch):
    monkeypatch.delenv(cnapp_api.API_DOCS_ENV, raising=False)
    c = _client(_svc(), Principal())                    # anonymous: no memberships
    for path in _DOCS:
        assert c.get(path).status_code == 404, path
    member = _client(_svc(), _member("ws-a"), ws="ws-a")
    for path in _DOCS:
        assert member.get(path).status_code == 404, path


def test_r82_hosted_app_serves_no_docs_at_the_root_or_under_api(monkeypatch):
    monkeypatch.delenv(cnapp_api.API_DOCS_ENV, raising=False)
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    c = TestClient(cnapp_api.create_hosted_app(_svc(), current_principal=lambda: Principal()))
    for path in _DOCS + tuple("/api" + p for p in _DOCS):
        assert c.get(path).status_code == 404, path


def test_r82_opt_in_serves_docs_to_an_authenticated_principal_only():
    svc = _svc()
    anon = _client(svc, Principal(), api_docs=True)
    for path in _DOCS:
        assert anon.get(path).status_code == 401, path
    member = _client(svc, _member("ws-a", "auditor"), ws="ws-a", api_docs=True)
    schema = member.get("/openapi.json")
    assert schema.status_code == 200 and "/org/incidents" in schema.json()["paths"]
    assert "/openapi.json" not in schema.json()["paths"]      # the docs do not list themselves
    for path in ("/docs", "/redoc"):
        r = member.get(path)
        assert r.status_code == 200 and "openapi.json" in r.text, path


def test_r82_env_flag_is_the_operator_opt_in(monkeypatch):
    monkeypatch.setenv(cnapp_api.API_DOCS_ENV, "1")
    assert _client(_svc(), Principal()).get("/openapi.json").status_code == 401
    monkeypatch.setenv(cnapp_api.API_DOCS_ENV, "0")
    assert _client(_svc(), Principal()).get("/openapi.json").status_code == 404


# ═══════════════════════════════════════════════════════════════════════════════
# R-84 · nested SBOM structures are bounded, never a RecursionError
# ═══════════════════════════════════════════════════════════════════════════════
def _nested_cdx(depth, *, siblings=0):
    leaf = {"bom-ref": f"c{depth}", "name": f"pkg{depth}", "version": "1.0",
            "purl": f"pkg:pypi/pkg{depth}@1.0"}
    node = leaf
    for d in range(depth - 1, 0, -1):
        kids = [node] + [{"name": f"sib{d}-{i}", "version": "1"} for i in range(siblings)]
        node = {"bom-ref": f"c{d}", "name": f"pkg{d}", "version": "1.0",
                "purl": f"pkg:pypi/pkg{d}@1.0", "components": kids}
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [node]}


def _recursive_walk(components):
    """The pre-R-84 walk, as the reference for the order the iterative one must keep."""
    for c in components or []:
        if isinstance(c, dict):
            yield c
            yield from _recursive_walk(c.get("components"))


def test_r84_deep_cyclonedx_is_a_value_error_naming_the_limit():
    doc = _nested_cdx(2000)
    with pytest.raises(ValueError, match=str(aws_ingest.MAX_COMPONENT_DEPTH)):
        aws_ingest.parse_document(doc)
    doc["vulnerabilities"] = []                    # the findings lane indexes the same tree
    with pytest.raises(ValueError, match="nest deeper"):
        aws_ingest.parse_document(doc)


def test_r84_nesting_within_the_limit_walks_everything_in_the_same_order():
    doc = _nested_cdx(aws_ingest.MAX_COMPONENT_DEPTH, siblings=2)
    parsed = aws_ingest.parse_document(doc)
    want = [c["name"] for c in _recursive_walk(doc["components"])]
    assert [c.name for c in parsed.components] == want
    assert len(parsed.packages) == aws_ingest.MAX_COMPONENT_DEPTH


def test_r84_deep_csaf_product_tree_is_a_value_error():
    branch = {"category": "product_version", "name": "v",
              "product": {"product_id": "p", "name": "p"}}
    for _ in range(3000):
        branch = {"category": "vendor", "name": "x", "branches": [branch]}
    doc = {"document": {"category": "csaf_vex", "csaf_version": "2.0"},
           "product_tree": {"branches": [branch]}, "vulnerabilities": []}
    with pytest.raises(ValueError, match=str(aws_vex.MAX_BRANCH_DEPTH)):
        aws_vex._csaf_product_index(doc["product_tree"])


def test_r84_csaf_product_tree_within_the_limit_is_indexed():
    tree = {"branches": [{"name": "vendor", "branches": [
        {"name": "prod", "branches": [
            {"name": "1.0", "product": {"product_id": "p1", "product_identification_helper":
                                        {"purl": "pkg:npm/a@1.0"}}},
            None, "junk",
            {"name": "2.0", "product": {"product_id": "p2"}}]}]}]}
    assert aws_vex._csaf_product_index(tree) == {"p1": "pkg:npm/a@1.0", "p2": None}


def test_r84_deep_license_expression_is_a_value_error():
    expr = "MIT"
    for _ in range(2000):
        expr = f"GPL-2.0 OR ({expr})"
    with pytest.raises(ValueError, match=str(aws_license.MAX_EXPRESSION_DEPTH)):
        aws_license.normalize_spdx(expr)
    assert aws_license.normalize_spdx("MIT OR (Apache-2.0 AND GPL-3.0)")[0] == "MIT"


def test_r84_ingest_route_answers_a_deep_sbom_with_400():
    svc = _svc()
    c = _client(svc, _member("ws-a", "ingest"), ws="ws-a")
    r = c.post(f"/accounts/{A}/ingest", json={"doc": _nested_cdx(150)})
    assert r.status_code == 400 and "nest deeper" in r.json()["detail"]
    expr = "MIT"
    for _ in range(aws_license.MAX_EXPRESSION_DEPTH + 5):
        expr = f"GPL-2.0 OR ({expr})"
    lic = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "x", "version": "1", "purl": "pkg:pypi/x@1",
         "licenses": [{"expression": expr}]}]}
    r = c.post(f"/accounts/{A}/ingest", json={"doc": lic})
    assert r.status_code == 400 and "license expression" in json.loads(r.text)["detail"]
