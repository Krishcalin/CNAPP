"""Parity plan P6.1 / P6.2 through the hub: the OpenAPI lane on the existing ingest route,
the /accounts/{id}/apis, /scopes/{uid}/apis and /org/apis views, and the schema v39
``api_specs`` table.

A spec is stored REDUCED and judged on READ, so the order of events does not matter: a
spec posted before its API was ever scanned is unmatched until a scan finds the API, and
then it is bound without being posted again.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import cnapp_api_inventory as INV                            # noqa: E402
from engine import cnapp_openapi as O                                    # noqa: E402
from hub import cnapp_api                                                # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService       # noqa: E402
from store import aws_state, aws_state_dialect                           # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI,
                                reason="fastapi not installed (deploy-time dep)")

ACCT = "111122223333"
LATER = "444455556666"
HOST = "pets.example.com"


def _entry(eid="apigw/abc", host=HOST, exposure="public"):
    return INV.entry(provider="aws", entry_id=eid, kind="aws.apigateway.rest", name="pets",
                     hosts=[INV.host_entry(host)], exposure=exposure, auth=["iam", "none"],
                     routes=["GET /pets", "POST /pets"], unauthenticated_routes=["POST /pets"],
                     graph_node=eid)


def _payload(acct, entries):
    return {"account": acct, "graph_full": None, "attack_paths": [], "finding_catalog": [],
            "results": [], "summary": {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0},
            "api_inventory": INV.inventory(entries, provider="aws")}


def spec(host=HOST):
    return {"openapi": "3.0.3", "info": {"title": "Pets", "version": "2"},
            "servers": [{"url": f"https://{host}"}],
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
            "security": [{"bearer": []}],
            "paths": {"/pets": {"get": {"security": []}, "post": {}},
                      "/search": {"get": {"parameters": [{"name": "ssn", "in": "query"}]}}}}


@pytest.fixture()
def hub():
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    results.put(ACCT, _payload(ACCT, [_entry()]))
    for a in (ACCT, LATER):
        reg.upsert_account(a, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
        reg.set_onboarding_status(a, "active", 1000)
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        clock=lambda: 5000)
    TestClient = pytest.importorskip("fastapi.testclient").TestClient

    def client(role="admin"):
        return TestClient(cnapp_api.create_app(svc, current_role=lambda: role))
    return svc, results, client


def test_an_openapi_spec_goes_through_the_existing_ingest_route(hub):
    svc, _results, client = hub
    r = client().post(f"/accounts/{ACCT}/ingest", json={"doc": spec()})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["lane"] == "apispec" and body["mapping_status"] == "bound"
    assert body["entry_id"] == "apigw/abc" and body["resolved_node"] == "apigw/abc"
    rules = {f["rule"]: f for f in body["findings"]}
    assert rules["OAS-01"]["severity"] == "HIGH"          # a public API, an open operation
    assert rules["OAS-04"]["items"] == ["GET /search (ssn)"]
    assert rules["OAS-07"]["items"] == ["POST /pets"]     # the spec says bearer; the route is open


def test_the_apis_view_carries_entries_specs_and_bindings(hub):
    svc, _results, client = hub
    doc_id = client().post(f"/accounts/{ACCT}/ingest", json={"doc": spec()}).json()["doc_id"]
    for path in (f"/accounts/{ACCT}/apis", f"/scopes/{ACCT}/apis"):
        v = client("viewer").get(path).json()
        assert v["scanned"] is True and v["read"] is True
        (e,) = v["entries"]
        assert e["specs"] == [doc_id]
        assert v["spec_summary"]["bound"] == 1 and v["spec_summary"]["findings"]["OAS-01"] == 1


def test_reposting_the_same_spec_does_not_add_a_second_row(hub):
    svc, _results, client = hub
    for _ in range(2):
        client().post(f"/accounts/{ACCT}/ingest", json={"doc": spec()})
    assert len(svc.state.list_api_specs(ACCT)) == 1


def test_a_spec_posted_before_the_scan_is_bound_by_the_scan_that_finds_it(hub):
    svc, results, client = hub
    body = client().post(f"/accounts/{LATER}/ingest", json={"doc": spec("late.example.com")}).json()
    assert body["mapping_status"] == "unmatched"
    v = client("viewer").get(f"/accounts/{LATER}/apis").json()
    assert v["scanned"] is False and v["specs"][0]["binding"]["status"] == "unmatched"
    results.put(LATER, _payload(LATER, [_entry("apigw/late", "late.example.com")]))
    v = client("viewer").get(f"/accounts/{LATER}/apis").json()
    assert v["specs"][0]["binding"]["entry_id"] == "apigw/late"
    assert v["entries"][0]["specs"] == [v["specs"][0]["doc_id"]]


def test_an_oversized_spec_is_a_400_and_nothing_is_stored(hub):
    svc, _results, client = hub
    big = spec()
    big["paths"] = {f"/p{i}": {"get": {"parameters": [{"name": f"q{j}", "in": "query"}
                                                      for j in range(20)]}}
                    for i in range(O.MAX_NODES // 40)}
    r = client().post(f"/accounts/{ACCT}/ingest", json={"doc": big})
    assert r.status_code == 400 and "JSON nodes" in r.json()["detail"]
    assert svc.state.list_api_specs(ACCT) == []


def test_a_viewer_cannot_post_a_spec(hub):
    _svc, _results, client = hub
    assert client("viewer").post(f"/accounts/{ACCT}/ingest", json={"doc": spec()}).status_code == 403


def test_an_unscanned_account_with_no_specs_is_404_on_the_account_route_200_on_the_scope_route(hub):
    _svc, _results, client = hub
    assert client("viewer").get(f"/accounts/{LATER}/apis").status_code == 404
    v = client("viewer").get(f"/scopes/{LATER}/apis").json()
    assert v["scanned"] is False and v["entries"] == [] and v["read"] is False
    assert v["not_read"][0]["why"] == "no scan of this scope has completed"


def test_a_scan_without_an_inventory_says_so(hub):
    svc, results, _client = hub
    results.put(LATER, {"account": LATER, "results": []})
    v = svc.api_inventory(LATER)
    assert v["scanned"] is True and v["read"] is False
    assert "carries no API inventory" in v["not_read"][0]["why"]


def test_a_kubernetes_scope_names_the_surface_its_reader_does_not_list(hub):
    svc, results, _client = hub
    uid = "k8s.cluster.prod-eu-1"
    results.put(uid, {"account": uid, "results": []})
    v = svc.api_inventory(uid)
    assert v["provider"] == "kubernetes" and INV.KUBERNETES_NOT_READ in v["not_read"]


def test_the_org_view_tags_each_entry_with_its_scope(hub):
    _svc, _results, client = hub
    v = client("viewer").get("/org/apis").json()
    assert v["entries"][0]["scope_uid"] == ACCT and v["entries_total"] == 1
    assert v["entries_truncated"] is False and v["summary"]["issues"]["unauthenticated"] == 1


# ── schema v39 ────────────────────────────────────────────────────────────────
def test_schema_v40_creates_api_specs_on_an_open_that_lacks_it():
    """Keyed on the table's existence, like hub_health: a database stamped v39 by another
    branch's migration still gets it."""
    reg = AccountRegistry.open(":memory:")
    reg._be.raw.execute("DROP TABLE api_specs")
    assert aws_state_dialect.sqlite_needs_api_specs(reg._be.raw)
    reg._be.migrate()
    assert not aws_state_dialect.sqlite_needs_api_specs(reg._be.raw)
    assert aws_state.SCHEMA_VERSION >= 40


def test_the_postgres_twin_declares_api_specs():
    (ddl,) = [s for s in aws_state_dialect.POSTGRES_DDL
              if "CREATE TABLE IF NOT EXISTS api_specs(" in s]
    assert "ingested_epoch BIGINT NOT NULL" in ddl and "PRIMARY KEY(account, doc_id)" in ddl


# ── review 2026-11-29, CB-4: the organization view says what it does not cover ──
def test_the_org_view_names_the_scopes_it_could_not_include(hub):
    svc, results, client = hub
    v = client("viewer").get("/org/apis").json()
    # ACCT is scanned and read; LATER is active and was never scanned
    assert v["scopes_total"] == 2 and v["scopes_scanned"] == 1
    assert v["scopes_without_scan"] == [LATER] and v["scopes_without_scan_total"] == 1
    assert v["scopes_not_read"] == [] and v["not_read"] == [] and v["sources"] == []
    # a scan that carries no inventory, and one whose source read failed
    old = _payload(LATER, [])
    del old["api_inventory"]
    results.put(LATER, old)
    v = client("viewer").get("/org/apis").json()
    assert v["scopes_scanned"] == 2 and v["scopes_without_scan"] == []
    assert v["scopes_not_read"] == [LATER]
    assert [(n["scope_uid"], n["surface"]) for n in v["not_read"]] == [(LATER, "API inventory")]
    partial = _payload(LATER, [])
    partial["api_inventory"] = INV.inventory(
        [], provider="aws",
        sources=[{"source": "apigateway:GetRestApis", "read": False, "detail": "AccessDenied"},
                 {"source": "apigatewayv2:GetApis", "read": True, "detail": ""}],
        not_read=[{"surface": "AppSync", "why": "not read by this scanner"}])
    results.put(LATER, partial)
    v = client("viewer").get("/org/apis").json()
    assert v["scopes_not_read"] == []
    assert [(x["scope_uid"], x["source"]) for x in v["sources"]] == [
        (LATER, "apigateway:GetRestApis")]                 # only the failed read
    assert v["sources_total"] == 1 and v["not_read_total"] == 1
    assert v["not_read"][0] == {"surface": "AppSync", "why": "not read by this scanner",
                                "scope_uid": LATER}


def test_an_org_with_no_scanned_scope_reports_none_scanned():
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(ACCT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCT, "active", 1000)
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        clock=lambda: 5000)
    v = svc.org_api_inventory()
    assert v["scopes_scanned"] == 0 and v["scopes_total"] == 1
    assert v["scopes_without_scan"] == [ACCT] and v["entries"] == []
