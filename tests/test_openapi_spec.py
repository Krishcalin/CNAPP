"""Parity plan P6.2: OpenAPI 3.x / Swagger 2.0 ingest, spec posture, and binding a spec to
the API it describes (engine/cnapp_openapi.py, engine/cnapp_api_inventory.py).

The adversarial cases are the point of this file:
  * two APIs behind one custom domain: a spec is bound by base path or not at all;
  * a spec whose servers name two different APIs is ambiguous, never bound to the first;
  * a $ref loop, an external $ref, and a spec over every size bound;
  * a pagination ``nextToken`` in a query string is not a credential, a ``password`` is;
  * an empty ``{}`` security alternative makes an operation anonymous.

The server URLs below are TEST fixtures only; engine code holds no URL literal.
"""
from __future__ import annotations

import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ingest                                            # noqa: E402
from engine import cnapp_api_inventory as INV                            # noqa: E402
from engine import cnapp_openapi as O                                    # noqa: E402


def oas3(**over):
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "Pets", "version": "1.4.0"},
        "servers": [{"url": "https://api.example.com/v1"}],
        "components": {"securitySchemes": {
            "bearer": {"type": "http", "scheme": "bearer"},
            "queryKey": {"type": "apiKey", "in": "query", "name": "api_key"},
            "unusedOauth": {"type": "oauth2", "flows": {}}},
            "parameters": {"Pass": {"name": "password", "in": "query"}}},
        "security": [{"bearer": []}],
        "paths": {
            "/pets": {
                "get": {"operationId": "listPets", "security": [],
                        "parameters": [{"name": "nextToken", "in": "query"},
                                       {"name": "page_token", "in": "query"}]},
                "post": {"operationId": "addPet"}},
            "/pets/{petId}": {
                "parameters": [{"name": "petId", "in": "path"}],
                "get": {"operationId": "getPet", "security": [{}, {"bearer": []}]},
                "delete": {"operationId": "deletePet", "deprecated": True}},
            "/login": {"post": {"operationId": "login",
                                "parameters": [{"$ref": "#/components/parameters/Pass"}],
                                "security": [{"queryKey": []}]}},
        }}
    doc.update(over)
    return doc


def swagger(**over):
    doc = {"swagger": "2.0", "info": {"title": "Legacy", "version": "0.9"},
           "host": "legacy.example.com", "basePath": "/api", "schemes": ["http", "https"],
           "securityDefinitions": {"basic": {"type": "basic"}},
           "paths": {"/orders": {"get": {"parameters": [
               {"name": "card_number", "in": "query", "type": "string"}]}}}}
    doc.update(over)
    return doc


def entry(eid, hosts, *, exposure="public", routes=None, unauth=None):
    return INV.entry(provider="aws", entry_id=eid, kind="aws.apigateway.rest", name=eid,
                     hosts=[INV.host_entry(h, b) for h, b in hosts], exposure=exposure,
                     auth=["iam"], routes=routes, unauthenticated_routes=unauth)


# ── sniffing and the ingest lane ──────────────────────────────────────────────
def test_the_ingest_route_sniffs_openapi_and_swagger_into_their_own_lane():
    for doc, fmt in ((oas3(), "openapi"), (swagger(), "swagger")):
        assert aws_ingest.sniff_format(doc) == fmt
        parsed = aws_ingest.parse_document(doc)
        assert parsed.lane == "apispec" and parsed.source_format == fmt
        assert parsed.api_spec.operations


def test_other_lanes_are_unaffected():
    assert aws_ingest.sniff_format({"bomFormat": "CycloneDX"}) == "cyclonedx"
    assert aws_ingest.sniff_format({"openapi": "2.0"}) is None       # not 3.x
    with pytest.raises(ValueError):
        aws_ingest.parse_document({"nope": 1})


# ── parsing ───────────────────────────────────────────────────────────────────
def _ops(spec):
    return {f"{o['method']} {o['path']}": o for o in spec.operations}


def test_effective_security_follows_operation_overrides():
    ops = _ops(O.parse(oas3()))
    assert ops["GET /pets"]["auth"] == "none"            # security: [] overrides the global
    assert ops["POST /pets"]["auth"] == "required"       # inherits the global bearer
    assert ops["GET /pets/{petId}"]["auth"] == "optional"  # {} is an anonymous alternative
    assert ops["DELETE /pets/{petId}"]["deprecated"] is True


def test_sensitive_names_are_credentials_not_pagination_handles():
    ops = _ops(O.parse(oas3()))
    assert ops["GET /pets"]["sensitive_query"] == []
    assert ops["POST /login"]["sensitive_query"] == ["password"]
    assert ops["POST /login"]["api_key_query"] == ["queryKey"]


@pytest.mark.parametrize("name,want", [
    ("password", True), ("userPassword", True), ("access_token", True), ("apiKey", True),
    ("api-key", True), ("ssn", True), ("cardNumber", True), ("client_secret", True),
    ("token", True), ("auth", True),
    ("nextToken", False), ("page_token", False), ("continuationToken", False),
    ("sortKey", False), ("key", False), ("limit", False), ("passengers", False),
    ("tokenizer", False), ("pinned", False)])
def test_sensitive_name(name, want):
    assert O.sensitive_name(name) is want


def test_swagger_servers_and_schemes():
    spec = O.parse(swagger())
    assert {(s["scheme"], s["host"], s["base_path"]) for s in spec.servers} == {
        ("http", "legacy.example.com", "/api"), ("https", "legacy.example.com", "/api")}
    assert spec.schemes["basic"]["type"] == "basic"
    assert _ops(spec)["GET /orders"]["auth"] == "none"


def test_server_variables_are_substituted_and_an_unresolved_one_is_a_gap():
    spec = O.parse(oas3(servers=[
        {"url": "https://{env}.example.com", "variables": {"env": {"default": "api"}}},
        {"url": "https://{region}.example.com"}, {"url": "/relative"}]))
    hosts = [s["host"] for s in spec.servers]
    assert "api.example.com" in hosts and "" in hosts
    assert any("variable with no default" in g for g in spec.gaps)
    assert any("relative" in g for g in spec.gaps)


def test_an_external_ref_is_a_stated_gap_and_never_fetched():
    doc = oas3()
    doc["paths"]["/remote"] = {"$ref": "https://schemas.example.com/remote.yaml#/paths/x"}
    spec = O.parse(doc)
    assert any(g.startswith("external $ref") for g in spec.gaps)
    assert "GET /remote" not in _ops(spec)


def test_a_ref_cycle_is_not_followed_forever():
    doc = oas3()
    doc["components"]["parameters"] = {"A": {"$ref": "#/components/parameters/B"},
                                       "B": {"$ref": "#/components/parameters/A"}}
    doc["paths"]["/loop"] = {"get": {"parameters": [{"$ref": "#/components/parameters/A"}]}}
    doc["paths"]["/self"] = {"$ref": "#/paths/~1self"}
    spec = O.parse(doc)
    assert any("cycle" in g for g in spec.gaps)
    assert "GET /loop" in _ops(spec)


def test_an_oversized_spec_is_refused_whole():
    big = oas3()
    big["paths"] = {f"/p{i}": {"get": {"parameters": [{"name": f"q{j}", "in": "query"}
                                                      for j in range(20)]}}
                    for i in range(O.MAX_NODES // 40)}
    with pytest.raises(O.SpecError, match="JSON nodes"):
        O.parse(big)
    with pytest.raises(ValueError):                     # what the ingest route maps to 400
        aws_ingest.parse_document(big)


def test_a_spec_with_huge_strings_is_refused():
    doc = oas3(info={"title": "x" * (O.MAX_CHARS + 1), "version": "1"})
    with pytest.raises(O.SpecError, match="characters"):
        O.parse(doc)


def test_a_deeply_nested_spec_is_refused_without_recursion():
    deep = {}
    node = deep
    for _ in range(5000):
        node["x"] = {}
        node = node["x"]
    with pytest.raises(O.SpecError, match="nested"):
        O.parse(oas3(**{"x-deep": deep}))


def test_operations_past_the_cap_are_counted_and_said():
    doc = oas3(paths={f"/p{i}": {"get": {}} for i in range(O.MAX_OPERATIONS + 3)})
    red = O.parse(doc).reduced()
    assert red["operations_total"] == O.MAX_OPERATIONS + 3
    assert red["operations_truncated"] and len(red["operations"]) == O.MAX_OPERATIONS


# ── binding ───────────────────────────────────────────────────────────────────
def test_two_apis_behind_one_domain_are_told_apart_by_base_path():
    entries = [entry("apigw/a", [("api.example.com", "/v1")]),
               entry("apigw/b", [("api.example.com", "/v2")])]
    red = O.parse(oas3()).reduced()                     # server .../v1
    assert O.bind(red, entries)["entry_id"] == "apigw/a"


def test_a_shared_host_with_no_base_path_between_the_apis_is_ambiguous():
    entries = [entry("apigw/a", [("api.example.com", "")]),
               entry("apigw/b", [("api.example.com", "")])]
    b = O.bind(O.parse(oas3()).reduced(), entries)
    assert b["status"] == "ambiguous" and b["entry_id"] is None
    assert b["candidates"] == ["apigw/a", "apigw/b"]


def test_servers_naming_two_different_apis_bind_to_neither():
    entries = [entry("apigw/a", [("a.example.com", "")]),
               entry("apigw/b", [("b.example.com", "")])]
    doc = oas3(servers=[{"url": "https://a.example.com"}, {"url": "https://b.example.com"}])
    b = O.bind(O.parse(doc).reduced(), entries)
    assert b["status"] == "ambiguous" and set(b["candidates"]) == {"apigw/a", "apigw/b"}


def test_a_spec_no_api_serves_is_unmatched_with_the_reason():
    b = O.bind(O.parse(oas3()).reduced(), [entry("apigw/a", [("other.example.com", "")])])
    assert b["status"] == "unmatched" and "no API in the inventory serves" in b["notes"][0]


def test_the_operator_may_bind_by_target_resource_and_a_disagreement_is_noted():
    entries = [entry("apigw/a", [("other.example.com", "")])]
    b = O.bind(O.parse(oas3()).reduced(), entries, target="apigw/a")
    assert b["status"] == "operator" and b["entry_id"] == "apigw/a"
    assert "none of the spec's servers" in b["notes"][0]
    assert O.bind(O.parse(oas3()).reduced(), entries, target="apigw/zzz")["status"] == "unmatched"


def test_host_matching_ignores_case_default_ports_and_trailing_dots():
    assert INV.match_server("API.Example.com:443", "/v1/x", [
        entry("apigw/a", [("api.example.com.", "/v1")])])[0] == ["apigw/a"]


# ── route matching ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("method,path,route,want", [
    ("GET", "/pets/{petId}", "GET /pets/{id}", True),
    ("GET", "/pets/{petId}", "ANY /{proxy+}", True),
    ("GET", "/", "ANY /{proxy+}", False),
    ("POST", "/pets", "GET /pets", False),
    ("DELETE", "/pets/{petId}", "ANY /pets/{id}", True),
    ("GET", "/pets/{petId}", "GET /pets/mine", False),
    ("GET", "/pets/mine", "GET /pets/{id}", True),
    ("GET", "/x", "$default", True),
    ("GET", "/x", "$connect", False),
])
def test_route_matches(method, path, route, want):
    assert O.route_matches(method, path, route) is want


# ── posture ───────────────────────────────────────────────────────────────────
def _rules(rows):
    return {r["rule"]: r for r in rows}


def test_posture_on_a_public_bound_api():
    red = O.parse(oas3()).reduced()
    e = entry("apigw/a", [("api.example.com", "/v1")], routes=[
        "GET /pets", "POST /pets", "GET /pets/{id}", "DELETE /pets/{id}", "POST /login"],
        unauth=["POST /pets"])
    r = _rules(O.evaluate(red, e))
    assert r["OAS-01"]["severity"] == "HIGH" and r["OAS-01"]["count"] == 2
    assert r["OAS-02"]["items"] == ["unusedOauth"]
    assert r["OAS-03"]["count"] == 1 and r["OAS-04"]["count"] == 1
    assert r["OAS-05"]["status"] == "FAIL" and r["OAS-05"]["items"] == ["DELETE /pets/{petId}"]
    # the spec says POST /pets needs a bearer token; the deployed route takes anyone
    assert r["OAS-07"]["items"] == ["POST /pets"] and r["OAS-07"]["severity"] == "HIGH"
    assert "OAS-06" not in r


def test_severity_follows_what_the_binding_establishes():
    red = O.parse(oas3()).reduced()
    assert _rules(O.evaluate(red, entry("x", [], exposure="private")))["OAS-01"]["severity"] == "LOW"
    unbound = _rules(O.evaluate(red, None))
    assert unbound["OAS-01"]["severity"] == "MEDIUM"
    assert "not bound" in unbound["OAS-01"]["detail"]
    # deprecated but unbound: whether it is still routed is not established, and says so
    assert unbound["OAS-05"]["status"] == "WARN" and "not established" in unbound["OAS-05"]["detail"]
    assert "OAS-07" not in unbound


def test_a_retired_deprecated_operation_is_not_reported_as_routed():
    red = O.parse(oas3()).reduced()
    e = entry("apigw/a", [("api.example.com", "/v1")], routes=["GET /pets"], unauth=[])
    assert "OAS-05" not in _rules(O.evaluate(red, e))


def test_plain_http_servers_are_flagged_but_loopback_is_not():
    red = O.parse(swagger()).reduced()
    assert _rules(O.evaluate(red, None))["OAS-06"]["items"] == ["http://legacy.example.com/api"]
    local = O.parse(oas3(servers=[{"url": "http://localhost:8080"}])).reduced()
    assert "OAS-06" not in _rules(O.evaluate(local, None))


def test_judge_binds_then_evaluates():
    red = O.parse(oas3()).reduced()
    out = O.judge(red, [entry("apigw/a", [("api.example.com", "")])])
    assert out["binding"]["status"] == "bound" and out["exposure"] == "public"
    assert {f["rule"] for f in out["findings"]} >= {"OAS-01", "OAS-03", "OAS-04"}


# ── the inventory shape ───────────────────────────────────────────────────────
def test_every_unstated_property_carries_a_reason():
    e = INV.entry(provider="aws", entry_id="x", kind="k", name="x")
    for prop in INV.PROPERTIES:
        assert e["not_established"][prop], prop
    assert e["issues"] == []


def test_issues_count_only_established_facts():
    e = INV.entry(provider="aws", entry_id="x", kind="k", name="x", exposure="private",
                  waf=False, throttling=None, unauthenticated_routes=["GET /"])
    assert e["issues"] == []                     # private: an open route is not exposure
    pub = INV.entry(provider="aws", entry_id="x", kind="k", name="x", exposure="public",
                    waf=False, throttling=False, unauthenticated_routes=["GET /"],
                    tls_policy="TLS_1_0", tls_weak=True, access_logging=False)
    assert set(pub["issues"]) == {"unauthenticated", "no_waf", "no_throttling", "weak_tls",
                                  "no_access_logging"}


def test_routes_are_capped_and_say_so():
    e = INV.entry(provider="aws", entry_id="x", kind="k", name="x",
                  routes=[f"GET /r{i}" for i in range(INV.ROUTE_CAP + 5)])
    assert e["routes"]["total"] == INV.ROUTE_CAP + 5 and e["routes"]["truncated"]
    assert len(e["routes"]["items"]) == INV.ROUTE_CAP


def test_a_truncated_route_list_cannot_prove_a_deprecated_operation_retired():
    red = O.parse(oas3()).reduced()
    e = INV.entry(provider="aws", entry_id="apigw/a", kind="k", name="a", exposure="public",
                  hosts=[INV.host_entry("api.example.com")],
                  routes=[f"GET /r{i}" for i in range(INV.ROUTE_CAP + 5)])
    row = _rules(O.evaluate(red, e))["OAS-05"]
    assert row["status"] == "WARN" and "more routes" in row["detail"]


def test_an_unknown_exposure_or_auth_mode_is_refused():
    with pytest.raises(ValueError):
        INV.entry(provider="aws", entry_id="x", kind="k", name="x", exposure="internet")
    with pytest.raises(ValueError):
        INV.entry(provider="aws", entry_id="x", kind="k", name="x", auth=["password"])


def test_the_reduced_spec_is_what_storage_needs_and_no_more():
    red = O.parse(copy.deepcopy(oas3())).reduced()
    assert set(red) == {"format", "title", "version", "servers", "schemes", "applied_schemes",
                        "operations", "operations_total", "operations_truncated", "gaps"}
    assert set(red["operations"][0]) == {"method", "path", "operation_id", "deprecated",
                                         "auth", "schemes", "sensitive_query", "api_key_query"}


def test_a_scheme_applied_only_past_the_operation_cap_is_not_called_unused():
    paths = {f"/p{i}": {"get": {}} for i in range(O.MAX_OPERATIONS)}
    paths["/zz-last"] = {"get": {"security": [{"late": []}]}}
    doc = oas3(paths=paths, security=[])
    doc["components"]["securitySchemes"] = {"late": {"type": "http", "scheme": "bearer"}}
    red = O.parse(doc).reduced()
    assert red["operations_truncated"] and "late" in red["applied_schemes"]
    assert "OAS-02" not in _rules(O.evaluate(red, None))


def test_one_very_wide_array_is_refused_before_it_is_walked():
    doc = oas3(**{"x-wide": list(range(O.MAX_NODES + 10))})
    nodes, _chars, _depth = O.measure(doc)
    assert nodes > O.MAX_NODES
    with pytest.raises(O.SpecError):
        O.parse(doc)
