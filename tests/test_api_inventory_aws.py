"""Parity plan P6.1 on AWS: the API inventory, its backend edges, and APIGW-06/07/08.

An estate scanned end to end through the botocore-model fake (tests/_fake_aws.py): one
public REST API whose three methods reach three Lambda functions with three different
credentials (none, an API key, IAM), one HTTP API, a private REST API, a custom domain on
TLS 1.0, and roles that escalate to admin. It pins:

  * the graph: ``apigw -TARGETS-> function -HAS_ROLE-> role`` with the edge conditioned
    exactly when no open route reaches the function, so the shared path engine ranks the
    unauthenticated route to admin and caps the authenticated one;
  * APIGW-06 (REST throttling), APIGW-07 (TLS 1.0 policy), APIGW-08 (API key as the only
    credential on a backend that reaches admin) as findings that actually fire;
  * the inventory entry for each API, and that nothing not read is reported as false.
"""
from __future__ import annotations

import contextlib
import io
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from _fake_aws import ClientErrorSpec, FakeSession          # noqa: E402
from engine import aws_apisec as A                          # noqa: E402
from engine import cnapp_api_inventory as INV               # noqa: E402

ACCT = "123456789012"
R = "us-east-1"


def _fn(name):
    return f"arn:aws:lambda:{R}:{ACCT}:function:{name}"


def _role(name):
    return f"arn:aws:iam::{ACCT}:role/{name}"


_LAMBDA_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole"}]}
_ESCALATE = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"}]}
_HARMLESS = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Action": "logs:CreateLogStream", "Resource": "*"}]}


def _role_detail(name, doc):
    return {"Path": "/", "RoleName": name, "RoleId": f"AROA{name.upper().replace('-', '')}",
            "Arn": _role(name), "AssumeRolePolicyDocument": _LAMBDA_TRUST,
            "InstanceProfileList": [], "AttachedManagedPolicies": [], "Tags": [],
            "RolePolicyList": [{"PolicyName": "inline", "PolicyDocument": doc}],
            "RoleLastUsed": {}}


def _invoke(fn):
    return (f"arn:aws:apigateway:{R}:lambda:path/2015-03-31/functions/{_fn(fn)}"
            f"/invocations")


_REST = {"id": "abc123", "name": "pets", "endpointConfiguration": {"types": ["REGIONAL"]}}
_PRIVATE = {"id": "prv456", "name": "internal", "endpointConfiguration": {"types": ["PRIVATE"]}}


def _resources(**kw):
    if kw.get("restApiId") != "abc123":
        return {"items": []}
    return {"items": [
        {"id": "r0", "path": "/"},
        {"id": "r1", "path": "/pets", "resourceMethods": {"GET": {
            "httpMethod": "GET", "authorizationType": "NONE", "apiKeyRequired": False,
            "methodIntegration": {"type": "AWS_PROXY", "uri": _invoke("open-fn")}}}},
        {"id": "r2", "path": "/orders", "resourceMethods": {"POST": {
            "httpMethod": "POST", "authorizationType": "NONE", "apiKeyRequired": True,
            # an alias-qualified invoke ARN must still join the unqualified function node
            "methodIntegration": {"type": "AWS_PROXY",
                                  "uri": _invoke("key-fn") .replace("key-fn/", "key-fn:live/")}}}},
        {"id": "r3", "path": "/admin", "resourceMethods": {"GET": {
            "httpMethod": "GET", "authorizationType": "AWS_IAM", "apiKeyRequired": False,
            "methodIntegration": {"type": "AWS_PROXY", "uri": _invoke("iam-fn")}}}},
    ]}


def estate(overrides=None):
    e = {
        ("sts", "GetCallerIdentity"): {"Account": ACCT, "Arn": f"arn:aws:iam::{ACCT}:user/t",
                                       "UserId": "AIDATEST"},
        ("iam", "GetAccountAuthorizationDetails"): {
            "UserDetailList": [], "GroupDetailList": [], "Policies": [], "IsTruncated": False,
            "RoleDetailList": [_role_detail("open-fn-role", _ESCALATE),
                               _role_detail("key-fn-role", _ESCALATE),
                               _role_detail("iam-fn-role", _HARMLESS)]},
        ("apigateway", "GetRestApis"): {"items": [_REST, _PRIVATE]},
        ("apigateway", "GetResources"): _resources,
        ("apigateway", "GetAuthorizers"): {"items": []},
        ("apigateway", "GetStages"): {"item": [{"stageName": "prod", "methodSettings": {}}]},
        ("apigateway", "GetUsagePlans"): {"items": []},
        ("apigateway", "GetDomainNames"): {"items": [
            {"domainName": "api.example.com", "securityPolicy": "TLS_1_0"},
            {"domainName": "modern.example.com", "securityPolicy": "TLS_1_2"}]},
        ("apigateway", "GetBasePathMappings"): lambda **kw: {"items": [
            {"basePath": "(none)", "restApiId": "abc123", "stage": "prod"}]
            if kw.get("domainName") == "api.example.com" else []},
        ("apigatewayv2", "GetApis"): {"Items": [{
            "ApiId": "h1", "Name": "web", "ProtocolType": "HTTP",
            "ApiEndpoint": f"https://h1.execute-api.{R}.amazonaws.com"}]},
        ("apigatewayv2", "GetRoutes"): {"Items": [
            {"RouteKey": "GET /items", "AuthorizationType": "NONE",
             "Target": "integrations/i1"},
            {"RouteKey": "POST /items", "AuthorizationType": "JWT",
             "Target": "integrations/i2"}]},
        ("apigatewayv2", "GetIntegrations"): {"Items": [
            {"IntegrationId": "i1", "IntegrationType": "AWS_PROXY",
             "IntegrationUri": _fn("open-fn")},
            {"IntegrationId": "i2", "IntegrationType": "AWS_PROXY",
             "IntegrationUri": _fn("iam-fn")}]},
        ("apigatewayv2", "GetStages"): {"Items": [{
            "StageName": "$default", "DefaultRouteSettings": {"ThrottlingRateLimit": 50.0},
            "AccessLogSettings": {"DestinationArn": "arn:aws:logs:us-east-1:1:log-group:x"}}]},
        ("lambda", "ListFunctions"): {"Functions": [
            {"FunctionName": n, "FunctionArn": _fn(n), "Role": _role(f"{n}-role")}
            for n in ("open-fn", "key-fn", "iam-fn")]},
        ("lambda", "GetFunctionUrlConfig"): ClientErrorSpec("ResourceNotFoundException"),
    }
    e.update(overrides or {})
    return e


SECTIONS = ["APIGATEWAY", "APIGATEWAYV2", "IAMPRIVESC", "EXPOSURE", "CORRELATE"]


def scan(e=None, sections=SECTIONS):
    from engine import aws_live_scanner as L
    from test_aws_golden_parity import frozen_clock
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s = L.AWSLiveScanner(region=R, session=FakeSession(e or estate()), sections=sections)
        s.run()
    return s


@pytest.fixture(scope="module")
def scanned():
    return scan()


def _rows(s, cid):
    return [r for r in s.results if r.check_id == cid]


# ── the graph: through the API to the function and its role ───────────────────
def test_each_route_reaches_its_function_with_the_routes_weakest_credential(scanned):
    g = scanned.graph
    edges = {e["dst"]: e["props"] for e in g.out_edges("apigw/abc123", {"TARGETS"})}
    assert set(edges) == {_fn("open-fn"), _fn("key-fn"), _fn("iam-fn")}
    assert edges[_fn("open-fn")]["auth"] == "none" and not edges[_fn("open-fn")]["conditioned"]
    assert edges[_fn("key-fn")]["auth"] == "api_key" and edges[_fn("key-fn")]["conditioned"]
    assert edges[_fn("iam-fn")]["auth"] == "authenticated" and edges[_fn("iam-fn")]["conditioned"]


def test_a_function_an_api_reaches_is_joined_to_its_execution_role(scanned):
    g = scanned.graph
    for n in ("open-fn", "key-fn", "iam-fn"):
        roles = [e["dst"] for e in g.out_edges(_fn(n), {"HAS_ROLE"})]
        assert roles == [_role(f"{n}-role")], n


def test_an_http_api_route_reaches_its_integrations_function(scanned):
    edges = {e["dst"]: e["props"] for e in scanned.graph.out_edges("apigwv2/h1", {"TARGETS"})}
    assert edges[_fn("open-fn")]["conditioned"] is False
    assert edges[_fn("iam-fn")]["conditioned"] is True


def test_the_engine_ranks_the_open_route_to_admin_and_caps_the_key_route(scanned):
    paths = [p for p in scanned.attack_paths if "apigw/abc123" in p.nodes]
    via = {p.nodes[2]: p for p in paths if len(p.nodes) > 2}
    assert _fn("open-fn") in via and via[_fn("open-fn")].terminal_kind == "admin"
    assert via[_fn("open-fn")].conditioned is False and via[_fn("open-fn")].severity == "CRITICAL"
    # the key-only route is a conditioned entry: ranked, but capped
    assert via[_fn("key-fn")].conditioned is True and via[_fn("key-fn")].score <= 55
    # iam-fn's role reaches nothing
    assert _fn("iam-fn") not in via


def test_a_private_api_is_not_on_the_internet(scanned):
    assert scanned.graph.node("apigw/prv456") is None


# ── the three checks ──────────────────────────────────────────────────────────
def test_apigw_06_fails_an_unthrottled_public_stage_and_skips_a_private_one(scanned):
    rows = {r.resource: r for r in _rows(scanned, "APIGW-06")}
    assert rows["pets/prod"].status == "FAIL" and rows["pets/prod"].severity == "LOW"
    assert rows["internal/prod"].status == "INFO"


def test_apigw_06_passes_a_stage_a_usage_plan_throttles():
    s = scan(estate({("apigateway", "GetUsagePlans"): {"items": [{
        "id": "p1", "throttle": {"rateLimit": 10.0, "burstLimit": 20},
        "apiStages": [{"apiId": "abc123", "stage": "prod"}]}]}}), sections=["APIGATEWAY"])
    rows = {r.resource: r.status for r in _rows(s, "APIGW-06")}
    assert rows["pets/prod"] == "PASS"


def test_apigw_06_is_not_evaluated_when_usage_plans_are_unreadable():
    s = scan(estate({("apigateway", "GetUsagePlans"): ClientErrorSpec("AccessDeniedException")}),
             sections=["APIGATEWAY"])
    row = next(r for r in _rows(s, "APIGW-06") if r.resource == "pets/prod")
    assert row.status == "WARN" and "NOT EVALUATED" in row.message
    assert "apigateway:GetUsagePlans" in s._coverage.missing_actions


def test_apigw_07_fails_a_tls_1_0_domain_and_passes_a_tls_1_2_one(scanned):
    rows = {r.resource: r for r in _rows(scanned, "APIGW-07")}
    assert rows["api.example.com"].status == "FAIL"
    assert rows["api.example.com"].severity == "MEDIUM"
    assert rows["modern.example.com"].status == "PASS"


def test_apigw_07_reads_the_rest_apis_own_policy():
    rest = dict(_REST, securityPolicy="TLS_1_0")
    s = scan(estate({("apigateway", "GetRestApis"): {"items": [rest]}}),
             sections=["APIGATEWAY"])
    assert ("pets", "FAIL") in {(r.resource, r.status) for r in _rows(s, "APIGW-07")}


def test_apigw_08_fails_a_key_only_method_whose_backend_reaches_admin(scanned):
    (row,) = _rows(scanned, "APIGW-08")
    assert row.status == "FAIL" and row.severity == "HIGH"
    assert "POST /orders" in row.message and "admin" in row.message


def test_apigw_08_passes_when_the_key_only_backend_reaches_nothing():
    e = estate()
    e[("iam", "GetAccountAuthorizationDetails")]["RoleDetailList"][1] = \
        _role_detail("key-fn-role", _HARMLESS)
    (row,) = _rows(scan(e), "APIGW-08")
    assert row.status == "PASS"


def test_apigw_08_cannot_pass_a_backend_it_could_not_resolve():
    """A function the scan never listed has no role edge: what it reaches is unknown."""
    e = estate({("lambda", "ListFunctions"): {"Functions": []}})
    (row,) = _rows(scan(e), "APIGW-08")
    assert row.status == "WARN" and "not established" in row.message


# ── the inventory ─────────────────────────────────────────────────────────────
def test_the_rest_entry_states_what_was_read(scanned):
    inv = scanned.api_inventory
    e = {x["entry_id"]: x for x in inv["entries"]}["apigw/abc123"]
    assert e["exposure"] == "public" and e["kind"] == "aws.apigateway.rest"
    assert e["unauthenticated_routes"]["items"] == ["GET /pets"]
    assert e["api_key_only_routes"]["items"] == ["POST /orders"]
    assert e["throttling"] is False and e["waf"] is False and e["access_logging"] is False
    assert e["tls"] == {"policy": "TLS_1_0", "weak": True}
    hosts = {(h["host"], h["base_path"]) for h in e["hosts"]}
    assert ("abc123.execute-api.us-east-1.amazonaws.com", "") in hosts
    assert ("api.example.com", "") in hosts
    assert {b["node"] for b in e["backends"]} == {_fn("open-fn"), _fn("key-fn"), _fn("iam-fn")}
    assert set(e["issues"]) >= {"unauthenticated", "api_key_only", "no_throttling", "no_waf",
                                "weak_tls", "no_access_logging"}


def test_a_private_apis_unread_methods_are_not_established_not_empty(scanned):
    e = {x["entry_id"]: x for x in scanned.api_inventory["entries"]}["apigw/prv456"]
    assert e["exposure"] == "private"
    assert e["auth"] is None and "private API" in e["not_established"]["auth"]
    assert e["unauthenticated_routes"] is None


def test_the_http_entry_says_waf_is_not_supported_rather_than_absent(scanned):
    e = {x["entry_id"]: x for x in scanned.api_inventory["entries"]}["apigwv2/h1"]
    assert e["waf"] is None and "cannot be associated with AWS WAF" in e["not_established"]["waf"]
    assert e["throttling"] is True and e["access_logging"] is True
    assert e["unauthenticated_routes"]["items"] == ["GET /items"]
    assert "no_waf" not in e["issues"]


def test_the_inventory_names_the_surfaces_no_scan_reads(scanned):
    inv = scanned.api_inventory
    assert inv["not_read"] == [INV.KUBERNETES_NOT_READ]
    srcs = {s["source"]: s["read"] for s in inv["sources"]}
    assert srcs["aws.apigateway.rest"] and srcs["aws.apigatewayv2"]


def test_a_denied_listing_is_recorded_as_unread():
    s = scan(estate({("apigateway", "GetRestApis"): ClientErrorSpec("AccessDeniedException")}),
             sections=["APIGATEWAY"])
    srcs = {x["source"]: x for x in s.api_inventory["sources"]}
    assert srcs["aws.apigateway.rest"]["read"] is False


def test_the_hub_serializer_carries_the_inventory(scanned):
    from hub.cnapp_service import serialize_scanner
    out = serialize_scanner(scanned)
    assert out["api_inventory"]["summary"]["total"] == len(scanned.api_inventory["entries"])


def test_a_run_without_the_api_sections_has_no_inventory_block():
    s = scan(estate(), sections=["IAMPRIVESC"])
    assert s.api_inventory is None


# ── pure helpers ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("uri,want", [
    (_invoke("fn"), _fn("fn")),
    (_invoke("fn").replace("fn/", "fn:prod/"), _fn("fn")),
    (_fn("fn") + ":7", _fn("fn")),
    ("arn:aws-cn:lambda:cn-north-1:123456789012:function:x", None if False else
     "arn:aws-cn:lambda:cn-north-1:123456789012:function:x"),
    ("arn:aws:apigateway:us-east-1:lambda:path/functions/${stageVariables.fn}/invocations", None),
    ("", None),
])
def test_lambda_function_arn(uri, want):
    assert A.lambda_function_arn(uri) == want


def test_backend_auth_is_the_weakest_route_to_each_backend():
    rows = [{"auth": "authenticated", "backend": ("lambda", "f")},
            {"auth": "none", "backend": ("lambda", "f")},
            {"auth": "api_key", "backend": ("lambda", "g")},
            {"auth": "none", "backend": None}]
    assert A.backend_auth(rows) == {("lambda", "f"): "none", ("lambda", "g"): "api_key"}


@pytest.mark.parametrize("policy,want", [
    (None, False), ("", False),
    ('{"Statement":[{"Effect":"Allow","Principal":"*","Action":"execute-api:Invoke",'
     '"Resource":"*"}]}', False),
    ('{"Statement":[{"Effect":"Deny","Principal":"*","Action":"execute-api:Invoke",'
     '"Resource":"*","Condition":{"NotIpAddress":{"aws:SourceIp":["10.0.0.0/8"]}}}]}', True),
    ('{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Condition\\":{\\"StringEquals\\":'
     '{\\"aws:SourceVpce\\":\\"vpce-1\\"}}}]}', True),
])
def test_a_source_conditioned_resource_policy_is_recognised(policy, want):
    assert A.policy_restricts_callers(policy) is want


def test_a_source_conditioned_api_is_a_conditioned_entry_and_not_called_public():
    pol = ('{"Statement":[{"Effect":"Allow","Principal":"*","Action":"execute-api:Invoke",'
           '"Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":["203.0.113.0/24"]}}}]}')
    s = scan(estate({("apigateway", "GetRestApis"): {"items": [dict(_REST, policy=pol)]}}))
    (edge,) = [x for x in s.graph.edges("EXPOSED_TO") if x["dst"] == "apigw/abc123"]
    assert edge["props"]["conditioned"] is True
    e = {x["entry_id"]: x for x in s.api_inventory["entries"]}["apigw/abc123"]
    assert e["exposure"] is None and "aws:SourceIp" in e["not_established"]["exposure"]
    assert "unauthenticated" not in e["issues"]


@pytest.mark.parametrize("policy,weak", [
    ("TLS_1_0", True), ("TLS_1_2", False), ("SecurityPolicy_TLS13_1_3_2025_09", False),
    ("SecurityPolicy_TLS12_2018_EDGE", False), (None, None)])
def test_tls_weak(policy, weak):
    assert A.tls_weak(policy) is weak


def test_every_weak_policy_is_one_the_service_model_defines():
    """The weak set is read off the pinned botocore model: a policy name that is not in it
    would never match, and an enhanced 2025 policy must not be called weak."""
    import botocore.session
    enum = set(botocore.session.get_session().get_service_model("apigateway")
               .shape_for("SecurityPolicy").enum)
    assert A.WEAK_TLS_POLICIES <= enum
    assert {p for p in enum if A.tls_weak(p)} == {"TLS_1_0"}


# ── the adversarial review's cases ────────────────────────────────────────────
def test_a_websocket_api_is_judged_on_its_connect_route_alone():
    """$default and custom WebSocket routes carry no authorizer of their own: they run on
    the connection $connect admitted. Reading their NONE as open turned an IAM-authorized
    WebSocket API into an unauthenticated one."""
    routes = [{"RouteKey": "$connect", "AuthorizationType": "AWS_IAM", "Target": "integrations/i"},
              {"RouteKey": "$default", "AuthorizationType": "NONE", "Target": "integrations/i"},
              {"RouteKey": "sendMessage", "AuthorizationType": "NONE", "Target": "integrations/i"}]
    integ = [{"IntegrationId": "i", "IntegrationType": "AWS_PROXY", "IntegrationUri": _fn("ws")}]
    rows = A.http_routes(routes, integ)
    assert {r["auth"] for r in rows} == {"authenticated"}
    assert A.http_auth_posture(routes)["posture"] == "authenticated"
    open_ws = [dict(routes[0], AuthorizationType="NONE")] + routes[1:]
    assert A.http_auth_posture(open_ws)["posture"] == "unauthenticated"


def test_agw2_02_does_not_fail_an_iam_authorized_websocket_api():
    e = estate({
        ("apigatewayv2", "GetApis"): {"Items": [{"ApiId": "ws1", "Name": "chat",
                                                 "ProtocolType": "WEBSOCKET"}]},
        ("apigatewayv2", "GetRoutes"): {"Items": [
            {"RouteKey": "$connect", "AuthorizationType": "AWS_IAM"},
            {"RouteKey": "$default", "AuthorizationType": "NONE"}]}})
    rows = {r.status for r in _rows(scan(e, sections=["APIGATEWAYV2"]), "AGW2-02")}
    assert rows == {"PASS"}


_ACCOUNT_ONLY = ('{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::'
                 '111122223333:root"},"Action":"execute-api:Invoke","Resource":"*"}]}')


@pytest.mark.parametrize("policy,want", [
    (_ACCOUNT_ONLY, True),                                         # named principals only
    ('{"Statement":[{"Effect":"Allow","Principal":"*","Action":"execute-api:Invoke",'
     '"Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}]}', True),
    ('{"Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":"execute-api:Invoke",'
     '"Resource":"*"}]}', False),
    ('{"Statement":[{"Effect":"Deny","Principal":"*","Action":"execute-api:Invoke",'
     '"Resource":"*"}]}', True),
    ("not json at all", True),                                     # unreadable: never wide open
])
def test_a_resource_policy_that_narrows_the_callers_is_recognised(policy, want):
    assert A.policy_restricts_callers(policy) is want


def test_a_none_method_behind_a_principal_restricted_policy_is_not_called_unauthenticated():
    s = scan(estate({("apigateway", "GetRestApis"): {
        "items": [dict(_REST, policy=_ACCOUNT_ONLY)]}}))
    (row,) = _rows(s, "APIGW-05")
    assert row.status == "WARN" and "resource policy restricts" in row.message
    (edge,) = [x for x in s.graph.edges("EXPOSED_TO") if x["dst"] == "apigw/abc123"]
    assert edge["props"]["conditioned"] is True
    e = {x["entry_id"]: x for x in s.api_inventory["entries"]}["apigw/abc123"]
    assert e["exposure"] is None and "unauthenticated" not in e["issues"]


def test_an_api_with_its_default_endpoint_off_and_no_domain_is_unreachable():
    rest = dict(_REST, disableExecuteApiEndpoint=True)
    s = scan(estate({("apigateway", "GetRestApis"): {"items": [rest]},
                     ("apigateway", "GetBasePathMappings"): {"items": []}}))
    assert s.graph.node("apigw/abc123") is None
    e = {x["entry_id"]: x for x in s.api_inventory["entries"]}["apigw/abc123"]
    assert e["exposure"] == "private" and e["hosts"] == []
    assert "no endpoint serves it" in e["not_established"]["hosts"]


def test_without_the_domain_read_a_disabled_default_endpoint_is_not_established():
    rest = dict(_REST, disableExecuteApiEndpoint=True)
    s = scan(estate({("apigateway", "GetRestApis"): {"items": [rest]}}),
             sections=["IAMPRIVESC", "EXPOSURE"])
    e = {x["entry_id"]: x for x in s.api_inventory["entries"]}["apigw/abc123"]
    assert e["exposure"] is None and "custom domains" in e["not_established"]["exposure"]


def test_the_section_reads_every_page_of_rest_apis():
    """get_rest_apis answers 25 APIs a page; the section used to read the first page only,
    so an API on page two was never checked for logging, WAF, throttling or TLS."""
    second = dict(_REST, id="p2api", name="page-two")

    def pages(**kw):
        return {"items": [second]} if kw.get("position") == "t2" else \
            {"items": [_REST], "position": "t2"}
    s = scan(estate({("apigateway", "GetRestApis"): pages}), sections=["APIGATEWAY"])
    assert "page-two/prod" in {r.resource for r in _rows(s, "APIGW-06")}
