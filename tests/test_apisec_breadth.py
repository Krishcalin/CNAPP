"""API security BREADTH beyond API Gateway: AppSync (GraphQL), Lambda Function URLs, and
ALB listener authentication.

Pins the pure auth-posture analyzers and their L7 wiring â€” each surface conditions its
internet edge (authenticated => conditional) and raises an open-door finding identically to
API Gateway, so an unauthenticated GraphQL endpoint / anonymous Function URL / no-auth ALB
is a real door on the attack-path graph, not an unmodelled gap. Offline (fake clients)."""
import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_apisec as A
from test_phase7_l7 import _l7_scanner, _pager, _alb, _elbv2_client, PUB_SG, LB_ARN


def _conditioned(g, src, dst):
    e = next((e for e in g.out_edges(src) if e["dst"] == dst), None)
    assert e is not None, f"no edge {src} -> {dst}"
    return e["props"].get("conditioned")


# â”€â”€ pure posture: AppSync â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def test_appsync_api_key_only_is_open_door():
    p = A.appsync_auth_posture("API_KEY", [])
    assert p["authless"] is True and p["posture"] == "api-key-only"
    assert A.internet_edge_conditioned(p) is False


def test_appsync_iam_is_authenticated():
    p = A.appsync_auth_posture("AWS_IAM", [])
    assert p["authless"] is False and p["posture"] == "authenticated"
    assert A.internet_edge_conditioned(p) is True


def test_appsync_api_key_with_strong_additional_is_authenticated():
    p = A.appsync_auth_posture("API_KEY", [{"authenticationType": "AMAZON_COGNITO_USER_POOLS"}])
    assert p["posture"] == "authenticated" and p["authless"] is False


def test_appsync_unknown_when_empty():
    assert A.appsync_auth_posture(None, [])["posture"] == "unknown"


# â”€â”€ pure posture: Lambda Function URL â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def test_function_url_none_is_authless():
    p = A.function_url_posture("NONE")
    assert p["authless"] is True and A.internet_edge_conditioned(p) is False


def test_function_url_iam_is_conditional():
    p = A.function_url_posture("AWS_IAM")
    assert p["authless"] is False and A.internet_edge_conditioned(p) is True


# â”€â”€ pure posture: ALB listener auth â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def test_alb_oidc_listener_is_authenticated():
    p = A.alb_auth_posture([{"Protocol": "HTTPS", "Port": 443,
                             "DefaultActions": [{"Type": "authenticate-oidc"}, {"Type": "forward"}]}])
    assert p["posture"] == "authenticated" and p["authless"] is False


def test_alb_plain_forward_is_open_door():
    p = A.alb_auth_posture([{"Protocol": "HTTPS", "Port": 443, "DefaultActions": [{"Type": "forward"}]}])
    assert p["authless"] is True and p["posture"] == "unauthenticated"


def test_alb_tcp_nlb_listener_skipped_as_unknown():
    p = A.alb_auth_posture([{"Protocol": "TCP", "Port": 443, "DefaultActions": [{"Type": "forward"}]}])
    assert p["posture"] == "unknown"


# â”€â”€ wiring: AppSync L7 surface â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def _appsync_client(apis):
    c = MagicMock()
    c.get_paginator.return_value = _pager("graphqlApis", apis)
    return c


def test_l7_appsync_api_key_only_raises_finding_and_open_edge():
    s, g = _l7_scanner()
    s._clients["appsync:us-east-1"] = _appsync_client([
        {"apiId": "gql1", "name": "shop", "authenticationType": "API_KEY",
         "uris": {"GRAPHQL": "https://gql1.appsync-api.us-east-1.amazonaws.com/graphql"}}])
    assert s._l7_appsync(g, "internet")
    node = g.node("appsync/gql1")
    assert node and node["kind"] == "ApiGateway" and node["props"]["protocol"] == "GraphQL"
    assert node["props"]["auth_posture"] == "api-key-only"
    assert _conditioned(g, "internet", "appsync/gql1") is False
    assert "FAIL" in {r.status for r in s.results if r.check_id == "APIGW-05"}


def test_l7_appsync_iam_is_conditional_no_finding():
    s, g = _l7_scanner()
    s._clients["appsync:us-east-1"] = _appsync_client([
        {"apiId": "gql2", "name": "admin", "authenticationType": "AWS_IAM"}])
    s._l7_appsync(g, "internet")
    assert _conditioned(g, "internet", "appsync/gql2") is True
    assert not any(r.check_id == "APIGW-05" and r.status == "FAIL" for r in s.results)


def test_l7_appsync_private_visibility_skipped():
    s, g = _l7_scanner()
    s._clients["appsync:us-east-1"] = _appsync_client([
        {"apiId": "gql3", "name": "internal", "authenticationType": "API_KEY", "visibility": "PRIVATE"}])
    assert not s._l7_appsync(g, "internet")
    assert g.node("appsync/gql3") is None


# â”€â”€ wiring: Lambda Function URL on the graph â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def _lambda_client(auth_type, has_url=True):
    c = MagicMock()
    c.get_paginator.return_value = _pager("Functions", [
        {"FunctionName": "fn1", "FunctionArn": "arn:aws:lambda:us-east-1:111:function:fn1"}])
    if has_url:
        c.get_function_url_config.return_value = {"AuthType": auth_type}
    else:
        c.get_function_url_config.side_effect = Exception("ResourceNotFoundException")
    return c


def test_l7_lambda_url_none_is_open_internet_entry():
    s, g = _l7_scanner()
    s._clients["lambda:us-east-1"] = _lambda_client("NONE")
    assert s._l7_lambda_urls(g, "internet")
    arn = "arn:aws:lambda:us-east-1:111:function:fn1"
    assert g.node(arn) and g.node(arn)["kind"] == "LambdaFunction"
    assert _conditioned(g, "internet", arn) is False


def test_l7_lambda_url_iam_is_conditional():
    s, g = _l7_scanner()
    s._clients["lambda:us-east-1"] = _lambda_client("AWS_IAM")
    s._l7_lambda_urls(g, "internet")
    assert _conditioned(g, "internet", "arn:aws:lambda:us-east-1:111:function:fn1") is True


def test_l7_lambda_no_url_adds_no_edge():
    s, g = _l7_scanner()
    s._clients["lambda:us-east-1"] = _lambda_client("NONE", has_url=False)
    assert not s._l7_lambda_urls(g, "internet")
    assert not g.out_edges("internet")


# â”€â”€ wiring: ALB edge authentication â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def test_l7_elbv2_oidc_alb_conditions_the_edge():
    s, g = _l7_scanner()
    listeners = [{"Port": 443, "Protocol": "HTTPS",
                  "DefaultActions": [{"Type": "authenticate-oidc"}, {"Type": "forward"}]}]
    s._clients["elbv2:us-east-1"] = _elbv2_client([_alb()], listeners=listeners)
    s._l7_elbv2(g, "internet", PUB_SG, {}, set(), {})
    node = g.node(f"lb/{LB_ARN}")
    assert node["props"]["auth_posture"] == "authenticated" and node["props"]["authless"] is False
    assert _conditioned(g, "internet", f"lb/{LB_ARN}") is True


def test_l7_elbv2_plain_alb_is_open_door():
    s, g = _l7_scanner()
    listeners = [{"Port": 443, "Protocol": "HTTPS", "DefaultActions": [{"Type": "forward"}]}]
    s._clients["elbv2:us-east-1"] = _elbv2_client([_alb()], listeners=listeners)
    s._l7_elbv2(g, "internet", PUB_SG, {}, set(), {})
    node = g.node(f"lb/{LB_ARN}")
    assert node["props"]["authless"] is True
    assert _conditioned(g, "internet", f"lb/{LB_ARN}") is False
