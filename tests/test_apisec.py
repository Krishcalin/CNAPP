"""API security posture: is an internet-facing API authenticated? The decision that gates
the internet→API→backend path — an unauthenticated route is an open door (unconditioned
entry + a finding); an all-authenticated API is a conditional entry; unknown stays open so a
real open door is never hidden by a failed read.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_apisec as api


# ── REST (v1) method posture ─────────────────────────────────────────────────
def _res(path, methods):
    return {"path": path, "resourceMethods": methods}


def test_rest_open_method_is_unauthenticated():
    p = api.rest_auth_posture([_res("/pets", {"GET": {"authorizationType": "NONE"}})])
    assert p["authless"] is True and p["posture"] == "unauthenticated"
    assert p["open_methods"] == ["GET /pets"]


def test_rest_all_authenticated():
    p = api.rest_auth_posture([
        _res("/pets", {"GET": {"authorizationType": "AWS_IAM"}}),
        _res("/admin", {"POST": {"authorizationType": "COGNITO_USER_POOLS"}})])
    assert p["authless"] is False and p["posture"] == "authenticated"


def test_rest_mixed():
    p = api.rest_auth_posture([
        _res("/pub", {"GET": {"authorizationType": "NONE"}}),
        _res("/priv", {"GET": {"authorizationType": "AWS_IAM"}})])
    assert p["authless"] is True and p["posture"] == "mixed"


def test_rest_api_key_only_is_weak_not_open():
    p = api.rest_auth_posture([_res("/x", {"GET": {"authorizationType": "NONE", "apiKeyRequired": True}})])
    assert p["authless"] is False and p["api_key_used"] is True
    assert p["posture"] == "authenticated"


def test_rest_empty_is_unknown():
    assert api.rest_auth_posture([])["posture"] == "unknown"
    assert api.rest_auth_posture(None)["posture"] == "unknown"


# ── HTTP (v2) route posture ──────────────────────────────────────────────────
def test_http_open_route():
    p = api.http_auth_posture([{"RouteKey": "GET /items", "AuthorizationType": "NONE"}])
    assert p["authless"] is True and p["open_routes"] == ["GET /items"]


def test_http_jwt_is_authenticated():
    p = api.http_auth_posture([{"RouteKey": "GET /items", "AuthorizationType": "JWT"}])
    assert p["authless"] is False and p["posture"] == "authenticated"


def test_http_default_authtype_is_open():
    # a route with no AuthorizationType defaults to NONE (open) — never silently "authenticated"
    p = api.http_auth_posture([{"RouteKey": "$default"}])
    assert p["authless"] is True


# ── node + edge gating ───────────────────────────────────────────────────────
def test_node_props_and_conditioning():
    authed = api.http_auth_posture([{"RouteKey": "x", "AuthorizationType": "JWT"}])
    assert api.internet_edge_conditioned(authed) is True        # authenticated → conditional entry
    np = api.node_props(authed)
    assert np["authless"] is False and np["auth_posture"] == "authenticated"

    openp = api.http_auth_posture([{"RouteKey": "x", "AuthorizationType": "NONE"}])
    assert api.internet_edge_conditioned(openp) is False        # open door → unconditioned
    unknown = api.rest_auth_posture([])
    assert api.internet_edge_conditioned(unknown) is False       # unknown never hides a door
