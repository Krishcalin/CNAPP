#!/usr/bin/env python3
"""aws_apisec.py — API security posture: is an internet-facing API authenticated?

OverWatch already discovers API Gateway v1/v2 as ``ApiGateway`` graph nodes with an
``internet --EXPOSED_TO--> api --TARGETS--> backend`` shape. What it did NOT capture is the
one fact that decides whether that shape is an open front door: the AUTHORIZATION posture of
the API's methods / routes. A public API all of whose routes require auth (IAM / JWT /
Cognito) is a conditional entry — the attacker needs credentials; a public API with a route
whose ``authorizationType`` is ``NONE`` is an UNAUTHENTICATED internet path straight to its
backend.

This module turns the already-fetched API-Gateway config (REST method summaries / HTTP
routes) into an auth-posture verdict used to (a) annotate the node, (b) gate the internet
entry edge — authenticated ⇒ ``conditioned`` so the path scorer treats it as conditional —
and (c) raise a finding for an exposed unauthenticated route.

PURE and boto3-free: config dicts in, a verdict dict out. An API key alone is treated as
weak (not strong auth): a method that is ``NONE`` + no key is open; ``NONE`` + key-required
is flagged weak but not "unauthenticated".
"""
from __future__ import annotations

from typing import Dict, List, Optional


def _posture(authless: bool, modes: set, count: int) -> str:
    if count == 0:
        return "unknown"
    has_auth = any(m and m != "NONE" for m in modes)
    if authless and has_auth:
        return "mixed"
    return "unauthenticated" if authless else "authenticated"


def rest_auth_posture(resources: Optional[List[dict]], authorizers: Optional[List[dict]] = None) -> dict:
    """Auth posture of a REST API from ``get_resources(embed=['methods'])`` items. Each
    resource carries ``resourceMethods: {HTTP: {authorizationType, apiKeyRequired}}``.
    A method is OPEN when authorizationType is NONE and no API key is required."""
    modes: set = set()
    open_methods: List[str] = []
    count = 0
    key_used = False
    authless = False
    for r in resources or []:
        rm = r.get("resourceMethods") or {}
        path = r.get("path") or r.get("pathPart") or ""
        for httpm, m in rm.items():
            if not isinstance(m, dict):
                continue
            count += 1
            at = (m.get("authorizationType") or "NONE").upper()
            modes.add(at)
            key = bool(m.get("apiKeyRequired"))
            if key:
                key_used = True
            if at == "NONE" and not key:
                authless = True
                open_methods.append(f"{httpm} {path}".strip())
    return {"authless": authless, "auth_modes": sorted(modes), "open_methods": open_methods[:20],
            "method_count": count, "api_key_used": key_used,
            "authorizer_count": len(authorizers or []), "posture": _posture(authless, modes, count)}


def http_auth_posture(routes: Optional[List[dict]], authorizers: Optional[List[dict]] = None) -> dict:
    """Auth posture of an HTTP/WebSocket API from ``get_routes`` Items. A route is OPEN when
    its ``AuthorizationType`` is NONE (v2 has no per-route API key)."""
    modes: set = set()
    open_routes: List[str] = []
    count = 0
    authless = False
    for rt in routes or []:
        if not isinstance(rt, dict):
            continue
        count += 1
        at = (rt.get("AuthorizationType") or "NONE").upper()
        modes.add(at)
        if at == "NONE":
            authless = True
            open_routes.append(rt.get("RouteKey") or "")
    return {"authless": authless, "auth_modes": sorted(modes), "open_routes": open_routes[:20],
            "route_count": count, "authorizer_count": len(authorizers or []),
            "posture": _posture(authless, modes, count)}


def node_props(posture: dict) -> dict:
    """The subset of a posture verdict stamped onto the ApiGateway graph node."""
    return {"authless": bool(posture.get("authless")),
            "auth_posture": posture.get("posture", "unknown"),
            "open_routes": posture.get("open_routes") or posture.get("open_methods") or []}


def internet_edge_conditioned(posture: dict) -> bool:
    """Whether the internet→API EXPOSED_TO edge should be CONDITIONED (not a free entry).
    Authenticated APIs are conditional (creds required); an unauthenticated or unknown
    posture stays unconditional so a real open door is never hidden."""
    return posture.get("posture") == "authenticated"
