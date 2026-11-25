#!/usr/bin/env python3
"""aws_apisec.py — API security posture: is an internet-facing API authenticated?

MonitorCloud already discovers API Gateway v1/v2 as ``ApiGateway`` graph nodes with an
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

import json as _json
import re as _re
from typing import Dict, List, Optional, Tuple

from engine import aws_checkdef as _cd
from engine import cnapp_api_inventory as INV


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
            "open_method_count": len(open_methods),
            "method_count": count, "api_key_used": key_used,
            "authorizer_count": len(authorizers or []), "posture": _posture(authless, modes, count)}


def websocket_gate(routes: Optional[List[dict]]) -> List[dict]:
    """The routes that carry a WebSocket API's authorization. A WebSocket API authorizes
    once, on ``$connect``; every other route (``$default``, ``$disconnect``, custom keys)
    runs on the connection ``$connect`` admitted and has no authorizer of its own, so its
    ``AuthorizationType`` NONE says nothing about who may reach it (P6.1 review: reading
    those routes as open turned an IAM-authorized WebSocket API into an unauthenticated
    one). For any other API every route carries its own."""
    rts = [r for r in routes or [] if isinstance(r, dict)]
    connect = [r for r in rts if r.get("RouteKey") == "$connect"]
    return connect or rts


def http_auth_posture(routes: Optional[List[dict]], authorizers: Optional[List[dict]] = None) -> dict:
    """Auth posture of an HTTP/WebSocket API from ``get_routes`` Items. A route is OPEN when
    its ``AuthorizationType`` is NONE (v2 has no per-route API key). A WebSocket API is
    judged on its ``$connect`` route alone (``websocket_gate``)."""
    modes: set = set()
    open_routes: List[str] = []
    count = 0
    authless = False
    for rt in websocket_gate(routes):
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


# ── breadth beyond API Gateway: AppSync (GraphQL), Lambda Function URLs, ALB ──────
# The same auth-posture verdict shape (authless / auth_modes / posture / open_routes) so all
# four L7 API surfaces condition their internet edge and raise an open-door finding identically.
_APPSYNC_STRONG = {"AWS_IAM", "AMAZON_COGNITO_USER_POOLS", "OPENID_CONNECT", "AWS_LAMBDA"}


def appsync_auth_posture(default_auth: Optional[str],
                         additional_auths: Optional[List] = None) -> dict:
    """Auth posture of an AppSync GraphQL API from its ``authenticationType`` +
    ``additionalAuthenticationProviders``. API_KEY is a static shared secret (an open door to
    the whole schema); AWS_IAM / Cognito / OIDC / Lambda are real identity. An API that offers
    ONLY API_KEY is treated as unauthenticated-equivalent (``api-key-only``) so its internet
    edge stays unconditional and an open-door finding fires."""
    modes: set = set()
    if default_auth:
        modes.add(str(default_auth).upper())
    for a in additional_auths or []:
        at = a.get("authenticationType") if isinstance(a, dict) else a
        if at:
            modes.add(str(at).upper())
    if not modes:
        return {"authless": False, "auth_modes": [], "posture": "unknown", "open_routes": []}
    has_strong = bool(modes & _APPSYNC_STRONG)
    api_key_only = ("API_KEY" in modes) and not has_strong
    posture = "authenticated" if has_strong else ("api-key-only" if api_key_only else "unauthenticated")
    return {"authless": bool(api_key_only or not has_strong), "auth_modes": sorted(modes),
            "posture": posture, "open_routes": []}


def function_url_posture(auth_type: Optional[str]) -> dict:
    """Auth posture of a Lambda Function URL. ``AuthType`` NONE is an anonymous public HTTPS
    endpoint straight to the function; AWS_IAM requires a SigV4-signed caller (conditional)."""
    at = (auth_type or "NONE").upper()
    authless = at == "NONE"
    posture = "authenticated" if at == "AWS_IAM" else ("unauthenticated" if authless else "unknown")
    return {"authless": authless, "auth_modes": [at], "posture": posture, "open_routes": []}


_ALB_AUTH_ACTIONS = {"authenticate-oidc", "authenticate-cognito"}


def alb_auth_posture(listeners: Optional[List[dict]]) -> dict:
    """Auth posture of an internet-facing ALB's L7 listeners. A listener whose default actions
    include an ``authenticate-oidc`` / ``authenticate-cognito`` action requires identity at the
    edge; an HTTP/HTTPS listener that only forwards is an open door to its targets. TCP/TLS
    (NLB) listeners carry no auth action and are skipped (posture stays about L7 auth)."""
    count = 0
    has_auth = False
    open_listeners: List[str] = []
    for ls in listeners or []:
        if not isinstance(ls, dict):
            continue
        proto = str(ls.get("Protocol") or "").upper()
        if proto not in ("HTTP", "HTTPS"):
            continue
        count += 1
        types = {str(a.get("Type") or "").lower()
                 for a in (ls.get("DefaultActions") or []) if isinstance(a, dict)}
        if types & _ALB_AUTH_ACTIONS:
            has_auth = True
        else:
            open_listeners.append(f"{proto}:{ls.get('Port')}")
    if count == 0:
        return {"authless": False, "auth_modes": [], "posture": "unknown", "open_routes": []}
    authless = bool(open_listeners)
    posture = ("authenticated" if has_auth and not authless
               else "mixed" if has_auth else "unauthenticated")
    return {"authless": authless, "auth_modes": ["authenticate"] if has_auth else ["none"],
            "posture": posture, "open_routes": open_listeners[:20], "listener_count": count}


# ══════════════════════════════════════════════════════════════════════════════
# Parity plan P6.1 — the API inventory, its backends, and three posture checks
# ══════════════════════════════════════════════════════════════════════════════
# Everything below is pure, like the posture functions above: API Gateway / AppSync /
# Lambda shapes in, inventory entries (engine/cnapp_api_inventory) and verdicts out. The
# scanner owns the reads; nothing here calls AWS.


# ── the checks the catalogue lacked ──────────────────────────────────────────
#: Same controls as AGW2-03 (HTTP API throttling): the REST twin of that check.
_THROTTLE = {"PCI-DSS": "6.6", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "SC-5"}
#: Same controls as ELB-02 (an HTTP listener): data in transit.
_IN_TRANSIT = {"PCI-DSS": "4.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-8"}
#: Same controls as RS-05: a shared credential standing in for authentication.
_SHARED_CRED = {"PCI-DSS": "8.2.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "IA-2"}

CHECKS = _cd.register(
    _cd.CheckDef(
        id="APIGW-06", section="APIGATEWAY", severity="LOW", compliance=_THROTTLE,
        remediation=("Set stage throttling: aws apigateway update-stage --rest-api-id <API_ID> "
                     "--stage-name <STAGE> --patch-operations "
                     "op=replace,path=/*/*/throttling/rateLimit,value=<RPS> "
                     "op=replace,path=/*/*/throttling/burstLimit,value=<BURST> (or attach the "
                     "stage to a usage plan with a throttle: aws apigateway create-usage-plan "
                     "--name <PLAN> --throttle burstLimit=<BURST>,rateLimit=<RPS> "
                     "--api-stages apiId=<API_ID>,stage=<STAGE>)"),
        risk=("This internet-facing REST API stage has no throttling of its own. No stage-wide "
              "method setting limits the request rate or burst, and no usage plan attached to "
              "the stage carries a throttle. Its only limit is the account-level API Gateway "
              "quota, which every API in the region shares. One caller, whether a faulty "
              "client, a scraper or a deliberate flood, can then do three things. It can use "
              "up that shared quota and take unrelated APIs down with it. It can push the "
              "backend (Lambda concurrency, a database connection pool, a downstream vendor) "
              "past its capacity. It can repeat "
              "credential-stuffing or enumeration attempts as fast as the account allows. "
              "This is the REST counterpart of AGW2-03. Throttling limits how many valid "
              "requests arrive. It does not stop any one of them."),
        impact=("A single client can use up the region's shared API Gateway quota, leave "
                "other APIs without capacity and increase backend cost. Brute-force attempts "
                "are limited only by the account limit."),
        steps=("Find the stage's current method settings: aws apigateway get-stage "
               "--rest-api-id <API_ID> --stage-name <STAGE> --query methodSettings",
               "Set a stage-wide rate and burst sized to the backend's real capacity: aws "
               "apigateway update-stage --rest-api-id <API_ID> --stage-name <STAGE> "
               "--patch-operations op=replace,path=/*/*/throttling/rateLimit,value=<RPS> "
               "op=replace,path=/*/*/throttling/burstLimit,value=<BURST>",
               "For per-client limits, attach the stage to a usage plan with a throttle and "
               "issue API keys per client (usage plans measure use; they are not authentication).",
               "Re-scan and confirm APIGW-06 passes for the stage."),
        permissions=(_cd.Perm("apigateway:GetStages", "reads each stage's stage-wide throttling method setting"),
                     _cd.Perm("apigateway:GetUsagePlans", "reads the usage plans that can throttle a stage its own settings leave open; without it an unthrottled stage is not evaluated"))),
    _cd.CheckDef(
        id="APIGW-07", section="APIGATEWAY", severity="MEDIUM", compliance=_IN_TRANSIT,
        remediation=("Move the custom domain to a TLS 1.2 policy: aws apigateway "
                     "update-domain-name --domain-name <DOMAIN> --patch-operations "
                     "op=replace,path=/securityPolicy,value=TLS_1_2 (and give a REST API "
                     "whose own securityPolicy is TLS_1_0 a TLS 1.2+ policy)"),
        risk=("An API Gateway custom domain name, or a REST API's own endpoint, uses the "
              "TLS_1_0 security policy, so the endpoint negotiates TLS 1.0 and TLS 1.1 with "
              "any client that asks. Both versions are deprecated (RFC 8996). They rely on "
              "cipher constructions with known weaknesses. An attacker on the "
              "network path can force a downgrade and attack the weaker session. PCI DSS has "
              "required their removal since 2018. Every token, API key and payload sent to "
              "the API is protected only by whatever the weakest client negotiates."),
        impact=("Credentials and data sent to the API can be exposed by a downgrade to a "
                "deprecated protocol. The endpoint also fails PCI DSS and similar "
                "transport-encryption requirements."),
        steps=("List the domain names and their policies: aws apigateway get-domain-names "
               "--query items[].[domainName,securityPolicy]",
               "Check client compatibility. Anything that cannot negotiate TLS 1.2 will stop "
               "connecting once the policy changes.",
               "Switch the domain to TLS 1.2: aws apigateway update-domain-name --domain-name "
               "<DOMAIN> --patch-operations op=replace,path=/securityPolicy,value=TLS_1_2",
               "Re-scan and confirm APIGW-07 passes."),
        permissions=(_cd.Perm("apigateway:GetDomainNames", "reads each custom domain name's TLS security policy"),
                     _cd.Perm("apigateway:GetRestApis", "reads each REST API's own TLS security policy"))),
    _cd.CheckDef(
        id="APIGW-08", section="APIGATEWAY", severity="HIGH", compliance=_SHARED_CRED,
        remediation=("Require real authentication on the method instead of the API key alone: "
                     "aws apigateway update-method --rest-api-id <API_ID> --resource-id "
                     "<RES_ID> --http-method <METHOD> --patch-operations "
                     "op=replace,path=/authorizationType,value=AWS_IAM (or a Cognito / Lambda "
                     "authorizer), then aws apigateway create-deployment --rest-api-id "
                     "<API_ID> --stage-name <STAGE>"),
        risk=("An internet-facing REST API method requires an API key and nothing else "
              "(authorizationType NONE with apiKeyRequired), and the backend it invokes runs "
              "with an identity that reaches the most sensitive data or an admin capability. AWS "
              "documents that API keys are for usage plans and metering, not for "
              "authentication or authorization. A key identifies a client. It does not prove "
              "who is calling. It is a long-lived shared secret that is copied into mobile "
              "apps, front-end bundles and partner scripts. It has no expiry, MFA or "
              "per-user revocation. Whoever holds a copy can invoke the method, and through "
              "it use the backend's role, from anywhere on the internet."),
        impact=("Anyone who obtains the key can use a backend whose identity reads "
                "sensitive data or escalates to administrator."),
        steps=("Find the key-only methods: aws apigateway get-resources --rest-api-id "
               "<API_ID> --embed methods and look for authorizationType NONE with "
               "apiKeyRequired true",
               "Put an authorizer on each one (AWS_IAM, a Cognito user pool or a Lambda "
               "authorizer). Keep the API key only for the usage plan: aws apigateway "
               "update-method --rest-api-id <API_ID> --resource-id <RES_ID> --http-method "
               "<METHOD> --patch-operations op=replace,path=/authorizationType,value=AWS_IAM",
               "Redeploy the stage: aws apigateway create-deployment --rest-api-id <API_ID> "
               "--stage-name <STAGE>",
               "Limit the backend's execution role so the API cannot reach the most sensitive "
               "data even with a valid caller. Then re-scan and confirm APIGW-08 passes."),
        permissions=(_cd.Perm("apigateway:GetResources", "reads which methods accept an API key alone and the backend each invokes"),
                     _cd.Perm("lambda:ListFunctions", "joins a backend function to its execution role, without which what the key reaches is not established"))),
)

#: API Gateway's only policy that admits TLS 1.0 / 1.1. Every other value in the service
#: model (TLS_1_2 and the 2025 ``SecurityPolicy_TLS1x_*`` family) requires TLS 1.2+.
WEAK_TLS_POLICIES = frozenset({"TLS_1_0"})


def tls_weak(policy: Optional[str]) -> Optional[bool]:
    """True for a policy that admits TLS < 1.2, False for one that does not, None when no
    policy was read (the default endpoint's is not configurable or not stated)."""
    if not policy:
        return None
    return str(policy) in WEAK_TLS_POLICIES


def stage_throttled(stage: dict) -> bool:
    """Whether a REST stage's stage-wide method setting caps rate or burst."""
    ms = ((stage or {}).get("methodSettings") or {}).get("*/*") or {}
    return bool(ms.get("throttlingRateLimit") or ms.get("throttlingBurstLimit"))


def usage_plan_throttles(plans: Optional[List[dict]]) -> set:
    """``{(api_id, stage)}`` a usage plan throttles (the plan's own throttle, or one set on
    its api stage)."""
    out: set = set()
    for p in plans or []:
        if not isinstance(p, dict):
            continue
        plan_t = p.get("throttle") or {}
        plan_on = bool(plan_t.get("rateLimit") or plan_t.get("burstLimit"))
        for s in p.get("apiStages") or []:
            if not isinstance(s, dict) or not s.get("apiId"):
                continue
            stage_on = any((t or {}).get("rateLimit") or (t or {}).get("burstLimit")
                           for t in (s.get("throttle") or {}).values())
            if plan_on or stage_on:
                out.add((s["apiId"], s.get("stage") or ""))
    return out


_SOURCE_KEYS = ("aws:sourceip", "aws:sourcevpce", "aws:sourcevpc", "aws:vpcsourceip")


def _policy_statements(policy) -> Optional[List[dict]]:
    """A REST API resource policy's statements, or None when it cannot be parsed."""
    doc = policy
    if isinstance(policy, str):
        try:
            doc = _json.loads(policy.replace('\\"', '"'))
        except ValueError:
            return None
    stmts = doc.get("Statement") if isinstance(doc, dict) else None
    if isinstance(stmts, dict):
        stmts = [stmts]
    return [s for s in stmts or [] if isinstance(s, dict)] if isinstance(stmts, list) else None


def _anyone(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        return aws == "*" or (isinstance(aws, list) and "*" in aws)
    return False


def policy_restricts_callers(policy) -> bool:
    """Whether a REST API's resource policy narrows who is served, so a method with
    authorizationType NONE is not thereby open to anonymous internet callers.

    True when a statement conditions callers on their network source (aws:SourceIp,
    aws:SourceVpce, ...), when an unconditioned Deny to everyone stands, or when no Allow
    admits everyone unconditionally (only named principals, which anonymous callers are
    not). This module does not evaluate the policy beyond that, so such an API's exposure
    is NOT ESTABLISHED and its internet entry is conditioned (P6.1 review: a NONE method
    behind a principal-restricted policy was read as unauthenticated). No policy, or an
    unconditioned Allow to ``*`` with nothing narrowing it, restricts nothing."""
    if not policy:
        return False
    stmts = _policy_statements(policy)
    if stmts is None:
        return True                         # unreadable: never read as wide open
    for st in stmts:
        cond = st.get("Condition")
        for op in cond.values() if isinstance(cond, dict) else ():
            if isinstance(op, dict) and any(str(k).lower() in _SOURCE_KEYS for k in op):
                return True
        if str(st.get("Effect")) == "Deny" and _anyone(st.get("Principal")) and not cond:
            return True
    return not any(str(s.get("Effect")) == "Allow" and _anyone(s.get("Principal"))
                   and not s.get("Condition") for s in stmts)


_LAMBDA_ARN = _re.compile(r"arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:[A-Za-z0-9_-]+")


def lambda_function_arn(uri: Optional[str]) -> Optional[str]:
    """The UNQUALIFIED function ARN an integration URI invokes, so it joins the function's
    own node (keyed by its unqualified FunctionArn). None for a stage-variable reference
    (``${stageVariables.fn}``), which this read cannot resolve."""
    m = _LAMBDA_ARN.search(str(uri or ""))
    return m.group(0) if m else None


def integration_backend(itype: Optional[str], uri: Optional[str],
                        connection_type: Optional[str] = None) -> Optional[Tuple[str, str]]:
    """(``lambda``, function arn) or (``http``, host) for an integration, else None."""
    itype = str(itype or "").upper()
    if itype in ("AWS", "AWS_PROXY"):
        arn = lambda_function_arn(uri)
        return ("lambda", arn) if arn else None
    if itype in ("HTTP", "HTTP_PROXY") and str(connection_type or "").upper() != "VPC_LINK":
        host, _ = INV.host_of_url(uri or "")
        return ("http", host) if host else None
    return None


_REST_MODE = {"AWS_IAM": "iam", "COGNITO_USER_POOLS": "cognito", "CUSTOM": "custom"}
_HTTP_MODE = {"AWS_IAM": "iam", "JWT": "jwt", "CUSTOM": "custom"}


def _route_row(route: str, at: str, key: bool, modes_map: Dict[str, str], backend) -> dict:
    modes = set()
    if at in modes_map:
        modes.add(modes_map[at])
    elif at != "NONE":
        modes.add("custom")
    if key:
        modes.add("api_key")
    if at == "NONE" and not key:
        modes.add("none")
    cls = "authenticated" if at != "NONE" else ("api_key" if key else "none")
    return {"route": route, "auth": cls, "modes": sorted(modes), "backend": backend}


def rest_methods(resources: Optional[List[dict]]) -> List[dict]:
    """One row per REST method: its route key, its auth class (``none`` / ``api_key`` /
    ``authenticated``), the modes it accepts and the backend its integration invokes."""
    out: List[dict] = []
    for r in resources or []:
        if not isinstance(r, dict):
            continue
        path = r.get("path") or "/"
        for httpm, m in (r.get("resourceMethods") or {}).items():
            if not isinstance(m, dict):
                continue
            integ = m.get("methodIntegration") or {}
            out.append(_route_row(
                f"{str(httpm).upper()} {path}", str(m.get("authorizationType") or "NONE").upper(),
                bool(m.get("apiKeyRequired")), _REST_MODE,
                integration_backend(integ.get("type"), integ.get("uri"),
                                    integ.get("connectionType"))))
    return sorted(out, key=lambda x: x["route"])


def http_routes(routes: Optional[List[dict]],
                integrations: Optional[List[dict]] = None) -> List[dict]:
    """One row per HTTP / WebSocket route: route key, auth class, modes, backend (through
    the route's ``integrations/<id>`` target). On a WebSocket API every route carries the
    authorization of ``$connect`` (``websocket_gate``), whatever its own field says."""
    by_id = {i.get("IntegrationId"): i for i in integrations or [] if isinstance(i, dict)}
    gate = websocket_gate(routes)
    ws = len(gate) == 1 and gate[0].get("RouteKey") == "$connect"
    out: List[dict] = []
    for rt in routes or []:
        if not isinstance(rt, dict):
            continue
        auth_src = gate[0] if ws else rt
        target = str(rt.get("Target") or "")
        integ = by_id.get(target.split("/", 1)[1]) if target.startswith("integrations/") else None
        backend = (integration_backend(integ.get("IntegrationType"), integ.get("IntegrationUri"),
                                       integ.get("ConnectionType")) if integ else None)
        out.append(_route_row(rt.get("RouteKey") or "",
                              str(auth_src.get("AuthorizationType") or "NONE").upper(),
                              bool(auth_src.get("ApiKeyRequired")), _HTTP_MODE, backend))
    return sorted(out, key=lambda x: x["route"])


_WEAKEST = {"none": 0, "api_key": 1, "authenticated": 2}


def backend_auth(methods: List[dict]) -> Dict[Tuple[str, str], str]:
    """``{backend: weakest auth class of any route reaching it}`` — an authenticated route
    and an open route to the same function leave the function open."""
    out: Dict[Tuple[str, str], str] = {}
    for m in methods:
        b = m.get("backend")
        if not b:
            continue
        b = tuple(b)
        cur = out.get(b)
        if cur is None or _WEAKEST[m["auth"]] < _WEAKEST[cur]:
            out[b] = m["auth"]
    return out


def _all_or_none(flags: List[Optional[bool]]) -> Optional[bool]:
    """True when every flag is True, False when any is False, None otherwise."""
    if not flags:
        return None
    if any(f is False for f in flags):
        return False
    if all(f is True for f in flags):
        return True
    return None


def _tls_summary(policies: List[str]) -> Tuple[Optional[str], Optional[bool]]:
    if not policies:
        return None, None
    distinct = sorted(set(policies))
    return ", ".join(distinct), any(tls_weak(p) for p in distinct)


def rest_entry(f: dict) -> dict:
    """An inventory entry for a REST API from the facts the scanner gathered (``f``):
    the get_rest_apis item, its stages, usage-plan throttles, mapped custom domains, and the
    methods the L7 pass read. A fact the scan did not gather stays not established."""
    item = f.get("item") or {}
    aid = item.get("id", "")
    types = (item.get("endpointConfiguration") or {}).get("types") or []
    why: Dict[str, str] = {}
    if types and not any(t in ("EDGE", "REGIONAL") for t in types):
        exposure = "private"
    elif policy_restricts_callers(item.get("policy")):
        exposure = None
        why["exposure"] = ("the resource policy restricts which callers are served (named "
                           "principals, or a source condition such as aws:SourceIp / "
                           "aws:SourceVpce); whether it admits anonymous internet callers is "
                           "not evaluated")
    elif types:
        exposure = "public"
    else:
        exposure = None
        why["exposure"] = "the API's endpoint type was not in the read"
    hosts = []
    if item.get("disableExecuteApiEndpoint"):
        why["hosts"] = "the default execute-api endpoint is disabled"
        # With the default endpoint off, only a custom domain reaches the API.
        if exposure == "public" and f.get("domains") is None:
            exposure = None
            why["exposure"] = ("the default endpoint is disabled and the custom domains that "
                               "could map the API were not read")
        elif exposure == "public" and not f.get("domains"):
            exposure = "private"
            why["hosts"] = ("the default execute-api endpoint is disabled and no custom domain "
                            "maps the API, so no endpoint serves it")
    elif aid and f.get("dns_suffix"):
        hosts.append(INV.host_entry(f"{aid}.execute-api.{f.get('region', '')}.{f['dns_suffix']}"))
    tls = [item["securityPolicy"]] if item.get("securityPolicy") else []
    mtls = False
    for d in f.get("domains") or []:
        hosts.append(INV.host_entry(d["domain"], d.get("base_path") or "", "custom-domain"))
        if d.get("security_policy"):
            tls.append(d["security_policy"])
        mtls = mtls or bool(d.get("mtls"))
    stages = f.get("stages")
    throttling = waf = logging = None
    if stages is None:
        for p in ("throttling", "waf", "access_logging"):
            why[p] = f.get("stages_why") or "the API's stages were not read (APIGATEWAY section)"
    elif not stages:
        for p in ("throttling", "waf", "access_logging"):
            why[p] = "the API has no deployed stage"
    else:
        waf = _all_or_none([bool(s.get("webAclArn")) for s in stages])
        logging = _all_or_none([bool((s.get("accessLogSettings") or {}).get("destinationArn"))
                                for s in stages])
        plans = f.get("plan_throttles")
        tflags: List[Optional[bool]] = []
        for s in stages:
            if stage_throttled(s) or (plans is not None
                                      and (aid, s.get("stageName") or "") in plans):
                tflags.append(True)
            else:
                tflags.append(None if plans is None else False)
        throttling = _all_or_none(tflags)
        if throttling is None:
            why["throttling"] = ("no stage-wide throttle is set and the usage plans that could "
                                 "throttle the stage were not read")
    policy, weak = _tls_summary(tls)
    if policy is None:
        why["tls"] = ("the API carries no securityPolicy of its own and no custom domain maps "
                      "it; the default endpoint's TLS policy is not in the read")
    methods = f.get("methods")
    auth = unauth = keyonly = routes = backends = None
    if methods is None:
        msg = f.get("methods_why") or "the API's methods were not read"
        for p in ("auth", "routes", "backends"):
            why[p] = msg
    else:
        auth = sorted({m for x in methods for m in x["modes"]} | ({"mtls"} if mtls else set()))
        unauth = [m["route"] for m in methods if m["auth"] == "none"]
        keyonly = [m["route"] for m in methods if m["auth"] == "api_key"]
        routes = [m["route"] for m in methods]
        backends = list(f.get("backends") or [])
    return INV.entry(provider="aws", entry_id=f"apigw/{aid}", kind="aws.apigateway.rest",
                     name=item.get("name") or aid, region=f.get("region", ""), hosts=hosts,
                     exposure=exposure, auth=auth, unauthenticated_routes=unauth,
                     api_key_only_routes=keyonly, routes=routes, throttling=throttling,
                     waf=waf, tls_policy=policy, tls_weak=weak, access_logging=logging,
                     backends=backends, graph_node=f.get("graph_node"), not_established=why,
                     detail={"endpoint_types": list(types),
                             "stages": sorted(s.get("stageName", "") for s in stages or [])})


def http_entry(f: dict) -> dict:
    """An inventory entry for an HTTP or WebSocket API (API Gateway v2)."""
    item = f.get("item") or {}
    aid = item.get("ApiId", "")
    proto = str(item.get("ProtocolType") or "HTTP").upper()
    why: Dict[str, str] = {}
    hosts = []
    if not item.get("DisableExecuteApiEndpoint"):
        h, _ = INV.host_of_url(item.get("ApiEndpoint") or "")
        if h:
            hosts.append(INV.host_entry(h))
    domains = f.get("domains")
    tls = []
    for d in domains or []:
        hosts.append(INV.host_entry(d["domain"], d.get("base_path") or "", "custom-domain"))
        if d.get("security_policy"):
            tls.append(d["security_policy"])
    if hosts:
        exposure = "public"
    elif domains is None:
        exposure = None
        why["exposure"] = ("the default endpoint is disabled and the custom domains that "
                           "could map the API were not read")
    else:
        exposure = "private"
    stages = f.get("stages")
    throttling = logging = None
    if stages is None:
        why["throttling"] = why["access_logging"] = (
            f.get("stages_why") or "the API's stages were not read (APIGATEWAYV2 section)")
    elif not stages:
        why["throttling"] = why["access_logging"] = "the API has no deployed stage"
    else:
        throttling = _all_or_none([
            bool((s.get("DefaultRouteSettings") or {}).get("ThrottlingRateLimit")
                 or (s.get("DefaultRouteSettings") or {}).get("ThrottlingBurstLimit"))
            for s in stages])
        logging = _all_or_none([bool((s.get("AccessLogSettings") or {}).get("DestinationArn"))
                                for s in stages])
    why["waf"] = (f"API Gateway {proto} APIs cannot be associated with AWS WAF; a CloudFront "
                  "distribution or other WAF in front of the API is not linked here")
    policy, weak = _tls_summary(tls)
    if policy is None:
        why["tls"] = ("no custom domain maps the API; the default endpoint's TLS policy is not "
                      "in the read")
    methods = f.get("routes")
    auth = unauth = keyonly = routes = backends = None
    if methods is None:
        msg = f.get("routes_why") or "the API's routes were not read"
        for p in ("auth", "routes", "backends"):
            why[p] = msg
    else:
        auth = sorted({m for x in methods for m in x["modes"]})
        unauth = [m["route"] for m in methods if m["auth"] == "none"]
        keyonly = [m["route"] for m in methods if m["auth"] == "api_key"]
        routes = [m["route"] for m in methods]
        backends = list(f.get("backends") or [])
    return INV.entry(provider="aws", entry_id=f"apigwv2/{aid}",
                     kind=f"aws.apigateway.{proto.lower()}", name=item.get("Name") or aid,
                     region=f.get("region", ""), hosts=hosts, exposure=exposure, auth=auth,
                     unauthenticated_routes=unauth, api_key_only_routes=keyonly,
                     routes=routes, throttling=throttling, waf=None, tls_policy=policy,
                     tls_weak=weak, access_logging=logging, backends=backends,
                     graph_node=f.get("graph_node"), not_established=why,
                     detail={"protocol": proto,
                             "stages": sorted(s.get("StageName", "") for s in stages or [])})


_APPSYNC_MODE = {"API_KEY": "api_key", "AWS_IAM": "iam", "AMAZON_COGNITO_USER_POOLS": "cognito",
                 "OPENID_CONNECT": "oidc", "AWS_LAMBDA": "custom"}


def appsync_entry(item: dict, region: str, graph_node: Optional[str] = None) -> dict:
    """An inventory entry for an AppSync GraphQL API, from its list_graphql_apis item."""
    posture = appsync_auth_posture(item.get("authenticationType"),
                                   item.get("additionalAuthenticationProviders"))
    modes = sorted({_APPSYNC_MODE.get(m, "custom") for m in posture["auth_modes"]})
    hosts = [INV.host_entry(INV.host_of_url(u)[0])
             for u in (item.get("uris") or {}).values() if isinstance(u, str)]
    private = str(item.get("visibility") or "GLOBAL").upper() == "PRIVATE"
    log = item.get("logConfig")
    logging = bool(isinstance(log, dict)
                   and str(log.get("fieldLogLevel") or "NONE").upper() != "NONE")
    # An API whose only mode is API_KEY is reachable with one shared secret: its single
    # endpoint is then the "route" that needs no identity.
    keyonly = ["POST /graphql"] if posture["posture"] == "api-key-only" else []
    return INV.entry(
        provider="aws", entry_id=f"appsync/{item.get('apiId', '')}", kind="aws.appsync",
        name=item.get("name") or item.get("apiId", ""), region=region, hosts=hosts,
        exposure="private" if private else "public", auth=modes or None,
        unauthenticated_routes=[] if modes else None,
        api_key_only_routes=keyonly if modes else None,
        routes=["POST /graphql"], throttling=None,
        waf=bool(item.get("wafWebAclArn")), tls_policy=None, tls_weak=None,
        access_logging=logging, backends=None, graph_node=graph_node,
        not_established={
            "auth": "the API's authentication type was not in the read",
            "throttling": ("AppSync has no request-rate setting; query depth and resolver "
                           "count limits bound a query's cost, not the request rate"),
            "tls": "AppSync's TLS policy is managed by AWS and not in the read",
            "backends": "the API's data sources and resolvers are not read"})


def function_url_entry(fn: dict, cfg: dict, region: str) -> dict:
    """An inventory entry for a Lambda function URL. Its backend is the function itself,
    whose execution role the attack-path graph follows."""
    larn = fn.get("FunctionArn") or fn.get("FunctionName") or ""
    at = str(cfg.get("AuthType") or "").upper()
    modes = {"NONE": ["none"], "AWS_IAM": ["iam"]}.get(at)
    host, _ = INV.host_of_url(cfg.get("FunctionUrl") or "")
    auth_cls = "none" if at == "NONE" else "authenticated"
    return INV.entry(
        provider="aws", entry_id=f"lambda-url/{larn}", kind="aws.lambda.url",
        name=fn.get("FunctionName") or larn, region=region,
        hosts=[INV.host_entry(host)] if host else [], exposure="public", auth=modes,
        unauthenticated_routes=(["ANY /{proxy+}"] if at == "NONE" else []) if modes else None,
        api_key_only_routes=[] if modes else None, routes=["$default"],
        throttling=None, waf=None, tls_policy=None, tls_weak=None, access_logging=None,
        backends=[{"node": larn, "kind": "LambdaFunction", "auth": auth_cls}],
        graph_node=larn,
        not_established={
            "auth": f"the function URL's AuthType {at or '(absent)'} is not one this reads",
            "throttling": ("a function URL has no request-rate setting; reserved concurrency "
                           "caps concurrent executions, not requests"),
            "waf": "a Lambda function URL cannot be associated with AWS WAF directly",
            "tls": "the function URL's TLS policy is managed by AWS and not in the read",
            "access_logging": ("a function URL has no access log; the function's own logs "
                               "record invocations, not callers")})


def key_only_verdict(api_name: str, key_only: List[str], reach: Dict[str, List[str]],
                     unresolved: List[str]) -> Tuple[str, str]:
    """APIGW-08's verdict for one public REST API.

    ``reach`` maps each backend a key-only method invokes to what its identity reaches
    (crown stores, the admin capability); ``unresolved`` names key-only routes whose backend
    or execution role the scan could not resolve. FAIL needs a resolved backend that
    reaches something; a route whose backend is unknown can only make the verdict WARN."""
    hot = {b: r for b, r in reach.items() if r}
    shown = ", ".join(key_only[:5]) + (f" (+{len(key_only) - 5} more)" if len(key_only) > 5 else "")
    if hot:
        b, r = sorted(hot.items())[0]
        more = f" and {len(hot) - 1} other backend(s)" if len(hot) > 1 else ""
        return "FAIL", (f"Internet-facing REST API {api_name} accepts an API key as the only "
                        f"credential on {len(key_only)} method(s) ({shown}). Backend "
                        f"{b.split(':')[-1]}{more} runs as an identity that reaches "
                        f"{', '.join(sorted(r)[:3])}")
    if unresolved:
        return "WARN", (f"NOT EVALUATED — REST API {api_name} accepts an API key as the only "
                        f"credential on {len(key_only)} method(s) ({shown}). What the backend "
                        f"of {len(unresolved)} of them can reach is not established, because "
                        f"its integration or execution role was not resolved")
    return "PASS", (f"REST API {api_name} has {len(key_only)} API-key-only method(s) ({shown}). "
                    f"No backend they invoke reaches the most sensitive data or an admin "
                    f"capability")
