#!/usr/bin/env python3
"""
cnapp_api.py — FastAPI surface for the hosted CNAPP (Phase 8).

Thin HTTP layer: every route body is a one-line delegation to PlatformService
(cnapp_service.py), so there is NO business logic here and the whole backend is
testable through PlatformService without ever importing FastAPI. RBAC is a single
``require(min_role)`` dependency (viewer < admin): all reads are viewer; onboarding,
validation, and scan-triggering are admin and MUST sit behind the private hub
control plane (they wield hub credentials).

FastAPI/pydantic are optional deploy-time deps. Importing this module without them
raises a clear error rather than breaking test collection of the pure backend.
"""

from dataclasses import dataclass, field

from hub import cnapp_body_limit
from hub import cnapp_onboarding
from hub import cnapp_scm
from hub import cnapp_visibility
from hub import cnapp_workspace
from store.aws_state import CONNECTOR_TYPES as _CONNECTOR_TYPES
from hub.cnapp_connectors import INBOUND_TYPES as _INBOUND_TYPES
from typing import Dict, List, Optional, Union
# NOTE: deliberately NO `from __future__ import annotations` here — with PEP 563
# the route annotations become strings and FastAPI's get_type_hints cannot resolve
# the request models defined inside create_app(), which silently demotes the body
# to a query param (422). Real annotations keep the Pydantic body binding intact.

try:
    from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request, Response
    from pydantic import BaseModel, Field
    _HAVE_FASTAPI = True
except Exception as _e:                              # pragma: no cover - deploy-only
    _HAVE_FASTAPI = False
    _IMPORT_ERROR = _e


# ── RBAC ──────────────────────────────────────────────────────────────────────
# auditor < ingest < analyst < admin. The vocabulary and the rank live in
# cnapp_workspace so the store that WRITES a role and the gate that READS it
# cannot disagree — they did before: `ingest` was ranked here and allowed by the
# store while the table's CHECK constraint rejected it, so the tier was
# grantable in code and impossible in the database.
#
# The boundary that matters most is analyst/admin, and it is not "read vs
# write": an analyst runs scans and refreshes findings, which costs compute and
# changes nothing outside. Admin owns the two things that reach beyond the
# workspace — what the product is POINTED AT (onboarding, schedules) and where
# its findings are SENT (delivery connectors, notifications) — because a leaked
# analyst credential must not be able to exfiltrate findings to a webhook.
_ROLE_RANK = dict(cnapp_workspace.ROLE_RANK)
DEFAULT_WORKSPACE = "ws-default"

#: The most rows one response of a list route carries (review R-56). Every ``limit``
#: query parameter is declared ``ge=1`` (zero, a negative or a non-integer is a 422:
#: SQLite reads ``LIMIT -5`` as "no limit", so ``?limit=-5`` used to return every row)
#: and is then clamped to this, so a larger request gets the maximum rather than the
#: whole store serialised in one call.
LIST_LIMIT_MAX = 5000
#: The forensics timeline pages live CloudTrail ``LookupEvents``, so its ceiling is lower.
TIMELINE_LIMIT_MAX = 1000


def _clamp(limit: int, ceiling: int = LIST_LIMIT_MAX) -> int:
    """``limit`` (already validated >= 1) held to ``ceiling``."""
    return min(int(limit), ceiling)


def _authorize(principal_role: str, min_role: str) -> bool:
    return _ROLE_RANK.get(principal_role, 0) >= _ROLE_RANK.get(min_role, 99)


# ── multi-tenancy principal (Phase-4 Slice-1) ─────────────────────────────────
@dataclass(frozen=True)
class Principal:
    """The authenticated caller: an opaque subject + their ``{workspace_id: role}``
    memberships + a platform-superadmin flag. Produced by the injected
    ``current_principal`` hook (IdP claims in production) or synthesized from the legacy
    ``current_role`` string. Empty memberships + not-superadmin ⇒ deny-all (fail-closed)."""
    subject: str = ""
    memberships: Dict[str, str] = field(default_factory=dict)
    is_superadmin: bool = False

    def role_in(self, workspace_id: str) -> Optional[str]:
        if self.is_superadmin:
            return "admin"                       # superadmin acts as admin in any workspace
        return self.memberships.get(workspace_id)

    def workspaces(self) -> set:
        return set(self.memberships.keys())


@dataclass(frozen=True)
class Scope:
    """The resolved request context returned by ``require(...)``: who, which workspace,
    their effective role there, and what they may see there.

    ``visibility`` is None for an unrestricted member (the whole workspace, as before
    visibility groups existed) and a ``cnapp_visibility.Visibility`` for a member
    restricted to groups. Groups control visibility; ``role`` still controls actions."""
    principal: Principal
    workspace_id: str
    role: Optional[str]
    visibility: Optional[object] = None


#: Why a restricted admin is refused a workspace-wide write. Onboarding, cloud
#: connections, delivery connectors, entitlements, authored controls and frameworks,
#: member and group management all act on the WHOLE workspace: a connector created by a
#: restricted admin would deliver findings from accounts they cannot see, and a group they
#: could edit is a restriction they could lift. Their admin role still acts on every
#: account and scope their groups grant.
UNRESTRICTED_ADMIN_REQUIRED = (
    "requires an unrestricted workspace admin. This action changes the whole workspace. Your "
    "visibility groups cover part of it.")


# ── workspace status (review 2026-11-22, A-3; decided 2026-11-29) ─────────────
#: What a refused request in a suspended or archived workspace answers. 423 Locked, not
#: 403: the caller's role is not the problem, and nothing they can do in this workspace
#: changes the answer. The detail starts ``workspace suspended`` / ``workspace archived``
#: (``cnapp_workspace.STATUS_REASONS``) and the header carries the bare status.
WORKSPACE_STATUS_CODE = 423
WORKSPACE_STATUS_HEADER = "X-OverWatch-Workspace-Status"

#: Methods that change nothing.
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: POST routes that only READ: a query, a what-if or a preview computed from what is
#: stored, with no write and no call out of the hub. A suspended workspace stays
#: readable, so these still answer there. EVERY OTHER non-GET route is a write and is
#: refused: a new POST route is refused until it is named here, so it cannot forget.
#: ``tests/test_workspace_status.py`` pins this set.
READ_ONLY_POSTS = frozenset({
    "/accounts/{account_id}/graph/query",
    "/accounts/{account_id}/paths/whatif",
    "/controls/preview",
    "/connectors/rules/preview",
    "/registries/patterns/test",
    "/accounts/{account_id}/workflow/preview",
    "/accounts/{account_id}/digest/preview",
})

#: Path parameters that name an object some workspace owns (``service.owner_block``).
OWNED_PATH_PARAMS = ("account_id", "scope_uid", "connector_id", "connection_id", "claim_id")


def is_write_request(method: str, route_path: str) -> bool:
    """Does this request change the workspace, scan for it or send from it?"""
    return method.upper() not in READ_METHODS and route_path not in READ_ONLY_POSTS


def _principal_from_role(role: str) -> Principal:
    """Back-compat shim: map the legacy single-role string onto a Principal in the default
    workspace. Empty role ⇒ no memberships ⇒ deny-all (preserves the fail-closed default)."""
    return Principal(subject=role or "",
                     memberships=({DEFAULT_WORKSPACE: role} if role else {}),
                     is_superadmin=False)


#: The operator opt-in for the interactive API docs (review R-82).
API_DOCS_ENV = "CNAPP_API_DOCS"


def _api_docs_enabled(api_docs: Optional[bool]) -> bool:
    if api_docs is not None:
        return bool(api_docs)
    import os
    return (os.environ.get(API_DOCS_ENV) or "").strip().lower() in ("1", "true", "yes", "on")


def create_app(service, *, current_role=lambda: "", current_principal=None,
               api_docs: Optional[bool] = None):
    """Build the FastAPI app bound to a PlatformService.

    API DOCS ARE OFF BY DEFAULT (review R-82). FastAPI serves ``/openapi.json``,
    ``/docs`` and ``/redoc`` to anyone, outside every dependency: a full map of the
    control plane (every admin route, every body schema) handed to an unauthenticated
    caller. The console never reads them. ``api_docs=True`` (or ``CNAPP_API_DOCS=1``)
    serves them again, and even then only to an authenticated principal, because the
    opt-in is "an operator wants the docs", not "the docs should be public". The UI
    pages load Swagger/ReDoc from FastAPI's default CDN, which is a further reason they
    are an operator's opt-in in a zero-telemetry product.

    Auth hooks (both optional, both fail-closed):
    - ``current_principal`` (preferred, multi-tenant): a dependency returning a
      ``Principal`` (subject + ``{workspace_id: role}`` memberships + superadmin flag),
      typically decoded from IdP/JWT claims. May itself have FastAPI sub-dependencies.
    - ``current_role`` (legacy, single-tenant): returns a role STRING; when
      ``current_principal`` is unset it is wrapped into a Principal in the default
      workspace, so every pre-tenancy caller/test behaves identically.

    FAIL-CLOSED default: unset ⇒ empty role ⇒ no memberships ⇒ deny EVERY route. A real
    deployment MUST pass one that authenticates the caller. The target workspace comes
    from the ``X-Workspace-Id`` header (or the caller's sole membership, else the default
    workspace), and RBAC is evaluated for the principal's role IN that workspace."""
    if not _HAVE_FASTAPI:                            # pragma: no cover - deploy-only
        raise RuntimeError(
            "cnapp_api requires fastapi + pydantic (deploy-time): "
            f"{_IMPORT_ERROR}. The backend is fully usable via cnapp_service."
            " Install with: pip install 'fastapi[standard]'")

    app = FastAPI(title="KIZEN CNAPP", version="1.0.0",
                  description="Hosted multi-account CNAPP control plane",
                  openapi_url=None, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def _contract_v2_scope_fields(request: Request, call_next):
        """Contract v2 (docs/MULTICLOUD_ROADMAP.md, decision #7): every v1
        ``/accounts/{account_id}`` GET that answers a JSON OBJECT carries ``provider``,
        ``environment``, ``scope_uid`` and ``scope_path`` (``service.scope_fields``).

        Applied here, after the route ran, so one rule covers every route and none can
        forget it. Only a 200 JSON object is touched: an error, a JSON array, and a
        standard document (SARIF, CycloneDX, a report file) keep their exact shape. A
        route that already answers one of the four names keeps its own value
        (``tests/test_contract_v2.py`` holds that no route does so with another meaning)."""
        response = await call_next(request)
        route = request.scope.get("route")
        account_id = (request.scope.get("path_params") or {}).get("account_id")
        fields_of = getattr(service, "scope_fields", None)
        if (request.method != "GET" or response.status_code != 200 or not account_id
                or not str(getattr(route, "path", "")).startswith("/accounts/{account_id}")
                or not callable(fields_of)
                or (response.headers.get("content-type") or "").split(";")[0].strip()
                != "application/json"):
            return response
        import json as _json
        body = b"".join([chunk async for chunk in response.body_iterator])
        try:
            payload = _json.loads(body)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            # the store read runs off the event loop, as every sync route does
            from starlette.concurrency import run_in_threadpool
            payload = {**(await run_in_threadpool(fields_of, account_id)), **payload}
            body = _json.dumps(payload, ensure_ascii=False, allow_nan=False, indent=None,
                               separators=(",", ":")).encode("utf-8")
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return Response(content=body, status_code=response.status_code, headers=headers,
                        media_type="application/json")

    # The body cap (review 2026-11-22, I-6). FastAPI reads and parses a JSON body before
    # it resolves the role gate, so the cap cannot live in a dependency. Added after the
    # middleware above, which makes it the outermost: an oversized request is refused
    # before anything else in this app sees it.
    app.add_middleware(cnapp_body_limit.BodyLimitMiddleware)

    # The effective principal dependency: the injected hook (may carry its own sub-deps)
    # or the legacy-role shim. Registered AS a dependency so FastAPI resolves it per-request.
    def _default_principal(role: str = Depends(current_role)):
        return _principal_from_role(role)
    _effective_principal = current_principal or _default_principal

    def enforce_workspace_status(request: Request, response: Optional[Response],
                                 workspace_ids, *, owned: bool = False,
                                 manager_read: bool = False) -> None:
        """THE ONE PLACE A WORKSPACE'S STATUS IS ENFORCED FOR A REQUEST (A-3).

        Called where a request's workspace is resolved, never by a route: by
        ``workspace_ctx`` (every route behind ``require`` and the object gates built on
        it) and by the two ``/workspaces/{ws_id}`` gates. So a new route is covered by
        using any of the existing gates, and ``tests/test_workspace_status.py`` walks the
        route table to prove none is left out.

        * suspended: a write is refused; a read answers and carries the status header.
        * archived: everything is refused.

        ``owned`` also checks the workspace that owns each object named in the path
        (the platform administrator who selected no workspace is the one caller whose
        request reaches an object outside the workspace it resolved). ``manager_read``
        lets a platform administrator READ an archived workspace's own record, which is
        what they need to see in order to restore it. A service with no status (a test
        double, a hub with no WorkspaceStore) refuses nothing."""
        status_of = getattr(service, "workspace_status", None)
        if not callable(status_of):
            return
        route_path = str(getattr(request.scope.get("route"), "path", "") or "")
        write = is_write_request(request.method, route_path)

        def refuse(status: Optional[str]) -> None:
            reason = cnapp_workspace.status_refusal(status, write=write)
            if reason is None:
                if status == cnapp_workspace.SUSPENDED and response is not None:
                    response.headers[WORKSPACE_STATUS_HEADER] = status
                return
            if manager_read and not write:
                return
            raise HTTPException(status_code=WORKSPACE_STATUS_CODE, detail=reason,
                                headers={WORKSPACE_STATUS_HEADER: str(status)})

        for ws_id in workspace_ids:
            if ws_id:
                refuse(status_of(ws_id))
        if owned:
            owner_block = getattr(service, "owner_block", None)
            for name in OWNED_PATH_PARAMS:
                value = (request.path_params or {}).get(name)
                if value and callable(owner_block):
                    reason = owner_block(name, value, write=write)
                    if reason:
                        raise HTTPException(
                            status_code=WORKSPACE_STATUS_CODE, detail=reason,
                            headers={WORKSPACE_STATUS_HEADER: reason.split(":")[0]
                                     .replace("workspace ", "")})

    def workspace_ctx(request: Request, response: Response,
                      principal: Principal = Depends(_effective_principal),
                      x_workspace_id: Optional[str] = Header(default=None)):
        """Resolve the request's target workspace, fail-closed: an explicit
        ``X-Workspace-Id`` only if the caller may act there; else a sole membership; else
        the default workspace (into which every legacy account is backfilled).

        The resolved workspace's status is enforced here (``enforce_workspace_status``),
        AFTER membership: someone who is not a member learns nothing about it."""
        if x_workspace_id:
            if principal.is_superadmin or x_workspace_id in principal.workspaces():
                ws = x_workspace_id
            else:
                raise HTTPException(status_code=403,
                                    detail="not a member of the requested workspace")
        elif principal.is_superadmin:
            ws = None                       # superadmin, no selection -> all-workspaces view
        else:
            ms = principal.workspaces()
            ws = next(iter(ms)) if len(ms) == 1 else DEFAULT_WORKSPACE
        if not principal.is_superadmin and ws not in principal.workspaces():
            # No membership in the resolved workspace: the role gate refuses next, and
            # that refusal must not be replaced by one that reveals the workspace's status.
            return ws
        targets = [ws]
        route_path = str(getattr(request.scope.get("route"), "path", "") or "")
        if principal.is_superadmin:
            # A platform administrator is not exempt inside a workspace. Three ways they
            # reach one without selecting it: a /workspaces/{workspace_id}/... route, an
            # object in the path that another workspace owns, and a write with no
            # workspace selected, which lands in the default workspace.
            targets.append((request.path_params or {}).get("workspace_id"))
            if ws is None and is_write_request(request.method, route_path):
                targets.append(DEFAULT_WORKSPACE)
        enforce_workspace_status(request, response, targets,
                                 owned=principal.is_superadmin and ws is None)
        return ws

    def _visibility_of(principal: Principal, ws: Optional[str]):
        """The caller's visibility groups in ``ws`` (None: unrestricted). Read per request
        from the store, never from the session, so a restriction set or lifted applies to a
        session that is already open. A service without the method (a stub) is
        unrestricted, which is what every caller was before groups existed."""
        resolve = getattr(service, "visibility_for", None)
        if resolve is None:
            return None
        return resolve(principal.subject, ws, is_superadmin=principal.is_superadmin)

    def require(min_role: str, *, object_scoped: bool = False):
        """Role gate. Also resolves the caller's visibility groups and, for a restricted
        caller, stamps every answer with ``X-OverWatch-Visibility: restricted``: a list
        route has no field of its own in which to say it is a subset.

        GROUPS CONTROL VISIBILITY, ROLES CONTROL ACTIONS, with one consequence for admin:
        a route that acts on the WHOLE workspace (no account or scope in its path) is
        refused to a restricted admin (``UNRESTRICTED_ADMIN_REQUIRED``). ``object_scoped``
        is set by ``account_gate`` / ``scope_gate``, which check the object against the
        caller's groups instead."""
        def dep(response: Response, principal: Principal = Depends(_effective_principal),
                ws: str = Depends(workspace_ctx)):
            role = principal.role_in(ws)            # None for a non-member -> rank 0 -> 403
            if not _authorize(role, min_role):
                raise HTTPException(status_code=403,
                                    detail=f"requires {min_role} role")
            vis = _visibility_of(principal, ws)
            if vis is not None:
                response.headers[cnapp_visibility.HEADER] = cnapp_visibility.RESTRICTED
                if min_role == "admin" and not object_scoped:
                    raise HTTPException(status_code=403, detail=UNRESTRICTED_ADMIN_REQUIRED)
            return Scope(principal=principal, workspace_id=ws, role=role, visibility=vis)
        return dep

    def visible(scope: Scope, uid) -> bool:
        """``uid`` (an account id or a scope uid) is inside the caller's groups."""
        return scope.visibility is None or scope.visibility.sees(uid)

    def declared(scope: Scope, payload):
        """A view computed over a restricted member's groups SAYS so: the ``visibility``
        block travels with the numbers (the Phase II rule: a number never quietly narrows
        what it was computed over). A list keeps its shape; the header carries it."""
        if scope.visibility is None or not isinstance(payload, dict):
            return payload
        return {**payload, "visibility": scope.visibility.describe()}

    def visible_rows(scope: Scope, rows, key: str = "account"):
        """Account-keyed rows (deliveries, digests, tickets) narrowed to the caller's
        groups. A row with no key at all is not visible to a restricted caller."""
        if scope.visibility is None:
            return rows
        return [r for r in rows if scope.visibility.sees(r.get(key))]

    def _config_as_seen(scope: Scope, payload):
        """Workspace CONFIGURATION a restricted member may read (delivery connectors and
        their rules, saved controls, policies) with every account id outside their groups
        scrubbed from it: an account glob, a digest filter, a literal in a saved query.
        Configuration is not estate data, but it can name an account."""
        if scope.visibility is None or not isinstance(payload, (dict, list)):
            return payload
        return scope.visibility.scrub(payload)

    def require_superadmin():
        def dep(principal: Principal = Depends(_effective_principal)):
            if not principal.is_superadmin:
                raise HTTPException(status_code=403, detail="requires platform superadmin")
            return principal
        return dep

    def account_gate(min_role: str, *, ingest: bool = False):
        """Role gate + tenant isolation for an account-scoped route: the caller must have
        ``min_role`` in the resolved workspace AND the ``{account_id}`` must belong to that
        workspace (or the caller is a superadmin). A cross-tenant / unknown account ⇒ 404
        (existence-hiding), never 403 — a tenant must not even learn another's account exists.

        ``ingest=True`` is the gate for a route that WRITES externally supplied data keyed
        on the account (review R-57): the account must also be onboarded, active and bound
        to the caller's workspace (``account_accepts_ingest``). The read gate counts an
        unbound account as ws-default, which let a ws-default ingest token seed CVEs and
        detections against an account id another workspace onboarded later.

        VISIBILITY GROUPS: an account outside a restricted caller's groups is the SAME 404,
        with the same detail, whichever role they hold: a probe must not tell a hidden
        account from one that does not exist."""
        def dep(account_id: str,
                scope: Scope = Depends(require(min_role, object_scoped=True))):
            check = service.account_accepts_ingest if ingest else service.account_in_scope
            if not check(account_id, workspace_id=scope.workspace_id,
                         is_superadmin=scope.principal.is_superadmin) \
                    or not visible(scope, account_id):
                raise HTTPException(status_code=404, detail="account not found")
            return scope
        return dep

    def connector_gate(min_role: str):
        """Role gate + tenant isolation for a connector-scoped route (the connector twin of
        ``account_gate``): the caller must have ``min_role`` in the resolved workspace AND
        the ``{connector_id}`` must belong to that workspace (or the caller is a superadmin).
        A cross-tenant / unknown connector ⇒ 404 (existence-hiding), never 403."""
        def dep(connector_id: str, scope: Scope = Depends(require(min_role))):
            if not service.connector_in_scope(connector_id, workspace_id=scope.workspace_id,
                                              is_superadmin=scope.principal.is_superadmin):
                raise HTTPException(status_code=404, detail="connector not found")
            return scope
        return dep

    class OnboardReq(BaseModel):
        account_id: str = Field(pattern=r"^[0-9]{12}$")     # 422 on a malformed id
        region: str = "us-east-1"
        # Derived from the accounts table's accepted methods (+ the 'stackset' alias the
        # console sends), so an unknown value is a 422 here rather than a CHECK-constraint
        # 500 after the ExternalId has already been written.
        method: str = Field(default="single",
                            pattern="^(%s)$" % "|".join(cnapp_onboarding.ACCEPTED_METHODS))
        alias: str = ""

    class ScanReq(BaseModel):
        account_ids: Optional[List[str]] = None
        all: bool = False

    class ScheduleReq(BaseModel):
        schedule: str = "off"       # off | hourly | daily | weekly | interval:<seconds>

    class ConnectorReq(BaseModel):
        # Derived from the one list (store.aws_state.CONNECTOR_TYPES), like the CHECKs.
        type: str = Field(pattern=r"^(%s)$" % "|".join(_CONNECTOR_TYPES))
        name: str
        config: dict = Field(default_factory=dict)
        secret: Optional[str] = None       # one-time plaintext; stored ONLY as a ref

    class ConnectorUpdateReq(BaseModel):
        name: Optional[str] = None
        config: Optional[dict] = None       # NON-secret fields only

    class EnableReq(BaseModel):
        enabled: bool

    class PullReq(BaseModel):
        full: bool = False                  # force a full re-sync instead of a delta

    class K8sAuditWindow(BaseModel):
        start: int = Field(gt=0)                  # epoch seconds
        end: int = Field(gt=0)
        complete: bool = False                    # the forwarder's word: every request is here

    class K8sAuditReq(BaseModel):
        window: K8sAuditWindow
        events: List[dict] = Field(default_factory=list)

    class CloudAuditReq(BaseModel):
        """One pushed batch of Azure / Google Cloud audit records (P7.1). The window is
        event time; ``complete`` is the forwarder's word that every record of it is here."""
        source: str = Field(min_length=1)         # azure-activity | entra | gcp-audit
        window: K8sAuditWindow
        events: List[dict] = Field(default_factory=list)

    class NetlogWindow(BaseModel):
        start: int = Field(gt=0)                  # epoch seconds
        end: int = Field(gt=0)
        complete: bool = False                    # the forwarder's word: every line is here

    class NetlogReq(BaseModel):
        """A batch of firewall / proxy syslog lines (P7.4). Reduced on arrival to
        detections; the lines are never stored."""
        format: str = Field(pattern=r"^(fortigate|panos|squid)$")
        feed: str = Field(default="default", pattern=r"^[A-Za-z0-9._-]{1,64}$")
        window: NetlogWindow
        lines: List[str] = Field(default_factory=list)

    class ReportScheduleReq(BaseModel):
        name: str = Field(min_length=1, max_length=120)
        template: str
        fmt: str = Field(pattern=r"^(pdf|docx)$")
        cadence: str = Field(pattern=r"^(daily|weekly|monthly)$")
        connector_id: str
        account_id: Optional[str] = None        # None: the organisation report

    class TrustedRangeReq(BaseModel):
        cidr: str = Field(min_length=1, max_length=64)
        label: str = Field(min_length=1, max_length=120)

    class SecretReq(BaseModel):
        secret: str

    class RuleReq(BaseModel):
        spec: dict = Field(default_factory=dict)

    class PreviewReq(BaseModel):
        account_id: str

    class IngestReq(BaseModel):
        doc: dict                                    # SARIF / CycloneDX / SPDX / OpenAPI / Swagger object
        source_tool: Optional[str] = None            # override the sniffed producer
        target_resource: Optional[str] = None        # explicit owner (EC2/Lambda ARN / image ref)
        # P1.8: the code a SAST run scanned, when its SARIF has no versionControlProvenance.
        # Disagreeing with the SARIF's own is a 400, never a silent preference.
        source_repo: Optional[str] = Field(default=None, max_length=2048)
        source_commit: Optional[str] = Field(default=None, max_length=64)
        source_ref: Optional[str] = Field(default=None, max_length=200)
        # P1.6: the SCM run this document belongs to (the hub minted it when it dispatched
        # the pipeline) and the runner engine that produced it. Both or neither.
        scm_run: Optional[str] = Field(default=None, pattern=r"^scmr-[0-9a-f]{32}$")
        scm_engine: Optional[str] = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{0,39}$")

    class AttestationReq(BaseModel):
        """One in-toto / SLSA provenance attestation: a DSSE envelope, a Sigstore bundle
        or a bare statement (P1.8). Verified against the configured trust root only."""
        attestation: dict

    class ScmConnectionReq(BaseModel):
        """One workspace's own GitHub App, or GitLab / Bitbucket Cloud credentials. The
        credential and the webhook secret are one-time plaintext, stored ONLY as refs."""
        provider: str = Field(pattern=r"^(github|gitlab|bitbucket)$")
        name: str = Field(min_length=1, max_length=80)
        api_url: Optional[str] = Field(default=None, max_length=300)
        app_id: Optional[str] = Field(default=None, max_length=20)
        webhook_mode: Optional[str] = Field(default=None, pattern=r"^(hmac|signing|token)$")
        credential: str = Field(min_length=8, max_length=16384)
        webhook_secret: str = Field(min_length=16, max_length=1024)

    class ScmBindingReq(BaseModel):
        connection_id: str = Field(max_length=40)
        repo: str = Field(min_length=3, max_length=600)
        installation_id: str = Field(min_length=1, max_length=40)
        account_id: str = Field(pattern=r"^[0-9]{12}$")
        config: dict = Field(default_factory=dict)
        trigger_token: Optional[str] = Field(default=None, max_length=1024)

    class ScmCompleteReq(BaseModel):
        summary: dict

    class ImageGateReq(BaseModel):
        """An image-assurance CI gate request: an SBOM to ingest + the gate policy to
        decide against. ``break_glass`` is an attributed, justified, time-boxed
        override; it only applies when the gate could not evaluate (never to wave a
        real finding through)."""
        doc: dict
        source_tool: Optional[str] = None
        target_resource: Optional[str] = None
        policy: Optional[dict] = None                # None → the configured/default gate
        environment: str = "production"
        break_glass: Optional[dict] = None           # {actor, justification, expires_epoch, ticket}

    class CopilotReq(BaseModel):
        question: str = Field(min_length=1, max_length=2000)

    class CustomControlReq(BaseModel):
        """An authored Control. `query` is a WQL object; cnapp_customcontrol.validate runs
        aws_wql.parse on it at WRITE time, so a malformed query is a 400 here rather than a
        control that silently matches nothing forever."""
        name: str
        query: dict
        severity: str = Field(default="MEDIUM", pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW)$")
        description: str = ""
        section: str = ""
        remediation_cmd: str = ""
        compliance: dict = Field(default_factory=dict)
        enabled: bool = True

    class CustomControlUpdateReq(BaseModel):
        name: Optional[str] = None
        query: Optional[dict] = None
        severity: Optional[str] = Field(default=None, pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW)$")
        description: Optional[str] = None
        section: Optional[str] = None
        remediation_cmd: Optional[str] = None
        compliance: Optional[dict] = None
        enabled: Optional[bool] = None

    class WhatIfReq(BaseModel):
        """Changes to try on a copy of an account's stored graph (cnapp_whatif.validate
        checks each against what the graph holds)."""
        changes: List[dict] = Field(default_factory=list)

    class CustomFrameworkReq(BaseModel):
        """A user-authored compliance framework. Each control references existing checks
        (check_ids) and/or saved custom controls (control_ids); cnapp_customframework.validate
        bounds + normalizes the shape at WRITE time. Evaluated at read-time only — it never
        enters COMPLIANCE_MAP / crosswalk.json / the frozen NIST universe."""
        name: str
        description: str = ""
        version: str = ""
        controls: List[dict] = Field(default_factory=list)  # [{id?,title,requirement?,check_ids[],control_ids[]}]

    class CustomFrameworkUpdateReq(BaseModel):
        name: Optional[str] = None
        description: Optional[str] = None
        version: Optional[str] = None
        controls: Optional[List[dict]] = None

    class CorrelationRuleReq(BaseModel):
        """A SIEM correlation rule: a matcher over detection facets + a time window + an entity
        grouping key + thresholds. cnapp_correlationrule.validate runs aws_siem_correlate.parse_match
        at WRITE time, so a malformed matcher is a 400 here. Correlated cases are display-only."""
        name: str
        description: str = ""
        severity: str = Field(default="HIGH", pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW)$")
        window_seconds: int = 3600
        group_by: str = Field(default="node_key", pattern=r"^(node_key|node_id|account|source)$")
        min_count: int = 2
        min_distinct_sources: int = 1
        match: dict = Field(default_factory=dict)   # {op:and|or, clauses:[{field,op,value}]}
        enabled: bool = True

    class CorrelationRuleUpdateReq(BaseModel):
        name: Optional[str] = None
        description: Optional[str] = None
        severity: Optional[str] = Field(default=None, pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW)$")
        window_seconds: Optional[int] = None
        group_by: Optional[str] = Field(default=None, pattern=r"^(node_key|node_id|account|source)$")
        min_count: Optional[int] = None
        min_distinct_sources: Optional[int] = None
        match: Optional[dict] = None
        enabled: Optional[bool] = None

    class ConnectionReq(BaseModel):
        """A non-AWS cloud connection (v27). Validation runs in cnapp_scopes at WRITE time:
        provider / environment / auth method / root scope kind, a credential REF (never a
        value), and a trust_binding that must not carry a secret."""
        provider: str
        environment: Optional[str] = None
        root_scope_kind: str
        root_scope_native_id: str
        auth_method: str
        credential_ref: Optional[str] = None
        trust_binding: Dict[str, Union[str, int, bool]] = Field(default_factory=dict)
        display_name: str = ""

    class ApplicationReq(BaseModel):
        """An Application (FR-2 / AD-02). Validation runs in cnapp_application at WRITE
        time against the aws_ownership.Application dataclass, so a selector that could
        never match is a 400 here rather than an entry that scores clean forever."""
        name: str
        owner: str = ""
        portfolio: str = ""
        criticality: str = Field(default="unclassified",
                                 pattern=r"^(crown-jewel|high|standard|unclassified)$")
        accounts: List[str] = Field(default_factory=list)
        tag_selectors: List[dict] = Field(default_factory=list)
        resource_arns: List[str] = Field(default_factory=list)
        id: Optional[str] = None

    class ApplicationUpdateReq(BaseModel):
        name: Optional[str] = None
        owner: Optional[str] = None
        portfolio: Optional[str] = None
        criticality: Optional[str] = Field(
            default=None, pattern=r"^(crown-jewel|high|standard|unclassified)$")
        accounts: Optional[List[str]] = None
        tag_selectors: Optional[List[dict]] = None
        resource_arns: Optional[List[str]] = None

    class WqlReq(BaseModel):
        query: dict                                  # a WQL query object (validated by aws_wql.parse)

    class OutsideInReq(BaseModel):
        # attack surface feature 5: an outside-in scan the customer ran, as a file
        format: str = Field(min_length=1)            # nmap_xml | nuclei_jsonl | httpx_jsonl | csv
        content: str = Field(min_length=1)
        tool: Optional[str] = None                   # required for csv; named for the others

    class DetectionReq(BaseModel):
        events: Union[dict, List[dict]]              # one raw detection or a batch
        source: str = Field(min_length=1)            # guardduty | securityhub | cloudtrail

    class EdrIngestReq(BaseModel):
        vendor: str = Field(min_length=1)            # crowdstrike | falco | guardduty-runtime | ocsf
        sensors: Optional[List[dict]] = None         # inventory feed -> coverage (runtime_monitored)
        detections: Optional[Union[dict, List[dict]]] = None   # threat feed -> THREAT_ON -> incidents

    class MalwareIngestReq(BaseModel):
        source: str = Field(min_length=1)            # guardduty-malware | clamav | yara
        events: Union[dict, List[dict]]              # one malware finding or a batch

    class SensorEnrollReq(BaseModel):
        """Owned eBPF runtime sensor enrollment (opt-in SKU). The raw token is hashed to
        a fingerprint and never stored; identity (instance/host/pod) binds detections to
        the same workload node."""
        sensor_id: Optional[str] = None              # omit → the hub assigns one
        hostname: Optional[str] = None
        instance_id: Optional[str] = None
        resource_arn: Optional[str] = None
        pod_name: Optional[str] = None
        pod_namespace: Optional[str] = None
        platform: Optional[str] = None               # linux-ebpf | kubernetes | ecs | ...
        version: Optional[str] = None
        token: Optional[str] = None                  # hashed to a fingerprint, not stored

    class SensorTelemetryReq(BaseModel):
        """Owned-sensor push: heartbeat/inventory (``sensors``) + runtime detections."""
        sensors: Optional[List[dict]] = None         # heartbeat rows (each carries sensor_id)
        detections: Optional[Union[dict, List[dict]]] = None   # runtime events -> incidents

    class OwnedSensorEntitlementReq(BaseModel):
        enabled: bool

    class RemediationWriteEntitlementReq(BaseModel):
        enabled: bool

    class RemediationApproveReq(BaseModel):
        """Attributed, justified, time-boxed approval for a cloud write (break-glass shape)."""
        break_glass: dict                            # {actor, justification>=20, expires_epoch, ticket}

    class IacSourceReq(BaseModel):
        """The provisioning repo's IaC, connected so code-remediation can patch source."""
        repo: str                                    # e.g. "acme/infra" (display + PR target)
        ref: str = "main"                            # base branch PRs open against
        files: dict = {}                             # repo-relative path -> file text

    class AdmissionWebhookEntitlementReq(BaseModel):
        enabled: bool

    class AdmissionReviewReq(BaseModel):
        """A K8s AdmissionReview the in-cluster webhook forwards for a decision."""
        review: dict                                 # the raw AdmissionReview (request.object is the pod/workload)
        policy: Optional[dict] = None                # optional per-call policy override

    class DeepDspmEntitlementReq(BaseModel):
        enabled: bool

    class DspmContentReq(BaseModel):
        """Deep-content DSPM push: per-datastore CLASSIFICATIONS the scoped sampler produced
        LOCALLY (data classes + counts + a redacted example). Raw content never appears here."""
        classifications: List[dict]                  # [{resource, node_id?, data_types, hits, confidence, sampled}]

    class AidrEntitlementReq(BaseModel):
        enabled: bool

    class AidrIngestReq(BaseModel):
        """AI-runtime-detection verdict push — the vendor-neutral overwatch.ai-detection/v1
        document. MonitorCloud reads ONLY the verdict fields; any content field is counted and
        left unread. Accepts the document fields directly (schema + detections)."""
        schema_: Optional[str] = Field(default=None, alias="schema")
        detections: List[dict]

        model_config = {"populate_by_name": True}

    class BehaviorIngestReq(BaseModel):
        cloudtrail: Optional[List[dict]] = None      # CloudTrail management-event window (UEBA baseline+recent)
        flow: Optional[List[dict]] = None            # VPC flow-log rows (new-peer / fan-out)
        split_epoch: Optional[int] = None            # events at/after this epoch are the "recent" window

    class WorkspaceReq(BaseModel):
        workspace_id: str = Field(min_length=1, max_length=64)
        name: str = ""
        slug: Optional[str] = None
        plan: Optional[str] = None

    class WorkspaceUpdateReq(BaseModel):
        name: Optional[str] = None
        slug: Optional[str] = None
        status: Optional[str] = None
        plan: Optional[str] = None

    class MemberReq(BaseModel):
        """A role grant.

        THE PATTERN IS DERIVED, NOT WRITTEN. It was once a hand-kept copy reading
        `^(viewer|ingest|admin)$`, which silently 422'd `auditor` and `analyst` —
        two of the four roles GET /roles offers and the store accepts — while
        defaulting new grants to `viewer`, the deprecated alias that same endpoint
        documents as the one thing new grants should not use.

        `viewer` stays ACCEPTED (a client that reads a legacy member's role and
        writes it back must not be rejected) but is no longer the default.
        """
        principal: str = Field(min_length=1)
        role: str = Field(default=cnapp_workspace.AUDITOR,
                          pattern="^(%s)$" % "|".join(cnapp_workspace.ACCEPTED_ROLES))

    class PlatformAdminReq(BaseModel):
        principal: str = Field(min_length=1)

    class RestrictionReq(BaseModel):
        """Restrict a member to visibility groups (P0.4). At least one group: a member
        restricted to nothing is a state a deleted group can leave behind, never one an
        administrator should create by accident."""
        group_ids: List[str] = Field(min_length=1)

    # ── multi-tenancy control-plane gates ──────────────────────────────────────
    def ws_admin_gate(ws_id: str, request: Request, response: Response,
                      principal: Principal = Depends(_effective_principal)):
        """A platform superadmin, or an admin member of ``{ws_id}`` — for managing a
        workspace's members/usage. A non-admin/non-member ⇒ 403; an authorized caller on a
        non-existent workspace ⇒ 404 (existence-hiding + avoids a FK IntegrityError 500 on
        a member write to a missing workspace)."""
        if not (principal.is_superadmin or principal.memberships.get(ws_id) == "admin"):
            raise HTTPException(status_code=403, detail="requires workspace admin")
        if service.get_workspace(ws_id) is None:
            raise HTTPException(status_code=404, detail="workspace not found")
        # Members, usage and visibility groups are the whole workspace: a restricted admin
        # who could edit them could lift their own restriction, or grant somebody else the
        # view they do not have.
        if _visibility_of(principal, ws_id) is not None:
            raise HTTPException(status_code=403, detail=UNRESTRICTED_ADMIN_REQUIRED)
        # Members, groups and usage are inside the workspace: suspended refuses the
        # writes, archived refuses all of it, the platform administrator included (A-3).
        enforce_workspace_status(request, response, [ws_id])
        return principal

    def ws_member_gate(ws_id: str, request: Request, response: Response,
                       principal: Principal = Depends(_effective_principal)):
        """A superadmin or any member of ``{ws_id}`` — for reading a workspace. A
        non-member ⇒ 404 (existence-hiding). An archived workspace's record is read only
        by a platform administrator, who needs it to restore the workspace (A-3)."""
        if principal.is_superadmin or ws_id in principal.workspaces():
            enforce_workspace_status(request, response, [ws_id],
                                     manager_read=principal.is_superadmin)
            return principal
        raise HTTPException(status_code=404, detail="workspace not found")

    # ── onboarding / validation (admin, private control plane) ────────────────
    @app.post("/accounts", status_code=201)
    def onboard(body: OnboardReq, scope: Scope = Depends(require("admin"))):
        try:
            return service.init_onboarding(body.account_id, region=body.region,
                                           method=body.method, alias=body.alias,
                                           workspace_id=scope.workspace_id)
        except ValueError as e:
            # a cross-tenant re-onboard (account already bound to another workspace), or
            # one into a different AWS partition than it lives in, is a conflict, not a
            # bad request
            msg = str(e)
            code = 409 if ("already bound to another workspace" in msg
                           or "is onboarded in AWS partition" in msg) else 400
            raise HTTPException(status_code=code, detail=msg)

    @app.post("/accounts/{account_id}/validate")
    def validate(account_id: str, org_mode: bool = Query(False),
                 scope: Scope = Depends(require("admin", object_scoped=True))):
        # ``account_gate``, plus one more way in (A-6): a workspace with a live claim on an
        # account whose records ANOTHER workspace holds validates its own claim here, with
        # its own ExternalId. Everyone else gets the gate's 404, worded the same.
        from hub import cnapp_claims
        awaiting = getattr(service, "claim_awaiting_validation", None)
        claim = awaiting(account_id, scope.workspace_id) if callable(awaiting) else None
        try:
            if claim is not None and visible(scope, account_id):
                return service.validate_claimed_account(account_id, scope.workspace_id,
                                                        org_mode=org_mode)
            if not service.account_in_scope(account_id, workspace_id=scope.workspace_id,
                                            is_superadmin=scope.principal.is_superadmin) \
                    or not visible(scope, account_id):
                raise HTTPException(status_code=404, detail="account not found")
            return service.validate_account(account_id, org_mode=org_mode)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except cnapp_claims.ClaimError as e:
            raise HTTPException(status_code=409, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # ── onboarding claims (review 2026-11-22, A-6) ────────────────────────────
    # An account id or a root scope uid is CLAIMED at onboarding and bound only once the
    # connection validates (hub/cnapp_claims.py). A claim is its workspace's: another
    # workspace's claim id is a 404, never a 403, and the list shows only the caller's.
    # A restricted member sees and acts on the claims whose account or scope their
    # groups grant.
    def _claim_or_404(claim_id: str, scope: Scope) -> dict:
        claim = service.get_claim(claim_id, workspace_id=scope.workspace_id)
        if claim is None or not visible(scope, claim["subject"]):
            raise HTTPException(status_code=404, detail="claim not found")
        return claim

    def _claim_call(fn):
        from hub import cnapp_claims, cnapp_scopes
        try:
            return fn()
        except KeyError:
            raise HTTPException(status_code=404, detail="claim not found")
        except (cnapp_claims.ClaimError, cnapp_scopes.ScopeConflict) as e:
            raise HTTPException(status_code=409, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/claims")
    def list_claims(scope: Scope = Depends(require("auditor"))):
        return visible_rows(scope, service.list_claims(workspace_id=scope.workspace_id),
                            key="subject")

    @app.get("/claims/{claim_id}")
    def get_claim(claim_id: str, scope: Scope = Depends(require("auditor"))):
        claim = service.get_claim(claim_id, workspace_id=scope.workspace_id)
        if claim is None or not visible(scope, claim["subject"]):
            raise HTTPException(status_code=404, detail="claim not found")
        return claim

    @app.post("/claims/{claim_id}/validate")
    def validate_claim(claim_id: str,
                       scope: Scope = Depends(require("admin", object_scoped=True))):
        """Prove the claim: assume the role, or read the scope, with the trust deployed
        for THIS claim. Success binds the id to the caller's workspace."""
        claim = _claim_or_404(claim_id, scope)
        return _claim_call(lambda: service.validate_claim(
            claim_id, workspace_id=claim["workspace_id"]))

    @app.post("/claims/{claim_id}/release")
    def release_claim(claim_id: str,
                      scope: Scope = Depends(require("admin", object_scoped=True))):
        """Give the claim up. Scanning stops; what was stored stays in this workspace."""
        claim = _claim_or_404(claim_id, scope)
        return _claim_call(lambda: service.release_claim(
            claim_id, workspace_id=claim["workspace_id"],
            released_by=scope.principal.subject))

    # ── inventory (viewer) ────────────────────────────────────────────────────
    @app.get("/accounts")
    def list_accounts(onboarding_status: Optional[str] = None, health: Optional[str] = None,
                      scope: Scope = Depends(require("auditor"))):
        return service.list_accounts(onboarding_status=onboarding_status, health=health,
                                     workspace_id=scope.workspace_id,
                                     visible=scope.visibility)

    @app.get("/accounts/{account_id}", dependencies=[Depends(account_gate("auditor"))])
    def get_account(account_id: str):
        a = service.get_account(account_id)
        if not a:
            raise HTTPException(status_code=404, detail="account not found")
        return a

    # ── scanning (admin) ──────────────────────────────────────────────────────
    @app.post("/scans", status_code=202)
    # ANALYST, not admin: running a scan is the core operate-the-product action.
    # It costs compute and reads the accounts already onboarded — it cannot add
    # an account, change a schedule, or send a finding anywhere. Those stay
    # admin, which is where the analyst/admin line actually falls.
    def trigger_scan(body: ScanReq, scope: Scope = Depends(require("analyst"))):
        # A restricted analyst's `all` covers their groups, and an explicit id outside them
        # is skipped exactly as another tenant's is.
        args = dict(all=body.all, workspace_id=scope.workspace_id,
                    is_superadmin=scope.principal.is_superadmin, visible=scope.visibility)
        out = {"job_ids": service.trigger_scan(body.account_ids, **args)}
        # A platform administrator's sweep reaches every workspace, and a suspended
        # one's accounts are left out of it. They are named with the reason, so the
        # answer never reads as "everything was queued" (A-3, CLAUDE.md rule 2).
        holds = getattr(service, "scan_holds", None)
        held = holds(body.account_ids, **args) if callable(holds) else []
        if held:
            out["held"] = held
        return out

    @app.get("/scans/{job_id}")
    def get_scan(job_id: str, scope: Scope = Depends(require("auditor"))):
        # a scan job is account-scoped (carries account_id); isolate on its owner and
        # 404 (existence-hiding) when the job is unknown OR belongs to another tenant OR
        # to an account outside the caller's visibility groups
        j = service.get_scan_job(job_id)
        if not j or not service.account_in_scope(
                j["account_id"], workspace_id=scope.workspace_id,
                is_superadmin=scope.principal.is_superadmin) \
                or not visible(scope, j["account_id"]):
            raise HTTPException(status_code=404, detail="job not found")
        return j

    # ── continuous scheduling + lifecycle/drift readers ───────────────────────
    @app.post("/scans/schedule-tick")
    def schedule_tick(scope: Scope = Depends(require("admin"))):
        # a tenant admin sweeps only their own workspace's due accounts; a superadmin (no
        # workspace selected) sweeps every tenant — the platform-wide cron behaviour
        return {"job_ids": service.schedule_due_scans(workspace_id=scope.workspace_id)}

    @app.put("/accounts/{account_id}/schedule", dependencies=[Depends(account_gate("admin"))])
    def set_schedule(account_id: str, body: ScheduleReq):
        try:
            return service.set_scan_schedule(account_id, body.schedule)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/accounts/{account_id}/trend", dependencies=[Depends(account_gate("auditor"))])
    def trend(account_id: str):
        return service.get_trend(account_id)

    @app.get("/accounts/{account_id}/forecast",
             dependencies=[Depends(account_gate("auditor"))])
    def forecast(account_id: str, horizon_days: int = 30):
        """Where the posture score is heading, or an explicit refusal to say.

        Separate from /trend on purpose: /trend reports what was measured, this
        reports an extrapolation. Below three usable months the response carries
        `value: null` and a reason rather than a labelled number — see aws_trend.
        """
        if horizon_days <= 0:
            raise HTTPException(status_code=400,
                                detail="horizon_days must be positive")
        return service.get_forecast(account_id, horizon_days=horizon_days)

    @app.get("/accounts/{account_id}/mttr", dependencies=[Depends(account_gate("auditor"))])
    def mttr(account_id: str):
        return service.get_mttr(account_id)

    @app.get("/accounts/{account_id}/drift", dependencies=[Depends(account_gate("auditor"))])
    def drift(account_id: str):
        return service.get_drift(account_id)

    # ── results (viewer) ──────────────────────────────────────────────────────
    @app.get("/accounts/{account_id}/issues", dependencies=[Depends(account_gate("auditor"))])
    def issues(account_id: str, severity: Optional[str] = None,
               status: Optional[str] = None):
        return service.get_issues(account_id, severity=severity, status=status)

    @app.get("/accounts/{account_id}/paths", dependencies=[Depends(account_gate("auditor"))])
    def paths(account_id: str):
        return service.get_paths(account_id)

    @app.get("/accounts/{account_id}/paths/proof",
             dependencies=[Depends(account_gate("auditor"))])
    def path_proofs(account_id: str):
        """What was read to establish each hop of each ranked path, and how to re-read it."""
        try:
            out = service.path_proofs(account_id)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return out

    @app.post("/accounts/{account_id}/paths/whatif",
              dependencies=[Depends(account_gate("auditor"))])
    def path_whatif(account_id: str, body: WhatIfReq):
        """What removing a hop or a node would sever, worked out on a copy of the stored
        graph. A POST because it carries a body, not because it writes: nothing is
        stored and nothing outside the hub is called."""
        from engine import cnapp_whatif
        try:
            out = service.path_whatif(account_id, body.changes)
        except cnapp_whatif.ChangeError as e:
            raise HTTPException(status_code=422, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return out

    @app.get("/accounts/{account_id}/graph", dependencies=[Depends(account_gate("auditor"))])
    def graph(account_id: str):
        return service.get_graph(account_id)

    @app.get("/accounts/{account_id}/external-surface")
    def external_surface(account_id: str, scope: Scope = Depends(account_gate("auditor"))):
        # EASM: internet-facing assets + validated exploit paths (read-only). No scan
        # for the account -> 404; a scan with no internet surface -> empty inventory.
        # Each asset's ownership and DNS names (feature 7) are joined over the caller's
        # workspace and, for a restricted member, the accounts in their groups only.
        r = service.get_external_surface(
            account_id, own_ctx=service.surface_ownership_ctx(
                workspace_id=scope.workspace_id, visible=scope.visibility),
            trusted_workspace=scope.workspace_id or "")
        if r is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.get("/accounts/{account_id}/apis", dependencies=[Depends(account_gate("auditor"))])
    def account_apis(account_id: str):
        # P6.1/P6.2: the APIs the latest scan read, and every OpenAPI spec ingested for the
        # account with its binding and posture. Nothing scanned and nothing ingested -> 404.
        r = service.api_inventory(account_id)
        if not r["scanned"] and not r["specs"]:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.post("/accounts/{account_id}/graph/query",
              dependencies=[Depends(account_gate("auditor"))])
    def graph_query(account_id: str, body: WqlReq):
        # read-only WQL over the persisted graph; a malformed/unsafe query → 400, no scan → 404
        try:
            r = service.run_wql(account_id, body.query)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if r is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.get("/accounts/{account_id}/graph/blast-radius",
             dependencies=[Depends(account_gate("auditor"))])
    def blast_radius(account_id: str, node: str = Query(min_length=1),
                     max_hops: int = Query(8, ge=1, le=12)):
        # read-only reverse+forward reachability over the persisted graph; the node is
        # resolved strictly against THIS account's graph (unknown -> exists:false, 200).
        r = service.get_blast_radius(account_id, node, max_hops=max_hops)
        if r is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.get("/accounts/{account_id}/summary", dependencies=[Depends(account_gate("auditor"))])
    def account_summary(account_id: str):
        s = service.get_account_summary(account_id)
        if not s:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return s

    @app.get("/accounts/{account_id}/findings", dependencies=[Depends(account_gate("auditor"))])
    def findings(account_id: str):
        return service.get_finding_catalog(account_id)

    @app.get("/org/overview")
    def org_overview(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_overview(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/clouds")
    def org_clouds(scope: Scope = Depends(require("auditor"))):
        """Posture by cloud for the caller's workspace: every provider with scopes, how
        many a scan covers, and the posture of the covered ones."""
        return declared(scope, service.clouds(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/workqueue")
    def org_work_queue(scope: Scope = Depends(require("auditor"))):
        """Every open finding of the workspace in one order, each row saying why it is
        there and who owns it. Accounts a visibility group hides contribute nothing."""
        try:
            return declared(scope, service.work_queue(
                workspace_id=scope.workspace_id, visible=scope.visibility))
        except ValueError as e:
            raise HTTPException(status_code=501, detail=str(e))

    @app.get("/org/coverage-gate")
    def org_coverage_gate(scope: Scope = Depends(require("auditor"))):
        """What the headline figures rest on: each account's coverage verdict, and how
        many are qualified. Accounts a visibility group hides are neither judged nor
        listed."""
        return declared(scope, service.org_coverage_gate(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/cloudrisk")
    def org_cloud_risk(scope: Scope = Depends(require("auditor"))):
        """The CloudRisk Score: the composite risk model (docs/RISK_MODEL.md) over the
        caller's workspace, and per account. The accounts a visibility group hides are
        neither scored nor listed."""
        return declared(scope, service.cloud_risk(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/findings")
    def org_findings(clouds: str = "aws", provider: Optional[str] = None,
                     scope: Scope = Depends(require("auditor"))):
        # clouds=all adds every non-AWS scope's catalog, each row naming its provider;
        # provider= narrows that to one cloud. A provider filter on the AWS-only default
        # would read as "this cloud has no findings", so it needs clouds=all.
        _checked_filter(provider)
        if clouds not in ("aws", "all"):
            raise HTTPException(status_code=400, detail="clouds must be aws or all")
        if provider is not None and clouds != "all":
            raise HTTPException(status_code=400, detail="provider= needs clouds=all")
        rows = service.org_findings(workspace_id=scope.workspace_id, visible=scope.visibility,
                                    clouds=clouds)
        if provider is not None:
            rows = [r for r in rows if r.get("provider") == provider]
        return declared(scope, rows)

    @app.get("/org/attack-paths")
    def org_attack_paths(scope: Scope = Depends(require("auditor"))):
        # cross-account attack paths over the unioned estate graph (read-only).
        return declared(scope, service.org_attack_paths(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/cross-cloud/attack-paths")
    def org_cross_cloud_attack_paths(scope: Scope = Depends(require("auditor"))):
        # cross-cloud paths across the workspace's non-AWS scopes: a Kubernetes cluster
        # into the Azure subscription its workloads federate into (read-only).
        return declared(scope, service.cross_cloud_attack_paths(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/external-surface")
    def org_external_surface(scope: Scope = Depends(require("auditor"))):
        # fleet EASM: internet-facing assets + validated exploit paths, every account.
        return declared(scope, service.org_external_surface(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/outside-estate")
    def org_outside_estate(scope: Scope = Depends(require("auditor"))):
        # attack surface feature 3: DNS names, addresses and organisation accounts the
        # estate points at outside what MonitorCloud scans (read-only, stored data only)
        return declared(scope, service.outside_estate(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/apis")
    def org_apis(scope: Scope = Depends(require("auditor"))):
        # P6.1: every scope's API entries in the caller's workspace (capped, declared).
        return declared(scope, service.org_api_inventory(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/image-assurance")
    def org_image_assurance(scope: Scope = Depends(require("auditor"))):
        # fleet image-assurance posture: every account's registry images + gate verdict.
        return declared(scope, service.org_image_assurance(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/threat-intel")
    def org_threat_intel(scope: Scope = Depends(require("auditor"))):
        # fleet adversary-context roll-up: enriched CVEs + IOC matches, every account.
        return declared(scope, service.org_threat_intel(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/cves/{cve_id}")
    def org_cve_detail(cve_id: str, scope: Scope = Depends(require("auditor"))):
        """One CVE: what the signature database and the threat feed hold on it, and the
        resources in the caller's accounts that carry it."""
        d = service.cve_detail(cve_id, workspace_id=scope.workspace_id,
                               visible=scope.visibility)
        if d is None:
            raise HTTPException(status_code=404, detail="there is no data on this CVE")
        return declared(scope, d)

    @app.get("/org/attack")
    def org_attack(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_attack_coverage(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/d3fend")
    def org_d3fend(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_d3fend_coverage(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── Projects (LBI/MBI/HBI business-impact grouping; read-only roll-up) ──────
    # A project belongs to ONE workspace (its config entry's workspace_id; unbound = the
    # default workspace): a tenant lists only its own, and another tenant's id is the same
    # 404 as an unknown one (review R-27).
    @app.get("/projects")
    def projects(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.list_projects(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/projects/{project_id}")
    def project_detail(project_id: str, scope: Scope = Depends(require("auditor"))):
        p = service.project_summary(project_id, workspace_id=scope.workspace_id,
                                    visible=scope.visibility)
        if p is None:
            raise HTTPException(status_code=404, detail="project not found")
        return declared(scope, p)

    # ── Controls (saved-WQL-query-as-Control; read-only org roll-up) ────────────
    @app.get("/controls")
    def controls(scope: Scope = Depends(require("auditor"))):
        # a saved query is configuration and can name an account literally: scrubbed for
        # a restricted reader, like a connector's rules
        return _config_as_seen(scope, service.list_controls(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── Authored Controls (v16): CRUD over the same object GET /controls rolls up ──
    # Writes are ws-admin gated: a Control becomes a finding in every account in the
    # workspace, so authoring one is an administrative act, not a viewer action.
    def _control_store():
        store = getattr(service, "custom_controls", None)
        if store is None:
            raise HTTPException(status_code=501,
                                detail="authored controls are not enabled on this deployment")
        return store

    def _control_ws(scope) -> str:
        # A control must belong to exactly one workspace. A superadmin operating with no
        # workspace selected has no unambiguous home for it, so refuse rather than guess.
        if not scope.workspace_id:
            raise HTTPException(status_code=400,
                                detail="select a workspace before authoring a control")
        return scope.workspace_id

    @app.post("/controls", status_code=201)
    def create_control(body: CustomControlReq,
                       scope: Scope = Depends(require("admin"))):
        from hub import cnapp_customcontrol
        try:
            return _control_store().create(_control_ws(scope), body.model_dump(),
                                           created_by=scope.principal.subject)
        except cnapp_customcontrol.ControlError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.put("/controls/{control_id}")
    def update_control(control_id: str, body: CustomControlUpdateReq,
                       scope: Scope = Depends(require("admin"))):
        from hub import cnapp_customcontrol
        try:
            out = _control_store().update(_control_ws(scope), control_id,
                                          body.model_dump(exclude_none=True))
        except cnapp_customcontrol.ControlError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="control not found")
        return out

    @app.delete("/controls/{control_id}", status_code=204)
    def delete_control(control_id: str, scope: Scope = Depends(require("admin"))):
        if not _control_store().delete(_control_ws(scope), control_id):
            raise HTTPException(status_code=404, detail="control not found")

    # ── Application registry (v17): the AD-02 dependency FR-2 rests on ──────────
    # Writes are ws-admin gated for the same reason Controls are, and one more: an
    # Application decides WHOSE findings these are and who receives the scorecard.
    # Editing one re-attributes other people's work.
    def _app_store():
        store = getattr(service, "applications", None)
        if store is None:
            raise HTTPException(
                status_code=501,
                detail="the application registry is not enabled on this deployment")
        return store

    def _app_ws(scope) -> str:
        if not scope.workspace_id:
            raise HTTPException(
                status_code=400,
                detail="select a workspace before defining an application")
        return scope.workspace_id

    def _with_warnings(record: dict) -> dict:
        """Attach the non-fatal problems to the response.

        A mis-scoped application does not fail loudly: it renders a scorecard,
        reports zero findings, and is indistinguishable from one that is genuinely
        clean. Returning the warnings WITH the created object is what lets the
        console say so at the moment of saving, rather than leaving the author to
        infer it from a suspiciously good grade weeks later.
        """
        from hub import cnapp_application
        return {**record, "warnings": list(cnapp_application.warnings_for(record))}

    def _app_as_seen(scope: Scope, record: dict) -> dict:
        """An application as a restricted reader may see it. The registry is workspace
        configuration and stays readable, but it NAMES accounts: an account id, or a
        resource ARN, outside the reader's groups is dropped rather than disclosed, and a
        warning that names one goes with it."""
        out = _with_warnings(record)
        vis = scope.visibility
        if vis is None:
            return out
        return {**out,
                "accounts": [a for a in out.get("accounts") or [] if vis.sees(str(a))],
                "resource_arns": [r for r in out.get("resource_arns") or []
                                  if not vis.names_hidden_account(str(r))],
                "warnings": [w for w in out.get("warnings") or []
                             if not vis.names_hidden_account(str(w))]}

    @app.get("/applications")
    def list_applications(scope: Scope = Depends(require("auditor"))):
        return [_app_as_seen(scope, a) for a in _app_store().list(scope.workspace_id)]

    @app.get("/applications/{app_id}")
    def get_application(app_id: str, scope: Scope = Depends(require("auditor"))):
        out = _app_store().get(scope.workspace_id, app_id)
        if out is None:
            raise HTTPException(status_code=404, detail="application not found")
        return _app_as_seen(scope, out)

    @app.post("/applications", status_code=201)
    def create_application(body: ApplicationReq,
                           scope: Scope = Depends(require("admin"))):
        from hub import cnapp_application
        try:
            out = _app_store().create(_app_ws(scope), body.model_dump(),
                                      created_by=scope.principal.subject)
        except cnapp_application.ApplicationError as e:
            raise HTTPException(status_code=400, detail=str(e))
        return _with_warnings(out)

    @app.put("/applications/{app_id}")
    def update_application(app_id: str, body: ApplicationUpdateReq,
                           scope: Scope = Depends(require("admin"))):
        from hub import cnapp_application
        try:
            out = _app_store().update(_app_ws(scope), app_id,
                                      body.model_dump(exclude_none=True))
        except cnapp_application.ApplicationError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="application not found")
        return _with_warnings(out)

    @app.delete("/applications/{app_id}", status_code=204)
    def delete_application(app_id: str, scope: Scope = Depends(require("admin"))):
        if not _app_store().delete(_app_ws(scope), app_id):
            raise HTTPException(status_code=404, detail="application not found")

    # ── Multi-cloud connections + scopes (v27, F4/F7) ───────────────────────────
    # A connection stores HOW the hub reaches a non-AWS root scope; it is ws-admin gated
    # because it names a credential. Scopes (AWS accounts projected + every other cloud's
    # stored scopes) are auditor-readable. A scope outside the caller's workspace is a
    # 404, never a 403 — existence-hiding, as for accounts and connectors.
    def _scope_store():
        store = getattr(service, "scopes", None)
        if store is None:
            raise HTTPException(
                status_code=501,
                detail="multi-cloud connections are not enabled on this deployment")
        return store

    def _connector_secret_named(key: str) -> bool:
        """Does any notification or SCM connector hold this secret? Those secrets are
        minted by the hub for one workspace's connector, under whatever prefix the
        deployment uses, and are never a cloud credential of anybody's (RF-3)."""
        from hub import cnapp_secrets
        store = getattr(service, "connectors", None)
        if store is None or not key:
            return False
        try:
            conns = store.list_connectors()
        except Exception:                                # noqa: BLE001
            return False
        return any(cnapp_secrets.name_key(str(getattr(c, "secret_ref", "") or "")
                                          .split("://", 1)[-1]) == key for c in conns)

    def _conn_ws(scope) -> str:
        if not scope.workspace_id:
            raise HTTPException(
                status_code=400,
                detail="select a workspace before adding a cloud connection")
        return scope.workspace_id

    def scope_gate(min_role: str, *, ingest: bool = False):
        """Role gate + tenant isolation for a scope route; a scope outside a restricted
        caller's visibility groups is the same 404 as one in another workspace.

        ``ingest=True`` is ``account_gate``'s ingest rule for a scope route that WRITES
        pushed data (review R-57): an AWS account must also be onboarded, active and bound
        to the caller's workspace, never the legacy ws-default fallback the read gate
        allows, so an ingest token cannot seed an account another workspace onboards
        later. Another cloud's scope is already bound to the workspace that connected it."""
        def dep(scope_uid: str,
                scope: Scope = Depends(require(min_role, object_scoped=True))):
            if not service.scope_in_scope(scope_uid, workspace_id=scope.workspace_id,
                                          is_superadmin=scope.principal.is_superadmin) \
                    or not visible(scope, scope_uid) \
                    or service.get_scope(scope_uid) is None \
                    or (ingest and not service.account_accepts_ingest(
                        scope_uid, workspace_id=scope.workspace_id,
                        is_superadmin=scope.principal.is_superadmin)):
                raise HTTPException(status_code=404, detail="scope not found")
            return scope
        return dep

    @app.post("/connections", status_code=201)
    def create_connection(body: ConnectionReq, scope: Scope = Depends(require("admin"))):
        from hub import cnapp_scopes
        # A `credential_ref` names a secret in the HUB's secret store, and the store
        # resolves whatever name it is given. The only check was the scheme, so a tenant
        # admin could name a secret the hub minted for ANOTHER tenant (the names are
        # predictable: overwatch/gcp-<kind>-<id>, overwatch/k8s-<uid>, ...) and scan with
        # that tenant's credential into their own workspace (adversarial review
        # 2026-11-22). A caller-supplied ref may therefore name neither a secret in the
        # hub's own namespace (its connect flows write there, and do not come through this
        # route) nor one another workspace's connection already uses. One refusal, worded
        # the same for both, so it does not say which secrets exist.
        ref = getattr(body, "credential_ref", None)
        if ref and not scope.principal.is_superadmin:
            from hub import cnapp_secrets
            # A plain secret name only: an ARN or a name with spaces is the same secret
            # under another spelling, which the comparisons below would not see.
            name = cnapp_secrets.tenant_secret_name(str(ref))
            key = cnapp_secrets.name_key(name or "")
            hub_owned = any(key.startswith(p) for p in cnapp_secrets.hub_prefixes(
                writer=getattr(service, "secret_writer", None)))
            if name is None or hub_owned or \
                    _connector_secret_named(key) or \
                    _scope_store().credential_ref_used_elsewhere(_conn_ws(scope), str(ref)) or \
                    service.claim_ref_used_elsewhere(_conn_ws(scope), str(ref)):
                raise HTTPException(
                    status_code=400,
                    detail="that credential_ref cannot be used by this workspace. Store the "
                           "credential under a name that you choose, or connect through the "
                           "provider's onboarding.")
        _scope_store()
        try:
            # Through the claim: a root scope another workspace holds without having
            # validated it is answered with a pending claim, not a conflict (A-6).
            out = service.claim_connection(_conn_ws(scope), body.model_dump(),
                                           created_by=scope.principal.subject)
        except cnapp_scopes.ScopeConflict as e:
            raise HTTPException(status_code=409, detail=str(e))
        except cnapp_scopes.ScopeError as e:
            raise HTTPException(status_code=400, detail=str(e))
        return {**out, "warnings": cnapp_scopes.connection_warnings(out)}

    def _checked_filter(provider: Optional[str], environment: Optional[str] = None):
        from hub import cnapp_scopes
        try:
            cnapp_scopes.check_filter(provider, environment)
        except cnapp_scopes.ScopeError as e:
            raise HTTPException(status_code=400, detail=str(e))

    class AzureConsentReq(BaseModel):
        environment: str = "public"

    class AzureConsentDone(BaseModel):
        state: str
        tenant: str = ""
        admin_consent: str = ""
        error: str = ""

    def _onboarding():
        _scope_store()
        if getattr(service, "consents", None) is None:
            raise HTTPException(status_code=501,
                                detail="Azure onboarding is not enabled on this deployment")

    @app.post("/connections/azure/consent", status_code=201)
    def start_azure_consent(body: AzureConsentReq, scope: Scope = Depends(require("admin"))):
        """The admin-consent link for the MonitorCloud app, carrying a single-use state bound
        to the caller's workspace."""
        _onboarding()
        try:
            return service.start_azure_consent(body.environment,
                                               workspace_id=_conn_ws(scope),
                                               created_by=scope.principal.subject)
        except (KeyError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/connections/azure/consent/complete", status_code=201)
    def complete_azure_consent(body: AzureConsentDone, scope: Scope = Depends(require("admin"))):
        """What the console posts after Microsoft redirects back: the state and the tenant."""
        from hub import cnapp_consent, cnapp_scopes
        _onboarding()
        try:
            out = service.complete_azure_consent(
                body.state, tenant=body.tenant, admin_consent=body.admin_consent,
                error=body.error, workspace_id=_conn_ws(scope),
                created_by=scope.principal.subject)
        except cnapp_consent.ConsentError as e:
            raise HTTPException(status_code=e.status, detail=str(e))
        except cnapp_scopes.ScopeConflict as e:
            raise HTTPException(status_code=409, detail=str(e))
        except (cnapp_scopes.ScopeError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        return {**out, "warnings": cnapp_scopes.connection_warnings(out)}

    class KubernetesConnectReq(BaseModel):
        api_server: str
        ca_data: str
        token: str
        display_name: str = ""

    @app.post("/connections/kubernetes", status_code=201)
    def connect_kubernetes(body: KubernetesConnectReq, scope: Scope = Depends(require("admin"))):
        """Connect a cluster with a token for the overwatch-reader role. The token is stored
        behind a secret reference and never returned."""
        from hub import cnapp_scopes
        _scope_store()
        try:
            out = service.connect_kubernetes(body.model_dump(), workspace_id=_conn_ws(scope),
                                             created_by=scope.principal.subject)
        except cnapp_scopes.ScopeConflict as e:
            raise HTTPException(status_code=409, detail=str(e))
        except (cnapp_scopes.ScopeError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        return {**out, "warnings": cnapp_scopes.connection_warnings(out)}

    class GcpConnectReq(BaseModel):
        root_scope_kind: str
        root_scope_native_id: str
        service_account_email: str
        auth_method: str = "workload_identity_federation"
        audience: str = ""
        key_json: str = ""
        workspace_customer_id: str = ""
        workspace_admin_subject: str = ""
        display_name: str = ""

    @app.post("/connections/gcp", status_code=201)
    def connect_gcp(body: GcpConnectReq, scope: Scope = Depends(require("admin"))):
        """Connect a Google Cloud organization, folder or project through the scanner
        service account: keyless through a workload identity pool provider, or with a key
        that is stored behind a secret reference and never returned."""
        from hub import cnapp_scopes
        _scope_store()
        try:
            out = service.connect_gcp(body.model_dump(), workspace_id=_conn_ws(scope),
                                      created_by=scope.principal.subject)
        except cnapp_scopes.ScopeConflict as e:
            raise HTTPException(status_code=409, detail=str(e))
        except (cnapp_scopes.ScopeError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        return {**out, "warnings": cnapp_scopes.connection_warnings(out)}

    class OracleConnectReq(BaseModel):
        tenancy_ocid: str
        user_ocid: str
        fingerprint: str
        region: str
        private_key_pem: str
        environment: str = "oc1"
        display_name: str = ""

    @app.post("/connections/oracle", status_code=201)
    def connect_oracle(body: OracleConnectReq, scope: Scope = Depends(require("admin"))):
        """Connect an Oracle Cloud tenancy with an API key. The private key is stored behind
        a secret reference and never returned."""
        from hub import cnapp_scopes
        _scope_store()
        try:
            out = service.connect_oracle(body.model_dump(), workspace_id=_conn_ws(scope),
                                         created_by=scope.principal.subject)
        except cnapp_scopes.ScopeConflict as e:
            raise HTTPException(status_code=409, detail=str(e))
        except (cnapp_scopes.ScopeError, ValueError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        return {**out, "warnings": cnapp_scopes.connection_warnings(out)}

    @app.post("/connections/{connection_id}/validate")
    def validate_connection(connection_id: str, scope: Scope = Depends(require("admin"))):
        """Prove the connection works now: the tenant it reaches and what it can see."""
        _scope_store()
        try:
            return service.validate_connection(connection_id, workspace_id=scope.workspace_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="connection not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/connections")
    def list_connections(provider: Optional[str] = None, environment: Optional[str] = None,
                         scope: Scope = Depends(require("auditor"))):
        _checked_filter(provider, environment)
        # A connection is the root of the scopes it reaches: a restricted member sees it
        # when their groups grant its root scope.
        return visible_rows(scope, _scope_store().list_connections(
            service._scoped_ws(scope.workspace_id), provider=provider,
            environment=environment), key="root_scope_uid")

    @app.get("/connections/{connection_id}/history")
    def connection_history(connection_id: str, scope: Scope = Depends(require("auditor"))):
        # every status and health change of the connection, newest first (schema v54)
        conn = _scope_store().get_connection(service._scoped_ws(scope.workspace_id),
                                             connection_id)
        if conn is None or not visible(scope, conn.get("root_scope_uid")):
            raise HTTPException(status_code=404, detail="connection not found")
        return service.connection_history(connection_id, workspace_id=scope.workspace_id)

    @app.get("/connections/{connection_id}")
    def get_connection(connection_id: str, scope: Scope = Depends(require("auditor"))):
        out = _scope_store().get_connection(service._scoped_ws(scope.workspace_id),
                                            connection_id)
        if out is None or not visible(scope, out.get("root_scope_uid")):
            raise HTTPException(status_code=404, detail="connection not found")
        return out

    @app.get("/scopes")
    def list_scopes(provider: Optional[str] = None, scope: Scope = Depends(require("auditor"))):
        _checked_filter(provider)
        return service.list_scopes(workspace_id=scope.workspace_id, provider=provider,
                                   visible=scope.visibility)

    @app.get("/scopes/{scope_uid}")
    def get_scope(scope_uid: str, scope: Scope = Depends(scope_gate("auditor"))):
        # a visible scope under a hidden parent does not name the parent
        return service._visible_scope_row(service.get_scope(scope_uid), scope.visibility)

    @app.get("/scopes/{scope_uid}/findings", dependencies=[Depends(scope_gate("auditor"))])
    def scope_findings(scope_uid: str):
        return service.scope_findings(scope_uid)

    # The console's view of any scope (console v1), behind scope_gate like the route
    # above. Each answers 200 with ``scanned: false`` for a scope no scan has reached:
    # "never looked" is a state the screen shows, not a 404 and not an empty estate.
    @app.get("/scopes/{scope_uid}/summary", dependencies=[Depends(scope_gate("auditor"))])
    def scope_summary(scope_uid: str):
        return service.scope_summary(scope_uid)

    @app.get("/scopes/{scope_uid}/catalog", dependencies=[Depends(scope_gate("auditor"))])
    def scope_catalog(scope_uid: str):
        return service.scope_catalog(scope_uid)

    @app.get("/scopes/{scope_uid}/external-surface",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_external_surface(scope_uid: str):
        # attack surface feature 2: one scope's internet-facing assets, any cloud, under
        # the scope head; a scope no scan has reached says so (scanned: false)
        return service.scope_external_surface(scope_uid)

    @app.get("/scopes/{scope_uid}/paths", dependencies=[Depends(scope_gate("auditor"))])
    def scope_paths(scope_uid: str):
        return service.scope_paths(scope_uid)

    @app.post("/scopes/{scope_uid}/paths/whatif", dependencies=[Depends(scope_gate("auditor"))])
    def scope_path_whatif(scope_uid: str, body: Optional[WhatIfReq] = None):
        """Any scope's twin of /accounts/{id}/paths/whatif. A POST because it carries a
        body, not because it writes: nothing is stored and nothing outside the hub is
        called. A request with no change, or a change the graph cannot take, is a 400."""
        from engine import cnapp_whatif
        try:
            out = service.scope_path_whatif(scope_uid, (body.changes if body else []))
        except cnapp_whatif.ChangeError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="no scan results for this scope")
        return out

    @app.get("/scopes/{scope_uid}/paths/proof", dependencies=[Depends(scope_gate("auditor"))])
    def scope_path_proofs(scope_uid: str):
        # any scope's twin of /accounts/{id}/paths/proof: each cloud's own proof rules
        return service.scope_path_proofs(scope_uid)

    @app.get("/scopes/{scope_uid}/graph", dependencies=[Depends(scope_gate("auditor"))])
    def scope_graph(scope_uid: str):
        return service.scope_graph(scope_uid)

    @app.get("/scopes/{scope_uid}/graph/blast-radius",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_blast_radius(scope_uid: str, node: Optional[str] = None,
                           max_hops: int = Query(8, ge=1, le=12)):
        # any scope's twin of /accounts/{id}/graph/blast-radius: the node is resolved
        # against THIS scope's stored graph; a scope no scan reached says scanned: false
        return service.scope_blast_radius(scope_uid, node, max_hops=max_hops)

    @app.get("/org/scope-paths")
    def org_scope_paths(scope: Scope = Depends(require("auditor"))):
        # every non-AWS scope's ranked attack paths, each naming its provider and scope,
        # for the org Attack Paths list beside the AWS estate's (/org/overview)
        return declared(scope, service.org_scope_paths(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/scopes/{scope_uid}/code-remediations",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_code_remediations(scope_uid: str):
        """Code-to-cloud for any scope: an Azure or GCP finding traced to the azurerm_* /
        google_* block or ARM resource that declared it (P1.3). The IaC is connected with
        POST /accounts/{scope_uid}/iac-source, the account route's twin."""
        return service.scope_code_remediations(scope_uid)

    @app.get("/scopes/{scope_uid}/apis", dependencies=[Depends(scope_gate("auditor"))])
    def scope_apis(scope_uid: str):
        # P6.1/P6.2, the console's view of any cloud's scope: ``scanned`` false is a scope
        # no scan has reached, never one with no APIs.
        return service.api_inventory(scope_uid)

    @app.post("/scopes/{scope_uid}/scans", status_code=202)
    def scan_scope(scope_uid: str, scope: Scope = Depends(scope_gate("admin"))):
        """Queue a scan of a non-AWS scope; the worker runs it. Asking again while one is
        queued or running returns that one."""
        try:
            return service.trigger_scope_scan(
                scope_uid, requested_by=scope.principal.subject,
                workspace_id=scope.workspace_id, is_superadmin=scope.principal.is_superadmin)
        except KeyError:
            raise HTTPException(status_code=404, detail="scope not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/scopes/{scope_uid}/scans", dependencies=[Depends(scope_gate("auditor"))])
    def scope_scans(scope_uid: str):
        return service.list_scope_scans(scope_uid)

    # Scheduled scans for a non-AWS scope (schema v52), the twin of
    # PUT /accounts/{account_id}/schedule. The read says when the scope is next due and,
    # when the scheduler will not queue it, why.
    @app.get("/scopes/{scope_uid}/schedule")
    def scope_schedule(scope_uid: str, scope: Scope = Depends(scope_gate("auditor"))):
        try:
            return service.scope_scan_schedule(
                scope_uid, workspace_id=scope.workspace_id,
                is_superadmin=scope.principal.is_superadmin)
        except KeyError:
            raise HTTPException(status_code=404, detail="scope not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    class TagsReq(BaseModel):
        tags: List[str] = []

    @app.get("/scopes/{scope_uid}/tags")
    def scope_tags(scope_uid: str, scope: Scope = Depends(scope_gate("auditor"))):
        try:
            return service.scope_tags(scope_uid, workspace_id=scope.workspace_id,
                                      is_superadmin=scope.principal.is_superadmin)
        except KeyError:
            raise HTTPException(status_code=404, detail="scope not found")

    @app.put("/scopes/{scope_uid}/tags")
    def set_scope_tags(scope_uid: str, body: TagsReq,
                       scope: Scope = Depends(scope_gate("admin"))):
        try:
            return service.set_scope_tags(
                scope_uid, body.tags, updated_by=scope.principal.subject,
                workspace_id=scope.workspace_id, is_superadmin=scope.principal.is_superadmin)
        except KeyError:
            raise HTTPException(status_code=404, detail="scope not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/scopes/{scope_uid}/cluster", dependencies=[Depends(scope_gate("auditor"))])
    def scope_cluster(scope_uid: str, window_hours: int = 24):
        # one cluster's detail page, from one stored scan (as_of); another kind of scope
        # answers applies: false
        try:
            return service.cluster_detail(scope_uid, window_hours=window_hours)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    class LayoutReq(BaseModel):
        panels: List[dict] = []

    @app.get("/me/overview-layout")
    def get_overview_layout(scope: Scope = Depends(require("auditor"))):
        # the caller's own arrangement of the Overview's panels in this workspace
        return service.overview_layout(scope.principal.subject, scope.workspace_id)

    @app.put("/me/overview-layout")
    def put_overview_layout(body: LayoutReq, scope: Scope = Depends(require("auditor"))):
        try:
            return service.set_overview_layout(scope.principal.subject, scope.workspace_id,
                                               body.panels)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.delete("/me/overview-layout")
    def reset_overview_layout(scope: Scope = Depends(require("auditor"))):
        return service.reset_overview_layout(scope.principal.subject, scope.workspace_id)

    @app.get("/org/coverage")
    def org_coverage(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_coverage(workspace_id=scope.workspace_id,
                                                    visible=scope.visibility))

    @app.get("/org/compliance/frameworks")
    def org_compliance_frameworks(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_compliance_frameworks(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/trends")
    def org_trends(days: int = 7, scope: Scope = Depends(require("auditor"))):
        try:
            return declared(scope, service.org_trends(workspace_id=scope.workspace_id,
                                                      visible=scope.visibility, days=days))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/org/runtime")
    def org_runtime(window_hours: int = 24, scope: Scope = Depends(require("auditor"))):
        try:
            return declared(scope, service.org_runtime(
                workspace_id=scope.workspace_id, visible=scope.visibility,
                window_hours=window_hours))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/org/dast")
    def org_dast(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_dast(workspace_id=scope.workspace_id,
                                                visible=scope.visibility))

    @app.get("/org/code-secrets")
    def org_code_secrets(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_code_secrets(workspace_id=scope.workspace_id,
                                                        visible=scope.visibility))

    @app.get("/scopes/{scope_uid}/dast", dependencies=[Depends(scope_gate("auditor"))])
    def scope_dast(scope_uid: str):
        return service.scope_dast(scope_uid)

    @app.post("/scopes/{scope_uid}/dast")
    def import_scope_dast(scope_uid: str, body: Union[dict, list, None] = Body(None),
                          scope: Scope = Depends(scope_gate("admin"))):
        # a report the operator's own scanner wrote (D38, D20: never a probe from here):
        # ZAP's Traditional JSON (an object), Nuclei's JSON export (a list) or a Burp XML
        # export ({"burp_xml": "<issues ..."}). The body is optional on the wire so a
        # bodiless probe is a 400.
        if body is None:
            raise HTTPException(status_code=400, detail="a ZAP Traditional JSON report, a "
                                                        "Nuclei JSON export or a Burp XML "
                                                        "export is required")
        try:
            return service.import_dast(scope_uid, body, imported_by=scope.principal.subject,
                                       workspace_id=scope.workspace_id,
                                       is_superadmin=scope.principal.is_superadmin)
        except KeyError:
            raise HTTPException(status_code=404, detail="scope not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/org/clusters")
    def org_clusters(window_hours: int = 24, scope: Scope = Depends(require("auditor"))):
        # the Clusters screen: one row per Kubernetes cluster in the caller's workspace
        try:
            return declared(scope, service.org_clusters(
                workspace_id=scope.workspace_id, visible=scope.visibility,
                window_hours=window_hours))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/org/clusters/namespaces")
    def org_cluster_namespaces(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_cluster_namespaces(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/clusters/workloads")
    def org_cluster_workloads(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_cluster_workloads(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.put("/scopes/{scope_uid}/schedule")
    def set_scope_schedule(scope_uid: str, body: ScheduleReq,
                           scope: Scope = Depends(scope_gate("admin"))):
        try:
            return service.set_scope_scan_schedule(
                scope_uid, body.schedule, updated_by=scope.principal.subject,
                workspace_id=scope.workspace_id, is_superadmin=scope.principal.is_superadmin)
        except KeyError:
            raise HTTPException(status_code=404, detail="scope not found")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # ── detections on a non-AWS scope (Security Command Center for GCP; engine/gcp_cdr) ──
    # The scope twins of the /accounts/{id}/detections routes: the same service methods,
    # keyed by the scope uid, behind the scope gate. The body is optional on the wire so a
    # bodiless probe is a 400 and never a 422 that leaks whether the scope exists.
    @app.post("/scopes/{scope_uid}/detections", dependencies=[Depends(scope_gate("analyst"))])
    def scope_detections_ingest(scope_uid: str, body: Optional[DetectionReq] = None):
        if body is None:
            raise HTTPException(status_code=400, detail="a detection batch needs events and a source")
        try:
            return service.ingest_detection(scope_uid, events=body.events, source=body.source)
        except ValueError as e:                     # unknown source, or a source of another cloud
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                   # detection ingest requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    # ── Kubernetes audit activity (P0.11 follow-up): a forwarder pushes, the hub reduces ─
    @app.post("/scopes/{scope_uid}/k8s-audit", dependencies=[Depends(scope_gate("ingest"))])
    def scope_k8s_audit_ingest(scope_uid: str, body: Optional[K8sAuditReq] = None):
        if body is None:
            raise HTTPException(status_code=400, detail="an audit batch needs a window and events")
        try:
            return service.ingest_k8s_audit(scope_uid, events=body.events,
                                            start=body.window.start, end=body.window.end,
                                            complete=body.window.complete)
        except ValueError as e:                     # not a cluster, a bad window, too many events
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/scopes/{scope_uid}/k8s-audit", dependencies=[Depends(scope_gate("auditor"))])
    def scope_k8s_audit_coverage(scope_uid: str):
        try:
            return service.k8s_audit_coverage(scope_uid)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # ── Azure / Google Cloud audit logs (P7.1): a forwarder pushes, the rule packs read ─
    @app.post("/scopes/{scope_uid}/cloud-audit",
              dependencies=[Depends(scope_gate("ingest", ingest=True))])
    def scope_cloud_audit_ingest(scope_uid: str, body: Optional[CloudAuditReq] = None):
        if body is None:
            raise HTTPException(status_code=400,
                                detail="an audit batch needs a source, a window and events")
        try:
            return service.ingest_cloud_audit(scope_uid, source=body.source, events=body.events,
                                              start=body.window.start, end=body.window.end,
                                              complete=body.window.complete)
        except ValueError as e:     # another cloud's source, a bad window, too large, undecodable
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:   # detection ingest requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/scopes/{scope_uid}/cloud-audit", dependencies=[Depends(scope_gate("auditor"))])
    def scope_cloud_audit_coverage(scope_uid: str):
        try:
            return service.cloud_audit_coverage(scope_uid)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # ── firewall and proxy logs (P7.4): a forwarder pushes, the hub keeps detections ─
    # Ingest tier, and the ingest rule of the gate: an AWS account must be active and bound
    # to the caller's workspace. The body is optional on the wire so a bodiless probe is a
    # 400 for the owner and the gate's 404 for anyone else, never a 422 that answers first.
    @app.post("/scopes/{scope_uid}/netlog",
              dependencies=[Depends(scope_gate("ingest", ingest=True))])
    def scope_netlog_ingest(scope_uid: str, body: Optional[NetlogReq] = None):
        if body is None:
            raise HTTPException(status_code=400,
                                detail="a log batch needs a format, a window and lines")
        try:
            return service.ingest_netlog(scope_uid, fmt=body.format, feed=body.feed,
                                         lines=body.lines, start=body.window.start,
                                         end=body.window.end, complete=body.window.complete)
        except ValueError as e:                     # a scope no log attaches to, a bad batch
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                   # detection ingest requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/scopes/{scope_uid}/netlog", dependencies=[Depends(scope_gate("auditor"))])
    def scope_netlog_coverage(scope_uid: str):
        return service.netlog_coverage(scope_uid)
    # ── the in-cluster runner (P2.4, with P5.7): it pushes, the hub reduces ──────
    # The runner (deploy/helm/overwatch-cluster-runner) runs in the customer's cluster and
    # posts here with an ingest-tier token; the hub never calls it. Each batch is rebuilt
    # from an allowlist (engine/k8s_runner.reduce_batch) before it is kept.
    @app.post("/scopes/{scope_uid}/k8s-runner", dependencies=[Depends(scope_gate("ingest"))])
    def scope_k8s_runner_ingest(scope_uid: str, body: Optional[dict] = None):
        if body is None:
            raise HTTPException(status_code=400, detail="a runner batch needs a kind, a "
                                                        "window, an interval and facts")
        try:
            return service.ingest_k8s_runner(scope_uid, body)
        except ValueError as e:                     # not a cluster, a refused batch
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/scopes/{scope_uid}/k8s-runner", dependencies=[Depends(scope_gate("auditor"))])
    def scope_k8s_runner_coverage(scope_uid: str):
        try:
            return service.k8s_runner_coverage(scope_uid)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/scopes/{scope_uid}/k8s-runner/images",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_k8s_runner_images(scope_uid: str, digest: Optional[str] = None):
        """The running images a node read; with ``digest``, that image's SBOM (CycloneDX)."""
        try:
            return service.k8s_runner_images(scope_uid, digest)
        except KeyError:
            raise HTTPException(status_code=404, detail="no image with that digest")
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/scopes/{scope_uid}/detections", dependencies=[Depends(scope_gate("auditor"))])
    def scope_detections_list(scope_uid: str, source: Optional[str] = None,
                              incidents_only: bool = False, limit: int = Query(2000, ge=1),
                              envelope: bool = False):
        rows = service.list_detections(scope_uid, source=source,
                                       incidents_only=incidents_only, limit=_clamp(limit))
        # the array, exactly as before; ?envelope=1 is contract v2's object (scope_items)
        return service.scope_items(scope_uid, rows) if envelope else rows

    @app.get("/scopes/{scope_uid}/incidents", dependencies=[Depends(scope_gate("auditor"))])
    def scope_incidents_list(scope_uid: str, limit: int = Query(200, ge=1),
                             envelope: bool = False):
        rows = service.list_incidents(scope_uid, limit=_clamp(limit))
        return service.scope_items(scope_uid, rows) if envelope else rows

    # ── contract v2: the scope twins of the /accounts routes that answer an array ──
    # Each answers service.scope_items: the four provider fields, ``scanned`` and
    # ``items``, where ``items`` is exactly what its /accounts/{account_id} twin answers,
    # with the same query parameters. The /accounts arrays are unchanged.
    def _scope_list(scope_uid: str, read):
        """``read()`` wrapped as contract v2's object. A view whose store this hub does
        not have is a 503 that says so, never an empty list."""
        try:
            return service.scope_items(scope_uid, read())
        except RuntimeError as e:                   # the view requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/scopes/{scope_uid}/components", dependencies=[Depends(scope_gate("auditor"))])
    def scope_components(scope_uid: str, snapshot: Optional[str] = None,
                         license: Optional[str] = None):
        return _scope_list(scope_uid, lambda: service.list_sbom_components(
            scope_uid, snapshot=snapshot, license=license))

    @app.get("/scopes/{scope_uid}/ingest/docs", dependencies=[Depends(scope_gate("auditor"))])
    def scope_ingest_docs(scope_uid: str, limit: int = Query(200, ge=1)):
        return _scope_list(scope_uid, lambda: service.list_ingest_docs(scope_uid,
                                                                       _clamp(limit)))

    @app.get("/scopes/{scope_uid}/issues", dependencies=[Depends(scope_gate("auditor"))])
    def scope_issues(scope_uid: str, severity: Optional[str] = None,
                     status: Optional[str] = None):
        return _scope_list(scope_uid, lambda: service.get_issues(
            scope_uid, severity=severity, status=status))

    @app.get("/scopes/{scope_uid}/license-findings",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_license_findings(scope_uid: str):
        return _scope_list(scope_uid, lambda: service.list_license_findings(scope_uid))

    @app.get("/scopes/{scope_uid}/registry/images",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_registry_images(scope_uid: str, repo: Optional[str] = None):
        return _scope_list(scope_uid, lambda: service.list_registry_images(scope_uid,
                                                                           repo=repo))

    @app.get("/scopes/{scope_uid}/registry/repos",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_registry_repos(scope_uid: str):
        return _scope_list(scope_uid, lambda: service.list_registry_repos(scope_uid))

    @app.get("/scopes/{scope_uid}/sast", dependencies=[Depends(scope_gate("auditor"))])
    def scope_sast(scope_uid: str, min_band: Optional[str] = None,
                   on_path: Optional[bool] = None, cwe: Optional[str] = None,
                   tool: Optional[str] = None):
        return _scope_list(scope_uid, lambda: service.get_sast_findings(
            scope_uid, min_band=min_band, on_path=on_path, cwe=cwe, tool=tool))

    @app.get("/scopes/{scope_uid}/sbom/snapshots", dependencies=[Depends(scope_gate("auditor"))])
    def scope_sbom_snapshots(scope_uid: str, subject: Optional[str] = None):
        return _scope_list(scope_uid, lambda: service.list_sbom_snapshots(scope_uid,
                                                                          subject=subject))

    @app.get("/scopes/{scope_uid}/sbom/subjects", dependencies=[Depends(scope_gate("auditor"))])
    def scope_sbom_subjects(scope_uid: str):
        return _scope_list(scope_uid, lambda: service.list_sbom_subjects(scope_uid))

    @app.get("/scopes/{scope_uid}/trend", dependencies=[Depends(scope_gate("auditor"))])
    def scope_trend(scope_uid: str):
        return _scope_list(scope_uid, lambda: service.get_trend(scope_uid))

    # time to fix and the latest scan's drift, for any cloud's scope (the lifecycle store
    # holds every cloud since record_scope_lifecycle)
    @app.get("/scopes/{scope_uid}/mttr", dependencies=[Depends(scope_gate("auditor"))])
    def scope_mttr(scope_uid: str):
        return service.get_mttr(scope_uid)

    @app.get("/scopes/{scope_uid}/drift", dependencies=[Depends(scope_gate("auditor"))])
    def scope_drift(scope_uid: str):
        return service.get_drift(scope_uid)

    @app.get("/scopes/{scope_uid}/vex", dependencies=[Depends(scope_gate("auditor"))])
    def scope_vex(scope_uid: str):
        return _scope_list(scope_uid, lambda: service.list_vex_statements(scope_uid))

    @app.get("/scopes/{scope_uid}/vulns", dependencies=[Depends(scope_gate("auditor"))])
    def scope_vulns(scope_uid: str, min_band: Optional[str] = None, kev: Optional[bool] = None,
                    on_path: Optional[bool] = None, source: Optional[str] = None,
                    node: Optional[str] = None, include_suppressed: bool = True,
                    sort: str = "priority", limit: int = Query(2000, ge=1)):
        return _scope_list(scope_uid, lambda: service.list_vulns(
            scope_uid, min_band=min_band, kev=kev, on_path=on_path, source=source,
            node=node, include_suppressed=include_suppressed, sort=sort,
            limit=_clamp(limit)))

    @app.get("/scopes/{scope_uid}/workflow/actions",
             dependencies=[Depends(scope_gate("auditor"))])
    def scope_workflow_actions(scope_uid: str):
        _wf_store()
        return _scope_list(scope_uid, lambda: service.workflow_actions(scope_uid))

    @app.post("/scopes/{scope_uid}/detections/refresh",
              dependencies=[Depends(scope_gate("analyst"))])
    def scope_detections_refresh(scope_uid: str):
        return service.refresh_detection_escalation(scope_uid)

    @app.get("/scorecards")
    def scorecards(period: str = "", since_epoch: Optional[int] = None,
                   scope: Scope = Depends(require("auditor"))):
        """The FR-2 portfolio pack. Auditor-readable: a scorecard is what an owner
        and an auditor both read, and neither of them should need write access to
        see how their own applications are doing."""
        try:
            return declared(scope, service.scorecards(
                workspace_id=scope.workspace_id, visible=scope.visibility,
                since_epoch=since_epoch, period=period))
        except ValueError as e:
            raise HTTPException(status_code=501, detail=str(e))

    @app.get("/scorecards/{app_id}/findings")
    def scorecard_findings(app_id: str, since_epoch: Optional[int] = None,
                           scope: Scope = Depends(require("auditor"))):
        """The findings behind one application's scorecard (or behind the unattributed
        bucket). The same reader as the pack, the same workspace and the same visibility:
        a card's counts and the list they open are one computation, seen twice."""
        try:
            out = service.application_findings(
                app_id, workspace_id=scope.workspace_id, visible=scope.visibility,
                since_epoch=since_epoch)
        except KeyError:
            raise HTTPException(status_code=404, detail="application not found")
        except ValueError as e:
            raise HTTPException(status_code=501, detail=str(e))
        # The findings are already narrowed to the caller's groups. The application
        # record is workspace configuration and NAMES accounts: one outside those
        # groups is dropped here, as _app_as_seen does for the registry.
        vis = scope.visibility
        if vis is not None:
            out["app"] = {**out["app"], "accounts": [a for a in out["app"]["accounts"]
                                                     if vis.sees(str(a))]}
        return declared(scope, out)

    @app.post("/controls/preview")
    def preview_control(body: WqlReq, scope: Scope = Depends(require("auditor"))):
        """Run a candidate query WITHOUT saving it, so an author sees what their control
        would match before committing. Read-only and account-scoped to the caller's
        workspace, so preview can never surface another tenant's resources."""
        try:
            return declared(scope, service.preview_control_query(
                body.query, workspace_id=scope.workspace_id, visible=scope.visibility))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    # ── Policies (policy-as-code custom rules; read-only org roll-up) ───────────
    @app.get("/policies")
    def policies(scope: Scope = Depends(require("auditor"))):
        return _config_as_seen(scope, service.list_policies(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── Batch 6: non-AWS registry connectors (GHCR/Docker Hub/Harbor/ACR) ───────
    # Each registry belongs to ONE workspace (its config entry's workspace_id; unbound = the
    # default workspace), so a tenant lists only its own and another tenant's connector id is
    # a 404, never a pull of someone else's registry (review R-28).
    def registry_gate(min_role: str):
        """Role gate + tenant isolation for a registry-connector route (the registry twin of
        ``connector_gate``). Unknown and cross-tenant ids are the same 404."""
        def dep(connector_id: str, scope: Scope = Depends(require(min_role))):
            # no visibility group selects a registry, so none is visible to a restricted
            # member: the same 404 as an unknown id
            if scope.visibility is not None or not service.registry_connector_in_scope(
                    connector_id, workspace_id=scope.workspace_id,
                    is_superadmin=scope.principal.is_superadmin):
                raise HTTPException(status_code=404, detail="registry connector not found")
            return scope
        return dep

    @app.get("/registries")
    def registries(label: Optional[str] = None, scope: Scope = Depends(require("auditor"))):
        # secret-masked; the caller's workspace's registries only (hub config and console)
        # A registry is not an account or a scope, so no visibility group can select it:
        # a restricted member is shown none (the response header says the list is narrowed).
        if scope.visibility is not None:
            return []
        return service.list_registry_connectors(workspace_id=scope.workspace_id, label=label)

    @app.get("/org/running-vulnerable-images")
    def org_running_vulnerable_images(scope: Scope = Depends(require("auditor"))):
        # registry images a scanned cluster runs, with known vulnerabilities. A registry is
        # not selected by any visibility group, so a restricted member is shown none and told
        # why, as /registries does.
        if scope.visibility is not None:
            return {"images": [], "images_total": 0, "images_truncated": False,
                    "registries_scanned": 0, "running_unknown": 0,
                    "why": "registries are workspace-wide, and your view is limited to "
                           "visibility groups"}
        return service.org_running_vulnerable_images(workspace_id=scope.workspace_id)

    # ── v57: registries managed in the console (hub/cnapp_registries.py) ─────
    def _registry_admin_call(fn):
        from hub.cnapp_registries import RegistryAdminError, RegistryReadOnly
        try:
            return fn()
        except RegistryReadOnly as e:
            raise HTTPException(status_code=409, detail=str(e))
        except RegistryAdminError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/registries")
    def create_registry(body: dict = Body(...), scope: Scope = Depends(require("admin"))):
        # admin-only; the registry belongs to the caller's workspace. A member restricted
        # to visibility groups sees no registry, so may not add one either.
        if scope.visibility is not None:
            raise HTTPException(status_code=403, detail="a member restricted to visibility "
                                                        "groups cannot add a registry")
        return _registry_admin_call(lambda: service.create_registry(
            body, workspace_id=scope.workspace_id, actor=scope.principal.subject))

    @app.post("/registries/patterns/test")
    def test_registry_patterns(body: dict = Body(...),
                               scope: Scope = Depends(require("auditor"))):
        # pure: says which patterns keep or drop one repository[:tag]; reads nothing
        return _registry_admin_call(lambda: service.test_registry_patterns(body))

    @app.put("/registries/{connector_id}")
    def update_registry(connector_id: str, body: dict = Body(...),
                        scope: Scope = Depends(registry_gate("admin"))):
        # a partial edit: only the fields sent change; {"enabled": false} turns it off
        return _registry_admin_call(lambda: service.update_registry(
            connector_id, body, actor=scope.principal.subject))

    @app.delete("/registries/{connector_id}")
    def delete_registry(connector_id: str, scope: Scope = Depends(registry_gate("admin"))):
        return _registry_admin_call(lambda: service.delete_registry(connector_id))

    @app.get("/registries/images")
    def registry_connector_images(connector_id: Optional[str] = None,
                                  scope: Scope = Depends(require("auditor"))):
        # cached last-scan rows of the caller's workspace's registries; none for a
        # restricted member, for the reason /registries gives
        if scope.visibility is not None:
            return []
        return service.list_registry_connector_images(connector_id,
                                                      workspace_id=scope.workspace_id)

    @app.post("/registries/{connector_id}/scan")
    def scan_registry_connector(connector_id: str, scope: Scope = Depends(registry_gate("admin"))):
        # admin-only: this triggers a LIVE agentless pull + side-scan of the operator's registry.
        return service.scan_registry_connector(connector_id)

    # ── grounded copilot (viewer; answers only from the account's own scan) ────
    @app.post("/accounts/{account_id}/copilot", dependencies=[Depends(account_gate("auditor"))])
    def copilot(account_id: str, body: CopilotReq):
        a = service.copilot_answer(account_id, body.question)
        if a is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return a

    @app.post("/org/copilot")
    def org_copilot(body: CopilotReq, scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_copilot_answer(
            body.question, workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── external-vuln ingest + reachability-ranked inventory ──────────────────
    @app.post("/accounts/{account_id}/ingest")
    def ingest(account_id: str, body: IngestReq,
               scope: Scope = Depends(account_gate("ingest", ingest=True))):
        if bool(body.scm_run) != bool(body.scm_engine):
            raise HTTPException(status_code=400,
                                detail="send scm_run and scm_engine together, or send neither")
        try:
            if body.scm_run:
                # P1.6: the document also counts toward ONE SCM run, of THIS account, in the
                # caller's workspace; another account's or workspace's run is a 404.
                return _scm(lambda: service.scm.ingest(
                    account_id, body.scm_run, engine=body.scm_engine, doc=body.doc,
                    source_tool=body.source_tool, target_resource=body.target_resource,
                    workspace_id=scope.workspace_id,
                    source_repo=body.source_repo, source_commit=body.source_commit,
                    source_ref=body.source_ref))
            return service.ingest_document(
                account_id, doc=body.doc, source_tool=body.source_tool,
                target_resource=body.target_resource, source_repo=body.source_repo,
                source_commit=body.source_commit, source_ref=body.source_ref)
        except ValueError as e:                     # unparseable doc / cross-account ARN
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                   # ingest requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    # ── ASPM: build provenance + the code -> runtime view (P1.8 / P1.10) ─────────
    @app.post("/accounts/{account_id}/attestations",
              dependencies=[Depends(account_gate("ingest", ingest=True))])
    def attestation_ingest(account_id: str, body: AttestationReq):
        # Verified against the operator's configured keys only; recorded UNVERIFIED (and
        # said so) when no key verifies it. Never a fetch of a key or a log entry.
        try:
            return service.ingest_attestation(account_id, doc=body.attestation)
        except ValueError as e:                     # not SLSA provenance / malformed / limits
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/attestations",
             dependencies=[Depends(account_gate("auditor"))])
    def attestation_list(account_id: str):
        try:
            return service.list_attestations(account_id)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/aspm", dependencies=[Depends(account_gate("auditor"))])
    def aspm_view(account_id: str):
        try:
            return service.aspm(account_id)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/org/aspm")
    def org_aspm_view(scope: Scope = Depends(require("auditor"))):
        try:
            return declared(scope, service.org_aspm(workspace_id=scope.workspace_id,
                                                    visible=scope.visibility))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    # ── SCM integration: GitHub App, GitLab, Bitbucket (AccuKnox parity P1.5 / P1.6) ──
    def _scm(fn):
        """Map the SCM layer's refusals onto HTTP. A 404 never says whose it was, and a
        409 never names another workspace."""
        try:
            return fn()
        except cnapp_scm.ScmNotFound as e:
            raise HTTPException(status_code=404, detail=str(e.args[0] if e.args else "not found"))
        except cnapp_scm.ScmConflict as e:
            raise HTTPException(status_code=409, detail=str(e))
        except cnapp_scm.ScmRateLimited as e:
            raise HTTPException(status_code=429, detail=str(e))
        except cnapp_scm.ScmUnavailable as e:
            raise HTTPException(status_code=503, detail=str(e))
        except cnapp_scm.ScmHeld as e:
            raise HTTPException(status_code=WORKSPACE_STATUS_CODE, detail=str(e))
        except cnapp_scm.ScmError as e:
            raise HTTPException(status_code=400, detail=str(e))

    def _scm_service():
        try:
            return service.scm
        except RuntimeError as e:
            raise HTTPException(status_code=501, detail=str(e))

    @app.post("/scm/connections", status_code=201)
    def create_scm_connection(body: ScmConnectionReq, scope: Scope = Depends(require("admin"))):
        # admin, unrestricted: a connection is where this workspace's code events come from
        return _scm(lambda: _scm_service().create_connection(
            scope.workspace_id or DEFAULT_WORKSPACE, body.model_dump(),
            created_by=scope.principal.subject))

    @app.get("/scm/connections")
    def scm_connections(scope: Scope = Depends(require("auditor"))):
        # configuration naming no account; scrubbed for a restricted member all the same
        return _config_as_seen(scope, _scm_service().list_connections(scope.workspace_id))

    @app.delete("/scm/connections/{connection_id}", status_code=204)
    def delete_scm_connection(connection_id: str, scope: Scope = Depends(require("admin"))):
        _scm(lambda: _scm_service().delete_connection(connection_id, scope.workspace_id))
        return Response(status_code=204)

    @app.post("/scm/bindings", status_code=201)
    def create_scm_binding(body: ScmBindingReq, scope: Scope = Depends(require("admin"))):
        # admin, unrestricted: binding a repository decides where a whole repository's
        # results land and which pipeline the hub may start
        return _scm(lambda: _scm_service().create_binding(
            scope.workspace_id or DEFAULT_WORKSPACE, body.model_dump(),
            created_by=scope.principal.subject))

    @app.get("/scm/bindings")
    def scm_bindings(scope: Scope = Depends(require("auditor"))):
        # each binding names one account: a restricted member sees only their groups'
        return visible_rows(scope, _scm_service().list_bindings(scope.workspace_id),
                            key="account_id")

    @app.delete("/scm/bindings/{binding_id}", status_code=204)
    def delete_scm_binding(binding_id: str, scope: Scope = Depends(require("admin"))):
        _scm(lambda: _scm_service().delete_binding(binding_id, scope.workspace_id))
        return Response(status_code=204)

    @app.post("/scm/bindings/{binding_id}/test")
    def test_scm_binding(binding_id: str, scope: Scope = Depends(require("admin"))):
        # read-only calls to the provider; nothing is triggered
        return _scm(lambda: _scm_service().test_binding(binding_id, scope.workspace_id))

    @app.get("/scm/deliveries")
    def scm_deliveries(binding_id: Optional[str] = None, limit: int = Query(200, ge=1),
                       scope: Scope = Depends(require("auditor"))):
        # a delivery for an unbound repository names no account and is shown to an
        # unrestricted member only
        return visible_rows(scope, _scm_service().list_deliveries(
            scope.workspace_id, binding_id=binding_id, limit=_clamp(limit, 1000)),
            key="account_id")

    @app.get("/scm/runs")
    def scm_runs(binding_id: Optional[str] = None, limit: int = Query(100, ge=1),
                 scope: Scope = Depends(require("auditor"))):
        return visible_rows(scope, _scm_service().list_runs(
            scope.workspace_id, binding_id=binding_id, limit=_clamp(limit, 1000)),
            key="account_id")

    @app.post("/accounts/{account_id}/scm/runs/{run_id}/complete")
    def complete_scm_run(account_id: str, run_id: str, body: ScmCompleteReq,
                         scope: Scope = Depends(account_gate("ingest", ingest=True))):
        # the runner's completion record: the hub decides the gate (aws_guardrail) and
        # decorates the pull request. Ingest tier, the run's own account only.
        return _scm(lambda: _scm_service().complete(account_id, run_id, body.summary,
                                                    scope.workspace_id))

    @app.post("/scm/{provider}/webhook")
    async def scm_webhook(provider: str, request: Request, connection: str = ""):
        """UNAUTHENTICATED by design: GitHub, GitLab and Bitbucket hold no MonitorCloud
        session. The request authenticates itself, with the named connection's own
        secret, BEFORE the body is parsed; every failure to do so is the same 401.

        No session means no ``workspace_ctx``, so this is the one route whose workspace
        status is enforced by its handler: ``receive_webhook`` refuses a delivery for a
        suspended or archived workspace once the signature has proved it (A-3)."""
        from starlette.concurrency import run_in_threadpool
        if provider not in ("github", "gitlab", "bitbucket"):
            raise HTTPException(status_code=404, detail="not found")
        declared = request.headers.get("content-length") or ""
        if declared.isdigit() and int(declared) > cnapp_scm.S.MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="payload too large")
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > cnapp_scm.S.MAX_BODY_BYTES:
                raise HTTPException(status_code=413, detail="payload too large")
        headers = dict(request.headers)
        try:
            return await run_in_threadpool(
                lambda: _scm(lambda: _scm_service().receive_webhook(
                    provider, connection, headers, raw)))
        except cnapp_scm.S.WebhookRejected:
            raise HTTPException(status_code=401, detail="webhook verification failed")

    @app.post("/accounts/{account_id}/ingest/gate",
              dependencies=[Depends(account_gate("ingest", ingest=True))])
    def ingest_gate(account_id: str, body: ImageGateReq):
        # Image-assurance CI gate: ingest the SBOM then return a pass/fail verdict the
        # pipeline exits on. The HTTP call always succeeds (200); the gate decision is
        # in the body's `exit_code` (0 pass / 1 blocked / 2 unverified).
        try:
            return service.gate_image(
                account_id, doc=body.doc, source_tool=body.source_tool,
                target_resource=body.target_resource, policy=body.policy,
                environment=body.environment, break_glass=body.break_glass)
        except ValueError as e:                     # bad doc / policy / override
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/image-assurance",
             dependencies=[Depends(account_gate("auditor"))])
    def image_assurance(account_id: str):
        r = service.image_assurance(account_id)
        if r is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.get("/accounts/{account_id}/threat-intel",
             dependencies=[Depends(account_gate("auditor"))])
    def threat_intel(account_id: str):
        # adversary context: CVEs with actor/campaign/ransomware intel + IOC matches.
        r = service.threat_intel(account_id)
        if r is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.get("/accounts/{account_id}/vulns", dependencies=[Depends(account_gate("auditor"))])
    def vulns(account_id: str, min_band: Optional[str] = None, kev: Optional[bool] = None,
              on_path: Optional[bool] = None, source: Optional[str] = None,
              node: Optional[str] = None, include_suppressed: bool = True,
              sort: str = "priority", limit: int = Query(2000, ge=1),
              declare: bool = False):
        # ``declare=1`` answers {vulns, vulns_total, vulns_truncated}: the same rows with
        # the cut stated. The bare list (the default, kept for existing callers) cannot
        # say it stopped at ``limit``.
        if declare:
            return service.list_vulns_view(
                account_id, min_band=min_band, kev=kev, on_path=on_path, source=source,
                node=node, include_suppressed=include_suppressed, sort=sort,
                limit=_clamp(limit))
        return service.list_vulns(
            account_id, min_band=min_band, kev=kev, on_path=on_path, source=source,
            node=node, include_suppressed=include_suppressed, sort=sort,
            limit=_clamp(limit))

    @app.get("/accounts/{account_id}/vulns/{cve}", dependencies=[Depends(account_gate("auditor"))])
    def vuln_detail(account_id: str, cve: str):
        rows = service.get_vuln(account_id, cve)
        if not rows:
            raise HTTPException(status_code=404, detail="no ingested rows for this CVE")
        return rows

    @app.get("/accounts/{account_id}/ingest/docs", dependencies=[Depends(account_gate("auditor"))])
    def ingest_docs(account_id: str, limit: int = Query(200, ge=1)):
        return service.list_ingest_docs(account_id, _clamp(limit))

    @app.get("/accounts/{account_id}/sast", dependencies=[Depends(account_gate("auditor"))])
    def sast_findings(account_id: str, min_band: Optional[str] = None,
                      on_path: Optional[bool] = None, cwe: Optional[str] = None,
                      tool: Optional[str] = None):
        return service.get_sast_findings(account_id, min_band=min_band, on_path=on_path,
                                         cwe=cwe, tool=tool)

    @app.get("/accounts/{account_id}/attack", dependencies=[Depends(account_gate("auditor"))])
    def attack_coverage(account_id: str):
        # MITRE ATT&CK alignment (offence lens): findings -> exposed techniques.
        return service.attack_coverage(account_id)

    @app.get("/accounts/{account_id}/d3fend", dependencies=[Depends(account_gate("auditor"))])
    def d3fend_coverage(account_id: str):
        # MITRE D3FEND alignment (defence lens): findings -> countermeasure gaps.
        return service.d3fend_coverage(account_id)

    # ── supply chain: SBOM subjects / snapshots / diff / components / license ────
    @app.get("/accounts/{account_id}/sbom/estate", dependencies=[Depends(account_gate("auditor"))])
    def sbom_estate(account_id: str):
        return service.sbom_estate(account_id)

    @app.get("/org/sbom/estate")
    def org_sbom_estate(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_sbom_estate(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/accounts/{account_id}/sbom/subjects", dependencies=[Depends(account_gate("auditor"))])
    def sbom_subjects(account_id: str):
        return service.list_sbom_subjects(account_id)

    @app.get("/accounts/{account_id}/sbom/snapshots", dependencies=[Depends(account_gate("auditor"))])
    def sbom_snapshots(account_id: str, subject: Optional[str] = None):
        return service.list_sbom_snapshots(account_id, subject=subject)

    @app.get("/accounts/{account_id}/sbom/document",
             dependencies=[Depends(account_gate("auditor"))])
    def sbom_document(account_id: str, snapshot: Optional[str] = None):
        """One stored SBOM read as a document: its own metadata, field coverage, components
        with everything kept for them, and its CVEs."""
        d = service.sbom_document(account_id, snapshot or "")
        if d is None:
            raise HTTPException(status_code=404, detail="SBOM snapshot not found")
        return d

    @app.get("/accounts/{account_id}/sbom/cyclonedx",
             dependencies=[Depends(account_gate("auditor"))])
    def sbom_cyclonedx(account_id: str, snapshot: Optional[str] = None):
        """The same snapshot as a CycloneDX 1.6 JSON document, for download."""
        d = service.sbom_cyclonedx(account_id, snapshot or "")
        if d is None:
            raise HTTPException(status_code=404, detail="SBOM snapshot not found")
        return d

    @app.get("/accounts/{account_id}/sbom/diff", dependencies=[Depends(account_gate("auditor"))])
    def sbom_diff(account_id: str, from_id: Optional[str] = Query(default=None, alias="from"),
                  to_id: Optional[str] = Query(default=None, alias="to"),
                  subject: Optional[str] = None):
        d = service.sbom_diff(account_id, from_id=from_id, to_id=to_id, subject=subject)
        if d is None:
            raise HTTPException(status_code=404, detail="need two comparable snapshots of one subject")
        return d

    @app.get("/accounts/{account_id}/components", dependencies=[Depends(account_gate("auditor"))])
    def components(account_id: str, snapshot: Optional[str] = None, license: Optional[str] = None):
        return service.list_sbom_components(account_id, snapshot=snapshot, license=license)

    @app.get("/accounts/{account_id}/sbom/components",
             dependencies=[Depends(account_gate("auditor"))])
    def sbom_components_view(account_id: str, snapshot: Optional[str] = None,
                             license: Optional[str] = None):
        # the same rows as /components, with the cut declared (components_total is a count)
        return service.sbom_components_view(account_id, snapshot=snapshot, license=license)

    @app.get("/accounts/{account_id}/license-findings", dependencies=[Depends(account_gate("auditor"))])
    def license_findings(account_id: str):
        return service.list_license_findings(account_id)

    @app.get("/accounts/{account_id}/vex", dependencies=[Depends(account_gate("auditor"))])
    def vex_statements(account_id: str):
        return service.list_vex_statements(account_id)

    # ── Slice-5: agentless ECR registry views ────────────────────────────────
    @app.get("/accounts/{account_id}/registry/repos", dependencies=[Depends(account_gate("auditor"))])
    def registry_repos(account_id: str):
        return service.list_registry_repos(account_id)

    @app.get("/accounts/{account_id}/registry/images", dependencies=[Depends(account_gate("auditor"))])
    def registry_images(account_id: str, repo: Optional[str] = None):
        return service.list_registry_images(account_id, repo=repo)

    @app.post("/accounts/{account_id}/vulns/refresh", dependencies=[Depends(account_gate("analyst"))])
    def vulns_refresh(account_id: str):
        try:
            return service.refresh_vuln_reachability(account_id)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/org/vulns")
    def org_vulns(min_band: Optional[str] = None, kev: Optional[bool] = None,
                  on_path: Optional[bool] = None, limit: int = Query(2000, ge=1),
                  declare: bool = False,
                  scope: Scope = Depends(require("auditor"))):
        if declare:          # the rows of every account ranked together, the cut stated
            return declared(scope, service.org_vulns_view(
                min_band=min_band, kev=kev, on_path=on_path, limit=_clamp(limit),
                workspace_id=scope.workspace_id, visible=scope.visibility))
        return service.org_vulns(min_band=min_band, kev=kev, on_path=on_path,
                                 limit=_clamp(limit), workspace_id=scope.workspace_id,
                                 visible=scope.visibility)

    # ── vuln signature DB: status (read) + opt-in live refresh (platform action) ────
    # The signature DB (OSV/EPSS/KEV) is platform-global — a refresh reaches the public
    # internet and updates matching for EVERY workspace — so the refresh is a superadmin
    # action, while any authenticated reader may see how current the DB is.
    @app.get("/org/vulndb/status")
    def vulndb_status(scope: Scope = Depends(require("auditor"))):
        return service.vulndb_status()

    @app.post("/org/vulndb/refresh", dependencies=[Depends(require_superadmin())])
    def vulndb_refresh(feed: Optional[str] = None,
                       principal: Principal = Depends(_effective_principal)):
        # `feed` (query) updates just one feed and merges it onto the current bundle;
        # omitted, every feed is refreshed. An unknown value is a 400, not a 500.
        #
        # The feeds accepted are the catalogue's, which is what GET /org/vulndb/status lists
        # and the console draws an Update button for. This was a list of three written here,
        # so the NVD and CWE rows had a button the route refused.
        from hub import cnapp_vulndb_refresh
        if feed is not None and feed not in {f["key"] for f in cnapp_vulndb_refresh.FEED_CATALOG}:
            raise HTTPException(status_code=400, detail=f"unknown feed: {feed!r}")
        try:
            return service.vulndb_refresh(triggered_by=principal.subject or "", feed=feed)
        except RuntimeError as e:                   # live-fetch not enabled on this hub
            raise HTTPException(status_code=409, detail=str(e))
        except Exception as e:                      # a total fetch failure (network/TLS)
            raise HTTPException(status_code=502, detail=f"signature refresh failed: {e}")

    # Threat intelligence is platform-global like the signature database: one feed
    # enriches every workspace, and a refresh reaches the operator's MISP feeds and
    # OpenCTI platform. So any authenticated reader may see where it comes from and how
    # fresh it is, and only a platform administrator may refresh it. The status names
    # sources by name and host and carries no tenant's data.
    @app.get("/org/threatintel/status")
    def threatintel_status(scope: Scope = Depends(require("auditor"))):
        out = service.threat_intel_status()
        # Where the hub keeps the pull on its disk is the operator's business, not every
        # workspace's auditor's (review 2026-11-22 follow-up, TF-7).
        if isinstance(out, dict) and not scope.principal.is_superadmin:
            out = {k: v for k, v in out.items() if k != "persist_path"}
        return out

    @app.post("/org/threatintel/refresh", dependencies=[Depends(require_superadmin())])
    def threatintel_refresh(principal: Principal = Depends(_effective_principal)):
        try:
            return service.threat_intel_refresh(triggered_by=principal.subject or "")
        except RuntimeError as e:                   # no live source configured on this hub
            raise HTTPException(status_code=409, detail=str(e))

    # ── CDR-lite: streaming detection ingest + reachability-ranked incidents ────
    @app.post("/accounts/{account_id}/outside-in",
              dependencies=[Depends(account_gate("analyst", ingest=True))])
    def outside_in_ingest(account_id: str, body: OutsideInReq):
        # A file the customer's own outside-in scan produced. The hub sends no packet:
        # the observations corroborate the configuration-proven surface, never override it.
        try:
            return service.ingest_outside_in(account_id, fmt=body.format,
                                             content=body.content, tool=body.tool)
        except ValueError as e:                     # unreadable, wrong format, over a bound
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/accounts/{account_id}/outside-in",
             dependencies=[Depends(account_gate("auditor"))])
    def outside_in_view(account_id: str):
        return service.outside_in_view(account_id)

    @app.post("/accounts/{account_id}/detections",
              dependencies=[Depends(account_gate("analyst", ingest=True))])
    def detections_ingest(account_id: str, body: DetectionReq):
        try:
            return service.ingest_detection(account_id, events=body.events, source=body.source)
        except ValueError as e:                     # unknown source / cross-account ARN
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                   # detection ingest requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/detections", dependencies=[Depends(account_gate("auditor"))])
    def detections_list(account_id: str, source: Optional[str] = None,
                        incidents_only: bool = False, limit: int = Query(2000, ge=1)):
        return service.list_detections(account_id, source=source,
                                       incidents_only=incidents_only, limit=_clamp(limit))

    @app.get("/accounts/{account_id}/incidents", dependencies=[Depends(account_gate("auditor"))])
    def incidents_list(account_id: str, limit: int = Query(200, ge=1)):
        return service.list_incidents(account_id, limit=_clamp(limit))

    @app.get("/accounts/{account_id}/incidents/{incident_id:path}",
             dependencies=[Depends(account_gate("auditor"))])
    def incident_detail(account_id: str, incident_id: str):
        d = service.incident_detail(account_id, incident_id)
        if d is None:
            raise HTTPException(status_code=404, detail="no such incident")
        return d

    @app.post("/accounts/{account_id}/detections/refresh",
              dependencies=[Depends(account_gate("analyst"))])
    def detections_refresh(account_id: str):
        return service.refresh_detection_escalation(account_id)

    @app.get("/org/incidents")
    def org_incidents(limit: int = Query(200, ge=1),
                      scope: Scope = Depends(require("auditor"))):
        return service.org_incidents(limit=_clamp(limit), workspace_id=scope.workspace_id,
                                     visible=scope.visibility)

    # ── EDR / runtime-sensor ingest + coverage (push-ingest at the machine 'ingest' tier) ──
    @app.post("/accounts/{account_id}/edr/ingest",
              dependencies=[Depends(account_gate("ingest", ingest=True))])
    def edr_ingest(account_id: str, body: EdrIngestReq):
        try:
            return service.ingest_edr(account_id, vendor=body.vendor,
                                      sensors=body.sensors, detections=body.detections)
        except ValueError as e:                     # unknown vendor / cross-account ARN
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                   # requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/edr/coverage", dependencies=[Depends(account_gate("auditor"))])
    def edr_coverage(account_id: str):
        cov = service.edr_coverage(account_id)
        if cov is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return cov

    @app.get("/org/edr/coverage")
    def org_edr_coverage(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_edr_coverage(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── owned eBPF runtime sensor (opt-in SKU; enroll/telemetry at the 'ingest' tier) ──
    @app.post("/accounts/{account_id}/sensor/enroll")
    def sensor_enroll(account_id: str, body: SensorEnrollReq,
                      scope: Scope = Depends(account_gate("ingest", ingest=True))):
        # SKU-gated: the service raises PermissionError (→403) unless the workspace has
        # the owned-sensor entitlement enabled (off by default).
        try:
            return service.enroll_sensor(account_id, workspace_id=scope.workspace_id,
                                         enroll=body.model_dump())
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.post("/accounts/{account_id}/sensor/telemetry")
    def sensor_telemetry(account_id: str, body: SensorTelemetryReq,
                         scope: Scope = Depends(account_gate("ingest", ingest=True))):
        try:
            return service.ingest_owned_sensor(account_id, workspace_id=scope.workspace_id,
                                               sensors=body.sensors, detections=body.detections)
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e))
        except ValueError as e:                     # cross-account detection ARN
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/sensors", dependencies=[Depends(account_gate("auditor"))])
    def sensors(account_id: str):
        return service.list_sensors(account_id)

    @app.get("/org/sensors")
    def org_sensors(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_sensors(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.put("/workspaces/{workspace_id}/entitlements/owned-sensor")
    def set_owned_sensor_entitlement(workspace_id: str, body: OwnedSensorEntitlementReq,
                                     scope: Scope = Depends(require("admin"))):
        # Admin opt-in toggle for the owned-sensor SKU on a workspace the caller administers.
        if scope.workspace_id != workspace_id and not scope.principal.is_superadmin:
            raise HTTPException(status_code=403, detail="admin of another workspace")
        try:
            return service.set_owned_sensor_entitlement(workspace_id, body.enabled)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    # ── remediation WRITE-MODE (opt-in, dry-run → approve → apply → revert; P2 #2) ──
    @app.post("/accounts/{account_id}/remediation/plan")
    def remediation_plan(account_id: str, scope: Scope = Depends(account_gate("analyst"))):
        # Dry-run: compute applyable reversible remediations and record them 'proposed'.
        # Read-only; proposing is advisory (not entitlement-gated).
        r = service.propose_remediations(account_id, workspace_id=scope.workspace_id)
        if r is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.get("/accounts/{account_id}/remediations",
             dependencies=[Depends(account_gate("auditor"))])
    def remediations(account_id: str, status: Optional[str] = None):
        return service.list_remediations(account_id, status=status)

    def _remediation_write(fn):
        # shared error mapping for the write transitions
        try:
            return fn()
        except PermissionError as e:                 # not entitled (opt-in off)
            raise HTTPException(status_code=403, detail=str(e))
        except KeyError as e:                        # no such remediation
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:                      # wrong state / bad approval
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                    # executor dormant / no state store
            raise HTTPException(status_code=503, detail=str(e))

    @app.post("/accounts/{account_id}/remediation/{remediation_id}/approve")
    def remediation_approve(account_id: str, remediation_id: str, body: RemediationApproveReq,
                            scope: Scope = Depends(account_gate("admin"))):
        return _remediation_write(lambda: service.approve_remediation(
            account_id, remediation_id, workspace_id=scope.workspace_id,
            break_glass=body.break_glass))

    @app.post("/accounts/{account_id}/remediation/{remediation_id}/apply")
    def remediation_apply(account_id: str, remediation_id: str,
                          scope: Scope = Depends(account_gate("admin"))):
        return _remediation_write(lambda: service.apply_remediation(
            account_id, remediation_id, workspace_id=scope.workspace_id))

    @app.post("/accounts/{account_id}/remediation/{remediation_id}/revert")
    def remediation_revert(account_id: str, remediation_id: str,
                           scope: Scope = Depends(account_gate("admin"))):
        return _remediation_write(lambda: service.revert_remediation(
            account_id, remediation_id, workspace_id=scope.workspace_id))

    @app.put("/workspaces/{workspace_id}/entitlements/remediation-write")
    def set_remediation_write_entitlement(workspace_id: str, body: RemediationWriteEntitlementReq,
                                          scope: Scope = Depends(require("admin"))):
        if scope.workspace_id != workspace_id and not scope.principal.is_superadmin:
            raise HTTPException(status_code=403, detail="admin of another workspace")
        try:
            return service.set_remediation_write_entitlement(workspace_id, body.enabled)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    # ── closed-loop code-to-cloud remediation (PR against the provisioning repo) ──
    @app.post("/accounts/{account_id}/iac-source", dependencies=[Depends(account_gate("analyst"))])
    def connect_iac_source(account_id: str, body: IacSourceReq):
        r = service.connect_iac_source(account_id, repo=body.repo, ref=body.ref, files=body.files)
        if r is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return r

    @app.get("/accounts/{account_id}/code-remediations",
             dependencies=[Depends(account_gate("auditor"))])
    def code_remediations(account_id: str):
        out = service.code_remediations(account_id)
        if out is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return out

    @app.post("/accounts/{account_id}/code-remediations/{proposal_id}/pr")
    def open_code_remediation_pr(account_id: str, proposal_id: str,
                                 scope: Scope = Depends(account_gate("admin"))):
        return _remediation_write(lambda: service.open_code_remediation_pr(
            account_id, proposal_id, workspace_id=scope.workspace_id))

    # ── K8s admission webhook (opt-in in-cluster component; P2 #3) ──────────────
    @app.post("/clusters/{cluster}/admission/review")
    def admission_review(cluster: str, body: AdmissionReviewReq,
                         scope: Scope = Depends(require("ingest"))):
        # The in-cluster webhook (machine 'ingest' tier) forwards an AdmissionReview; the hub
        # decides + audits and returns the AdmissionReview response. SKU-gated (403 if off).
        try:
            return service.review_admission(cluster, body.review,
                                            workspace_id=scope.workspace_id, policy=body.policy)
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e))
        except ValueError as e:                      # bad policy
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/admission/decisions")
    def admission_decisions(cluster: Optional[str] = None,
                            scope: Scope = Depends(require("auditor"))):
        out = service.admission_decisions(cluster=cluster, workspace_id=scope.workspace_id)
        if scope.visibility is None:
            return out
        # A decision is keyed by the cluster LABEL the webhook was deployed with, which is
        # not a scope and which no visibility group can select. A restricted member is
        # shown none, and told why, rather than a ledger quietly missing rows.
        return declared(scope, {
            "decisions": [], "summary": {"total": 0, "deny": 0, "warn": 0},
            "policy": out.get("policy"), "clusters": [],
            "withheld": "admission decisions are stored under a cluster label. No "
                        "visibility group can select a cluster label. A restricted "
                        "member is shown no decisions."})

    @app.put("/workspaces/{workspace_id}/entitlements/admission-webhook")
    def set_admission_webhook_entitlement(workspace_id: str, body: AdmissionWebhookEntitlementReq,
                                          scope: Scope = Depends(require("admin"))):
        if scope.workspace_id != workspace_id and not scope.principal.is_superadmin:
            raise HTTPException(status_code=403, detail="admin of another workspace")
        try:
            return service.set_admission_webhook_entitlement(workspace_id, body.enabled)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    # ── malware-finding ingest (GuardDuty Malware Protection / ClamAV / YARA; ingest tier) ──
    @app.post("/accounts/{account_id}/malware/ingest",
              dependencies=[Depends(account_gate("ingest", ingest=True))])
    def malware_ingest(account_id: str, body: MalwareIngestReq):
        try:
            return service.ingest_malware(account_id, source=body.source, events=body.events)
        except ValueError as e:                     # unknown source / cross-account ARN
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                   # requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    # ── UEBA-lite: behavioural anomaly over a CloudTrail + flow-log window (ingest tier) ──
    @app.post("/accounts/{account_id}/behavior/ingest",
              dependencies=[Depends(account_gate("ingest", ingest=True))])
    def behavior_ingest(account_id: str, body: BehaviorIngestReq):
        try:
            return service.ingest_behavior(account_id, cloudtrail=body.cloudtrail,
                                           flow=body.flow, split_epoch=body.split_epoch)
        except ValueError as e:                     # cross-account ARN in a detection
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:                   # requires a state store
            raise HTTPException(status_code=503, detail=str(e))

    # ── DSPM: sensitive-data inventory (read-only over the stored graph) ─────────
    @app.get("/accounts/{account_id}/data/inventory", dependencies=[Depends(account_gate("auditor"))])
    def data_inventory(account_id: str):
        inv = service.data_inventory(account_id)
        if inv is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return inv

    @app.get("/org/data/inventory")
    def org_data_inventory(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_data_inventory(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── CIEM: effective permissions + right-sizing ───────────────────────────────
    @app.get("/accounts/{account_id}/ciem", dependencies=[Depends(account_gate("auditor"))])
    def ciem(account_id: str):
        c = service.ciem(account_id)
        if c is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return c

    @app.get("/org/ciem")
    def org_ciem(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_ciem(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── DSPM: cross-account + public sensitive-data SHARING exposure ─────────────
    @app.get("/accounts/{account_id}/data/sharing", dependencies=[Depends(account_gate("auditor"))])
    def data_sharing(account_id: str):
        sh = service.data_sharing(account_id)
        if sh is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return sh

    @app.get("/org/data/sharing")
    def org_data_sharing(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_data_sharing(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── DSPM: data-MOVEMENT lineage (S3 replication / Firehose / RDS export / DDB streams) ──
    @app.get("/accounts/{account_id}/data/movement", dependencies=[Depends(account_gate("auditor"))])
    def data_movement(account_id: str):
        mv = service.data_movement(account_id)
        if mv is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return mv

    @app.get("/org/data/movement")
    def org_data_movement(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_data_movement(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── deep-content DSPM (opt-in scoped sampler; P2 #4a) ────────────────────────
    @app.post("/accounts/{account_id}/dspm/content")
    def dspm_content_ingest(account_id: str, body: DspmContentReq,
                            scope: Scope = Depends(account_gate("ingest", ingest=True))):
        # The scoped sampler (machine 'ingest' tier) read object bytes, classified them
        # LOCALLY, and pushes the sanitized per-datastore classifications. SKU-gated (403 if
        # off). The hub stores the result only — never raw content.
        try:
            return service.ingest_dspm_content(account_id, workspace_id=scope.workspace_id,
                                                classifications=body.classifications)
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/dspm/content", dependencies=[Depends(account_gate("auditor"))])
    def dspm_content_list(account_id: str):
        return service.list_dspm_content(account_id)

    @app.put("/workspaces/{workspace_id}/entitlements/deep-dspm")
    def set_deep_dspm_entitlement(workspace_id: str, body: DeepDspmEntitlementReq,
                                  scope: Scope = Depends(require("admin"))):
        if scope.workspace_id != workspace_id and not scope.principal.is_superadmin:
            raise HTTPException(status_code=403, detail="admin of another workspace")
        try:
            return service.set_deep_dspm_entitlement(workspace_id, body.enabled)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    # ── AI-runtime-detection VERDICT lane (opt-in, content-blind; P2 #4b) ────────
    @app.post("/accounts/{account_id}/ai-detections/ingest")
    def ai_detections_ingest(account_id: str, body: AidrIngestReq,
                             scope: Scope = Depends(account_gate("ingest", ingest=True))):
        # A sibling AI-runtime detector (machine 'ingest' tier) pushes verdicts; the hub reads
        # only the verdict fields (content is counted, never read) and records them. SKU-gated.
        doc = {"schema": body.schema_ or "overwatch.ai-detection/v1", "detections": body.detections}
        try:
            return service.ingest_ai_detections(account_id, workspace_id=scope.workspace_id, doc=doc)
        except PermissionError as e:
            raise HTTPException(status_code=403, detail=str(e))
        except ValueError as e:                      # bad schema / malformed document
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/accounts/{account_id}/ai-detections",
             dependencies=[Depends(account_gate("auditor"))])
    def ai_detections(account_id: str):
        return service.ai_detections(account_id)

    @app.get("/org/ai-detections")
    def org_ai_detections(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_ai_detections(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── the AI security dashboard (hub/cnapp_ai_dashboard.py) ─────────────────
    @app.get("/org/ai/posture")
    def org_ai_posture(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_ai_posture(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    @app.get("/org/ai/runtime")
    def org_ai_runtime(days: int = 30, scope: Scope = Depends(require("auditor"))):
        try:
            return declared(scope, service.org_ai_runtime(
                days=days, workspace_id=scope.workspace_id, visible=scope.visibility))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.put("/workspaces/{workspace_id}/entitlements/ai-detections")
    def set_aidr_entitlement(workspace_id: str, body: AidrEntitlementReq,
                             scope: Scope = Depends(require("admin"))):
        if scope.workspace_id != workspace_id and not scope.principal.is_superadmin:
            raise HTTPException(status_code=403, detail="admin of another workspace")
        try:
            return service.set_aidr_entitlement(workspace_id, body.enabled)
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    # ── Patch Management: SSM Patch Manager compliance (read-only) ───────────────
    @app.get("/accounts/{account_id}/patch", dependencies=[Depends(account_gate("auditor"))])
    def patch_overview(account_id: str):
        pv = service.patch_overview(account_id)
        if pv is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return pv

    @app.get("/org/patch")
    def org_patch(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_patch(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── cloud-forensics timeline (viewer; read-only CloudTrail, correlated) ─────
    @app.get("/accounts/{account_id}/forensics/timeline",
             dependencies=[Depends(account_gate("auditor"))])
    def forensics_timeline(account_id: str, resource: str, limit: int = Query(200, ge=1)):
        return service.forensics_timeline(account_id, resource,
                                          limit=_clamp(limit, TIMELINE_LIMIT_MAX))

    # ── compliance breadth (viewer; reference data + derived scorecards) ───────
    @app.get("/compliance/frameworks", dependencies=[Depends(require("auditor"))])
    def compliance_frameworks():
        return service.list_compliance_frameworks()

    @app.get("/compliance/crosswalk", dependencies=[Depends(require("auditor"))])
    def compliance_crosswalk(framework: Optional[str] = None):
        return service.get_crosswalk(framework)

    @app.get("/accounts/{account_id}/evidence-bundle",
             dependencies=[Depends(account_gate("auditor"))])
    def evidence_bundle(account_id: str):
        """A signed, verifiable compliance evidence bundle for this account's latest scan.

        The signing key is read from the environment HERE and never leaves this process --
        the console requests a bundle, it does not sign one. An operator who has configured
        no key gets an honestly unsigned bundle (integrity digests, no proof of origin)
        rather than an error, because integrity alone is still worth exporting.

        Verify it with `scripts/overwatch_evidence.py verify --in <file> --pub <key>`,
        which is stdlib-only and needs no MonitorCloud install."""
        import time as _time
        from engine import aws_evidence_bundle, cnapp_envname

        try:
            seed = aws_evidence_bundle.seed_from_text(
                cnapp_envname.read("EVIDENCE_SIGNING_KEY"))
        except aws_evidence_bundle.BundleError as e:
            # A configured-but-malformed key must never degrade to an unsigned bundle:
            # the operator would believe their evidence was signed.
            raise HTTPException(status_code=500, detail=f"signing key is unusable: {e}")

        bundle = service.build_evidence_bundle(
            account_id,
            generated_at=_time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime()),
            seed=seed)
        if bundle is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return bundle

    # ── formatted reports (P0.6): DOCX / PDF, same gates as their JSON siblings ────
    # The bytes are rendered by engine/cnapp_report from the data the JSON routes serve.
    # An unknown template or format is a 404 (there is no such report), and the account
    # gate runs first, so another tenant's account is the same 404 as an unknown one.
    def _report_response(out: dict, scope: Scope):
        headers = {
            # cnapp_report.filename is ASCII [A-Za-z0-9._-] only: nothing to escape.
            "Content-Disposition": 'attachment; filename="%s"' % out["filename"],
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff"}
        # A returned Response does not inherit the headers ``require`` set on the
        # dependency's response, so a restricted member's download states it here (P0.4).
        if scope.visibility is not None:
            headers[cnapp_visibility.HEADER] = cnapp_visibility.RESTRICTED
        return Response(content=out["content"], media_type=out["media_type"], headers=headers)

    @app.get("/accounts/{account_id}/reports/{template}.{fmt}")
    def account_report(account_id: str, template: str, fmt: str,
                       scope: Scope = Depends(account_gate("auditor"))):
        from engine import cnapp_report
        if template in cnapp_report.ORG_ONLY:
            raise HTTPException(status_code=400, detail=(
                "the %s report is organization-wide: request it at /org/reports"
                % template))
        try:
            out = service.build_report(template, fmt, account_id=account_id)
        except cnapp_report.ReportError as e:
            raise HTTPException(status_code=404, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return _report_response(out, scope)

    @app.get("/org/reports/{template}.{fmt}")
    def org_report(template: str, fmt: str, scope: Scope = Depends(require("auditor"))):
        from engine import cnapp_report
        try:
            out = service.build_report(template, fmt, workspace_id=scope.workspace_id,
                                       visible=scope.visibility)
        except cnapp_report.ReportError as e:
            raise HTTPException(status_code=404, detail=str(e))
        return _report_response(out, scope)

    # ── trusted ranges (attack surface feature 8): admin mutate, auditor read ──────
    # No {account_id} in the path: a range belongs to the caller's workspace, and another
    # workspace's range is a 404, exactly like a missing one.
    @app.get("/trusted-ranges")
    def list_trusted_ranges(scope: Scope = Depends(require("auditor"))):
        return service.list_trusted_ranges(workspace_id=scope.workspace_id)

    @app.post("/trusted-ranges", status_code=201)
    def add_trusted_range(body: TrustedRangeReq, scope: Scope = Depends(require("admin"))):
        try:
            return service.add_trusted_range(
                workspace_id=scope.workspace_id, cidr=body.cidr, label=body.label,
                created_by=scope.principal.subject)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.delete("/trusted-ranges/{range_id}", status_code=204)
    def delete_trusted_range(range_id: str, scope: Scope = Depends(require("admin"))):
        if not service.delete_trusted_range(range_id, workspace_id=scope.workspace_id):
            raise HTTPException(status_code=404, detail="trusted range not found")

    # ── scheduled report delivery (P0.6): admin mutate, auditor read ──────────
    # No {account_id} in the path, so isolation is the schedule's own workspace: a
    # schedule of another tenant is a 404, exactly like a missing one.
    @app.get("/report-schedules")
    def list_report_schedules(scope: Scope = Depends(require("auditor"))):
        # A restricted member (P0.4) sees the schedules of accounts in their groups only;
        # an organisation schedule reports the whole workspace, so it is not theirs to see.
        return visible_rows(scope, service.list_report_schedules(
            workspace_id=scope.workspace_id), key="account_id")

    @app.post("/report-schedules", status_code=201)
    def create_report_schedule(body: ReportScheduleReq, scope: Scope = Depends(require("admin"))):
        try:
            return service.create_report_schedule(
                name=body.name, template=body.template, fmt=body.fmt, cadence=body.cadence,
                connector_id=body.connector_id, account_id=body.account_id,
                created_by=scope.principal.subject, workspace_id=scope.workspace_id,
                is_superadmin=scope.principal.is_superadmin)
        except (ValueError, RuntimeError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.delete("/report-schedules/{schedule_id}", status_code=204)
    def delete_report_schedule(schedule_id: str, scope: Scope = Depends(require("admin"))):
        if not service.delete_report_schedule(schedule_id, workspace_id=scope.workspace_id):
            raise HTTPException(status_code=404, detail="report schedule not found")

    @app.post("/report-schedules/{schedule_id}/enable")
    def enable_report_schedule(schedule_id: str, body: EnableReq,
                               scope: Scope = Depends(require("admin"))):
        out = service.set_report_schedule_enabled(schedule_id, body.enabled,
                                                  workspace_id=scope.workspace_id)
        if out is None:
            raise HTTPException(status_code=404, detail="report schedule not found")
        return out

    @app.post("/report-schedules/{schedule_id}/send-now")
    def send_report_now(schedule_id: str, scope: Scope = Depends(require("admin"))):
        out = service.send_report_now(schedule_id, workspace_id=scope.workspace_id)
        if out is None:
            raise HTTPException(status_code=404, detail="report schedule not found")
        return out

    @app.get("/accounts/{account_id}/compliance", dependencies=[Depends(account_gate("auditor"))])
    def account_compliance(account_id: str, min_confidence: Optional[str] = None,
                           frameworks: Optional[str] = None):
        fw = [f for f in frameworks.split(",") if f] if frameworks else None
        try:
            c = service.get_account_compliance(account_id, min_confidence=min_confidence,
                                               frameworks=fw)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if c is None:
            raise HTTPException(status_code=404, detail="no scan results for account")
        return c

    @app.get("/org/compliance")
    def org_compliance(min_confidence: Optional[str] = None,
                       scope: Scope = Depends(require("auditor"))):
        try:
            out = service.org_compliance(
                min_confidence=min_confidence, workspace_id=scope.workspace_id,
                visible=scope.visibility)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        return declared(scope, out)

    # ── custom compliance frameworks (per-workspace builder; P2 #4c) ────────────
    # A user-authored framework = a named set of controls pointing at existing checks /
    # saved controls, scored at read-time. Reads are auditor; authoring is admin (a
    # framework grades every account in the workspace). It never touches the frozen
    # native/derived compliance figures.
    def _fw_store():
        store = getattr(service, "custom_frameworks", None)
        if store is None:
            raise HTTPException(status_code=501,
                                detail="the custom-framework builder is not enabled on this deployment")
        return store

    def _fw_ws(scope) -> str:
        if not scope.workspace_id:
            raise HTTPException(status_code=400,
                                detail="select a workspace before defining a framework")
        return scope.workspace_id

    @app.get("/compliance/custom-frameworks")
    def list_custom_frameworks(scope: Scope = Depends(require("auditor"))):
        _fw_store()
        return service.list_custom_frameworks(workspace_id=scope.workspace_id)

    @app.get("/compliance/custom-frameworks/{framework_id}")
    def get_custom_framework(framework_id: str, scope: Scope = Depends(require("auditor"))):
        _fw_store()
        out = service.get_custom_framework(scope.workspace_id, framework_id)
        if out is None:
            raise HTTPException(status_code=404, detail="framework not found")
        return out

    @app.post("/compliance/custom-frameworks", status_code=201)
    def create_custom_framework(body: CustomFrameworkReq, scope: Scope = Depends(require("admin"))):
        from hub import cnapp_customframework
        _fw_store()
        try:
            return service.create_custom_framework(_fw_ws(scope), body.model_dump(),
                                                   created_by=scope.principal.subject)
        except cnapp_customframework.FrameworkError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.put("/compliance/custom-frameworks/{framework_id}")
    def update_custom_framework(framework_id: str, body: CustomFrameworkUpdateReq,
                                scope: Scope = Depends(require("admin"))):
        from hub import cnapp_customframework
        _fw_store()
        try:
            out = service.update_custom_framework(_fw_ws(scope), framework_id,
                                                  body.model_dump(exclude_none=True))
        except cnapp_customframework.FrameworkError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="framework not found")
        return out

    @app.delete("/compliance/custom-frameworks/{framework_id}", status_code=204)
    def delete_custom_framework(framework_id: str, scope: Scope = Depends(require("admin"))):
        _fw_store()
        if not service.delete_custom_framework(_fw_ws(scope), framework_id):
            raise HTTPException(status_code=404, detail="framework not found")

    @app.get("/accounts/{account_id}/compliance/custom")
    def account_custom_compliance(account_id: str, scope: Scope = Depends(account_gate("auditor"))):
        return service.custom_framework_compliance(account_id, workspace_id=scope.workspace_id)

    @app.get("/org/compliance/custom")
    def org_custom_compliance(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_custom_framework_compliance(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── SIEM correlation lane (per-workspace rules -> correlated cases; P2 #4d) ──
    # Reads are auditor; authoring is admin (a rule raises cases across the workspace). Cases
    # are computed read-time over the detection store and are display-only.
    def _corr_store():
        store = getattr(service, "correlation_rules", None)
        if store is None:
            raise HTTPException(status_code=501,
                                detail="the correlation lane is not enabled on this deployment")
        return store

    def _corr_ws(scope) -> str:
        if not scope.workspace_id:
            raise HTTPException(status_code=400,
                                detail="select a workspace before defining a correlation rule")
        return scope.workspace_id

    @app.get("/correlation-rules")
    def list_correlation_rules(scope: Scope = Depends(require("auditor"))):
        _corr_store()
        return service.list_correlation_rules(workspace_id=scope.workspace_id)

    @app.get("/correlation-rules/{rule_id}")
    def get_correlation_rule(rule_id: str, scope: Scope = Depends(require("auditor"))):
        _corr_store()
        out = service.get_correlation_rule(scope.workspace_id, rule_id)
        if out is None:
            raise HTTPException(status_code=404, detail="correlation rule not found")
        return out

    @app.post("/correlation-rules", status_code=201)
    def create_correlation_rule(body: CorrelationRuleReq, scope: Scope = Depends(require("admin"))):
        from hub import cnapp_correlationrule
        _corr_store()
        try:
            return service.create_correlation_rule(_corr_ws(scope), body.model_dump(),
                                                   created_by=scope.principal.subject)
        except cnapp_correlationrule.CorrelationRuleError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.put("/correlation-rules/{rule_id}")
    def update_correlation_rule(rule_id: str, body: CorrelationRuleUpdateReq,
                                scope: Scope = Depends(require("admin"))):
        from hub import cnapp_correlationrule
        _corr_store()
        try:
            out = service.update_correlation_rule(_corr_ws(scope), rule_id,
                                                  body.model_dump(exclude_none=True))
        except cnapp_correlationrule.CorrelationRuleError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if out is None:
            raise HTTPException(status_code=404, detail="correlation rule not found")
        return out

    @app.delete("/correlation-rules/{rule_id}", status_code=204)
    def delete_correlation_rule(rule_id: str, scope: Scope = Depends(require("admin"))):
        _corr_store()
        if not service.delete_correlation_rule(_corr_ws(scope), rule_id):
            raise HTTPException(status_code=404, detail="correlation rule not found")

    @app.get("/accounts/{account_id}/correlated")
    def account_correlated(account_id: str, scope: Scope = Depends(account_gate("auditor"))):
        return service.correlated_cases(account_id, workspace_id=scope.workspace_id)

    @app.get("/org/correlated")
    def org_correlated(scope: Scope = Depends(require("auditor"))):
        return declared(scope, service.org_correlated_cases(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── finding workflow (parity plan P0.5): rules, custom statuses, annotations ──
    # Reads are auditor. Annotating a finding (assignee, labels, custom status, snooze) and
    # the dry-run preview are analyst: triage changes nothing outside the workspace. Rules
    # and the status vocabulary are admin, because a rule can SEND a finding to a connector,
    # and so is an on-demand run. Nothing here can close, resolve, suppress or waive a
    # finding (hub/cnapp_workflow.py). Every {id} is workspace-bound: another tenant's id
    # is a 404, and an account route is behind account_gate.
    class WorkflowStatusReq(BaseModel):
        name: str
        description: str = ""

    class WorkflowStatusUpdateReq(BaseModel):
        name: Optional[str] = None
        description: Optional[str] = None

    class WorkflowRuleReq(BaseModel):
        name: str
        description: str = ""
        priority: int = 100
        enabled: bool = True
        stop_on_match: bool = False
        match: dict = Field(default_factory=dict)
        actions: list = Field(default_factory=list)

    class WorkflowRuleUpdateReq(BaseModel):
        name: Optional[str] = None
        description: Optional[str] = None
        priority: Optional[int] = None
        enabled: Optional[bool] = None
        stop_on_match: Optional[bool] = None
        match: Optional[dict] = None
        actions: Optional[list] = None

    class WorkflowPreviewReq(BaseModel):
        rule: Optional[dict] = None          # an unsaved draft; omitted = the enabled rules

    class FindingAnnotationReq(BaseModel):
        assignee: Optional[str] = None       # "" clears
        labels_add: Optional[List[str]] = None
        labels_remove: Optional[List[str]] = None
        status_id: Optional[str] = None      # "" clears
        snooze_until: Optional[Union[int, str]] = None   # epoch or YYYY-MM-DD; "" clears
        snooze_days: Optional[int] = None    # 0 clears
        reason: Optional[str] = None

    def _wf_store():
        if getattr(service, "workflow", None) is None:
            raise HTTPException(status_code=501,
                                detail="the finding workflow is not enabled on this deployment")

    def _wf_ws(scope) -> str:
        if not scope.workspace_id:
            raise HTTPException(status_code=400,
                                detail="select a workspace before defining a workflow rule or status")
        return scope.workspace_id

    def _wf_call(fn, *args, **kwargs):
        from hub import cnapp_workflow
        try:
            return fn(*args, **kwargs)
        except cnapp_workflow.WorkflowInUse as e:
            raise HTTPException(status_code=409, detail=str(e))
        except cnapp_workflow.WorkflowError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/workflow/statuses")
    def list_workflow_statuses(scope: Scope = Depends(require("auditor"))):
        _wf_store()
        return service.list_workflow_statuses(workspace_id=scope.workspace_id)

    @app.get("/workflow/statuses/{status_id}")
    def get_workflow_status(status_id: str, scope: Scope = Depends(require("auditor"))):
        _wf_store()
        out = service.get_workflow_status(scope.workspace_id, status_id)
        if out is None:
            raise HTTPException(status_code=404, detail="status not found")
        return out

    @app.post("/workflow/statuses", status_code=201)
    def create_workflow_status(body: WorkflowStatusReq, scope: Scope = Depends(require("admin"))):
        _wf_store()
        return _wf_call(service.create_workflow_status, _wf_ws(scope), body.model_dump(),
                        created_by=scope.principal.subject)

    @app.put("/workflow/statuses/{status_id}")
    def update_workflow_status(status_id: str, body: WorkflowStatusUpdateReq,
                               scope: Scope = Depends(require("admin"))):
        _wf_store()
        out = _wf_call(service.update_workflow_status, _wf_ws(scope), status_id,
                       body.model_dump(exclude_none=True))
        if out is None:
            raise HTTPException(status_code=404, detail="status not found")
        return out

    @app.delete("/workflow/statuses/{status_id}", status_code=204)
    def delete_workflow_status(status_id: str, scope: Scope = Depends(require("admin"))):
        _wf_store()
        if not _wf_call(service.delete_workflow_status, _wf_ws(scope), status_id):
            raise HTTPException(status_code=404, detail="status not found")

    @app.get("/workflow/rules")
    def list_workflow_rules(scope: Scope = Depends(require("auditor"))):
        _wf_store()
        # Configuration, not estate data, but a rule's match can name an account (P0.4).
        return _config_as_seen(scope, service.list_workflow_rules(
            workspace_id=scope.workspace_id))

    @app.get("/workflow/rules/{rule_id}")
    def get_workflow_rule(rule_id: str, scope: Scope = Depends(require("auditor"))):
        _wf_store()
        out = service.get_workflow_rule(scope.workspace_id, rule_id)
        if out is None:
            raise HTTPException(status_code=404, detail="workflow rule not found")
        return _config_as_seen(scope, out)

    @app.post("/workflow/rules", status_code=201)
    def create_workflow_rule(body: WorkflowRuleReq, scope: Scope = Depends(require("admin"))):
        _wf_store()
        return _wf_call(service.create_workflow_rule, _wf_ws(scope), body.model_dump(),
                        created_by=scope.principal.subject)

    @app.put("/workflow/rules/{rule_id}")
    def update_workflow_rule(rule_id: str, body: WorkflowRuleUpdateReq,
                             scope: Scope = Depends(require("admin"))):
        _wf_store()
        out = _wf_call(service.update_workflow_rule, _wf_ws(scope), rule_id,
                       body.model_dump(exclude_none=True))
        if out is None:
            raise HTTPException(status_code=404, detail="workflow rule not found")
        return out

    @app.delete("/workflow/rules/{rule_id}", status_code=204)
    def delete_workflow_rule(rule_id: str, scope: Scope = Depends(require("admin"))):
        _wf_store()
        if not service.delete_workflow_rule(_wf_ws(scope), rule_id):
            raise HTTPException(status_code=404, detail="workflow rule not found")

    @app.post("/accounts/{account_id}/workflow/preview")
    def preview_workflow(account_id: str, body: Optional[WorkflowPreviewReq] = None,
                         scope: Scope = Depends(account_gate("analyst"))):
        _wf_store()
        return _wf_call(service.preview_workflow, account_id,
                        draft=(body.rule if body is not None else None))

    @app.post("/accounts/{account_id}/workflow/run")
    def run_workflow(account_id: str, scope: Scope = Depends(account_gate("admin"))):
        _wf_store()
        return _wf_call(service.run_workflow, account_id)

    @app.get("/accounts/{account_id}/workflow/annotations")
    def account_workflow_annotations(account_id: str,
                                     scope: Scope = Depends(account_gate("auditor"))):
        _wf_store()
        return service.workflow_annotations(account_id)

    @app.get("/accounts/{account_id}/workflow/actions")
    def account_workflow_actions(account_id: str,
                                 scope: Scope = Depends(account_gate("auditor"))):
        _wf_store()
        return service.workflow_actions(account_id)

    @app.get("/accounts/{account_id}/findings/{check_id}/workflow")
    def finding_workflow(account_id: str, check_id: str,
                         scope: Scope = Depends(account_gate("auditor"))):
        _wf_store()
        return service.finding_workflow(account_id, check_id)

    @app.put("/accounts/{account_id}/findings/{check_id}/workflow")
    def annotate_finding(account_id: str, check_id: str, body: FindingAnnotationReq,
                         scope: Scope = Depends(account_gate("analyst"))):
        _wf_store()
        out = _wf_call(service.annotate_finding, account_id, check_id,
                       body.model_dump(exclude_none=True), actor=scope.principal.subject)
        if out is None:
            raise HTTPException(status_code=404, detail="finding not found in the latest scan")
        return out

    @app.get("/org/workflow/annotations")
    def org_workflow_annotations(scope: Scope = Depends(require("auditor"))):
        _wf_store()
        return declared(scope, service.org_workflow_annotations(
            workspace_id=scope.workspace_id, visible=scope.visibility))

    # ── connectors (admin mutate, viewer read) ────────────────────────────────
    # The connector control plane wields outbound HTTP + operator secrets, so every
    # mutation is admin; reads are viewer and NEVER return a secret (masked shape).
    @app.get("/connectors/baseline-rules")
    def baseline_rules(type: str = "sdp",
                       scope: Scope = Depends(require("auditor"))):
        """The OW2-AR-002 rules a connector of this type is seeded with.

        Readable before creating anything, because "shall ship enabled" is only
        reassuring if you can see what it turned on.
        """
        from hub import cnapp_connectors as _cc
        return [{"srs": r["srs"], "name": r["name"], "gap": r["gap"] or None,
                 "spec": r["spec"]} for r in _cc.baseline_rules_for(type)]

    @app.post("/connectors", status_code=201)
    def create_connector(body: ConnectorReq, scope: Scope = Depends(require("admin"))):
        # no {connector_id} path param, so isolation is by BINDING the new connector to the
        # caller's workspace on create (multi-tenant), not connector_gate.
        try:
            return service.create_connector(type=body.type, name=body.name,
                                            config=body.config, secret=body.secret,
                                            created_by=scope.principal.subject,
                                            workspace_id=scope.workspace_id)
        except (ValueError, RuntimeError) as e:
            raise HTTPException(status_code=400, detail=str(e))


    @app.get("/connectors")
    def list_connectors(scope: Scope = Depends(require("auditor"))):
        return _config_as_seen(scope, service.list_connectors(workspace_id=scope.workspace_id))

    @app.get("/connectors/{connector_id}")
    def get_connector(connector_id: str, scope: Scope = Depends(connector_gate("viewer"))):
        c = service.get_connector(connector_id)
        if not c:
            raise HTTPException(status_code=404, detail="connector not found")
        return _config_as_seen(scope, c)

    @app.put("/connectors/{connector_id}", dependencies=[Depends(connector_gate("admin"))])
    def update_connector(connector_id: str, body: ConnectorUpdateReq):
        try:
            return service.update_connector(connector_id, name=body.name, config=body.config)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:                 # an invalid config is the caller's, not a 500
            raise HTTPException(status_code=400, detail=str(e))

    # ── P1.9: inbound code-scanner connectors (SonarQube, Snyk) ─────────────────
    @app.post("/connectors/{connector_id}/pull", dependencies=[Depends(connector_gate("admin"))])
    def pull_connector(connector_id: str, body: Optional[PullReq] = None):
        """Pull this connector's bindings now (whether due or not). Read-only toward the
        scanner; findings land on the bound accounts' SAST stores."""
        c = service.get_connector(connector_id)
        if not c:
            raise HTTPException(status_code=404, detail="connector not found")
        if c.get("type") not in _INBOUND_TYPES:
            raise HTTPException(status_code=400,
                                detail="only an inbound scanner connector can be pulled")
        try:
            return service.pull_scanner_connectors(connector_id=connector_id, force=True,
                                                   full=bool(body and body.full))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.get("/connectors/{connector_id}/pulls")
    def connector_pulls(connector_id: str, scope: Scope = Depends(connector_gate("viewer"))):
        return visible_rows(scope, service.connector_pulls(connector_id))

    @app.post("/connectors/{connector_id}/enable", dependencies=[Depends(connector_gate("admin"))])
    def enable_connector(connector_id: str, body: EnableReq):
        try:
            return service.set_connector_enabled(connector_id, body.enabled)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.post("/connectors/{connector_id}/rotate-secret", dependencies=[Depends(connector_gate("admin"))])
    def rotate_secret(connector_id: str, body: SecretReq):
        try:
            return service.rotate_connector_secret(connector_id, body.secret)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.post("/connectors/{connector_id}/test", dependencies=[Depends(connector_gate("admin"))])
    def test_connector(connector_id: str):
        try:
            return service.test_connector(connector_id)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.delete("/connectors/{connector_id}", status_code=204,
                dependencies=[Depends(connector_gate("admin"))])
    def delete_connector(connector_id: str):
        try:
            service.delete_connector(connector_id)
        except ValueError as e:                 # still used by a report schedule
            raise HTTPException(status_code=409, detail=str(e))

    # ── rules (admin mutate, viewer read) ─────────────────────────────────────
    @app.post("/connectors/rules/preview")
    def preview_rules(body: PreviewReq, scope: Scope = Depends(require("admin"))):
        # account_id arrives in the BODY (so path-based account_gate can't apply) — isolate
        # explicitly, else a tenant admin could preview another tenant's scan findings
        if not service.account_in_scope(body.account_id, workspace_id=scope.workspace_id,
                                        is_superadmin=scope.principal.is_superadmin):
            raise HTTPException(status_code=404, detail="account not found")
        return service.preview_rules(body.account_id)

    @app.get("/connectors/{connector_id}/rules")
    def list_rules(connector_id: str, scope: Scope = Depends(connector_gate("viewer"))):
        return _config_as_seen(scope, service.list_rules(connector_id))

    @app.post("/connectors/{connector_id}/rules", status_code=201,
              dependencies=[Depends(connector_gate("admin"))])
    def create_rule(connector_id: str, body: RuleReq,
                    principal: Principal = Depends(_effective_principal)):
        try:
            return service.create_rule(connector_id, body.spec, created_by=principal.subject)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))
        except ValueError as e:                 # e.g. a rule on an inbound connector
            raise HTTPException(status_code=400, detail=str(e))

    @app.put("/connectors/{connector_id}/rules/{rule_id}",
             dependencies=[Depends(connector_gate("admin"))])
    def update_rule(connector_id: str, rule_id: int, body: RuleReq):
        try:
            return service.update_rule(connector_id, rule_id, body.spec)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e))

    @app.delete("/connectors/{connector_id}/rules/{rule_id}", status_code=204,
                dependencies=[Depends(connector_gate("admin"))])
    def delete_rule(connector_id: str, rule_id: int):
        service.delete_rule(connector_id, rule_id)

    # ── notify + delivery audit ───────────────────────────────────────────────
    @app.post("/accounts/{account_id}/notify", dependencies=[Depends(account_gate("admin"))])
    def notify_account(account_id: str):
        return service.notify_account(account_id)

    @app.get("/connectors/{connector_id}/deliveries")
    def deliveries(connector_id: str, account: Optional[str] = None,
                   status: Optional[str] = None,
                   scope: Scope = Depends(connector_gate("viewer"))):
        return visible_rows(scope, service.list_deliveries(connector_id, account=account,
                                                           status=status))

    # ── ticket status read-back (P0.1): annotates a finding, never resolves one ─
    @app.post("/tickets/sync")
    def sync_tickets(limit: int = Query(200, ge=1, le=2000),
                     scope: Scope = Depends(require("admin"))):
        return service.sync_ticket_status(workspace_id=scope.workspace_id, limit=limit)

    @app.get("/accounts/{account_id}/tickets", dependencies=[Depends(account_gate("auditor"))])
    def account_tickets(account_id: str):
        return service.account_tickets(account_id)

    @app.get("/connectors/{connector_id}/tickets")
    def connector_tickets(connector_id: str, scope: Scope = Depends(connector_gate("viewer"))):
        return visible_rows(scope, service._require_connectors().list_ticket_status(
            connector_id=connector_id))

    @app.get("/notifications")
    def notifications(account: Optional[str] = None, status: Optional[str] = None,
                      scope: Scope = Depends(require("auditor"))):
        return visible_rows(scope, service.list_deliveries(None, account=account, status=status,
                                                           workspace_id=scope.workspace_id))

    # ── drift-digest delivery audit + preview ─────────────────────────────────
    @app.get("/connectors/{connector_id}/digests")
    def connector_digests(connector_id: str, account: Optional[str] = None,
                          status: Optional[str] = None,
                          scope: Scope = Depends(connector_gate("viewer"))):
        return visible_rows(scope, service.list_digests(connector_id, account=account,
                                                        status=status))

    @app.get("/digests")
    def digests(account: Optional[str] = None, status: Optional[str] = None,
                scope: Scope = Depends(require("auditor"))):
        return visible_rows(scope, service.list_digests(None, account=account, status=status,
                                                        workspace_id=scope.workspace_id))

    @app.post("/accounts/{account_id}/digest/preview", dependencies=[Depends(account_gate("analyst"))])
    def digest_preview(account_id: str):
        d = service.preview_digest(account_id)
        if d is None:
            raise HTTPException(status_code=404, detail="no drift state for account")
        return d

    # ── multi-tenancy control plane (workspaces + members + platform admins) ────
    @app.post("/workspaces", status_code=201, dependencies=[Depends(require_superadmin())])
    def create_workspace(body: WorkspaceReq):
        try:
            return service.create_workspace(body.workspace_id, name=body.name,
                                            slug=body.slug, plan=body.plan)
        except (ValueError, RuntimeError) as e:
            code = 409 if "already in use" in str(e) else 400
            raise HTTPException(status_code=code, detail=str(e))

    @app.get("/workspaces", dependencies=[Depends(require_superadmin())])
    def list_workspaces():
        return service.list_workspaces()

    @app.get("/workspaces/{ws_id}")
    def get_workspace(ws_id: str, _=Depends(ws_member_gate)):
        w = service.get_workspace(ws_id)
        if not w:
            raise HTTPException(status_code=404, detail="workspace not found")
        return w

    @app.put("/workspaces/{ws_id}", dependencies=[Depends(require_superadmin())])
    def update_workspace(ws_id: str, body: WorkspaceUpdateReq):
        try:
            return service.update_workspace(ws_id, name=body.name, slug=body.slug,
                                            status=body.status, plan=body.plan)
        except (ValueError, RuntimeError) as e:
            code = 409 if "already in use" in str(e) else 400
            raise HTTPException(status_code=code, detail=str(e))

    @app.delete("/workspaces/{ws_id}", status_code=204,
                dependencies=[Depends(require_superadmin())])
    def delete_workspace(ws_id: str):
        try:
            service.delete_workspace(ws_id)
        except (ValueError, RuntimeError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/roles")
    def roles(_: Principal = Depends(require("auditor"))):
        """The assignable roles, ranked, each with what it can do.

        SERVED RATHER THAN HARD-CODED IN THE CONSOLE, so a role added here
        cannot be missing from the picker an administrator uses to grant it —
        and so the description a user is shown is the one the gate enforces.

        `viewer` is absent: it is the original name for `auditor`, still
        accepted on write and still stored where it already exists, but not
        something new grants should use.
        """
        return {
            "roles": [
                {"role": r, "rank": cnapp_workspace.ROLE_RANK[r],
                 "description": cnapp_workspace.ROLE_DESCRIPTIONS[r]}
                for r in cnapp_workspace.ASSIGNABLE_ROLES
            ],
            "legacy_aliases": {cnapp_workspace.LEGACY_VIEWER:
                               cnapp_workspace.AUDITOR},
            "note": ("The roles are in a strict order. Each role can do everything "
                     "that the role below it can do. Admin is the only role that "
                     "can grant roles, including admin."),
        }

    @app.get("/workspaces/{ws_id}/members")
    def list_members(ws_id: str, _=Depends(ws_admin_gate)):
        return service.list_members(ws_id)

    @app.post("/workspaces/{ws_id}/members", status_code=201)
    def add_member(ws_id: str, body: MemberReq,
                   principal: Principal = Depends(ws_admin_gate)):
        try:
            return service.add_member(ws_id, body.principal, role=body.role,
                                      added_by=principal.subject)
        except (ValueError, RuntimeError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.delete("/workspaces/{ws_id}/members/{member}", status_code=204)
    def remove_member(ws_id: str, member: str, _=Depends(ws_admin_gate)):
        service.remove_member(ws_id, member)

    # ── visibility groups inside a workspace (P0.4) ────────────────────────────
    # "Groups control visibility, roles control actions." Managed by an UNRESTRICTED
    # workspace admin (ws_admin_gate refuses a restricted one: they could lift their own
    # restriction). Every read of an account or scope goes through the gates above.
    def _vis_store():
        ws = getattr(service, "workspaces", None)
        if ws is None:
            raise HTTPException(status_code=501,
                                detail="visibility groups need a multi-tenant hub")
        return ws.visibility

    def _vis_call(fn):
        try:
            return fn()
        except cnapp_visibility.VisibilityConflict as e:
            raise HTTPException(status_code=409, detail=str(e))
        except cnapp_visibility.VisibilityError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @app.get("/me/visibility")
    def my_visibility(scope: Scope = Depends(require("auditor"))):
        """What the caller may see in the workspace they are acting in: unrestricted, or
        the groups they are restricted to. The console's banner reads this, so a screen
        of numbers is never mistaken for the whole workspace."""
        if scope.visibility is None:
            return {"workspace_id": scope.workspace_id, "restricted": False, "groups": []}
        return {"workspace_id": scope.workspace_id, **scope.visibility.describe()}

    @app.get("/visibility/selectors")
    def visibility_selectors(_: Scope = Depends(require("auditor"))):
        """The selectors a group can use, and the ones this hub declines for want of data,
        so the console offers exactly what the store accepts."""
        return {"selectors": list(cnapp_visibility.SELECTORS),
                "providers": list(cnapp_visibility.cnapp_ref.PROVIDERS),
                "declined": dict(cnapp_visibility.DECLINED_SELECTORS)}

    @app.get("/workspaces/{ws_id}/visibility-groups")
    def list_visibility_groups(ws_id: str, _=Depends(ws_admin_gate)):
        return [service.visibility_group_view(ws_id, g)
                for g in _vis_store().list_groups(ws_id)]

    @app.post("/workspaces/{ws_id}/visibility-groups", status_code=201)
    def create_visibility_group(ws_id: str, body: dict = Body(...),
                                principal: Principal = Depends(ws_admin_gate)):
        g = _vis_call(lambda: _vis_store().create_group(ws_id, body or {},
                                                        created_by=principal.subject))
        return service.visibility_group_view(ws_id, g)

    @app.get("/workspaces/{ws_id}/visibility-groups/{group_id}")
    def get_visibility_group(ws_id: str, group_id: str, _=Depends(ws_admin_gate)):
        g = _vis_store().get_group(ws_id, group_id)
        if g is None:
            raise HTTPException(status_code=404, detail="group not found")
        return service.visibility_group_view(ws_id, g)

    @app.put("/workspaces/{ws_id}/visibility-groups/{group_id}")
    def update_visibility_group(ws_id: str, group_id: str, body: dict = Body(...),
                                _=Depends(ws_admin_gate)):
        g = _vis_call(lambda: _vis_store().update_group(ws_id, group_id, body or {}))
        if g is None:
            raise HTTPException(status_code=404, detail="group not found")
        return service.visibility_group_view(ws_id, g)

    @app.delete("/workspaces/{ws_id}/visibility-groups/{group_id}", status_code=204)
    def delete_visibility_group(ws_id: str, group_id: str, _=Depends(ws_admin_gate)):
        if not _vis_call(lambda: _vis_store().delete_group(ws_id, group_id)):
            raise HTTPException(status_code=404, detail="group not found")

    @app.get("/workspaces/{ws_id}/visibility-restrictions")
    def list_visibility_restrictions(ws_id: str, _=Depends(ws_admin_gate)):
        return _vis_store().list_restrictions(ws_id)

    @app.put("/workspaces/{ws_id}/visibility-restrictions/{member}")
    def set_visibility_restriction(ws_id: str, member: str, body: RestrictionReq,
                                   principal: Principal = Depends(ws_admin_gate)):
        return _vis_call(lambda: service.set_visibility_restriction(
            ws_id, member, body.group_ids, set_by=principal.subject))

    @app.delete("/workspaces/{ws_id}/visibility-restrictions/{member}", status_code=204)
    def clear_visibility_restriction(ws_id: str, member: str, _=Depends(ws_admin_gate)):
        if not _vis_store().clear_restriction(ws_id, member):
            raise HTTPException(status_code=404, detail="no restriction for that member")

    @app.get("/admin/platform-admins", dependencies=[Depends(require_superadmin())])
    def list_platform_admins():
        return service.list_platform_admins()

    @app.post("/admin/platform-admins", status_code=201,
              dependencies=[Depends(require_superadmin())])
    def add_platform_admin(body: PlatformAdminReq):
        try:
            service.add_platform_admin(body.principal)
            return {"principal": body.principal}
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e))

    @app.delete("/admin/platform-admins/{principal}", status_code=204,
                dependencies=[Depends(require_superadmin())])
    def remove_platform_admin(principal: str):
        service.remove_platform_admin(principal)

    # ── usage metering (billable: accounts under management) ───────────────────
    @app.get("/workspaces/{ws_id}/usage")
    def workspace_usage(ws_id: str, period: Optional[str] = None,
                        _=Depends(ws_admin_gate)):
        return service.usage_summary(ws_id, period=period)

    @app.get("/admin/usage", dependencies=[Depends(require_superadmin())])
    def admin_usage(period: Optional[str] = None):
        return service.usage_rollup_all(period=period)

    @app.post("/admin/usage/reconcile", dependencies=[Depends(require_superadmin())])
    def admin_usage_reconcile():
        return service.reconcile_usage()

    if _api_docs_enabled(api_docs):
        _serve_api_docs(app, _effective_principal)
    return app


def _serve_api_docs(app, effective_principal):
    """The opt-in docs, each behind an authenticated principal (see ``create_app``)."""
    from fastapi import Request
    from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html

    def authenticated(principal: Principal = Depends(effective_principal)):
        if not (principal.is_superadmin or principal.workspaces()):
            raise HTTPException(status_code=401, detail="authentication required")
        return principal

    gate = [Depends(authenticated)]

    @app.get("/openapi.json", include_in_schema=False, dependencies=gate)
    def openapi_schema():
        return app.openapi()

    @app.get("/docs", include_in_schema=False, dependencies=gate)
    def swagger_docs(request: Request):
        base = request.scope.get("root_path", "")
        return get_swagger_ui_html(openapi_url=base + "/openapi.json",
                                   title=app.title + " - API docs")

    @app.get("/redoc", include_in_schema=False, dependencies=gate)
    def redoc_docs(request: Request):
        base = request.scope.get("root_path", "")
        return get_redoc_html(openapi_url=base + "/openapi.json",
                              title=app.title + " - API docs")


def create_hosted_app(service, *, static_dir: Optional[str] = None, current_role=lambda: "",
                      current_principal=None, configure_api=None,
                      api_docs: Optional[bool] = None):
    """Production single-deployable: the JSON API under ``/api`` and (if the React
    build exists) the SPA at ``/`` with a history-API fallback so client-side deep
    links resolve to index.html. The pure API stays reachable/testable via
    ``create_app`` — this only wraps it for hosting, so it never affects tests."""
    if not _HAVE_FASTAPI:                                # pragma: no cover - deploy-only
        raise RuntimeError("cnapp_api requires fastapi + pydantic (deploy-time)")
    import os
    from fastapi.staticfiles import StaticFiles
    from starlette.responses import FileResponse

    api = create_app(service, current_role=current_role, current_principal=current_principal,
                     api_docs=api_docs)
    # Optional hook to add routes to the API sub-app BEFORE it is mounted — used by
    # the local-authn provider to put /api/auth/* alongside the rest of the API.
    # A callback rather than a router argument so this file stays ignorant of what
    # authentication scheme (if any) a deployment chose.
    if configure_api is not None:
        configure_api(api)
    # The root holds only the mount and the SPA: no docs of its own, ever (R-82). The
    # opt-in docs live on the API sub-app, at /api/docs, behind authentication.
    root = FastAPI(title="MonitorCloud CNAPP", version="1.0.0",
                   openapi_url=None, docs_url=None, redoc_url=None)
    root.mount("/api", api)

    # Orchestrator probes (P10.4, the Helm chart). Unauthenticated by necessity — a
    # kubelet carries no session — so they say "ok" / "ready" and nothing else: no
    # version, no error text, no account count. Registered BEFORE the SPA's catch-all
    # mount at "/", which would otherwise answer them with index.html.
    from starlette.responses import JSONResponse as _JSON

    @root.get("/healthz", include_in_schema=False)
    def _healthz():
        return _JSON({"status": "ok"})

    @root.get("/readyz", include_in_schema=False)
    def _readyz():
        # Ready means the database answers: the app migrates on connect and every
        # route reads it, so serving traffic before it answers serves errors.
        try:
            service.registry._be.query_one("SELECT 1")
        except Exception:                            # noqa: BLE001 - never leak the reason
            return _JSON({"status": "not ready"}, status_code=503)
        return _JSON({"status": "ready"})

    if static_dir and os.path.isdir(static_dir):
        index = os.path.join(static_dir, "index.html")

        from starlette.exceptions import HTTPException as _StarletteHTTPException

        # index.html MUST NOT BE CACHED, and every hashed asset SHOULD BE.
        #
        # The bundle filename carries a content hash, so a new build produces a
        # new name — which makes the assets safe to cache forever and makes
        # index.html the ONE file that must always be revalidated, because it is
        # the only thing that names them.
        #
        # Served without a Cache-Control header, index.html falls to the
        # browser's HEURISTIC freshness rule: roughly a tenth of the time since
        # Last-Modified, with no request to the server. A console updated
        # minutes after it was last opened therefore keeps loading the PREVIOUS
        # bundle, and a feature that shipped is simply absent — with no error,
        # nothing in the log, and a served bundle that demonstrably contains the
        # new code. That is exactly how the Roles & Access entry came to be
        # missing from a console whose /assets/*.js already had it.
        NO_STORE = "no-store, no-cache, must-revalidate"
        IMMUTABLE = "public, max-age=31536000, immutable"

        def _index_response():
            return FileResponse(index, headers={"Cache-Control": NO_STORE})

        class _SPAStatics(StaticFiles):
            # A missing asset that is a client-side route -> serve index.html.
            #
            # BOTH paths are handled on purpose. Starlette's StaticFiles RAISES
            # HTTPException(404) rather than returning a 404 response, so checking
            # only the returned status meant the fallback never once fired: every
            # deep link into the hosted console (/findings, /login, a shared URL
            # from the deep-link feature) 404'd, and the bug was invisible because
            # "/" is served directly and in-process tests exercise the API sub-app
            # rather than this mount.
            #
            # A missing file under /assets is NOT a client-side route. It is a
            # script or stylesheet the page asked for by its content-hashed name,
            # and the screens are separate chunks now (frontend lib/lazyRoute.ts):
            # a tab opened before a redeploy asks for chunk names that no longer
            # exist. Answering those with index.html and a 200 hands the browser
            # HTML where it asked for a script. It stays a 404, which the console
            # shows as "could not be loaded" with a retry and a reload.
            @staticmethod
            def _is_route(path):
                return not str(path).replace("\\", "/").lstrip("/").startswith("assets/")

            async def get_response(self, path, scope):
                try:
                    resp = await super().get_response(path, scope)
                except _StarletteHTTPException as exc:
                    if (exc.status_code == 404 and self._is_route(path)
                            and os.path.isfile(index)):
                        return _index_response()
                    raise
                if (resp.status_code == 404 and self._is_route(path)
                        and os.path.isfile(index)):
                    return _index_response()
                # `html=True` serves index.html for a directory request, so the
                # no-store rule has to be applied by PATH as well — otherwise "/"
                # itself, the most-requested URL in the console, is the one that
                # stays cacheable.
                #
                # SEPARATOR NORMALISED FIRST. StaticFiles builds this with
                # os.path, so on Windows it arrives as `assets\index-abc.js`
                # and a `startswith("assets/")` test silently never matches —
                # the container (Linux) would cache correctly while a developer
                # running the same console locally got no headers at all, which
                # is the kind of difference nobody goes looking for.
                path = str(path).replace("\\", "/")
                if path in ("", ".", "index.html") or path.endswith("/index.html"):
                    resp.headers["Cache-Control"] = NO_STORE
                elif resp.status_code == 200 and path.startswith("assets/"):
                    resp.headers["Cache-Control"] = IMMUTABLE
                return resp

        root.mount("/", _SPAStatics(directory=static_dir, html=True), name="spa")
    return root
