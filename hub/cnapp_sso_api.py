"""
HTTP surface for single sign-on: the browser routes that start and finish a sign-in, the
public list the sign-in page reads, and the superadmin routes that configure providers,
mappings and the password policy. Mounted beside ``cnapp_authn_api``'s routes on the API
sub-app (``/api/auth/sso/*``, ``/api/admin/sso/*``).

THE BROWSER ROUTES NEVER ANSWER WITH JSON. A sign-in is a sequence of top-level
navigations, so every outcome is a redirect: to the identity provider, back into the
console on success, or to ``/login?sso_error=<code>`` on failure, where ``<code>`` is
from ``cnapp_sso.ERROR_MESSAGES`` and nothing else. Nothing the identity provider sent
(its error text, the code, the token) is reflected into the page.

COOKIES.
  * ``overwatch_sso`` binds a sign-in to the browser that started it: HttpOnly,
    SameSite=Lax (the provider's redirect back is a top-level GET, which Lax admits),
    scoped to the SSO routes, ten minutes. It is the secret the state, nonce and PKCE
    verifier hang off, so a code and state lifted from one browser are useless in another.
  * On success the ``overwatch_session`` cookie is issued exactly as a password sign-in
    issues it, and any session the browser already held is CLOSED server-side first —
    a session minted for one person never survives into another's sign-in (fixation).

THE ADMIN ROUTES ARE PLATFORM-SUPERADMIN ONLY. Sign-in is hub-wide, and a mapping writes
roles into workspaces, so configuring it is not a workspace admin's to do. Secrets are
write-only: a client secret goes in, a ``secretsmanager://`` reference is stored, and
the API only ever says whether one is set.
"""
from typing import Optional

from fastapi import Body, Header, HTTPException, Request
from fastapi.responses import RedirectResponse

from engine import aws_authn
from hub import cnapp_authn
from hub import cnapp_authn_api
from hub import cnapp_sso
from hub.cnapp_api import Principal

_STATUS = {"config_invalid": 400, "sso_unavailable": 404, "idp_secret_unavailable": 503,
           "busy": 503}


def _cookie_path(request) -> str:
    return (request.scope.get("root_path") or "") + "/auth/sso"


def _no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    # The callback URL carries the authorization code; the page it redirects to must
    # not hand that URL on as a Referer.
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def _to_login(code: str):
    code = code if code in cnapp_sso.ERROR_MESSAGES else "sso_unavailable"
    return _no_store(RedirectResponse(f"/login?sso_error={code}", status_code=303))


def _admin_error(exc: cnapp_sso.SsoError) -> HTTPException:
    return HTTPException(status_code=_STATUS.get(exc.code, 502),
                         detail={"error": exc.code, "message": exc.detail or exc.code})


def add_sso_routes(api, store, workspaces, sso: cnapp_sso.SsoService) -> None:
    """Mount the SSO routes on the API sub-app. ``store`` is the local ``UserStore`` the
    session cookie resolves against."""

    def _principal(cookie: Optional[str]) -> Principal:
        username = store.resolve_session(
            aws_authn.split_cookie(cookie or "", cnapp_authn_api.SESSION_COOKIE) or "")
        if not username:
            return Principal()
        return Principal(subject=username,
                         memberships=workspaces.principal_memberships(username),
                         is_superadmin=workspaces.is_platform_admin(username))

    def _superadmin(cookie: Optional[str]) -> Principal:
        p = _principal(cookie)
        if not p.subject:
            raise HTTPException(status_code=401, detail="not signed in")
        # Before the role is looked at, as _require_ws_admin does: the holder of an
        # issued password is not yet the superadmin it was issued to (AU-2).
        cnapp_authn_api.require_own_password(store, p.subject,
                                             "configuring single sign-on")
        if not p.is_superadmin:
            raise HTTPException(status_code=403, detail="requires platform superadmin")
        return p

    # ── public: what the sign-in page shows ──────────────────────────────────
    @api.get("/auth/sso/providers")
    def sso_providers():
        return sso.providers()

    # ── the browser flow ─────────────────────────────────────────────────────
    @api.get("/auth/sso/{idp_id}/login")
    def sso_login(idp_id: str, request: Request, return_to: Optional[str] = None):
        try:
            url, binding = sso.begin_login(idp_id, return_to,
                                           source=cnapp_authn_api._client_source(request))
        except cnapp_sso.SsoError as exc:
            return _to_login(exc.code)
        resp = _no_store(RedirectResponse(url, status_code=302))
        resp.set_cookie(cnapp_sso.BINDING_COOKIE, binding, httponly=True, samesite="lax",
                        path=_cookie_path(request),
                        secure=cnapp_authn_api._cookie_secure(request),
                        max_age=cnapp_sso.STATE_TTL_SECONDS)
        return resp

    @api.get("/auth/sso/{idp_id}/callback")
    def sso_callback(idp_id: str, request: Request, code: Optional[str] = None,
                     state: Optional[str] = None, error: Optional[str] = None,
                     cookie: Optional[str] = Header(default=None, alias="Cookie")):
        binding = aws_authn.split_cookie(cookie or "", cnapp_sso.BINDING_COOKIE)
        try:
            result = sso.complete_login(idp_id, state=state, code=code, error=error,
                                        binding=binding)
        except cnapp_sso.SsoError as exc:
            resp = _to_login(exc.code)
            resp.delete_cookie(cnapp_sso.BINDING_COOKIE, path=_cookie_path(request))
            return resp
        previous = aws_authn.split_cookie(cookie or "", cnapp_authn_api.SESSION_COOKIE)
        if previous:
            store.close_session(previous)            # no session survives into this one
        resp = _no_store(RedirectResponse(result.return_to, status_code=303))
        resp.set_cookie(cnapp_authn_api.SESSION_COOKIE, result.session_token,
                        httponly=True, samesite="lax", path="/",
                        secure=cnapp_authn_api._cookie_secure(request),
                        max_age=cnapp_authn.SESSION_TTL_SECONDS)
        resp.delete_cookie(cnapp_sso.BINDING_COOKIE, path=_cookie_path(request))
        return resp

    # ── administration (platform superadmin) ─────────────────────────────────
    @api.get("/admin/sso/idps")
    def sso_list_idps(cookie: Optional[str] = Header(default=None, alias="Cookie")):
        _superadmin(cookie)
        return sso.list_idps()

    @api.get("/admin/sso/idps/{idp_id}")
    def sso_get_idp(idp_id: str, cookie: Optional[str] = Header(default=None, alias="Cookie")):
        _superadmin(cookie)
        row = sso.get_idp(idp_id)
        if row is None:
            raise HTTPException(status_code=404, detail="no such identity provider")
        return row

    @api.put("/admin/sso/idps/{idp_id}")
    def sso_put_idp(idp_id: str, cookie: Optional[str] = Header(default=None, alias="Cookie"),
                    body: dict = Body(...)):
        actor = _superadmin(cookie)
        spec = {k: v for k, v in (body or {}).items() if k != "client_secret"}
        secret = (body or {}).get("client_secret")
        if secret is not None and not isinstance(secret, str):
            raise HTTPException(status_code=400, detail="client_secret must be a string")
        try:
            return sso.put_idp(idp_id, spec, client_secret=secret or None, actor=actor.subject)
        except cnapp_sso.SsoError as exc:
            raise _admin_error(exc)

    @api.post("/admin/sso/idps/{idp_id}/enabled")
    def sso_set_enabled(idp_id: str, cookie: Optional[str] = Header(default=None, alias="Cookie"),
                        body: dict = Body(...)):
        _superadmin(cookie)
        enabled = (body or {}).get("enabled")
        if not isinstance(enabled, bool):
            raise HTTPException(status_code=400, detail="enabled must be true or false")
        try:
            return sso.set_enabled(idp_id, enabled)
        except cnapp_sso.SsoError as exc:
            raise _admin_error(exc)

    @api.post("/admin/sso/idps/{idp_id}/test")
    def sso_test_idp(idp_id: str, cookie: Optional[str] = Header(default=None, alias="Cookie")):
        _superadmin(cookie)
        try:
            return sso.test_idp(idp_id)
        except cnapp_sso.SsoError as exc:
            raise _admin_error(exc)

    @api.delete("/admin/sso/idps/{idp_id}", status_code=204)
    def sso_delete_idp(idp_id: str, cookie: Optional[str] = Header(default=None, alias="Cookie")):
        _superadmin(cookie)
        try:
            sso.delete_idp(idp_id)
        except cnapp_sso.SsoError as exc:
            raise _admin_error(exc)

    @api.get("/admin/sso/idps/{idp_id}/mappings")
    def sso_list_mappings(idp_id: str,
                          cookie: Optional[str] = Header(default=None, alias="Cookie")):
        _superadmin(cookie)
        if sso.get_idp(idp_id) is None:
            raise HTTPException(status_code=404, detail="no such identity provider")
        return sso.list_mappings(idp_id)

    @api.post("/admin/sso/idps/{idp_id}/mappings", status_code=201)
    def sso_add_mapping(idp_id: str, cookie: Optional[str] = Header(default=None, alias="Cookie"),
                        body: dict = Body(...)):
        actor = _superadmin(cookie)
        try:
            return sso.add_mapping(idp_id, body or {}, actor=actor.subject)
        except cnapp_sso.SsoError as exc:
            raise _admin_error(exc)

    @api.delete("/admin/sso/idps/{idp_id}/mappings/{mapping_id}", status_code=204)
    def sso_delete_mapping(idp_id: str, mapping_id: int,
                           cookie: Optional[str] = Header(default=None, alias="Cookie")):
        _superadmin(cookie)
        if not sso.delete_mapping(idp_id, mapping_id):
            raise HTTPException(status_code=404, detail="no such mapping")

    @api.get("/admin/sso/policy")
    def sso_get_policy(cookie: Optional[str] = Header(default=None, alias="Cookie")):
        _superadmin(cookie)
        return sso.get_policy()

    @api.put("/admin/sso/policy")
    def sso_put_policy(cookie: Optional[str] = Header(default=None, alias="Cookie"),
                       body: dict = Body(...)):
        actor = _superadmin(cookie)
        required = (body or {}).get("sso_required")
        names = (body or {}).get("break_glass", [])
        if not isinstance(required, bool) or not isinstance(names, list):
            raise HTTPException(status_code=400,
                                detail="sso_required must be true or false, and "
                                       "break_glass must be a list")
        try:
            return sso.set_policy(sso_required=required, break_glass=names,
                                  actor=actor.subject)
        except cnapp_sso.SsoError as exc:
            raise _admin_error(exc)
