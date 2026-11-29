"""
HTTP surface for local authentication: the `/api/auth/*` routes and the
`current_principal` dependency that turns a session cookie into a `Principal`.

Kept out of `cnapp_api.py` on purpose. That file is the API contract and is heavily
tested; authentication is a pluggable provider, and an operator fronting MonitorCloud
with their own IdP replaces this module wholesale without touching the contract.

────────────────────────────────────────────────────────────────────────────────
THE PRINCIPAL IS RESOLVED FROM THE DIRECTORY, NOT FROM THE SESSION
────────────────────────────────────────────────────────────────────────────────
A session says WHO you are. What you may do is read fresh, on every request, from
`workspace_members` / `platform_admins`. Nothing about a role is copied into the
session or the cookie.

That is what makes a permission change take effect immediately. If the role were
baked into the cookie at login, revoking someone's admin rights would leave them
admin until their session happened to expire — up to twelve hours of access that the
audit trail would show as legitimate.

COOKIE FLAGS. HttpOnly (JavaScript cannot read the token, so an XSS bug in the
console cannot exfiltrate a session), SameSite=Lax (a cross-site POST cannot carry
it, which is CSRF cover for the state-changing routes), Path=/ and Secure whenever
the request arrived over TLS. Secure is conditional rather than always-on precisely
so the local http://127.0.0.1 stack still works — a hardcoded Secure flag would make
the cookie silently vanish there and the login would appear to succeed and do
nothing.
"""
from typing import Optional

from engine import aws_authn
from hub import cnapp_authn

# Imported at MODULE level, not inside the route factories. FastAPI resolves a
# handler's annotations with `get_type_hints` against the module namespace, so a
# `Request`/`Response` imported inside a function is invisible to it — the parameter
# silently degrades to a required QUERY parameter and every call 422s. That failure
# looks like a client bug, not an import-scope bug, which is why it is worth a note.
from fastapi import Body, Header, HTTPException, Request, Response

from hub import cnapp_workspace
import os
import time
from hub.cnapp_api import Principal

SESSION_COOKIE = "overwatch_session"


def _cookie_secure(request) -> bool:
    """Whether the session cookie carries the Secure attribute.

    ``auto`` (the default) is the original behaviour: Secure exactly when the
    request arrived over TLS, so the local http://127.0.0.1 stack still works.

    WHY ``auto`` IS NOT ENOUGH IN PRODUCTION. Behind a TLS-terminating proxy the
    app sees the proxy's plain-http hop, so the scheme is "http" and the session
    cookie ships WITHOUT Secure — readable on any downgraded request. Uvicorn does
    honour X-Forwarded-Proto (proxy_headers defaults to True), but only from
    ``forwarded_allow_ips``, which defaults to "127.0.0.1" — and a proxy running in
    another container or as a load balancer is never 127.0.0.1. So the default
    silently does the wrong thing for the standard production topology, and does it
    without any error to notice.

    ``always`` states the deployment's own truth rather than inferring it, and is
    what a TLS-fronted install sets. ``never`` exists so that a deliberate
    plain-http lab is a choice rather than an accident.

    Setting FORWARDED_ALLOW_IPS to the proxy also makes ``auto`` correct; this
    setting means the cookie no longer depends on getting that right.
    """
    mode = (os.environ.get("CNAPP_COOKIE_SECURE") or "auto").strip().lower()
    if mode == "always":
        return True
    if mode == "never":
        return False
    return request.url.scheme == "https"


def _client_source(request) -> Optional[str]:
    """The client address the sign-in throttle keys on (review R-03).

    The socket peer by default. Behind a reverse proxy every request has the proxy's
    address, so every client shares one throttle: set CNAPP_AUTH_SOURCE_HEADER to the
    header that proxy writes (for example ``X-Forwarded-For``). That is opt-in on
    purpose: a header is only as trustworthy as the proxy that sets it, and only the
    operator knows there is one.

    THE LAST VALUE, NOT THE FIRST (review 2026-11-29, AU-5). A proxy APPENDS the address
    it saw to whatever the client sent, so the first value is the client's own text:
    rotating it gave every attempt a fresh throttle. Only the values the operator's own
    proxies wrote are believed, counted from the right. CNAPP_AUTH_SOURCE_TRUSTED_HOPS
    is how many proxies append before the request reaches the hub (default 1), and the
    value that many from the end is the client the outermost of them saw.

    A header with fewer values than that did not come through those proxies, and an
    unreadable hop count is not a count: both fall back to the socket peer, never to a
    value the client chose."""
    header = (os.environ.get("CNAPP_AUTH_SOURCE_HEADER") or "").strip()
    if header and request is not None:
        hops = _trusted_hops()
        values = _header_values(request, header)
        if hops and len(values) >= hops and values[-hops]:
            return values[-hops][:64]
    client = getattr(request, "client", None) if request is not None else None
    return getattr(client, "host", None) or None


def _trusted_hops() -> int:
    """CNAPP_AUTH_SOURCE_TRUSTED_HOPS as a count of 1 to 16; 1 when unset, 0 (trust
    nothing in the header) when it is set to anything else."""
    raw = (os.environ.get("CNAPP_AUTH_SOURCE_TRUSTED_HOPS") or "").strip()
    if not raw:
        return 1
    return int(raw) if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 16 else 0


def _header_values(request, header: str) -> list:
    """Every comma-separated value of ``header``, across repeated header lines, in the
    order they arrived. A proxy may append its value as a second line instead of
    extending the first, and reading one line alone would then read the client's."""
    headers = request.headers
    getlist = getattr(headers, "getlist", None)
    lines = getlist(header) if getlist is not None else [headers.get(header) or ""]
    return [v.strip() for line in lines for v in str(line or "").split(",")]


def _throttled(exc) -> HTTPException:
    """The single reply to a throttled attempt. It says nothing about the credential."""
    minutes = max(1, -(-int(exc.retry_after) // 60))
    return HTTPException(
        status_code=429, headers={"Retry-After": str(int(exc.retry_after))},
        detail=f"too many failed sign-in attempts. Try again in {minutes} minute"
               f"{'' if minutes == 1 else 's'}")


def require_own_password(store, username: str, doing: str) -> None:
    """Refuse a session whose password was issued or reset and not yet changed.

    An issued password is somebody else's knowledge until its owner changes it.
    ``current_principal`` already serves such a session an empty principal, so the main
    API refuses it. The routes that read the session THEMSELVES each have to ask, and
    two families did not: the single sign-on admin routes, where the holder of a
    superadmin's issued password could add an identity provider and map themselves in,
    and second-factor enrolment, where they could bind the account to an authenticator
    of their own before its owner ever signed in (review 2026-11-29, AU-2).

    ``/auth/me``, ``/auth/password`` and ``/auth/logout`` stay open to such a session:
    they are how its owner gets out of this state."""
    if (store.get_user(username) or {}).get("must_change_password"):
        raise HTTPException(status_code=403,
                            detail=f"change your password before {doing}")


def session_principal_dependency(store, workspaces):
    """Build the `current_principal` dependency for `cnapp_api.create_app`.

    Returns an EMPTY Principal when there is no valid session. Empty memberships and
    not-superadmin is deny-all, so an unauthenticated request falls back to exactly
    the fail-closed behaviour the server has without any auth wired.
    """
    def current_principal(cookie: Optional[str] = Header(default=None, alias="Cookie")):
        token = aws_authn.split_cookie(cookie or "", SESSION_COOKIE)
        username = store.resolve_session(token) if token else None
        if not username:
            return Principal()
        # A generated or reset password is somebody else's knowledge until its owner
        # changes it. The lock to the change form was the console's alone: the API
        # served the account's full role meanwhile (adversarial review 2026-11-22).
        # /auth/me, /auth/password and /auth/logout read the session themselves and
        # do not come through here.
        user = store.get_user(username) or {}
        if user.get("must_change_password"):
            return Principal()
        return Principal(
            subject=username,
            memberships=workspaces.principal_memberships(username),
            is_superadmin=workspaces.is_platform_admin(username),
        )

    return current_principal


def _sso_required() -> HTTPException:
    """The reply when the password was right and this hub requires single sign-on for the
    account (``cnapp_authn.PasswordLoginDisabled``). Safe to give for the same reason as
    ``totp_required``: only someone holding the credential can reach it."""
    return HTTPException(status_code=403, detail={
        "error": "sso_required",
        "message": "Password sign-in is turned off for this account. Sign in with "
                   "single sign-on."})


#: The one refusal a workspace admin gets for a username they may not create, whatever
#: the reason: it holds a role in a workspace they do not administer, it is a platform
#: admin or a break-glass name, or the account already exists. Three different answers
#: told them which names exist on the instance and which of those hold a role somewhere
#: (review 2026-11-29, AU-9).
USERNAME_NOT_AVAILABLE = "that username is not available here. Ask a platform superadmin."

#: Why a row of ``GET /auth/users`` carries a name and a role and nothing else.
ACCOUNT_WITHHELD = ("this account is not this workspace's alone, so its details are "
                    "shown to a platform superadmin only")


def add_auth_routes(api, store, workspaces, *, password_login_allowed=None,
                    sso_policy=None):
    """Mount `/auth/login`, `/auth/logout`, `/auth/me` and `/auth/password` on the API
    sub-app (so they serve at `/api/auth/...`).

    ``password_login_allowed`` is the single sign-on policy (``cnapp_sso``), asked once a
    password and its second factor are proven. None means password sign-in is open to
    every local account, which is what a hub without SSO has always done.

    ``sso_policy`` returns that policy as a dict (``SsoService.get_policy``); its
    ``break_glass`` names are the accounts only a platform superadmin may manage. None
    means the hub has no single sign-on and so no such accounts."""
    def _break_glass_names() -> set:
        """The break-glass list, required or not: it is kept while the requirement is
        off, and the accounts on it are the ones that will hold a password when it is
        turned back on."""
        if sso_policy is None:
            return set()
        return {str(n).lower() for n in (sso_policy() or {}).get("break_glass") or []}

    def _break_glass(username: str) -> bool:
        return (username or "").strip().lower() in _break_glass_names()

    def _principal(cookie: Optional[str]) -> Principal:
        username = store.resolve_session(
            aws_authn.split_cookie(cookie or "", SESSION_COOKIE) or "")
        if not username:
            return Principal()
        return Principal(subject=username,
                         memberships=workspaces.principal_memberships(username),
                         is_superadmin=workspaces.is_platform_admin(username))


    # ── user administration ──────────────────────────────────────────────────
    # THE PIECE THAT MAKES THE RBAC USABLE. Before this, a role could be granted
    # to a principal string and that principal had no way to sign in: there was
    # no endpoint that created a local user at all, and bootstrap_admin runs
    # once against an empty table. Authorisation was complete and identity was
    # a dead end.
    #
    # AUTHORISED BY WORKSPACE ADMIN, NOT PLATFORM ADMIN. A workspace admin has
    # to be able to onboard their own colleagues or the role model is decorative
    # — but usernames are INSTANCE-WIDE while workspaces are not, so the
    # dangerous move is creating a username that already belongs to somebody
    # else's tenant. `create_new_user` refuses that outright rather than
    # upserting, which is what `create_user` would have done: silently resetting
    # another workspace's user's password.

    def _require_ws_admin(cookie: Optional[str], workspace_id: str, *,
                          write: bool = True) -> Principal:
        principal = _principal(cookie)
        if not principal.subject:
            raise HTTPException(status_code=401, detail="not signed in")
        # An issued or reset password is somebody else's knowledge until its owner
        # changes it. The other routes refuse such a session (current_principal); these
        # read the session themselves and served the full admin role, so the holder of
        # an issued password could create admins and reset colleagues' passwords
        # (review 2026-11-22 follow-up, RF-2).
        require_own_password(store, principal.subject, "managing users")
        if not (principal.is_superadmin
                or principal.role_in(workspace_id) == "admin"):
            raise HTTPException(status_code=403,
                                detail="requires workspace admin")
        # P0.4: an admin restricted to visibility groups manages no accounts. Creating
        # a user hands out an unrestricted role, and resetting a colleague's password is
        # signing in as them: either one would lift the restriction it was made under.
        vis = getattr(workspaces, "visibility", None)
        if (not principal.is_superadmin and vis is not None
                and vis.restriction(workspace_id, principal.subject) is not None):
            raise HTTPException(status_code=403,
                                detail="requires an unrestricted workspace admin. Your "
                                       "visibility groups cover part of this workspace.")
        # A suspended workspace's users are not changed and an archived one's are not
        # even listed, the platform administrator included (review 2026-11-22, A-3). The
        # same sentence and status code as the API's own gate (cnapp_api).
        status_of = getattr(workspaces, "status_of", None)
        reason = cnapp_workspace.status_refusal(
            status_of(workspace_id) if callable(status_of) else None, write=write)
        if reason:
            raise HTTPException(status_code=423, detail=reason)
        return principal

    def _administers(actor: Principal, workspace_id: str) -> bool:
        """Whether ``actor`` is an UNRESTRICTED admin of ``workspace_id``.

        The test for "a workspace this admin may hand an account's roles around in". An
        admin restricted to visibility groups is not one: they hold the admin role and
        see part of the workspace, and an account that is an unrestricted member there
        sees more than they do. Asking only for the role let an unrestricted admin of
        one workspace reset (or create) an account through that workspace, sign in as it,
        and lift their own restriction in another (review 2026-11-29, AU-1)."""
        if actor.role_in(workspace_id) != "admin":
            return False
        vis = getattr(workspaces, "visibility", None)
        return vis is None or vis.restriction(workspace_id, actor.subject) is None

    def _require_can_manage_user(cookie: Optional[str], workspace_id: str,
                                 username: str) -> Principal:
        """Authorise managing (password reset / enable-disable) a local account.

        SECURITY (C2): being admin of ``workspace_id`` is NOT sufficient. Usernames
        are instance-wide, so without this a workspace admin could reset or disable
        the platform superadmin or any OTHER tenant's users (the path param is not
        tied to the body's workspace). A superadmin may manage anyone; a workspace
        admin may manage only a member of THAT workspace who is not themselves a
        platform admin.
        """
        actor = _require_ws_admin(cookie, workspace_id)
        if actor.is_superadmin:
            return actor
        uname = (username or "").strip().lower()
        members = {str(m.get("principal", "")).lower()
                   for m in workspaces.list_members(workspace_id)}
        if uname not in members:
            raise HTTPException(status_code=403,
                                detail="user is not a member of this workspace")
        if workspaces.is_platform_admin(uname):
            raise HTTPException(status_code=403,
                                detail="requires platform superadmin")
        # A break-glass account is one of the few that keeps a password when single
        # sign-on is required. It is named by a superadmin for the whole hub, and a
        # reset is its password: a workspace admin who came in through the identity
        # provider would hold a way in that outlives their removal there (review
        # 2026-11-29, AU-7). The same reply as for a platform admin, so the list is not
        # readable through this route by anyone who could not already guess it.
        if _break_glass(uname):
            raise HTTPException(status_code=403,
                                detail="requires platform superadmin")
        # The account is instance-wide, so whoever controls its password controls
        # EVERY workspace it belongs to. Resetting a user who is also a member of
        # a workspace this admin does not administer would hand that workspace
        # to them. Never name the other workspace: the caller is not in it.
        foreign = [ws for ws in workspaces.principal_memberships(uname)
                   if not _administers(actor, ws)]
        if foreign:
            raise HTTPException(status_code=403,
                                detail="user also belongs to a workspace where you are "
                                       "not an admin. Ask a platform superadmin.")
        return actor

    @api.get("/auth/users")
    def list_users(cookie: Optional[str] = Header(default=None, alias="Cookie"),
                   workspace_id: str = "ws-default"):
        """Local accounts, with the role each holds in this workspace.

        Joined here rather than left to the console: a user list without roles
        and a role list without accounts are the two halves that did not meet,
        and showing them apart is how somebody grants a role to a principal who
        cannot sign in.
        """
        principal = _require_ws_admin(cookie, workspace_id, write=False)
        roles = {}
        for member in workspaces.list_members(workspace_id):
            roles[str(member.get("principal", "")).lower()] = member.get("role")
        break_glass = set() if principal.is_superadmin else _break_glass_names()
        out = []
        for user in store.list_users():
            uname = str(user.get("username", "")).lower()
            # SECURITY (M3): a workspace admin sees only the members of THAT workspace,
            # not the whole instance's user directory (username + email + activity of
            # every other tenant). A platform superadmin sees everyone.
            if not principal.is_superadmin and uname not in roles:
                continue
            # ... and of those, the account's own fields (display name, status, when it
            # was created and last signed in) only when the account is this admin's to
            # manage. Membership alone was the test, and a workspace admin grants
            # membership to any name they type: adding the platform superadmin or
            # another tenant's user to their own workspace listed that account's
            # details (review 2026-11-29, AU-9). The rule is the one a password reset
            # uses, so what an admin can read about an account and what they can do to
            # it do not drift apart. The reason travels with the row: a console that
            # drew the missing fields as blanks would be showing "never signed in".
            # The caller's own row is always theirs to read.
            if not principal.is_superadmin and uname != principal.subject and (
                    workspaces.is_platform_admin(uname) or uname in break_glass or any(
                        not _administers(principal, ws)
                        for ws in workspaces.principal_memberships(uname))):
                out.append({"username": user.get("username"), "role": roles.get(uname),
                            "withheld": ACCOUNT_WITHHELD})
                continue
            row = dict(user)
            row["role"] = roles.get(uname)
            out.append(row)
        return out

    @api.post("/auth/users", status_code=201)
    def create_user(response: Response,
                    cookie: Optional[str] = Header(default=None, alias="Cookie"),
                    body: dict = Body(...)):
        """Create a local account AND grant it a role, in one operation.

        ONE OPERATION ON PURPOSE. Two calls can half-succeed, and both halves
        fail badly on their own: an account with no role can sign in and see
        nothing, and a role with no account is an authorisation grant to
        somebody who cannot arrive. `add "Priya as an analyst"` is one act, so
        it is one endpoint.

        The password is GENERATED and returned exactly once. It is never stored
        in the clear and never logged, and the account carries
        must_change_password so it is not the user's own account until they
        have changed it.
        """
        workspace_id = str(body.get("workspace_id") or "ws-default").strip()
        actor = _require_ws_admin(cookie, workspace_id)

        username = str(body.get("username") or "").strip().lower()
        role = str(body.get("role") or "auditor").strip()
        display_name = str(body.get("display_name") or "").strip()
        if not username:
            raise HTTPException(status_code=400, detail="a username is required")
        try:
            # Before anything is looked up, so the reply to a malformed name says
            # nothing about which names exist.
            cnapp_authn.check_new_username(username)
        except cnapp_authn.InvalidUsername as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except cnapp_authn.ReservedUsername as exc:
            # 409 as before the pattern existed: the name is well formed for single
            # sign-on, and taken by it. The text is the same for every caller.
            raise HTTPException(status_code=409, detail=str(exc))
        if role not in cnapp_workspace.ASSIGNABLE_ROLES:
            raise HTTPException(
                status_code=400,
                detail=f"unknown role {role!r}. Use one of "
                       f"{', '.join(cnapp_workspace.ASSIGNABLE_ROLES)}")

        # Role grants and platform-admin rows are keyed by name and can exist before the
        # account does. Whoever creates the account receives its password, so creating a
        # name that already holds a role in a workspace the caller does not administer,
        # or a platform-admin row, hands them that role (adversarial review 2026-11-22;
        # the create-side twin of the reset check in _require_can_manage_user).
        if not actor.is_superadmin:
            held = workspaces.principal_memberships(username)
            # A break-glass name with no account yet is the same hand-over: the list
            # can name one while single sign-on is not required (AU-7).
            if workspaces.is_platform_admin(username) or _break_glass(username) or any(
                    not _administers(actor, ws) for ws in held):
                raise HTTPException(status_code=409, detail=USERNAME_NOT_AVAILABLE)
            # ONE answer for "taken", too. "already exists on this instance" beside
            # "not available here" sorted every name a workspace admin tried into
            # "no account", "an account with no role" and "an account with a role
            # somewhere else" (AU-9). A superadmin sees the whole directory and keeps
            # the specific message below.
            if store.get_user(username) is not None:
                raise HTTPException(status_code=409, detail=USERNAME_NOT_AVAILABLE)
        password = cnapp_authn.issue_initial_password()
        try:
            store.create_new_user(username, password, display_name=display_name)
        except ValueError as exc:
            raise HTTPException(
                status_code=409,
                detail=str(exc) if actor.is_superadmin else USERNAME_NOT_AVAILABLE)

        try:
            workspaces.add_member(workspace_id, username, role=role,
                                  added_by=actor.subject,
                                  now_epoch=int(time.time()))
        except Exception as exc:                              # noqa: BLE001
            # ROLL THE ACCOUNT BACK. There is no transaction spanning the two
            # stores, and the half-state is the worse one: an account with no
            # role can sign in and see nothing, and the operator's obvious
            # retry then hits the duplicate-username refusal and reads as a
            # different fault entirely. Undoing leaves them where they started.
            try:
                store.delete_user(username)
            except Exception:                                 # noqa: BLE001
                raise HTTPException(
                    status_code=500,
                    detail=(f"the account {username!r} was created. The {role} "
                            f"role could not be granted ({exc}). The account "
                            f"also could not be removed. Grant the role "
                            f"from Roles & Access, or disable the account."))
            raise HTTPException(
                status_code=500,
                detail=(f"the {role} role could not be granted ({exc}). "
                        f"The account {username!r} was removed again. "
                        f"Nothing was created."))
        return {"username": username, "role": role,
                "workspace_id": workspace_id,
                "password": password,
                "must_change_password": True,
                "note": ("This password is shown once and cannot be recovered. "
                         "The account can only open the change-password form "
                         "until its owner sets a new password.")}

    @api.post("/auth/users/{username}/status")
    def set_user_status(username: str,
                        cookie: Optional[str] = Header(default=None, alias="Cookie"),
                        body: dict = Body(...)):
        """Enable or disable an account. Disabling closes its sessions."""
        workspace_id = str(body.get("workspace_id") or "ws-default").strip()
        actor = _require_can_manage_user(cookie, workspace_id, username)
        status = str(body.get("status") or "").strip()
        if status not in ("active", "disabled"):
            raise HTTPException(status_code=400,
                                detail="status must be active or disabled")
        if username.strip().lower() == actor.subject and status == "disabled":
            # The API would allow it. The result is an administrator who cannot
            # sign in to undo it.
            raise HTTPException(status_code=400,
                                detail="you cannot disable your own account")
        user = store.get_user(username)
        if user is None:
            raise HTTPException(status_code=404, detail="no such user")
        # RE-ENABLING IS A SUPERADMIN'S. The store records that an account is disabled
        # and not who disabled it, and a workspace admin makes any account a member of
        # their workspace by typing its name. So a workspace admin could add an account
        # the platform superadmin had disabled and removed, and switch it back on with
        # the password its owner already knew (review 2026-11-29, AU-6). Until the
        # disabling party is recorded, the only rule that cannot undo a superadmin's
        # decision is that a workspace admin does not undo anyone's. Disabling stays
        # theirs: it only ever takes access away.
        if (status == "active" and user.get("status") != "active"
                and not actor.is_superadmin):
            raise HTTPException(
                status_code=403,
                detail="only a platform superadmin can re-enable an account. This hub "
                       "does not record who disabled it, so it cannot tell your own "
                       "decision from theirs.")
        store.set_status(username, status)
        return {"username": username.strip().lower(), "status": status}

    @api.post("/auth/users/{username}/password")
    def reset_user_password(username: str,
                            cookie: Optional[str] = Header(default=None, alias="Cookie"),
                            body: dict = Body(default=None)):
        """Issue a new one-time password. Every session for it is revoked.

        Revoking is the point: a password is reset because it may be known to
        somebody else, and leaving that somebody's session alive makes the reset
        theatre.
        """
        workspace_id = str((body or {}).get("workspace_id") or "ws-default").strip()
        _require_can_manage_user(cookie, workspace_id, username)
        if store.get_user(username) is None:
            raise HTTPException(status_code=404, detail="no such user")
        if store.is_sso_user(username):
            # A password on an SSO account would be a way in that skips the identity
            # provider and its mappings. set_password refuses too; this says why.
            raise HTTPException(status_code=409,
                                detail="this account signs in through single sign-on and "
                                       "has no password")
        password = cnapp_authn.issue_initial_password()
        store.set_password(username, password)
        # set_password clears must_change_password, so put it back: this is a
        # credential an administrator has seen.
        store.require_password_change(username)
        return {"username": username.strip().lower(), "password": password,
                "must_change_password": True}

    @api.post("/auth/login")
    def login(request: Request, response: Response, body: dict = Body(...)):
        try:
            token = store.authenticate(str(body.get("username") or ""),
                                       str(body.get("password") or ""),
                                       totp_code=str(body.get("totp_code") or ""),
                                       source=_client_source(request),
                                       password_login_allowed=password_login_allowed)
        except cnapp_authn.Throttled as exc:
            raise _throttled(exc)
        except cnapp_authn.PasswordLoginDisabled:
            raise _sso_required()
        except cnapp_authn.SecondFactorRequired:
            # A DIFFERENT reply, and safe to give: the password has already been
            # proven correct, so this discloses nothing to anyone who could not
            # already log in. 401 (not 200) because no session exists yet — a 200
            # here would let a careless client treat a half-finished login as done.
            raise HTTPException(status_code=401, detail={
                "error": "totp_required",
                "message": "Enter the 6-digit code from your authenticator app."})
        except cnapp_authn.AuthError:
            # 401 with the store's single undifferentiated message. Never echo the
            # username back: a reflected value is one more thing a login page can be
            # tricked into rendering. A WRONG TOTP CODE lands here too, deliberately
            # — "password right, code wrong" would confirm the password to someone
            # who has only guessed it.
            raise HTTPException(status_code=401,
                                detail="invalid username or password")
        response.set_cookie(
            SESSION_COOKIE, token,
            httponly=True, samesite="lax", path="/",
            # See _cookie_secure: conditional by default so the local http stack
            # works, and forceable because behind a TLS proxy "conditional" is
            # silently wrong.
            secure=_cookie_secure(request),
            max_age=cnapp_authn.SESSION_TTL_SECONDS,
        )
        user = store.get_user(str(body.get("username") or "")) or {}
        p = _principal(f"{SESSION_COOKIE}={token}")
        return {"username": p.subject, "display_name": user.get("display_name", ""),
                "must_change_password": bool(user.get("must_change_password")),
                "is_superadmin": p.is_superadmin, "memberships": p.memberships}

    @api.post("/auth/logout")
    def logout(response: Response,
               cookie: Optional[str] = Header(default=None, alias="Cookie")):
        token = aws_authn.split_cookie(cookie or "", SESSION_COOKIE)
        if token:
            store.close_session(token)        # server-side kill, not just a cleared cookie
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"ok": True}

    @api.get("/auth/me")
    def me(cookie: Optional[str] = Header(default=None, alias="Cookie")):
        """Who am I? 401 when unauthenticated — this is what the SPA calls on load to
        decide whether to show the console or the login page."""
        p = _principal(cookie)
        if not p.subject:
            raise HTTPException(status_code=401, detail="not authenticated")
        user = store.get_user(p.subject) or {}
        return {"username": p.subject, "display_name": user.get("display_name", ""),
                "must_change_password": bool(user.get("must_change_password")),
                "is_superadmin": p.is_superadmin, "memberships": p.memberships,
                # The console hides password and authenticator settings for an account
                # that has neither: its identity provider owns both.
                "sso": user.get("password_hash") == cnapp_authn.SSO_PASSWORD_HASH}

    @api.post("/auth/password")
    def change_password(request: Request, body: dict = Body(...)):
        """Change a password using CREDENTIALS, not a session.

        Deliberately not session-authenticated, because the change-password form
        lives on the sign-in screen: the common reason to change a password is that
        you have been handed a temporary one and cannot get in with it yet. Asking
        for a session first would make the feature unreachable exactly when it is
        needed.

        The security is unchanged either way — the caller proves the CURRENT
        password and, where enrolled, the second factor. A live session was never
        the thing protecting this: an unattended browser would have been enough to
        lock the real owner out permanently.
        """
        username = str(body.get("username") or "")
        try:
            # Full re-authentication, second factor included. This is the whole
            # check; everything below it is bookkeeping.
            store.authenticate(username, str(body.get("current_password") or ""),
                               totp_code=str(body.get("totp_code") or ""),
                               source=_client_source(request),
                               password_login_allowed=password_login_allowed)
        except cnapp_authn.Throttled as exc:
            raise _throttled(exc)
        except cnapp_authn.PasswordLoginDisabled:
            raise _sso_required()
        except cnapp_authn.SecondFactorRequired:
            raise HTTPException(status_code=401, detail={
                "error": "totp_required",
                "message": "Enter the 6-digit code from your authenticator app."})
        except cnapp_authn.AuthError:
            raise HTTPException(status_code=401,
                                detail="invalid username or password")
        try:
            store.set_password(username, str(body.get("new_password") or ""))
        except aws_authn.WeakPassword as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        # set_password revoked every session for this user, including the one that
        # authenticate() just opened. That is the point — see UserStore.set_password.
        return {"ok": True, "reauthenticate": True}

    # ── second-factor enrolment (authenticated) ──────────────────────────────
    @api.get("/auth/totp/status")
    def totp_status(cookie: Optional[str] = Header(default=None, alias="Cookie")):
        p = _principal(cookie)
        if not p.subject:
            raise HTTPException(status_code=401, detail="not authenticated")
        return {"enabled": store.totp_enabled(p.subject),
                "recovery_codes_left": store.unused_recovery_code_count(p.subject)}

    @api.post("/auth/totp/begin")
    def totp_begin(cookie: Optional[str] = Header(default=None, alias="Cookie")):
        """Mint a pending secret. The factor is NOT active until /confirm succeeds,
        so a mistyped secret or a skewed phone clock cannot lock anyone out."""
        p = _principal(cookie)
        if not p.subject:
            raise HTTPException(status_code=401, detail="not authenticated")
        require_own_password(store, p.subject, "setting up an authenticator")
        if store.is_sso_user(p.subject):
            raise HTTPException(status_code=409,
                                detail="this account signs in through single sign-on. Its "
                                       "identity provider manages the second factor.")
        if store.totp_enabled(p.subject):
            raise HTTPException(status_code=409, detail="already enrolled")
        return store.begin_totp_enrolment(p.subject)

    @api.post("/auth/totp/confirm")
    def totp_confirm(request: Request,
                     cookie: Optional[str] = Header(default=None, alias="Cookie"),
                     body: dict = Body(...)):
        """Prove the app is generating matching codes, then switch the factor on and
        return recovery codes. They are shown ONCE — only fingerprints are stored, so
        they cannot be redisplayed, only regenerated."""
        p = _principal(cookie)
        if not p.subject:
            raise HTTPException(status_code=401, detail="not authenticated")
        require_own_password(store, p.subject, "setting up an authenticator")
        try:
            codes = store.confirm_totp_enrolment(p.subject,
                                                 str(body.get("totp_code") or ""),
                                                 source=_client_source(request))
        except cnapp_authn.AlreadyEnrolled:
            # The reply /auth/totp/begin gives. No code was looked at (AU-8).
            raise HTTPException(status_code=409, detail="already enrolled")
        except cnapp_authn.Throttled as exc:
            raise _throttled(exc)
        except cnapp_authn.AuthError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"enabled": True, "recovery_codes": codes}

    @api.post("/auth/totp/disable")
    def totp_disable(request: Request,
                     cookie: Optional[str] = Header(default=None, alias="Cookie"),
                     body: dict = Body(...)):
        """Turning the second factor OFF re-proves BOTH factors.

        A live session is not enough. Removing 2FA from a borrowed unlocked browser
        would otherwise be trivial, and it is the one action that makes every future
        login weaker.
        """
        p = _principal(cookie)
        if not p.subject:
            raise HTTPException(status_code=401, detail="not authenticated")
        try:
            proof = store.authenticate(p.subject, str(body.get("password") or ""),
                                       totp_code=str(body.get("totp_code") or ""),
                                       source=_client_source(request))
        except cnapp_authn.Throttled as exc:
            raise _throttled(exc)
        except (cnapp_authn.AuthError, cnapp_authn.SecondFactorRequired):
            raise HTTPException(status_code=403,
                                detail="password and current code are required")
        # authenticate() opens a session, because proving a credential is what a
        # sign-in is. Its token goes to nobody here, so the session is closed again
        # instead of being left for twelve hours as a row no one can present.
        store.close_session(proof)
        store.disable_totp(p.subject)
        return {"enabled": False}
