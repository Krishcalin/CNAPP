"""P0.3: single sign-on end to end (``hub/cnapp_sso.py`` + ``hub/cnapp_sso_api.py``).

A real browser leg is simulated: the hub's ``/login`` redirect is read, the fake provider
(``tests/_fake_idp.py``) "authenticates" the user and issues a code bound to the PKCE
challenge, and the browser lands on ``/callback``. The provider mints real RS256/ES256
tokens and checks client authentication and the PKCE verifier like a real one. Nothing
reaches the network: the provider is the hub's injected transport.

What these tests hold, beyond the happy path:
  * a state is used once and only by the browser that started it;
  * a nonce from another sign-in, a token the provider did not sign, an unknown key,
    an outage — each ends with NO session and a fixed error code;
  * a person matching no mapping gets nothing, and loses what earlier sign-ins gave;
  * no mapping can make anyone a platform superadmin;
  * an email claim cannot sign anyone in as an existing local account;
  * ``return_to`` never leaves the console;
  * no token, code or secret appears in a response or a log record;
  * password sign-in can be limited to named break-glass accounts, and the R-03 throttle
    still applies to them.
"""
from __future__ import annotations

import logging
import os
from urllib.parse import parse_qs, urlsplit

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("cryptography")

from fastapi import FastAPI                                                   # noqa: E402
from fastapi.testclient import TestClient                                     # noqa: E402

import _fake_idp as F                                                         # noqa: E402
from hub import cnapp_authn, cnapp_authn_api, cnapp_oidc, cnapp_sso           # noqa: E402
from hub import cnapp_sso_api, cnapp_workspace                                # noqa: E402
from store import cnapp_backend                                               # noqa: E402

T0 = 1_800_000_000
PW = "correct-horse-battery"


class Clock:
    def __init__(self, t: int = T0):
        self.t = t

    def __call__(self) -> int:
        return self.t


class Hub:
    """One hub: a sqlite store, local auth, SSO, the fake provider as its transport, and a
    signed-in platform superadmin (``self.admin``)."""

    def __init__(self, tmp_path, *, idp=None):
        self.clock = Clock()
        self.idp = idp or F.FakeIdp(now=self.clock)
        self.be = cnapp_backend.backend_for(f"sqlite:///{tmp_path / 'hub.db'}",
                                            check_same_thread=False)
        self.users = cnapp_authn.UserStore(self.be, now=self.clock)
        self.ws = cnapp_workspace.WorkspaceStore(self.be)
        for w in ("ws-a", "ws-b"):
            self.ws.create_workspace(w, name=w, now_epoch=T0)
        self.vault = {}

        def writer(scope, value):
            ref = f"secretsmanager://overwatch/{scope}"
            self.vault[ref] = value
            return ref

        self.sso = cnapp_sso.SsoService(
            cnapp_sso.SsoStore(self.be, now=self.clock), self.users, self.ws,
            http=self.idp.http, secret_reader=self.vault.__getitem__, secret_writer=writer,
            now=self.clock)
        api = FastAPI()
        cnapp_authn_api.add_auth_routes(api, self.users, self.ws,
                                        password_login_allowed=self.sso.password_login_allowed,
                                        sso_policy=self.sso.get_policy)
        cnapp_sso_api.add_sso_routes(api, self.users, self.ws, self.sso)
        self.api = api
        self.app = FastAPI()
        self.app.mount("/api", api)
        self.users.create_user("root", PW)
        self.ws.add_platform_admin("root", now_epoch=T0)
        self.admin = self.client()
        assert self.password_login(self.admin, "root").status_code == 200

    def client(self) -> TestClient:
        return TestClient(self.app)

    @staticmethod
    def password_login(client, username, password=PW, **extra):
        return client.post("/api/auth/login",
                           json={"username": username, "password": password, **extra})

    def configure(self, *, idp_id="okta", mappings=(("ow-admins", "ws-a", "analyst"),),
                  enable=True, **spec):
        body = {"display_name": "Corp Okta", "issuer": self.idp.issuer,
                "client_id": self.idp.client_id, "client_secret": self.idp.client_secret,
                "redirect_uri": f"https://overwatch.example.test/api/auth/sso/{idp_id}/callback",
                "scopes": "profile email groups"}
        body.update(spec)
        r = self.admin.put(f"/api/admin/sso/idps/{idp_id}", json=body)
        assert r.status_code == 200, r.text
        for value, ws, role in mappings:
            r = self.admin.post(f"/api/admin/sso/idps/{idp_id}/mappings",
                                json={"value": value, "workspace_id": ws, "role": role})
            assert r.status_code == 201, r.text
        if enable:
            r = self.admin.post(f"/api/admin/sso/idps/{idp_id}/enabled", json={"enabled": True})
            assert r.status_code == 200, r.text

    def start(self, client, *, idp_id="okta", return_to="/findings"):
        r = client.get(f"/api/auth/sso/{idp_id}/login", params={"return_to": return_to},
                       follow_redirects=False)
        return r

    def sign_in(self, client=None, *, idp_id="okta", return_to="/findings", **authz):
        """The whole browser leg. Returns (callback response, client)."""
        client = client or self.client()
        r = self.start(client, idp_id=idp_id, return_to=return_to)
        assert r.status_code == 302, r.text
        loc = r.headers["location"]
        code = self.idp.authorize(loc, **authz)
        state = parse_qs(urlsplit(loc).query)["state"][0]
        cb = client.get(f"/api/auth/sso/{idp_id}/callback",
                        params={"code": code, "state": state}, follow_redirects=False)
        return cb, client


def _error(resp):
    assert resp.status_code == 303, resp.text
    loc = resp.headers["location"]
    assert loc.startswith("/login?sso_error="), loc
    return loc.split("=", 1)[1]


def _signed_in(resp):
    return "overwatch_session=" in resp.headers.get("set-cookie", "")


@pytest.fixture()
def hub(tmp_path):
    return Hub(tmp_path)


# ── the flow ─────────────────────────────────────────────────────────────────

def test_the_login_redirect_is_an_s256_pkce_code_request_bound_to_the_browser(hub):
    hub.configure()
    r = hub.start(hub.client())
    assert r.status_code == 302
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["response_type"] == ["code"] and q["code_challenge_method"] == ["S256"]
    assert q["scope"][0].split() == ["openid", "profile", "email", "groups"]
    assert q["redirect_uri"] == ["https://overwatch.example.test/api/auth/sso/okta/callback"]
    assert len(q["state"][0]) >= 43 and len(q["nonce"][0]) == 43
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("overwatch_sso=") and "HttpOnly" in cookie
    assert "Path=/api/auth/sso" in cookie and "samesite=lax" in cookie.lower()
    assert r.headers["cache-control"] == "no-store"


def test_a_mapped_person_signs_in_with_exactly_the_mapped_role(hub):
    hub.configure()
    cb, c = hub.sign_in()
    assert cb.status_code == 303 and cb.headers["location"] == "/findings"
    assert _signed_in(cb)
    me = c.get("/api/auth/me").json()
    assert me["username"].startswith("sso:") and me["sso"] is True
    assert me["memberships"] == {"ws-a": "analyst"} and me["is_superadmin"] is False
    assert me["display_name"] == "Alice Example"
    row = hub.ws.member("ws-a", me["username"])
    assert row["added_by"] == "sso:okta"


def test_the_database_holds_nothing_that_finishes_a_sign_in(hub):
    """State and binding are stored as fingerprints; verifier and nonce are derived."""
    hub.configure()
    r = hub.start(hub.client())
    q = parse_qs(urlsplit(r.headers["location"]).query)
    rows = [dict(x) for x in hub.be.query_all("SELECT * FROM sso_login_state")]
    blob = repr(rows)
    assert q["state"][0] not in blob and q["nonce"][0] not in blob
    binding = r.headers["set-cookie"].split(";")[0].split("=", 1)[1]
    assert binding not in blob


def test_es256_providers_work_when_allowed(hub):
    hub.configure(allowed_algs=["ES256"])
    cb, _ = hub.sign_in(kid="ec-1", alg="ES256")
    assert _signed_in(cb)


# ── replay and cross-browser ─────────────────────────────────────────────────

def test_a_state_is_used_once(hub):
    hub.configure()
    c = hub.client()
    r = hub.start(c)
    loc = r.headers["location"]
    code = hub.idp.authorize(loc)
    state = parse_qs(urlsplit(loc).query)["state"][0]
    first = c.get("/api/auth/sso/okta/callback", params={"code": code, "state": state},
                  follow_redirects=False)
    assert _signed_in(first)
    hub.start(c)                                         # a fresh binding cookie, too
    again = c.get("/api/auth/sso/okta/callback", params={"code": code, "state": state},
                  follow_redirects=False)
    assert _error(again) == "state_invalid" and not _signed_in(again)


def test_a_code_and_state_from_another_browser_are_refused_and_burned(hub):
    """Login CSRF: an attacker finishes the provider leg in THEIR browser and plants the
    callback in the victim's. The victim's browser lacks the binding cookie."""
    hub.configure()
    attacker, victim = hub.client(), hub.client()
    r = hub.start(attacker)
    loc = r.headers["location"]
    code = hub.idp.authorize(loc)
    state = parse_qs(urlsplit(loc).query)["state"][0]
    hub.start(victim)                                    # the victim has a binding of its own
    planted = victim.get("/api/auth/sso/okta/callback", params={"code": code, "state": state},
                         follow_redirects=False)
    assert _error(planted) == "state_invalid" and not _signed_in(planted)
    own = attacker.get("/api/auth/sso/okta/callback", params={"code": code, "state": state},
                       follow_redirects=False)
    assert _error(own) == "state_invalid"                # used once, whoever presented it


def test_an_expired_state_is_refused(hub):
    hub.configure()
    c = hub.client()
    loc = hub.start(c).headers["location"]
    code = hub.idp.authorize(loc)
    hub.clock.t += cnapp_sso.STATE_TTL_SECONDS + 1
    cb = c.get("/api/auth/sso/okta/callback",
               params={"code": code, "state": parse_qs(urlsplit(loc).query)["state"][0]},
               follow_redirects=False)
    assert _error(cb) == "state_invalid"


def test_a_callback_without_state_or_with_a_forged_one_is_refused(hub):
    hub.configure()
    c = hub.client()
    hub.start(c)
    for params in ({"code": "x"}, {"code": "x", "state": "made-up"}):
        assert _error(c.get("/api/auth/sso/okta/callback", params=params,
                            follow_redirects=False)) == "state_invalid"


def test_a_nonce_replayed_from_another_sign_in_is_refused(hub):
    """A token captured from sign-in #1 replayed into sign-in #2: same provider, valid
    signature, wrong nonce."""
    hub.configure()
    c = hub.client()
    loc1 = hub.start(c).headers["location"]
    nonce1 = parse_qs(urlsplit(loc1).query)["nonce"][0]
    loc2 = hub.start(c).headers["location"]
    code = hub.idp.authorize(loc2, nonce=nonce1)
    cb = c.get("/api/auth/sso/okta/callback",
               params={"code": code, "state": parse_qs(urlsplit(loc2).query)["state"][0]},
               follow_redirects=False)
    assert _error(cb) == "token_invalid" and not _signed_in(cb)


def test_an_identity_provider_error_reply_opens_nothing(hub):
    hub.configure()
    c = hub.client()
    loc = hub.start(c).headers["location"]
    state = parse_qs(urlsplit(loc).query)["state"][0]
    cb = c.get("/api/auth/sso/okta/callback",
               params={"error": "access_denied", "error_description": "<script>x</script>",
                       "state": state}, follow_redirects=False)
    assert _error(cb) == "idp_error"
    assert "script" not in cb.headers["location"]


# ── forged and broken tokens ─────────────────────────────────────────────────

@pytest.mark.parametrize("authz", [
    {"header": {"alg": "none", "kid": "rsa-1"}},
    {"claims": {"iss": "https://idp.example.test/oauth2/other"}},
    {"claims": {"aud": "another-client"}},
    {"claims": {"exp": T0 - 1000, "iat": T0 - 1200}},
    {"drop": ("sub",)},
])
def test_a_token_that_fails_verification_opens_no_session(hub, authz):
    hub.configure()
    cb, c = hub.sign_in(**authz)
    assert _error(cb) == "token_invalid" and not _signed_in(cb)
    assert c.get("/api/auth/me").status_code == 401


def test_hs256_signed_with_the_providers_public_key_is_refused(hub):
    hub.configure()
    c = hub.client()
    loc = hub.start(c).headers["location"]
    q = parse_qs(urlsplit(loc).query)
    forged = F.sign({"alg": "HS256", "kid": "rsa-1"},
                    {"iss": hub.idp.issuer, "aud": hub.idp.client_id, "sub": "00uMallory",
                     "iat": T0, "exp": T0 + 300, "nonce": q["nonce"][0],
                     "groups": ["ow-admins"]},
                    key=F.public_pem(F.rsa_key()))
    code = hub.idp.authorize(loc, token=forged)
    cb = c.get("/api/auth/sso/okta/callback", params={"code": code, "state": q["state"][0]},
               follow_redirects=False)
    assert _error(cb) == "token_invalid"


def test_an_unknown_kid_refetches_the_jwks_once_and_no_more_than_once_a_minute(hub):
    hub.configure()
    assert _signed_in(hub.sign_in()[0])                  # JWKS now cached
    fetched = hub.idp.fetches("/v1/keys")
    # The provider rotates: a new key, published, signs the next token.
    hub.idp.keys.append(F.rsa_jwk(F.rsa_key("rotated"), "rsa-2"))
    hub.idp.signers["rsa-2"] = F.rsa_key("rotated")
    assert _signed_in(hub.sign_in(kid="rsa-2")[0])
    assert hub.idp.fetches("/v1/keys") == fetched + 1
    # A key nobody publishes, inside the minute: refused WITHOUT another fetch.
    hub.idp.signers["rsa-9"] = F.rsa_key("rogue")
    cb, _ = hub.sign_in(kid="rsa-9")
    assert _error(cb) == "token_invalid"
    assert hub.idp.fetches("/v1/keys") == fetched + 1
    # After the minute, one more look is allowed (and still finds nothing).
    hub.clock.t += cnapp_sso.JWKS_REFETCH_INTERVAL_SECONDS
    cb, _ = hub.sign_in(kid="rsa-9")
    assert _error(cb) == "token_invalid"
    assert hub.idp.fetches("/v1/keys") == fetched + 2


def test_a_wrong_client_secret_fails_the_exchange(hub):
    hub.configure(client_secret="not-the-right-secret")
    assert _error(hub.sign_in()[0]) == "token_exchange_failed"


def test_client_secret_post_is_supported(hub):
    hub.idp.auth_method = "client_secret_post"
    hub.configure(token_auth_method="client_secret_post")
    assert _signed_in(hub.sign_in()[0])


# ── outages fail closed ──────────────────────────────────────────────────────

def test_an_identity_provider_outage_opens_nothing(hub):
    hub.configure()
    hub.sso._forget("okta")
    hub.idp.down = True
    r = hub.start(hub.client())
    assert _error(r) == "idp_unavailable"
    assert hub.be.scalar("SELECT COUNT(*) FROM sso_login_state") == 0


def test_an_outage_between_redirect_and_callback_opens_nothing(hub):
    hub.configure()
    c = hub.client()
    loc = hub.start(c).headers["location"]
    code = hub.idp.authorize(loc)
    hub.idp.token_status = 503
    cb = c.get("/api/auth/sso/okta/callback",
               params={"code": code, "state": parse_qs(urlsplit(loc).query)["state"][0]},
               follow_redirects=False)
    assert _error(cb) == "token_exchange_failed" and not _signed_in(cb)


def test_a_jwks_that_redirects_elsewhere_fails_closed(hub):
    hub.configure()
    hub.sso._forget("okta")
    hub.idp.jwks_status = 302
    cb, _ = hub.sign_in()
    assert _error(cb) == "idp_unavailable"


def test_an_unreadable_client_secret_opens_nothing(hub):
    hub.configure()
    hub.vault.clear()
    assert _error(hub.sign_in()[0]) == "idp_secret_unavailable"


def test_one_client_cannot_fill_the_sign_in_table_for_everyone(hub, monkeypatch):
    """Starting a sign-in writes a row without authentication. One address is capped, so
    it cannot exhaust the table and lock every other person out of SSO."""
    hub.configure()
    monkeypatch.setattr(cnapp_sso, "MAX_PENDING_PER_SOURCE", 3)
    monkeypatch.setenv("CNAPP_AUTH_SOURCE_HEADER", "X-Forwarded-For")
    noisy, quiet = {"X-Forwarded-For": "203.0.113.9"}, {"X-Forwarded-For": "198.51.100.7"}
    c = hub.client()
    for _ in range(3):
        assert c.get("/api/auth/sso/okta/login", headers=noisy,
                     follow_redirects=False).status_code == 302
    assert _error(c.get("/api/auth/sso/okta/login", headers=noisy,
                        follow_redirects=False)) == "busy"
    assert c.get("/api/auth/sso/okta/login", headers=quiet,
                 follow_redirects=False).status_code == 302
    hub.clock.t += cnapp_sso.STATE_TTL_SECONDS + 1                  # rows expire and purge
    assert c.get("/api/auth/sso/okta/login", headers=noisy,
                 follow_redirects=False).status_code == 302


def test_a_disabled_or_unknown_provider_cannot_start_a_sign_in(hub):
    hub.configure(enable=False)
    assert _error(hub.start(hub.client())) == "sso_unavailable"
    assert _error(hub.start(hub.client(), idp_id="nope")) == "sso_unavailable"


# ── mappings ─────────────────────────────────────────────────────────────────

def test_an_unmapped_person_gets_nothing_not_a_viewer_session(hub):
    hub.configure()
    cb, c = hub.sign_in(claims={"groups": ["everyone"]})
    assert _error(cb) == "unmapped" and not _signed_in(cb)
    assert hub.users.list_users() == [u for u in hub.users.list_users()
                                      if not u["username"].startswith("sso:")]


def test_losing_the_group_withdraws_the_role_and_ends_live_sessions(hub):
    hub.configure()
    first, c1 = hub.sign_in()
    user = c1.get("/api/auth/me").json()["username"]
    cb, _ = hub.sign_in(claims={"groups": []})
    assert _error(cb) == "unmapped"
    assert hub.ws.principal_memberships(user) == {}
    assert c1.get("/api/auth/me").status_code == 401       # the earlier session is gone


def test_the_highest_mapped_role_wins_and_the_sync_follows_the_idp(hub):
    hub.configure(mappings=(("ow-admins", "ws-a", "auditor"), ("ow-leads", "ws-a", "admin"),
                            ("ow-admins", "ws-b", "analyst")))
    _, c = hub.sign_in(claims={"groups": ["ow-admins", "ow-leads"]})
    user = c.get("/api/auth/me").json()["username"]
    assert hub.ws.principal_memberships(user) == {"ws-a": "admin", "ws-b": "analyst"}
    hub.sign_in(claims={"groups": ["ow-admins"]})
    assert hub.ws.principal_memberships(user) == {"ws-a": "auditor", "ws-b": "analyst"}


def _mapping_id(hub, value, ws, idp_id="okta"):
    return next(m["mapping_id"] for m in hub.sso.list_mappings(idp_id)
                if m["value"] == value and m["workspace_id"] == ws)


def test_deleting_a_mapping_withdraws_the_role_and_ends_the_session(hub):
    """AU-3. Deleting the row alone left the membership and the open session: the person
    kept the role for up to seven days, and as an admin could mint a local account."""
    hub.configure(mappings=(("ow-admins", "ws-a", "admin"),))
    _, c = hub.sign_in()
    user = c.get("/api/auth/me").json()["username"]
    assert hub.ws.principal_memberships(user) == {"ws-a": "admin"}
    r = hub.admin.delete(f"/api/admin/sso/idps/okta/mappings/{_mapping_id(hub, 'ow-admins', 'ws-a')}")
    assert r.status_code == 204
    assert hub.ws.principal_memberships(user) == {}
    assert hub.ws.member("ws-a", user) is None
    assert c.get("/api/auth/me").status_code == 401
    r = c.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "backdoor",
                                         "role": "admin"})
    assert r.status_code == 401 and hub.users.get_user("backdoor") is None
    cb, _ = hub.sign_in()
    assert _error(cb) == "unmapped"


def test_deleting_a_mapping_takes_the_restriction_single_sign_on_set_with_it(hub):
    group = hub.ws.visibility.create_group("ws-a", {"name": "team", "members": ["111111111111"]})
    hub.configure(mappings=())
    r = hub.admin.post("/api/admin/sso/idps/okta/mappings", json={
        "value": "ow-admins", "workspace_id": "ws-a", "role": "analyst",
        "group_ids": [group["group_id"]]})
    assert r.status_code == 201, r.text
    hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": True})
    _, c = hub.sign_in()
    user = c.get("/api/auth/me").json()["username"]
    assert hub.ws.visibility.restriction("ws-a", user)["set_by"] == "sso:okta"
    assert hub.admin.delete(
        f"/api/admin/sso/idps/okta/mappings/{r.json()['mapping_id']}").status_code == 204
    assert hub.ws.visibility.restriction("ws-a", user) is None
    assert hub.ws.member("ws-a", user) is None


def test_deleting_a_mapping_leaves_what_it_did_not_grant(hub):
    """The legitimate cases: a role granted by hand in the same workspace, the provider's
    roles in ANOTHER workspace (and that person's session), and local accounts."""
    hub.configure(mappings=(("ow-admins", "ws-a", "analyst"), ("ow-b", "ws-b", "auditor")))
    _, alice = hub.sign_in()
    _, bob = hub.sign_in(claims={"sub": "00uBob", "groups": ["ow-b"]})
    _, carol = hub.sign_in(claims={"sub": "00uCarol", "groups": ["ow-b"]})
    a, b, c = (x.get("/api/auth/me").json()["username"] for x in (alice, bob, carol))
    hub.ws.add_member("ws-a", c, role="auditor", added_by="root", now_epoch=T0)
    hub.users.create_user("local", PW)
    hub.ws.add_member("ws-a", "local", role="admin", added_by="root", now_epoch=T0)
    assert hub.admin.delete(
        f"/api/admin/sso/idps/okta/mappings/{_mapping_id(hub, 'ow-admins', 'ws-a')}"
    ).status_code == 204
    assert hub.ws.principal_memberships(a) == {}
    assert hub.ws.principal_memberships(b) == {"ws-b": "auditor"}
    assert bob.get("/api/auth/me").status_code == 200
    assert hub.ws.principal_memberships(c) == {"ws-a": "auditor", "ws-b": "auditor"}
    assert carol.get("/api/auth/me").status_code == 200
    assert hub.ws.principal_memberships("local") == {"ws-a": "admin"}
    assert hub.admin.get("/api/auth/me").status_code == 200       # the superadmin's session


def test_a_role_another_mapping_still_gives_comes_back_at_the_next_sign_in(hub):
    """Two mappings into one workspace. The row does not record which one granted the
    role, so deleting either signs the person out; signing in again grants what the
    remaining mapping gives, and nothing more."""
    hub.configure(mappings=(("ow-admins", "ws-a", "auditor"), ("ow-leads", "ws-a", "admin")))
    claims = {"groups": ["ow-admins", "ow-leads"]}
    _, c = hub.sign_in(claims=claims)
    user = c.get("/api/auth/me").json()["username"]
    assert hub.ws.principal_memberships(user) == {"ws-a": "admin"}
    assert hub.admin.delete(
        f"/api/admin/sso/idps/okta/mappings/{_mapping_id(hub, 'ow-leads', 'ws-a')}"
    ).status_code == 204
    assert c.get("/api/auth/me").status_code == 401
    cb, again = hub.sign_in(claims=claims)
    assert _signed_in(cb)
    assert hub.ws.principal_memberships(user) == {"ws-a": "auditor"}


def test_deleting_a_mapping_that_does_not_exist_changes_nothing(hub):
    hub.configure()
    _, c = hub.sign_in()
    assert hub.admin.delete("/api/admin/sso/idps/okta/mappings/999").status_code == 404
    assert hub.admin.delete("/api/admin/sso/idps/other/mappings/1").status_code == 404
    assert c.get("/api/auth/me").status_code == 200


def test_a_role_granted_by_hand_is_not_touched_by_the_sync(hub):
    hub.configure()
    _, c = hub.sign_in()
    user = c.get("/api/auth/me").json()["username"]
    hub.ws.add_member("ws-b", user, role="auditor", added_by="root", now_epoch=T0)
    hub.sign_in()
    assert hub.ws.principal_memberships(user) == {"ws-a": "analyst", "ws-b": "auditor"}


def test_a_mapping_can_never_grant_superadmin(hub):
    hub.configure(mappings=())
    for role in ("superadmin", "platform_admin", "owner", "viewer", "ADMIN", ""):
        r = hub.admin.post("/api/admin/sso/idps/okta/mappings",
                           json={"value": "ow-admins", "workspace_id": "ws-a", "role": role})
        assert r.status_code == 400, role
    with pytest.raises(Exception):                         # and the table refuses it too
        hub.be.execute("INSERT INTO sso_group_mapping(idp_id, claim, value, workspace_id, "
                       "role, created_at) VALUES('okta','groups','g','ws-a','superadmin',1)")
    hub.admin.post("/api/admin/sso/idps/okta/mappings",
                   json={"value": "ow-admins", "workspace_id": "ws-a", "role": "admin"})
    _, c = hub.sign_in()
    me = c.get("/api/auth/me").json()
    assert me["is_superadmin"] is False and hub.ws.list_platform_admins() == ["root"]


def test_a_mapping_must_name_an_existing_workspace(hub):
    hub.configure(mappings=())
    r = hub.admin.post("/api/admin/sso/idps/okta/mappings",
                       json={"value": "g", "workspace_id": "ws-nope", "role": "auditor"})
    assert r.status_code == 400


@pytest.mark.parametrize("claim", ["preferred_username", "upn", "name", "email_verified"])
def test_claims_a_user_can_edit_cannot_decide_access(hub, claim):
    hub.configure(mappings=())
    r = hub.admin.post("/api/admin/sso/idps/okta/mappings",
                       json={"claim": claim, "value": "x", "workspace_id": "ws-a",
                             "role": "auditor"})
    assert r.status_code == 400


def test_an_email_mapping_counts_only_when_the_email_is_verified(hub):
    hub.configure(mappings=())
    hub.admin.post("/api/admin/sso/idps/okta/mappings",
                   json={"claim": "email", "value": "Alice@Corp.Example", "workspace_id": "ws-a",
                         "role": "auditor"})
    assert _error(hub.sign_in(claims={"email_verified": False})[0]) == "unmapped"
    assert _error(hub.sign_in(claims={"email_verified": "true"})[0]) == "unmapped"
    assert _signed_in(hub.sign_in(claims={"email_verified": True})[0])


def test_entra_groups_overage_is_named_not_reported_as_unmapped(hub):
    hub.configure()
    cb, _ = hub.sign_in(drop=("groups",),
                        claims={"_claim_names": {"groups": "src1"},
                                "_claim_sources": {"src1": {"endpoint": "https://graph"}}})
    assert _error(cb) == "groups_overage"


# ── account takeover ─────────────────────────────────────────────────────────

def test_an_email_claim_cannot_sign_in_as_an_existing_local_account(hub):
    """The superadmin's local name is their email. A provider account carrying the same,
    verified, email still lands in its own SSO account with only its mapped role."""
    hub.users.create_user("alice@corp.example", PW)
    hub.ws.add_platform_admin("alice@corp.example", now_epoch=T0)
    hub.configure()
    _, c = hub.sign_in(claims={"email": "alice@corp.example", "email_verified": True,
                               "preferred_username": "alice@corp.example"})
    me = c.get("/api/auth/me").json()
    assert me["username"] != "alice@corp.example" and me["username"].startswith("sso:")
    assert me["is_superadmin"] is False


def test_the_same_subject_from_another_issuer_is_another_person(hub, tmp_path):
    hub.configure()
    _, c = hub.sign_in()
    first = c.get("/api/auth/me").json()["username"]
    assert cnapp_sso.sso_username(hub.idp.issuer, "00uAlice") == first
    assert cnapp_sso.sso_username("https://other.example.test", "00uAlice") != first
    assert cnapp_sso.sso_username(hub.idp.issuer, "00ualice") != first   # case-sensitive sub


def test_the_sso_prefix_is_reserved_for_sso_accounts(hub):
    with pytest.raises(ValueError):
        hub.users.create_new_user("sso:abc", PW)
    r = hub.admin.post("/api/auth/users", json={"username": "sso:abc", "role": "auditor",
                                                "workspace_id": "ws-a"})
    assert r.status_code == 409


def test_an_sso_account_has_no_password_and_cannot_be_given_one(hub):
    hub.configure()
    _, c = hub.sign_in()
    user = c.get("/api/auth/me").json()["username"]
    assert hub.password_login(hub.client(), user, "").status_code == 401
    assert hub.password_login(hub.client(), user, cnapp_authn.SSO_PASSWORD_HASH).status_code == 401
    r = hub.admin.post(f"/api/auth/users/{user}/password", json={"workspace_id": "ws-a"})
    assert r.status_code == 409
    with pytest.raises(ValueError):
        hub.users.set_password(user, "a-brand-new-password")
    assert c.post("/api/auth/totp/begin").status_code == 409


def test_a_disabled_sso_account_cannot_sign_back_in(hub):
    hub.configure()
    _, c = hub.sign_in()
    user = c.get("/api/auth/me").json()["username"]
    hub.users.set_status(user, "disabled")
    assert c.get("/api/auth/me").status_code == 401
    assert _error(hub.sign_in()[0]) == "account_disabled"


def test_a_session_the_browser_already_held_does_not_survive_an_sso_sign_in(hub):
    """Fixation: whatever session the browser carried in is closed server-side."""
    hub.configure()
    hub.users.create_user("bob", PW)
    hub.ws.add_member("ws-b", "bob", role="admin", now_epoch=T0)
    c = hub.client()
    assert hub.password_login(c, "bob").status_code == 200
    old = c.cookies.get("overwatch_session")
    cb, _ = hub.sign_in(c)
    assert _signed_in(cb)
    assert hub.users.resolve_session(old) is None


# ── return_to ────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("target", ["//evil.example/x", "https://evil.example", "/\\evil.example",
                                    "/api/admin/sso/policy", "javascript:alert(1)"])
def test_return_to_cannot_send_the_browser_off_the_console(hub, target):
    hub.configure()
    cb, _ = hub.sign_in(return_to=target)
    assert cb.status_code == 303 and cb.headers["location"] == "/"


# ── nothing secret leaks ─────────────────────────────────────────────────────

def test_no_token_code_or_secret_appears_in_a_reply_or_a_log(hub, caplog):
    caplog.set_level(logging.DEBUG)
    hub.configure()
    c = hub.client()
    loc = hub.start(c).headers["location"]
    q = parse_qs(urlsplit(loc).query)
    code = hub.idp.authorize(loc, claims={"aud": "wrong"})
    cb = c.get("/api/auth/sso/okta/callback", params={"code": code, "state": q["state"][0]},
               follow_redirects=False)
    assert _error(cb) == "token_invalid"
    token = hub.idp.id_token(nonce=q["nonce"][0], claims={"aud": "wrong"})
    payload = token.split(".")[1]
    # The test CLIENT logs the URL it requested (httpx); that is the browser's side.
    server_log = "\n".join(r.getMessage() for r in caplog.records
                           if not r.name.startswith(("httpx", "asyncio")))
    seen = cb.text + repr(dict(cb.headers)) + server_log
    for secret in (code, payload, hub.idp.client_secret, q["state"][0]):
        assert secret not in seen
    listing = hub.admin.get("/api/admin/sso/idps").text
    assert hub.idp.client_secret not in listing and "secretsmanager://" not in listing
    assert '"client_secret_configured":true' in listing.replace(" ", "")


def test_sso_errors_never_carry_the_token(hub):
    hub.configure()
    tok = F.sign({"alg": "HS256", "kid": "rsa-1"}, {"sub": "x"}, key=b"k" * 32)
    with pytest.raises(cnapp_oidc.OidcError) as exc:
        cnapp_oidc.verify_id_token(tok, key_for=lambda k, a: None, issuer="i", client_id="c",
                                   nonce="n", now=T0, allowed_algs=("RS256",))
    assert tok not in str(exc.value) and tok.split(".")[1] not in str(exc.value)


# ── administration is superadmin-only ────────────────────────────────────────

ADMIN_ROUTES = [
    ("GET", "/api/admin/sso/idps", None),
    ("GET", "/api/admin/sso/idps/okta", None),
    ("PUT", "/api/admin/sso/idps/okta", {"issuer": F.ISSUER}),
    ("POST", "/api/admin/sso/idps/okta/enabled", {"enabled": False}),
    ("POST", "/api/admin/sso/idps/okta/test", None),
    ("DELETE", "/api/admin/sso/idps/okta", None),
    ("GET", "/api/admin/sso/idps/okta/mappings", None),
    ("POST", "/api/admin/sso/idps/okta/mappings", {"value": "g", "workspace_id": "ws-a",
                                                   "role": "admin"}),
    ("DELETE", "/api/admin/sso/idps/okta/mappings/1", None),
    ("GET", "/api/admin/sso/policy", None),
    ("PUT", "/api/admin/sso/policy", {"sso_required": False, "break_glass": []}),
]


def test_every_sso_admin_route_refuses_anonymous_and_workspace_admins(hub):
    hub.configure()
    hub.users.create_user("wsadmin", PW)
    hub.ws.add_member("ws-a", "wsadmin", role="admin", now_epoch=T0)
    tenant = hub.client()
    assert hub.password_login(tenant, "wsadmin").status_code == 200
    sso_user = hub.sign_in()[1]
    mounted = {(m, r.path) for r in hub.api.routes
               for m in getattr(r, "methods", ()) or () if r.path.startswith("/admin/sso")}
    walked = {(m, "/admin/sso" + p.split("/admin/sso", 1)[1].replace("/okta", "/{idp_id}")
               .replace("/mappings/1", "/mappings/{mapping_id}")) for m, p, _ in ADMIN_ROUTES}
    assert mounted == walked, "a new /admin/sso route must be added to ADMIN_ROUTES"
    for method, path, body in ADMIN_ROUTES:
        anon = hub.client().request(method, path, json=body)
        assert anon.status_code == 401, (method, path)
        for who in (tenant, sso_user):
            assert who.request(method, path, json=body).status_code == 403, (method, path)


def _superadmin_on_an_issued_password(hub):
    """A second platform superadmin whose password an administrator has just issued.
    Returns (their signed-in client, the issued password)."""
    r = hub.admin.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "ops",
                                                "role": "admin"})
    assert r.status_code == 201, r.text
    hub.ws.add_platform_admin("ops", now_epoch=T0)
    c = hub.client()
    signed = hub.password_login(c, "ops", r.json()["password"])
    assert signed.status_code == 200 and signed.json()["must_change_password"] is True
    assert signed.json()["is_superadmin"] is True
    return c, r.json()["password"]


def test_a_superadmin_on_an_issued_password_reaches_no_sso_admin_route(hub):
    """AU-2. The holder of an issued password could add a provider, map a group to admin
    and enable it: a way in that outlives the owner's password change."""
    hub.configure()
    ops, _issued = _superadmin_on_an_issued_password(hub)
    before = (hub.sso.list_idps(), hub.sso.list_mappings("okta"), hub.sso.get_policy())
    for method, path, body in ADMIN_ROUTES:
        r = ops.request(method, path, json=body)
        assert r.status_code == 403, (method, path, r.text)
        assert "change your password" in r.json()["detail"], (method, path)
    assert ops.put("/api/admin/sso/idps/evil", json={
        "issuer": hub.idp.issuer, "client_id": hub.idp.client_id,
        "client_secret": hub.idp.client_secret,
        "redirect_uri": "https://overwatch.example.test/api/auth/sso/evil/callback",
    }).status_code == 403
    assert (hub.sso.list_idps(), hub.sso.list_mappings("okta"), hub.sso.get_policy()) == before


def test_an_issued_password_cannot_enrol_a_second_factor(hub):
    """AU-2. Enrolling binds the account to the authenticator of whoever holds the issued
    password, and locks its owner out of the change form that asks for the code."""
    ops, _issued = _superadmin_on_an_issued_password(hub)
    r = ops.post("/api/auth/totp/begin")
    assert r.status_code == 403 and "change your password" in r.json()["detail"]
    assert hub.users.totp_state("ops") is None
    # a pending secret minted before the reset cannot be confirmed either
    pending = hub.users.begin_totp_enrolment("ops")
    from engine import aws_totp
    r = ops.post("/api/auth/totp/confirm",
                 json={"totp_code": aws_totp.code_at(pending["secret"],
                                                     aws_totp.counter_at(hub.clock()))})
    assert r.status_code == 403 and "recovery_codes" not in r.json()
    assert hub.users.totp_enabled("ops") is False


def test_the_same_superadmin_reaches_them_once_the_password_is_their_own(hub):
    """The lock is the issued password, not the account: its owner changes it on the
    sign-in form, as ever, and is the superadmin again."""
    hub.configure()
    ops, issued = _superadmin_on_an_issued_password(hub)
    assert ops.get("/api/auth/me").status_code == 200       # the way out stays open
    own = "ops-own-long-Passw0rd"
    assert ops.post("/api/auth/password", json={
        "username": "ops", "current_password": issued, "new_password": own}).status_code == 200
    assert hub.password_login(ops, "ops", own).status_code == 200
    assert ops.get("/api/admin/sso/idps").status_code == 200
    assert ops.get("/api/admin/sso/policy").status_code == 200
    assert ops.post("/api/auth/totp/begin").status_code == 200


def test_the_client_secret_is_stored_as_a_reference_and_kept_on_update(hub):
    hub.configure()
    row = hub.sso.store.get_idp("okta")
    assert row["client_secret_ref"] == "secretsmanager://overwatch/sso-okta"
    assert hub.vault[row["client_secret_ref"]] == hub.idp.client_secret
    r = hub.admin.put("/api/admin/sso/idps/okta", json={"display_name": "Okta"})
    assert r.status_code == 200 and r.json()["client_secret_configured"] is True
    assert hub.sso.store.get_idp("okta")["client_secret_ref"] == row["client_secret_ref"]


def test_a_new_provider_without_a_secret_or_with_a_bad_config_is_refused(hub):
    base = {"issuer": F.ISSUER, "client_id": "c",
            "redirect_uri": "https://hub.example.test/api/auth/sso/x/callback"}
    assert hub.admin.put("/api/admin/sso/idps/x", json=base).status_code == 400
    for bad in ({"issuer": "http://idp.example.test"},
                {"redirect_uri": "https://hub.example.test/elsewhere"},
                {"allowed_algs": ["HS256"]}, {"allowed_algs": ["none"]}, {"allowed_algs": []},
                {"clock_skew_seconds": 3600}, {"groups_claim": "preferred_username"},
                {"token_auth_method": "private_key_jwt"}):
        r = hub.admin.put("/api/admin/sso/idps/x", json={**base, "client_secret": "x" * 12, **bad})
        assert r.status_code == 400, bad
    assert hub.admin.put("/api/admin/sso/idps/Bad_Id",
                         json={**base, "client_secret": "x" * 12}).status_code == 400


def test_the_issuer_cannot_change_under_a_live_provider_and_a_change_revokes(hub):
    hub.configure()
    _, c = hub.sign_in()
    user = c.get("/api/auth/me").json()["username"]
    r = hub.admin.put("/api/admin/sso/idps/okta", json={"issuer": "https://other.example.test"})
    assert r.status_code == 400
    hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": False})
    assert hub.admin.put("/api/admin/sso/idps/okta",
                         json={"issuer": "https://other.example.test"}).status_code == 200
    assert hub.ws.principal_memberships(user) == {}


def _idp_body(hub, idp_id, **spec):
    return {"issuer": hub.idp.issuer, "client_id": hub.idp.client_id,
            "client_secret": hub.idp.client_secret,
            "redirect_uri": f"https://overwatch.example.test/api/auth/sso/{idp_id}/callback",
            "scopes": "profile email groups", **spec}


def test_a_second_provider_entry_with_the_same_issuer_is_refused(hub):
    """AU-4. Two entries with one issuer sign the SAME account in, and each re-syncs only
    its own grants, so a role one gave outlived the group through the other."""
    hub.configure(mappings=(("ow-admins", "ws-a", "admin"),))
    r = hub.admin.put("/api/admin/sso/idps/okta2", json=_idp_body(hub, "okta2"))
    assert r.status_code == 400 and r.json()["detail"]["error"] == "config_invalid"
    assert "'okta'" in r.json()["detail"]["message"]
    assert hub.sso.get_idp("okta2") is None
    # ... and an existing entry cannot be moved onto another's issuer
    other = "https://login.example.test/tenant/v2.0"
    assert hub.admin.put("/api/admin/sso/idps/entra",
                         json=_idp_body(hub, "entra", issuer=other)).status_code == 200
    r = hub.admin.put("/api/admin/sso/idps/entra", json={"issuer": hub.idp.issuer})
    assert r.status_code == 400
    assert hub.sso.get_idp("entra")["issuer"] == other


def test_one_entry_per_issuer_leaves_ordinary_provider_administration_alone(hub):
    """The legitimate cases: updating a provider in place (its own issuer is not a
    conflict with itself), a second provider with another issuer, and re-creating a
    provider after deleting it."""
    hub.configure()
    r = hub.admin.put("/api/admin/sso/idps/okta", json={"display_name": "Renamed"})
    assert r.status_code == 200 and r.json()["display_name"] == "Renamed"
    assert hub.admin.put("/api/admin/sso/idps/okta", json=_idp_body(hub, "okta")).status_code == 200
    assert hub.admin.put("/api/admin/sso/idps/entra", json=_idp_body(
        hub, "entra", issuer="https://login.example.test/tenant/v2.0")).status_code == 200
    assert _signed_in(hub.sign_in()[0])
    hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": False})
    assert hub.admin.post("/api/admin/sso/idps/okta/enabled",
                          json={"enabled": True}).status_code == 200       # no twin: allowed
    hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": False})
    assert hub.admin.delete("/api/admin/sso/idps/okta").status_code == 204
    assert hub.admin.put("/api/admin/sso/idps/okta3", json=_idp_body(hub, "okta3")).status_code == 200


def _legacy_twin(hub, idp_id="okta2", mappings=(("everyone", "ws-b", "auditor"),)):
    """A second entry with okta's issuer, written the way a hub from before AU-4 holds
    it: straight into the store, enabled."""
    row = cnapp_sso.validate_idp(idp_id, _idp_body(hub, idp_id))
    hub.sso.store.put_idp(row, secret_ref=hub.sso.store.get_idp("okta")["client_secret_ref"],
                          actor="root")
    hub.sso.store.set_enabled(idp_id, True)
    for value, ws, role in mappings:
        assert hub.admin.post(f"/api/admin/sso/idps/{idp_id}/mappings", json={
            "value": value, "workspace_id": ws, "role": role}).status_code == 201


def test_entries_that_already_share_an_issuer_still_load_sign_in_and_can_be_edited(hub):
    """A database from before the refusal is not broken by it: both entries list, both
    sign people in, and either can be edited, disabled and deleted."""
    hub.configure(mappings=(("ow-admins", "ws-a", "admin"),))
    _legacy_twin(hub)
    assert [r["idp_id"] for r in hub.admin.get("/api/admin/sso/idps").json()] == ["okta", "okta2"]
    assert _signed_in(hub.sign_in(idp_id="okta2", claims={"groups": ["everyone"]})[0])
    assert _signed_in(hub.sign_in(idp_id="okta")[0])
    r = hub.admin.put("/api/admin/sso/idps/okta2", json={"display_name": "Second"})
    assert r.status_code == 200, r.text
    assert hub.admin.post("/api/admin/sso/idps/okta2/enabled",
                          json={"enabled": False}).status_code == 200
    assert hub.admin.delete("/api/admin/sso/idps/okta2").status_code == 204


def test_disabling_one_of_two_same_issuer_entries_withdraws_its_roles_for_good(hub):
    """AU-4 on existing data. The role okta granted must not come back to life through
    okta2, and okta cannot be re-enabled beside it."""
    hub.configure(mappings=(("ow-admins", "ws-a", "admin"),))
    _legacy_twin(hub)
    _, c = hub.sign_in(claims={"groups": ["ow-admins", "everyone"]})
    user = c.get("/api/auth/me").json()["username"]
    assert hub.ws.principal_memberships(user) == {"ws-a": "admin"}
    assert hub.admin.post("/api/admin/sso/idps/okta/enabled",
                          json={"enabled": False}).status_code == 200
    assert c.get("/api/auth/me").status_code == 401
    assert hub.ws.principal_memberships(user) == {}
    cb, c2 = hub.sign_in(idp_id="okta2", claims={"groups": ["everyone"]})
    assert _signed_in(cb)
    assert hub.ws.principal_memberships(user) == {"ws-b": "auditor"}
    r = hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": True})
    assert r.status_code == 400 and "'okta2'" in r.json()["detail"]["message"]
    assert hub.sso.get_idp("okta")["enabled"] is False


def test_disabling_a_provider_signs_out_everyone_who_came_through_it(hub):
    hub.configure()
    _, c = hub.sign_in()
    assert c.get("/api/auth/me").status_code == 200
    hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": False})
    assert c.get("/api/auth/me").status_code == 401


def test_deleting_a_provider_requires_disabling_it_and_withdraws_its_roles(hub):
    hub.configure()
    _, c = hub.sign_in()
    user = c.get("/api/auth/me").json()["username"]
    assert hub.admin.delete("/api/admin/sso/idps/okta").status_code == 400
    hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": False})
    assert hub.admin.delete("/api/admin/sso/idps/okta").status_code == 204
    assert hub.ws.principal_memberships(user) == {}
    assert hub.admin.get("/api/admin/sso/idps").json() == []


def test_a_workspace_targeted_by_a_mapping_cannot_be_deleted_silently(hub):
    hub.configure()
    with pytest.raises(ValueError):
        hub.ws.delete_workspace("ws-a")


def test_the_test_action_reports_endpoints_hosts_and_keys(hub):
    hub.configure()
    r = hub.admin.post("/api/admin/sso/idps/okta/test")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["hosts"] == ["idp.example.test"] and body["signing_keys"] == 1
    hub.idp.discovery["issuer"] = "https://evil.example.test"
    r = hub.admin.post("/api/admin/sso/idps/okta/test")
    assert r.status_code == 502 and r.json()["detail"]["error"] == "idp_misconfigured"


def test_the_public_provider_list_shows_names_only(hub):
    hub.configure()
    hub.configure(idp_id="entra", enable=False, mappings=(),
                  issuer="https://login.example.test/tenant/v2.0")
    r = hub.client().get("/api/auth/sso/providers")
    assert r.json() == {"providers": [{"idp_id": "okta", "display_name": "Corp Okta"}],
                        "password_login": "all"}


# ── the password policy and break-glass ──────────────────────────────────────

def _require_sso(hub, *names):
    return hub.admin.put("/api/admin/sso/policy",
                         json={"sso_required": True, "break_glass": list(names)})


def test_requiring_sso_is_refused_without_a_provider_or_a_superadmin_break_glass(hub):
    assert _require_sso(hub, "root").status_code == 400          # no enabled provider
    hub.configure()
    assert _require_sso(hub).status_code == 400                  # nobody to break glass
    hub.users.create_user("carol", PW)
    assert _require_sso(hub, "carol").status_code == 400         # not a superadmin
    assert _require_sso(hub, "ghost").status_code == 400         # not an account
    assert _require_sso(hub, "root", "carol").status_code == 200


def test_requiring_sso_limits_passwords_to_break_glass_without_an_oracle(hub):
    hub.configure()
    hub.users.create_user("carol", PW)
    hub.ws.add_member("ws-a", "carol", role="analyst", now_epoch=T0)
    carol = hub.client()
    assert hub.password_login(carol, "carol").status_code == 200
    assert _require_sso(hub, "root").status_code == 200
    assert carol.get("/api/auth/me").status_code == 401          # the password session ended
    assert hub.admin.get("/api/auth/me").status_code == 200      # break-glass kept theirs
    wrong = hub.password_login(hub.client(), "carol", "wrong-horse-battery")
    ghost = hub.password_login(hub.client(), "nobody", "wrong-horse-battery")
    assert wrong.status_code == ghost.status_code == 401
    assert wrong.json() == ghost.json()                          # same as before: no oracle
    right = hub.password_login(hub.client(), "carol")
    assert right.status_code == 403 and right.json()["detail"]["error"] == "sso_required"
    assert not _signed_in(right)
    assert hub.password_login(hub.client(), "root").status_code == 200
    assert hub.client().get("/api/auth/sso/providers").json()["password_login"] == \
        "break_glass_only"


def test_break_glass_is_still_throttled_and_the_sso_reply_counts_as_a_failure(hub):
    hub.configure()
    hub.users.create_user("carol", PW)
    _require_sso(hub, "root")
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        assert hub.password_login(hub.client(), "carol").status_code == 403
    assert hub.password_login(hub.client(), "carol").status_code == 429
    for _ in range(cnapp_authn.MAX_FAILURES_PER_USER):
        assert hub.password_login(hub.client(), "root", "wrong-horse-battery").status_code == 401
    assert hub.password_login(hub.client(), "root").status_code == 429     # R-03 intact


def test_the_last_provider_cannot_be_disabled_while_sso_is_required(hub):
    hub.configure()
    _require_sso(hub, "root")
    r = hub.admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": False})
    assert r.status_code == 400


def test_sso_sign_in_still_works_when_passwords_are_restricted(hub):
    hub.configure()
    _require_sso(hub, "root")
    assert _signed_in(hub.sign_in()[0])


def _break_glass_in_a_workspace(hub):
    """SSO required; break-glass = root and bg-ops, a local account whose only role is
    in ws-a. Alice signs in through the provider as ws-a's admin. Returns her client."""
    hub.configure(mappings=(("ow-admins", "ws-a", "admin"),))
    for name in ("bg-ops", "colleague"):
        hub.users.create_user(name, PW)
        hub.ws.add_member("ws-a", name, role="auditor", added_by="root", now_epoch=T0)
    assert _require_sso(hub, "root", "bg-ops").status_code == 200
    cb, alice = hub.sign_in()
    assert _signed_in(cb)
    assert alice.get("/api/auth/me").json()["memberships"] == {"ws-a": "admin"}
    return alice


def test_a_workspace_admin_cannot_reset_or_disable_a_break_glass_account(hub):
    """AU-7. A reset is the account's password, and a break-glass account keeps password
    sign-in while everyone else is held to the identity provider: a workspace admin who
    reset one held a way in that survived their own removal at the provider."""
    alice = _break_glass_in_a_workspace(hub)
    before = hub.users.get_user("bg-ops")["password_hash"]
    r = alice.post("/api/auth/users/bg-ops/password", json={"workspace_id": "ws-a"})
    assert r.status_code == 403 and r.json()["detail"] == "requires platform superadmin"
    assert hub.users.get_user("bg-ops")["password_hash"] == before
    r = alice.post("/api/auth/users/bg-ops/status",
                   json={"workspace_id": "ws-a", "status": "disabled"})
    assert r.status_code == 403
    assert hub.users.get_user("bg-ops")["status"] == "active"
    assert hub.password_login(hub.client(), "bg-ops").status_code == 200
    # nor are its details listed, and the row does not say it is break-glass
    rows = {u["username"]: u for u in
            alice.get("/api/auth/users", params={"workspace_id": "ws-a"}).json()}
    assert set(rows["bg-ops"]) == {"username", "role", "withheld"}
    assert "break" not in rows["bg-ops"]["withheld"]


def test_a_workspace_admin_cannot_create_an_account_under_a_break_glass_name(hub):
    """The list can name an account that does not exist yet while single sign-on is not
    required. Whoever creates it receives its password."""
    hub.configure(mappings=(("ow-admins", "ws-a", "admin"),))
    r = hub.admin.put("/api/admin/sso/policy",
                      json={"sso_required": False, "break_glass": ["root", "future-bg"]})
    assert r.status_code == 200, r.text
    _, alice = hub.sign_in()
    r = alice.post("/api/auth/users", json={"workspace_id": "ws-a", "username": "future-bg",
                                            "role": "auditor"})
    assert r.status_code == 409 and "password" not in r.json()
    assert r.json()["detail"] == cnapp_authn_api.USERNAME_NOT_AVAILABLE
    assert hub.users.get_user("future-bg") is None
    assert hub.admin.post("/api/auth/users", json={
        "workspace_id": "ws-a", "username": "future-bg", "role": "auditor"}).status_code == 201


def test_break_glass_accounts_stay_manageable_by_a_superadmin_and_others_by_their_admin(hub):
    """The legitimate cases: the superadmin resets and disables a break-glass account,
    and the workspace admin (an SSO account) still manages an ordinary colleague."""
    alice = _break_glass_in_a_workspace(hub)
    r = alice.post("/api/auth/users/colleague/password", json={"workspace_id": "ws-a"})
    assert r.status_code == 200 and r.json()["password"], r.text
    assert alice.post("/api/auth/users/colleague/status",
                      json={"workspace_id": "ws-a", "status": "disabled"}).status_code == 200
    r = hub.admin.post("/api/auth/users/bg-ops/password", json={"workspace_id": "ws-a"})
    assert r.status_code == 200 and r.json()["password"], r.text
    assert hub.admin.post("/api/auth/users/bg-ops/status",
                          json={"workspace_id": "ws-a", "status": "disabled"}).status_code == 200
    assert hub.admin.post("/api/auth/users/bg-ops/status",
                          json={"workspace_id": "ws-a", "status": "active"}).status_code == 200


def test_without_single_sign_on_there_are_no_break_glass_accounts():
    """``add_auth_routes`` without a policy (a hub with local accounts only, and every
    test hub that mounts the auth routes alone) manages accounts as before."""
    from store import cnapp_backend as B
    import tempfile
    be = B.backend_for(f"sqlite:///{tempfile.mkdtemp()}/plain.db", check_same_thread=False)
    users, ws = cnapp_authn.UserStore(be), cnapp_workspace.WorkspaceStore(be)
    ws.create_workspace("ws-a", name="a", now_epoch=T0)
    for name, role in (("anna", "admin"), ("bg-ops", "auditor")):
        users.create_user(name, PW)
        ws.add_member("ws-a", name, role=role, added_by="root", now_epoch=T0)
    api = FastAPI()
    cnapp_authn_api.add_auth_routes(api, users, ws)
    app = FastAPI()
    app.mount("/api", api)
    anna = TestClient(app)
    assert Hub.password_login(anna, "anna").status_code == 200
    assert anna.post("/api/auth/users/bg-ops/password",
                     json={"workspace_id": "ws-a"}).status_code == 200


# ── the shipped entry point ──────────────────────────────────────────────────

def test_the_shipped_entry_point_serves_sso_and_the_session_reaches_the_real_api(
        tmp_path, monkeypatch):
    """``create_app_with_local_auth`` is what the image runs. Through it, an SSO session
    reads what its mapped role may read and nothing more, like any other session."""
    from hub import cnapp_server
    monkeypatch.setenv("CNAPP_DB_URL", f"sqlite:///{tmp_path / 'e2e.db'}")
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_USER", "root")
    monkeypatch.setenv("OVERWATCH_BOOTSTRAP_PASSWORD", PW)
    monkeypatch.setenv("CNAPP_STATIC_DIR", str(tmp_path / "no-spa"))
    idp = F.FakeIdp()
    monkeypatch.setattr(cnapp_sso, "default_http", idp.http)       # the transport seam
    svc = cnapp_server.build_service()
    vault = {}
    svc.secret_writer = lambda scope, v: vault.setdefault(f"secretsmanager://ow/{scope}", v) \
        and f"secretsmanager://ow/{scope}"
    svc.secret_reader = vault.__getitem__
    app = cnapp_server.create_app_with_local_auth(service=svc)
    admin = TestClient(app)
    assert Hub.password_login(admin, "root").status_code == 200
    r = admin.put("/api/admin/sso/idps/okta", json={
        "issuer": idp.issuer, "client_id": idp.client_id, "client_secret": idp.client_secret,
        "redirect_uri": "https://hub.example.test/api/auth/sso/okta/callback"})
    assert r.status_code == 200, r.text
    assert admin.post("/api/admin/sso/idps/okta/mappings", json={
        "value": "ow-admins", "workspace_id": "ws-default", "role": "auditor"}).status_code == 201
    assert admin.post("/api/admin/sso/idps/okta/enabled", json={"enabled": True}).status_code == 200

    browser = TestClient(app)
    assert browser.get("/api/accounts").status_code == 403
    login = browser.get("/api/auth/sso/okta/login", follow_redirects=False)
    assert login.status_code == 302
    loc = login.headers["location"]
    code = idp.authorize(loc)
    cb = browser.get("/api/auth/sso/okta/callback", follow_redirects=False,
                     params={"code": code, "state": parse_qs(urlsplit(loc).query)["state"][0]})
    assert cb.status_code == 303 and _signed_in(cb), cb.headers.get("location")
    assert browser.get("/api/auth/me").json()["memberships"] == {"ws-default": "auditor"}
    assert browser.get("/api/accounts").status_code == 200                 # auditor reads
    assert browser.post("/api/scans", json={"all": True}).status_code == 403   # not admin
    assert browser.get("/api/admin/sso/idps").status_code == 403


# ── the hardened transport (no network: refusals happen before any packet) ────

@pytest.mark.parametrize("url", [
    "http://idp.example.test/.well-known/openid-configuration",
    "https://10.0.0.5/x", "https://169.254.169.254/latest", "https://[fd00:ec2::254]/x",
    "https://127.0.0.1/x", "https://localhost/x", "https://metadata.google.internal/x",
    "https://0x7f.1/x", "https://[::ffff:169.254.169.254]/x",
])
def test_the_default_transport_refuses_internal_targets(url, monkeypatch):
    monkeypatch.delenv(cnapp_sso.PRIVATE_HOSTS_ENV, raising=False)
    with pytest.raises(cnapp_sso.SsoError) as exc:
        cnapp_sso.default_http("GET", url)
    assert exc.value.code == "idp_host_refused"


def test_an_internal_idp_must_be_vouched_for_and_loopback_never_can_be(monkeypatch):
    from engine import aws_layer_fetch
    seen = {}

    def fake_request(url, *, allowed_hosts, headers, method, data, max_bytes, timeout):
        seen.update(url=url, allowed=set(allowed_hosts), max_bytes=max_bytes)
        return 200, {}, b"{}"

    monkeypatch.setattr(aws_layer_fetch, "registry_request", fake_request)
    monkeypatch.setenv(cnapp_sso.PRIVATE_HOSTS_ENV, "10.0.0.5, 127.0.0.1")
    assert cnapp_sso.default_http("GET", "https://10.0.0.5:8443/keys")[0] == 200
    # ONE host on the allowlist: a redirect off it is never followed.
    assert seen["allowed"] == {"10.0.0.5:8443"}
    assert seen["max_bytes"] == cnapp_sso.MAX_DOCUMENT_BYTES
    with pytest.raises(cnapp_sso.SsoError):
        cnapp_sso.default_http("GET", "https://127.0.0.1/keys")      # vouched, still refused


def test_a_host_vouched_only_for_connectors_is_not_vouched_for_sign_in(monkeypatch):
    from hub import cnapp_connectors
    monkeypatch.setenv(cnapp_connectors.PRIVATE_HOSTS_ENV, "idp.corp.internal")
    monkeypatch.delenv(cnapp_sso.PRIVATE_HOSTS_ENV, raising=False)
    assert "CNAPP_SSO_PRIVATE_HOSTS" in cnapp_sso.idp_host_problem("idp.corp.internal",
                                                                   vouched=set())


def test_the_one_host_allowlist_refuses_a_cross_host_redirect():
    """The real redirect policy the default transport relies on, with the exact allowlist
    it passes: a JWKS (or token endpoint) that 3xx's to another host is not followed."""
    import urllib.request
    from engine import aws_layer_fetch
    handler = aws_layer_fetch._AllowlistRedirect({"idp.example.test"})
    req = urllib.request.Request("https://idp.example.test/v1/keys")
    assert handler.redirect_request(req, None, 302, "Found", {},
                                    "https://attacker.example.test/keys") is None
    assert handler.redirect_request(req, None, 302, "Found", {},
                                    "http://idp.example.test/keys") is None
    assert handler.redirect_request(req, None, 302, "Found", {},
                                    "https://idp.example.test/keys2") is not None


def test_a_transport_failure_is_a_closed_door_not_a_500(hub):
    hub.configure()
    hub.sso._forget("okta")

    def boom(*a, **k):
        raise RuntimeError("socket exploded")

    hub.sso.http = boom
    assert _error(hub.start(hub.client())) == "idp_unavailable"


# ── the console and the schema stay in step ──────────────────────────────────

def test_the_console_explains_every_error_code():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "frontend", "src", "lib", "sso.ts"), encoding="utf-8").read()
    missing = [c for c in cnapp_sso.ERROR_MESSAGES if f"{c}:" not in src]
    assert not missing, f"frontend/src/lib/sso.ts has no message for {missing}"


def test_the_sso_tables_are_created_on_an_open_that_finds_them_missing(tmp_path):
    url = f"sqlite:///{tmp_path / 'old.db'}"
    be = cnapp_backend.backend_for(url)
    be.raw.executescript("DROP TABLE sso_policy; DROP TABLE sso_login_state;")
    be.raw.commit()
    be.close()
    be = cnapp_backend.backend_for(url)
    names = {r[0] for r in be.raw.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"sso_idp", "sso_group_mapping", "sso_identity", "sso_login_state",
            "sso_policy"} <= names


def test_saml_is_refused_until_d24_is_decided(hub):
    """SAML needs XML-signature verification this hub will not hand-write (D24). Until the
    owner decides, no row can claim to be a SAML provider."""
    with pytest.raises(Exception):
        hub.be.execute(
            "INSERT INTO sso_idp(idp_id, protocol, issuer, client_id, client_secret_ref, "
            "redirect_uri, created_at, updated_at) VALUES('s','saml','https://i','c',"
            "'secretsmanager://x','https://h/auth/sso/s/callback',1,1)")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    doc = open(os.path.join(root, "docs", "DECISIONS.md"), encoding="utf-8").read()
    assert "## D24 " in doc and "**OPEN**" in doc.split("## D24 ", 1)[1].split("\n", 1)[0]


def test_the_postgres_twins_exist_and_keep_the_house_rules():
    import re
    from store import aws_state, aws_state_dialect
    pg = [s for s in aws_state_dialect.POSTGRES_DDL if "sso_" in s]
    joined = "\n".join(pg)
    for t in ("sso_idp", "sso_group_mapping", "sso_identity", "sso_login_state", "sso_policy"):
        assert f"CREATE TABLE IF NOT EXISTS {t}(" in joined
        assert f"CREATE TABLE IF NOT EXISTS {t}(" in aws_state.SSO_DDL
    assert not re.search(r"_at\s+INTEGER", joined), "epochs are BIGINT on Postgres"
    assert "CHECK(role IN ('auditor','ingest','analyst','admin'))" in joined
    assert aws_state.SCHEMA_VERSION >= 34


def test_cryptography_reaches_the_hub_through_a_pinned_requirement():
    """SSO verifies signatures with ``cryptography``, which requirements.txt does not pin
    directly: it arrives as a dependency of azure-identity, msal and google-auth. If they
    ever stop requiring it, the hub would lose every SSO sign-in (fail-closed, with
    ``crypto_unavailable``) — this says so first, so it can be pinned directly."""
    from importlib import metadata
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pinned = {line.split("==")[0].split("[")[0].strip().lower()
              for line in open(os.path.join(root, "requirements.txt"), encoding="utf-8")
              if "==" in line and not line.lstrip().startswith("#")}
    carriers = [p for p in sorted(pinned)
                if any(r.split(";")[0].replace(" ", "").lower().startswith("cryptography")
                       for r in (_requires(metadata, p)))]
    assert carriers, "no pinned requirement brings in cryptography any more: pin it directly"


def _requires(metadata, name):
    try:
        return metadata.requires(name) or []
    except metadata.PackageNotFoundError:
        return []
