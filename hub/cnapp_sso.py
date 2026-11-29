"""
cnapp_sso.py — single sign-on through the customer's own identity provider (P0.3).

OpenID Connect, authorization-code flow with PKCE (S256), for Okta, Microsoft Entra
ID, Auth0, Google and any conforming provider — including one inside an air-gapped
network. The JOSE and claim checks live in ``cnapp_oidc``; this module is the store, the
flow and the policy. SAML 2.0 is NOT built here: it needs an XML-signature library this
hub does not ship (docs/DECISIONS.md D24).

────────────────────────────────────────────────────────────────────────────────
WHAT SIGNING IN THROUGH AN IdP CHANGES, AND WHAT IT DOES NOT
────────────────────────────────────────────────────────────────────────────────
It adds a way to OBTAIN a session. The session is the same ``app_session`` row local
sign-in opens, and the Principal behind it is read from the same directory
(``workspace_members`` / ``platform_admins``) on every request, so nothing about RBAC or
tenant isolation changes. What the IdP decides is which workspace roles that directory
holds for the person, and only through rules an administrator wrote down:

  * **A mapping is explicit.** One IdP claim value (a group, an app role, Google's
    ``hd``, a VERIFIED email) grants one role in one workspace. A person matching no
    mapping gets NO session — not a viewer session, nothing — and loses the roles earlier
    sign-ins gave them.
  * **A mapping can never make anyone a platform superadmin.** The role is one of the
    four workspace roles, by validation and by the table's CHECK; nothing here writes
    ``platform_admins``. Superadmin is granted, as before, by a superadmin.
  * **Identity is (issuer, subject), never an email.** The local account name is a
    digest of both, under the reserved ``sso:`` prefix that ``create_new_user`` refuses.
    An email claim, verified or not, cannot sign anyone in as an existing local account,
    and re-pointing a provider at another tenant cannot hand one tenant's subject another
    tenant's account.
  * **Claims an IdP lets users edit are not mapping keys.** ``preferred_username``,
    ``upn``, ``name`` and their kind are refused; ``email`` counts only when
    ``email_verified`` is exactly true.
  * **Roles the IdP granted are the IdP's to take away.** Each sign-in re-syncs the
    memberships it wrote (``added_by = 'sso:<idp_id>'``). A role an administrator granted
    by hand in Roles & Access is left alone.

────────────────────────────────────────────────────────────────────────────────
FAILING CLOSED
────────────────────────────────────────────────────────────────────────────────
An IdP outage, a bad signature, an unmapped person, a replayed state, a missing secret,
a missing ``cryptography`` package: each ends with no session and a fixed error code the
console explains (``ERROR_MESSAGES``). There is no fallback to a default role or to the
last good answer, and no error carries a token, a code or a secret.

────────────────────────────────────────────────────────────────────────────────
EGRESS: THE CUSTOMER'S IdP, AND NOTHING ELSE
────────────────────────────────────────────────────────────────────────────────
The hub fetches the discovery document and the JWKS, and posts to the token endpoint.
All three go through ``default_http``: HTTPS only, TLS verified, no redirect off the
exact host, byte-capped, timed out — the hardened ``aws_layer_fetch.registry_request``
primitive with a one-host allowlist — behind the connector seam's SSRF guard
(``cnapp_connectors._is_blocked_host``, which resolves the name and judges every address).
An IdP on a private network is refused unless the operator vouches for its exact host
name in ``CNAPP_SSO_PRIVATE_HOSTS``; loopback, link-local and metadata addresses are
refused even then. No IdP host is written in this code: every one comes from the
issuer an administrator configured, or from that issuer's own discovery document.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote_plus, urlencode, urlsplit

from hub import cnapp_authn
from hub import cnapp_oidc
from hub import cnapp_workspace

SsoError = cnapp_oidc.OidcError

#: Operator opt-in: exact host names an IdP may be reached at although they resolve to a
#: PRIVATE address (an internal Keycloak, ADFS or Okta-proxied endpoint in an air-gapped
#: network). Comma-separated. It never opens loopback, link-local or metadata addresses.
PRIVATE_HOSTS_ENV = "CNAPP_SSO_PRIVATE_HOSTS"

BINDING_COOKIE = "overwatch_sso"
STATE_TTL_SECONDS = 600
DISCOVERY_TTL_SECONDS = 3600
JWKS_TTL_SECONDS = 3600
#: An ID token signed with a key the cached JWKS does not hold triggers ONE refetch (the
#: provider rotated its keys), and not another for this long — so a stream of tokens
#: with made-up key ids cannot turn the hub into a load generator against the IdP.
JWKS_REFETCH_INTERVAL_SECONDS = 60
MAX_DOCUMENT_BYTES = 256 * 1024
HTTP_TIMEOUT_SECONDS = 10.0
#: Sign-ins in flight. Starting one writes a row without authentication, so the table
#: is bounded rather than left for anyone to fill — overall, and per client address, so
#: one client cannot fill the whole table and lock everyone else out of SSO for the ten
#: minutes a row lives. The per-client figure leaves room for a corporate NAT at 9am.
MAX_PENDING_LOGINS = 10_000
MAX_PENDING_PER_SOURCE = 100
DEFAULT_SCOPES = ("profile", "email")
TOKEN_AUTH_METHODS = ("client_secret_basic", "client_secret_post")

#: What the console says for each failure. Every code a sign-in can end with is here.
ERROR_MESSAGES = {
    "sso_unavailable": "That sign-in option is not available. Ask an administrator.",
    "idp_unavailable": "The identity provider could not be reached. Try again shortly.",
    "idp_misconfigured": "The identity provider's configuration was refused. "
                         "Ask an administrator to test it.",
    "idp_host_refused": "The identity provider's address is not allowed from this hub. "
                        "Ask an administrator.",
    "idp_secret_unavailable": "This hub could not read the identity provider's client "
                              "secret. Ask an administrator.",
    "state_invalid": "That sign-in link has expired or was already used. Start again.",
    "idp_error": "The identity provider did not sign you in.",
    "token_exchange_failed": "The identity provider refused to complete the sign-in.",
    "token_invalid": "The identity provider's answer failed verification.",
    "crypto_unavailable": "This hub cannot verify signatures. Ask an administrator.",
    "unmapped": "Your account is not mapped to any workspace here. Ask an administrator "
                "to map one of your groups.",
    "groups_overage": "Your account belongs to too many groups for the identity provider "
                      "to list them in the token. Ask an administrator to filter the "
                      "groups claim or map an app role.",
    "account_disabled": "Your account here is disabled.",
    "account_conflict": "Your identity conflicts with an existing account. Ask an "
                        "administrator.",
    "busy": "Too many sign-ins are in progress. Try again shortly.",
}

#: Claims a user can usually edit, or that do not identify a group at all. Never a
#: mapping key: Entra, for one, documents ``preferred_username`` and ``upn`` as mutable
#: and unverified. ``email`` is allowed only with ``email_verified`` exactly true.
UNMAPPABLE_CLAIMS = frozenset({
    "preferred_username", "upn", "unique_name", "name", "given_name", "family_name",
    "middle_name", "nickname", "email_verified", "nonce", "aud", "azp", "iss", "exp",
    "iat", "nbf", "auth_time", "at_hash", "c_hash", "acr", "amr", "sid", "jti",
    "_claim_names", "_claim_sources",
})

_IDP_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_TOKEN = re.compile(r"[\x21-\x7e]{1,256}")
_CLAIM = re.compile(r"[\x21-\x7e]{1,128}")
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]{1,64}")          # RFC 6749 §3.3 NQCHAR
_TEXT = re.compile(r"[\x20-\x7e -￿]{1,256}")
_LOOPBACK_REDIRECT_HOSTS = ("localhost", "127.0.0.1", "[::1]", "::1")

Http = Callable[..., Tuple[int, Dict[str, str], bytes]]


# ── egress: the hardened default transport ───────────────────────────────────

def vouched_hosts(env=None) -> set:
    env = os.environ if env is None else env
    return {h.strip().lower().rstrip(".") for h in (env.get(PRIVATE_HOSTS_ENV) or "").split(",")
            if h.strip()}


def idp_host_problem(host: str, *, vouched: Iterable[str]) -> Optional[str]:
    """Why ``host`` may not be contacted as an identity provider, or None.

    The connector seam's guard, with SSO's own vouch list: anything not globally
    routable is refused (literals in every encoding, and every address a name resolves
    to) unless the operator named the exact host in ``CNAPP_SSO_PRIVATE_HOSTS``; and
    loopback, link-local, multicast and metadata destinations are refused even then."""
    import ipaddress
    from engine import aws_layer_fetch
    from hub import cnapp_connectors

    raw = (host or "").strip()
    h = raw.strip("[]").lower().rstrip(".")
    if not h or h in ("localhost", "metadata", "metadata.google.internal", "metadata.goog") \
            or h.endswith(".localhost"):
        return f"{h or 'an empty host'} is a loopback or metadata name"
    try:
        literal = ipaddress.ip_address(h)
    except ValueError:
        literal = None
    if h in set(vouched):
        if literal is not None and cnapp_connectors._never_reachable(literal):
            return f"{h} is a loopback, link-local or metadata address"
        return None
    if aws_layer_fetch.is_ssrf_target(raw):
        return (f"{h} is not a public address; an identity provider on a private network "
                f"must be named in {PRIVATE_HOSTS_ENV}")
    if h in cnapp_connectors._private_hosts():
        # Vouched for connectors, not for sign-in. The connector guard below would wave
        # it through to a private address; SSO's own list is the one that counts here.
        return f"{h} is vouched for connectors only; name it in {PRIVATE_HOSTS_ENV}"
    if cnapp_connectors._is_blocked_host(raw):
        return (f"{h} resolves to a private or reserved address; an identity provider on "
                f"a private network must be named in {PRIVATE_HOSTS_ENV}")
    return None


def default_http(method: str, url: str, *, headers: Optional[Dict[str, str]] = None,
                 data: Optional[bytes] = None, max_bytes: int = MAX_DOCUMENT_BYTES,
                 timeout: float = HTTP_TIMEOUT_SECONDS) -> Tuple[int, Dict[str, str], bytes]:
    """The production transport. ``(status, headers, body)``; a 4xx/5xx is returned,
    not raised. Refuses before any packet when the host fails ``idp_host_problem``."""
    parts = urlsplit(url or "")
    if parts.scheme != "https" or not parts.hostname:
        raise SsoError("idp_host_refused", "identity provider endpoints must be https")
    problem = idp_host_problem(parts.hostname, vouched=vouched_hosts())
    if problem:
        raise SsoError("idp_host_refused", problem)
    authority = parts.hostname.lower() + (f":{parts.port}" if parts.port else "")
    from engine import aws_layer_fetch
    try:
        # ONE host on the allowlist: a 3xx anywhere else is not followed, so a provider
        # (or anything between) cannot bounce the token request, with our client secret
        # in it, to a host of its choosing.
        return aws_layer_fetch.registry_request(
            url, allowed_hosts={authority}, headers=dict(headers or {}), method=method,
            data=data, max_bytes=max_bytes, timeout=timeout)
    except aws_layer_fetch.LayerFetchError:
        raise SsoError("idp_unavailable", f"could not reach {parts.hostname}")


# ── configuration validation ─────────────────────────────────────────────────

def _text(value, what: str, *, default: str = "", limit: int = 80) -> str:
    if value is None or value == "":
        return default
    if not isinstance(value, str) or len(value) > limit or not _TEXT.fullmatch(value):
        raise SsoError("config_invalid", f"{what} must be printable text of at most {limit} "
                                         "characters")
    return value


def validate_idp_id(idp_id) -> str:
    if not isinstance(idp_id, str) or not _IDP_ID.fullmatch(idp_id):
        raise SsoError("config_invalid", "an identity provider id is 1-32 lowercase letters, "
                                         "digits or hyphens")
    return idp_id


def _redirect_uri(value, idp_id: str) -> str:
    if not isinstance(value, str) or not value:
        raise SsoError("config_invalid", "redirect_uri is required")
    parts = urlsplit(value)
    if parts.scheme == "http" and parts.hostname in _LOOPBACK_REDIRECT_HOSTS:
        pass                                  # a lab on http://localhost; the BROWSER goes here
    else:
        cnapp_oidc.https_url(value, what="redirect_uri")
    if parts.query or parts.fragment or parts.username or parts.password:
        raise SsoError("config_invalid", "redirect_uri must be a plain URL")
    if not parts.path.endswith(f"/auth/sso/{idp_id}/callback"):
        raise SsoError("config_invalid",
                       f"redirect_uri must end with /auth/sso/{idp_id}/callback (the hub's "
                       "callback route, usually https://<hub>/api/auth/sso/<id>/callback)")
    return value


def validate_claim_name(value, what: str) -> str:
    if not isinstance(value, str) or not _CLAIM.fullmatch(value):
        raise SsoError("config_invalid", f"{what} must be a claim name")
    if value in UNMAPPABLE_CLAIMS:
        raise SsoError("config_invalid",
                       f"{value!r} cannot decide access: identity providers let users edit "
                       "it or it does not name a group. Use a groups or roles claim, or a "
                       "verified email")
    return value


def validate_idp(idp_id: str, spec: dict, *, existing: Optional[dict] = None) -> dict:
    """The stored row for an identity provider, from an administrator's input. Raises
    SsoError(config_invalid) with a message naming the field."""
    validate_idp_id(idp_id)
    spec = spec or {}
    base = dict(existing or {})

    def pick(key, default=None):
        return spec[key] if key in spec else base.get(key, default)

    issuer = cnapp_oidc.validate_issuer(pick("issuer"))
    client_id = pick("client_id")
    if not isinstance(client_id, str) or not _TOKEN.fullmatch(client_id):
        raise SsoError("config_invalid", "client_id is required (printable, no spaces)")
    method = pick("token_auth_method", "client_secret_basic")
    if method not in TOKEN_AUTH_METHODS:
        raise SsoError("config_invalid",
                       f"token_auth_method must be one of {', '.join(TOKEN_AUTH_METHODS)}")
    scopes = pick("scopes", " ".join(DEFAULT_SCOPES))
    if isinstance(scopes, list):
        scopes = " ".join(str(s) for s in scopes)
    if not isinstance(scopes, str):
        raise SsoError("config_invalid", "scopes must be a space-separated list")
    tokens = [s for s in scopes.split() if s != "openid"]
    if len(tokens) > 12 or not all(_SCOPE.fullmatch(s) for s in tokens):
        raise SsoError("config_invalid", "scopes must be at most 12 OAuth scope tokens")
    algs = pick("allowed_algs", list(cnapp_oidc.DEFAULT_ALGS))
    if isinstance(algs, str):
        algs = [a.strip() for a in algs.split(",") if a.strip()]
    if not isinstance(algs, list) or not algs \
            or any(a not in cnapp_oidc.SUPPORTED_ALGS for a in algs):
        raise SsoError("config_invalid",
                       f"allowed_algs must be a non-empty subset of "
                       f"{', '.join(cnapp_oidc.SUPPORTED_ALGS)}; 'none' and HMAC algorithms "
                       "are never accepted")
    skew = pick("clock_skew_seconds", cnapp_oidc.DEFAULT_SKEW_SECONDS)
    if isinstance(skew, bool) or not isinstance(skew, int) \
            or not 0 <= skew <= cnapp_oidc.MAX_SKEW_SECONDS:
        raise SsoError("config_invalid",
                       f"clock_skew_seconds must be 0-{cnapp_oidc.MAX_SKEW_SECONDS}")
    return {
        "idp_id": idp_id,
        "display_name": _text(pick("display_name"), "display_name", default=idp_id),
        "issuer": issuer,
        "client_id": client_id,
        "token_auth_method": method,
        "redirect_uri": _redirect_uri(pick("redirect_uri"), idp_id),
        "scopes": " ".join(dict.fromkeys(tokens)),
        "groups_claim": validate_claim_name(pick("groups_claim", "groups"), "groups_claim"),
        "allowed_algs": ",".join(dict.fromkeys(algs)),
        "clock_skew_seconds": skew,
    }


def validate_mapping(spec: dict, *, idp: dict, workspace_exists: Callable[[str], bool],
                     checked_groups: Optional[Callable[[str, list], List[str]]] = None) -> dict:
    """A mapping's stored shape. ``group_ids`` (optional, P0.4) restricts the people it
    signs in to visibility groups OF THE MAPPING'S OWN WORKSPACE: ``checked_groups(ws,
    ids)`` validates them there and raises on any other, so a mapping can never reach a
    group, and through it a view, beyond the workspace it grants a role in."""
    spec = spec or {}
    claim = spec.get("claim") or idp["groups_claim"]
    validate_claim_name(claim, "claim")
    value = spec.get("value")
    if not isinstance(value, str) or not _TEXT.fullmatch(value) or value != value.strip():
        raise SsoError("config_invalid", "value must be the exact claim value (printable, "
                                         "no leading or trailing spaces)")
    ws = spec.get("workspace_id")
    if not isinstance(ws, str) or not ws or not workspace_exists(ws):
        raise SsoError("config_invalid", "workspace_id must name an existing workspace")
    role = spec.get("role")
    if role not in cnapp_workspace.ASSIGNABLE_ROLES:
        raise SsoError("config_invalid",
                       "a mapping grants one workspace role: "
                       f"{', '.join(cnapp_workspace.ASSIGNABLE_ROLES)}. Platform superadmin "
                       "is never granted by a mapping")
    groups = spec.get("group_ids")
    if groups in (None, []):
        groups = []
    elif checked_groups is None:
        raise SsoError("config_invalid", "visibility groups are not available on this hub")
    else:
        try:
            groups = checked_groups(ws, groups)
        except ValueError as e:                  # cnapp_visibility.VisibilityError
            raise SsoError("config_invalid", str(e))
    return {"claim": claim, "value": value, "workspace_id": ws, "role": role,
            "group_ids": list(groups)}


# ── mapping evaluation ───────────────────────────────────────────────────────

def claim_values(claims: dict, claim: str) -> List[str]:
    """The string values of ``claim``. ``email`` counts only when ``email_verified`` is
    exactly true, and is compared case-insensitively."""
    raw = claims.get(claim)
    if isinstance(raw, str):
        values = [raw]
    elif isinstance(raw, list):
        values = [v for v in raw if isinstance(v, str)]
    else:
        return []
    if claim == "email":
        if claims.get("email_verified") is not True:
            return []
        return [v.strip().lower() for v in values]
    return values


def matching_mappings(claims: dict, mappings: Iterable[dict]) -> List[dict]:
    """The mappings whose claim value the person's claims carry. A row naming anything
    but a workspace role never matches, whatever it says."""
    out: List[dict] = []
    for m in mappings:
        if m.get("role") not in cnapp_workspace.ASSIGNABLE_ROLES:
            continue
        want = m["value"].strip().lower() if m["claim"] == "email" else m["value"]
        if want in claim_values(claims, m["claim"]):
            out.append(m)
    return out


def grants_for(claims: dict, mappings: Iterable[dict]) -> Dict[str, str]:
    """``{workspace_id: role}``: the highest role any matching mapping grants per
    workspace. Never a platform role, whatever a row says."""
    out: Dict[str, str] = {}
    rank = cnapp_workspace.ROLE_RANK
    for m in matching_mappings(claims, mappings):
        role = m["role"]
        cur = out.get(m["workspace_id"])
        if cur is None or rank[role] > rank[cur]:
            out[m["workspace_id"]] = role
    return out


def visibility_for(claims: dict, mappings: Iterable[dict]) -> Dict[str, Optional[List[str]]]:
    """``{workspace_id: None | [group ids]}``: what the matching mappings let the person
    see in each workspace they grant a role in (P0.4). The most restrictive answer wins:
    see ``cnapp_visibility.visibility_for_mappings``."""
    from hub import cnapp_visibility
    return cnapp_visibility.visibility_for_mappings(matching_mappings(claims, mappings))


def _overage(claims: dict, mappings: Iterable[dict]) -> bool:
    """Entra ID leaves the groups claim out when a user is in too many groups and names
    it in ``_claim_names`` instead. That person is not unmapped; they are unlisted."""
    names = claims.get("_claim_names")
    return isinstance(names, dict) and any(m["claim"] in names for m in mappings)


def sso_username(issuer: str, subject: str) -> str:
    """The local account for an (issuer, subject): a digest under the reserved prefix.

    A digest, not the subject itself, because usernames here are lower-cased and Okta's
    subjects are case-sensitive: two people whose subjects differ only in case would
    otherwise share an account. 130 bits, and the issuer is in it."""
    digest = hashlib.sha256(f"{issuer}\n{subject}".encode("utf-8")).digest()
    return cnapp_authn.SSO_USERNAME_PREFIX + base64.b32encode(digest).decode("ascii") \
        .lower().rstrip("=")[:26]


def _display_name(claims: dict) -> str:
    for key in ("name", "email", "preferred_username"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            clean = "".join(c for c in value.strip() if c.isprintable())
            if clean:
                return clean[:200]
    return ""


# ── persistence ──────────────────────────────────────────────────────────────

_IDP_COLS = ["idp_id", "protocol", "display_name", "issuer", "client_id", "client_secret_ref",
             "token_auth_method", "redirect_uri", "scopes", "groups_claim", "allowed_algs",
             "clock_skew_seconds", "enabled", "created_by", "created_at", "updated_at"]


class SsoStore:
    def __init__(self, backend, *, now=None):
        self.backend = backend
        self._be = backend
        self._now = now or (lambda: int(time.time()))

    # identity providers
    def get_idp(self, idp_id: str) -> Optional[dict]:
        r = self._be.query_one("SELECT * FROM sso_idp WHERE idp_id=?", (idp_id,))
        return dict(r) if r else None

    def list_idps(self) -> List[dict]:
        return [dict(r) for r in self._be.query_all("SELECT * FROM sso_idp ORDER BY idp_id")]

    def put_idp(self, row: dict, *, secret_ref: str, actor: str) -> dict:
        now = int(self._now())
        existing = self.get_idp(row["idp_id"])
        self._be.upsert(
            "sso_idp", _IDP_COLS, ["idp_id"],
            [c for c in _IDP_COLS if c not in ("idp_id", "protocol", "enabled", "created_by",
                                                "created_at")],
            (row["idp_id"], "oidc", row["display_name"], row["issuer"], row["client_id"],
             secret_ref, row["token_auth_method"], row["redirect_uri"], row["scopes"],
             row["groups_claim"], row["allowed_algs"], int(row["clock_skew_seconds"]),
             int(existing["enabled"]) if existing else 0, actor or None,
             int(existing["created_at"]) if existing else now, now))
        return self.get_idp(row["idp_id"])

    def set_enabled(self, idp_id: str, enabled: bool) -> None:
        self._be.execute("UPDATE sso_idp SET enabled=?, updated_at=? WHERE idp_id=?",
                         (1 if enabled else 0, int(self._now()), idp_id))

    def _visibility(self):
        from hub import cnapp_visibility
        return cnapp_visibility.VisibilityStore(self._be)

    def delete_idp(self, idp_id: str) -> None:
        with self._be.transaction():
            self._visibility().clear_mapping_groups(
                m["mapping_id"] for m in self.list_mappings(idp_id))
            self._be.execute("DELETE FROM sso_group_mapping WHERE idp_id=?", (idp_id,))
            self._be.execute("DELETE FROM sso_login_state WHERE idp_id=?", (idp_id,))
            self._be.execute("DELETE FROM sso_idp WHERE idp_id=?", (idp_id,))

    # mappings
    def list_mappings(self, idp_id: str) -> List[dict]:
        rows = [dict(r) for r in self._be.query_all(
            "SELECT * FROM sso_group_mapping WHERE idp_id=? ORDER BY mapping_id", (idp_id,))]
        groups = self._visibility().mapping_groups(r["mapping_id"] for r in rows)
        for r in rows:
            r["group_ids"] = groups.get(int(r["mapping_id"]), [])
        return rows

    def add_mapping(self, idp_id: str, m: dict, *, actor: str) -> dict:
        try:
            with self._be.transaction():
                mid = self._be.insert_returning_id(
                    "INSERT INTO sso_group_mapping(idp_id, claim, value, workspace_id, role, "
                    "created_by, created_at) VALUES(?,?,?,?,?,?,?)",
                    (idp_id, m["claim"], m["value"], m["workspace_id"], m["role"],
                     actor or None, int(self._now())), id_col="mapping_id")
                if m.get("group_ids"):
                    self._visibility().set_mapping_groups(mid, m["workspace_id"],
                                                          m["group_ids"])
        except Exception as exc:                               # noqa: BLE001
            if "unique" in str(exc).lower() or "duplicate" in str(exc).lower():
                raise SsoError("config_invalid", "that mapping already exists")
            raise
        r = dict(self._be.query_one("SELECT * FROM sso_group_mapping WHERE mapping_id=?",
                                    (mid,)))
        r["group_ids"] = self._visibility().mapping_groups([mid]).get(int(mid), [])
        return r

    def get_mapping(self, idp_id: str, mapping_id: int) -> Optional[dict]:
        r = self._be.query_one("SELECT * FROM sso_group_mapping WHERE idp_id=? AND "
                               "mapping_id=?", (idp_id, int(mapping_id)))
        return dict(r) if r else None

    def delete_mapping(self, idp_id: str, mapping_id: int) -> bool:
        with self._be.transaction():
            row = self._be.query_one("SELECT mapping_id FROM sso_group_mapping WHERE "
                                     "idp_id=? AND mapping_id=?", (idp_id, int(mapping_id)))
            if row is None:
                return False
            self._visibility().clear_mapping_groups([int(mapping_id)])
            res = self._be.execute("DELETE FROM sso_group_mapping WHERE idp_id=? AND "
                                   "mapping_id=?", (idp_id, int(mapping_id)))
        return res.rowcount == 1

    def mappings_for_workspace(self, workspace_id: str) -> int:
        return int(self._be.scalar(
            "SELECT COUNT(*) FROM sso_group_mapping WHERE workspace_id=?", (workspace_id,)) or 0)

    # identities
    def get_identity(self, issuer: str, subject: str) -> Optional[dict]:
        r = self._be.query_one("SELECT * FROM sso_identity WHERE issuer=? AND subject=?",
                               (issuer, subject))
        return dict(r) if r else None

    def link_identity(self, issuer: str, subject: str, idp_id: str, username: str) -> None:
        now = int(self._now())
        self._be.upsert(
            "sso_identity", ["issuer", "subject", "idp_id", "username", "created_at",
                             "last_login_at"],
            ["issuer", "subject"], ["idp_id", "last_login_at"],
            (issuer, subject, idp_id, username, now, now))

    def usernames_for_idp(self, idp_id: str) -> List[str]:
        return [dict(r)["username"] for r in self._be.query_all(
            "SELECT username FROM sso_identity WHERE idp_id=?", (idp_id,))]

    # sign-ins in flight
    def put_state(self, *, state_fp: str, idp_id: str, binding_fp: str, return_to: str,
                  source: Optional[str] = None, ttl: int = STATE_TTL_SECONDS) -> None:
        now = int(self._now())
        self._be.execute(
            "INSERT INTO sso_login_state(state_fp, idp_id, binding_fp, return_to, source, "
            "created_at, expires_at) VALUES(?,?,?,?,?,?,?)",
            (state_fp, idp_id, binding_fp, return_to, source, now, now + int(ttl)))

    def take_state(self, state_fp: str) -> Optional[dict]:
        """The row for ``state_fp``, DELETED in the same step: a state is used once,
        whatever happens next. Two callbacks racing on one state cannot both win — only
        the DELETE that removed the row returns it."""
        row = self._be.query_one("SELECT * FROM sso_login_state WHERE state_fp=?", (state_fp,))
        if row is None:
            return None
        res = self._be.execute("DELETE FROM sso_login_state WHERE state_fp=?", (state_fp,))
        return dict(row) if res.rowcount == 1 else None

    def purge_states(self) -> None:
        self._be.execute("DELETE FROM sso_login_state WHERE expires_at<=?", (int(self._now()),))

    def pending_states(self, source: Optional[str] = None) -> int:
        if source is None:
            return int(self._be.scalar("SELECT COUNT(*) FROM sso_login_state") or 0)
        return int(self._be.scalar("SELECT COUNT(*) FROM sso_login_state WHERE source=?",
                                   (source,)) or 0)

    # policy
    def get_policy(self) -> dict:
        r = self._be.query_one("SELECT * FROM sso_policy WHERE policy_id=1")
        if r is None:
            return {"sso_required": False, "break_glass": [], "updated_by": None,
                    "updated_at": None}
        rec = dict(r)
        try:
            names = json.loads(rec.get("break_glass_json") or "[]")
        except ValueError:
            names = []
        names = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
        return {"sso_required": bool(rec.get("sso_required")), "break_glass": names,
                "updated_by": rec.get("updated_by"), "updated_at": rec.get("updated_at")}

    def put_policy(self, *, sso_required: bool, break_glass: List[str], actor: str) -> dict:
        self._be.upsert(
            "sso_policy", ["policy_id", "sso_required", "break_glass_json", "updated_by",
                           "updated_at"],
            ["policy_id"], ["sso_required", "break_glass_json", "updated_by", "updated_at"],
            (1, 1 if sso_required else 0, json.dumps(sorted(break_glass)), actor or None,
             int(self._now())))
        return self.get_policy()


# ── the service ──────────────────────────────────────────────────────────────

@dataclass
class LoginResult:
    session_token: str
    return_to: str
    username: str


class SsoService:
    """Sign-in flow, administration and the password policy. Every dependency is
    injected; the defaults are the production ones."""

    def __init__(self, store: SsoStore, users, workspaces, *, http: Optional[Http] = None,
                 secret_reader: Optional[Callable[[str], str]] = None,
                 secret_writer: Optional[Callable[[str, str], str]] = None,
                 now: Optional[Callable[[], int]] = None):
        self.store = store
        self.users = users
        self.workspaces = workspaces
        self.http = http or default_http
        self.secret_reader = secret_reader
        self.secret_writer = secret_writer
        self._now = now or (lambda: int(time.time()))
        self._lock = threading.Lock()
        self._discovery: Dict[str, Tuple[int, str, dict]] = {}
        self._jwks: Dict[str, Tuple[int, str, List[dict]]] = {}
        self._refetched: Dict[str, int] = {}

    # ── administration ───────────────────────────────────────────────────────
    @staticmethod
    def mask(row: dict) -> dict:
        """An identity provider as the API shows it: the secret reference is never
        returned, only whether one is set."""
        out = {k: v for k, v in row.items() if k != "client_secret_ref"}
        out["client_secret_configured"] = bool(row.get("client_secret_ref"))
        out["enabled"] = bool(row.get("enabled"))
        out["allowed_algs"] = [a for a in (row.get("allowed_algs") or "").split(",") if a]
        return out

    def list_idps(self) -> List[dict]:
        return [self.mask(r) for r in self.store.list_idps()]

    def get_idp(self, idp_id: str) -> Optional[dict]:
        row = self.store.get_idp(idp_id)
        return self.mask(row) if row else None

    def put_idp(self, idp_id: str, spec: dict, *, client_secret: Optional[str] = None,
                actor: str = "") -> dict:
        existing = self.store.get_idp(validate_idp_id(idp_id))
        row = validate_idp(idp_id, spec, existing=existing)
        reissued = bool(existing) and existing["issuer"] != row["issuer"]
        if reissued and existing["enabled"]:
            raise SsoError("config_invalid",
                           "disable this identity provider before changing its issuer")
        if existing is None or reissued:
            # ONE ENTRY PER ISSUER. The local account is derived from (issuer, subject),
            # so two entries with one issuer sign the SAME account in, and each re-syncs
            # only the roles it granted itself: a role the first entry gave survived the
            # person losing the group, as long as they came back through the second, and
            # survived the first being disabled (review 2026-11-29, AU-4).
            held = self._sharing_issuer(idp_id, row["issuer"])
            if held:
                raise SsoError("config_invalid",
                               f"this issuer is already configured as {held[0]!r}. One "
                               "issuer is one set of people: add mappings to that "
                               "provider instead of a second entry")
        ref = existing["client_secret_ref"] if existing else None
        if client_secret:
            if not isinstance(client_secret, str) or len(client_secret) < 8 \
                    or len(client_secret) > 4096:
                raise SsoError("config_invalid", "client_secret must be 8-4096 characters")
            if self.secret_writer is None:
                raise SsoError("idp_secret_unavailable", "no secret store is configured")
            try:
                ref = self.secret_writer(f"sso-{idp_id}", client_secret)
            except Exception as exc:                           # noqa: BLE001
                # The writer's own errors name the secret, never its value.
                raise SsoError("idp_secret_unavailable",
                               f"the client secret could not be stored ({type(exc).__name__})")
        if not ref:
            raise SsoError("config_invalid", "client_secret is required for a new provider")
        if not str(ref).startswith(("secretsmanager://", "ssm://")):
            raise SsoError("idp_secret_unavailable",
                           "the secret store returned something that is not a reference")
        if reissued:
            # Another issuer is another population of people. The roles this provider
            # granted belonged to the old one's, and are withdrawn before it changes.
            self._revoke_all(idp_id)
        saved = self.store.put_idp(row, secret_ref=ref, actor=actor)
        self._forget(idp_id)
        return self.mask(saved)

    def _sharing_issuer(self, idp_id: str, issuer: str,
                        *, enabled_only: bool = False) -> List[str]:
        """The OTHER entries configured with ``issuer``. ``put_idp`` refuses to make one,
        so this is non-empty only for entries saved before it did."""
        return [r["idp_id"] for r in self.store.list_idps()
                if r["idp_id"] != idp_id and r["issuer"] == issuer
                and (r["enabled"] or not enabled_only)]

    def set_enabled(self, idp_id: str, enabled: bool) -> dict:
        idp = self.store.get_idp(idp_id)
        if idp is None:
            raise SsoError("sso_unavailable", "no such identity provider")
        if not enabled and self._policy_depends_on(idp_id):
            raise SsoError("config_invalid",
                           "single sign-on is required and this is the last enabled provider; "
                           "turn the requirement off first")
        if enabled and not idp["enabled"]:
            # Entries saved before put_idp refused a second one per issuer (AU-4) are
            # left as they are, and still sign people in. What they cannot do is come
            # back: once one of the pair is disabled, it stays disabled while the other
            # is enabled.
            twins = self._sharing_issuer(idp_id, idp["issuer"], enabled_only=True)
            if twins:
                raise SsoError("config_invalid",
                               f"{twins[0]!r} is enabled with the same issuer. Disable it "
                               "first, or move this provider's mappings to it")
        self.store.set_enabled(idp_id, enabled)
        if not enabled:
            # Disabling a provider signs out everyone who came in through it. Leaving
            # their sessions alive would make "disable" mean "stop new sign-ins only".
            for username in self._people_of(idp_id):
                self.users.close_all_sessions(username)
            if self._sharing_issuer(idp_id, idp["issuer"]):
                # The roles it granted are otherwise inert, because nobody can sign in
                # to the accounts that hold them. An entry with the same issuer signs
                # the same accounts in, so here they are withdrawn as well.
                self._revoke_all(idp_id)
        self._forget(idp_id)
        return self.get_idp(idp_id)

    def delete_idp(self, idp_id: str) -> None:
        idp = self.store.get_idp(idp_id)
        if idp is None:
            raise SsoError("sso_unavailable", "no such identity provider")
        if idp["enabled"]:
            raise SsoError("config_invalid", "disable the identity provider before deleting it")
        self._revoke_all(idp_id)
        self.store.delete_idp(idp_id)
        self._forget(idp_id)

    def _people_of(self, idp_id: str) -> List[str]:
        """Everyone this provider signed in or granted a role to."""
        names = set(self.store.usernames_for_idp(idp_id))
        names |= {m["principal"] for m in self.workspaces.members_added_by(f"sso:{idp_id}")}
        return sorted(names)

    def _revoke_all(self, idp_id: str) -> None:
        """Withdraw every role this provider granted and end those people's sessions."""
        mark = f"sso:{idp_id}"
        for username in self._people_of(idp_id):
            self._drop_memberships(username, mark, keep=())
            self.users.close_all_sessions(username)

    def list_mappings(self, idp_id: str) -> List[dict]:
        return self.store.list_mappings(idp_id)

    def add_mapping(self, idp_id: str, spec: dict, *, actor: str = "") -> dict:
        idp = self.store.get_idp(idp_id)
        if idp is None:
            raise SsoError("sso_unavailable", "no such identity provider")
        vis = self._visibility()
        m = validate_mapping(spec, idp=idp,
                             workspace_exists=lambda ws: self.workspaces.get_workspace(ws)
                             is not None,
                             checked_groups=(vis.checked_group_ids if vis is not None
                                             else None))
        return self.store.add_mapping(idp_id, m, actor=actor)

    def _visibility(self):
        """The visibility-group store (P0.4), through the workspace store; None on a hub
        whose workspace store has none (a test double)."""
        return getattr(self.workspaces, "visibility", None)

    def delete_mapping(self, idp_id: str, mapping_id: int) -> bool:
        """Delete a mapping AND withdraw what it may have granted.

        Deleting the row alone revoked nothing: the membership a sign-in wrote stayed,
        and the open session kept the role until it expired (twelve hours sliding, seven
        days at most), long enough to create a local admin that outlives it (review
        2026-11-29, AU-3).

        A membership row records the provider that granted it, not the mapping, so the
        withdrawal is by workspace: every role this provider granted in the mapping's
        workspace goes, with the restriction single sign-on set beside it, and those
        people are signed out. Their next sign-in grants again whatever another mapping
        still gives them. A role granted by hand, and this provider's roles in other
        workspaces, are not touched."""
        row = self.store.get_mapping(idp_id, mapping_id)
        if row is None:
            return False
        mark, ws = f"sso:{idp_id}", row["workspace_id"]
        with self.store.backend.transaction():
            if not self.store.delete_mapping(idp_id, mapping_id):
                return False
            vis = self._visibility()
            for m in self.workspaces.members_added_by(mark):
                if m["workspace_id"] != ws:
                    continue
                self.workspaces.remove_member(ws, m["principal"])
                if vis is not None:
                    vis.clear_restriction(ws, m["principal"], only_set_by=mark)
                self.users.close_all_sessions(m["principal"])
        return True

    def test_idp(self, idp_id: str) -> dict:
        """Fetch the discovery document and the JWKS now, bypassing the caches, and say
        what was found. The same checks a sign-in applies; nothing is stored."""
        idp = self.store.get_idp(idp_id)
        if idp is None:
            raise SsoError("sso_unavailable", "no such identity provider")
        self._forget(idp_id)
        endpoints = self._endpoints(idp)
        keys = self._keys(idp, endpoints, force=True)
        algs = set((idp["allowed_algs"] or "").split(","))
        usable = [k.get("kid") for k in keys
                  if k.get("kid") and k.get("use") in (None, "sig")
                  and ((k.get("kty") == "RSA" and "RS256" in algs)
                       or (k.get("kty") == "EC" and "ES256" in algs))]
        hosts = sorted({urlsplit(u).hostname for u in endpoints.values()})
        return {"idp_id": idp_id, "issuer": idp["issuer"], **endpoints,
                "hosts": hosts, "signing_keys": len(usable)}

    # ── the password policy ──────────────────────────────────────────────────
    def get_policy(self) -> dict:
        return self.store.get_policy()

    def set_policy(self, *, sso_required: bool, break_glass: Iterable[str],
                   actor: str = "") -> dict:
        names = sorted({(n or "").strip().lower() for n in (break_glass or []) if
                        isinstance(n, str) and (n or "").strip()})
        if len(names) > 20:
            raise SsoError("config_invalid", "name at most 20 break-glass accounts")
        if sso_required:
            if not any(r["enabled"] for r in self.store.list_idps()):
                raise SsoError("config_invalid",
                               "enable an identity provider before requiring single sign-on")
            if not names:
                raise SsoError("config_invalid",
                               "name at least one break-glass account. With none, nobody "
                               "can sign in during an IdP outage")
            for name in names:
                user = self.users.get_user(name)
                if user is None or user.get("status") != "active" \
                        or self.users.is_sso_user(name):
                    raise SsoError("config_invalid",
                                   f"{name!r} is not an active local account")
            if not any(self.workspaces.is_platform_admin(n) for n in names):
                raise SsoError("config_invalid",
                               "at least one break-glass account must be a platform "
                               "superadmin, or nobody could undo this during an IdP outage")
        policy = self.store.put_policy(sso_required=bool(sso_required), break_glass=names,
                                       actor=actor)
        if sso_required:
            self.users.close_password_sessions(keep=names)
        return policy

    def password_login_allowed(self, username: str) -> bool:
        """The hook local sign-in asks once both factors are proven."""
        policy = self.store.get_policy()
        if not policy["sso_required"]:
            return True
        return (username or "").strip().lower() in set(policy["break_glass"])

    def providers(self) -> dict:
        """What the sign-in page shows: enabled providers by name, and whether password
        sign-in is limited to break-glass accounts. Nothing else about the configuration."""
        return {"providers": [{"idp_id": r["idp_id"], "display_name": r["display_name"]}
                              for r in self.store.list_idps() if r["enabled"]],
                "password_login": ("break_glass_only" if self.store.get_policy()["sso_required"]
                                   else "all")}

    # ── the flow ─────────────────────────────────────────────────────────────
    def begin_login(self, idp_id: str, return_to: Optional[str], *,
                    source: Optional[str] = None) -> Tuple[str, str]:
        """``(authorization URL, binding token)``. The binding token goes into an
        HttpOnly cookie; the state, nonce and PKCE verifier all hang off it. ``source``
        is the client address (the same one the R-03 throttle keys on)."""
        idp = self._enabled(idp_id)
        endpoints = self._endpoints(idp)
        self.store.purge_states()
        source = (source or "")[:64] or None
        if self.store.pending_states() >= MAX_PENDING_LOGINS or (
                source and self.store.pending_states(source) >= MAX_PENDING_PER_SOURCE):
            raise SsoError("busy", "too many sign-ins in flight")
        binding = secrets.token_urlsafe(32)
        state = secrets.token_urlsafe(32)
        self.store.put_state(state_fp=cnapp_oidc.fingerprint(state), idp_id=idp_id,
                             binding_fp=cnapp_oidc.fingerprint(binding),
                             return_to=cnapp_oidc.safe_return_to(return_to), source=source)
        scopes = ["openid"] + [s for s in (idp["scopes"] or "").split() if s != "openid"]
        url = cnapp_oidc.authorization_url(endpoints["authorization_endpoint"], {
            "response_type": "code",
            "client_id": idp["client_id"],
            "redirect_uri": idp["redirect_uri"],
            "scope": " ".join(scopes),
            "state": state,
            "nonce": cnapp_oidc.derive(binding, state, "nonce"),
            "code_challenge": cnapp_oidc.pkce_challenge(cnapp_oidc.derive(binding, state, "pkce")),
            "code_challenge_method": "S256",
        })
        return url, binding

    def complete_login(self, idp_id: str, *, state, code, error, binding) -> LoginResult:
        """Finish a sign-in. Returns a session token, or raises SsoError with no session
        opened and nothing granted."""
        if not isinstance(state, str) or not state or len(state) > 512:
            raise SsoError("state_invalid", "no state")
        row = self.store.take_state(cnapp_oidc.fingerprint(state))   # used once, from here
        now = int(self._now())
        if row is None or row["idp_id"] != idp_id or int(row["expires_at"]) <= now:
            raise SsoError("state_invalid", "unknown, used or expired state")
        if not isinstance(binding, str) or not binding or not hmac.compare_digest(
                cnapp_oidc.fingerprint(binding), row["binding_fp"]):
            # The state was started in ANOTHER browser. This is the login-CSRF case: an
            # attacker's code and state pasted into a victim's browser.
            raise SsoError("state_invalid", "this sign-in was started in another browser")
        if error:
            raise SsoError("idp_error", "the identity provider returned an error")
        if not isinstance(code, str) or not code or len(code) > 4096 \
                or not re.fullmatch(r"[\x21-\x7e]+", code):
            raise SsoError("idp_error", "no authorization code")
        idp = self._enabled(idp_id)
        endpoints = self._endpoints(idp)
        id_token = self._exchange(idp, endpoints, code,
                                  cnapp_oidc.derive(binding, state, "pkce"))
        claims = cnapp_oidc.verify_id_token(
            id_token, key_for=self._key_lookup(idp, endpoints), issuer=idp["issuer"],
            client_id=idp["client_id"], nonce=cnapp_oidc.derive(binding, state, "nonce"),
            now=now, allowed_algs=(idp["allowed_algs"] or "").split(","),
            skew=int(idp["clock_skew_seconds"]))
        return self._sign_in(idp, claims, row["return_to"])

    # ── internals ────────────────────────────────────────────────────────────
    def _enabled(self, idp_id: str) -> dict:
        idp = self.store.get_idp(idp_id) if isinstance(idp_id, str) else None
        if idp is None or not idp["enabled"]:
            raise SsoError("sso_unavailable", "unknown or disabled identity provider")
        return idp

    def _forget(self, idp_id: str) -> None:
        with self._lock:
            self._discovery.pop(idp_id, None)
            self._jwks.pop(idp_id, None)

    def _call(self, method: str, url: str, **kw) -> Tuple[int, Dict[str, str], bytes]:
        """The transport, with every failure it can raise turned into a closed door."""
        try:
            return self.http(method, url, max_bytes=MAX_DOCUMENT_BYTES,
                             timeout=HTTP_TIMEOUT_SECONDS, **kw)
        except SsoError:
            raise
        except Exception as exc:                               # noqa: BLE001
            raise SsoError("idp_unavailable",
                           f"could not reach {urlsplit(url).hostname} ({type(exc).__name__})")

    def _get_json(self, url: str, *, what: str) -> dict:
        status, _headers, body = self._call("GET", url, headers={"Accept": "application/json"})
        if status != 200:
            raise SsoError("idp_unavailable", f"the {what} request answered {status}")
        return cnapp_oidc.loads_object(body or b"", code="idp_misconfigured")

    def _endpoints(self, idp: dict) -> dict:
        now = int(self._now())
        with self._lock:
            hit = self._discovery.get(idp["idp_id"])
        if hit and hit[1] == idp["issuer"] and now - hit[0] < DISCOVERY_TTL_SECONDS:
            return hit[2]
        doc = self._get_json(cnapp_oidc.discovery_url(idp["issuer"]), what="discovery")
        endpoints = cnapp_oidc.validate_discovery(doc, idp["issuer"])
        with self._lock:
            self._discovery[idp["idp_id"]] = (now, idp["issuer"], endpoints)
        return endpoints

    def _keys(self, idp: dict, endpoints: dict, *, force: bool = False) -> List[dict]:
        now = int(self._now())
        uri = endpoints["jwks_uri"]
        with self._lock:
            hit = self._jwks.get(idp["idp_id"])
        if not force and hit and hit[1] == uri and now - hit[0] < JWKS_TTL_SECONDS:
            return hit[2]
        keys = cnapp_oidc.parse_jwks(self._get_json(uri, what="JWKS"))
        with self._lock:
            self._jwks[idp["idp_id"]] = (now, uri, keys)
        return keys

    def _key_lookup(self, idp: dict, endpoints: dict):
        def lookup(kid: str, alg: str):
            key = cnapp_oidc.select_key(self._keys(idp, endpoints), kid, alg)
            if key is not None:
                return key
            now = int(self._now())
            with self._lock:
                last = self._refetched.get(idp["idp_id"])
                if last is not None and now - last < JWKS_REFETCH_INTERVAL_SECONDS:
                    return None
                self._refetched[idp["idp_id"]] = now
            return cnapp_oidc.select_key(self._keys(idp, endpoints, force=True), kid, alg)
        return lookup

    def _exchange(self, idp: dict, endpoints: dict, code: str, verifier: str) -> str:
        if self.secret_reader is None:
            raise SsoError("idp_secret_unavailable", "no secret store is configured")
        try:
            secret = self.secret_reader(idp["client_secret_ref"])
        except Exception as exc:                               # noqa: BLE001
            raise SsoError("idp_secret_unavailable",
                           f"the client secret could not be read ({type(exc).__name__})")
        if not isinstance(secret, str) or not secret:
            raise SsoError("idp_secret_unavailable", "the client secret is empty")
        form = {"grant_type": "authorization_code", "code": code,
                "redirect_uri": idp["redirect_uri"], "code_verifier": verifier}
        headers = {"Content-Type": "application/x-www-form-urlencoded",
                   "Accept": "application/json"}
        if idp["token_auth_method"] == "client_secret_post":
            form["client_id"] = idp["client_id"]
            form["client_secret"] = secret
        else:
            # RFC 6749 §2.3.1: each half form-urlencoded, then HTTP Basic.
            pair = f"{quote_plus(idp['client_id'])}:{quote_plus(secret)}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        status, _h, body = self._call("POST", endpoints["token_endpoint"], headers=headers,
                                      data=urlencode(form).encode("ascii"))
        if status != 200:
            # The body is the provider's, and may echo what we sent. Only the status is
            # repeated anywhere.
            raise SsoError("token_exchange_failed", f"the token endpoint answered {status}")
        doc = cnapp_oidc.loads_object(body or b"", code="token_exchange_failed")
        id_token = doc.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise SsoError("token_exchange_failed", "the token response holds no ID token")
        return id_token

    def _member_rows(self, username: str) -> List[dict]:
        return self.workspaces.member_rows_of(username)

    def _drop_memberships(self, username: str, mark: str, *, keep: Iterable[str]) -> None:
        keep = set(keep)
        vis = self._visibility()
        for m in self._member_rows(username):
            if m.get("added_by") == mark and m["workspace_id"] not in keep:
                self.workspaces.remove_member(m["workspace_id"], username)
                if vis is not None:
                    # the restriction single sign-on set went with the role it set; one an
                    # administrator set by hand stays
                    vis.clear_restriction(m["workspace_id"], username, only_set_by=mark)

    def _apply_visibility(self, ws: str, username: str, groups: Optional[List[str]],
                          mark: str) -> None:
        """Bring the restriction single sign-on manages in ``ws`` to what the mappings say.
        Written BEFORE the membership, so there is no moment at which the person holds the
        role without the restriction. A restriction an administrator set by hand is not
        ours to change, in either direction."""
        vis = self._visibility()
        if vis is None:
            return
        cur = vis.restriction(ws, username)
        if cur is not None and cur.get("set_by") != mark:
            return
        if groups is None:
            if cur is not None:
                vis.clear_restriction(ws, username, only_set_by=mark)
            return
        # A group deleted since the mapping was saved narrows the view; it never widens it
        # (deleting a group a mapping names is refused, so this is a race, not a path).
        vis.set_restriction(ws, username, vis.known_group_ids(ws, groups), set_by=mark)

    def _policy_depends_on(self, idp_id: str) -> bool:
        if not self.store.get_policy()["sso_required"]:
            return False
        others = [r for r in self.store.list_idps() if r["enabled"] and r["idp_id"] != idp_id]
        return not others

    def _sign_in(self, idp: dict, claims: dict, return_to: str) -> LoginResult:
        idp_id, issuer, subject = idp["idp_id"], idp["issuer"], claims["sub"]
        mark = f"sso:{idp_id}"
        username = sso_username(issuer, subject)
        mappings = self.store.list_mappings(idp_id)
        grants = grants_for(claims, mappings)
        views = visibility_for(claims, mappings)
        existing = self.users.get_user(username)
        if existing is not None and existing.get("password_hash") != \
                cnapp_authn.SSO_PASSWORD_HASH:
            raise SsoError("account_conflict", "a password account holds this name")
        if not grants:
            if existing is not None:
                # Unmapped now: the roles earlier sign-ins gave are withdrawn and live
                # sessions end, so losing the group in the IdP loses access here.
                self._drop_memberships(username, mark, keep=())
                self.users.close_all_sessions(username)
            raise SsoError("groups_overage" if _overage(claims, mappings) else "unmapped",
                           "no mapping matched")
        ident = self.store.get_identity(issuer, subject)
        if ident is not None and ident["username"] != username:
            raise SsoError("account_conflict", "this identity is linked to another account")
        name = _display_name(claims)
        now = int(self._now())
        with self.store.backend.transaction():
            # Re-read inside the transaction: two first sign-ins of one person racing
            # must not both try to create the account.
            current_user = self.users.get_user(username)
            if current_user is None:
                self.users.create_sso_user(username, display_name=name)
            elif current_user.get("password_hash") != cnapp_authn.SSO_PASSWORD_HASH:
                raise SsoError("account_conflict", "a password account holds this name")
            elif current_user.get("status") != "active":
                raise SsoError("account_disabled", "the account is disabled")
            self.store.link_identity(issuer, subject, idp_id, username)
            for ws, role in sorted(grants.items()):
                if self.workspaces.get_workspace(ws) is None:
                    continue                          # deleted since the mapping was made
                current = self.workspaces.member(ws, username)
                if current is not None and current.get("added_by") != mark:
                    continue                          # a grant made by hand: not ours to change
                self._apply_visibility(ws, username, views.get(ws), mark)
                if current is None or current.get("role") != role \
                        or current.get("status") != "active":
                    self.workspaces.add_member(ws, username, role=role, added_by=mark,
                                               now_epoch=now)
            self._drop_memberships(username, mark, keep=grants.keys())
            self.users.note_sso_login(username, display_name=name)
        if not self.workspaces.principal_memberships(username) \
                and not self.workspaces.is_platform_admin(username):
            raise SsoError("unmapped", "every mapped workspace has gone")
        return LoginResult(session_token=self.users.open_session(username),
                           return_to=return_to or "/", username=username)
