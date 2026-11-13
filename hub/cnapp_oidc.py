"""
cnapp_oidc.py — the OpenID Connect and JOSE checks single sign-on rests on. Pure: no I/O,
no clock, no storage. ``cnapp_sso`` fetches the documents and calls these.

────────────────────────────────────────────────────────────────────────────────
WHAT AN ID TOKEN MUST PROVE BEFORE ANYONE IS SIGNED IN
────────────────────────────────────────────────────────────────────────────────
An ID token is a claim by the customer's identity provider about who is at the
browser. Every check below closes a way to forge or replay that claim:

  * **The algorithm is ours to choose, never the token's.** The header's ``alg`` must
    be one the identity provider's configuration allows, from RS256 and ES256. ``none``
    is refused, and so is every HMAC algorithm: an ``HS256`` token "signed" with the
    provider's PUBLIC key (which anyone can download) would otherwise verify against
    that same public key (algorithm confusion).
  * **The key comes from the provider's JWKS, never from the token.** A token naming its
    own key (``jwk``, ``jku``, ``x5u``, ``x5c``) is refused outright, so the signer cannot
    supply the key it is checked against. The JWKS key must also agree with the header:
    same ``kid``, an RSA key for RS256 (at least 2048 bits), a P-256 key for ES256, and
    no ``use``/``alg``/``key_ops`` that says otherwise.
  * **The signature is verified by a vetted library.** ``cryptography`` (already in the
    hub's wheelhouse as a pinned dependency of azure-identity, msal and google-auth)
    does RSA PKCS#1 v1.5 and ECDSA. Nothing here parses a signature by hand. ES256's
    raw ``r||s`` must be exactly 64 bytes with both halves in range before it is
    re-encoded for the library.
  * **The token is for us, from them, now.** ``iss`` equals the configured issuer
    exactly; ``aud`` contains our client id, and when it names several audiences ``azp``
    must be present and be us; ``exp``, ``iat`` and ``nbf`` are checked against the
    caller's clock with a bounded skew, and a token issued too long ago is refused.
  * **The token is for THIS sign-in.** ``nonce`` must equal the value derived for this
    browser's flow, so a token captured from another flow cannot be replayed into it.
  * **An access token is not an ID token.** A ``typ`` other than ``JWT`` (``at+jwt``, for
    one) is refused, so a token minted for an API cannot be presented as a login.

Parsing is strict: canonical base64url only (no padding, no stray bits), JSON objects
only, duplicate keys refused (a duplicate ``sub`` read one way by the verifier and
another way by the consumer is a classic parser-differential forgery), no NaN.

Every failure raises ``OidcError`` with a CODE from a fixed vocabulary and a detail
that never contains a token, a code, a secret or any value taken from the token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
from typing import Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

#: The signature algorithms this hub can verify. An identity provider's configuration
#: chooses a non-empty subset; RS256 is what Okta, Entra ID, Auth0 and Google sign with.
SUPPORTED_ALGS = ("RS256", "ES256")
DEFAULT_ALGS = ("RS256",)

MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192          # bounds the cost of one verification
MAX_TOKEN_CHARS = 64 * 1024  # an Entra token with many groups is large, never this large
DEFAULT_SKEW_SECONDS = 120
MAX_SKEW_SECONDS = 300
#: An ID token is minted by the token endpoint moments before we read it. One issued
#: longer ago than this is a replay of an old token, not a fresh sign-in.
MAX_TOKEN_AGE_SECONDS = 600

#: Header members that carry or point at a key. The key must come from the provider's
#: JWKS, which this hub fetched itself, so a token naming its own is refused.
_KEY_BEARING_HEADERS = ("jwk", "jku", "x5u", "x5c")

#: The order of the P-256 group (FIPS 186-4, D.1.2.3); ES256 r and s must lie in [1, n).
_P256_N = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_PRINTABLE = re.compile(r"[\x21-\x7e]+")


class OidcError(Exception):
    """A sign-in step failed. ``code`` is from a fixed vocabulary the console renders;
    ``detail`` is for an administrator and never carries token or secret material."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# ── encoding ─────────────────────────────────────────────────────────────────

def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Canonical base64url, as JWS requires (RFC 7515 §2): no padding, no characters
    outside the alphabet, and no non-zero trailing bits. Re-encoding must give back the
    input, which refuses the malleable spellings a lenient decoder accepts."""
    if not isinstance(text, str) or not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise OidcError("token_invalid", "malformed base64url segment")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64url_encode(raw) != text:
        raise OidcError("token_invalid", "non-canonical base64url segment")
    return raw


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise OidcError("token_invalid", "duplicate JSON member")
        out[key] = value
    return out


def _refuse_constant(name):
    raise OidcError("token_invalid", "non-finite number")


def loads_object(raw: bytes, *, code: str = "token_invalid") -> dict:
    """A JSON object, strictly: UTF-8, no duplicate members, no NaN/Infinity."""
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates,
                         parse_constant=_refuse_constant)
    except OidcError as exc:
        raise OidcError(code, exc.detail)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise OidcError(code, "not a JSON document")
    if not isinstance(doc, dict):
        raise OidcError(code, "not a JSON object")
    return doc


# ── PKCE, state and nonce ────────────────────────────────────────────────────

def derive(binding: str, state: str, label: str) -> str:
    """A per-flow value derived from the browser's binding token and the state.

    The PKCE verifier and the nonce are derived rather than stored: the database holds
    only fingerprints of the state and the binding, so a copy of it lets nobody finish
    a sign-in in progress. 43 base64url characters, which is a valid PKCE verifier
    (RFC 7636 §4.1) and a nonce with 256 bits behind it."""
    mac = hmac.new(binding.encode("utf-8"), f"{label}\x00{state}".encode("utf-8"),
                   hashlib.sha256)
    return b64url_encode(mac.digest())


def pkce_challenge(verifier: str) -> str:
    """S256 (RFC 7636 §4.2). Plain is never offered."""
    return b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())


def fingerprint(value: str) -> str:
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


# ── URLs ─────────────────────────────────────────────────────────────────────

def https_url(value, *, what: str, code: str = "config_invalid") -> str:
    """An absolute https URL with a host and no credentials or fragment."""
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise OidcError(code, f"{what} must be an https URL")
    if not _PRINTABLE.fullmatch(value):
        raise OidcError(code, f"{what} contains whitespace or control characters")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname:
        raise OidcError(code, f"{what} must be an https URL with a host")
    if parts.username is not None or parts.password is not None:
        raise OidcError(code, f"{what} must not carry credentials")
    if parts.fragment:
        raise OidcError(code, f"{what} must not carry a fragment")
    try:
        parts.port
    except ValueError:
        raise OidcError(code, f"{what} has an invalid port")
    return value


def validate_issuer(value) -> str:
    """The issuer identifier (OIDC Discovery §2): https, no query, no fragment."""
    url = https_url(value, what="issuer")
    if urlsplit(url).query:
        raise OidcError("config_invalid", "issuer must not carry a query")
    return url


def discovery_url(issuer: str) -> str:
    return issuer.rstrip("/") + "/.well-known/openid-configuration"


def safe_return_to(value) -> str:
    """Where the browser may go after signing in: a path on THIS site, never anywhere else.

    Only an absolute path of printable ASCII is accepted. ``//evil.example`` (a
    protocol-relative URL), ``/\\evil.example`` (browsers read a backslash as a slash),
    anything with a scheme or a host, whitespace and control characters all fall back
    to ``/``. So do the API itself and the login page: neither is somewhere a sign-in
    should land."""
    if not isinstance(value, str) or not value or len(value) > 512:
        return "/"
    if not _PRINTABLE.fullmatch(value) or "\\" in value:
        return "/"
    if not value.startswith("/") or value.startswith("//"):
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return "/"
    path = parts.path or "/"
    if path == "/api" or path.startswith("/api/") or path == "/login" \
            or path.startswith("/login/"):
        return "/"
    return urlunsplit(("", "", path, parts.query, ""))


_AUTHZ_PARAMS = ("response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
                 "code_challenge", "code_challenge_method")


def authorization_url(endpoint: str, params: Dict[str, str]) -> str:
    """The authorization request (OIDC Core §3.1.2.1). An endpoint that already carries
    one of our parameters is refused rather than silently overridden or duplicated."""
    parts = urlsplit(endpoint)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    if any(k in _AUTHZ_PARAMS for k, _ in existing):
        raise OidcError("idp_misconfigured",
                        "the authorization endpoint already carries an OIDC parameter")
    query = urlencode(existing + list(params.items()))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


# ── discovery and JWKS documents ─────────────────────────────────────────────

def validate_discovery(doc: dict, issuer: str) -> Dict[str, str]:
    """The three endpoints this hub uses, from a discovery document whose ``issuer`` is
    exactly the configured one (OIDC Discovery §4.3 — a document naming a different
    issuer is how one provider would impersonate another)."""
    if not isinstance(doc, dict) or doc.get("issuer") != issuer:
        raise OidcError("idp_misconfigured",
                        "the discovery document names a different issuer")
    out = {}
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        out[key] = https_url(doc.get(key), what=key, code="idp_misconfigured")
    types = doc.get("response_types_supported")
    if isinstance(types, list) and "code" not in types:
        raise OidcError("idp_misconfigured",
                        "the provider does not support the authorization-code flow")
    methods = doc.get("code_challenge_methods_supported")
    if isinstance(methods, list) and "S256" not in methods:
        raise OidcError("idp_misconfigured", "the provider does not support PKCE S256")
    return out


def parse_jwks(doc: dict) -> List[dict]:
    """The key list of a JWKS document. Keys are judged when one is selected, not here,
    so one odd key in the set does not disable the provider."""
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list):
        raise OidcError("idp_misconfigured", "the JWKS document has no key list")
    return [k for k in keys if isinstance(k, dict)]


# ── the JWS ──────────────────────────────────────────────────────────────────

def parse_jws(token) -> Tuple[dict, dict, bytes, bytes]:
    """(header, payload, signing input, signature) of a compact JWS."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
        raise OidcError("token_invalid", "missing or oversized ID token")
    parts = token.split(".")
    if len(parts) != 3:
        raise OidcError("token_invalid", "an ID token has exactly three segments")
    header = loads_object(b64url_decode(parts[0]))
    payload = loads_object(b64url_decode(parts[1]))
    signature = b64url_decode(parts[2])
    return header, payload, f"{parts[0]}.{parts[1]}".encode("ascii"), signature


def check_header(header: dict, allowed_algs: Iterable[str]) -> Tuple[str, str]:
    """(alg, kid), or OidcError. The algorithm is checked against OUR allowlist before any
    key is touched, so ``none`` and every HMAC variant never reach verification."""
    alg = header.get("alg")
    allowed = tuple(a for a in allowed_algs if a in SUPPORTED_ALGS)
    if not isinstance(alg, str) or alg not in allowed:
        raise OidcError("token_invalid", "signature algorithm refused")
    if "crit" in header:
        raise OidcError("token_invalid", "critical header extensions are not supported")
    if any(k in header for k in _KEY_BEARING_HEADERS):
        raise OidcError("token_invalid", "the token names its own key")
    typ = header.get("typ")
    if typ is not None and (not isinstance(typ, str) or typ.upper() != "JWT"):
        raise OidcError("token_invalid", "not an ID token")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid or len(kid) > 256:
        raise OidcError("token_invalid", "the token names no key id")
    return alg, kid


def select_key(keys: List[dict], kid: str, alg: str) -> Optional[dict]:
    """The one JWKS key with this ``kid`` that may verify ``alg``; None when absent.

    Two keys sharing a kid are ambiguous and refused. A key whose ``use``, ``alg``,
    ``key_ops`` or type contradicts the header is refused, never skipped to another."""
    matches = [k for k in keys if k.get("kid") == kid]
    if not matches:
        return None
    if len(matches) > 1:
        raise OidcError("idp_misconfigured", "the JWKS holds two keys with one key id")
    key = matches[0]
    if key.get("use") not in (None, "sig"):
        raise OidcError("token_invalid", "the key is not a signing key")
    ops = key.get("key_ops")
    if ops is not None and (not isinstance(ops, list) or "verify" not in ops):
        raise OidcError("token_invalid", "the key may not verify")
    if key.get("alg") not in (None, alg):
        raise OidcError("token_invalid", "the key is for another algorithm")
    want = {"RS256": "RSA", "ES256": "EC"}[alg]
    if key.get("kty") != want:
        raise OidcError("token_invalid", "the key type does not match the algorithm")
    return key


def _b64_int(value, what: str) -> int:
    if not isinstance(value, str) or not value:
        raise OidcError("token_invalid", f"the key has no {what}")
    return int.from_bytes(b64url_decode(value), "big")


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    except Exception:                                          # noqa: BLE001
        raise OidcError("crypto_unavailable",
                        "the cryptography package is not installed; SSO cannot verify "
                        "signatures and refuses every sign-in")
    return InvalidSignature, hashes, ec, padding, rsa, utils


def verify_signature(alg: str, key: dict, signing_input: bytes, signature: bytes) -> None:
    """Verify with the vetted library. Raises OidcError on any failure."""
    InvalidSignature, hashes, ec, padding, rsa, utils = _crypto()
    try:
        if alg == "RS256":
            n, e = _b64_int(key.get("n"), "modulus"), _b64_int(key.get("e"), "exponent")
            if not MIN_RSA_BITS <= n.bit_length() <= MAX_RSA_BITS:
                raise OidcError("token_invalid", "the RSA key size is outside 2048-8192 bits")
            if e < 3 or e % 2 == 0 or e.bit_length() > 32:
                raise OidcError("token_invalid", "the RSA exponent is not acceptable")
            public = rsa.RSAPublicNumbers(e, n).public_key()
            public.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return
        if alg == "ES256":
            if key.get("crv") != "P-256":
                raise OidcError("token_invalid", "ES256 needs a P-256 key")
            x, y = b64url_decode(key.get("x") or ""), b64url_decode(key.get("y") or "")
            if len(x) != 32 or len(y) != 32:
                raise OidcError("token_invalid", "malformed P-256 key")
            public = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), b"\x04" + x + y)            # refuses a point off the curve
            if len(signature) != 64:
                raise OidcError("token_invalid", "an ES256 signature is 64 bytes")
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            if not (0 < r < _P256_N and 0 < s < _P256_N):
                raise OidcError("token_invalid", "ES256 signature out of range")
            public.verify(utils.encode_dss_signature(r, s), signing_input,
                          ec.ECDSA(hashes.SHA256()))
            return
    except OidcError:
        raise
    except InvalidSignature:
        raise OidcError("token_invalid", "bad signature")
    except (ValueError, TypeError):
        raise OidcError("token_invalid", "unusable key or signature")
    raise OidcError("token_invalid", "signature algorithm refused")


# ── claims ───────────────────────────────────────────────────────────────────

def _number(value) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) else None


def check_claims(claims: dict, *, issuer: str, client_id: str, nonce: str, now: int,
                 skew: int = DEFAULT_SKEW_SECONDS,
                 max_age: int = MAX_TOKEN_AGE_SECONDS) -> dict:
    """OIDC Core §3.1.3.7, against an injected clock. Returns the claims."""
    skew = max(0, min(int(skew), MAX_SKEW_SECONDS))
    if claims.get("iss") != issuer:
        raise OidcError("token_invalid", "issued by another issuer")
    aud = claims.get("aud")
    audiences = [aud] if isinstance(aud, str) else aud
    if not isinstance(audiences, list) or not audiences \
            or not all(isinstance(a, str) for a in audiences):
        raise OidcError("token_invalid", "no audience")
    if client_id not in audiences:
        raise OidcError("token_invalid", "issued for another client")
    if len(audiences) > 1 and claims.get("azp") != client_id:
        raise OidcError("token_invalid", "several audiences and we are not the authorized party")
    if "azp" in claims and claims.get("azp") != client_id:
        raise OidcError("token_invalid", "authorized party is another client")
    exp, iat = _number(claims.get("exp")), _number(claims.get("iat"))
    if exp is None or iat is None:
        raise OidcError("token_invalid", "exp and iat are required numbers")
    if now >= exp + skew:
        raise OidcError("token_invalid", "expired")
    if iat > now + skew:
        raise OidcError("token_invalid", "issued in the future")
    if now - iat > max_age + skew:
        raise OidcError("token_invalid", "issued too long ago")
    if "nbf" in claims:
        nbf = _number(claims.get("nbf"))
        if nbf is None or nbf > now + skew:
            raise OidcError("token_invalid", "not yet valid")
    got = claims.get("nonce")
    if not isinstance(got, str) or not nonce \
            or not hmac.compare_digest(got.encode("utf-8"), nonce.encode("utf-8")):
        raise OidcError("token_invalid", "nonce does not match this sign-in")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not _PRINTABLE.fullmatch(sub) or len(sub) > 255:
        raise OidcError("token_invalid", "no usable subject")
    return claims


def verify_id_token(token, *, key_for: Callable[[str, str], Optional[dict]], issuer: str,
                    client_id: str, nonce: str, now: int, allowed_algs: Iterable[str],
                    skew: int = DEFAULT_SKEW_SECONDS) -> dict:
    """The whole check, in the order that never lets an attacker-chosen value reach a
    key: parse, judge the header against our allowlist, fetch OUR key for its kid, verify,
    then the claims. ``key_for(kid, alg)`` returns the JWKS key or None (and may refetch
    the JWKS once, rate-limited, for a key it has not seen)."""
    header, payload, signing_input, signature = parse_jws(token)
    alg, kid = check_header(header, allowed_algs)
    key = key_for(kid, alg)
    if key is None:
        raise OidcError("token_invalid", "signed with a key this provider does not publish")
    verify_signature(alg, key, signing_input, signature)
    return check_claims(payload, issuer=issuer, client_id=client_id, nonce=nonce,
                        now=now, skew=skew)
