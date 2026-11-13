"""A fake OpenID Connect provider for the single sign-on tests.

It mints REAL signed ID tokens with test keys (RSA-2048 and P-256, generated once per
process), serves a discovery document and a JWKS, and runs a token endpoint that checks
client authentication and the PKCE S256 verifier exactly as a provider would. It is a
transport (``http``), so ``cnapp_sso`` talks to it through the same seam it uses for a
real provider, and nothing reaches the network.

It can also misbehave on purpose: sign with ``none`` or with HS256 keyed by its own
public key, name a key it does not publish, rotate keys, go down, or redirect its JWKS.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from typing import Callable, Dict, List, Optional
from urllib.parse import parse_qs, parse_qsl, urlsplit

from cryptography.hazmat.primitives import hashes, hmac as chmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

ISSUER = "https://idp.example.test/oauth2/default"
CLIENT_ID = "overwatch-hub"
CLIENT_SECRET = "s3cret-client-value"
REDIRECT_URI = "https://overwatch.example.test/api/auth/sso/okta/callback"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _int_b64(n: int) -> str:
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


_KEYS: Dict[str, object] = {}


def rsa_key(name: str = "rsa", bits: int = 2048):
    if name not in _KEYS:
        _KEYS[name] = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return _KEYS[name]


def ec_key(name: str = "ec"):
    if name not in _KEYS:
        _KEYS[name] = ec.generate_private_key(ec.SECP256R1())
    return _KEYS[name]


def rsa_jwk(key, kid: str, **extra) -> dict:
    n = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": _int_b64(n.n), "e": _int_b64(n.e), **extra}


def ec_jwk(key, kid: str, **extra) -> dict:
    n = key.public_key().public_numbers()
    return {"kty": "EC", "kid": kid, "use": "sig", "alg": "ES256", "crv": "P-256",
            "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big")), **extra}


def sign(header: dict, claims: dict, *, key=None, alg: Optional[str] = None,
         raw_signature: Optional[bytes] = None) -> str:
    """A compact JWS. ``alg`` defaults to the header's; ``key`` is an RSA/EC private key,
    or bytes for HS256."""
    alg = alg or header.get("alg")
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode()
    if raw_signature is not None:
        sig = raw_signature
    elif alg == "RS256":
        sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        r, s = utils.decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg == "HS256":
        mac = chmac.HMAC(key, hashes.SHA256())
        mac.update(signing_input)
        sig = mac.finalize()
    elif str(alg).lower() == "none":
        sig = b""
    else:
        raise ValueError(alg)
    return f"{h}.{p}.{b64(sig)}"


def public_pem(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


class FakeIdp:
    """An identity provider at ``issuer``. ``http`` is the transport seam."""

    def __init__(self, *, issuer: str = ISSUER, client_id: str = CLIENT_ID,
                 client_secret: str = CLIENT_SECRET, now: Optional[Callable[[], int]] = None,
                 auth_method: str = "client_secret_basic"):
        self.issuer = issuer
        self.client_id = client_id
        self.client_secret = client_secret
        self.auth_method = auth_method
        self.now = now or (lambda: int(time.time()))
        base = issuer.rstrip("/")
        self.discovery = {
            "issuer": issuer,
            "authorization_endpoint": base + "/v1/authorize",
            "token_endpoint": base + "/v1/token",
            "jwks_uri": base + "/v1/keys",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["RS256", "ES256"],
        }
        self.keys: List[dict] = [rsa_jwk(rsa_key(), "rsa-1"), ec_jwk(ec_key(), "ec-1")]
        self.signers = {"rsa-1": rsa_key(), "ec-1": ec_key()}
        self.calls: List[tuple] = []
        self.codes: Dict[str, dict] = {}
        self.down = False
        self.token_status = 200
        self.jwks_status = 200

    # ── the transport seam ──────────────────────────────────────────────────
    def http(self, method, url, *, headers=None, data=None, max_bytes=None, timeout=None):
        self.calls.append((method, url))
        if self.down:
            raise OSError("connection refused")
        if method == "GET" and url == self.issuer.rstrip("/") + "/.well-known/openid-configuration":
            return 200, {}, json.dumps(self.discovery).encode()
        if method == "GET" and url == self.discovery["jwks_uri"]:
            if self.jwks_status != 200:
                return self.jwks_status, {"location": "https://elsewhere.example.test/k"}, b""
            return 200, {}, json.dumps({"keys": self.keys}).encode()
        if method == "POST" and url == self.discovery["token_endpoint"]:
            return self._token(headers or {}, data or b"")
        return 404, {}, b"{}"

    def fetches(self, url_suffix: str) -> int:
        return sum(1 for _, u in self.calls if u.endswith(url_suffix))

    # ── the browser leg: what the provider does at its authorize endpoint ────
    def authorize(self, auth_url: str, *, claims: Optional[dict] = None, drop: tuple = (),
                  kid: str = "rsa-1", alg: str = "RS256", header: Optional[dict] = None,
                  token: Optional[str] = None, nonce: Optional[str] = None) -> str:
        q = dict(parse_qsl(urlsplit(auth_url).query))
        assert urlsplit(auth_url)._replace(query="").geturl() == \
            self.discovery["authorization_endpoint"]
        assert q["response_type"] == "code" and q["client_id"] == self.client_id
        assert q["code_challenge_method"] == "S256" and "openid" in q["scope"].split()
        code = secrets.token_urlsafe(24)
        self.codes[code] = {"challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"],
                            "nonce": nonce if nonce is not None else q["nonce"],
                            "claims": claims or {}, "drop": drop, "kid": kid, "alg": alg,
                            "header": header, "token": token, "used": False}
        return code

    def id_token(self, *, nonce: str, claims: Optional[dict] = None, drop: tuple = (),
                 kid: str = "rsa-1", alg: str = "RS256", header: Optional[dict] = None) -> str:
        now = self.now()
        body = {"iss": self.issuer, "aud": self.client_id, "sub": "00uAlice",
                "iat": now, "exp": now + 300, "nonce": nonce,
                "name": "Alice Example", "email": "alice@corp.example",
                "email_verified": True, "groups": ["ow-admins"]}
        body.update(claims or {})
        for k in drop:
            body.pop(k, None)
        hdr = header if header is not None else {"alg": alg, "kid": kid, "typ": "JWT"}
        return sign(hdr, body, key=self.signers.get(kid), alg=hdr.get("alg"))

    def _token(self, headers: dict, data: bytes):
        form = {k: v[0] for k, v in parse_qs(data.decode()).items()}
        auth = headers.get("Authorization", "")
        if auth.startswith("Basic "):
            cid, _, sec = base64.b64decode(auth[6:]).decode().partition(":")
        else:
            cid, sec = form.get("client_id", ""), form.get("client_secret", "")
        from urllib.parse import unquote_plus
        if unquote_plus(cid) != self.client_id or unquote_plus(sec) != self.client_secret:
            return 401, {}, b'{"error":"invalid_client"}'
        if self.token_status != 200:
            return self.token_status, {}, b'{"error":"server_error"}'
        grant = self.codes.get(form.get("code", ""))
        if grant is None or grant["used"] or form.get("grant_type") != "authorization_code":
            return 400, {}, b'{"error":"invalid_grant"}'
        grant["used"] = True
        verifier = form.get("code_verifier", "")
        if b64(hashlib.sha256(verifier.encode()).digest()) != grant["challenge"]:
            return 400, {}, b'{"error":"invalid_grant","error_description":"PKCE"}'
        if form.get("redirect_uri") != grant["redirect_uri"]:
            return 400, {}, b'{"error":"invalid_grant"}'
        token = grant["token"] or self.id_token(nonce=grant["nonce"], claims=grant["claims"],
                                                 drop=grant["drop"], kid=grant["kid"],
                                                 alg=grant["alg"], header=grant["header"])
        return 200, {}, json.dumps({"access_token": "at-" + secrets.token_hex(8),
                                    "token_type": "Bearer", "id_token": token}).encode()
