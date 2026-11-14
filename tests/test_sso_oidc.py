"""P0.3: the OpenID Connect / JOSE checks single sign-on rests on (``hub/cnapp_oidc.py``).

Each test is one way an ID token could be forged, replayed or misread, and the check that
refuses it. Tokens are real: RSA-2048 and P-256 signatures from ``tests/_fake_idp.py``.
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("cryptography")

import _fake_idp as F                                                         # noqa: E402
from hub import cnapp_oidc as O                                               # noqa: E402

NOW = 1_800_000_000
NONCE = "n-0S6_WzA2Mj"


def _claims(**over):
    c = {"iss": F.ISSUER, "aud": F.CLIENT_ID, "sub": "00uAlice", "iat": NOW, "exp": NOW + 300,
         "nonce": NONCE}
    c.update(over)
    return c


def _keys():
    return [F.rsa_jwk(F.rsa_key(), "rsa-1"), F.ec_jwk(F.ec_key(), "ec-1")]


def _lookup(keys=None):
    keys = _keys() if keys is None else keys
    return lambda kid, alg: O.select_key(keys, kid, alg)


def _verify(token, *, algs=("RS256", "ES256"), keys=None, now=NOW, nonce=NONCE, skew=120,
            client_id=F.CLIENT_ID):
    return O.verify_id_token(token, key_for=_lookup(keys), issuer=F.ISSUER, client_id=client_id,
                             nonce=nonce, now=now, allowed_algs=algs, skew=skew)


def _rs(claims=None, **hdr):
    header = {"alg": "RS256", "kid": "rsa-1", "typ": "JWT", **hdr}
    return F.sign(header, claims or _claims(), key=F.rsa_key())


def _refused(token, **kw):
    with pytest.raises(O.OidcError) as exc:
        _verify(token, **kw)
    assert exc.value.code == "token_invalid"
    return exc.value


# ── what verifies ────────────────────────────────────────────────────────────

def test_a_good_rs256_token_verifies():
    assert _verify(_rs())["sub"] == "00uAlice"


def test_a_good_es256_token_verifies():
    tok = F.sign({"alg": "ES256", "kid": "ec-1"}, _claims(), key=F.ec_key())
    assert _verify(tok)["sub"] == "00uAlice"


# ── algorithm confusion ──────────────────────────────────────────────────────

def test_alg_none_is_refused():
    tok = F.sign({"alg": "none", "kid": "rsa-1"}, _claims())
    _refused(tok)
    _refused(F.sign({"alg": "None", "kid": "rsa-1"}, _claims()))


def test_hs256_keyed_with_the_providers_public_key_is_refused():
    """The classic confusion: the public key is public, so an HMAC "signed" with it would
    verify against it if the token chose the algorithm."""
    pem = F.public_pem(F.rsa_key())
    for secret in (pem, json.dumps(_keys()[0]).encode()):
        _refused(F.sign({"alg": "HS256", "kid": "rsa-1"}, _claims(), key=secret))


def test_an_algorithm_the_provider_is_not_configured_for_is_refused():
    tok = F.sign({"alg": "ES256", "kid": "ec-1"}, _claims(), key=F.ec_key())
    _refused(tok, algs=("RS256",))


def test_an_rs256_header_naming_an_ec_key_is_refused():
    tok = F.sign({"alg": "RS256", "kid": "ec-1"}, _claims(), key=F.rsa_key())
    _refused(tok)


def test_a_jwk_whose_alg_or_use_disagrees_is_refused():
    for extra in ({"alg": "RS512"}, {"use": "enc"}, {"key_ops": ["encrypt"]}):
        keys = [F.rsa_jwk(F.rsa_key(), "rsa-1", **extra)]
        _refused(_rs(), keys=keys)


def test_two_keys_with_one_kid_are_ambiguous_and_refused():
    keys = [F.rsa_jwk(F.rsa_key(), "rsa-1"), F.rsa_jwk(F.rsa_key("other"), "rsa-1")]
    with pytest.raises(O.OidcError):
        _verify(_rs(), keys=keys)


def test_an_rsa_key_under_2048_bits_is_refused():
    small = F.rsa_key("small", bits=1024)
    tok = F.sign({"alg": "RS256", "kid": "s"}, _claims(), key=small)
    _refused(tok, keys=[F.rsa_jwk(small, "s")])


def test_a_token_naming_its_own_key_is_refused():
    jwk = _keys()[0]
    for hdr in ({"jwk": jwk}, {"jku": "https://evil.example.test/k"},
                {"x5u": "https://evil.example.test/c"}, {"x5c": ["MIIB"]}):
        _refused(_rs(**hdr))


def test_crit_and_a_non_id_token_typ_are_refused():
    _refused(_rs(crit=["exp"]))
    _refused(_rs(typ="at+jwt"))                    # an access token presented as a login


def test_a_token_without_a_kid_is_refused():
    tok = F.sign({"alg": "RS256", "typ": "JWT"}, _claims(), key=F.rsa_key())
    _refused(tok)


def test_a_key_the_provider_does_not_publish_is_refused():
    tok = F.sign({"alg": "RS256", "kid": "rsa-9"}, _claims(), key=F.rsa_key())
    _refused(tok)


def test_an_es256_signature_in_der_form_is_refused():
    """ES256 is raw r||s (64 bytes). A DER signature is a different encoding, and
    accepting both is a malleability the spec does not allow."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    hdr = F.b64(json.dumps({"alg": "ES256", "kid": "ec-1"}).encode())
    pay = F.b64(json.dumps(_claims()).encode())
    der = F.ec_key().sign(f"{hdr}.{pay}".encode(), ec.ECDSA(hashes.SHA256()))
    _refused(f"{hdr}.{pay}.{F.b64(der)}")


# ── tampering and parsing ────────────────────────────────────────────────────

def test_a_tampered_payload_fails_the_signature():
    tok = _rs()
    h, _p, s = tok.split(".")
    forged = F.b64(json.dumps(_claims(sub="00uMallory")).encode())
    _refused(f"{h}.{forged}.{s}")


def test_duplicate_json_members_are_refused():
    """A parser that keeps the first ``sub`` and one that keeps the last disagree about
    who signed in. Refusing duplicates removes the disagreement."""
    hdr = F.b64(b'{"alg":"RS256","kid":"rsa-1"}')
    raw = json.dumps(_claims())[:-1] + ',"sub":"00uMallory"}'
    pay = F.b64(raw.encode())
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    sig = F.rsa_key().sign(f"{hdr}.{pay}".encode(), padding.PKCS1v15(), hashes.SHA256())
    _refused(f"{hdr}.{pay}.{F.b64(sig)}")


def test_non_canonical_base64_is_refused():
    tok = _rs()
    h, p, s = tok.split(".")
    for bad in (f"{h}=.{p}.{s}", f"{h}.{p}.{s}==", f"{h}.{p}+.{s}", f"{h}.{p}", "a.b.c.d"):
        with pytest.raises(O.OidcError):
            _verify(bad)


def test_an_oversized_token_is_refused_before_parsing():
    with pytest.raises(O.OidcError):
        _verify("a" * (O.MAX_TOKEN_CHARS + 1))


# ── claims ───────────────────────────────────────────────────────────────────

def test_wrong_issuer_is_refused():
    _refused(_rs(_claims(iss="https://idp.example.test/oauth2/other")))
    _refused(_rs(_claims(iss=F.ISSUER + "/")))     # exact match, not a prefix


def test_wrong_audience_is_refused():
    _refused(_rs(_claims(aud="someone-else")))
    _refused(_rs(_claims(aud=[])))


def test_several_audiences_need_us_as_the_authorized_party():
    _refused(_rs(_claims(aud=[F.CLIENT_ID, "other-app"])))
    _refused(_rs(_claims(aud=[F.CLIENT_ID, "other-app"], azp="other-app")))
    assert _verify(_rs(_claims(aud=[F.CLIENT_ID, "other-app"], azp=F.CLIENT_ID)))
    _refused(_rs(_claims(azp="other-app")))        # a lone azp naming someone else


def test_an_expired_token_is_refused_within_a_bounded_skew():
    assert _verify(_rs(_claims(exp=NOW - 100, iat=NOW - 400)), skew=120)
    _refused(_rs(_claims(exp=NOW - 130, iat=NOW - 400)), skew=120)


def test_the_skew_cannot_be_configured_past_its_ceiling():
    """A skew of a day would make every expired token valid for a day."""
    _refused(_rs(_claims(exp=NOW - 400, iat=NOW - 500)), skew=86_400)


def test_iat_in_the_future_or_too_long_ago_and_nbf_in_the_future_are_refused():
    _refused(_rs(_claims(iat=NOW + 600, exp=NOW + 900)))
    _refused(_rs(_claims(iat=NOW - 3600, exp=NOW + 300)))
    _refused(_rs(_claims(nbf=NOW + 600)))


def test_a_boolean_or_string_time_is_refused():
    _refused(_rs(_claims(exp=True)))
    _refused(_rs(_claims(exp=str(NOW + 300))))


def test_a_nonce_from_another_sign_in_is_refused():
    _refused(_rs(_claims(nonce="someone-elses-nonce")))
    _refused(_rs(_claims()), nonce="")
    _refused(_rs({k: v for k, v in _claims().items() if k != "nonce"}))


def test_a_missing_or_unprintable_subject_is_refused():
    _refused(_rs({k: v for k, v in _claims().items() if k != "sub"}))
    _refused(_rs(_claims(sub="a b")))
    _refused(_rs(_claims(sub="")))


# ── PKCE, discovery, URLs ────────────────────────────────────────────────────

def test_pkce_s256_matches_rfc_7636_appendix_b():
    assert O.pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == \
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_derived_values_are_valid_pkce_verifiers_and_differ_by_label_and_binding():
    v = O.derive("binding", "state", "pkce")
    assert len(v) == 43 and O.b64url_decode(v)
    assert v != O.derive("binding", "state", "nonce")
    assert v != O.derive("other", "state", "pkce")


def test_a_discovery_document_naming_another_issuer_is_refused():
    doc = dict(F.FakeIdp().discovery, issuer="https://evil.example.test")
    with pytest.raises(O.OidcError) as exc:
        O.validate_discovery(doc, F.ISSUER)
    assert exc.value.code == "idp_misconfigured"


def test_discovery_endpoints_must_be_https_and_pkce_capable():
    base = F.FakeIdp().discovery
    assert O.validate_discovery(base, F.ISSUER)["jwks_uri"].endswith("/keys")
    for bad in ({"jwks_uri": "http://idp.example.test/keys"},
                {"token_endpoint": "https://user:pw@idp.example.test/t"},
                {"code_challenge_methods_supported": ["plain"]},
                {"response_types_supported": ["token"]}):
        with pytest.raises(O.OidcError):
            O.validate_discovery(dict(base, **bad), F.ISSUER)


def test_an_authorization_endpoint_carrying_our_parameters_is_refused():
    with pytest.raises(O.OidcError):
        O.authorization_url("https://idp.example.test/authorize?state=fixed", {"state": "x"})
    url = O.authorization_url("https://idp.example.test/authorize?tenant=t1", {"state": "x"})
    assert url == "https://idp.example.test/authorize?tenant=t1&state=x"


@pytest.mark.parametrize("value", [
    "//evil.example", "/\\evil.example", "\\\\evil.example", "https://evil.example/",
    "javascript:alert(1)", "evil.example", "/\tevil", "/ok\nSet-Cookie:x", "/api/admin/sso/idps",
    "/api", "/login", "/login?next=//evil", "", None, 42, "/" + "a" * 600, "/café",
])
def test_return_to_never_leaves_the_console(value):
    assert O.safe_return_to(value) == "/"


def test_return_to_keeps_a_console_path_and_its_query():
    assert O.safe_return_to("/findings?severity=HIGH") == "/findings?severity=HIGH"
    assert O.safe_return_to("/attack-paths#frag") == "/attack-paths"


def test_issuer_must_be_https_without_query_or_credentials():
    assert O.validate_issuer(F.ISSUER) == F.ISSUER
    for bad in ("http://idp.example.test", "https://idp.example.test/?x=1",
                "https://u:p@idp.example.test", "https://", "idp.example.test", ""):
        with pytest.raises(O.OidcError):
            O.validate_issuer(bad)
