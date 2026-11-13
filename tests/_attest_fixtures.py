"""Signing helpers for the attestation tests (P1.8). Keys are made here and never leave
the test process; nothing is fetched."""
from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

from engine import cnapp_attest

REPO_URI = "git+https://github.com/acme/api@refs/heads/main"
REPO = "github.com/acme/api"
COMMIT = "a" * 40
COMMIT2 = "b" * 40
DIGEST = "sha256:" + "1" * 64
DIGEST2 = "sha256:" + "2" * 64
BUILDER = "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.0.0"


def pem(priv) -> str:
    return priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def ed_key(seed: bytes = b""):
    if seed:
        return ed25519.Ed25519PrivateKey.from_private_bytes(seed.ljust(32, b"\0")[:32])
    return ed25519.Ed25519PrivateKey.generate()


def rsa_key(bits: int = 2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def trust(*entries) -> cnapp_attest.TrustRoot:
    return cnapp_attest.TrustRoot.from_config({"keys": list(entries)})


def key_entry(priv, name="ci", **extra) -> dict:
    return dict({"name": name, "public_key_pem": pem(priv)}, **extra)


def statement_v02(subjects=((DIGEST, "ghcr.io/acme/api"),), *, commit=COMMIT,
                  repo_uri=REPO_URI, builder=BUILDER, materials=None) -> dict:
    mats = materials if materials is not None else [
        {"uri": repo_uri, "digest": {"sha1": commit}}]
    return {"_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://slsa.dev/provenance/v0.2",
            "subject": [{"name": n, "digest": {"sha256": d.split(":", 1)[1]}}
                        for d, n in subjects],
            "predicate": {"builder": {"id": builder},
                          "buildType": "https://github.com/slsa-framework/slsa-github-generator/container@v1",
                          "invocation": {"configSource": {"uri": repo_uri,
                                                          "digest": {"sha1": commit},
                                                          "entryPoint": ".github/workflows/release.yml"}},
                          "materials": mats}}


def statement_v1(subjects=((DIGEST, "ghcr.io/acme/api"),), *, commit=COMMIT,
                 repo_uri=REPO_URI, builder=BUILDER, deps=None) -> dict:
    deps = deps if deps is not None else [{"uri": repo_uri, "digest": {"gitCommit": commit}}]
    return {"_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": n, "digest": {"sha256": d.split(":", 1)[1]}}
                        for d, n in subjects],
            "predicate": {"buildDefinition": {
                "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
                "externalParameters": {"workflow": {"repository": "https://github.com/acme/api",
                                                    "ref": "refs/heads/main",
                                                    "path": ".github/workflows/release.yml"}},
                "resolvedDependencies": deps},
                "runDetails": {"builder": {"id": builder}}}}


def sign_bytes(priv, msg: bytes, *, rsa_pss: bool = False, raw_ecdsa: bool = False) -> bytes:
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        if raw_ecdsa:
            r, s = utils.decode_dss_signature(der)
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return der
    if isinstance(priv, ed25519.Ed25519PrivateKey):
        return priv.sign(msg)
    pad = (padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
           if rsa_pss else padding.PKCS1v15())
    return priv.sign(msg, pad, hashes.SHA256())


def envelope(statement: dict, *signers, payload_type=cnapp_attest.PAYLOAD_TYPE,
             payload: bytes = None, keyid: str = "", **sign_kw) -> dict:
    body = payload if payload is not None else json.dumps(statement).encode()
    msg = cnapp_attest.pae(payload_type, body)
    return {"payloadType": payload_type,
            "payload": base64.b64encode(body).decode(),
            "signatures": [{"keyid": keyid, "sig": base64.b64encode(
                sign_bytes(s, msg, **sign_kw)).decode()} for s in signers]}


def bundle(env: dict, *, keyless: bool = False, hint: str = "") -> dict:
    vm = ({"x509CertificateChain": {"certificates": [{"rawBytes": "MIIB"}]},
           "tlogEntries": [{"logIndex": "1"}]} if keyless
          else {"publicKey": {"hint": hint}})
    return {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": vm, "dsseEnvelope": env}
