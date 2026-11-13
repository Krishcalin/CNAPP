#!/usr/bin/env python3
"""cnapp_attest.py — in-toto / SLSA build provenance, verified against the operator's own
trust root and reduced to the facts the code -> image join needs (AccuKnox parity P1.8).

    parse(doc, trust) -> Attestation           the reduced facts + the signature verdict
    evaluate(row, trust) -> dict               a stored row judged against TODAY's trust root
    TrustRoot.from_config(cfg)                 the operator's keys, from configuration only

WHAT IS ACCEPTED

  * a **DSSE envelope** whose ``payloadType`` is ``application/vnd.in-toto+json``
    (``.intoto.jsonl`` lines, ``cosign attest`` output, the SLSA GitHub generator);
  * a **Sigstore bundle** (``application/vnd.dev.sigstore.bundle*``) carrying a DSSE
    envelope. Key-based bundles verify against a configured key exactly like a bare
    envelope. Keyless bundles (a Fulcio certificate) are stored UNVERIFIED with the reason:
    proving them needs the Fulcio chain, the certificate's identity extensions, a Rekor
    inclusion proof and the signed entry timestamp, and none of that is built (D30);
  * a **bare in-toto Statement**: unsigned, so always UNVERIFIED.

The statement must be in-toto Statement v0.1 or v1 and the predicate SLSA provenance v0.2
or v1. Anything else (an SBOM predicate, a vulnerability scan) is refused: only provenance
links a build to the source it was built from.

TRUST IS CONFIGURATION, NEVER A FETCH

The trust root is a list of PEM public keys the operator configures
(``CNAPP_ATTESTATION_TRUST``), each optionally restricted to the repositories and the
builders it may vouch for. No key, certificate or transparency-log entry is ever fetched.
With no trust root configured every attestation is recorded and stated UNVERIFIED, and
nothing downstream treats it as trusted.

A stored verdict is never trusted on its own either: ``evaluate`` re-judges a row against
the trust root in force NOW, so removing a key (or narrowing what it may vouch for) takes
effect on the next read without re-ingesting anything.

WHAT IS EXTRACTED

  * subject digests (``sha256`` only: that is what an image digest is; other algorithms
    are noted and cannot join);
  * source repository + commit, from git materials (v0.2 ``materials`` and
    ``invocation.configSource``; v1 ``resolvedDependencies``). A commit is a full SHA-1
    or SHA-256 hex string; a branch or tag name is not a commit and never joins;
  * builder id and build type.

PARSING IS STRICT. Canonical base64 (one alphabet), a JSON object with no duplicate keys
and no NaN, bounded size, depth, subject, material and signature counts. A violation is
an ``AttestationError`` (the API's 400) naming the limit, never a partial record.

Pure: stdlib, plus ``cryptography`` imported lazily for the signature check. Without
``cryptography`` nothing verifies and the reason says so; nothing fails open.
"""
from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPES = {"https://in-toto.io/Statement/v0.1": "v0.1",
                   "https://in-toto.io/Statement/v1": "v1"}
PROVENANCE_TYPES = {"https://slsa.dev/provenance/v0.2": "v0.2",
                    "https://slsa.dev/provenance/v1": "v1"}
SIGSTORE_BUNDLE = "application/vnd.dev.sigstore.bundle"

ENVELOPE_DSSE = "dsse"
ENVELOPE_BUNDLE = "sigstore-bundle"
ENVELOPE_STATEMENT = "statement"

#: Bounds. Real provenance is a few kilobytes with a handful of subjects and materials;
#: these are validation limits, and each one is named in the error that enforces it.
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 32
MAX_SUBJECTS = 1000
MAX_MATERIALS = 1000
MAX_SOURCES = 32               # distinct git (repository, commit) sources one build may name
MAX_SIGNATURES = 8
MAX_KEYS = 64
MAX_TEXT = 2048
MIN_RSA_BITS = 2048

VERIFIED = "verified"
UNVERIFIED = "unverified"

NO_TRUST_ROOT = ("no attestation trust root is configured (CNAPP_ATTESTATION_TRUST), so "
                 "no signature can be checked")
UNSIGNED = "a bare in-toto statement carries no signature"
NO_MATCH = "no signature verifies against any configured key"
KEYLESS = ("a keyless Sigstore bundle (Fulcio certificate): its certificate chain, identity "
           "and transparency-log proof are not verified by this hub (D30)")
CRYPTO_UNAVAILABLE = ("the cryptography package is not installed, so no signature can be "
                      "checked")
KEY_RETIRED = ("verified at ingest by a key that is no longer in the configured trust root")

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DIGEST = re.compile(r"sha256:([0-9a-fA-F]{64})(?![0-9a-fA-F])")
_SCP = re.compile(r"^[A-Za-z0-9._-]+@([A-Za-z0-9.-]+):(?!//)(.+)$")


class AttestationError(ValueError):
    """A document that is not an attestation this hub can record. The message never
    carries the document's content beyond the field names involved."""


# ── normalisation ────────────────────────────────────────────────────────────

def canonical_repo(uri: Optional[str]) -> str:
    """``host/path``, lower-cased, without scheme, credentials, port, ``.git`` or an
    ``@ref`` suffix. ``git+https://github.com/Acme/API.git@refs/heads/main``,
    ``https://github.com/acme/api`` and ``git@github.com:acme/api.git`` are all
    ``github.com/acme/api``. Empty when the value names no repository."""
    s = str(uri or "").strip()
    if not s or len(s) > MAX_TEXT:
        return ""
    if s.startswith("git+"):
        s = s[4:]
    m = _SCP.match(s)
    if m:
        host, path = m.group(1), m.group(2)
    elif "://" in s:
        try:
            parts = urlsplit(s)
            host, path = parts.hostname or "", parts.path or ""
        except ValueError:
            return ""
    else:
        host, _, path = s.partition("/")
    if "@" in path:                                  # SLSA material: repo@refs/heads/x
        path = path.split("@", 1)[0]
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    host, path = host.lower().strip("."), path.lower()
    if not host or not path or any(c.isspace() for c in host + path):
        return ""
    return f"{host}/{path}"


def uri_without_credentials(uri: Optional[str]) -> str:
    """A repository URI with any ``user:password@`` removed. A CI system hands out clone
    URLs that embed a token (GitLab's ``CI_REPOSITORY_URL``), and a provenance generator
    copies what it is given. The URI is display only (the join key is ``canonical_repo``),
    so the credential is dropped before anything is stored or returned. The ``git@host:``
    form names a login, not a secret, and is left alone."""
    s = str(uri or "").strip()
    head, sep, rest = s.partition("://")
    if not sep:
        return s
    authority, slash, path = rest.partition("/")
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    return head + sep + authority + slash + path


def ref_of(uri: Optional[str]) -> str:
    """The ``@ref`` a SLSA material URI names (``refs/heads/main``), else empty."""
    s = str(uri or "")
    if s.startswith("git+"):
        s = s[4:]
    tail = s.split("://", 1)[-1]
    tail = tail.split("/", 1)[-1] if "/" in tail else ""
    return tail.split("@", 1)[1][:200] if "@" in tail else ""


def normalize_commit(value) -> Optional[str]:
    """A full git object id (SHA-1 or SHA-256), lower-cased, or None. A short SHA, a
    branch or a tag is not a commit: it names something that moves, so it never joins."""
    s = str(value or "").strip().lower()
    return s if (_HEX40.match(s) or _HEX64.match(s)) else None


def normalize_digest(value) -> Optional[str]:
    """``sha256:<64 hex>`` from a digest string, or None. Only a complete sha256 counts:
    an image TAG is not a digest and is never accepted here."""
    m = _DIGEST.search(str(value or ""))
    return ("sha256:" + m.group(1).lower()) if m else None


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding: the exact bytes a DSSE signature covers."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _b64(value, what: str) -> bytes:
    """Strict base64: one alphabet (standard or URL-safe), valid padding, nothing else."""
    if not isinstance(value, str):
        raise AttestationError(f"{what} is not a base64 string")
    s = value.strip()
    if len(s) > (MAX_PAYLOAD_BYTES * 4) // 3 + 8:
        raise AttestationError(f"{what} is larger than the {MAX_PAYLOAD_BYTES}-byte limit")
    std, url = any(c in s for c in "+/"), any(c in s for c in "-_")
    if std and url:
        raise AttestationError(f"{what} mixes two base64 alphabets")
    if url:
        s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise AttestationError(f"{what} is not valid base64") from None


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise AttestationError(f"the statement repeats the key {k!r}; a statement that "
                                   "can be read two ways is refused")
        out[k] = v
    return out


def _no_constant(name):
    raise AttestationError(f"the statement contains {name}, which is not JSON")


def _depth_ok(obj) -> None:
    stack = [(obj, 1)]
    while stack:
        cur, d = stack.pop()
        if d > MAX_DEPTH:
            raise AttestationError(f"the document nests deeper than {MAX_DEPTH} levels")
        if isinstance(cur, dict):
            stack.extend((v, d + 1) for v in cur.values())
        elif isinstance(cur, list):
            stack.extend((v, d + 1) for v in cur)


def _load_statement(raw: bytes) -> dict:
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise AttestationError(f"the payload is larger than the {MAX_PAYLOAD_BYTES}-byte limit")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes,
                         parse_constant=_no_constant)
    except AttestationError:
        raise
    except (UnicodeDecodeError, ValueError):
        raise AttestationError("the payload is not a JSON document") from None
    if not isinstance(doc, dict):
        raise AttestationError("the payload is not a JSON object")
    _depth_ok(doc)
    return doc


def _text(v, limit: int = MAX_TEXT) -> str:
    return v[:limit] if isinstance(v, str) else ""


# ── the trust root ───────────────────────────────────────────────────────────

@dataclass(frozen=True)
class TrustedKey:
    name: str
    fingerprint: str            # sha256 of the SubjectPublicKeyInfo DER, hex
    algorithm: str              # ecdsa-p256 | ecdsa-p384 | ecdsa-p521 | ed25519 | rsa
    keyid: str = ""             # the DSSE keyid it is expected to sign under (a hint)
    repos: Tuple[str, ...] = ()       # canonical-repo globs it may vouch for; empty = any
    builders: Tuple[str, ...] = ()    # builder-id globs it may vouch for; empty = any
    rsa_padding: str = "pkcs1v15"
    public_key: object = field(default=None, compare=False, repr=False)

    def admits_repo(self, repo: str) -> bool:
        return not self.repos or any(fnmatch.fnmatchcase(repo, g) for g in self.repos)

    def admits_builder(self, builder: str) -> bool:
        return not self.builders or any(fnmatch.fnmatchcase(builder, g) for g in self.builders)

    def describe(self) -> dict:
        return {"name": self.name, "fingerprint": self.fingerprint,
                "algorithm": self.algorithm, "keyid": self.keyid,
                "repos": list(self.repos), "builders": list(self.builders)}


@dataclass(frozen=True)
class TrustRoot:
    keys: Tuple[TrustedKey, ...] = ()

    @property
    def configured(self) -> bool:
        return bool(self.keys)

    def by_fingerprint(self, fp: Optional[str]) -> Optional[TrustedKey]:
        for k in self.keys:
            if fp and k.fingerprint == fp:
                return k
        return None

    def describe(self) -> dict:
        return {"configured": self.configured, "keys": [k.describe() for k in self.keys],
                "keyless": "not verified by this hub (D30)",
                "source": "operator configuration (CNAPP_ATTESTATION_TRUST); never fetched"}

    @classmethod
    def from_config(cls, cfg) -> "TrustRoot":
        """``cfg`` is None (no trust root), a list of key entries, or ``{"keys": [...]}``.
        Each entry: ``name``, ``public_key_pem``, optional ``keyid``, ``repos`` and
        ``builders`` (glob lists) and ``rsa_padding`` (``pkcs1v15`` | ``pss``). A
        malformed entry raises ValueError: a trust root that silently drops a key is a
        trust root nobody can reason about, so it fails at start-up instead."""
        if cfg is None or cfg == {} or cfg == []:
            return cls(())
        entries = cfg.get("keys") if isinstance(cfg, dict) else cfg
        if not isinstance(entries, list):
            raise ValueError("attestation trust: expected a list of keys or {'keys': [...]}")
        if len(entries) > MAX_KEYS:
            raise ValueError(f"attestation trust: more than {MAX_KEYS} keys")
        out, seen = [], set()
        for i, e in enumerate(entries):
            if not isinstance(e, dict):
                raise ValueError(f"attestation trust: key {i} is not an object")
            name = str(e.get("name") or f"key-{i}")[:120]
            pem = e.get("public_key_pem")
            if not isinstance(pem, str) or "BEGIN PUBLIC KEY" not in pem:
                raise ValueError(f"attestation trust: key {name!r} has no PEM public key")
            pub, alg, fp = _load_public_key(pem, name)
            if fp in seen:
                raise ValueError(f"attestation trust: key {name!r} is configured twice")
            seen.add(fp)
            padding = str(e.get("rsa_padding") or "pkcs1v15")
            if padding not in ("pkcs1v15", "pss"):
                raise ValueError(f"attestation trust: key {name!r} rsa_padding must be "
                                 "pkcs1v15 or pss")
            repos, builders = e.get("repos") or [], e.get("builders") or []
            if not (isinstance(repos, list) and all(isinstance(r, str) and r for r in repos)):
                raise ValueError(f"attestation trust: key {name!r} repos must be a list of globs")
            if not (isinstance(builders, list)
                    and all(isinstance(b, str) and b for b in builders)):
                raise ValueError(f"attestation trust: key {name!r} builders must be a list")
            out.append(TrustedKey(
                name=name, fingerprint=fp, algorithm=alg, keyid=str(e.get("keyid") or "")[:200],
                repos=tuple(_repo_glob(r) for r in repos), builders=tuple(builders),
                rsa_padding=padding, public_key=pub))
        return cls(tuple(out))


_HOST = re.compile(r"^[a-z0-9.-]+$")


def _repo_glob(g: str) -> str:
    """A repo glob in canonical form, so ``https://github.com/Acme/*`` and
    ``github.com/acme/*`` restrict the same set. ``*`` alone is refused: omit ``repos``
    to trust a key for every repository, so that choice is visible in the config."""
    raw = g.strip()
    star = raw.endswith("*")
    body = raw.rstrip("*").rstrip("/")
    base = canonical_repo(body) if body else ""
    if not base and body and _HOST.match(body.split("://")[-1].lower()):
        base = body.split("://")[-1].lower()
    if not base:
        raise ValueError(f"attestation trust: {g!r} is not a repository glob")
    if not star:
        return base
    return base + ("/*" if raw.rstrip("*").endswith("/") else "*")


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
    except Exception:                                          # noqa: BLE001
        return None
    return InvalidSignature, hashes, serialization, ec, ed25519, padding, rsa, utils


def _load_public_key(pem: str, name: str):
    c = _crypto()
    if c is None:
        raise ValueError("attestation trust: " + CRYPTO_UNAVAILABLE)
    _inv, hashes, serialization, ec, ed25519, _pad, rsa, _u = c
    try:
        pub = serialization.load_pem_public_key(pem.encode("utf-8"))
    except Exception:                                          # noqa: BLE001
        raise ValueError(f"attestation trust: key {name!r} is not a readable PEM public key") \
            from None
    if isinstance(pub, ec.EllipticCurvePublicKey):
        alg = {"secp256r1": "ecdsa-p256", "secp384r1": "ecdsa-p384",
               "secp521r1": "ecdsa-p521"}.get(pub.curve.name)
        if not alg:
            raise ValueError(f"attestation trust: key {name!r} uses an unsupported curve")
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        alg = "ed25519"
    elif isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < MIN_RSA_BITS:
            raise ValueError(f"attestation trust: key {name!r} is RSA below {MIN_RSA_BITS} bits")
        alg = "rsa"
    else:
        raise ValueError(f"attestation trust: key {name!r} is not an ECDSA, Ed25519 or RSA key")
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return pub, alg, hashlib.sha256(der).hexdigest()


def _verify_one(key: TrustedKey, message: bytes, sig: bytes) -> bool:
    c = _crypto()
    if c is None or key.public_key is None:
        return False
    InvalidSignature, hashes, _ser, ec, _ed, padding, _rsa, utils = c
    pub = key.public_key
    try:
        if key.algorithm.startswith("ecdsa-"):
            h = {"ecdsa-p256": hashes.SHA256(), "ecdsa-p384": hashes.SHA384(),
                 "ecdsa-p521": hashes.SHA512()}[key.algorithm]
            size = (pub.curve.key_size + 7) // 8
            candidates = [sig]
            if len(sig) == 2 * size:                          # raw r||s, as some signers emit
                candidates.append(utils.encode_dss_signature(
                    int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big")))
            for cand in candidates:
                try:
                    pub.verify(cand, message, ec.ECDSA(h))
                    return True
                except (InvalidSignature, ValueError):
                    continue
            return False
        if key.algorithm == "ed25519":
            pub.verify(sig, message)
            return True
        if key.algorithm == "rsa":
            pad = (padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                               salt_length=padding.PSS.AUTO)
                   if key.rsa_padding == "pss" else padding.PKCS1v15())
            pub.verify(sig, message, pad, hashes.SHA256())
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False


def _verify_dsse(env: Mapping, payload: bytes, trust: TrustRoot,
                 hint: str = "") -> Tuple[Optional[str], str, int]:
    """(fingerprint of the key that verified, reason if none did, signature count)."""
    sigs = env.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        return None, "the envelope carries no signature", 0
    if len(sigs) > MAX_SIGNATURES:
        raise AttestationError(f"the envelope carries more than {MAX_SIGNATURES} signatures")
    if not trust.configured:
        return None, NO_TRUST_ROOT, len(sigs)
    if _crypto() is None:
        return None, CRYPTO_UNAVAILABLE, len(sigs)
    message = pae(PAYLOAD_TYPE, payload)
    for s in sigs:
        if not isinstance(s, dict):
            continue
        try:
            raw = _b64(s.get("sig"), "a signature")
        except AttestationError:
            continue
        # The keyid is unauthenticated: it orders the candidates and nothing more.
        kid = _text(s.get("keyid"), 200) or hint
        ordered = sorted(trust.keys, key=lambda k: (not (kid and k.keyid == kid), k.name))
        for key in ordered:
            if _verify_one(key, message, raw):
                return key.fingerprint, "", len(sigs)
    return None, NO_MATCH, len(sigs)


# ── the statement ────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Subject:
    name: str
    digest: str                 # sha256:<hex>


@dataclass(frozen=True)
class Source:
    repo: str                   # canonical host/path
    commit: str                 # full lower-case hex
    ref: str = ""
    uri: str = ""


@dataclass(frozen=True)
class Attestation:
    attestation_id: str
    envelope: str
    statement_type: str
    predicate_type: str
    slsa_version: str
    builder_id: str
    build_type: str
    subjects: Tuple[Subject, ...]
    sources: Tuple[Source, ...]
    signatures: int
    verified_key: Optional[str]        # fingerprint of the configured key that verified it
    unverified_reason: str
    notes: Tuple[str, ...] = ()

    @property
    def verified(self) -> bool:
        return self.verified_key is not None

    def to_row(self) -> dict:
        return {"attestation_id": self.attestation_id, "envelope": self.envelope,
                "statement_type": self.statement_type, "predicate_type": self.predicate_type,
                "slsa_version": self.slsa_version, "builder_id": self.builder_id,
                "build_type": self.build_type,
                "subjects": [{"name": s.name, "digest": s.digest} for s in self.subjects],
                "sources": [{"repo": s.repo, "commit": s.commit, "ref": s.ref, "uri": s.uri}
                            for s in self.sources],
                "signatures": self.signatures, "verified_key": self.verified_key,
                "unverified_reason": self.unverified_reason, "notes": list(self.notes)}


def _git_source(uri, digest, notes: List[str], where: str) -> Optional[Source]:
    if not isinstance(digest, dict):
        return None
    u = _text(uri)
    gitty = u.startswith("git+") or "gitCommit" in digest
    if not gitty:
        return None
    commit = None
    for k in ("gitCommit", "sha1", "sha256"):
        if k in digest:
            commit = normalize_commit(digest.get(k))
            if commit:
                break
    repo = canonical_repo(u)
    if not repo:
        notes.append(f"{where}: a git source whose URI names no repository was skipped")
        return None
    if not commit:
        notes.append(f"{where}: {repo} carries no full commit id, so it cannot join a finding")
        return None
    return Source(repo=repo, commit=commit, ref=ref_of(u),
                  uri=uri_without_credentials(u)[:500])


def _statement_facts(st: dict, notes: List[str]):
    stype = st.get("_type")
    # isinstance first: a list or an object is unhashable, and the membership test would
    # raise TypeError (a 500) instead of refusing the document (a 400)
    if not isinstance(stype, str) or stype not in STATEMENT_TYPES:
        raise AttestationError("the payload is not an in-toto Statement v0.1 or v1")
    ptype = st.get("predicateType")
    if not isinstance(ptype, str) or ptype not in PROVENANCE_TYPES:
        raise AttestationError("the predicate is not SLSA provenance v0.2 or v1; only "
                               "provenance links a build to its source")
    subj = st.get("subject")
    if not isinstance(subj, list) or not subj:
        raise AttestationError("the statement names no subject")
    if len(subj) > MAX_SUBJECTS:
        raise AttestationError(f"the statement names more than {MAX_SUBJECTS} subjects")
    subjects: List[Subject] = []
    other = 0
    for s in subj:
        if not isinstance(s, dict) or not isinstance(s.get("digest"), dict):
            raise AttestationError("a subject has no digest object")
        d = s["digest"]
        hexv = d.get("sha256")
        if isinstance(hexv, str) and _HEX64.match(hexv.strip().lower()):
            subjects.append(Subject(name=_text(s.get("name"), 500),
                                    digest="sha256:" + hexv.strip().lower()))
        else:
            other += 1
    if other:
        notes.append(f"{other} subject(s) carry no sha256 digest and cannot join an image")
    if not subjects:
        raise AttestationError("no subject carries a sha256 digest, so nothing can join "
                               "to an image")
    pred = st.get("predicate")
    if not isinstance(pred, dict):
        raise AttestationError("the statement has no predicate object")
    version = PROVENANCE_TYPES[ptype]
    sources: List[Source] = []
    if version == "v0.2":
        builder = _text((pred.get("builder") or {}).get("id")) \
            if isinstance(pred.get("builder"), dict) else ""
        build_type = _text(pred.get("buildType"))
        mats = pred.get("materials") or []
        if not isinstance(mats, list):
            raise AttestationError("predicate.materials is not a list")
        if len(mats) > MAX_MATERIALS:
            raise AttestationError(f"the predicate lists more than {MAX_MATERIALS} materials")
        inv = pred.get("invocation") if isinstance(pred.get("invocation"), dict) else {}
        cfg = inv.get("configSource") if isinstance(inv.get("configSource"), dict) else None
        pairs = [(m.get("uri"), m.get("digest"), "materials") for m in mats
                 if isinstance(m, dict)]
        if cfg:
            pairs.append((cfg.get("uri"), cfg.get("digest"), "invocation.configSource"))
    else:
        bd = pred.get("buildDefinition") if isinstance(pred.get("buildDefinition"), dict) else {}
        rd = pred.get("runDetails") if isinstance(pred.get("runDetails"), dict) else {}
        builder = _text((rd.get("builder") or {}).get("id")) \
            if isinstance(rd.get("builder"), dict) else ""
        build_type = _text(bd.get("buildType"))
        deps = bd.get("resolvedDependencies") or []
        if not isinstance(deps, list):
            raise AttestationError("buildDefinition.resolvedDependencies is not a list")
        if len(deps) > MAX_MATERIALS:
            raise AttestationError(
                f"the predicate lists more than {MAX_MATERIALS} resolved dependencies")
        pairs = [(m.get("uri"), m.get("digest"), "resolvedDependencies") for m in deps
                 if isinstance(m, dict)]
    seen = set()
    for uri, digest, where in pairs:
        src = _git_source(uri, digest, notes, where)
        if src and (src.repo, src.commit) not in seen:
            seen.add((src.repo, src.commit))
            sources.append(src)
    if len(sources) > MAX_SOURCES:
        # every (source, subject) pair becomes a build fact on every read; a document
        # naming a thousand repositories is not a build's provenance
        raise AttestationError(f"the provenance names more than {MAX_SOURCES} git sources")
    if not sources:
        notes.append("the provenance names no git source with a full commit id, so it "
                     "cannot join any code finding")
    if not builder:
        notes.append("the provenance names no builder id")
    return (stype, ptype, version, builder, build_type, tuple(subjects), tuple(sources))


def parse(doc, trust: Optional[TrustRoot] = None) -> Attestation:
    """One attestation document -> its reduced facts and signature verdict. Raises
    ``AttestationError`` for anything that is not a recordable SLSA provenance."""
    trust = trust or TrustRoot(())
    if not isinstance(doc, dict):
        raise AttestationError("the attestation is not a JSON object")
    _depth_ok(doc)
    notes: List[str] = []
    hint = ""
    media = doc.get("mediaType")
    if isinstance(media, str) and media.startswith(SIGSTORE_BUNDLE):
        envelope_kind = ENVELOPE_BUNDLE
        env = doc.get("dsseEnvelope")
        if not isinstance(env, dict):
            raise AttestationError("the Sigstore bundle carries no DSSE envelope (a message "
                                   "signature over a blob is not an attestation)")
        vm = doc.get("verificationMaterial") if isinstance(doc.get("verificationMaterial"),
                                                           dict) else {}
        keyless = bool(vm.get("x509CertificateChain") or vm.get("certificate"))
        if isinstance(vm.get("publicKey"), dict):
            hint = _text(vm["publicKey"].get("hint"), 200)
        if vm.get("tlogEntries"):
            notes.append("transparency-log entries are present and were not verified")
    elif "payloadType" in doc or "signatures" in doc:
        envelope_kind, env, keyless = ENVELOPE_DSSE, doc, False
    elif "_type" in doc:
        envelope_kind, env, keyless = ENVELOPE_STATEMENT, None, False
    else:
        raise AttestationError("not a DSSE envelope, a Sigstore bundle or an in-toto statement")

    if env is not None:
        if env.get("payloadType") != PAYLOAD_TYPE:
            raise AttestationError(f"the envelope's payloadType is not {PAYLOAD_TYPE}")
        payload = _b64(env.get("payload"), "the payload")
        st = _load_statement(payload)
        att_id = "sha256:" + hashlib.sha256(payload).hexdigest()
        fp, reason, nsig = _verify_dsse(env, payload, trust, hint)
        if fp is None and keyless and reason == NO_MATCH:
            reason = KEYLESS
    else:
        st = doc
        canon = json.dumps(st, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(canon) > MAX_PAYLOAD_BYTES:
            raise AttestationError(f"the statement is larger than the {MAX_PAYLOAD_BYTES}-byte "
                                   "limit")
        att_id = "sha256:" + hashlib.sha256(canon).hexdigest()
        fp, reason, nsig = None, UNSIGNED, 0
    stype, ptype, version, builder, build_type, subjects, sources = _statement_facts(st, notes)
    return Attestation(
        attestation_id=att_id, envelope=envelope_kind, statement_type=stype,
        predicate_type=ptype, slsa_version=version, builder_id=builder,
        build_type=build_type, subjects=subjects, sources=sources, signatures=nsig,
        verified_key=fp, unverified_reason=("" if fp else reason), notes=tuple(notes))


# ── read-time judgement ──────────────────────────────────────────────────────

def evaluate(row: Mapping, trust: Optional[TrustRoot] = None) -> dict:
    """A stored attestation judged against the trust root in force NOW.

    ``status`` is ``verified`` only when the key that verified the signature at ingest is
    still configured AND admits the builder. Each source carries ``admitted``: whether
    that key may vouch for that repository. A source the key does not admit joins only as
    unverified evidence. Returns a new dict; the row is not modified."""
    trust = trust or TrustRoot(())
    out = dict(row)
    fp = row.get("verified_key")
    key = trust.by_fingerprint(fp)
    builder = str(row.get("builder_id") or "")
    sources = [dict(s) for s in (row.get("sources") or [])]
    if not trust.configured:
        status, reason, key = UNVERIFIED, NO_TRUST_ROOT, None
    elif fp and key is None:
        status, reason = UNVERIFIED, KEY_RETIRED
    elif key is None:
        status, reason = UNVERIFIED, str(row.get("unverified_reason") or NO_MATCH)
    elif not key.admits_builder(builder):
        status = UNVERIFIED
        reason = (f"signed by {key.name}, which is not trusted for builder "
                  f"{builder or '(none named)'}")
    else:
        status, reason = VERIFIED, ""
    for s in sources:
        s["admitted"] = bool(status == VERIFIED and key is not None
                             and key.admits_repo(str(s.get("repo") or "")))
        if status == VERIFIED and not s["admitted"]:
            s["why_not"] = f"{key.name} is not trusted for {s.get('repo')}"
    out.update({"status": status, "reason": reason, "sources": sources,
                "verified_by": key.name if (key is not None and status == VERIFIED) else None})
    return out


def facts(rows: Iterable[Mapping]) -> List[dict]:
    """Evaluated attestation rows -> one build fact per (source, subject):
    ``{repo, commit, digest, name, verified, attestation_id, builder_id, account, why}``.
    ``verified`` is true only for a verified attestation whose key admits that source.
    ``name`` is the subject's image name as the attestation states it (display and the
    same-repository check; never a join key)."""
    out: List[dict] = []
    for r in rows:
        for s in r.get("sources") or []:
            for sub in r.get("subjects") or []:
                dig = normalize_digest(sub.get("digest"))
                if not dig or not s.get("repo") or not s.get("commit"):
                    continue
                ok = bool(r.get("status") == VERIFIED and s.get("admitted"))
                out.append({"repo": s["repo"], "commit": s["commit"], "digest": dig,
                            "name": str(sub.get("name") or ""),
                            "verified": ok, "attestation_id": r.get("attestation_id"),
                            "builder_id": r.get("builder_id") or "",
                            "account": r.get("account") or "",
                            "why": "" if ok else (s.get("why_not") or r.get("reason")
                                                  or "unverified")})
    return out
