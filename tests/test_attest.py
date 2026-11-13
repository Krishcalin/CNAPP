"""P1.8 — in-toto / SLSA provenance attestations: verified against the operator's own
trust root, reduced to the facts the code -> image join needs, and never trusted on a
claim. engine/cnapp_attest.py."""
import base64
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

pytest.importorskip("cryptography")

import _attest_fixtures as F                                             # noqa: E402
from engine import cnapp_attest as A                                     # noqa: E402


# ── normalisation ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("uri", [
    "git+https://github.com/Acme/API.git@refs/heads/main", "https://github.com/acme/api",
    "https://github.com/acme/api/", "git@github.com:acme/api.git",
    "ssh://git@github.com:22/acme/api.git", "https://user:tok@GitHub.com/acme/api",
    "github.com/acme/api"])
def test_every_spelling_of_one_repository_is_one_repository(uri):
    assert A.canonical_repo(uri) == "github.com/acme/api"


@pytest.mark.parametrize("uri", ["", "   ", "https://", "git+", "not a url with spaces/x"])
def test_a_value_that_names_no_repository_is_empty(uri):
    assert A.canonical_repo(uri) == ""


def test_a_commit_is_a_full_object_id_never_a_name_that_moves():
    assert A.normalize_commit("A" * 40) == "a" * 40
    assert A.normalize_commit("b" * 64) == "b" * 64
    for moving in ("main", "v1.2.0", "abc1234", "a" * 39, "a" * 41, "refs/heads/main", None):
        assert A.normalize_commit(moving) is None


def test_a_tag_is_never_a_digest():
    assert A.normalize_digest("sha256:" + "A" * 64) == "sha256:" + "a" * 64
    assert A.normalize_digest("123.dkr.ecr.us-east-1.amazonaws.com/api:latest") is None
    assert A.normalize_digest("sha256:" + "a" * 63) is None
    assert A.normalize_digest("sha512:" + "a" * 128) is None


def test_pae_is_the_dsse_spec_encoding():
    assert A.pae("http://example.com/HelloWorld", b"hello world") == \
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"


# ── the trust root ───────────────────────────────────────────────────────────
def test_the_trust_root_loads_ecdsa_ed25519_and_rsa_keys():
    t = F.trust(F.key_entry(F.ec_key(), "ec"), F.key_entry(F.ed_key(), "ed"),
                F.key_entry(F.rsa_key(), "rsa"))
    assert [k.algorithm for k in t.keys] == ["ecdsa-p256", "ed25519", "rsa"]
    assert all(len(k.fingerprint) == 64 for k in t.keys)
    assert t.configured and t.describe()["source"].endswith("never fetched")


def test_no_config_is_no_trust_root():
    for empty in (None, {}, []):
        assert not A.TrustRoot.from_config(empty).configured


@pytest.mark.parametrize("bad, match", [
    ({"keys": [{"name": "x"}]}, "no PEM public key"),
    ({"keys": [{"name": "x", "public_key_pem": "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----"}]},
     "not a readable PEM"),
    ({"keys": "x"}, "expected a list"),
    ({"keys": [7]}, "not an object"),
])
def test_a_malformed_trust_root_fails_loudly(bad, match):
    with pytest.raises(ValueError, match=match):
        A.TrustRoot.from_config(bad)


def test_weak_rsa_and_duplicate_keys_are_refused():
    with pytest.raises(ValueError, match="below 2048"):
        F.trust(F.key_entry(F.rsa_key(1024)))
    k = F.ec_key()
    with pytest.raises(ValueError, match="configured twice"):
        F.trust(F.key_entry(k, "a"), F.key_entry(k, "b"))


def test_repo_globs_are_canonicalised_and_star_alone_is_refused():
    t = F.trust(F.key_entry(F.ec_key(), repos=["https://GitHub.com/Acme/*"]))
    assert t.keys[0].repos == ("github.com/acme/*",)
    assert t.keys[0].admits_repo("github.com/acme/api")
    assert not t.keys[0].admits_repo("github.com/evil/api")
    with pytest.raises(ValueError, match="not a repository glob"):
        F.trust(F.key_entry(F.ec_key(), repos=["*"]))


# ── DSSE verification ────────────────────────────────────────────────────────
def test_a_v02_envelope_signed_by_a_configured_ecdsa_key_verifies_and_reduces():
    k = F.ec_key()
    att = A.parse(F.envelope(F.statement_v02(), k), F.trust(F.key_entry(k)))
    assert att.verified and att.envelope == A.ENVELOPE_DSSE and att.slsa_version == "v0.2"
    assert [s.digest for s in att.subjects] == [F.DIGEST]
    assert [(s.repo, s.commit, s.ref) for s in att.sources] == [
        (F.REPO, F.COMMIT, "refs/heads/main")]
    assert att.builder_id == F.BUILDER and att.build_type.endswith("container@v1")
    assert att.attestation_id.startswith("sha256:")


def test_a_v1_envelope_signed_with_ed25519_verifies():
    k = F.ed_key()
    att = A.parse(F.envelope(F.statement_v1(), k), F.trust(F.key_entry(k)))
    assert att.verified and att.slsa_version == "v1"
    assert [(s.repo, s.commit) for s in att.sources] == [(F.REPO, F.COMMIT)]


def test_rsa_pkcs1v15_verifies_and_pss_only_where_configured():
    k = F.rsa_key()
    env = F.envelope(F.statement_v1(), k)
    assert A.parse(env, F.trust(F.key_entry(k))).verified
    pss = F.envelope(F.statement_v1(), k, rsa_pss=True)
    assert not A.parse(pss, F.trust(F.key_entry(k))).verified
    assert A.parse(pss, F.trust(F.key_entry(k, rsa_padding="pss"))).verified


def test_a_raw_r_s_ecdsa_signature_is_accepted():
    k = F.ec_key()
    assert A.parse(F.envelope(F.statement_v1(), k, raw_ecdsa=True),
                   F.trust(F.key_entry(k))).verified


def test_a_signature_over_other_bytes_does_not_verify():
    """The payload is the statement that is parsed: a signature over a different payload
    (a swapped commit) is not a signature over this one."""
    k = F.ec_key()
    good = F.envelope(F.statement_v1(), k)
    forged = dict(good, payload=base64.b64encode(
        json.dumps(F.statement_v1(commit=F.COMMIT2)).encode()).decode())
    att = A.parse(forged, F.trust(F.key_entry(k)))
    assert not att.verified and att.unverified_reason == A.NO_MATCH
    assert att.sources[0].commit == F.COMMIT2           # recorded, but not trusted


def test_a_key_that_is_not_configured_verifies_nothing():
    att = A.parse(F.envelope(F.statement_v1(), F.ec_key()), F.trust(F.key_entry(F.ec_key())))
    assert not att.verified and att.unverified_reason == A.NO_MATCH


def test_the_keyid_is_a_hint_never_an_authority():
    k = F.ec_key()
    env = F.envelope(F.statement_v1(), k, keyid="someone-else")
    t = F.trust(F.key_entry(F.ec_key(), "decoy", keyid="someone-else"), F.key_entry(k, "real"))
    att = A.parse(env, t)
    assert att.verified and att.verified_key == t.keys[1].fingerprint


def test_without_a_trust_root_a_valid_signature_is_still_unverified():
    att = A.parse(F.envelope(F.statement_v1(), F.ec_key()))
    assert not att.verified and att.unverified_reason == A.NO_TRUST_ROOT


def test_a_bare_statement_is_recorded_unverified():
    att = A.parse(F.statement_v1(), F.trust(F.key_entry(F.ec_key())))
    assert att.envelope == A.ENVELOPE_STATEMENT and att.unverified_reason == A.UNSIGNED


def test_an_envelope_with_no_signature_is_unverified():
    env = dict(F.envelope(F.statement_v1(), F.ec_key()), signatures=[])
    att = A.parse(env, F.trust(F.key_entry(F.ec_key())))
    assert not att.verified and "no signature" in att.unverified_reason


# ── Sigstore bundles ─────────────────────────────────────────────────────────
def test_a_key_based_sigstore_bundle_verifies_against_a_configured_key():
    k = F.ec_key()
    att = A.parse(F.bundle(F.envelope(F.statement_v1(), k), hint="ci"),
                  F.trust(F.key_entry(k, keyid="ci")))
    assert att.verified and att.envelope == A.ENVELOPE_BUNDLE


def test_a_keyless_bundle_is_unverified_and_says_why():
    att = A.parse(F.bundle(F.envelope(F.statement_v1(), F.ec_key()), keyless=True),
                  F.trust(F.key_entry(F.ec_key())))
    assert not att.verified and att.unverified_reason == A.KEYLESS
    assert any("transparency-log" in n for n in att.notes)


def test_a_message_signature_bundle_is_not_an_attestation():
    with pytest.raises(A.AttestationError, match="no DSSE envelope"):
        A.parse({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                 "messageSignature": {}})


# ── what is refused ──────────────────────────────────────────────────────────
@pytest.mark.parametrize("mutate, match", [
    (lambda e: dict(e, payloadType="text/plain"), "payloadType"),
    (lambda e: dict(e, payload="!!!"), "not valid base64"),
    (lambda e: dict(e, payload="ab+c-d=="), "two base64 alphabets"),
    (lambda e: dict(e, signatures=[{"sig": "AA=="}] * (A.MAX_SIGNATURES + 1)), "signatures"),
])
def test_a_malformed_envelope_is_refused(mutate, match):
    env = F.envelope(F.statement_v1(), F.ec_key())
    with pytest.raises(A.AttestationError, match=match):
        A.parse(mutate(env), F.trust(F.key_entry(F.ec_key())))


def _with_payload(raw: bytes) -> dict:
    return {"payloadType": A.PAYLOAD_TYPE, "payload": base64.b64encode(raw).decode(),
            "signatures": []}


def test_a_statement_with_a_duplicate_key_is_refused():
    """A statement that can be read two ways (one verifier, another consumer) is refused."""
    raw = json.dumps(F.statement_v1())[:-1] + ', "subject": []}'
    with pytest.raises(A.AttestationError, match="repeats the key 'subject'"):
        A.parse(_with_payload(raw.encode()))


def test_nan_and_non_object_payloads_are_refused():
    with pytest.raises(A.AttestationError, match="not JSON"):
        A.parse(_with_payload(b'{"_type": NaN}'))
    with pytest.raises(A.AttestationError, match="not a JSON object"):
        A.parse(_with_payload(b"[1, 2]"))


def test_size_and_depth_are_bounded():
    with pytest.raises(A.AttestationError, match="byte limit"):
        A.parse(_with_payload(b" " * (A.MAX_PAYLOAD_BYTES + 1)))
    deep = {"_type": "https://in-toto.io/Statement/v1"}
    cur = deep
    for _ in range(A.MAX_DEPTH + 2):
        cur["x"] = {}
        cur = cur["x"]
    with pytest.raises(A.AttestationError, match="deeper than"):
        A.parse(deep)


def test_too_many_subjects_or_materials_are_refused():
    many = tuple(("sha256:%064x" % i, "n") for i in range(A.MAX_SUBJECTS + 1))
    with pytest.raises(A.AttestationError, match="subjects"):
        A.parse(F.statement_v1(subjects=many))
    deps = [{"uri": F.REPO_URI, "digest": {"gitCommit": F.COMMIT}}] * (A.MAX_MATERIALS + 1)
    with pytest.raises(A.AttestationError, match="resolved dependencies"):
        A.parse(F.statement_v1(deps=deps))


def test_only_slsa_provenance_is_accepted():
    st = dict(F.statement_v1(), predicateType="https://cyclonedx.org/bom")
    with pytest.raises(A.AttestationError, match="not SLSA provenance"):
        A.parse(st)
    with pytest.raises(A.AttestationError, match="in-toto Statement"):
        A.parse(dict(F.statement_v1(), _type="https://example.com/other"))


def test_a_subject_with_no_sha256_cannot_join_and_alone_is_refused():
    st = F.statement_v1()
    st["subject"] = [{"name": "x", "digest": {"sha512": "a" * 128}}]
    with pytest.raises(A.AttestationError, match="no subject carries a sha256"):
        A.parse(st)
    st["subject"].append({"name": "y", "digest": {"sha256": "1" * 64}})
    att = A.parse(st)
    assert [s.digest for s in att.subjects] == [F.DIGEST]
    assert any("no sha256 digest" in n for n in att.notes)


def test_a_material_without_a_full_commit_is_noted_not_joined():
    deps = [{"uri": F.REPO_URI, "digest": {"gitCommit": "abc123"}},
            {"uri": "pkg:docker/alpine@3.20", "digest": {"sha256": "3" * 64}}]
    att = A.parse(F.statement_v1(deps=deps))
    assert att.sources == ()
    assert any("no full commit id" in n for n in att.notes)


def test_a_base_image_material_is_not_a_source():
    deps = [{"uri": F.REPO_URI, "digest": {"gitCommit": F.COMMIT}},
            {"uri": "pkg:docker/alpine@3.20", "digest": {"sha256": "3" * 64}}]
    att = A.parse(F.statement_v1(deps=deps))
    assert [s.repo for s in att.sources] == [F.REPO]


# ── read-time judgement ──────────────────────────────────────────────────────
def _row(att) -> dict:
    return att.to_row()


def test_evaluate_rejudges_against_todays_trust_root():
    k = F.ec_key()
    t = F.trust(F.key_entry(k))
    row = _row(A.parse(F.envelope(F.statement_v1(), k), t))
    assert A.evaluate(row, t)["status"] == A.VERIFIED
    gone = A.evaluate(row, F.trust(F.key_entry(F.ec_key())))
    assert gone["status"] == A.UNVERIFIED and gone["reason"] == A.KEY_RETIRED
    assert A.evaluate(row, A.TrustRoot(()))["reason"] == A.NO_TRUST_ROOT


def test_a_key_restricted_to_other_builders_or_repos_does_not_vouch():
    k = F.ec_key()
    row = _row(A.parse(F.envelope(F.statement_v1(), k), F.trust(F.key_entry(k))))
    nb = A.evaluate(row, F.trust(F.key_entry(k, builders=["https://builder.example/*"])))
    assert nb["status"] == A.UNVERIFIED and "not trusted for builder" in nb["reason"]
    nr = A.evaluate(row, F.trust(F.key_entry(k, repos=["github.com/other/*"])))
    assert nr["status"] == A.VERIFIED and nr["sources"][0]["admitted"] is False
    facts = A.facts([nr])
    assert facts and not facts[0]["verified"] and "not trusted for" in facts[0]["why"]


def test_facts_are_one_per_source_and_subject_and_verified_only_when_admitted():
    k = F.ec_key()
    st = F.statement_v1(subjects=((F.DIGEST, "a"), (F.DIGEST2, "b")))
    t = F.trust(F.key_entry(k, repos=["github.com/acme/*"]))
    ev = A.evaluate(_row(A.parse(F.envelope(st, k), t)), t)
    facts = A.facts([ev])
    assert sorted(f["digest"] for f in facts) == [F.DIGEST, F.DIGEST2]
    assert all(f["verified"] and f["repo"] == F.REPO and f["commit"] == F.COMMIT for f in facts)


def test_a_non_string_type_is_a_refusal_not_a_crash():
    """A list or object in _type / predicateType is unhashable: the membership test used
    to raise TypeError (an HTTP 500) instead of refusing the document."""
    for field in ("_type", "predicateType"):
        st = dict(F.statement_v1(), **{field: ["https://slsa.dev/provenance/v1"]})
        with pytest.raises(A.AttestationError):
            A.parse(st)
        st = dict(F.statement_v1(), **{field: {"x": 1}})
        with pytest.raises(A.AttestationError):
            A.parse(st)


def test_a_build_naming_more_git_sources_than_the_bound_is_refused():
    deps = [{"uri": f"git+https://github.com/acme/r{i}@refs/heads/main",
             "digest": {"gitCommit": "%040x" % (i + 1)}} for i in range(A.MAX_SOURCES + 1)]
    with pytest.raises(A.AttestationError, match="git sources"):
        A.parse(F.statement_v1(deps=deps))


def test_a_token_in_a_source_uri_is_never_stored():
    """Adversarial pass. A clone URL can embed a CI job token, and a provenance generator
    copies what it is given. The repository still joins; the credential is not kept."""
    uri = "git+https://gitlab-ci-token:glcbt-SECRET@github.com/acme/api.git@refs/heads/main"
    att = A.parse(F.statement_v1(repo_uri=uri))
    (src,) = att.sources
    assert src.repo == "github.com/acme/api" and src.ref == "refs/heads/main"
    assert "SECRET" not in json.dumps(att.to_row())
    assert src.uri == "git+https://github.com/acme/api.git@refs/heads/main"
    assert A.uri_without_credentials("git@github.com:acme/api.git") == \
        "git@github.com:acme/api.git"
