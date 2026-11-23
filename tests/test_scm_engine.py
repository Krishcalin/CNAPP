"""P1.5 / P1.6 — the pure core of the SCM integration (engine/cnapp_scm.py).

Webhook verification for each provider (before anything is parsed), event normalisation,
the per-branch rules, the runner's completion record, the gate (aws_guardrail, D5: an
incomplete evaluation is never a pass) and what is written back to a pull request.
"""
import base64
import hashlib
import hmac
import json
import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_guardrail as G                                   # noqa: E402
from engine import cnapp_scm as S                                       # noqa: E402

SECRET = "a-webhook-secret-of-some-length"
BODY = b'{"action":"opened","number":7}'


def _gh_sig(body, secret=SECRET):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


# ═══════════════════════════════════════════════════════════════════════════════
#  Verification
# ═══════════════════════════════════════════════════════════════════════════════
def test_github_accepts_only_a_matching_sha256_signature():
    S.verify("github", BODY, {"X-Hub-Signature-256": _gh_sig(BODY)}, SECRET)
    S.verify("github", BODY, {"x-hub-signature-256": _gh_sig(BODY).upper().replace("SHA256", "sha256")},
             SECRET)                                     # header case and hex case are free
    bad = [{},                                           # no header
           {"X-Hub-Signature-256": _gh_sig(BODY, "another-secret-entirely")},
           {"X-Hub-Signature-256": _gh_sig(BODY + b" ")},             # a changed body
           {"X-Hub-Signature-256": "sha1=" + hmac.new(SECRET.encode(), BODY, hashlib.sha1).hexdigest()},
           {"X-Hub-Signature": "sha1=" + hmac.new(SECRET.encode(), BODY, hashlib.sha1).hexdigest()},
           {"X-Hub-Signature-256": "sha256=" + "0" * 64},
           {"X-Hub-Signature-256": "sha256=zz"},
           {"X-Hub-Signature-256": _gh_sig(BODY)[len("sha256="):]}]          # no method
    for h in bad:
        with pytest.raises(S.WebhookRejected):
            S.verify("github", BODY, h, SECRET)


def test_an_empty_secret_never_verifies_anything():
    for provider in S.PROVIDERS:
        with pytest.raises(S.WebhookRejected):
            S.verify(provider, BODY, {"X-Hub-Signature-256": _gh_sig(BODY, ""),
                                      "X-Hub-Signature": _gh_sig(BODY, ""),
                                      "X-Gitlab-Token": ""}, "", mode="token", now=1)


def test_the_comparison_is_constant_time():
    """Read the source: compare_digest, never ==, on every secret comparison."""
    import inspect
    src = inspect.getsource(S)
    for fn in (S.verify_github, S.verify_bitbucket, S.verify_gitlab):
        body = inspect.getsource(fn)
        assert "compare_digest" in body
        assert " == secret" not in body and "sig ==" not in body
    assert "X-Hub-Signature-256" in src


def test_bitbucket_verifies_x_hub_signature_and_refuses_another_method():
    S.verify("bitbucket", BODY, {"X-Hub-Signature": _gh_sig(BODY)}, SECRET)
    with pytest.raises(S.WebhookRejected):
        S.verify("bitbucket", BODY, {"X-Hub-Signature": "sha1=" + "0" * 40}, SECRET)
    with pytest.raises(S.WebhookRejected):
        S.verify("bitbucket", BODY, {"X-Hub-Signature-256": _gh_sig(BODY)}, SECRET)


def _whsec():
    return "whsec_" + base64.b64encode(b"k" * 32).decode()


def _gl_signed(body, token, msg="msg_1", ts=1000):
    key = base64.b64decode(token[len("whsec_"):])
    sig = base64.b64encode(hmac.new(key, f"{msg}.{ts}.".encode() + body, hashlib.sha256).digest())
    return {"webhook-id": msg, "webhook-timestamp": str(ts), "webhook-signature": "v1," + sig.decode()}


def test_gitlab_signing_token_mode():
    tok = _whsec()
    h = _gl_signed(BODY, tok)
    S.verify("gitlab", BODY, h, tok, mode="signing", now=1000)
    S.verify("gitlab", BODY, {**h, "webhook-signature": "v1,AAAA " + h["webhook-signature"]},
             tok, mode="signing", now=1000)              # one of several signatures matches
    for bad, now in (({**h, "webhook-timestamp": "1001"}, 1000),     # the timestamp is signed
                     (h, 1000 + S.SIGNING_TOLERANCE_SECONDS + 1),     # too old
                     (h, 1000 - S.SIGNING_TOLERANCE_SECONDS - 1),     # from the future
                     ({**h, "webhook-id": "msg_2"}, 1000),            # the id is signed
                     ({k: v for k, v in h.items() if k != "webhook-signature"}, 1000),
                     ({**h, "webhook-signature": h["webhook-signature"].replace("v1,", "v2,")}, 1000)):
        with pytest.raises(S.WebhookRejected):
            S.verify("gitlab", BODY, bad, tok, mode="signing", now=now)
    with pytest.raises(S.WebhookRejected):           # a changed body
        S.verify("gitlab", BODY + b"x", h, tok, mode="signing", now=1000)


def test_a_signing_connection_never_accepts_a_bare_secret_token():
    """No downgrade: whoever saw the token cannot use the weaker check on a connection
    that was set to signing."""
    tok = _whsec()
    with pytest.raises(S.WebhookRejected):
        S.verify("gitlab", BODY, {"X-Gitlab-Token": tok}, tok, mode="signing", now=1000)


def test_gitlab_secret_token_mode():
    S.verify("gitlab", BODY, {"X-Gitlab-Token": SECRET}, SECRET, mode="token", now=1)
    for h in ({}, {"X-Gitlab-Token": SECRET + "x"}, {"X-Gitlab-Token": SECRET[:-1]}):
        with pytest.raises(S.WebhookRejected):
            S.verify("gitlab", BODY, h, SECRET, mode="token", now=1)


def test_an_oversized_body_is_refused_before_verification():
    big = b"x" * (S.MAX_BODY_BYTES + 1)
    with pytest.raises(S.WebhookRejected, match="too large"):
        S.verify("github", big, {"X-Hub-Signature-256": _gh_sig(big)}, SECRET)


def test_delivery_ids_and_the_body_digest():
    assert S.delivery_id("github", {"X-GitHub-Delivery": "abc"}, BODY) == "abc"
    assert S.delivery_id("gitlab", {"webhook-id": "w", "Idempotency-Key": "i"}, BODY) == "w"
    assert S.delivery_id("gitlab", {"Idempotency-Key": "i"}, BODY) == "i"
    assert S.delivery_id("bitbucket", {"X-Request-UUID": "{u}"}, BODY) == "{u}"
    assert S.delivery_id("github", {}, BODY) == "body:" + hashlib.sha256(BODY).hexdigest()
    assert S.body_digest(BODY) == hashlib.sha256(BODY).hexdigest()


# ═══════════════════════════════════════════════════════════════════════════════
#  Events
# ═══════════════════════════════════════════════════════════════════════════════
SHA = "a" * 40
SHA2 = "b" * 40


def gh_pr(action="opened", head_repo="acme/app", base="main", head="feature", sha=SHA,
          installation=42, updated="2026-11-10T12:00:00Z"):
    return {"action": action, "number": 7, "installation": {"id": installation},
            "repository": {"full_name": "acme/app"},
            "pull_request": {"number": 7, "updated_at": updated,
                             "head": {"ref": head, "sha": sha, "repo": {"full_name": head_repo}},
                             "base": {"ref": base, "repo": {"full_name": "acme/app"}}}}


def gh_push(ref="refs/heads/main", after=SHA, deleted=False, pushed_at=1_700_000_000):
    return {"ref": ref, "after": after, "deleted": deleted, "installation": {"id": 42},
            "repository": {"full_name": "acme/app", "pushed_at": pushed_at}}


def test_github_pull_request_and_push():
    (e,), _ = S.parse_events("github", {"X-GitHub-Event": "pull_request"}, gh_pr())
    assert (e.kind, e.repo, e.stable_id, e.ref, e.base_branch, e.head_sha, e.pr_number, e.fork) == \
        ("pull_request", "acme/app", "42", "feature", "main", SHA, 7, False)
    assert e.event_time == 1794312000
    (p,), _ = S.parse_events("github", {"X-GitHub-Event": "push"}, gh_push())
    assert (p.kind, p.ref, p.base_branch, p.pr_number, p.event_time) == ("push", "main", "main", None, 1_700_000_000)


@pytest.mark.parametrize("payload,event,reason", [
    (gh_pr(action="closed"), "pull_request", "does not change the code"),
    (gh_pr(action="labeled"), "pull_request", "does not change the code"),
    (gh_push(ref="refs/tags/v1"), "push", "not a branch"),
    (gh_push(deleted=True), "push", "deleted branch"),
    (gh_push(after="0" * 40), "push", "deleted branch"),
    ({**gh_push(), "installation": None}, "push", "no App installation"),
    ({"zen": "x", "installation": {"id": 1}, "repository": {"full_name": "a/b"}}, "ping", "ping"),
    (gh_push(), "issues", "not one MonitorCloud scans on"),
    (gh_pr(sha="not-a-sha"), "pull_request", "no usable commit"),
    (gh_pr(head="feat;rm -rf /"), "pull_request", "no usable branch"),
    (gh_pr(head="a..b"), "pull_request", "no usable branch"),
])
def test_github_events_that_start_nothing(payload, event, reason):
    events, notes = S.parse_events("github", {"X-GitHub-Event": event}, payload)
    assert events == [] and any(reason in n for n in notes), notes


def test_a_fork_is_recognised_on_every_provider():
    (e,), _ = S.parse_events("github", {"X-GitHub-Event": "pull_request"},
                             gh_pr(head_repo="mallory/app"))
    assert e.fork
    (g,), _ = S.parse_events("gitlab", {"X-Gitlab-Event": "Merge Request Hook"},
                             gl_mr(source_project_id=99))
    assert g.fork
    (b,), _ = S.parse_events("bitbucket", {"X-Event-Key": "pullrequest:created"},
                             bb_pr(src_repo="mallory/app"))
    assert b.fork


def gl_mr(action="open", oldrev=None, source_project_id=5, iid=3):
    oa = {"iid": iid, "action": action, "source_branch": "feature", "target_branch": "main",
          "source_project_id": source_project_id, "target_project_id": 5,
          "last_commit": {"id": SHA}, "updated_at": "2026-11-10 12:00:00 UTC"}
    if oldrev:
        oa["oldrev"] = oldrev
    return {"object_kind": "merge_request", "project": {"id": 5, "path_with_namespace": "grp/sub/app"},
            "object_attributes": oa}


def test_gitlab_merge_request_and_push():
    (e,), _ = S.parse_events("gitlab", {"X-Gitlab-Event": "Merge Request Hook"}, gl_mr())
    assert (e.stable_id, e.repo, e.pr_number, e.ref, e.base_branch, e.fork, e.event_time) == \
        ("5", "grp/sub/app", 3, "feature", "main", False, 1794312000)
    events, notes = S.parse_events("gitlab", {"X-Gitlab-Event": "Merge Request Hook"},
                                   gl_mr(action="update"))
    assert events == [] and "no new commits" in notes[0]
    (u,), _ = S.parse_events("gitlab", {"X-Gitlab-Event": "Merge Request Hook"},
                             gl_mr(action="update", oldrev=SHA2))
    assert u.action == "update"
    push = {"object_kind": "push", "ref": "refs/heads/main", "after": SHA, "checkout_sha": SHA,
            "project": {"id": 5, "path_with_namespace": "grp/sub/app"}}
    (p,), _ = S.parse_events("gitlab", {"X-Gitlab-Event": "Push Hook"}, push)
    assert (p.kind, p.ref) == ("push", "main")
    gone = {**push, "after": "0" * 40, "checkout_sha": None}
    assert S.parse_events("gitlab", {"X-Gitlab-Event": "Push Hook"}, gone)[0] == []


def bb_pr(src_repo="acme/app", key="pullrequest:created"):
    return {"repository": {"full_name": "acme/app", "uuid": "{0b1f6471-1bf0-4dda-aec3-aaaa00000001}"},
            "pullrequest": {"id": 11, "updated_on": "2026-11-10T12:00:00.000000+00:00",
                            "source": {"branch": {"name": "feature"}, "commit": {"hash": "abcdef123456"},
                                       "repository": {"full_name": src_repo}},
                            "destination": {"branch": {"name": "main"},
                                            "repository": {"full_name": "acme/app"}}}}


def test_bitbucket_pull_request_and_push():
    (e,), _ = S.parse_events("bitbucket", {"X-Event-Key": "pullrequest:updated"}, bb_pr())
    assert (e.stable_id, e.pr_number, e.head_sha, e.base_branch, e.action) == \
        ("{0b1f6471-1bf0-4dda-aec3-aaaa00000001}", 11, "abcdef123456", "main", "updated")
    changes = [{"new": {"type": "branch", "name": f"b{i}", "target": {"hash": SHA}}} for i in range(8)]
    changes += [{"new": None}, {"new": {"type": "tag", "name": "v1", "target": {"hash": SHA}}}]
    push = {"repository": bb_pr()["repository"], "push": {"changes": changes}}
    events, notes = S.parse_events("bitbucket", {"X-Event-Key": "repo:push"}, push)
    assert len(events) == S.MAX_EVENTS_PER_DELIVERY
    assert any("3 more branch(es)" in n for n in notes), "a cut must say so"
    assert any("deleted branch" in n for n in notes) and any("tag" in n for n in notes)


def test_staleness_is_judged_on_the_events_own_signed_time():
    (e,), _ = S.parse_events("github", {"X-GitHub-Event": "push"}, gh_push(pushed_at=1000))
    assert not S.stale(e, 1000 + S.REPLAY_WINDOW_SECONDS)
    assert S.stale(e, 1001 + S.REPLAY_WINDOW_SECONDS)


# ═══════════════════════════════════════════════════════════════════════════════
#  Per-branch configuration
# ═══════════════════════════════════════════════════════════════════════════════
def test_the_default_configuration():
    cfg = S.validate_config("github", {})
    assert cfg["rules"] == [{"branches": ["*"], "events": ["pull_request"],
                             "pipeline": "overwatch-scan.yml", "mode": "warn", "fail_on": "HIGH"}]
    assert cfg["github_dispatch"] == "workflow_dispatch" and cfg["timeout_minutes"] == 60
    assert "github_dispatch" not in S.validate_config("gitlab", {})


@pytest.mark.parametrize("provider,cfg,msg", [
    ("github", {"rule": []}, "unknown config key"),
    ("github", {"rules": [{"failon": "HIGH"}]}, "unknown key"),
    ("github", {"rules": []}, "1 to 20"),
    ("github", {"rules": [{"mode": "enforce"}]}, "mode must be"),
    ("github", {"rules": [{"fail_on": "SEVERE"}]}, "fail_on"),
    ("github", {"rules": [{"events": ["merge"]}]}, "events"),
    ("github", {"rules": [{"events": []}]}, "events"),
    ("github", {"rules": [{"branches": ["main; rm -rf"]}]}, "branches"),
    ("github", {"rules": [{"pipeline": "../x.yml"}]}, "pipeline"),
    ("github", {"rules": [{"pipeline": "deploy.sh"}]}, "pipeline"),
    ("gitlab", {"rules": [{"pipeline": "x.yml"}]}, "leave it empty"),
    ("gitlab", {"github_dispatch": "workflow_dispatch"}, "GitHub bindings only"),
    ("github", {"timeout_minutes": 2}, "timeout_minutes"),
    ("github", {"timeout_minutes": True}, "timeout_minutes"),
    ("github", {"comment": "yes"}, "comment"),
])
def test_a_bad_configuration_is_refused_by_name(provider, cfg, msg):
    with pytest.raises(ValueError, match=msg):
        S.validate_config(provider, cfg)


def test_rules_match_the_target_branch_first_rule_wins():
    cfg = S.validate_config("github", {"rules": [
        {"branches": ["release/*"], "events": ["pull_request", "push"], "mode": "block"},
        {"branches": ["main"], "events": ["pull_request"], "mode": "warn"}]})
    (pr,), _ = S.parse_events("github", {"X-GitHub-Event": "pull_request"}, gh_pr(base="release/2"))
    assert S.match_rule(cfg, pr)["mode"] == "block"
    (main,), _ = S.parse_events("github", {"X-GitHub-Event": "pull_request"}, gh_pr(base="main"))
    assert S.match_rule(cfg, main)["mode"] == "warn"
    (push,), _ = S.parse_events("github", {"X-GitHub-Event": "push"}, gh_push())
    assert S.match_rule(cfg, push) is None              # main is not configured for push
    (dev,), _ = S.parse_events("github", {"X-GitHub-Event": "pull_request"}, gh_pr(base="dev"))
    assert S.match_rule(cfg, dev) is None


# ═══════════════════════════════════════════════════════════════════════════════
#  The completion record and the gate
# ═══════════════════════════════════════════════════════════════════════════════
def summary(engines=None, complete=True, undelivered=0, sha=SHA, code=0):
    engines = engines if engines is not None else [
        {"engine": "gitleaks", "lane": "sast:secrets", "complete": True, "posted": True},
        {"engine": "opengrep", "lane": "sast", "complete": True, "posted": True}]
    return S.validate_summary({"complete": complete, "exit_code": code, "undelivered": undelivered,
                               "scanned_sha": sha, "engines": engines})


def finding(sev="HIGH", path="app.py", line=3, rule="R1", secret=False, kind="sast"):
    return {"kind": kind, "severity": sev, "rule": rule, "title": rule, "path": path, "line": line,
            "message": "msg", "secret": secret}


def doc(engine="gitleaks", lane="sast:secrets", findings=(), complete=True):
    return {"engine": engine, "lane": lane, "complete": complete, "findings": list(findings),
            "dropped": 0}


def facts(mode="block", fail_on="HIGH", **kw):
    base = dict(mode=mode, fail_on=fail_on, head_sha=SHA, summary=summary(),
                docs=[doc(), doc("opengrep", "sast")])
    base.update(kw)
    return S.RunFacts(**base)


@pytest.mark.parametrize("bad", [
    None, [], {"complete": "yes", "exit_code": 0, "engines": []},
    {"complete": True, "exit_code": 3, "engines": []},
    {"complete": True, "exit_code": 0, "engines": [{"engine": "Bad Name", "lane": "sast", "complete": True}]},
    {"complete": True, "exit_code": 0, "engines": [{"engine": "a", "lane": "sast", "complete": 1}]},
    {"complete": True, "exit_code": 0, "engines": [{"engine": "a", "lane": "sast", "complete": True},
                                                   {"engine": "a", "lane": "sast", "complete": True}]},
    {"complete": True, "exit_code": 0, "scanned_sha": "xyz", "engines": []},
    {"complete": True, "exit_code": 0, "undelivered": -1, "engines": []},
])
def test_a_malformed_completion_record_is_refused(bad):
    with pytest.raises(ValueError):
        S.validate_summary(bad)


def test_a_complete_clean_run_is_the_only_success():
    v = S.decide(facts(), "main", 100)
    assert v.verified and v.exit_code == 0
    assert S.conclusion("github", v) == "success"
    assert S.conclusion("gitlab", v) == "success"
    assert S.conclusion("bitbucket", v) == "SUCCESSFUL"


def test_a_violation_in_block_mode_fails():
    v = S.decide(facts(docs=[doc(findings=[finding("CRITICAL", secret=True)]), doc("opengrep", "sast")]),
                 "main", 100)
    assert v.action == G.BLOCK_ACTION and S.conclusion("github", v) == "failure"
    assert S.conclusion("gitlab", v) == "failed" and S.conclusion("bitbucket", v) == "FAILED"


def test_below_the_threshold_is_not_a_violation():
    v = S.decide(facts(fail_on="CRITICAL", docs=[doc(findings=[finding("HIGH")]), doc("opengrep", "sast")]),
                 "main", 100)
    assert v.exit_code == 0 and not v.violations


def test_warn_mode_passes_with_warnings_verified():
    v = S.decide(facts(mode="warn", docs=[doc(findings=[finding()]), doc("opengrep", "sast")]), "main", 100)
    assert v.action == G.WARN_ACTION and v.verified and v.exit_code == 0
    assert S.status_title(v) == "MonitorCloud: passed with warnings"


def test_suppressed_findings_are_not_violations():
    f = {**finding("CRITICAL", kind="vuln"), "suppressed": True}
    v = S.decide(facts(docs=[doc(findings=[f]), doc("opengrep", "sast")]), "main", 100)
    assert v.exit_code == 0


INCOMPLETE_CASES = {
    "dispatch failed": dict(dispatched=False, dispatch_detail="HTTP 404", summary=None, docs=[]),
    "timed out": dict(summary=None, docs=[], timed_out=True),
    "not reported yet": dict(summary=None, docs=[]),
    "runner incomplete": dict(summary=summary(complete=False)),
    "undelivered": dict(summary=summary(undelivered=1)),
    "no scanned sha": dict(summary=summary(sha="")),
    "another commit": dict(summary=summary(sha=SHA2)),
    "engine incomplete": dict(summary=summary(engines=[
        {"engine": "gitleaks", "lane": "sast:secrets", "complete": False, "posted": True, "reason": "x"},
        {"engine": "opengrep", "lane": "sast", "complete": True, "posted": True}])),
    "engine not posted": dict(summary=summary(engines=[
        {"engine": "gitleaks", "lane": "sast:secrets", "complete": True, "posted": False},
        {"engine": "opengrep", "lane": "sast", "complete": True, "posted": True}])),
    "posted but never received": dict(docs=[doc()]),
    "doc says incomplete": dict(docs=[doc(complete=False), doc("opengrep", "sast")]),
    "stray engine": dict(docs=[doc(), doc("opengrep", "sast"), doc("checkov", "sast:iac")]),
    "no engines": dict(summary=summary(engines=[]), docs=[]),
}


@pytest.mark.parametrize("case", sorted(INCOMPLETE_CASES))
@pytest.mark.parametrize("mode", G.MODES)
def test_an_incomplete_run_is_never_a_success(case, mode):
    v = S.decide(facts(mode=mode, **INCOMPLETE_CASES[case]), "main", 100)
    assert not v.verified
    assert v.exit_code in (G.EXIT_BLOCKED, G.EXIT_UNVERIFIED)
    for p in S.PROVIDERS:
        assert S.conclusion(p, v) != S.CONCLUSIONS[p][G.EXIT_OK]
    if mode == "block":
        assert S.conclusion("github", v) == "failure"          # strictest mode decides (D5)
    else:
        assert S.conclusion("github", v) == "neutral"          # degraded allow, exit 2
        assert S.conclusion("gitlab", v) == "skipped" and S.conclusion("bitbucket", v) == "STOPPED"
        assert "not a pass" in S.status_title(v)


def test_a_blocking_violation_found_before_the_gap_still_blocks():
    v = S.decide(facts(summary=summary(complete=False),
                       docs=[doc(findings=[finding("CRITICAL")]), doc("opengrep", "sast")]),
                 "main", 100)
    assert v.action == G.BLOCK_ACTION and v.outcome == G.PARTIAL


def test_the_partial_detail_names_what_was_not_evaluated():
    v = S.decide(facts(mode="audit", **INCOMPLETE_CASES["another commit"]), "main", 100)
    assert "scanned commit bbbbbbbbbbbb, not aaaaaaaaaaaa" in v.reason
    assert S.SCAN_POLICY in v.unevaluated


def test_bitbucket_short_hashes_match_by_prefix_both_ways():
    assert S._sha_matches("abcdef123456", "abcdef123456" + "0" * 28)
    assert S._sha_matches("abcdef123456" + "0" * 28, "abcdef123456")
    assert not S._sha_matches("abcdef", "abcdef")             # too short to mean anything
    assert not S._sha_matches("abcdef1234", "abcdef1235")


def test_success_is_reachable_only_through_a_verified_evaluation_randomised():
    """Whatever the facts, a ``success`` status implies a verified, complete evaluation."""
    rnd = random.Random(7)
    seen = set()
    for _ in range(600):
        engines = [{"engine": e, "lane": lane, "complete": rnd.random() > 0.15,
                    "posted": rnd.random() > 0.1}
                   for e, lane in (("gitleaks", "sast:secrets"), ("opengrep", "sast"),
                                   ("trivy-fs", "cve"), ("checkov", "sast:iac"))
                   if rnd.random() > 0.2]
        docs = [doc(e["engine"], e["lane"], complete=rnd.random() > 0.1,
                    findings=[finding(rnd.choice(S.SEVERITIES))] if rnd.random() > 0.6 else [])
                for e in engines if rnd.random() > 0.1]
        f = S.RunFacts(mode=rnd.choice(G.MODES), fail_on=rnd.choice(S.SEVERITIES), head_sha=SHA,
                       dispatched=rnd.random() > 0.05,
                       summary=(None if rnd.random() < 0.1 else summary(
                           engines=engines, complete=rnd.random() > 0.2,
                           undelivered=rnd.choice([0, 0, 0, 1]),
                           sha=rnd.choice([SHA, SHA, SHA, SHA2, ""]))),
                       docs=docs, timed_out=rnd.random() < 0.5)
        v = S.decide(f, "main", 1)
        c = S.conclusion("github", v)
        seen.add(c)
        if c == "success":
            assert v.verified and v.outcome == G.EVALUATED and not v.unevaluated
    assert {"success", "failure", "neutral"} <= seen, "the randomised walk is vacuous"


# ═══════════════════════════════════════════════════════════════════════════════
#  What is written back
# ═══════════════════════════════════════════════════════════════════════════════
class _F:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def test_a_secret_scanners_message_is_never_kept():
    f = _F(rule_id="aws-access-token", rule_name="AWS key", message="found AKIAABCDEFGHIJKLMNOP here",
           severity="CRITICAL", location="src/app.py", start_line=4, cwe="CWE-798")
    r = S.reduce_sast(f, secret=True)
    assert r["message"] == "" and r["secret"] and r["path"] == "src/app.py" and r["line"] == 4
    r2 = S.reduce_sast(f, secret=False)
    assert "AKIA" not in r2["message"] and "[redacted]" in r2["message"]


def test_a_path_that_climbs_or_is_absolute_is_dropped():
    for bad in ("../etc/passwd", "/etc/passwd", "a/../../b"):
        assert S.reduce_sast(_F(rule_id="r", rule_name="", message="", severity="LOW",
                                location=bad, start_line=1, cwe=None), secret=False)["path"] == ""


def _verdict(**kw):
    return S.decide(facts(**kw), "main", 100)


def test_the_comment_carries_only_code_spans_and_no_secret():
    nasty = {**finding("CRITICAL"), "rule": "@security-team please ![x](https://evil.example/p.png)",
             "path": "src/`x`|y.py", "message": "ghp_" + "A" * 36}
    secret = {**finding("HIGH", secret=True), "rule": "github-pat"}
    docs = [doc(findings=[nasty, secret]), doc("opengrep", "sast")]
    v = _verdict(docs=docs)
    body = S.render_comment(binding_id="scmb-0123456789abcdef", head_sha=SHA, verdict=v,
                            provider="github", docs=docs, link="https://hub.example/findings")
    assert body.startswith(S.marker("scmb-0123456789abcdef"))
    assert "ghp_" not in body
    assert "`@security-team please ![x](https://evil.example/p.png)`" in body
    assert "\\|y.py" in body and "`x`" not in body           # no early close, no table break
    assert "github-pat (value not shown)" in body
    for line in body.splitlines():
        if line.startswith("| CRITICAL") or line.startswith("| HIGH"):
            assert "@" not in line.replace("`@security-team", "")


def test_the_comment_says_when_it_is_not_a_pass_and_counts_beyond_its_rows():
    many = [finding("LOW", line=i, rule=f"R{i}") for i in range(1, 40)]
    docs = [doc(findings=many), doc("opengrep", "sast")]
    v = _verdict(mode="audit", summary=summary(complete=False), docs=docs)
    body = S.render_comment(binding_id="scmb-0123456789abcdef", head_sha=SHA, verdict=v,
                            provider="gitlab", docs=docs)
    assert "This is not a pass" in body and "`skipped`" in body
    assert f"+{39 - S.COMMENT_ROWS} more, see MonitorCloud" in body


def test_a_dropped_count_is_shown_too():
    docs = [{**doc(findings=[finding()]), "dropped": 5}, doc("opengrep", "sast")]
    body = S.render_comment(binding_id="scmb-0123456789abcdef", head_sha=SHA,
                            verdict=_verdict(docs=docs), provider="github", docs=docs)
    assert "+5 more, see MonitorCloud" in body


def test_patch_added_lines():
    patch = "@@ -1,3 +1,4 @@\n a\n-b\n+B\n+C\n c\n@@ -10,2 +11,3 @@\n x\n+y\n z\n\\ No newline at end of file"
    assert S.parse_patch_added_lines(patch) == {2, 3, 12}
    assert S.parse_patch_added_lines("") == set()


def test_annotations_only_on_changed_lines_most_severe_first_and_capped_visibly():
    findings = [finding("LOW", path="a.py", line=i, rule=f"L{i}") for i in range(1, 201)]
    findings += [finding("CRITICAL", path="a.py", line=500, rule="C"),
                 finding("HIGH", path="b.py", line=1, rule="unchanged"),
                 {**finding("HIGH", path="a.py", line=7, rule="gl"), "secret": True,
                  "message": "should never appear"},
                 {**finding("HIGH", kind="vuln"), "path": "", "line": None}]
    changed = {"a.py": set(range(1, 501))}
    anns, more = S.build_annotations([doc(findings=findings)], changed)
    assert len(anns) == S.ANNOTATION_CAP and more == 202 - S.ANNOTATION_CAP
    assert anns[0]["title"].startswith("CRITICAL") and anns[0]["annotation_level"] == "failure"
    assert not any(a["path"] == "b.py" for a in anns)
    sec = next(a for a in anns if "gl" in a["title"])
    assert "should never appear" not in sec["message"] and "not shown" in sec["message"]
    batches = S.annotation_batches(anns)
    assert [len(b) for b in batches] == [50, 50, 50]
    assert S.build_annotations([doc(findings=findings)], None) == ([], 0)


def test_the_check_output_is_bounded_and_honest():
    v = _verdict(mode="warn", summary=None, docs=[], timed_out=True)
    out = S.check_output(verdict=v, provider="github", docs=[], link="",
                         annotations_note="+3 more annotations, see MonitorCloud.")
    assert out["title"] == "MonitorCloud: not evaluated — not a pass"
    assert "Not a pass" in out["summary"] and "+3 more annotations" in out["summary"]
    assert len(out["summary"]) <= 65000


# ═══════════════════════════════════════════════════════════════════════════════
#  The adversarial pass: each of these was wrong once
# ═══════════════════════════════════════════════════════════════════════════════
def test_every_engine_the_runner_ships_has_a_lane_the_hub_accepts_and_a_category():
    """The completion record is built by the runner and validated here. They were written
    apart: the runner's ``sast:ci-cd`` lane was refused, so every real run would have
    been a 400 at completion and then a timeout."""
    from engine import cnapp_scan_runner as R
    record = {"complete": True, "exit_code": 0, "scanned_sha": SHA, "engines": [
        {"engine": e.name, "lane": e.lane, "complete": True, "posted": True}
        for e in R.ENGINES]}
    clean = S.validate_summary(record)
    assert len(clean["engines"]) == len(R.ENGINES) <= S.MAX_ENGINES
    for e in R.ENGINES:
        assert S.category_for(e.name, e.lane) != "other", e.name
        assert S.category_for("renamed-" + e.name, e.lane) != "other", e.lane
    assert R.SCM_RUN_RE.pattern.replace(r"\Z", "$") == r"^scmr-[0-9a-f]{32}$"


def test_a_runner_that_exited_2_is_not_complete_whatever_its_flag_says():
    v = _verdict(mode="warn", summary=summary(code=2), docs=[doc(), doc("opengrep", "sast")])
    assert v.exit_code == G.EXIT_UNVERIFIED and not v.verified
    v = _verdict(mode="block", summary=summary(code=2), docs=[doc(), doc("opengrep", "sast")])
    assert v.exit_code == G.EXIT_BLOCKED


def test_prose_outside_a_code_span_cannot_mention_link_or_embed():
    """The headline carries the runner's own reasons and the target branch's name."""
    hostile = "@org/everyone ![x](https://evil.example/p.png) <img src=x> [a](b) `c` |d|"
    out = S.inert(hostile)
    assert "@org" not in out and "](" not in out and "<img" not in out and "://" not in out
    assert "ghp_" + "B" * 36 not in S.inert("token ghp_" + "B" * 36)
    engines = [{"engine": "opengrep", "lane": "sast", "complete": False, "posted": True,
                "reason": hostile}]
    v = _verdict(mode="warn", summary=summary(engines=engines, complete=False, code=2),
                 docs=[doc("opengrep", "sast")])
    body = S.render_comment(binding_id="scmb-1", head_sha=SHA, verdict=v, provider="github",
                            docs=[doc("opengrep", "sast")])
    check = S.check_output(verdict=v, provider="github", docs=[doc("opengrep", "sast")], link="")
    for text in (body, check["summary"]):
        assert "@org/everyone" not in text and "![x](" not in text and "<img" not in text
        assert "https://evil.example" not in text
