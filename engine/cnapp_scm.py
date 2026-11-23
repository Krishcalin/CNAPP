#!/usr/bin/env python3
"""cnapp_scm.py — the pure core of the SCM integration (AccuKnox parity P1.5 / P1.6).

What GitHub, GitLab and Bitbucket send the hub, what the hub decides from it, and what it
writes back to a pull request. No I/O, no clock, no SDK: the hub (``hub/cnapp_scm.py``)
reads secrets, talks to the provider through the connector egress seam and keeps the
ledgers; everything that decides anything is here, where a test can reach it.

THE SHAPE (plan row P1.5): the hub never clones code. A webhook says "this commit is
ready"; the hub asks the customer's OWN pipeline (one that already runs the P1.2
overwatch-scan wrapper) to scan it; the runner posts its documents to ``/ingest`` and a
completion record; the hub decides a gate verdict from what arrived and decorates the
pull request. The hub's only new traffic is to the provider's API, through the connector
seam's SSRF guard.

WEBHOOK VERIFICATION, before a byte of the body is parsed
----------------------------------------------------------
GitHub
    ``X-Hub-Signature-256: sha256=<hex>``, HMAC-SHA256 of the raw body under the App's
    webhook secret, compared in constant time. GitHub Docs, "Validating webhook
    deliveries" (docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries).
    The legacy SHA-1 ``X-Hub-Signature`` is never accepted. The page describes no replay
    protection, and ``X-GitHub-Delivery`` is NOT covered by the signature, so the hub's
    ledger keys on the signed body as well as the delivery id (``body_digest``).
GitLab
    Two modes, chosen per connection, never mixed:
    ``signing`` (GitLab 19.0+, GA 19.1): ``webhook-signature: v1,<base64>``, HMAC-SHA256
    over ``{webhook-id}.{webhook-timestamp}.{body}`` with the key base64-decoded from the
    ``whsec_`` signing token; the timestamp must be recent. ``token``: the legacy
    ``X-Gitlab-Token`` shared secret, compared in constant time. GitLab Docs, "Webhooks",
    delivery headers and signing tokens (docs.gitlab.com/user/project/integrations/
    webhooks/). GitLab's own page recommends signing tokens for new webhooks: a secret
    token authenticates the sender, not the content.
Bitbucket Cloud
    ``X-Hub-Signature: sha256=<hex>``, HMAC of the raw body under the webhook's secret.
    Atlassian Support, "Manage webhooks" (support.atlassian.com/bitbucket-cloud/docs/
    manage-webhooks/). The method is read from the header and only ``sha256`` is
    accepted: Atlassian says the method may change, and a weaker one is not followed.

THE GATE (plan row P1.6) is ``engine.aws_guardrail``'s, unchanged. Each engine category the
run reported (secrets, code, IaC, pipeline, dependencies, image) is a policy in the branch
rule's mode, plus a ``scan`` policy that only a complete, delivered run of the commit the
webhook named can evaluate. Anything less is PARTIAL, a run that never reported is
TIMEOUT, a pipeline that could not be started is UNAVAILABLE; ``aws_guardrail.decide``
then applies D5: an incomplete evaluation follows the strictest configured mode and is
never a pass. The provider status follows the verdict's exit code: 0 is the only path to
``success``; 1 is a failure; 2 (an allow nobody verified) is GitHub's ``neutral``,
GitLab's ``skipped`` and Bitbucket's ``STOPPED``, each with a title saying it is not a
pass. There is no break-glass through a pull request.
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from engine import aws_guardrail as G

PROVIDERS = ("github", "gitlab", "bitbucket")
EVENTS = ("push", "pull_request")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "": 0}

#: The largest webhook body the hub reads. GitHub caps payloads at 25 MB but a push or
#: pull request event is a few tens of kilobytes; nothing the hub uses needs more.
MAX_BODY_BYTES = 2 * 1024 * 1024
#: How old an event may be, by the event's OWN signed timestamp where it carries one.
REPLAY_WINDOW_SECONDS = 72 * 3600
#: How long the delivery ledger remembers a delivery id and a body digest. Longer than the
#: replay window, so a replayed body without a timestamp is still a duplicate for a month.
LEDGER_RETENTION_SECONDS = 30 * 86400
#: GitLab signing tokens: the tolerance on ``webhook-timestamp`` (Standard Webhooks' own).
SIGNING_TOLERANCE_SECONDS = 300
#: One delivery may name several branches (a Bitbucket push); at most this many runs.
MAX_EVENTS_PER_DELIVERY = 5

GITLAB_MODES = ("signing", "token")
GITHUB_DISPATCH = ("workflow_dispatch", "repository_dispatch")

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_SHA = re.compile(r"^[0-9a-f]{7,64}$")


class WebhookRejected(Exception):
    """The request did not prove it came from the provider. The hub answers 401 with a
    fixed detail: the reason is for the hub's own log, never echoed to the caller."""


def header(headers: Mapping[str, str], name: str) -> str:
    """Case-insensitive header read; '' when absent. HTTP header names are
    case-insensitive and ASGI servers lower-case them."""
    want = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == want:
            return str(v)
    return ""


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def _hmac_hex(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _hex_signature(value: str, method_required: str = "sha256") -> str:
    """``sha256=<hex>`` → ``<hex>`` (lower-case), or WebhookRejected."""
    method, sep, sig = (value or "").partition("=")
    if not sep or method.strip().lower() != method_required:
        raise WebhookRejected("signature header missing or not %s" % method_required)
    sig = sig.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sig):
        raise WebhookRejected("signature is not a SHA-256 hex digest")
    return sig


def verify_github(body: bytes, headers: Mapping[str, str], secret: str) -> None:
    if not secret:
        raise WebhookRejected("no webhook secret configured")
    sig = _hex_signature(header(headers, "X-Hub-Signature-256"))
    if not hmac.compare_digest(sig, _hmac_hex(secret, body)):
        raise WebhookRejected("signature mismatch")


def verify_bitbucket(body: bytes, headers: Mapping[str, str], secret: str) -> None:
    if not secret:
        raise WebhookRejected("no webhook secret configured")
    sig = _hex_signature(header(headers, "X-Hub-Signature"))
    if not hmac.compare_digest(sig, _hmac_hex(secret, body)):
        raise WebhookRejected("signature mismatch")


def _signing_key(token: str) -> bytes:
    raw = token[len("whsec_"):] if token.startswith("whsec_") else token
    try:
        return base64.b64decode(raw, validate=True)
    except (ValueError, TypeError):
        raise WebhookRejected("the configured signing token is not base64")


def verify_gitlab(body: bytes, headers: Mapping[str, str], secret: str, *,
                  mode: str, now: int) -> None:
    """``signing``: Standard-Webhooks HMAC with a fresh timestamp. ``token``: the legacy
    shared secret. A connection set to ``signing`` never accepts a bare token: that would
    let anyone who saw the token downgrade the check."""
    if not secret:
        raise WebhookRejected("no webhook secret configured")
    if mode == "token":
        got = header(headers, "X-Gitlab-Token")
        if not got or not hmac.compare_digest(got.encode("utf-8"), secret.encode("utf-8")):
            raise WebhookRejected("token mismatch")
        return
    if mode != "signing":
        raise WebhookRejected("unknown GitLab verification mode")
    msg_id = header(headers, "webhook-id")
    ts = header(headers, "webhook-timestamp")
    sigs = header(headers, "webhook-signature")
    if not (msg_id and ts and sigs):
        raise WebhookRejected("signing headers missing")
    if not re.fullmatch(r"\d{1,12}", ts):
        raise WebhookRejected("webhook-timestamp is not an integer")
    if abs(int(now) - int(ts)) > SIGNING_TOLERANCE_SECONDS:
        raise WebhookRejected("webhook-timestamp outside the tolerance")
    signed = msg_id.encode("utf-8") + b"." + ts.encode("utf-8") + b"." + (body or b"")
    want = base64.b64encode(hmac.new(_signing_key(secret), signed, hashlib.sha256).digest())
    for entry in sigs.split():
        version, sep, value = entry.partition(",")
        if sep and version == "v1" and hmac.compare_digest(value.encode("ascii", "replace"), want):
            return
    raise WebhookRejected("signature mismatch")


def verify(provider: str, body: bytes, headers: Mapping[str, str], secret: str, *,
           mode: str = "", now: int = 0) -> None:
    if len(body or b"") > MAX_BODY_BYTES:
        raise WebhookRejected("body too large")
    if provider == "github":
        return verify_github(body, headers, secret)
    if provider == "gitlab":
        return verify_gitlab(body, headers, secret, mode=mode, now=now)
    if provider == "bitbucket":
        return verify_bitbucket(body, headers, secret)
    raise WebhookRejected("unknown provider")


def delivery_id(provider: str, headers: Mapping[str, str], body: bytes) -> str:
    """The provider's id for this delivery (stable across its retries where the provider
    makes it so), else the body digest. Never trusted alone: see ``body_digest``."""
    names = {"github": ("X-GitHub-Delivery",),
             "gitlab": ("webhook-id", "Idempotency-Key", "X-Gitlab-Event-UUID"),
             "bitbucket": ("X-Request-UUID",)}.get(provider, ())
    for n in names:
        v = header(headers, n).strip()
        if v:
            return v[:128]
    return "body:" + body_digest(body)


# ═══════════════════════════════════════════════════════════════════════════════
#  Events
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class ScmEvent:
    """One thing a run may be dispatched for, normalised across providers."""
    provider: str
    kind: str                     # push | pull_request
    repo: str                     # full name as the provider sent it
    stable_id: str                # GitHub installation id / GitLab project id / Bitbucket repo uuid
    ref: str                      # the branch the pipeline runs on
    base_branch: str              # the branch a rule is matched against
    head_sha: str
    pr_number: Optional[int] = None
    fork: bool = False
    event_time: Optional[int] = None
    action: str = ""

    @property
    def repo_key(self) -> str:
        return repo_key(self.repo)


def repo_key(repo: str) -> str:
    return (repo or "").strip().strip("/").lower()


def _iso_epoch(value) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    s = str(value or "").strip()
    if not s:
        return None
    s = s.replace(" UTC", "Z").replace(" ", "T", 1)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return int(d.timestamp())


def _d(obj, *path):
    for p in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(p)
    return obj


def _branch_of(ref: str) -> Optional[str]:
    r = str(ref or "")
    return r[len("refs/heads/"):] if r.startswith("refs/heads/") else None


def _zero(sha: str) -> bool:
    return not sha or set(sha) == {"0"}


def _github_events(event: str, p: dict) -> Tuple[List[ScmEvent], List[str]]:
    repo = str(_d(p, "repository", "full_name") or "")
    inst = _d(p, "installation", "id")
    stable = str(inst) if isinstance(inst, int) and not isinstance(inst, bool) else ""
    if not repo or not stable:
        return [], ["the event names no repository or no App installation"]
    if event == "push":
        branch = _branch_of(p.get("ref"))
        sha = str(p.get("after") or "").lower()
        if branch is None:
            return [], ["a push to a tag or another ref, not a branch"]
        if p.get("deleted") or _zero(sha):
            return [], ["a deleted branch"]
        return [ScmEvent("github", "push", repo, stable, branch, branch, sha,
                         event_time=_iso_epoch(_d(p, "repository", "pushed_at")),
                         action="push")], []
    if event == "pull_request":
        action = str(p.get("action") or "")
        if action not in ("opened", "reopened", "synchronize", "ready_for_review"):
            return [], [f"pull request action '{action}' does not change the code"]
        pr = p.get("pull_request") or {}
        head_repo = str(_d(pr, "head", "repo", "full_name") or "")
        base_repo = str(_d(pr, "base", "repo", "full_name") or repo)
        number = p.get("number") or pr.get("number")
        return [ScmEvent("github", "pull_request", repo, stable,
                         str(_d(pr, "head", "ref") or ""), str(_d(pr, "base", "ref") or ""),
                         str(_d(pr, "head", "sha") or "").lower(),
                         pr_number=int(number) if isinstance(number, int) else None,
                         fork=repo_key(head_repo) != repo_key(base_repo),
                         event_time=_iso_epoch(pr.get("updated_at")), action=action)], []
    if event == "ping":
        return [], ["ping"]
    return [], [f"event '{event}' is not one MonitorCloud scans on"]


def _gitlab_events(event: str, p: dict) -> Tuple[List[ScmEvent], List[str]]:
    repo = str(_d(p, "project", "path_with_namespace") or "")
    pid = _d(p, "project", "id")
    if pid is None:
        pid = p.get("project_id")
    stable = str(pid) if isinstance(pid, int) and not isinstance(pid, bool) else ""
    if not repo or not stable:
        return [], ["the event names no project"]
    kind = p.get("object_kind")
    if kind == "push" or event == "Push Hook":
        branch = _branch_of(p.get("ref"))
        sha = str(p.get("checkout_sha") or p.get("after") or "").lower()
        if branch is None:
            return [], ["a push to a tag or another ref, not a branch"]
        if _zero(str(p.get("after") or "")) or _zero(sha):
            return [], ["a deleted branch"]
        return [ScmEvent("gitlab", "push", repo, stable, branch, branch, sha,
                         action="push")], []
    if kind == "merge_request" or event == "Merge Request Hook":
        oa = p.get("object_attributes") or {}
        action = str(oa.get("action") or "")
        if action not in ("open", "reopen", "update"):
            return [], [f"merge request action '{action}' does not change the code"]
        if action == "update" and not oa.get("oldrev"):
            return [], ["a merge request update with no new commits"]
        iid = oa.get("iid")
        src, tgt = oa.get("source_project_id"), oa.get("target_project_id")
        return [ScmEvent("gitlab", "pull_request", repo, stable,
                         str(oa.get("source_branch") or ""), str(oa.get("target_branch") or ""),
                         str(_d(oa, "last_commit", "id") or "").lower(),
                         pr_number=int(iid) if isinstance(iid, int) else None,
                         fork=src != tgt, event_time=_iso_epoch(oa.get("updated_at")),
                         action=action)], []
    return [], [f"event '{event or kind}' is not one MonitorCloud scans on"]


def _bitbucket_events(event: str, p: dict) -> Tuple[List[ScmEvent], List[str]]:
    repo = str(_d(p, "repository", "full_name") or "")
    stable = str(_d(p, "repository", "uuid") or "").lower()
    if not repo or not stable:
        return [], ["the event names no repository"]
    if event == "repo:push":
        out, notes = [], []
        for ch in (_d(p, "push", "changes") or []):
            new = (ch or {}).get("new") if isinstance(ch, dict) else None
            if not isinstance(new, dict):
                notes.append("a deleted branch")
                continue
            if new.get("type") != "branch":
                notes.append("a push to a tag, not a branch")
                continue
            sha = str(_d(new, "target", "hash") or "").lower()
            if not sha:
                notes.append("a push change with no commit")
                continue
            out.append(ScmEvent("bitbucket", "push", repo, stable, str(new.get("name") or ""),
                                str(new.get("name") or ""), sha, action="push"))
        return out, notes
    if event in ("pullrequest:created", "pullrequest:updated"):
        pr = p.get("pullrequest") or {}
        src_repo = str(_d(pr, "source", "repository", "full_name") or "")
        dst_repo = str(_d(pr, "destination", "repository", "full_name") or repo)
        number = pr.get("id")
        return [ScmEvent("bitbucket", "pull_request", repo, stable,
                         str(_d(pr, "source", "branch", "name") or ""),
                         str(_d(pr, "destination", "branch", "name") or ""),
                         str(_d(pr, "source", "commit", "hash") or "").lower(),
                         pr_number=int(number) if isinstance(number, int) else None,
                         fork=repo_key(src_repo) != repo_key(dst_repo),
                         event_time=_iso_epoch(pr.get("updated_on")),
                         action=event.split(":", 1)[1])], []
    return [], [f"event '{event}' is not one MonitorCloud scans on"]


def event_name(provider: str, headers: Mapping[str, str]) -> str:
    return header(headers, {"github": "X-GitHub-Event", "gitlab": "X-Gitlab-Event",
                            "bitbucket": "X-Event-Key"}.get(provider, "")).strip()


def parse_events(provider: str, headers: Mapping[str, str], payload) -> Tuple[List[ScmEvent], List[str]]:
    """The runs a VERIFIED delivery asks for, and why anything else was ignored. Each
    event is checked for a usable branch and commit; a malformed one is ignored with a
    reason rather than dispatched with a guess."""
    if not isinstance(payload, dict):
        return [], ["the payload is not a JSON object"]
    ev = event_name(provider, headers)
    fn = {"github": _github_events, "gitlab": _gitlab_events,
          "bitbucket": _bitbucket_events}.get(provider)
    if fn is None:
        return [], ["unknown provider"]
    events, notes = fn(ev, payload)
    good = []
    for e in events:
        if not e.ref or not _safe_ref(e.ref) or not e.base_branch:
            notes.append("an event with no usable branch name")
        elif not _SHA.match(e.head_sha):
            notes.append("an event with no usable commit id")
        elif e.kind == "pull_request" and not e.pr_number:
            notes.append("a pull request event with no number")
        else:
            good.append(e)
    if len(good) > MAX_EVENTS_PER_DELIVERY:
        notes.append(f"{len(good) - MAX_EVENTS_PER_DELIVERY} more branch(es) in this delivery "
                     f"were not dispatched (at most {MAX_EVENTS_PER_DELIVERY} per delivery)")
        good = good[:MAX_EVENTS_PER_DELIVERY]
    return good, notes


_REF_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+-]{0,254}$")


def _safe_ref(ref: str) -> bool:
    """A branch name the hub will hand to a provider API: no whitespace, no ``..``, no
    control or shell characters. Git allows more; the API calls below need no more."""
    return bool(_REF_OK.match(ref or "")) and ".." not in ref and not ref.endswith((".lock", "/"))


def stale(event: ScmEvent, now: int) -> bool:
    """An event whose own signed timestamp is older than the replay window."""
    return event.event_time is not None and int(now) - int(event.event_time) > REPLAY_WINDOW_SECONDS


# ═══════════════════════════════════════════════════════════════════════════════
#  Per-branch configuration
# ═══════════════════════════════════════════════════════════════════════════════
DEFAULT_PIPELINE = {"github": "overwatch-scan.yml", "gitlab": "", "bitbucket": "overwatch-scan"}
_PIPELINE_RE = {
    "github": re.compile(r"^(?:[A-Za-z0-9._-]{1,100}\.ya?ml|[0-9]{1,20})$"),
    "gitlab": re.compile(r"^$"),
    "bitbucket": re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,99}$"),
}
_GLOB_RE = re.compile(r"^[A-Za-z0-9*?._/+\[\]!-]{1,200}$")
_TOP_KEYS = {"rules", "comment", "annotations", "timeout_minutes", "github_dispatch"}
_RULE_KEYS = {"branches", "events", "pipeline", "mode", "fail_on"}


def validate_config(provider: str, cfg) -> dict:
    """The binding's per-branch configuration, normalised, or ValueError naming what is
    wrong. Strict: an unknown key is an error, because a misspelt ``fail_on`` that
    silently fell back to a default is a gate configured by accident."""
    if provider not in PROVIDERS:
        raise ValueError("unknown provider")
    cfg = {} if cfg is None else cfg
    if not isinstance(cfg, dict):
        raise ValueError("config must be an object")
    unknown = set(cfg) - _TOP_KEYS
    if unknown:
        raise ValueError(f"unknown config key(s): {', '.join(sorted(unknown))}")
    rules_in = cfg.get("rules")
    if rules_in is None:
        rules_in = [{}]
    if not isinstance(rules_in, list) or not 1 <= len(rules_in) <= 20:
        raise ValueError("rules must be a list of 1 to 20 branch rules")
    rules = []
    for i, r in enumerate(rules_in, 1):
        if not isinstance(r, dict):
            raise ValueError(f"rule {i} must be an object")
        bad = set(r) - _RULE_KEYS
        if bad:
            raise ValueError(f"rule {i}: unknown key(s): {', '.join(sorted(bad))}")
        branches = r.get("branches", ["*"])
        if (not isinstance(branches, list) or not 1 <= len(branches) <= 20
                or not all(isinstance(b, str) and _GLOB_RE.match(b) for b in branches)):
            raise ValueError(f"rule {i}: branches must be 1 to 20 branch names or globs")
        events = r.get("events", ["pull_request"])
        if (not isinstance(events, list) or not events
                or not all(e in EVENTS for e in events)):
            raise ValueError(f"rule {i}: events must be a non-empty subset of {', '.join(EVENTS)}")
        mode = r.get("mode", G.WARN)
        if mode not in G.MODES:
            raise ValueError(f"rule {i}: mode must be one of {', '.join(G.MODES)}")
        fail_on = str(r.get("fail_on", "HIGH")).upper()
        if fail_on not in SEVERITIES:
            raise ValueError(f"rule {i}: fail_on must be one of {', '.join(SEVERITIES)}")
        pipeline = r.get("pipeline", DEFAULT_PIPELINE[provider])
        if not isinstance(pipeline, str) or not _PIPELINE_RE[provider].match(pipeline):
            raise ValueError(f"rule {i}: pipeline {pipeline!r} is not valid for {provider}"
                             + (" (GitLab runs the project's own CI configuration on the "
                                "branch; leave it empty)" if provider == "gitlab" else ""))
        rules.append({"branches": list(branches), "events": sorted(set(events)),
                      "pipeline": pipeline, "mode": mode, "fail_on": fail_on})
    timeout = cfg.get("timeout_minutes", 60)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 5 <= timeout <= 1440:
        raise ValueError("timeout_minutes must be an integer from 5 to 1440")
    dispatch = cfg.get("github_dispatch", "workflow_dispatch")
    if provider != "github" and "github_dispatch" in cfg:
        raise ValueError("github_dispatch applies to GitHub bindings only")
    if dispatch not in GITHUB_DISPATCH:
        raise ValueError(f"github_dispatch must be one of {', '.join(GITHUB_DISPATCH)}")
    for k in ("comment", "annotations"):
        if k in cfg and not isinstance(cfg[k], bool):
            raise ValueError(f"{k} must be true or false")
    out = {"rules": rules, "comment": cfg.get("comment", True),
           "annotations": cfg.get("annotations", True), "timeout_minutes": timeout}
    if provider == "github":
        out["github_dispatch"] = dispatch
    return out


def match_rule(cfg: dict, event: ScmEvent) -> Optional[dict]:
    """The first rule that covers this event: the pull request's TARGET branch, or the
    pushed branch. None when no rule covers it (the delivery is ignored and says so)."""
    for r in cfg.get("rules") or []:
        if event.kind not in r["events"]:
            continue
        if any(fnmatch.fnmatchcase(event.base_branch, g) for g in r["branches"]):
            return r
    return None


# ═══════════════════════════════════════════════════════════════════════════════
#  The runner's completion record
# ═══════════════════════════════════════════════════════════════════════════════
_ENGINE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
_LANE_RE = re.compile(r"^[a-z]{1,20}(?::[a-z][a-z-]{0,19})?$")
MAX_ENGINES = 32


def validate_summary(s) -> dict:
    """The completion record the runner posts, normalised, or ValueError. Every field
    the gate reads is typed here; nothing else of it is kept."""
    if not isinstance(s, dict):
        raise ValueError("summary must be an object")
    complete = s.get("complete")
    if not isinstance(complete, bool):
        raise ValueError("summary.complete must be true or false")
    code = s.get("exit_code")
    if not isinstance(code, int) or isinstance(code, bool) or code not in (0, 1, 2):
        raise ValueError("summary.exit_code must be 0, 1 or 2")
    undelivered = s.get("undelivered", 0)
    if not isinstance(undelivered, int) or isinstance(undelivered, bool) or undelivered < 0:
        raise ValueError("summary.undelivered must be a non-negative integer")
    sha = str(s.get("scanned_sha") or "").strip().lower()
    if sha and not _SHA.match(sha):
        raise ValueError("summary.scanned_sha is not a commit id")
    engines_in = s.get("engines")
    if not isinstance(engines_in, list) or len(engines_in) > MAX_ENGINES:
        raise ValueError(f"summary.engines must be a list of at most {MAX_ENGINES}")
    engines, seen = [], set()
    for e in engines_in:
        if not isinstance(e, dict):
            raise ValueError("each engine must be an object")
        name, lane = str(e.get("engine") or ""), str(e.get("lane") or "")
        if not _ENGINE_RE.match(name) or not _LANE_RE.match(lane):
            raise ValueError("each engine needs an engine name and a lane")
        if name in seen:
            raise ValueError(f"engine {name} is reported twice")
        seen.add(name)
        if not isinstance(e.get("complete"), bool) or not isinstance(e.get("posted"), (bool, type(None))):
            raise ValueError(f"engine {name}: complete must be a boolean and posted a boolean or null")
        engines.append({"engine": name, "lane": lane, "complete": e["complete"],
                        "posted": bool(e.get("posted")),
                        "reason": str(e.get("reason") or "")[:300]})
    return {"complete": complete, "exit_code": code, "undelivered": undelivered,
            "scanned_sha": sha, "engines": engines}


# ═══════════════════════════════════════════════════════════════════════════════
#  What a document contributes to a run: reduced, and never a secret's value
# ═══════════════════════════════════════════════════════════════════════════════
CATEGORY_OF_ENGINE = {
    "gitleaks": "secrets", "overwatch-secrets": "secrets", "trivy-image-secrets": "secrets",
    "opengrep": "code", "trivy-config": "iac", "checkov": "iac", "pipeline-audit": "pipeline",
    "trivy-fs": "dependencies", "syft": "dependencies",
    "trivy-image": "image", "syft-image": "image",
    "model-scan": "models",
}
_CATEGORY_OF_LANE = {"sast:secrets": "secrets", "sast": "code", "sast:iac": "iac",
                     "sast:pipeline": "pipeline", "sast:ci-cd": "pipeline", "cve": "dependencies",
                     "inventory": "dependencies", "sast:model": "models"}
CATEGORY_TITLES = {"secrets": "Secrets", "code": "Code (SAST)", "iac": "Infrastructure as code",
                   "pipeline": "CI/CD pipeline", "dependencies": "Dependencies",
                   "image": "Container image", "models": "AI model files",
                   "other": "Other"}
#: Findings a run keeps for decoration. Beyond it the count is kept and the comment says so.
MAX_FINDINGS_PER_DOC = 2000
_MSG_CAP = 300


def category_for(engine: str, lane: str = "") -> str:
    return CATEGORY_OF_ENGINE.get(engine) or _CATEGORY_OF_LANE.get(lane) or "other"


#: Credential shapes no comment, annotation or check output may carry, whatever a tool
#: put in a message. The ingest path already rebuilds secret-scanner results from an
#: allowlist; this is the second wall, applied to every string the hub writes back.
_SECRET_SHAPES = re.compile(
    r"(AKIA|ASIA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|sk_live_[A-Za-z0-9]{16,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


def scrub_secrets(text: str) -> str:
    return _SECRET_SHAPES.sub("[redacted]", text or "")


def _clip(text, cap: int = _MSG_CAP) -> str:
    t = " ".join(str(text or "").split())
    return t if len(t) <= cap else t[:cap - 1] + "…"


def _safe_path(path: str) -> str:
    p = str(path or "").replace("\\", "/")
    if p.startswith("file://"):
        p = p[len("file://"):]
    p = p.lstrip("./") if p.startswith("./") else p
    if not p or p.startswith("/") or ".." in p.split("/") or len(p) > 500:
        return ""
    return p


def reduce_sast(f, *, secret: bool) -> dict:
    """One SAST-lane result, reduced. A secret scanner's message is NEVER kept: its rule
    and location say what was found and where, and nothing of the value travels on."""
    sev = str(getattr(f, "severity", "") or "").upper()
    line = getattr(f, "start_line", None)
    return {"kind": "sast", "severity": sev if sev in _SEV_RANK else "",
            "rule": _clip(getattr(f, "rule_id", ""), 200),
            "title": _clip(scrub_secrets(getattr(f, "rule_name", "") or ""), 200),
            "path": _safe_path(getattr(f, "location", "")),
            "line": int(line) if isinstance(line, int) and line > 0 else None,
            "message": "" if secret else _clip(scrub_secrets(getattr(f, "message", "") or "")),
            "cwe": getattr(f, "cwe", None) or None, "secret": bool(secret)}


def reduce_vuln(m, *, suppressed: bool) -> dict:
    sev = str(getattr(m, "severity", "") or "").upper()
    return {"kind": "vuln", "severity": sev if sev in _SEV_RANK else "",
            "rule": _clip(getattr(m, "cve", ""), 80),
            "title": _clip(getattr(m, "package", ""), 200),
            "installed": _clip(getattr(m, "installed_version", ""), 80),
            "fixed": _clip(getattr(m, "fixed_version", "") or "", 80),
            "kev": bool(getattr(m, "kev", False)), "suppressed": bool(suppressed),
            "path": "", "line": None, "message": "", "secret": False}


def keep_findings(findings: Iterable[dict]) -> Tuple[List[dict], int]:
    """At most MAX_FINDINGS_PER_DOC, most severe first, and how many were dropped."""
    ordered = sorted(findings, key=lambda f: (-_SEV_RANK.get(f.get("severity", ""), 0),
                                             f.get("path", ""), f.get("line") or 0,
                                             f.get("rule", "")))
    return ordered[:MAX_FINDINGS_PER_DOC], max(0, len(ordered) - MAX_FINDINGS_PER_DOC)


# ═══════════════════════════════════════════════════════════════════════════════
#  The gate: aws_guardrail, unchanged
# ═══════════════════════════════════════════════════════════════════════════════
SCAN_POLICY = "scan"


@dataclass
class RunFacts:
    """Everything the hub knows about one run when it decides."""
    mode: str
    fail_on: str
    head_sha: str
    dispatched: bool = True
    dispatch_detail: str = ""
    summary: Optional[dict] = None           # validate_summary output, or None
    docs: List[dict] = field(default_factory=list)   # {engine, lane, complete, findings, dropped}
    timed_out: bool = False
    timeout_minutes: int = 60


def _sha_matches(head: str, scanned: str) -> bool:
    """Bitbucket names a commit by a 12-character prefix in its webhooks; a pipeline
    reports the full id. Either may be the prefix; both must be at least 7."""
    a, b = (head or "").lower(), (scanned or "").lower()
    if len(a) < 7 or len(b) < 7:
        return False
    return a.startswith(b) or b.startswith(a)


def violations_of(docs: Sequence[dict], fail_on: str) -> List[G.Violation]:
    floor = _SEV_RANK.get(fail_on, 3)
    out = []
    for d in docs:
        cat = category_for(d.get("engine", ""), d.get("lane", ""))
        for f in d.get("findings") or []:
            if f.get("suppressed"):
                continue
            if _SEV_RANK.get(f.get("severity", ""), 0) >= floor:
                where = f.get("path") or f.get("title") or d.get("engine", "")
                if f.get("line"):
                    where = f"{where}:{f['line']}"
                out.append(G.Violation(cat, where, f.get("rule", "")))
    return out


def evaluate(facts: RunFacts) -> Tuple[G.Evaluation, List[G.Policy]]:
    """The guardrail Evaluation for a run, and the policies it was declared against."""
    mode = facts.mode if facts.mode in G.MODES else G.BLOCK
    summary = facts.summary
    cats = sorted({category_for(e["engine"], e["lane"]) for e in (summary or {}).get("engines", [])}
                  | {category_for(d.get("engine", ""), d.get("lane", "")) for d in facts.docs})
    policies = [G.Policy(SCAN_POLICY, "The commit was scanned completely", default_mode=mode)]
    policies += [G.Policy(c, CATEGORY_TITLES.get(c, c), default_mode=mode) for c in cats]
    viol = tuple(violations_of(facts.docs, facts.fail_on))
    if not facts.dispatched:
        return G.Evaluation(G.UNAVAILABLE, violations=viol,
                            detail="the customer's pipeline could not be started ("
                                   + (_clip(facts.dispatch_detail, 200) or "no detail") + ")"), policies
    if summary is None:
        if facts.timed_out:
            return G.Evaluation(G.TIMEOUT, violations=viol,
                                detail="no result from the pipeline within %d minutes"
                                       % facts.timeout_minutes), policies
        return G.Evaluation(G.PARTIAL, violations=viol,
                            detail="the pipeline has not reported yet"), policies
    received = {d["engine"]: d for d in facts.docs}
    problems = []
    if not summary["engines"]:
        problems.append("the runner reported no engine")
    if not summary["complete"]:
        problems.append("the runner reported an incomplete run")
    elif summary["exit_code"] == 2:
        # The runner's own D5 exit: 2 is "incomplete", whatever the flag beside it says.
        problems.append("the runner exited 2 (incomplete) while calling the run complete")
    if summary["undelivered"]:
        problems.append("%d document(s) were not delivered" % summary["undelivered"])
    if not summary["scanned_sha"]:
        problems.append("the runner did not say which commit it scanned")
    elif not _sha_matches(facts.head_sha, summary["scanned_sha"]):
        problems.append("the pipeline scanned commit %s, not %s"
                        % (summary["scanned_sha"][:12], facts.head_sha[:12]))
    reported = {e["engine"] for e in summary["engines"]}
    stray = sorted(set(received) - reported)
    if stray:
        problems.append("documents arrived from engine(s) the runner did not report: "
                        + ", ".join(stray))
    evaluated = set()
    gaps_by_cat: Dict[str, List[str]] = {}
    for e in summary["engines"]:
        cat = category_for(e["engine"], e["lane"])
        doc = received.get(e["engine"])
        why = ""
        if not e["complete"]:
            why = e["reason"] or "incomplete"
        elif not e["posted"]:
            why = "not delivered"
        elif doc is None:
            why = "the runner says it was delivered; the hub never received it"
        elif not doc.get("complete"):
            why = "the document says the engine did not finish"
        if why:
            gaps_by_cat.setdefault(cat, []).append(f"{e['engine']}: {why}")
    for c in cats:
        if c not in gaps_by_cat and not problems:
            evaluated.add(c)
    if not problems and not gaps_by_cat:
        evaluated.add(SCAN_POLICY)
        return G.Evaluation(G.EVALUATED, violations=viol,
                            evaluated_policy_ids=tuple(sorted(evaluated))), policies
    detail = "; ".join(problems + [g for c in sorted(gaps_by_cat) for g in gaps_by_cat[c]])
    return G.Evaluation(G.PARTIAL, violations=viol, evaluated_policy_ids=tuple(sorted(evaluated)),
                        detail=_clip(detail, 900)), policies


def decide(facts: RunFacts, env: str, now: int) -> G.Verdict:
    """The gate verdict. No break-glass: an override needs an attributed actor, a
    justification and an expiry, and a pull request is none of those."""
    ev, policies = evaluate(facts)
    return G.decide(ev, policies, env or "default", now_epoch=int(now), budget_ms=0)


#: What each provider's status says for each exit code. 0 is the ONLY path to a pass.
CONCLUSIONS = {
    "github": {G.EXIT_OK: "success", G.EXIT_BLOCKED: "failure", G.EXIT_UNVERIFIED: "neutral"},
    "gitlab": {G.EXIT_OK: "success", G.EXIT_BLOCKED: "failed", G.EXIT_UNVERIFIED: "skipped"},
    "bitbucket": {G.EXIT_OK: "SUCCESSFUL", G.EXIT_BLOCKED: "FAILED", G.EXIT_UNVERIFIED: "STOPPED"},
}
PENDING = {"github": "queued", "gitlab": "pending", "bitbucket": "INPROGRESS"}


def conclusion(provider: str, verdict: G.Verdict) -> str:
    code = verdict.exit_code
    out = CONCLUSIONS[provider][code]
    # The invariant the whole slice rests on, asserted where it is produced.
    assert code != G.EXIT_OK or verdict.verified, "a pass must be a verified evaluation"
    return out


def status_title(verdict: G.Verdict) -> str:
    if verdict.action == G.BLOCK_ACTION:
        return "MonitorCloud: blocked"
    if verdict.exit_code == G.EXIT_UNVERIFIED:
        return "MonitorCloud: not evaluated — not a pass"
    if verdict.action == G.WARN_ACTION:
        return "MonitorCloud: passed with warnings"
    return "MonitorCloud: passed"


# ═══════════════════════════════════════════════════════════════════════════════
#  Rendering: every customer-derived string goes inside a code span
# ═══════════════════════════════════════════════════════════════════════════════
COMMENT_MAX = 60000
COMMENT_ROWS = 25
ANNOTATIONS_PER_REQUEST = 50          # GitHub's limit per check-run request
ANNOTATION_CAP = 150                  # three requests, then "+N more"


def marker(binding_id: str) -> str:
    return f"<!-- overwatch:scm:{binding_id} -->"


_MD_ACTIVE = re.compile(r"([\\`*_{}\[\]()#+!|~])")
_HTML_ENTITY = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
_ZWSP = chr(0x200B)                     # zero-width space


def inert(text, cap: int = 700) -> str:
    """Prose that is not in a code span, made inert: one line, angle brackets and
    ampersands as HTML entities (no tag survives, even as a substring), markdown
    punctuation escaped, an ``@`` that cannot become a mention and a scheme separator that
    cannot become an autolink (a zero-width space follows each), and every credential
    shape redacted. The gate's headline carries the runner's own reasons and the target
    branch's name, both of which the scanned repository can influence."""
    t = " ".join(scrub_secrets(_clip(text, cap)).split())
    t = re.sub(r"[&<>]", lambda m: _HTML_ENTITY[m.group(0)], t)
    t = _MD_ACTIVE.sub(lambda m: "\\" + m.group(1), t)
    return t.replace("@", "@" + _ZWSP).replace(":/", ":" + _ZWSP + "/")


def code_span(text) -> str:
    """Inline code: no mention, link, image or HTML renders inside it. Backticks become
    quotes (a span cannot be closed early), pipes are escaped for table cells, and every
    credential shape is redacted."""
    t = scrub_secrets(_clip(text, 300)).replace("`", "'").replace("|", "\\|")
    return f"`{t}`" if t else "—"


def _counts(docs: Sequence[dict]) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for d in docs:
        for f in d.get("findings") or []:
            if f.get("severity") in c and not f.get("suppressed"):
                c[f["severity"]] += 1
    return c


def _rows(docs: Sequence[dict]) -> List[Tuple[dict, dict]]:
    rows = [(d, f) for d in docs for f in (d.get("findings") or []) if not f.get("suppressed")]
    rows.sort(key=lambda df: (-_SEV_RANK.get(df[1].get("severity", ""), 0),
                              df[1].get("path", ""), df[1].get("line") or 0, df[1].get("rule", "")))
    return rows


def _where(f: dict) -> str:
    if f.get("kind") == "vuln":
        fixed = f" → {f['fixed']}" if f.get("fixed") else " (no fix)"
        return f"{f.get('title', '')} {f.get('installed', '')}{fixed}"
    return f"{f.get('path') or '?'}:{f.get('line') or '?'}"


def render_comment(*, binding_id: str, head_sha: str, verdict: G.Verdict, provider: str,
                   docs: Sequence[dict], link: str = "", summary: Optional[dict] = None) -> str:
    """The one summary comment for a pull request, replaced on every run. Built ONLY
    from this run's documents; a secret's message never appears, and every value from
    the scanned repository is inside a code span."""
    counts = _counts(docs)
    rows = _rows(docs)
    dropped = sum(int(d.get("dropped") or 0) for d in docs)
    lines = [marker(binding_id), f"### {status_title(verdict)}",
             "",
             f"**Commit** `{(head_sha or '')[:12]}` · **Gate** {verdict.headline().split(' — ')[0]}"
             f" · **Status** `{conclusion(provider, verdict)}`",
             "",
             "> " + inert(verdict.headline())]
    if verdict.exit_code == G.EXIT_UNVERIFIED:
        lines += ["", "> **This is not a pass.** The scan of this commit is incomplete, so no "
                      "verdict was established for it; the status allows the merge only "
                      "because the branch rule's strictest mode does not block."]
    lines += ["", "| Critical | High | Medium | Low |", "|---:|---:|---:|---:|",
              "| %d | %d | %d | %d |" % tuple(counts[s] for s in SEVERITIES)]
    if verdict.unevaluated:
        lines += ["", "**Not evaluated:** " + ", ".join(
            CATEGORY_TITLES.get(c, c) if c != SCAN_POLICY else "the scan as a whole"
            for c in verdict.unevaluated)]
    if rows:
        shown = rows[:COMMENT_ROWS]
        lines += ["", "| Severity | Category | Finding | Where |", "|---|---|---|---|"]
        for d, f in shown:
            cat = CATEGORY_TITLES.get(category_for(d.get("engine", ""), d.get("lane", "")), "Other")
            what = f.get("rule", "")
            if f.get("secret"):
                what = f"{what} (value not shown)"
            elif f.get("kev"):
                what = f"{what} (known exploited)"
            lines.append(f"| {f.get('severity') or '—'} | {cat} | {code_span(what)} | "
                         f"{code_span(_where(f))} |")
        more = len(rows) - len(shown) + dropped
        if more:
            lines += ["", f"**+{more} more, see MonitorCloud.**" + (f" [Open in MonitorCloud]({link})" if link else "")]
    else:
        lines += ["", "No findings in the documents this run delivered."]
    if link and not (rows and len(rows) > COMMENT_ROWS):
        lines += ["", f"[Open in MonitorCloud]({link})"]
    lines += ["", "<sub>Only this commit's scan results are shown. Secret values are never "
                  "posted.</sub>"]
    body = "\n".join(lines)
    if len(body) > COMMENT_MAX:
        cut = body[:COMMENT_MAX - 200].rsplit("\n", 1)[0]
        body = cut + "\n\n**The comment was cut at its size limit; see MonitorCloud for the rest.**"
    return body


def parse_patch_added_lines(patch: str) -> Set[int]:
    """New-file line numbers of the lines a unified-diff patch adds."""
    out: Set[int] = set()
    line = 0
    for raw in (patch or "").split("\n"):
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
        if m:
            line = int(m.group(1))
            continue
        if not line:
            continue
        if raw.startswith("+"):
            out.add(line)
            line += 1
        elif raw.startswith("-"):
            continue
        elif raw.startswith("\\"):
            continue
        else:
            line += 1
    return out


_LEVEL = {"CRITICAL": "failure", "HIGH": "failure", "MEDIUM": "warning", "LOW": "notice"}


def build_annotations(docs: Sequence[dict], changed: Optional[Dict[str, Set[int]]],
                      cap: int = ANNOTATION_CAP) -> Tuple[List[dict], int]:
    """GitHub check-run annotations for SAST/IaC/secret/pipeline findings on lines this
    pull request changed, most severe first. Returns (annotations, how many eligible
    ones were NOT included). ``changed`` None means the changed lines are unknown, and
    then nothing is annotated."""
    if changed is None:
        return [], 0
    elig = []
    for d, f in _rows(docs):
        if f.get("kind") != "sast" or not f.get("path") or not f.get("line"):
            continue
        if f["line"] not in changed.get(f["path"], set()):
            continue
        msg = ("A secret was detected on this line (rule %s). The value is not shown; "
               "rotate it." % f.get("rule", "")) if f.get("secret") else \
            (f.get("message") or f.get("title") or f.get("rule") or "finding")
        elig.append({"path": f["path"], "start_line": f["line"], "end_line": f["line"],
                     "annotation_level": _LEVEL.get(f.get("severity", ""), "notice"),
                     "title": _clip(scrub_secrets(f"{f.get('severity') or ''} {f.get('rule', '')}"), 255),
                     "message": _clip(scrub_secrets(msg), 1000)})
    return elig[:cap], max(0, len(elig) - cap)


def check_output(*, verdict: G.Verdict, provider: str, docs: Sequence[dict], link: str,
                 annotations_note: str = "") -> dict:
    counts = _counts(docs)
    summary = [inert(verdict.headline(), 1500), "",
               "Critical %d · High %d · Medium %d · Low %d" % tuple(counts[s] for s in SEVERITIES)]
    if verdict.exit_code == G.EXIT_UNVERIFIED:
        summary += ["", "**Not a pass:** the scan of this commit is incomplete."]
    if annotations_note:
        summary += ["", annotations_note]
    if link:
        summary += ["", f"[Open in MonitorCloud]({link})"]
    return {"title": status_title(verdict), "summary": "\n".join(summary)[:65000]}


def annotation_batches(annotations: List[dict]) -> List[List[dict]]:
    """At most ANNOTATIONS_PER_REQUEST per request (GitHub's limit)."""
    n = ANNOTATIONS_PER_REQUEST
    return [annotations[i:i + n] for i in range(0, len(annotations), n)]
