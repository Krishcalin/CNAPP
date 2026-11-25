#!/usr/bin/env python3
"""cnapp_workflow.py — the finding workflow rules engine and custom statuses (pure core).

"If a finding matches X, then assign it, label it, give it a custom status, snooze it
until a date, file a ticket or send a notification." Plus a workspace-defined status
vocabulary ("triaged", "in remediation", "risk accepted pending approval") that a person
or a rule can set on a finding, with an audit trail.

PURE: stdlib only. No backend, no clock, no HTTP. Every input is passed in (the rules, the
finding views, the annotation snapshot, the ledger, ``now_epoch``), so the dry-run preview
and the real run are THE SAME CALL: ``plan()``. The service applies the entries a plan
marks ``apply`` and nothing else, which is what makes a preview a promise rather than a
guess. ``hub/cnapp_workflow_store.py`` persists; ``cnapp_service`` orchestrates.

────────────────────────────────────────────────────────────────────────────────
THE LINE THIS MODULE MAY NOT CROSS
────────────────────────────────────────────────────────────────────────────────
Everything here is an ANNOTATION beside a finding. None of it is the finding's state.

  * A rule or a custom status can never close, resolve or suppress a finding. Resolution
    is coverage-gated in ``store/aws_state`` (review R-04): verified by a rescan that
    looked, never by assertion. Nothing here writes the lifecycle tables, the waivers or
    the connector ledger, and ``tests/test_workflow_invariants.py`` reads the SQL to keep
    it that way.
  * Waivers stay the ONLY way out of ``--fail-on`` gating, and they stay approver-bound
    with an expiry. A status cannot grant an exception, so a status NAME that claims one
    is refused (below).
  * Snooze hides a finding from a view's DEFAULT filter, for a bounded time
    (``MAX_SNOOZE_DAYS``), and expires by itself: it is a timestamp compared with the
    clock at read time, so expiry needs no write and cannot be missed. A snoozed finding
    is counted everywhere a finding is counted, and its scan state, severity, posture
    and compliance contribution are untouched.

────────────────────────────────────────────────────────────────────────────────
WHY A "RESOLVED" STATUS IS REFUSED RATHER THAN STYLED
────────────────────────────────────────────────────────────────────────────────
A custom status travels further than the console that styles it: into the annotations
API, a CSV, a ticket body, a Slack message. In every one of those a chip reading
"Resolved" beside a finding the last scan still FAILS is a closure claim the scan did not
make, and the reader cannot tell which of the two to believe. That is the failure R-04
was about, wearing a label instead of a counter. So the refusal happens once, at write
time, where it holds in every renderer:

  * a name containing a CLOSURE word (resolved, closed, fixed, remediated, done,
    verified, ...) is refused outright. "Awaiting rescan" says what is true instead;
  * a name containing an EXCEPTION word (accepted, waived, false positive, won't fix,
    ...) is refused UNLESS it also says the exception is only requested ("pending",
    "requested", "proposed", "awaiting", ...). "Risk accepted pending approval" is a true
    statement about a request; "Risk accepted" is a waiver without an approver;
  * a name equal to one of the scan's own words (open, new, reopened, resolved,
    suppressed, mutated, pass, fail, warn, info) is refused, because the console already
    shows those words for the scan-verified state;
  * names are ASCII, so a homoglyph ("rеsolved" with a Cyrillic e) cannot slip past.

The same check applies to labels. And on top of the refusal, every API response and the
console render a custom status as an annotation beside, never instead of, the finding's
scan-verified state.

────────────────────────────────────────────────────────────────────────────────
TERMINATION AND IDEMPOTENCE
────────────────────────────────────────────────────────────────────────────────
A rule acts on a finding AT MOST ONCE per action: the ledger key is
(workspace, rule, action_key, account, check_id), and ``action_key`` hashes the action's
own content, so editing what an action does lets it act once more and editing only the
match does not. Within one run every predicate reads the annotation SNAPSHOT taken before
the run, so no rule sees another rule's output in the same pass. Together those bound the
total work by rules x actions x findings: a "label -> match -> label" cycle stops after
each rule has acted once, and re-running the same scan applies nothing.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

# ── vocabulary ────────────────────────────────────────────────────────────────
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
#: The scan statuses a finding-catalog entry can carry (it holds FAIL and WARN only).
SCAN_STATUSES = ("FAIL", "WARN")
ACTION_TYPES = ("assign", "label", "set_status", "snooze", "ticket", "notify")
#: Single-valued fields: one rule's action wins per finding per run (priority order).
SINGLE_VALUED = {"assign": "assignee", "set_status": "status", "snooze": "snooze"}
#: Connector types that file a record someone works. ``notify`` takes any connector.
#: The P0.1 ticketing connectors are listed by the names the parity plan gives them; a
#: connector type absent here can still be used through ``notify``.
TICKETING_TYPES = frozenset({"jira", "sdp", "servicenow", "freshservice", "connectwise",
                             "github"})

MAX_SNOOZE_DAYS = 90
DAY = 86400
MAX_NAME = 80
MAX_DESCRIPTION = 1000
MAX_RULES_PER_WORKSPACE = 200
MAX_STATUSES_PER_WORKSPACE = 50
MAX_ACTIONS = 10
MAX_LIST = 50
MAX_LABELS = 20
MAX_ASSIGNEE = 120
MAX_REASON = 500
MIN_PRIORITY, MAX_PRIORITY = 1, 1000

#: Outcomes a plan entry can carry. Only ``apply`` changes anything; ``noop`` and
#: ``superseded`` are recorded so the rule does not act on that finding later; ``skip``
#: is not recorded (the condition may clear, e.g. a connector is re-enabled); ``done``
#: means the ledger says this rule already acted on this finding.
OUTCOMES = ("apply", "noop", "superseded", "skip", "done")
RECORDED = ("apply", "noop", "superseded")

ANNOTATION_NOTE = (
    "Workflow annotations (assignee, labels, custom status, snooze) sit beside a finding; "
    "they never change its scan-verified state. A finding is resolved only by a rescan that "
    "evaluated it, and taken out of --fail-on gating only by an approver-bound waiver. A "
    "snoozed finding is hidden from the default view until its snooze expires and is "
    "counted everywhere findings are counted.")


class WorkflowError(ValueError):
    """A rejected rule, status or annotation. Carries a message meant for the author."""


class WorkflowInUse(WorkflowError):
    """A status a rule names or a finding carries cannot be deleted (409)."""


# ── the closure / exception refusal (statuses and labels) ────────────────────
#: The scan's own words for a finding's state. A custom status may not reuse one.
LIFECYCLE_WORDS = frozenset({"open", "new", "reopened", "resolved", "suppressed",
                             "mutated", "pass", "fail", "warn", "info"})
#: Words that assert a finding is closed or no longer needs attention. Refused outright.
CLOSURE_WORDS = frozenset({
    "resolved", "closed", "fixed", "remediated", "mitigated", "done", "complete",
    "completed", "verified", "dismissed", "archived", "cleared", "retired", "suppressed",
    "snoozed", "muted", "hidden", "silenced", "passed", "passing", "compliant", "secure",
    "secured", "safe"})
#: Words and phrases that assert an exception was granted. Refused unless qualified.
EXCEPTION_PHRASES = ("accepted", "acceptance", "waived", "waiver", "exception", "excepted",
                     "exempt", "exempted", "ignored", "ignore", "false positive",
                     "not applicable", "n a", "wont fix", "not an issue", "by design")
#: Words that make an exception phrase a REQUEST rather than a grant.
PENDING_QUALIFIERS = frozenset({"pending", "requested", "request", "proposed", "awaiting",
                                "candidate", "suspected", "possible", "review"})

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _\-/&().,']{0,%d}$" % (MAX_NAME - 1))
_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9:._/\-]{0,47}$")
_GLOB_RE = re.compile(r"^[A-Za-z0-9*?._:/@|\-]{1,128}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,80}$")


def _tokens(text: str) -> List[str]:
    return re.findall(r"[a-z0-9]+", (text or "").lower().replace("'", ""))


def closure_problem(text: str) -> Optional[str]:
    """Why a status name or label may not be used, or None when it may. Pure; mirrored in
    ``frontend/src/lib/workflow.ts`` (``closureProblem``) and pinned by the parity
    fixture."""
    toks = _tokens(text)
    phrase = " ".join(toks)
    padded = f" {phrase} "
    closed = sorted({t for t in toks if t in CLOSURE_WORDS})
    if closed:
        return (f"'{text}' says the finding is {closed[0]}, and only a rescan that "
                f"evaluated it can say that (coverage-gated resolve). Name what is true "
                f"instead, e.g. 'awaiting rescan' or 'ready for retest'")
    if phrase in LIFECYCLE_WORDS:
        return (f"'{text}' is a word the scan uses for a finding's own state; a custom "
                f"status sits beside that state and may not repeat it")
    exc = [p for p in EXCEPTION_PHRASES if f" {p} " in padded]
    if exc and not any(t in PENDING_QUALIFIERS for t in toks):
        return (f"'{text}' grants an exception, and only an approver-bound waiver with an "
                f"expiry can do that. Name the request instead, e.g. '{text} pending "
                f"approval'")
    return None


def check_status_name(name) -> str:
    if not isinstance(name, str):
        raise WorkflowError("name must be a string")
    name = " ".join(name.split())
    if not name:
        raise WorkflowError("name is required")
    if not _NAME_RE.match(name):
        raise WorkflowError(
            f"name must be 1-{MAX_NAME} ASCII letters, digits, spaces or - _ / & ( ) . , '")
    problem = closure_problem(name)
    if problem:
        raise WorkflowError(problem)
    return name


def check_label(label) -> str:
    if not isinstance(label, str):
        raise WorkflowError("a label must be a string")
    label = label.strip().lower()
    if not _LABEL_RE.match(label):
        raise WorkflowError(
            f"label {label!r} must be 1-48 lowercase letters, digits or : . _ / - and start "
            f"with a letter or digit")
    problem = closure_problem(label)
    if problem:
        raise WorkflowError("label " + problem)
    return label


def check_assignee(value) -> str:
    if not isinstance(value, str):
        raise WorkflowError("assignee must be a string")
    value = value.strip()
    if not value:
        raise WorkflowError("assignee is required")
    if len(value) > MAX_ASSIGNEE or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise WorkflowError(f"assignee must be at most {MAX_ASSIGNEE} printable characters")
    if value.startswith("team:") and not value[5:].strip():
        raise WorkflowError("a team assignee names the team: team:<name>")
    return value


def assignee_kind(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    return "team" if value.startswith("team:") else "principal"


def _clean_text(value, fld: str, limit: int, *, required: bool = False) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise WorkflowError(f"{fld} must be a string")
    value = value.strip()
    if required and not value:
        raise WorkflowError(f"{fld} is required")
    if len(value) > limit:
        raise WorkflowError(f"{fld} exceeds {limit} characters")
    return value


def _str_list(raw, fld: str, check: Optional[Callable[[str], str]] = None) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        raise WorkflowError(f"{fld} must be a list")
    if len(raw) > MAX_LIST:
        raise WorkflowError(f"{fld} holds at most {MAX_LIST} entries")
    out: List[str] = []
    for v in raw:
        if not isinstance(v, str) or not v.strip():
            raise WorkflowError(f"{fld} entries must be non-empty strings")
        v = check(v) if check else v.strip()
        if v not in out:
            out.append(v)
    return out


def _glob_entry(v: str) -> str:
    v = v.strip()
    if not _GLOB_RE.match(v):
        raise WorkflowError(f"pattern {v!r} may use letters, digits, . _ : / @ | - and the "
                            f"wildcards * and ?")
    return v


def _id_entry(v: str) -> str:
    v = v.strip()
    if not _ID_RE.match(v):
        raise WorkflowError(f"{v!r} is not a valid id")
    return v


def _sev_entry(v: str) -> str:
    v = v.strip().upper()
    if v not in SEVERITIES:
        raise WorkflowError(f"severity must be one of {', '.join(SEVERITIES)}")
    return v


def _scan_status_entry(v: str) -> str:
    v = v.strip().upper()
    if v not in SCAN_STATUSES:
        raise WorkflowError(f"scan status must be one of {', '.join(SCAN_STATUSES)}")
    return v


def glob_match(pattern: str, value: str) -> bool:
    """``*`` any run, ``?`` one character, everything else literal; case-sensitive,
    whole-string. Mirrored exactly in workflow.ts."""
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, value or "", flags=re.DOTALL) is not None


# ── the match predicate ───────────────────────────────────────────────────────
#: Predicates that SELECT findings. A rule must use at least one: a rule with none would
#: act on every finding in the workspace, which must be said, not defaulted into.
SELECTING = ("check_globs", "severities", "min_severity", "sections", "account_globs",
             "on_attack_path", "frameworks", "controls", "applications", "owners",
             "labels_any", "custom_statuses", "unassigned")
MATCH_KEYS = SELECTING + ("not_check_globs", "labels_none", "statuses")


def validate_match(raw, *, statuses: Mapping[str, str]) -> dict:
    """Normalise an authored match. ``statuses`` is the workspace's own vocabulary
    (status_id -> name); a custom status from another workspace is refused."""
    if not isinstance(raw, dict):
        raise WorkflowError("match must be an object")
    unknown = sorted(set(raw) - set(MATCH_KEYS))
    if unknown:
        raise WorkflowError(f"unknown match field(s): {', '.join(unknown)}")
    m: dict = {
        "check_globs": _str_list(raw.get("check_globs"), "check_globs", _glob_entry),
        "not_check_globs": _str_list(raw.get("not_check_globs"), "not_check_globs", _glob_entry),
        "severities": _str_list(raw.get("severities"), "severities", _sev_entry),
        "min_severity": "",
        "sections": _str_list(raw.get("sections"), "sections"),
        "account_globs": _str_list(raw.get("account_globs"), "account_globs", _glob_entry),
        "on_attack_path": None,
        "frameworks": _str_list(raw.get("frameworks"), "frameworks"),
        "controls": _str_list(raw.get("controls"), "controls", _glob_entry),
        "applications": _str_list(raw.get("applications"), "applications", _id_entry),
        "owners": _str_list(raw.get("owners"), "owners"),
        "labels_any": _str_list(raw.get("labels_any"), "labels_any", check_label),
        "labels_none": _str_list(raw.get("labels_none"), "labels_none", check_label),
        "statuses": _str_list(raw.get("statuses"), "statuses", _scan_status_entry)
                    or list(SCAN_STATUSES),
        "custom_statuses": _str_list(raw.get("custom_statuses"), "custom_statuses", _id_entry),
        "unassigned": None,
    }
    if raw.get("min_severity") not in (None, ""):
        m["min_severity"] = _sev_entry(str(raw["min_severity"]))
    if m["severities"] and m["min_severity"]:
        raise WorkflowError("use severities or min_severity, not both")
    if raw.get("on_attack_path") is not None:
        if not isinstance(raw["on_attack_path"], bool):
            raise WorkflowError("on_attack_path must be true, false or null")
        m["on_attack_path"] = raw["on_attack_path"]
    if raw.get("unassigned") is not None:
        if raw["unassigned"] is not True:
            raise WorkflowError("unassigned must be true or omitted")
        m["unassigned"] = True
    for sid in m["custom_statuses"]:
        if sid not in statuses:
            raise WorkflowError(f"custom status {sid!r} is not defined in this workspace")
    clash = set(m["labels_any"]) & set(m["labels_none"])
    if clash:
        raise WorkflowError(f"label(s) {', '.join(sorted(clash))} are both required and vetoed")
    if not any(m[k] not in (None, "", []) for k in SELECTING):
        raise WorkflowError(
            "a rule must say what it matches: add a check pattern, a severity, a section, an "
            "account pattern, a framework or control, an application, a label or a status")
    return m


def matches(m: Mapping, f: Mapping) -> bool:
    """Does the finding view ``f`` satisfy the normalised match ``m``? AND across fields,
    OR within a list. Pure; mirrored by workflow.ts ``matches`` (parity fixture).

    ``f`` is a finding view: account, check_id, section, severity, status, compliance,
    on_attack_path, apps, owners, labels, custom_status, assignee (the annotation fields are
    the SNAPSHOT taken before the run)."""
    sev = str(f.get("severity") or "").upper()
    if f.get("status") not in (m.get("statuses") or SCAN_STATUSES):
        return False
    if m.get("severities") and sev not in m["severities"]:
        return False
    if m.get("min_severity") and SEV_RANK.get(sev, -1) < SEV_RANK[m["min_severity"]]:
        return False
    check_id = str(f.get("check_id") or "")
    if m.get("check_globs") and not any(glob_match(g, check_id) for g in m["check_globs"]):
        return False
    if any(glob_match(g, check_id) for g in m.get("not_check_globs") or ()):
        return False
    if m.get("sections") and f.get("section") not in m["sections"]:
        return False
    if m.get("account_globs") and not any(glob_match(g, str(f.get("account") or ""))
                                          for g in m["account_globs"]):
        return False
    if m.get("on_attack_path") is not None and bool(f.get("on_attack_path")) != m["on_attack_path"]:
        return False
    comp = f.get("compliance") or {}
    if m.get("frameworks") and not any(fw in comp for fw in m["frameworks"]):
        return False
    if m.get("controls"):
        vals = [str(v) for v in comp.values()]
        if not any(glob_match(c, v) for c in m["controls"] for v in vals):
            return False
    if m.get("applications") and not set(m["applications"]) & set(f.get("apps") or ()):
        return False
    if m.get("owners") and not set(m["owners"]) & set(f.get("owners") or ()):
        return False
    labels = set(f.get("labels") or ())
    if m.get("labels_any") and not labels & set(m["labels_any"]):
        return False
    if labels & set(m.get("labels_none") or ()):
        return False
    if m.get("custom_statuses") and f.get("custom_status") not in m["custom_statuses"]:
        return False
    if m.get("unassigned") and f.get("assignee"):
        return False
    return True


# ── actions ───────────────────────────────────────────────────────────────────
def parse_until(value, *, now_epoch: int) -> int:
    """An absolute snooze end: an epoch (seconds) or an ISO date / datetime (UTC when no
    offset is given). Refused when it is not in the future or is more than
    ``MAX_SNOOZE_DAYS`` away."""
    if isinstance(value, bool):
        raise WorkflowError("snooze until must be a date")
    if isinstance(value, (int, float)):
        until = int(value)
    elif isinstance(value, str) and value.strip():
        s = value.strip()
        try:
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
                dt = datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            else:
                dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
        except ValueError:
            raise WorkflowError(f"snooze until {s!r} is not a date (YYYY-MM-DD)")
        until = int(dt.timestamp())
    else:
        raise WorkflowError("snooze until must be a date")
    check_snooze_window(until, now_epoch=now_epoch)
    return until


def check_snooze_window(until: int, *, now_epoch: int) -> None:
    if until <= now_epoch:
        raise WorkflowError("snooze until must be in the future")
    if until > now_epoch + MAX_SNOOZE_DAYS * DAY:
        raise WorkflowError(
            f"a snooze lasts at most {MAX_SNOOZE_DAYS} days. A finding that nobody looks at "
            f"for longer than that needs a waiver, and a waiver has an approver")


def validate_action(raw, *, statuses: Mapping[str, str], connectors: Mapping[str, str],
                    now_epoch: int) -> dict:
    """Normalise one action. ``connectors`` maps the WORKSPACE's own connector ids to their
    type; a connector of another workspace is indistinguishable from one that does not
    exist, so the error names neither."""
    if not isinstance(raw, dict):
        raise WorkflowError("each action must be an object")
    t = raw.get("type")
    if t not in ACTION_TYPES:
        raise WorkflowError(f"action type must be one of {', '.join(ACTION_TYPES)}")
    allowed = {"assign": {"assignee"}, "label": {"add", "remove"},
               "set_status": {"status_id"}, "snooze": {"days", "until"},
               "ticket": {"connector_id"}, "notify": {"connector_id"}}[t] | {"type"}
    extra = sorted(set(raw) - allowed)
    if extra:
        raise WorkflowError(f"{t} action has unknown field(s): {', '.join(extra)}")
    if t == "assign":
        return {"type": t, "assignee": check_assignee(raw.get("assignee"))}
    if t == "label":
        add = _str_list(raw.get("add"), "add", check_label)
        remove = _str_list(raw.get("remove"), "remove", check_label)
        if not add and not remove:
            raise WorkflowError("a label action adds or removes at least one label")
        if set(add) & set(remove):
            raise WorkflowError("a label action cannot add and remove the same label")
        if len(add) > MAX_LABELS:
            raise WorkflowError(f"a finding carries at most {MAX_LABELS} labels")
        return {"type": t, "add": add, "remove": remove}
    if t == "set_status":
        sid = raw.get("status_id")
        if not isinstance(sid, str) or sid not in statuses:
            raise WorkflowError("set_status names a custom status defined in this workspace")
        return {"type": t, "status_id": sid}
    if t == "snooze":
        has_days, has_until = raw.get("days") is not None, raw.get("until") not in (None, "")
        if has_days == has_until:
            raise WorkflowError("a snooze action gives days or until, exactly one")
        if has_days:
            d = raw.get("days")
            if isinstance(d, bool) or not isinstance(d, int) or not 1 <= d <= MAX_SNOOZE_DAYS:
                raise WorkflowError(f"snooze days must be an integer from 1 to {MAX_SNOOZE_DAYS}")
            return {"type": t, "days": d}
        return {"type": t, "until": parse_until(raw.get("until"), now_epoch=now_epoch)}
    cid = raw.get("connector_id")
    if not isinstance(cid, str) or cid not in connectors:
        raise WorkflowError(f"{t} names a connector of this workspace")
    if t == "ticket" and connectors[cid] not in TICKETING_TYPES:
        raise WorkflowError(
            f"a {connectors[cid]} connector does not file tickets; use a notify action for it")
    return {"type": t, "connector_id": cid}


def validate_rule(body, *, statuses: Mapping[str, str], connectors: Mapping[str, str],
                  now_epoch: int, rule_id: Optional[str] = None,
                  trusted_actions: Optional[List[dict]] = None) -> dict:
    """Normalise and validate an authored workflow rule (the stored shape).

    ``trusted_actions`` are a stored rule's own actions, kept unchanged by an update that
    does not resend them (they were validated when written; a snooze date that has since
    passed is skipped at run time, not a reason to refuse disabling the rule)."""
    if not isinstance(body, dict):
        raise WorkflowError("rule must be an object")
    name = _clean_text(body.get("name"), "name", MAX_NAME, required=True)
    description = _clean_text(body.get("description"), "description", MAX_DESCRIPTION)
    prio = body.get("priority", 100)
    if isinstance(prio, bool) or not isinstance(prio, int) or not MIN_PRIORITY <= prio <= MAX_PRIORITY:
        raise WorkflowError(f"priority must be an integer from {MIN_PRIORITY} to {MAX_PRIORITY}")
    match = validate_match(body.get("match"), statuses=statuses)
    raw_actions = trusted_actions if trusted_actions is not None else body.get("actions")
    if not isinstance(raw_actions, list) or not raw_actions:
        raise WorkflowError("a rule needs at least one action")
    if len(raw_actions) > MAX_ACTIONS:
        raise WorkflowError(f"a rule holds at most {MAX_ACTIONS} actions")
    if trusted_actions is not None:
        actions = [dict(a) for a in trusted_actions]
    else:
        actions = [validate_action(a, statuses=statuses, connectors=connectors,
                                   now_epoch=now_epoch) for a in raw_actions]
    seen: Set[Tuple[str, str]] = set()
    for a in actions:
        key = (a["type"], a.get("connector_id", ""))
        if key in seen:
            raise WorkflowError(f"a rule holds one {a['type']} action"
                                + (f" per connector" if a.get("connector_id") else ""))
        seen.add(key)
    return {
        "id": rule_id or ("wf-" + uuid.uuid4().hex[:12]),
        "name": name, "description": description, "priority": prio,
        "enabled": bool(body.get("enabled", True)),
        "stop_on_match": bool(body.get("stop_on_match", False)),
        "match": match, "actions": actions,
    }


def action_key(action: Mapping) -> str:
    """The action's identity in the ledger: a hash of its normalised content. Editing what
    an action does gives it a new key (so it acts once more); editing only the rule's match,
    name or priority keeps the key (so it does not)."""
    canon = json.dumps(dict(action), sort_keys=True, separators=(",", ":"))
    return hashlib.sha1(canon.encode("utf-8")).hexdigest()[:16]


def snooze_end(action: Mapping, *, now_epoch: int) -> Optional[int]:
    """When a snooze action would end if applied now, or None when it would not apply
    (an absolute date already past). Always within ``MAX_SNOOZE_DAYS`` of now."""
    if action.get("days") is not None:
        return now_epoch + int(action["days"]) * DAY
    until = int(action.get("until") or 0)
    if until <= now_epoch:
        return None
    return min(until, now_epoch + MAX_SNOOZE_DAYS * DAY)


def is_snoozed(annotation: Optional[Mapping], *, now_epoch: int) -> bool:
    """A snooze is live while its end is in the future. Read-time only: expiry writes
    nothing, so it cannot be missed."""
    until = (annotation or {}).get("snoozed_until")
    return bool(until) and int(until) > now_epoch


# ── the plan: the ONE evaluation the preview and the run share ───────────────
@dataclass(frozen=True)
class Planned:
    rule_id: str
    rule_name: str
    action_index: int
    action_key: str
    action_type: str
    account: str
    check_id: str
    outcome: str                    # one of OUTCOMES
    effect: Dict = field(default_factory=dict)
    note: str = ""

    def to_dict(self) -> dict:
        return {"rule_id": self.rule_id, "rule_name": self.rule_name,
                "action_index": self.action_index, "action_key": self.action_key,
                "action_type": self.action_type, "account": self.account,
                "check_id": self.check_id, "outcome": self.outcome,
                "effect": dict(self.effect), "note": self.note}


def finding_view(entry: Mapping, account: str, *, on_attack_path: bool,
                 annotation: Optional[Mapping] = None, apps: Iterable[str] = (),
                 owners: Iterable[str] = ()) -> dict:
    """The predicate input for one finding-catalog entry: the entry's scan facts plus the
    annotation snapshot and the applications/owners the caller attributed it to."""
    a = annotation or {}
    return {
        "account": str(account), "check_id": str(entry.get("check_id") or ""),
        "section": str(entry.get("section") or ""),
        "severity": str(entry.get("severity") or "").upper(),
        "status": str(entry.get("status") or ""),
        "compliance": dict(entry.get("compliance") or {}),
        "on_attack_path": bool(on_attack_path),
        "apps": sorted(set(apps)), "owners": sorted(set(owners)),
        "labels": sorted(set(a.get("labels") or ())),
        "custom_status": a.get("status_id") or None,
        "assignee": a.get("assignee") or None,
        "snoozed_until": a.get("snoozed_until") or None,
    }


def plan(rules: Sequence[Mapping], findings: Sequence[Mapping], *,
         is_done: Callable[[str, str, str, str], bool], now_epoch: int,
         statuses: Mapping[str, str], connectors: Mapping[str, Tuple[str, bool]],
         delivered: Callable[[str, str, str], bool] = lambda c, a, k: False) -> List[Planned]:
    """Evaluate every enabled rule over every finding view. Pure and deterministic.

    ``is_done(rule_id, action_key, account, check_id)`` is the ledger: True when the rule
    already acted on that finding with that action. ``statuses`` is the workspace's
    vocabulary; ``connectors`` maps the workspace's connector ids to (type, enabled).
    ``delivered(connector_id, account, check_id)`` says whether a connector routing rule
    already delivered this finding to that connector (read from the connector ledger; a
    workflow ticket is not filed twice).

    Rules run in (priority, id) order; for each finding the first rule to set a
    single-valued field (assignee, status, snooze) in a run wins it, and a later rule's
    action on the same field is ``superseded``. Every predicate reads the snapshot in the
    views, never another rule's output in this run."""
    ordered = sorted((r for r in rules if r.get("enabled", True)),
                     key=lambda r: (int(r.get("priority", 100)), str(r.get("id"))))
    out: List[Planned] = []
    for f in sorted(findings, key=lambda v: (v["account"], v["check_id"])):
        acct, cid = f["account"], f["check_id"]
        claimed: Dict[str, str] = {}             # single-valued field -> rule that set it
        labels = set(f.get("labels") or ())      # running label state for noop detection
        for rule in ordered:
            if not matches(rule["match"], f):
                continue
            for idx, act in enumerate(rule["actions"]):
                t = act["type"]
                key = action_key(act)
                base = dict(rule_id=rule["id"], rule_name=rule.get("name", ""),
                            action_index=idx, action_key=key, action_type=t,
                            account=acct, check_id=cid)
                if is_done(rule["id"], key, acct, cid):
                    out.append(Planned(outcome="done", note="this rule already acted on "
                                       "this finding", **base))
                    continue
                fld = SINGLE_VALUED.get(t)
                if fld and fld in claimed:
                    out.append(Planned(outcome="superseded", note=(
                        f"rule {claimed[fld]} set the {fld} first (higher priority)"), **base))
                    continue
                p = _plan_action(act, f, labels, now_epoch=now_epoch, statuses=statuses,
                                 connectors=connectors, delivered=delivered, base=base)
                out.append(p)
                if fld and p.outcome in ("apply", "noop"):
                    claimed[fld] = rule["id"]
                if t == "label" and p.outcome == "apply":
                    labels = (labels | set(p.effect["add"])) - set(p.effect["remove"])
            if rule.get("stop_on_match"):
                break
    return out


def _plan_action(act: Mapping, f: Mapping, labels: Set[str], *, now_epoch: int,
                 statuses: Mapping[str, str], connectors: Mapping[str, Tuple[str, bool]],
                 delivered: Callable[[str, str, str], bool], base: dict) -> Planned:
    t = act["type"]
    if t == "assign":
        if f.get("assignee") == act["assignee"]:
            return Planned(outcome="noop", effect={"assignee": act["assignee"]},
                           note="already assigned", **base)
        return Planned(outcome="apply", effect={"assignee": act["assignee"]}, **base)
    if t == "label":
        add = [x for x in act["add"] if x not in labels]
        remove = [x for x in act["remove"] if x in labels]
        if not add and not remove:
            return Planned(outcome="noop", effect={"add": [], "remove": []},
                           note="labels already as the rule sets them", **base)
        if len((labels | set(add)) - set(remove)) > MAX_LABELS:
            return Planned(outcome="skip", effect={"add": add, "remove": remove},
                           note=f"a finding carries at most {MAX_LABELS} labels", **base)
        return Planned(outcome="apply", effect={"add": add, "remove": remove}, **base)
    if t == "set_status":
        sid = act["status_id"]
        if sid not in statuses:
            return Planned(outcome="skip", note="the custom status no longer exists", **base)
        if f.get("custom_status") == sid:
            return Planned(outcome="noop", effect={"status_id": sid,
                                                   "status_name": statuses[sid]},
                           note="already has this status", **base)
        return Planned(outcome="apply", effect={"status_id": sid, "status_name": statuses[sid]},
                       **base)
    if t == "snooze":
        end = snooze_end(act, now_epoch=now_epoch)
        if end is None:
            return Planned(outcome="skip", note="the snooze date has passed", **base)
        return Planned(outcome="apply", effect={"snoozed_until": end}, **base)
    # ticket / notify
    cid = act["connector_id"]
    info = connectors.get(cid)
    if info is None:
        return Planned(outcome="skip", effect={"connector_id": cid},
                       note="the connector is not available to this workspace", **base)
    ctype, enabled = info
    if not enabled:
        return Planned(outcome="skip", effect={"connector_id": cid},
                       note="the connector is disabled", **base)
    if t == "ticket" and ctype not in TICKETING_TYPES:
        return Planned(outcome="skip", effect={"connector_id": cid},
                       note=f"a {ctype} connector does not file tickets", **base)
    if delivered(cid, f["account"], f["check_id"]):
        return Planned(outcome="noop", effect={"connector_id": cid},
                       note="this finding was already delivered there (by a connector "
                            "routing rule or an earlier workflow ticket)",
                       **base)
    return Planned(outcome="apply", effect={"connector_id": cid, "connector_type": ctype},
                   **base)


def summarize(planned: Sequence[Planned]) -> dict:
    counts = {o: 0 for o in OUTCOMES}
    for p in planned:
        counts[p.outcome] = counts.get(p.outcome, 0) + 1
    return counts


# ── human annotation changes ──────────────────────────────────────────────────
def validate_annotation_change(body, *, statuses: Mapping[str, str], current: Mapping,
                               now_epoch: int) -> Tuple[dict, str]:
    """Normalise a person's change to one finding's annotation. Returns (changes, reason),
    where ``changes`` maps each CHANGED field to its new value (assignee: str|None,
    labels: sorted list, status_id: str|None, snoozed_until: int|None). A status or snooze
    change needs a reason: the audit trail records who, when and WHY."""
    if not isinstance(body, dict):
        raise WorkflowError("the change must be an object")
    known = {"assignee", "labels_add", "labels_remove", "status_id", "snooze_until",
             "snooze_days", "reason"}
    extra = sorted(set(body) - known)
    if extra:
        raise WorkflowError(f"unknown field(s): {', '.join(extra)}")
    reason = _clean_text(body.get("reason"), "reason", MAX_REASON)
    changes: dict = {}
    if body.get("assignee") is not None:
        new = check_assignee(body["assignee"]) if body["assignee"] != "" else None
        if new != (current.get("assignee") or None):
            changes["assignee"] = new
    add = _str_list(body.get("labels_add"), "labels_add", check_label)
    remove = _str_list(body.get("labels_remove"), "labels_remove", check_label)
    if set(add) & set(remove):
        raise WorkflowError("a change cannot add and remove the same label")
    if add or remove:
        cur = set(current.get("labels") or ())
        new_labels = sorted((cur | set(add)) - set(remove))
        if len(new_labels) > MAX_LABELS:
            raise WorkflowError(f"a finding carries at most {MAX_LABELS} labels")
        if new_labels != sorted(cur):
            changes["labels"] = new_labels
    if body.get("status_id") is not None:
        sid = body["status_id"] or None
        if sid is not None and sid not in statuses:
            raise WorkflowError("status_id names a custom status defined in this workspace")
        if sid != (current.get("status_id") or None):
            changes["status_id"] = sid
    has_until = body.get("snooze_until") is not None
    has_days = body.get("snooze_days") is not None
    if has_until and has_days:
        raise WorkflowError("give snooze_until or snooze_days, not both")
    if has_until or has_days:
        if has_days:
            d = body["snooze_days"]
            if isinstance(d, bool) or not isinstance(d, int):
                raise WorkflowError("snooze_days must be an integer")
            if d == 0:
                until = None
            elif not 1 <= d <= MAX_SNOOZE_DAYS:
                raise WorkflowError(f"snooze_days must be from 1 to {MAX_SNOOZE_DAYS} (0 clears)")
            else:
                until = now_epoch + d * DAY
        else:
            v = body["snooze_until"]
            until = None if v in ("", 0) else parse_until(v, now_epoch=now_epoch)
        cur_until = current.get("snoozed_until") or None
        if until != cur_until:
            changes["snoozed_until"] = until
    if ("status_id" in changes or "snoozed_until" in changes) and not reason:
        raise WorkflowError("a status or snooze change needs a reason (it goes in the audit trail)")
    return changes, reason
