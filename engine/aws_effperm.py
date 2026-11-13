#!/usr/bin/env python3
"""
aws_effperm.py — Pure AWS IAM effective-permissions solver (Phase 5A).

Given a normalized statement view of a principal's identity policy, plus the
OPTIONAL permission-boundary and Service-Control-Policy (SCP) ceilings that apply
to it, decide whether a control-plane pivot action (e.g. ``iam:PassRole``,
``sts:AssumeRole``, ``*``) survives the AWS evaluation chain — and therefore
whether the corresponding graph edge (``CAN_PRIVESC_TO`` / ``CAN_ASSUME``) should
be KEPT, DOWNGRADED to conditional, or DROPPED.

Design invariants
-----------------
* **Pure** — stdlib ``fnmatch`` + plain dict statements only; NO boto3, NO I/O,
  NO print. Unit-testable against hand-built statement lists.
* **Mirrors** ``aws_live_scanner._action_allowed`` (case-insensitive fnmatch) so
  the two engines can never diverge on action matching.
* **Fail-open to prior behavior** — the load-bearing rule. When BOTH ``boundary``
  and ``scp_levels`` are ``None`` (the caller could not read the ceiling data, or
  none applies), :func:`pivot_effective` can **never** return ``DROP`` for an
  identity-allowed pivot. The graph is then byte-for-byte identical to today.
* **Explicit-deny-wins, everywhere** — an unconditional explicit ``Deny`` matching
  the action at ANY scope collapses to ``DROP`` before any ``Allow`` is weighed.
* **Only PROVABLE unconditional denial prunes.** A grant or deny that is gated by
  a policy ``Condition`` we cannot evaluate offline downgrades the edge to
  CONDITIONED (WARN) — it is never silently dropped.

Evaluation order modeled (single-account, single-principal — the chain that
governs a control-plane pivot; session/resource policies are Phase 6):

    1. explicit unconditional Deny in the identity policy        -> DROP
    2. permission boundary is a *ceiling* (intersection): the action must be
       ALLOWED there; an EXPLICIT_DENY or IMPLICIT_DENY in the boundary -> DROP
    3. SCP path root -> OU.. -> account (AND-across-levels, OR-within-level): any
       level that does not allow the action (EXPLICIT_DENY / IMPLICIT_DENY) -> DROP
    4. session policy  -> DEFERRED
    5. resource-based policy union -> out of scope for identity pivots (an identity
       pivot is a control-plane action, not a resource read)

The RESOURCE-side ceiling — AWS Resource Control Policies (RCPs) — is handled
separately by :func:`rcp_resource_effective`, which weighs a DATA-access edge (a
role reading crown-jewel data) against the RCP path on the RESOURCE's org account.
An RCP bounds what may be done TO a resource, not what a principal may pivot to, so
it is deliberately not part of the pivot chain above.

A CONDITIONAL verdict anywhere in the surviving chain propagates upward: the
final edge is CONDITIONED (never dropped) if any scope allowed/denied only under
a Condition.

Statement shape (produced by ``aws_live_scanner._policy_to_statements``)::

    {"effect": "Allow"|"Deny",
     "actions": set[str],          # lowercased fnmatch patterns; may be empty
     "not_actions": set[str],      # lowercased; inverse match (NotAction), optional
     "resources": set[str],        # unused here (action-level ceiling); optional
     "not_resources": set[str],    # optional
     "condition": dict|None}
"""

from __future__ import annotations

import fnmatch
from typing import Dict, Iterable, List, Optional, Set, Tuple

from engine import cnapp_access

# ── Edge verdicts (return of pivot_effective) — the provider-neutral strings ──
KEEP = cnapp_access.KEEP                 # ceiling permits it unconditionally -> hard edge
CONDITIONED = cnapp_access.CONDITIONED   # permitted only under a Condition -> WARN edge
DROP = cnapp_access.DROP                 # provably neutralized -> remove the edge

# ── Per-scope verdicts (return of eval_scope / eval_scp_level) ───────────────
ALLOWED = "allowed"                    # unconditional Allow present
ALLOWED_COND = "allowed_cond"          # only a conditioned Allow present
IMPLICIT_DENY = "implicit"             # nothing matched -> deny-by-default
EXPLICIT_DENY = "explicit"             # unconditional explicit Deny
EXPLICIT_DENY_COND = "explicit_cond"   # only a conditioned Deny, no Allow


def _action_matches(st: Dict, a: str) -> bool:
    """True if statement ``st`` applies to action ``a`` (already lowercased).

    Honors ``NotAction`` as an *inverse* match (the statement applies when the
    action is NOT in the ``not_actions`` list) while still carrying the
    statement's Effect — the common ``Deny NotAction:[...]`` /
    ``Allow NotAction:[...]`` guardrail shape. A ``NotAction`` statement is
    detected by a non-empty ``not_actions`` set, so a synthetic ``actions`` value
    kept for backward compatibility is ignored here.
    """
    nacts = st.get("not_actions") or set()
    if nacts:
        return not any(fnmatch.fnmatch(a, p) for p in nacts)
    return any(fnmatch.fnmatch(a, p) for p in (st.get("actions") or set()))


# ── Resource scope of a Deny (review R-05) ─────────────────────────────────────
# A Deny applies to the resources its Resource / NotResource name, not to the whole
# action. Reading every Deny as action-wide dropped real escalation edges: AWS's own
# permissions-boundary delegation example ("Deny iam:CreatePolicyVersion on
# policy/DeveloperBoundary") removed IAMPE-01 for every OTHER policy the principal can
# still rewrite, and one org SCP denying PassRole on a single audit role removed every
# PassRole pivot in every member account. A Deny is now weighed against the pivot's
# TARGETS (the resources the identity's own grant for that action covers, or the role
# being assumed):
#   * it covers every target -> it applies (a DROP when unconditioned, as before);
#   * it provably misses every target -> it does not apply to this pivot;
#   * anything else (partial, or targets unknown) -> a CONDITIONED deny: it can
#     downgrade, it can never DROP. Only a provable denial drops (cnapp_access F9).
# A Deny with no Resource, or Resource "*" and no NotResource, is action-wide exactly
# as before, so the randomised differential tests (tests/test_cnapp_access.py), whose
# statements carry no resources, keep comparing like with like.
_ALL, _NONE, _SOME = "all", "none", "some"


def _wild(s: str) -> bool:
    return "*" in s or "?" in s


def _covers(pattern: str, target: str) -> bool:
    """Does ``pattern`` match EVERY resource ``target`` can denote? Sound, not complete:
    a wildcard target is covered only by ``*`` or by a pure ``prefix*`` it extends."""
    if pattern == "*":
        return True
    if not _wild(target):
        return fnmatch.fnmatchcase(target, pattern)
    if pattern.endswith("*") and not _wild(pattern[:-1]):
        return target.startswith(pattern[:-1])
    return False


def _may_overlap(pattern: str, target: str) -> bool:
    """Could ``pattern`` and ``target`` name a common resource? False only when provably
    disjoint (at least one side concrete)."""
    if not _wild(target):
        return fnmatch.fnmatchcase(target, pattern)
    if not _wild(pattern):
        return fnmatch.fnmatchcase(pattern, target)
    return True


def _lower_set(v) -> Set[str]:
    if not v:
        return set()
    if isinstance(v, str):
        return {v.lower()}
    return {str(x).lower() for x in v}


def _deny_reach(st: Dict, targets: Optional[Set[str]]) -> str:
    """How much of the pivot a Deny statement reaches: ``all`` / ``none`` / ``some``."""
    res = _lower_set(st.get("resources")) or {"*"}     # absent Resource -> action-wide
    nres = _lower_set(st.get("not_resources"))
    if "*" in res and not nres:
        return _ALL
    if not targets:
        return _SOME                                   # scoped Deny, unknown target
    full = all(any(_covers(p, t) for p in res)
               and not any(_may_overlap(q, t) for q in nres) for t in targets)
    if full:
        return _ALL
    missed = all(not any(_may_overlap(p, t) for p in res)
                 or any(_covers(q, t) for q in nres) for t in targets)
    return _NONE if missed else _SOME


def pivot_targets(action: str, identity_stmts: List[Dict]) -> Optional[Set[str]]:
    """The resources the identity's own Allow for ``action`` covers, lowercased, or None
    when they cannot be stated (an Allow with NotResource, or a statement with no
    Resource at all — the legacy shape, which keeps the legacy action-wide reading)."""
    a = action.lower()
    out: Set[str] = set()
    for st in identity_stmts or ():
        if st.get("effect") != "Allow" or not _action_matches(st, a):
            continue
        if st.get("not_resources"):
            return None
        res = _lower_set(st.get("resources"))
        if not res:
            return None
        out |= res
    return out or None


def eval_scope(action: str, statements: List[Dict],
               targets: Optional[Iterable[str]] = None) -> str:
    """Evaluate ONE action against a flat statement list (one policy scope).

    Returns one of ``ALLOWED`` / ``ALLOWED_COND`` / ``IMPLICIT_DENY`` /
    ``EXPLICIT_DENY`` / ``EXPLICIT_DENY_COND``. Deny-wins: an unconditional
    explicit Deny short-circuits every Allow. ``targets`` are the resources the pivot
    acts on (``pivot_targets``): a Deny scoped to some other resource does not apply,
    and one that may or may not cover them counts as a conditioned Deny (see
    ``_deny_reach``). Without ``targets`` a resource-scoped Deny is conditioned.
    """
    ed, edc, al, alc = _scope_flags(action, statements, targets)
    if ed:
        return EXPLICIT_DENY          # unconditional deny always wins
    if al:
        return ALLOWED                # unconditional allow present
    if alc:
        return ALLOWED_COND           # only conditioned allow
    if edc:
        return EXPLICIT_DENY_COND     # only conditioned deny, no allow -> gated block
    return IMPLICIT_DENY              # nothing matched -> deny-by-default


def _scope_flags(action: str, statements: List[Dict],
                 targets: Optional[Iterable[str]] = None) -> Tuple[bool, bool, bool, bool]:
    """``(unconditional deny, conditioned deny, unconditional allow, conditioned allow)``
    present for ``action`` in one scope. ``eval_scope`` reduces them to one verdict by
    precedence; ``pivot_layers`` also needs the conditioned Deny that verdict hides when
    an Allow sits beside it (review R-87)."""
    a = action.lower()
    tset = _lower_set(targets) if targets is not None else None
    ed = edc = al = alc = False
    for st in statements or ():
        if not _action_matches(st, a):
            continue
        cond = bool(st.get("condition"))
        if st.get("effect") == "Deny":
            reach = _deny_reach(st, tset)
            if reach == _NONE:
                continue
            if cond or reach == _SOME:
                edc = True
            else:
                ed = True
        elif st.get("effect") == "Allow":
            if cond:
                alc = True
            else:
                al = True
    return ed, edc, al, alc


def eval_scp_level(action: str, level_docs: List[List[Dict]],
                   targets: Optional[Iterable[str]] = None) -> str:
    """Evaluate one Organizations node (root, an OU, or the account) that may
    carry several SCPs. Within a level the SCPs are OR-ed for Allow but any
    single explicit Deny still wins. Returns ``ALLOWED`` / ``ALLOWED_COND`` /
    ``IMPLICIT_DENY`` / ``EXPLICIT_DENY``.

    A level with no SCP that allows the action is ``IMPLICIT_DENY`` — an SCP
    guardrail blocks by default (there is always at least ``FullAWSAccess`` in a
    healthy org, so an implicit deny here means the action was carved out).
    """
    saw = saw_c = False
    for scp in level_docs or ():
        r = eval_scope(action, scp, targets)
        if r == EXPLICIT_DENY:
            return EXPLICIT_DENY       # deny wins within a level too
        if r == ALLOWED:
            saw = True
        elif r == ALLOWED_COND:
            saw_c = True
    if saw:
        return ALLOWED
    if saw_c:
        return ALLOWED_COND
    return IMPLICIT_DENY               # no SCP at this level allows -> guardrail blocks


# ── The AWS pivot chain as provider-neutral layers (F9, engine/cnapp_access.py) ──
# The verdict is no longer computed here: the AWS chain is mapped onto cnapp_access
# layers and the SHARED decide() turns it into KEEP / CONDITIONED / DROP, so every
# cloud's evaluator inherits the same invariants. What stays AWS-specific is the
# mapping, and the mapping is the old precedence plus one correction:
#   * identity is SUBTRACTIVE: only an unconditional explicit Deny prunes (a
#     conditioned identity Deny never did, and still does not);
#   * the boundary is a CEILING: a conditioned-deny-only boundary grants nothing, so it
#     maps to NO_GRANT ("boundary_implicit_deny"), never to a conditioned deny;
#   * each SCP level is a CEILING;
#   * (review 2026-11-09, R-87) a conditioned Deny that would otherwise cover the action
#     DOWNGRADES: on the identity it is DENIES_COND, and a ceiling that allows the action
#     only beside one (in the same policy, or in another SCP of the same level) is
#     ALLOWS_COND. The scope verdict hides such a Deny behind the Allow, which made the
#     pivot KEEP — a proven edge where the Condition may block it. cnapp_access invariant
#     3: a condition downgrades, never drops, and never vanishes.
# tests/test_cnapp_access.py keeps the pre-F9 implementation (with the R-87 correction
# stated in it) and checks the two agree on randomised chains, and the truth table in
# tests/test_effperm.py still holds.
_CEILING_OUTCOME = {
    ALLOWED: cnapp_access.ALLOWS, ALLOWED_COND: cnapp_access.ALLOWS_COND,
    IMPLICIT_DENY: cnapp_access.NO_GRANT, EXPLICIT_DENY: cnapp_access.DENIES,
    EXPLICIT_DENY_COND: cnapp_access.NO_GRANT,
}


def _ceiling(verdict: str, cond_deny: bool) -> str:
    """A ceiling's layer outcome: its verdict, downgraded when an Allow is all that stands
    between the action and a conditioned Deny (R-87)."""
    out = _CEILING_OUTCOME[verdict]
    return cnapp_access.ALLOWS_COND if out == cnapp_access.ALLOWS and cond_deny else out


def pivot_layers(
    action: str,
    identity_stmts: List[Dict],
    boundary: Optional[List[Dict]] = None,
    scp_levels: Optional[List[List[List[Dict]]]] = None,
    targets: Optional[Iterable[str]] = None,
) -> List[cnapp_access.Layer]:
    """The pivot's evaluation chain as cnapp_access layers, in AWS precedence order.

    ``targets`` — the resources the pivot acts on (e.g. the role an assume-role edge
    reaches). None means "what the identity's own grant for the action covers"."""
    if targets is None:
        targets = pivot_targets(action, identity_stmts)
    i_ed, i_edc, _al, _alc = _scope_flags(action, identity_stmts, targets)
    layers = [cnapp_access.Layer(
        "identity", cnapp_access.SUBTRACTIVE,
        cnapp_access.DENIES if i_ed else
        cnapp_access.DENIES_COND if i_edc else cnapp_access.NOT_APPLICABLE,
        "explicit_deny")]
    if boundary is not None:
        b = eval_scope(action, boundary, targets)
        layers.append(cnapp_access.Layer(
            "boundary", cnapp_access.CEILING,
            _ceiling(b, _scope_flags(action, boundary, targets)[1]),
            "boundary_explicit_deny" if b == EXPLICIT_DENY else "boundary_implicit_deny"))
    for i, level in enumerate(scp_levels or ()):
        s = eval_scp_level(action, level, targets)
        cond_deny = any(_scope_flags(action, scp, targets)[1] for scp in level or ())
        layers.append(cnapp_access.Layer(
            f"scp[{i}]", cnapp_access.CEILING, _ceiling(s, cond_deny),
            "scp_explicit_deny" if s == EXPLICIT_DENY else "scp_no_allow"))
    return layers


def pivot_effective(
    action: str,
    identity_stmts: List[Dict],
    boundary: Optional[List[Dict]] = None,
    scp_levels: Optional[List[List[List[Dict]]]] = None,
    targets: Optional[Iterable[str]] = None,
) -> str:
    """Decide the fate of a pivot edge whose granting action is ``action``.

    Returns ``DROP`` | ``CONDITIONED`` | ``KEEP``.

    * ``boundary`` — the flat statement list of the principal's permission
      boundary, or ``None`` if it has none / could not be resolved (fail open).
    * ``scp_levels`` — ordered list of Organizations levels, each a list of that
      level's SCP statement-lists: ``[[stmts_scp1, stmts_scp2], ...]`` from root
      down to the account. ``None`` / empty means the SCP layer is not evaluated
      (management account, non-org, or unreadable) -> fail open.

    Fail-open guarantee: with ``boundary is None`` AND no ``scp_levels`` the
    function returns ``KEEP`` (or ``CONDITIONED`` when a conditioned identity Deny
    may cover the action, R-87) and can never return ``DROP`` unless the identity
    itself denies the action unconditionally — as before Phase 5.
    """
    return cnapp_access.decide(
        pivot_layers(action, identity_stmts, boundary, scp_levels, targets)).verdict


# ── Reasons (surfaced as pruning evidence in aws_live_scanner) ───────────────
def drop_reason(
    action: str,
    identity_stmts: List[Dict],
    boundary: Optional[List[Dict]] = None,
    scp_levels: Optional[List[List[List[Dict]]]] = None,
    targets: Optional[Iterable[str]] = None,
) -> Optional[str]:
    """If :func:`pivot_effective` would DROP, return WHY (for audit / drift
    evidence); otherwise ``None``. The same decide() call, so the two cannot drift."""
    return cnapp_access.decide(
        pivot_layers(action, identity_stmts, boundary, scp_levels, targets)).reason


# ── Resource Control Policies (RCP) — the resource-side ceiling ───────────────
# RCPs are the AWS Organizations counterpart to SCPs for RESOURCES: a maximum-
# permission ceiling on what a resource-based policy (or any caller) can be granted
# against a resource, evaluated on the RESOURCE account's org path (root -> OU ->
# account), deny-wins, AND-across-levels. That shape is identical to the SCP layer,
# so :func:`eval_scp_level` is reused verbatim. Two properties keep RCP from ever
# false-pruning a real path:
#
#   1. RCPs govern only a LIMITED service set that AWS publishes and expands over
#      time. For an action OUTSIDE it an RCP has NO effect whatsoever, so the service
#      gate returns KEEP before any level is weighed. A DynamoDB or RDS read is never
#      pruned by an RCP because RCPs do not apply there.
#   2. The common data-perimeter RCP denies CONDITIONALLY ("unless aws:PrincipalOrgID")
#      or is scoped to specific principals/resources. Such a deny does not provably
#      block an in-org principal reaching this resource when evaluated offline, so it
#      must DOWNGRADE the edge to conditional, never DROP it. The caller normalizes any
#      conditioned / principal-scoped / resource-scoped Deny into a CONDITIONED verdict
#      before it reaches here, so only a global unconditional Deny prunes.
#
# Launch service set (Nov 2024 GA); extend as AWS adds services — adding one here
# lights up that service's data edges with no other change.
RCP_SUPPORTED_SERVICES = frozenset({
    "s3", "sts", "kms", "sqs", "secretsmanager",
})


def service_of(action: str) -> str:
    """The AWS service prefix of an action (``'s3:GetObject' -> 's3'``), lowercased."""
    return (action or "").split(":", 1)[0].strip().lower()


def rcp_resource_effective(
    action: str,
    rcp_levels: Optional[List[List[List[Dict]]]] = None,
) -> str:
    """Decide the fate of a DATA-access edge (``CAN_READ_DATA``) whose read action is
    ``action``, under the RCP ceiling on the resource account's org path.

    Returns ``KEEP`` | ``CONDITIONED`` | ``DROP``.

    * ``rcp_levels`` — ordered Organizations levels (root -> account), same structure
      as ``scp_levels``, each a list of that node's RCP statement-lists. ``None`` /
      empty means the RCP layer is not evaluated (RCP not enabled, management account,
      non-org, or unreadable) -> fail open.

    Fail-open guarantee: with ``rcp_levels`` empty/None OR the action's service not in
    :data:`RCP_SUPPORTED_SERVICES`, this returns ``KEEP`` and can never return ``DROP``
    — the data edge is byte-for-byte what the identity-policy read decided.
    """
    if service_of(action) not in RCP_SUPPORTED_SERVICES:
        return KEEP                        # RCP does not govern this service -> no effect
    if not rcp_levels:
        return KEEP                        # layer not evaluated -> fail open
    conditioned = False
    for level in rcp_levels:
        s = eval_scp_level(action, level)
        if s in (EXPLICIT_DENY, IMPLICIT_DENY):
            return DROP                    # a provable RCP ceiling blocks the read
        if s == ALLOWED_COND:
            conditioned = True
    return CONDITIONED if conditioned else KEEP


def rcp_drop_reason(
    action: str,
    rcp_levels: Optional[List[List[List[Dict]]]] = None,
) -> Optional[str]:
    """If :func:`rcp_resource_effective` would DROP, return WHY (for audit / drift
    evidence); otherwise ``None``. Mirrors its precedence and the service gate."""
    if service_of(action) not in RCP_SUPPORTED_SERVICES or not rcp_levels:
        return None
    for level in rcp_levels:
        s = eval_scp_level(action, level)
        if s == EXPLICIT_DENY:
            return "rcp_explicit_deny"
        if s == IMPLICIT_DENY:
            return "rcp_no_allow"
    return None


# ── Resource-based policy union (cross-account) ───────────────────────────────
# A cross-account access edge (a role in account A reading a resource in account B)
# is real only when BOTH sides allow it: A's identity policy AND B's resource-based
# policy (bucket/key/queue/topic/function policy) must grant the caller. The identity
# side is decided by the emitter (aws_deepplane.role_can_read_*); THIS helper weighs
# the resource side.
#
# Unlike an RCP ceiling (which bounds what MAY be granted), a resource-based policy is
# the actual grant: for cross-account access it is REQUIRED, so a successfully-read
# policy with no matching Allow is a DROP, not a fail-open KEEP. Same-account access
# does not need a resource policy (the owning account's identity policy suffices), so
# the caller only invokes this for a cross-account target, and this helper fails open
# to KEEP whenever the caller and resource share an account or the policy is unreadable.
#
# A statement's Principal must COVER the caller for its Allow/Deny to count. Matching
# (see principal_matches): exact principal ARN; the caller's account root
# (arn:aws:iam::<acct>:root); a bare account id; a wildcard principal gated by an
# org/account Condition the caller provably satisfies; and aws:PrincipalOrgID /
# aws:PrincipalAccount conditions resolved against the caller when the value is given.

# Services whose resource-based policy gates cross-account data access. S3/KMS/SQS/
# Secrets overlap the RCP set; SNS and Lambda carry a resource policy but are not
# RCP-governed. Extend as coverage grows.
RBP_SUPPORTED_SERVICES = frozenset({
    "s3", "kms", "sqs", "sns", "lambda", "secretsmanager",
})


def _account_of_arn(arn: str) -> Optional[str]:
    """The 12-digit account id in an ARN, or None (arn:aws:iam::123..:role/x)."""
    parts = (arn or "").split(":")
    return parts[4] if len(parts) >= 5 and parts[4].isdigit() else None


def _partition_of_arn(arn: str) -> Optional[str]:
    """The partition segment of an ARN (arn:<partition>:...), or None if not an ARN."""
    parts = (arn or "").split(":", 2)
    return parts[1] if len(parts) == 3 and parts[0] == "arn" and parts[1] else None


_ORG_COND_KEYS = ("aws:principalorgid",)
_ACCT_COND_KEYS = ("aws:principalaccount", "aws:sourceaccount", "kms:calleraccount")


# The operators whose meaning on a single-valued key is "the key equals this value"
# (and its negation). An explicit allow-list, because matching on the substring
# "equals" read StringNotEquals and ArnNotEquals as equality (review R-10): an Allow
# "StringNotEquals aws:PrincipalOrgID o-other" then excluded exactly the callers it
# grants, and the data-perimeter Deny "StringNotEquals aws:PrincipalOrgID o-mine"
# applied to the org's own callers and skipped everyone outside it.
# ...IfExists is absent on purpose: with the key missing it evaluates TRUE, so it
# scopes nothing. ForAllValues: is absent too, for the same reason.
_EQ_OPS = frozenset({"stringequals", "stringequalsignorecase", "arnequals",
                     "foranyvalue:stringequals", "foranyvalue:stringequalsignorecase"})
_NEQ_OPS = frozenset({"stringnotequals", "stringnotequalsignorecase", "arnnotequals"})


def _condition_scope(condition: Optional[Dict]) -> Optional[tuple]:
    """Extract a single ``('org'|'account', values, negated)`` scope from a Condition,
    or None. ``values`` is the frozenset the key is compared with (a list in a policy
    means "any of these"). Only the operators in ``_EQ_OPS`` / ``_NEQ_OPS`` with
    string values are resolved; anything else returns None (undecidable offline)."""
    if not condition or not isinstance(condition, dict):
        return None
    for op, kv in condition.items():
        op_l = str(op).lower()
        if not isinstance(kv, dict) or (op_l not in _EQ_OPS and op_l not in _NEQ_OPS):
            continue
        for key, val in kv.items():
            k = str(key).lower()
            vals = list(val) if isinstance(val, (list, tuple)) else [val]
            if not vals or not all(isinstance(v, str) for v in vals):
                continue
            if k in _ORG_COND_KEYS:
                return ("org", frozenset(vals), op_l in _NEQ_OPS)
            if k in _ACCT_COND_KEYS:
                return ("account", frozenset(vals), op_l in _NEQ_OPS)
    return None


def _condition_scope_value(condition: Optional[Dict]) -> Optional[tuple]:
    """The POSITIVE single-value ``('org'|'account', value)`` scope of a Condition, or
    None. A negated operator is not a positive scope (see ``_condition_scope``)."""
    scope = _condition_scope(condition)
    if scope is None or scope[2] or len(scope[1]) != 1:
        return None
    return (scope[0], next(iter(scope[1])))


def principal_matches(
    princ: Dict,
    caller_arn: str,
    caller_account: Optional[str],
    *,
    caller_org_id: Optional[str] = None,
) -> Optional[bool]:
    """Does a normalized resource-policy statement's principal + condition COVER the
    caller? Returns True (covers), False (does not), or None (cannot decide offline: a
    wildcard principal gated by a Condition we cannot resolve -> treat as conditional).

    ``princ`` carries ``aws`` (principal ARNs / account roots / ids, or ``"*"``),
    ``wildcard`` (bool), ``has_condition`` (bool) and ``condition`` (the raw dict).
    """
    arns = {str(a).lower() for a in (princ.get("aws") or [])}
    acct = (caller_account or _account_of_arn(caller_arn) or "").strip()
    caller = (caller_arn or "").lower()
    # The account root lives in the CALLER's partition: a GovCloud policy names
    # arn:aws-us-gov:iam::<acct>:root, and a commercial literal matched none of them.
    root = f"arn:{_partition_of_arn(caller_arn) or 'aws'}:iam::{acct}:root" if acct else None

    # 1. Explicit principal match (exact ARN, the caller's account root, or bare id).
    if caller and caller in arns:
        return True
    if root and root in arns:
        return True
    if acct and acct in arns:
        return True

    # 2. Wildcard principal: a public grant. If gated by an org/account Condition it
    #    covers the caller only when the caller provably satisfies it.
    if princ.get("wildcard") or "*" in arns:
        scope = _condition_scope(princ.get("condition"))
        if scope is None:
            return True if not princ.get("has_condition") else None
        kind, values, negated = scope
        mine = caller_org_id if kind == "org" else (acct or None)
        if mine is None:
            return None                    # condition we cannot resolve offline
        return (mine not in values) if negated else (mine in values)

    # 3. A specific principal set that does not list the caller.
    return False


def resource_policy_effective(
    action: str,
    caller_arn: str,
    caller_account: Optional[str],
    resource_account: Optional[str],
    policy_principals: Optional[List[Dict]],
    *,
    caller_org_id: Optional[str] = None,
) -> str:
    """Decide a data edge under the RESOURCE's own resource-based policy.

    Returns ``KEEP`` | ``CONDITIONED`` | ``DROP``.

    ``policy_principals`` is the normalized resource policy: a list of statements, each
    ``{"effect","actions"/"not_actions","aws":[...],"wildcard","has_condition",
    "condition"}``. ``None`` means the policy was unreadable/absent.

    AWS evaluation, modeled honestly:
      * **Same account** (or either account unknown) — the owning account's identity
        policy already grants access; the resource policy can only SUBTRACT via an
        explicit Deny. So a matching unconditional Deny -> DROP, a conditioned Deny ->
        CONDITIONED, nothing -> KEEP. An Allow is irrelevant here.
      * **Cross account** — access requires BOTH sides to allow, so a resource-policy
        Allow covering the caller is REQUIRED: no matching Allow -> DROP.

    Fail-open rules (graph byte-identical to the identity-only decision): service not
    governed -> KEEP; policy unreadable (``None``) -> KEEP. Only a PROVABLE
    unconditional Deny, or a cross-account read with a successfully-read policy that
    grants the caller nothing, ever prunes.
    """
    if service_of(action) not in RBP_SUPPORTED_SERVICES:
        return KEEP
    if policy_principals is None:
        return KEEP                        # unreadable -> fail open
    same_account = (not caller_account or not resource_account
                    or caller_account == resource_account)

    a = (action or "").lower()
    allow_uncond = allow_cond = deny_cond = False
    for st in policy_principals:
        if not _action_matches(st, a):
            continue
        match = principal_matches(st, caller_arn, caller_account,
                                  caller_org_id=caller_org_id)
        if match is False:
            continue
        conditioned = bool(st.get("has_condition")) or match is None
        if st.get("effect") == "Deny":
            if not conditioned:
                return DROP                # unconditional deny covering the caller wins
            deny_cond = True
        elif st.get("effect") == "Allow":
            if conditioned:
                allow_cond = True
            else:
                allow_uncond = True

    if same_account:
        # Identity policy already grants it; the resource policy only subtracts.
        return CONDITIONED if deny_cond else KEEP
    # Cross account: a resource-policy Allow for the caller is required.
    if allow_uncond:
        return CONDITIONED if deny_cond else KEEP
    if allow_cond or deny_cond:
        return CONDITIONED
    return DROP                            # cross-account read with no grant -> no edge


def resource_policy_drop_reason(
    action: str,
    caller_arn: str,
    caller_account: Optional[str],
    resource_account: Optional[str],
    policy_principals: Optional[List[Dict]],
    *,
    caller_org_id: Optional[str] = None,
) -> Optional[str]:
    """If :func:`resource_policy_effective` would DROP, return WHY; else ``None``.
    Same-account can only drop via an explicit Deny; cross-account also drops on the
    absence of any matching Allow (``resource_policy_no_grant``)."""
    if service_of(action) not in RBP_SUPPORTED_SERVICES or policy_principals is None:
        return None
    same_account = (not caller_account or not resource_account
                    or caller_account == resource_account)
    a = (action or "").lower()
    saw_allow = False
    for st in policy_principals:
        if not _action_matches(st, a):
            continue
        match = principal_matches(st, caller_arn, caller_account,
                                  caller_org_id=caller_org_id)
        if match is False:
            continue
        conditioned = bool(st.get("has_condition")) or match is None
        if st.get("effect") == "Deny" and not conditioned:
            return "resource_policy_explicit_deny"
        if st.get("effect") == "Allow":
            saw_allow = True
    if same_account:
        return None                        # identity grants it; only a Deny could prune
    return None if saw_allow else "resource_policy_no_grant"
