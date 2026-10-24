#!/usr/bin/env python3
"""
aws_ciem.py — effective-permissions CIEM + right-sizing.

The attack-path graph already answers "what can this principal REACH" at the
edge level. This answers the action-level question Wiz/Ermetic are built on:
given a principal's identity policy, its permission boundary and the SCP ceiling,
what can it EFFECTIVELY do after the AWS evaluation chain resolves them together —
which of those permissions are over-broad, which are unused, and what would a
least-privilege policy look like.

It is a thin, pure layer over :mod:`aws_effperm` (the solver that already resolves
one action against statements x boundary x SCP, deny-wins, conditions-downgrade).
This module probes the solver with a catalogue of sensitive and wildcard actions,
rolls the verdicts into a per-principal summary, and derives a right-sized policy.

Design invariants (same as aws_effperm):
* **Pure** — stdlib only, no boto3, no I/O. Unit-testable from hand-built inputs.
* **Fail-open** — with no boundary and no SCP the effective set is exactly what the
  identity policy grants (aws_effperm never DROPs under an unreadable ceiling).
* **Honest about usage** — "unused" is only claimed when `used_services` is
  supplied (from Access Advisor / last-accessed). With usage unknown, right-sizing
  targets provable over-breadth (wildcards) rather than inventing an age.

Principal input shape (what a caller assembles from the scan)::

    {"arn","name","kind","account",
     "identity_stmts": [stmt, ...],        # aws_live_scanner._policy_to_statements
     "boundary": [stmt, ...] | None,
     "scp_levels": [[[stmt,...], ...], ...] | None,
     "used_services": ["s3","sts", ...] | None}
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from engine import aws_effperm
from engine.aws_effperm import KEEP, CONDITIONED

# ── probe catalogues ──────────────────────────────────────────────────────────
# Actions whose survival proves a privilege-escalation capability (mirrors the
# grants aws_aispm looks for). If any survives the ceiling, the principal can
# escalate.
PRIVESC_ACTIONS = [
    "iam:PassRole", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
    "iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy",
    "iam:CreateAccessKey", "iam:UpdateAssumeRolePolicy", "iam:AddUserToGroup",
    "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
    "sts:AssumeRole", "lambda:UpdateFunctionCode", "lambda:CreateFunction",
]
# High-value data / control actions used to describe the effective reach.
SENSITIVE_PROBES = [
    "s3:GetObject", "s3:PutObject", "dynamodb:GetItem", "rds:DescribeDBInstances",
    "kms:Decrypt", "secretsmanager:GetSecretValue", "ec2:RunInstances",
    "ec2:ModifyInstanceAttribute", "logs:DeleteLogGroup", "cloudtrail:StopLogging",
]
# Services we recognise for the granted/effective roll-up (service prefix -> label).
# A granted service outside this set is still counted; the set only names the
# common ones a right-sized policy reasons about.


def _effective_verdict(action: str, p: Dict[str, Any]) -> Optional[str]:
    """Is ``action`` effective for this principal, and how.

    Returns ``KEEP`` (effective unconditionally), ``CONDITIONED`` (effective only
    under a Condition), or ``None`` (not effective — the identity never grants it,
    or the ceiling provably removes it).

    aws_effperm.pivot_effective alone is NOT enough: it is a ceiling-survival test
    that fails open to KEEP, so it answers "does this already-granted action survive
    the boundary/SCP" and returns KEEP for an action the identity never granted.
    So we gate on the identity grant first (eval_scope), carry an identity-level
    Condition into the verdict, and only then let the ceiling downgrade or drop it.
    """
    identity = p.get("identity_stmts") or []
    g = aws_effperm.eval_scope(action, identity)
    if g == aws_effperm.ALLOWED:
        base = KEEP
    elif g == aws_effperm.ALLOWED_COND:
        base = CONDITIONED               # identity grants it only under a Condition
    else:
        return None                      # implicit/explicit deny => not granted
    v = aws_effperm.pivot_effective(action, identity, p.get("boundary"), p.get("scp_levels"))
    if v == aws_effperm.DROP:
        return None                      # boundary / SCP caps it out
    return CONDITIONED if v == CONDITIONED else base


def _allow_action_patterns(stmts: List[Dict]) -> List[str]:
    """Every action pattern that appears in an Allow statement (lowercased)."""
    out: List[str] = []
    for st in stmts or ():
        if st.get("effect") != "Allow":
            continue
        for a in (st.get("actions") or set()):
            out.append(str(a).lower())
    return out


def _patterns_by_service(patterns: List[str]) -> Dict[str, List[str]]:
    """Group Allow action patterns by their service prefix (``*`` kept as its own)."""
    out: Dict[str, List[str]] = {}
    for a in patterns:
        svc = "*" if a == "*" else aws_effperm.service_of(a)
        if not svc:
            continue
        out.setdefault(svc, []).append(a)
    return out


def _grants_admin(p: Dict[str, Any]) -> bool:
    """Effective full admin: an effective Allow of ``*`` (all actions)."""
    return _effective_verdict("*", p) is not None


def _privesc_verdict(p: Dict[str, Any]) -> Optional[str]:
    """KEEP / CONDITIONED if any escalation action is effective, else None."""
    best: Optional[str] = None
    for a in PRIVESC_ACTIONS:
        v = _effective_verdict(a, p)
        if v == KEEP:
            return KEEP
        if v == CONDITIONED:
            best = CONDITIONED
    return best


def _effective_services(by_svc: Dict[str, List[str]], p: Dict[str, Any]) -> List[str]:
    """Services whose granted reach is not provably removed by the ceiling.

    A service is effective when ANY witness action survives (KEEP/CONDITIONED):
    its own granted patterns, plus the concrete sensitive actions in that service.
    Probing both directions avoids the fnmatch pitfall where a granted ``s3:*``
    probed literally fails against a narrower boundary that still allows
    ``s3:GetObject`` — the concrete probe catches that real residual access, and a
    granted ``s3:GetObject`` is itself a direct witness. Understating (never
    overstating) is the safe failure mode for a triage summary."""
    out = []
    for svc, pats in by_svc.items():
        if svc == "*":
            if _effective_verdict("*", p) is not None:
                out.append("*")
            continue
        witnesses = set(pats)
        witnesses.update(a for a in SENSITIVE_PROBES if aws_effperm.service_of(a) == svc)
        # a conditioned survival still means the principal effectively has it (gated)
        if any(_effective_verdict(a, p) is not None for a in witnesses):
            out.append(svc)
    return sorted(out)


def _wildcard_services(patterns: List[str]) -> List[str]:
    """Services granted via a wildcard action (``svc:*`` or bare ``*``)."""
    out = set()
    for a in patterns:
        if a == "*":
            out.add("*")
        elif a.endswith(":*"):
            out.add(aws_effperm.service_of(a))
    return sorted(out)


# ── right-sizing ──────────────────────────────────────────────────────────────
def _least_privilege_policy(keep_services: List[str]) -> Dict[str, Any]:
    """A least-privilege policy skeleton allowing only `keep_services`, each scoped
    to the specific actions the owner should fill in — never a wildcard."""
    statements = []
    for svc in keep_services:
        if svc == "*":
            continue
        statements.append({
            "Sid": f"LeastPriv{svc.replace('-', '').title()}",
            "Effect": "Allow",
            "Action": [f"{svc}:<SPECIFIC_ACTION>"],
            "Resource": ["<SPECIFIC_ARN>"],
        })
    return {"Version": "2012-10-17", "Statement": statements or [{
        "Sid": "LeastPrivPlaceholder", "Effect": "Allow", "Action": [], "Resource": []}]}


def summarize_principal(p: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve one principal's effective permissions and right-sizing.

    Returns a JSON-safe record (see module docstring for the UI contract)."""
    stmts = p.get("identity_stmts") or []
    patterns = _allow_action_patterns(stmts)
    by_svc = _patterns_by_service(patterns)
    granted = sorted(by_svc.keys())
    effective = _effective_services(by_svc, p)
    wildcards = _wildcard_services(patterns)
    admin = _grants_admin(p)
    privesc_v = _privesc_verdict(p)
    privesc = privesc_v is not None

    used = p.get("used_services")
    used_set = set(used) if used is not None else None
    # Services that survive the ceiling but were never used (only when usage known).
    unused = sorted([s for s in effective if s != "*" and s not in used_set]) if used_set is not None else None

    # Reachable sensitive actions, for the "effective reach" display.
    reach = [a for a in SENSITIVE_PROBES if _effective_verdict(a, p) is not None]

    # ── over-privilege findings ──────────────────────────────────────────────
    findings: List[Dict[str, str]] = []
    if admin:
        findings.append({"id": "CIEM-ADMIN", "severity": "CRITICAL",
                         "title": "Effective administrator access",
                         "detail": "A surviving Allow of \"*\" grants every action in the account."})
    if privesc:
        findings.append({"id": "CIEM-PRIVESC", "severity": "HIGH",
                         "title": "Can escalate privileges",
                         "detail": f"An escalation action survives the ceiling ({privesc_v})."})
    if wildcards and not admin:
        findings.append({"id": "CIEM-WILDCARD", "severity": "HIGH",
                         "title": "Wildcard actions grant whole services",
                         "detail": f"Uses Action \"*\" on {len(wildcards)} service(s): {', '.join(wildcards[:8])}."})
    if unused:
        findings.append({"id": "CIEM-UNUSED", "severity": "MEDIUM",
                         "title": "Granted services never used",
                         "detail": f"{len(unused)} effective service(s) show no use in the access window: {', '.join(unused[:8])}."})

    # ── CIEM over-privilege score (0-100) ────────────────────────────────────
    # Escalation to admin is the dominant CIEM risk, so it is weighted just below
    # standing admin; a Condition-gated (e.g. MFA-bound) escalation scores much less.
    score = 0
    if admin:
        score += 60
    if privesc:
        score += 18 if privesc_v == CONDITIONED else 35
    score += min(10, len(wildcards) * 3)
    if unused:
        score += min(15, len(unused) * 2)
    score = min(100, score)

    # ── right-sizing ──────────────────────────────────────────────────────────
    if used_set is not None:
        keep = sorted([s for s in effective if s == "*" or s in used_set])
        removable = unused or []
    else:
        # usage unknown: the defensible reduction is to de-wildcard — keep the
        # services but drop the "*"/"svc:*" breadth to specific actions.
        keep = [s for s in effective if s != "*"]
        removable = wildcards
    granted_n = max(1, len([s for s in granted if s != "*"]))
    reduction = round(100 * len([s for s in removable if s != "*"]) / granted_n) if removable else 0

    return {
        "arn": p.get("arn"),
        "name": p.get("name"),
        "kind": p.get("kind"),
        "account": p.get("account"),
        "admin": admin,
        "privesc": privesc,
        "privesc_conditioned": privesc_v == CONDITIONED,
        "granted_services": granted,
        "effective_services": effective,
        "wildcard_services": wildcards,
        "reach": reach,
        "used_services": sorted(used_set) if used_set is not None else None,
        "unused_services": unused,
        "over_privilege": findings,
        "risk_score": score,
        "rightsize": {
            "removable_services": [s for s in removable if s != "*"],
            "keep_services": keep,
            "reduction_pct": reduction,
            "basis": "usage" if used_set is not None else "de-wildcard",
            "policy": _least_privilege_policy(keep),
        },
        "basis": "statements",
    }


def summarize(principals: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarise a list of principals into the CIEM payload for the UI.

    Rolls per-principal records up, worst (highest risk) first, with estate counts."""
    records = [summarize_principal(p) for p in principals or []]
    records.sort(key=lambda r: (-r["risk_score"], str(r.get("name") or "")))
    counts = {
        "principals": len(records),
        "admin": sum(1 for r in records if r["admin"]),
        "privesc": sum(1 for r in records if r["privesc"]),
        "wildcard": sum(1 for r in records if r["wildcard_services"]),
        "with_unused": sum(1 for r in records if r["unused_services"]),
    }
    return {"principals": records, "counts": counts, "basis": "statements"}


# ── graph-derived CIEM (LIVE mode) ────────────────────────────────────────────
def _seg(nid: str) -> str:
    """Last readable segment of an ARN / node id (for a display name)."""
    return (nid or "").rsplit("/", 1)[-1].rsplit(":", 1)[-1] or nid


def summarize_graph(graph, account: Optional[str] = None) -> Dict[str, Any]:
    """Graph-derived CIEM roll-up for LIVE mode.

    Reads the STORED graph exactly like every other lens (edr/dspm), so it needs no
    scanner change and leaves the frozen graph snapshots untouched. The graph carries
    the escalation / assume / data-read EDGES (already ceiling-refined by the scanner
    via aws_effperm) but NOT raw policy statements, so the action-level fields
    (granted / effective / wildcard services and the right-sized policy) are left empty
    and each record is tagged ``basis='graph'``. The statement-level depth — effective
    action set, wildcard detection, a concrete least-privilege policy — is produced by
    :func:`summarize` in sample / deep mode on the same schema. Reuses
    ``aws_correlate.crown_nodes`` READ-ONLY."""
    from engine import aws_correlate

    privesc: Dict[str, Dict] = {}
    for e in graph.edges("CAN_PRIVESC_TO"):
        privesc[e["src"]] = e.get("props") or {}
    assumable: Dict[str, int] = {}
    for e in graph.edges("CAN_ASSUME"):
        assumable[e["src"]] = assumable.get(e["src"], 0) + 1
    crowns = set(aws_correlate.crown_nodes(graph))
    reads: Dict[str, set] = {}
    for e in graph.edges("CAN_READ_DATA"):
        if e["dst"] in crowns:
            reads.setdefault(e["src"], set()).add(e["dst"])

    records: List[Dict[str, Any]] = []
    for node in graph.nodes():
        if node["kind"] not in ("IAMRole", "IAMUser"):
            continue
        arn = node["id"]
        props = node.get("props") or {}
        pv = privesc.get(arn)
        has_privesc = pv is not None
        pv_cond = bool(pv.get("conditioned")) if pv else False
        crown_reads = len(reads.get(arn, ()))
        n_assume = assumable.get(arn, 0)

        findings: List[Dict[str, str]] = []
        if has_privesc:
            findings.append({
                "id": "CIEM-PRIVESC",
                "severity": "MEDIUM" if pv_cond else "HIGH",
                "title": "Can escalate to administrator",
                "detail": "A privilege-escalation path to admin survives the ceiling"
                          + (" (Condition-gated)." if pv_cond else ".")})
        if crown_reads:
            findings.append({
                "id": "CIEM-DATA",
                "severity": "HIGH" if crown_reads >= 3 else "MEDIUM",
                "title": "Reads crown-jewel data",
                "detail": f"Can read {crown_reads} crown-jewel datastore(s)."})

        score = 0
        if has_privesc:
            score += 20 if pv_cond else 40
        score += min(30, crown_reads * 10)
        score += min(10, n_assume * 3)
        score = min(100, score)

        advice = ("Attach a permissions boundary and remove the escalation grant; "
                  "scope data reads to least privilege."
                  if (has_privesc or crown_reads)
                  else "No over-privilege signal in the graph for this principal.")

        records.append({
            "arn": arn, "name": props.get("name") or _seg(arn),
            "kind": node["kind"], "account": props.get("account") or account,
            "admin": False, "privesc": has_privesc, "privesc_conditioned": pv_cond,
            "granted_services": [], "effective_services": [], "wildcard_services": [],
            "reach": [], "used_services": None, "unused_services": None,
            "over_privilege": findings, "risk_score": score,
            "signals": {
                "crown_reads": crown_reads, "assumable": n_assume,
                "privesc_rules": sorted(pv.get("rules") or []) if pv else [],
            },
            "rightsize": {
                "removable_services": [], "keep_services": [], "reduction_pct": 0,
                "basis": "graph", "policy": None, "advice": advice,
            },
            "basis": "graph",
        })

    records.sort(key=lambda r: (-r["risk_score"], str(r.get("name") or "")))
    counts = {
        "principals": len(records),
        "admin": 0,  # standing admin needs raw statements; the graph models escalation
        "privesc": sum(1 for r in records if r["privesc"]),
        "wildcard": 0,
        "with_unused": 0,
    }
    return {"principals": records, "counts": counts, "basis": "graph"}
