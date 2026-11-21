"""Remediation WRITE-MODE — the opt-in, scoped, reversible-action allow-list (pure).

``aws_remediate`` GENERATES advice; this is the separate, loud, opt-in layer that lets an
operator APPLY a narrow set of reversible fixes — and nothing else. It is PURE and does
NO write: it maps an applyable finding to a concrete action (the exact CLI/IaC, for
review) and decides whether that action is in the allow-list. The real boto3 write is
performed by an INJECTED executor the hub supplies (dormant by default), running via a
SEPARATE scoped role — never the read-only scanner role. Keeping the write out of
first-party code is what preserves zero-telemetry and the read-only call surface; this
module only describes WHAT would change and marks it reversible.
"""
from __future__ import annotations

import hashlib
from typing import Dict, List, Optional

from engine import aws_remediate

#: ONLY reversible, single-call, low/medium-blast-radius fixes may be applied. patch_cve
#: (needs a maintenance window + an AMI roll) and _generic (unstructured) stay advise-only.
APPLYABLE_FIX_KEYS = frozenset({"sg_scope_ingress", "s3_block_public", "encrypt_at_rest",
                                "disable_public_access", "iam_boundary", "iam_scope_data"})

#: check_id -> fix_key for the applyable set (from the authored TEMPLATES' coverage).
_CHECK_FIX = {
    "EXPOSURE-01": "sg_scope_ingress", "EXPOSURE-02": "sg_scope_ingress", "VPC-01": "sg_scope_ingress",
    "S3-01": "s3_block_public", "DATA-02": "s3_block_public", "EXTACCESS-01": "s3_block_public",
    # encrypt_at_rest is an S3 bucket command. EBS-01, EBS-02, EC2-06 and ENC-03 were
    # listed here and offered a bucket command for a volume or a key; no template fits
    # them, so they are not applyable (quality review 2026-11-20, #37).
    "S3-03": "encrypt_at_rest", "DATA-03": "encrypt_at_rest",
    "RDS-02": "disable_public_access", "RS-02": "disable_public_access", "OSR-04": "disable_public_access",
    "ATTACK-01": "iam_boundary", "EXTACCESS-03": "iam_boundary",
}
#: prefix fallbacks (e.g. IAMPE-07/IAMPE-21 -> a permission boundary).
_PREFIX_FIX = (("IAMPE-", "iam_boundary"),)


def fix_for(check_id: Optional[str]) -> Optional[str]:
    if not check_id:
        return None
    fk = _CHECK_FIX.get(check_id)
    if fk:
        return fk
    for pre, k in _PREFIX_FIX:
        if check_id.startswith(pre):
            return k
    return None


def is_applyable(check_id: Optional[str]) -> bool:
    fk = fix_for(check_id)
    return bool(fk and fk in APPLYABLE_FIX_KEYS)


def remediation_id(account: str, check_id: str, resource: str) -> str:
    """Stable id for a (finding, resource) so re-proposing is idempotent."""
    h = hashlib.sha256(f"{account}|{check_id}|{resource}".encode("utf-8")).hexdigest()[:16]
    return "rem-" + h


def candidate(check_id: str, resource: str, *, severity: str = "",
              remediation_cmd: str = "") -> Optional[dict]:
    """One applyable remediation (or None when the check isn't in the allow-list). Carries
    the authored fix metadata + the exact CLI/IaC for review; all applyable fixes are
    reversible (the executor captures the pre-state to undo)."""
    fk = fix_for(check_id)
    if not fk or fk not in APPLYABLE_FIX_KEYS:
        return None
    if aws_remediate.fits(fk, resource) != fk:
        return None             # the template cannot act on this resource: not applyable
    t = aws_remediate.TEMPLATES.get(fk)
    # The command as it would run, with what the finding names filled in and everything
    # else as <NAME>. The raw template was stored, so the operator was shown
    # "--bucket $bucket", which a shell expands to nothing.
    code = aws_remediate.render(fk, _params(fk, resource))
    return {
        "check_id": check_id, "resource": resource, "fix_key": fk, "action_type": fk,
        "title": t.title if t else fk, "category": t.category if t else "other",
        "effort": t.effort if t else "med", "blast_radius": t.blast_radius if t else "",
        "cli": code.cli or remediation_cmd,
        "terraform": code.terraform, "severity": severity, "reversible": True,
    }


def _params(fix_key: str, resource: str) -> Dict:
    """Template values the resource itself states. Only a value of the right shape is
    used; anything else stays a <PLACEHOLDER>."""
    res = str(resource or "")
    safe = bool(res) and all(ch.isalnum() or ch in "-_./:@+=," for ch in res)
    p: Dict = {"resource": res if safe else None}
    if not safe:
        return p
    name = res.rsplit("/", 1)[-1].split(":", 1)[-1] if (":" in res or "/" in res) else res
    if fix_key in ("s3_block_public", "encrypt_at_rest"):
        p["bucket"] = res.split(":::", 1)[-1] if res.startswith("arn:") else res
    if fix_key == "sg_scope_ingress" and name.startswith("sg-"):
        p["sg_id"] = name
    if fix_key in ("iam_boundary", "iam_scope_data") and \
            (res.startswith("role:") or ":role/" in res):
        p["role_name"] = name
    return p


def propose(finding_catalog: List[dict], *, max_per_check: int = 10) -> List[dict]:
    """Applyable remediation candidates from the finding catalog: one per (applyable FAIL
    finding, affected resource). Deterministic, deduped by (check_id, resource)."""
    out: List[dict] = []
    seen = set()
    for f in finding_catalog or []:
        if f.get("status") != "FAIL":
            continue
        cid = f.get("check_id")
        if not is_applyable(cid):
            continue
        for res in (f.get("affected") or [])[:max_per_check]:
            key = (cid, res)
            if key in seen:
                continue
            seen.add(key)
            c = candidate(cid, res, severity=f.get("severity", ""),
                          remediation_cmd=f.get("remediation_cmd", ""))
            if c:
                out.append(c)
    return out


def apply_spec(rem: dict) -> dict:
    """The contract handed to the injected executor: the fix_key + the target resource +
    the exact CLI/IaC. The executor maps (fix_key, resource) to the scoped boto3 write (via
    the separate remediator role), performs it (or dry-runs), and returns
    ``{ok, detail, revert, error}``. This module never calls boto3."""
    return {"fix_key": rem.get("fix_key") or rem.get("action_type"),
            "action_type": rem.get("action_type") or rem.get("fix_key"),
            "resource": rem.get("resource"), "check_id": rem.get("check_id"),
            "cli": rem.get("cli"), "terraform": rem.get("terraform"),
            "reversible": bool(rem.get("reversible"))}
