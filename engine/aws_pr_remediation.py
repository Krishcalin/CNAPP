#!/usr/bin/env python3
"""
aws_pr_remediation.py — closed-loop code-to-cloud remediation.

The runtime remediation lane (aws_remediate_apply + the hub write-mode ledger) fixes
a live resource in the account. This lane fixes it at the SOURCE: it takes a cloud
finding, maps the offending resource back to the Terraform/CloudFormation that
declared it, synthesizes the minimal source change, and assembles a ready-to-open
pull request against the provisioning repository — so the fix lands in the code and
does not drift back on the next `terraform apply`.

It bridges two capabilities MonitorCloud already had but never wired together in the
hosted product:
  * engine.aws_codetocloud — maps a live resource to its IaC file:line with a
    confidence tier (T1 physical-name … T5 type-only).
  * engine.aws_remediate_apply.candidate — the applyable-fix gate; returns the fix
    key + authored Terraform snippet for a reversible, low-blast control.

Net-new here: repo provenance, a real unified DIFF applied to the matched resource
block (not just a suggested snippet), and the PR envelope (branch/title/body/labels).

Design invariants
-----------------
* **Pure core** — the patcher is text-in / diff-out (stdlib ``difflib`` only); no
  boto3, no network, no persistent state. Building the IaC index reads the ingested
  IaC files (that is aws_codetocloud's nature), contained to a caller-provided dir.
* **Honest fallbacks** — a finding whose resource cannot be matched to the IaC, or
  whose control has no safe source patch, is returned with ``deliverable=False`` and
  a reason, never a guessed edit against the wrong file.
* **Advisory by default** — ``plan`` only PROPOSES PRs (diff + body). Opening the PR
  is a separate, opt-in, injected seam owned by the hub (never done here).
* **Terraform is first-class; CloudFormation is advisory** — a true lossless YAML/JSON
  CFN patch is out of scope, so a CFN match returns the suggested Properties in the
  body with ``applied=False`` rather than a wrong structural edit.
"""
from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from engine import aws_codetocloud
from engine import aws_remediate_apply

# fix keys this lane can turn into a Terraform source edit (subset of
# aws_remediate_apply.APPLYABLE_FIX_KEYS — the ones with a clean in-file edit).
_TF_PATCHABLE = {
    "s3_block_public", "encrypt_at_rest", "disable_public_access",
    "sg_scope_ingress", "iam_boundary",
}
_CATEGORY_LABEL = {
    "s3_block_public": "data", "encrypt_at_rest": "encryption",
    "disable_public_access": "exposure", "sg_scope_ingress": "network",
    "iam_boundary": "iam", "iam_scope_data": "iam",
}


# ── HCL resource-block locator (pure) ─────────────────────────────────────────
def _balanced_end(text: str, brace_pos: int) -> int:
    """Index just past the matching '}' for the '{' at ``brace_pos`` (string- and
    comment-aware, so a brace inside a quoted value does not change depth)."""
    depth = 0
    i, n = brace_pos, len(text)
    while i < n:
        c = text[i]
        if c in ('"', "'"):
            q = c
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if c == "#" or text[i:i + 2] == "//":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _locate_block(text: str, resource_type: str, logical_id: str) -> Optional[Tuple[int, int]]:
    """(start, end) char span of ``resource "<type>" "<logical_id>" { … }`` in
    ``text``, or None. Tolerates arbitrary whitespace around the header tokens."""
    pat = re.compile(
        r'resource\s+"' + re.escape(resource_type) + r'"\s+"' + re.escape(logical_id) + r'"\s*\{',
        re.MULTILINE)
    m = pat.search(text)
    if not m:
        return None
    brace = text.index("{", m.start())
    return m.start(), _balanced_end(text, brace)


def _indent_of(block: str) -> str:
    """The indentation of the first attribute line inside a block body (for inserts)."""
    for line in block.splitlines()[1:]:
        s = line.lstrip()
        if s and not s.startswith("}"):
            return line[: len(line) - len(s)]
    return "  "


# ── per-control Terraform edit (pure: block text -> edited block text, or None) ──
def _edit_block(block: str, resource_type: str, fix_key: str) -> Tuple[Optional[str], str]:
    """Return (edited_block, note). edited_block is None when the control is not a
    clean in-block edit for this resource (the caller then appends a companion block
    or marks it advisory)."""
    ind = _indent_of(block)

    if fix_key == "disable_public_access":
        if re.search(r"publicly_accessible\s*=", block):
            return re.sub(r"publicly_accessible\s*=\s*true", "publicly_accessible = false", block), \
                "set publicly_accessible = false"
        return _insert_attr(block, ind, "publicly_accessible = false"), "add publicly_accessible = false"

    if fix_key == "iam_boundary":
        if re.search(r"permissions_boundary\s*=", block):
            return None, "role already declares a permissions_boundary — review it"
        return _insert_attr(
            block, ind, "permissions_boundary = aws_iam_policy.cnapp_boundary.arn"), \
            "attach a permission boundary"

    if fix_key == "sg_scope_ingress":
        if '0.0.0.0/0' in block:
            edited = block.replace('["0.0.0.0/0"]', '["10.0.0.0/8"] # TODO scope to the intended source range')
            edited = edited.replace('"0.0.0.0/0"', '"10.0.0.0/8" # TODO scope to the intended source range') \
                if edited == block else edited
            return edited, ("narrows EVERY 0.0.0.0/0 ingress in this block to 10.0.0.0/8; "
                            "re-open in review any rule that is intentionally public "
                            "(e.g. 443 on an ALB) — the edit cannot tell which is which")
        return None, "the open 0.0.0.0/0 rule is not inline on this resource (likely a separate aws_security_group_rule)"

    if fix_key == "encrypt_at_rest":
        if resource_type == "aws_db_instance":
            if re.search(r"storage_encrypted\s*=", block):
                return None, "db already declares storage_encrypted — review it"
            return _insert_attr(block, ind, "storage_encrypted = true"), "enable storage encryption"
        if resource_type in ("aws_ebs_volume", "aws_ebs_default_kms_key"):
            if re.search(r"\bencrypted\s*=", block):
                return None, "volume already declares encrypted — review it"
            return _insert_attr(block, ind, "encrypted = true"), "enable EBS encryption"
        return None, ""   # S3 SSE is a companion block, handled by the caller

    return None, ""


def _insert_attr(block: str, indent: str, attr: str) -> str:
    """Insert ``attr`` as the first attribute line inside a block body."""
    brace = block.index("{")
    head, tail = block[: brace + 1], block[brace + 1:]
    return f"{head}\n{indent}{attr}{tail}"


def _companion_block(fix_key: str, resource_type: str, logical_id: str) -> Optional[str]:
    """A NEW top-level resource that remediates by addition (S3 public-access block /
    S3 default encryption), appended to the file. None when not applicable."""
    if fix_key == "s3_block_public" and resource_type == "aws_s3_bucket":
        return (f'\nresource "aws_s3_bucket_public_access_block" "{logical_id}_overwatch" {{\n'
                f'  bucket                  = aws_s3_bucket.{logical_id}.id\n'
                f'  block_public_acls       = true\n'
                f'  ignore_public_acls      = true\n'
                f'  block_public_policy     = true\n'
                f'  restrict_public_buckets = true\n}}\n')
    if fix_key == "encrypt_at_rest" and resource_type == "aws_s3_bucket":
        return (f'\nresource "aws_s3_bucket_server_side_encryption_configuration" "{logical_id}_overwatch" {{\n'
                f'  bucket = aws_s3_bucket.{logical_id}.id\n  rule {{\n'
                f'    apply_server_side_encryption_by_default {{\n'
                f'      sse_algorithm = "aws:kms"\n    }}\n  }}\n}}\n')
    return None


def synthesize_patch(file_text: str, file_path: str, iac_kind: str,
                     resource_type: str, logical_id: str, fix_key: str) -> Dict[str, Any]:
    """Produce a unified diff that applies ``fix_key`` to the matched resource in
    ``file_text``. Returns {path, language, diff, applied, reason}. ``applied`` is
    False (with a reason, diff empty) when no safe source edit exists."""
    out = {"path": file_path, "language": "terraform" if iac_kind == "terraform" else iac_kind,
           "diff": "", "applied": False, "reason": ""}

    if iac_kind != "terraform":
        out["reason"] = ("CloudFormation source auto-patch is advisory — apply the suggested "
                         "Properties from the PR body by hand.")
        return out
    if fix_key not in _TF_PATCHABLE:
        out["reason"] = f"control fix '{fix_key}' has no safe automatic source edit (apply manually)"
        return out

    span = _locate_block(file_text, resource_type, logical_id)
    if span is None:
        out["reason"] = f'could not locate resource "{resource_type}" "{logical_id}" in {file_path}'
        return out
    start, end = span
    block = file_text[start:end]

    edited_block, note = _edit_block(block, resource_type, fix_key)
    if edited_block is not None and edited_block != block:
        new_text = file_text[:start] + edited_block + file_text[end:]
    else:
        companion = _companion_block(fix_key, resource_type, logical_id)
        if companion is None:
            out["reason"] = note or f"no in-file edit available for '{fix_key}' on {resource_type}"
            return out
        # append the companion resource at end of file (idempotent-ish: skip if present)
        marker = f'"{logical_id}_overwatch"'
        if marker in file_text:
            out["reason"] = "remediation companion resource already present"
            return out
        new_text = file_text.rstrip("\n") + "\n" + companion
        note = note or "add a remediation companion resource"

    diff = "".join(difflib.unified_diff(
        file_text.splitlines(keepends=True), new_text.splitlines(keepends=True),
        fromfile=f"a/{file_path}", tofile=f"b/{file_path}"))
    out.update(diff=diff, applied=bool(diff), reason=note)
    return out


# ── provenance + PR envelope ──────────────────────────────────────────────────
@dataclass(frozen=True)
class PrProposal:
    proposal_id: str
    check_id: str
    section: str
    severity: str
    resource: str
    fix_key: str
    title: str
    deliverable: bool
    reason: str = ""
    provenance: Optional[Dict[str, Any]] = None
    patch: Optional[Dict[str, Any]] = None
    pr: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in (
            "proposal_id", "check_id", "section", "severity", "resource", "fix_key",
            "title", "deliverable", "reason", "provenance", "patch", "pr")}


def _proposal_id(account: str, check_id: str, resource: str) -> str:
    return "pr-" + hashlib.sha256(f"{account}|{check_id}|{resource}".encode()).hexdigest()[:16]


def _pr_envelope(entry: Dict, candidate: Dict, provenance: Dict, patch: Dict,
                 account: str) -> Dict[str, Any]:
    """Branch / title / body / labels for the pull request."""
    check_id = entry.get("check_id", "")
    sev = (entry.get("severity") or "").upper()
    short = (candidate.get("title") or check_id)
    h = _proposal_id(account, check_id, provenance.get("resource", ""))[3:11]
    branch = f"overwatch/fix-{check_id.lower().replace('.', '-')}-{h}"
    title = f"[MonitorCloud] {short} ({provenance.get('resource','')})"[:120]

    body_lines = [
        f"## {short}",
        "",
        f"MonitorCloud flagged **{check_id}** ({sev}) and traced the resource back to this "
        f"source at `{provenance.get('file')}:{provenance.get('line')}` "
        f"(match confidence: {provenance.get('confidence')}).",
        "",
    ]
    if entry.get("risk"):
        body_lines += ["**Risk**", str(entry["risk"]), ""]
    if candidate.get("blast_radius"):
        body_lines += [f"**Blast radius:** {candidate['blast_radius']}", ""]
    steps = entry.get("steps") or []
    if steps:
        body_lines.append("**What this change does**")
        body_lines += [f"{i}. {s}" for i, s in enumerate(steps[:10], 1)]
        body_lines.append("")
    if patch.get("applied"):
        body_lines += ["**Proposed source change**", "```diff", patch["diff"].rstrip("\n"), "```", ""]
    else:
        tf = candidate.get("terraform") or ""
        body_lines += ["**Suggested change (apply by hand)**",
                       f"_{patch.get('reason','')}_", ""]
        if tf:
            body_lines += ["```hcl", tf, "```", ""]
    body_lines += [
        f"_Resolves finding `{check_id}` on `{provenance.get('resource','')}` in account "
        f"`{account}`. Generated by MonitorCloud; review before merging — the scanner does not "
        f"apply changes._",
    ]
    labels = ["overwatch", "security", f"sev-{sev.lower()}",
              _CATEGORY_LABEL.get(candidate.get("fix_key", ""), "remediation")]
    return {"branch": branch, "base": provenance.get("ref") or "main",
            "title": title, "body": "\n".join(body_lines), "labels": labels}


def plan(finding_catalog: List[Dict], iac_files: Dict[str, str],
         provenance: Optional[Dict[str, Any]] = None, *,
         account: str = "", max_per_check: int = 10) -> Dict[str, Any]:
    """Build PR proposals for every applyable FAIL finding whose resource can be
    matched to the provided IaC.

    ``iac_files`` maps repo-relative path -> file text (the ingested IaC source).
    ``provenance`` carries repo identity: {"repo", "ref"} (ref = base branch).
    Returns {"proposals": [...], "counts": {...}, "repo": ..., "ref": ...}.

    No IaC files => every applyable finding is still listed, deliverable=False with
    reason "no IaC source connected" (so the UI shows what COULD be auto-fixed)."""
    provenance = provenance or {}
    repo = provenance.get("repo") or ""
    ref = provenance.get("ref") or "main"

    index = _index_from_files(iac_files)
    proposals: List[PrProposal] = []
    seen: set = set()

    for entry in finding_catalog or []:
        check_id = str(entry.get("check_id", ""))
        if str(entry.get("status", "")).upper() not in ("FAIL", ""):
            continue
        if not aws_remediate_apply.is_applyable(check_id):
            continue
        affected = list(entry.get("affected") or [])[:max_per_check]
        for resource in affected:
            key = (check_id, resource)
            if key in seen:
                continue
            seen.add(key)
            cand = aws_remediate_apply.candidate(
                check_id, resource, severity=entry.get("severity", ""),
                remediation_cmd=entry.get("remediation_cmd", ""))
            if not cand:
                continue
            pid = _proposal_id(account, check_id, resource)
            title = cand.get("title") or check_id
            common = dict(proposal_id=pid, check_id=check_id,
                          section=str(entry.get("section", "")),
                          severity=str(entry.get("severity", "")),
                          resource=resource, fix_key=cand.get("fix_key", ""), title=title)

            if not iac_files:
                proposals.append(PrProposal(
                    **common, deliverable=False,
                    reason="no IaC source connected — connect the provisioning repo to open a PR"))
                continue

            match = _match_resource(resource, cand, index)
            if match is None:
                proposals.append(PrProposal(
                    **common, deliverable=False,
                    reason="resource could not be matched to the connected IaC source"))
                continue

            prov = {
                "repo": repo, "ref": ref, "resource": resource,
                "file": match.file, "line": match.line, "iac_kind": match.iac_resource.iac_kind,
                "resource_type": match.iac_resource.resource_type,
                "logical_id": match.iac_resource.logical_id,
                "confidence": match.confidence, "evidence": match.evidence,
            }
            patch = synthesize_patch(
                iac_files.get(match.file, ""), match.file, match.iac_resource.iac_kind,
                match.iac_resource.resource_type, match.iac_resource.logical_id,
                cand.get("fix_key", ""))
            pr = _pr_envelope(entry, cand, prov, patch, account)
            proposals.append(PrProposal(
                **common, deliverable=bool(patch.get("applied")),
                reason="" if patch.get("applied") else patch.get("reason", ""),
                provenance=prov, patch=patch, pr=pr))

    sev_rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    proposals.sort(key=lambda p: (0 if p.deliverable else 1,
                                  -sev_rank.get((p.severity or "").upper(), 0),
                                  p.check_id, p.resource))
    recs = [p.to_dict() for p in proposals]
    counts = {
        "findings": len(recs),
        "deliverable": sum(1 for p in recs if p["deliverable"]),
        "unmatched": sum(1 for p in recs if not p["deliverable"] and p["provenance"] is None),
        "advisory": sum(1 for p in recs if not p["deliverable"] and p["provenance"] is not None),
    }
    return {"proposals": recs, "counts": counts, "repo": repo, "ref": ref,
            "iac_connected": bool(iac_files)}


# ── IaC index from in-memory files (reuses aws_codetocloud's matcher) ──────────
def _index_from_files(iac_files: Dict[str, str]):
    """Build an aws_codetocloud.IacIndex from in-memory {path: text}. Writes the
    files to a temp dir so aws_codetocloud's parsers (the tested HCL/CFN extractors)
    are reused verbatim, then discards it. Returns an IacIndex (possibly empty)."""
    if not iac_files:
        return aws_codetocloud.IacIndex([])
    import os
    import tempfile
    with tempfile.TemporaryDirectory(prefix="ow-iac-") as tmp:
        tmp_real = os.path.realpath(tmp)
        root = os.path.normcase(tmp_real) + os.sep
        for path, text in iac_files.items():
            # SECURITY: a caller-supplied key such as "C:/x", "/etc/x" or "../x"
            # must never escape the temp dir (os.path.join honours an absolute
            # second arg, and ".." walks out). Resolve the destination and require
            # it to sit STRICTLY under tmp (a key of "" or "." resolves to tmp
            # itself, which is a directory, not a file); drop — never write —
            # anything else. normcase: Windows paths compare case-insensitively.
            dest = os.path.realpath(os.path.join(tmp, str(path).replace("\\", "/")))
            if not os.path.normcase(dest).startswith(root):
                continue
            os.makedirs(os.path.dirname(dest) or tmp_real, exist_ok=True)
            with open(dest, "w", encoding="utf-8") as fh:
                fh.write(text or "")
        idx = aws_codetocloud.build_iac_index(tmp)
    # rewrite absolute temp paths back to the repo-relative keys the caller gave us
    import os as _os
    rel: Dict[str, str] = {}
    for p in iac_files:
        rel[_os.path.normpath(p).replace("\\", "/")] = p
    fixed = []
    for r in idx.resources:
        key = _os.path.relpath(r.file, tmp).replace("\\", "/") if _os.path.isabs(r.file) else r.file
        from dataclasses import replace as _replace
        fixed.append(_replace(r, file=rel.get(_os.path.normpath(key).replace("\\", "/"), key)))
    return aws_codetocloud.IacIndex(fixed)


def _match_resource(resource: str, candidate: Dict, index):
    """Map a finding's resource string to an IaC resource via aws_codetocloud. The
    live type is inferred from the fix category (S3 fixes -> aws_s3_bucket, etc.);
    tags are unavailable from a finding string so matching rides T1/T4/T5 tiers."""
    live_type = _live_type_for(candidate.get("fix_key", ""), resource,
                               candidate.get("check_id", ""))
    return aws_codetocloud.match_to_iac(resource, live_type, {}, index)


# Values MUST be keys of aws_codetocloud.CANON (S3 / SecurityGroup / IAMRole / RDS / …);
# an unknown key yields no candidates, so the matcher returns None (honest no-match).
_FIX_LIVE_TYPE = {
    "s3_block_public": "S3", "sg_scope_ingress": "SecurityGroup",
    "iam_boundary": "IAMRole", "iam_scope_data": "IAMRole",
}

# ``disable_public_access`` is shared by RDS-02 (RDS), RS-02 (Redshift) and OSR-04
# (OpenSearch). Only RDS has a CANON mapping, and OpenSearch public access is not a
# simple ``publicly_accessible`` toggle, so forcing all three to "RDS" patched a
# Redshift/OpenSearch finding onto an unrelated aws_db_instance block. Key the type
# on the originating check: the non-RDS services resolve to a type with no CANON
# entry, so the matcher returns no match (advisory) rather than the wrong resource.
_DISABLE_PUBLIC_TYPE = {"RDS-02": "RDS", "RS-02": "Redshift", "OSR-04": "OpenSearch"}


#: An ARN of the S3 family (s3, s3-object-lambda, s3express, ...) in ANY partition.
_S3_FAMILY_ARN = re.compile(r"^arn:[a-z0-9-]+:s3")


def _live_type_for(fix_key: str, resource: str, check_id: str = "") -> str:
    """A live-resource type hint keyed to aws_codetocloud.CANON. encrypt_at_rest
    spans S3/RDS/EBS, so infer from the resource string (EBS has no CANON entry, so
    it stays unmatched -> advisory, which is the honest outcome)."""
    if fix_key == "disable_public_access":
        return _DISABLE_PUBLIC_TYPE.get(check_id, "")
    t = _FIX_LIVE_TYPE.get(fix_key)
    if t:
        return t
    r = (resource or "").lower()
    if ":s3:" in r or _S3_FAMILY_ARN.match(r) or "bucket" in r:
        return "S3"
    if ":rds:" in r or "db-" in r:
        return "RDS"
    return ""   # unknown -> no candidates -> no (wrong) match
