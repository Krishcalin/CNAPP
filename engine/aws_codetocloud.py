#!/usr/bin/env python3
"""
aws_codetocloud.py — map a live cloud finding back to the IaC resource that
declared it (CNAPP Phase 7, the 2nd "close the loop" pillar). PURE: stdlib only
(json always; yaml best-effort if installed), string-fixture testable, NO boto3.

Why: remediation should target the SOURCE, not the runtime. When a live finding
maps to a Terraform/CloudFormation resource, the remediation engine can propose
the IaC DIFF (edit the source block) anchored to file:line, instead of a
one-off runtime CLI fix.

Matching is TIERED by confidence (never guesses — a wrong match is worse than no
match, because it would propose editing the wrong code):
  T1 HIGH   exact physical-name (bucket/role/function/db name == IaC physical name)
  T2 HIGH   unique tag match (a distinctive tag shared with exactly one resource)
  T3 MEDIUM CloudFormation logical-id provenance (aws:cloudformation:logical-id tag)
  T4 MEDIUM naming heuristic (normalized token containment), unique candidate
  T5 LOW    type-only, exactly one resource of that type in the whole index
Anything ambiguous returns None.

Terraform has no structured resource model in the offline scanner (it is regex
SAST), so a NEW lightweight brace-balanced HCL block extractor is included here;
CloudFormation is parsed structurally (Resources map).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

try:
    import yaml  # optional; CFN JSON always works without it
    _HAS_YAML = True
except Exception:
    _HAS_YAML = False

SKIP_DIRS = {".git", ".terraform", "node_modules", "__pycache__", ".venv", "venv"}

# graph-kind / section / arn-prefix -> the IaC resource types that declare it
CANON: Dict[str, set] = {
    "S3Bucket": {"aws_s3_bucket", "AWS::S3::Bucket"},
    "S3": {"aws_s3_bucket", "AWS::S3::Bucket"},
    "EC2Instance": {"aws_instance", "AWS::EC2::Instance"},
    "EC2": {"aws_instance", "AWS::EC2::Instance"},
    "IAMRole": {"aws_iam_role", "AWS::IAM::Role"},
    "IAMUser": {"aws_iam_user", "AWS::IAM::User"},
    "NetworkInterface": {"aws_security_group", "AWS::EC2::SecurityGroup"},
    "SecurityGroup": {"aws_security_group", "AWS::EC2::SecurityGroup"},
    "RDS": {"aws_db_instance", "AWS::RDS::DBInstance"},
    "Lambda": {"aws_lambda_function", "AWS::Lambda::Function"},
    "DynamoDB": {"aws_dynamodb_table", "AWS::DynamoDB::Table"},
}

_TF_NAME_ATTRS = ("bucket", "name", "function_name", "role_name", "identifier",
                  "cluster_identifier", "domain_name", "table_name")

# Tag keys too common to identify a specific resource (T2 must not match on these).
_NON_IDENTIFYING = {"environment", "env", "stage", "name", "team", "owner", "project",
                    "costcenter", "department", "managedby", "terraform", "application",
                    "app", "tier", "role", "service"}


@dataclass(frozen=True)
class IacResource:
    iac_kind: str                 # terraform | cloudformation
    file: str
    line: int
    resource_type: str            # aws_s3_bucket | AWS::S3::Bucket
    logical_id: str               # tf local name or CFN logical id
    physical_name: Optional[str]
    tags: Dict[str, str] = field(default_factory=dict)
    raw_props: Dict = field(default_factory=dict)


@dataclass(frozen=True)
class IacMatch:
    iac_resource: IacResource
    confidence: str               # high | medium | low
    evidence: str

    @property
    def file(self) -> str:
        return self.iac_resource.file

    @property
    def line(self) -> int:
        return self.iac_resource.line

    def to_dict(self) -> dict:
        r = self.iac_resource
        return {"file": r.file, "line": r.line, "iac_kind": r.iac_kind,
                "resource_type": r.resource_type, "logical_id": r.logical_id,
                "physical_name": r.physical_name, "confidence": self.confidence,
                "evidence": self.evidence}


# ── normalization ─────────────────────────────────────────────────────────────
#: An S3 ARN in ANY partition (arn:aws:, arn:aws-us-gov:, arn:aws-cn: ...): S3 ARNs
#: carry no region or account, so the bucket is everything up to the first '/'.
_S3_ARN_PREFIX = re.compile(r"^arn:[a-z0-9-]+:s3:::")


def _norm(name: str) -> str:
    if not name:
        return ""
    s = str(name)
    m = _S3_ARN_PREFIX.match(s)
    if m:
        s = s[m.end():].split("/")[0]
    elif s.startswith("arn:"):
        s = s.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return s.strip().lower()


# ── Terraform brace-balanced block extractor (NEW; pure) ─────────────────────
# Per-type physical-name attribute so an aws_iam_role never picks up a following
# aws_s3_bucket's `bucket =` (the cross-type name-bleed guard).
_TYPE_NAME_ATTR = {
    "aws_s3_bucket": "bucket", "aws_iam_role": "name", "aws_iam_user": "name",
    "aws_lambda_function": "function_name", "aws_db_instance": "identifier",
    "aws_dynamodb_table": "name", "aws_security_group": "name",
}


def _balanced(text: str, brace_pos: int):
    """Return the body between a matching brace pair starting at ``brace_pos``,
    string/comment/heredoc AWARE: a '{' or '}' inside a quoted string, a #/// or
    /* */ comment, or a <<TAG heredoc does NOT change depth. Without this a lone
    brace in a string value over-captures into the next resource block."""
    end = _match_brace(text, brace_pos)
    return text[brace_pos + 1:] if end < 0 else text[brace_pos + 1:end]


def _match_brace(text: str, brace_pos: int) -> int:
    """The index of the '}' matching the '{' at ``brace_pos``, or -1 when it is never
    closed. The one brace walker: ``_balanced`` and the HCL body parser below both use
    it, so a string, comment or heredoc is skipped the same way everywhere."""
    depth = 0
    i = brace_pos
    n = len(text)
    while i < n:
        c = text[i]
        if c in ('"', "'"):                       # quoted string — skip to close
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
        if c == "#" or text[i:i + 2] == "//":     # line comment
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if text[i:i + 2] == "/*":                 # block comment
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if text[i:i + 2] == "<<":                 # heredoc
            hm = re.match(r"<<[-~]?(\w+)", text[i:])
            if hm:
                tag = hm.group(1)
                nl = text.find("\n", i)
                if nl < 0:
                    break
                em = re.search(r"\n[ \t]*" + re.escape(tag) + r"\b", text[nl:])
                i = n if not em else nl + em.end()
                continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _tf_attr(body: str, names) -> Optional[str]:
    for n in names:
        if not n:
            continue
        m = re.search(rf'(?m)^\s*{n}\s*=\s*"([^"]+)"', body)
        if m:
            return m.group(1)
    return None


def _tf_tags(body: str) -> Dict[str, str]:
    """Extract the tags map, brace-balanced (so a ``${var.env}`` interpolation or a
    nested map inside the block no longer truncates it), then harvest only the
    top-level scalar key=values."""
    tags: Dict[str, str] = {}
    m = re.search(r"tags\s*=?\s*\{", body)
    if not m:
        return tags
    inner = _balanced(body, m.end() - 1)
    # drop nested map literals (key = { ... }) so inner keys aren't harvested
    stripped = re.sub(r"[A-Za-z0-9_]+\s*=\s*\{[^{}]*\}", "", inner)
    for km in re.finditer(r'"?([A-Za-z0-9_:.\-]+)"?\s*=\s*"([^"]*)"', stripped):
        tags[km.group(1)] = km.group(2)
    return tags


def _scan_tf_blocks(text: str, file: str) -> List[IacResource]:
    out: List[IacResource] = []
    for m in re.finditer(r'resource\s+"(aws_[a-z0-9_]+)"\s+"([A-Za-z0-9_.\-]+)"\s*\{', text):
        rtype, name = m.group(1), m.group(2)
        body = _balanced(text, m.end() - 1)
        line = text[:m.start()].count("\n") + 1
        # per-type physical-name attr (never try 'bucket' for a non-bucket type)
        attr = _TYPE_NAME_ATTR.get(rtype, "name")
        out.append(IacResource("terraform", file, line, rtype, name,
                               _tf_attr(body, [attr]), _tf_tags(body), {}))
    return out


# ── HCL: whole-file block walk + body parser (AccuKnox parity P1.3) ───────────
# The AWS matcher above only ever needed a resource's name and tags, so a regex per
# attribute served. The multi-cloud IaC checks (engine/cnapp_iac*) judge what a block
# SAYS -- a nested ``network_rules { default_action = "Allow" }``, a repeated
# ``security_rule { }``, a list of CIDRs -- so they need the body as a structure. This is
# that structure, built on the same brace walker (``_match_brace``), so a brace inside a
# string, comment or heredoc is skipped the same way in both.
#
# THREE RULES, because a parser that guesses produces a scanner that guesses:
#   * a value is parsed only when it is a LITERAL (string with no interpolation, number,
#     bool, null, a list or object of literals). Anything else -- ``var.x``, a reference to
#     another resource, a function call, a conditional, ``"${...}"`` -- is ``Unresolved``,
#     carrying its text. A check that reads one decides nothing ("not established").
#   * a ``dynamic "x"`` block makes ``x`` Unresolved: its instances exist only at plan time.
#   * text that is neither an attribute nor a block, or a block that never closes, raises
#     ``HclError``. The caller reports the FILE as a coverage gap, never as clean.
class HclError(ValueError):
    """The HCL could not be walked. The file is a coverage gap, not a clean file."""


class Unresolved(str):
    """An expression this parser does not evaluate, as written (``var.x``,
    ``azurerm_storage_account.sa.id``, ``"${var.prefix}-data"``, ``lookup(...)``)."""


class Blocks(list):
    """Every nested block of one name in a body, in order (blocks may repeat)."""


@dataclass(frozen=True)
class TfBlock:
    kind: str                       # resource | data | variable | locals | module | ...
    labels: tuple                   # ("azurerm_storage_account", "sa") for a resource
    body: Dict
    file: str
    line: int


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_\-]*")
_NUMBER = re.compile(r"^-?\d+(\.\d+)?([eE][+-]?\d+)?$")
_HEREDOC = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_]*)")


def _line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _interpolates(raw: str) -> bool:
    """A quoted string's content holds a template sequence (``${`` or ``%{``) that is not
    the escaped literal form (``$${`` / ``%%{``)."""
    return bool(re.search(r"(?<![$%])[$%]\{", raw.replace("$${", "").replace("%%{", "")))


def _unescape(body: str) -> str:
    return (body.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t")
            .replace("\\\\", "\\").replace("$${", "${").replace("%%{", "%{"))


class _Hcl:
    def __init__(self, text: str):
        self.s = text
        self.n = len(text)

    def _err(self, msg: str, i: int) -> HclError:
        return HclError(f"{msg} (line {_line_at(self.s, i)})")

    def skip(self, i: int, end: int, newlines: bool = True) -> int:
        s = self.s
        while i < end:
            c = s[i]
            if c in " \t\r﻿" or (newlines and c in "\n,"):
                i += 1
            elif c == "#" or s.startswith("//", i):
                nl = s.find("\n", i, end)
                i = end if nl < 0 else nl
            elif s.startswith("/*", i):
                e = s.find("*/", i + 2, end)
                if e < 0:
                    raise self._err("a /* comment is never closed", i)
                i = e + 2
            else:
                break
        return i

    def string_end(self, i: int, end: int) -> int:
        """Index just past the quoted string starting at ``i``. A ``${ }`` / ``%{ }``
        template may hold quotes of its own; those are walked, not taken as the close."""
        s = self.s
        j = i + 1
        while j < end:
            c = s[j]
            if c == "\\":
                j += 2
                continue
            if c == '"':
                return j + 1
            if s.startswith("$${", j) or s.startswith("%%{", j):
                j += 3
                continue
            if s.startswith("${", j) or s.startswith("%{", j):
                k, depth = j + 2, 1
                while k < end and depth:
                    if s[k] == '"':
                        k = self.string_end(k, end)
                        continue
                    if s[k] == "{":
                        depth += 1
                    elif s[k] == "}":
                        depth -= 1
                    k += 1
                if depth:
                    raise self._err("a template sequence is never closed", j)
                j = k
                continue
            if c == "\n":
                raise self._err("a quoted string runs past the end of its line", i)
            j += 1
        raise self._err("a quoted string is never closed", i)

    def heredoc_end(self, i: int, end: int) -> int:
        m = _HEREDOC.match(self.s, i)
        nl = self.s.find("\n", i, end)
        if not m or nl < 0:
            raise self._err("a heredoc has no body", i)
        em = re.compile(r"\n[ \t]*" + re.escape(m.group(2)) + r"[ \t]*(?=\r?\n|$)").search(
            self.s, nl, end)
        if not em:
            raise self._err(f"heredoc {m.group(2)} is never closed", i)
        return em.end()

    def expr_end(self, i: int, end: int, stop: str = "\n") -> int:
        """The end of the expression starting at ``i``: the first ``stop`` character at
        nesting depth 0, a trailing comment, or ``end``."""
        s = self.s
        depth = 0
        while i < end:
            c = s[i]
            if c == '"':
                i = self.string_end(i, end)
                continue
            if s.startswith("<<", i) and _HEREDOC.match(s, i):
                i = self.heredoc_end(i, end)
                continue
            if c == "#" or s.startswith("//", i):
                if depth == 0 and "\n" in stop:
                    return i
                nl = s.find("\n", i, end)
                i = end if nl < 0 else nl
                continue
            if s.startswith("/*", i):
                e = s.find("*/", i + 2, end)
                if e < 0:
                    raise self._err("a /* comment is never closed", i)
                i = e + 2
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    raise self._err(f"an unmatched {c!r}", i)
            elif depth == 0 and c in stop:
                return i
            i += 1
        if depth:
            raise self._err("an expression is never closed", i)
        return end

    def entries(self, start: int, end: int):
        """(kind, name, labels, payload, offset) for every attribute and block in
        ``s[start:end]``: payload is the value's raw text for an attribute and the
        (open, close) brace offsets for a block."""
        s = self.s
        out = []
        i = start
        while True:
            i = self.skip(i, end)
            if i >= end:
                return out
            m = _IDENT.match(s, i)
            if not m or m.end() > end:
                raise self._err(f"unexpected {s[i]!r}: neither an attribute nor a block", i)
            name, at = m.group(0), m.start()
            i = self.skip(m.end(), end, newlines=False)
            if i < end and s[i] == "=" and not s.startswith("==", i):
                vend = self.expr_end(i + 1, end)
                out.append(("attr", name, (), s[i + 1:vend], at))
                i = vend
                continue
            labels = []
            while i < end and s[i] != "{":
                if s[i] == '"':
                    j = self.string_end(i, end)
                    labels.append(s[i + 1:j - 1])
                    i = j
                else:
                    lm = _IDENT.match(s, i)
                    if not lm:
                        raise self._err(f"block {name} is malformed", i)
                    labels.append(lm.group(0))
                    i = lm.end()
                i = self.skip(i, end, newlines=False)
            if i >= end:
                raise self._err(f"block {name} has no body", at)
            close = _match_brace(s, i)
            if close < 0 or close >= end:
                raise self._err(f"block {name} is never closed", at)
            out.append(("block", name, tuple(labels), (i + 1, close), at))
            i = close + 1

    def body(self, start: int, end: int) -> Dict:
        out: Dict = {}
        for kind, name, labels, payload, _ in self.entries(start, end):
            if kind == "attr":
                out[name] = value(payload)
                continue
            if name == "dynamic":
                key = labels[0] if labels else "dynamic"
                out[key] = Unresolved(f'dynamic "{key}" block')
                continue
            sub = self.body(*payload)
            if labels:
                sub["__labels__"] = labels
            existing = out.get(name)
            if isinstance(existing, Unresolved):
                continue                          # a dynamic block of this name already
            if not isinstance(existing, Blocks):
                existing = out[name] = Blocks()
            existing.append(sub)
        return out


def value(raw: str):
    """A literal HCL value, or ``Unresolved`` with the expression's text."""
    t = (raw or "").strip()
    if not t:
        raise HclError("an attribute has no value")
    if t in ("true", "false"):
        return t == "true"
    if t == "null":
        return None
    if _NUMBER.match(t):
        return float(t) if any(ch in t for ch in ".eE") else int(t)
    p = _Hcl(t)
    if t.startswith('"'):
        j = p.string_end(0, len(t))
        if j == len(t):
            body = t[1:-1]
            return Unresolved(t) if _interpolates(body) else _unescape(body)
        return Unresolved(t)
    if t.startswith("<<"):
        m = _HEREDOC.match(t)
        if m and p.heredoc_end(0, len(t)) == len(t):
            lines = t.split("\n")[1:-1]
            if m.group(1):                        # <<- strips the common indentation
                pad = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
                lines = [x[pad:] for x in lines]
            body = "\n".join(lines)
            return Unresolved(t) if _interpolates(body) else body
        return Unresolved(t)
    if t[0] in "[{" and _match_brace_any(t) == len(t) - 1:
        inner_start, inner_end = 1, len(t) - 1
        if t[0] == "[":
            items, i = [], inner_start
            while True:
                i = p.skip(i, inner_end)
                if i >= inner_end:
                    break
                j = p.expr_end(i, inner_end, stop=",")
                items.append(value(t[i:j]))
                i = j + 1
            if any(isinstance(x, Unresolved) for x in items) or t[1:].lstrip().startswith("for "):
                return Unresolved(t)
            return items
        if t[1:].lstrip().startswith("for "):
            return Unresolved(t)
        obj, i = {}, inner_start
        while True:
            i = p.skip(i, inner_end)
            if i >= inner_end:
                break
            if t[i] == '"':
                k_end = p.string_end(i, inner_end)
                key = t[i + 1:k_end - 1]
                if _interpolates(key):
                    return Unresolved(t)
            else:
                km = _IDENT.match(t, i)
                if not km:
                    return Unresolved(t)          # a computed key: "(var.k) = ..."
                key, k_end = km.group(0), km.end()
            i = p.skip(k_end, inner_end, newlines=False)
            if i >= inner_end or t[i] not in "=:":
                return Unresolved(t)
            j = p.expr_end(i + 1, inner_end, stop=",\n")
            obj[key] = value(t[i + 1:j])
            i = j + 1
        return obj
    return Unresolved(t)


def _match_brace_any(t: str) -> int:
    """The index of the bracket that closes the one at 0 (``[``, ``{`` or ``(``), or -1.
    ``["a"] + ["b"]`` closes at 4, not at the end, so it is not read as one list."""
    p = _Hcl(t)
    depth, i, n = 0, 0, len(t)
    try:
        while i < n:
            c = t[i]
            if c == '"':
                i = p.string_end(i, n)
                continue
            if t.startswith("<<", i) and _HEREDOC.match(t, i):
                i = p.heredoc_end(i, n)
                continue
            if c == "#" or t.startswith("//", i):
                nl = t.find("\n", i)
                i = n if nl < 0 else nl
                continue
            if t.startswith("/*", i):
                e = t.find("*/", i + 2)
                i = n if e < 0 else e + 2
                continue
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth == 0:
                    return i
            i += 1
    except HclError:
        return -1
    return -1


def parse_hcl_body(text: str) -> Dict:
    """A block body as a dict: attributes by name (literal or ``Unresolved``), nested
    blocks as ``Blocks`` lists. Raises ``HclError`` on text it cannot walk."""
    return _Hcl(text).body(0, len(text))


def parse_tf(text: str, file: str = "") -> List[TfBlock]:
    """Every top-level block of a Terraform file, parsed. Raises ``HclError`` when the
    file cannot be walked -- the caller's cue to report a coverage gap."""
    p = _Hcl(text)
    out: List[TfBlock] = []
    for kind, name, labels, payload, at in p.entries(0, len(text)):
        if kind != "block":
            raise HclError(f"attribute {name} outside any block (line {_line_at(text, at)})")
        out.append(TfBlock(name, labels, p.body(*payload), file, _line_at(text, at)))
    return out


_TF_REF = re.compile(r"^([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_\-]*)(?:\[[^\]]*\])?\.([A-Za-z_]\w*)")
_NOT_RESOURCES = {"var", "local", "module", "data", "each", "count", "path", "terraform",
                  "self"}


def tf_reference(v) -> Optional[tuple]:
    """``(type, name, attribute)`` when ``v`` is a reference to another resource's
    attribute (``azurerm_storage_account.sa.id``, ``"${google_container_cluster.c.name}"``,
    ``x.y[0].id``); None for anything else."""
    if not isinstance(v, Unresolved):
        return None
    t = str(v).strip()
    m = re.match(r'^"\$\{(.*)\}"$', t, re.S)
    if m and "${" not in m.group(1):
        t = m.group(1).strip()
    m = _TF_REF.match(t)
    if not m or m.group(1) in _NOT_RESOURCES or m.end() != len(t):
        return None
    return m.group(1), m.group(2), m.group(3)


# ── CloudFormation structural parse (pure) ───────────────────────────────────
_CFN_PHYS = {"AWS::S3::Bucket": "BucketName", "AWS::IAM::Role": "RoleName",
             "AWS::Lambda::Function": "FunctionName", "AWS::RDS::DBInstance": "DBInstanceIdentifier",
             "AWS::DynamoDB::Table": "TableName", "AWS::IAM::User": "UserName"}


def _cfn_tags(props: Dict) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    tl = props.get("Tags")
    if isinstance(tl, list):
        for t in tl:
            if isinstance(t, dict) and "Key" in t:
                tags[str(t["Key"])] = str(t.get("Value", ""))
    return tags


def _scan_cfn(doc: Dict, file: str) -> List[IacResource]:
    out: List[IacResource] = []
    resources = (doc or {}).get("Resources")
    if not isinstance(resources, dict):
        return out
    for logical_id, res in resources.items():
        if not isinstance(res, dict):
            continue
        rtype = res.get("Type", "")
        props = res.get("Properties", {}) if isinstance(res.get("Properties"), dict) else {}
        phys_key = _CFN_PHYS.get(rtype)
        phys = props.get(phys_key) if phys_key else None
        phys = phys if isinstance(phys, str) else None
        out.append(IacResource("cloudformation", file, 0, rtype, str(logical_id),
                               phys, _cfn_tags(props), props))
    return out


def _load_iac_file(path: str) -> List[IacResource]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    if path.endswith(".tf"):
        return _scan_tf_blocks(text, path)
    if path.endswith((".json", ".yaml", ".yml", ".template")):
        doc = None
        try:
            doc = json.loads(text)
        except Exception:
            if _HAS_YAML:
                try:
                    doc = yaml.safe_load(text)
                except Exception:
                    doc = None
        if isinstance(doc, dict) and "Resources" in doc:
            return _scan_cfn(doc, path)
    return []


# ── index + matcher ───────────────────────────────────────────────────────────
class IacIndex:
    def __init__(self, resources: List[IacResource]):
        self.resources = resources

    def _candidates(self, live_type: str) -> List[IacResource]:
        # An empty/unknown live_type must NOT fall back to all resources — that
        # would let T1/T5 anchor a finding to an IaC resource of a DIFFERENT AWS
        # type (a wrong-code false match). Unknown type -> no candidates -> None.
        types = CANON.get(live_type)
        if not types:
            return []
        return [r for r in self.resources if r.resource_type in types]

    def matcher(self) -> Callable:
        return lambda res, typ, tags: match_to_iac(res, typ, tags or {}, self)


def build_iac_index(iac_dirs) -> IacIndex:
    """Walk one or more dirs (or files) and build the IaC resource index. Parse
    errors on a single file are skipped, never fatal."""
    if isinstance(iac_dirs, str):
        iac_dirs = [iac_dirs]
    resources: List[IacResource] = []
    for root in iac_dirs or []:
        if os.path.isfile(root):
            resources += _load_iac_file(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                if fn.endswith((".tf", ".json", ".yaml", ".yml", ".template")):
                    resources += _load_iac_file(os.path.join(dirpath, fn))
    return IacIndex(resources)


def match_to_iac(live_resource: str, live_type: str, live_tags: Dict,
                 index: IacIndex) -> Optional[IacMatch]:
    live_tags = live_tags or {}
    candidates = index._candidates(live_type)
    if not candidates:
        return None
    norm = _norm(live_resource)

    # T1 — exact physical name
    if norm:
        hits = [r for r in candidates if r.physical_name and _norm(r.physical_name) == norm]
        if len(hits) == 1:
            return IacMatch(hits[0], "high", "T1 exact physical-name")

    # T2 — unique DISTINCTIVE tag match. A common tag (Environment/Name/Team/…)
    # whose value merely happens to be unique must NOT anchor a match; require a
    # non-denylisted key AND value uniqueness across the WHOLE index (not just the
    # type-filtered candidates), else per-env layouts produce wrong-code matches.
    for k, v in live_tags.items():
        if not v or k.lower() in _NON_IDENTIFYING or k.lower().startswith("aws:"):
            continue
        if sum(1 for r in index.resources if r.tags.get(k) == v) != 1:
            continue
        th = [r for r in candidates if r.tags.get(k) == v]
        if len(th) == 1:
            return IacMatch(th[0], "high", f"T2 unique tag {k}={v}")

    # T3 — CloudFormation logical-id provenance (authoritative when present)
    lid = live_tags.get("aws:cloudformation:logical-id")
    if lid:
        lh = [r for r in candidates if r.logical_id == lid]
        if len(lh) == 1:
            return IacMatch(lh[0], "medium", "T3 cfn logical-id")

    # T4 — naming heuristic (token containment), only if it resolves uniquely.
    # Require a meaningful token length (>=4) so a tiny name/id (e.g. "t") can't
    # spuriously substring-match an unrelated resource.
    def _contains(a: str, b: str) -> bool:
        return len(a) >= 4 and a in b

    if norm:
        nh = [r for r in candidates
              if (_norm(r.physical_name or "") and
                  (_contains(norm, _norm(r.physical_name)) or _contains(_norm(r.physical_name), norm)))
              or (r.logical_id and
                  (_contains(_norm(r.logical_id), norm) or _contains(norm, _norm(r.logical_id))))]
        if len(nh) == 1:
            return IacMatch(nh[0], "medium", "T4 naming heuristic")

    # T5 — type-only, exactly one of that type
    if len(candidates) == 1:
        return IacMatch(candidates[0], "low", "T5 type-only (single resource)")
    return None
