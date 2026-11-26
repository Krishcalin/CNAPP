"""Ratchet: no NEW literal ``arn:aws:`` in engine code.

An ARN the engine builds has to carry the partition AWS writes for the scanned account
(``AWSLiveScanner.partition``), and a pattern that matches ARNs has to accept any
partition the scan can be in. A literal ``arn:aws:`` is right in exactly one of the
four partitions the scanner runs in, and wrong silently in the others: the GovCloud scan
in tests/test_govcloud_scan.py is what twenty of them used to cost.

So this reads every ``engine/*.py`` with ``ast`` and counts ``arn:aws:`` in STRING
CONSTANTS that are not docstrings (comments are not in the tree at all). Every one that is
left must sit in ``ALLOWED`` below, with the reason it is not a defect, and the count is
exact both ways:

* a new literal fails: build it with the scan's partition, or match any partition
  (``arn:[a-z0-9-]+:...``), or — if it really is commercial-only text — add it here with
  the reason;
* a removed literal fails too, until its count here comes down. That is the ratchet: the
  allowlist can shrink, never quietly grow.
"""
from __future__ import annotations

import ast
import glob
import os
import _source_cache as SC                                                # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(os.path.dirname(HERE), "engine")
NEEDLE = "arn:aws:"

#: file -> (occurrences of "arn:aws:" in non-docstring string constants, why each is fine).
#: All of them are OUTPUT TEXT: copy-paste CLI remediation, documentation strings and
#: generated write-ups, written for the commercial partition the way AWS's own docs are.
#: None is compared with, or keys, anything AWS returns.
ALLOWED = {
    "aws_live_scanner.py": (
        7, "REMEDIATION_MAP one-line CLI text (KIEM-01/02, SSM-01, APIGW-02, BDR-05, "
           "COG-06, IAMPE-23): example commands naming commercial managed-policy and "
           "resource ARNs"),
    "aws_finding_detail.py": (
        21, "GENERATED risk/impact/step-by-step remediation write-ups (CLI examples)"),
    "aws_cis_foundations.py": (
        8, "IAM-11/13/15 CheckDef remediation and steps text (AWSSupportAccess, "
           "AWSCloudShellFullAccess policy ARNs in example commands; IAM-11's note that a "
           "virtual MFA serial is an arn:aws:iam:: ARN)"),
    "aws_cis_compute.py": (
        4, "LMB-10 CheckDef remediation and steps text (the Lambda Insights layer and its "
           "managed-policy ARN in example commands)"),
    "aws_cis_foundations_map.py": (
        1, "benchmark mapping note text (a virtual MFA device's ARN shape)"),
}


def _docstring_ids(tree: ast.AST) -> set:
    """ids of the Constant nodes that are documentation: any bare string expression
    statement (module/class/function docstrings, and attribute docstrings after them)."""
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            out.add(id(node.value))
    return out


def literal_counts() -> dict:
    counts = {}
    for path in sorted(glob.glob(os.path.join(ENGINE, "*.py"))):
        tree = SC.tree(path)
        docs = _docstring_ids(tree)
        n = sum(node.value.count(NEEDLE) for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
                and id(node) not in docs)
        if n:
            counts[os.path.basename(path)] = n
    return counts


def test_no_new_commercial_partition_literal_in_engine_code():
    counts = literal_counts()
    allowed = {f: n for f, (n, _why) in ALLOWED.items()}
    new = {f: n for f, n in counts.items() if n > allowed.get(f, 0)}
    assert not new, (
        f"new literal {NEEDLE!r} in engine code: {new} (allowed: "
        f"{ {f: allowed.get(f, 0) for f in new} }). Build the ARN with the scan's "
        f"partition (AWSLiveScanner.partition), or match any partition "
        f"(arn:[a-z0-9-]+:...). Only commercial-only OUTPUT TEXT belongs in ALLOWED, "
        f"with its reason.")


def test_the_allowlist_only_shrinks():
    counts = literal_counts()
    stale = {f: (n, counts.get(f, 0)) for f, (n, _why) in ALLOWED.items()
             if counts.get(f, 0) < n}
    assert not stale, (f"{NEEDLE!r} literals were removed: lower ALLOWED to match "
                       f"(file: (allowed, now)) {stale}")


def test_every_allowlist_entry_says_why():
    for f, (n, why) in ALLOWED.items():
        assert n > 0 and len(why) > 20, f


def test_the_counter_sees_code_and_ignores_documentation():
    """The ratchet is only as good as its parse: a docstring or comment is ignored, a
    plain or f-string literal is counted."""
    src = ('"""module doc arn:aws:x"""\n'
           '# a comment arn:aws:y\n'
           'def f(p):\n'
           '    """doc arn:aws:z"""\n'
           '    a = "arn:aws:s3:::b"\n'
           '    return f"arn:aws:iam::{p}:root" + a\n')
    tree = ast.parse(src)
    docs = _docstring_ids(tree)
    n = sum(node.value.count(NEEDLE) for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and id(node) not in docs)
    assert n == 2
