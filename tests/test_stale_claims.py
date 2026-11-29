"""Static text never claims that something is not read once it is.

A docstring, a comment or a check's risk text that says "deny assignments are not read yet"
outlives the change that reads them, and then misleads a reader or a customer (AZ-AI-14's
risk text said data-plane roles were not modelled after they were). Runtime messages are
conditional ("... were not read" only when they were not) and are not scanned here; only
STATIC text is: module, class and function docstrings and comments in engine/ and
providers/, every check's risk, impact and steps, and the documents a reader trusts
(docs/claude/*.md, every deploy/**/README.md, CLAUDE.md and NETWORK.md).

Two ratchets:

* ``CLAIMS``: a claim that a named read or capability is missing must not appear while
  that read or capability is declared;
* ``KNOWN_NOT_YET``: every remaining "not read yet" / "not modelled yet" claim is listed with
  why it is still true, and a new one, or one that is gone, fails until this list says so.
"""
from __future__ import annotations

import ast
import glob
import io
import os
import re
import sys
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from engine import aws_checkdef as D                                     # noqa: E402
from engine import azure_arm as ARM                                      # noqa: E402
from engine import azure_directory as DIR                                # noqa: E402
from engine import azure_graph as AG                                     # noqa: E402
from engine import gcp_checks_governance as GOV                          # noqa: E402
from engine import gcp_reads as GR                                       # noqa: E402
from engine import oracle_inventory as OI                                # noqa: E402

#: (pattern, what makes it false, is that declared now)
CLAIMS = [
    (r"[Dd]eny assignments? (are|is) not read", "engine/azure_arm deny_assignments",
     lambda: "deny_assignments" in ARM.READS),
    (r"IAM deny polic(y|ies) (are|is) not read", "engine/gcp_reads deny_policies",
     lambda: "deny_policies" in GR.READS),
    (r"route tables? (are|is) not read", "engine/oracle_inventory route_tables",
     lambda: "route_tables" in OI.READS),
    (r"[Dd]ata-plane role assignments.{0,80}not modelled", "engine/azure_graph _DATA_CAPS",
     lambda: bool(AG._DATA_CAPS)),
    (r"ingress rules?.{0,40}(are|is) not read", "gcp_checks_governance.perimeter_ingress",
     lambda: hasattr(GOV, "perimeter_ingress")),
    (r"PIM-eligible assignments are not (read|counted)", "azure_directory role_eligibility",
     lambda: "role_eligibility" in DIR.QUERIES),
    (r"getEffectivePolicy`*\s+is not read", "engine/gcp_reads effective_org_policy",
     lambda: "effective_org_policy" in GR.READS),
    (r"[Gg]roup members are not read, so where a group holds", "azure_directory group_members",
     lambda: DIR.GROUP_MEMBERS in DIR.READS),
    (r"[Pp]er-parameter redaction.{0,80}not read by this check", "gcp_reads dialogflow_intents",
     lambda: "dialogflow_intents" in GR.READS),
]

_NOT_YET = re.compile(r"not (read|modelled|modeled|followed|matched) yet")

#: Every static "not ... yet" claim still true, by (file, the claim), with why.
KNOWN_NOT_YET = {
    ("engine/azure_public_data.py", "sensitivity labels are not read yet"): (
        "Purview and Defender sensitivity labels are not read: classification is the "
        "resource tags' vocabulary"),
    ("deploy/netlog/README.md", "DNS filter (not read yet)"): (
        "the FortiGate parser reads ips, anomaly, virus and webfilter UTM events only"),
    ("deploy/sandboxes/README.md", "Cloud Run domain mappings are not read yet"): (
        "Google's reference does not say a mapping's name is its domain; a sandbox run "
        "would settle it"),
    ("docs/claude/multicloud-gcp.md", "replaces the old \"not read yet\" text"): (
        "quotes the old text; it claims nothing"),
    ("NETWORK.md", "Resource Center is not read yet"): (
        "Alibaba Cloud's first slice reads RAM users only; the row is generated from "
        "engine/cnapp_endpoints.py, which names the host and says nothing calls it"),
}

#: The documents scanned beside the code: what a reader or a customer takes as true.
DOCS = ("docs/claude/*.md", "deploy/**/README.md", "CLAUDE.md", "NETWORK.md")


def _static_texts():
    """(where, text) for every docstring and comment in engine/ and providers/, and every
    check definition's risk, impact and steps."""
    for f in sorted(glob.glob(os.path.join(ROOT, "engine", "*.py"))
                    + glob.glob(os.path.join(ROOT, "providers", "*.py"))):
        rel = os.path.relpath(f, ROOT).replace("\\", "/")
        with open(f, encoding="utf-8") as fh:
            src = fh.read()
        yield from _texts_of(rel, src)
    for pattern in DOCS:
        for f in sorted(glob.glob(os.path.join(ROOT, pattern), recursive=True)):
            rel = os.path.relpath(f, ROOT).replace("\\", "/")
            with open(f, encoding="utf-8") as fh:
                yield rel, " ".join(fh.read().split())
    for prov in ("aws", "azure", "gcp", "kubernetes", "oracle", "alibaba"):
        defs = D.for_provider(prov)
        for d in (defs.values() if isinstance(defs, dict) else defs):
            for txt in (d.risk, d.impact, *d.steps):
                yield f"check {d.id}", txt or ""


def _texts_of(rel, src):
    tree = ast.parse(src)
    for n in [tree] + [x for x in ast.walk(tree)
                       if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]:
        doc = ast.get_docstring(n)
        if doc:
            yield rel, " ".join(doc.split())
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type == tokenize.COMMENT:
            yield rel, tok.string


def test_no_static_text_claims_a_declared_read_is_missing():
    texts = list(_static_texts())
    bad = []
    for pattern, what, declared in CLAIMS:
        if not declared():
            continue
        rx = re.compile(pattern)
        bad += [f"  {where}: {rx.search(t).group(0)!r} although {what} is declared"
                for where, t in texts if rx.search(t)]
    assert not bad, "static text says something is not read that now is:\n" + "\n".join(bad)


def test_every_remaining_not_yet_claim_is_known():
    found = set()
    for where, t in _static_texts():
        for m in _NOT_YET.finditer(t):
            claim = next((k[1] for k in KNOWN_NOT_YET if k[0] == where and k[1] in t), None)
            found.add((where, claim or t[max(0, m.start() - 60): m.end()]))
    assert found == set(KNOWN_NOT_YET), (
        "a 'not ... yet' claim was added or removed; list it in KNOWN_NOT_YET with why, or "
        f"drop the stale entry:\n  new: {sorted(found - set(KNOWN_NOT_YET))}\n"
        f"  gone: {sorted(set(KNOWN_NOT_YET) - found)}")


def test_the_scan_sees_a_planted_claim():
    src = '"""Deny assignments are not read yet."""\n# route tables are not read\nx = 1\n'
    texts = list(_texts_of("engine/x.py", src))
    assert any(re.search(CLAIMS[0][0], t) for _w, t in texts)
    assert any(re.search(CLAIMS[2][0], t) for _w, t in texts)
    # a document is scanned as one paragraph, so a claim wrapped over two lines is seen
    assert any(where == "CLAUDE.md" for where, _t in _static_texts())
    # a runtime message is not static text
    assert not list(_texts_of("engine/y.py", 'def f():\n    return "deny assignments are not read"\n'))
