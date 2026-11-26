"""A plain string joined to an f-string does not fill its {placeholders}.

``f"Origin '{oid}' uses match-viewer " "(may allow HTTP) | {domain}"`` printed the
literal text ``{domain}`` in a CFN-05 message, because the second piece had no ``f``.
Python joins the two pieces into one f-string node, so the plain piece shows up as a
constant inside it, and this test finds it.
"""
from __future__ import annotations

import ast
import os
import re
import _source_cache as SC                                                # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FOLDERS = ("engine", "hub", "providers", "store", "scripts")

# {name}, {name.attr}, {name[key]} or {name!r}: what an f-string would have filled.
PLACEHOLDER = re.compile(r"\{([A-Za-z_]\w*)(?:\.\w+)*(?:\[[^\]]*\])?(?:![rsa])?\}")

# Host templates: {region} is meant to stay literal there.
ALLOWED = {("engine/cnapp_endpoints.py", "region")}


def _unfilled():
    out = []
    for folder in FOLDERS:
        for dirpath, _dirs, files in os.walk(os.path.join(ROOT, folder)):
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                path = os.path.join(dirpath, fn)
                rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
                tree = SC.tree(path)
                for node in ast.walk(tree):
                    if not isinstance(node, ast.JoinedStr):
                        continue
                    for part in node.values:
                        if not (isinstance(part, ast.Constant) and isinstance(part.value, str)):
                            continue
                        for name in PLACEHOLDER.findall(part.value):
                            if (rel, name) not in ALLOWED:
                                out.append(f"{rel}:{node.lineno}: {{{name}}} in {part.value!r}")
    return out


def test_no_plain_piece_of_an_f_string_holds_a_placeholder():
    assert _unfilled() == []


def test_the_check_finds_the_mistake_it_guards_against():
    node = ast.parse('f"a {x} " "b {domain}"').body[0].value
    plain = [p.value for p in node.values if isinstance(p, ast.Constant)]
    assert any(PLACEHOLDER.search(v) for v in plain)
