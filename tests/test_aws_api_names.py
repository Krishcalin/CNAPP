"""Two guards against a check that looks tested but cannot work (the MCP-06 defect).

MCP-06 shipped with a test suite and never ran: no scan called its method, and its code
and its test's fake client both used names the AWS API does not have
(``registrySummaries``, ``registryIdentifier``, ``registryRecordSummaries``). Each half
passed the other, so nothing failed.

1. THE NAMES ARE AWS'S. Every AWS call the engine makes and every AWS response the tests
   fake is compared with botocore's own service model (the pinned SDK):

   * a keyword argument of ``client.op(...)`` must be an input member of that operation;
   * a result key read straight off a call (``client.op(...).get("k")``, ``...["k"]``,
     ``self._tokens(client.op, "k", ...)``) must be an output member;
   * ``get_paginator("op")`` must name an operation;
   * a test's ``fake.op.return_value = {...}`` and a fake class's ``def op(...): return
     {...}`` may only use output members (plus ``ResponseMetadata``).

   An operation is "op" when its snake_case name belongs to a service the engine opens
   (``client("<service>")``). A name shared by several services passes when it fits any
   one of them; the few non-AWS methods that share a name are listed with why.

2. EVERY CHECK A SCAN CAN EMIT IS REACHED BY A SCAN. Every ``AWSLiveScanner`` method that
   calls ``_add`` must be reachable from ``run`` (or from production code outside the
   class: the hub calls some emitters itself). Reached only from a test is not reached.

Not covered: the ``aws ...`` commands in remediation text. The AWS CLI renames and adds
arguments botocore does not have (``--cidr`` on ``ec2 revoke-security-group-ingress``,
``--kubernetes-version`` on ``eks update-cluster-version``), so checking them needs the
CLI's own argument tables, which are not a dependency here.
"""
import ast
import os
import re
from functools import lru_cache

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
botocore_session = pytest.importorskip("botocore.session")
from botocore import xform_name                                           # noqa: E402

#: Engine methods that share an AWS operation's name but are not AWS calls.
NOT_AWS = {
    ("aws_copilot.py", "search"): "the copilot's own BM25 index search, not CloudSearch",
}
#: Test fakes that share an AWS operation's name but stand for no AWS service.
NOT_AWS_FAKES = {
    ("test_quality_review_2026_11_20.py", "list_things"):
        "a client of the made-up service 'nosuchservice', exercising the pagination guard "
        "with its own declared keys; it is not an AWS response",
}


def _py(d):
    for name in sorted(os.listdir(os.path.join(REPO, d))):
        if name.endswith(".py"):
            yield name, os.path.join(REPO, d, name)


@lru_cache(maxsize=1)
def _ops():
    """snake_case operation name -> [OperationModel, ...] over every service the engine opens."""
    s = botocore_session.get_session()
    used = set()
    for d in ("engine", "providers"):
        for _, path in _py(d):
            used |= set(re.findall(r"""client\(\s*["']([a-z0-9-]+)["']""",
                                   open(path, encoding="utf-8").read()))
    out = {}
    for svc in sorted(used & set(s.get_available_services())):
        m = s.get_service_model(svc)
        for op in m.operation_names:
            out.setdefault(xform_name(op), []).append(m.operation_model(op))
    return out


def _in(o):
    return set(o.input_shape.members) if o.input_shape else set()


def _out(o):
    return set(o.output_shape.members) if o.output_shape else set()


def _op_call(n):
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr in _ops())


def engine_violations(tree, fname):
    """Every AWS name in ``tree`` (an engine module) that the service model does not have."""
    ops, bad = _ops(), []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            if (isinstance(node, ast.Subscript) and _op_call(node.value)
                    and isinstance(node.slice, ast.Constant)):
                op = node.value.func.attr
                if (fname, op) not in NOT_AWS and not any(node.slice.value in _out(o) for o in ops[op]):
                    bad.append(f"{fname}:{node.lineno} {op}(...)[{node.slice.value!r}]")
            continue
        f = node.func
        if isinstance(f, ast.Attribute) and f.attr in ops and (fname, f.attr) not in NOT_AWS:
            kws = {k.arg for k in node.keywords if k.arg}
            if kws and not any(kws <= _in(o) for o in ops[f.attr]):
                bad.append(f"{fname}:{node.lineno} {f.attr}({', '.join(sorted(kws))})")
        if (isinstance(f, ast.Attribute) and f.attr == "get" and _op_call(f.value)
                and node.args and isinstance(node.args[0], ast.Constant)):
            op = f.value.func.attr
            if (fname, op) not in NOT_AWS and not any(node.args[0].value in _out(o) for o in ops[op]):
                bad.append(f"{fname}:{node.lineno} {op}(...).get({node.args[0].value!r})")
        if isinstance(f, ast.Attribute) and f.attr == "_tokens" and len(node.args) >= 2:
            a0, a1 = node.args[0], node.args[1]
            if isinstance(a0, ast.Attribute) and a0.attr in ops and isinstance(a1, ast.Constant):
                if not any(a1.value in _out(o) for o in ops[a0.attr]):
                    bad.append(f"{fname}:{node.lineno} _tokens({a0.attr}, {a1.value!r})")
                kws = {k.arg for k in node.keywords if k.arg and k.arg != "token_key"}
                if kws and not any(kws <= _in(o) for o in ops[a0.attr]):
                    bad.append(f"{fname}:{node.lineno} _tokens({a0.attr}, {', '.join(sorted(kws))})")
        if (isinstance(f, ast.Attribute) and f.attr == "get_paginator" and node.args
                and isinstance(node.args[0], ast.Constant) and node.args[0].value not in ops):
            bad.append(f"{fname}:{node.lineno} get_paginator({node.args[0].value!r})")
    return bad


def fake_violations(tree, fname):
    """Every key a test's fake AWS response uses that the operation's output lacks."""
    ops, bad = _ops(), []

    def check(op, d, line):
        if (fname, op) in NOT_AWS_FAKES:
            return
        keys = {k.value for k in d.keys if isinstance(k, ast.Constant)} - {"ResponseMetadata"}
        if keys and not any(keys <= _out(o) for o in ops[op]):
            allowed = set().union(*(_out(o) for o in ops[op]))
            bad.append(f"{fname}:{line} {op} returns {sorted(keys - allowed)}")

    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Attribute)
                and node.targets[0].attr == "return_value"
                and isinstance(node.targets[0].value, ast.Attribute)
                and node.targets[0].value.attr in ops and isinstance(node.value, ast.Dict)):
            check(node.targets[0].value.attr, node.value, node.lineno)
        if isinstance(node, ast.ClassDef):
            for f in node.body:
                if isinstance(f, ast.FunctionDef) and f.name in ops:
                    for r in ast.walk(f):
                        if isinstance(r, ast.Return) and isinstance(r.value, ast.Dict):
                            check(f.name, r.value, r.lineno)
    return bad


# ── 1. the names are AWS's ───────────────────────────────────────────────────
def test_every_aws_call_in_the_engine_uses_the_models_names():
    bad = []
    for name, path in _py("engine"):
        if name.startswith("aws_"):
            bad += engine_violations(ast.parse(open(path, encoding="utf-8").read()), name)
    assert bad == [], "names the AWS service model does not have:\n" + "\n".join(bad)


def test_every_faked_aws_response_in_the_tests_uses_the_models_names():
    bad = []
    for name, path in _py("tests"):
        try:
            tree = ast.parse(open(path, encoding="utf-8").read())
        except SyntaxError:
            continue
        bad += fake_violations(tree, name)
    assert bad == [], "fakes with keys the AWS operation does not return:\n" + "\n".join(bad)


def test_the_guard_catches_the_mcp06_defect():
    """The exact code and fake MCP-06 shipped with, before the fix."""
    code = ast.parse(
        "def f(self, client, rid):\n"
        "    regs = self._tokens(client.list_registries, 'registrySummaries',\n"
        "                        token_key='nextToken')\n"
        "    recs = self._tokens(client.list_registry_records, 'registryRecordSummaries',\n"
        "                        token_key='nextToken', registryIdentifier=rid)\n")
    got = engine_violations(code, "x.py")
    assert any("registrySummaries" in b for b in got)
    assert any("registryRecordSummaries" in b for b in got)
    assert any("registryIdentifier" in b for b in got)
    fake = ast.parse("c.list_registries.return_value = {'registrySummaries': []}\n")
    assert fake_violations(fake, "t.py")
    assert not fake_violations(ast.parse("c.list_registries.return_value = {'registries': []}\n"), "t.py")


# ── 2. every check a scan can emit is reached by a scan ──────────────────────
SCANNER = os.path.join(REPO, "engine", "aws_live_scanner.py")


def unreachable_emitters(scanner_src: str, production_trees) -> list:
    tree = ast.parse(scanner_src)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "AWSLiveScanner")
    methods = {f.name: f for f in cls.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))}

    def is_self(n):
        return isinstance(n, ast.Name) and n.id in ("self", "cls")
    graph = {n: {x.attr for x in ast.walk(f) if isinstance(x, ast.Attribute) and is_self(x.value)}
             for n, f in methods.items()}
    external = {x.attr for t in [tree, *production_trees] for x in ast.walk(t)
                if isinstance(x, ast.Attribute) and not is_self(x.value)}
    reached, todo = set(), [n for n in methods if n in ("run", "__init__") or n in external]
    while todo:
        n = todo.pop()
        if n in reached or n not in methods:
            continue
        reached.add(n)
        todo += list(graph[n])
    emitters = {n for n, f in methods.items()
                if any(isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute)
                       and x.func.attr == "_add" for x in ast.walk(f))}
    return sorted(emitters - reached)


def _production_trees():
    out = []
    for d in ("engine", "hub", "providers", "store", "scripts"):
        for name, path in _py(d):
            if path != SCANNER:
                out.append(ast.parse(open(path, encoding="utf-8").read()))
    return out


def test_every_emitting_method_is_reached_from_a_scan():
    got = unreachable_emitters(open(SCANNER, encoding="utf-8").read(), _production_trees())
    assert got == [], (f"methods that emit findings but no scan reaches (only a test "
                       f"calls them): {got}. Call each from its section, or remove it.")


def test_the_reachability_guard_catches_an_emitter_only_a_test_calls():
    src = ("class AWSLiveScanner:\n"
           "    def run(self):\n        self._check_a()\n"
           "    def _check_a(self):\n        self._add('PASS', 'A-1', 'A', 'r', 'm')\n"
           "    def _emit_orphan(self, c):\n        self._add('FAIL', 'B-1', 'B', 'r', 'm')\n"
           "    def _add(self, *a):\n        pass\n")
    assert unreachable_emitters(src, []) == ["_emit_orphan"]
    called = ast.parse("def hub(sc):\n    sc._emit_orphan(None)\n")
    assert unreachable_emitters(src, [called]) == []
