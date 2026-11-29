"""Every Azure, Google Cloud, Kubernetes, Oracle and Alibaba check is wired to something a
scan runs.

The AWS guard (tests/test_aws_api_names.py) follows calls from the scanner's ``run``. The
other clouds declare each check once (``DEFS``, registered in ``aws_checkdef.REGISTRY``)
and run it from a dispatch table (a ``CHECKS`` / ``PROJECT_CHECKS`` dict of functions) or
from a graph, path or in-cluster-runner emitter. Two ways a check can look done and never
run there, and the guard for each:

* DECLARED, NOT DISPATCHED. A declared check id must be a key of a dispatch table, or fall
  under ``OTHER_EMITTERS``: an id or prefix with the module that emits it, and that
  module's source must name the id (or the prefix it builds ids from).
* WRITTEN, NOT CALLED. Every function in those modules must be referenced by production
  code (engine, hub, providers, store, scripts), or be listed in ``TEST_ONLY`` with why.
"""
import ast
import importlib
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PREFIXES = ("azure_", "gcp_", "k8s_", "oracle_", "ali_")
ID_PREFIXES = ("AZ-", "GCP-", "K8S-", "OCI-", "ALI-")

#: Checks emitted outside a dispatch table: id or id prefix -> the module that emits it.
OTHER_EMITTERS = {
    "AZ-AI-13": "azure_graph", "AZ-AI-14": "azure_graph", "AZ-PATH-": "azure_graph",
    "AZ-STG-06": "azure_graph", "AZ-WI-01": "azure_graph", "AZ-DNS-01": "azure_dns",
    "GCP-AI-21": "gcp_graph", "GCP-AI-22": "gcp_graph", "GCP-PATH-": "gcp_graph",
    "K8S-IMG-": "k8s_runner_checks", "K8S-NVULN-": "k8s_runner_checks",
    "K8S-SHAI-": "k8s_runner_checks", "K8S-TLS-": "k8s_runner_checks",
    "K8S-NODE-": "k8s_runner_checks", "K8S-KUBELET-": "k8s_runner_checks",
    "OCI-PATH-": "oracle_graph",
}

#: Functions only tests call, each with what production uses instead.
TEST_ONLY = {
    ("gcp_graph", "vpc_layer"): "one firewall layer on its own, for the exposure tests; "
                                "production decides every layer through decide()",
    ("gcp_graph", "policy_layers"): "the hierarchical layers on their own, for the tests; "
                                    "production builds them with network_policy_layers()",
    ("gcp_graph", "decide_ports"): "one interface's decision, for the tests; production "
                                   "calls decide() over every interface at once",
    ("gcp_reads", "effective_policy"): "a lookup for the tests; production reads the same "
                                       "rows with row_for()",
    ("k8s_cis", "api_decidable"): "the API-decided recommendations as a list, for the test "
                                  "that pins them; production asks where() per number",
    ("k8s_source", "detect_distro"): "the distribution alone, for the tests; production calls "
                                     "k8s_adapters.distro_evidence() for it and its evidence",
}


def _modules():
    return sorted(n[:-3] for n in os.listdir(os.path.join(REPO, "engine"))
                  if n.startswith(PREFIXES) and n.endswith(".py"))


def _has_callable(v):
    if callable(v) and not isinstance(v, type):
        return True
    return isinstance(v, (tuple, list)) and any(_has_callable(x) for x in v)


def dispatched_ids():
    """Every check id that is a key of a dispatch table (an upper-case module dict whose
    every value is, or holds, a function) in the provider modules."""
    out = set()
    for name in _modules():
        mod = importlib.import_module("engine." + name)
        for attr, val in vars(mod).items():
            if (attr.isupper() and isinstance(val, dict) and val
                    and all(_has_callable(v) for v in val.values())):
                out |= {k for k in val if isinstance(k, str) and k.startswith(ID_PREFIXES)}
    return out


def declared_ids():
    from engine import aws_checkdef as D
    for name in _modules():
        importlib.import_module("engine." + name)
    return sorted(c for c in D.REGISTRY if c.startswith(ID_PREFIXES))


def _emitter_for(cid):
    return next((OTHER_EMITTERS[k] for k in sorted(OTHER_EMITTERS, key=len, reverse=True)
                 if cid == k or (k.endswith("-") and cid.startswith(k))), None)


def test_every_declared_check_is_dispatched_or_emitted_by_a_named_module():
    table = dispatched_ids()
    orphan = [c for c in declared_ids() if c not in table and _emitter_for(c) is None]
    assert orphan == [], (f"declared checks no dispatch table runs and no emitter is named "
                          f"for: {orphan}. Add each to its CHECKS table, or name its emitter "
                          f"in OTHER_EMITTERS.")


def test_every_named_emitter_really_names_its_checks():
    for key, mod in OTHER_EMITTERS.items():
        src = open(os.path.join(REPO, "engine", f"{mod}.py"), encoding="utf-8").read()
        assert re.search(re.escape(key), src), f"{mod} does not name {key}"


def _production_names():
    names = set()
    for d in ("engine", "hub", "providers", "store", "scripts"):
        for f in os.listdir(os.path.join(REPO, d)):
            if not f.endswith(".py"):
                continue
            tree = ast.parse(open(os.path.join(REPO, d, f), encoding="utf-8").read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Name):
                    names.add(n.id)
                elif isinstance(n, ast.Attribute):
                    names.add(n.attr)
                elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                    names.add(n.value)
    return names


def test_every_provider_function_is_called_by_production_code():
    names = _production_names()
    dead = []
    for mod in _modules():
        tree = ast.parse(open(os.path.join(REPO, "engine", f"{mod}.py"), encoding="utf-8").read())
        for f in tree.body:
            if (isinstance(f, ast.FunctionDef) and f.name not in names
                    and (mod, f.name) not in TEST_ONLY):
                dead.append(f"{mod}.{f.name}")
    assert dead == [], (f"functions no production code calls: {dead}. Wire each (a check "
                        f"evaluator belongs in its CHECKS table), remove it, or list it in "
                        f"TEST_ONLY with what production uses instead.")
    for (mod, fn), why in TEST_ONLY.items():
        assert fn not in names, f"{mod}.{fn} is called by production now: drop it from TEST_ONLY"
        assert why


def test_the_guards_catch_an_unwired_check():
    assert _emitter_for("K8S-NODE-07") == "k8s_runner_checks"
    assert _emitter_for("GCP-VM-99") is None


def test_the_alibaba_modules_and_checks_are_inside_the_guards():
    """A provider whose prefix the guards do not walk is a provider nothing guards."""
    assert {"ali_checks", "ali_inventory"} <= set(_modules())
    assert {"ALI-IAM-01", "ALI-IAM-02"} <= dispatched_ids()
    assert {"ALI-IAM-01", "ALI-IAM-02"} <= set(declared_ids())
    assert _emitter_for("ALI-IAM-99") is None
