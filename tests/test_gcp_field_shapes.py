"""Every field the GCP checks read must be a field the service's API declares.

The 356 GCP checks were proven to PASS and FAIL on fixtures written by the same hand, so a
misspelt field (``ip_addresses``), a field read off the wrong resource (an instance setting
that lives on the project) or a scalar treated as a list passes every other test and reads
as always-WARN or always-PASS on every real estate. This module records every path the
checks read while evaluating the two fixture estates (``tests/_gcp_fieldshape.py``) and
resolves each against Google's own discovery documents (``tests/_gcp_discovery.py``,
vendored under ``tests/gcp_discovery/``). It is the GCP twin of
``tests/test_aws_api_contract.py``.

Three ratchets:

* every asset type the inventory reads names its discovery schema;
* every recorded path resolves (``KNOWN_DIVERGENCES`` holds the places where Cloud Asset
  Inventory's record is known to differ from the discovery document, each with a reason,
  and an entry that stops being needed fails);
* a static sweep of the string keys the family modules use, against the union of every
  vendored property name, for the branches the fixtures do not reach.
"""
from __future__ import annotations

import ast
import glob
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _gcp_discovery as DISC                                            # noqa: E402
import _gcp_fieldshape as FS                                             # noqa: E402
from engine import gcp_checks as C                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: (asset_type, root, path) -> why the check's read is right although the discovery document
#: does not declare it. Each entry is re-checked: one that resolves is stale and fails.
KNOWN_DIVERGENCES = {
}

#: The recording has to be big enough to mean something. Measured on the fixture estates;
#: raise it when the catalogue grows, never lower it to pass.
MIN_PATHS = 550          # 622 resolved paths over 61 asset types when this was written
MIN_ASSET_TYPES = 55


@pytest.fixture(scope="module")
def ledger() -> FS.Ledger:
    led = FS.Ledger()
    with FS.recording(led):
        for estate, scope in ((F.exposed_estate(), F.ORG_SCOPE), (F.hardened_estate(), F.SCOPE)):
            snap = I.collect(F.FakeAssets(estate), scope, clock=lambda: F.COLLECTED_AT)
            C.evaluate(snap)
    return led


def _candidates(asset_type: str, root: str):
    if root == "iam":
        return (DISC.IAM_POLICY_SCHEMA,)
    if root == "org_policy":
        return (DISC.ORG_POLICY_SCHEMA,)
    if root == "os_inventory":
        return (DISC.OS_INVENTORY_SCHEMA,)
    return DISC.ASSET_SCHEMAS[asset_type]


# ── 1. the mapping covers the inventory, and the documents are there ─────────────────
def test_every_asset_type_names_its_schema():
    missing = sorted({t for fam in I.FAMILIES.values() for t in fam.asset_types}
                     - set(DISC.ASSET_SCHEMAS))
    assert not missing, f"asset types with no discovery schema declared: {missing}"


def test_every_schema_the_mapping_names_is_vendored():
    problems = []
    for (api, ver), roots in DISC.documents().items():
        tree = DISC.load(api, ver)
        if tree is None:
            problems.append(f"{api}.{ver}: not vendored (python tests/_gcp_discovery_refresh.py)")
            continue
        for r in roots:
            if r not in tree["schemas"]:
                problems.append(f"{api}.{ver}: no schema {r}")
    assert not problems, "\n".join(problems)


def test_vendored_documents_carry_their_provenance():
    for path in glob.glob(os.path.join(DISC.DATA_DIR, "*.json")):
        name = os.path.basename(path)
        api, ver = name[:-5].split(".", 1)
        tree = DISC.load(api, ver)
        assert tree["api"] == api and tree["version"] == ver, name
        assert re.fullmatch(r"\d{8}", tree["revision"]), f"{name}: revision {tree['revision']!r}"
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", tree["fetched"]), name
        assert tree["source"].startswith("https://"), name


# ── 2. every recorded read resolves ──────────────────────────────────────────────────
def test_every_field_read_resolves_in_its_schema(ledger: FS.Ledger):
    bad = []
    for (at, root, path), n in sorted(ledger.reads.items()):
        if (at, root, path) in KNOWN_DIVERGENCES:
            continue
        verdict, where = DISC.resolve_any(_candidates(at, root), path)
        if verdict in (DISC.UNKNOWN, DISC.MISMATCH):
            bad.append(f"  {at}: {FS.fmt(root, path)}  [{verdict} at {where}; read {n}x]")
    assert not bad, (f"{len(bad)} field read(s) the discovery documents do not declare "
                     f"(a misspelt field reads as always-WARN on a real estate):\n" + "\n".join(bad))


def test_known_divergences_are_still_divergent(ledger: FS.Ledger):
    stale = []
    for (at, root, path), why in KNOWN_DIVERGENCES.items():
        verdict, _ = DISC.resolve_any(_candidates(at, root), path)
        if verdict == DISC.OK:
            stale.append(f"{at}: {FS.fmt(root, path)} now resolves; drop it ({why})")
        if (at, root, path) not in ledger.reads:
            stale.append(f"{at}: {FS.fmt(root, path)} is no longer read; drop it")
    assert not stale, "\n".join(stale)


def test_the_recording_is_not_vacuous(ledger: FS.Ledger):
    decided = [k for k in ledger.reads
               if DISC.resolve_any(_candidates(k[0], k[1]), k[2])[0] == DISC.OK]
    assert len(decided) >= MIN_PATHS, (
        f"only {len(decided)} resolved paths were recorded; the recorder has stopped seeing "
        f"the checks' reads (or the floor is stale)")
    assert len(ledger.records) >= MIN_ASSET_TYPES, sorted(ledger.records)
    # a path that is OPAQUE is undecidable, which must stay the exception
    opaque = [k for k in ledger.reads
              if DISC.resolve_any(_candidates(k[0], k[1]), k[2])[0] == DISC.OPAQUE]
    assert len(opaque) <= len(decided) // 10, [FS.fmt(k[1], k[2]) for k in opaque]


def test_enum_literals_the_checks_compare_are_declared(ledger: FS.Ledger):
    """Where the schema declares an enum at a path the checks read, the fixture values
    the checks were proven against must be members of it. A fixture status nobody
    could ever observe (``RUNNING`` for ``RUNNABLE``) is the same bug as a misspelt
    field, one level down."""
    bad = []
    seen = set()
    for estate in (F.exposed_estate(), F.hardened_estate()):
        for fam, rows in estate.items():
            for row in rows:
                at = row.get("assetType", "")
                data = (row.get("resource") or {}).get("data") or {}
                for (lat, root, path) in ledger.reads:
                    if lat != at or root != "data" or (at, path) in seen:
                        continue
                    enum = DISC.enum_of(DISC.ASSET_SCHEMAS[at], path)
                    if not enum:
                        continue
                    for value in _values_at(data, path):
                        if isinstance(value, str) and value not in enum:
                            bad.append(f"  {at}: {FS.fmt(root, path)} = {value!r} not in {enum}")
                            seen.add((at, path))
    assert not bad, "fixture values outside the declared enum:\n" + "\n".join(bad)


def _values_at(obj, path):
    cur = [obj]
    for seg in path:
        nxt = []
        for c in cur:
            if seg == "[]":
                if isinstance(c, list):
                    nxt.extend(c)
            elif seg == "*":
                if isinstance(c, dict):
                    nxt.extend(c.values())
            elif isinstance(c, dict) and seg in c:
                nxt.append(c[seg])
        cur = nxt
    return cur


# ── 3. the static sweep: keys in branches the fixtures never reach ───────────────────
#: Keys the family modules use on their OWN dictionaries (verdicts, indexes, family names),
#: which are not claims about Google's schemas.
INTERNAL_KEYS = set(I.FAMILIES) | {"_hierarchy", "value", "snap", "status", "message", "resource",
                                   # the recorded API reads of engine/gcp_reads (snap.reads rows)
                                   "item", "items", "gap", "target"}

_FIELD = re.compile(r"^[a-z][A-Za-z0-9]*$")


def _literal_keys(path: str):
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("get",) and node.args
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            yield node.args[0].value, node.lineno
        elif isinstance(node, ast.Subscript):
            sl = node.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                yield sl.value, node.lineno


def _all_property_names():
    names = set()

    def walk(spec):
        for n, p in (spec.get("properties") or {}).items():
            names.add(n)
            walk(p)
        for k in ("items", "additionalProperties"):
            if k in spec:
                walk(spec[k])

    for (api, ver) in DISC.documents():
        tree = DISC.load(api, ver)
        for schema in (tree or {}).get("schemas", {}).values():
            walk(schema)
    return names


def test_every_literal_key_in_the_family_modules_is_a_declared_field():
    declared = _all_property_names()
    unknown = []
    for path in sorted(glob.glob(os.path.join(ROOT, "engine", "gcp_checks_*.py"))
                       + [os.path.join(ROOT, "engine", "gcp_common.py")]):
        for key, line in _literal_keys(path):
            if key in INTERNAL_KEYS or not _FIELD.match(key) or key in declared:
                continue
            unknown.append(f"  {os.path.relpath(path, ROOT)}:{line}: {key!r}")
    assert not unknown, ("string keys no vendored schema declares as a property (a misspelt "
                         "field in a branch the fixtures do not reach, or an internal key to "
                         "add to INTERNAL_KEYS):\n" + "\n".join(unknown))
