"""Every property the Azure checks read must be a property Resource Manager declares.

The Azure checks were proven to PASS and FAIL on fixtures written by the same hand, so a
misspelt property, one read off the wrong resource, or a scalar treated as a list passes
every other test and reads as always-WARN or always-PASS on every real tenant. This module
records every path the checks read off a Resource Graph record's ``properties`` while
scanning the exposed estate (Resource Graph, Resource Manager and the directory, through
``azure_checks.evaluate``) and resolves each against the Resource Manager specifications
(``tests/_azure_arm_schemas.py``, vendored under ``tests/azure_schemas/arm.json``). It is
the Azure twin of ``tests/test_gcp_field_shapes.py``.

It found its first defect when it was written: the Defender assessment fixture spelt
``resourceDetails.Id``, a spelling neither the specification nor Microsoft's Resource Graph
samples use (both say ``id``), so the documented field was never the one exercised.

Ratchets:

* every Resource Graph type the checks read names its definition, or says why none exists;
* every recorded path resolves (``KNOWN_DIVERGENCES`` holds the places where a Resource
  Graph record is known to differ from the specification, each with a reason, and an entry
  that stops being needed fails);
* the recording is big enough to mean something;
* the resolver refuses a misspelt property, so the guard is not a pass-by-default.

The answers to the Resource Manager reads (``snap.arm``) are recorded too, each item
resolved against the definition its read's own api-version returns (``ARM_ROOTS``).

NOT COVERED: the Entra directory's Microsoft Graph objects.
"""
from __future__ import annotations

import ast
import glob
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _azure_arm_schemas as S                                           # noqa: E402
import _gcp_discovery as DISC                                            # noqa: E402
import _fake_azure as F                                                  # noqa: E402
import _gcp_fieldshape as FS                                             # noqa: E402
from engine import azure_arm as A                                        # noqa: E402
from engine import azure_checks as C                                     # noqa: E402
from engine import azure_directory as Dir                                # noqa: E402
from engine import azure_inventory as I                                  # noqa: E402

#: (type, path) -> why the check's read is right although the specification does not
#: declare it. Each entry is re-checked: one that resolves, or is no longer read, fails.
KNOWN_DIVERGENCES: dict = {
    ("arm:security_contacts", "item.properties.alertNotifications"): (
        "a fallback for the 2020-01-01-preview shape; the read asks for "
        "2023-12-01-preview, whose SecurityContactProperties carries notificationsSources "
        "(sourceType Alert) instead, so it is used only if a response carries the older "
        "shape (engine/azure_cis._alert_mails)"),
    # Graph types a role assignment's expanded principal as the base directoryObject; it
    # returns the derived kind (user, servicePrincipal, group), which carries these.
    ("graph:role_assignments", "item.principal.displayName"): (
        "principal is typed directoryObject; the user, servicePrincipal or group Graph "
        "returns declares displayName"),
    ("graph:role_assignments", "item.principal.userPrincipalName"): (
        "principal is typed directoryObject; a user principal declares userPrincipalName"),
    # A beta property (flexible federated credentials), read when present: a credential
    # with neither a subject nor an expression is reported unreadable, never ignored
    # (engine/azure_federation: "not returned at every API version").
    ("graph:app_federated_credentials", "item.claimsMatchingExpression"): (
        "graph.beta federatedIdentityCredential declares it; v1.0 does not, and a "
        "credential with neither field is unreadable, never clean"),
}

#: Measured on the exposed estate; raise them when the catalogue grows, never lower them.
MIN_PATHS = 180          # 198 resolved paths over 25 types when this was written
MIN_TYPES = 24
MIN_ARM_READS = 12       # Resource Manager reads whose items the checks read


#: The ledger's "type" for a Resource Manager read's items: ``arm:<read name>``.
ARM = "arm:"
#: ... and for a Microsoft Graph directory read's rows: ``graph:<read name>``.
GRAPH = "graph:"
#: Directory read -> the Microsoft Graph entity of one row (graph.v1.0.json); owners and
#: group members are directory objects of any kind, so each kind is a candidate.
_ANY_OBJECT = ("user", "servicePrincipal", "group", "directoryObject")
GRAPH_ROOTS = {
    "security_defaults": ("identitySecurityDefaultsEnforcementPolicy",),
    "authorization_policy": ("authorizationPolicy",),
    "conditional_access": ("conditionalAccessPolicy",),
    "role_assignments": ("unifiedRoleAssignment",),
    "role_eligibility": ("unifiedRoleEligibilityScheduleInstance",),
    "applications": ("application",),
    "graph_sp": ("servicePrincipal",),
    "service_principals": ("servicePrincipal",),
    "registration": ("userRegistrationDetails",),
    "graph_grants": ("appRoleAssignment",),
    "app_federated_credentials": ("federatedIdentityCredential",),
    "owners": _ANY_OBJECT,
    "group_members": _ANY_OBJECT,
}
#: The per-object reads, whose rows are {object_id, object_type, items}.
_PER_OBJECT = {"app_federated_credentials", "owners", "group_members"}
MIN_GRAPH_PATHS = 25     # directory paths the checks read over the Entra estate


def _record(led: FS.Ledger, snap) -> None:
    """Wrap every record's ``properties``, and every Resource Manager item, in place:
    ``normalize`` and ``by_parent`` hand the same mappings to every check, so each read is
    noted whichever module makes it."""
    for rows in snap.rows.values():
        for r in rows:
            if isinstance(r.get("properties"), dict):
                r["properties"] = led.wrap(r["properties"], str(r.get("type", "")).lower(),
                                           "properties", ())
    for name, rows in snap.arm.items():
        for row in rows:
            if isinstance(row.get("items"), list):
                row["items"] = [led.wrap(i, ARM + name, "item", ()) for i in row["items"]]
            if isinstance(row.get("item"), dict):
                row["item"] = led.wrap(row["item"], ARM + name, "item", ())


def _record_directory(led: FS.Ledger, directory) -> None:
    """Wrap every directory row (each per-object read's items) in place."""
    for name, rows in directory.rows.items():
        if name in _PER_OBJECT:
            for row in rows:
                row["items"] = [led.wrap(i, GRAPH + name, "item", ()) for i in row.get("items") or ()]
        else:
            directory.rows[name] = [led.wrap(r, GRAPH + name, "item", ()) for r in rows]


@pytest.fixture(scope="module")
def ledger() -> FS.Ledger:
    led = FS.Ledger()
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate()), F.SCOPE)
    A.collect(F.FakeArm(F.exposed_arm()), snap)
    _record(led, snap)
    directory = Dir.collect(F.FakeGraph(F.entra_estate()), F.TENANT)
    _record_directory(led, directory)
    C.evaluate(snap, directory=directory)
    return led


@pytest.fixture(scope="module")
def defs() -> dict:
    return S.load()["definitions"]


def _unresolved(led, defs):
    out = {}
    graph = _graph_doc()
    for (arm_type, root, path) in sorted(led.reads):
        if arm_type.startswith(GRAPH):
            if any(str(seg).startswith("@") for seg in path):
                continue                      # an OData annotation, not a property
            cands = GRAPH_ROOTS.get(arm_type[len(GRAPH):], ())
            verdicts = [DISC.resolve(graph, c, list(path)) for c in cands]
            if cands and not any(v in (DISC.OK, DISC.OPAQUE) for v, _w in verdicts):
                out[(arm_type, FS.fmt(root, path))] = f"no candidate entity declares it ({verdicts[0][1]})"
            continue
        if arm_type.startswith(ARM):
            read = arm_type[len(ARM):]
            why = S.resolve(defs, S.arm_root_ref(read), path) if read in S.ARM_ROOTS else None
        elif arm_type in S.NO_SPEC or arm_type not in S.ROOTS:
            continue
        else:
            why = S.resolve(defs, S.root_ref(arm_type), ("properties",) + path)
        if why:
            out[(arm_type, FS.fmt(root, path))] = why
    return out


def _graph_doc() -> dict:
    with open(os.path.join(HERE, "azure_schemas", "graph.v1.0.json"), encoding="utf-8") as fh:
        return json.load(fh)


def test_every_directory_read_names_its_entity(ledger):
    assert set(GRAPH_ROOTS) == set(Dir.READS), set(GRAPH_ROOTS) ^ set(Dir.READS)
    doc = _graph_doc()
    assert all(c in doc["schemas"] for cands in GRAPH_ROOTS.values() for c in cands)
    graph_paths = [k for k in ledger.reads if k[0].startswith(GRAPH)]
    assert len(graph_paths) >= MIN_GRAPH_PATHS, len(graph_paths)


def test_every_type_read_names_its_definition(ledger):
    read = {t for t, _r, _p in ledger.reads if not t.startswith((ARM, GRAPH))}
    missing = sorted(read - set(S.ROOTS) - set(S.NO_SPEC))
    assert not missing, f"Resource Graph types read with no specification declared: {missing}"


def test_every_resource_manager_read_names_its_definition(ledger):
    """Every declared read, not only those the fixtures reach, so a read added without a
    definition fails here."""
    assert set(S.ARM_ROOTS) == set(A.READS), (sorted(set(A.READS) - set(S.ARM_ROOTS)),
                                              sorted(set(S.ARM_ROOTS) - set(A.READS)))
    read = {t[len(ARM):] for t, _r, _p in ledger.reads if t.startswith(ARM)}
    assert len(read) >= MIN_ARM_READS, sorted(read)


def test_every_root_is_vendored_at_the_pin(defs):
    data = S.load()
    assert data["pin"] == S.PIN
    assert data["roots"] == {t: S.root_ref(t) for t in S.ROOTS}, (
        "tests/azure_schemas/arm.json is out of date: run python tests/_azure_arm_refresh.py")
    assert data["arm_roots"] == {r: S.arm_root_ref(r) for r in S.ARM_ROOTS}, (
        "tests/azure_schemas/arm.json is out of date: run python tests/_azure_arm_refresh.py")
    assert all(S.root_ref(t) in defs for t in S.ROOTS)
    assert all(S.arm_root_ref(r) in defs for r in S.ARM_ROOTS)


def test_every_recorded_path_resolves(ledger, defs):
    bad = {k: v for k, v in _unresolved(ledger, defs).items() if k not in KNOWN_DIVERGENCES}
    assert not bad, "properties the Azure checks read that Resource Manager does not declare:\n" \
        + "\n".join(f"  {t} {p}: {why}" for (t, p), why in bad.items())


def test_no_divergence_is_stale(ledger, defs):
    live = _unresolved(ledger, defs)
    stale = sorted(k for k in KNOWN_DIVERGENCES if k not in live)
    assert not stale, f"KNOWN_DIVERGENCES entries that resolve or are no longer read: {stale}"


def test_the_recording_is_big_enough(ledger):
    types = {t for t, _r, _p in ledger.reads}
    assert len(ledger.reads) >= MIN_PATHS, len(ledger.reads)
    assert len(types) >= MIN_TYPES, sorted(types)


# ── the static sweep: keys in branches the fixtures never reach ──────────────────────
#: The modules that read Resource Manager's records (the Entra modules read Microsoft
#: Graph's objects, and azure_graph's own node properties, so they are not swept here).
SWEPT = ("azure_checks", "azure_cis", "azure_ai", "azure_apis", "azure_dns",
         "azure_public_data", "azure_entra", "azure_directory", "azure_federation")
#: Keys these modules use on their OWN dictionaries, which are not claims about Azure's
#: schemas: the family, read and directory-query names a snapshot is keyed by, and the
#: snapshot rows' keys.
INTERNAL_KEYS = set(I.QUERIES) | set(A.READS) | set(Dir.QUERIES) | {
    "gap", "item", "items",              # a Resource Manager read's row (engine/azure_arm)
    "containers", "targets",             # azure_public_data's and azure_dns's own rows
    "affected", "distinct",              # azure_checks's summary rows
    "exposure", "tls", "waf",            # azure_apis's per-API verdict dict
    "gaps", "denied", "calls",           # DirectorySnapshot.from_dict's own fields
    "fics"}                              # azure_federation's per-identity rows
#: Literal keys read although no vendored schema declares them, each with why.
STATIC_DIVERGENCES = {
    "claimsMatchingExpression": KNOWN_DIVERGENCES[
        ("graph:app_federated_credentials", "item.claimsMatchingExpression")],
    "alertNotifications": KNOWN_DIVERGENCES[
        ("arm:security_contacts", "item.properties.alertNotifications")],
}
_FIELD = re.compile(r"^[a-z][A-Za-z0-9]*$")


def _literal_keys(source: str):
    """(key, line) for ``x.get("k")``, ``x["k"]`` and the path arguments of ``_prop`` and
    ``_get``, the three ways these modules read a field."""
    for n in ast.walk(ast.parse(source)):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get"
                and n.args and isinstance(n.args[0], ast.Constant)
                and isinstance(n.args[0].value, str)):
            yield n.args[0].value, n.lineno
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) \
                and n.func.id in ("_prop", "_get"):
            for a in n.args[1:]:
                if isinstance(a, ast.Constant) and isinstance(a.value, str):
                    yield a.value, n.lineno
        elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) \
                and isinstance(n.slice.value, str):
            yield n.slice.value, n.lineno


def _declared_names() -> set:
    """Every property name in every vendored Azure schema (Resource Manager, Microsoft
    Graph, the Activity Log, and the documented pages)."""
    out: set = set()

    def walk(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "properties" and isinstance(v, dict):
                    out.update(v)
                walk(v)
        elif isinstance(obj, list):
            for v in obj:
                walk(v)

    for f in glob.glob(os.path.join(HERE, "azure_schemas", "*.json")):
        with open(f, encoding="utf-8") as fh:
            walk(json.load(fh))
    return out


def _unknown_keys(source: str, declared: set) -> list:
    return [(k, line) for k, line in _literal_keys(source)
            if _FIELD.match(k) and k not in declared and k not in INTERNAL_KEYS
            and k not in STATIC_DIVERGENCES]


def test_every_literal_key_in_the_resource_modules_is_a_declared_field():
    declared = _declared_names()
    unknown = []
    for m in SWEPT:
        path = os.path.join(os.path.dirname(HERE), "engine", f"{m}.py")
        with open(path, encoding="utf-8") as fh:
            unknown += [f"  engine/{m}.py:{line}: {k!r}" for k, line in
                        _unknown_keys(fh.read(), declared)]
    assert not unknown, ("string keys no vendored Azure schema declares as a property (a "
                         "misspelt field in a branch the fixtures do not reach, or an internal "
                         "key for INTERNAL_KEYS):\n" + "\n".join(unknown))


def test_the_sweep_catches_a_misspelt_field():
    stub = ('x = _prop(r, "networkAcls", "defaultAktion")\n'
            'y = rec.properties.get("allowBlobPublicAcess")\n'
            'z = item["properties"]["enabled"]\n')
    got = {k for k, _ in _unknown_keys(stub, _declared_names())}
    assert got == {"defaultAktion", "allowBlobPublicAcess"}


@pytest.mark.parametrize("arm_type, path, ok", [
    ("microsoft.storage/storageaccounts", ("properties", "allowBlobPublicAccess"), True),
    ("microsoft.storage/storageaccounts", ("properties", "allowBlobPublicAcess"), False),
    ("microsoft.network/networksecuritygroups",
     ("properties", "securityRules", "[]", "properties", "access"), True),
    ("microsoft.network/networksecuritygroups",
     ("properties", "securityRules", "[]", "properties", "acess"), False),
    ("microsoft.network/networksecuritygroups",
     ("properties", "securityRules", "properties"), False),        # a list read as an object
    ("microsoft.keyvault/vaults", ("properties", "enableSoftDelete"), True),
    ("microsoft.keyvault/vaults", ("properties", "softDeleteEnabled"), False),
    ("microsoft.security/assessments", ("properties", "resourceDetails", "id"), True),
    ("microsoft.security/assessments", ("properties", "resourceDetails", "Id"), False),
])
def test_the_resolver_catches_a_misread(defs, arm_type, path, ok):
    why = S.resolve(defs, S.root_ref(arm_type), path)
    assert (why is None) is ok, why
