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

NOT COVERED: the answers to the Resource Manager reads (``snap.arm``) and the Entra
directory; only the Resource Graph records' ``properties`` are recorded.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _azure_arm_schemas as S                                           # noqa: E402
import _fake_azure as F                                                  # noqa: E402
import _gcp_fieldshape as FS                                             # noqa: E402
from engine import azure_arm as A                                        # noqa: E402
from engine import azure_checks as C                                     # noqa: E402
from engine import azure_directory as Dir                                # noqa: E402
from engine import azure_inventory as I                                  # noqa: E402

#: (type, path) -> why the check's read is right although the specification does not
#: declare it. Each entry is re-checked: one that resolves, or is no longer read, fails.
KNOWN_DIVERGENCES: dict = {}

#: Measured on the exposed estate; raise them when the catalogue grows, never lower them.
MIN_PATHS = 180          # 198 resolved paths over 25 types when this was written
MIN_TYPES = 24


def _record(led: FS.Ledger, snap) -> None:
    """Wrap every record's ``properties`` in place: ``normalize`` hands the same mapping to
    every check, so each read is noted whichever module makes it."""
    for rows in snap.rows.values():
        for r in rows:
            if isinstance(r.get("properties"), dict):
                r["properties"] = led.wrap(r["properties"], str(r.get("type", "")).lower(),
                                           "properties", ())


@pytest.fixture(scope="module")
def ledger() -> FS.Ledger:
    led = FS.Ledger()
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate()), F.SCOPE)
    A.collect(F.FakeArm(F.exposed_arm()), snap)
    _record(led, snap)
    C.evaluate(snap, directory=Dir.collect(F.FakeGraph(F.entra_estate()), F.TENANT))
    return led


@pytest.fixture(scope="module")
def defs() -> dict:
    return S.load()["definitions"]


def _unresolved(led, defs):
    out = {}
    for (arm_type, root, path) in sorted(led.reads):
        if arm_type in S.NO_SPEC or arm_type not in S.ROOTS:
            continue
        why = S.resolve(defs, S.root_ref(arm_type), ("properties",) + path)
        if why:
            out[(arm_type, FS.fmt(root, path))] = why
    return out


def test_every_type_read_names_its_definition(ledger):
    read = {t for t, _r, _p in ledger.reads}
    missing = sorted(read - set(S.ROOTS) - set(S.NO_SPEC))
    assert not missing, f"Resource Graph types read with no specification declared: {missing}"


def test_every_root_is_vendored_at_the_pin(defs):
    data = S.load()
    assert data["pin"] == S.PIN
    assert data["roots"] == {t: S.root_ref(t) for t in S.ROOTS}, (
        "tests/azure_schemas/arm.json is out of date: run python tests/_azure_arm_refresh.py")
    assert all(S.root_ref(t) in defs for t in S.ROOTS)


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
