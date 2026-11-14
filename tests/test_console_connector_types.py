"""The console's connector types are the store's connector types.

``store.aws_state.CONNECTOR_TYPES`` is the one list the CHECK constraints, the API's
request model and the engine derive from. The console holds its own copy (a TypeScript
union and the editor's per-type metadata) because it cannot import Python; this test is
what keeps that copy honest. A type the hub accepts but the console cannot render is a
connector an operator cannot create from the screen; the reverse is a button that 422s.
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store.aws_state import CONNECTOR_TYPES  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_the_typescript_union_equals_the_store_list():
    src = _read("frontend", "src", "api", "types.ts")
    m = re.search(r"export type ConnectorType =(.*?)\n\s*\n", src, flags=re.S)
    assert m, "ConnectorType union not found"
    members = re.findall(r"'([a-z]+)'", m.group(1))
    assert sorted(members) == sorted(CONNECTOR_TYPES)
    assert len(members) == len(set(members))


def test_the_editor_describes_every_type():
    src = _read("frontend", "src", "routes", "Settings.tsx")
    block = src.split("const TYPES: Record<ConnectorType, TypeMeta> = {", 1)[1]
    block = block.split("\nconst GROUPS", 1)[0]
    keys = re.findall(r"^  ([a-z]+): \{", block, flags=re.M)
    assert sorted(keys) == sorted(CONNECTOR_TYPES)


def test_the_status_sync_toggle_is_offered_exactly_where_the_hub_accepts_it():
    from hub import cnapp_connectors as C
    src = _read("frontend", "src", "routes", "Settings.tsx")
    block = src.split("const TYPES: Record<ConnectorType, TypeMeta> = {", 1)[1].split(
        "\nconst GROUPS", 1)[0]
    with_toggle = set()
    for name, body in re.findall(r"^  ([a-z]+): \{(.*?)^  \},", block, flags=re.M | re.S):
        if "STATUS_SYNC" in body:
            with_toggle.add(name)
    assert with_toggle == set(C._TICKETING)


def test_the_registries_screen_labels_every_registry_kind():
    """A kind the hub accepts but the screen cannot name shows as a generic "OCI Registry",
    which is how the five P0.7 kinds first shipped."""
    from hub import aws_registry_kinds as K
    src = _read("frontend", "src", "routes", "Registries.tsx")
    block = src.split("const TYPE_TONE", 1)[1].split("\n}", 1)[0]
    keys = set(re.findall(r"^\s{2}([a-z]+): \{", block, flags=re.M))
    assert set(K.KINDS) | set(K.ALIASES) <= keys, sorted((set(K.KINDS) | set(K.ALIASES)) - keys)
