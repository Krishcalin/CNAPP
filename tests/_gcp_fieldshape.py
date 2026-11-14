"""Record every field path the GCP checks read, and on how many records the field was there.

The checks see an ``AssetRecord`` whose ``data``, ``iam`` and ``org_policy`` are plain
mappings. Under ``recording(ledger)`` they are dict and list subclasses that behave
identically (``isinstance`` holds, ``json.dumps`` works, equality is by content) and note
each access on the ledger as ``(asset_type, root, path)``: ``root`` is ``data``, ``iam`` or
``org_policy``; ``path`` is the chain of keys, with ``[]`` for an element of a list and
``*`` for a value reached by iterating a mapping (that key came from the data, so it is
not the check's claim).

Two consumers:

* ``tests/test_gcp_field_shapes.py`` resolves every recorded path against Google's
  discovery documents, over the fixture estates;
* ``scripts/validate_live.py --provider gcp`` runs it over a real estate and reports the
  paths that were read and present on no record at all, which is what a misread shape
  looks like from the outside.

Reads are recorded whether or not the key is present: a ``.get`` of a field the record
lacks is still the check's claim that the field exists.
"""
from __future__ import annotations

import contextlib
import dataclasses
from typing import Any, Dict, Iterator, Tuple

from engine import gcp_checks
from engine.gcp_inventory import AssetRecord

Key = Tuple[str, str, Tuple[str, ...]]   # (asset_type, root, path)


class Ledger:
    def __init__(self) -> None:
        self.reads: Dict[Key, int] = {}       # how often the path was read
        self.hits: Dict[Key, int] = {}        # how often the key was there when read
        self.records: Dict[str, int] = {}     # asset_type -> records wrapped

    def note(self, asset_type: str, root: str, path: Tuple[str, ...], present: bool) -> None:
        k = (asset_type, root, path)
        self.reads[k] = self.reads.get(k, 0) + 1
        if present:
            self.hits[k] = self.hits.get(k, 0) + 1

    def wrap(self, value: Any, asset_type: str, root: str, path: Tuple[str, ...]) -> Any:
        if isinstance(value, (_RecDict, _RecList)):
            return value
        if isinstance(value, dict):
            return _RecDict(value, self, asset_type, root, path)
        if isinstance(value, (list, tuple)):
            return _RecList(value, self, asset_type, root, path)
        return value

    def wrap_record(self, rec: AssetRecord) -> AssetRecord:
        at = rec.asset_type
        self.records[at] = self.records.get(at, 0) + 1
        return dataclasses.replace(
            rec,
            data=self.wrap(rec.data, at, "data", ()),
            iam=self.wrap(rec.iam, at, "iam", ()),
            org_policy=tuple(self.wrap(p, at, "org_policy", ()) for p in rec.org_policy),
            os_inventory=self.wrap(rec.os_inventory, at, "os_inventory", ()))

    # ── reporting ────────────────────────────────────────────────────────────────
    def never_present(self) -> Dict[Key, int]:
        """Paths read at least once and present on no record: the live signal."""
        return {k: n for k, n in self.reads.items() if self.hits.get(k, 0) == 0}

    def by_asset_type(self) -> Dict[str, Dict[Tuple[str, Tuple[str, ...]], Tuple[int, int]]]:
        out: Dict[str, Dict[Tuple[str, Tuple[str, ...]], Tuple[int, int]]] = {}
        for (at, root, path), n in self.reads.items():
            out.setdefault(at, {})[(root, path)] = (n, self.hits.get((at, root, path), 0))
        return out


def fmt(root: str, path: Tuple[str, ...]) -> str:
    """``iam.bindings[].members[]`` style, for reports."""
    s = root
    for seg in path:
        s += seg if seg == "[]" else ("." + seg)
    return s


class _RecDict(dict):
    __slots__ = ("_led", "_at", "_root", "_path")

    def __init__(self, src, led: Ledger, at: str, root: str, path: Tuple[str, ...]) -> None:
        dict.__init__(self, src)
        self._led, self._at, self._root, self._path = led, at, root, path

    def _child(self, key, value):
        return self._led.wrap(value, self._at, self._root, self._path + (str(key),))

    def __getitem__(self, key):
        present = dict.__contains__(self, key)
        self._led.note(self._at, self._root, self._path + (str(key),), present)
        return self._child(key, dict.__getitem__(self, key))

    def get(self, key, default=None):
        present = dict.__contains__(self, key)
        self._led.note(self._at, self._root, self._path + (str(key),), present)
        if present:
            return self._child(key, dict.__getitem__(self, key))
        # a default container keeps recording below it, so ``.get("a", {}).get("b")`` is
        # seen as a read of a.b even on a record with no a
        return self._child(key, default) if isinstance(default, (dict, list, tuple)) else default

    def __contains__(self, key):
        present = dict.__contains__(self, key)
        self._led.note(self._at, self._root, self._path + (str(key),), present)
        return present

    def items(self):
        return [(k, self._led.wrap(v, self._at, self._root, self._path + ("*",)))
                for k, v in dict.items(self)]

    def values(self):
        return [self._led.wrap(v, self._at, self._root, self._path + ("*",))
                for v in dict.values(self)]

    def copy(self):
        return _RecDict(dict(self), self._led, self._at, self._root, self._path)

    def __reduce__(self):
        return (dict, (dict(self),))


class _RecList(list):
    __slots__ = ("_led", "_at", "_root", "_path")

    def __init__(self, src, led: Ledger, at: str, root: str, path: Tuple[str, ...]) -> None:
        list.__init__(self, src)
        self._led, self._at, self._root, self._path = led, at, root, path

    def _elem(self, value):
        return self._led.wrap(value, self._at, self._root, self._path + ("[]",))

    def __getitem__(self, i):
        if isinstance(i, slice):
            return _RecList(list.__getitem__(self, i), self._led, self._at, self._root, self._path)
        self._led.note(self._at, self._root, self._path + ("[]",), True)
        return self._elem(list.__getitem__(self, i))

    def __iter__(self):
        if list.__len__(self):
            self._led.note(self._at, self._root, self._path + ("[]",), True)
        for v in list.__iter__(self):
            yield self._elem(v)

    def __reduce__(self):
        return (list, (list(self),))


@contextlib.contextmanager
def recording(ledger: Ledger) -> Iterator[Ledger]:
    """While active, ``gcp_checks.evaluate`` hands the checks recording records."""
    original = gcp_checks.normalize

    def _normalize(snap):
        return {fam: [ledger.wrap_record(r) for r in recs] for fam, recs in original(snap).items()}

    gcp_checks.normalize = _normalize
    try:
        yield ledger
    finally:
        gcp_checks.normalize = original
