#!/usr/bin/env python3
"""Re-fetch the Azure Resource Manager specifications ``tests/_azure_arm_schemas.ROOTS``
names, at the pinned commit, and vendor the definitions reachable from each root, condensed,
into ``tests/azure_schemas/arm.json``.

    python tests/_azure_arm_refresh.py

Developer-host tooling, like ``tests/_azure_schemas_refresh.py``: it runs on a connected
machine by hand, and what it writes is test data. Nothing in the product, and no test,
reaches the network (``tests/conftest.py`` refuses). NETWORK.md lists the host.

Each definition keeps only what path resolution needs: ``type``, ``enum``, ``$ref`` (as
``<file>#<definition>``, the file relative to ``specification/``), ``items``,
``additionalProperties``, inline ``properties`` and ``allOf``, and, for a definition with a
``discriminator``, the definitions in its file that extend it (``subtypes``). Descriptions,
paths and examples are dropped.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import posixpath
import sys
import urllib.request
from typing import Dict, Mapping

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _azure_arm_schemas as S  # noqa: E402

RAW = "https://raw.githubusercontent.com/Azure/azure-rest-api-specs/{pin}/specification/{path}"
_KEEP = ("type", "enum", "format")


def _fetch(path: str) -> dict:
    req = urllib.request.Request(RAW.format(pin=S.PIN, path=path),
                                 headers={"User-Agent": "overwatch-arm-schema-refresh"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _norm(ref: str, file: str) -> str:
    """``other.json#/definitions/X`` or ``#/definitions/X`` -> ``<file>#X``."""
    target, _, frag = ref.partition("#")
    name = frag.rsplit("/", 1)[-1]
    if not target:
        return f"{file}#{name}"
    return f"{posixpath.normpath(posixpath.join(posixpath.dirname(file), target))}#{name}"


def _compact(spec: Mapping, file: str) -> dict:
    out = {k: spec[k] for k in _KEEP if k in spec}
    if "$ref" in spec:
        out["$ref"] = _norm(spec["$ref"], file)
    if isinstance(spec.get("items"), dict):
        out["items"] = _compact(spec["items"], file)
    ap = spec.get("additionalProperties")
    if isinstance(ap, dict):
        out["additionalProperties"] = _compact(ap, file)
    elif ap is True:
        out["additionalProperties"] = {}
    if isinstance(spec.get("properties"), dict):
        out["properties"] = {n: _compact(p, file) for n, p in sorted(spec["properties"].items())}
    if isinstance(spec.get("allOf"), list):
        out["allOf"] = [_compact(a, file) for a in spec["allOf"] if isinstance(a, dict)]
    return out


def _refs(node: Mapping):
    if "$ref" in node:
        yield node["$ref"]
    for r in node.get("subtypes") or ():
        yield r
    for k in ("items", "additionalProperties"):
        if isinstance(node.get(k), dict):
            yield from _refs(node[k])
    for p in (node.get("properties") or {}).values():
        yield from _refs(p)
    for a in node.get("allOf") or ():
        yield from _refs(a)


def refresh() -> int:
    docs: Dict[str, dict] = {}

    def doc(file: str) -> dict:
        if file not in docs:
            docs[file] = _fetch(file)
        return docs[file]

    defs: Dict[str, dict] = {}
    todo = [S.root_ref(t) for t in sorted(S.ROOTS)] + \
        [S.arm_root_ref(r) for r in sorted(S.ARM_ROOTS)] + \
        [f"{f}#{d}" for f, d in (S.SOURCE_ROOTS[k] for k in sorted(S.SOURCE_ROOTS))]
    problems = 0
    while todo:
        ref = todo.pop()
        if ref in defs:
            continue
        file, _, name = ref.partition("#")
        d = (doc(file).get("definitions") or {})
        if name not in d:
            print(f"[FAIL] {file} has no definition {name}")
            problems += 1
            continue
        node = _compact(d[name], file)
        if "discriminator" in d[name]:
            own = f"#/definitions/{name}"
            node["subtypes"] = sorted(
                f"{file}#{n}" for n, s in d.items()
                if any(isinstance(a, dict) and a.get("$ref") == own for a in s.get("allOf") or ()))
        defs[ref] = node
        todo += [r for r in _refs(node) if r not in defs]
    out = {"source": "azure-rest-api-specs", "pin": S.PIN,
           "fetched": _dt.date.today().isoformat(),
           "roots": {t: S.root_ref(t) for t in sorted(S.ROOTS)},
           "arm_roots": {r: S.arm_root_ref(r) for r in sorted(S.ARM_ROOTS)},
           "files": sorted(docs), "definitions": dict(sorted(defs.items()))}
    os.makedirs(os.path.dirname(S.DATA), exist_ok=True)
    with open(S.DATA, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, sort_keys=True, separators=(",", ":"))
        fh.write("\n")
    print(f"[ OK ] {len(docs)} files, {len(defs)} definitions, "
          f"{os.path.getsize(S.DATA) // 1024} KB -> {os.path.relpath(S.DATA)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(refresh())
