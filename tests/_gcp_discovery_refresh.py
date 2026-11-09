#!/usr/bin/env python3
"""Re-fetch Google's API discovery documents and vendor the condensed field trees that
``tests/_gcp_discovery.py`` resolves the GCP checks' field reads against.

    python tests/_gcp_discovery_refresh.py              # every document ASSET_SCHEMAS needs
    python tests/_gcp_discovery_refresh.py compute.v1   # one of them

This is developer-host tooling, like ``scripts/build_vulndb_bundle.sh``: it is the only
place in the repository that fetches a discovery document, it runs on a connected machine
by hand, and what it writes is test data. Nothing in the product, and no test, reaches the
network (``tests/conftest.py`` refuses). NETWORK.md lists the host.

Each document is pruned to the schemas reachable from the root resources the inventory
reads, and each property keeps only what path resolution needs: ``type``, ``$ref``,
``items``, ``additionalProperties``, inline ``properties`` and ``enum``. Descriptions, methods
and auth scopes are dropped, which is what makes a 6 MB compute document a few hundred KB.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
import urllib.request
from typing import Dict, Iterable, Mapping

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _gcp_discovery as DISC  # noqa: E402

DIRECTORY = "https://www.googleapis.com/discovery/v1/apis"
_KEEP = ("type", "$ref", "enum", "format")


def _fetch(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "overwatch-discovery-refresh"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _compact(spec: Mapping) -> dict:
    out = {k: spec[k] for k in _KEEP if k in spec}
    if "items" in spec:
        out["items"] = _compact(spec["items"])
    if "additionalProperties" in spec:
        out["additionalProperties"] = _compact(spec["additionalProperties"])
    if "properties" in spec:
        out["properties"] = {n: _compact(p) for n, p in sorted(spec["properties"].items())}
    return out


def _refs(spec: Mapping) -> Iterable[str]:
    if "$ref" in spec:
        yield spec["$ref"]
    for k in ("items", "additionalProperties"):
        if k in spec:
            yield from _refs(spec[k])
    for p in (spec.get("properties") or {}).values():
        yield from _refs(p)


def condense(doc: Mapping, roots: Iterable[str]) -> Dict[str, dict]:
    """The schemas reachable from ``roots``, compacted."""
    schemas = doc.get("schemas") or {}
    keep: Dict[str, dict] = {}
    todo = [r for r in roots if r in schemas]
    while todo:
        name = todo.pop()
        if name in keep:
            continue
        keep[name] = _compact(schemas[name])
        for ref in _refs(keep[name]):
            if ref not in keep and ref in schemas:
                todo.append(ref)
    return dict(sorted(keep.items()))


def refresh(only: Iterable[str] = ()) -> int:
    wanted = DISC.documents()
    only = set(only)
    directory = _fetch(DIRECTORY)
    urls = {(it["name"], it["version"]): it["discoveryRestUrl"] for it in directory.get("items", [])}
    os.makedirs(DISC.DATA_DIR, exist_ok=True)
    today = _dt.date.today().isoformat()
    problems = 0
    for (api, ver), roots in wanted.items():
        if only and f"{api}.{ver}" not in only:
            continue
        url = urls.get((api, ver))
        if not url:
            print(f"[FAIL] {api} {ver}: not in the discovery directory")
            problems += 1
            continue
        doc = _fetch(url)
        schemas = condense(doc, roots)
        missing = [r for r in roots if r not in schemas]
        if missing:
            print(f"[FAIL] {api} {ver}: the document has no schema named {missing}")
            problems += 1
        out = {"api": api, "version": ver, "revision": doc.get("revision", ""),
               "fetched": today, "source": url, "roots": list(roots), "schemas": schemas}
        path = DISC.document_path(api, ver)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(out, fh, sort_keys=True, separators=(",", ":"))
            fh.write("\n")
        print(f"[ OK ] {api} {ver} rev {out['revision']}: {len(schemas)} schemas, "
              f"{os.path.getsize(path) // 1024} KB -> {os.path.relpath(path)}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(refresh(sys.argv[1:]))
