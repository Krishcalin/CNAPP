#!/usr/bin/env python3
"""Vendor Kubernetes' own bootstrap RBAC bindings, and build the table of the subjects
Kubernetes ships on them (``engine/k8s_rbac_defaults.json``).

    python tests/_k8s_bootstrap_rbac_refresh.py            # re-fetch every tag, then build
    python tests/_k8s_bootstrap_rbac_refresh.py --build    # build from the vendored files

The source is the Kubernetes repository's bootstrap policy test data, which Kubernetes'
own unit tests hold equal to what the API server creates at start-up:
``plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata/`` at each release tag in
``TAGS``. The three binding files are kept as fetched, byte for byte, under
``tests/k8s_bootstrap_rbac/<tag>/``; ``tests/test_k8s_rbac_defaults.py`` rebuilds the table
from them and holds it equal to the committed one, and holds each file to its recorded
sha256.

Developer-host tooling, like ``tests/_azure_arm_refresh.py``: the fetch runs on a connected
machine by hand. Nothing in the product, and no test, reaches the network
(``tests/conftest.py`` refuses). NETWORK.md lists the host. ``--build`` reads only the
vendored files.

What the table is: one row per (binding, role, subject) Kubernetes ships, with the
releases that ship it. A release is the ``.0`` tag of its minor version, built with the
feature gates that release turns on by default.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Dict, List, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
RAW_DIR = os.path.join(HERE, "k8s_bootstrap_rbac")
TABLE_PATH = os.path.join(os.path.dirname(HERE), "engine", "k8s_rbac_defaults.json")

REPOSITORY = "kubernetes/kubernetes"
DIRECTORY = "plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata"
FILES = ("cluster-role-bindings.yaml", "controller-role-bindings.yaml",
         "namespace-role-bindings.yaml")
#: The release tags read, oldest first. Add the next minor's ``.0`` tag here and re-run.
TAGS = ("v1.26.0", "v1.27.0", "v1.28.0", "v1.29.0", "v1.30.0", "v1.31.0", "v1.32.0",
        "v1.33.0", "v1.34.0", "v1.35.0", "v1.36.0", "v1.37.0")
_RAW_HOST = "https://raw.githubusercontent.com"
_BINDING_KINDS = ("ClusterRoleBinding", "RoleBinding")


def minor(tag: str) -> str:
    """``v1.34.0`` -> ``1.34``."""
    return ".".join(tag.lstrip("v").split(".")[:2])


def raw_path(tag: str, name: str) -> str:
    return os.path.join(RAW_DIR, tag, name)


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def rows_of(text: str) -> List[Tuple]:
    """Every (binding kind, binding namespace, binding, role kind, role, subject kind,
    subject namespace, subject) one upstream file states. Anything the file holds that is
    not a binding of a known shape is an error, never skipped: a table silently short of a
    row would report Kubernetes' own subject as a finding, and one silently long would
    hide somebody else's."""
    import yaml
    doc = yaml.safe_load(text)
    out: List[Tuple] = []
    for item in doc["items"]:
        kind = item["kind"]
        if kind not in _BINDING_KINDS:
            raise ValueError(f"not a binding: {kind}")
        meta, ref = item["metadata"], item["roleRef"]
        ns = meta.get("namespace")
        if (kind == "RoleBinding") != bool(ns):
            raise ValueError(f"{kind} {meta['name']}: unexpected namespace {ns!r}")
        for s in item.get("subjects") or []:
            if s["kind"] not in ("User", "Group", "ServiceAccount"):
                raise ValueError(f"{meta['name']}: unknown subject kind {s['kind']}")
            sns = s.get("namespace")
            if (s["kind"] == "ServiceAccount") != bool(sns):
                raise ValueError(f"{meta['name']}: unexpected subject namespace {sns!r}")
            out.append((kind, ns, meta["name"], ref["kind"], ref["name"],
                        s["kind"], sns, s["name"]))
    return out


def build() -> dict:
    """The table, from the vendored files alone."""
    seen: Dict[Tuple, List[str]] = {}
    files: Dict[str, Dict[str, str]] = {}
    for tag in TAGS:
        files[tag] = {}
        for name in FILES:
            path = raw_path(tag, name)
            files[tag][name] = sha256(path)
            with open(path, encoding="utf-8") as fh:
                for row in rows_of(fh.read()):
                    releases = seen.setdefault(row, [])
                    if minor(tag) not in releases:
                        releases.append(minor(tag))
    keys = ("binding_kind", "binding_namespace", "binding", "role_kind", "role",
            "subject_kind", "subject_namespace", "subject")
    subjects = [dict(zip(keys, row), releases=releases)
                for row, releases in sorted(seen.items(),
                                            key=lambda kv: tuple(str(v or "") for v in kv[0]))]
    return {
        "about": "The subjects Kubernetes itself puts on its bootstrap RBAC bindings. "
                 "Generated by tests/_k8s_bootstrap_rbac_refresh.py from the files under "
                 "tests/k8s_bootstrap_rbac/. Never edited by hand.",
        "source": {"repository": REPOSITORY, "directory": DIRECTORY,
                   "tags": list(TAGS), "sha256": files},
        "covers": {"first": minor(TAGS[0]), "last": minor(TAGS[-1]),
                   "releases": [minor(t) for t in TAGS]},
        "subjects": subjects,
    }


def render(table: dict) -> str:
    """One subject per line, so a release's change reads as a diff of rows."""
    head = {k: v for k, v in table.items() if k != "subjects"}
    body = json.dumps(head, indent=1, sort_keys=True)
    rows = ",\n".join("  " + json.dumps(s, sort_keys=True) for s in table["subjects"])
    return body[:-2] + ',\n "subjects": [\n' + rows + "\n ]\n}\n"


def fetch() -> None:
    import urllib.request
    for tag in TAGS:
        os.makedirs(os.path.join(RAW_DIR, tag), exist_ok=True)
        for name in FILES:
            url = f"{_RAW_HOST}/{REPOSITORY}/{tag}/{DIRECTORY}/{name}"
            req = urllib.request.Request(url, headers={"User-Agent": "bootstrap-rbac-refresh"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read()
            with open(raw_path(tag, name), "wb") as fh:
                fh.write(data)
            print(f"[ OK ] {tag} {name}: {len(data)} bytes")


def main(argv: List[str]) -> int:
    if "--build" not in argv:
        fetch()
    table = build()
    with open(TABLE_PATH, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render(table))
    print(f"[ OK ] {len(table['subjects'])} shipped subjects over Kubernetes "
          f"{table['covers']['first']} to {table['covers']['last']} -> "
          f"{os.path.relpath(TABLE_PATH)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
