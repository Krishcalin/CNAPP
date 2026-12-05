#!/usr/bin/env python3
"""k8s_rbac_defaults.py — which RBAC grants are Kubernetes' own.

The API server creates a fixed set of bindings at start-up and reconciles them. The RBAC
checks leave those grants unreported, because an operator did not make them and cannot
remove them. What they must not do is take a binding's word for it. The label
``kubernetes.io/bootstrapping: rbac-defaults`` is metadata anyone may write, and a
``system:`` name is a string anyone may put in a subject: both let a user added to the
built-in ``cluster-admin`` binding, and ``system:backdoor`` holding cluster-admin, pass
(adversarial review 2026-11-22, K-1 and K-4).

So the exemption is a table of facts, not a pattern. ``k8s_rbac_defaults.json`` holds every
(binding, role, subject) Kubernetes ships, read from the Kubernetes repository's own
bootstrap policy at each release tag it names (the file records the repository, the
directory, the tags and a sha256 of every file read; ``tests/_k8s_bootstrap_rbac_refresh.py``
builds it). A subject is Kubernetes' own only when the binding's kind, namespace and name,
the role it refers to, and the subject's kind, namespace and name all equal one row.
Everything else is judged like any other grant:

  * another subject on a built-in binding;
  * a binding that reuses a built-in name for another role;
  * a ``system:`` name the table does not hold, on any binding;
  * a subject Kubernetes ships, named on a binding Kubernetes does not ship it on.

NEVER FALSE-CLEAN. The table is the union over the releases it covers (``COVERS``). A
cluster newer than the last one may ship a binding the table has not got: that is reported
as a finding, never passed. A distribution's own additions (a managed service's or
OpenShift's component bindings) are not Kubernetes' and are not in the table, so they are
judged too. A table that cannot be read stops the import: there is no fallback to the
label or the prefix.

What the table does not establish: that a built-in ROLE still holds the rules Kubernetes
gave it. A shipped subject on a shipped binding is exempt whatever its role now grants.

Pure but for reading its own data file once, at import.
"""
from __future__ import annotations

import json
import os
from typing import FrozenSet, List, Mapping, Optional, Tuple

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "k8s_rbac_defaults.json")
_FIELDS = ("binding_kind", "binding_namespace", "binding", "role_kind", "role",
           "subject_kind", "subject_namespace", "subject")


def _load(path: str = _PATH) -> Tuple[FrozenSet[tuple], dict]:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    rows = set()
    for s in doc["subjects"]:
        row = tuple(s[f] for f in _FIELDS)
        if not all(isinstance(v, str) and v or v is None for v in row) \
                or row[0] not in ("ClusterRoleBinding", "RoleBinding") or not s["releases"]:
            raise ValueError(f"k8s_rbac_defaults.json: malformed row {s!r}")
        rows.add(row)
    if not rows:
        raise ValueError("k8s_rbac_defaults.json holds no subject")
    return frozenset(rows), {"source": doc["source"], "covers": doc["covers"]}


#: Every (binding kind, binding namespace, binding, role kind, role, subject kind, subject
#: namespace, subject) Kubernetes ships, and where the table came from.
SHIPPED, PROVENANCE = _load()
#: The releases the table was read from, for a message or a caveat.
COVERS = (f"Kubernetes {PROVENANCE['covers']['first']} to "
          f"{PROVENANCE['covers']['last']}")

#: Why a grant an operator-made binding gives a system namespace's service account (or
#: that namespace's service-account group) is neither failed nor passed (adversarial
#: review 2026-11-22, K-3; the owner's decision of 2026-11-29). One text, so the
#: Kubernetes checks and the EKS path in the AWS scanner say the same thing.
SYSTEM_ACCOUNT_WHY = (
    "This is not reported as a failure. A component installed into a system namespace "
    "(kube-system, kube-public, kube-node-lease) is expected to hold grants, and the scan "
    "cannot tell a component from a grant an operator made. Kubernetes itself does not "
    f"ship this grant ({COVERS}), so somebody installed it: confirm "
    "that the binding belongs to a component you run.")


def _text(value) -> Optional[str]:
    """A stated string, or None. Anything else (a number, a list, an unresolved IaC
    value) equals no row."""
    return value if isinstance(value, str) and value else None


def is_shipped(binding: Mapping, subject: Mapping, cluster_scope: bool) -> bool:
    """Is this subject, on this binding, exactly a grant Kubernetes ships? ``cluster_scope``
    says the binding is a ClusterRoleBinding. Compared as stated: a ServiceAccount subject
    that omits its namespace is not completed from the binding's, since Kubernetes states
    it on every one it ships."""
    if not isinstance(binding, Mapping) or not isinstance(subject, Mapping):
        return False
    meta = binding.get("metadata")
    ref = binding.get("roleRef")
    if not isinstance(meta, Mapping) or not isinstance(ref, Mapping):
        return False
    kind = subject.get("kind")
    sns = subject.get("namespace")
    if kind != "ServiceAccount" and sns:
        return False                # a namespaced user or group is nothing Kubernetes ships
    row = ("ClusterRoleBinding" if cluster_scope else "RoleBinding",
           None if cluster_scope else _text(meta.get("namespace")),
           _text(meta.get("name")), _text(ref.get("kind")), _text(ref.get("name")),
           _text(kind), _text(sns), _text(subject.get("name")))
    return row in SHIPPED


def operator_grants(bindings: Optional[List[dict]], cluster_scope: bool) -> List[dict]:
    """The bindings with every grant Kubernetes ships removed: what is left is what somebody
    else granted. A binding all of whose subjects are shipped is dropped; one with a subject
    added keeps only that subject; one Kubernetes does not ship is returned as it is. The
    bootstrap label is not read."""
    out: List[dict] = []
    for b in bindings or []:
        subjects = b.get("subjects") or []
        kept = [s for s in subjects if not is_shipped(b, s, cluster_scope)]
        if len(kept) == len(subjects):
            out.append(b)
        elif kept:
            out.append({**b, "subjects": kept})
    return out
