#!/usr/bin/env python3
"""k8s_cis.py — the CIS Kubernetes Benchmark, numbered, and where each recommendation can
be decided (Phase 1, Kubernetes slice 2, of docs/MULTICLOUD_ROADMAP.md; roadmap §6.5).

THE EDITION, AND WHY IT IS 2.0. CIS lists Kubernetes 2.1.0 as current, and its PDF is
behind CIS WorkBench registration, so its numbering cannot be checked here. What can be
checked is kube-bench's ``cfg/cis-2.0`` (github.com/aquasecurity/kube-bench), a public,
machine-readable copy of the 2.0 control list: 131 recommendations, read on 2026-11-01.
Every number below was taken from it, and the framework is registered as 2.0. When the
2.1.0 document is available, this table is what gets re-verified (the roadmap records it).

ON THE SOURCE DOCUMENT. As for the other CIS mappings (``aws_cis_al2``), the benchmark is
not redistributed: what is cited is the recommendation NUMBER, and every description here
is this project's own.

WHERE EACH CAN BE DECIDED (§6.5: "each control declares where it can be determined").
Sections 1 to 4 are control-plane, etcd and node configuration: files on the nodes and
process flags, which the Kubernetes API does not show. The worker-node ones (4.1 and 4.2)
are decided from what the in-cluster runner reads on each node (``engine/k8s_node_cis``
and ``engine/k8s_runner_checks``, AccuKnox parity P2.4); 4.3.1 and sections 1 to 3 (the
control plane, which the runner does not scan) still wait. Section 5 is policy, most of it
readable through the API; the few that are not say why in ``NOT_FROM_API``. ``engine/k8s_checks`` decides the rest, and
``tests/test_k8s_cis.py`` holds the two together: every API-decidable recommendation has a
check, and every check cites one.

Pure: no I/O.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

FRAMEWORK = "CIS-K8S"
VERSION = "2.0"
SOURCE = "kube-bench cfg/cis-2.0 (github.com/aquasecurity/kube-bench), read 2026-11-01"

#: (group, what it covers in this project's words, how many recommendations it holds)
GROUPS: Tuple[Tuple[str, str, int], ...] = (
    ("1.1", "control-plane node files: ownership and permissions", 21),
    ("1.2", "API server flags", 30),
    ("1.3", "controller manager flags", 7),
    ("1.4", "scheduler flags", 2),
    ("2", "etcd", 7),
    ("3.1", "control-plane authentication and authorization", 3),
    ("3.2", "control-plane audit logging", 2),
    ("4.1", "worker node files: ownership and permissions", 10),
    ("4.2", "kubelet configuration", 14),
    ("4.3", "kube-proxy", 1),
    ("5.1", "RBAC and service accounts", 13),
    ("5.2", "pod security", 12),
    ("5.3", "network policy", 2),
    ("5.4", "secrets handling", 2),
    ("5.5", "admission control for images", 1),
    ("5.6", "general workload policy", 4),
)


def recommendations() -> List[str]:
    """Every recommendation number, in order."""
    return [f"{g}.{i}" for g, _what, n in GROUPS for i in range(1, n + 1)]


#: Section 5 recommendations the Kubernetes API cannot decide, and why.
NOT_FROM_API: Dict[str, str] = {
    "5.1.7": "membership of the system:masters group comes from client certificates, "
             "which the API does not list",
    "5.3.1": "whether the CNI enforces NetworkPolicy is a property of the network "
             "plugin, not of any API object",
    "5.4.2": "whether secrets are kept in an external store is a design review",
    "5.5.1": "image provenance admission is API server configuration (a flag and a file "
             "on the control plane)",
    "5.6.1": "whether namespaces draw the right administrative boundaries is a design "
             "review",
    "5.6.3": "applying a security context is judged per workload; K8S-POD-* check the "
             "settings it would carry",
}


def where(number: str) -> str:
    """``api`` (a check decides it), ``node`` (the collector would), or ``manual``."""
    if not number.startswith("5."):
        return "node"
    return "manual" if number in NOT_FROM_API else "api"


def api_decidable() -> List[str]:
    return [n for n in recommendations() if where(n) == "api"]
