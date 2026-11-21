#!/usr/bin/env python3
"""k8s_adapters.py: what is specific to one Kubernetes distribution (Phase 2, the
Kubernetes adapters; docs/MULTICLOUD_ROADMAP.md section 6.5).

A distribution is claimed only on positive evidence, and a distribution-specific check
runs only on a cluster that gave it. Three things live here, all pure:

* **OpenShift security context constraints.** OpenShift decides what a pod may do with
  SCCs, not only with Pod Security. An SCC that allows a privileged container, the
  host's namespaces or any user id is safe while few can use it and is a cluster-wide
  hole when everyone can. ``scc_rows`` reports the dangerous ones that a broad group
  can use, through the SCC's own ``groups`` or through RBAC (the ``use`` verb).
  The field names are OpenShift's own (``security.openshift.io/v1``, read from the
  openshift/api type definitions): ``allowPrivilegedContainer``, ``allowHostNetwork``,
  ``allowHostPID``, ``allowHostIPC``, ``allowHostDirVolumePlugin``, ``volumes`` (``*``
  is every volume type), ``allowedCapabilities`` (``*`` is every capability),
  ``runAsUser.type`` (``RunAsAny``), ``groups`` and ``users``.

* **Rancher.** A cluster Rancher manages runs Rancher's cluster agent, a Deployment
  named ``cattle-cluster-agent`` in the ``cattle-system`` namespace (rancher/rancher's
  own agent template). Rancher is not a distribution: it is who else administers the
  cluster. That is said, never scored.

* **What the evidence was.** ``distro_evidence`` returns the distribution WITH the
  marker that claimed it, so a claim can always be traced to what the API said.

Not here, and why: OKE and ACK are not claimed. The evidence that identifies them is on
the Node objects, and the reader role does not list nodes (tests/test_k8s_plugin.py pins
that). They stay ``generic`` until a cloud-side join names them.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

Row = Tuple[str, str, str]            # (status, resource, message)

SCC_GROUP = "security.openshift.io"
SCC_RESOURCE = "securitycontextconstraints"

#: Groups that are everyone, or every workload: an SCC they may use is one any pod may use.
BROAD_GROUPS = ("system:authenticated", "system:unauthenticated", "system:serviceaccounts")

#: (marker in gitVersion, distribution). Each is a build suffix the distribution writes.
VERSION_MARKERS = (("+k3s", "k3s"), ("+rke2", "rke2"), ("-eks-", "eks"), ("-gke.", "gke"))
#: API groups only that distribution serves.
GROUP_MARKERS = (("config.openshift.io", "openshift"), (SCC_GROUP, "openshift"))

RANCHER_NAMESPACE = "cattle-system"
RANCHER_AGENT = "cattle-cluster-agent"


def distro_evidence(git_version: str, api_groups) -> Tuple[str, str]:
    """``(distribution, the evidence)``. ``generic`` with no evidence when nothing the
    API server said identifies one: distribution-specific checks then do not run."""
    v = str(git_version or "")
    for marker, distro in VERSION_MARKERS:
        if marker in v:
            return distro, f"the version string {v} carries {marker}"
    groups = set(api_groups or ())
    for group, distro in GROUP_MARKERS:
        if group in groups:
            return distro, f"the API server serves the {group} API group"
    return "generic", ""


def rancher_agent(pods: Optional[Iterable[Mapping]]) -> Optional[str]:
    """The name of a running Rancher cluster-agent pod, or None. Positive evidence only:
    a pod of the ``cattle-cluster-agent`` Deployment in ``cattle-system``. ``None`` means
    no such pod was seen, which is not proof that Rancher does not manage the cluster."""
    for p in pods or ():
        meta = (p.get("metadata") or {}) if isinstance(p, Mapping) else {}
        name = str(meta.get("name") or "")
        if meta.get("namespace") == RANCHER_NAMESPACE and (
                name == RANCHER_AGENT or name.startswith(RANCHER_AGENT + "-")):
            return name
    return None


# ── OpenShift security context constraints ──────────────────────────────────────────
def scc_powers(scc: Mapping) -> Dict[str, List[str]]:
    """What an SCC allows beyond an ordinary pod, by class. Empty when nothing."""
    out: Dict[str, List[str]] = {}
    if scc.get("allowPrivilegedContainer") is True:
        out["privileged"] = ["privileged containers"]
    host = [label for key, label in (
        ("allowHostNetwork", "the host network"), ("allowHostPID", "the host PID namespace"),
        ("allowHostIPC", "the host IPC namespace"),
        ("allowHostDirVolumePlugin", "host directories as volumes")) if scc.get(key) is True]
    if "*" in [str(v) for v in scc.get("volumes") or ()]:
        host.append("every volume type")
    if "*" in [str(c) for c in scc.get("allowedCapabilities") or ()]:
        host.append("every Linux capability")
    if host:
        out["host"] = host
    if str((scc.get("runAsUser") or {}).get("type") or "") == "RunAsAny":
        out["root"] = ["any user id, root included"]
    return out


def _broad(name: str) -> Optional[str]:
    """What a group or user name admits when it is broad, else None. Narrower populations
    of "everyone" count: OpenShift's ``system:authenticated:oauth`` is every user who
    signed in with an OAuth token, and ``system:anonymous`` is every request with no
    credential (quality review 2026-11-20: only three exact names were recognised)."""
    if name == "system:authenticated":
        return "every authenticated identity"
    if name.startswith("system:authenticated:"):
        return f"every identity authenticated as {name.rsplit(':', 1)[1]}"
    if name in ("system:unauthenticated", "system:anonymous") or \
            name.startswith("system:unauthenticated:"):
        return "every unauthenticated request"
    if name == "system:serviceaccounts":
        return "every service account in the cluster"
    return None


def _uses(rule: Mapping, scc_name: str) -> bool:
    groups, resources = set(rule.get("apiGroups") or ()), set(rule.get("resources") or ())
    verbs, names = set(rule.get("verbs") or ()), set(rule.get("resourceNames") or ())
    return (bool(groups & {SCC_GROUP, "*"}) and bool(resources & {SCC_RESOURCE, "*"})
            and bool(verbs & {"use", "*"}) and (not names or scc_name in names))


def scc_holders(scc: Mapping, cluster_roles: Sequence[Mapping],
                cluster_role_bindings: Sequence[Mapping], roles: Sequence[Mapping],
                role_bindings: Sequence[Mapping]) -> Tuple[List[str], List[str]]:
    """Who, of the broad groups, may use this SCC: ``(cluster-wide, one namespace)``.

    Two ways to hold an SCC. Its own ``groups`` and ``users`` lists, which are
    cluster-wide; and RBAC, a rule granting ``use`` on it. A ClusterRoleBinding of such a
    rule is cluster-wide. A RoleBinding grants it for pods in that one namespace only."""
    name = str((scc.get("metadata") or {}).get("name") or "")
    wide: List[str] = []
    narrow: List[str] = []
    for g in scc.get("groups") or ():
        who = _broad(str(g))
        if who:
            wide.append(f"{who} ({g}, named on the constraint itself)")
    for u in scc.get("users") or ():
        # a user entry is one identity, except the anonymous user and "*"
        if str(u) in ("system:anonymous", "*"):
            who = "every identity" if str(u) == "*" else "every unauthenticated request"
            wide.append(f"{who} ({u}, named on the constraint itself)")
    by_cluster_role = {str((r.get("metadata") or {}).get("name") or ""): r
                       for r in cluster_roles or ()}
    by_role = {(str((r.get("metadata") or {}).get("namespace") or ""),
                str((r.get("metadata") or {}).get("name") or "")): r for r in roles or ()}

    def grants(binding: Mapping, namespace: str) -> bool:
        ref = binding.get("roleRef") or {}
        role = (by_cluster_role.get(str(ref.get("name") or "")) if ref.get("kind") == "ClusterRole"
                else by_role.get((namespace, str(ref.get("name") or ""))))
        return bool(role) and any(_uses(rule, name) for rule in role.get("rules") or ())

    def subjects(binding: Mapping) -> List[Tuple[str, str]]:
        out = []
        for s in binding.get("subjects") or ():
            name = str(s.get("name") or "")
            # a broad Group, or the anonymous User (any other named user is one identity)
            ok = s.get("kind") == "Group" or (s.get("kind") == "User"
                                              and name == "system:anonymous")
            who = _broad(name) if ok else None
            if who:
                out.append((who, name))
        return out

    for b in cluster_role_bindings or ():
        bname = str((b.get("metadata") or {}).get("name") or "")
        if grants(b, ""):
            wide += [f"{who} ({grp}, through ClusterRoleBinding {bname})" for who, grp in subjects(b)]
    for b in role_bindings or ():
        meta = b.get("metadata") or {}
        ns, bname = str(meta.get("namespace") or ""), str(meta.get("name") or "")
        if grants(b, ns):
            narrow += [f"{who} ({grp}, for pods in namespace {ns}, through RoleBinding {bname})"
                       for who, grp in subjects(b)]
    return sorted(set(wide)), sorted(set(narrow))


#: check id -> (the class of power it reports, what it is called in a message)
SCC_CHECKS = {
    "K8S-OCP-01": ("privileged", "privileged containers"),
    "K8S-OCP-02": ("host", "host access"),
    "K8S-OCP-03": ("root", "running as any user"),
}


def scc_rows(check_id: str, sccs: Sequence[Mapping], cluster_roles, cluster_role_bindings,
             roles, role_bindings, *, obj_id, cluster_id: str) -> List[Row]:
    """One row per SCC that allows this class of power and that a broad group may use:
    FAIL when the grant is cluster-wide, WARN when it is one namespace's. A PASS says how
    many constraints allow the power and that none of them is broadly held."""
    cls, what = SCC_CHECKS[check_id]
    rows: List[Row] = []
    dangerous = 0
    for scc in sorted(sccs or (), key=lambda s: str((s.get("metadata") or {}).get("name") or "")):
        powers = scc_powers(scc).get(cls)
        if not powers:
            continue
        dangerous += 1
        meta = scc.get("metadata") or {}
        wide, narrow = scc_holders(scc, cluster_roles, cluster_role_bindings, roles, role_bindings)
        allows = ", ".join(powers)
        rid = obj_id("SecurityContextConstraints", {"name": meta.get("name")})
        if wide:
            rows.append(("FAIL", rid, f"{meta.get('name')} allows {allows} and can be used by "
                                      f"{'; '.join(wide)}"))
        elif narrow:
            rows.append(("WARN", rid, f"{meta.get('name')} allows {allows} and can be used by "
                                      f"{'; '.join(narrow)}"))
    if rows:
        return rows
    if not sccs:
        return [("INFO", cluster_id, "The cluster returned no security context constraints, "
                                     "which no OpenShift cluster does: not evaluated")]
    return [("PASS", cluster_id, f"{dangerous} security context constraint(s) allow {what}; "
                                 f"none can be used by everyone or by every service account")]
