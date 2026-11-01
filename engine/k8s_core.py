#!/usr/bin/env python3
"""k8s_core.py — Kubernetes posture logic that holds on any cluster (Phase 1, Kubernetes
slice 1, of docs/MULTICLOUD_ROADMAP.md).

RBAC effective privilege, ServiceAccount token automount, pod escape primitives, Pod
Security Admission, NetworkPolicy default-deny and the system namespaces: nothing here
knows which cloud, if any, runs the cluster. It moved out of ``aws_kube`` verbatim, and
``aws_kube`` re-exports it, so EKS results are unchanged and a generic or AKS cluster gets
the same verdicts from the same code.

What stays in ``aws_kube`` is EKS: access entries and their policy tiers, the bearer
token, IRSA trust, reachability from ``describe_cluster``, and the transport.

READ-ONLY, as before: effective RBAC is computed from listed objects, never by asking the
API server (``SelfSubjectAccessReview`` and its kin are creates).

Pure: no SDK, no I/O, no provider vocabulary.
"""
from __future__ import annotations

from typing import List, Optional, Set, Tuple

# K8s built-in groups that must never carry real privilege via a binding.
ANON_GROUPS = frozenset({"system:anonymous", "system:unauthenticated", "system:authenticated"})
# RBAC verbs that grant privilege ESCALATION even without wildcard admin.
PRIVESC_VERBS = frozenset({"escalate", "bind", "impersonate"})


# ── RBAC effective-privilege evaluator (KIEM + KSPM-01/02/03) ─────────────────
def _rules_full_admin(rules: List[dict]) -> bool:
    """True if any rule grants ``*`` apiGroups AND ``*`` resources AND ``*`` verbs
    (the built-in ``cluster-admin`` shape)."""
    for r in rules or []:
        if ("*" in (r.get("apiGroups") or []) and "*" in (r.get("resources") or [])
                and "*" in (r.get("verbs") or [])):
            return True
    return False


def _rules_wildcard(rules: List[dict]) -> bool:
    """True if any rule uses ``*`` in ANY dimension (over-broad, CIS 4.1.3)."""
    for r in rules or []:
        if ("*" in (r.get("apiGroups") or []) or "*" in (r.get("resources") or [])
                or "*" in (r.get("verbs") or [])):
            return True
    return False


def _rules_privesc_verbs(rules: List[dict]) -> Set[str]:
    verbs: Set[str] = set()
    for r in rules or []:
        verbs |= set(r.get("verbs") or [])
    return verbs & PRIVESC_VERBS


def _rules_read_secrets(rules: List[dict]) -> bool:
    for r in rules or []:
        groups = set(r.get("apiGroups") or [])
        res = set(r.get("resources") or [])
        verbs = set(r.get("verbs") or [])
        if ("" in groups or "*" in groups) and ("secrets" in res or "*" in res) \
                and (verbs & {"get", "list", "watch", "*"}):
            return True
    return False


def _subject_key(s: dict) -> Tuple[str, Optional[str], str]:
    return (s.get("kind", ""), s.get("namespace"), s.get("name", ""))


def evaluate_rbac(clusterroles: List[dict], clusterrolebindings: List[dict],
                  roles: Optional[List[dict]] = None,
                  rolebindings: Optional[List[dict]] = None) -> dict:
    """Fold RBAC objects into effective privilege. Returns findings (anonymous /
    wildcard / cluster-admin bindings) for KSPM-01/02/03 AND subject-capability sets
    for the KIEM graph. RBAC is additive/allow-only, so a subject's effective power is
    the UNION over every binding. Only a ClusterRoleBinding to an admin ClusterRole is
    CLUSTER-scope admin; a RoleBinding is namespace-scoped."""
    cr_rules = {(cr.get("metadata") or {}).get("name"): (cr.get("rules") or [])
                for cr in clusterroles or []}
    role_rules = {((r.get("metadata") or {}).get("namespace"),
                   (r.get("metadata") or {}).get("name")): (r.get("rules") or [])
                  for r in roles or []}

    def _rules_for_ref(ref: dict, binding_ns: Optional[str]) -> Tuple[List[dict], str]:
        name = ref.get("name", "")
        if ref.get("kind") == "ClusterRole":
            return cr_rules.get(name, []), name
        return role_rules.get((binding_ns, name), []), name

    anonymous: List[dict] = []
    wildcard: List[dict] = []
    cluster_admin: List[dict] = []
    cluster_admin_subjects: Set[tuple] = set()
    namespace_admin_subjects: Set[tuple] = set()
    secret_subjects: Set[tuple] = set()
    privesc_subjects: Set[tuple] = set()

    def _scan(bindings, cluster_scope: bool):
        for b in bindings or []:
            meta = b.get("metadata") or {}
            ns = meta.get("namespace")
            rules, refname = _rules_for_ref(b.get("roleRef") or {}, ns)
            is_admin = refname == "cluster-admin" or _rules_full_admin(rules)
            is_wild = _rules_wildcard(rules)
            privesc = _rules_privesc_verbs(rules)
            secrets = _rules_read_secrets(rules)
            scope = "cluster" if cluster_scope else f"namespace:{ns}"
            for s in b.get("subjects") or []:
                key = _subject_key(s)
                # system:anonymous is a USER (not a Group) in K8s; system:unauthenticated/
                # authenticated are Groups. Match the name regardless of kind so the canonical
                # `--user=system:anonymous` cluster-admin anti-pattern is caught (it would
                # otherwise slip past both KSPM-01 and the KSPM-03 system:* controller skip).
                if s.get("name") in ANON_GROUPS:
                    anonymous.append({"binding": meta.get("name"), "scope": scope,
                                      "role": refname, "subject": s, "admin": is_admin})
                if is_admin:
                    (cluster_admin_subjects if cluster_scope
                     else namespace_admin_subjects).add(key)
                    if cluster_scope:
                        cluster_admin.append({"binding": meta.get("name"),
                                              "role": refname, "subject": s})
                elif is_wild:
                    wildcard.append({"binding": meta.get("name"), "scope": scope,
                                     "role": refname, "subject": s})
                if secrets:
                    secret_subjects.add(key)
                if privesc:
                    privesc_subjects.add(key)

    _scan(clusterrolebindings, cluster_scope=True)
    _scan(rolebindings, cluster_scope=False)
    return {
        "anonymous": anonymous, "wildcard": wildcard, "cluster_admin": cluster_admin,
        "cluster_admin_subjects": cluster_admin_subjects,
        "namespace_admin_subjects": namespace_admin_subjects,
        "secret_subjects": secret_subjects, "privesc_subjects": privesc_subjects,
    }


# ── ServiceAccount / Pod / PSA / NetworkPolicy classifiers (KSPM-04..07) ─────
def sa_automounts_token(sa_obj: dict) -> bool:
    """A ServiceAccount auto-mounts its token unless it explicitly opts out
    (``automountServiceAccountToken: false``). CIS 4.1.5/4.1.6."""
    return sa_obj.get("automountServiceAccountToken") is not False


def pod_service_account(pod: dict) -> str:
    spec = pod.get("spec") or {}
    return spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"


def pod_security_findings(pod: dict, dangerous_caps: Set[str]) -> List[str]:
    """Pod-level escape primitives (CIS 4.2.x) — privileged / host-namespace / hostPath /
    dangerous caps / allowPrivilegeEscalation. ``dangerous_caps`` is the caller's table
    (the AWS scanner passes its ECS one, so the two container surfaces stay consistent)."""
    spec = pod.get("spec") or {}
    issues: List[str] = []
    for host in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(host):
            issues.append(host)
    for v in spec.get("volumes") or []:
        hp = v.get("hostPath")
        if hp:
            issues.append(f"hostPath:{hp.get('path') or '?'}")
    # ALL container forms — an initContainer or ephemeralContainer running privileged / with a
    # dangerous cap can escape to the node just as a main container can (a common bootstrap trap).
    all_containers = ((spec.get("containers") or []) + (spec.get("initContainers") or [])
                      + (spec.get("ephemeralContainers") or []))
    for c in all_containers:
        cname = c.get("name", "?")
        sc = c.get("securityContext") or {}
        if sc.get("privileged"):
            issues.append(f"privileged:{cname}")
        if sc.get("allowPrivilegeEscalation") is True:
            issues.append(f"allowPrivEsc:{cname}")
        add = set(((sc.get("capabilities") or {}).get("add")) or [])
        risky = {cap.replace("CAP_", "") for cap in add} & dangerous_caps
        if risky:
            issues.append(f"caps:{cname}:{sorted(risky)}")
    return issues


def psa_enforce_level(ns_obj: dict) -> Optional[str]:
    """Pod Security Admission ENFORCE level from the namespace label (CIS 4.2/5.2).
    None = no namespace-level enforce label (the cluster-wide default is not readable
    here, so report INFO not FAIL)."""
    return ((ns_obj.get("metadata") or {}).get("labels") or {}).get(
        "pod-security.kubernetes.io/enforce")


def namespace_has_default_deny(netpols: List[dict], namespace: str) -> bool:
    """A namespace has default-deny iff its all-pods (``podSelector == {}``) no-allow-rule
    NetworkPolicies together cover BOTH directions. The single-policy form (policyTypes
    ⊇ {Ingress,Egress}) and the officially-documented TWO-policy form (a separate deny-ingress
    + deny-egress) are equivalent — so aggregate ``policyTypes`` across all such policies.
    CIS 4.3.2/5.3.x."""
    covered: Set[str] = set()
    for np in netpols or []:
        if ((np.get("metadata") or {}).get("namespace")) != namespace:
            continue
        spec = np.get("spec") or {}
        if spec.get("podSelector") == {} and not spec.get("ingress") and not spec.get("egress"):
            covered |= set(spec.get("policyTypes") or [])
    return {"Ingress", "Egress"} <= covered


def is_system_namespace(ns: Optional[str]) -> bool:
    """kube-system / kube-public / kube-node-lease and any kube-* — excluded from
    PSA / NetworkPolicy / pod FAILs (operator can't harden the managed control plane)."""
    return bool(ns) and (ns in ("kube-system", "kube-public", "kube-node-lease")
                         or str(ns).startswith("kube-"))
