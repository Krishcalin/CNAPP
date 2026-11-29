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
#: Sub-populations of "everyone" a distribution adds. OpenShift puts every user who signed
#: in with an OAuth token in ``system:authenticated:oauth``: a binding to it reaches every
#: logged-in user, exactly as one to ``system:authenticated`` does.
_EVERYONE_PREFIXES = ("system:authenticated:", "system:unauthenticated:")


def is_everyone(name) -> bool:
    """Is this subject name everyone, or everyone who authenticated some way? The three
    anonymous/authenticated names, and any narrower population of them. Treating every
    other ``system:`` name as a Kubernetes component let cluster-admin bound to
    ``system:authenticated:oauth`` pass every RBAC check (quality review 2026-11-20)."""
    n = str(name or "")
    return n in ANON_GROUPS or n.startswith(_EVERYONE_PREFIXES)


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
                or "*" in (r.get("verbs") or [])
                or any(str(x).startswith("*/") for x in (r.get("resources") or []))):
            return True         # "*/proxy" is every resource's proxy: a wildcard too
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
                and (verbs & {"get", "list", "watch", "*"}) \
                and not ("secrets" in res and "*" not in res and r.get("resourceNames")):
            return True         # a rule that names its Secrets is not "reads Secrets"
    return False


def _subject_key(s: dict) -> Tuple[str, Optional[str], str]:
    return (s.get("kind", ""), s.get("namespace"), s.get("name", ""))


def effective_subject(s: dict, binding_ns: Optional[str], cluster_scope: bool) -> dict:
    """The subject as the RBAC authorizer reads it. A ``ServiceAccount`` subject of a
    RoleBinding that omits ``namespace`` means the BINDING's namespace (the API server's
    ``appliesToUser`` defaults it so); a ClusterRoleBinding must name it, so nothing is
    defaulted there. Keying such a subject on namespace None made the account's pods look
    unprivileged: K8S-KIEM-02 missed them and K8S-KIEM-01 labelled the account without
    its namespace (found beside P0.11)."""
    if (not cluster_scope and binding_ns and s.get("kind") == "ServiceAccount"
            and not s.get("namespace")):
        return {**s, "namespace": binding_ns}
    return s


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
                s = effective_subject(s, ns, cluster_scope)
                key = _subject_key(s)
                # system:anonymous is a USER (not a Group) in K8s; system:unauthenticated/
                # authenticated are Groups. Match the name regardless of kind so the canonical
                # `--user=system:anonymous` cluster-admin anti-pattern is caught (it would
                # otherwise slip past both KSPM-01 and the KSPM-03 system:* controller skip).
                if is_everyone(s.get("name")):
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
    """kube-system / kube-public / kube-node-lease: excluded from PSA / NetworkPolicy /
    pod FAILs (an operator cannot harden the managed control plane).

    Only those three. Any ``kube-`` prefix used to count, so a namespace an operator
    named ``kube-monitoring`` was skipped by every pod, PSA and NetworkPolicy check: a
    privileged hostPath pod in it left K8S-POD-01 a PASS (adversarial review
    2026-11-22). A namespace somebody created is somebody's to harden."""
    return ns in ("kube-system", "kube-public", "kube-node-lease")


# ── Kubernetes slice 2: the generic checks' primitives ───────────────────────
CONTAINER_FIELDS = ("containers", "initContainers", "ephemeralContainers")
#: The one capability Pod Security's restricted profile lets a container add.
_ALLOWED_ADD = frozenset({"NET_BIND_SERVICE"})


def all_containers(pod: dict) -> List[dict]:
    """Every container a pod runs: init and ephemeral ones escape to the node as well as
    main ones do."""
    spec = pod.get("spec") or {}
    out: List[dict] = []
    for f in CONTAINER_FIELDS:
        out += list(spec.get(f) or [])
    return out


def _caps(sc: dict, key: str) -> Set[str]:
    return {str(c).upper().replace("CAP_", "") for c in
            ((sc.get("capabilities") or {}).get(key) or [])}


def pod_primitives(pod: dict) -> dict:
    """What a pod's spec allows, one entry per Pod Security primitive: the containers
    (or volumes) that allow it, or a bool for pod-wide settings. Read from the spec only;
    nothing here knows what admission would have done with it."""
    spec = pod.get("spec") or {}
    psc = spec.get("securityContext") or {}
    out = {"host_pid": bool(spec.get("hostPID")), "host_ipc": bool(spec.get("hostIPC")),
           "host_network": bool(spec.get("hostNetwork")),
           "host_path": sorted(str((v.get("hostPath") or {}).get("path") or "?")
                               for v in spec.get("volumes") or [] if v.get("hostPath")),
           "privileged": [], "privilege_escalation": [], "root": [], "net_raw": [],
           "capabilities": [], "host_process": [], "host_port": [], "seccomp": []}
    pod_host_process = (psc.get("windowsOptions") or {}).get("hostProcess") is True
    pod_seccomp = (psc.get("seccompProfile") or {}).get("type")
    for c in all_containers(pod):
        name = str(c.get("name") or "?")
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            out["privileged"].append(name)
        if sc.get("allowPrivilegeEscalation") is True:
            out["privilege_escalation"].append(name)
        non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot")) is True
        uid = sc.get("runAsUser", psc.get("runAsUser"))
        if not non_root and not (isinstance(uid, int) and uid > 0):
            out["root"].append(name)
        added, dropped = _caps(sc, "add"), _caps(sc, "drop")
        if "NET_RAW" in added or not ({"ALL", "NET_RAW"} & dropped):
            out["net_raw"].append(name)
        extra = sorted(added - _ALLOWED_ADD)
        if extra:
            out["capabilities"].append(f"{name}:{','.join(extra)}")
        if (sc.get("windowsOptions") or {}).get("hostProcess", pod_host_process) is True:
            out["host_process"].append(name)
        if any((p or {}).get("hostPort") for p in c.get("ports") or []):
            out["host_port"].append(name)
        kind = (sc.get("seccompProfile") or {}).get("type") or pod_seccomp
        if kind not in ("RuntimeDefault", "Localhost"):
            out["seccomp"].append(name)
    return out


def secret_env_refs(pod: dict) -> List[str]:
    """``container:secret`` for every Secret a container takes as environment variables
    rather than as a mounted file. Read from the pod spec; no Secret is read."""
    out: List[str] = []
    for c in all_containers(pod):
        name = str(c.get("name") or "?")
        for e in c.get("env") or []:
            ref = ((e or {}).get("valueFrom") or {}).get("secretKeyRef") or {}
            if ref.get("name"):
                out.append(f"{name}:{ref['name']}")
        for e in c.get("envFrom") or []:
            ref = (e or {}).get("secretRef") or {}
            if ref.get("name"):
                out.append(f"{name}:{ref['name']}")
    return sorted(set(out))


def namespace_has_network_policy(netpols: List[dict], namespace: str) -> bool:
    """Any NetworkPolicy at all in the namespace (CIS asks for this much; default-deny is
    ``namespace_has_default_deny``)."""
    return any(((np.get("metadata") or {}).get("namespace")) == namespace for np in netpols or [])


# ── who may do what: one rule evaluator for every RBAC primitive ─────────────
def _matches(values, want: str) -> bool:
    vals = set(values or [])
    return "*" in vals or want in vals


def rule_grants(rule: dict, verbs: Set[str], group: str, resource: str) -> bool:
    """Does one RBAC rule grant any of ``verbs`` on ``group``/``resource``? ``resource``
    may name a subresource (``nodes/proxy``).

    ``resourceNames`` narrow a rule to named objects. For most resources the verb is
    still granted, so they do not stop a match. Secrets are the exception: a rule that
    names the Secrets it may read is the least-privilege form K8S-RBAC-03's own
    remediation creates, and reading it as "can read Secrets" failed three HIGH checks
    on the fix (quality review 2026-11-20, #50).

    A subresource is also granted by ``*/<subresource>`` (``*/proxy`` grants
    ``nodes/proxy``); that form passed every check (#53). ``<resource>/*`` is still
    matched as before: whether Kubernetes treats it as a wildcard could not be checked
    against its source here, and matching it can only report more, never less."""
    if not _matches(rule.get("apiGroups"), group):
        return False
    res = set(rule.get("resources") or [])
    top, _, sub = resource.partition("/")
    if not ("*" in res or resource in res
            or (sub and (f"{top}/*" in res or f"*/{sub}" in res))):
        return False
    if top == "secrets" and not sub and rule.get("resourceNames"):
        return False
    rv = set(rule.get("verbs") or [])
    return "*" in rv or bool(rv & verbs)


def subjects_granted(clusterroles: List[dict], clusterrolebindings: List[dict],
                     roles: Optional[List[dict]], rolebindings: Optional[List[dict]],
                     verbs: Set[str], group: str, resource: str) -> List[dict]:
    """Every (subject, binding, scope) that ``verbs`` on ``group``/``resource`` is granted
    to. RBAC only adds, so one matching rule in one bound role is enough. A ClusterRole
    bound by a RoleBinding grants within that namespace only."""
    cr_rules = {(cr.get("metadata") or {}).get("name"): (cr.get("rules") or [])
                for cr in clusterroles or []}
    role_rules = {((r.get("metadata") or {}).get("namespace"),
                   (r.get("metadata") or {}).get("name")): (r.get("rules") or [])
                  for r in roles or []}
    out: List[dict] = []
    for bindings, cluster_scope in ((clusterrolebindings, True), (rolebindings, False)):
        for b in bindings or []:
            meta = b.get("metadata") or {}
            ns = meta.get("namespace")
            ref = b.get("roleRef") or {}
            rules = (cr_rules.get(ref.get("name"), []) if ref.get("kind") == "ClusterRole"
                     else role_rules.get((ns, ref.get("name")), []))
            if not any(rule_grants(r, verbs, group, resource) for r in rules):
                continue
            for s in b.get("subjects") or []:
                s = effective_subject(s, ns, cluster_scope)
                out.append({"subject": s, "binding": meta.get("name"),
                            "role": ref.get("name"),
                            "scope": "cluster" if cluster_scope else f"namespace:{ns}"})
    return out


def is_rbac_default(obj: dict) -> bool:
    """A binding (or role) the API server creates and reconciles itself: an operator
    cannot remove it, so it is never a finding and never an escalation edge."""
    labels = ((obj.get("metadata") or {}).get("labels")) or {}
    return labels.get("kubernetes.io/bootstrapping") == "rbac-defaults"


def operator_bindings(bindings: Optional[List[dict]]) -> List[dict]:
    """The bindings an operator created, with Kubernetes' own ``rbac-defaults`` removed."""
    return [b for b in bindings or [] if not is_rbac_default(b)]


#: ``system:`` groups that are not components but POPULATIONS: every service account
#: (every pod's identity), every node's kubelet, every bootstrap-token holder. A grant to
#: one is a grant to each member, and an operator chose to make it.
POPULATION_GROUPS = frozenset({"system:serviceaccounts", "system:nodes",
                               "system:bootstrappers"})
#: The prefix of the per-namespace service-account groups and of a service account's own
#: user name, as the API server authenticates its token.
SA_GROUP_PREFIX = "system:serviceaccounts:"
SA_USER_PREFIX = "system:serviceaccount:"


def service_account_user(name: str) -> Optional[Tuple[str, str]]:
    """``(namespace, name)`` when a User subject names a service account
    (``system:serviceaccount:<ns>:<name>``, which RBAC matches exactly as the account),
    else None."""
    if not str(name or "").startswith(SA_USER_PREFIX):
        return None
    parts = str(name)[len(SA_USER_PREFIX):].split(":")
    return (parts[0], parts[1]) if len(parts) == 2 and all(parts) else None


def service_account_groups(namespace: str) -> Tuple[str, ...]:
    """The groups every service account in ``namespace`` belongs to when its token is
    authenticated: all service accounts, the namespace's, and every authenticated caller."""
    return ("system:serviceaccounts", f"{SA_GROUP_PREFIX}{namespace}",
            "system:authenticated")


def _named_component(s: dict) -> Optional[bool]:
    """Whether the subject's own words settle that it is, or is not, a component: a
    service account, a namespace's service-account group or an account named as a user is
    one when its namespace is a system namespace; everyone and the POPULATION groups never
    are. None for any other name."""
    name = str(s.get("name") or "")
    if s.get("kind") == "ServiceAccount":
        return is_system_namespace(s.get("namespace"))
    if is_everyone(name) or name in POPULATION_GROUPS or \
            name.startswith("system:bootstrappers:"):
        return False
    if name.startswith(SA_GROUP_PREFIX):
        return is_system_namespace(name[len(SA_GROUP_PREFIX):])
    account = service_account_user(name)
    if account is not None:
        return is_system_namespace(account[0])
    return None


def is_system_account(s: dict) -> bool:
    """Is this subject a system namespace's service accounts: an account there, one named
    as a user, or the namespace's whole group?

    This is all the generic Kubernetes checks still take for a component on the subject's
    own words. A ``system:`` NAME is not one: ``system:backdoor`` is a string anybody may
    write in a binding, and it passed as a component (adversarial review 2026-11-22, K-4).
    The users and groups Kubernetes really ships are exempt where Kubernetes ships them,
    by ``engine/k8s_rbac_defaults``, before a check sees them."""
    return bool(_named_component(s))


def is_system_subject(s: dict) -> bool:
    """A Kubernetes component, not something an operator granted: ``system:`` users and
    groups, and ServiceAccounts in the system namespaces.

    Not every ``system:`` name is a component. The anonymous and authenticated groups, the
    POPULATION groups (every service account, a namespace's service accounts, every node,
    every bootstrap token) and a service account named as a user are who an operator's
    binding reaches, so they are subjects like any other; only a population or account
    of the system namespaces stays a component (review 2026-11-09, R-21).

    Any other ``system:`` name is still taken for a component HERE. The generic checks
    and the identity graph no longer ask this: they read ``is_system_account`` over
    ``k8s_rbac_defaults.operator_grants`` (K-4). What still does is the EKS path and the
    unused-binding check."""
    named = _named_component(s)
    if named is not None:
        return named
    return str(s.get("name") or "").startswith("system:")


def is_component_admin(s: dict) -> bool:
    """May this holder of cluster-admin be left unreported as one of Kubernetes' own?
    Only a system namespace's service-account GROUP. The bindings these checks read are
    what is left once the grants Kubernetes ships are removed
    (``k8s_rbac_defaults.operator_grants``), so:

    * a ServiceAccount named in one was given cluster-admin by somebody, whatever
      namespace it lives in: ``kube-system/admin-user`` (the dashboard and Helm 2 pattern)
      was passed as a component (quality review 2026-11-20, #51);
    * a ``system:`` user or group named in one is not Kubernetes' grant either, whatever
      its name says (adversarial review 2026-11-22, K-4)."""
    if s.get("kind") == "ServiceAccount" or service_account_user(str(s.get("name") or "")):
        return False
    return is_system_account(s)


def subject_label(s: dict) -> str:
    kind, ns, name = s.get("kind") or "?", s.get("namespace"), s.get("name") or "?"
    return f"{kind}/{ns}/{name}" if ns else f"{kind}/{name}"


# ── admission: is anything enforcing policy? ─────────────────────────────────
#: Pod Security Admission levels that restrict what a pod may do.
ENFORCING_LEVELS = ("baseline", "restricted")


def _selector_matches(selector: Optional[dict], labels: dict) -> Optional[bool]:
    """A LabelSelector against labels; None when it uses an operator this does not model."""
    if not selector:
        return True
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in selector.get("matchExpressions") or []:
        key, op, vals = e.get("key"), e.get("operator"), set(e.get("values") or [])
        if op not in ("In", "NotIn", "Exists", "DoesNotExist"):
            return None
        if op == "In" and labels.get(key) not in vals:
            return False
        if op == "NotIn" and labels.get(key) in vals:
            return False
        if op == "Exists" and key not in labels:
            return False
        if op == "DoesNotExist" and key in labels:
            return False
    return True


def enforcing_webhooks(configs: List[dict]) -> List[dict]:
    """The validating webhooks that can refuse a pod: they fail closed
    (``failurePolicy: Fail``, the default when unset) and a rule covers pod creation. One
    that fails open earns no credit: when it is down, everything is admitted."""
    out: List[dict] = []
    for cfg in configs or []:
        for w in cfg.get("webhooks") or []:
            if (w.get("failurePolicy") or "Fail") != "Fail":
                continue
            # An objectSelector or matchConditions means the webhook sees only some
            # pods. Which ones cannot be decided here, and a selector that cannot be
            # evaluated is not credit (quality review 2026-11-20, #54).
            if (w.get("objectSelector") or {}).get("matchLabels") \
                    or (w.get("objectSelector") or {}).get("matchExpressions") \
                    or w.get("matchConditions"):
                continue
            for r in w.get("rules") or []:
                if str(r.get("scope") or "*") == "Cluster":
                    continue        # pods are namespaced: this rule never matches one
                if (_matches(r.get("apiGroups"), "") and _matches(r.get("resources"), "pods")
                        and _matches(r.get("operations"), "CREATE")):
                    out.append({"config": (cfg.get("metadata") or {}).get("name"),
                                "webhook": w.get("name"),
                                "namespaceSelector": w.get("namespaceSelector")})
                    break
    return out


def namespace_policy(ns: dict, webhooks: List[dict]) -> Tuple[str, str]:
    """How pod admission is controlled in one namespace: ``("enforced", why)`` when Pod
    Security enforces baseline or restricted, or a fail-closed webhook selects it;
    ``("privileged", why)`` when Pod Security is set to enforce nothing; ``("unknown",
    why)`` otherwise: the cluster-wide Pod Security default is API server configuration,
    which the API does not show, and a selector this cannot evaluate is not credit."""
    labels = ((ns.get("metadata") or {}).get("labels")) or {}
    level = labels.get("pod-security.kubernetes.io/enforce")
    if level in ENFORCING_LEVELS:
        return "enforced", f"Pod Security enforces {level}"
    covering = [w for w in webhooks if _selector_matches(w.get("namespaceSelector"), labels)]
    if covering:
        return "enforced", (f"webhook {covering[0]['webhook']} ({covering[0]['config']}) "
                            f"fails closed")
    if level == "privileged":
        return "privileged", "Pod Security is set to enforce nothing (privileged)"
    return "unknown", "no Pod Security enforce label, and no fail-closed webhook selects it"
