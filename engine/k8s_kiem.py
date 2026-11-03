#!/usr/bin/env python3
"""k8s_kiem.py — the Kubernetes identity graph and its paths to cluster-admin (Phase 1,
Kubernetes slice 3, of docs/MULTICLOUD_ROADMAP.md; §6.5 "KIEM primitives").

Who, inside a cluster, can become cluster-admin, and which workloads carry that power?
RBAC only adds, so a subject's reach is the union over its bindings; and a handful of
grants are escalation PRIMITIVES — each one is a documented route from a narrow grant to
full control:

  * ``bind`` / ``escalate`` on roles — grant yourself a bigger role;
  * ``impersonate`` users, groups or service accounts — act as one who is already admin;
  * ``create`` pods — run a pod as any service account in the namespace, on any node;
  * ``create`` on ``pods/exec`` or ``pods/attach`` — run commands in an existing pod;
  * ``update``/``patch`` ``pods/ephemeralcontainers`` — inject a container into a running pod;
  * read Secrets — read every token and credential the namespace holds;
  * ``create`` ``serviceaccounts/token`` — mint a token for any service account;
  * ``nodes/proxy`` — reach the kubelet API and run on the node;
  * approve CertificateSigningRequests — mint a client certificate for any identity;
  * write admission webhooks — intercept or rewrite every admitted object;
  * ``create`` PersistentVolumes — mount the host filesystem through a hostPath volume.

A grant held cluster-wide reaches cluster-admin unconditionally; held in one namespace it
is CONDITIONED (it owns that namespace, which is usually — not always — a route out). The
cloud edge is NEVER taken from a pod's annotation: a service account's workload-identity
annotation is carried on its node as a HINT, and the authoritative edge to a cloud identity
is added only by the join (``engine/cnapp_join``) when the cloud-side federated trust
matches (decision #6). The cluster's OpenID issuer and each annotated service account's
subject travel on the graph so that join can match them.

NEVER FALSE-CLEAN. The graph is built only from reads that completed; when an RBAC, pod or
service-account read is missing the dependent checks are NOT EVALUATED by the caller
(``engine/k8s_checks``) and no graph is built, so a refused read is never a clean cluster.
Kubernetes' own components are excluded, exactly as the slice-2 checks exclude them.

Pure: no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from engine import aws_deepplane, cnapp_correlate as C
from engine import k8s_core as K
from engine.aws_graph import SecurityGraph
from engine.k8s_source import ClusterInfo, Collection, cluster_scope_uid

Row = Tuple[str, str, str]            # (status, resource, message)

_ANY = {"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
_WRITE = {"create", "update", "patch", "delete", "deletecollection"}

#: The service-account annotations that bind a pod to a cloud identity (hints only; the
#: join confirms the trust cloud-side). Azure Workload Identity today; others join here.
WI_CLIENT_ANNOTATION = "azure.workload.identity/client-id"
WI_TENANT_ANNOTATION = "azure.workload.identity/tenant-id"

#: (label, verbs, ((apiGroup, resource), ...)). Each is a route from the grant to
#: cluster-admin; the resources mirror the K8S-RBAC checks' own targets.
PRIMITIVES: Tuple[Tuple[str, Set[str], Tuple[Tuple[str, str], ...]], ...] = (
    ("bind or escalate roles", {"bind", "escalate"},
     (("rbac.authorization.k8s.io", "clusterroles"), ("rbac.authorization.k8s.io", "roles"))),
    ("impersonate identities", {"impersonate"},
     (("", "users"), ("", "groups"), ("", "serviceaccounts"))),
    ("create pods as any service account", {"create"}, (("", "pods"),)),
    ("run commands in pods", {"create"}, (("", "pods/exec"), ("", "pods/attach"))),
    ("inject ephemeral containers", {"update", "patch"}, (("", "pods/ephemeralcontainers"),)),
    ("read Secrets", {"get", "list", "watch"}, (("", "secrets"),)),
    ("mint service-account tokens", {"create"}, (("", "serviceaccounts/token"),)),
    ("reach the kubelet API", _ANY, (("", "nodes/proxy"),)),
    ("approve certificate requests", {"update", "patch"},
     (("certificates.k8s.io", "certificatesigningrequests/approval"),)),
    ("change admission webhooks", _WRITE,
     (("admissionregistration.k8s.io", "validatingwebhookconfigurations"),
      ("admissionregistration.k8s.io", "mutatingwebhookconfigurations"))),
    ("create host-mounting PersistentVolumes", {"create"}, (("", "persistentvolumes"),)),
)

_VOCAB = C.vocabulary(("kubernetes",))
_SUBJECT_KIND = {"ServiceAccount": "KubeServiceAccount", "User": "KubeUser",
                 "Group": "KubeGroup"}


def _obj_id(uid: str, kind: str, ns: Optional[str], name: str) -> str:
    return f"k8s:{uid}:{ns or '_'}:{kind}:{name}"


def _admin_id(uid: str) -> str:
    return f"ow:k8s:cluster-admin:{uid}"


@dataclass
class _Reach:
    subject: dict
    vias: Dict[str, Set[str]] = field(default_factory=dict)   # primitive -> {scope, ...}
    cluster: bool = False                                     # any grant is cluster-wide
    admin: bool = False                                       # already cluster-admin


def reach_admin(crs, crbs, roles, rbs) -> Dict[tuple, _Reach]:
    """Every non-system subject that can reach cluster-admin, by its escalation primitives.
    A subject already holding cluster-admin is marked ``admin`` (the caller reports those
    under K8S-RBAC-02, not here, but the graph still carries the edge)."""
    crbs, rbs = K.operator_bindings(crbs), K.operator_bindings(rbs)
    out: Dict[tuple, _Reach] = {}

    def _note(subject, primitive, scope):
        if K.is_system_subject(subject):
            return
        key = K._subject_key(subject)
        r = out.get(key)
        if r is None:
            r = out[key] = _Reach(subject=subject)
        r.vias.setdefault(primitive, set()).add(scope)
        if scope == "cluster":
            r.cluster = True

    ev = K.evaluate_rbac(crs, crbs, roles, rbs)
    for a in ev["cluster_admin"]:
        if not K.is_system_subject(a["subject"]):
            _note(a["subject"], "cluster-admin", "cluster")
            out[K._subject_key(a["subject"])].admin = True
    for label, verbs, targets in PRIMITIVES:
        for group, resource in targets:
            for g in K.subjects_granted(crs, crbs, roles, rbs, verbs, group, resource):
                _note(g["subject"], label, g["scope"])
    return out


@dataclass
class KiemAnalysis:
    graph: Optional[SecurityGraph]
    paths: List = field(default_factory=list)
    chokes: List = field(default_factory=list)
    #: logical check -> its rows. Keys: "subject" (K8S-KIEM-01), "pod" (K8S-KIEM-02),
    #: "wi" (K8S-WI-01).
    rows: Dict[str, List[Row]] = field(default_factory=dict)


def _vias_text(r: _Reach) -> str:
    return ", ".join(sorted(r.vias))


def _service_accounts(col: Collection) -> Dict[tuple, dict]:
    out: Dict[tuple, dict] = {}
    for sa in col.get("serviceaccounts") or []:
        meta = sa.get("metadata") or {}
        out[(meta.get("namespace"), meta.get("name"))] = sa
    return out


def pod_tokens(pod: dict, sa: Optional[dict]) -> Tuple[bool, List[str]]:
    """What service-account token a pod actually holds, from its spec: whether it holds an
    API token (the automounted one, or a projected token with the API server's own
    audience), and which other audiences it can present (a projected token with an
    explicit audience — the workload-identity webhook's is ``api://AzureADTokenExchange``).
    The pod's own ``automountServiceAccountToken`` wins over its account's; unset on both,
    the token is mounted."""
    spec = pod.get("spec") or {}
    auto = spec.get("automountServiceAccountToken")
    if auto is None:
        auto = (sa or {}).get("automountServiceAccountToken")
    api = auto is not False
    exchange: Set[str] = set()
    for v in spec.get("volumes") or []:
        for src in (v.get("projected") or {}).get("sources") or []:
            token = (src or {}).get("serviceAccountToken")
            if token is None:
                continue
            if token.get("audience"):
                exchange.add(str(token["audience"]))
            else:
                api = True
    return api, sorted(exchange)


def _wi_props(sa: dict, uid: str, ns: str, name: str, issuer: Optional[str]) -> Optional[dict]:
    ann = ((sa.get("metadata") or {}).get("annotations")) or {}
    client_id = ann.get(WI_CLIENT_ANNOTATION)
    if not client_id:
        return None
    return {"azure_client_id": client_id, "azure_tenant_id": ann.get(WI_TENANT_ANNOTATION),
            "wi_subject": f"system:serviceaccount:{ns}:{name}", "cluster_issuer": issuer}


def analyze(col: Collection, cluster: ClusterInfo, issuer: Optional[str] = None) -> KiemAnalysis:
    """The identity graph, its in-cluster paths to cluster-admin, and the KIEM rows. Safe
    to call with incomplete reads: it builds nothing a missing read would make up, and the
    caller marks the dependent checks NOT EVALUATED."""
    rbac_ok = all(col.get(n) is not None for n in
                  ("clusterroles", "clusterrolebindings", "roles", "rolebindings"))
    sa_ok = col.get("serviceaccounts") is not None
    pods_ok = col.get("pods") is not None
    out = KiemAnalysis(graph=None, rows={"subject": [], "pod": [], "wi": []})
    if not rbac_ok:
        return out

    uid = cluster.uid
    crs, crbs, roles, rbs = (col.get(n) for n in
                             ("clusterroles", "clusterrolebindings", "roles", "rolebindings"))
    reach = reach_admin(crs, crbs, roles, rbs)
    sas = _service_accounts(col) if sa_ok else {}
    # An account whose pod projects a token for an explicit audience can be exchanged with
    # any cloud credential that names it, annotated or not: workload identity's annotations
    # are optional, and the annotation is never the evidence (decision #6). Such accounts
    # carry the subject and issuer the cross-scope join matches on, like annotated ones.
    exchange_sas: Set[tuple] = set()
    if pods_ok:
        for p in col.get("pods") or []:
            ns = (p.get("metadata") or {}).get("namespace")
            sa_name = K.pod_service_account(p)
            if not K.is_system_namespace(ns) and pod_tokens(p, sas.get((ns, sa_name)))[1]:
                exchange_sas.add((ns, sa_name))

    g = SecurityGraph()
    admin = _admin_id(uid)
    g.add_node(admin, "KubeAdminCapability", cluster_uid=uid, distro=cluster.distro,
               scope=cluster_scope_uid(uid), issuer=issuer,
               label=f"cluster-admin ({uid})")
    cluster_id = _obj_id(uid, "Cluster", None, uid)

    def _subject_node(subject: dict) -> str:
        kind = subject.get("kind") or "User"
        ns = subject.get("namespace") if kind == "ServiceAccount" else None
        name = subject.get("name") or "?"
        nid = _obj_id(uid, kind, ns, name)
        props = {"name": name, "namespace": ns}
        if kind == "ServiceAccount":
            wi = _wi_props(sas.get((ns, name), {}), uid, ns, name, issuer)
            if wi:
                props.update(wi)
            elif (ns, name) in exchange_sas:
                props.update(wi_subject=f"system:serviceaccount:{ns}:{name}",
                             cluster_issuer=issuer)
        g.add_node(nid, _SUBJECT_KIND.get(kind, "KubeUser"), **props)
        return nid

    # The escalation edges (and the K8S-KIEM-01 rows for non-admin escalators).
    node_of: Dict[tuple, str] = {}
    for key, r in reach.items():
        nid = node_of[key] = _subject_node(r.subject)
        g.add_edge(nid, admin, "CAN_PRIVESC_TO", conditioned=not r.cluster,
                   primitives=sorted(r.vias), via=_vias_text(r))
        if not r.admin:
            scope = "cluster-wide" if r.cluster else "within a namespace"
            out.rows["subject"].append((
                "FAIL", nid,
                f"{K.subject_label(r.subject)} can escalate to cluster-admin {scope} "
                f"({_vias_text(r)})"))
    out.rows["subject"] = out.rows["subject"] or [
        ("PASS", cluster_id, "No operator-granted subject can escalate to cluster-admin")]

    # Service-account nodes for workload-identity annotations (hints for the join), and
    # the K8S-WI-01 rows.
    wi_keys: Set[tuple] = set()
    if sa_ok:
        for (ns, name), sa in sorted(sas.items()):
            if K.is_system_namespace(ns):
                continue
            wi = _wi_props(sa, uid, ns, name, issuer)
            if not wi:
                continue
            wi_keys.add(("ServiceAccount", ns, name))
            nid = _subject_node({"kind": "ServiceAccount", "namespace": ns, "name": name})
            out.rows["wi"].append((
                "INFO", nid,
                f"ServiceAccount {ns}/{name} is annotated for Azure workload identity "
                f"(client id {wi['azure_client_id']}); OverWatch confirms the trust and "
                f"the path to the cloud identity when the Azure tenant is connected"))
        out.rows["wi"] = out.rows["wi"] or [
            ("PASS", cluster_id, "No service account is annotated for cloud workload identity")]

    # Pods whose service account can escalate (K8S-KIEM-02) or carries a cloud identity:
    # compromising the pod inherits that reach. Each gets a pod node and a HAS_ROLE edge so
    # the graph carries pod -> SA -> admin (and, after the join, -> cloud identity).
    # A system namespace's accounts are never in ``interesting`` (they are system subjects,
    # and the workload-identity pass skips them), so its pods drop out at the key test.
    interesting = {k for k in reach if k[0] == "ServiceAccount"} | wi_keys | {
        ("ServiceAccount", ns, name) for ns, name in exchange_sas}
    if pods_ok:
        for p in col.get("pods") or []:
            meta = p.get("metadata") or {}
            ns = meta.get("namespace")
            sa_name = K.pod_service_account(p)
            key = ("ServiceAccount", ns, sa_name)
            if key not in interesting:
                continue
            api, exchange = pod_tokens(p, sas.get((ns, sa_name)))
            if not api and not exchange:
                continue            # it holds no token, so it carries none of the reach
            pod_id = _obj_id(uid, "Pod", ns, meta.get("name", "?"))
            g.add_node(pod_id, "KubePod", namespace=ns, name=meta.get("name"),
                       service_account=sa_name)
            g.add_edge(pod_id, _subject_node({"kind": "ServiceAccount", "namespace": ns,
                                              "name": sa_name}), "HAS_ROLE", conditioned=False,
                       api_token=api, exchange_audiences=exchange)
            r = reach.get(key)
            if r is not None and api:
                how = "holds cluster-admin" if r.admin else f"can escalate ({_vias_text(r)})"
                out.rows["pod"].append((
                    "FAIL", pod_id,
                    f"Pod {ns}/{meta.get('name')} runs as service account {sa_name}, which "
                    f"{how}; code execution in the pod takes over the cluster"))
        if not any(not K.is_system_namespace((p.get('metadata') or {}).get('namespace'))
                   for p in col.get("pods") or []):
            out.rows["pod"] = [("INFO", cluster_id, "No pods outside the system namespaces")]
        else:
            out.rows["pod"] = out.rows["pod"] or [
                ("PASS", cluster_id, "No pod runs as a service account that can reach "
                 "cluster-admin")]

    # In-cluster paths: each workload pod holding an API token is a possible foothold (one
    # with only an exchange token cannot call the API, so it reaches no in-cluster power).
    sources = {e["src"] for e in g.edges("HAS_ROLE") if e["props"].get("api_token")}
    crowns = frozenset(C.crown_nodes(g)) - {admin}
    paths = C.enumerate_paths(
        g, sources, {admin}, crowns,
        lambda e: not e["props"].get("conditioned"),
        aws_deepplane.is_exploitable, lambda n: False, vocab=_VOCAB)
    out.graph = g
    out.paths = paths
    out.chokes = C.choke_points(paths, lambda n: (g.node(n) or {}).get("kind"),
                                label_of=lambda n: (g.node(n) or {}).get("props", {}).get(
                                    "name", n), vocab=_VOCAB)
    return out
