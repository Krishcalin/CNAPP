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
  * write a workload controller (Deployment, DaemonSet, StatefulSet, ReplicaSet, Job,
    CronJob, ReplicationController) — the controller creates that pod on the writer's
    behalf;
  * ``update``/``patch`` pods — swap a running pod's image, and run as its account;
  * ``create`` on ``pods/exec`` or ``pods/attach`` — run commands in an existing pod;
  * ``update``/``patch`` ``pods/ephemeralcontainers`` — inject a container into a running pod;
  * read Secrets — read every token and credential the namespace holds; ``update`` or
    ``patch`` reads them too, since the API server answers with the stored Secret;
  * ``create`` Secrets — mint a service-account token Secret for any account in the
    namespace (CONDITIONED: the token must still be read back);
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
Kubernetes' own grants are excluded, exactly as the slice-2 checks exclude them: the
subjects Kubernetes ships, on the bindings it ships them on (``k8s_rbac_defaults``), and
the accounts of the system namespaces. A ``system:`` name exempts nothing, and a
grant to ``system:serviceaccounts`` (or a namespace's, or ``system:authenticated``) is
carried by every service account it covers, so their pods are followed like any other.

Pure: no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from engine import aws_deepplane, cnapp_correlate as C, cnapp_estate
from engine import k8s_core as K, k8s_nodes, k8s_rbac_defaults as D
from engine.aws_graph import SecurityGraph
from engine.k8s_source import (ISSUER_READ, ClusterInfo, Collection, Issuer, admin_node_id,
                               as_issuer, cluster_scope_uid, node_id)

Row = Tuple[str, str, str]            # (status, resource, message)

_ANY = {"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
_WRITE = {"create", "update", "patch", "delete", "deletecollection"}

#: The service-account annotations that bind a pod to a cloud identity (hints only; the
#: join confirms the trust cloud-side). Azure Workload Identity today; others join here.
WI_CLIENT_ANNOTATION = "azure.workload.identity/client-id"
WI_TENANT_ANNOTATION = "azure.workload.identity/tenant-id"

#: The controllers that create pods on their caller's behalf. Writing one is choosing a pod
#: template, service account included, exactly as creating the pod is.
WORKLOAD_CONTROLLERS: Tuple[Tuple[str, str], ...] = (
    ("apps", "deployments"), ("apps", "daemonsets"), ("apps", "statefulsets"),
    ("apps", "replicasets"), ("batch", "jobs"), ("batch", "cronjobs"),
    ("", "replicationcontrollers"))

#: (label, verbs, ((apiGroup, resource), ...)[, condition]). Each is a route from the grant
#: to cluster-admin; the resources mirror the K8S-RBAC checks' own targets. A primitive
#: with a ``condition`` needs one more step before it is control, so even cluster-wide it
#: is a CONDITIONED edge, and the condition says which step.
PRIMITIVES: Tuple[tuple, ...] = (
    ("bind or escalate roles", {"bind", "escalate"},
     (("rbac.authorization.k8s.io", "clusterroles"), ("rbac.authorization.k8s.io", "roles"))),
    ("impersonate identities", {"impersonate"},
     (("", "users"), ("", "groups"), ("", "serviceaccounts"))),
    ("create pods as any service account", {"create"}, (("", "pods"),)),
    # Review 2026-11-09, R-20: the routes to a pod that do not say "create pods".
    ("create or change workloads that run pods as any service account",
     {"create", "update", "patch"}, WORKLOAD_CONTROLLERS),
    ("replace the image of running pods", {"update", "patch"}, (("", "pods"),)),
    ("run commands in pods", {"create"}, (("", "pods/exec"), ("", "pods/attach"))),
    ("inject ephemeral containers", {"update", "patch"}, (("", "pods/ephemeralcontainers"),)),
    ("read Secrets", {"get", "list", "watch"}, (("", "secrets"),)),
    # An update or patch answers with the stored Secret, data included, so it reads as
    # surely as a get does.
    ("rewrite Secrets, which returns their values", {"update", "patch"}, (("", "secrets"),)),
    ("create service-account token Secrets", {"create"}, (("", "secrets"),),
     "the API server writes the minted token into the new Secret, which the creator must "
     "still read back"),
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
    return node_id(uid, kind, ns, name)


def _admin_id(uid: str) -> str:
    return admin_node_id(uid)


@dataclass
class _Reach:
    subject: dict
    vias: Dict[str, Set[str]] = field(default_factory=dict)   # primitive -> {scope, ...}
    cluster: bool = False                                     # any grant is cluster-wide
    admin: bool = False                                       # already cluster-admin
    #: a cluster-wide grant reaches cluster-admin with no further step
    direct: bool = False
    #: the further steps the conditioned primitives need, by primitive
    conditions: Dict[str, str] = field(default_factory=dict)
    #: False when the subject reaches only as a member of a group (or under its user name)
    named: bool = True
    #: the groups (or user name) it holds the reach through
    through: Set[str] = field(default_factory=set)

    def absorb(self, other: "_Reach", via: str) -> None:
        for primitive, scopes in other.vias.items():
            self.vias.setdefault(primitive, set()).update(scopes)
        self.cluster |= other.cluster
        self.admin |= other.admin
        self.direct |= other.direct
        self.conditions.update(other.conditions)
        self.through.add(via)


def reach_admin(crs, crbs, roles, rbs) -> Dict[tuple, _Reach]:
    """Every non-system subject that can reach cluster-admin, by its escalation primitives.
    A subject already holding cluster-admin is marked ``admin`` (the caller reports those
    under K8S-RBAC-02, not here, but the graph still carries the edge)."""
    # What Kubernetes ships is removed by the table of it, never by the bootstrap label or
    # a `system:` name (adversarial review 2026-11-22, K-1 and K-4).
    crbs, rbs = D.operator_grants(crbs, True), D.operator_grants(rbs, False)
    out: Dict[tuple, _Reach] = {}

    def _note(subject, primitive, scope, condition=None, force=False):
        # force: an operator-made cluster-admin grant to a kube-system service account
        if K.is_system_account(subject) and not force:
            return
        key = K._subject_key(subject)
        r = out.get(key)
        if r is None:
            r = out[key] = _Reach(subject=subject)
        r.vias.setdefault(primitive, set()).add(scope)
        if scope == "cluster":
            r.cluster = True
            if condition:
                r.conditions[primitive] = condition
            else:
                r.direct = True

    ev = K.evaluate_rbac(crs, crbs, roles, rbs)
    for a in ev["cluster_admin"]:
        if not K.is_component_admin(a["subject"]):
            _note(a["subject"], "cluster-admin", "cluster", force=True)
            out[K._subject_key(a["subject"])].admin = True
    for label, verbs, targets, *condition in PRIMITIVES:
        for group, resource in targets:
            for g in K.subjects_granted(crs, crbs, roles, rbs, verbs, group, resource):
                _note(g["subject"], label, g["scope"], condition[0] if condition else None)
    return out


def _inherit(reach: Dict[tuple, _Reach], accounts) -> None:
    """Give each service account the reach of the groups it belongs to, and of a binding
    that names it as a user (``system:serviceaccount:<ns>:<name>``): a binding to
    ``system:serviceaccounts`` is a binding to every pod's identity, and the pods running
    as those accounts carry it (review 2026-11-09, R-21). Accounts of the system namespaces
    stay components, as their direct grants do."""
    by_name: Dict[tuple, List[_Reach]] = {}
    for (kind, _ns, name), r in reach.items():
        if kind in ("Group", "User"):
            by_name.setdefault((kind, name), []).append(r)
    if not by_name:
        return
    for ns, name in sorted(accounts, key=lambda a: (str(a[0]), str(a[1]))):
        if not ns or not name or K.is_system_namespace(ns):
            continue
        key = ("ServiceAccount", ns, name)
        holders = [("Group", g) for g in K.service_account_groups(ns)] + \
                  [("User", f"{K.SA_USER_PREFIX}{ns}:{name}")]
        for holder in holders:
            for src in by_name.get(holder, ()):
                r = reach.get(key)
                if r is None:
                    r = reach[key] = _Reach(subject={"kind": "ServiceAccount",
                                                     "namespace": ns, "name": name},
                                            named=False)
                r.absorb(src, holder[1])


@dataclass
class KiemAnalysis:
    graph: Optional[SecurityGraph]
    paths: List = field(default_factory=list)
    chokes: List = field(default_factory=list)
    #: logical check -> its rows. Keys: "subject" (K8S-KIEM-01), "pod" (K8S-KIEM-02),
    #: "wi" (K8S-WI-01).
    rows: Dict[str, List[Row]] = field(default_factory=dict)
    #: what the ranked paths and choke points could not cover, for the scan's caveats
    caveats: List[str] = field(default_factory=list)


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


def _issuer_props(iss: Optional[Issuer]) -> dict:
    """What a service-account node carries about the cluster's issuer, for the join: the
    issuer when it was read, and otherwise why it was not (so the join can say why an edge
    it draws on the subject alone is conditioned)."""
    out = {"cluster_issuer": iss.issuer if iss is not None else None}
    if iss is not None and iss.state != ISSUER_READ:
        out.update(issuer_state=iss.state, issuer_reason=iss.reason)
    return out


def _wi_props(sa: dict, uid: str, ns: str, name: str,
              iss: Optional[Issuer]) -> Optional[dict]:
    ann = ((sa.get("metadata") or {}).get("annotations")) or {}
    client_id = ann.get(WI_CLIENT_ANNOTATION)
    if not client_id:
        return None
    return {"azure_client_id": client_id, "azure_tenant_id": ann.get(WI_TENANT_ANNOTATION),
            "wi_subject": f"system:serviceaccount:{ns}:{name}", **_issuer_props(iss)}


def _issuer_note(iss: Optional[Issuer]) -> str:
    """K8S-WI-01's word on an issuer the scan did not establish."""
    if iss is not None and iss.state == ISSUER_READ:
        return ""
    why = iss.reason if iss is not None else "was not read"
    return (f". The cluster's OpenID issuer {why}. A federated credential that names this "
            f"exact subject is drawn as a CONDITIONED path, one that holds only if a "
            f"condition is true: it is not established that its issuer is this cluster")


def analyze(col: Collection, cluster: ClusterInfo, issuer=None,
            image_vulns: Optional[dict] = None) -> KiemAnalysis:
    """The identity graph, its in-cluster paths to cluster-admin, and the KIEM rows. Safe
    to call with incomplete reads: it builds nothing a missing read would make up, and the
    caller marks the dependent checks NOT EVALUATED: every row here, K8S-WI-01's included,
    is built after the RBAC reads, so each of the three checks declares them (review
    2026-11-09, R-52). ``issuer`` is the cluster's OpenID
    issuer: a ``k8s_source.Issuer`` (``read_issuer``), the issuer string, or None when it
    was not read."""
    iss = as_issuer(issuer)
    issuer_text = iss.issuer if iss is not None else None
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
    accounts = set(sas)
    if pods_ok:
        accounts |= {((p.get("metadata") or {}).get("namespace"), K.pod_service_account(p))
                     for p in col.get("pods") or []}
    _inherit(reach, accounts)
    # An account whose pod projects a token for an explicit audience can be exchanged with
    # any cloud credential that names it, annotated or not: workload identity's annotations
    # are optional, and the annotation is never the evidence (decision #6). Such accounts
    # carry the subject and issuer the cross-scope join matches on, like annotated ones.
    # The system namespaces are included: an add-on there (KEDA, a CSI driver, external-dns)
    # federates like any workload, and who a pod can become in the cloud is not a question
    # of whether the operator can harden the control plane (review 2026-11-09, R-22).
    exchange_sas: Set[tuple] = set()
    if pods_ok:
        for p in col.get("pods") or []:
            ns = (p.get("metadata") or {}).get("namespace")
            sa_name = K.pod_service_account(p)
            if pod_tokens(p, sas.get((ns, sa_name)))[1]:
                exchange_sas.add((ns, sa_name))

    g = SecurityGraph()
    admin = _admin_id(uid)
    admin_props = {"cluster_uid": uid, "distro": cluster.distro,
                   "scope": cluster_scope_uid(uid), "issuer": issuer_text,
                   "label": f"cluster-admin ({uid})"}
    if iss is not None and iss.state != ISSUER_READ:
        admin_props.update(issuer_state=iss.state, issuer_reason=iss.reason)
    g.add_node(admin, "KubeAdminCapability", **admin_props)
    cluster_id = _obj_id(uid, "Cluster", None, uid)

    def _subject_node(subject: dict) -> str:
        kind = subject.get("kind") or "User"
        ns = subject.get("namespace") if kind == "ServiceAccount" else None
        name = subject.get("name") or "?"
        nid = _obj_id(uid, kind, ns, name)
        props = {"name": name, "namespace": ns}
        if kind == "ServiceAccount":
            wi = _wi_props(sas.get((ns, name), {}), uid, ns, name, iss)
            if wi:
                props.update(wi)
            elif (ns, name) in exchange_sas:
                props.update(wi_subject=f"system:serviceaccount:{ns}:{name}",
                             **_issuer_props(iss))
        g.add_node(nid, _SUBJECT_KIND.get(kind, "KubeUser"), **props)
        return nid

    # The escalation edges (and the K8S-KIEM-01 rows for non-admin escalators). A grant
    # that reaches cluster-admin only after a further step is conditioned however wide.
    node_of: Dict[tuple, str] = {}
    for key, r in reach.items():
        nid = node_of[key] = _subject_node(r.subject)
        props = {"conditioned": not r.direct, "primitives": sorted(r.vias),
                 "via": _vias_text(r)}
        if r.through:
            props["through"] = sorted(r.through)
        if r.cluster and not r.direct and r.conditions:
            props["condition"] = "; ".join(f"{p}: {c}" for p, c in sorted(r.conditions.items()))
        g.add_edge(nid, admin, "CAN_PRIVESC_TO", **props)
        if r.named and not r.admin:
            scope = "cluster-wide" if r.cluster else "within a namespace"
            step = (f"; one step remains: {props['condition']}" if "condition" in props
                    else "")
            out.rows["subject"].append((
                "FAIL", nid,
                f"{K.subject_label(r.subject)} can escalate to cluster-admin {scope} "
                f"({_vias_text(r)}{step})"))
    out.rows["subject"] = out.rows["subject"] or [
        ("PASS", cluster_id, "No operator-granted subject can escalate to cluster-admin")]

    # Service-account nodes for workload-identity annotations (hints for the join), and
    # the K8S-WI-01 rows. The system namespaces are read too (see exchange_sas).
    wi_keys: Set[tuple] = set()
    if sa_ok:
        for (ns, name), sa in sorted(sas.items()):
            wi = _wi_props(sa, uid, ns, name, iss)
            if not wi:
                continue
            wi_keys.add(("ServiceAccount", ns, name))
            nid = _subject_node({"kind": "ServiceAccount", "namespace": ns, "name": name})
            out.rows["wi"].append((
                "INFO", nid,
                f"ServiceAccount {ns}/{name} is annotated for Azure workload identity "
                f"(client id {wi['azure_client_id']}); MonitorCloud confirms the trust and "
                f"the path to the cloud identity when the Azure tenant is connected"
                f"{_issuer_note(iss)}"))
        out.rows["wi"] = out.rows["wi"] or [
            ("PASS", cluster_id, "No service account is annotated for cloud workload identity")]

    # Pods whose service account can escalate (K8S-KIEM-02) or carries a cloud identity:
    # compromising the pod inherits that reach. Each gets a pod node and a HAS_ROLE edge so
    # the graph carries pod -> SA -> admin (and, after the join, -> cloud identity).
    # A system namespace's accounts carry no in-cluster reach (they are system subjects), so
    # its pods are here only for a cloud identity, and are never K8S-KIEM-02 rows.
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
                       service_account=sa_name,
                       # what a runtime policy selects the pod by (k8s_kubearmor)
                       labels=dict(meta.get("labels") or {}) or None)
            g.add_edge(pod_id, _subject_node({"kind": "ServiceAccount", "namespace": ns,
                                              "name": sa_name}), "HAS_ROLE", conditioned=False,
                       api_token=api, exchange_audiences=exchange)
            r = reach.get(key)
            if r is not None and api:
                how = "holds cluster-admin" if r.admin else f"can escalate ({_vias_text(r)})"
                if r.through:
                    how += f" through {', '.join(sorted(r.through))}"
                # Say only what the reach establishes: a conditioned or namespace-scoped
                # reach is not an unconditional takeover (quality review 2026-11-20, #50).
                if r.admin or r.direct:
                    then = "code execution in the pod takes over the cluster"
                elif r.cluster:
                    then = ("code execution in the pod takes over the cluster if a "
                            "condition holds (" + "; ".join(sorted(
                                {str(c) for c in r.conditions.values()})) + ")")
                else:
                    then = "code execution in the pod gains that power within its namespace"
                out.rows["pod"].append((
                    "FAIL", pod_id,
                    f"Pod {ns}/{meta.get('name')} runs as service account {sa_name}, which "
                    f"{how}; {then}"))
        if not any(not K.is_system_namespace((p.get('metadata') or {}).get('namespace'))
                   for p in col.get("pods") or []):
            out.rows["pod"] = [("INFO", cluster_id, "No pods outside the system namespaces")]
        else:
            out.rows["pod"] = out.rows["pod"] or [
                ("PASS", cluster_id, "No pod runs as a service account that can reach "
                 "cluster-admin")]

    # The nodes, which cloud instance each is, and the pods that run on them
    # (engine/k8s_nodes). Drawn only when the nodes were read: a refused list draws
    # nothing and K8S-NI-01 is NOT EVALUATED. The pods the internet reaches are drawn
    # too, so a path can start at the internet and continue onto the node.
    exposures = None
    if pods_ok:
        from engine import k8s_exposure
        exposures = k8s_exposure.exposed_pods(col.get("services"), col.get("ingresses"),
                                              col.get("pods"))
    if col.get("nodes") is not None:
        k8s_nodes.attach(g, uid, col.get("nodes"), col.get("pods") if pods_ok else None,
                         also=[k for k, routes in (exposures or {}).items() if routes])

    # The images the pods on the graph run, with their CVEs (engine/k8s_image_vulns): a
    # foothold whose image is exploitable makes its path exploitable. Drawn before the
    # search so the correlator scores it.
    if pods_ok and image_vulns:
        from engine import k8s_image_vulns
        k8s_image_vulns.attach(g, uid, col.get("pods") or [], image_vulns)

    # In-cluster paths: each workload pod holding an API token is a possible foothold (one
    # with only an exchange token cannot call the API, so it reaches no in-cluster power).
    # Searched one connected component at a time (cnapp_estate), never in one call over
    # the cluster: that call kept the top 200 of however many pods could take the
    # cluster over, and ran out of budget, without a word. The cut is a scan caveat.
    sources = {e["src"] for e in g.edges("HAS_ROLE") if e["props"].get("api_token")}
    # A pod the internet reaches through a LoadBalancer Service or an Ingress (D35's reads,
    # engine/k8s_exposure): its path starts at the internet, as every cloud's does. A
    # host-name-only exposure is conditioned (D34: names are not resolved).
    if pods_ok:
        exposed = k8s_exposure.attach(
            g, lambda ns, name: _obj_id(uid, "Pod", ns, name), exposures)
        if exposed:
            sources = (sources - set(exposed)) | {k8s_exposure.INTERNET}
    crowns = frozenset(C.crown_nodes(g)) - {admin}
    res = cnapp_estate.enumerate_estate(
        g, sources, {admin}, crowns,
        lambda e: not e["props"].get("conditioned"),
        aws_deepplane.is_exploitable, lambda n: False, vocab=_VOCAB)
    paths = res.paths[:C.TOP_N]
    caveat = cnapp_estate.ranked_caveat(
        [res], len(paths), "the K8S-KIEM rows are decided from the RBAC grants and are not "
                           "affected")
    out.caveats = [caveat] if caveat else []
    out.graph = g
    out.paths = paths
    # dominates: reachability on the graph with the node removed. Without it the claim
    # "every route passes this node" was made from the listed paths, which are cut at
    # TOP_N: 40 pods still reached cluster-admin past a "true" choke point (#61).
    out.chokes = C.choke_points(paths, lambda n: (g.node(n) or {}).get("kind"),
                                label_of=lambda n: (g.node(n) or {}).get("props", {}).get(
                                    "name", n), vocab=_VOCAB,
                                dominates=cnapp_estate._dominator_check(
                                    g, set(sources), _VOCAB.path_edges))
    return out
