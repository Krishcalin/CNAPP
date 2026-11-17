#!/usr/bin/env python3
"""cnapp_join.py — the small cross-scope join for Kubernetes workload identity (Phase 1,
Kubernetes slice 3, of docs/MULTICLOUD_ROADMAP.md; the "pod → cloud-identity" half of §6.5,
and Azure toxic path #5).

A cluster and the Azure subscription its workloads federate into are scanned as separate
scopes, each storing its own graph. This module is the pure function that, ON REQUEST,
unions a workspace's non-AWS scope graphs and draws the one edge neither scan can draw
alone: a Kubernetes ServiceAccount a pod runs as, to the Azure managed identity whose
federated credential trusts it — so a path can run from a foothold pod, through the service
account, to the managed identity, to Owner of a subscription.

THE EDGE IS AUTHORITATIVE FROM THE CLOUD SIDE (decision #6). It is drawn only when a managed
identity carries a federated credential whose subject equals
``system:serviceaccount:<namespace>:<name>`` — the service account's own subject — and whose
issuer equals the cluster's OpenID issuer. The pod's annotation is never the evidence.

AN UNREAD ISSUER IS A CONDITION, NOT A NO. Hardening guides remove the binding that lets a
token read the discovery document, so a cluster's issuer is often not read. The cloud still
states the trust for this exact subject; only whether this cluster is the issuer it names is
unknown. So a service account whose cluster issuer was not established is joined to a
credential naming its exact subject by a CONDITIONED edge, saying why — unless the issuer
that credential names is one another connected cluster is known to hold (review 2026-11-09,
R-26). A read issuer that differs draws nothing, as before.

A READ ISSUER IS STILL A CLAIM. The discovery document is the cluster's own statement, and
any cluster can be configured with another's issuer (a dev cluster cloned from prod's
configuration); the cloud accepts the signing keys of one. So when more than one connected
cluster claims the issuer a credential names, every claimant's edge is CONDITIONED, naming
the clusters — never dropped, never proven (review 2026-11-09, R-53).

This is the deliberately small join the full stitcher (Phase 2) grows from: it crosses
scopes, never workspaces, and the hub replaces it with the estate path job later. The
scoring and choke-point engine is the shared one — a cross-cloud path is ranked like any
other.

Pure: stdlib + the graph engines, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Mapping, Tuple

from engine import (aws_deepplane, azure_federation, cnapp_correlate as C, cnapp_estate,
                    cnapp_kinds)
from engine.aws_graph import SecurityGraph


@dataclass(frozen=True)
class WorkloadIdentityEdge:
    """One stitched pod-to-cloud trust, for the evidence and the report."""
    service_account: str      # the KubeServiceAccount node
    managed_identity: str     # the AzureManagedIdentity node
    issuer: str               # the cluster's issuer, or the credential's when it was not read
    subject: str
    fic_name: str
    conditioned: bool = False
    condition: str = ""


def union_scope_graphs(graphs: Mapping[str, dict]) -> SecurityGraph:
    """Merge the stored per-scope graphs into one. Pure: the inputs are not mutated. Node
    ids are already globally unique (a cluster id carries its UID, an Azure principal its
    object id); ``internet`` is shared and merges by identity. Scopes are folded in sorted
    order for determinism."""
    g = SecurityGraph()
    for scope in sorted(graphs):
        g.merge(SecurityGraph.from_dict(graphs[scope] or {}))
    return g


def _low(value) -> str:
    return str(value or "").strip().lower()


def _wi_trusts(g: SecurityGraph) -> List:
    out = []
    for n in g.nodes("AzureManagedIdentity"):
        fics = (n.get("props") or {}).get("federated_subjects")
        # A stored graph is data from a database: an entry that is not a record is
        # skipped, never allowed to take the whole estate down (review 2026-11-17, #12).
        for t in fics if isinstance(fics, (list, tuple)) else ():
            if isinstance(t, Mapping):
                out.append((n["id"], t))
    return out


def stitch_workload_identity(g: SecurityGraph) -> List[WorkloadIdentityEdge]:
    """Add a ``CAN_ASSUME`` edge from each Kubernetes ServiceAccount to the Azure managed
    identity whose federated credential trusts it, and return the edges as evidence. A
    trust matched on the cluster's read issuer and the exact subject is cloud-authoritative,
    so the edge is unconditioned — when that cluster is the only connected one claiming the
    issuer; with two or more claimants each one's edge is CONDITIONED (R-53). One matched
    on the exact subject while the cluster's issuer was not established is CONDITIONED,
    and says why.

    THE POD MUST HOLD A TOKEN THE TRUST ACCEPTS. A credential names the audiences it
    accepts; a pod's default token carries the API server's audience, which it does not.
    So a pod running as the account but projecting no accepted audience is a foothold that
    needs one more step (running a pod that does project it). That is decided per (pod,
    identity), because it is a property of the pod's projected tokens AND of that identity's
    credential, not of the service account (review 2026-11-09, R-79: the audiences of every
    trusting credential were pooled per account, so a pod projecting one credential's
    audience reached another identity, which accepts only a different one, as proven). See
    ``_condition_audiences`` for how the per-pair decision is laid on the graph. All of it
    happens in the union only — the cluster's stored graph is not touched."""
    trusts = _wi_trusts(g)
    if not trusts:
        return []
    # The issuers a connected cluster is known to hold, and which clusters claim each. A
    # credential naming one of them trusts THAT cluster, so a cluster whose own issuer was
    # not read is not its match.
    claims: Dict[str, List[str]] = {}
    for n in g.nodes("KubeAdminCapability"):
        p = n.get("props") or {}
        if _low(p.get("issuer")):
            claims.setdefault(_low(p.get("issuer")), []).append(
                str(p.get("cluster_uid") or n["id"]))
    matches: List[Tuple[dict, str, Mapping, str]] = []   # (sa node, identity, trust, condition)
    for sa in g.nodes("KubeServiceAccount"):
        props = sa.get("props") or {}
        issuer, subject = props.get("cluster_issuer"), props.get("wi_subject")
        if not subject:
            continue
        for mi_id, t in trusts:
            if t.get("subject") != subject:
                continue
            condition = ""
            if issuer:
                if _low(t.get("issuer")) != _low(issuer):
                    continue
                # Which cluster IS an issuer is the cluster's own claim, and any cluster
                # can be configured with another's issuer. When more than one connected
                # cluster claims it, the cloud accepts the keys of only one, so each
                # claimant's edge is conditioned and none is dropped (review 2026-11-09,
                # R-53).
                holders = sorted(set(claims.get(_low(issuer), ())))
                if len(holders) > 1:
                    condition = (f"{len(holders)} connected clusters ({', '.join(holders)}) "
                                 f"claim the OpenID issuer {t.get('issuer')}, and the cloud "
                                 f"accepts the signing keys of only one, so whether this "
                                 f"cluster's tokens are accepted is not established")
            elif _low(t.get("issuer")) in claims:
                continue
            else:
                condition = (f"the cluster's OpenID issuer "
                             f"{props.get('issuer_reason') or 'was not read'}, so whether "
                             f"{t.get('issuer')}, which this credential trusts, is this "
                             f"cluster's issuer is not established")
            matches.append((sa, mi_id, t, condition))
    by_audience = _condition_audiences(g, matches)
    edges: List[WorkloadIdentityEdge] = []
    for sa, mi_id, t, condition in matches:
        props = sa.get("props") or {}
        condition = "; ".join(c for c in (condition, by_audience.get((sa["id"], mi_id)))
                              if c)
        extra = {"condition": condition} if condition else {}
        g.add_edge(sa["id"], mi_id, "CAN_ASSUME", conditioned=bool(condition),
                   basis="azure-workload-identity", fic_name=t.get("fic_name"), **extra)
        edges.append(WorkloadIdentityEdge(
            service_account=sa["id"], managed_identity=mi_id,
            issuer=str(props.get("cluster_issuer") or t.get("issuer") or ""),
            subject=str(props.get("wi_subject") or ""),
            fic_name=str(t.get("fic_name") or ""), conditioned=bool(condition),
            condition=condition))
    return edges


def _accepts(t: Mapping) -> set:
    return set(t.get("audiences") or azure_federation.TOKEN_EXCHANGE_AUDIENCES)


def _condition_audiences(g: SecurityGraph, matches) -> Dict[Tuple[str, str], str]:
    """Lay the per-(pod, identity) audience decision on the graph (R-79) and return the
    condition each stitched ``(service account, identity)`` edge must carry for it.

    A path ``pod -> account -> identity`` is conditioned when either edge is, and whether
    the pod's token is accepted is ``pod audiences ∩ identity's accepted audiences``. For
    each account, ``usable`` is the set of identities SOME pod running as it can use:
      * a pod that can use none: its ``HAS_ROLE`` is conditioned (every path from it);
      * a pod that can use exactly ``usable``: nothing on it is conditioned;
      * an identity in no pod's reach: its ``CAN_ASSUME`` is conditioned;
      * a pod that can use some of ``usable`` but not all (two pods projecting different
        audiences): no flag on either shared edge can say this, so its ``HAS_ROLE`` is
        conditioned and a ``CAN_ASSUME`` is drawn from the pod itself to each identity
        it CAN use, carrying the trust's own (issuer) condition.
    So every (pod, identity) path is conditioned exactly when that pod's tokens are not
    accepted by that identity's credential, or the trust itself is conditioned."""
    accepted: Dict[str, Dict[str, set]] = {}
    trust_condition: Dict[Tuple[str, str], str] = {}
    fic_of: Dict[Tuple[str, str], str] = {}
    for sa, mi_id, t, condition in matches:
        accepted.setdefault(sa["id"], {}).setdefault(mi_id, set()).update(_accepts(t))
        key = (sa["id"], mi_id)
        if key not in trust_condition or not condition:
            trust_condition[key] = condition         # an unconditioned trust wins
            fic_of[key] = str(t.get("fic_name") or "")
    pods_of: Dict[str, List[dict]] = {}
    for e in g.edges("HAS_ROLE"):
        if e["dst"] in accepted:
            pods_of.setdefault(e["dst"], []).append(e)
    out: Dict[Tuple[str, str], str] = {}
    for sa_id, mis in accepted.items():
        pods = pods_of.get(sa_id) or []
        if not pods:
            continue
        reach = {e["src"]: {mi for mi, auds in mis.items()
                            if set(e["props"].get("exchange_audiences") or ()) & auds}
                 for e in pods}
        usable = set().union(*reach.values())
        everything = set().union(*mis.values())
        for e in pods:
            mine = reach[e["src"]]
            if not mine:
                g.add_edge(e["src"], sa_id, "HAS_ROLE", conditioned=True,
                           condition=f"the pod projects no token for "
                                     f"{', '.join(sorted(everything))}, so its own token "
                                     f"cannot be exchanged")
            elif mine != usable:
                missing = sorted(set().union(*(mis[m] for m in usable - mine)))
                g.add_edge(e["src"], sa_id, "HAS_ROLE", conditioned=True,
                           condition=f"the pod projects no token for {', '.join(missing)}, "
                                     f"so its own token cannot be exchanged for "
                                     f"{', '.join(sorted(usable - mine))}; the identities "
                                     f"it can reach are drawn from the pod itself")
                for mi in sorted(mine):
                    cond = trust_condition[(sa_id, mi)]
                    extra = {"condition": cond} if cond else {}
                    g.add_edge(e["src"], mi, "CAN_ASSUME", conditioned=bool(cond),
                               basis="azure-workload-identity", service_account=sa_id,
                               fic_name=fic_of[(sa_id, mi)] or None, **extra)
        if usable:
            for mi in sorted(set(mis) - usable):
                out[(sa_id, mi)] = (f"no pod running as this service account projects a "
                                    f"token for {', '.join(sorted(mis[mi]))}, which this "
                                    f"credential accepts, so its tokens cannot be "
                                    f"exchanged until a pod that does is run")
    return out


def build_cross_scope_graph(graphs: Mapping[str, dict]
                            ) -> Tuple[SecurityGraph, List[WorkloadIdentityEdge]]:
    """The union of the scope graphs with the workload-identity edges stitched in."""
    g = union_scope_graphs(graphs)
    return g, stitch_workload_identity(g)


def _providers_in(g: SecurityGraph) -> Tuple[str, ...]:
    provs = set()
    for n in g.nodes():
        p = cnapp_kinds.kind_info(n.get("kind")).provider
        if p and p != "shared":
            provs.add(p)
    return tuple(sorted(provs)) or ("kubernetes",)


def _admin_terminals(g: SecurityGraph) -> List[str]:
    return [n["id"] for n in g.nodes("AdminCapability")] + \
           [n["id"] for n in g.nodes("KubeAdminCapability")]


def _spans_providers(g: SecurityGraph, nodes) -> bool:
    provs = {cnapp_kinds.kind_info((g.node(n) or {}).get("kind")).provider for n in nodes}
    return len(provs - {"shared"}) > 1


@dataclass
class CrossScopeAnalysis:
    graph: SecurityGraph
    wi_edges: List[WorkloadIdentityEdge]
    paths: List                       # only the paths that span more than one provider
    scopes: List[str]
    #: what the search could not finish (``cnapp_estate.EstatePaths.coverage``)
    coverage: dict = None


def analyze(graphs: Mapping[str, dict]) -> CrossScopeAnalysis:
    """Union the scope graphs, stitch workload identity, and enumerate the paths that
    cross from one cloud into another (a cluster foothold reaching an Azure subscription's
    Owner). A pod is a possible foothold, so pods join ``internet`` as sources; the
    admin terminals are every subscription's and every cluster's. Only cross-provider
    paths are returned — single-scope paths are already on each scope's own screen.
    The search runs one connected component at a time (``engine/cnapp_estate``), so a
    large estate is searched whole rather than cut off by one call's budget."""
    g, wi_edges = build_cross_scope_graph(graphs)
    vocab = C.vocabulary(_providers_in(g))
    admins = _admin_terminals(g)
    crowns = frozenset(C.crown_nodes(g)) - set(admins)
    sources = {"internet"} | {n["id"] for n in g.nodes("KubePod")}
    res = cnapp_estate.enumerate_estate(
        g, sources, admins, crowns,
        lambda e: not e["props"].get("conditioned") and not e["props"].get("has_condition"),
        aws_deepplane.is_exploitable, lambda n: False, vocab=vocab,
        keep=lambda nodes: _spans_providers(g, nodes))
    return CrossScopeAnalysis(graph=g, wi_edges=wi_edges, paths=res.paths,
                              scopes=sorted(graphs), coverage=res.coverage())
