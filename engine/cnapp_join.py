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
        for t in (n.get("props") or {}).get("federated_subjects") or []:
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
    needs one more step (running a pod that does project it), and its ``HAS_ROLE`` edge is
    CONDITIONED here, in the union only — the cluster's stored graph is not touched."""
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
    edges: List[WorkloadIdentityEdge] = []
    accepted: Dict[str, set] = {}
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
            extra = {"condition": condition} if condition else {}
            g.add_edge(sa["id"], mi_id, "CAN_ASSUME", conditioned=bool(condition),
                       basis="azure-workload-identity", fic_name=t.get("fic_name"), **extra)
            accepted.setdefault(sa["id"], set()).update(
                t.get("audiences") or azure_federation.TOKEN_EXCHANGE_AUDIENCES)
            edges.append(WorkloadIdentityEdge(
                service_account=sa["id"], managed_identity=mi_id,
                issuer=str(issuer or t.get("issuer") or ""), subject=subject,
                fic_name=str(t.get("fic_name") or ""), conditioned=bool(condition),
                condition=condition))
    for e in list(g.edges("HAS_ROLE")):
        auds = accepted.get(e["dst"])
        if auds and not set(e["props"].get("exchange_audiences") or ()) & auds:
            g.add_edge(e["src"], e["dst"], "HAS_ROLE", conditioned=True,
                       condition=f"the pod projects no token for {', '.join(sorted(auds))}, "
                                 f"so its own token cannot be exchanged")
    return edges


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
