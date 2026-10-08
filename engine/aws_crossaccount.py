#!/usr/bin/env python3
"""aws_crossaccount.py — union per-account security graphs into ONE estate graph and
stitch the cross-account assume-role hops, so an attack path can run from a foothold in
one onboarded account, across an sts:AssumeRole trust, to crown-jewel data in another.

WHY THIS EXISTS
Each account is scanned in isolation and its graph is stored on its own. A role in
account B whose trust policy names a principal in account A already produces, in B's
graph, a stub node for that external principal (``external=True``) with a CAN_ASSUME edge
into B's role — but the stub is a DEAD END: nothing in B's isolated graph reaches it, so
the single most important multi-account attack (land in dev, assume a role into prod,
read prod's crown data) is invisible. This module closes exactly that gap, and ONLY that
gap: it adds no new collection and no new AWS call. It unions graphs the scans already
produced and connects trust edges the scans already recorded.

DESIGN — pure, deterministic, fail-safe
  * ``dict{account_id: graph_full} -> SecurityGraph`` + a list of the stitched hops. No
    I/O, no boto, no mutation of a stored graph_full (the caller unions COPIES).
  * Node ids: real ARNs are globally unique, so they merge cleanly across accounts. The
    shared pseudo-nodes that every account graph carries (``internet``, ``principal:*``,
    ``service:*``) are the ONE collision risk — a single ``internet`` is correct (the
    public internet is one entry point for the whole estate), but a per-account
    ``principal:*``/``service:*`` must NOT merge two unrelated wildcards, so those are
    namespaced per account before the union.
  * A cross-account hop is added ONLY when BOTH accounts are onboarded (we never invent a
    path to or from an account we did not scan — that would be a guess, not a finding) and
    the grantor side actually has a principal that can perform the assumption. The hop
    inherits the trust edge's ``has_condition`` so a conditioned trust stays conditioned
    end to end. ``aws_correlate`` is untouched: it simply sees a larger graph.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from engine.aws_graph import SecurityGraph

# Pseudo-nodes that every per-account graph carries and that must be namespaced before a
# union so two accounts' unrelated wildcards/services do not merge. ``internet`` is the
# deliberate exception: one estate, one public internet.
_PER_ACCOUNT_PSEUDO = ("principal:*", "service:")
_SHARED_PSEUDO = ("internet",)


def _is_shared(node_id: str) -> bool:
    return node_id in _SHARED_PSEUDO


def _needs_namespacing(node_id: str) -> bool:
    return node_id == "principal:*" or node_id.startswith("service:")


def _ns(account: str, node_id: str) -> str:
    """Namespace a per-account pseudo-node so it cannot collide across accounts."""
    return f"acct:{account}:{node_id}"


def _account_of(arn: str) -> str:
    if isinstance(arn, str) and re.fullmatch(r"\d{12}", arn):
        return arn
    parts = arn.split(":") if isinstance(arn, str) else []
    return parts[4] if len(parts) >= 5 else ""


@dataclass(frozen=True)
class CrossAccountHop:
    """One stitched cross-account assume-role hop, for evidence + the report."""
    src_account: str
    dst_account: str
    grantor: str          # the node in src_account that can assume (a principal or its root)
    target_role: str      # the role ARN in dst_account that is assumed
    conditioned: bool     # the trust (or the stitched reach) carries a condition


def union_graphs(account_graphs: Dict[str, dict]) -> SecurityGraph:
    """Merge per-account ``graph_full`` dicts into one graph. Pure: the inputs are not
    mutated. Per-account pseudo-nodes are namespaced; ``internet`` is shared; real ARNs
    merge by identity. Accounts are processed in sorted order for determinism."""
    g = SecurityGraph()
    for account in sorted(account_graphs):
        gd = account_graphs[account] or {}
        for n in gd.get("nodes", []):
            nid = n.get("id")
            if nid is None:
                continue
            props = {k: v for k, v in n.items() if k not in ("id", "kind")}
            g.add_node(_ns(account, nid) if _needs_namespacing(nid) else nid,
                       n.get("kind", "Unknown"), **props)
        for e in gd.get("edges", []):
            s, d = e.get("source"), e.get("target")
            if s is None or d is None:
                continue
            if _needs_namespacing(s):
                s = _ns(account, s)
            if _needs_namespacing(d):
                d = _ns(account, d)
            props = {k: v for k, v in e.items() if k not in ("source", "target", "kind")}
            g.add_edge(s, d, e.get("kind", "RELATED"), **props)
    return g


# Identity-plane edge kinds over which a principal in an account can reach the stub that
# represents "this account's principals" when a trust names the account ROOT. We treat any
# IAM principal already in the account's graph as a candidate grantor for a :root trust.
_GRANTOR_KINDS = ("IAMRole", "IAMUser", "IAMPrincipal", "InstanceProfile")


def stitch_cross_account_edges(
    g: SecurityGraph, onboarded: List[str]
) -> List[CrossAccountHop]:
    """Connect the dead-end external-principal stubs to real grantor nodes, turning each
    into a traversable cross-account ``CAN_ASSUME`` hop. Returns the stitched hops.

    A stub is a node carrying ``external=True`` (an ``IAMPrincipalRef`` the trust named, or
    an ``AWSAccount`` ``:root`` reference) that has a ``CAN_ASSUME`` edge into a role. For
    each such stub whose account is ALSO onboarded, we add an edge FROM the grantor side
    INTO the stub, so the existing path engine can traverse grantor → stub → role → ….
      * specific-principal stub (``…:role/x`` / ``…:user/x``): the grantor is that exact
        node if the source account's graph has it; else the source account root as a
        conditioned reach (the principal exists but we did not scan it into a node).
      * root stub (``…:root``): the grantor is every IAM principal in the source account —
        modeled as a single edge from a synthesized ``AWSAccount`` anchor to keep the hop
        count honest (one account-level trust, not one edge per principal).
    """
    onboarded_set = set(onboarded)
    hops: List[CrossAccountHop] = []
    node_ids = {n["id"] for n in g.nodes()}

    # Index: for a root trust we need an anchor that the account's principals reach. Use the
    # account-root node if present, else synthesize one and connect it to the account's
    # principals so reachability flows through it.
    def _account_anchor(account: str) -> str:
        anchor = f"{account}:root-estate"
        if anchor not in node_ids:
            g.add_node(anchor, "AWSAccount", account=account, estate_anchor=True)
            node_ids.add(anchor)
            # every IAM principal in this account can act as that account (for a :root trust)
            for n in g.nodes():
                if n["kind"] in _GRANTOR_KINDS and _account_of(n["id"]) == account:
                    g.add_edge(n["id"], anchor, "CAN_ASSUME", has_condition=False,
                               cross_account_anchor=True)
        return anchor

    # Find the stubs: a node flagged external that is the SOURCE of a CAN_ASSUME edge.
    for n in list(g.nodes()):
        if not n.get("props", {}).get("external"):
            continue
        stub_id = n["id"]
        src_account = _account_of(stub_id)
        if not src_account or src_account not in onboarded_set:
            continue                               # never invent a hop from an unscanned account
        out = g.out_edges(stub_id, {"CAN_ASSUME"})
        if not out:
            continue
        is_root = stub_id.endswith(":root")
        # Is the stub already reachable on its own? When the external principal is a specific
        # ARN that the source account ALSO scanned, the union merged the two nodes by id, so
        # the stub is already wired into the source account's graph and needs no new edge —
        # but it is still a real cross-account hop, so we still record it.
        already_reachable = (not is_root) and _has_inbound_reach(g, stub_id)
        for edge in out:
            target_role = edge["dst"]
            dst_account = _account_of(target_role)
            if dst_account == src_account:
                continue                           # not actually cross-account
            trust_cond = bool(edge.get("props", {}).get("has_condition"))
            if already_reachable:
                grantor = stub_id                  # the merged principal is the grantor itself
                cond = trust_cond
            else:
                # Not independently reachable: route through the source account's anchor. A
                # :root trust means "any principal in the account"; a specific principal the
                # source did not scan into a reachable node is a conditioned reach.
                grantor = _account_anchor(src_account)
                cond = trust_cond if is_root else True
                g.add_edge(grantor, stub_id, "CAN_ASSUME", has_condition=cond,
                           cross_account=True)
            hops.append(CrossAccountHop(
                src_account=src_account, dst_account=dst_account,
                grantor=grantor, target_role=target_role, conditioned=cond))
    return hops


def _has_inbound_reach(g: SecurityGraph, node_id: str) -> bool:
    """Does any edge point INTO node_id? (cheap dead-end test)."""
    for e in g.edges():
        if e["dst"] == node_id:
            return True
    return False


def build_estate_graph(
    account_graphs: Dict[str, dict]
) -> Tuple[SecurityGraph, List[CrossAccountHop]]:
    """Union the per-account graphs and stitch the cross-account hops. The one entry point
    the hub calls: returns the estate graph ready for ``aws_correlate.enumerate_paths`` and
    the list of stitched hops (evidence). Onboarded = the accounts actually supplied."""
    g = union_graphs(account_graphs)
    hops = stitch_cross_account_edges(g, list(account_graphs.keys()))
    return g, hops
