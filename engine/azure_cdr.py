"""Detections on an Azure scope, joined to the Azure access graph and escalated with its
vocabulary (AccuKnox parity P7.1; the CDR-lite pattern of ``gcp_cdr`` on the Azure graph).

The detections come from the Azure Activity Log and Entra rule pack
(``azure_cdr_rules``). This module is only the join and the escalation, both reused:

* **The join is the id.** ``azure_graph`` keys a resource by its ARM resource id,
  lowercased, and a principal by ``ow:azure:principal:<object id>``. An Activity Log
  ``resourceId`` is that id in whatever case the export wrote it (an Event Hubs export
  can write it in capitals), so the join lowercases it. A user-assigned managed identity
  is a principal node that carries its ARM id as ``resource_id``; an event about the
  identity resource joins to it through that. A key the scope's graph does not hold is
  ``unmapped``: never folded onto another scope's node, never dropped.
* **Escalation** is ``cnapp_cdr.compute_verdicts`` with the Azure path vocabulary and
  edge predicate the scan ranks its own paths with (``azure_graph.VOCAB``,
  ``azure_graph._uncond``), so a detection verdict and the scan cannot disagree.

Pure: no I/O.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from engine import azure_graph, cnapp_cdr, cnapp_signals
from engine.aws_graph import SecurityGraph

Detection = cnapp_signals.Detection


def _identity_index(g: SecurityGraph) -> Dict[str, str]:
    """{lowercased ARM id: node} for every node that carries the ARM id of the resource
    it stands for (a user-assigned managed identity's principal node)."""
    out = {}
    for n in g.nodes():
        rid = (n.get("props") or {}).get("resource_id")
        if rid:
            out.setdefault(str(rid).lower(), n["id"])
    return out


def node_for(g: SecurityGraph, key: Optional[str],
             index: Optional[Dict[str, str]] = None) -> Optional[str]:
    """The node of ``g`` a detection key names, or None."""
    k = str(key or "")
    if not k:
        return None
    if g.node(k) is not None:
        return k
    low = k.lower()
    if g.node(low) is not None:
        return low
    if low.startswith("/subscriptions/"):
        return (index if index is not None else _identity_index(g)).get(low)
    return None


def known(g: SecurityGraph):
    """A ``key -> bool`` predicate over ``g`` (the rule pack's choice of join key)."""
    index = _identity_index(g)
    return lambda key: node_for(g, key, index) is not None


def resolve_node(g: SecurityGraph, det: Detection) -> Tuple[str, str, str]:
    """(node_id, node_kind, mapping_status) for a detection. A stored detection being
    re-evaluated carries its key as ``node_key`` (its ``node_id`` may be unmapped)."""
    nid = node_for(g, det.resource_arn) or node_for(g, det.node_key)
    if nid:
        return nid, g.node(nid)["kind"], "resolved"
    return f"cdr:unmapped:{det.id}", "CdrUnmapped", "unmapped"


def compute_verdicts(graph_dict: Optional[dict], detections: List[Detection]
                     ) -> Tuple[Dict[str, dict], List[dict], SecurityGraph]:
    """Fold, re-rank, escalate, with the Azure join and the Azure vocabulary. Returns
    ({detection_id: verdict}, [incident, ...], graph) in the hub's detection-store shape."""
    return cnapp_cdr.compute_verdicts(graph_dict, detections, resolve=resolve_node,
                                      entries=lambda g: {"internet"},
                                      uncond=azure_graph._uncond, vocab=azure_graph.VOCAB)
