"""The detection-escalation loop every non-AWS cloud shares (the CDR-lite pattern of
``aws_cdr`` on a provider's own graph).

``gcp_cdr`` built it first, for Security Command Center findings on the GCP graph. The
Azure audit-log pack (P7.1, ``azure_cdr``) needs exactly the same loop over the Azure
graph, so it lives here, parameterised by what differs between clouds:

* ``resolve(graph, detection) -> (node_id, node_kind, mapping_status)``: how a
  detection joins the provider's graph. A resource the scope's graph does not hold is
  ``unmapped`` (a flagged ``cdr:unmapped:<id>`` node), never folded onto another node.
* ``entries(graph)``: the path sources (the internet, plus any federation entry).
* ``uncond`` and ``vocab``: the provider's edge predicate and path vocabulary, the same
  ones its scan ranks paths with (``cnapp_correlate``), so a detection verdict and a
  scan verdict cannot disagree.

Fold, re-rank, escalate: each detection is folded as a ``THREAT_ON`` edge (the AWS plane's
edge, never a traversable hop); the bounded per-component search
(``cnapp_estate.paths_through``) asks only about the nodes a detection fired on; a
detection on an internet-to-admin or internet-to-classified-data path, or directly on a
classified store, is an incident. A reachable node the search could not settle is
escalated with ``reachability_complete: False``, never read as off-path. With no
``internet`` node (no scan yet) reachability collapses honestly and detections rank by
their own band.

The verdict rows are shaped as ``aws_cdr.compute_detection_verdicts`` shapes them, so the
hub's detection store, the incident routes and the console read every cloud alike.

Pure: no I/O.
"""
from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from engine import aws_cdr, aws_correlate, aws_deepplane, cnapp_correlate as C, cnapp_estate
from engine.aws_graph import SecurityGraph

Resolver = Callable[[SecurityGraph, object], Tuple[str, str, str]]


def compute_verdicts(graph_dict: Optional[dict], detections: Iterable, *,
                     resolve: Resolver, entries: Callable[[SecurityGraph], Set[str]],
                     uncond: Callable[[dict], bool], vocab: C.Vocabulary
                     ) -> Tuple[Dict[str, dict], List[dict], SecurityGraph]:
    """Returns ({detection_id: verdict}, [incident, ...], graph), the verdict rows in the
    hub's detection-store shape, incidents highest priority first."""
    g = SecurityGraph.from_dict(graph_dict or {})
    resolved = []
    for det in detections:
        node_id, node_kind, status = resolve(g, det)
        aws_cdr.emit_threat_edges(g, node_id, node_kind, det)
        resolved.append((det, node_id, node_kind, status))

    admins = {n["id"] for n in g.nodes("AdminCapability")}
    crowns = set(C.crown_nodes(g))
    threatened = {e["dst"] for e in g.edges("THREAT_ON")}
    through = cnapp_estate.Through()
    reach_internet: set = set()
    if g.node("internet") is not None:
        # Only the paths through a node a detection fired on, one component at a time
        # (cnapp_estate.paths_through). One whole-graph call returned the top 200 paths,
        # and kept 25 routes per (entry, admin): a detection on any other path's node
        # read as "not on a path", and was never an incident.
        through = cnapp_estate.paths_through(
            g, entries(g), admins, crowns, {node_id for _d, node_id, _k, _s in resolved},
            uncond, aws_deepplane.is_exploitable, lambda nid: nid in threatened,
            vocab=vocab)
        reach_internet = set(g.reachable("internet", vocab.path_edges, max_hops=64))

    verdicts: Dict[str, dict] = {}
    incidents: List[dict] = []
    for det, node_id, node_kind, status in resolved:
        if det.id in verdicts:
            continue
        ps = through.paths.get(node_id, [])
        # Unsettled matters only where a path could exist: no path from the internet
        # passes a node the internet does not reach.
        unsettled = through.unsettled.get(node_id) if node_id in reach_internet else None
        on_path = bool(ps)
        hits_crown = node_id in crowns
        reaches_crown = any(p.terminal_kind == "data" for p in ps)
        if ps:
            best = max(ps, key=lambda p: p.score)
            score, driving = int(best.score), " -> ".join(best.nodes)
        elif hits_crown:
            score, driving = max(aws_cdr._band_score(det.band), 55), None
        else:
            score, driving = aws_cdr._band_score(det.band), None
        # A reachable node the bounded search could not settle is escalated, not read as
        # off-path: an incomplete search never de-escalates a detection.
        incident = on_path or hits_crown or (unsettled is not None and not ps)
        v = {
            "id": det.id, "source": det.source, "type": det.type, "title": det.title,
            "node_id": node_id, "node_kind": node_kind, "node_key": det.node_key,
            "mapping_status": status,
            "severity": det.severity, "band": det.band,
            "on_attack_path": on_path, "reaches_crown": reaches_crown,
            "hits_crown_node": hits_crown, "reachable_from_internet": node_id in reach_internet,
            "priority_score": score, "priority_band": aws_correlate._severity(score),
            "driving_path": driving, "incident": incident,
            "reachability_complete": unsettled is None, "reachability_note": unsettled,
            "first_seen": det.first_seen,
        }
        verdicts[det.id] = v
        if incident:
            incidents.append(v)
    incidents.sort(key=lambda x: x["priority_score"], reverse=True)
    return verdicts, incidents, g
