"""Security Command Center findings for a GCP scope, as detections on the access graph
(docs/MULTICLOUD_ROADMAP.md §6.2, the first bought signal; the CDR-lite pattern of
``aws_cdr`` on the GCP graph).

PUSH-only and read-only on the scanned estate: the operator exports Security Command
Center findings to Pub/Sub (the standard continuous export) and posts them to the hub, as
bare ``Finding`` objects or as the ``NotificationMessage`` envelopes the export produces.
Nothing here calls Google; no SDK is imported.

* ``normalize_scc`` keeps ACTIVE, unmuted findings and maps them onto the provider-neutral
  ``cnapp_signals.Detection``. The finding's ``resourceName`` is a Cloud Asset Inventory
  full name, which is exactly how the GCP graph keys its nodes, so the join is the id
  itself; a service account resource maps to its identity node. A resource the scope's
  graph does not hold is an ``unmapped`` detection, never folded onto another scope's node
  and never dropped.
* ``compute_verdicts`` folds each detection as a ``THREAT_ON`` edge (the same edge the AWS
  plane uses, never a traversable hop), re-runs the shared path engine with the GCP
  vocabulary over every admin terminal in the scope, and escalates a detection on an
  internet-to-admin or internet-to-classified-data path, or directly on a classified
  store, to an incident. With no ``internet`` node (no scan yet) reachability collapses
  honestly and detections rank by their own band. The search is bounded per connected
  component (``cnapp_estate.paths_through``); a reachable node it could not settle is
  ``reachability_complete: False`` with the reason, and escalated rather than read as
  off-path.

The verdict rows are shaped as ``aws_cdr.compute_detection_verdicts`` shapes them, so the
hub's detection store, the incident routes and the console read them unchanged.
"""
from __future__ import annotations

import base64
import binascii
import json
from typing import Dict, List, Mapping, Optional, Tuple

from engine import aws_cdr, aws_correlate, aws_deepplane, cnapp_correlate as C, cnapp_signals
from engine import cnapp_estate, gcp_graph
from engine.aws_graph import SecurityGraph

Detection = cnapp_signals.Detection
SOURCE = "scc"

_SEVERITY = {"CRITICAL": (9.0, "Critical"), "HIGH": (7.5, "High"), "MEDIUM": (5.0, "Medium"),
             "LOW": (2.0, "Low")}
#: The envelope keys of a Pub/Sub NotificationMessage (Security Command Center's
#: continuous export): the finding, and the resource it is about.
ENVELOPE_KEYS = ("finding", "resource")
#: The keys of a Pub/Sub PUSH delivery, the body Pub/Sub posts to an HTTP endpoint:
#: ``{"message": {"data": <base64 NotificationMessage>, "attributes", "messageId", ...},
#: "subscription": ...}``. Pub/Sub's, not Security Command Center's.
PUSH_KEYS = ("message", "data", "subscription")


class MalformedEnvelope(ValueError):
    """A Pub/Sub push delivery whose message does not decode to a Security Command Center
    notification. Raised, never swallowed: acknowledging it would lose the finding."""


def _unwrap_push(event: Mapping) -> Mapping:
    """The NotificationMessage inside a Pub/Sub push delivery; the event itself when it is
    not one. A push delivery whose data is absent, not base64, not JSON, or not a finding
    raises MalformedEnvelope, because answering 200 with nothing normalised would make
    Pub/Sub acknowledge, and drop, the finding."""
    message = event.get("message")
    if not isinstance(message, Mapping) or "finding" in event or "name" in event:
        return event
    data = message.get("data")
    if not isinstance(data, str) or not data:
        raise MalformedEnvelope("a Pub/Sub push message without base64 data")
    try:
        inner = json.loads(base64.b64decode(data, validate=True).decode("utf-8"))
    except (binascii.Error, ValueError) as e:
        raise MalformedEnvelope(f"a Pub/Sub push message whose data is not base64 JSON: {e}")
    if not isinstance(inner, Mapping) or not (
            isinstance(inner.get("finding"), Mapping) or inner.get("name")):
        raise MalformedEnvelope("a Pub/Sub push message that carries no Security Command "
                                "Center finding")
    return inner


def normalize_scc(event: Mapping) -> Optional[Detection]:
    """A Security Command Center finding (or its Pub/Sub envelope, or a Pub/Sub push
    delivery of that envelope) -> a Detection; None for an inactive or muted finding, or
    one with no name. A push delivery that does not decode raises MalformedEnvelope."""
    event = _unwrap_push(event)
    f = event.get("finding") if isinstance(event.get("finding"), Mapping) else event
    res = event.get("resource") if isinstance(event.get("resource"), Mapping) else {}
    name = str(f.get("name") or "")
    if not name:
        return None
    if str(f.get("state") or "ACTIVE").upper() != "ACTIVE":
        return None
    if str(f.get("mute") or "").upper() == "MUTED":
        return None
    category = str(f.get("category") or "")
    finding_class = str(f.get("findingClass") or "")
    severity, band = _SEVERITY.get(str(f.get("severity") or "").upper(), (0.0, "Unknown"))
    resource = str(f.get("resourceName") or res.get("name") or "")
    mitre = f.get("mitreAttack") if isinstance(f.get("mitreAttack"), Mapping) else {}
    # The CAI name is also the detection's node KEY: the hub stores it with the verdict
    # (cdr_detections.node_key) whether or not it resolved, so a finding posted before the
    # scan that draws its resource re-resolves on the next refresh instead of staying
    # unmapped for good.
    return Detection(
        id=f"scc:{name}", source=SOURCE, type=category, title=category or finding_class,
        severity=severity, band=band, node_kind=None, node_key=resource or None,
        resource_arn=resource or None,
        first_seen=str(f.get("eventTime") or f.get("createTime") or "") or None,
        evidence={
            "finding_class": finding_class,
            "category": category,
            "resource_type": str(res.get("type") or ""),
            "project": str(res.get("projectName") or ""),
            "primary_tactic": str(mitre.get("primaryTactic") or ""),
            "primary_techniques": [str(t) for t in (mitre.get("primaryTechniques") or [])],
            "external_uri": str(f.get("externalUri") or ""),
            "module": str(f.get("moduleName") or ""),
        })


def resolve_node(graph: SecurityGraph, det: Detection) -> Tuple[str, str, str]:
    """The graph node a detection is about: its CAI name verbatim, a service account
    resource's identity node, else a flagged ``cdr:unmapped`` node. Returns
    (node_id, node_kind, mapping_status). A stored detection being re-evaluated carries the
    CAI name as its ``node_key`` (its ``node_id`` may be an unmapped or identity node)."""
    rid = str(det.resource_arn or det.node_key or "")
    if rid:
        nd = graph.node(rid)
        if nd:
            return rid, nd["kind"], "resolved"
        if "/serviceAccounts/" in rid:
            sid = gcp_graph.sa_node(rid.rsplit("/", 1)[-1])
            if graph.node(sid):
                return sid, gcp_graph.K_SA, "resolved"
    return f"cdr:unmapped:{det.id}", "CdrUnmapped", "unmapped"


def resolve_exact(graph: SecurityGraph, det: Detection) -> Tuple[str, str, str]:
    """The node a detection names by its exact id (``resource_arn``, else ``node_key``),
    else a flagged ``cdr:unmapped`` node. The resolver for a scope whose graph keys its
    nodes by the provider's own resource ids (Azure)."""
    rid = str(det.resource_arn or det.node_key or "")
    nd = graph.node(rid) if rid else None
    if nd:
        return rid, nd["kind"], "resolved"
    return f"cdr:unmapped:{det.id}", "CdrUnmapped", "unmapped"


def _entries(g: SecurityGraph) -> set:
    """The path sources: the internet, and every federation entry it exposes."""
    out = {"internet"}
    for e in g.out_edges("internet", {"EXPOSED_TO"}):
        if (g.node(e["dst"]) or {}).get("kind") == gcp_graph.K_WIF:
            out.add(e["dst"])
    return out


def compute_verdicts(graph_dict: Optional[dict], detections: List[Detection], *,
                     vocab: Optional[C.Vocabulary] = None, uncond=None, entries=None,
                     resolve=None) -> Tuple[Dict[str, dict], List[dict], SecurityGraph]:
    """Fold, re-rank, escalate. Returns ({detection_id: verdict}, [incident, ...], graph),
    the verdict rows in the hub's detection-store shape.

    The keywords name another cloud's vocabulary, edge predicate, path entries and node
    resolver; left out, they are Google Cloud's. An Azure scope's detections go through
    here with ``azure_graph``'s (the hub's ``_detection_verdicts``)."""
    vocab = vocab or gcp_graph.VOCAB
    uncond = uncond or gcp_graph._uncond
    entries = entries or _entries
    resolve = resolve or resolve_node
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
