"""External Attack Surface Management (EASM) + validated exploit paths.

The outside-in view MonitorCloud did not have: every internet-facing asset the
correlation graph already proved reachable (the ``internet`` node's out-edges),
joined to the config-validated attack paths that begin at it.

"Validated" here is precise and charter-honest. MonitorCloud is agentless and
read-only, so it never sends a packet at a target — "validated" does NOT mean
actively exploited. It means proven end-to-end by EFFECTIVE CONFIGURATION: the
four-gate internet-reachability oracle (``aws_exposure`` — public entry AND an
active IGW default route AND a security group opening the port AND a stateless
NACL permitting both directions) for the entry, and the exploitability gate in
``aws_correlate.enumerate_paths`` (an exploitable/KEV workload on the chain, or a
directly authoritative public crown) for the rest. An asset is a *validated
exploit-path anchor* when at least one UNCONDITIONED path from it reaches a crown
jewel or an admin capability — a toxic combination, not a theoretical edge.

Pure and boto3-free. It consumes the serialized graph + attack-path dicts that
already live in every scan payload; it issues no AWS calls. The scanner computes
it at scan time to fire EASM-01; the hub service recomputes it on demand for the
API, exactly like ``get_blast_radius`` — the logic is single-sourced here, and the
frontend mirror (``lib/easm.ts``) re-derives the same shape from the same base
fixtures in sample mode.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from engine import cnapp_kinds
from engine.aws_exposure import SENSITIVE_PORTS

# Internet-origin edge kinds that make up the external attack surface. EXPOSED_TO
# is the path-relevant one (it is in aws_correlate.E_PATH, so enumerate_paths
# traverses it); the rest are real exposure the graph records but does NOT walk as
# a path hop, so they can never anchor a validated exploit path and are surfaced as
# context (a dangling-DNS takeover, a publicly shared image/secret, an
# internet-assumable role).
_SURFACE_EDGES = ("EXPOSED_TO", "CAN_TAKEOVER", "SHARED_IMAGE", "SHARED_SECRET",
                  "CAN_ASSUME")
_PATH_EDGE = "EXPOSED_TO"

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "": 0}

_BASIS_DEFAULT = {
    "EXPOSED_TO": "4-gate-reachable",
    "CAN_TAKEOVER": "dangling-dns",
    "SHARED_IMAGE": "public-image",
    "SHARED_SECRET": "public-secret",
    "CAN_ASSUME": "internet-assumable-role",
}


#: An EXPOSED_TO edge with no basis of its own, per provider. AWS's comes from the
#: four-gate oracle (aws_exposure); Azure's and Google Cloud's from their own gates on
#: cnapp_exposure, which are not AWS's four, so they are not called that.
_EXPOSED_BASIS = {"aws": "4-gate-reachable"}
_EXPOSED_BASIS_OTHER = "config-reachable"


def _basis(edge_kind: str, provider: str) -> str:
    if edge_kind == _PATH_EDGE:
        return _EXPOSED_BASIS.get(provider, _EXPOSED_BASIS_OTHER)
    return _BASIS_DEFAULT.get(edge_kind, edge_kind)


def _label(g, nid: str) -> str:
    nd = g.node(nid) or {}
    nm = (nd.get("props") or {}).get("name")
    return nm or nid.split("/")[-1].split(":::")[-1]


def _region_from_arn(nid: str) -> Optional[str]:
    # arn:aws:<svc>:<region>:<account>:...  — region is the 4th colon field
    if isinstance(nid, str) and nid.startswith("arn:"):
        parts = nid.split(":")
        if len(parts) > 3 and parts[3]:
            return parts[3]
    return None


def _sensitive_services(ports_summary) -> List[str]:
    """Service names (SSH/RDP/MySQL/...) whose port falls inside the exposed ranges.

    ``ports_summary`` is the compact string the EXPOSED_TO edge carries from
    ``aws_exposure.iter_exposed_ports`` — e.g. ``"tcp/22, tcp/443, tcp/3306-3310"``.
    Parsing is defensive: a malformed token is skipped, never raised on."""
    if not isinstance(ports_summary, str) or not ports_summary.strip():
        return []
    found = set()
    for tok in ports_summary.split(","):
        tok = tok.strip()
        if "/" not in tok:
            continue
        rng = tok.split("/", 1)[1].strip()
        try:
            if "-" in rng:
                lo_s, hi_s = rng.split("-", 1)
                lo, hi = int(lo_s), int(hi_s)
            else:
                lo = hi = int(rng)
        except ValueError:
            continue
        if lo > hi:
            lo, hi = hi, lo
        for port, name in SENSITIVE_PORTS.items():
            if lo <= port <= hi:
                found.add(name)
    return sorted(found)


def _paths_from(asset_id: str, paths: List[dict]) -> List[dict]:
    """Attack paths whose first hop out of ``internet`` lands on ``asset_id``.

    Every path produced by enumerate_paths starts at the ``internet`` source, so
    ``edges[0]`` is ``[internet, <asset>, "EXPOSED_TO"]`` — the reliable join key
    from a surface asset to the validated chains it anchors."""
    out = []
    for p in paths:
        edges = p.get("edges") or []
        if edges and len(edges[0]) >= 2 and edges[0][1] == asset_id:
            out.append(p)
    return out


def _asset_severity(worst_path_sev: str, has_paths: bool, sensitive: bool,
                    edge_kind: str) -> str:
    """Severity of a surface entry.

    When the asset anchors ranked paths, the gated-multiplicative path scoring has
    already decided the band (CRITICAL..LOW) — defer to it. Otherwise it is
    exposed but no validated path to anything of value was found: a dangling-DNS
    takeover or an internet-reachable sensitive port is still HIGH; a plain
    internet-reachable workload is MEDIUM; shared-image/secret/assumable context is
    LOW."""
    if has_paths and worst_path_sev:
        return worst_path_sev
    if edge_kind == "CAN_TAKEOVER":
        return "HIGH"
    if sensitive:
        return "HIGH"
    if edge_kind == _PATH_EDGE:
        return "MEDIUM"
    return "LOW"


def _kubernetes(props: dict) -> Optional[dict]:
    """What the load balancer's controller tags say it fronts (feature 12), or None when
    the scan drew no such fact. ``read: False`` is "the tags could not be read", which is
    never "not Kubernetes"."""
    if props.get("k8s_tags_read") is False:
        return {"read": False, "cluster": None, "service": None, "ingress": None,
                "controller": None}
    if not any(props.get(k) for k in ("k8s_cluster", "k8s_service", "k8s_ingress")):
        return None
    return {"read": True, "cluster": props.get("k8s_cluster"),
            "service": props.get("k8s_service"), "ingress": props.get("k8s_ingress"),
            "controller": props.get("k8s_controller")}


#: The edge a front reaches the workloads behind it by.
_FRONT_EDGE = "TARGETS"
#: How far behind a front the "why exposed" chain follows, and how many hops it lists.
WHY_DEPTH = 4
WHY_HOPS_CAP = 12


def _why(g, nid: str) -> dict:
    """What sits behind an internet-facing asset, hop by hop (feature 7): each
    ``TARGETS`` edge the graph holds from it, breadth first. Every hop is an edge a scan
    drew; nothing is inferred. Capped, and says so."""
    hops: List[dict] = []
    seen = {nid}
    frontier = [nid]
    for _ in range(WHY_DEPTH):
        nxt: List[str] = []
        for src in frontier:
            for e in sorted(g.out_edges(src, {_FRONT_EDGE}), key=lambda x: x["dst"]):
                dst = e["dst"]
                if dst in seen:
                    continue
                seen.add(dst)
                nxt.append(dst)
                hops.append({"from": src, "id": dst,
                             "kind": (g.node(dst) or {}).get("kind") or "Unknown",
                             "label": _label(g, dst)})
        frontier = nxt
        if not frontier:
            break
    return {"hops": hops[:WHY_HOPS_CAP], "hops_total": len(hops),
            "hops_truncated": len(hops) > WHY_HOPS_CAP}


#: The ranking factors (feature 11): key -> (group, label). "attractive" is what an
#: attacker gains at the asset; "discoverable" is how easily it is found. Each is a fact
#: a scan read. They ORDER the list within a severity; they never hide an asset, change
#: its severity, or add up to a score.
FACTORS: Dict[str, tuple] = {
    "sensitive_port": ("attractive", "Admin or sensitive port open"),
    "no_edge_auth": ("attractive", "No authentication at the edge"),
    "login_surface": ("attractive", "Login surface"),
    "reaches_crown": ("attractive", "A validated path reaches crown-jewel data"),
    "reaches_admin": ("attractive", "A validated path reaches admin"),
    "ai_endpoint": ("attractive", "AI endpoint"),
    "certificate_expiring": ("attractive", "Serves a certificate that expires soon"),
    "public_dns_name": ("discoverable", "Has a public DNS name"),
}


def _factor(key: str, evidence: str) -> dict:
    group, label = FACTORS[key]
    return {"factor": key, "group": group, "label": label, "evidence": evidence}


#: A certificate this close to its expiry (or past it) is a ranking factor (feature 10).
CERT_SOON_SECONDS = 30 * 86400


def _factors(kind: str, props: dict, sensitive: List[str], mine: List[dict],
             now: Optional[int] = None) -> List[dict]:
    out: List[dict] = []
    not_after = props.get("cert_not_after")
    if now is not None and isinstance(not_after, int)             and not_after - int(now) <= CERT_SOON_SECONDS:
        days = (not_after - int(now)) // 86400
        out.append(_factor("certificate_expiring", (
            f"the certificate record expired {abs(days)} day(s) ago" if days < 0 else
            f"the certificate record expires in {days} day(s)")
            + "; read from the record, not from what the endpoint serves"))
    if sensitive:
        out.append(_factor("sensitive_port", ", ".join(sensitive)))
    if props.get("authless") is True:
        out.append(_factor("no_edge_auth",
                           f"auth posture: {props.get('auth_posture') or 'unauthenticated'}"))
    elif kind == "LoadBalancer" and props.get("auth_posture") == "authenticated":
        out.append(_factor("login_surface", "the listener authenticates users "
                                            "(authenticate-oidc or authenticate-cognito)"))
    if any(p.get("terminal_kind") == "data" for p in mine):
        out.append(_factor("reaches_crown", "attack path to a data store"))
    if any(p.get("terminal_kind") == "admin" for p in mine):
        out.append(_factor("reaches_admin", "attack path to an admin capability"))
    if cnapp_kinds.kind_info(kind).node_class == "AI":
        out.append(_factor("ai_endpoint", kind))
    return out


def rank(assets: List[dict]) -> List[dict]:
    """Worst first: severity, then how many ranking factors the asset carries, then its
    highest path score, then id (deterministic)."""
    return sorted(assets, key=lambda a: (-_SEV_RANK.get(a.get("severity", ""), 0),
                                         -len(a.get("factors") or ()),
                                         -int(a.get("max_path_score") or 0),
                                         str(a.get("id", ""))))


def add_dns_names(surface: dict, names: Dict[str, List[str]], *, read: bool) -> dict:
    """Put on each asset the public DNS names that point at it (feature 7) and, where it
    has one, the ``public_dns_name`` factor (feature 11); then re-rank. ``read`` is
    whether every DNS inventory behind ``names`` was read whole: when it was not, an
    asset with no name listed has ``dns_names_read: False``, never "no DNS name"."""
    for a in surface.get("assets") or []:
        mine = sorted(names.get(a.get("id")) or [])
        a["dns_names"] = mine[:DNS_NAMES_CAP]
        a["dns_names_total"] = len(mine)
        a["dns_names_read"] = bool(read)
        fs = [f for f in a.get("factors") or [] if f.get("factor") != "public_dns_name"]
        if mine:
            fs.append(_factor("public_dns_name", mine[0] if len(mine) == 1
                              else f"{mine[0]} and {len(mine) - 1} more"))
        a["factors"] = fs
    surface["assets"] = rank(surface.get("assets") or [])
    return surface


#: How many DNS names one asset lists; ``dns_names_total`` is the true count.
DNS_NAMES_CAP = 20


def _asset(g, e: dict, paths: List[dict], provider: str = "aws",
           now: Optional[int] = None) -> dict:
    nid = e["dst"]
    nd = g.node(nid) or {}
    props = nd.get("props") or {}
    # SecurityGraph stores edge attributes under a nested "props" key
    # ({"src","dst","kind","props":{...}}), so read from there, not off the edge.
    ep = e.get("props") or {}
    conditioned = bool(ep.get("conditioned") or ep.get("has_condition"))

    # Only EXPOSED_TO entries are traversed by enumerate_paths, so only they can
    # carry validated paths; the rest report zero and are pure surface context.
    mine = _paths_from(nid, paths) if e["kind"] == _PATH_EDGE else []
    uncond = [p for p in mine if not p.get("conditioned")]
    validated = bool(uncond)
    max_score = max((int(p.get("score") or 0) for p in mine), default=0)
    worst_sev = ""
    for p in mine:
        if _SEV_RANK.get(p.get("severity", ""), 0) > _SEV_RANK.get(worst_sev, 0):
            worst_sev = p.get("severity", "")

    ports = ep.get("ports")
    sensitive = _sensitive_services(ports)

    return {
        "id": nid,
        "kind": nd.get("kind") or "Unknown",
        "label": _label(g, nid),
        "region": props.get("region") or props.get("location") or _region_from_arn(nid),
        "exposure": {
            "edge_kind": e["kind"],
            "basis": ep.get("basis") or _basis(e["kind"], provider),
            # the provider's own words for how it is exposed (Google Cloud states it on
            # the edge: "allUsers as roles/storage.objectViewer"); None when not stated
            "via": ep.get("via"),
            "family": ep.get("family"),
            "ports": ports,
            "ip_kind": ep.get("ip_kind"),
            "stable": bool(ep.get("stable")),
            "authoritative": bool(ep.get("authoritative")),
            "scheme": props.get("scheme"),
            "auth_posture": props.get("auth_posture"),
            "sensitive_services": sensitive,
        },
        "reachability": "conditioned" if conditioned else "unconditional",
        "validated_exploit_path": validated,
        "paths": {
            "count": len(mine),
            "max_score": max_score,
            "worst_severity": worst_sev,
            "reaches_admin": any(p.get("terminal_kind") == "admin" for p in mine),
            "reaches_crown": any(p.get("terminal_kind") == "data" for p in mine),
            "kev": any(p.get("kev") for p in mine),
            "active_threat": any(p.get("active_threat") for p in mine),
        },
        "max_path_score": max_score,
        "severity": _asset_severity(worst_sev, bool(mine), bool(sensitive), e["kind"]),
        # what a Kubernetes controller's tags say this load balancer fronts (feature 12)
        "kubernetes": _kubernetes(props),
        # what sits behind it, hop by hop (feature 7)
        "why": _why(g, nid),
        # the facts it is ordered by within its severity (feature 11)
        "factors": _factors(nd.get("kind") or "", props, sensitive, mine, now),
        # the earliest expiry among the certificates a front serves (feature 10): None
        # when it names none; ``read`` False when a named one was not read by the scan
        "certificate": ({"not_after": props.get("cert_not_after"),
                         "read": props.get("cert_expiry_read") is not False}
                        if props.get("cert_ids") else None),
    }


def _empty_counts() -> dict:
    return {"total": 0, "unconditional": 0, "conditioned": 0, "validated_paths": 0,
            "sensitive_ports": 0, "reaches_crown": 0, "reaches_admin": 0,
            "by_kind": {}, "by_severity": {}}


def _counts(assets: List[dict]) -> dict:
    c = _empty_counts()
    c["total"] = len(assets)
    for a in assets:
        c["unconditional" if a["reachability"] == "unconditional" else "conditioned"] += 1
        if a["validated_exploit_path"]:
            c["validated_paths"] += 1
        if a["exposure"]["sensitive_services"]:
            c["sensitive_ports"] += 1
        if a["paths"]["reaches_crown"]:
            c["reaches_crown"] += 1
        if a["paths"]["reaches_admin"]:
            c["reaches_admin"] += 1
        c["by_kind"][a["kind"]] = c["by_kind"].get(a["kind"], 0) + 1
        c["by_severity"][a["severity"]] = c["by_severity"].get(a["severity"], 0) + 1
    return c


def build_surface(g, paths: Optional[List[dict]] = None, provider: str = "aws",
                  now: Optional[int] = None) -> dict:
    """Build the external attack-surface inventory from a graph + its ranked paths.

    ``g`` is a rehydrated ``aws_graph.SecurityGraph``; ``paths`` is the list of
    ``AttackPath.to_dict()`` already stored on the scan. Returns
    ``{"assets": [...], "counts": {...}}``, assets ranked worst-first (severity,
    then max path score, then id — deterministic). An account with no internet node
    returns an empty, well-formed surface. Within a severity, assets are ordered by how
    many ranking factors they carry (``FACTORS``). ``now`` (epoch seconds) is what a
    certificate's expiry is judged against; without it no certificate factor is drawn.
    ``provider`` names the cloud the graph came
    from, so an edge without a basis of its own is described in that cloud's terms."""
    if g is None or g.node("internet") is None:
        return {"assets": [], "counts": _empty_counts()}
    paths = paths or []

    by_id: Dict[str, dict] = {}
    for kind in _SURFACE_EDGES:
        for e in g.out_edges("internet", {kind}):
            a = _asset(g, e, paths, provider, now)
            cur = by_id.get(a["id"])
            # An asset reachable by more than one edge kind keeps the most severe
            # record, but a path-anchoring EXPOSED_TO always wins over context.
            if cur is None:
                by_id[a["id"]] = a
            elif a["validated_exploit_path"] and not cur["validated_exploit_path"]:
                by_id[a["id"]] = a
            elif a["validated_exploit_path"] == cur["validated_exploit_path"] and \
                    _SEV_RANK[a["severity"]] > _SEV_RANK[cur["severity"]]:
                by_id[a["id"]] = a

    merged = rank(list(by_id.values()))
    return {"assets": merged, "counts": _counts(merged)}


#: The checks whose evaluation decides what counts as internet-facing, per provider. A
#: name ending in "-" is a prefix. A failed read under one of them means the surface
#: may be missing assets, so it is listed rather than read as "nothing exposed".
EXPOSURE_CHECKS: Dict[str, tuple] = {
    "aws": ("EXPOSURE-01", "EXPOSURE-02", "EXPOSURE-03", "R53-06"),
    "azure": ("AZ-PATH-",),
    "gcp": ("GCP-PATH-",),
}
#: Providers whose scan draws no internet exposure at all, and what that means.
NOT_MODELLED: Dict[str, str] = {
    "kubernetes": ("Kubernetes exposure is not modelled: the cluster's Services, Ingress "
                   "and Gateway objects are not read, so no in-cluster entry point from "
                   "the internet is drawn."),
}
#: What each provider's exposure model draws, where it is narrower than "everything
#: internet-facing". Stated on every surface of that provider, read or not, so an empty
#: list is never taken to cover what is not modelled. Each is read from the code that
#: draws the edges (engine/azure_graph.py) or the provider's guide
#: (docs/claude/multicloud-gcp.md, "Not drawn yet").
MODEL_LIMITS: Dict[str, tuple] = {
    "azure": ("Azure exposure is drawn for network interfaces, the public load balancers "
              "and application gateways in front of them, and anonymously readable blob "
              "containers. Other internet-facing Azure services are not drawn.",),
    "gcp": ("Google Cloud L7 fronts are not drawn: a backend service's members are not in "
            "Cloud Asset Inventory, so a load balancer never exposes an instance here. "
            "Cloud Armor and IAP are not read.",),
}
#: How a check words "this could not be read or decided" in its result message.
_NOT_READ_MARKERS = ("NOT EVALUATED", "UNDETERMINED", "could not be determined")
NOT_READ_CAP = 200


def _exposure_check(check_id: str, names) -> bool:
    return any(check_id == n or (n.endswith("-") and check_id.startswith(n)) for n in names)


def surface_coverage(provider: str, results, coverage) -> dict:
    """What the surface could not see, from what the stored scan already says.

    NEVER A FALSE CLEAN (CLAUDE.md rule 2). An empty surface is "no internet-facing
    asset among what was read", and only that. This lists what was not read:

    * ``not_read``: each NOT EVALUATED / UNDETERMINED result of a check that decides
      exposure (``EXPOSURE_CHECKS``), and each such check the coverage ledger records as
      not evaluated, with its reason;
    * ``unscanned_regions``: regions the scan did not cover;
    * ``exposure_read``: whether the exposure checks ran in this scan at all;
    * ``notes``: a provider whose exposure is not modelled says so;
    * ``limits``: what the provider's exposure model does not draw (``MODEL_LIMITS``).
      They do not make a surface incomplete, which is about what was READ, but every
      screen states them beside it.

    ``complete`` is True only when the exposure checks ran, nothing was left unread and
    no region was skipped. Pure: it reads ``results`` (the stored v1 rows) and
    ``coverage`` (the stored coverage block) and calls nothing."""
    results = [r for r in (results or []) if isinstance(r, dict)]
    coverage = coverage if isinstance(coverage, dict) else {}
    names = EXPOSURE_CHECKS.get(provider)
    if names is None:
        note = NOT_MODELLED.get(provider) or (
            f"MonitorCloud draws no internet exposure for {provider} scopes.")
        return {"complete": False, "exposure_read": False, "not_read": [],
                "not_read_total": 0, "not_read_truncated": False,
                "unscanned_regions": [], "notes": [note], "limits": []}
    mine = [r for r in results if _exposure_check(str(r.get("check_id") or ""), names)]
    not_read = [{"check_id": r.get("check_id"), "resource": r.get("resource") or "",
                 "reason": r.get("message") or ""}
                for r in mine
                if r.get("status") in ("INFO", "WARN")
                and any(m in str(r.get("message") or "") for m in _NOT_READ_MARKERS)]
    listed = {row["check_id"] for row in not_read}
    ledger = coverage.get("not_evaluated") or {}
    if isinstance(ledger, dict):
        not_read += [{"check_id": cid, "resource": "", "reason": str(why)}
                     for cid, why in sorted(ledger.items())
                     if _exposure_check(str(cid), names) and cid not in listed]
    unscanned = sorted(str(r) for r in coverage.get("unscanned_regions") or [])
    notes = [] if mine else [
        "The exposure checks did not run in this scan, so which assets are internet-facing "
        "is not known."]
    return {"complete": bool(mine) and not not_read and not unscanned,
            "exposure_read": bool(mine),
            "not_read": not_read[:NOT_READ_CAP], "not_read_total": len(not_read),
            "not_read_truncated": len(not_read) > NOT_READ_CAP,
            "unscanned_regions": unscanned, "notes": notes,
            "limits": list(MODEL_LIMITS.get(provider, ()))}


def validated_anchors(surface: dict) -> List[dict]:
    """The subset of surface assets that anchor a validated exploit path — the
    toxic combinations EASM-01 fires on."""
    return [a for a in surface.get("assets", []) if a.get("validated_exploit_path")]
