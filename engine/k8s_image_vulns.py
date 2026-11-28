"""The vulnerabilities of the images a cluster's pods run, on the cluster's graph.

A pod that holds an API token is a foothold on the way to cluster-admin (engine/k8s_kiem).
A foothold whose image carries a known-exploited CVE, or one with a public exploit or a
high EPSS, is a foothold an attacker can actually take. This module puts that on the graph
the way the shared correlator already reads it for cloud workloads:

    KubePod -RUNS_IMAGE-> KubeImage -HAS_VULN-> Vulnerability

so ``cnapp_correlate`` scores the path through the pod as exploitable and marks a
known-exploited CVE on it (``_iter_vuln_edges`` / ``is_exploitable``). Nothing here reads
the cluster or a registry.

TWO SOURCES, NEVER A GUESS. An image's vulnerabilities come from:

* the in-cluster runner, which read the image's packages from a node's content store; they
  are matched against the scan's OSV bundle here, under the same conditions the runner's
  image checks apply (a report exists, from a node the cluster vouches for, whose content
  was read); and
* the hub's registry scans, passed in by digest (the platform image's or the manifest
  list's), as their stored top vulnerabilities.

A running container is joined to an image only by the digest its status reports
(``k8s_runner_checks.running_images``). An image neither source covers gets no edge, so it
adds nothing to a path: it is never drawn as vulnerable, and never as clean either (the
runner's own image checks say what was not read).

Bounded: at most ``MAX_VULNS_PER_IMAGE`` edges per image, the most exploitable first.
Pure: no I/O.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional

from engine.k8s_source import node_id

KIND = "KubeImage"
VULN_KIND = "Vulnerability"
MAX_VULNS_PER_IMAGE = 20
_SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def image_node_id(uid: str, digest: str) -> str:
    return node_id(uid, "Image", None, digest)


def record(m) -> dict:
    """An ``aws_sidescan.EnrichedMatch`` as an edge carries it (``is_exploitable`` reads
    ``kev``, ``exploit_available`` and ``epss``)."""
    return {"id": getattr(m, "cve", None) or getattr(m, "osv_id", None),
            "severity": (getattr(m, "severity", "") or "").upper() or None,
            "kev": getattr(m, "kev", False) is True,
            "exploit_available": getattr(m, "exploit_available", None),
            "epss": getattr(m, "epss", None)}


def _rank(v: Mapping):
    return (not v.get("kev"), str(v.get("exploit_available") or "").upper() != "YES",
            _SEV.get(str(v.get("severity") or "").upper(), 9), -(v.get("epss") or 0.0),
            str(v.get("id")))


def from_runner(facts, pods: Optional[Iterable[Mapping]], vuln_bundle) -> Dict[str, dict]:
    """digest -> {"sources": ["runner"], "vulns": [...]} for every running image whose
    content a vouched node read, matched against ``vuln_bundle``. Empty when the runner
    has not reported, the pods were not read, or there is no bundle."""
    if facts is None or getattr(facts, "state", "unread") != "read" or pods is None:
        return {}
    from engine import aws_sidescan as S
    from engine import k8s_runner
    from engine.k8s_runner_checks import _feed, running_images
    feed = _feed(vuln_bundle) if vuln_bundle is not None else None
    if feed is None or getattr(feed, "osv", None) is None:
        return {}
    vouched = {n for n, v in facts.nodes.items() if v.report is not None}
    images, _ = running_images(list(pods))
    out: Dict[str, dict] = {}
    for ref in images:
        digest = "sha256:" + ref.rsplit("@sha256:", 1)[1]
        report = facts.image(digest)
        if (report is None or report.facts.get("node") not in vouched
                or report.facts.get("state") != "scanned"):
            continue
        comps = report.facts.get("components") or {}
        if comps.get("state") not in ("read", "partial"):
            continue
        pkgs = k8s_runner.packages_of(comps.get("items") or [])
        matches = S.match_vulns(pkgs, feed.osv, feed.epss, feed.kev, feed.exploits, nvd=feed.nvd)
        if matches:
            out[digest] = {"sources": ["runner"], "vulns": [record(m) for m in matches]}
    return out


def merge(*maps: Mapping[str, dict]) -> Dict[str, dict]:
    """One entry per digest; a CVE two sources report is kept once (the first source's
    record), and every source is named."""
    out: Dict[str, dict] = {}
    for mp in maps:
        for digest, entry in (mp or {}).items():
            cur = out.setdefault(digest, {"sources": [], "vulns": []})
            for s in entry.get("sources") or ():
                if s not in cur["sources"]:
                    cur["sources"].append(s)
            seen = {v.get("id") for v in cur["vulns"]}
            for v in entry.get("vulns") or ():
                if v.get("id") and v.get("id") not in seen:
                    cur["vulns"].append(dict(v))
                    seen.add(v.get("id"))
    return out


def attach(g, uid: str, pods: Optional[Iterable[Mapping]], image_vulns: Mapping[str, dict]) -> int:
    """For every pod already on ``g`` (a ``KubePod`` node: the KIEM graph keeps only the pods
    that carry a token), add its images that ``image_vulns`` covers and their most
    exploitable CVEs. Returns how many RUNS_IMAGE edges were drawn."""
    if not image_vulns or pods is None:
        return 0
    from engine.k8s_runner_checks import running_images
    drawn = 0
    for p in pods:
        meta = p.get("metadata") or {}
        pod = node_id(uid, "Pod", meta.get("namespace"), meta.get("name", "?"))
        if g.node(pod) is None:
            continue
        refs, _ = running_images([p])
        for ref in refs:
            digest = "sha256:" + ref.rsplit("@sha256:", 1)[1]
            entry = image_vulns.get(digest)
            if not entry or not entry.get("vulns"):
                continue
            img = image_node_id(uid, digest)
            if g.node(img) is None:
                vulns = sorted(entry["vulns"], key=_rank)[:MAX_VULNS_PER_IMAGE]
                g.add_node(img, KIND, name=ref, digest=digest,
                           sources=list(entry.get("sources") or []),
                           vulns_total=len(entry["vulns"]),
                           vulns_truncated=len(entry["vulns"]) > MAX_VULNS_PER_IMAGE)
                for v in vulns:
                    if g.node(v["id"]) is None:
                        g.add_node(v["id"], VULN_KIND, severity=v.get("severity"))
                    g.add_edge(img, v["id"], "HAS_VULN", severity=v.get("severity"),
                               kev=bool(v.get("kev")),
                               exploit_available=v.get("exploit_available"),
                               epss=v.get("epss"))
            g.add_edge(pod, img, "RUNS_IMAGE", ref=ref)
            drawn += 1
    return drawn
