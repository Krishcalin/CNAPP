"""Which pods the internet reaches, through a LoadBalancer Service or an Ingress, on the
cluster's graph (decision D35: Services and Ingresses are read, get and list only).

A Kubernetes path to cluster-admin starts at a pod that holds a token (engine/k8s_kiem).
When that pod also answers the internet, the path starts at the internet:

    internet -EXPOSED_TO-> KubePod -HAS_ROLE-> ServiceAccount -...-> cluster-admin

which is the shape every other cloud's graph uses (``InternetSource`` ``internet`` and
``EXPOSED_TO``), so the shared correlator scores the entry as an exposure.

WHAT COUNTS AS EXPOSED, FROM THE FIELDS KUBERNETES DOCUMENTS
-------------------------------------------------------------
* A Service whose ``spec.type`` is ``LoadBalancer`` and whose ``status.loadBalancer.ingress``
  holds an address. It reaches the pods its ``spec.selector`` matches in its own namespace
  (every selector label equal); a Service with no selector reaches no pod here.
* An Ingress whose ``status.loadBalancer.ingress`` holds an address. It reaches the pods of
  the Services its rules name (``spec.rules[].http.paths[].backend.service.name`` and
  ``spec.defaultBackend.service.name``), in its own namespace.

An address that is a global IP is an unconditioned exposure. An address given only as a
host name is CONDITIONED: whether the name resolves to a public address is not read
(decision D34: MonitorCloud does not resolve the customer's names), so the path it starts
is conditioned. A private IP is no exposure. When the Services or the pods were not read,
nothing is drawn: no exposure is claimed and none is denied.

Pure: no I/O.
"""
from __future__ import annotations

import ipaddress
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

INTERNET = "internet"

Key = Tuple[str, str]                   # (namespace, pod name)


def _points(obj: Mapping) -> Tuple[List[str], List[str]]:
    """(global IPs, host names) in ``status.loadBalancer.ingress``."""
    ips, hosts = [], []
    for p in ((obj.get("status") or {}).get("loadBalancer") or {}).get("ingress") or ():
        if not isinstance(p, dict):
            continue
        raw = str(p.get("ip") or "").strip()
        if raw:
            try:
                if ipaddress.ip_address(raw).is_global:
                    ips.append(raw)
            except ValueError:
                pass
        h = str(p.get("hostname") or "").strip().rstrip(".").lower()
        if h:
            hosts.append(h)
    return ips, hosts


def _selects(selector: Mapping, labels: Mapping) -> bool:
    return bool(selector) and all((labels or {}).get(k) == v for k, v in selector.items())


def exposed_pods(services: Optional[Iterable[Mapping]], ingresses: Optional[Iterable[Mapping]],
                 pods: Optional[Iterable[Mapping]]) -> Optional[Dict[Key, List[dict]]]:
    """(namespace, pod) -> how it is exposed: ``{"via", "object", "addresses", "hosts",
    "conditioned"}`` per Service or Ingress. None when the Services or the pods were not
    read; Ingresses that were not read add nothing."""
    if services is None or pods is None:
        return None
    svc_by = {}
    for s in services:
        meta = s.get("metadata") or {}
        svc_by[(meta.get("namespace"), meta.get("name"))] = s
    pods_by_ns: Dict[str, List[Mapping]] = {}
    for p in pods:
        pods_by_ns.setdefault((p.get("metadata") or {}).get("namespace"), []).append(p)

    out: Dict[Key, List[dict]] = {}

    def expose(svc: Mapping, via: str, obj: str, ips: List[str], hosts: List[str]) -> None:
        meta = svc.get("metadata") or {}
        sel = (svc.get("spec") or {}).get("selector") or {}
        for p in pods_by_ns.get(meta.get("namespace"), ()):
            pm = p.get("metadata") or {}
            if _selects(sel, pm.get("labels") or {}):
                out.setdefault((pm.get("namespace"), pm.get("name")), []).append(
                    {"via": via, "object": obj, "addresses": sorted(set(ips)),
                     "hosts": sorted(set(hosts)), "conditioned": not ips})

    for (ns, name), svc in sorted(svc_by.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        if (svc.get("spec") or {}).get("type") != "LoadBalancer":
            continue
        ips, hosts = _points(svc)
        if ips or hosts:
            expose(svc, "service", f"{ns}/{name}", ips, hosts)
    for ing in ingresses or ():
        meta = ing.get("metadata") or {}
        ns = meta.get("namespace")
        ips, hosts = _points(ing)
        if not (ips or hosts):
            continue
        spec = ing.get("spec") or {}
        names = set()
        default = ((spec.get("defaultBackend") or {}).get("service") or {}).get("name")
        if default:
            names.add(default)
        for rule in spec.get("rules") or ():
            for path in ((rule or {}).get("http") or {}).get("paths") or ():
                n = (((path or {}).get("backend") or {}).get("service") or {}).get("name")
                if n:
                    names.add(n)
        for n in sorted(names):
            svc = svc_by.get((ns, n))
            if svc is not None:
                expose(svc, "ingress", f"{ns}/{meta.get('name')}", ips, hosts)
    return out


def attach(g, pod_id, exposures: Optional[Dict[Key, List[dict]]]) -> List[str]:
    """Draw ``internet -EXPOSED_TO-> pod`` for every pod already on ``g`` that
    ``exposures`` names; ``pod_id(ns, name)`` gives a pod's node id. Returns the pod node
    ids drawn. One edge per pod: unconditioned when any route has a global IP."""
    drawn = []
    for (ns, name), routes in sorted((exposures or {}).items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        pid = pod_id(ns, name)
        if g.node(pid) is None or not routes:
            continue
        if g.node(INTERNET) is None:
            g.add_node(INTERNET, "InternetSource")
        conditioned = all(r["conditioned"] for r in routes)
        g.add_edge(INTERNET, pid, "EXPOSED_TO", conditioned=conditioned,
                   via=[f"{r['via']} {r['object']}" for r in routes],
                   addresses=sorted({a for r in routes for a in r["addresses"]}),
                   hosts=sorted({h for r in routes for h in r["hosts"]}),
                   why=(None if not conditioned else
                        "exposed only by a load-balancer host name; whether it resolves to a "
                        "public address is not read (D34)"))
        drawn.append(pid)
    return drawn
