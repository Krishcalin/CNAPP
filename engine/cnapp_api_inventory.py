#!/usr/bin/env python3
"""cnapp_api_inventory.py — every API surface a scan read, in one shape (parity plan P6.1).

Each cloud reads its API front doors differently: AWS through API Gateway, AppSync and
Lambda function URLs, Azure through API Management in Resource Graph, Google Cloud through
Cloud Asset Inventory's serverless and API Gateway records. This module is the shape they
are normalised into, so the hub, the console and the OpenAPI spec binder read one thing:

  * where the API is entered (``hosts``: the default endpoint and every custom domain, each
    with the base path it is mapped under);
  * whether it is reachable from the internet (``exposure``);
  * how a caller authenticates (``auth``) and which routes need nothing at all;
  * whether throttling, a web application firewall, a TLS policy and access logging are in
    place;
  * the backend each route reaches (``backends``), by the node id the cloud's attack-path
    graph uses, so a path can be followed through the API.

THE RULE THAT SHAPES EVERY FIELD: NOT ESTABLISHED IS NOT FALSE
--------------------------------------------------------------
A property the read did not state is ``None`` and carries a reason in ``not_established``.
It is never filled with the cloud's documented default, and never with the answer that
would look tidiest. A throttling value of ``None`` means "MonitorCloud did not read this", and
the console shows the reason in its place; ``False`` means "read, and there is none". The
two read the same in a table of ticks and crosses, which is exactly why they are kept apart
here and why ``issues`` only ever counts a property that was established.

Binding a spec to an API (``match_servers``) follows the same rule: a host two APIs share is
decided by its base path or not at all. A spec that could describe either API is reported as
ambiguous with both candidates, never bound to the first.

Pure: no SDK, no I/O, no provider import.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

#: The properties every entry states or explains.
PROPERTIES = ("exposure", "auth", "throttling", "waf", "tls", "access_logging", "backends",
              "routes")

#: The authentication modes the adapters normalise to.
AUTH_MODES = ("none", "iam", "jwt", "oidc", "cognito", "api_key", "subscription_key", "mtls",
              "custom", "iap")

#: How many route keys an entry carries inline; the total always travels with them.
ROUTE_CAP = 200
#: How many unauthenticated / key-only routes an entry names inline.
OPEN_ROUTE_CAP = 50

#: Issue codes ``issues`` derives, each from established facts only.
ISSUES = ("unauthenticated", "api_key_only", "no_throttling", "no_waf", "weak_tls",
          "no_access_logging")

_GENERIC_REASON = "{prop} was not in the configuration this source reads"

#: Kubernetes Ingress and Gateway API objects are API front doors too, and no scan reads
#: their routes: the cluster reader lists Ingresses only for their load balancers'
#: addresses and host names (the attack surface), and gateways and HTTP routes not at all
#: (``engine/k8s_source.RESOURCES``). Every inventory that could hold a cluster says so
#: rather than showing an empty list.
KUBERNETES_NOT_READ = {
    "surface": "Kubernetes Ingress and Gateway API objects",
    "why": ("the cluster scan lists Ingresses only for the addresses and host names of "
            "their load balancers (the attack surface), not their routes, and does not "
            "list gateways or HTTP routes; reading routes is a new grant on the "
            "overwatch-reader ClusterRole"),
}


def capped_list(items: Iterable, cap: int) -> dict:
    """A list cut at ``cap`` that says so, with its true total beside it."""
    seq = list(items)
    return {"items": seq[:cap], "total": len(seq), "truncated": len(seq) > cap}


def norm_host(host: str) -> str:
    """Lower-case, no trailing dot, no default port. ``""`` for anything unusable."""
    h = str(host or "").strip().lower().rstrip(".")
    if not h or any(c in h for c in "{}/ \t"):
        return ""
    if h.endswith(":443") or h.endswith(":80"):
        h = h.rsplit(":", 1)[0]
    return h


def norm_base_path(path: str) -> str:
    """``""`` or ``/a/b`` — no trailing slash, one leading slash."""
    p = "/" + "/".join(s for s in str(path or "").split("/") if s)
    return "" if p == "/" else p


def host_entry(host: str, base_path: str = "", source: str = "default") -> Optional[dict]:
    h = norm_host(host)
    if not h:
        return None
    return {"host": h, "base_path": norm_base_path(base_path), "source": source}


def host_of_url(url: str) -> Tuple[str, str]:
    """(host, path) of an absolute URL, ``("", "")`` when there is no host."""
    try:
        parts = urlsplit(str(url or "").strip())
    except ValueError:
        return "", ""
    return norm_host(parts.netloc), norm_base_path(parts.path)


def entry(*, provider: str, entry_id: str, kind: str, name: str, region: str = "",
          hosts: Sequence[Optional[dict]] = (), exposure: Optional[str] = None,
          auth: Optional[Sequence[str]] = None,
          unauthenticated_routes: Optional[Sequence[str]] = None,
          api_key_only_routes: Optional[Sequence[str]] = None,
          routes: Optional[Sequence[str]] = None,
          throttling: Optional[bool] = None, waf: Optional[bool] = None,
          tls_policy: Optional[str] = None, tls_weak: Optional[bool] = None,
          access_logging: Optional[bool] = None,
          backends: Optional[Sequence[dict]] = None, graph_node: Optional[str] = None,
          not_established: Optional[Mapping[str, str]] = None,
          detail: Optional[Mapping[str, object]] = None) -> dict:
    """One API surface. Every ``None`` property gets a reason: the caller's, or a generic
    statement that the source does not read it (which is true, and says nothing more)."""
    if exposure not in (None, "public", "private"):
        raise ValueError(f"{entry_id}: exposure {exposure!r} is not public/private/None")
    if auth is not None:
        unknown = sorted(set(auth) - set(AUTH_MODES))
        if unknown:
            raise ValueError(f"{entry_id}: unknown auth modes {unknown}")
    why = dict(not_established or {})
    hs, seen = [], set()
    for h in hosts:
        if h and (h["host"], h["base_path"]) not in seen:
            seen.add((h["host"], h["base_path"]))
            hs.append(h)
    out = {
        "provider": provider, "entry_id": entry_id, "kind": kind, "name": name or entry_id,
        "region": region or "",
        "hosts": hs,
        "exposure": exposure,
        "auth": sorted(set(auth)) if auth is not None else None,
        "unauthenticated_routes": (capped_list(unauthenticated_routes, OPEN_ROUTE_CAP)
                                   if unauthenticated_routes is not None else None),
        "api_key_only_routes": (capped_list(api_key_only_routes, OPEN_ROUTE_CAP)
                                if api_key_only_routes is not None else None),
        "routes": capped_list(routes, ROUTE_CAP) if routes is not None else None,
        "throttling": throttling,
        "waf": waf,
        "tls": {"policy": tls_policy, "weak": tls_weak},
        "access_logging": access_logging,
        "backends": [dict(b) for b in backends] if backends is not None else None,
        "graph_node": graph_node,
        "detail": dict(detail or {}),
    }
    stated = {"exposure": exposure, "auth": auth, "throttling": throttling, "waf": waf,
              "tls": tls_weak, "access_logging": access_logging, "backends": backends,
              "routes": routes}
    for prop, value in stated.items():
        if value is None:
            why.setdefault(prop, _GENERIC_REASON.format(prop=prop))
        else:
            why.pop(prop, None)
    if not hs:
        why.setdefault("hosts", "no endpoint host was in the read")
    out["not_established"] = dict(sorted(why.items()))
    out["issues"] = issues(out)
    return out


def issues(e: Mapping) -> List[str]:
    """The posture issues an entry ESTABLISHES. A property not established raises nothing:
    it is listed in ``not_established`` instead, which the summary counts on its own."""
    out = []
    public = e.get("exposure") == "public"
    unauth = e.get("unauthenticated_routes")
    if public and unauth and unauth.get("total"):
        out.append("unauthenticated")
    keyonly = e.get("api_key_only_routes")
    if public and keyonly and keyonly.get("total"):
        out.append("api_key_only")
    if e.get("throttling") is False:
        out.append("no_throttling")
    if public and e.get("waf") is False:
        out.append("no_waf")
    if (e.get("tls") or {}).get("weak") is True:
        out.append("weak_tls")
    if e.get("access_logging") is False:
        out.append("no_access_logging")
    return out


def summary(entries: Sequence[Mapping]) -> dict:
    """Counts a reader can quote, each beside the count of entries it could not judge."""
    by_issue = {k: 0 for k in ISSUES}
    by_provider: Dict[str, int] = {}
    by_kind: Dict[str, int] = {}
    unknown: Dict[str, int] = {p: 0 for p in PROPERTIES}
    exposure = {"public": 0, "private": 0, "not_established": 0}
    for e in entries:
        by_provider[e["provider"]] = by_provider.get(e["provider"], 0) + 1
        by_kind[e["kind"]] = by_kind.get(e["kind"], 0) + 1
        exposure[e.get("exposure") or "not_established"] += 1
        for i in e.get("issues") or ():
            by_issue[i] = by_issue.get(i, 0) + 1
        for p in e.get("not_established") or {}:
            if p in unknown:
                unknown[p] += 1
    return {"total": len(entries), "exposure": exposure, "issues": by_issue,
            "not_established": unknown, "by_provider": dict(sorted(by_provider.items())),
            "by_kind": dict(sorted(by_kind.items()))}


def source(name: str, *, read: bool, detail: str = "") -> dict:
    """One API source the adapter consulted, and whether its read happened."""
    return {"source": name, "read": bool(read), "detail": detail}


def inventory(entries: Sequence[Mapping], *, provider: str,
              sources: Sequence[Mapping] = (),
              not_read: Sequence[Mapping] = ()) -> dict:
    """The block a scan carries: the entries, their summary, every source consulted (and
    whether its read happened) and the surfaces this provider's scan does not read at all.

    ``not_read`` is what keeps an empty list from reading as "this estate has no APIs":
    a Kubernetes cluster's Ingress objects, for example, are a surface the reader's grant
    does not list, and the inventory says so instead of showing nothing."""
    ordered = sorted(entries, key=lambda e: (e["provider"], e["kind"], e["name"], e["entry_id"]))
    return {"provider": provider, "entries": ordered, "summary": summary(ordered),
            "sources": [dict(s) for s in sources], "not_read": [dict(n) for n in not_read]}


# ── binding a described API to an inventory entry ─────────────────────────────
def _under(path: str, base: str) -> bool:
    """Is ``path`` at or below ``base`` on a segment boundary?"""
    if not base:
        return True
    return path == base or path.startswith(base + "/")


def match_server(host: str, path: str, entries: Sequence[Mapping]) -> Tuple[List[str], str]:
    """The entries ONE server (host + path) can describe, and why.

    Candidates are the entries serving ``host``. Where several do (two APIs mapped under
    one custom domain), the longest base path that ``path`` sits under decides; if two
    entries still tie, every tied entry is returned and the caller reports ambiguity."""
    host = norm_host(host)
    if not host:
        return [], "the server names no host"
    path = norm_base_path(path)
    cands: List[Tuple[int, str]] = []
    for e in entries:
        for h in e.get("hosts") or ():
            if h["host"] == host and _under(path, h["base_path"]):
                cands.append((len(h["base_path"]), e["entry_id"]))
    if not cands:
        return [], f"no API in the inventory serves {host}"
    best = max(n for n, _ in cands)
    ids = sorted({eid for n, eid in cands if n == best})
    if len(ids) > 1:
        return ids, f"{host}{path or '/'} is served by {len(ids)} APIs, and no base path separates them"
    return ids, f"{host} serves it"


def match_servers(servers: Sequence[Tuple[str, str]], entries: Sequence[Mapping]) -> dict:
    """Bind a described API (its servers) to at most one inventory entry.

    ``bound`` only when every server that matched anything names the SAME single entry.
    A server matching two entries, or two servers matching different entries, is
    ``ambiguous`` with the candidates listed; nothing matching is ``unmatched``."""
    notes: List[str] = []
    chosen: Dict[str, List[str]] = {}
    ambiguous: List[str] = []
    for host, path in servers:
        ids, why = match_server(host, path, entries)
        label = f"{norm_host(host) or host}{norm_base_path(path)}"
        if not ids:
            notes.append(f"{label}: {why}")
        elif len(ids) > 1:
            ambiguous.extend(ids)
            notes.append(f"{label}: {why}")
        else:
            chosen.setdefault(ids[0], []).append(label)
    if not servers:
        return {"status": "unmatched", "entry_id": None, "candidates": [],
                "notes": ["the spec names no server, so there is no host to bind it by"]}
    if ambiguous or len(chosen) > 1:
        cands = sorted(set(ambiguous) | set(chosen))
        notes.append(f"the spec's servers could describe {len(cands)} APIs; it is not bound "
                     "to any of them")
        return {"status": "ambiguous", "entry_id": None, "candidates": cands, "notes": notes}
    if not chosen:
        return {"status": "unmatched", "entry_id": None, "candidates": [], "notes": notes}
    eid = next(iter(chosen))
    return {"status": "bound", "entry_id": eid, "candidates": [eid], "notes": notes}
