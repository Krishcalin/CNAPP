#!/usr/bin/env python3
"""k8s_source.py — reading a Kubernetes API without mistaking silence for safety (Phase 1,
Kubernetes slice 1, of docs/MULTICLOUD_ROADMAP.md; builds on Phase −1 fix #6).

Every Kubernetes check that "finds then fails" reads clean on an empty list, so a list that
was refused, throttled, cut off or never arrived must not become one. Each read here has
exactly one of three outcomes, the ``engine/cnapp_collect`` vocabulary the cloud collectors
use:

  * **ok**: every page arrived (``limit``/``continue`` paging, so a large cluster is read in
    pieces rather than in one response that times out);
  * **denied**: the API server answered 401 or 403, so the identity lacks ``list`` on it;
  * **not available**: anything else (unreachable, TLS, timeout, 404 for an API group the
    server does not serve, 429, a 5xx, a listing that expired or ran past ``MAX_PAGES``).

``collect`` gathers the standard posture reads into a ``Collection`` whose ledger names
every read that is not ok and what it feeds, and whose ``get`` returns None, never ``[]``,
for those. ``cluster_uid`` gives a cluster an identity that survives renames and
re-registration: the UID of its ``kube-system`` namespace.

Pure: no socket. The transport is injected; the EKS one, the only one that touches the
network, is ``aws_kube.default_k8s_request`` (TLS pinned to the cluster's CA, GET only).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from engine import cnapp_ref
from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable

#: Items asked for per page. The API server may return fewer, and says so with ``continue``.
PAGE_LIMIT = 500
#: A listing still paging after this many pages is cut off and recorded as incomplete.
MAX_PAGES = 200


@dataclass(frozen=True)
class Response:
    """What a transport got back. ``status`` 0 means no HTTP answer at all; ``reason``
    then says why (unreachable, TLS, timeout)."""
    status: int
    body: Optional[dict] = None
    reason: str = ""


#: ``transport(path, params) -> Response``: one GET, with ``params`` as its query.
Transport = Callable[[str, Mapping[str, str]], Response]


@dataclass(frozen=True)
class Resource:
    name: str
    path: str
    resource: str                     # the RBAC resource the identity needs ``list`` on
    feeds: str                        # what goes unevaluated without it


RESOURCES: Dict[str, Resource] = {r.name: r for r in (
    Resource("namespaces", "/api/v1/namespaces", "namespaces",
             "the Pod Security Admission and NetworkPolicy checks"),
    Resource("pods", "/api/v1/pods", "pods",
             "KSPM-07 and the pod -> ServiceAccount -> IAM-role graph"),
    Resource("serviceaccounts", "/api/v1/serviceaccounts", "serviceaccounts",
             "KSPM-04 and the IRSA ServiceAccount -> IAM-role graph"),
    Resource("networkpolicies", "/apis/networking.k8s.io/v1/networkpolicies",
             "networkpolicies.networking.k8s.io", "KSPM-06"),
    Resource("clusterroles", "/apis/rbac.authorization.k8s.io/v1/clusterroles",
             "clusterroles.rbac.authorization.k8s.io", "KSPM-01/02/03 and the RBAC graph"),
    Resource("clusterrolebindings", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
             "clusterrolebindings.rbac.authorization.k8s.io",
             "KSPM-01/02/03 and the RBAC graph"),
    Resource("roles", "/apis/rbac.authorization.k8s.io/v1/roles",
             "roles.rbac.authorization.k8s.io", "KSPM-01/02 (namespaced) and the RBAC graph"),
    Resource("rolebindings", "/apis/rbac.authorization.k8s.io/v1/rolebindings",
             "rolebindings.rbac.authorization.k8s.io",
             "KSPM-01/02 (namespaced) and the RBAC graph"),
)}


def _answer(resp: Response, path: str) -> dict:
    """The body of a 200, or the outcome every other answer means."""
    if resp.status == 200:
        if not isinstance(resp.body, dict):
            raise ReadUnavailable(f"GET {path} returned no JSON object")
        return resp.body
    if resp.status in (401, 403):
        e = ReadDenied(path, str(resp.status))
        e.status = resp.status
        raise e
    if resp.status == 429:
        raise ReadThrottled("429")
    if resp.status == 0:
        raise ReadUnavailable(resp.reason or "no answer from the API server")
    if resp.status == 404:
        raise ReadUnavailable(f"the API server does not serve {path} (404)")
    raise ReadUnavailable(f"GET {path} answered HTTP {resp.status}")


def list_all(transport: Transport, path: str, *, limit: int = PAGE_LIMIT,
             max_pages: int = MAX_PAGES) -> Page:
    """Every item at ``path``, page by page. A refusal on any page raises (a partial list
    is not a smaller truth); a listing that expires mid-way (410) or is still paging after
    ``max_pages`` comes back ``truncated``."""
    items: List[dict] = []
    token: Optional[str] = None
    for _ in range(max_pages):
        params = {"limit": str(int(limit))}
        if token:
            params["continue"] = token
        resp = transport(path, params)
        if resp.status == 410 and token:
            return Page(rows=items, truncated=True)
        body = _answer(resp, path)
        items.extend(body.get("items") or [])
        token = (body.get("metadata") or {}).get("continue") or None
        if not token:
            return Page(rows=items)
    return Page(rows=items, truncated=True)


@dataclass
class Collection:
    """The reads one cluster answered: the coverage ledger. ``items`` holds complete reads
    only. Every other read is in ``not_evaluated``, as what happened to it ("was denied
    (403)", "was throttled (429)", "failed (...)", "did not finish (...)"), and in
    ``denied`` too when the API server refused it."""
    items: Dict[str, List[dict]] = field(default_factory=dict)
    not_evaluated: Dict[str, str] = field(default_factory=dict)
    denied: Dict[str, str] = field(default_factory=dict)      # name -> "list <resource>"

    def get(self, name: str) -> Optional[List[dict]]:
        """The items, or None when the read is not complete: never ``[]`` for "unknown"."""
        return None if name in self.not_evaluated else self.items.get(name)

    def explain(self, name: str) -> str:
        """What a read that is not complete leaves unevaluated, as one sentence."""
        return (f"LIST of {name} {self.not_evaluated[name]}: {RESOURCES[name].feeds} "
                f"NOT evaluated")

    @property
    def complete(self) -> bool:
        return not self.not_evaluated


def collect(transport: Transport, names: Tuple[str, ...] = tuple(RESOURCES), *,
            limit: int = PAGE_LIMIT, max_pages: int = MAX_PAGES) -> Collection:
    """Read each of ``names`` and record each outcome in the ledger."""
    out = Collection()
    for name in names:
        res = RESOURCES[name]
        try:
            page = list_all(transport, res.path, limit=limit, max_pages=max_pages)
        except ReadDenied as e:
            status = getattr(e, "status", 403)
            out.denied[name] = f"list {res.resource}"
            out.not_evaluated[name] = ("was not authenticated (401)" if status == 401
                                       else f"was denied ({status})")
            continue
        except ReadThrottled:
            out.not_evaluated[name] = "was throttled (429)"
            continue
        except ReadUnavailable as e:
            out.not_evaluated[name] = f"failed ({e.reason})"
            continue
        if page.truncated:
            out.not_evaluated[name] = (f"did not finish (it expired, or was still paging "
                                       f"after {max_pages} pages)")
            continue
        out.items[name] = list(page.rows)
    return out


def cluster_uid(namespaces: List[dict]) -> Optional[str]:
    """The cluster's identity: its ``kube-system`` namespace's UID, which the API server
    assigns once and never reuses. A cluster's name and endpoint can change, and a name
    can be reused by a different cluster; this cannot. None when it is not in the list."""
    for ns in namespaces or []:
        meta = ns.get("metadata") or {}
        if meta.get("name") == "kube-system" and meta.get("uid"):
            return str(meta["uid"]).lower()
    return None


def cluster_scope_uid(uid: str) -> str:
    """``k8s.cluster.<uid>``: the cluster as a scope (``engine/cnapp_ref``)."""
    return cnapp_ref.scope_uid("kubernetes", "cluster", uid)


def from_get(get: Callable[[str], Optional[dict]]) -> Transport:
    """A transport over an older ``get(path) -> dict | None`` seam, which cannot tell a
    refusal from a failure and does not page: ``None`` is not available, never denied, and
    ``params`` are not passed on."""
    def transport(path: str, params: Mapping[str, str]) -> Response:
        body = get(path)
        if body is None:
            return Response(0, None, "the GET was denied or failed")
        return Response(200, body)
    return transport
