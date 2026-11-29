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
    # Kubernetes slice 2: which admission webhooks enforce policy, for admission coverage.
    Resource("validatingwebhookconfigurations",
             "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
             "validatingwebhookconfigurations.admissionregistration.k8s.io",
             "admission coverage (K8S-ADM-01, K8S-PSA-01)"),
    # Attack surface (engine/cnapp_outward): the load balancers a cluster's Services and
    # Ingresses are reached through, status.loadBalancer.ingress[].ip / .hostname in
    # Kubernetes' OpenAPI model. Paths: "list or watch objects of kind Service / Ingress".
    Resource("services", "/api/v1/services", "services",
             "the attack surface: the addresses and host names of LoadBalancer Services"),
    Resource("ingresses", "/apis/networking.k8s.io/v1/ingresses", "ingresses.networking.k8s.io",
             "the attack surface: the addresses and host names of Ingress load balancers"),
    # D37 (the owner, 2026-11-26): the Clusters screen's node count, readiness and kubelet
    # versions (engine/k8s_inventory), and node identity: each node's name and
    # spec.providerID (engine/k8s_nodes, K8S-NI-01). Nothing else of a node is kept.
    Resource("nodes", "/api/v1/nodes", "nodes",
             "the cluster inventory (how many nodes, which are Ready, and their kubelet "
             "versions) and which cloud instance each node is (K8S-NI-01)"),
)}


#: Reads only ONE distribution serves, made only on a cluster that serves the API group
#: (``adapter_reads``). Kept apart from ``RESOURCES``, which every cluster is read for,
#: so the EKS path and the generic connector's baseline do not change.
ADAPTER_RESOURCES: Dict[str, Resource] = {r.name: r for r in (
    Resource("securitycontextconstraints",
             "/apis/security.openshift.io/v1/securitycontextconstraints",
             "securitycontextconstraints.security.openshift.io",
             "the OpenShift security context constraint checks (K8S-OCP-01/02/03)"),
)}
#: adapter read -> the API group a cluster must serve for it to be made
ADAPTER_GROUPS: Dict[str, str] = {"securitycontextconstraints": "security.openshift.io"}


def resource(name: str) -> Resource:
    """A read by name, whether every cluster is read for it or only one distribution."""
    return RESOURCES.get(name) or ADAPTER_RESOURCES[name]


def adapter_reads(api_groups) -> Tuple[str, ...]:
    """The distribution-specific reads this cluster serves. None for a cluster whose
    API groups were not read: the read is then not made, and its checks do not run."""
    served = set(api_groups or ())
    return tuple(n for n in ADAPTER_RESOURCES if ADAPTER_GROUPS[n] in served)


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
        return (f"LIST of {name} {self.not_evaluated[name]}: {resource(name).feeds} "
                f"NOT evaluated")

    @property
    def complete(self) -> bool:
        return not self.not_evaluated


def collect(transport: Transport, names: Tuple[str, ...] = tuple(RESOURCES), *,
            limit: int = PAGE_LIMIT, max_pages: int = MAX_PAGES) -> Collection:
    """Read each of ``names`` and record each outcome in the ledger."""
    out = Collection()
    for name in names:
        res = resource(name)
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


def node_id(uid: str, kind: str, ns: Optional[str], name: str) -> str:
    """A Kubernetes object's graph node id, ``k8s:{cluster_uid}:{ns|_}:{Kind}:{name}``
    (docs/MULTICLOUD_ROADMAP.md §4.3). The cluster scan (``k8s_kiem``) names its nodes
    with it, and the EKS path names the twins of its ARN-keyed nodes with it."""
    return f"k8s:{uid}:{ns or '_'}:{kind}:{name}"


def admin_node_id(uid: str) -> str:
    """The cluster's admin terminal node id."""
    return f"ow:k8s:cluster-admin:{uid}"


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


# ── where the hub may connect (Kubernetes slice 2) ──────────────────────────
#: Hosts no API server is at, in any spelling a resolver would accept: the hub's own
#: loopback, link-local and cloud metadata addresses. A private address is allowed: an
#: on-premises cluster legitimately has one.
_METADATA_NAMES = ("localhost", "metadata", "metadata.google.internal", "metadata.goog")
#: Metadata addresses no range test catches: Alibaba (shared address space), AWS IPv6
#: (unique-local) and Azure WireServer (a public address).
_METADATA_IPS = frozenset({"100.100.100.200", "fd00:ec2::254", "168.63.129.16"})


def _resolver_host(host: str) -> Optional[str]:
    """``host`` as the resolver will see it, or None when no resolver would take it.
    Unicode is folded (NFKC: full-width digits and dots become ASCII), and then the IDNA
    encoding Python's socket layer applies to a str host is applied here (it also splits on
    the ideographic full stops), so ``127.0.0.1`` spelled in full-width digits and dots is
    judged as ``127.0.0.1``, the address a connection would reach (review 2026-11-09,
    R-78)."""
    import unicodedata
    try:
        return unicodedata.normalize("NFKC", host).encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None


def _embedded_v4(ip) -> list:
    """The IPv4 addresses an IPv6 address delivers to (mapped, 6to4, Teredo, NAT64 and
    IPv4-compatible), as aws_layer_fetch.ip_refused unwraps them."""
    import ipaddress
    if ip.version != 6:
        return []
    out = [v for v in (ip.ipv4_mapped, ip.sixtofour, *(ip.teredo or ())) if v is not None]
    if ip in ipaddress.IPv6Network("64:ff9b::/96") or int(ip) >> 32 == 0:
        out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def _never_a_cluster(ip) -> bool:
    """Loopback, link-local, unspecified, multicast or a metadata address, directly or by an
    IPv4 address the IPv6 one carries. A PRIVATE address is not refused here."""
    if (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast
            or str(ip) in _METADATA_IPS):
        return True
    return any(_never_a_cluster(v4) for v4 in _embedded_v4(ip))


def never_a_cluster(ip) -> bool:
    """Public name of ``_never_a_cluster``: the in-cluster runner (``engine/k8s_probe``)
    refuses the same addresses as a probe target that the hub refuses as an API server."""
    return _never_a_cluster(ip)


def _host_problem(raw: str) -> Optional[str]:
    """Why the hub must not connect to API-server host ``raw``, or None.

    The NAME judgement is the registry egress seam's (``aws_layer_fetch.is_ssrf_target``):
    a trailing dot, ``*.localhost``, a metadata name, control characters, and every
    non-canonical numeric form (octal, hex, short, one integer — glibc's ``inet_aton``
    reads ``0177.0.0.1`` and ``127.1`` as loopback, ``ipaddress`` does not, so they are
    refused rather than decoded). Only its ban on private ranges is not shared: a
    self-managed cluster's API server is legitimately on a private address, unlike a
    registry redirect. A canonical address literal is judged here instead."""
    import ipaddress
    from engine import aws_layer_fetch
    host = _resolver_host(raw)
    if not host:
        return f"{raw} is not a host name a resolver would accept"
    if host.rstrip(".") in _METADATA_NAMES:
        return f"{host} is not a cluster's API server"
    try:
        ip = ipaddress.ip_address(host.rstrip("."))
    except ValueError:
        ip = None
    if ip is not None:
        if _never_a_cluster(ip):
            return f"{ip} is a loopback, link-local or metadata address, not a cluster's"
        return None
    if aws_layer_fetch.is_ssrf_target(host):
        return (f"{raw} is a loopback or metadata name, or an address in a non-canonical "
                f"form, not a cluster's API server")
    return None


def api_server_problem(url: str) -> Optional[str]:
    """Why the hub must not connect to ``url`` as an API server, or None. It must be https
    with a host and no credentials, query or fragment; a path prefix is allowed (a proxy
    such as Rancher serves clusters under one). The host must not be loopback, link-local,
    unspecified, multicast or a cloud metadata address, in any encoding a resolver accepts
    (Unicode-folded, a trailing dot, non-canonical numeric forms: ``_host_problem``): the
    connection carries a bearer token, and the hub's own neighbourhood is not the
    customer's cluster. A private address is allowed. A hostname is not resolved here; the
    TLS pin to the cluster's CA is what a hostname has to get past."""
    from urllib.parse import urlsplit
    try:
        u = urlsplit(str(url or "").strip())
        host = (u.hostname or "").lower()
        u.port                                     # noqa: B018 - raises on a bad port
    except ValueError:
        return "the API server address is not a URL"
    if u.scheme != "https":
        return "the API server address must be https"
    if not host:
        return "the API server address has no host"
    if u.username or u.password or u.query or u.fragment:
        return "the API server address may not carry credentials, a query or a fragment"
    return _host_problem(host)


#: A CA bundle larger than this is not a cluster CA.
MAX_CA_BYTES = 64 * 1024


def ca_pem(text: str) -> str:
    """The cluster CA as PEM, from PEM text or from a kubeconfig's base64
    ``certificate-authority-data``. ValueError when it is neither."""
    import base64
    import binascii
    raw = str(text or "").strip()
    if "-----BEGIN CERTIFICATE-----" not in raw:
        try:
            raw = base64.b64decode(raw, validate=True).decode("utf-8").strip()
        except (binascii.Error, UnicodeDecodeError, ValueError):
            raise ValueError("the CA is neither PEM nor base64-encoded PEM") from None
    if "-----BEGIN CERTIFICATE-----" not in raw or "-----END CERTIFICATE-----" not in raw:
        raise ValueError("the CA holds no PEM certificate")
    if len(raw.encode("utf-8")) > MAX_CA_BYTES:
        raise ValueError("the CA bundle is too large")
    return raw + "\n"


def ca_fingerprint(pem: str) -> str:
    """``sha256:<hex>`` of the CA as stored, so a connection can pin the CA it was made with."""
    import hashlib
    return "sha256:" + hashlib.sha256(pem.encode("utf-8")).hexdigest()


# ── who the cluster is ──────────────────────────────────────────────────────
@dataclass(frozen=True)
class ClusterInfo:
    uid: str                    # the kube-system namespace's UID
    version: str                # /version gitVersion
    distro: str                 # claimed on positive evidence only, else "generic"
    #: what claimed the distribution ('' for generic): a claim can always be traced
    evidence: str = ""
    #: the API groups the server listed (empty when /apis was not read)
    groups: Tuple[str, ...] = ()
    #: False when the /apis read failed: "no such group" was then never heard, and a
    #: distribution claimed from groups is not established either way
    groups_read: bool = True


def detect_distro(git_version: str, api_groups) -> str:
    """The distribution, claimed only on positive evidence (a build suffix the distribution
    writes into ``gitVersion``, or an API group only it serves); otherwise ``generic``, and
    distribution-specific checks do not run (roadmap §6.5). The markers and the evidence
    behind a claim are in ``engine/k8s_adapters``."""
    from engine import k8s_adapters
    return k8s_adapters.distro_evidence(git_version, api_groups)[0]


ISSUER_PATH = "/.well-known/openid-configuration"
#: The grant the discovery document needs: a non-resource URL, which the default
#: ``system:service-account-issuer-discovery`` binding gives every service account.
ISSUER_GRANT = f"get {ISSUER_PATH}"

#: The three outcomes of reading the cluster's OpenID issuer.
ISSUER_READ, ISSUER_UNREAD, ISSUER_ABSENT = "read", "unread", "absent"


@dataclass(frozen=True)
class Issuer:
    """The cluster's OpenID issuer, as far as the scan established it.

      * ``read``: the discovery document named it (``issuer``);
      * ``unread``: the document was refused (``denied`` names the grant), throttled or
        failed. The issuer exists — every cluster signs its service-account tokens with
        one — but this scan did not learn it: a coverage gap;
      * ``absent``: the API server answered, and serves no document (404) or one that
        names no issuer. Not a gap in the scan, and still not an issuer.

    Hardening guides remove the discovery binding, so ``unread`` is a normal outcome, and
    neither it nor ``absent`` is "this cluster federates with nothing" (review 2026-11-09,
    R-26)."""
    state: str
    issuer: Optional[str] = None
    reason: str = ""
    denied: Optional[str] = None

    @property
    def unread(self) -> bool:
        return self.state == ISSUER_UNREAD


def as_issuer(value) -> Optional[Issuer]:
    """An ``Issuer`` from what a caller passes: an ``Issuer``, an issuer string (read), or
    None (the caller did not read it: the state is not established either way)."""
    if value is None or isinstance(value, Issuer):
        return value
    text = str(value).strip()
    return Issuer(ISSUER_READ, text) if text else Issuer(ISSUER_ABSENT, None,
                                                         "it names no issuer")


def read_issuer(transport: Transport) -> Issuer:
    """The cluster's OpenID issuer, from ``/.well-known/openid-configuration`` (the
    ``issuer`` claim), with how the read went. The issuer is what a cloud's
    federated-credential trust names, so the workload-identity join (``engine/cnapp_join``)
    matches a ServiceAccount to a cloud identity by it. A read that does not name it never
    fails the scan; the join then draws a CONDITIONED edge where the cloud names the exact
    subject, and an ``unread`` one is a gap on the coverage ledger."""
    try:
        body = _answer(transport(ISSUER_PATH, {}), ISSUER_PATH)
    except ReadDenied as e:
        status = getattr(e, "status", 403)
        return Issuer(ISSUER_UNREAD, None, "was not authenticated (401)" if status == 401
                      else f"was denied ({status})", denied=ISSUER_GRANT)
    except ReadThrottled:
        return Issuer(ISSUER_UNREAD, None, "was throttled (429)")
    except ReadUnavailable as e:
        if f"does not serve {ISSUER_PATH} (404)" in str(e.reason):
            return Issuer(ISSUER_ABSENT, None, "the API server serves no OpenID discovery "
                                               "document (404)")
        return Issuer(ISSUER_UNREAD, None, f"failed ({e.reason})")
    issuer = str(body.get("issuer") or "").strip()
    if not issuer:
        return Issuer(ISSUER_ABSENT, None, "the OpenID discovery document names no issuer")
    return Issuer(ISSUER_READ, issuer)


def oidc_issuer(transport: Transport) -> Optional[str]:
    """The cluster's OpenID issuer, or None when the discovery document did not name it
    (``read_issuer`` says why)."""
    return read_issuer(transport).issuer


def discover(transport: Transport) -> ClusterInfo:
    """Who the cluster is: its kube-system UID, version and distribution. Raises the
    collection outcomes (``ReadDenied`` when the identity cannot read the kube-system
    namespace, ``ReadUnavailable`` when there is no answer), since a cluster that cannot
    be identified cannot be connected or scanned."""
    ns = _answer(transport("/api/v1/namespaces/kube-system", {}),
                 "/api/v1/namespaces/kube-system")
    uid = str((ns.get("metadata") or {}).get("uid") or "").lower()
    if not uid:
        raise ReadUnavailable("the kube-system namespace carries no UID")
    try:
        version = str(_answer(transport("/version", {}), "/version").get("gitVersion") or "")
    except (ReadDenied, ReadThrottled, ReadUnavailable):
        version = ""                    # the version only refines the distribution claim
    try:
        groups = [g.get("name") for g in
                  (_answer(transport("/apis", {}), "/apis").get("groups") or [])]
    except (ReadDenied, ReadThrottled, ReadUnavailable):
        groups = []
        groups_read = False
    else:
        groups_read = True
    from engine import k8s_adapters
    distro, evidence = k8s_adapters.distro_evidence(version, groups)
    return ClusterInfo(uid=uid, version=version, distro=distro, evidence=evidence,
                       groups=tuple(sorted(str(g) for g in groups if g)),
                       groups_read=groups_read)
