#!/usr/bin/env python3
"""cnapp_cluster_runner.py — the MonitorCloud in-cluster runner (AccuKnox parity P2.4, with P5.7).

A Plane B process: the CUSTOMER runs it, inside their own cluster, from
``deploy/helm/overwatch-cluster-runner``. It reads what the Kubernetes API cannot show the
hub's connector and PUSHES the reduced facts inbound to the operator's own hub
(``POST /api/scopes/k8s.cluster.<uid>/k8s-runner``, the ``ingest`` RBAC tier). The hub never
calls it, and nothing the hub runs imports it (Section H of tests/test_zero_telemetry.py).

TWO MODES, TWO PRIVILEGE LEVELS
-------------------------------
``cluster`` (a CronJob, Pod Security ``restricted``; no host access at all):
  * lists nodes, pods, Services and EndpointSlices, and GETs the ``kube-system`` namespace
    (its UID is the cluster's identity, checked against the scope before anything is
    posted). ``READS`` and ``GETS`` are exactly what the chart's ClusterRole grants;
  * **TLS posture of in-cluster Services.** THIS OPENS CONNECTIONS TO THE CUSTOMER'S OWN
    SERVICES, from inside their cluster: a TLS handshake (and, per legacy version and weak
    suite family, one more) to each Service's ClusterIP, only when every endpoint behind it
    is a pod or node the API lists (``engine/k8s_probe``). An ExternalName, an external IP,
    an endpoint outside the cluster, loopback, link-local and metadata addresses are refused
    before any packet. Bounded concurrency, per-connection timeouts and a run deadline;
  * **AI inference servers** (Ollama, vLLM, Triton, TGI, LocalAI, llama.cpp): recognised by
    image or command, confirmed with ONE documented GET of a health/version path, and checked
    for a credential with ONE documented GET of its model listing. Never a prompt, never a
    POST, never a redirect followed.

``node`` (an opt-in DaemonSet; Pod Security ``privileged`` ONLY because hostPath volumes are):
  * runs as a NON-ROOT user with every capability dropped, no privilege escalation, a
    read-only root filesystem, and NO Kubernetes API token. It reads the node through
    read-only hostPath mounts (``HostFS``): exactly what an unprivileged local user of the
    node could read under those paths, plus single files the operator mounts explicitly.
    It never needs hostPID, hostNetwork or privileged;
  * the node's OS packages (``aws_sidescan``'s dpkg/rpm/apk parsers), the CIS facts of
    ``engine/k8s_node_cis`` (file modes and owners, never a kubeconfig's content; the kubelet
    config reduced to the keys the checks read; the kubelet's flags as its unit declares
    them), and the images in containerd's content store, read layer by layer, read-only, into
    a package inventory per image manifest digest (the running-image SBOM).

HONESTY RULES
-------------
A read that was denied, failed, timed out or was cut is SAID in the batch (a section state
and a reason, a declared total beside every cut list), so the hub reports it as a gap and
never as clean. Exit codes follow D5: 0 complete and delivered, 2 incomplete. The token is
read from a file and sent in one header; it is never logged, never in argv, and scrubbed from
every error message.

NETWORK
-------
Three primitives, each confined to its own function and pinned by Section H:
``socket`` + ``ssl`` in :func:`_default_tls_probe` (the TLS handshakes), ``http.client``
(+ ``ssl`` for an HTTPS port) in :func:`_default_http_get` (the AI GETs), and
``urllib.request`` + ``ssl`` in :func:`_default_post` (the hub: HTTPS only, TLS verified, no
redirect followed). Kubernetes API reads go through ``aws_kube.bearer_transport``, the
product's one GET-only, CA-pinned transport.

The image runs this file with the stdlib-only engine modules it imports
(``deploy/cluster-runner/build.sh`` stages them; ``tests/test_cluster_runner.py`` holds the
list to the import closure).
"""
from __future__ import annotations

import argparse
import io
import json
import os
import random
import stat as _stat
import sys
import tarfile
import time
import urllib.parse
import warnings
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from engine import aws_sidescan, k8s_node_cis, k8s_probe, k8s_runner, k8s_source

RUNNER_NAME = "overwatch-cluster-runner"
RUNNER_VERSION = "1.0.0"
EXIT_OK, EXIT_INCOMPLETE = 0, 2

#: The Kubernetes LISTs the cluster runner makes: name -> (API group, resource, path). The
#: chart's ClusterRole grants ``list`` on exactly these (tests/test_cluster_runner.py).
READS: Dict[str, Tuple[str, str, str]] = {
    "nodes": ("", "nodes", "/api/v1/nodes"),
    "pods": ("", "pods", "/api/v1/pods"),
    "services": ("", "services", "/api/v1/services"),
    "endpointslices": ("discovery.k8s.io", "endpointslices",
                       "/apis/discovery.k8s.io/v1/endpointslices"),
}
#: The single-object GETs: (API group, resource, resourceName, path). Granted with
#: ``resourceNames`` so the role can read that one object and no other.
GETS: Tuple[Tuple[str, str, str, str], ...] = (
    ("", "namespaces", "kube-system", "/api/v1/namespaces/kube-system"),
)
SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"
DEFAULT_TOKEN_FILE = "/var/run/overwatch/token"

CONNECT_TIMEOUT = 3.0
HANDSHAKE_TIMEOUT = 6.0
HTTP_TIMEOUT = 5.0
MAX_HTTP_BODY = 64 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_CONCURRENCY = 8
DEFAULT_DEADLINE = 1200
DEFAULT_MAX_TARGETS = 2000
DEFAULT_MAX_IMAGES = 50
DEFAULT_MAX_IMAGE_BYTES = 4 * 1024 ** 3
MAX_JSON_BLOB = 4 * 1024 * 1024
MAX_BLOBS = 200_000
MAX_HOST_READ = 256 * 1024 * 1024
MAX_KEPT_FILE = 128 * 1024 * 1024
#: Links and whiteouts kept from one layer; beyond it the layer is refused, not truncated.
MAX_KEPT_ENTRIES = 200_000
#: One AI GET, start to end: a server that drips its answer is cut off here.
HTTP_DEADLINE = 15.0
#: The host directories the DaemonSet mounts read-only by default. Each exists on every
#: Linux node, so a typed hostPath (Directory) never makes the runtime create one. /lib is
#: there for the kubelet unit on distributions that keep it in /lib/systemd/system.
DEFAULT_HOST_DIRS = ("/etc", "/lib", "/usr/lib", "/var/lib")
#: The node scan's first retry after a run it could not deliver, in seconds; each further
#: failure doubles it, up to the interval. Without it a hub that was down for a minute when
#: the DaemonSet started left the node unreported for a whole interval (a day by default).
RETRY_FIRST = 300


class PostRefused(Exception):
    """The hub URL or the request is not one the runner will send (http://, a redirect)."""


class PostFailed(Exception):
    """The POST did not complete (TLS, unreachable, timeout)."""


def _log(msg: str) -> None:
    print(f"[{RUNNER_NAME}] {msg}", file=sys.stderr, flush=True)


def scrub(text: str, *secrets: str) -> str:
    """``text`` with every secret replaced: an error message never carries the token."""
    out = str(text)
    for s in secrets:
        if s:
            out = out.replace(s, "[redacted]")
    return out


# ═══════════════════════════════════════════════════════════════════════════════
#  The three network primitives (Section H: each only in its own function)
# ═══════════════════════════════════════════════════════════════════════════════
def _default_post(url: str, body: bytes, headers: Mapping[str, str], *, timeout: float,
                  cafile: Optional[str]) -> Tuple[int, bytes]:
    """POST ``body`` to the hub: HTTPS only, TLS verified against the system store or
    ``cafile``, NO redirect followed (a redirect could carry the bearer token elsewhere).
    Returns (status, the first ``MAX_RESPONSE_BYTES`` of the body)."""
    import ssl
    import urllib.error
    import urllib.request
    if urllib.parse.urlsplit(url).scheme != "https":
        raise PostRefused("the hub URL must be https")

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    ctx = ssl.create_default_context(cafile=cafile)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(headers))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as e:
        return e.code, e.read(MAX_RESPONSE_BYTES) if e.fp else b""
    except (urllib.error.URLError, OSError, ssl.SSLError) as e:
        raise PostFailed(type(e).__name__ + (f": {e.reason}" if getattr(e, "reason", None)
                                             else "")) from None


def _default_tls_probe(address: str, port: int, *, sni: str, version: Optional[str] = None,
                       ciphers: Optional[str] = None, timeout: float = HANDSHAKE_TIMEOUT) -> dict:
    """ONE TLS handshake to ``address:port``, driven through a memory BIO so the first bytes
    the server sends can be read even when they are not TLS. Sends a ClientHello and nothing
    after the handshake. ``version`` pins min and max (``ssl.TLSVersion`` name); ``ciphers``
    offers only that OpenSSL list. The certificate is NOT verified: the point is to read it.

    Returns ``{"state": ...}`` with state one of: ``tls`` (with version, cipher and the DER
    certificate), ``plaintext_http`` / ``not_tls`` (the answer was not TLS), ``refused`` (the
    server rejected this offer), ``client_cannot`` (this runner's TLS library cannot make the
    offer), ``closed``, ``no_answer`` or ``error``."""
    import socket
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():          # pinning a deprecated version IS the probe
            warnings.simplefilter("ignore", DeprecationWarning)
            if version:
                v = getattr(ssl.TLSVersion, version)
                ctx.minimum_version = v
                ctx.maximum_version = v
            if ciphers or version:
                ctx.set_ciphers((ciphers or "ALL") + ":@SECLEVEL=0")
    except (ValueError, ssl.SSLError, AttributeError) as e:
        return {"state": "client_cannot", "reason": type(e).__name__}
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(incoming, outgoing, server_hostname=sni or None)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    except ssl.SSLError as e:
        return {"state": "client_cannot", "reason": str(e.reason or type(e).__name__)}
    deadline = time.monotonic() + timeout
    try:
        sock = socket.create_connection((address, port), timeout=CONNECT_TIMEOUT)
    except ConnectionRefusedError:
        return {"state": "closed", "reason": "connection refused"}
    except socket.timeout:
        return {"state": "no_answer", "reason": "connect timed out"}
    except OSError as e:
        return {"state": "error", "reason": type(e).__name__}
    first = True
    try:
        while True:
            pending = outgoing.read()
            if pending:
                sock.sendall(pending)
            left = deadline - time.monotonic()
            if left <= 0:
                return {"state": "no_answer", "reason": "the handshake timed out"}
            sock.settimeout(left)
            try:
                data = sock.recv(16384)
            except socket.timeout:
                return {"state": "no_answer", "reason": "the handshake timed out"}
            except ConnectionResetError:
                return {"state": "refused", "reason": "the server reset the connection"}
            if not data:
                return {"state": "refused" if not first else "not_tls",
                        "reason": "the server closed the connection"}
            if first:
                first = False
                if data[0] not in (0x15, 0x16):        # neither an alert nor a handshake
                    # an HTTP status line, or an HTML error page with none (a server that
                    # read the ClientHello as an HTTP/0.9 request answers that way)
                    head = data.lstrip()[:16].lower()
                    is_http = head.startswith((b"http/", b"<!doctype html", b"<html"))
                    return {"state": "plaintext_http" if is_http else "not_tls",
                            "reason": "the answer was not TLS"}
            incoming.write(data)
            try:
                obj.do_handshake()
            except ssl.SSLWantReadError:
                continue
            except ssl.SSLError as e:
                return {"state": "refused", "reason": str(e.reason or type(e).__name__)}
            pending = outgoing.read()
            if pending:
                try:
                    sock.sendall(pending)
                except OSError:
                    pass
            cipher = obj.cipher()
            return {"state": "tls", "version": obj.version() or "",
                    "cipher": cipher[0] if cipher else "",
                    "der": obj.getpeercert(binary_form=True) or b""}
    except OSError as e:
        return {"state": "error", "reason": type(e).__name__}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _default_http_get(address: str, port: int, path: str, *, tls: bool, host: str,
                      timeout: float = HTTP_TIMEOUT) -> Tuple[Optional[int], bytes, str]:
    """ONE GET of a fixed ``path`` on an in-cluster address: no body, no credential, no
    redirect followed (http.client never follows one), at most ``MAX_HTTP_BODY`` bytes read.
    Returns (status or None, body, why there was no status)."""
    import http.client
    import ssl
    try:
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(address, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(address, port, timeout=timeout)
        try:
            deadline = time.monotonic() + HTTP_DEADLINE
            conn.request("GET", path, headers={"Host": host, "Accept": "application/json",
                                               "User-Agent": RUNNER_NAME})
            resp = conn.getresponse()
            body = b""
            # Read in pieces against one deadline: a per-read timeout alone lets a server
            # that drips a byte at a time hold the probe for hours.
            while len(body) < MAX_HTTP_BODY and time.monotonic() < deadline:
                piece = resp.read1(min(4096, MAX_HTTP_BODY - len(body)))
                if not piece:
                    break
                body += piece
            return resp.status, body, ""
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        return None, b"", type(e).__name__


# ═══════════════════════════════════════════════════════════════════════════════
#  The hub
# ═══════════════════════════════════════════════════════════════════════════════
def validate_hub(url: str, scope_uid: str) -> str:
    """The ingest URL for ``scope_uid``, or PostRefused: https, a host, no credentials,
    query or fragment, and a Kubernetes cluster scope."""
    u = urllib.parse.urlsplit(str(url or "").strip())
    if u.scheme != "https" or not u.hostname:
        raise PostRefused("--hub-url must be an https URL with a host")
    if u.username or u.password or u.query or u.fragment:
        raise PostRefused("--hub-url may not carry credentials, a query or a fragment")
    if not str(scope_uid or "").startswith("k8s.cluster."):
        raise PostRefused("--scope-uid must be the cluster's scope (k8s.cluster.<uid>)")
    return (f"{url.rstrip('/')}/api/scopes/"
            f"{urllib.parse.quote(scope_uid, safe='.')}/k8s-runner")


class Hub:
    """Posts batches; ``post`` is injected in tests. ``out_dir`` also writes each batch."""

    def __init__(self, url: Optional[str], token: str, *, cafile: Optional[str] = None,
                 out_dir: Optional[str] = None, post: Callable = _default_post,
                 timeout: float = 60.0):
        self.url, self.token, self.cafile = url, token, cafile
        self.out_dir, self.post, self.timeout = out_dir, post, timeout
        self.failures: List[str] = []
        self.sent = 0

    def send(self, batch: dict) -> bool:
        body = json.dumps(batch, sort_keys=True, separators=(",", ":")).encode("utf-8")
        facts = batch["facts"]
        subject = {"cluster": "cluster", "node": facts.get("node"),
                   "image": facts.get("digest")}.get(batch["kind"]) or "unknown"
        name = f"{batch['kind']}-{str(subject).replace(':', '_')}.json"
        if self.out_dir:
            with open(os.path.join(self.out_dir, name), "wb") as fh:
                fh.write(body)
        if not self.url:
            return True
        try:
            status, resp = self.post(self.url, body, {
                "Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                "User-Agent": f"{RUNNER_NAME}/{RUNNER_VERSION}"},
                timeout=self.timeout, cafile=self.cafile)
        except (PostRefused, PostFailed) as e:
            self.failures.append(scrub(f"{name}: {e}", self.token))
            return False
        if 200 <= status < 300:
            self.sent += 1
            return True
        detail = resp.decode("utf-8", "replace")[:300]
        self.failures.append(scrub(f"{name}: the hub answered HTTP {status}: {detail}",
                                   self.token))
        return False


def _batch(kind: str, facts: dict, *, start: int, interval: int, complete: bool,
           cluster_uid: str = "") -> dict:
    b = {"kind": kind, "runner_version": RUNNER_VERSION,
         "window": {"start": int(start), "end": int(max(start, time.time()))},
         "interval": int(interval), "complete": bool(complete), "facts": facts}
    if cluster_uid:
        b["cluster_uid"] = cluster_uid
    return b


def _capped(rows: list, limit: int, key: str) -> dict:
    """A cut list that declares itself: ``key``, ``key_total``, ``key_truncated``."""
    return {key: rows[:limit], f"{key}_total": len(rows), f"{key}_truncated": len(rows) > limit}


# ═══════════════════════════════════════════════════════════════════════════════
#  cluster mode: the API, TLS posture, AI inference servers
# ═══════════════════════════════════════════════════════════════════════════════
def in_cluster_transport():
    """A GET-only transport to this cluster's API server with the pod's own service-account
    token (``aws_kube.bearer_transport``: TLS pinned to the cluster CA, no redirect)."""
    from engine import aws_kube
    host = os.environ.get("KUBERNETES_SERVICE_HOST", "")
    port = os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS") or os.environ.get(
        "KUBERNETES_SERVICE_PORT", "443")
    if not host:
        raise RuntimeError("KUBERNETES_SERVICE_HOST is not set: not running in a cluster")
    with open(os.path.join(SA_DIR, "token"), encoding="utf-8") as fh:
        token = fh.read().strip()
    with open(os.path.join(SA_DIR, "ca.crt"), encoding="utf-8") as fh:
        ca = fh.read()
    h = f"[{host}]" if ":" in host else host
    return aws_kube.bearer_transport(f"https://{h}:{port}", ca, token)


def cluster_uid(transport) -> str:
    """The kube-system namespace's UID, the cluster's identity (as the connector reads it)."""
    path = GETS[0][3]
    resp = transport(path, {})
    if resp.status != 200 or not isinstance(resp.body, dict):
        raise RuntimeError(f"GET {path} answered {resp.status or resp.reason}")
    uid = str((resp.body.get("metadata") or {}).get("uid") or "").lower()
    if not uid:
        raise RuntimeError("the kube-system namespace carries no UID")
    return uid


def read_api(transport) -> Tuple[Dict[str, list], Dict[str, str]]:
    """Every LIST in ``READS``: ``(items by name, outcome by name)``; an outcome other than
    ``ok`` means the items are absent, never an empty list."""
    from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable
    items, outcome = {}, {}
    for name, (_g, _r, path) in READS.items():
        try:
            page = k8s_source.list_all(transport, path)
        except ReadDenied as e:
            outcome[name] = f"denied ({getattr(e, 'status', 403)})"
            continue
        except ReadThrottled:
            outcome[name] = "throttled (429)"
            continue
        except ReadUnavailable as e:
            outcome[name] = f"failed ({e.reason})"
            continue
        if page.truncated:
            outcome[name] = "did not finish (expired or too many pages)"
            continue
        items[name], outcome[name] = list(page.rows), "ok"
    return items, outcome


def node_info(n: Mapping) -> dict:
    meta, st = n.get("metadata") or {}, n.get("status") or {}
    info = st.get("nodeInfo") or {}
    labels = meta.get("labels") or {}
    return {"name": meta.get("name"), "uid": meta.get("uid") or "",
            "internal_ips": [a["address"] for a in st.get("addresses") or []
                             if a.get("type") == "InternalIP" and a.get("address")],
            "os_image": info.get("osImage") or "", "kernel": info.get("kernelVersion") or "",
            "runtime": info.get("containerRuntimeVersion") or "",
            "kubelet": info.get("kubeletVersion") or "", "arch": info.get("architecture") or "",
            "control_plane": any(k in labels for k in ("node-role.kubernetes.io/control-plane",
                                                        "node-role.kubernetes.io/master"))}


_ACCEPTING = {"tls"}
_REFUSING = {"refused", "not_tls", "plaintext_http"}


def _verdict(r: Mapping) -> str:
    if r.get("state") in _ACCEPTING:
        return k8s_probe.ACCEPTED
    if r.get("state") in _REFUSING:
        return k8s_probe.REFUSED
    return k8s_probe.UNTESTED


def probe_target(t: k8s_probe.Target, *, tls_probe: Callable = _default_tls_probe,
                 legacy: bool = True, weak: bool = True) -> dict:
    """The TLS facts of one Service port. The address is checked again here, whatever
    selected it: a probe never reaches a loopback, link-local or metadata address."""
    fact = {"service": f"{t.namespace}/{t.service}", "port": t.port, "address": t.address,
            "via": t.via}
    problem = k8s_probe.address_problem(t.address)
    if problem:
        return dict(fact, state="not_probed", reason=problem)
    r = tls_probe(t.address, t.port, sni=t.sni)
    state = r.get("state")
    if state != "tls":
        mapped = {"refused": "error", "client_cannot": "error"}.get(state, state)
        return dict(fact, state=mapped if mapped in ("plaintext_http", "not_tls", "closed",
                                                     "no_answer", "error") else "error",
                    reason=str(r.get("reason") or "")[:300])
    fact.update(state="tls", version=r.get("version") or "", cipher=r.get("cipher") or "",
                cert=k8s_probe.certificate_facts(r.get("der") or b""))
    if legacy:
        fact["legacy"] = {v: _verdict(tls_probe(t.address, t.port, sni=t.sni, version=v))
                          for v in k8s_probe.LEGACY_VERSIONS}
    if weak:
        fact["weak"] = {k: _verdict(tls_probe(t.address, t.port, sni=t.sni,
                                              version="TLSv1_2", ciphers=suite))
                        for k, (suite, _label) in k8s_probe.WEAK_SUITES.items()}
    return fact


def probe_all(targets: Sequence[k8s_probe.Target], *, concurrency: int, deadline: float,
              tls_probe: Callable = _default_tls_probe, legacy: bool = True,
              weak: bool = True) -> List[dict]:
    """Every target, ``concurrency`` at a time; a target not started before ``deadline``
    (a ``time.monotonic()`` value) is ``not_probed``, said, never dropped."""
    def one(t):
        if time.monotonic() > deadline:
            return {"service": f"{t.namespace}/{t.service}", "port": t.port,
                    "address": t.address, "via": t.via, "state": "not_probed",
                    "reason": "the run's deadline passed before this port was probed"}
        try:
            return probe_target(t, tls_probe=tls_probe, legacy=legacy, weak=weak)
        except Exception as e:                       # noqa: BLE001 - one port never ends the run
            return {"service": f"{t.namespace}/{t.service}", "port": t.port,
                    "address": t.address, "via": t.via, "state": "error",
                    "reason": type(e).__name__}
    with ThreadPoolExecutor(max_workers=max(1, int(concurrency))) as pool:
        return list(pool.map(one, targets))


def _json(body: bytes):
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None


def _model_count(doc) -> Optional[int]:
    """How many models a listing names (Ollama's ``models``, OpenAI's ``data``). Only the
    count leaves the cluster: the names are not reported."""
    if isinstance(doc, dict):
        for key in ("models", "data"):
            if isinstance(doc.get(key), list):
                return len(doc[key])
    return None


def probe_ai(candidate: Mapping, *, namespace: str, http_get: Callable = _default_http_get
             ) -> dict:
    """The facts of one inference server: confirmed by its version endpoint, and whether
    its model listing answers without a credential. Two GETs to documented paths at most
    per address tried; never a prompt."""
    server = k8s_probe.AI_KINDS[candidate["kind"]]
    fact = {k: candidate.get(k) for k in ("namespace", "pod", "owner", "container", "kind",
                                          "image", "declared")}
    fact.update(same_namespace=candidate.get("namespace") == namespace, reachable=None,
                unauthenticated=None, confirmed=False, version="")
    why = []
    for reach in candidate.get("reach") or []:
        addr, port = reach.get("address"), reach.get("port")
        problem = k8s_probe.address_problem(addr)
        if problem or not isinstance(port, int):
            why.append(problem or "no port")
            continue
        host = (f"{reach['service'].split('/')[1]}.{reach['service'].split('/')[0]}.svc"
                if reach.get("service") else addr)
        tls = False
        status, body, err = http_get(addr, port, server.version_path, tls=False, host=host)
        if status is None and err in ("BadStatusLine", "RemoteDisconnected",
                                      "ConnectionResetError"):
            tls = True
            status, body, err = http_get(addr, port, server.version_path, tls=True, host=host)
        if status is None:
            why.append(f"{addr}:{port} {err}")
            continue
        fact.update(address=addr, port=port, via=reach.get("via"),
                    service=reach.get("service") or "", reachable=True)
        doc = _json(body)
        if status == 200 and (not server.version_key or
                              (isinstance(doc, dict) and server.version_key in doc)):
            fact["confirmed"] = True
            v = doc.get(server.version_key) if isinstance(doc, dict) and server.version_key else ""
            fact["version"] = str(v)[:64] if isinstance(v, (str, int, float)) else ""
        if server.list_path == server.version_path:
            lstatus, ldoc = status, doc
        else:
            lstatus, lbody, _lerr = http_get(addr, port, server.list_path, tls=tls, host=host)
            ldoc = _json(lbody) if lstatus is not None else None
        fact["list_status"] = lstatus
        if lstatus == 200:
            fact["unauthenticated"] = True
            fact["models"] = _model_count(ldoc)
        elif lstatus in (401, 403):
            fact["unauthenticated"] = False
        else:
            fact["reason"] = (f"the model listing answered HTTP {lstatus}" if lstatus
                              else "the model listing did not answer")
        return fact
    fact["reachable"] = False if why else None
    fact["reason"] = ("; ".join(why[:3]) if why else "no in-cluster address to reach it at")[:300]
    return fact


def collect_cluster(items: Mapping[str, list], outcome: Mapping[str, str], *, namespace: str,
                    cluster_domain: str, node_scan: bool, tls: bool, ai: bool,
                    max_targets: int, concurrency: int, deadline: float,
                    tls_probe: Callable = _default_tls_probe,
                    http_get: Callable = _default_http_get) -> Tuple[dict, bool]:
    """The cluster batch's facts, and whether the collection was complete."""
    complete = all(v == "ok" for v in outcome.values())
    nodes = [node_info(n) for n in items.get("nodes") or []]
    facts = {"namespace": namespace, "cluster_domain": cluster_domain, "node_scan": node_scan,
             "reads": dict(outcome), "nodes": nodes,
             "nodes_listed": outcome.get("nodes") == "ok"}
    need = ("services", "endpointslices", "pods", "nodes")
    missing = [f"{n} {outcome.get(n)}" for n in need if outcome.get(n) != "ok"]
    if not tls:
        facts["tls"] = {"state": "off", "reason": "tls.enabled is false"}
    elif missing:
        facts["tls"] = {"state": "unread", "reason": "; ".join(missing)}
    else:
        targets, skipped = k8s_probe.tls_targets(items["services"], items["endpointslices"],
                                                 items["pods"], items["nodes"])
        max_targets = max(1, min(int(max_targets), k8s_runner.MAX_TLS_TARGETS))
        shown = targets[:max_targets]
        probed = probe_all(shown, concurrency=concurrency, deadline=deadline,
                           tls_probe=tls_probe)
        complete = complete and len(shown) == len(targets) and all(
            p["state"] != "not_probed" for p in probed)
        facts["tls"] = {"state": "read", "reason": "",
                        **_capped(probed, max_targets, "targets"), "targets_total": len(targets),
                        "targets_truncated": len(targets) > len(shown),
                        **_capped(skipped, k8s_runner.MAX_SKIPPED, "skipped")}
    need_ai = ("pods", "services", "endpointslices")
    missing_ai = [f"{n} {outcome.get(n)}" for n in need_ai if outcome.get(n) != "ok"]
    if not ai:
        facts["ai"] = {"state": "off", "reason": "ai.enabled is false"}
    elif missing_ai:
        facts["ai"] = {"state": "unread", "reason": "; ".join(missing_ai)}
    else:
        cands = k8s_probe.ai_candidates(items["pods"], items["services"],
                                        items["endpointslices"], items.get("nodes") or [])
        servers = [probe_ai(c, namespace=namespace, http_get=http_get) for c in cands]
        facts["ai"] = {"state": "read", "reason": "",
                       **_capped(servers, k8s_runner.MAX_AI_SERVERS, "servers")}
    return facts, complete


def run_cluster(args, *, transport=None, hub: Optional[Hub] = None,
                tls_probe: Callable = _default_tls_probe,
                http_get: Callable = _default_http_get) -> int:
    start = int(time.time())
    transport = transport or in_cluster_transport()
    uid = cluster_uid(transport)
    expected = str(args.scope_uid or "").rsplit(".", 1)[-1].lower()
    if args.scope_uid and expected != uid:
        _log(f"this cluster is {uid}, but the runner is configured for {args.scope_uid}; "
             f"nothing was posted")
        return EXIT_INCOMPLETE
    items, outcome = read_api(transport)
    facts, complete = collect_cluster(
        items, outcome, namespace=args.namespace, cluster_domain=args.cluster_domain,
        node_scan=args.node_scan, tls=args.tls, ai=args.ai, max_targets=args.max_targets,
        concurrency=args.concurrency, deadline=time.monotonic() + args.deadline,
        tls_probe=tls_probe, http_get=http_get)
    batch = _batch("cluster", facts, start=start, interval=args.interval, complete=complete,
                   cluster_uid=uid)
    ok = hub.send(batch)
    for f in hub.failures:
        _log(f)
    _log(f"cluster batch: {len(facts['nodes'])} nodes, "
         f"{len((facts.get('tls') or {}).get('targets') or [])} TLS targets, "
         f"{len((facts.get('ai') or {}).get('servers') or [])} AI servers; "
         f"{'delivered' if ok else 'NOT delivered'}{'' if complete else '; INCOMPLETE'}")
    return EXIT_OK if ok and complete else EXIT_INCOMPLETE


# ═══════════════════════════════════════════════════════════════════════════════
#  node mode: the host through read-only mounts
# ═══════════════════════════════════════════════════════════════════════════════
class HostFS:
    """A read-only view of the node's filesystem through the pod's hostPath mounts.

    ``dirs`` are host directories mounted at ``root + dir``; ``files`` maps a host file to
    where it is mounted alone. A host path is resolved component by component WITH THE
    HOST'S SYMLINK SEMANTICS: an absolute link target is re-rooted under the mounts, never
    followed into the container's own filesystem (``/etc/os-release -> /usr/lib/os-release``
    must read the node's, not the runner image's). A path outside every mount is
    ``unreadable`` with that reason, never ``absent``. Implements the
    ``aws_sidescan.FilesystemExtractor`` reads the package parsers use."""

    def __init__(self, root: str = "/host", dirs: Sequence[str] = DEFAULT_HOST_DIRS,
                 files: Optional[Mapping[str, str]] = None, max_read: int = MAX_HOST_READ):
        self.root = root.rstrip("/")
        self.dirs = tuple(sorted({"/" + d.strip("/") for d in dirs if d.strip("/")}))
        self.files = {"/" + k.strip("/"): v for k, v in (files or {}).items()}
        self.max_read = max_read
        self.notes: List[str] = []

    def _map(self, host_path: str) -> Optional[str]:
        if host_path in self.files:
            return self.files[host_path]
        for d in self.dirs:
            if host_path == d or host_path.startswith(d + "/"):
                return self.root + host_path
        return None

    def _ancestor(self, host_path: str) -> bool:
        return any(m.startswith(host_path.rstrip("/") + "/") for m in self.dirs + tuple(self.files))

    def locate(self, path: str, hops: int = 16) -> Tuple[Optional[str], str, str]:
        """``(container path, state, reason)``: state ``found``, ``absent`` or
        ``unreadable``. The container path is the fully resolved file's."""
        parts = [p for p in str(path).split("/") if p not in ("", ".")]
        done: List[str] = []
        i = 0
        while i < len(parts):
            whole = "/" + "/".join(done + parts[i:])
            if whole in self.files:
                return self.files[whole], k8s_node_cis.FOUND, ""
            comp = parts[i]
            if comp == "..":
                if done:
                    done.pop()
                i += 1
                continue
            cand = "/" + "/".join(done + [comp])
            cpath = self._map(cand)
            if cpath is None:
                if self._ancestor(cand):
                    done.append(comp)
                    i += 1
                    continue
                return None, k8s_node_cis.UNREADABLE, f"{cand} is outside the runner's host mounts"
            try:
                st = os.lstat(cpath)
            except FileNotFoundError:
                return None, k8s_node_cis.ABSENT, ""
            except PermissionError:
                return None, k8s_node_cis.UNREADABLE, f"{cand}: permission denied"
            except OSError as e:
                return None, k8s_node_cis.UNREADABLE, f"{cand}: {type(e).__name__}"
            if _stat.S_ISLNK(st.st_mode):
                hops -= 1
                if hops < 0:
                    return None, k8s_node_cis.UNREADABLE, f"{path}: too many symbolic links"
                try:
                    target = os.readlink(cpath)
                except OSError as e:
                    return None, k8s_node_cis.UNREADABLE, f"{cand}: {type(e).__name__}"
                tparts = [p for p in target.split("/") if p not in ("", ".")]
                parts = (tparts if target.startswith("/") else done + tparts) + parts[i + 1:]
                done, i = [], 0
                continue
            done.append(comp)
            i += 1
        cpath = self._map("/" + "/".join(done)) if done else None
        if cpath is None:
            return None, k8s_node_cis.UNREADABLE, f"{path} is outside the runner's host mounts"
        return cpath, k8s_node_cis.FOUND, ""

    def stat_fact(self, path: str) -> dict:
        cpath, state, reason = self.locate(path)
        fact = {"path": path, "state": state, "reason": reason}
        if cpath is None:
            return fact
        try:
            st = os.stat(cpath)
        except FileNotFoundError:
            return dict(fact, state=k8s_node_cis.ABSENT)
        except OSError as e:
            return dict(fact, state=k8s_node_cis.UNREADABLE, reason=f"{path}: {type(e).__name__}")
        return dict(fact, mode=_stat.S_IMODE(st.st_mode), uid=st.st_uid, gid=st.st_gid)

    def read(self, path: str) -> Tuple[Optional[bytes], str, str]:
        cpath, state, reason = self.locate(path)
        if cpath is None:
            return None, state, reason
        try:
            with open(cpath, "rb") as fh:
                data = fh.read(self.max_read + 1)
        except FileNotFoundError:
            return None, k8s_node_cis.ABSENT, ""
        except IsADirectoryError:
            return None, k8s_node_cis.UNREADABLE, f"{path} is a directory"
        except OSError as e:
            return None, k8s_node_cis.UNREADABLE, f"{path}: {type(e).__name__}"
        if len(data) > self.max_read:
            return None, k8s_node_cis.UNREADABLE, f"{path} is larger than {self.max_read} bytes"
        return data, k8s_node_cis.FOUND, ""

    def listdir(self, path: str) -> Tuple[Optional[List[str]], str, str]:
        cpath, state, reason = self.locate(path)
        if cpath is None:
            return None, state, reason
        try:
            return sorted(os.listdir(cpath)), k8s_node_cis.FOUND, ""
        except FileNotFoundError:
            return None, k8s_node_cis.ABSENT, ""
        except OSError as e:
            return None, k8s_node_cis.UNREADABLE, f"{path}: {type(e).__name__}"

    # aws_sidescan.FilesystemExtractor
    def read_file(self, path: str) -> Optional[bytes]:
        data, state, reason = self.read(path)
        if state == k8s_node_cis.UNREADABLE:
            self.notes.append(reason)
        return data

    def exists(self, path: str) -> bool:
        return self.locate(path)[1] == k8s_node_cis.FOUND

    def walk(self, root: str, max_files: int) -> Iterable[str]:
        return iter(())                     # host language packages are not inventoried

    def stat(self, path: str):
        f = self.stat_fact(path)
        if f["state"] != k8s_node_cis.FOUND:
            return None
        return aws_sidescan.FileStat(size=0, mode=f["mode"], mtime=0, is_symlink=False)


#: Where each package manager keeps its database (aws_sidescan.collect_inventory's order).
PACKAGE_DBS = {
    "dpkg": ("/var/lib/dpkg/status",),
    "apk": ("/lib/apk/db/installed",),
    "rpm": ("/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
            "/var/lib/rpm/Packages.manifest", "/var/lib/rpm/.manifest", "/var/lib/rpm/Packages"),
}
_SYSTEMD_UNITS = ("/etc/systemd/system/kubelet.service", "/lib/systemd/system/kubelet.service",
                  "/usr/lib/systemd/system/kubelet.service")


def _row(p) -> list:
    return [p.name, p.version, p.arch, p.source, p.source_version, p.ecosystem, p.purl, p.origin]


def _os_fact(osr) -> Optional[dict]:
    if osr is None:
        return None
    return {"id": osr.id, "version_id": osr.version_id, "ecosystem": osr.ecosystem,
            "pkgmgr": osr.pkgmgr}


def node_packages(fs: HostFS) -> Tuple[Optional[dict], dict]:
    """``(os, packages section)``: the node's OS packages from its own package database.
    A database that is absent, unreadable or undecodable is said, never an empty list."""
    data = None
    reasons = []
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        data, state, reason = fs.read(p)
        if data:
            break
        if reason:
            reasons.append(reason)
    osr = aws_sidescan.parse_os_release(data) if data else None
    if osr is None and data:
        # Read, but it names no distribution (k3s's own node image ships PRETTY_NAME alone):
        # say that, not "not readable", which sends the operator after a permission.
        return None, {"state": "unread", "reason": f"{p} names no distribution (it has no ID), "
                                                   f"so the package manager is unknown"}
    if osr is None:
        return None, {"state": "unread", "reason": "no os-release was readable"
                      + (f" ({'; '.join(reasons)})" if reasons else "")}
    if not osr.pkgmgr:
        return _os_fact(osr), {"state": "unsupported",
                               "reason": f"{osr.id} {osr.version_id}: no package manager this "
                                         f"runner reads (dpkg, rpm, apk)"}
    dbs = [fs.stat_fact(p) for p in PACKAGE_DBS[osr.pkgmgr]]
    if not any(d["state"] == k8s_node_cis.FOUND for d in dbs):
        why = "; ".join(d["reason"] for d in dbs if d.get("reason")) or "not found"
        return _os_fact(osr), {"state": "unread", "reason": f"no {osr.pkgmgr} database ({why})"}
    try:
        pkgs = aws_sidescan.collect_inventory(fs, osr)
    except aws_sidescan.Unsupported as e:
        return _os_fact(osr), {"state": "unsupported", "reason": str(e)[:300]}
    rows = [_row(p) for p in pkgs]
    return _os_fact(osr), {"state": "read", "reason": "",
                           **_capped(rows, k8s_runner.MAX_PACKAGES, "items")}


def _first(fs: HostFS, paths: Sequence[str]) -> dict:
    """The first of ``paths`` found; else ``absent`` when every one was looked for and not
    there, or ``unreadable`` naming the paths that could not be looked at."""
    hidden = []
    for p in paths:
        f = fs.stat_fact(p)
        if f["state"] == k8s_node_cis.FOUND:
            return f
        if f["state"] == k8s_node_cis.UNREADABLE:
            hidden.append(f.get("reason") or p)
    if hidden:
        return {"state": k8s_node_cis.UNREADABLE, "path": "",
                "reason": "not found where it could be looked for; not visible at: "
                          + "; ".join(hidden[:4])}
    return {"state": k8s_node_cis.ABSENT, "path": ""}


def node_cis(fs: HostFS) -> dict:
    """The CIS 4.1/4.2 facts (``engine/k8s_node_cis``): file stats, the kubelet config
    reduced to its checked keys, and its flags as its systemd unit declares them."""
    texts, sources, hidden = [], [], []
    for p in _SYSTEMD_UNITS:
        data, state, reason = fs.read(p)
        if data:
            texts.append(data)
            sources.append(p)
            break
        if state == k8s_node_cis.UNREADABLE:
            hidden.append(reason)
    for d in k8s_node_cis.UNIT_DROPIN_DIRS:
        names, state, reason = fs.listdir(d)
        if state == k8s_node_cis.UNREADABLE:
            hidden.append(reason)
        for n in names or []:
            if n.endswith(".conf"):
                data, _s, r = fs.read(f"{d}/{n}")
                if data:
                    texts.append(data)
                    sources.append(f"{d}/{n}")
                elif r:
                    hidden.append(r)
    flags: Dict[str, str] = {}
    flags_state = k8s_node_cis.ABSENT
    reason = ""
    if texts:
        execs, env, env_files = k8s_node_cis.parse_unit(texts)
        flags_state = k8s_node_cis.FOUND
        for ef in env_files:
            optional = ef.startswith("-")
            path = ef.lstrip("-").strip()
            data, state, why = fs.read(path)
            if data:
                env.update(k8s_node_cis.parse_env_file(data))
                sources.append(path)
            elif state == k8s_node_cis.UNREADABLE or (state == k8s_node_cis.ABSENT and not optional):
                flags_state = k8s_node_cis.UNREADABLE
                reason = f"the kubelet's environment file {path} could not be read ({why or state})"
        for cmd in execs:
            flags.update(k8s_node_cis.flags_from_command(cmd, env))
    elif hidden:
        flags_state, reason = k8s_node_cis.UNREADABLE, "; ".join(hidden[:3])
    config_paths = ([flags["config"]] if flags.get("config") else []) + list(
        k8s_node_cis.FILE_ROLES["kubelet_config"])
    cfg_fact = _first(fs, config_paths)
    config: dict = {}
    config_state = cfg_fact["state"]
    if config_state == k8s_node_cis.FOUND:
        data, state, why = fs.read(cfg_fact["path"])
        try:
            config = k8s_node_cis.parse_kubelet_config(data or b"")
        except ValueError as e:
            config_state, reason = k8s_node_cis.UNREADABLE, f"{cfg_fact['path']}: {e}"
    files = {}
    ca = flags.get("client-ca-file") or config.get("authentication.x509.clientCAFile")
    for role, cands in k8s_node_cis.FILE_ROLES.items():
        pref = {"kubelet_kubeconfig": [flags.get("kubeconfig")], "client_ca": [ca],
                "kubelet_config": [cfg_fact.get("path")]}.get(role, [])
        files[role] = _first(fs, [p for p in pref if isinstance(p, str) and p] + list(cands))
    return {"state": "read", "reason": "", "files": files,
            "kubelet": {"config_state": config_state, "config_path": cfg_fact.get("path") or "",
                        "config": config, "flags_state": flags_state, "flags": flags,
                        "flags_source": sources[:16], "reason": reason[:300]}}


# ── the container runtime's content store ────────────────────────────────────
_OS_KEEP = frozenset({"etc/os-release", "usr/lib/os-release", "var/lib/dpkg/status",
                      "lib/apk/db/installed", "var/lib/rpm/rpmdb.sqlite",
                      "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/Packages.manifest",
                      "var/lib/rpm/.manifest"})
_MARKER_ONLY = frozenset({"var/lib/rpm/Packages"})
_INDEX_TYPES = ("application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.list.v2+json")


class LayerUnsupported(Exception):
    """A layer this runner cannot read (zstd, or not a tar)."""


class ImageTooLarge(Exception):
    """The image's layers exceed the per-image byte bound."""


def _interesting(name: str) -> bool:
    rel = name.lstrip("./").lstrip("/")
    if rel in _OS_KEEP or rel in _MARKER_ONLY:
        return True
    base = rel.rsplit("/", 1)[-1]
    if base in aws_sidescan._LOCKFILE_PARSERS:
        return True
    if base == "package.json" and "node_modules/" in rel:
        return True
    if (base == "METADATA" and ".dist-info/" in rel) or (base == "PKG-INFO" and ".egg-info/" in rel):
        return True
    return base.endswith(".gemspec") and "specifications/" in rel


def filtered_layer(stream, budget: List[int]) -> bytes:
    """A layer (a tar, gzip or plain) cut down to what the package parsers read, plus every
    whiteout and symlink, so ``aws_sidescan.merge_layers`` overlays it exactly as it would the
    whole layer. Streamed: the layer is never held in memory. ``budget`` is the image's
    remaining uncompressed byte allowance, decremented here."""
    head = stream.read(4)
    if head[:4] == b"\x28\xb5\x2f\xfd":
        raise LayerUnsupported("a zstd-compressed layer (this runner reads gzip and plain tar)")
    rest = io.BufferedReader(_Prefixed(head, stream))
    mode = "r|gz" if head[:2] == b"\x1f\x8b" else "r|"
    out = io.BytesIO()
    try:
        src = tarfile.open(fileobj=rest, mode=mode)
    except tarfile.TarError as e:
        raise LayerUnsupported(f"not a tar layer ({type(e).__name__})") from None
    kept = 0
    with tarfile.open(fileobj=out, mode="w") as dst:
        try:
            for m in src:
                budget[0] -= max(0, m.size or 0) + 512
                if budget[0] < 0:
                    raise ImageTooLarge("the image's layers exceed the per-image byte bound")
                base = m.name.rsplit("/", 1)[-1]
                if base.startswith(".wh.") or m.issym() or (
                        m.islnk() and (_interesting(m.name) or _interesting(m.linkname))):
                    kept += 1
                    if kept > MAX_KEPT_ENTRIES:     # a layer of a million symlinks is a bomb
                        raise ImageTooLarge(f"a layer holds more than {MAX_KEPT_ENTRIES} "
                                            f"links and whiteouts")
                    m.size = 0                        # a whiteout or a link carries no data
                    dst.addfile(m)
                elif m.isfile() and _interesting(m.name):
                    rel = m.name.lstrip("./").lstrip("/")
                    if rel in _MARKER_ONLY:
                        m2 = tarfile.TarInfo(m.name)
                        m2.size = 3
                        dst.addfile(m2, io.BytesIO(b"BDB"))
                        continue
                    if (m.size or 0) > MAX_KEPT_FILE:
                        continue                       # merge_layers would drop it too
                    f = src.extractfile(m)
                    data = f.read() if f is not None else b""
                    m.size = len(data)
                    dst.addfile(m, io.BytesIO(data))
        except (tarfile.TarError, EOFError, OSError, ValueError) as e:
            raise LayerUnsupported(f"the layer is corrupt or truncated ({type(e).__name__})") from None
    return out.getvalue()


class _Prefixed(io.RawIOBase):
    """A stream that yields ``head`` and then the rest of ``stream``."""

    def __init__(self, head: bytes, stream):
        self._head, self._s = head, stream

    def readable(self):
        return True

    def readinto(self, b):
        if self._head:
            n = min(len(b), len(self._head))
            b[:n] = self._head[:n]
            self._head = self._head[n:]
            return n
        data = self._s.read(len(b))
        b[:len(data)] = data
        return len(data)


def content_store(fs: HostFS, root: str) -> Tuple[Optional[dict], str]:
    """Index the content store's JSON blobs: ``{"manifests": {digest: doc}, "aliases":
    {manifest digest: [index digests]}, "configs": {...}, "blobs": set}``, or (None, why)."""
    bdir = root.rstrip("/") + "/blobs/sha256"
    names, state, reason = fs.listdir(bdir)
    if names is None:
        return None, (f"no containerd content store at {root}" if state == k8s_node_cis.ABSENT
                      else f"the content store could not be listed ({reason})")
    blobs = {n for n in names if len(n) == 64 and all(c in "0123456789abcdef" for c in n)}
    cdir = fs.locate(bdir)[0]
    manifests, indexes = {}, {}
    examined = 0
    for n in sorted(blobs):
        examined += 1
        if examined > MAX_BLOBS:
            break
        cpath = os.path.join(cdir, n)                 # a blob is a plain file: no link to follow
        try:
            if os.path.getsize(cpath) > MAX_JSON_BLOB:
                continue
            with open(cpath, "rb") as fh:
                head = fh.read(1)
                if head != b"{":
                    continue
                doc = json.loads((head + fh.read(MAX_JSON_BLOB)).decode("utf-8", "replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        if isinstance(doc.get("manifests"), list) and (doc.get("mediaType") in _INDEX_TYPES
                                                       or "layers" not in doc):
            indexes[f"sha256:{n}"] = doc
        elif isinstance(doc.get("layers"), list) and isinstance(doc.get("config"), dict):
            manifests[f"sha256:{n}"] = doc
    aliases: Dict[str, List[str]] = {}
    for idx, doc in indexes.items():
        for child in doc.get("manifests") or []:
            d = child.get("digest") if isinstance(child, dict) else None
            if d in manifests:
                aliases.setdefault(d, []).append(idx)
    return {"manifests": manifests, "aliases": aliases, "blobs": blobs,
            "dir": cdir, "examined": min(examined, MAX_BLOBS),
            "cut": len(blobs) > MAX_BLOBS}, ""


def scan_image(fs: HostFS, store: dict, digest: str, *, max_image_bytes: int) -> dict:
    """The image batch facts for one manifest: its packages, read from its layers in the
    content store, or the reason it could not be read."""
    doc = store["manifests"][digest]
    aliases = list(store["aliases"].get(digest, []))
    cfg_digest = (doc.get("config") or {}).get("digest")
    if isinstance(cfg_digest, str) and cfg_digest.startswith("sha256:"):
        aliases.append(cfg_digest)
    fact = {"digest": digest, "aliases": aliases[:16]}
    layers = [layer.get("digest") for layer in doc.get("layers") or [] if isinstance(layer, dict)]
    missing = [d for d in layers if not (isinstance(d, str) and d.startswith("sha256:")
                                        and d[7:] in store["blobs"])]
    if missing:
        return dict(fact, state="failed", reason=f"{len(missing)} of {len(layers)} layers are "
                    "not in the content store (discarded after unpacking, or another platform's)")
    budget = [max_image_bytes]
    small: List[bytes] = []
    try:
        for d in layers:
            with open(os.path.join(store["dir"], d[7:]), "rb") as fh:
                small.append(filtered_layer(fh, budget))
    except (LayerUnsupported, ImageTooLarge) as e:
        return dict(fact, state="failed", reason=str(e)[:300])
    except OSError as e:
        return dict(fact, state="failed", reason=f"a layer could not be read ({type(e).__name__})")
    notes: List[str] = []
    stats: dict = {}
    ext = aws_sidescan.ImageLayerExtractor(small, notes=notes, stats=stats,
                                           max_file_bytes=MAX_KEPT_FILE)
    if stats.get("dropped_layers") or stats.get("truncated"):
        return dict(fact, state="failed", reason="the image's filesystem could not be "
                    "reassembled whole (a layer would not open, or too many entries)")
    res = aws_sidescan.sidescan_filesystem(ext, None, {}, frozenset(), do_secrets=False,
                                           do_malware=False)
    notes = [n for n in res.notes + notes if not n.startswith("no vulnerability feed")]
    rows = [_row(p) for p in res.packages]
    os_rows = [r for r in rows if r[7] in ("dpkg", "rpm", "apk")]
    state, reason = "read", ""
    if res.os is not None and res.os.pkgmgr and not os_rows:
        state, reason = "partial", ("the image's OS package database was not read: "
                                    + ("; ".join(notes[:2]) or "it is not where the parsers look"))
    return dict(fact, state="scanned", os=_os_fact(res.os), notes=notes[:k8s_runner.MAX_NOTES],
                components={"state": state, "reason": reason[:300],
                            **_capped(rows, k8s_runner.MAX_COMPONENTS, "items")})


def node_images(fs: HostFS, root: str, *, max_images: int, max_image_bytes: int,
                deadline: float) -> Tuple[dict, List[dict]]:
    """``(images section, image facts)``: every image manifest in the content store, read in
    digest order up to ``max_images`` (the rest declared, not dropped)."""
    store, why = content_store(fs, root)
    if store is None:
        return {"state": "unread", "reason": why, "content_store": root}, []
    rows, images = [], []
    order = sorted(store["manifests"])
    for i, digest in enumerate(order):
        entry = {"digest": digest, "aliases": store["aliases"].get(digest, [])[:16]}
        if i >= max_images:
            rows.append(dict(entry, state="skipped", reason=f"beyond the per-run limit of "
                             f"{max_images} images (nodeScan.maxImages)"))
            continue
        if time.monotonic() > deadline:
            rows.append(dict(entry, state="skipped", reason="the run's deadline passed"))
            continue
        fact = scan_image(fs, store, digest, max_image_bytes=max_image_bytes)
        rows.append(dict(entry, state=fact["state"], reason=fact.get("reason", "")))
        if fact["state"] == "scanned":
            images.append(fact)
    section = {"state": "read" if not store["cut"] else "partial",
               "reason": "" if not store["cut"] else f"more than {MAX_BLOBS} blobs; the rest "
                                                     "were not examined",
               "content_store": root, **_capped(rows, k8s_runner.MAX_MANIFESTS, "manifests")}
    return section, images


def run_node(args, *, fs: Optional[HostFS] = None, hub: Optional[Hub] = None) -> int:
    start = int(time.time())
    fs = fs or HostFS(args.host_root, dirs=args.host_dir or DEFAULT_HOST_DIRS,
                      files=dict(f.split("=", 1) for f in args.host_file or []))
    os_fact, packages = node_packages(fs)
    cis = node_cis(fs)
    if args.images:
        images, image_facts = node_images(fs, args.content_store, max_images=args.max_images,
                                          max_image_bytes=args.max_image_bytes,
                                          deadline=time.monotonic() + args.deadline)
    else:
        images, image_facts = {"state": "off", "reason": "nodeScan.images is false"}, []
    facts = {"node": args.node_name, "host_ip": args.host_ip, "os": os_fact,
             "packages": packages, "cis": cis, "images": images}
    complete = (packages.get("state") == "read" and images.get("state") in ("read", "off")
                and cis["kubelet"]["config_state"] != k8s_node_cis.UNREADABLE
                and cis["kubelet"]["flags_state"] != k8s_node_cis.UNREADABLE)
    ok = hub.send(_batch("node", facts, start=start, interval=args.interval, complete=complete))
    for img in image_facts:
        ok = hub.send(_batch("image", dict(img, node=args.node_name), start=start,
                             interval=args.interval, complete=True)) and ok
    for f in hub.failures:
        _log(f)
    _log(f"node {args.node_name}: {packages.get('items_total', 0)} packages "
         f"({packages.get('state')}), {len(image_facts)} images read; "
         f"{'delivered' if ok else 'NOT delivered'}{'' if complete else '; INCOMPLETE'}")
    return EXIT_OK if ok and complete else EXIT_INCOMPLETE


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI
# ═══════════════════════════════════════════════════════════════════════════════
def read_token(path: Optional[str]) -> str:
    """The ingest token, from a file (the chart mounts a Secret) or OW_TOKEN; never argv."""
    p = path or os.environ.get("OW_TOKEN_FILE") or DEFAULT_TOKEN_FILE
    if p and os.path.exists(p):
        with open(p, encoding="utf-8") as fh:
            return fh.read().strip()
    return os.environ.get("OW_TOKEN", "").strip()


def _bool(v: str) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=RUNNER_NAME, description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=f"{RUNNER_NAME} {RUNNER_VERSION}")
    sub = ap.add_subparsers(dest="mode", required=True)
    for name in ("cluster", "node"):
        p = sub.add_parser(name)
        p.add_argument("--hub-url", default=os.environ.get("OW_HUB_URL"))
        p.add_argument("--scope-uid", default=os.environ.get("OW_SCOPE_UID"))
        p.add_argument("--token-file", default=None)
        p.add_argument("--hub-ca-file", default=os.environ.get("OW_HUB_CA_FILE") or None)
        p.add_argument("--out", default=None, help="also write every batch to this directory")
        p.add_argument("--interval", type=int, default=int(os.environ.get("OW_INTERVAL", "86400")))
        p.add_argument("--deadline", type=int, default=DEFAULT_DEADLINE)
    c = sub.choices["cluster"]
    c.add_argument("--namespace", default=os.environ.get("OW_NAMESPACE", "overwatch"))
    c.add_argument("--cluster-domain", default="cluster.local")
    c.add_argument("--node-scan", type=_bool, default=False)
    c.add_argument("--tls", type=_bool, default=True)
    c.add_argument("--ai", type=_bool, default=True)
    c.add_argument("--max-targets", type=int, default=DEFAULT_MAX_TARGETS)
    c.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    n = sub.choices["node"]
    n.add_argument("--node-name", default=os.environ.get("OW_NODE_NAME"))
    n.add_argument("--host-ip", default=os.environ.get("OW_HOST_IP"))
    n.add_argument("--host-root", default="/host")
    n.add_argument("--host-dir", action="append", help="a host directory mounted at --host-root")
    n.add_argument("--host-file", action="append",
                   help="HOSTPATH=CONTAINERPATH for a single file mounted on its own")
    n.add_argument("--content-store",
                   default="/var/lib/containerd/io.containerd.content.v1.content")
    n.add_argument("--images", type=_bool, default=True)
    n.add_argument("--max-images", type=int, default=DEFAULT_MAX_IMAGES)
    n.add_argument("--max-image-bytes", type=int, default=DEFAULT_MAX_IMAGE_BYTES)
    n.add_argument("--loop", action="store_true",
                   help="scan, then sleep --interval (with jitter), forever (the DaemonSet)")
    return ap


def loop_delay(interval: int, failed: int) -> float:
    """Seconds the node scan sleeps before its next run. After a delivered run, the
    interval. After ``failed`` runs in a row that the hub did not take (unreachable,
    refused, or the run itself raised), ``RETRY_FIRST`` doubling per failure, never longer
    than the interval."""
    full = float(max(300, int(interval)))
    if failed <= 0:
        return full
    return min(full, float(RETRY_FIRST) * (2 ** min(failed - 1, 16)))


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parser().parse_args(argv)
    token = read_token(args.token_file)
    try:
        url = validate_hub(args.hub_url, args.scope_uid) if args.hub_url else None
    except PostRefused as e:
        _log(str(e))
        return EXIT_INCOMPLETE
    if url and not token:
        _log("no ingest token: mount one at --token-file or set OW_TOKEN")
        return EXIT_INCOMPLETE
    if not url and not args.out:
        _log("nothing to do: give --hub-url (and --scope-uid) or --out")
        return EXIT_INCOMPLETE
    if args.out:
        os.makedirs(args.out, exist_ok=True)
    hub = Hub(url, token, cafile=args.hub_ca_file, out_dir=args.out)
    if args.mode == "cluster":
        try:
            return run_cluster(args, hub=hub)
        except Exception as e:                        # noqa: BLE001 - reported, never a pass
            _log(scrub(f"the cluster run failed: {type(e).__name__}: {e}", token))
            return EXIT_INCOMPLETE
    if not args.node_name or not args.host_ip:
        _log("node mode needs --node-name and --host-ip (the chart sets them from the "
             "downward API)")
        return EXIT_INCOMPLETE
    failed = 0
    while True:
        delivered = False
        try:
            code = run_node(args, hub=hub)
            delivered = not hub.failures
        except Exception as e:                        # noqa: BLE001
            _log(scrub(f"the node run failed: {type(e).__name__}: {e}", token))
            code = EXIT_INCOMPLETE
        if not args.loop:
            return code
        hub.failures = []
        failed = 0 if delivered else failed + 1
        delay = loop_delay(args.interval, failed)
        if failed:
            _log(f"not delivered {failed} time(s) in a row; trying again in about "
                 f"{int(delay)} seconds")
        time.sleep(delay * random.uniform(0.9, 1.1))


if __name__ == "__main__":
    sys.exit(main())
