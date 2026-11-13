#!/usr/bin/env python3
"""k8s_probe.py — what the in-cluster runner may connect to inside a cluster, and how it
reads what answers (AccuKnox parity P2.4: TLS posture of in-cluster services, a K8TLS
equivalent; and P5.7: AI inference servers running in the cluster).

THIS OPENS CONNECTIONS TO THE CUSTOMER'S OWN SERVICES, FROM INSIDE THEIR CLUSTER. That is
what a TLS posture check is, and it is said plainly here and in the chart. The rules that
keep it to that:

* **Only addresses the cluster itself assigned.** A Service is probed at its ClusterIP (or,
  headless, at one ready endpoint), and only when EVERY endpoint address behind it is the IP
  of a pod or the internal IP of a node the API lists. A Service whose endpoints point
  anywhere else (a selector-less Service with hand-written endpoints, an ExternalName) is
  refused before any packet: the ClusterIP would forward the connection out of the cluster.
  An external IP, a load balancer's address and a NodePort are never probed.
* **Never loopback, link-local, multicast or a cloud metadata address**, in any form
  (``k8s_source.never_a_cluster``), whatever the API says.
* **A TLS handshake and two GETs, nothing more.** The TLS probe completes a handshake and
  closes; it sends no application data. The AI probe sends a GET to a documented health or
  version path and one documented listing path per server kind (``AI_SERVERS``): never a
  prompt, never a POST, never a redirect followed.

The runner (``engine/cnapp_cluster_runner``) does the I/O; everything here is pure, so the
hub's checks and the runner read the same definitions. ``certificate_facts`` reduces a
DER certificate to the fields the checks read: the certificate itself never leaves the
runner.

Pure: no I/O.
"""
from __future__ import annotations

import calendar
import ipaddress
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine import k8s_source

# ── where a probe may go ─────────────────────────────────────────────────────
def address_problem(addr: str) -> Optional[str]:
    """Why ``addr`` is not a probe target, or None. It must be an IP literal (a probe never
    resolves a name), and never one that is no cluster's."""
    try:
        ip = ipaddress.ip_address(str(addr or "").strip())
    except ValueError:
        return f"{addr!r} is not an IP address"
    if k8s_source.never_a_cluster(ip):
        return f"{ip} is a loopback, link-local, multicast or metadata address"
    return None


def _ips_of_pod(pod: Mapping) -> List[str]:
    st = pod.get("status") or {}
    ips = [str(p.get("ip")) for p in (st.get("podIPs") or []) if p.get("ip")]
    if st.get("podIP") and st["podIP"] not in ips:
        ips.append(str(st["podIP"]))
    return ips


def cluster_addresses(pods: Sequence[Mapping], nodes: Sequence[Mapping]) -> Dict[str, str]:
    """Every address the cluster assigned, as the API lists it: pod IPs and nodes' internal
    IPs -> what holds it (``pod ns/name`` or ``node name``). A hostNetwork pod's address is
    its node's, and is covered by the node."""
    out: Dict[str, str] = {}
    for n in nodes or ():
        name = (n.get("metadata") or {}).get("name")
        for a in ((n.get("status") or {}).get("addresses") or []):
            if a.get("type") == "InternalIP" and a.get("address"):
                out.setdefault(str(a["address"]), f"node {name}")
    for p in pods or ():
        meta = p.get("metadata") or {}
        for ip in _ips_of_pod(p):
            out.setdefault(ip, f"pod {meta.get('namespace')}/{meta.get('name')}")
    return out


def _slices_for(svc: Mapping, slices: Sequence[Mapping]) -> List[Mapping]:
    meta = svc.get("metadata") or {}
    ns, name = meta.get("namespace"), meta.get("name")
    return [s for s in slices or ()
            if (s.get("metadata") or {}).get("namespace") == ns
            and ((s.get("metadata") or {}).get("labels") or {}).get(
                "kubernetes.io/service-name") == name]


def _ready(ep: Mapping) -> bool:
    cond = ep.get("conditions") or {}
    return cond.get("ready") is not False


@dataclass(frozen=True)
class Target:
    """One service port to probe, at an address the cluster assigned."""
    namespace: str
    service: str
    port: int
    port_name: str
    address: str
    via: str                          # "cluster-ip" | "endpoint" (headless)

    @property
    def sni(self) -> str:
        return f"{self.service}.{self.namespace}.svc"

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.service}:{self.port}"


def tls_targets(services: Sequence[Mapping], slices: Sequence[Mapping],
                pods: Sequence[Mapping], nodes: Sequence[Mapping]
                ) -> Tuple[List[Target], List[dict]]:
    """PURE. ``(targets, skipped)``: every TCP port of every Service whose endpoints are all
    this cluster's own addresses, and every Service refused, with why. Deterministic order."""
    known = cluster_addresses(pods, nodes)
    targets: List[Target] = []
    skipped: List[dict] = []
    for svc in sorted(services or (), key=lambda s: ((s.get("metadata") or {}).get("namespace", ""),
                                                     (s.get("metadata") or {}).get("name", ""))):
        meta, spec = svc.get("metadata") or {}, svc.get("spec") or {}
        ns, name = str(meta.get("namespace") or ""), str(meta.get("name") or "")
        label = f"{ns}/{name}"
        if spec.get("type") == "ExternalName":
            skipped.append({"service": label, "reason": "ExternalName: it names a host "
                            "outside the cluster"})
            continue
        ports = [p for p in spec.get("ports") or [] if (p.get("protocol") or "TCP") == "TCP"]
        if not ports:
            skipped.append({"service": label, "reason": "no TCP port"})
            continue
        eps = [(str(a), s, ep) for s in _slices_for(svc, slices)
               for ep in (s.get("endpoints") or []) for a in (ep.get("addresses") or [])]
        outside = sorted({a for a, _s, _ep in eps if a not in known})
        if outside:
            skipped.append({"service": label, "reason": "an endpoint is not a pod or node of "
                            f"this cluster ({', '.join(outside[:3])}): a connection to it "
                            "would leave the cluster"})
            continue
        ready = [(a, s, ep) for a, s, ep in eps if _ready(ep)]
        if not ready:
            skipped.append({"service": label, "reason": "no ready endpoint"})
            continue
        cip = str(spec.get("clusterIP") or "")
        headless = cip in ("", "None")
        for p in ports:
            port, pname = p.get("port"), str(p.get("name") or "")
            if headless:
                # the slice carries the target port number, matched by the port's name
                hit = next(((a, sp.get("port")) for a, s, _ep in ready
                            for sp in (s.get("ports") or [])
                            if str(sp.get("name") or "") == pname and sp.get("port")), None)
                if hit is None:
                    skipped.append({"service": f"{label}:{port}", "reason": "headless, and no "
                                    "endpoint carries the port"})
                    continue
                addr, port, via = hit[0], hit[1], "endpoint"
            else:
                addr, via = cip, "cluster-ip"
            problem = address_problem(addr)
            if problem or not isinstance(port, int) or not 0 < port < 65536:
                skipped.append({"service": f"{label}:{port}",
                                "reason": problem or "no valid port number"})
                continue
            targets.append(Target(ns, name, int(port), pname, addr, via))
    return targets, skipped


# ── reading what a TLS endpoint presented ────────────────────────────────────
#: Protocol versions below TLS 1.2 a probe tries, by the name ``ssl.TLSVersion`` uses.
LEGACY_VERSIONS = ("TLSv1", "TLSv1_1")
#: Weak suite families a probe offers ALONE (TLS 1.2 and below), each as an OpenSSL list.
WEAK_SUITES: Dict[str, Tuple[str, str]] = {
    "3des": ("DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA", "3DES (Sweet32)"),
    "rc4": ("RC4-SHA:RC4-MD5:ECDHE-RSA-RC4-SHA", "RC4"),
    "static-rsa": ("AES128-SHA:AES256-SHA:AES128-SHA256:AES256-SHA256:AES128-GCM-SHA256:"
                   "AES256-GCM-SHA384", "static RSA key exchange (no forward secrecy)"),
    "cbc-sha1": ("ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:"
                 "ECDHE-ECDSA-AES256-SHA", "CBC suites with a SHA-1 MAC"),
}
#: What a probe concluded about one version or suite family.
ACCEPTED, REFUSED, UNTESTED = "accepted", "refused", "untested"
#: Days before expiry at which a certificate is reported as expiring.
EXPIRY_WARN_DAYS = 30

_SIG_ALGS = {
    "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.10": "rsassaPss",
    "1.2.840.10045.4.1": "ecdsaWithSHA1", "1.2.840.10045.4.3.2": "ecdsaWithSHA256",
    "1.2.840.10045.4.3.3": "ecdsaWithSHA384", "1.2.840.10045.4.3.4": "ecdsaWithSHA512",
    "1.3.101.112": "ed25519", "1.3.101.113": "ed448",
}
_CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384),
           "1.3.132.0.35": ("P-521", 521)}
_OID_CN = "2.5.4.3"
_OID_SAN = "2.5.29.17"
_OID_RSA = "1.2.840.113549.1.1.1"
_OID_EC = "1.2.840.10045.2.1"
WEAK_SIGNATURES = frozenset({"md5WithRSA", "sha1WithRSA", "ecdsaWithSHA1"})
#: Subject alternative names kept per certificate (each list); the total travels with them.
MAX_SANS = 64
#: Addresses kept per AI server; the total travels with them.
MAX_AI_REACH = 6


def _tlv(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """(tag, value start, value end) of the DER element at ``pos``. ValueError if malformed."""
    if pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag, n = buf[pos], buf[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or pos + k > len(buf):
            raise ValueError("bad DER length")
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    if pos + n > len(buf):
        raise ValueError("DER element runs past its buffer")
    return tag, pos, pos + n


def _children(buf: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out, pos = [], start
    while pos < end:
        t, s, e = _tlv(buf, pos)
        out.append((t, s, e))
        pos = e
    return out


def _oid(b: bytes) -> str:
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for byte in b[1:]:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(v)
            v = 0
    return ".".join(str(p) for p in parts)


def _time(tag: int, b: bytes) -> Optional[int]:
    s = b.decode("ascii", "replace").rstrip("Z")
    try:
        if tag == 0x17:                                  # UTCTime: YYMMDDHHMM[SS]
            yy = int(s[0:2])
            year = 1900 + yy if yy >= 50 else 2000 + yy
            rest = s[2:]
        elif tag == 0x18:                                # GeneralizedTime: YYYYMMDDHHMM[SS]
            year, rest = int(s[0:4]), s[4:]
        else:
            return None
        mo, d, h, mi = int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8])
        sec = int(rest[8:10]) if len(rest) >= 10 else 0
        return calendar.timegm((year, mo, d, h, mi, sec, 0, 0, 0))
    except (ValueError, IndexError):
        return None


def _cn(buf: bytes, start: int, end: int) -> str:
    for _t, s, e in _children(buf, start, end):            # SET
        for _t2, s2, e2 in _children(buf, s, e):           # AttributeTypeAndValue
            kids = _children(buf, s2, e2)
            if len(kids) >= 2 and _oid(buf[kids[0][1]:kids[0][2]]) == _OID_CN:
                return buf[kids[1][1]:kids[1][2]].decode("utf-8", "replace")[:256]
    return ""


def certificate_facts(der: bytes) -> Optional[dict]:
    """PURE. The facts the TLS checks read from a DER certificate, or None when it does not
    parse: validity, subject and issuer common names, whether it is self-issued, the DNS and
    IP subject alternative names, the signature algorithm and the key. Nothing else of the
    certificate is kept."""
    try:
        _t, s, e = _tlv(der, 0)
        cert = _children(der, s, e)
        tbs = _children(der, cert[0][1], cert[0][2])
        i = 1 if tbs and tbs[0][0] == 0xA0 else 0          # [0] version
        sig_alg = _children(der, tbs[i + 1][1], tbs[i + 1][2])
        issuer = tbs[i + 2]
        validity = _children(der, tbs[i + 3][1], tbs[i + 3][2])
        subject = tbs[i + 4]
        spki = _children(der, tbs[i + 5][1], tbs[i + 5][2])
        out = {
            "not_before": _time(validity[0][0], der[validity[0][1]:validity[0][2]]),
            "not_after": _time(validity[1][0], der[validity[1][1]:validity[1][2]]),
            "subject_cn": _cn(der, subject[1], subject[2]),
            "issuer_cn": _cn(der, issuer[1], issuer[2]),
            "self_issued": der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]],
            "signature": _SIG_ALGS.get(_oid(der[sig_alg[0][1]:sig_alg[0][2]]),
                                       _oid(der[sig_alg[0][1]:sig_alg[0][2]])),
            "san_dns": [], "san_ip": [], "key": "", "key_bits": None,
        }
        alg = _children(der, spki[0][1], spki[0][2])
        alg_oid = _oid(der[alg[0][1]:alg[0][2]])
        if alg_oid == _OID_RSA:
            bits = der[spki[1][1] + 1:spki[1][2]]                       # skip unused-bits byte
            rsa = _children(bits, *_tlv(bits, 0)[1:])
            mod = int.from_bytes(bits[rsa[0][1]:rsa[0][2]], "big")
            out["key"], out["key_bits"] = "RSA", mod.bit_length()
        elif alg_oid == _OID_EC and len(alg) > 1:
            name, bits = _CURVES.get(_oid(der[alg[1][1]:alg[1][2]]), ("EC", None))
            out["key"], out["key_bits"] = name, bits
        else:
            out["key"] = _SIG_ALGS.get(alg_oid, alg_oid)
        for t, xs, xe in tbs[i + 6:]:
            if t != 0xA3:                                                # [3] extensions
                continue
            for _t2, es, ee in _children(der, *_tlv(der, xs)[1:]):
                ext = _children(der, es, ee)
                if _oid(der[ext[0][1]:ext[0][2]]) != _OID_SAN:
                    continue
                octet = ext[-1]
                gn = _tlv(der, octet[1])
                for gt, gs, ge in _children(der, gn[1], gn[2]):
                    if gt == 0x82:
                        out["san_dns"].append(der[gs:ge].decode("ascii", "replace")[:256])
                    elif gt == 0x87 and ge - gs in (4, 16):
                        out["san_ip"].append(str(ipaddress.ip_address(der[gs:ge])))
        # A certificate naming more than MAX_SANS hosts is cut, and says so: the checks read
        # the names to decide whether the Service is one of them.
        out["san_total"] = len(out["san_dns"]) + len(out["san_ip"])
        out["san_dns"] = out["san_dns"][:MAX_SANS]
        out["san_ip"] = out["san_ip"][:MAX_SANS]
        out["san_truncated"] = out["san_total"] > len(out["san_dns"]) + len(out["san_ip"])
        return out
    except (ValueError, IndexError, TypeError):
        return None


def service_names(service: str, namespace: str, domain: str = "cluster.local") -> List[str]:
    """The DNS names a client inside the cluster uses for a Service."""
    base = [service, f"{service}.{namespace}", f"{service}.{namespace}.svc"]
    return base + ([f"{service}.{namespace}.svc.{domain}"] if domain else [])


def _dns_match(pattern: str, name: str) -> bool:
    p, n = pattern.lower().rstrip("."), name.lower().rstrip(".")
    if p.startswith("*."):
        head, _, tail = n.partition(".")
        return bool(head) and tail == p[2:]
    return p == n


def names_service(cert: Mapping, service: str, namespace: str, address: str,
                  domain: str = "cluster.local") -> bool:
    """PURE. Does the certificate name the Service: one of its DNS names (wildcards over one
    label), or the address the probe reached? The subject CN counts only when the
    certificate carries no SAN, as RFC 6125 says."""
    names = service_names(service, namespace, domain)
    sans = list(cert.get("san_dns") or [])
    if any(_dns_match(p, n) for p in sans for n in names):
        return True
    if address and address in (cert.get("san_ip") or []):
        return True
    if not sans and not cert.get("san_ip") and cert.get("subject_cn"):
        return any(_dns_match(cert["subject_cn"], n) for n in names)
    return False


# ── AI inference servers (P5.7: shadow AI in clusters) ───────────────────────
@dataclass(frozen=True)
class AiServer:
    """One inference server kind: how a pod is recognised, and the two documented GETs that
    confirm it and show whether it asks for a credential."""
    kind: str
    label: str
    images: Tuple[str, ...]           # substrings of the image repository
    commands: Tuple[str, ...]         # substrings of the container's command and args
    ports: Tuple[int, ...]            # its documented default ports
    version_path: str                 # a health or version endpoint
    version_key: str                  # a JSON key that endpoint's answer carries
    list_path: str                    # an endpoint that needs a credential when one is set


AI_SERVERS: Tuple[AiServer, ...] = (
    AiServer("ollama", "Ollama", ("ollama/ollama",), ("ollama serve",), (11434,),
             "/api/version", "version", "/api/tags"),
    AiServer("vllm", "vLLM", ("vllm/vllm-openai", "vllm/vllm"),
             ("vllm.entrypoints", "vllm serve"), (8000,), "/version", "version",
             "/v1/models"),
    AiServer("triton", "NVIDIA Triton", ("tritonserver",), ("tritonserver",), (8000,),
             "/v2", "version", "/v2"),
    AiServer("tgi", "Hugging Face TGI", ("text-generation-inference",),
             ("text-generation-launcher",), (80, 8080, 3000), "/info", "version", "/info"),
    AiServer("localai", "LocalAI", ("localai/localai", "go-skynet/local-ai"), ("local-ai",),
             (8080,), "/readyz", "", "/v1/models"),
    AiServer("llamacpp", "llama.cpp server", ("llama.cpp", "ggml-org/llama", "ggerganov/llama"),
             ("llama-server",), (8080,), "/health", "status", "/v1/models"),
)
AI_KINDS = {s.kind: s for s in AI_SERVERS}
#: The label an operator puts on a pod or its namespace to declare the AI it runs, so
#: K8S-SHAI-01 stops asking (the cluster's equivalent of --ai-owners).
AI_DECLARED_LABEL = "overwatch.io/ai-declared"


def _repository(image: str) -> str:
    img = str(image or "").lower().split("@", 1)[0]
    last = img.rsplit("/", 1)
    if ":" in last[-1]:
        img = img[:len(img) - len(last[-1])] + last[-1].split(":", 1)[0]
    return img


def match_ai(image: str, command: Sequence[str] = ()) -> Optional[AiServer]:
    """PURE. The inference server a container is, by its image repository or its command."""
    repo = _repository(image)
    cmd = " ".join(str(c) for c in command or ()).lower()
    for s in AI_SERVERS:
        if any(m in repo for m in s.images) or (cmd and any(m in cmd for m in s.commands)):
            return s
    return None


def _owner(meta: Mapping) -> str:
    refs = meta.get("ownerReferences") or []
    return f"{refs[0].get('kind')}/{refs[0].get('name')}" if refs else ""


def ai_candidates(pods: Sequence[Mapping], services: Sequence[Mapping],
                  slices: Sequence[Mapping], nodes: Sequence[Mapping] = ()) -> List[dict]:
    """PURE. Every running container that looks like an inference server, with the
    in-cluster addresses it can be reached at: a Service that selects it (by its
    EndpointSlice's ``targetRef``), else the pod's own IP. Ports are the container's
    declared ports, else the server's documented defaults."""
    known = cluster_addresses(pods, nodes)
    by_pod: Dict[Tuple[str, str], List[Tuple[str, str, int, int]]] = {}
    for svc in services or ():
        meta, spec = svc.get("metadata") or {}, svc.get("spec") or {}
        cip = str(spec.get("clusterIP") or "")
        if spec.get("type") == "ExternalName" or cip in ("", "None"):
            continue
        mine = _slices_for(svc, slices)
        # The same rule as a TLS target: a ClusterIP load-balances over EVERY endpoint, so a
        # hand-written one outside the cluster beside the server's pod would take a GET out.
        if any(str(a) not in known for s in mine for ep in (s.get("endpoints") or [])
               for a in (ep.get("addresses") or [])):
            continue
        for s in mine:
            sports = {str(p.get("name") or ""): p.get("port") for p in s.get("ports") or []}
            for ep in s.get("endpoints") or []:
                ref = ep.get("targetRef") or {}
                if ref.get("kind") != "Pod":
                    continue
                for sp in spec.get("ports") or []:
                    tport = sports.get(str(sp.get("name") or ""))
                    if isinstance(tport, int) and isinstance(sp.get("port"), int):
                        by_pod.setdefault((str(meta.get("namespace")), str(ref.get("name"))),
                                          []).append((f"{meta.get('namespace')}/{meta.get('name')}",
                                                      cip, sp["port"], tport))
    out: List[dict] = []
    for p in sorted(pods or (), key=lambda p: ((p.get("metadata") or {}).get("namespace", ""),
                                               (p.get("metadata") or {}).get("name", ""))):
        meta, spec = p.get("metadata") or {}, p.get("spec") or {}
        if (p.get("status") or {}).get("phase") not in (None, "Running"):
            continue
        ns, name = str(meta.get("namespace") or ""), str(meta.get("name") or "")
        for c in spec.get("containers") or []:
            server = match_ai(c.get("image", ""), list(c.get("command") or []) +
                              list(c.get("args") or []))
            if server is None:
                continue
            cports = [cp.get("containerPort") for cp in c.get("ports") or []
                      if isinstance(cp.get("containerPort"), int)
                      and (cp.get("protocol") or "TCP") == "TCP"] or list(server.ports)
            reach: List[dict] = []
            for svc_label, cip, sport, tport in by_pod.get((ns, name), []):
                if tport in cports and address_problem(cip) is None:
                    reach.append({"address": cip, "port": sport, "via": "service",
                                  "service": svc_label})
            if not reach:
                for ip in _ips_of_pod(p):
                    if address_problem(ip) is None and ip in known:
                        reach += [{"address": ip, "port": cp, "via": "pod-ip", "service": ""}
                                  for cp in cports]
                        break
            labels = meta.get("labels") or {}
            out.append({"namespace": ns, "pod": name, "owner": _owner(meta),
                        "container": str(c.get("name") or ""), "kind": server.kind,
                        "image": str(c.get("image") or "")[:256],
                        "declared": str(labels.get(AI_DECLARED_LABEL, "")).lower() == "true",
                        "host_network": bool(spec.get("hostNetwork")),
                        "reach": reach[:MAX_AI_REACH], "reach_total": len(reach)})
    return out
