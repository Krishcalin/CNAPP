"""Outside-in scan results the customer ran, joined to the configuration-proven surface
(attack surface feature 5).

MonitorCloud sends no packet at a customer's estate (D4, roadmap #16). Cloud security
products confirm configured exposure from outside; here the CUSTOMER runs the outside
scan (nmap, Nuclei, httpx, or any tool exported as CSV) and uploads the file. This module
parses it into observations and judges each against the scope's surface.

THE RULE (CLAUDE.md rule 2): an outside scan CORROBORATES configuration; it never
overrides it. A port the scan saw closed while configuration says it is open is
``not_observed``, never a pass: the scanner may sit behind a filter (cloud providers
rate-limit and filter scan traffic from their own networks), on another path, or at
another time. Labels, per observation:

* ``corroborated``: seen open, and configuration says that asset and port are
  internet-facing;
* ``conflict``: seen open, but configuration does not say so: the asset is held by the
  scope and not on its surface, or the port is outside the ranges configuration opens.
  Either a path the configuration model misses, or a stale observation; it is reported;
* ``not_observed``: seen closed or filtered where configuration says open;
* ``agrees_closed``: seen closed or filtered where configuration says closed;
* ``unmatched``: the address or host is not held by anything the scope's scan read.

Pure: parsing and judging only. No network, no cloud call, no URL literal.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

FORMATS = ("nmap_xml", "nuclei_jsonl", "httpx_jsonl", "csv")
STATES = ("open", "closed", "filtered", "unknown")
#: The largest upload parsed, and the most observations one upload may carry.
MAX_BYTES = 10 * 1024 * 1024
MAX_OBSERVATIONS = 20000
_DEFAULT_PORT = {"http": 80, "https": 443}


class OutsideInError(ValueError):
    """An upload that cannot be read; the message says why. Nothing is stored."""


@dataclass(frozen=True)
class Observation:
    host: str            # a hostname, lower-case, or ""
    address: str         # an IP address, canonical, or ""
    port: int            # 0: no port stated
    proto: str           # "tcp" / "udp" / ""
    state: str           # one of STATES
    service: str         # what the tool named it (a service, a template id)
    detail: str          # one line of what the tool said
    observed_at: Optional[int]

    def to_dict(self) -> dict:
        return asdict(self)


def _ip(v) -> str:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return ""


def _host(v) -> str:
    h = str(v or "").strip().rstrip(".").lower()
    return "" if _ip(h) else h


def _epoch(v) -> Optional[int]:
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return int(v)
    s = str(v).strip()
    if s.isdigit():
        return int(s)
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _port(v) -> int:
    try:
        p = int(str(v).strip())
    except (TypeError, ValueError):
        return 0
    return p if 0 < p < 65536 else 0


def _endpoint(raw: str) -> Tuple[str, str, int, str]:
    """(host, address, port, scheme) from what a tool wrote: a URL, ``host:port`` or a
    bare host or address."""
    raw = str(raw or "").strip()
    if not raw:
        return "", "", 0, ""
    parts = urlsplit(raw if "://" in raw else "//" + raw)
    name = parts.hostname or ""
    try:
        port = parts.port or 0
    except ValueError:
        port = 0
    scheme = (parts.scheme or "").lower()
    if not port and scheme in _DEFAULT_PORT:
        port = _DEFAULT_PORT[scheme]
    return _host(name), _ip(name), port, scheme


def _guard(text: str) -> None:
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise OutsideInError(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB")


# ── parsers ─────────────────────────────────────────────────────────────────────────
def parse_nmap_xml(text: str) -> List[Observation]:
    """nmap's XML output (``-oX``): every port of every host, with its state."""
    _guard(text)
    if re.search(r"<!\s*(DOCTYPE|ENTITY)", text, re.IGNORECASE):
        raise OutsideInError("the XML declares a DOCTYPE or an ENTITY, which is not read")
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise OutsideInError(f"the XML could not be parsed ({e})") from None
    if root.tag != "nmaprun":
        raise OutsideInError("this is not nmap XML output (its root is not <nmaprun>)")
    out: List[Observation] = []
    for h in root.iter("host"):
        address = next((_ip(a.get("addr")) for a in h.findall("address")
                        if a.get("addrtype") in ("ipv4", "ipv6")), "")
        names = [_host(n.get("name")) for n in h.iter("hostname")]
        host = next((n for n in names if n), "")
        when = _epoch(h.get("endtime") or h.get("starttime") or root.get("start"))
        for p in h.iter("port"):
            st = p.find("state")
            state = (st.get("state") if st is not None else "") or "unknown"
            state = ("filtered" if "filtered" in state else state)
            svc = p.find("service")
            out.append(Observation(
                host=host, address=address, port=_port(p.get("portid")),
                proto=(p.get("protocol") or "").lower(),
                state=state if state in STATES else "unknown",
                service=(svc.get("name") if svc is not None else "") or "",
                detail=" ".join(x for x in ((svc.get("product") if svc is not None else ""),
                                            (svc.get("version") if svc is not None else ""))
                                if x), observed_at=when))
    return out


def _jsonl(text: str) -> Iterable[dict]:
    _guard(text)
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            raise OutsideInError(f"line {n} is not JSON") from None
        if isinstance(row, dict):
            yield row


def parse_nuclei_jsonl(text: str) -> List[Observation]:
    """Nuclei's JSON lines (``-jsonl``): each finding is a service that answered."""
    out: List[Observation] = []
    for r in _jsonl(text):
        host, addr, port, _scheme = _endpoint(r.get("matched-at") or r.get("host") or "")
        if not port:
            port = _port(r.get("port"))
        addr = _ip(r.get("ip")) or addr
        info = r.get("info") if isinstance(r.get("info"), dict) else {}
        out.append(Observation(
            host=host, address=addr, port=port, proto="tcp" if port else "",
            state="open", service=str(r.get("template-id") or r.get("templateID") or ""),
            detail=" ".join(x for x in (str(info.get("name") or ""),
                                        f"({info.get('severity')})" if info.get("severity")
                                        else "") if x),
            observed_at=_epoch(r.get("timestamp"))))
    return out


def parse_httpx_jsonl(text: str) -> List[Observation]:
    """httpx's JSON lines (``-json``): each line is a web endpoint that answered."""
    out: List[Observation] = []
    for r in _jsonl(text):
        host, addr, port, scheme = _endpoint(r.get("url") or r.get("input") or "")
        if not port:
            port = _port(r.get("port"))
        a = r.get("a") if isinstance(r.get("a"), list) else []
        addr = addr or _ip(r.get("host")) or next((_ip(x) for x in a if _ip(x)), "")
        status = r.get("status_code", r.get("status-code"))
        title = str(r.get("title") or "")
        out.append(Observation(
            host=host, address=addr, port=port, proto="tcp" if port else "",
            state="open", service=scheme or str(r.get("scheme") or ""),
            detail=" ".join(x for x in (f"status {status}" if status is not None else "",
                                        title) if x),
            observed_at=_epoch(r.get("timestamp"))))
    return out


def parse_csv(text: str) -> List[Observation]:
    """Any other tool's results, or an EASM vendor's export, as CSV with a header:
    ``host`` and/or ``address``, ``port``, ``protocol``, ``state``; optional ``service``,
    ``detail``, ``observed_at``."""
    _guard(text)
    reader = csv.DictReader(io.StringIO(text))
    cols = {c.strip().lower() for c in (reader.fieldnames or [])}
    if not ({"host", "address"} & cols) or "state" not in cols:
        raise OutsideInError("the CSV needs a header with host or address, and state")
    out: List[Observation] = []
    for n, raw in enumerate(reader, 2):
        r = {str(k).strip().lower(): (v or "").strip() for k, v in raw.items() if k}
        state = r.get("state", "").lower()
        if state not in STATES:
            raise OutsideInError(f"row {n}: state must be one of {', '.join(STATES)}")
        host, addr = _host(r.get("host")), _ip(r.get("address") or r.get("host"))
        if not host and not addr:
            raise OutsideInError(f"row {n}: neither a host nor an address")
        out.append(Observation(
            host=host, address=addr, port=_port(r.get("port")),
            proto=r.get("protocol", "").lower(), state=state,
            service=r.get("service", ""), detail=r.get("detail", ""),
            observed_at=_epoch(r.get("observed_at"))))
    return out


PARSERS = {"nmap_xml": parse_nmap_xml, "nuclei_jsonl": parse_nuclei_jsonl,
           "httpx_jsonl": parse_httpx_jsonl, "csv": parse_csv}


def parse(fmt: str, text: str) -> List[Observation]:
    if fmt not in PARSERS:
        raise OutsideInError(f"format must be one of {', '.join(FORMATS)}")
    if not isinstance(text, str) or not text.strip():
        raise OutsideInError("the upload is empty")
    obs = [o for o in PARSERS[fmt](text) if o.host or o.address]
    if not obs:
        raise OutsideInError("the upload holds no host or address that could be read")
    if len(obs) > MAX_OBSERVATIONS:
        raise OutsideInError(f"the upload holds {len(obs)} observations; at most "
                             f"{MAX_OBSERVATIONS} are read from one file")
    return obs


# ── judging against the surface ─────────────────────────────────────────────────────
def _ranges(ports) -> Optional[List[Tuple[str, int, int]]]:
    """An asset's exposed port ranges from its surface entry (``"tcp/22, tcp/80-90"`` or
    ``"every port"``). None: the asset carries no port model (a load balancer, a bucket),
    so any port the scan saw counts as on it."""
    if not isinstance(ports, str) or not ports.strip():
        return None
    if "every port" in ports:
        return [("", 1, 65535)]
    out = []
    for tok in ports.split(","):
        tok = tok.strip()
        if "/" not in tok:
            continue
        proto, rng = tok.split("/", 1)
        try:
            lo, hi = (int(x) for x in rng.split("-", 1)) if "-" in rng else (int(rng),) * 2
        except ValueError:
            continue
        out.append((proto.strip().lower(), min(lo, hi), max(lo, hi)))
    return out


def _opens(ranges, o: Observation) -> bool:
    if ranges is None or not o.port:
        return True
    return any((not proto or not o.proto or proto == o.proto) and lo <= o.port <= hi
               for proto, lo, hi in ranges)


def held_hosts(graph: Optional[Mapping]) -> Dict[str, str]:
    """hostname -> the node holding it, from a stored graph (load balancer DNS names,
    CloudFront domains and alternate domains)."""
    out: Dict[str, str] = {}
    for n in (graph or {}).get("nodes") or ():
        if not isinstance(n, Mapping):
            continue
        props = n.get("props") if isinstance(n.get("props"), Mapping) else n
        names = []
        if n.get("kind") == "LoadBalancer":
            names.append(props.get("dns"))
        elif n.get("kind") == "CloudFrontDistribution":
            names.append(props.get("domain"))
            names += str(props.get("aliases") or "").split(",")
        for h in names:
            h = _host(h)
            if h:
                out.setdefault(h, str(n.get("id")))
    return out


def judge(observations: Sequence[Mapping], surface: Mapping, *,
          net_index: Optional[Mapping], graph: Optional[Mapping]) -> dict:
    """Label each observation against the scope's surface (see the module docstring)."""
    assets = {a["id"]: a for a in surface.get("assets") or [] if a.get("id")}
    by_addr: Dict[str, List[str]] = {}
    for row in (net_index or {}).get("addresses") or ():
        if isinstance(row, (list, tuple)) and len(row) == 2:
            ip = _ip(row[0])
            if ip:
                by_addr[ip] = [str(i) for cands in row[1] or () for i in (cands or ())]
    hosts = held_hosts(graph)
    rows, per_asset, counts = [], {}, {}
    for o in observations:
        nodes = list(by_addr.get(str(o.get("address") or ""), ()))
        if o.get("host") and o["host"] in hosts:
            nodes.append(hosts[o["host"]])
        on_surface = [n for n in nodes if n in assets]
        ob = Observation(**{k: o.get(k) for k in Observation.__dataclass_fields__})
        if not nodes:
            label, why = "unmatched", "nothing the scope's scan read holds this address or host"
            asset = None
        elif not on_surface:
            asset = nodes[0]
            label, why = (("conflict", "seen open, but configuration does not put this asset "
                                       "on the internet-facing surface")
                          if ob.state == "open" else
                          ("agrees_closed", "seen closed, and configuration does not expose it"))
        else:
            asset = on_surface[0]
            opens = _opens(_ranges((assets[asset].get("exposure") or {}).get("ports")), ob)
            if ob.state == "open":
                label, why = (("corroborated", "seen open where configuration says it is open")
                              if opens else
                              ("conflict", "seen open on a port configuration does not open"))
            elif opens:
                label, why = ("not_observed", "seen closed or filtered where configuration "
                                              "says open. The configuration verdict is kept")
            else:
                label, why = "agrees_closed", "seen closed where configuration says closed"
        counts[label] = counts.get(label, 0) + 1
        rows.append({**{k: o.get(k) for k in ("host", "address", "port", "proto", "state",
                                              "service", "detail", "observed_at", "tool")},
                     "asset": asset, "label": label, "why": why})
        if asset in assets:
            cur = per_asset.setdefault(asset, {"labels": {}, "tools": set(), "last": None})
            cur["labels"][label] = cur["labels"].get(label, 0) + 1
            if o.get("tool"):
                cur["tools"].add(str(o["tool"]))
            if ob.observed_at and (cur["last"] is None or ob.observed_at > cur["last"]):
                cur["last"] = ob.observed_at
    summary = {}
    for aid, cur in per_asset.items():
        labels = cur["labels"]
        verdict = ("conflict" if labels.get("conflict") else
                   "corroborated" if labels.get("corroborated") else
                   "not_observed" if labels.get("not_observed") else "agrees_closed")
        summary[aid] = {"verdict": verdict, "labels": labels,
                        "tools": sorted(cur["tools"]), "last_observed": cur["last"]}
    order = {"conflict": 0, "unmatched": 1, "not_observed": 2, "corroborated": 3,
             "agrees_closed": 4}
    rows.sort(key=lambda r: (order.get(r["label"], 9), r.get("host") or "",
                             r.get("address") or "", r.get("port") or 0))
    return {"rows": rows, "counts": counts, "per_asset": summary}
