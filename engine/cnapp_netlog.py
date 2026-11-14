#!/usr/bin/env python3
"""cnapp_netlog.py — firewall and proxy logs as detection sources (AccuKnox parity P7.4).

A customer-side forwarder pushes batches of syslog lines from a FortiGate, a PAN-OS
firewall or a Squid proxy to the hub. This module reads them, keeps the few that carry a
security verdict, and turns those into ``cnapp_signals.Detection`` objects that the
existing escalation path ranks: a hit on a workload that sits on an internet-to-admin or
internet-to-data path is an incident, an isolated one is not. It is not a SIEM: plain
allowed traffic becomes nothing, and no line is ever stored.

FORMATS READ, AND WHERE THEIR FIELDS ARE DOCUMENTED
--------------------------------------------------
* ``fortigate``: FortiOS key=value logs (FortiOS Log Message Reference, "List of log
  types and subtypes", 7.4.2; message 16384 LOGID_ATTCK_SIGNATURE_TCP_UDP, 7.6.2).
  ``type=traffic`` (subtype forward / local) and ``type=utm`` with subtype ``ips``
  (eventtype signature / botnet / malicious-url), ``anomaly``, ``virus`` and ``webfilter``
  (FortiGuard rating events). Fields by NAME, so the field order of a FortiOS release does
  not matter; a field named twice makes the line unread (a smuggled quote).
* ``panos``: PAN-OS CSV syslog, TRAFFIC and THREAT (PAN-OS Administrator's Guide,
  "Syslog Field Descriptions", Traffic Log Fields and Threat Log Fields). Fields by
  POSITION; the first forty positions read here are identical in the 9.1, 10.2 and 11.1
  guides, and nothing beyond position 41 is read. The guide's "Escape Sequences" rule is
  enforced: a field holding a comma or a quote is quoted with the quote doubled, and the
  threat log's Misc field (URL/Filename) is ALWAYS quoted, so a requested URL cannot
  shift a column. A line that breaks the rule is not one PAN-OS wrote, and is unread.
* ``squid``: Squid's native access.log (``logformat squid %ts.%03tu %6tr %>a
  %Ss/%03>Hs %<st %rm %ru %[un %Sh/%<a %mt``, squid-cache.org logformat directive).
  Squid records no verdict of its own, so a proxied request becomes a detection only
  when its destination is on the indicator feed the hub already holds (``ioc``).

WHAT IS KEPT
------------
A line is reduced to an ``Event`` of named, shape-checked fields (addresses, ports, a
signature id and name from the vendor's own database, a category, an action) and
dropped. Free-text fields are never read into an Event: a URL, a file name, a user name,
a user agent, an e-mail subject. The one host Squid needs for the indicator match is
compared and discarded; what a detection names is the INDICATOR from the hub's feed.

A LINE THAT IS NOT READ IS NEVER CLEAN
--------------------------------------
Every line lands in exactly one bucket: read (and then a detection, or skipped for a
stated reason), unread (with the reason), or outside the batch's declared window. A
batch with an unread or out-of-window line, or with detections held back by the
per-batch cap, is partial whatever the forwarder declared.

Pure: stdlib only, no I/O. The graph, the address index and the indicator feed arrive
as data or as injected predicates.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from engine import aws_exposure, cnapp_signals

Detection = cnapp_signals.Detection

#: The log formats this module reads; each is also the detection ``source``.
FORMATS = ("fortigate", "panos", "squid")
#: The clouds whose scans index their workloads' addresses, and so the only scopes a
#: firewall's logs can attach to. A Kubernetes cluster scope is refused: its graph
#: holds pods, and a firewall in front of a cluster sees node addresses.
PROVIDERS = ("aws", "azure", "gcp")
#: A batch holds at most this many lines; the forwarder splits anything larger.
MAX_LINES = 20_000
#: A line longer than this is unread (no firewall log line legitimately is).
MAX_LINE_CHARS = 8_192
#: A batch covers at most one day.
MAX_WINDOW_SECONDS = 86_400
#: Clock skew allowed between a line's own time and the declared window.
CLOCK_SLACK = 300
#: PAN-OS writes its times without a zone, so they are read as UTC and allowed to sit
#: anywhere a zone offset could put them.
NAIVE_SLACK = 14 * 3600 + CLOCK_SLACK
#: The most detections one batch may write; the rest are counted, and the batch is
#: partial. Ordered by severity first, so a flood of denied probes cannot push an
#: exploit out.
MAX_DETECTIONS = 2_000
#: How far back a batch's window may begin (a forwarder replaying after an outage).
MAX_BACKFILL_SECONDS = 30 * 86_400
#: No window ends after this (2100-01-01): an epoch past it is not a time but a typo or
#: a probe, and storing it would overflow the ledger's integer column.
MAX_EPOCH = 4_102_444_800
#: An unmapped detection is mapped again on a refresh only while it is this recent.
#: Addresses are reused; an old hit mapped through a newer index would land on whoever
#: holds the address NOW.
REMAP_SECONDS = 7 * 86_400
#: How a stored detection keeps the address it was mapped from (its ``node_key``), so a
#: re-evaluation after the next scan can map it again.
KEY_PREFIX = "net:"
#: What a title ends with when any line of the hit was let through.
NOT_BLOCKED = " (not blocked)"

_VENDOR = {"fortigate": "FortiGate", "panos": "PAN-OS", "squid": "Squid proxy"}


class NetlogBatchError(ValueError):
    """A batch the hub cannot accept; the message says why."""


class Unread(ValueError):
    """One line that could not be read; the message is the bucket it is counted in."""


# ── addresses ────────────────────────────────────────────────────────────────
def norm_ip(value) -> Optional[str]:
    """The canonical text of an address, or None. An IPv4-mapped IPv6 address is its
    IPv4 address; the unspecified address is no address."""
    s = str(value or "").strip().strip("[]").split("%", 1)[0]
    if not s or len(s) > 45:
        return None
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    if a.is_unspecified:
        return None
    return str(a)


def _ip_field(value, *, required: bool) -> Optional[str]:
    """A field that must be an address when present. A value that is present and is not
    one makes the line unread: it is how a shifted or forged line shows itself."""
    raw = str(value or "").strip()
    if not raw or raw in ("-", "N/A", "n/a"):
        if required:
            raise Unread("an address field is missing")
        return None
    ip = norm_ip(raw)
    if ip is None and raw not in ("0.0.0.0", "::"):
        raise Unread("an address field does not hold an address")
    return ip


def is_internet(ip: Optional[str]) -> bool:
    """A publicly routable source: not private, shared (100.64/10), loopback, link-local,
    multicast or reserved."""
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _digits(s: str, most: int) -> bool:
    """ASCII digits only, at most ``most`` of them. ``str.isdigit`` also accepts a
    superscript two, which ``int`` then refuses: a forged line must never get that far."""
    return 0 < len(s) <= most and s.isascii() and s.isdigit()


def _port(value) -> Optional[int]:
    s = str(value or "").strip()
    if not s:
        return None
    if not _digits(s, 5) or int(s) > 65535:
        raise Unread("a port field is not a port")
    return int(s)


#: A label we put in a title: the vendor's signature name, a category, an indicator.
#: Kept to a charset no connector renders as markup (no < > [ ] { } | * ` ! @ & quotes).
_UNSAFE = re.compile(r"[^A-Za-z0-9 ._:/()+,#-]", re.ASCII)
#: A dotted name with a label this long is not a signature name; it is how a DNS tunnel
#: spells the data it carries, and a vendor may quote the queried name in a threat name.
_LONG_LABEL = 24


def safe_label(value, limit: int = 96) -> str:
    words = _UNSAFE.sub(" ", str(value or "")).replace("://", ": ").split()
    words = ["(a long name)" if "." in w and max(len(p) for p in w.split(".")) > _LONG_LABEL
             else w for w in words]
    s = " ".join(words)
    return s if len(s) <= limit else s[:limit].rstrip() + "..."


def _token(value, limit: int = 64) -> str:
    """An identifier that goes into a detection id: [A-Za-z0-9._-] only."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", str(value or "").strip()).strip("-")
    return s[:limit] or "unknown"


# ── the reduced event ────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Event:
    """The named fields of one line. Never the line, never a free-text field."""
    fmt: str
    device: str
    ts: Optional[int]                # epoch seconds, None when the line states no time
    naive: bool                      # the time carried no zone (PAN-OS)
    log_type: str                    # traffic | utm | threat | proxy
    subtype: str
    eventtype: str
    action: str
    src: Optional[str]
    dst: Optional[str]
    nat_dst: Optional[str]
    dport: Optional[int]
    sig_id: str
    sig_name: str
    severity: str
    category: str
    direction: str
    host: str = ""                   # Squid only: compared with the feed, then dropped


# ── FortiGate (FortiOS key=value) ────────────────────────────────────────────
_PRI = re.compile(r"^\s*<[0-9]{1,3}>", re.ASCII)
_FGT_START = re.compile(r"\b(?:date|logver|logid|devname|devid|eventtime|type)=", re.ASCII)
_FGT_TOKEN = re.compile(r'([A-Za-z0-9_]+)=("(?:[^"\\]|\\.)*"|[^\s"]*)', re.ASCII)
_SPACE = re.compile(r"\s*", re.ASCII)
_SEPARATORS = " \t\r\n\f\v"
#: The fields an Event is built from. The parser reads every token (to validate the line
#: and to refuse a duplicated key) and keeps only these.
_FGT_FIELDS = frozenset({
    "date", "time", "tz", "eventtime", "devid", "type", "subtype", "eventtype", "action",
    "srcip", "dstip", "tranip", "dstport", "attack", "attackid", "severity", "catdesc",
    "cat", "virus", "virusid", "direction"})
_DEVICE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _fgt_pairs(body: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    seen = set()
    pos, n = 0, len(body)
    while True:
        pos = _SPACE.match(body, pos).end()
        if pos >= n:
            break
        m = _FGT_TOKEN.match(body, pos)
        if not m or (m.end() < n and body[m.end()] not in _SEPARATORS):
            raise Unread("not key=value")
        key, raw = m.group(1).lower(), m.group(2)
        if key in seen:
            # A FortiOS log names each field once. A second one is a value that carried
            # an unescaped quote, and believing either copy would let a requested URL
            # rewrite the verdict fields after it.
            raise Unread("a field appears twice")
        seen.add(key)
        if key in _FGT_FIELDS:
            if raw.startswith('"'):
                raw = re.sub(r"\\(.)", r"\1", raw[1:-1])
            out[key] = raw
        pos = m.end()
    return out


def _epoch_from_eventtime(raw: str) -> Optional[int]:
    """FortiOS ``eventtime`` is epoch seconds, milliseconds, microseconds or nanoseconds
    depending on the release: read by its length. Twenty digits at most, so a forged
    value can neither overflow a date nor hit the interpreter's integer-parsing limit."""
    if not _digits(raw, 20):
        return None
    v = int(raw)
    for digits, div in ((19, 10 ** 9), (16, 10 ** 6), (13, 10 ** 3), (10, 1)):
        if len(raw) >= digits:
            return v // div
    return None


def _fgt_time(f: Mapping[str, str]) -> Optional[int]:
    ts = _epoch_from_eventtime(f.get("eventtime", ""))
    if ts is not None:
        return ts
    date, time_, tz = f.get("date", ""), f.get("time", ""), f.get("tz", "")
    m = re.fullmatch(r"([+-])([0-9]{2}):?([0-9]{2})", tz)
    if not (date and time_ and m):
        return None                       # a local time with no zone states no instant
    try:
        local = datetime.strptime(f"{date} {time_}", "%Y-%m-%d %H:%M:%S")
        off = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
        off = off if m.group(1) == "+" else -off
        return int((local - off).replace(tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError):       # year 1 minus an offset, and the like
        return None


def parse_fortigate(line: str) -> Event:
    body = _PRI.sub("", line, count=1)
    m = _FGT_START.search(body)
    if not m:
        raise Unread("not a FortiGate log")
    f = _fgt_pairs(body[m.start():])
    log_type, subtype = f.get("type", "").lower(), f.get("subtype", "").lower()
    if not log_type or not subtype:
        raise Unread("no type or subtype")
    device = f.get("devid", "") or "unknown"
    if not _DEVICE.match(device):
        raise Unread("a device id that is not one")
    # The signature comes from the fields THAT subtype carries. A virus log has no
    # attack/attackid, so a quote smuggled into its URL could add them without a twin to
    # collide with; read from the subtype's own fields, an added one is never looked at.
    id_key, name_key = {"ips": ("attackid", "attack"), "anomaly": ("attackid", "attack"),
                        "virus": ("virusid", "virus"),
                        "webfilter": ("cat", "catdesc")}.get(subtype, ("", ""))
    sig = f.get(id_key, "") if id_key else ""
    if sig and not _digits(sig, 12):
        raise Unread("a signature id that is not a number")
    # Traffic and security-profile logs always name both ends; an event log (a VPN
    # tunnel, an admin login) need not, and is read only to be skipped.
    session = log_type in ("traffic", "utm")
    return Event(
        fmt="fortigate", device=device, ts=_fgt_time(f), naive=False, log_type=log_type,
        subtype=subtype, eventtype=f.get("eventtype", "").lower(),
        action=f.get("action", "").lower(),
        src=_ip_field(f.get("srcip"), required=session),
        dst=_ip_field(f.get("dstip"), required=session),
        # ``tranip`` is read from traffic logs only. A security-profile log carries free
        # text (a requested URL, a message) and need not carry ``tranip`` at all, so a
        # quote a URL smuggled in could ADD one: the duplicate-field refusal cannot see a
        # field that has no genuine twin, and an added address would move the detection
        # onto another workload. The verdict fields read for each subtype are ones that
        # subtype always carries, so a forged copy of one is a duplicate (unread).
        nat_dst=(_ip_field(f.get("tranip"), required=False) if log_type == "traffic"
                 else None),
        dport=_port(f.get("dstport")),
        sig_id=sig, sig_name=f.get(name_key, "") if name_key else "",
        severity=f.get("severity", "").lower() if subtype in ("ips", "anomaly") else "",
        category=f.get("catdesc", "").lower() if subtype == "webfilter" else "",
        direction=f.get("direction", "").lower())


# ── PAN-OS (CSV syslog) ──────────────────────────────────────────────────────
#: Where the CSV body starts: FUTURE_USE, Receive Time, Serial Number, Type. Anything
#: before it (a syslog header) is not read.
_PAN_START = re.compile(
    r"(?:^|[\s>])([^,\s]{0,16},[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2},"
    r"[A-Za-z0-9]{1,32},(?:TRAFFIC|THREAT),)", re.ASCII)
#: One CSV field as PAN-OS writes it ("Escape Sequences" in the guide): a field holding
#: a comma or a double quote is enclosed in double quotes, a quote inside it is doubled.
#: Unambiguous alternatives, so a malformed line fails in one pass.
_CSV_FIELD = re.compile(r'(?:"((?:[^"]|"")*)"|([^",]*))(,|\Z)')
#: 0-based positions, from the Format line of the PAN-OS guide (the 1-based list there,
#: minus one). Identical in 9.1, 10.2 and 11.1 up to position 41.
PAN = {
    "serial": 2, "type": 3, "subtype": 4, "generated": 6, "src": 7, "dst": 8,
    "nat_dst": 10, "dport": 25, "proto": 29, "action": 30,
    # THREAT only
    "threat": 32, "t_category": 33, "severity": 34, "direction": 35, "t_seqno": 36,
    "t_flags": 37,
    # TRAFFIC only
    "category": 37, "seqno": 39, "flags": 40,
}
_PAN_ACTIONS = frozenset({
    "allow", "deny", "drop", "drop-icmp", "reset-both", "reset-client", "reset-server",
    "alert", "block-url", "block-ip", "random-drop", "sinkhole", "syncookie-sent",
    "block-continue", "continue", "block-override", "override", "override-lockout",
    "block"})
_PAN_SEVERITIES = frozenset({"informational", "low", "medium", "high", "critical"})
_PAN_DIRECTIONS = frozenset({"client-to-server", "server-to-client", "0", "1"})
#: The threat log's Misc field (URL/Filename), which the guide says is ALWAYS quoted.
_PAN_MISC = 31


def _pan_time(raw: str) -> Optional[int]:
    try:
        return int(datetime.strptime(raw, "%Y/%m/%d %H:%M:%S")
                   .replace(tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError):
        return None


def _csv_fields(body: str) -> List[Tuple[str, bool]]:
    """(value, was it quoted) per field, by PAN-OS's escaping rules. A quote that does
    not end its field at a comma is a line PAN-OS did not write: unread."""
    out: List[Tuple[str, bool]] = []
    pos = 0
    while True:
        m = _CSV_FIELD.match(body, pos)
        if not m:
            raise Unread("not well-formed CSV")
        if m.group(1) is not None:
            out.append((m.group(1).replace('""', '"'), True))
        else:
            out.append((m.group(2), False))
        if not m.group(3):
            return out
        pos = m.end()


def _threat_name(raw: str) -> Tuple[str, str]:
    """``Name(12345)`` -> (name, id); a name with no id in parentheses keeps it all."""
    s = raw.strip()
    name, sep, rest = s.rpartition("(")
    if sep and rest.endswith(")") and _digits(rest[:-1], 12):
        return name.strip(), rest[:-1]
    return s, ""


def parse_panos(line: str) -> Event:
    m = _PAN_START.search(line)
    if not m:
        raise Unread("not a PAN-OS TRAFFIC or THREAT log")
    fields = _csv_fields(line[m.start(1):])
    row = [v for v, _q in fields]
    if len(row) <= PAN["type"]:
        raise Unread("too few fields for a PAN-OS log")
    log_type = row[PAN["type"]].strip().upper()
    # The structured fields after the ones read must still be where the guide puts them,
    # and the threat log's Misc field must be quoted as the guide says it always is. A
    # requested URL cannot then shift a column: PAN-OS quotes it and doubles any quote
    # in it. A line that breaks either rule is not one PAN-OS wrote, and is unread.
    seq, flags = (("t_seqno", "t_flags") if log_type == "THREAT" else ("seqno", "flags"))
    if len(row) <= PAN[flags]:
        raise Unread("too few fields for a PAN-OS log")
    if log_type == "THREAT" and not fields[_PAN_MISC][1]:
        raise Unread("a PAN-OS threat log whose URL/Filename field is not quoted")
    if not _digits(row[PAN[seq]].strip(), 20) or \
            not re.fullmatch(r"0x[0-9A-Fa-f]{1,16}", row[PAN[flags]].strip()):
        raise Unread("a PAN-OS log whose columns are not where the guide puts them")
    serial = row[PAN["serial"]].strip()
    action = row[PAN["action"]].strip().lower().replace(" ", "-")
    if action not in _PAN_ACTIONS:
        raise Unread("an action PAN-OS does not write")
    severity = direction = sig_id = sig_name = ""
    if log_type == "THREAT":
        severity = row[PAN["severity"]].strip().lower()
        direction = row[PAN["direction"]].strip().lower()
        if severity not in _PAN_SEVERITIES or direction not in _PAN_DIRECTIONS:
            raise Unread("a severity or direction PAN-OS does not write")
        sig_name, sig_id = _threat_name(row[PAN["threat"]])
        category = row[PAN["t_category"]].strip().lower()
    else:
        category = row[PAN["category"]].strip().lower()
    generated = _pan_time(row[PAN["generated"]].strip())
    return Event(
        fmt="panos", device=serial, ts=generated, naive=generated is not None,
        log_type=log_type.lower(), subtype=row[PAN["subtype"]].strip().lower(), eventtype="",
        action=action, src=_ip_field(row[PAN["src"]], required=True),
        dst=_ip_field(row[PAN["dst"]], required=True),
        nat_dst=_ip_field(row[PAN["nat_dst"]], required=False),
        dport=_port(row[PAN["dport"]]), sig_id=sig_id, sig_name=sig_name, severity=severity,
        category=category, direction={"0": "client-to-server",
                                      "1": "server-to-client"}.get(direction, direction))


# ── Squid (native access.log) ────────────────────────────────────────────────
_SQUID_START = re.compile(r"(?:^|\s)([0-9]{9,11}\.[0-9]{3}\s+[0-9]+\s)", re.ASCII)
_SQUID_CODE = re.compile(r"^[A-Z_]{2,40}/[0-9]{3}$", re.ASCII)
_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$", re.ASCII)
#: Where a URL's authority ends. Cut there BEFORE looking for userinfo: when a fragment
#: or a backslash precedes an @ (``bad.test#@good.test``), the host is the part before
#: it, and splitting on the last @ first would have matched the indicator feed against
#: the decoy after it.
_AUTHORITY_END = re.compile(r"[/?#\\]")


def _squid_host(method: str, url: str) -> str:
    """The destination host of a request, lower-cased; the path and query are never
    looked at. A CONNECT names host:port; anything else is scheme://host[:port]/..."""
    if method == "CONNECT":
        hostport = url
    else:
        if "://" not in url:
            raise Unread("a request URL with no scheme")
        hostport = _AUTHORITY_END.split(url.split("://", 1)[1], maxsplit=1)[0]
        hostport = hostport.rsplit("@", 1)[-1]         # never the credentials before @
    if len(hostport) > 260:
        raise Unread("a request host that is not a host name or an address")
    if hostport.startswith("["):
        host = hostport[1:].split("]", 1)[0]
    else:
        host = hostport.rsplit(":", 1)[0] if hostport.count(":") == 1 else hostport
    host = host.lower().rstrip(".")
    if norm_ip(host) is None and not _HOST.match(host):
        raise Unread("a request host that is not a host name or an address")
    return host


def parse_squid(line: str) -> Event:
    m = _SQUID_START.search(line)
    if not m:
        raise Unread("not a Squid native access.log line")
    parts = line[m.start(1):].split()
    if len(parts) != 10:
        raise Unread("a Squid line without the ten native fields")
    when, client, code, method, url = parts[0], parts[2], parts[3], parts[5], parts[6]
    if not _SQUID_CODE.match(code) or not re.fullmatch(r"[A-Z]{3,12}", method):
        raise Unread("a Squid result code or method that is not one")
    result = code.split("/", 1)[0]
    # Blocked only when SQUID refused it. A 403 under TCP_MISS is the origin's answer, and
    # a C2 server that answers 403 must not make its beacons read as blocked.
    denied = "DENIED" in result
    return Event(
        fmt="squid", device="proxy", ts=int(float(when)), naive=False, log_type="proxy",
        subtype=result.lower(), eventtype="", action="denied" if denied else "allowed",
        src=_ip_field(client, required=True), dst=None, nat_dst=None, dport=None, sig_id="",
        sig_name="", severity="", category="", direction="", host=_squid_host(method, url))


PARSERS: Dict[str, Callable[[str], Event]] = {
    "fortigate": parse_fortigate, "panos": parse_panos, "squid": parse_squid}


# ── what is security-relevant ────────────────────────────────────────────────
@dataclass(frozen=True)
class Signal:
    """What a read event means: an ATT&CK-ish class, a kind, the key that aggregates it
    (a signature id, a category), a safe label, a band, and which side of the
    connection is the estate's workload: ``sides`` first, ``fallback`` only when its
    address is not an internet one."""
    cls: str                       # exploit | c2 | malware | recon | dos
    kind: str
    key: str
    label: str
    severity: float
    band: str
    sides: Tuple[str, ...]         # 'dst' | 'nat_dst' | 'src': the side the verdict names
    blocked: bool
    #: The other side, taken only when its address is NOT an internet address. A source
    #: address arriving from the internet can be spoofed; were it a fallback, a flood
    #: aimed at an unused address with a crown workload's address as its source would
    #: land an incident on that workload.
    fallback: Tuple[str, ...] = ()


_SEV = {"critical": (9.0, "Critical"), "high": (7.5, "High"), "medium": (5.0, "Medium"),
        "low": (2.0, "Low")}
_INBOUND = ("nat_dst", "dst")
_OUTBOUND = ("src",)
#: FortiGuard categories that are a verdict about the destination, not a policy choice.
_FGT_RISK_CATEGORIES = {"malicious websites": "malware", "phishing": "malware"}
_FGT_VIRUS_EVENTS = frozenset({"infected", "malware-list", "outbreak-prevention",
                               "ems-threat-feed", "inline-block"})
_FGT_RATED = frozenset({"ftgd_blk", "ftgd_allow"})
_FGT_PASSED = frozenset({"pass", "passthrough", "detected", "monitored", "accept",
                         "pass_session", "allow"})
#: PAN-DB categories that are a verdict about the destination.
_PAN_RISK_CATEGORIES = {"malware": "malware", "phishing": "malware",
                        "command-and-control": "c2"}
_PAN_PASSED = frozenset({"alert", "allow", "continue", "override"})
_PAN_DENIED_TRAFFIC = frozenset({"deny", "drop", "drop-icmp", "reset-both", "reset-client",
                                 "reset-server"})
#: The type / subtype names a skip reason may repeat (the vendors' documented lists).
#: Anything else is "another" one: a reason string never carries a value off the line.
_FGT_TYPES = frozenset({"event", "traffic", "utm"})
_FGT_UTM_SUBTYPES = frozenset({
    "virus", "webfilter", "ips", "emailfilter", "anomaly", "voip", "dlp", "app-ctrl", "waf",
    "dns", "ssh", "ssl", "cifs", "file-filter", "icap", "casb", "virtual-patch", "gtp"})
_PAN_THREAT_SUBTYPES = frozenset({
    "data", "file", "flood", "packet", "scan", "spyware", "url", "ml-virus", "virus",
    "vulnerability", "wildfire", "wildfire-virus"})


def _named(value: str, known: frozenset) -> str:
    return value if value in known else "(another subtype)"


def _denied_probe(ev: Event, denied: bool) -> Tuple[Optional[Signal], str]:
    if not denied:
        return None, "allowed traffic (a SIEM's job, not a detection)"
    if not is_internet(ev.src):
        return None, "denied traffic from a non-internet source"
    if ev.dport not in aws_exposure.SENSITIVE_PORTS:
        return None, "denied traffic to a port that is not sensitive"
    return Signal("recon", "denied-sensitive-port", "probe", "", 2.0, "Low",
                  ("nat_dst", "dst"), True), ""


def _classify_fortigate(ev: Event) -> Tuple[Optional[Signal], str]:
    passed = ev.action in _FGT_PASSED
    if ev.log_type == "traffic":
        return _denied_probe(ev, ev.action == "deny")
    if ev.log_type != "utm":
        return None, f"FortiGate {_named(ev.log_type, _FGT_TYPES)} logs carry no threat verdict"
    if ev.subtype == "ips":
        if ev.severity in ("info", "information", "informational"):
            return None, "an informational IPS signature"
        sev, band = _SEV.get(ev.severity, (5.0, "Medium"))
        if ev.eventtype == "botnet":
            return Signal("c2", "botnet", ev.sig_id or "botnet", ev.sig_name, max(sev, 7.5),
                          "Critical" if sev >= 9 else "High", ("src",), not passed), ""
        if ev.eventtype == "malicious-url":
            return Signal("malware", "malicious-url", ev.sig_id or "url", ev.sig_name, sev,
                          band, _OUTBOUND, not passed), ""
        return Signal("exploit", "ips-signature", ev.sig_id or "sig", ev.sig_name, sev, band,
                      _INBOUND, not passed, ("src",)), ""
    if ev.subtype == "anomaly":
        sev, band = _SEV.get(ev.severity, (5.0, "Medium"))
        return Signal("dos", "anomaly", ev.sig_id or "anomaly", ev.sig_name, sev, band,
                      _INBOUND, not passed), ""
    if ev.subtype == "virus":
        if ev.eventtype not in _FGT_VIRUS_EVENTS:
            return None, "an antivirus event that is not an infection"
        return Signal("malware", "virus", ev.sig_id or "virus", ev.sig_name, 7.5, "High",
                      _OUTBOUND, not passed, _INBOUND), ""
    if ev.subtype == "webfilter":
        # Only a FortiGuard rating event: there the category IS the reason for the log,
        # so it is always present and a forged copy of it is a duplicate (unread). A URL
        # filter or content event need not carry one, and a smuggled one would be believed.
        if ev.eventtype not in _FGT_RATED:
            return None, "a web filter event that is not a FortiGuard category rating"
        cls = _FGT_RISK_CATEGORIES.get(ev.category)
        if cls is None:
            return None, "a category block that is policy, not a threat verdict"
        return Signal(cls, "webfilter-category", ev.sig_id or _token(ev.category),
                      ev.category, 5.0 if not passed else 7.5,
                      "Medium" if not passed else "High", ("src",), not passed), ""
    return None, (f"FortiGate utm/{_named(ev.subtype, _FGT_UTM_SUBTYPES)} is not a threat "
                  f"verdict this adapter reads")


def _pan_sides(ev: Event) -> Dict[str, Tuple[str, ...]]:
    """The workload side of a THREAT log, from its direction: an exploit travelling
    client-to-server is against the server (the destination), one travelling
    server-to-client against the client. The other end is the fallback."""
    if ev.direction == "server-to-client":
        return {"sides": _OUTBOUND, "fallback": _INBOUND}
    return {"sides": _INBOUND, "fallback": _OUTBOUND}


def _classify_panos(ev: Event) -> Tuple[Optional[Signal], str]:
    passed = ev.action in _PAN_PASSED
    if ev.log_type == "traffic":
        return _denied_probe(ev, ev.subtype in ("deny", "drop")
                             or ev.action in _PAN_DENIED_TRAFFIC)
    sub = ev.subtype
    if sub == "url":
        cls = _PAN_RISK_CATEGORIES.get(ev.category)
        if cls is None:
            return None, "a URL category that is policy, not a threat verdict"
        sev, band = (7.5, "High") if passed else (5.0, "Medium")
        return Signal(cls, "url-category", _token(ev.category), ev.category, sev, band,
                      ("src",), not passed), ""
    if sub == "wildfire":
        if ev.category not in ("malware", "phishing"):
            return None, "a WildFire verdict that is not malicious"
        return Signal("malware", "wildfire", _token(ev.category), f"WildFire {ev.category}",
                      7.5, "High", blocked=not passed, **_pan_sides(ev)), ""
    if ev.severity == "informational":
        return None, "an informational threat log"
    sev, band = _SEV.get(ev.severity, (5.0, "Medium"))
    if sub == "vulnerability":
        return Signal("exploit", "vulnerability", ev.sig_id or "vuln", ev.sig_name, sev, band,
                      blocked=not passed, **_pan_sides(ev)), ""
    if sub == "spyware":
        return Signal("c2", "spyware", ev.sig_id or "spyware", ev.sig_name, sev, band,
                      _OUTBOUND, not passed, _INBOUND), ""
    if sub in ("virus", "wildfire-virus", "ml-virus"):
        return Signal("malware", sub, ev.sig_id or sub, ev.sig_name, max(sev, 7.5),
                      "Critical" if sev >= 9 else "High",
                      blocked=not passed, **_pan_sides(ev)), ""
    if sub == "scan":
        return Signal("recon", "scan", ev.sig_id or "scan", ev.sig_name, sev, band,
                      ("nat_dst", "dst"), not passed), ""
    if sub == "flood":
        return Signal("dos", "flood", ev.sig_id or "flood", ev.sig_name, sev, band,
                      ("nat_dst", "dst"), not passed), ""
    return None, (f"PAN-OS threat/{_named(sub, _PAN_THREAT_SUBTYPES)} is not a threat verdict "
                  f"this adapter reads")


def _classify_squid(ev: Event, ioc) -> Tuple[Optional[Signal], str]:
    if ioc is None:
        return None, "no indicator feed (a proxy log carries no verdict of its own)"
    hit = ioc(ev.host)
    if not hit:
        return None, "no indicator match (a proxy log carries no verdict of its own)"
    return Signal("c2", "indicator", _token(hit), str(hit), 7.5, "High", ("src",),
                  ev.action == "denied"), ""


def classify(ev: Event, ioc: Optional[Callable[[str], Optional[str]]] = None
             ) -> Tuple[Optional[Signal], str]:
    """(signal, "") for a security-relevant event; (None, why not) otherwise."""
    if ev.fmt == "fortigate":
        return _classify_fortigate(ev)
    if ev.fmt == "panos":
        return _classify_panos(ev)
    return _classify_squid(ev, ioc)


# ── a batch ──────────────────────────────────────────────────────────────────
@dataclass
class Hit:
    """Events of one signal on one workload address on one day, folded together."""
    fmt: str
    device: str
    signal: Signal
    ip: str
    role: str                       # target | source
    day: str
    count: int = 0
    first_ts: Optional[int] = None
    last_ts: Optional[int] = None
    passed: bool = False
    ports: Dict[int, str] = field(default_factory=dict)

    @property
    def id(self) -> str:
        s = self.signal
        return f"{self.fmt}:{_token(self.device, 32)}:{s.kind}:{_token(s.key)}:{self.ip}:{self.day}"


@dataclass
class Reduction:
    fmt: str
    start: int
    end: int
    declared_complete: bool
    lines: int = 0
    read: int = 0
    unread: Dict[str, int] = field(default_factory=dict)
    skipped: Dict[str, int] = field(default_factory=dict)
    outside_window: int = 0
    undated: int = 0
    unplaced: int = 0
    withheld: int = 0
    hits: List[Hit] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return bool(self.declared_complete and self.why_partial() is None)

    def why_partial(self) -> Optional[str]:
        if not self.declared_complete:
            return "the forwarder did not declare the batch complete"
        why = []
        if self.unread:
            why.append(f"{sum(self.unread.values())} line(s) could not be read")
        if self.outside_window:
            why.append(f"{self.outside_window} line(s) fell outside the declared window")
        if self.withheld:
            why.append(f"{self.withheld} detection(s) were held back by the per-batch cap "
                       f"of {MAX_DETECTIONS}")
        return "; ".join(why) or None


def _bump(d: Dict[str, int], key: str) -> None:
    d[key] = d.get(key, 0) + 1


def _day(ts: Optional[int], fallback: int) -> str:
    return datetime.fromtimestamp(ts if ts is not None else fallback,
                                  tz=timezone.utc).strftime("%Y-%m-%d")


def check_batch(fmt: str, lines, start, end, now: Optional[int] = None) -> None:
    """Refuse a batch whole: an unknown format, too many lines, a window that is not
    one. With ``now`` (the hub's clock), a window that ends in the future or begins more
    than MAX_BACKFILL_SECONDS ago is refused too: a window years ahead would otherwise
    read as fresh coverage for years, hiding a feed that has since gone quiet."""
    if fmt not in FORMATS:
        raise NetlogBatchError(f"format must be one of {', '.join(FORMATS)}")
    if not isinstance(lines, (list, tuple)):
        raise NetlogBatchError("lines must be a list of log lines")
    if len(lines) > MAX_LINES:
        raise NetlogBatchError(f"a batch holds at most {MAX_LINES} lines; split it")
    if not (isinstance(start, int) and isinstance(end, int)) or start <= 0 or end < start \
            or end > MAX_EPOCH:
        raise NetlogBatchError("window.start and window.end must be epoch seconds, "
                               "start <= end")
    if end - start > MAX_WINDOW_SECONDS:
        raise NetlogBatchError(f"a batch covers at most {MAX_WINDOW_SECONDS} seconds; "
                               f"split it")
    if now is not None and end > now + CLOCK_SLACK:
        raise NetlogBatchError("the window ends in the future by the hub's clock; check "
                               "the forwarder's clock")
    if now is not None and start < now - MAX_BACKFILL_SECONDS:
        raise NetlogBatchError(f"the window begins more than {MAX_BACKFILL_SECONDS // 86400} "
                               f"days ago; the hub takes no older backfill")


def _workload(sig: Signal, ev: Event, known) -> Optional[Tuple[str, str]]:
    """(side, address) of the workload a signal is about. The side the verdict names
    comes first; the other side only when its address is not an internet one (so a
    spoofed internet source is never taken for ours). Of those, the first the scope's
    index knows; with none known, the first named."""
    ends = {"src": ev.src, "dst": ev.dst, "nat_dst": ev.nat_dst}
    primary = [(s, ends[s]) for s in sig.sides if ends.get(s)]
    backup = [(s, ends[s]) for s in sig.fallback if ends.get(s) and not is_internet(ends[s])]
    cands = primary + backup
    if not cands:
        return None
    return next(((s, a) for s, a in cands if known is not None and known(a)), cands[0])


def reduce(fmt: str, lines: Sequence, *, start: int, end: int, complete: bool,
           known: Optional[Callable[[str], bool]] = None,
           ioc: Optional[Callable[[str], Optional[str]]] = None,
           now: Optional[int] = None) -> Reduction:
    """PURE. Read a batch, keep the security-relevant events, fold them into hits.

    ``known(ip)`` says whether the scope's address index holds an address (see
    ``_workload``). ``ioc(host)`` is the indicator match Squid lines need. ``now`` bounds
    the window by the hub's clock. Raises NetlogBatchError for a batch refused whole;
    one bad line never refuses the others, it is counted unread."""
    check_batch(fmt, lines, start, end, now)
    red = Reduction(fmt=fmt, start=start, end=end, declared_complete=bool(complete))
    parse = PARSERS[fmt]
    hits: Dict[str, Hit] = {}
    for raw in lines:
        red.lines += 1
        if not isinstance(raw, str):
            _bump(red.unread, "not a string")
            continue
        if len(raw) > MAX_LINE_CHARS:
            _bump(red.unread, f"longer than {MAX_LINE_CHARS} characters")
            continue
        try:
            ev = parse(raw.rstrip("\r\n"))
        except Unread as e:
            _bump(red.unread, str(e))
            continue
        except Exception:                            # noqa: BLE001 — one line, never the batch
            # Whatever a forged line does to a parser, it costs that line alone: a batch
            # refused for it would delete every real line beside it.
            _bump(red.unread, "a line the parser could not read")
            continue
        if ev.ts is None:
            red.read += 1
            red.undated += 1
        else:
            red.read += 1
            slack = NAIVE_SLACK if ev.naive else CLOCK_SLACK
            if ev.ts < start - slack or ev.ts > end + slack:
                red.outside_window += 1
                continue
        try:
            sig, why = classify(ev, ioc)
        except Exception:                            # noqa: BLE001 — e.g. an indicator lookup
            red.read -= 1
            _bump(red.unread, "a line that could not be classified")
            continue
        if sig is None:
            _bump(red.skipped, why)
            continue
        place = _workload(sig, ev, known)
        if place is None:
            red.unplaced += 1
            _bump(red.skipped, "a detection with no workload address")
            continue
        side, ip = place
        h = Hit(fmt=fmt, device=ev.device, signal=sig, ip=ip,
                role="source" if side == "src" else "target", day=_day(ev.ts, end))
        h = hits.setdefault(h.id, h)
        if sig.severity > h.signal.severity:
            # the worst line of the hit decides its band, whichever came first
            h.signal = sig
        h.count += 1
        if ev.ts is not None:
            h.first_ts = ev.ts if h.first_ts is None else min(h.first_ts, ev.ts)
            h.last_ts = ev.ts if h.last_ts is None else max(h.last_ts, ev.ts)
        h.passed = h.passed or not sig.blocked
        if sig.kind == "denied-sensitive-port" and ev.dport is not None:
            h.ports.setdefault(ev.dport, aws_exposure.SENSITIVE_PORTS[ev.dport])
    ranked = sorted(hits.values(), key=lambda h: (-h.signal.severity, h.id))
    for i, h in enumerate(ranked):
        if i < MAX_DETECTIONS:
            red.hits.append(h)
        else:
            red.withheld += 1
    return red


# ── detections ───────────────────────────────────────────────────────────────
_WHAT = {
    "ips-signature": "IPS signature", "botnet": "botnet C2", "malicious-url": "malicious URL",
    "anomaly": "DoS anomaly", "virus": "malware", "webfilter-category": "web filter",
    "vulnerability": "vulnerability exploit",
    "spyware": "spyware / C2", "wildfire-virus": "WildFire malware",
    "ml-virus": "inline ML malware", "wildfire": "WildFire verdict",
    "url-category": "URL filter", "scan": "reconnaissance scan", "flood": "flood",
    "indicator": "request to indicator",
}


def _ports_label(ports: Mapping[int, str]) -> str:
    names = [f"{name} ({port})" for port, name in sorted(ports.items())]
    if len(names) > 3:
        return ", ".join(names[:3]) + f" and {len(names) - 3} more"
    return ", ".join(names) or "a sensitive port"


def title_of(h: Hit) -> str:
    s, vendor = h.signal, _VENDOR[h.fmt]
    if s.kind == "denied-sensitive-port":
        return f"{vendor} denied internet traffic to {_ports_label(h.ports)} on {h.ip}"
    what = _WHAT.get(s.kind, s.kind)
    sig = f" ({s.key})" if s.key.isdigit() else ""
    label = safe_label(s.label) or s.kind
    prep = "from" if h.role == "source" else "against"
    tail = NOT_BLOCKED if h.passed else ""
    return f"{vendor} {what}: {label}{sig} {prep} {h.ip}{tail}"


def _iso(ts: Optional[int]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_detection(h: Hit) -> Detection:
    """A hit as the provider-neutral detection. ``resource_arn`` is left empty: only the
    scope's own address index may fill it (``AddressIndex.resolve``)."""
    s = h.signal
    did = h.id
    title = title_of(h)
    ev = {"device": h.device, "class": s.cls, "kind": s.kind, "signature": s.key,
          "role": h.role, "address": h.ip, "count": h.count, "blocked": not h.passed,
          "first_ts": h.first_ts, "last_ts": h.last_ts, "ports": sorted(h.ports)}
    kind = f"{h.fmt}:{s.cls}:{s.kind}"
    key = KEY_PREFIX + h.ip
    first = _iso(h.first_ts)
    if h.fmt == "fortigate":
        return Detection(id=did, source="fortigate", type=kind, title=title,
                         severity=s.severity, band=s.band, node_key=key, first_seen=first,
                         evidence=ev)
    if h.fmt == "panos":
        return Detection(id=did, source="panos", type=kind, title=title,
                         severity=s.severity, band=s.band, node_key=key, first_seen=first,
                         evidence=ev)
    return Detection(id=did, source="squid", type=kind, title=title, severity=s.severity,
                     band=s.band, node_key=key, first_seen=first, evidence=ev)


def detections(red: Reduction) -> List[Detection]:
    return [to_detection(h) for h in red.hits]


# ── the scope's address index ────────────────────────────────────────────────
def address_of(det: Detection) -> Optional[str]:
    """The address a netlog detection was mapped from (its node_key), or None."""
    key = str(det.node_key or "")
    return norm_ip(key[len(KEY_PREFIX):]) if key.startswith(KEY_PREFIX) else None


@dataclass(frozen=True)
class AddressIndex:
    """Every address the scope's last scan saw on a workload -> per interface holding it,
    the graph node ids it may map to, workload first. Built by the provider's own scan
    (``AWSLiveScanner._index_addresses``, ``gcp_graph.address_index``,
    ``azure_graph.address_index``) and stored by the hub beside the graph."""
    addresses: Mapping[str, Tuple[Tuple[str, ...], ...]]
    truncated: bool = False
    gaps: Tuple[str, ...] = ()

    @staticmethod
    def normalise(raw: Mapping) -> Dict[str, List[List[str]]]:
        """An index a scan built, with every address canonical and every entry a list
        of string node ids."""
        out: Dict[str, List[List[str]]] = {}
        for addr, entries in (raw or {}).items():
            ip = norm_ip(addr)
            if ip is None:
                continue
            for cands in entries or ():
                ids = [str(c) for c in (cands or ()) if c]
                if ids and ids not in out.setdefault(ip, []):
                    out[ip].append(ids)
        return {k: out[k] for k in sorted(out)}

    @classmethod
    def from_block(cls, block) -> Optional["AddressIndex"]:
        """The index the hub stored with a scan (``cnapp_service.net_index_block``), or
        None when the scan carried none (it predates the index, or did not collect it)."""
        if not isinstance(block, Mapping) or not isinstance(block.get("addresses"), list):
            return None
        addrs: Dict[str, Tuple[Tuple[str, ...], ...]] = {}
        for item in block["addresses"]:
            if not (isinstance(item, (list, tuple)) and len(item) == 2):
                continue
            ip = norm_ip(item[0])
            if ip is None or not isinstance(item[1], (list, tuple)):
                continue
            addrs[ip] = tuple(tuple(str(c) for c in cands if c)
                              for cands in item[1] if isinstance(cands, (list, tuple)))
        return cls(addrs, bool(block.get("addresses_truncated")),
                   tuple(str(g) for g in block.get("gaps") or ()))

    def knows(self, ip: str) -> bool:
        return norm_ip(ip) in self.addresses

    def resolve(self, ip: Optional[str], has_node: Callable[[str], bool]
                ) -> Tuple[Optional[str], str]:
        """(node id, "resolved") when exactly one graph node holds the address; else
        (None, why): not in the index, a workload the graph does not draw, or an
        address two workloads share (two VPCs reuse a private range). Never a guess."""
        ip = norm_ip(ip)
        entries = self.addresses.get(ip) if ip else None
        if not entries:
            return None, ("not in the address index (the index was truncated)"
                          if self.truncated else "not an address of this scope's workloads")
        picks = set()
        for cands in entries:
            pick = next((c for c in cands if has_node(c)), None)
            if pick:
                picks.add(pick)
        if len(picks) == 1:
            return next(iter(picks)), "resolved"
        if not picks:
            return None, "a workload of this scope that the graph does not draw"
        return None, "an address more than one workload holds"


def resolve_detections(dets: Sequence[Detection], index: Optional[AddressIndex],
                       has_node: Callable[[str], bool]) -> Dict[str, int]:
    """Point each netlog detection at the graph node its address maps to, through THIS
    scope's index and graph only, or leave it unmapped. Returns why each unmapped one
    is. A detection is never moved onto a node another scope holds: the index and the
    graph are the scope's own."""
    why: Dict[str, int] = {}
    for det in dets:
        det.node_kind = None
        det.resource_arn = None
        if index is None:
            _bump(why, "the scope's last scan carries no address index (rescan to map)")
            continue
        node, status = index.resolve(address_of(det), has_node)
        if node is None:
            _bump(why, status)
        else:
            det.resource_arn = node
    return why
