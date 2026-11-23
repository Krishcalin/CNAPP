#!/usr/bin/env python3
"""aws_ueba.py — UEBA-lite: baseline normal behaviour, flag the deviation.

MonitorCloud's CDR plane is rule-based (aws_cdr: root use, tooling-tamper, a single denied
call). This adds the behavioural axis the leaders use (Lacework/FortiCNAPP Polygraph):
build a per-principal / per-interface baseline of what is NORMAL from a window of history,
then flag what deviates — WITHOUT a static signature. In charter: it reads only the
CloudTrail management events and VPC flow-log rows already available to the forensics /
flow-log seams, runs no agent, and emits nothing but analysis.

A deviation is semantically "an entity doing something it has never done", i.e. a live
behavioural detection, so it NORMALIZES into the aws_cdr detection spine (source ``ueba``)
and rides the whole incident machine unchanged — reachability ranking, ATT&CK mapping,
incident timeline and containment runbook. No new graph edge kind, no aws_correlate change.

PURE and boto3-free: event dicts in, anomalies / NormalizedDetections out.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MIN_BASELINE_EVENTS = 5          # a principal needs this much history before we trust its baseline
DENIED_SPIKE = 5                 # this many access-denied in the window = probing/enumeration
FANOUT_PEERS = 20                # an interface talking to this many NEW external peers = scanning/spread

# AWS-internal / private source IPs never count as a "new source IP" anomaly.
_PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "169.254.", "fd", "fe80:")
_PRIVATE_172 = tuple(f"172.{i}." for i in range(16, 32))

# sensitive first-actions that make an under-profiled principal noteworthy on their own
_SENSITIVE = ("iam", "sts:assumerole", "secretsmanager", "kms:decrypt", "ssm:", "s3:getobject",
              "createuser", "createaccesskey", "putrolepolicy", "putuserpolicy")


@dataclass
class UebaAnomaly:
    id: str
    kind: str                 # identity | network
    anomaly_type: str         # new-region | new-service | new-source-ip | off-hours |
                              # access-denied-spike | new-principal | new-peer | fan-out
    title: str
    band: str                 # Critical | High | Medium | Low
    severity: float           # 0..10
    node_kind: str
    node_key: Optional[str]
    resource_arn: Optional[str]
    detail: str
    evidence: dict = field(default_factory=dict)
    first_seen: Optional[str] = None


def _is_public_ip(ip: str) -> bool:
    ip = (ip or "").strip()
    if not ip or ip.endswith(".amazonaws.com") or " " in ip:
        return False
    if ip.startswith(_PRIVATE_PREFIXES) or ip.startswith(_PRIVATE_172):
        return False
    return ("." in ip) or (":" in ip)           # an IPv4/IPv6, not an AWS-service principal


def _principal(ev: dict) -> Tuple[Optional[str], str]:
    """(key, display) for the acting principal. Prefers the assumed-role / user ARN; falls
    back to userName or the identity type. None when there is no identifiable principal."""
    ui = ev.get("userIdentity") or {}
    arn = ui.get("arn") or ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
    if arn:
        return arn, str(arn).split("/")[-1].split(":")[-1] or arn
    name = ui.get("userName") or ui.get("principalId") or ui.get("type")
    return (name, str(name)) if name else (None, "")


def _hour(iso: Optional[str]) -> Optional[int]:
    if not iso or "T" not in iso:
        return None
    try:
        return int(iso.split("T", 1)[1][:2])
    except Exception:
        return None


def _denied(ev: dict) -> bool:
    err = (ev.get("errorCode") or "").lower()
    return bool(err) and ("accessdenied" in err or "unauthorized" in err)


def _band(sev: float) -> str:
    return "Critical" if sev >= 8.5 else "High" if sev >= 7 else "Medium" if sev >= 4 else "Low"


def _mk_id(*parts) -> str:
    return "ueba:" + hashlib.sha256("|".join(str(p or "") for p in parts).encode()).hexdigest()[:20]


# ── CloudTrail behavioural baseline + detection ──────────────────────────────
def build_principal_baseline(events: List[dict]) -> Dict[str, dict]:
    """Per-principal profile of NORMAL from a history window: regions, services, event
    names, public source IPs, and an active-hours histogram."""
    base: Dict[str, dict] = defaultdict(lambda: {
        "regions": set(), "services": set(), "events": set(),
        "source_ips": set(), "hours": Counter(), "count": 0})
    for ev in events or []:
        p, _ = _principal(ev)
        if not p:
            continue
        b = base[p]
        if ev.get("awsRegion"):
            b["regions"].add(ev["awsRegion"])
        if ev.get("eventSource"):
            b["services"].add(ev["eventSource"])
        if ev.get("eventName"):
            b["events"].add(ev["eventName"])
        ip = ev.get("sourceIPAddress") or ""
        if _is_public_ip(ip):
            b["source_ips"].add(ip)
        h = _hour(ev.get("eventTime"))
        if h is not None:
            b["hours"][h] += 1
        b["count"] += 1
    return dict(base)


def detect_cloudtrail_anomalies(recent: List[dict], baseline: Dict[str, dict]) -> List[UebaAnomaly]:
    """Flag recent CloudTrail events that deviate from each principal's baseline. Deduped
    per (principal, anomaly_type, value) so one burst is one anomaly."""
    out: List[UebaAnomaly] = []
    seen: set = set()
    denied: Dict[str, List[dict]] = defaultdict(list)

    def add(p, disp, atype, title, sev, ev, key=""):
        dk = (p, atype, key)
        if dk in seen:
            return
        seen.add(dk)
        out.append(UebaAnomaly(
            id=_mk_id(p, atype, key), kind="identity", anomaly_type=atype, title=title,
            band=_band(sev), severity=sev, node_kind="IAMPrincipal",
            node_key=disp, resource_arn=p if str(p).startswith("arn:") else None,
            detail=title, evidence={"principal": disp, "event": ev.get("eventName"),
                                    "region": ev.get("awsRegion"), "source_ip": ev.get("sourceIPAddress")},
            first_seen=ev.get("eventTime")))

    for ev in recent or []:
        p, disp = _principal(ev)
        if not p:
            continue
        if _denied(ev):
            denied[p].append(ev)
        b = baseline.get(p)
        name = ev.get("eventName") or ""
        region = ev.get("awsRegion") or ""
        svc = ev.get("eventSource") or ""
        ip = ev.get("sourceIPAddress") or ""

        if b is None or b["count"] < MIN_BASELINE_EVENTS:
            low = (name + " " + svc).lower()
            if _is_public_ip(ip) and any(s in low for s in _SENSITIVE):
                add(p, disp, "new-principal",
                    f"{disp} is new/under-profiled and ran a sensitive action ({name}) from {ip}",
                    5.0, ev, key=name)
            continue

        if region and region not in b["regions"]:
            add(p, disp, "new-region",
                f"{disp} ran {name} in {region} — a region it has never operated in", 7.0, ev, key=region)
        if svc and svc not in b["services"]:
            add(p, disp, "new-service",
                f"{disp} called {svc} ({name}) for the first time", 5.0, ev, key=svc)
        if _is_public_ip(ip) and ip not in b["source_ips"]:
            add(p, disp, "new-source-ip",
                f"{disp} authenticated from a never-seen source IP {ip}", 5.0, ev, key=ip)
        h = _hour(ev.get("eventTime"))
        if h is not None and b["hours"] and h not in b["hours"]:
            add(p, disp, "off-hours",
                f"{disp} was active at {h:02d}:00 UTC, outside its usual hours", 4.0, ev, key="hr")

    for p, evs in denied.items():
        if len(evs) >= DENIED_SPIKE:
            _, disp = _principal(evs[0])
            out.append(UebaAnomaly(
                id=_mk_id(p, "access-denied-spike"), kind="identity",
                anomaly_type="access-denied-spike",
                title=f"{len(evs)} access-denied calls from {disp} — likely permission enumeration",
                band="High", severity=7.5, node_kind="IAMPrincipal", node_key=disp,
                resource_arn=p if str(p).startswith("arn:") else None,
                detail=f"{len(evs)} denied calls across {len({e.get('eventName') for e in evs})} distinct APIs",
                evidence={"principal": disp, "denied_count": len(evs),
                          "apis": sorted({e.get("eventName") for e in evs if e.get("eventName")})[:20]},
                first_seen=evs[0].get("eventTime")))
    return out


# ── VPC flow-log behavioural baseline + detection ────────────────────────────
def build_flow_baseline(records: List[dict]) -> Dict[str, dict]:
    """Per-interface profile of NORMAL talkers: the external peers and destination ports
    an ENI has ACCEPTED traffic with. Rejected/half-open flows do not seed the baseline."""
    base: Dict[str, dict] = defaultdict(lambda: {"peers": set(), "ports": set()})
    for r in records or []:
        if (r.get("action") or "").upper() != "ACCEPT":
            continue
        iid = r.get("interface_id") or r.get("interface-id")
        if not iid:
            continue
        for peer in (r.get("dstaddr"), r.get("srcaddr")):
            if _is_public_ip(peer or ""):
                base[iid]["peers"].add(peer)
        if r.get("dstport") is not None:
            base[iid]["ports"].add(str(r.get("dstport")))
    return dict(base)


def detect_flow_anomalies(recent: List[dict], baseline: Dict[str, dict]) -> List[UebaAnomaly]:
    """Flag ACCEPTED flows to external peers / ports an interface has never used, and an
    interface fanning out to many new external peers (scanning / spread)."""
    out: List[UebaAnomaly] = []
    seen: set = set()
    new_peers: Dict[str, set] = defaultdict(set)
    for r in recent or []:
        if (r.get("action") or "").upper() != "ACCEPT":
            continue
        iid = r.get("interface_id") or r.get("interface-id")
        if not iid:
            continue
        b = baseline.get(iid, {"peers": set(), "ports": set()})
        dst = r.get("dstaddr") or ""
        port = str(r.get("dstport")) if r.get("dstport") is not None else ""
        if _is_public_ip(dst) and dst not in b["peers"]:
            new_peers[iid].add(dst)
            dk = (iid, "new-peer", dst)
            if dk not in seen:
                seen.add(dk)
                out.append(UebaAnomaly(
                    id=_mk_id(iid, "new-peer", dst), kind="network", anomaly_type="new-peer",
                    title=f"{iid} opened a connection to a never-seen external peer {dst}:{port}",
                    band="Medium", severity=5.0, node_kind="NetworkInterface", node_key=iid,
                    resource_arn=None, detail=f"new external peer {dst} on port {port}",
                    evidence={"interface_id": iid, "peer": dst, "port": port}))
    for iid, peers in new_peers.items():
        if len(peers) >= FANOUT_PEERS:
            out.append(UebaAnomaly(
                id=_mk_id(iid, "fan-out"), kind="network", anomaly_type="fan-out",
                title=f"{iid} connected out to {len(peers)} new external peers — scanning or spread",
                band="High", severity=7.0, node_kind="NetworkInterface", node_key=iid,
                resource_arn=None, detail=f"{len(peers)} new external peers in the window",
                evidence={"interface_id": iid, "new_peer_count": len(peers)}))
    return out


# ── normalize into the aws_cdr detection spine ───────────────────────────────
def normalize(anomaly: UebaAnomaly):
    """UebaAnomaly → aws_cdr.NormalizedDetection (source ``ueba``), so it rides the shared
    reachability / incident / ATT&CK / timeline / containment machine."""
    from engine import aws_cdr                                       # pure; no cycle at call time
    return aws_cdr.NormalizedDetection(
        id=anomaly.id, source="ueba", type=f"ueba:{anomaly.anomaly_type}",
        title=anomaly.title, severity=anomaly.severity, band=anomaly.band,
        node_kind=anomaly.node_kind, node_key=anomaly.node_key,
        resource_arn=anomaly.resource_arn, first_seen=anomaly.first_seen,
        evidence={"ueba": True, "anomaly_type": anomaly.anomaly_type, **(anomaly.evidence or {})})


def analyze(cloudtrail: List[dict], flow: List[dict], *, split_epoch: Optional[int] = None,
            baseline: Optional[List[dict]] = None, recent: Optional[List[dict]] = None
            ) -> List[UebaAnomaly]:
    """Convenience: split the CloudTrail window into baseline/recent (callers may pass them
    pre-split), build both baselines, and return the merged anomaly list. ``split_epoch``
    puts events at/after it in the recent window (by eventTime epoch, when derivable)."""
    if baseline is None or recent is None:
        baseline, recent = _split(cloudtrail or [], split_epoch)
    anomalies = detect_cloudtrail_anomalies(recent, build_principal_baseline(baseline))
    if flow:
        fb, fr = _split(flow, split_epoch, time_key="start")
        anomalies += detect_flow_anomalies(fr or flow, build_flow_baseline(fb or flow))
    return anomalies


def _split(events: List[dict], split_epoch: Optional[int], time_key: str = "eventTime"):
    if split_epoch is None:
        # No explicit split point (the default API path): derive one from the window's
        # OWN event times so the baseline is genuinely EARLIER events, never the same
        # events being judged. Returning (events, events) self-compared, which made
        # new-region / new-service / new-source-ip / off-hours impossible to ever fire.
        stamps = sorted({e for e in (_epoch(ev.get(time_key)) for ev in events)
                         if e is not None})
        if len(stamps) < 2:
            return events, []                 # too few distinct timestamps: baseline only
        split_epoch = stamps[len(stamps) // 2]
    base, rec = [], []
    for ev in events:
        ep = _epoch(ev.get(time_key))
        (rec if (ep is not None and ep >= split_epoch) else base).append(ev)
    return base, rec


def _epoch(t) -> Optional[int]:
    if isinstance(t, (int, float)):
        return int(t)
    if isinstance(t, str) and "T" in t:
        import calendar
        import time as _t
        try:
            return calendar.timegm(_t.strptime(t[:19], "%Y-%m-%dT%H:%M:%S"))
        except Exception:
            return None
    return None
