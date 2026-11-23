#!/usr/bin/env python3
"""aws_sensor.py — the OWNED eBPF runtime sensor SKU (opt-in agent).

MonitorCloud is agentless BY DEFAULT. This is the separate, opt-in SKU for teams that
want kernel-level runtime depth MonitorCloud cannot get agentlessly (process exec,
syscall and network telemetry). It is MonitorCloud's OWN eBPF sensor — distinct from
``aws_edr`` which INGESTS a third-party sensor's output.

The zero-telemetry invariant HOLDS: the sensor pushes INBOUND to the customer's own
hub; the hub never egresses. This module is the hub's pure-Python side — enrollment
identity + heartbeat + a normalizer that folds the sensor's runtime detections into
``aws_cdr`` exactly like every other detection source, so they inherit the whole
incident spine (reachability rank, ATT&CK, timeline, containment, Findings UI) with no
``aws_correlate`` change. The kernel eBPF program is a separate binary artifact
(``deploy/sensor/``); nothing here deploys or executes it.

Pure / stdlib / boto3-free (no network primitive — passes test_zero_telemetry). All
sensor telemetry rides inside ``NormalizedDetection.evidence`` (the sanctioned
free-form carrier), never a new top-level field.
"""
from __future__ import annotations

import hashlib
from typing import Dict, List, Optional

from engine import aws_cdr
from engine import aws_deepplane
from engine import aws_edr

#: The detection source id. In aws_edr.RUNTIME_SOURCES so its detections classify +
#: bucket as runtime (EDR-02) and pick up the runtime source_default ATT&CK mapping.
OWNED_SENSOR_SOURCE = "owned-sensor"

#: A sensor that has not heart-beat within this window is treated as stale (offline).
#: Shorter than the EDR window (7d) — an OWNED agent is expected to beat frequently.
FRESH_SECONDS = 24 * 3600

_PLATFORMS = {"linux-ebpf", "linux", "windows", "kubernetes", "ecs", "fargate"}


def token_fingerprint(token: Optional[str]) -> str:
    """A stable hash of an enrollment token — stored so a sensor can be identified /
    revoked WITHOUT the hub ever persisting the token itself (never store the secret)."""
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest() if token else ""


# ── enrollment + heartbeat ─────────────────────────────────────────────────────
def enrollment_fields(enroll: dict, *, workspace_id: Optional[str], epoch: int) -> dict:
    """Project an enroll/heartbeat body into the owned_sensors row fields. Identity
    (hostname / instance / pod) rides as ``node_key`` so a detection can join the same
    workload node; the raw token is hashed to a fingerprint and dropped."""
    ident = {"instance_id": enroll.get("instance_id"), "hostname": enroll.get("hostname"),
             "resource_arn": enroll.get("resource_arn"),
             "pod_name": enroll.get("pod_name"), "pod_namespace": enroll.get("pod_namespace")}
    _, node_key, _ = aws_edr._identity_to_det_keys(ident)
    plat = str(enroll.get("platform") or "linux-ebpf").lower()
    return {
        "workspace_id": workspace_id,
        "hostname": enroll.get("hostname"),
        "platform": plat if plat in _PLATFORMS else "linux-ebpf",
        "version": enroll.get("version"),
        "status": (enroll.get("status") or "active"),
        "node_key": node_key,
        "token_fingerprint": token_fingerprint(enroll.get("token")),
        "enrolled_epoch": int(enroll.get("enrolled_epoch") or epoch),
    }


_STALE = {"offline", "disabled", "stopped", "uninstalled", "degraded", "error"}


def sensor_health(row: dict, *, now_epoch: int, fresh_seconds: int = FRESH_SECONDS) -> str:
    """'healthy' | 'stale' | 'unhealthy'. A fresh heartbeat with a live status is
    healthy; a self-reported bad status is unhealthy; otherwise (no recent beat) stale."""
    status = str(row.get("status") or "").lower()
    if status in _STALE:
        return "unhealthy"
    last = int(row.get("last_seen_epoch") or 0)
    return "healthy" if (now_epoch - last) <= fresh_seconds else "stale"


def summarize(rows: List[dict], *, now_epoch: int,
              fresh_seconds: int = FRESH_SECONDS) -> dict:
    """Fleet roll-up for the Sensors screen: counts by health + platform."""
    by_health: Dict[str, int] = {"healthy": 0, "stale": 0, "unhealthy": 0}
    by_platform: Dict[str, int] = {}
    for r in rows or []:
        by_health[sensor_health(r, now_epoch=now_epoch, fresh_seconds=fresh_seconds)] += 1
        p = r.get("platform") or "unknown"
        by_platform[p] = by_platform.get(p, 0) + 1
    return {"total": len(rows or []), "by_health": by_health, "by_platform": by_platform,
            "fresh_seconds": fresh_seconds}


def decorate(rows: List[dict], *, now_epoch: int,
             fresh_seconds: int = FRESH_SECONDS) -> List[dict]:
    """Attach a derived ``health`` + ``last_seen_ago_seconds`` to each sensor row for
    the console, newest-heartbeat first."""
    out = []
    for r in sorted(rows or [], key=lambda x: -(x.get("last_seen_epoch") or 0)):
        out.append({**r, "health": sensor_health(r, now_epoch=now_epoch, fresh_seconds=fresh_seconds),
                    "last_seen_ago_seconds": max(0, now_epoch - int(r.get("last_seen_epoch") or 0))})
    return out


# ── detection normalizer (runtime event -> NormalizedDetection) ────────────────
# MonitorCloud's OWN sensor event shape (we define it, since it is our agent):
#   {id, type (process_exec|net_connect|file_write|detection|...), title, severity (0..10
#    or CRITICAL/HIGH/...), technique (Txxxx), tactic, instance_id|hostname|pod_*,
#    process (name/pid/cmdline), connection (raddr/rport), path, status}
def normalize_owned_sensor(e: dict) -> Optional[aws_cdr.NormalizedDetection]:
    """One owned-sensor runtime event -> NormalizedDetection (telemetry in evidence),
    folded by the shared CDR path into a reachability-ranked incident. Returns None for
    an empty/closed/sample/sub-threshold event (same hygiene as the EDR normalizers)."""
    if not e:
        return None
    if aws_edr._is_closed(e.get("status")):
        return None
    title = e.get("title") or e.get("type") or "owned-sensor runtime detection"
    if aws_cdr._is_sample(title, e.get("process", {}).get("name") if isinstance(e.get("process"), dict) else None):
        return None
    raw = e.get("severity")
    sev = float(raw) if isinstance(raw, (int, float)) else \
        aws_edr._LABEL_SEV.get(str(raw or "").upper(), 0.0)
    band = aws_deepplane.severity_band(sev)
    if not aws_edr._band_ok(band):          # anti-storm: Medium+ only, like EDR/Falco
        return None
    ident = {"instance_id": e.get("instance_id"), "hostname": e.get("hostname"),
             "pod_name": e.get("pod_name"), "pod_namespace": e.get("pod_namespace"),
             "resource_arn": e.get("resource_arn")}
    node_kind, node_key, arn = aws_edr._identity_to_det_keys(ident)
    fid = e.get("id") or aws_edr._mk_id(OWNED_SENSOR_SOURCE, title, e.get("instance_id"),
                                        e.get("hostname"), e.get("first_seen"))
    proc = e.get("process") if isinstance(e.get("process"), dict) else {}
    conn = e.get("connection") if isinstance(e.get("connection"), dict) else {}
    return aws_cdr.NormalizedDetection(
        id=str(fid), source=OWNED_SENSOR_SOURCE, type=str(e.get("type") or ""),
        title=str(title)[:300], severity=sev, band=band, node_kind=node_kind,
        node_key=node_key, resource_arn=arn, first_seen=e.get("first_seen"),
        evidence=aws_edr._wrap_identity({
            "sensor_id": e.get("sensor_id"), "event_type": e.get("type"),
            "tactic": e.get("tactic"), "technique": e.get("technique"),
            "process": {k: proc.get(k) for k in ("name", "pid", "cmdline", "ppid") if proc.get(k) is not None},
            "connection": {k: conn.get(k) for k in ("raddr", "rport", "direction") if conn.get(k) is not None},
            "path": e.get("path"), "status": e.get("status"),
        }, ident))


#: Registered alongside the EDR/malware normalizers in cnapp_service._CDR_NORMALIZERS.
NORMALIZERS = {OWNED_SENSOR_SOURCE: normalize_owned_sensor}
