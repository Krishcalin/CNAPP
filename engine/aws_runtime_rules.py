#!/usr/bin/env python3
"""aws_runtime_rules.py — the OWNED eBPF-sensor RUNTIME DETECTION RULE PACK.

``aws_sensor`` folds a runtime event that ALREADY carries a verdict (title + severity +
technique) into the CDR spine. But raw kernel telemetry — a process exec, an outbound
connect, a file write — arrives with NO verdict, and MonitorCloud had no detection logic of its
own over it: it relied on the vendor sensor (CrowdStrike / Falco) to decide. This is the gap
versus those products. This module is MonitorCloud's OWN behavioral rule engine over the raw
owned-sensor telemetry — the runtime analog of ``aws_cdr_rules`` for CloudTrail — turning
process/file/network events into ATT&CK-mapped detections that flow through the existing
incident pipeline (reachability rank, ATT&CK label, timeline, advise-only containment).

Each rule emits a ``runtime:<signal>`` NormalizedDetection; the signals are registered in
``mitre/cdr_attack_map.json:runtime_signal`` so ``aws_cdr_incident`` ATT&CK-labels them. The
module carries no technique ids of its own — pure data + matchers. PURE: event dicts in,
NormalizedDetection list out; no I/O, no boto3, no graph mutation (passes test_zero_telemetry).

Owned-sensor raw event shape (we define it — it is our agent):
    {id, type: process_exec|net_connect|file_write|file_read|..., instance_id|hostname|pod_*|
     resource_arn, process:{name,pid,cmdline,ppid}, connection:{raddr,rport,direction},
     path, first_seen}
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional

from engine import aws_cdr
from engine import aws_edr

_BAND_SEV = {"Critical": 9.0, "High": 7.5, "Medium": 5.0}

# IMDS is reached legitimately by these agents; a connection to it from anything else is the
# classic workload-credential-theft signal (SSRF/compromised app harvesting role creds).
_IMDS = ("169.254.169.254", "fd00:ec2::254")   # IMDS over IPv4 and IPv6
_IMDS_OK = ("cloud-init", "amazon-ssm-agent", "ssm-agent", "cloud-agent", "ec2-net",
            "amazon-cloudwatch-agent", "hibinit-agent")


def _etype(e: dict) -> str:
    return str(e.get("type") or "").lower()


def _proc(e: dict) -> dict:
    return e.get("process") if isinstance(e.get("process"), dict) else {}


def _conn(e: dict) -> dict:
    return e.get("connection") if isinstance(e.get("connection"), dict) else {}


def _cmd(e: dict) -> str:
    p = _proc(e)
    return str(p.get("cmdline") or p.get("name") or "").lower()


def _pname(e: dict) -> str:
    return str(_proc(e).get("name") or "").lower()


def _path(e: dict) -> str:
    return str(e.get("path") or "").lower()


@dataclass(frozen=True)
class RuntimeRule:
    id: str
    signal: str                 # a key in mitre/cdr_attack_map.json:runtime_signal
    title: str
    band: str
    match: Callable[[dict], bool]


_RX_REVSHELL = re.compile(r"/dev/tcp/|(ba)?sh\s+-i\b.*>&|\bnc(\.traditional)?\b.*-e\s|socat\b.*exec:", re.I)
_RX_DL_EXEC = re.compile(r"\b(curl|wget)\b.*\|\s*(ba)?sh\b", re.I)
_RX_HISTORY = re.compile(r"history\s+-c|rm\s+(-\w+\s+)?[^\n]*\.bash_history|>\s*[^\n]*\.bash_history", re.I)
_RX_AUDIT_OFF = re.compile(r"\bauditctl\b|(systemctl|service)\s+.*audit|\bsetenforce\s+0\b|\baa-disable\b", re.I)
_RX_SETUID = re.compile(r"chmod\s+(u\+s|[0-7]*[4-7][0-7]{3})\b", re.I)
_RX_ESCAPE = re.compile(r"\bnsenter\b|\bunshare\b|docker\.sock|\bcapsh\b|--privileged|/proc/1/root", re.I)
_RX_RECON = re.compile(r"\b(nmap|masscan)\b", re.I)
_RX_MINER = re.compile(r"\b(xmrig|minerd|cpuminer|cryptonight)\b|stratum\+(tcp|ssl)://", re.I)

_SENSITIVE_READ = ("/etc/shadow", "/.aws/credentials", "/.ssh/id_", "/root/.ssh/",
                   "/.ssh/authorized_keys", "/.docker/config.json", "/.kube/config")
_CRON_DIRS = ("/etc/cron", "/var/spool/cron")
_SYSTEMD_DIRS = ("/etc/systemd/system", "/lib/systemd/system", "/run/systemd/system")


def _is_write(e: dict) -> bool:
    return _etype(e) in ("file_write", "file_create", "file_modify", "file_rename")


RULES: List[RuntimeRule] = [
    RuntimeRule("reverse-shell", "reverse-shell", "Reverse shell spawned", "Critical",
                lambda e: _etype(e) == "process_exec" and bool(_RX_REVSHELL.search(_cmd(e)))),
    RuntimeRule("download-exec", "download-exec", "Downloaded payload piped to a shell", "High",
                lambda e: _etype(e) == "process_exec" and bool(_RX_DL_EXEC.search(_cmd(e)))),
    RuntimeRule("imds-credential-theft", "imds-credential-theft",
                "Instance metadata (IMDS) accessed by a non-agent process", "High",
                lambda e: _etype(e) == "net_connect" and _conn(e).get("raddr") in _IMDS
                and _pname(e) not in _IMDS_OK and not any(a in _pname(e) for a in _IMDS_OK)),
    RuntimeRule("sensitive-file-read", "sensitive-file-read", "Sensitive credential file read", "High",
                lambda e: _etype(e) in ("file_read", "file_open")
                and any(s in _path(e) for s in _SENSITIVE_READ)),
    RuntimeRule("persistence-cron", "persistence-cron", "Cron persistence written", "High",
                lambda e: _is_write(e) and any(d in _path(e) for d in _CRON_DIRS)),
    RuntimeRule("persistence-ssh-key", "persistence-ssh-key", "SSH authorized_keys modified", "High",
                lambda e: _is_write(e) and "authorized_keys" in _path(e)),
    RuntimeRule("persistence-systemd", "persistence-systemd", "systemd unit written (persistence)", "Medium",
                lambda e: _is_write(e) and any(d in _path(e) for d in _SYSTEMD_DIRS)),
    RuntimeRule("history-tamper", "defense-evasion", "Shell history cleared", "Medium",
                lambda e: _etype(e) == "process_exec" and bool(_RX_HISTORY.search(_cmd(e)))),
    RuntimeRule("audit-disable", "defense-evasion", "Audit / security tooling disabled", "High",
                lambda e: _etype(e) == "process_exec" and bool(_RX_AUDIT_OFF.search(_cmd(e)))),
    RuntimeRule("setuid", "privilege-escalation", "setuid bit set on a binary", "High",
                lambda e: _etype(e) == "process_exec" and bool(_RX_SETUID.search(_cmd(e)))),
    RuntimeRule("container-escape", "container-escape", "Container / host escape primitive", "Critical",
                lambda e: _etype(e) == "process_exec" and bool(_RX_ESCAPE.search(_cmd(e)))),
    RuntimeRule("recon-tool", "discovery-recon", "Network reconnaissance tool run", "Medium",
                lambda e: _etype(e) == "process_exec" and bool(_RX_RECON.search(_cmd(e)))),
    RuntimeRule("crypto-miner", "crypto-miner", "Cryptominer indicators", "High",
                lambda e: _etype(e) in ("process_exec", "net_connect") and bool(_RX_MINER.search(_cmd(e)))),
    RuntimeRule("lateral-ssh", "lateral-ssh", "Lateral SSH (sshpass / host-key bypass)", "Medium",
                lambda e: _etype(e) == "process_exec"
                and ("sshpass" in _cmd(e) or ("ssh " in _cmd(e) and "stricthostkeychecking=no" in _cmd(e)))),
]


def _detection(e: dict, rule: RuntimeRule) -> aws_cdr.NormalizedDetection:
    sev = _BAND_SEV.get(rule.band, 5.0)
    ident = {"instance_id": e.get("instance_id"), "hostname": e.get("hostname"),
             "pod_name": e.get("pod_name"), "pod_namespace": e.get("pod_namespace"),
             "resource_arn": e.get("resource_arn")}
    node_kind, node_key, arn = aws_edr._identity_to_det_keys(ident)
    fid = f"rt:{rule.id}:{e.get('id') or aws_edr._mk_id('owned-sensor', rule.id, e.get('instance_id'), e.get('hostname'), e.get('first_seen'))}"
    proc, conn = _proc(e), _conn(e)
    return aws_cdr.NormalizedDetection(
        id=fid, source="owned-sensor", type="runtime:" + rule.signal, title=rule.title,
        severity=sev, band=rule.band, node_kind=node_kind, node_key=node_key,
        resource_arn=arn, first_seen=e.get("first_seen"),
        evidence=aws_edr._wrap_identity({
            "rule_id": rule.id, "signal": rule.signal, "event_type": e.get("type"),
            "process": {k: proc.get(k) for k in ("name", "pid", "cmdline", "ppid") if proc.get(k) is not None},
            "connection": {k: conn.get(k) for k in ("raddr", "rport", "direction") if conn.get(k) is not None},
            "path": e.get("path"),
        }, ident))


def run(events) -> List[aws_cdr.NormalizedDetection]:
    """Evaluate the rule pack over a raw owned-sensor telemetry batch → one detection per
    matched rule. A malformed event is skipped, never fatal. Sample events ([SAMPLE]) are
    dropped (same hygiene as the normalizers)."""
    raw = events if isinstance(events, list) else [events]
    out: List[aws_cdr.NormalizedDetection] = []
    for e in raw:
        if not isinstance(e, dict):
            continue
        p = _proc(e)
        if aws_cdr._is_sample(e.get("title"), p.get("name"), p.get("cmdline")):
            continue
        try:
            for rule in RULES:
                if rule.match(e):
                    out.append(_detection(e, rule))
        except Exception:
            continue
    return out
