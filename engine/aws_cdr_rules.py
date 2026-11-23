#!/usr/bin/env python3
"""aws_cdr_rules.py — the CloudTrail control-plane DETECTION RULE PACK.

Depth over the four coarse signals ``aws_cdr.detect_cloudtrail_signals`` lit (root-usage /
tamper / credential-creation / denied). This is a broad, ATT&CK-mapped behavioral rule
library over CloudTrail *management* events — the deepest telemetry MonitorCloud can mine
agentlessly, read-only — covering the techniques a cloud intrusion actually leaves in the
control plane: IAM privilege escalation, persistence (backdoor keys / login profiles / trust
policies), defense evasion (logging + GuardDuty tamper), credential access (Secrets Manager /
SSM Parameter reads), exfiltration (snapshot/AMI share-out, S3 public exposure), impact (KMS
key deletion, datastore destruction), initial access (console login without MFA), and
windowed bursts (secret-access, access-denied enumeration, discovery sweeps).

Each rule emits a precise ``cloudtrail:<signal>`` NormalizedDetection that flows UNCHANGED
through ``aws_cdr.compute_detection_verdicts`` (reachability-ranked into an incident) and is
ATT&CK-labelled by ``aws_cdr_incident`` via ``mitre/cdr_attack_map.json`` — the new signals
are registered there, so this module carries NO technique ids of its own and stays pure data
+ matchers. PURE: dicts in, NormalizedDetection list out. No I/O, no boto3, no graph mutation.

This COMPLEMENTS (does not replace) the behavioral UEBA lane (``aws_ueba``, which baselines a
window) and the single-event ``normalize_cloudtrail_anomaly`` (kept for back-compat): this is
the signature/rule lane.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from engine.aws_cdr import NormalizedDetection


# ── event field helpers (defensive over the mixed-case CloudTrail wire) ──────────
def _name(ev: dict) -> str:
    return (ev.get("eventName") or ev.get("EventName") or "").strip()


def _params(ev: dict) -> dict:
    p = ev.get("requestParameters") or ev.get("RequestParameters") or {}
    return p if isinstance(p, dict) else {}


def _err(ev: dict) -> str:
    return (ev.get("errorCode") or ev.get("ErrorCode") or "").lower()


def _actor(ev: dict) -> Tuple[Optional[str], Optional[str]]:
    """(node_kind, resource_arn) for the acting principal — the same binding
    ``normalize_cloudtrail_anomaly`` uses, so a rule detection resolves onto the real
    IAM principal node when the ARN is present."""
    ui = ev.get("userIdentity") or {}
    arn = ui.get("arn") or ((ui.get("sessionContext") or {})
                            .get("sessionIssuer") or {}).get("arn")
    kind = "IAMPrincipal" if (arn or "").startswith("arn:") else None
    return kind, (arn if kind else None)


def _is_root(ev: dict) -> bool:
    return ((ev.get("userIdentity") or {}).get("type") or "") == "Root"


def _blob(ev: dict) -> str:
    """A lowercased flat string of the event name + request params for cheap substring
    checks (e.g. an admin policy ARN, a share-with-all flag) without per-rule JSON walking."""
    import json
    try:
        return (_name(ev) + " " + json.dumps(_params(ev), default=str)).lower()
    except Exception:
        return _name(ev).lower()


# ── single-event rules ───────────────────────────────────────────────────────────
@dataclass(frozen=True)
class CloudTrailRule:
    id: str
    signal: str                 # a key in mitre/cdr_attack_map.json:cloudtrail_signal
    title: str
    severity: float
    band: str
    match: Callable[[dict], bool]


def _ev_in(names):
    low = {n.lower() for n in names}
    return lambda ev: _name(ev).lower() in low


def _admin_attach(ev: dict) -> bool:
    if _name(ev).lower() not in ("attachuserpolicy", "attachrolepolicy", "attachgrouppolicy"):
        return False
    pol = str(_params(ev).get("policyArn") or "").lower()
    return "administratoraccess" in pol or pol.endswith(":policy/administrator") or "/admin" in pol


def _share_all(ev: dict) -> bool:
    nm = _name(ev).lower()
    if nm not in ("modifysnapshotattribute", "modifyimageattribute", "modifydbsnapshotattribute",
                  "modifydbclustersnapshotattribute"):
        return False
    b = _blob(ev)
    # cross-account or public share: "group":"all" (EC2) or a foreign account in the add set,
    # or restore "all" (RDS). A broad but precise read of the share-out shapes.
    return '"all"' in b or "'all'" in b or "restore" in b and "all" in b or "add" in b and "userid" in b


def _s3_public(ev: dict) -> bool:
    nm = _name(ev).lower()
    if nm in ("deletepublicaccessblock", "deleteaccountpublicaccessblock"):
        return True
    if nm in ("putpublicaccessblock", "putaccountpublicaccessblock"):
        b = _blob(ev)
        return "false" in b                      # disabling a block flag
    if nm in ("putbucketpolicy", "putbucketacl"):
        b = _blob(ev)
        return "allusers" in b or '"*"' in b or "'*'" in b or "authenticatedusers" in b
    return False


def _console_no_mfa(ev: dict) -> bool:
    if _name(ev).lower() != "consolelogin":
        return False
    aed = ev.get("additionalEventData") or ev.get("AdditionalEventData") or {}
    mfa = str(aed.get("MFAUsed") or aed.get("mfaUsed") or "").lower()
    resp = str((ev.get("responseElements") or {}).get("ConsoleLogin") or "").lower()
    return mfa == "no" and resp != "failure" and not _is_root(ev)


RULES: List[CloudTrailRule] = [
    # ── privilege escalation ──
    CloudTrailRule("iam-admin-attach", "iam-privesc",
                   "IAM admin policy attached to a principal", 9.0, "Critical", _admin_attach),
    CloudTrailRule("iam-inline-policy", "iam-privesc",
                   "Inline IAM policy written to a principal", 6.5, "Medium",
                   _ev_in(("PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"))),
    CloudTrailRule("iam-policy-version", "iam-privesc",
                   "New default policy version created", 6.5, "Medium",
                   _ev_in(("CreatePolicyVersion", "SetDefaultPolicyVersion"))),
    CloudTrailRule("iam-add-to-group", "iam-privesc",
                   "Principal added to an IAM group", 5.0, "Medium", _ev_in(("AddUserToGroup",))),
    # ── persistence ──
    CloudTrailRule("iam-access-key", "iam-persistence",
                   "New IAM access key minted", 7.0, "High", _ev_in(("CreateAccessKey",))),
    CloudTrailRule("iam-login-profile", "iam-persistence",
                   "Console login profile created/changed", 7.0, "High",
                   _ev_in(("CreateLoginProfile", "UpdateLoginProfile"))),
    CloudTrailRule("iam-create-user", "iam-persistence",
                   "New IAM user created", 5.5, "Medium", _ev_in(("CreateUser",))),
    CloudTrailRule("iam-trust-policy", "trust-policy-backdoor",
                   "Role trust policy modified (assume-role backdoor)", 8.0, "High",
                   _ev_in(("UpdateAssumeRolePolicy",))),
    # ── defense evasion ──
    CloudTrailRule("ct-logging-tamper", "logging-tamper",
                   "CloudTrail logging stopped or deleted", 8.5, "High",
                   _ev_in(("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"))),
    CloudTrailRule("flowlog-delete", "logging-tamper",
                   "VPC flow logs deleted", 7.0, "High", _ev_in(("DeleteFlowLogs",))),
    CloudTrailRule("config-tamper", "logging-tamper",
                   "AWS Config recording stopped/deleted", 7.5, "High",
                   _ev_in(("StopConfigurationRecorder", "DeleteConfigurationRecorder",
                           "DeleteDeliveryChannel"))),
    CloudTrailRule("guardduty-tamper", "guardduty-tamper",
                   "GuardDuty / Security Hub disabled", 8.5, "High",
                   _ev_in(("DeleteDetector", "StopMonitoringMembers", "DisableSecurityHub",
                           "UpdateDetector", "DisassociateFromMasterAccount"))),
    # ── credential access ──
    CloudTrailRule("secrets-read", "secrets-access",
                   "Secret / parameter value read", 4.0, "Medium",
                   _ev_in(("GetSecretValue", "GetParameter", "GetParameters",
                           "GetParametersByPath", "BatchGetSecretValue"))),
    CloudTrailRule("password-data", "secrets-access",
                   "Windows instance password retrieved", 5.0, "Medium",
                   _ev_in(("GetPasswordData",))),
    # ── exfiltration ──
    CloudTrailRule("snapshot-share", "snapshot-exfil",
                   "Snapshot / image shared out (exfiltration)", 8.0, "High", _share_all),
    CloudTrailRule("s3-public", "s3-public-exposure",
                   "S3 bucket exposed publicly", 7.5, "High", _s3_public),
    # ── impact ──
    CloudTrailRule("kms-impact", "kms-impact",
                   "KMS key scheduled for deletion / disabled", 8.0, "High",
                   _ev_in(("ScheduleKeyDeletion", "DisableKey"))),
    CloudTrailRule("resource-destruction", "resource-destruction",
                   "Datastore destroyed", 7.5, "High",
                   _ev_in(("DeleteDBInstance", "DeleteDBCluster", "DeleteTable",
                           "DeleteBucket", "DeleteFileSystem"))),
    # ── initial access ──
    CloudTrailRule("console-no-mfa", "console-no-mfa",
                   "Console login without MFA", 6.0, "Medium", _console_no_mfa),
    # ── baseline signals kept precise (root use / denied) ──
    CloudTrailRule("root-usage", "root-usage",
                   "Root account used for an action", 7.0, "High", _is_root),
    CloudTrailRule("access-denied", "unauthorized-denied",
                   "Denied sensitive action", 3.5, "Low",
                   lambda ev: any(mk in _err(ev) for mk in ("accessdenied", "unauthorized"))),
]


# ── windowed aggregate rules (per acting principal, over the whole batch) ────────
@dataclass(frozen=True)
class AggregateRule:
    id: str
    signal: str
    title: str
    severity: float
    band: str
    counts: Callable[[dict], bool]     # does this event count toward the aggregate?
    threshold: int


_SECRET_READS = {"getsecretvalue", "getparameter", "getparameters", "getparametersbypath",
                 "batchgetsecretvalue"}


def _is_recon(ev: dict) -> bool:
    nm = _name(ev).lower()
    return nm.startswith(("describe", "list", "get")) and not nm.startswith("getsecret")


AGGREGATE_RULES: List[AggregateRule] = [
    AggregateRule("secrets-burst", "secrets-access",
                  "Secret-access burst (mass credential harvesting)", 8.0, "High",
                  lambda ev: _name(ev).lower() in _SECRET_READS, 5),
    AggregateRule("denied-burst", "access-denied-burst",
                  "Access-denied enumeration burst", 6.0, "Medium",
                  lambda ev: any(mk in _err(ev) for mk in ("accessdenied", "unauthorized")), 5),
    AggregateRule("discovery-burst", "discovery-burst",
                  "Discovery / reconnaissance sweep", 5.5, "Medium", _is_recon, 20),
]


# ── runner ───────────────────────────────────────────────────────────────────────
def _event_id(ev: dict) -> str:
    return str(ev.get("eventID") or ev.get("EventId") or ev.get("eventTime") or _name(ev) or "ct")


def _detection(ev: dict, *, det_id: str, signal: str, title: str,
               severity: float, band: str, rule_id: str,
               count: Optional[int] = None) -> NormalizedDetection:
    kind, arn = _actor(ev)
    evidence = {"event_name": _name(ev), "rule_id": rule_id,
                "source_ip": ev.get("sourceIPAddress"),
                "region": ev.get("awsRegion"),
                "error_code": ev.get("errorCode")}
    if count is not None:
        evidence["event_count"] = count
    return NormalizedDetection(
        id=det_id, source="cloudtrail", type="cloudtrail:" + signal, title=title,
        severity=severity, band=band, node_kind=kind, node_key=None,
        resource_arn=arn, first_seen=ev.get("eventTime") or ev.get("EventTime"),
        evidence=evidence)


def run(events) -> List[NormalizedDetection]:
    """Run the full rule pack over a CloudTrail management-event batch → one precise
    detection per matched single-event rule, plus one per triggered per-principal aggregate.
    A malformed event is skipped, never fatal (mirrors the ingest hygiene)."""
    raw = events if isinstance(events, list) else [events]
    out: List[NormalizedDetection] = []
    by_actor: Dict[str, List[dict]] = {}

    for ev in raw:
        if not isinstance(ev, dict):
            continue
        try:
            for rule in RULES:
                if rule.match(ev):
                    out.append(_detection(ev, det_id=f"{_event_id(ev)}:{rule.id}",
                                          signal=rule.signal, title=rule.title,
                                          severity=rule.severity, band=rule.band,
                                          rule_id=rule.id))
            _, arn = _actor(ev)
            by_actor.setdefault(arn or "?", []).append(ev)
        except Exception:
            continue                             # one bad row never sinks the batch

    for actor, evs in by_actor.items():
        for agg in AGGREGATE_RULES:
            hits = [e for e in evs if _safe(agg.counts, e)]
            if len(hits) >= agg.threshold:
                anchor = hits[0]
                out.append(_detection(
                    anchor, det_id=f"agg:{agg.id}:{actor}", signal=agg.signal,
                    title=f"{agg.title} ({len(hits)} events)", severity=agg.severity,
                    band=agg.band, rule_id=agg.id, count=len(hits)))
    return out


def _safe(fn, ev) -> bool:
    try:
        return bool(fn(ev))
    except Exception:
        return False
