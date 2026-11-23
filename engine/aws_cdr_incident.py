#!/usr/bin/env python3
"""aws_cdr_incident.py — bring the CDR plane to detection-and-response parity: take a
ranked incident (the verdict dict from ``aws_cdr.compute_detection_verdicts`` /
``state.list_cdr_detections``) and enrich it with the three things a SOC expects on an
incident and MonitorCloud did not yet produce:

  * **MITRE ATT&CK techniques** — classify the detection (GuardDuty threat-purpose,
    CloudTrail anomaly signal, runtime/malware source, or ASFF title keyword) into a
    category, and each category to ATT&CK technique(s) via ``mitre/cdr_attack_map.json``.
  * **An incident timeline** — the route in (the driving attack path), the detection
    event, the correlated CloudTrail activity on the affected node (when the forensics
    seam supplied events), and the related posture findings — one ordered narrative.
  * **A containment runbook** — advise-only Contain / Eradicate / Recover steps keyed by
    the detection category and the affected resource kind. Generated, NEVER executed:
    this stays inside the read-only charter exactly like ``aws_remediate``.

PURE and boto3-free: dicts in, dicts out. The only cross-module reuse is
``aws_forensics._timeline_row`` (also pure) to format CloudTrail rows so the incident
timeline and the forensics view agree on what one event looks like.
"""
from __future__ import annotations

import json
import os
from typing import Dict, List, Optional

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MAP_PATH = os.path.join(_ROOT, "mitre", "cdr_attack_map.json")
_CACHE: Optional[dict] = None


class CdrMapError(ValueError):
    """A malformed or internally-inconsistent CDR ATT&CK map (fail loud at load)."""


def load_map(path: Optional[str] = None) -> dict:
    """Load + validate the CDR ATT&CK map (cached). Fails loud if a category points at
    an undefined technique or a classifier points at an undefined category — a dangling
    id would silently drop a detection from its technique."""
    global _CACHE
    if path is None and _CACHE is not None:
        return _CACHE
    with open(path or _MAP_PATH, encoding="utf-8") as fh:
        m = json.load(fh)
    techs = m.get("techniques") or {}
    cats = m.get("categories") or {}
    tactic_ids = {t["id"] for t in m.get("tactics", [])}
    if not techs or not cats or not tactic_ids:
        raise CdrMapError("cdr map: empty techniques, categories or tactics")
    for tid, t in techs.items():
        for ta in t.get("tactics", []):
            if ta not in tactic_ids:
                raise CdrMapError(f"technique {tid} references unknown tactic {ta}")
    for cat, spec in cats.items():
        for tid in spec.get("techniques", []):
            if tid not in techs:
                raise CdrMapError(f"category {cat} references unknown technique {tid}")
    for classifier in ("guardduty_threatpurpose", "cloudtrail_signal", "ueba_type", "source_default", "title_keyword", "runtime_signal", "netlog_class"):
        for key, cat in (m.get(classifier) or {}).items():
            if cat not in cats:
                raise CdrMapError(f"{classifier}[{key}] references unknown category {cat}")
    for key, rule in (m.get("audit_rule") or {}).items():
        if key.startswith("_"):
            continue
        if rule.get("category") not in cats:
            raise CdrMapError(f"audit_rule[{key}] references unknown category "
                              f"{rule.get('category')}")
        if not rule.get("techniques"):
            raise CdrMapError(f"audit_rule[{key}] names no technique")
        for tid in rule["techniques"]:
            if tid not in techs:
                raise CdrMapError(f"audit_rule[{key}] references unknown technique {tid}")
    if path is None:
        _CACHE = m
    return m


# ── classification ───────────────────────────────────────────────────────────
# CloudTrail signals have a precedence: a tamper beats a credential mint beats root use.
_CT_SIGNAL_PRIORITY = ("security-tooling-tamper", "credential-creation", "root-usage", "unauthorized-denied")


def classify_detection(*, type_: str = "", source: str = "", title: str = "",
                       signals: Optional[List[str]] = None, m: Optional[dict] = None) -> str:
    """Classify a detection to a category. Order: GuardDuty threat-purpose → CloudTrail
    signal → title keyword → source default → ``uncategorized`` (never dropped)."""
    m = m or load_map()
    t, src = type_ or "", (source or "").lower()

    if src == "guardduty" and ":" in t:
        cat = m["guardduty_threatpurpose"].get(t.split(":", 1)[0])
        if cat:
            return cat

    if src == "ueba" and t.startswith("ueba:"):
        cat = (m.get("ueba_type") or {}).get(t[len("ueba:"):])
        if cat:
            return cat

    # MonitorCloud's OWN eBPF-sensor runtime rule pack emits type "runtime:<signal>".
    if src == "owned-sensor" and t.startswith("runtime:"):
        cat = (m.get("runtime_signal") or {}).get(t[len("runtime:"):])
        if cat:
            return cat

    # Firewall / proxy logs (engine/cnapp_netlog, P7.4) emit type "<source>:<class>:<kind>",
    # and the class decides: a vendor's signature name is no keyword to guess from.
    if src in ("fortigate", "panos", "squid") and t.startswith(src + ":"):
        cat = (m.get("netlog_class") or {}).get(t.split(":")[1] if t.count(":") >= 2 else "")
        if cat:
            return cat

    sigs = list(signals) if signals else []
    if not sigs and src == "cloudtrail" and t.startswith("cloudtrail:"):
        sigs = [s.strip() for s in t[len("cloudtrail:"):].split(",") if s.strip()]
    if sigs:
        for s in _CT_SIGNAL_PRIORITY:
            if s in sigs and s in m["cloudtrail_signal"]:
                return m["cloudtrail_signal"][s]
        for s in sigs:
            if s in m["cloudtrail_signal"]:
                return m["cloudtrail_signal"][s]

    # The cloud audit-log rule packs (azure_cdr_rules, gcp_cdr_rules) name each rule in the
    # detection type ("<source>:<rule id>"), and the map names its category.
    rule = (m.get("audit_rule") or {}).get(t)
    if isinstance(rule, dict):
        return rule["category"]

    low = (title or "").lower()
    for kw, cat in m["title_keyword"].items():
        if kw in low:
            return cat

    cat = m["source_default"].get(src)
    return cat or "uncategorized"


def attack_for(category: str, m: Optional[dict] = None) -> List[dict]:
    """The ATT&CK technique rows for a category: ``[{technique_id, technique_name,
    tactic_id, tactic_name}]`` (primary tactic for display)."""
    m = m or load_map()
    spec = m["categories"].get(category) or m["categories"]["uncategorized"]
    techs, tacs = m["techniques"], {t["id"]: t["name"] for t in m["tactics"]}
    out: List[dict] = []
    for tid in spec.get("techniques", []):
        t = techs.get(tid)
        if not t:
            continue
        primary = t["tactics"][0] if t.get("tactics") else None
        out.append({"technique_id": tid, "technique_name": t["name"],
                    "tactic_id": primary, "tactic_name": tacs.get(primary) if primary else None})
    return out


def attack_for_detection(type_: str, category: str, m: Optional[dict] = None) -> List[dict]:
    """The ATT&CK rows for one detection: the rule's own techniques where the map names
    them (the audit-log rule packs), else its category's."""
    m = m or load_map()
    rule = (m.get("audit_rule") or {}).get(type_ or "")
    if not isinstance(rule, dict):
        return attack_for(category, m)
    techs, tacs = m["techniques"], {t["id"]: t["name"] for t in m["tactics"]}
    out: List[dict] = []
    for tid in rule["techniques"]:
        t = techs[tid]
        primary = t["tactics"][0] if t.get("tactics") else None
        out.append({"technique_id": tid, "technique_name": t["name"],
                    "tactic_id": primary, "tactic_name": tacs.get(primary) if primary else None})
    return out


# ── timeline ─────────────────────────────────────────────────────────────────
def _tail(s) -> str:
    s = str(s or "")
    return s.split("/")[-1].split(":")[-1] or s


def _path_nodes(driving_path) -> List[dict]:
    if not driving_path:
        return []
    parts = [p.strip() for p in str(driving_path).split("->") if p.strip()]
    return [{"node": p, "label": _tail(p)} for p in parts]


def _related_findings(catalog: Optional[List[dict]], node_id: Optional[str]) -> List[str]:
    """check_ids of posture findings that concern this node (loose tail match — mirrors
    aws_forensics._affects, since ``affected`` labels are names, not node ids)."""
    if not catalog or not node_id:
        return []
    tail = _tail(node_id)
    out: List[str] = []
    for e in catalog:
        for a in e.get("affected", []):
            if node_id == str(a) or (tail and tail in str(a)):
                cid = e.get("check_id")
                if cid and cid not in out:
                    out.append(cid)
                break
    return sorted(out)


def build_incident_timeline(incident: dict, *, graph_dict: Optional[dict] = None,
                            catalog: Optional[List[dict]] = None,
                            trail_events: Optional[List[dict]] = None) -> dict:
    """The incident narrative: the route in (driving path), the detection event, the
    correlated CloudTrail activity on the node (when the forensics seam supplied it),
    and the related posture findings. ``graph_dict`` is accepted for parity with the
    forensics builder; path context already lives on the incident's ``driving_path``."""
    activity: List[dict] = []
    if trail_events:
        from engine import aws_forensics                       # pure helper; no boto3
        activity = [aws_forensics._timeline_row(ev) for ev in trail_events]
        activity.sort(key=lambda r: (r.get("time") is None, r.get("time") or ""))
    return {
        "path": _path_nodes(incident.get("driving_path")),
        "detection": {
            "time": incident.get("first_seen") or incident.get("first_seen_epoch"),
            "title": incident.get("title") or incident.get("type"),
            "source": incident.get("source"),
            "band": incident.get("priority_band") or incident.get("band"),
            "node": incident.get("node_id"),
            "node_label": _tail(incident.get("node_id")),
        },
        "activity": activity,
        "findings": _related_findings(catalog, incident.get("node_id")),
        "reaches_crown": bool(incident.get("reaches_crown") or incident.get("hits_crown_node")),
        "from_internet": bool(incident.get("reachable_from_internet")),
    }


# ── containment runbook (advise-only) ────────────────────────────────────────
def _kind_group(kind: str) -> str:
    k = (kind or "").lower()
    if "ec2" in k or "instance" in k:
        return "ec2"
    if "iam" in k or "principal" in k or "role" in k or "user" in k:
        return "iam"
    if "s3" in k or "bucket" in k:
        return "s3"
    if "lambda" in k or "function" in k:
        return "lambda"
    if any(x in k for x in ("dynamodb", "rds", "aurora", "redshift", "documentdb", "table", "database", "datastore")):
        return "data"
    return "default"


# step = (action, detail-template, cli-template-or-None). {t} = node tail.
_KIND_STEPS: Dict[str, Dict[str, list]] = {
    "ec2": {
        "contain": [
            ("Isolate the instance", "Move {t} to a quarantine security group that denies all ingress and egress, so it can be investigated without talking to the attacker or spreading.",
             "aws ec2 modify-instance-attribute --instance-id {t} --groups <quarantine-sg-id>"),
            ("Deregister from load balancers", "Remove {t} from any target groups and load balancers so live traffic stops reaching it.", None),
        ],
        "eradicate": [
            ("Snapshot for forensics", "Snapshot each EBS volume on {t} before changing anything, to preserve evidence.",
             "aws ec2 create-snapshot --volume-id <vol-id> --description \"forensic {t}\""),
            ("Revoke the instance role session", "If {t} has an instance profile, freeze that role or rotate it so stolen temporary credentials stop working.", None),
            ("Terminate and replace", "Terminate the compromised instance rather than cleaning it in place.",
             "aws ec2 terminate-instances --instance-ids {t}"),
        ],
        "recover": [
            ("Redeploy from source", "Bring the workload back from your pipeline or a known-good image, never from the compromised disk.", None),
            ("Re-scan", "Run a MonitorCloud scan to confirm the replacement is clean and no longer on an attack path.", None),
        ],
    },
    "iam": {
        "contain": [
            ("Freeze the principal", "Attach an explicit deny-all inline policy to {t} to freeze it immediately while you investigate.",
             "aws iam put-role-policy --role-name {t} --policy-name EmergencyQuarantine --policy-document '{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\"}]}'"),
            ("Revoke active sessions", "Invalidate temporary credentials issued to {t} before now (an AWSRevokeOlderSessions-style policy).", None),
        ],
        "eradicate": [
            ("Deactivate exposed keys", "Deactivate, then delete, any access key the detection names for {t}.",
             "aws iam update-access-key --user-name {t} --access-key-id <AKIA...> --status Inactive"),
            ("Remove unauthorized policies", "Detach any policy the attacker attached and delete any inline policy they created on {t}.", None),
        ],
        "recover": [
            ("Rotate credentials", "Issue fresh credentials for the legitimate owner of {t} and store them in Secrets Manager.", None),
            ("Re-grant least privilege", "Replace the quarantine policy with a least-privilege policy from MonitorCloud's right-sizing output.", None),
        ],
    },
    "s3": {
        "contain": [
            ("Block public access", "Enable S3 Block Public Access on {t} to cut any public exposure immediately.",
             "aws s3api put-public-access-block --bucket {t} --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"),
            ("Remove the open policy", "Delete or tighten any bucket policy or ACL that grants access beyond the intended principals.", None),
        ],
        "eradicate": [
            ("Review access", "Use S3 server access logs and CloudTrail data events to see what was read from or written to {t}.", None),
            ("Remove planted objects", "Delete any objects the attacker planted and review the rest for tampering.", None),
        ],
        "recover": [
            ("Enable protections", "Turn on default encryption, versioning and access logging on {t}.", None),
            ("Re-scan", "Confirm {t} is no longer internet-exposed on the MonitorCloud graph.", None),
        ],
    },
    "lambda": {
        "contain": [
            ("Disable the function", "Set reserved concurrency to 0 on {t} so it stops executing.",
             "aws lambda put-function-concurrency --function-name {t} --reserved-concurrent-executions 0"),
            ("Remove public invoke", "Delete any resource-policy statement that lets an unexpected principal invoke {t}.", None),
        ],
        "eradicate": [
            ("Inspect code and layers", "Review {t}'s deployment package and layers for added or tampered code.", None),
            ("Rotate function secrets", "Rotate any credentials in {t}'s environment variables or referenced secrets.", None),
        ],
        "recover": [
            ("Redeploy from source", "Redeploy {t} from your pipeline and restore its concurrency.", None),
        ],
    },
    "data": {
        "contain": [
            ("Restrict access", "Tighten the security group and resource policy on {t} to the minimum principals and networks.", None),
        ],
        "eradicate": [
            ("Rotate database credentials", "Rotate the credentials used to reach {t} and review recent queries for abuse.", None),
        ],
        "recover": [
            ("Restore if tampered", "If data was altered, restore {t} from a point-in-time backup, and enable encryption and audit logging.", None),
        ],
    },
    "default": {
        "contain": [
            ("Restrict access to the resource", "Limit network and IAM access to {t} to the minimum needed while you investigate.", None),
        ],
        "eradicate": [
            ("Remove the foothold", "Identify and remove whatever the detection reported on {t}, preserving evidence first.", None),
        ],
        "recover": [
            ("Restore and re-scan", "Return {t} to a known-good state and re-scan to confirm it is no longer on an attack path.", None),
        ],
    },
}

# category-specific eradicate step appended to the kind steps
_CAT_ERADICATE: Dict[str, tuple] = {
    "cryptomining": ("Kill the miner and check persistence", "Stop the mining process and check for persistence (cron, systemd units, startup scripts) and lateral spread before trusting the host.", None),
    "defense-evasion": ("Re-enable the disabled control", "Turn the tampered control (CloudTrail, GuardDuty, flow logs or a bucket policy) back on and review what happened while it was off.", None),
    "exfiltration": ("Trace what left", "Use CloudTrail data events to identify what data moved and where, then revoke that trust and notify the data owner.", None),
    "persistence": ("Remove the planted persistence", "Delete the user, access key, login profile or policy the attacker created, and audit for others.", None),
    "credential-access": ("Rotate everything the principal could reach", "Assume the exposed credentials were used; rotate secrets the principal could read and review their recent actions.", None),
    "impact": ("Assess and restore", "Determine what was destroyed or encrypted and restore from backups; isolate the blast radius first.", None),
}


def _fmt(steps: list, tail: str) -> List[dict]:
    # literal {t} substitution (NOT str.format — a CLI template may contain a JSON policy
    # document whose own braces would be parsed as format fields).
    out = []
    for action, detail, cli in steps:
        out.append({"action": action, "detail": detail.replace("{t}", tail),
                    "cli": cli.replace("{t}", tail) if cli else None})
    return out


def containment_runbook(incident: dict, m: Optional[dict] = None) -> dict:
    """Advise-only Contain / Eradicate / Recover runbook for an incident, keyed by the
    detection category and the affected resource kind. Generated, never executed."""
    m = m or load_map()
    cat = classify_detection(type_=incident.get("type", ""), source=incident.get("source", ""),
                             title=incident.get("title", ""), m=m)
    kind = incident.get("node_kind") or "Resource"
    tail = _tail(incident.get("node_id"))
    base = _KIND_STEPS.get(_kind_group(kind), _KIND_STEPS["default"])
    eradicate = list(base["eradicate"])
    if cat in _CAT_ERADICATE:
        eradicate = eradicate + [_CAT_ERADICATE[cat]]
    phases = [
        {"phase": "Contain", "goal": "Cut the attacker's access and stop the activity.", "steps": _fmt(base["contain"], tail)},
        {"phase": "Eradicate", "goal": "Remove the foothold and its cause.", "steps": _fmt(eradicate, tail)},
        {"phase": "Recover", "goal": "Restore a known-good state and watch for recurrence.", "steps": _fmt(base["recover"], tail)},
    ]
    return {
        "category": cat, "node": incident.get("node_id"), "node_kind": kind,
        "phases": phases,
        "note": "MonitorCloud generates this runbook as guidance. It is read-only and executes nothing — run each step after confirming it fits your environment.",
    }


# ── public enrichment ────────────────────────────────────────────────────────
def enrich_incident(incident: dict, *, graph_dict: Optional[dict] = None,
                    catalog: Optional[List[dict]] = None,
                    trail_events: Optional[List[dict]] = None,
                    m: Optional[dict] = None) -> dict:
    """Full incident detail: the row + category + ATT&CK techniques + timeline +
    containment runbook. ``trail_events`` (from the forensics seam) enriches the
    timeline's activity lane in live mode; without it the narrative is still complete
    (route in + detection + findings)."""
    m = m or load_map()
    cat = classify_detection(type_=incident.get("type", ""), source=incident.get("source", ""),
                             title=incident.get("title", ""), m=m)
    return {
        **incident,
        "category": cat,
        "category_label": m["categories"].get(cat, {}).get("label", cat),
        "attack": attack_for_detection(incident.get("type", ""), cat, m),
        "timeline": build_incident_timeline(incident, graph_dict=graph_dict, catalog=catalog, trail_events=trail_events),
        "containment": containment_runbook(incident, m=m),
    }


def attach_attack(incidents: List[dict], m: Optional[dict] = None) -> List[dict]:
    """Cheap list enrichment: category + ATT&CK techniques per row, no timeline/runbook
    (those are on-demand). Used to label the incident list."""
    m = m or load_map()
    out: List[dict] = []
    for inc in incidents:
        cat = classify_detection(type_=inc.get("type", ""), source=inc.get("source", ""),
                                 title=inc.get("title", ""), m=m)
        out.append({**inc, "category": cat,
                    "category_label": m["categories"].get(cat, {}).get("label", cat),
                    "attack": attack_for_detection(inc.get("type", ""), cat, m)})
    return out
