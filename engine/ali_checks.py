"""Alibaba Cloud checks, first slice: what the RAM reads of ``engine/ali_inventory``
establish.

* ``ALI-IAM-01``: a RAM user who can sign in to the console has no MFA device bound.
* ``ALI-IAM-02``: an active AccessKey pair is older than 90 days.

Field names are the RAM API's (version 2015-05-01), as the ``alibabacloud_ram20150501`` SDK
models (1.5.0) carry them: a user's ``UserName``; a logon profile's ``MFABindRequired``
("Indicates whether the user must bind a multi-factor authentication device"); an MFA
device's ``SerialNumber`` and ``Type`` (VMFA or U2F); an AccessKey pair's ``AccessKeyId``,
``Status`` ("Valid values: Active and Inactive") and ``CreateDate`` (UTC).

What decides ALI-IAM-01 is RAM's own answer: GetLoginProfile says whether the user has a
console logon, and GetUserMFAInfo says whether a device is bound. A user RAM reports no
device for FAILs even when ``MFABindRequired`` is set, because until a device is bound the
password alone signs in. Only the VMFA and U2F devices this API reports are seen.

NEVER A FALSE CLEAN. A read that did not complete leaves its check NOT EVALUATED and names
the refused RAM action. A field the record does not state is a WARN, never a PASS. An age
is judged against the scan's own time; a snapshot with none leaves it unjudged.

No CIS Alibaba Cloud recommendation is cited: the benchmark mapping was not read.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from engine import aws_checkdef as D
from engine import aws_perm_ledger, cnapp_finding
from engine.ali_inventory import READS, Snapshot, user_arn

SECTION = "ALI-IAM"
#: An AccessKey pair older than this many days fails ALI-IAM-02.
KEY_MAX_AGE_DAYS = 90
_MFA = {"PCI-DSS": "8.3.1", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2(1)"}
_ROTATION = {"PCI-DSS": "8.3.9", "HIPAA": "164.308(a)(5)", "SOC2": "CC6.1", "NIST": "IA-5"}


def _perm(read: str, why: str) -> D.Perm:
    return D.Perm(READS[read].permission, why, provider="alibaba")


DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="ALI-IAM-01", section=SECTION, severity="HIGH", compliance=_MFA,
        remediation="aliyun ram UpdateLoginProfile --UserName <USER_NAME> --MFABindRequired "
                    "true  # the user must then bind an MFA device at the next logon; or "
                    "aliyun ram DeleteLoginProfile --UserName <USER_NAME> if they do not "
                    "need the console",
        risk="A RAM user who can sign in to the Alibaba Cloud console with a password has "
             "no multi-factor authentication device bound. A password alone is enough to "
             "reach the console with every permission the user's policies grant. Phishing, "
             "password reuse from another breach, or guessing is then the whole attack: "
             "there is no second factor for it to fail on.",
        impact="A stolen or guessed password is enough to act as the user in the console.",
        steps=("Require an MFA device for the user (UpdateLoginProfile with "
               "MFABindRequired true) and have them bind one, or remove their console "
               "logon (DeleteLoginProfile) if they only call APIs.",
               "Confirm the device is bound: aliyun ram GetUserMFAInfo --UserName "
               "<USER_NAME> returns it.",
               "Re-scan and confirm ALI-IAM-01 passes."),
        permissions=(_perm("users", "list the account's RAM users, the identities whose "
                                    "console logon is judged"),
                     _perm("login_profiles", "read whether each user has a console logon; "
                                             "without it no user's MFA can be judged"),
                     _perm("mfa_devices", "read whether a console user has an MFA device "
                                          "bound; without it the check is not evaluated")),
        provider="alibaba"),
    D.CheckDef(
        id="ALI-IAM-02", section=SECTION, severity="MEDIUM", compliance=_ROTATION,
        remediation="aliyun ram UpdateAccessKey --UserName <USER_NAME> --UserAccessKeyId "
                    "<ACCESS_KEY_ID> --Status Inactive  # after creating and switching to a "
                    "new key; then aliyun ram DeleteAccessKey --UserName <USER_NAME> "
                    "--UserAccessKeyId <ACCESS_KEY_ID>",
        risk=f"An active AccessKey pair is older than {KEY_MAX_AGE_DAYS} days. A key that "
             f"is never rotated has had longer to be copied from a laptop, a CI variable or "
             f"a backup, and a copy keeps working until the key is disabled or deleted. An "
             f"AccessKey pair signs API requests directly, so no console logon and no MFA "
             f"stands in the way.",
        impact="A copied key keeps working for as long as the key stays active.",
        steps=("Create a new AccessKey pair for the user and switch the tools that use it.",
               "Disable the old pair (UpdateAccessKey with Status Inactive), confirm "
               "nothing breaks, then delete it (DeleteAccessKey).",
               "Re-scan and confirm ALI-IAM-02 passes."),
        permissions=(_perm("users", "list the account's RAM users, to find each user's "
                                    "AccessKey pairs"),
                     _perm("access_keys", "list each user's AccessKey pairs and when each "
                                          "was created; without it no key's age is known")),
        provider="alibaba"),
)}
D.register(*DEFS.values())

#: check -> the reads it needs, in order.
NEEDS: Dict[str, Tuple[str, ...]] = {
    "ALI-IAM-01": ("users", "login_profiles", "mfa_devices"),
    "ALI-IAM-02": ("users", "access_keys")}

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class AliResult:
    """Shaped like the AWS scanner's ``Result``."""
    status: str
    check_id: str
    section: str
    resource: str
    message: str
    severity: str = ""
    compliance: Mapping = field(default_factory=dict)
    remediation_cmd: str = ""


def _result(status: str, cid: str, resource: str, message: str) -> AliResult:
    d = DEFS[cid]
    if status == "FAIL":
        return AliResult(status, cid, d.section, resource, message, d.severity,
                         dict(d.compliance), d.remediation)
    if status == "WARN":
        return AliResult(status, cid, d.section, resource, message, "LOW",
                         dict(d.compliance))
    return AliResult(status, cid, d.section, resource, message, "",
                     dict(d.compliance) if status == "PASS" else {})


@dataclass
class AliScan:
    """A run Alibaba Cloud scan, in the shape ``hub/cnapp_service.serialize_scanner`` reads.
    ``account`` is the scope uid. No graph and no attack paths in this slice."""
    account: str
    region: str
    results: List[AliResult]
    _coverage: aws_perm_ledger.CoverageManifest
    snapshot: Snapshot
    graph: object = None
    attack_paths: Tuple = ()
    choke_points: Tuple = ()

    @property
    def caveats(self) -> List[str]:
        return list(self.snapshot.caveats) if self.snapshot is not None else []

    def _build_finding_catalog(self) -> List[dict]:
        seen: Dict[str, dict] = {}
        for r in self.results:
            if r.status not in ("FAIL", "WARN"):
                continue
            e = seen.get(r.check_id)
            if e is None:
                d = DEFS[r.check_id]
                e = seen[r.check_id] = {
                    "check_id": r.check_id, "section": r.section, "severity": r.severity,
                    "status": r.status, "compliance": dict(d.compliance),
                    "remediation_cmd": d.remediation, **d.as_detail(),
                    "affected": [], "count": 0, "distinct": 0}
            e["count"] += 1
            if (r.status == "FAIL" and e["status"] != "FAIL") or (
                    r.status == e["status"]
                    and _SEV_ORDER.get(r.severity, 4) < _SEV_ORDER.get(e["severity"], 4)):
                e["status"], e["severity"] = r.status, r.severity
            if r.resource not in e["affected"]:
                e["distinct"] += 1
                if len(e["affected"]) < 25:
                    e["affected"].append(r.resource)
        evidence = cnapp_finding.evidence_by_check(self.results)
        for cid, e in seen.items():
            e["evidence"] = evidence.get(cid, [])
        return sorted(seen.values(),
                      key=lambda x: (_SEV_ORDER.get(x["severity"], 4), x["check_id"]))


def _when(value) -> Optional[datetime]:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _check_mfa(snap: Snapshot) -> List[Tuple[str, str, str]]:
    devices = {str(r.get("user_name")): r for r in snap.rows.get("mfa_devices", [])}
    rows = []
    for row in snap.rows.get("login_profiles", []):
        who = str(row.get("user_name") or "")
        res = user_arn(snap.account, who)
        if "gap" in row:
            rows.append(("WARN", res, f"not established: {row['gap']} | {who}"))
            continue
        profile = row.get("profile")
        if profile is None:
            rows.append(("PASS", res, f"no console logon profile | {who}"))
            continue
        dev = devices.get(who)
        if dev is None:
            rows.append(("WARN", res, f"not established: the user's MFA device was not "
                                      f"read | {who}"))
        elif "gap" in dev:
            rows.append(("WARN", res, f"not established: {dev['gap']} | {who}"))
        elif dev.get("device") is None:
            required = isinstance(profile, Mapping) and profile.get("MFABindRequired") is True
            tail = (" (the logon profile requires one to be bound at the next logon, and "
                    "until then the password alone signs in)") if required else ""
            rows.append(("FAIL", res, f"can sign in to the console and no MFA device is "
                                      f"bound{tail} | {who}"))
        else:
            kind = str((dev["device"] or {}).get("Type") or "type not stated")
            rows.append(("PASS", res, f"console logon with an MFA device bound ({kind}) | {who}"))
    return rows


def _check_key_age(snap: Snapshot) -> List[Tuple[str, str, str]]:
    now = datetime.fromtimestamp(snap.collected_at, tz=timezone.utc) if snap.collected_at else None
    rows = []
    for row in snap.rows.get("access_keys", []):
        who = str(row.get("user_name") or "")
        if "gap" in row:
            rows.append(("WARN", user_arn(snap.account, who),
                         f"not established: {row['gap']} | {who}"))
            continue
        for key in row.get("items") or ():
            kid = str(key.get("AccessKeyId") or user_arn(snap.account, who))
            status = key.get("Status")
            if status is None:
                rows.append(("WARN", kid, f"not established: the key does not state its "
                                          f"status | {who}"))
                continue
            if str(status) != "Active":
                continue
            created = _when(key.get("CreateDate")) if key.get("CreateDate") else None
            if created is None:
                rows.append(("WARN", kid, f"not established: the key states no creation "
                                          f"time | {who}"))
            elif now is None:
                rows.append(("WARN", kid, f"not established: the scan time is unknown, so "
                                          f"the key's age is not judged | {who}"))
            else:
                days = (now - created).days
                if days > KEY_MAX_AGE_DAYS:
                    rows.append(("FAIL", kid, f"active key is {days} days old "
                                              f"(limit {KEY_MAX_AGE_DAYS}) | {who}"))
                else:
                    rows.append(("PASS", kid, f"active key is {days} days old | {who}"))
    return rows


CHECKS: Dict[str, Callable[[Snapshot], List[Tuple[str, str, str]]]] = {
    "ALI-IAM-01": _check_mfa, "ALI-IAM-02": _check_key_age}

#: check -> what "nothing to judge" says when the reads completed and gave no row.
_EMPTY = {"ALI-IAM-01": "No RAM users in scope",
          "ALI-IAM-02": "No active AccessKey pairs in scope"}


def evaluate(snap: Snapshot, *, environment: str = "international") -> AliScan:
    """Every check over ``snap``. A check whose reads have a gap is NOT EVALUATED, and the
    coverage ledger names the refused RAM action where there is one."""
    cov = aws_perm_ledger.CoverageManifest(
        enumerated=sorted(r for r in snap.rows if r not in snap.gaps),
        not_enumerable={r: snap.denied.get(r, why) for r, why in sorted(snap.gaps.items())})
    results: List[AliResult] = []
    for cid, check in CHECKS.items():
        gap = next((r for r in NEEDS[cid] if r in snap.gaps), None)
        if gap:
            if gap in snap.denied:
                cov.note_denied(cid, snap.denied[gap])
            else:
                cov.not_evaluated[cid] = snap.gaps[gap]
            results.append(_result("INFO", cid, snap.scope_uid,
                                   f"NOT EVALUATED — {snap.gaps[gap]}"))
            continue
        for read in NEEDS[cid]:
            if read in snap.partial:
                cov.not_evaluated.setdefault(cid, snap.partial[read])
        rows = check(snap)
        if not rows:
            results.append(_result("INFO", cid, snap.scope_uid, _EMPTY[cid]))
            continue
        results += [_result(st, cid, res, msg) for st, res, msg in rows]
    return AliScan(account=snap.scope_uid, region=environment, results=results,
                   _coverage=cov, snapshot=snap)
