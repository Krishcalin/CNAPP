"""Oracle Cloud (OCI) checks, first slice: what the Identity reads of
``engine/oracle_inventory`` establish.

* ``OCI-IAM-01``: an active user who can sign in to the Console with a password has no MFA.
* ``OCI-IAM-02``: an active API key is older than 90 days.

Field names are the ``oci`` SDK's models (2.192.0): a user's ``is_mfa_activated`` ("Flag
indicates if MFA has been activated for the user"), ``capabilities.can_use_console_password``
("Indicates if the user can log in to the console"), ``identity_provider_id`` and
``lifecycle_state``; an API key's ``time_created`` (RFC 3339) and ``lifecycle_state``.

NEVER A FALSE CLEAN. A read that did not complete leaves its check NOT EVALUATED and names
the refused permission. A field the record does not state is a WARN, never a PASS. A
federated user signs in at their identity provider, so their MFA is not judged here.
An age is judged against the scan's own time; a snapshot with none leaves it unjudged.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from engine import aws_checkdef as D
from engine import aws_perm_ledger, cnapp_finding
from engine.oracle_inventory import READS, Snapshot

SECTION = "OCI-IAM"
#: An API key older than this many days fails OCI-IAM-02.
KEY_MAX_AGE_DAYS = 90
_MFA = {"PCI-DSS": "8.3.1", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2(1)"}
_ROTATION = {"PCI-DSS": "8.3.9", "HIPAA": "164.308(a)(5)", "SOC2": "CC6.1", "NIST": "IA-5"}


def _perm(read: str, why: str) -> D.Perm:
    return D.Perm(READS[read].permission, why, provider="oracle")


DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="OCI-IAM-01", section=SECTION, severity="HIGH", compliance=_MFA,
        remediation="oci iam user update-user-capabilities --user-id <USER_OCID> "
                    "--can-use-console-password false  # or have the user enable MFA in the "
                    "Console: Profile > Security",
        risk="An IAM user who can sign in to the OCI Console with a password has no "
             "multi-factor authentication. A password alone is enough to reach the Console "
             "with every permission the user's groups hold. Phishing, password reuse from "
             "another breach, or guessing is then the whole attack: there is no second "
             "factor for it to fail on.",
        impact="A stolen or guessed password is enough to act as the user in the Console.",
        steps=("Ask the user to enable MFA in the Console (Profile > Security), or remove "
               "their console password if they do not need the Console.",
               "Consider a sign-on policy that requires MFA for every Console user.",
               "Re-scan and confirm OCI-IAM-01 passes."),
        permissions=(_perm("users", "list the tenancy's users, with whether each can use a "
                                    "console password and whether MFA is activated"),),
        provider="oracle"),
    D.CheckDef(
        id="OCI-IAM-02", section=SECTION, severity="MEDIUM", compliance=_ROTATION,
        remediation="oci iam user api-key delete --user-id <USER_OCID> --fingerprint "
                    "<FINGERPRINT>  # after uploading and switching to a new key",
        risk=f"An active API signing key is older than {KEY_MAX_AGE_DAYS} days. A key that "
             f"is never rotated has had longer to be copied from a laptop, a CI variable or "
             f"a backup, and a copy keeps working until the key is deleted. API keys sign "
             f"requests directly, so no Console sign-in and no MFA stands in the way.",
        impact="A copied key keeps working for as long as the key exists.",
        steps=("Upload a new API key for the user and switch the tools that use it.",
               "Delete the old key: oci iam user api-key delete --user-id <USER_OCID> "
               "--fingerprint <FINGERPRINT>.",
               "Re-scan and confirm OCI-IAM-02 passes."),
        permissions=(_perm("users", "list the tenancy's users, to find each user's keys"),
                     _perm("api_keys", "list each user's API keys and when each was "
                                       "created; without it no key's age is known")),
        provider="oracle"),
)}
D.register(*DEFS.values())

#: check -> the reads it needs, in order.
NEEDS: Dict[str, Tuple[str, ...]] = {"OCI-IAM-01": ("users",),
                                     "OCI-IAM-02": ("users", "api_keys")}

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class OracleResult:
    """Shaped like the AWS scanner's ``Result``."""
    status: str
    check_id: str
    section: str
    resource: str
    message: str
    severity: str = ""
    compliance: Mapping = field(default_factory=dict)
    remediation_cmd: str = ""


def _result(status: str, cid: str, resource: str, message: str) -> OracleResult:
    d = DEFS[cid]
    if status == "FAIL":
        return OracleResult(status, cid, d.section, resource, message, d.severity,
                            dict(d.compliance), d.remediation)
    if status == "WARN":
        return OracleResult(status, cid, d.section, resource, message, "LOW",
                            dict(d.compliance))
    return OracleResult(status, cid, d.section, resource, message, "",
                        dict(d.compliance) if status == "PASS" else {})


@dataclass
class OracleScan:
    """A run Oracle Cloud scan, in the shape ``hub/cnapp_service.serialize_scanner`` reads.
    ``account`` is the scope uid. No graph and no attack paths in this slice."""
    account: str
    region: str
    results: List[OracleResult]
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


def _active(rec: Mapping) -> bool:
    return str(rec.get("lifecycle_state") or "").upper() == "ACTIVE"


def _mfa(user: Mapping) -> Tuple[str, str]:
    if user.get("identity_provider_id"):
        return "INFO", "federated user: sign-in and MFA are the identity provider's"
    can = (user.get("capabilities") or {}).get("can_use_console_password")
    if can is None:
        return "WARN", "not established: the record does not say whether the user can use a console password"
    if can is False:
        return "PASS", "cannot sign in with a console password"
    mfa = user.get("is_mfa_activated")
    if mfa is None:
        return "WARN", "not established: the record does not say whether MFA is activated"
    if mfa:
        return "PASS", "console password with MFA activated"
    return "FAIL", "can sign in with a console password and MFA is not activated"


def _users(snap: Snapshot) -> List[Mapping]:
    return [u for u in snap.rows.get("users", []) if _active(u) and u.get("id")]


def _check_mfa(snap: Snapshot) -> List[Tuple[str, str, str]]:
    return [(st, str(u["id"]), f"{msg} | {u.get('name') or u['id']}")
            for u in _users(snap) for st, msg in (_mfa(u),)]


def _check_key_age(snap: Snapshot) -> List[Tuple[str, str, str]]:
    names = {str(u["id"]): str(u.get("name") or u["id"]) for u in _users(snap)}
    now = datetime.fromtimestamp(snap.collected_at, tz=timezone.utc) if snap.collected_at else None
    rows = []
    for row in snap.rows.get("api_keys", []):
        uid = str(row.get("user_id") or "")
        who = names.get(uid, uid)
        if "gap" in row:
            rows.append(("WARN", uid, f"not established: {row['gap']} | {who}"))
            continue
        for key in row.get("items") or ():
            if not _active(key):
                continue
            kid = str(key.get("key_id") or key.get("fingerprint") or uid)
            created = _when(key.get("time_created"))
            if created is None:
                rows.append(("WARN", kid, f"not established: the key states no creation time | {who}"))
            elif now is None:
                rows.append(("WARN", kid, f"not established: the scan time is unknown, so the "
                                          f"key's age is not judged | {who}"))
            else:
                days = (now - created).days
                if days > KEY_MAX_AGE_DAYS:
                    rows.append(("FAIL", kid, f"active key is {days} days old "
                                              f"(limit {KEY_MAX_AGE_DAYS}) | {who}"))
                else:
                    rows.append(("PASS", kid, f"active key is {days} days old | {who}"))
    return rows


CHECKS: Dict[str, Callable[[Snapshot], List[Tuple[str, str, str]]]] = {
    "OCI-IAM-01": _check_mfa, "OCI-IAM-02": _check_key_age}


def evaluate(snap: Snapshot, *, environment: str = "oc1") -> OracleScan:
    """Every check over ``snap``. A check whose reads have a gap is NOT EVALUATED, and the
    coverage ledger names the refused permission where there is one."""
    cov = aws_perm_ledger.CoverageManifest(
        enumerated=sorted(r for r in snap.rows if r not in snap.gaps),
        not_enumerable={r: snap.denied.get(r, why) for r, why in sorted(snap.gaps.items())})
    results: List[OracleResult] = []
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
            results.append(_result("INFO", cid, snap.scope_uid,
                                   f"No active {READS[NEEDS[cid][-1]].noun} in scope"))
            continue
        results += [_result(st, cid, res, msg) for st, res, msg in rows]
    return OracleScan(account=snap.scope_uid, region=environment, results=results,
                      _coverage=cov, snapshot=snap)
