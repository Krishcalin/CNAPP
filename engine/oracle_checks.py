"""Oracle Cloud (OCI) checks, first slice: what the Identity reads of
``engine/oracle_inventory`` establish.

* ``OCI-IAM-01``: an active user who can sign in to the Console with a password has no MFA.
* ``OCI-IAM-02``: an active API key is older than 90 days.
* ``OCI-NET-01`` / ``OCI-NET-02``: a security list admits the whole internet to TCP 22
  (SSH) / 3389 (RDP).
* ``OCI-OBJ-01``: an Object Storage bucket allows public reads.
* ``OCI-MON-01``: Cloud Guard is not enabled for the tenancy (its configuration's
  ``status`` is ENABLED or DISABLED in the SDK's model).
* ``OCI-PATH-01``: an internet-reachable instance is in a dynamic group that can
  administer the tenancy, decided over the access graph (``engine/oracle_graph``), which
  also ranks the scan's attack paths and choke points.
* ``OCI-PATH-02``: an internet-reachable instance, or a user whose sign-in is weak,
  administers a compartment that has compartments under it, which inherit the grant.
* ``OCI-PATH-03``: a user whose sign-in is weak holds ``use groups`` and ``use users`` in
  the tenancy with nothing excluding the group that administers it, and so can add
  themself to that group. "Weak" is what OCI-IAM-01 and OCI-IAM-02 establish
  (``sign_in_weakness``).

The scan also holds what the outward view joins (``engine/cnapp_outward``): its public IP
addresses (``held_public``) and the A, AAAA and CNAME records of its public DNS zones
(``dns_inventory``), as the Azure and Google Cloud scans do.

A security rule is read as the SDK documents it: ``source`` with ``source_type``
CIDR_BLOCK (the default) is a range; ``protocol`` is ``all`` or a protocol number (TCP is
"6"); and "if you specify TCP as the protocol but omit [tcp_options], then all destination
ports are allowed", so a TCP rule with no options, or no destination range, is every port.
A bucket's ``public_access_type`` is ``NoPublicAccess`` (the default), ``ObjectRead``
(GetObject, HeadObject and ListObjects allowed publicly) or ``ObjectReadWithoutList``.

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

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from engine import aws_checkdef as D
from engine import aws_perm_ledger, cnapp_finding, oracle_graph
from engine.oracle_inventory import READS, Snapshot

SECTION = "OCI-IAM"
#: An API key older than this many days fails OCI-IAM-02.
KEY_MAX_AGE_DAYS = 90
_MFA = {"PCI-DSS": "8.3.1", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2(1)"}
_ROTATION = {"PCI-DSS": "8.3.9", "HIPAA": "164.308(a)(5)", "SOC2": "CC6.1", "NIST": "IA-5"}
_NETWORK = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_PUBLIC_DATA = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}
_MONITOR = {"PCI-DSS": "10.6", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "SI-4"}
#: The whole internet, as a security rule's source.
_ANYWHERE = ("0.0.0.0/0", "::/0")
#: check -> (port, service)
_PORTS = {"OCI-NET-01": (22, "SSH"), "OCI-NET-02": (3389, "RDP")}


def _net_def(cid: str, port: int, service: str) -> D.CheckDef:
    return D.CheckDef(
        id=cid, section="OCI-NETWORK", severity="HIGH", compliance=_NETWORK,
        remediation="oci network security-list update --security-list-id <SECURITY_LIST_OCID> "
                    "--ingress-security-rules file://rules.json  # without the 0.0.0.0/0 rule",
        risk=f"A security list lets the whole internet (0.0.0.0/0 or ::/0) reach TCP port "
             f"{port} ({service}) on every instance in the subnets it is attached to. "
             f"{service} is the way in for an administrator, so it is also the first thing "
             f"automated scanners try: password guessing, stolen keys and exploits for the "
             f"service itself. Nothing in front of it narrows who can try.",
        impact=f"Anyone on the internet can attempt to sign in to {service} on these instances.",
        steps=(f"Remove the rule that admits 0.0.0.0/0 or ::/0 to port {port}, or narrow its "
               f"source to the addresses that need it.",
               "Reach instances through the OCI Bastion service or a VPN instead.",
               f"Re-scan and confirm {cid} passes."),
        permissions=(_perm("regions", "list the subscribed regions the security lists are "
                                      "read in"),
                     _perm("security_lists", "list each compartment's security lists and "
                                             "their ingress rules; without it no rule is "
                                             "judged")),
        provider="oracle")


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
    _net_def("OCI-NET-01", 22, "SSH"),
    _net_def("OCI-NET-02", 3389, "RDP"),
    D.CheckDef(
        id="OCI-OBJ-01", section="OCI-STORAGE", severity="HIGH", compliance=_PUBLIC_DATA,
        remediation="oci os bucket update --name <BUCKET> --public-access-type NoPublicAccess",
        risk="An Object Storage bucket allows public reads (ObjectRead or "
             "ObjectReadWithoutList). Anyone on the internet who knows or guesses an "
             "object's name can download it with no credential, and with ObjectRead they "
             "can also list every object in the bucket. No sign-in, key or audit of who read "
             "it stands in the way.",
        impact="Anyone on the internet can read the bucket's objects without a credential.",
        steps=("Confirm whether the bucket is meant to be public, for example for a website.",
               "If not, set it to NoPublicAccess: oci os bucket update --name <BUCKET> "
               "--public-access-type NoPublicAccess.",
               "Share single objects with a pre-authenticated request that expires instead.",
               "Re-scan and confirm OCI-OBJ-01 passes."),
        permissions=(_perm("regions", "list the subscribed regions the buckets are read in"),
                     _perm("buckets", "list each compartment's buckets"),
                     _perm("bucket_details", "read each bucket's public access setting; "
                                             "without it no bucket is judged")),
        provider="oracle"),
    D.CheckDef(
        id="OCI-MON-01", section="OCI-MONITORING", severity="MEDIUM", compliance=_MONITOR,
        remediation="oci cloud-guard configuration update --compartment-id <TENANCY_OCID> "
                    "--reporting-region <REGION> --status ENABLED",
        risk="Cloud Guard is not enabled for the tenancy. Cloud Guard is Oracle's own "
             "detector for risky configuration and activity (a bucket made public, a policy "
             "widened, a sign-in from an unusual place). With it off, nothing in the tenancy "
             "raises those problems as they happen; they are found only when someone looks.",
        impact="Risky changes and activity in the tenancy are not detected as they happen.",
        steps=("Enable Cloud Guard in the Console (Identity & Security > Cloud Guard), or "
               "with oci cloud-guard configuration update --status ENABLED.",
               "Choose a reporting region and attach the Oracle-managed detector recipes to "
               "a target that covers the root compartment.",
               "Re-scan and confirm OCI-MON-01 passes."),
        permissions=(_perm("cloud_guard", "read whether Cloud Guard is enabled; without it "
                                          "the check cannot say either way"),),
        provider="oracle"),
)}
D.register(*DEFS.values())
#: The OCI-PATH checks are registered by engine/oracle_graph, which defines them.
DEFS.update(oracle_graph.DEFS)

#: check -> the reads it needs, in order.
NEEDS: Dict[str, Tuple[str, ...]] = {"OCI-IAM-01": ("users",),
                                     "OCI-IAM-02": ("users", "api_keys"),
                                     "OCI-NET-01": ("regions", "security_lists"),
                                     "OCI-NET-02": ("regions", "security_lists"),
                                     "OCI-OBJ-01": ("regions", "buckets", "bucket_details"),
                                     "OCI-MON-01": ("regions", "cloud_guard"),
                                     **oracle_graph.INPUTS}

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
        return OracleResult(status, cid, d.section, resource,
                            cnapp_finding.not_established(message), "LOW",
                            dict(d.compliance))
    return OracleResult(status, cid, d.section, resource, message, "",
                        dict(d.compliance) if status == "PASS" else {})


@dataclass
class OracleScan:
    """A run Oracle Cloud scan, in the shape ``hub/cnapp_service.serialize_scanner`` reads.
    ``account`` is the scope uid; ``graph``, ``attack_paths`` and ``choke_points`` are
    ``engine/oracle_graph``'s."""
    account: str
    region: str
    results: List[OracleResult]
    _coverage: aws_perm_ledger.CoverageManifest
    snapshot: Snapshot
    graph: object = None
    attack_paths: Tuple = ()
    choke_points: Tuple = ()
    graph_caveats: Tuple[str, ...] = ()

    @property
    def caveats(self) -> List[str]:
        base = list(self.snapshot.caveats) if self.snapshot is not None else []
        return base + list(self.graph_caveats)

    @property
    def dns_inventory(self) -> Optional[dict]:
        """The public DNS records the scan read, for the outward view."""
        return dns_inventory(self.snapshot) if self.snapshot is not None else None

    @property
    def held_public(self) -> Optional[dict]:
        """The public IP addresses the scan holds, and whether that list is whole."""
        return held_public(self.snapshot) if self.snapshot is not None else None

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


def _key_ages(snap: Snapshot) -> List[Tuple[str, str, str, str, str]]:
    """(status, user id, resource, what was found, the user's name) for each user's key
    read and each active key."""
    names = {str(u["id"]): str(u.get("name") or u["id"]) for u in _users(snap)}
    now = datetime.fromtimestamp(snap.collected_at, tz=timezone.utc) if snap.collected_at else None
    rows = []
    for row in snap.rows.get("api_keys", []):
        uid = str(row.get("user_id") or "")
        who = names.get(uid, uid)
        if "gap" in row:
            rows.append(("WARN", uid, uid, f"not established: {row['gap']}", who))
            continue
        for key in row.get("items") or ():
            if not _active(key):
                continue
            kid = str(key.get("key_id") or key.get("fingerprint") or uid)
            created = _when(key.get("time_created"))
            if created is None:
                rows.append(("WARN", uid, kid, "not established: the key states no creation time", who))
            elif now is None:
                rows.append(("WARN", uid, kid, "not established: the scan time is unknown, so the "
                                               "key's age is not judged", who))
            else:
                days = (now - created).days
                if days > KEY_MAX_AGE_DAYS:
                    rows.append(("FAIL", uid, kid, f"active key is {days} days old "
                                                   f"(limit {KEY_MAX_AGE_DAYS})", who))
                else:
                    rows.append(("PASS", uid, kid, f"active key is {days} days old", who))
    return rows


def _check_key_age(snap: Snapshot) -> List[Tuple[str, str, str]]:
    return [(st, res, f"{found} | {who}") for st, _uid, res, found, who in _key_ages(snap)]


def sign_in_weakness(snap: Snapshot) -> Dict[str, oracle_graph.Weakness]:
    """What OCI-IAM-01 and OCI-IAM-02 establish about each active user's sign-in, for the
    path checks: the FAILs in those checks' own words, and what was not established."""
    found: Dict[str, Tuple[List[str], List[str]]] = {}
    facts = [(st, str(u["id"]), msg) for u in _users(snap) for st, msg in (_mfa(u),)]
    facts += [(st, uid, msg) for st, uid, _res, msg, _who in _key_ages(snap)]
    for st, uid, msg in facts:
        if st in ("FAIL", "WARN"):
            found.setdefault(uid, ([], []))[st == "WARN"].append(
                msg.replace("not established: ", "", 1))
    return {uid: oracle_graph.Weakness(tuple(dict.fromkeys(bad)), tuple(dict.fromkeys(unknown)))
            for uid, (bad, unknown) in found.items()}


def _covers(rule: Mapping, port: int) -> bool:
    """Does an ingress rule admit the whole internet to TCP ``port``?"""
    if str(rule.get("source_type") or "CIDR_BLOCK").upper() != "CIDR_BLOCK":
        return False
    if str(rule.get("source") or "").strip() not in _ANYWHERE:
        return False
    proto = str(rule.get("protocol") or "").strip().lower()
    if proto == "all":
        return True
    if proto != "6":
        return False
    rng = (rule.get("tcp_options") or {}).get("destination_port_range")
    if not rng:
        return True                      # no options, or no destination range: every port
    try:
        return int(rng.get("min")) <= port <= int(rng.get("max"))
    except (TypeError, ValueError):
        return True                      # a range it cannot read is not a narrow one


def _target_gaps(snap: Snapshot, read: str) -> List[Tuple[str, str, str]]:
    return [("WARN", str(row["target"]), f"not established: {row['gap']} | {row['target']}")
            for row in snap.rows.get(read, []) if "gap" in row]


def _check_port(cid: str) -> Callable[[Snapshot], List[Tuple[str, str, str]]]:
    port, service = _PORTS[cid]

    def check(snap: Snapshot) -> List[Tuple[str, str, str]]:
        rows = _target_gaps(snap, "security_lists")
        for row in snap.rows.get("security_lists", []):
            for sl in row.get("items") or ():
                if str(sl.get("lifecycle_state") or "").upper() in ("TERMINATING", "TERMINATED"):
                    continue
                sid = str(sl.get("id") or "")
                name = str(sl.get("display_name") or sid)
                bad = [r for r in sl.get("ingress_security_rules") or ()
                       if isinstance(r, Mapping) and _covers(r, port)]
                if bad:
                    srcs = ", ".join(sorted({str(r.get("source")) for r in bad}))
                    rows.append(("FAIL", sid, f"admits {srcs} to TCP {port} ({service}) | {name}"))
                else:
                    rows.append(("PASS", sid, f"no rule admits the internet to TCP {port} | {name}"))
        return rows
    return check


def _check_public_buckets(snap: Snapshot) -> List[Tuple[str, str, str]]:
    rows = _target_gaps(snap, "buckets") + _target_gaps(snap, "bucket_details")
    for row in snap.rows.get("bucket_details", []):
        b = row.get("item")
        if not isinstance(b, Mapping):
            continue
        name = str(b.get("name") or row["target"])
        bid = str(b.get("id") or row["target"])
        access = b.get("public_access_type")
        if access == "NoPublicAccess":
            rows.append(("PASS", bid, f"no public access | {name}"))
        elif access in ("ObjectRead", "ObjectReadWithoutList"):
            rows.append(("FAIL", bid, f"public access is {access} | {name}"))
        else:
            rows.append(("WARN", bid, f"not established: the bucket states no known public "
                                      f"access type ({access!r}) | {name}"))
    return rows


def _check_cloud_guard(snap: Snapshot) -> List[Tuple[str, str, str]]:
    rows = _target_gaps(snap, "cloud_guard")
    for row in snap.rows.get("cloud_guard", []):
        cfg = row.get("item")
        if not isinstance(cfg, Mapping):
            continue
        status = str(cfg.get("status") or "").upper()
        where = f"reporting region {cfg.get('reporting_region') or 'not set'}"
        if status == "ENABLED":
            rows.append(("PASS", snap.tenancy, f"Cloud Guard is enabled | {where}"))
        elif status == "DISABLED":
            rows.append(("FAIL", snap.tenancy, f"Cloud Guard is not enabled | {where}"))
        else:
            rows.append(("WARN", snap.tenancy, f"not established: the configuration states "
                                               f"no known status ({status or 'none'}) | {where}"))
    return rows


CHECKS: Dict[str, Callable[[Snapshot], List[Tuple[str, str, str]]]] = {
    "OCI-IAM-01": _check_mfa, "OCI-IAM-02": _check_key_age,
    "OCI-NET-01": _check_port("OCI-NET-01"), "OCI-NET-02": _check_port("OCI-NET-02"),
    "OCI-OBJ-01": _check_public_buckets, "OCI-MON-01": _check_cloud_guard}


# ── what the outward view joins (engine/cnapp_outward) ──────────────────────────────
_KEPT = ("A", "AAAA", "CNAME")
#: The most records stored per scan; past it the inventory says it was cut.
RECORD_CAP = 5000
_ADDRESS_READS = ("availability_domains", "public_ips_regional", "public_ips_ad")


def dns_inventory(snap: Snapshot) -> dict:
    """The A, AAAA and CNAME records of the tenancy's public (GLOBAL) DNS zones, in the
    shape of an AWS scan's Route 53 inventory. A record's ``domain``, ``rtype`` and
    ``rdata`` are the SDK's Record fields."""
    if "dns_zones" in snap.gaps:
        return {"read": False, "zones": [], "records": [], "records_total": 0,
                "records_truncated": False,
                "gaps": [f"the DNS zones were not listed ({snap.gaps['dns_zones']})"]}
    zones = sorted({str(z.get("name")).rstrip(".").lower()
                    for row in snap.rows.get("dns_zones", []) for z in row.get("items") or ()
                    if z.get("name") and str(z.get("scope") or "GLOBAL").upper() == "GLOBAL"})
    gaps = [f"zone {row['target']}: {row['gap']}"
            for row in snap.rows.get("dns_zones", []) + snap.rows.get("dns_records", [])
            if "gap" in row]
    if "dns_records" in snap.gaps:
        gaps.append(f"the records of no zone were read ({snap.gaps['dns_records']})")
    by_name: Dict[Tuple[str, str], dict] = {}
    for row in snap.rows.get("dns_records", []):
        zone = str(row["target"]).rstrip(".").lower()
        for rec in row.get("items") or ():
            rtype = str(rec.get("rtype") or "").upper()
            target = str(rec.get("rdata") or "").strip()
            if rtype not in _KEPT or not target:
                continue
            name = str(rec.get("domain") or "").rstrip(".").lower()
            entry = by_name.setdefault((name, rtype), {"zone": zone, "name": name,
                                                       "type": rtype, "targets": []})
            entry["targets"].append(target)
    records = [by_name[k] for k in sorted(by_name)]
    return {"read": True, "zones": zones, "records": records[:RECORD_CAP],
            "records_total": len(records), "records_truncated": len(records) > RECORD_CAP,
            "gaps": gaps}


def held_public(snap: Snapshot) -> dict:
    """The tenancy's public IP addresses (reserved and ephemeral), and whether that list
    is whole: every availability domain and both public IP reads, with no gap."""
    gaps = [f"the {READS[r].noun} were not listed ({snap.gaps[r]})"
            for r in _ADDRESS_READS if r in snap.gaps]
    gaps += [f"{READS[r].noun}: {snap.partial[r]}" for r in _ADDRESS_READS if r in snap.partial]
    addresses = set()
    for r in ("public_ips_regional", "public_ips_ad"):
        for row in snap.rows.get(r, []):
            for ip in row.get("items") or ():
                try:
                    a = ipaddress.ip_address(str(ip.get("ip_address") or "").strip())
                except ValueError:
                    continue
                if a.is_global:
                    addresses.add(str(a))
    return {"provider": "oracle", "read": not gaps, "gaps": gaps,
            "addresses": sorted(addresses), "hosts": [], "ids": []}


def evaluate(snap: Snapshot, *, environment: str = "oc1") -> OracleScan:
    """Every check over ``snap``. A check whose reads have a gap is NOT EVALUATED, and the
    coverage ledger names the refused permission where there is one."""
    analysis = oracle_graph.analyze(snap, sign_in_weakness(snap))
    checks = {**CHECKS, **{cid: (lambda s, cid=cid: analysis.rows.get(cid, []))
                           for cid in oracle_graph.INPUTS}}
    cov = aws_perm_ledger.CoverageManifest(
        enumerated=sorted(r for r in snap.rows if r not in snap.gaps),
        not_enumerable={r: snap.denied.get(r, why) for r, why in sorted(snap.gaps.items())})
    results: List[OracleResult] = []
    for cid, check in checks.items():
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
                      _coverage=cov, snapshot=snap, graph=analysis.graph,
                      attack_paths=tuple(analysis.paths), choke_points=tuple(analysis.chokes),
                      graph_caveats=tuple(analysis.caveats))
