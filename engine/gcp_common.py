"""Shared vocabulary for the GCP check families (``engine/gcp_checks_*.py``).

Every family module declares its checks with ``define`` and evaluates them over
``engine.gcp_inventory.AssetRecord``s. This module holds what they share: the compliance
tuples (inside the frozen NIST universe, like the Azure declarations), the permission a
family costs (one Cloud Asset Inventory permission per content type, never a service
API read), and the small predicates GCP configuration keeps re-asking: is this member
public, is this the default compute service account, does this range cover the internet,
does this firewall rule reach this port.

The RULES a family module follows, stated once:

* A check function receives one record and returns ``(status, message)``, where status is
  ``PASS``, ``FAIL`` or ``WARN``. **``WARN`` means the record does not state the fact** (the
  field is absent, the policy is unreadable, the age cannot be computed) and is never an
  invented ``PASS``. A project check receives a project number and the records of every
  family it declared, and returns rows.
* A severity is the DECLARATION's; a ``WARN`` is rendered LOW by ``gcp_checks._result``.
* The remediation is a runnable ``gcloud`` command; the risk text is what a reviewer reads
  to decide whether the finding is real, so it says how the defect is exploited, not that
  it is a best practice.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple

from engine import aws_checkdef as D
from engine import gcp_cis_map
from engine.gcp_inventory import FAMILIES, PUBLIC_MEMBERS, AssetRecord

# ── compliance tuples: every NIST id is in compliance/crosswalk.json's frozen universe ──
PUBLIC_DATA = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}
IN_TRANSIT = {"PCI-DSS": "4.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-8"}
NETWORK = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
SHARED_CRED = {"PCI-DSS": "8.2.2", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2"}
CRED_ROTATION = {"PCI-DSS": "8.3.9", "HIPAA": "164.308(a)(5)", "SOC2": "CC6.1", "NIST": "IA-5"}
RECOVERY = {"PCI-DSS": "10.5.3", "HIPAA": "164.312(c)(1)", "SOC2": "A1.2", "NIST": "CP-9"}
AUTHZ = {"PCI-DSS": "7.1.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-3"}
LEAST_PRIV = {"PCI-DSS": "7.1.2", "HIPAA": "164.308(a)(4)", "SOC2": "CC6.3", "NIST": "AC-6"}
AT_REST = {"PCI-DSS": "3.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-28"}
KEY_MGMT = {"PCI-DSS": "3.6.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-12"}
LOGGING = {"PCI-DSS": "10.2", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-2"}
LOG_PROTECT = {"PCI-DSS": "10.5", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-9"}
MONITOR = {"PCI-DSS": "10.6", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "SI-4"}
CONFIG = {"PCI-DSS": "2.2", "HIPAA": "164.312(c)(1)", "SOC2": "CC7.1", "NIST": "CM-6"}
INVENTORY = {"PCI-DSS": "2.4", "HIPAA": "164.310(d)(2)(iii)", "SOC2": "CC6.1", "NIST": "CM-8"}
PATCHING = {"PCI-DSS": "6.3.3", "HIPAA": "164.308(a)(5)(ii)(B)", "SOC2": "CC7.1", "NIST": "SI-2"}
INTEGRITY = {"PCI-DSS": "11.5", "HIPAA": "164.312(c)(1)", "SOC2": "CC7.1", "NIST": "SI-7"}
BOUNDARY = {"PCI-DSS": "1.2", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
DNS = {"PCI-DSS": "1.3", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-20"}
PRIV_ACCOUNTS = {"PCI-DSS": "7.2.4", "HIPAA": "164.308(a)(3)", "SOC2": "CC6.2", "NIST": "AC-2(3)"}
LEAST_FUNC = {"PCI-DSS": "2.2.4", "HIPAA": "164.312(c)(1)", "SOC2": "CC7.1", "NIST": "CM-7"}
PRIV_USE = {"PCI-DSS": "7.2.1", "HIPAA": "164.308(a)(4)", "SOC2": "CC6.3", "NIST": "AC-6(1)"}


def perm(family: str, why: str) -> Tuple[D.Perm, ...]:
    """The one Cloud Asset Inventory permission a family costs. Every GCP check reads
    through CAI, so the onboarding grant is ``roles/cloudasset.viewer`` and nothing else;
    no check here ever names a service API's own permission."""
    fam = FAMILIES[family]
    justification = (f"{why}: the check reads {fam.noun} through Cloud Asset Inventory "
                     f"({fam.content_type} content). Declining this grant leaves every check "
                     f"on {fam.noun} NOT EVALUATED, never passed.")
    return (D.Perm(action=fam.action, why=justification, provider="gcp"),)


_CIS_HOMES = gcp_cis_map.homes()


def define(cid: str, section: str, severity: str, compliance: Mapping[str, str],
           remediation: str, risk: str, impact: str, steps: Sequence[str],
           family: str, why: str) -> D.CheckDef:
    """A GCP check declaration. A check that owns a CIS GCP Foundations recommendation
    cites it as ``CIS-GCP``, taken from ``engine/gcp_cis_map`` and never written as a
    literal here (roadmap §8: cite verified CIS ids only)."""
    if cid in _CIS_HOMES:
        compliance = {**compliance, "CIS-GCP": _CIS_HOMES[cid]}
    return D.CheckDef(id=cid, section=section, severity=severity, compliance=compliance,
                      remediation=remediation, risk=risk, impact=impact, steps=tuple(steps),
                      permissions=perm(family, why), provider="gcp")


# ── predicates over records ─────────────────────────────────────────────────
def prop(rec: AssetRecord, *path: str, default: Any = None) -> Any:
    """``rec.data`` walked by key; ``default`` when any step is missing."""
    cur: Any = rec.data
    for p in path:
        if not isinstance(cur, Mapping) or p not in cur:
            return default
        cur = cur[p]
    return cur


def flag(stated: bool, bad: bool, *, fail: str, ok: str, unstated: str) -> Tuple[str, str]:
    """The three-state verdict every boolean check reduces to."""
    if not stated:
        return "WARN", unstated
    return ("FAIL", fail) if bad else ("PASS", ok)


def is_public(member: str) -> bool:
    return member in PUBLIC_MEMBERS


def public_roles(iam: Mapping) -> list:
    """(role, member) for every binding to allUsers / allAuthenticatedUsers."""
    out = []
    for b in iam.get("bindings") or ():
        for m in b.get("members") or ():
            if is_public(str(m)):
                out.append((str(b.get("role") or ""), str(m)))
    return out


COMPUTE_DEFAULT_SA_SUFFIX = "-compute@developer.gserviceaccount.com"
DEFAULT_SA_SUFFIXES = (COMPUTE_DEFAULT_SA_SUFFIX, "@appspot.gserviceaccount.com")


def is_default_service_account(email: str) -> bool:
    """The Compute Engine and App Engine default service accounts, which Google grants
    ``roles/editor`` on the project unless an organization policy stops it."""
    e = str(email or "").lower()
    return any(e.endswith(s) for s in DEFAULT_SA_SUFFIXES)


def is_compute_default_service_account(email: str) -> bool:
    """The Compute Engine default service account alone, by the same suffix
    ``is_default_service_account`` reads. CIS GCP 4.2 names this account and not the App
    Engine one, so the check that cites 4.2 asks this (review 2026-11-22, K-7)."""
    return str(email or "").lower().endswith(COMPUTE_DEFAULT_SA_SUFFIX)


def member_email(member: str) -> str:
    """``serviceAccount:x@y`` -> ``x@y``; a member without a type prefix is returned whole."""
    return member.split(":", 1)[1] if ":" in member else member


PRIMITIVE_ROLES = ("roles/owner", "roles/editor")
ADMIN_ROLE_SUFFIXES = ("admin", "Admin")


def is_admin_role(role: str) -> bool:
    """A primitive role, or a predefined/custom role whose name ends in Admin."""
    return role in PRIMITIVE_ROLES or role.split("/")[-1].endswith(ADMIN_ROLE_SUFFIXES)


#: Matched by suffix: the scope is an OAuth identifier, not a host this module reaches.
CLOUD_PLATFORM_SCOPE_SUFFIX = "/auth/cloud-platform"


def is_cloud_platform_scope(scope: str) -> bool:
    return str(scope or "").endswith(CLOUD_PLATFORM_SCOPE_SUFFIX)


def covers_internet(cidr: str) -> bool:
    """A source range that admits the whole internet (either family)."""
    c = str(cidr or "").strip()
    if c in ("0.0.0.0/0", "::/0", "*"):
        return True
    try:
        net = ipaddress.ip_network(c, strict=False)
    except ValueError:
        return False
    return net.prefixlen == 0


def internet_covering(ranges: Iterable[str]) -> list:
    """The ranges that admit the whole internet: each one that covers it on its own, or
    the whole list when its members together collapse to 0.0.0.0/0 or ::/0 (the
    0.0.0.0/1 + 128.0.0.0/1 pair that a rule written to dodge a /0 check uses)."""
    items = [str(r).strip() for r in (ranges or ()) if str(r).strip()]
    single = [r for r in items if covers_internet(r)]
    if single:
        return single
    for version in (4, 6):
        nets = []
        for r in items:
            try:
                n = ipaddress.ip_network(r, strict=False)
            except ValueError:
                continue
            if n.version == version:
                nets.append(n)
        if len(nets) >= 2:
            merged = list(ipaddress.collapse_addresses(nets))
            if len(merged) == 1 and merged[0].prefixlen == 0:
                return [str(n) for n in nets]
    return []


def rule_allows_port(allowed: Iterable[Mapping], port: int) -> bool:
    """Does a firewall rule's ``allowed`` list reach TCP/UDP ``port``? A protocol of
    ``all`` or an entry with no ports reaches every port."""
    for a in allowed or ():
        proto = str(a.get("IPProtocol") or a.get("ipProtocol") or "").lower()
        if proto in ("all", ""):
            return True
        if proto not in ("tcp", "udp", "6", "17"):
            continue
        ports = a.get("ports") or []
        if not ports:
            return True
        for p in ports:
            p = str(p)
            if "-" in p:
                lo, hi = p.split("-", 1)
                try:
                    if int(lo) <= port <= int(hi):
                        return True
                except ValueError:
                    continue
            elif p.isdigit() and int(p) == port:
                return True
    return False


def rule_allows_everything(allowed: Iterable[Mapping]) -> bool:
    for a in allowed or ():
        proto = str(a.get("IPProtocol") or a.get("ipProtocol") or "").lower()
        if proto in ("all", ""):
            return True
    return False


def metadata_item(items: Optional[Iterable[Mapping]], key: str) -> Optional[str]:
    """A Compute Engine metadata ``items`` list looked up by key (case-sensitive, as GCE
    treats it); None when the key is absent."""
    for it in items or ():
        if str(it.get("key") or "") == key:
            return str(it.get("value") if it.get("value") is not None else "")
    return None


def truthy(value: Optional[str]) -> bool:
    return str(value or "").strip().lower() in ("true", "1", "yes", "y", "on")


def age_days(rfc3339: str, collected_at: float) -> Optional[float]:
    """Days between an RFC 3339 timestamp and the collection time; None when either side
    is unknown, so a check says NOT STATED rather than guessing an age."""
    if not rfc3339 or not collected_at:
        return None
    from datetime import datetime, timezone
    s = str(rfc3339).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (collected_at - t.timestamp()) / 86400.0
