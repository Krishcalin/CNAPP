"""azure_dns.py — the public DNS records an Azure scan read, and the public addresses and
host names the scan holds (attack surface feature 6, Azure).

``engine/cnapp_outward`` joins every scan's public DNS records against what the scans
hold. An AWS scan stores ``dns_inventory`` (Route 53) and its address lists; this module
gives an Azure scan the same two things, from data the Azure scan reads:

* ``inventory``: the A, AAAA and CNAME records, and alias records, of every PUBLIC Azure
  DNS zone. Zones come from Resource Graph (``dns_zones``); each zone's record sets from
  Resource Manager (``engine/azure_arm`` read ``dns_record_sets``: Record Sets - List By
  Dns Zone, api-version 2018-05-01). Resource Graph's ``dnsresources`` table is not used:
  Microsoft's own pages disagree about whether it holds public zones.
* ``held_public``: the public IP addresses the scan read (and whether that list is whole),
  the host names of its App Service apps, their deployment slots and its storage accounts,
  and its public IP ids, for alias records.

Field names, from Microsoft's REST reference (DNS 2018-05-01): a zone's
``properties.zoneType`` (Public or Private, default Public); a record set's
``properties.fqdn``, ``ARecords[].ipv4Address``, ``AAAARecords[].ipv6Address``,
``CNAMERecord.cname`` and ``targetResource.id``. An app's and a deployment slot's
``defaultHostName``, ``hostNames`` and ``enabledHostNames``; a storage account's ``primaryEndpoints`` (full
URLs); a public IP's ``ipAddress`` (already read by ``engine/azure_graph``).

NEVER A FALSE CLEAN. A zone whose record sets were not read is a gap that names it. The
address list is whole only when the public IP query read without a gap. A host name no
scan holds is NOT called "not held": other Azure services are not read for their host
names, so ``cnapp_outward`` reports it as not established.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

from engine import aws_checkdef as D
from engine.azure_arm import READS, by_parent
from engine.azure_inventory import QUERIES, ResourceRecord, Snapshot, normalize

ZONES, RECORDS = "dns_zones", "dns_record_sets"
#: The most records stored per scan; past it the inventory says it was cut.
RECORD_CAP = 5000
_KEPT = ("A", "AAAA", "CNAME")


def is_public_zone(r: ResourceRecord) -> bool:
    """A zone's ``zoneType`` is Public or Private; Microsoft documents Public as the
    default, so a zone that does not say is public."""
    return str((r.properties or {}).get("zoneType") or "Public").lower() == "public"


def _zone_name(r: ResourceRecord) -> str:
    return str(r.name or "").strip().rstrip(".").lower()


def _record(item: Mapping, zone: str) -> Optional[dict]:
    """One record set as ``{zone, name, type, targets}``, or None for a type not kept or a
    record with nothing to point at."""
    rtype = str(item.get("type") or "").rsplit("/", 1)[-1].upper()
    if rtype not in _KEPT:
        return None
    p = item.get("properties") or {}
    if not isinstance(p, Mapping):
        return None
    label = str(item.get("name") or "").strip()
    name = str(p.get("fqdn") or "").strip().rstrip(".").lower()
    if not name:
        name = zone if label in ("", "@") else f"{label.lower()}.{zone}"
    if rtype == "A":
        targets = [a.get("ipv4Address") for a in p.get("ARecords") or ()
                   if isinstance(a, Mapping)]
    elif rtype == "AAAA":
        targets = [a.get("ipv6Address") for a in p.get("AAAARecords") or ()
                   if isinstance(a, Mapping)]
    else:
        targets = [(p.get("CNAMERecord") or {}).get("cname")]
    # an alias record takes its value from an Azure resource: its id is the target
    alias = (p.get("targetResource") or {}).get("id") if isinstance(
        p.get("targetResource"), Mapping) else None
    if alias:
        targets.append(alias)
    targets = [str(t).strip() for t in targets if t and str(t).strip()]
    if not targets:
        return None
    return {"zone": zone, "name": name, "type": rtype, "targets": targets}


def inventory(snap: Snapshot, inv: Optional[Mapping[str, List[ResourceRecord]]] = None) -> dict:
    """The public DNS records this scan read, in the shape ``cnapp_outward`` reads."""
    inv = normalize(snap) if inv is None else inv
    if ZONES in snap.gaps:
        return {"read": False, "zones": [], "records": [], "records_total": 0,
                "records_truncated": False,
                "gaps": [f"the DNS zones were not listed ({snap.gaps[ZONES]})"]}
    zones = sorted((r for r in inv.get(ZONES, []) if is_public_zone(r)), key=lambda r: r.id)
    rows = by_parent(snap, RECORDS)
    gaps: List[str] = []
    if zones and RECORDS in snap.gaps:
        gaps.append(f"the record sets of no zone were read ({snap.gaps[RECORDS]})")
    records: List[dict] = []
    for z in zones:
        zone = _zone_name(z)
        row = rows.get(str(z.id).lower())
        if row is None:
            if RECORDS not in snap.gaps:
                gaps.append(f"zone {zone}: its record sets were not read")
            continue
        if "gap" in row:
            gaps.append(f"zone {zone}: {row['gap']}")
            continue
        for item in row.get("items") or ():
            rec = _record(item, zone) if isinstance(item, Mapping) else None
            if rec:
                records.append(rec)
    return {"read": True, "zones": [_zone_name(z) for z in zones],
            "records": records[:RECORD_CAP], "records_total": len(records),
            "records_truncated": len(records) > RECORD_CAP, "gaps": gaps}


def _url_host(v) -> str:
    try:
        return (urlparse(str(v)).hostname or "").lower()
    except ValueError:
        return ""


def held_public(snap: Snapshot, inv: Optional[Mapping[str, List[ResourceRecord]]] = None) -> dict:
    """The public addresses, host names and public IP ids this scan holds."""
    inv = normalize(snap) if inv is None else inv
    gaps: List[str] = []
    if "public_ip" in snap.gaps:
        gaps.append(f"the public IP addresses were not listed ({snap.gaps['public_ip']})")
    addresses, ids = set(), set()
    for r in inv.get("public_ip", []):
        ids.add(str(r.id).lower())
        try:
            ip = ipaddress.ip_address(str((r.properties or {}).get("ipAddress") or "").strip())
        except ValueError:
            continue
        if ip.is_global:
            addresses.add(str(ip))
    hosts: Dict[str, None] = {}
    for r in inv.get("webapp", []) + inv.get("webapp_slots", []):
        p = r.properties or {}
        for h in [p.get("defaultHostName")] + list(p.get("hostNames") or []) \
                + list(p.get("enabledHostNames") or []):
            h = str(h or "").strip().rstrip(".").lower()
            if h:
                hosts[h] = None
    for r in inv.get("storage", []):
        ends = (r.properties or {}).get("primaryEndpoints") or {}
        for v in (ends.values() if isinstance(ends, Mapping) else ()):
            h = _url_host(v) if isinstance(v, str) else ""
            if h:
                hosts[h] = None
    return {"provider": "azure", "read": not gaps, "gaps": gaps,
            "addresses": sorted(addresses), "hosts": sorted(hosts), "ids": sorted(ids)}


# ── AZ-DNS-01: a public record at a deprovisioned, claimable Azure name ──────────────
#: Microsoft's subdomain-takeover page lists App Service (``abc.azurewebsites.net``), its
#: slots (``abc-def.azurewebsites.net``) and Blob Storage (``abc.blob.core.windows.net``):
#: "The threat actor provisions an Azure resource with the same FQDN of the resource you
#: previously controlled." Only these host forms are judged, and only in the public cloud.
CHECK = "AZ-DNS-01"
_APP_HOST = re.compile(r"^[a-z0-9][a-z0-9\-]*\.azurewebsites\.net$")
_BLOB_HOST = re.compile(r"^([a-z0-9]+)\.blob\.core\.windows\.net$")
#: The reads the check needs; a gap in any leaves it NOT EVALUATED.
NEEDS = (ZONES, "webapp", "webapp_slots", "storage")
_TAKEOVER = {"PCI-DSS": "2.4", "HIPAA": "164.308(a)(1)(ii)(A)", "SOC2": "CC7.1", "NIST": "SC-20"}

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id=CHECK, section="AZ-NETWORK", severity="HIGH", compliance=_TAKEOVER,
        remediation="az network dns record-set cname delete --resource-group <RG> "
                    "--zone-name <ZONE> --name <NAME>",
        risk="A CNAME record in a public Azure DNS zone points at an App Service host "
             "(azurewebsites.net) or a Blob Storage host (blob.core.windows.net) that no app, "
             "deployment slot or storage account in this scope holds. These names are first "
             "come, first served: Microsoft's subdomain-takeover guidance says a threat actor "
             "can provision an Azure resource with the same name once the original is "
             "deleted. If no one holds the name, anyone can create it and serve their own "
             "content, scripts or phishing pages on the organization's domain. If it is in a "
             "subscription outside this scope, the content on the name is controlled from "
             "outside what is scanned.",
        impact="Someone else can serve content on the organization's domain name.",
        steps=("If the record is no longer used, delete it: az network dns record-set cname "
               "delete --resource-group <RG> --zone-name <ZONE> --name <NAME>.",
               "If it is used, make sure a subscription you control holds the app or storage "
               "account, and scan that subscription.",
               "Re-scan and confirm AZ-DNS-01 passes."),
        permissions=(
            D.Perm(QUERIES[ZONES].action, "list the DNS zones, to find the public ones whose records could point at a "
                   "deprovisioned name", provider="azure"),
            D.Perm(READS[RECORDS].action, "list each public zone's record sets, the CNAME records this check judges; "
                   "without it no record can be checked",
                   provider="azure"),
            D.Perm(QUERIES["webapp"].action, "read each App Service app's host names, so a record pointing at an app the "
                   "scope holds is not reported",
                   provider="azure"),
            D.Perm(QUERIES["webapp_slots"].action, "read each deployment slot's host names, so a record pointing at a slot the "
                   "scope holds is not reported",
                   provider="azure"),
            D.Perm(QUERIES["storage"].action, "read the storage account names, so a record pointing at an account the scope "
                   "holds is not reported",
                   provider="azure")),
        provider="azure"),
)}
D.register(*DEFS.values())


def _app_hosts(inv: Mapping[str, List[ResourceRecord]]) -> set:
    out = set()
    for r in inv.get("webapp", []) + inv.get("webapp_slots", []):
        p = r.properties or {}
        for h in [p.get("defaultHostName")] + list(p.get("hostNames") or []) \
                + list(p.get("enabledHostNames") or []):
            h = str(h or "").strip().rstrip(".").lower()
            if h:
                out.add(h)
    return out


def evaluate(snap: Snapshot, inv: Optional[Mapping[str, List[ResourceRecord]]] = None
             ) -> Tuple[List[Tuple[str, str, str, str]], Dict[str, str], Dict[str, str], set]:
    """AZ-DNS-01 over the scope's public zones: (rows, not_evaluated, denied, partial), the
    shape ``engine/azure_cis.evaluate`` returns."""
    inv = normalize(snap) if inv is None else inv
    for q in NEEDS:
        if q in snap.gaps:
            why = snap.gaps[q]
            return ([("INFO", CHECK, snap.scope_uid, f"NOT EVALUATED — {why}")], {CHECK: why},
                    ({CHECK: snap.denied[q]} if q in snap.denied else {}), set())
    zones = sorted((z for z in inv.get(ZONES, []) if is_public_zone(z)), key=lambda z: z.id)
    if not zones:
        return [("INFO", CHECK, snap.scope_uid, "No public DNS zone in scope")], {}, {}, set()
    if RECORDS in snap.gaps:
        why = snap.gaps[RECORDS]
        return ([("INFO", CHECK, snap.scope_uid, f"NOT EVALUATED — {why}")], {CHECK: why},
                ({CHECK: snap.denied[RECORDS]} if RECORDS in snap.denied else {}), set())
    apps = _app_hosts(inv)
    accounts = {str(r.name or "").lower() for r in inv.get("storage", [])}
    by_zone = by_parent(snap, RECORDS)
    rows: List[Tuple[str, str, str, str]] = []
    for z in zones:
        zone = _zone_name(z)
        row = by_zone.get(str(z.id).lower())
        if row is None or "gap" in row:
            why = (row or {}).get("gap") or "its record sets were not read"
            rows.append(("WARN", CHECK, z.id, f"not established: {why} | {zone}"))
            continue
        judged = 0
        for item in row.get("items") or ():
            rec = _record(item, zone) if isinstance(item, Mapping) else None
            if not rec or rec["type"] != "CNAME":
                continue
            where = str(item.get("id") or rec["name"])
            for t in rec["targets"]:
                host = t.strip().rstrip(".").lower()
                blob = _BLOB_HOST.match(host)
                if _APP_HOST.match(host):
                    judged += 1
                    if host in apps:
                        rows.append(("PASS", CHECK, where, f"points at {host}, which an app or "
                                                           f"slot in this scope holds | {rec['name']}"))
                    else:
                        rows.append(("FAIL", CHECK, where, f"points at {host}, which no app or "
                                     f"deployment slot in this scope holds. If no one holds the "
                                     f"name, anyone can create it and serve content on this "
                                     f"name | {rec['name']}"))
                elif blob:
                    judged += 1
                    if blob.group(1) in accounts:
                        rows.append(("PASS", CHECK, where, f"points at {host}, whose storage "
                                     f"account this scope holds | {rec['name']}"))
                    else:
                        rows.append(("FAIL", CHECK, where, f"points at {host}, whose storage "
                                     f"account no subscription in this scope holds. If no one "
                                     f"holds the name, anyone can create it and serve content "
                                     f"on this name | {rec['name']}"))
        if not judged:
            rows.append(("PASS", CHECK, z.id, f"no record points at an App Service or Blob "
                                              f"Storage host | {zone}"))
    return rows, {}, {}, set()
