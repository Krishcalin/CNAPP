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
from typing import Dict, List, Mapping, Optional
from urllib.parse import urlparse

from engine.azure_arm import by_parent
from engine.azure_inventory import ResourceRecord, Snapshot, normalize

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
