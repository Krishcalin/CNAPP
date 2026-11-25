"""gcp_dns.py — the public DNS records a Google Cloud scan read, and the public addresses
and host names the scan holds (attack surface feature 6, Google Cloud).

The twin of ``engine/azure_dns``. ``engine/cnapp_outward`` joins every scan's public DNS
records against what the scans hold; this module gives a Google Cloud scan both:

* ``inventory``: the A, AAAA and CNAME records of every PUBLIC Cloud DNS zone. Zones and
  record sets both come from Cloud Asset Inventory (families ``dns_zones`` and
  ``dns_record_sets``), under the scan's existing cloudasset.viewer grant.
* ``held_public``: the external addresses the scan read (and whether that list is whole),
  the host names of its Cloud Run services, Cloud Functions, API gateways and App Engine
  apps, and the names of its Cloud Storage buckets (and whether that list is whole).

A record set is tied to its zone by number, never by DNS name. Cloud Asset Inventory names
a record set ``//dns.googleapis.com/projects/PROJECT_NUMBER/locations/LOCATION/
managedZones/ZONE_NUMBER/rrsets/...`` (its asset-names page), and a public and a private
zone may serve the same DNS name.

Field names, from the Cloud DNS v1 discovery document (vendored under tests/gcp_discovery):
a zone's ``id``, ``dnsName`` and ``visibility`` ("public zones are exposed to the
Internet"); a record set's ``name``, ``type``, ``rrdatas`` and ``routingPolicy``. A record
with a routing policy holds its data in ``geo.items[].rrdatas``, ``wrr.items[].rrdatas`` and
``primaryBackup.backupGeoTargets.items[].rrdatas``, and its health-checked Internet
addresses in ``externalEndpoints``. Internal load balancer targets are internal, so not
read. The held fields: an address's ``address``; an instance's ``natIP`` and
``externalIpv6``; a forwarding rule's ``IPAddress``; a Cloud SQL instance's
``ipAddresses[].ipAddress``; a GKE cluster's ``endpoint``; a Cloud Run service's
``status.url``; a function's ``serviceConfig.uri`` (2nd gen) or ``httpsTrigger.url`` (1st
gen); a gateway's and an App Engine app's ``defaultHostname``; a bucket's ``name``.

NEVER A FALSE CLEAN. A public zone Cloud Asset Inventory listed no record set for is a gap
that names it. The address list is whole only when every family it is read from listed
without a gap, and the bucket list only when the bucket listing had none. A host name no
scan holds is NOT called "not held": Cloud Run domain mappings and other services are not
read for their host names, so ``cnapp_outward`` reports it as not established.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Dict, Iterable, List, Mapping, Optional, Set
from urllib.parse import urlparse

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord, Snapshot, normalize

ZONES, RECORDS = "dns_zones", "dns_record_sets"
#: The most records stored per scan; past it the inventory says it was cut.
RECORD_CAP = 5000
_KEPT = ("A", "AAAA", "CNAME")
#: projects/<number>/[locations/<loc>/]managedZones/<zone number>/rrsets/... (the zone part)
_RRSET = re.compile(r"^//dns\.googleapis\.com/projects/([^/]+)/(?:locations/[^/]+/)?"
                    r"managedZones/([^/]+)/rrsets/")
#: The families the address list is read from. All must list whole for it to be whole.
ADDRESS_FAMILIES = ("addresses", "instances", "forwarding_rules", "sql_instances",
                    "gke_clusters")
#: A virtual-hosted Cloud Storage host whose bucket name has no dot. Google: "Names
#: containing dots require verification" of the domain, and "After you delete a bucket,
#: anyone can reuse its name for a new bucket", so only a dotless name is claimable.
_CLAIMABLE_BUCKET = re.compile(r"^([a-z0-9][a-z0-9_\-]*)\.storage\.googleapis\.com$")
_APP = "appengine.googleapis.com/Application"
_FUNCTION_V2 = "cloudfunctions.googleapis.com/Function"


def is_public_zone(r: AssetRecord) -> bool:
    """Only a zone that says it is public. Unlike Azure, Cloud DNS states no default, so
    a zone that does not say is left out of the outward view."""
    return str(G.prop(r, "visibility") or "").lower() == "public"


def _zone_name(r: AssetRecord) -> str:
    return str(G.prop(r, "dnsName") or "").strip().rstrip(".").lower()


def _zone_key(r: AssetRecord):
    return (r.project, str(G.prop(r, "id") or r.name))


def _texts(values: Iterable) -> List[str]:
    return [str(v).strip() for v in values or () if isinstance(v, str) and v.strip()]


def _targets(r: AssetRecord) -> List[str]:
    out = _texts(G.prop(r, "rrdatas"))
    policy = G.prop(r, "routingPolicy") or {}
    if not isinstance(policy, Mapping):
        return out
    items = []
    for kind in ("geo", "wrr"):
        items += list((policy.get(kind) or {}).get("items") or ())
    backup = policy.get("primaryBackup") or {}
    items += list((backup.get("backupGeoTargets") or {}).get("items") or ())
    checked = [backup.get("primaryTargets") or {}]
    for it in items:
        if isinstance(it, Mapping):
            out += _texts(it.get("rrdatas"))
            checked.append(it.get("healthCheckedTargets") or {})
    for c in checked:
        if isinstance(c, Mapping):
            out += _texts(c.get("externalEndpoints"))
    return list(dict.fromkeys(out))


def claimable_bucket(target) -> Optional[str]:
    """The bucket a target names when anyone could create it (a dotless name on the
    virtual-hosted Cloud Storage host), or None."""
    host = str(target or "").strip().rstrip(".").lower()
    if host == "c.storage.googleapis.com":     # Google's CNAME endpoint, not a bucket
        return None
    m = _CLAIMABLE_BUCKET.match(host)
    return m.group(1) if m else None


def records_by_zone(inv: Mapping[str, List[AssetRecord]]) -> Dict[tuple, List[AssetRecord]]:
    """(project number, zone number) -> the record sets Cloud Asset Inventory listed."""
    by_zone: Dict[tuple, List[AssetRecord]] = {}
    for r in inv.get(RECORDS, []):
        m = _RRSET.match(r.id)
        if m:
            by_zone.setdefault((r.project or m.group(1), m.group(2)), []).append(r)
    return by_zone


def bucket_names(snap: Snapshot) -> Set[str]:
    """Every bucket name the scope listed, from the raw rows (a project check sees only
    its own project's records, and a record may point at another project's bucket)."""
    out = set()
    for row in snap.rows.get("buckets", []):
        data = (row.get("resource") or {}).get("data") or {}
        name = str(data.get("name") or "").strip().lower()
        if name:
            out.add(name)
    return out


def _record(r: AssetRecord, zone: str) -> Optional[dict]:
    rtype = str(G.prop(r, "type") or "").upper()
    if rtype not in _KEPT:
        return None
    targets = _targets(r)
    if not targets:
        return None
    name = str(G.prop(r, "name") or "").strip().rstrip(".").lower()
    return {"zone": zone, "name": name or zone, "type": rtype, "targets": targets}


def inventory(snap: Snapshot, inv: Optional[Mapping[str, List[AssetRecord]]] = None) -> dict:
    """The public DNS records this scan read, in the shape ``cnapp_outward`` reads."""
    inv = normalize(snap) if inv is None else inv
    if ZONES in snap.gaps:
        return {"read": False, "zones": [], "records": [], "records_total": 0,
                "records_truncated": False,
                "gaps": [f"the Cloud DNS zones were not listed ({snap.gaps[ZONES]})"]}
    zones = sorted((z for z in inv.get(ZONES, []) if is_public_zone(z)), key=lambda z: z.id)
    gaps: List[str] = []
    if zones and RECORDS in snap.gaps:
        gaps.append(f"the record sets of no zone were read ({snap.gaps[RECORDS]})")
        zones_read = []
    else:
        zones_read = zones
    by_zone = records_by_zone(inv)
    records: List[dict] = []
    for z in zones_read:
        rows = by_zone.get(_zone_key(z))
        if not rows:
            gaps.append(f"zone {_zone_name(z)}: Cloud Asset Inventory listed no record set "
                        f"for it, so its records are not established")
            continue
        for r in rows:
            rec = _record(r, _zone_name(z))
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


def _addresses_of(inv: Mapping[str, List[AssetRecord]]) -> Iterable:
    for r in inv.get("addresses", []):
        yield G.prop(r, "address")
    for r in inv.get("instances", []):
        for nic in G.prop(r, "networkInterfaces") or ():
            if not isinstance(nic, Mapping):
                continue
            for ac in nic.get("accessConfigs") or ():
                yield ac.get("natIP") if isinstance(ac, Mapping) else None
            for ac in nic.get("ipv6AccessConfigs") or ():
                yield ac.get("externalIpv6") if isinstance(ac, Mapping) else None
    for r in inv.get("forwarding_rules", []):
        yield G.prop(r, "IPAddress")
    for r in inv.get("sql_instances", []):
        for m in G.prop(r, "ipAddresses") or ():
            yield m.get("ipAddress") if isinstance(m, Mapping) else None
    for r in inv.get("gke_clusters", []):
        yield G.prop(r, "endpoint")


def _hosts_of(inv: Mapping[str, List[AssetRecord]]) -> Iterable[str]:
    for r in inv.get("run_services", []):
        yield _url_host(G.prop(r, "status", "url"))
    for r in inv.get("functions", []):
        url = (G.prop(r, "serviceConfig", "uri") if r.asset_type == _FUNCTION_V2
               else G.prop(r, "httpsTrigger", "url"))
        yield _url_host(url)
    for r in inv.get("api_gateways", []):
        yield str(G.prop(r, "defaultHostname") or "")
    for r in inv.get("appengine", []):
        if r.asset_type == _APP:
            yield str(G.prop(r, "defaultHostname") or "")


#: Public names for engine/gcp_checks_network (GCP-NET-44).
zone_key, zone_name, targets = _zone_key, _zone_name, _targets


def held_public(snap: Snapshot, inv: Optional[Mapping[str, List[AssetRecord]]] = None) -> dict:
    """The public addresses and host names this scan holds."""
    inv = normalize(snap) if inv is None else inv
    gaps = [f"the {fam.replace('_', ' ')} were not listed ({snap.gaps[fam]})"
            for fam in ADDRESS_FAMILIES if fam in snap.gaps]
    addresses = set()
    for a in _addresses_of(inv):
        try:
            ip = ipaddress.ip_address(str(a or "").strip())
        except ValueError:
            continue
        if ip.is_global:
            addresses.add(str(ip))
    hosts = {h.strip().rstrip(".").lower() for h in _hosts_of(inv) if h and h.strip()}
    buckets = {str(G.prop(r, "name") or "").strip().lower() for r in inv.get("buckets", [])}
    return {"provider": "gcp", "read": not gaps, "gaps": gaps,
            "addresses": sorted(addresses), "hosts": sorted(hosts), "ids": [],
            "buckets": sorted(buckets - {""}), "buckets_read": "buckets" not in snap.gaps}
