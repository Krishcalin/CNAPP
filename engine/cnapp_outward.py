"""What the estate points at outside what MonitorCloud scans (attack surface feature 3).

An outside-in tool guesses which internet assets belong to a company. MonitorCloud does
not guess: it reads the customer's own records and shows where they point OUTWARD. Each
public DNS record a scan read (``dns_inventory``: an AWS scan's Route 53 zones, an Azure
scan's public Azure DNS zones, a Google Cloud scan's public Cloud DNS zones, an Oracle
Cloud scan's public DNS zones) is joined
against what every scan in the same set holds, and the organisation's account list
(``org_accounts``) against the accounts that are onboarded. An Azure or Google Cloud scan
says what it holds in ``held_public`` (``engine/azure_dns``, ``engine/gcp_dns``): its
public addresses, the host names of its apps, and (Azure) its public IP ids, which alias
records point at.

WHAT A ROW MEANS, AND NO MORE
------------------------------
* ``scanned`` / ``own_zone``: the target is held by a scanned resource, or is another
  name in one of the estate's own public zones. Counted, not listed.
* ``cloud_not_held``: the target is a hostname of a kind MonitorCloud records exactly (an
  Elastic Load Balancer's DNS name, a CloudFront domain or alternate domain, an S3 bucket,
  a Cloud Storage bucket when every Google Cloud scan listed its buckets whole) and no
  scan in the set holds it. It may be in an account that is not onboarded, or no
  longer exist (feature 6 / R53-06 decides takeover; this does not).
* ``cloud_unmatched``: a cloud service hostname of a kind MonitorCloud does not record
  (API Gateway, Lambda function URLs, Elastic Beanstalk, another cloud's services), an
  Azure or Google Cloud host name no scan of that cloud holds (most other services are
  not read for their host names), a Cloud Storage bucket when the bucket lists were not
  read whole, or an Azure alias to a resource no scan read. Whether a
  scan holds it is NOT ESTABLISHED, never "outside".
* ``address_not_held``: an A / AAAA address no scan in the set holds, claimed only when
  every account's address index and Elastic IP list was read whole; otherwise
  ``address_not_established``.
* ``address_released`` (feature 6): an ``address_not_held`` address that a scanned account
  HELD at an earlier scan (the hub's ``held_addresses`` history). The record still points
  at it; whoever the cloud provider next gives the address to receives the traffic. It
  does not say the address was taken: it may now belong to an account not onboarded.
* ``other_host``: any other hostname (a SaaS provider, a host elsewhere).

It never says "shadow IT" or "not yours": a target outside the scanned estate may be
on-premises, with another provider, or a vendor the customer chose. Pure: no network,
no cloud call; it reads stored scan payloads only.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Dict, Iterable, List, Mapping, Optional, Set, Tuple

#: Hostname suffixes of the AWS kinds whose hostnames a scan records exactly.
_ELB = (".elb.amazonaws.com", ".elb.amazonaws.com.cn")
_CLOUDFRONT = (".cloudfront.net", ".cloudfront.cn")
#: <bucket>.s3.amazonaws.com, <bucket>.s3.<region>.amazonaws.com,
#: <bucket>.s3-website-<region>.amazonaws.com, <bucket>.s3-website.<region>.amazonaws.com
_S3_HOST = re.compile(r"^(?P<bucket>[a-z0-9][a-z0-9.\-]*?)\.s3([.-][a-z0-9.\-]*)?\.amazonaws\.com(\.cn)?$")
#: an alias straight at a regional website endpoint (the bucket is the record's name)
_S3_WEBSITE_ENDPOINT = re.compile(r"^s3-website[.-][a-z0-9\-]+(\.[a-z0-9\-]+)?\.amazonaws\.com(\.cn)?$")

#: Google Cloud Storage behind a custom domain: a CNAME to c.storage.googleapis.com, where
#: the record's name IS the bucket's, or the virtual-hosted BUCKET.storage.googleapis.com.
_GCS_CNAME = "c.storage.googleapis.com"
_GCS_HOST = re.compile(r"^(?P<bucket>[a-z0-9][a-z0-9._\-]*)\.storage\.googleapis\.com$")

#: Cloud service hostname suffixes whose resources MonitorCloud does not record by
#: hostname: (suffix, provider, service). A target under one of them is not established.
CLOUD_SUFFIXES: Tuple[Tuple[str, str, str], ...] = (
    (".execute-api.amazonaws.com", "aws", "API Gateway"),
    (".lambda-url.amazonaws.com", "aws", "Lambda function URL"),
    (".on.aws", "aws", "an AWS service endpoint"),
    (".elasticbeanstalk.com", "aws", "Elastic Beanstalk"),
    (".awsapprunner.com", "aws", "App Runner"),
    (".awsglobalaccelerator.com", "aws", "Global Accelerator"),
    (".amazonaws.com", "aws", "an AWS service endpoint"),
    (".amazonaws.com.cn", "aws", "an AWS service endpoint"),
    (".azurewebsites.net", "azure", "App Service"),
    (".cloudapp.azure.com", "azure", "a public IP DNS name"),
    (".azureedge.net", "azure", "Azure CDN"),
    (".azurefd.net", "azure", "Front Door"),
    (".trafficmanager.net", "azure", "Traffic Manager"),
    (".blob.core.windows.net", "azure", "Blob Storage"),
    (".web.core.windows.net", "azure", "a static website"),
    (".run.app", "gcp", "Cloud Run"),
    (".appspot.com", "gcp", "App Engine"),
    (".cloudfunctions.net", "gcp", "Cloud Functions"),
    (".storage.googleapis.com", "gcp", "Cloud Storage"),
)

OUTSIDE = ("address_released", "cloud_not_held", "cloud_unmatched", "address_not_held",
           "address_not_established", "other_host")
ROW_CAP = 1000
LIMITS = ("AWS Route 53, Azure DNS and Google Cloud DNS public zones are read. Cloud DNS "
          "records come from Cloud Asset Inventory, which updates on its own schedule, so a "
          "change made shortly before a scan may not show yet.",
          "An Azure host name is matched against the App Service apps, their deployment "
          "slots and the storage accounts the scans read. When none holds it, whether it "
          "exists is not established: other Azure services are not read for their host "
          "names.",
          "A Google Cloud host name is matched against the Cloud Run services, Cloud "
          "Functions, API gateways and App Engine apps the scans read, and a Cloud Storage "
          "host against their buckets. When none holds it, whether it exists is not "
          "established: Cloud Run domain mappings and other Google Cloud services are not "
          "read for their host names.",
          "A Google Cloud scan's address list holds the external addresses of its reserved "
          "addresses, VM instances, forwarding rules, Cloud SQL instances and GKE cluster "
          "endpoints.",
          "A Kubernetes cluster's scan holds the addresses and host names of its "
          "LoadBalancer Services' and Ingresses' load balancers. A cluster has no DNS "
          "zones of its own.",
          "An Oracle Cloud scan reads its public (GLOBAL) DNS zones and holds its reserved "
          "and ephemeral public IP addresses; host names of Oracle services are not read.")
#: Why a host name another cloud's scan holds counts as scanned, by provider.
_HELD_BY = {"azure": "a scanned app or storage account holds it",
            "gcp": "a scanned Cloud Run service, function, API gateway or App Engine app holds it",
            "kubernetes": "a scanned cluster's LoadBalancer Service or Ingress holds it",
            "oracle": "a scanned Oracle Cloud tenancy holds it"}
#: Said when the view was given the held-address history (feature 6).
RELEASED_LIMITS = (
    "A released address is known only from the scans MonitorCloud has kept a record of. "
    "An address released before an account's first recorded scan, or more than 90 days "
    "ago, is shown as an address no scanned account holds.",
    "The address history covers Elastic IPs and the addresses of interfaces attached to "
    "an instance or a task. Another interface's address is not recorded.",)


def _host(v) -> str:
    return str(v or "").strip().rstrip(".").lower()


def _ip(v) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _nodes(graph: Optional[Mapping]) -> Iterable[Mapping]:
    for n in (graph or {}).get("nodes") or ():
        if isinstance(n, Mapping):
            yield n


def _prop(n: Mapping, key: str):
    """A node prop from a stored graph, whose props may be nested or flattened."""
    props = n.get("props")
    if isinstance(props, Mapping) and key in props:
        return props[key]
    return n.get(key)


def public_addresses(payload: Mapping) -> Tuple[Set[str], bool]:
    """(the public addresses one stored scan holds, whether that list is whole).

    Whole means the address index was stored untruncated with no region unread, the
    Elastic IP list was read, and the scan skipped no region. Only then may an address
    the scan lacks be called released (feature 6). A private, shared or reserved
    address is left out: nobody outside can be given it."""
    out: Set[str] = set()
    hp = payload.get("held_public")
    if isinstance(hp, Mapping):
        # another cloud's scan (an Azure scan): its own public address list
        for a in hp.get("addresses") or ():
            ip = _ip(a)
            if ip and ipaddress.ip_address(ip).is_global:
                out.add(ip)
        return out, bool(hp.get("read")) and not hp.get("gaps")
    idx, eips = payload.get("net_index"), payload.get("elastic_ips")
    whole = (isinstance(idx, Mapping) and not idx.get("addresses_truncated")
             and not idx.get("gaps") and isinstance(eips, Mapping) and bool(eips.get("read"))
             and not (payload.get("coverage") or {}).get("unscanned_regions"))
    raw = [row[0] for row in ((idx.get("addresses") or ()) if isinstance(idx, Mapping) else ())
           if isinstance(row, (list, tuple)) and row]
    raw += list((eips.get("addresses") or ()) if isinstance(eips, Mapping) else ())
    for a in raw:
        ip = _ip(a)
        if ip and ipaddress.ip_address(ip).is_global:
            out.add(ip)
    return out, whole


def held(payloads: Mapping[str, Mapping]) -> Dict[str, object]:
    """What the scans in ``payloads`` hold, by hostname and address.

    ``hosts``: load balancer DNS names, CloudFront domains and alternate domains.
    ``buckets``: S3 bucket names. ``addresses``: every address in each scan's address
    index, and its Elastic IPs. ``addresses_complete``: every one of those was read whole.
    ``other_hosts``: host name -> provider, from another cloud's ``held_public``;
    ``ids``: the resource ids (lower-case) an alias record may point at.
    """
    hosts: Set[str] = set()
    buckets: Set[str] = set()
    addresses: Set[str] = set()
    other_hosts: Dict[str, str] = {}
    ids: Set[str] = set()
    complete = True
    gcp_buckets: Set[str] = set()
    gcp_seen, gcp_whole = False, True
    for p in payloads.values():
        hp = p.get("held_public")
        if isinstance(hp, Mapping):
            # another cloud's scan: what it holds, and whether its address list is whole.
            # The AWS address index and Elastic IP list are AWS reads, so not asked of it.
            prov = str(hp.get("provider") or "")
            addresses |= {ip for ip in (_ip(a) for a in hp.get("addresses") or ()) if ip}
            for x in hp.get("hosts") or ():
                if _host(x):
                    other_hosts.setdefault(_host(x), prov)
            ids |= {str(x).lower() for x in hp.get("ids") or () if x}
            if not hp.get("read") or hp.get("gaps"):
                complete = False
            if prov == "gcp":
                # an older scan stored no bucket list: not whole, so never "not held"
                gcp_buckets |= {_host(b) for b in hp.get("buckets") or () if b}
                gcp_seen = True
                gcp_whole = gcp_whole and bool(hp.get("buckets_read"))
            continue
        for n in _nodes(p.get("graph_full")):
            kind = n.get("kind")
            if kind == "LoadBalancer" and _prop(n, "dns"):
                hosts.add(_host(_prop(n, "dns")))
            elif kind == "CloudFrontDistribution":
                if _prop(n, "domain"):
                    hosts.add(_host(_prop(n, "domain")))
                for a in str(_prop(n, "aliases") or "").split(","):
                    if a.strip():
                        hosts.add(_host(a))
            elif kind == "S3Bucket":
                nid = str(n.get("id") or "")
                name = _prop(n, "name") or (nid.split(":::", 1)[1] if ":::" in nid else "")
                if name:
                    buckets.add(_host(name))
        idx = p.get("net_index")
        if isinstance(idx, Mapping):
            for row in idx.get("addresses") or ():
                ip = _ip(row[0]) if isinstance(row, (list, tuple)) and row else None
                if ip:
                    addresses.add(ip)
            if idx.get("addresses_truncated") or idx.get("gaps"):
                complete = False
        else:
            complete = False
        eips = p.get("elastic_ips")
        if isinstance(eips, Mapping):
            addresses |= {ip for ip in (_ip(a) for a in eips.get("addresses") or ()) if ip}
            if not eips.get("read"):
                complete = False
        else:
            complete = False
    return {"hosts": hosts, "buckets": buckets, "addresses": addresses,
            "addresses_complete": complete, "other_hosts": other_hosts, "ids": ids,
            "gcp_buckets": gcp_buckets, "gcp_buckets_complete": gcp_seen and gcp_whole}


#: How many own-zone names one record is followed through before the walk stops.
CHAIN_DEPTH = 8


def names_pointing_at(payloads: Mapping[str, Mapping]) -> Dict[str, object]:
    """Which public DNS names point at which scanned resource (attack surface feature 7).

    ``names``: {account: {graph node id: [record name, ...]}}. A record is followed to
    the node that holds its target: a load balancer's DNS name, a CloudFront domain or
    alternate domain, an S3 bucket, or an address in a scan's address index. A target
    that is another name in the same set of records is followed through it, up to
    ``CHAIN_DEPTH`` names. ``read``: every scan's DNS inventory was read whole, so a
    node with no name here has none in the zones read; when False that is not known.
    """
    hosts: Dict[str, Tuple[str, str]] = {}
    buckets: Dict[str, Tuple[str, str]] = {}
    addrs: Dict[str, List[Tuple[str, str]]] = {}
    records: Dict[str, List[str]] = {}
    read = True
    for acct in sorted(payloads):
        p = payloads[acct]
        for n in _nodes(p.get("graph_full")):
            kind, nid = n.get("kind"), str(n.get("id") or "")
            if kind == "LoadBalancer" and _prop(n, "dns"):
                hosts.setdefault(_host(_prop(n, "dns")), (acct, nid))
            elif kind == "CloudFrontDistribution":
                for h in [_prop(n, "domain")] + str(_prop(n, "aliases") or "").split(","):
                    if _host(h):
                        hosts.setdefault(_host(h), (acct, nid))
            elif kind == "S3Bucket":
                name = _prop(n, "name") or (nid.split(":::", 1)[1] if ":::" in nid else "")
                if name:
                    buckets.setdefault(_host(name), (acct, nid))
        idx = p.get("net_index")
        for row in (idx.get("addresses") or ()) if isinstance(idx, Mapping) else ():
            ip = _ip(row[0]) if isinstance(row, (list, tuple)) and len(row) == 2 else None
            if ip:
                addrs.setdefault(ip, []).extend(
                    (acct, str(i)) for cands in row[1] or () for i in (cands or ()))
        inv = p.get("dns_inventory")
        if not isinstance(inv, Mapping) or not inv.get("read") or inv.get("gaps") \
                or inv.get("records_truncated"):
            read = False
        for r in (inv.get("records") or ()) if isinstance(inv, Mapping) else ():
            records.setdefault(_host(r.get("name")), []).extend(
                str(t) for t in r.get("targets") or ())

    def holders(name: str, target: str, depth: int, seen: Set[str]) -> List[Tuple[str, str]]:
        ip = _ip(target)
        if ip is not None:
            return list(addrs.get(ip, ()))
        t = _host(target)
        if t in hosts:
            return [hosts[t]]
        m = _S3_HOST.match(t)
        bucket = m.group("bucket") if m else (_host(name) if _S3_WEBSITE_ENDPOINT.match(t) else "")
        if bucket:
            return [buckets[bucket]] if bucket in buckets else []
        if t in records and t not in seen and depth < CHAIN_DEPTH:
            seen = seen | {t}
            return [h for nxt in records[t] for h in holders(t, nxt, depth + 1, seen)]
        return []

    names: Dict[str, Dict[str, Set[str]]] = {}
    for name in sorted(records):
        for target in records[name]:
            for acct, nid in holders(name, target, 0, {name}):
                names.setdefault(acct, {}).setdefault(nid, set()).add(name)
    return {"names": {a: {n: sorted(v) for n, v in by.items()} for a, by in names.items()},
            "read": read}


def classify(name: str, target: str, zones: Set[str], h: Mapping) -> Tuple[str, str, str]:
    """(class, provider, why) for one record target."""
    if str(target).startswith("/subscriptions/"):
        # an Azure alias record: the target is the id of the resource it takes its value from
        if str(target).lower() in h.get("ids", ()):
            return ("scanned", "azure",
                    "the alias points at a public IP address a scanned subscription holds")
        return ("cloud_unmatched", "azure",
                "an Azure alias to a resource no scan in this set read, so whether it still "
                "exists is not established")
    ip = _ip(target)
    if ip is not None:
        if ip in h["addresses"]:
            return "scanned", "", "a scanned resource holds this address"
        if not h["addresses_complete"]:
            return ("address_not_established", "",
                    "a scan's address list was not read whole, so whether a scanned "
                    "account holds this address is not established")
        return "address_not_held", "", "no scanned account holds this address"
    t = _host(target)
    if t in h["hosts"]:
        return "scanned", "aws", "a scanned load balancer or CloudFront distribution holds it"
    if t in h.get("other_hosts", {}):
        prov = h["other_hosts"][t]
        return "scanned", prov, _HELD_BY.get(prov, "a scanned resource holds it")
    gcs = None if t == _GCS_CNAME else _GCS_HOST.match(t)
    if t == _GCS_CNAME or gcs:
        bucket = _host(name) if gcs is None else gcs.group("bucket")
        if bucket in h.get("gcp_buckets", ()):
            return "scanned", "gcp", f"a scanned project holds the Cloud Storage bucket {bucket}"
        if h.get("gcp_buckets_complete"):
            return ("cloud_not_held", "gcp",
                    f"no scanned project holds a Cloud Storage bucket named {bucket}")
        return ("cloud_unmatched", "gcp",
                f"Cloud Storage: no Google Cloud scan in this set listed its buckets whole, "
                f"so whether a scanned project holds the bucket {bucket} is not established")
    m = _S3_HOST.match(t)
    bucket = m.group("bucket") if m else (_host(name) if _S3_WEBSITE_ENDPOINT.match(t) else "")
    if bucket:
        if bucket in h["buckets"]:
            return "scanned", "aws", f"a scanned account holds the bucket {bucket}"
        return ("cloud_not_held", "aws",
                f"no scanned account holds an S3 bucket named {bucket}")
    if t.endswith(_ELB):
        return "cloud_not_held", "aws", "no scanned account holds this load balancer"
    if t.endswith(_CLOUDFRONT):
        return "cloud_not_held", "aws", "no scanned account holds this CloudFront distribution"
    if any(t == z or t.endswith("." + z) for z in zones):
        return "own_zone", "", "another name in one of the estate's own public zones"
    for suffix, provider, service in CLOUD_SUFFIXES:
        if t.endswith(suffix):
            return ("cloud_unmatched", provider,
                    f"{service}: MonitorCloud does not record this service's hostnames, "
                    f"so whether a scanned resource holds it is not established")
    return "other_host", "", "a host outside the cloud services MonitorCloud reads"


def view(payloads: Mapping[str, Mapping], onboarded: Iterable[str],
         released: Optional[Mapping[str, Mapping]] = None) -> dict:
    """The outward view over the scans in ``payloads`` (account or scope -> stored payload).

    Lists every record target outside the scanned estate (``OUTSIDE``), with counts for
    every class, the organisation's ACTIVE accounts that are not onboarded, and what the
    view could not read. ``released`` is the hub's history of addresses a scanned
    account held and released (address -> ``{account, last_seen, released_at}``); None
    when the caller keeps no history, and then no row is classed ``address_released``."""
    onboarded = {str(a) for a in onboarded}
    h = held(payloads)
    zones: Set[str] = set()
    for p in payloads.values():
        inv = p.get("dns_inventory")
        if isinstance(inv, Mapping):
            zones |= {_host(z) for z in inv.get("zones") or ()}
    rows: List[dict] = []
    counts: Dict[str, int] = {}
    gaps: List[str] = []
    org: Dict[str, dict] = {}
    for acct in sorted(payloads):
        p = payloads[acct]
        inv = p.get("dns_inventory")
        who = "Scope" if "held_public" in p else "Account"
        if not isinstance(inv, Mapping) and \
                (p.get("held_public") or {}).get("provider") == "kubernetes":
            pass                            # a cluster holds targets; it has no zones
        elif not isinstance(inv, Mapping):
            gaps.append(f"Scope {acct}: its latest scan read no DNS records (the scan is "
                        f"older than this view, or its DNS zones were not read)."
                        if who == "Scope" else
                        f"Account {acct}: its latest scan read no DNS records (the scan "
                        f"is older than this view, or its Route 53 section did not run).")
        else:
            gaps += [f"{who} {acct}: {g}." for g in inv.get("gaps") or ()]
            if inv.get("records_truncated"):
                gaps.append(f"{who} {acct}: only {len(inv.get('records') or [])} of "
                            f"{inv.get('records_total')} DNS records were stored.")
            for r in inv.get("records") or ():
                for target in r.get("targets") or ():
                    cls, provider, why = classify(r.get("name", ""), target, zones, h)
                    was = (released or {}).get(_ip(target) or "") \
                        if cls == "address_not_held" else None
                    if was:
                        cls = "address_released"
                        why = (f"account {was.get('account')} held this address at an "
                               f"earlier scan and no scanned account holds it now. Whoever "
                               f"the cloud provider gives it to next receives the traffic "
                               f"for this name")
                    counts[cls] = counts.get(cls, 0) + 1
                    if cls in OUTSIDE:
                        rows.append({"account": acct, "zone": r.get("zone", ""),
                                     "name": r.get("name", ""), "type": r.get("type", ""),
                                     "target": target, "class": cls, "provider": provider,
                                     "why": why,
                                     **({"last_held_by": str(was.get("account") or ""),
                                         "last_held_at": was.get("last_seen"),
                                         "released_at": was.get("released_at")}
                                        if was else {})})
        oa = p.get("org_accounts")
        if isinstance(oa, Mapping) and oa.get("read"):
            for a in oa.get("accounts") or ():
                aid = str(a.get("id") or "")
                if aid and a.get("status") == "ACTIVE" and aid not in onboarded:
                    org.setdefault(aid, {"id": aid, "name": a.get("name", ""),
                                         "scanned": False, "listed_by": acct})
    if not h["addresses_complete"]:
        gaps.append("An address index or Elastic IP list (or another cloud's public address "
                    "list) was not read whole, so an address no scan holds is reported as not "
                    "established.")
    order = {c: i for i, c in enumerate(OUTSIDE)}
    rows.sort(key=lambda r: (order[r["class"]], r["name"], r["target"]))
    return {"records": rows[:ROW_CAP], "records_total": len(rows),
            "records_truncated": len(rows) > ROW_CAP, "counts": counts,
            "org_accounts_not_onboarded": [org[k] for k in sorted(org)],
            "org_listed": any(isinstance(p.get("org_accounts"), Mapping)
                              and p["org_accounts"].get("read") for p in payloads.values()),
            "coverage": {"complete": not gaps, "gaps": gaps,
                         "limits": list(LIMITS) + (list(RELEASED_LIMITS)
                                                   if released is not None else [])}}
