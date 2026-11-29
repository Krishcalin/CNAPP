"""Oracle Cloud (OCI) inventory, first slice (docs/MULTICLOUD_ROADMAP.md, provider order
step 5): what one scan reads through the OCI Identity API, and how a refusal is recorded.

Each read is declared once in ``READS`` with the grant Oracle's policy references give
the operation:

* ``compartments``: ListCompartments over the tenancy's whole subtree (``inspect
  compartments``);
* ``users``: ListUsers at the tenancy (``inspect users``);
* ``api_keys``: ListApiKeys for each active user (``read users``);
* ``regions``: ListRegionSubscriptions (``inspect tenancies``), the READY regions every
  regional read below runs in;
* ``security_lists``: ListSecurityLists in each region and compartment (``inspect
  security-lists``);
* ``buckets``: ListBuckets in each region and compartment (``inspect buckets``), then
  ``bucket_details``: GetBucket for each one (``read buckets``), which holds
  ``public_access_type``. GetNamespace needs no permission without a compartment.

* ``cloud_guard``: Cloud Guard's configuration (GetCloudGuard, ``inspect
  cloud-guard-config``: "view cloud guard enablement status"), in the home region;
* ``availability_domains`` (ListAvailabilityDomains, ``inspect compartments``), then
  ``public_ips_regional`` (ListPublicIps, scope REGION, ``read public-ips``) and
  ``public_ips_ad`` (ListPublicIps, scope AVAILABILITY_DOMAIN, ``inspect private-ips``,
  which ephemeral public IPs need) in each region and compartment;
* ``dns_zones``: the public (GLOBAL) zones of each compartment (ListZones, ``inspect
  dns-zones``), then ``dns_records``: GetZoneRecords for each (``read dns-records`` and
  ``read dns-zones``, both required).

The access graph (``engine/oracle_graph``) adds, each with the grant Oracle's IAM and Core
Services policy references give it:

* ``policies``: ListPolicies in the tenancy and each compartment (``inspect policies``;
  "the operation to list policies includes the contents of the policies themselves");
* ``dynamic_groups``: ListDynamicGroups at the tenancy (``inspect dynamic-groups``), with
  each group's ``matching_rule``;
* ``groups``: ListGroups at the tenancy (``inspect groups``), then ``group_memberships``:
  ListUserGroupMemberships for each group (GROUP_INSPECT and USER_INSPECT: ``inspect
  groups`` and ``inspect users``; the operation needs a user or a group to filter by);
* ``instances``: ListInstances in each region and compartment (INSTANCE_READ: ``read
  instances``), with each instance's ``compartment_id`` and ``defined_tags``;
* ``subnets``: ListSubnets (SUBNET_READ: ``inspect subnets``), with each subnet's
  ``security_list_ids`` and ``prohibit_internet_ingress``;
* ``route_tables``: ListRouteTables (ROUTE_TABLE_READ: ``inspect route-tables``) and
  ``internet_gateways``: ListInternetGateways (INTERNET_GATEWAY_READ: ``inspect
  internet-gateways``), so a subnet's route to an enabled internet gateway is established;
* ``vnic_attachments``: ListVnicAttachments (``inspect vnic-attachments``, "also need
  ``inspect instances``"), then ``vnics``: GetVnic for each attached VNIC (VNIC_READ:
  ``inspect vnics``), with its ``public_ip``, ``subnet_id`` and ``nsg_ids``.

Not read, and why: the audit retention setting (Oracle's Audit policy reference names its
permission, AUDIT_CONFIGURATION, but no verb and resource type that grant it); the rules of
network security groups (ListNetworkSecurityGroupSecurityRules needs ``use
network-security-groups``, above the read-only ``inspect``/``read`` grammar: an owner
decision); Vault keys (each vault answers on its own management endpoint, a host the
endpoint registry cannot pin in advance).

OCI Search is not read in this slice. Oracle says what Search returns "depend[s] on the
permissions you have in place for the resource type", so a Search inventory is whole only
under a grant on every type, which the read grammar refuses (``all-resources`` covers data).

THE INVARIANTS, shared with ``engine/gcp_inventory``:

* **Denied is a gap, never an empty list.** A refused read leaves its checks NOT EVALUATED
  with the permission in ``denied``. A list that really is empty says so.
* **One user's failed key read is that user's gap.** A read that failed for every user is a
  gap; one that failed for some says how many in ``partial``.
* **More users than ``MAX_USERS`` makes the key read a gap**, never a partial answer, and
  more than ``MAX_TARGETS`` region-and-compartment pairs makes a regional read a gap.
* **A regional read is per target.** One region, compartment or bucket that fails is that
  target's gap; the read says how many it missed. Compartments that could not be listed
  leave the root compartment the only one read, and the read says so.
* **Freshness is recorded.** ``collected_at`` is stamped, so a key's age is judged against
  the scan, never against today; 0 leaves the age check NOT EVALUATED.

The rows are the SDK's models as ``oci.util.to_dict`` gives them (snake_case keys, RFC 3339
times), so a recorded snapshot replays offline. Pure: no SDK, no I/O.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Protocol, Tuple

from engine import cnapp_ref
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable

#: An API-key connection's fields, checked by the hub before anything is stored and by
#: the client before any request (one definition, so the two cannot disagree).
OCID = re.compile(r"^ocid1\.[a-z0-9]+\.[a-z0-9-]+\.[a-z0-9-]*\.[a-z0-9]+$")
FINGERPRINT = re.compile(r"^([0-9a-f]{2}:){15}[0-9a-f]{2}$")
REGION = re.compile(r"^[a-z]+(-[a-z]+)+-[0-9]+$")


def connection_problem(tenancy: str, user: str, fingerprint: str, region: str,
                       private_key: str) -> str:
    """Why an API-key connection cannot be used as given, or ''."""
    if not OCID.match(tenancy or "") or not (tenancy or "").startswith("ocid1.tenancy."):
        return "the tenancy must be a tenancy OCID (ocid1.tenancy...)"
    if not OCID.match(user or "") or not (user or "").startswith("ocid1.user."):
        return "the user must be a user OCID (ocid1.user...)"
    if not FINGERPRINT.match((fingerprint or "").lower()):
        return "the fingerprint must be the API key's fingerprint (16 pairs, aa:bb:...)"
    if not REGION.match(region or ""):
        return "the region must be an OCI region name, such as us-ashburn-1"
    key = private_key or ""
    if "PRIVATE KEY-----" not in key:
        return "the private key must be the API key's PEM file"
    if "ENCRYPTED" in key:
        return ("the private key is protected by a passphrase; this release needs a key "
                "without one")
    return ""


#: More active users than this makes the API-key read a gap.
MAX_USERS = 5000
#: More region-and-compartment pairs (or buckets) than this makes a regional read a gap.
MAX_TARGETS = 5000


@dataclass(frozen=True)
class Read:
    name: str
    operation: str
    permission: str                 # an OCI policy grant, engine/aws_checkdef's grammar
    noun: str
    #: further grants the operation needs (GetZoneRecords needs two)
    also: Tuple[str, ...] = ()

    @property
    def grants(self) -> Tuple[str, ...]:
        return (self.permission,) + self.also


READS: Dict[str, Read] = {r.name: r for r in (
    Read("compartments", "ListCompartments", "inspect compartments", "compartments"),
    Read("users", "ListUsers", "inspect users", "IAM users"),
    Read("api_keys", "ListApiKeys", "read users", "API keys"),
    Read("regions", "ListRegionSubscriptions", "inspect tenancies", "subscribed regions"),
    Read("security_lists", "ListSecurityLists", "inspect security-lists", "security lists"),
    Read("buckets", "ListBuckets", "inspect buckets", "buckets"),
    Read("bucket_details", "GetBucket", "read buckets", "bucket settings"),
    Read("cloud_guard", "GetCloudGuard", "inspect cloud-guard-config",
         "Cloud Guard configuration"),
    Read("availability_domains", "ListAvailabilityDomains", "inspect compartments",
         "availability domains"),
    Read("public_ips_regional", "ListPublicIps", "read public-ips", "regional public IPs"),
    Read("public_ips_ad", "ListPublicIps", "inspect private-ips",
         "availability-domain public IPs"),
    Read("dns_zones", "ListZones", "inspect dns-zones", "public DNS zones"),
    Read("dns_records", "GetZoneRecords", "read dns-records", "DNS records",
         also=("read dns-zones",)),
    Read("policies", "ListPolicies", "inspect policies", "IAM policies"),
    Read("dynamic_groups", "ListDynamicGroups", "inspect dynamic-groups", "dynamic groups"),
    Read("groups", "ListGroups", "inspect groups", "groups"),
    Read("group_memberships", "ListUserGroupMemberships", "inspect groups",
         "group memberships", also=("inspect users",)),
    Read("instances", "ListInstances", "read instances", "compute instances"),
    Read("subnets", "ListSubnets", "inspect subnets", "subnets"),
    Read("route_tables", "ListRouteTables", "inspect route-tables", "route tables"),
    Read("internet_gateways", "ListInternetGateways", "inspect internet-gateways",
         "internet gateways"),
    Read("vnic_attachments", "ListVnicAttachments", "inspect vnic-attachments",
         "VNIC attachments", also=("inspect instances",)),
    Read("vnics", "GetVnic", "inspect vnics", "VNICs"),
)}


class IdentitySource(Protocol):
    """The Identity reads a scan makes. Each returns the whole list or raises
    ``ReadDenied`` (``action`` = the permission), ``ReadThrottled`` or ``ReadUnavailable``;
    never a partial list as if it were whole. ``providers/oracle_client`` has the real one."""

    def list_compartments(self, tenancy: str) -> List[dict]: ...

    def list_users(self, tenancy: str) -> List[dict]: ...

    def list_api_keys(self, user_id: str) -> List[dict]: ...

    def list_region_subscriptions(self, tenancy: str) -> List[dict]: ...

    def list_security_lists(self, region: str, compartment: str) -> List[dict]: ...

    def get_namespace(self, region: str) -> str: ...

    def list_buckets(self, region: str, namespace: str, compartment: str) -> List[dict]: ...

    def get_bucket(self, region: str, namespace: str, name: str) -> dict: ...

    def get_cloud_guard_configuration(self, region: str, tenancy: str) -> dict: ...

    def list_availability_domains(self, region: str, tenancy: str) -> List[dict]: ...

    def list_public_ips(self, region: str, scope: str, compartment: str,
                        availability_domain: str = "") -> List[dict]: ...

    def list_zones(self, region: str, compartment: str) -> List[dict]: ...

    def get_zone_records(self, region: str, zone_id: str) -> List[dict]: ...

    def list_policies(self, compartment: str) -> List[dict]: ...

    def list_dynamic_groups(self, tenancy: str) -> List[dict]: ...

    def list_groups(self, tenancy: str) -> List[dict]: ...

    def list_user_group_memberships(self, tenancy: str, group_id: str) -> List[dict]: ...

    def list_instances(self, region: str, compartment: str) -> List[dict]: ...

    def list_subnets(self, region: str, compartment: str) -> List[dict]: ...

    def list_route_tables(self, region: str, compartment: str) -> List[dict]: ...

    def list_internet_gateways(self, region: str, compartment: str) -> List[dict]: ...

    def list_vnic_attachments(self, region: str, compartment: str) -> List[dict]: ...

    def get_vnic(self, region: str, vnic_id: str) -> dict: ...


def tenancy_of(scope_uid: str) -> str:
    """The tenancy OCID a scope is. Users and API keys live at the tenancy, so only a
    tenancy is scanned in this slice; a compartment is refused rather than half-read."""
    ref = cnapp_ref.parse_scope_uid(scope_uid)
    if ref.provider != "oracle":
        raise ValueError(f"{scope_uid} is not an Oracle Cloud scope")
    if ref.kind != "tenancy":
        raise ValueError(f"{scope_uid} is a {ref.kind}: an Oracle Cloud scan runs on the "
                         f"tenancy, which holds the users and API keys")
    return ref.native_id


@dataclass
class Snapshot:
    """Everything one collection saw. JSON-able, so it replays through the checks."""
    scope_uid: str
    tenancy: str = ""
    rows: Dict[str, List[dict]] = field(default_factory=dict)
    #: read name -> why its answer is incomplete. A read here is NOT EVALUATED.
    gaps: Dict[str, str] = field(default_factory=dict)
    #: read name -> the permission that was refused.
    denied: Dict[str, str] = field(default_factory=dict)
    #: read name -> how many of its targets could not be read (the rest were).
    partial: Dict[str, str] = field(default_factory=dict)
    caveats: List[str] = field(default_factory=list)
    calls: int = 0
    collected_at: float = 0.0

    def to_dict(self) -> dict:
        return {"scope_uid": self.scope_uid, "tenancy": self.tenancy, "rows": self.rows,
                "gaps": self.gaps, "denied": self.denied, "partial": self.partial,
                "caveats": self.caveats, "calls": self.calls,
                "collected_at": self.collected_at}

    @classmethod
    def from_dict(cls, d: Mapping) -> "Snapshot":
        return cls(scope_uid=d["scope_uid"], tenancy=d.get("tenancy", ""),
                   rows={k: list(v) for k, v in d.get("rows", {}).items()},
                   gaps=dict(d.get("gaps", {})), denied=dict(d.get("denied", {})),
                   partial=dict(d.get("partial", {})), caveats=list(d.get("caveats", [])),
                   calls=int(d.get("calls", 0)),
                   collected_at=float(d.get("collected_at", 0.0)))


def _outcome(snap: Snapshot, name: str, e: Exception) -> str:
    """The gap text for a read that did not complete, recording a refusal's permission."""
    if isinstance(e, ReadDenied):
        snap.denied[name] = getattr(e, "action", "") or READS[name].permission
        return f"the read was refused ({e})"
    if isinstance(e, ReadThrottled):
        return f"the read was throttled after retries ({e})"
    return f"the read could not be completed ({e})"


def _active(user: Mapping) -> bool:
    return str(user.get("lifecycle_state") or "").upper() == "ACTIVE"


def _per_target(snap: Snapshot, name: str, targets: List[Tuple[str, Callable[[], object]]],
                key: str = "items") -> None:
    """Run one read over its targets, one row each; a failed target is its own gap."""
    if len(targets) > MAX_TARGETS:
        snap.rows[name] = []
        snap.gaps[name] = (f"{len(targets)} targets exceed the limit of {MAX_TARGETS}; none "
                           f"was read, rather than some")
        return
    rows, failed = [], 0
    for target, call in targets:
        row: Dict[str, object] = {"target": target}
        try:
            row[key] = call()
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            row["gap"] = _outcome(snap, name, e)
            failed += 1
        snap.calls += 1
        rows.append(row)
    snap.rows[name] = rows
    if targets and failed == len(targets):
        snap.gaps[name] = (f"the {READS[name].noun} of none of the {len(targets)} target(s) "
                           f"could be read")
    elif failed:
        snap.partial[name] = (f"the {READS[name].noun} of {failed} of {len(targets)} "
                              f"target(s) could not be read")


def _regional(source: IdentitySource, snap: Snapshot) -> None:
    """The regional reads: security lists, and buckets with their settings."""
    try:
        snap.rows["regions"] = list(source.list_region_subscriptions(snap.tenancy))
    except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
        snap.rows["regions"] = []
        snap.gaps["regions"] = _outcome(snap, "regions", e)
    snap.calls += 1
    if "regions" in snap.gaps:
        why = "the subscribed regions were not listed, so no regional read ran"
        for name in _REGIONAL:
            snap.rows[name], snap.gaps[name] = [], why
        return
    regions = sorted({str(r.get("region_name")) for r in snap.rows["regions"]
                      if str(r.get("status") or "").upper() == "READY" and r.get("region_name")})
    compartments = [snap.tenancy]
    if "compartments" in snap.gaps:
        for name in ("security_lists", "buckets", "instances", "subnets", "route_tables",
                     "internet_gateways", "vnic_attachments"):
            snap.partial[name] = ("the compartments were not listed, so only the root "
                                  "compartment was read")
    else:
        compartments += sorted(str(c["id"]) for c in snap.rows["compartments"]
                               if str(c.get("lifecycle_state") or "").upper() == "ACTIVE"
                               and c.get("id"))
    pairs = [(r, c) for r in regions for c in compartments]
    home = next((str(r.get("region_name")) for r in snap.rows["regions"]
                 if r.get("is_home_region") and str(r.get("region_name")) in regions),
                regions[0] if regions else "")
    _surface(source, snap, regions, compartments, pairs, home)
    _per_target(snap, "security_lists", [
        (f"{r}/{c}", (lambda r=r, c=c: list(source.list_security_lists(r, c))))
        for r, c in pairs])
    _compute(source, snap, pairs)
    namespace = ""
    if regions:
        try:
            namespace = str(source.get_namespace(regions[0]))
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            snap.rows["buckets"], snap.rows["bucket_details"] = [], []
            snap.gaps["buckets"] = snap.gaps["bucket_details"] = (
                f"the Object Storage namespace was not read ({e})")
            return
        snap.calls += 1
    _per_target(snap, "buckets", [
        (f"{r}/{c}", (lambda r=r, c=c: list(source.list_buckets(r, namespace, c))))
        for r, c in pairs])
    if "buckets" in snap.gaps:
        snap.rows["bucket_details"] = []
        snap.gaps["bucket_details"] = "the buckets were not listed"
        return
    named = [(str(row["target"]).split("/", 1)[0], str(b.get("name")))
             for row in snap.rows["buckets"] for b in row.get("items") or ()
             if b.get("name")]
    _per_target(snap, "bucket_details", [
        (f"{r}/{n}", (lambda r=r, n=n: source.get_bucket(r, namespace, n))) for r, n in named],
        key="item")


#: The reads that run per region; none runs when the regions are not known.
_REGIONAL = ("security_lists", "buckets", "bucket_details", "cloud_guard",
             "availability_domains", "public_ips_regional", "public_ips_ad", "dns_zones",
             "dns_records", "instances", "subnets", "route_tables", "internet_gateways",
             "vnic_attachments", "vnics")


def _compute(source: IdentitySource, snap: Snapshot, pairs: List[Tuple[str, str]]) -> None:
    """The instances, their subnets, and the VNICs that attach one to the other."""
    for name, call in (("instances", source.list_instances),
                       ("subnets", source.list_subnets),
                       ("route_tables", source.list_route_tables),
                       ("internet_gateways", source.list_internet_gateways),
                       ("vnic_attachments", source.list_vnic_attachments)):
        _per_target(snap, name, [
            (f"{r}/{c}", (lambda r=r, c=c, call=call: list(call(r, c)))) for r, c in pairs])
    if "vnic_attachments" in snap.gaps:
        snap.rows["vnics"] = []
        snap.gaps["vnics"] = "the VNIC attachments were not listed"
        return
    attached = sorted({(str(row["target"]).split("/", 1)[0], str(a.get("vnic_id")))
                       for row in snap.rows["vnic_attachments"] for a in row.get("items") or ()
                       if a.get("vnic_id")
                       and str(a.get("lifecycle_state") or "").upper() == "ATTACHED"})
    _per_target(snap, "vnics", [
        (f"{r}/{v}", (lambda r=r, v=v: source.get_vnic(r, v))) for r, v in attached],
        key="item")


def _access(source: IdentitySource, snap: Snapshot) -> None:
    """Who may do what: the groups and who is in them, the dynamic groups and their
    matching rules, and the policies of the tenancy and every compartment."""
    for name, call in (("dynamic_groups", source.list_dynamic_groups),
                       ("groups", source.list_groups)):
        try:
            snap.rows[name] = list(call(snap.tenancy))
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            snap.rows[name] = []
            snap.gaps[name] = _outcome(snap, name, e)
        snap.calls += 1
    if "groups" in snap.gaps:
        snap.rows["group_memberships"] = []
        snap.gaps["group_memberships"] = "the groups were not listed"
    else:
        _per_target(snap, "group_memberships", [
            (str(g["id"]), (lambda gid=str(g["id"]): list(
                source.list_user_group_memberships(snap.tenancy, gid))))
            for g in snap.rows["groups"] if g.get("id")])
    compartments = [snap.tenancy]
    if "compartments" in snap.gaps:
        snap.partial["policies"] = ("the compartments were not listed, so only the root "
                                    "compartment's policies were read")
    else:
        compartments += sorted(str(c["id"]) for c in snap.rows["compartments"]
                               if str(c.get("lifecycle_state") or "").upper() == "ACTIVE"
                               and c.get("id"))
    _per_target(snap, "policies", [
        (c, (lambda c=c: list(source.list_policies(c)))) for c in compartments])


def _surface(source: IdentitySource, snap: Snapshot, regions: List[str],
             compartments: List[str], pairs: List[Tuple[str, str]], home: str) -> None:
    """Cloud Guard's configuration, the public IPs and the public DNS records."""
    if home:
        _per_target(snap, "cloud_guard", [
            (home, lambda: source.get_cloud_guard_configuration(home, snap.tenancy))],
            key="item")
    else:
        snap.rows["cloud_guard"], snap.gaps["cloud_guard"] = [], "no region is READY"
    _per_target(snap, "availability_domains", [
        (r, (lambda r=r: list(source.list_availability_domains(r, snap.tenancy))))
        for r in regions])
    _per_target(snap, "public_ips_regional", [
        (f"{r}/{c}", (lambda r=r, c=c: list(source.list_public_ips(r, "REGION", c))))
        for r, c in pairs])
    if "availability_domains" in snap.gaps:
        snap.rows["public_ips_ad"] = []
        snap.gaps["public_ips_ad"] = "the availability domains were not listed"
    else:
        ads = {str(row["target"]): [str(a.get("name")) for a in row.get("items") or ()
                                    if a.get("name")]
               for row in snap.rows["availability_domains"]}
        if any("gap" in row for row in snap.rows["availability_domains"]):
            snap.partial["public_ips_ad"] = ("the availability domains of some regions were "
                                             "not listed, so their public IPs were not read")
        _per_target(snap, "public_ips_ad", [
            (f"{r}/{ad}/{c}", (lambda r=r, ad=ad, c=c: list(
                source.list_public_ips(r, "AVAILABILITY_DOMAIN", c, ad))))
            for r, c in pairs for ad in ads.get(r, [])])
    # DNS is answered by any region; the zones are read once, in the home region
    if not home:
        for name in ("dns_zones", "dns_records"):
            snap.rows[name], snap.gaps[name] = [], "no region is READY"
        return
    _per_target(snap, "dns_zones", [
        (c, (lambda c=c: list(source.list_zones(home, c)))) for c in compartments])
    if "dns_zones" in snap.gaps:
        snap.rows["dns_records"] = []
        snap.gaps["dns_records"] = "the DNS zones were not listed"
        return
    zones = [(str(z.get("id")), str(z.get("name"))) for row in snap.rows["dns_zones"]
             for z in row.get("items") or ()
             if z.get("id") and str(z.get("scope") or "GLOBAL").upper() == "GLOBAL"]
    _per_target(snap, "dns_records", [
        (name, (lambda zid=zid: list(source.get_zone_records(home, zid)))) for zid, name in zones])


def collect(source: IdentitySource, scope_uid: str, *,
            clock: Callable[[], float] = time.time) -> Snapshot:
    """Every declared read for the tenancy ``scope_uid`` names."""
    tenancy = tenancy_of(scope_uid)
    snap = Snapshot(scope_uid=scope_uid, tenancy=tenancy, collected_at=float(clock()))
    for name, call in (("compartments", source.list_compartments),
                       ("users", source.list_users)):
        try:
            snap.rows[name] = list(call(tenancy))
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            snap.rows[name] = []
            snap.gaps[name] = _outcome(snap, name, e)
        snap.calls += 1
    if "compartments" not in snap.gaps:
        snap.caveats.append(f"covers the tenancy and the {len(snap.rows['compartments'])} "
                            f"compartment(s) under it that this identity can list")
    _identity_keys(source, snap)
    _access(source, snap)
    _regional(source, snap)
    return snap


def _identity_keys(source: IdentitySource, snap: Snapshot) -> None:
    if "users" in snap.gaps:
        snap.rows["api_keys"] = []
        snap.gaps["api_keys"] = "the users were not listed, so no user's API keys were read"
        return
    users = [u for u in snap.rows["users"] if _active(u) and u.get("id")]
    if len(users) > MAX_USERS:
        snap.rows["api_keys"] = []
        snap.gaps["api_keys"] = (f"{len(users)} active users exceed the limit of {MAX_USERS}; "
                                 f"no user's keys were read, rather than some")
        return
    rows, failed = [], 0
    for u in users:
        row: Dict[str, object] = {"user_id": u["id"]}
        try:
            row["items"] = list(source.list_api_keys(u["id"]))
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            row["gap"] = _outcome(snap, "api_keys", e)
            failed += 1
        snap.calls += 1
        rows.append(row)
    snap.rows["api_keys"] = rows
    if users and failed == len(users):
        snap.gaps["api_keys"] = f"the API keys of none of the {len(users)} active user(s) could be read"
    elif failed:
        snap.partial["api_keys"] = (f"the API keys of {failed} of {len(users)} active user(s) "
                                    f"could not be read")
