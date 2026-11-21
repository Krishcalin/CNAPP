"""Review findings R-45..R-48 (2026-11-09): four MEDIUM defects in the GCP access graph,
pinned at the unit level here and planted, beside one-link-broken decoys, in the GCP gate
(tests/_synthetic_gcp.py).

  R-45  a network firewall policy runs AFTER the VPC rules unless the network says
        BEFORE_CLASSIC_FIREWALL (Google's default is AFTER); hierarchical policies always run
        first; a network whose record is not in hand leaves the order undetermined, and only
        where the two orders disagree.
  R-46  a firewall rule is matched per network (project AND name), per secure tag (an
        instance's tag bindings are not in its inventory record: undetermined, never
        assumed), per address family and per interface.
  R-47  no PASS under an undetermined fact: not for a classified store an internet-reachable
        identity with an undecided role may read, not for the summary while an instance's
        exposure and its role are both undetermined; and a private instance is not
        undetermined because a policy is unreadable.
  R-48  ``storage.publicAccessPrevention`` enforced by organization policy closes a bucket
        whose own setting is ``inherited``; explicitly not enforced leaves it public; not
        established is a WARN.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

INTERNET = ("0.0.0.0/0",)
ORG_NODE = f"organizations/{F.ORG}"
CHAIN = [f"projects/{F.PROJECT}", ORG_NODE]
API = "https://www.googleapis.com/compute/v1"
FWP = "compute.googleapis.com/FirewallPolicy"
VM = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/{XG.ZONE}/instances/vm"
LEAK = "//storage.googleapis.com/leak"
PAP = "storage.publicAccessPrevention"


def _snap(rows: dict, *, deny=(), scope=F.ORG_SCOPE, projects=None) -> I.Snapshot:
    estate = {"projects": list(projects or [F.project()]), "service_accounts": []}
    estate.update(rows)
    return I.collect(F.FakeAssets(estate, deny=deny), scope, clock=lambda: F.COLLECTED_AT)


def _analyze(rows: dict, **kw):
    snap = _snap(rows, **kw)
    return GG.analyze(snap, I.normalize(snap))


def _rows(an, cid, resource=None):
    return [(st, res, msg) for st, c, res, msg in an.rows
            if c == cid and (resource is None or res == resource)]


def _vpc(action: str, *, sources=INTERNET, priority: int = 1000, network: str = "prod") -> dict:
    a = F.firewall(f"vpc-{action}-{network}", sources=sources, network=network,
                   allowed=({"IPProtocol": "tcp", "ports": ["443"]},))
    d = a["resource"]["data"]
    d["priority"] = priority
    if action == "deny":
        d.pop("allowed")
        d["denied"] = [{"IPProtocol": "tcp", "ports": ["443"]}]
    return a


def _rule(action: str, **extra) -> dict:
    r = {"priority": 100, "action": action, "direction": "INGRESS",
         "match": {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]}}
    r.update(extra)
    return r


def _netpol(*rules: dict, target: str = f"{API}/projects/{F.PROJECT_ID}/global/networks/prod") -> dict:
    return F.asset(FWP, f"//compute.googleapis.com/projects/{F.PROJECT_ID}/global/firewallPolicies/netpol",
                   {"name": "netpol", "shortName": "netpol", "associations": [{"attachmentTarget": target}],
                    "rules": list(rules)}, location="global")


def _orgpol(*rules: dict) -> dict:
    return F.asset(FWP, "//compute.googleapis.com/locations/global/firewallPolicies/org",
                   {"name": "7", "shortName": "org", "associations": [{"attachmentTarget": ORG_NODE}],
                    "rules": list(rules)}, project="", location="global")


def _network(order: str = "", name: str = "prod") -> dict:
    a = F.network(name)
    if order:
        a["resource"]["data"]["networkFirewallPolicyEnforcementOrder"] = order
    return a


def _rec(*rows: dict):
    return [I._record(r) for r in rows]


INST = I._record(XG.tagged_instance("vm", sa=XG.ADMIN_SA))


def _owner_vm(**rows) -> dict:
    out = {"instances": [XG.tagged_instance("vm", sa=XG.ADMIN_SA)],
           "service_accounts": [F.service_account(XG.ADMIN_SA)],
           "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{XG.ADMIN_SA}"))]}
    out.update(rows)
    return out


# ── R-45 ───────────────────────────────────────────────────────────────────────────────
def test_r45_the_network_policy_runs_after_the_vpc_rules_by_default():
    # a VPC allow and a network-policy deny of the same port: Google's default order lets the
    # VPC rule speak first, so the instance is reachable (the code read it as closed)
    for net in (_network(), _network("AFTER_CLASSIC_FIREWALL")):
        v = GG.exposure(INST, _rec(_vpc("allow")), _rec(_netpol(_rule("deny"))), CHAIN, _rec(net))
        assert v.reachable and v.ports == (("tcp", 443, 443),), v
    # and the mirror: a VPC deny with a network-policy allow is closed (the code read it open)
    v = GG.exposure(INST, _rec(_vpc("deny")), _rec(_netpol(_rule("allow"))), CHAIN, _rec(_network()))
    assert not v.reachable and v.blocking_gate == "firewall"


def test_r45_before_classic_firewall_puts_the_network_policy_first():
    before = _rec(_network("BEFORE_CLASSIC_FIREWALL"))
    v = GG.exposure(INST, _rec(_vpc("allow")), _rec(_netpol(_rule("deny"))), CHAIN, before)
    assert not v.reachable and v.blocking_gate == "firewall"
    v = GG.exposure(INST, _rec(_vpc("deny")), _rec(_netpol(_rule("allow"))), CHAIN, before)
    assert v.reachable
    # goto_next in the network policy hands the decision to the VPC rules after it
    v = GG.exposure(INST, _rec(_vpc("allow")), _rec(_netpol(_rule("goto_next"))), CHAIN, before)
    assert v.reachable


def test_r45_hierarchical_policies_come_first_whatever_the_order():
    for order in ("", "AFTER_CLASSIC_FIREWALL", "BEFORE_CLASSIC_FIREWALL"):
        v = GG.exposure(INST, _rec(_vpc("allow")), _rec(_orgpol(_rule("deny")), _netpol(_rule("allow"))),
                        CHAIN, _rec(_network(order)))
        assert not v.reachable and v.blocking_gate == "firewall", order


def test_r45_an_unknown_order_is_undetermined_only_where_the_orders_disagree():
    vpc, deny = _rec(_vpc("allow")), _rec(_netpol(_rule("deny")))
    # the listing was not read / does not carry the network: the order is not in hand
    for networks in (None, [], _rec(_network(name="other"))):
        v = GG.exposure(INST, vpc, deny, CHAIN, networks)
        assert not v.reachable and v.blocking_gate is None and v.undetermined == ("firewall-policy-order",)
    # both orders agree, or there is no network policy at all: decided
    assert GG.exposure(INST, vpc, _rec(_netpol(_rule("allow"))), CHAIN, None).reachable
    assert GG.exposure(INST, vpc, [], CHAIN, None).reachable


def test_r45_the_scan_reads_the_network_listing_and_a_denied_listing_is_a_warning():
    rows = _owner_vm(firewalls=[_vpc("allow")], firewall_policies=[_netpol(_rule("deny"))],
                     networks=[_network()])
    assert [st for st, _r, _m in _rows(_analyze(rows), "GCP-PATH-01", VM)] == ["FAIL"]
    before = dict(rows, networks=[_network("BEFORE_CLASSIC_FIREWALL")])
    assert [st for st, _r, _m in _rows(_analyze(before), "GCP-PATH-01")] == ["PASS"]
    denied = _rows(_analyze(rows, deny={"networks"}), "GCP-PATH-01", VM)
    assert [st for st, _r, _m in denied] == ["WARN"] and "firewall-policy-order" in denied[0][2], denied


# ── R-46 ───────────────────────────────────────────────────────────────────────────────
def test_r46_target_resources_name_a_network_by_project_and_name():
    other = _orgpol(_rule("deny", targetResources=[f"{API}/projects/OTHER-PROJECT/global/networks/prod"]))
    v = GG.exposure(INST, _rec(_vpc("allow")), _rec(other), CHAIN)
    assert v.reachable, "another project's network called prod is not this instance's network"
    own = _orgpol(_rule("deny", targetResources=[f"{API}/projects/{F.PROJECT_ID}/global/networks/prod"]))
    assert not GG.exposure(INST, _rec(_vpc("allow")), _rec(own), CHAIN).reachable
    # the project named by number is the same project, once the snapshot maps it
    by_number = _orgpol(_rule("deny", targetResources=[f"{API}/projects/{F.PROJECT}/global/networks/prod"]))
    assert not GG.exposure(INST, _rec(_vpc("allow")), _rec(by_number), CHAIN,
                           ids={F.PROJECT: F.PROJECT_ID}).reachable
    # and a network policy attached to another project's prod is not this network's policy
    elsewhere = _netpol(_rule("deny"), target=f"{API}/projects/OTHER-PROJECT/global/networks/prod")
    assert GG.exposure(INST, _rec(_vpc("allow")), _rec(elsewhere), CHAIN, None).reachable


def test_r46_secure_tag_targets_are_undetermined_never_assumed():
    tag = [{"name": "tagValues/281474976710656", "state": "EFFECTIVE"}]
    # a deny restricted to a secure tag: whether the instance carries it is not in its record
    v = GG.exposure(INST, _rec(_vpc("allow")), _rec(_orgpol(_rule("deny", targetSecureTags=tag))), CHAIN)
    assert not v.reachable and v.undetermined == ("firewall-secure-tags",), v
    # an allow restricted to one, with nothing else admitting: undetermined, not exposed
    v = GG.exposure(INST, [], _rec(_orgpol(_rule("allow", targetSecureTags=tag))), CHAIN)
    assert not v.reachable and v.undetermined == ("firewall-secure-tags",), v
    # a rule whose tags are all INEFFECTIVE is ignored by GCP
    off = [{"name": "tagValues/1", "state": "INEFFECTIVE"}]
    assert GG.exposure(INST, _rec(_vpc("allow")), _rec(_orgpol(_rule("deny", targetSecureTags=off))), CHAIN).reachable
    # undetermined applicability never hides a port another rule decides
    other_port = _rule("deny", targetSecureTags=tag)
    other_port["match"]["layer4Configs"] = [{"ipProtocol": "tcp", "ports": ["22"]}]
    v = GG.exposure(INST, _rec(_vpc("allow")), _rec(_orgpol(other_port)), CHAIN)
    assert v.reachable and v.ports == (("tcp", 443, 443),)
    # end to end: the owner instance's path is a WARN naming it, never a PASS
    an = _analyze(_owner_vm(firewalls=[_vpc("allow")],
                            firewall_policies=[_orgpol(_rule("deny", targetSecureTags=tag))]))
    rows = _rows(an, "GCP-PATH-01", VM)
    assert [st for st, _r, _m in rows] == ["WARN"] and "firewall-secure-tags" in rows[0][2], rows


def test_r46_each_address_family_is_judged_on_its_own():
    v6 = XG.tagged_instance("v6", sa=XG.ADMIN_SA, public_ip=False)
    nic = v6["resource"]["data"]["networkInterfaces"][0]
    nic["stackType"] = "IPV4_IPV6"
    nic["ipv6AccessConfigs"] = [{"type": "DIRECT_IPV6", "externalIpv6": "2600:1900::1",
                                 "externalIpv6PrefixLength": 96}]
    v6 = I._record(v6)
    assert not GG.exposure(v6, _rec(_vpc("allow")), [], CHAIN).reachable, "an IPv4 rule opens no IPv6 address"
    assert GG.exposure(v6, _rec(_vpc("allow", sources=("::/0",))), [], CHAIN).reachable
    assert not GG.exposure(INST, _rec(_vpc("allow", sources=("::/0",))), [], CHAIN).reachable, \
        "an IPv6 rule opens no IPv4 address"
    # a deny of one family does not close the other
    v = GG.exposure(INST, _rec(_vpc("allow"), _vpc("deny", sources=("::/0",), priority=10)), [], CHAIN)
    assert v.reachable


def _two_nics(*, external: str) -> I.AssetRecord:
    a = XG.tagged_instance("multinic", sa=XG.ADMIN_SA, public_ip=(external in ("nic0", "both")))
    nic1 = {"network": "global/networks/dmz", "subnetwork": "regions/us-central1/subnetworks/dmz",
            "networkIP": "10.9.0.5"}
    if external in ("nic1", "both"):
        nic1["accessConfigs"] = [{"type": "ONE_TO_ONE_NAT", "natIP": "34.4.4.4"}]
    a["resource"]["data"]["networkInterfaces"].append(nic1)
    return I._record(a)


def test_r46_each_interface_is_judged_by_its_own_networks_rules():
    nic1 = _two_nics(external="nic1")
    assert not GG.exposure(nic1, _rec(_vpc("allow", network="prod")), [], CHAIN).reachable, \
        "nic0's rule does not open nic1's address"
    assert GG.exposure(nic1, _rec(_vpc("allow", network="dmz")), [], CHAIN).reachable
    # with both external, the reachable interface's ports are the ones reported
    both = _two_nics(external="both")
    v = GG.exposure(both, _rec(_vpc("allow", network="dmz")), [], CHAIN)
    assert v.reachable and v.ports == (("tcp", 443, 443),)


# ── R-47 ───────────────────────────────────────────────────────────────────────────────
_UNDECIDED = "roles/datacatalog.categoryFineGrainedReader"


def test_r47_a_store_is_no_pass_while_an_internet_reachable_reader_is_undecided():
    an = _analyze({"instances": [XG.tagged_instance("vm", sa=XG.WEB_SA)],
                   "firewalls": [_vpc("allow")],
                   "service_accounts": [F.service_account(XG.WEB_SA)],
                   "resource_manager_iam": [F.project_iam((_UNDECIDED, f"serviceAccount:{XG.WEB_SA}"))],
                   "buckets": [XG.classified_bucket("pii")]})
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-01")] == ["WARN"]
    rows = _rows(an, "GCP-PATH-02", "//storage.googleapis.com/pii")
    assert [st for st, _r, _m in rows] == ["WARN"] and _UNDECIDED in rows[0][2], rows
    assert not any(st == "PASS" for st, _r, _m in _rows(an, "GCP-PATH-02"))


def test_r47_an_undecided_role_in_another_project_leaves_this_projects_store_decided():
    an = _analyze({"instances": [XG.tagged_instance("vm", sa=XG.WEB_SA)],
                   "firewalls": [_vpc("allow")],
                   "service_accounts": [F.service_account(XG.WEB_SA)],
                   "resource_manager_iam": [F.project_iam(("roles/logging.logWriter", f"serviceAccount:{XG.WEB_SA}")),
                                            F.project_iam((_UNDECIDED, f"serviceAccount:{XG.WEB_SA}"), number=F.DEV)],
                   "buckets": [XG.classified_bucket("pii")]},
                  scope=F.ORG_SCOPE, projects=[F.project(), F.project(F.DEV, F.DEV_ID)])
    rows = _rows(an, "GCP-PATH-02", "//storage.googleapis.com/pii")
    assert [st for st, _r, _m in rows] == ["PASS"], rows


def _unreadable_policy() -> dict:
    return F.asset(FWP, "//compute.googleapis.com/locations/global/firewallPolicies/org",
                   {"name": "7", "shortName": "org", "associations": [{"attachmentTarget": ORG_NODE}]},
                   project="", location="global")


def test_r47_the_summary_pass_needs_every_instance_decided():
    # exposure undetermined (a policy whose rules are not stated) AND the account's role
    # undecided: the summary PASS claimed both facts
    an = _analyze({"instances": [XG.tagged_instance("vm", sa=XG.WEB_SA)],
                   "firewalls": [_vpc("allow")],
                   "firewall_policies": [_unreadable_policy()],
                   "service_accounts": [F.service_account(XG.WEB_SA)],
                   "resource_manager_iam": [F.project_iam((_UNDECIDED, f"serviceAccount:{XG.WEB_SA}"))]})
    rows = _rows(an, "GCP-PATH-01")
    assert [(st, r) for st, r, _m in rows] == [("WARN", VM)], rows
    assert "firewall-policy" in rows[0][2] and _UNDECIDED in rows[0][2]
    # decided both ways it is still a PASS: an account that reaches nothing reaches nothing
    an = _analyze({"instances": [XG.tagged_instance("vm", sa=XG.WEB_SA)],
                   "firewall_policies": [_unreadable_policy()],
                   "service_accounts": [F.service_account(XG.WEB_SA)],
                   "resource_manager_iam": [F.project_iam(("roles/logging.logWriter", f"serviceAccount:{XG.WEB_SA}"))]})
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-01")] == ["PASS"]


def test_r47_a_private_instance_under_an_unreadable_policy_is_not_undetermined():
    snap = _snap({"instances": [XG.tagged_instance("private", sa=XG.ADMIN_SA, public_ip=False)],
                  "firewall_policies": [_unreadable_policy()],
                  "service_accounts": [F.service_account(XG.ADMIN_SA)],
                  "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{XG.ADMIN_SA}"))]})
    assert GG.build(snap, I.normalize(snap)).maybe == {}
    an = GG.analyze(snap, I.normalize(snap))
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-01")] == ["PASS"]


# ── R-48 ───────────────────────────────────────────────────────────────────────────────
def _leak(*org_policies: dict) -> dict:
    return {"buckets": [XG.classified_bucket("leak", public=True)],
            "bucket_iam": [F.bucket_iam("leak", ("roles/storage.objectViewer", "allUsers"))],
            "org_policies": list(org_policies)}


def test_r48_enforced_by_organization_policy_the_inherited_bucket_is_not_public():
    for node in ("org", "project"):
        an = _analyze(_leak(F.org_policy_asset(PAP, enforced=True, node=node)))
        assert [st for st, _r, _m in _rows(an, "GCP-PATH-04")] == ["PASS"], (node, _rows(an, "GCP-PATH-04"))
        assert not any(e["dst"] == LEAK for e in an.graph.edges("EXPOSED_TO"))
        assert an.paths == [], "no CRITICAL ranked path to a bucket nobody can read"


def test_r48_explicitly_not_enforced_the_bucket_is_public_and_the_nearest_node_decides():
    an = _analyze(_leak(F.org_policy_asset(PAP, enforced=False)))
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-04")] == ["FAIL"]
    # the project's explicit policy is nearer than the organization's enforcement
    an = _analyze(_leak(F.org_policy_asset(PAP, enforced=True, node="org"),
                        F.org_policy_asset(PAP, enforced=False)))
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-04")] == ["FAIL"]
    assert [p.terminal for p in an.paths] == [LEAK]


def test_r48_not_established_is_a_warning_never_a_fail_and_never_a_pass():
    an = _analyze(_leak())
    rows = _rows(an, "GCP-PATH-04")
    assert [(st, r) for st, r, _m in rows] == [("WARN", LEAK)], rows
    assert "NOT EVALUATED" in rows[0][2] and PAP in rows[0][2]
    edge = next(e for e in an.graph.edges("EXPOSED_TO") if e["dst"] == LEAK)
    assert edge["props"]["conditioned"] is True and PAP in edge["props"]["public_access_prevention"]
    # an unlabelled bucket under the same uncertainty is not this path either way
    plain = dict(_leak())
    plain["buckets"] = [F.bucket("leak", pap="inherited")]
    assert [st for st, _r, _m in _rows(_analyze(plain), "GCP-PATH-04")] == ["PASS"]


def test_r48_the_recorded_effective_policy_settles_what_no_set_policy_does():
    def scan(row):
        snap = _snap(_leak())
        snap.reads["effective_org_policy"] = [dict(row, target=f"{F.PROJECT}/{PAP}")]
        return GG.analyze(snap, I.normalize(snap))
    enforced = scan({"item": {"spec": {"rules": [{"enforce": True}]}}})
    assert [st for st, _r, _m in _rows(enforced, "GCP-PATH-04")] == ["PASS"]
    off = scan({"item": {"spec": {"rules": [{"enforce": False}]}}})
    assert [st for st, _r, _m in _rows(off, "GCP-PATH-04")] == ["FAIL"]
    gap = _rows(scan({"gap": "orgpolicy.policy.get denied"}), "GCP-PATH-04")
    assert [st for st, _r, _m in gap] == ["WARN"] and "orgpolicy.policy.get denied" in gap[0][2]
