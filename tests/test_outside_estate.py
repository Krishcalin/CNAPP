"""What the estate points at outside what MonitorCloud scans (attack surface feature 3).

Held here:

* the AWS scan keeps every public-zone alias, CNAME, A and AAAA record it reads
  (``dns_inventory``), says when a zone could not be read, and decodes Route 53's
  ``\\052`` wildcard; it keeps the organisation's accounts (``org_accounts``), or says
  the listing was refused; ``serialize_scanner`` stores both;
* ``cnapp_outward.classify`` names each target for what it is: held by a scanned
  resource, another name in an own zone, a recorded cloud kind no scan holds, a cloud
  service MonitorCloud does not record (not established, never "outside"), an address
  no scan holds (only when every address list was read whole), or another host;
* the hub's ``/org/outside-estate`` lists the outside rows, the organisation's ACTIVE
  accounts not onboarded in the workspace, and every gap; a restricted member's view
  says it was computed over their groups only.
"""
from __future__ import annotations

import os
import sys
from unittest.mock import MagicMock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_live_scanner as A, cnapp_outward as W              # noqa: E402
from test_live_scanner import MockPaginator, make_scanner                 # noqa: E402
from test_phase2_misconfigs import _cname, _r53_scanner                   # noqa: E402


# ── the scanner keeps what it reads ────────────────────────────────────────────────
def test_the_record_walk_keeps_aliases_cnames_and_addresses():
    recs = [
        _cname("app.example.com.", "lb-1.us-east-1.elb.amazonaws.com"),
        {"Name": "\\052.example.com.", "Type": "A",
         "ResourceRecords": [{"Value": "203.0.113.7"}, {"Value": "203.0.113.8"}]},
        {"Name": "cdn.example.com.", "Type": "A",
         "AliasTarget": {"DNSName": "d111.cloudfront.net.", "HostedZoneId": "Z2FDTNDATAQYW2"}},
        {"Name": "example.com.", "Type": "MX", "ResourceRecords": [{"Value": "10 mx.example.com"}]},
    ]
    s = _r53_scanner(recs)
    s._check_dangling_dns()
    inv = s.dns_inventory
    assert inv["read"] is True and inv["zones"] == ["example.com"] and inv["gaps"] == []
    by = {r["name"]: r for r in inv["records"]}
    assert set(by) == {"app.example.com", "*.example.com", "cdn.example.com"}
    assert by["*.example.com"]["targets"] == ["203.0.113.7", "203.0.113.8"]
    assert by["cdn.example.com"]["alias"] is True
    assert by["cdn.example.com"]["targets"] == ["d111.cloudfront.net"]


def test_a_zone_that_could_not_be_read_is_a_gap_not_an_empty_zone():
    s = _r53_scanner([])
    r53 = s._clients["route53:us-east-1"]
    pag = r53.get_paginator.side_effect

    def broken(op):
        if op == "list_resource_record_sets":
            raise RuntimeError("AccessDenied")
        return pag(op)
    r53.get_paginator.side_effect = broken
    s._check_dangling_dns()
    assert s.dns_inventory["read"] is False
    assert "example.com" in s.dns_inventory["gaps"][0]


def test_no_public_zone_is_a_complete_empty_read():
    s = _r53_scanner([], zones=[{"Id": "/hostedzone/Z9", "Name": "corp.internal.",
                                 "Config": {"PrivateZone": True}}])
    s._check_dangling_dns()
    assert s.dns_inventory == {"read": True, "zones": [], "records": [], "records_total": 0,
                               "records_truncated": False, "gaps": []}


def test_the_inventory_is_capped_and_says_so():
    recs = []
    for i in range(A.DNS_RECORD_CAP + 3):
        A._dns_record(recs, "z.com", _cname(f"h{i}.z.com.", "x.example.net"))
    inv = A._dns_inventory(True, ["z.com"], recs, [])
    assert len(inv["records"]) == A.DNS_RECORD_CAP and inv["records_truncated"]
    assert inv["records_total"] == A.DNS_RECORD_CAP + 3


def test_the_organisation_listing_is_kept_or_named_as_refused():
    s = make_scanner(["ORGANIZATIONS"])
    org = MagicMock()
    org.get_paginator.side_effect = lambda op: MockPaginator("Accounts", [
        {"Id": "222222222222", "Name": "prod", "Status": "ACTIVE"},
        {"Id": "111111111111", "Name": "dev", "Status": "SUSPENDED"}]) \
        if op == "list_accounts" else MockPaginator("X", [])
    try:
        s._org_guardrails(org)
    except Exception:                                    # noqa: BLE001
        pass                                             # later ORG-02 reads are not the subject
    assert s.org_accounts["read"] is True
    assert [a["id"] for a in s.org_accounts["accounts"]] == ["111111111111", "222222222222"]


def test_serialize_scanner_stores_the_three_blocks_only_when_read():
    from hub.cnapp_service import serialize_scanner
    s = _r53_scanner([_cname("a.example.com.", "b.example.net")])
    s._check_dangling_dns()
    out = serialize_scanner(s)
    assert out["dns_inventory"]["records"][0]["name"] == "a.example.com"
    assert "elastic_ips" not in out and "org_accounts" not in out


# ── classification ─────────────────────────────────────────────────────────────────
H = {"hosts": {"lb-1.us-east-1.elb.amazonaws.com", "d111.cloudfront.net"},
     "buckets": {"assets.example.com"}, "addresses": {"203.0.113.7"},
     "addresses_complete": True}
ZONES = {"example.com"}


@pytest.mark.parametrize("name,target,cls", [
    ("a.example.com", "lb-1.us-east-1.elb.amazonaws.com", "scanned"),
    ("a.example.com", "d111.cloudfront.net", "scanned"),
    ("a.example.com", "203.0.113.7", "scanned"),
    ("assets.example.com", "s3-website-us-east-1.amazonaws.com", "scanned"),
    ("x.example.com", "x.example.com.s3-website-us-east-1.amazonaws.com", "cloud_not_held"),
    ("a.example.com", "lb-9.us-east-1.elb.amazonaws.com", "cloud_not_held"),
    ("a.example.com", "d999.cloudfront.net", "cloud_not_held"),
    ("a.example.com", "www.example.com", "own_zone"),
    ("a.example.com", "abc123.execute-api.us-east-1.amazonaws.com", "cloud_unmatched"),
    ("a.example.com", "myapp.azurewebsites.net", "cloud_unmatched"),
    ("a.example.com", "198.51.100.9", "address_not_held"),
    ("a.example.com", "shops.myshopify.com", "other_host"),
])
def test_each_target_is_named_for_what_it_is(name, target, cls):
    assert W.classify(name, target, ZONES, H)[0] == cls


def test_an_address_is_not_called_outside_when_an_address_list_was_not_read_whole():
    h = {**H, "addresses_complete": False}
    assert W.classify("a.example.com", "198.51.100.9", ZONES, h)[0] == "address_not_established"


def _payload(records, *, org=None, addresses=(), eips=(), zones=("example.com",)):
    return {"dns_inventory": {"read": True, "zones": list(zones), "gaps": [],
                              "records_total": len(records), "records_truncated": False,
                              "records": records},
            "net_index": {"addresses": [[a, [["eni-1"]]] for a in addresses],
                          "addresses_total": len(addresses), "addresses_truncated": False,
                          "gaps": []},
            "elastic_ips": {"read": True, "addresses": list(eips), "gaps": []},
            **({"org_accounts": org} if org else {}),
            "graph_full": {"nodes": [{"id": "lb/1", "kind": "LoadBalancer",
                                      "props": {"dns": "lb-1.us-east-1.elb.amazonaws.com"}}],
                           "links": []}}


def _rec(name, *targets, rtype="CNAME"):
    return {"zone": "example.com", "name": name, "type": rtype, "alias": False,
            "targets": list(targets)}


def test_the_view_lists_outside_rows_and_unonboarded_org_accounts():
    p1 = _payload([_rec("a.example.com", "lb-1.us-east-1.elb.amazonaws.com"),
                   _rec("b.example.com", "d999.cloudfront.net"),
                   _rec("c.example.com", "198.51.100.9", rtype="A")],
                  addresses=["203.0.113.7"],
                  org={"read": True, "gaps": [], "accounts": [
                      {"id": "111111111111", "name": "dev", "status": "ACTIVE"},
                      {"id": "333333333333", "name": "legacy", "status": "ACTIVE"},
                      {"id": "444444444444", "name": "gone", "status": "SUSPENDED"}]})
    v = W.view({"111111111111": p1}, onboarded=["111111111111"])
    assert [(r["name"], r["class"]) for r in v["records"]] == [
        ("b.example.com", "cloud_not_held"), ("c.example.com", "address_not_held")]
    assert v["counts"]["scanned"] == 1
    assert [a["id"] for a in v["org_accounts_not_onboarded"]] == ["333333333333"]
    assert v["coverage"]["complete"] is True and v["coverage"]["limits"]


def test_a_scan_without_a_dns_inventory_is_a_gap():
    v = W.view({"111111111111": {"graph_full": {"nodes": []}}}, onboarded=[])
    assert v["coverage"]["complete"] is False
    assert "read no DNS records" in v["coverage"]["gaps"][0]


# ── the hub ────────────────────────────────────────────────────────────────────────
def _svc():
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
        workspaces=WorkspaceStore(reg._be), applications=None, clock=lambda: 1)
    for acct in ("111111111111", "222222222222"):
        reg.upsert_account(acct, now_epoch=1)
        reg.set_onboarding_status(acct, "active", 1)
    return svc


def test_the_hub_joins_across_the_workspace_accounts():
    svc = _svc()
    # 222's load balancer is what 111's record points at: held, so not listed
    svc.results.put("111111111111", _payload(
        [_rec("a.example.com", "lb-2.us-east-1.elb.amazonaws.com")]))
    p2 = _payload([])
    p2["graph_full"]["nodes"][0]["props"]["dns"] = "lb-2.us-east-1.elb.amazonaws.com"
    svc.results.put("222222222222", p2)
    v = svc.outside_estate()
    assert v["records"] == [] and v["counts"] == {"scanned": 1}


def test_a_restricted_view_says_it_is_partial():
    class Vis:
        def keep(self, rows, key="account_id"):
            return [r for r in rows if r.get(key) == "111111111111"]

        def sees(self, uid):
            return uid == "111111111111"
    svc = _svc()
    svc.results.put("111111111111", _payload([]))
    v = svc.outside_estate(visible=Vis())
    assert v["coverage"]["complete"] is False
    assert any("visibility groups" in g for g in v["coverage"]["gaps"])
