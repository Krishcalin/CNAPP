"""Exposure width (attack surface feature 8, first slice): a public range that is not
the whole internet.

Held here:

* ``limited_public_ranges`` lists a security-group range that admits public sources
  without admitting the whole internet, classed wide (shorter than /16, or /32 for
  IPv6) or narrow; a private range, a whole-internet rule (also when split in two) and
  an sg-reference are not listed;
* ``limited_exposure`` needs a public address and an internet route first;
* ``EXPOSURE-04`` fails on a wide range, lists a narrow one as INFO, passes when
  interfaces were judged and none is wide, and says nothing when none was judged;
* every row and the stored block say the network ACL was not evaluated for the range;
* the block is stored with the scan and travels on the surface.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_exposure as X, aws_live_scanner as A              # noqa: E402

IGW = {"Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1",
                   "State": "active"}]}
NO_IGW = {"Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1",
                      "State": "active"}]}


def _perm(port, *cidrs, proto="tcp", v6=False):
    key, field = ("Ipv6Ranges", "CidrIpv6") if v6 else ("IpRanges", "CidrIp")
    p = {"IpProtocol": proto, key: [{field: c} for c in cidrs]}
    if proto != "-1":
        p.update(FromPort=port, ToPort=port)
    return p


def test_a_public_range_short_of_the_whole_internet_is_listed_with_its_width():
    perms = [_perm(443, "52.0.0.0/8", "8.8.8.0/24"), _perm(0, "13.32.0.0/15", proto="-1")]
    assert X.limited_public_ranges(perms, "ipv4") == [
        {"cidr": "13.32.0.0/15", "width": "wide", "ports": "all"},
        {"cidr": "52.0.0.0/8", "width": "wide", "ports": "tcp/443"},
        {"cidr": "8.8.8.0/24", "width": "narrow", "ports": "tcp/443"}]


def test_the_sixteen_bit_boundary_and_ipv6():
    assert X.limited_public_ranges([_perm(22, "52.1.0.0/16")], "ipv4")[0]["width"] == "narrow"
    assert X.limited_public_ranges([_perm(22, "52.0.0.0/15")], "ipv4")[0]["width"] == "wide"
    v6 = X.limited_public_ranges([_perm(443, "2600::/16", "2600:1f00::/40", v6=True)], "ipv6")
    assert [(r["cidr"], r["width"]) for r in v6] == [
        ("2600:1f00::/40", "narrow"), ("2600::/16", "wide")]


def test_private_whole_internet_and_group_references_are_not_listed():
    perms = [_perm(443, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"),
             _perm(22, "0.0.0.0/0"),
             _perm(80, "0.0.0.0/1", "128.0.0.0/1"),        # the whole internet, split in two
             {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
              "UserIdGroupPairs": [{"GroupId": "sg-1"}]},
             _perm(-1, "52.0.0.0/8", proto="icmp")]
    assert X.limited_public_ranges(perms, "ipv4") == []


def test_limited_exposure_needs_a_public_address_and_an_internet_route():
    perms = [_perm(443, "52.0.0.0/8")]
    pub = {"ipv4_public": "eip", "ipv6_public": False}
    assert list(X.limited_exposure(pub, IGW, perms)) == ["ipv4"]
    assert X.limited_exposure(pub, NO_IGW, perms) == {}
    assert X.limited_exposure({"ipv4_public": None, "ipv6_public": False}, IGW, perms) == {}


# ── the scanner ────────────────────────────────────────────────────────────────────
def _scanner():
    from test_live_scanner import make_scanner
    return make_scanner(["EXPOSURE"])


def _eni(eid, iid=""):
    return {"NetworkInterfaceId": eid, "Groups": [{"GroupId": "sg-1"}],
            **({"Attachment": {"InstanceId": iid}} if iid else {})}


def _rows(s):
    return [(r.status, r.resource, r.message) for r in s.results if r.check_id == "EXPOSURE-04"]


PUB = {"ipv4": "eip", "ipv6": False}


def test_a_wide_range_fails_and_a_narrow_one_is_listed():
    s = _scanner()
    s._limited_exposure_row(_eni("eni-1", "i-1"), PUB, IGW,
                            [_perm(443, "52.0.0.0/8", "8.8.8.0/24")])
    s._limited_exposure_summary()
    rows = _rows(s)
    assert [(st, res) for st, res, _ in rows] == [("FAIL", "i-1"), ("INFO", "i-1")]
    assert "52.0.0.0/8 [tcp/443]" in rows[0][2] and "8.8.8.0/24" in rows[1][2]
    assert all("network ACL not evaluated" in m for _, _, m in rows)
    f = next(r for r in s.results if r.status == "FAIL")
    assert f.severity == "MEDIUM" and f.remediation_cmd and f.compliance["NIST"] == "SC-7"
    le = s.limited_exposure
    assert le["items"] == [{"id": "eni-1", "resource": "i-1", "region": "us-east-1",
                            "sg_ids": ["sg-1"], "ranges": [
                                {"cidr": "52.0.0.0/8", "width": "wide", "ports": "tcp/443",
                                 "family": "ipv4"},
                                {"cidr": "8.8.8.0/24", "width": "narrow", "ports": "tcp/443",
                                 "family": "ipv4"}]}]
    assert le["wide"] == 1 and le["items_total"] == 1 and "not evaluated" in le["nacl"]


def test_it_passes_when_interfaces_were_judged_and_none_is_wide():
    s = _scanner()
    s._limited_exposure_row(_eni("eni-1"), PUB, IGW, [_perm(22, "0.0.0.0/0")])
    s._limited_exposure_row(_eni("eni-2"), PUB, IGW, [_perm(443, "8.8.8.0/24")])
    s._limited_exposure_summary()
    assert [st for st, _, _ in _rows(s)] == ["INFO", "PASS"]
    assert s.limited_exposure["interfaces_judged"] == 2


def test_it_says_nothing_when_no_interface_was_judged():
    s = _scanner()
    s._limited_exposure_summary()
    assert _rows(s) == [] and s.limited_exposure is None


def test_the_list_is_capped_and_says_so(monkeypatch):
    s = _scanner()
    monkeypatch.setattr(A.AWSLiveScanner, "LIMITED_EXPOSURE_CAP", 2)
    for i in range(3):
        s._limited_exposure_row(_eni(f"eni-{i}"), PUB, IGW, [_perm(443, "52.0.0.0/8")])
    le = s.limited_exposure
    assert len(le["items"]) == 2 and le["items_total"] == 3 and le["items_truncated"] is True


def test_the_block_is_stored_with_the_scan_and_travels_on_the_surface():
    from engine.aws_graph import SecurityGraph
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    s = _scanner()
    s._limited_exposure_row(_eni("eni-1"), PUB, IGW, [_perm(443, "52.0.0.0/8")])
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), clock=lambda: 1)
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    svc.results.put("111111111111", {"graph_full": g.to_dict(), "attack_paths": [],
                                     "results": [], "coverage": {},
                                     "limited_exposure": s.limited_exposure})
    surf = svc.get_external_surface("111111111111")
    assert surf["limited_exposure"]["items"][0]["id"] == "eni-1"
    # a scan from before the feature carries no block: absent, not an empty list
    svc.results.put("111111111111", {"graph_full": g.to_dict(), "attack_paths": [],
                                     "results": [], "coverage": {}})
    assert "limited_exposure" not in svc.get_external_surface("111111111111")
