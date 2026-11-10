"""F10 of docs/MULTICLOUD_ROADMAP.md — cnapp_exposure, the provider-neutral exposure gate
contract, and the AWS four-gate oracle rebuilt on it.

  * a neutral FALSE-POSITIVE / FALSE-NEGATIVE catalogue in the shared ``ExposureCase``
    format — the classes of mistake every provider's gates must not make, independent of
    any one cloud's field names (AWS's own boto3-shaped catalogue stays in
    tests/test_exposure.py and still runs, through the rebuilt oracle);
  * a differential test: ``aws_exposure.compute_exposure`` agrees with the pre-F10
    implementation (kept below, verbatim) on randomised networks.
"""
import os
import random
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_exposure as X
from engine import cnapp_exposure as G

O, C, U = G.OPEN, G.CLOSED, G.UNKNOWN
ANY = {"tcp": [(0, 65535)], "udp": [(0, 65535)]}


def _entry(o=O):
    return G.Gate("public_entry", o)


def _route(o=O):
    return G.Gate("default_route", o)


def _filter(ports, o=O):
    return G.Gate("firewall", o, ports=tuple(ports))


def _acl(allows, o=O):
    return G.Gate("acl", o, allows=allows)


CATALOGUE = (
    G.ExposureCase("N01", "false_positive", "a filter open to the internet with no public entry",
                   (_entry(C), _route(), _filter([("tcp", 22, 22)]), _acl(ANY)), False,
                   blocking_gate="public_entry"),
    G.ExposureCase("N02", "false_positive", "a public entry with no internet route",
                   (_entry(), _route(C), _filter([("tcp", 22, 22)]), _acl(ANY)), False,
                   blocking_gate="default_route"),
    G.ExposureCase("N03", "false_positive", "the filter opens nothing to the internet",
                   (_entry(), _route(), _filter([], C), _acl(ANY)), False,
                   blocking_gate="firewall"),
    G.ExposureCase("N04", "false_positive", "a second filter denies the only open port",
                   (_entry(), _route(), _filter([("tcp", 443, 443)]),
                    _acl({"tcp": [(0, 442), (444, 65535)], "udp": [(0, 65535)]})), False,
                   blocking_gate="acl"),
    G.ExposureCase("N05", "false_positive", "the return path is dropped (stateless ACL)",
                   (_entry(), _route(), _filter([("tcp", 443, 443)]),
                    _acl({"tcp": [], "udp": [(0, 65535)]})), False, blocking_gate="acl"),
    G.ExposureCase("N06", "false_positive", "ICMP only: no service port is reachable",
                   (_entry(), _route(), _filter([("icmp", -1, -1)]), _acl(ANY)), False),
    G.ExposureCase("N07", "false_positive", "an undecidable gate fails closed",
                   (_entry(), _route(), G.Gate("prefix_list", U), _filter([("tcp", 22, 22)]),
                    _acl(ANY)), False),
    G.ExposureCase("N08", "false_negative", "every gate open: reachable",
                   (_entry(), _route(), _filter([("tcp", 22, 22)]), _acl(ANY)), True,
                   ports=(("tcp", 22, 22),)),
    G.ExposureCase("N09", "false_negative", "a wide opening is narrowed, not discarded",
                   (_entry(), _route(), _filter([("tcp", 0, 65535)]),
                    _acl({"tcp": [(0, 21), (23, 65535)], "udp": []})), True,
                   ports=(("tcp", 0, 21), ("tcp", 23, 65535))),
    G.ExposureCase("N10", "false_negative", "overlapping openings each keep their own range",
                   (_entry(), _route(), _filter([("tcp", 22, 22), ("tcp", 0, 65535)]),
                    _acl(ANY)), True, ports=(("tcp", 22, 22), ("tcp", 0, 65535))),
    G.ExposureCase("N11", "control", "a resource with no port model (a public bucket)",
                   (_entry(),), True, ports=None),
    G.ExposureCase("N12", "control", "two narrowing filters intersect",
                   (_entry(), _filter([("tcp", 0, 1000)]), _acl({"tcp": [(0, 500)]}),
                    G.Gate("nic_filter", O, allows={"tcp": [(400, 900)]})), True,
                   ports=(("tcp", 400, 500),)),
)


@pytest.mark.parametrize("case", CATALOGUE, ids=[c.case_id for c in CATALOGUE])
def test_the_neutral_catalogue(case):
    assert case.check() is None, case.check()


def test_an_undecidable_gate_is_reported_not_silenced():
    v = G.evaluate((_entry(), G.Gate("prefix_list", U), _filter([("tcp", 22, 22)])))
    assert not v.reachable and v.undetermined == ("prefix_list",) and v.blocking_gate is None


def test_a_closed_gate_is_named_even_alongside_an_unknown_one():
    v = G.evaluate((G.Gate("prefix_list", U), _route(C)))
    assert v.blocking_gate == "default_route" and v.undetermined == ("prefix_list",)


def test_a_gate_cannot_both_open_and_narrow_ports():
    with pytest.raises(ValueError):
        G.Gate("x", O, ports=(("tcp", 1, 2),), allows={"tcp": [(1, 2)]})
    with pytest.raises(ValueError):
        G.Gate("x", "maybe")


# ── R-88 (2026-11-09 review): no port-carrying gate is ever silently skipped ──────
def test_r88_an_empty_filter_is_closed_wherever_it_stands():
    """``allows={}`` is "the filter admits nothing". Before the fix it was ignored when it
    came before the opening gate, or when there was no opening gate at all, and the
    chain came out reachable."""
    for chain in ((_entry(), _acl({}), _filter([("tcp", 22, 22)])),
                  (_entry(), _acl({"tcp": [], "udp": []}), _filter([("tcp", 22, 22)])),
                  (_entry(), _acl({})),
                  (_entry(), _route(), _acl({"tcp": []}))):
        v = G.evaluate(chain)
        assert not v.reachable and v.blocking_gate == "acl" and v.ports == (), (chain, v)


def test_r88_a_filter_before_the_opening_gate_still_narrows():
    v = G.evaluate((_entry(), _acl({"tcp": [(443, 443)]}), _filter([("tcp", 22, 22)])))
    assert not v.reachable and v.blocking_gate == "acl"
    v = G.evaluate((_entry(), _acl({"tcp": [(0, 1000)]}), _filter([("tcp", 0, 65535)])))
    assert v.reachable and v.ports == (("tcp", 0, 1000),)


def test_r88_a_second_opening_gate_intersects_the_first():
    lb = G.Gate("lb", O, ports=(("tcp", 80, 80),))
    nsg = G.Gate("nsg", O, ports=(("tcp", 443, 443),))
    v = G.evaluate((_entry(), lb, nsg))
    assert not v.reachable and v.blocking_gate == "nsg" and v.ports == ()
    wide = G.Gate("nsg", O, ports=(("tcp", 500, 2000), ("udp", 0, 65535)))
    v = G.evaluate((_entry(), G.Gate("lb", O, ports=(("tcp", 0, 1000),)), wide, _acl(ANY)))
    assert v.reachable and v.ports == (("tcp", 500, 1000),)


def test_r88_a_filter_with_no_opening_gate_is_the_port_model():
    """With no gate opening ports, the resource is open on every port, and the filters
    are what is left of that: never ``ports=None``, which would discard the filter."""
    v = G.evaluate((_entry(), _acl({"tcp": [(443, 443)], "udp": []})))
    assert v.reachable and v.ports == (("tcp", 443, 443),)
    v = G.evaluate((_entry(), _acl({"tcp": [(0, 1000)]}), _acl({"tcp": [(500, 2000)]})))
    assert v.reachable and v.ports == (("tcp", 500, 1000),)


@pytest.mark.parametrize("kwargs", [
    {"ports": "tcp/22"},
    {"ports": (("tcp", 22),)},
    {"ports": ((6, 22, 22),)},
    {"ports": (("tcp", "22", "22"),)},
    {"ports": {"tcp": [(22, 22)]}},
    {"allows": [("tcp", 22, 22)]},
    {"allows": {"tcp": [(22,)]}},
    {"allows": {"tcp": "22-22"}},
    {"allows": {6: [(22, 22)]}},
    {"allows": {"tcp": [(True, 22)]}},
], ids=lambda k: repr(k))
def test_r88_a_gate_shape_the_evaluator_does_not_understand_raises(kwargs):
    with pytest.raises(ValueError):
        G.Gate("x", O, **kwargs)


# ── differential: the pre-F10 four-gate AND, verbatim ────────────────────────
def _legacy_compute_exposure(eni, route_table, nacl, sg_ip_permissions):
    result = {}
    for family in ("ipv4", "ipv6"):
        if family == "ipv4" and eni.get("ipv4_public") not in ("auto", "eip"):
            continue
        if family == "ipv6" and not eni.get("ipv6_public"):
            continue
        if not X.has_igw_default_route(route_table, family):
            continue
        pub = X.sg_public_ports(sg_ip_permissions, family)
        if not pub:
            continue
        exposed = set()
        for (proto, lo, hi) in pub:
            if proto not in ("tcp", "udp"):
                continue
            for (a, b) in X.nacl_permits_service(nacl, proto, family, lo, hi):
                exposed.add((proto, a, b))
        if exposed:
            result[family] = exposed
    return result


def _rand_perm(rng):
    proto = rng.choice(["tcp", "udp", "-1", "icmp", "6", "17", "47"])
    p = {"IpProtocol": proto, "IpRanges": [], "Ipv6Ranges": [], "UserIdGroupPairs": [],
         "PrefixListIds": []}
    if proto not in ("-1",):
        lo = rng.choice([0, 22, 80, 443, 1000, 3389])
        p["FromPort"], p["ToPort"] = lo, rng.choice([lo, lo + 10, 65535])
    if rng.random() < .85:
        p["IpRanges"] = [{"CidrIp": rng.choice(["0.0.0.0/0", "0.0.0.0/0", "10.0.0.0/8"])}]
    if rng.random() < .4:
        p["Ipv6Ranges"] = [{"CidrIpv6": rng.choice(["::/0", "2600::/32"])}]
    if rng.random() < .15:
        p["UserIdGroupPairs"] = [{"GroupId": "sg-x"}]
    return p


def _rand_entry(rng, egress, v6):
    proto = rng.choice(["-1", "6", "17"])
    e = {"RuleNumber": rng.choice([90, 100, 110, 200, 32767]), "Egress": egress,
         "RuleAction": rng.choice(["allow", "allow", "deny"]), "Protocol": proto}
    e["Ipv6CidrBlock" if v6 else "CidrBlock"] = "::/0" if v6 else "0.0.0.0/0"
    if proto != "-1" and rng.random() < .7:
        lo = rng.choice([0, 22, 443, 1024, 3000])
        e["PortRange"] = {"From": lo, "To": rng.choice([lo, lo + 100, 65535])}
    return e


def _rand_network(rng):
    """Biased towards networks that ARE mostly open, so most cases reach the port
    narrowing (where a bug would hide) rather than failing at the first gate."""
    eni = {"ipv4_public": rng.choice(["auto", "eip", "auto", None]),
           "ipv6_public": rng.random() < .5}
    routes = []
    for fam, p_route in (("v4", .9), ("v6", .6)):
        if rng.random() < p_route:
            gw = rng.choice(["igw-1", "igw-1", "igw-1", "nat-1", "eigw-1", "local"])
            r = ({"DestinationCidrBlock": "0.0.0.0/0"} if fam == "v4"
                 else {"DestinationIpv6CidrBlock": "::/0"})
            r.update({"GatewayId": gw,
                      "State": rng.choice(["active", "active", "active", "blackhole"])})
            routes.append(r)
    route_table = None if rng.random() < .1 else {"Routes": routes}
    entries = [_rand_entry(rng, rng.random() < .5, rng.random() < .3)
               for _ in range(rng.randint(1, 6))]
    if rng.random() < .7:                                 # a mostly-permissive backstop
        for v6 in (False, True):
            entries.append({"RuleNumber": 1000, "Egress": True, "RuleAction": "allow",
                            "Protocol": "-1", ("Ipv6CidrBlock" if v6 else "CidrBlock"):
                                ("::/0" if v6 else "0.0.0.0/0")})
            entries.append({"RuleNumber": 1000, "Egress": False, "RuleAction": "allow",
                            "Protocol": "-1", ("Ipv6CidrBlock" if v6 else "CidrBlock"):
                                ("::/0" if v6 else "0.0.0.0/0")})
    nacl = rng.choice([None, None, {"IsDefault": True, "Entries": []},
                       {"IsDefault": False, "Entries": []},
                       {"IsDefault": rng.random() < .5, "Entries": entries},
                       {"IsDefault": rng.random() < .5, "Entries": entries}])
    perms = [_rand_perm(rng) for _ in range(rng.randint(1, 4))]
    return eni, route_table, nacl, perms


@pytest.mark.parametrize("seed", range(1500))
def test_the_rebuilt_oracle_matches_the_pre_f10_algorithm(seed):
    args = _rand_network(random.Random(seed))
    assert X.compute_exposure(*args) == _legacy_compute_exposure(*args)


def test_the_randomised_networks_are_not_vacuous():
    exposed = families = narrowed = 0
    for seed in range(1500):
        out = _legacy_compute_exposure(*_rand_network(random.Random(seed)))
        exposed += bool(out)
        families += len(out)
        narrowed += any(hi - lo < 65535 for ports in out.values() for _, lo, hi in ports)
    assert exposed > 150 and families > exposed and narrowed > 100, (exposed, families, narrowed)
