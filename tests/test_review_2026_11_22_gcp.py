"""The Google Cloud check fixes of the 2026-11-22 adversarial review.

Each of these was a check that answered PASS for something it had not read, or for
something that was not what its own text says:

  GCP-NET-14  a TLS floor that was not in the record was printed as TLS_1_2
  GCP-NET-15  a backend whose scheme was not stated was called internal
  GCP-NET-43  a deny of one port, or of tagged instances only, counted as an egress deny
  GCP-NET-05  "every port" was recognised only when written as one literal range
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import gcp_checks_network as N  # noqa: E402
from engine.gcp_inventory import AssetRecord  # noqa: E402


def rec(data, name="r", asset_type="compute.googleapis.com/Firewall"):
    return AssetRecord(id="//compute.googleapis.com/projects/p/global/x/" + name, name=name,
                       asset_type=asset_type, project="1", scope_uid="gcp.project.1",
                       location="global", data=data, iam={})


# ── GCP-NET-14 ───────────────────────────────────────────────────────────────

def test_a_tls_floor_that_was_not_read_is_not_reported_as_tls_1_2():
    status, msg = N._ssl_policy(rec({"profile": "MODERN"}))
    assert status == "WARN" and "minTlsVersion not stated" in msg
    assert "TLS_1_2" not in msg


def test_a_stated_tls_floor_still_passes_and_a_weak_one_still_fails():
    assert N._ssl_policy(rec({"minTlsVersion": "TLS_1_2", "profile": "MODERN"}))[0] == "PASS"
    assert N._ssl_policy(rec({"minTlsVersion": "TLS_1_0", "profile": "MODERN"}))[0] == "FAIL"
    assert N._ssl_policy(rec({"profile": "COMPATIBLE"}))[0] == "FAIL", \
        "a weak profile fails whether or not the floor is stated"
    assert N._ssl_policy(rec({}))[0] == "WARN"


# ── GCP-NET-15 ───────────────────────────────────────────────────────────────

def test_a_backend_with_no_stated_scheme_is_not_called_internal():
    status, msg = N._armor(rec({"name": "be", "protocol": "HTTPS"}))
    assert status == "WARN" and "not stated" in msg


def test_cloud_armor_still_judges_stated_schemes():
    assert N._armor(rec({"loadBalancingScheme": "INTERNAL_MANAGED"}))[0] == "PASS"
    assert N._armor(rec({"loadBalancingScheme": "EXTERNAL", "securityPolicy": "p"}))[0] == "PASS"
    assert N._armor(rec({"loadBalancingScheme": "EXTERNAL"}))[0] != "PASS"


# ── GCP-NET-43 ───────────────────────────────────────────────────────────────

def _egress(denied, **extra):
    return rec({"direction": "EGRESS", "denied": denied, "destinationRanges": ["0.0.0.0/0"],
                "network": "global/networks/prod", **extra}, name="deny")


def _net43(firewalls):
    inv = {"networks": [rec({"name": "prod"}, name="prod",
                            asset_type="compute.googleapis.com/Network")],
           "firewalls": firewalls}
    return [row[0] for row in N._egress_deny_project("p", inv, None)]


def test_a_deny_of_one_port_is_not_an_egress_deny():
    assert _net43([_egress([{"IPProtocol": "tcp", "ports": ["25"]}])]) != ["PASS"]


def test_a_deny_aimed_at_tagged_instances_is_not_an_egress_deny():
    assert _net43([_egress([{"IPProtocol": "all"}], targetTags=["quarantine"])]) != ["PASS"]
    assert _net43([_egress([{"IPProtocol": "all"}],
                           targetServiceAccounts=["a@p.iam.gserviceaccount.com"])]) != ["PASS"]


def test_a_deny_of_everything_for_every_instance_still_passes():
    assert _net43([_egress([{"IPProtocol": "all"}])]) == ["PASS"]


# ── GCP-NET-05 ───────────────────────────────────────────────────────────────

def test_every_port_is_every_port_however_the_ranges_are_written():
    assert N._covers_every_port(["0-65535"])
    assert N._covers_every_port(["1-65535"])
    assert N._covers_every_port(["0-32767", "32768-65535"])
    assert N._covers_every_port(["30000-65535", "1-29999"])
    assert N._covers_every_port(["1-100", "50-65535"]), "overlapping ranges"


def test_ranges_with_a_gap_are_not_every_port():
    assert not N._covers_every_port(["1-1000", "2000-65535"])
    assert not N._covers_every_port(["22", "443"])
    assert not N._covers_every_port(["2-65535"]), "port 1 is not covered"
    assert not N._covers_every_port([])
    assert not N._covers_every_port(["all-of-them"]), "an entry that does not parse covers nothing"


def test_all_tcp_ports_written_as_two_ranges_fails_the_open_ingress_check():
    """The check itself, not only the helper: found by the name its declaration uses."""
    wide = rec({"direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["0-32767", "32768-65535"]}]})
    narrow = rec({"direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"],
                  "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]})
    fn = next(f for name, f in vars(N).items() if callable(f) and name.startswith("_")
              and _is_open_ingress_check(f, wide, narrow))
    assert fn(wide)[0] == "FAIL" and "all tcp ports" in fn(wide)[1]
    assert fn(narrow)[0] == "PASS"


def _is_open_ingress_check(f, wide, narrow) -> bool:
    try:
        a, b = f(wide), f(narrow)
    except Exception:
        return False
    return (isinstance(a, tuple) and isinstance(b, tuple) and len(a) == 2 and len(b) == 2
            and b == ("PASS", "internet ingress limited to specific ports"))
