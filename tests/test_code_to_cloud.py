"""Code-to-cloud reachability fusion (engine/aws_reachability.code_to_cloud_verdict +
stamp_code_to_cloud) and its read-time overlay on the vuln listing.

Pins the depth signal the leaders cut noise with: an internet-reachable resource running
PROVEN-invoked vulnerable code is rank 5; proven-uninvoked code is demoted to rank 1 no
matter how exposed the host; unknown code reachability never fabricates a chain. Pure/offline."""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_reachability as RCH


def _v(**kw):
    base = dict(code_reachable=None, on_attack_path=False,
                reachable_from_internet=False, reaches_crown=False)
    base.update(kw)
    return RCH.code_to_cloud_verdict(**base)


def test_proven_code_to_cloud_is_top_rank():
    v = _v(code_reachable=True, reachable_from_internet=True, on_attack_path=True, reaches_crown=True)
    assert v["rank"] == 5 and v["tier"] == "proven-code-to-cloud"
    assert v["code"] == "invoked" and v["chain"] == ["internet", "resource", "code"]


def test_on_path_with_invoked_code_is_also_top():
    v = _v(code_reachable=True, on_attack_path=True)     # on a path, not direct internet
    assert v["rank"] == 5 and v["code"] == "invoked"


def test_proven_uninvoked_is_demoted_regardless_of_exposure():
    v = _v(code_reachable=False, reachable_from_internet=True, on_attack_path=True, reaches_crown=True)
    assert v["rank"] == 1 and v["tier"] == "code-not-invoked" and v["code"] == "not-invoked"


def test_internet_to_crown_unknown_code():
    v = _v(reachable_from_internet=True, reaches_crown=True)
    assert v["rank"] == 4 and v["code"] == "unknown"
    assert "internet" in v["chain"] and "code" not in v["chain"]


def test_reachable_resource_unknown_code():
    assert _v(reachable_from_internet=True)["rank"] == 3
    assert _v(on_attack_path=True)["rank"] == 3


def test_crown_adjacent_not_internet_reachable():
    assert _v(reaches_crown=True)["rank"] == 2


def test_not_reachable_is_rank_zero():
    v = _v()
    assert v["rank"] == 0 and v["tier"] == "not-reachable" and v["chain"] == []


def test_unknown_code_never_claims_invoked():
    # a reachable resource with no code proof must not report 'code' in the chain
    assert "code" not in _v(reachable_from_internet=True)["chain"]


# ── the non-mutating overlay ─────────────────────────────────────────────────────
def test_stamp_is_non_mutating_and_reads_row_fields():
    row = {"cve": "CVE-1", "on_attack_path": True, "reachable_from_internet": True,
           "reaches_crown": True, "code_reachable": True}
    out = RCH.stamp_code_to_cloud(row)
    assert "code_to_cloud" not in row                    # original untouched
    assert out["code_to_cloud"]["rank"] == 5


def test_stamp_sca_row_without_code_reachable_is_unknown():
    row = {"cve": "CVE-2", "on_attack_path": True, "reachable_from_internet": True, "reaches_crown": False}
    out = RCH.stamp_code_to_cloud(row)
    assert out["code_to_cloud"]["code"] == "unknown" and out["code_to_cloud"]["rank"] == 3


# ── service list_vulns stamps every row ──────────────────────────────────────────
def test_service_list_vulns_overlays_code_to_cloud():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "x",
                          secret_reader=lambda r: "x", clock=lambda: 1)
    # a minimal fake state: list_vulns only calls list_ingested_vulns + the threat feed
    svc.state = types.SimpleNamespace(list_ingested_vulns=lambda acct, **kw: [
        {"cve": "CVE-9", "on_attack_path": True, "reachable_from_internet": True,
         "reaches_crown": True, "code_reachable": True, "priority_score": 90}])
    rows = svc.list_vulns("111111111111")
    assert rows[0]["code_to_cloud"]["rank"] == 5
    assert rows[0]["threat_intel"] is None or "threat_intel" in rows[0]    # overlay chaining intact
