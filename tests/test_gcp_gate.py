"""The GCP gate (docs/MULTICLOUD_ROADMAP.md, Phase 2): in a synthetic estate, all eight
GCP toxic paths are found, with zero unplanted paths.

The estate is tests/_synthetic_gcp.py: every planted path and every decoy in a project of
its own, scanned end to end through the real collector and the real analysis. A decoy is a
planted shape with exactly one link broken.

What is pinned, over many seeds:
  * the GCP-PATH-0x FAIL rows are EXACTLY the planted set, and no path check is left
    undetermined;
  * every ranked path ends in a planted project, and the admin and public-data terminals
    are both ranked;
  * the scan's coverage is complete;
  * flipping a decoy's broken link back makes the gate fail, so a green gate is not vacuous.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _synthetic_gcp as SG                                              # noqa: E402

SEEDS = range(12)


def _path_rows(scan):
    return [r for r in scan.results if r.check_id.startswith("GCP-PATH-")]


def _fails(scan):
    return {(r.check_id, r.resource) for r in _path_rows(scan) if r.status == "FAIL"}


def _project_of(scan, node_id: str) -> str:
    n = scan.graph.node(node_id) or {}
    return str((n.get("props") or {}).get("project") or (n.get("props") or {}).get("scope", "").rsplit(".", 1)[-1])


@pytest.fixture(scope="module", params=list(SEEDS), ids=[f"seed{s}" for s in SEEDS])
def run(request):
    e = SG.build(request.param)
    return e, e.scan()


def test_every_planted_path_is_found_and_nothing_else(run):
    e, scan = run
    found = _fails(scan)
    assert found - e.planted == set(), f"a path nobody planted: {sorted(found - e.planted)}"
    assert e.planted - found == set(), f"a planted path the scan missed: {sorted(e.planted - found)}"


def test_all_eight_paths_are_planted_and_every_decoy_is_exercised(run):
    e, _ = run
    assert {c for c, _ in e.planted} == {f"GCP-PATH-0{n}" for n in range(1, 9)}
    assert all(e.shapes.get(d) for d in SG.DECOYS), [d for d in SG.DECOYS if not e.shapes.get(d)]


def test_no_path_check_is_left_undetermined_and_coverage_is_complete(run):
    _, scan = run
    assert [(r.check_id, r.resource, r.message) for r in _path_rows(scan)
            if r.status in ("WARN", "INFO") and "NOT EVALUATED" in r.message] == []
    assert scan._coverage.complete, scan._coverage.to_dict()


def test_every_ranked_path_ends_in_a_planted_project_and_both_terminal_kinds_are_ranked(run):
    e, scan = run
    assert scan.attack_paths
    for p in scan.attack_paths:
        assert _project_of(scan, p.terminal) in e.planted_projects, p.nodes
    kinds = {(scan.graph.node(p.terminal) or {}).get("kind") for p in scan.attack_paths}
    assert "AdminCapability" in kinds and {"GcsBucket", "CloudSqlInstance"} & kinds
    entries = {p.nodes[0] for p in scan.attack_paths}
    assert "internet" in entries and any("/providers/" in n for n in entries), "the federation entry is a source"


def test_the_choke_points_name_nodes_a_fix_can_touch(run):
    _, scan = run
    assert scan.choke_points
    for c in scan.choke_points:
        assert c.node_kind in ("GceInstance", "GcpServiceAccount", "GcpFederatedPrincipal",
                               "CloudRunService", "GkeCluster"), c.node_kind
        assert c.remediation_hint


# ── the gate is not vacuous: unbreaking a decoy's link makes it fail ───────────────────
def _scan_rows(rows):
    return SG.Estate(rows=rows).scan()


def test_unbreaking_a_decoy_plants_the_path():
    e = SG.build(3)
    # p1_private: give the instance its external address back
    rows = {k: [dict(r) for r in v] for k, v in e.rows.items()}
    vm = next(r for r in rows["instances"] if r["name"].endswith("/p1-private-vm"))
    vm["resource"] = dict(vm["resource"])
    vm["resource"]["data"] = dict(vm["resource"]["data"])
    nics = [dict(n) for n in vm["resource"]["data"]["networkInterfaces"]]
    nics[0]["accessConfigs"] = [{"type": "ONE_TO_ONE_NAT", "natIP": "34.9.9.9"}]
    vm["resource"]["data"]["networkInterfaces"] = nics
    found = _fails(_scan_rows(rows))
    assert ("GCP-PATH-01", vm["name"]) in found and found - e.planted == {("GCP-PATH-01", vm["name"])}


def test_unbreaking_the_folder_deny_decoy_plants_the_path():
    e = SG.build(5)
    rows = {k: list(v) for k, v in e.rows.items()}
    rows["firewall_policies"] = [p for p in rows["firewall_policies"] if "p1_folder_deny" not in p["name"]]
    found = _fails(_scan_rows(rows))
    vm = next(r["name"] for r in rows["instances"] if r["name"].endswith("/p1-folder-deny-vm"))
    assert found - e.planted == {("GCP-PATH-01", vm)}


def test_unbreaking_the_public_access_prevention_decoy_plants_the_path():
    e = SG.build(7)
    rows = {k: [dict(r) for r in v] for k, v in e.rows.items()}
    bkt = next(r for r in rows["buckets"] if "p4-pap-bucket" in r["name"])
    bkt["resource"] = dict(bkt["resource"])
    bkt["resource"]["data"] = dict(bkt["resource"]["data"])
    bkt["resource"]["data"]["iamConfiguration"] = {"publicAccessPrevention": "inherited"}
    found = _fails(_scan_rows(rows))
    assert found - e.planted == {("GCP-PATH-04", bkt["name"])}


def test_unbreaking_the_federation_condition_plants_the_path():
    e = SG.build(9)
    rows = {k: [dict(r) for r in v] for k, v in e.rows.items()}
    prov = next(r for r in rows["wif_providers"] if "p5-condition-pool" in r["name"])
    prov["resource"] = dict(prov["resource"])
    prov["resource"]["data"] = {k: v for k, v in prov["resource"]["data"].items() if k != "attributeCondition"}
    found = _fails(_scan_rows(rows))
    assert found - e.planted == {("GCP-PATH-05", prov["name"])}


def test_r13_unbreaking_the_priority_0_deny_decoy_plants_the_path():
    # review finding R-13: the deny at priority 0 is what closes it, not a deny "at 1000"
    e = SG.build(2)
    rows = {k: list(v) for k, v in e.rows.items()}
    rows["firewalls"] = [r for r in rows["firewalls"] if not r["name"].endswith("/p1-prio0-deny-deny-0")]
    vm = next(r["name"] for r in rows["instances"] if r["name"].endswith("/p1-prio0-deny-vm"))
    assert found_minus_planted(rows, e) == {("GCP-PATH-01", vm)}


def test_r12_unbreaking_the_cloud_build_decoy_plants_the_path():
    # review finding R-12: the agent is never listed; giving it owner plants the path
    e = SG.build(4)
    rows = {k: [dict(r) for r in v] for k, v in e.rows.items()}
    vm = next(r["name"] for r in rows["instances"] if r["name"].endswith("/p1-cloudbuild-plain-vm"))
    number = vm.split("/projects/", 1)[1].split("/", 1)[0]
    pol = next(r for r in rows["resource_manager_iam"] if r["name"].endswith(f"/projects/{number}"))
    pol["iamPolicy"] = {**pol["iamPolicy"], "bindings": [
        {**bd, "role": "roles/owner"} if bd["role"] == "roles/cloudbuild.builds.builder" else bd
        for bd in pol["iamPolicy"]["bindings"]]}
    assert found_minus_planted(rows, e) == {("GCP-PATH-01", vm)}


def test_r14_unbreaking_the_uniform_access_acl_decoy_plants_the_path():
    # review finding R-14: uniform bucket-level access is the one link that voids the ACL
    e = SG.build(6)
    rows = {k: [dict(r) for r in v] for k, v in e.rows.items()}
    bkt = next(r for r in rows["buckets"] if "p2-bucket-acl-uniform-bucket" in r["name"])
    bkt["resource"] = dict(bkt["resource"])
    bkt["resource"]["data"] = dict(bkt["resource"]["data"])
    bkt["resource"]["data"]["iamConfiguration"] = {"publicAccessPrevention": "inherited",
                                                   "uniformBucketLevelAccess": {"enabled": False}}
    assert found_minus_planted(rows, e) == {("GCP-PATH-02", bkt["name"])}


def found_minus_planted(rows, e):
    return _fails(_scan_rows(rows)) - e.planted


def _vm_and_number(rows, suffix):
    vm = next(r["name"] for r in rows["instances"] if r["name"].endswith(suffix))
    return vm, vm.split("/projects/", 1)[1].split("/", 1)[0]


def _copy(rows):
    return {k: [dict(r) for r in v] for k, v in rows.items()}


def _with_data(row, **changes):
    row["resource"] = dict(row["resource"])
    row["resource"]["data"] = {**row["resource"]["data"], **changes}


def test_r45_unbreaking_the_before_classic_decoy_plants_the_path():
    # review finding R-45: unstate the order and Google's default (VPC rules first) admits it
    e = SG.build(1)
    rows = _copy(e.rows)
    vm, number = _vm_and_number(rows, "/p1-netpol-before-vm")
    net = next(r for r in rows["networks"] if f"/projects/{number}/" in r["name"])
    net["resource"] = dict(net["resource"])
    net["resource"]["data"] = {k: v for k, v in net["resource"]["data"].items()
                               if k != "networkFirewallPolicyEnforcementOrder"}
    assert found_minus_planted(rows, e) == {("GCP-PATH-01", vm)}


def test_r46_unbreaking_the_own_network_target_decoy_plants_the_path():
    # review finding R-46: the same deny aimed at another project's ``prod`` does not apply
    e = SG.build(8)
    rows = _copy(e.rows)
    vm, _number = _vm_and_number(rows, "/p1-target-own-net-vm")
    pol = next(r for r in rows["firewall_policies"] if r["name"].endswith("/p1_target_own_net-pol"))
    rule = dict(pol["resource"]["data"]["rules"][0])
    rule["targetResources"] = [f"{SG.API}/projects/syn-somewhere-else/global/networks/prod"]
    _with_data(pol, rules=[rule])
    assert found_minus_planted(rows, e) == {("GCP-PATH-01", vm)}


def test_r46_unbreaking_the_ipv4_only_rule_decoy_plants_the_path():
    e = SG.build(10)
    rows = _copy(e.rows)
    vm, number = _vm_and_number(rows, "/p1-ipv6-v4-rule-vm")
    fw = next(r for r in rows["firewalls"] if f"/projects/{number}/" in r["name"])
    _with_data(fw, sourceRanges=["::/0"])
    assert found_minus_planted(rows, e) == {("GCP-PATH-01", vm)}


def test_r46_unbreaking_the_first_interface_rule_decoy_plants_the_path():
    e = SG.build(0)
    rows = _copy(e.rows)
    vm, number = _vm_and_number(rows, "/p1-nic1-nic0-rule-vm")
    fw = next(r for r in rows["firewalls"] if f"/projects/{number}/" in r["name"])
    _with_data(fw, network="global/networks/dmz")
    assert found_minus_planted(rows, e) == {("GCP-PATH-01", vm)}


def test_r48_unbreaking_the_folder_enforced_access_prevention_decoy_plants_the_path():
    # review finding R-48: the folder's organization policy is the one link; lift it and the
    # bucket's public binding is a public classified store again
    e = SG.build(5)
    rows = _copy(e.rows)
    bkt = next(r["name"] for r in rows["buckets"] if "p4-pap-org-bucket" in r["name"])
    folder = next(r for r in rows["org_policies"] if "/folders/" in r["name"])
    folder["orgPolicy"] = [{**p, "booleanPolicy": {"enforced": False}} for p in folder["orgPolicy"]]
    assert found_minus_planted(rows, e) == {("GCP-PATH-04", bkt)}


def test_unbreaking_the_direct_pool_condition_plants_the_path():
    # review finding R-06: the pool bound directly on the project, no service account between
    e = SG.build(11)
    rows = {k: [dict(r) for r in v] for k, v in e.rows.items()}
    prov = next(r for r in rows["wif_providers"] if "p5-direct-condition-pool" in r["name"])
    prov["resource"] = dict(prov["resource"])
    prov["resource"]["data"] = {k: v for k, v in prov["resource"]["data"].items() if k != "attributeCondition"}
    found = _fails(_scan_rows(rows))
    assert found - e.planted == {("GCP-PATH-05", prov["name"])}
