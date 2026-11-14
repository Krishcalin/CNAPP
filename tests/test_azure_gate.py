"""The Azure GA gate's first item (docs/MULTICLOUD_ROADMAP.md, Phase 1): in a synthetic
estate, all eight Azure toxic paths (#5 included) are found, with zero unplanted paths.

The estate is tests/_synthetic_azure.py: every planted path and every decoy in a
subscription of its own, scanned end to end through the real collectors and analysis
(Resource Graph, the Entra directory, federated credentials, blob containers) and joined
with a Kubernetes cluster for #5. A decoy is a planted shape with exactly one link broken.

What is pinned, over many seeds:
  * the AZ-PATH-0x FAIL rows are EXACTLY the planted set, and no path check WARNs;
  * #5's cross-cloud paths reach exactly the planted managed identities;
  * AZ-STG-06 finds exactly the public containers, classified or not;
  * the engine ranks only planted paths, and the scan's coverage is complete;
  * the decoys are one link from a finding (flipping that link makes the gate fail), so a
    green gate is not a vacuous one.

Two defects this gate found are pinned here as well: AZ-PATH-01 and AZ-PATH-07 lost real
findings once a tenant had more admin paths than the ranked list keeps, and User
Access Administrator made a VM's own run-command reach "undetermined".
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
import _synthetic_azure as SA                                            # noqa: E402
from engine import azure_graph as G, azure_inventory as I                # noqa: E402
from engine import cnapp_correlate as C                                  # noqa: E402

SEEDS = range(16)


def _path_rows(scan):
    return [r for r in scan.results if r.check_id.startswith("AZ-PATH-")]


def _fails(scan):
    return {(r.check_id, r.resource) for r in _path_rows(scan) if r.status == "FAIL"}


def _cross(joined):
    return {p.nodes[2] for p in joined.paths}


@pytest.fixture(scope="module", params=list(SEEDS), ids=[f"seed{s}" for s in SEEDS])
def run(request):
    e = SA.build(request.param)
    scan, joined = e.scan()
    return e, scan, joined


# ── the gate ─────────────────────────────────────────────────────────────────
def test_every_planted_path_is_found_and_nothing_else(run):
    e, scan, joined = run
    found = _fails(scan)
    assert found - e.planted == set(), "a path nobody planted"
    assert e.planted - found == set(), "a planted path the scan missed"
    assert _cross(joined) == e.planted_cross, "path #5, across the cluster and Azure"


def test_all_eight_paths_are_planted_in_every_estate(run):
    e, _, _ = run
    checks = {c for c, _ in e.planted}
    assert checks == {f"AZ-PATH-0{n}" for n in (1, 2, 3, 4, 6, 7, 8)} and e.planted_cross
    assert all(e.shapes.get(d) for d in SA.DECOYS), "every decoy is exercised"


def test_no_path_check_is_left_undetermined(run):
    _, scan, _ = run
    assert [(r.check_id, r.resource, r.message) for r in _path_rows(scan)
            if r.status in ("WARN", "INFO") and "NOT EVALUATED" in r.message] == []
    assert scan._coverage.complete, scan._coverage.to_dict()


def test_every_public_container_and_only_those_is_reported(run):
    e, scan, _ = run
    assert {r.resource for r in scan.results
            if r.check_id == "AZ-STG-06" and r.status == "FAIL"} == e.public_containers


def test_the_engine_ranks_only_planted_paths(run):
    e, scan, _ = run
    kind = lambda n: (scan.graph.node(n) or {}).get("kind")                # noqa: E731
    data = {p.terminal for p in scan.attack_paths if p.terminal_kind == "data"}
    assert data == {r for c, r in e.planted if c == "AZ-PATH-08"}
    for p in scan.attack_paths:
        if p.terminal_kind == "admin":
            vm = next(n for n in p.nodes if kind(n) == "AzureVM")
            assert vm in e.admin_entries, p.nodes


def test_paths_1_and_5_are_planted_in_every_form_across_the_seeds():
    """Review 2026-11-09: the estate planted #1 only behind a VM's own public IP and #5
    only in an application namespace, so the gate stayed green while a NAT rule bound to a
    backend pool (R-32), a frontend from a public IP prefix (R-33) and a kube-system
    service account (R-22) were all invisible. Each form is now planted somewhere."""
    fronts, namespaces = set(), set()
    for seed in SEEDS:
        e = SA.build(seed)
        fronts |= set(e.fronts)
        namespaces |= set(e.namespaces)
    assert fronts == {"public_ip", "nat_pool", "prefix"}
    assert namespaces == {"app", "kube-system"}


def test_the_decoys_are_one_link_from_a_finding():
    """Non-vacuity: flip each decoy's Reader to Owner and the same estate now carries
    paths the gate did not plant (#1, #5, #6 and #7), so the gate can fail."""
    e = SA.build(3)
    for ra in e.rg["role_assignments"]:
        rd = ra["properties"]["roleDefinitionId"]
        if rd.endswith(SA.READER):
            ra["properties"]["roleDefinitionId"] = rd[: -len(SA.READER)] + SA.OWNER
    scan, joined = e.scan()
    extra = {c for c, _ in _fails(scan) - e.planted}
    assert {"AZ-PATH-01", "AZ-PATH-06", "AZ-PATH-07"} <= extra
    assert _cross(joined) > e.planted_cross


# ── defects the gate found ───────────────────────────────────────────────────
def test_a_large_tenant_loses_no_path_1_or_7_finding():
    """AZ-PATH-01 and -07 were read off the ranked list, which keeps the top 200 paths
    and 25 routes per subscription admin. One exposed identity with an escalating Graph
    permission reaches every subscription's admin, so a tenant of this size used to drop
    a third of its #1 and #7 findings without a word."""
    e = SA.build(0, max_per_shape=14)
    scan, _ = e.scan()
    assert len(scan.attack_paths) == C.TOP_N, "the ranked list is full: the case under test"
    assert _fails(scan) == e.planted


def _owners_in_one_subscription(n):
    estate = F.exposed_estate()
    estate["vm"] = [F.vm(f"vm-{i}", nics=[f"nic-{i}"], principal=f"pid-{i}") for i in range(n)]
    estate["nic"] = [F.nic(f"nic-{i}", vm_name=f"vm-{i}", public_ip="pip-std",
                           subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open")
                     for i in range(n)]
    estate["role_assignments"] = [F.role_assignment(f"pid-{i}", F.OWNER) for i in range(n)]
    return I.collect(F.FakeResourceGraph(estate), F.SCOPE)


@pytest.mark.parametrize("n", [3, 8, C.PER_PAIR_CAP + 5])
def test_every_exposed_owner_in_one_subscription_is_path_1(n):
    """Owner can also run code on every other VM in the subscription, and the engine's
    search visits those hops before the direct edge to the admin. From eight such VMs up,
    the VM-to-VM permutations filled its 25-route cap and AZ-PATH-01 PASSED."""
    a = G.analyze(_owners_in_one_subscription(n))
    for check in ("AZ-PATH-01", "AZ-PATH-07"):
        assert len({r[2] for r in a.rows if r[1] == check and r[0] == "FAIL"}) == n, check


@pytest.mark.parametrize("first_is_owner", [False, True])
def test_a_run_command_loop_back_through_the_first_vm_is_not_path_7(first_is_owner):
    """vm-web can run code on vm-target, whose identity can only run code back on vm-web.
    vm-target's identity cannot make itself Owner, so there is no #7, whether or not
    vm-web's own identity is Owner (which is #1)."""
    runner = "c0ffee00-0000-4000-8000-00000000c001"
    estate = F.exposed_estate()
    estate["vm"] = [F.vm("vm-web", nics=["nic-web"], principal="pid-web"),
                    F.vm("vm-target", nics=["nic-target"], principal="pid-target")]
    estate["nic"] = [F.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                           subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open"),
                     F.nic("nic-target", vm_name="vm-target",
                           subnet=F.subnet_id("vnet-app", "data"))]
    estate["role_definitions"] = [F.role_definition(
        runner, "Runner", ["Microsoft.Compute/virtualMachines/runCommand/action"])]
    estate["role_assignments"] = [
        F.role_assignment("pid-web", runner, F.rid(F.VM_T, "vm-target"), name="a"),
        F.role_assignment("pid-target", runner, F.rid(F.VM_T, "vm-web"), name="b")]
    if first_is_owner:
        estate["role_assignments"].append(F.role_assignment("pid-web", F.OWNER, name="c"))
    a = G.analyze(I.collect(F.FakeResourceGraph(estate), F.SCOPE))
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-07"] == ["PASS"]
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-01"] == \
        (["FAIL"] if first_is_owner else ["PASS"])


def test_user_access_administrator_leaves_no_resource_capability_undetermined():
    """UAA is */read plus Microsoft.Authorization/* and Microsoft.Support/*: it lists no
    keys, writes no vault and runs no command until it has made itself Owner (path #1)."""
    estate = F.exposed_estate()
    estate["role_assignments"] = [F.role_assignment("pid-web", SA.UAA),
                                  F.role_assignment("pid-internal", F.OWNER)]
    estate["storage"] = [F.storage("crown")]
    estate["keyvault"] = [F.vault("crown")]
    a = G.analyze(I.collect(F.FakeResourceGraph(estate), F.SCOPE))
    assert [r for r in a.rows if r[0] == "WARN" and r[1] in
            ("AZ-PATH-02", "AZ-PATH-04", "AZ-PATH-07")] == []
    assert any(r[0] == "FAIL" and r[1] == "AZ-PATH-01" for r in a.rows)


def test_an_unknown_role_is_not_undetermined_over_the_identitys_own_vm():
    unknown = "deadbeef-0000-4000-8000-000000000996"
    estate = F.exposed_estate()
    estate["vm"] = [F.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    estate["nic"] = [F.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                           subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open")]
    estate["role_assignments"] = [F.role_assignment("pid-web", unknown)]
    a = G.analyze(I.collect(F.FakeResourceGraph(estate), F.SCOPE))
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-07"] == ["PASS"]
    estate["vm"].append(F.vm("vm-other", nics=["nic-other"], principal="pid-other"))
    a = G.analyze(I.collect(F.FakeResourceGraph(estate), F.SCOPE))
    (warn,) = [r for r in a.rows if r[1] == "AZ-PATH-07"]
    assert warn[0] == "WARN" and warn[2].endswith("/vm-other")
