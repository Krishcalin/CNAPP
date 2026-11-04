"""Roles held through groups (Phase 1, the owner's decision after the Azure GA hunt): the
directory reads the transitive members of every group that holds an Azure role or a
tenant-wide privileged directory role, under GroupMember.Read.All, and the paths and Entra
checks follow the role to each member.

What is pinned: the scan hands the directory the groups its role assignments name; a
member, nested or not, inherits the group's role for every path; a nested group's own
entry is not a principal; members that could not be read leave the assignment unfollowed
and the PASS says so; and the permission reaches the consent and both Terraform modules
(tests/test_azure_iac.py derives the modules' list from the reads).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_directory as Dir, azure_graph as G              # noqa: E402
from engine import azure_inventory as I                                  # noqa: E402
from engine.cnapp_provider import ScanRequest                            # noqa: E402
from providers import azure_plugin                                       # noqa: E402

LISTKEYS = "c0ffee00-0000-4000-8000-00000000e001"


def _group_ra(gid, role, scope=None):
    ra = F.role_assignment(gid, role, scope, name=f"g-{gid}-{role[:4]}")
    ra["properties"]["principalType"] = "Group"
    return ra


def _estate(assignments, **families):
    e = F.exposed_estate()
    e["vm"] = [F.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    e["nic"] = [F.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                      subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open")]
    e["role_assignments"] = assignments
    e.update(families)
    return e


def _directory(members):
    d = F.good_entra_estate()
    d[Dir.GROUP_MEMBERS] = {f"group:{g}": m for g, m in members.items()}
    return d


def _mi(pid, name="mi"):
    return F.owner(pid, odata="servicePrincipal", name=name)


def test_the_scan_reads_the_members_of_the_groups_its_role_assignments_name():
    graph = F.FakeGraph(_directory({"grp-ops": [_mi("pid-web")]}))
    session = azure_plugin.AzureSession(
        "public", F.SCOPE, F.FakeResourceGraph(_estate([_group_ra("grp-ops", F.OWNER)])),
        directory=graph, tenant_id=F.TENANT, container_source=F.FakeBlobContainers(),
        arm_source=F.FakeArm())
    sc = azure_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE))
    assert Dir.GROUP_MEMBERS in graph.calls
    assert ("AZ-PATH-01", "FAIL") in {(r.check_id, r.status) for r in sc.results}


def test_a_member_inherits_the_groups_role_for_every_path_not_only_admin():
    """listKeys held by a group reaches the storage account through its member's
    identity: #2, not just #1, follows the group."""
    e = _estate([_group_ra("grp-data", LISTKEYS)], storage=[F.storage("crown")],
                role_definitions=[F.role_definition(LISTKEYS, "Keys", [
                    "Microsoft.Storage/storageAccounts/listKeys/action"])])
    d = Dir.collect(F.FakeGraph(_directory({"grp-data": [_mi("pid-web")]})), F.TENANT,
                    groups=["grp-data"])
    a = G.analyze(I.collect(F.FakeResourceGraph(e), F.SCOPE), d)
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-02"] == ["FAIL"]


def test_a_nested_groups_own_entry_is_not_given_the_role():
    """transitiveMembers lists nested groups beside their members; the members are the
    principals, the nested group's entry is not."""
    d = Dir.collect(F.FakeGraph(_directory({"grp-ops": [
        F.owner("grp-nested", odata="group", name="nested"), _mi("pid-other")]})),
        F.TENANT, groups=["grp-ops"])
    a = G.analyze(I.collect(F.FakeResourceGraph(_estate([_group_ra("grp-ops", F.OWNER)])),
                            F.SCOPE), d)
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-01"] == ["PASS"]
    assert "ow:azure:principal:grp-nested" not in {n["id"] for n in a.graph.nodes()}


def test_a_group_whose_members_were_refused_stays_unfollowed_and_says_so():
    d = Dir.collect(F.FakeGraph(_directory({"grp-ops": [_mi("pid-web")]}),
                                deny={Dir.GROUP_MEMBERS}), F.TENANT, groups=["grp-ops"])
    assert d.denied[Dir.GROUP_MEMBERS] == "GroupMember.Read.All"
    a = G.analyze(I.collect(F.FakeResourceGraph(_estate([_group_ra("grp-ops", F.OWNER)])),
                            F.SCOPE), d)
    (row,) = [r for r in a.rows if r[1] == "AZ-PATH-01"]
    assert row[0] == "PASS" and "the groups' members were not read" in row[3]


def test_the_permission_is_requested_by_the_consent_and_granted_by_the_modules():
    assert Dir.GROUP_MEMBERS_PERMISSION in Dir.GRAPH_PERMISSIONS
    for name in ("hub-app", "terraform"):
        path = os.path.join(os.path.dirname(HERE), "deploy", "azure", name, "main.tf")
        assert '"GroupMember.Read.All"' in open(path, encoding="utf-8").read(), name
