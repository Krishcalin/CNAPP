"""PIM-eligible role assignments on Azure: read, reported beside the active ones, and drawn
only as conditioned edges.

What must hold:

* an Azure role a principal is ELIGIBLE for (Microsoft.Authorization
  roleEligibilityScheduleInstances, 2020-10-01) is held only once activated, so the edge it
  makes is conditioned: an identity eligible for Owner reaches the subscription's admin, and
  the route says a hop carries a condition; an active route is unchanged;
* the Owner count (AZ-RBAC-05) and the Global Administrator count keep their verdicts on
  ACTIVE holders, and report the eligible ones beside them, or why they are not known;
* when eligibility was not read, a PASS on the paths says so: never a silent omission.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from engine import azure_arm as A                                        # noqa: E402
from engine import azure_cis as CIS                                      # noqa: E402
from engine import azure_directory as Dir                                # noqa: E402
from engine import azure_entra as E                                      # noqa: E402
from engine import azure_graph as G                                      # noqa: E402
from engine import azure_inventory as I                                  # noqa: E402

SUB = F.sub_id().lower()


def _snap(rg, eligible=None, *, deny=()):
    snap = I.collect(F.FakeResourceGraph(rg), F.SCOPE)
    arm = {} if eligible is None else {"rbac_eligibility": {SUB: list(eligible)}}
    A.collect(F.FakeArm(arm, deny=deny), snap)
    return snap


def _ai_estate(*ras):
    return {"ai_account": [F.ai_account("agent", identity=F.system_identity("pid-ai"))],
            "role_assignments": list(ras)}


def test_an_eligible_owner_is_a_conditioned_route_never_an_unconditioned_one():
    a = G.analyze(_snap(_ai_estate(), [F.eligibility("pid-ai", F.OWNER, ptype="ServicePrincipal")]))
    edges = a.graph.out_edges("ow:azure:principal:pid-ai", {"CAN_PRIVESC_TO"})
    assert edges and all(e["props"]["conditioned"] for e in edges)
    (fail,) = [r for r in a.rows if r[1] == "AZ-AI-13" and r[0] == "FAIL"]
    assert "a hop on the route carries a condition" in fail[3]


def test_an_active_owner_is_unchanged_by_eligibility():
    a = G.analyze(_snap(_ai_estate(F.role_assignment("pid-ai", F.OWNER)),
                        [F.eligibility("pid-ai", F.OWNER, ptype="ServicePrincipal")]))
    edges = a.graph.out_edges("ow:azure:principal:pid-ai", {"CAN_PRIVESC_TO"})
    assert edges and not any(e["props"]["conditioned"] for e in edges)


def _owner_rows(snap):
    ctx = CIS.Ctx(snap, I.normalize(snap), None)
    return CIS._owners(ctx)


def test_the_owner_count_reports_eligible_owners_apart():
    rg = {"role_assignments": [F.role_assignment("u1", F.OWNER), F.role_assignment("u2", F.OWNER)]}
    (row,) = _owner_rows(_snap(rg, [F.eligibility("u3", F.OWNER), F.eligibility("u4", F.READER)]))
    assert row[0] == "PASS" and "2 principal(s) hold Owner" in row[2]
    assert "1 more are PIM-eligible for Owner, counted apart" in row[2]
    # no Resource Manager reader at all: not read, never "none"
    (unread,) = _owner_rows(I.collect(F.FakeResourceGraph(rg), F.SCOPE))
    assert unread[0] == "PASS" and "PIM-eligible Owners were not read" in unread[2]
    (refused,) = _owner_rows(_snap(rg, [], deny={"rbac_eligibility"}))
    assert "PIM-eligible Owners could not be read" in refused[2]


def test_the_global_administrator_count_reports_eligible_holders_apart():
    est = F.entra_estate()
    est["role_eligibility"] = [{"principalId": "u-elig", "roleDefinitionId": Dir.GLOBAL_ADMIN,
                                "directoryScopeId": "/", "memberType": "Direct"}]
    snap = Dir.collect(F.FakeGraph(est), F.TENANT)
    (row,) = E._ga_count(snap, F.SCOPE)
    assert "1 more principal(s) are PIM-eligible for it, counted apart" in row[2]
    denied = Dir.collect(F.FakeGraph(F.entra_estate(), deny={"role_eligibility"}), F.TENANT)
    (row,) = E._ga_count(denied, F.SCOPE)
    assert "PIM-eligible assignments could not be read" in row[2]


def test_a_pass_says_when_eligibility_was_not_read():
    assert "PIM-eligible role assignments were not read" in G._group_qualifier(
        I.collect(F.FakeResourceGraph({}), F.SCOPE))
    assert "PIM-eligible" not in G._group_qualifier(_snap({}, []))


def test_the_reads_are_declared_reads():
    r = A.READS["rbac_eligibility"]
    assert r.parent == A.SUBSCRIPTION and r.api_version == "2020-10-01"
    assert r.action == "Microsoft.Authorization/roleEligibilityScheduleInstances/read"
    q = Dir.QUERIES["role_eligibility"]
    assert q.permission == "RoleManagement.Read.Directory"
    assert q.path == "/roleManagement/directory/roleEligibilityScheduleInstances"


# ── below the root scope: the members of the groups that hold a role ──────────────
def _group_scan(member_source):
    from engine.cnapp_provider import ScanRequest
    from providers import azure_plugin
    ra = F.role_assignment("grp-ops", F.OWNER)
    ra["properties"]["principalType"] = "Group"
    rg = {"ai_account": [F.ai_account("agent", identity=F.system_identity("pid-ai"))],
          "role_assignments": [ra]}
    session = azure_plugin.AzureSession("public", F.SCOPE, F.FakeResourceGraph(rg),
                                        member_source=member_source, tenant_id=F.TENANT,
                                        arm_source=F.FakeArm({}))
    return azure_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE))


def test_a_group_role_below_the_root_is_followed_to_its_members():
    members = F.FakeGraph({"group_members": {"group:grp-ops": [
        {"id": "pid-ai", "@odata.type": "#microsoft.graph.servicePrincipal"}]}})
    sc = _group_scan(members)
    assert ("AZ-AI-13", "FAIL") in {(r.check_id, r.status) for r in sc.results}
    # no member source: the group is not followed, and the PASS says so
    sc = _group_scan(None)
    (row,) = [r for r in sc.results if r.check_id == "AZ-AI-13"]
    assert row.status == "PASS" and "were not followed" in row.message


def test_only_the_members_are_read_below_the_root():
    src = F.FakeGraph({"group_members": {"group:g1": []}})
    snap = Dir.collect_group_members(src, F.TENANT, ["G1"])
    assert set(snap.rows) == {Dir.GROUP_MEMBERS}
