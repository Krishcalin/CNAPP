"""IAM deny policies on the Google Cloud access graph.

What must hold:

* the deny policies are read at every project of the scope and every folder and
  organization above it (iam v2: list, then get each, since a listing omits the rules);
* a rule removes a capability only when it denies EVERY permission that grants it (in the
  deny-policy form, Google's list of supported permissions) to this principal, or to
  everyone, with no exception covering the principal; a denial condition only conditions
  the edge;
* a rule aimed at a set the principal may belong to (a group), an exception for one, a
  policy that was not read, or deny policies that were not read at all never drop an edge,
  and a path message says when they were not read.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_gcp as F                                                    # noqa: E402
from _fake_gcp_ext_reads import FakeReads                                # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from engine import gcp_reads as R                                        # noqa: E402

OWNER_SA = "owner-sa@acme-prod.iam.gserviceaccount.com"
SA_V2 = f"principal://iam.googleapis.com/projects/-/serviceAccounts/{OWNER_SA}"
PROJ = f"cloudresourcemanager.googleapis.com/projects/{F.PROJECT}"
ORG = "cloudresourcemanager.googleapis.com/organizations/123456789012"
ALL_ADMIN = ["cloudresourcemanager.googleapis.com/projects.setIamPolicy",
             "cloudresourcemanager.googleapis.com/folders.setIamPolicy",
             "cloudresourcemanager.googleapis.com/organizations.setIamPolicy"]


def _policy(pid, principals, perms, *, exceptions=(), condition=None):
    rule = {"deniedPrincipals": list(principals), "deniedPermissions": list(perms),
            "exceptionPrincipals": list(exceptions)}
    if condition:
        rule["denialCondition"] = {"expression": condition}
    return {"name": f"policies/{PROJ.replace('/', '%2F')}/denypolicies/{pid}",
            "rules": [{"denyRule": rule}]}


def _analysis(policies=None, *, reads=True, deny=()):
    estate = {"projects": [F.project()],
              "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{OWNER_SA}"))],
              "service_accounts": [F.service_account(OWNER_SA)]}
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    if reads:
        pols = list(policies or [])
        src = FakeReads({"deny_policies": {PROJ: [{"name": p["name"]} for p in pols], ORG: []},
                         "deny_policy": {f"{PROJ}/{p['name'].rsplit('/', 1)[-1]}": p for p in pols}},
                        deny=deny)
        R.collect_deny_policies(src, snap)
    return GG.analyze(snap, I.normalize(snap))


def _admin_edges(a):
    return [e for e in a.graph.out_edges(GG.sa_node(OWNER_SA), {"CAN_PRIVESC_TO"})]


def test_the_reads_cover_the_project_and_everything_above_it():
    snap = I.collect(F.FakeAssets({"projects": [F.project()]}), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    assert set(R.deny_attachments(snap)) == {PROJ, ORG}
    assert R.READS["deny_policies"].permission == "iam.denypolicies.list"
    assert R.READS["deny_policy"].permission == "iam.denypolicies.get"


def test_a_deny_of_every_admin_permission_to_everyone_removes_the_escalation():
    a = _analysis([_policy("lock", ["principalSet://goog/public:all"], ALL_ADMIN)])
    assert not _admin_edges(a)
    a = _analysis([_policy("lock", [SA_V2], ["cloudresourcemanager.googleapis.com/*"])])
    assert not _admin_edges(a)


def test_a_partial_deny_an_exception_or_a_condition_never_removes_it():
    partial = _analysis([_policy("p", [SA_V2], ALL_ADMIN[:1])])
    assert _admin_edges(partial) and not _admin_edges(partial)[0]["props"]["conditioned"]
    excepted = _analysis([_policy("e", ["principalSet://goog/public:all"], ALL_ADMIN,
                                  exceptions=[SA_V2])])
    assert _admin_edges(excepted)
    cond = _analysis([_policy("c", [SA_V2], ALL_ADMIN, condition="resource.matchTag('x', 'y')")])
    (e,) = _admin_edges(cond)
    assert e["props"]["conditioned"] is True


def test_a_group_or_an_unread_policy_keeps_the_edge_and_says_unreadable():
    grp = _analysis([_policy("g", ["principalSet://goog/group/admins@acme.com"], ALL_ADMIN)])
    (e,) = _admin_edges(grp)
    assert "deny-policies" in e["props"]["unreadable"]
    unread = _analysis(reads=False)
    (e,) = _admin_edges(unread)
    assert "deny-policies" in e["props"]["unreadable"]


def test_the_message_says_when_the_deny_policies_were_not_read():
    snap = I.collect(F.FakeAssets({"projects": [F.project()]}), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    assert GG.deny_note(snap) == "; IAM deny policies were not read"
    R.collect_deny_policies(FakeReads({}, deny={"deny_policies"}), snap)
    assert GG.deny_note(snap).startswith("; IAM deny policies could not be read")
    ok = I.collect(F.FakeAssets({"projects": [F.project()]}), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    R.collect_deny_policies(FakeReads({"deny_policies": {PROJ: [], ORG: []}}), ok)
    assert GG.deny_note(ok) == ""


def test_every_deny_name_is_a_permission_a_capability_rests_on():
    assert set(GG._DENY_NAMES) <= set(GG.PERMISSION_CAPS)
    assert not set(GG.PERMISSION_CAPS) - set(GG._DENY_NAMES) - {
        "cloudscheduler.jobs.create", "deploymentmanager.deployments.create"}
