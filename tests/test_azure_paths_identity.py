"""Azure identity-plane toxic paths (Phase 1): what the Entra directory adds to the graph.

  * AZ-PATH-03 — a service principal holding an escalating Microsoft Graph permission
    (Global Administrator, then elevated access: User Access Administrator at root scope)
    that something other than a tenant administrator controls: an exposed workload
    carrying its token, a long-lived client secret, or an owner who is not an admin.
  * AZ-PATH-06 — a federated credential admitting unreviewed code (GitHub Actions'
    pull_request subject, or a claims-matching expression) on an identity that can make
    itself Owner of a subscription.

Both are evaluated only where the directory is read (a connection's root scope), and any
read they rest on that has a gap makes them NOT EVALUATED, never clean.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_directory as Dir                                # noqa: E402
from engine import azure_federation as Fed                               # noqa: E402
from engine import azure_graph as G, azure_inventory as I                # noqa: E402

SP = "ow:azure:principal:sp-ci"
PRA = Dir.PRIVILEGED_ROLE_ADMIN


def _resources(*, assignments=(), vms=None, nics=None, mis=(), mi_fics=None):
    """vm-web exposed with no role of its own unless one is given; nothing else."""
    e = F.exposed_estate()
    e["vm"] = vms if vms is not None else [F.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    e["nic"] = nics if nics is not None else [
        F.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
              subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open")]
    e["role_assignments"] = list(assignments)
    e["managed_identity"] = list(mis)
    snap = I.collect(F.FakeResourceGraph(e), F.SCOPE)
    I.collect_federated_credentials(F.FakeFederatedCredentials(mi_fics or {}), snap)
    return snap


def _directory(estate=None, **mode):
    return Dir.collect(F.FakeGraph(F.entra_estate() if estate is None else estate, **mode),
                       F.TENANT)


def _rows(check, snap=None, directory=None):
    a = G.analyze(snap or _resources(), directory or _directory())
    return [r for r in a.rows if r[1] == check], a


def _quiet():
    """The failing tenant, minus ci-deployer's two takeover routes (its long-lived secret
    and its ordinary-user owner) and its pull-request trust."""
    e = F.entra_estate()
    e["applications"][0]["passwordCredentials"][0]["endDateTime"] = "2025-06-01T00:00:00Z"
    e[Dir.OWNERS] = {}
    e[Dir.APP_FICS] = {"app-1": []}
    return e


# ── the classifier ───────────────────────────────────────────────────────────
@pytest.mark.parametrize("fic, why", [
    (F.app_fic("pr", "repo:o/r:pull_request"), "pull_request"),
    (F.app_fic("ghe", "repo:o/r:pull_request", issuer=F.GITHUB + "/acme"), "pull_request"),
    (F.app_fic("flex", expression="claims['sub'] matches 'repo:o/*'"), "expression"),
    (F.app_fic("main", "repo:o/r:ref:refs/heads/main"), None),
    (F.app_fic("env", "repo:o/r:environment:prod"), None),
    (F.app_fic("gitlab", "project_path:g/p:pull_request", issuer="https://gitlab.com"), None),
    # A workflow asks for whatever audience the credential names.
    (F.app_fic("aud", "repo:o/r:pull_request", audiences=("api://other",)), "pull_request"),
    (F.app_fic("ghec", "repo:o/r:pull_request",
               issuer="https://token.actions.contoso.ghe.com"), "pull_request"),
    (F.app_fic("ghes", "repo:o/r:pull_request",
               issuer="https://github.contoso.com/_services/token"), "pull_request"),
    (F.app_fic("lookalike", "repo:o/r:pull_request",
               issuer="https://token.actions.githubusercontent.com.evil.example"), None),
])
def test_what_counts_as_admitting_unreviewed_code(fic, why):
    got = Fed.unreviewed(fic)
    assert (got is None) if why is None else (why in got)


# ── the collector ────────────────────────────────────────────────────────────
def test_owners_are_read_only_for_escalating_principals_and_their_applications():
    fake = F.FakeGraph(F.entra_estate())
    snap = Dir.collect(fake, F.TENANT)
    assert {(r["object_type"], r["object_id"]) for r in snap.rows[Dir.OWNERS]} == {
        ("servicePrincipal", "sp-ci"), ("application", "app-1")}
    assert [r["object_id"] for r in snap.rows[Dir.APP_FICS]] == ["app-1"]
    assert not snap.gaps


def test_a_managed_identity_has_no_owners_to_read():
    e = F.entra_estate()
    e["service_principals"].append(F.service_principal("pid-web", "mi-app", "vm-web",
                                                       kind="ManagedIdentity"))
    e[Dir.GRANTS] = [F.grant("pid-web")]
    assert _directory(e).rows[Dir.OWNERS] == []


def test_one_objects_refusal_costs_only_that_object():
    snap = _directory(deny={f"{Dir.OWNERS}:servicePrincipal:sp-ci"})
    by = {r["object_type"]: r for r in snap.rows[Dir.OWNERS]}
    assert "refused" in by["servicePrincipal"]["gap"] and by["application"]["items"]
    assert "1 of 2" in snap.gaps[Dir.OWNERS]
    assert snap.denied[Dir.OWNERS] == "Application.Read.All"


def test_too_many_objects_is_a_gap_not_a_partial_read(monkeypatch):
    monkeypatch.setattr(Dir, "MAX_OBJECT_READS", 0)
    snap = _directory()
    assert snap.rows[Dir.APP_FICS] == [] and "none was read" in snap.gaps[Dir.APP_FICS]


def test_an_id_that_is_not_a_graph_id_is_never_put_in_a_path():
    e = F.entra_estate()
    e["applications"][0]["id"] = "app-1/../../users"
    fake = F.FakeGraph(e)
    snap = Dir.collect(fake, F.TENANT)
    (row,) = snap.rows[Dir.APP_FICS]
    assert "not a Graph object id" in row["gap"] and Dir.APP_FICS in snap.gaps


def test_the_per_object_reads_round_trip():
    snap = _directory()
    again = Dir.DirectorySnapshot.from_dict(snap.to_dict())
    assert G.analyze(_resources(), again).rows == G.analyze(_resources(), snap).rows


# ── AZ-PATH-03 ───────────────────────────────────────────────────────────────
def test_the_failing_tenant_has_both_takeover_routes():
    rows, _ = _rows("AZ-PATH-03")
    (fail,) = rows
    assert fail[0] == "FAIL" and fail[2] == SP
    assert "RoleManagement.ReadWrite.Directory" in fail[3]
    assert "client secret 'forever', valid for 730 days" in fail[3]
    assert "dev@contoso.com owns its application" in fail[3]
    assert "User Access Administrator at root scope (/)" in fail[3]


def test_no_route_is_a_pass_that_names_the_escalating_principals():
    rows, _ = _rows("AZ-PATH-03", directory=_directory(_quiet()))
    assert [r[0] for r in rows] == ["PASS"] and "1 service principal(s)" in rows[0][3]


@pytest.mark.parametrize("role", [Dir.GLOBAL_ADMIN, PRA])
def test_an_owner_who_is_already_a_tenant_admin_is_not_a_route(role):
    e = _quiet()
    e[Dir.OWNERS] = {"application:app-1": [F.owner("boss", "boss@contoso.com")]}
    e["role_assignments"].append({"id": "ra-boss", "principalId": "boss",
                                  "roleDefinitionId": role, "directoryScopeId": "/"})
    rows, _ = _rows("AZ-PATH-03", directory=_directory(e))
    assert [r[0] for r in rows] == ["PASS"]


def test_an_admin_role_scoped_to_an_admin_unit_does_not_exempt_an_owner():
    e = _quiet()
    e[Dir.OWNERS] = {"servicePrincipal:sp-ci": [F.owner("au", "au@contoso.com")]}
    e["role_assignments"].append({"id": "ra-au", "principalId": "au",
                                  "roleDefinitionId": PRA,
                                  "directoryScopeId": "/administrativeUnits/x"})
    (fail,) = _rows("AZ-PATH-03", directory=_directory(e))[0]
    assert fail[0] == "FAIL" and "au@contoso.com owns its service principal" in fail[3]


def test_an_owner_that_is_a_service_principal_is_a_route_and_drawn():
    e = _quiet()
    e[Dir.OWNERS] = {"servicePrincipal:sp-ci": [F.owner("sp-bot", odata="servicePrincipal",
                                                       name="bot")]}
    rows, a = _rows("AZ-PATH-03", directory=_directory(e))
    assert rows[0][0] == "FAIL" and "bot owns its service principal" in rows[0][3]
    assert a.graph.node("ow:azure:principal:sp-bot")["kind"] == "EntraServicePrincipal"
    assert any(e_["dst"] == SP and e_["props"]["capability"] == "owner"
               for e_ in a.graph.out_edges("ow:azure:principal:sp-bot", {"CAN_PRIVESC_TO"}))


def test_unreadable_owners_are_not_evaluated_not_clean():
    rows, _ = _rows("AZ-PATH-03", directory=_directory(
        _quiet(), deny={f"{Dir.OWNERS}:application:app-1"}))
    (warn,) = rows
    assert warn[0] == "WARN" and "owners of its application could not be read" in warn[3]


def test_a_route_found_wins_over_an_unreadable_one():
    rows, _ = _rows("AZ-PATH-03", directory=_directory(
        deny={f"{Dir.OWNERS}:servicePrincipal:sp-ci"}))
    assert [r[0] for r in rows] == ["FAIL"]


def test_an_application_registered_in_another_tenant_is_undetermined():
    e = _quiet()
    e["service_principals"][0]["appId"] = "someone-elses-app"
    (warn,) = _rows("AZ-PATH-03", directory=_directory(e))[0]
    assert warn[0] == "WARN" and "registered in another tenant" in warn[3]


def test_an_exposed_vm_whose_identity_holds_the_permission_is_a_route_not_path_1():
    e = _quiet()
    e[Dir.GRANTS] = [F.grant("pid-web", "role-arw", name="vm-web")]
    e["service_principals"].append(F.service_principal("pid-web", "mi-app", "vm-web",
                                                       kind="ManagedIdentity"))
    a = G.analyze(_resources(), _directory(e))
    (fail,) = [r for r in a.rows if r[1] == "AZ-PATH-03"]
    assert "reachable from the internet through vm-web" in fail[3]
    assert "AppRoleAssignment.ReadWrite.All" in fail[3]
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-01"] == ["PASS"]
    # the engine still scores the path; the Graph hop is what carries it to admin
    (p,) = a.paths
    assert list(p.nodes[:4]) == ["internet", F.rid("Microsoft.Network/networkInterfaces",
                                              "nic-web").lower(),
                           F.rid("Microsoft.Compute/virtualMachines", "vm-web").lower(),
                           "ow:azure:principal:pid-web"]


def test_an_unexposed_managed_identity_with_the_permission_has_no_route():
    e = _quiet()
    e[Dir.GRANTS] = [F.grant("pid-web")]
    e["service_principals"].append(F.service_principal("pid-web", "mi-app", "vm-web",
                                                       kind="ManagedIdentity"))
    snap = _resources(nics=[F.nic("nic-web", vm_name="vm-web",
                                  subnet=F.subnet_id("vnet-app", "data"))])
    rows, _ = _rows("AZ-PATH-03", snap, _directory(e))
    assert [r[0] for r in rows] == ["PASS"]


def test_the_graph_edge_reaches_every_subscription_admin():
    _, a = _rows("AZ-PATH-03")
    graph_edges = [e for e in a.graph.out_edges(SP, {"CAN_PRIVESC_TO"})
                   if e["props"].get("capability") == "graph"]
    assert {e["dst"] for e in graph_edges} == {f"ow:azure:admin:{F.SCOPE}"}


@pytest.mark.parametrize("read", ["graph_sp", Dir.GRANTS, "service_principals",
                                  "applications", "role_assignments"])
def test_a_gap_in_a_directory_read_is_not_evaluated(read):
    rows, a = _rows("AZ-PATH-03", directory=_directory(deny={read}))
    assert [r[0] for r in rows] == ["INFO"] and f"directory:{read}" in a.not_evaluated["AZ-PATH-03"]
    assert a.denied["AZ-PATH-03"]


def test_without_the_directory_the_identity_paths_are_not_reported():
    a = G.analyze(_resources())
    assert not [r for r in a.rows if r[1] in ("AZ-PATH-03", "AZ-PATH-06")]


# ── AZ-PATH-06 ───────────────────────────────────────────────────────────────
def test_a_pull_request_trust_on_an_escalating_principal_is_a_path():
    rows, _ = _rows("AZ-PATH-06")
    (fail,) = rows
    assert fail[0] == "FAIL" and fail[2] == SP
    assert "legacy-sync trusts https://token.actions.githubusercontent.com tokens with " \
           "subject 'repo:contoso/deploy:pull_request'" in fail[3]
    assert f"Owner of {F.SCOPE}" in fail[3]


def test_a_pull_request_trust_on_a_subscription_owner_is_a_path():
    e = _quiet()
    e[Dir.GRANTS] = []
    e[Dir.APP_FICS] = {"app-1": [F.app_fic("pr", "repo:contoso/deploy:pull_request")]}
    snap = _resources(assignments=[F.role_assignment("sp-ci", F.OWNER)])
    (fail,) = _rows("AZ-PATH-06", snap, _directory(e))[0]
    assert fail[0] == "FAIL" and fail[2] == SP


def test_a_pull_request_trust_on_an_identity_that_cannot_make_owner_is_not_a_path():
    e = _quiet()
    e[Dir.GRANTS] = []
    e[Dir.APP_FICS] = {"app-1": [F.app_fic("pr", "repo:contoso/deploy:pull_request")]}
    snap = _resources(assignments=[F.role_assignment("sp-ci", F.READER)])
    rows, _ = _rows("AZ-PATH-06", snap, _directory(e))
    assert [r[0] for r in rows] == ["PASS"]


def test_a_conditioned_owner_assignment_is_a_conditioned_finding():
    e = _quiet()
    e[Dir.GRANTS] = []
    e[Dir.APP_FICS] = {"app-1": [F.app_fic("pr", "repo:contoso/deploy:pull_request")]}
    snap = _resources(assignments=[F.role_assignment("sp-ci", F.OWNER, condition="x")])
    (fail,) = _rows("AZ-PATH-06", snap, _directory(e))[0]
    assert "carries a condition" in fail[3]


def test_a_flexible_credential_is_a_path():
    e = F.entra_estate()
    e[Dir.APP_FICS] = {"app-1": [F.app_fic("flex", expression="claims['sub'] matches 'repo:contoso/*'")]}
    (fail,) = _rows("AZ-PATH-06", directory=_directory(e))[0]
    assert fail[0] == "FAIL" and "claims-matching expression" in fail[3]


def test_a_protected_branch_trust_is_not_a_path():
    e = F.entra_estate()
    e[Dir.APP_FICS] = {"app-1": [F.app_fic("main", "repo:contoso/deploy:ref:refs/heads/main")]}
    rows, _ = _rows("AZ-PATH-06", directory=_directory(e))
    assert [r[0] for r in rows] == ["PASS"]


def test_an_application_with_no_service_principal_here_cannot_be_a_path():
    e = F.entra_estate()
    e["service_principals"] = [s for s in e["service_principals"] if s["id"] != "sp-ci"]
    rows, _ = _rows("AZ-PATH-06", directory=_directory(e))
    assert [r[0] for r in rows] == ["PASS"]


def test_a_managed_identity_trusting_pull_requests_and_owning_the_subscription():
    mi = F.managed_identity("mi-deploy", principal="pid-deploy")
    snap = _resources(assignments=[F.role_assignment("pid-deploy", F.OWNER)], mis=[mi],
                      mi_fics={"mi-deploy": [F.fic("pr", F.GITHUB, "repo:o/r:pull_request")]})
    (fail,) = _rows("AZ-PATH-06", snap, _directory(_quiet()))[0]
    assert fail[0] == "FAIL" and fail[2] == "ow:azure:principal:pid-deploy"
    assert "mi-deploy trusts" in fail[3]


def test_an_undetermined_role_is_a_warn_not_a_pass():
    e = _quiet()
    e[Dir.GRANTS] = []
    e[Dir.APP_FICS] = {"app-1": [F.app_fic("pr", "repo:contoso/deploy:pull_request")]}
    unknown = "deadbeef-0000-4000-8000-000000000996"
    snap = _resources(assignments=[F.role_assignment("sp-ci", unknown)])
    snap.rows["role_definitions"] = []
    (warn,) = _rows("AZ-PATH-06", snap, _directory(e))[0]
    assert warn[0] == "WARN" and unknown in warn[3]


def test_a_gap_in_an_app_federated_credential_read_is_not_evaluated():
    rows, a = _rows("AZ-PATH-06", directory=_directory(deny={f"{Dir.APP_FICS}:app-1"}))
    assert [r[0] for r in rows] == ["INFO"]
    assert f"directory:{Dir.APP_FICS}" in a.not_evaluated["AZ-PATH-06"]


def test_a_gap_in_a_managed_identity_federated_credential_read_is_not_evaluated():
    mi = F.managed_identity("mi-deploy", principal="pid-deploy")
    e = F.exposed_estate()
    e["managed_identity"] = [mi]
    snap = I.collect(F.FakeResourceGraph(e), F.SCOPE)
    I.collect_federated_credentials(F.FakeFederatedCredentials(deny={"mi-deploy"}), snap)
    rows, a = _rows("AZ-PATH-06", snap, _directory())
    assert [r[0] for r in rows] == ["INFO"] and "federated_credentials" in a.not_evaluated["AZ-PATH-06"]


def test_managed_identities_whose_credentials_were_never_read_are_not_evaluated():
    e = F.exposed_estate()
    e["managed_identity"] = [F.managed_identity("mi-deploy", principal="pid-deploy")]
    snap = I.collect(F.FakeResourceGraph(e), F.SCOPE)
    rows, a = _rows("AZ-PATH-06", snap, _directory())
    assert [r[0] for r in rows] == ["INFO"] and "were not read" in a.not_evaluated["AZ-PATH-06"]


# ── the scan ─────────────────────────────────────────────────────────────────
def test_the_scan_reports_both_paths_and_the_definitions_name_their_reads():
    from engine import azure_checks
    sc = azure_checks.evaluate(_resources(), directory=_directory())
    got = {(r.check_id, r.status) for r in sc.results}
    assert {("AZ-PATH-03", "FAIL"), ("AZ-PATH-06", "FAIL")} <= got
    for cid in ("AZ-PATH-03", "AZ-PATH-06"):
        perms = {p.action for p in G.DEFS[cid].permissions}
        assert "Application.Read.All" in perms
        assert "Microsoft.Authorization/roleAssignments/read" in perms
