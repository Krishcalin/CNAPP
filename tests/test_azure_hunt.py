"""Regressions for the adversarial false-positive / false-negative hunt over the Azure plane
(the Azure GA gate's third item, docs/MULTICLOUD_ROADMAP.md Phase 1).

Three independent reviewers hunted exposure and public data, access and identity paths,
and never-false-clean, each reproducing every defect against the real code. One test per
confirmed defect, named for what must now hold; the defect it pins is in the docstring.
The path-cap and User Access Administrator defects the gate itself found are pinned in
tests/test_azure_gate.py.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
import _fake_k8s as K                                                    # noqa: E402
from engine import azure_checks as Chk, azure_directory as Dir           # noqa: E402
from engine import azure_entra as E, azure_graph as G                    # noqa: E402
from engine import azure_inventory as I, azure_public_data as P          # noqa: E402
from engine import cnapp_join as J, k8s_kiem, k8s_source as S            # noqa: E402

SUBNET = F.subnet_id("vnet-app", "web")
ASG_WEB = F.rid("Microsoft.Network/applicationSecurityGroups", "asg-web")
ASG_DB = F.rid("Microsoft.Network/applicationSecurityGroups", "asg-db")
LISTKEYS = "c0ffee00-0000-4000-8000-00000000d001"
RUNCMD = "c0ffee00-0000-4000-8000-00000000d002"
UNKNOWN = "deadbeef-0000-4000-8000-00000000d0ff"


# ── builders ─────────────────────────────────────────────────────────────────
def _rule(name, priority, *, port="22", source="*", access="Allow", dest=None,
          dest_asgs=(), protocol="Tcp"):
    r = F.rule(name, port=port, source=source, access=access, protocol=protocol)
    r["properties"]["priority"] = priority
    if dest is not None:
        r["properties"]["destinationAddressPrefix"] = dest
    if dest_asgs:
        r["properties"]["destinationApplicationSecurityGroups"] = [{"id": a} for a in dest_asgs]
    return r


def _nic(name="nic-web", vm="vm-web", *, pip="pip-std", nsg="nsg-x", private="10.0.1.4",
         asgs=(), subnet=SUBNET, **cfg_extra):
    cfg = {"subnet": {"id": subnet}, "privateIPAddress": private,
           "applicationSecurityGroups": [{"id": a} for a in asgs], **cfg_extra}
    if pip:
        cfg["publicIPAddress"] = {"id": F.rid(F.PIP_T, pip)}
    props = {"ipConfigurations": [{"name": "ipconfig1", "properties": cfg}],
             "virtualMachine": {"id": F.rid(F.VM_T, vm)}}
    if nsg:
        props["networkSecurityGroup"] = {"id": F.rid(F.NSG_T, nsg)}
    return F._row(F.NIC_T, name, properties=props)


def _estate(*, rules=None, nic=None, roles=(F.OWNER,), extra_vms=(), extra_nics=(),
            assignments=None, defs=(), pips=None, **families):
    """vm-web behind nic-web, whose own NSG (nsg-x) admits SSH from the internet unless
    ``rules`` says otherwise."""
    rules = [_rule("ssh", 100)] if rules is None else rules
    e = F.exposed_estate()
    e["vm"] = [F.vm("vm-web", nics=["nic-web"], principal="pid-web"), *extra_vms]
    e["nic"] = [nic or _nic(), *extra_nics]
    e["nsg"] = list(e["nsg"]) + [F.nsg("nsg-x", *rules)]
    e["role_assignments"] = assignments if assignments is not None else [
        F.role_assignment("pid-web", r, name=f"a{i}") for i, r in enumerate(roles)]
    e["role_definitions"] = list(defs)
    if pips is not None:
        e["public_ip"] = pips
    e.update(families)
    return e


def _analyze(estate, directory=None, **rg):
    return G.analyze(I.collect(F.FakeResourceGraph(estate, **rg), F.SCOPE), directory)


def _status(a, check):
    return [r[0] for r in a.rows if r[1] == check]


def _directory(estate):
    return Dir.collect(F.FakeGraph(estate), F.TENANT)


# ── exposure ─────────────────────────────────────────────────────────────────
def test_a_deny_aimed_at_another_asg_does_not_block_this_nic():
    """Exposure D1 (FN): NSG rule destinations were never read, so a Deny for another
    tier's application security group blocked every interface the NSG covers."""
    a = _analyze(_estate(rules=[_rule("deny-db", 100, port="*", access="Deny",
                                      dest_asgs=[ASG_DB]),
                                _rule("ssh", 200)], nic=_nic(asgs=[ASG_WEB])))
    assert _status(a, "AZ-PATH-01") == ["FAIL"]
    # ...and the same Deny does block the interface that IS in that group.
    a = _analyze(_estate(rules=[_rule("deny-db", 100, port="*", access="Deny",
                                      dest_asgs=[ASG_DB]),
                                _rule("ssh", 200)], nic=_nic(asgs=[ASG_DB])))
    assert _status(a, "AZ-PATH-01") == ["PASS"]


@pytest.mark.parametrize("rule, nic_kw", [
    (dict(dest="10.0.1.10/32"), dict(private="10.0.1.5")),
    (dict(dest_asgs=[ASG_WEB]), dict(asgs=[ASG_DB])),
    (dict(dest="20.30.40.50"), dict(private="10.0.1.4")),     # a public IP never matches
])
def test_an_allow_aimed_at_another_destination_does_not_expose_this_nic(rule, nic_kw):
    """Exposure D1 (FP): an Allow for another address or ASG opened every interface."""
    a = _analyze(_estate(rules=[_rule("ssh", 100, **rule)], nic=_nic(**nic_kw)))
    assert _status(a, "AZ-PATH-01") == ["PASS"]


def test_a_destination_service_tag_is_undetermined_not_clean():
    a = _analyze(_estate(rules=[_rule("ssh", 100, dest="Storage")]))
    assert _status(a, "AZ-PATH-01") == ["WARN"]


@pytest.mark.parametrize("roles, want", [((F.OWNER,), ["WARN"]), ((F.READER,), ["PASS"])])
def test_a_vm_behind_a_load_balancer_is_undetermined_where_it_matters(roles, want):
    """Exposure D2: a NIC in a load balancer's backend pool, with no public IP of its
    own, was decided "no public IP" (CLOSED) although the frontend is not read. It is a
    WARN when the VM's identity would make a path, and nothing when it would not."""
    nic = _nic(pip=None, loadBalancerBackendAddressPools=[{"id": "/lb/pool"}])
    a = _analyze(_estate(rules=[_rule("ssh", 100)], nic=nic, roles=roles))
    assert _status(a, "AZ-PATH-01") == want


@pytest.mark.parametrize("rules, want", [
    ([_rule("deny-all", 100, port="*", access="Deny"), _rule("ssh", 4000)], "PASS"),
    ([_rule("deny-db", 100, port="*", access="Deny", dest_asgs=[ASG_DB]),
      _rule("ssh", 200)], "FAIL"),
])
def test_nsg_01_follows_priority_and_a_scoped_deny_does_not_shadow(rules, want):
    """Exposure D3: AZ-NSG-01 judged each Allow alone, ignoring a higher-priority Deny."""
    rec = I.normalize(I.Snapshot(scope_uid=F.SCOPE,
                                 rows={"nsg": [F.nsg("n", *rules)]}))["nsg"][0]
    assert Chk.CHECKS["AZ-NSG-01"][1](rec)[0] == want


def test_an_ipv6_source_does_not_expose_an_ipv4_address():
    """Exposure D4 (FP): ``::/0`` was read as the whole internet for an IPv4 address."""
    a = _analyze(_estate(rules=[_rule("v6", 100, source="::/0")]))
    assert _status(a, "AZ-PATH-01") == ["PASS"]


def test_an_ipv4_deny_does_not_block_an_ipv6_address():
    """Exposure D4 (FN): a ``0.0.0.0/0`` Deny was read as blocking IPv6 too."""
    pip = F.public_ip("pip-std", "Standard")
    pip["properties"] = {"publicIPAddressVersion": "IPv6"}
    a = _analyze(_estate(rules=[_rule("deny-v4", 100, source="0.0.0.0/0", access="Deny"),
                                _rule("ssh", 200)], nic=_nic(private="fd00::4"),
                         pips=[pip]))
    assert _status(a, "AZ-PATH-01") == ["FAIL"]


@pytest.mark.parametrize("cid, row", [
    ("AZ-STG-05", F.storage("s", publicNetworkAccess="SecuredByPerimeter",
                            networkAcls={"defaultAction": "Allow"})),
    ("AZ-KV-03", F.vault("v", publicNetworkAccess="SecuredByPerimeter")),
    ("AZ-AI-01", F.ai_account("a", publicNetworkAccess="SecuredByPerimeter",
                              networkAcls={"defaultAction": "Allow"})),
])
def test_a_network_security_perimeter_is_undetermined_not_every_network(cid, row):
    """Exposure D5: SecuredByPerimeter fell through to networkAcls and FAILed as "accepts
    connections from every network"; an enforced perimeter denies public traffic."""
    query, check = Chk.CHECKS[cid]
    rec = I.normalize(I.Snapshot(scope_uid=F.SCOPE, rows={query: [row]}))[query][0]
    assert check(rec)[0] == "WARN"


def _store_snap(account, containers):
    snap = I.collect(F.FakeResourceGraph({"storage": [account]}), F.SCOPE)
    fake = F.FakeBlobContainers(containers)
    P.collect_blob_containers(fake, snap)
    return snap, fake


def test_a_static_website_on_classified_data_is_found_even_where_anonymous_access_is_off():
    """Exposure D6: $web is served anonymously by the static-website endpoint whatever
    allowBlobPublicAccess says, so a classified account closed only by that setting is
    listed, and its $web container is a WARN on both checks rather than a PASS."""
    acct = F.storage("secret", tags={"DataClassification": "Confidential"},
                     allowBlobPublicAccess=False, networkAcls={"defaultAction": "Allow"})
    snap, fake = _store_snap(acct, {"secret": [F.container("secret", "$web", "None"),
                                               F.container("secret", "internal", "None")]})
    assert [c[2] for c in fake.calls] == ["secret"]
    a = G.analyze(snap)
    for check in ("AZ-STG-06", "AZ-PATH-08"):
        (row,) = [r for r in a.rows if r[1] == check]
        assert row[0] == "WARN" and row[2].endswith("/$web") and "static website" in row[3]


def test_an_unlisted_account_is_named_in_the_pass_for_its_possible_static_website():
    acct = F.storage("plain", allowBlobPublicAccess=False, networkAcls={"defaultAction": "Allow"})
    snap, fake = _store_snap(acct, {})
    (row,) = [r for r in G.analyze(snap).rows if r[1] == "AZ-STG-06"]
    assert fake.calls == [] and row[0] == "PASS" and "static website" in row[3]


def test_an_unreported_public_ip_sku_with_no_nsg_is_undetermined():
    """Exposure D7 / coverage D7: a missing SKU was read as Standard, which admits
    nothing; an unspecified SKU has historically meant Basic, which admits everything."""
    a = _analyze(_estate(nic=_nic(nsg=None), pips=[F.public_ip("pip-std", "")]))
    assert _status(a, "AZ-PATH-01") == ["WARN"]


@pytest.mark.parametrize("spec, family, want", [
    ("10.0.0.0/0", None, True), ("0::/0", 6, True), ("10.0.0.0/8", None, False),
    ("::/0", 4, False), ("0.0.0.0/0", 6, False), ("Internet", 6, True), ("*", 4, True),
])
def test_a_slash_zero_is_the_internet_however_written_and_only_for_its_family(spec, family, want):
    """Exposure D8: ``10.0.0.0/0`` covers everything but was not recognised."""
    assert G.internet_source(spec, family) is want


def test_aks_authorized_ranges_of_the_whole_internet_are_no_restriction():
    """Exposure D10: a non-empty authorizedIPRanges PASSed even when it was 0.0.0.0/0."""
    rec = I.normalize(I.Snapshot(scope_uid=F.SCOPE, rows={"aks": [F.aks(
        "k", apiServerAccessProfile={"authorizedIPRanges": ["0.0.0.0/0"]})]}))["aks"][0]
    assert Chk.CHECKS["AZ-AKS-02"][1](rec)[0] == "FAIL"


# ── access and identity paths ────────────────────────────────────────────────
def _undetermined(roles=(), defs=(), **families):
    """vm-web, whose subnet's virtual network is not in the snapshot."""
    return _estate(nic=_nic(subnet=F.subnet_id("vnet-elsewhere", "web")), roles=roles,
                   defs=defs, **families)


def test_an_undetermined_vm_is_a_question_for_every_path_it_would_make():
    """Access D2 / coverage D1: a VM whose exposure could not be determined was only
    AZ-PATH-01's WARN; #2, #4 and #7 PASSed although its identity reaches their targets."""
    defs = [F.role_definition(LISTKEYS, "Keys", ["Microsoft.Storage/storageAccounts/listKeys/action"]),
            F.role_definition(RUNCMD, "Run", ["Microsoft.Compute/virtualMachines/runCommand/action"])]
    e = _undetermined(defs=defs, storage=[F.storage("crown")], keyvault=[])
    e["vm"].append(F.vm("vm-target", nics=["nic-target"], principal="pid-target"))
    e["nic"].append(F.nic("nic-target", vm_name="vm-target", subnet=F.subnet_id("vnet-app", "data")))
    e["role_assignments"] = [F.role_assignment("pid-web", LISTKEYS, name="a"),
                             F.role_assignment("pid-web", RUNCMD, F.rid(F.VM_T, "vm-target"), name="b"),
                             F.role_assignment("pid-target", F.OWNER, name="c")]
    a = _analyze(e)
    assert _status(a, "AZ-PATH-02") == ["WARN"] and _status(a, "AZ-PATH-07") == ["WARN"]


def test_an_undetermined_vm_whose_identity_reaches_nothing_is_not_a_warn():
    a = _analyze(_undetermined(roles=(F.READER,)))
    assert _status(a, "AZ-PATH-01") == ["PASS"]


def test_an_undetermined_vm_carrying_a_graph_privileged_identity_is_a_warn_for_3():
    d = F.entra_estate()
    d["service_principals"] = [F.service_principal("pid-web", "appid-mi", "web-mi",
                                                   kind="ManagedIdentity")]
    d[Dir.GRANTS] = [F.grant("pid-web")]
    a = _analyze(_undetermined(), _directory(d))
    (row,) = [r for r in a.rows if r[1] == "AZ-PATH-03" and r[2].endswith("pid-web")]
    assert row[0] == "WARN" and "could not be determined" in row[3]


def test_a_graph_permission_does_not_hide_a_direct_owner_path():
    """Access D3: the Owner edge and the Graph edge are one (src, dst, kind) edge, and
    labelling it "graph" filed the Owner route under #3 alone: AZ-PATH-01 passed."""
    d = F.entra_estate()
    d["service_principals"] = [F.service_principal("pid-web", "appid-mi", "web-mi",
                                                   kind="ManagedIdentity")]
    d[Dir.GRANTS] = [F.grant("pid-web")]
    a = _analyze(_estate(), _directory(d))
    assert "FAIL" in _status(a, "AZ-PATH-01") and "FAIL" in _status(a, "AZ-PATH-03")


def _group_ra(gid="grp-ops", role=F.OWNER):
    ra = F.role_assignment(gid, role, name=f"g-{gid}")
    ra["properties"]["principalType"] = "Group"
    return ra


def test_a_role_held_through_a_group_whose_members_were_not_read_is_named_in_the_pass():
    """Access D4: an Owner assignment to a group whose members were not read (a scan
    below the connection's root reads no directory) cannot be followed; the PASS says so."""
    a = _analyze(_estate(assignments=[_group_ra()]))
    (row,) = [r for r in a.rows if r[1] == "AZ-PATH-01"]
    assert row[0] == "PASS" and "1 role assignment(s) to groups were not followed" in row[3]


@pytest.mark.parametrize("member", [
    F.owner("pid-web", odata="servicePrincipal", name="web-mi"),
])
def test_a_role_held_through_a_group_is_followed_to_its_members(member):
    """With GroupMember.Read.All the group's transitive members are read, and Azure
    applies the group's role to each: vm-web's identity is Owner through grp-ops."""
    d = F.good_entra_estate()
    d[Dir.GROUP_MEMBERS] = {"group:grp-ops": [member]}
    a = _analyze(_estate(assignments=[_group_ra()]), _directory_with(d, ["grp-ops"]))
    assert _status(a, "AZ-PATH-01") == ["FAIL"]


def test_a_group_whose_members_could_not_be_read_stays_unfollowed_and_named():
    d = F.good_entra_estate()
    a = _analyze(_estate(assignments=[_group_ra()]),
                 _directory_with(d, ["grp-ops"], deny={Dir.GROUP_MEMBERS}))
    (row,) = [r for r in a.rows if r[1] == "AZ-PATH-01"]
    assert row[0] == "PASS" and "groups were not followed" in row[3]


def _directory_with(estate, groups, **mode):
    return Dir.collect(F.FakeGraph(estate, **mode), F.TENANT, groups=groups)


def test_an_owner_who_may_be_admin_through_a_group_is_a_question_not_a_route():
    """Access D4 (FP): an owner who holds Global Administrator through a role-assignable
    group was called "not a tenant administrator"."""
    d = F.entra_estate()
    d["applications"][0]["passwordCredentials"] = []
    d[Dir.APP_FICS] = {"app-1": []}
    d["role_assignments"].append(F._ga("grp-admins", odata="group", name="Admins"))
    a = _analyze(_estate(roles=()), Dir.collect(F.FakeGraph(d, deny={Dir.GROUP_MEMBERS}),
                                                F.TENANT))
    (row,) = [r for r in a.rows if r[1] == "AZ-PATH-03"]
    assert row[0] == "WARN" and "their members are not read" in row[3]
    # Read, the group shows the owner IS an administrator, so owning gives nothing new.
    d[Dir.GROUP_MEMBERS] = {"group:grp-admins": [F.owner("dev-1", "dev@contoso.com")]}
    a = _analyze(_estate(roles=()), _directory(d))
    assert _status(a, "AZ-PATH-03") == ["PASS"]


def _mi_estate(fics, roles=(F.OWNER,)):
    e = _estate(roles=(), managed_identity=[F.managed_identity("mi-ci", principal="pid-ci")])
    e["role_assignments"] = [F.role_assignment("pid-ci", r, name=f"m{i}")
                             for i, r in enumerate(roles)]
    snap = I.collect(F.FakeResourceGraph(e), F.SCOPE)
    I.collect_federated_credentials(F.FakeFederatedCredentials({"mi-ci": fics}), snap)
    return snap


@pytest.mark.parametrize("audience", ["api://AzureADTokenExchangeUSGov",
                                      "api://AzureADTokenExchangeChina", "api://custom"])
def test_a_pull_request_trust_on_any_audience_is_path_6(audience):
    """Access D5: only the commercial token-exchange audience counted, so a US Government
    or China tenant's (or a custom audience's) pull_request trust PASSed."""
    snap = _mi_estate([F.fic("pr", F.GITHUB, "repo:o/r:pull_request", audiences=[audience])])
    a = G.analyze(snap, _directory(F.good_entra_estate()))
    assert _status(a, "AZ-PATH-06") == ["FAIL"]


@pytest.mark.parametrize("role, want", [(G.CONTRIBUTOR, "FAIL"), (F.READER, "PASS")])
def test_contributor_takes_over_a_user_assigned_identity_that_is_owner(role, want):
    """Access D6: Contributor can write a federated credential onto any user-assigned
    identity in scope and mint its token; that route to Owner was not modelled."""
    e = _estate(roles=(role,), managed_identity=[F.managed_identity("mi-deploy",
                                                                    principal="pid-deploy")])
    e["role_assignments"].append(F.role_assignment("pid-deploy", F.OWNER, name="d"))
    assert _status(_analyze(e), "AZ-PATH-01") == [want]


def test_another_identitys_known_grant_does_not_erase_an_exposed_identitys_unknown_one():
    """Access D7: "decided" was pooled across identities, so an unexposed identity's known
    listKeys cleared the exposed identity's unreadable role, and #2 PASSed."""
    defs = [F.role_definition(LISTKEYS, "Keys", ["Microsoft.Storage/storageAccounts/listKeys/action"])]
    e = _estate(defs=defs, storage=[F.storage("crown")],
                assignments=[F.role_assignment("pid-web", UNKNOWN, name="a"),
                             F.role_assignment("pid-internal", LISTKEYS, name="b")],
                extra_vms=[F.vm("vm-internal", nics=["nic-internal"], principal="pid-internal")],
                extra_nics=[F.nic("nic-internal", vm_name="vm-internal",
                                  subnet=F.subnet_id("vnet-app", "data"))])
    assert _status(_analyze(e), "AZ-PATH-02") == ["WARN"]


def test_an_unexposed_identitys_unknown_role_raises_no_warn():
    e = _estate(storage=[F.storage("crown")],
                assignments=[F.role_assignment("pid-internal", UNKNOWN, name="b")],
                extra_vms=[F.vm("vm-internal", nics=["nic-internal"], principal="pid-internal")],
                extra_nics=[F.nic("nic-internal", vm_name="vm-internal",
                                  subnet=F.subnet_id("vnet-app", "data"))])
    a = _analyze(e)
    assert _status(a, "AZ-PATH-02") == ["PASS"] and _status(a, "AZ-PATH-01") == ["PASS"]


def test_role_assignment_schedules_are_an_escalating_permission():
    """Access D8: RoleAssignmentSchedule.ReadWrite.Directory (an adminAssign request at
    "/" assigns any role) was not counted, so AZ-ENT-08 and AZ-PATH-03 PASSed."""
    d = F.entra_estate()
    d["graph_sp"][0]["appRoles"] = list(d["graph_sp"][0]["appRoles"]) + [
        {"id": "role-ras", "value": "RoleAssignmentSchedule.ReadWrite.Directory"}]
    d[Dir.GRANTS] = [F.grant("sp-ci", "role-ras", name="ci-deployer")]
    rows, _ne, _den = E.evaluate(_directory(d))
    assert ("FAIL", "AZ-ENT-08") in {(r[0], r[1]) for r in rows}


def test_an_unannotated_service_account_that_projects_an_exchange_token_is_joined():
    """Access D9: only annotated service accounts were joinable, so a pod projecting an
    api://AzureADTokenExchange token by hand reached its Owner identity unseen."""
    objects = {"clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
               "serviceaccounts": [K.sa("wi", "app")],
               "pods": [K.pod("p", "app", sa="wi", volumes=[K.projected_token()])]}
    cluster = k8s_kiem.analyze(S.Collection(items=objects),
                               S.ClusterInfo(uid=K.UID, version="v1.30", distro="generic"),
                               "https://oidc.example.invalid/c")
    snap = _mi_estate([F.fic("k8s", "https://oidc.example.invalid/c",
                             "system:serviceaccount:app:wi")])
    res = J.analyze({F.SCOPE: G.analyze(snap).graph.to_dict(),
                     f"k8s.cluster.{K.UID}": cluster.graph.to_dict()})
    assert len(res.wi_edges) == 1 and len(res.paths) == 1


@pytest.mark.parametrize("check, action, family", [
    ("AZ-PATH-02", "Microsoft.Storage/storageAccounts/regenerateKey/action", "storage"),
    ("AZ-PATH-04", "Microsoft.KeyVault/vaults/accessPolicies/write", "keyvault"),
])
def test_the_other_actions_that_reach_the_data_are_paths(check, action, family):
    """Access D11: regenerateKey returns the keys, and accessPolicies/write is what
    `az keyvault set-policy` calls; neither was counted."""
    role = "c0ffee00-0000-4000-8000-00000000d003"
    e = _estate(defs=[F.role_definition(role, "One action", [action])],
                assignments=[F.role_assignment("pid-web", role)],
                storage=[F.storage("crown")], keyvault=[F.vault("crown")])
    assert _status(_analyze(e), check) == ["FAIL"]


def test_a_custom_role_that_can_rewrite_role_definitions_is_a_conditioned_admin_route():
    role = "c0ffee00-0000-4000-8000-00000000d004"
    e = _estate(defs=[F.role_definition(role, "Definer",
                                        ["Microsoft.Authorization/roleDefinitions/write"])],
                assignments=[F.role_assignment("pid-web", role)])
    (row,) = [r for r in _analyze(e).rows if r[1] == "AZ-PATH-01"]
    assert row[0] == "FAIL" and "condition" in row[3]


def test_a_federated_credential_whose_rule_was_not_reported_is_a_warn():
    """Access D12 / coverage D9: a credential with an issuer but neither subject nor
    expression (a flexible credential read at an API version that drops the expression)
    was ignored, so #6 PASSed on an Owner identity."""
    snap = _mi_estate([F.fic("flex", F.GITHUB, None)])
    a = G.analyze(snap, _directory(F.good_entra_estate()))
    (row,) = [r for r in a.rows if r[1] == "AZ-PATH-06"]
    assert row[0] == "WARN" and "not reported" in row[3]


# ── never false-clean ────────────────────────────────────────────────────────
def test_a_management_group_that_sees_no_subscription_is_blind_not_empty():
    """Coverage D2: with zero visible subscriptions every family read "No X in scope",
    coverage was complete, and the connection was marked healthy."""
    scan = Chk.evaluate(I.collect(F.FakeResourceGraph(F.exposed_estate(), subscriptions=()),
                                  "azure.mg.contoso-prod"))
    assert not scan._coverage.complete
    assert all(r.status == "INFO" and "NOT EVALUATED" in r.message for r in scan.results
               if r.check_id.startswith("AZ-STG-0"))


def test_a_management_group_scans_caveat_reaches_the_stored_payload():
    from hub.cnapp_service import serialize_scanner
    out = serialize_scanner(Chk.evaluate(I.collect(F.FakeResourceGraph({}),
                                                   "azure.mg.contoso-prod")))
    assert any("subscription(s) this identity can see" in c for c in out["caveats"])


@pytest.mark.parametrize("over", [
    {"conditions": {"signInRiskLevels": ["high", "medium"]}},
    {"conditions": {"locations": {"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]}}},
    {"conditions": {"clientAppTypes": ["exchangeActiveSync", "other"]}},
    {"grantControls": {"operator": "OR", "builtInControls": ["mfa", "compliantDevice"]}},
])
def test_a_conditional_mfa_policy_is_not_mfa_for_every_user(over):
    """Coverage D3: any enabled all-users policy with mfa PASSed AZ-ENT-01, however
    narrowly its conditions applied it."""
    d = F.entra_estate()
    p = {"displayName": "mfa", "state": "enabled",
         "conditions": {"users": {"includeUsers": ["All"]},
                        "applications": {"includeApplications": ["All"]}},
         "grantControls": {"builtInControls": ["mfa"]}}
    for k, v in over.items():
        p[k] = {**p[k], **v} if isinstance(v, dict) else v
    d["conditional_access"] = [p]
    rows, _ne, _den = E.evaluate(_directory(d))
    assert [r[0] for r in rows if r[1] == "AZ-ENT-01"] == ["FAIL"]


def test_an_unconditional_mfa_policy_still_passes():
    d = F.entra_estate()
    d["conditional_access"] = [{"displayName": "mfa", "state": "enabled", "conditions": {
        "users": {"includeUsers": ["All"], "excludeUsers": ["break-glass"]},
        "applications": {"includeApplications": ["All"]}},
        "grantControls": {"builtInControls": ["mfa"]}}]
    rows, _ne, _den = E.evaluate(_directory(d))
    assert [r[0] for r in rows if r[1] == "AZ-ENT-01"] == ["PASS"]


def test_a_cross_cloud_input_scopes_gap_reaches_the_cross_cloud_view():
    """Coverage D4 is pinned end to end in tests/test_cross_cloud_paths.py."""
    import test_cross_cloud_paths as X
    assert hasattr(X, "test_a_joined_scope_that_could_not_be_read_makes_the_view_incomplete")


def test_path_6_is_not_evaluated_when_the_graph_grants_it_travels_on_are_unread():
    """Coverage D5: #6 can reach Owner through #3's Graph edge, drawn from the grants, but
    a refused grants read left #6 PASSing."""
    d = F.entra_estate()
    d["role_assignments"] = d["role_assignments"][:2]
    a = _analyze(_estate(roles=()), Dir.collect(F.FakeGraph(d, deny={Dir.GRANTS}), F.TENANT))
    assert _status(a, "AZ-PATH-06") == ["INFO"] and "AZ-PATH-06" in a.not_evaluated


def test_global_administrator_held_by_a_group_is_a_question_for_both_checks():
    """Coverage D6: a group counted as one holder and as "a member user or a group"."""
    d = F.good_entra_estate()
    d["role_assignments"].append(F._ga("grp-admins", odata="group", name="Admins"))
    rows, _ne, _den = E.evaluate(Dir.collect(F.FakeGraph(d, deny={Dir.GROUP_MEMBERS}),
                                             F.TENANT))
    by = {r[1]: r[0] for r in rows if r[1] in ("AZ-ENT-02", "AZ-ENT-03")}
    assert by == {"AZ-ENT-02": "WARN", "AZ-ENT-03": "WARN"}


def test_global_administrator_held_by_a_group_is_judged_by_its_members():
    """Read, a group holding Global Administrator counts each member, and a service
    principal or guest among them is AZ-ENT-03's FAIL."""
    d = F.good_entra_estate()
    d["role_assignments"].append(F._ga("grp-admins", odata="group", name="Admins"))
    d[Dir.GROUP_MEMBERS] = {"group:grp-admins": [
        F.owner(f"u{i}", f"u{i}@contoso.com") for i in range(3)] + [
        F.owner("sp-x", odata="servicePrincipal", name="deployer")]}
    rows, _ne, _den = E.evaluate(_directory(d))
    by = {(r[1], r[0]) for r in rows if r[1] in ("AZ-ENT-02", "AZ-ENT-03")}
    assert ("AZ-ENT-02", "FAIL") in by                    # 2 direct + 4 members = 6
    (fail,) = [r for r in rows if r[1] == "AZ-ENT-03" and r[0] == "FAIL"]
    assert "deployer" in fail[3] and "through group Admins" in fail[3]


def test_unreported_entra_properties_are_warns_not_passes():
    """Coverage D8: a Global Administrator assignment with no principal, and an
    administrator whose MFA registration was not reported, both PASSed."""
    d = F.good_entra_estate()
    d["role_assignments"].append({"id": "ra-x", "principalId": "x", "directoryScopeId": "/",
                                  "roleDefinitionId": Dir.GLOBAL_ADMIN})
    d["registration"] = [{"id": "u", "userPrincipalName": "a@c.com", "isAdmin": True}]
    rows, _ne, _den = E.evaluate(_directory(d))
    assert ("WARN", "AZ-ENT-03") in {(r[0], r[1]) for r in rows}
    assert ("WARN", "AZ-ENT-09") in {(r[0], r[1]) for r in rows}


def test_wi_01_is_not_evaluated_when_the_federated_credentials_were_never_read():
    """Coverage D10: with identities listed but their credentials never collected,
    AZ-WI-01 PASSed "no identity federates"."""
    snap = I.collect(F.FakeResourceGraph({"managed_identity": [
        F.managed_identity("mi", principal="p")]}), F.SCOPE)
    a = G.analyze(snap)
    assert _status(a, "AZ-WI-01") == ["INFO"] and "AZ-WI-01" in a.not_evaluated


def test_validation_reads_the_directory_too():
    """Coverage D11: validation looked only at Resource Graph, so a connection whose
    Graph consent was missing was marked healthy and failed at its first scan."""
    from providers import azure_plugin
    session = azure_plugin.AzureSession("public", F.SCOPE, F.FakeResourceGraph({}),
                                        directory=F.FakeGraph({}, deny_all=True),
                                        tenant_id=F.TENANT)
    out = azure_plugin.PROVIDER.probe(session)
    assert out["healthy"] is False and "Microsoft Graph refused" in out["detail"]
