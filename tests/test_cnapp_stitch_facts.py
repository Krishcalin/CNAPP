"""The facts the cross-cloud stitcher reads, checked against the scans that write them.

tests/test_cnapp_stitch.py builds its graphs by hand, so on its own it would pass even if no
real scan ever wrote the props the stitcher reads: the fixtures and the reader were written
by the same hand. These run the REAL graph builders (the AWS identity graph, the Azure
access graph, the Google Cloud access graph over the GA-gate estates) and check that each
states what the stitcher needs, in the shape it reads, and then stitch them.

Also pinned: the AWS facts are OPT-IN. Without ``--federation-facts`` an AWS graph carries
no ``federated_trusts`` prop at all, which is what keeps tests/test_aws_golden_parity.py
byte-identical until contract v2 (docs/MULTICLOUD_ROADMAP.md, decision #7).
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as A                                                   # noqa: E402
import _synthetic_gcp as SG                                               # noqa: E402
from engine import azure_directory as Dir                                 # noqa: E402
from engine import azure_graph, azure_inventory as I                      # noqa: E402
from engine import aws_live_scanner as als, cnapp_stitch as X             # noqa: E402
from engine.aws_graph import SecurityGraph                                # noqa: E402
from engine.cnapp_provider import ScanRequest                             # noqa: E402
from test_cnapp_phase1 import ACCT, make_scanner, principal, stmt         # noqa: E402

GITHUB = "token.actions.githubusercontent.com"
OIDC = f"arn:aws:iam::{ACCT}:oidc-provider/"


# ── AWS: opt-in, and in the stitcher's shape ─────────────────────────────────
def _trust(federated, condition=None):
    return als.parse_trust_policy({"Statement": [{
        "Effect": "Allow", "Principal": {"Federated": federated},
        "Action": "sts:AssumeRoleWithWebIdentity", "Condition": condition or {}}]})


def _aws_principals():
    admin = [stmt("Allow", "*", "*")]
    return [
        principal("role", "ci-pinned", admin, trust=_trust(OIDC + GITHUB, {"StringEquals": {
            GITHUB + ":sub": "repo:acme/app:ref:refs/heads/main",
            GITHUB + ":aud": "sts.amazonaws.com"}})),
        principal("role", "ci-open", admin, trust=_trust(OIDC + GITHUB, {"StringEquals": {
            GITHUB + ":aud": "sts.amazonaws.com"}})),
        principal("role", "from-entra", admin, trust=_trust(
            f"{OIDC}sts.windows.net/{A.TENANT}/",
            {"StringEquals": {f"sts.windows.net/{A.TENANT}/:sub": "pid-mi"}})),
        principal("role", "plain", admin, trust=als.parse_trust_policy({"Statement": [{
            "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole"}]})),
    ]


def _aws_graph(*, facts: bool) -> SecurityGraph:
    sc = make_scanner()
    sc.federation_facts = facts
    return sc._build_identity_graph(_aws_principals())


def _role(name):
    return f"arn:aws:iam::{ACCT}:role/{name}"


def test_without_the_flag_an_aws_graph_carries_no_federation_facts():
    g = _aws_graph(facts=False)
    assert all("federated_trusts" not in n["props"] for n in g.nodes())
    assert "federated_trusts" not in json.dumps(g.to_dict())


def test_the_flag_defaults_to_off_everywhere_it_is_carried():
    """The scanner, the plugin contract and the hub's scan spec: three places, one default."""
    from hub import cnapp_service
    assert make_scanner().federation_facts is False
    assert ScanRequest(scope_uid="x").federation_facts is False
    assert cnapp_service.ScanSpec().federation_facts is False


def test_with_the_flag_each_role_states_its_oidc_trusts_and_a_plain_role_states_none():
    g = _aws_graph(facts=True)
    props = {n["props"]["name"]: n["props"].get("federated_trusts")
             for n in g.nodes("IAMRole")}
    assert props["plain"] == []
    assert props["ci-pinned"] == [{"issuer": GITHUB, "other_conditions": [], "patterns": [],
                                   "subjects": ["repo:acme/app:ref:refs/heads/main"]}]
    assert props["ci-open"] == [{"issuer": GITHUB, "other_conditions": [], "patterns": [],
                                 "subjects": []}]
    assert props["from-entra"][0]["issuer"] == f"entra:{A.TENANT}"
    # users carry none: only a role has a trust policy
    assert all("federated_trusts" not in n["props"] for n in g.nodes("IAMUser"))


def test_the_plugin_passes_the_flag_to_the_scanner(monkeypatch):
    from providers import aws_plugin
    seen = {}

    class _Scanner:
        def __init__(self, **kw):
            seen.update(kw)

        def run(self):
            pass
    monkeypatch.setattr(aws_plugin.als, "AWSLiveScanner", _Scanner)
    aws_plugin.PROVIDER.scan(object(), ScanRequest(scope_uid=ACCT, federation_facts=True))
    assert seen["federation_facts"] is True
    aws_plugin.PROVIDER.scan(object(), ScanRequest(scope_uid=ACCT))
    assert seen["federation_facts"] is False


def test_the_worker_switches_the_flag_on_only_where_the_hub_opted_in():
    import dataclasses
    from hub import cnapp_service

    def spec_for(opted_in):
        spec = cnapp_service.ScanSpec()
        svc = type("Svc", (), {"aws_federation_facts": opted_in})()
        if getattr(svc, "aws_federation_facts", False) and not spec.federation_facts:
            spec = dataclasses.replace(spec, federation_facts=True)
        return spec
    assert spec_for(False).federation_facts is False
    assert spec_for(True).federation_facts is True
    src = open(os.path.join(os.path.dirname(HERE), "hub", "cnapp_worker.py"),
               encoding="utf-8").read()
    assert 'getattr(svc, "aws_federation_facts", False) and not spec.federation_facts' in src


# ── Azure: the tenant and the app registrations' credentials ─────────────────
def _azure_graph():
    e = A.exposed_estate()
    e["managed_identity"] = [A.managed_identity("mi-app", principal="pid-mi")]
    e["role_assignments"] = list(e["role_assignments"]) + [
        A.role_assignment("pid-mi", A.OWNER, name="mi-owner")]
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    I.collect_federated_credentials(A.FakeFederatedCredentials(
        {"mi-app": [A.fic("gh", "https://" + GITHUB, "repo:acme/app:ref:refs/heads/main")]}),
        snap)
    directory = Dir.collect(A.FakeGraph(A.entra_estate()), A.TENANT)
    return azure_graph.build(snap, directory)[0]


def test_every_azure_principal_states_its_tenant():
    g = _azure_graph()
    idents = [n for n in g.nodes()
              if n["kind"] in ("AzureManagedIdentity", "EntraServicePrincipal")]
    assert idents and all(n["props"].get("tenant_id") == A.TENANT for n in idents)
    sources = {s.holder: s for s in X.token_sources(g)}
    mi = sources["ow:azure:principal:pid-mi"]
    assert (mi.issuer, mi.subject) == (f"entra:{A.TENANT}", "pid-mi")


def test_a_managed_identity_states_its_tenant_without_the_directory():
    """A subscription scope reads no directory; the identity's own ARM record names it."""
    e = A.exposed_estate()
    e["managed_identity"] = [A.managed_identity("mi-app", principal="pid-mi")]
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    g = azure_graph.build(snap, None)[0]
    assert g.node("ow:azure:principal:pid-mi")["props"]["tenant_id"] == A.TENANT


def test_an_app_registrations_credentials_are_on_its_service_principal():
    g = _azure_graph()
    with_fics = [n for n in g.nodes("EntraServicePrincipal")
                 if n["props"].get("federated_subjects")]
    assert with_fics, "the failing tenant's ci-deployer has a pull_request credential"
    (t,) = [t for t in X.trusts(g) if t.target == with_fics[0]["id"]]
    assert t.issuer == GITHUB and t.basis == X.BASIS_AZURE and t.subjects[0].startswith("repo:")


# ── Google Cloud: providers, gated edges, unique ids ─────────────────────────
def _gcp_graph():
    return SG.build(0).scan().graph


def test_every_provider_states_its_kind_and_whether_it_is_in_use():
    g = _gcp_graph()
    provs = g.nodes("GcpWorkloadIdentityProvider")
    assert provs
    for n in provs:
        assert n["props"].get("provider_type") == "oidc" and n["props"].get("active") is True
    conditioned = [n for n in provs if n["props"].get("attribute_condition")]
    assert conditioned, "the gate plants providers with an attribute condition"


def test_a_provider_that_admits_nobody_named_draws_a_gated_edge_not_an_entry():
    g = _gcp_graph()
    gated = [(n["id"], e) for n in g.nodes("GcpWorkloadIdentityProvider")
             for e in g.out_edges(n["id"], {"CAN_ASSUME"}) if e["props"].get("gate")]
    assert gated
    entries = {e["dst"] for e in g.out_edges("internet", {"EXPOSED_TO"})}
    for prov, e in gated:
        assert e["props"]["conditioned"] is True and e["props"]["gate"] == "provider"
        assert prov not in entries


def test_every_listed_service_account_states_its_unique_id():
    g = _gcp_graph()
    listed = {str(r["resource"]["data"].get("email")).lower():
              str(r["resource"]["data"].get("uniqueId"))
              for r in SG.build(0).rows["service_accounts"]}
    assert listed
    for email, uid in listed.items():
        assert g.node(f"ow:gcp:sa:{email}")["props"]["unique_id"] == uid


# ── the three together ───────────────────────────────────────────────────────
def test_real_graphs_stitch_one_github_subject_across_three_clouds():
    """The pinned subject AWS and Azure both trust is ONE node reaching both; "any GitHub
    workflow", which the open AWS role and Google's open providers trust, is another, and
    it is the internet's way into both clouds."""
    aws = {ACCT: _aws_graph(facts=True).to_dict()}
    gcp_graph = _gcp_graph()
    was_entries = {e["dst"] for e in gcp_graph.out_edges("internet", {"EXPOSED_TO"})
                   if (gcp_graph.node(e["dst"]) or {}).get("kind")
                   == "GcpWorkloadIdentityProvider"}
    res = X.analyze(aws, {A.SCOPE: _azure_graph().to_dict(),
                          SG.SCOPE: gcp_graph.to_dict()})
    rows = {r["subject"]: r for r in res.subjects if r["issuer"] == GITHUB}
    pinned = rows["repo:acme/app:ref:refs/heads/main"]
    assert pinned["providers"] == ["aws", "azure"] and not pinned["internet_exposed"]
    assert _role("ci-pinned") in pinned["trusted_by"]
    any_ = rows[X.ANY]
    assert any_["internet_exposed"] and any_["providers"] == ["aws", "gcp"]
    assert _role("ci-open") in any_["trusted_by"]
    # Google's open GitHub providers are entered through the shared node now
    assert was_entries and was_entries <= set(any_["trusted_by"])
    still = {e["dst"] for e in res.graph.out_edges("internet", {"EXPOSED_TO"})}
    assert not (was_entries & still)
    assert f"capability:admin:{ACCT}" in any_["reaches_admin"]
    assert any(a.startswith("ow:gcp:admin:") for a in any_["reaches_admin"])
    # the Azure identity the AWS role names exactly
    e = [e for e in res.edges if e.target == _role("from-entra")]
    assert [(x.source, x.conditioned) for x in e] == [("ow:azure:principal:pid-mi", False)]
    # and the paths: every one crosses a provider boundary, through the shared node
    assert res.paths
    node = X.subject_node(GITHUB, X.ANY)
    assert all(node in p.nodes or "ow:azure:principal:pid-mi" in p.nodes for p in res.paths)
    assert res.chokes and res.chokes[0].node_id == node


# ── the hub's default (the owner's delegation of 2026-11-17) ─────────────────
def test_the_hub_records_the_facts_unless_it_is_told_not_to():
    """The cross-cloud view is a hub feature, and without the facts it can only call
    itself incomplete. So the HUB's default is on; the scanner's own default stays off
    (above), which is what keeps every CLI output and the golden harness byte-identical."""
    from hub import cnapp_server
    for raw in (None, "", "1", "true", "yes", "on", "anything-else"):
        assert cnapp_server.federation_facts_enabled(raw) is True, raw
    for raw in ("0", "false", "no", "off", " OFF ", "False"):
        assert cnapp_server.federation_facts_enabled(raw) is False, raw


def test_a_service_built_directly_keeps_the_flag_off():
    """Only the deployed hub (hub/cnapp_server.build_service) turns it on: a service a
    test or a tool constructs asks for it explicitly."""
    import inspect
    from hub import cnapp_service
    sig = inspect.signature(cnapp_service.PlatformService.__init__)
    assert sig.parameters["aws_federation_facts"].default is False


# ── cross-cloud slice 2: the shared identity provider ────────────────────────
from unittest.mock import MagicMock                                       # noqa: E402

STORE = "d-9067000001"
INSTANCE = "arn:aws:sso:::instance/ssoins-1"
PS_ADMIN = INSTANCE.replace("instance", "permissionSet") + "/ps-admin"
GROUP = "5a3c1d2e-0000-4000-8000-00000000aaaa"


def _ic_scanner(*, flag=True, deny=()):
    """A scanner whose sso-admin and identitystore clients answer from a small script.
    ``deny`` names the operations that raise AccessDenied."""
    sc = make_scanner(sections=["IDENTITYCENTER"])
    sc.identity_center = flag
    sc._build_identity_graph([])
    calls = []

    def op(name, answer):
        def call(**kw):
            calls.append(name)
            if name in deny:
                raise Exception("AccessDeniedException")
            return answer
        return call
    sso, ids = MagicMock(), MagicMock()
    sso.list_instances = op("list_instances", {"Instances": [
        {"InstanceArn": INSTANCE, "IdentityStoreId": STORE}]})
    sso.list_permission_sets = op("list_permission_sets", {"PermissionSets": [PS_ADMIN]})
    sso.describe_permission_set = op("describe_permission_set",
                                     {"PermissionSet": {"Name": "Admin"}})
    sso.get_inline_policy_for_permission_set = op("get_inline", {"InlinePolicy": ""})
    sso.list_accounts_for_provisioned_permission_set = op(
        "list_accounts", {"AccountIds": ["111122223333", "444455556666"]})
    sso.list_account_assignments = op("list_assignments", {"AccountAssignments": [
        {"AccountId": "x", "PermissionSetArn": PS_ADMIN, "PrincipalType": "GROUP",
         "PrincipalId": "g-1"},
        {"AccountId": "x", "PermissionSetArn": PS_ADMIN, "PrincipalType": "USER",
         "PrincipalId": "u-9"}]})
    ids.list_groups = op("list_groups", {"Groups": [
        {"GroupId": "g-1", "DisplayName": "cloud-admins",
         "ExternalIds": [{"Issuer": "anything", "Id": GROUP}]},
        {"GroupId": "g-2", "DisplayName": "local-only"}]})
    sc._client = lambda service, region=None: {"sso-admin": sso, "identitystore": ids}[service]
    sc._is_access_denied = lambda e: "AccessDenied" in str(e)
    sc._check_identitycenter()
    return sc, calls


def test_without_the_flag_identity_center_is_read_as_it_always_was():
    sc, calls = _ic_scanner(flag=False)
    assert not sc.graph.nodes("IdentityCenterGroup")
    assert not ({"list_groups", "list_accounts", "list_assignments"} & set(calls))
    assert make_scanner().identity_center is False
    assert ScanRequest(scope_uid="x").identity_center is False


def test_with_the_flag_each_group_states_its_external_ids_and_assignments():
    sc, calls = _ic_scanner()
    nodes = {n["props"]["name"]: n for n in sc.graph.nodes("IdentityCenterGroup")}
    admins = nodes["cloud-admins"]
    # the id carries the scanning account, so two scans of one group cannot collide
    assert admins["id"] == f"identitystore:{STORE}:group:g-1@{ACCT}"
    assert admins["props"]["group_key"] == f"{STORE}:g-1"
    assert admins["props"]["external_ids"] == [GROUP], "the issuer is not carried"
    assert admins["props"]["assignments"] == [
        {"account": "111122223333", "permission_set": "Admin"},
        {"account": "444455556666", "permission_set": "Admin"}]
    assert admins["props"]["assignments_read"] is True
    local = nodes["local-only"]
    assert local["props"]["external_ids"] == [] and local["props"]["assignments"] == []
    assert sc.identity_center_gaps == []
    # no finding is emitted for the collection: SSO-01 is the section's only check
    assert {r.check_id for r in sc.results} <= {"SSO-01"}


def test_a_user_assignment_is_not_carried():
    sc, _ = _ic_scanner()
    assert "u-9" not in str(sc.graph.to_dict())


def test_a_refused_assignment_read_is_a_gap_not_an_empty_assignment_list():
    sc, _ = _ic_scanner(deny=("list_assignments",))
    (admins,) = [n for n in sc.graph.nodes("IdentityCenterGroup")
                 if n["props"]["name"] == "cloud-admins"]
    assert admins["props"]["assignments_read"] is False
    assert any("sso:ListAccountAssignments" in g for g in sc.identity_center_gaps)
    ledger = sc._coverage.to_dict()
    assert "sso:ListAccountAssignments" in str(ledger)
    # recorded under its own key: SSO-01 ran, and is not called "not evaluated"
    assert "SSO-01" not in ledger["not_evaluated"] and "SSO-00" in ledger["not_evaluated"]


def test_refused_groups_leave_no_node_and_say_so():
    sc, _ = _ic_scanner(deny=("list_groups",))
    assert not sc.graph.nodes("IdentityCenterGroup")
    assert any("identitystore:ListGroups" in g for g in sc.identity_center_gaps)


def _azure_group_graph(members):
    e = A.exposed_estate()
    e["vm"] = [A.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    e["nic"] = [A.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                      subnet=A.subnet_id("vnet-app", "web"), nsg_name="nsg-open")]
    ra = A.role_assignment(GROUP, A.OWNER, name="g-owner")
    ra["properties"]["principalType"] = "Group"
    e["role_assignments"] = [ra]
    d = A.good_entra_estate()
    d[Dir.GROUP_MEMBERS] = {f"group:{GROUP}": members}
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    directory = Dir.collect(A.FakeGraph(d), A.TENANT, groups=[GROUP])
    return azure_graph.build(snap, directory)[0]


def test_the_azure_graph_draws_a_group_and_what_it_holds():
    g = _azure_group_graph([A.owner("pid-web", odata="servicePrincipal", name="vm-web"),
                            A.owner("u-alice", odata="user", name="alice")])
    node = g.node(azure_graph.group_node(GROUP))
    assert node["kind"] == "EntraGroup" and node["props"]["principal_id"] == GROUP
    assert node["props"]["tenant_id"] == A.TENANT and node["props"]["members_read"] is True
    assert node["props"]["member_count"] == 2 and node["props"]["user_count"] == 1
    admin = f"ow:azure:admin:{A.SCOPE}"
    assert [e["dst"] for e in g.out_edges(node["id"], {"CAN_PRIVESC_TO"})] == [admin]


def test_a_workload_in_the_group_is_never_drawn_into_it():
    """A managed identity that is a member gets the group's Azure roles itself. It must
    not pass THROUGH the group: Identity Center and workforce pools admit people only, so
    such an edge would send every exposed workload in the group into AWS."""
    g = _azure_group_graph([A.owner("pid-web", odata="servicePrincipal", name="vm-web")])
    group = azure_graph.group_node(GROUP)
    assert not [e for e in g.edges("CAN_ASSUME") if e["dst"] == group]
    # the workload still holds the group's role inside Azure, as it always did
    assert g.out_edges("ow:azure:principal:pid-web", {"CAN_PRIVESC_TO"})


def test_real_graphs_follow_a_group_into_aws_and_no_workload_follows_it():
    sc, _ = _ic_scanner()
    ic = sc.graph.to_dict()
    member = SecurityGraph()
    cap = "capability:admin:111122223333"
    role = ("arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/"
            "AWSReservedSSO_Admin_0123456789abcdef")
    member.add_node(cap, "AdminCapability", account="111122223333")
    member.add_node(role, "IAMRole", name="AWSReservedSSO_Admin_0123456789abcdef",
                    account="111122223333", federated_trusts=[])
    member.add_edge(role, cap, "CAN_PRIVESC_TO", conditioned=False)
    azure = _azure_group_graph([A.owner("pid-web", odata="servicePrincipal", name="vm-web"),
                                A.owner("u-alice", odata="user", name="alice")])
    res = X.analyze({ACCT: ic, "111122223333": member.to_dict()}, {A.SCOPE: azure.to_dict()})
    (row,) = res.groups
    assert row["providers"] == ["aws", "azure"] and cap in row["reaches_admin"]
    assert any("444455556666 is not connected" in b.reason for b in res.boundaries)
    # the exposed VM is in the group, and still reaches nothing in AWS
    assert not any(role in p.nodes for p in res.paths)


# ── the Google leg, through the real builder ─────────────────────────────────
def _gcp_workforce_graph(group_id=GROUP):
    import _fake_gcp as GF
    from engine import gcp_graph as GG, gcp_inventory as GI
    member = ("principalSet://iam.googleapis.com/locations/global/workforcePools/corp/"
              f"group/{group_id}")
    rows = {"projects": [GF.project()],
            "resource_manager_iam": [GF.project_iam(("roles/owner", member))]}
    snap = GI.collect(GF.FakeAssets(rows), GF.SCOPE, clock=lambda: GF.COLLECTED_AT)
    return GG.build(snap, GI.normalize(snap)).graph, GG.workforce_node(member), GF


def test_the_gcp_graph_draws_a_workforce_group_and_what_it_administers():
    g, node, GF = _gcp_workforce_graph()
    n = g.node(node)
    assert n["kind"] == "GcpWorkforceGroup" and n["props"]["group_id"] == GROUP
    assert n["props"]["pool"] == "locations/global/workforcePools/corp"
    admin = f"ow:gcp:admin:{GF.SCOPE}"
    assert admin in [e["dst"] for e in g.out_edges(node, {"CAN_PRIVESC_TO"})]
    # people are not exposed: nothing leads into the group
    assert not [e for e in g.edges() if e["dst"] == node]


@pytest.mark.parametrize("member", [
    "principalSet://iam.googleapis.com/locations/global/workforcePools/corp/*",
    "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/alice",
    "principalSet://iam.googleapis.com/locations/global/workforcePools/corp/attribute.dept/x",
    "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/*",
    "group:admins@example.com",
])
def test_only_a_workforce_group_member_is_a_workforce_group(member):
    from engine import gcp_graph as GG
    assert GG.parse_workforce_group(member) is None


def test_real_graphs_one_group_three_clouds():
    """Azure's real graph (the group, from the directory), AWS's real scanner (Identity
    Center, opt-in) and Google's real graph (the workforce binding): one group, admin in
    all three, and no workload carried along."""
    sc, _ = _ic_scanner()
    member = SecurityGraph()
    cap = "capability:admin:111122223333"
    role = ("arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/"
            "AWSReservedSSO_Admin_0123456789abcdef")
    member.add_node(cap, "AdminCapability", account="111122223333")
    member.add_node(role, "IAMRole", name="AWSReservedSSO_Admin_0123456789abcdef",
                    account="111122223333", federated_trusts=[])
    member.add_edge(role, cap, "CAN_PRIVESC_TO", conditioned=False)
    azure = _azure_group_graph([A.owner("pid-web", odata="servicePrincipal", name="vm-web"),
                                A.owner("u-alice", odata="user", name="alice")])
    gcp, wf, GF = _gcp_workforce_graph()
    res = X.analyze({ACCT: sc.graph.to_dict(), "111122223333": member.to_dict()},
                    {A.SCOPE: azure.to_dict(), GF.SCOPE: gcp.to_dict()})
    (row,) = res.groups
    assert row["providers"] == ["aws", "azure", "gcp"]
    assert {cap, f"ow:azure:admin:{A.SCOPE}", f"ow:gcp:admin:{GF.SCOPE}"} \
        <= set(row["reaches_admin"])
    on_paths = {n for p in res.paths for n in p.nodes}
    assert role not in on_paths and wf not in on_paths, "no workload follows the group"


# ── the second adversarial review (2026-11-18), slice 2 ──────────────────────
def _ga_group_directory(members, *, role=None):
    """The good tenant, plus a group holding a tenant-wide directory role."""
    d = A.good_entra_estate()
    d["role_assignments"] = list(d.get("role_assignments") or []) + [{
        "id": "ra-grp", "principalId": GROUP, "directoryScopeId": "/",
        "roleDefinitionId": role or Dir.GLOBAL_ADMIN,
        "principal": {"@odata.type": "#microsoft.graph.group", "id": GROUP}}]
    d[Dir.GROUP_MEMBERS] = {f"group:{GROUP}": members}
    return d


def test_r2_1_a_group_that_is_global_administrator_reaches_every_subscription():
    """It got a node and no edge, while a service principal with the same reach got one."""
    for role in (Dir.GLOBAL_ADMIN, Dir.PRIVILEGED_ROLE_ADMIN):
        e = A.exposed_estate()
        e["role_assignments"] = []
        snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
        directory = Dir.collect(A.FakeGraph(_ga_group_directory(
            [A.owner("u-alice", odata="user", name="alice")], role=role)), A.TENANT)
        g = azure_graph.build(snap, directory)[0]
        out = g.out_edges(azure_graph.group_node(GROUP), {"CAN_PRIVESC_TO"})
        assert [x["dst"] for x in out] == [f"ow:azure:admin:{A.SCOPE}"], role
        assert out[0]["props"]["capability"] == "directory-role"


def test_r2_2_a_nested_group_holds_what_its_parent_holds():
    parent = "9c9c9c9c-0000-4000-8000-00000000cccc"
    e = A.exposed_estate()
    ra = A.role_assignment(parent, A.OWNER, name="parent-owner")
    ra["properties"]["principalType"] = "Group"
    e["role_assignments"] = [ra]
    d = A.good_entra_estate()
    d[Dir.GROUP_MEMBERS] = {
        f"group:{parent}": [A.owner(GROUP, odata="group", name="child"),
                            A.owner("u-alice", odata="user", name="alice")],
        f"group:{GROUP}": [A.owner("u-alice", odata="user", name="alice")]}
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    directory = Dir.collect(A.FakeGraph(d), A.TENANT, groups=[parent, GROUP])
    g = azure_graph.build(snap, directory)[0]
    admin = f"ow:azure:admin:{A.SCOPE}"
    for gid in (parent, GROUP):
        assert admin in [x["dst"] for x in g.out_edges(azure_graph.group_node(gid),
                                                       {"CAN_PRIVESC_TO"})], gid


def test_r2_3_a_role_that_could_not_be_decided_is_kept_on_the_group_node():
    """Azure threw the ledger away, and the row read as "reaches nothing"."""
    custom = "c0ffee00-0000-4000-8000-00000000e0ff"
    e = A.exposed_estate()
    ra = A.role_assignment(GROUP, custom, name="g-custom")
    ra["properties"]["principalType"] = "Group"
    e["role_assignments"] = [ra]
    e["role_definitions"] = []
    d = A.good_entra_estate()
    d[Dir.GROUP_MEMBERS] = {f"group:{GROUP}": [A.owner("u-a", odata="user", name="a")]}
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    directory = Dir.collect(A.FakeGraph(d), A.TENANT, groups=[GROUP])
    g = azure_graph.build(snap, directory)[0]
    node = g.node(azure_graph.group_node(GROUP))
    assert g.out_edges(node["id"], {"CAN_PRIVESC_TO"}) == []
    assert node["props"].get("undetermined"), "what it reaches is not established"


def test_r2_3_a_workforce_groups_undecided_role_is_kept_on_its_node():
    import _fake_gcp as GF
    from engine import gcp_graph as GG, gcp_inventory as GI
    member = ("principalSet://iam.googleapis.com/locations/global/workforcePools/corp/"
              f"group/{GROUP}")
    rows = {"projects": [GF.project()],
            "resource_manager_iam": [GF.project_iam(("roles/some.unknownRole", member))]}
    snap = GI.collect(GF.FakeAssets(rows), GF.SCOPE, clock=lambda: GF.COLLECTED_AT)
    g = GG.build(snap, GI.normalize(snap)).graph
    assert g.node(GG.workforce_node(member))["props"].get("undetermined")


def test_r2_4_the_scan_stamps_what_it_read_of_identity_center():
    sc, _ = _ic_scanner()
    (inst,) = sc.graph.nodes("IdentityCenterInstance")
    assert inst["props"]["groups_read"] is True and inst["props"]["assignments_read"] is True
    assert inst["props"]["gaps"] == []
    cov = X.identity_center_coverage(sc.graph)
    assert cov == {"read": True, "instances": 1, "gaps": []}
    sc2, _ = _ic_scanner(deny=("list_groups",))
    (inst2,) = sc2.graph.nodes("IdentityCenterInstance")
    assert inst2["props"]["groups_read"] is False and inst2["props"]["gaps"]
    cov2 = X.identity_center_coverage(sc2.graph)
    assert cov2["read"] is False and "access was denied" in cov2["gaps"][0]
    assert X.identity_center_coverage(_aws_graph(facts=True))["read"] is False


def _ic_scanner_raising(op_name, error):
    sc, _ = _ic_scanner(flag=False)
    sso, ids = sc._client("sso-admin"), sc._client("identitystore")

    def boom(**kw):
        raise error
    setattr(ids if op_name == "list_groups" else sso, op_name, boom)
    sc.identity_center = True
    sc.identity_center_gaps = []
    sc._collect_identity_center(sso, [{"InstanceArn": INSTANCE, "IdentityStoreId": STORE}])
    return sc


def test_r2_6_a_throttle_is_a_failed_read_not_a_missing_grant():
    sc = _ic_scanner_raising("list_account_assignments", Exception("ThrottlingException"))
    ledger = sc._coverage.to_dict()
    assert "sso:ListAccountAssignments" not in ledger["missing_actions"]
    assert "SSO-00" not in ledger["not_evaluated"]
    assert any("the read failed" in x for x in sc.identity_center_gaps)
    (grp,) = [n for n in sc.graph.nodes("IdentityCenterGroup")
              if n["props"]["name"] == "cloud-admins"]
    assert grp["props"]["assignments_read"] is False


def test_r2_8_a_listing_cut_off_by_the_page_guard_is_a_gap():
    sc, _ = _ic_scanner(flag=False)
    sso, ids = sc._client("sso-admin"), sc._client("identitystore")
    sso.list_account_assignments = lambda **kw: {"AccountAssignments": [], "NextToken": "more"}
    sc.identity_center = True
    sc.identity_center_gaps = []
    sc._collect_identity_center(sso, [{"InstanceArn": INSTANCE, "IdentityStoreId": STORE}])
    assert any("cut off" in x for x in sc.identity_center_gaps)
    assert all(n["props"]["assignments_read"] is False
               for n in sc.graph.nodes("IdentityCenterGroup"))
