"""Phase 1, Azure slice 5: the access graph and attack path #1 (engine/azure_graph.py).

    internet -> NIC -> VM -> managed identity -> Owner of a subscription

Each question the path asks is pinned on its own: which ports an NSG admits (rules in
priority order), whether a NIC is reachable (public IP, then BOTH NSGs, and the Standard
vs Basic default with none), and whether an identity can make itself Owner (role,
scope and condition). Then the whole path, and the ways it must refuse to read clean.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from engine import azure_checks, azure_graph as G, azure_inventory as I  # noqa: E402

CUSTOM_ADMIN = "c0ffee00-0000-4000-8000-000000000002"      # roleAssignments/write
CUSTOM_DEPLOYER = "c0ffee00-0000-4000-8000-000000000001"   # Microsoft.Compute/* only
CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"


def _estate(**changes):
    e = F.exposed_estate()
    e.update(changes)
    return e


def _analyze(estate=None, scope=F.SCOPE, **mode):
    rg = F.FakeResourceGraph(estate if estate is not None else F.exposed_estate(), **mode)
    return G.analyze(I.collect(rg, scope))


def _paths(analysis):
    return [[n.rsplit("/", 1)[-1].rsplit(":", 1)[-1] for n in p.nodes] for p in analysis.paths]


def _rows(analysis):
    return {(status, resource.rsplit("/", 1)[-1]) for status, _cid, resource, _m in analysis.rows}


# ── which ports an NSG admits from the internet ──────────────────────────────
def _nsg(*rules):
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={"nsg": [F.nsg("n", *rules)]})
    return G.nsg_inbound(I.normalize(snap)["nsg"][0])


def _rule(name, priority, **kw):
    r = F.rule(name, **kw)
    r["properties"]["priority"] = priority
    return r


@pytest.mark.parametrize("rules, want", [
    ([_rule("a", 100, port="22")], {"tcp": [(22, 22)]}),
    ([_rule("a", 100, port="22", protocol="*")], {"tcp": [(22, 22)], "udp": [(22, 22)]}),
    ([_rule("deny", 100, port="20-30", access="Deny"), _rule("a", 200, port="22")], {}),
    ([_rule("a", 100, port="22"), _rule("deny", 200, port="20-30", access="Deny")],
     {"tcp": [(22, 22)]}),
    ([_rule("deny", 100, port="22", access="Deny"), _rule("a", 200, port="20-25")],
     {"tcp": [(20, 21), (23, 25)]}),
    ([_rule("a", 100, port="22", source="203.0.113.0/24")], {}),
    ([_rule("a", 100, port="22", direction="Outbound")], {}),
    ([_rule("a", 100, port="*", source="Internet")], {"tcp": [(0, 65535)]}),
])
def test_an_nsg_admits_what_its_rules_allow_in_priority_order(rules, want):
    assert _nsg(*rules) == want


def test_an_nsg_without_reported_rules_is_unknown():
    row = F.nsg("n")
    row["properties"] = {}
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={"nsg": [row]})
    assert G.nsg_inbound(I.normalize(snap)["nsg"][0]) is None


# ── whether a NIC is reachable ───────────────────────────────────────────────
def _web(**nic_kw):
    kw = dict(vm_name="vm-web", public_ip="pip-std", subnet=F.subnet_id("vnet-app", "web"),
              nsg_name="nsg-open")
    kw.update(nic_kw)
    return _estate(nic=[F.nic("nic-web", **kw),
                        F.nic("nic-internal", vm_name="vm-internal",
                              subnet=F.subnet_id("vnet-app", "data"))])


@pytest.mark.parametrize("estate, reachable", [
    (_web(), True),
    (_web(public_ip=None), False),
    (_web(nsg_name=None), False),                      # Standard IP, no NSG: closed
    (_web(nsg_name=None, public_ip="pip-basic"), True),  # Basic IP, no NSG: open
    (_web(subnet=F.subnet_id("vnet-app", "data")), False),  # subnet nsg-ok admits nothing
])
def test_a_nic_is_reachable_only_through_every_gate(estate, reachable):
    a = _analyze(estate)
    assert bool(a.paths) is reachable


def test_both_nsgs_must_admit_a_port_and_their_ports_intersect():
    wide = F.nsg("nsg-wide", _rule("wide", 100, port="20-3389"))
    narrow = F.nsg("nsg-narrow", _rule("ssh", 100, port="22"))
    e = _estate(nsg=[wide, narrow, *F.exposed_estate()["nsg"]],
                vnet=[F.vnet("vnet-app", web="nsg-narrow", data="nsg-ok"),
                      F.vnet("vnet-spare", spare=None)],
                nic=[F.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                           subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-wide")])
    (row,) = [r for r in _analyze(e).rows if r[0] == "FAIL" and r[1] == "AZ-PATH-01"]
    assert "on tcp/22," in row[3] and "3389" not in row[3]


@pytest.mark.parametrize("estate, why", [
    (_web(nsg_name="nsg-missing"), "exposure could not be determined"),
    (_web(public_ip="pip-missing"), "exposure could not be determined"),
])
def test_a_nic_whose_exposure_cannot_be_determined_is_reported_not_dropped(estate, why):
    a = _analyze(estate)
    assert not a.paths and ("WARN", "vm-web") in _rows(a)
    assert any(why in r[3] for r in a.rows if r[0] == "WARN")


# ── whether an identity can make itself Owner ────────────────────────────────
def _with_roles(*assignments, ancestors=None, **vm_kw):
    vms = [F.vm("vm-web", nics=["nic-web"], **(vm_kw or {"principal": "pid-web"})),
           F.vm("vm-internal", nics=["nic-internal"], principal="pid-internal")]
    e = _estate(vm=vms, role_assignments=list(assignments))
    rg = F.FakeResourceGraph(e)
    if ancestors is not None:
        rg.subscriptions[0]["properties"] = {"managementGroupAncestorsChain": [
            {"name": mg} for mg in ancestors]}
    return G.analyze(I.collect(rg, F.SCOPE))


MG = "/providers/Microsoft.Management/managementGroups/contoso-prod"


@pytest.mark.parametrize("assignments, ancestors, path", [
    ([F.role_assignment("pid-web", F.READER)], None, False),
    ([F.role_assignment("pid-web", CONTRIBUTOR)], None, False),
    ([F.role_assignment("pid-web", CUSTOM_DEPLOYER)], None, False),
    ([F.role_assignment("pid-web", CUSTOM_ADMIN)], None, True),
    ([F.role_assignment("pid-web", F.OWNER, scope=MG)], ["contoso-prod", "tenant-root"], True),
    ([F.role_assignment("pid-web", F.OWNER, scope=MG)], ["contoso-dev"], False),
    ([F.role_assignment("pid-web", F.OWNER, scope="/")], None, True),
    ([F.role_assignment("pid-web", F.OWNER,
                        scope=f"/subscriptions/{F.SUB}/resourceGroups/rg-app")], None, False),
])
def test_an_identity_owns_a_subscription_only_through_a_covering_admin_role(
        assignments, ancestors, path):
    assert bool(_with_roles(*assignments, ancestors=ancestors).paths) is path


def test_a_custom_role_that_grants_everything_but_role_writes_is_not_admin():
    e = _estate(role_definitions=[F.role_definition(
        "c0ffee00-0000-4000-8000-000000000003", "almost-owner", ["*"],
        ["Microsoft.Authorization/*/Write"])],
        role_assignments=[F.role_assignment("pid-web", "c0ffee00-0000-4000-8000-000000000003")])
    assert not _analyze(e).paths


def test_a_conditioned_assignment_is_a_conditioned_path():
    a = _with_roles(F.role_assignment("pid-web", F.OWNER,
                                      condition="@Resource[Microsoft.Authorization/x] != y"))
    (p,) = a.paths
    assert p.conditioned and "carries a condition" in [r for r in a.rows if r[0] == "FAIL"][0][3]


def test_a_user_assigned_identity_is_followed_too():
    a = _with_roles(F.role_assignment("uai-1", F.OWNER), user_assigned=("uai-1",))
    assert _paths(a) and _paths(a)[0][3] == "uai-1"


def test_a_role_this_snapshot_cannot_read_is_reported_not_assumed():
    a = _with_roles(F.role_assignment("pid-web", "deadbeef-0000-4000-8000-00000000dead"))
    assert not a.paths and ("WARN", "vm-web") in _rows(a)
    assert any("whose definition is not in the snapshot" in r[3] for r in a.rows)


# ── the whole path, and refusing to read clean ───────────────────────────────
def test_the_exposed_estate_has_the_owner_path_and_its_hops_are_choke_points():
    a = _analyze()
    assert ["internet", "nic-web", "vm-web", "pid-web", f"azure.sub.{F.SUB}"] in _paths(a)
    (row,) = [r for r in a.rows if r[0] == "FAIL" and r[1] == "AZ-PATH-01"]
    assert "tcp/22" in row[3] and "Owner of azure.sub." in row[3]
    # the one internet entry funnels through these, whichever admin path is taken
    assert {"nic-web", "vm-web", "pid-web"} <= {
        c.node_id.rsplit("/", 1)[-1].rsplit(":", 1)[-1] for c in a.chokes if c.is_true_choke}


@pytest.mark.parametrize("read", G.GRAPH_INPUTS)
def test_a_gap_in_any_graph_input_makes_the_path_check_not_evaluated(read):
    a = _analyze(deny={read})
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-01"] == ["INFO"] and not a.paths
    assert read in a.not_evaluated["AZ-PATH-01"]
    assert a.denied["AZ-PATH-01"] == "Microsoft.ResourceGraph/resources/read"


def test_no_vms_is_info_and_no_path_with_vms_is_a_pass():
    assert [r[0] for r in _analyze(_estate(vm=[])).rows if r[1] == "AZ-PATH-01"] == ["INFO"]
    clean = _with_roles(F.role_assignment("pid-web", F.READER))
    assert [r[0] for r in clean.rows if r[1] == "AZ-PATH-01"] == ["PASS"]


def test_the_azure_scan_carries_the_graph_and_its_paths():
    from hub.cnapp_service import serialize_scanner
    scan = azure_checks.evaluate(I.collect(F.FakeResourceGraph(F.exposed_estate()), F.SCOPE))
    out = serialize_scanner(scan)
    # 8 for the Owner path (slice 5) plus the storage and key-vault crowns (paths #2/#4);
    # two admin paths now — directly, and via run-command onto the second VM (#7). Four
    # more since AI-SPM (P5.1): the two AI resources that carry a managed identity
    # (foundry-open, ml-locked) and their identities. They start no path: no ingress is
    # drawn to an AI resource, so the ranked paths are unchanged. Four more since every AI
    # resource the inventory read is an asset: the estate's AI resources with no managed
    # identity, which have no edge and so start and join no path. Three more since Foundry
    # projects are read: the two projects and support-bot's identity (sandbox has none).
    # No agent application is drawn here: this scan has no Resource Manager reader.
    assert out["graph"]["nodes"] == 21 and len(out["attack_paths"]) == 2
    nodes = out.get("graph_full", {}).get("nodes") or []
    no_mi = [n for n in nodes if n.get("managed_identity") is False]
    assert len(no_mi) == 5
    assert all(p["terminal"] == f"ow:azure:admin:azure.sub.{F.SUB}" for p in out["attack_paths"])
    assert out["choke_points"] and any(r["check_id"] == "AZ-PATH-01" and r["status"] == "FAIL"
                                       for r in out["results"])
    assert {"AZ-PATH-02", "AZ-PATH-04", "AZ-PATH-07"} <= {
        r["check_id"] for r in out["results"] if r["status"] == "FAIL"}


# ── user-assigned managed identities and their federated trusts (K8s slice 3) ──
ISSUER = "https://oidc.example.invalid/cluster"
K8S_SUBJECT = "system:serviceaccount:app:wi"


def _mi_analysis(*, fics=None, roles=(F.OWNER,), deny=(), fic_deny=()):
    estate = _estate(
        managed_identity=[F.managed_identity("mi-app", principal="pid-mi")],
        role_assignments=[F.role_assignment("pid-mi", r) for r in roles])
    snap = I.collect(F.FakeResourceGraph(estate, deny=set(deny)), F.SCOPE)
    src = F.FakeFederatedCredentials(
        {"mi-app": fics if fics is not None else [F.fic("k8s", ISSUER, K8S_SUBJECT)]},
        deny=fic_deny)
    I.collect_federated_credentials(src, snap)
    return G.analyze(snap)


def _wi(analysis):
    return [r for r in analysis.rows if r[1] == "AZ-WI-01"]


def test_a_standalone_managed_identity_gets_a_node_and_its_own_privesc_edge():
    """A pod reaches a user-assigned identity no VM carries, so it needs both."""
    a = _mi_analysis()
    (node,) = [n for n in a.graph.nodes("AzureManagedIdentity")
               if n["props"].get("name") == "mi-app"]
    assert node["id"] == "ow:azure:principal:pid-mi"
    assert node["props"]["client_id"] == "client-mi-app"
    assert [t["subject"] for t in node["props"]["federated_subjects"]] == [K8S_SUBJECT]
    # Owner reaches the subscription admin (and, as run-command, the estate's VMs); the
    # admin edge is the one this path rests on.
    assert f"ow:azure:admin:azure.sub.{F.SUB}" in {
        e["dst"] for e in a.graph.out_edges(node["id"], {"CAN_PRIVESC_TO"})
        if e["props"].get("capability") != "run_command"}


def test_an_identity_that_is_only_reader_gets_a_node_but_no_admin_edge():
    a = _mi_analysis(roles=(F.READER,))
    (node,) = [n for n in a.graph.nodes("AzureManagedIdentity")
               if n["props"].get("name") == "mi-app"]
    assert a.graph.out_edges(node["id"], {"CAN_PRIVESC_TO"}) == []


def test_a_kubernetes_federation_is_surfaced_on_the_azure_side():
    ((status, cid, resource, msg),) = _wi(_mi_analysis())
    assert (status, cid) == ("INFO", "AZ-WI-01")
    assert resource == "ow:azure:principal:pid-mi"
    assert K8S_SUBJECT in msg and ISSUER in msg and "mi-app" in msg


def test_a_ci_federation_is_not_reported_as_a_kubernetes_one():
    a = _mi_analysis(fics=[F.fic("gh", "https://token.actions.githubusercontent.com",
                                 "repo:acme/app:ref:refs/heads/main")])
    assert [r[0] for r in _wi(a)] == ["PASS"]


def test_an_estate_with_no_managed_identities_says_so_rather_than_passing():
    ((status, _cid, _res, msg),) = _wi(_analyze())
    assert status == "INFO" and "No managed identities in scope" in msg


@pytest.mark.parametrize("kwargs, says", [
    ({"deny": ["managed_identity"]}, "managed_identity"),
    ({"fic_deny": ["mi-app"]}, "federated_credentials"),
])
def test_an_unreadable_trust_is_not_evaluated_never_clean(kwargs, says):
    a = _mi_analysis(**kwargs)
    ((status, _cid, _res, msg),) = _wi(a)
    assert status == "INFO" and msg.startswith("NOT EVALUATED") and says in msg
    assert says in a.not_evaluated["AZ-WI-01"]
    assert a.denied["AZ-WI-01"] in (
        "Microsoft.ResourceGraph/resources/read", I.FIC_ACTION)


def test_the_workload_identity_verdict_survives_a_gap_in_the_path_graph():
    """A refused VM read stops AZ-PATH-01, but the federation is still reported."""
    a = _mi_analysis(deny=["vm"])
    assert a.not_evaluated["AZ-PATH-01"]
    ((status, _cid, _res, msg),) = _wi(a)
    assert status == "INFO" and K8S_SUBJECT in msg
