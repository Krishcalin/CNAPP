"""Azure resource-plane toxic paths (Phase 1): an internet-exposed VM whose managed
identity holds a control-plane capability that reaches data or another workload.

  * AZ-PATH-02 — listKeys on a shared-key storage account (the key bypasses data RBAC).
  * AZ-PATH-04 — vaults/write on an access-policy key vault (grant self a data policy).
  * AZ-PATH-07 — run-command / extension write on a VM whose own identity is privileged.

Each path fires only when the capability is real AND the storage/vault/second-VM is in the
assignment's scope AND (for #2/#4) the data-bypass condition holds; a built-in role whose
definition is absent is WARN, never a silent clean or a silent path.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_graph as G, azure_inventory as I                # noqa: E402

LISTKEYS = "c0ffee00-0000-4000-8000-00000000a001"
KVWRITE = "c0ffee00-0000-4000-8000-00000000a002"
RUNCMD = "c0ffee00-0000-4000-8000-00000000a003"
_ROLE_DEFS = [
    F.role_definition(LISTKEYS, "Key lister",
                      ["Microsoft.Storage/storageAccounts/listkeys/action"]),
    F.role_definition(KVWRITE, "Vault writer", ["Microsoft.KeyVault/vaults/write"]),
    F.role_definition(RUNCMD, "Runner",
                      ["Microsoft.Compute/virtualMachines/runCommand/action"]),
]
STORE_ID = F.rid("Microsoft.Storage/storageAccounts", "crown").lower()
VAULT_ID = F.rid("Microsoft.KeyVault/vaults", "crown").lower()


def _estate(*, assignments, role_defs=_ROLE_DEFS, storage=None, keyvault=None, vms=None,
            nics=None):
    """One exposed VM (vm-web) by default, plus whatever target resources a path needs."""
    e = F.exposed_estate()
    e["vm"] = vms if vms is not None else [F.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    e["nic"] = nics if nics is not None else [
        F.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
              subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open")]
    e["role_assignments"] = assignments
    e["role_definitions"] = role_defs
    e["storage"] = storage if storage is not None else []
    e["keyvault"] = keyvault if keyvault is not None else []
    return e


def _rows(estate, check):
    a = G.analyze(I.collect(F.FakeResourceGraph(estate), F.SCOPE))
    return [r for r in a.rows if r[1] == check], a


# ── AZ-PATH-02: listKeys → shared-key storage ────────────────────────────────
def test_listkeys_on_a_shared_key_account_is_a_path():
    rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", LISTKEYS)],
                            storage=[F.storage("crown")]), "AZ-PATH-02")
    (fail,) = [r for r in rows if r[0] == "FAIL"]
    assert fail[2] == STORE_ID and "can be read by vm-web's managed identity" in fail[3]


def test_a_shared_key_account_disabled_is_not_a_crown():
    rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", LISTKEYS)],
                            storage=[F.storage("crown", allowSharedKeyAccess=False)]),
                    "AZ-PATH-02")
    assert [r[0] for r in rows] == ["PASS"]


def test_listkeys_counts_through_owner_and_contributor_without_a_definition():
    for builtin in (G.OWNER, G.CONTRIBUTOR):
        rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", builtin)],
                                role_defs=[], storage=[F.storage("crown")]), "AZ-PATH-02")
        assert [r[0] for r in rows] == ["FAIL"], builtin


def test_reader_is_not_a_listkeys_path_and_is_not_undetermined():
    rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", G.READER)],
                            role_defs=[], storage=[F.storage("crown")]), "AZ-PATH-02")
    assert [r[0] for r in rows] == ["PASS"]


def test_an_unknown_builtin_role_is_undetermined_not_clean():
    unknown = "deadbeef-0000-4000-8000-000000000999"
    rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", unknown)],
                            role_defs=[], storage=[F.storage("crown")]), "AZ-PATH-02")
    (warn,) = rows
    assert warn[0] == "WARN" and warn[2] == STORE_ID and unknown[:8] in warn[3]


def test_a_role_scoped_to_another_resource_group_does_not_reach_the_account():
    rows, _ = _rows(_estate(
        assignments=[F.role_assignment("pid-web", LISTKEYS,
                                       scope=f"/subscriptions/{F.SUB}/resourceGroups/other")],
        storage=[F.storage("crown")]), "AZ-PATH-02")
    assert [r[0] for r in rows] == ["PASS"]


def test_a_role_scoped_to_the_resource_group_reaches_the_account():
    rows, _ = _rows(_estate(
        assignments=[F.role_assignment("pid-web", LISTKEYS,
                                       scope=f"/subscriptions/{F.SUB}/resourceGroups/rg-app")],
        storage=[F.storage("crown")]), "AZ-PATH-02")
    assert [r[0] for r in rows] == ["FAIL"]


def test_an_unexposed_vm_with_listkeys_is_not_a_path():
    rows, _ = _rows(_estate(
        assignments=[F.role_assignment("pid-web", LISTKEYS)], storage=[F.storage("crown")],
        nics=[F.nic("nic-web", vm_name="vm-web", subnet=F.subnet_id("vnet-app", "data"))]),
        "AZ-PATH-02")
    assert [r[0] for r in rows] == ["PASS"]


def test_no_storage_in_scope_is_info():
    rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", LISTKEYS)]),
                    "AZ-PATH-02")
    assert [r[0] for r in rows] == ["INFO"]


# ── AZ-PATH-04: vaults/write → access-policy vault ───────────────────────────
def test_vaults_write_on_an_access_policy_vault_is_a_path():
    rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", KVWRITE)],
                            keyvault=[F.vault("crown")]), "AZ-PATH-04")
    (fail,) = [r for r in rows if r[0] == "FAIL"]
    assert fail[2] == VAULT_ID


def test_an_rbac_vault_is_not_a_path():
    rows, _ = _rows(_estate(assignments=[F.role_assignment("pid-web", KVWRITE)],
                            keyvault=[F.vault("crown", enableRbacAuthorization=True)]),
                    "AZ-PATH-04")
    assert [r[0] for r in rows] == ["PASS"]


# ── AZ-PATH-07: run-command → a privileged second VM ─────────────────────────
def _two_vms(web_role):
    return _estate(
        assignments=[F.role_assignment("pid-web", web_role),
                     F.role_assignment("pid-target", F.OWNER)],
        vms=[F.vm("vm-web", nics=["nic-web"], principal="pid-web"),
             F.vm("vm-target", nics=["nic-target"], principal="pid-target")],
        nics=[F.nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                    subnet=F.subnet_id("vnet-app", "web"), nsg_name="nsg-open"),
              F.nic("nic-target", vm_name="vm-target",
                    subnet=F.subnet_id("vnet-app", "data"))])


def test_run_command_onto_a_privileged_vm_is_a_path():
    estate = _two_vms(RUNCMD)
    rows7, a = _rows(estate, "AZ-PATH-07")
    (fail,) = [r for r in rows7 if r[0] == "FAIL"]
    assert "run code on another VM" in fail[3]
    # the exposed VM here cannot itself make Owner, so #1 does not fire for it
    assert [r[0] for r in a.rows if r[1] == "AZ-PATH-01"] == ["PASS"]
    nodes = {tuple(p.nodes) for p in a.paths}
    assert any("vm-target" in n and len(n) == 7 for n in
               ([x.rsplit("/", 1)[-1] for x in p] for p in nodes))


@pytest.mark.parametrize("action", [
    "Microsoft.Compute/virtualMachines/runCommands/write",
    "Microsoft.Compute/virtualMachines/extensions/write",
])
def test_the_other_run_code_actions_are_paths_too(action):
    role = "c0ffee00-0000-4000-8000-0000000000ff"
    estate = _two_vms(role)
    estate["role_definitions"] = [F.role_definition(role, "Runner", [action])]
    rows7, _ = _rows(estate, "AZ-PATH-07")
    assert any(r[0] == "FAIL" for r in rows7)


def test_run_command_on_its_own_vm_is_not_a_hop():
    """A VM's own identity running commands on its own VM reaches nothing new: the path
    engine's cycle guard refuses to re-enter the VM it started from."""
    estate = _estate(assignments=[F.role_assignment("pid-web", RUNCMD)])
    rows7, a = _rows(estate, "AZ-PATH-07")
    assert [r[0] for r in rows7] == ["PASS"]


def test_a_crown_whose_capability_is_known_is_not_also_undetermined():
    """Two assignments cover the same account: a custom role that definitely grants
    listKeys, and an unknown built-in. The account's capability is decided, so the unknown
    role must not also mark it undetermined. Here the VM is NOT exposed, so there is no
    path and no FAIL to mask a stray WARN: the account is simply clean."""
    unknown = "deadbeef-0000-4000-8000-000000000998"
    rows, _ = _rows(_estate(
        assignments=[F.role_assignment("pid-web", LISTKEYS, name="a"),
                     F.role_assignment("pid-web", unknown, name="b")],
        storage=[F.storage("crown")],
        nics=[F.nic("nic-web", vm_name="vm-web", subnet=F.subnet_id("vnet-app", "data"))]),
        "AZ-PATH-02")
    assert [r[0] for r in rows] == ["PASS"]


def test_a_reachable_crown_known_and_unknown_is_fail_without_a_duplicate_warn():
    unknown = "deadbeef-0000-4000-8000-000000000997"
    rows, _ = _rows(_estate(
        assignments=[F.role_assignment("pid-web", LISTKEYS, name="a"),
                     F.role_assignment("pid-web", unknown, name="b")],
        storage=[F.storage("crown")]), "AZ-PATH-02")
    assert [r[0] for r in rows] == ["FAIL"]


def test_a_condition_on_the_assignment_does_not_condition_a_control_plane_capability():
    """ABAC conditions constrain storage data actions and role-assignment writes only; an
    "Owner with conditions" lists keys as freely as Owner, so the finding is not softened
    (and a second, conditioned assignment cannot soften the first)."""
    rows, _ = _rows(_estate(
        assignments=[F.role_assignment("pid-web", LISTKEYS, condition="x", name="a"),
                     F.role_assignment("pid-web", G.CONTRIBUTOR, name="b")],
        storage=[F.storage("crown")]), "AZ-PATH-02")
    (fail,) = [r for r in rows if r[0] == "FAIL"]
    assert "condition" not in fail[3]


# ── gaps ─────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("check, read", [("AZ-PATH-02", "storage"), ("AZ-PATH-04", "keyvault")])
def test_a_gap_in_the_data_read_is_not_evaluated(check, read):
    estate = _estate(assignments=[F.role_assignment("pid-web", LISTKEYS)],
                     storage=[F.storage("crown")], keyvault=[F.vault("crown")])
    a = G.analyze(I.collect(F.FakeResourceGraph(estate, deny={read}), F.SCOPE))
    rows = [r for r in a.rows if r[1] == check]
    assert [r[0] for r in rows] == ["INFO"] and read in a.not_evaluated[check]
    assert a.denied[check] == "Microsoft.ResourceGraph/resources/read"


def test_a_gap_in_the_base_graph_makes_every_path_not_evaluated():
    estate = _estate(assignments=[F.role_assignment("pid-web", LISTKEYS)],
                     storage=[F.storage("crown")])
    a = G.analyze(I.collect(F.FakeResourceGraph(estate, deny={"role_assignments"}), F.SCOPE))
    for check in ("AZ-PATH-01", "AZ-PATH-02", "AZ-PATH-04", "AZ-PATH-07"):
        assert [r[0] for r in a.rows if r[1] == check] == ["INFO"], check
