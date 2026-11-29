"""Deny assignments, data-plane roles, PIM activation rules and eligible group roles on
the Azure access graph.

What must hold:

* a deny assignment (Microsoft.Authorization denyAssignments, 2022-04-01) that names the
  principal, or everyone, without excluding it, and denies role-assignment writes, DROPS
  the escalation edge; a conditioned one conditions it; one aimed at a group whose members
  are not known here, or deny assignments that were not read, never drop it, and a FAIL
  says when they were not read;
* a data-plane role (Storage Blob Data Reader, Key Vault Secrets User) reaches the store it
  covers through the data plane; an ABAC condition conditions it; Owner, which carries no
  dataActions, draws no data-plane edge;
* an eligible role is conditioned on every edge it makes, the capability edges included,
  and its edge says what activating it takes (approval, MFA ...), or that it was not read;
* an eligible group role reaches the group's members once their membership is read.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from engine import azure_arm as A                                        # noqa: E402
from engine import azure_directory as Dir                                # noqa: E402
from engine import azure_graph as G                                      # noqa: E402
from engine import azure_inventory as I                                  # noqa: E402

SUB = F.sub_id().lower()
IDENT = "ow:azure:principal:pid-ai"
BLOB_READER = "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
SECRETS_USER = "4633458b-17de-408a-b874-0445c86b69e6"


def _analysis(rg, arm=None, *, read_arm=True, directory=None):
    snap = I.collect(F.FakeResourceGraph(rg), F.SCOPE)
    if read_arm:
        A.collect(F.FakeArm({k: {SUB: v} for k, v in (arm or {}).items()}), snap)
    return G.analyze(snap, directory)


def _ai(*ras, **extra):
    return {"ai_account": [F.ai_account("agent", identity=F.system_identity("pid-ai"))],
            "role_assignments": list(ras), **extra}


def _ai13(a):
    return [r for r in a.rows if r[1] == "AZ-AI-13"]


# ── deny assignments ──────────────────────────────────────────────────────────
def test_a_deny_on_everyone_drops_the_escalation():
    a = _analysis(_ai(F.role_assignment("pid-ai", F.OWNER)),
                  {"deny_assignments": [F.deny_assignment("lockdown")]})
    assert not a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert {r[0] for r in _ai13(a)} == {"PASS"}


def test_an_excluded_principal_keeps_its_edge_and_a_condition_conditions_it():
    a = _analysis(_ai(F.role_assignment("pid-ai", F.OWNER)),
                  {"deny_assignments": [F.deny_assignment("lockdown", exclude=("pid-ai",))]})
    (e,) = a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert e["props"]["conditioned"] is False and "deny-assignments" not in e["props"]["unreadable"]
    (fail,) = [r for r in _ai13(a) if r[0] == "FAIL"]
    assert "deny assignments" not in fail[3]
    a = _analysis(_ai(F.role_assignment("pid-ai", F.OWNER)),
                  {"deny_assignments": [F.deny_assignment("tagged", condition="@Resource[x] == 'y'")]})
    (e,) = a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert e["props"]["conditioned"] is True


def test_a_deny_that_does_not_cover_the_write_or_the_scope_changes_nothing():
    for d in (F.deny_assignment("reads", actions=("*/read",)),
              F.deny_assignment("all-but", actions=("*",),
                                not_actions=("Microsoft.Authorization/roleAssignments/write",)),
              F.deny_assignment("rg-only", scope=f"/subscriptions/{F.SUB}/resourceGroups/rg-app")):
        a = _analysis(_ai(F.role_assignment("pid-ai", F.OWNER)), {"deny_assignments": [d]})
        assert a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"}), d["name"]


def test_unknown_group_members_and_unread_denies_never_drop_an_edge():
    a = _analysis(_ai(F.role_assignment("pid-ai", F.OWNER)),
                  {"deny_assignments": [F.deny_assignment("grp", principals=(("g-1", "Group"),))]})
    (e,) = a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert "deny-assignments" in e["props"]["unreadable"]
    a = _analysis(_ai(F.role_assignment("pid-ai", F.OWNER)), read_arm=False)
    (fail,) = [r for r in _ai13(a) if r[0] == "FAIL"]
    assert fail[3].endswith("; deny assignments were not read")


# ── data-plane roles ──────────────────────────────────────────────────────────
def test_a_blob_data_reader_reads_a_classified_account_through_the_data_plane():
    rg = _ai(F.role_assignment("pid-ai", BLOB_READER),
             storage=[F.storage("crown", tags=F.CLASSIFIED, allowSharedKeyAccess=False)])
    a = _analysis(rg)
    (e,) = a.graph.out_edges(IDENT, {"CAN_READ_DATA"})
    assert e["props"]["capability"] == "blob_read" and e["props"]["conditioned"] is False
    (fail,) = [r for r in a.rows if r[1] == "AZ-AI-14" and r[0] == "FAIL"]
    assert "read the blobs of classified storage account crown" in fail[3]


def test_an_abac_condition_conditions_a_data_edge_and_owner_draws_none():
    ra = F.role_assignment("pid-ai", BLOB_READER, condition="@Resource[container] == 'x'")
    a = _analysis(_ai(ra, storage=[F.storage("crown", tags=F.CLASSIFIED)]))
    (e,) = [e for e in a.graph.out_edges(IDENT, {"CAN_READ_DATA"})
            if e["props"]["capability"] == "blob_read"]
    assert e["props"]["conditioned"] is True
    a = _analysis(_ai(F.role_assignment("pid-ai", F.OWNER),
                      storage=[F.storage("crown", tags=F.CLASSIFIED)]))
    assert {e["props"]["capability"] for e in a.graph.out_edges(IDENT, {"CAN_READ_DATA"})} \
        == {"listkeys"}


def test_a_secrets_user_reads_an_rbac_vault_only():
    rg = _ai(F.role_assignment("pid-ai", SECRETS_USER),
             keyvault=[F.vault("kv-rbac", tags=F.CLASSIFIED, enableRbacAuthorization=True),
                       F.vault("kv-policy", tags=F.CLASSIFIED)])
    a = _analysis(rg)
    reached = {e["dst"] for e in a.graph.out_edges(IDENT, {"CAN_READ_DATA"})}
    assert reached == {F.rid("Microsoft.KeyVault/vaults", "kv-rbac").lower()}
    (fail,) = [r for r in a.rows if r[1] == "AZ-AI-14" and r[0] == "FAIL"]
    assert "read the secrets of classified key vault kv-rbac" in fail[3]


# ── eligible roles: conditioned everywhere, and how they activate ─────────────
def test_an_eligible_contributor_lists_keys_only_conditioned():
    rg = _ai(storage=[F.storage("crown", tags=F.CLASSIFIED)])
    a = _analysis(rg, {"rbac_eligibility": [F.eligibility("pid-ai", G.CONTRIBUTOR,
                                                          ptype="ServicePrincipal")]})
    (e,) = a.graph.out_edges(IDENT, {"CAN_READ_DATA"})
    assert e["props"]["conditioned"] is True and e["props"]["eligible"] is True


def test_an_eligible_edge_says_what_activation_takes():
    el = [F.eligibility("pid-ai", F.OWNER, ptype="ServicePrincipal")]
    a = _analysis(_ai(), {"rbac_eligibility": el, "rbac_activation_rules": [
        F.activation_policy(F.OWNER, approval=True, enabled=("MultiFactorAuthentication",))]})
    (e,) = a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert e["props"]["eligible_roles"] == [F.OWNER]
    assert e["props"]["activation"] == f"{F.OWNER}: activating it needs approval, MFA"
    a = _analysis(_ai(), {"rbac_eligibility": el, "rbac_activation_rules": [
        F.activation_policy(F.OWNER)]})
    (e,) = a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert "needs no approval, MFA or justification" in e["props"]["activation"]
    a = _analysis(_ai(), {"rbac_eligibility": el})
    (e,) = a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert "was not read" in e["props"]["activation"]


def test_an_eligible_group_role_reaches_its_members():
    est = F.entra_estate()
    est.setdefault("group_members", {})["group:grp-1"] = [
        {"id": "pid-ai", "@odata.type": "#microsoft.graph.servicePrincipal"}]
    directory = Dir.collect(F.FakeGraph(est), F.TENANT, groups=["grp-1"])
    a = _analysis(_ai(), {"rbac_eligibility": [F.eligibility("grp-1", F.OWNER, ptype="Group")]},
                  directory=directory)
    edges = a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})
    assert edges and all(e["props"]["conditioned"] for e in edges)


# ── a deny assignment on a capability, not only on the escalation ───────────────────
def _crown_rg(*ras):
    return _ai(*ras, storage=[F.storage("crown", tags=F.CLASSIFIED)])


def _caps(a):
    return {e["props"]["capability"] for e in a.graph.out_edges(IDENT, {"CAN_READ_DATA"})}


def test_a_deny_on_list_keys_drops_that_edge_and_only_that_one():
    deny = F.deny_assignment("no-keys", actions=("Microsoft.Storage/storageAccounts/listKeys/action",
                                                 "Microsoft.Storage/storageAccounts/regenerateKey/action"))
    a = _analysis(_crown_rg(F.role_assignment("pid-ai", F.OWNER)), {"deny_assignments": [deny]})
    assert "listkeys" not in _caps(a)
    # one of the two actions denied: a role may use the other, so the edge stays
    half = F.deny_assignment("half", actions=("Microsoft.Storage/storageAccounts/listKeys/action",))
    a = _analysis(_crown_rg(F.role_assignment("pid-ai", F.OWNER)), {"deny_assignments": [half]})
    assert "listkeys" in _caps(a)


def test_a_deny_on_blob_data_at_the_account_drops_the_data_edge():
    acct = F.rid(F.STORAGE_T, "crown")
    deny = F.deny_assignment("no-blobs", actions=(), scope=acct)
    deny["properties"]["permissions"][0]["dataActions"] = [
        "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"]
    a = _analysis(_crown_rg(F.role_assignment("pid-ai", BLOB_READER)), {"deny_assignments": [deny]})
    assert "blob_read" not in _caps(a)


def test_a_deny_that_does_not_apply_to_child_scopes_leaves_the_resource():
    deny = F.deny_assignment("sub-only", actions=("*",), child=True)
    a = _analysis(_crown_rg(F.role_assignment("pid-ai", F.OWNER)), {"deny_assignments": [deny]})
    assert "listkeys" in _caps(a)
    # it still applies at the subscription itself: the escalation is dropped
    assert not a.graph.out_edges(IDENT, {"CAN_PRIVESC_TO"})


def test_file_queue_and_table_readers_reach_the_account():
    for guid, cap, verb in (("aba4ae5f-2193-4029-9191-0cb91df5e314", "file_read", "file shares"),
                            ("19e7f393-937e-4f77-808e-94535e297925", "queue_read", "queue messages"),
                            ("76199698-9eea-4c19-bc75-cec21354c6b6", "table_read", "table entities")):
        a = _analysis(_crown_rg(F.role_assignment("pid-ai", guid)))
        assert _caps(a) == {cap}, guid
        (fail,) = [r for r in a.rows if r[1] == "AZ-AI-14" and r[0] == "FAIL"]
        assert f"read the {verb} of classified storage account crown" in fail[3]
