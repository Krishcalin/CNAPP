"""engine/azure_ai and AZ-AI-13/14 in engine/azure_graph — AI-SPM on Azure (AccuKnox parity
P5.1): Azure OpenAI / Foundry accounts, their deployments' content filters, Machine Learning
workspaces, AI Search, and the AI blast radius on the access graph.

Each posture check on a configured, a misconfigured and an unstated input, through the real
collectors (Resource Graph and the declared Resource Manager reads) over the fakes. Then the
rules the slice was written against:

  * a deployment's content filter is judged from ITS policy, never assumed from the
    account's, and is reported as configured, never as effective;
  * a property absent from the record is never read as compliant;
  * the AI identity's reach is decided by reachability, never off the capped ranked list,
    and no ingress is claimed, so the ranked internet paths do not change;
  * nothing in the reads is prompt, completion, log or vector content (D2, D8).
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_ai as AI                                        # noqa: E402
from engine import azure_arm as A, azure_checks as C                     # noqa: E402
from engine import azure_graph as G, azure_inventory as I                # noqa: E402

ACCT = F.rid(F.AI_T, "a").lower()
CUSTOM_ROLE = "c0ffee00-0000-4000-8000-0000000000aa"


def _snap(rg=None, arm=None, *, read_arm=True, deny=(), rg_deny=()):
    snap = I.collect(F.FakeResourceGraph(rg or {}, deny=rg_deny), F.SCOPE)
    if read_arm:
        A.collect(F.FakeArm(arm or {}, deny=deny), snap)
    return snap


def _posture(rg=None, arm=None, **kw):
    return AI.evaluate(_snap(rg, arm, **kw))


def _st(cid, rg=None, arm=None, **kw):
    return {r[0] for r in _posture(rg, arm, **kw)[0] if r[1] == cid}


def acct(**p):
    return {"ai_account": [F.ai_account("a", **p)]}


def deps(*d, policies=None):
    out = {"ai_deployments": {ACCT: list(d)}}
    if policies is not None:
        out["ai_rai_policies"] = {ACCT: list(policies)}
    return out


def ml(**p):
    return {"ml_workspace": [F.ml_workspace("w", **p)]}


def srch(**p):
    return {"search_service": [F.search_service("s", **p)]}


_ENC = {"keySource": "Microsoft.KeyVault", "keyVaultProperties": {"keyName": "k"}}
_ML_ENC = {"status": "Enabled", "keyVaultProperties": {"keyIdentifier": "k", "keyVaultArmId": "v"}}

CASES = [
    # AZ-AI-02: keys are on unless disableLocalAuth is true (Azure documents the absence)
    ("AZ-AI-02", acct(disableLocalAuth=True), None, {"PASS"}),
    ("AZ-AI-02", acct(disableLocalAuth=False), None, {"FAIL"}),
    ("AZ-AI-02", acct(), None, {"FAIL"}),
    # AZ-AI-03: no network rules is every network
    ("AZ-AI-03", acct(publicNetworkAccess="Disabled"), None, {"PASS"}),
    ("AZ-AI-03", acct(networkAcls={"defaultAction": "Deny"}), None, {"PASS"}),
    ("AZ-AI-03", acct(networkAcls={"defaultAction": "Allow"}), None, {"FAIL"}),
    ("AZ-AI-03", acct(), None, {"FAIL"}),
    ("AZ-AI-03", acct(publicNetworkAccess="SecuredByPerimeter"), None, {"WARN"}),
    # a Deny default whose IP rule is the whole internet restricts nothing
    ("AZ-AI-03", acct(networkAcls={"defaultAction": "Deny", "ipRules": [{"value": "0.0.0.0/0"}]}),
     None, {"FAIL"}),
    ("AZ-AI-03", acct(networkAcls={"defaultAction": "Deny",
                                   "ipRules": [{"value": "203.0.113.0/24"}]}), None, {"PASS"}),
    # AZ-AI-04: classified accounts only
    ("AZ-AI-04", acct(tags=F.CLASSIFIED, encryption=_ENC), None, {"PASS"}),
    ("AZ-AI-04", acct(tags=F.CLASSIFIED), None, {"FAIL"}),
    ("AZ-AI-04", acct(tags=F.CLASSIFIED, encryption={"keySource": "Microsoft.CognitiveServices"}),
     None, {"FAIL"}),
    ("AZ-AI-04", acct(tags=F.CLASSIFIED, encryption={}), None, {"WARN"}),
    ("AZ-AI-04", acct(tags=F.CLASSIFIED, encryption={"keySource": "Microsoft.KeyVault"}),
     None, {"WARN"}),
    ("AZ-AI-04", acct(), None, {"INFO"}),
    # AZ-AI-05: the setting, read; never the logs
    ("AZ-AI-05", acct(), {"ai_diagnostics": {ACCT: [F.diag("d", categories=("Audit",))]}},
     {"PASS"}),
    ("AZ-AI-05", acct(), {"ai_diagnostics": {ACCT: [F.diag("d", groups=("allLogs",))]}},
     {"PASS"}),
    ("AZ-AI-05", acct(), {"ai_diagnostics": {ACCT: [F.diag("d", categories=("Trace",))]}},
     {"FAIL"}),
    ("AZ-AI-05", acct(), {"ai_diagnostics": {ACCT: [F.diag("d", categories=("Audit",),
                                                           workspace=False)]}}, {"FAIL"}),
    ("AZ-AI-05", acct(), None, {"FAIL"}),
    # AZ-AI-07..09: Machine Learning workspaces
    ("AZ-AI-07", ml(publicNetworkAccess="Disabled"), None, {"PASS"}),
    ("AZ-AI-07", ml(publicNetworkAccess="Enabled"), None, {"FAIL"}),
    ("AZ-AI-07", ml(), None, {"WARN"}),
    ("AZ-AI-08", ml(tags=F.CLASSIFIED, hbiWorkspace=True), None, {"PASS"}),
    ("AZ-AI-08", ml(tags=F.CLASSIFIED), None, {"FAIL"}),          # default false, documented
    ("AZ-AI-08", ml(hbiWorkspace=False), None, {"INFO"}),          # not classified
    ("AZ-AI-09", ml(tags=F.CLASSIFIED, encryption=_ML_ENC), None, {"PASS"}),
    ("AZ-AI-09", ml(tags=F.CLASSIFIED), None, {"FAIL"}),
    ("AZ-AI-09", ml(tags=F.CLASSIFIED, encryption={"status": "Disabled"}), None, {"FAIL"}),
    ("AZ-AI-09", ml(tags=F.CLASSIFIED, encryption={"keyVaultProperties": {}}), None, {"WARN"}),
    ("AZ-AI-09", ml(tags=F.CLASSIFIED, encryption={"status": "Enabled"}), None, {"WARN"}),
    # AZ-AI-10..12: AI Search
    ("AZ-AI-10", srch(publicNetworkAccess="disabled"), None, {"PASS"}),     # old casing
    ("AZ-AI-10", srch(publicNetworkAccess="Enabled",
                      networkRuleSet={"ipRules": [{"value": "203.0.113.7"}]}), None, {"PASS"}),
    ("AZ-AI-10", srch(publicNetworkAccess="Enabled"), None, {"FAIL"}),
    ("AZ-AI-10", srch(), None, {"FAIL"}),                 # unset is the documented Enabled
    ("AZ-AI-10", srch(networkRuleSet={"ipRules": [{"value": "0.0.0.0/0"}]}), None, {"FAIL"}),
    ("AZ-AI-10", srch(publicNetworkAccess="SecuredByPerimeter"), None, {"WARN"}),
    ("AZ-AI-11", srch(disableLocalAuth=True), None, {"PASS"}),
    ("AZ-AI-11", srch(disableLocalAuth=False), None, {"FAIL"}),
    ("AZ-AI-11", srch(authOptions={"aadOrApiKey": {"aadAuthFailureMode": "http401"}}), None,
     {"FAIL"}),
    ("AZ-AI-11", srch(), None, {"WARN"}),
    ("AZ-AI-12", srch(tags=F.CLASSIFIED, encryptionWithCmk={"enforcement": "Enabled"}), None,
     {"PASS"}),
    ("AZ-AI-12", srch(tags=F.CLASSIFIED, encryptionWithCmk={"enforcement": "Unspecified"}),
     None, {"FAIL"}),
    ("AZ-AI-12", srch(tags=F.CLASSIFIED), None, {"FAIL"}),
    ("AZ-AI-12", srch(), None, {"INFO"}),
]


@pytest.mark.parametrize("cid, rg, arm, want", CASES)
def test_each_check_on_a_configured_a_misconfigured_and_an_unstated_input(cid, rg, arm, want):
    assert _st(cid, rg, arm) == want


# ── the content filter: per deployment, as configured ───────────────────────
def _filter(*d, policies=(), **kw):
    rows = [r for r in _posture(acct(), deps(*d, policies=policies), **kw)[0]
            if r[1] == "AZ-AI-06"]
    return {r[2].rsplit("/", 1)[-1]: (r[0], r[3]) for r in rows}


def test_each_deployment_is_judged_by_its_own_policy_never_its_accounts():
    """Two deployments on one account: the account has no filter of its own, and the
    relaxed policy on one says nothing about the other."""
    got = _filter(F.deployment("a", "strict-chat", policy="strict"),
                  F.deployment("a", "raw-chat", policy="relaxed"),
                  policies=[F.rai_policy("a", "strict"),
                            F.rai_policy("a", "relaxed", relax=(("Hate", "Completion"),))])
    assert got["strict-chat"][0] == "PASS" and got["raw-chat"][0] == "FAIL"
    assert "hate on the completion annotates instead of blocking" in got["raw-chat"][1]
    assert "as configured" in got["strict-chat"][1] and "not a measure" in got["strict-chat"][1]


@pytest.mark.parametrize("policy, want, says", [
    (F.rai_policy("a", "p", off=(("Violence", "Prompt"),)), "FAIL", "violence on the prompt is off"),
    (F.rai_policy("a", "p", off=(("Jailbreak", "Prompt"),)), "FAIL", "jailbreak prompt shield is off"),
    (F.rai_policy("a", "p", relax=(("Jailbreak", "Prompt"),)), "FAIL", "not blocking"),
    (F.rai_policy("a", "p", mode="Asynchronous_filter"), "FAIL", "before the filter rules"),
    (F.rai_policy("a", "p", mode="Deferred"), "FAIL", "before the filter rules"),
    (F.rai_policy("a", "p", mode="Blocking"), "PASS", "configured to block"),
    # a category the policy does not state is not read as on
    (F.rai_policy("a", "p", filters=[F.content_filter("Hate", "Prompt")]), "WARN",
     "does not state"),
    (F.rai_policy("a", "p", filters=False), "WARN", "states no filters"),
    (F.rai_policy("a", "p", filters=[dict(f, enabled=None) for f in
                                     F.rai_policy("a", "x")["properties"]["contentFilters"]]),
     "WARN", "does not state"),
    # the platform's own policy, listed with no filters, is the platform default
    (F.rai_policy("a", "Microsoft.DefaultV2", filters=False, policy_type="SystemManaged"),
     "PASS", "platform default"),
])
def test_a_policy_is_judged_as_configured(policy, want, says):
    got = _filter(F.deployment("a", "d", policy=policy["name"]), policies=[policy])
    assert got["d"][0] == want and says in got["d"][1], got


def test_a_deployment_that_names_no_policy_is_not_established():
    got = _filter(F.deployment("a", "d"), policies=[F.rai_policy("a", "strict")])
    assert got["d"][0] == "WARN" and "names no content-filter policy" in got["d"][1]


def test_a_policy_the_listing_does_not_hold_is_not_established():
    got = _filter(F.deployment("a", "d", policy="ghost"), policies=[])
    assert got["d"][0] == "WARN" and "does not hold" in got["d"][1]
    got = _filter(F.deployment("a", "d", policy="Microsoft.DefaultV2"), policies=[])
    assert got["d"][0] == "PASS" and "platform default" in got["d"][1]


def test_unreadable_policies_leave_a_custom_policy_undecided():
    rows = AI.evaluate(_snap(acct(), deps(F.deployment("a", "d", policy="strict"),
                                          policies=[F.rai_policy("a", "strict")]),
                             deny={"ai_rai_policies"}))
    (row,) = [r for r in rows[0] if r[1] == "AZ-AI-06"]
    assert row[0] == "INFO" and "NOT EVALUATED" in row[3]
    assert rows[2]["AZ-AI-06"] == "Microsoft.CognitiveServices/accounts/raiPolicies/read"


def test_deployments_are_read_only_where_an_account_can_have_them():
    """A single-service account (Text Analytics) has no deployments to list: the read is not
    sent, and the check says nothing about it rather than calling it clean."""
    rg = {"ai_account": [F.ai_account("lang", kind="TextAnalytics")]}
    fake = F.FakeArm()
    snap = I.collect(F.FakeResourceGraph(rg), F.SCOPE)
    A.collect(fake, snap)
    assert not any(c.startswith(("ai_deployments", "ai_rai_policies")) for c in fake.calls)
    assert any(c.startswith("ai_diagnostics") for c in fake.calls)
    rows = [r for r in AI.evaluate(snap)[0] if r[1] == "AZ-AI-06"]
    assert [r[0] for r in rows] == ["INFO"] and "No model deployments" in rows[0][3]


# ── gaps: never a PASS on nothing ───────────────────────────────────────────
def test_without_a_resource_manager_reader_the_arm_checks_are_not_evaluated():
    rows, ne, _d, _p = _posture(F.exposed_estate(), read_arm=False)
    for cid in ("AZ-AI-05", "AZ-AI-06"):
        assert {r[0] for r in rows if r[1] == cid} == {"INFO"}
        assert "no Resource Manager reader" in ne[cid]
    assert {r[0] for r in rows if r[1] == "AZ-AI-02"} == {"PASS", "FAIL"}


def test_a_refused_family_is_not_evaluated_and_names_the_action():
    rows, ne, denied, _p = _posture(F.exposed_estate(), F.exposed_arm(),
                                    rg_deny={"search_service"})
    for cid in ("AZ-AI-10", "AZ-AI-11", "AZ-AI-12"):
        assert {r[0] for r in rows if r[1] == cid} == {"INFO"} and cid in ne
    scan = C.evaluate(_snap(F.exposed_estate(), F.exposed_arm(), rg_deny={"search_service"}))
    assert "Microsoft.ResourceGraph/resources/read" in scan._coverage.missing_actions


def test_an_empty_estate_is_info_never_pass():
    rows, _ne, _d, _p = _posture({}, {})
    assert rows and {r[0] for r in rows} == {"INFO"}


def test_every_ai_search_message_says_the_index_was_not_read():
    """D8: a vector-store finding silent on contents reads as 'contents checked, clean'."""
    rows = _posture(F.exposed_estate(), F.exposed_arm())[0]
    search = [r for r in rows if r[1] in ("AZ-AI-10", "AZ-AI-11", "AZ-AI-12")
              and r[0] != "INFO"]
    assert search and all(AI.CONTENTS_NOT_READ in r[3] for r in search)


def test_the_reads_are_configuration_never_content():
    """D2: the AI reads are five declared .../read GETs of configuration; nothing that
    returns a prompt, a completion, a log line or a stored file (an agent application's
    definition names its agents and identities, never a thread or a message)."""
    ai = {n: r for n, r in A.READS.items() if n.startswith("ai_")}
    assert set(ai) == {"ai_deployments", "ai_rai_policies", "ai_diagnostics",
                       "ai_agent_applications", "ai_agent_deployments"}
    assert all(r.action.endswith("/read") for r in ai.values())
    banned = ("chat", "completion", "messages", "threads", "files", "logs", "query", "docs")
    assert not any(b in r.suffix.lower() for r in ai.values() for b in banned)


# ── the exposed estate, through the plugin ──────────────────────────────────
def _plugin_scan(directory=True):
    from engine.cnapp_provider import ScanRequest
    from providers import azure_plugin
    session = azure_plugin.AzureSession(
        "public", F.SCOPE, F.FakeResourceGraph(F.exposed_estate()),
        directory=F.FakeGraph(F.entra_estate()) if directory else None, tenant_id=F.TENANT,
        container_source=F.FakeBlobContainers(), arm_source=F.FakeArm(F.exposed_arm()))
    return azure_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE))


def test_every_ai_check_fails_and_passes_in_the_exposed_estate():
    sc = _plugin_scan()
    seen = {}
    for r in sc.results:
        seen.setdefault(r.check_id, set()).add(r.status)
    ai = set(AI.DEFS) | {"AZ-AI-13", "AZ-AI-14"}
    assert not [c for c in ai if "FAIL" not in seen.get(c, set())]
    assert not [c for c in ai if "PASS" not in seen.get(c, set())]
    assert sc._coverage.complete, sc._coverage.to_dict()
    fails = [r for r in sc.results if r.check_id in ai and r.status == "FAIL"]
    assert all(r.severity and r.remediation_cmd.startswith("az ") for r in fails)


# ── the blast radius on the graph ───────────────────────────────────────────
def _graph_estate(role=F.OWNER, *, extra_ra=(), defs=(), **ai):
    e = {"ai_account": [F.ai_account("agent", identity=F.system_identity("pid-ai"), **ai)],
         "keyvault": [F.vault("kv-crown", tags=F.CLASSIFIED), F.vault("kv-plain")],
         "role_assignments": ([F.role_assignment("pid-ai", role)] if role else [])
                             + list(extra_ra),
         "role_definitions": list(defs)}
    return e


def _ai_rows(estate, directory=None):
    a = G.analyze(I.collect(F.FakeResourceGraph(estate), F.SCOPE), directory)
    return a, {(r[1], r[0]) for r in a.rows if r[1] in ("AZ-AI-13", "AZ-AI-14")}, \
        [r for r in a.rows if r[1] in ("AZ-AI-13", "AZ-AI-14")]


def test_an_owner_identity_is_admin_and_reads_the_classified_vault_only():
    a, st, rows = _ai_rows(_graph_estate())
    assert st == {("AZ-AI-13", "FAIL"), ("AZ-AI-14", "FAIL")}
    (data,) = [r for r in rows if r[1] == "AZ-AI-14"]
    assert "kv-crown" in data[3] and "kv-plain" not in data[3]


def test_a_reader_identity_reaches_nothing_and_no_identity_is_a_pass_that_says_so():
    assert _ai_rows(_graph_estate(F.READER))[1] == {("AZ-AI-13", "PASS"), ("AZ-AI-14", "PASS")}
    e = _graph_estate(None)
    e["ai_account"] = [F.ai_account("agent")]
    _a, st, rows = _ai_rows(e)
    assert st == {("AZ-AI-13", "PASS"), ("AZ-AI-14", "PASS")}
    assert all("has no managed identity" in r[3] for r in rows)


def test_a_role_whose_definition_is_missing_is_undetermined_never_a_pass():
    _a, st, rows = _ai_rows(_graph_estate(CUSTOM_ROLE))
    assert st == {("AZ-AI-13", "WARN"), ("AZ-AI-14", "WARN")}
    assert all("NOT EVALUATED" in r[3] for r in rows)


def test_a_route_through_another_vms_identity_is_admin_too():
    """The AI identity is only a VM contributor (run-command), and the VM's identity is
    Owner: reachability follows the hop the ranked list would also follow."""
    deployer = F.role_definition("c0ffee00-0000-4000-8000-0000000000bb", "Runner",
                                 ["Microsoft.Compute/virtualMachines/runCommand/action"])
    e = _graph_estate("c0ffee00-0000-4000-8000-0000000000bb", defs=[deployer],
                      extra_ra=[F.role_assignment("pid-vm", F.OWNER)])
    e.update(vm=[F.vm("vm-1", nics=["nic-1"], principal="pid-vm")],
             nic=[F.nic("nic-1", vm_name="vm-1")])
    _a, st, rows = _ai_rows(e)
    assert ("AZ-AI-13", "FAIL") in st


def test_reach_is_decided_by_reachability_with_no_cap():
    """Forty AI accounts, each Owner: every one is a FAIL, as the ranked list's per-pair
    cap once dropped real AZ-PATH findings."""
    e = _graph_estate(None)
    e["ai_account"] = [F.ai_account(f"agent-{i}", identity=F.system_identity(f"pid-{i}"))
                       for i in range(40)]
    e["role_assignments"] = [F.role_assignment(f"pid-{i}", F.OWNER) for i in range(40)]
    _a, _st, rows = _ai_rows(e)
    assert len({r[2] for r in rows if r[1] == "AZ-AI-13" and r[0] == "FAIL"}) == 40


def test_no_ingress_is_claimed_so_the_ranked_paths_do_not_change():
    base = F.exposed_estate()
    without = dict(base, ai_account=[], ml_workspace=[], search_service=[])
    a1 = G.analyze(I.collect(F.FakeResourceGraph(base), F.SCOPE))
    a0 = G.analyze(I.collect(F.FakeResourceGraph(without), F.SCOPE))
    assert [p.nodes for p in a1.paths] == [p.nodes for p in a0.paths]
    assert {r for r in a1.rows if r[1].startswith("AZ-PATH-")} == \
        {r for r in a0.rows if r[1].startswith("AZ-PATH-")}
    ai_nodes = {n["id"] for k in G.AI_KINDS.values() for n in a1.graph.nodes(k)}
    assert ai_nodes and not [e for e in a1.graph.edges("EXPOSED_TO") if e["dst"] in ai_nodes]
    assert not set(a1.graph.reachable("internet", G.VOCAB.path_edges, max_hops=64)) & ai_nodes


def test_the_blast_radius_rests_on_its_own_reads_not_on_exposure():
    e = _graph_estate()
    a, st, _rows = _ai_rows(e)
    gapped = G.analyze(I.collect(F.FakeResourceGraph(e, deny={"nsg"}), F.SCOPE))
    assert {(r[1], r[0]) for r in gapped.rows if r[1].startswith("AZ-AI-")} == st
    denied = G.analyze(I.collect(F.FakeResourceGraph(e, deny={"role_assignments"}), F.SCOPE))
    rows = [r for r in denied.rows if r[1] in ("AZ-AI-13", "AZ-AI-14")]
    assert {r[0] for r in rows} == {"INFO"} and all("NOT EVALUATED" in r[3] for r in rows)
    assert denied.denied["AZ-AI-13"] == "Microsoft.ResourceGraph/resources/read"


def test_without_the_directory_a_pass_says_graph_permissions_were_not_read():
    _a, _st, rows = _ai_rows(_graph_estate(F.READER))
    (adm,) = [r for r in rows if r[1] == "AZ-AI-13"]
    assert adm[0] == "PASS" and "Microsoft Graph permissions" in adm[3]
