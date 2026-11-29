"""Agents on Azure: AI Foundry projects and their agent applications.

What must hold:

* a Foundry project (Resource Graph: microsoft.cognitiveservices/accounts/projects) is an AI
  asset whose managed identity AZ-AI-13/14 follow, as an AI services account's is;
* a project's agent applications are one Resource Manager GET each (``.../applications`` at
  2025-12-01). Each application is a node, with an edge to each Entra agent identity it
  states, and AZ-AI-13/14 judge what that identity reaches;
* an application that states no principal is NOT EVALUATED, never a PASS; a project whose
  applications were not read, or failed, is NOT EVALUATED for them, never "no agents";
* the production reader sends the child path: ``_parent_is`` takes a child resource type.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from engine import azure_arm as A                                        # noqa: E402
from engine import azure_graph as G                                      # noqa: E402
from engine import azure_inventory as I                                  # noqa: E402
from hub import cnapp_ai_dashboard as AD                                 # noqa: E402

PROJECT = F.ai_project("hub", "support", identity=F.system_identity("pid-proj"))
PID = PROJECT["id"].lower()


def _analysis(rg, apps=None, *, read_arm=True, deny=()):
    snap = I.collect(F.FakeResourceGraph(rg), F.SCOPE)
    if read_arm:
        A.collect(F.FakeArm({"ai_agent_applications": {PID: list(apps or [])}}, deny=deny),
                  snap)
    return G.analyze(snap)


def _estate(*ras):
    return {"ai_project": [PROJECT], "role_assignments": list(ras),
            "keyvault": [F.vault("kv-crown", tags=F.CLASSIFIED)]}


def _rows(a, suffix):
    return {(r[1], r[0]): r[3] for r in a.rows
            if r[1] in ("AZ-AI-13", "AZ-AI-14") and r[2].lower().endswith(suffix)}


def test_a_project_whose_identity_is_owner_fails():
    a = _analysis(_estate(F.role_assignment("pid-proj", F.OWNER)))
    got = _rows(a, "/projects/support")
    assert ("AZ-AI-13", "FAIL") in got and "AI Foundry project support" in got[("AZ-AI-13", "FAIL")]
    (n,) = a.graph.nodes("AzureAIFoundryProject")
    assert n["props"]["managed_identity"] is True


def test_an_agent_identity_that_is_owner_fails_and_is_drawn_as_an_agent_identity():
    app = F.agent_application(PROJECT["id"], "triage-app", blueprint="pid-agent")
    a = _analysis(_estate(F.role_assignment("pid-agent", F.OWNER)), [app])
    got = _rows(a, "/applications/triage-app")
    assert ("AZ-AI-13", "FAIL") in got
    assert "agent identity can make itself Owner" in got[("AZ-AI-13", "FAIL")]
    (node,) = a.graph.nodes(G.K_AGENT_APP)
    assert node["props"]["agents"] == ["triage"] and node["props"]["authorization"] == "Default"
    (edge,) = a.graph.out_edges(node["id"], {"HAS_ROLE"})
    assert edge["dst"] == "ow:azure:principal:pid-agent"
    assert a.graph.node(edge["dst"])["kind"] == G.K_AGENT_IDENTITY
    assert AD.ROLE[G.K_AGENT_APP] == "agent"


def test_a_classic_managed_identity_on_an_application_is_drawn_as_one():
    app = F.agent_application(PROJECT["id"], "legacy", blueprint="pid-mi", kind="Managed")
    a = _analysis(_estate(), [app])
    assert a.graph.node("ow:azure:principal:pid-mi")["kind"] == "AzureManagedIdentity"


def test_an_application_that_states_no_principal_is_not_established():
    app = F.agent_application(PROJECT["id"], "bare")
    got = _rows(_analysis(_estate(), [app]), "/applications/bare")
    assert {s for _c, s in got} == {"WARN"}
    assert all("NOT EVALUATED" in m and "states no identity" in m for m in got.values())


def test_unread_applications_are_not_evaluated_never_none():
    # no Resource Manager reader at all
    got = _rows(_analysis(_estate(), read_arm=False), "/projects/support/applications")
    assert {s for _c, s in got} == {"WARN"}
    assert all("no Resource Manager reader" in m for m in got.values())
    # the read refused for every project: the checks rest on it, so neither is answered
    a = _analysis(_estate(), deny={"ai_agent_applications"})
    rows = [r for r in a.rows if r[1] in ("AZ-AI-13", "AZ-AI-14")]
    assert rows and all(r[0] != "PASS" for r in rows)
    assert all("NOT EVALUATED" in r[3] for r in rows)


def test_the_reader_sends_the_child_path_and_only_under_a_project():
    from providers import azure_client as C
    proj = PID
    assert C._parent_is(proj, "microsoft.cognitiveservices/accounts/projects")
    assert not C._parent_is(proj, "microsoft.cognitiveservices/accounts")
    acct = F.rid(F.AI_T, "hub").lower()
    assert C._parent_is(acct, "microsoft.cognitiveservices/accounts")
    assert not C._parent_is(acct, "microsoft.cognitiveservices/accounts/projects")
    assert ("/applications", "2025-12-01", "microsoft.cognitiveservices/accounts/projects") \
        in A.ALLOWED


# ── agent deployments: a third level of Resource Manager reads ───────────────
def test_an_application_carries_its_deployments_and_whether_one_runs():
    app = F.agent_application(PROJECT["id"], "triage-app", blueprint="pid-agent")
    dep = F.agent_deployment(app["id"], "prod", state="Stopped", protocols=("A2A",))
    snap = I.collect(F.FakeResourceGraph(_estate()), F.SCOPE)
    A.collect(F.FakeArm({"ai_agent_applications": {PID: [app]},
                         "ai_agent_deployments": {app["id"].lower(): [dep]}}), snap)
    (node,) = G.analyze(snap).graph.nodes(G.K_AGENT_APP)
    assert node["props"]["running"] is False
    assert node["props"]["deployments"] == [{"name": "prod", "state": "Stopped",
                                             "type": "Managed", "protocols": ["A2A"],
                                             "agents": ["triage:3"]}]


def test_unread_deployments_are_unknown_never_not_running():
    app = F.agent_application(PROJECT["id"], "triage-app", blueprint="pid-agent")
    snap = I.collect(F.FakeResourceGraph(_estate()), F.SCOPE)
    A.collect(F.FakeArm({"ai_agent_applications": {PID: [app]}},
                        deny={"ai_agent_deployments"}), snap)
    (node,) = G.analyze(snap).graph.nodes(G.K_AGENT_APP)
    # None is not stored on a node: "running" is absent, and the reason is there
    assert node["props"].get("running") is None
    assert "refused" in node["props"]["deployments_why"]
    assert snap.gaps["ai_agent_deployments"]


def test_the_deployment_read_is_bound_under_an_application_only():
    r = A.READS["ai_agent_deployments"]
    assert A.parent_type(r) == "microsoft.cognitiveservices/accounts/projects/applications"
    assert A.parent_noun(r) == "agent applications"
    from providers import azure_client as C
    app = PID + "/applications/x"
    assert C._parent_is(app, A.parent_type(r)) and not C._parent_is(PID, A.parent_type(r))
