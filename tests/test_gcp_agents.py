"""Agents on Google Cloud: Vertex AI Agent Engine (a ReasoningEngine) and Dialogflow CX.

What must hold:

* an Agent Engine agent is an AI asset, judged by GCP-AI-21/22 through the service account
  its spec names (aiplatform v1 ``ReasoningEngineSpec.serviceAccount``), so an agent that
  runs as an owner account FAILS both;
* an agent that names no account runs as the Reasoning Engine Service Agent, and one with
  ``identityType`` AGENT_IDENTITY runs as its own agent identity: neither is ever PASS, both
  are NOT EVALUATED with the reason;
* a Dialogflow CX agent is an asset with the role "agent" and no identity claimed;
* when the agents could not be listed, GCP-AI-21/22 are NOT EVALUATED, never a clean answer
  that left the agents out.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_ai as XA                                            # noqa: E402
import _fake_gcp_ext_reads as XR                                         # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from hub import cnapp_ai_dashboard as AD                                 # noqa: E402

OWNER_SA = "owner-sa@acme-prod.iam.gserviceaccount.com"


def _analysis(rows: dict, **assets_kw):
    estate = {"projects": [F.project()],
              "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{OWNER_SA}"))],
              "service_accounts": [F.service_account(OWNER_SA)],
              "buckets": [F.bucket("pii", labels={"data_classification": "confidential"})]}
    estate.update(rows)
    snap = I.collect(F.FakeAssets(estate, **assets_kw), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    return GG.analyze(snap, I.normalize(snap))


def _rows(a, name):
    return {(st, c): m for st, c, res, m in a.rows
            if c in ("GCP-AI-21", "GCP-AI-22") and res.endswith("/" + name)}


def test_an_agent_running_as_an_owner_account_fails_both():
    a = _analysis({"vertex_agent_engines": [XA.agent_engine("ops", sa=OWNER_SA)]})
    got = _rows(a, "ops")
    assert set(got) == {("FAIL", "GCP-AI-21"), ("FAIL", "GCP-AI-22")}
    assert all("Agent Engine agent" in m for m in got.values())
    (nid,) = [n["id"] for n in a.graph.nodes(GG.K_AGENT_ENGINE)]
    assert [e["dst"] for e in a.graph.out_edges(nid, {"HAS_ROLE"})]


def test_an_agent_with_a_dedicated_account_that_holds_nothing_passes_only_with_the_org_read():
    sa = "agent-sa@acme-prod.iam.gserviceaccount.com"
    a = _analysis({"vertex_agent_engines": [XA.agent_engine("support", sa=sa)],
                   "service_accounts": [F.service_account(OWNER_SA), F.service_account(sa)]})
    # at project scope the organization's policy above it is not read: never a PASS
    got = _rows(a, "support")
    assert {s for s, _c in got} == {"WARN"} and all("above the scanned scope" in m
                                                    for m in got.values())
    # with the organization read (the hardened rows of the org-scope estate), it passes
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE,
                     clock=lambda: F.COLLECTED_AT)
    org = GG.analyze(snap, I.normalize(snap))
    assert set(_rows(org, "support-agent")) == {("PASS", "GCP-AI-21"), ("PASS", "GCP-AI-22")}


def test_no_account_and_agent_identity_are_not_evaluated_never_clean():
    a = _analysis({"vertex_agent_engines": [XA.agent_engine("draft"),
                                            XA.agent_engine("idy", identity="AGENT_IDENTITY")]})
    draft, idy = _rows(a, "draft"), _rows(a, "idy")
    assert {s for s, _c in draft} == {"WARN"} and {s for s, _c in idy} == {"WARN"}
    assert all("NOT EVALUATED" in m and "Reasoning Engine Service Agent" in m
               for m in draft.values())
    assert all("NOT EVALUATED" in m and "agent identity" in m for m in idy.values())


def test_a_dialogflow_agent_is_an_asset_with_no_identity_claimed():
    a = _analysis({"dialogflow_agents": [XA.dialogflow_agent("help-desk")]})
    (n,) = a.graph.nodes(GG.K_DIALOGFLOW_AGENT)
    assert n["props"]["name"] == "help-desk" and not a.graph.out_edges(n["id"])
    assert AD.ROLE[GG.K_DIALOGFLOW_AGENT] == AD.ROLE[GG.K_AGENT_ENGINE] == "agent"
    # it is not judged by the blast-radius checks: no identity is claimed for it
    assert not _rows(a, "help-desk")


def test_unlisted_agents_make_the_blast_radius_not_evaluated():
    a = _analysis({"vertex_agent_engines": [XA.agent_engine("ops", sa=OWNER_SA)]},
                  deny={"vertex_agent_engines"})
    got = [r for r in a.rows if r[1] in ("GCP-AI-21", "GCP-AI-22")]
    assert got and all(r[0] != "PASS" and "NOT EVALUATED" in r[3] for r in got)


def test_the_exposed_estate_carries_an_agent_fail_and_an_agent_warn():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    a = GG.analyze(snap, I.normalize(snap))
    ops, draft = _rows(a, "ops-agent"), _rows(a, "draft-agent")
    assert ("FAIL", "GCP-AI-21") in ops
    assert {s for s, _c in draft} == {"WARN"}


# ── GCP-AI-23..25: the agents' own configuration ──────────────────────────────
def _verdict(cid, row):
    from engine import gcp_checks as C
    _fam, fn = C.CHECKS[cid]
    return fn(I._record(row))


def test_agent_engine_cmek():
    assert _verdict("GCP-AI-23", XA.agent_engine("a", kms=XA.KMS))[0] == "PASS"
    assert _verdict("GCP-AI-23", XA.agent_engine("a"))[0] == "FAIL"


def test_agent_engine_secret_env_names_only_and_secret_env_is_clean():
    status, msg = _verdict("GCP-AI-24", XA.agent_engine("a", env={"TICKETS_API_KEY": "tk-live-0f3a"}))
    assert status == "FAIL" and "TICKETS_API_KEY" in msg and "tk-live" not in msg
    assert _verdict("GCP-AI-24", XA.agent_engine(
        "a", env={"LOG_LEVEL": "info"}, secret_env={"CRM_API_KEY": "crm"}))[0] == "PASS"
    assert _verdict("GCP-AI-24", XA.agent_engine("a"))[0] == "PASS"


class _Snap:
    def __init__(self, reads):
        self.reads = reads


def _cx(row, reads):
    """GCP-AI-25 over one agent with ``reads`` bound, as gcp_checks.evaluate binds them."""
    from engine import gcp_checks_ai as AI
    AI.bind(_Snap(reads))
    try:
        return _verdict("GCP-AI-25", row)
    finally:
        AI.bind(_Snap(None))


def _cx_rows(scripted):
    """FakeReads' scripted answers as the rows gcp_reads records."""
    return {name: [{"target": k, "items": v} for k, v in answers.items()]
            for name, answers in scripted.items()}


def test_dialogflow_logging_without_security_settings_fails():
    assert _cx(XA.dialogflow_agent("d"), {})[0] == "PASS"
    status, msg = _cx(XA.dialogflow_agent("d", interaction=True), {})
    assert status == "FAIL" and "per-parameter redaction not read: the session has no API read source" in msg
    assert _cx(XA.dialogflow_agent("d", cloud_logging=True, security="s"), {})[0] == "PASS"


def test_dialogflow_states_consent_based_redaction():
    msg = _cx(XA.dialogflow_agent("d", interaction=True), {})[1]
    assert msg.endswith("; consent-based redaction is off")
    status, msg = _cx(XA.dialogflow_agent("d", interaction=True, consent=True), {})
    # it does not change the verdict: the session parameter decides per conversation
    assert status == "FAIL" and "$session.params.conversation-redaction decides" in msg


def test_dialogflow_names_the_parameters_that_are_not_redacted():
    reads = _cx_rows(XR._exposed_cx())
    status, msg = _cx(XA.dialogflow_agent("open-desk", cloud_logging=True), reads)
    # the email is redacted by its developer entity type; the card number (a system entity
    # type, which has no redact flag) and the page's home address are not
    assert status == "FAIL"
    assert "1 of 3 intent and form parameters are redacted (by the parameter or its entity type)" in msg
    assert "not redacted: card_number (intent pay-bill), home_address (page collect-address)" in msg
    assert "email" not in msg.split("not redacted:")[1]
    # with security settings the verdict is a PASS, and the count is still stated
    status, msg = _cx(XA.dialogflow_agent("open-desk", cloud_logging=True, security="s"), reads)
    assert status == "PASS" and "1 of 3" in msg
    # every parameter redacted
    status, msg = _cx(XA.dialogflow_agent("help-desk", cloud_logging=True), _cx_rows(XR._hardened_cx()))
    assert "1 of 1 intent and form parameters are redacted" in msg and "not redacted" not in msg


def test_dialogflow_says_what_it_could_not_read():
    agent = XA.dialogflow_agent("open-desk", interaction=True)
    reads = _cx_rows(XR._exposed_cx())
    reads["dialogflow_intents"] = [{"target": f"{F.PROJECT}/global/open-desk", "gap": "the read was refused (x)"}]
    assert "per-parameter redaction could not be read: the read was refused (x)" in _cx(agent, reads)[1]
    reads = _cx_rows(XR._exposed_cx())
    reads["dialogflow_pages"] = []
    msg = _cx(agent, reads)[1]
    assert "1 of 2 intent and form parameters" in msg
    assert "the pages of 1 of 1 flows could not be read, so their form parameters are not counted" in msg
    # a regional agent is read by its own key; with no answer recorded it says so
    regional = XA.dialogflow_agent("eu-desk", interaction=True)
    regional["name"] = regional["name"].replace("/locations/global/", "/locations/europe-west2/")
    assert "per-parameter redaction could not be read: no answer recorded" in _cx(regional, reads)[1]
    # a location Google's region list does not name has no registered host
    odd = XA.dialogflow_agent("odd-desk", interaction=True)
    odd["name"] = odd["name"].replace("/locations/global/", "/locations/mars-north1/")
    assert "mars-north1, a location Google's Dialogflow region list does not name" in _cx(odd, reads)[1]
    # no parameters at all
    empty = {n: [{"target": f"{F.PROJECT}/global/open-desk", "items": []}]
             for n in ("dialogflow_intents", "dialogflow_entity_types", "dialogflow_flows")}
    assert "the agent has no intent or form parameters" in _cx(agent, empty)[1]


def test_dialogflow_reads_only_logging_global_agents_and_keeps_only_names_and_flags():
    from engine import gcp_reads as R
    estate = {"dialogflow_agents": [XA.dialogflow_agent("open-desk", cloud_logging=True),
                                    XA.dialogflow_agent("quiet-desk")]}
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    src = XR.FakeReads({k: dict(v) for k, v in XR._exposed_cx().items()})
    R.collect_dialogflow(src, snap)
    assert sorted(src.calls) == sorted([
        f"dialogflow_intents:{F.PROJECT}/global/open-desk",
        f"dialogflow_entity_types:{F.PROJECT}/global/open-desk",
        f"dialogflow_flows:{F.PROJECT}/global/open-desk",
        f"dialogflow_pages:{F.PROJECT}/global/open-desk/{XR.START_FLOW}"])
    page = snap.reads["dialogflow_pages"][0]["items"][0]
    assert "entryFulfillment" not in page and page["form"]["parameters"][0]["redact"] is False
    assert "entities" not in snap.reads["dialogflow_entity_types"][0]["items"][0]
    assert not snap.gaps


def test_the_dialogflow_reads_send_the_partial_intent_view_to_the_global_host():
    import pytest
    gcp_client = pytest.importorskip("providers.gcp_client")
    src = gcp_client.ApiReadSource(object(), "public", session=object())
    assert src.url("dialogflow_intents", project=F.PROJECT, location="global", agent="a1") == (
        f"https://dialogflow.googleapis.com/v3/projects/{F.PROJECT}/locations/global/agents/a1/"
        "intents?intentView=INTENT_VIEW_PARTIAL")
    assert src.url("dialogflow_pages", project="acme-prod", location="global", agent="a1",
                   flow=XR.START_FLOW) == (
        "https://dialogflow.googleapis.com/v3/projects/acme-prod/locations/global/agents/a1/"
        f"flows/{XR.START_FLOW}/pages")
    # a regional agent goes to its region's host, which the environment registers
    assert src.url("dialogflow_flows", project="acme-prod", location="europe-west2", agent="a1") == (
        "https://europe-west2-dialogflow.googleapis.com/v3/projects/acme-prod/locations/"
        "europe-west2/agents/a1/flows")
    with pytest.raises(gcp_client.GcpClientError, match="not an accepted value"):
        src.url("dialogflow_flows", project=F.PROJECT, location="global", agent="../a1")
    with pytest.raises(gcp_client.GcpClientError, match="not an accepted value"):
        src.url("dialogflow_flows", project=F.PROJECT, location="mars-north1", agent="a1")


def test_the_exposed_estate_fails_and_passes_each_new_agent_check():
    from engine import gcp_checks as C
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    seen = {}
    for r in C.evaluate(snap).results:
        seen.setdefault(r.check_id, set()).add(r.status)
    for cid in ("GCP-AI-23", "GCP-AI-24", "GCP-AI-25"):
        assert {"PASS", "FAIL"} <= seen[cid], (cid, seen[cid])


# ── an agent's own identity, followed through the roles granted to it ─────────────
EFF = ("agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/"
       "987654321098/locations/us-central1/reasoningEngines/ag-1")
DOMAIN = EFF.split("/", 1)[0]


def _agent_estate(member):
    return {"vertex_agent_engines": [XA.agent_engine("idy", identity="AGENT_IDENTITY",
                                                     effective_identity=EFF)],
            "resource_manager_iam": [F.project_iam(("roles/owner", member))]}


def test_an_agent_identity_granted_owner_by_name_or_by_its_domain_fails():
    for member in (f"principal://{EFF}", f"principalSet://{DOMAIN}/*"):
        a = _analysis(_agent_estate(member))
        got = _rows(a, "idy")
        assert ("FAIL", "GCP-AI-21") in got, (member, got)
        (n,) = a.graph.nodes(GG.K_AGENT_IDENTITY)
        assert n["props"]["principal"] == f"principal://{EFF}"


def test_an_attribute_set_on_its_domain_is_not_matched_never_clean():
    a = _analysis(_agent_estate(
        f"principalSet://{DOMAIN}/attribute.platformContainer/aiplatform/projects/987654321098"))
    got = _rows(a, "idy")
    assert {s for s, _c in got} == {"WARN"}
    assert all("attribute-based set" in m for m in got.values())
