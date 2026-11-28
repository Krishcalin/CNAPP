"""MCP-06 in a real scan, the stored AI inventory, registry images joined to running pods,
and trends for every cloud.

What must hold:

* MCP-06 runs from the AgentCore check, before its "no AgentCore resources" return.
* The AI inventory is built from responses the scanner already received; a link it could
  not read is None with a reason, never an empty list; a family whose list did not answer
  in a region says so for that region.
* A cluster scan stores the images its pods run (None when the pods were not read). A
  registry image is "running" only on a digest match, including the manifest list's
  digest; otherwise it says what is known and why.
* A scope scan feeds the lifecycle store; a finding resolves only when its check ran,
  and a check the scan could not evaluate resolves nothing.
"""
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import aws_live_scanner as A                                 # noqa: E402
from engine import aws_registry_oci as OCI                               # noqa: E402
from engine import cnapp_ai_inventory as INV                             # noqa: E402
from engine import k8s_inventory                                         # noqa: E402
from hub import cnapp_ai_dashboard as AI                                 # noqa: E402

AGENT_ARN = "arn:aws:bedrock:us-east-1:123456789012:agent/AG1"


def _lambda():
    """A Lambda client whose modelled exception is a real exception class, as boto3's is."""
    lmb = MagicMock()
    lmb.exceptions.ResourceNotFoundException = type("ResourceNotFoundException", (Exception,), {})
    lmb.get_policy.return_value = {"Policy": "{}"}
    return lmb


def _scanner(clients, sections):
    clients = {"lambda": _lambda(), **clients}
    with patch("engine.aws_live_scanner.HAS_BOTO3", True):
        s = A.AWSLiveScanner(region="us-east-1", verbose=False, sections=sections)
        s.account = "123456789012"
    s._client = lambda svc, region=None: clients.get(svc) or MagicMock()
    s._is_access_denied = lambda e: "AccessDenied" in str(e)
    return s


# ── MCP-06 is wired ──────────────────────────────────────────────────────────
def test_mcp06_runs_even_when_agentcore_lists_nothing_else():
    ac = MagicMock()
    for op, key, _kind in __import__("engine.aws_agentcore", fromlist=["x"]).LIST_OPERATIONS:
        getattr(ac, op).return_value = {key: []}
    ac.list_registries.return_value = {"registries": [{"registryId": "r1", "name": "tools"}]}
    ac.list_registry_records.return_value = {"registryRecords": [
        {"name": "tool-a", "recordId": "x", "status": "PENDING_APPROVAL"}]}
    s = _scanner({"bedrock-agentcore-control": ac}, ["AGENTCORE"])
    s._check_agentcore()
    assert [r.status for r in s.results if r.check_id == "MCP-06"] == ["FAIL"]
    assert s._ai_inv.to_dict()["listed"]["agentcore"]["regions"] == ["us-east-1"]


# ── the AI inventory ─────────────────────────────────────────────────────────
def _bedrock_agent(kb_links_fail=False):
    ba = MagicMock()
    ba.list_knowledge_bases.return_value = {"knowledgeBaseSummaries": [
        {"knowledgeBaseId": "KB1", "name": "policies", "status": "ACTIVE"}]}
    ba.get_knowledge_base.return_value = {"knowledgeBase": {
        "knowledgeBaseId": "KB1", "knowledgeBaseArn": "arn:kb",
        "storageConfiguration": {"type": "OPENSEARCH_SERVERLESS"}}}
    ba.list_data_sources.return_value = {"dataSourceSummaries": []}
    ba.list_agents.return_value = {"agentSummaries": [{"agentId": "AG1", "agentName": "sales"}]}
    ba.get_agent.return_value = {"agent": {
        "agentId": "AG1", "agentName": "sales", "agentArn": AGENT_ARN,
        "agentStatus": "PREPARED", "foundationModel": "anthropic.claude-v2",
        "agentResourceRoleArn": "arn:aws:iam::123456789012:role/agent",
        "guardrailConfiguration": {"guardrailIdentifier": "g-1", "guardrailVersion": "1"}}}
    ba.list_agent_action_groups.return_value = {"actionGroupSummaries": [
        {"actionGroupId": "A1", "actionGroupName": "crm"},
        {"actionGroupId": "A2", "actionGroupName": "ask-user"}]}
    groups = {"A1": {"actionGroupId": "A1", "actionGroupName": "crm", "actionGroupState": "ENABLED",
                     "actionGroupExecutor": {"lambda": "arn:aws:lambda:us-east-1:1:function:crm-fn"}},
              "A2": {"actionGroupId": "A2", "actionGroupName": "ask-user",
                     "actionGroupState": "ENABLED",
                     "actionGroupExecutor": {"customControl": "RETURN_CONTROL"}}}
    ba.get_agent_action_group.side_effect = lambda **kw: {"agentActionGroup": groups[kw["actionGroupId"]]}
    if kb_links_fail:
        ba.list_agent_knowledge_bases.side_effect = RuntimeError("ThrottlingException")
    else:
        ba.list_agent_knowledge_bases.return_value = {"agentKnowledgeBaseSummaries": [
            {"knowledgeBaseId": "KB1", "knowledgeBaseState": "ENABLED"}]}
    return ba


def test_the_inventory_keeps_the_model_knowledge_bases_and_tools_already_read():
    s = _scanner({"bedrock-agent": _bedrock_agent()}, ["BEDROCK_AGENTS"])
    s._check_bedrock_agents()
    inv = s._ai_inv.to_dict()
    (a,) = inv["agents"]
    assert (a["name"], a["foundation_model"], a["guardrail_id"], a["status"]) == \
        ("sales", "anthropic.claude-v2", "g-1", "PREPARED")
    assert a["knowledge_bases"] == [{"id": "KB1", "state": "ENABLED"}]
    assert {(g["name"], g["executor"], g["lambda_function"]) for g in a["action_groups"]} == \
        {("crm", "lambda", "crm-fn"), ("ask-user", "custom_control", None)}
    (kb,) = inv["knowledge_bases"]
    assert (kb["name"], kb["storage_type"]) == ("policies", "OPENSEARCH_SERVERLESS")
    assert inv["listed"]["agents"]["regions"] == ["us-east-1"]


def test_an_unread_link_is_none_with_its_reason_never_empty():
    s = _scanner({"bedrock-agent": _bedrock_agent(kb_links_fail=True)}, ["BEDROCK_AGENTS"])
    s._check_bedrock_agents()
    (a,) = s._ai_inv.to_dict()["agents"]
    assert a["knowledge_bases"] is None and "could not be read" in a["knowledge_bases_why"]


def test_a_list_that_did_not_answer_is_unread_for_that_region():
    ba = _bedrock_agent()
    ba.list_agents.side_effect = RuntimeError("AccessDeniedException")
    s = _scanner({"bedrock-agent": ba}, ["BEDROCK_AGENTS"])
    s._check_bedrock_agents()
    listed = s._ai_inv.to_dict()["listed"]["agents"]
    assert listed["regions"] == [] and "us-east-1" in listed["unread"]


def test_the_hub_rollup_names_links_and_counts_scans_without_inventory_apart():
    inv = INV.AiInventory()
    k = inv.agent("us-east-1", {"agentId": "AG1", "agentName": "sales", "agentArn": AGENT_ARN,
                                "foundationModel": "m-1"})
    inv.agent_knowledge_bases(k, [{"knowledgeBaseId": "KB1", "knowledgeBaseState": "ENABLED"}])
    inv.knowledge_base("us-east-1", {"knowledgeBaseId": "KB1", "name": "policies"},
                       {"storageConfiguration": {"type": "S3_VECTORS"}})
    inv.gateway_target("us-east-1", "gw", {"name": "t", "kind": "mcpServer", "federated": True,
                                           "host": "tools.example.com"})
    inv.listed("agents", "us-east-1")
    inv.unlisted("knowledge_bases", "eu-west-1", "the knowledge bases could not be listed")
    out = AI.ai_inventory([("111", "aws", {"ai_inventory": inv.to_dict()}),
                           ("222", "aws", {"results": []}),
                           ("azure.tenant.t", "azure", {})])
    assert out["scopes_with_inventory"] == 1 and out["scopes_without_inventory"] == 1
    assert out["by_model"] == {"m-1": 1}
    (a,) = out["agents"]
    assert a["knowledge_bases"] == 1 and a["tools"] is None
    (link,) = out["knowledge_base_links"]
    assert (link["knowledge_base"], link["storage_type"]) == ("policies", "S3_VECTORS")
    assert out["federated_targets"] == 1
    assert out["unread"] == [{"scope_uid": "111", "family": "knowledge_bases",
                              "region": "eu-west-1",
                              "why": "the knowledge bases could not be listed"}]


# ── running images ───────────────────────────────────────────────────────────
def _pod(ns, name, image_id, running=True):
    return {"metadata": {"namespace": ns, "name": name},
            "status": {"containerStatuses": [{"name": "c", "imageID": image_id,
                                              "state": {"running": {}} if running else {}}]}}


def test_the_cluster_inventory_stores_what_its_pods_run():
    class Coll:
        not_evaluated = {}

        def __init__(self, pods):
            self._pods = pods

        def get(self, n):
            return {"pods": self._pods, "namespaces": [], "nodes": []}.get(n)

        def explain(self, n):
            return "not read"
    pods = [_pod("app", "web-1", "docker-pullable://harbor.corp/team/api@sha256:aaa"),
            _pod("app", "web-2", "harbor.corp/team/api@sha256:aaa"),
            _pod("app", "old", "harbor.corp/team/api:1.0")]
    ri = k8s_inventory.inventory(Coll(pods), [], "u")["running_images"]
    (img,) = ri["images"]
    assert (img["digest"], img["pods"], img["pods_total"]) == ("sha256:aaa",
                                                               ["app/web-1", "app/web-2"], 2)
    assert ri["no_digest"] == 1
    assert k8s_inventory.inventory(Coll(None), [], "u")["running_images"] is None


def test_the_index_digest_of_a_multi_platform_image_is_kept():
    from test_registry_oci import MockReg, _INDEX, _MANIFEST, _GZIP_LAYER
    index = {"mediaType": _INDEX, "manifests": [
        {"platform": {"os": "linux", "architecture": "amd64"}, "digest": "sha256:child"}]}
    child = {"mediaType": _MANIFEST, "layers": [{"mediaType": _GZIP_LAYER, "digest": "sha256:L1"}]}
    reg = MockReg(manifests={"v1": (index, "sha256:idx"), "sha256:child": (child, "sha256:child")},
                  blobs={"sha256:L1": b"LAYER"})
    out = []
    _, digest = OCI.pull_layers("reg.example.com/app:v1", {"bearer": "T"},
                                request=reg.request, blob_get=reg.blob_get, index_out=out)
    assert digest == "sha256:child" and out == ["sha256:idx"]


def _hub_with_cluster(images):
    from test_clusters_fleet import Hub, ROOT
    hub = Hub()
    payload = hub.scan()
    inv = dict(payload.get("cluster_inventory") or {})
    inv["running_images"] = images
    hub.svc.results.put(ROOT, {**payload, "cluster_inventory": inv})
    return hub


def _row(digest, index=None, keep_index_key=True):
    r = {"connector_id": "c", "digest": digest, "ok": True, "deployed": False}
    if keep_index_key:
        r["index_digest"] = index
    return r


def test_a_registry_image_runs_only_on_a_digest_match():
    hub = _hub_with_cluster({"images": [{"ref": "harbor.corp/team/api@sha256:idx",
                                         "digest": "sha256:idx", "pods": ["app/web-1"],
                                         "pods_total": 1}],
                             "images_total": 1, "images_truncated": False, "no_digest": 0})
    rows = hub.svc._annotate_running([_row("sha256:child", "sha256:idx"),
                                      _row("sha256:other", None),
                                      _row("sha256:old", keep_index_key=False)], "ws-a")
    run, miss, old = (r["running"] for r in rows)
    assert run["state"] == "running" and run["pods"] == 1 and rows[0]["deployed"] is True
    assert miss["state"] == "not_seen" and "1 scanned cluster" in miss["why"]
    assert rows[1]["deployed"] is False
    assert old["state"] == "unknown" and "scan the registry again" in old["why"]


def test_with_no_running_images_stored_it_is_unknown():
    hub = _hub_with_cluster(None)
    (r,) = hub.svc._annotate_running([_row("sha256:x", None)], "ws-a")
    assert r["running"]["state"] == "unknown" and r["deployed"] is False


# ── trends for every cloud ───────────────────────────────────────────────────
def test_a_scope_finding_resolves_only_when_its_check_ran():
    from test_clusters_fleet import Hub, T0
    hub = Hub()
    uid = "azure.tenant.t1"
    row = lambda st, cid, res: {"status": st, "check_id": cid, "section": "AZ",  # noqa: E731
                                "resource": res, "message": "m", "severity": "HIGH"}
    svc = hub.svc
    svc.record_scope_lifecycle(uid, {"posture_score": 50.0, "results": [
        row("FAIL", "AZ-01", "a"), row("FAIL", "AZ-02", "b")]}, scan_id="s1", scan_epoch=T0 - 3 * 86400)
    drift = svc.record_scope_lifecycle(uid, {
        "posture_score": 60.0, "coverage": {"not_evaluated": {"AZ-02": "refused"}},
        "results": [row("PASS", "AZ-01", "a")]}, scan_id="s2", scan_epoch=T0 - 86400)
    assert len(drift["resolved"]) == 1                 # AZ-01 ran and passed
    trend = svc.get_trend(uid)
    assert [t["posture_score"] for t in trend][-2:] == [50.0, 60.0]
    open_ids = {f["check_id"] for f in svc.state.open_findings(uid)}
    assert open_ids == {"AZ-02"}                       # not evaluated: never resolved
