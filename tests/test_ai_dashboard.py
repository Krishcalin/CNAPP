"""The AI security dashboard (hub/cnapp_ai_dashboard.py).

What must hold:

* One list of AI check prefixes: the hub's and the console's are identical, every prefix
  names checks that exist, and every AI node kind has a role.
* AI assets come from the stored graphs and the runners' reports. A scanned cloud with no
  AI node is a real 0; a cluster with no runner report is unread, never "no servers"; each
  cloud says what is not recorded.
* AI findings count a check's DISTINCT resources and never count a non-AI check.
* The runtime roll-up keys a target by account and name (one name in two accounts is two
  rows), returns the request count as not recorded (never 0), says how each row was dated,
  and keeps to the window.
* Both routes keep to the caller's workspace.
"""
import datetime as dt
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)

from hub import cnapp_ai_dashboard as AI                                 # noqa: E402
from hub import cnapp_api                                                # noqa: E402

DAY = 86400
NOW = 1_800_000_000


def _iso(epoch):
    return dt.datetime.fromtimestamp(epoch, tz=dt.timezone.utc).isoformat()


# ── one list ─────────────────────────────────────────────────────────────────
def test_the_console_holds_the_same_ai_check_prefixes():
    src = open(os.path.join(REPO, "frontend", "src", "lib", "dashboards.ts"),
               encoding="utf-8").read()
    block = re.search(r"export const AI_CHECK_PREFIXES[^{]*\{(.*?)\n\}", src, re.S).group(1)
    got = {m.group(1): re.findall(r"'([^']+)'", m.group(2))
           for m in re.finditer(r"(\w+): \[(.*?)\]", block, re.S)}
    assert got == {k: list(v) for k, v in AI.AI_CHECK_PREFIXES.items()}


def test_every_prefix_names_checks_that_exist():
    text = ""
    for d in ("engine", "providers"):
        for name in os.listdir(os.path.join(REPO, d)):
            if name.endswith(".py"):
                text += open(os.path.join(REPO, d, name), encoding="utf-8").read()
    for p in AI.ALL_AI_PREFIXES:
        assert re.search(r"[\"']" + re.escape(p) + r"[0-9]", text), f"{p} names no check"


def test_every_ai_kind_has_a_role_and_every_scanned_cloud_a_note():
    kinds = AI.ai_kinds()
    assert kinds and set(kinds) <= set(AI.ROLE)
    assert set(AI.AI_CHECK_PREFIXES) <= set(AI.NOT_RECORDED)


# ── assets ───────────────────────────────────────────────────────────────────
def _payload(*nodes, catalog=()):
    return {"graph_full": {"nodes": [dict(n) for n in nodes], "edges": []},
            "finding_catalog": list(catalog)}


def test_assets_by_cloud_role_and_what_is_not_recorded():
    estate = [
        ("111", "aws", _payload({"id": "arn:agent", "kind": "BedrockAgent", "name": "sales",
                                 "network_exposed": True},
                                {"id": "arn:rt", "kind": "AgentCoreRuntime", "name": "rt"},
                                {"id": "b", "kind": "S3Bucket"})),
        ("azure.tenant.t", "azure", _payload({"id": "a1", "kind": "AzureAIServicesAccount",
                                              "name": "oai", "ai_kind": "OpenAI"})),
        ("gcp.project.p", "gcp", _payload()),
    ]
    clusters = [("k8s.cluster.a", "read", [{"namespace": "ml", "pod": "ollama-0",
                                            "kind": "ollama", "unauthenticated": True}]),
                ("k8s.cluster.b", "unread", [])]
    a = AI.ai_assets(estate, clusters)
    assert a["total"] == 4 and a["exposed"] == 1
    assert a["by_provider"]["aws"] == {"total": 2, "by_kind": {"BedrockAgent": 1,
                                                               "AgentCoreRuntime": 1}}
    assert a["by_role"] == {"agent": 2, "model serving": 2}
    assert a["scanned_providers"] == {"aws": 1, "azure": 1, "gcp": 1}
    assert a["by_provider"]["gcp"] == {"total": 0, "by_kind": {}}     # scanned: a real 0
    assert a["kubernetes"] == {"clusters_read": 1, "clusters_unread": 1, "servers": 1,
                               "unauthenticated": 1}
    assert set(a["not_recorded"]) == {"aws", "azure", "gcp", "kubernetes"}
    assert "managed identity" in a["not_recorded"]["azure"]
    cut = AI.ai_assets(estate, clusters, top=2)
    assert len(cut["assets"]) == 2 and cut["assets_total"] == 4 and cut["assets_truncated"]


# ── findings ─────────────────────────────────────────────────────────────────
def test_findings_count_distinct_resources_and_only_ai_checks():
    cat = [{"check_id": "AGT-03", "status": "FAIL", "severity": "HIGH", "section": "BEDROCK_AGENTS",
            "affected": ["kb-1", "kb-2"], "distinct": 40},
           {"check_id": "AZ-AI-06", "status": "WARN", "severity": "MEDIUM",
            "affected": ["kb-1"]},
           {"check_id": "S3-01", "status": "FAIL", "severity": "CRITICAL", "affected": ["b"]},
           {"check_id": "SM-02", "status": "PASS", "severity": "LOW", "affected": ["n"]}]
    f = AI.ai_findings([("111", "aws", _payload(catalog=cat))])
    assert f["checks_failing"] == 2
    assert f["by_severity"]["HIGH"] == 1 and f["by_severity"]["CRITICAL"] == 0
    assert [c["check_id"] for c in f["top_checks"]] == ["AGT-03", "AZ-AI-06"]
    assert f["top_checks"][0]["resources"] == 40
    top = f["top_assets"][0]
    assert (top["resource"], top["findings"], top["worst"]) == ("kb-1", 2, "HIGH")
    assert AI.is_ai_check("K8S-SHAI-02") and not AI.is_ai_check("SHAIX-1")


# ── runtime ──────────────────────────────────────────────────────────────────
def _row(account, target, *, rule="prompt-injection", verdict="BLOCKED", sev="HIGH",
         first=NOW - DAY, last=NOW - DAY, principal="svc", count=3, iso=True):
    return {"account": account, "target": target, "rule": rule, "verdict": verdict,
            "severity": sev, "principal": principal, "count": count,
            "reached_model": int(verdict != "BLOCKED"), "control_held": int(verdict == "BLOCKED"),
            "first_seen": _iso(first) if iso else "", "last_seen": _iso(last) if iso else "",
            "first_seen_epoch": first, "last_seen_epoch": last}


def test_runtime_rollup_keeps_names_apart_and_never_invents_a_request_count():
    rows = [_row("111", "chatgpt"), _row("222", "chatgpt", verdict="ALLOWED", sev="CRITICAL"),
            _row("111", "chatgpt", rule="pii", first=NOW - 3 * DAY, last=NOW - 2 * DAY),
            _row("111", "old", last=NOW - 40 * DAY, first=NOW - 41 * DAY),
            _row("111", "hub-dated", iso=False, count=0)]
    r = AI.runtime_rollup(rows, days=30, now=NOW)
    assert r["detections"] == 4 and r["requests"] is None and "not recorded" in r["requests_why"]
    assert r["requests_in_detections"] is None                 # one detection did not count
    assert r["dated_by"] == {"detector": 3, "hub": 1}
    assert (r["blocked"], r["reached_model"], r["block_rate"]) == (3, 1, 75.0)
    tg = {(t["account"], t["target"]): t["detections"] for t in r["top_targets"]}
    assert tg == {("111", "chatgpt"): 2, ("222", "chatgpt"): 1, ("111", "hub-dated"): 1}
    pi = next(x for x in r["top_rules"] if x["rule"] == "prompt-injection")
    assert (pi["detections"], pi["targets"], pi["worst"]) == (3, 3, "CRITICAL")
    assert sum(t["detections"] for t in r["trend"]) == 4
    assert AI.runtime_rollup(rows, days=60, now=NOW)["detections"] == 5
    assert AI.runtime_rollup([], days=7, now=NOW)["block_rate"] is None


# ── routes ───────────────────────────────────────────────────────────────────
pytestmark_api = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")


@pytestmark_api
def test_the_routes_keep_to_the_callers_workspace():
    from test_clusters_fleet import Hub, T0
    from test_dashboard_views import ACCT, _aws
    hub = Hub()
    hub.scan()
    _aws(hub, _payload({"id": "arn:agent", "kind": "BedrockAgent", "name": "sales"}))
    for i, target in enumerate(("sales-ops-agent", "chatgpt")):
        hub.svc.state.upsert_aidr_decision(ACCT, {
            "detection_id": f"d{i}", "rule": "prompt-injection", "verdict": "BLOCKED",
            "severity": "CRITICAL", "target": target, "principal": "demo", "control_held": 1,
            "count": 2, "first_seen": _iso(T0 - DAY), "last_seen": _iso(T0 - DAY)}, T0)
    a, b = hub.client("ws-a"), hub.client("ws-b")
    p = a.get("/org/ai/posture").json()
    assert p["assets"]["by_provider"]["aws"]["by_kind"] == {"BedrockAgent": 1}
    assert "kubernetes" in p["assets"]["scanned_providers"]
    assert b.get("/org/ai/posture").json()["assets"]["total"] == 0
    r = a.get("/org/ai/runtime", params={"days": 7}).json()
    assert r["detections"] == 2 and r["accounts_reporting"] == 1 and r["requests"] is None
    assert b.get("/org/ai/runtime", params={"days": 7}).json()["detections"] == 0
    assert a.get("/org/ai/runtime", params={"days": 5}).status_code == 400
