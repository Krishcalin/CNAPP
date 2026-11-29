"""The AI security dashboard's data: AI assets across every cloud, AI findings, and the
roll-ups of the AI-runtime verdict ledger.

Everything is read from what the hub already stores. Nothing here reads a cloud, and
nothing here reads a prompt (the verdict ledger is content-blind, engine/aws_aidr_lane).

WHAT AN "AI ASSET" IS HERE. An AI node in a scope's stored graph (``graph_full``): every kind
``engine/cnapp_kinds`` files under the node class "AI", plus the inference servers an
in-cluster runner reported (``engine/k8s_runner``). A scan reads more than it stores, so each
cloud's ``NOT_RECORDED`` note says what is checked but not kept as an asset (an agent's
foundation model, knowledge bases, tools). A count here is never presented as the whole
estate when the note says part of it is not recorded.

WHAT A RUNTIME ROLL-UP CAN SAY. The ledger holds one row per detection a runtime AI control
reported (verdict, rule, target, principal, severity, dates). It does not hold the requests
the control let through without a detection, so "requests" and "safe requests" are not
recorded and are returned as None with that reason, never as 0.

Pure: no I/O, no clock (``now`` is passed in).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

from engine import cnapp_kinds

#: The check-id prefixes of every AI check, per cloud (the console's AI Security dashboard
#: holds the same list; tests/test_ai_dashboard.py keeps the two identical).
AI_CHECK_PREFIXES: Dict[str, Tuple[str, ...]] = {
    "aws": ("BDR-", "AIGRD-", "AGT-", "AGY-", "TPOIS-", "AMEM-", "AGC-", "MCP-", "SM-", "MART-",
            "VEC-", "AILOG-", "SHAI-", "AITHR-", "AIDR-", "PENT-", "AISPM-", "AIPATH-",
            "TFLOW-"),
    "azure": ("AZ-AI-",),
    "gcp": ("GCP-AI-",),
    "kubernetes": ("K8S-SHAI-",),
}
ALL_AI_PREFIXES: Tuple[str, ...] = tuple(p for ps in AI_CHECK_PREFIXES.values() for p in ps)

#: What each AI node kind is, in the dashboard's words. Every AI kind in cnapp_kinds has one
#: (the test fails when a new AI kind lands without it).
ROLE = {
    "BedrockAgent": "agent", "AgentCoreRuntime": "agent",
    "VertexAgentEngine": "agent", "DialogflowAgent": "agent", "AzureAgentApplication": "agent",
    "AzureAIFoundryProject": "notebook or workspace",
    "AgentCoreGateway": "agent gateway",
    "SageMakerNotebook": "notebook or workspace", "SageMakerDomain": "notebook or workspace",
    "AzureMLWorkspace": "notebook or workspace", "VertexWorkbenchInstance": "notebook or workspace",
    "AzureAIServicesAccount": "model serving", "VertexAiEndpoint": "model serving",
    "AzureSearchService": "retrieval",
    "AIResource": "other AI resource",
}
#: The role of an inference server the in-cluster runner reported.
K8S_SERVER_ROLE = "model serving"

#: Per cloud: what a scan checks but does not keep as an asset, so a count is read as what
#: it is. Each sentence names the module that decides it.
NOT_RECORDED = {
    "aws": ("Bedrock agents with their model, knowledge-base links and action groups, "
            "knowledge bases, the AgentCore estate and gateway targets are stored by scans "
            "from this version on (the AI inventory); an account scanned before that has "
            "none until its next scan. SageMaker models carry the endpoints that serve them, "
            "so deployed and not-deployed models are told apart. The creator of each "
            "resource is not stored."),
    "azure": ("Every Azure OpenAI / AI Foundry account, Foundry project, Azure ML workspace "
              "and AI Search service the inventory read is an asset; one without a managed "
              "identity is on no path. Foundry agent applications are assets, followed "
              "through the Entra agent identities they run as. Model deployments are checked "
              "(AZ-AI-06) but not stored as assets. Agents not published in an agent "
              "application, and every thread, run and message, are not read."),
    "gcp": ("Vertex AI endpoints, Workbench instances, Agent Engine agents and Dialogflow "
            "CX agents are stored; an Agent Engine agent is followed through the service "
            "account it runs as. Models that are not deployed, datasets and indexes appear "
            "only in GCP-AI findings. Agent sessions, memories and conversations are not "
            "read."),
    "kubernetes": ("Inference servers come from the in-cluster runner. A cluster with no "
                   "runner report is counted as unread, not as having none."),
    "oracle": "No AI resources are read on Oracle Cloud.",
    "alibaba": "No AI resources are read on Alibaba Cloud.",
}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}


def ai_kinds() -> Dict[str, str]:
    """kind -> provider, for every node kind of class "AI"."""
    return {k: i.provider for k, i in cnapp_kinds.KINDS.items() if i.node_class == "AI"}


def is_ai_check(check_id: str) -> bool:
    c = str(check_id or "").upper()
    return any(c.startswith(p) for p in ALL_AI_PREFIXES)


def _top(rows: List[dict], top: int, key: str) -> dict:
    return {key: rows[:top], f"{key}_total": len(rows), f"{key}_truncated": len(rows) > top}


# ── assets ──────────────────────────────────────────────────────────────────
def ai_assets(per_scope: Iterable[Tuple[str, str, dict]],
              clusters: Iterable[Tuple[str, str, List[dict]]] = (), *, top: int = 50) -> dict:
    """AI assets from ``(scope_uid, provider, payload)`` and ``(cluster scope_uid, runner
    state, servers)``. A provider with a scanned scope and no AI node has a real 0; a
    provider with no scanned scope is not in ``scanned_providers``."""
    kinds = ai_kinds()
    by_provider: Dict[str, dict] = {}
    by_role: Dict[str, int] = {}
    rows: List[dict] = []
    scanned: Dict[str, int] = {}
    for uid, provider, payload in per_scope:
        scanned[provider] = scanned.get(provider, 0) + 1
        prov = by_provider.setdefault(provider, {"total": 0, "by_kind": {}})
        for n in ((payload or {}).get("graph_full") or {}).get("nodes") or ():
            kind = n.get("kind")
            if kind not in kinds:
                continue
            role = ROLE.get(kind, "other AI resource")
            prov["total"] += 1
            prov["by_kind"][kind] = prov["by_kind"].get(kind, 0) + 1
            by_role[role] = by_role.get(role, 0) + 1
            rows.append({"scope_uid": uid, "provider": provider, "kind": kind, "role": role,
                         "id": n.get("id"), "name": n.get("name") or n.get("id"),
                         "service": n.get("ai_kind"),
                         "network_exposed": n.get("network_exposed"),
                         "egress_unrestricted": n.get("egress_unrestricted")})
    k8s = {"clusters_read": 0, "clusters_unread": 0, "servers": 0, "unauthenticated": 0}
    for uid, state, servers in clusters:
        if state != "read":
            k8s["clusters_unread"] += 1
            continue
        k8s["clusters_read"] += 1
        prov = by_provider.setdefault("kubernetes", {"total": 0, "by_kind": {}})
        for s in servers or ():
            kind = f"inference:{s.get('kind') or 'unknown'}"
            k8s["servers"] += 1
            k8s["unauthenticated"] += int(s.get("unauthenticated") is True)
            prov["total"] += 1
            prov["by_kind"][kind] = prov["by_kind"].get(kind, 0) + 1
            by_role[K8S_SERVER_ROLE] = by_role.get(K8S_SERVER_ROLE, 0) + 1
            rows.append({"scope_uid": uid, "provider": "kubernetes", "kind": kind,
                         "role": K8S_SERVER_ROLE,
                         "id": f"{uid}/{s.get('namespace')}/{s.get('pod')}",
                         "name": f"{s.get('namespace')}/{s.get('pod')}",
                         "service": s.get("kind"), "version": s.get("version") or None,
                         "network_exposed": None,
                         "unauthenticated": s.get("unauthenticated")})
    rows.sort(key=lambda r: (r["provider"], r["role"], str(r["name"])))
    providers = sorted(set(scanned) | set(by_provider))
    return {"total": len(rows), "by_provider": by_provider,
            "by_role": dict(sorted(by_role.items(), key=lambda kv: -kv[1])),
            "scanned_providers": {p: scanned.get(p, 0) for p in sorted(scanned)},
            "exposed": sum(1 for r in rows if r.get("network_exposed") is True),
            "kubernetes": k8s, "not_recorded": {p: NOT_RECORDED[p] for p in providers
                                                if p in NOT_RECORDED},
            **_top(rows, top, "assets")}


# ── the stored AWS AI inventory (engine/cnapp_ai_inventory) ──────────────────
def ai_inventory(per_scope: Iterable[Tuple[str, str, dict]], *, top: int = 50) -> dict:
    """Agents with their model, knowledge bases and tools; the knowledge bases and tools
    connected to agents; the AgentCore estate; and every region whose list read did not
    answer. An account scanned before the inventory existed is counted apart, never as
    having no AI."""
    agents, kb_links, tools, targets, unread, models = [], [], [], [], [], []
    by_model: Dict[str, int] = {}
    agentcore: Dict[str, int] = {}
    with_inv, without = 0, []
    kb_total = 0
    for uid, provider, payload in per_scope:
        if provider != "aws":
            continue
        inv = (payload or {}).get("ai_inventory")
        if not isinstance(inv, dict):
            without.append(uid)
            continue
        with_inv += 1
        kb_total += int(inv.get("knowledge_bases_total") or 0)
        kb_by_id = {(k.get("region"), k.get("id")): k for k in inv.get("knowledge_bases") or ()}
        for fam, l in (inv.get("listed") or {}).items():
            for region, why in (l.get("unread") or {}).items():
                unread.append({"scope_uid": uid, "family": fam, "region": region, "why": why})
        for kind, c in (inv.get("agentcore") or {}).items():
            agentcore[kind] = agentcore.get(kind, 0) + int((c or {}).get("count") or 0)
        for a in inv.get("agents") or ():
            model = a.get("foundation_model") or "not stated"
            by_model[model] = by_model.get(model, 0) + 1
            links, groups = a.get("knowledge_bases"), a.get("action_groups")
            agents.append({"scope_uid": uid, "name": a.get("name"), "region": a.get("region"),
                           "status": a.get("status"), "foundation_model": a.get("foundation_model"),
                           "guardrail_id": a.get("guardrail_id"),
                           "knowledge_bases": None if links is None else len(links),
                           "knowledge_bases_why": a.get("knowledge_bases_why"),
                           "tools": None if groups is None else len(groups),
                           "tools_why": a.get("action_groups_why")})
            for k in links or ():
                kb = kb_by_id.get((a.get("region"), k.get("id"))) or {}
                kb_links.append({"scope_uid": uid, "agent": a.get("name"),
                                 "knowledge_base": kb.get("name") or k.get("id"),
                                 "state": k.get("state"), "storage_type": kb.get("storage_type")})
            for g in groups or ():
                tools.append({"scope_uid": uid, "agent": a.get("name"), "name": g.get("name"),
                              "executor": g.get("executor"),
                              "lambda_function": g.get("lambda_function"),
                              "state": g.get("state")})
        for t in inv.get("gateway_targets") or ():
            targets.append({"scope_uid": uid, **t})
        for m in inv.get("sagemaker_models") or ():
            models.append({"scope_uid": uid, **m})
    return {"scopes_with_inventory": with_inv, "scopes_without_inventory": len(without),
            "scopes_without_why": ("scanned before the AI inventory was stored: the next "
                                   "scan stores it") if without else None,
            "by_model": dict(sorted(by_model.items(), key=lambda kv: -kv[1])),
            "knowledge_bases_total": kb_total, "agentcore": agentcore, "unread": unread,
            "federated_targets": sum(1 for t in targets if t.get("federated")),
            # deployed: an endpoint serves it; not deployed: every endpoint was read and
            # none does; not established: an endpoint's detail could not be read
            "sagemaker_deployment": {
                "deployed": sum(1 for m in models if m.get("deployed") is True),
                "not_deployed": sum(1 for m in models if m.get("deployed") is False),
                "not_established": sum(1 for m in models if m.get("deployed") is None)},
            **_top(models, top, "sagemaker_models"),
            **_top(agents, top, "agents"), **_top(kb_links, top, "knowledge_base_links"),
            **_top(tools, top, "agent_tools"), **_top(targets, top, "gateway_targets")}


# ── findings ────────────────────────────────────────────────────────────────
def ai_findings(per_scope: Iterable[Tuple[str, str, dict]], *, top: int = 10) -> dict:
    """AI findings from each scope's finding catalog (FAIL and WARN checks): by severity, by
    cloud, the checks with the most failing resources, and the resources with the most AI
    findings. ``resources`` counts a check's DISTINCT resources (the catalog's ``distinct``)."""
    by_sev = {s: 0 for s in SEVERITIES}
    by_provider: Dict[str, int] = {}
    checks: Dict[Tuple[str, str], dict] = {}
    assets: Dict[Tuple[str, str], dict] = {}
    for uid, provider, payload in per_scope:
        for e in (payload or {}).get("finding_catalog") or ():
            cid = e.get("check_id") or ""
            if not is_ai_check(cid) or e.get("status") not in (None, "FAIL", "WARN"):
                continue
            sev = str(e.get("severity") or "").upper()
            by_sev[sev if sev in by_sev else "INFO"] += 1
            by_provider[provider] = by_provider.get(provider, 0) + 1
            n = int(e.get("distinct") or len(e.get("affected") or []) or 0)
            c = checks.setdefault((provider, cid), {
                "check_id": cid, "provider": provider, "severity": sev or None,
                "section": e.get("section"), "status": e.get("status"), "scopes": 0,
                "resources": 0})
            c["scopes"] += 1
            c["resources"] += n
            if e.get("status") == "FAIL":
                c["status"] = "FAIL"
            for res in e.get("affected") or ():
                a = assets.setdefault((uid, str(res)), {"scope_uid": uid, "provider": provider,
                                                        "resource": str(res), "findings": 0,
                                                        "worst": None})
                a["findings"] += 1
                if sev in _SEV_RANK and (a["worst"] is None or _SEV_RANK[sev] < _SEV_RANK[a["worst"]]):
                    a["worst"] = sev
    ck = sorted(checks.values(), key=lambda c: (-c["resources"], _SEV_RANK.get(c["severity"], 9),
                                                c["check_id"]))
    at = sorted(assets.values(), key=lambda a: (-a["findings"], _SEV_RANK.get(a["worst"], 9),
                                                a["resource"]))
    return {"checks_failing": len(ck), "by_severity": by_sev,
            "by_provider": dict(sorted(by_provider.items())),
            **_top(ck, top, "top_checks"), **_top(at, top, "top_assets"),
            # the catalog keeps at most 25 resource names per check, so the asset ranking is
            # over those names; a check's full count is its "resources"
            "assets_basis": "the resource names each finding lists (at most 25 per check)"}


# ── runtime verdicts ────────────────────────────────────────────────────────
WINDOWS = (7, 30, 60)
REQUESTS_NOT_RECORDED = ("The runtime control reports detections, not every request it "
                         "checked, so the number of requests and of safe requests is not "
                         "recorded. A control that sends request counts (D39) fills it.")


def _when(iso, fallback) -> Tuple[Optional[int], str]:
    """(epoch, basis): the detector's own ISO 8601 time when it parses, else the time the
    hub recorded the verdict."""
    s = str(iso or "").strip()
    if s:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return int(d.timestamp()), "detector"
        except ValueError:
            pass
    return (int(fallback) if fallback is not None else None), "hub"


def _day(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d")


def _traffic(traffic: Iterable[dict], since: int) -> dict:
    """The control's own request counts (D39) for windows that END in the period; a window
    that began before the period is counted whole, and the response says so. With no
    count sent, every figure is None with its reason, never 0."""
    rows = [t for t in traffic or () if int(t.get("window_end_epoch") or 0) >= since]
    if not rows:
        return {"requests": None, "requests_blocked": None, "requests_flagged": None,
                "requests_why": REQUESTS_NOT_RECORDED, "traffic_windows": 0,
                "traffic_note": None}
    straddle = sum(1 for t in rows if int(t.get("window_start_epoch") or 0) < since)
    return {"requests": sum(int(t.get("requests") or 0) for t in rows),
            "requests_blocked": sum(int(t.get("blocked") or 0) for t in rows),
            "requests_flagged": sum(int(t.get("flagged") or 0) for t in rows),
            "requests_why": None, "traffic_windows": len(rows),
            "traffic_note": (f"{straddle} reported window(s) began before the period and are "
                             f"counted whole" if straddle else None)}


def runtime_rollup(rows: Iterable[dict], *, days: int, now: int, top: int = 5,
                   traffic: Iterable[dict] = ()) -> dict:
    """Roll-ups of the verdict ledger over the last ``days``: rules, targets and principals
    by detections, severity, and a daily trend. A row is in the window when it was last seen
    in it; it is placed on the day it was first seen (the window's first day when earlier).
    Rows carry ``account``; a target is keyed by account and name, so one name in two
    accounts is two rows, never merged."""
    since = int(now) - int(days) * 86400
    by_sev = {s: 0 for s in SEVERITIES}
    by_verdict = {"BLOCKED": 0, "FLAGGED": 0, "ALLOWED": 0}
    rules: Dict[str, dict] = {}
    targets: Dict[Tuple[str, str], dict] = {}
    principals: Dict[Tuple[str, str], dict] = {}
    trend: Dict[str, dict] = {}
    basis = {"detector": 0, "hub": 0}
    n = requests = undated = 0
    requests_known = True
    for r in rows:
        last, b = _when(r.get("last_seen"), r.get("last_seen_epoch"))
        if last is None:
            undated += 1
            continue
        if last < since:
            continue
        first, _ = _when(r.get("first_seen"), r.get("first_seen_epoch"))
        basis[b] += 1
        n += 1
        sev = str(r.get("severity") or "").upper()
        sev = sev if sev in by_sev else "INFO"
        by_sev[sev] += 1
        v = r.get("verdict")
        if v in by_verdict:
            by_verdict[v] += 1
        if int(r.get("count") or 0) > 0:
            requests += int(r["count"])
        else:
            requests_known = False
        blocked = bool(r.get("control_held"))
        reached = bool(r.get("reached_model"))
        acct, tgt = str(r.get("account") or ""), str(r.get("target") or "")

        def bump(d: dict) -> None:
            d["detections"] += 1
            d["blocked"] += int(blocked)
            d["reached_model"] += int(reached)
            if d["worst"] is None or _SEV_RANK[sev] < _SEV_RANK[d["worst"]]:
                d["worst"] = sev
        rule = str(r.get("rule") or "")
        x = rules.setdefault(rule, {"rule": rule or None, "detections": 0, "blocked": 0,
                                    "reached_model": 0, "worst": None, "_targets": set()})
        bump(x)
        if tgt:
            x["_targets"].add((acct, tgt))
        bump(targets.setdefault((acct, tgt), {"account": acct, "target": tgt or None,
                                              "detections": 0, "blocked": 0,
                                              "reached_model": 0, "worst": None}))
        p = str(r.get("principal") or "")
        bump(principals.setdefault((acct, p), {"account": acct, "principal": p or None,
                                               "detections": 0, "blocked": 0,
                                               "reached_model": 0, "worst": None}))
        day = _day(max(first if first is not None else last, since))
        t = trend.setdefault(day, {"day": day, "detections": 0, "blocked": 0,
                                   "reached_model": 0})
        t["detections"] += 1
        t["blocked"] += int(blocked)
        t["reached_model"] += int(reached)
    rule_rows = []
    for x in rules.values():
        x["targets"] = len(x.pop("_targets"))
        rule_rows.append(x)

    def rank(rows_: List[dict]) -> List[dict]:
        return sorted(rows_, key=lambda d: (-d["detections"], _SEV_RANK.get(d["worst"], 9),
                                            str(d.get("rule") or d.get("target")
                                                or d.get("principal") or "")))
    # the same rule as aws_aidr_lane.summarize: blocked is "the control held", reached is
    # "the request reached the model", and the block rate is blocked / (blocked + reached)
    held = sum(t["blocked"] for t in trend.values())
    reached_n = sum(t["reached_model"] for t in trend.values())
    denom = held + reached_n
    return {"days": int(days), "since": since, "detections": n,
            "by_verdict": by_verdict, "by_severity": by_sev,
            "blocked": held, "reached_model": reached_n,
            "block_rate": round(100.0 * held / denom, 1) if denom else None,
            "targets_seen": len(targets), "principals_seen": len(principals),
            "requests_in_detections": requests if requests_known and n else None,
            "requests_in_detections_why": (None if requests_known and n else
                                           "a detector did not count the requests in some "
                                           "detections" if n else "no detection in the window"),
            **_traffic(traffic, since),
            "dated_by": basis, "undated": undated,
            "trend": [trend[d] for d in sorted(trend)],
            **_top(rank(rule_rows), top, "top_rules"),
            **_top(rank(list(targets.values())), top, "top_targets"),
            **_top(rank(list(principals.values())), top, "top_principals")}
