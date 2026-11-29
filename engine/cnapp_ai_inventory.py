"""The AI assets a scan read, kept as data (the ``ai_inventory`` key of a scan payload).

The AWS scanner reads Bedrock agents, their knowledge-base links and action groups,
knowledge bases and the AgentCore estate to grade them, and used to keep none of it: the
facts lived only in finding messages. This module is where the scanner hands those
responses over, so the hub can show which model an agent runs, which knowledge bases and
tools it is connected to, and what AgentCore holds. Nothing here reads a cloud: every
record is built from a response the scanner already received.

FIELD NAMES are botocore 1.43.51's: bedrock-agent ``GetAgent.agent`` (``agentArn``,
``agentName``, ``agentStatus``, ``foundationModel``, ``guardrailConfiguration``,
``agentResourceRoleArn``), ``ListAgentKnowledgeBases`` (``knowledgeBaseId``,
``knowledgeBaseState``), ``GetAgentActionGroup.agentActionGroup`` (``actionGroupName``,
``actionGroupState``, ``actionGroupExecutor`` = ``lambda`` | ``customControl``),
``ListKnowledgeBases`` / ``GetKnowledgeBase`` (``storageConfiguration.type``), and each
bedrock-agentcore-control list summary (``AGENTCORE_FIELDS``).

NEVER A FALSE "NONE". A link the scanner could not read is ``None`` with the reason beside
it (``knowledge_bases_why``), never an empty list; an empty list means the read answered
with nothing. Every family is bounded, and a cut says so (``*_total``, ``*_truncated``).
Pure: no I/O.
"""
from __future__ import annotations

from typing import Dict, List, Optional

VERSION = 1
#: The families whose list read decides whether an empty answer is a real 0.
FAMILIES = ("agents", "knowledge_bases", "agentcore", "sagemaker")
#: The most records kept per family; past it the family says it was cut.
MAX_ITEMS = 500

#: Per AgentCore kind: (name field, id field, arn field) in its list summary, as botocore
#: names them. A field the summary does not have is None.
AGENTCORE_FIELDS = {
    "AgentCoreRuntime": ("agentRuntimeName", "agentRuntimeId", "agentRuntimeArn"),
    "AgentCoreGateway": ("name", "gatewayId", None),
    "AgentCoreMemory": (None, "id", "arn"),
    "AgentCoreBrowser": ("name", "browserId", "browserArn"),
    "AgentCoreCodeInterpreter": ("name", "codeInterpreterId", "codeInterpreterArn"),
    "AgentCoreWorkloadIdentity": ("name", None, "workloadIdentityArn"),
    "AgentCoreOauth2Provider": ("name", None, "credentialProviderArn"),
    "AgentCoreApiKeyProvider": ("name", None, "credentialProviderArn"),
}


def _s(v, n: int = 256) -> Optional[str]:
    if v is None:
        return None
    s = str(v)
    return s[:n] if s else None


def _cut(rows: List[dict], key: str) -> dict:
    return {key: rows[:MAX_ITEMS], f"{key}_total": len(rows),
            f"{key}_truncated": len(rows) > MAX_ITEMS}


class AiInventory:
    """Collects what the scanner read; ``to_dict`` is what the payload stores."""

    def __init__(self):
        self._agents: Dict[str, dict] = {}
        self._kbs: Dict[str, dict] = {}
        self._agentcore: Dict[str, Dict[str, dict]] = {k: {} for k in AGENTCORE_FIELDS}
        self._targets: List[dict] = []
        self._models: Dict[str, dict] = {}
        # per family, the regions whose listing answered, and the ones that did not (why)
        self._listed: Dict[str, set] = {f: set() for f in FAMILIES}
        self._unlisted: Dict[str, Dict[str, str]] = {f: {} for f in FAMILIES}

    def listed(self, family: str, region: str) -> None:
        """The family's list read answered in ``region`` (an empty answer is a real 0)."""
        self._listed[family].add(str(region))
        self._unlisted[family].pop(str(region), None)

    def unlisted(self, family: str, region: str, why: str) -> None:
        """The family's list read did not answer in ``region``: its 0 there is unknown."""
        if str(region) not in self._listed[family]:
            self._unlisted[family][str(region)] = _s(why, 300) or "not read"

    # ── Bedrock agents ──────────────────────────────────────────────────────
    def agent(self, region: str, detail: dict) -> str:
        """One ``GetAgent.agent``; returns the key its links are recorded under."""
        d = detail if isinstance(detail, dict) else {}
        key = d.get("agentArn") or f"{region}:{d.get('agentId')}"
        guard = d.get("guardrailConfiguration") or {}
        self._agents[key] = {
            "key": key, "id": _s(d.get("agentId")), "name": _s(d.get("agentName")),
            "arn": _s(d.get("agentArn")), "region": _s(region),
            "status": _s(d.get("agentStatus")),
            "foundation_model": _s(d.get("foundationModel")),
            "guardrail_id": _s(guard.get("guardrailIdentifier")),
            "guardrail_version": _s(guard.get("guardrailVersion")),
            "role_arn": _s(d.get("agentResourceRoleArn")),
            "knowledge_bases": None, "knowledge_bases_why": "not read by this scan",
            "action_groups": None, "action_groups_why": "not read by this scan",
        }
        return key

    def action_groups(self, agent_key: str, details: List[dict]) -> None:
        """The agent's ``GetAgentActionGroup.agentActionGroup`` records."""
        a = self._agents.get(agent_key)
        if a is None:
            return
        rows = []
        for g in details or ():
            if not isinstance(g, dict):
                continue
            ex = g.get("actionGroupExecutor") or {}
            fn = ex.get("lambda") if isinstance(ex, dict) else None
            rows.append({"name": _s(g.get("actionGroupName")), "id": _s(g.get("actionGroupId")),
                         "state": _s(g.get("actionGroupState")),
                         "executor": ("lambda" if fn else "custom_control"
                                      if isinstance(ex, dict) and ex.get("customControl")
                                      else None),
                         "custom_control": _s(ex.get("customControl")) if isinstance(ex, dict) else None,
                         "lambda_function": _s(str(fn).split(":")[-1]) if fn else None})
        a["action_groups"], a["action_groups_why"] = rows, None

    def action_groups_unread(self, agent_key: str, why: str) -> None:
        a = self._agents.get(agent_key)
        if a is not None:
            a["action_groups"], a["action_groups_why"] = None, _s(why, 300)

    def agent_knowledge_bases(self, agent_key: str, summaries: List[dict]) -> None:
        """The agent's ``ListAgentKnowledgeBases`` summaries (DRAFT version)."""
        a = self._agents.get(agent_key)
        if a is None:
            return
        a["knowledge_bases"] = [{"id": _s(k.get("knowledgeBaseId")),
                                 "state": _s(k.get("knowledgeBaseState"))}
                                for k in summaries or () if isinstance(k, dict)]
        a["knowledge_bases_why"] = None

    def agent_knowledge_bases_unread(self, agent_key: str, why: str) -> None:
        a = self._agents.get(agent_key)
        if a is not None:
            a["knowledge_bases"], a["knowledge_bases_why"] = None, _s(why, 300)

    # ── knowledge bases ─────────────────────────────────────────────────────
    def knowledge_base(self, region: str, summary: dict, detail: Optional[dict] = None) -> None:
        s = summary if isinstance(summary, dict) else {}
        d = detail if isinstance(detail, dict) else {}
        kid = s.get("knowledgeBaseId") or d.get("knowledgeBaseId")
        if not kid:
            return
        storage = (d.get("storageConfiguration") or {}).get("type") if d else None
        self._kbs[f"{region}:{kid}"] = {
            "id": _s(kid), "name": _s(s.get("name") or d.get("name")), "region": _s(region),
            "arn": _s(d.get("knowledgeBaseArn")), "status": _s(s.get("status") or d.get("status")),
            "storage_type": _s(storage),
            "storage_why": None if storage else ("the knowledge base's detail was not read"
                                                 if not d else "not stated in the detail")}

    # ── AgentCore ───────────────────────────────────────────────────────────
    def agentcore(self, region: str, kind: str, summaries: List[dict]) -> None:
        fields = AGENTCORE_FIELDS.get(kind)
        if fields is None:
            return
        nf, idf, af = fields
        for s in summaries or ():
            if not isinstance(s, dict):
                continue
            rid = (s.get(idf) if idf else None) or (s.get(af) if af else None) or \
                (s.get(nf) if nf else None)
            if not rid:
                continue
            row = {"name": _s(s.get(nf)) if nf else None, "id": _s(s.get(idf)) if idf else None,
                   "arn": _s(s.get(af)) if af else None, "region": _s(region),
                   "status": _s(s.get("status"))}
            if kind == "AgentCoreGateway":
                row["authorizer_type"] = _s(s.get("authorizerType"))
                row["protocol_type"] = _s(s.get("protocolType"))
            if kind == "AgentCoreOauth2Provider":
                row["vendor"] = _s(s.get("credentialProviderVendor"))
            self._agentcore[kind][f"{region}:{rid}"] = row

    def gateway_target(self, region: str, gateway: str, assessment: dict) -> None:
        """One ``aws_mcp.assess_target`` result: what the target is and, when it federates
        an MCP server, the endpoint's host. The endpoint's path and query are not kept."""
        a = assessment if isinstance(assessment, dict) else {}
        self._targets.append({"gateway": _s(gateway), "region": _s(region),
                              "name": _s(a.get("name")), "kind": _s(a.get("kind")),
                              "federated": bool(a.get("federated")),
                              "host": _s(a.get("host")) if a.get("federated") else None,
                              "plaintext": bool(a.get("plaintext"))})

    # ── SageMaker models ────────────────────────────────────────────────────
    def sagemaker(self, region: str, models: List[dict], served: Dict[str, List[dict]],
                  failed_endpoints: List[str]) -> None:
        """``ListModels`` rows, with the endpoints that serve each (from DescribeEndpoint and
        DescribeEndpointConfig). ``deployed`` is True when an endpoint serves the model,
        False only when every endpoint's detail was read and none does, and None (not
        established) when an endpoint's detail could not be read."""
        for m in models or ():
            if not isinstance(m, dict) or not m.get("ModelName"):
                continue
            name = m["ModelName"]
            eps = list(served.get(name) or [])
            deployed = True if eps else (None if failed_endpoints else False)
            self._models[f"{region}:{name}"] = {
                "name": _s(name), "arn": _s(m.get("ModelArn")), "region": _s(region),
                "deployed": deployed, "endpoints": eps,
                "in_service": any(e.get("status") == "InService" for e in eps),
                "deployed_why": (None if deployed is not None else
                                 f"{len(failed_endpoints)} endpoint(s) could not be read: "
                                 f"{', '.join(sorted(failed_endpoints)[:5])}")}

    # ── the stored form ─────────────────────────────────────────────────────
    def to_dict(self) -> dict:
        agents = sorted(self._agents.values(), key=lambda a: (a["region"] or "", a["name"] or ""))
        kbs = sorted(self._kbs.values(), key=lambda k: (k["region"] or "", k["name"] or ""))
        agentcore = {}
        for kind, rows in self._agentcore.items():
            items = sorted(rows.values(), key=lambda r: (r["region"] or "", r["name"] or r["id"] or ""))
            agentcore[kind] = {"count": len(items), "items": items[:MAX_ITEMS],
                               "truncated": len(items) > MAX_ITEMS}
        return {"version": VERSION,
                "listed": {f: {"regions": sorted(self._listed[f]),
                               "unread": dict(sorted(self._unlisted[f].items()))}
                           for f in FAMILIES},
                **_cut(agents, "agents"), **_cut(kbs, "knowledge_bases"),
                "agentcore": agentcore, **_cut(self._targets, "gateway_targets"),
                **_cut(sorted(self._models.values(),
                              key=lambda r: (r["region"] or "", r["name"] or "")),
                       "sagemaker_models")}
