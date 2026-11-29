"""A stand-in for Azure Resource Graph, for the Azure plugin's offline tests: the
``engine/azure_inventory.ResourceGraphSource`` interface, answered from a scripted estate.

It recognises only the queries ``engine/azure_inventory`` actually sends (by their exact
KQL), so a query the module does not define fails loudly instead of returning nothing.
Like tests/_fake_aws.py it can refuse, throttle, truncate and paginate, which is what the
plugin conformance suite needs:

  * ``deny``      query names that raise ReadDenied ("subscriptions" is the visibility read);
  * ``throttle``  query names that raise ReadThrottled;
  * ``truncate``  query names whose first page says resultTruncated;
  * ``page_size`` rows per page, with a skip token to the next. 0 means one page.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from engine.azure_inventory import FIC_ACTION, QUERIES, SUBSCRIPTIONS_KQL
from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable

SUB = "0b1f6471-1bf0-4dda-aec3-111122223333"
SCOPE = f"azure.sub.{SUB}"
_BY_KQL = {q.kql: name for name, q in QUERIES.items()}
_BY_KQL[SUBSCRIPTIONS_KQL] = "subscriptions"


class FakeResourceGraph:
    def __init__(self, estate: Optional[Dict[str, List[dict]]] = None, *,
                 subscriptions: Iterable[str] = (SUB,), deny: Iterable[str] = (),
                 deny_all: bool = False, throttle: Iterable[str] = (),
                 truncate: Iterable[str] = (), page_size: int = 0):
        self.estate = {k: list(v) for k, v in (estate or {}).items()}
        self.subscriptions = [{"subscriptionId": s, "name": f"sub-{s[:4]}"}
                              for s in subscriptions]
        self.deny, self.deny_all = set(deny), deny_all
        self.throttle, self.truncate = set(throttle), set(truncate)
        self.page_size = page_size
        self.calls: List[str] = []
        self.split = 0

    def query(self, kql: str, skip_token: Optional[str] = None) -> Page:
        name = _BY_KQL.get(kql)
        if name is None:
            raise AssertionError(f"the fake does not know this query: {kql!r}")
        self.calls.append(name)
        if self.deny_all or name in self.deny:
            raise ReadDenied("Microsoft.ResourceGraph/resources/read", "scripted")
        if name in self.throttle:
            raise ReadThrottled("scripted")
        rows = self.subscriptions if name == "subscriptions" else self.estate.get(name, [])
        if name in self.truncate:
            return Page(rows=rows[:1], truncated=True)
        if not self.page_size or len(rows) <= self.page_size:
            return Page(rows=list(rows))
        start = int(skip_token or 0)
        end = start + self.page_size
        if start == 0:
            self.split += 1
        return Page(rows=rows[start:end], next_token=str(end) if end < len(rows) else None)


# ── estate builders: rows in Resource Graph's objectArray shape ──────────────
def _row(rtype, name, *, sub=SUB, rg="rg-app", properties=None, sku=None, identity=None,
         kind="", tags=None):
    rid = (f"/subscriptions/{sub}/resourceGroups/{rg}/providers/"
           f"{rtype}/{name}")
    return {"id": rid, "name": name, "type": rtype.lower(), "location": "eastus",
            "subscriptionId": sub, "resourceGroup": rg, "tags": dict(tags or {}),
            "kind": kind, "sku": sku or {}, "identity": identity or {},
            "properties": properties or {}}


def deny_assignment(name, principals=(("00000000-0000-0000-0000-000000000000", "SystemDefined"),),
                    actions=("*/write",), not_actions=(), *, scope=None, exclude=(),
                    condition=None, child=False):
    """One deny assignment, as DenyAssignments_List (2022-04-01) returns it. The default
    principal is everyone (an empty GUID of type SystemDefined)."""
    scope = scope if scope is not None else f"/subscriptions/{SUB}"
    props = {"denyAssignmentName": name, "scope": scope,
             "permissions": [{"actions": list(actions), "notActions": list(not_actions),
                              "dataActions": [], "notDataActions": []}],
             "principals": [{"id": i, "type": t} for i, t in principals],
             "excludePrincipals": [{"id": i, "type": "ServicePrincipal"} for i in exclude],
             "isSystemProtected": True, "doNotApplyToChildScopes": child}
    if condition:
        props.update(condition=condition, conditionVersion="2.0")
    return {"id": f"{scope}/providers/Microsoft.Authorization/denyAssignments/{name}",
            "name": name, "type": "Microsoft.Authorization/denyAssignments", "properties": props}


def activation_policy(role, *, approval=False, enabled=(), auth_context=False, scope=None):
    """One role's PIM policy assignment with its effectiveRules, as
    RoleManagementPolicyAssignments_ListForScope (2020-10-01) returns it."""
    scope = scope if scope is not None else f"/subscriptions/{SUB}"
    target = {"caller": "EndUser", "operations": ["All"], "level": "Assignment"}
    rules = [{"id": "Approval_EndUser_Assignment", "ruleType": "RoleManagementPolicyApprovalRule",
              "setting": {"isApprovalRequired": approval, "approvalMode": "SingleStage"},
              "target": target},
             {"id": "Enablement_EndUser_Assignment",
              "ruleType": "RoleManagementPolicyEnablementRule", "enabledRules": list(enabled),
              "target": target},
             {"id": "AuthenticationContext_EndUser_Assignment",
              "ruleType": "RoleManagementPolicyAuthenticationContextRule",
              "isEnabled": auth_context, "target": target}]
    return {"id": f"{scope}/providers/Microsoft.Authorization/roleManagementPolicyAssignments/"
                  f"{role[:8]}", "name": role[:8],
            "properties": {"scope": scope, "roleDefinitionId": f"{scope}/providers/"
                           f"Microsoft.Authorization/roleDefinitions/{role}",
                           "policyId": f"{scope}/providers/Microsoft.Authorization/"
                                       f"roleManagementPolicies/{role[:8]}",
                           "effectiveRules": rules}}


def eligibility(principal, role, scope=None, *, ptype="User"):
    """One PIM-eligible role assignment, as RoleEligibilityScheduleInstances_ListForScope
    (2020-10-01) returns it."""
    scope = scope if scope is not None else f"/subscriptions/{SUB}"
    name = f"{principal}-{role[:8]}-eligible"
    return {"id": f"{scope.rstrip('/')}/providers/Microsoft.Authorization/"
                  f"roleEligibilityScheduleInstances/{name}", "name": name,
            "type": "Microsoft.Authorization/roleEligibilityScheduleInstances",
            "properties": {"scope": scope, "principalId": principal, "principalType": ptype,
                           "roleDefinitionId": f"{scope.rstrip('/')}/providers/"
                                               f"Microsoft.Authorization/roleDefinitions/{role}",
                           "status": "Provisioned", "memberType": "Direct",
                           "startDateTime": "2026-01-01T00:00:00Z", "endDateTime": None}}


def rid(rtype, name, sub=SUB, rg="rg-app"):
    return f"/subscriptions/{sub}/resourceGroups/{rg}/providers/{rtype}/{name}"


# ── the access graph (Azure slice 5) ─────────────────────────────────────────
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
NSG_T, PIP_T = "Microsoft.Network/networkSecurityGroups", "Microsoft.Network/publicIPAddresses"
NIC_T, VM_T = "Microsoft.Network/networkInterfaces", "Microsoft.Compute/virtualMachines"
VNET_T = "Microsoft.Network/virtualNetworks"


def vm(name, *, nics, principal=None, user_assigned=()):
    identity = {}
    if principal:
        identity.update(type="SystemAssigned", principalId=principal)
    if user_assigned:
        identity["type"] = (identity.get("type", "") + ", UserAssigned").lstrip(", ")
        identity["userAssignedIdentities"] = {
            rid("Microsoft.ManagedIdentity/userAssignedIdentities", f"uai-{p}"): {"principalId": p}
            for p in user_assigned}
    return _row(VM_T, name, identity=identity, properties={"networkProfile": {
        "networkInterfaces": [{"id": rid(NIC_T, n)} for n in nics]}})


def nic(name, *, vm_name=None, public_ip=None, subnet=None, nsg_name=None):
    cfg = {}
    if public_ip:
        cfg["publicIPAddress"] = {"id": rid(PIP_T, public_ip)}
    if subnet:
        cfg["subnet"] = {"id": subnet}
    props = {"ipConfigurations": [{"name": "ipconfig1", "properties": cfg}]}
    if nsg_name:
        props["networkSecurityGroup"] = {"id": rid(NSG_T, nsg_name)}
    if vm_name:
        props["virtualMachine"] = {"id": rid(VM_T, vm_name)}
    return _row(NIC_T, name, properties=props)


def vnet(name, **subnets):
    """subnets: subnet name -> the name of its NSG, or None."""
    vid = rid(VNET_T, name)
    return _row(VNET_T, name, properties={"subnets": [
        {"id": f"{vid}/subnets/{sn}", "name": sn, "properties": (
            {"networkSecurityGroup": {"id": rid(NSG_T, n)}} if n else {})}
        for sn, n in subnets.items()]})


def subnet_id(vnet_name, subnet):
    return f"{rid(VNET_T, vnet_name)}/subnets/{subnet}"


def role_assignment(principal, role, scope=None, *, condition=None, name=None):
    scope = scope if scope is not None else f"/subscriptions/{SUB}"
    props = {"principalId": principal, "principalType": "ServicePrincipal",
             "roleDefinitionId": f"{scope.rstrip('/')}/providers/Microsoft.Authorization/"
                                 f"roleDefinitions/{role}", "scope": scope}
    if condition:
        props["condition"] = condition
    return {"id": f"{scope.rstrip('/')}/providers/Microsoft.Authorization/roleAssignments/"
                  f"{name or principal + '-' + role[:8]}",
            "name": name or f"{principal}-{role[:8]}",
            "type": "microsoft.authorization/roleassignments", "subscriptionId": SUB,
            "properties": props}


def role_definition(guid, role_name, actions, not_actions=()):
    return {"id": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{guid}",
            "name": guid, "type": "microsoft.authorization/roledefinitions",
            "subscriptionId": SUB, "properties": {
                "roleName": role_name, "type": "CustomRole",
                "permissions": [{"actions": list(actions), "notActions": list(not_actions)}]}}


# ── user-assigned managed identities and their federated credentials (K8s slice 3) ──
MI_T = "Microsoft.ManagedIdentity/userAssignedIdentities"
TOKEN_EXCHANGE = "api://AzureADTokenExchange"


def managed_identity(name, *, principal, client_id=None, tenant=None):
    """A user-assigned managed identity. ARM states its tenant beside its principal and
    client ids (``properties.tenantId``); ``tenant`` defaults to the fake directory's."""
    return _row(MI_T, name, properties={"principalId": principal,
                                        "clientId": client_id or f"client-{name}",
                                        "tenantId": tenant or TENANT})


def fic(name, issuer, subject, audiences=(TOKEN_EXCHANGE,)):
    """One federated identity credential, as the ARM list returns it (api 2024-11-30)."""
    return {"name": name, "id": f"{rid(MI_T, 'mi')}/federatedIdentityCredentials/{name}",
            "issuer": issuer, "subject": subject, "audiences": list(audiences)}


class FakeFederatedCredentials:
    """``engine/azure_inventory.FederatedCredentialSource``, answered per identity name."""

    def __init__(self, by_identity: Optional[Dict[str, List[dict]]] = None, *,
                 deny: Iterable[str] = (), throttle: Iterable[str] = ()):
        self.by_identity = {k: list(v) for k, v in (by_identity or {}).items()}
        self.deny, self.throttle = set(deny), set(throttle)
        self.calls: List[tuple] = []

    def list(self, subscription_id: str, resource_group: str, resource_name: str):
        self.calls.append((subscription_id, resource_group, resource_name))
        if resource_name in self.deny:
            raise ReadDenied(FIC_ACTION, "scripted")
        if resource_name in self.throttle:
            raise ReadThrottled("scripted")
        return list(self.by_identity.get(resource_name, []))


def storage(name, *, tags=None, kind="StorageV2", **props):
    return _row("Microsoft.Storage/storageAccounts", name, properties=props, tags=tags,
                kind=kind)


STORAGE_T = "Microsoft.Storage/storageAccounts"


def container(account, name, level="None", *, rg="rg-app"):
    """One blob container as the ARM list returns it, flattened the way the client hands
    it on (``{id, name, publicAccess}``); ``level`` None drops the property entirely."""
    row = {"id": f"{rid(STORAGE_T, account, rg=rg)}/blobServices/default/containers/{name}",
           "name": name}
    if level is not None:
        row["publicAccess"] = level
    return row


class FakeBlobContainers:
    """``engine/azure_public_data.BlobContainerSource``, answered per account name.
    ``deny`` / ``throttle`` / ``unavailable`` name accounts whose read fails that way."""

    def __init__(self, by_account: Optional[Dict[str, List[dict]]] = None, *,
                 deny: Iterable[str] = (), deny_all: bool = False,
                 throttle: Iterable[str] = (), unavailable: Iterable[str] = ()):
        self.by_account = {k: list(v) for k, v in (by_account or {}).items()}
        self.deny, self.deny_all = set(deny), deny_all
        self.throttle, self.unavailable = set(throttle), set(unavailable)
        self.calls: List[tuple] = []

    def list(self, subscription_id: str, resource_group: str, account_name: str):
        from engine.azure_public_data import CONTAINERS_ACTION
        self.calls.append((subscription_id, resource_group, account_name))
        if self.deny_all or account_name in self.deny:
            raise ReadDenied(CONTAINERS_ACTION, "scripted")
        if account_name in self.throttle:
            raise ReadThrottled("scripted")
        if account_name in self.unavailable:
            raise ReadUnavailable("scripted")
        return list(self.by_account.get(account_name, []))


def ai_account(name, *, kind="AIServices", tags=None, identity=None, **props):
    return _row("Microsoft.CognitiveServices/accounts", name, properties=props, kind=kind,
                tags=tags, identity=identity)


# ── AI-SPM (engine/azure_ai, AZ-AI-02..14) ───────────────────────────────────
AI_T = "Microsoft.CognitiveServices/accounts"
ML_T = "Microsoft.MachineLearningServices/workspaces"
SEARCH_T = "Microsoft.Search/searchServices"
CLASSIFIED = {"DataClassification": "confidential"}
_HARMS = ("Hate", "Sexual", "Selfharm", "Violence")


def system_identity(principal):
    return {"type": "SystemAssigned", "principalId": principal}


PROJECT_T = "Microsoft.CognitiveServices/accounts/projects"


def ai_project(account, name, *, identity=None, **props):
    """An AI Foundry project as Resource Graph indexes it (a child of an AI services
    account: .../accounts/<account>/projects/<name>)."""
    row = _row(AI_T, f"{account}/projects/{name}", properties=props, identity=identity)
    row.update(type=PROJECT_T.lower(), name=name)
    return row


def agent_application(project_id, name, *, blueprint=None, instance=None, kind="AgentBlueprint",
                      auth="Default", agents=("triage",), enabled=True):
    """One agent application, as AgentApplications_List (2025-12-01) returns it:
    ``blueprint`` / ``instance`` are the principal ids of agentIdentityBlueprint and
    defaultInstanceIdentity (absent when None)."""
    props = {"displayName": name, "agents": [{"agentId": f"{name}-{a}", "agentName": a}
                                             for a in agents],
             "authorizationPolicy": {"type": auth}, "isEnabled": enabled,
             "provisioningState": "Succeeded"}
    for field, pid, k in (("agentIdentityBlueprint", blueprint, kind),
                          ("defaultInstanceIdentity", instance, "AgentInstance")):
        if pid:
            props[field] = {"kind": k, "type": "System", "principalId": pid,
                            "tenantId": TENANT}
    return {"id": f"{project_id}/applications/{name}", "name": name, "properties": props}


def agent_deployment(app_id, name, *, state="Running", protocols=("Agent",),
                     agents=(("triage", "3"),), kind="Managed"):
    """One agent deployment, as AgentDeployments_List (2025-12-01) returns it."""
    return {"id": f"{app_id}/agentDeployments/{name}", "name": name, "properties": {
        "displayName": name, "deploymentId": f"{name}-id", "state": state,
        "deploymentType": kind, "provisioningState": "Succeeded",
        "protocols": [{"protocol": p, "version": "1"} for p in protocols],
        "agents": [{"agentId": f"{a}-id", "agentName": a, "agentVersion": v}
                   for a, v in agents]}}


def ml_workspace(name, *, kind="Default", tags=None, identity=None, **props):
    return _row(ML_T, name, properties=props, kind=kind, tags=tags, identity=identity)


def search_service(name, *, tags=None, identity=None, **props):
    return _row(SEARCH_T, name, properties=props, tags=tags, identity=identity,
                sku={"name": "standard"})


def deployment(account, name, *, policy=None, model="gpt-4o"):
    """One model deployment, as Deployments_List (2024-10-01) returns it."""
    props = {"model": {"format": "OpenAI", "name": model, "version": "2024-11-20"},
             "provisioningState": "Succeeded"}
    if policy is not None:
        props["raiPolicyName"] = policy
    return {"id": f"{rid(AI_T, account)}/deployments/{name}", "name": name,
            "sku": {"name": "Standard", "capacity": 10}, "properties": props}


def content_filter(name, source, *, enabled=True, blocking=True, threshold="Medium"):
    return {"name": name, "enabled": enabled, "blocking": blocking,
            "severityThreshold": threshold, "source": source}


def rai_policy(account, name, *, mode="Default", relax=(), off=(), filters=None,
               policy_type="UserManaged"):
    """One content-filter policy, as RaiPolicies_List (2024-10-01) returns it: every harm
    category on prompts and completions plus the jailbreak shield, blocking, unless named in
    ``relax`` (annotate only) or ``off`` (disabled), as (name, source) pairs. ``filters``
    False drops the contentFilters property entirely."""
    if filters is None:
        filters = [content_filter(h, s, enabled=(h, s) not in off,
                                  blocking=(h, s) not in relax)
                   for h in _HARMS for s in ("Prompt", "Completion")]
        filters.append(content_filter("Jailbreak", "Prompt",
                                      enabled=("Jailbreak", "Prompt") not in off,
                                      blocking=("Jailbreak", "Prompt") not in relax))
    props = {"type": policy_type, "mode": mode, "basePolicyName": "Microsoft.DefaultV2"}
    if filters is not False:
        props["contentFilters"] = filters
    return {"id": f"{rid(AI_T, account)}/raiPolicies/{name}", "name": name,
            "properties": props}


def ai_families() -> Dict[str, List[dict]]:
    """The exposed estate's AI rows beyond the two AI services accounts: one configured and
    one exposed Machine Learning workspace and AI Search service, all tagged classified."""
    return {
        "ml_workspace": [
            ml_workspace("ml-locked", tags=CLASSIFIED, identity=system_identity("pid-ml"),
                         publicNetworkAccess="Disabled", hbiWorkspace=True,
                         encryption={"status": "Enabled", "keyVaultProperties": {
                             "keyVaultArmId": rid("Microsoft.KeyVault/vaults", "kv-good"),
                             "keyIdentifier": "kv-good/keys/ml/1"}}),
            ml_workspace("ml-open", kind="Hub", tags=CLASSIFIED,
                         publicNetworkAccess="Enabled", hbiWorkspace=False)],
        "search_service": [
            search_service("srch-private", tags=CLASSIFIED, publicNetworkAccess="Disabled",
                           disableLocalAuth=True, encryptionWithCmk={"enforcement": "Enabled"}),
            search_service("srch-open", tags=CLASSIFIED, publicNetworkAccess="Enabled",
                           authOptions={"apiKeyOnly": {}},
                           encryptionWithCmk={"enforcement": "Unspecified"})],
        # Foundry projects: support-bot runs as a managed identity that holds nothing, and
        # publishes the helpdesk agent application (ai_arm), whose agent identity is Owner;
        # sandbox has no identity and no application.
        "ai_project": [ai_project("foundry-open", "support-bot",
                                  identity=system_identity("pid-proj-support")),
                       ai_project("foundry-open", "sandbox")],
    }


def ai_arm() -> Dict[str, Dict[str, object]]:
    """The Resource Manager answers for the exposed estate's AI services accounts: a
    configured account (a deployment on the platform default, one on a blocking custom
    policy, request logs exported) and an exposed one (a deployment whose policy lets hate
    through on completions, no request logs)."""
    good, open_ = rid(AI_T, "foundry-good").lower(), rid(AI_T, "foundry-open").lower()
    return {
        "ai_deployments": {
            good: [deployment("foundry-good", "chat", policy="Microsoft.DefaultV2"),
                   deployment("foundry-good", "chat-strict", policy="strict")],
            open_: [deployment("foundry-open", "chat-raw", policy="relaxed")]},
        "ai_rai_policies": {
            good: [rai_policy("foundry-good", "strict")],
            open_: [rai_policy("foundry-open", "relaxed",
                               relax=(("Hate", "Completion"),))]},
        "ai_diagnostics": {good: [diag("ai-audit", categories=("Audit", "RequestResponse"))]},
        "ai_agent_applications": {
            f"{open_}/projects/support-bot": [agent_application(
                f"{rid(AI_T, 'foundry-open')}/projects/support-bot", "helpdesk",
                blueprint="pid-agent-helpdesk")]},
        "ai_agent_deployments": {
            f"{open_}/projects/support-bot/applications/helpdesk": [agent_deployment(
                f"{rid(AI_T, 'foundry-open')}/projects/support-bot/applications/helpdesk",
                "prod", state="Running", protocols=("A2A", "Responses"))]},
    }


APIM_T = "Microsoft.ApiManagement/service"
_APIM_SEC = "Microsoft.WindowsAzure.ApiManagement.Gateway.Security."


def apim(name, *, created="2023-05-01T00:00:00Z", legacy=None, min_api=None,
         vnet="None", sku="Developer", custom_host=None, **props):
    """An API Management service as Resource Graph indexes it. ``legacy`` maps a protocol
    suffix (``Protocols.Tls10``) to "True"/"False"; absent means unset."""
    p = {"gatewayUrl": f"https://{name}.azure-api.net", "createdAtUtc": created,
         "virtualNetworkType": vnet,
         "hostnameConfigurations": [{"type": "Proxy", "hostName": f"{name}.azure-api.net",
                                     "defaultSslBinding": True}],
         **props}
    if custom_host:
        p["hostnameConfigurations"].append({"type": "Proxy", "hostName": custom_host})
    if legacy is not None:
        p["customProperties"] = {_APIM_SEC + k: v for k, v in legacy.items()}
    if min_api is not None:
        p["apiVersionConstraint"] = {"minApiVersion": min_api}
    return _row(APIM_T, name, properties=p, sku={"name": sku, "capacity": 1})


APIM_OFF = {k: "False" for k in ("Protocols.Tls10", "Protocols.Tls11", "Protocols.Ssl30",
                                  "Backend.Protocols.Tls10", "Backend.Protocols.Tls11",
                                  "Backend.Protocols.Ssl30")}


# ── public fronts and security admin rules (Azure L4/L7 exposure) ────────────
LB_T = "Microsoft.Network/loadBalancers"
AGW_T = "Microsoft.Network/applicationGateways"


def lb_id(lb, child, name, sub=SUB, rg="rg-app"):
    return f"{rid(LB_T, lb, sub=sub, rg=rg)}/{child}/{name}"


PREFIX_T = "Microsoft.Network/publicIPPrefixes"


def _frontend_props(fe, sub=SUB, rg="rg-app"):
    """``fe`` is a public IP name, None for a private frontend, ``("prefix", name)`` for a
    frontend that takes its address from a public IP prefix (ARM's ``publicIPPrefix``,
    with ``publicIPAddress`` absent), or ``("unreported",)`` for one whose record states
    no address of either kind."""
    if fe is None:
        return {"privateIPAddress": "10.0.9.9"}
    if isinstance(fe, tuple) and fe[0] == "prefix":
        return {"publicIPPrefix": {"id": rid(PREFIX_T, fe[1], sub=sub, rg=rg)}}
    if isinstance(fe, tuple) and fe[0] == "unreported":
        return {}
    return {"publicIPAddress": {"id": rid(PIP_T, fe, sub=sub, rg=rg)}}


def load_balancer(name, *, sku="Standard", frontends=None, pools=("pool",), rules=(),
                  nats=(), pool_nats=(), sub=SUB, rg="rg-app"):
    """``frontends``: frontend name -> public IP name (None for a private frontend; see
    ``_frontend_props`` for a public IP prefix and an unreported frontend).
    ``rules``: (frontend, pool, protocol, frontend port, backend port).
    ``nats``: (name, frontend, protocol, frontend port, backend port), each bound to one ip
    configuration (the ip configuration names the rule).
    ``pool_nats``: (name, frontend, pool, protocol, first frontend port, last frontend
    port, backend port): an inbound NAT rule bound to a backend POOL, the shape API
    2021-08-01 added and the portal now creates (``backendAddressPool`` with
    ``frontendPortRangeStart``/``End``; the ip configurations name only the pool)."""
    frontends = frontends if frontends is not None else {"fe": "pip-lb"}

    def child(kind, n):
        return {"id": lb_id(name, kind, n, sub=sub, rg=rg)}

    props = {
        "frontendIPConfigurations": [
            {**child("frontendIPConfigurations", fe), "name": fe,
             "properties": _frontend_props(pip, sub=sub, rg=rg)}
            for fe, pip in frontends.items()],
        "backendAddressPools": [{**child("backendAddressPools", p), "name": p}
                                for p in pools],
        "loadBalancingRules": [
            {**child("loadBalancingRules", f"r{i}"), "name": f"r{i}", "properties": {
                "frontendIPConfiguration": child("frontendIPConfigurations", fe),
                "backendAddressPool": child("backendAddressPools", pool),
                "protocol": proto, "frontendPort": fport, "backendPort": bport}}
            for i, (fe, pool, proto, fport, bport) in enumerate(rules)],
        "inboundNatRules": [
            {**child("inboundNatRules", n), "name": n, "properties": {
                "frontendIPConfiguration": child("frontendIPConfigurations", fe),
                "protocol": proto, "frontendPort": fport, "backendPort": bport}}
            for n, fe, proto, fport, bport in nats] + [
            {**child("inboundNatRules", n), "name": n, "properties": {
                "frontendIPConfiguration": child("frontendIPConfigurations", fe),
                "backendAddressPool": child("backendAddressPools", pool),
                "protocol": proto, "frontendPortRangeStart": first,
                "frontendPortRangeEnd": last, "backendPort": bport}}
            for n, fe, pool, proto, first, last, bport in pool_nats],
    }
    return _row(LB_T, name, sub=sub, rg=rg, sku={"name": sku} if sku else {},
                properties=props)


def agw_id(agw, child, name):
    return f"{rid(AGW_T, agw)}/{child}/{name}"


def app_gateway(name, *, public=True, pool="pool", port=8080, gateway_subnet=None):
    """One listener on one frontend (public or private), routed to ``pool`` with HTTP
    settings on backend ``port``; the gateway's instances sit in ``gateway_subnet``."""
    fe = {"id": agw_id(name, "frontendIPConfigurations", "fe"), "name": "fe",
          "properties": ({"publicIPAddress": {"id": rid(PIP_T, f"pip-{name}")}} if public
                         else {"privateIPAddress": "10.0.8.8"})}
    props = {
        "gatewayIPConfigurations": [{"id": agw_id(name, "gatewayIPConfigurations", "gw"),
                                     "properties": {"subnet": {"id": gateway_subnet or
                                                               subnet_id("vnet-app", "agw")}}}],
        "frontendIPConfigurations": [fe],
        "httpListeners": [{"id": agw_id(name, "httpListeners", "l"), "name": "l",
                           "properties": {"frontendIPConfiguration": {"id": fe["id"]},
                                          "protocol": "Https"}}],
        "backendAddressPools": [{"id": agw_id(name, "backendAddressPools", pool),
                                 "name": pool}],
        "backendHttpSettingsCollection": [{"id": agw_id(name, "backendHttpSettingsCollection",
                                                        "s"), "name": "s",
                                           "properties": {"port": port, "protocol": "Http"}}],
        "requestRoutingRules": [{"id": agw_id(name, "requestRoutingRules", "rr"), "name": "rr",
                                 "properties": {
                                     "ruleType": "Basic",
                                     "httpListener": {"id": agw_id(name, "httpListeners", "l")},
                                     "backendAddressPool": {"id": agw_id(name, "backendAddressPools", pool)},
                                     "backendHttpSettings": {"id": agw_id(name, "backendHttpSettingsCollection", "s")}}}],
    }
    return _row(AGW_T, name, properties=props)


def security_admin(vnet_name, configs=("cfg",)):
    """The effective security admin configurations on one virtual network, as the
    networkresources table names them (one row per network)."""
    vid = rid(VNET_T, vnet_name)
    return {"id": f"{vid}/providers/Microsoft.Network/effectiveSecurityAdminRules/default",
            "name": "default", "type": "microsoft.network/effectivesecurityadminrules",
            "location": "eastus", "subscriptionId": SUB,
            "properties": {"effectiveSecurityAdminConfigurations": [
                {"id": f"/subscriptions/{SUB}/resourceGroups/rg-app/providers/Microsoft.Network/"
                       f"networkManagers/nm/securityAdminConfigurations/{c}"} for c in configs]}}


# ── Resource Manager reads Resource Graph cannot answer (CIS Azure Foundations) ──
class FakeArm:
    """``engine/azure_arm.ArmSource`` over a scripted estate: ``{read name: {parent id
    (lower-case, or "tenant"): answer}}``. A parent with no scripted answer gets the empty
    answer (``[]`` for a listing, ``{}`` for one object), as Resource Manager returns for
    nothing configured. It recognises only the reads ``engine/azure_arm`` declares, at their
    declared api-version, so an undeclared GET fails loudly.

    ``deny`` / ``throttle`` / ``unavailable`` name reads (or ``"read:parent"``) that fail
    that way; ``deny_all`` refuses everything."""

    def __init__(self, estate: Optional[Dict[str, Dict[str, object]]] = None, *,
                 deny: Iterable[str] = (), deny_all: bool = False,
                 throttle: Iterable[str] = (), unavailable: Iterable[str] = ()):
        self.estate = {k: {str(p).lower(): v for p, v in d.items()}
                       for k, d in (estate or {}).items()}
        self.deny, self.deny_all = set(deny), deny_all
        self.throttle, self.unavailable = set(throttle), set(unavailable)
        self.calls: List[str] = []

    @staticmethod
    def resolve(path: str, api_version: str):
        """(read name, parent) for a path the engine sends."""
        from engine import azure_arm as A
        low = path.lower()
        for name, r in A.READS.items():
            suffix = r.suffix.lower()
            if r.api_version != api_version or not low.endswith(suffix):
                continue
            parent = low[: len(low) - len(suffix)]
            if r.parent == A.TENANT:
                if parent == "":
                    return name, A.TENANT
                continue
            if r.parent == A.SUBSCRIPTION:
                if parent.count("/") == 2 and parent.startswith("/subscriptions/"):
                    return name, parent
                continue
            rtype = r.parent_kind or QUERIES[r.parent].types[0]
            parts = parent.split("/")
            # a child resource's type is its namespace and every type segment
            # (.../accounts/<a>/projects/<p> is microsoft.cognitiveservices/accounts/projects)
            child = (len(parts) >= 9 and len(parts) % 2 == 1 and parts[5] == "providers"
                     and "/".join([parts[6]] + parts[7::2]) == rtype)
            if f"/providers/{rtype}/" in parent or child:
                return name, parent
        raise AssertionError(f"the fake does not know this read: {path} at {api_version}")

    def get(self, path: str, api_version: str, *, listing: bool):
        from engine import azure_arm as A
        name, parent = self.resolve(path, api_version)
        self.calls.append(f"{name}:{parent}")
        keys = {name, f"{name}:{parent}"}
        if self.deny_all or keys & self.deny:
            raise ReadDenied(A.READS[name].action, "scripted")
        if keys & self.throttle:
            raise ReadThrottled("scripted")
        if keys & self.unavailable:
            raise ReadUnavailable("scripted")
        got = self.estate.get(name, {}).get(parent)
        if got is None:
            return [] if listing else {}
        return list(got) if listing else dict(got)


def sub_id(sub=SUB):
    return f"/subscriptions/{sub}"


def diag(name, *, categories=(), groups=(), workspace=True, storage_account=None):
    """One diagnostic setting, as the 2021-05-01-preview list returns it."""
    props = {"logs": [{"category": c, "enabled": True} for c in categories]
             + [{"categoryGroup": g, "enabled": True} for g in groups]}
    if workspace:
        props["workspaceId"] = (f"/subscriptions/{SUB}/resourceGroups/rg-mon/providers/"
                                f"Microsoft.OperationalInsights/workspaces/law")
    if storage_account:
        props["storageAccountId"] = rid(STORAGE_T, storage_account)
    return {"id": f"x/providers/Microsoft.Insights/diagnosticSettings/{name}", "name": name,
            "properties": props}


def pricing(name, tier="Standard", sub_plan=None, extensions=None):
    props = {"pricingTier": tier}
    if sub_plan:
        props["subPlan"] = sub_plan
    if extensions is not None:
        props["extensions"] = [{"name": n, "isEnabled": "True" if on else "False"}
                               for n, on in extensions.items()]
    return {"id": f"{sub_id()}/providers/Microsoft.Security/pricings/{name}", "name": name,
            "properties": props}


ALL_PLANS = ("CloudPosture", "Api", "VirtualMachines", "Containers", "StorageAccounts",
             "AppServices", "CosmosDbs", "OpenSourceRelationalDatabases", "SqlServers",
             "SqlServerVirtualMachines", "KeyVaults", "Arm")


def contact(*, emails="secops@contoso.com", owners=True, alert="High", attack="Critical",
            enabled=True):
    """A security contact in the 2023-12-01-preview shape."""
    sources = []
    if alert:
        sources.append({"sourceType": "Alert", "minimalSeverity": alert})
    if attack:
        sources.append({"sourceType": "AttackPath", "minimalRiskLevel": attack})
    return {"name": "default", "properties": {
        "emails": emails, "isEnabled": enabled,
        "notificationsByRole": {"state": "On" if owners else "Off", "roles": ["Owner"]},
        "notificationsSources": sources}}


def lock(scope_id, name="no-delete", level="CanNotDelete"):
    return {"id": f"{scope_id}/providers/Microsoft.Authorization/locks/{name}", "name": name,
            "properties": {"level": level}}


def kv_item(name, *, exp=True, enabled=True):
    attrs = {"enabled": enabled}
    if exp:
        attrs["exp"] = 1893456000
    return {"id": f"x/{name}", "name": name, "properties": {"attributes": attrs}}


def databricks(name, *, vnet_name=None, public="host", private="container", npip=True,
               pna="Disabled", cmk=False, endpoint=False):
    params = {"enableNoPublicIp": {"value": npip}}
    if vnet_name:
        params.update(customVirtualNetworkId={"value": rid(VNET_T, vnet_name)},
                      customPublicSubnetName={"value": public},
                      customPrivateSubnetName={"value": private})
    props = {"parameters": params, "publicNetworkAccess": pna}
    if cmk:
        props["encryption"] = {"entities": {"managedServices": {"keySource": "Microsoft.Keyvault"}}}
    if endpoint:
        props["privateEndpointConnections"] = [_approved_pe()]
    return _row("Microsoft.Databricks/workspaces", name, properties=props)


def _approved_pe():
    return {"id": "pe-1", "properties": {"privateLinkServiceConnectionState": {"status": "Approved"}}}


def network_watcher(location, *, sub=SUB):
    r = _row("Microsoft.Network/networkWatchers", f"NetworkWatcher_{location}", sub=sub,
             rg="NetworkWatcherRG")
    r["location"] = location
    return r


def activity_alert(name, *, operation=None, category=None, enabled=True, sub=SUB,
                   action_groups=1, any_of=False):
    leaves = [{"field": "category", "equals": category or "Administrative"}]
    if operation:
        leaf = {"field": "operationName", "equals": operation}
        leaves.append({"anyOf": [leaf]} if any_of else leaf)
    r = _row("Microsoft.Insights/activityLogAlerts", name, sub=sub, properties={
        "enabled": enabled, "scopes": [sub_id(sub)], "condition": {"allOf": leaves},
        "actions": {"actionGroups": [{"actionGroupId": f"ag-{i}"} for i in range(action_groups)]}})
    r["location"] = "global"
    return r


def app_insights(name, *, sub=SUB):
    return _row("Microsoft.Insights/components", name, sub=sub)


def vpn_gateway(name, *, auth=("AAD",), p2s=True):
    props = {"gatewayType": "Vpn"}
    if p2s:
        props["vpnClientConfiguration"] = {"vpnAuthenticationTypes": list(auth)}
    return _row("Microsoft.Network/virtualNetworkGateways", name, properties=props)


def waf_policy(name, *, body=True, bots=True):
    sets = [{"ruleSetType": "OWASP", "ruleSetVersion": "3.2"}]
    if bots:
        sets.append({"ruleSetType": "Microsoft_BotManagerRuleSet", "ruleSetVersion": "1.0"})
    return _row("Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies", name,
                properties={"policySettings": {"requestBodyCheck": body, "state": "Enabled",
                                               "mode": "Prevention"},
                            "managedRules": {"managedRuleSets": sets}})


def bastion(name, *, sub=SUB):
    return _row("Microsoft.Network/bastionHosts", name, sub=sub)


IOT_T = "Microsoft.Devices/IotHubs"


def iot_hub(name):
    return _row(IOT_T, name)


def iot_solution(name, hubs, status="Enabled"):
    return _row("Microsoft.Security/iotSecuritySolutions", name, properties={
        "iotHubs": [rid(IOT_T, h) for h in hubs], "status": status})


def easm_workspace(name):
    return _row("Microsoft.Easm/workspaces", name)


MCSB_ID = "/providers/Microsoft.Authorization/policySetDefinitions/1f3afdf9-d0c9-4c3d-847f-89da613e70a8"


def policy_assignment(name, definition=MCSB_ID, *, scope=None, **params):
    scope = scope or sub_id()
    return {"id": f"{scope}/providers/Microsoft.Authorization/policyAssignments/{name}",
            "name": name, "type": "microsoft.authorization/policyassignments",
            "subscriptionId": SUB, "properties": {
                "policyDefinitionId": definition, "scope": scope,
                "parameters": {k: {"value": v} for k, v in params.items()}}}


def flow_log(name, target_id, *, days=90, retention=True, analytics=False, enabled=True):
    props = {"targetResourceId": target_id, "enabled": enabled,
             "retentionPolicy": {"enabled": retention, "days": days}}
    if analytics:
        props["flowAnalyticsConfiguration"] = {"networkWatcherFlowAnalyticsConfiguration": {
            "enabled": True, "workspaceResourceId": "/subscriptions/x/law"}}
    return {"id": f"{sub_id()}/resourceGroups/NetworkWatcherRG/providers/Microsoft.Network/"
                  f"networkWatchers/NetworkWatcher_eastus/flowLogs/{name}", "name": name,
            "type": "microsoft.network/networkwatchers/flowlogs", "location": "eastus",
            "subscriptionId": SUB, "resourceGroup": "NetworkWatcherRG", "properties": props}


def update_assessment(vm_name, code, key="e1145ab1-eb4f-43d8-911b-36ddf771d13f"):
    target = rid(VM_T, vm_name)
    return {"id": f"{target}/providers/Microsoft.Security/assessments/{key}", "name": key,
            "type": "microsoft.security/assessments", "subscriptionId": SUB,
            "properties": {"status": {"code": code},
                           "resourceDetails": {"source": "Azure", "id": target}}}


def cis_families() -> Dict[str, List[dict]]:
    """Two rows of each CIS Foundations family (one configured, one not), for the exposed
    estate: every family pages, and each check finds something to judge."""
    return {
        "databricks": [databricks("dbx-good", vnet_name="vnet-dbx", cmk=True, endpoint=True),
                       databricks("dbx-bare", npip=False, pna="Enabled")],
        "network_watcher": [network_watcher("eastus"), network_watcher("northeurope")],
        "activity_alerts": [
            activity_alert("nsg-write", operation="Microsoft.Network/networkSecurityGroups/write"),
            activity_alert("policy-delete-off",
                           operation="Microsoft.Authorization/policyAssignments/delete",
                           enabled=False)],
        "app_insights": [app_insights("ai-web"), app_insights("ai-api")],
        "vpn_gateway": [vpn_gateway("vpn-aad"), vpn_gateway("vpn-cert", auth=("Certificate",))],
        "waf_policy": [waf_policy("waf-good"), waf_policy("waf-bare", body=False, bots=False)],
        "bastion": [bastion("bastion-hub"), bastion("bastion-spare")],
        "iot_hub": [iot_hub("hub-watched"), iot_hub("hub-bare")],
        "iot_security": [iot_solution("iot-sec", ["hub-watched"]),
                         iot_solution("iot-off", ["hub-bare"], status="Disabled")],
        "easm": [easm_workspace("easm-1"), easm_workspace("easm-2")],
        "policy_assignments": [policy_assignment("SecurityCenterBuiltIn",
                                                 diskEncryptionMonitoringEffect="Disabled"),
                               policy_assignment("tagging", "/providers/x/policyDefinitions/tag")],
        "flow_logs": [flow_log("fl-nsg-good", rid(NSG_T, "nsg-ok"), analytics=True),
                      flow_log("fl-nsg-short", rid(NSG_T, "nsg-open"), days=30),
                      flow_log("fl-vnet-app", rid(VNET_T, "vnet-app"), days=0, analytics=True),
                      flow_log("fl-vnet-spare", rid(VNET_T, "vnet-spare"), days=7)],
        "update_assessments": [update_assessment("vm-web", "Unhealthy"),
                               update_assessment("vm-internal", "Healthy")],
    }


def exposed_arm() -> Dict[str, Dict[str, object]]:
    """The Resource Manager answers for the exposed estate's one subscription: some
    settings on, some off, so the subscription- and resource-level checks have FAILs to
    find (tests/test_azure_cis.py drives every PASS)."""
    s = sub_id()
    return {
        "sub_diagnostics": {s: [diag("to-law", categories=("Administrative", "Security"),
                                     storage_account="leakystore")]},
        "defender_pricings": {s: [pricing(p) for p in ALL_PLANS if p not in ("CloudPosture",
                                                                            "VirtualMachines")]
                              + [pricing("CloudPosture", "Free"),
                                 pricing("VirtualMachines", sub_plan="P1")]},
        "security_contacts": {s: [contact(owners=False, attack=None)]},
        "security_settings": {s: [{"name": "WDATP", "kind": "DataExportSettings",
                                   "properties": {"enabled": False}}]},
        "locks": {s: [lock(rid(STORAGE_T, "goodstore"))]},
        "vuln_settings": {s: []},
        "keyvault_diagnostics": {rid("Microsoft.KeyVault/vaults", "kv-good").lower():
                                 [diag("audit", groups=("audit",))]},
        "keyvault_keys": {rid("Microsoft.KeyVault/vaults", "kv-good").lower():
                          [kv_item("signing"), kv_item("forever", exp=False)]},
        "keyvault_secrets": {rid("Microsoft.KeyVault/vaults", "kv-legacy").lower():
                             [kv_item("db-password", exp=False), kv_item("old", exp=False,
                                                                         enabled=False)]},
        "blob_service": {rid(STORAGE_T, "goodstore").lower(): {"properties": {
            "deleteRetentionPolicy": {"enabled": True, "days": 14},
            "containerDeleteRetentionPolicy": {"enabled": True, "days": 14},
            "isVersioningEnabled": True}}},
        "file_service": {rid(STORAGE_T, "goodstore").lower(): {"properties": {
            "shareDeleteRetentionPolicy": {"enabled": True, "days": 14},
            "protocolSettings": {"smb": {"versions": "SMB3.1.1",
                                         "channelEncryption": "AES-256-GCM"}}}}},
        "databricks_diagnostics": {rid("Microsoft.Databricks/workspaces", "dbx-good").lower():
                                   [diag("all", groups=("allLogs",))]},
        "subscription_policy": {"tenant": {"properties": {
            "blockSubscriptionsLeavingTenant": True, "blockSubscriptionsIntoTenant": False}}},
        **ai_arm(),
    }


def nsg(name, *rules):
    return _row("Microsoft.Network/networkSecurityGroups", name,
                properties={"securityRules": list(rules)})


def rule(name, *, port="22", source="*", access="Allow", direction="Inbound",
         protocol="Tcp", ports=None, sources=None):
    return {"name": name, "properties": {
        "access": access, "direction": direction, "protocol": protocol,
        "sourceAddressPrefix": source, "sourceAddressPrefixes": sources or [],
        "destinationPortRange": port, "destinationPortRanges": ports or [],
        "priority": 100}}


def public_ip(name, sku_name):
    return _row("Microsoft.Network/publicIPAddresses", name,
                sku={"name": sku_name} if sku_name else {})


def vault(name, *, tags=None, **props):
    return _row("Microsoft.KeyVault/vaults", name, properties=props, tags=tags)


def webapp(name, **props):
    return _row("Microsoft.Web/sites", name, properties=props)


def registry(name, **props):
    return _row("Microsoft.ContainerRegistry/registries", name, properties=props)


def aks(name, **props):
    return _row("Microsoft.ContainerService/managedClusters", name, properties=props)


def exposed_estate() -> Dict[str, List[dict]]:
    """One well-configured and one badly-configured resource of every family the checks
    read, so every check has a PASS and a FAIL to find."""
    good_net = {"defaultAction": "Deny"}
    return {
        "storage": [
            storage("goodstore", allowBlobPublicAccess=False, supportsHttpsTrafficOnly=True,
                    minimumTlsVersion="TLS1_2", allowSharedKeyAccess=False,
                    networkAcls=good_net),
            storage("leakystore", allowBlobPublicAccess=True, supportsHttpsTrafficOnly=False,
                    minimumTlsVersion="TLS1_0", networkAcls={"defaultAction": "Allow"},
                    encryption={"keySource": "Microsoft.Storage"}),
        ],
        "nsg": [nsg("nsg-ok", rule("ssh-from-office", source="203.0.113.0/24")),
                nsg("nsg-open", rule("ssh-anywhere"), rule("rdp-range", port="3000-4000",
                                                           source="Internet"))],
        "public_ip": [public_ip("pip-std", "Standard"), public_ip("pip-basic", "Basic")],
        "keyvault": [vault("kv-good", enablePurgeProtection=True,
                           enableRbacAuthorization=True, networkAcls=good_net),
                     # tagged classified: the AI identity below can grant itself its
                     # secrets (AZ-AI-14); the vault's own checks do not read its tags.
                     vault("kv-legacy", tags=CLASSIFIED)],
        "webapp": [webapp("app-good", httpsOnly=True), webapp("app-http", httpsOnly=False)],
        "acr": [registry("acrgood", adminUserEnabled=False, anonymousPullEnabled=False),
                registry("acrleaky", adminUserEnabled=True, anonymousPullEnabled=True)],
        "aks": [aks("aks-private", disableLocalAccounts=True,
                    apiServerAccessProfile={"enablePrivateCluster": True}),
                aks("aks-public", apiServerAccessProfile={})],
        # API Management (P6.1): a modern service, and one created before April 2018 that
        # still has the legacy protocols on by default and no management-API floor.
        "apim": [apim("apim-good", legacy=APIM_OFF, min_api="2021-08-01"),
                 apim("apim-legacy", created="2017-06-01T00:00:00Z")],
        # AI-SPM: foundry-good is configured; foundry-open accepts keys from every network,
        # is classified with no customer key, and runs as an identity that is Owner of the
        # subscription (AZ-AI-13) and can therefore grant itself kv-legacy's secrets
        # (AZ-AI-14). Neither is drawn as internet-reachable: no ingress is claimed.
        "ai_account": [ai_account("foundry-good", disableLocalAuth=True, tags=CLASSIFIED,
                                  networkAcls={"defaultAction": "Deny"},
                                  encryption={"keySource": "Microsoft.KeyVault",
                                              "keyVaultProperties": {"keyName": "ai"}}),
                       ai_account("foundry-open", publicNetworkAccess="Enabled",
                                  networkAcls={"defaultAction": "Allow"}, tags=CLASSIFIED,
                                  identity=system_identity("pid-foundry"))],
        **ai_families(),
        # Fronts and admin rules that reach no workload here (no NIC is in their pools,
        # and vnet-spare holds no NIC), so they change no path: the families have rows
        # to page through, and the path tests add their own.
        "load_balancer": [load_balancer("lb-internal", frontends={"fe": None}),
                          load_balancer("lb-public", rules=[("fe", "pool", "Tcp", 443, 8443)])],
        "app_gateway": [app_gateway("agw-public"), app_gateway("agw-private", public=False)],
        "security_admin": [security_admin("vnet-spare"), security_admin("vnet-other")],
        # the access graph: vm-web is reachable (Standard public IP + nsg-open) and its
        # identity is Owner of the subscription; vm-internal is Owner too but unreachable.
        "vm": [vm("vm-web", nics=["nic-web"], principal="pid-web"),
               vm("vm-internal", nics=["nic-internal"], principal="pid-internal")],
        "nic": [nic("nic-web", vm_name="vm-web", public_ip="pip-std",
                    subnet=subnet_id("vnet-app", "web"), nsg_name="nsg-open"),
                nic("nic-internal", vm_name="vm-internal", subnet=subnet_id("vnet-app", "data"))],
        "vnet": [vnet("vnet-app", web=None, data="nsg-ok"), vnet("vnet-spare", spare=None),
                 vnet("vnet-dbx", host="nsg-ok", container="nsg-ok")],
        "role_assignments": [role_assignment("pid-web", OWNER),
                             role_assignment("pid-internal", OWNER),
                             role_assignment("pid-web", READER, name="web-reader"),
                             role_assignment("pid-foundry", OWNER),
                             # the helpdesk agent application's agent identity (ai_arm)
                             role_assignment("pid-agent-helpdesk", OWNER)],
        "role_definitions": [role_definition("c0ffee00-0000-4000-8000-000000000001",
                                             "Deployer", ["Microsoft.Compute/*"]),
                             role_definition("c0ffee00-0000-4000-8000-000000000002",
                                             "Access manager",
                                             ["Microsoft.Authorization/roleAssignments/write"])],
        **cis_families(),
    }


class FakeCredential:
    """An Entra credential that never calls Entra: ``get_token`` returns an unsigned token
    whose claims name ``tid``, which is all the plugin reads from it."""

    def __init__(self, tid: str):
        self.tid = tid
        self.scopes: List[str] = []

    def get_token(self, *scopes, **_kw):
        import base64
        import json
        import types
        self.scopes += list(scopes)
        body = base64.urlsafe_b64encode(json.dumps({"tid": self.tid}).encode()).decode()
        return types.SimpleNamespace(token=f"e30.{body.rstrip('=')}.unsigned", expires_on=0)


# ── Microsoft Graph ──────────────────────────────────────────────────────────
from engine import azure_directory as _D                                 # noqa: E402
from engine.cnapp_collect import ReadUnavailable                         # noqa: E402

TENANT = "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55"
_BY_PATH = {q.path: name for name, q in _D.QUERIES.items()}


def _graph_read(path, params):
    """(query name, object key) for a Graph path. A per-object read's rows are scripted as
    ``estate[name][key]``: ``app_federated_credentials`` keyed by application id, ``owners``
    by ``"<servicePrincipal|application>:<id>"``."""
    if path == "/servicePrincipals":
        return ("graph_sp" if "$filter" in (params or {}) else "service_principals"), None
    parts = path.strip("/").split("/")
    if len(parts) == 3 and parts[0] == "servicePrincipals" and parts[2] == "appRoleAssignedTo":
        return _D.GRANTS, None
    if len(parts) == 3 and parts[0] == "applications" \
            and parts[2] == "federatedIdentityCredentials":
        return _D.APP_FICS, parts[1]
    if len(parts) == 3 and parts[2] == "owners" \
            and parts[0] in ("servicePrincipals", "applications"):
        return _D.OWNERS, f"{parts[0][:-1]}:{parts[1]}"
    if len(parts) == 3 and parts[0] == "groups" and parts[2] == "transitiveMembers":
        return _D.GROUP_MEMBERS, f"group:{parts[1]}"
    return _BY_PATH.get(path), None


class FakeGraph:
    """``engine/azure_directory.GraphSource`` from a scripted directory: query name ->
    rows (a one-element list for the single-object policies; a dict by object key for the
    per-object reads). Only the paths the module asks for are known; ``unavailable`` names
    reads the tenant's licence does not cover. ``deny`` takes a name, or ``name:key`` to
    refuse one object's read."""

    def __init__(self, estate=None, *, deny=(), deny_all=False, unavailable=(),
                 throttle=(), page_size=0):
        self.estate = {k: dict(v) if isinstance(v, dict) else list(v)
                       for k, v in (estate or {}).items()}
        self.deny, self.deny_all = set(deny), deny_all
        self.unavailable, self.throttle = set(unavailable), set(throttle)
        self.page_size = page_size
        self.calls: List[str] = []
        self.split = 0

    def get(self, path, params=None, next_link=None, single=False):
        if next_link:
            _, name, key, start = next_link.split("|")
            key, start = key or None, int(start)
        else:
            name, key = _graph_read(path, params)
            if name is None:
                raise AssertionError(f"the fake does not know this Graph path: {path!r}")
            start = 0
        self.calls.append(name)
        if self.deny_all or name in self.deny or f"{name}:{key}" in self.deny:
            raise ReadDenied("", "Authorization_RequestDenied")
        if name in self.unavailable:
            raise ReadUnavailable("the tenant's licence does not include this (scripted)")
        if name in self.throttle:
            raise ReadThrottled("scripted")
        rows = self.estate.get(name, [])
        if key is not None:
            rows = (rows if isinstance(rows, dict) else {}).get(key, [])
        if single:
            return Page(rows=rows[:1] or [{}])
        if not self.page_size or len(rows) <= self.page_size:
            return Page(rows=list(rows))
        end = start + self.page_size
        if start == 0:
            self.split += 1
        return Page(rows=rows[start:end],
                    next_token=f"fake-next|{name}|{key or ''}|{end}" if end < len(rows)
                    else None)


def _ga(pid, odata="user", upn=None, name=None):
    return {"id": f"ra-{pid}", "principalId": pid, "roleDefinitionId": _D.GLOBAL_ADMIN,
            "directoryScopeId": "/", "principal": {
                "@odata.type": f"#microsoft.graph.{odata}", "id": pid,
                "displayName": name or pid, "userPrincipalName": upn}}


_GRAPH_ROLES = [{"id": "role-rmrw", "value": "RoleManagement.ReadWrite.Directory"},
                {"id": "role-read", "value": "Directory.Read.All"},
                {"id": "role-arw", "value": "AppRoleAssignment.ReadWrite.All"}]
GITHUB = "https://token.actions.githubusercontent.com"


def service_principal(pid, app_id, name, *, kind="Application", home=TENANT):
    return {"id": pid, "appId": app_id, "displayName": name, "servicePrincipalType": kind,
            "appOwnerOrganizationId": home}


def grant(pid, role="role-rmrw", name=None):
    """An application permission on Microsoft Graph granted to service principal ``pid``."""
    return {"id": f"g-{pid}-{role}", "appRoleId": role, "principalId": pid,
            "principalDisplayName": name or pid, "principalType": "ServicePrincipal"}


def app_fic(name, subject=None, *, issuer=GITHUB, audiences=(TOKEN_EXCHANGE,),
            expression=None):
    """One federated identity credential on an app registration, as Graph lists it; with
    ``expression``, a flexible credential (claimsMatchingExpression, no subject)."""
    f = {"id": f"fic-{name}", "name": name, "issuer": issuer, "subject": subject,
         "audiences": list(audiences)}
    if expression is not None:
        f["claimsMatchingExpression"] = {"value": expression, "languageVersion": 1}
    return f


def owner(oid, upn=None, *, odata="user", name=None):
    return {"@odata.type": f"#microsoft.graph.{odata}", "id": oid,
            "displayName": name or oid, "userPrincipalName": upn}


def entra_estate():
    """A tenant that fails every Entra check."""
    return {
        "security_defaults": [{"isEnabled": False}],
        "authorization_policy": [{
            "allowInvitesFrom": "everyone",
            "guestUserRoleId": "a0b1b346-4d3e-4e8b-98f8-753987be4970",
            "defaultUserRolePermissions": {"allowedToCreateApps": True}}],
        "conditional_access": [{"displayName": "mfa (report only)",
                                "state": "enabledForReportingButNotEnforced",
                                "conditions": {"users": {"includeUsers": ["All"]},
                                               "applications": {"includeApplications": ["All"]}},
                                "grantControls": {"builtInControls": ["mfa"]}}],
        "role_assignments": [_ga(f"user-{i}", upn=f"admin{i}@contoso.com") for i in range(4)]
        + [_ga("sp-ci", odata="servicePrincipal", name="ci-deployer"),
           _ga("guest-1", upn="vendor_fabrikam.com#EXT#@contoso.onmicrosoft.com")],
        "applications": [{"id": "app-1", "appId": "appid-1", "displayName": "legacy-sync",
                          "passwordCredentials": [{
                              "keyId": "k1", "displayName": "forever",
                              "startDateTime": "2025-01-01T00:00:00Z",
                              "endDateTime": "2027-01-01T00:00:00Z"}]}],
        "graph_sp": [{"id": "graph-sp", "appId": _D.GRAPH_APP_ID, "appRoles": _GRAPH_ROLES}],
        _D.GRANTS: [{"id": "g1", "appRoleId": "role-rmrw", "principalId": "sp-ci",
                     "principalDisplayName": "ci-deployer", "principalType": "ServicePrincipal"},
                    {"id": "g2", "appRoleId": "role-read", "principalId": "sp-reader",
                     "principalDisplayName": "reader", "principalType": "ServicePrincipal"}],
        "registration": [{"id": "u-admin", "userPrincipalName": "admin0@contoso.com",
                          "userType": "member", "isAdmin": True, "isMfaRegistered": False},
                         {"id": "u-user", "userPrincipalName": "user@contoso.com",
                          "userType": "member", "isAdmin": False, "isMfaRegistered": False}],
        # Azure paths #3 and #6: ci-deployer's application (legacy-sync) is owned by an
        # ordinary user and trusts GitHub pull-request workflows.
        "service_principals": [service_principal("sp-ci", "appid-1", "ci-deployer"),
                               service_principal("sp-reader", "appid-2", "reader")],
        _D.APP_FICS: {"app-1": [app_fic("pr", "repo:contoso/deploy:pull_request")]},
        _D.OWNERS: {"application:app-1": [owner("dev-1", "dev@contoso.com")]},
    }


def good_entra_estate():
    """A tenant that passes every Entra check."""
    e = entra_estate()
    e["security_defaults"] = [{"isEnabled": True}]
    e["authorization_policy"] = [{"allowInvitesFrom": "adminsAndGuestInviters",
                                  "guestUserRoleId": "10dae51f-b6af-4016-8d66-8c2a99b929b3",
                                  "defaultUserRolePermissions": {"allowedToCreateApps": False}}]
    e["role_assignments"] = [_ga("user-0", upn="admin0@contoso.com"),
                             _ga("user-1", upn="admin1@contoso.com")]
    e["applications"][0]["passwordCredentials"][0]["endDateTime"] = "2025-06-01T00:00:00Z"
    e[_D.GRANTS] = [e[_D.GRANTS][1]]
    e["registration"][0]["isMfaRegistered"] = True
    e["registration"][1]["isMfaRegistered"] = True
    e[_D.APP_FICS] = {"app-1": [app_fic("main", "repo:contoso/deploy:ref:refs/heads/main")]}
    return e
