"""Azure Resource Manager resource schemas, condensed, as the oracle for the Azure checks'
property reads (``tests/test_azure_field_shapes.py``).

Every Azure check reads fields off a Resource Graph record whose ``properties`` is the
resource's own Resource Manager ``properties`` object. The fixtures the checks are proven
against were written by the same hand as the checks, so a misspelt or misplaced property
passes every test and reads as always-WARN or always-PASS on every real tenant. This is the
Azure twin of ``tests/_gcp_discovery.py`` (Google's discovery documents) and
``tests/test_aws_api_contract.py`` (botocore's models).

* ``ROOTS`` names, for every Resource Graph type the checks read, the specification file
  in azure-rest-api-specs (at ``PIN``) and the resource definition its record follows. The
  newest stable version that defines it is used: Resource Graph does not document which
  api-version a record carries, and a property Resource Manager adds is not removed in a
  stable version.
* ``NO_SPEC`` names the types Resource Graph returns that no REST specification defines,
  each with why.
* ``tests/azure_schemas/arm.json`` holds the definitions reachable from the roots, condensed
  (``python tests/_azure_arm_refresh.py`` writes it; the only time anything here touches
  the network).
* ``resolve`` walks a recorded path (``properties.securityRules[].properties.access``) and
  says why it does not resolve, or None.
"""
from __future__ import annotations

import json
import os
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "azure_schemas", "arm.json")
#: azure-rest-api-specs, main on 2026-11-27.
PIN = "7d33abc50a94311cacc57b41fed0ad73cbca51c2"

_N = "network/resource-manager/Microsoft.Network/Network/stable/2026-05-01/"

#: Resource Graph type (lower-case) -> (file under specification/, resource definition).
ROOTS: Dict[str, Tuple[str, str]] = {
    "microsoft.apimanagement/service": (
        "apimanagement/resource-manager/Microsoft.ApiManagement/ApiManagement/stable/2024-05-01/"
        "apimdeployment.json", "ApiManagementServiceResource"),
    "microsoft.authorization/policyassignments": (
        "resources/resource-manager/Microsoft.Authorization/policy/stable/2026-07-01/openapi.json",
        "PolicyAssignment"),
    "microsoft.authorization/roleassignments": (
        "authorization/resource-manager/Microsoft.Authorization/Authorization/stable/2022-04-01/"
        "authorization-RoleAssignmentsCalls.json", "RoleAssignment"),
    "microsoft.authorization/roledefinitions": (
        "authorization/resource-manager/Microsoft.Authorization/Authorization/stable/2022-04-01/"
        "authorization-RoleDefinitionsCalls.json", "RoleDefinition"),
    "microsoft.cognitiveservices/accounts": (
        "cognitiveservices/resource-manager/Microsoft.CognitiveServices/CognitiveServices/stable/"
        "2026-11-01/cognitiveservices.json", "Account"),
    "microsoft.cognitiveservices/accounts/projects": (
        "cognitiveservices/resource-manager/Microsoft.CognitiveServices/CognitiveServices/stable/"
        "2026-11-01/cognitiveservices.json", "Project"),
    "microsoft.containerregistry/registries": (
        "containerregistry/resource-manager/Microsoft.ContainerRegistry/Registry/stable/2026-11-01/"
        "containerregistry.json", "Registry"),
    "microsoft.containerservice/managedclusters": (
        "containerservice/resource-manager/Microsoft.ContainerService/aks/stable/2026-09-01/"
        "managedClusters.json", "ManagedCluster"),
    "microsoft.databricks/workspaces": (
        "databricks/resource-manager/Microsoft.Databricks/Databricks/stable/2026-01-01/openapi.json",
        "Workspace"),
    "microsoft.insights/activitylogalerts": (
        "monitor/resource-manager/Microsoft.Insights/Insights/stable/2026-01-01/"
        "activityLogAlerts_API.json", "ActivityLogAlertResource"),
    "microsoft.keyvault/vaults": (
        "keyvault/resource-manager/Microsoft.KeyVault/KeyVault/stable/2026-05-15/openapi.json",
        "Vault"),
    "microsoft.machinelearningservices/workspaces": (
        "machinelearningservices/resource-manager/Microsoft.MachineLearningServices/"
        "MachineLearningServices/stable/2026-09-01/openapi.json", "Workspace"),
    "microsoft.network/applicationgateways": (_N + "applicationGateway.json", "ApplicationGateway"),
    "microsoft.network/applicationgatewaywebapplicationfirewallpolicies": (
        _N + "applicationGateway.json", "WebApplicationFirewallPolicy"),
    "microsoft.network/loadbalancers": (_N + "loadBalancer.json", "LoadBalancer"),
    "microsoft.network/networkinterfaces": (_N + "virtualNetwork.json", "NetworkInterface"),
    "microsoft.network/networksecuritygroups": (_N + "virtualNetwork.json", "NetworkSecurityGroup"),
    "microsoft.network/networkwatchers/flowlogs": (_N + "networkWatcher.json", "FlowLog"),
    "microsoft.network/publicipaddresses": (_N + "virtualNetwork.json", "PublicIPAddress"),
    "microsoft.network/virtualnetworkgateways": (_N + "networkGateway.json", "VirtualNetworkGateway"),
    "microsoft.network/virtualnetworks": (_N + "virtualNetwork.json", "VirtualNetwork"),
    "microsoft.search/searchservices": (
        "search/resource-manager/Microsoft.Search/Search/stable/2026-11-01/search.json",
        "SearchService"),
    "microsoft.security/assessments": (
        "security/resource-manager/Microsoft.Security/Security/stable/2021-06-01/assessments.json",
        "SecurityAssessmentResponse"),
    "microsoft.security/iotsecuritysolutions": (
        "security/resource-manager/Microsoft.Security/Security/stable/2019-08-01/"
        "iotSecuritySolutions.json", "IoTSecuritySolutionModel"),
    "microsoft.storage/storageaccounts": (
        "storage/resource-manager/Microsoft.Storage/Storage/stable/2026-09-01/openapi.json",
        "StorageAccount"),
    "microsoft.web/sites": (
        "web/resource-manager/Microsoft.Web/AppService/stable/2026-09-01/openapi.json", "Site"),
}

#: Resource Graph types no REST specification defines, so their reads are not resolved.
NO_SPEC: Dict[str, str] = {
    "microsoft.network/effectivesecurityadminrules": (
        "a Resource Graph-only type (the networkresources table's Azure Virtual Network "
        "Manager admin rules in effect); no specification in azure-rest-api-specs defines it"),
}


def root_ref(arm_type: str) -> str:
    f, d = ROOTS[arm_type]
    return f"{f}#{d}"


def load() -> dict:
    with open(DATA, encoding="utf-8") as fh:
        return json.load(fh)


# ── resolution ──────────────────────────────────────────────────────────────
def _opaque(node: Mapping) -> bool:
    """A free-form object: the specification says nothing about what is under it."""
    return (not any(k in node for k in ("properties", "allOf", "$ref", "items", "subtypes"))
            and node.get("type") in (None, "object")
            and "additionalProperties" not in node and "enum" not in node)


def _expand(defs: Mapping, nodes: Sequence[Mapping]) -> List[Mapping]:
    """Each node, what its ``$ref`` names, its ``allOf`` parts and its subtypes, recursively."""
    out, todo, seen = [], list(nodes), set()
    while todo:
        n = todo.pop()
        if id(n) in seen:
            continue
        seen.add(id(n))
        out.append(n)
        for ref in [n.get("$ref")] + list(n.get("subtypes") or ()):
            if ref and ref in defs:
                todo.append(defs[ref])
        todo += list(n.get("allOf") or ())
    return out


def resolve(defs: Mapping, ref: str, path: Sequence[str]) -> Optional[str]:
    """None when ``path`` (``("properties", "securityRules", "[]", ...)``) is a field the
    definition ``ref`` declares; otherwise why not."""
    if ref not in defs:
        return f"{ref} is not vendored"
    nodes: List[Mapping] = [defs[ref]]
    walked: List[str] = []
    for seg in path:
        ex = _expand(defs, nodes)
        if any(_opaque(n) for n in ex if n is not defs.get(ref)) and not any(
                "properties" in n or "items" in n or "additionalProperties" in n for n in ex):
            return None                     # a free-form object: anything may be below it
        nxt: List[Mapping] = []
        if seg == "[]":
            nxt = [n["items"] for n in ex if isinstance(n.get("items"), dict)]
        elif seg == "*":
            nxt = [n["additionalProperties"] for n in ex
                   if isinstance(n.get("additionalProperties"), dict)]
            nxt += [p for n in ex for p in (n.get("properties") or {}).values()]
        else:
            nxt = [n["properties"][seg] for n in ex if seg in (n.get("properties") or {})]
            if not nxt:
                nxt = [n["additionalProperties"] for n in ex
                       if isinstance(n.get("additionalProperties"), dict)]
        if not nxt:
            if any(_opaque(n) for n in ex):
                return None
            where = ".".join(walked) or "the resource"
            kinds = sorted({str(n.get("type")) for n in ex if n.get("type")})
            return (f"no {seg!r} under {where}"
                    + (f" (it is {'/'.join(kinds)})" if kinds and "object" not in kinds else ""))
        walked.append(seg)
        nodes = nxt
    return None
