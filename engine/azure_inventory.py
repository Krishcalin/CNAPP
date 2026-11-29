#!/usr/bin/env python3
"""azure_inventory.py — the Azure inventory, read through Azure Resource Graph (Phase 1,
Azure A, of docs/MULTICLOUD_ROADMAP.md; §6.1 "Inventory").

Resource Graph answers a KQL query across every subscription the identity can read, one
page at a time. This module owns WHAT is asked (``QUERIES``) and how the answers become a
``Snapshot``; the SDK call itself is behind ``providers/azure_client.ResourceGraphSource``,
so this file stays pure and every test can drive it with a fake.

WHAT MAKES A SNAPSHOT INCOMPLETE, AND WHY EACH IS RECORDED RATHER THAN SWALLOWED
------------------------------------------------------------------------------
Every one of these would otherwise read as "no such resources", which a check would turn
into a PASS:

  * **a refused query** (``ReadDenied``): recorded with the grant that would allow it;
  * **a throttled query** (``ReadThrottled``) after the client's retries;
  * **a truncated answer**: Resource Graph sets ``resultTruncated`` when it stopped early;
  * **a page limit**: a listing still paging after ``max_pages`` is cut off, and says so;
  * **an invisible scope**: Resource Graph does not refuse a subscription the identity
    cannot read. It returns nothing from it. So the collector first asks which
    subscriptions it can see, and a subscription-scoped scan whose subscription is not
    among them is incomplete everywhere.

A management-group scan covers only the subscriptions the identity can see under it. That
is not a gap Resource Graph can reveal, so the snapshot states it as a caveat instead.

Pure: no SDK, no I/O. The source is injected.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Protocol, Tuple

from engine import cnapp_ref
from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable

#: `identity` is a column of its own in the resources table (a VM's managed identity is
#: there, not under properties); authorizationresources has fewer columns.
_COLUMNS = ("id, name, type, location, subscriptionId, resourceGroup, tags, sku, kind, "
            "identity, properties")
_AUTHZ_COLUMNS = "id, name, type, subscriptionId, properties"
#: The columns each table has; authorizationresources and networkresources have fewer.
_TABLE_COLUMNS = {"authorizationresources": _AUTHZ_COLUMNS,
                  "policyresources": _AUTHZ_COLUMNS,
                  "securityresources": _AUTHZ_COLUMNS,
                  "networkresources": "id, name, type, location, subscriptionId, properties"}


@dataclass(frozen=True)
class Query:
    name: str
    types: Tuple[str, ...]          # lower-case ARM resource types
    action: str                     # the RBAC read that lets the identity see them
    noun: str                       # for "No <noun> in scope"
    table: str = "resources"
    #: Names to keep, for a table whose type holds far more rows than a check reads
    #: (``securityresources`` assessments): the KQL filters on them, so the rest is never
    #: paged through. Constants from the engine, never input.
    names: Tuple[str, ...] = ()

    @property
    def kql(self) -> str:
        types = ", ".join(f"'{t}'" for t in self.types)
        cols = _TABLE_COLUMNS.get(self.table, _COLUMNS)
        names = (" | where name in~ (" + ", ".join(f"'{n}'" for n in self.names) + ")"
                 if self.names else "")
        return (f"{self.table} | where type in~ ({types}){names} | project {cols} "
                f"| order by id asc")


#: What the Azure checks read. One query per resource family, so a refusal or a
#: throttle costs exactly the checks that needed that family.
QUERIES: Dict[str, Query] = {q.name: q for q in (
    Query("storage", ("microsoft.storage/storageaccounts",),
          "Microsoft.Storage/storageAccounts/read", "storage accounts"),
    Query("nsg", ("microsoft.network/networksecuritygroups",),
          "Microsoft.Network/networkSecurityGroups/read", "network security groups"),
    Query("public_ip", ("microsoft.network/publicipaddresses",),
          "Microsoft.Network/publicIPAddresses/read", "public IP addresses"),
    # Attack surface feature 6 (engine/azure_dns): the DNS zones; each public zone's
    # record sets are a Resource Manager read (engine/azure_arm, dns_record_sets).
    Query("dns_zones", ("microsoft.network/dnszones",), "Microsoft.Network/dnszones/read",
          "DNS zones"),
    Query("keyvault", ("microsoft.keyvault/vaults",),
          "Microsoft.KeyVault/vaults/read", "key vaults"),
    Query("webapp", ("microsoft.web/sites",), "Microsoft.Web/sites/read",
          "App Service apps"),
    # Attack surface feature 6 (engine/azure_dns): deployment slots, read only for the
    # host names they serve. A query of its own, so the App Service checks do not judge
    # slots.
    Query("webapp_slots", ("microsoft.web/sites/slots",), "Microsoft.Web/sites/slots/read",
          "App Service deployment slots"),
    Query("acr", ("microsoft.containerregistry/registries",),
          "Microsoft.ContainerRegistry/registries/read", "container registries"),
    Query("aks", ("microsoft.containerservice/managedclusters",),
          "Microsoft.ContainerService/managedClusters/read", "AKS clusters"),
    # The access graph (engine/azure_graph.py): workloads, how they are reached, and what
    # their identities may do.
    Query("vm", ("microsoft.compute/virtualmachines",),
          "Microsoft.Compute/virtualMachines/read", "virtual machines"),
    Query("nic", ("microsoft.network/networkinterfaces",),
          "Microsoft.Network/networkInterfaces/read", "network interfaces"),
    Query("vnet", ("microsoft.network/virtualnetworks",),
          "Microsoft.Network/virtualNetworks/read", "virtual networks"),
    Query("role_assignments", ("microsoft.authorization/roleassignments",),
          "Microsoft.Authorization/roleAssignments/read", "role assignments",
          table="authorizationresources"),
    Query("role_definitions", ("microsoft.authorization/roledefinitions",),
          "Microsoft.Authorization/roleDefinitions/read", "role definitions",
          table="authorizationresources"),
    # The user-assigned managed identities, for the workload-identity join (Kubernetes
    # slice 3): their principalId/clientId are under properties. Their federated
    # credentials are NOT in Resource Graph and are read per identity through ARM.
    Query("managed_identity", ("microsoft.managedidentity/userassignedidentities",),
          "Microsoft.ManagedIdentity/userAssignedIdentities/read", "managed identities"),
    # Azure AI services accounts — Foundry (kind AIServices), Azure OpenAI and the single-
    # service kinds share one resource type and one key-and-network model (AZ-AI-01).
    Query("ai_account", ("microsoft.cognitiveservices/accounts",),
          "Microsoft.CognitiveServices/accounts/read", "AI services accounts"),
    # AI Foundry projects (Resource Graph's ``resources`` table indexes
    # microsoft.cognitiveservices/accounts/projects): the parents of the agent
    # applications (engine/azure_arm), and an AI asset whose managed identity is followed.
    Query("ai_project", ("microsoft.cognitiveservices/accounts/projects",),
          "Microsoft.CognitiveServices/accounts/projects/read", "AI Foundry projects"),
    # AI-SPM on Azure (engine/azure_ai.py): Azure Machine Learning workspaces (a Foundry
    # hub is one, of kind Hub) and Azure AI Search services, the vector store a RAG
    # application retrieves from. Their own properties are indexed; their contents are not
    # read (D8: the index's documents and vectors never are).
    Query("ml_workspace", ("microsoft.machinelearningservices/workspaces",),
          "Microsoft.MachineLearningServices/workspaces/read",
          "Azure Machine Learning workspaces"),
    Query("search_service", ("microsoft.search/searchservices",),
          "Microsoft.Search/searchServices/read", "AI Search services"),
    # The fronts an interface can be reached through without a public IP of its own: a
    # public load balancer's rules and NAT rules, and an application gateway's listeners.
    Query("load_balancer", ("microsoft.network/loadbalancers",),
          "Microsoft.Network/loadBalancers/read", "load balancers"),
    Query("app_gateway", ("microsoft.network/applicationgateways",),
          "Microsoft.Network/applicationGateways/read", "application gateways"),
    # API Management services (parity plan P6.1, engine/azure_apis): the service resource
    # only. Its APIs, policies and backends are child resources Resource Graph does not index.
    Query("apim", ("microsoft.apimanagement/service",),
          "Microsoft.ApiManagement/service/read", "API Management services"),
    # Azure Virtual Network Manager: the security admin configurations in effect on each
    # virtual network (one row per network, id <vnet>/providers/Microsoft.Network/
    # effectiveSecurityAdminRules/default). Their rules are evaluated BEFORE the NSGs and
    # can allow or deny on their own, so where one applies an NSG verdict is not final.
    Query("security_admin", ("microsoft.network/effectivesecurityadminrules",),
          "Microsoft.Network/virtualNetworks/read", "effective security admin rules",
          table="networkresources"),
    # The CIS Microsoft Azure Foundations families (engine/azure_cis.py).
    Query("databricks", ("microsoft.databricks/workspaces",),
          "Microsoft.Databricks/workspaces/read", "Databricks workspaces"),
    Query("network_watcher", ("microsoft.network/networkwatchers",),
          "Microsoft.Network/networkWatchers/read", "network watchers"),
    Query("activity_alerts", ("microsoft.insights/activitylogalerts",),
          "Microsoft.Insights/ActivityLogAlerts/read", "activity log alerts"),
    Query("app_insights", ("microsoft.insights/components",),
          "Microsoft.Insights/components/read", "Application Insights components"),
    Query("vpn_gateway", ("microsoft.network/virtualnetworkgateways",),
          "Microsoft.Network/virtualNetworkGateways/read", "virtual network gateways"),
    Query("waf_policy", ("microsoft.network/applicationgatewaywebapplicationfirewallpolicies",),
          "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/read",
          "application gateway WAF policies"),
    Query("bastion", ("microsoft.network/bastionhosts",),
          "Microsoft.Network/bastionHosts/read", "Bastion hosts"),
    Query("iot_hub", ("microsoft.devices/iothubs",), "Microsoft.Devices/IotHubs/read",
          "IoT hubs"),
    Query("iot_security", ("microsoft.security/iotsecuritysolutions",),
          "Microsoft.Security/iotSecuritySolutions/read", "Defender for IoT solutions"),
    Query("easm", ("microsoft.easm/workspaces",), "Microsoft.Easm/workspaces/read",
          "Defender EASM workspaces"),
    Query("policy_assignments", ("microsoft.authorization/policyassignments",),
          "Microsoft.Authorization/policyAssignments/read", "policy assignments",
          table="policyresources"),
    Query("flow_logs", ("microsoft.network/networkwatchers/flowlogs",),
          "Microsoft.Network/networkWatchers/flowLogs/read", "flow logs"),
    # Defender's system-update assessments only: the classic key and the Azure Update
    # Manager one (Azure/azure-policy, "Security Center" policy definitions).
    Query("update_assessments", ("microsoft.security/assessments",),
          "Microsoft.Security/assessments/read", "system-update assessments",
          table="securityresources",
          names=("4ab6e3c5-74dd-8b35-9ab9-f61b30875b27", "e1145ab1-eb4f-43d8-911b-36ddf771d13f")),
)}

#: Reading one user-assigned identity's federated credentials needs this action.
FIC_ACTION = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read"

#: The subscriptions the identity can see. Asked first: see "an invisible scope" above.
#: ``id`` is projected because Resource Graph pages only a result that carries it: without
#: it a listing past one page comes back truncated, with no token to the rest.
SUBSCRIPTIONS_KQL = ("resourcecontainers | where type =~ 'microsoft.resources/subscriptions' "
                     "| project id, subscriptionId, name, properties "
                     "| order by subscriptionId asc")
SUBSCRIPTIONS_ACTION = "Microsoft.Resources/subscriptions/read"

#: A listing still paging after this many pages is cut off and recorded as incomplete.
MAX_PAGES = 200


class ResourceGraphSource(Protocol):
    """A Resource Graph client already bound to a scope (subscriptions or management
    groups) and a credential. ``providers/azure_client`` has the real one."""

    def query(self, kql: str, skip_token: Optional[str] = None) -> Page: ...


class FederatedCredentialSource(Protocol):
    """Lists one user-assigned managed identity's federated identity credentials, through
    Azure Resource Manager (they are not in Resource Graph). ``providers/azure_client`` has
    the real one; raises the ``cnapp_collect`` outcomes on a refusal or a throttle."""

    def list(self, subscription_id: str, resource_group: str, resource_name: str) -> List[dict]: ...


@dataclass
class Snapshot:
    """Everything one collection saw. JSON-able, so a recorded snapshot can be replayed
    through the checks offline."""
    scope_uid: str
    rows: Dict[str, List[dict]] = field(default_factory=dict)
    #: query name -> why its answer is incomplete. A query here is NOT EVALUATED.
    gaps: Dict[str, str] = field(default_factory=dict)
    #: query name -> the RBAC action that was refused, for the coverage ledger.
    denied: Dict[str, str] = field(default_factory=dict)
    subscriptions: List[str] = field(default_factory=list)
    #: subscription id -> its management groups, nearest first (managementGroupAncestorsChain)
    ancestors: Dict[str, List[str]] = field(default_factory=dict)
    caveats: List[str] = field(default_factory=list)
    calls: int = 0
    #: one entry per user-assigned managed identity: its principal/client id and its
    #: federated credentials (``fics``), or ``gap`` when those could not be read. Filled by
    #: ``collect_federated_credentials``; empty until then.
    federated_credentials: List[dict] = field(default_factory=list)
    #: one entry per storage account whose containers had to be read (path #8): its
    #: ``containers``, or ``gap`` when they could not be. An account with no entry was not
    #: read. Filled by ``engine/azure_public_data.collect_blob_containers``.
    blob_containers: List[dict] = field(default_factory=list)
    #: read name -> one row per parent, for the Resource Manager reads Resource Graph cannot
    #: answer (``engine/azure_arm``): ``items`` / ``item``, or ``gap``.
    arm: Dict[str, List[dict]] = field(default_factory=dict)
    #: read name -> how many of its parents could not be read, when some could.
    partial: Dict[str, str] = field(default_factory=dict)
    #: When the collection ran (epoch seconds), so an age is measured against the moment
    #: the data was read and a replayed snapshot judges the same way. 0 means unknown, and
    #: a check that needs an age is then NOT EVALUATED rather than judged against today.
    collected_at: float = 0.0

    def to_dict(self) -> dict:
        return {"scope_uid": self.scope_uid, "rows": self.rows, "gaps": self.gaps,
                "denied": self.denied, "subscriptions": self.subscriptions,
                "ancestors": self.ancestors, "caveats": self.caveats, "calls": self.calls,
                "federated_credentials": self.federated_credentials,
                "blob_containers": self.blob_containers, "arm": self.arm,
                "partial": self.partial, "collected_at": self.collected_at}

    @classmethod
    def from_dict(cls, d: Mapping) -> "Snapshot":
        return cls(scope_uid=d["scope_uid"], rows={k: list(v) for k, v in d["rows"].items()},
                   gaps=dict(d.get("gaps", {})), denied=dict(d.get("denied", {})),
                   subscriptions=list(d.get("subscriptions", [])),
                   ancestors={k: list(v) for k, v in d.get("ancestors", {}).items()},
                   caveats=list(d.get("caveats", [])), calls=int(d.get("calls", 0)),
                   federated_credentials=list(d.get("federated_credentials", [])),
                   blob_containers=list(d.get("blob_containers", [])),
                   arm={k: list(v) for k, v in d.get("arm", {}).items()},
                   partial=dict(d.get("partial", {})),
                   collected_at=float(d.get("collected_at", 0.0)))


def _read_all(source: ResourceGraphSource, kql: str, snap: Snapshot,
              max_pages: int) -> Tuple[List[dict], Optional[str]]:
    """Every row of one query, following the skip token to the end. Returns the rows and
    the reason they are incomplete (None when they are complete)."""
    rows, token = [], None
    for _ in range(max_pages):
        page = source.query(kql, skip_token=token)
        snap.calls += 1
        rows += page.rows
        if page.truncated:
            return rows, "Resource Graph truncated the answer (resultTruncated)"
        token = page.next_token
        if not token:
            return rows, None
    return rows, f"still paging after {max_pages} pages; the rest was not read"


def collect(source: ResourceGraphSource, scope_uid: str, *,
            max_pages: int = MAX_PAGES, clock: Callable[[], float] = time.time) -> Snapshot:
    """Run every query in ``QUERIES`` against ``source`` for ``scope_uid``."""
    ref = cnapp_ref.parse_scope_uid(scope_uid)
    if ref.provider != "azure":
        raise ValueError(f"{scope_uid} is not an Azure scope")
    snap = Snapshot(scope_uid=scope_uid, collected_at=float(clock()))

    try:
        subs, why = _read_all(source, SUBSCRIPTIONS_KQL, snap, max_pages)
    except ReadDenied:
        subs, why = [], "the identity may not list subscriptions"
        snap.denied["subscriptions"] = SUBSCRIPTIONS_ACTION
    except ReadThrottled as e:
        subs, why = [], f"listing subscriptions was throttled ({e})"
    snap.subscriptions = sorted({str(r.get("subscriptionId", "")).lower()
                                 for r in subs if r.get("subscriptionId")})
    for r in subs:
        chain = ((r.get("properties") or {}).get("managementGroupAncestorsChain") or [])
        if r.get("subscriptionId"):
            snap.ancestors[str(r["subscriptionId"]).lower()] = [
                str(mg.get("name") or "").lower() for mg in chain if mg.get("name")]
    blind = None
    if why:
        blind = f"the visible subscriptions could not be established: {why}"
    elif ref.kind == "sub" and ref.native_id.lower() not in snap.subscriptions:
        blind = (f"subscription {ref.native_id} is not visible to this identity, and "
                 f"Resource Graph returns nothing (not an error) for a subscription it "
                 f"cannot read")
    elif ref.kind != "sub" and not snap.subscriptions:
        # Nothing visible under a management group or tenant reads, query by query, as an
        # empty estate: every family "No X in scope", coverage complete, connection healthy.
        blind = (f"no subscription is visible under {scope_uid}: either none exists or the "
                 f"identity holds no Reader there, and Resource Graph answers both with "
                 f"nothing rather than an error")
    elif ref.kind != "sub":
        snap.caveats.append(
            f"covers the {len(snap.subscriptions)} subscription(s) this identity can see "
            f"under {scope_uid}; one it cannot read is invisible to Resource Graph")

    if blind:
        # The visibility read itself: what is scoped to "every subscription" (the Resource
        # Manager reads of engine/azure_arm) must not run on a partial list as if whole.
        snap.gaps["subscriptions"] = blind
    for name, q in QUERIES.items():
        if blind:
            snap.rows[name], snap.gaps[name] = [], blind
            continue
        try:
            rows, why = _read_all(source, q.kql, snap, max_pages)
        except ReadDenied as e:
            rows, why = [], f"Resource Graph refused the query ({e})"
            snap.denied[name] = getattr(e, "action", "") or q.action
        except ReadThrottled as e:
            rows, why = [], f"Resource Graph throttled the query after retries ({e})"
        except ReadUnavailable as e:
            # A table this cloud's Resource Graph does not hold (networkresources, in a
            # sovereign cloud without Virtual Network Manager): that family's gap only.
            rows, why = [], f"Resource Graph cannot answer this query here ({e})"
        snap.rows[name] = rows
        if why:
            snap.gaps[name] = why
    return snap


@dataclass(frozen=True)
class ResourceRecord:
    """One Azure resource, as the checks see it."""
    id: str
    name: str
    type: str                       # lower-case ARM type
    scope_uid: str                  # azure.sub.<guid>
    location: str
    resource_group: str
    properties: Mapping
    sku: Mapping
    tags: Mapping
    identity: Mapping = None
    #: the ARM ``kind`` column: a storage account's (``FileStorage`` has no blob service)
    #: or an AI services account's (``AIServices`` is a Foundry resource).
    kind: str = ""


def collect_federated_credentials(source: FederatedCredentialSource, snap: Snapshot) -> None:
    """Read each user-assigned managed identity's federated credentials through ARM and
    record them on ``snap.federated_credentials``. A refused or throttled read for one
    identity is recorded as that identity's ``gap`` (NOT EVALUATED for the workload-identity
    join), never as "no trust". Does nothing when the ``managed_identity`` query itself had
    a gap — there is nothing to enumerate, and that gap is already recorded."""
    if "managed_identity" in snap.gaps:
        return
    failed = 0
    for rec in normalize(snap).get("managed_identity", []):
        props = rec.properties or {}
        entry = {"identity_id": rec.id, "name": rec.name,
                 "subscription_id": rec.scope_uid.rsplit(".", 1)[-1],
                 "resource_group": rec.resource_group,
                 "principal_id": str(props.get("principalId") or "").lower(),
                 "client_id": str(props.get("clientId") or ""), "fics": []}
        try:
            entry["fics"] = list(source.list(entry["subscription_id"],
                                             rec.resource_group, rec.name))
        except ReadDenied as e:
            entry["gap"] = f"the federated credentials could not be read ({e})"
            snap.denied["federated_credentials"] = getattr(e, "action", "") or FIC_ACTION
            failed += 1
        except ReadThrottled as e:
            entry["gap"] = f"reading the federated credentials was throttled ({e})"
            failed += 1
        except ReadUnavailable as e:
            entry["gap"] = f"the federated credentials could not be listed ({e})"
            failed += 1
        snap.calls += 1
        snap.federated_credentials.append(entry)
    if failed:
        snap.gaps["federated_credentials"] = (
            f"the federated credentials of {failed} managed identity(ies) could not be read")


def normalize(snap: Snapshot) -> Dict[str, List[ResourceRecord]]:
    """query name -> its records, in Resource Graph's order (by id)."""
    out: Dict[str, List[ResourceRecord]] = {}
    for name, rows in snap.rows.items():
        out[name] = [ResourceRecord(
            id=str(r.get("id", "")), name=str(r.get("name", "")),
            type=str(r.get("type", "")).lower(),
            scope_uid=f"azure.sub.{str(r.get('subscriptionId', '')).lower()}",
            location=str(r.get("location") or ""),
            resource_group=str(r.get("resourceGroup") or ""),
            properties=r.get("properties") or {}, sku=r.get("sku") or {},
            tags=r.get("tags") or {}, identity=r.get("identity") or {},
            kind=str(r.get("kind") or "")) for r in rows]
    return out
