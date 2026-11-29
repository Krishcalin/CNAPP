#!/usr/bin/env python3
"""azure_arm.py — the Resource Manager reads Resource Graph cannot answer (Phase 1, Azure A
and B, of docs/MULTICLOUD_ROADMAP.md: the CIS Microsoft Azure Foundations checks).

Resource Graph holds each resource's own properties, and most posture lives there. A
second kind of setting does not: it is an EXTENSION or CHILD resource that Resource Graph
does not index (Microsoft's table reference lists none of these). Where a subscription's
activity log goes (``diagnosticSettings``), which Defender plans are on (``pricings``),
who Defender emails (``securityContacts``), which locks exist, a vault's key and secret
metadata, a storage account's soft-delete and SMB settings — each is one GET against
Resource Manager, per subscription or per resource. Every api-version and property name
here was read from the azure-rest-api-specs repository (2026-11-03), not assumed; three
are preview-only because no GA version exists (diagnosticSettings, securityContacts).

WHAT THIS MODULE IS. A declaration of every such read (``READS``) and the collector that
runs them through an injected source (``providers/azure_client.ArmReadSource`` in
production, a fake in tests). The declaration is also the allowlist: the source refuses a
path whose suffix and api-version are not declared here, so the set of GETs the scanner can
send is exactly this table, reviewable in one place. Every action is a ``.../read``, which
Reader carries; none returns a secret (a Key Vault secret's VALUE is never in the
Resource Manager response; ``listKeys`` and ``config/list`` are POSTs and are not here).

NEVER A FALSE CLEAN, the same three rules as the inventory:
  * a read whose parents could not be listed is a gap, so its checks are NOT EVALUATED;
  * one resource's failed read is that resource's ``gap`` (a WARN on it), and the read
    names how many could not be read; a refusal names the action;
  * more than ``MAX_TARGETS`` parents is a gap, never a partial answer.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Protocol, Tuple

from engine.azure_inventory import QUERIES, ResourceRecord, Snapshot, normalize
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable

#: The parent of a subscription-scoped read.
SUBSCRIPTION = "subscription"
#: The parent of a tenant-scoped read: run once, and only where the scan covers the tenant
#: (a connection's root scope, where the Entra directory is read too). Its suffix is the
#: whole path; its row's ``parent`` is this word.
TENANT = "tenant"
#: More parents than this makes the read a gap: a scan never reports a partial answer as
#: whole, and a tenant with this many SQL servers should be scanned per subscription.
MAX_TARGETS = 2000


@dataclass(frozen=True)
class ArmRead:
    """One Resource Manager GET, run once per parent.

    ``parent`` is ``SUBSCRIPTION`` or the Resource Graph family whose rows are the parents;
    ``suffix`` is appended to the parent's id. ``listing`` reads a ``value`` array and
    follows ``nextLink``; otherwise the answer is one object. ``applies`` narrows the
    parents (a read that means nothing for some kinds of resource is not sent for them)."""
    name: str
    parent: str
    suffix: str
    api_version: str
    action: str
    noun: str
    listing: bool = True
    applies: Optional[Callable[[ResourceRecord], bool]] = None
    #: When ``parent`` names another READ, its items are the parents, and this is their
    #: Resource Manager type (lower-case), which the reader binds the suffix to. The parent
    #: read is declared first, so it has run.
    parent_kind: Optional[str] = None


class ArmSource(Protocol):
    """GETs one Resource Manager path. ``providers/azure_client.ArmReadSource`` is the real
    one; it raises the ``cnapp_collect`` outcomes on a refusal, a throttle or a fault."""

    def get(self, path: str, api_version: str, *, listing: bool): ...


_INSIGHTS = "2021-05-01-preview"
_SECURITY_PRICINGS = "2024-01-01"
_SECURITY_CONTACTS = "2023-12-01-preview"
_SECURITY_SETTINGS = "2022-05-01"
_SECURITY_VA = "2023-05-01"
_SUBSCRIPTION_POLICY = "2021-10-01"
_KV = "2023-07-01"
_LOCKS = "2020-05-01"
_STORAGE = "2023-01-01"
#: Microsoft.CognitiveServices, the first stable version that carries raiPolicies
#: (specification/cognitiveservices/.../CognitiveServices/stable/2024-10-01): Deployments_List
#: and RaiPolicies_List, DeploymentProperties.raiPolicyName, RaiPolicyProperties.mode /
#: basePolicyName / contentFilters[] {name, enabled, severityThreshold, blocking, source}.
_COGNITIVE = "2024-10-01"
#: The first stable Microsoft.CognitiveServices version with a project's agent applications
#: (.../stable/2025-12-01/cognitiveservices.json, AgentApplications_List: GET
#: .../projects/{projectName}/applications, an AgentApplicationResourceArmPaginatedResult of
#: value[] and nextLink; AgenticApplicationProperties.agents[], agentIdentityBlueprint and
#: defaultInstanceIdentity {kind, type, principalId}, authorizationPolicy.type, isEnabled).
#: Read from azure-rest-api-specs at 7d33abc5 (2026-11-27).
_COGNITIVE_AGENTS = "2025-12-01"
#: Microsoft.Network DNS, Record Sets - List By Dns Zone (GET .../dnsZones/{zone}/recordsets,
#: a RecordSetListResult of value[] and nextLink). The version Microsoft's REST reference
#: documents; read 2026-11-25 from learn.microsoft.com/rest/api/dns.
_DNS = "2018-05-01"
#: Microsoft.Authorization, the only stable version of role eligibility
#: (.../Authorization/stable/2020-10-01/RoleEligibilityScheduleInstance.json:
#: RoleEligibilityScheduleInstances_ListForScope, value[] of properties {scope,
#: roleDefinitionId, principalId, principalType, status, startDateTime, endDateTime,
#: condition}).
_ELIGIBILITY = "2020-10-01"
#: Microsoft.Authorization deny assignments (.../Authorization/stable/2022-04-01/
#: authorization-DenyAssignmentCalls.json, DenyAssignments_List: value[] of properties
#: {permissions[{actions, notActions, dataActions, notDataActions, condition}], scope,
#: doNotApplyToChildScopes, principals[{id, type}], excludePrincipals, condition}).
_DENY = "2022-04-01"

_FILE_KINDS = ("storage", "storagev2", "filestorage")
#: The AI services kinds that host model deployments: Azure OpenAI and a Foundry resource.
#: The single-service kinds (TextAnalytics, ComputerVision...) have none to list.
DEPLOYMENT_KINDS = ("openai", "aiservices")

#: Every Resource Manager read the checks make, by name. The source refuses any other.
READS: Dict[str, ArmRead] = {r.name: r for r in (
    # ── subscription scope ──────────────────────────────────────────────────
    ArmRead("sub_diagnostics", SUBSCRIPTION, "/providers/Microsoft.Insights/diagnosticSettings",
            _INSIGHTS, "Microsoft.Insights/diagnosticSettings/read",
            "activity-log diagnostic settings"),
    ArmRead("defender_pricings", SUBSCRIPTION, "/providers/Microsoft.Security/pricings",
            _SECURITY_PRICINGS, "Microsoft.Security/pricings/read", "Defender plans"),
    ArmRead("security_contacts", SUBSCRIPTION, "/providers/Microsoft.Security/securityContacts",
            _SECURITY_CONTACTS, "Microsoft.Security/securityContacts/read",
            "Defender security contacts"),
    ArmRead("security_settings", SUBSCRIPTION, "/providers/Microsoft.Security/settings",
            _SECURITY_SETTINGS, "Microsoft.Security/settings/read",
            "Defender integration settings"),
    # PIM-eligible Azure role assignments: an eligible role is held only once activated,
    # so engine/azure_graph draws it as a CONDITIONED edge and the Owner count reports it
    # beside the active ones. Resource Graph does not index eligibility.
    ArmRead("rbac_eligibility", SUBSCRIPTION,
            "/providers/Microsoft.Authorization/roleEligibilityScheduleInstances", _ELIGIBILITY,
            "Microsoft.Authorization/roleEligibilityScheduleInstances/read",
            "PIM-eligible role assignments"),
    # What Azure refuses whatever a role grants: a deny assignment drops, or conditions, a
    # privilege edge its principals and actions cover (engine/azure_graph._deny_outcome).
    ArmRead("deny_assignments", SUBSCRIPTION,
            "/providers/Microsoft.Authorization/denyAssignments", _DENY,
            "Microsoft.Authorization/denyAssignments/read", "deny assignments"),
    # What activating an eligible role takes: each role's policy assignment at the
    # subscription carries its effectiveRules (RoleManagementPolicyAssignments_ListForScope,
    # 2020-10-01); the rule ids are Microsoft's (Approval_EndUser_Assignment,
    # Enablement_EndUser_Assignment, AuthenticationContext_EndUser_Assignment).
    ArmRead("rbac_activation_rules", SUBSCRIPTION,
            "/providers/Microsoft.Authorization/roleManagementPolicyAssignments", _ELIGIBILITY,
            "Microsoft.Authorization/roleManagementPolicyAssignments/read",
            "PIM activation rules"),
    ArmRead("locks", SUBSCRIPTION, "/providers/Microsoft.Authorization/locks", _LOCKS,
            "Microsoft.Authorization/locks/read", "resource locks"),
    ArmRead("vuln_settings", SUBSCRIPTION,
            "/providers/Microsoft.Security/serverVulnerabilityAssessmentsSettings",
            _SECURITY_VA, "Microsoft.Security/serverVulnerabilityAssessmentsSettings/read",
            "server vulnerability assessment settings"),
    # ── tenant scope (root scope only) ──────────────────────────────────────
    ArmRead("subscription_policy", TENANT, "/providers/Microsoft.Subscription/policies/default",
            _SUBSCRIPTION_POLICY, "Microsoft.Subscription/Policies/default/read",
            "tenant subscription policy", listing=False),
    # ── per resource ────────────────────────────────────────────────────────
    ArmRead("keyvault_diagnostics", "keyvault",
            "/providers/Microsoft.Insights/diagnosticSettings", _INSIGHTS,
            "Microsoft.Insights/diagnosticSettings/read", "Key Vault diagnostic settings"),
    ArmRead("keyvault_keys", "keyvault", "/keys", _KV, "Microsoft.KeyVault/vaults/keys/read",
            "Key Vault keys (metadata)"),
    ArmRead("keyvault_secrets", "keyvault", "/secrets", _KV,
            "Microsoft.KeyVault/vaults/secrets/read", "Key Vault secrets (metadata, never "
            "values)"),
    ArmRead("databricks_diagnostics", "databricks",
            "/providers/Microsoft.Insights/diagnosticSettings", _INSIGHTS,
            "Microsoft.Insights/diagnosticSettings/read",
            "Databricks workspace diagnostic settings"),
    ArmRead("blob_service", "storage", "/blobServices/default", _STORAGE,
            "Microsoft.Storage/storageAccounts/blobServices/read",
            "storage blob service properties", listing=False,
            applies=lambda r: (r.kind or "").lower() != "filestorage"),
    ArmRead("file_service", "storage", "/fileServices/default", _STORAGE,
            "Microsoft.Storage/storageAccounts/fileServices/read",
            "storage file service properties", listing=False,
            applies=lambda r: (r.kind or "").lower() in _FILE_KINDS),
    # ── attack surface feature 6 (engine/azure_dns.py) ──────────────────────
    # Every record set of a PUBLIC zone; a private zone answers nobody outside.
    ArmRead("dns_record_sets", "dns_zones", "/recordsets", _DNS,
            "Microsoft.Network/dnszones/recordsets/read", "DNS record sets",
            applies=lambda r: str((r.properties or {}).get("zoneType") or "Public").lower()
            == "public"),
    # ── AI-SPM (engine/azure_ai.py) ─────────────────────────────────────────
    # A model deployment's content-filter policy is set PER DEPLOYMENT (raiPolicyName),
    # never on the account, so both the deployments and the account's policies are read:
    # a deployment's filter is never assumed from its account's.
    ArmRead("ai_deployments", "ai_account", "/deployments", _COGNITIVE,
            "Microsoft.CognitiveServices/accounts/deployments/read",
            "model deployments",
            applies=lambda r: (r.kind or "").lower() in DEPLOYMENT_KINDS),
    ArmRead("ai_rai_policies", "ai_account", "/raiPolicies", _COGNITIVE,
            "Microsoft.CognitiveServices/accounts/raiPolicies/read",
            "content-filter (RAI) policies",
            applies=lambda r: (r.kind or "").lower() in DEPLOYMENT_KINDS),
    # Where an AI account's request logs go. The setting is read, never the logs: the
    # Audit and RequestResponse categories are operation metadata, and no prompt or
    # completion text enters the scan (D2).
    ArmRead("ai_diagnostics", "ai_account",
            "/providers/Microsoft.Insights/diagnosticSettings", _INSIGHTS,
            "Microsoft.Insights/diagnosticSettings/read",
            "AI services account diagnostic settings"),
    # A Foundry project's agent applications: the agents they publish and the Entra agent
    # identities they run as (engine/azure_graph, AZ-AI-13/14). The definitions only: no
    # thread, run, message or file is read (D2). The agents' own list (listAgents) is a
    # POST action Reader does not carry, so it is not read.
    ArmRead("ai_agent_applications", "ai_project", "/applications", _COGNITIVE_AGENTS,
            "Microsoft.CognitiveServices/accounts/projects/applications/read",
            "agent applications"),
    # Each agent application's deployments (AgentDeployments_List, the same version): the
    # state (Running, Stopped, ...), the protocols served (Agent, A2A, Responses) and the
    # agent versions deployed. The action is as Microsoft's permissions reference writes it.
    ArmRead("ai_agent_deployments", "ai_agent_applications", "/agentDeployments",
            _COGNITIVE_AGENTS,
            "Microsoft.CognitiveServices/accounts/projects/applications/agentdeployments/read",
            "agent deployments",
            parent_kind="microsoft.cognitiveservices/accounts/projects/applications"),
)}

def _targets(read: ArmRead, snap: Snapshot,
             inv: Mapping[str, List[ResourceRecord]]) -> Tuple[List[str], Optional[str]]:
    """The parent ids one read runs against, and why it cannot run at all."""
    if read.parent == TENANT:
        return [""], None
    if read.parent == SUBSCRIPTION:
        if "subscriptions" in snap.gaps:
            # A truncated or unreadable listing: reading the subscriptions it did return
            # would report a subset as the whole estate.
            return [], f"the visible subscriptions are not known ({snap.gaps['subscriptions']})"
        if not snap.subscriptions:
            return [], "no subscription is visible, so nothing could be read"
        return [f"/subscriptions/{s}" for s in snap.subscriptions], None
    if read.parent in snap.gaps:
        return [], f"its parents were not listed ({snap.gaps[read.parent]})"
    if read.parent in READS:
        # the items another read returned; a parent row with a gap names its own gap, and
        # its children are then not known (by_parent has no row for them)
        return [str(item["id"]) for row in snap.arm.get(read.parent, [])
                for item in (row.get("items") or ()) if isinstance(item, dict)
                and item.get("id")], None
    recs = [r for r in inv.get(read.parent, []) if read.applies is None or read.applies(r)]
    return [r.id for r in recs], None


def collect(source: ArmSource, snap: Snapshot,
            reads: Mapping[str, ArmRead] = None, *, tenant: bool = False,
            max_targets: int = MAX_TARGETS) -> None:
    """Run every read in ``reads`` and record each parent's answer on ``snap.arm``:
    ``{"parent": id, "items": [...]}`` for a listing, ``{"parent": id, "item": {...}}`` for
    one object, or ``{"parent": id, "gap": why}``. A read that could not run at all, or
    of which no parent could be read, is a gap in ``snap.gaps``; a partial one says how many
    parents it missed in ``snap.partial``. Tenant-scoped reads run only when ``tenant``
    (the scan covers a connection's root); otherwise they are not attempted and leave no
    row, which their checks read as "not here"."""
    reads = READS if reads is None else reads
    inv = normalize(snap)
    for name, read in reads.items():
        if read.parent == TENANT and not tenant:
            continue
        targets, why = _targets(read, snap, inv)
        if why:
            snap.arm[name], snap.gaps[name] = [], why
            continue
        if len(targets) > max_targets:
            snap.arm[name] = []
            snap.gaps[name] = (f"{len(targets)} {read.noun} parents exceed the limit of "
                               f"{max_targets}; none was read, rather than some")
            continue
        rows, failed = [], 0
        for parent in targets:
            row: Dict[str, object] = {"parent": parent.lower() or TENANT}
            try:
                got = source.get(parent + read.suffix, read.api_version,
                                 listing=read.listing)
                row["items" if read.listing else "item"] = got
            except ReadDenied as e:
                row["gap"] = f"Resource Manager refused the read ({e})"
                snap.denied[name] = getattr(e, "action", "") or read.action
                failed += 1
            except ReadThrottled as e:
                row["gap"] = f"the read was throttled after retries ({e})"
                failed += 1
            except ReadUnavailable as e:
                row["gap"] = f"the read could not be completed ({e})"
                failed += 1
            snap.calls += 1
            rows.append(row)
        snap.arm[name] = rows
        parents = parent_noun(read)
        if targets and failed == len(targets):
            snap.gaps[name] = (f"the {read.noun} of none of the {len(targets)} {parents} "
                               f"could be read")
        elif failed:
            snap.partial[name] = (f"the {read.noun} of {failed} of {len(targets)} {parents} "
                                  f"could not be read")


def parent_noun(read: ArmRead) -> str:
    """What a read is run once per, in words: "subscriptions", "key vaults"."""
    if read.parent == TENANT:
        return "tenants"
    if read.parent == SUBSCRIPTION:
        return "subscriptions"
    if read.parent in READS:
        return READS[read.parent].noun
    return QUERIES[read.parent].noun


def parent_type(read: ArmRead) -> str:
    """The Resource Manager type a read's parent must be (lower-case), "subscription", or
    "tenant": the reader binds each declared suffix to it, so a suffix is never sent under
    a parent it was not declared for."""
    if read.parent in (TENANT, SUBSCRIPTION):
        return read.parent
    if read.parent_kind:
        return read.parent_kind
    return QUERIES[read.parent].types[0]


#: (suffix, api-version, parent type) the source may send under a subscription: the
#: allowlist, derived from READS. A suffix is allowed only under the parent it was declared
#: for: /keys under a vault, never under a cluster or a subscription.
ALLOWED: frozenset = frozenset((r.suffix.lower(), r.api_version, parent_type(r))
                               for r in READS.values() if r.parent != TENANT)
#: (path, api-version) pairs the source may send at tenant scope, each in full.
TENANT_PATHS: frozenset = frozenset((r.suffix.lower(), r.api_version) for r in READS.values()
                                    if r.parent == TENANT)



def by_parent(snap: Snapshot, name: str) -> Dict[str, dict]:
    """{parent id (lower-case): its row} for one read; a parent with no row was not read."""
    return {str(r.get("parent")): r for r in snap.arm.get(name, [])}
