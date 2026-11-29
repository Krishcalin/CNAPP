#!/usr/bin/env python3
"""azure_graph.py — the Azure access graph and its first attack path (Phase 1, Azure slice
5, of docs/MULTICLOUD_ROADMAP.md; §6.1 "Top attack paths", #1).

    internet -> network interface -> VM -> its managed identity -> Owner of a subscription

The VM's managed identity hands a token to anything running on the VM (the instance
metadata service needs no secret), so an internet-reachable VM whose identity can assign
roles is one remote exploit away from owning the subscription. This module builds that
graph from a Resource Graph snapshot and asks the provider-neutral engines the three
questions every cloud shares (Phase 0, F8-F10):

  * EXPOSURE (``cnapp_exposure``): is the NIC reachable from the internet? Its gates are
    the public IP, the subnet's NSG and the NIC's own NSG; Azure needs BOTH NSGs to allow
    inbound traffic, so the second narrows the first's ports. With no NSG at all, a
    Standard public IP admits nothing and a Basic one admits everything.
  * ACCESS (``cnapp_access``): can the identity make itself Owner of a subscription? The
    grant layer is a role assignment at the subscription, a management group above it, or
    the tenant root, whose role can write role assignments (Owner, User Access
    Administrator, or a custom role that grants it); a condition on the assignment makes
    the path conditioned. Deny assignments (``deny_assignments``) decide the deny layer of
    every privilege and capability edge (``_deny_outcome``); where they were not read the
    layer is UNREADABLE, which never drops a path, and the path says so.
  * PATHS (``cnapp_correlate``), with a vocabulary of Azure kinds.

Path #8 (AZ-PATH-08) needs no workload at all: a blob container that serves anonymous reads
is drawn as ``internet -EXPOSED_TO-> container`` (``engine/azure_public_data`` decides it)
and enumerated on its own, so it rests on the storage reads alone, never on the VM graph.

NEVER FALSE-CLEAN. AZ-PATH-01 is NOT EVALUATED when any read the graph rests on has a gap,
and a VM whose exposure could not be determined (a gate UNKNOWN) or whose identity holds a
role this snapshot cannot read is reported as such, never left out silently.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple

from engine import aws_checkdef as D
from engine import (aws_deepplane, azure_directory as Dir, azure_entra as E,
                    azure_federation, azure_public_data as PD, cnapp_access as A,
                    cnapp_correlate as C, cnapp_estate, cnapp_exposure as X)
from engine import azure_arm as ARM
from engine.aws_graph import SecurityGraph
from engine.azure_inventory import FIC_ACTION, QUERIES, ResourceRecord, Snapshot, normalize

#: Built-in roles that can write role assignments, by their well-known definition ids.
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
USER_ACCESS_ADMIN = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
_BUILTIN_ADMIN = {OWNER: "Owner", USER_ACCESS_ADMIN: "User Access Administrator"}
#: Built-in roles known NOT to write role assignments (Contributor's notActions exclude
#: Microsoft.Authorization/*/Write), so an identity holding only these is not reported
#: as undetermined when the snapshot carries no built-in definitions.
_BUILTIN_NOT_ADMIN = {"acdd72a7-3385-48ef-bd42-f606fba81ae7": "Reader",
                      "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor"}
_ASSIGN_ROLES = "microsoft.authorization/roleassignments/write"
#: What the graph is built from. A gap in any of them makes AZ-PATH-01 NOT EVALUATED.
GRAPH_INPUTS = ("vm", "nic", "public_ip", "nsg", "vnet", "role_assignments",
                "role_definitions")
_ANY_SOURCE = {"*", "internet", "any"}
#: Destinations that cover every interface an NSG protects (VirtualNetwork: every address
#: in the virtual network, which is where the interface's private address is).
_ANY_DESTINATION = {"*", "any", "virtualnetwork"}
_ALL_PORTS = (("tcp", 0, 65535), ("udp", 0, 65535))
VOCAB = C.vocabulary(("azure",))

_PATHS = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_DATA = {"PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-6"}
_PUBLIC = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}
_WI = {"PCI-DSS": "7.1.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}
#: A federated credential that admits an external CI system's tokens is the use of an
#: external system (AC-20): the path exists because another party's platform is trusted.
_EXTERNAL = dict(_PATHS, NIST="AC-20")
#: The AWS AI blast-radius checks' tuples (AISPM-01 / AISPM-02).
_AI_ADMIN = {"PCI-DSS": "7.1.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}
_AI_DATA = {"PCI-DSS": "7.1.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}

#: Each attack-path check and the reads its graph rests on. A gap in any of them makes
#: THAT check NOT EVALUATED (the others still run); #1 and #7 share the base graph.
_PATH_INPUTS = {
    "AZ-PATH-01": GRAPH_INPUTS,
    "AZ-PATH-02": GRAPH_INPUTS + ("storage",),
    "AZ-PATH-04": GRAPH_INPUTS + ("keyvault",),
    "AZ-PATH-07": GRAPH_INPUTS,
    "AZ-PATH-03": GRAPH_INPUTS,
    "AZ-PATH-06": GRAPH_INPUTS + ("managed_identity", "federated_credentials"),
}
#: The AI resources whose managed identity the graph follows (AI-SPM, AccuKnox parity
#: P5.1): Resource Graph family -> node kind. Code the resource runs (a Foundry agent's
#: tools, an ML job, a search indexer's skillset) is handed that identity's token without
#: a secret, so what the identity can reach is the resource's blast radius.
AI_KINDS = {"ai_account": "AzureAIServicesAccount", "ml_workspace": "AzureMLWorkspace",
            "search_service": "AzureSearchService", "ai_project": "AzureAIFoundryProject"}
#: A Foundry project's agent applications (engine/azure_arm ``ai_agent_applications``): a
#: node each, with an edge to each Entra agent identity it states, so AZ-AI-13/14 judge
#: what an agent can reach as they judge a managed identity.
K_AGENT_APP = "AzureAgentApplication"
K_AGENT_IDENTITY = "EntraAgentIdentity"
#: Where an agent application states the identities it runs as (AgenticApplicationProperties).
_AGENT_IDENTITY_FIELDS = ("agentIdentityBlueprint", "defaultInstanceIdentity")
#: What the AI blast radius rests on: the AI families, the roles, and the targets a role
#: reaches through (another VM's identity by run-command, a user-assigned identity by a
#: federated-credential write). No exposure input: no ingress is claimed (AWS AIPATH-01's
#: rule), so a gap in the NIC or NSG listings costs these checks nothing.
_AI_INPUTS = ("role_assignments", "role_definitions", "vm", "managed_identity") + \
    tuple(AI_KINDS) + ("ai_agent_applications",)
_PATH_INPUTS["AZ-AI-13"] = _AI_INPUTS
_PATH_INPUTS["AZ-AI-14"] = _AI_INPUTS + ("storage", "keyvault")
#: The identity-plane paths (#3, #6) also rest on Entra reads, so they are evaluated only
#: where the directory is read: a connection's root scope, like the Entra checks.
_DIR_INPUTS = {
    "AZ-PATH-03": ("role_assignments", "applications", "graph_sp", Dir.GRANTS,
                   "service_principals"),
    # graph_sp and the grants: #6's identity can reach Owner through #3's Graph edge, which
    # is drawn from them, so a gap there is a gap in #6 too.
    "AZ-PATH-06": ("applications", "service_principals", Dir.APP_FICS, "graph_sp",
                   Dir.GRANTS),
    # An AI identity holding an escalating Graph permission reaches Owner through it too.
    "AZ-AI-13": ("graph_sp", Dir.GRANTS),
}


def _path_perms(inputs, what):
    # an input is a Resource Graph family or a Resource Manager read (engine/azure_arm)
    return tuple(D.Perm(QUERIES[q].action if q in QUERIES else ARM.READS[q].action,
                        f"read the {(QUERIES[q] if q in QUERIES else ARM.READS[q]).noun} {what}",
                        provider="azure") for q in inputs)


def _agent_identities(app: Mapping) -> List[Tuple[str, str, str]]:
    """(principal id, identity kind, field) for each identity an agent application states
    with a principal id, in field order, each principal once."""
    props = (app or {}).get("properties") or {}
    out: List[Tuple[str, str, str]] = []
    for f in _AGENT_IDENTITY_FIELDS:
        ident = props.get(f) if isinstance(props.get(f), dict) else {}
        pid = _low(ident.get("principalId"))
        if pid and pid not in {p for p, _k, _f in out}:
            out.append((pid, str(ident.get("kind") or ""), f))
    return out


def _agent_deployments(row: Optional[Mapping]) -> dict:
    """An application's deployments as node props: each one's name, state, protocols,
    type and agent versions (AgentDeploymentProperties), and ``running``, whether any is in
    the Running state; ``deployments_why`` instead when they were not read."""
    if row is None or row.get("gap"):
        return {"deployments_why": (str(row["gap"]) if row else "the deployments were not "
                                    "read"), "running": None}
    out = []
    for d in row.get("items") or ():
        p = (d or {}).get("properties") or {}
        out.append({"name": str(d.get("name") or p.get("displayName") or ""),
                    "state": str(p.get("state") or "") or None,
                    "type": str(p.get("deploymentType") or "") or None,
                    "protocols": sorted({str(x.get("protocol")) for x in p.get("protocols") or ()
                                         if isinstance(x, dict) and x.get("protocol")}),
                    "agents": [f"{a.get('agentName')}:{a.get('agentVersion')}"
                               for a in p.get("agents") or ()
                               if isinstance(a, dict) and a.get("agentName")][:20]})
    return {"deployments": out[:20] or None,
            "running": any(d["state"] == "Running" for d in out)}


def _agent_apps(snap: Snapshot, inv) -> Tuple[List[Tuple[ResourceRecord, dict]],
                                               List[Tuple[ResourceRecord, str]]]:
    """(every agent application read, with its project) and (each project whose
    applications are not known, with why). A project with no answer was not read: never an
    empty list."""
    read = "ai_agent_applications" in snap.arm
    rows = ARM.by_parent(snap, "ai_agent_applications")
    apps, unread = [], []
    for proj in inv.get("ai_project", []):
        row = rows.get(_low(proj.id))
        if row is None:
            unread.append((proj, "they were not read in this scan" if read else
                           "they were not read: the session has no Resource Manager reader"))
        elif row.get("gap"):
            unread.append((proj, str(row["gap"])))
        else:
            apps += [(proj, a) for a in (row.get("items") or ())
                     if isinstance(a, dict) and a.get("id")]
    return apps, unread


def _graph_perms(check, what):
    perms = sorted({Dir.QUERIES[q].permission if q in Dir.QUERIES else Dir.GRANTS_PERMISSION
                    for q in _DIR_INPUTS[check]})
    return tuple(D.Perm(p, f"read the Entra ID objects {what}", provider="azure")
                 for p in perms)


#: A role held through a group is followed to the group's members, read through Graph on a
#: connection's root scope.
_GROUP_PERM = (D.Perm(Dir.GROUP_MEMBERS_PERMISSION, "read the members of the groups that "
                      "hold a role, to follow the role to them", provider="azure"),)


DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="AZ-WI-01", section="AZ-IDENTITY", severity="LOW", compliance=_WI,
        remediation="az identity federated-credential list --identity-name <IDENTITY> "
                    "--resource-group <RG>",
        risk="A user-assigned managed identity has a federated identity credential that "
             "trusts a Kubernetes workload. It accepts a token whose issuer is a cluster's "
             "OpenID issuer and whose subject is a service account. Any pod that runs as that "
             "service account can exchange its projected token for this identity's token. So "
             "whatever the identity may do in Azure can be done from inside the cluster. "
             "This is the trust that lets a cluster compromise reach the subscription. "
             "MonitorCloud draws the whole path once the cluster is also connected.",
        impact="A pod using the trusted service account gets this identity's Azure "
               "access.",
        steps=("Confirm the credential names the intended cluster issuer and the exact "
               "service-account subject, not a wider or old one.",
               "Scope the managed identity to least privilege, and connect the cluster so "
               "MonitorCloud can trace the full cross-cloud path."),
        permissions=(
            D.Perm(QUERIES["managed_identity"].action, "list the user-assigned managed "
                   "identities", provider="azure"),
            D.Perm(FIC_ACTION, "read each identity's federated credentials",
                   provider="azure")),
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-01", section="AZ-PATHS", severity="CRITICAL", compliance=_PATHS,
        remediation="az role assignment delete --assignee <PRINCIPAL_ID> --role Owner "
                    "--scope /subscriptions/<SUBSCRIPTION_ID>",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can assign roles at subscription scope or above. Anything that runs code on "
             "the VM (an unpatched service, a weak password on an open port) can ask the "
             "instance metadata service for the identity's token, with no secret needed. "
             "It can then use the token to make itself Owner of the subscription.",
        impact="One exploit on an exposed VM gives ownership of the subscription.",
        steps=("Remove the privileged role assignment from the VM's managed identity, or "
               "scope it to the resources the workload actually manages.",
               "Close the exposure. Remove the public IP, or restrict the NSG rules to "
               "trusted sources and put management behind Azure Bastion.",
               "Re-scan and confirm AZ-PATH-01 passes."),
        permissions=_path_perms(GRAPH_INPUTS, "the attack-path graph is built from") + _GROUP_PERM,
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-02", section="AZ-PATHS", severity="CRITICAL", compliance=_PATHS,
        remediation="az storage account update --name <ACCOUNT> --resource-group <RG> "
                    "--allow-shared-key-access false",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can list the access keys of a storage account that still allows shared-key "
             "access (listKeys through Owner, Contributor or a custom role). An account "
             "key gives the whole account. It reads and writes every blob, file, queue and "
             "table. It bypasses data-plane RBAC completely, so no data-plane role "
             "assignment limits it. Code on the exposed VM asks the metadata service "
             "for the identity's token and lists the key with it.",
        impact="One exploit on an exposed VM gives full read/write of the storage "
               "account's data, outside RBAC.",
        steps=("Disable shared-key access on the account so only data-plane RBAC grants "
               "data access (az storage account update --allow-shared-key-access false).",
               "Remove the role that holds listKeys from the VM's managed identity, or scope "
               "it away from this account.",
               "Close the VM's internet exposure, and re-scan."),
        permissions=_path_perms(_PATH_INPUTS["AZ-PATH-02"], "the listKeys path is built from") + _GROUP_PERM,
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-04", section="AZ-PATHS", severity="CRITICAL", compliance=_DATA,
        remediation="az keyvault update --name <VAULT> --enable-rbac-authorization true",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can write the configuration of a key vault that is in access-policy mode "
             "(Microsoft.KeyVault/vaults/write, not on Azure RBAC). vaults/write lets the "
             "identity add an access policy granting itself get and list on the vault's "
             "secrets, keys and certificates. This turns a control-plane permission into a "
             "data-plane one. Code on the exposed VM uses the identity's token to grant "
             "itself the policy and then read every secret the vault holds.",
        impact="One exploit on an exposed VM gives read of every secret, key and "
               "certificate in the vault.",
        steps=("Move the vault to Azure RBAC, where vaults/write does not grant data "
               "access (az keyvault update --enable-rbac-authorization true).",
               "Remove the role that holds vaults/write from the VM's managed identity, or "
               "scope it away from this vault.",
               "Close the VM's internet exposure, and re-scan."),
        permissions=_path_perms(_PATH_INPUTS["AZ-PATH-04"], "the Key Vault path is built from") + _GROUP_PERM,
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-07", section="AZ-PATHS", severity="CRITICAL", compliance=_PATHS,
        remediation="az role assignment delete --assignee <PRINCIPAL_ID> "
                    "--scope <VM_RESOURCE_ID>",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can run code on another virtual machine whose own managed identity is "
             "privileged. It does this through runCommand, a run-command resource or a VM "
             "extension. Each of these runs an arbitrary script as the target VM. The exposed "
             "VM's identity runs code on the second VM, asks that VM's metadata service "
             "for its token, and uses it to make itself Owner of the subscription. So "
             "first access on one workload reaches the privilege of another.",
        impact="One exploit on an exposed VM gives ownership of the subscription through "
               "a second workload's identity.",
        steps=("Remove the run-command or extension-write role from the first identity, "
               "or scope it away from the privileged VM.",
               "Reduce the second VM's identity to least privilege so running code on it "
               "is not a way to become Owner.",
               "Close the first VM's internet exposure, and re-scan."),
        permissions=_path_perms(_PATH_INPUTS["AZ-PATH-07"], "the run-command path is built from") + _GROUP_PERM,
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-03", section="AZ-PATHS", severity="CRITICAL", compliance=_PATHS,
        remediation="az ad app permission delete --id <APP_ID> "
                    "--api 00000003-0000-0000-c000-000000000000",
        risk="A service principal holds a Microsoft Graph application permission that can "
             "make it Global Administrator, and something other than a tenant "
             "administrator controls it. A workload reachable from the internet carries "
             "its token. Or its application holds a client secret valid for more than a "
             "year. Or a user who is not a Global or Privileged Role Administrator owns it "
             "and so can add a credential to it. A Global Administrator can turn on "
             "elevated access, which grants User Access Administrator at root scope (/). "
             "So control of the whole tenant's Azure estate follows.",
        impact="Control of one application credential or one ordinary account gives "
               "control of the tenant and every subscription in it.",
        steps=("Remove the escalating Graph permission, or replace it with the narrowest "
               "permission that does the job.",
               "Remove owners who are not tenant administrators, move the application to a "
               "certificate or federated credential, and delete long-lived secrets.",
               "Re-scan and confirm AZ-PATH-03 passes."),
        permissions=_path_perms(_PATH_INPUTS["AZ-PATH-03"], "the identity-plane path is "
                                "built from") + _graph_perms("AZ-PATH-03", "it rests on"),
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-06", section="AZ-PATHS", severity="CRITICAL", compliance=_EXTERNAL,
        remediation="az identity federated-credential delete --name <CREDENTIAL> "
                    "--identity-name <IDENTITY> --resource-group <RG>",
        risk="A managed identity or app registration has a federated identity credential "
             "that accepts tokens for code nobody has reviewed yet. It accepts GitHub Actions' "
             "pull_request subject, which a workflow run for a pull request carries, or a "
             "claims-matching expression that allows many repositories, branches or "
             "workflows at once. The identity can make itself Owner of a subscription. So "
             "a change proposed in a pull request, or a pipeline the pattern was never "
             "meant to cover, can get an Owner-capable token.",
        impact="Unreviewed pipeline code can take ownership of the subscription.",
        steps=("Replace the credential with one whose subject names a protected branch or "
               "a deployment environment with required reviewers.",
               "Reduce the identity's role to what the pipeline deploys, at the narrowest "
               "scope.",
               "Re-scan and confirm AZ-PATH-06 passes."),
        permissions=_path_perms(GRAPH_INPUTS + ("managed_identity",), "the federated-"
                                "credential path is built from")
        + (D.Perm(FIC_ACTION, "read each managed identity's federated credentials",
                  provider="azure"),) + _graph_perms("AZ-PATH-06", "it rests on"),
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-08", section="AZ-PATHS", severity="CRITICAL", compliance=_PUBLIC,
        remediation="az storage account update --name <ACCOUNT> --resource-group <RG> "
                    "--allow-blob-public-access false",
        risk="A blob container allows anonymous reads from the internet, and its storage "
             "account is tagged as holding classified data (a DataClassification, "
             "Sensitivity or similar tag with a sensitive value, or a pii or phi tag). The "
             "container's access level, the account's anonymous-access setting and its "
             "firewall all allow an unauthenticated request from any network. So anyone who "
             "finds the URL can read the data the account's own owners marked sensitive with "
             "one HTTP request. Storage account names are global and are often "
             "enumerated. No credential is involved, so no sign-in log or role assignment "
             "records who read it.",
        impact="Data its owners classified as sensitive can be read by anyone on the "
               "internet without a credential.",
        steps=("Set the container's access level to Private, or disallow anonymous access "
               "on the account (az storage account update --allow-blob-public-access "
               "false), which overrides every container in it.",
               "If the data must be shared, share it through Entra ID or a short-lived "
               "user-delegation SAS instead of anonymous access.",
               "Review the account's logs for anonymous reads of the container, then "
               "re-scan and confirm AZ-PATH-08 passes."),
        permissions=(
            D.Perm(QUERIES["storage"].action, "read each storage account's anonymous-access "
                   "setting, firewall and tags", provider="azure"),
            D.Perm(PD.CONTAINERS_ACTION, "list each storage account's blob containers and "
                   "their access level", provider="azure")),
        provider="azure"),
    # The AI blast radius (AWS AISPM-01 / AISPM-02's analogues), decided by reachability
    # from each AI resource through its managed identity. No ingress is claimed: prompt
    # injection arrives in content and needs no network route, so the leg that bounds the
    # damage is what the identity reaches.
    D.CheckDef(
        id="AZ-AI-13", section="AZ-AI", severity="HIGH", compliance=_AI_ADMIN,
        remediation="az role assignment delete --assignee <PRINCIPAL_ID> --role Owner "
                    "--scope /subscriptions/<SUBSCRIPTION_ID>",
        risk="An AI resource (an Azure OpenAI or Foundry account, a Foundry project, a "
             "Machine Learning workspace or an AI Search service) runs as a managed identity, "
             "or a Foundry agent application runs as an Entra agent identity, that can make "
             "itself Owner of a subscription. The way is one of these: a role that writes "
             "role assignments, running code on a VM whose identity can, a federated "
             "credential written onto a privileged user-assigned identity, or an escalating "
             "Microsoft Graph permission. The platform gives that identity's token, without a "
             "secret, to whatever runs under the resource (an agent's tools, a job's code, an "
             "indexer's skillset). So a prompt injection that directs a tool, or a "
             "poisoned job, is one step from owning the subscription. This is a statement "
             "of capability, decided from configuration, not of an incident.",
        impact="A compromise of the AI workload's code path is a compromise of the "
               "subscription.",
        steps=("Remove the privileged role from the AI resource's managed identity, or give "
               "the resource a dedicated user-assigned identity scoped to the stores and "
               "models it uses.",
               "Where the route goes through another VM or identity, remove that step too "
               "(remove run-command or federated-credential write rights).",
               "Re-scan and confirm AZ-AI-13 passes."),
        permissions=_path_perms(_PATH_INPUTS["AZ-AI-13"], "the AI identity's reach is "
                                "built from") + _GROUP_PERM,
        provider="azure"),
    D.CheckDef(
        id="AZ-AI-14", section="AZ-AI", severity="HIGH", compliance=_AI_DATA,
        remediation="az storage account update --name <ACCOUNT> --resource-group <RG> "
                    "--allow-shared-key-access false",
        risk="An AI resource runs as a managed identity that can read the whole of a store "
             "tagged as holding classified data, through the control plane. It can list a "
             "classified storage account's keys (shared-key access is on, so the keys read "
             "every blob) or grant itself a classified access-policy key vault's secrets. "
             "The identity's token is available to whatever the resource runs. So an "
             "injected instruction or a poisoned job can read and exfiltrate the data with "
             "no further compromise. Data-plane roles are followed too (the Storage Blob, "
             "File, Queue and Table data readers and contributors, and the Key Vault roles "
             "that read secrets of an RBAC-mode vault), so a PASS covers both planes.",
        impact="One injected instruction is enough for the AI workload to reach classified "
               "data.",
        steps=("Disable shared-key access on the storage account and put the vault on Azure "
               "RBAC, so a control-plane role no longer gives access to the data.",
               "Grant the AI identity data-plane read only on the containers or secrets it "
               "needs.",
               "Re-scan and confirm AZ-AI-14 passes."),
        permissions=_path_perms(_PATH_INPUTS["AZ-AI-14"], "the AI identity's data reach is "
                                "built from") + _GROUP_PERM,
        provider="azure"),
)}
D.register(*DEFS.values())


def _low(x) -> str:
    return str(x or "").lower()


def _ports(spec) -> Optional[Tuple[int, int]]:
    s = str(spec or "").strip()
    if s in ("*", ""):
        return (0, 65535) if s == "*" else None
    lo, sep, hi = s.partition("-")
    if not lo.isdigit() or (sep and not hi.isdigit()):
        return None
    return (int(lo), int(hi or lo))


def _subtract(ranges: List[Tuple[int, int]], cut: Tuple[int, int]) -> List[Tuple[int, int]]:
    out = []
    for lo, hi in ranges:
        if cut[1] < lo or cut[0] > hi:
            out.append((lo, hi))
            continue
        if lo < cut[0]:
            out.append((lo, cut[0] - 1))
        if hi > cut[1]:
            out.append((cut[1] + 1, hi))
    return out


def _network(spec) -> Optional[ipaddress._BaseNetwork]:
    try:
        return ipaddress.ip_network(str(spec).strip(), strict=False)
    except ValueError:
        return None


def internet_source(spec, family: Optional[int] = None) -> bool:
    """Whether an NSG source prefix is the whole internet for ``family`` (4, 6, or None
    for either). ``*``, ``Internet`` and ``Any`` cover both families; a CIDR covers only
    its own, and covers it whole only at prefix length 0, however the network bits are
    written (``10.0.0.0/0`` is still everything). ``0.0.0.0`` alone has always been read as
    any IPv4 source here, and still is."""
    s = _low(spec).strip()
    if s in _ANY_SOURCE:
        return True
    if s == "0.0.0.0":
        return family in (None, 4)
    n = _network(s)
    return bool(n and n.prefixlen == 0 and family in (None, n.version))


def internet_sources(specs, family: Optional[int] = None) -> bool:
    """Whether a rule's source prefixes admit the whole internet for ``family``: one of
    them does on its own (``internet_source``), or their CIDRs together collapse to the
    default route. ``0.0.0.0/1`` with ``128.0.0.0/1`` is everyone and neither half is a
    ``/0``; judging each prefix alone read such a rule as closed, so the NSG checks and
    every VM path passed (quality review 2026-11-20)."""
    items = [x for x in (specs or ()) if x is not None]
    if any(internet_source(x, family) for x in items):
        return True
    import ipaddress
    for version in ((family,) if family in (4, 6) else (4, 6)):
        nets = [n for n in (_network(_low(x).strip()) for x in items)
                if n is not None and n.version == version]
        if len(nets) >= 2:
            merged = list(ipaddress.collapse_addresses(nets))
            if len(merged) == 1 and merged[0].prefixlen == 0:
                return True
    return False


@dataclass(frozen=True)
class Target:
    """The interface an NSG rule is judged for: the private address its public IP
    translates to (inbound rules are evaluated after that translation) and the application
    security groups its ip configuration belongs to."""
    ips: Tuple[str, ...] = ()
    asgs: frozenset = frozenset()


def _destination_applies(props: Mapping, target: Optional[Target]) -> Optional[bool]:
    """Whether a rule's DESTINATION covers ``target``; None when it cannot be decided.
    With no target (an NSG judged on its own) only a destination that covers every
    interface decides anything. An unreported destination is any, as it always was."""
    asgs = {_low(a.get("id")) for a in props.get("destinationApplicationSecurityGroups") or []
            if isinstance(a, Mapping) and a.get("id")}
    if asgs:
        return None if target is None else bool(asgs & target.asgs)
    specs = [props.get("destinationAddressPrefix")] + list(
        props.get("destinationAddressPrefixes") or [])
    vals = [_low(s).strip() for s in specs if s is not None and str(s).strip()]
    if not vals or any(v in _ANY_DESTINATION for v in vals):
        return True
    if target is None or not target.ips:
        return None
    ips = [ipaddress.ip_address(i) for i in target.ips if _network(i) is not None]
    nets = [_network(v) for v in vals]
    if any(n is not None and any(ip.version == n.version and ip in n for ip in ips)
           for n in nets):
        return True
    return None if any(n is None for n in nets) else False


def vnet_source(spec, gateway: Sequence = ()) -> Optional[bool]:
    """Whether an NSG source covers traffic from inside the virtual network, as an
    application gateway's instances send it to their backends: ``*``, ``Any`` and
    ``VirtualNetwork`` do, a CIDR does when it contains the gateway's subnet, and a service
    tag such as ``Internet`` does not. None when a CIDR cannot be compared because the
    gateway's subnet prefix is not known."""
    s = _low(spec).strip()
    if s in ("*", "any", "virtualnetwork"):
        return True
    n = _network(s)
    if n is None:
        return False
    if not gateway:
        return None
    return any(g.version == n.version and g.subnet_of(n) for g in gateway)


def nsg_evaluate(nsg: ResourceRecord, target: Optional[Target] = None,
                 family: Optional[int] = None, *, source=None, default_allow: bool = False
                 ) -> Tuple[Optional[Dict[str, List[Tuple[int, int]]]], str]:
    """The port ranges an NSG lets in, by protocol, and why it could not say when the
    first is None.

    Rules are taken in priority order: a rule decides the ports it matches and nothing
    after it can change them, so a higher-priority Deny blocks a later Allow. A rule counts
    only when its source matches (``source``: by default the whole internet for
    ``family``) and its destination covers ``target``. What no custom rule decides falls
    to Azure's default rules: DenyAllInbound for the internet, AllowVnetInBound for traffic
    from inside the virtual network (``default_allow``). For one interface, a rule whose
    source or destination cannot be matched (a service tag, an address not reported)
    leaves the verdict undetermined if it touches a port still in play. For an NSG judged
    on its own (``target`` None) an Allow aimed at any interface counts, and a Deny
    shadows only when it covers every interface: the question is whether some interface
    it protects is open."""
    rules = (nsg.properties or {}).get("securityRules")
    if rules is None:
        return None, "its rules are not in the snapshot"
    match = source or (lambda spec: internet_source(spec, family))
    ordered = sorted((r.get("properties") or {} for r in rules),
                     key=lambda p: int(p.get("priority") or 65000))
    allowed: Dict[str, List[Tuple[int, int]]] = {"tcp": [], "udp": []}
    undecided: Dict[str, List[Tuple[int, int]]] = {"tcp": [(0, 65535)], "udp": [(0, 65535)]}
    for p in ordered:
        if _low(p.get("direction")) != "inbound":
            continue
        prefixes = [x for x in [p.get("sourceAddressPrefix")]
                    + list(p.get("sourceAddressPrefixes") or []) if x is not None]
        verdicts = [match(x) for x in prefixes]
        src = True if True in verdicts else None if None in verdicts else False
        if src is False and source is None and internet_sources(prefixes, family):
            src = True          # no prefix is the internet alone; together they are
        if src is False:
            continue
        allow = _low(p.get("access")) == "allow"
        applies = _destination_applies(p, target)
        if src is None and applies is not False:
            applies = None
        if applies is None and target is None:
            applies = allow
        protos = ("tcp", "udp") if _low(p.get("protocol") or "*") == "*" else \
            tuple(x for x in ("tcp", "udp") if x == _low(p.get("protocol")))
        specs = [p.get("destinationPortRange")] + list(p.get("destinationPortRanges") or [])
        for proto in protos:
            for rng in filter(None, map(_ports, specs)):
                hit = [(max(lo, rng[0]), min(hi, rng[1])) for lo, hi in undecided[proto]
                       if lo <= rng[1] and hi >= rng[0]]
                if not hit or applies is False:
                    continue
                if applies is None:
                    return None, (f"rule {p.get('priority')}'s source or destination could "
                                  f"not be matched to this interface")
                undecided[proto] = _subtract(undecided[proto], rng)
                if allow:
                    allowed[proto] += hit
    if default_allow:
        for proto, rest in undecided.items():
            allowed[proto] += rest
    return {k: sorted(v) for k, v in allowed.items() if v}, ""


def nsg_inbound(nsg: ResourceRecord, target: Optional[Target] = None,
                family: Optional[int] = None) -> Optional[Dict[str, List[Tuple[int, int]]]]:
    """``nsg_evaluate``'s ports alone: None when they could not be determined."""
    return nsg_evaluate(nsg, target, family)[0]


@dataclass
class _Index:
    by_id: Dict[str, Dict[str, ResourceRecord]]
    subnet_nsg: Dict[str, Optional[str]]
    #: subnet id -> its address prefixes (an application gateway's, for its backends' NSGs)
    subnet_prefixes: Dict[str, List] = field(default_factory=dict)
    #: backend pool or inbound NAT rule id -> its load balancer
    lb_of: Dict[str, ResourceRecord] = field(default_factory=dict)
    #: backend pool id -> its application gateway
    agw_of: Dict[str, ResourceRecord] = field(default_factory=dict)
    #: virtual networks that an Azure Virtual Network Manager security admin configuration
    #: applies to
    admin_ruled: set = field(default_factory=set)


_FRONT_READS = ("load_balancer", "app_gateway")


def _index(inv: Mapping[str, List[ResourceRecord]]) -> _Index:
    by_id = {q: {_low(r.id): r for r in inv.get(q, [])} for q in GRAPH_INPUTS + _FRONT_READS}
    ix = _Index(by_id, {})
    for vnet in inv.get("vnet", []):
        for sn in (vnet.properties or {}).get("subnets") or []:
            sp = sn.get("properties") or {}
            nsg = (sp.get("networkSecurityGroup") or {}).get("id")
            ix.subnet_nsg[_low(sn.get("id"))] = _low(nsg) or None
            prefixes = [sp.get("addressPrefix")] + list(sp.get("addressPrefixes") or [])
            ix.subnet_prefixes[_low(sn.get("id"))] = [
                n for n in map(_network, filter(None, prefixes)) if n is not None]
    for lb in inv.get("load_balancer", []):
        for key in ("backendAddressPools", "inboundNatRules"):
            for item in (lb.properties or {}).get(key) or []:
                ix.lb_of[_low(item.get("id"))] = lb
    for agw in inv.get("app_gateway", []):
        for pool in (agw.properties or {}).get("backendAddressPools") or []:
            ix.agw_of[_low(pool.get("id"))] = agw
    for row in inv.get("security_admin", []):
        props = row.properties or {}
        if props.get("effectiveSecurityAdminConfigurations") or \
                props.get("EffectiveSecurityAdminConfigurations"):
            ix.admin_ruled.add(_low(row.id).split(
                "/providers/microsoft.network/effectivesecurityadminrules")[0])
    return ix


@dataclass(frozen=True)
class Entry:
    """One way in to an ip configuration and its gates: the interface's own public IP
    (``front`` None), or a public load balancer or application gateway in front of it."""
    front: Optional[str]
    kind: str
    name: str
    gates: Tuple[X.Gate, ...]


_LB, _AGW = "AzureLoadBalancer", "AzureApplicationGateway"
_FRONT_LABEL = {_LB: "load balancer", _AGW: "application gateway"}
_ADMIN_RULES = ("Azure Virtual Network Manager security admin rules apply to its virtual "
                "network: they are evaluated before its NSGs, an Always Allow bypasses them "
                "and a Deny ends evaluation, and their rules are not evaluated yet")


def _vnet_of(subnet_id) -> str:
    return _low(subnet_id).split("/subnets/")[0]


def _nsg_gates(cfg: Mapping, nic: ResourceRecord, ix: _Index, target: Target,
               family: Optional[int], *, first_opens: bool, source=None,
               default_allow: bool = False) -> Tuple[List[X.Gate], bool]:
    """The subnet's NSG gate and the NIC's own, and whether there was any NSG at all. The
    first NSG that admits something sets the candidate ports when ``first_opens`` (a public
    IP opens nothing by itself); otherwise every NSG narrows ports the entry already set."""
    gates, nsgs = [], []
    sid = _low((cfg.get("subnet") or {}).get("id"))
    if sid:
        if sid not in ix.subnet_nsg:
            gates.append(X.Gate("subnet-nsg", X.UNKNOWN, detail="subnet not in the snapshot"))
        elif ix.subnet_nsg[sid]:
            nsgs.append(("subnet-nsg", ix.subnet_nsg[sid]))
    own = _low(((nic.properties or {}).get("networkSecurityGroup") or {}).get("id"))
    if own:
        nsgs.append(("nic-nsg", own))
    opened = not first_opens
    for name, nsg_id in nsgs:
        row = ix.by_id["nsg"].get(nsg_id)
        allowed, why = (nsg_evaluate(row, target, family, source=source,
                                     default_allow=default_allow) if row is not None
                        else (None, "its rules are not in the snapshot"))
        if allowed is None:
            gates.append(X.Gate(name, X.UNKNOWN, detail=why))
        elif not allowed:
            gates.append(X.Gate(name, X.CLOSED, detail="no rule admits the traffic"))
        elif not opened:
            gates.append(X.Gate(name, X.OPEN, ports=tuple(
                (proto, lo, hi) for proto, rs in sorted(allowed.items()) for lo, hi in rs)))
            opened = True
        else:
            gates.append(X.Gate(name, X.OPEN, allows=allowed))
    return gates, bool(nsgs)


def _family(pip: Optional[ResourceRecord]) -> Optional[int]:
    if pip is None:
        return None
    return 6 if _low((pip.properties or {}).get("publicIPAddressVersion")) == "ipv6" else 4


def _rule_ports(props: Mapping, port_key: str) -> List[Tuple[str, int, int]]:
    proto = _low(props.get("protocol"))
    protos = ("tcp", "udp") if proto in ("all", "*", "") else (proto,)
    port = int(props.get(port_key) or 0)
    lo, hi = (0, 65535) if port == 0 else (port, port)        # 0: HA ports, every port
    return [(pr, lo, hi) for pr in protos if pr in ("tcp", "udp")]


def _lb_frontends(props: Mapping, ix: _Index) -> Tuple[Dict[str, Optional[ResourceRecord]],
                                                        Dict[str, str]]:
    """A load balancer's public frontends (frontend id -> its public IP record, None when
    the record is not in the snapshot or the address comes from a public IP prefix) and
    the frontends whose kind it does not report (id -> name).

    A frontend is public when it takes an address from a public IP (``publicIPAddress``)
    or from a public IP prefix (``publicIPPrefix``, which a Standard load balancer may use
    in place of one address); it is private when it reports a private address or a
    subnet. One that reports none of these is not known to be private, so it is never
    read as internal."""
    public: Dict[str, Optional[ResourceRecord]] = {}
    unreported: Dict[str, str] = {}
    for fe in props.get("frontendIPConfigurations") or []:
        fp = fe.get("properties") or {}
        fid = _low(fe.get("id"))
        pip_id = _low((fp.get("publicIPAddress") or {}).get("id"))
        if pip_id:
            public[fid] = ix.by_id["public_ip"].get(pip_id)
        elif (fp.get("publicIPPrefix") or {}).get("id"):
            public[fid] = None      # the prefix's address family is not in the snapshot
        elif not (fp.get("privateIPAddress") or (fp.get("subnet") or {}).get("id")):
            unreported[fid] = str(fe.get("name") or fid.rsplit("/", 1)[-1])
    return public, unreported


def _lb_entries(cfg: Mapping, nic: ResourceRecord, ix: _Index, target: Target,
                admin: bool) -> List[Entry]:
    """An entry per public load balancer that forwards to this ip configuration: through
    a load-balancing rule on its backend pool, an inbound NAT rule bound to the ip
    configuration, or an inbound NAT rule bound to its backend pool (the form a NAT rule
    takes since API 2021-08-01, where the ip configuration names only the pool): the
    backend ports those rules carry, then the NSGs (a Standard load balancer, like a
    Standard public IP, admits nothing without one; a Basic one admits what it forwards).
    A rule on a frontend whose kind is not reported is an undetermined way in."""
    found: Dict[str, dict] = {}
    unknown = []
    refs = [("pool", r) for r in cfg.get("loadBalancerBackendAddressPools") or []] + \
           [("nat", r) for r in cfg.get("loadBalancerInboundNatRules") or []]
    for how, ref in refs:
        rid = _low(ref.get("id"))
        lb = ix.lb_of.get(rid)
        if lb is None:
            unknown.append(rid)
            continue
        props = lb.properties or {}
        public, unreported = _lb_frontends(props, ix)
        slot = found.setdefault(_low(lb.id), {"lb": lb, "ports": [], "families": set(),
                                              "unreported": {}})
        if how == "pool":
            rules = [r.get("properties") or {} for r in props.get("loadBalancingRules") or []]
            rules = [r for r in rules if rid in
                     {_low((r.get("backendAddressPool") or {}).get("id"))}
                     | {_low(x.get("id")) for x in r.get("backendAddressPools") or []}]
            # An inbound NAT rule whose target is the backend pool forwards a frontend port
            # range, one port per pool member, to ``backendPort`` on every member.
            rules += [r.get("properties") or {} for r in props.get("inboundNatRules") or []
                      if _low(((r.get("properties") or {}).get("backendAddressPool")
                               or {}).get("id")) == rid]
        else:
            rules = [r.get("properties") or {} for r in props.get("inboundNatRules") or []
                     if _low(r.get("id")) == rid]
        for r in rules:
            fid = _low((r.get("frontendIPConfiguration") or {}).get("id"))
            if fid in public:
                slot["ports"] += _rule_ports(r, "backendPort")
                slot["families"].add(_family(public[fid]))
            elif fid in unreported:
                slot["unreported"][fid] = unreported[fid]
    out = [Entry(rid, _LB, "", (X.Gate("load-balancer", X.UNKNOWN,
                                       detail="its load balancer is not in the snapshot"),))
           for rid in unknown]
    for lb_id, slot in sorted(found.items()):
        if slot["unreported"]:
            out.append(Entry(lb_id, _LB, slot["lb"].name, (X.Gate(
                "load-balancer-frontend", X.UNKNOWN,
                detail=f"frontend {', '.join(sorted(slot['unreported'].values()))} reports "
                       f"neither a public IP, a public IP prefix nor a private address"),)))
        if not slot["ports"]:
            continue                       # internal, or nothing public forwards here
        lb = slot["lb"]
        entry = X.Gate("load-balancer", X.OPEN, ports=tuple(sorted(set(slot["ports"]))))
        if admin:
            out.append(Entry(lb_id, _LB, lb.name, (entry, X.Gate(
                "security-admin-rules", X.UNKNOWN, detail=_ADMIN_RULES))))
            continue
        family = next(iter(slot["families"])) if len(slot["families"]) == 1 else None
        gates, has_nsg = _nsg_gates(cfg, nic, ix, target, family, first_opens=False)
        if not has_nsg and not any(g.outcome == X.UNKNOWN for g in gates):
            sku = _low((lb.sku or {}).get("name"))
            if not sku:
                gates.append(X.Gate("no-nsg", X.UNKNOWN, detail="no NSG, and the load "
                                    "balancer's SKU is not reported"))
            elif sku != "basic":
                gates.append(X.Gate("no-nsg", X.CLOSED, detail="a Standard load balancer "
                                    "with no NSG admits nothing"))
        out.append(Entry(lb_id, _LB, lb.name, (entry, *gates)))
    return out


def _agw_entries(cfg: Mapping, nic: ResourceRecord, ix: _Index, target: Target,
                 admin: bool) -> List[Entry]:
    """An entry per application gateway with a public listener whose routing rule (basic,
    or a path map's default and path rules) sends to a backend pool holding this ip
    configuration: the backend ports of the rule's HTTP settings. The gateway's own
    instances forward the request from inside the virtual network, so the backend's NSGs
    are judged for traffic FROM the gateway's subnet, where Azure's default
    AllowVnetInBound admits what no rule denies."""
    out = []
    for ref in cfg.get("applicationGatewayBackendAddressPools") or []:
        pid = _low(ref.get("id"))
        agw = ix.agw_of.get(pid)
        if agw is None:
            out.append(Entry(pid, _AGW, "", (X.Gate(
                "application-gateway", X.UNKNOWN,
                detail="its application gateway is not in the snapshot"),)))
            continue
        props = agw.properties or {}
        public = {_low(f.get("id")) for f in props.get("frontendIPConfigurations") or []
                  if ((f.get("properties") or {}).get("publicIPAddress") or {}).get("id")}
        listeners = {_low(x.get("id")) for x in props.get("httpListeners") or []
                     if _low(((x.get("properties") or {}).get("frontendIPConfiguration")
                              or {}).get("id")) in public}
        settings = {_low(x.get("id")): x.get("properties") or {}
                    for x in props.get("backendHttpSettingsCollection") or []}
        maps = {_low(m.get("id")): m.get("properties") or {}
                for m in props.get("urlPathMaps") or []}
        ports = set()
        for rule in props.get("requestRoutingRules") or []:
            rp = rule.get("properties") or {}
            if _low((rp.get("httpListener") or {}).get("id")) not in listeners:
                continue
            pairs = [(rp.get("backendAddressPool"), rp.get("backendHttpSettings"))]
            m = maps.get(_low((rp.get("urlPathMap") or {}).get("id")))
            if m:
                pairs.append((m.get("defaultBackendAddressPool"),
                              m.get("defaultBackendHttpSettings")))
                pairs += [((pr.get("properties") or {}).get("backendAddressPool"),
                           (pr.get("properties") or {}).get("backendHttpSettings"))
                          for pr in m.get("pathRules") or []]
            for pool, st in pairs:
                if _low((pool or {}).get("id")) == pid:
                    port = (settings.get(_low((st or {}).get("id"))) or {}).get("port")
                    if port:
                        ports.add(int(port))
        if not ports:
            continue
        entry = X.Gate("application-gateway", X.OPEN,
                       ports=tuple(("tcp", p, p) for p in sorted(ports)))
        if admin:
            out.append(Entry(_low(agw.id), _AGW, agw.name, (entry, X.Gate(
                "security-admin-rules", X.UNKNOWN, detail=_ADMIN_RULES))))
            continue
        gateway = [n for gw in props.get("gatewayIPConfigurations") or []
                   for n in ix.subnet_prefixes.get(
                       _low(((gw.get("properties") or {}).get("subnet") or {}).get("id")), [])]
        gates, _ = _nsg_gates(cfg, nic, ix, target, None, first_opens=False,
                              source=lambda spec, gw=tuple(gateway): vnet_source(spec, gw),
                              default_allow=True)
        out.append(Entry(_low(agw.id), _AGW, agw.name, (entry, *gates)))
    return out


def _config_entries(cfg: Mapping, nic: ResourceRecord, ix: _Index) -> List[Entry]:
    """Every way in to one ip configuration: its own public IP, each public load balancer
    and each application gateway that forwards to it. A configuration with none is closed;
    one in a virtual network under security admin rules is undetermined however its NSGs
    read, since those rules can allow or deny before the NSGs are consulted."""
    private = str(cfg.get("privateIPAddress") or "")
    target = Target(ips=(private,) if private else (),
                    asgs=frozenset(_low(a.get("id")) for a in
                                   cfg.get("applicationSecurityGroups") or []
                                   if isinstance(a, Mapping) and a.get("id")))
    admin = _vnet_of((cfg.get("subnet") or {}).get("id")) in ix.admin_ruled
    out = []
    pip_id = _low((cfg.get("publicIPAddress") or {}).get("id"))
    if pip_id:
        pip = ix.by_id["public_ip"].get(pip_id)
        if pip is None:
            out.append(Entry(None, "public-ip", "", (X.Gate(
                "public-ip", X.UNKNOWN, detail="its public IP is not in the snapshot"),)))
        elif admin:
            out.append(Entry(None, "public-ip", pip.name, (
                X.Gate("public-ip", X.OPEN),
                X.Gate("security-admin-rules", X.UNKNOWN, detail=_ADMIN_RULES))))
        else:
            gates, has_nsg = _nsg_gates(cfg, nic, ix, target, _family(pip), first_opens=True)
            if not has_nsg and not any(g.outcome == X.UNKNOWN for g in gates):
                sku = _low((pip.sku or {}).get("name"))
                gates.append(
                    X.Gate("no-nsg", X.OPEN, ports=_ALL_PORTS,
                           detail="a Basic public IP with no NSG admits everything")
                    if sku == "basic" else
                    X.Gate("no-nsg", X.UNKNOWN, detail="no NSG, and the public IP's SKU is "
                           "not reported (Basic admits everything, Standard nothing)")
                    if not sku else
                    X.Gate("no-nsg", X.CLOSED,
                           detail="a Standard public IP with no NSG admits nothing"))
            out.append(Entry(None, "public-ip", pip.name,
                             (X.Gate("public-ip", X.OPEN), *gates)))
    out += _lb_entries(cfg, nic, ix, target, admin)
    out += _agw_entries(cfg, nic, ix, target, admin)
    return out or [Entry(None, "public-ip", "", (X.Gate(
        "public-ip", X.CLOSED, detail="no public IP, and no public front forwards to it"),))]


def exposure_gates(nic: ResourceRecord, ix: _Index) -> List[List[X.Gate]]:
    """The gate chain of every way in to every one of the NIC's ip configurations."""
    configs = [c.get("properties") or {} for c in
               (nic.properties or {}).get("ipConfigurations") or []]
    return [list(e.gates) for c in configs for e in _config_entries(c, nic, ix)] or \
        [[X.Gate("public-ip", X.CLOSED, detail="no ip configuration")]]


@dataclass
class NicExposure:
    """How the internet reaches one NIC: through its own public IP (``direct``), and
    through each public front (front id -> kind, name, verdict)."""
    direct: X.ExposureVerdict
    fronts: Dict[str, Tuple[str, str, X.ExposureVerdict]]
    undetermined: Tuple[str, ...]

    @property
    def reachable(self) -> bool:
        return self.direct.reachable or any(v.reachable for _k, _n, v in self.fronts.values())


def _merge(verdicts: Sequence[X.ExposureVerdict]) -> X.ExposureVerdict:
    open_ = [v for v in verdicts if v.reachable]
    if open_:
        ports = sorted({p for v in open_ for p in (v.ports or ())})
        return X.ExposureVerdict(True, tuple(ports) or None, None)
    unknown = tuple(dict.fromkeys(n for v in verdicts if v.blocking_gate is None
                                  for n in v.undetermined))
    return X.ExposureVerdict(False, None, None if unknown else
                             next((v.blocking_gate for v in verdicts), None), unknown)


def nic_exposure(nic: ResourceRecord, ix: _Index) -> NicExposure:
    configs = [c.get("properties") or {} for c in
               (nic.properties or {}).get("ipConfigurations") or []]
    direct, fronts = [], {}
    for c in configs:
        for e in _config_entries(c, nic, ix):
            v = X.evaluate(e.gates)
            if e.front is None:
                direct.append(v)
            else:
                kind, name, prior = fronts.get(e.front, (e.kind, e.name, None))
                fronts[e.front] = (kind, name or e.name,
                                   _merge([prior, v]) if prior is not None else v)
    d = _merge(direct) if direct else X.ExposureVerdict(False, None, "public-ip")
    every = [d] + [v for _k, _n, v in fronts.values()]
    undetermined = () if any(v.reachable for v in every) else tuple(dict.fromkeys(
        n for v in every if v.blocking_gate is None for n in v.undetermined))
    return NicExposure(d, fronts, undetermined)


def exposure(nic: ResourceRecord, ix: _Index) -> X.ExposureVerdict:
    """Reachable when any way in to any ip configuration is; its ports are the union.
    When none is, undetermined if any could not be decided."""
    ex = nic_exposure(nic, ix)
    return _merge([ex.direct] + [v for _k, _n, v in ex.fronts.values()])


def _ports_text(ports) -> str:
    return ",".join(f"{p}/{lo}" if lo == hi else f"{p}/{lo}-{hi}" for p, lo, hi in ports or ())


def address_index(inv: Mapping[str, List[ResourceRecord]]) -> Dict[str, List[List[str]]]:
    """Every address a network interface holds (each ip configuration's private address
    and the address of the public IP it takes) -> the VM it is attached to, then the NIC
    itself, one entry per interface. Firewall and proxy logs (engine/cnapp_netlog, P7.4)
    map onto the graph through it; ``build`` draws a node for every NIC and VM, by the
    same lower-cased ids. A public IP whose record states no address adds nothing."""
    pips = {_low(p.id): str((p.properties or {}).get("ipAddress") or "")
            for p in inv.get("public_ip", [])}
    out: Dict[str, List[List[str]]] = {}
    for nic in inv.get("nic", []):
        props = nic.properties or {}
        cands = [c for c in (_low((props.get("virtualMachine") or {}).get("id")), _low(nic.id))
                 if c]
        addrs = set()
        for cfg in props.get("ipConfigurations") or []:
            p = (cfg.get("properties") or {}) if isinstance(cfg, Mapping) else {}
            addrs.add(p.get("privateIPAddress"))
            addrs.add(pips.get(_low((p.get("publicIPAddress") or {}).get("id"))))
        for addr in sorted(a for a in addrs if isinstance(a, str) and a):
            out.setdefault(addr, []).append(list(cands))
    return out


def _role_grants(definition: Optional[ResourceRecord], actions: Sequence[str]) -> Optional[bool]:
    """Whether a role definition grants any of ``actions`` (an ``Action`` is matched by a
    rule's ``actions``, a ``.../action`` too; both are refused when a ``notActions`` glob
    matches). None when the definition is not in the snapshot."""
    if definition is None:
        return None
    for p in (definition.properties or {}).get("permissions") or []:
        acts = [_low(a) for a in p.get("actions") or []]
        nots = [_low(a) for a in p.get("notActions") or []]
        for want in actions:
            if any(fnmatchcase(want, a) for a in acts) and \
                    not any(fnmatchcase(want, n) for n in nots):
                return True
    return False


def _assigns_roles(definition: Optional[ResourceRecord]) -> Optional[bool]:
    return _role_grants(definition, (_ASSIGN_ROLES,))


#: A deny assignment's principal that stands for every principal (Microsoft: "Set to an
#: empty GUID 00000000-0000-0000-0000-000000000000 to represent all principals", type
#: SystemDefined).
EVERYONE = "00000000-0000-0000-0000-000000000000"
_DENY_RANK = {A.DENIES: 3, A.DENIES_COND: 2, A.UNREADABLE: 1, A.NOT_APPLICABLE: 0}


def _deny_outcome(snap: Snapshot, pid: str, sub: str, ancestors: Sequence[str],
                  actions: Sequence[str] = (_ASSIGN_ROLES,), *, target: Optional[str] = None,
                  data: bool = False) -> str:
    """The deny-assignments layer for ``pid`` performing ``action`` at subscription ``sub``:
    DENIES when an unconditioned deny assignment covering the subscription names the
    principal (or everyone) without excluding it, and its actions cover ``action`` with no
    notActions taking it back; DENIES_COND when only a conditioned one does; UNREADABLE when
    the deny assignments were not read, or one names a group whose members are not known
    here; NOT_APPLICABLE otherwise. Never drops on uncertainty."""
    # ``actions``: every action that grants the capability (a role may use any one, so a
    # deny removes it only by covering all); ``target``: the resource the edge reaches, whose
    # scope the deny must cover; ``data``: match dataActions / notDataActions instead.
    if "deny_assignments" in snap.gaps or "deny_assignments" not in snap.arm:
        return A.UNREADABLE
    row = ARM.by_parent(snap, "deny_assignments").get(f"/subscriptions/{sub}")
    if row is None or row.get("gap"):
        return A.UNREADABLE
    best = A.NOT_APPLICABLE
    for d in row.get("items") or ():
        p = (d or {}).get("properties") or {}
        scope = _low(p.get("scope")).rstrip("/")
        here_scope = _low(target).rstrip("/") if target else f"/subscriptions/{sub}"
        if not (_scope_covers(p.get("scope"), target, sub, ancestors) if target
                else _covers(p.get("scope"), sub, ancestors)):
            continue
        if p.get("doNotApplyToChildScopes") is True and scope != here_scope:
            continue
        if pid in {_low(x.get("id")) for x in p.get("excludePrincipals") or ()
                   if isinstance(x, dict)}:
            continue
        yes, no = ("dataActions", "notDataActions") if data else ("actions", "notActions")
        perms = [x for x in p.get("permissions") or () if isinstance(x, dict)
                 if all(any(fnmatchcase(_low(w), _low(a)) for a in x.get(yes) or ())
                        and not any(fnmatchcase(_low(w), _low(n)) for n in x.get(no) or ())
                        for w in actions)]
        if not perms:
            continue
        named = [(_low(x.get("id")), _low(x.get("type"))) for x in p.get("principals") or ()
                 if isinstance(x, dict)]
        if any(i == pid or i == EVERYONE for i, _t in named):
            conditioned = bool(p.get("condition")) or all(x.get("condition") for x in perms)
            here = A.DENIES_COND if conditioned else A.DENIES
        elif any(t == "group" for _i, t in named):
            here = A.UNREADABLE                  # a member? not known here: never drops
        else:
            continue
        if _DENY_RANK[here] > _DENY_RANK[best]:
            best = here
    return best


def _deny_note(snap: Snapshot) -> str:
    """What a FAIL that rests on role assignments says about the deny-assignment layer."""
    if "deny_assignments" in snap.gaps:
        return f"; deny assignments could not be read ({snap.gaps['deny_assignments']})"
    if "deny_assignments" not in snap.arm:
        return "; deny assignments were not read"
    return ""


#: Microsoft's rule ids for activating an eligible role (the end user's assignment).
_ACTIVATION_RULES = ("Approval_EndUser_Assignment", "Enablement_EndUser_Assignment",
                     "AuthenticationContext_EndUser_Assignment")


def _activation(snap: Snapshot, sub: str, guid: str) -> Optional[dict]:
    """What activating role ``guid`` at subscription ``sub`` requires, from its policy
    assignment's effectiveRules: approval, MFA, justification, a ticket, an authentication
    context. None when the rules were not read or name no policy for the role."""
    row = ARM.by_parent(snap, "rbac_activation_rules").get(f"/subscriptions/{sub}")
    if row is None or row.get("gap"):
        return None
    for a in row.get("items") or ():
        p = (a or {}).get("properties") or {}
        if _low(p.get("roleDefinitionId")).rsplit("/", 1)[-1] != guid:
            continue
        rules = {str(r.get("id")): r for r in p.get("effectiveRules") or ()
                 if isinstance(r, dict) and r.get("id") in _ACTIVATION_RULES}
        approval = ((rules.get("Approval_EndUser_Assignment") or {}).get("setting") or {})
        enabled = set((rules.get("Enablement_EndUser_Assignment") or {}).get("enabledRules") or ())
        context = rules.get("AuthenticationContext_EndUser_Assignment") or {}
        return {"approval": approval.get("isApprovalRequired") is True,
                "mfa": "MultiFactorAuthentication" in enabled,
                "justification": "Justification" in enabled,
                "ticket": "Ticketing" in enabled,
                "auth_context": context.get("isEnabled") is True}
    return None


def activation_text(rules: Optional[dict]) -> str:
    """An eligible role's activation, in words."""
    if rules is None:
        return "what activating it requires was not read"
    needs = [w for k, w in (("approval", "approval"), ("mfa", "MFA"),
                            ("justification", "a justification"), ("ticket", "a ticket"),
                            ("auth_context", "an authentication context")) if rules.get(k)]
    return ("activating it needs " + ", ".join(needs)) if needs else \
        "activating it needs no approval, MFA or justification"


#: The resource-plane capabilities a role can carry, each as the RBAC action(s) that grant
#: it (Phase 1, Azure paths #2/#4/#7). A wildcard action (``*``, ``microsoft.storage/*``)
#: matches by fnmatch, so Owner and Contributor grant them without being listed by GUID.
_CAP_ACTIONS = {
    # Regenerating a key returns the new keys (StorageAccountListKeysResult), so it reads
    # the account as surely as listing them.
    "listkeys": ("microsoft.storage/storageaccounts/listkeys/action",
                 "microsoft.storage/storageaccounts/regeneratekey/action"),
    # accessPolicies/write is what `az keyvault set-policy` calls: it adds the policy alone.
    "kv_write": ("microsoft.keyvault/vaults/write",
                 "microsoft.keyvault/vaults/accesspolicies/write"),
    "run_command": ("microsoft.compute/virtualmachines/runcommand/action",
                    "microsoft.compute/virtualmachines/runcommands/write",
                    "microsoft.compute/virtualmachines/extensions/write"),
    # A federated credential written onto a user-assigned identity, trusting an issuer the
    # writer controls, lets it mint that identity's token: Contributor takes over every
    # user-assigned identity in its scope this way.
    "uami": ("microsoft.managedidentity/userassignedidentities/"
             "federatedidentitycredentials/write",),
}
#: A custom role that can rewrite role definitions can add roleAssignments/write to its own
#: definition, within the scopes the definition is assignable at: an admin route, but a
#: conditioned one, since it rests on that assignability.
_DEFINE_ROLES = "microsoft.authorization/roledefinitions/write"

#: Why an edge is conditioned, in words (``why_conditioned`` on the edge).
WHY_ABAC = ("the role assignment carries a condition (Azure ABAC), which the scan does not "
            "evaluate")
WHY_DEFINE_ROLES = ("it reaches administrator only by rewriting a role definition "
                    "(roleDefinitions/write), within the scopes that definition is assignable "
                    "at")
WHY_DENY_CONDITION = ("an Azure deny assignment covers it with a condition, which the scan does "
                      "not evaluate")
#: The data-plane capabilities, matched on a role's dataActions (Microsoft's built-in role
#: definitions: Storage Blob Data Reader's blobs/read, Key Vault Secrets User's
#: secrets/getSecret/action). A key vault honours them only in RBAC-authorization mode.
_DATA_ACTIONS = {
    "blob_read": ("microsoft.storage/storageaccounts/blobservices/containers/blobs/read",),
    "kv_secret_read": ("microsoft.keyvault/vaults/secrets/getsecret/action",),
    # Azure Files, Queue and Table data (the storage roles' dataActions)
    "file_read": ("microsoft.storage/storageaccounts/fileservices/fileshares/files/read",),
    "queue_read": ("microsoft.storage/storageaccounts/queueservices/queues/messages/read",),
    "table_read": ("microsoft.storage/storageaccounts/tableservices/tables/entities/read",),
}
_CAP_ACTIONS.update(_DATA_ACTIONS)
_DATA_CAPS = frozenset(_DATA_ACTIONS)
_RESOURCE_CAPS = tuple(_CAP_ACTIONS)
CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"
READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
#: Built-in roles whose grant of each resource capability is known without the definition:
#: Owner and Contributor carry the broad action set (Contributor's notActions exclude only
#: Authorization writes); Reader carries none, and neither does User Access Administrator
#: (``*/read``, ``Microsoft.Authorization/*``, ``Microsoft.Support/*``: it reaches these
#: only by first making itself Owner, which is path #1). Any other built-in absent from the
#: snapshot is UNDETERMINED, never silently granted or silently cleared.
_BUILTIN_GRANTS = {c: {OWNER, CONTRIBUTOR} for c in _RESOURCE_CAPS if c not in _DATA_CAPS}
_BUILTIN_DENIES = {c: {READER, USER_ACCESS_ADMIN} for c in _RESOURCE_CAPS if c not in _DATA_CAPS}
#: The data-plane built-ins, by GUID from Microsoft's built-in role definitions (read
#: 2026-11-29): the readers, contributors and owners of blob data, and the Key Vault roles
#: that read secrets. Owner, Contributor, Reader and User Access Administrator carry no
#: dataActions, so none of them reads data through the data plane.
#: Every built-in storage role whose dataActions grant the read, derived from Microsoft's
#: built-in role definitions (read 2026-11-29) by matching the action, not listed by hand.
_BUILTIN_GRANTS["blob_read"] = {
    "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",   # Storage Blob Data Reader
    "ba92f5b4-2d11-453d-a403-e96b0029c9fe",   # Storage Blob Data Contributor
    "b7e6dc6d-f1e8-4753-8033-0f276bb0955b",   # Storage Blob Data Owner
    "4bad4d9e-2a13-4888-94bb-c8432f6f3040",   # Storage Actions Blob Data Operator
    "9d819e60-1b9f-4871-b492-4e6cdee0b50a",   # Storage Connector Contributor
    "35c49d44-ccc1-4b18-8267-cfb3bacdd396",   # Storage DataShare Contributor
    "1e7ca9b1-60d1-4db8-a914-f2ca1ff27c40",   # Defender for Storage Data Scanner
    "4f8fab4f-1852-4a58-a46a-8eaf358af14a",   # Avere Contributor
    "c025889f-8102-4ebf-b32c-fc0c6f0c6bd9"}   # Avere Operator
_BUILTIN_GRANTS["file_read"] = {
    "b8eda974-7b85-4f76-af95-65846b26df6d",   # Storage File Data Privileged Reader
    "69566ab7-960f-475b-8e7c-b3118f30c6bd",   # Storage File Data Privileged Contributor
    "aba4ae5f-2193-4029-9191-0cb91df5e314",   # Storage File Data SMB Share Reader
    "0c867c2a-1d8c-454a-a3db-ab2ea1bdc8bb",   # Storage File Data SMB Share Contributor
    "a7264617-510b-434b-a828-9731dc254ea7",   # Storage File Data SMB Share Elevated Contributor
    "bbf004e3-0e4b-4f86-ae4f-1f8fb47b357b",   # Storage File Data SMB Admin
    "a235d3ee-5935-4cfb-8cc5-a3303ad5995e",   # Storage File Data SMB MI Admin
    "1e7ca9b1-60d1-4db8-a914-f2ca1ff27c40"}   # Defender for Storage Data Scanner
_BUILTIN_GRANTS["queue_read"] = {
    "19e7f393-937e-4f77-808e-94535e297925",   # Storage Queue Data Reader
    "974c5e8b-45b9-4653-ba55-5f855dd0fb88",   # Storage Queue Data Contributor
    "8a0f0c08-91a1-4084-bc3d-661d67233fed"}   # Storage Queue Data Message Processor
_BUILTIN_GRANTS["table_read"] = {
    "76199698-9eea-4c19-bc75-cec21354c6b6",   # Storage Table Data Reader
    "0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3"}   # Storage Table Data Contributor
_BUILTIN_GRANTS["kv_secret_read"] = {"4633458b-17de-408a-b874-0445c86b69e6",  # Secrets User
                                     "b86a8fe4-44ce-4948-aee5-eccb2c155cd7",  # Secrets Officer
                                     "00482a5a-887f-4fb3-b363-3b7fe8e74483"}  # Administrator
for _c in _DATA_CAPS:
    _BUILTIN_DENIES[_c] = {OWNER, CONTRIBUTOR, READER, USER_ACCESS_ADMIN}


def _role_grants_data(definition: Optional[ResourceRecord], actions: Sequence[str]) -> Optional[bool]:
    """``_role_grants`` over a definition's dataActions and notDataActions."""
    if definition is None:
        return None
    for p in (definition.properties or {}).get("permissions") or []:
        acts = [_low(a) for a in p.get("dataActions") or []]
        nots = [_low(a) for a in p.get("notDataActions") or []]
        for want in actions:
            if any(fnmatchcase(want, a) for a in acts) and \
                    not any(fnmatchcase(want, n) for n in nots):
                return True
    return False


def _role_capability(definition: Optional[ResourceRecord], guid: str,
                     cap: str) -> Optional[bool]:
    if definition is not None:
        return (_role_grants_data if cap in _DATA_CAPS else _role_grants)(
            definition, _CAP_ACTIONS[cap])
    if guid in _BUILTIN_GRANTS[cap]:
        return True
    if guid in _BUILTIN_DENIES[cap]:
        return False
    return None


def _covers(scope: str, sub: str, ancestors: Sequence[str]) -> bool:
    s = _low(scope).rstrip("/")
    if s == "":
        return True                                   # the tenant root, "/"
    if s == f"/subscriptions/{sub}":
        return True
    prefix = "/providers/microsoft.management/managementgroups/"
    return s.startswith(prefix) and s[len(prefix):] in ancestors


def _scope_covers(scope: str, resource_id: str, sub: str, ancestors: Sequence[str]) -> bool:
    """Whether a role assignment at ``scope`` reaches a specific resource: a subscription,
    management-group or tenant-root scope that ``_covers`` it, or a resource-group /
    resource scope the id sits under."""
    if _covers(scope, sub, ancestors):
        return True
    s = _low(scope).rstrip("/")
    rid = _low(resource_id)
    return bool(s) and (rid == s or rid.startswith(s + "/"))


@dataclass
class Analysis:
    graph: SecurityGraph
    paths: List[C.AttackPath]
    chokes: List[C.ChokePoint]
    rows: List[Tuple[str, str, str, str]] = field(default_factory=list)   # status, id, res, msg
    not_evaluated: Dict[str, str] = field(default_factory=dict)
    denied: Dict[str, str] = field(default_factory=dict)
    #: check -> the surface a denial cost it, when it cost only part of what it reads
    denied_scope: Dict[str, str] = field(default_factory=dict)
    #: what the ranked paths and choke points could not cover, for the scan's caveats
    caveats: List[str] = field(default_factory=list)


def _identities(vm: ResourceRecord) -> List[str]:
    ident = vm.identity or {}
    pids = [ident.get("principalId")] if ident.get("principalId") else []
    pids += [v.get("principalId") for v in (ident.get("userAssignedIdentities") or {}).values()
             if (v or {}).get("principalId")]
    return [_low(p) for p in pids]


#: The Resource Manager type of a PIM-eligible assignment's record: how _privesc_edges
#: tells it from an active one (its properties are Resource Manager's own, unchanged).
ELIGIBLE_TYPE = "microsoft.authorization/roleeligibilityscheduleinstances"


def _eligible_assignments(snap: Snapshot) -> List[ResourceRecord]:
    """Every PIM-eligible role assignment read, as a record of type ``ELIGIBLE_TYPE``
    with the same scope, role and principal fields an active one carries."""
    out = []
    for row in snap.arm.get("rbac_eligibility", []):
        for e in row.get("items") or ():
            p = (e or {}).get("properties") or {}
            if not p.get("principalId") or not p.get("roleDefinitionId"):
                continue
            out.append(ResourceRecord(
                id=str(e.get("id") or ""), name=str(e.get("name") or ""),
                type=ELIGIBLE_TYPE,
                scope_uid=snap.scope_uid, location="", resource_group="",
                properties=p, sku={}, tags={}))
    return out


def _privesc_edges(g: SecurityGraph, ident: str, pid: str, by_principal, admins, snap, defs,
                   unknown: Dict[str, str], blame: str) -> None:
    """The CAN_PRIVESC_TO edges from one identity (``ident``, principal ``pid``) to each
    subscription admin it can reach, recording against ``blame`` when a role it holds is in
    a definition the snapshot could not read."""
    assignments = by_principal.get(pid, [])
    for sub, admin in admins.items():
        ancestors = snap.ancestors.get(sub, [])
        granting, conditioned, unreadable, eligible = [], [], [], []
        whys: Set[str] = set()
        for ra in assignments:
            p = ra.properties or {}
            if not _covers(p.get("scope"), sub, ancestors):
                continue
            guid = _low(p.get("roleDefinitionId")).rsplit("/", 1)[-1]
            can = (True if guid in _BUILTIN_ADMIN else
                   False if guid in _BUILTIN_NOT_ADMIN and guid not in defs else
                   _assigns_roles(defs.get(guid)))
            if can is None:
                unreadable.append(guid)
            elif can:
                if ra.type == ELIGIBLE_TYPE:
                    eligible.append(guid)
                if p.get("condition"):
                    whys.add(WHY_ABAC)
                (conditioned if p.get("condition") or ra.type == ELIGIBLE_TYPE
                 else granting).append(guid)
            elif _role_grants(defs.get(guid), (_DEFINE_ROLES,)):
                conditioned.append(guid)
                whys.add(WHY_DEFINE_ROLES)
        if unreadable and not granting:
            unknown[blame] = (f"its identity holds role(s) {', '.join(sorted(unreadable))} "
                              f"whose definition is not in the snapshot")
        outcome = A.ALLOWS if granting else A.ALLOWS_COND if conditioned else A.NO_GRANT
        verdict = A.decide([A.Layer("role-assignment", A.GRANT, outcome),
                            A.Layer("deny-assignments", A.SUBTRACTIVE,
                                    _deny_outcome(snap, pid, sub, ancestors))])
        if verdict.verdict != A.DROP:
            extra = {}
            if eligible and not granting:
                # held only once activated: say what activating it takes
                extra = {"eligible_roles": sorted(set(eligible)),
                         "activation": "; ".join(
                             f"{g_}: {activation_text(_activation(snap, sub, g_))}"
                             for g_ in sorted(set(eligible)))}
            reasons = sorted(whys) if not granting else []
            if "deny-assignments" in verdict.conditioned_by:
                reasons.append(WHY_DENY_CONDITION)
            if verdict.verdict == A.CONDITIONED and reasons:
                extra["why_conditioned"] = reasons
            g.add_edge(ident, admin, "CAN_PRIVESC_TO",
                       conditioned=verdict.verdict == A.CONDITIONED,
                       roles=sorted(set(granting + conditioned)),
                       unreadable=list(verdict.layers_unreadable), **extra)


def _crown_storage(rec: ResourceRecord) -> bool:
    """A storage account whose keys bypass data-plane RBAC: shared-key access is enabled
    (the property's absence is Azure's default, which is enabled)."""
    return (rec.properties or {}).get("allowSharedKeyAccess") is not False


def _crown_vault(rec: ResourceRecord) -> bool:
    """A key vault in access-policy mode, where ``vaults/write`` can grant a data-plane
    access policy (RBAC-authorization mode, when enabled, does not)."""
    return (rec.properties or {}).get("enableRbacAuthorization") is not True


def _capability_edges(g: SecurityGraph, inv, by_principal, principals: Dict[str, str],
                      snap: Snapshot, defs) -> Dict[str, Dict[str, Dict[str, str]]]:
    """Edges from an identity to what a resource-plane capability lets it reach: listKeys
    to a shared-key storage account and ``vaults/write`` to an access-policy key vault
    (CAN_READ_DATA, each a crown), run-command/extension writes to a VM it can execute on,
    and a federated-credential write onto a user-assigned identity (CAN_PRIVESC_TO, so the
    target's own identity carries the path on).

    The edges are never conditioned: an ABAC condition on a role assignment constrains
    only storage data actions and role-assignment writes, never these control-plane
    actions, so "Owner with conditions" lists keys as freely as Owner.

    Returns, per capability, {resource: {identity: role}} for a role whose definition the
    snapshot lacks, per identity: an identity that can certainly reach the resource does
    not settle whether a DIFFERENT identity's unreadable role can."""
    targets = {
        "listkeys": [(r, _low(r.id), "AzureStorageAccount", "CAN_READ_DATA", True)
                     for r in inv.get("storage", []) if _crown_storage(r)],
        "kv_write": [(r, _low(r.id), "AzureKeyVault", "CAN_READ_DATA", True)
                     for r in inv.get("keyvault", []) if _crown_vault(r)],
        "run_command": [(r, _low(r.id), "AzureVM", "CAN_PRIVESC_TO", False)
                        for r in inv.get("vm", []) if _identities(r)],
        "uami": [(r, f"ow:azure:principal:{_low((r.properties or {}).get('principalId'))}",
                  None, "CAN_PRIVESC_TO", False)
                 for r in inv.get("managed_identity", [])
                 if (r.properties or {}).get("principalId")],
        # the data plane: any storage account's blobs, and an RBAC-mode vault's secrets
        "blob_read": [(r, _low(r.id), "AzureStorageAccount", "CAN_READ_DATA", True)
                      for r in inv.get("storage", [])],
        "kv_secret_read": [(r, _low(r.id), "AzureKeyVault", "CAN_READ_DATA", True)
                           for r in inv.get("keyvault", []) if not _crown_vault(r)],
        # a storage account's Azure Files, queues and tables
        **{c: [(r, _low(r.id), "AzureStorageAccount", "CAN_READ_DATA", True)
               for r in inv.get("storage", [])]
           for c in ("file_read", "queue_read", "table_read")},
    }
    undetermined: Dict[str, Dict[str, Dict[str, str]]] = {c: {} for c in _RESOURCE_CAPS}
    decided: Dict[str, set] = {c: set() for c in _RESOURCE_CAPS}
    for pid, ident in sorted(principals.items()):
        for ra in by_principal.get(pid, []):
            p = ra.properties or {}
            scope = p.get("scope")
            guid = _low(p.get("roleDefinitionId")).rsplit("/", 1)[-1]
            for cap, items in targets.items():
                can = _role_capability(defs.get(guid), guid, cap)
                for rec, rid, kind, edge, crown in items:
                    if rid == ident or (cap == "run_command" and pid in _identities(rec)):
                        continue          # itself, or its own VM: that reaches nothing new
                    sub = rec.scope_uid.rsplit(".", 1)[-1]
                    if not _scope_covers(scope, rec.id, sub, snap.ancestors.get(sub, [])):
                        continue
                    if can:
                        # held only once activated (PIM-eligible), or narrowed by an ABAC
                        # condition, which constrains storage DATA actions
                        eligible = ra.type == ELIGIBLE_TYPE
                        cond = eligible or (cap in _DATA_CAPS and bool(p.get("condition")))
                        # a deny assignment covering the resource and every action that
                        # grants the capability drops it, as it drops an escalation
                        verdict = A.decide([
                            A.Layer("role-assignment", A.GRANT,
                                    A.ALLOWS_COND if cond else A.ALLOWS),
                            A.Layer("deny-assignments", A.SUBTRACTIVE, _deny_outcome(
                                snap, pid, sub, snap.ancestors.get(sub, []), _CAP_ACTIONS[cap],
                                target=rec.id, data=cap in _DATA_CAPS))])
                        decided[cap].add((ident, rid))
                        if verdict.verdict == A.DROP:
                            continue
                        if kind:
                            g.add_node(rid, kind, name=rec.name,
                                       **({"crown_jewel": True} if crown else {}))
                        reasons = ([WHY_ABAC] if cap in _DATA_CAPS and p.get("condition")
                                   else []) + ([WHY_DENY_CONDITION]
                                               if "deny-assignments" in verdict.conditioned_by
                                               else [])
                        g.add_edge(ident, rid, edge,
                                   conditioned=verdict.verdict == A.CONDITIONED, capability=cap,
                                   unreadable=list(verdict.layers_unreadable),
                                   **({"eligible": True} if eligible else {}),
                                   **({"why_conditioned": reasons}
                                      if verdict.verdict == A.CONDITIONED and reasons else {}))
                    elif can is None:
                        undetermined[cap].setdefault(rid, {}).setdefault(ident, guid)
    for cap in _RESOURCE_CAPS:
        for ident, rid in decided[cap]:
            undetermined[cap].get(rid, {}).pop(ident, None)
        undetermined[cap] = {rid: who for rid, who in undetermined[cap].items() if who}
    return undetermined


def _public_containers(g: SecurityGraph, public: Sequence[PD.PublicContainer]) -> None:
    """Path #8: each container anonymous requests can read is a direct public terminal,
    ``internet -EXPOSED_TO-> container``, and a crown when its account is classified."""
    for pc in public:
        cid = _low(pc.id)
        crown = ({"crown_jewel": True, "sensitivity": pc.crown["sensitivity"],
                  "classified_by": "=".join(map(str, pc.crown["matched"]))}
                 if pc.crown else {})
        g.add_node(cid, "AzureBlobContainer", name=pc.name, account=pc.account.name,
                   account_id=pc.account.id, access_level=pc.level, public=True, **crown)
        g.add_edge("internet", cid, "EXPOSED_TO", conditioned=False, auth="anonymous",
                   access_level=pc.level)


def build(snap: Snapshot, directory: Optional[Dir.DirectorySnapshot] = None,
          public: Sequence[PD.PublicContainer] = (),
          memberships: Optional[Dir.DirectorySnapshot] = None):
    """The graph, its admin terminals, {identity or VM: why its role reach could not be
    determined}, the resource-plane capabilities (paths #2/#4/#7) whose reach could not be
    determined, {service principal node: why its role reach could not be determined}
    (paths #3/#6, drawn only when the Entra ``directory`` is given), and {VM: why its
    exposure could not be determined}. ``public`` is path #8's containers
    (``azure_public_data.assess``)."""
    inv = normalize(snap)
    ix = _index(inv)
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    _public_containers(g, public)
    admins = {}
    for sub in snap.subscriptions:
        admins[sub] = f"ow:azure:admin:azure.sub.{sub}"
        g.add_node(admins[sub], "AdminCapability", scope=f"azure.sub.{sub}")
    unknown: Dict[str, str] = {}
    maybe: Dict[str, str] = {}
    principals: Dict[str, str] = {}

    for nic in inv.get("nic", []):
        nid = _low(nic.id)
        g.add_node(nid, "AzureNetworkInterface", name=nic.name)
        ex = nic_exposure(nic, ix)
        vm_id = _low(((nic.properties or {}).get("virtualMachine") or {}).get("id"))
        if ex.direct.reachable:
            g.add_edge("internet", nid, "EXPOSED_TO", conditioned=False,
                       ports=_ports_text(ex.direct.ports))
        # A public load balancer or application gateway is a node of its own, so one
        # front shared by many workloads is the choke point it really is.
        for fid, (kind, name, v) in sorted(ex.fronts.items()):
            if v.reachable:
                g.add_node(fid, kind, name=name or fid.rsplit("/", 1)[-1])
                g.add_edge("internet", fid, "EXPOSED_TO", conditioned=False)
                g.add_edge(fid, nid, "TARGETS", conditioned=False, ports=_ports_text(v.ports))
        if not ex.reachable and ex.undetermined and vm_id:
            maybe.setdefault(vm_id, f"its exposure could not be determined "
                                    f"({', '.join(ex.undetermined)})")
        if vm_id:
            g.add_edge(nid, vm_id, "ATTACHED_TO", conditioned=False)

    defs = {_low(r.name): r for r in inv.get("role_definitions", [])}
    by_principal: Dict[str, List[ResourceRecord]] = {}
    for ra in inv.get("role_assignments", []):
        by_principal.setdefault(_low((ra.properties or {}).get("principalId")), []).append(ra)
    # PIM-eligible role assignments, held only once activated: an edge they make is
    # conditioned (_privesc_edges), so no path is unconditioned on an eligible role.
    eligible_ras = _eligible_assignments(snap)
    for ra in eligible_ras:
        by_principal.setdefault(_low((ra.properties or {}).get("principalId")), []).append(ra)
    expanded = _expand_groups(by_principal, inv, directory or memberships, eligible_ras)

    for vm in inv.get("vm", []):
        vid = _low(vm.id)
        g.add_node(vid, "AzureVM", name=vm.name)
        for pid in _identities(vm):
            ident = f"ow:azure:principal:{pid}"
            g.add_node(ident, "AzureManagedIdentity", principal_id=pid,
                       tenant_id=_low((vm.identity or {}).get("tenantId")) or None)
            g.add_edge(vid, ident, "HAS_ROLE", conditioned=False, via="instance metadata")
            principals[pid] = ident
            _privesc_edges(g, ident, pid, by_principal, admins, snap, defs, unknown, vid)

    # User-assigned managed identities read in their own right (Kubernetes slice 3): a pod
    # reaches one through workload identity, so it needs a node and its own privesc edges
    # even when no VM carries it. The federated trusts the join matches ride on the node.
    fed = azure_federation.by_principal(snap.federated_credentials)
    for mi in inv.get("managed_identity", []):
        pid = _low((mi.properties or {}).get("principalId"))
        if not pid:
            continue
        ident = f"ow:azure:principal:{pid}"
        g.add_node(ident, "AzureManagedIdentity", principal_id=pid, name=mi.name,
                   resource_id=mi.id,
                   tenant_id=_low((mi.properties or {}).get("tenantId")) or None,
                   client_id=str((mi.properties or {}).get("clientId") or "") or None,
                   federated_subjects=[t.to_dict() for t in fed.get(pid, [])] or None)
        principals[pid] = ident
        _privesc_edges(g, ident, pid, by_principal, admins, snap, defs, unknown, ident)
    # AI resources and their managed identities (the AI blast radius, AZ-AI-13/14). No
    # EXPOSED_TO edge is drawn to them: no ingress is claimed, so they start no internet
    # path and change none of the ranked paths; their identities' edges are drawn like a
    # VM's, so the capability edges below include what an AI identity can reach. Every AI
    # resource the inventory read is a node (an AI asset), with ``managed_identity`` saying
    # whether it has one; one without an identity has no edge, so it is on no path.
    for family, kind in AI_KINDS.items():
        for rec in inv.get(family, []):
            pids = _identities(rec)
            aid = _low(rec.id)
            g.add_node(aid, kind, name=rec.name, ai_kind=rec.kind or None,
                       managed_identity=bool(pids))
            for pid in pids:
                ident = f"ow:azure:principal:{pid}"
                g.add_node(ident, "AzureManagedIdentity", principal_id=pid)
                g.add_edge(aid, ident, "HAS_ROLE", conditioned=False, via="managed identity")
                principals[pid] = ident
                _privesc_edges(g, ident, pid, by_principal, admins, snap, defs, unknown, aid)
    # A Foundry project's agent applications and the Entra agent identities they run as. A
    # role assignment names an agent identity by its principal id like any principal's, so
    # its edges are drawn as a managed identity's are.
    deployments = ARM.by_parent(snap, "ai_agent_deployments")
    for proj, app in _agent_apps(snap, inv)[0]:
        props = app.get("properties") or {}
        aid = _low(app["id"])
        idents = _agent_identities(app)
        dep = _agent_deployments(deployments.get(aid))
        g.add_node(aid, K_AGENT_APP, name=str(props.get("displayName") or app.get("name") or aid),
                   project=_low(proj.id), ai_kind="agent_application",
                   agents=[str(a.get("agentName")) for a in (props.get("agents") or ())
                           if isinstance(a, dict) and a.get("agentName")][:50] or None,
                   authorization=str((props.get("authorizationPolicy") or {}).get("type") or "")
                   or None,
                   enabled=props.get("isEnabled") if isinstance(props.get("isEnabled"), bool)
                   else None,
                   managed_identity=bool(idents), **dep)
        for pid, kind, field_ in idents:
            ident = f"ow:azure:principal:{pid}"
            g.add_node(ident, "AzureManagedIdentity" if kind == "Managed" else K_AGENT_IDENTITY,
                       principal_id=pid, identity_kind=kind or None)
            g.add_edge(aid, ident, "HAS_ROLE", conditioned=False, via=field_)
            principals[pid] = ident
            _privesc_edges(g, ident, pid, by_principal, admins, snap, defs, unknown, aid)
    sp_unknown: Dict[str, str] = {}
    if directory is not None:
        _entra_edges(g, directory, snap, admins, by_principal, defs, principals, sp_unknown)
        _federation_facts(g, directory)
        _group_nodes(g, directory, by_principal, admins, snap, defs)
    cap_unknown = _capability_edges(g, inv, by_principal, principals, snap, defs)
    return g, sorted(admins.values()), unknown, cap_unknown, sp_unknown, maybe, expanded


#: The capability label of an escalating Graph permission's edge (path #3), and of an
#: owner's edge to what it owns.
_GRAPH_CAP, _OWNER_CAP = "graph", "owner"


def _federation_facts(g: SecurityGraph, directory: Dir.DirectorySnapshot) -> None:
    """What the cross-cloud stitcher (engine/cnapp_stitch) reads off this graph's identity
    nodes, where the directory was read. Two facts. The TENANT of every principal: an
    identity's own tokens carry the tenant as their issuer and its object id as their
    subject, which is what another cloud's trust names; the directory read is this
    tenant's, and a subscription trusts exactly one tenant. And the FEDERATED CREDENTIALS
    of an app registration, on its service principal's node, in the shape a managed
    identity's already have: a credential with an issuer, an exact subject and an
    audience. A flexible credential (an expression, no subject) is not a trust this can
    match; AZ-PATH-06 reports those."""
    tenant = _low(directory.tenant_id)
    apps = {str(a.get("id")): a for a in directory.rows.get("applications", [])}
    sps = {str(s.get("appId")): s for s in directory.rows.get("service_principals", [])}
    for row in directory.rows.get(Dir.APP_FICS, []):
        app = apps.get(str(row.get("object_id"))) or {}
        sp = sps.get(str(app.get("appId")))
        subjects = [{"issuer": str(f.get("issuer")), "subject": str(f.get("subject")),
                     "fic_name": str(f.get("name") or ""),
                     "audiences": sorted(str(a) for a in f.get("audiences") or [] if str(a))}
                    for f in (row.get("items") or [])
                    if f.get("issuer") and f.get("subject")
                    and [a for a in f.get("audiences") or [] if str(a)]]
        if sp and sp.get("id") and subjects:
            ident = _sp_node(g, _low(sp.get("id")), app.get("displayName") or sp.get("displayName"))
            g.add_node(ident, (g.node(ident) or {}).get("kind"), federated_subjects=subjects)
    if tenant:
        for n in g.nodes():
            is_principal = n["kind"] in ("AzureManagedIdentity", "EntraServicePrincipal")
            if is_principal and not (n.get("props") or {}).get("tenant_id"):
                g.add_node(n["id"], n["kind"], tenant_id=tenant)


def group_node(group_id: str) -> str:
    return f"ow:azure:group:{_low(group_id)}"


def _group_nodes(g: SecurityGraph, directory: Dir.DirectorySnapshot, by_principal, admins,
                 snap, defs) -> None:
    """A node for each Entra group whose members the directory read was asked for (a group
    holding an Azure role or a tenant-wide privileged directory role). For the cross-cloud
    stitcher (engine/cnapp_stitch, the shared identity provider): another cloud grants
    access to the GROUP (an AWS Identity Center assignment, a Google workforce pool
    binding), so the group has to be a node, with what it holds in Azure drawn from it.

    ONLY PEOPLE PASS THROUGH IT. Identity Center and workforce pools are how people sign
    in; a managed identity or a service principal that is a member of the group gets
    nothing from them. So a member edge is drawn only from a user, and a workload's
    membership is not: drawing it would send every exposed workload in the group into AWS
    and Google Cloud, which is false. (Inside Azure a workload member already holds the
    group's roles itself: ``_expand_groups`` gives them to it.)

    WHAT THE GROUP HOLDS HERE, from three places (review 2026-11-18, #1 to #3):
      * its own Azure role assignments;
      * those of every read group it is a member of, nested at any depth: Azure applies a
        group's role to the members of its member groups too;
      * a tenant-wide Global Administrator or Privileged Role Administrator assignment,
        its own or a parent's. Global Administrator can elevate to User Access
        Administrator at the root; Privileged Role Administrator can assign itself Global
        Administrator first. Either reaches every subscription's admin, as the same route
        does for a service principal (``_entra_edges``).
    A role it holds whose definition could not be read is kept on the node as
    ``undetermined``: what the group reaches is then not established, never "nothing".

    So inside Azure the node changes no row: nothing exposed reaches it. A group whose
    members could not be read still gets its node, marked ``members_read=False``."""
    tenant = _low(directory.tenant_id)
    members_of = Dir.group_members(directory)
    parents: Dict[str, Set[str]] = {}
    for parent, members in members_of.items():
        for m in members or ():
            if str(m.get("@odata.type") or "").lower().endswith(".group") and m.get("id"):
                parents.setdefault(_low(m.get("id")), set()).add(parent)
    admin_role = {_low(x) for x in Dir.admin_role_groups(directory)}
    for gid, members in sorted(members_of.items()):
        node = group_node(gid)
        people = [m for m in members or ()
                  if str(m.get("@odata.type") or "").lower().endswith(".user")]
        g.add_node(node, "EntraGroup", principal_id=gid, tenant_id=tenant or None,
                   members_read=members is not None,
                   member_count=len(members) if members is not None else None,
                   user_count=len(people) if members is not None else None)
        lineage = sorted({gid} | parents.get(gid, set()))
        held = [ra for x in lineage for ra in by_principal.get(x, ())
                if _low((ra.properties or {}).get("principalId")) == x]
        ledger: Dict[str, str] = {}
        _privesc_edges(g, node, gid, {gid: held}, admins, snap, defs, ledger, node)
        if ledger.get(node):
            g.add_node(node, "EntraGroup", undetermined=ledger[node])
        via = sorted(x for x in lineage if x in admin_role)
        if via:
            for admin in admins.values():
                if not any(x["dst"] == admin for x in g.out_edges(node, {"CAN_PRIVESC_TO"})):
                    g.add_edge(node, admin, "CAN_PRIVESC_TO", conditioned=False,
                               capability="directory-role",
                               via="a tenant-wide Global Administrator or Privileged Role "
                                   "Administrator assignment, then elevated access (User "
                                   "Access Administrator at /)")
        for m in people:
            ident = f"ow:azure:principal:{_low(m.get('id'))}"
            if _low(m.get("id")) and g.node(ident) is not None:
                g.add_edge(ident, node, "CAN_ASSUME", conditioned=False,
                           basis="group-membership")


def _sp_node(g: SecurityGraph, pid: str, name) -> str:
    """A service principal's node, keeping a managed identity's kind when it is one."""
    ident = f"ow:azure:principal:{pid}"
    g.add_node(ident, (g.node(ident) or {}).get("kind") or "EntraServicePrincipal",
               principal_id=pid, name=name or None)
    return ident


def _unreviewed_app_sps(directory: Dir.DirectorySnapshot) -> Dict[str, dict]:
    """{service principal id: its service principal row} for each app registration with
    a federated credential that admits unreviewed code (path #6)."""
    apps = {str(a.get("id")): a for a in directory.rows.get("applications", [])}
    sps = {str(s.get("appId")): s for s in directory.rows.get("service_principals", [])}
    out = {}
    for row in directory.rows.get(Dir.APP_FICS, []):
        app = apps.get(str(row.get("object_id")))
        sp = sps.get(str((app or {}).get("appId")))
        if sp and any(azure_federation.unreviewed(f) or azure_federation.unreadable(f)
                      for f in row.get("items") or []):
            out[_low(sp.get("id"))] = sp
    return out


def _entra_edges(g, directory, snap, admins, by_principal, defs, principals,
                 sp_unknown) -> None:
    """The identity plane (paths #3 and #6): each service principal that holds an
    escalating Graph permission reaches every subscription's admin (Global Administrator,
    then elevated access: User Access Administrator at root scope); each owner of such a
    principal or of its application reaches the principal; and the service principals the
    paths start from get the role-assignment edges a managed identity already has."""
    by_id = {_low(s.get("id")): s for s in directory.rows.get("service_principals", [])}
    by_app = {str(s.get("appId")): _low(s.get("id"))
              for s in directory.rows.get("service_principals", [])}
    apps = {str(a.get("id")): a for a in directory.rows.get("applications", [])}
    escalating = Dir.escalating_grants(directory)
    starts = {_low(e.get("principalId")): e.get("principalDisplayName") for e in escalating}
    starts.update({pid: sp.get("displayName") for pid, sp in
                   _unreviewed_app_sps(directory).items()})
    for pid, name in sorted(starts.items()):
        if not pid:
            continue
        ident = _sp_node(g, pid, name or (by_id.get(pid) or {}).get("displayName"))
        if pid not in principals:
            principals[pid] = ident
            _privesc_edges(g, ident, pid, by_principal, admins, snap, defs, sp_unknown,
                           ident)
    for e in escalating:
        ident = f"ow:azure:principal:{_low(e.get('principalId'))}"
        for admin in admins.values():
            # The graph keeps one edge per (src, dst, kind) and merges props into it, so an
            # identity that is ALSO Owner already has this edge. Labelling it "graph" then
            # filed its Owner route under #3 alone and AZ-PATH-01 passed; the Graph route is
            # recorded beside the role route instead of over it.
            rbac = any(x["dst"] == admin and _capability(x) != _GRAPH_CAP
                       for x in g.out_edges(ident, {"CAN_PRIVESC_TO"}))
            if rbac:
                g.add_edge(ident, admin, "CAN_PRIVESC_TO", graph_permission=e["permission"])
            else:
                g.add_edge(ident, admin, "CAN_PRIVESC_TO", conditioned=False,
                           capability=_GRAPH_CAP, permission=e["permission"],
                           via="Global Administrator, then elevated access (User Access "
                               "Administrator at /)")
    for row in directory.rows.get(Dir.OWNERS, []):
        if "gap" in row:
            continue
        oid = str(row.get("object_id"))
        pid = _low(oid) if row.get("object_type") == "servicePrincipal" else \
            by_app.get(str((apps.get(oid) or {}).get("appId")))
        if not pid:
            continue
        for owner in row.get("items") or []:
            opid = _low(owner.get("id"))
            if not opid:
                continue
            if str(owner.get("@odata.type") or "").endswith("servicePrincipal"):
                node = _sp_node(g, opid, owner.get("displayName"))
            else:
                node = f"ow:azure:principal:{opid}"
                g.add_node(node, "EntraUser", principal_id=opid,
                           name=owner.get("userPrincipalName") or owner.get("displayName"))
            g.add_edge(node, f"ow:azure:principal:{pid}", "CAN_PRIVESC_TO",
                       conditioned=False, capability=_OWNER_CAP,
                       owns=row.get("object_type"))


def _uncond(e) -> bool:
    return not e["props"].get("conditioned") and not e["props"].get("has_condition")


_WI_INPUTS = ("managed_identity", "federated_credentials")


def _wi_rows(snap: Snapshot, g: SecurityGraph):
    """AZ-WI-01 rows (the managed identities that federate to a Kubernetes service
    account), plus its not-evaluated / denied entries. A gap in the managed-identity
    listing or in any identity's federated-credential read is NOT EVALUATED, never clean."""
    tenant_scope = snap.scope_uid
    gaps = [q for q in _WI_INPUTS if q in snap.gaps]
    if gaps:
        why = "; ".join(f"{q}: {snap.gaps[q]}" for q in gaps)
        denied = next((snap.denied[q] for q in gaps if q in snap.denied), None)
        return ([("INFO", "AZ-WI-01", tenant_scope, f"NOT EVALUATED — {why}")],
                {"AZ-WI-01": why}, {"AZ-WI-01": denied} if denied else {})
    if snap.rows.get("managed_identity") and not snap.federated_credentials:
        why = "the managed identities' federated credentials were not read"
        return ([("INFO", "AZ-WI-01", tenant_scope, f"NOT EVALUATED — {why}")],
                {"AZ-WI-01": why}, {})
    rows = []
    for n in g.nodes("AzureManagedIdentity"):
        for t in (n.get("props") or {}).get("federated_subjects") or []:
            if str(t.get("subject", "")).startswith("system:serviceaccount:"):
                name = (n.get("props") or {}).get("name") or n["id"]
                rows.append(("INFO", "AZ-WI-01", n["id"],
                             f"Managed identity {name} federates with Kubernetes workload "
                             f"{t['subject']} at issuer {t['issuer']}; a pod using that "
                             f"service account can assume it"))
    if rows:
        return rows, {}, {}
    if not snap.rows.get("managed_identity"):
        return [("INFO", "AZ-WI-01", tenant_scope, "No managed identities in scope")], {}, {}
    return ([("PASS", "AZ-WI-01", tenant_scope,
              "No user-assigned managed identity federates with a Kubernetes service "
              "account")], {}, {})


#: The capability label of a run-command / extension-write edge: a hop that makes a path
#: AZ-PATH-07's rather than AZ-PATH-01's.
_RUN_COMMAND = "run_command"


def _capability(e) -> Optional[str]:
    return (e.get("props") or {}).get("capability") if e["kind"] == "CAN_PRIVESC_TO" else None


def _admin_routes(g, admins, vms: Mapping[str, Optional[str]]
                  ) -> Dict[Tuple[str, str, str], bool]:
    """Paths #1 and #7 from each of ``vms`` (VM -> the ports it is reached on), decided by
    reachability rather than by path enumeration. Returns {(check, vm, admin): conditioned}.

    They were read off the ranked list the console shows, and that list loses findings two
    ways: it keeps the top N paths, and it keeps 25 routes per (entry, admin). Worse, from
    an identity the search visits a run-command hop to another VM before the direct edge to
    the admin (resource ids sort before ``ow:`` ids), so with eight or more Owner VMs in a
    subscription the permutations of VM-to-VM chains filled the cap and #1 was never
    recorded: AZ-PATH-01 passed. Reachability has no cap and no order:

      * #1: an admin the VM reaches without a run-command hop;
      * #7: a run-command hop, from an identity the VM reaches without one, onto another
        VM that reaches an admin without coming back through the first.

    A route through an escalating Graph permission is #3's and is never counted here.
    Each (VM, admin) is conditioned only when no unconditioned route exists."""
    admins = set(admins)

    def reach(src, *, run_command, uncond, avoid=None):
        def ok(e):
            cap = _capability(e)
            return (cap != _GRAPH_CAP and (run_command or cap != _RUN_COMMAND)
                    and (not uncond or _uncond(e)) and e["dst"] != avoid)
        return g.reachable(src, VOCAB.path_edges, max_hops=64, edge_filter=ok)

    memo: Dict[Tuple[str, bool], set] = {}

    def admins_from(target, uncond, avoid):
        key = (target, uncond)
        if key not in memo:
            memo[key] = set(reach(target, run_command=True, uncond=uncond))
        hit = memo[key]
        if avoid in hit:                     # it would come back through the first VM
            hit = set(reach(target, run_command=True, uncond=uncond, avoid=avoid))
        return hit & admins

    found: Dict[Tuple[str, str, str], bool] = {}
    for vm in sorted(vms):
        routes = {"AZ-PATH-01": {}, "AZ-PATH-07": {}}
        for uncond in (False, True):
            prefix = reach(vm, run_command=False, uncond=uncond)
            for a in admins & set(prefix):
                routes["AZ-PATH-01"][a] = routes["AZ-PATH-01"].get(a, False) or uncond
            for m in sorted(prefix):
                for e in g.out_edges(m, {"CAN_PRIVESC_TO"}):
                    target = e["dst"]
                    if _capability(e) != _RUN_COMMAND or target == vm or \
                            (uncond and not _uncond(e)):
                        continue
                    for a in admins_from(target, uncond, vm):
                        routes["AZ-PATH-07"][a] = routes["AZ-PATH-07"].get(a, False) or uncond
        for check, by_admin in routes.items():
            for a, clean in by_admin.items():
                found[(check, vm, a)] = not clean
    return found


def exposed_vms(g, kind_of) -> Dict[str, Optional[str]]:
    """{VM: how it is reached} for every VM behind an internet-exposed NIC: the NIC's own
    public IP, or a public load balancer or application gateway in front of it."""
    nics: List[Tuple[str, Optional[str]]] = []
    for entry in sorted(g.edges("EXPOSED_TO"), key=lambda e: e["dst"]):
        dst, kind = entry["dst"], kind_of(entry["dst"])
        if kind == "AzureNetworkInterface":
            nics.append((dst, (entry.get("props") or {}).get("ports")))
        elif kind in _FRONT_LABEL:
            for t in sorted(g.out_edges(dst, {"TARGETS"}), key=lambda e: e["dst"]):
                ports = (t.get("props") or {}).get("ports")
                nics.append((t["dst"], f"{ports or 'its forwarded ports'} through "
                                       f"{_FRONT_LABEL[kind]} {_named(g, dst)}"))
    out: Dict[str, Optional[str]] = {}
    for nic, ports in nics:
        for e in g.out_edges(nic, {"ATTACHED_TO"}):
            out.setdefault(e["dst"], ports)
    return out


def _route_rows(g, found, vms, maybe, deny_note: str = "") -> Dict[str, List[tuple]]:
    """The #1 / #7 rows: FAIL from an exposed VM, WARN from one whose exposure could not be
    determined (``maybe``: VM -> why)."""
    split = {"AZ-PATH-01": [], "AZ-PATH-07": []}
    for (check, vm, admin), conditioned in sorted(found.items()):
        name = _named(g, vm)
        scope = (g.node(admin) or {}).get("props", {}).get("scope", admin)
        note = " (a hop on the path carries a condition)" if conditioned else ""
        what = ("can run code on another VM whose identity can make itself Owner of"
                if check == "AZ-PATH-07" else "can make itself Owner of")
        tail = "" if check == "AZ-PATH-07" else deny_note
        if vm in maybe:
            split[check].append(("WARN", check, vm,
                                 f"NOT EVALUATED — {name}'s managed identity {what} "
                                 f"{scope}{note}, but whether {name} is reachable from the "
                                 f"internet could not be determined: {maybe[vm]}"))
        else:
            where = f" on {vms[vm]}" if vms.get(vm) else ""
            split[check].append(("FAIL", check, vm,
                                 f"{name} is reachable from the internet{where}, and its "
                                 f"managed identity {what} {scope}{note}{tail}"))
    return split


def _maybe_reach(g, maybe: Mapping[str, str]) -> Dict[str, Tuple[str, str]]:
    """{node: (VM, why)} for everything an exposure-undetermined VM's identities reach: the
    nodes a path WOULD reach if that VM turned out to be exposed."""
    out: Dict[str, Tuple[str, str]] = {}
    for vm, why in sorted(maybe.items()):
        out.setdefault(vm, (vm, why))
        for n in g.reachable(vm, VOCAB.path_edges, max_hops=64):
            out.setdefault(n, (vm, why))
    return out


def _reachable_crown_rows(check, kind, caps, g, reach_u, reach_a, cap_unknown, snap,
                          kind_of, verb, noun, maybe_reach, qualifier=""):
    """FAIL for each crown of ``kind`` an exposed identity with ``cap`` can reach; WARN for
    one an exposure-undetermined VM's identity reaches, or one a reachable identity holds an
    unreadable role over; else PASS/INFO."""
    rows = []
    hit = set()
    for n in g.nodes(kind):
        nid = n["id"]
        if not (n.get("props") or {}).get("crown_jewel"):
            continue
        name = (n.get("props") or {}).get("name", nid)
        path = reach_u.get(nid) or reach_a.get(nid)
        if path is None:
            if nid in maybe_reach:
                vm, why = maybe_reach[nid]
                hit.add(nid)
                rows.append(("WARN", check, nid,
                             f"NOT EVALUATED — {name} can be {verb} by {_named(g, vm)}'s "
                             f"managed identity, but whether {_named(g, vm)} is reachable "
                             f"from the internet could not be determined: {why}"))
            continue
        hit.add(nid)
        vm = next((x for x in path if kind_of(x) == "AzureVM"), None)
        who = (g.node(vm) or {}).get("props", {}).get("name", vm) if vm else "an exposed workload"
        note = "" if nid in reach_u else " (a hop on the path carries a condition)"
        rows.append(("FAIL", check, nid,
                     f"{name} can be {verb} by {who}'s managed identity, which is reachable "
                     f"from the internet{note}"))
    unknown_by: Dict[str, Dict[str, str]] = {}
    for cap in caps:                     # the control-plane and the data-plane capability
        for rid, who in cap_unknown[cap].items():
            unknown_by.setdefault(rid, {}).update(who)
    for rid, who in sorted(unknown_by.items()):
        holders = sorted(i for i in who if i in reach_a or i in maybe_reach)
        if rid not in hit and holders:
            rows.append(("WARN", check, rid,
                         f"NOT EVALUATED — a role ({who[holders[0]]}) whose definition is not "
                         f"in the snapshot may let an exposed identity {verb} this {noun}; "
                         f"could not determine"))
    if rows:
        return rows
    if not snap.rows.get("storage" if kind == "AzureStorageAccount" else "keyvault"):
        return [("INFO", check, snap.scope_uid, f"No {noun}s in scope")]
    return [("PASS", check, snap.scope_uid,
             f"No internet-reachable workload can {verb} a {noun} this way{qualifier}")]


def _named(g, node) -> str:
    return (g.node(node) or {}).get("props", {}).get("name") or node


_OBJECT = {"servicePrincipal": "service principal", "application": "application"}


def _tenant_admin_assignments(directory: Dir.DirectorySnapshot) -> List[dict]:
    return [a for a in directory.rows.get("role_assignments", [])
            if a.get("roleDefinitionId") in (Dir.GLOBAL_ADMIN, Dir.PRIVILEGED_ROLE_ADMIN)
            and (a.get("directoryScopeId") or "/") == "/"]


def _tenant_admins(directory: Dir.DirectorySnapshot) -> set:
    """Principals with an active tenant-wide Global or Privileged Role Administrator
    assignment, directly or as a member of a group that holds one: owning a privileged
    application gives them nothing they lack."""
    out = {_low(a.get("principalId")) for a in _tenant_admin_assignments(directory)}
    members = Dir.group_members(directory)
    for gid in Dir.admin_role_groups(directory):
        out |= {_low(m.get("id")) for m in members.get(gid.lower()) or []}
    return out


def _admin_groups(directory: Dir.DirectorySnapshot) -> int:
    """How many groups hold those roles whose members could not be read: an owner who is
    not an administrator directly may still be one through such a group."""
    members = Dir.group_members(directory)
    return sum(1 for gid in Dir.admin_role_groups(directory)
               if members.get(gid.lower()) is None)


def _takeover_rows(g, directory, reach_u, reach_a, kind_of, tenant, maybe_reach):
    """AZ-PATH-03: each service principal holding an escalating Graph permission that
    something other than a tenant administrator controls — an exposed workload carrying
    its token, a long-lived client secret on its application, or a non-admin owner."""
    sps = {_low(s.get("id")): s for s in directory.rows.get("service_principals", [])}
    owners = {(r.get("object_type"), _low(r.get("object_id"))): r
              for r in directory.rows.get(Dir.OWNERS, [])}
    admins = _tenant_admins(directory)
    # The members of the groups that hold Global or Privileged Role Administrator are read
    # with the directory (``_tenant_admins`` counts them). Where a group's members could
    # not be read, an owner who is not an administrator directly may still be one through
    # it: that owner is a question, not a route (``_admin_groups``).
    admin_groups = _admin_groups(directory)
    held: Dict[str, set] = {}
    for e in Dir.escalating_grants(directory):
        held.setdefault(_low(e.get("principalId")), set()).add(e["permission"])
    rows = []
    for pid, perms in sorted(held.items()):
        ident = f"ow:azure:principal:{pid}"
        routes, unsure = [], []
        if ident in reach_a:
            path = reach_u.get(ident) or reach_a[ident]
            vm = next((x for x in path if kind_of(x) == "AzureVM"), None)
            note = "" if ident in reach_u else ", through a hop that carries a condition"
            routes.append(f"its token is reachable from the internet through "
                          f"{_named(g, vm) if vm else 'an exposed workload'}{note}")
        elif ident in maybe_reach:
            vm, why = maybe_reach[ident]
            unsure.append(f"its token is carried by {_named(g, vm)}, whose reachability from "
                          f"the internet could not be determined ({why})")
        sp = sps.get(pid)
        if sp is None:
            unsure.append("the service principal is not in the listing")
        elif sp.get("servicePrincipalType") != "ManagedIdentity":
            objects = [("servicePrincipal", pid)]
            app = Dir.application_of(directory, sp)
            if app is None:
                unsure.append("its application is registered in another tenant, so its "
                              "secrets and owners there are not read")
            else:
                objects.append(("application", _low(app.get("id"))))
                for cred, days in E.long_lived_secrets(app):
                    routes.append(f"its application holds client secret "
                                  f"'{cred.get('displayName') or cred.get('keyId')}', valid "
                                  f"for {days} days")
                for cred in E.undated_secrets(app):
                    unsure.append(f"its application holds client secret "
                                  f"'{cred.get('displayName') or cred.get('keyId')}' whose "
                                  f"start or end date Graph did not report")
            for kind, oid in objects:
                row = owners.get((kind, oid))
                if row is None or "gap" in row:
                    unsure.append(f"the owners of its {_OBJECT[kind]} could not be read"
                                  + (f" ({row['gap']})" if row else ""))
                    continue
                for o in row.get("items") or []:
                    if _low(o.get("id")) not in admins:
                        who = o.get("userPrincipalName") or o.get("displayName") or o.get("id")
                        if admin_groups:
                            unsure.append(f"{who} owns its {_OBJECT[kind]} and is not a "
                                          f"Global or Privileged Role Administrator directly, "
                                          f"but {admin_groups} group(s) hold those roles and "
                                          f"their members are not read")
                            continue
                        routes.append(f"{who} owns its {_OBJECT[kind]} without being a Global "
                                      f"or Privileged Role Administrator, and an owner can "
                                      f"add a credential to it")
        what = (f"{_named(g, ident)} holds {', '.join(sorted(perms))}, which can make it "
                f"Global Administrator, and a Global Administrator can elevate to User "
                f"Access Administrator at root scope (/)")
        if routes:
            rows.append(("FAIL", "AZ-PATH-03", ident,
                         f"{what}. It is controlled through: {'; '.join(routes)}"))
        elif unsure:
            rows.append(("WARN", "AZ-PATH-03", ident,
                         f"NOT EVALUATED — {what}; who controls it could not be "
                         f"determined: {'; '.join(unsure)}"))
    if rows:
        return rows
    if not held:
        return [("PASS", "AZ-PATH-03", tenant, "No service principal holds a Graph "
                                               "permission that can make it Global "
                                               "Administrator")]
    return [("PASS", "AZ-PATH-03", tenant,
             f"{len(held)} service principal(s) hold an escalating Graph permission (see "
             f"AZ-ENT-08), but none is reachable from the internet, holds a long-lived "
             f"client secret, or has an owner who is not a tenant administrator")]


def _subject(fic) -> str:
    expr = fic.get("claimsMatchingExpression")
    if isinstance(expr, Mapping) and expr.get("value"):
        return f"the expression {expr['value']!r}"
    return f"subject {fic.get('subject')!r}"


def _unreviewed_rows(g, snap, directory, admins, unknown, sp_unknown, tenant):
    """AZ-PATH-06: each federated credential that admits unreviewed code, on a managed
    identity or app registration that can make itself Owner of a subscription."""
    trusts = []                     # (node, holder, credential, why, its rule is unreadable)

    def consider(ident, holder, fic):
        why = azure_federation.unreviewed(fic)
        if why:
            trusts.append((ident, holder, fic, why, False))
        elif azure_federation.unreadable(fic):
            trusts.append((ident, holder, fic, azure_federation.unreadable(fic), True))

    for rec in snap.federated_credentials or []:
        pid = _low(rec.get("principal_id"))
        for fic in ([] if rec.get("gap") or not pid else rec.get("fics") or []):
            consider(f"ow:azure:principal:{pid}", rec.get("name") or pid, fic)
    apps = {str(a.get("id")): a for a in directory.rows.get("applications", [])}
    sps = {str(s.get("appId")): s for s in directory.rows.get("service_principals", [])}
    for row in directory.rows.get(Dir.APP_FICS, []):
        app = apps.get(str(row.get("object_id"))) or {}
        sp = sps.get(str(app.get("appId")))
        for fic in (row.get("items") or []) if sp else []:
            consider(f"ow:azure:principal:{_low(sp.get('id'))}",
                     app.get("displayName") or app.get("appId"), fic)
    rows = []
    for ident, holder, fic, why, unreadable in trusts:
        reach_a = g.reachable(ident, VOCAB.path_edges, max_hops=64)
        hit = [a for a in admins if a in reach_a]
        if unreadable:
            if hit:
                scopes = ", ".join((g.node(a) or {}).get("props", {}).get("scope", a)
                                   for a in hit)
                rows.append(("WARN", "AZ-PATH-06", ident,
                             f"NOT EVALUATED — {holder}'s federated credential "
                             f"'{fic.get('name')}' trusts {fic.get('issuer')} tokens, but {why}; "
                             f"the identity can make itself Owner of {scopes}"))
            continue
        what = f"{holder} trusts {fic.get('issuer')} tokens with {_subject(fic)} ({why})"
        if hit:
            reach_u = g.reachable(ident, VOCAB.path_edges, max_hops=64, edge_filter=_uncond)
            note = "" if any(a in reach_u for a in hit) else \
                " (a hop on the path carries a condition)"
            scopes = ", ".join((g.node(a) or {}).get("props", {}).get("scope", a) for a in hit)
            rows.append(("FAIL", "AZ-PATH-06", ident,
                         f"{what}, and the identity can make itself Owner of {scopes}{note}"))
        elif ident in unknown or ident in sp_unknown:
            rows.append(("WARN", "AZ-PATH-06", ident,
                         f"NOT EVALUATED — {what}; {unknown.get(ident) or sp_unknown[ident]}, "
                         f"so whether it can make itself Owner could not be determined"))
    if rows:
        return rows
    if not snap.rows.get("managed_identity") and not apps:
        return [("INFO", "AZ-PATH-06", tenant,
                 "No managed identities or app registrations in scope")]
    return [("PASS", "AZ-PATH-06", tenant,
             "No federated credential that admits pull-request or wildcard tokens is on an "
             "identity that can make itself Owner")]


def _expand_groups(by_principal: Dict[str, List[ResourceRecord]], inv,
                   directory: Optional[Dir.DirectorySnapshot],
                   eligible: Sequence[ResourceRecord] = ()) -> set:
    """Give each member of a group the group's role assignments: Azure applies a role
    assigned to a group to every member, nested groups included (``transitiveMembers``),
    managed identities among them. Only where the directory is read (a connection's root
    scope) and the group's members were; returns the groups that were expanded."""
    if directory is None:
        return set()
    members = Dir.group_members(directory)
    expanded = set()
    # the PIM-eligible group assignments too: a member holds the role once it is activated
    for ra in list(inv.get("role_assignments", [])) + list(eligible):
        p = ra.properties or {}
        gid = _low(p.get("principalId"))
        if _low(p.get("principalType")) != "group" or members.get(gid) is None:
            continue
        expanded.add(gid)
        for m in members[gid]:
            mid = _low(m.get("id"))
            if mid and mid != gid and not str(m.get("@odata.type") or "").endswith(".group"):
                by_principal.setdefault(mid, []).append(ra)
    return expanded


def _group_qualifier(snap: Snapshot, expanded: set = frozenset()) -> str:
    """What a PASS on #1/#2/#4/#7 does not cover: role assignments to groups whose members
    could not be read (the directory is read on a connection's root scope only, under
    GroupMember.Read.All), so an identity holding a role through one is not followed."""
    n = sum(1 for ra in normalize(snap).get("role_assignments", [])
            if _low((ra.properties or {}).get("principalType")) == "group"
            and _low((ra.properties or {}).get("principalId")) not in expanded
            and _low((ra.properties or {}).get("roleDefinitionId")).rsplit("/", 1)[-1]
            != READER)
    groups = (f"; {n} role assignment(s) to groups were not followed, because the groups' "
              f"members were not read") if n else ""
    if "rbac_eligibility" in snap.gaps:
        return groups + (f"; PIM-eligible role assignments could not be read "
                         f"({snap.gaps['rbac_eligibility']})")
    if "rbac_eligibility" not in snap.arm:
        return groups + "; PIM-eligible role assignments were not read"
    return groups


def _public_data_rows(pub: PD.Assessment, tenant: str):
    """AZ-PATH-08: each container that serves anonymous reads from a storage account
    tagged as holding classified data. Reported from the exposure itself (the one edge IS
    the path), so a scan with more classified public containers than the engine ranks
    still reports every one; a classified account whose exposure could not be determined
    is a WARN."""
    rows = []
    for pc in pub.public:
        if pc.crown:
            k, v = pc.crown["matched"]
            rows.append(("FAIL", "AZ-PATH-08", _low(pc.id),
                         f"{PD.describe(pc)}; the account is tagged {k}={v}, marking its "
                         f"data {pc.crown['sensitivity']}"))
    rows += PD.undetermined_rows("AZ-PATH-08", pub, only_crowns=True)
    if rows:
        return rows
    if not pub.accounts:
        return [("INFO", "AZ-PATH-08", tenant, "No storage accounts in scope")]
    if pub.public:
        return [("PASS", "AZ-PATH-08", tenant,
                 f"{len(pub.public)} container(s) serve anonymous reads (see AZ-STG-06), "
                 f"but none is in a storage account tagged as holding classified data")]
    return [("PASS", "AZ-PATH-08", tenant,
             "No blob container is readable anonymously from the internet")]


_AI_LABEL = {"ai_account": "AI services account", "ml_workspace": "Machine Learning workspace",
             "search_service": "AI Search service", "ai_project": "AI Foundry project"}
#: The control-plane capability edge into a classified store, in words.
#: The verb when only a data-plane role reaches the store (_DATA_CAPS).
_DATA_STORE_VERB = {"blob_read": "read the blobs of classified storage account",
                    "file_read": "read the file shares of classified storage account",
                    "queue_read": "read the queue messages of classified storage account",
                    "table_read": "read the table entities of classified storage account",
                    "kv_secret_read": "read the secrets of classified key vault"}
_AI_STORE_VERB = {"storage": "list the keys of classified storage account",
                  "keyvault": "grant itself the secrets of classified key vault"}


def _ai_identity_rows(g, admins, unknown: Mapping[str, str], cap_unknown, snap: Snapshot,
                      directory, qualifier: str) -> List[Tuple[str, str, str, str]]:
    """AZ-AI-13 (an AI resource's identity can make itself Owner) and AZ-AI-14 (it can read
    a classified store), one verdict per AI resource, DECIDED BY REACHABILITY from the
    resource's node: never read off the ranked path list, which is capped and once dropped
    real findings. A role whose definition is not in the snapshot, on the way, is a WARN;
    a resource with no managed identity is a PASS that says so."""
    inv = normalize(snap)
    tenant = snap.scope_uid
    resources = [(fam, rec) for fam in AI_KINDS for rec in inv.get(fam, [])]
    apps, unread_apps = _agent_apps(snap, inv)
    if not resources:
        msg = ("No AI services accounts, AI Foundry projects, Machine Learning workspaces or "
               "AI Search services in scope")
        return [("INFO", "AZ-AI-13", tenant, msg), ("INFO", "AZ-AI-14", tenant, msg)]
    # (node id, the row's resource, label, has an identity, the identity in words, the
    # status when it has none: a resource with no managed identity is a PASS that says so;
    # an agent application that states none is not established)
    subjects = [(_low(rec.id), rec.id, f"{_AI_LABEL[fam]} {rec.name}", bool(_identities(rec)),
                 "managed identity") for fam, rec in resources]
    for proj, app in apps:
        props = app.get("properties") or {}
        subjects.append((_low(app["id"]), app["id"],
                         f"agent application {props.get('displayName') or app.get('name')} "
                         f"(project {proj.name})", bool(_agent_identities(app)),
                         "agent identity"))
    classified: Dict[str, Tuple[ResourceRecord, dict, str]] = {}
    for fam, verb in _AI_STORE_VERB.items():
        for r in inv.get(fam, []):
            crown = PD.crown(r)
            if crown:
                classified[_low(r.id)] = (r, crown, verb)
    graph_note = ("" if directory is not None else "; Microsoft Graph permissions are read "
                  "only on the connection's root scope")
    rows: List[Tuple[str, str, str, str]] = []
    for proj, why in unread_apps:
        for check in ("AZ-AI-13", "AZ-AI-14"):
            rows.append(("WARN", check, f"{proj.id}/applications",
                         f"NOT EVALUATED — the agent applications of AI Foundry project "
                         f"{proj.name} are not known ({why}), so what their agent identities "
                         f"can reach is not judged"))
    for aid, rid, label, has_identity, noun in subjects:
        if not has_identity:
            for check in ("AZ-AI-13", "AZ-AI-14"):
                if noun == "managed identity":
                    rows.append(("PASS", check, rid, f"{label} has no managed identity, so "
                                                     f"nothing it runs is handed an Azure token"))
                else:
                    rows.append(("WARN", check, rid,
                                 f"NOT EVALUATED — {label} states no identity with a principal "
                                 f"ID, so what its agents run as is not established"))
            continue
        reach_a = g.reachable(aid, VOCAB.path_edges, max_hops=64)
        reach_u = g.reachable(aid, VOCAB.path_edges, max_hops=64, edge_filter=_uncond)
        hits = sorted(set(admins) & set(reach_a))
        for a in hits:
            scope = (g.node(a) or {}).get("props", {}).get("scope", a)
            note = "" if a in reach_u else " (a hop on the route carries a condition)"
            rows.append(("FAIL", "AZ-AI-13", rid,
                         f"{label}'s {noun} can make itself Owner of {scope}{note}"
                         f"{_deny_note(snap)}"))
        undecided = unknown.get(aid) or next(
            (unknown[n] for n in sorted(reach_a) if n in unknown), None)
        if not hits:
            if undecided:
                rows.append(("WARN", "AZ-AI-13", rid,
                             f"NOT EVALUATED — whether {label}'s {noun} can make "
                             f"itself Owner is not decided: {undecided}"))
            else:
                rows.append(("PASS", "AZ-AI-13", rid,
                             f"{label}'s {noun} cannot make itself Owner of any "
                             f"subscription in scope{qualifier}{graph_note}"))
        stores = sorted(n for n in reach_a if n in classified)
        holders_here = {aid} | set(reach_a)
        for s in stores:
            store, crown, verb = classified[s]
            # the verb of what reaches it: a control-plane capability, or a data-plane role
            caps_in = {(e.get("props") or {}).get("capability")
                       for e in g.edges("CAN_READ_DATA")
                       if e.get("dst") == s and e.get("src") in holders_here}
            if caps_in and not caps_in & {"listkeys", "kv_write"}:
                verb = _DATA_STORE_VERB[next(c for c in ("blob_read", "file_read", "queue_read",
                                                         "table_read", "kv_secret_read")
                                             if c in caps_in)]
            note = "" if s in reach_u else " (a hop on the route carries a condition)"
            rows.append(("FAIL", "AZ-AI-14", rid,
                         f"{label}'s {noun} can {verb} {store.name} "
                         f"({crown['sensitivity']}){note}"))
        if stores:
            continue
        holders = {aid} | set(reach_a)
        open_ = sorted(s for cap in ("listkeys", "kv_write", *_DATA_CAPS)
                       for s, who in cap_unknown.get(cap, {}).items()
                       if s in classified and holders & set(who))
        if open_:
            rows.append(("WARN", "AZ-AI-14", rid,
                         f"NOT EVALUATED — a role whose definition is not in the snapshot may "
                         f"let {label}'s {noun} read classified "
                         f"{classified[open_[0]][0].name}; could not determine"))
        elif not classified:
            rows.append(("PASS", "AZ-AI-14", rid,
                         f"{label}'s {noun} reads no classified store: no storage "
                         f"account or key vault in scope is tagged as classified"))
        else:
            rows.append(("PASS", "AZ-AI-14", rid,
                         f"{label}'s {noun} cannot read a classified store through "
                         f"the control plane (listKeys, vault access policies) or a "
                         f"data-plane role (blob, file, queue or table reads, RBAC-mode vault "
                         f"secrets){qualifier}"))
    return rows


def analyze(snap: Snapshot, directory: Optional[Dir.DirectorySnapshot] = None,
            memberships: Optional[Dir.DirectorySnapshot] = None) -> Analysis:
    """Every attack-path check over ``snap``; the identity-plane paths (#3, #6) only when
    the Entra ``directory`` is given (a connection's root scope). ``memberships`` (a scan
    below the root: only the members of the groups that hold an Azure role) is used to
    follow those roles to the members, and for nothing else."""
    pub = PD.assess(snap)
    g, admins, unknown, cap_unknown, sp_unknown, maybe, expanded = build(
        snap, directory, pub.public, memberships)
    kind_of = lambda n: (g.node(n) or {}).get("kind")               # noqa: E731
    tenant = snap.scope_uid
    rows, not_eval, denied, denied_scope = [], {}, {}, {}

    # Path #8 and AZ-STG-06 rest on the storage listing and the containers alone, not on
    # the VM graph, so a gap there costs them nothing.
    for check in ("AZ-STG-06", "AZ-PATH-08"):
        if pub.not_evaluated:
            not_eval[check] = pub.not_evaluated
            if pub.denied:
                denied[check] = pub.denied
        elif pub.partial:
            not_eval[check] = pub.partial
            if pub.partial_denied:
                denied[check] = pub.partial_denied
                denied_scope[check] = pub.partial_scope
    rows += PD.rows(pub, tenant)
    rows += ([("INFO", "AZ-PATH-08", tenant, f"NOT EVALUATED — {pub.not_evaluated}")]
             if pub.not_evaluated else _public_data_rows(pub, tenant))

    def gapped(check):
        gs = [q for q in _PATH_INPUTS[check] if q in snap.gaps]
        whys = [f"{q}: {snap.gaps[q]}" for q in gs]
        refused = [snap.denied[q] for q in gs if q in snap.denied]
        if directory is not None:
            dgs = [q for q in _DIR_INPUTS.get(check, ()) if q in directory.gaps]
            whys += [f"directory:{q}: {directory.gaps[q]}" for q in dgs]
            refused += [directory.denied[q] for q in dgs if q in directory.denied]
        if not whys:
            return False
        why = "; ".join(whys)
        rows.append(("INFO", check, tenant, f"NOT EVALUATED — the path is missing {why}"))
        not_eval[check] = why
        if refused:
            denied[check] = refused[0]
        return True

    wi_rows, wi_ne, wi_denied = _wi_rows(snap, g)
    not_eval.update(wi_ne)
    denied.update(wi_denied)
    # The AI blast radius rests on the roles and the AI families, not on the exposure
    # reads, so it is gated on its own inputs.
    ai_ok = {c: not gapped(c) for c in ("AZ-AI-13", "AZ-AI-14")}
    if any(ai_ok.values()):
        ai_rows = _ai_identity_rows(g, admins, {**unknown, **sp_unknown}, cap_unknown, snap,
                                    directory, _group_qualifier(snap, expanded))
        rows += [r for r in ai_rows if ai_ok[r[1]]]
    base_ok = not gapped("AZ-PATH-01")
    # The ranked list is searched one connected component at a time
    # (cnapp_estate.enumerate_estate), never in one call over the tenant: one call ran out
    # of budget, or kept only the top 200, and said nothing. What it could not cover is a
    # caveat on the scan. Path #8's terminals are enumerated on their own, so they
    # neither share the admin search's budget nor depend on the VM graph being complete.
    searches: List[cnapp_estate.EstatePaths] = []
    crowns = {n["id"] for n in g.nodes("AzureBlobContainer")
              if (n.get("props") or {}).get("crown_jewel")}
    if crowns:
        searches.append(cnapp_estate.enumerate_estate(
            g, {"internet"}, set(), crowns, _uncond, aws_deepplane.is_exploitable,
            lambda n: False, vocab=VOCAB))

    def dominates(node, terminal):
        reach = g.reachable("internet", VOCAB.path_edges, max_hops=64,
                            edge_filter=lambda e: e["src"] != node and e["dst"] != node)
        return terminal not in reach
    if base_ok:
        searches.append(cnapp_estate.enumerate_estate(
            g, {"internet"}, set(admins), set(), _uncond, aws_deepplane.is_exploitable,
            lambda n: False, vocab=VOCAB))
        reach_u = g.reachable("internet", VOCAB.path_edges, max_hops=64, edge_filter=_uncond)
        reach_a = g.reachable("internet", VOCAB.path_edges, max_hops=64)
        # What a VM whose exposure could not be determined WOULD reach: a path through it
        # is a question every path check must ask, not only #1.
        maybe_reach = _maybe_reach(g, maybe)

        # #1 and #7 are decided by reachability (``_admin_routes``), never from the ranked
        # list above: that list is for the console, and is capped.
        exposed = exposed_vms(g, kind_of)
        found = _admin_routes(g, admins, exposed)
        for key, cond in _admin_routes(g, admins, dict.fromkeys(maybe)).items():
            found.setdefault(key, cond)
        split = _route_rows(g, found, exposed, maybe, _deny_note(snap))
        # An unreadable role matters only on a VM that is, or may be, reachable.
        role_unknown = {vm: why for vm, why in unknown.items()
                        if kind_of(vm) == "AzureVM" and (vm in exposed or vm in maybe)}
        qualifier = _group_qualifier(snap, expanded)

        def _admin_rows(check, warn_src, empty_pass):
            r = list(split[check])
            for res, why in sorted(warn_src.items()):
                if not any(x[2] == res for x in r):
                    r.append(("WARN", check, res, f"NOT EVALUATED — {why}"))
            if r:
                return r
            if not snap.rows.get("vm"):
                return [("INFO", check, tenant, "No virtual machines in scope")]
            return [("PASS", check, tenant, empty_pass + qualifier)]

        rows += _admin_rows("AZ-PATH-01", role_unknown,
                            "No internet-reachable VM has a managed identity that can make "
                            "itself Owner of a subscription")
        rc_unknown = {}
        for rid, who in cap_unknown["run_command"].items():
            holders = sorted(i for i in who if i in reach_a or i in maybe_reach)
            if holders:
                rc_unknown[rid] = (f"a role ({who[holders[0]]}) whose definition is not in "
                                   f"the snapshot may let an exposed identity run code on "
                                   f"this VM")
        rows += _admin_rows("AZ-PATH-07", rc_unknown,
                            "No internet-reachable VM's identity can run code on a VM whose "
                            "identity can make itself Owner")
        if not gapped("AZ-PATH-02"):
            rows += _reachable_crown_rows("AZ-PATH-02", "AzureStorageAccount",
                                          ("listkeys", "blob_read", "file_read", "queue_read",
                                           "table_read"),
                                          g, reach_u, reach_a, cap_unknown, snap, kind_of,
                                          "read", "storage account", maybe_reach, qualifier)
        if not gapped("AZ-PATH-04"):
            rows += _reachable_crown_rows("AZ-PATH-04", "AzureKeyVault",
                                          ("kv_write", "kv_secret_read"), g,
                                          reach_u, reach_a, cap_unknown, snap, kind_of,
                                          "read", "key vault", maybe_reach, qualifier)
        if directory is not None:
            if not gapped("AZ-PATH-03"):
                rows += _takeover_rows(g, directory, reach_u, reach_a, kind_of, tenant,
                                       maybe_reach)
            if gapped("AZ-PATH-06"):
                pass
            elif snap.rows.get("managed_identity") and not snap.federated_credentials:
                why = "the managed identities' federated credentials were not read"
                rows.append(("INFO", "AZ-PATH-06", tenant, f"NOT EVALUATED — {why}"))
                not_eval["AZ-PATH-06"] = why
            else:
                rows += _unreviewed_rows(g, snap, directory, admins, unknown, sp_unknown,
                                         tenant)
    else:
        gapped("AZ-PATH-02"); gapped("AZ-PATH-04"); gapped("AZ-PATH-07")
        if directory is not None:
            gapped("AZ-PATH-03"); gapped("AZ-PATH-06")
    paths = cnapp_estate.total_order(p for s in searches for p in s.paths)[:C.TOP_N]
    chokes = C.choke_points(paths, kind_of, vocab=VOCAB, dominates=dominates)
    caveat = cnapp_estate.ranked_caveat(
        searches, len(paths), "the AZ-PATH rows are decided by reachability and are not "
                              "affected")
    return Analysis(g, paths, chokes, rows=rows + wi_rows, not_evaluated=not_eval,
                    denied=denied, denied_scope=denied_scope,
                    caveats=[caveat] if caveat else [])
