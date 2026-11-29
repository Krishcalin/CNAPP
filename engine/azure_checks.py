#!/usr/bin/env python3
"""azure_checks.py — the first Azure posture checks, evaluated over a Resource Graph
snapshot (Phase 1, Azure A, of docs/MULTICLOUD_ROADMAP.md).

Each check is declared once as an ``aws_checkdef.CheckDef`` with ``provider="azure"``, so
its id carries ``AZ-``, its remediation is a runnable ``az`` command, and the RBAC read it
needs is declared (and validated against the Azure read grammar) rather than guessed.

THREE RULES KEEP IT FROM READING CLEAN WHEN IT IS NOT
----------------------------------------------------
  * A check whose query has a gap in the snapshot (refused, throttled, truncated, cut
    off, or an invisible subscription) is NOT EVALUATED, and the coverage ledger says why.
  * A resource family with nothing in it is INFO ("No storage accounts in scope"), never
    PASS. With Resource Graph, absence is not proof (§6.1 "Gotchas").
  * A property Resource Graph did not report is a WARN saying so, unless Azure documents
    what its absence means. ``allowSharedKeyAccess`` is the example: Azure documents
    null as equivalent to true, so absent is a FAIL.

Compliance controls are the NIST / SOC 2 / PCI DSS / HIPAA controls the equivalent AWS
checks already map to. A check that owns a CIS Microsoft Azure Foundations recommendation
cites it as ``CIS-AZURE``, taken from ``engine/azure_cis_map`` (the edition whose numbering
could be verified; §8: "cite verified CIS IDs only"); the rest of that benchmark's checks
are in ``engine/azure_cis``.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from engine import aws_checkdef as D
from engine import aws_perm_ledger, azure_cis, azure_cis_map, azure_entra, azure_graph
from engine import cnapp_finding
from engine import azure_ai, azure_apis, azure_dns, azure_public_data
from engine.azure_directory import DirectorySnapshot
from engine.azure_inventory import QUERIES, ResourceRecord, Snapshot, normalize

_PUBLIC_DATA = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}
_IN_TRANSIT = {"PCI-DSS": "4.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-8"}
_NETWORK = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_SHARED_CRED = {"PCI-DSS": "8.2.2", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2"}
_RECOVERY = {"PCI-DSS": "10.5.3", "HIPAA": "164.312(c)(1)", "SOC2": "A1.2", "NIST": "CP-9"}
_AUTHZ = {"PCI-DSS": "7.1.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-3"}


def _perm(query: str, why: str) -> Tuple[D.Perm, ...]:
    return (D.Perm(QUERIES[query].action, why, provider="azure"),)


def _def(cid, section, severity, compliance, remediation, risk, impact, steps, query, why):
    number = azure_cis_map.homes().get(cid)
    compliance = dict(compliance, **({"CIS-AZURE": number} if number else {}))
    return D.CheckDef(id=cid, section=section, severity=severity, compliance=compliance,
                      remediation=remediation, risk=risk, impact=impact, steps=tuple(steps),
                      permissions=_perm(query, why), provider="azure")


# ── the declarations ─────────────────────────────────────────────────────────
DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    _def("AZ-STG-01", "AZ-STORAGE", "HIGH", _PUBLIC_DATA,
         "az storage account update --name <ACCOUNT> --resource-group <RG> "
         "--allow-blob-public-access false",
         "The storage account allows anonymous access to blob containers. With this "
         "setting on, any container whose own access level is Blob or Container gives its "
         "objects to anyone on the internet without a credential. Nothing at the "
         "account level stops a container from being changed to that level later.",
         "Data in any container set to public access can be listed or read anonymously.",
         ["Confirm no workload depends on anonymous reads (static websites use a separate "
          "endpoint and are not affected).",
          "Set allowBlobPublicAccess to false on the account.",
          "Re-scan and confirm AZ-STG-01 passes."],
         "storage", "read each storage account's anonymous-access setting"),
    _def("AZ-STG-02", "AZ-STORAGE", "MEDIUM", _IN_TRANSIT,
         "az storage account update --name <ACCOUNT> --resource-group <RG> --https-only true",
         "Secure transfer is not required, so the account accepts requests over plain HTTP. "
         "Shared access signatures and account keys sent over HTTP are not encrypted. "
         "Anyone on the network path can capture them and use them again against the account "
         "until they expire or are rotated.",
         "Credentials and data can be captured while they travel over the network.",
         ["Find clients still using plain-HTTP endpoints and move them to HTTPS.",
          "Enable secure transfer (supportsHttpsTrafficOnly) on the account.",
          "Re-scan and confirm AZ-STG-02 passes."],
         "storage", "read whether each storage account requires secure transfer"),
    _def("AZ-STG-03", "AZ-STORAGE", "MEDIUM", _IN_TRANSIT,
         "az storage account update --name <ACCOUNT> --resource-group <RG> "
         "--min-tls-version TLS1_2",
         "The account accepts TLS 1.0 or 1.1. Both versions have known weaknesses and are "
         "deprecated. A client that uses them is open to downgrade and "
         "interception attacks that TLS 1.2 prevents. Azure is retiring TLS 1.0 and 1.1 for "
         "Storage, so the setting is also an availability risk for old clients.",
         "Traffic to the account can be forced down to a weak protocol.",
         ["Check the account's diagnostic logs for clients still using TLS 1.0 or 1.1.",
          "Set minimumTlsVersion to TLS1_2.",
          "Re-scan and confirm AZ-STG-03 passes."],
         "storage", "read each storage account's minimum TLS version"),
    _def("AZ-STG-04", "AZ-STORAGE", "MEDIUM", _SHARED_CRED,
         "az storage account update --name <ACCOUNT> --resource-group <RG> "
         "--allow-shared-key-access false",
         "Shared Key authorization is allowed. The two account keys, and every SAS signed "
         "with them, give full data access without Entra ID. Anyone who holds a role with "
         "Microsoft.Storage/storageAccounts/listKeys/action, which plain Contributor has, "
         "can read the keys and bypass data-plane RBAC completely.",
         "Account keys become a permanent path to the data that is not audited.",
         ["Move every client to Entra ID authorization (managed identity or service "
          "principal with a data-plane role).",
          "Set allowSharedKeyAccess to false.",
          "Rotate both account keys, then re-scan and confirm AZ-STG-04 passes."],
         "storage", "read whether each storage account allows Shared Key authorization"),
    _def("AZ-STG-05", "AZ-STORAGE", "MEDIUM", _NETWORK,
         "az storage account update --name <ACCOUNT> --resource-group <RG> "
         "--default-action Deny",
         "The account's firewall default action is Allow and public network access is not "
         "disabled, so its endpoints accept connections from every network on the internet. "
         "Authorization still applies. But a leaked key or SAS works from anywhere, and "
         "attackers can reach the account for password-spraying and enumeration.",
         "A leaked credential for the account is usable from any network.",
         ["Add virtual-network rules, IP rules or a private endpoint for the clients that "
          "need access.",
          "Set the network rule set's default action to Deny.",
          "Re-scan and confirm AZ-STG-05 passes."],
         "storage", "read each storage account's network rule set"),
    _def("AZ-NSG-01", "AZ-NETWORK", "HIGH", _NETWORK,
         "az network nsg rule update --resource-group <RG> --nsg-name <NSG> --name <RULE> "
         "--source-address-prefixes <TRUSTED_CIDR>",
         "A network security group allows inbound SSH (22) from any source. SSH is scanned "
         "all the time across the whole internet. With the port open, any weak "
         "password, leaked private key or unpatched daemon on the VMs behind this NSG gives "
         "remote access. RDP (3389) is AZ-NSG-02, because the benchmark separates them.",
         "SSH on the VMs is reachable from the internet.",
         ["Replace the any/Internet source with the specific trusted ranges, or remove the "
          "rule and use Azure Bastion or just-in-time access.",
          "Check the effective rules on each NIC the NSG covers.",
          "Re-scan and confirm AZ-NSG-01 passes."],
         "nsg", "read each network security group's security rules for SSH"),
    _def("AZ-PIP-01", "AZ-NETWORK", "CRITICAL", _NETWORK,
         "az network public-ip update --resource-group <RG> --name <PUBLIC_IP> --sku Standard",
         "The public IP uses the Basic SKU. Basic public IPs are open by default. Unlike the "
         "Standard SKU, they do not require a network security group. A resource behind one "
         "can be reachable on every port unless something else blocks it. Microsoft has also "
         "retired the Basic SKU, so these addresses are unsupported.",
         "Everything behind the address may be reachable on every port.",
         ["Associate an NSG that allows only the intended ports. Then upgrade the address to "
          "the Standard SKU (it must be static and dissociated during the upgrade).",
          "Update any load balancer or VM configuration that referenced the Basic SKU.",
          "Re-scan and confirm AZ-PIP-01 passes."],
         "public_ip", "read each public IP address's SKU"),
    _def("AZ-KV-01", "AZ-KEYVAULT", "MEDIUM", _RECOVERY,
         "az keyvault update --name <VAULT> --resource-group <RG> --enable-purge-protection true",
         "Purge protection is not enabled on the key vault, so a deleted vault, key, secret "
         "or certificate can be purged before its retention period ends. An attacker or a "
         "mistaken script with the purge permission can destroy keys with no way to recover "
         "them. All data encrypted under those keys is lost with them.",
         "Keys and secrets can be destroyed permanently.",
         ["Enable purge protection on the vault (it cannot be turned off afterwards).",
          "Confirm the soft-delete retention period meets your recovery requirement.",
          "Re-scan and confirm AZ-KV-01 passes."],
         "keyvault", "read whether each key vault has purge protection"),
    _def("AZ-KV-02", "AZ-KEYVAULT", "MEDIUM", _AUTHZ,
         "az keyvault update --name <VAULT> --resource-group <RG> "
         "--enable-rbac-authorization true",
         "The key vault uses the legacy access-policy model instead of Azure RBAC. Under "
         "access policies, anyone with Microsoft.KeyVault/vaults/write on the vault, which "
         "Contributor has, can add an access policy that gives themselves get on every secret. "
         "So control-plane write becomes data-plane read without any data-plane role.",
         "Vault contributors can give themselves access to the secrets.",
         ["Map the existing access policies to Key Vault data-plane RBAC roles.",
          "Switch the vault to RBAC authorization.",
          "Re-scan and confirm AZ-KV-02 passes."],
         "keyvault", "read each key vault's permission model"),
    _def("AZ-KV-03", "AZ-KEYVAULT", "MEDIUM", _NETWORK,
         "az keyvault update --name <VAULT> --resource-group <RG> --default-action Deny",
         "The key vault accepts connections from every network. Public network access is not "
         "disabled and its firewall default action is Allow (or no firewall is configured). "
         "A token for an identity with secret access, stolen from anywhere, can be used "
         "against the vault from any network on the internet.",
         "A stolen token for the vault works from any network.",
         ["Add a private endpoint or the specific virtual networks and IP ranges that need "
          "the vault.",
          "Set the vault's network default action to Deny.",
          "Re-scan and confirm AZ-KV-03 passes."],
         "keyvault", "read each key vault's network rule set"),
    _def("AZ-APP-01", "AZ-APPSERVICE", "MEDIUM", _IN_TRANSIT,
         "az webapp update --name <APP> --resource-group <RG> --https-only true",
         "The App Service app accepts plain HTTP, so requests, cookies and any credentials "
         "users submit can travel unencrypted. A user who follows a plain-HTTP link gets an "
         "unencrypted session with the application and everything it returns. So does an "
         "attacker who removes TLS on a hostile network.",
         "Sessions and credentials can be captured while they travel over the network.",
         ["Turn on HTTPS Only so HTTP requests are redirected to HTTPS.",
          "Check custom domains have TLS bindings before enabling it.",
          "Re-scan and confirm AZ-APP-01 passes."],
         "webapp", "read whether each App Service app requires HTTPS"),
    _def("AZ-ACR-01", "AZ-ACR", "MEDIUM", _SHARED_CRED,
         "az acr update --name <REGISTRY> --admin-enabled false",
         "The container registry's admin user is enabled. It is one shared username "
         "and password pair with push and pull rights to every repository. It cannot be "
         "scoped or audited per person. Anyone who learns it can replace an image that "
         "production pulls.",
         "A shared credential can push images that production runs.",
         ["Move pipelines and clusters to Entra ID identities with AcrPull or AcrPush.",
          "Disable the admin user, which also invalidates its passwords.",
          "Re-scan and confirm AZ-ACR-01 passes."],
         "acr", "read whether each container registry has its admin user enabled"),
    _def("AZ-ACR-02", "AZ-ACR", "HIGH", _PUBLIC_DATA,
         "az acr update --name <REGISTRY> --anonymous-pull-enabled false",
         "The container registry allows anonymous pull, so anyone on the internet can list "
         "and download its images without a credential. Images often contain internal "
         "code, configuration and sometimes embedded secrets. Reading them is the usual "
         "first step in attacking what they run.",
         "Every image in the registry can be downloaded anonymously.",
         ["Confirm no consumer depends on anonymous pull.",
          "Disable anonymous pull on the registry.",
          "Re-scan and confirm AZ-ACR-02 passes."],
         "acr", "read whether each container registry allows anonymous pull"),
    _def("AZ-AKS-01", "AZ-AKS", "MEDIUM", _SHARED_CRED,
         "az aks update --name <CLUSTER> --resource-group <RG> --disable-local-accounts",
         "The AKS cluster still has local accounts enabled, so a static cluster-admin "
         "credential exists alongside Entra ID. Anyone who can fetch it (listClusterAdmin"
         "Credential) holds cluster-admin. No Entra Conditional Access policy, group "
         "removal or sign-in log controls it, and it does not expire with the user's session.",
         "A static cluster-admin credential bypasses Entra ID.",
         ["Confirm Entra ID integration and Kubernetes RBAC are configured for every user "
          "and pipeline.",
          "Disable local accounts on the cluster.",
          "Re-scan and confirm AZ-AKS-01 passes."],
         "aks", "read whether each AKS cluster has local accounts enabled"),
    _def("AZ-AKS-02", "AZ-AKS", "HIGH", _NETWORK,
         "az aks update --name <CLUSTER> --resource-group <RG> "
         "--api-server-authorized-ip-ranges <TRUSTED_CIDR>",
         "The AKS API server is public and has no authorized IP ranges, so any network on "
         "the internet can reach it. The API server is the cluster's control plane. A leaked "
         "kubeconfig, a leaked token or an authentication flaw can be used from anywhere. "
         "Public API servers are scanned and probed all the time.",
         "The cluster's control plane is reachable from every network.",
         ["Restrict the API server to authorized IP ranges, or move to a private cluster.",
          "Confirm CI runners and operators reach the API server from the allowed ranges.",
          "Re-scan and confirm AZ-AKS-02 passes."],
         "aks", "read each AKS cluster's API server access profile"),
    # Path #8's catalogue names "a Foundry account with key auth and public access". The
    # key is a credential, so this is a posture finding, not an anonymous path: the same
    # pair AZ-STG-04 + AZ-STG-05 is for storage, held in one check because for an AI
    # account the pair is the risk (a leaked key spends money and reads agent data).
    _def("AZ-AI-01", "AZ-AI", "HIGH", _SHARED_CRED,
         "az resource update --ids <ACCOUNT_ID> --set properties.disableLocalAuth=true",
         "The Azure AI services account (a Foundry resource, Azure OpenAI or a single-"
         "service account) accepts its API keys from every network. Key authentication is "
         "not disabled, and neither public network access nor the account's firewall "
         "restricts where requests come from. A key is a long-lived shared secret that "
         "is not tied to a person. Keys are often pasted into notebooks, apps and pipelines, "
         "and they work without Entra ID, Conditional Access or MFA. Anyone who holds one can "
         "call the account's model deployments at its owner's expense and read what the "
         "account stores (agents, threads, uploaded files, fine-tuning data) from anywhere.",
         "A leaked key lets anyone on the internet use the account's models and read its "
         "data.",
         ["Move every client to Entra ID authentication (a managed identity with a "
          "Cognitive Services role). Then disable local authentication on the account "
          "(properties.disableLocalAuth = true).",
          "Restrict the account to a private endpoint or the networks that need it, "
          "and set its firewall's default action to Deny.",
          "Regenerate both keys, then re-scan and confirm AZ-AI-01 passes."],
         "ai_account", "read each AI services account's authentication and network settings"),
    # API Management (parity plan P6.1). Evaluated in engine/azure_apis, which also puts
    # each service in the API inventory.
    _def("AZ-APIM-01", "AZ-APIM", "MEDIUM", _IN_TRANSIT,
         "az apim update --name <SERVICE> --resource-group <RG> --set "
         'customProperties."Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10"=False '
         'customProperties."Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11"=False '
         'customProperties."Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10"=False '
         'customProperties."Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11"=False',
         "The API Management gateway accepts TLS 1.0, TLS 1.1 or SSL 3.0, from callers or on "
         "its way to backends. These protocols are deprecated (RFC 8996) and use cipher "
         "constructions with known weaknesses. An attacker on the network path can force a "
         "downgrade and attack the weaker session. This exposes the subscription keys, bearer "
         "tokens and payloads every API on the gateway carries. Azure leaves them enabled by "
         "default on services created on or before 1 April 2018, so an older service keeps "
         "them until someone turns them off.",
         "Keys, tokens and data passing through every API on the gateway can be exposed by a "
         "protocol downgrade.",
         ["Check the gateway's clients and backends for anything that still needs TLS 1.0 or "
          "1.1 (the gateway's diagnostic logs record the negotiated protocol).",
          "Turn the legacy protocols off on the client and backend sides (Protocols settings "
          "in the portal, or the customProperties shown in the remediation).",
          "Re-scan and confirm AZ-APIM-01 passes."],
         "apim", "read each API Management service's protocol settings"),
    _def("AZ-APIM-02", "AZ-APIM", "MEDIUM", _AUTHZ,
         "az apim update --name <SERVICE> --resource-group <RG> "
         "--set apiVersionConstraint.minApiVersion=2021-08-01",
         "The API Management service accepts management-API versions older than 2019-12-01 "
         "(or sets no minimum at all). Those versions return the service's secrets in plain "
         "GET responses: the subscription keys every caller presents and the named values "
         "policies use. Anyone with only read access to the service gets them, such as "
         "the Reader role or a monitoring identity. A read-only principal, or a token "
         "stolen from one, can then collect working API keys and backend credentials from "
         "the control plane without any data-plane permission.",
         "A principal with read-only access to the service can read every subscription key "
         "and secret named value it holds.",
         ["Move every tool and pipeline that manages the service to a management-API version "
          "of 2019-12-01 or later.",
          "Set the minimum API version on the service (apiVersionConstraint.minApiVersion).",
          "Rotate the subscription keys and secret named values that readers could have read. "
          "Then re-scan and confirm AZ-APIM-02 passes."],
         "apim", "read each API Management service's management-API version constraint"),
)}

D.register(*DEFS.values())


# ── the evaluations: one resource in, (status, message) out ──────────────────
_UNSTATED = "NOT EVALUATED — Resource Graph did not report {prop} for this resource"


def _prop(r: ResourceRecord, *path):
    v = r.properties
    for p in path:
        if not isinstance(v, Mapping) or p not in v:
            return None
        v = v[p]
    return v


def _flag(r, prop, *, bad: bool, fail: str, ok: str):
    v = _prop(r, prop)
    if v is None:
        return "WARN", _UNSTATED.format(prop=prop)
    return ("FAIL", fail) if bool(v) is bad else ("PASS", ok)


def _stg_public(r):
    return _flag(r, "allowBlobPublicAccess", bad=True,
                 fail="Anonymous blob access is allowed", ok="Anonymous blob access is off")


def _stg_https(r):
    return _flag(r, "supportsHttpsTrafficOnly", bad=False,
                 fail="Secure transfer is not required", ok="Secure transfer is required")


def _stg_tls(r):
    v = _prop(r, "minimumTlsVersion")
    if v is None:
        return "WARN", _UNSTATED.format(prop="minimumTlsVersion")
    if str(v).upper() in ("TLS1_0", "TLS1_1"):
        return "FAIL", f"Minimum TLS version is {v}"
    return "PASS", f"Minimum TLS version is {v}"


def _stg_shared_key(r):
    # Azure documents null as equivalent to true, so absence is not a reprieve.
    if _prop(r, "allowSharedKeyAccess") is False:
        return "PASS", "Shared Key authorization is disabled"
    return "FAIL", "Shared Key authorization is allowed (absent means allowed)"


def _open_to_all_networks(r, what):
    pna = str(_prop(r, "publicNetworkAccess") or "").lower()
    if pna == "disabled":
        return "PASS", f"Public network access to the {what} is disabled"
    if pna not in ("", "enabled"):
        # SecuredByPerimeter: a network security perimeter decides, and in enforced mode
        # it denies public traffic unless an access rule allows it. Its rules are not read.
        return "WARN", (f"NOT EVALUATED — public network access to the {what} is "
                        f"{_prop(r, 'publicNetworkAccess')}, which this check does not model")
    acls = _prop(r, "networkAcls")
    if acls is None:
        return None
    action = str((acls or {}).get("defaultAction") or "").lower()
    if action == "deny":
        return "PASS", f"The {what}'s network default action is Deny"
    return "FAIL", f"The {what} accepts connections from every network"


def _stg_network(r):
    return _open_to_all_networks(r, "account") or ("WARN", _UNSTATED.format(prop="networkAcls"))



def _nsg_ssh(r):
    """Judged by the same priority-ordered evaluation as the access graph's exposure, in
    ``azure_cis.nsg_check``: an Allow shadowed by a higher-priority Deny opens nothing."""
    return azure_cis.nsg_check(r, "tcp", (22,), "SSH")


def _pip_basic(r):
    sku = str((r.sku or {}).get("name") or "")
    if not sku:
        return "WARN", "NOT EVALUATED — Resource Graph did not report the SKU for this address"
    if sku.lower() == "basic":
        return "FAIL", "The public IP uses the Basic SKU, which is open by default"
    return "PASS", f"The public IP uses the {sku} SKU"


def _kv_purge(r):
    if _prop(r, "enablePurgeProtection") is True:
        return "PASS", "Purge protection is enabled"
    return "FAIL", "Purge protection is not enabled"


def _kv_rbac(r):
    if _prop(r, "enableRbacAuthorization") is True:
        return "PASS", "The vault uses Azure RBAC"
    return "FAIL", "The vault uses the access-policy permission model"


def _kv_network(r):
    # No networkAcls on a vault means no firewall at all: every network is allowed.
    return _open_to_all_networks(r, "vault") or \
        ("FAIL", "The vault has no firewall and accepts connections from every network")


def _app_https(r):
    return _flag(r, "httpsOnly", bad=False, fail="The app accepts plain HTTP",
                 ok="The app requires HTTPS")


def _acr_admin(r):
    return _flag(r, "adminUserEnabled", bad=True, fail="The admin user is enabled",
                 ok="The admin user is disabled")


def _acr_anonymous(r):
    return _flag(r, "anonymousPullEnabled", bad=True, fail="Anonymous pull is enabled",
                 ok="Anonymous pull is disabled")


def _aks_local(r):
    if _prop(r, "disableLocalAccounts") is True:
        return "PASS", "Local accounts are disabled"
    return "FAIL", "Local accounts are enabled"


def _aks_api(r):
    prof = _prop(r, "apiServerAccessProfile") or {}
    if prof.get("enablePrivateCluster") is True:
        return "PASS", "The API server is private"
    ranges = prof.get("authorizedIPRanges") or []
    if azure_graph.internet_sources(ranges):
        return "FAIL", "The API server's authorized IP ranges include the whole internet"
    if ranges:
        return "PASS", "The API server is restricted to authorized IP ranges"
    return "FAIL", "The API server is public with no authorized IP ranges"


def _ai_keys(r):
    # Azure documents both absences: local (key) authentication is on unless
    # disableLocalAuth is true, and an account with no network rules accepts every network.
    if _prop(r, "disableLocalAuth") is True:
        return "PASS", "Key authentication is disabled; only Entra ID tokens are accepted"
    kind = f" ({r.kind})" if r.kind else ""
    network = _open_to_all_networks(r, "account")
    if network is not None and network[0] == "WARN":
        return network
    if network is not None and network[0] == "PASS":
        return "PASS", (f"Key authentication is on{kind}, but the account does not accept "
                        f"every network ({network[1]})")
    return "FAIL", f"The account{kind} accepts its keys from every network"


#: check id -> (the query it reads, its per-resource evaluation)
CHECKS: Dict[str, Tuple[str, Callable[[ResourceRecord], Tuple[str, str]]]] = {
    "AZ-STG-01": ("storage", _stg_public), "AZ-STG-02": ("storage", _stg_https),
    "AZ-STG-03": ("storage", _stg_tls), "AZ-STG-04": ("storage", _stg_shared_key),
    "AZ-STG-05": ("storage", _stg_network), "AZ-NSG-01": ("nsg", _nsg_ssh),
    "AZ-PIP-01": ("public_ip", _pip_basic), "AZ-KV-01": ("keyvault", _kv_purge),
    "AZ-KV-02": ("keyvault", _kv_rbac), "AZ-KV-03": ("keyvault", _kv_network),
    "AZ-APP-01": ("webapp", _app_https), "AZ-ACR-01": ("acr", _acr_admin),
    "AZ-ACR-02": ("acr", _acr_anonymous), "AZ-AKS-01": ("aks", _aks_local),
    "AZ-AKS-02": ("aks", _aks_api), "AZ-AI-01": ("ai_account", _ai_keys),
    "AZ-APIM-01": ("apim", azure_apis.tls_check), "AZ-APIM-02": ("apim", azure_apis.min_api_check),
}


# ── the scan ─────────────────────────────────────────────────────────────────
@dataclass
class AzureResult:
    """Shaped like the AWS scanner's ``Result``, so ``serialize_scanner`` and the v1 row
    project it unchanged."""
    status: str
    check_id: str
    section: str
    resource: str
    message: str
    severity: str = ""
    compliance: Mapping = field(default_factory=dict)
    remediation_cmd: str = ""


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _def_of(cid: str) -> D.CheckDef:
    """A resource check's, an Entra check's, a public-data check's, an AI posture check's
    or an attack-path check's declaration."""
    return (DEFS.get(cid) or azure_entra.DEFS.get(cid) or azure_public_data.DEFS.get(cid)
            or azure_cis.DEFS.get(cid) or azure_ai.DEFS.get(cid)
            or azure_dns.DEFS.get(cid) or azure_graph.DEFS[cid])


@dataclass
class AzureScan:
    """A run Azure scan, in the shape ``hub/cnapp_service.serialize_scanner`` reads.
    ``account`` is the scope uid; Azure has no attack-path graph yet (a later slice).
    ``directory`` is the Entra snapshot, read only on a connection's root scope. ``graph``,
    ``attack_paths`` and ``choke_points`` come from the access graph (azure_graph)."""
    account: str
    region: str
    results: List[AzureResult]
    _coverage: aws_perm_ledger.CoverageManifest
    snapshot: Snapshot
    directory: Optional[DirectorySnapshot] = None
    graph: Optional[object] = None
    _perm_ledger: Optional[object] = None
    attack_paths: Tuple = ()
    choke_points: Tuple = ()
    #: The API inventory (engine/azure_apis, parity plan P6.1): API Management services.
    api_inventory: Optional[dict] = None

    @property
    def caveats(self) -> List[str]:
        """What the collection itself says it could not cover (a management-group scan sees
        only the subscriptions the identity can read). The hub stores these with the scan,
        so the statement reaches whoever reads the findings."""
        return list(self.snapshot.caveats) if self.snapshot is not None else []

    @property
    def net_index(self) -> Optional[Dict[str, List[List[str]]]]:
        """Address -> workload nodes, for firewall and proxy log ingest (P7.4,
        engine/cnapp_netlog). The hub stores it beside the scan, never in a report."""
        if self.snapshot is None:
            return None
        return azure_graph.address_index(normalize(self.snapshot))

    @property
    def dns_inventory(self) -> Optional[dict]:
        """The public DNS records the scan read (engine/azure_dns, attack surface feature 6),
        in the shape of an AWS scan's Route 53 inventory."""
        if self.snapshot is None:
            return None
        return azure_dns.inventory(self.snapshot)

    @property
    def held_public(self) -> Optional[dict]:
        """The public addresses, host names and public IP ids the scan holds, and whether
        the address list was read whole (engine/azure_dns)."""
        if self.snapshot is None:
            return None
        return azure_dns.held_public(self.snapshot)

    @property
    def net_index_gaps(self) -> List[str]:
        """The families the index is built from that could not be read."""
        if self.snapshot is None:
            return []
        return [f for f in ("nic", "public_ip") if f in self.snapshot.gaps]

    def _build_finding_catalog(self) -> List[dict]:
        seen: Dict[str, dict] = {}
        for r in self.results:
            if r.status not in ("FAIL", "WARN"):
                continue
            e = seen.get(r.check_id)
            if e is None:
                d = _def_of(r.check_id)
                e = seen[r.check_id] = {
                    "check_id": r.check_id, "section": r.section, "severity": r.severity,
                    "status": r.status, "compliance": dict(d.compliance),
                    "remediation_cmd": d.remediation, **d.as_detail(),
                    "affected": [], "count": 0, "distinct": 0}
            e["count"] += 1
            # A FAIL outranks a WARN, and the entry carries the check's WORST row. Taking
            # the first row's listed a CRITICAL failure as a LOW warning whenever a WARN
            # row came first (quality review 2026-11-20).
            if (r.status == "FAIL" and e["status"] != "FAIL") or (
                    r.status == e["status"]
                    and _SEV_ORDER.get(r.severity, 4) < _SEV_ORDER.get(e["severity"], 4)):
                e["status"], e["severity"] = r.status, r.severity
            if r.resource not in e["affected"]:
                e["distinct"] += 1
                if len(e["affected"]) < 25:
                    e["affected"].append(r.resource)
        evidence = cnapp_finding.evidence_by_check(self.results)
        for cid, e in seen.items():
            e["evidence"] = evidence.get(cid, [])
        return sorted(seen.values(),
                      key=lambda x: (_SEV_ORDER.get(x["severity"], 4), x["check_id"]))


def _result(status, cid, resource, message) -> AzureResult:
    d = _def_of(cid)
    if status == "FAIL":
        return AzureResult(status, cid, d.section, resource, message, d.severity,
                           dict(d.compliance), d.remediation)
    if status == "WARN":
        return AzureResult(status, cid, d.section, resource, message, "LOW",
                           dict(d.compliance))
    # A PASS row carries the check's controls too: a control is counted as passed
    # only from a row that names it, so without them no control of this provider
    # could ever pass (quality review 2026-11-20).
    return AzureResult(status, cid, d.section, resource, message, "",
                       dict(d.compliance) if status == "PASS" else {})


def evaluate(snap: Snapshot, *, environment: str = "public",
             directory: Optional[DirectorySnapshot] = None,
             memberships: Optional[DirectorySnapshot] = None) -> AzureScan:
    """Every resource check over ``snap``, and every Entra check over ``directory`` when
    there is one. A check whose read has a gap is NOT EVALUATED, and the coverage ledger
    names the refused permission where there is one."""
    inv = normalize(snap)
    cov = aws_perm_ledger.CoverageManifest(
        enumerated=sorted(q for q in snap.rows if q not in snap.gaps),
        not_enumerable={q: snap.denied.get(q, why) for q, why in sorted(snap.gaps.items())})
    results: List[AzureResult] = []
    for cid, (query, check) in CHECKS.items():
        if query in snap.gaps:
            action = snap.denied.get(query)
            if action:
                cov.note_denied(cid, action)
            else:
                cov.not_evaluated[cid] = snap.gaps[query]
            results.append(_result("INFO", cid, snap.scope_uid,
                                   f"NOT EVALUATED — {snap.gaps[query]}"))
            continue
        records = inv.get(query, [])
        if not records:
            results.append(_result("INFO", cid, snap.scope_uid,
                                   f"No {QUERIES[query].noun} in scope"))
            continue
        for rec in records:
            status, message = check(rec)
            results.append(_result(status, cid, rec.id, f"{message} | {rec.name}"))
    paths = azure_graph.analyze(snap, directory, memberships)
    # What the ranked attack paths could not cover travels with the scan, as GCP's does.
    for note in paths.caveats:
        if note not in snap.caveats:
            snap.caveats.append(note)
    for cid, why in paths.not_evaluated.items():
        if cid in paths.denied:
            cov.note_denied(cid, paths.denied[cid], scope=paths.denied_scope.get(cid))
        else:
            cov.not_evaluated[cid] = why
    results += [_result(status, cid, resource, message)
                for status, cid, resource, message in paths.rows]
    # The CIS Foundations checks, then the AI posture checks (engine/azure_ai) through the
    # same driver and the same gap rules.
    for rows, not_evaluated, denied, partial in (azure_cis.evaluate(snap, directory),
                                                 azure_ai.evaluate(snap),
                                                 azure_dns.evaluate(snap, inv)):
        for cid, why in not_evaluated.items():
            if cid in denied:
                # A read refused for some resources only names the surface it cost, so the
                # check's findings for the rest are not read as the whole picture.
                cov.note_denied(cid, denied[cid], scope=why if cid in partial else None)
            else:
                cov.not_evaluated[cid] = why
        results += [_result(status, cid, resource, message)
                    for status, cid, resource, message in rows]
    if directory is not None:
        rows, not_evaluated, denied = azure_entra.evaluate(directory)
        for cid, why in not_evaluated.items():
            if cid in denied:
                cov.note_denied(cid, denied[cid])
            else:
                cov.not_evaluated[cid] = why
        for name, why in sorted(directory.gaps.items()):
            cov.not_enumerable[f"directory:{name}"] = directory.denied.get(name, why)
        cov.enumerated = sorted(set(cov.enumerated) | {
            f"directory:{n}" for n in directory.rows if n not in directory.gaps})
        results += [_result(status, cid, resource, message)
                    for status, cid, resource, message in rows]
    return AzureScan(account=snap.scope_uid, region=environment, results=results,
                     _coverage=cov, snapshot=snap, directory=directory, graph=paths.graph,
                     attack_paths=tuple(paths.paths), choke_points=tuple(paths.chokes),
                     api_inventory=azure_apis.inventory(snap, inv))
