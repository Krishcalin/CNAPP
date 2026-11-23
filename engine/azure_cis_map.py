#!/usr/bin/env python3
"""azure_cis_map.py — the CIS Microsoft Azure Foundations Benchmark mapping, as DATA
(Phase 1, Azure A, of docs/MULTICLOUD_ROADMAP.md; roadmap §8).

All 127 recommendations of the edition this file pins, and what MonitorCloud does about each.
`scripts/cis_azure_benchmark.py` renders it into `docs/CIS_AZURE_BENCHMARK.md`;
`tests/test_azure_cis_map.py` holds the mapping and the checks together.

THE EDITION, AND WHY IT IS 6.0.0. CIS lists 7.0.0 as current. No public list of its
recommendations exists: the PDF is behind CIS WorkBench registration, and none of the
public tool catalogues carries it yet (read 2026-11-04). 6.0.0 has one, and three
independent sources agree on all 127 numbers and their levels: Prowler's
``prowler/compliance/azure/cis_6.0_azure.json`` (which also gives the benchmark's own
Automated/Manual status), the vegazbabz CISAzureBenchmark-PS README, and Tenable's 6.0.0
audit files (74 Level 1 and 53 Level 2 items, matching Prowler exactly). So the framework
is registered as 6.0.0, the same call ``engine/k8s_cis`` made for Kubernetes 2.0 over an
unverifiable 2.1.0. When 7.0.0's numbering can be checked, this table is what gets
re-verified.

WHAT 6.0.0 IS NOT. It moved the Entra tenant settings (Conditional Access, password reset,
consent, guest settings) to the CIS Microsoft 365 Foundations Benchmark, and earlier
editions had already moved App Service, the databases and most of compute to the
separate Compute, Database and Storage Services benchmarks. Sections 1 and 4 carry no
recommendation, and section 3 one. So most ``AZ-ENT-`` checks, and the App Service, ACR,
AKS and public-IP checks, cite no Foundations number: there is none to cite. No public
list of the services benchmarks' numbers exists either, so they are not cited at all
(§8: "cite verified CIS IDs only").

ON THE SOURCE DOCUMENT. As for the other CIS mappings, the benchmark is not redistributed:
what is recorded is the recommendation NUMBER, and every label below is this project's own
description of the Azure behaviour, not the benchmark's title.

Pure: no I/O.
"""
from __future__ import annotations

from typing import Dict, Tuple

FRAMEWORK = "CIS-AZURE"
VERSION = "6.0.0"
SOURCE = ("prowler/compliance/azure/cis_6.0_azure.json (github.com/prowler-cloud/prowler), "
          "cross-checked against the vegazbabz CISAzureBenchmark-PS README and Tenable's "
          "6.0.0 audit item counts; read 2026-11-04")

# ─── verdicts ────────────────────────────────────────────────────────────────────
#: A named check decides this recommendation and can FAIL on it.
COVERED = "covered"
#: A check decides a defensible SUBSET and can FAIL on it; the note says what is left out.
NARROWED = "narrowed"
#: Decidable in principle, but only through something MonitorCloud does not hold today. The
#: blocker names it, so the row is a decision for whoever can grant it, not a backlog item.
BLOCKED = "blocked"
#: Asks about a human process or a judgement (a review cadence, which resources are
#: mission-critical) that no read can settle.
PROCESS = "process"
#: Deliberately not built, with the reason in the note.
DECLINED = "declined"

VERDICTS = (COVERED, NARROWED, BLOCKED, PROCESS, DECLINED)
#: The verdicts whose check OWNS the recommendation, and so carries its ``CIS-AZURE`` key.
OWNING = (COVERED, NARROWED)

AUTOMATED, MANUAL = "Automated", "Manual"
L1, L2 = "Level 1", "Level 2"

#: What each blocked row waits on.
BLOCKERS: Dict[str, str] = {
    "DATABRICKS_API": "the Databricks workspace and account APIs (cluster configuration, "
                      "Unity Catalog, tokens, SCIM provisioning), which are not Azure "
                      "Resource Manager: a Databricks credential would be a new connector",
    "ENTRA_DIAGNOSTICS": "Entra and Intune diagnostic settings (microsoft.aadiam, "
                         "microsoft.intune) are authorized by an Entra directory role, not "
                         "by Azure RBAC, and the hub's identity holds no directory role",
    "USER_READ": "User.Read.All, a new Microsoft Graph consent, to read which accounts are "
                 "disabled: the owner's decision, as GroupMember.Read.All was",
    "DEVICE_POLICY": "Policy.Read.DeviceConfiguration, a new Microsoft Graph consent, to "
                     "read the device registration policy: the owner's decision",
    "LEGACY_MFA": "the per-user MFA service settings, which have no Microsoft Graph API "
                  "(the legacy portal holds them)",
    "KV_ROTATION": "an authoritative read of each key's rotation policy. Resource Manager "
                   "omits an empty rotationPolicy, and no source confirms it returns a set "
                   "one in a listing, so judging from it would FAIL keys that do rotate; "
                   "the data-plane read (keys/rotationpolicy) needs a data-plane role",
    "KV_DATA_PLANE": "the Key Vault data plane: certificates are not Resource Manager "
                     "resources, and listing them needs a data-plane role on every vault, "
                     "which is the opt-in sampler identity's, never a posture check's",
}

#: (number, what it covers in this project's words, how many recommendations it holds)
SECTIONS: Tuple[Tuple[str, str, int], ...] = (
    ("2.1", "Azure Databricks workspaces", 12),
    ("3.1", "Virtual machines", 1),
    ("5.1", "Security defaults and per-user MFA", 4),
    ("5.3", "Periodic identity reviews", 7),
    ("5", "Azure RBAC and subscription governance", 4),
    ("6.1", "Logging and monitoring", 23),
    ("6", "Resource locks", 1),
    ("7", "Networking", 16),
    ("8.1", "Microsoft Defender for Cloud", 24),
    ("8.2", "Microsoft Defender for IoT", 1),
    ("8.3", "Key Vault", 11),
    ("8.4", "Azure Bastion", 1),
    ("8", "DDoS protection", 1),
    ("9.1", "Azure Files", 3),
    ("9.2", "Blob storage", 3),
    ("9.3", "Storage accounts", 15),
)

_R = Tuple[str, str, str, str, Tuple[str, ...], str]

#: number -> (label, level, status, verdict, checks, note). For a BLOCKED row the note is
#: the ``BLOCKERS`` key it waits on.
RECOMMENDATIONS: Dict[str, _R] = {
    # ══ 2.1 Azure Databricks ═══════════════════════════════════════════════════
    "2.1.1": ("Workspace deployed into a customer-managed virtual network", L1, AUTOMATED,
              COVERED, ("AZ-DBX-01",), ""),
    "2.1.2": ("Both workspace subnets carry a network security group", L1, AUTOMATED,
              COVERED, ("AZ-DBX-02",), ""),
    "2.1.3": ("Traffic between cluster worker nodes encrypted", L2, MANUAL, BLOCKED, (),
              "DATABRICKS_API"),
    "2.1.4": ("Workspace users and groups provisioned from Entra ID", L1, MANUAL, BLOCKED,
              (), "DATABRICKS_API"),
    "2.1.5": ("Unity Catalog governs the workspace's data", L1, MANUAL, BLOCKED, (),
              "DATABRICKS_API"),
    "2.1.6": ("Personal access tokens restricted and expiring", L1, MANUAL, BLOCKED, (),
              "DATABRICKS_API"),
    "2.1.7": ("Workspace diagnostic logs delivered somewhere", L1, AUTOMATED, COVERED,
              ("AZ-DBX-03",), ""),
    "2.1.8": ("Workspace data encrypted with a customer-managed key", L2, MANUAL, NARROWED,
              ("AZ-DBX-04",),
              "decides whether a customer-managed key is configured for managed services "
              "or managed disks; which data is critical enough to need one is the "
              "operator's call, so the check is LOW"),
    "2.1.9": ("Secure cluster connectivity (no public IP on cluster nodes)", L1, AUTOMATED,
              COVERED, ("AZ-DBX-05",), ""),
    "2.1.10": ("Workspace public network access disabled", L1, AUTOMATED, COVERED,
               ("AZ-DBX-06",), ""),
    "2.1.11": ("Workspace reached through a private endpoint", L2, AUTOMATED, COVERED,
               ("AZ-DBX-07",), ""),
    "2.1.12": ("Workspace group membership reviewed on a schedule", L1, MANUAL, PROCESS, (),
               "a review cadence"),

    # ══ 3.1 Virtual machines ═══════════════════════════════════════════════════
    "3.1.1": ("Only MFA-registered users can sign in to virtual machines", L2, MANUAL,
              NARROWED, ("AZ-VM-01",),
              "decides it for users holding a VM sign-in role (Virtual Machine "
              "Administrator Login or User Login), directly or through a group, at a scope "
              "covering a VM, against the MFA registration report. Which VMs are privileged "
              "is the operator's call, so every VM counts"),

    # ══ 5.1 Security defaults and per-user MFA ═════════════════════════════════
    "5.1.1": ("Security defaults on, or Conditional Access requiring MFA instead", L1,
              AUTOMATED, COVERED, ("AZ-ENT-01",),
              "the section applies to tenants without Conditional Access; AZ-ENT-01 accepts "
              "either, because a tenant using Conditional Access must turn security "
              "defaults off"),
    "5.1.2": ("MFA required to register or join devices", L1, MANUAL, BLOCKED, (),
              "DEVICE_POLICY"),
    "5.1.3": ("Every member user has MFA", L1, AUTOMATED, NARROWED,
              ("AZ-ENT-10", "AZ-ENT-09"),
              "decides MFA REGISTRATION from the authentication-methods report (members in "
              "AZ-ENT-10, administrators in AZ-ENT-09, so a person is reported once); the "
              "legacy per-user enforcement state has no Graph v1.0 API"),
    "5.1.4": ("MFA cannot be skipped on remembered devices", L1, MANUAL, BLOCKED, (),
              "LEGACY_MFA"),

    # ══ 5.3 Periodic identity reviews ══════════════════════════════════════════
    "5.3.1": ("Administrators use separate accounts for daily work", L1, MANUAL, PROCESS, (),
              "how people use their accounts"),
    "5.3.2": ("Guest users reviewed on a schedule", L1, MANUAL, PROCESS, (),
              "a review cadence"),
    "5.3.3": ("User Access Administrator at root scope removed after use", L1, AUTOMATED,
              NARROWED, ("AZ-RBAC-01",),
              "fails every User Access Administrator assignment Resource Graph returns; one "
              "at root scope ('/') is returned only to an identity that can read there, so "
              "the PASS says what it could see"),
    "5.3.4": ("Privileged role assignments reviewed on a schedule", L1, MANUAL, PROCESS, (),
              "a review cadence"),
    "5.3.5": ("Disabled accounts hold no Azure role", L1, MANUAL, BLOCKED, (), "USER_READ"),
    "5.3.6": ("Tenant Creator assignments reviewed on a schedule", L1, MANUAL, PROCESS, (),
              "a review cadence"),
    "5.3.7": ("Non-privileged role assignments reviewed on a schedule", L1, MANUAL, PROCESS,
              (), "a review cadence"),

    # ══ 5 Azure RBAC and subscription governance ═══════════════════════════════
    "5.4": ("No custom role grants subscription-owner powers", L1, AUTOMATED, COVERED,
            ("AZ-RBAC-02",), ""),
    "5.5": ("A custom role exists for administering resource locks", L2, MANUAL, COVERED,
            ("AZ-RBAC-03",), ""),
    "5.6": ("Subscriptions cannot be moved into or out of the tenant", L2, MANUAL, COVERED,
            ("AZ-RBAC-04",), ""),
    "5.7": ("Each subscription has two or three owners", L1, AUTOMATED, COVERED,
            ("AZ-RBAC-05",), ""),

    # ══ 6.1 Logging and monitoring ═════════════════════════════════════════════
    "6.1.1.1": ("A diagnostic setting exports the subscription's activity log", L1,
                AUTOMATED, COVERED, ("AZ-MON-01",), ""),
    "6.1.1.2": ("The activity-log export carries the security-relevant categories", L1,
                AUTOMATED, COVERED, ("AZ-MON-02",), ""),
    "6.1.1.3": ("The storage account holding the activity log uses a customer-managed key",
                L2, MANUAL, COVERED, ("AZ-MON-03",), ""),
    "6.1.1.4": ("Key Vault audit events are logged", L1, AUTOMATED, COVERED, ("AZ-MON-04",),
                ""),
    "6.1.1.5": ("NSG flow logs reach Log Analytics", L2, MANUAL, COVERED, ("AZ-MON-05",), ""),
    "6.1.1.6": ("Virtual network flow logs reach Log Analytics", L2, MANUAL, COVERED,
                ("AZ-MON-06",), ""),
    "6.1.1.7": ("Microsoft Graph activity logs exported from Entra", L2, MANUAL, BLOCKED, (),
                "ENTRA_DIAGNOSTICS"),
    "6.1.1.8": ("Entra activity logs exported", L2, MANUAL, BLOCKED, (),
                "ENTRA_DIAGNOSTICS"),
    "6.1.1.9": ("Intune activity logs exported", L2, MANUAL, BLOCKED, (),
                "ENTRA_DIAGNOSTICS"),
    "6.1.2.1": ("Alert on creating a policy assignment", L1, AUTOMATED, COVERED,
                ("AZ-ALERT-01",), ""),
    "6.1.2.2": ("Alert on deleting a policy assignment", L1, AUTOMATED, COVERED,
                ("AZ-ALERT-02",), ""),
    "6.1.2.3": ("Alert on creating or updating a network security group", L1, AUTOMATED,
                COVERED, ("AZ-ALERT-03",), ""),
    "6.1.2.4": ("Alert on deleting a network security group", L1, AUTOMATED, COVERED,
                ("AZ-ALERT-04",), ""),
    "6.1.2.5": ("Alert on creating or updating a security solution", L1, AUTOMATED, COVERED,
                ("AZ-ALERT-05",), ""),
    "6.1.2.6": ("Alert on deleting a security solution", L1, AUTOMATED, COVERED,
                ("AZ-ALERT-06",), ""),
    "6.1.2.7": ("Alert on creating or updating a SQL server firewall rule", L1, AUTOMATED,
                COVERED, ("AZ-ALERT-07",), ""),
    "6.1.2.8": ("Alert on deleting a SQL server firewall rule", L1, AUTOMATED, COVERED,
                ("AZ-ALERT-08",), ""),
    "6.1.2.9": ("Alert on creating or updating a public IP address", L1, AUTOMATED, COVERED,
                ("AZ-ALERT-09",), ""),
    "6.1.2.10": ("Alert on deleting a public IP address", L1, AUTOMATED, COVERED,
                 ("AZ-ALERT-10",), ""),
    "6.1.2.11": ("Alert on Service Health events", L1, AUTOMATED, COVERED, ("AZ-ALERT-11",),
                 ""),
    "6.1.3.1": ("Application Insights is in use", L2, AUTOMATED, COVERED, ("AZ-MON-07",), ""),
    "6.1.4": ("Every resource that can emit resource logs does", L1, MANUAL, DECLINED, (),
              "deciding it reads one diagnostic setting per resource, of every type in the "
              "estate: thousands of calls for a large one. The decided subsets are Key Vault "
              "(6.1.1.4) and Databricks (2.1.7)"),
    "6.1.5": ("Production resources are not on SKUs without an SLA", L2, MANUAL, PROCESS, (),
              "which resources are production is the operator's call"),

    # ══ 6 Resource locks ═══════════════════════════════════════════════════════
    "6.2": ("Mission-critical resources are locked", L2, MANUAL, PROCESS, (),
            "which resources are mission-critical is the operator's call; storage accounts, "
            "which the benchmark names, are decided at 9.3.9"),

    # ══ 7 Networking ═══════════════════════════════════════════════════════════
    "7.1": ("No NSG admits RDP from the internet", L1, AUTOMATED, COVERED, ("AZ-NSG-02",), ""),
    "7.2": ("No NSG admits SSH from the internet", L1, AUTOMATED, COVERED, ("AZ-NSG-01",), ""),
    "7.3": ("No NSG admits UDP from the internet", L1, AUTOMATED, COVERED, ("AZ-NSG-03",), ""),
    "7.4": ("No NSG admits HTTP or HTTPS from the internet", L1, AUTOMATED, COVERED,
            ("AZ-NSG-04",), ""),
    "7.5": ("NSG flow logs kept at least 90 days", L2, AUTOMATED, COVERED, ("AZ-NET-01",), ""),
    "7.6": ("Network Watcher in every region with a virtual network", L2, AUTOMATED, COVERED,
            ("AZ-NET-02",), ""),
    "7.7": ("Public IP addresses reviewed on a schedule", L1, MANUAL, PROCESS, (),
            "a review cadence"),
    "7.8": ("Virtual network flow logs kept at least 90 days", L2, AUTOMATED, COVERED,
            ("AZ-NET-03",), ""),
    "7.9": ("Point-to-site VPN accepts Entra ID authentication only", L2, AUTOMATED, COVERED,
            ("AZ-NET-04",), ""),
    "7.10": ("Application gateways run a web application firewall", L2, AUTOMATED, COVERED,
             ("AZ-AGW-01",), ""),
    "7.11": ("Every subnet carries a network security group", L1, AUTOMATED, COVERED,
             ("AZ-NET-05",), ""),
    "7.12": ("Application gateways negotiate TLS 1.2 or later only", L1, AUTOMATED, COVERED,
             ("AZ-AGW-02",), ""),
    "7.13": ("Application gateways serve HTTP/2", L1, AUTOMATED, COVERED, ("AZ-AGW-03",), ""),
    "7.14": ("WAF policies inspect request bodies", L2, AUTOMATED, COVERED, ("AZ-WAF-01",), ""),
    "7.15": ("WAF policies run bot protection", L2, AUTOMATED, COVERED, ("AZ-WAF-02",), ""),
    "7.16": ("PaaS resources sit inside a network security perimeter", L2, MANUAL, PROCESS,
             (), "which resources belong in a perimeter is an architecture decision"),

    # ══ 8.1 Microsoft Defender for Cloud ═══════════════════════════════════════
    "8.1.1.1": ("Defender CSPM plan on", L2, AUTOMATED, COVERED, ("AZ-DEF-01",), ""),
    "8.1.2.1": ("Defender for APIs on", L2, AUTOMATED, COVERED, ("AZ-DEF-02",), ""),
    "8.1.3.1": ("Defender for Servers on", L2, AUTOMATED, COVERED, ("AZ-DEF-03",), ""),
    "8.1.3.2": ("Vulnerability assessment for machines on", L2, MANUAL, COVERED,
                ("AZ-DEF-04",), ""),
    "8.1.3.3": ("Endpoint protection integration on", L2, AUTOMATED, COVERED, ("AZ-DEF-05",),
                ""),
    "8.1.3.4": ("Agentless machine scanning on", L2, MANUAL, COVERED, ("AZ-DEF-06",), ""),
    "8.1.3.5": ("File integrity monitoring on", L2, MANUAL, COVERED, ("AZ-DEF-07",), ""),
    "8.1.4.1": ("Defender for Containers on", L2, AUTOMATED, COVERED, ("AZ-DEF-08",), ""),
    "8.1.5.1": ("Defender for Storage on", L2, AUTOMATED, COVERED, ("AZ-DEF-09",), ""),
    "8.1.5.2": ("Storage threat alerts are watched", L2, MANUAL, PROCESS, (),
                "whether somebody acts on the alerts"),
    "8.1.6.1": ("Defender for App Service on", L2, AUTOMATED, COVERED, ("AZ-DEF-10",), ""),
    "8.1.7.1": ("Defender for Azure Cosmos DB on", L2, AUTOMATED, COVERED, ("AZ-DEF-11",), ""),
    "8.1.7.2": ("Defender for open-source relational databases on", L2, AUTOMATED, COVERED,
                ("AZ-DEF-12",), ""),
    "8.1.7.3": ("Defender for Azure SQL on", L2, AUTOMATED, COVERED, ("AZ-DEF-13",), ""),
    "8.1.7.4": ("Defender for SQL servers on machines on", L2, AUTOMATED, COVERED,
                ("AZ-DEF-14",), ""),
    "8.1.8.1": ("Defender for Key Vault on", L2, AUTOMATED, COVERED, ("AZ-DEF-15",), ""),
    "8.1.9.1": ("Defender for Resource Manager on", L2, AUTOMATED, COVERED, ("AZ-DEF-16",), ""),
    "8.1.10": ("Defender finds no machine missing system updates", L1, AUTOMATED, COVERED,
               ("AZ-DEF-17",), ""),
    "8.1.11": ("The Microsoft cloud security benchmark's policies are not disabled", L1,
               MANUAL, COVERED, ("AZ-DEF-18",), ""),
    "8.1.12": ("Security alerts are emailed to subscription owners", L1, AUTOMATED, COVERED,
               ("AZ-DEF-19",), ""),
    "8.1.13": ("A security contact email is configured", L1, AUTOMATED, COVERED,
               ("AZ-DEF-20",), ""),
    "8.1.14": ("Alert notifications are on, from high severity down", L1, AUTOMATED, COVERED,
               ("AZ-DEF-21",), ""),
    "8.1.15": ("Attack-path notifications are on", L1, AUTOMATED, COVERED, ("AZ-DEF-22",), ""),
    "8.1.16": ("Defender External Attack Surface Management is in use", L2, MANUAL, COVERED,
               ("AZ-DEF-23",), ""),

    # ══ 8.2 Microsoft Defender for IoT ═════════════════════════════════════════
    "8.2.1": ("Defender for IoT covers every IoT hub", L2, MANUAL, COVERED, ("AZ-IOT-01",), ""),

    # ══ 8.3 Key Vault ══════════════════════════════════════════════════════════
    "8.3.1": ("Keys in RBAC vaults expire", L1, AUTOMATED, COVERED, ("AZ-KV-04",), ""),
    "8.3.2": ("Keys in access-policy vaults expire", L1, AUTOMATED, COVERED, ("AZ-KV-05",), ""),
    "8.3.3": ("Secrets in RBAC vaults expire", L1, AUTOMATED, COVERED, ("AZ-KV-06",), ""),
    "8.3.4": ("Secrets in access-policy vaults expire", L1, AUTOMATED, COVERED, ("AZ-KV-07",),
              ""),
    "8.3.5": ("Vaults are recoverable (purge protection on)", L1, AUTOMATED, COVERED,
              ("AZ-KV-01",), ""),
    "8.3.6": ("Vaults use the Azure RBAC permission model", L2, AUTOMATED, COVERED,
              ("AZ-KV-02",), ""),
    "8.3.7": ("Vault public network access disabled", L1, AUTOMATED, COVERED, ("AZ-KV-08",),
              ""),
    "8.3.8": ("Vaults reached through a private endpoint", L2, AUTOMATED, COVERED,
              ("AZ-KV-09",), ""),
    "8.3.9": ("Keys rotate automatically", L2, AUTOMATED, BLOCKED, (), "KV_ROTATION"),
    "8.3.10": ("Managed HSM used where the keys require it", L2, MANUAL, PROCESS, (),
               "which keys need a dedicated HSM is a compliance decision"),
    "8.3.11": ("Certificates valid for at most twelve months", L1, AUTOMATED, BLOCKED, (),
               "KV_DATA_PLANE"),

    # ══ 8.4 Azure Bastion, 8.5 DDoS ════════════════════════════════════════════
    "8.4.1": ("An Azure Bastion host serves each subscription with VMs", L2, AUTOMATED,
              COVERED, ("AZ-NET-06",), ""),
    "8.5": ("Virtual networks have DDoS Network Protection", L2, AUTOMATED, COVERED,
            ("AZ-NET-07",), ""),

    # ══ 9.1 Azure Files ════════════════════════════════════════════════════════
    "9.1.1": ("File share soft delete on", L1, AUTOMATED, COVERED, ("AZ-STG-08",), ""),
    "9.1.2": ("File shares accept SMB 3.1.1 or later only", L1, AUTOMATED, COVERED,
              ("AZ-STG-09",), ""),
    "9.1.3": ("SMB channel encryption is AES-256-GCM or stronger only", L1, AUTOMATED,
              COVERED, ("AZ-STG-10",), ""),

    # ══ 9.2 Blob storage ═══════════════════════════════════════════════════════
    "9.2.1": ("Blob soft delete on", L1, AUTOMATED, COVERED, ("AZ-STG-11",), ""),
    "9.2.2": ("Container soft delete on", L1, AUTOMATED, COVERED, ("AZ-STG-12",), ""),
    "9.2.3": ("Blob versioning on", L2, AUTOMATED, COVERED, ("AZ-STG-13",), ""),

    # ══ 9.3 Storage accounts ═══════════════════════════════════════════════════
    "9.3.1.1": ("Access-key expiration policy set", L1, AUTOMATED, COVERED, ("AZ-STG-14",), ""),
    "9.3.1.2": ("Access keys regenerated within 90 days", L1, AUTOMATED, COVERED,
                ("AZ-STG-15",), ""),
    "9.3.1.3": ("Shared Key authorization disabled", L1, AUTOMATED, COVERED, ("AZ-STG-04",),
                ""),
    "9.3.2.1": ("Accounts reached through a private endpoint", L2, AUTOMATED, COVERED,
                ("AZ-STG-16",), ""),
    "9.3.2.2": ("Account public network access disabled", L1, AUTOMATED, COVERED,
                ("AZ-STG-07",), ""),
    "9.3.2.3": ("Account firewall denies by default", L1, AUTOMATED, NARROWED, ("AZ-STG-05",),
                "an account whose public network access is disabled passes too: its "
                "firewall's default action then admits nothing"),
    "9.3.3.1": ("The portal defaults to Entra authorization for data", L1, AUTOMATED, COVERED,
                ("AZ-STG-17",), ""),
    "9.3.4": ("Secure transfer required", L1, AUTOMATED, COVERED, ("AZ-STG-02",), ""),
    "9.3.5": ("Trusted Microsoft services may pass the firewall", L2, AUTOMATED, COVERED,
              ("AZ-STG-18",), ""),
    "9.3.6": ("Minimum TLS version 1.2", L1, AUTOMATED, COVERED, ("AZ-STG-03",), ""),
    "9.3.7": ("Cross-tenant replication disabled", L1, AUTOMATED, COVERED, ("AZ-STG-19",), ""),
    "9.3.8": ("Anonymous blob access disallowed on the account", L1, AUTOMATED, COVERED,
              ("AZ-STG-01",), ""),
    "9.3.9": ("Storage accounts carry a delete lock", L1, MANUAL, COVERED, ("AZ-STG-20",), ""),
    "9.3.10": ("Read-only locks considered for storage accounts", L2, MANUAL, PROCESS, (),
               "the benchmark asks that they be considered, which is a judgement"),
    "9.3.11": ("Critical storage accounts are geo-redundant", L2, AUTOMATED, NARROWED,
               ("AZ-STG-21",),
               "decides it for accounts tagged as holding classified data (the tag "
               "vocabulary AZ-PATH-08 uses); which other accounts are critical is the "
               "operator's call"),
}


def _sort_key(number: str) -> Tuple[int, ...]:
    return tuple(int(p) for p in number.split("."))


def recommendations() -> list:
    """Every recommendation number, in benchmark order."""
    return sorted(RECOMMENDATIONS, key=_sort_key)


def checks_for(number: str) -> Tuple[str, ...]:
    return RECOMMENDATIONS[number][4]


def verdict_for(number: str) -> str:
    return RECOMMENDATIONS[number][3]


def homes() -> Dict[str, str]:
    """check id -> the recommendation it owns (and cites as ``CIS-AZURE``)."""
    out: Dict[str, str] = {}
    for number in recommendations():
        _label, _lvl, _st, verdict, checks, _note = RECOMMENDATIONS[number]
        if verdict in OWNING:
            for cid in checks:
                out.setdefault(cid, number)
    return out


def counts() -> Dict[str, int]:
    out = {v: 0 for v in VERDICTS}
    for row in RECOMMENDATIONS.values():
        out[row[3]] += 1
    return out
