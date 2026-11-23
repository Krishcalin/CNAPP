#!/usr/bin/env python3
"""gcp_cis_map.py — the CIS Google Cloud Platform Foundation Benchmark mapping, as DATA
(Phase 2, GCP, of docs/MULTICLOUD_ROADMAP.md; roadmap §8).

All 93 recommendations of the edition this file pins, and what MonitorCloud does about each.
`scripts/cis_gcp_benchmark.py` renders it into `docs/CIS_GCP_BENCHMARK.md`;
`tests/test_gcp_cis_map.py` holds the mapping and the checks together.

THE EDITION, AND WHY IT IS 5.0.0. CIS published v5.0.0 in May 2026 (CIS's own June 2026
release note announces it). Its numbering is held here because two independent public
mirrors agree on all 93 numbers, titles and levels: Prowler's
``prowler/compliance/gcp/cis_5.0_gcp.json`` (which also carries the benchmark's own
Automated/Manual status) and Tenable's ``CIS_Google_Cloud_Platform_Foundation_v5.0.0``
audit files (54 Level 1 and 39 Level 2 items, matching Prowler exactly). v5.0.0 added a
"Google Organization Resources" subsection (1.1.x) that moved every IAM item down by one,
and five new items (2.2, 3.8, 3.9, 6.6, 6.9); the ``RENUMBERED`` table records the
v4.0.0 -> v5.0.0 moves so an older citation can be read. Google's Security Health Analytics
has published no CIS column past "3.0" (whose numbering equals v4.0.0), so SHA detector
names are recorded against the v4 numbers they were published with, then projected.

ON THE SOURCE DOCUMENT. As for the other CIS mappings, the benchmark is not redistributed:
what is recorded is the recommendation NUMBER, and every label below is this project's own
description of the Google Cloud behaviour, not the benchmark's title.

Pure: no I/O. Imports nothing from the check modules, which cite it.
"""
from __future__ import annotations

from typing import Dict, Tuple

FRAMEWORK = "CIS-GCP"
VERSION = "5.0.0"
SOURCE = ("prowler/compliance/gcp/cis_5.0_gcp.json (github.com/prowler-cloud/prowler) and "
          "Tenable's CIS_Google_Cloud_Platform_Foundation_v5.0.0 L1/L2 audit files, which "
          "agree on every number, title and level")

L1, L2 = "Level 1", "Level 2"
AUTOMATED, MANUAL = "Automated", "Manual"

COVERED = "covered"       # a check decides it and can FAIL on it
NARROWED = "narrowed"     # a check decides a defensible subset; the note says what is left out
BLOCKED = "blocked"       # decidable only through something MonitorCloud does not hold today
PROCESS = "process"       # a review cadence or a judgement no read can settle
DECLINED = "declined"     # deliberately not built, for the reason given
VERDICTS = (COVERED, NARROWED, BLOCKED, PROCESS, DECLINED)
OWNING = (COVERED, NARROWED)

#: What each BLOCKED row waits on, and what would lift it.
BLOCKERS: Dict[str, str] = {
    "WORKSPACE_ADMIN_API": (
        "Cloud Identity / Google Workspace settings (super-admin accounts, 2-Step "
        "Verification and security-key enforcement, data sharing with Google Cloud) are "
        "not in Cloud Asset Inventory or any Google Cloud API; they need the Admin SDK "
        "Directory and Reports APIs, a separate consent and a separate egress host"),
    "ACCESS_TRANSPARENCY_API": (
        "Access Transparency is an organization setting read only through its own API "
        "(not CAI); a direct read behind the GCP read allowlist, like the Azure ARM reads"),
    "VPC_SC_ACCESS_POLICY": (
        "VPC Service Controls perimeters are the ACCESS_POLICY content type of Cloud Asset "
        "Inventory, which this slice does not collect yet (roadmap §6.2, exposure oracle)"),
    "SQL_DATA_PLANE": (
        "a MySQL root user's password is database state, readable only by connecting to "
        "the instance, which is data access the charter routes to an opt-in role"),
    "DLP_CLASSIFICATION": (
        "whether BigQuery data is classified is answered by Sensitive Data Protection "
        "profiles, the bought DSPM signal of roadmap §6.2"),
    "FORWARDING_RULE_TARGETS": (
        "Private Service Connect endpoints for Google APIs are forwarding rules whose "
        "target is the all-apis bundle; the forwarding_rules family is collected but the "
        "check that reads the target is not built yet"),
}

#: section -> (what it covers, how many recommendations it holds directly)
SECTIONS: Tuple[Tuple[str, str, int], ...] = (
    ("1.1", "Google organization resources", 4),
    ("1", "Identity and Access Management", 17),
    ("2", "Logging and Monitoring", 17),
    ("3", "Networking", 12),
    ("4", "Virtual Machines", 12),
    ("5", "Storage", 2),
    ("6.1", "Cloud SQL: MySQL", 3),
    ("6.2", "Cloud SQL: PostgreSQL", 8),
    ("6.3", "Cloud SQL: SQL Server", 7),
    ("6", "Cloud SQL: every engine", 6),
    ("7", "BigQuery", 4),
    ("8", "Dataproc", 1),
)

#: v4.0.0 number -> v5.0.0 number, for every recommendation that moved.
RENUMBERED: Dict[str, str] = {
    **{f"1.{i}": f"1.{i + 1}" for i in range(1, 18)},
    **{f"2.{i}": f"2.{i + 1}" for i in range(2, 17)},
    "3.8": "3.10", "3.9": "3.11", "3.10": "3.12",
    "6.6": "6.7", "6.7": "6.8",
}
NEW_IN_5 = ("1.1.1", "1.1.2", "1.1.3", "1.1.4", "2.2", "3.8", "3.9", "6.6", "6.9")

_R = Tuple[str, str, str, str, Tuple[str, ...], str]

#: number -> (label, level, status, verdict, checks, note). For a BLOCKED row the note is
#: the ``BLOCKERS`` key it waits on.
RECOMMENDATIONS: Dict[str, _R] = {
    # ══ 1.1 Google organization resources ══════════════════════════════════════
    "1.1.1": ("Super-admin address is a shared mailbox, not one person's", L1, MANUAL,
              BLOCKED, (), "WORKSPACE_ADMIN_API"),
    # Decided where the connection opts into the Workspace directory read (engine/gcp_reads):
    # a super administrator who also holds a Cloud administrative role on the hierarchy.
    "1.1.2": ("Super-admin account is not used for Google Cloud administration", L1, MANUAL,
              COVERED, ("GCP-GOV-03",), ""),
    "1.1.3": ("Folders structured by environment and sensitivity", L2, MANUAL, PROCESS, (),
              "how an organization arranges its folders is a design judgement; the "
              "hierarchy is read (snapshot ancestors) but no read can say it is right"),
    "1.1.4": ("Organization policies set centrally for the constraints that matter", L2,
              MANUAL, NARROWED,
              ("GCP-ORG-01", "GCP-ORG-03", "GCP-ORG-05", "GCP-ORG-06", "GCP-ORG-07",
               "GCP-ORG-08", "GCP-ORG-09", "GCP-ORG-14"),
              "decided for Google's secure-by-default constraints and the ones the other "
              "checks lean on; which further constraints count as central is the operator's"),
    # ══ 1 Identity and Access Management ═══════════════════════════════════════
    "1.2": ("IAM members are corporate identities, not consumer accounts", L1, MANUAL,
            COVERED, ("GCP-IAM-04",), ""),
    # Decided from the Workspace directory's isEnrolledIn2Sv per organizational unit, where
    # the connection opts into that read; without it the check says what would make it run.
    "1.3": ("Multi-factor authentication enforced for every human account", L1, MANUAL,
            COVERED, ("GCP-GOV-02",), ""),
    "1.4": ("Security-key enforcement for administrator accounts", L2, MANUAL, BLOCKED, (),
            "WORKSPACE_ADMIN_API"),
    "1.5": ("Service accounts carry only Google-managed keys", L1, AUTOMATED, COVERED,
            ("GCP-IAM-07",), ""),
    "1.6": ("No service account holds an administrative role", L1, AUTOMATED, COVERED,
            ("GCP-IAM-02",), ""),
    "1.7": ("No user holds Service Account User or Token Creator at the project level", L1,
            AUTOMATED, COVERED, ("GCP-IAM-03",), ""),
    "1.8": ("User-managed service account keys rotated within 90 days", L1, AUTOMATED,
            COVERED, ("GCP-IAM-08",), ""),
    "1.9": ("Service-account administration and use held by different principals", L2,
            AUTOMATED, COVERED, ("GCP-IAM-05",), ""),
    "1.10": ("Cloud KMS keys are not public", L1, AUTOMATED, COVERED, ("GCP-KMS-02",), ""),
    "1.11": ("Cloud KMS keys rotate within 90 days", L1, AUTOMATED, COVERED, ("GCP-KMS-01",), ""),
    "1.12": ("KMS administration and key use held by different principals", L2, AUTOMATED,
             COVERED, ("GCP-IAM-06",), ""),
    "1.13": ("API keys exist only where an API requires one", L2, AUTOMATED, COVERED,
             ("GCP-IAM-11",), ""),
    "1.14": ("API keys restricted to the hosts and applications that use them", L2, MANUAL,
             COVERED, ("GCP-IAM-12",), ""),
    "1.15": ("API keys restricted to the APIs the application needs", L2, AUTOMATED, COVERED,
             ("GCP-IAM-12",), "the same check decides 1.14 and 1.15: a key passes only "
                              "with both an application and an API restriction"),
    "1.16": ("API keys rotated within 90 days", L2, AUTOMATED, COVERED, ("GCP-IAM-13",), ""),
    "1.17": ("Essential Contacts configured for the organization", L1, AUTOMATED, NARROWED,
             ("GCP-IAM-14",), "decided per project for the SECURITY category, counting a "
                              "contact set at the organization or folder above it"),
    "1.18": ("No secret in a Cloud Function's environment variables", L1, MANUAL,
            NARROWED, ("GCP-FN-06",), "decided by shape: an environment variable whose name says secret, key, token or password and whose value is a literal rather than a Secret Manager reference; whether the literal is a secret is the reviewer's call"),
    # ══ 2 Logging and Monitoring ═══════════════════════════════════════════════
    "2.1": ("Data Access audit logs on for every service, nobody exempted", L1, AUTOMATED,
            COVERED, ("GCP-LOG-01",), ""),
    "2.2": ("Workspace / Cloud Identity data sharing with Google Cloud for admin audit logs",
            L1, MANUAL, BLOCKED, (), "WORKSPACE_ADMIN_API"),
    "2.3": ("A sink exports every log entry", L1, AUTOMATED, COVERED, ("GCP-LOG-02",), ""),
    "2.4": ("Buckets that receive log exports carry a locked retention policy", L2, AUTOMATED,
            NARROWED, ("GCP-STG-07",), "judged on every bucket's retention lock; joining "
                                       "buckets to the sinks that write to them is a later "
                                       "slice"),
    "2.5": ("Metric and alert on project ownership changes", L1, AUTOMATED, COVERED,
            ("GCP-LOG-04",), ""),
    "2.6": ("Metric and alert on audit configuration changes", L1, AUTOMATED, COVERED,
            ("GCP-LOG-05",), ""),
    "2.7": ("Metric and alert on custom role changes", L1, AUTOMATED, COVERED,
            ("GCP-LOG-06",), ""),
    "2.8": ("Metric and alert on VPC firewall rule changes", L2, AUTOMATED, COVERED,
            ("GCP-LOG-07",), ""),
    "2.9": ("Metric and alert on VPC route changes", L2, AUTOMATED, COVERED,
            ("GCP-LOG-08",), ""),
    "2.10": ("Metric and alert on VPC network changes", L2, AUTOMATED, COVERED,
             ("GCP-LOG-09",), ""),
    "2.11": ("Metric and alert on Cloud Storage IAM changes", L2, AUTOMATED, COVERED,
             ("GCP-LOG-10",), ""),
    "2.12": ("Metric and alert on Cloud SQL configuration changes", L2, AUTOMATED, COVERED,
             ("GCP-LOG-11",), ""),
    "2.13": ("Cloud DNS query logging on every VPC network", L1, AUTOMATED, COVERED,
             ("GCP-NET-12",), ""),
    "2.14": ("Cloud Asset Inventory API enabled", L1, AUTOMATED, COVERED, ("GCP-LOG-12",), ""),
    "2.15": ("Access Transparency enabled", L2, MANUAL, BLOCKED, (), "ACCESS_TRANSPARENCY_API"),
    # Decided from the project's Access Approval settings, a declared read (engine/gcp_reads)
    # under accessapproval.settings.get; a refused read is a WARN, never a pass.
    "2.16": ("Access Approval enabled", L2, MANUAL, COVERED, ("GCP-GOV-01",), ""),
    "2.17": ("Request logging on HTTP(S) load balancer backends", L2, AUTOMATED,
            COVERED, ("GCP-NET-34",), ""),
    # ══ 3 Networking ═══════════════════════════════════════════════════════════
    "3.1": ("No default network in the project", L2, AUTOMATED, COVERED, ("GCP-NET-01",), ""),
    "3.2": ("No legacy network", L1, AUTOMATED, COVERED, ("GCP-NET-02",), ""),
    "3.3": ("DNSSEC on for public Cloud DNS zones", L1, AUTOMATED, COVERED, ("GCP-NET-10",), ""),
    "3.4": ("No RSASHA1 key-signing key", L1, AUTOMATED, COVERED, ("GCP-NET-11",), ""),
    "3.5": ("No RSASHA1 zone-signing key", L1, AUTOMATED, COVERED, ("GCP-NET-11",),
            "the same check reads both key specs"),
    "3.6": ("SSH not reachable from the internet", L2, AUTOMATED, COVERED, ("GCP-NET-03",), ""),
    "3.7": ("RDP not reachable from the internet", L2, AUTOMATED, COVERED, ("GCP-NET-04",), ""),
    "3.8": ("VPC Service Controls perimeters around supported services", L2, MANUAL, BLOCKED,
            (), "VPC_SC_ACCESS_POLICY"),
    "3.9": ("Private Service Connect used to reach Google APIs", L2, MANUAL, BLOCKED, (),
            "FORWARDING_RULE_TARGETS"),
    "3.10": ("VPC Flow Logs on every subnet", L2, AUTOMATED, COVERED, ("GCP-NET-08",), ""),
    "3.11": ("No HTTPS or SSL proxy with a weak SSL policy", L1, MANUAL,
            COVERED, ("GCP-NET-13", "GCP-NET-14", "GCP-NET-36",), ""),
    "3.12": ("Identity-Aware Proxy fronts backends so only Google's ranges reach them", L2, MANUAL,
            NARROWED, ("GCP-NET-35",), "decided as IAP being enabled on every external HTTP(S) backend service; that the backends' firewall rules admit only Google's IAP range (35.235.240.0/20) is the exposure engine's question"),
    # ══ 4 Virtual Machines ═════════════════════════════════════════════════════
    "4.1": ("Instances do not run as the default service account", L1, AUTOMATED, COVERED,
            ("GCP-VM-01",), ""),
    "4.2": ("No default service account with the cloud-platform scope", L1, AUTOMATED,
            COVERED, ("GCP-VM-02",), ""),
    "4.3": ("Project-wide SSH keys blocked on instances", L1, AUTOMATED, COVERED,
            ("GCP-VM-03",), ""),
    "4.4": ("OS Login enabled for the project", L1, AUTOMATED, COVERED, ("GCP-VM-04",), ""),
    "4.5": ("Serial console access off", L1, AUTOMATED, COVERED, ("GCP-VM-05",), ""),
    "4.6": ("IP forwarding off", L1, AUTOMATED, COVERED, ("GCP-VM-06",), ""),
    "4.7": ("Disks of critical VMs encrypted with customer keys", L2, AUTOMATED, NARROWED,
            ("GCP-VM-09",), "a customer-managed or customer-supplied key is accepted; "
                            "which VMs are critical is the operator's call"),
    "4.8": ("Shielded VM on", L2, AUTOMATED, COVERED, ("GCP-VM-07",), ""),
    "4.9": ("No public IP address on instances", L2, AUTOMATED, COVERED, ("GCP-VM-08",), ""),
    "4.10": ("App Engine enforces HTTPS", L2, MANUAL,
            COVERED, ("GCP-GAE-02",), ""),
    "4.11": ("Confidential Computing on", L2, AUTOMATED, COVERED, ("GCP-VM-10",), ""),
    # Decided from VM Manager's OS inventory (an AVAILABLE_PACKAGE item is an update not
    # installed). The recommendation reads "OS updates"; the inventory does not separate
    # security updates from the rest, so every pending package counts.
    "4.12": ("Latest OS updates installed", L2, MANUAL, COVERED, ("GCP-VULN-03",), ""),
    # ══ 5 Storage ══════════════════════════════════════════════════════════════
    "5.1": ("Buckets are not public", L1, AUTOMATED, COVERED, ("GCP-STG-01",), ""),
    "5.2": ("Uniform bucket-level access on", L2, AUTOMATED, COVERED, ("GCP-STG-02",), ""),
    # ══ 6 Cloud SQL ════════════════════════════════════════════════════════════
    "6.1.1": ("MySQL root user cannot connect without a password", L1, MANUAL, BLOCKED, (),
              "SQL_DATA_PLANE"),
    "6.1.2": ("MySQL skip_show_database on", L1, AUTOMATED, COVERED, ("GCP-SQL-10",), ""),
    "6.1.3": ("MySQL local_infile off", L1, AUTOMATED, COVERED, ("GCP-SQL-11",), ""),
    "6.2.1": ("PostgreSQL log_error_verbosity DEFAULT or stricter", L2, AUTOMATED,
            COVERED, ("GCP-SQL-25",), ""),
    "6.2.2": ("PostgreSQL log_connections on", L1, AUTOMATED, COVERED, ("GCP-SQL-12",), ""),
    "6.2.3": ("PostgreSQL log_disconnections on", L1, AUTOMATED, COVERED, ("GCP-SQL-13",), ""),
    "6.2.4": ("PostgreSQL log_statement set appropriately", L2, AUTOMATED,
            COVERED, ("GCP-SQL-26",), ""),
    "6.2.5": ("PostgreSQL log_min_messages at warning or more verbose", L1, AUTOMATED, COVERED,
              ("GCP-SQL-14",), ""),
    "6.2.6": ("PostgreSQL log_min_error_statement at error or stricter", L1, AUTOMATED, COVERED,
              ("GCP-SQL-15",), ""),
    "6.2.7": ("PostgreSQL log_min_duration_statement disabled (-1)", L1, AUTOMATED, COVERED,
              ("GCP-SQL-16",), ""),
    "6.2.8": ("PostgreSQL cloudsql.enable_pgaudit on", L1, AUTOMATED, COVERED, ("GCP-SQL-17",), ""),
    "6.3.1": ("SQL Server external scripts enabled off", L1, AUTOMATED, COVERED, ("GCP-SQL-18",), ""),
    "6.3.2": ("SQL Server cross db ownership chaining off", L1, AUTOMATED, COVERED,
              ("GCP-SQL-19",), ""),
    "6.3.3": ("SQL Server user connections set to a non-limiting value", L1, AUTOMATED, COVERED,
              ("GCP-SQL-20",), ""),
    "6.3.4": ("SQL Server user options not configured", L1, AUTOMATED, COVERED, ("GCP-SQL-21",), ""),
    "6.3.5": ("SQL Server remote access off", L1, AUTOMATED, COVERED, ("GCP-SQL-22",), ""),
    "6.3.6": ("SQL Server trace flag 3625 on", L1, AUTOMATED, COVERED, ("GCP-SQL-23",), ""),
    "6.3.7": ("SQL Server contained database authentication off", L1, AUTOMATED, COVERED,
              ("GCP-SQL-24",), ""),
    "6.4": ("Cloud SQL requires encrypted connections", L1, AUTOMATED, COVERED, ("GCP-SQL-03",), ""),
    "6.5": ("No Cloud SQL authorized network covering the internet", L1, AUTOMATED, COVERED,
            ("GCP-SQL-02",), ""),
    "6.6": ("Cloud SQL IAM database authentication on", L1, MANUAL,
            COVERED, ("GCP-SQL-36",), ""),
    "6.7": ("No public IP on Cloud SQL instances", L2, AUTOMATED, COVERED, ("GCP-SQL-01",), ""),
    "6.8": ("Automated backups on", L1, AUTOMATED, COVERED, ("GCP-SQL-04",), ""),
    "6.9": ("Deletion protection on", L1, MANUAL, COVERED, ("GCP-SQL-06",), ""),
    # ══ 7 BigQuery ═════════════════════════════════════════════════════════════
    "7.1": ("BigQuery datasets are not public", L1, AUTOMATED, COVERED, ("GCP-BQ-01",), ""),
    "7.2": ("BigQuery tables encrypted with a customer-managed key", L2, AUTOMATED, COVERED,
            ("GCP-BQ-03",), ""),
    "7.3": ("BigQuery datasets carry a default customer-managed key", L2, AUTOMATED, COVERED,
            ("GCP-BQ-02",), ""),
    "7.4": ("All BigQuery data classified", L2, MANUAL, BLOCKED, (), "DLP_CLASSIFICATION"),
    # ══ 8 Dataproc ═════════════════════════════════════════════════════════════
    "8.1": ("Dataproc clusters encrypted with a customer-managed key", L2, AUTOMATED, COVERED,
            ("GCP-DATAPROC-01",), ""),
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
    """check id -> the recommendation it owns (and cites as ``CIS-GCP``). A check named by
    two recommendations cites the first in benchmark order; the second's note says so."""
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
