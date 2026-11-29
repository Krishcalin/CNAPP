#!/usr/bin/env python3
"""cnapp_iac_rulemap.py — Checkov and KICS rule ids -> MonitorCloud check ids (P1.3).

The customer-side scan runner (P1.1) may run Checkov or KICS for IaC breadth. Their SARIF
names rules by the engine's own id (``CKV_AZURE_59``; KICS a query UUID). This table says
which of those decide the SAME control as a MonitorCloud check, so a result from either
engine is filed under the control id the live scan and ``aws_offline_scanner`` use, and
the same misconfiguration found by two engines converges on one row
(``aws_ingest.parse_sarif`` reads it). The scanner's own SARIF lists, per rule, the engine
ids that mean the same thing (``equivalents``).

WHAT COUNTS AS THE SAME CONTROL. An entry is here only when the engine rule firing implies
the MonitorCloud control fails: same resource type, same setting, same direction. An engine
rule that is NARROWER (fires on a subset: port 80 where the control is 80 or 443, one of the
two azurerm attribute names) is kept, with the caveat recorded. One that is BROADER, or
that decides half of a conjunction MonitorCloud judges whole, is left out, because filing its
result under the MonitorCloud id would report a control as failing that has not failed.
Left out on that ground: KICS 17f75827 (public storage also fires on network rules),
CKV_AZURE_115 / KICS 599318f2 (private cluster only, ignoring authorized ranges, so a
public cluster restricted to ranges fails them and passes AZ-AKS-02), CKV_AZURE_6 on ARM
(does not exempt a private cluster), CKV_AZURE_236 and CKV_AZURE_134 (each half of
AZ-AI-01, which is keys AND every network), CKV_AZURE_218 (rejects TLS 1.2 predefined
policies AZ-AGW-02 accepts), KICS 6ccb85d7 (requires a private endpoint as well as
private nodes), and KICS bc280331 (its query fires on the cloud-platform scope whatever
the service account, while GCP-VM-02 is the default account with that scope and GCP-VM-39
any other account: a hit does not say which of the two failed. Read in the query's
``query.rego`` on 2026-11-29; it was mapped to GCP-VM-02 while that check covered every
account).

HOW EACH ID WAS VERIFIED (2026-11-11), read off the published catalogues rather than from
memory: Checkov ids from its policy index (checkov.io, "5.Policy Index" pages for
terraform, arm, kubernetes and dockerfile), with the check source in the bridgecrewio/checkov
repository read for the attribute and direction; KICS ids from docs.kics.io's query
catalogue and each query's ``metadata.json`` (``id``, ``queryName``) and ``query.rego`` in
the Checkmarx/kics repository (assets/queries/<platform>/<provider>/<query>/). An id that
could not be confirmed is not here. The addresses are recorded without a scheme on
purpose: they are citations, and this module never fetches anything.

Pure data and two lookups. No I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple

VERIFIED_ON = "2026-11-11"
CHECKOV_INDEX = "checkov.io/5.Policy%20Index/{terraform,arm,kubernetes,dockerfile}.html"
KICS_CATALOGUE = ("docs.kics.io/latest/queries/ and Checkmarx/kics "
                  "assets/queries/<platform>/<provider>/<query>/metadata.json")

TF, ARM, K8S, DOCKER = "terraform", "arm", "kubernetes", "dockerfile"


@dataclass(frozen=True)
class EngineRule:
    engine: str                    # checkov | kics
    rule_id: str
    controls: Tuple[str, ...]      # the MonitorCloud check ids it decides
    formats: Tuple[str, ...]
    name: str = ""                 # the engine's own name (KICS queryName)
    caveat: str = ""


def _ck(rule_id, controls, formats, caveat=""):
    return EngineRule("checkov", rule_id, tuple(controls), tuple(formats), "", caveat)


def _kx(uuid, controls, formats, name, caveat=""):
    return EngineRule("kics", uuid, tuple(controls), tuple(formats), name, caveat)


RULES: Tuple[EngineRule, ...] = (
    # ── Azure: storage ───────────────────────────────────────────────────────
    _ck("CKV_AZURE_190", ["AZ-STG-01"], [TF]),
    _ck("CKV2_AZURE_47", ["AZ-STG-01"], [TF]),
    _ck("CKV_AZURE_3", ["AZ-STG-02"], [TF, ARM],
        "Terraform: reads only enable_https_traffic_only (the azurerm 3.x name)"),
    _kx("12944ec4-1fa0-47be-8b17-42a034f937c2", ["AZ-STG-02"], [TF],
        "Storage Account Not Forcing HTTPS"),
    _kx("1367dd13-2c90-4020-80b7-e4339a3dc2c4", ["AZ-STG-02"], [ARM],
        "Storage Account Allows Unsecure Transfer"),
    _ck("CKV_AZURE_44", ["AZ-STG-03"], [TF, ARM]),
    _kx("8263f146-5e03-43e0-9cfe-db960d56d1e7", ["AZ-STG-03"], [TF],
        "Storage Account Not Using Latest TLS Encryption Version"),
    _ck("CKV2_AZURE_40", ["AZ-STG-04"], [TF]),
    _kx("45f3e879-f8a7-4102-a3fa-46da5a849870", ["AZ-STG-04"], [TF],
        "Beta - Storage Account With Shared Access Key"),
    _ck("CKV_AZURE_35", ["AZ-STG-05"], [TF, ARM]),
    _kx("9073f073-5d60-4b46-b569-0d6baa80ed95", ["AZ-STG-05"], [ARM],
        "Storage Account Allows Default Network Access"),
    _kx("a5613650-32ec-4975-a305-31af783153ea", ["AZ-STG-05", "AZ-STG-07"], [TF],
        "Default Azure Storage Account Network Access Is Too Permissive",
        "fires only when public network access is on AND the default action is not Deny, "
        "so it decides both controls"),
    _kx("d855ced8-6157-448f-9f1d-f05a41d046f7", ["AZ-STG-05", "AZ-STG-07"], [ARM],
        "Default Azure Storage Account Network Access Is Too Permissive",
        "fires only when public network access is on AND the default action is not Deny"),
    _ck("CKV_AZURE_59", ["AZ-STG-07"], [TF, ARM]),
    _ck("CKV2_AZURE_38", ["AZ-STG-11"], [TF]),
    _kx("056d28cc-7ee9-4b12-b2d1-16b7b66db72d", ["AZ-STG-11"], [TF],
        "Beta - Blob Storage Without Soft Delete",
        "also fails a retention period shorter than 7 days"),
    _kx("50e0a9e3-7360-483c-9873-ba1ea1a7faf8", ["AZ-STG-19"], [TF],
        "Beta - Storage Account With Cross Tenant Replication Enabled"),
    # ── Azure: network ───────────────────────────────────────────────────────
    _ck("CKV_AZURE_10", ["AZ-NSG-01"], [TF, ARM]),
    _kx("3e3c175e-aadf-4e2b-a464-3fdac5748d24", ["AZ-NSG-01"], [TF],
        "SSH Is Exposed To The Internet"),
    _kx("2ade1579-4b2c-4590-bebb-f99bf597f612", ["AZ-NSG-01"], [ARM],
        "Network Security Group With Unrestricted Access To SSH"),
    _ck("CKV_AZURE_9", ["AZ-NSG-02"], [TF, ARM]),
    _kx("efbf6449-5ec5-4cfe-8f15-acc51e0d787c", ["AZ-NSG-02"], [TF],
        "RDP Is Exposed To The Internet"),
    _kx("59cb3da7-f206-4ae6-b827-7abf0a9cab9d", ["AZ-NSG-02"], [ARM],
        "Network Security Group With Unrestricted Access To RDP"),
    _ck("CKV_AZURE_77", ["AZ-NSG-03"], [TF]),
    _ck("CKV_AZURE_160", ["AZ-NSG-04"], [TF, ARM], "port 80 only (AZ-NSG-04 is 80 or 443)"),
    # ── Azure: key vault, apps, registry, AKS ────────────────────────────────
    _ck("CKV_AZURE_110", ["AZ-KV-01"], [TF, ARM]),
    _kx("cec6e005-9309-46eb-b34b-456f6eae818b", ["AZ-KV-01"], [TF],
        "Beta - Key Vault Purge Protection Is Enabled",
        "despite the name, fires when purge protection is missing or not true"),
    _kx("7c25f361-7c66-44bf-9b69-022acd5eb4bd", ["AZ-KV-01"], [ARM],
        "Key Vault Not Recoverable", "also covers enableSoftDelete"),
    _ck("CKV_AZURE_109", ["AZ-KV-03"], [TF, ARM]),
    _ck("CKV_AZURE_189", ["AZ-KV-08"], [TF, ARM],
        "passes when IP or subnet rules are set (public access without a firewall)"),
    _ck("CKV_AZURE_14", ["AZ-APP-01"], [TF, ARM]),
    _kx("11e9a948-c6c3-4a0f-8dcf-b5cf1763cdbe", ["AZ-APP-01"], [TF],
        "Web App Accepting Traffic Other Than HTTPS"),
    _kx("488847ff-6031-487c-bf42-98fd6ac5c9a0", ["AZ-APP-01"], [ARM],
        "Website Not Forcing HTTPS"),
    _ck("CKV_AZURE_137", ["AZ-ACR-01"], [TF, ARM]),
    _kx("b897dfbf-322c-45a8-b67c-1e698beeaa51", ["AZ-ACR-01"], [TF],
        "Admin User Enabled For Container Registry"),
    _ck("CKV_AZURE_138", ["AZ-ACR-02"], [TF, ARM]),
    _ck("CKV_AZURE_141", ["AZ-AKS-01"], [TF, ARM]),
    _ck("CKV_AZURE_6", ["AZ-AKS-02"], [TF],
        "Terraform only: the ARM form does not exempt a private cluster"),
    _kx("2583fab1-953b-4fae-bd02-4a136a6c21f9", ["AZ-AKS-02"], [ARM],
        "AKS With Authorized IP Ranges Disabled"),
    # ── GCP: storage ─────────────────────────────────────────────────────────
    _ck("CKV_GCP_28", ["GCP-STG-01"], [TF]),
    _kx("a6cd52a1-3056-4910-96a5-894de9f3f3b3", ["GCP-STG-01"], [TF],
        "Cloud Storage Anonymous or Publicly Accessible"),
    _kx("c010082c-76e0-4b91-91d9-6e8439e455dd", ["GCP-STG-01"], [TF],
        "Cloud Storage Bucket Is Publicly Accessible"),
    _ck("CKV_GCP_29", ["GCP-STG-02"], [TF]),
    _kx("bb0db090-5509-4853-a827-75ced0b3caa0", ["GCP-STG-02"], [TF],
        "Google Storage Bucket Level Access Disabled"),
    _ck("CKV_GCP_114", ["GCP-STG-03"], [TF]),
    _ck("CKV_GCP_78", ["GCP-STG-04"], [TF]),
    _kx("e7e961ac-d17e-4413-84bc-8a1fbe242944", ["GCP-STG-04"], [TF],
        "Cloud Storage Bucket Versioning Disabled"),
    # ── GCP: compute and firewall ────────────────────────────────────────────
    _ck("CKV_GCP_30", ["GCP-VM-01"], [TF]),
    _kx("3cb4af0b-056d-4fb1-8b95-fdc4593625ff", ["GCP-VM-01"], [TF],
        "Using Default Service Account"),
    # GCP-VM-02 is the default service account with full scope since review 2026-11-22
    # K-7, which is what CKV_GCP_31 decides. KICS bc280331 ("VM With Full Cloud Access")
    # is no longer here: see the module docstring.
    _ck("CKV_GCP_31", ["GCP-VM-02"], [TF],
        "passes an instance whose name starts with gke-"),
    _ck("CKV_GCP_32", ["GCP-VM-03"], [TF]),
    _kx("3e4d5ce6-3280-4027-8010-c26eeea1ec01", ["GCP-VM-03"], [TF],
        "Project-wide SSH Keys Are Enabled In VM Instances"),
    _ck("CKV_GCP_35", ["GCP-VM-05"], [TF]),
    _kx("97fa667a-d05b-4f16-9071-58b939f34751", ["GCP-VM-05"], [TF],
        "Serial Ports Are Enabled For VM Instances"),
    _ck("CKV_GCP_36", ["GCP-VM-06"], [TF]),
    _kx("f34c0c25-47b4-41eb-9c79-249b4dd47b89", ["GCP-VM-06"], [TF], "IP Forwarding Enabled"),
    _ck("CKV_GCP_39", ["GCP-VM-07"], [TF], "checks vTPM and integrity monitoring, not Secure Boot"),
    _ck("CKV_GCP_40", ["GCP-VM-08"], [TF]),
    _ck("CKV_GCP_2", ["GCP-NET-03"], [TF], "an explicit port or range containing 22 only"),
    _kx("c4dcdcdf-10dd-4bf4-b4a0-8f6239e6aaa0", ["GCP-NET-03"], [TF],
        "SSH Access Is Not Restricted"),
    _ck("CKV_GCP_3", ["GCP-NET-04"], [TF], "an explicit port or range containing 3389 only"),
    _kx("678fd659-96f2-454a-a2a0-c2571f83a4a3", ["GCP-NET-04"], [TF],
        "RDP Access Is Not Restricted"),
    _ck("CKV2_GCP_12", ["GCP-NET-05"], [TF]),
    # ── GCP: Cloud SQL ───────────────────────────────────────────────────────
    _ck("CKV_GCP_60", ["GCP-SQL-01"], [TF]),
    _ck("CKV_GCP_11", ["GCP-SQL-02"], [TF]),
    _kx("b187edca-b81e-4fdc-aff4-aab57db45edb", ["GCP-SQL-02"], [TF],
        "SQL DB Instance Publicly Accessible"),
    _ck("CKV_GCP_6", ["GCP-SQL-03"], [TF]),
    _kx("02474449-71aa-40a1-87ae-e14497747b00", ["GCP-SQL-03"], [TF],
        "SQL DB Instance With SSL Disabled"),
    _ck("CKV_GCP_14", ["GCP-SQL-04"], [TF]),
    _kx("cf3c7631-cd1e-42f3-8801-a561214a6e79", ["GCP-SQL-04"], [TF],
        "SQL DB Instance Backup Disabled"),
    _ck("CKV_GCP_50", ["GCP-SQL-11"], [TF]),
    _kx("51a2c34d-dfd0-436f-aa34-e8f796e052fd", ["GCP-SQL-11"], [TF],
        "Beta - SQL DB Instance With Local Data Loading Enabled"),
    _ck("CKV_GCP_52", ["GCP-SQL-12"], [TF]),
    _kx("fc7187e5-b9a2-46c0-950d-3bfcaaacc5ca", ["GCP-SQL-12"], [TF],
        "Beta - SQL DB Instance Without Connections Logging"),
    _ck("CKV_GCP_53", ["GCP-SQL-13"], [TF]),
    _kx("8895abb4-6491-4ae6-9c33-c2f360752b7a", ["GCP-SQL-13"], [TF],
        "Beta - SQL DB Instance Without Disconnections Logging"),
    _kx("1c329b9b-8221-4b55-8d5f-f0959faf9cee", ["GCP-SQL-18"], [TF],
        "Beta - SQL DB Instance With External Scripts Enabled"),
    _ck("CKV_GCP_58", ["GCP-SQL-19"], [TF]),
    _kx("5a8c5d26-c592-4c98-afac-9762c54cc868", ["GCP-SQL-19"], [TF],
        "Beta - SQL DB Instance With Ownership Chaining Enabled"),
    _ck("CKV_GCP_59", ["GCP-SQL-24"], [TF]),
    _kx("c3655703-569b-42ec-8027-ef8835d989c0", ["GCP-SQL-24"], [TF],
        "Beta - SQL DB Instance With Contained Database Authentication"),
    # ── GCP: GKE ─────────────────────────────────────────────────────────────
    _ck("CKV_GCP_64", ["GCP-GKE-01"], [TF], "tests only that private_cluster_config exists"),
    _ck("CKV_GCP_25", ["GCP-GKE-01"], [TF], "tests only that private_cluster_config exists"),
    _ck("CKV_GCP_20", ["GCP-GKE-02"], [TF],
        "tests only that master_authorized_networks_config exists"),
    _ck("CKV_GCP_7", ["GCP-GKE-03"], [TF]),
    _kx("5baa92d2-d8ee-4c75-88a4-52d9d8bb8067", ["GCP-GKE-03"], [TF],
        "GKE Legacy Authorization Enabled"),
    _ck("CKV_GCP_13", ["GCP-GKE-04"], [TF], "client certificates only, not basic auth"),
    _kx("73fb21a1-b19a-45b1-b648-b47b1678681e", ["GCP-GKE-04"], [TF],
        "Legacy Client Certificate Auth Enabled", "client certificates only, not basic auth"),
    _ck("CKV_GCP_71", ["GCP-GKE-07"], [TF]),
    _kx("579a0727-9c29-4d58-8195-fc5802a8bdb4", ["GCP-GKE-07"], [TF],
        "Shielded GKE Nodes Disabled"),
    _ck("CKV_GCP_12", ["GCP-GKE-08"], [TF]),
    _kx("11e7550e-c4b6-472e-adff-c698f157cdd7", ["GCP-GKE-08"], [TF], "Network Policy Disabled"),
    _ck("CKV_GCP_9", ["GCP-GKE-11"], [TF], "auto-repair only"),
    _ck("CKV_GCP_10", ["GCP-GKE-11"], [TF], "auto-upgrade only"),
    _kx("acfdbec6-4a17-471f-b412-169d77553332", ["GCP-GKE-11"], [TF],
        "Google Container Node Pool Auto Repair Disabled", "auto-repair only"),
    _kx("b139213e-7d24-49c2-8025-c18faa21ecaa", ["GCP-GKE-11"], [TF],
        "Node Auto Upgrade Disabled", "auto-upgrade only"),
    _ck("CKV_GCP_69", ["GCP-GKE-15"], [TF]),
    # ── GCP: KMS, BigQuery ───────────────────────────────────────────────────
    _ck("CKV_GCP_43", ["GCP-KMS-01"], [TF]),
    _kx("d8c57c4e-bf6f-4e32-a2bf-8643532de77b", ["GCP-KMS-01"], [TF],
        "High Google KMS Crypto Key Rotation Period"),
    _ck("CKV_GCP_112", ["GCP-KMS-02"], [TF]),
    _ck("CKV2_GCP_6", ["GCP-KMS-02"], [TF]),
    _kx("16cc87d1-dd47-4f46-b3ce-4dfcac8fd2f5", ["GCP-KMS-02"], [TF],
        "KMS Crypto Key is Publicly Accessible",
        "only an iam_policy built from a data google_iam_policy"),
    _ck("CKV_GCP_15", ["GCP-BQ-01"], [TF]),
    _kx("e576ce44-dd03-4022-a8c0-3906acca2ab4", ["GCP-BQ-01"], [TF],
        "BigQuery Dataset Is Public", "special_group allAuthenticatedUsers only"),
    # ── Kubernetes manifests ─────────────────────────────────────────────────
    _ck("CKV_K8S_16", ["K8S-POD-01"], [K8S]),
    _kx("dd29336b-fe57-445b-a26e-e6aa867ae609", ["K8S-POD-01"], [K8S], "Container Is Privileged"),
    _ck("CKV_K8S_17", ["K8S-POD-02"], [K8S]),
    _kx("302736f4-b16c-41b8-befe-c0baffa0bd9d", ["K8S-POD-02"], [K8S],
        "Shared Host PID Namespace"),
    _ck("CKV_K8S_18", ["K8S-POD-03"], [K8S]),
    _kx("cd290efd-6c82-4e9d-a698-be12ae31d536", ["K8S-POD-03"], [K8S],
        "Shared Host IPC Namespace"),
    _ck("CKV_K8S_19", ["K8S-POD-04"], [K8S]),
    _kx("6b6bdfb3-c3ae-44cb-88e4-7405c1ba2c8a", ["K8S-POD-04"], [K8S],
        "Shared Host Network Namespace"),
    _ck("CKV_K8S_20", ["K8S-POD-05"], [K8S]),
    _kx("5572cc5e-1e4c-4113-92a6-7a8a3bd25e6d", ["K8S-POD-05"], [K8S],
        "Privilege Escalation Allowed"),
    _ck("CKV_K8S_23", ["K8S-POD-06"], [K8S]),
    _kx("cf34805e-3872-4c08-bf92-6ff7bb0cfadb", ["K8S-POD-06"], [K8S],
        "Container Running As Root"),
    _ck("CKV_K8S_28", ["K8S-POD-07"], [K8S]),
    _kx("dbbc6705-d541-43b0-b166-dd4be8208b54", ["K8S-POD-07"], [K8S],
        "NET_RAW Capabilities Not Being Dropped"),
    _ck("CKV_K8S_25", ["K8S-POD-08"], [K8S]),
    _kx("19ebaa28-fc86-4a58-bcfa-015c9e22fe40", ["K8S-POD-08"], [K8S],
        "Containers With Added Capabilities", "ignores NET_BIND_SERVICE, as the control does"),
    _kx("aa8f7a35-9923-4cad-bd61-a19b7f6aac91", ["K8S-POD-10"], [K8S],
        "Non Kube System Pod With Host Mount", "exempts kube-system, as the control does"),
    _ck("CKV_K8S_26", ["K8S-POD-11"], [K8S]),
    _kx("2b1836f1-dcce-416e-8e16-da8c71920633", ["K8S-POD-11"], [K8S],
        "Workload Host Port Not Specified", "despite the name, fires when hostPort is set"),
    _ck("CKV_K8S_31", ["K8S-POD-12"], [K8S],
        "accepts only RuntimeDefault, so a Localhost profile fails it and passes the control"),
    _kx("f377b83e-bd07-4f48-a591-60c82b14a78b", ["K8S-POD-12"], [K8S],
        "Seccomp Profile Is Not Configured"),
    _ck("CKV_K8S_35", ["K8S-SEC-01"], [K8S]),
    _kx("3d658f8b-d988-41a0-a841-40043121de1e", ["K8S-SEC-01"], [K8S],
        "Secrets As Environment Variables"),
    _ck("CKV_K8S_41", ["K8S-SA-01"], [K8S]),
    _kx("591ade62-d6b0-4580-b1ae-209f80ba1cd9", ["K8S-SA-02"], [K8S],
        "Service Account Name Undefined Or Empty", "kind Pod only"),
    _ck("CKV_K8S_21", ["K8S-NS-01"], [K8S],
        "also covers non-workload kinds (Service, ConfigMap, Secret) in default"),
    _kx("611ab018-c4aa-4ba2-b0f6-a448337509a6", ["K8S-NS-01"], [K8S],
        "Using Unrecommended Namespace",
        "also flags kube-system/kube-public and a missing namespace (not established here)"),
    _kx("249328b8-5f0f-409f-b1dd-029f07882e11", ["K8S-RBAC-02"], [K8S],
        "Cluster Admin Rolebinding With Superuser Permissions", "ClusterRoleBinding only"),
    _ck("CKV_K8S_49", ["K8S-RBAC-04"], [K8S], "inspects only the first rule"),
    _kx("6b896afb-ca07-467a-b256-1a0077a1c08e", ["K8S-RBAC-04"], [K8S], "RBAC Wildcard In Rule"),
    _ck("CKV_K8S_14", ["IAC-K8S-01"], [K8S]),
    _kx("583053b7-e632-46f0-b989-f81ff8045385", ["IAC-K8S-01"], [K8S], "Invalid Image Tag"),
    # ── Dockerfile ───────────────────────────────────────────────────────────
    _ck("CKV_DOCKER_3", ["IAC-DKR-01"], [DOCKER], "no USER instruction"),
    _ck("CKV_DOCKER_8", ["IAC-DKR-01"], [DOCKER], "last USER is root"),
    _kx("fd54f200-402c-4333-a5a4-36ef6709af2f", ["IAC-DKR-01"], [DOCKER],
        "Missing User Instruction"),
    _kx("67fd0c4a-68cf-46d7-8c41-bc9fba7e40ae", ["IAC-DKR-01"], [DOCKER], "Last User Is 'root'"),
    _ck("CKV_DOCKER_4", ["IAC-DKR-07"], [DOCKER],
        "flags every ADD, a remote one (IAC-DKR-02) included"),
    _kx("9513a694-aa0d-41d8-be61-3271e056f36b", ["IAC-DKR-07"], [DOCKER],
        "Add Instead of Copy", "exempts .tar archives, as the control does"),
    _ck("CKV_DOCKER_7", ["IAC-DKR-03"], [DOCKER]),
    _kx("f45ea400-6bbe-4501-9fc7-1c3d75c32067", ["IAC-DKR-03"], [DOCKER],
        "Image Version Using 'latest'"),
    _kx("9efb0b2d-89c9-41a3-91ca-dcc0aec911fd", ["IAC-DKR-03"], [DOCKER],
        "Image Version Not Explicit"),
    _ck("CKV_DOCKER_2", ["IAC-DKR-06"], [DOCKER]),
    _kx("b03a748a-542d-44f4-bb86-9199ab4fd2d5", ["IAC-DKR-06"], [DOCKER],
        "Healthcheck Instruction Missing"),
)

_BY_ID: Dict[Tuple[str, str], EngineRule] = {}
for _r in RULES:
    _key = (_r.engine, _r.rule_id.lower())
    if _key in _BY_ID:
        raise ValueError(f"{_r.engine} {_r.rule_id} is mapped twice")
    _BY_ID[_key] = _r


def _engine_of(tool: str) -> str:
    t = (tool or "").lower()
    if "checkov" in t:
        return "checkov"
    if "kics" in t:
        return "kics"
    return t


def overwatch_ids(tool: str, rule_id: str) -> Tuple[str, ...]:
    """The MonitorCloud check ids an engine's rule decides; () when it is not mapped (an
    unmapped rule keeps its engine id -- it is never guessed onto a control)."""
    r = _BY_ID.get((_engine_of(tool), str(rule_id or "").strip().lower()))
    return r.controls if r else ()


def equivalents(control_id: str, fmt: str = "") -> Dict[str, List[str]]:
    """The engine ids that decide ``control_id`` (on ``fmt`` when given), by engine."""
    out: Dict[str, List[str]] = {}
    for r in RULES:
        if control_id in r.controls and (not fmt or fmt in r.formats):
            out.setdefault(r.engine, []).append(r.rule_id)
    return out


def counts() -> Dict[str, int]:
    return {e: sum(1 for r in RULES if r.engine == e) for e in ("checkov", "kics")}
