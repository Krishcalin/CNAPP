<p align="center">
  <img src="docs/monitorcloud-logo.png" alt="MonitorCloud — Agentless AWS CNAPP" width="460"/>
</p>

<p align="center">
  <strong>MonitorCloud</strong> is an agentless <strong>AWS CNAPP</strong>. It reduces a whole cloud estate to a short ranked
  list of internet&nbsp;&rarr;&nbsp;exposed&nbsp;workload&nbsp;&rarr;&nbsp;exploitable&nbsp;CVE&nbsp;&rarr;&nbsp;over-privileged&nbsp;role&nbsp;&rarr;&nbsp;most-sensitive-data
  attack paths. It names the <strong>choke point</strong> whose fix cuts the most paths. It also has an IaC static-analysis scanner.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/license-GPL--3.0-orange?style=flat-square" alt="GPL-3.0 License"/>
  <img src="https://img.shields.io/badge/MonitorCloud-CNAPP%20v4.1.0-38bdf8?style=flat-square" alt="MonitorCloud CNAPP v4.1.0"/>
  <img src="https://img.shields.io/badge/pillars-CSPM%20%7C%20CIEM%20%7C%20CWPP%20%7C%20DSPM%20%7C%20AI--SPM%20%7C%20CDR-6366f1?style=flat-square" alt="CNAPP pillars"/>
  <img src="https://img.shields.io/badge/compliance-CIS%20%7C%20PCI--DSS%20%7C%20HIPAA%20%7C%20SOC2%20%7C%20NIST-purple?style=flat-square" alt="5 Compliance Frameworks"/>
  <img src="https://img.shields.io/badge/checks-606%20severity--mapped-red?style=flat-square" alt="606 severity-mapped checks"/>
  <img src="https://img.shields.io/badge/tests-7122%20passing-brightgreen?style=flat-square" alt="7122 Tests"/>
</p>

---

## Table of Contents

- [Overview](#overview)
- [Architecture at a glance](#architecture-at-a-glance)
- [IaC Security Scanner (`aws_offline_scanner.py`)](#iac-security-scanner-aws_offline_scannerpy)
  - [What It Does](#what-it-does)
  - [Quick Start (IaC Scanner)](#quick-start-iac-scanner)
  - [CLI Reference (IaC Scanner)](#cli-reference-iac-scanner)
  - [Terraform SAST Rules (60+ Rules)](#terraform-sast-rules-60-rules)
  - [CloudFormation Structural Checks (42 Resource Types)](#cloudformation-structural-checks-42-resource-types)
- [Live Audit Scanner (`aws_live_scanner.py`)](#live-audit-scanner-aws_live_scannerpy)
  - [What It Does](#what-it-does-1)
  - [Prerequisites (Live Scanner)](#prerequisites-live-scanner)
  - [Quick Start (Live Scanner)](#quick-start-live-scanner)
  - [CLI Reference (Live Scanner)](#cli-reference-live-scanner)
  - [Security Checks Coverage (606 severity-mapped checks across 103 sections)](#security-checks-coverage-606-severity-mapped-checks-across-103-sections)
  - [Compliance Framework Mapping](#compliance-framework-mapping)
  - [Risk Scoring](#risk-scoring)
  - [CI/CD & AWS Security Hub Integration](#cicd--aws-security-hub-integration)
- [MonitorCloud — Hosted CNAPP Platform (multi-account, agentless)](#overwatch--hosted-cnapp-platform-multi-account-agentless)
  - [Architecture: hub-and-spoke](#architecture-hub-and-spoke)
  - [Onboarding](#onboarding)
  - [Air-gapped, zero-telemetry packaging](#air-gapped-zero-telemetry-packaging)
  - [Backend modules](#backend-modules)
  - [HTTP API surface](#http-api-surface)
  - [Multi-tenancy (MSSP)](#multi-tenancy-mssp)
  - [Continuous scanning and drift digests (CTEM)](#continuous-scanning-and-drift-digests-ctem)
  - [Compliance breadth: 30+ frameworks](#compliance-breadth-30-frameworks)
  - [Connectors](#connectors)
  - [External vulnerability ingest](#external-vulnerability-ingest)
  - [Static-analysis (SAST) ingest: CodeQL / Semgrep](#static-analysis-sast-ingest-codeql--semgrep)
  - [Supply-chain ingest: SBOM diff, license, VEX](#supply-chain-ingest-sbom-diff-license-vex)
  - [Shared Postgres state](#shared-postgres-state)
  - [Web console](#web-console)
- [Multi-cloud roadmap](#multi-cloud-roadmap)
- [When to Use Which Scanner](#when-to-use-which-scanner)
- [Project Structure](#project-structure)
- [Requirements](#requirements)
- [Disclaimer](#disclaimer)
- [License](#license)

---

## Overview

**MonitorCloud** is the product name for the CNAPP. It is a full Cloud-Native Application Protection Platform
for AWS (CSPM + CIEM + agentless CWPP + DSPM + **AI-SPM** + CDR). It is built around one security graph and
toxic-combination **attack-path** correlation. It has multi-account onboarding, choke-point remediation, and
code-to-cloud mapping. In addition to posture, it adds:

- an **AI-SPM pillar**: how much an AI resource's execution role can reach, joined into the graph;
- **CDR-lite streaming detection ingest**: GuardDuty / Security Hub / CloudTrail-anomaly events → ranked
  incidents;
- a **cloud-forensics timeline**;
- a **grounded-RAG copilot** that answers only from an account's own scan.

It ships as the live scanner (`aws_live_scanner.py`) + its `aws_*` / `cnapp_*` engine modules, and a hosted
platform backend
(see [MonitorCloud — Hosted CNAPP Platform](#overwatch--hosted-cnapp-platform-multi-account-agentless)).

This repository contains **two complementary AWS security scanners**:

| Scanner | File | Type | Input | Checks |
|---------|------|------|-------|--------|
| **MonitorCloud** (Live CNAPP) | `aws_live_scanner.py` | Live AWS API audit + security graph + attack-path CNAPP | Running AWS account (multi-account via AssumeRole) | 606 severity-mapped across 103 sections |
| **IaC Security Scanner** | `aws_offline_scanner.py` | Static analysis | CloudFormation + Terraform files | 100+ (60+ TF regex + 42 CF structural) |

Use **MonitorCloud** to audit a running AWS estate. It covers CIS/compliance posture, effective-permissions CIEM,
agentless workload vulnerabilities, and the ranked attack paths + choke points. Use the **IaC scanner** to find
misconfigurations in CloudFormation templates and Terraform files before deployment.

> **Multi-cloud.** MonitorCloud scans AWS, Azure, Google Cloud and Kubernetes today, and Oracle Cloud in its
> first slices. Alibaba Cloud is not started. AWS keeps its depth: the other clouds are built beside it, never
> ported from it. The plan of record is [`docs/MULTICLOUD_ROADMAP.md`](docs/MULTICLOUD_ROADMAP.md), and the status
> is under [Multi-cloud roadmap](#multi-cloud-roadmap).

---

## Architecture at a glance

MonitorCloud is a three-tier system. A React console sits over a fail-closed control plane. The control plane
sits over a pure, **agentless** scanning engine. The system turns read-only AWS reads into a short ranked list
of attack paths.

![MonitorCloud logical architecture](docs/diagrams/fig1_architecture.png)

*Logical architecture: React console → fail-closed control plane → pure scanning engine → read-only sources.*

**The differentiator: score the path, not the finding.** A toxic combination is a *conjunction*
(exposure × exploitability × privilege × data-path). So a missing factor makes the whole score collapse, and the
common "high-CVSS but unexposed, no data path" false positive never appears.

![The attack-path graph](docs/diagrams/fig4_attackpath.png)

*An end-to-end attack path over traversable (solid) `E_PATH` edges. Annotations (dashed) add detail to nodes but are never walked as hops.*

**Runtime topology.** One hardened, non-root container runs on a private subnet in the security VPC. It reaches
AWS via VPC endpoints and assumes read-only roles into each spoke account. No public-internet egress.

![Runtime topology](docs/diagrams/fig2_topology.png)

*Hub-and-spoke: VPC-endpoint egress + `sts:AssumeRole` (with ExternalId) into spoke accounts.*

**The scan pipeline.** Read-only collect → graph → reachability → deep-plane → correlate. Every specialized
posture engine (eff-perm, CIEM, CWPP, KSPM/KIEM, DSPM, AI-SPM, CDR/EDR/malware ingest) reads the same graph.

![Scan pipeline and engine fan-out](docs/diagrams/fig3_pipeline.png)

*The pipeline and engine fan-out. Annotations add detail. Only `E_PATH` edges are traversed.*

**Zero-telemetry by construction.** Almost all egress is read-only `boto3` to the customer's own
accounts. Only **four** allowlisted files may open any other socket. A recursive-AST test enforces this.
Other clouds' SDKs are confined to their own provider modules, under decision D15 in
[`docs/DECISIONS.md`](docs/DECISIONS.md).

![Egress containment](docs/diagrams/fig5_egress.png)

*Egress containment: internet, telemetry and calls back to the vendor are blocked.*

> **Full detail:** the **[System Design &amp; Architecture guide](docs/MonitorCloud_System_Design_and_Architecture.docx)**
> (Word: 21 chapters, 13 tables, and these five figures) can be regenerated, offline, from
> [`docs/diagrams/`](docs/diagrams/).

---

## IaC Security Scanner (`aws_offline_scanner.py`)

### What It Does

The IaC scanner performs **pure static analysis** of AWS Infrastructure-as-Code files. No AWS credentials are required. It scans CloudFormation templates (YAML/JSON) and Terraform configuration files (.tf) for security misconfigurations. The checks are mapped to the CIS AWS Benchmark and AWS Well-Architected Security Pillar.

- **No AWS credentials required** -- analyses files locally
- **100+ security checks** -- 60+ Terraform regex rules + 42 CloudFormation structural checks
- **25+ AWS services covered** -- S3, IAM, EC2, RDS, Lambda, CloudTrail, and more
- **3 output formats** -- coloured console, JSON, interactive HTML
- **Optional dependency** -- `pyyaml` for CloudFormation YAML files (JSON works without it)

### Quick Start (IaC Scanner)

```bash
# Scan a directory of IaC files
python -m engine.aws_offline_scanner /path/to/infra/

# Scan a single CloudFormation template
python -m engine.aws_offline_scanner template.yaml --html report.html

# Scan Terraform files with severity filter
python -m engine.aws_offline_scanner main.tf --json findings.json --severity HIGH

# Verbose mode
python -m engine.aws_offline_scanner /path/to/cf/ --verbose --severity MEDIUM
```

### CLI Reference (IaC Scanner)

```
usage: aws_offline_scanner.py [-h] [--json FILE] [--html FILE]
                               [--severity {CRITICAL,HIGH,MEDIUM,LOW,INFO}]
                               [-v] [--version]
                               target

positional arguments:
  target                File or directory containing CloudFormation templates or Terraform files

options:
  --json FILE           Write JSON report to FILE
  --html FILE           Write HTML report to FILE
  --severity SEV        Only report findings at this severity or above
  -v, --verbose         Show files as they are scanned
  --version             Show scanner version
```

### Terraform SAST Rules (60+ Rules)

| Service | Rule IDs | Count | Key Checks |
|---------|----------|-------|------------|
| **S3** | AWS-S3-TF-001 to 006 | 6 | Public ACLs, Block Public Access settings |
| **IAM** | AWS-IAM-TF-001 to 004 | 4 | Wildcard actions/principals, password reset |
| **EC2/SG** | AWS-SG-TF-001 to 003, AWS-EC2-TF-001 to 003 | 6 | SSH/RDP from 0.0.0.0/0, IMDSv1, public IP, EBS encryption |
| **RDS** | AWS-RDS-TF-001 to 006 | 6 | Public access, encryption, backups, deletion protection, Multi-AZ |
| **CloudTrail** | AWS-CT-TF-001 to 003 | 3 | Log validation, multi-region, global events |
| **KMS** | AWS-KMS-TF-001 | 1 | Key rotation |
| **CloudFront** | AWS-CF-TF-001 to 002 | 2 | HTTPS enforcement, TLS version |
| **ElastiCache** | AWS-ECACHE-TF-001 to 002 | 2 | At-rest and in-transit encryption |
| **ECS** | AWS-ECS-TF-001 to 002 | 2 | Privileged mode, writable root filesystem |
| **OpenSearch** | AWS-OS-TF-001 to 002 | 2 | HTTPS enforcement, node-to-node encryption |
| **Redshift** | AWS-RS-TF-001 to 002 | 2 | Public access, encryption |
| **ECR** | AWS-ECR-TF-001 | 1 | Mutable image tags |
| **DynamoDB** | AWS-DDB-TF-001 | 1 | SSE encryption |
| **Lambda** | AWS-LAM-TF-001 | 1 | Reserved concurrency throttling |
| **API Gateway** | AWS-APIGW-TF-001 | 1 | Stage logging |
| **Credentials** | AWS-CRED-TF-001 to 002 | 2 | Hardcoded AWS keys, passwords |
| **CloudWatch** | AWS-CW-TF-001 to 003 | 3 | Log retention, KMS encryption, alarm actions |
| **VPC** | AWS-VPC-TF-001 to 002 | 2 | Flow logs, public subnet auto-assign |
| **WAF** | AWS-WAF-TF-001 | 1 | Default allow action |
| **GuardDuty** | AWS-GD-TF-001 | 1 | Detector disabled |
| **Config** | AWS-CFG-TF-001 to 002 | 2 | All resource types, global resources |
| **Elastic Beanstalk** | AWS-EB-TF-001 to 002 | 2 | HTTPS listener, managed updates |
| **SageMaker** | AWS-SM-TF-001 to 002 | 2 | Internet access, storage encryption |
| **EBS** | AWS-EBS-TF-001 | 1 | Volume encryption |
| **Step Functions** | AWS-SFN-TF-001 to 002 | 2 | Logging, X-Ray tracing |
| **Bedrock** | AWS-BR-TF-001 | 1 | Guardrails |

### CloudFormation Structural Checks (42 Resource Types)

| Service | Resource Types | Key Checks |
|---------|---------------|------------|
| **IAM** | Role, Policy, ManagedPolicy, User | Wildcard principal/action, AdministratorAccess, inline user policies |
| **S3** | Bucket | Public access block, versioning, encryption, logging |
| **EC2** | SecurityGroup, Instance | Open ports (22/3389/0-65535), IMDSv2, public IP |
| **RDS** | DBInstance, DBCluster | Public access, encryption, backups, deletion protection, Multi-AZ |
| **Lambda** | Function | Reserved concurrency, KMS encryption, tracing |
| **CloudTrail** | Trail | Log validation, multi-region, S3 encryption |
| **CloudFront** | Distribution | HTTPS, TLS 1.2+, WAF, logging, origin protocol |
| **ELB** | Listener | HTTPS protocol enforcement |
| **API Gateway** | Stage | Logging, stage variables |
| **KMS** | Key | Rotation enabled |
| **SQS** | Queue | KMS encryption |
| **SNS** | Topic | KMS encryption |
| **DynamoDB** | Table | Point-in-time recovery, SSE |
| **ElastiCache** | ReplicationGroup | Encryption (rest + transit), auth token |
| **EKS** | Cluster | Endpoint public access, logging, encryption |
| **ECS** | TaskDefinition | Privileged mode, read-only root, logging |
| **Cognito** | UserPool | MFA, password policy |
| **OpenSearch** | Domain | HTTPS, node-to-node encryption, encryption at rest |
| **Redshift** | Cluster | Public access, encryption, logging |
| **ECR** | Repository | Image tag mutability, scan on push |
| **Secrets Manager** | Secret | KMS encryption |
| **CloudWatch** | Alarm | Alarm actions |
| **Logs** | LogGroup | Retention, KMS encryption |
| **VPC/Subnet** | VPC, Subnet, FlowLog | Flow logs, public IP auto-assign |
| **WAFv2** | WebACL | Default action |
| **GuardDuty** | Detector | Enabled status |
| **Config** | ConfigurationRecorder | All supported types, global resources |
| **Elastic Beanstalk** | Environment | HTTPS, managed updates |
| **SageMaker** | NotebookInstance, Domain | Internet access, KMS encryption |
| **Bedrock** | Agent | Guardrails |
| **EBS** | Volume | Encryption |
| **Step Functions** | StateMachine | Logging, tracing |

---

## Live Audit Scanner (`aws_live_scanner.py`)

### What It Does

The live scanner connects to a running AWS account via **boto3**. It performs **read-only** security checks aligned to multiple compliance frameworks. It produces colour-coded terminal output with PASS/FAIL/WARN verdicts, posture scoring and JSON/HTML reports. It saves evidence artefacts to a timestamped output directory.

- **Read-only by design** -- never modifies AWS resources
- **606 severity-mapped checks** across 103 audit sections (all 606 actionable, each with a detailed remediation write-up)
- **Effective internet-exposure engine** (CNAPP Phase 2) -- computes *true* reachability (`aws_exposure.py`). A workload is flagged internet-exposed only when four things are all true: a public IP/EIP/IPv6 **and** an active IGW route **and** open security-group ingress **and** a permissive stateless NACL (inbound + ephemeral return). This removes the "SG allows 0.0.0.0/0" false positive. sg-references, NAT routes, private subnets and blocked-return NACLs are correctly *not* exposed
- **First attack path** -- `ATTACK-01` chains it from start to end: `Internet → exposed EC2 → instance-profile role → privilege escalation to admin` (CRITICAL)
- **Network micro-segmentation** (Phase-3) -- **Layer A** (`SEG-01..06`, always-on, config-only, zero new grant) flags security groups that permit too much (sensitive ports open to the world, wide ranges, unused SGs, SG-chains to a world-open group, unrestricted egress). This is a separate view from the 4-gate reachability oracle: a config-level SG gap is found even when the host is not currently reachable. **Layer B** (`FLOW-01..03`, opt-in `--flow-logs`) reads VPC Flow-Log *observed traffic* via CloudWatch Logs Insights. It recommends evidence-based scope-downs ("only these /24s ever connected"), flags ports that are allowed but never used, and shows the top reject/recon talkers. It annotates the graph's `EXPOSED_TO` edges with observed evidence. These annotations are kept **out** of the traversable attack-path set, so the low-FP reachability guarantee is preserved. It fails open to a `FLOW-00` note when the optional resource-scoped `logs:StartQuery` grant is absent
- **Deep-plane ingestion** (CNAPP Phase 3, buy-not-build) -- takes signal from AWS-native services and adds it as graph edges: **Amazon Inspector** CVEs with EPSS + CISA-KEV (`HAS_VULN`), **Macie** S3 classification of the most sensitive data, **IAM Access Analyzer** authoritative external access, **GuardDuty** live detections (`THREAT_ON`). When a service is disabled, its collector does nothing and does not fail -- never a false positive
- **Main attack path** -- `ATTACK-02` (CRITICAL): `Internet → exposed EC2 → exploitable/KEV CVE → over-privileged role → crown-jewel S3 data`. This is the full toxic combination. It is condition-aware. It is escalated when a live GuardDuty threat is on the chain
- **Attack-path correlation & choke points** (CNAPP Phase 4) -- reduces the whole graph to a *short ranked list* of scored, explainable attack paths. Scoring is gated-multiplicative: any missing factor makes the path's score collapse, which removes the "high-CVSS but unexposed" false positive. It then computes **choke points**: `CHOKEPOINT-01` names the single node whose fix cuts the most paths to the largest number of most-sensitive data stores. Ranked `attack_paths` + `choke_points` in the JSON report
- **Cross-account attack paths** (`engine/aws_crossaccount.py`) -- joins every onboarded account's graph into **one estate graph**. The per-account scans recorded the cross-account `sts:AssumeRole` hops as stubs that lead nowhere. This module connects those hops and then runs the same path engine again. So a path can run from first access from the internet in a dev account, **across a role-assumption trust**, to the most sensitive data in a prod account. This is the standard multi-account toxic combination, and no single-account scan can see it. It is read-only and derived only from the stored per-account graphs (no new scan, no AWS call). A hop is connected **only** between two onboarded accounts and is never guessed into an unscanned one. A conditioned trust stays conditioned from start to end. `engine/aws_correlate.py` is not changed. It only sees a larger graph. Exposed at `GET /org/attack-paths` (auditor RBAC) and shown in the console **Attack Paths** screen under a *Cross-account paths* band in org scope
- **Effective-permissions ceiling** (CNAPP Phase 5) -- evaluates the real AWS decision chain (identity ∩ **permission-boundary** ∩ **SCP**, explicit-deny-wins, condition-aware). An escalation edge that a boundary or SCP *provably neutralizes* is **dropped** from the graph. So the ranked paths show escalation that is really reachable, not only permissions that are granted. The hop to the most sensitive data (`CAN_READ_DATA`) is refined on the resource side too, by the **Resource Control Policy (RCP)** ceiling on the resource account and by the resource's **own resource-based policy** (S3 bucket / KMS key / SQS queue / SNS topic / Lambda function / Secrets policy). In the same account, a matching explicit Deny removes the hop. Across accounts, a resource-policy Allow for the role is required. Fail-open: absent boundary/SCP/RCP data or an unreadable resource policy behaves exactly as before (`aws_effperm.py`)
- **Persistent state, drift & waivers** (CNAPP Phase 5) -- `--state cnapp.db` lets the scanner remember earlier scans: finding lifecycle (open/resolved/**reopened**/**mutated**), coverage-gated resolve, **MTTR**, posture **trend**, and **waivers** (`--suppress` with approver/expiry). An accepted risk no longer counts in `--fail-on` gating but stays tracked. Expired waivers reactivate automatically (`aws_state.py`)
- **CIEM right-sizing** (CNAPP Phase 5, opt-in `--ciem`) -- flags principals that are dormant or hold more permissions than they use (Access Analyzer unused-access → service-last-accessed) as LOW `CIEM-01` review candidates. It lowers the exploit-likelihood rank of attack paths through them. Impact is not changed (`aws_unused.py`)
- **Least-privilege policy generation** (opt-in `--ciem`, `CIEM-02`) -- for a flagged principal, generates a right-sized IAM policy from GRANTED (GAAD) minus USED (service-last-accessed). It drops services that were never used and narrows `svc:*` to the used action set. It is deterministic. Empty usage is **never** a deny-all, the window is stated, and the policy is never applied automatically. It is attached to the `least_privilege` report side-channel (`aws_leastpriv.py`)
- **DSPM surfaces + AWS-resident secrets** -- classification of the most sensitive data covers S3/RDS/Aurora/**DocumentDB/Neptune/MemoryDB/FSx/Kinesis/Timestream/OpenSearch** (tag-driven, + `DSPM-03` public resource-policy). A **`Secret`** node marked as most sensitive (Secrets Manager + SSM SecureStrings) with a `CAN_READ_DATA` reader edge makes `internet → workload → role → secret` an attack path (`SECRET-05`). SSM plaintext-parameter posture is `SECRET-01/02`. All of this reads metadata only. It never reads a secret value or data (`aws_deepplane.py`, `aws_secrets.py`)
- **MITRE ATT&CK & D3FEND alignment** (`engine/aws_mitre.py`) -- every finding already carries a NIST SP 800-53 control (the base of the compliance mapping), and ATT&CK and D3FEND both publish NIST crosswalks. So a finding's existing control gives the **ATT&CK technique(s) it leaves exposed** (the attack view) and the **D3FEND countermeasure(s) it leaves as a gap** (the defence view). No check is mapped by hand. There are two bundled maps that an overlay can extend (`mitre/attack_map.json`, `mitre/d3fend_map.json`), curated to the controls the findings use. They are **bundled, never fetched** (air-gap safe). Each view returns a Navigator-style **matrix** (tactics x techniques, coloured by finding severity) AND a node-link **graph** (tactic → technique → finding). There are two console SPAs (**MITRE ATT&CK** / **MITRE D3FEND**) with a matrix/graph toggle and a per-technique list of findings. Exposed at `GET /accounts/{id}/attack` · `/d3fend` and `/org/attack` · `/org/d3fend` (auditor RBAC)
- **Grounded security copilot** (`aws_copilot.py`) -- a scoped RAG assistant that answers natural-language questions using **only** the scan's own `finding_catalog` + attack paths + choke points. Retrieval is self-contained BM25 (no embeddings/network). Answers are **offline extractive** by default: they are composed only from corpus fields, so the copilot cannot invent content. It **abstains** on off-topic questions and **cites** the check/path/choke ids it used. An optional injected LLM seam gets only the retrieved corpus as grounded context. Exposed at `POST /accounts/{id}/copilot` + `/org/copilot` (viewer RBAC)
- **Agentless workload side-scan** (CNAPP Phase 6, opt-in `--side-scan`) -- the Wiz/Orca CWPP capability with *no agent*. It lists a workload's OS packages, matches them against a vulnerability feed with version comparison that is correct for each ecosystem (dpkg/rpm/apk), and finds secrets on disk. It adds `HAS_VULN` edges to the SAME graph, so agentless CVEs **trigger ATTACK-02 even when Amazon Inspector is disabled** (`CWPP-01/02/03`). It has a pure inventory/matching core + an EBS Direct-API block plane. Blocks are read lazily from an existing snapshot (default, no write) or from one the scan creates and deletes (`--side-scan-snapshot-mode create`, opt-in grant). It has userspace ext4/XFS/LVM readers. The legacy Berkeley DB rpmdb of Amazon Linux 2 / RHEL 7-8 is read too (`aws_sidescan.py`, `aws_sidescan_ebs.py`, `aws_sidescan_fs.py`, `aws_sidescan_bdb.py`)
- **Persistence backends** (CNAPP Phase 6) -- `--backend postgresql://...` (Postgres state store, deferred to Phase 7 → runs stateless) and `--graph-neptune-csv`/`--graph-neptune-cypher` export the security graph as Amazon Neptune bulk-load CSV or idempotent openCypher upserts (`aws_state_dialect.py`, `aws_graph_neptune.py`)
- **Remediation engine** (CNAPP Phase 7, opt-in `--remediate`) -- turns the ranked attack paths into a **prioritized fix plan** ("fix these K choke points to cut N% of critical paths"). It reuses the correlation ranking. It has **remediation-as-code** (Terraform/CloudFormation/CLI per finding) and exports (markdown runbook, JSON, GitHub issue, PR body). **Read-only: it generates artifacts and never applies changes** (`aws_remediate.py`)
- **Code-to-cloud** (CNAPP Phase 7, opt-in `--iac-dir`) -- maps a live cloud finding back to the **IaC resource that created it** (Terraform/CloudFormation). It uses a tiered confidence matcher that never guesses. So remediation targets the *source* and proposes the IaC diff at `file:line` (`aws_codetocloud.py`)
- **Security graph & attack-path chains** (CNAPP Phase 1) -- places findings on an ARN-keyed graph (`aws_graph.py`) and builds `CAN_ASSUME` (trust) + `CAN_PRIVESC_TO` (privesc) edges. It shows **transitive privilege-escalation chains** (`user → assume role → escalate to admin`) and roles that *any* principal can assume. Serialize with `--graph graph.json` (Neptune migration seed)
- **IAM privilege-escalation analysis** -- builds each principal's effective permission set (via `GetAccountAuthorizationDetails`) and detects known escalation paths with resource-aware scoping. Paths guarded by a condition are downgraded to WARN. Paths neutralized by a boundary or SCP are dropped
- **Multi-account & multi-region** -- `--org` / `--accounts` run across an AWS Organization via `--assume-role`. `--all-regions` covers every enabled region for regional sections
- **Compliance scorecard** -- `--compliance` prints a per-framework control pass/fail summary (CIS/PCI/HIPAA/SOC2/NIST), also embedded in the JSON report
- **5 compliance frameworks** -- CIS AWS v3.0, PCI DSS v4.0, HIPAA, SOC 2, NIST 800-53 Rev 5
- **Risk scoring** -- Posture score 0-100 with letter grade (A-F), severity-weighted
- **AWS CLI remediation** -- actionable CLI commands for every failed check
- **Detailed finding reports** -- every actionable check has a full write-up (`aws_finding_detail.py`): the **risk** (what it is / how it is exploited / why it matters), the **business impact**, and **step-by-step remediation** with real AWS CLI, plus the mapped compliance controls. The JSON report carries a deduped, severity-ranked `finding_catalog`. The HTML report shows one card per finding (risk -> impact -> numbered fix steps -> frameworks) above the full findings table. A check with no detailed entry uses its one-line CLI instead, so coverage grows without breaking rendering
- **5 output formats** -- coloured console, JSON, interactive HTML, **SARIF 2.1.0** (GitHub code scanning), **ASFF** (AWS Security Hub)
- **CI/CD gating** -- `--fail-on CRITICAL|HIGH|MEDIUM|LOW` for pipeline pass/fail control
- **Scan diff** -- `--baseline prev.json` shows only what is *new* or *resolved* since a previous run (replaced by the `--state` DB-backed lifecycle when both are given)
- **Evidence collection** -- CSV/JSON artefact files saved per check
- **Application scorecards (v2.39.0)** -- FR-2 from start to end: an application registry, findings attributed to an accountable owner, and a per-application scorecard. The scorecard states its own coverage. It shows excepted findings separately and does not hide them. It refuses a peer rank it cannot normalise. It shows every withheld figure with the reason in place of the number
- **Governance layer (v2.38.0)** -- ownership attribution, SLA/MTTR, a corrected composite Cloud Risk Score, KRA metrics that report `NOT_ESTABLISHED` and not a target they did not establish, a CI/CD guardrail gate with a *declared* failure mode, and forecasts that are not produced before their evidence exists. Built from a review of the Phase II SRS. The six specification defects it fixed are recorded in `CHANGELOG.md` and in four ratifiable documents under `docs/`
- **7122 backend tests** -- full test suite with mock boto3, no AWS credentials needed. It includes the hosted CNAPP platform and the coverage-close batches (WQL/Controls · policy-as-code · EDR/malware/DSPM ingest · non-AWS OCI registry). It also includes exposure, deep-plane, attack-path-scoring, Phase-5 effective-permissions/state/CIEM, Phase-6 side-scan version-comparator/OSV-matching/EBS-block-plane/backend-export, Phase-7 remediation/code-to-cloud false-positive/false-negative catalogs, and the detailed finding write-ups / `finding_catalog` rendering. A regression test backs every defect the adversarial-verification passes found

### Prerequisites (Live Scanner)

- **Python 3.10+** with `boto3` installed (`pip install boto3`)
- **AWS credentials** -- configured via `aws configure`, environment variables, or IAM role
- **IAM permissions** -- the executing identity needs the `SecurityAudit` AWS-managed policy (read-only)
- **Default region** -- `eu-west-1`; override via `--region` or `AWS_DEFAULT_REGION` environment variable

### Quick Start (Live Scanner)

```bash
# Run full audit (all 103 sections, 606 severity-mapped checks)
python -m engine.aws_live_scanner

# Target a specific region
python -m engine.aws_live_scanner --region us-east-1

# Run specific sections only (comma-separated, single argument)
python -m engine.aws_live_scanner --sections IAM,S3,VPC

# Run only the IAM privilege-escalation path analysis
python -m engine.aws_live_scanner --sections IAMPRIVESC

# Save JSON + HTML reports and evidence artefacts
python -m engine.aws_live_scanner --json report.json --html report.html --output-dir ./audit_output

# CI/CD: emit SARIF for GitHub code scanning and fail the build on HIGH+ findings
python -m engine.aws_live_scanner --sarif results.sarif --fail-on HIGH

# Push findings into AWS Security Hub (ASFF)
python -m engine.aws_live_scanner --asff findings.asff.json
aws securityhub batch-import-findings --findings file://findings.asff.json

# CNAPP: all regions, compliance scorecard, and export the identity security graph
python -m engine.aws_live_scanner --all-regions --compliance --graph graph.json

# Multi-account: scan every account in the Organization via an assumable read-only role
python -m engine.aws_live_scanner --org --assume-role OrganizationAccountAccessRole --json org.json

# Multi-account: scan an explicit account list with an ExternalId
python -m engine.aws_live_scanner --accounts 111122223333,444455556666 --assume-role AuditRole --external-id my-id

# Show only what changed since the last scan
python -m engine.aws_live_scanner --json today.json --baseline yesterday.json

# Network micro-segmentation: Layer-A SG analysis (SEG-01..06) runs automatically inside
# EXPOSURE; add the opt-in Layer-B VPC Flow-Log overlay (FLOW-01..03) for evidence-based
# scope-down. Needs the optional resource-scoped logs:StartQuery grant; fails open otherwise.
python -m engine.aws_live_scanner --sections EXPOSURE --flow-logs

# Verbose mode
python -m engine.aws_live_scanner --verbose
```

### CLI Reference (Live Scanner)

```
usage: aws_live_scanner.py [-h] [--region REGION] [--json FILE] [--html FILE]
                            [--sarif FILE] [--asff FILE] [--baseline FILE]
                            [--fail-on {CRITICAL,HIGH,MEDIUM,LOW}] [--output-dir DIR]
                            [--sections {IAM,S3,VPC,LOGGING,KMS,EC2,ECR,BACKUP,
                                         RDS,GLACIER,SNS,SQS,CLOUDFRONT,ROUTE53,
                                         BEDROCK,BEDROCK_AGENTS,LAMBDA,EKS,ECS,
                                         SECRETS,WAF,ELASTICACHE,OPENSEARCH,
                                         DYNAMODB,STEPFUNCTIONS,APIGATEWAY,ELB,
                                         EBS,REDSHIFT,EFS,ACM,SAGEMAKER,COGNITO,
                                         APIGATEWAYV2,IAMPRIVESC,EXPOSURE,VULN,THREAT,DATA,CORRELATE}]
                            [--all-regions] [--compliance] [--graph FILE]
                            [--org] [--accounts IDS] [--assume-role ROLE]
                            [--external-id ID] [-v] [--version]

options:
  --region REGION       AWS region to audit (default: eu-west-1)
  --json FILE           Write JSON report to FILE
  --html FILE           Write HTML report to FILE
  --sarif FILE          Write SARIF 2.1.0 findings to FILE (GitHub code scanning)
  --asff FILE           Write ASFF findings to FILE (AWS Security Hub import)
  --baseline FILE       Diff against a previous JSON report (new/resolved)
  --fail-on SEVERITY    Exit 1 only on a FAIL at/above this severity
  --output-dir DIR      Directory for evidence artefact files
  --sections SECTIONS   Run only the named sections (single comma-separated value)
  --all-regions         Sweep every enabled region for regional sections
  --flow-logs           Enable the opt-in VPC Flow-Log observed-traffic overlay
                        (FLOW-01/02/03) in EXPOSURE — needs an optional resource-scoped
                        logs:StartQuery grant; bills per GB scanned; fails open to FLOW-00
  --compliance          Print the per-framework compliance scorecard
  --graph FILE          Write the identity security graph to FILE (graph.json)
  --org                 Scan every ACTIVE account in the AWS Organization (needs --assume-role)
  --accounts IDS        Comma-separated account IDs to scan (needs --assume-role)
  --assume-role ROLE    Role name/ARN to assume in each target account
  --external-id ID      STS ExternalId for the assumed role
  -v, --verbose         Print each check as it runs
  --version             Show scanner version
```

### Security Checks Coverage (606 severity-mapped checks across 103 sections)

| Section | Check IDs | Description |
|---------|-----------|-------------|
| **IAM** | IAM-01/02, IAM-04/05/06/10 | Root MFA + access keys, console users without MFA, password policy, stale access keys, IAM Access Analyzer |
| **S3** | S3-01, S3-03, S3-05 | Account-level Block Public Access, per-bucket public access + ACLs + encryption |
| **VPC** | VPC-01, VPC-03 to 06 | Security groups with risky ports open to 0.0.0.0/0, VPC Flow Logs, NACL admin-port exposure, cross-account peering |
| **Network Micro-Seg** | **SEG-01 to 06** (Layer A), **FLOW-01 to 03** (Layer B, opt-in) | **Static SG micro-segmentation** (config-only, zero new grant): sensitive/non-web ports open to the world, ranges that are too wide, redundant/shadowed rules, unused SGs, SG-chaining to a world-open group, unrestricted egress that data can leave through; **observed-traffic overlay** (`--flow-logs`): evidence-based SG scope-down, removal of ports that are allowed but unused, reject-talker recon signals from VPC Flow Logs via CloudWatch Logs Insights (fail-open when the optional `logs:StartQuery` grant is absent) |
| **Logging** | LOG-01/03/04/05 | CloudTrail multi-region + validation, AWS Config, GuardDuty, Security Hub |
| **KMS** | ENC-03 | KMS customer-managed key rotation |
| **EC2** | EC2-04/05/06 | IMDSv2, public IP, EBS volume encryption |
| **ECR** | CNT-01 | ECR scan-on-push |
| **Backup** | BCK-01 | AWS Backup vaults and resource assignments |
| **RDS** | RDS-01 to 06 | Encryption, public access, backups, deletion protection, monitoring, public snapshots |
| **Glacier** | GLC-01 to 03 | Vault access policies, vault lock (WORM), SNS notifications |
| **SNS** | SNS-01 to 04 | SSE-KMS encryption, wildcard principal, HTTPS delivery, cross-account subscriptions |
| **SQS** | SQS-01 to 04 | SSE encryption, public access, DLQ, retention/visibility |
| **CloudFront** | CFN-01 to 05 | HTTPS-only, TLS version, WAF, access logging, origin protocol |
| **Route 53** | R53-01 to 05 | Query logging, DNSSEC, transfer lock, health checks, DNS firewall |
| **Bedrock** | BDR-01 to 05 | Model logging, guardrails, KMS encryption, VPC endpoint, IAM least privilege |
| **Bedrock Agents** | AGT-01 to 05 | Agent KMS encryption, execution role, KB security, Lambda security, guardrail attached |
| **Lambda** | LMB-01 to 09 | Public access, VPC config, plaintext secrets in env vars, deprecated runtimes, concurrency, code-signing enforcement, vulnerable packaged dependencies, unauthenticated function URLs, wildcard function-URL CORS |
| **EKS** | EKS-01 to 08 | Public API endpoint, control plane logging, secrets encryption, version, security groups, worker-node SSH, EKS-Fargate profile boundary, **authentication mode** |
| **KSPM** | KSPM-00 to 07 | **Agentless CIS-EKS (K8s side)** — anonymous RBAC bindings, wildcard/cluster-admin RBAC, default-SA automount, Pod Security Admission, default-deny NetworkPolicy, privileged/host pods (fail-open when the K8s API is unreachable) |
| **KIEM** | KIEM-01 to 04 | **K8s identity/entitlement** — over-broad AWS→K8s cluster-admin grants (EKS Access Entries), namespace-admin/secret-read, and **IRSA / Pod-Identity cross-plane** (ServiceAccount → AWS role → admin / most sensitive data) |
| **ECS** | ECS-01 to 08, **FARGATE-01/02** | Privileged containers, root user, log drivers, plaintext secrets, writable rootfs, host-namespace/hostPath escapes, dangerous caps; **running Fargate tasks added to the attack-path graph** + public-task-IP exposure |
| **Secrets Manager** | SEC-01 to 04 | Rotation enabled, rotation frequency, KMS (CMK vs managed), unused secrets |
| **WAF** | WAF-01 to 04 | Web ACL presence, logging, rules count, default action |
| **ElastiCache** | ELC-01 to 04 | Encryption at rest, encryption in transit, AUTH token, auto failover |
| **OpenSearch** | OSR-01 to 05 | HTTPS enforcement, encryption at rest, node-to-node, VPC deployment, fine-grained access |
| **DynamoDB** | DDB-01 to 04 | CMK encryption, point-in-time recovery, billing mode, deletion protection |
| **Step Functions** | SFN-01 to 03 | Execution logging, X-Ray tracing, KMS encryption |
| **API Gateway** | APIGW-01 to 08 | Stage access/execution logging, WAF association, cache data encryption, X-Ray tracing, unauthenticated public methods, stage throttling, TLS 1.0 security policies on APIs and custom domains, API-key-only methods whose backend reaches the most sensitive data or admin |
| **Load Balancing** | ELB-01 to 05 | Access logging, HTTP→HTTPS redirect, TLS policy strength, deletion protection, drop invalid headers |
| **EBS** | EBS-01 to 04 | Encryption by default, unencrypted volumes, unencrypted snapshots, public snapshots |
| **Redshift** | RS-01 to 05 | Encryption at rest, public access, audit logging, enhanced VPC routing, default admin username |
| **EFS** | EFS-01 to 03 | Encryption at rest, in-transit TLS policy, automatic backups |
| **Certificate Manager** | ACM-01 to 03 | Certificate expiry, key algorithm strength, unused certificates |
| **SageMaker** | SM-01 to 07 | Notebook direct internet access, root access, KMS volume encryption, VPC deployment; Studio-domain public egress + home-EFS CMK; endpoint-config storage CMK |
| **Cognito** | COG-01 to 04 | User-pool MFA enforcement, password policy strength, advanced security (threat protection), deletion protection |
| **API Gateway v2** | AGW2-01 to 03 | HTTP API stage access logging, route authorization, default throttling |
| **IAM Privilege Escalation** | IAMPE-01 to 20 | Resource-aware escalation-path analysis across all principals (findings scoped account-wide vs resource-scoped): policy-version/attach/inline-policy abuse, login-profile & access-key hijack, trust-policy edits, PassRole→(EC2/Lambda/Glue/CFN/SageMaker), UpdateFunctionCode, SSM, sts:AssumeRole-on-\*, full-admin |
| **DSPM (most sensitive data)** | DSPM-01/02/03 | **Tag-based data classification** (no Macie needed) for RDS/Aurora/DocDB/Neptune/Redshift/DynamoDB/EFS/OpenSearch/Kinesis/MemoryDB/FSx/Timestream: most-sensitive marking + public reachability + `CAN_READ_DATA` reader edges; public resource-policy exposure |
| **AWS-resident secrets** | SECRET-01/02/05 | Plaintext SSM `String` params that look secret, `SecureString` managed-key-vs-CMK, and a `Secret` node marked as most sensitive + the internet→role→secret reader path (metadata only, never a `GetSecretValue`) |
| **AI-SPM** | AISPM-01/02/03, AIPATH-01 | **How much an AI resource's execution role can reach**: privilege-escalation-capable (AC-6), reaches the most sensitive data (AC-3), no network isolation (SC-7), and the conditional **AIPATH-01** (an AI resource that has both unrestricted egress and a role that can escalate or read the most sensitive data. It is reported as capability, not as an observed route: no inbound reachability is claimed) |

### Compliance Framework Mapping

Every finding is tagged with applicable controls from:

| Framework | Coverage |
|-----------|----------|
| **CIS AWS Foundations Benchmark v7.0.0** | All 70 recommendations across Organizations/IAM, Storage, Logging, Monitoring and Networking — see [docs/CIS_FOUNDATIONS_BENCHMARK.md](docs/CIS_FOUNDATIONS_BENCHMARK.md) |
| **PCI DSS v4.0** | Requirements 1, 2, 3, 4, 6, 7, 8, 10, 11, 12 |
| **HIPAA** | 164.308, 164.312 (access control, audit, transmission, encryption) |
| **SOC 2 Type II** | CC6 (logical access), CC7 (monitoring), A1 (availability) |
| **NIST 800-53 Rev 5** | AC, AU, CM, CP, IA, SC, SI families |

### Risk Scoring

The scanner computes a **posture score** from 0-100:

```
Score = 100 − (CRITICAL × 15  +  HIGH × 5  +  MEDIUM × 2  +  LOW × 0.5)
```

| Grade | Score Range |
|-------|-------------|
| **A** | 90 -- 100 |
| **B** | 80 -- 89 |
| **C** | 70 -- 79 |
| **D** | 60 -- 69 |
| **F** | 0 -- 59 |

### CI/CD & AWS Security Hub Integration

The live scanner emits **SARIF 2.1.0** (GitHub code scanning) and **ASFF** (AWS
Security Hub), and gates pipelines via `--fail-on`:

```yaml
# .github/workflows/aws-audit.yml
jobs:
  aws-security-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write          # required to upload SARIF
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::<ACCOUNT>:role/security-audit
          aws-region: eu-west-1
      - run: pip install boto3
      - run: python -m engine.aws_live_scanner --sarif results.sarif --fail-on HIGH
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

- **SARIF** maps severity → level (CRITICAL/HIGH → `error`) and sets
  `security-severity` so findings appear in the GitHub Security tab.
- **ASFF** imports into Security Hub: `python -m engine.aws_live_scanner --asff f.json &&
  aws securityhub batch-import-findings --findings file://f.json` (≤100/call).

**Shift-left IaC gate (no cloud, no hub).** The **offline** IaC scanner
(`aws_offline_scanner.py`) is the PR gate that stays inside the charter. It is pure local static
analysis, with no AWS credentials and no network. It emits **SARIF 2.1.0 with a real `file:line`**:
annotations are placed on the Terraform/CFN line at fault, not as a file-level note. It gates via
**`--fail-on <severity>`** and **`--policy <file>`** (the pure-Python policy engine over the
findings). The [`overwatch-iac-gate`](.github/actions/overwatch-iac-gate) composite Action wraps it.
The Action has no egress (the *opposite* of the `overwatch-image-scan` ingest action: it POSTs nothing):

```yaml
- uses: ./.overwatch/.github/actions/overwatch-iac-gate
  with: { path: infra/, fail-on: HIGH, policy: infra/policies.json }
```

Exit codes: `0` clean · `1` gate breach (a finding ≥ threshold or a fired policy) · `2`
usage/environment error. An [`ide/`](ide) VS Code **reference stub** runs the same offline scanner
on the open file and shows the findings inline as diagnostics (shell-only, no network use).
- **Drift tracking**: `--baseline prev.json` prints only NEW and RESOLVED findings.

---

## MonitorCloud — Hosted CNAPP Platform (multi-account, agentless)

**MonitorCloud** is the product name for this CNAPP. It is the attack-path-graph layer. It
reduces a whole AWS estate to a short ranked list of internet → exposed workload
→ exploitable CVE → over-privileged role → most-sensitive-data paths, and names the
**choke point** whose fix cuts the most paths.

In addition to the CLI, MonitorCloud ships a **self-hosted platform backend** for onboarding and
continuously scanning many AWS accounts. This is the Wiz/Orca model. It is agentless and uses no
access keys.

### Architecture: hub-and-spoke

One **hub** reaches every onboarded **spoke** account. The hub is an EC2 instance running the
FastAPI service + worker + Postgres/SQLite state, in a dedicated security account. It reaches a
spoke by assuming a **read-only cross-account role** (`CnappScannerRole`). That role trusts only
the hub role, under a per-account `sts:ExternalId` (confused-deputy guard). Region and AZ do not
matter to the API scan. Control-plane endpoints are reachable from anywhere, and the hub's own AZ
never limits coverage.

### Onboarding

There are three ways to onboard:

- Deploy the single-account CloudFormation stack
  ([`deploy/cnapp-scanner-role.yaml`](deploy/cnapp-scanner-role.yaml)) via a one-click
  Launch-Stack URL.
- Apply the equivalent **Terraform module**
  ([`deploy/terraform/scanner-role/`](deploy/terraform/scanner-role/)). A structural test keeps it
  byte-equivalent to the CFN.
- Connect an entire **AWS Organization** with a service-managed **StackSet**
  ([`deploy/cnapp-stackset.md`](deploy/cnapp-stackset.md)) that auto-enrolls current and future
  member accounts.

The role attaches only **SecurityAudit + ViewOnlyAccess**. This is read-only access to
configuration/IAM, never to workload data.

### Air-gapped, zero-telemetry packaging

MonitorCloud makes **zero** telemetry calls, calls back to the vendor, or update-check
calls. Every egress is an AWS API or a seam that the operator configures and opts in to (see
[`NETWORK.md`](NETWORK.md), enforced by `tests/test_zero_telemetry.py`). It is packaged for **fully
offline** deployment with:

- a multi-stage [`Dockerfile`](Dockerfile) that installs from a pre-downloaded wheelhouse
  (`--no-index`);
- [`scripts/build_offline_bundle.sh`](scripts/build_offline_bundle.sh) (one transfer tarball);
- [`docs/AIRGAP_RUNBOOK.md`](docs/AIRGAP_RUNBOOK.md) (AWS via VPC endpoints, vuln bundle from disk).

It is listed on **AWS Marketplace** as a self-hosted container product
([`deploy/marketplace/`](deploy/marketplace/)). It is priced on *accounts under management*
(metered), with a contract SKU for air-gapped buyers.

### Backend modules

Pure, dependency-injected, offline-testable:

| Module | Role |
|--------|------|
| `cnapp_onboarding.py` | Mint ExternalId (stored as a secret *reference*), build the CFN launch URL/CLI |
| `cnapp_validate.py` | `validate_connection`: assume → account-match hard stop → read canary → org list; health + backoff |
| `cnapp_registry.py` | `AccountRegistry` (accounts / scan_jobs / connection_health) over the dual-dialect state store |
| `cnapp_service.py` | `PlatformService` facade + `serialize_scanner` + org rollup |
| `cnapp_worker.py` | Async scan-job execution (traps engine exit, pre-validates creds, TOCTOU re-check) |
| `cnapp_api.py` | FastAPI routes + **workspace-scoped** RBAC (fail-closed; `Principal` from an injected IdP-claims hook or the legacy-role shim; `account_gate` tenant isolation → 404), guarded import |
| `cnapp_workspace.py` | **Multi-tenancy (MSSP)** — `WorkspaceStore`: workspaces / members / platform-admins CRUD + the account↔workspace binding read helpers the isolation gate uses |
| `cnapp_metering.py` | **Usage metering** — fail-open `MeteringStore` (append-only, exactly-once ledger); billable = *accounts under management* (`account.active` monthly gauge) + idempotent `reconcile` |
| `cnapp_connectors.py` | **Connector framework** — route findings to Jira / Slack / PagerDuty / Splunk / webhook (pure renderers + injected `http_post` seam + rules engine + idempotent delivery ledger) |
| `compliance_crosswalk.py` | **Compliance breadth** — sourced NIST 800-53 → 30+ framework crosswalk loader (accuracy-gated, fail-open); `aws_live_scanner.crosswalk_scorecard` derives per-framework coverage |
| `aws_ingest.py` | **External-vuln ingest** — pure SARIF/CycloneDX/SPDX parsers (per-tool adapters) → assign each CVE to the graph node that owns it → enrich from MonitorCloud's own OSV/EPSS/KEV bundle → run reachability again, so CVEs rank by attack-path exploitability, not CVSS |
| `aws_copilot.py` | **Grounded-RAG copilot** — self-contained BM25 retrieval over the account's own scan (findings / paths / choke points); extractive-by-default (it abstains and does not invent an answer), optional injected LLM seam |
| `aws_aispm.py` | **AI-SPM pillar** — pure classifiers for how much an AI resource's execution role can reach (privesc-capable / reaches-crown-data / no-network-isolation), joined onto the graph post-clobber; emits `AISPM-01..03` + the conditional `AIPATH-01` |
| `aws_cdr.py` | **CDR-lite** — normalize GuardDuty / Security Hub ASFF / CloudTrail-anomaly detections, add them to the stored graph as `THREAT_ON`, run reachability again, so a detection on a path from the internet to the most sensitive data or admin escalates to a ranked **incident** (reuses `aws_ingest` predicates; no `aws_correlate` change) |
| `aws_edr.py` | **Runtime-sensor (EDR/CWPP) ingest** — the substitute for a runtime sensor that stays inside the charter: normalize the customer's EXISTING CrowdStrike / Falco / GuardDuty-Runtime / OCSF output → detections go through the `aws_cdr` `THREAT_ON`/incident path; a sensor-inventory feed drives `runtime_monitored` coverage. Pure; reuses `aws_cdr`/`aws_correlate` read-only (no sensor, no `aws_correlate` edit) |
| `aws_malware.py` | **Malware-finding ingest** — normalize the customer's EXISTING malware scan output (Amazon GuardDuty Malware Protection, ClamAV, YARA) → add as `THREAT_ON` → reachability-ranked malware incident (`MAL-01/02/03`, incl. the malware∩DSPM cross-engine match in a most-sensitive data store). EICAR/test-signature suppression. Pure; reuses `aws_cdr`. Native scanning over file bytes stays deferred (EBS filesystem parse) |
| `aws_dspm.py` | **DSPM read-surface** — normalize the already-collected `sensitivity` signal (Macie score / classification tags) into `data_types` (PII/PCI/PHI/…) + a tier at read time, and compute the inventory of the most sensitive data + exposure + a classification-coverage gap over the STORED graph. Pure; no new scan, no file-content read, `aws_correlate` untouched |
| `aws_forensics.py` | **Cloud-forensics timeline** — reconstruct who did what, and when, around a resource from read-only CloudTrail management events, correlated with graph / findings / detections; fail-open `FORENSIC-00` behind an injected seam |
| `aws_wql.py` | **WQL graph query** — a typed, bounded JSON query language compiled to the frozen `aws_graph` traversal primitives (no free Gremlin / Neptune / `eval`). `parse()` is the security boundary (rejects any unknown field/op/predicate/prop → `WQLError`); `evaluate()` returns deterministic `(kind,id)`-sorted node rows. Mirrored byte-for-byte in `frontend/src/lib/wql.ts` for SAMPLE==LIVE, guarded by a cross-language parity fixture |
| `aws_controls.py` | **Saved-query-as-Control** — pure transform of a matched WQL result into a display-only `WARN` finding (`status=WARN` → never touches the FAIL-only posture score); mirrored in `frontend/src/lib/controls.ts` |
| `aws_policy.py` | **Policy-as-code engine** (the Rego/OPA substitute that stays inside the charter; a Go binary would break zero-telemetry/air-gap) — a closed, typed pure-Python DSL extending Controls with a **finding-catalog predicate** (compliance-as-code: match by check_id/section/severity/compliance) + a graph clause (WQL) combined `any`/`all`; a firing rule overlays a display-only `WARN` `POLICY-xx` finding. Config-driven (`CNAPP_POLICIES`); mirrored in `frontend/src/lib/policy.ts` |
| `aws_registry_oci.py` | **Non-AWS OCI registry pull adapter** — pure Docker Registry v2 client (parse-ref / WWW-Authenticate Bearer token exchange / manifest + manifest-list / tag enumeration / layer-blob pull) driven entirely by injected `aws_layer_fetch` seams; fail-**closed** on a partial rootfs (zstd/undecodable/truncated/over-budget); covers GHCR / Docker Hub / Harbor / ACR / Google Artifact Registry / Quay / JFrog Artifactory / Sonatype Nexus / Mirantis MSR; keeps a multi-platform image's index digest |
| `cnapp_registries.py` | **Registries managed in the console** (schema v57) — stored definitions checked by the same parser as `CNAPP_REGISTRIES`, the credential kept only as a secret reference, labels, JFrog Cloud hosts, every registry's latest scan (completed only when nothing fell short) and scheduled scans |
| `cnapp_dashboard.py` | **Organization dashboard** — what each data source covers, compliance by framework across every cloud, trends, runtime analytics, the arrangeable Overview layout (schema v55), imported DAST reports (schema v56) and secrets in connected code |
| `cnapp_ai_dashboard.py` | **AI security dashboard** — one list of AI check prefixes per cloud, AI assets from the stored graphs and runner reports, AI findings, the stored AI inventory roll-up, and the runtime AI control's verdicts by rule, target, principal and day |
| `cnapp_ai_inventory.py` (engine) | **Stored AI inventory** — the Bedrock agents (model, guardrail, knowledge bases, action groups), knowledge bases, AgentCore estate and gateway targets an AWS scan read, kept as the payload's `ai_inventory`; nothing it records is read twice |
| `cnapp_dast.py` (engine) | **Imported DAST** — a ZAP Traditional JSON report parsed into findings, keeping no query string, parameter, attack or evidence; MonitorCloud never probes an application (D20) |
| `k8s_image_vulns.py` (engine) | **Vulnerable images on Kubernetes attack paths** — a pod's running image and its most exploitable CVEs (from the in-cluster runner and the registry scans), drawn so the shared correlator scores the pod's path as exploitable |
| `aws_registry_connectors.py` | **Registry-connector config layer** — parse/validate `CNAPP_REGISTRIES`, resolve a `secretsmanager://`/`ssm://` secret-ref to credentials transiently, host-qualify + host-consistency-guard refs, orchestrate enumerate→pull→side-scan, and mask the secret out of API views. Pure |

### HTTP API surface

All routes delegate to `PlatformService`. Admin routes stay on the private
hub control plane. `POST /accounts` (onboard → launch URL), `POST /accounts/{id}/validate`,
`GET /accounts`, `POST /scans`, `GET /scans/{job_id}`,
`GET /accounts/{id}/summary|issues|findings|paths|graph`, `GET /org/overview`, `GET /org/findings`;
**graph query (WQL)** — `POST /accounts/{id}/graph/query` (typed query → matching nodes; malformed → 400),
`GET /accounts/{id}/graph/blast-radius`, `GET /projects[/{id}]`, `GET /controls`, `GET /policies`;
**copilot** — `POST /accounts/{id}/copilot`, `POST /org/copilot`;
**ingest** — `POST /accounts/{id}/ingest`, `GET /accounts/{id}/vulns[/{cve}]`, `GET /org/vulns`;
**CDR** — `POST /accounts/{id}/detections`, `GET /accounts/{id}/{detections,incidents}`,
`POST /accounts/{id}/detections/refresh`, `GET /org/incidents`;
**runtime (EDR)** — `POST /accounts/{id}/edr/ingest` (ingest tier; sensors + detections),
`GET /accounts/{id}/edr/coverage`, `GET /org/edr/coverage`;
**malware** — `POST /accounts/{id}/malware/ingest` (ingest tier; GuardDuty-Malware / ClamAV / YARA);
**data (DSPM)** — `GET /accounts/{id}/data/inventory`, `GET /org/data/inventory`;
**forensics** — `GET /accounts/{id}/forensics/timeline`;
**supply-chain** — `GET /accounts/{id}/sbom/{subjects,snapshots,diff}`,
`GET /accounts/{id}/components`, `GET /accounts/{id}/license-findings`, `GET /accounts/{id}/vex`;
**non-AWS registries** — `GET /registries` (secret-masked, `?label=`), `GET /registries/images`
(the latest stored scan, each image marked running or not in a scanned cluster),
`POST /registries/{id}/scan` (admin — a live agentless pull + side-scan),
`POST /registries`, `PUT/DELETE /registries/{id}` (admin — registries managed in the console),
`POST /registries/patterns/test` (which include/exclude patterns keep one `repository:tag`);
**organization dashboard** — `GET /org/coverage`, `GET /org/compliance/frameworks`,
`GET /org/trends?days=7|30`, `GET /org/runtime?window_hours=`, `GET /org/dast`,
`GET /org/code-secrets`, `GET /org/running-vulnerable-images`,
`GET/PUT/DELETE /me/overview-layout`, `GET/POST /scopes/{uid}/dast` (ZAP report import);
**AI security** — `GET /org/ai/posture` (AI assets, AI findings, the stored AI inventory),
`GET /org/ai/runtime?days=7|30|60` (roll-ups of the runtime AI control's verdicts);
**connectors** — `POST/GET /connectors`, `PUT/DELETE /connectors/{id}`,
`POST /connectors/{id}/{enable,rotate-secret,test}`, `.../rules` CRUD,
`POST /connectors/rules/preview` (dry-run), `POST /accounts/{id}/notify`,
`GET /connectors/{id}/deliveries`, `GET /notifications`;
**multi-tenancy** — `POST/GET /workspaces`, `GET/PUT/DELETE /workspaces/{ws}`,
`GET/POST /workspaces/{ws}/members`, `DELETE /workspaces/{ws}/members/{principal}`,
`GET/POST/DELETE /admin/platform-admins`, `GET /workspaces/{ws}/usage`,
`GET /admin/usage`, `POST /admin/usage/reconcile`.

### Multi-tenancy (MSSP)

One hub serves many tenant **workspaces**. Each is isolated: a principal in
workspace A can never read/write/scan/meter workspace B, and a cross-tenant object returns 404.
Each is metered (billable = accounts under management). RBAC is workspace-scoped. An injected
`current_principal` hook maps an authenticated caller (IdP/JWT claims) to `{workspace_id: role}`
memberships + an optional platform-superadmin. The target workspace is sent in an `X-Workspace-Id`
header. A **default workspace** holds every account of a single-tenant deployment, so the console
and the legacy single-role auth hook keep working unchanged.

### Continuous scanning and drift digests (CTEM)

Set a per-account scan **cadence** (hourly /
daily / weekly / custom) and MonitorCloud scans on a schedule. A `scheduler_tick` enqueues the
accounts that are due and drains the queue. A failing scan backs off exponentially and never
flaps. Each scan is added to the finding-lifecycle store (**drift / trend / MTTR**). One
**drift digest** is delivered per scan through the connectors, to the connectors that opt in
(`config.digest`). The digest says *"what changed since last scan"*: new / resolved / reopened,
posture Δ, newly-exposed on an attack path, SLA breaches, compliance drift. Digests are
**idempotent** per window (a separate `digest_log` ledger; a failed one is retried). They are
sent only on **material change**, so a scan with no material change sends nothing. The console
shows a "What changed" + posture-trend card, a per-account cadence
selector, and a digest toggle per connector. Routes: `POST /scans/schedule-tick`,
`PUT /accounts/{id}/schedule`, `GET /accounts/{id}/{trend,mttr,drift}`, `GET /digests`,
`POST /accounts/{id}/digest/preview`.

### Compliance breadth: 30+ frameworks

Every check is tagged
with a **NIST 800-53 Rev 5** control. So MonitorCloud does not tag every check by hand against
every regime. It cross-walks its 38 in-use NIST controls to **34 more frameworks** (ISO
27001:2022, FedRAMP, NIST 800-171 / CMMC, NIST CSF 2.0, PCI-DSS 4.0, SWIFT, DORA, HIPAA,
HITRUST, GDPR/CCPA, CSA CCM v4, CIS Controls v8, COBIT, NIS2, ATT&CK-Cloud, …) and **derives**
coverage transitively. Each derived control reads *"satisfied via NIST 800-53 AC-3
(crosswalk)"* with a per-mapping **confidence tier** and authoritative **source** citations.
The crosswalk was sourced from published authoritative mappings and **web-verified by an
adversarial review**, which found and fixed real mapping errors. A CI accuracy validator gates
the shipped data (no fabricated ids, no native-framework targets). The 5 directly-tested
frameworks keep their per-check tags and are byte-identical. Derived data is **informational**
(confirm scope with your assessor). Routes (viewer): `GET /compliance/frameworks`,
`GET /compliance/crosswalk`, `GET /accounts/{id}/compliance?min_confidence=`, `GET /org/compliance`.
Shown in the console **Compliance** screen (directly-tested vs crosswalk-derived, family +
confidence filters, per-control provenance, source links).

### Connectors

Notify your own tools (agentless, read-only on targets). MonitorCloud can
route findings to the **operator's own** Jira Cloud, Slack, PagerDuty (Events v2), Splunk
HEC, or a signed generic webhook. A rules engine controls the routing (severity floor / section /
check glob / account glob / on-attack-path / framework). It makes **no** AWS call against a
scanned account. The only outbound traffic is HTTP to the operator's endpoints. Every credential
is stored **only as a `secretsmanager://`/`ssm://` reference** (never plaintext, never returned
over the API). Connectors are **admin-only, disabled by default**. Delivery is
**idempotent**: a re-scan never re-sends an unchanged finding, and a failed send is retried.
Configured from the console **Settings → Integrations** screen (add/test/enable, per-connector
routing rules with a dry-run preview, and a deliveries audit log).

### External vulnerability ingest

Rank CVEs by reachability, not CVSS. Upload the
output of *any* SCA scanner: **SARIF** (Trivy / Grype / Snyk), **CycloneDX** (with a
`vulnerabilities[]` array or VEX `analysis.state`), or **SPDX / Syft** SBOMs. MonitorCloud then
does three things with each CVE:

- It **owns** the CVE against the AWS resource it belongs to.
- It **dedups** it across sources (one row per `(account, node_id, cve)`; N reporters = a
  `sources` set-union).
- It **enriches** it from the **same** OSV / EPSS / KEV bundle a native side-scan uses, so
  KEV/EPSS/exploit are byte-identical, never inferred from the doc.

The owned CVE is attached as a `HAS_VULN` edge and the attack-path engine is **run again**. A
membership check on the stored paths would always miss the path that a newly-reported KEV
reveals. So an ingested KEV on an internet-exposed host with a path to the most sensitive data
gets the same CRITICAL as a native one, and a high-CVSS but **unreachable** CVE ranks as noise.

VEX `not_affected` / `false_positive` is **suppress-but-track**: owner VEX outranks a scanner's
"exploitable", and the row is kept and counted, so it never becomes a gap that nobody can see. A
**SAST** SARIF run (CodeQL / Semgrep) carries no CVE, so it is routed to the dedicated SAST lane
(below) and not to the CVE lane. It is never dropped and never mixed in.

Reachable survivors go into the existing connectors as two check-level aggregates (`VULN-ING-KEV` / `VULN-ING`),
and a newly-reachable KEV is carried by the drift-digest `newly_on_path` signal. Read-only on
scanned accounts: it works only from the uploaded doc + the stored graph. Routes: `POST
/accounts/{id}/ingest` (admin), `GET /accounts/{id}/vulns` (ranked, faceted by KEV / on-path /
source / band), `GET /accounts/{id}/vulns/{cve}`, `GET /accounts/{id}/ingest/docs`, `POST
/accounts/{id}/vulns/refresh` (admin), `GET /org/vulns`. Shown in the console
**Vulnerabilities** screen. This is an inventory organised by reachability (the reachability
chip, not CVSS, is the most prominent element) with a SARIF/CycloneDX/SPDX upload control and an
Overview summary (*N external CVEs · M reachable · K reachable-KEV*).

### Static-analysis (SAST) ingest: CodeQL / Semgrep

Rank code-level weaknesses by reachability, the same way CVEs are ranked. A SAST SARIF run
names a `ruleId` and a source location, not a CVE or a package, so it never belonged in the
CVE lane. It is routed to a dedicated **SAST lane** and **bound to the cloud resource the
code is deployed to**. This uses the same `resolve_owner` path a container finding uses: an
explicit `target_resource` ARN, or the SARIF's own subject. Each weakness is placed on the
attack-path graph as a `HAS_WEAKNESS` edge to a `CodeWeakness` annotation node. This is
deliberately **not** a traversable escalation edge, because a static weakness is not a
capability an attacker holds. So it **never fabricates an attack path**. It is applied as a
read-time overlay, so the original `graph_full` seed is not changed. A finding is ranked by its
severity (or `security-severity` CVSS) **amplified by the reachability of the resource it sits
on**. A SQL-injection sink on an internet-exposed host with a path to the most sensitive data
ranks high. The same rule on an isolated function ranks as noise. CWE is recovered from the
rule's tags/properties. Read-only on scanned accounts.
Routes: `POST /accounts/{id}/ingest` (the same upload; SAST is auto-detected), `GET
/accounts/{id}/sast` (ranked, faceted by CWE / on-path / tool / band). Shown in the console
**Findings** screen under a **Code** tab (added to the `finding_catalog` grouped by CWE,
display-only) and in the Graph Explorer as `CodeWeakness` nodes on their owning resources.

The scanners themselves run in the **overwatch-scan runner** ([`deploy/scan-runner`](deploy/scan-runner/README.md)):

* Opengrep, with MonitorCloud-authored rules;
* Gitleaks;
* Trivy;
* Syft;
* Checkov.

It is started from CI by one thin wrapper per platform ([`deploy/ci`](deploy/ci/README.md)):

* GitHub Actions ([`.github/actions/overwatch-scan/`](.github/actions/overwatch-scan/));
* GitLab;
* Jenkins;
* Azure DevOps;
* Bitbucket;
* CircleCI;
* CodeBuild/CodePipeline;
* Cloud Build;
* Harness.

Every wrapper follows the same rules:

* the image is pinned by digest;
* the token is taken from the platform's secret store and never put on a command line;
* the runner's exit code passes through unchanged: 0 complete, 1 findings, 2 incomplete,
  which is never a pass.

[`.github/actions/overwatch-sast-scan/`](.github/actions/overwatch-sast-scan/) now only
posts a SARIF file you already have, such as a CodeQL upload. It no longer runs Semgrep,
because its default was Semgrep's registry rules, which MonitorCloud may not ship.

### Supply-chain ingest: SBOM diff, license, VEX

The same ingest seam also **owns the software bill of materials** itself, not only the
CVEs inside it. Each uploaded **CycloneDX / SPDX / Syft** SBOM is stored as an
**account-scoped snapshot**. `aws_ingest.py` walks the doc, including bom-ref-less and
nested components, and creates a canonical `purl` identity per component. So MonitorCloud can
answer three supply-chain questions no single scan can:

- **SBOM diff over time** (`aws_sbom_diff.py`): compare two snapshots of the *same subject*
  (image / repo) and get **added / removed / changed** components. "Changed" shows
  both **version** and **license** transitions. Snapshots are keyed `f"{account}:{doc_id}"`,
  so two accounts pushing the same image never collide. A tie on ingest epoch is broken
  deterministically (newest `snapshot_id` wins).
- **License policy** (`aws_license.py`): every component's declared license is **normalized
  to an SPDX id** and put into a **category** (permissive / weak-copyleft / strong-copyleft /
  network-copyleft / proprietary / unknown). It is then checked against a policy (deny / warn /
  allow). The policy's compound `AND`-expressions are parenthesized, so a mixed
  `(MIT AND GPL-3.0)` clause cannot be judged wrongly without any warning. Shown as
  **license findings** per account.
- **VEX** (`aws_vex.py`): ingest **OpenVEX** and **CSAF-VEX** documents. A vendor
  `not_affected` / `fixed` statement is applied **product-wide only** (never purl-blindly, so
  one component's VEX cannot over-suppress an unrelated CVE). It is recorded to a
  `vex_statements` ledger and goes through the same suppress-but-track path as inline
  CycloneDX VEX.

State lives in four new tables (`sbom_snapshots`, `sbom_components`, `sbom_snapshot_cves`,
`vex_statements`; `SCHEMA_VERSION` 8, dual sqlite/Postgres). CI/CD pipelines push
SBOMs with a **machine token**, so ingest has its **own RBAC tier** below admin
(`viewer < ingest < admin`). A pipeline can `POST /accounts/{id}/ingest` but cannot read another
tenant's graph or change connectors. A **shell-only GitHub Action**
([`.github/actions/overwatch-image-scan/`](.github/actions/overwatch-image-scan/)) builds an
image SBOM and pushes it in one CI step. Read routes (viewer):
`GET /accounts/{id}/sbom/{subjects,snapshots,diff}`, `GET /accounts/{id}/components`,
`GET /accounts/{id}/license-findings`, `GET /accounts/{id}/vex`. Shown in the console
**Supply Chain** screen (snapshot picker + diff, component inventory with license chips,
license-policy findings, VEX ledger).

**Agentless ECR registry enumeration + opt-in layer-pull.** In addition to CI-pushed SBOMs,
MonitorCloud scans the registry itself. **Tier A** (always on, no new grant) widens the native
ECR scan-finding sweep from the newest image to the newest-N *tagged* images per repo (bounded
per repo + a per-scan aggregate budget). **Tier B** is opt-in and **two-key**: it needs the
`--side-scan-images` flag *and* the `CnappImageLayerPull` grant (repo-scoped, tag-gated on
`cnapp:imagescan`). It pulls image layers, rebuilds the rootfs, and runs MonitorCloud's own
SBOM→OSV pipeline (Inspector-independent). It is fail-closed on a partial/corrupt rootfs. The
layer bytes are fetched through one hardened, allowlisted `aws_layer_fetch.http_get` (HTTPS +
`*.amazonaws.com` only, re-validated on every redirect). Native (`ecr-native-scan`) and own-SBOM
(`ecr-sidescan`) CVEs **meet on the same `ECRImage` node** (split by a `scan_source` chip) and
are stored as diffable snapshots. A **registry-only** image (not deployed) carries `HAS_VULN`
but never enters an attack path. It ranks shift-left, never a false CRITICAL
(`aws_correlate.py` stays frozen). Read routes `GET /accounts/{id}/registry/{repos,images}`.
There is a **Registry** tab on the Supply Chain screen (deployed vs registry-only, scan-source
chips, a "not reachable" label).

**Non-AWS registry connectors (GHCR / Docker Hub / Harbor / ACR).** The same agentless pull +
own-SBOM→OSV pipeline extends to a customer's non-AWS OCI registries. An operator declares a
connector in `CNAPP_REGISTRIES` (`[{connector_id,type,host?,auth?,username?,secret_ref?,images?,
repositories?,workspace_id?}]`, JSON or file path; disabled-by-default; a credential is a
`secretsmanager://` / `ssm://` **reference**, never plaintext; a connector belongs to one
workspace, `ws-default` when unset, and only that workspace lists or scans it). `aws_registry_oci.py` uses the standard Docker
Registry v2 **Bearer-realm token exchange**. One adapter covers GHCR, Docker Hub, Harbor, and ACR
(including ACR's service-principal, which authenticates as plain Basic), so there is no
per-registry auth code. The pull reuses the SAME hardened egress file
(`aws_layer_fetch.registry_request` / `registry_blob_get`), so the zero-telemetry allowlist does
**not** grow. It runs under a **per-call host allowlist** (the config host + the auth realm
learned at runtime; never "any https"). A blob 3xx is followed only to an HTTPS host that is not
an SSRF target (IMDS / cloud-metadata / loopback / any private address refused, IP-literal
encodings normalised). The `Authorization` header is removed on any cross-host hop. Pulled images
run through the registry-agnostic `scan_pulled_layers`. It is shared with ECR, so the
fail-closed-on-partial-rootfs contract cannot differ between them: a zstd/undecodable/truncated
layer set fails **closed**, never a false clean. A host-consistency guard refuses any ref that
resolves off the connector's host, so a credential can never be sent to a third-party registry.
Results are **display-only** (never posture
or the frozen attack-path graph). Routes `GET /registries`, `GET /registries/images`,
`POST /registries/{id}/scan` (admin); a **Registries** console screen (`aws_registry_connectors.py`
config layer; `frontend/src/routes/Registries.tsx`).

**Named registry kinds and include/exclude patterns (P0.7).** Five more `type`s use the same
token exchange. Each has its vendor's rules held as data in `hub/aws_registry_kinds.py`:

| `type` | Host | Credentials | Discovery (`"discover": true`) |
|---|---|---|---|
| `gar` | `LOCATION-docker.pkg.dev` (required) | `username` `_json_key` (key file), `_json_key_base64` or `oauth2accesstoken` (60-minute token), or `auth: token` with an access token; a key is shape-checked before it is sent | refused: Google documents no `/v2/_catalog`; list `PROJECT/REPOSITORY/IMAGE` paths in `repositories` |
| `quay` | `quay.io` by default, or Red Hat Quay | anonymous, or a robot account `namespace+robot` | `/v2/_catalog`, the repositories the credential can read |
| `artifactory` (`jfrog`) | required | anonymous or Basic (user + password / access token) | the REST "List Docker Repositories" under `/artifactory/api/docker/<repo_key>` |
| `nexus` | required (with the connector port, for the port layout) | anonymous or Basic (Docker Bearer Token Realm enabled) | `/v2/_catalog` (port and repository layouts) |
| `dtr` (`msr`) | required | anonymous or Basic | `/v2/_catalog`, which MSR/DTR serves to an administrator |

`config.layout` picks Artifactory's access method (`repository_path` with `config.repo_key`, the
default; `api` for `/artifactory/api/docker/<repo_key>/v2/`; `host` for subdomain/port routing)
and Nexus's (`port`, the default; `repository` for `/repository/<repo_name>/v2/`; `path` for
3.83+ path-based routing). For the named kinds the token realm is **pinned to the registry's
own hostname**: a challenge naming another realm host is refused before the credential is built
(Artifactory behind a proxy can name its base-URL host in `config.realm_hosts`).

`include` / `exclude` are `{"repositories": [...], "tags": [...]}` regex lists, compiled when the
connector loads. A pattern must match the **whole** name (`re.fullmatch`). Repository patterns see
`team/app` and filter *discovered* repositories. Tag patterns see `team/app:v1.2` and filter
enumerated tags *before* the `newest_n` cut. Explicit `images` are never filtered. Exclude wins.
A bad pattern, or one that can backtrack catastrophically (nested or ambiguous repetition, a
backreference, too many wide repetitions), rejects the connector with a message naming it
(`include.tags[0] …`), and the rejected connector is listed disabled with its `config_error`.
An include pattern that matched nothing is reported in the scan's notes. Every way enumeration
can be incomplete is a `gaps` entry on the scan: a refused, missing, truncated or empty catalog,
a tag listing that failed, an unreadable credential. The scan then reports `complete: false`. An
empty result with a gap means "could not look", never "nothing there".

### Shared Postgres state

Opening the state store with a `postgresql://` URL runs
the whole state plane (finding lifecycle/drift/waivers + the account registry) on a
real Postgres via psycopg3. This is the shared store for the hub. Both stores go through
one `Backend` abstraction (`cnapp_backend.py`). The sqlite path is byte-identical. A missing
driver or an unreachable server fails with an error and does not fall back to a
local file.

### Graph query (WQL) & Controls

**WQL** makes the security graph queryable without a Gremlin/Neptune backend (both
would break the self-hosted / air-gap charter). A query is a **closed, typed JSON object**:
no free text, no regex, no `eval`. `aws_wql.py` compiles it to the frozen `aws_graph`
traversal primitives. `parse()` is the security boundary. Any unknown field, op, predicate, or
non-whitelisted prop is rejected with `WQLError` (→ HTTP 400), and `limit`/`max_hops` are
clamped. So a query can never go outside the grammar or run unbounded.

```jsonc
// "crown-jewel S3 buckets reachable from the internet" — the toxic-combination query
{ "kind": "S3Bucket",
  "where": { "op": "and", "of": [
    { "pred": "crown_jewel" },
    { "pred": "reachable_from", "target": "internet" } ] } }
```

Predicates: `kind` · `has_prop` · `prop` (`eq/neq/in/gt/gte/lt/lte/exists/contains`) ·
`prop_glob` · `has_edge` (in/out) · `reachable_from` internet · `reaches` crown|admin ·
`crown_jewel`, composed with `and`/`or`/`not`. `evaluate()` returns deterministic,
`(kind,id)` code-point-sorted node rows. **`POST /accounts/{id}/graph/query`** runs it live.
The whole compiler is mirrored byte-for-byte in `frontend/src/lib/wql.ts`, so SAMPLE mode
(querying the graph fixture client-side) returns identical rows. A cross-language parity
fixture (`scripts/gen_wql_parity.py` → `wql_parity.json`) fails CI on any drift.

**Controls** turn a saved WQL query into governance. Configure `CNAPP_CONTROLS`
(`[{id,name,query,severity?,description?}]`, a JSON list or file path; fail-safe) and each
matching query adds a **display-only `WARN` finding** to the catalog. Controls are read
at request time and are strictly display-only. They never re-run scoring (the FAIL-only
posture score stays fixed at scan time) and never trigger notifications. **`GET /controls`**
returns the org roll-up (match count per account, `WARN`/`PASS`), and the console's **Query**
screen is a guided predicate-builder + raw-JSON editor + saved-Controls library over it.

**Policy-as-code** (`aws_policy.py`) is the custom-rule engine. It is the substitute for
Rego/OPA that stays inside the charter (a Go binary would break the zero-telemetry / air-gap
charter). A policy is a closed, typed JSON rule (config-driven via `CNAPP_POLICIES`). It combines
a **graph** condition (a WQL query) and/or a **finding-catalog** condition. The finding-catalog
condition is the new *compliance-as-code* surface: match by
`check_id` glob / section / severity / status / `compliance` framework+control, e.g. *"every check
mapped to PCI-DSS 3.4 must PASS"*. The two clauses combine `any`/`all`. A rule that fires adds a
display-only `WARN` `POLICY-xx` finding (it never changes the posture score). **`GET /policies`**
returns the org roll-up, and `policy.ts` mirrors the engine for SAMPLE==LIVE. The same engine
gates PRs offline via `aws_offline_scanner.py --policy` (see *CI/CD*).

### Runtime (EDR-ingest correlator)

MonitorCloud is agentless. It never deploys a runtime/eBPF sensor (that would break the
zero-telemetry charter). Instead it **ingests the customer's EXISTING runtime sensor** and
correlates it onto the attack-path graph. This is the substitute for runtime protection that
stays inside the charter.
Two push-ingest feeds via **`POST /accounts/{id}/edr/ingest`** (machine `ingest` tier):

- **Detections** (CrowdStrike Falcon · Falco · GuardDuty Runtime Monitoring · generic OCSF 2004)
  normalize to the shared model and go through the `aws_cdr` `THREAT_ON` path (out of `E_PATH`,
  so `aws_correlate` stays byte-frozen). A runtime alert on a workload that is on a path from
  the internet to the most sensitive data or admin escalates to a ranked **incident** (`EDR-02`,
  its own "Runtime" section, never mislabeled as a GuardDuty cloud threat).
- **Sensor inventory** ("which workloads have a healthy sensor right now") drives a
  **`runtime_monitored`** node prop, overlaid at read time (a side table; `graph_full` stays the
  unchanged scan seed). This supports **`GET /accounts/{id}/edr/coverage`** (monitored/total per
  kind + the UNMONITORED workloads ranked by attack-path exposure) and the **Runtime** console
  screen. It also makes the Batch-2 WQL query real: *"workloads with no endpoint sensor"* now
  returns the true gap set (`EDR-01`, a display-only `WARN`; coverage gaps never lower posture).

It substitutes for runtime *detection* and *coverage visibility*. It explicitly does **not** do
real-time blocking, in-kernel telemetry, or DAST. It makes your EDR reachability-aware and tells
you exactly which workloads it cannot see.

### Data security (DSPM) & malware ingest

Both engines ship the agentless surface that can be built now. Native scanning over file *bytes*
stays deferred behind the pre-committed EBS-filesystem-parse seam
(`aws_sidescan_fs.DissectExtractor`).

- **DSPM (`aws_dspm.py`)**: MonitorCloud already classifies the most sensitive data stores
  agentlessly during a scan (Amazon Macie automated scores + data-classification tags →
  `crown_jewel` + `sensitivity`, across 13 store kinds, with `CAN_READ_DATA` reader edges). This
  is the **read-time surface** over that signal. It normalizes the mixed `sensitivity` values into
  explicit **`data_types`** (PII/PCI/PHI/FINANCIAL/SECRET) + a **`sensitivity_tier`**. It computes
  the sensitive-data inventory + exposure + a **classification-coverage gap**: most-sensitive
  stores whose data type is unknown. This gap is the plain "enable Macie / tag it" signal,
  `DSPM-GAP` WARN. All of this comes from the STORED graph, with no new scan and `aws_correlate`
  untouched. The new props are WQL-queryable
  (`GET /accounts/{id}/data/inventory` + the **Data Security** console screen), so
  *"publicly exposed stores holding PII"* is a real query.
- **Malware (`aws_malware.py`)**: ingest the customer's EXISTING malware scan output (GuardDuty
  Malware Protection, ClamAV, YARA; EICAR-suppressed) → add as `THREAT_ON` → reachability-ranked
  **malware incident**: `MAL-01` (on a critical attack path), `MAL-02` (on a reachable workload),
  **`MAL-03`** (a malicious object IN a Macie-classified most-sensitive store: the malware∩DSPM
  case). It reuses the exact `aws_cdr` incident code path. `aws_correlate` stays byte-frozen.
  MonitorCloud running its *own* YARA/ClamAV over file bytes is the part that waits on the
  filesystem parse.

### Web console

A **React 19 + Vite + TypeScript + Tailwind** SPA over
the hub API. It is the operator's interface, styled to match the exported HTML report. One
design system covers every screen. The leading screens are:

- **Overview** (posture dashboard, org ↔ account scope);
- **Attack Paths** (ranked toxic-combination worklist + an interactive graph explorer
  showing each path's gated-multiplicative score breakdown);
- **Findings** (unified deduped queue with source sub-tabs + a risk → business-impact →
  step-by-step remediation detail panel);
- **Cloud Accounts** with a keyless 5-step **onboarding wizard** (server-minted ExternalId +
  CloudFormation / Org StackSet).

There are also **Vulnerabilities**, **Runtime** (EDR sensor coverage + ranked unmonitored workloads + runtime &
malware incidents), **Data Security** (DSPM sensitive-data inventory: data types, exposure,
readers + classification gaps), **Supply Chain**, **Inventory**, **Query** (WQL console: guided
predicate builder + raw JSON + saved Controls), **Projects**, **Identity**, **Compliance**,
**Remediation**, **Reports**, and **Settings → Integrations**.

Newer screens and panels: **Clusters** (every connected cluster, its nodes, namespaces and
workloads, and a detail page per cluster); **Registries** (add, edit, turn off and remove a
registry, labels, wildcard or regex patterns with a test against a name, the last scan's
status, scheduled scans, and an Images tab); **AI Security** (AI assets and findings on every
cloud, agents with their models, knowledge bases and tools) and **AI Detections** (roll-ups of
a runtime AI control's verdicts). The **Overview** opens with a strip of what each data source
covers, and its panels can be shown, hidden and reordered per user: compliance by framework
across every cloud, trends for every cloud, runtime detections, imported DAST, secrets in
connected code, AI security, and running images with known vulnerabilities (with the fixed
versions the advisories name). An empty panel says why: not connected, never scanned, scanned
with nothing found, could not load, or the hub's reason.

Every view is a **shareable deep link**. Scope and each open panel are stored in the URL, so a
pasted `/attack-paths?scope=…&path=…` reopens exactly what you were looking at. An
**interactive product tour** replays five prepared scenarios *over the live console*
(navigating, setting scope, highlighting real elements, opening real panels) as a guided
walkthrough that needs no AWS. The console runs on engine-shaped sample fixtures with **zero
AWS**, and a `VITE_DATA_SOURCE=live` build switches every screen to the live hub.
`cnapp_api.create_hosted_app(service, static_dir="frontend/dist")` serves the API under
`/api` and the SPA at `/` (with a history-API fallback) as one deployable. See
[`frontend/README.md`](frontend/README.md).

```bash
cd frontend && npm install && npm run dev     # http://localhost:5173  (sample data, no AWS)
```

> Status: backend + onboarding + validation + registry + scan orchestration +
> **live Postgres state** + the **web console** (Overview / Attack Paths / Findings /
> Vulnerabilities / Supply Chain / Cloud Accounts + onboarding wizard, plus Inventory /
> Identity / Compliance / Remediation / Reports / Settings — with **shareable deep links**
> and an **interactive product tour**) + the **connector framework** (Jira / Slack /
> PagerDuty / Splunk / webhook + Settings screen) + **compliance breadth** (30+ frameworks
> via the NIST-800-53 crosswalk) + **continuous scheduled scanning + drift digests** (CTEM
> cadence + lifecycle drift/trend/MTTR + per-scan digests through the connectors) +
> **reachability-verified vulnerability ingest** (SARIF / CycloneDX / SPDX) + **supply-chain
> ingest** (SBOM diff + SPDX license policy + OpenVEX/CSAF-VEX, with an ingest-only RBAC tier
> and a GitHub Action) + **agentless ECR registry enumeration + opt-in layer-pull** (Tier-A
> native scan findings across all tagged images; Tier-B own-SBOM CVEs behind a two-key grant,
> converging on one node and persisting as diffable snapshots) shipped. Remaining: a Postgres
> connection pool.

---

## Multi-cloud roadmap

MonitorCloud is being extended into a multi-cloud CNAPP covering Azure, Google Cloud, Oracle Cloud (OCI), Alibaba
Cloud and Kubernetes (every managed distribution, plus self-managed clusters). The full plan, with its effort
estimates, open decisions and phase gates, is [`docs/MULTICLOUD_ROADMAP.md`](docs/MULTICLOUD_ROADMAP.md).

**Approach — AWS is "provider zero".** The AWS scanner is not ported. Provider-neutral modules are built
alongside it, and AWS moves onto each one only when the golden parity harness proves its output is byte-identical.

**Order (ratified):**
1. Fix existing defects.
2. Shared foundation.
3. Azure, with the Kubernetes core in parallel.
4. GCP, plus attack paths that cross clouds.
5. Oracle Cloud.
6. Alibaba International.

Azure China and Alibaba China follow only on customer demand.

**Status:**

| Phase | State |
|---|---|
| Phase −1 · defect fixes | Done and merged (PR #19). Eight defects fixed, each with a regression in `tests/test_phase_minus1_defects.py`:<br>• admission webhook admitted `capabilities.add: [ALL]`<br>• `kubectl debug` bypassed the webhook<br>• org onboarding returned a 500<br>• the estate graph kept one admin terminal<br>• IRSA edges ignored the role's trust policy<br>• denied K8s reads looked clean<br>• MCP redaction knew only AWS identifiers<br>• cloud SDK imports were unguarded |
| Phase 0 · foundation | Done, apart from the deferrals the roadmap lists under Phase 1.<br>• Slice 1 (merged): decision D15, guard scoping, and the golden AWS parity harness.<br>• Slice 2 (merged): provider-neutral scope and node ids, the provider plugin registry with AWS as the first plugin in a new `providers/` layer, and SDK-aware read-only guards.<br>• Slice 3 (merged): schema v27, so non-AWS cloud connections and scopes can be stored (`/connections`, `/scopes`); check definitions validated per cloud; a provider-neutral finding format.<br>• Slice 4 (merged): the three decisions every cloud shares — attack-path correlation, effective permissions and internet exposure — as provider-neutral engines, with AWS rebuilt on the latter two and differential tests proving it unchanged.<br>• Slice 5 (merged): scan jobs claimed atomically, so several workers can share one Postgres queue; a registry of every cloud's endpoints per sovereign environment, from which NETWORK.md's multi-cloud section is generated; a provider-neutral detection contract; and connection credentials checked against the secret store this hub actually has.<br>• Slice 6 (branch `feat/foundation-slice-6`): a provider filter on the connection and scope lists, with every one of those routes tested for tenant isolation; a conformance suite every provider plugin must pass (read only, a denied read is never a pass, every page is read), which found and fixed five false-cleans in the AWS scanner; a synthetic estate with planted attack paths; and a replay that fails if anything resolves a hostname.<br>• Next: Phase 1, Azure with the Kubernetes core in parallel |
| Phase 1 · Azure + Kubernetes core | Done and merged.<br>• Azure slice 1 (branch `feat/phase1-azure-1`): an Azure plugin that reads inventory through Azure Resource Graph with the official SDK and evaluates 15 checks across storage, network security groups, public IPs, Key Vault, App Service, container registries and AKS. A refused, throttled or truncated read is reported as not evaluated, never as a pass.<br>• Azure slice 2 (branch `feat/phase1-azure-2`): the hub scans an Azure connection on request, checks that every token is for the connection's own tenant, and stores the findings per subscription. Scan jobs now carry a lease, so a worker that dies mid-scan no longer stops its account from being scanned again.<br>• Azure slice 4 (branch `feat/phase1-azure-4`): Entra ID posture through Microsoft Graph, nine checks: MFA enforcement, Global Administrator count and kind, application registration, guest invitations and access, long-lived client secrets, service principals that can make themselves Global Administrator, and administrators without MFA.<br>• Azure slice 5 (branch `feat/phase1-azure-5`): the Azure attack-path graph and its first toxic path, an internet-reachable VM whose managed identity can make itself Owner of a subscription, built on the same provider-neutral engines as AWS.<br>• Azure slice 3 (branch `feat/phase1-azure-3`): onboarding. An administrator consents through a single-use link bound to their workspace, the hub signs in without a stored secret, a connection can be validated on demand, and Terraform and Bicep modules grant read-only access. Built and tested offline; not yet run against a real tenant.<br>• Kubernetes slice 1 (branch `feat/phase1-k8s-1`): the Kubernetes posture logic is split from the EKS code so any cluster can use it, and every Kubernetes read is paged and says whether it completed, was refused or failed, so a large or locked-down cluster is never reported as clean.<br>• The console's Cloud Connections page: connect an Azure tenant by admin consent, see exactly which read-only permissions it grants, grant Reader with a copied command, and validate the connection.<br>• Kubernetes slice 2 (branch `feat/phase1-k8s-2`): connect any Kubernetes cluster with a read-only token, and scan it with 31 checks across RBAC, Pod Security, admission control, network policy and secrets, each cited against the CIS Kubernetes Benchmark.<br>• Kubernetes slice 3 (branch `feat/phase1-k8s-3`): Kubernetes identity. MonitorCloud now reports who inside a cluster can become its administrator, and which running workloads carry that power, from the eleven grants that lead there. Where a cluster workload is trusted by an Azure managed identity, it traces the whole path — pod to service account to cloud identity to owner of a subscription — and it draws that path only when the trust is confirmed on the cloud side, never from a label on the pod.<br>• Platform slice 1 (branch `feat/phase1-platform-estate`): the estate-wide attack-path views are computed once and kept, recomputed only when a scan changes them, and refreshed in the background after each scan. They are searched one connected part of the estate at a time, which finds every path on a million-node estate in about a minute: a single search over the whole estate used to stop early and return a fraction of them without any warning. A view now also says when its list was capped, or when any part of its search could not be finished.<br>• Next: the multi-cloud console |
| Phase 2 · Google Cloud + cross-cloud | Built and merged. The Google Cloud provider (posture checks across compute, storage, IAM, networking, GKE, data, AI and logging, its attack-path graph, and onboarding by Workload Identity Federation or a service-account key that is marked degraded) and the cross-cloud stitcher, which joins identities one cloud trusts in another. See [`docs/claude/multicloud-gcp.md`](docs/claude/multicloud-gcp.md) and [`docs/claude/multicloud-crosscloud.md`](docs/claude/multicloud-crosscloud.md). |
| Phase 3 · Oracle Cloud | In progress: three slices built (Identity reads and checks, console onboarding and validation sandboxes, Cloud Guard, the outward view, named missing grants, and Oracle attack paths). Decision D36 (the `use network-security-groups` verb) is open. See [`docs/claude/multicloud-oracle.md`](docs/claude/multicloud-oracle.md). |
| Phase 4 · Alibaba International | In progress: the first slice is built (the RAM users of one account, read through an assumed scanner role with an ExternalId, and two checks: a console user with no MFA device, and an active AccessKey pair older than 90 days). The only sign-in that works today is the hub's own AccessKey pair, which is rated degraded; the keyless methods are refused until a token source exists. The China site is refused. See [`docs/claude/multicloud-alibaba.md`](docs/claude/multicloud-alibaba.md). |

**Shared by every cloud's attack paths** (as of 2026-11-29):
- **Deny layers.** Azure deny assignments and Google Cloud IAM deny policies drop or condition an edge they cover.
  A layer that could not be read never drops one, and the hop says so.
- **Perimeters.** Google Cloud VPC Service Controls ingress rules and perimeter bridges decide whether a store
  inside a perimeter can be read from outside it.
- **Why a hop is conditional.** Each conditional edge stores its reason (an eligible role and its activation, a
  role condition, an unread layer, an ingress verdict, an Oracle route or policy condition), and the console
  shows it on the path.
- **Per-hop proof.** For every cloud, each hop says what was read, how firmly, and which read-only commands read
  it again (`engine/cnapp_pathproof_clouds.py` beside the AWS rules).

**Guarantees carried to every cloud:**
- **Read-only on targets.** Content reads go through separate, opt-in identities.
- **Never false-clean.** A denied, throttled or truncated read is reported as *not evaluated*, never as a pass.
- **Zero telemetry, enforced by tests.** Under **D15**, each cloud is reached through its official SDK, and that
  SDK may be imported only by its own provider's modules (`providers/azure_*`, `gcp_*`, `oracle_*`, `ali_*`).
  Ambient credential chains such as `DefaultAzureCredential` and `google.auth.default` are banned.

**The golden AWS parity harness.** `tests/test_aws_golden_parity.py` scans two scripted AWS estates end to end.
It runs through a fake session built from botocore's own service models, so it needs no credentials, and with the
clock frozen. It then compares the JSON, SARIF, ASFF and HTML reports, `graph.json` and the hub's projection
byte-for-byte against `tests/golden/`. A change that is meant to alter AWS output regenerates the goldens
deliberately:

```bash
python tests/test_aws_golden_parity.py --update   # then say why in the commit
```

---

## When to Use Which Scanner

| Scenario | Recommended Scanner |
|----------|-------------------|
| Pre-deployment IaC review (CloudFormation / Terraform) | **IaC Scanner** (`aws_offline_scanner.py`) |
| Live AWS account security audit | **Live Scanner** (`aws_live_scanner.py`) |
| CI/CD pipeline gate for infrastructure code | **IaC Scanner** |
| Compliance assessment against CIS AWS Benchmark | **Live Scanner** |
| No AWS credentials available, only code to review | **IaC Scanner** |
| Comprehensive audit of a production account | **Both** -- IaC Scanner on templates, Live Scanner on live account |

---

## Project Structure

```
AWS-Security-Scanner/
├── engine/            # the scanning engine — collection, checks, correlation, scoring
│   ├── aws_offline_scanner.py      # IaC Security Scanner (CloudFormation + Terraform, no credentials)
│   ├── aws_live_scanner.py         # Live Audit Scanner v4.1.0 (103 sections, graph, exposure+L7, deep-plane, correlate, effperm, state, ciem, sidescan, KSPM/KIEM, flow-logs, backends, remediate, codetocloud, finding-detail, engine-EOL, winvuln, DSPM, secrets, least-priv, AI-SPM, CDR, forensics, copilot, vuln-ingest, supply-chain, registry)
│   ├── aws_remediate.py            # Remediation engine — prioritized plan + remediation-as-code + exports, pure (read-only)
│   ├── aws_codetocloud.py          # Code-to-cloud — IaC index + tiered T1–T5 matcher (TF/CFN → finding source), pure
│   ├── aws_graph_neptune_loader.py # Neptune live loader — bulk-load/openCypher runners (mock-tested), pure builders
│   ├── aws_exposure.py             # Internet-reachability oracle — 4-gate AND, pure/testable (stdlib)
│   ├── aws_deepplane.py            # Deep-plane parsers (Inspector/Macie/GuardDuty/AA) + CAN_READ_DATA (stdlib)
│   ├── aws_correlate.py            # Attack-path correlation engine — enumerate/score/rank/choke (stdlib)
│   ├── aws_graph.py                # SecurityGraph — nodes/edges, bounded traversal, graph.json (stdlib)
│   ├── aws_effperm.py              # Effective-permissions solver — identity∩boundary∩SCP, deny-wins (stdlib)
│   ├── aws_unused.py               # CIEM unused-access/right-sizing — Access-Analyzer+SLAD, dormancy (stdlib)
│   ├── aws_sidescan.py             # Agentless CWPP core — inventory + dpkg/rpm/apk vercmp + OSV match + secrets → HAS_VULN (stdlib)
│   ├── aws_sidescan_ebs.py         # EBS Direct-API block plane — plan/delta/checksum/sparse/cleanup (stdlib; live I/O deferred)
│   ├── aws_graph_neptune.py        # Neptune export — Gremlin bulk-CSV + openCypher MERGE + round-trip (stdlib)
│   ├── aws_kube.py                 # Agentless KSPM/KIEM — CIS-EKS + K8s RBAC via read-only K8s API, cross-plane pod→AWS-role from the role's trust policy (stdlib)
│   ├── aws_flowlog.py              # VPC Flow-Log overlay — observed-traffic SG scope-down/unused-port/reject-talker, opt-in (stdlib)
│   ├── aws_secrets.py              # AWS-resident secrets — SSM/Secrets-Manager posture classifiers (metadata only, pure)
│   ├── aws_leastpriv.py            # Least-privilege policy generation — GRANTED-minus-USED right-sizing from SLAD, pure
│   ├── aws_ingest.py               # External-vuln ingest — SARIF/CycloneDX/SPDX parsers → own onto graph → reachability re-rank, pure
│   ├── aws_copilot.py              # Grounded-RAG copilot — self-contained BM25 over the scan's own corpus, extractive/abstains, pure
│   ├── aws_aispm.py                # AI-SPM — AI execution-role blast-radius classifiers (privesc/reaches-crown/no-net-iso), pure
│   ├── aws_cdr.py                  # CDR-lite — normalize GuardDuty/ASFF/CloudTrail detections → THREAT_ON → reachability-ranked incidents, pure
│   ├── aws_edr.py                  # Runtime-sensor (EDR/CWPP) ingest — CrowdStrike/Falco/GuardDuty-Runtime/OCSF → detections + runtime_monitored coverage, pure
│   ├── aws_malware.py              # Malware-finding ingest — GuardDuty-Malware/ClamAV/YARA → THREAT_ON → MAL-01/02/03 incidents (malware∩DSPM), pure
│   ├── aws_dspm.py                 # DSPM read-surface — normalize sensitivity → data_types/tier + crown-jewel data inventory + classification-gap, pure
│   ├── aws_forensics.py            # Cloud-forensics timeline — read-only CloudTrail events correlated with graph/findings/detections, pure
│   ├── aws_wql.py                  # WQL — typed, bounded JSON query language compiled to the frozen aws_graph primitives (parse = security boundary), pure
│   ├── aws_controls.py             # Saved-query-as-Control — matched WQL result → display-only WARN finding, pure
│   └── aws_policy.py               # Policy-as-code — pure typed DSL (compliance-as-code + graph clause) → POLICY-xx WARN, pure
├── store/             # persistence — imported by both, imports neither
│   ├── aws_state.py         # Persistent state store — lifecycle/drift/MTTR/waivers (pure sqlite3)
│   └── aws_state_dialect.py # Postgres/SQLite dialect — DDL/upsert/parse_state_url/row-shim (stdlib)
├── ide/                     # VS Code reference stub (shift-left IaC diagnostics via the offline scanner) — spec + stub, unpublished
│   ├── cnapp_onboarding.py · cnapp_validate.py · cnapp_registry.py · cnapp_service.py · cnapp_worker.py · cnapp_api.py · cnapp_connectors.py · cnapp_secrets.py  # Hosted platform backend
│   └── (cnapp_backend.py lives in store/ with aws_state — the persistence trio is mutually recursive)
├── frontend/                # MonitorCloud web console — React 19 + Vite + TS + Tailwind SPA (Overview / Attack Paths / Findings / Cloud Accounts + onboarding wizard)
├── deploy/                  # CloudFormation scanner-role + Org StackSet + hub-role templates
├── tests/
│   ├── test_live_scanner.py # 69 unit tests (mock boto3, no credentials needed)
│   ├── test_cnapp_phase1.py # 32 unit tests (graph, chains, trust, org fan-out, compliance)
│   ├── test_exposure.py     # 35 unit tests (internet-exposure FP/FN catalog + attack path)
│   ├── test_deepplane.py    # 44 unit tests (deep-plane FP/FN catalog + collectors + flagship)
│   ├── test_correlate.py    # 22 unit tests (path enumeration + scoring + choke points)
│   ├── test_effperm.py      # 32 unit tests (eval-order truth table, SCP/boundary scenarios)
│   ├── test_state.py        # 22 unit tests (lifecycle, coverage-gated resolve, waivers, MTTR)
│   ├── test_unused.py       # 21 unit tests (dormancy, right-sizing, down-rank, collection)
│   ├── test_phase5_integration.py # 17 tests (ceiling edge-pruning + defect regressions)
│   ├── test_sidescan.py     # 63 unit tests (dpkg/rpm/apk vercmp, parsers, OSV match, secrets, edges)
│   ├── test_sidescan_ebs.py # 21 unit tests (plan/delta-zeroing/checksum/SparseImage/cleanup)
│   ├── test_graph_neptune.py     # 14 unit tests (Gremlin CSV, openCypher, round-trip)
│   ├── test_state_dialect.py     # 22 unit tests (URL parse, qmark→pyformat, upsert, DDL parity)
│   ├── test_phase6_integration.py # 15 tests (ATTACK-02-from-agentless pillar + defect regressions)
│   ├── test_phase_minus1_defects.py # regressions for the eight pre-multi-cloud defects
│   ├── test_aws_golden_parity.py    # golden AWS parity harness (byte-for-byte, no credentials)
│   ├── _fake_aws.py · _golden_estate.py # botocore-model-backed fake session + the scripted estates
│   ├── golden/              # golden outputs per estate (regenerate with --update)
│   └── samples/             # Sample IaC files and reports
├── scripts/
│   └── validate_live.py     # Read-only live-account validation harness
├── docs/
│   ├── MULTICLOUD_ROADMAP.md # multi-cloud CNAPP plan of action (Azure, GCP, OCI, Alibaba, Kubernetes)
│   ├── DECISIONS.md         # product decisions and the tests that enforce them (D1–D15)
│   ├── monitorcloud-logo.png   # brand logo (README banner) + monitorcloud-mark* (console + report)
│   └── banner.svg
├── CLAUDE.md                # Developer documentation
├── CHANGELOG.md             # Release notes
├── SECURITY.md              # Security policy / responsible disclosure
├── .gitignore
├── LICENSE                  # GPL-3.0
└── README.md
```

---

## Requirements

| Scanner | Requirements |
|---------|-------------|
| IaC Scanner (`aws_offline_scanner.py`) | Python 3.10+, optional `pyyaml` for CF YAML templates |
| Live Scanner (`aws_live_scanner.py`) | Python 3.10+, `boto3`, AWS credentials with `SecurityAudit` IAM policy |
| Test suite | Python 3.10+ and `pip install -r requirements-dev.txt` (pins `boto3`, FastAPI and pytest); no AWS credentials needed |

---

## Disclaimer

These tools are for **authorised security assessments only**. The live scanner performs read-only API calls and never modifies AWS resources. The IaC scanner performs pure static analysis with no AWS connectivity. Always ensure you have explicit authorisation before scanning.

---

## License

GPL-3.0 License -- see [LICENSE](LICENSE).
