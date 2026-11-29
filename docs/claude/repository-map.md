# Repository map

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs. This file says what each module is and where it lives.

## Project Overview

**MonitorCloud** is the product/brand name for the CNAPP built here. It is a full AWS
**Cloud-Native Application Protection Platform** (CSPM + CIEM + agentless CWPP +
DSPM + **AI-SPM** + CDR). Its main goal is AWS-deep **toxic-combination attack paths**
over a unified security graph. It also has multi-account onboarding, choke-point
remediation, and code-to-cloud mapping. It ships as the live scanner + its
`aws_*` / `cnapp_*` engine modules + a hosted platform backend. (Brand assets:
`docs/banner.svg`; palette navy `#0b1120`, the logo's red→navy made lighter for a dark card `#f2475e`→`#7c9cdb`
(logo itself: red `#c90523`, navy `#092348`), crown
gold `#f5b53d`, critical red `#ff3b5c`. Python module names stay `aws_*`/`cnapp_*`.
There is no code rename.) The repo also includes a separate pre-deploy IaC static scanner.
- **IaC Scanner** (`aws_offline_scanner.py` v1.1.0) -- static analysis of CloudFormation + Terraform files (100+ checks, 25+ services)
- **MonitorCloud — Live CNAPP** (`aws_live_scanner.py` v4.1.0) -- live AWS account audit via boto3 (**606 severity-mapped checks across 103 sections**, **all 606 carrying a full risk/impact/step-by-step remediation write-up**, 5 compliance frameworks, risk scoring, **multi-account/region**, **security graph**, **internet-exposure + L7 reachability engine**, **deep-plane ingestion + the main attack paths**, **attack-path correlation + choke points**, **effective-permissions ceiling (boundary∩SCP)**, **persistent state/drift/waivers**, **CIEM right-sizing + least-privilege policy generation**, **non-human-identity posture** (NHI-01..05: machine-vs-human classification from structural evidence only, console passwords on service accounts, unrotated machine credentials, unowned identities, third-party trust without `sts:ExternalId`, federated trust without a `:sub` condition. It reads the principals and credential report the IAM section already fetches, so there is no new call and no new grant), **agentless side-scan CWPP** (Linux OS-pkg + language-dep + container-image + Lambda + managed-engine-EOL + Windows-via-SSM), **agentless KSPM/KIEM** (CIS-EKS + K8s RBAC + IRSA cross-plane) + **Fargate task fusion** + **VPC Flow-Log micro-segmentation**, **tag-based DSPM** (12 datastore kinds) + **AWS-resident secrets posture**, **AI-SPM** (how much an AI execution role can reach, joined into the graph), **CDR-lite streaming detection ingest → reachability-ranked incidents** + **cloud-forensics timeline**, a **grounded-RAG copilot** (answers only from the scan's own corpus), **external-vuln ingest** (SARIF/CycloneDX/SPDX → reachability re-rank), **Postgres/Neptune export**, **remediation engine + remediation-as-code**, **code-to-cloud IaC mapping**, **hosted multi-account onboarding + live Postgres backend**, **multi-tenancy / workspaces + workspace-scoped RBAC + usage metering (MSSP)**, **air-gapped / zero-telemetry packaging + a Terraform onboarding module + an AWS Marketplace listing**, **an interactive product tour + shareable URL deep links** in the web console, **supply-chain ingest** (SBOM snapshot/diff + license policy + standalone OpenVEX/CSAF-VEX + a shell-only CI/CD image-scan GitHub Action + a below-admin `ingest` RBAC tier), **agentless ECR registry enumeration + opt-in layer-pull** (Tier-A native scan findings across all tagged images + Tier-B own-SBOM CVEs behind a two-key `CnappImageLayerPull` grant, converging on one ECRImage node, persisting as diffable snapshots; the hardened `aws_layer_fetch` egress seam), **non-AWS OCI registry connectors** (GHCR / Docker Hub / Harbor / ACR — one Docker Registry v2 Bearer token-exchange adapter reusing the SAME allowlisted egress file under a per-call host allowlist + SSRF-guarded blob redirect; secret-ref-only creds; display-only results; `aws_registry_oci.py` + `aws_registry_connectors.py`), plus **hub hardening**: a pooled psycopg3 Postgres backend (real concurrency) + **workspace-scoped connectors** (MSSP tenant isolation: a `connector_workspace` binding, a `connector_gate`, and delivery-path scoping). The full 8-phase vuln/misconfig detection roadmap (`docs/OVERWATCH_VULN_ROADMAP.md`) is COMPLETE; per-release history is in `CHANGELOG.md`. (Note: `aws_live_scanner.VERSION` tracks the whole platform, incl. hosted-backend + packaging releases; the scanner engine itself is unchanged by the multi-tenancy / packaging slices. **Zero-telemetry**: every egress is AWS or an operator-opt-in seam. `tests/test_zero_telemetry.py` enforces this. See `NETWORK.md` + `docs/AIRGAP_RUNBOOK.md`. Offline packaging = pinned `requirements*.txt` + a `--no-index` `Dockerfile` + `scripts/build_offline_bundle.sh`; the fail-closed ASGI launcher is `cnapp_server.py`. Onboarding via CFN **or** the parity-tested `deploy/terraform/scanner-role/`; distributed as a self-hosted Marketplace container (`deploy/marketplace/`) priced on accounts-under-management.)
- **Security Graph** (`aws_graph.py`) -- dependency-free ARN-keyed property graph the live scanner projects findings onto (Neptune migration seed)
- **Exposure Oracle** (`aws_exposure.py`) -- pure, dependency-free internet-reachability core (SG ∩ stateless NACL ∩ IGW route ∩ public-IP)
- **Call Guard** (`aws_callguard.py`) -- the proxy every live-scanner AWS client is wrapped in. It records a refused, throttled or failed read, follows a paged direct call to its last page, and reports a capped listing left unread. The scanner turns a PASS written after a failed read into NOT EVALUATED and reports any other failed read as `COVERAGE-00`
- **Deep-Plane Core** (`aws_deepplane.py`) -- pure Inspector/Macie/GuardDuty/Access-Analyzer parsers + the CAN_READ_DATA object-probe matcher
- **Correlation Engine** (`aws_correlate.py`) -- pure attack-path enumeration + gated-multiplicative scoring + choke-point ranking
- **Effective-Permissions Solver** (`aws_effperm.py`) -- pure identity ∩ permission-boundary ∩ SCP evaluator (explicit-deny-wins, condition-aware, fail-open) that refines/drops escalation edges
- **State Store** (`aws_state.py`) -- pure stdlib-sqlite3 finding lifecycle / drift / MTTR / posture-trend / waivers (it keeps what the scanner found in earlier scans)
- **CIEM Right-Sizing** (`aws_unused.py`) -- pure unused-access classification (Access Analyzer + SLAD) + dormancy down-rank overlay
- **Agentless Side-Scan** (`aws_sidescan.py` + `aws_sidescan_ebs.py`) -- pure CWPP core: OS-package inventory + ecosystem-correct (dpkg/rpm/apk) OSV vuln matching + on-disk secrets → HAS_VULN edges; EBS Direct-API block plane (plan/checksum/sparse-reassembly/cleanup) + live snapshot runner (guaranteed cleanup). Real fs extraction deferred
- **Persistence Backends** (`aws_state_dialect.py` + `aws_graph_neptune.py` + `aws_graph_neptune_loader.py`) -- pure Postgres DDL/upsert/dialect generators + Neptune Gremlin-CSV / openCypher graph export + live bulk-load/openCypher runners
- **Remediation Engine** (`aws_remediate.py`) -- pure prioritized fix plan (reuses `aws_correlate.minimal_cut`/`ChokePoint`) + remediation-as-code (Terraform/CFN/CLI) + runbook/JSON/issue/PR exports; read-only, never applies
- **Code-to-Cloud** (`aws_codetocloud.py`) -- pure IaC index (Terraform block extractor + CFN parse) + tiered T1–T5 matcher mapping a live finding to its source IaC resource
- **Finding Detail** (`aws_finding_detail.py`) -- pure offline data module: `FINDING_DETAIL={check_id:{risk, impact, steps[...]}}` for all 606 check IDs (100% of `REMEDIATION_MAP`); the detailed risk / business-impact / step-by-step remediation the JSON (`finding_catalog`) and HTML (per-finding cards) reports render. Falls back to the one-line `REMEDIATION_MAP` CLI for any uncatalogued check
- **Managed-Engine EOL / Windows Vuln** (`aws_engine_eol.py` + `aws_winvuln.py`) -- pure offline signals: managed-service end-of-life (`EOL-*` date facts, not speculative CVEs) and agentless Windows OS-vuln via `ssm:DescribeInstancePatches` real MSRC `CVEIds` (+ synthetic `WINEOL-*`)
- **Container/Lambda Side-Scan** (`aws_sidescan_image.py` + `aws_sidescan_lambda.py`) -- pure `DictExtractor` subclasses: OCI/Docker layer overlay + Lambda artifact merge → the Phase-3 OSV/SBOM pipeline unchanged (Inspector-independent image/Lambda CVEs)
- **Agentless KSPM/KIEM** (`aws_kube.py`) -- pure CIS-EKS + K8s RBAC analysis over an injected read-only Kubernetes-API seam; cross-plane ServiceAccount → AWS-role (IRSA/Pod-Identity) paths. Fail-open when the cluster API is unreachable.
  - **The role's trust is the authority for IRSA**, not the SA annotation (`irsa_trust_verdict`: OIDC provider + `:sub`, including `StringLike`).
    - An annotation the trust does not admit draws no edge, and a KIEM-01 INFO says so.
    - An unreadable trust keeps a CONDITIONED edge.
    - A wildcard trust gives conditioned `irsa-trust` edges from every service account it admits.
  - A denied K8s LIST is a KSPM-00 "NOT evaluated" INFO, never an empty clean.
- **VPC Flow-Log overlay** (`aws_flowlog.py`) -- pure observed-traffic analysis behind an injected CloudWatch-Logs-Insights seam: evidence-based SG scope-down / unused-port / reject-talker (opt-in `--flow-logs`, fail-open)
- **AWS-resident secrets** (`aws_secrets.py`) -- pure SSM / Secrets-Manager posture classifiers (plaintext-looks-secret, managed-key-vs-CMK, reference-suffix deny). Metadata only. It never calls `GetParameter` / `GetSecretValue`
- **Least-privilege generation** (`aws_leastpriv.py`) -- pure GRANTED-minus-USED right-sizing from SLAD: drops unused services, narrows wildcards, PRESERVES source Denies (never broader than source), never a deny-all
- **External-vuln ingest** (`aws_ingest.py`) -- pure SARIF/CycloneDX/SPDX parsers → own each CVE onto a graph node → enrich from MonitorCloud's own OSV/EPSS/KEV bundle → re-run reachability so CVEs rank by attack-path exploitability, not CVSS
- **Grounded-RAG copilot** (`aws_copilot.py`) -- pure self-contained BM25 retrieval over the account's own scan (findings / paths / choke points); extractive-by-default (it composes only from corpus fields, and it ABSTAINS when the corpus has no answer; it does not make one up). An optional injected LLM seam gets ONLY the retrieved corpus
- **AI-SPM** (`aws_aispm.py`) -- pure classifiers for how much an AI resource's execution role can reach (`role_privesc_capable` / `role_reaches_crown` [a graph query over the `CAN_READ_DATA` edges DSPM emits] / `ai_network_exposed` / `is_ai_crown`); joined onto the graph POST-clobber in the DATA section → `AISPM-01..03` + the conditional `AIPATH-01` (egress + role reach, no ingress claim), with `aws_correlate.py` byte-unchanged
- **AI-posture scanner sections**: `VECTORSTORE` (VEC-*, who can reach the agent's
  corpus and who holds its key), `SHADOW_AI` (SHAI-*, AI built by a role nobody
  declared, in a region nobody scans) and `AI_LOGGING` (AILOG-*, where the prompts
  are stored once BDR-01's advice is taken). All three were dispatchable and absent
  from `SECTIONS`, the default run list. So no scan ran them and their names appeared
  in no document. That was 14 checks nobody could reach.
  `tests/test_section_reachability.py` is the ratchet that stops a section being
  dispatchable and unrun again. It caught `SIDESCAN` in the same state, which had made
  `--side-scan` a flag nothing acted on.
- **CDR-lite** (`aws_cdr.py`) -- pure normalizers for GuardDuty / Security Hub ASFF / CloudTrail-anomaly detections; fold onto the stored graph as `THREAT_ON`, re-run reachability reusing `aws_ingest._ingest_predicates` so a detection on an internet→crown/admin path or a crown store escalates to a ranked **incident** (an isolated detection never does; with no scan, reachability is unknown and no path is invented)
- **Cloud-forensics timeline** (`aws_forensics.py`) -- pure `build_timeline` correlating read-only CloudTrail management events with the graph / findings / detections + per-event anomaly flags; behind an injected `trail_reader` seam, `FORENSIC-00` fail-open (never a clean timeline that is not real)
- **Web Console** (`frontend/`) -- React 19 + Vite + TS + Tailwind v4 SPA over the hub API: Overview / Attack Paths (interactive React Flow graph) / Findings / Vulnerabilities / **Supply Chain** (SBOM diff · license policy · VEX) / Cloud Accounts + onboarding wizard / Inventory / Identity / Compliance / Remediation / Reports / Settings. **Scope + every open panel live in the URL** (shareable/bookmarkable deep links via `lib/deeplink.ts`), and an **interactive product tour** (`lib/tour/`) replays 5 canned scenarios over the live console. Runs on engine-shaped sample fixtures (zero AWS) or the live hub. **Vitest** covers the deep-link codecs + a fixture-grounded scenario guardrail

- **Ownership attribution** (`aws_ownership.py`) -- pure Application entity + three-tier attribution (explicit resource pin > tag selector > whole-account claim); a tier matching two applications stops as AMBIGUOUS and does not go on to the next tier, and `AttributionCoverage` travels with the buckets so a scorecard cannot render a subset as a total
- **SLA / MTTR** (`aws_sla.py`) -- pure remediation clocks, MTTR by band, pre-breach warning and closure rate; no `now()` anywhere (a published KRA must be recomputable), built on the coverage-gated resolve so it measures verified remediation, not ticket closure. Reports the exception-assisted share of its own headline
- **Cloud Risk Score** (`aws_riskscore.py`) -- pure composite (`OW2-CC-001..006`) with Appendix B's three defects corrected: weights normalised in the engine, risk/posture direction resolved, compensating controls credited against `findings` only and gated on live exposure. An unmeasured factor is excluded and its weight is redistributed. It is never scored 0.0. Below 50% weight coverage the composite is refused. Also qualifies the shipping posture score, withholding the letter grade below 90% check coverage
- **KRA metrics** (`aws_kra.py`) -- pure metric layer where a partial population yields an INTERVAL, not a value, and a verdict is asserted only where the whole interval supports it (`NOT_MET` survives incomplete data; `MET` does not). `NOT_ESTABLISHED` occupies its own column; where the denominator itself is unreadable, no value is reported. Derives the `OW2-KM-002` metric dictionary from the declarations
- **Guardrail gate decisions** (`aws_guardrail.py`) -- pure CI/CD verdict layer: an unavailable gate does what its strictest configured mode would have done, every permissive path is a degraded allow or an attributed break-glass override (both exit 2, never a pass), and a pipeline timeout is an incomplete evaluation, not consent. **Wired into the IaC gate** (`aws_offline_scanner --policy --environment --break-glass-* --gate-record`), where it replaced an `except PolicyError: continue  # inert policy` that dropped an unparseable policy and exited 0. That was D5's own defect, in the one gate this product puts into other people's pipelines
- **Trend & forecast sufficiency** (`aws_trend.py`) -- pure time-series with sufficiency counted in USABLE periods, not elapsed time. Below three usable periods no projected value is produced at all (the observed series still is). Accuracy tracking refuses on its own terms until enough predictions resolve. **Wired to `GET /accounts/{id}/forecast`** via `monthly_series`, which emits a month with no scan as an explicit GAP and does not skip it. Skipping is the easier implementation, and it is how a series that is mostly gaps reports itself as production-grade
- **Credential-exposure ingest** (`aws_ingest_credexp.py`) -- pure vendor-neutral breach-corpus normaliser joining leaked identities to cloud principals. No network calls, credential material never enters the product (allowlist-built records + salted digests), and a hit is recorded as an observation of a corpus, never as a compromise. **Wired to `CREDEXP-00..03`** in the IAM section via `--cred-exposures --cred-exposure-salt --estate-domains`, with `iam:ListAccessKeys` collected so that the leaked-key join can run. CREDEXP-00 states what could NOT be determined, because with no key inventory an empty result means "we could not look" and reads as "you are clean"

## Repository Structure

```
AWS-Security-Scanner/
├── engine/            # the scanning engine — collection, checks, correlation, scoring
│   ├── aws_offline_scanner.py      # IaC scanner v1.1.0 (static analysis, no credentials)
│   ├── aws_live_scanner.py         # Live audit scanner v4.1.0 (boto3, graph, exposure+L7, deep-plane, correlate, effperm, state, ciem+least-priv, sidescan, KSPM/KIEM, flow-logs, backends, remediate, codetocloud, finding-detail, engine-EOL, winvuln, DSPM, secrets, AI-SPM, CDR, forensics, copilot, vuln-ingest, supply-chain, ecr-registry)
│   ├── aws_registry_sbom.py        # Registry side-scan — select/pull/scan images → own SBOM + CVEs; scan_pulled_layers shared by ECR + non-AWS OCI (Slice-5 Tier B), pure
│   ├── aws_layer_fetch.py          # The hardened registry egress seam — ECR layer-blob GET (HTTPS + *.amazonaws.com) + non-AWS OCI registry_request/registry_blob_get (per-call host allowlist, SSRF-guarded redirect); the SOLE registry egress file, allowlisted
│   ├── aws_registry_oci.py         # Non-AWS OCI registry pull adapter — Docker Registry v2 Bearer dance + manifest + tag enum + layer pull (GHCR/DockerHub/Harbor/ACR), fail-closed on partial rootfs, pure (injected http seams)
│   ├── aws_factors.py              # Live inputs for the composite score + the ExposureGate producer; every saturation point published, unmeasured never zero, pure
│   ├── aws_scorecard.py            # FR-2 per-application scorecards: coverage stated, rank refused without a denominator, exceptions segregated, pure
│   ├── aws_ownership.py            # Application entity + 3-tier attribution (pin > tag > account); AMBIGUOUS never guessed, coverage travels with the buckets, pure
│   ├── aws_sla.py                  # SLA clocks / MTTR / pre-breach warning / closure rate; no now(), reports its own exception-assisted share, pure
│   ├── aws_riskscore.py            # Composite Cloud Risk Score (Appendix B corrected) + posture-score coverage qualifier (grade withheld <90%), pure
│   ├── aws_kra.py                  # KRA metrics — partial population yields an INTERVAL; MET only when the worst end holds; NOT_ESTABLISHED is its own column, pure
│   ├── aws_guardrail.py            # CI/CD gate verdicts — unavailable gate follows its strictest configured mode; degraded allow / break-glass both exit 2, never a pass, pure
│   ├── aws_trend.py                # Time-series + sufficiency in USABLE periods; refuses to project below 3 points; accuracy tracking refuses on its own terms, pure
│   ├── aws_ingest_credexp.py       # Vendor-neutral breach-corpus ingest — allowlist-built records, salted digests, no network, a hit is never a compromise, pure
│   ├── aws_cis_al2.py              # CIS Amazon Linux 2 v4.0.0 — the 35 of 287 recommendations SSM Inventory can decide (AL2-01/02/03) + the coverage statement, pure
│   ├── aws_cis_al2_map.py          # The AL2 mapping AS DATA — all 287 rows by data source, and the CAPABILITY each blocked row waits on. No titles reproduced
│   ├── aws_cis_db2.py              # CIS AWS Database Services — tranche 2: the 13 recorded gaps, 9 built (DDB-06/07, ELC-09, MDB-07, DOCDB-09/10, NEP-11, TS-03/04) and 4 proved unbuildable, pure
│   ├── aws_cis_foundations.py      # CIS AWS Foundations v7.0.0 — the 19 controls the catalogue did not already hold (ORG-01..06, ACCT-01/02, IAM-11..15, EC2-18, S3-11, LOG-11/12, VPC-07/08), pure
│   ├── aws_cis_foundations_map.py  # The v7.0.0 mapping AS DATA — all 70 recommendations, the v3.0→v7.0.0 renumbering, and the registers of citations removed and re-pointed
│   ├── aws_remediate.py            # Remediation engine — prioritized plan (reuses minimal_cut/ChokePoint) + remediation-as-code + exports, pure
│   ├── aws_codetocloud.py          # Code-to-cloud — IaC index (TF block extractor + CFN parse) + tiered T1–T5 matcher, pure
│   ├── aws_finding_detail.py       # Finding detail — risk/impact/step-by-step remediation for all 606 checks, pure offline data (GENERATED)
│   ├── aws_engine_eol.py           # Managed-service EOL — honest EOL-* date signals for RDS/Aurora/ElastiCache/OpenSearch/Redshift, pure
│   ├── aws_winvuln.py              # Windows OS-vuln — SSM DescribeInstancePatches real MSRC CVEs + WINEOL-* lifecycle, pure
│   ├── aws_patch.py                # Patch compliance slice — SSM patch states + missing patches shaped for the Patch Management screen, pure
│   ├── aws_sidescan_lambda.py      # Lambda artifact side-scan — zip/layer merge → OSV pipeline (DictExtractor subclass), pure
│   ├── aws_sidescan_image.py       # Container-image side-scan — OCI/Docker layer overlay + ECR fetch → OSV pipeline, pure
│   ├── aws_graph_neptune_loader.py # Neptune live loader — S3 bulk-load + openCypher runners (mock-tested), pure builders
│   ├── aws_graph.py                # SecurityGraph — nodes/edges, bounded traversal, graph.json (stdlib)
│   ├── aws_exposure.py             # Internet-reachability oracle — 4-gate AND, pure/testable (stdlib)
│   ├── aws_deepplane.py            # Deep-plane parsers/classifiers (Inspector/Macie/GuardDuty/AA), pure (stdlib)
│   ├── aws_correlate.py            # Attack-path correlation engine — enumerate/score/rank/choke-points, pure (stdlib)
│   ├── aws_effperm.py              # Effective-permissions solver — identity∩boundary∩SCP, deny-wins, pure (stdlib)
│   ├── aws_unused.py               # CIEM unused-access/right-sizing — Access-Analyzer+SLAD, dormancy down-rank, pure
│   ├── aws_sidescan.py             # Agentless CWPP core — inventory parsers + dpkg/rpm/apk vercmp + OSV match + secrets + HAS_VULN edges, pure
│   ├── cnapp_vulnstore.py          # On-disk SQLite index of the hub's vulnerability bundle — records + NVD read per query, built atomically from the persisted JSON, never an empty bundle for an unreadable index, pure (stdlib)
│   ├── cnapp_envname.py            # Product settings under both names: MONITORCLOUD_<NAME> first, then the pre-rename OVERWATCH_<NAME>; an empty value is "not set" — read by cnapp_authn, cnapp_mcp, cnapp_api, aws_live_scanner and scripts/overwatch_evidence.py
│   ├── aws_sidescan_ebs.py         # EBS Direct-API block plane — plan/delta/checksum/sparse-reassembly/cleanup, pure (live I/O deferred)
│   ├── aws_sidescan_fs.py          # Userspace fs extractor — GPT/MBR partition reader + root-fs selection (pure); DissectExtractor seam, never-false-clean (ext4/xfs parse = Linux-CI follow-on)
│   ├── aws_ed25519.py              # Vendored pure-stdlib Ed25519 (RFC 8032) — signs/verifies the offline vuln-feed bundle, no new dep
│   ├── aws_graph_neptune.py        # Neptune export — Gremlin bulk-CSV + openCypher MERGE + round-trip loader, pure
│   ├── aws_kube.py                 # Agentless KSPM/KIEM — CIS-EKS + K8s RBAC via injected read-only K8s API, IRSA cross-plane from the role's trust (irsa_trust_verdict), pure
│   ├── aws_flowlog.py              # VPC Flow-Log overlay — observed-traffic SG scope-down/unused-port/reject-talker (opt-in), pure
│   ├── aws_secrets.py              # AWS-resident secrets — SSM/Secrets-Manager posture classifiers (metadata only), pure
│   ├── aws_leastpriv.py            # Least-privilege generation — GRANTED-minus-USED right-sizing from SLAD (preserves Denies), pure
│   ├── aws_ingest.py               # External-vuln ingest — SARIF/CycloneDX/SPDX parsers → own onto graph → reachability re-rank, pure
│   ├── aws_copilot.py              # Grounded-RAG copilot — self-contained BM25 over the scan's own corpus, extractive/abstains, pure
│   ├── aws_aispm.py                # AI-SPM — AI execution-role blast-radius classifiers (privesc/reaches-crown/no-net-iso), pure
│   ├── aws_cdr.py                  # CDR-lite — normalize GuardDuty/ASFF/CloudTrail detections → THREAT_ON → reachability-ranked incidents, pure
│   ├── aws_forensics.py            # Cloud-forensics timeline — read-only CloudTrail events correlated w/ graph/findings/detections, pure
│   ├── cnapp_dast.py               # Imported DAST — a ZAP Traditional JSON report parsed into findings (no query string, param, attack or evidence kept), pure
│   ├── k8s_exposure.py             # Pods the internet reaches through a LoadBalancer Service or an Ingress (D35's reads), drawn as internet -EXPOSED_TO-> pod; host-name-only exposure is conditioned (D34), pure
│   ├── k8s_image_vulns.py          # A pod's running-image CVEs on the KIEM graph (KubePod-RUNS_IMAGE->KubeImage-HAS_VULN), from the runner's reads and the hub's registry scans, pure
│   ├── k8s_rbac_defaults.py        # Which RBAC grants are Kubernetes' own: the exact (binding, role, subject) rows of k8s_rbac_defaults.json, built from Kubernetes' bootstrap policy at pinned release tags; no label and no system: prefix is trusted, reads its data file once at import
│   ├── cnapp_ai_inventory.py       # The AI assets a scan read, kept as the payload's ai_inventory — agents (model, guardrail, KB links, action groups), knowledge bases, AgentCore, gateway targets; listed/unread per region, pure
│   └── compliance_crosswalk.py     # Compliance breadth — NIST 800-53 → 30+ framework crosswalk loader (accuracy-gated), pure
├── hub/               # the hosted platform — API, auth, workspaces, connectors
│   ├── aws_registry_connectors.py # Registry-connector config (CNAPP_REGISTRIES) — secret-ref → creds, host-qualify + host-consistency guard, enumerate→pull→side-scan orchestrator, secret mask, pure
│   ├── cnapp_ai_dashboard.py      # The AI security dashboard — AI check prefixes per cloud, AI assets from stored graphs + runner reports, AI findings, runtime verdict roll-ups (rules/targets/principals/trend), pure
│   ├── cnapp_dashboard.py         # The organization dashboard — coverage per data source, compliance by framework across clouds, trends, runtime analytics, the Overview layout (v55), imported DAST (v56), secrets in connected code
│   ├── cnapp_registries.py        # Registries managed in the console (schema v57) — stored definitions + latest scans, labels, JFrog Cloud hosts, the completed/incomplete/failed rule, when a scheduled scan is due
│   ├── cnapp_application.py       # The application registry (schema v17) -- workspace-scoped CRUD; validation on WRITE via the aws_ownership dataclass; warnings ride with the object
│   ├── cnapp_connectors.py        # Connector framework — route findings to Jira/Slack/PagerDuty/Splunk/ServiceDesk Plus/webhook (rules engine + delivery ledger + AR-002 baseline rules), pure
│   └── cnapp_secrets.py           # AWS Secrets Manager seam — only a secretsmanager:// ref is persisted; provenance-tagged, refuses to overwrite a secret it did not create
├── store/             # persistence — imported by both, imports neither
│   ├── aws_state.py         # Persistent state store — lifecycle/drift/MTTR/waivers, pure sqlite3
│   └── aws_state_dialect.py # Postgres/SQLite dialect — DDL/upsert/parse_state_url/row-shim, pure
├── tests/
│   ├── test_live_scanner.py # 69 unit tests (mock boto3)
│   ├── test_cnapp_phase1.py # 32 unit tests (graph, chains, trust, org fan-out, compliance rollup)
│   ├── test_exposure.py     # 35 unit tests (14-case FP/FN catalog + collector + attack path)
│   ├── test_deepplane.py    # 44 unit tests (deep-plane FP/FN catalog + collectors + flagship ATTACK-02)
│   ├── test_correlate.py    # 22 unit tests (path enumeration + scoring + choke points + section)
│   ├── test_effperm.py      # 32 unit tests (eval-order truth table, SCP scenarios, boundary cases)
│   ├── test_state.py        # 22 unit tests (lifecycle/coverage-gated resolve/waivers/MTTR/trend)
│   ├── test_unused.py       # 21 unit tests (dormancy/factor/right-sizing/down-rank/collection)
│   ├── test_phase5_integration.py # 17 tests (ceiling prunes edges end-to-end + defect regressions)
│   ├── test_sidescan.py     # dpkg/rpm/apk vercmp matrix, parsers, OSV match, secrets, edges, detect_fs
│   ├── test_vulnstore.py    # bundle index: differential vs the whole-file parse, damaged/half-written index, upgrade from JSON, shared-volume readers
│   ├── test_sidescan_ebs.py # block plane + live snapshot runner + provenance-guarded cleanup
│   ├── test_remediate.py    # 22 tests (plan prioritization, codegen, exports, fix-key, determinism)
│   ├── test_codetocloud.py  # 24 tests (TF/CFN parse, tiered matcher, false-match regressions)
│   ├── test_neptune_loader.py # 11 tests (request builders + mock bulk-load/openCypher runners)
│   ├── test_phase7_integration.py # remediation wiring + default-path invariant
│   ├── test_graph_neptune.py     # 14 unit tests (Gremlin CSV types+escaping, openCypher, round-trip)
│   ├── test_state_dialect.py     # 22 unit tests (URL parse, qmark→pyformat, upsert, row-shim, DDL parity)
│   ├── test_phase6_integration.py # 15 tests (ATTACK-02-from-agentless pillar + wiring + defect regressions)
│   ├── test_phase_minus1_defects.py # Phase −1 regressions (the eight pre-multi-cloud defects)
│   ├── test_aws_golden_parity.py    # golden AWS parity harness — six outputs byte-for-byte per estate
│   ├── _fake_aws.py         # botocore-model-backed fake boto3 Session (deterministic, no credentials)
│   ├── _golden_estate.py    # the scripted estates the golden harness scans (empty, exposed)
│   ├── golden/              # golden outputs (LF, pinned in .gitattributes; regenerate with --update)
│   └── samples/             # Vulnerable IaC + sample reports
├── scripts/
│   └── validate_live.py     # Read-only live-account validation harness
├── docs/banner.svg
├── docs/MULTICLOUD_ROADMAP.md  # multi-cloud plan of record (Azure/GCP/OCI/Alibaba/K8s)
├── docs/DECISIONS.md           # product decisions + the tests that enforce them (D15: cloud SDKs)
├── CLAUDE.md
├── SECURITY.md              # Security policy / responsible disclosure
├── CHANGELOG.md             # Release notes
├── .gitignore
├── LICENSE                  # GPL-3.0
└── README.md
```

## Conventions

- Both scanners are read-only -- `aws_live_scanner.py` uses only `describe`/`get`/`list` boto3 calls
- `aws_offline_scanner.py` is pure static analysis -- no AWS connectivity
- Non-AWS cloud SDKs live only in their provider's `providers/<prefix>*.py` modules (D15); no ambient credential chains
- Alibaba Cloud's modules are named `ali_*`: `providers/ali_plugin.py`, `providers/ali_client.py` (the SDK), `engine/ali_inventory.py` (the RAM reads) and `engine/ali_checks.py` (`ALI-IAM-01`, `ALI-IAM-02`); onboarding is `deploy/alibaba/README.md`
- AWS output changes only deliberately: the golden parity harness pins it byte-for-byte
- The primary branch is `main`
