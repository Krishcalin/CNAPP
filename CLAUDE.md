# CLAUDE.md -- AWS Security Scanner (OverWatch CNAPP)

## Project Overview

**OverWatch** is the product/brand name for the CNAPP built here: a full AWS
**Cloud-Native Application Protection Platform** (CSPM + CIEM + agentless CWPP +
DSPM + **AI-SPM** + CDR) whose north star is AWS-deep **toxic-combination attack paths**
over a unified security graph, with multi-account onboarding, choke-point
remediation, and code-to-cloud mapping. It ships as the live scanner + its
`aws_*` / `cnapp_*` engine modules + a hosted platform backend. (Brand assets:
`docs/banner.svg`; palette navy `#0b1120`, cyan→indigo `#38bdf8`→`#6366f1`, crown
gold `#f5b53d`, critical red `#ff3b5c`. Python module names stay `aws_*`/`cnapp_*` —
no code rename.) The repo also includes a separate pre-deploy IaC static scanner.
- **IaC Scanner** (`aws_offline_scanner.py` v1.1.0) -- static analysis of CloudFormation + Terraform files (100+ checks, 25+ services)
- **OverWatch — Live CNAPP** (`aws_live_scanner.py` v2.39.0) -- live AWS account audit via boto3 (**603 severity-mapped checks across 103 sections**, **all 603 carrying a full risk/impact/step-by-step remediation write-up**, 5 compliance frameworks, risk scoring, **multi-account/region**, **security graph**, **internet-exposure + L7 reachability engine**, **deep-plane ingestion + flagship attack paths**, **attack-path correlation + choke points**, **effective-permissions ceiling (boundary∩SCP)**, **persistent state/drift/waivers**, **CIEM right-sizing + least-privilege policy generation**, **non-human-identity posture** (NHI-01..05 — machine-vs-human classification off structural evidence only, console passwords on service accounts, unrotated machine credentials, unowned identities, third-party trust without `sts:ExternalId`, federated trust without a `:sub` condition; reads the principals and credential report the IAM section already fetches, so no new call and no new grant), **agentless side-scan CWPP** (Linux OS-pkg + language-dep + container-image + Lambda + managed-engine-EOL + Windows-via-SSM), **agentless KSPM/KIEM** (CIS-EKS + K8s RBAC + IRSA cross-plane) + **Fargate task fusion** + **VPC Flow-Log micro-segmentation**, **tag-based DSPM** (12 datastore kinds) + **AWS-resident secrets posture**, **AI-SPM** (AI execution-role blast radius fused into the graph), **CDR-lite streaming detection ingest → reachability-ranked incidents** + **cloud-forensics timeline**, a **grounded-RAG copilot** (answers only from the scan's own corpus), **external-vuln ingest** (SARIF/CycloneDX/SPDX → reachability re-rank), **Postgres/Neptune export**, **remediation engine + remediation-as-code**, **code-to-cloud IaC mapping**, **hosted multi-account onboarding + live Postgres backend**, **multi-tenancy / workspaces + workspace-scoped RBAC + usage metering (MSSP)**, **air-gapped / zero-telemetry packaging + a Terraform onboarding module + an AWS Marketplace listing**, **an interactive product tour + shareable URL deep links** in the web console, **supply-chain ingest** — SBOM snapshot/diff + license policy + standalone OpenVEX/CSAF-VEX + a shell-only CI/CD image-scan GitHub Action + a below-admin `ingest` RBAC tier), **agentless ECR registry enumeration + opt-in layer-pull** (Tier-A native scan findings across all tagged images + Tier-B own-SBOM CVEs behind a two-key `CnappImageLayerPull` grant, converging on one ECRImage node, persisting as diffable snapshots; the hardened `aws_layer_fetch` egress seam), **non-AWS OCI registry connectors** (GHCR / Docker Hub / Harbor / ACR — one Docker Registry v2 Bearer-dance adapter reusing the SAME allowlisted egress file under a per-call host allowlist + SSRF-guarded blob redirect; secret-ref-only creds; display-only results; `aws_registry_oci.py` + `aws_registry_connectors.py`), plus **hub hardening** — a pooled psycopg3 Postgres backend (real concurrency) + **workspace-scoped connectors** (MSSP tenant isolation: a `connector_workspace` binding, a `connector_gate`, and delivery-path scoping). The full 8-phase vuln/misconfig detection roadmap (`docs/OVERWATCH_VULN_ROADMAP.md`) is COMPLETE; per-release history is in `CHANGELOG.md`. (Note: `aws_live_scanner.VERSION` tracks the whole platform, incl. hosted-backend + packaging releases; the scanner engine itself is unchanged by the multi-tenancy / packaging slices. **Zero-telemetry** — every egress is AWS or an operator-opt-in seam, enforced by `tests/test_zero_telemetry.py`; see `NETWORK.md` + `docs/AIRGAP_RUNBOOK.md`. Offline packaging = pinned `requirements*.txt` + a `--no-index` `Dockerfile` + `scripts/build_offline_bundle.sh`; the fail-closed ASGI launcher is `cnapp_server.py`. Onboarding via CFN **or** the parity-tested `deploy/terraform/scanner-role/`; distributed as a self-hosted Marketplace container (`deploy/marketplace/`) priced on accounts-under-management.)
- **Security Graph** (`aws_graph.py`) -- dependency-free ARN-keyed property graph the live scanner projects findings onto (Neptune migration seed)
- **Exposure Oracle** (`aws_exposure.py`) -- pure, dependency-free internet-reachability core (SG ∩ stateless NACL ∩ IGW route ∩ public-IP)
- **Deep-Plane Core** (`aws_deepplane.py`) -- pure Inspector/Macie/GuardDuty/Access-Analyzer parsers + the CAN_READ_DATA object-probe matcher
- **Correlation Engine** (`aws_correlate.py`) -- pure attack-path enumeration + gated-multiplicative scoring + choke-point ranking
- **Effective-Permissions Solver** (`aws_effperm.py`) -- pure identity ∩ permission-boundary ∩ SCP evaluator (explicit-deny-wins, condition-aware, fail-open) that refines/drops escalation edges
- **State Store** (`aws_state.py`) -- pure stdlib-sqlite3 finding lifecycle / drift / MTTR / posture-trend / waivers (the scanner's memory)
- **CIEM Right-Sizing** (`aws_unused.py`) -- pure unused-access classification (Access Analyzer + SLAD) + dormancy down-rank overlay
- **Agentless Side-Scan** (`aws_sidescan.py` + `aws_sidescan_ebs.py`) -- pure CWPP core: OS-package inventory + ecosystem-correct (dpkg/rpm/apk) OSV vuln matching + on-disk secrets → HAS_VULN edges; EBS Direct-API block plane (plan/checksum/sparse-reassembly/cleanup) + live snapshot runner (guaranteed cleanup). Real fs extraction deferred
- **Persistence Backends** (`aws_state_dialect.py` + `aws_graph_neptune.py` + `aws_graph_neptune_loader.py`) -- pure Postgres DDL/upsert/dialect generators + Neptune Gremlin-CSV / openCypher graph export + live bulk-load/openCypher runners
- **Remediation Engine** (`aws_remediate.py`) -- pure prioritized fix plan (reuses `aws_correlate.minimal_cut`/`ChokePoint`) + remediation-as-code (Terraform/CFN/CLI) + runbook/JSON/issue/PR exports; read-only, never applies
- **Code-to-Cloud** (`aws_codetocloud.py`) -- pure IaC index (Terraform block extractor + CFN parse) + tiered T1–T5 matcher mapping a live finding to its source IaC resource
- **Finding Detail** (`aws_finding_detail.py`) -- pure offline data module: `FINDING_DETAIL={check_id:{risk, impact, steps[...]}}` for all 603 check IDs (100% of `REMEDIATION_MAP`); the detailed risk / business-impact / step-by-step remediation the JSON (`finding_catalog`) and HTML (per-finding cards) reports render. Falls back to the one-line `REMEDIATION_MAP` CLI for any uncatalogued check
- **Managed-Engine EOL / Windows Vuln** (`aws_engine_eol.py` + `aws_winvuln.py`) -- pure offline signals: managed-service end-of-life (honest `EOL-*` date facts, not speculative CVEs) and agentless Windows OS-vuln via `ssm:DescribeInstancePatches` real MSRC `CVEIds` (+ synthetic `WINEOL-*`)
- **Container/Lambda Side-Scan** (`aws_sidescan_image.py` + `aws_sidescan_lambda.py`) -- pure `DictExtractor` subclasses: OCI/Docker layer overlay + Lambda artifact merge → the Phase-3 OSV/SBOM pipeline verbatim (Inspector-independent image/Lambda CVEs)
- **Agentless KSPM/KIEM** (`aws_kube.py`) -- pure CIS-EKS + K8s RBAC analysis over an injected read-only Kubernetes-API seam; cross-plane ServiceAccount → AWS-role (IRSA/Pod-Identity) paths. Fail-open when the cluster API is unreachable.
  - **The role's trust is the authority for IRSA**, not the SA annotation (`irsa_trust_verdict`: OIDC provider + `:sub`, including `StringLike`).
    - An annotation the trust does not admit draws no edge, and a KIEM-01 INFO says so.
    - An unreadable trust keeps a CONDITIONED edge.
    - A wildcard trust gives conditioned `irsa-trust` edges from every service account it admits.
  - A denied K8s LIST is a KSPM-00 "NOT evaluated" INFO, never an empty clean.
- **VPC Flow-Log overlay** (`aws_flowlog.py`) -- pure observed-traffic analysis behind an injected CloudWatch-Logs-Insights seam: evidence-based SG scope-down / unused-port / reject-talker (opt-in `--flow-logs`, fail-open)
- **AWS-resident secrets** (`aws_secrets.py`) -- pure SSM / Secrets-Manager posture classifiers (plaintext-looks-secret, managed-key-vs-CMK, reference-suffix deny). Metadata only — never a `GetParameter` / `GetSecretValue`
- **Least-privilege generation** (`aws_leastpriv.py`) -- pure GRANTED-minus-USED right-sizing from SLAD: drops unused services, narrows wildcards, PRESERVES source Denies (never broader than source), never a deny-all
- **External-vuln ingest** (`aws_ingest.py`) -- pure SARIF/CycloneDX/SPDX parsers → own each CVE onto a graph node → enrich from OverWatch's own OSV/EPSS/KEV bundle → re-run reachability so CVEs rank by attack-path exploitability, not CVSS
- **Grounded-RAG copilot** (`aws_copilot.py`) -- pure self-contained BM25 retrieval over the account's own scan (findings / paths / choke points); extractive-by-default (composes only from corpus fields, ABSTAINS rather than hallucinating), optional injected LLM seam gets ONLY the retrieved corpus
- **AI-SPM** (`aws_aispm.py`) -- pure classifiers for the blast radius of an AI resource's execution role (`role_privesc_capable` / `role_reaches_crown` [a graph query over the `CAN_READ_DATA` edges DSPM emits] / `ai_network_exposed` / `is_ai_crown`); fused onto the graph POST-clobber in the DATA section → `AISPM-01..03` + the conditional `AIPATH-01` (egress + role reach, no ingress claim), with `aws_correlate.py` byte-unchanged
- **AI-posture scanner sections** — `VECTORSTORE` (VEC-*, who can reach the agent's
  corpus and who holds its key), `SHADOW_AI` (SHAI-*, AI built by a role nobody
  declared, in a region nobody scans) and `AI_LOGGING` (AILOG-*, where the prompts
  land once BDR-01's advice is taken). All three were dispatchable and absent from
  `SECTIONS`, the default run list, so no scan ran them and their names appeared in
  no document — 14 checks nobody could reach. `tests/test_section_reachability.py`
  is the ratchet that stops a section being dispatchable and unrun again; it caught
  `SIDESCAN` in the same state, which had made `--side-scan` a flag nothing acted on.
- **CDR-lite** (`aws_cdr.py`) -- pure normalizers for GuardDuty / Security Hub ASFF / CloudTrail-anomaly detections; fold onto the stored graph as `THREAT_ON`, re-run reachability reusing `aws_ingest._ingest_predicates` so a detection on an internet→crown/admin path or a crown store escalates to a ranked **incident** (isolated detection never does; honest collapse with no scan)
- **Cloud-forensics timeline** (`aws_forensics.py`) -- pure `build_timeline` correlating read-only CloudTrail management events with the graph / findings / detections + per-event anomaly flags; behind an injected `trail_reader` seam, `FORENSIC-00` fail-open (never a phantom clean timeline)
- **Web Console** (`frontend/`) -- React 19 + Vite + TS + Tailwind v4 SPA over the hub API: Overview / Attack Paths (interactive React Flow graph) / Findings / Vulnerabilities / **Supply Chain** (SBOM diff · license policy · VEX) / Cloud Accounts + onboarding wizard / Inventory / Identity / Compliance / Remediation / Reports / Settings. **Scope + every open panel live in the URL** (shareable/bookmarkable deep links via `lib/deeplink.ts`), and an **interactive product tour** (`lib/tour/`) replays 5 canned scenarios over the live console. Runs on engine-shaped sample fixtures (zero AWS) or the live hub. **Vitest** covers the deep-link codecs + a fixture-grounded scenario guardrail

- **Ownership attribution** (`aws_ownership.py`) -- pure Application entity + three-tier attribution (explicit resource pin > tag selector > whole-account claim); a tier matching two applications stops as AMBIGUOUS rather than falling through, and `AttributionCoverage` travels with the buckets so a scorecard cannot render a subset as a total
- **SLA / MTTR** (`aws_sla.py`) -- pure remediation clocks, MTTR by band, pre-breach warning and closure rate; no `now()` anywhere (a published KRA must be recomputable), built on the coverage-gated resolve so it measures verified remediation rather than ticket closure. Reports the exception-assisted share of its own headline
- **Cloud Risk Score** (`aws_riskscore.py`) -- pure composite (`OW2-CC-001..006`) with Appendix B's three defects corrected: weights normalised in the engine, risk/posture direction resolved, compensating controls credited against `findings` only and gated on live exposure. An unmeasured factor is excluded and its weight redistributed, never scored 0.0; below 50% weight coverage the composite is refused. Also qualifies the shipping posture score, withholding the letter grade below 90% check coverage
- **KRA metrics** (`aws_kra.py`) -- pure metric layer where a partial population yields an INTERVAL, not a value, and a verdict is asserted only where the whole interval supports it (`NOT_MET` survives incomplete data; `MET` does not). `NOT_ESTABLISHED` occupies its own column; where the denominator itself is unreadable, no value is reported. Derives the `OW2-KM-002` metric dictionary from the declarations
- **Guardrail gate decisions** (`aws_guardrail.py`) -- pure CI/CD verdict layer: an unavailable gate does what its strictest configured mode would have done, every permissive path is a degraded allow or an attributed break-glass override (both exit 2, never a pass), and a pipeline timeout is an incomplete evaluation rather than consent. **Wired into the IaC gate** (`aws_offline_scanner --policy --environment --break-glass-* --gate-record`), where it replaced an `except PolicyError: continue  # inert policy` that dropped an unparseable policy and exited 0 — D5's own defect, in the one gate this product ships into other people's pipelines
- **Trend & forecast sufficiency** (`aws_trend.py`) -- pure time-series with sufficiency counted in USABLE periods rather than elapsed time; below three usable periods no projected value is produced at all (the observed series still is). Accuracy tracking refuses on its own terms until enough predictions resolve. **Wired to `GET /accounts/{id}/forecast`** via `monthly_series`, which emits a month with no scan as an explicit GAP rather than skipping it — skipping is the tempting implementation and it is how a series that is mostly hole reports itself production-grade
- **Credential-exposure ingest** (`aws_ingest_credexp.py`) -- pure vendor-neutral breach-corpus normaliser joining leaked identities to cloud principals. No network calls, credential material never enters the product (allowlist-built records + salted digests), and a hit is recorded as an observation of a corpus, never as a compromise. **Wired to `CREDEXP-00..03`** in the IAM section via `--cred-exposures --cred-exposure-salt --estate-domains`, with `iam:ListAccessKeys` collected so the leaked-key join can actually run. CREDEXP-00 states what could NOT be determined, because with no key inventory an empty result means "we could not look" and reads as "you are clean"

### Multi-cloud programme (in progress) — read this before touching the core

OverWatch is being extended to Azure, Google Cloud, Oracle Cloud (OCI), Alibaba Cloud and Kubernetes
(every distribution). The plan of record is **`docs/MULTICLOUD_ROADMAP.md`**: architecture, phases, gates,
effort, and open decisions. The owner ratified this order:

1. fix-first defects;
2. Phase 0 foundation;
3. Azure, with the Kubernetes core in parallel;
4. GCP plus cross-cloud attack paths;
5. Oracle Cloud;
6. Alibaba International.

Azure China and Alibaba China come only on customer demand.

**Rules for working in this repo while it happens:**
- **AWS is "provider zero". Do not port `aws_live_scanner.py`.** Build neutral modules beside it: `engine/cnapp_*`
  now, and `providers/<prefix>*` once the plugin contract (F5) lands. Move AWS onto a neutral piece only behind
  a differential test.
- **`tests/test_aws_golden_parity.py` must stay green** for any change meant to leave AWS behaviour alone.
  - It scans the estates in `tests/_golden_estate.py` through `tests/_fake_aws.py`, a fake session built from
    botocore's own service models: unknown operations raise, and unscripted ones return the model's empty output.
  - The clock is frozen, and `time.sleep` advances it instead of waiting.
  - It compares six outputs byte-for-byte with `tests/golden/`.
  - An intended AWS output change runs `python tests/test_aws_golden_parity.py --update` and says why in the
    commit.
- **D15 (`docs/DECISIONS.md`): non-AWS clouds use their official SDKs, confined per provider.**
  - A provider's SDK may be imported only by `providers/<prefix>*.py`: `azure_`, `gcp_`, `oracle_`, `ali_`.
    It never goes in `engine/`, `hub/` or `store/`.
  - Ambient credential chains (`DefaultAzureCredential`, `google.auth.default`, …) are banned everywhere.
  - The `kubernetes` client stays refused, and `aws_kube`'s GET-only transport stays.
  - These are enforced in Section B2 of `tests/test_zero_telemetry.py`. A new package is a D15 amendment.
- **D11's hub-local exemption is the `cnapp_` prefix and the `hub/` layer.** A neutral `engine/cnapp_*` module
  is inspected for mutating calls like any other.
- **A new module needs a real caller in the same slice** (`tests/test_unreached_modules.py`). That is why the
  neutral IDs (`cnapp_ref`) landed with the plugin contract that uses them, and why `cnapp_kinds` waits for
  `cnapp_correlate` (F8).
- **Scans go through the provider registry.** `cnapp_service.default_scan_runner` asks
  `cnapp_provider.ProviderRegistry.for_scope(scope_uid)` for a plugin. `providers/aws_plugin.py` is the only
  one so far. A scope whose provider has no plugin raises `UnknownProvider` and is never scanned as AWS.
  Layers: hub → providers → engine → store, and no provider imports another (`tests/test_layering.py`).

**Status:**
- **Phase −1:** done and merged (PR #19). Each fix has a regression in
  `tests/test_phase_minus1_defects.py`:
  1. admission `DANGEROUS_CAPS` now includes `ALL`, pinned as a superset of the scanner's set;
  2. the webhook matches `pods/ephemeralcontainers`;
  3. the onboarding method is normalised before any secret is written (`stackset → org`, unknown → 422);
  4. `org_attack_paths` enumerates every account's admin terminal;
  5. IRSA edges follow the role's trust (below);
  6. a denied K8s LIST or a failed Pod Identity read emits a "NOT evaluated" INFO;
  7. MCP redaction covers Azure, GCP, OCI and Alibaba identifiers;
  8. SDK imports are confined.
- **Phase 0, slice 1:** done and merged. D15, D11 scoping and the golden harness (F1).
- **Phase 0, slice 2:** done and merged. `cnapp_ref` (F3 ids), `cnapp_provider` (F5), the `providers/`
  layer with `aws_plugin`, SDK-aware D4/D11 guards, and the Postgres migration advisory lock.
- **Phase 0, slice 3:** done and merged.
  - **F4, schema v27:** `cloud_connections`, `scopes`, `scope_closure` and `workspace_scopes`, used only for
    non-AWS clouds. AWS accounts stay in `accounts` and are projected as scopes. The store is
    `hub/cnapp_scopes.py`; the routes are `/connections` and `/scopes`.
  - **F6:** `aws_checkdef` takes a `provider`, validated per provider.
  - **F7:** `engine/cnapp_finding.py`, used by `serialize_scanner` (v1) and `/scopes/{uid}/findings` (v2).
  - **Ratchet:** every Postgres `REFERENCES` must point at a table created earlier in `POSTGRES_DDL`.
- **Phase 0, slice 4:** done and merged. The three shared decisions every cloud
  goes through:
  - **F8, `engine/cnapp_correlate.py` + `engine/cnapp_kinds.py`.** The attack-path engine with its vocabulary
    passed in and a SET of admin terminals. The hub's estate view uses it. The per-account AWS scan keeps the
    frozen `aws_correlate`. For AWS, the vocabulary derived from `cnapp_kinds` must equal the frozen constants.
  - **F9, `engine/cnapp_access.py`.** `decide(layers)` holds the invariants: only a provable denial drops, an
    unreadable layer never drops, a condition downgrades, and deny wins. `aws_effperm.pivot_effective` and
    `drop_reason` are now a mapping onto it (`pivot_layers`).
  - **F10, `engine/cnapp_exposure.py`.** `evaluate(gates)`: reachable only if every gate is open; unknown
    fails closed but is listed; ports narrow gate by gate. `aws_exposure.compute_exposure` is now
    `exposure_gates` + `evaluate`.
  - **Proof:** each rebuilt AWS function is checked by a differential test against its pre-change copy
    (`tests/test_cnapp_{correlate,access,exposure}.py`), plus a non-vacuity check on the randomised inputs.
- **Phase 0, slice 5:** done and merged. Only the parts of F11–F13 with a caller today:
  - **F11:** `AccountRegistry.claim_next_job` claims each queued job atomically (Postgres `FOR UPDATE SKIP
    LOCKED`, SQLite compare-and-set), so workers scale by process without scanning an account twice.
    `engine/cnapp_endpoints.py` holds every provider's hosts per sovereign environment, read from the official
    SDKs. `cnapp_scopes.ENVIRONMENTS` derives from it, and NETWORK.md's multi-cloud block is generated from it:
    after changing it, run `python scripts/gen_network_endpoints.py --update`.
  - **F12:** `engine/cnapp_signals.Detection` is the detection contract, and `aws_cdr.NormalizedDetection` is
    the same class. A content key in `evidence` raises. `SOURCES` must list every source a normaliser writes.
  - **F13:** `ScopeStore` requires `resolvable_schemes`. A `credential_ref` must use a scheme the configured
    backend resolves (`cnapp_secrets.resolvable_schemes()`).
  - `test_zero_telemetry` F1/F2 had checked nothing since the layer split. They now sweep every module that
    builds a detection.
  - **Deferred to Phase 1:** SDK client factories, rate limiter, non-AWS secret backends, token broker, and the
    side-scan contract. **Open:** a scan-job lease, because a worker that dies mid-scan strands its account.
- **Phase 0, slice 6:** done and merged. This completes Phase 0, apart from the
  deferrals the roadmap lists under Phase 1.
  - **F14:** `?provider=` on `/scopes` and `/connections`, plus `?environment=` on `/connections`; an
    unknown value is a 400. `tests/test_api_v2.py` walks the route table, so a new `/connections` or
    `/scopes` route must answer its owner 200 and another tenant 404 or the suite fails. A cross-tenant
    409 no longer names the other workspace.
  - **F15:** `tests/_plugin_conformance.py` (read only, denied is never PASS, every page is read), run on
    the AWS plugin through `FakeSession(deny=..., paged=True)`, a stub and three broken stubs.
    `tests/_synthetic_estate.py` plants paths and decoys for `cnapp_correlate`. `tests/_egress_replay.py`
    refuses any lookup or connect. `scripts/validate_live.py --provider`.
  - **A new provider plugin must pass `tests/_plugin_conformance.py`** with a harness of its own.
  - The conformance suite fixed false-cleans in RDS-01/02, IAM-14 and PATHS-01, and one-page reads of S3
    buckets and VPCs. IAM-14's fix is why the exposed goldens changed.
  - The greedy choke cut is not always minimal. That is a strict xfail in `tests/test_synthetic_estate.py`,
    because `aws_correlate` is frozen.
- **Phase 1** is built in slices; the roadmap's Phase 1 table lists them.
  - **Azure slice 1:** done and merged. `providers/azure_client.py` is the only
    place an Azure SDK object is built: explicit credentials, the cloud passed explicitly (never the
    ambient `AZURE_CLOUD`), the authority pinned with MSAL instance discovery off, and the endpoint
    checked against `cnapp_endpoints`. `engine/azure_inventory.py` collects a Resource Graph snapshot,
    with every gap named. `engine/azure_checks.py` holds 15 `AZ-` checks.
  - **To add an Azure check:** declare a `CheckDef(provider="azure")` in `engine/azure_checks.DEFS`,
    add its evaluator to `CHECKS`, and add its query to `azure_inventory.QUERIES` if it reads a new
    family. The fake in `tests/_fake_azure.py` and the conformance harness in
    `tests/test_azure_plugin.py` exercise it.
  - **Azure slice 2:** done and merged. Schema v28: `scope_jobs`, and
    `heartbeat_at` on every scan job. `POST /scopes/{uid}/scans` queues a scan; the worker runs it
    through the plugin's `open_session` (which asserts the token's tenant) and stores the result per
    scope. Jobs are leased: `cnapp_worker._lease` renews them, and `cnapp_registry.reap_stale` fails
    a lapsed one, so a dead worker no longer strands an account.
  - **No test may reach the network.** `tests/conftest.py` refuses every non-loopback lookup and
    connection. Use the fakes; never a real credential.
  - **Azure slice 4:** done and merged. Entra ID through
    Microsoft Graph: `providers/azure_client.GraphSource` (azure-core's pipeline, not msgraph-sdk; see
    the D15 note), `engine/azure_directory.py` (the collector) and `engine/azure_entra.py` (nine
    `AZ-ENT-` checks). The directory is read on a connection's root scope only.
  - **Azure slice 5:** done, on branch `feat/phase1-azure-5`. `engine/azure_graph.py` builds the access
    graph (exposure on `cnapp_exposure`, access on `cnapp_access`, paths on `cnapp_correlate` with the Azure
    vocabulary) and reports toxic path #1 as `AZ-PATH-01`. New Azure node kinds must also go in
    `tests/test_console_node_parity.KNOWN_KINDS` and `frontend/src/lib/nodes.ts`.
  - **Azure slice 3:** done offline, on branch `feat/phase1-azure-3` (built on slice 5). Admin consent bound
    by a single-use `state` (`hub/cnapp_consent.py`, schema v29), the keyless AWS-signed assertion
    (`hub/cnapp_federation.py`), `POST /connections/{id}/validate`, and the customer IaC in `deploy/azure`.
    `tests/test_azure_iac.py` derives the modules' Graph permissions from `engine/azure_directory.QUERIES`:
    a new Graph query that needs a new permission must be granted in both Terraform modules.
  - **Kubernetes slice 1:** done, on branch `feat/phase1-k8s-1` (built on Azure slice 3).
    `engine/k8s_core.py` holds the provider-neutral posture logic (`aws_kube` re-exports it: never
    redefine a moved name there), and `engine/k8s_source.py` the paged, tri-state reads and the
    coverage ledger. EKS Layer B reads through `aws_kube.default_k8s_request`; tests drive it with
    `s._k8s_request = fake` (status-aware) or the older `s._k8s_get = fake`.
  - **Azure onboarding console page:** done, on branch `feat/phase1-azure-onboarding-console`.
    `routes/CloudConnections.tsx` (`/connections`), `routes/AzureConsentReturn.tsx` (`/onboarding/azure`,
    the consent redirect target) and `api/connections.ts`, which has no sample fallback and sends
    `X-Workspace-Id` on every call. Its logic is in `lib/azureOnboarding.ts` (vitest). The console's own
    ratchets apply: `lib/cap.test.ts` refuses a literal `.slice(0, N)` that is not declared.
    There is no Node on the host: run `npm ci && npm test && npm run lint && npm run build` in a
    `node:22-alpine` container over a copy of `frontend/`.
  - **Kubernetes slice 2:** done, on branch `feat/phase1-k8s-2`. `providers/k8s_plugin.py` (the generic
    connector), `engine/k8s_checks.py` (31 `K8S-` checks) and `engine/k8s_cis.py` (CIS Kubernetes, cited
    as edition 2.0: never cite a CIS number the catalogue does not hold). `POST /connections/kubernetes`
    takes a token, checks the address (`k8s_source.api_server_problem`) and stores the token and CA behind
    a secret ref. The `overwatch-reader` ClusterRole in `deploy/kubernetes` must grant exactly the reads in
    `k8s_source.RESOURCES` (`tests/test_k8s_plugin.py`). Tests use `tests/_fake_k8s.FakeApiServer`.
  - **Kubernetes slice 3:** done in part, on branch `feat/phase1-k8s-3`. `engine/k8s_kiem.py` is the
    in-cluster identity graph (fifteen escalation primitives -> `KubeAdminCapability`; cluster-wide is
    unconditional, one namespace is CONDITIONED) plus `K8S-KIEM-01/02` and `K8S-WI-01`. The cloud edge
    is read from the CLOUD, never from a pod annotation (decision #6): `engine/azure_federation.py`
    turns federated credentials (any audience) into trusts, read per managed identity through ARM
    (`azure_client.FederatedCredentialSource`, azure-mgmt-msi, api-version 2024-11-30, because they are
    not in Resource Graph), and `engine/cnapp_join.py` matches one to a ServiceAccount on the cluster's
    own OpenID issuer (`k8s_source.read_issuer`) and the exact `system:serviceaccount:<ns>:<name>`
    subject; an issuer the scan could not read joins the exact subject CONDITIONED and is a coverage
    gap. `GET /org/cross-cloud/attack-paths` serves the resulting cross-cloud paths; it crosses
    scopes, NEVER workspaces. Adding a node kind means `cnapp_kinds`, `frontend/src/lib/nodes.ts`,
    `explorer.ts` and `tests/test_console_node_parity.KNOWN_KINDS` together.
  - **Platform slice 1:** done, on branch `feat/phase1-platform-estate`. Schema v30. Estate-wide
    path search goes through `engine/cnapp_estate.enumerate_estate` (per connected component, the
    `internet` hub cut out first), never one `enumerate_paths` call over an estate: one call runs out
    of budget and returns a fraction of the paths silently. A view filters with `keep=` (applied
    INSIDE the search, before the per-pair cap), never after. `hub/cnapp_estate.py` holds the graph
    rows and the materialised estate; `PlatformService.estate()` serves it while its fingerprint (the
    graph versions) matches and recomputes otherwise. A new result store must implement
    `graph_versions` and `graphs`. `tests/test_estate_scale.py` holds the 1M-node budget
    (`CNAPP_PERF=1`; 71 s / 1.8 GB measured, budget 180 s / 3 GB).
  - **Azure paths, resource plane:** done, on branch `feat/phase1-azure-paths`. `engine/azure_graph.py`
    adds AZ-PATH-02 (listKeys -> shared-key storage), -04 (vaults/write -> access-policy vault) and -07
    (run-command -> a privileged second VM), each from an internet-exposed VM's identity. A role's
    capability is `_role_grants` over the definition, or a built-in table (Owner/Contributor grant all,
    Reader none) else UNDETERMINED -> WARN. #2/#4 are reachability findings (data terminals the engine
    will not score without a CVE); #1/#7 go through the engine. New kinds AzureStorageAccount /
    AzureKeyVault (crown by prop). Tests: `tests/test_azure_paths_resource.py`.
  - **Azure paths, identity plane:** done, on branch `feat/phase1-azure-entra-paths`.
    AZ-PATH-03 (a service principal with an escalating Graph permission -> Global Admin ->
    elevated access, controlled through an exposed workload, a long-lived secret or a
    non-admin owner) and AZ-PATH-06 (a federated credential admitting `pull_request` or a
    claims-matching expression, on an identity that reaches Owner). Only where the directory
    is read (root scope). `engine/azure_directory.py` adds the service-principal listing and
    per-object reads (app federated credentials, owners). Tests:
    `tests/test_azure_paths_identity.py`.
  - **Azure path #8, public data:** done, on branch `feat/phase1-azure-exposure`.
    - `engine/azure_public_data.py` decides whether a blob container serves anonymous reads, from three gates on `cnapp_exposure`. It reports `AZ-STG-06` (HIGH) for any public container, and `AZ-PATH-08` (CRITICAL) when the account carries a classification tag.
    - `AzureBlobContainer` is a direct public terminal, scored by the engine like a public S3 bucket.
    - Containers are listed per account through Resource Manager by `providers/azure_client.BlobContainerSource`, on azure-core with no new package, and only where no account gate is already closed.
    - The Foundry form of #8 is `AZ-AI-01`, a posture check, because a keyed endpoint is not anonymous. The SQL form is not built yet.
    - Tests: `tests/test_azure_public_data.py`.
  - **Azure GA gate, items 1 and 3:** done, on branch `feat/phase1-azure-gate`.
    - `tests/_synthetic_azure.py` plants all eight paths as INPUTS, each in a subscription of its own, beside one-link-broken decoys. `tests/test_azure_gate.py` requires the FAIL rows to equal the planted set exactly over 16 seeds.
    - **#1 and #7 are decided by reachability** (`azure_graph._admin_routes`), never read off the ranked path list: that list is capped and once dropped real findings.
    - **A VM whose exposure is undetermined** (`maybe`, `_maybe_reach`) is a WARN on every path its identity would make, never only on #1.
    - **NSG rules are judged per interface** (`nsg_evaluate`: destination, ASGs, address family).
    - The hunt's regressions are in `tests/test_azure_hunt.py`; its residuals are in the roadmap for the owner.
  - **Azure groups and public fronts:** done, on branch `feat/phase1-azure-groups`. Two of the hunt's residuals.
    - `GroupMember.Read.All` (a new consent, the owner's call) reads the transitive members of every group that holds an Azure role or a tenant-wide privileged directory role; paths and Entra checks follow the role to them.
    - A public load balancer or application gateway is a node of its own (`AzureLoadBalancer`, `AzureApplicationGateway`), its forwarded ports judged through the backend's NSGs. Under Virtual Network Manager security admin rules the verdict is undetermined. Tests: `tests/test_azure_groups.py`, `tests/test_azure_fronts.py`.
  - **Azure CIS Foundations:** done (built on the groups branch). Every recommendation of CIS Microsoft Azure Foundations **6.0.0** decided in `engine/azure_cis_map.py`; 91 checks in `engine/azure_cis.py`; `CIS-AZURE` is a native framework.
    - **The edition is 6.0.0** because 7.0.0's numbering is not public; three public sources agree on 6.0.0's 127. Cite no CIS number the mapping does not hold, and never one from the Compute, Database or Storage Services benchmarks (no public list).
    - A check's `CIS-AZURE` key comes from `azure_cis_map.homes()`, never a literal. `tests/test_azure_cis_map.py` holds the map, the checks and `docs/CIS_AZURE_BENCHMARK.md` (GENERATED: `python scripts/cis_azure_benchmark.py`) together.
    - **Settings Resource Graph does not index are read through `engine/azure_arm.READS`.** It is the allowlist `providers/azure_client.ArmReadSource` enforces. To add one: declare the read (suffix, an api-version read from azure-rest-api-specs, the `.../read` action), script it in `tests/_fake_azure.FakeArm`, and name it in the check's `needs`. A read that never ran is a gap, never an empty answer.
    - The User Access Administrator id was wrong (`...4fb4-a5c3-7773c4a72abd`) in the access graph and two fixtures; it is Microsoft's `18d7d88d-d35e-4fb5-a5c3-7773c20a72d9` now.
    - An adversarial review's 9 defects and 6 smaller ones are fixed and pinned at the end of `tests/test_azure_cis.py`. NSG rules are judged per address family; an alert narrowed by any other condition does not count.
- **Phase 2, GCP slice 1 (CSPM):** done and merged.
  The Google Cloud provider, built the way the Azure one was and on the same contract.
  - **Transport (D15):** `providers/gcp_client.py` is the only place a Google SDK object is
    built: `google-cloud-asset` and `google-auth`, pinned. Credentials are explicit (a
    service-account key behind a secret ref, DEGRADED, or Workload Identity Federation
    through an injected assertion); `google.auth.default` stays banned. The Asset API,
    STS and IAM Credentials hosts come from `engine/cnapp_endpoints`, and the credential
    asks for the read-only scope. `open_session` asserts the credential's service account
    equals the connection's before anything is read.
  - **Inventory:** `engine/gcp_inventory.py` reads Cloud Asset Inventory `ListAssets` for 71
    families (RESOURCE, IAM_POLICY and ORG_POLICY content) under an organization, folder
    or project. The project listing comes first; a scope that shows no project is blind
    (every family a gap), because CAI answers an unreadable parent with nothing rather
    than an error. Every page is followed; a denied family is NOT EVALUATED with the
    `cloudasset.assets.list*` permission on the ledger; `collected_at` is stamped so age
    checks replay the same way.
  - **Checks:** 356 `GCP-` checks across ten family modules (`engine/gcp_checks_*.py`),
    joined by `engine/gcp_checks.py`: IAM 36, organization policy 52, storage 14, compute
    38, network 43, data (Cloud SQL, BigQuery, KMS, Secret Manager, Pub/Sub, Artifact
    Registry, Memorystore, Dataproc, Spanner, Bigtable, Filestore, Composer) 80, GKE 33,
    logging and monitoring 23, serverless 22, AI 15. Built from a catalogue of what
    Prowler, CloudSploit, ScoutSuite, Steampipe, Prisma Cloud, Defender for Cloud and
    Lacework check on GCP, Google's Security Health Analytics detectors and the
    secure-by-default constraints. A record check returns PASS, FAIL or WARN, where
    **WARN means the record does not state the fact** and is never an invented PASS; a
    project check judges a project from several families (a metric AND its alert, an
    audit config, an inherited org policy). Every check reads one CAI permission, so the
    onboarding grant is `roles/cloudasset.viewer` and nothing else.
  - **Organization policies are judged on the policies SET, not the effective policy:**
    enforced at the project or nearest ancestor is PASS, explicitly not enforced is FAIL,
    set nowhere visible is WARN "not established" (Google's default depends on the
    organization's age). `getEffectivePolicy` is a later read.
  - **To add a GCP check:** `G.define(...)` in its family module (`engine/gcp_common.py`
    holds the compliance tuples; the id continues the family's numbering; the remediation
    is a `gcloud` command; the risk text says how the defect is exploited), the check
    function in the module's `CHECKS` or `PROJECT_CHECKS`, and a configured plus a
    misconfigured fixture row in `tests/_fake_gcp.py` or a `tests/_fake_gcp_ext_*.py`
    module (auto-discovered). `tests/test_gcp_plugin.py` requires every declared check to
    both PASS and FAIL somewhere in the exposed estate. Never write a URL literal in
    engine code: the zero-telemetry guard reads it as an egress host.
  - **CIS Google Cloud Platform Foundation Benchmark 5.0.0** is mapped as data in
    `engine/gcp_cis_map.py` (all 93 recommendations decided: 80 by a check, 12 blocked on a
    named capability, 1 a process), `CIS-GCP` is a native framework, and
    `docs/CIS_GCP_BENCHMARK.md` is GENERATED (`python scripts/cis_gcp_benchmark.py`). The
    edition is 5.0.0 because two public mirrors (Prowler's `cis_5.0_gcp.json` and Tenable's
    v5.0.0 audit files) agree on every number; `RENUMBERED` holds the v4.0.0 -> v5.0.0
    moves. A check's `CIS-GCP` key comes from `gcp_cis_map.homes()` through
    `gcp_common.define`, never a literal.
  - **Adversarial review:** A read-only adversarial review of the catalogue then found one HIGH and nine MEDIUM defects (an audit configuration inherited from the organization read as absent, internet ranges split into two halves, a project `restoreDefault` read as undecided, Cloud SQL flags omitted by the API read as unstated and engine defaults failed, instance SSH and serial settings blind to project metadata, the CIS 2.4 reference filter rejected, a sink into the project's own bucket accepted, a sibling folder's records inherited, a hierarchical policy opening only HTTPS rated HIGH); all are fixed, each pinned in `tests/test_gcp_review_regressions.py`.
  - **The AWS goldens moved by one field:** `crosswalk_version`, the digest of
    `compliance/crosswalk.json`, because the framework catalogue gained `CIS-GCP`.
  - **Not yet:** the GCP access graph and toxic paths (the research is in; `gcp_effperm`
    on `cnapp_access` and exposure on `cnapp_exposure` are the next slice), the
    `getEffectivePolicy` read, the ACCESS_POLICY (VPC Service Controls) content type
    (OS_INVENTORY landed in slice 3), Access Transparency / Access Approval (not in CAI), the Workspace
    Admin SDK (MFA, super-admin), the REST WIF broker and the GCP onboarding console page,
    and the live run itself (the validator is built; it needs a sandbox project).
- **Phase 2, GCP slice 2 (field shapes and the live validator):** done.
  - **Every field a GCP check reads must be a field Google's API declares.**
    `tests/test_gcp_field_shapes.py` records every path the checks read over the fixture
    estates (`tests/_gcp_fieldshape.py`) and resolves it against the condensed discovery
    documents vendored in `tests/gcp_discovery/` (`tests/_gcp_discovery.py`). It is the GCP
    twin of `tests/test_aws_api_contract.py`, and it exists because the fixtures and the
    checks were written by the same hand: on its first run it found the Cloud Functions
    checks probing the other generation's fields and the Cloud Run checks reading the v2
    Admin API shape on a Knative v1 record.
  - **To read a new field:** nothing, if the schema declares it. An UNKNOWN or MISMATCH
    fails; `KNOWN_DIVERGENCES` takes a path CAI is known to serve differently, with a
    reason, and a stale entry fails.
  - **To add an asset type:** name its `(api, version, schema)` in
    `tests/_gcp_discovery.ASSET_SCHEMAS` and run `python tests/_gcp_discovery_refresh.py`
    on a connected machine (the only fetch; NETWORK.md's Dev-host row). Where CAI's version
    is uncertain, list the candidates; the live validator confirms from `resource.version`.
  - **Shapes are per asset type.** A 1st-gen function is `CloudFunction` in the v1 shape,
    a 2nd-gen one is `Function` under `serviceConfig`; a Cloud Run service is the Knative
    v1 Service (`spec.template.spec`, `env[].valueFrom`, settings as annotations). Never
    probe one shape on the other's record.
  - **`scripts/validate_live.py --provider gcp`** runs with `--gcp-scope` and an explicit
    `--gcp-key-file`, or offline with `--gcp-replay <snapshot>`. It reports the record
    shapes seen (an undeclared `resource.version` FAILS), the field paths present on no
    record of their type, the WARN-only checks and the coverage ledger. The live run awaits
    a sandbox project; `tests/test_validate_live_gcp.py` pins everything else.
- **Phase 2, GCP slice 3 (OS vulnerabilities from VM Manager):** done. Agentless CVEs on
  Compute Engine instances from two Cloud Asset Inventory sources, under the same
  `roles/cloudasset.viewer` grant (`cloudasset.assets.listOSInventories` is in it).
  - **`engine/gcp_osvuln.py`** (pure): Google's **vulnerability reports**
    (`osconfig.googleapis.com/VulnerabilityReport`, the Inspector analogue: exact package
    and fix state) and the **OS inventory** (the `OS_INVENTORY` content type on the
    instance) matched by OverWatch's own OSV pipeline (`aws_sidescan`: dpkg/rpm
    comparators, EPSS, KEV, exploit sets). One row per CVE per instance; Google's row
    wins, both sources are kept. **Stated limitation:** VM Manager reports binary package
    names and OSV keys Linux advisories by source package, so the own match misses a CVE
    on a binary named differently from its source (`libssl3` from `openssl`); the report
    has no such gap. The note travels as a scan caveat.
  - **`engine/gcp_checks_vuln.py`**: `GCP-VULN-01` (CRITICAL, a KEV CVE installed; WARN
    "not established" with no bundle), `-02` (HIGH, CRITICAL/HIGH with a fix available),
    `-03` (MEDIUM, updates pending; owns CIS GCP 4.12, unblocked), `-04` (LOW, no VM Manager
    data at all: NOT covered, never clean). Project checks over `instances`,
    `instance_os_inventory` and `vulnerability_reports`, joined by the instance's numeric
    id or name. 360 GCP checks; CIS 5.0.0 is 81 by a check, 11 blocked.
  - **The scan now has a graph.** A `GceInstance` node per instance (new kind in
    `cnapp_kinds`, `nodes.ts`, `explorer.ts`, console parity) and a `HAS_VULN` edge per CVE
    shaped exactly as the AWS side-scan's (`aws_sidescan.to_has_vuln_edges`,
    `scan_source` = `vm-manager`, `os-inventory-osv` or both), so the shared path engine
    scores them unchanged when the access graph joins (next slice).
  - **The bundle reaches the plugin through the request.** `ScanRequest.vuln_bundle` and
    `ScanSpec.vuln_bundle`; `cnapp_worker.run_scan_job` attaches the hub's bundle for a
    non-AWS scope only, so every AWS spec is byte-identical. `tests/_fake_gcp_ext_vuln.py`
    holds the fixtures and the harness bundle (one OSV record, one KEV CVE).
  - **The AWS goldens moved by one field again** (`crosswalk_version`): the CIS-GCP
    description now says 81 by a check and 11 blocked.
- **Phase 2, GCP slice 4 (the access graph and the toxic paths):** done. `engine/gcp_graph.py`
  on the three shared engines, extending the vulnerability graph; `GCP-PATH-01..08`
  evaluated by the graph, not per record (`gcp_checks` merges `gcp_graph.DEFS` after the
  per-record validation). 368 GCP checks.
  - **Exposure** (`cnapp_exposure`): an external address AND the firewall admitting a port
    from an internet-covering range, judged per interface and per address family (R-46).
    Hierarchical policies first (organization, then each folder down the chain), then the
    network's policies and VPC rules in the network's `networkFirewallPolicyEnforcementOrder`
    (VPC rules first unless it says `BEFORE_CLASSIC_FIREWALL`; an order not in hand is
    undetermined where the two disagree, R-45); lowest priority number wins, deny wins a tie,
    `goto_next` passes down, nothing matching is the implied deny (`decide`). A rule is
    matched by its tags or service accounts and by its network's project AND name, never
    the name alone; a `targetSecureTags` rule is undetermined (tag bindings are not in CAI).
    A policy whose rules are not stated makes the exposure undetermined: a WARN on every
    path through the instance, never a PASS. Public serverless is a public invoker AND open
    ingress; a public control plane is one with no authorized networks or 0.0.0.0/0.
  - **Identity** (`cnapp_access`): capabilities per role from `includedPermissions` for
    custom roles (`PERMISSION_CAPS`) and from `PREDEFINED_CAPS` for predefined ones. **A
    predefined role absent from the table is UNDETERMINED**: the path through it is a WARN
    naming the role, never a PASS and never an invented FAIL. Add the role to the table
    with its capabilities (or `_NONE`) rather than widening a guess. A binding covers a
    project when its node is the project or an ancestor; a condition downgrades the edge;
    IAM deny policies are not read yet and every decision carries that layer as UNREADABLE
    (the messages say so). `iam.disableServiceAccountKeyCreation` enforced on the project or
    its nearest ancestor removes the key-creation edge (a ceiling that provably removes it).
    Act-as escalates only with a deploy permission; editor assumes every account in the
    project. **A grant to `allUsers` / `allAuthenticatedUsers` is the public's alone**, drawn
    from the `GcpAnyUser` entry, never folded into every identity (or no workload's own roles
    could be judged).
  - **Data**: classification by the shared label vocabulary (`aws_deepplane.is_crown_jewel_by_tags`
    over labels). A public bucket (binding or ACL, unless public access prevention is
    enforced on the bucket, or, for `inherited`, by the organization policy GCP-ORG-06 reads;
    not established is a WARN, R-48), a public dataset and a Cloud SQL address authorizing
    the internet are direct terminals; `CAN_READ_DATA` edges go to classified stores only.
  - **Rows**: #1, #3, #6 decided by reachability per exposed workload (FAIL per admin reached,
    PASS when its account reaches none, WARN when undetermined); #2 per classified store
    reached plus a PASS per exposed workload whose account reads none; #4, #7 per public store;
    #5 per provider; #8 per hierarchy node that carries IAM (an inherited binding is reported
    on the node that holds it). Every FAIL/WARN/PASS is a row, so the conformance suite's
    PASS-and-FAIL rule holds for path checks too.
  - **The gate** (`tests/test_gcp_gate.py` over `tests/_synthetic_gcp.py`): all eight paths
    planted as INPUTS, each in a project of its own, beside 29 decoys with one link broken;
    the FAIL rows must equal the planted set exactly over 12 seeds, no path check may be
    undetermined, every ranked path ends in a planted project, and un-breaking a decoy plants
    its path. The gate reclassified one shape while being built: an account that is owner of
    ANOTHER project is a cross-project path, not a decoy.
  - **Not drawn yet**, stated rather than approximated: L7 fronts (a backend service's
    members are not in CAI, so a load balancer never exposes an instance here), Cloud Armor
    and IAP, IAM deny policies, group membership (a group holding a role is not expanded),
    human principals (no internet entry), Cloud Scheduler / Dataflow / Composer deploy-as,
    domain-wide delegation, and §6.2's leaked-key and GKE RBAC paths.
  - New kinds: `GcpServiceAccount`, `GcpWorkloadIdentityProvider`, `GcpAnyUser`, `CloudRunService`,
    `CloudFunction`, `GkeCluster`, `GcsBucket`, `BigQueryDataset`, `CloudSqlInstance`,
    `GcpSecret` in `cnapp_kinds`, `nodes.ts`, `explorer.ts` and the console parity list. New
    family `wif_providers` (`iam.googleapis.com/WorkloadIdentityPoolProvider`).
- **Phase 2, GCP slice 5 (Security Command Center detections, the first bought signal):** done.
  `engine/gcp_cdr.py` and the `/scopes/{uid}/detections|incidents` routes.
  - **PUSH-only, no SDK.** The operator exports Security Command Center findings to Pub/Sub
    (the standard continuous export) and posts them as bare `Finding` objects or
    `NotificationMessage` envelopes with `source="scc"`. Nothing here calls Google;
    `cnapp_signals.SOURCES["scc"] = "gcp"`.
  - **The join is the id.** A finding's `resourceName` is a Cloud Asset Inventory full name,
    which is how the GCP graph keys its nodes; a service account resource maps to its
    identity node. A resource the scope's graph does not hold is `unmapped`, never folded
    onto another scope's node and never dropped. ACTIVE and unmuted findings only.
  - **Escalation with the GCP vocabulary.** `compute_verdicts` folds `THREAT_ON` (the AWS
    plane's edge, never a hop) and re-runs `cnapp_correlate` over every project admin and
    classified store; the verdict rows are shaped as `aws_cdr`'s, so the detection store,
    the incident routes and the console read them unchanged. `PlatformService._detection_verdicts`
    picks the engine by the scope's provider (`cnapp_ref.provider_of_scope`).
  - **A source belongs to a cloud.** `ingest_detection` refuses GuardDuty on a GCP scope and
    SCC on an AWS account with a 400 rather than storing unmapped noise.
  - **The normaliser's reads are checked against the vendored `securitycenter.v1` document**
    (`_gcp_discovery.EXTRA_DOCUMENTS`), the same oracle the inventory checks answer to.
  - Not done: Artifact Analysis (no CAI type; an SDK read later) and a pull of SCC findings
    (needs `google-cloud-securitycenter`, a D15 amendment that is the owner's call).
- **Phase 2, GCP slice 6 (the reads beyond Cloud Asset Inventory):** done. `engine/gcp_reads.py`,
  `engine/gcp_checks_governance.py`, `providers/gcp_client.ApiReadSource`. 373 GCP checks;
  CIS 5.0.0 is 84 by a check (78 covered, 6 narrowed), 8 blocked, 1 process.
  - **The declaration is the allowlist.** `gcp_reads.READS` names three GETs: the effective
    organization policy (`orgpolicy.googleapis.com`, `orgpolicy.policy.get`), a project's
    Access Approval settings (`accessapproval.googleapis.com`, `accessapproval.settings.get`)
    and the Workspace directory's users (`admin.googleapis.com`, the read-only directory
    scope). `ApiReadSource` (google-auth's `AuthorizedSession`) sends a read only when its
    name is declared and every parameter matches its pattern (a project is digits; a
    constraint is one the organization-policy checks judge; a customer is `my_customer` or
    a `C…` id), to the host the environment registers for the read's role, never a literal.
    401/403 → `ReadDenied` naming the permission, 429/5xx → retried then `ReadThrottled`,
    400/404 → `ReadUnavailable`. **To add a read:** declare it in `READS`, script it in
    `tests/_fake_gcp_ext_reads.FakeReads`, vendor its schema (`_gcp_discovery.EXTRA_DOCUMENTS`).
  - **Recorded on the snapshot** (`Snapshot.reads`, `Snapshot.partial`): one row per target,
    item or gap; a read that answered for nothing is a gap the coverage ledger carries
    with its permission; a partial read says how many targets it missed. A read that did
    not run (no source on the session, the live validator today) leaves its checks
    WARN saying what would make it run.
  - **The effective organization policy settles "not established".**
    `gcp_checks_org.verdict_from_set_policies` is the set-policy walk (not named `set_*`:
    the D11 mutation guard reads that prefix as a write); where it decides nothing the
    check consults the recorded
    `getEffectivePolicy` row and judges it through `effective_verdict` (each unconditioned
    v2 rule becomes a v1 policy; a spec with no rule is the constraint's default; a rule
    under a condition decides nothing). Only the "not established" targets are read.
  - **The Workspace directory is opt-in per connection**: `trust_binding.workspace_customer_id`
    and `workspace_admin_subject` on a service-account key connection (domain-wide
    delegation; federation cannot delegate and the opt-in is ignored). `GCP-GOV-02` judges
    2-step verification per organizational unit (CIS 1.3), `GCP-GOV-03` a super administrator
    who also holds a Cloud administrative role (CIS 1.1.2); `GCP-GOV-01` Access Approval
    enrollment (CIS 2.16). 1.1.1, 1.4 and 2.2 stay blocked (the directory API does not state
    them); 2.15 Access Transparency has no API.
  - **VPC Service Controls** as inventory (`access_policies`, `access_levels`,
    `service_perimeters`): `GCP-VPCSC-01` a classified store in no enforced perimeter
    restricting its service, `GCP-VPCSC-02` a dry-run-only perimeter. The graph credits a
    perimeter as a CONDITION: an outside identity's read of a store inside one is
    conditioned, a public bucket or dataset inside one is `GCP-PATH-04` WARN (its ingress
    rules are not read), and a Cloud SQL public address is untouched (a perimeter restricts
    the API, not a TCP connection to the database).
  - The CAI-only invariant became: every check reads at least one CAI listing, and any
    other permission is one `gcp_reads.READS` declares (`tests/test_gcp_checks.py`).
    `tests/test_gcp_reads.py`, `tests/test_gcp_governance.py`; NETWORK.md regenerated.
- **Phase 2, cross-cloud slice 1 (the stitcher):** done, on branch
  `feat/phase2-crosscloud-stitcher`. `engine/cnapp_stitch.py` draws the edges between
  clouds: from what can mint a token to what accepts it.
  - **The trust is read from the ACCEPTING cloud** (decision #6): a role's trust policy, a
    federated credential, a workload identity pool provider. Never from a pod annotation
    or a workflow file.
  - **Exact is proven; unevaluated is CONDITIONED; an unconnected issuer is an OPEN TRUST
    BOUNDARY** (not established: never a path, never clean). Never weaken these to make a
    path appear.
  - **A public issuer is one shared `FederatedSubject` node per (issuer, subject).** Only a
    trust admitting ANY subject makes it internet-exposed. A trust pinned by a test the
    stitcher does not evaluate (an attribute condition) draws NO edge: the recommended
    configuration must not read as an internet path.
  - **To stitch a new kind of trust:** state its facts on the provider's graph node, add
    the reader to `cnapp_stitch.trusts` or `token_sources`, add the real-builder check to
    `tests/test_cnapp_stitch_facts.py`, and plant a shape and a decoy in
    `tests/_synthetic_crosscloud.py`. `FederatedSubject`'s provider is `"federation"`, not
    `"shared"`: the AWS vocabulary must stay the frozen constants.
  - **AWS federation facts: off in the scanner, ON in the deployed hub.** The scanner and
    CLI record them only with `--federation-facts`, so every CLI output and the golden
    harness stay byte-identical (decision #7). `hub/cnapp_server.build_service` turns them
    on unless `CNAPP_AWS_FEDERATION_FACTS=0` (the owner's delegation, 2026-11-17): one
    additive prop on role nodes, no finding or score changed. A `PlatformService` built
    directly keeps them off. Without them an AWS graph carries no `federated_trusts`;
    the stitcher then knows only IAMPE-23's class, draws an "open" trust CONDITIONED when
    it carries any condition, and names the account in the view's coverage.
  - **An AWS trust policy is read the way AWS evaluates it** (`cnapp_stitch.aws_trust_facts`):
    tests in one statement are ANDed, any Deny conditions every trust of the role,
    `NotAction` is not an allow, an action is a pattern, and a pattern is `StringLike`
    (`cnapp_stitch.like`: `*` and `?` only, never `fnmatch`). `parse_trust_policy` states
    `not_action` / `not_principal` only when present.
  - **A shared subject's kind is part of its node id** (`subject_node(issuer, subject,
    kind)`): a literal `"*"` subject is never the "any tenant" node.
  - The adversarial review's 15 findings are pinned as `test_r<N>_...` in
    `tests/test_cnapp_stitch.py` and `tests/test_cross_cloud_stitch_hub.py`.
  - **The hub's cross-cloud view joins AWS accounts too**, per workspace, never across.
    `cnapp_service.ESTATE_VIEW` is part of the estate fingerprint: bump it when a view
    reads more.
  - The Kubernetes → Azure edge stays in `engine/cnapp_join` (it decides the audience per
    pod); the stitcher calls it.
  - **Not yet:** per-source subject narrowing on a Google pool member, SAML trusts, and a
    console screen.
- **Phase 2, cross-cloud slice 2 (the shared identity provider):** done, on the same
  branch. `cnapp_stitch.stitch_groups` follows one Entra group into AWS (Identity Center)
  and Google Cloud (workforce pools) and reports what it reaches per cloud
  (`shared_groups`).
  - **The join is an EQUALITY.** A group is joined only when the id the other cloud stores
    equals the object id of a group a connected directory read. Nothing documents that a
    provisioned id IS an object id (roadmap §13), so never assume it, and never read an
    external id's `Issuer`.
  - **Only people pass through a group.** `azure_graph._group_nodes` draws a member edge
    from a user only. Never draw one from a managed identity or a service principal: that
    would send every exposed workload in the group into AWS and Google Cloud.
  - **A group is a row, not a path.** Nothing exposes a person. `providers` is what is
    proven, `providers_conditioned` and `undetermined` are kept apart: an undecided role
    is never "reaches nothing".
  - **Identity Center collection is OPT-IN** (`--identity-center`,
    `CNAPP_AWS_IDENTITY_CENTER=1`): new read calls and new nodes, off until contract v2.
    Its node ids carry the scanning account, and `IdentityCenterInstance` says what was
    read. A refusal is recorded under `SSO-00`, never `SSO-01`; a throttle is a failed
    read, not a missing grant.
  - **`cnapp_stitch.is_sso_role`** requires the reserved path AND the sixteen-hex suffix.
    A role merely named like Identity Center's is not its role.
  - A new AWS read needs a grant in BOTH `deploy/cnapp-scanner-role.yaml` and
    `deploy/terraform/scanner-role/main.tf`, then
    `python scripts/gen_call_surface.py --update`. Hold a client in a variable before
    calling it: the deriver does not see `self._client("x").op`.
  - The second review's findings are pinned as `test_r2_<N>_...`.
- **Phase 2 remainder:** done in part, on branch `feat/phase2-remainder`. Five slices; the
  roadmap's progress block says what each still leaves out.
  - **Cross-cloud console screen:** `routes/CrossCloud.tsx` + `lib/crosscloud.ts`. A node's
    cloud is the hub's (`nodes` in the view, `cnapp_stitch.node_rows`), never guessed from
    an id. `/cross-cloud` is in `SCOPE_AWARE_ROUTES` because it is the same under every
    scope. Bump `ESTATE_VIEW` when the view reads more (it is 4).
  - **GCP onboarding:** `POST /connections/gcp`, `deploy/gcp/terraform`,
    `hub/cnapp_federation.GcpAssertions` (one AWS-signed token supplier per pool provider).
    The provider's allowed audience is stated in the module and equals
    `gcp_token_audience`. **A new read in `gcp_reads.READS` needs a role in the module's
    `read_roles`** (`tests/test_gcp_onboarding.py`). The console form mirrors the hub's
    patterns and a vitest pins the two together.
  - **GKE Workload Identity:** `gcp_graph.parse_gke_member` / `gke_issuer`, `gke_trusts` on
    the service account's node, `BASIS_GKE` in the stitcher. The join is an EQUALITY of
    issuers. Never add the pod-audience condition to a GKE edge, and never expand a
    `principalSet` of the pool: it is a boundary.
  - **Kubernetes adapters:** `engine/k8s_adapters.py`. A distribution-only read goes in
    `k8s_source.ADAPTER_RESOURCES` with its API group, NEVER in `RESOURCES` (the EKS path
    reads those, and the goldens pin it). A distribution-only check goes in
    `k8s_checks.DISTRO_ONLY`: on another distribution it is one "not applicable" INFO and
    no coverage gap. The reader role must grant `RESOURCES` plus `ADAPTER_RESOURCES`
    exactly, and still never `nodes` or `secrets`. Three new checks, `K8S-OCP-01..03`.
  - **Compliance and dispositions:** `NIST-800-53B-HIGH` is in the crosswalk (55
    frameworks; every edge cites NIST's OSCAL profile). **FedRAMP High is not claimed**: do
    not add it without its baseline read from a primary source.
    `engine/cnapp_dispositions.TABLE` must hold one statement per capability and provider,
    and may cite only checks that exist (`tests/test_cnapp_dispositions.py`).
  - **Platform slice 2, console v1:** done, on branch `feat/phase1-console-v1`. The console shows every
    cloud's scopes.
    - `GET /scopes/{uid}/summary|catalog|paths|graph` and `GET /org/clouds` (`PlatformService.scope_summary`,
      `scope_catalog`, `scope_paths`, `scope_graph`, `clouds`). A scope no scan has reached answers
      `scanned: false`: never a 404, never an empty estate. An unscanned cloud's posture is None, never 100.
    - `frontend/src/lib/scopes.ts` is `cnapp_ref`'s scope grammar; `tests/test_console_scopes.py` pins the
      two together. Overview, Findings, Attack Paths and Inventory read a non-AWS scope; every other screen
      shows `ScopeGate`'s notice under one. **To make a screen scope-aware:** branch on `isAwsScope(scope)`,
      read the scope view, render `NotScanned` when `scanned` is false, then add its route to
      `SCOPE_AWARE_ROUTES`. Never add a route there first.
    - Sample fixtures for the Azure tenant and the cluster: `python scripts/gen_scope_samples.py`
      (`--check` runs as a test). They are the hub's own answers over the GA gate's estate.
  - **Compliance, first half:** done, on branch `feat/phase1-compliance-nist`. The NIST universe is
    42 controls: IA-8, AC-20 and CA-3 joined it (decision #8).
    - **The universe is derived from `COMPLIANCE_MAP`**, so a control enters it only when an AWS
      check carries it. Eight checks were retagged (S3-10, KMS-04, LMB-14, EXTACCESS-02, NHI-04 to
      AC-20; VPC-06, SNS-04 to CA-3; NHI-05 to IA-8), each with a comment saying why; AZ-ENT-05 and
      AZ-PATH-06 carry IA-8 and AC-20 on Azure. An AWS retag changes the goldens: regenerate them
      and say why in the commit.
    - **An edge's confidence says what was read.** `high` only where a primary mapping was read and
      is cited on the edge (NIST Rev 4 Appendix H for ISO, CPRT for 800-171 Rev 3 and the
      baselines, Rev 2 Appendix D for CMMC, CTID for ATT&CK); `medium`/`low` edges say "Judged from
      the control text". Never cite a CIS Controls or CSA CCM mapping workbook: both are behind a
      login and were not read.
    - **A source that rules an edge out is recorded as an absence** (no 800-171 Rev 3 or CMMC edge
      for IA-8; no CMMC edge for CA-3), and the test asserts the absence.
    - `frontend/public/sample/crosswalk.json` is `compliance/crosswalk.json`, copied; a test keeps
      them byte-identical.
- **Next:** see the roadmap's Phase 1 and Phase 2 tables.
- **Decision #4 (D16):** one hub serves commercial, US Gov and China tenants. Sovereignty is per
  connection, so never build a client, cache a token or read an SDK default in a way that assumes the
  hub belongs to one partition.
- **Still the owner's to decide:** roadmap decisions #2, #3 and #16.

### Phase II governance layer (v2.38.0) — SRS review + the six defects

`OW2-SRS-001 v0.1` (the OverWatch Phase II SRS) was reviewed against this codebase.
Two things came out of it.

**The specification misjudges its own difficulty.** Of nine functional modules, two
were already substantially shipped in Phase I — FR-7 Digital Twin (scheduled *last*,
in II-C) and FR-9 Identity/CIEM — while FR-2 Scorecards, scheduled earlier, started
from nothing. And AD-02, filed as an *assumption*, is the load-bearing floor under
FR-2, FR-6, `OW2-CC-012` filtering and every by-owner KRA: findings carry an account,
and an account is not an owner. That is why `aws_ownership.py` was the first slice.

**Six defects in the specification are fixed here**, each with ratifiable replacement
text under `docs/`. They share one failure mode in six costumes — *a number that
quietly narrows what it was computed over, and reads as good news for doing so*:

| | Defect | Fix | Document |
|---|---|---|---|
| D1 | Appendix B weights summed to 95, and a maximally bad estate earned an **A** | normalise in the engine; risk ascends, posture descends, the grade bands the posture | `docs/RISK_MODEL.md` |
| D2 | compensating controls credited into the **exposure** component | credit `findings` only, gated on live exposure; effective ceiling ~4.7 pts, published | `docs/RISK_MODEL.md` |
| D3 | nothing distinguished *clean* from *never looked at* | interval + three verdicts; `NOT_ESTABLISHED` in its own column | `docs/KRA_METRICS.md` |
| D4 | one approval moved the headline KRA from **0% to 100%** | adjusted and unadjusted rates render together; two counter-KRAs targeting zero | `docs/KRA_METRICS.md` |
| D5 | FR-5 never said what a blocking gate does when it is **down** | strictest configured mode decides; every permissive path is exit 2, never a pass | `docs/GUARDRAIL_FAILURE_MODE.md` |
| D6 | FR-4 scheduled to begin the month its data does | refuse rather than label; sufficiency counts *usable* periods | `docs/FORECAST_SEQUENCING.md` |

Proposed requirements for ratification: `OW2-KM-007`, `OW2-KM-001(f)/(g)`,
`OW2-GR-008/009/010`, the FR-4a/FR-4b split, and amendments to Appendix B,
`OW2-KM-004`, `OW2-GR-005` and the II-C gate.

**Known un-wired — the list is EMPTY, and that is the state to defend.** It held four
modules: tested, documented, safe code that nothing outside its own tests imported.
A bullet in this file is how an un-wired module comes to be counted as working
software, so all four were wired rather than described:

| Module | Now reached by | What the recorded blocker turned out to be |
|---|---|---|
| `aws_trend.py` | `cnapp_service.get_forecast` → `GET /accounts/{id}/forecast` | **Stale.** "Needs trend materialisation" — `StateStore.trend` already had the series and `scan_coverage` already had the coverage denominator. The gap was an adapter from scans to the calendar months AD-04 counts in, plus the judgement of what coverage is measured against. |
| `aws_guardrail.py` | the IaC gate in `aws_offline_scanner.main` | **Half stale.** `ExposureGate` gained a producer in `aws_factors.exposure_gate`; the real gap was a CI entry point, and `aws_offline_scanner` already was one. It also *had D5's defect in it*: `except PolicyError: continue  # inert policy` dropped an unparseable policy and exited 0. |
| `cnapp_marketplace_metering.py` | `cnapp_worker.meter_marketplace_usage` | Its own docstring said "the caller schedules it hourly" and nothing did. The worker is the only hourly process. Three gates (product code, client factory, metering store), all off by default. |
| `aws_ingest_credexp.py` | `CREDEXP-00..03` in the IAM section | Needed an ingest surface **and** `iam:ListAccessKeys` — one decision, not two, exactly as `docs/PRODUCTION.md` said: without a live key inventory the highest-value join in the corpus cannot happen. |

`tests/test_unreached_modules.py` is the ratchet: a NEW module that nothing imports
fails the build, an entry that gains a caller also fails, and — since `aws_nhi` —
merely *importing* a module does not count as reaching it, because registration is
not execution. To shrink the list, wire the module or delete it with its tests;
adding an entry is not progress. Four modules left it this way and two earlier:
`aws_sidescan_lambda` when its producer was written (`LMB-07` was ticked complete in
the vuln roadmap while registered in none of the four metadata maps and emitted by no
code path, so the check could not fire), and `cnapp_worker` when it gained
`python -m hub.cnapp_worker` and a caller in `build_service` — which also had to stop
an unwired `session_factory` marking a customer's account `denied`.

**Three decisions are open and are not engineering's to make** — see `docs/DECISIONS.md`
D11–D13: auto-fix ending the read-only guarantee, widening the zero-telemetry
allowlist for SIEM forwarding, and building the inbound connectors vendor-neutral.


### Slice 2 (v2.39.0) — FR-2 end to end

`registry → attribution → SLA → KRA → risk model → scorecard → API → console`.

| Piece | Module | What it refuses to do |
|---|---|---|
| Registry | `cnapp_application.py` | store a selector that could never match, without saying so |
| Attribution | `aws_ownership.py` | guess an owner when two applications contest a resource |
| Clocks | `aws_sla.py` | report a closure rate without the approvals that produced it |
| Metrics | `aws_kra.py` | assert a target the data cannot establish |
| Factors | `aws_factors.py` | score an unmeasured factor as zero |
| Scorecard | `aws_scorecard.py` | rank without a denominator, or grade without the model |
| Console | `routes/Scorecards.tsx` | render a withheld figure as an em-dash |

That last one matters more than it looks: a dash reads as "zero" or "nothing to
see". Every withheld figure shows its **reason** in place of the number.

**All three of this slice's library-only modules are now wired** — `aws_trend` to
`GET /accounts/{id}/forecast`, `aws_guardrail` to the IaC gate, `aws_ingest_credexp`
to `CREDEXP-00..03` with `iam:ListAccessKeys` collected. Each still withholds rather
than assumes: the forecast produces no number below three usable months, the gate
never reports an incomplete evaluation as a pass, and a corpus hit is recorded as an
observation of a corpus rather than as a compromise.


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
│   ├── aws_finding_detail.py       # Finding detail — risk/impact/step-by-step remediation for all 603 checks, pure offline data (GENERATED)
│   ├── aws_engine_eol.py           # Managed-service EOL — honest EOL-* date signals for RDS/Aurora/ElastiCache/OpenSearch/Redshift, pure
│   ├── aws_winvuln.py              # Windows OS-vuln — SSM DescribeInstancePatches real MSRC CVEs + WINEOL-* lifecycle, pure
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
│   └── compliance_crosswalk.py     # Compliance breadth — NIST 800-53 → 30+ framework crosswalk loader (accuracy-gated), pure
├── hub/               # the hosted platform — API, auth, workspaces, connectors
│   ├── aws_registry_connectors.py # Registry-connector config (CNAPP_REGISTRIES) — secret-ref → creds, host-qualify + host-consistency guard, enumerate→pull→side-scan orchestrator, secret mask, pure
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

## IaC Scanner (`aws_offline_scanner.py` v1.1.0)

- **Type**: Static analysis of AWS IaC files (no AWS credentials needed)
- **Lines**: ~2,473
- **Dependencies**: Optional `pyyaml` for CloudFormation YAML
- **Python**: 3.10+

### Two Scanning Engines

| Engine | Input | Approach |
|--------|-------|----------|
| Terraform | `.tf` files | Regex SAST rules (`TF_SAST_RULES`) |
| CloudFormation | `.yaml`/`.yml`/`.json` | Structural analysis (`CF_DISPATCH` -> check methods) |

### Terraform Rules: 60+ across 25 services
Rule ID format: `AWS-{SERVICE}-TF-{NNN}` (e.g. AWS-S3-TF-001, AWS-IAM-TF-003)

### CloudFormation Checks: 42 resource types
Rule ID format: `AWS-{SERVICE}-{NNN}` (e.g. AWS-IAM-001, AWS-S3-001)
- 28 base resource types (v1.0.0)
- 14 gap-service types added in v1.1.0

### Architecture
- Custom YAML loader (`_CF_LOADER`) for CF intrinsic tags (`!Ref`, `!Sub`, `!GetAtt`)
- `Finding` dataclass: rule_id, name, category, severity, file_path, line_num, line_content, description, recommendation, cwe, cve
- `AWSIaCScanner` class: `scan_path`, `_scan_directory`, `_dispatch_file`, `_scan_terraform`, `_scan_cloudformation`
- `_sast_scan()`: Applies regex rules line-by-line (skips comments)
- CF dispatch: `CF_DISPATCH` dict maps resource types -> `_cf_*` check methods (via `getattr`)
- Console + JSON + HTML reports (dark GitHub theme, severity/search filtering)
- Exit code: `1` if CRITICAL or HIGH, `0` otherwise

### CLI
```bash
python -m engine.aws_offline_scanner <target> [--severity SEV] [--json FILE] [--html FILE] [-v] [--version]
```

## Live Audit Scanner (`engine/aws_live_scanner.py` v4.1.0)

- **Type**: Live AWS account audit via boto3 (a full CNAPP)
- **Lines**: ~12,300
- **Dependencies**: `boto3` (required); bundled stdlib engine modules `aws_graph.py`, `aws_exposure.py`, `aws_deepplane.py`, `aws_correlate.py`, `aws_effperm.py`, `aws_state.py`, `aws_unused.py`, `aws_sidescan*.py`, `aws_state_dialect.py`, `aws_graph_neptune*.py`, `aws_remediate.py`, `aws_codetocloud.py`, `aws_engine_eol.py`, `aws_winvuln.py`, `aws_finding_detail.py`, `aws_kube.py`, `aws_flowlog.py`, `aws_secrets.py`, `aws_leastpriv.py`, `aws_ingest.py`, `aws_copilot.py`, `aws_aispm.py`, `aws_cdr.py`, `aws_forensics.py`, `aws_license.py`, `aws_vex.py`, `aws_sbom_diff.py`, `aws_registry_oci.py`, `aws_registry_connectors.py`; Python 3.10+
- **IAM permissions**: `SecurityAudit` AWS-managed policy (read-only) covers the deep-plane reads (Inspector2/Macie/GuardDuty/Access Analyzer) and the effective-permissions reads (`iam:GetAccountAuthorizationDetails` for boundaries, `organizations:Describe*/List*` for SCPs — all degrade gracefully); multi-account adds `sts:AssumeRole` into a read-only role per target account, and `organizations:ListAccounts` for `--org`. `--ciem` additionally uses `iam:GenerateServiceLastAccessedDetails` and `access-analyzer:ListFindingsV2`
- **Compliance**: CIS AWS Foundations v7.0.0, PCI DSS v4.0, HIPAA, SOC 2, NIST 800-53 Rev 5

### CNAPP Phase 0/1 additions (v2.2.0)

- **Multi-account fan-out** — `--org` (AWS Organizations `list_accounts`) or `--accounts`
  + `--assume-role` (+ `--external-id`) assume a read-only role per account; each account
  scanned via its own `boto3.Session` (`AWSLiveScanner(session=...)`); results + graphs
  aggregate into one org-wide report via `aggregate_results()` (resources prefixed by
  account id). Module fns: `assume_role_session()`, `list_org_accounts()`.
- **Multi-region sweep** — `--all-regions` runs regional sections in every enabled region
  (`_regions_for_section()`); `GLOBAL_SECTIONS` (IAM/S3/ROUTE53/CLOUDFRONT/IAMPRIVESC) run once.
- **Compliance scorecard** — `compliance_scorecard(results)` + `--compliance` + JSON
  `compliance_scorecard` block: per-framework control pass/fail (universe = full
  `COMPLIANCE_MAP`; a control fails if any FAIL/WARN references it).
- **Security graph (`aws_graph.SecurityGraph`)** — `_build_identity_graph()` emits
  `CAN_ASSUME` (trust-policy) and `CAN_PRIVESC_TO` (privesc) edges over ARN-keyed nodes;
  `--graph FILE` writes node-link `graph.json` (Neptune seed). New findings:
  `IAMPE-21` (transitive escalation chains via bounded `graph.reachable()`),
  `IAMPE-22` (role assumable by any principal). Conditioned privesc/trust → WARN.
- **CIEM collection** — `_get_iam_principals()` now uses one `iam:GetAccountAuthorizationDetails`
  paginated call (principals + policy docs + trust docs); roles carry `trust` + `instance_profiles`.
  `parse_trust_policy()` normalizes AssumeRolePolicyDocument; `_policy_to_statements` captures
  `Condition`; `evaluate_privesc_scoped` annotates `conditioned`.

### CNAPP Phase 2 additions (v2.3.0) — effective internet exposure

- **Exposure oracle (`aws_exposure.py`, pure/stdlib)** — an ENI is internet-reachable
  only when the **4-gate AND** holds, per family (IPv4+IPv6): (1) public entry point
  (`classify_public_ip`), (2) active IGW default route (`find_effective_route_table`
  with VPC main-table fallback → `has_igw_default_route`, rejecting nat-/eigw-/blackhole),
  (3) SG public ports (`sg_public_ports`, excludes sg-refs/prefix-lists, expands proto
  `-1`, IPv6 `::/0`), (4) stateless NACL (`find_governing_nacl` → `nacl_permits_service`:
  ordered first-match inbound + full outbound ephemeral-return 1024-65535, via the
  `nacl_allowed_subranges` interval sweep). L7 (ALB/NLB/CloudFront) and sub-`/0` CIDRs
  are **deferred and fail closed** (never a false positive).
- **`EXPOSURE` section (36th)** — `_check_exposure` collects ENIs/instances/route-tables/
  NACLs/SGs (`_paginate_all`), computes exposure per ENI, and emits `EXPOSURE-01`
  (sensitive port, HIGH), `EXPOSURE-02` (service, MEDIUM). Regional (not global) — swept
  by `--all-regions`.
- **First attack path (`ATTACK-01`, CRITICAL)** — chains the exposure subgraph into the
  Phase 1 identity graph: `Internet → EXPOSED_TO → EC2 → HAS_INSTANCE_PROFILE →
  HAS_ROLE → (CAN_PRIVESC_TO / CAN_ASSUME)* → AdminCapability`. Instance-profile→role
  mapping reuses the GAAD-collected `role.instance_profiles`; fired via
  `graph.reachable(role, {CAN_PRIVESC_TO, CAN_ASSUME})`.
- New graph node kinds (InternetSource / NetworkInterface / EC2Instance / InstanceProfile)
  and edges (`EXPOSED_TO` / `ATTACHED_TO` / `HAS_INSTANCE_PROFILE` / `HAS_ROLE`).

### CNAPP Phase 3 additions (v2.4.0) — deep-plane ingestion (buy-not-build)

Three new sections BUY deep-plane signal from AWS-native services as graph edges;
each is **enablement-gated** and degrades to a graceful INFO no-op when its service is
off (never a FAIL/crash/phantom edge). Pure parsers live in `aws_deepplane.py`.

- **VULN (`_check_vuln`)** — Amazon Inspector v2. `batch_get_account_status` gate →
  `list_findings` (ACTIVE high/crit `PACKAGE_VULNERABILITY`) → `HAS_VULN` edges on
  EC2Instance (keyed via `_instance_arn`) / ECRImage nodes, with native EPSS +
  `exploitAvailable` and KEV via a cached `batch_get_finding_details` second hop
  (`_inspector_kev`). `VULN-01/02/03`.
- **THREAT (`_check_threat`)** — GuardDuty. `list_detectors`/`get_detector` gate →
  `list_findings`(non-archived, sev≥4)/`get_findings` → `THREAT_ON` edges via
  `aws_deepplane.map_guardduty_finding` (SAMPLE/archived filtered, ResourceType
  branch). `THREAT-01`.
- **DATA (`_check_data`)** — Macie + Access Analyzer + CAN_READ_DATA + flagship:
  - `_collect_macie` → `aws_deepplane.is_crown_jewel` (score-trap aware) → crown-jewel
    S3 nodes (`DATA-01/02/03`).
  - `_collect_access_analyzer` → authoritative external-access → `EXPOSED_TO` on public
    buckets (`EXTACCESS-01/02`).
  - `_build_can_read_data` → `aws_deepplane.role_can_read_bucket` (wildcard-free
    object-probe, Deny precedence, condition-aware) → `CAN_READ_DATA` edges (`EXTACCESS-03`).
  - `_correlate_flagship` → **`ATTACK-02`** (CRITICAL): `Internet → exposed EC2 →
    exploitable/KEV CVE → role → crown-jewel data`; requires all three hops,
    condition-aware, THREAT_ON boost. Runs last (in DATA) so all subgraphs exist.
- New node kinds (Vulnerability/CVE, ECRImage, S3Bucket/DataStore, ThreatFinding) and
  edges (`HAS_VULN`, `CAN_READ_DATA`, `THREAT_ON`). `_ensure_graph()` builds the
  identity subgraph if IAMPRIVESC hasn't run.
- **Deferred** (fail closed to no-signal): Lambda/EKS vuln planes, CloudTrail CDR-lite,
  unused-access down-ranking, ECR Basic-scan fallback, bucket-policy/SCP evaluation,
  external KEV/EPSS feeds.

### CNAPP Phase 4 additions (v2.5.0) — attack-path correlation & choke points

- **Correlation engine (`aws_correlate.py`, pure/stdlib)** — reads the graph and produces
  ranked attack paths + choke points. Predicates (`_edge_unconditioned`,
  `aws_deepplane.is_exploitable`, `_node_has_threat`) are INJECTED so it can never
  diverge from the ATTACK-01/02 emitters:
  - `enumerate_paths` — bounded simple-path DFS from `internet` to sinks (crown-jewel
    S3 + admin capability) over `E_PATH` edges; preserves the **ATTACK-02 vuln-pivot
    gate**; bounded by `MAX_HOPS`/`PER_PAIR_CAP`/`ENUM_BUDGET`; deterministic.
  - `_make_path` — **gated-multiplicative** score `E × X × max(P,I) × reach × T` with a
    conditioned cap(55)/unconditioned floor(80) that reproduces ATTACK-01/02's
    CRITICAL-vs-WARN, plus a KEV+data hard floor(90). Every score carries a `rationale`.
  - `choke_points` — severity-weighted path-frequency + `is_true_choke` dominator flag;
    `EXCLUDE_KINDS` structurally bars the internet/crown/admin nodes. `minimal_cut`
    greedy set-cover. `WEIGHTS` dict is tunable.
- **`CORRELATE` section (40th, in `GLOBAL_SECTIONS` so it runs ONCE, last)** —
  `_check_correlate` calls the engine, stores `self.attack_paths`/`self.choke_points`,
  emits `CHOKEPOINT-01` (HIGH, top≤3 chokes that sever a CRITICAL/HIGH path) + `PATHS-01`
  (INFO rollup), and annotates choke nodes on the graph. `save_json` gains ranked
  `attack_paths` + `choke_points` blocks (`self.attack_paths=[]` seeded in `__init__`).
- **ATTACK-01/ATTACK-02 stay byte-for-byte** in `_check_exposure`/`_correlate_flagship` —
  the engine is a read-only post-processor (no test edits to exposure/deep-plane).

### CNAPP Phase 5 additions (v2.6.0) — effective-permissions depth + persistent state

- **Effective-permissions solver (`aws_effperm.py`, pure/stdlib)** — models the AWS
  single-account decision chain so the identity graph reflects *effective* (not merely
  granted) escalation. `pivot_effective(action, identity, boundary, scp_levels)` →
  `KEEP`/`CONDITIONED`/`DROP`: unconditional explicit Deny wins everywhere; the
  permission boundary is a ceiling (intersection); SCP levels are AND-ed root→account
  (OR within a level). Only a *provable unconditional* denial prunes — a Condition-gated
  allow/deny downgrades to CONDITIONED, never a silent drop. **Fail-open**: `boundary=None`
  AND `scp_levels=None` can never DROP (graph identical to Phase 4).
- **Ceiling collection + edge refinement (`aws_live_scanner.py`)** — boundaries resolved
  per-principal from GAAD (`_resolve_boundary`, unresolvable/empty → None); `_get_scp_context`
  walks Organizations account→root and **fails the whole SCP layer open** on the mgmt
  account, non-ALL org, or ANY unreadable node (an unreadable ceiling must never read as
  deny-all). `evaluate_privesc_scoped(statements, boundary, scp_levels, pruned)` and the
  `CAN_ASSUME` gate drop/downgrade edges; a boundary/SCP-capped full-admin still enumerates
  the granular pivots that survive. `save_json` gains an `effective_permissions` audit block.
- **Persistent state store (`aws_state.py`, pure sqlite3)** — the scanner's memory:
  finding lifecycle (`open`/`resolved`/`reopened`), **NEW** as a read-time projection,
  **MUTATED** config-drift, **coverage-gated resolve** (a partial scan never mass-resolves
  what it didn't run; global-service findings use a stable `global` region), episode-based
  **MTTR**, **posture trend**, and **waivers** (approver/expiry as a live overlay →
  auto-reactivation on expiry, zero DB mutation). Wired via `_process_state` behind `--state`;
  suppressed findings leave `--fail-on` gating but stay in the posture score and the report.
- **CIEM right-sizing (`aws_unused.py`, opt-in `--ciem`)** — Access Analyzer unused-access →
  SLAD fallback → dormancy; emits LOW `CIEM-01` review-candidate findings and a bounded,
  non-mutating exploit-likelihood down-rank overlay for paths through dormant principals
  (impact untouched; unknown/stuck-job → no down-rank).
- **Verification** — an 18-agent adversarial FP/FN/scale hunt ran the real code and found
  9 defects (incl. 2 CRITICAL over-prunes: an unreadable-SCP deny-all and a full-admin
  short-circuit); all fixed and regression-tested before commit.

### CNAPP Phase 6 additions (v2.7.0) — agentless side-scan (CWPP) + persistence backends

- **Agentless side-scan (`aws_sidescan.py`, pure)** — the Wiz/Orca CWPP capability with
  no agent: OS-package inventory parsers (dpkg/apk/rpm sqlite-header + manifest), the
  THREE ecosystem-correct version comparators (dpkg/rpm/apk — never semver; a bug here is
  a silent missed-CVE FN, the most dangerous class), an OSV matcher over distro-advisory
  feeds with EPSS/KEV/exploit enrichment, and on-disk secret detection (entropy-gated,
  preview-only). `emit_vuln_edges` writes `HAS_VULN` edges shaped 1:1 with the Inspector
  plane, so agentless CVEs light up ATTACK-02 even when Inspector is OFF, and MERGE-converge
  with Inspector when both run. Raw ext4/xfs parsing is deferred behind an injected
  `FilesystemExtractor` (test impl `DictExtractor`).
- **EBS block plane (`aws_sidescan_ebs.py`, pure)** — EBS Direct-API fetch planning
  (full/delta with removed- AND capped-changed-block zeroing), base64-SHA256 checksum
  verify, `SparseImage` reassembly, token rebind-on-expiry, and provenance-guarded cleanup
  (`is_owned` — never delete a resource we did not tag). Live snapshot I/O + real fs
  extraction deferred to Phase 7 behind `HAS_BOTO3`.
- **Persistence backends (pure generators)** — `aws_state_dialect.py` renders the aws_state
  schema for Postgres (BIGINT epochs, IDENTITY, ON CONFLICT upserts + drift-counter reset,
  `?`→`%s`, hybrid Row shim, `parse_state_url`); a `postgresql://` URL routes to a clean
  `StateBackendUnavailable` → stateless (never a silent local sqlite). `aws_graph_neptune.py`
  exports Gremlin bulk-CSV (bool-before-int typing, per-label homogeneous columns, RFC-4180
  escaping) + idempotent openCypher UNWIND/MERGE + a round-trip loader. `aws_graph`/
  `aws_correlate` unchanged.
- **Integration** — a gated `SIDESCAN` section (after EXPOSURE, before VULN) over the
  internet-exposed EC2 set; CWPP-01..04 checks; CLI `--side-scan[/-targets/-tag/-max]`,
  `--no-side-scan-secrets`, `--vuln-db`, `--backend`, `--graph-neptune-csv/-cypher`;
  additive `save_json` blocks. Default path (no flags) is byte-for-byte unchanged.
- **Verification** — a read-only adversarial hunt found 3 defects (a HIGH dpkg-comparator
  missed-CVE FN, a MEDIUM `backend`-key default-path JSON leak, a LOW latent delta-cap
  stale-bytes trap); all fixed + regression-tested before merge.

### CNAPP Phase 8 additions (v2.10.0) — hosted multi-account platform (onboarding backend)

Turns the CLI scanner into a **self-hosted web platform** WITHOUT touching the
engine. Hub-and-spoke: one EC2 hub assumes a read-only cross-account role per
onboarded account. Every module is pure + dependency-injected (offline-testable;
no boto3/psycopg/FastAPI in the pure path).

- **`cnapp_validate.py`** (pure) — `validate_connection(*, expected_account_id, role,
  now_epoch, assume_role_fn, client_factory, ...)`: assume → `GetCallerIdentity` with
  a **fail-closed account-match hard stop** (empty OR mismatched account → UNAUTHORIZED,
  never HEALTHY) → SecurityAudit canary → org list. `ConnectionHealth`
  (validating/healthy/degraded/unauthorized), `FAILURE_TAXONOMY`, `cadence()` backoff.
- **`cnapp_onboarding.py`** (pure) — `init_onboarding` mints a **server-side** ExternalId,
  writes it via an injected `secret_writer`, stores ONLY a `secretsmanager://`/`ssm://`
  **ref**; `build_launch_url` (CFN quick-create); `resolve_external_id` (never echoes a
  raw literal in errors).
- **`cnapp_registry.py`** — `AccountRegistry` over the aws_state store (`accounts`,
  `scan_jobs`, `connection_health`). Partial-update upsert (preserves lifecycle +
  untouched config on re-onboard, via `build_upsert` ON CONFLICT — never
  INSERT OR REPLACE); a `threading.Lock` makes every multi-statement write + the
  `consecutive_failures` read-modify-write atomic on the shared connection.
- **`cnapp_service.py`** — `PlatformService` (injected registry/results/session_factory/
  clock/…). **Idempotent `init_onboarding` REUSES the ExternalId** on re-onboard (never
  rotates → never breaks the deployed trust). `serialize_scanner` mirrors `save_json`
  + `graph_full`; `org_overview` aggregates active accounts.
- **`cnapp_worker.py`** — `run_scan_job`: re-checks the account is still active (TOCTOU),
  builds the assumed session, **fail-closed pre-validate** — which fails the JOB on any
  problem but marks the ACCOUNT `denied` only when AWS actually refused us
  (`_is_refusal`: an `AccessDenied`-family error code, or a session that authenticates
  into a different account). A throttle, a timeout, a DNS blip or our own expired
  token fails the job and leaves their onboarding status alone, because `denied`
  removes an account from `trigger_scan`'s ACTIVE set permanently — one bad minute
  used to stop scanning an estate until somebody re-onboarded it — runs the engine **trapping
  `sys.exit(2)`** (but NOT `KeyboardInterrupt`), persists results, stamps `last_scan_at`
  only on success. Run it with **`python -m hub.cnapp_worker`** (one tick for a
  cron/CronJob, or `--interval N` to loop; `--drain-only` where something else owns
  scheduling). `POST /scans` and `POST /scans/schedule-tick` only ENQUEUE — this is
  the process that drains, and without it a hosted deployment records every scan
  request as `queued` and runs none.
- **`cnapp_api.py`** — thin FastAPI routers; **workspace-scoped** RBAC that **fails closed**
  (default hook denies, never grants admin); guarded import so the backend runs without
  FastAPI. `OnboardReq.account_id` is pattern-constrained (422, not 500). `create_hosted_app`
  wraps the API for hosting: routes under `/api`, the SPA at `/` (history fallback).
- **`cnapp_workspace.py` + `cnapp_metering.py` (Phase-4 Slice-1, multi-tenancy/MSSP)** —
  `WorkspaceStore` (workspaces / members / platform-admins CRUD + the account↔workspace binding
  the isolation gate reads) and a fail-open `MeteringStore` (append-only, exactly-once usage ledger;
  billable = accounts under management). RBAC becomes a `Principal` (subject + `{workspace_id:role}`
  + superadmin) from an injected `current_principal` (IdP claims) or the legacy-role shim; the target
  workspace comes from an `X-Workspace-Id` header; `account_gate` isolates every account-scoped route
  (cross-tenant ⇒ 404). A `ws-default` workspace holds every account of a single-tenant hub, so the
  console + the legacy hook are byte-identical. `SCHEMA_VERSION` 6→7 (workspaces/members/binding/
  platform_admins/usage_events; seeded + backfilled in `cnapp_backend.backend_for`). Connector + CDR
  tenant-scoping is a documented follow-up (connectors stay global for now).
- **`deploy/`** — `cnapp-scanner-role.yaml` (single-account, SecurityAudit+ViewOnlyAccess,
  ExternalId trust, side-scan writes opt-in), `cnapp-stackset.md` (org service-managed
  StackSet auto-enroll), `cnapp-hub-role.yaml` (assume scoped to the role NAME + org).
- **Schema** — `aws_state._DDL` + `aws_state_dialect.POSTGRES_DDL` gain the 3 tables;
  `SCHEMA_VERSION` 1→2 (migration replays `IF NOT EXISTS`, non-destructive). `build_upsert`
  renders `DO NOTHING` for an empty update set.
- **Verification** — a 19-agent read-only adversarial hunt confirmed **12 defects** (silent
  ExternalId rotation, empty-account fail-open, shared-connection atomicity, secret in an
  error string, fail-open RBAC default, TOCTOU, KeyboardInterrupt swallow, …) — all fixed +
  regression-tested. **571 tests.** Reuses `assume_role_session`/`list_org_accounts`/
  `aggregate_results` verbatim.
- **Deferred**: a psycopg connection pool (a single serialized connection works).

### Web Console (`frontend/`) — Phase 1

A **React 19 + Vite + TypeScript + Tailwind v4** SPA (+ `@xyflow/react` for the graph)
over the hub API — the operator surface, styled continuous with the exported HTML report
(`_REPORT_CSS` light tokens, one severity color-law, cyan→indigo signature, crown gold for
data terminals / true choke points; light + dark themes). Five screens, one design system:

- **Overview** — posture grade dial + deep-link Top-N tiles + ranked attack paths + choke
  "fix-K-cut-N%" + accounts-by-posture, with an **org ↔ account scope switcher**.
- **Attack Paths** (the hero) — ranked toxic-combination worklist + filters + choke rail;
  a path-detail slide-over with an **interactive React Flow graph** + the 6-factor
  gated-multiplicative score breakdown (exposure × exploitability × max(privilege,impact) ×
  reach × boost) + "sever this path" → the choke point.
- **Findings** — unified deduped `finding_catalog` queue (source sub-tabs, group-by,
  on-attack-path filter, inline-expand to affected) + a risk → business-impact →
  step-by-step remediation → compliance → affected detail panel.
- **Cloud Accounts** — health-chipped account list (grayed inactive, failure-taxonomy hint)
  + a keyless 5-step **onboarding wizard** (scope → identify → deploy CFN/StackSet with the
  once-shown ExternalId → validate → first scan).
- **Data layer** (`src/api/client.ts`): `VITE_DATA_SOURCE=sample` (default; engine-generated
  fixtures in `public/sample/`, zero AWS) ↔ `live` (the hub under `/api`, dev-proxied to
  `:8000`). The admin write flow (onboard/validate/scan) is mocked in sample mode.
- **Backend additions for the console** (all additive; cnapp tests stay green): `serialize_scanner`
  now emits `finding_catalog`; `PlatformService.get_account_summary` + `get_finding_catalog`
  + `org_findings`; routes `GET /accounts/{id}/summary|findings` + `GET /org/findings`;
  `create_hosted_app` for the single deployable.
- **Run**: `cd frontend && npm install && npm run dev` → localhost:5173. Build: `npm run build`
  (tsc + Vite → `dist/`). Frontend gotcha: `.tsx` are ESM modules, so `React.ReactNode` errors
  ("UMD global") — use `import type { ReactNode }`; React Flow custom nodes type props as
  `NodeProps` and cast `data`.
- **Remaining console screens** (placeholder routes today): Inventory · Identity (CIEM) ·
  Compliance · Remediation · Reports.

### CNAPP Phase 2 (workflow plane) — Connector Framework (`cnapp_connectors.py`)

Routes findings from a scan to the **operator's OWN tools** — Jira Cloud, Slack, PagerDuty
(Events v2), Splunk HEC, or a signed generic webhook — under a rules engine. The "do
something about it" layer on the read-only scanner. **Read-only-on-targets is preserved:**
a connector makes NO AWS call against any scanned account; the only outbound is HTTP to the
operator's endpoints. Scoped by a scoping-research workflow (exact API shapes) + built +
adversarially verified (a read-only 6-lens hunt confirmed **8 defects**, all fixed +
regression-tested).

- **Pure, offline-testable core** — `render_jira/slack/pagerduty/splunk/webhook` (no secret,
  no `now()`, no http; Jira description is **ADF** not a string; Slack always carries a
  top-level `text` fallback + Block-Kit limits; PagerDuty severity is the lowercase enum;
  webhook envelope is **serialized ONCE** to minified sorted bytes that are both signed AND
  posted) → `request_for` (builds the auth header from the transient secret) →
  `interpret_response` (per-type success/error decode, incl. the **Slack 200-but-`ok:false`**
  trap). The rules engine — `rule_matches` (AND across groups, OR within; `not_check_globs`
  veto; `on_attack_path` tri-state; **`severities` allowlist overrides the min_severity
  floor**), `match_finding` (priority order, fan-out, collapse per `(connector, identity)`),
  `plan` (dedup/throttle state machine: new / **retry-a-failed-delivery** / reopened /
  escalated / reminder / suppressed), `resolve_stale` (coverage-gated auto-resolve) — is
  deterministic over its inputs.
- **Injected seams** — `http_post` (the SOLE outbound seam; `default_http_post` over urllib
  enforces the **SSRF guard**: https-only, blocks 169.254.169.254/16 IMDS, no cross-host 3xx;
  carries a `method` so the harmless Jira test can `GET /myself`) + `secret_reader` +
  `secret_writer` + an injected `now_epoch`. Tests pass a fake `http_post` and never touch a
  socket.
- **Security invariants (load-bearing)** — the operator secret (Jira token / Slack bot token
  or webhook URL / PagerDuty routing key / Splunk HEC token / webhook signing secret) is
  stored **ONLY as a `secretsmanager://`/`ssm://` ref** (`store_secret`, min-8-char),
  resolved to plaintext only transiently inside `dispatch`, **never** persisted (errors
  `_scrub`bed of any secret substring — no length gate), **never** returned over the API
  (`_mask_connector` → `secret_configured` bool). Admin-only mutation, viewer read,
  **fail-closed**; connectors default `enabled=0`; `dispatch` is a hard no-op unless enabled.
  **Idempotent delivery**: `UNIQUE(connector_id, dedup_key)` + claim-then-send; `dedup_key =
  sha1(connector_id | account|check_id)` (NOT rule-scoped, so a change of winning rule never
  re-sends). `run_rules` orchestrates match → plan → claim/bump → dispatch → mark; the worker
  fires it best-effort after a scan (a notify failure never fails a `done` job).
- **Persistence** — `ConnectorStore` over `cnapp_backend.Backend` (dual-dialect), tables
  `connectors` / `connector_rules` / `notification_log`; `SCHEMA_VERSION` **2→3** (additive
  `IF NOT EXISTS` replay). `delete_connector` is atomic and clears the FK-referencing ledger
  rows first.
- **API** (`cnapp_api.py`) — admin: `POST /connectors`, `PUT /connectors/{id}`,
  `POST /connectors/{id}/{enable,rotate-secret,test}`, `DELETE`, rules CRUD,
  `POST /connectors/rules/preview` (dry-run, zero outbound), `POST /accounts/{id}/notify`;
  viewer: `GET /connectors[/{id}][/rules|/deliveries]`, `GET /notifications`.
- **Console** — the **Settings → Integrations** screen (`frontend/src/routes/Settings.tsx`):
  connectors table (type badge · enabled toggle · secret-set pill · last-test), per-type
  add/edit modal with a **write-only** secret field, Test/Rotate/Delete, a per-connector
  rules sub-panel with a **dry-run Preview**, and a **Deliveries** audit tab. Interactive
  offline via a sample-mode in-memory store (`public/sample/connectors.json`). Preview/Send-now
  are account-scoped (disabled in org scope). No console response ever carries a secret.

### CNAPP Phase 2 (compliance breadth) — 30+ frameworks from the NIST spine

Every one of the ~250 checks already carries a **NIST 800-53 Rev 5** control (a *total*
axis — 38 distinct controls). So instead of hand-tagging 250 checks × 30 frameworks,
a sourced **crosswalk** maps each of those 38 NIST controls to the equivalent
control(s) in **34 other frameworks** (ISO 27001:2022 / 27002 / 27017 / 27018 / 27701,
FedRAMP-Mod, NIST 800-171 r3, CMMC 2.0, NIST CSF 2.0, PCI-DSS 4.0, SWIFT CSCF,
NYDFS-500, DORA, MAS-TRM, HIPAA, HITRUST, GDPR, CCPA/CPRA, PIPEDA, CSA CCM v4, CIS
Controls v8, CIS AWS Foundations, COBIT-2019, BSI C5, NIS2, NCSC-CAF, ATT&CK-Cloud, …),
and coverage is **derived transitively**. A derived tag always reads *"satisfied via
NIST 800-53 AC-3 (crosswalk)"* — traceable, never a bare claim.

- **`compliance_crosswalk.py`** (pure loader, like `COMPLIANCE_MAP`) — `load_crosswalk`
  / `get_crosswalk` over the bundled `compliance/crosswalk.json` (frameworks + edges +
  a self-declared `nist_universe`). Load-time accuracy guards (fail-loud): an edge to a
  **native** framework is rejected; every `edge.nist` must be in the in-scope universe
  (fabrication/drift guard, enforced in **production** via the data-file field, not only
  CI); non-empty targets + a valid confidence tier required; unique ids; overlay merge
  (operator custom controls) cannot flip a native flag. **Fail-open** in prod (a corrupt
  file → empty derived block, native pipeline byte-identical). A `sha256` `crosswalk_version`
  digest (order-stable) stamps every export for reproducibility.
- **`aws_live_scanner.crosswalk_scorecard`** (pure fold) — derives the non-native
  frameworks purely from the NIST axis of the already-computed native scorecard. A
  derived control **FAILS iff ANY** contributing NIST control failed (conservative,
  auditor-safe — same direction as native); its **confidence = MAX** over contributing
  edges; `min_confidence` **re-derives** at a tier (drops lower edges from the universe,
  failures AND pass_rate — precise, not a lossy post-filter). Iterates `sorted(nist_all)`
  so provenance is deterministic. Emitted under a NEW `compliance_crosswalk` key via
  `compliance_payload` (the single lockstep source for `save_json` + `serialize_scanner`);
  the native `compliance_scorecard` (the 5) stays **byte-identical** — every frozen test passes.
- **API** (viewer; reference data) — `GET /compliance/frameworks` (catalog + version),
  `GET /compliance/crosswalk?framework=` (the 'show your work' edges), `GET /accounts/{id}/compliance?min_confidence=&frameworks=`, `GET /org/compliance`.
- **Console** — the **Compliance** screen now has two sections: *Directly tested* (5 native)
  and *Crosswalk-derived via NIST 800-53* (34), with a family filter, a confidence-tier
  filter (re-derives), a per-mapping confidence pill from `confidence_mix`, failing-control
  chips carrying provenance (`control ← NIST X · confidence`) on hover, a per-framework
  **sources** popover (auditor citations), and an "informational — confirm with your
  assessor" disclaimer. `frontend/src/lib/crosswalk.ts` ports the fold for sample mode
  (byte-identical to Python: sorted NIST iteration + round-half-to-even).
- **Accuracy rigor** — a scoping workflow sourced the crosswalk from authoritative
  mappings; a read-only adversarial-verify workflow **web-checked a sample of edges** and
  caught **9 mapping errors** (a fabricated PCI id `3.7.9`, a FedRAMP-Moderate control
  that is actually High-only, a CSA CCM off-by-one, NIS2 over-confidence) + **7 code
  defects** (nondeterministic provenance order, TS/Python rounding divergence, an org-merge
  dropping confidence data) — all fixed + regression-tested. A CI **accuracy validator**
  gates the shipped file (every edge's NIST control ∈ the actual 38; no native target;
  sources present; the file's declared universe == `COMPLIANCE_MAP`).

### CNAPP Phase 2 (CTEM) — continuous scheduled scanning + drift digests

Turns the hosted scanner from on-demand into continuous exposure management, and ties
the connector framework + the finding-lifecycle store together: scans run on a cadence,
each scan folds into the lifecycle DB (drift / trend / MTTR), and one **drift digest**
("what changed since last scan") is delivered per scan through the connectors.

- **Scheduler** (`cnapp_validate.scan_interval` + `AccountRegistry.scans_due` +
  `PlatformService.schedule_due_scans` + `cnapp_worker.scheduler_tick`) — a per-account
  cadence in the already-present `accounts.scan_schedule` (off / hourly / daily / weekly /
  `interval:<sec>`; fail-loud on a bad or non-positive grammar). `scans_due` = active +
  healthy + scheduled accounts whose `last_scan_at + interval` elapsed AND with no
  queued/running job (the SQL `NOT EXISTS` is the no-double-enqueue guard). A **failing**
  scheduled scan backs off exponentially (15min→24h over consecutive failures, mirroring
  `cadence()`), so a broken account never re-scans every tick. next-due is derived (no
  `next_scan_due` column). `scheduler_tick` = enqueue-due + drain, driven by a cron /
  `POST /scans/schedule-tick`; deterministic under the injected clock.
- **Lifecycle wiring** (`PlatformService.record_lifecycle`, called by the worker) — folds
  each completed scan's results into a shared `aws_state.StateStore` (`record_scan →
  classify_and_diff → record_posture`), mirroring the CLI `--state` pipeline. Region is
  pinned to `HOSTED_REGION='all'` (a byte-stable coverage partition for a full multi-region
  hosted scan — never `payload['region']`, which the engine mutates); `scan_id=job_id`
  (globally unique). **Fail-open**: `state=None` or any lifecycle error never fails a `done`
  scan. Coverage-gated resolve works because `serialize_scanner` carries ALL results
  (PASS included), so a remediated check stays covered and its finding resolves.
- **Drift digest** (`cnapp_connectors.build_drift_digest` + `render_*_digest` +
  `dispatch_digest` + `run_digest`, all in the leaf) — a PURE builder (lossless `counts =
  len(drift lists)`; `newly_on_path` a strict subset of `newly_exposed` with on-path
  favored in the top-N; `material_change` from the persisted drift; compliance delta). One
  summary per (account, **window**) — `per_scan` (the scan_id) or `daily` (a UTC day fold).
  **Idempotent** via a dedicated `digest_log` table (`UNIQUE(connector_id, digest_key)`,
  claim-then-send) — SEPARATE from the per-finding `notification_log` so `plan`/
  `resolve_stale` stay digest-unaware. A **failed** digest is retryable (claim returns the
  existing failed/pending row → at-least-once). Connectors **opt in** per-connector via
  `config.digest = {enabled, only_on_material_change, min_new, account_globs}` (NOT a rule
  flag); the material / min_new gates run BEFORE the claim. `dispatch_digest` reuses
  `request_for` / `interpret_response` / `_resolve_secret` / `_scrub`, so the SSRF guard,
  byte-stable webhook signing, and secret-scrubbing carry over. Digest is a **sibling path**
  to per-finding `run_rules` — both fire from the worker's best-effort block, no double-send.
- **Persistence** — `SCHEMA_VERSION` **3→4** (`digest_log` sqlite + Postgres twins,
  `IF NOT EXISTS`, no ALTER); `delete_connector` clears `digest_log` first (FK).
- **API** (admin: `POST /scans/schedule-tick`, `PUT /accounts/{id}/schedule`,
  `POST /accounts/{id}/digest/preview`; viewer: `GET /accounts/{id}/{trend,mttr,drift}`,
  `GET /connectors/{id}/digests`, `GET /digests`). **Console** — a "What changed since last
  scan" + posture-trend sparkline card on Overview (`DriftCard`), a per-account cadence
  selector on Cloud Accounts, and a "Send drift digests" toggle (+ material / min-new) in
  the Settings connector editor.
- **Rigor** — a design judge-panel (3 architectures → scored synthesis) settled the
  digest-idempotency / connector-selection / scheduler-placement decisions; a read-only
  adversarial-verify workflow confirmed **6 defects** (failing-scan flapping w/o backoff,
  a cadence PUT-vs-POST 405, a non-retried failed digest, `interval:0` silent-off,
  `newly_on_path` subset break) — all fixed + regression-tested. **1237 tests.**

### CNAPP Phase 7 additions (v2.8.0) — remediation + code-to-cloud ("close the loop")

- **Remediation engine (`aws_remediate.py`, pure)** — `build_plan(...)` REUSES
  `aws_correlate.minimal_cut` + `ChokePoint` (never re-ranks) to emit a prioritized,
  deduped plan: "fix K items to cut N% of critical attack paths." Each
  `RemediationAction` names the node to fix, the paths it severs, the crown jewels
  it protects, effort/blast-radius, and **remediation-as-code** (a ~9-template
  registry rendering Terraform + CloudFormation + AWS CLI; `_safe_format` uses
  `string.Template.safe_substitute` so a missing param → `<PLACEHOLDER>` and a
  `${…}`/`$` never raises). Exports: `to_markdown` runbook, `plan_to_json`,
  `to_github_issue`, `to_github_pr_body`. **Read-only — generates artifacts, never
  applies.** `_select_fix_key` picks the fix by node kind + own edges (patch_cve
  only when a vuln actually gates the path).
- **Code-to-cloud (`aws_codetocloud.py`, pure)** — `build_iac_index` (a NEW
  string/comment/heredoc-aware brace-balanced Terraform block extractor +
  structural CFN parse) + `match_to_iac` tiered T1–T5 confidence matcher (exact
  physical name / *distinctive* tag / CFN logical-id / naming heuristic / type-only).
  An empty/unknown type or ambiguous signal returns `None` — it NEVER anchors a
  finding to the wrong resource. Feeds the remediation engine the IaC source
  target + diff via `--iac-dir`.
- **Live loaders/runners (mock-tested; real infra deferred)** —
  `aws_graph_neptune_loader.py` (S3 bulk-load request builder with a fail-closed
  non-terminal allowlist + runners over injected s3/neptunedata),
  `aws_sidescan_ebs.run_snapshot_sidescan` (live snapshot lifecycle with
  guaranteed provenance-guarded cleanup on every error path; a truncated read is
  flagged INCOMPLETE), and `aws_sidescan.detect_fs` (magic sniffer so an
  encrypted/unknown volume is an honest INFO, not a false-clean).
- **Integration** — gated `--remediate` (+ `--remediate-out/-format/-min-severity`),
  `--iac-dir`, `--graph-neptune-load`. `save_json` gains `remediation`/`code_to_cloud`
  blocks. Default path (no flags) byte-for-byte unchanged; no `--remediate` → the
  modules are never imported.
- **Verification** — a read-only adversarial hunt found 7 defects (4 HIGH
  code-to-cloud false-match bugs: cross-type match on empty type, non-distinctive
  tag match, brace-in-string block bleed, `${…}` tag truncation; a HIGH nonsensical
  patch_cve without a vuln; a MEDIUM loader-hang; a LOW `_safe_format` raise) — all
  in the opt-in features, all fixed + regression-tested. Default path + cleanup
  safety verified clean.
- **Deferred** (fail-closed): live PostgresBackend StateStore rewiring (pure
  generators shipped Phase 6), rpm Berkeley-DB decode + real ext4/xfs parse
  (dissect), and any live cloud/repo mutation.

### Vulnerability & Misconfiguration Roadmap (Phases 1–8, COMPLETE)

A second, detection-depth roadmap (`docs/OVERWATCH_VULN_ROADMAP.md`) layered ~150
checks + new pillars on top of the CNAPP-platform phases above. All 8 phases are
merged to `main`: (1) quick-win detection sweep, (2) marquee critical misconfigs
(public KMS/secret policies, federated-OIDC trust, CloudTrail depth, Cognito
identity-pool, subdomain-takeover, CloudWatch CIS §5), (3) application-dependency
CVE engine (7 lockfile parsers + SemVer/PEP440/RubyGems comparators + CycloneDX/SPDX
SBOM), (4) container-image + Lambda dependency scanning (Inspector-independent, via
`DictExtractor` subclasses), (5) managed-service vuln axis (`aws_engine_eol.py`
EOL signals + Aurora/Redshift-Serverless planes), (6) per-service misconfig depth
(SSM patch, launch-template/ASG IMDSv2 drift, NACL, ECS/EKS, SageMaker), (7) **L7
reachability + attack-path FUSION + tag-based DSPM** (the differentiator: un-inerts
managed/findings nodes into ranked toxic-combination paths), (8) **Windows agentless
OS-vuln** (`aws_winvuln.py` via `ssm:DescribeInstancePatches` real MSRC CVEs —
closes the Linux-only CWPP false-clean). Every phase followed the same rigor:
scoping-research workflow → committed batches → read-only adversarial-verify → fix
with regression tests → `--no-ff` merge.

### Post-roadmap capability slices (agentless track + data-security + AI)

After the 8-phase roadmap, coverage was extended by independent slices, each on the
same rigor loop (scoping workflow → batches → read-only adversarial-verify → fix →
`--no-ff` merge). All hold one invariant: **`aws_correlate.py` stays byte-unchanged**
(new edge kinds stay out of `E_PATH`; crown pickup is prop-based) and every new NIST
tag stays inside the frozen crosswalk universe (42 controls since the Phase 1 compliance
half; `tests/test_nist_universe_widening.py`).

- **Agentless-coverage track** — Fargate image side-scan (v2.21.0); **KSPM/KIEM**
  (`aws_kube.py`, v2.22.0) CIS-EKS + K8s RBAC over a read-only Kubernetes-API seam +
  cross-plane pod→AWS-role paths; **VPC Flow-Log micro-segmentation** (`aws_flowlog.py`,
  v2.23.0) — Layer A always-on static SG micro-seg (`SEG-01..06`) + Layer B opt-in
  observed-traffic overlay (`FLOW-00..03`, `--flow-logs`, behind a CloudWatch-Logs-Insights
  seam, needs an opt-in `logs:StartQuery` grant, fail-open).
- **Slice 1 — DSPM surfaces + AWS-resident secrets + least-privilege generation**
  (v2.24.0): `aws_deepplane.DSPM_READ_ACTIONS` +7 crown kinds (DocDB/Neptune/Kinesis/
  MemoryDB/FSx/Timestream/OpenSearch) + `DSPM-03` public resource-policy; `aws_secrets.py`
  + `SECRET-00/01/02/05` (crown `Secret` node + internet→role→secret reader path,
  metadata only); `aws_leastpriv.py` + `CIEM-02` (GRANTED-minus-USED right-sizing, preserves
  Denies, never deny-all).
- **Slice 2 — grounded-RAG copilot** (v2.25.0): `aws_copilot.py` + hosted
  `POST /accounts/{id}/copilot` / `/org/copilot`. Answers ONLY from the scan's own corpus;
  extractive-by-default, ABSTAINS on off-topic questions, cites only resolvable corpus ids.
- **Slice 3 — AI-SPM + CDR-lite streaming ingest + cloud-forensics timeline** (v2.26.0):
  `aws_aispm.py` (`AISPM-01/02/03` + conditional `AIPATH-01`, emitted post-clobber in DATA);
  `aws_cdr.py` + `cdr_detections` store (`SCHEMA_VERSION 5→6`) + hosted
  `POST /accounts/{id}/detections` / `GET …/incidents` / `/org/incidents` (a detection on
  an internet→crown/admin path escalates to a ranked incident, reusing
  `aws_ingest._ingest_predicates`); `aws_forensics.py` + `GET …/forensics/timeline`
  (`FORENSIC-00` fail-open, read-only CloudTrail `LookupEvents`, management events only).

### CNAPP Phase 4 — enterprise-readiness slices (AccuKnox-competitive, v2.27–v2.30)

Four hosted/packaging/console slices off the AccuKnox-competitive roadmap. All hold the
standing invariants: `aws_correlate.py` byte-frozen (sha256-pinned by
`test_correlate_frozen.py`), every new NIST tag inside the frozen crosswalk universe,
and **read-only / zero new scanned-account contact**. Each ran the full rigor loop
(scoping workflow → batched build → read-only adversarial-verify → fix + regression tests →
`--no-ff` merge). `aws_live_scanner.VERSION` tracks the platform, so these bumps move it even
though the scanner engine is untouched.

- **Slice 1 — multi-tenancy / workspaces + workspace-scoped RBAC + usage metering (MSSP)**
  (v2.27.0) — one hub serves many isolated, metered tenant workspaces. Data model +
  `cnapp_workspace.py`/`cnapp_metering.py` are detailed in the Phase-8 section above
  (`SCHEMA_VERSION 6→7`); 5 adversarial defects fixed (two cross-tenant leaks on
  non-path-param routes, a global-scheduler scope break, two control-plane 500s).
- **Slice 2 — air-gapped / zero-telemetry packaging + Terraform onboarding + Marketplace**
  (v2.28.0) — `NETWORK.md` (full egress inventory: ZERO telemetry/phone-home) enforced by
  `tests/test_zero_telemetry.py` (a recursive-AST tripwire on every shipped module); offline
  packaging (pinned `requirements*.txt`, a `--no-index` multi-stage `Dockerfile`,
  `scripts/build_offline_bundle.sh`, the fail-closed `cnapp_server.py` ASGI launcher,
  `docs/AIRGAP_RUNBOOK.md`); a `deploy/terraform/scanner-role/` module kept action-for-action
  equivalent to the CFN by `tests/test_terraform_parity.py`; and a self-hosted `deploy/marketplace/`
  container listing priced on accounts-under-management. 9 adversarial defects fixed (incl. a
  **critical** botocore pin conflict that broke the offline build, and gaps in the guard/parity
  tests themselves).
- **Slice 3 — interactive product tour + shareable deep links** (v2.29.0, frontend-only) —
  the URL is now the single source of truth for scope (`?scope=`) and every open panel, via a
  shared `lib/deeplink.ts` `useDeepLinkPanel` hook + collision-free `pathId` / lossless `vulnKey`
  codecs that resolve against the *unfiltered* catalog. A portalled product tour (`lib/tour/` +
  `components/tour/`) replays **5 canned scenarios over the live console** (navigating, setting
  scope, spotlighting real `data-tour` anchors via `MutationObserver`, opening real panels),
  hybrid auto-advance + take-the-wheel. First JS test harness (**Vitest**): deep-link codec tests
  + a fixture-drift scenario guardrail. 8 adversarial defects fixed (pathId collision, keyboard
  hijack while typing, off-path deep-link no-op, org-scope upload target, …).
- **Slice 4 — supply-chain ingest: SBOM snapshot/diff + license policy + standalone VEX + a
  CI/CD image-scan Action** (v2.30.0) — the external-vuln ingest plane becomes a durable,
  diffable supply-chain timeline. `aws_sbom_diff.py` (pure) diffs two account-scoped snapshots
  of one subject (added / removed / version- / license-changed + CVE delta); `aws_license.py`
  (pure) normalizes each component license to an SPDX id + category and evaluates a
  config-overridable policy **on read** (`LIC-DENY → CM-7`, `LIC-REVIEW → CM-8`); `aws_vex.py`
  (pure) parses **OpenVEX + CSAF-VEX** into a subcomponent-scoped `vex_statements` ledger with
  **bidirectional** suppress-but-track (a pre-scan statement suppresses a later row too).
  `SCHEMA_VERSION 7→8` (`sbom_snapshots`/`sbom_components`/`sbom_snapshot_cves`/`vex_statements`).
  A below-admin **`ingest`** RBAC tier (viewer < ingest < admin) lets a CI token POST `/ingest`
  but not onboard/scan; a shell-only `.github/actions/overwatch-image-scan/` (Trivy → CycloneDX →
  hub) ships the CI path. New viewer routes `GET /accounts/{id}/sbom/{subjects,snapshots,diff}`,
  `/components`, `/license-findings`, `/vex`; a **Supply Chain** console screen. 11 adversarial
  defects fixed (HIGH purl-blind VEX over-suppression → product-wide-only; cross-account snapshot
  collision → `f"{account}:{doc_id}"`; epoch-tie merge; license AND-join precedence; …).
- **Slice 5 — agentless ECR registry enumeration + opt-in layer-pull** (v2.31.0) — closes the
  supply-chain loop: OverWatch scans the registry itself, not only CI-pushed SBOMs. **Tier A**
  (always-on, no new grant) widens CNT-02 to the newest-N *tagged* images per repo (bounded per
  repo + a per-scan aggregate budget `_ecr_budget`) reading Amazon's native basic/enhanced scan
  findings, + registry scan-mode detection. **Tier B** (opt-in **two-key**: `--side-scan-images`
  + the `CnappImageLayerPull` grant) pulls layers → own SBOM→OSV pipeline (Inspector-independent)
  via new pure `aws_registry_sbom.py`; new checks **CWPP-05** (HIGH) / **CWPP-06** (CRITICAL, KEV)
  filtered to CRIT/HIGH-or-KEV; native + own-SBOM CVEs MERGE-converge on the same `ECRImage` node
  (split by `scan_source`) and persist as diffable Slice-4 snapshots. A **registry-only** image
  (no inbound RUNS_IMAGE) carries `HAS_VULN` but never enters `E_PATH` — shift-left, never a false
  CRITICAL (`aws_correlate.py` byte-frozen; `SCHEMA_VERSION` stays 8). The one new network primitive
  is the hardened, allowlisted `aws_layer_fetch.http_get` (HTTPS + `*.amazonaws.com` only,
  redirect-revalidated, byte-capped, short-read fail-closed). New viewer routes
  `GET /accounts/{id}/registry/{repos,images}`; a console **Registry** tab. IAM: `CnappImageLayerPull`
  in CFN + count-gated Terraform (`enable_image_layer_pull`, default false, repo-scoped + tag-gated
  on `cnapp:imagescan`; parity-tested incl. Resource/Condition). **20 adversarial defects → 18 fixed +
  regression-tested** (HIGH: redirect-follow SSRF bypass, truncated-read partial bytes, partial-rootfs
  false-clean, CNT-02-in-posture; …); 2 LOW dropped (CFN block-scoped parity — impractical with the
  opt-in comment prose). Full suite **1811**.

### Detailed finding reports (`aws_finding_detail.py`, v2.19.0)

Every scan emits, for each of the 603 checks, a full write-up — the
**risk** (what it is / how it's exploited / why it matters), the **business impact**,
and **step-by-step remediation** with real AWS CLI — not just a one-line command.

- **`aws_finding_detail.py`** (pure offline data, GENERATED) — `FINDING_DETAIL =
  {check_id: {risk, impact, steps[...]}}` covering 100% of `REMEDIATION_MAP`.
  Compliance refs are NOT duplicated (they come from `COMPLIANCE_MAP`). `get_detail()`
  / `steps_for()` helpers. A check with no entry falls back to its one-line
  `REMEDIATION_MAP` CLI, so rendering never breaks as coverage grows.
- **`_build_finding_catalog()`** — the shared builder: deduped, severity-ranked
  distinct FAIL/WARN checks, each enriched with risk / impact / steps / compliance /
  one-line CLI / `affected` (≤25 resource names) / `count` (total findings) /
  `distinct` (uncapped distinct-resource count).
- **`save_json`** adds a `finding_catalog` block; **`save_html`** renders a
  **light theme** (blue/white; module const `_REPORT_CSS`) in three sections —
  ranked attack-path cards → per-finding detail cards (Risk → Business impact →
  numbered steps → Frameworks) → the full findings table.
- **Content-accuracy guard**: because the write-ups were LLM-authored, remediation
  CLI is verified against the real botocore service model (a regression test denylists
  known-invalid tokens) and any delete/recreate step must back up first (a regression
  test enforces backup-before-notebook-delete).

### Architecture

```python
@dataclass
class Result:
    status: str           # PASS | FAIL | WARN | INFO
    check_id: str         # e.g. IAM-01
    section: str
    resource: str
    message: str
    severity: str = ""              # CRITICAL | HIGH | MEDIUM | LOW | INFO
    compliance: Dict = {}           # {"CIS": "2.5", "PCI-DSS": "8.3.1", ...}
    remediation_cmd: str = ""       # AWS CLI command

class AWSLiveScanner:
    def __init__(self, region, verbose, sections): ...
    def _client(self, service, region=None): ...   # lazy boto3 client cache
    def _add(self, status, check_id, section, resource, message): ...  # auto-populates severity/compliance/remediation
    def run(self): ...
    def _build_finding_catalog(self): ...  # deduped, severity-ranked distinct FAIL/WARN checks, enriched with risk/impact/steps/compliance/affected/count/distinct (shared by JSON+HTML)
    def save_json(self, path): ...   # posture_score, compliance, remediation, attack_paths, choke_points, finding_catalog (detailed)
    def save_html(self, path): ...   # light theme: ranked attack-path cards -> per-finding detail cards (risk/impact/steps/frameworks) -> full findings table
    def save_sarif(self, path): ...  # SARIF 2.1.0 (FAIL+WARN) for GitHub code scanning
    def save_asff(self, path): ...   # AWS Security Finding Format for Security Hub import
    def print_diff(self, baseline): ...  # new/resolved vs a prior JSON report
    def save_evidence(self, output_dir): ...
    def print_report(self): ...      # posture score + grade

# Module-level maps:
CHECK_SEVERITY = {...}    # check_id -> CRITICAL/HIGH/MEDIUM/LOW
COMPLIANCE_MAP = {...}    # check_id -> {CIS, PCI-DSS, HIPAA, SOC2, NIST}
REMEDIATION_MAP = {...}   # check_id -> AWS CLI command
compute_risk_score(results) -> float   # 100 - weighted penalties
score_to_grade(score) -> str           # A/B/C/D/F
fails_threshold(results, severity) -> bool   # --fail-on gating
diff_findings(current, baseline_results) -> {new, resolved}
```

- **CHECK_MAP**: Dict mapping 103 section names -> bound check methods
- **103 sections**: ORGANIZATIONS, IAM, S3, VPC, LOGGING, CLOUDWATCH, KMS, EC2, AMI, ECR, BACKUP, RDS, GLACIER, SNS, SQS, CLOUDFRONT, ROUTE53, BEDROCK, BEDROCK_AGENTS, AGENTCORE, LAMBDA, EKS, ECS, SECRETS, WAF, ELASTICACHE, OPENSEARCH, DYNAMODB, STEPFUNCTIONS, APIGATEWAY, ELB, EBS, REDSHIFT, EFS, ACM, SAGEMAKER, COGNITO, APIGATEWAYV2, IAMPRIVESC, EXPOSURE, COGNITO_IDENTITY, SIDESCAN, WINVULN, AMAZONLINUX, VULN, THREAT, DATA, DATA_MOVEMENT, AI_THREAT, AI_LOGGING, SHADOW_AI, VECTORSTORE, IOT, EMR, CODEBUILD, DOCDB, NEPTUNE, MEMORYDB, TIMESTREAM, IMAGEBUILDER, TRANSFER, NETWORKFIREWALL, LIGHTSAIL, PRIVATECA, QUICKSIGHT, IDENTITYCENTER, GLUE, S3TABLES, VPCLATTICE, CODEARTIFACT, DIRECTORYSERVICE, PROMETHEUS, XRAY, LAKEFORMATION, WORKSPACESWEB, STORAGEGATEWAY, PAYMENTCRYPTO, MANAGEDBLOCKCHAIN, WORKMAIL, SITEWISE, IOTMANAGEDINT, MAILMANAGER, CODEGURUPROFILER, VERIFIEDPERMISSIONS, CLOUDHSM, CLOUDWAN, MANAGEDGRAFANA, AURORADSQL, FLEETWISE, CLOUDFORMATION, FIREWALLMANAGER, ECRPUBLIC, MULTIPARTYAPPROVAL, WICKR, MEDIAPACKAGE, APPRUNNER, BATCH, BEANSTALK, DRS, WORKSPACES, APPSTREAM, NHI, CORRELATE
- **Three lockstep maps** (a check_id lands in all three when actionable): `CHECK_SEVERITY` (603 entries), `COMPLIANCE_MAP` (603), `REMEDIATION_MAP` (603). All three maps now hold the same 603 keys, so every check carries a compliance mapping, a one-line remediation and a full `aws_finding_detail.FINDING_DETAIL` write-up. "Actionable" is NOT the same as "proven to fail": `docs/CHECK_FIRING.md` records that the suite drives 536 of them to a FAIL, 58 emit only WARN/INFO/PASS, and 0 are never observed at all — measured by recording `_add` across a real run, because it cannot be read off the source. COMPLIANCE_MAP NIST values stay inside a FROZEN 39-control universe (`compliance/crosswalk.json`), asserted by `tests/test_compliance_crosswalk.py`
- **Risk scoring**: Score = 100 - (CRIT×15 + HIGH×5 + MED×2 + LOW×0.5), Grade A-F

### CIS AWS Foundations Benchmark v7.0.0

The benchmark this product is built around, mapped in full and held as data in
`engine/aws_cis_foundations_map.py`; `docs/CIS_FOUNDATIONS_BENCHMARK.md` is **GENERATED**
from it by `scripts/cis_foundations_benchmark.py` and must never be hand-edited.

**All 70 recommendations are decided.** 64 covered, 2 narrowed, 3 shared with a neighbour,
1 observed-only. No gaps. 19 checks were built for it (`engine/aws_cis_foundations.py`),
and 15 of those answer a recommendation the benchmark itself marks **Manual** — which is
the number worth quoting, because Manual is CIS's own judgement that one API read does not
settle the question.

**The edition matters more than usual.** Citations used to read against **v3.0**, and the
framework registry said so — honest, not stale. But v7.0.0 renumbers *every* section:
section 1 is now the Introduction and carries no recommendations, so every `1.x` citation
this product emitted now points at nothing. The move is not a constant offset either — two
IAM recommendations were eliminated on the way, so 1.12 lands on 2.11 and 1.14 on 2.12.
`RENUMBERED` holds the table.

**Three registers keep the change auditable**, and they make different claims:
`RENUMBERED` (a recommendation moved), `REPOINTED` (a *check* moved somewhere the table
would not predict — nine of them, six onto the new 2.21), and `MISCITED` (30 citations
that were wrong against v3.0 as well and are removed, not renumbered) plus `EKS_NUMBERED`
(13 checks carrying CIS *Kubernetes* numbering under the Foundations key). Removing a
provably wrong citation is right; replacing it with an unverified one would be worse,
which is why the EKS numbers are kept as data rather than re-keyed to a `CIS-EKS`
framework nobody here has checked against its source.

**One behavioural change came out of it.** v7.0.0's 5.10 adds `ModifySecurityGroupRules`
to the security-group metric filter, so CW-11 now requires it. An estate that passed under
v6.0.0 can legitimately fail here: their alarm is blind to the API the console has used
for rule edits since 2021.

**The ORGANIZATIONS section runs first and is the one that is normally denied.** Six of its
checks read APIs only the management account may call, so their usual outcome in a member
account is an INFO naming the denied action plus a `note_denied` in the coverage ledger —
never a PASS. A silent denial would present an organisation nobody could inspect as an
organisation with nothing wrong with it.

### CIS AWS Database Services Benchmark v2.0.0 — the gap list is now empty

Mapped in `engine/aws_cis_db_map.py`, built across `engine/aws_cis_db.py` (tranche 1) and
`engine/aws_cis_db2.py` (tranche 2). `docs/CIS_DATABASE_BENCHMARK.md` and
`docs/CIS_DATABASE_INVENTORY.md` are **GENERATED**; never hand-edit them.

Tranche 1 recorded thirteen recommendations as decidable-but-unbuilt. Tranche 2 built
**nine** of them and proved the other **four are not buildable at all** — which is the more
useful half, because a gap nobody can close is a backlog item that never leaves:

* **5.8 / 5.9** are misfiled in the benchmark: filed under ElastiCache, audited against
  Amazon **Keyspaces**, whose control-plane reads this product deliberately declines
  because `cassandra:Select` also reads table rows.
* **6.4** (MemoryDB audit logging) is console-only. The pinned botocore model has no
  log-delivery member on `Cluster` and no log-delivery shape in the service at all.
* **10.8** is a process control — its audit reads "Define Monitoring Objectives".

**Read the model, not the docs.** MemoryDB's member is `SnsTopicArn`, *not* `SNSTopicArn`.
Checking the shipped botocore model caught that before MDB-07 shipped; the assumed spelling
would have read `None` on every cluster and failed all of them — a check that is always
right for entirely the wrong reason.

### CIS Amazon Linux 2 Benchmark v4.0.0 — and why only 35 of 287 are checks

Mapped in `engine/aws_cis_al2_map.py`; checks in `engine/aws_cis_al2.py`;
`docs/CIS_AL2_BENCHMARK.md` is **GENERATED** by `scripts/cis_al2_benchmark.py`.

**This is an operating-system benchmark and OverWatch is an agentless control-plane
scanner.** Those two facts decide the whole shape of it. Classifying all 287
recommendations by the state their own audit commands read:

| file content | file modes | accounts | kernel | packages | services |
|---:|---:|---:|---:|---:|---:|
| 125 | 41 | 21 | 46 | 37 | 7 |

Only packages and services are visible from outside the instance, through **SSM
Inventory** — the one read-only path to in-guest state this product has. Reading a *file*
would need `ssm:SendCommand`, which executes code and is a write.

**So 35 are decided and 252 are BLOCKED — not "gap".** The distinction is deliberate and
the mapping enforces it: a `gap` in the sibling mappings is a backlog item somebody could
build this afternoon, whereas every row here waits on a named capability that does not
exist. `BLOCKERS` records what would lift each one; the big one is
`aws_sidescan_fs.DissectExtractor`, which raises `SideScanUnavailable` on purpose and
gates 199 rows.

**No check was registered for the other 252.** That would have been the largest block of
registered-but-unreachable ids in this product's history — exactly what
`docs/CHECK_FIRING.md` measures and `tests/test_unreached_modules.py` keeps at zero.

**AL2-03 is rated above AL2-01** because an installed package is latent surface and an
enabled unit is a socket listening now. **AL2-00** is an INFO-only coverage statement
(unregistered, like `CREDEXP-00`): every check returns nothing when its inventory is
missing, and nothing is otherwise indistinguishable from a clean host.

**The mapping reproduces no recommendation titles at all** — rows are number plus
classification. A stronger copyright position than the three sibling mappings needed, and
a test enforces it.

### Check ID Prefixes
Organisation-level (CIS Foundations v7.0.0 §2.1–2.3): **ORG-XX** (Organizations), **ACCT-XX** (account contact record). Both read global APIs and both degrade to a stated coverage gap outside the management account.
In-guest OS posture: **AL2-XX** (CIS Amazon Linux 2, via SSM Inventory) beside **WINVULN-XX** (Windows, via SSM Patch Manager). Both assess inside an instance without an agent, and both report a stated coverage gap rather than a pass when the host is not inventoried.
Per-resource: IAM-XX, S3-XX, VPC-XX, LOG-XX, ENC-XX, EC2-XX, AMI-XX, CNT-XX, BCK-XX, RDS-XX, AUR-XX, GLC-XX, SNS-XX, SQS-XX, CFN-XX, R53-XX, BDR-XX, AGT-XX, LMB-XX, EKS-XX, ECS-XX, SEC-XX, WAF-XX, ELC-XX, OSR-XX, DDB-XX, SFN-XX, APIGW-XX, ELB-XX, CLB-XX, EBS-XX, RS-XX/RSS-XX, EFS-XX, ACM-XX, SM-XX, COG-XX, AGW2-XX, SSM-XX, LT-XX, ASG-XX, CW-XX, IAMPE-XX.
Graph-fusion / capability: EXPOSURE-XX, EXTACCESS-XX, IDENTITY-XX, ATTACK-01/02, PATHS-XX, DSPM-XX, SECRET-XX, CIEM-XX, **AISPM-XX / AIPATH-01** (AI-SPM), THREAT-01/02 + **CDR-lite THREAT-ING** (hosted), **FORENSIC-00** (hosted), SEG-XX / FLOW-XX (micro-seg), KSPM-XX / KIEM-XX (K8s), FARGATE-XX, VULN-XX / WINVULN-XX / CWPP-XX / EOL-\* / WINEOL-\*.

### IAM Privilege-Escalation Engine (`IAMPRIVESC` section, `IAMPE-XX`)

Distinct from the per-resource checks: instead of inspecting one resource at a
time, it builds each principal's **effective permission set** and matches it
against known escalation primitives.

- **Module-level**: `IAM_PRIVESC_RULES` (declarative primitive table — each rule
  has `all_of`, a list of any-of action requirements), `IAM_PRIVESC_FULL_ADMIN`
  and `IAM_PRIVESC_ASSUMEROLE` sentinels, `evaluate_privesc(allow, deny)`
  (action-level), `evaluate_privesc_scoped(statements)` (resource-aware),
  `resource_scope()`, `_has_full_admin()`, `_resource_applies()`,
  `_action_allowed()` (fnmatch wildcard matching, Deny overrides Allow).
- **Collector**: `_get_iam_principals()` (cached) enumerates users + roles and
  merges attached managed + inline + group policies into a per-principal
  `statements` list (+ derived allow/deny); `_get_managed_policy_statements(arn)`
  (cached) resolves managed policy documents; `_policy_to_statements(doc)` parses
  URL-encoded-string or dict documents, Action/NotAction, Resource/NotResource,
  single/list statements; `_policy_to_action_sets()` derives action sets from it.
- **Resource-aware scoping** (`evaluate_privesc_scoped`): each finding is annotated
  `account-wide` vs `resource-scoped`; full admin requires `Action:*` on
  `Resource:*` (Action `*` scoped to one resource is not flagged as admin); an
  action only counts against resources of its own service, suppressing
  Action-`*`-on-foreign-resource false positives. Conditions, permission
  boundaries, and SCPs are still not evaluated, so findings remain paths to verify.
- **Primitives**: IAMPE-01 CreatePolicyVersion, -02 SetDefaultPolicyVersion,
  -03 Attach\*Policy, -04 Put\*Policy, -05 AddUserToGroup, -06 CreateAccessKey,
  -07 Create/UpdateLoginProfile, -08 UpdateAssumeRolePolicy, -10..14 PassRole+
  (EC2/Lambda/Glue/CloudFormation/SageMaker), -16 UpdateFunctionCode,
  -18 SSM SendCommand/StartSession, -19 full admin, -20 sts:AssumeRole on `*`
  (flagged only when unrestricted). **Graph-derived (v2.2.0)**: -21 transitive
  escalation chains (assume → … → escalate), -22 role assumable by any principal.

### Workflow Integration (CI/CD & AWS-native)

Findings can be emitted in machine formats and used to gate pipelines:

- **SARIF 2.1.0** (`--sarif FILE`): one rule per `check_id`, FAIL+WARN as results,
  severity → SARIF level (CRITICAL/HIGH→error, MEDIUM→warning, LOW→note),
  `security-severity` property for GitHub code-scanning severity, stable
  `partialFingerprints`. PASS/INFO are excluded.
- **ASFF** (`--asff FILE`): AWS Security Finding Format JSON list for
  `aws securityhub batch-import-findings --findings file://FILE` (cap 100/call).
  Maps severity → ASFF label, status → Compliance.Status, compliance map →
  RelatedRequirements, remediation_cmd → Remediation.Recommendation.
- **CI gating** (`--fail-on CRITICAL|HIGH|MEDIUM|LOW`): exit 1 only if a FAIL at
  or above the threshold exists; default exits 1 on any FAIL. Uses
  `SEVERITY_ORDER` + `fails_threshold()`.
- **Scan diff** (`--baseline prev.json`): prints NEW and RESOLVED findings vs a
  previously-saved JSON report; findings keyed by `(check_id, resource)`,
  FAIL/WARN only. Superseded by `--state` (DB-backed lifecycle) when both given.
- **Persistent state** (`--state cnapp.db`): SQLite finding lifecycle across scans —
  NEW/RESOLVED/REOPENED/MUTATED drift, MTTR, posture trend; `--sla-days N` reports
  findings open past the SLA. Prints a per-account drift summary.
- **Waivers** (`--suppress KEY --approver NAME [--reason T] [--expires 30d]`, needs
  `--state`): waive a finding out of `--fail-on` gating (stays open/tracked/scored);
  `--list-waivers` prints active/expired/revoked. A malformed `--expires` is rejected
  (exit 2), never a silent permanent waiver.

### CLI
```bash
python -m engine.aws_live_scanner [--region REGION] [--json FILE] [--html FILE] \
    [--sarif FILE] [--asff FILE] [--baseline FILE] [--fail-on SEVERITY] \
    [--output-dir DIR] [--sections SEC1,SEC2,...] \
    [--all-regions] [--compliance] [--graph FILE] \
    [--org | --accounts ID1,ID2] [--assume-role ROLE] [--external-id ID] \
    [--state FILE] [--suppress KEY --approver NAME [--reason T] [--expires WHEN]] \
    [--list-waivers] [--sla-days N] [--ciem] \
    [--side-scan [--side-scan-targets exposed|all|tagged] [--side-scan-tag K=V] \
                 [--side-scan-max N] [--no-side-scan-secrets] [--vuln-db FILE]] \
    [--backend URL] [--graph-neptune-csv DIR] [--graph-neptune-cypher FILE] \
    [--graph-neptune-load --neptune-s3-bucket B --neptune-iam-role ARN] \
    [--remediate [--remediate-out DIR] [--remediate-format md,json,issue,pr] \
                 [--remediate-min-severity SEV]] [--iac-dir DIR] \
    [-v] [--version]
# Note: --sections takes a single COMMA-separated value (e.g. --sections IAM,S3,IAMPRIVESC)
# --org/--accounts require --assume-role (a read-only role assumable in each target account)
# --suppress requires --approver and --state; --list-waivers requires --state
# --side-scan-targets tagged requires --side-scan-tag; --backend postgresql:// runs stateless (Phase 7)
```

## Tests

```bash
pip install -r requirements-dev.txt              # boto3 is required even offline; use a venv
python -m pytest tests/ -q -p no:randomly        # 12,500 tests (11 skip, 1 xfail), no AWS credentials needed

python tests/test_suite_ratchet.py --update      # after ADDING test functions: raise the floors
python tests/test_aws_golden_parity.py --update  # after an INTENDED AWS output change only
```

Two `--update` commands are part of the workflow, and both are deliberate acts:
- **The suite ratchet.** `test_suite_ratchet` fails when a test module has no floor, or when a floor has fallen
  behind the tests that now exist.
- **The golden harness.** `test_aws_golden_parity` fails when any AWS report byte changes. Never regenerate the
  goldens to make a refactor pass; a refactor that changes a golden has changed AWS behaviour.

Tests use `unittest.mock` to simulate boto3 responses. Whole-estate scans use `tests/_fake_aws.py`.
Coverage includes:
- Data structures, risk scoring, compliance/remediation maps
- _add() method auto-population of severity/compliance
- IAM, S3, Lambda, EKS, DynamoDB, ElastiCache check logic
- API Gateway, ELB, EBS, Redshift, EFS, ACM check logic
- SageMaker, Cognito, API Gateway v2 (HTTP APIs) check logic
- IAM privilege-escalation engine (action-level path evaluation, policy parsing)
- Workflow outputs: SARIF structure, ASFF fields, --fail-on gating, baseline diff
- IAM privesc resource scoping (account-wide vs resource-scoped, service filtering)
- JSON report with new fields
- **Phase 5**: effective-permissions eval-order truth table + SCP/boundary scenarios;
  state lifecycle (coverage-gated resolve, MUTATED, REOPENED, idempotency), waiver
  suppression + expiry re-gating, MTTR/trend; CIEM dormancy/right-sizing/down-rank;
  end-to-end ceiling edge-pruning; and a regression test per adversarial-verify defect
- **Phase 7**: remediation-plan prioritization (reuses minimal_cut, first-cover
  headline), fix-key selection + codegen determinism, code-to-cloud TF/CFN parse +
  tiered matcher with false-match regressions (empty-type, non-distinctive tag,
  brace-in-string bleed, `${…}` truncation), Neptune loader fail-closed terminal
  detection, and the remediation wiring + default-path invariant
- **Phase 6**: dpkg/rpm/apk version-comparison matrices + OSV affected-range matching;
  inventory parsers + rpm-header struct decode; secrets FP/FN + exfil-safety; EBS
  plan/delta-zeroing/checksum/sparse-reassembly/provenance-cleanup; Postgres dialect
  (URL parse, qmark→pyformat, upsert, row-shim); Neptune CSV/openCypher + round-trip;
  the ATTACK-02-from-agentless pillar; and a regression per adversarial-verify defect
- **Finding detail** (`test_finding_detail.py`): 100%-coverage of actionable checks,
  well-formed risk/impact/≥3-steps, unescaped (no HTML entities), the `finding_catalog`
  dedup/severity-rank/count/distinct builder, light-theme HTML + CLI fallback, and the
  content-accuracy regressions (invalid-CLI-token denylist, backup-before-notebook-delete,
  distinct-vs-finding-count)

## Conventions

- Both scanners are read-only -- `aws_live_scanner.py` uses only `describe`/`get`/`list` boto3 calls
- `aws_offline_scanner.py` is pure static analysis -- no AWS connectivity
- Non-AWS cloud SDKs live only in their provider's `providers/<prefix>*.py` modules (D15); no ambient credential chains
- AWS output changes only deliberately: the golden parity harness pins it byte-for-byte
- The primary branch is `main`
