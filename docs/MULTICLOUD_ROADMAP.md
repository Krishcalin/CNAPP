# MonitorCloud Multi-Cloud CNAPP — Plan of Action

**Scope:** extend MonitorCloud from an AWS-only CNAPP to AWS + Azure + GCP + Oracle Cloud (OCI) + Alibaba Cloud + Kubernetes (every managed distribution and self-managed), without losing AWS depth or the product's guarantees.

**Status:** proposal, 2026-10-31, revision 2. **Provider order ratified by the owner (decision #10).** Phase −1 implemented on branch `fix/phase-minus-1-defects`, awaiting review.
- **Source:** six parallel read-only design reviews of this repo and the owner's sibling scanners, covering core architecture, Azure, GCP, OCI + Alibaba, Kubernetes, and platform/GTM.
- **Revision 2:** incorporates an adversarial review of revision 1. Its 14 issues are all addressed: guard blind spots, two untestable phase gates, under-staffing, mis-scoped defects, and breadth gaps.
- **Verification:** every `file:line` in §1–§2 has been re-checked against the code.
- **Effort figures** are planning estimates (±30%), not commitments.

---

## 0. Summary

**Approach.** AWS stays as "provider zero" and is not ported.
- MonitorCloud's shared engines already treat IDs as opaque strings. That covers the graph, state, KRA/SLA/trend/risk score, copilot, VEX, SBOM diff and vuln DB.
- The AWS coupling sits in four places:
  - the 23,327-line `aws_live_scanner.py`;
  - the graph vocabulary, hard-coded in the SHA-pinned `aws_correlate.py`;
  - 12-digit account IDs in the hub, store and console;
  - check metadata that assumes the AWS CLI.
- A neutral core is built next to AWS. AWS switches onto each neutral piece only once a differential test proves byte-identical output.

**Order.**
1. Fix-first defects.
2. Foundation, including extending the repo's guards to new code.
3. **Azure**, with the cloud-independent Kubernetes core in parallel.
4. **GCP** plus cross-cloud attack paths.
5. **OCI**.
6. **Alibaba International**.

Azure China and Alibaba China ship only as an on-demand "China edition".

**Size.** About **312 engineer-weeks** (≈6 engineer-years), plus 10 ew optional.
- About **1,640 new cloud and K8s checks** on top of today's 591, plus IaC and API rule packs.
- **Five engineers is the minimum** team. At that size it takes about **19–20 months**, with Azure GA at about **month 8**.
- Four engineers take about 23–24 months; six take about 16.

**Differentiation.** Five-cloud coverage is table stakes: Wiz, Orca, Prisma, SentinelOne and Defender all have it. MonitorCloud can win on:
- **cross-cloud choke points proven from configuration**, e.g. one GitHub OIDC subject condition that cuts admin paths in three clouds;
- **never-false-clean** coverage accounting on every cloud;
- **self-hosted, zero-telemetry** deployment that runs in sovereign partitions SaaS tools can't reach;
- an **MSSP-grade tenancy model**.

---

## 1. Starting point

| Fact | Evidence |
|---|---|
| The scanner is 23,327 lines, with 157 `_check_*` methods and 210 `self._client(` sites | `engine/aws_live_scanner.py` |
| The graph build depends on section order. IAMPRIVESC replaces the graph, and four stash/replay buffers carry edges across that | `aws_live_scanner.py:16743-16834`, `:2960-2981` |
| Correlation is SHA-256 pinned and hard-codes AWS node kinds (`ECRImage`, `S3Bucket`, the crown and exploit kind sets). `enumerate_paths` takes a single admin node | `tests/test_correlate_frozen.py:30`, `engine/aws_correlate.py:36-57,185,196,337-350` |
| Four lockstep maps (`CHECK_SEVERITY`, `COMPLIANCE_MAP`, `REMEDIATION_MAP`, `FINDING_DETAIL`) share one identical 591-key set. A fifth, `aws_perm_ledger.REQUIREMENTS` (266 entries), is read by the D1/D4 tests. 587 remediations embed an `aws …` CLI command | `engine/` |
| `aws_checkdef.CheckDef` already exists, with 132 checks registered, and is used by `aws_cis_*` and `aws_extsvc2`. It rejects any remediation that lacks `"aws "` and validates permissions against AWS `READ_VERBS` | `engine/aws_checkdef.py:80,106` |
| The store requires `CHECK(length(account_id)=12)`. `SCHEMA_VERSION = 26`. Account health has five states (`unknown`, `validating`, `healthy`, `degraded`, `unauthorized`) | `store/aws_state.py:230,38,236` |
| The hub reaches the monolith through 7 lazy imports. 125 of 331 test files import it (139 mention it) | `hub/cnapp_service.py`, `hub/cnapp_worker.py:334` |
| About 60% of `aws_kube.py` is generic K8s (the RBAC evaluator, pod escape, PSA, NetworkPolicy). Most KSPM/KIEM orchestration lives in the monolith | `engine/aws_kube.py:107-300`; `aws_live_scanner.py:~9100-9450`, `~9810-9850` |
| **The repo's guards only see the current layout.** `LAYERS=("store","hub","engine")`, and `iter_modules` collects only `aws_`/`cnapp_`/`compliance_` modules. The D11 mutation ratchet exempts every `cnapp_*` module as "hub-local" and matches boto3 method names only. D4's probing ban matches boto3 attribute names | `tests/_layout.py:22,50`; `tests/test_decisions_d11_d13.py:130,164`; `tests/test_decisions.py:95-121` |

### Owner's sibling repos

All are owner-authored and MIT or Apache-2.0, so all are GPL-3.0-compatible. They supply check ideas, prose and fixtures, but almost no code. Each one has the defect MonitorCloud exists to prevent: `except Exception: data = {}`, which turns a failed read into "clean".

| Repo | Salvageable | Main defects |
|---|---|---|
| Azure-Security-Scanner (bash) | ~15%: guest/consent GUIDs, Activity-Log alert ops, Defender plan list, ~60 check seeds | Shells out to `az`; the NSG check ignores `sourceAddressPrefixes` and ASGs; failures print "none found" |
| GCP-CNAPP-Security-Scanner | 10–15%: ~27 check ideas, remediation text, `sample_data/` | Matches roles by substring; the firewall test ignores ranges, IPv6, priority and deny rules |
| OCP-CNAPP-Security-Scanner (**this is OCI, not OpenShift**) | ~35% of check content; `FILE_MAP` as the collection checklist | A rule with no `tcp-options` parses as ports 0–0, so "all ports open" is missed; the "CIS v3.1 95%" claim is unfounded |
| Kubernetes-KSPM | ~109 portable rules: pod spec, RBAC primitives, network, admission/Kyverno | Shells out to trivy and cosign, and cosign uses `--certificate-identity-regexp ".*"`, which accepts any signer; Slack/Teams webhooks; pre-v2 CIS citations |
| MultiCloud-Security-Audit-Tool | Its declarative rule format (as a long-tail authoring tier) and its facade/services split | One finding per rule (no per-resource identity), so drift, waivers and MTTR break; missing fields pass |
| SSPM-Oracle-SaaS-Cloud | Its Identity Domains SCIM client, which OCI CIS §1 can share | — |
| Secrets-Scanner | Seed for secrets-in-code (§6.6) | Not assessed in this review |

> **Check licence provenance before porting any MultiCloud-tool code.** Its `CLAUDE.md` calls it "ScoutSuite-inspired", and ScoutSuite is GPL-2.0, possibly GPL-2.0-only. If any code was copied rather than just the design, that code cannot go into GPL-3.0 MonitorCloud.

---

## 2. Fix first: defects in today's code (re-verified, ≈3 ew)

| # | Defect | Where | Impact and fix |
|---|---|---|---|
| 1 | Admission `DANGEROUS_CAPS` omits `"ALL"`, which the scanner's set includes | `engine/aws_admission.py:21-22` vs `aws_live_scanner.py:9606` | A pod with `capabilities.add: [ALL]` is **admitted**. Fix: share one capability set between admission and scanner |
| 2 | The webhook does not match `pods/ephemeralcontainers` | `deploy/admission/webhook-configuration.yaml:25` | `kubectl debug` bypasses admission. The evaluator already reads `ephemeralContainers`, so the fix is configuration only |
| 3 | The console sends `method: 'stackset'`, the schema allows only `single\|org\|manual`, and the API never validates the value | `OnboardWizard.tsx:66`, `store/aws_state.py:232`, `hub/cnapp_api.py:183` | Live org onboarding fails with an IntegrityError (a 500; it isn't a ValueError). Fix in the API (`Literal[...]`, mapping `stackset → org`), not by widening the CHECK: in SQLite that needs a table rebuild, which would collide with v27. Also clean up the ExternalId secret, which is written before the failing insert and left orphaned (`cnapp_service.py:465-472`) |
| 4 | The estate graph uses only the **first** `AdminCapability` | `hub/cnapp_service.py:1145`; per-account admin IDs at `aws_live_scanner.py:16586` | Multi-account estates lose admin terminals. Phase −1 fix: inside `aws_crossaccount.build_estate_graph`, alias each per-account admin node to one estate-wide terminal, which leaves the frozen correlator untouched. F8 generalises this to admin-terminal sets |
| 5 | The IRSA `CAN_ASSUME` edge is built from the SA annotation with `conditioned=False`. The role's OIDC trust and `:sub` are never checked | `aws_live_scanner.py:9296`, `:9821-9827` | Phantom edges when the role doesn't trust the cluster, and missed edges when a role trusts `system:serviceaccount:*` |
| 6 | KSPM-01..04 list reads turn a denied or failed LIST into `[]`, and inline code argues that `[]` is safe. EKS Pod Identity does `except Exception: pias = []`, and that feeds KIEM-04. No pagination; 8-second timeout | `aws_live_scanner.py:9188-9190,9197`, `:9156-9157`; `aws_kube.py:342` | KSPM and KIEM-04 look clean when they never looked. KIEM-01..03 already emit INFO on failure |
| 7 | MCP redaction recognises only ARNs, 12-digit IDs and IPv4 | `hub/cnapp_mcp.py:110-112` | Azure GUIDs, OCIDs, GCP project IDs and `acs:` ARNs would reach the model unredacted |
| 8 | The zero-telemetry tripwire confines network primitives to four files but does not confine cloud SDK imports | `tests/test_zero_telemetry.py` | Adding azure/google/oci/alibaba SDKs would widen egress with every test still green |

**Doc and test drift to fix in the same release:**
- `NETWORK.md:70` says "three files".
- D12's text says the allowlist "stays at three".
- `test_d12_the_egress_allowlist_is_exactly_three_files` asserts four.
- `docs/AI_CNAPP_ROADMAP.md:248` still says "no admission gate".

**Also reported, not re-verified:**
- The runtime join keys `KubePod` on `ns/name`, so an event can bind to the wrong cluster (`aws_edr.py:120-122`, `aws_cdr.py:236-247`).
- The sensor's IMDS rule is AWS-only.

**Gate:** all existing tests green plus the new regressions. AWS JSON output unchanged except for the intended fixes.

---

## 3. Principles carried into every cloud

1. **Never false-clean, times five.**
   - Every provider has a `preflight()` that states what it cannot read, a coverage ledger, and a `<SECTION>-00` finding for each blind spot.
   - A throttled, denied or truncated read is a **coverage gap, never a PASS**.
   - Missing licences (Entra P1/P2, Defender, SCC Premium) give NOT_ESTABLISHED.
   - A module that has no implementation for a cloud reports NOT_ESTABLISHED there, never nothing (§6.6).

2. **Read-only on targets, including data.** Control-plane reads go through the main scanner identity. **Content reads go through separate, opt-in identities**, mirroring the AWS sampler role (`aws_dspm_content.py:9-13`) and the two-key `CnappImageLayerPull` grant.

   | Provider | Main scanner may | Main scanner must never |
   |---|---|---|
   | AWS | `Describe*` / `Get*` / `List*` (SecurityAudit + ViewOnly) | data reads such as `s3:GetObject`, `secretsmanager:GetSecretValue`, decrypting `ssm:GetParameter`, `kms:Decrypt` |
   | Azure | `…/read` **Actions** | any **DataActions**; `listKeys/action`; `list*Credential/action` |
   | GCP | `.get`, `.list`, `.getIamPolicy` | `storage.objects.get`, `bigquery.tables.getData`, `secretmanager.versions.access` |
   | OCI | `inspect`, plus `read` with `OBJECT_READ` and `SECRET_BUNDLE_READ` excluded | `use`, `manage` |
   | Alibaba | `ReadOnlyAccess` minus an explicit Deny on data reads | `oss:GetObject`, `kms:GetSecretValue`, `kms:Decrypt`, `cs:DescribeClusterUserKubeconfig` |
   | Kubernetes | `get` / `list`, excluding Secrets | `nodes/proxy`; Secrets (opt-in only, documented as a grant that can read values) |

   - CI rejects any `*.ReadWrite*` permission in an Azure consent manifest.
   - Disk side-scan writes stay a two-key opt-in on every cloud.

3. **Keyless where the hub's location allows it** (matrix in §4.10).
   - A long-lived **shared secret** is DEGRADED: a client secret, a GCP SA key, or an Alibaba AccessKey.
   - An **asymmetric credential** whose private key never leaves the hub's secret store is acceptable: an Entra certificate, an OCI API key, or AWS IAM Roles Anywhere.
   - Every provider has a confused-deputy guard, playing the role the ExternalId plays for AWS today.

4. **Zero telemetry stays enforced by tests.** That means:
   - an endpoint registry per provider and per sovereign environment, from which `NETWORK.md` is generated;
   - SDK-import confinement;
   - a CI egress replay that logs every DNS lookup.

5. **Refuse rather than guess.** Ambiguous ownership, unknown CEL/ABAC conditions, unreadable policy layers and unknown resource types give CONDITIONED or UNKNOWN, never DROP or PASS.

6. **The cloud-side trust is the source of truth.** Annotations and labels are hints. A workload-identity edge exists only when the cloud trust matches (fix #5, generalised).

---

## 4. Target architecture

### 4.1 Layout, dependency rule, guards

```
store/      + v27 cloud_connections/scopes/scope_closure/workspace_scopes, v30 graph rows
engine/     AWS provider-zero (unchanged) + neutral core:
            cnapp_ref, cnapp_kinds, cnapp_scope, cnapp_provider, cnapp_finding,
            cnapp_access, cnapp_exposure, cnapp_correlate, cnapp_crosstarget,
            cnapp_graphstore, k8s_core, k8s_source, k8s_graph
            (aws_checkdef is generalised in place — §4.7)
providers/  NEW, flat, prefix-unique: aws_plugin, azure_*, gcp_*, oracle_*, ali_*, k8s_distro_*
hub/        dispatches on connection.provider
```

**Dependency rule:** `hub → providers → engine → store`.
- The engine never imports a provider.
- Providers never import each other.
- Only `aws_plugin` wraps `AWSLiveScanner`.

**Naming:**
- **"No rename" is kept and extended.** The prefix is the provider: `azure_`, `gcp_`, `oracle_`, `ali_`, `k8s_`.
- `cnapp_` means neutral. Neutral modules that keep a historical `aws_` name (for example `aws_graph`, `aws_checkdef`) are listed in `ARCHITECTURE.md`.
- The prefix is `oracle_`, not `oci_`, because "OCI" already means Open Container Initiative in `aws_registry_oci.py`.

**Guard extension (part of F5; must land before the first provider module):**
- Add `providers` to `_layout.LAYERS`.
- Add `azure_|gcp_|oracle_|ali_|k8s_` to the `iter_modules` prefixes.
- Narrow the D11 `cnapp_` "hub-local" exemption to modules under `hub/`.
- Freeze a per-transport table of the allowed HTTP methods and path patterns, so a REST `POST …/snapshots` cannot slip through.
- Extend D4's `_PROBING_CALLS` to REST inference paths: Azure OpenAI `/chat/completions`, Vertex `:predict` and `:generateContent`, PAI-EAS, OCI Generative AI. **Done 2026-11-29** (`tests/test_decisions.py::test_d4_no_transport_builds_an_inference_path`).

Without this, every guard passes over the new code without inspecting it.

### 4.2 Provider plugin contract (`cnapp_provider`)

```python
class Provider(Protocol):
    name: str                                     # aws|azure|gcp|oracle|alibaba|kubernetes
    ids: IdScheme                                 # recognise/normalise native ids
    def discover(cred, root) -> ScopeTree
    def preflight(cred, target) -> Coverage       # what we cannot read, stated up front
    def collect(cred, target, plan) -> Snapshot   # raw responses + denial/throttle ledger
    def normalize(snap) -> Inventory              # ResourceRecord(id, kind, scope, location, tags, attrs)
    checks: tuple[CheckDef, ...]                  # pure evaluate(inventory) -> FAIL|PASS|NOT_EVALUATED
    def project(inv, access, exposure) -> SecurityGraph
    access: AccessEvaluator; exposure: ExposureOracle
    sidescan: SideScanAcquirer | None             # disk/image/function bytes -> shared sidescan core
    signals: tuple[SignalNormalizer, ...]         # Defender/SCC/Cloud Guard/SAS -> THREAT_ON/HAS_VULN
    manifest: PermissionManifest                  # read-only grant, checked against the call surface
```

**Hub-side hooks:**
- `open_session`.
- `assert_identity`: a wrong-target hard stop.
- `classify_error`: defaults to *transient*, so only a real refusal marks a connection denied.
- `canaries` and `onboarding_kit`. `cnapp_onboarding` is CloudFormation-only today (`cnapp_onboarding.py:58-80`), so every provider needs its own kit, even where the ExternalId mechanism itself carries over.

**Why separate collect from project:**
- It removes the replace-and-replay pattern for new providers.
- Recorded Snapshots can be replayed offline, which gives every provider credential-free golden tests.

### 4.3 Identifiers

| Provider | Node ID (the native ID, verbatim) | Normalisation |
|---|---|---|
| AWS | ARN, plus today's pseudo-IDs | unchanged |
| Azure | ARM ID, **lower-cased** (original kept in `display_id`). Entra objects: `entra:<tid>:<objectId>` | Key built-in role definitions by GUID. Keep `vmId`/`resourceGuid` as an incarnation key, so drift and MTTR stay correct across delete-and-recreate |
| GCP | CAI full resource name, `//svc.googleapis.com/...` | Use the immutable **project number**, with an id↔number alias table. Key service accounts on `uniqueId` |
| OCI | OCID | — |
| Alibaba | `acs:<svc>:<region>:<uid>:<type>/<id>` | Build deterministically from bare IDs. Store RAM `Arn` values exactly as returned |
| Kubernetes | `k8s:{cluster_uid}:{ns\|_}:{Kind}:{name}`, where `cluster_uid` is the `kube-system` Namespace UID | Keep the cloud ID as a `cloud_id` prop. Legacy EKS-ARN IDs map across with `ALIAS_OF` |
| Shared | `internet` and CVE IDs. New pseudo-IDs use `ow:<provider>:<scope>:<name>` | — |

- **Deriving the provider:** `provider_of(id)` reads the ID's prefix. No provider column is stored, so AWS output is unchanged.
- **Scope IDs:**
  - AWS keeps the bare 12-digit ID and keeps `/accounts/{id}`.
  - Other providers use `azure.sub.<guid>`, `gcp.project.<number>`, `oracle.tenancy.<ocid>`, `ali.account.<uid>` and `k8s.cluster.<uid>`, served under `/connections` and `/scopes`.
  - The state store's `account TEXT` column is opaque outside the registry, so it holds any scope ID unchanged.

### 4.4 Graph schema

- **Node kinds:** concrete kinds stay provider-specific (`AzureStorageAccount`, `GcsBucket`, …) so they can be labelled.
- **Classes:** `cnapp_kinds` maps each kind to a class (Identity / Role / Capability / Compute / Function / Pod / Image / NIC / Front / DataStore / Secret / Key / Vulnerability / Detection).
- **Flags:** each kind also carries `exploit_capable`, `public_crown_capable` and `choke_eligible`.
  - Correlation derives its kind sets from these flags.
  - For AWS, the derived sets must equal today's constants exactly.
- **Shared path edges:**
  - `EXPOSED_TO`, `TARGETS`, `ATTACHED_TO`.
  - `HAS_ROLE`: workload → identity, on every cloud.
  - `CAN_ASSUME`: carries a `federation` prop, which covers impersonation, FIC, WIF, RRSA and endorse/admit.
  - `CAN_PRIVESC_TO`, `CAN_READ_DATA`, `HAS_VULN`, `RUNS_IMAGE`, `THREAT_ON`, `DATA_FLOWS_TO`, `OBSERVED_FLOW`.
- **Provider-declared traversable kinds:**
  - Azure: `MEMBER_OF`, `CAN_ACTIVATE` (PIM), `CAN_ADD_CREDENTIAL`, `CAN_RUN_ON`, `CAN_ELEVATE`.
  - OCI: `MATCHES` (dynamic group), `ADMITTED_FROM`.
  - Kubernetes: Workload → Node.
- **Admin capability:** one node per scope. `cnapp_correlate` takes a **set** of admin terminals.

### 4.5 Effective permissions (`cnapp_access`)

`AccessQuery(principal, capability, native_actions, resource, scope_path)` returns `AccessVerdict(KEEP|CONDITIONED|DROP, reason, layers_evaluated, layers_unreadable)`.

The `aws_effperm` invariants become a contract for every evaluator, checked by one conformance kit:
- only a *provable unconditional* denial DROPs;
- an unreadable layer never DROPs;
- explicit deny wins.

| Cloud | Evaluation chain | Size |
|---|---|---|
| AWS | identity ∩ boundary ∩ SCP (∩ RCP). Exists today | — |
| Azure | RBAC inherited `/` → management group → subscription → RG → resource:<br>• Actions minus NotActions, and DataActions minus NotDataActions<br>• deny assignments (`excludePrincipals`, `doNotApplyToChildScopes`)<br>• ABAC conditions → CONDITIONED<br>• PIM-eligible → `CAN_ACTIVATE`<br>• Entra roles, including admin units, role-assignable groups and PIM for Groups<br>• Graph app roles; app/SP ownership; `elevateAccess` | XL |
| GCP | Allow bindings inherited org → folder → project → resource:<br>• group expansion<br>• CEL conditions → CONDITIONED<br>• deny policies (FQDN permissions, tag-only conditions)<br>• principal access boundary<br>• VM access scopes downgrade an edge, never drop it<br>• ~30-pivot escalation catalog (`actAs` + create, `getAccessToken`, `signJwt`, `keys.create`, `setIamPolicy`, `setMetadata`, DWD) | XL |
| OCI | A policy-statement parser:<br>• verb → permission tables, shipped as versioned data<br>• compartment inheritance<br>• `where` clauses<br>• deny policies (opt-in, permanent, default admins exempt, a child can deny a parent's grant)<br>• endorse/admit<br>• dynamic-group matching rules<br>No SCP or boundary analog | XL |
| Alibaba | RAM is IAM-like, so reuse `aws_effperm` logic with an `acs:` matcher:<br>• Resource Directory control policies are the SCP-level analog (the management account is exempt)<br>• session, resource-group-scoped and OSS/KMS resource policies<br>No boundary analog | M |

### 4.6 Scope tree

`Scope(provider, kind, native_id, parent)` plus a closure table. Region and location are attributes, not levels.

| Provider | Hierarchy (the scanned and billed unit is bold) |
|---|---|
| AWS | org → OU* → **account** |
| Azure | tenant → management group* → **subscription** → resource group |
| GCP | org → folder* → **project** |
| OCI | **tenancy** → compartment* |
| Alibaba | Resource Directory → folder* → **account** → resource group |
| Kubernetes | **cluster** → namespace |

- **Policy ceilings** become ancestry walks, generalising `scp_levels`.
- **Workspaces** bind to scope subtrees, so MSSP isolation can sit at management-group or folder level.
- **No stitching across workspaces, ever.**

### 4.7 Check registry: generalise `aws_checkdef`

Don't add a second abstraction. Generalise the existing `CheckDef`, which has 132 checks registered today:
- **Fields:** `provider`, `service`, `section`, `resource_kinds`, `severity`, `compliance`.
- **Mandatory `permissions`**, validated against that provider's read grammar (§3.2).
- **`detail{risk, impact, steps}`**, the `FINDING_DETAIL` equivalent. It is required for every check.
- **`remediation{cli, terraform, console}`**, with a runnable-command validator per provider: `aws`, `az`, `gcloud`, `oci`, `aliyun`, `kubectl`.
- **`aliases`**, and `determinable ∈ {api, node, manual}`.

The legacy maps, including `aws_perm_ledger.REQUIREMENTS`, are generated from the registry, so the AWS maps stay dict-equal.

**Conventions:**
- New check IDs carry a provider prefix (`AZ-`, `GCP-`, `OCI-`, `ALI-`, `K8S-`). AWS IDs stay bare.
- Sections declare their dependencies (`SectionDef(name, location_scoped, after=[...])`) instead of relying on comment order.
- A **declarative rule tier**, using the MultiCloud tool's path-and-operator format, compiles into `CheckDef` with three-state results. A missing field gives NOT_EVALUATED.

### 4.8 Storage, scale, concurrency

**Expected size.** A large estate (≈1.5k accounts, 600 subscriptions, 1.2k projects, 400 clusters) is about 10⁶–10⁷ nodes and 10⁷–10⁸ edges.

**What breaks first.** Today the hub unions every stored `graph_full` blob on each request (`cnapp_service.py:1131-1144`). That won't survive even one large Entra tenant. *(Addressed by Platform slice 1: graph rows, a materialised estate per workspace, and the search run per connected component; see Phase 1.)*

**Shrink the graph before choosing a store:**
- Keep per-CVE edges as table rows, and put a max-exploitability summary on each node.
- Resolve groups into effective `principal → role-on-scope` edges.
- Enumerate paths per connected component, joined through a small cross-target edge table.

**Store:**
- Postgres is the system of record (partitioned rows, JSONB properties, background materialisation of paths and choke points).
- Neptune is an export sink only, because it can't ship self-hosted on Azure or GCP.
- Apache AGE and Neo4j are optional sinks. Avoid Kùzu, which was archived in October 2025.

**Concurrency:**
- On Postgres: a `SKIP LOCKED` job queue with N workers across targets. New providers run a bounded pool over (service × location) within a target.
- **SQLite is defined as single-worker mode.** `SKIP LOCKED` is Postgres-only, and today's worker is single-threaded (`cnapp_worker.py:263`).
- AWS stays serial within an account, because of the section-order dependency, and parallel across accounts.

**Rate limits:**
- Token buckets keyed on (provider, principal, target, location, API family), honouring `Retry-After`.
- Prefer the bulk inventory APIs: Azure Resource Graph, GCP Cloud Asset Inventory, OCI Search, Alibaba Resource Center.

### 4.9 Transport: the official SDKs, confined per provider (decision #1, D15)

**The owner chose the official SDKs** (2026-10-31): the Azure SDK for Python, the Google Cloud client libraries, the OCI Python SDK and the Alibaba Cloud SDK. They track API, signing and sovereign-endpoint changes that a hand-written REST layer would have to chase. This supersedes revision 2's recommendation of one allowlisted REST file. The trade-offs that recommendation weighed (an egress surface the import check can't see, SDK background calls, a larger wheelhouse) are now fenced by rule instead. The rules are recorded as **D15** in `docs/DECISIONS.md`:

1. **Confinement (enforced).** A provider's SDK may be imported only by `providers/<prefix>*.py` for that provider. It never appears in `engine/`, `hub/` or `store/`, so the scan core stays pure and offline-testable. `test_cloud_sdk_imports_are_confined` enforces this and `test_cloud_sdk_map_is_pinned` freezes the map.
2. **Explicit credentials only (enforced).** `DefaultAzureCredential`, `google.auth.default` and the other ambient chains are banned everywhere (`test_no_ambient_cloud_credentials`).
3. **One client factory per provider (F11).** The factory pins sovereign endpoints and switches off what can be switched off (for example azure-identity's `disable_instance_discovery`). It also applies the rate limiter and the egress proxy.
4. **Read-only call surface (F5).** The D4 and D11 ratchets extend to SDK method names in `providers/`.
5. **Pinned with hashes and wheelhoused** when each provider lands.
6. **Proven by the F15 DNS egress replay.** It catches background calls that reading the code can't rule out.

**Consequences:**
- **Socket allowlist:** `EGRESS_ALLOWLIST` stays at four files; SDK egress is fenced by rules 1–6 instead.
- **`cryptography`:** arrives as an SDK dependency (azure-identity/msal, oci), so §4.9's "admit `cryptography` for OCI only" no longer applies.
- **GCP:** uses `google-auth` with an explicit AWS external-account credential. The two-call REST exchange is no longer needed, and Artifact Registry auth comes from the same credential.
- **Kubernetes:** keeps the existing GET-only, CA-pinned transport in `aws_kube.py`. The `kubernetes` client stays refused, because it loads kubeconfigs and runs exec plugins.

### 4.10 Credentials by hub location

| Hub runs in | → AWS | → Azure | → GCP | → OCI | → Alibaba |
|---|---|---|---|---|---|
| **AWS** | role + ExternalId (today) | FIC trusting the hub role via IAM outbound federation (`GetWebIdentityToken`) | WIF pool with an AWS provider pinned to `ow-<nonce>` session | API-key service user; AWS-JWT federation is *to verify* | `AssumeRoleWithOIDC` from the hub's federated token (*verify*); otherwise AccessKey (DEGRADED) |
| **Azure** | `AssumeRoleWithWebIdentity` with a managed-identity token (`aud`/`sub` pinned) | managed identity | WIF OIDC provider trusting Entra | API key | `AssumeRoleWithOIDC` (Entra issuer) |
| **GCP** | `AssumeRoleWithWebIdentity` with a Google ID token | FIC trusting `accounts.google.com` | attached service account | API key | `AssumeRoleWithOIDC` (Google issuer) |
| **OCI** | IAM Roles Anywhere (X.509) | certificate | WIF with uploaded `jwksJson` from a hub-owned issuer | instance principal / endorse-admit | AccessKey (DEGRADED) |
| **On-prem / sovereign / air-gapped** | **IAM Roles Anywhere** (X.509) | **certificate** credential | WIF with uploaded **`jwksJson`** from a hub-owned issuer | API key | AccessKey (DEGRADED) unless a hub-owned OIDC issuer is reachable |

---

## 5. Phased roadmap (team of 5; ≈17 effective ew per month)

Each phase ends at an exit gate, and the phase isn't done until the gate passes. Check counts are cumulative per provider.

### Phase −1 · Fix first (≈3 ew, month 0)

**Scope:** §2 defects 1–8, plus the doc/test drift. Every fix comes with a regression test.

**Gate:** see §2.

**Status:** implemented on branch `fix/phase-minus-1-defects`. Regressions are in `tests/test_phase_minus1_defects.py`: 38 tests, 36 of which fail against the pre-fix code. SDK-import confinement is in `tests/test_zero_telemetry.py`.

Carried forward to K8s P0, because pagination would break every recorded fixture keyed on exact paths (both done in Kubernetes slice 1):
- paginated K8s LISTs;
- the 8-second transport timeout (`aws_kube.py:342`). A timeout now reports "not evaluated", but large clusters still need paging.

### Phase 0 · Foundation (≈48 ew, months 0–3)

| # | Work package | ew | Ratchet that proves it |
|---|---|---|---|
| F1 | **Golden AWS parity harness.** Mock-boto3 estates. Byte-pin `save_json`, HTML, SARIF, ASFF, `graph.json`, `serialize_scanner`, the hub API and state dumps | 2 | `test_aws_golden_parity` |
| F2 | **D-entries and egress registry.** D-entries for decisions #1 (transport) and #16 (no active probing). SDK-import confinement. An endpoint registry per provider and environment, with `NETWORK.md` generated from it (`--check` mode). Fix the D12 test name and text | 2 | `test_zero_telemetry` extended; drift check |
| F3 | **Neutral IDs and vocabulary.** `cnapp_ref`, `cnapp_kinds` and the edge vocabulary | 2 | `provider_of` covers every golden ID unambiguously; derived kind sets equal the `aws_correlate` constants |
| F4 | **Schema v27.** `cloud_connections`, `scopes`, `scope_closure`, `workspace_scopes`. **`accounts` stays the AWS table**, because the registry writes to it with `ON CONFLICT DO UPDATE` and plain `UPDATE` (`cnapp_registry.py:163-316`). AWS rows are mirrored into `scopes` | 4 | SQLite↔Postgres DDL parity; v26→v27 fixture migration; `accounts` bytes unchanged |
| F5 | **Plugin contract.** The `providers/` layer and `aws_plugin`. A provider-neutral worker, validator and health model (reason codes under the five existing states). **The guard extension from §4.1** | 5 | Golden parity via the plugin; `test_layering`; `test_unreached_modules`; a deliberately mutating stub provider **fails** D11 and D4 |
| F6 | **Generalise `aws_checkdef`** (§4.7): provider-keyed validators, mandatory permissions and detail, the declarative tier, maps generated from the registry | 3 | AWS maps (the five lockstep maps) dict-equal; `test_check_id_namespace` |
| F7 | **Canonical finding and serializer.** New fields appear only on v2 routes and non-AWS payloads | 2 | `serialize_scanner` byte-identical |
| F8 | **`cnapp_correlate`.** A copy of the frozen engine with its vocabulary passed in and a set of admin terminals | 3 | Differential test against the frozen `aws_correlate` on golden and randomised graphs |
| F9 | **`cnapp_access` and its conformance kit** | 2 | `test_access_conformance` |
| F10 | **`cnapp_exposure` gate contract.** A shared format for false-positive/false-negative catalogues; AWS's 14 cases are the reference | 2 | Catalogue tests |
| F11 | **Client factories and scheduling.** One SDK client factory per provider (§4.9: sovereign endpoints, explicit credentials, SDK discovery and telemetry off), the scheduler and rate limiter, and the Postgres `SKIP LOCKED` queue | 5 | Injected-clock tests; a throttled call becomes a coverage gap, never a PASS; no SDK client is built outside its factory |
| F12 | **Signal and side-scan contracts.** A native-signal normaliser contract. A side-scan acquisition contract with guaranteed cleanup, where a partial read fails closed | 4 | Conformance tests |
| F13 | **Secrets and tokens.** Secret backends (Azure Key Vault, GCP Secret Manager, OCI Vault, HashiCorp Vault) and a hub-identity token broker | 4 | Secret-ref-only; no raw credential appears in errors or logs |
| F14 | **API v2** (`/connections`, `/scopes`, provider filter) with tenant-isolation tests | 3 | A cross-tenant request returns 404 on every new route |
| F15 | **Test infrastructure:** <br>• snapshot recorder at the client-factory seam<br>• per-plugin conformance suite: read-only calls, denied → NOT_EVALUATED, full pagination<br>• synthetic multi-cloud estate generator with planted paths<br>• DNS-logging egress replay<br>• `validate_live --provider` | 5 | Every planted path is found and nothing unplanted; the choke-point cut is checked against brute force |

**Gate:**
- AWS output is byte-identical and every existing test is green.
- A stub provider passes the conformance suite.
- A mutating stub provider is caught by D11 and D4.

**Progress: slice 1** (merged to `main`):
- **F1 (done):** `tests/test_aws_golden_parity.py` scans two scripted estates through a botocore-model-backed fake session (`tests/_fake_aws.py`, `tests/_golden_estate.py`) with the clock frozen.
  - It pins six outputs per estate byte-for-byte: the JSON, SARIF, ASFF and HTML reports, `graph.json`, and the hub's `serialize_scanner` projection. The goldens are under `tests/golden/`; newlines are normalised.
  - The `exposed` estate reaches ATTACK-01, CHOKEPOINT-01 and a ranked attack path.
  - Still to pin: hub API responses and state-store dumps (with F4).
- **F2 (part):** D15 is recorded; SDK confinement and the ban on ambient credentials are enforced. Still to come: the endpoint registry and the generated `NETWORK.md`, which land with the first provider's endpoints.
- **F5 (part):** the D11 hub-local exemption is now scoped to `hub/`.

**Progress: slice 2** (branch `feat/foundation-slice-2`):
- **F3, IDs (done):** `engine/cnapp_ref.py`.
  - `provider_of(node_id)` matches every other cloud's id format explicitly. It attributes the AWS scanner's many ad-hoc id shapes to AWS, and treats `internet` and cloud-neutral advisories as shared. The ratchet: it is total over every golden graph id.
  - Scope uids: the bare 12-digit id for AWS, and `azure.sub.…`, `gcp.project.…`, `oracle.tenancy.…`, `ali.account.…` and `k8s.cluster.…` for the others, with a parse/build round trip.
- **F3, kinds:** moved to the F8 slice. `cnapp_kinds` has no honest caller until `cnapp_correlate` exists, and `test_unreached_modules` rightly refuses a module that nothing uses.
- **F5, contract (done):** `engine/cnapp_provider.py` defines `ScanRequest`, `Provider` and `ProviderRegistry`.
  - The registry dispatches on the scope uid and **refuses a scope with no plugin**, rather than scanning it as AWS, which would report an empty, clean account.
  - The contract is deliberately one operation, `scan`. The staged pipeline (collect / normalize / checks / project …) arrives with Azure, so a real implementation shapes it.
- **F5, the AWS plugin (done):** `providers/aws_plugin.py` runs `AWSLiveScanner` unchanged. The hub's `default_scan_runner` dispatches through the registry, and the worker sets the job's account as the scope. The ratchet: scanning through the plugin, and through the hub runner, reproduces the golden hub projection byte-for-byte.
- **F5, the `providers/` layer (done):**
  - It is part of every guard: `_layout.LAYERS`, `test_layering` (hub → providers → engine → store, and no provider importing another), `test_unreached_modules`, and both Dockerfiles.
  - D11 and D4 gain the SDK verbs (`begin_*`, `insert`, `patch`, … and `generate_content`, `predict`, `chat.completions.create`, …), applied to `providers/` only.
  - A deliberately bad probe module was caught by layering, unreached and D11. D15 confinement correctly allowed it, because an `azure_` module is where the Azure SDK belongs.
- **Fixed alongside:** the local stack's first-boot crash. The app and the worker migrated one fresh Postgres database at the same time and collided on `CREATE INDEX IF NOT EXISTS`. `PostgresBackend.migrate` now holds a session-level advisory lock. Three fresh boots in a row ran clean.

**Progress: slice 3** (branch `feat/foundation-slice-3`):
- **F4, schema v27 (done).** `cloud_connections`, `scopes`, `scope_closure` and `workspace_scopes`, in both dialects.
  - **One deliberate change from the plan above:** AWS accounts are **not** mirrored into `scopes`. They stay in `accounts` and are projected as scopes at read time (`PlatformService.list_scopes`), so there is one source of truth and the account lifecycle code is untouched. The schema CHECKs refuse `aws` in the new tables.
  - **Store:** `hub/cnapp_scopes.ScopeStore` validates on write: provider, sovereign environment, auth method, and root scope kind (the uid is built by `cnapp_ref`).
    - The credential is a secret REF only: required for stored-credential methods, and refused for keyless ones.
    - A `trust_binding` key that names a secret is refused.
    - Shared secrets are accepted with a DEGRADED warning.
    - The closure gives subtree inheritance of the workspace binding.
  - **API:** `POST/GET /connections` (admin to write) and `GET /scopes`, `/scopes/{uid}`, `/scopes/{uid}/findings` (auditor). Another workspace's scope is a 404.
  - **Verification:**
    - A v26 database gains the tables and keeps its accounts.
    - A new general ratchet checks that every Postgres `REFERENCES` points at an earlier table. That caught the first draft of v27, which SQLite tests can't see.
    - Verified on the real Postgres in the local stack: fresh migration to 27, and the store's writes and closure.
- **F6, `aws_checkdef` for every cloud (done).** `CheckDef` and `Perm` take a `provider`.
  - **Id prefixes:** `AZ-`, `GCP-`, `OCI-`, `ALI-` and `K8S-`. AWS may not borrow them.
  - **Remediation:** must use the provider's own CLI.
  - **Permissions:** checked against a per-provider read grammar that refuses data-plane reads, such as `listKeys/action`, `storage.objects.get`, `bigquery.tables.getData`, OCI `read objects`, `oss:GetObject` and K8s `list secrets`.
  - **Non-AWS checks** must declare their permissions.
  - **Projections and merges default to AWS**, so the AWS maps are unchanged and no other cloud's check can reach an AWS report.
  - **Deferred:** the declarative rule tier waits for Azure's CIS checks to give it a consumer.
- **F7, the neutral finding (done).** `engine/cnapp_finding.py`.
  - `v1_row` defines the legacy row once, and `serialize_scanner` now uses it; the goldens are unchanged.
  - `Finding.v2()` adds `provider`, `scope_uid` and `location`, and is served only by `/scopes/{uid}/findings`. That route returns `scanned: false` for a scope never scanned, so it can't read as clean.

**Progress: slice 4** (branch `feat/foundation-slice-4`). These are the three verdicts every cloud shares. Each is now made once, by a neutral engine, and each provider only maps its own inputs onto it.

- **F8, `cnapp_correlate` + `cnapp_kinds` (done).**
  - `cnapp_kinds` states the graph vocabulary as data. Each node kind carries `public_crown_capable`, `object_store`, `exploit_capable`, `image`, `choke_eligible` and a remediation hint, and each edge kind carries a role.
  - `cnapp_correlate` copies the frozen engine's search and choke-point logic with the vocabulary passed in and a **set** of admin terminals. Scoring, the dataclasses, the weights and `rank` are imported from `aws_correlate`, so the two can't drift on what a path is worth.
  - **Where it's used:** the hub's estate view now makes one search over every account's admin terminal, replacing the Phase −1 loop. Per-account AWS scans keep the frozen `aws_correlate`.
  - **Ratchets:**
    - the AWS vocabulary equals the frozen constants;
    - one admin terminal gives identical results to `aws_correlate` on 120 random graphs (49 of them with paths) and on the golden graphs;
    - a set of terminals equals one frozen call per terminal on 60 multi-account graphs, including 339 paths to a non-first admin;
    - a public GCS bucket scores as a public crown under a GCP vocabulary, where the frozen engine records nothing.
- **F9, `cnapp_access` + its conformance kit (done).** `decide(layers)` turns a chain of GRANT / CEILING / SUBTRACTIVE layers into KEEP / CONDITIONED / DROP.
  - **The invariants:** only a provable unconditional denial drops; an unreadable layer never drops; a condition downgrades; deny wins.
  - **The kit:** `INVARIANT_CASES` is the shared conformance kit. Each provider adds a kit for its mapping (native policy → layer outcome), because that mapping is where a cloud-specific bug would live.
  - **AWS:** `aws_effperm.pivot_effective` and `drop_reason` are now `pivot_layers` + `decide`. They match the pre-F9 code on 400 random chains, which reach every verdict and every drop reason, and the 32-case truth table still holds.
- **F10, `cnapp_exposure` (done).** `evaluate(gates)` decides exposure.
  - **The rules:** reachable only if every gate is OPEN; UNKNOWN fails closed but is listed in `undetermined` (no false positive, no silent negative); ports narrow gate by gate, each opened range on its own.
  - **The catalogue:** `ExposureCase` is the shared false-positive/false-negative catalogue format, with a 12-case neutral catalogue.
  - **AWS:** `aws_exposure.compute_exposure` is now `exposure_gates` + `evaluate`. It stops at the first closed gate, so private ENIs cost nothing extra.
  - **Ratchet:** it matches the pre-F10 algorithm on 1,500 random networks. The first generator left only 5 of 600 exposed, so the non-vacuity check caught a nearly empty comparison; the generator is now biased towards open networks.

**Progress: slice 5** (branch `feat/foundation-slice-5`). The owner chose to build only the parts of F11–F13 that have a caller today. The rest waits for the first provider that needs it, and is listed under Phase 1.

- **F11, the job queue and the endpoint registry (done).**
  - **Atomic claiming.** The worker used to list the queued jobs and then run each one. A second worker, or a cron tick that overlapped the previous drain, therefore scanned the same account twice. `AccountRegistry.claim_next_job` now takes one job atomically: a single `UPDATE … FOR UPDATE SKIP LOCKED … RETURNING` on Postgres, and a compare-and-set on SQLite. A hub scales its scanning by adding worker processes.
  - **Proven on real Postgres:** 8 claimers, each with its own pool, took 40 jobs, and each job was claimed exactly once. Setting `CNAPP_TEST_POSTGRES_URL` runs this against the local stack. A copy of the old drain, kept in the tests, still scans twice when two drains overlap, so the test isn't vacuous.
  - **Fixed on the way:** each finished job's done/error record was nulling its `started_at`, so the newest-first job list and every job duration were wrong. A terminal record now keeps the start time.
  - **`engine/cnapp_endpoints.py`:** the token, inventory and directory hosts for every provider and sovereign environment, read from each provider's official SDK. `cnapp_scopes` takes its environments from it, and NETWORK.md's multi-cloud section is generated from it (`scripts/gen_network_endpoints.py --check`).
  - **Ratchets:** environments in different partitions share no host. Alibaba's China site is the one declared exception, and its host set must be identical to the international site's. The values must also agree with each SDK's own tables; those tests skip until Phase 1 makes the SDKs dependencies.
- **F12, the detection contract (done).** `engine/cnapp_signals.Detection`. `aws_cdr.NormalizedDetection` is now this class under its old name, so every AWS normaliser already builds it.
  - The constructor refuses model conversation content in `evidence`. That covers the pass-through and re-projection paths a static check can't see into.
  - `SOURCES` registers every source a normaliser writes. A static test closes it in both directions, and each source that isn't a literal is a named pass-through.
  - **Found on the way:** `test_zero_telemetry` F1 and F2 (no prompt content is read; evidence is written out field by field) had checked nothing since the engine/hub/store split, because they looked for the ingest modules at the repo root. They now read the six named modules plus every module that builds a detection, and a non-vacuity test pins that. F2 also learned the safe shapes it previously flagged or couldn't see: a local dict extended only under constant keys, a keyword-only pass-through, and a wrapper called as an attribute. The poisoned fixture still fails both ways. A dead parameter in `aws_ueba` that could have splatted an unlisted dict into evidence was removed.
- **F13, the secret-scheme contract (done).** `cnapp_secrets.BACKEND_SCHEMES` maps each backend to the reference schemes it resolves. `ScopeStore` now requires the deployment's resolvable schemes, so a connection can't store a `credential_ref` this hub could never read. That rules out an `ssm://` ref (no code resolves one) and any ref on a hub with no backend configured. Keyless methods are unaffected, and no refusal echoes the ref.
- **Deferred to Phase 1**, each to the first provider that needs it:
  - the SDK client factories and the per-provider rate limiter (F11);
  - the side-scan acquisition contract (F12). `aws_sidescan_ebs.run_snapshot_sidescan` has no production caller yet, so a contract would have no consumer;
  - the Azure Key Vault, GCP Secret Manager, OCI Vault and HashiCorp Vault backends, and the hub-identity token broker (F13).
- **Follow-up, resolved in Azure slice 2:** a worker that died mid-scan left its job `running` for good, and `scans_due` then never scheduled that account again. Jobs now carry a lease the worker renews; with a heartbeat, the lease length stopped being a judgement call, because a long scan keeps renewing it and only a dead worker's lease lapses.

**Progress: slice 6** (branch `feat/foundation-slice-6`). F14 and F15, again building only what has a caller today.

- **F14, API v2 (done).**
  - `GET /scopes?provider=` and `GET /connections?provider=&environment=`. A filter that names no provider or environment this hub knows is a 400, not an empty list: `?provider=azur` answering `[]` would read as "nothing is connected".
  - **The isolation ratchet** (`tests/test_api_v2.py`) walks the app's own route table, so a v2 route added later is tested the day it lands. Every detail route must answer its owner 200 and another tenant 404, and every list route must hide the owner's rows from everyone else. A v2 write the test hasn't been taught fails it. It was shown to catch two broken gates: a scope gate that admits everyone, and a connection lookup that ignores the workspace.
  - **Fixed on the way:** onboarding an AWS account that another tenant owns returned a 409 naming that tenant's workspace id. The 409 can't be avoided while an account belongs to exactly one workspace, but naming the workspace could. The connector binding had the same message.
- **F15, test infrastructure (done, except the snapshot recorder).**
  - **Plugin conformance suite** (`tests/_plugin_conformance.py`). Three properties: read only; denied is never PASS; every page is read. It runs against the AWS plugin on both golden estates, through the new `deny` and `paged` modes of `tests/_fake_aws.py`, and against a stub provider and three broken stubs, each of which must fail exactly one property. This is the Phase 0 gate's "a stub provider passes the conformance suite".
  - **It found five false-cleans in the AWS scanner, now fixed:**
    - `RDS-02` (CRITICAL) said "No RDS instances are publicly accessible" when `DescribeDBInstances` was refused, and `RDS-01` said no instances were found.
    - `IAM-14` passed on an unreadable credential report. The exposed golden estate had recorded that false PASS, so its goldens were regenerated; the only result that changed is IAM-14, now WARN.
    - `PATHS-01` said "no attack paths" with every input to the graph refused. It is now NOT EVALUATED whenever a read the graph depends on was refused.
    - S3 `ListBuckets` (three call sites) and EC2 `DescribeVpcs` / `DescribeFlowLogs` (VPC-03 and two others) read one page and stopped, so a public bucket or an unlogged VPC on page two was never checked.
  - **Synthetic estate** (`tests/_synthetic_estate.py`): multi-account and multi-cloud, with seven planted shapes (among them cross-account, cross-cloud and a funnel) and six near-miss decoys. Across 40 seeds the engine finds exactly the planted paths and flags exactly the planted conditioned ones, and every funnel is a true choke point, checked against brute-force reachability.
  - **The cut, against brute force:** it is valid on every graph and the minimum on every planted estate. On random graphs, though, the frozen engine's greedy cut is not always the smallest: one graph in 337 got three nodes where two suffice. `aws_correlate` is frozen and nothing calls `cnapp_correlate.minimal_cut` yet, so this is pinned as a strict xfail rather than fixed.
  - **DNS egress replay** (`tests/_egress_replay.py`): every name lookup and outbound connect is recorded and refused. Both golden scans, all 50 parameterless GET routes of a freshly built hub, and a scheduler tick resolve nothing.
  - **`validate_live --provider`** picks the plugin from the hub's registry. A provider without one is refused with exit code 2, rather than validated with the AWS engine.
  - **Deferred:** the snapshot recorder. It records at the client-factory seam, which arrives with the first provider's SDK client factory.
- **Phase 0 gate:** every existing test is green; AWS output is byte-identical apart from the intended IAM-14 fix; a stub provider passes the conformance suite; and a stub that misbehaves is caught: a mutating one by D11 and a probing one by D4 (both since slice 2), and one that writes at run time by the conformance suite's read-only property.
- **Next:** Phase 1, Azure with the Kubernetes core in parallel. Decisions #2, #3 and #16 (§11) are still open; #4 was decided on 2026-11-01 (D16).

### Phase 1 · Azure GA + Kubernetes core (≈75 ew, months 3–8)

**Azure A, MVP (16 ew → ~180 checks):**
- **Onboarding:**
  - Tenant binding comes only from the consent `state` nonce.
  - FIC credential via AWS outbound federation.
  - Terraform/Bicep modules.
  - Tenant-match validator.
- **Collection:** Resource Graph and Microsoft Graph collectors behind coverage gates.
- **Checks:** CIS Azure Foundations and Entra posture, corroborated by Defender.
- **Graph:**
  - The RBAC graph with management-group inheritance.
  - Exposure v1 (public IP + NSG + ASG).
  - Toxic path #1.

**Azure B, parity (30 ew → ~380 checks):**
- Full `azure_effperm`.
- Exposure across L7, PaaS, Private Endpoint, Network Security Perimeter and UDR.
- DSPM with `listKeys` edges (classification from Purview/Defender labels; content only through the opt-in sampler identity).
- Key Vault, App Service/Functions and ACR.
- Defender VA → `HAS_VULN`; CDR.
- Toxic paths #2–8.
- CIS Compute/Database/Storage and MCSB tags.
- Azure Government.

**Kubernetes P0–P2, plus the AKS adapter (15 ew → ~95 checks):**
- **Engine split:** `k8s_core`/`k8s_source` with tri-state reads, a coverage ledger, pagination and cluster-UID IDs. This builds on fixes #5 and #6.
- **Generic connector** (kubeadm, k3s, RKE2, generic OpenShift) and the KSPM port: PSS, network, secrets, SA/namespace and admission coverage. Plus the CIS Kubernetes 2.1.0 crosswalk.
- **KIEM primitives**; the pod → node → cloud-identity chain; IRSA trust validation.
- **The AKS adapter and the Azure Workload Identity matcher**, moved forward from K8s P3. They are needed for Azure path #5.

**Platform (14 ew):**
- **Deferred from the foundation (slices 5 and 6):** each provider's SDK client factory and rate limiter, arriving with its first collector; the snapshot recorder, at that factory seam; the secret backend for the cloud the hub runs in, and the hub-identity token broker; the side-scan acquisition contract, with the first disk side-scan that has a production caller; and an exact choke cut in `cnapp_correlate`, once the estate view uses one (see the slice 6 notes).
- **Graph rows (schema v30) and the estate path job**, with a performance budget on a 1M-node synthetic estate. Moved forward from Phase 2, because Azure GA depends on them.
- **Multi-cloud console v1:** provider facet, Cloud Connections, per-provider wizard. The AWS fixtures stay byte-identical.
- **Compliance, first half:** register CIS Azure; widen the NIST universe with IA-8, AC-20 and CA-3, using source-verified edges.

**Gate (Azure GA):**
- In the synthetic estate, all eight Azure toxic paths (#5 included) are found, with zero unplanted paths. *(Met: `tests/test_azure_gate.py`, 16 seeds; see "Azure GA gate" below.)*
- The 1M-node budget is met. *(Met: 1.01M nodes in 71 s and 1.8 GB, budget 180 s and 3 GB; Platform slice 1.)*
- An adversarial false-positive/false-negative hunt has run, and its defects are fixed. *(Met, with the residuals listed below for the owner: `tests/test_azure_hunt.py`.)*
- `validate_live` has run against an owned, deliberately vulnerable Azure sandbox.
- The egress replay is clean.

**Slices** (the order in which Phase 1 is being built; each is merged on its own):

| Slice | What | State |
|---|---|---|
| Azure 1 | Resource Graph inventory through the official SDK; the first 15 checks; the client factory and rate limiter | Done (below) |
| Azure 2 | The hub scans an Azure connection: scan jobs for non-AWS scopes, the session factory, a tenant-match check on every token, results stored per scope | Done (below) |
| Azure 3 | Onboarding: the consent flow with its `state` nonce, Bicep/Terraform modules, the federated credential via AWS outbound federation (after the §13 spike) | Done, offline (below) |
| Azure 4 | Microsoft Graph collection and Entra posture checks | Done (below) |
| Azure 5 | The RBAC graph with management-group inheritance, `azure_effperm` on `cnapp_access`, exposure v1 on `cnapp_exposure`, toxic path #1 | Done (below) |
| K8s 1 | `k8s_core` / `k8s_source`: tri-state reads, a coverage ledger, pagination, cluster-UID ids | Done (below) |
| K8s 2 | The generic connector, the KSPM port and the CIS Kubernetes crosswalk (edition 2.0; see below) | Done (below) |
| K8s 3 | KIEM primitives, the AKS adapter and the Azure Workload Identity matcher | Done in part (below) |
| Platform | Graph rows (v30) and the estate path job; console v1; compliance, first half | Done (below) |
| Azure CIS | CIS Microsoft Azure Foundations: every recommendation decided, the checks for the decidable ones, `CIS-AZURE` registered | Done (below) |

**Progress: Azure slice 1** (branch `feat/phase1-azure-1`).

- **The SDK, confined.** `azure-identity`, `azure-mgmt-resourcegraph`, `azure-mgmt-core`, `azure-core` and `msal` are pinned in `requirements.txt`. They are imported only by `providers/azure_*.py`, and the importing plugin loads them only when a session is opened, so a hub without them still scans AWS.
- **The client factory** (`providers/azure_client.py`) is the only place an Azure SDK object is built.
  - Credentials are explicit: a certificate, a client secret or a federated assertion. Managed identity is refused until the hub can run in Azure.
  - The sovereign cloud is always passed explicitly. `ResourceGraphClient` otherwise falls back to an ambient `AZURE_CLOUD` setting. The endpoint the SDK derives must equal `cnapp_endpoints`, which generates NETWORK.md, or the client is refused.
  - MSAL instance discovery is off and the authority is pinned. The egress replay shows each environment's token request reaches only its own login host; US Gov and China never touch the public cloud.
  - A token bucket paces queries to Resource Graph's quota (about 15 per 5 seconds), and the SDK retries a 429 at most three times.
- **The inventory** (`engine/azure_inventory.py`) asks Resource Graph seven queries and follows every page. A refused, throttled, truncated or cut-off query is a named gap that costs only its own checks. Resource Graph returns nothing (not an error) for a subscription the identity cannot read, so the collector first lists the visible subscriptions, and a subscription it cannot see makes the whole scan incomplete.
- **The checks** (`engine/azure_checks.py`): 15, across storage, NSGs, public IPs, Key Vault, App Service, ACR and AKS. A gap is NOT EVALUATED, an empty family is INFO, and an unreported property is a WARN unless Azure documents what its absence means. Compliance uses the NIST, SOC 2, PCI DSS and HIPAA controls the AWS equivalents map to; CIS Azure ids wait until they are verified.
- **Proven offline.** The plugin passes the conformance suite, through a Resource Graph fake (`tests/_fake_azure.py`). The hub's serializer projects an Azure scan, and the Azure SDK cross-checks in `tests/test_cnapp_endpoints.py` now run against the real SDK. NETWORK.md's generated table now says which hosts are called today, from each registered plugin's `endpoint_roles`.
- **Not yet:** a recorded snapshot replays through the checks (`Snapshot.to_dict` / `from_dict`); recording one from a real tenant, with id substitution, waits for a sandbox.

**Progress: Azure slice 2** (branch `feat/phase1-azure-2`). The hub scans an Azure connection end to end.

- **Schema v28.** `scope_jobs` queues scans of non-AWS scopes; `scan_jobs` stays keyed to AWS accounts, which keep their own lifecycle. Both tables gain `heartbeat_at`. Verified on the local stack's Postgres as well as SQLite, including the migration from v27.
- **The job lease.** A worker renews the lease on the job it is running every 60 seconds, from a daemon thread, because a scan is one long blocking call. The reaper fails a running job whose lease has lapsed for 10 minutes, and runs first on every scheduler tick. This closes the slice 5 follow-up: a worker killed mid-scan used to leave its job `running`, and `scans_due` then skipped that account forever. Now the job is a failed scan, and the account is scheduled again once the usual failed-scan backoff passes. A reaped job is failed, never requeued, so a hung worker that wakes up cannot race a fresh one; and a scope scan the reaper failed cannot be overwritten by its late worker.
- **The hub-side provider hooks** (`engine/cnapp_provider.ConnectionProvider`). `open_session(connection, secret_reader)` builds the session and MUST assert identity. `classify_error` says whether a failure means the credential was refused. The Azure plugin reads the tenant (`tid`) from a Resource Manager token for the connection's own environment; a token for any other tenant raises `IdentityMismatch`, the confused-deputy hard stop.
- **The worker** runs AWS jobs first, then scope scans, each claimed atomically and leased. What a scan does to the connection: a wrong tenant marks it denied; a refused credential marks it unauthorized; anything else, a throttle included, marks it degraded and never denied; a completed scan marks it active, healthy, or degraded when coverage was incomplete. The result is stored per scope and served by `/scopes/{uid}/findings` as v2 findings.
- **The API.** `POST /scopes/{uid}/scans` (admin; one outstanding scan per scope) and `GET /scopes/{uid}/scans` (auditor). The v2 isolation ratchet refused the new write until it was taught it: another tenant gets 404.
- **Found on the way:**
  - A test opened an Azure session with a real credential and reached Entra ID for a token. So the suite now refuses every lookup and connection outside loopback (`tests/conftest.py`, through the egress replay); a test that ever needs the network has to be marked `allow_network`.
  - The demo purge did not cover `scope_jobs`, and its coverage test only looked one level down from accounts and workspaces. Both now reach the v27 scope tables.
- **Done since (2026-11-26):** a scan schedule for scopes (schema v52,
  `scope_schedules`; `docs/claude/hub-and-console.md`).

**Progress: Azure slice 4** (branch `feat/phase1-azure-4`, built on slice 2). Entra ID, read through Microsoft Graph.

- **Through azure-core, not msgraph-sdk** (a note on D15): the Graph SDKs are asynchronous only and bring a second HTTP stack. `providers/azure_client.GraphSource` uses azure-core's pipeline, already pinned. It is pinned to the environment's Graph host (US Government may choose the DoD host, from the registry only), asks for a token for that host, and refuses a next-page link on any other host. The egress replay shows a US Government read reaches `graph.microsoft.us` and nothing else.
- **The collector** (`engine/azure_directory.py`): seven Graph reads plus the permissions granted on Microsoft Graph itself, which need its service principal first. A refused permission, a throttle, a feature the tenant's licence lacks (`ReadUnavailable`, new in `cnapp_collect`) and a cut-off listing are each a named gap. The directory is read once per tenant, on a connection's root scope, so subscriptions under a management group do not repeat the tenant's findings.
- **Nine Entra checks** (`engine/azure_entra.py`, `AZ-ENT-01`..`09`): MFA enforced by security defaults or an enforced Conditional Access policy (report-only does not count); more than four Global Administrators; a guest or service principal as Global Administrator; users can register applications; anyone can invite guests; guests see the directory as members do; a client secret valid for more than a year; a service principal with a Graph permission that can make it Global Administrator; an administrator with no MFA method registered. Their permissions are read-only Graph application permissions, which `aws_checkdef`'s Azure grammar now accepts (`*.Read.*`; `ReadWrite` is refused).
- **Found on the way:** a check that decides for itself it is not evaluated (MFA, when security defaults are off and Conditional Access is unreadable) was not reaching the coverage ledger, so coverage would have read fuller than it was. It does now, for every Entra check.
- **Not yet:** Privileged Identity Management eligible assignments (the Global Administrator count says so), sign-in and risk signals, and the Entra edges of the attack-path graph.

**Progress: Azure slice 5** (branch `feat/phase1-azure-5`). The access graph and toxic path #1: internet → network interface → VM → its managed identity → Owner of a subscription.

- **New reads** (`azure_inventory`): VMs (with their `identity` column), NICs and virtual networks from `resources`, and role assignments and definitions from `authorizationresources`. Each subscription's management-group ancestors come with the visibility read.
- **Exposure on `cnapp_exposure`** (`engine/azure_graph.exposure_gates`): the public IP, then the subnet's NSG and the NIC's own; Azure needs both NSGs to admit a port, so the second narrows the first. NSG rules are taken in priority order, so a higher-priority Deny blocks a later Allow. With no NSG, a Standard public IP admits nothing and a Basic one admits everything.
- **Access on `cnapp_access`**: an identity reaches a subscription's admin capability through a role that can write role assignments (Owner, User Access Administrator, or a custom role whose actions grant it and whose notActions do not take it away), assigned at the subscription, a management group above it, or the tenant root. A conditioned assignment gives a conditioned path. Deny assignments are not read yet: that layer is UNREADABLE, which never drops a path, and the finding says so.
- **Paths on `cnapp_correlate`**, with an Azure vocabulary (`AzureVM`, `AzureNetworkInterface`, `AzureManagedIdentity`, registered in `cnapp_kinds` and drawn by the console; `AdminCapability` is now a shared kind, which leaves the AWS vocabulary unchanged). `AZ-PATH-01` reports each path; the scan carries the graph, its paths and its choke points, so the hub serves them as it does for AWS.
- **Never false-clean:** a gap in any graph input makes `AZ-PATH-01` NOT EVALUATED; a VM whose exposure could not be determined, or whose identity holds a role the snapshot cannot read, is a WARN rather than a silent omission; an estate with no VMs is INFO, not PASS.
- **Not yet:** AKS's form of #5 (waits on the AKS adapter), deny assignments, and narrower-than-internet source ranges in NSG rules. **Paths #2, #3, #4, #6, #7 and #8 are done — see below.**

**Progress: Azure slice 3** (branch `feat/phase1-azure-3`, built on slice 5). Onboarding, built and tested against fakes only: no Azure tenant was available to verify it against.

- **The state is the binding** (`hub/cnapp_consent.py`, schema v29 `consent_requests`). `POST /connections/azure/consent` issues a random state bound to the caller's workspace and returns the admin-consent link on that cloud's own login host, asking for the app's Graph permissions (`.default`). `POST /connections/azure/consent/complete` takes the state once (a compare-and-set, so two racing completions cannot both win), for that workspace, within 15 minutes. Another workspace's state answers exactly as an unknown one does, and is not used up. A redirect carrying Microsoft's `error`, without `admin_consent=True`, or with a tenant that is not a tenant id connects nothing and burns the state.
- **The connection** is rooted at `azure.tenant.<tid>`, so the Tenant Root Group's subscriptions sit under it, with `trust_binding {tenant_id, client_id}` from the hub's own configuration (`CNAPP_AZURE_CLIENT_ID_PUBLIC`, `_USGOV`, `_CHINA`). A tenant connects once; the refusal does not name who has it.
- **Keyless by default** (`hub/cnapp_federation.py`): AWS STS signs a JWT for the hub's role (`GetWebIdentityToken`, audience `api://AzureADTokenExchange`, RS256, 15 minutes, reused until a minute before it expires), and the session hands it to `ClientAssertionCredential`. The request is checked against botocore's own model of the call. A certificate behind a secret ref is the alternative (`CNAPP_AZURE_CREDENTIAL=certificate`).
- **Validation** (`POST /connections/{id}/validate`, `AzureProvider.probe`): opens a session, which asserts the tenant, and lists the subscriptions it can see, recording the outcome on the connection as a scan would. A wrong tenant denies it; a refused read marks it unauthorized; a throttle only degrades it; no subscriptions works but says Reader is missing. A disabled connection is refused rather than validated back to active.
- **Customer IaC** (`deploy/azure`): Terraform grants the Graph permissions and Reader at a management group (the Tenant Root Group by default); Bicep grants Reader only, since Graph permissions come from consent. `hub-app/` is the multi-tenant app registration itself, with its federated credential. `tests/test_azure_iac.py` derives the Graph permissions from `engine/azure_directory`'s queries, so the modules grant exactly what is read, all `*.Read.*`, and no role that can write. Security Reader is opt-in, because nothing reads Defender yet.
- **Residual risk, recorded rather than guessed:** the consent redirect is not signed by Microsoft, so a workspace holding a fresh state could name a tenant that consented for someone else. A tenant connects once, and every scan's token must be for that tenant. Checking the consent event in the tenant's audit log after the state was issued would close it, and needs a real tenant to build against.
- **Not verified, because it needs a tenant:** that Entra accepts the AWS-signed token, and the exact issuer and subject the federated credential must name (§13). `hub-app/` takes both as inputs.
- **The console page** (branch `feat/phase1-azure-onboarding-console`): *Cloud Connections* (`/connections`) lists every non-AWS connection with its credential class, status and health, validates one on demand, and shows how to grant Reader (Azure CLI for the right cloud, or the Terraform module). *Connect Azure tenant* picks the cloud and workspace, shows the Graph permissions the hub says the consent grants (the consent-start response now carries them, derived from the Graph queries), and sends the tab to Microsoft only if the link is an admin-consent link for that request's state. `/onboarding/azure` is the redirect target: a consent this tab started completes on its own in the workspace that started it, one it did not start waits for a click, a 404 can be retried in another workspace, and the query leaves the address bar so a refresh cannot resend it. Every call names its workspace, because a platform admin with no memberships has none implicitly (the hub answers 400 without one). Checked against the local stack: the redirect resolves to the console, the wrong workspace gets 404 and leaves the state usable, a replay gets 409, and validation records what it found.
- **Not yet:** the audit-log check above, and keeping a consent return through a fresh sign-in (the login page always lands on `/`, so a session that lapses during consent means starting again).

**Progress: Kubernetes slice 1** (branch `feat/phase1-k8s-1`, built on Azure slice 3). The engine split.

- **`engine/k8s_core.py`**: the posture logic that holds on any cluster (RBAC effective privilege, ServiceAccount token automount, pod escape primitives, Pod Security Admission, NetworkPolicy default-deny, system namespaces), moved out of `aws_kube` verbatim. `aws_kube` re-exports the same objects, so EKS calls one implementation, and keeps what is EKS: access entries, the bearer token, IRSA trust, reachability and the transport.
- **`engine/k8s_source.py`**: every LIST is paged (`limit`/`continue`, 500 a page) and has one outcome of three, in the `cnapp_collect` vocabulary: complete; refused (401 or 403); or not available (unreachable, TLS, timeout, 404, 429, 5xx, not JSON). A refusal on any page discards the pages before it, and a listing that expires mid-way (410) or is still paging after 200 pages is incomplete. `collect` keeps the coverage ledger, and its `get` returns None, never `[]`, for a read that is not complete. A cluster's identity is its `kube-system` namespace UID (`k8s.cluster.<uid>`), which survives renames and re-registration.
- **EKS Layer B reads through both.** `aws_kube.default_k8s_request` is the status-aware transport (TLS pinned to the cluster CA, GET only, and it now refuses redirects, which would re-send the bearer token). KSPM-00 says which outcome each read had, and asks for a grant only when the read was refused. The 8-second timeout now bounds one page. A differential over a rich fixture and every single-read denial shows identical findings and graph payloads; only the wording of KSPM-00 changed. The golden estate has no EKS cluster, so AWS parity is untouched.
- **Not yet:** the generic connector that names clusters by their UID (Kubernetes slice 2), and the KSPM port onto it.

**Progress: Kubernetes slice 2** (branch `feat/phase1-k8s-2`). The generic connector, the KSPM port and the CIS crosswalk.

- **The connector** (`providers/k8s_plugin.py`, registered for `k8s.cluster.<uid>` scopes): any conformant cluster, read through its own API server with a token for the `overwatch-reader` ClusterRole (`deploy/kubernetes`). `POST /connections/kubernetes` reaches the API server once, names the cluster by its kube-system UID, keeps the token and CA behind a secret reference, and pins the CA's SHA-256 on the connection. Every session reads the UID again and refuses another cluster (`IdentityMismatch`), and refuses a CA that is not the pinned one. The distribution is claimed only on positive evidence (a build suffix in `/version`, or an OpenShift-only API group); otherwise it is `generic`. A token is a shared secret, so the connection is rated DEGRADED.
- **Where the hub connects** (`k8s_source.api_server_problem`): https only, no credentials, query or fragment, and never a loopback, link-local or cloud-metadata address in any encoding (AWS IPv6 IMDS and Azure WireServer included). A private address is allowed, for on-premises clusters. Checked when the connection is made, when it is stored, and before every request. The transport is `aws_kube`'s, now shared: GET only, TLS against the cluster's CA only, no redirects, and a bounded body.
- **The checks** (`engine/k8s_checks.py`, 31 `K8S-` checks on `k8s_core`): RBAC (anonymous bindings, cluster-admin, Secrets readers, wildcard roles, and who can create pods, bind/escalate/impersonate, create PersistentVolumes, use `nodes/proxy`, approve CSRs, change admission webhooks or mint tokens, from one rule evaluator); service accounts; the twelve Pod Security primitives; admission coverage (Pod Security enforce labels, or a validating webhook that fails closed; one that fails open earns nothing); NetworkPolicy presence and default-deny; Secrets in environment variables; and the default namespace. Kubernetes' own components are excluded: `system:` subjects, kube-system service accounts, and bindings labelled `rbac-defaults`. Validation (`probe`) reads one item of each list, so a missing grant shows before the first scan.
- **The CIS crosswalk** (`engine/k8s_cis.py`, framework `CIS-K8S`, an eleventh native). **Edition 2.0, not 2.1.0:** CIS lists 2.1.0 as current, but its document is gated, and the only public machine-readable list is kube-bench's `cfg/cis-2.0`, read on 2026-11-01. The catalogue is its 131 recommendations, by number only. Sections 1 to 4 are node and control-plane configuration and wait for the collector. Of section 5's 34, 28 are decided by a check and 6 are recorded as not decidable from the API, each with the reason.
- **AWS output:** the one change is `crosswalk_version`, the digest of `compliance/crosswalk.json`, which registering `CIS-K8S` moves by design. No finding or mapping changed; the goldens were regenerated for that line alone.
- **Validation is per plugin now:** each probe returns `healthy` and a `detail`, so the hub records what each cloud means by working (Azure: subscriptions visible; Kubernetes: every read allowed).
- **Not yet:** keyless credentials (a cluster that trusts the hub's own token issuer, and the EKS, AKS and GKE cloud tokens); the in-cluster collector for air-gapped clusters and sections 1 to 4; and re-verifying the crosswalk against CIS 2.1.0.

**Progress: Kubernetes slice 3** (branch `feat/phase1-k8s-3`). KIEM and the Azure Workload Identity matcher: who inside a cluster can become cluster-admin, and which cluster workloads reach into a cloud.

- **The identity graph** (`engine/k8s_kiem.py`): eleven escalation PRIMITIVES, each a documented route from a narrow grant to full control — bind/escalate, impersonate, create pods, `pods/exec` and `pods/attach`, `pods/ephemeralcontainers`, read Secrets, `serviceaccounts/token`, `nodes/proxy`, CSR approval, admission-webhook writes, and host-mounting PersistentVolumes. Held cluster-wide the edge to cluster-admin is unconditional; held in one namespace it is CONDITIONED. Kubernetes' own `system:` subjects, its kube-system service accounts and its `rbac-defaults` bindings are never edges. Three checks: `K8S-KIEM-01` (a subject that can escalate; a subject that already holds cluster-admin stays K8S-RBAC-02's finding but keeps its edge), `K8S-KIEM-02` (a workload pod running as such an account — code execution in the pod takes the cluster), and `K8S-WI-01` (a service account annotated for cloud workload identity, as a relationship to review). The cluster scan now carries a graph, its in-cluster paths and its choke points, so the hub serves them as it does for AWS and Azure.
- **The cloud edge is read from the cloud** (decision #6). Federated identity credentials are not in Resource Graph, so each user-assigned managed identity's are read through ARM (`providers/azure_client.FederatedCredentialSource`, azure-mgmt-msi pinned at api-version 2024-11-30, the same host and token audience the Resource Graph client is pinned to). `engine/azure_federation.py` turns them into trusts, and `AZ-WI-01` reports each identity that federates with a Kubernetes service account. *(It first kept only token-exchange audiences; the Azure GA hunt showed that the minting side chooses the audience, so every audience is a trust now, and a pod that does not present it gets a conditioned path.)* An identity whose credentials were refused is NOT EVALUATED, never "nothing trusts this".
- **The join** (`engine/cnapp_join.py`, `GET /org/cross-cloud/attack-paths`): the deliberately small cross-scope join the owner chose over waiting for the Phase 2 stitcher. On request it unions a workspace's non-AWS scope graphs, draws `KubeServiceAccount -CAN_ASSUME-> AzureManagedIdentity` wherever a credential's issuer equals the cluster's own OpenID issuer (read from `/.well-known/openid-configuration`) and its subject equals `system:serviceaccount:<ns>:<name>` exactly, and re-runs the shared path engine. That completes **Azure toxic path #5** in its workload-identity form: pod → service account → managed identity → Owner of a subscription. It returns only paths that cross clouds, and never crosses a workspace. The estate path job (Platform slice) replaces it later.
- **A pod's annotation is never the evidence.** An annotated service account with no matching cloud-side credential is an INFO hint and no edge; a cluster whose issuer could not be read matches nothing rather than matching loosely.
- **A pod carries an account's reach only if it holds the account's token**, read from its spec (`k8s_kiem.pod_tokens`). With automount off and no projected token it carries nothing, so it is neither a finding nor a path. A projected token with the API server's audience reaches the API; one with an explicit audience (the workload-identity webhook injects `api://AzureADTokenExchange`) reaches only what accepts that audience. In the join, a pod whose token the federated credential does not accept keeps a CONDITIONED path: the trust is real, but that foothold needs one more step. Residual: when one account's pods differ (some project the exchange token, some do not), the condition is per pod, so it is exact; when one account federates to several identities with different audiences, a pod that matches any of them is treated as matching all.
- **Never across workspaces, structurally.** A call that names no workspace lists every tenant's scopes, so the hub partitions the graphs by each scope's own workspace and joins each partition on its own; it does not rely on the caller having scoped the request.
- **Not yet:** the AKS adapter (connecting an AKS cluster with an Entra token and the CA from ARM) — it cannot be verified without a tenant, so it is deliberately left for when one exists; node identity through `spec.providerID` and the kubelet identity *(built in part on 2026-11-29, see §6.5 "Node identity"; the IMDS egress question is still not read, so that hop is conditioned)*; IRSA and EKS Pod Identity on the generic connector (the EKS scanner still owns those, `aws_live_scanner`); and GKE, OKE and Alibaba RRSA matchers.

**Progress: Platform slice 1** (branch `feat/phase1-platform-estate`, built on Kubernetes slice 3). Graph rows and the estate path job.

- **What the one-call search was losing.** `cnapp_correlate.enumerate_paths` searches under two budgets (250,000 edge expansions, 4,000 materialised paths) and, when one runs out, stops and returns what it has, with nothing in its return value to say so. Over an estate it runs out, because every exposed workload hangs off the one `internet` node. Measured on the synthetic estate: at ~220k nodes one call took 58.6 s and found 6,841 of 25,564 planted paths, silently. That is how `/org/attack-paths` behaved on a large estate.
- **Per connected component** (`engine/cnapp_estate.py`, §4.8): paths never cross components of the path-edge graph, so each is searched with the whole budget to itself. The `internet` hub is cut out before the components are formed (or it joins everything into one) and put back into each component it enters, with the annotation edges scoring reads (a workload's vulnerabilities, an image's behind `RUNS_IMAGE`). Where no budget runs out, the result equals the one-call result exactly (every path, score, severity and condition flag, across 40 seeds). A component whose own search still runs out is reported by size and budget, and the views carry `coverage.complete`; nothing truncated reads as whole. Ties are broken by the node sequence, so the answer does not depend on component order.
- **Two caps that crowded out cross-account paths.** The view took the top 200 of ALL paths and only then kept the cross-account ones, and the per-pair cap (25 routes per entry and terminal) counted single-account paths too; either could drop every cross-account path into a busy account. The filter now runs inside the search (`enumerate_paths(keep=...)`), before a path is recorded, and the 200-path cap is declared (`paths_total`, `paths_truncated`).
- **Graph rows** (schema v30 `graph_scopes`, `graph_nodes`, `graph_edges`; `hub/cnapp_estate.GraphRows`). `BackendResultStore.put` writes a scan's graph as rows in the same transaction as its payload, and only when it changed (a digest), so its version moves exactly then. The estate is read from the rows, not by parsing whole payloads. A hub upgraded from v29 (payloads, no rows), and a payload written into `scan_results` without the store (the demo seeder), are detected by comparing each payload's `updated_at` with its rows' and rebuilt from the payload on the next read, so neither reads as unscanned or as an older scan.
- **The materialised estate** (`estate_results`, `PlatformService.estate`). One row per workspace holds both views and the FINGERPRINT of the graph versions they were computed from. A request whose fingerprint matches is served from it; one that does not is recomputed and stored, so a cached estate is never served stale. `/org/attack-paths` and `/org/cross-cloud/attack-paths` read it, with `computed_at`.
- **The estate job** (`estate_jobs`). Storing a scan requests its workspace's estate (best effort: a failure there never fails the scan); the scheduler tick recomputes requested estates after the scan queues, under a lease the reaper enforces, so the pages normally find them warm. One row per workspace coalesces: a scan landing mid-run makes the job run once more when it finishes, not once per scan. `FOR UPDATE SKIP LOCKED` on Postgres (raced with six claimers on the local stack), a compare-and-set on SQLite.
- **The 1M-node budget, met** (`tests/test_estate_scale.py`, opt-in `CNAPP_PERF=1`): 1,011,710 nodes, 1,103,409 edges and 1,500 accounts, stored through `BackendResultStore`, then the estate computed from the rows in a fresh process, as the worker runs it: **71 s and 1,821 MB peak**, every one of the 15,446 planted cross-account paths found and nothing else, the search complete. The budget is 180 s and 3 GB. The first run took 3,158 s: each component re-scanned the internet node's whole edge list to find its own few edges. They are bucketed once now, and a test fails if the estate's hub is read more than once.
- **Caveat on the synthetic estate:** its components are small (each account's paths meet at its own admin). A real estate with many trusts into shared roles forms larger components, which is exactly why a component's own budget exhaustion is reported rather than assumed away.
- **Not yet:** Postgres partitioning and JSONB properties (rows are written and read whole per scope today; they pay off when queries filter on properties, as estate-wide WQL will); dropping `graph_full` from the payload, which the per-account screens still read; the console showing `coverage` and `computed_at`; and an UNSCOPED AWS estate call still unions every active account, as it did before (the API always names a workspace; the demo seeder does not). Partitioning that by workspace, as the cross-cloud view does, has to decide what an account bound to no workspace belongs to.

**Progress: Azure paths, resource plane** (branch `feat/phase1-azure-paths`). Three more of the eight toxic paths, all reached from an internet-exposed VM through what its managed identity may do on the resource plane (`engine/azure_graph.py`).

- **AZ-PATH-02 (#2), listKeys.** A role that grants `Microsoft.Storage/storageAccounts/listkeys/action` (Owner, Contributor, or a custom role) over a storage account that still allows shared-key access. The account key reads and writes every blob, file, queue and table and bypasses data-plane RBAC, so the identity reaches the data without any data role. The account is a crown when `allowSharedKeyAccess` is not `false` (its absence is Azure's enabled default).
- **AZ-PATH-04 (#4), Key Vault access policy.** A role that grants `Microsoft.KeyVault/vaults/write` over a vault in access-policy mode (`enableRbacAuthorization` not `true`): the identity adds itself an access policy and reads every secret. On an Azure-RBAC vault `vaults/write` is not a data grant, so the vault is a crown only in access-policy mode.
- **AZ-PATH-07 (#7), run-command.** A role that grants `runCommand/action`, `runCommands/write` or `extensions/write` over a *second* VM whose own identity is privileged: the exposed VM's identity runs code on the second VM and uses its token to reach Owner. The edge is an identity → VM `CAN_PRIVESC_TO` so the second VM's existing `HAS_ROLE` → identity → admin chain carries the path on; a path to admin with a run-command hop is #7, without one is #1.
- **The role model generalised.** `_role_grants` matches an action against a role definition's `actions` and refuses it on a `notActions` glob; a built-in role absent from the snapshot is read from a small table (Owner and Contributor grant all three; Reader none) and is otherwise UNDETERMINED — a WARN on the resource, never a silent path or a silent clean. `_scope_covers` reaches a resource from a subscription, management-group, resource-group or resource-id scope.
- **Reachability, honestly.** #2 and #4 terminate at data, which the shared path engine records only with a CVE or a direct public exposure on the path; these are identity-capability paths, so they are reported from graph reachability (internet → exposed VM → its identity → the crown) exactly as #1 assumes an exposed VM is a foothold. The admin paths (#1 and #7) still go through the engine and carry its scoring and choke points; the data crowns are drawn on the graph but not among the scored `attack_paths` yet.
- **Not yet:** AKS's own form of #5 waits on the AKS adapter; the workload-identity form is done (Kubernetes slice 3). Paths #3, #6 and #8 are done — see below.

**Progress: Azure paths, identity plane** (branch `feat/phase1-azure-entra-paths`). Two more toxic paths, from what the Entra directory adds to the access graph. Both are tenant-wide, so they are evaluated where the directory is read (a connection's root scope), like the Entra checks.

- **Directory reads.** One more listing (service principals) and two per-object reads Graph offers only one object at a time: each app registration's federated identity credentials, and the owners of each service principal holding an escalating Graph permission and of its application. All are under `Application.Read.All`, which the app registration already requests, so the consent and IaC are unchanged. One object's failed read is that object's `gap` and names the read in `gaps`; more than `MAX_OBJECT_READS` objects makes the read a gap, never a partial answer; an id that is not a Graph object id is never put in a path.
- **AZ-PATH-03 (#3), a Graph-privileged service principal someone else controls.** A principal holding `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All` or `Application.ReadWrite.All` (the same list AZ-ENT-08 uses, now shared in `azure_directory.ESCALATING`) can make itself Global Administrator, and a Global Administrator can turn on elevated access, which grants User Access Administrator at root scope (`/`). The graph draws that as an edge from the principal to every subscription's admin. It is a path when the principal is controlled from outside the tenant's administrators: its token is reachable from the internet (an exposed VM's managed identity holds the permission), its application holds a client secret valid for more than a year (AZ-ENT-07's rule), or a user or service principal that is not an active tenant-wide Global or Privileged Role Administrator owns it or its application (an owner can add a credential). Owners that could not be read, or an application registered in another tenant, are WARN, never clean. A path through the Graph edge is #3's alone, never also reported as #1 or #7.
- **AZ-PATH-06 (#6), a federated credential that admits unreviewed code.** `azure_federation.unreviewed` recognises GitHub Actions' `pull_request` subject (the issuer exactly, or an enterprise issuer under it) and any flexible credential (`claimsMatchingExpression`), on a token-exchange audience only. It is a path when the managed identity or app registration carrying it can reach a subscription's admin in the graph, through RBAC or through #3's Graph edge; a role whose definition was not read is WARN. An application with no service principal in the tenant cannot sign in there and is not a path. Managed identities whose credentials were never read make the check NOT EVALUATED.
- **New kinds** `EntraServicePrincipal` and `EntraUser` (the owners), in the console's identity band.
- **Residual.** A service principal that holds Global Administrator as a directory role, rather than through a Graph permission, is AZ-ENT-03's finding and not yet a path. Certificate credentials and secrets on the service principal itself (not its application) are not routes yet. A GitHub subject customised so that `pull_request` is not its last segment is not recognised. A secret's validity is judged on its lifetime, like AZ-ENT-07, not on whether it has expired.

**Progress: Azure path #8, public data** (branch `feat/phase1-azure-exposure`). The last of the eight toxic paths, in its anonymous form: a blob container that serves reads to the internet without a credential.

- **Three gates on `cnapp_exposure`** (`engine/azure_public_data.py`):
  - **Anonymous access.** The account does not disallow it. A null `allowBlobPublicAccess` is open, because Microsoft documents null as permitting anonymous access and its own remediation script treats null as not disallowed.
  - **Network.** The storage firewall admits every network. `Disabled` or a Deny default action is closed; `SecuredByPerimeter` or an unreported rule set is UNKNOWN.
  - **Container.** Its level is Blob or Container. An unset level is private, as Azure documents.

  A FileStorage account has no blob service. The gates are pinned as a false-positive / false-negative catalogue in `cnapp_exposure.ExposureCase` form.
- **Containers through Resource Manager.** They are not in Resource Graph, so `providers/azure_client.BlobContainerSource` lists them per account on azure-core's pipeline. That avoids adding azure-mgmt-storage, for the same reason Graph is read this way.
  - It sends GET only, pinned to the environment's Resource Manager host and token audience.
  - Every URL is built from validated segments, a next page on another host is refused, and a listing still paging at the limit is an error, never a partial answer.
  - Reader carries `.../blobServices/containers/read`, so the consent and the IaC are unchanged.
  - Only accounts that no gate already closes are read, so an estate whose accounts disallow anonymous access costs no call.
- **Two checks.**
  - `AZ-STG-06` (HIGH): a container that anonymous requests can read, whatever it holds. Many are public on purpose.
  - `AZ-PATH-08` (CRITICAL): the same container, in an account tagged as holding classified data. The tag vocabulary is AWS's tag DSPM (`aws_deepplane.is_crown_jewel_by_tags`).
- **On the engine.** The container is a new kind, `AzureBlobContainer`: a direct public terminal (`internet -EXPOSED_TO-> container`) that `cnapp_correlate` scores like a public S3 bucket.
  - #8 is enumerated on its own, so it neither shares the admin search's budget nor waits on the VM graph. A differential test shows #1 and #7 are unchanged beside it.
  - Its rows come from the exposure itself, so every classified public container is reported even past the engine's top N.
- **Never false-clean.** An account whose containers could not be read is a WARN, and it reaches the coverage ledger with the scope it cost (`note_denied(..., scope=...)`). If no account that needed reading was read, both checks are NOT EVALUATED.
- **The Foundry form is `AZ-AI-01`, a posture check, not a path.** An AI services account with key authentication and public access still needs its key. So it is the AI twin of AZ-STG-04 plus AZ-STG-05: HIGH, and one check, because for an AI account the pair is the risk. It reads a new Resource Graph family, `ai_account` (`microsoft.cognitiveservices/accounts`). This departs from §6.1's catalogue on purpose, and is recorded here for the owner to overrule.
- **Not yet:**
  - the SQL form (`AllowAllWindowsAzureIps` with SQL authentication), which needs each server's firewall rules through Resource Manager;
  - Purview or Defender sensitivity labels, and container metadata, as sources of classification;
  - `AZ-STG-01`'s WARN on a null `allowBlobPublicAccess`, which by the same documentation could be a FAIL.

**Progress: Azure GA gate, items 1 and 3** (branch `feat/phase1-azure-gate`). The synthetic estate and the adversarial hunt.

- **The synthetic estate** (`tests/_synthetic_azure.py`, `tests/test_azure_gate.py`). It plants the INPUTS (Resource Graph rows, the Entra directory, federated credentials, blob containers, a Kubernetes cluster) rather than graph nodes, because five of the eight paths are reported by the Azure analysis and not by the path engine. Every planted path and every decoy (a planted shape with exactly one link broken) gets a subscription of its own, since an Owner identity really does reach everything in its subscription. Over 16 seeds the FAIL rows equal the planted set exactly, #5 crosses into the cluster, no path check is left undetermined, and coverage is complete. Flipping each decoy's Reader to Owner makes the gate fail, so it is not vacuous.
- **What the gate itself found:**
  - AZ-PATH-01 and -07 were read off the ranked list the console shows, which keeps the top 200 paths and 25 routes per (entry, admin), and visits run-command hops before the direct edge to admin. A tenant with one exposed Graph-privileged identity lost a third of its #1/#7 findings; eight Owner VMs in one subscription made AZ-PATH-01 PASS. Both are now decided by reachability (`_admin_routes`); the ranked list is for display only.
  - User Access Administrator made a VM's own run-command reach "undetermined". UAA is now known to grant no resource-plane capability, and a VM's own identity is never a run-command target.
- **The hunt.** Three independent reviewers (exposure and public data, access and identity paths, never-false-clean), each reproducing every defect against the real code. About thirty distinct defects; every confirmed one is fixed and pinned in `tests/test_azure_hunt.py`, and 52 of its 57 cases fail on the pre-fix code (the other five are controls). The main ones:
  - **NSG rules are judged per interface** (`nsg_evaluate`): destination prefixes and application security groups, the address family of the public IP, a `/0` however its network bits are written. A rule whose destination cannot be matched leaves the verdict undetermined. AZ-NSG-01 uses the same priority-ordered evaluation.
  - **What could not be decided is a question for every path, not only #1.** A VM behind a load balancer or application gateway (not read yet), a missing public-IP SKU, or a subnet outside the snapshot now WARNs on #1, #2, #3, #4 and #7 wherever its identity WOULD make a path, and stays silent where it would not.
  - **Access:** a Graph permission no longer hides an Owner edge (the two shared one graph edge); Contributor takes over a user-assigned identity that is Owner (federated-credential write); `regenerateKey`, `accessPolicies/write` and (conditioned) `roleDefinitions/write` count; an unreadable role is judged per identity; ABAC conditions do not soften control-plane capabilities; `RoleAssignmentSchedule.ReadWrite.Directory` escalates.
  - **Federation:** every audience is a trust (the minting side chooses it), the US Government and China token-exchange audiences are standard, GitHub Enterprise Cloud (`ghe.com`) and Server issuers are recognised, a credential whose matching rule was not reported is a WARN, and an un-annotated service account that projects an exchange token is joinable (decision #6: the annotation is never the evidence).
  - **Coverage:** a management group or tenant that sees no subscription is blind, not empty; the snapshot's caveats reach the stored payload; the cross-cloud view is incomplete when a joined scope's scan was; AZ-PATH-06 is NOT EVALUATED when the grants it travels on are unread; AZ-WI-01 has the federated-credentials guard; validation reads the directory too.
  - **Entra:** AZ-ENT-01 counts a policy only when no risk, location, platform, client-app or application condition narrows it and MFA is the only way through; a group holding Global Administrator, or an unreported property, is a WARN rather than a PASS.
  - **Public data:** `$web` is served anonymously by a static website whatever the account says, so it is a WARN where hosting may be on, and a classified account is listed even when anonymous access is off; a perimeter-secured account is undetermined, not "every network"; AKS authorized ranges of `/0` are no restriction; one storage account's or identity's odd Resource Manager answer is that object's gap, not an aborted scan.
- **Residuals, for the owner:**
  - ~~Group membership is not read.~~ **Done** (the owner chose the new consent): `GroupMember.Read.All` reads the transitive members of every group holding an Azure role or a tenant-wide privileged directory role, and every path and Entra check follows the role to them. A group whose members could not be read stays unfollowed and the PASS says so.
  - ~~Load balancers, application gateways and Azure Virtual Network Manager admin rules are not read.~~ **Done:** a public load balancer or application gateway is a front of its own on the graph (a choke point when shared), its forwarded ports judged through the backend's NSGs; where security admin rules apply, the verdict is undetermined, not decided. Static-website hosting and anonymous pull through an ACR firewall are still not read.
  - Taking over a user-assigned identity by assigning it to a VM one controls (`assign/action` plus `virtualMachines/write`), and PIM for Groups, are not modelled.
- **Demo data:** `docker compose -f deploy/local/docker-compose.yml run --rm seed-azure` scans the gate's estate (seed 7) and a cluster through the hub's real scope-scan path (`deploy/local/seed_azure_demo.py`).
- **More demo data:** `docker compose -f deploy/local/docker-compose.yml run --rm seed-more` adds three AWS accounts scanned through the hub's real job path over the golden harness's fake sessions (one scanned twice, for drift), rebuilds that tenant denser beside a second re-keyed tenant, and connects a second cluster federated to it, so the cross-cloud path exists from both clusters (`deploy/local/seed_more_demo.py`).

**Progress: Azure CIS Foundations.** Every recommendation of the CIS Microsoft Azure Foundations Benchmark decided, and a check for each one an API read can settle.

- **The edition is 6.0.0, not 7.0.0.** CIS lists 7.0.0 as current, but no public list of its numbers exists (read 2026-11-04). 6.0.0's 127 numbers agree across three public sources: Prowler's `cis_6.0_azure.json`, the vegazbabz CISAzureBenchmark-PS README, and Tenable's audit item counts (74 Level 1, 53 Level 2). The same call `k8s_cis` made for Kubernetes 2.0. The mapping is data (`engine/azure_cis_map.py`), numbers and this project's own labels only; `docs/CIS_AZURE_BENCHMARK.md` is generated from it.
- **What 6.0.0 is not.** It moved Entra tenant settings to the CIS Microsoft 365 benchmark, and App Service and the databases had already moved to the Compute and Database Services benchmarks. No public list of those benchmarks' numbers exists, so §8's rule holds: they are not cited, and the checks for them (App Service, ACR, AKS, public IPs) cite none.
- **The verdicts:** 101 owned by an `AZ-` check that can FAIL (95 covered, 6 narrowed to what a read settles), 12 blocked on a named capability (the Databricks APIs, Entra diagnostic settings that an Entra role authorizes, `User.Read.All` and `Policy.Read.DeviceConfiguration` consents, the legacy MFA settings, the Key Vault data plane for certificates and rotation policies), 13 human processes, 1 declined (6.1.4: a diagnostic-setting read per resource of every type). `CIS-AZURE` is the twelfth native framework.
- **91 new checks** (`engine/azure_cis.py`), plus AZ-ENT-10 (member users without MFA). AZ-NSG-01 is narrowed to SSH and AZ-NSG-02 takes RDP, because the benchmark separates them.
- **Resource Manager reads Resource Graph cannot answer** (`engine/azure_arm.py`): activity-log diagnostic settings, Defender plans, contacts and settings, the server vulnerability-assessment setting, locks, vault and Databricks diagnostic settings, vault key and secret metadata, storage blob and file service properties, and the tenant's subscription transfer policy (root scope only). Every api-version and property name was read from azure-rest-api-specs, not assumed; diagnosticSettings and securityContacts have no GA version. The declaration is the allowlist `providers/azure_client.ArmReadSource` enforces: an undeclared suffix, api-version or tenant path is refused before a request exists, and an odd resource name is that resource's gap. Reader carries every read, so consent and IaC are unchanged.
- **Never false-clean.** A read that never ran (a session with no reader) is NOT EVALUATED, never an empty answer; one parent's failed read is a WARN on it and the ledger says the check is partial; a Defender plan missing from a subscription's list is unreported, not off.
- **Found on the way:** the User Access Administrator role id was `18d7d88d-d35e-4fb4-a5c3-7773c4a72abd`, which is no role at all, in the access graph and two test fixtures, so a real UAA assignment never read as a route to admin. It is Microsoft's `18d7d88d-d35e-4fb5-a5c3-7773c20a72d9` now, pinned by `tests/test_azure_cis_map.py`.
- **The adversarial review** (one independent reviewer, every defect reproduced against the real code) found 9 defects and 6 smaller ones, all fixed and pinned in `tests/test_azure_cis.py`. Among them:
  - an NSG Deny for one address family shadowed an any-source Allow for the other. That one also affected AZ-NSG-01, which predates this slice;
  - an activity-log alert narrowed by status, resource group or category still counted;
  - the benchmark initiative's `notScopes`, a listener's SSL profile and a disabled WAF policy were ignored;
  - a truncated subscription listing still drove the subscription-scope reads;
  - a guest holding a VM sign-in role failed on MFA it registers in its home tenant;
  - one subnet's flow log passed its whole network.

  The reader now binds each declared suffix to its parent's resource type, and refuses a next page for another path.
- **Not yet:**
  - 7.0.0's numbering, and the Compute, Database and Storage Services benchmarks, wait for a verifiable public list. The reads they need are a small extension of `azure_arm`.
  - Two facts need a real tenant to settle:
    - whether a subscription-scoped Resource Graph query returns policy assignments and custom roles held at a management group (AZ-DEF-18 and AZ-RBAC-03 would FAIL where they are only held above the scanned scope);
    - blob versioning on hierarchical-namespace accounts, which AZ-STG-13 reports as undetermined meanwhile.

**Progress: Platform slice 2, console v1** (branch `feat/phase1-console-v1`). The console shows every cloud's scopes.

- **What was missing.** Every per-account screen read `/accounts/{id}/summary`, `/findings`, `/paths` and `/graph` behind `account_gate`, which knows only the AWS registry. A non-AWS scope's scan is stored in the same shape (the worker runs every provider through `serialize_scanner`) but was served only as flat v2 findings, so no screen could show an Azure tenant or a cluster; the demo seeder's docstring said so.
- **Four scope views** (`GET /scopes/{uid}/summary`, `/catalog`, `/paths`, `/graph`; `PlatformService.scope_summary` and its siblings), behind `scope_gate` like the rest of `/scopes`, so the isolation walk in `tests/test_api_v2.py` reaches them unasked. Each begins with `scope_uid`, `provider` and `scanned`: a scope no scan has reached answers 200 with `scanned: false` and no numbers, never a 404 and never an empty estate. An AWS account reads the same through them as through its account routes (the summary body moved into `_summary_of`; its key order is pinned), so a screen moving over loses nothing. A non-AWS catalog is the stored catalog alone: the display-only overlays (controls, EDR and DSPM coverage, SAST, policies) read AWS shapes and would judge an Azure estate by them.
- **Posture by cloud** (`GET /org/clouds`, `PlatformService.clouds`): per provider in the caller's workspace, the scopes, how many a scan covers (a scope under a scanned root is covered without a payload of its own), the fold of their summaries, severities and paths, and the mean posture over the stored scans. None where nobody scanned: an unscanned cloud has no posture, not a perfect one; `aggregate_overview`'s 100.0 for an empty estate is the AWS org view's own and is not repeated. Scopes are listed worst posture first, under a declared cap (`capped`).
- **The console.** `frontend/src/lib/scopes.ts` is `cnapp_ref`'s scope-uid grammar (the prefix table, the kinds, the labels), held to it by `tests/test_console_scopes.py`. The scope switcher lists every cloud's scopes, grouped by provider, each root followed by its descendants, with the connection's status. Overview, Findings, Attack Paths and Inventory read a non-AWS scope through the scope views and render `NotScanned` in place of their data when the hub says `scanned: false`. Under a non-AWS scope every other screen shows a notice (`AppShell.ScopeGate`, over the explicit allowlist `SCOPE_AWARE_ROUTES`) instead of a request that would 404 and read as "no data". The org Overview gains a posture-by-cloud panel once a second cloud is connected; an AWS-only estate's Overview, the AWS strings, fixtures and routes are byte-identical.
- **Sample mode.** `scripts/gen_scope_samples.py` scans the GA gate's synthetic estate (seed 7) and the fake cluster through the hub's real scope-scan path, as the demo seeder does, and writes the scope views and the cloud roll-up as fixtures; `--check` fails when they drift, and `tests/test_console_scopes.py` runs it. SAMPLE == LIVE by construction.
- **Done since (2026-11-26):** a provider filter on the org Findings, Attack Paths and Cloud Assets lists (every cloud's rows reach them); the cross-cloud view's `computed_at` on screen; a Kubernetes connect form and a scan button with a cadence on Cloud Connections; blast radius and the Graph Explorer for a non-AWS node.
- **Not yet:** the rest of the AWS-only screens under a non-AWS scope, which `ScopeGate` names; WQL saved questions on a non-AWS graph (the query route reads AWS account graphs).
- **Done since (2026-11-26):** the Clusters screen (fleet, namespaces, workloads), labels on any scope (schema v53) and the nodes read (D37); `docs/claude/multicloud-kubernetes.md`.

**Progress: compliance, first half** (branch `feat/phase1-compliance-nist`). The NIST universe widened from 39 controls to 42: IA-8, AC-20 and CA-3 (decision #8).

- **The universe is derived, not declared.** `compliance/crosswalk.json` may reference only a NIST control that some check carries (`aws_live_scanner._nist_universe_from_map`), so widening it meant finding the checks that had carried a neighbouring control for want of the right one, not adding three names to a list. Eight AWS checks moved: a grant to an account outside the estate (S3-10, KMS-04, LMB-14, EXTACCESS-02, NHI-04) was tagged access enforcement (AC-3, AC-6) when NIST calls it the use of an external system, **AC-20**; a peering into another account's VPC (VPC-06) and a subscription delivering into another account (SNS-04) were tagged boundary protection and transmission security when NIST calls them an information exchange between systems, **CA-3**; a role trusting a workload-identity issuer with no subject condition (NHI-05) was AC-3 when the principal it authenticates is non-organizational, **IA-8**. The public and mixed cases (EXTACCESS-01, CNT-03, SEC-05, VPC-07, SNS-03, COG-05) stay where they were, and a test says why. On Azure, open guest invitations (AZ-ENT-05) carry IA-8 and the external-CI federated credential (AZ-PATH-06) carries AC-20; the Azure tags do not feed the universe, they feed the derived scorecard of an Azure scan.
- **84 new edges, each with its basis in its note.** Read from a primary source, and cited on the edge: NIST's 800-53-to-ISO/IEC 27001 mapping (SP 800-53 Rev 4 Appendix H) carried to the 2022 Annex A through ISO's correspondence, for the five ISO frameworks; NIST's CPRT data for SP 800-171 Rev 3, which names AC-20/(1)/(2) as 03.01.20's source controls and CA-3 as 03.12.05's; SP 800-171 Rev 2 Appendix D for CMMC Level 2 (3.1.20 and 3.1.21 from AC-20); NIST's Moderate baseline (CPRT), which the FedRAMP Moderate baseline contains; and CTID's 800-53 Rev 5 to ATT&CK 14.1 mapping, from which the cloud-matrix techniques were taken. Judged from the control text, and the note says so: CSF 2.0, PCI DSS 4.0.1, SWIFT CSCF, NYDFS 500, DORA, MAS TRM, HIPAA, HITRUST, GDPR, CCPA, PIPEDA, CSA CCM v4 and CIS Controls v8.1 (both publishers' mapping workbooks are behind a login), the AWS pillars, BSI C5, COBIT, Cyber Essentials, the Essential Eight, NIS2, NCSC CAF, TISAX, IEC 62443-3-3 and the CRA. No high tier without a document read.
- **What the sources rule out is recorded as absence.** SP 800-171 Rev 3 has no IA-8 (federal-only in NIST's tailoring), CMMC Level 2 has neither IA-8 (FED) nor CA-3 (NFO, Rev 2 Appendix E), and the Essential Eight, Cyber Essentials, IEC 62443 and the CRA have no external-system or interconnection requirement to point AC-20 or CA-3 at. `tests/test_nist_universe_widening.py` asserts the absences as well as the edges.
- **AWS output changed, deliberately.** Eight checks carry a different NIST control in every report and in the native scorecard, so the goldens were regenerated (`tests/test_aws_golden_parity.py --update`); nothing else in them moved. The console's bundled crosswalk (`frontend/public/sample/crosswalk.json`) is the compliance file again, byte for byte, and a test keeps it so; it had drifted eleven frameworks behind.
- **Not done:** the second half (MCSB, FedRAMP High, the Well-Architected pillars, DORA concentration risk), and the OLIR crosswalks NIST publishes behind its catalogue application (CSF 2.0 and ISO/IEC 27001:2022 to 800-53 Rev 5), which would lift the CSF and ISO edges from judged and transitive to read; they are not downloadable without the catalogue's client.

### Phase 2 · GCP + cross-cloud (≈64 ew, months 8–12)

**GCP P0–P2 (40 ew → ~370 checks).** This was re-costed from 31 ew: its evaluator is as XL as Azure's.

**Progress: GCP slice 1 (CSPM through Cloud Asset Inventory).** Built on `main` after the
Azure CIS work; the research behind it (open-source and commercial catalogues, Google's
detectors and constraints, 35 GCP attack paths) was consolidated first and the checks built
from it.
- **Client factory and inventory:** `providers/gcp_client.py` (explicit credentials, hosts
  from the registry, read-only scope, identity asserted) and `engine/gcp_inventory.py`
  (71 CAI families, projects first, every page followed, denied is a gap).
- **356 `GCP-` checks** in ten family modules, each proven to PASS and FAIL on the fake
  estate (`tests/_fake_gcp.py` + `tests/_fake_gcp_ext_*.py`), through the plugin
  conformance suite (`tests/test_gcp_plugin.py`).
- **CIS GCP Foundations 5.0.0** mapped in full (`engine/gcp_cis_map.py`, 80 of 93 decided
  by a check, 12 blocked, 1 process); `CIS-GCP` registered; `docs/CIS_GCP_BENCHMARK.md`
  generated.
- **Not yet (the rest of P0–P2):** `gcp_effperm` and the escalation catalogue on
  `cnapp_access`, the exposure oracle (hierarchical firewall policies, load balancers,
  Cloud Armor, IAP, PSC), toxic paths #1–8, `getEffectivePolicy`, the ACCESS_POLICY and
  OS_INVENTORY content types, the bought signals (SCC, Artifact Analysis, OS Config, SDP),
  the REST WIF broker and onboarding console, the field-freshness re-read of CRITICAL
  inputs, and GCP adversarial verification against a live sandbox.

**Progress: GCP slice 2 (field shapes and the live validator).** The catalogue's accuracy
on a real estate was unmeasured, and the fixtures could not measure it. Now every field
path the checks read is resolved against Google's discovery documents
(`tests/test_gcp_field_shapes.py`; 622 paths over 61 asset types), which found the Cloud
Functions and Cloud Run checks reading shapes Cloud Asset Inventory does not serve.
`scripts/validate_live.py --provider gcp` runs against a sandbox with an explicit key, or
offline over a saved snapshot, and reports record versions against the mapping, unconfirmed
field reads and WARN-only checks. **Open: the live run needs a sandbox project the owner
provisions.**

**Progress: GCP slice 3 (OS vulnerabilities from VM Manager).** The first bought signal of
§6.2 and the own match beside it, under the unchanged `roles/cloudasset.viewer` grant:
Google's per-instance vulnerability reports (`osconfig.googleapis.com/VulnerabilityReport`)
and the `OS_INVENTORY` content type matched through the AWS side-scan's OSV pipeline
(`engine/gcp_osvuln.py`, `GCP-VULN-01..04`; CIS 4.12 unblocked). The scan now carries a
graph: a `GceInstance` node per instance and `HAS_VULN` edges in the AWS shape, ready for
the access graph to join. The own match's binary-versus-source package-name gap is stated
on every result rather than papered over.

**Progress: GCP slice 4 (the access graph and the toxic paths).** `engine/gcp_graph.py` on
`cnapp_exposure` (external address AND the firewall, hierarchical policies before VPC rules,
lowest priority first, deny wins a tie, implied deny; undetermined when a policy's rules are
not stated), `cnapp_access` (custom roles by permission, predefined roles by table, an unknown
role UNDETERMINED, deny policies UNREADABLE and named, the key-creation constraint a ceiling)
and `cnapp_correlate` with the GCP vocabulary. `GCP-PATH-01..08` decided by reachability; the
gate (`tests/test_gcp_gate.py`, `tests/_synthetic_gcp.py`: eight paths and 29 decoys, each in
a project of its own, 12 seeds) is green. Of §6.2's eight: #1 (exposed VM → privileged
account → project), #3 (public serverless → account → data or admin), #5 (a provider with no
attribute condition → owner) and #7 (a public classified bucket) are drawn; #2 (a leaked
key's impersonation chain has no internet entry), #4 (GKE RBAC → workload identity needs the
Kubernetes plane), #6 (Agent Runtime / Workbench) and #8 (domain-wide delegation) are not.
**Not drawn yet:** L7 fronts (backend members are not in CAI), Cloud Armor, IAP, PSC, deny
policies, group expansion.

**Progress: GCP slice 5 (Security Command Center detections).** The first bought signal,
push-only: findings exported to Pub/Sub are posted to `/scopes/{uid}/detections`,
normalised (`engine/gcp_cdr.py`, no SDK), joined to the graph by their own Cloud Asset
Inventory name, folded as `THREAT_ON` and re-ranked with the GCP vocabulary over every
project admin; a finding on a path or on a classified store is an incident. A source of
another cloud is refused. Pulling findings (google-cloud-securitycenter) is a D15 amendment
for the owner; Artifact Analysis waits on it too.

**Progress: GCP slice 6 (the reads beyond Cloud Asset Inventory).** `engine/gcp_reads.py`
declares three GETs and `providers/gcp_client.ApiReadSource` sends nothing else: the
effective organization policy (`getEffectivePolicy`, which settles every "not established"
WARN the set-policy walk leaves), a project's Access Approval settings, and the Workspace
directory's users (opt-in per connection, through domain-wide delegation on a key
credential). `GCP-GOV-01..03` own CIS 2.16, 1.3 and 1.1.2; VPC Service Controls perimeters
are collected (`GCP-VPCSC-01/02`) and credited on the graph as a CONDITION on reads from
outside and on public settings inside, never on a database's public address. 373 checks;
CIS 5.0.0 is 84 by a check, 8 blocked (1.1.1, 1.4, 2.2 wait on directory facts the API does
not state; 2.15 Access Transparency has no API; 7.4 on Sensitive Data Protection).
- **Onboarding and collection:**
  - The REST WIF broker with a session-name nonce pin.
  - The Cloud Asset Inventory collector, with a field-freshness contract: inputs to a CRITICAL path are re-read from the service API first.
  - The CIS GCP 5.0.0 map, including the renumbering registers.
- **Analysis:**
  - Full `gcp_effperm` and the escalation catalog.
  - The full exposure oracle: hierarchical firewall policies, load balancers, Cloud Armor, IAP and Private Service Connect.
- **Bought signals:** SCC, Artifact Analysis, OS Config, SDP and Activity Analyzer.
- **Coverage:** DSPM (SDP profiles), AI-SPM (Agent Platform/Vertex), GKE via CAI, CDR and forensics.
- **Attack paths:** toxic paths #1–8.

**Cross-cloud (8 ew):**
- **The stitcher (5 ew).**
  - It matches token sources (issuer, subject, holder) against federation trusts (issuer, audience, subject pattern, target, conditions).
  - It includes the Entra → GCP Workforce mapping.
  - An unscanned scope becomes an open trust boundary marked "not established", never invented and never treated as clean.
- **AWS Identity Center assignments and the SCIM group join (3 ew).**
  - `_check_identitycenter` today reads only permission-set inline policies (`aws_live_scanner.py:13562-13600`).
  - The new collection ran behind an opt-in flag until contract v2, which turned it on (decision #7).

**Progress: cross-cloud slice 1 (the stitcher, workload federation).** `engine/cnapp_stitch.py`
unions a workspace's AWS account graphs and non-AWS scope graphs and draws the edges no
single scan can: from what can mint a token to what accepts it. The trust is always read
from the accepting cloud (decision #6): an AWS role's trust policy, an Azure federated
identity credential, a Google workload identity pool provider.
- **The rules.**
  - An exact issuer and subject matched to a scanned identity is a proven edge.
  - What is not evaluated (an attribute condition, another claim, a Deny statement) makes
    the edge CONDITIONED.
  - A trust naming an issuer nothing connected holds is an OPEN TRUST BOUNDARY: listed as
    not established, never a path, never clean.
- **Public issuers.** GitHub Actions, GitLab CI and the like are one shared node per
  (issuer, subject). A trust that admits ANY subject of one is internet-exposed. A pinned
  subject starts no path and is reported with what it reaches. A trust pinned by a test
  that is not evaluated (a provider's attribute condition) draws no edge at all.
- **Pairs drawn.**
  - Azure identity → AWS role, and → Google provider.
  - Google service account → AWS role, and → Azure federated credential.
  - AWS account → Google AWS provider.
  - Kubernetes ServiceAccount → AWS role and → Google provider (conditioned: the pod's
    audience is not evaluated). → Azure stays in `engine/cnapp_join`, which decides the
    audience per pod.
  - A CI subject → any of the three.
- **What each scan now states.**
  - **GCP:** each provider's kind, AWS account, attribute condition and whether it is
    active; each listed service account's unique id; and the edges of a provider that
    admits nobody the scan can name, marked `gate="provider"` so the stitcher can lift
    them.
  - **Azure:** the tenant of every principal, and an app registration's federated
    credentials on its service principal.
  - **AWS:** each role's OIDC trusts (`federated_trusts`). The scanner and CLI recorded them
    only with `--federation-facts` until contract v2 (decision #7) turned them on; the
    golden harness pinned the off state until then. The deployed hub records them by default
    (`CNAPP_AWS_FEDERATION_FACTS=0` turns it off): the owner delegated this on 2026-11-17,
    because a cross-cloud view that is incomplete by default is the wrong default, and the
    prop is additive and changes no finding. Without it, the stitcher still reads the trusts
    IAMPE-23 already puts in the graph (a public issuer with an open or wildcarded subject),
    but only as a class: such an edge is CONDITIONED whenever the trust carries any
    condition, because which condition is not recorded. An account scanned without the
    facts is named in the view's coverage, and the view is then not complete.
- **The hub.** `GET /org/cross-cloud/attack-paths` now joins AWS accounts too, per
  workspace and never across one (decision #15). It returns `federation_edges`,
  `shared_subjects`, `open_boundaries` and `choke_points` beside the paths. The
  materialised estate carries a view version, so an estate the older view stored is
  recomputed.
- **The gate, first half** (`tests/test_crosscloud_gate.py` over
  `tests/_synthetic_crosscloud.py`): twelve planted shapes and sixteen one-link-broken
  decoys over 16 seeds. The returned paths equal the planted set exactly, and the unmatched
  trusts equal the decoys' boundaries exactly. "GitHub OIDC → AWS + GCP admin" is one
  shared node, internet-exposed, and the top choke point.
- **Adversarial review (2026-11-17).** A read-only review found 13 confirmed defects and
  2 suspected ones, with no leak across workspaces. All are fixed, each pinned by a test
  named `test_r<N>_...` in `tests/test_cnapp_stitch.py` or
  `tests/test_cross_cloud_stitch_hub.py`:
  - **Over-claims in reading an AWS trust policy:** a Deny on `Principal: "*"` or through
    `NotPrincipal` was not seen; `NotAction` read as an allow; a `StringEquals` beside a
    `StringLike` read as two ways in, where AWS ANDs them; a literal `"*"` subject landed
    on the "any tenant" node; patterns were matched with `fnmatch`, whose `[...]` AWS does
    not have.
  - **Without the facts,** an "open" trust carrying another condition was drawn as proven.
  - **False cleans:** with the facts on, `repo:*` became a pinned node and its internet
    path vanished; a wildcard action (`sts:AssumeRole*`) dropped the trust; a Kubernetes
    ServiceAccount trusted by an app registration drew nothing; an account scanned
    without the facts read as fully assessed.
  - **The hub:** on a hub with no workspace store, scope partitions overwrote each other
    and a scope vanished from the answer; a re-bound account kept its old join until a
    rescan.
  - **Robustness:** one malformed stored prop crashed the whole estate.
- **Not yet.**
  - The second gate path, "Entra group → admin in three clouds": it needs the AWS Identity
    Center assignments and the SCIM group join (above), and the Entra → GCP Workforce
    mapping.
  - A pool member narrowed to one subject is not matched per source: its edge stays
    conditioned.
  - SAML trusts, Google `x509` and `saml` providers, and AWS outbound federation into
    Azure (§13, unverified) are not stitched. The provider kinds are listed as open
    boundaries.
  - The China cloud's Entra v1 issuer host is not verified, so a trust naming it stays an
    open boundary.
  - The console has no cross-cloud screen yet: the API is the consumer.
  - A flexible Azure credential (a claims-matching expression) is not a trust the
    stitcher can match, and is not listed as an open boundary; AZ-PATH-06 reports it.
  - Entra issues a token only for a resource registered in the tenant. An "any identity of
    the tenant" edge assumes the audience the trust asks for is one; that is not read.
  - Issuers are compared lower-cased. The clouds compare an issuer's path exactly.

**Progress: cross-cloud slice 2 (the shared identity provider).** One Entra group, followed
into every cloud that grants it access, and reported with the admin terminals it reaches
in each. `engine/cnapp_stitch.stitch_groups` does the join.
- **The join is an equality, not an assumption.** Nothing documents that a provisioned
  group's id is the Entra object id (§13). So a group is joined only when the id the other
  cloud stores EQUALS the object id of a group a connected directory read: an Identity
  Center group's external id, or the group id in a Google workforce pool binding. The
  external id's `Issuer` is never read.
- **Only people pass through a group.** Identity Center and workforce pools are how people
  sign in. The Azure graph draws a member's edge into the group from a user only, so no
  exposed workload in the group is carried into AWS or Google Cloud. Nothing in the graph
  exposes a person, so a group starts no internet path: it is a row, with its reach.
- **What each scan states.**
  - **Azure:** an `EntraGroup` node per group whose members were read, with what it holds:
    its own roles, those of every read group it is nested in, and a tenant-wide Global or
    Privileged Role Administrator assignment. A role that could not be decided stays on
    the node as `undetermined`.
  - **AWS (on by default since contract v2; `--no-identity-center` or `CNAPP_AWS_IDENTITY_CENTER=0` turns it off):**
    `IdentityCenterGroup` nodes with their external ids and (account, permission set)
    assignments, under an `IdentityCenterInstance` node that says what was read. Three
    new read calls, granted in both role templates: `sso:ListAccountAssignments`,
    `sso:ListAccountsForProvisionedPermissionSet`, `identitystore:ListGroups`. Run it in
    the management or delegated-administrator account.
  - **GCP:** a `GcpWorkforceGroup` node per workforce pool group an allow policy names,
    read from the IAM policies already collected. No new asset family and no new grant.
- **The hub** returns `shared_groups` (widest first), each with `providers` (proven),
  `providers_conditioned` and `undetermined` per cloud. `coverage.identity_center` says
  whether any scan read Identity Center; a read that was started and could not finish
  makes the view incomplete.
- **The gate, second half** (`tests/test_crosscloud_gate.py`): one planted group reaches
  admin in AWS, Azure and Google Cloud; five decoys (a wrong id, another permission
  set's role, a look-alike role outside the reserved path, an unconnected account) reach
  no further; no group and no Identity Center or workforce node is on any path.
- **Adversarial review (2026-11-18).** A second read-only review found 12 defects, mostly
  false cleans, and no leak across workspaces. All are fixed and pinned as
  `test_r2_<N>_...`: a Global Administrator group had no admin edge; a nested group did
  not inherit its parent's roles; an undecided role read as "reaches nothing"; the view
  could not say Identity Center was never read; a role merely NAMED like Identity
  Center's was credited to the group; a throttle was recorded as a missing grant, under
  SSO-01; one group scanned from two accounts lost its assignments; a listing cut off at
  100 pages read as complete.
- **Not yet.**
  - Groups that hold no Azure role and no privileged directory role are not read by the
    Azure scan, so a group that is admin only in AWS or Google is an open boundary.
    Reading every group needs a wider Microsoft Graph consent: the owner's call.
  - Direct USER assignments in Identity Center are not followed (a user's external id is
    not an object id by default).
  - `member_count` and `user_count` are the group's TRANSITIVE members. Whether Entra's
    provisioning to Identity Center carries nested members is not verified (§13).
  - Workforce pool members that are a whole pool, an attribute set or one subject are not
    matched: they name no group another cloud could share.
  - Okta and other identity providers (decision #14).

**Progress: the Phase 2 remainder (five slices, branch `feat/phase2-remainder`).**

- **A console screen for the cross-cloud view.** `routes/CrossCloud.tsx` (`/cross-cloud`)
  draws the hub's join: paths with one lane per cloud and a marker on the hop that crosses
  a trust boundary, where to cut, shared subjects, shared groups, the matched trusts and
  the open trust boundaries (dashed). The view's coverage is at the top, in the hub's own
  terms, before any count. The hub now states the kind and cloud of every node the view
  names (`nodes`), so the screen never sorts a node by the spelling of its id. Logic in
  `lib/crosscloud.ts` (vitest); the sample fixture is the hub's own answer
  (`scripts/gen_scope_samples.py`).
- **GCP onboarding.** `POST /connections/gcp` (`PlatformService.connect_gcp`), the console
  form (`components/GcpOnboarding.tsx`, `lib/gcpOnboarding.ts`) and the customer module
  `deploy/gcp/terraform`.
  - Keyless: the hub presents its own AWS-signed token to the customer's workload identity
    pool provider (`hub/cnapp_federation.GcpAssertions`, one token supplier per provider).
    The provider lists the hub's audience explicitly, so nothing relies on a default. A
    hub with no identity of its own refuses to create a keyless connection it could never
    use. `CNAPP_GCP_KEYLESS=0` turns the keyless path off.
  - With a key: the key is checked to belong to the named account before it is stored,
    kept behind a secret reference and never returned. The Workspace directory opt-in is
    accepted on a key connection only.
  - The module grants `roles/cloudasset.viewer` and one read-only role per read declared in
    `engine/gcp_reads.READS`; `tests/test_gcp_onboarding.py` fails when a declared read has
    no role. It creates no key.
- **The rest of the GCP access graph: GKE Workload Identity** (§6.2 path #4, the cloud
  half). A binding on a service account that names a Kubernetes ServiceAccount of the
  project's workload pool is read from Google's side (`gcp_graph.parse_gke_member`, both
  member forms). The cluster reaches the account only CONDITIONED in Google Cloud. Across
  clouds the trust is stated once per cluster of the pool, with that cluster's issuer, and
  the stitcher joins a connected cluster to it by the equality of the two issuers
  (`BASIS_GKE`). GKE exchanges the token itself, so the pod's audience is not a condition
  on that edge. A set of the pool's identities, and a pool none of whose clusters is in
  the inventory, are open trust boundaries that say why. The cross-cloud gate plants the
  shape and two decoys.
  - **Still not drawn**, stated and not approximated: L7 fronts, Cloud Armor, IAP, PSC,
    IAM deny policies, group expansion, human principals, domain-wide delegation and the
    leaked-key path.
- **The Kubernetes adapters** (`engine/k8s_adapters.py`).
  - **OpenShift:** security context constraints are read where the API server serves
    `security.openshift.io` (an adapter read, kept out of `RESOURCES` so the EKS path does
    not change). `K8S-OCP-01/02/03` report a constraint that allows privileged containers,
    host access or any user id and that everyone, or every service account, can use,
    through the constraint's own lists or an RBAC `use` rule. A namespace-scoped grant is a
    WARN. On any other distribution each check is one "not applicable" row and no gap.
  - **GKE and Autopilot:** a connected cluster is named as the GKE cluster it is
    (`cnapp_stitch.cluster_links`, `managed_clusters` in the view), by issuer equality.
    Autopilot is the cloud's statement, never inferred from the cluster.
  - **Rancher:** said on positive evidence (a pod of the `cattle-cluster-agent` Deployment
    in `cattle-system`) as a scan caveat: Rancher is who else administers the cluster, not
    a distribution, and it is never scored.
  - **A claim carries its evidence** (`ClusterInfo.evidence`).
  - **Not claimed: OKE and ACK.** The evidence that identifies them is on Node objects,
    and the reader role does not list nodes. They stay `generic`.
- **Compliance, second half (in part), and module disposition, first half.**
  - `NIST-800-53B-HIGH` joins the crosswalk: all 42 controls of the universe were looked
    up in NIST's own OSCAL profile of the High baseline, and each edge cites that file.
    The AWS goldens moved for it (one more derived framework, 40 to 41, and the digest).
  - **FedRAMP High is not claimed.** Its baseline could not be read from a primary source,
    and it is not the NIST list. A test asserts the absence.
  - **Not done:** MCSB, the Well-Architected pillars and DORA concentration risk.
  - `engine/cnapp_dispositions.py` states, per capability (machine identity, unused
    access, ownership, end of life) and per provider, what the provider's own checks
    establish and what they do not. `GET /scopes/{uid}/summary` carries it as
    `capabilities` for a non-AWS scope. A capability whose checks reached no verdict in a
    scan is not established, never clean. No new check was written for it: it names the
    ones that already decide part of each question.

**Kubernetes P3 remainder and P4 (8 ew → ~143 checks):**
- Adapters for GKE/Autopilot, OKE, ACK, OpenShift SCC and Rancher.
- Running-digest inventory joined to the registry side-scan, with GAR through the cloud transport.
- Node OS/EOL view; image signature checks.

**Compliance, second half (4 ew), and module disposition, first half (4 ew):** see §6.6. That covers NHI, unused-access, ownership and EOL for Azure and GCP.

**Gate:**
- In the synthetic estate, the "GitHub OIDC → AWS + GCP admin" and "Entra group → admin in three clouds" paths are found, with their choke points named.
- GCP adversarial verification and the GCP live sandbox.

### Phase 3 · OCI + depth (≈82 ew, months 12–17)

**OCI O0–O6 (22 ew → ~245 checks):**
- **Onboarding:**
  - An API-key service user with a scoped `read all-resources`, excluding `OBJECT_READ` and `SECRET_BUNDLE_READ`.
  - A nonce in the policy description; a Resource Manager stack.
  - Keyless options: cross-tenancy endorse/admit, or instance principal.
- **Analysis:** the policy-language evaluator and dynamic groups. The exposure oracle treats security lists and NSGs as a **union**, unlike AWS's intersection.
- **Bought signals:** Cloud Guard, Vulnerability Scanning, Data Safe, and Security Zones as a compensating control.
- **Coverage:** OKE, OCIR, Functions, PARs, Autonomous DB and Generative AI.
- **Shared code:** the Identity Domains collector is shared with the SSPM tool.

**Depth:**
- **Azure C (25 ew → ~520 checks):**
  - Our own disk side-scan.
  - Windows patch posture.
  - AI-SPM, forensics and flow logs.
  - azurerm/Bicep remediation-as-code.
  - Bicep in code-to-cloud and in the IaC scanner.
  - Lighthouse mode.
  - *Azure China has moved to the China edition.*
- **GCP P3 (16 ew → ~500 checks):**
  - Disk side-scan and Artifact Registry Tier-B pull.
  - VPC-SC and Assured Workloads.
  - DWD via Workspace evidence.
  - CIS GKE.
  - Least-privilege generation.
  - `google_*` IaC rules.

**Breadth (14 ew):**
- Non-AWS IaC rule packs (6).
- Serverless code side-scan (4).
- Module disposition, second half (4).

See §6.6 for all three.

**Marketplaces (5 ew):** see §9.

**Optional:** OCI volume side-scan (4 ew).

**Gate:**
- OCI's six toxic paths are found.
- A permission-table drift test: an unknown resource type gives CONDITIONED.
- A test fails if the `read` exclusions are ever lost.

### Phase 4 · Alibaba International + breadth (≈40 ew, months 17–19.5)

**Alibaba A0–A6 (21 ew → ~225 checks):**
- **Onboarding:**
  - STS AssumeRole with the native `sts:ExternalId`.
  - `ReadOnlyAccess` plus an explicit data-read Deny, extended after diffing the policy.
  - Hub identity via OIDC.
  - Resource Directory fan-out through an ROS StackGroup.
  - Refuse `ResourceDirectoryAccountAccessRole`.
- **Collection:** one generic `tea_openapi`-equivalent REST signer.
- **Residency guard:** refuse export unless the operator attests a legal transfer mechanism.
- **Analysis:**
  - Effective permissions reuse the AWS evaluator.
  - The exposure oracle covers EIP, DNAT, CLB/ALB/NLB, security groups, network ACLs and the IPv4 Gateway.
- **Bought signals:** SAS (including agentless CWPP and AI-SPM), ActionTrail, Cloud Config and Data Security Center.
- **Coverage:** ACK/RRSA, ACR, Function Compute, PAI/Model Studio.

**Progress: Alibaba A0, first slice (2026-11-29).** The provider plugin and two checks; details in `docs/claude/multicloud-alibaba.md`.
- **Built:** `providers/ali_plugin.py` (registered) and `providers/ali_client.py` (the only importer of the official SDK, D15: `alibabacloud_ram20150501` 1.5.0 and `alibabacloud_sts20150401` 1.2.0, so collection follows §4.9, not the REST signer named above). The RAM users of one account, their logon profiles, MFA devices and AccessKey pairs; `ALI-IAM-01` and `ALI-IAM-02`.
- **Onboarding as designed, in part:** every session is `sts:AssumeRole` with the ExternalId, the assumed account is checked before any read, and `ResourceDirectoryAccountAccessRole` is refused. The scanner policy is the four RAM actions the reads use, which is narrower than `ReadOnlyAccess`.
- **Not as designed, for the owner:** the hub's own identity. Only an AccessKey pair works (DEGRADED, §3 principle 3). `oidc_role` is built to the SDK's API and refused because the hub has no token source (§13: whether Alibaba accepts the hub's AWS-signed token is still open); `ecs_role` is refused. The ExternalId is read from a secret the operator stores; the hub does not mint it yet.
- **Refused:** the China site, and any mainland China STS region.
- **Not yet:** everything else in this block, the gate, and CIS mapping (no CIS number is cited).

**Kubernetes P5 (4 ew → ~149 checks):**
- An air-gap collector producing signed snapshots (the vendored Ed25519 already signs, `aws_ed25519.py:107`).
- Tetragon ingest and a node shim.
- Runtime-evidence ranking. It up-ranks on observed use. It down-ranks only after 14 or more days of a fresh sensor, and never below the conditioned band.
- VAP remediation-as-code.

**Breadth (15 ew):**
- OCI and Alibaba CDR rules over Audit and ActionTrail (4).
- CI/CD security (3).
- API security (4).
- Secrets in code (2).
- Risk feed and the FAIR adapter (2), see §10.

**Gate:**
- Alibaba's six paths are found.
- The residency guard refuses an unattested export.
- Every breadth module passes the plugin conformance suite.
- No AWS-only module reports PASS on a non-AWS scope (§6.6).

### On demand · China edition (≈6 ew)

Azure China (3) and Alibaba China (3):
- In-country hub packaging.
- Chinese UI strings.
- An MLPS 2.0 crosswalk that ingests Cloud Config's Level-2/3 packs. Never claim "MLPS-compliant".

**Prerequisite:** decision #11 (legal entity, in-country hosting, legal opinion).

### Effort roll-up

| Stream | ew | New checks |
|---|---|---|
| Fix-first | 3 | — |
| Foundation (F1–F15) | 48 | — |
| Cross-cutting: graph rows 4 · stitcher 5 · IdC/SCIM 3 · console 6 · compliance 8 · marketplaces 5 · risk feed 2 | 33 | — |
| Breadth: IaC 6 · CI/CD 3 · API security 4 · secrets-in-code 2 · serverless code 4 · module disposition 8 · OCI/Ali CDR rules 4 | 31 | IaC and API rule packs |
| Azure (A 16 + B 30 + C 25) | 71 | ~520 |
| GCP (P0–P2 40 + P3 16) | 56 | ~500 |
| Kubernetes (P0–P5) | 27 | ~150 |
| OCI (O0–O6) | 22 | ~245 |
| Alibaba International (A0–A6) | 21 | ~225 |
| **Total** | **312** | **≈1,640 (≈2,230 with AWS)** |
| Optional / on demand | +4 OCI volume side-scan · +6 China edition | |

**Phase totals:** 51 + 75 + 64 + 82 + 40 = 312 ew.
- **Overlap removed:** the six reviews overlapped. Provider onboarding is counted only in the provider streams, and Kubernetes connections only in the Kubernetes stream.
- **Verification is included:** each provider estimate carries about 20% for adversarial verification.
- **Compliance is costed at 8 ew** because every check must carry all four frameworks (`aws_checkdef.FRAMEWORKS`).

**Staffing:**
- **The minimum is 5 engineers**, giving about 19–20 months with Azure GA at about month 8. Phases now run back to back, so no month needs more than the team can supply.
- **Critical path:** F1/F5 → `azure_effperm` → graph rows → stitcher.
- **Parallel work:** Kubernetes, the OCI evaluator and the breadth stream run alongside it.

---

## 6. Per-provider detail

### 6.1 Azure

**Onboarding.** A multi-tenant Entra app with admin consent, assigned at the **Tenant Root Group** so new subscriptions inherit it.

- **Confused-deputy guard.** A multi-tenant app can obtain tokens for every tenant that consented to it.
  - Bind a tenant to a workspace **only** through the consent redirect's `state` nonce.
  - Hard-stop on any `tid` mismatch.
- **Main identity:**
  - ARM roles: Reader and Security Reader.
  - Opt-in roles: Key Vault Reader (metadata), Log Analytics Reader, and the AKS Cluster User and RBAC Reader roles.
  - Graph application permissions, all read-only:
    - `Directory.Read.All`, `Policy.Read.All`, `Application.Read.All`
    - `RoleManagement.Read.Directory`, `RoleManagementPolicy.Read.Directory`, `PrivilegedAccess.Read.AzureADGroup`
    - `AuditLog.Read.All`, `IdentityRiskyUser.Read.All`, `IdentityRiskEvent.Read.All`, `SecurityAlert.Read.All`
- **Separate opt-in identities:**
  - *Sampler app*: Storage Blob Data Reader.
  - *Layer-pull app*: AcrPull.
  - *Snapshot role*: two-key, confined to a scanner resource group. It deletes only resources carrying our provenance tag.
- **Lighthouse** is an ARM-only MSSP mode, so the Entra pillar reports NOT_ESTABLISHED there.
- **AKS:** fetching kubeconfig/CA may need `listClusterUserCredential/action`, which returns static credentials when local accounts are enabled. **Verify** this, and prefer an Entra token plus the CA read from ARM.

**Inventory.**
- Azure Resource Graph at management-group scope: `resources`, `resourcecontainers`, `authorizationresources`, `securityresources`, `policyresources`, `patchassessmentresources`. Per-RP calls only where ARG has gaps.
- Effective-NSG and next-hop are POST actions, so MonitorCloud computes exposure itself.
- Throttling:
  - ARG allows about 15 requests per 5 seconds per user.
  - ARM allows a burst of 250, refilling at 25/s per region.
  - A 429 never marks a connection denied.
- Sovereign clouds: a `CloudProfile` each for Public, US Gov and China, each with its own app registration.

**Build vs. buy.**
- **Build:**
  - CSPM, cross-checked against Defender.
  - Effective permissions. Entra Permissions Management is retired (*verify*), and Defender CIEM can't be joined into our graph.
  - Exposure, DSPM, Key Vault, App Service/Functions, AKS (via `k8s_core`) and AI-SPM (Azure OpenAI/Foundry, ML, AI Search).
- **Buy:**
  - Defender's agentless VM and container vulnerability assessment, until our own disk side-scan lands. That side-scan refuses ADE, confidential and Ultra/PremiumV2 disks.
  - CDR from the Activity Log, Entra sign-in/audit/risk, Defender alerts and (optionally) Sentinel.

**Top attack paths.**
1. Internet → VM → managed-identity token from IMDS → Owner/UAA at subscription or management-group scope.
2. MI with `listKeys` → a crown storage account with shared keys enabled. Plain Contributor is enough, and this bypasses data-plane RBAC.
3. A Graph-privileged SP taken over through a stale secret or a non-admin owner → Global Admin → `elevateAccess`.
4. `vaults/write` on an access-policy vault → grant self `get` → stored SP secrets.
5. Public AKS API → privileged pod → node → kubelet identity or workload identity → Owner.
6. An FIC subject that admits `pull_request` or wildcards → Owner at management-group scope.
7. `runCommand`, extension or runbook-edit rights over a workload with a privileged MI.
8. Any of:
   - SQL with `AllowAllWindowsAzureIps` and SQL auth on crown data;
   - public blob containers;
   - a Foundry account with key auth and public access.

**Gotchas.**
- Contributor is effectively admin.
- ARG lags and omits data, so absence there isn't proof.
- Licences gate whole signals (P1, P2, Defender).
- The disk-access SAS is a bearer token: never log it, keep it valid for an hour or less, and `endGetAccess` in `finally`.
- Blueprints retire on 31 Jan 2027, taking their deny assignments with them.
- Basic public IPs are CRITICAL.
- Compliance keys are `CIS-AZURE`, `-COMPUTE`, `-DB` and `-STORAGE`. Bare `CIS` means AWS.

### 6.2 Google Cloud

**Onboarding (all REST):**
1. The hub role calls `sts:AssumeRole` into `OverWatchGcpBroker` with `RoleSessionName=ow-<nonce>`.
2. The GCP STS exchange receives a botocore-signed `GetCallerIdentity`.
3. `generateAccessToken` mints a token for the customer's `overwatch-scanner@` service account.

- **Where the pool lives:** in a dedicated project in the customer's org. The provider condition is pinned to the exact assumed-role ARN including the nonce, which plays the ExternalId's role.
- **Org-node roles:** `browser`, `iam.securityReviewer`, `cloudasset.viewer`, `orgpolicy.policyViewer`, `iam.principalAccessBoundaryViewer`, `accesscontextmanager.policyReader`, `logging.viewer`, `monitoring.viewer`, `serviceusage.serviceUsageViewer` and `securitycenter.findingsViewer`. Pillar roles are opt-in.
- **Never grant:** basic roles, `secretAccessor`, `storage.objectViewer` or `bigquery.dataViewer`.

**Inventory.**
- CAI `ListAssets` at the org, across RESOURCE, IAM_POLICY, ORG_POLICY, ACCESS_POLICY, OS_INVENTORY and RELATIONSHIP.
- Quotas: 100 per minute per project; 800 per minute and 650k per day per org.
- Freshness is the trap:
  - CAI syncs every few hours.
  - IAM data can be up to 7 days stale, and an SA disable can take 48 hours to show.
  - So every check declares the fields it needs and the staleness it accepts, and CRITICAL inputs are re-read from the service API.
- Org Policy comes from v2 `getEffectivePolicy`. An absent policy is **not** proof the constraint is unenforced.
- A VPC-SC 403 becomes a coverage INFO.

**Build vs. buy.**
- **Build:**
  - CSPM. The new SCC Standard tier has no Security Health Analytics for new activations.
  - Effective permissions and exposure.
  - Cloud Run/Functions and Secret Manager.
  - GKE: RBAC and Pods via CAI.
  - AI-SPM.
- **Buy:**
  - SCC v2, listed per location.
  - Artifact Analysis. It goes stale 30 days after an image's last pull, so we flag that.
  - OS Config, SDP and Activity Analyzer.
- **Disk side-scan** (snapshot → disk → ephemeral reader) is a write, so it is two-key opt-in.

**Top attack paths.**
1. Internet → VM with the default compute SA and `cloud-platform` scope → Editor → BigQuery PII.
2. Leaked SA key → `TokenCreator`/`implicitDelegation` chain → org `setIamPolicy`.
3. Public Cloud Run → `secretAccessor` → Cloud SQL.
4. GKE `system:authenticated` RBAC → Secrets → KSA → Workload Identity → GSA with Owner.
5. A WIF provider with no `attributeCondition` → deploy SA → Owner.
6. Exposed Agent Runtime or Workbench → training data, with no Model Armor.
7. A public bucket that SDP finds `GCP_CREDENTIALS` in → path #2.
8. A route to a DWD-enabled SA → Workspace. This stays CONDITIONED without Workspace audit evidence, because no API lists DWD grants.

**Core coupling (F3/F8).** Without the kind-flags migration, GCP paths silently lose their CVE scoring and their public-crown scoring.

### 6.3 Oracle Cloud (OCI)

**Onboarding.**
- **Hosted hub:** one service user per tenancy, with an API key.
  - The hub mints the keypair and stores only its secret ref, so the private key does the ExternalId's job.
  - The grant is `read all-resources in tenancy where all {request.permission != 'OBJECT_READ', request.permission != 'SECRET_BUNDLE_READ'}`.
  - The exclusions are mandatory, because in OCI `read` downloads data. *Verify the negated filter in a real tenancy.*
  - The validator reads its own policy back. It refuses to scan if the grant is broader than `read` or the nonce is missing.
- **Keyless:** cross-tenancy endorse/admit, or an instance principal for a hub in OCI.
  - Endorse/admit has no ExternalId, so the per-workspace nonce lives in the admitting policy's description and is re-read before every scan.
- **Realms:** one hub serves every realm it has connections in (decision #4, D16); a connection's realm decides its endpoints and its credential. The UK Government realm (oc4) is decided when it is built.

**Inventory.**
- Fan out per region from `ListRegionSubscriptions`, building the compartment tree first.
- The Search Service is used only for discovery: it is eventually consistent, so a resource missing from Search is never treated as absent.
- Rate limits are unpublished. Use jittered retry, a token bucket per (tenancy, service), and a coverage ledger.

**Top attack paths.**
1. Default security list with SSH open to 0.0.0.0/0 → KEV CVE → broad dynamic-group rule → `manage policies`.
2. A parent-compartment grant flowing down into prod.
3. A PAR with no expiry, or a public bucket, holding Terraform state or data that Data Safe classified.
4. Public OKE endpoint plus a worker dynamic group with `manage`.
5. A no-MFA user with a stale key and `use groups`, without the Administrators guard → adds self to Administrators.
6. Public API Gateway → a Function's resource principal with `manage object-family`.

**Strategy.** OCI customers run Oracle DB, EBS and Fusion. Together with the owner's EBS scanner (already in RiskOverSight as `oracle-scanner/`) and the Fusion SSPM tool, that gives MonitorCloud an "Oracle estate" story no competitor has. **Move OCI ahead of GCP if an Oracle-estate deal is in the pipeline.**

### 6.4 Alibaba Cloud

**Onboarding.**
- `ReadOnlyAccess` plus an explicit data-read Deny, behind a role that trusts the hub with a native `sts:ExternalId`.
- The hub identity comes from OIDC or the ECS instance role, never a long-lived AccessKey.
- Resource Directory fan-out runs through an ROS StackGroup. The ExternalId *mechanism* carries over; the onboarding *kit* is new (§4.2).

**Effective permissions.** Reuse `aws_effperm`. Resource Directory control policies are the SCP-level analog, and the management account is exempt from them.

**Buy, don't build.**
- CWPP via SAS agentless detection. There is no snapshot-block API, and a disk created from a snapshot attaches only in the same zone.
- SAS AI-SPM, launched April 2025.
- Data Security Center.

**Residency.**
- The China and International sites are separate account systems and legal entities, so run one hub principal per site.
- Metadata from mainland regions contains personal data, so pulling it out of China is a PIPL/DSL cross-border transfer.
- The default is therefore a **self-hosted hub in China**, together with the residency guard.

**Top attack paths.**
1. Internet → ECS (EIP or DNAT, open security group) → KEV CVE → instance role via unhardened metadata → AdministratorAccess.
2. Root or stale AccessKey with no MFA. Control policies don't constrain the management account.
3. A public OSS bucket, or an RDS whitelist of 0.0.0.0/0, holding classified data.
4. Public ACK API plus a worker role any pod can reach, or a wildcard `oidc:sub` in an RRSA trust.
5. A cross-account `root` trust with no ExternalId, or a compromised management account using `ResourceDirectoryAccountAccessRole`.
6. Public PAI-EAS or Model Studio without guardrails, whose role can read crown OSS data.

**Competition.** Prowler and Steampipe already cover basic posture checks, so MonitorCloud competes on attack paths rather than check counts.

### 6.5 Kubernetes

**Distribution adapters.** EKS, AKS, GKE/Autopilot, OKE, ACK, OpenShift/ROSA/ARO, Rancher, RKE2, k3s and kubeadm.
- A distro is claimed only on positive evidence: `/version` strings, node labels or API groups.
- Otherwise the cluster is `generic`, and distro-specific checks are refused.

**Credentials.** All are short-lived and never stored:

| Distro | Credential |
|---|---|
| EKS | SigV4 presign |
| AKS | Entra token (see the §6.1 caveat) |
| GKE | WIF token |
| OKE | OCI-signed token |
| ACK | Temporary kubeconfig, held in memory only |
| Self-managed | Customer-registered JWT authenticator, or a time-limited token stored as a secret ref |

Kubeconfig **exec plugins are refused**.

**The `overwatch-reader` ClusterRole.**
- `get`/`list` only, and **never `nodes/proxy`**: GET on it gives kubelet RCE with no API audit record.
- Secrets are excluded by default. Whoever holds `list secrets` can read their values, whatever request shape the hub uses. `PartialObjectMetadataList` only stops values from passing through the hub. So the opt-in is documented as a value-read grant.

**Air-gapped clusters.**
- A non-privileged in-cluster collector emits signed snapshots that carry the coverage ledger.
- The hub rejects unsigned snapshots and ones older than 24 hours.

**KIEM primitives.**
- `bind` / `escalate`
- `impersonate`
- create workloads → every SA in that namespace
- `pods/exec`, `pods/attach`, `ephemeralcontainers`
- Secrets `list`
- `serviceaccounts/token`
- `nodes/proxy`
- CSR create and approve
- hostPath PersistentVolumes
- webhook-configuration writes

**Node identity.** Resolved through `spec.providerID`. Pods can also reach it via IMDS when there is no egress policy. *(Built in part, 2026-11-29: `engine/k8s_nodes.py` reads each node's `spec.providerID` by the shapes §13 records, through the `nodes` read D37 granted, and `cnapp_stitch.stitch_nodes` joins the node to the instance when a connected scope's graph holds it. The pod's hop to its node is conditioned unless the pod is `hostNetwork`, because reaching the metadata endpoint is not read. Not built: the instances most nodes run on are not in the cloud graphs yet. The AWS scan draws an instance's profile only for an internet-exposed instance (`aws_live_scanner`, the exposure section), and the Azure inventory reads no scale sets, so those nodes are listed as unresolved, or joined with no identity, and the row says so.)*

**Workload identity.** Edges come from the authoritative cloud-side trust, never from the annotation:

| Mechanism | Authoritative trust |
|---|---|
| IRSA | Role trust (OIDC provider + `:sub`) |
| EKS Pod Identity | Associations API |
| Azure WI | FIC subject. **Built** (Kubernetes slice 3): read per identity through ARM by `engine/azure_federation`, matched to a service account by `engine/cnapp_join` |
| GKE WI | `workloadIdentityUser`, or a `principal://` grant |
| OKE | Workload policy with `cluster_id` |
| Alibaba RRSA | RAM trust on `oidc:sub` |

- A wildcard trust expands to edges from every matching service account.
- An annotation with no matching trust is a "dangling" INFO, with no edge.

**Benchmarks.** Pin each version at build time.

| Benchmark | Version |
|---|---|
| CIS Kubernetes | 2.1.0 (cited as 2.0 until 2.1.0's numbering is verified; Kubernetes slice 2) |
| CIS EKS / AKS / GKE / GKE Autopilot / OKE / OpenShift | 2.0.0 |
| CIS ACK | 1.0.0 (2021, archived by NIST) |
| NSA/CISA hardening guide | v1.2 |
| RKE2 / k3s | SUSE self-assessments only |

Each control declares where it can be determined: the K8s API, the cloud API, the node (collector only), or manually.

**Runtime.**
- Don't build an eBPF probe. Ingest Falco and Tetragon instead.
- Make IMDS addresses per-cloud: Alibaba `100.100.100.200`, Pod Identity `169.254.170.23`.
- A webhook with `failurePolicy: Ignore` earns no credit.

### 6.6 Breadth: AWS-only modules and the rest of a comprehensive CNAPP

Every AWS-only module gets a disposition, so none of them silently does nothing on another cloud. On a scope it doesn't cover, a module emits NOT_ESTABLISHED; the Phase 4 gate checks this.

| Module | Disposition | When |
|---|---|---|
| `aws_nhi` (machine identity posture) | **Neutralise** the classifier; add per-cloud credential/trust readers:<br>• Azure: SP secrets and FICs<br>• GCP: SA keys and WIF<br>• OCI: API keys and dynamic groups<br>• Alibaba: AccessKeys and OIDC | P2 (Azure, GCP), P3–P4 |
| `aws_unused` (dormancy; feeds path down-ranking) | **Port** per cloud from Entra sign-in activity, GCP Activity Analyzer, OCI Audit (*verify*) and RAM last-used. With no signal: NOT_ESTABLISHED and no down-ranking | P2, P3–P4 |
| `aws_leastpriv` | **Port**: GCP (P3), Azure (activity-based role right-sizing), OCI and Alibaba later; otherwise AWS-only | P3+ |
| `aws_remediate`, `aws_pr_remediation` | The plan and minimal-cut logic is **neutral**. Codegen per provider: azurerm/Bicep (Azure C), google (GCP P3), oci/alicloud Terraform (breadth) | P3–P4 |
| `aws_codetocloud`, `aws_offline_scanner` | **Generalise** the IaC index and the rule packs:<br>• Terraform azurerm/google/oci/alicloud<br>• ARM/Bicep, Deployment Manager, ROS<br>• Helm and manifests, running the `k8s_core` rules pre-deploy | P3 |
| `aws_finding_detail` | **Per-provider generated detail files**, required by `CheckDef` | with each provider |
| `aws_ownership`, `aws_scorecard`, `aws_kra`, `aws_sla`, `aws_riskscore` | **Neutral**. Change the account tier to a scope tier | P1 |
| `aws_engine_eol` | **Per-provider EOL data**: Azure SQL/PostgreSQL/MySQL, Cloud SQL, Autonomous DB, ApsaraDB | P2–P4 |
| `aws_easm` | **Feed** each provider's public endpoints into it | P2. **Done (2026-11-24):** Azure and Google Cloud graphs feed it (`/scopes/{uid}/external-surface`, and the fleet view folds every scanned scope in), each with its modelling limits stated; Kubernetes says it is not modelled |
| `aws_ueba`, `aws_siem_correlate` | `siem_correlate` is neutral. UEBA **ports** over each cloud's audit log inside that provider's CDR item, plus own rules for OCI Audit and ActionTrail | per provider; P4 |
| `aws_apisec` | **New per-provider API-gateway posture**: APIM, Apigee/API Gateway, OCI API Gateway, Alibaba API Gateway | P4 |
| `aws_sidescan_lambda` | **Serverless code side-scan**:<br>• Cloud Run and OCI Functions are images, so they go through the registry side-scan<br>• Azure Functions packages and Alibaba FC code are content reads, so they use the opt-in identity<br>• Plaintext secrets in function env vars, which ordinary `get` calls return, are flagged by name and entropy only, and never stored | P3 |
| `aws_copilot`, connectors | **Neutral**. The provider appears in v2 payloads only | P1 |
| SBOM / supply chain | The registry side-scan covers GAR, OCIR and Alibaba ACR, each through its provider's SDK client factory | P2–P4 |
| DSPM classification | AWS: Macie, tags, sampler. Azure: Purview/Defender labels plus sampler. GCP: SDP profiles. OCI: Data Safe for databases, tags and sampler for Object Storage. Alibaba: Data Security Center | per provider |
| CI/CD security (new) | Azure DevOps service connections, the Cloud Build default SA, and OIDC issuers beyond GitHub and GitLab (Bitbucket, CircleCI, Buildkite, Terraform Cloud) as stitcher nodes | P4 |
| Secrets in code (new) | Ingest from the owner's Secrets-Scanner repo, or port it, joined to cloud principals via `aws_ingest_credexp`'s salted-digest pattern | P4 |

---

## 7. Cross-cloud attack paths: the differentiator

| Edge | Evidence (configuration only) |
|---|---|
| GCP/Azure workload → AWS role | A role trust naming `accounts.google.com` or `sts.windows.net` with no `:sub` |
| AWS → GCP | A WIF pool with an AWS provider and no attribute condition |
| AWS/GCP/K8s → Azure | FIC issuer and subject → that identity's role assignments |
| CI OIDC → many clouds | One shared node per (issuer, subject pattern), handled like `internet`. An unconstrained subject on a public issuer counts as internet-exposed |
| Shared IdP | Entra/Okta groups → AWS Identity Center (P2 work package), GCP Workforce, OCI identity domains, Alibaba SAML |
| Data replication | Storage Transfer, Data Factory linked services, BigQuery Omni, Oracle Database@Azure/AWS/Google. Copies inherit the crown classification |
| K8s pod → another cloud | A cluster issuer trusted by another cloud (conditioned) |
| Network | Interconnects, VPNs and peerings |

**Admin terminals:**
- Azure: Owner or UAA at the root management group, and Entra Global Admin.
- GCP: `roles/owner` at the org.
- OCI: `manage all-resources in tenancy`.
- Alibaba: AdministratorAccess.

**Scoring and choke points are unchanged.** A cross-cloud minimal cut usually lands on one trust condition or one CI subject, which is the most leveraged fix the product can recommend.

**Policy ceilings fail open:** Azure deny assignments, GCP deny and org policies, and Alibaba control policies, exactly as SCPs do today.

**No probing.** D4 today covers only AI red-teaming. This plan proposes a **new D-entry: no active probing of customer estates**, in general. It makes "proven from configuration, without touching your estate" a deliberate position against simulation-based competitors.

---

## 8. Compliance

**CIS benchmarks per cloud** (October 2026; pin each at build time):

| Cloud | CIS benchmark version |
|---|---|
| AWS | 7.1.0 (MonitorCloud ships 7.0.0) |
| Azure Foundations | 7.0.0, plus Compute/Database/Storage 2.0.0 (MonitorCloud ships Foundations 6.0.0: 7.0.0's numbering is not public yet) |
| GCP | 5.0.0 |
| OCI | 3.1.x |
| Alibaba | 2.0.x |
| Kubernetes | 2.1.0 |

Each follows the `aws_cis_*_map.py` pattern: mapping-as-data, renumbered and miscited registers, and a decision recorded for every recommendation.

**NIST 800-53 r5 stays the pivot.** `compliance/crosswalk.json` already derives 48 frameworks from it, including ISO 27001:2022, CSA CCM v4, DORA, NIS2, CIS Controls v8 and FedRAMP Moderate.

**Widen the NIST universe beyond its 39 controls**, starting with IA-8, AC-20 and CA-3. Every new edge is source-verified; the last such pass found 9 mapping errors. *(Done: 42 controls; see "compliance, first half" under Phase 1.)*

**Additions:**
- MCSB, both v1 and the v2 preview with its AI domain. Use only as a cross-check against MCSB's own NIST/PCI mappings, which use older revisions.
- FedRAMP High.
- The Azure and GCP Well-Architected security pillars.
- DORA concentration-risk reporting.
- MLPS 2.0, in the China edition only.

**Honest scoring:**
- A control the cloud provider owns reads "inherited, evidence held by the provider", never PASS.
- Unscanned scopes stay in the denominator.
- Cite verified CIS IDs only, because the benchmark text is licensed. Claiming conformance needs CIS SecureSuite membership.

---

## 9. Console, testing, go-to-market

### Console

- **Data contract.** `provider`, `environment`, `scope_uid` and `scope_path` appear on v2 routes and, since contract v2 (decision #7, 2026-11-24), on every stored scan payload and every v1 `/accounts` route that answers a JSON object, AWS included. A v1 route that answers an array keeps its shape and carries none; its object twin is `/scopes/{uid}/<view>` (`?envelope=1` for detections and incidents), and every `/scopes` view opens with the four fields.
- **Navigation:**
  - Cloud Connections, with a wizard per provider. *(Azure's consent wizard is built; a Kubernetes form is not.)*
  - A posture-by-cloud view and a unified inventory. *(Built: Platform slice 2. The scope switcher lists every cloud's scopes; a non-AWS scope has its own Overview, Findings, Attack Paths and Inventory.)*
  - A provider filter on every list. *(Not yet: the org-scope lists are AWS-only.)*
- **Attack paths:**
  - One lane per provider.
  - A marker on every hop that crosses a trust boundary, with dashed lines for open ones.
  - Icons by normalised class plus a provider badge, bundled locally.
- **New tour scenario:** "GitHub repo → admin in AWS and GCP".

### Testing without live accounts

1. **Snapshot recording** at the client-factory seam, with deterministic ID substitution and pinned API versions.
2. **The per-plugin conformance suite.**
3. **The synthetic estate generator**, with planted toxic and cross-cloud paths.
4. **Adversarial verification before each GA:** a false-positive/false-negative hunt, crosswalk source checks, and an egress hunt.
5. **`validate_live --provider`** against owned, deliberately vulnerable sandboxes built with Terraform. Record mode refreshes the fixtures.

### Go-to-market

**Marketplaces:**

| Marketplace | Vehicle | Metering |
|---|---|---|
| AWS | Container | `MeterUsage` (built) |
| Azure | Kubernetes app | Custom meters |
| GCP | Kubernetes app | `ubbagent` (a keyless path is still needed) |
| OCI | BYOL plus private offer | — |
| Alibaba | Compute Nest | `PushMeteringData` |

Air-gapped buyers get a contract SKU.

**Billing unit: the "cloud account equivalent".** Each active scope is weighted by its resource count:

| Resources in scope | Weight |
|---|---|
| 50 or fewer | 0.25 |
| 51–2,000 | 1 |
| Each further 2,000 | +1 |

**Competitive position.** Wiz (Google-owned since March 2026), Orca, Prisma (moving to Cortex Cloud), SentinelOne and Defender are all multi-cloud SaaS. MonitorCloud's edge:
- self-hosted, with zero telemetry proven by tests;
- runs in sovereign partitions: AWS European Sovereign Cloud, Azure Gov/China, OCI government realms;
- never-false-clean;
- cross-cloud choke points derived from configuration;
- MSSP tenancy;
- auditable GPL code.

**Gaps to state honestly** until the phases land: runtime depth, and AI-SPM outside AWS.

---

## 10. Feeding RiskOverSight

MonitorCloud publishes a **versioned risk feed per workspace**. It contains:
- crown-jewel assets, with classification, provider, owner and impact tier;
- attack paths and choke points;
- control effectiveness from `aws_kra`, whose interval pass rates map directly onto FAIR's min/likely/max;
- KEV/EPSS signals and incidents;
- cloud concentration, for DORA.

**Delivery and rules.**
- RiskOverSight **pulls** the feed through the API or the signed evidence bundle, so MonitorCloud adds no egress.
- An optional push goes through the webhook connector.
- Anything unmeasured is left out, never zero.

The SAP and Oracle EBS scanners (`sap-scanner/` and `oracle-scanner/` in RiskOverSight) should emit the same envelope, giving the board one risk register.

---

## 11. Decisions for the owner

| # | Decision | Recommendation |
|---|---|---|
| 1 | Transport | **Decided by the owner: the official SDKs**, confined per provider. Recorded as D15 (§4.9) |
| 2 | Monorepo vs. out-of-tree plugins | **In-tree.** The guards walk the tree, so an out-of-tree plugin would escape them |
| 3 | The "no rename" rule | **Keep it**, extended with provider prefixes. Rebrand the *product strings*, which still say "AWS Security Scanner" |
| 4 | Hub topology | **Decided by the owner (2026-11-01): one hub serves commercial, US Gov and China tenants**, recorded as D16. Sovereignty is per connection: its endpoints, authority and credential. UK Government and the AWS European Sovereign Cloud are decided when they are built |
| 5 | Credentials (§4.10) | Shared secrets are DEGRADED. Asymmetric hub-held keys are acceptable. GCP SA keys are off by default |
| 6 | Graph store | **Postgres** as the system of record, with Neptune as an export only. SQLite runs single-worker |
| 7 | When AWS output may change ("contract v2") | **Shipped (2026-11-24), by the owner's decision ahead of the Phase 2 gate's GCP adversarial verification and live sandbox**, which are not met. One release: Identity Center and federation facts on by default (scanner, CLI, hub), the four provider fields on stored payloads and on every v1 `/accounts` route that answers a JSON object, and EKS → Kubernetes node aliases joined in the cross-cloud view. Check-id aliases (`KSPM-*`/`KIEM-*` → `K8S-*`) are not part of it: each pair must first be shown to test the same thing. The AWS goldens were regenerated for it |
| 8 | Widen the frozen NIST universe | **Yes**, starting with IA-8, AC-20 and CA-3, with source-verified edges |
| 9 | Hosted-hub licence (GPL-3.0 or AGPL-3.0) and a CLA | Your call. Decide before taking external contributors |
| 10 | Provider order | **Ratified:** fix-first → Foundation → Azure (+ Kubernetes in parallel) → GCP + cross-cloud → OCI → Alibaba International. Azure China and Alibaba China only on customer demand |
| 11 | China edition (legal entity, in-country hosting, MLPS) | **Defer** until there's a paying customer and a legal opinion. Covers both Azure China and Alibaba China |
| 12 | Pricing unit | Cloud-account-equivalent bands; K8s clusters billed as scopes |
| 13 | CIS SecureSuite membership | Needed before claiming benchmark conformance |
| 14 | Okta and other IdP connectors | Needed to *prove* shared-IdP edges. Entra and AWS Identity Center are funded in Phase 2; Okta isn't yet costed (≈3 ew) |
| 15 | Cross-workspace stitching | **Never** |
| 16 | New D-entry: no active probing of customer estates, in general | **Yes.** D4 today covers AI red-teaming only |

D11–D13 are already **taken**, and this plan does not reopen them. The one exception is decision #1, which consciously amends the file-allowlist count that D12 and D14 pin.

---

## 12. Risks

1. **The "port AWS properly" trap.** The section-order dependency and 125 importing test files make a full port slow and risky. Mitigation: provider zero plus differential tests.
2. **The guards go blind.** Without the F5 guard extension, every read-only and no-probing ratchet passes over new code without inspecting it. Mitigation: F5 must land before the first provider module, and a mutating stub must fail it.
3. **Memory blow-up** from the identity plane and CVE fan-out. Mitigation: shrink the graph, add the graph rows (v30), and hold the 1M-node budget as a gate for Azure GA.
4. **Never-false-clean across five clouds.** Mitigation: preflight, a coverage ledger and the conformance suite are mandatory, and NOT_ESTABLISHED applies to every AWS-only module (§6.6).
5. **Effective-permission fidelity will vary by cloud**, and three of the evaluators are XL. Mitigation: the conformance kit forces an honest CONDITIONED.
6. **Egress creep through SDKs**, which the owner chose (D15). Mitigation:
   - per-provider SDK confinement and the ban on ambient credentials, both enforced now;
   - one client factory per provider;
   - SDK verbs added to the D4/D11 ratchets;
   - the F15 DNS replay.
7. **Side-scan is a write on every cloud.** Restate the read-only carve-out for each cloud, behind a two-key grant and provenance-guarded cleanup.
8. **Licence provenance** of the MultiCloud tool (the ScoutSuite question).
9. **Legal and residency**:
   - **China (PIPL, DSL, ICP):** the China edition is on demand only.
   - **Assured Workloads:** keeping metadata on the hub may itself be a violation.
10. **Deprecation churn**:
    - Azure renames and retirements.
    - SCC tier changes.
    - Vertex → Agent Platform.
    - Roughly two CIS major versions a year.

    Mitigation: version-pinned maps and provider-neutral check IDs.
11. **Customers withholding grants** (RBAC read, Graph, Data Access logs). KIEM and CIEM will be partial, and the coverage ledger must say so.
12. **Staffing below five engineers** stretches the plan to 23–24 months and pushes Azure GA to about month 10.

---

## 13. Facts to verify before building on them

Pin each one with a Phase-0 contract test or a sandbox spike.

- **Phase 2 remainder (not verified against a live system):**
  - **That Google accepts the hub's AWS-signed token**, and the exact issuer and subject it
    carries. The module takes both as inputs. The subject token type and the form of the
    token-exchange audience were read from google-auth's own source.
  - **That `roles/orgpolicy.policyViewer` and `roles/accessapproval.viewer` carry the two
    declared read permissions.** If one did not, the read is refused and reported as a gap
    with its permission; it is never a pass.
  - **The form of a GKE cluster's OpenID issuer** (`gcp_graph.gke_issuer`). The join is an
    equality with what a connected cluster states for itself, so a wrong form costs an
    open boundary, never a false edge. The older IAM member form was read from Google's
    own Terraform module; the `principal://` form was not read from a quoted page.
  - **That OpenShift grants a security context constraint through the RBAC `use` verb.**
    The constraint's field names and API group were read from openshift/api's type
    definitions. The shipped constraints' own groups were not read.
  - **The `-eks-` build suffix in an EKS version string** (already used before this
    slice). AWS's pages show it only in image tags.
  - **FedRAMP Rev 5 High baseline membership.** Not read; not claimed.
- **OCI:**
  - Does the negated `request.permission` filter exclude data reads?
  - Does endorse/admit work for dynamic groups?
  - Which CIS version: 3.1.0 or 3.1.1?
- **Alibaba:**
  - The IPv4 Gateway route semantics.
  - Whether trust works across the China and International sites.
  - Which CIS version: 2.0.0 or 2.0.1?
- **Federation:**
  - Whether OCI and Alibaba accept AWS IAM outbound-federation JWTs.
  - GCP WIF with an uploaded `jwksJson`, and IAM Roles Anywhere, for on-prem hubs.
- **Shared identity provider (read from the vendors' pages on 2026-11-17, for cross-cloud slice 2):**
  - **Verified: AWS `SecurityAudit` (policy v95) grants every Identity Center read the
    slice needs**, each as a literal action: `sso:ListAccountAssignments`,
    `sso:ListAccountsForProvisionedPermissionSet`, `identitystore:ListGroups`,
    `identitystore:ListGroupMemberships`. `ViewOnlyAccess` (v49) grants none of those
    four. Neither policy uses a wildcard for `sso:` or `identitystore:`. (The slice calls
    the first three; it does not read group memberships.)
  - **NOT verified: that Entra's provisioning to Identity Center carries nested group
    members.** The Azure scan counts a group's transitive members; the counts are labelled
    as that.
  - **NOT verified from a quoted page: the provisioned role's path and suffix**
    (`/aws-reserved/sso.amazonaws.com/`, sixteen hex digits). The stitcher requires both;
    if either were wrong the cost is an open boundary, never a false reach.
  - **Verified: a delegated administrator account can perform Identity Center
    administration**, the identity store included (AWS lists the exceptions, and reads
    are not among them). An ordinary member account is not covered by that statement.
  - **NOT verified: that a SCIM-provisioned group's `ExternalIds[].Id` is the Entra
    group's object id.** AWS says only that it is "the identifier issued to this resource
    by an external identity provider". Microsoft's generic SCIM reference maps a group's
    `objectId` to `externalId`, calls that "only a reference", and the mapping is the
    customer's to edit. So the join is drawn only when the stored id EQUALS the object id
    of a group a connected tenant holds: a match of two 128-bit ids, not an assumption
    about the mapping.
  - **NOT verified: the value of `ExternalIds[].Issuer`.** AWS documents only that it is
    a string. Never match on it.
  - **A user's external id is not an object id by default** (Microsoft's reference maps
    `mailNickname`). Users are not joined.
  - **Verified: Cloud Asset Inventory lists `iam.googleapis.com/WorkforcePool` and
    `WorkforcePoolProvider`**, beside the workload identity types. Its note: "IAM data can
    be stale by up to 7 days."
  - **Verified: a workforce pool group in an allow policy** is
    `principalSet://iam.googleapis.com/locations/global/workforcePools/POOL_ID/group/GROUP_ID`,
    and Google's own examples show a group e-mail as well as a UUID.
  - **Verified as a default only: Entra emits group object ids in the `groups` claim**
    ("By default group object IDs are emitted"), and Google recommends
    `google.groups=assertion.groups`. Both are configurable, so the same equality rule
    applies. Past 150 (SAML) or 200 (JWT) groups, Entra omits the claim altogether.
- **Azure:**
  - The Entra Permissions Management retirement.
  - The NSG flow-log retirement dates.
  - The `patchassessmentresources` schema.
  - The 20-FIC-per-app cap.
  - That Entra accepts an AWS outbound-federation JWT through a federated identity credential, and the exact issuer and subject it must name. Azure slice 3 is built to the documented shapes but not run against a tenant.
  - The Workload Identity annotation details.
  - Whether `listClusterUserCredential` returns static credentials on AKS clusters with local accounts enabled.
- **GCP:**
  - Whether `container.viewer` grants Secret reads.
  - The OS Config vulnerability-report viewer role name.
  - The CIS GKE version: 2.0.0 (cisecurity.org) or 1.9.0 (a vendor notice)?
- **Kubernetes, CIS:** CIS lists the Kubernetes Benchmark at 2.1.0; `engine/k8s_cis.py` cites 2.0, verified against kube-bench's `cfg/cis-2.0`. Re-verify section 5's numbering against the 2.1.0 document before citing it.
- **Kubernetes:** MutatingAdmissionPolicy GA in 1.36.
- **Kubernetes, node identity:** the `spec.providerID` shapes are VERIFIED, on 2026-11-29, from the code of the three cloud providers that builds and parses the field. Each file was fetched from `raw.githubusercontent.com/<repository>/<commit>/<path>` at the commit named. `engine/k8s_nodes.py` implements these shapes and no other.
  - **AWS** (`kubernetes/cloud-provider-aws`, commit `8026d6a1305e7dd152053123b40a6b957bc463d6`):
    - `pkg/providers/v1/instances.go`, the comment on `KubernetesInstanceID`: "`aws:///<zone>/<awsInstanceId>`", "`aws:////<awsInstanceId>`", "`aws:///<zone>/fargate-<eni-ip-address>`" and "`<awsInstanceId>`"; and `var awsInstanceRegMatch = regexp.MustCompile("^i-[^/]*$")`.
    - `pkg/providers/v1/aws.go`, `InstanceID`: `return "/" + aws.ToString(inst.Placement.AvailabilityZone) + "/" + aws.ToString(inst.InstanceId), nil`; and `pkg/providers/v1/instances_v2.go`: `return c.ProviderName() + "://" + instanceID, nil`.
    - `pkg/providers/v1/variant/fargate/fargate.go`: `fargateNodeNamePrefix = "fargate-"`.
    - The bare `<awsInstanceId>` form carries no scheme, so it is NOT implemented: it is reported as undetermined.
  - **Google Cloud** (`kubernetes/cloud-provider-gcp`, commit `b712ef473510636f3e43ee135cc7633965c9cde1`):
    - `providers/gce/gce_util.go`: "A providerID is build out of '${ProviderName}://${project-id}/${zone}/${instance-name}'", and `` var providerIDRE = regexp.MustCompile(`^` + ProviderName + `://([^/]+)/([^/]+)/([^/]+)$`) ``; `providers/gce/gce.go`: `ProviderName = "gce"`.
  - **Azure** (`kubernetes-sigs/cloud-provider-azure`, commit `7448362e8cb6a56d16235940fb4e604a01de87d9`):
    - `pkg/provider/azure_vmss.go`, the comment on `GetNodeNameByProviderID`: "vmas providerID: `azure:///subscriptions/subsid/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/aks-nodepool1-27053986-0`" and "vmss providerID: `azure:///subscriptions/subsid/resourceGroups/rg/providers/Microsoft.Compute/virtualMachineScaleSets/aks-agentpool-22126781-vmss/virtualMachines/1`".
    - The same file: `` vmssVMResourceIDTemplate = `/subscriptions/(?:.*)/resourceGroups/(.+)/providers/Microsoft.Compute/virtualMachineScaleSets/(.+)/virtualMachines/(?:\d+)` `` and `vmssVMProviderIDRE = regexp.MustCompile(fmt.Sprintf("%s%s", "azure://", vmssVMResourceIDTemplate))`. So a scale set instance is named by a number, and only that is implemented.
    - `pkg/provider/azure_vmssflex.go`: a flexible scale set machine has the virtual machine shape, "`azure:///subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/flexprofile-mp-0_df53ee36`".
    - `pkg/provider/azure_standard.go` lower-cases the resource group (`ConvertResourceGroupNameToLower`) and `azure_vmss.go` compares with `strings.EqualFold`, so the join compares ignoring case.
  - **Still NOT verified:**
    - That every node kind of EKS, GKE and AKS is written by exactly this code. The sources are the upstream cloud providers, not a managed service's node. A node of another shape (an autoscaler's, a hybrid node's, a virtual node's) is reported as undetermined, never guessed.
    - Whether `kubernetes.azure.com/cluster` is on every AKS node kind. The join does not use the label, so the question is left open.
    - Any other cloud's shape (Oracle, Alibaba). A node that names another provider is reported as such and joined to nothing.
- **Azure, flexible federated credentials:** `claimsMatchingExpression` (wildcard subjects) is documented for GitHub, GitLab and Terraform Cloud issuers only, is preview, and is absent from the 2024-11-30 API `engine/azure_federation` reads. If it ever admits a Kubernetes issuer, a wildcard trust must expand to every matching service account (§6.5 "a wildcard trust expands"), which the exact-subject matcher does not do.

---

## 14. Immediate next steps

1. **Ratify decisions #1–#4 and #16.** They gate Foundation. (#10 is ratified.)
2. **Land Phase −1** (§2) as one reviewed release. It is implemented on `fix/phase-minus-1-defects`.
3. **Start F1, F2 and F5.** F1 is the golden harness, F2 the egress registry and D-entries, and F5 the plugin contract plus the guard extension. Every other package depends on them.
4. **Run the sandbox spikes from §13** that the keyless story rests on:
   - the OCI exclusion filter;
   - OCI and Alibaba accepting AWS-federated JWTs;
   - REST GCP WIF with a nonce pin;
   - an Azure FIC trusting AWS outbound federation.
5. **Build the sandboxes** for `validate_live`: owned, deliberately vulnerable Azure and GCP environments, defined in Terraform.
