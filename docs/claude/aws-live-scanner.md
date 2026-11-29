# The AWS live scanner

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

## Live Audit Scanner (`engine/aws_live_scanner.py` v4.1.0)

- **Type**: Live AWS account audit via boto3 (a full CNAPP)
- **Lines**: ~12,300
- **Dependencies**: `boto3` (required); bundled stdlib engine modules `aws_graph.py`, `aws_exposure.py`, `aws_deepplane.py`, `aws_correlate.py`, `aws_effperm.py`, `aws_state.py`, `aws_unused.py`, `aws_sidescan*.py`, `aws_state_dialect.py`, `aws_graph_neptune*.py`, `aws_remediate.py`, `aws_codetocloud.py`, `aws_engine_eol.py`, `aws_winvuln.py`, `aws_finding_detail.py`, `aws_kube.py`, `aws_flowlog.py`, `aws_secrets.py`, `aws_leastpriv.py`, `aws_ingest.py`, `aws_copilot.py`, `aws_aispm.py`, `aws_cdr.py`, `aws_forensics.py`, `aws_license.py`, `aws_vex.py`, `aws_sbom_diff.py`, `aws_registry_oci.py`, `aws_registry_connectors.py`; Python 3.10+
- **IAM permissions**: `SecurityAudit` AWS-managed policy (read-only) covers the deep-plane reads (Inspector2/Macie/GuardDuty/Access Analyzer) and the effective-permissions reads (`iam:GetAccountAuthorizationDetails` for boundaries, `organizations:Describe*/List*` for SCPs). Each of these reads can fail without stopping the scan. Multi-account adds `sts:AssumeRole` into a read-only role per target account, and `organizations:ListAccounts` for `--org`. `--ciem` also uses `iam:GenerateServiceLastAccessedDetails` and `access-analyzer:ListFindingsV2`
- **Compliance**: CIS AWS Foundations v7.0.0, PCI DSS v4.0, HIPAA, SOC 2, NIST 800-53 Rev 5

### CNAPP Phase 0/1 additions (v2.2.0)

- **Multi-account fan-out.** `--org` (AWS Organizations `list_accounts`) or `--accounts`
  + `--assume-role` (+ `--external-id`) assume a read-only role per account. Each account
  is scanned through its own `boto3.Session` (`AWSLiveScanner(session=...)`). Results and
  graphs are combined into one org-wide report by `aggregate_results()` (resources are
  prefixed by account id). Module functions: `assume_role_session()`, `list_org_accounts()`.
- **Multi-region sweep.** `--all-regions` runs regional sections in every enabled region
  (`_regions_for_section()`). `GLOBAL_SECTIONS` (IAM/S3/ROUTE53/CLOUDFRONT/IAMPRIVESC) run once.
- **Compliance scorecard.** `compliance_scorecard(results)` + `--compliance` + JSON
  `compliance_scorecard` block give control pass/fail per framework. The universe is the
  full `COMPLIANCE_MAP`. A control fails if any FAIL/WARN references it.
- **Security graph (`aws_graph.SecurityGraph`).** `_build_identity_graph()` emits
  `CAN_ASSUME` (trust-policy) and `CAN_PRIVESC_TO` (privesc) edges over ARN-keyed nodes.
  `--graph FILE` writes node-link `graph.json` (Neptune seed). New findings:
  `IAMPE-21` (transitive escalation chains via bounded `graph.reachable()`) and
  `IAMPE-22` (role assumable by any principal). Conditioned privesc/trust → WARN.
- **CIEM collection.** `_get_iam_principals()` now uses one paginated
  `iam:GetAccountAuthorizationDetails` call (principals + policy docs + trust docs). Roles
  carry `trust` + `instance_profiles`. `parse_trust_policy()` normalizes
  AssumeRolePolicyDocument. `_policy_to_statements` captures `Condition`.
  `evaluate_privesc_scoped` annotates `conditioned`.

### CNAPP Phase 2 additions (v2.3.0) — effective internet exposure

- **Exposure oracle (`aws_exposure.py`, pure/stdlib).** An ENI is internet-reachable
  only when the **4-gate AND** holds, per family (IPv4+IPv6):
  1. Public entry point (`classify_public_ip`).
  2. Active IGW default route (`find_effective_route_table` with VPC main-table
     fallback → `has_igw_default_route`, rejecting nat-/eigw-/blackhole).
  3. SG public ports (`sg_public_ports`, excludes sg-refs/prefix-lists, expands proto
     `-1`, IPv6 `::/0`).
  4. Stateless NACL (`find_governing_nacl` → `nacl_permits_service`: ordered
     first-match inbound + full outbound ephemeral-return 1024-65535, via the
     `nacl_allowed_subranges` interval sweep).

  L7 (ALB/NLB/CloudFront) and sub-`/0` CIDRs are **deferred and fail closed** (never a
  false positive).
- **`EXPOSURE` section (36th).** `_check_exposure` collects ENIs/instances/route-tables/
  NACLs/SGs (`_paginate_all`), computes exposure per ENI, and emits `EXPOSURE-01`
  (sensitive port, HIGH) and `EXPOSURE-02` (service, MEDIUM). It is regional (not
  global), so `--all-regions` runs it in every region.
- **First attack path (`ATTACK-01`, CRITICAL).** It joins the exposure subgraph to the
  Phase 1 identity graph: `Internet → EXPOSED_TO → EC2 → HAS_INSTANCE_PROFILE →
  HAS_ROLE → (CAN_PRIVESC_TO / CAN_ASSUME)* → AdminCapability`. The instance-profile→role
  mapping reuses the GAAD-collected `role.instance_profiles`. The finding is fired via
  `graph.reachable(role, {CAN_PRIVESC_TO, CAN_ASSUME})`.
- New graph node kinds (InternetSource / NetworkInterface / EC2Instance / InstanceProfile)
  and edges (`EXPOSED_TO` / `ATTACHED_TO` / `HAS_INSTANCE_PROFILE` / `HAS_ROLE`).

### CNAPP Phase 3 additions (v2.4.0) — deep-plane ingestion (buy-not-build)

Three new sections take deep-plane signal from AWS-native services, instead of building
it, and add it as graph edges. Each is **enablement-gated**. When its service is off, the
section does nothing and reports an INFO (never a FAIL, a crash or a false edge). Pure
parsers live in `aws_deepplane.py`.

- **VULN (`_check_vuln`).** Amazon Inspector v2. `batch_get_account_status` gate →
  `list_findings` (ACTIVE high/crit `PACKAGE_VULNERABILITY`) → `HAS_VULN` edges on
  EC2Instance (keyed via `_instance_arn`) / ECRImage nodes, with native EPSS +
  `exploitAvailable` and KEV via a cached `batch_get_finding_details` second hop
  (`_inspector_kev`). `VULN-01/02/03`.
- **THREAT (`_check_threat`).** GuardDuty. `list_detectors`/`get_detector` gate →
  `list_findings`(non-archived, sev≥4)/`get_findings` → `THREAT_ON` edges via
  `aws_deepplane.map_guardduty_finding` (SAMPLE/archived filtered, ResourceType
  branch). `THREAT-01`.
- **DATA (`_check_data`).** Macie + Access Analyzer + CAN_READ_DATA + the main attack path:
  - `_collect_macie` → `aws_deepplane.is_crown_jewel` (score-trap aware) → S3 nodes that
    hold the most sensitive data (`DATA-01/02/03`).
  - `_collect_access_analyzer` → authoritative external-access → `EXPOSED_TO` on public
    buckets (`EXTACCESS-01/02`).
  - `_build_can_read_data` → `aws_deepplane.role_can_read_bucket` (wildcard-free
    object-probe, Deny precedence, condition-aware) → `CAN_READ_DATA` edges (`EXTACCESS-03`).
  - `_correlate_flagship` → **`ATTACK-02`** (CRITICAL): `Internet → exposed EC2 →
    exploitable/KEV CVE → role → crown-jewel data`. It requires all three hops, is
    condition-aware, and has a THREAT_ON boost. It runs last (in DATA) so that all
    subgraphs exist.
- New node kinds (Vulnerability/CVE, ECRImage, S3Bucket/DataStore, ThreatFinding) and
  edges (`HAS_VULN`, `CAN_READ_DATA`, `THREAT_ON`). `_ensure_graph()` builds the
  identity subgraph if IAMPRIVESC has not run.
- **Deferred** (fail closed to no-signal): Lambda/EKS vuln planes, CloudTrail CDR-lite,
  unused-access down-ranking, ECR Basic-scan fallback, bucket-policy/SCP evaluation,
  external KEV/EPSS feeds.

### CNAPP Phase 4 additions (v2.5.0) — attack-path correlation & choke points

- **Correlation engine (`aws_correlate.py`, pure/stdlib).** It reads the graph and produces
  ranked attack paths + choke points. Predicates (`_edge_unconditioned`,
  `aws_deepplane.is_exploitable`, `_node_has_threat`) are INJECTED so that it can never
  differ from the ATTACK-01/02 emitters:
  - `enumerate_paths`: a bounded simple-path DFS from `internet` to sinks (S3 with the
    most sensitive data + admin capability) over `E_PATH` edges. It preserves the
    **ATTACK-02 vuln-pivot gate**. It is bounded by `MAX_HOPS`/`PER_PAIR_CAP`/`ENUM_BUDGET`
    and is deterministic.
  - `_make_path`: a **gated-multiplicative** score `E × X × max(P,I) × reach × T` with a
    conditioned cap(55)/unconditioned floor(80) that reproduces ATTACK-01/02's
    CRITICAL-vs-WARN, plus a KEV+data hard floor(90). Every score carries a `rationale`.
  - `choke_points`: severity-weighted path-frequency + `is_true_choke` dominator flag.
    `EXCLUDE_KINDS` always excludes the internet/crown/admin nodes. `minimal_cut` is a
    greedy set-cover. The `WEIGHTS` dict can be tuned.
- **`CORRELATE` section (40th, in `GLOBAL_SECTIONS` so it runs ONCE, last).**
  `_check_correlate` calls the engine, stores `self.attack_paths`/`self.choke_points`,
  emits `CHOKEPOINT-01` (HIGH, top≤3 chokes that cut a CRITICAL/HIGH path) + `PATHS-01`
  (INFO rollup), and annotates choke nodes on the graph. `save_json` gains ranked
  `attack_paths` + `choke_points` blocks (`self.attack_paths=[]` seeded in `__init__`).
- **ATTACK-01/ATTACK-02 stay byte-for-byte** in `_check_exposure`/`_correlate_flagship`.
  The engine is a read-only post-processor (no test edits to exposure/deep-plane).

### CNAPP Phase 5 additions (v2.6.0) — effective-permissions depth + persistent state

- **Effective-permissions solver (`aws_effperm.py`, pure/stdlib).** It models the AWS
  single-account decision chain, so the identity graph shows *effective* escalation and
  not only granted escalation. `pivot_effective(action, identity, boundary, scp_levels)` →
  `KEEP`/`CONDITIONED`/`DROP`:
  - An unconditional explicit Deny wins everywhere.
  - The permission boundary is a ceiling, meaning an upper limit (intersection).
  - SCP levels are AND-ed root→account (OR within a level).
  - Only a *provable unconditional* denial prunes. A Condition-gated allow/deny is
    downgraded to CONDITIONED. It is never dropped without any warning.
  - **Fail-open**: `boundary=None` AND `scp_levels=None` can never DROP (graph identical
    to Phase 4).
- **Ceiling collection + edge refinement (`aws_live_scanner.py`).** Boundaries are resolved
  per-principal from GAAD (`_resolve_boundary`, unresolvable/empty → None). `_get_scp_context`
  walks Organizations account→root and **fails the whole SCP layer open** on the mgmt
  account, non-ALL org, or ANY unreadable node (a ceiling that cannot be read must never be
  treated as deny-all). `evaluate_privesc_scoped(statements, boundary, scp_levels, pruned)`
  and the `CAN_ASSUME` gate drop/downgrade edges. A full-admin that is capped by a
  boundary/SCP still enumerates the granular pivots that remain. `save_json` gains an
  `effective_permissions` audit block.
- **Persistent state store (`aws_state.py`, pure sqlite3).** It keeps what the scanner
  found in earlier scans:
  - finding lifecycle (`open`/`resolved`/`reopened`);
  - **NEW** as a read-time projection;
  - **MUTATED** config-drift;
  - **coverage-gated resolve** (a partial scan never mass-resolves what it did not run;
    global-service findings use a stable `global` region);
  - episode-based **MTTR**;
  - **posture trend**;
  - **waivers** (approver/expiry as a live overlay → auto-reactivation on expiry, zero DB
    mutation).

  It is wired via `_process_state` behind `--state`. Suppressed findings leave `--fail-on`
  gating but stay in the posture score and the report.
- **CIEM right-sizing (`aws_unused.py`, opt-in `--ciem`).** Access Analyzer unused-access →
  SLAD fallback → dormancy. It emits LOW `CIEM-01` review-candidate findings. It also emits
  a bounded, non-mutating overlay that ranks exploit likelihood lower for paths through
  dormant principals (impact is not changed; unknown/stuck-job → no down-rank).
- **Verification.** An 18-agent adversarial FP/FN/scale review ran the real code and found
  9 defects (incl. 2 CRITICAL over-prunes: an unreadable-SCP deny-all and a full-admin
  short-circuit). All were fixed and regression-tested before commit.

### CNAPP Phase 6 additions (v2.7.0) — agentless side-scan (CWPP) + persistence backends

- **Agentless side-scan (`aws_sidescan.py`, pure).** This is the Wiz/Orca CWPP capability
  with no agent. It has:
  - OS-package inventory parsers (dpkg/apk/rpm sqlite-header + manifest).
  - The THREE ecosystem-correct version comparators (dpkg/rpm/apk, never semver). A bug
    here causes a missed CVE (an FN) without any warning, which is the most dangerous
    kind of error.
  - An OSV matcher over distro-advisory feeds with EPSS/KEV/exploit enrichment.
  - On-disk secret detection (entropy-gated, preview-only).

  `emit_vuln_edges` writes `HAS_VULN` edges shaped 1:1 with the Inspector plane. So
  agentless CVEs can trigger ATTACK-02 even when Inspector is OFF, and they MERGE-converge
  with Inspector when both run. Raw ext4/xfs parsing is deferred behind an injected
  `FilesystemExtractor` (test impl `DictExtractor`).
- **EBS block plane (`aws_sidescan_ebs.py`, pure).** EBS Direct-API fetch planning
  (full/delta with removed- AND capped-changed-block zeroing), base64-SHA256 checksum
  verify, `SparseImage` reassembly, token rebind-on-expiry, and provenance-guarded cleanup
  (`is_owned`: never delete a resource we did not tag). Live snapshot I/O + real fs
  extraction are deferred to Phase 7 behind `HAS_BOTO3`.
- **Persistence backends (pure generators).** `aws_state_dialect.py` renders the aws_state
  schema for Postgres (BIGINT epochs, IDENTITY, ON CONFLICT upserts + drift-counter reset,
  `?`→`%s`, hybrid Row shim, `parse_state_url`). A `postgresql://` URL routes to a clean
  `StateBackendUnavailable` → stateless. It never falls back to a local sqlite without any
  warning. `aws_graph_neptune.py` exports Gremlin bulk-CSV (bool-before-int typing,
  per-label homogeneous columns, RFC-4180 escaping) + idempotent openCypher UNWIND/MERGE +
  a round-trip loader. `aws_graph`/`aws_correlate` are unchanged.
- **Integration.** A gated `SIDESCAN` section (after EXPOSURE, before VULN) over the
  internet-exposed EC2 set. CWPP-01..04 checks. CLI `--side-scan[/-targets/-tag/-max]`,
  `--no-side-scan-secrets`, `--vuln-db`, `--backend`, `--graph-neptune-csv/-cypher`.
  Additive `save_json` blocks. Default path (no flags) is byte-for-byte unchanged.
- **Verification.** A read-only adversarial review found 3 defects (a HIGH dpkg-comparator
  missed-CVE FN, a MEDIUM `backend`-key default-path JSON leak, a LOW latent delta-cap
  stale-bytes defect). All were fixed + regression-tested before merge.
- **What a corrupt, oversized or unreadable input becomes (side-scan gaps).** The parsers
  read a customer's disk, image or zip, so every bound and every failure is a stated gap
  that reaches a finding or the coverage block, never a hang, an exception that ends the
  scan, or zero packages:
  - *sqlite rpmdb* (`parse_rpmdb_sqlite`): opened read-only and immutable; `Packages` must
    be an ordinary table; a progress handler stops the query at a step budget; rows and
    header bytes are capped by what the file could hold. Any sqlite error or tripped bound
    is `Unsupported`, reported as "package DB not decodable". Rows that are not rpm
    headers are counted into a PARTIAL note.
  - *image layers* (`merge_layers`): a member over the per-file cap, past the total cap,
    behind a hard link that resolves in no layer, or unreadable is counted in `stats`
    (`skipped_oversize`, `skipped_total_cap`, `unresolved_links`, `skipped_unreadable`) and
    stated in one note per reason. It hides the lower layer's copy. A package database
    behind a directory symlink is followed. `stats["skipped_package_db"]` lists the
    `OS_INVENTORY_PATHS` among the skipped, and `aws_registry_sbom.scan_pulled_layers`
    fails the image closed on it (`package-db-unread: <path>`), as it does for a dropped
    layer. The per-file cap is 10,000,000 bytes, so an image whose `rpmdb.sqlite` is
    larger is reported as not scanned rather than as having no packages.
  - *a known distribution with no package read* gets its own note from
    `sidescan_filesystem` ("this is not a clean result"): a distroless layout, a database
    that is not where the parsers look, an empty one.
  - *ECR layer pull* (`aws_sidescan_image.fetch_ecr_layers`): a zstd layer, more than
    `max_layers` layers, or a layer with no digest raises `ImageFetchUnavailable`, as
    `aws_registry_oci.pull_layers` does, so the image is a "side-scan skipped" row.
  - *filesystem readers* (`aws_sidescan_vfs.FsExtractor`): any exception from the ext4 or
    XFS reader that is not already a `SideScanUnavailable` becomes `FsCorrupt` and is
    counted as a gap. A block map is kept on a cached inode only up to
    `MAP_CACHE_EXTENTS` extents; the ext indirect walk refuses a pointer block reached
    twice.
  - *file budgets*: `scan_secrets` and `scan_malware` share one `max_files` budget across
    their roots and say where it ran out and which roots were never reached. The
    app-package walk notes a root whose walk stopped on an error.
  - *Lambda zips* (`merge_lambda_artifact`): entries are capped in number, bytes read
    count toward the total cap whether kept or not, and an entry that cannot be read is
    counted and named.
  - *version comparison*: `match_vulns(notes=...)` does not let one version a comparator
    refuses end the match; the package is named as NOT CVE-matched.
  - *where the notes go*: every `SideScanResult.notes` entry is an INFO row. `CWPP-04`
    under SIDESCAN for an instance and under ECR for a registry image, `LMB-07` for a
    Lambda artifact (a scan that raises there is a WARN `NOT EVALUATED` for that
    function). `per_instance[].complete` in the side-scan report is False when the block
    read stopped part-way or the extractor recorded any gap.

### CNAPP Phase 7 additions (v2.8.0) — remediation + code-to-cloud ("close the loop")

- **Remediation engine (`aws_remediate.py`, pure).** `build_plan(...)` REUSES
  `aws_correlate.minimal_cut` + `ChokePoint` (it never re-ranks) to emit a prioritized,
  deduped plan: "fix K items to cut N% of critical attack paths." Each
  `RemediationAction` names the node to fix, the paths it cuts, the most sensitive
  data it protects, the effort and how much the change affects, and
  **remediation-as-code**. That is a ~9-template registry that renders Terraform +
  CloudFormation + AWS CLI. `_safe_format` uses `string.Template.safe_substitute`, so
  a missing param → `<PLACEHOLDER>` and a `${…}`/`$` never raises. Exports:
  `to_markdown` runbook, `plan_to_json`, `to_github_issue`, `to_github_pr_body`.
  **Read-only. It generates artifacts and never applies them.** `_select_fix_key`
  picks the fix by node kind + own edges (patch_cve only when a vuln actually gates
  the path).
- **Code-to-cloud (`aws_codetocloud.py`, pure).** `build_iac_index` (a NEW
  string/comment/heredoc-aware brace-balanced Terraform block extractor +
  structural CFN parse) + `match_to_iac` tiered T1–T5 confidence matcher (exact
  physical name / *distinctive* tag / CFN logical-id / naming heuristic / type-only).
  An empty/unknown type or ambiguous signal returns `None`. It NEVER attaches a
  finding to the wrong resource. It gives the remediation engine the IaC source
  target + diff via `--iac-dir`.
- **Live loaders/runners (mock-tested; real infra deferred).**
  - `aws_graph_neptune_loader.py`: S3 bulk-load request builder with a fail-closed
    non-terminal allowlist + runners over injected s3/neptunedata.
  - `aws_sidescan_ebs.run_snapshot_sidescan`: live snapshot lifecycle with
    guaranteed provenance-guarded cleanup on every error path. A truncated read is
    flagged INCOMPLETE.
  - `aws_sidescan.detect_fs`: a magic sniffer, so an encrypted/unknown volume is
    reported as an INFO that states the fact, not as a false clean.
- **Integration.** Gated `--remediate` (+ `--remediate-out/-format/-min-severity`),
  `--iac-dir`, `--graph-neptune-load`. `save_json` gains `remediation`/`code_to_cloud`
  blocks. Default path (no flags) is byte-for-byte unchanged. Without `--remediate`,
  the modules are never imported.
- **Verification.** A read-only adversarial review found 7 defects:
  - 4 HIGH code-to-cloud false-match bugs: cross-type match on empty type,
    non-distinctive tag match, brace-in-string block bleed, `${…}` tag truncation;
  - a HIGH patch_cve that made no sense because there was no vuln;
  - a MEDIUM loader-hang;
  - a LOW `_safe_format` raise.

  All were in the opt-in features, and all were fixed + regression-tested. Default
  path + cleanup safety were verified clean.
- **Deferred** (fail-closed): live PostgresBackend StateStore rewiring (pure
  generators shipped Phase 6), rpm Berkeley-DB decode + real ext4/xfs parse
  (dissect), and any live cloud/repo mutation.

### Vulnerability & Misconfiguration Roadmap (Phases 1–8, COMPLETE)

A second roadmap for detection depth (`docs/OVERWATCH_VULN_ROADMAP.md`) added ~150
checks + new pillars on top of the CNAPP-platform phases above. All 8 phases are
merged to `main`:

1. A set of detections that were quick to add.
2. The most important critical misconfigs (public KMS/secret policies, federated-OIDC
   trust, CloudTrail depth, Cognito identity-pool, subdomain-takeover, CloudWatch CIS §5).
3. Application-dependency CVE engine (7 lockfile parsers + SemVer/PEP440/RubyGems
   comparators + CycloneDX/SPDX SBOM).
4. Container-image + Lambda dependency scanning (Inspector-independent, via
   `DictExtractor` subclasses).
5. Managed-service vuln axis (`aws_engine_eol.py` EOL signals +
   Aurora/Redshift-Serverless planes).
6. Per-service misconfig depth (SSM patch, launch-template/ASG IMDSv2 drift, NACL,
   ECS/EKS, SageMaker).
7. **L7 reachability + attack-path FUSION + tag-based DSPM**. This is what makes the
   product different: managed/findings nodes that were inert now take part in ranked
   toxic-combination paths.
8. **Windows agentless OS-vuln** (`aws_winvuln.py` via `ssm:DescribeInstancePatches`
   real MSRC CVEs). This removes the false clean that a Linux-only CWPP gave.

Every phase followed the same strict process: scoping-research workflow → committed
batches → read-only adversarial-verify → fix with regression tests → `--no-ff` merge.

### Post-roadmap capability slices (agentless track + data-security + AI)

After the 8-phase roadmap, coverage was extended by independent slices. Each used the
same strict process (scoping workflow → batches → read-only adversarial-verify → fix →
`--no-ff` merge). All keep one invariant: **`aws_correlate.py` stays byte-unchanged**
(new edge kinds stay out of `E_PATH`; crown pickup is prop-based) and every new NIST
tag stays inside the frozen crosswalk universe (42 controls since the Phase 1 compliance
half; `tests/test_nist_universe_widening.py`).

- **Agentless-coverage track.**
  - Fargate image side-scan (v2.21.0).
  - **KSPM/KIEM** (`aws_kube.py`, v2.22.0): CIS-EKS + K8s RBAC over a read-only
    Kubernetes-API seam + cross-plane pod→AWS-role paths.
  - **VPC Flow-Log micro-segmentation** (`aws_flowlog.py`, v2.23.0). Layer A is the
    always-on static SG micro-seg (`SEG-01..06`). Layer B is the opt-in observed-traffic
    overlay (`FLOW-00..03`, `--flow-logs`, behind a CloudWatch-Logs-Insights seam, needs
    an opt-in `logs:StartQuery` grant, fail-open).
- **Slice 1 — DSPM surfaces + AWS-resident secrets + least-privilege generation**
  (v2.24.0):
  - `aws_deepplane.DSPM_READ_ACTIONS` +7 crown kinds (DocDB/Neptune/Kinesis/
    MemoryDB/FSx/Timestream/OpenSearch) + `DSPM-03` public resource-policy.
  - `aws_secrets.py` + `SECRET-00/01/02/05` (crown `Secret` node + internet→role→secret
    reader path, metadata only).
  - `aws_leastpriv.py` + `CIEM-02` (GRANTED-minus-USED right-sizing, preserves Denies,
    never deny-all).
- **Slice 2 — grounded-RAG copilot** (v2.25.0): `aws_copilot.py` + hosted
  `POST /accounts/{id}/copilot` / `/org/copilot`. It answers ONLY from the scan's own
  corpus. It is extractive-by-default, ABSTAINS on off-topic questions, and cites only
  resolvable corpus ids.
- **Slice 3 — AI-SPM + CDR-lite streaming ingest + cloud-forensics timeline** (v2.26.0):
  - `aws_aispm.py` (`AISPM-01/02/03` + conditional `AIPATH-01`, emitted post-clobber in
    DATA).
  - `aws_cdr.py` + `cdr_detections` store (`SCHEMA_VERSION 5→6`) + hosted
    `POST /accounts/{id}/detections` / `GET …/incidents` / `/org/incidents`. A detection
    on an internet→crown/admin path escalates to a ranked incident, reusing
    `aws_ingest._ingest_predicates`.
  - `aws_forensics.py` + `GET …/forensics/timeline` (`FORENSIC-00` fail-open, read-only
    CloudTrail `LookupEvents`, management events only).

### Patch compliance collected for the Patch Management screen (2026-11-29)

The Patch Management screen reads a `patch_compliance` slice of the stored scan. Until this
slice, only the demo seed wrote it, so every real scan showed no instance and no missing
patch (review CA-1). The AWS scan now collects it. It is a data slice: it adds no check id.

- **Where.** `AWSLiveScanner._collect_patch_compliance` runs last in the EC2 section, in
  every region the section runs in. The shaping is `engine/aws_patch.py`, which is pure.
- **Reads** (all granted in both scanner-role templates, none new):
  `ssm:DescribeInstanceInformation`, `ssm:DescribeInstancePatchStates`,
  `ssm:DescribeInstancePatches` and `ec2:DescribeInstances`.
  - It reuses what SSM-01 and SSM-02 read in the same region: the managed-node list and
    the patch states they asked for.
  - It reads the patch list only for an instance whose patch state counts a missing or
    failed patch. The Windows check (WINVULN) reuses that list.
- **Fields.** The docstring of `engine/aws_patch.py` names the API field behind every
  field of the slice. Two things Systems Manager does not state:
  - `released_epoch` is `None`. `PatchComplianceData` has no release date.
  - A severity outside Critical, Important or High, Moderate or Medium, and Low is filed
    MEDIUM, as `aws_winvuln` does. The row carries `severity_stated: false` and the
    `vendor_severity` that was read.
  - Each instance also carries `region`, `missing_stated` (what the patch state counts) and
    `missing_read` (whether the list was read in full).
- **States.**
  - COMPLIANT: a patch state that counts nothing missing, failed or non-compliant, and an
    agent that is online.
  - NON_COMPLIANT: the patch state counts something missing, failed or non-compliant.
  - SCAN_FAILED: Systems Manager holds the node and its posture is not known. There is no
    patch state, or the agent is not online behind a clean state, or this scan could not
    read the state. `note` says which.
  - UNMANAGED: a running EC2 instance Systems Manager does not hold. A stopped instance
    Systems Manager does not hold is not listed.
- **Never a false clean.** The scan sets two attributes, and both writers
  (`save_json` and `hub.cnapp_service.serialize_scanner`) carry them:
  - `patch_compliance = {"as_of_epoch", "instances"}` once one region's managed-node list
    was read. No managed instance is then a stated zero.
  - `patch_compliance_gap = {"reason", "missing_actions", "regions"}` when a read was
    refused, throttled or failed, or a cap was reached. It stands alone when no region was
    read, and beside a partial `patch_compliance` otherwise. `missing_actions` lists an
    action only when it was refused.
  - A scan that did not run the EC2 section carries only the gap, and the reason says so.
  - Neither key means a scan made before the collection existed.
  - A failed read also becomes a COVERAGE-00 row of the EC2 section, through the call guard.
- **Caps** (`engine/aws_patch.py`): the patch list is read for at most
  `DETAIL_INSTANCE_CAP` (200) instances a scan and `DETAIL_PAGE_CAP` (50) pages of 100 rows
  an instance. A refused list read stops further list reads for the scan. Three failed
  list reads in a row stop them for the region. Each is recorded in the gap, and the
  instances keep their state and counts.
- **Tests.** `tests/test_aws_patch.py`, and the `patched` estate of
  `tests/_golden_estate.py` with its goldens under `tests/golden/patched/`.
- **Not yet.** The release date of a patch (it would need another read), tags of nodes
  that are not EC2 instances, and patch data for the other clouds.

### Detailed finding reports (`aws_finding_detail.py`, v2.19.0)

Every scan emits a full write-up for each of the 606 checks, not only a one-line
command. The write-up has the **risk** (what it is / how it is exploited / why it
matters), the **business impact**, and **step-by-step remediation** with real AWS CLI.

- **`aws_finding_detail.py`** (pure offline data, GENERATED). `FINDING_DETAIL =
  {check_id: {risk, impact, steps[...]}}` covers 100% of `REMEDIATION_MAP`.
  Compliance refs are NOT duplicated (they come from `COMPLIANCE_MAP`). `get_detail()`
  / `steps_for()` helpers. A check with no entry falls back to its one-line
  `REMEDIATION_MAP` CLI, so rendering never breaks as coverage grows.
- **`_build_finding_catalog()`** is the shared builder. It gives deduped, severity-ranked
  distinct FAIL/WARN checks, each enriched with risk / impact / steps / compliance /
  one-line CLI / `affected` (≤25 resource names) / `count` (total findings) /
  `distinct` (uncapped distinct-resource count).
- **`evidence`**. Each entry also carries what the scan found on each affected
  resource (`cnapp_finding.evidence_by_check`, shared with the Azure, Google Cloud and
  Kubernetes builders). This is the result's own message, and it is the only part of an
  entry that is about this estate. A new renderer of an entry should show it.
- **`save_json`** adds a `finding_catalog` block. **`save_html`** renders a
  **light theme** (blue/white; module const `_REPORT_CSS`) in three sections:
  ranked attack-path cards → per-finding detail cards (Risk → Business impact →
  numbered steps → Frameworks) → the full findings table.
- **Content-accuracy guard**: the write-ups were LLM-authored. So remediation
  CLI is verified against the real botocore service model (a regression test denylists
  known-invalid tokens). Also, any delete/recreate step must back up first (a regression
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
- **Three lockstep maps** (a check_id lands in all three when actionable): `CHECK_SEVERITY` (606 entries), `COMPLIANCE_MAP` (606), `REMEDIATION_MAP` (606). All three maps now hold the same 606 keys, so every check carries a compliance mapping, a one-line remediation and a full `aws_finding_detail.FINDING_DETAIL` write-up. "Actionable" is NOT the same as "proven to fail": `docs/CHECK_FIRING.md` records that the suite drives 548 of them to a FAIL, 58 are advisory by design (they report only WARN/INFO/PASS; `scripts/check_firing.py` declares each with its reason), 0 others never fail, and 0 are never observed at all — measured by recording `_add` across a real run, because it cannot be read off the source. COMPLIANCE_MAP NIST values stay inside a FROZEN 42-control universe (`compliance/crosswalk.json`), asserted by `tests/test_compliance_crosswalk.py`
- **Risk scoring**: Score = 100 - (CRIT×15 + HIGH×5 + MED×2 + LOW×0.5), Grade A-F

### CIS AWS Foundations Benchmark v7.0.0

This is the benchmark the product is built around. It is mapped in full and held as data
in `engine/aws_cis_foundations_map.py`. `docs/CIS_FOUNDATIONS_BENCHMARK.md` is
**GENERATED** from it by `scripts/cis_foundations_benchmark.py` and must never be
hand-edited.

**All 70 recommendations are decided.** 64 covered, 2 narrowed, 3 shared with a neighbour,
1 observed-only. No gaps. 19 checks were built for it (`engine/aws_cis_foundations.py`).
15 of those answer a recommendation the benchmark itself marks **Manual**. That is the
number to quote, because Manual is CIS's own judgement that one API read does not settle
the question.

**The edition matters more than usual.** Citations used to read against **v3.0**, and the
framework registry said so. That was accurate, not stale. But v7.0.0 renumbers *every*
section. Section 1 is now the Introduction and carries no recommendations, so every `1.x`
citation this product emitted now points at nothing. The move is also not a constant
offset. Two IAM recommendations were eliminated in the renumbering, so 1.12 becomes 2.11
and 1.14 becomes 2.12. `RENUMBERED` holds the table.

**Three registers keep the change auditable**, and they make different claims:

- `RENUMBERED`: a recommendation moved.
- `REPOINTED`: a *check* moved somewhere the table would not predict. There are nine of
  them, six onto the new 2.21.
- `MISCITED`: 30 citations that were wrong against v3.0 as well and are removed, not
  renumbered. With it is `EKS_NUMBERED` (13 checks carrying CIS *Kubernetes* numbering
  under the Foundations key).

Removing a provably wrong citation is right. Replacing it with an unverified one would be
worse. That is why the EKS numbers are kept as data and are not re-keyed to a `CIS-EKS`
framework nobody here has checked against its source.

**One behavioural change came out of it.** v7.0.0's 5.10 adds `ModifySecurityGroupRules`
to the security-group metric filter, so CW-11 now requires it. An estate that passed under
v6.0.0 can legitimately fail here: their alarm does not see the API the console has used
for rule edits since 2021.

**The ORGANIZATIONS section runs first and is the one that is normally denied.** Six of its
checks read APIs only the management account may call. So their usual outcome in a member
account is an INFO naming the denied action plus a `note_denied` in the coverage ledger.
It is never a PASS. If a denial were not reported, an organisation nobody could inspect
would look like an organisation with nothing wrong with it.

### CIS AWS Database Services Benchmark v2.0.0 — the gap list is now empty

Mapped in `engine/aws_cis_db_map.py`, built across `engine/aws_cis_db.py` (tranche 1) and
`engine/aws_cis_db2.py` (tranche 2). `docs/CIS_DATABASE_BENCHMARK.md` and
`docs/CIS_DATABASE_INVENTORY.md` are **GENERATED**. Never hand-edit them.

Tranche 1 recorded thirteen recommendations as decidable-but-unbuilt. Tranche 2 built
**nine** of them and proved the other **four are not buildable at all**. The proof is the
more useful half, because a gap nobody can close is a backlog item that stays in the
backlog for ever:

* **5.8 / 5.9** are misfiled in the benchmark. They are filed under ElastiCache but
  audited against Amazon **Keyspaces**. This product deliberately declines the Keyspaces
  control-plane reads, because `cassandra:Select` also reads table rows.
* **6.4** (MemoryDB audit logging) is console-only. The pinned botocore model has no
  log-delivery member on `Cluster` and no log-delivery shape in the service at all.
* **10.8** is a process control. Its audit reads "Define Monitoring Objectives".

**Read the model, not the docs.** MemoryDB's member is `SnsTopicArn`, *not* `SNSTopicArn`.
Checking the shipped botocore model caught that before MDB-07 shipped. The assumed spelling
would have read `None` on every cluster and failed all of them. That would be a check that
is always right, but for a completely wrong reason.

### CIS Amazon Linux 2 Benchmark v4.0.0 — and why only 35 of 287 are checks

Mapped in `engine/aws_cis_al2_map.py`; checks in `engine/aws_cis_al2.py`;
`docs/CIS_AL2_BENCHMARK.md` is **GENERATED** by `scripts/cis_al2_benchmark.py`.

**This is an operating-system benchmark and MonitorCloud is an agentless control-plane
scanner.** Those two facts decide everything about this mapping. All 287
recommendations, classified by the state their own audit commands read:

| file content | file modes | accounts | kernel | packages | services |
|---:|---:|---:|---:|---:|---:|
| 125 | 41 | 21 | 46 | 37 | 7 |

Only packages and services are visible from outside the instance, through **SSM
Inventory**. That is the one read-only path to in-guest state this product has. Reading a
*file* would need `ssm:SendCommand`, which executes code and is a write.

**So 35 are decided and 252 are BLOCKED, not "gap".** The difference is deliberate and
the mapping enforces it. A `gap` in the sibling mappings is a backlog item somebody could
build today. Every row here waits on a named capability that does not exist. `BLOCKERS`
records what would unblock each one. The largest is `aws_sidescan_fs.DissectExtractor`,
which raises `SideScanUnavailable` on purpose and gates 199 rows.

**No check was registered for the other 252.** That would have been the largest block of
registered-but-unreachable ids in this product's history. That is exactly what
`docs/CHECK_FIRING.md` measures and `tests/test_unreached_modules.py` keeps at zero.

**AL2-03 is rated above AL2-01** because an installed package is latent surface and an
enabled unit is a socket listening now. **AL2-00** is an INFO-only coverage statement
(unregistered, like `CREDEXP-00`). Every check returns nothing when its inventory is
missing, and without AL2-00 that nothing cannot be told apart from a clean host.

**The mapping reproduces no recommendation titles at all.** Rows are number plus
classification. This is a stronger copyright position than the three sibling mappings
needed, and a test enforces it.

### Check ID Prefixes
Organisation-level (CIS Foundations v7.0.0 §2.1–2.3): **ORG-XX** (Organizations), **ACCT-XX** (account contact record). Both read global APIs. Outside the management account, both report a stated coverage gap.
In-guest OS posture: **AL2-XX** (CIS Amazon Linux 2, via SSM Inventory) beside **WINVULN-XX** (Windows, via SSM Patch Manager). Both assess inside an instance without an agent. When the host is not inventoried, both report a stated coverage gap, not a pass.
Per-resource: IAM-XX, S3-XX, VPC-XX, LOG-XX, ENC-XX, EC2-XX, AMI-XX, CNT-XX, BCK-XX, RDS-XX, AUR-XX, GLC-XX, SNS-XX, SQS-XX, CFN-XX, R53-XX, BDR-XX, AGT-XX, LMB-XX, EKS-XX, ECS-XX, SEC-XX, WAF-XX, ELC-XX, OSR-XX, DDB-XX, SFN-XX, APIGW-XX, ELB-XX, CLB-XX, EBS-XX, RS-XX/RSS-XX, EFS-XX, ACM-XX, SM-XX, COG-XX, AGW2-XX, SSM-XX, LT-XX, ASG-XX, CW-XX, IAMPE-XX.
Graph-fusion / capability: EXPOSURE-XX, EXTACCESS-XX, IDENTITY-XX, ATTACK-01/02, PATHS-XX, DSPM-XX, SECRET-XX, CIEM-XX, **AISPM-XX / AIPATH-01** (AI-SPM), THREAT-01/02 + **CDR-lite THREAT-ING** (hosted), **FORENSIC-00** (hosted), SEG-XX / FLOW-XX (micro-seg), KSPM-XX / KIEM-XX (K8s), FARGATE-XX, VULN-XX / WINVULN-XX / CWPP-XX / EOL-\* / WINEOL-\*.

### IAM Privilege-Escalation Engine (`IAMPRIVESC` section, `IAMPE-XX`)

This engine is different from the per-resource checks. It does not inspect one
resource at a time. It builds each principal's **effective permission set** and
matches it against known escalation primitives.

- **Module-level**: `IAM_PRIVESC_RULES` (declarative primitive table; each rule
  has `all_of`, a list of any-of action requirements), `IAM_PRIVESC_FULL_ADMIN`
  and `IAM_PRIVESC_ASSUMEROLE` sentinels, `evaluate_privesc(allow, deny)`
  (action-level), `evaluate_privesc_scoped(statements)` (resource-aware),
  `resource_scope()`, `_has_full_admin()`, `_resource_applies()`,
  `_action_allowed()` (fnmatch wildcard matching, Deny overrides Allow).
- **Collector**: `_get_iam_principals()` (cached) enumerates users + roles and
  merges attached managed + inline + group policies into a per-principal
  `statements` list (+ derived allow/deny). `_get_managed_policy_statements(arn)`
  (cached) resolves managed policy documents. `_policy_to_statements(doc)` parses
  URL-encoded-string or dict documents, Action/NotAction, Resource/NotResource,
  single/list statements. `_policy_to_action_sets()` derives action sets from it.
- **Resource-aware scoping** (`evaluate_privesc_scoped`): each finding is annotated
  `account-wide` vs `resource-scoped`. Full admin requires `Action:*` on
  `Resource:*` (Action `*` scoped to one resource is not flagged as admin). An
  action only counts against resources of its own service, which suppresses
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
  or above the threshold exists. The default exits 1 on any FAIL. Uses
  `SEVERITY_ORDER` + `fails_threshold()`.
- **Scan diff** (`--baseline prev.json`): prints NEW and RESOLVED findings vs a
  previously-saved JSON report. Findings are keyed by `(check_id, resource)`,
  FAIL/WARN only. When both are given, `--state` (DB-backed lifecycle) replaces it.
- **The AI inventory** (`engine/cnapp_ai_inventory.py`, the payload's `ai_inventory`):
  the scanner hands over responses it already received.
  - **What it holds:** `GetAgent`, each agent's action groups and knowledge-base links,
    the knowledge bases, the AgentCore summaries and the assessed gateway targets.
  - **The `listed` rule:** `listed` says, per family and region, whether the list answered.
    Without it, an empty family is unknown, never "none".
  - **Golden outputs:** the hub's serialized golden carries this key.
- **MCP-06** (AgentCore registry approval) runs from `_check_agentcore`, before its "no
  resources" return.
  - **API names:** botocore's (`registries`, `registryId`, `registryRecords`).
  - **Verdicts:** DRAFT, PENDING_APPROVAL and REJECTED FAIL. DEPRECATED and the transient
    and failed states WARN.
  - **Grants:** `bedrock-agentcore:ListRegistries` and `ListRegistryRecords`, in both role
    templates.
- **SageMaker in the AI inventory** (`_sm_inventory`). It reads `ListModels`,
  `ListEndpoints`, `DescribeEndpoint` and `DescribeEndpointConfig`, and emits no check row.
  A model is `deployed` when an endpoint's production variant names it, `False` only when
  every endpoint was read, and `None` (not established) otherwise. The two endpoint reads
  are granted in both role templates.
- **AgentCore listings.** A list read that failed for a reason other than a refusal is
  NOT EVALUATED (AGC-00 WARN), never "No AgentCore resources in this region".
- **Persistent state** (`--state cnapp.db`): SQLite finding lifecycle across scans.
  It covers NEW/RESOLVED/REOPENED/MUTATED drift, MTTR and posture trend. `--sla-days N`
  reports findings open past the SLA. Prints a per-account drift summary.
- **Waivers** (`--suppress KEY --approver NAME [--reason T] [--expires 30d]`, needs
  `--state`): waive a finding out of `--fail-on` gating (it stays open/tracked/scored).
  `--list-waivers` prints active/expired/revoked. A malformed `--expires` is rejected
  (exit 2). It never becomes a permanent waiver without any warning.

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
