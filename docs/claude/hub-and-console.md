# The hub and the web console

Moved out of `CLAUDE.md` word for word. `CLAUDE.md` holds the rules every task needs.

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
(`_REPORT_CSS` light tokens, one severity color-law, red→navy signature (the logo's colours), crown gold for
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
  supply-chain loop: MonitorCloud scans the registry itself, not only CI-pushed SBOMs. **Tier A**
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

### SBOM documents (schema v46)

The supply-chain ingest kept name, version, purl and license per component and dropped the
rest of a CycloneDX document. `engine/cnapp_cyclonedx.py` (pure) now keeps what the document
states: per component its type, group, supplier, publisher, scope, CPE, hashes, copyright,
description and licenses as written; per document its spec version, serial number, version,
timestamp, tools, subject, lifecycle phases and dependency graph. Every enum and pattern in
that module is copied from the CycloneDX 1.6 JSON schema. A malformed value is dropped and
counted, never repaired, and a field the document did not state is absent, not empty.

- Stored in two side tables, `sbom_snapshot_meta` and `sbom_component_detail` (v46), so a
  snapshot stored earlier, or from SPDX or a side-scan, simply has no row and reads as
  "not stated".
- `GET /accounts/{id}/sbom/document?snapshot=` serves one snapshot as a document (metadata,
  field coverage, components with their detail, CVEs). `GET /accounts/{id}/sbom/cyclonedx?snapshot=`
  writes it out as CycloneDX 1.6. A component whose type was never stated is exported as
  `library` (the schema's recommendation for an unknown type) with the property
  `overwatch:type-not-stated`.
- Console: the **SBOM documents** tab of Supply Chain (`components/SbomDocuments.tsx`,
  `lib/sbomDocument.ts`), which also holds the explanations of each field and the glossary.
  The Detected SBOMs tab explains its own figures (`estateNotes`): coverage counts only SBOMs
  MonitorCloud built by side-scan, and an uploaded SBOM does not raise it.

### Proof-carrying attack paths

A ranked path says an attacker can walk it. `engine/cnapp_pathproof.py` (pure) says, per hop,
what the scan read to believe that. It reads only the stored path and the stored graph, so
nothing is rescanned and the scan payload, the goldens and `aws_correlate` are untouched.

- **Route:** `GET /accounts/{id}/paths/proof` (`PlatformService.path_proofs`). The list is
  parallel to `/accounts/{id}/paths`. The console matches a path to its proof by its exact
  node sequence (`lib/pathProof.ts`) and shows it in the path detail (`components/PathProof.tsx`).
- **Strength comes from the edge's own properties, never from its kind:** `conditioned` or
  `has_condition` gives *conditioned*; `verified: false` or a `confidence` such as
  `paths-to-verify` gives *unverified*; `confidence: exposed-secret` (a long-lived key
  modelled as the way in) gives *assumed*; `observed: true` gives *observed*; an edge the
  stored graph does not hold is *unknown*. A path is as proven as its weakest hop.
- **To add a proof rule:** read the function in `aws_live_scanner.py` that writes the edge,
  add an entry to `RULES` keyed by `(kind, basis)`, and remove its line from `NO_RULE`. A
  rule lists the API operations as `service.Operation` in botocore's names. A verify command
  is built with `_cmd`, which returns nothing when an id is missing: never emit a command
  with a placeholder.
- **The tests read the scanner source and botocore** (`tests/test_cnapp_pathproof.py`): a hop
  edge the scanner writes with neither a rule nor a `NO_RULE` reason fails the build, as does
  an operation that is not a describe/get/list read, one the service model lacks, or a CLI
  flag that is not an input member of the operation.
- **A basis computed at the edge site** (`basis=pl[...]`, `f"{basis}-lambda"`) is listed in
  `DYNAMIC_BASIS` with every value it can take, and each value needs a rule.
- **A hop read from a cluster's own API** (a ClusterRoleBinding, a pod's ServiceAccount) has a
  rule with no AWS read and no command, and says that no AWS call re-reads it.
- **Not done:** the AI execution-role hop (the one entry left in `NO_RULE`: each AI service
  reads its role by a different call), any other cloud, and paths that span accounts.
