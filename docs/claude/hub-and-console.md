# The hub and the web console

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

### CNAPP Phase 8 additions (v2.10.0) — hosted multi-account platform (onboarding backend)

This phase turns the CLI scanner into a **self-hosted web platform** WITHOUT changing the
engine. The design is hub-and-spoke: one EC2 hub assumes a read-only cross-account role
for each onboarded account. Every module is pure and takes its dependencies as
arguments. It can be tested offline, and the pure path has no boto3, psycopg or FastAPI.

- **`cnapp_validate.py`** (pure) — `validate_connection(*, expected_account_id, role,
  now_epoch, assume_role_fn, client_factory, ...)` runs four steps in order.
  1. Assume the role.
  2. Call `GetCallerIdentity`. This step has an account-match check that **fails
     closed** and stops the validation: an empty OR mismatched account gives
     UNAUTHORIZED, never HEALTHY.
  3. Run the SecurityAudit canary.
  4. List the org.

  The module also holds `ConnectionHealth` (validating/healthy/degraded/unauthorized),
  `FAILURE_TAXONOMY` and the `cadence()` backoff.
- **`cnapp_onboarding.py`** (pure) — `init_onboarding` creates an ExternalId **on the
  server**, writes it through an injected `secret_writer`, and stores ONLY a
  `secretsmanager://`/`ssm://` **ref**. `build_launch_url` builds the CFN quick-create
  link. `resolve_external_id` never repeats a raw literal in errors.
- **`cnapp_registry.py`** — `AccountRegistry` over the aws_state store (`accounts`,
  `scan_jobs`, `connection_health`). Its upsert is a partial update. On re-onboard it
  keeps the lifecycle and the config that was not touched. It does this through
  `build_upsert` ON CONFLICT, never INSERT OR REPLACE. A `threading.Lock` makes every
  multi-statement write atomic on the shared connection. The same lock makes the
  `consecutive_failures` read-modify-write atomic.
- **`cnapp_service.py`** — `PlatformService` (injected registry/results/session_factory/
  clock/…). **`init_onboarding` is idempotent and REUSES the ExternalId** on re-onboard.
  It never rotates the ExternalId, so it never breaks the deployed trust. It makes or
  renews an onboarding claim, which only validation binds (A-6, below).
  `serialize_scanner` gives the same output as `save_json` + `graph_full`. `org_overview`
  aggregates active accounts.
  - **It is split into mixin modules** (2026-11-29). `PlatformService` inherits each one,
    so every `service.<method>` call is unchanged. A method lives in:
    - `cnapp_service_connectors.py`: the outbound workflow plane (connectors, rules);
    - `cnapp_service_reports.py`: what the hub hands out as a document;
    - `cnapp_service_detection.py`: detection and log ingest;
    - `cnapp_service_findings.py`: the finding workflow;
    - `cnapp_service_supplychain.py`: the supply-chain side;
    - `cnapp_service_onboarding.py`: connecting a cloud that is not AWS
      (`connect_gcp`, `connect_oracle`, `connect_kubernetes`, the Azure consent);
    - `cnapp_service_clusters.py`: the Clusters screen;
    - `cnapp_service_claims.py`: onboarding claims (who holds an account id or a root
      scope uid, taking one over, releasing one);
    - `cnapp_service_shared.py`: `capped`, `DEFAULT_WORKSPACE`, `SLA_DAYS`, which
      `cnapp_service` re-exports. It imports nothing from the hub.
  - A mixin module never imports `cnapp_service`. A guard that reads the service's
    source must read the mixin modules too (`tests/test_declared_truncation.py` finds
    them by name).
- **`cnapp_worker.py`** — `run_scan_job` does these steps:
  - It checks again that the account is still active (TOCTOU).
  - It builds the assumed session.
  - It runs a pre-validate that **fails closed**. Any problem fails the JOB. The ACCOUNT
    is marked `denied` only when AWS actually refused us (`_is_refusal`: an
    `AccessDenied`-family error code, or a session that authenticates into a different
    account).
  - A throttle, a timeout, a short DNS failure or our own expired token fails the job
    and does not change the account's onboarding status. The reason is that `denied`
    removes an account from `trigger_scan`'s ACTIVE set permanently. Before this rule,
    one bad minute stopped scanning an estate until somebody re-onboarded it.
  - It runs the engine and **catches `sys.exit(2)`** (but NOT `KeyboardInterrupt`).
  - It saves the results, and it sets `last_scan_at` only on success.

  Run it with **`python -m hub.cnapp_worker`**. That is one tick, for a cron/CronJob.
  Use `--interval N` to loop. Use `--drain-only` where something else owns scheduling.
  `POST /scans` and `POST /scans/schedule-tick` only ENQUEUE. This worker is the process
  that drains the queue. Without it a hosted deployment records every scan request as
  `queued` and runs none.
- **`cnapp_api.py`** — thin FastAPI routers. RBAC is **workspace-scoped** and **fails
  closed**: the default hook denies and never grants admin. The import is guarded, so the
  backend runs without FastAPI. `OnboardReq.account_id` is pattern-constrained (422, not
  500). `create_hosted_app` wraps the API for hosting: routes under `/api`, the SPA at
  `/` (history fallback).
- **`cnapp_workspace.py` + `cnapp_metering.py` (Phase-4 Slice-1, multi-tenancy/MSSP)** —
  - `WorkspaceStore` holds CRUD for workspaces / members / platform-admins, and the
    account↔workspace binding that the isolation gate reads.
  - `MeteringStore` fails open. It is an append-only, exactly-once usage ledger. Billable
    = accounts under management.
  - RBAC becomes a `Principal` (subject + `{workspace_id:role}` + superadmin). It comes
    from an injected `current_principal` (IdP claims) or the legacy-role shim.
  - The target workspace comes from an `X-Workspace-Id` header.
  - `account_gate` isolates every account-scoped route (cross-tenant ⇒ 404).
  - A `ws-default` workspace holds every account of a single-tenant hub, so the console +
    the legacy hook are byte-identical.
  - `SCHEMA_VERSION` 6→7 (workspaces/members/binding/platform_admins/usage_events; seeded
    + backfilled in `cnapp_backend.backend_for`).
  - Connector + CDR tenant-scoping is a documented follow-up. Connectors stay global for
    now.
- **`deploy/`** —
  - `cnapp-scanner-role.yaml`: single-account, SecurityAudit+ViewOnlyAccess, ExternalId
    trust, side-scan writes opt-in.
  - `cnapp-stackset.md`: org service-managed StackSet auto-enroll.
  - `cnapp-hub-role.yaml`: assume scoped to the role NAME + org.
- **Schema** — `aws_state._DDL` + `aws_state_dialect.POSTGRES_DDL` gain the 3 tables.
  `SCHEMA_VERSION` 1→2. The migration replays `IF NOT EXISTS` and is non-destructive.
  `build_upsert` renders `DO NOTHING` for an empty update set.
- **Verification** — a 19-agent read-only adversarial hunt confirmed **12 defects**. They
  include: ExternalId rotation without any warning, empty-account fail-open,
  shared-connection atomicity, secret in an error string, fail-open RBAC default, TOCTOU,
  a KeyboardInterrupt that was caught and hidden, …. All are fixed and have regression
  tests. **571 tests.** The code reuses `assume_role_session`/`list_org_accounts`/
  `aggregate_results` unchanged.
- **Deferred**: a psycopg connection pool (a single serialized connection works).

### Web Console (`frontend/`) — Phase 1

A **React 19 + Vite + TypeScript + Tailwind v4** SPA (+ `@xyflow/react` for the graph)
over the hub API. It is the screen the operator works in. Its style matches the exported
HTML report: `_REPORT_CSS` light tokens, one rule for severity colours, red→navy as
its own colours (the logo's colours), gold for data terminals / true choke points, and light +
dark themes. It has five screens and one design system:

- **Overview** — posture grade dial + deep-link Top-N tiles + ranked attack paths + choke
  "fix-K-cut-N%" + accounts-by-posture, with an **org ↔ account scope switcher**.
- **Attack Paths** (the main screen) — a ranked worklist of toxic combinations + filters +
  choke rail. A path-detail slide-over holds an **interactive React Flow graph**, the
  6-factor gated-multiplicative score breakdown (exposure × exploitability ×
  max(privilege,impact) × reach × boost), and "Cut this path" → the choke point.
- **Findings** — one deduplicated `finding_catalog` queue (source sub-tabs, group-by,
  on-attack-path filter, inline-expand to affected). Its detail panel shows, in order:
  risk → business-impact → step-by-step remediation → compliance → affected.
- **Cloud Accounts** — an account list with a health chip on each row (inactive rows are
  gray, with a failure-taxonomy hint) + a keyless 5-step **onboarding wizard** (scope →
  identify → deploy CFN/StackSet with the ExternalId, which is shown once → validate →
  first scan).
- **Data layer** (`src/api/client.ts`): `VITE_DATA_SOURCE=sample` is the default. It uses
  engine-generated fixtures in `public/sample/` and makes zero AWS calls. `live` uses the
  hub under `/api`, dev-proxied to `:8000`. The admin write flow (onboard/validate/scan)
  is mocked in sample mode.
- **Backend additions for the console** (all additive; cnapp tests stay green):
  - `serialize_scanner` now emits `finding_catalog`;
  - `PlatformService.get_account_summary` + `get_finding_catalog` + `org_findings`;
  - routes `GET /accounts/{id}/summary|findings` + `GET /org/findings`;
  - `create_hosted_app` for the single deployable.
- **Run**: `cd frontend && npm install && npm run dev` → localhost:5173. Build: `npm run build`
  (tsc + Vite → `dist/`). A common frontend mistake: `.tsx` files are ESM modules, so
  `React.ReactNode` gives an error ("UMD global"). Use `import type { ReactNode }`. React
  Flow custom nodes type props as `NodeProps` and cast `data`.
- **Remaining console screens** (placeholder routes today): Inventory · Identity (CIEM) ·
  Compliance · Remediation · Reports.

### CNAPP Phase 2 (workflow plane) — Connector Framework (`cnapp_connectors.py`)

It routes findings from a scan to the **operator's OWN tools**, under a rules engine. The
tools are Jira Cloud, Slack, PagerDuty (Events v2), Splunk HEC, or a signed generic
webhook. This is the layer that lets the operator act on what the read-only scanner
finds. **Read-only-on-targets is preserved:** a connector makes NO AWS call against any
scanned account. The only outbound traffic is HTTP to the operator's endpoints. The work
was scoped by a scoping-research workflow (exact API shapes), then built, then verified
by an adversarial review. A read-only 6-lens hunt confirmed **8 defects**. All are fixed
and have regression tests.

- **Pure core that can be tested offline** — three steps in order:
  1. `render_jira/slack/pagerduty/splunk/webhook`. These use no secret, no `now()` and no
     http. The Jira description is **ADF**, not a string. Slack always carries a top-level
     `text` fallback + Block-Kit limits. PagerDuty severity is the lowercase enum. The
     webhook envelope is **serialized ONCE** to minified sorted bytes, and the same bytes
     are both signed AND posted.
  2. `request_for` builds the auth header from the transient secret.
  3. `interpret_response` decodes success or error per type. This includes the **Slack
     200-but-`ok:false`** case, which looks like a success but is an error.

  The rules engine is deterministic over its inputs. It has four parts:
  - `rule_matches`: AND across groups, OR within; `not_check_globs` veto;
    `on_attack_path` tri-state; **`severities` allowlist overrides the min_severity
    floor**.
  - `match_finding`: priority order, fan-out, collapse per `(connector, identity)`.
  - `plan`: the dedup/throttle state machine (new / **retry-a-failed-delivery** /
    reopened / escalated / reminder / suppressed).
  - `resolve_stale`: coverage-gated auto-resolve.
- **Injected dependencies** — `http_post` + `secret_reader` + `secret_writer` + an injected
  `now_epoch`. `http_post` is the ONLY point where traffic goes out. `default_http_post`
  over urllib enforces the **SSRF guard**: https-only, blocks 169.254.169.254/16 IMDS, no
  cross-host 3xx. It carries a `method` so the harmless Jira test can `GET /myself`.
  Tests pass a fake `http_post` and never open a socket.
- **Security invariants (needed)** —
  - The operator secret is the Jira token / Slack bot token or webhook URL / PagerDuty
    routing key / Splunk HEC token / webhook signing secret. It is stored **ONLY as a
    `secretsmanager://`/`ssm://` ref** (`store_secret`, min-8-char).
  - It is resolved to plaintext only for a short time inside `dispatch`. It is **never**
    persisted. Errors are `_scrub`bed of any secret substring, with no length gate.
  - It is **never** returned over the API (`_mask_connector` → `secret_configured` bool).
  - Mutation is admin-only, read is for viewers, and access **fails closed**. Connectors
    default to `enabled=0`. `dispatch` does nothing at all unless the connector is enabled.
  - **Idempotent delivery**: `UNIQUE(connector_id, dedup_key)` + claim-then-send.
    `dedup_key = sha1(connector_id | account|check_id)`. It is NOT rule-scoped, so a
    change of winning rule never re-sends.
  - `run_rules` runs match → plan → claim/bump → dispatch → mark. The worker runs it
    after a scan as best-effort: a notify failure never fails a `done` job.
- **Persistence** — `ConnectorStore` over `cnapp_backend.Backend` (dual-dialect), tables
  `connectors` / `connector_rules` / `notification_log`. `SCHEMA_VERSION` **2→3** (additive
  `IF NOT EXISTS` replay). `delete_connector` is atomic and first clears the ledger rows
  that reference the connector by FK.
- **API** (`cnapp_api.py`) — admin: `POST /connectors`, `PUT /connectors/{id}`,
  `POST /connectors/{id}/{enable,rotate-secret,test}`, `DELETE`, rules CRUD,
  `POST /connectors/rules/preview` (dry-run, zero outbound), `POST /accounts/{id}/notify`;
  viewer: `GET /connectors[/{id}][/rules|/deliveries]`, `GET /notifications`.
- **Console** — the **Settings → Integrations** screen (`frontend/src/routes/Settings.tsx`):
  connectors table (type badge · enabled toggle · secret-set pill · last-test), per-type
  add/edit modal with a **write-only** secret field, Test/Rotate/Delete, a per-connector
  rules sub-panel with a **dry-run Preview**, and a **Deliveries** audit tab. It works
  offline through a sample-mode in-memory store (`public/sample/connectors.json`).
  Preview/Send-now are account-scoped (disabled in org scope). No console response ever
  carries a secret.

### CNAPP Phase 2 (compliance breadth) — 30+ frameworks from the NIST spine

Every one of the ~250 checks already carries a **NIST 800-53 Rev 5** control. This axis
is *total*, and it holds 38 distinct controls. So nobody tags 250 checks × 30 frameworks
by hand. A sourced **crosswalk** maps each of those 38 NIST controls to the equivalent
control(s) in **34 other frameworks** (ISO 27001:2022 / 27002 / 27017 / 27018 / 27701,
FedRAMP-Mod, NIST 800-171 r3, CMMC 2.0, NIST CSF 2.0, PCI-DSS 4.0, SWIFT CSCF,
NYDFS-500, DORA, MAS-TRM, HIPAA, HITRUST, GDPR, CCPA/CPRA, PIPEDA, CSA CCM v4, CIS
Controls v8, CIS AWS Foundations, COBIT-2019, BSI C5, NIS2, NCSC-CAF, ATT&CK-Cloud, …),
and coverage is **derived transitively**. A derived tag always reads *"satisfied via
NIST 800-53 AC-3 (crosswalk)"*. It can be traced, and it is never a claim without a
source.

- **`compliance_crosswalk.py`** (pure loader, like `COMPLIANCE_MAP`) — `load_crosswalk`
  / `get_crosswalk` over the bundled `compliance/crosswalk.json` (frameworks + edges +
  a self-declared `nist_universe`). It checks accuracy at load time and raises an error
  on a failure:
  - an edge to a **native** framework is rejected;
  - every `edge.nist` must be in the in-scope universe. This guards against invented and
    drifted controls. It is enforced in **production** through the data-file field, not
    only in CI;
  - non-empty targets + a valid confidence tier are required;
  - ids are unique;
  - an overlay merge (operator custom controls) cannot change a native flag.

  In prod the loader **fails open**: a corrupt file → empty derived block, native pipeline
  byte-identical. A `sha256` `crosswalk_version` digest (order-stable) is put on every
  export, so an export can be reproduced.
- **`aws_live_scanner.crosswalk_scorecard`** (pure fold) — it derives the non-native
  frameworks only from the NIST axis of the native scorecard, which is already computed.
  - A derived control **FAILS iff ANY** contributing NIST control failed. This is
    conservative and safe for an auditor, and it is the same direction as native.
  - Its **confidence = MAX** over contributing edges.
  - `min_confidence` **re-derives** at a tier. It drops lower edges from the universe, from
    the failures AND from the pass_rate. This is exact. It is not a filter applied afterwards that
    loses data.
  - It iterates `sorted(nist_all)` so provenance is deterministic.
  - It is emitted under a NEW `compliance_crosswalk` key through `compliance_payload`
    (the single lockstep source for `save_json` + `serialize_scanner`).
  - The native `compliance_scorecard` (the 5) stays **byte-identical**, and every frozen
    test passes.
- **API** (viewer; reference data) — `GET /compliance/frameworks` (catalog + version),
  `GET /compliance/crosswalk?framework=` (the edges that show how each result was derived), `GET /accounts/{id}/compliance?min_confidence=&frameworks=`, `GET /org/compliance`.
- **Console** — the **Compliance** screen now has two sections: *Directly tested* (5 native)
  and *Crosswalk-derived via NIST 800-53* (34). It has:
  - a family filter;
  - a confidence-tier filter (re-derives);
  - a per-mapping confidence pill from `confidence_mix`;
  - failing-control chips that show provenance (`control ← NIST X · confidence`) on hover;
  - a per-framework **sources** popover (auditor citations);
  - an "informational — confirm with your assessor" disclaimer.

  `frontend/src/lib/crosswalk.ts` ports the fold for sample mode (byte-identical to
  Python: sorted NIST iteration + round-half-to-even).
- **Accuracy rigor** — a scoping workflow sourced the crosswalk from authoritative
  mappings. A read-only adversarial-verify workflow **web-checked a sample of edges**. It
  found **9 mapping errors** (a fabricated PCI id `3.7.9`, a FedRAMP-Moderate control
  that is actually High-only, a CSA CCM off-by-one, NIS2 over-confidence) + **7 code
  defects** (nondeterministic provenance order, TS/Python rounding divergence, an org-merge
  dropping confidence data). All are fixed and have regression tests. A CI **accuracy
  validator** gates the shipped file (every edge's NIST control ∈ the actual 38; no native
  target; sources present; the file's declared universe == `COMPLIANCE_MAP`).

### CNAPP Phase 2 (CTEM) — continuous scheduled scanning + drift digests

This phase changes the hosted scanner from on-demand scanning to continuous exposure
management. It also connects the connector framework to the finding-lifecycle store.
Scans run on a cadence. Each scan is added to the lifecycle DB (drift / trend / MTTR).
One **drift digest** ("what changed since last scan") is delivered per scan through the
connectors.

- **Scheduler** (`cnapp_validate.scan_interval` + `AccountRegistry.scans_due` +
  `PlatformService.schedule_due_scans` + `cnapp_worker.scheduler_tick`) —
  - The cadence is per account, in `accounts.scan_schedule`, a column that already
    existed (off / hourly / daily / weekly / `interval:<sec>`). A bad or non-positive
    value raises an error.
  - `scans_due` = active + healthy + scheduled accounts whose `last_scan_at + interval`
    elapsed AND with no queued/running job. The SQL `NOT EXISTS` is the guard against
    enqueuing a scan twice.
  - A **failing** scheduled scan backs off exponentially (15min→24h over consecutive
    failures, the same as `cadence()`). So a broken account never re-scans every tick.
  - next-due is derived. There is no `next_scan_due` column.
  - `scheduler_tick` = enqueue-due + drain. A cron / `POST /scans/schedule-tick` drives
    it. It is deterministic under the injected clock.
  - **Non-AWS scopes (schema v52).** `scope_schedules(scope_uid, scan_schedule, ...)`,
    created on any open that finds it missing; `scopes` is not altered. The grammar is
    the account cadence's. `ScopeStore.scans_due` = in scope, connection `active` and
    not `unauthorized`, nothing queued or running, last scan QUEUED an interval ago (so
    a failing scope retries once per interval). `schedule_due_scope_scans` skips a
    provider with no plugin. The tick returns `enqueued_scopes`. `GET`/`PUT
    /scopes/{uid}/schedule` (auditor/admin, `scope_gate`); for an AWS account the route
    reads and writes `accounts.scan_schedule`. The read says `held` when the scheduler
    will not queue the scope, and why. The console's control is the strip under each
    connection on Cloud Connections (`lib/scopeSchedule.ts`).
- **Every cloud at org scope.** `GET /org/findings?clouds=all[&provider=]` adds each
  non-AWS scope's catalog with `provider` and `scope_uid` (the default stays AWS, which the
  MITRE, projects and report roll-ups read). `GET /org/scope-paths` serves every non-AWS
  scope's ranked paths under a declared cap. Both skip a scope whose ancestor's scan is
  stored (`_summed_scope_payloads`). Findings, Attack Paths and Cloud Assets show a cloud
  filter (`components/CloudFacetBar.tsx`, `lib/cloudFacet.ts`) whose chips say how much of
  each cloud a scan covers. `GET /scopes/{uid}/graph/blast-radius` walks any scope's graph
  over its provider's vocabulary; Graph Explorer lists every scope.
- **Scheduled reports:** a disabled connector is `skipped`, not `failed`, and gives the
  window back so enabling it in the same window still sends.
- **Labels on any scope (schema v53).** `scope_tags(scope_uid, tag, ...)`, created on any
  open that finds it missing. `GET`/`PUT /scopes/{uid}/tags` (auditor/admin, `scope_gate`,
  in the route walk); PUT replaces the whole set. A label is 1 to 63 of
  `[A-Za-z0-9._:/=-]`, at most 20 per scope (`cnapp_scopes.ScopeTags`). AWS accounts take
  them too. Labels never change what a scan reads or how a finding is judged.
- **The Clusters screen.** `GET /org/clusters`, `/org/clusters/namespaces` and
  `/org/clusters/workloads`, and a cluster's detail page, `GET /scopes/{uid}/cluster`
  (`docs/claude/multicloud-kubernetes.md`).
- **The organization dashboard (`hub/cnapp_dashboard.py`).**
  - `GET /org/coverage`: per source (each cloud, code scanners, imports, connected
    repositories, DAST imports, runtime detections, runners) whether it is connected and
    how much a scan reached; a source with no store says why.
  - `GET /org/compliance/frameworks`: every framework (native and crosswalk-derived) summed
    over every scanned scope of every cloud (`_scanned_estate`), named with its crosswalk
    edition, with the failure rate failed / (failed + passed) and the worst scopes by rate.
    `/org/compliance` (AWS, summed) is unchanged.
  - `GET /org/trends?days=7|30`: new, resolved and open findings and the posture change per
    AWS account from the lifecycle store; other clouds are `not_recorded`.
  - `GET /org/runtime?window_hours=`: detections in the window by source, band, workload and
    namespace; a pod a proposed KubeArmor policy covers is matched by
    `k8s_kubearmor.policy_name`. Audit only.
  - `GET`/`PUT`/`DELETE /me/overview-layout` (schema v55, `overview_layouts`): the caller's
    panel order and hidden panels per workspace; ids are validated, data is never stored.
  - D38: `POST /scopes/{uid}/dast` (admin) imports a ZAP Traditional JSON report
    (`engine/cnapp_dast.py`; schema v56, `dast_reports`); `GET /scopes/{uid}/dast`,
    `GET /org/dast`. `GET /org/code-secrets` reads connected repositories' files with
    `aws_sidescan.scan_text_secrets` (preview only, never verified).
  - Console: the Overview's coverage strip and arrangeable panels
    (`components/DashboardPanels.tsx`, `lib/dashboard.ts`); every panel's empty state is
    one of not connected, never scanned, nothing found, could not load, or the hub's
    reason.
- **Semgrep inbound connector.** `semgrep` in `INBOUND_TYPES`, host `semgrep.dev` only;
  `GET /api/v1/deployments` (probe), `/api/v1/deployments/{slug}/projects/{name}` (the
  project check) and `/api/v1/deployments/{slug}/findings?issue_type=sast&repos=` (pages
  from 0, full pulls only), from Semgrep's OpenAPI. KICS SARIF (driver `KICS`) is filed as
  IaC. Checkmarx One's API was not verified and is not built (its SARIF already imports).
- **Connection history (schema v54).** `connection_events(connection_id, at, status_from,
  status_to, health_from, health_to, detail)`. `ScopeStore.create_connection` writes the
  first record and `set_connection_health` (the only writer of a connection's state)
  writes one whenever status or health changes, and none when nothing did. `GET
  /connections/{id}/history` (auditor, the workspace check, in the route walk).
- **Lifecycle wiring** (`PlatformService.record_lifecycle`, called by the worker) —
  - It adds each completed scan's results to a shared `aws_state.StateStore`
    (`record_scan → classify_and_diff → record_posture`), the same as the CLI `--state`
    pipeline.
  - Region is pinned to `HOSTED_REGION='all'`. This is a byte-stable coverage partition
    for a full multi-region hosted scan. Never use `payload['region']`, which the engine
    mutates.
  - `scan_id=job_id` (globally unique).
  - It **fails open**: `state=None` or any lifecycle error never fails a `done` scan.
  - Coverage-gated resolve works because `serialize_scanner` carries ALL results (PASS
    included). So a remediated check stays covered and its finding resolves.
- **Drift digest** (`cnapp_connectors.build_drift_digest` + `render_*_digest` +
  `dispatch_digest` + `run_digest`, all in the leaf) —
  - The builder is PURE: lossless `counts = len(drift lists)`; `newly_on_path` a strict
    subset of `newly_exposed` with on-path favored in the top-N; `material_change` from
    the persisted drift; compliance delta.
  - There is one summary per (account, **window**). The window is `per_scan` (the
    scan_id) or `daily` (a UTC day fold).
  - It is **idempotent** through a dedicated `digest_log` table
    (`UNIQUE(connector_id, digest_key)`, claim-then-send). This table is SEPARATE from
    the per-finding `notification_log`, so `plan`/`resolve_stale` need to know nothing
    about digests.
  - A **failed** digest can be retried (claim returns the existing failed/pending row →
    at-least-once).
  - Connectors **opt in** per-connector through
    `config.digest = {enabled, only_on_material_change, min_new, account_globs}`. This is
    NOT a rule flag. The material / min_new gates run BEFORE the claim.
  - `dispatch_digest` reuses `request_for` / `interpret_response` / `_resolve_secret` /
    `_scrub`. So the SSRF guard, byte-stable webhook signing, and secret-scrubbing also
    apply to digests.
  - Digest is a **sibling path** to per-finding `run_rules`. Both run from the worker's
    best-effort block, and nothing is sent twice.
- **Persistence** — `SCHEMA_VERSION` **3→4** (`digest_log` sqlite + Postgres twins,
  `IF NOT EXISTS`, no ALTER); `delete_connector` clears `digest_log` first (FK).
- **API** (admin: `POST /scans/schedule-tick`, `PUT /accounts/{id}/schedule`,
  `POST /accounts/{id}/digest/preview`; viewer: `GET /accounts/{id}/{trend,mttr,drift}`,
  `GET /connectors/{id}/digests`, `GET /digests`). **Console** — a "What changed since last
  scan" + posture-trend sparkline card on Overview (`DriftCard`), a per-account cadence
  selector on Cloud Accounts, and a "Send drift digests" toggle (+ material / min-new) in
  the Settings connector editor.
- **Rigor** — a design judge-panel (3 architectures → scored synthesis) decided the
  digest-idempotency / connector-selection / scheduler-placement questions. A read-only
  adversarial-verify workflow confirmed **6 defects** (a failing scan that retried again
  and again with no backoff, a cadence PUT-vs-POST 405, a failed digest that was not
  retried, `interval:0` turning the schedule off without any warning, `newly_on_path`
  subset break). All are fixed and have regression tests. **1237 tests.**

### CNAPP Phase 4 — enterprise-readiness slices (AccuKnox-competitive, v2.27–v2.30)

Four hosted/packaging/console slices from the AccuKnox-competitive roadmap. All keep the
rules that always apply: `aws_correlate.py` byte-frozen (sha256-pinned by
`test_correlate_frozen.py`), every new NIST tag inside the frozen crosswalk universe,
and **read-only / zero new scanned-account contact**. Each slice went through the full
review process (scoping workflow → batched build → read-only adversarial-verify → fix +
regression tests → `--no-ff` merge). `aws_live_scanner.VERSION` tracks the platform, so
these version changes move it even though the scanner engine is not changed.

- **Slice 1 — multi-tenancy / workspaces + workspace-scoped RBAC + usage metering (MSSP)**
  (v2.27.0) — one hub serves many isolated, metered tenant workspaces. The data model +
  `cnapp_workspace.py`/`cnapp_metering.py` are described in the Phase-8 section above
  (`SCHEMA_VERSION 6→7`). 5 adversarial defects fixed (two cross-tenant leaks on
  non-path-param routes, a global-scheduler scope break, two control-plane 500s).
- **Slice 2 — air-gapped / zero-telemetry packaging + Terraform onboarding + Marketplace**
  (v2.28.0) —
  - `NETWORK.md` is the full egress inventory. It states ZERO telemetry and no calls to
    the vendor. `tests/test_zero_telemetry.py` enforces it with a recursive AST check on
    every shipped module.
  - Offline packaging: pinned `requirements*.txt`, a `--no-index` multi-stage
    `Dockerfile`, `scripts/build_offline_bundle.sh`, the fail-closed `cnapp_server.py`
    ASGI launcher, `docs/AIRGAP_RUNBOOK.md`.
  - A `deploy/terraform/scanner-role/` module. `tests/test_terraform_parity.py` keeps it
    equivalent to the CFN, action for action.
  - A self-hosted `deploy/marketplace/` container listing, priced on
    accounts-under-management.
  - 9 adversarial defects fixed (incl. a **critical** botocore pin conflict that broke the
    offline build, and gaps in the guard/parity tests themselves).
- **Slice 3 — interactive product tour + shareable deep links** (v2.29.0, frontend-only) —
  - The URL is now the single source of truth for scope (`?scope=`) and for every open
    panel. This uses a shared `lib/deeplink.ts` `useDeepLinkPanel` hook + collision-free
    `pathId` / lossless `vulnKey` codecs that resolve against the *unfiltered* catalog.
  - A portalled product tour (`lib/tour/` + `components/tour/`) replays **5 prepared
    scenarios over the live console**. It navigates, sets scope, highlights real
    `data-tour` anchors through `MutationObserver`, and opens real panels. It advances
    automatically, and the user can take control at any time.
  - First JS test harness (**Vitest**): deep-link codec tests + a guard that fails when a
    scenario no longer matches the fixtures.
  - 8 adversarial defects fixed (pathId collision, the tour taking keyboard input while
    the user was typing, off-path deep-link no-op, org-scope upload target, …).
- **Slice 4 — supply-chain ingest: SBOM snapshot/diff + license policy + standalone VEX + a
  CI/CD image-scan Action** (v2.30.0) — the external-vuln ingest plane becomes a durable
  supply-chain timeline that can be diffed.
  - `aws_sbom_diff.py` (pure) diffs two account-scoped snapshots of one subject (added /
    removed / version- / license-changed + CVE delta).
  - `aws_license.py` (pure) normalizes each component license to an SPDX id + category.
    It evaluates a policy **on read**, and config can override the policy
    (`LIC-DENY → CM-7`, `LIC-REVIEW → CM-8`).
  - `aws_vex.py` (pure) parses **OpenVEX + CSAF-VEX** into a subcomponent-scoped
    `vex_statements` ledger. Suppress-but-track works in **both directions**: a statement
    made before a scan also suppresses a later row.
  - `SCHEMA_VERSION 7→8` (`sbom_snapshots`/`sbom_components`/`sbom_snapshot_cves`/`vex_statements`).
  - An **`ingest`** RBAC tier below admin (viewer < ingest < admin) lets a CI token POST
    `/ingest` but not onboard/scan. A shell-only `.github/actions/overwatch-image-scan/`
    (Trivy → CycloneDX → hub) provides the CI path.
  - New viewer routes `GET /accounts/{id}/sbom/{subjects,snapshots,diff}`, `/components`,
    `/license-findings`, `/vex`; a **Supply Chain** console screen.
  - 11 adversarial defects fixed (HIGH purl-blind VEX over-suppression →
    product-wide-only; cross-account snapshot collision → `f"{account}:{doc_id}"`;
    epoch-tie merge; license AND-join precedence; …).
- **Slice 5 — agentless ECR registry enumeration + opt-in layer-pull** (v2.31.0) — this
  completes the supply-chain work: MonitorCloud scans the registry itself, not only
  CI-pushed SBOMs.
  - **Tier A** (always-on, no new grant) widens CNT-02 to the newest-N *tagged* images per
    repo. It is bounded per repo, and by a per-scan aggregate budget `_ecr_budget`. It
    reads Amazon's native basic/enhanced scan findings. It also detects the registry
    scan-mode.
  - **Tier B** is opt-in and needs **two keys**: `--side-scan-images` + the
    `CnappImageLayerPull` grant. It pulls layers and runs MonitorCloud's own SBOM→OSV
    pipeline (Inspector-independent) through the new pure `aws_registry_sbom.py`.
  - New checks **CWPP-05** (HIGH) / **CWPP-06** (CRITICAL, KEV), filtered to
    CRIT/HIGH-or-KEV.
  - Native + own-SBOM CVEs MERGE onto the same `ECRImage` node (split by `scan_source`)
    and are stored as Slice-4 snapshots that can be diffed.
  - A **registry-only** image (no inbound RUNS_IMAGE) carries `HAS_VULN` but never enters
    `E_PATH`. It is a finding made before deployment and never a false CRITICAL (`aws_correlate.py`
    byte-frozen; `SCHEMA_VERSION` stays 8).
  - The one new network primitive is the hardened, allowlisted `aws_layer_fetch.http_get`
    (HTTPS + `*.amazonaws.com` only, redirect-revalidated, byte-capped, short-read
    fail-closed).
  - New viewer routes `GET /accounts/{id}/registry/{repos,images}`; a console **Registry**
    tab.
  - IAM: `CnappImageLayerPull` in CFN + count-gated Terraform (`enable_image_layer_pull`,
    default false, repo-scoped + tag-gated on `cnapp:imagescan`; parity-tested incl.
    Resource/Condition).
  - **20 adversarial defects → 18 fixed + regression-tested** (HIGH: redirect-follow SSRF
    bypass, truncated-read partial bytes, partial-rootfs false-clean, CNT-02-in-posture;
    …). 2 LOW were dropped (CFN block-scoped parity, which is impractical with the opt-in
    comment prose). Full suite **1811**.

### The AI security dashboard

`hub/cnapp_ai_dashboard.py` (pure) builds three views from what the hub already stores. It
reads no cloud and no prompt.

- **`AI_CHECK_PREFIXES`** is the one list of AI checks per cloud. The console's copy is in
  `frontend/src/lib/dashboards.ts`, which the AI Security dashboard and `lib/toprisks.ts`
  both use. `tests/test_ai_dashboard.py` fails when the two lists differ, when a prefix names
  no check in `engine/` or `providers/`, or when a node kind of class "AI" has no `ROLE`.
  To add an AI check family, add its prefix in both places.
- **Assets** (`GET /org/ai/posture`, `PlatformService.org_ai_posture`):
  - every node of class "AI" in each scope's `graph_full`;
  - the `facts.ai.servers` of each cluster's runner report.

  `NOT_RECORDED` states, per cloud, what a scan checks but does not keep as an asset. Keep it
  true when a scanner starts storing more.
- **Findings:** the FAIL and WARN entries of each scope's `finding_catalog` whose check is an
  AI check. A check's resources are its `distinct` count. The asset ranking is over the at
  most 25 names an entry lists, and the response says so.
- **Runtime** (`GET /org/ai/runtime?days=`, which must be 7, 30 or 60): the `aidr_decisions`
  ledger of the workspace's accounts. Dating and windowing:
  - a row is in the window when it was last seen in it;
  - it is drawn on the day it was first seen;
  - the detector's ISO time is used when it parses, otherwise the hub's receipt time;
  - `dated_by` counts which rows used which.

  `requests` is always None with `requests_why`, because the ledger holds detections only.
- **Console:**
  - `components/AiPanels.tsx` holds `AiPosturePanels` (the AI Security screen at org scope),
    `AiRuntimePanels` (AI Detections at org scope) and `AiOverviewPanel` (the Overview panel
    `ai-security`);
  - the pure parts are in `lib/aiDashboard.ts`;
  - the samples are `org_ai_posture.json` and `org_ai_runtime.json`, from
    `scripts/gen_scope_samples.py`.
- **The stored AI inventory** (`engine/cnapp_ai_inventory.py`, the AWS payload's
  `ai_inventory`). The scanner hands it responses it already has, at five points:
  - `GetAgent`;
  - the action-group details;
  - `ListAgentKnowledgeBases`;
  - the knowledge-base listing and detail;
  - the AgentCore summaries and the assessed gateway targets.

  `listed` records, per family and region, whether the list read answered. Without that, an
  empty family is unknown. `cnapp_ai_dashboard.ai_inventory` rolls it up. To keep another
  AWS AI fact, add a method to `AiInventory` and call it where the scanner already holds the
  response. A new read needs a grant (CLAUDE.md rule 14).
- **Not built:** SageMaker deployed versus not deployed (it needs `ListEndpoints`, a new
  read) and red teaming (active probing, D20).

### Registry images joined to running pods

- **The cluster side.** `engine/k8s_inventory._running_images` stores the images a cluster's
  pods run, keyed by the `imageID` digest of each container status. It reuses
  `k8s_runner_checks.running_images`, is bounded, and is `None` when the pods were not read.
- **The registry side.** A registry scan keeps an image's `index_digest`, the manifest
  list it was resolved from (`aws_registry_oci.pull_layers(index_out=...)`).
- **The join.** `PlatformService._annotate_running` marks a row:
  - `running`, only on a digest or index-digest match;
  - else `not_seen`, saying how many clusters were read;
  - else `unknown`, with the reason. That covers no cluster holding running images, and a
    row scanned before `index_digest` existed.

### Running images with known vulnerabilities

`PlatformService.org_running_vulnerable_images` (`GET /org/running-vulnerable-images`)
lists the registry images that `_annotate_running` marks `running` and that have at least
one of: a known-exploited (`kev`), critical, high or exploitable CVE.
- **Counts:** `aws_registry_connectors._severity_counts` counts `EnrichedMatch.kev` and
  `exploit_available == "YES"`.
- **Ranking:** known exploited first, then a pod on one of the cluster's stored
  `attack_paths` (node `k8s:<uid>:<ns>:Pod:<name>`), then critical, high and pod counts.
- **Unknown state:** an image whose running state is unknown is counted in
  `running_unknown`, never as not running.
- **What it isn't:** a view, not a check. It adds no catalog finding and no score.
- **Who sees it:** a member restricted to visibility groups gets none, with the reason,
  because registries are workspace-wide.

### Vulnerable images in Kubernetes attack paths

`engine/k8s_image_vulns.py` (pure) draws `KubePod -RUNS_IMAGE-> KubeImage -HAS_VULN->
Vulnerability` under the pods already on the KIEM graph. `k8s_kiem.analyze(image_vulns=...)`
draws it before the path search, and `cnapp_correlate` reads it through
`_iter_vuln_edges` / `is_exploitable`.
- **Where the CVEs come from:**
  - `from_runner`: the runner's image reports, under the same vouching conditions as its
    image checks, matched against the scan's OSV bundle;
  - `ScanRequest.image_vulns`: `PlatformService.registry_image_vulns`, the registries' stored
    `top_vulns` by platform digest and index digest. The worker passes it for every cluster
    scan.
- **Joining images to pods:** only by the digest a container status reports.
- **Bounds:** at most `MAX_VULNS_PER_IMAGE` edges per image, the most exploitable first.
- **Node kind:** `KubeImage` (`image=True`), registered in all four places (CLAUDE.md
  rule 15).

### Fix guidance per image

`aws_registry_connectors.top_vulns` and `fix_guidance` keep, on each registry image row:
- the worst CVEs, known exploited first;
- per (package, installed version): the fixed versions the advisories name, listed and never
  compared, with the critical, high, known-exploited and unfixed counts.

The running-images view carries `fixes`. A row scanned before this has none, and the
console says so.

### Check wiring for every cloud

`tests/test_provider_check_wiring.py` checks two things:
- **Declared checks are wired.** Every declared `AZ-`, `GCP-`, `K8S-` or `OCI-` check is a
  key of a dispatch table (an upper-case dict of functions), or falls under
  `OTHER_EMITTERS`. Each module named there must name the id or its prefix.
- **Functions are called.** Every function in the `azure_`, `gcp_`, `k8s_` and `oracle_`
  engine modules is referenced by production code, or listed in `TEST_ONLY` with what
  production uses instead.

### Every cloud's MTTR and digests, image coverage, request counts, Nuclei, the summary report

- **MTTR and digests.** `cnapp_worker.run_scope_job` sends `notify_digest` after
  `record_scope_lifecycle`. `/scopes/{uid}/mttr` and `/scopes/{uid}/drift` read the same
  lifecycle store as AWS.
- **Image coverage.** `PlatformService.image_coverage` reports, per image in
  `running_images`, whether its CVEs were read:
  - by the runner (a vouched node's scanned report);
  - by a registry scan (digest or index digest);
  - by both, or by neither.

  `cluster_detail` carries it, and the cluster page's Workloads tab shows it.
- **Request counts (D39, schema v58).** `aws_ingest_aidr.parse_traffic` reads only the
  target, window and counts. `aidr_traffic` keeps one row per (account, target, window),
  and a re-push replaces it. `runtime_rollup(traffic=...)` sums the windows that end in the
  period, and says when one began before it.
- **Nuclei.** `cnapp_dast.parse_report` routes an object with `site` to ZAP and a list to
  Nuclei. The Nuclei fields are its `ResultEvent` json tags. The import route takes either.
- **Burp.** An object with `burp_xml` (the XML export's text) goes to `parse_burp`, read from
  the DTD Burp writes into every export. The request, response, detail, location, IP and query
  string are dropped. A declared entity or an external DTD is refused, and so is an export
  over 64 MB.
- **The dashboard summary report.** `cnapp_report` `dashboard-summary` is in `ORG_ONLY`:
  - the account route answers 400;
  - a schedule with an account is refused;
  - `report_inputs` sets `scanned` to every cloud's scanned scopes.

### DAST import and estate coverage in the console (2026-11-29)

- **DAST import.** The Attack Surface page's `DastImportPanel` imports a ZAP, Nuclei or Burp
  report for a scope. `lib/dastImport.dastBody` builds the body the hub routes on, and says
  in plain words why a file is not the chosen format.
- **Estate coverage.** On Attack Paths at organization scope, the cross-account paths carry
  `lib/estateCoverage.estateCoverageNotes`: whether the estate search finished
  (`engine/cnapp_estate` coverage), capped pairs, and when it was computed. With no path
  and a search that did not finish, or did not say, a note says the list may not be whole.

### Screens loaded on demand (2026-11-29)

`frontend/src/App.tsx` imports only the shell, `Login`, `Overview` and `Placeholder`
statically. Every other screen is declared on one line with
`lazyRoute('<name shown on failure>', () => import('./routes/<File>'), '<export>')`
(`lib/lazyRoute.ts`) and is its own content-hashed chunk under `dist/assets/`. Add a new
screen the same way; `lib/chunkLoad.test.ts` reads those lines and fails on a static screen
import, a dynamic import outside `lazyRoute`, or an export the file does not have.
`lazyRoute` puts the console's `Loader` around the screen while it is fetched and
`components/ScreenBoundary.tsx` around that: a failed fetch, or a screen that throws while
drawing, shows its reason and a retry, never a blank area. The boundary is per screen
instance, so it stays up when only a route parameter changes; the user retries or leaves.
The hub answers a missing file under `/assets` with a 404, not with `index.html`
(`cnapp_api._SPAStatics`, `tests/test_spa_build_mode.py`), so a chunk name from before a
redeploy fails as a load error.

### Guards against a check that cannot work

`tests/test_aws_api_names.py` holds two guards.
- **Engine names.** The `aws_*` engine modules' AWS calls must use botocore's names: input
  members for arguments, output members for result keys read off a call and for `_tokens`
  keys, and real operations for `get_paginator`.
- **Test fakes.** A test's fake AWS response (`fake.op.return_value = {...}`, or a fake
  class's `def op(...): return {...}`) may only use output members. Non-AWS names that
  collide with an operation are listed in `NOT_AWS` / `NOT_AWS_FAKES` with the reason.
- **Reachability.** Every `AWSLiveScanner` method that calls `_add` must be reachable from
  `run`, or from production code outside the class.

The remediation text's `aws ...` commands are not covered. The AWS CLI renames and adds
arguments botocore lacks, so checking them would need the CLI's own tables.

### Trends for every cloud

`PlatformService.record_scope_lifecycle` is called after each scope scan in
`cnapp_worker.run_scope_job`. It is `record_lifecycle` without the AWS inputs:
- one partition (`HOSTED_REGION`);
- no global sections;
- no "an empty listing covers these checks" map.

A finding therefore resolves only when its own check ran, and checks not evaluated are
excluded. `org_trends` lists every cloud's scopes. A scope nested in a scanned scope is
marked `nested` and is not summed.

### Registries managed in the console (schema v57)

`hub/cnapp_registries.py` stores registries added in the console (`registry_connections`) and
every registry's latest scan (`registry_scans`). A console registry is the same definition
`CNAPP_REGISTRIES` holds, so `aws_registry_connectors.parse_connector` checks both.

- **Routes:**
  - `POST /registries` adds a registry to the caller's workspace (admin);
  - `PUT /registries/{id}` is a partial edit, and `{"enabled": false}` turns a registry off
    (admin, `registry_gate`);
  - `DELETE /registries/{id}` removes it (admin, `registry_gate`);
  - `POST /registries/patterns/test` says which patterns keep one `repository[:tag]`. It is
    pure and reads nothing (auditor).

  A hub-config registry answers 409 to PUT and DELETE. A request may not set `secret_ref`,
  `workspace_id` or `connector_id`.
- **Credential.** The console sends `secret` once. `PlatformService._save_registry` checks
  the whole definition first, then calls `cnapp_connectors.store_secret` (same 8-character
  minimum), and stores only the returned reference. Removing a registry drops the
  reference, but the secret stays in the secret store.
- **JFrog Cloud** (`jfrog_cloud: {"instance"}`): the host is `<instance>.jfrog.io`, or
  `<instance>-<repo-key>.jfrog.io` for the subdomain method. Source: docs.jfrog.com,
  "Additional Docker Information". An instance name with a dot is refused.
- **Patterns.** A pattern is a regex string, `{"regex"}` or `{"wildcard"}`
  (`aws_registry_kinds.compile_pattern`). A wildcard becomes `[^:]*` and `[^:]`, and passes
  the same backtracking checks: at most `MAX_UNBOUNDED` runs of `*`.
  `aws_registry_kinds.explain` reports each level separately.
- **Status** (`cnapp_registries.scan_status`):
  - completed: no gap, and every image was scanned;
  - incomplete: some images were scanned and something fell short;
  - failed: nothing could be scanned.
- **Schedule.** `scan_interval_hours` is 0 (only when asked) or 1 to 168. A console
  registry defaults to 24; a hub-config entry that does not say is 0. The worker calls
  `scan_registries` each tick, and `REGISTRY_SCANS_PER_TICK` is 1. A drain-only replica
  does not schedule them.
- **Not built:** an in-cluster registry scanner. The in-cluster runner already reports the
  images each node holds (`engine/k8s_runner.py`), which covers registries the hub cannot
  reach for images that run.

### SBOM documents (schema v46)

The supply-chain ingest kept name, version, purl and license per component and dropped the
rest of a CycloneDX document. `engine/cnapp_cyclonedx.py` (pure) now keeps what the document
states. Per component it keeps the type, group, supplier, publisher, scope, CPE, hashes,
copyright, description and licenses as written. Per document it keeps the spec version, serial
number, version, timestamp, tools, subject, lifecycle phases and dependency graph. Every enum
and pattern in that module is copied from the CycloneDX 1.6 JSON schema. A malformed value is
dropped and counted, never repaired. A field the document did not state is absent, not empty.

- Stored in two side tables, `sbom_snapshot_meta` and `sbom_component_detail` (v46). So a
  snapshot stored earlier, or from SPDX or a side-scan, has no row and reads as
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

A ranked path says an attacker can follow it. `engine/cnapp_pathproof.py` (pure) says, per hop,
what the scan read to support that. It reads only the stored path and the stored graph. So
nothing is rescanned, and the scan payload, the goldens and `aws_correlate` are not changed.

- **Route:** `GET /accounts/{id}/paths/proof` (`PlatformService.path_proofs`). The list is
  parallel to `/accounts/{id}/paths`. The console matches a path to its proof by its exact
  node sequence (`lib/pathProof.ts`) and shows it in the path detail (`components/PathProof.tsx`).
- **Strength comes from the edge's own properties, never from its kind:**
  - `conditioned` or `has_condition` gives *conditioned*;
  - `verified: false` or a `confidence` such as `paths-to-verify` gives *unverified*;
  - `confidence: exposed-secret` (a long-lived key modelled as the entry point) gives
    *assumed*;
  - `observed: true` gives *observed*;
  - an edge the stored graph does not hold is *unknown*.

  A path is only as proven as its least proven hop.
- **To add a proof rule:** read the function in `aws_live_scanner.py` that writes the edge,
  add an entry to `RULES` keyed by `(kind, basis)`, and remove its line from `NO_RULE`. A
  rule lists the API operations as `service.Operation` in botocore's names. A verify command
  is built with `_cmd`, which returns nothing when an id is missing. Never emit a command
  with a placeholder.
- **The tests read the scanner source and botocore** (`tests/test_cnapp_pathproof.py`). Each
  of these fails the build:
  - a hop edge the scanner writes with neither a rule nor a `NO_RULE` reason;
  - an operation that is not a describe/get/list read;
  - an operation the service model lacks;
  - a CLI flag that is not an input member of the operation.
- **A basis computed at the edge site** (`basis=pl[...]`, `f"{basis}-lambda"`) is listed in
  `DYNAMIC_BASIS` with every value it can take, and each value needs a rule.
- **A hop read from a cluster's own API** (a ClusterRoleBinding, a pod's ServiceAccount) has a
  rule with no AWS read and no command, and says that no AWS call re-reads it.
- **Not done:** the AI execution-role hop, any other cloud, and paths that span accounts. The
  AI execution-role hop is the one entry left in `NO_RULE`, because each AI service reads its
  role by a different call.

### Review 2026-11-22: the body cap, connector names, unknown encryption (2026-11-29)

- **Every request body is capped (I-6).** `hub/cnapp_body_limit.BodyLimitMiddleware` is the
  outermost middleware of `create_app`. It answers 413 before a body is read when
  `Content-Length` is over the route's limit, and at the limit for a chunked body. The
  default is 1 MiB. A route that takes a document or a feed batch is named in
  `ROUTE_LIMITS` with a bound the code already holds. **A new route that takes more than
  1 MiB needs an entry there**, and `tests/test_review_2026_11_22_open.py` fails an entry
  that names no real route.
- **A connector's name is unique inside its workspace (A-8, schema v59).**
  `connectors.workspace_id` copies the binding in `connector_workspace`, and
  `ix_conn_ws_name` is the unique index. The index is not in the base DDL: it is created
  by `aws_state_dialect.CONNECTOR_NAME_UPGRADE` on every open, on both engines, after the
  column is added. No code looks a connector up by name.
- **A store's encryption has three states (C-18).** `aws_dspm.compute_inventory` serves
  `encrypted` as `true`, `false`, or `null` with `encrypted_reason`, and counts the
  `null` stores in `encryption_unknown`. The console reads anything that is not exactly
  `true` or `false` as "Encryption not established" (`lib/dataStores.encryptionOf`) and
  shows the reason.

### Review 2026-11-22: workspace status is enforced (A-3, decided 2026-11-29)

`workspaces.status` was stored and enforced nowhere. Now:

- **`suspended`**: the workspace stays readable. Every write and every scan is refused.
- **`archived`**: every request is refused, reads included.
- A platform administrator is **not** exempt inside the workspace. They restore it first,
  with `PUT /workspaces/{ws_id}` (`{"status": "active"}`), which stays platform-admin only.
  `GET /workspaces` and, for a platform administrator, `GET /workspaces/{ws_id}` still
  answer for an archived workspace, so it can be found and restored.

**The refusal.** HTTP 423, `detail` starting `workspace suspended:` or `workspace
archived:` (`cnapp_workspace.STATUS_REASONS`), and the header
`X-OverWatch-Workspace-Status`. A read that answers in a suspended workspace carries the
same header. Someone who is not a member gets the usual 403 or 404 and learns nothing.

**One choke point.** `cnapp_api.enforce_workspace_status` is called where a request's
workspace is resolved, never by a route: by `workspace_ctx` (every route behind `require`,
`account_gate`, `scope_gate`, `connector_gate`, `registry_gate`) and by `ws_admin_gate` /
`ws_member_gate`. A new route is covered by using any existing gate.
- A write is any method other than GET, HEAD or OPTIONS, except the POST routes named in
  `cnapp_api.READ_ONLY_POSTS` (a query or a preview that writes nothing and calls
  nothing). **A new read-only POST must be added there**, or it is refused in a suspended
  workspace.
- A platform administrator with no workspace selected is checked against the workspace
  that owns the account, scope, connector or connection in the path
  (`PlatformService.owner_block`), against `/workspaces/{workspace_id}/...`, and, for a
  write, against `ws-default` (where such a write lands). Their all-workspaces lists leave
  an archived workspace's accounts and scopes out (`_ws_accounts`, `_ws_scopes`).
- Two routes have no session and enforce the status themselves: the SCM webhook
  (`ScmService.receive_webhook`, after the signature, `ScmHeld` → 423) and the local
  accounts routes (`cnapp_authn_api._require_ws_admin`).
- `tests/test_workspace_status.py` walks the route table: every write refuses when
  suspended and every route refuses when archived, as a member, as a platform
  administrator, and as one with no workspace selected. A route that belongs to no
  workspace is named in its `PLATFORM_ROUTES`, and must answer a workspace admin 403.

**Nothing runs in the background either.** `PlatformService.workspace_block` /
`scope_block` are asked by:
- the scheduler: `schedule_due_scans` and `schedule_due_scope_scans` queue nothing, and
  `scans_held_by_workspace` lists what was due and not queued, with the reason. The tick
  returns it as `held`. The schedule read (`GET /scopes/{uid}/schedule`) says
  `held: "not scanned: workspace suspended: ..."`.
- the worker: a job queued before the status changed ends as a **failed** job whose
  error starts `not scanned: workspace suspended`. No session is opened, nothing is
  stored, and the account's onboarding status and the connection's health do not change.
  `revalidate_denied` makes no call for it.
- on-demand scans: `POST /scans` from a platform administrator's sweep leaves those
  accounts out and names them under `held`; `trigger_scope_scan` raises.
- deliveries: `notify_account` and `notify_digest` send nothing and answer `held`; a
  report schedule is `skipped` with the reason and keeps its window; ticket read-back,
  code-scanner pulls and scheduled registry scans count the connector under `held` and
  make no call; the SCM sweep leaves an open run alone.

**Console.** `components/WorkspaceStatusBanner.tsx` (in `AppShell`) states the status and
its reason above every screen. It reads the header or the 423 from `GET /me/visibility`
(`lib/workspaceStatus.ts`). A refused write already shows the hub's sentence.

**Not done.** Marketplace metering still counts a suspended workspace. A run of the
finding workflow is stopped only because scans are (no guard of its own). With no
workspace selected, a platform administrator's write to an object named by another id
(a report schedule, a workflow rule) is checked against `ws-default` only.

### Review 2026-11-22: onboarding claims (A-6, decided 2026-11-29, schema v60)

Onboarding bound an AWS account id, or another cloud's root scope uid, to the first
workspace that named it. Now the id is **claimed**, and bound only by proof.
`hub/cnapp_claims.py` is the store (`onboarding_claims`); `hub/cnapp_service_claims.py`
decides what a claim does to the records.

**A claim's status.** `pending` → `validated`, or it ends `expired`, `refused` or
`released`, each with a `reason`.
- **Bind on validation.** A claim is pending until the connection validates: the hub
  assumes the role, or reads the scope, with the trust the customer deployed
  (`validate_account`, `validate_connection`, the worker's re-validation, a finished scope
  scan). Only a validated claim keeps another workspace out. The database holds that
  rule: `ix_claim_validated` is unique on `subject` where `status = 'validated'`.
- **Expiry.** A pending claim lasts `MONITORCLOUD_CLAIM_TTL_HOURS` (whole hours, 1 to
  2160, **default 168**). An expired claim is not validated, by a person or by the worker.
  Onboarding again renews it (same ExternalId, `init_onboarding` is still idempotent).
- **Two workspaces, one id.** A pending or expired claim stops nobody. The second
  workspace gets its own claim with its **own secret under its own name**
  (`<account>-c<hex>`, `gcp-<kind>-<id>-c<hex>`), so it never learns or overwrites the
  first one's. Whichever validates first owns the id. Every other pending claim on it
  ends `refused`: "another workspace proved control of this account first".
- **Release.** `POST /claims/{claim_id}/release` (workspace admin). Scanning stops: the
  account or the connection is `disabled`, its schedule is removed, and an AWS account's
  ExternalId reference is dropped, so validating again needs a new onboarding and a new
  ExternalId.

**The holder.** Every other table keys an account or a scope by its id alone, so an id's
records exist once and one workspace holds them: the first to onboard it, as before.
- A workspace that is not the holder has a claim and **no records**: no account row, no
  connection, nothing in its lists. `POST /accounts` answers it the launch URL for its own
  ExternalId; a connect route answers the connection's shape with `connection_id: null`
  and `pending_claim: true`.
- When it validates, the records are rewritten from its claim and bound to it
  (`_take_over_account`, `_take_over_scope`). Everything stored under the id by the
  earlier holder is deleted first (`_purge_unproved`): every table that has an `account`,
  `account_id` or `scope_uid` column, read from the database, except `PURGE_KEEP`.
- **This only ever happens to a holder that never validated.** What it stored is nobody's
  findings.

**What release does to stored findings and history.** They stay in the releasing
workspace and are never moved to the next claimant.
- Released before ever validating: another workspace may claim the id and take it over.
- Released after validating: the findings stay readable in the releasing workspace, which
  may claim the id again. **Another workspace is still refused (409).** The hub cannot yet
  delete one owner's stored history for an id with the completeness a hand-over needs.
  That purge is the next slice; until then a scanned id changes workspace only by a
  platform operator's own means.

**Routes** (all in the `tests/test_api_v2.py` route walk; another workspace's claim is a
404):
- `GET /claims`, `GET /claims/{claim_id}` (auditor). A claim never shows its secret
  references.
- `POST /claims/{claim_id}/validate`, `POST /claims/{claim_id}/release` (admin).
- `POST /accounts/{account_id}/validate` also validates the caller's own claim on an
  account another workspace holds.
- `POST /accounts`, `POST /connections` and the connect routes answer `claim`.

**Migration.** `cnapp_backend.backfill_onboarding_claims` runs on every open, on both
engines. A binding with no claim gets one: `validated` when the hub has in fact reached
it (an active account, a successful scan, a healthy validation on record; an active
connection or a finished scope scan), otherwise `pending` with a fresh expiry. A binding
made outside onboarding (a test, a seed) gets its claim the first time it is read
(`_holder_claim`). A single-tenant hub (no `WorkspaceStore`) has no claims at all.

**To add a connect route** for a new provider: call `claim_secret_suffix(root, ws)` before
storing a credential and add it to the secret's name, then `claim_connection`, never
`scopes.create_connection`.

**The console.** `/claims` (`routes/Claims.tsx`, "Onboarding Claims" under the admin
navigation, beside Cloud Accounts) lists the workspace's claims with Validate and Release.
A claim on an id another workspace holds has no account or connection row, so this screen
is the only place it appears.

- `lib/claims.ts` holds every sentence the screen prints, as pure functions with tests
  (`lib/claims.test.ts`). Each sentence is one this section backs; none names another
  workspace. A status or provider the console does not know is shown as the hub wrote it.
- `api/claims.ts` has no sample fallback, for the reason `api/visibility.ts` gives. In
  sample mode the screen says a hub is needed.
- A read that failed is not an empty list (`lib/visibility.listState`). A validation that
  did not prove the claim is an answer, not an error: `validationNotice` says "validated"
  only when the claim came back `validated`.
- Release asks first (`releaseQuestion`), and the question states what `release_claim`
  does for that claim: validated, a pending holder's, or a pending claimant's.
- **The connect forms.** A connect route answers a second claimant with
  `pending_claim: true` and `connection_id: null`. `GcpOnboarding`, `KubernetesOnboarding`,
  `OracleOnboarding` and `AzureConsentReturn` read that with `lib/claims.pendingClaimOf`
  and show `components/PendingClaimNote` instead of going on to validate a connection that
  does not exist; nothing is added to the connections list. A new connect form must do the
  same. The AWS wizard needs nothing: `POST /accounts/{id}/validate` already validates the
  caller's own claim.

**Not done.** A released or refused claim's secret stays in the secret store.
The purge that would let a validated-then-released id go to another workspace is not written.

### Review 2026-11-29: who may do what on `/auth/*` and single sign-on (AU-1 to AU-10)

The routes are in `hub/cnapp_authn_api.py` and `hub/cnapp_sso_api.py`. They read the
session themselves, so each rule below is asked there and not by `current_principal`.

- **"Administers a workspace" means an unrestricted admin (AU-1).** `_administers(actor,
  ws)` is true only for the admin role with no visibility restriction. The reset, status,
  create and listing checks all use it for every workspace the target account belongs to.
  **A new check that asks "is the caller an admin of the account's other workspaces" must
  use it**, not `role_in(ws) == "admin"`.
- **An issued password reaches three routes only (AU-2).** `require_own_password(store,
  username, doing)` refuses a session whose `must_change_password` is set. User management,
  every `/admin/sso/*` route and `/auth/totp/begin` and `/confirm` call it. `/auth/me`,
  `/auth/password` and `/auth/logout` stay open. **A new route that reads the session
  cookie itself must call it.**
- **Deleting a mapping withdraws roles (AU-3).** `SsoService.delete_mapping` removes every
  role that provider granted in the mapping's workspace, removes the restriction single
  sign-on set beside it, and closes those people's sessions. A membership row records the
  provider and not the mapping, so the withdrawal is by workspace. The next sign-in grants
  again what another mapping still gives. Roles granted by hand are kept.
- **One provider entry for each issuer (AU-4).** `put_idp` answers 400 for a new entry, or a
  change of issuer, onto an issuer another entry holds. The local account is derived from
  the issuer and the subject, so two entries would sign the same account in, and each
  re-syncs only its own roles. Entries saved before this still load and still sign people
  in. Disabling one of them withdraws its roles, and it cannot be enabled again while the
  other is enabled. A pair that is left enabled keeps the old behaviour until then.
- **The throttle's client address (AU-5).** `_client_source` reads
  `CNAPP_AUTH_SOURCE_HEADER` from the right: the last value, or
  `CNAPP_AUTH_SOURCE_TRUSTED_HOPS` values from the end. Too few values, or a hop count that
  is not 1 to 16, give the connection's address. docs/PRODUCTION.md has the operator's
  view.
- **Only a platform superadmin re-enables an account (AU-6).** A workspace admin still
  disables and resets. The store does not record who disabled an account, so it cannot
  tell a workspace admin's decision from a superadmin's. **Open:** a workspace admin can
  still add an account that holds no role anywhere to their own workspace and then reset
  it. Closing that needs a recorded owning workspace for each account, which is a schema
  change and a product decision.
- **Break-glass accounts are a superadmin's (AU-7).** `add_auth_routes(...,
  sso_policy=sso.get_policy)` gives the user routes the break-glass list. A workspace
  admin gets 403 for a reset or a status change on a listed account and 409 for creating
  one, whether or not single sign-on is required at that moment.
- **`/auth/totp/confirm` confirms a pending enrolment only (AU-8).** On an enrolled account
  it answers 409 and looks at no code. A wrong code counts as a failed sign-in, and a
  locked account or client gets 429.
- **The account listing (AU-9).** `GET /auth/users` sends a workspace admin the full row
  only for an account they could also reset. For any other member it sends `username`,
  `role` and `withheld` (the reason). The console shows the reason and draws no actions
  (`lib/accountRow.ts`). `POST /auth/users` gives a workspace admin one 409 text
  (`USERNAME_NOT_AVAILABLE`) for every name they may not create.
- **New usernames (AU-10).** `cnapp_authn.check_new_username` admits 1 to 64 characters:
  lower-case letters and digits, then also `. _ @ + -`. It is applied on create only.
  Sign-in, the bootstrap administrator (`create_user`) and single sign-on accounts
  (`create_sso_user`) are not held to it. A sign-in name over 128 characters is throttled
  under its digest.

### What the figures rest on, and what to do first (the five AWS slices)

Five slices that share one aim: every claim the console makes says what it was computed
over. Each is computed at read time from what a scan already stored, except where noted.

- **Coverage gate.** `engine/cnapp_coverage_gate.py` gives each account one verdict from its
  stored coverage manifest and the risk model's own qualification of the grade:
  `not_scanned`, `no_record`, `withheld`, `provisional`, `partial`, `complete`. It holds no
  threshold of its own (a test greps for one). `GET /org/coverage-gate` serves the verdicts and
  a roll-up; `components/CoverageGate.tsx` draws a banner beside the headline figures
  (Overview, Compliance, NIST CSF, Work Queue) and the Coverage screen's organization
  view. An empty `unscanned_regions` is "not recorded", never "none", unless the record
  carries `region_scope`.
- **What a scan records about its own evidence** (changes scan output; goldens regenerated).
  `CoverageManifest.region_scope` is `single` or `all`. `_get_scp_context` names its outcome
  in `_scp_status` (`SCP_STATUSES`): written to `effective_permissions.scp_status` and to
  `scp_layer` on every `CAN_PRIVESC_TO` edge and every in-account `CAN_ASSUME` edge. The
  path proof reads it as `depends_on`, and an escalation evaluated without readable SCPs
  is `unverified`, not `established`. To add an exit to the SCP read, add its status to
  `SCP_STATUSES` (a test compares the two).
- **Test a fix.** `engine/cnapp_whatif.py` applies `remove_edge` / `remove_node` changes to
  a COPY of the stored graph and runs the scan's own search (`aws_correlate.enumerate_paths`,
  called as `_check_correlate` calls it). `POST /accounts/{id}/paths/whatif`; a POST because
  it carries a body, it stores nothing. It refuses a change the graph does not hold (422),
  reports routes the bounded search had hidden as `surfaced`, answers "cut off" from an
  unbounded reachability walk, and checks that the unchanged graph reproduces the stored
  paths. The golden estate is the test that it does.
- **Work queue.** `engine/cnapp_workqueue.py` orders every open FAIL lexicographically:
  drives a ranked path (by score), a known-exploited vulnerability on the same resource,
  the SLA clock, severity, age. No blended score (a test greps for a weight).
  `GET /org/workqueue`, screen at `/work-queue`. An account with no stored graph has
  `path: null` and a reason. An open WARN is counted in `not_established`, not ranked.
- **Why a crown jewel is one.** Every `crown_jewel=True` node records `crown_basis`
  (`macie`, `tag` with `crown_tag`, `secret`, `ai-data`; a test reads the scanner source).
  A Macie bucket also carries what its unarchived classification findings report
  (`data_categories`, `data_types`) and `macie_findings` (`read`, `partial`, `not_read`).
  This needs `macie2:ListFindings` and `macie2:GetFindings`, granted in both role
  templates. No `findingCriteria` is sent: its field names are not in the service model.
  A sensitive-data finding now qualifies a bucket whose score is still the default, which
  `aws_deepplane.is_crown_jewel` always allowed and no caller used.

## Why a hop is conditional (2026-11-29)

`lib/hopReasons.edgeReasons` words the fields an edge stores. The path panel of a non-AWS
path shows them inside each hop of the proof (`lib/pathProof.hopReasons`, which reads the
edge back from the hop's facts), and the full-screen canvas through
`lib/hopReasons.conditionsByHop`, which matches each hop to its stored edge (by source,
target and kind, as `pathmodel` does). The fields:
- `eligible_roles`, `eligible` and `activation` (Azure PIM);
- `unreadable` (the deny layers that were not read);
- `perimeter` and `ingress` (VPC Service Controls), and `public_access_prevention`;
- `condition` (Oracle routes, Kubernetes);
- `reason` (GKE) and `scopes_ceiling`.

It lists only the hops that are conditional or have an unread layer. A conditional hop with
no stored reason, or a hop that is not in the graph, says so.

### Console review of 2026-11-29 (set B): what a screen may not say

- **A registry image is "no known CVE" only when the hub states that matching ran.**
  `scan_registry_connector` marks each image `matched` / `match_note`
  (`cnapp_registries.match_state`): false when the hub holds no vulnerability record (also
  one gap, stage `vulnerability-match`) or when a side-scan note says part of the inventory
  was skipped (`UNMATCHED_MARKERS`). `scan_status` is then `incomplete`. The console
  decides the cell in `lib/registries.cveCell`. A row stored before the field existed
  claims nothing.
- **`CNAPP_VULN_DB` is loaded** (`cnapp_vulndb_refresh.offline_bundle_from_env`, called by
  `cnapp_server.build_service`). `GET /org/vulndb/status` carries `offline_bundle` and
  `has_signatures` reflects the static bundle. The live-fetched feed wins when
  `CNAPP_VULNDB_LIVE_FETCH` is on.
- **License findings are evaluated over every component** (`list_components(limit=None)`),
  never the 5,000-row display cap. `GET /accounts/{id}/sbom/components` is the component
  list with its cut declared; the bare `/components` list is kept for the CLI.
- **A ticket's `finding_present` is three-valued** (`cnapp_connectors.finding_presence`):
  None, with `finding_reason`, when no scan established it. There is then no discrepancy.
- **`GET /org/apis` says what it does not cover**: `scopes_total`, `scopes_without_scan`,
  `scopes_not_read`, and the merged `not_read` and failed `sources`, each capped and
  declared. `GET /org/sbom/estate` names `accounts_without_scan`. The cross-cloud view
  names `scopes_without_scan` (see `multicloud-crosscloud.md`).
- **`GET /admission/decisions` declares its 500-row cut** (`decisions_total`,
  `decisions_truncated`); its summary is a COUNT over the ledger.
- **Roles & Access and Visibility Groups act on `lib/workspace.adminWorkspace`**: the
  workspace on screen, always named. A failed read is an error in its card
  (`lib/visibility.listState`), never an empty list. Destructive administrative actions ask
  first (`lib/runAction.confirmed`); an action that fails says so (`runAction`).
- **Not yet:** `list_deliveries` has no limit on the hub (the console draws the newest 500
  and says so); the license-findings list itself is uncapped; the Admission screen's
  cluster chips come from the listed page only.

## The MCP server (`hub/cnapp_mcp.py`), after the 2026-11-29 review

A local stdio server that reads one finished report. `docs/MCP.md` is the operator's
document; these are the rules for changing the code.

- **It reads two report shapes, and they differ.** `python -m engine.aws_live_scanner --json`
  writes `posture_coverage` and no `coverage` manifest. The hub's stored projection has
  `coverage` and no `timestamp`. `finding_catalog` is a list in both. Test a tool over
  `tests/golden/exposed/report.json` and `hub.serialized.json`, not over a dict written in
  the test: the first tests used keys that no writer emits.
- **No manifest means not complete.** `_coverage_view` is the one reading of coverage, used
  by the summary, coverage and findings tools. `complete` is true only when a manifest says
  so and no row, count or ledger entry contradicts it.
- **Redaction learns names from structure.** `estate_names` lists the fields that hold a
  name by construction: each finding's `resource`, path nodes and edge ends, choke points,
  and the ` | label` that ends a message. `Redactor.learn` records them and `text` replaces
  each one wherever it appears as a word. The patterns (ARN, account id, IP, the other
  clouds' ids, e-mail) run second. A new report field that holds a name must be added to
  `estate_names`.
- **`SCANNER_PLACEHOLDERS` is the only exemption for a `resource`.** The server must not
  import the scanner, so the list is carried in the module. A test reads
  `engine/aws_live_scanner.py` and fails if a word on the list is not a string constant in
  the resource position of an `_add` call. A placeholder that is missing from the list is
  pseudonymised, which is the safe direction.
- **`overwatch_check_reference` is not redacted**, so it returns only `_REFERENCE_FIELDS`.
  Never add `affected` or `evidence` to that tuple.
- **Audit.** The row's `bytes` and `sha256` are over the exact text of the result.
  `main()` refuses to start when the audit log cannot be opened. A result whose row cannot
  be written is withheld.
- **A message with no `id` is never run or answered.**

## Patch compliance: what the scan stores (2026-11-29)

`patch_overview` and `org_patch` read the `patch_compliance` slice of an account's latest
stored scan. The AWS scan now writes it (`engine/aws_patch.py`; see
`docs/claude/aws-live-scanner.md`). `serialize_scanner` carries two keys:

- `patch_compliance`: `{"as_of_epoch", "instances"}` in the shape of `PatchDataset` in
  `frontend/src/lib/patch.ts`. It is present when at least one region was read.
- `patch_compliance_gap`: `{"reason", "missing_actions", "regions"}`. It is present when a
  read was refused, throttled or failed, when a cap was reached, or when the scan did not
  run the EC2 section.

A stored scan with neither key was made before the collection existed. It is not a clean
fleet.

Fields a reader of the slice must allow for:

- `released_epoch` of a missing patch is `null`. Systems Manager does not state it.
- `severity_stated` is `false` when the vendor gave no severity. The row is then filed
  MEDIUM, and `vendor_severity` holds what was read.
- `missing_read` is `false` when the list of an instance was not read in full.
  `missing_stated` is what Systems Manager counts.
- `environment` is `Not tagged` or `Not stated` when no environment tag was read.

## Console review 2026-11-29: what a screen says when data was not read

Nine findings (CA-1 to CA-9) against six screens and the hub methods that feed them. The
rule in each is rule 2 or rule 16: a figure that was not collected, not evaluated or cut is
stated with its reason. It is never a zero, a Pass or a dash.

**Patch Management.** `patch_overview` and `org_patch` answer one of three states
(`PlatformService._patch_slice`):

| Stored scan carries | Answer |
|---|---|
| `patch_compliance` | `collected: true`, with `as_of_epoch` and `instances`. Zero instances is a stated zero. |
| `patch_compliance` and `patch_compliance_gap` | the same, plus `gap` (`reason`, `missing_actions`, `regions`): some regions were not read. |
| `patch_compliance_gap` alone | `collected: false`, `reason` from the gap, and `gap`. |
| neither | `collected: false` with `PATCH_NOT_COLLECTED`. |

`org_patch` adds `accounts_collected`, and three declared lists: `accounts_without_scan`,
`accounts_not_collected` (each with its reason) and `accounts_partial`. It stamps every
instance with its own account's `as_of_epoch`, so a patch's age is measured against the
scan that reported it. The console (`lib/patch.ts`: `patchCollection`, `orgPatchCoverage`)
draws the reason in place of the dashboard when nothing was collected, reports the oldest
patch per severity, and withholds ages when no scan time was sent.

**Image Assurance.** The gate reads only CVE rows ingested from an SBOM or scanner document.
The CVE counts beside an image come from the scan graph's `HAS_VULN` edges, which the gate
does not read. `image_assurance` gives each image one of three states: `evaluated: true`
with `passed` true or false, or `evaluated: false` with `passed: null` and a `reason`
(counted under `counts.not_evaluated`). The graph edges are not fed to the gate: they hold a
severity but none of the KEV, fix or reachability facts the policy also decides on. The
denied-license rule runs over the image's own latest SBOM; `license_evaluated: false` says
none is stored. `lib/imageassurance.ts` mirrors this for sample mode.

**Vulnerabilities.** `GET /accounts/{id}/vulns?declare=1` and `GET /org/vulns?declare=1`
answer `{vulns, vulns_total, vulns_truncated}`. Without `declare` the bare list is unchanged.
The screen, the patch instance page and the attack surface asset page read the declared
form and say when the hub cut the list (`lib/vulns.ts: vulnCutNote`). A row whose owner is
not mapped to a resource reads "owner not mapped · reachability not evaluated" and has its
own facet. The KEV field names the catalog it was checked against (`kevText`).

**Threat Intel.** `threat_intel` counts every ingested row and caps its own `cves` list with
`cves_total`. A scan stored without a resource graph answers `ioc_evaluated: false`,
`ioc_reason` and a null `ioc_matches`. `org_threat_intel` adds `accounts_without_scan` and
`ioc_unread_accounts`.

**Organization views.** `org_ciem`, `org_patch`, `org_threat_intel` and
`org_image_assurance` are built from the active AWS accounts that have a stored scan. Each
declares `accounts_without_scan` (`org_ciem` also `accounts_without_graph`), and the console
prints one line under the header (`lib/orgdata.ts: unscannedAccountsNote`). None of these
screens says "entire estate".

**Asset detail pages.** Both take choke points from the account summary, which lists ten.
`lib/surfaceDetail.ts: detailLimits` says when that list or the scan's path list is cut, and
`mayClaimNoFix` withholds "No item on this page has a recorded fix" in that case.

**Attack Surface.** A failed read of the outside-in results or of the outside-estate records
is shown as an error in its panel, and the empty-list sentence then does not claim that
every exposure check completed (`lib/easm.ts: surfaceEmptyText`). A scope no scan has
reached shows `NotScanned` instead of five zero tiles.

## Per-hop proof for every cloud (2026-11-29)

`engine/cnapp_pathproof_clouds.RULES_BY_PROVIDER` is the rule table for Azure, Google
Cloud, Oracle and Kubernetes, in `cnapp_pathproof.RULES`' shape. `prove_paths(...,
rules=)` runs it.
- **The rules:** claims come from the edge's own properties, and reads use the collectors'
  own read names. Commands are only those in
  `tests/test_cnapp_pathproof_clouds.VERIFIED`, each checked against the vendor's
  reference.
- **The hub:** `PlatformService.path_proofs` uses the scope's provider's table;
  `GET /scopes/{scope_uid}/paths/proof` serves it under the scope head.
- **The console:** `PathProof` takes a `scope`, and a non-AWS path's hops each list why
  they are conditional. In sample mode the proof is the generator's
  `scope_<uid>_paths-proof.json` or `account_<id>_paths-proof.json`, computed by the real
  hub over the sample estate.
- **The canvas:** `conditionsByHop` (one entry per hop) marks a conditional hop and lists
  its reasons in the narrative.


## Console files for the queue, the gate and what-if (2026-11-29)

The hub side of each is described above. The console side:
- **Work Queue:** `routes/WorkQueue.tsx` and `lib/workQueue.ts` (GET /org/workqueue). It filters the hub's order
  and never re-sorts it.
- **Coverage gate:** `lib/coverageGate.ts` (GET /org/coverage-gate). It words the hub's verdict and decides
  nothing.
- **Test a fix:** `components/PathWhatIf.tsx` and `lib/whatIf.ts` (POST /accounts/{id}/paths/whatif).
- **On an attack path:** `lib/onpath.ts`. A resource is on a path only when a finding on it drives a path of its
  own account and the resource is one of that path's nodes (review C-15).
- **Remediation wording:** `lib/remediationCoverage.ts`. "Top 10 of 47" over a capped list, and no "nothing to
  remediate" without a scan (review C-12).
- **Onboarding forms:** `components/KubernetesOnboarding.tsx` with `lib/k8sOnboarding.ts`, and
  `lib/oracleOnboarding.ts` beside `components/OracleOnboarding.tsx`. Each mirrors the hub's own connection checks,
  and the hub checks again.
