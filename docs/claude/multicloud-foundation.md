# Multi-cloud: the foundation, the platform and compliance

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs. The plan of record is `docs/MULTICLOUD_ROADMAP.md`.

### Multi-cloud programme (in progress) — read this before touching the core

MonitorCloud is being extended to Azure, Google Cloud, Oracle Cloud (OCI), Alibaba Cloud and Kubernetes
(every distribution). The plan of record is **`docs/MULTICLOUD_ROADMAP.md`**. It holds the architecture,
phases, gates, effort, and open decisions. The owner approved this order:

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
    botocore's own service models. Unknown operations raise, and unscripted ones return the model's empty output.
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
  The layers are hub → providers → engine → store, and no provider imports another (`tests/test_layering.py`).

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
  - **F9, `engine/cnapp_access.py`.** `decide(layers)` holds the rules that must always be true: only a
    provable denial drops, an unreadable layer never drops, a condition downgrades, and deny wins.
    `aws_effperm.pivot_effective` and `drop_reason` are now a mapping onto it (`pivot_layers`).
  - **F10, `engine/cnapp_exposure.py`.** `evaluate(gates)` follows three rules. A target is reachable only if
    every gate is open. An unknown gate counts as closed but is listed. Ports narrow gate by gate.
    `aws_exposure.compute_exposure` is now `exposure_gates` + `evaluate`.
  - **Proof:** each rebuilt AWS function is checked by a differential test against its pre-change copy
    (`tests/test_cnapp_{correlate,access,exposure}.py`), plus a non-vacuity check on the randomised inputs.
- **Phase 0, slice 5:** done and merged. Only the parts of F11–F13 with a caller today:
  - **F11:** `AccountRegistry.claim_next_job` claims each queued job atomically (Postgres `FOR UPDATE SKIP
    LOCKED`, SQLite compare-and-set), so workers scale by process without scanning an account twice.
    `engine/cnapp_endpoints.py` holds every provider's hosts per sovereign environment, read from the official
    SDKs. `cnapp_scopes.ENVIRONMENTS` derives from it, and NETWORK.md's multi-cloud block is generated from it.
    After changing it, run `python scripts/gen_network_endpoints.py --update`.
  - **F12:** `engine/cnapp_signals.Detection` is the detection contract, and `aws_cdr.NormalizedDetection` is
    the same class. A content key in `evidence` raises. `SOURCES` must list every source a normaliser writes.
  - **F13:** `ScopeStore` requires `resolvable_schemes`. A `credential_ref` must use a scheme the configured
    backend resolves (`cnapp_secrets.resolvable_schemes()`).
  - `test_zero_telemetry` F1/F2 had checked nothing since the layer split. They now sweep every module that
    builds a detection.
  - **Deferred to Phase 1:** SDK client factories, rate limiter, non-AWS secret backends, token broker, and the
    side-scan contract. **Open:** a scan-job lease, because a worker that dies during a scan leaves its
    account stuck.
- **Phase 0, slice 6:** done and merged. This completes Phase 0, apart from the
  deferrals the roadmap lists under Phase 1.
  - **F14:** `?provider=` on `/scopes` and `/connections`, plus `?environment=` on `/connections`. An
    unknown value is a 400. `tests/test_api_v2.py` walks the route table. So a new `/connections` or
    `/scopes` route must answer its owner 200 and another tenant 404, or the suite fails. A cross-tenant
    409 no longer names the other workspace.
  - **F15:** `tests/_plugin_conformance.py` checks three things: read only, denied is never PASS, and every
    page is read. It is run on the AWS plugin through `FakeSession(deny=..., paged=True)`, a stub and three
    broken stubs. `tests/_synthetic_estate.py` plants paths and decoys for `cnapp_correlate`.
    `tests/_egress_replay.py` refuses any lookup or connect. `scripts/validate_live.py --provider`.
  - **A new provider plugin must pass `tests/_plugin_conformance.py`** with a harness of its own.
  - The conformance suite fixed false-cleans in RDS-01/02, IAM-14 and PATHS-01, and one-page reads of S3
    buckets and VPCs. IAM-14's fix is why the exposed goldens changed.
  - The greedy choke cut is not always minimal. That is a strict xfail in `tests/test_synthetic_estate.py`,
    because `aws_correlate` is frozen.

## Platform and compliance slices

- **Platform slice 1:** done, on branch `feat/phase1-platform-estate`. Schema v30.
  - Estate-wide path search goes through `engine/cnapp_estate.enumerate_estate`. It works per
    connected component, with the `internet` hub cut out first. Never make one `enumerate_paths`
    call over an estate. One call runs out of budget and returns a fraction of the paths without
    any warning.
  - A view filters with `keep=`, which is applied INSIDE the search, before the per-pair cap. It
    never filters after.
  - `hub/cnapp_estate.py` holds the graph rows and the materialised estate.
    `PlatformService.estate()` serves it while its fingerprint (the graph versions) matches, and
    recomputes otherwise.
  - A new result store must implement `graph_versions` and `graphs`.
  - `tests/test_estate_scale.py` holds the 1M-node budget (`CNAPP_PERF=1`; 71 s / 1.8 GB measured,
    budget 180 s / 3 GB).

- **Compliance and dispositions:** `NIST-800-53B-HIGH` is in the crosswalk (55
  frameworks; every edge cites NIST's OSCAL profile). **FedRAMP High is not claimed.** Do
  not add it without its baseline read from a primary source.
  `engine/cnapp_dispositions.TABLE` must hold one statement per capability and provider,
  and may cite only checks that exist (`tests/test_cnapp_dispositions.py`).

- **Platform slice 2, console v1:** done, on branch `feat/phase1-console-v1`. The console shows every
  cloud's scopes.
  - `GET /scopes/{uid}/summary|catalog|paths|graph` and `GET /org/clouds` (`PlatformService.scope_summary`,
    `scope_catalog`, `scope_paths`, `scope_graph`, `clouds`). A scope no scan has reached answers
    `scanned: false`. It is never a 404 and never an empty estate. An unscanned cloud's posture is None,
    never 100.
  - `frontend/src/lib/scopes.ts` is `cnapp_ref`'s scope grammar. `tests/test_console_scopes.py` keeps the
    two the same. Overview, Findings, Attack Paths and Inventory read a non-AWS scope. Every other screen
    shows `ScopeGate`'s notice under one. **To make a screen scope-aware:** branch on `isAwsScope(scope)`,
    read the scope view, render `NotScanned` when `scanned` is false, then add its route to
    `SCOPE_AWARE_ROUTES`. Never add a route there first.
  - Sample fixtures for the Azure tenant and the cluster: `python scripts/gen_scope_samples.py`
    (`--check` runs as a test). They are the hub's own answers over the GA gate's estate.
- **Compliance, first half:** done, on branch `feat/phase1-compliance-nist`. The NIST universe is
  42 controls: IA-8, AC-20 and CA-3 joined it (decision #8).
  - **The universe is derived from `COMPLIANCE_MAP`**, so a control enters it only when an AWS
    check carries it. Eight checks were retagged (S3-10, KMS-04, LMB-14, EXTACCESS-02, NHI-04 to
    AC-20; VPC-06, SNS-04 to CA-3; NHI-05 to IA-8), each with a comment saying why. AZ-ENT-05 and
    AZ-PATH-06 carry IA-8 and AC-20 on Azure. An AWS retag changes the goldens, so regenerate them
    and say why in the commit.
  - **An edge's confidence says what was read.** It is `high` only where a primary mapping was read
    and is cited on the edge (NIST Rev 4 Appendix H for ISO, CPRT for 800-171 Rev 3 and the
    baselines, Rev 2 Appendix D for CMMC, CTID for ATT&CK). `medium`/`low` edges say "Judged from
    the control text". Never cite a CIS Controls or CSA CCM mapping workbook. Both are behind a
    login and were not read.
  - **A source that rules an edge out is recorded as an absence** (no 800-171 Rev 3 or CMMC edge
    for IA-8; no CMMC edge for CA-3), and the test asserts the absence.
  - `frontend/public/sample/crosswalk.json` is a copy of `compliance/crosswalk.json`. A test keeps
    them byte-identical.
- **Next:** see the roadmap's Phase 1 and Phase 2 tables.
- **Decision #4 (D16):** one hub serves commercial, US Gov and China tenants. Sovereignty is per
connection, so never build a client, cache a token or read an SDK default in a way that assumes the
hub belongs to one partition.
- **Still the owner's to decide:** roadmap decisions #2, #3 and #16.
