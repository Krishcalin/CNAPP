# MonitorCloud deep adversarial review — 2026-11-09

> **Status (2026-11-10).** All 8 CRITICAL (R-01..R-08) and all 32 HIGH (R-09..R-40) findings are
> fixed, each with a regression test that fails on the pre-fix code. The fixes are in the merge of
> `fix/review-highs` into `main`, which carries `fix/review-criticals`.
> All 30 MEDIUM findings (R-41..R-70) are fixed on `fix/review-mediums`. All 24 LOW findings
> (R-71..R-94) are fixed on `fix/review-lows`, which is stacked on it. Each fix has a regression
> test. **Every one of the 94 findings is now fixed.**
>
> The LOW batch found the rest of R-04. 146 failure rows raised from `except` handlers carried
> no NOT EVALUATED marker, and a few wrote the marker in another letter case. Each still counted
> as coverage, so a failed listing could still resolve open findings. All 146 rows are now
> marked, the store matches the marker in any letter case, and a static ratchet keeps new
> failure rows marked.
>
> Fixing R-54 turned up one defect the review missed. `build_service` never wired validation's
> seams, so the onboarding wizard's Validate step denied the account it was validating. It is
> fixed on the same branch.
>
> Three MEDIUM fixes go beyond the finding's own text:
> - **R-42** makes a conditioned Deny condition a data edge rather than drop it. Otherwise
>   honouring NotAction would let a region guardrail erase every data edge in the account.
> - **R-58** refuses every private connector destination by default. `CNAPP_CONNECTOR_PRIVATE_HOSTS`
>   lets an operator name an internal Jira or ServiceDesk Plus.
> - **R-57** purges ingest rows planted against an account before its first workspace binding.
>
> Three CRITICAL/HIGH fixes deliberately leave something behind:
> - **R-09** is fixed in the shared path engine (`cnapp_correlate`). The byte-frozen `aws_correlate`
>   keeps the defect for per-account AWS rankings.
> - **R-39** disables "Raise ticket" and "Waive" in live mode, because the hub has no endpoint for
>   either.
> - **R-21** was also fixed in the EKS path (KSPM-03), which the review did not name.

**Target:** `main` @ `6a5a6c9` (Platform slice 2 merged; GCP slices 1–6 merged).
**Method:** ten read-only review lenses, each required to execute a reproduction for anything it
reported, followed by independent re-execution of every CRITICAL and HIGH item (and most MEDIUMs)
by the coordinating session. No repo file was modified; the running local stack was not used.
Reproduction scripts live under the session scratch directory
`C:\Users\KRISHN~1\AppData\Local\Temp\claude\93ce4a838542f908\c8b07036-7bc5-4671-b254-abaff6324645\scratchpad\review\<lens>\`
(one `.md` report plus `repro*.py` / `probe*.py` per lens). Status values: **CONFIRMED** = the
defect was executed and observed; **PLAUSIBLE** = argued from code, not executable offline (said why).

Lenses: GCP access graph · GCP check catalogue · GCP transport/reads/CDR · hub authorization and
tenancy · worker/jobs/lifecycle store · Azure graph + Kubernetes KIEM + cross-cloud join ·
egress/secrets/parsers · console · shared engines + governance layer · replay of the unmerged
audit branch `origin/fix/audit-criticals-2026-10-25`.

---

## 1. Headline

| Severity | Count | Of which already known from the unmerged 2026-10-25 audit |
|---|---:|---:|
| CRITICAL | 8 | 3 |
| HIGH | 32 | 6 |
| MEDIUM | 30 | 8 |
| LOW | 24 | 8 |

Five themes explain most of it:

1. **The 2026-10-25 audit was never merged.** 26 of its 27 findings are still open on `main`
   (only C3 was fixed, differently). Two of them are platform-takeover class (R-01, R-02).
2. **"Not evaluated" is being counted as evaluated** in three independent places: the lifecycle
   store's coverage set (R-04, mass false RESOLVE), the posture qualifier (R-15, grade never
   withheld), and the compliance scorecard (audit H1). The product's own doctrine says a denied
   read is never a pass; these are the places where the doctrine is not wired through.
3. **Deny statements are modelled as if unscoped.** A Deny on one resource drops an escalation
   edge for every resource (R-05); negated condition operators are read as equality (R-10);
   `NotAction` is ignored by the data-read matchers (R-42). The differential tests cannot see
   these because their generators never emit `resources` or `NotAction`.
4. **Fixtures shaped like the code.** The GCP and Kubernetes gates plant inputs in exactly the
   shape the code reads (email-named SA records, non-zero priorities, project-level bindings,
   `create pods` as the only workload primitive), so they are green over estates the code cannot
   see (R-06, R-11..R-14, R-19..R-22).
5. **Multi-tenancy is sound at the core and leaky at the edges.** 124 cross-tenant probes on the
   account/scope/connector routes answered 404; the leaks are the user-admin routes (R-01, R-03),
   the `/accounts/{id}` twins of the scope routes (R-08), and the global-config routes
   (projects, registries, admission) (R-27..R-29).

---

## 2. CRITICAL

**R-01 · Workspace admin takes over the platform through the password-reset route.** [audit C2, open; re-confirmed end to end]
`hub/cnapp_authn_api.py:228` (`set_user_status`) and `:249` (`reset_user_password`) authorise on the
BODY's `workspace_id`, then act on the PATH `{username}` with no membership check; the new password
is returned in clear. Observed: admin of `ws-b` → `POST /auth/users/root/password {"workspace_id":"ws-b"}`
→ 200 with the superadmin's one-time password → login → `is_superadmin: true` → `POST /admin/platform-admins` → 201.
The same route disables other tenants' admins. Fix: require the target to be an active member of the
resolved workspace and never a platform admin unless the caller is one.

**R-02 · Authenticated arbitrary file write on the hub (RCE).** [audit C1, open]
`engine/aws_pr_remediation.py:401` joins caller-supplied IaC file keys into a temp dir with
`os.path.join`; absolute and `../` keys escape. Keys are stored unfiltered at
`hub/cnapp_service.py:3703` (`connect_iac_source`, analyst tier) and materialised by any auditor-tier
`GET /code-remediations`. The runtime user owns `/app`, so a `.py` can be overwritten. Observed: absolute,
traversal and via-`plan()` writes all land outside the temp dir. Fix: `realpath` containment plus the
audit branch's `_safe_key` filter at the store site.

**R-03 · No brute-force limiting on `/auth/*`, and a password oracle for 2FA accounts.**
`hub/cnapp_authn_api.py`, `hub/cnapp_authn.py` (no lockout/attempt/rate logic anywhere). Observed: five
wrong TOTP codes then a correct one → 200 (unlimited online 6-digit guessing). Wrong password →
`invalid username or password`; right password without a code → `totp_required`: the replies differ, so
`/auth/login` confirms passwords for every 2FA-enrolled account. Fix: per-user+IP backoff/lockout; return
the undifferentiated error whenever the password is wrong.

**R-04 · Coverage-gated resolve counts "NOT EVALUATED" markers and aborted sections as coverage → mass false RESOLVE.**
`store/aws_state.py:918-923, 969-986`; `hub/cnapp_service.py:1244`. Coverage is "any result row carrying
the check id", so `_org_not_evaluated` INFO rows, `_read_failed` WARN rows and the `FAIL <SECTION>` abort
row all cover their check ids, and every open finding the scan never re-observed is resolved. The same set
drives `cnapp_connectors.resolve_stale`, which auto-closes the ticket. Observed: a section aborting after 5 of
20 resources resolved the other 15; a denied IAM-12 read resolved `IAM-12|user/alice`; the Jira ledger row
was freed and a "resolved" notification sent. `payload["coverage"]["not_evaluated"]` is never consulted.
Fix: coverage only from PASS/FAIL/WARN verdict rows, minus the ledger's `not_evaluated`, minus every check of an
aborted section; same in `_enriched_findings`.

**R-05 · A Deny scoped to one resource is read as a Deny of the whole action, dropping escalation edges across identity, boundary and SCP.**
`engine/aws_effperm.py:96-127` (`eval_scope`), `:175-197` (`pivot_layers`). Observed: AWS's own
permissions-boundary delegation example (`Deny iam:CreatePolicyVersion on policy/DeveloperBoundary`) drops
IAMPE-01 for `policy/TeamPolicy`; one org SCP `Deny iam:PassRole, sts:AssumeRole on role/OrgSecurityAuditRole`
drops IAMPE-11 and IAMPE-20 (and every `CAN_ASSUME` edge) in every member account. The RCP normaliser already
marks a resource-scoped Deny as conditioned; identity, boundary and SCP do not. The differential tests never
emit `resources`. Fix: a Deny whose resources lack `*` (or carry `not_resources`) is CONDITIONED, not EXPLICIT;
better, evaluate it against the pivot's target ARN.

**R-06 · A workload-identity pool granted a role directly on the GCP hierarchy is invisible.**
`engine/gcp_graph.py:1116-1133, 1206-1232`. A `principalSet://…/POOL/*` member with `roles/owner` on the
project (Google's documented direct-resource-access federation, no service account) draws no edge: PATH-05
PASS "no service account bound to its pool reaches a project admin", PATH-08 PASS, zero ranked paths, while
every tenant of a shared issuer with no attribute condition is project owner. Fix: treat `principalSet://` /
`principal://` members as identity nodes and connect admitting providers to their pool with `CAN_ASSUME`.

**R-07 · OSV ecosystem strings matched byte-exact → zero OS CVEs on Ubuntu, RHEL and SUSE hosts.** [audit C4, open]
`engine/aws_sidescan.py:1086, 1095, 1280`. OSV publishes `Ubuntu:22.04:LTS`, `Red Hat:rhel_eus:9.2::appstream`,
`openSUSE:Leap 15.4`; os-release yields `Ubuntu:22.04`, `Red Hat:9`. The agentless pillar reads clean on those
distros and ATTACK-02-from-agentless never fires there. Fix: the branch's `_eco_key` canonicalisation on both sides.

**R-08 · The `/accounts/{id}/…` twins of the scope routes default an unbound id to `ws-default`, exposing other tenants' Azure/GCP/Kubernetes scopes.**
`hub/cnapp_service.py:648-658` (`account_in_scope`). A non-AWS scope uid never has a `workspace_accounts`
row, so any `ws-default` member reads `/accounts/<scope>/incidents|detections|summary` (200, another
workspace's paths and findings) and an analyst POSTs forged detections onto it, while `/scopes/<scope>/…`
correctly 404s. Observed with a GCP org scope owned by `ws-a`. No test pins `/accounts/{non-AWS scope}`.
Fix: in `account_in_scope`, a scope uid whose provider is not AWS delegates to `scope_in_scope`; add the
`/accounts/` twin to the route-walk test.

---

## 3. HIGH

### Shared engines and AWS core

**R-09 · Per-pair cap drops the unconditioned top path; the view says complete.** `engine/cnapp_correlate.py:258, 292-296`
(shared with the frozen `aws_correlate`). Out-edges sort `CAN_ASSUME` before `CAN_PRIVESC_TO`, so 25 conditioned
detours fill the cap and the direct escalation is never recorded: top path falls from 80 CRITICAL to 24 LOW,
`enumerate_estate` reports `complete: True`. Fix: per-pair min-heap on score, or `pair_cap_hit` in `stats`.

**R-10 · Negated condition operators read as equality.** [audit M1, open] `engine/aws_effperm.py:357-375`:
`"equals" in op` matches `StringNotEquals`/`ArnNotEquals`, so a bucket policy `Allow Principal:* StringNotEquals
aws:PrincipalOrgID=o-other` drops a real cross-account `CAN_READ_DATA` edge, and the data-perimeter
`Deny unless PrincipalOrgID==mine` is skipped for an out-of-org caller. Fix: explicit allow-list of equality operators.

**R-15 · `qualify()` counts INFO rows as evaluated, so the grade is never withheld.** `engine/aws_riskscore.py:722-723`
with the denial helpers at `engine/aws_live_scanner.py:3286-3300`. Eight denied ORG/ACCT reads → `checks_not_evaluated: 0`,
coverage 100 %, grade B. Fix: evaluated = PASS/FAIL/WARN only, or the ledger's `not_evaluated` wins.

**R-16 · Scorecard removes excepted findings before the SLA clock, so `PAUSED` and KRA-G are unreachable.**
`engine/aws_scorecard.py:345-351`. One CRITICAL 200 days old under a waiver → `deferred_breaches=0`,
"No CRITICAL findings with an SLA policy in scope". Fix: evaluate states over all owned findings with the windows;
segregate only the open totals.

**R-17 · Compliance scorecard counts every not-evaluated control as passed.** [audit H1, open]
`engine/aws_live_scanner.py:2572-2577, 2655-2660`, `engine/aws_customframework.py:69`, `hub/cnapp_service.py:4710`,
`frontend/src/lib/crosswalk.ts:55`. `pass_rate = (total - failed) / total`, 100.0 on an empty scan.

**R-18 · First-page-only reads at eleven call sites.** [audit H2, open] EC2-06, SQS-01, CFN-01, EKS-01, ECS (+`[:50]`),
elbv2, RS-01, EFS-01, EMR (`engine/aws_live_scanner.py:5441, 7380, 7513, 8986, 9490-9507, 10592, 11564, 11753, 13875`).
The branch's tests exercise only the pre-existing `_paginate_strict` helper, not the call sites.

**R-23 · Exposure collector turns a denied `DescribeNetworkInterfaces` into "no interfaces".** [audit M2, open; rated HIGH here]
`engine/aws_live_scanner.py:17428-17436`, `_paginate_all` `:17170-17183`. Fail-soft loads → INFO "No elastic network
interfaces", nothing on the coverage ledger; `_paginate_all` also appends a full re-fetch after a mid-pagination failure.

**R-24 · BCK-01 passes any plan that exists.** [audit H5, open] `engine/aws_live_scanner.py:6525-6527`; selections never read.

**R-25 · PyPI OSV names not PEP 503-normalised.** [audit H6, open] `engine/aws_sidescan.py:1086, 1095, 1280`.

### Worker and lifecycle

**R-30 · A reaped job is overwritten to `done` by its late worker.** `hub/cnapp_registry.py:277-291`,
`hub/cnapp_worker.py:216-217, 258-259, 300-317`. Unconditional upsert, `_lease` swallows the failed heartbeat,
`results.put`/`record_lifecycle`/notifications run anyway: a stale payload becomes "latest", `last_scan_at` is stamped
from a scan the platform called failed, two scans of one account. Fix: guard every terminal write with `status='running'`.

**R-31 · Scheduler double-enqueue under several workers.** `hub/cnapp_service.py:1140-1152`, `hub/cnapp_registry.py:201-228`.
The no-double-enqueue guard is a `NOT EXISTS` read; no partial unique index on `scan_jobs(account_id) WHERE status IN
('queued','running')`; `run_forever` ignores `--drain-only`; the compose file says to scale to three workers.
SQLite half CONFIRMED (two queued jobs, engine invoked twice); Postgres race PLAUSIBLE.

### GCP

**R-11 · Service-account IAM records named by unique id never join their account.** `engine/gcp_graph.py:1095-1096, 1228`;
`engine/gcp_checks_iam.py:1212` (GCP-IAM-27 can never fail: key assets are id-named by Cloud Asset Inventory). Edges land
on a phantom `Unknown` node; PATH-01/05 PASS. Fixtures build only the email form. Fix: `uniqueId → email` map from `service_accounts`.

**R-12 · Cloud Build privesc drawn only when the Google-managed agent appears in the SA listing (it never does).**
`engine/gcp_graph.py:1069-1074`. PATH-01 PASS for an exposed VM with `cloudbuild.builds.editor`.

**R-13 · Firewall priority 0 is read as 1000.** `engine/gcp_graph.py:507, 563` (`int(p or 1000)`), inverting verdicts both ways.

**R-14 · BigQuery dataset `access[]` and legacy bucket ACL grants draw no `CAN_READ_DATA`.** `engine/gcp_graph.py:916-917, 1081-1084`.
A classified dataset readable by an exposed workload is PASS twice. Not in the documented "Not drawn yet" list.

**R-19 · GCP CVE detection is inert in production and reads PASS.** Two halves: `hub/cnapp_worker.py:362` builds the scope
`ScanRequest` with no `vuln_bundle` (the attachment lives only in the AWS job path), and `engine/gcp_checks_vuln.py:132, 153`
PASS an instance with an OS inventory, no vulnerability report and no bundle ("no known-exploited CVE among 0 CVEs").
Fix: attach the bundle in `run_scope_job`; WARN "not established" when no CVE source ran.

### Azure and Kubernetes

**R-20 · Workload-controller escalation is not a KIEM primitive.** `engine/k8s_kiem.py:59-76`. `create` on deployments/
daemonsets/statefulsets/jobs/cronjobs, `update|patch pods`, `create secrets` → KIEM-01/02 PASS, no `CAN_PRIVESC_TO`.

**R-21 · `system:serviceaccounts` (every pod) and `system:nodes` are skipped as "Kubernetes components".** `engine/k8s_core.py:361-367`.
`cluster-admin → Group system:serviceaccounts` → every RBAC and KIEM check PASS.

**R-22 · Workload identity in `kube-*` namespaces is skipped; the cross-cloud join has nothing to match.** `engine/k8s_kiem.py:211, 257`.
A `kube-system/keda-operator` SA federated to a User Access Administrator identity → K8S-WI-01 PASS, no path.

**R-26 · An unreadable OpenID discovery document silently removes the cross-cloud path; coverage says complete.**
`engine/k8s_source.py:324-338`, `engine/cnapp_join.py:82-84`. Hardening guides remove the discovery binding (403): stitched=0, `complete: True`.
Fix: tri-state issuer; CONDITIONED edge when the cloud states the exact subject but the issuer is unread.

**R-32 · Azure inbound NAT rule bound to a backend pool (NAT v2) is not a way in.** `engine/azure_graph.py:592-599`. PATH-01 PASS.

**R-33 · A load-balancer frontend from a public IP prefix is read as private.** `engine/azure_graph.py:587-590`. PATH-01 PASS.

### Hub tenancy and egress

**R-27 · Projects are global config.** `hub/cnapp_api.py:682`, `hub/cnapp_service.py:1974`: another tenant's project names, tiers and
literal account ids are returned to any tenant.

**R-28 · Registry connectors are global.** `hub/cnapp_api.py:1063-1075`: another tenant's registry host/image is listed and its scan triggerable.

**R-29 · `{cluster}` in the admission-review route is free text.** `hub/cnapp_api.py:1439`: a tenant records verdicts against another tenant's cluster name.

**R-34 · Dotted octal/hex/short IPv4 forms evade the layer-fetch SSRF guard.** `engine/aws_layer_fetch.py:91, 142`.
`0251.0376.0251.0376`, `0xa9.0xfe.0xa9.0xfe`, `169.254.43518`, `127.1` are not refused and the blob redirect is followed (blind SSRF to IMDS/internal).

**R-35 · The hub warm-starts the vulnerability feed without verifying it, while reporting `signed: true`.** `hub/cnapp_vulndb_refresh.py:280`.
A tampered `feed.json` (or none `.sig` at all) loads on restart with `records=0, kev=0, last_error=None`; a signing failure is swallowed and
`status().signed` stays true. Chains with R-02. The CLI `--vuln-db-pubkey` path does verify. Fix: pin the public key and verify fail-closed.

### Console

**R-36 · An organisation with zero scanned accounts renders grade A, 100.0.** `hub/cnapp_service.py:4775` (`else 100.0`, pinned by
`tests/test_cnapp_service.py:196`) and `frontend/src/routes/Overview.tsx:217-229`.

**R-37 · A withheld grade renders as a red, letterless dial with no reason; the AWS account view drops the coverage strip.**
`Overview.tsx:365-373, 422-425`, `components/ui.tsx:71-80`; `posture_coverage` not forwarded by `_summary_of`. The shipped AWS sample
(coverage incomplete, two checks never evaluated) renders F/0 with no caveat.

**R-38 · Attack Paths, Findings on-path markers and the Overview tiles are computed over the server's top-10 cap and assert completeness.**
`routes/AttackPaths.tsx:220-273`, `Overview.tsx:453-457`, `Findings.tsx:126`. "10 of 10 ranked paths" for an account with 47; `api.paths()` is called by no route.

**R-39 · "Raise ticket" and "Waive" are fabricated in live mode; the waiver hides the finding.** `components/FindingDetail.tsx:118-150`,
`routes/Findings.tsx:162`. `'SEC-' + random`, local state only, no hub call, no `DATA_MODE` check.

**R-40 · Console IaC gate ignores standalone security-group rules.** [audit H4, open] `frontend/src/lib/iacscan.ts:119, 142`.

---

## 4. MEDIUM

- **R-41** `engine/gcp_checks_org.py:524-547, 590`: a project list policy with only `deniedValues` (no `inheritFromParent`) REPLACES the
  org's deny-all, but the walk credits the org → ORG-04/07/10 PASS. CONFIRMED.
- **R-42** `engine/aws_deepplane.py:141` (`role_can_read_bucket`) and `:270` (`role_can_read_store`) ignore `not_actions`: the classic
  `Deny NotAction [ec2:*, iam:*] Resource *` guardrail is bypassed and `Allow NotAction s3:GetObject` is read as a GetObject grant →
  false `CAN_READ_DATA` edges (false ATTACK-02 / EXTACCESS-03) for every crown datastore kind. CONFIRMED (coordinator's own probe).
- **R-43** `engine/gcp_checks_logging.py:441-449`: metric-filter coverage is "some term of each group present"; a filter watching one method of
  N, a filter narrowed to one principal, or `NOT <term>` all PASS LOG-04..19. CONFIRMED.
- **R-44** `engine/gcp_checks_org.py:527, 659`: DEFAULT-tier constraints (`iam.disableCrossProjectServiceAccountUsage`, three more) read
  `restoreDefault` / an empty effective spec as "explicitly not enforced" → inverted FAIL citing Google's own answer. CONFIRMED.
- **R-45** `engine/gcp_graph.py:572-579, 633`: network firewall policies always layered before VPC rules; GCP's default is
  `AFTER_CLASSIC_FIREWALL`. CONFIRMED (false clean one way, false exposure the other).
- **R-46** `engine/gcp_graph.py:451-466, 503, 548-556`: `targetResources` matched by network name only (another project's `prod`),
  `targetSecureTags` ignored, no per-address-family or per-NIC evaluation. CONFIRMED (four shapes).
- **R-47** `engine/gcp_graph.py:1328-1333, 1419-1421`: PASS rows invented under undetermined facts (PATH-02 per-store PASS while PATH-01 is
  NOT EVALUATED for the same workload; empty-rows summary PASS while `build.maybe`/`unknown` hold the instance). CONFIRMED.
- **R-48** `engine/gcp_graph.py:770-783`: `storage.publicAccessPrevention` enforced by organization policy is ignored; a bucket showing
  `inherited` with an `allUsers` binding → PATH-04 FAIL CRITICAL and a CRITICAL ranked path (false positive the check's own remediation cannot clear). CONFIRMED.
- **R-49** `providers/gcp_client.py:238, 253`: declared reads follow redirects (a same-host 307 records project 999's answer under project
  123; cross-host 302 reaches a foreign host, bearer stripped) and the page token is concatenated unencoded. CONFIRMED mechanism.
- **R-50** `engine/gcp_cdr.py:48-52`: a Pub/Sub PUSH envelope (`message.data` base64) is neither decoded nor rejected → HTTP 200,
  `normalized: 0`, every SCC finding lost silently. CONFIRMED.
- **R-51** `hub/cnapp_service.py:3292-3313`: an SCC finding unmapped at ingest stores no resource name, so `refresh_detection_escalation`
  can never re-map it once a scan lands. CONFIRMED.
- **R-52** `engine/k8s_kiem.py:194-195` + `engine/k8s_checks.py:415`: K8S-WI-01 emits no row at all (neither PASS nor NOT EVALUATED)
  when RBAC lists are denied but service accounts are readable. CONFIRMED.
- **R-53** `engine/cnapp_join.py:85-89`: two clusters claiming one issuer both get an unconditioned edge (over-report). CONFIRMED.
- **R-54** `hub/cnapp_worker.py:43-70, 190-196`: a hub-side `sts:AssumeRole` policy regression yields `AccessDenied` for every account in
  one tick and marks them all `denied` permanently; `health_due` has no caller. PLAUSIBLE.
- **R-55** `store/aws_state.py:67-72`: MUTATED fingerprint = `sha1(severity||message)` and many messages embed ages/counts → "config drift"
  every scan; digests with `only_on_material_change` fire every scan. CONFIRMED.
- **R-56** `hub/cnapp_api.py:1021, 1138, 1266, 1288`: `limit` unbounded and unvalidated; `?limit=-5` returns all rows. CONFIRMED.
- **R-57** `hub/cnapp_api.py:1090` + `hub/cnapp_service.py:2373`: the `ingest` tier can seed CVE rows against a not-yet-onboarded account
  id; they surface as findings when a victim workspace onboards it. CONFIRMED.
- **R-58** `hub/cnapp_connectors.py:876-882`: connector SSRF guard blocks only literal `169.254.169.254` / `169.254.*` / the GCP metadata
  name; `fd00:ec2::254`, `::ffff:169.254.169.254`, `100.100.100.200`, RFC1918, loopback all pass to the socket. [audit M4, open] CONFIRMED.
- **R-59** `tests/test_zero_telemetry.py:96, 113, 315`: the tripwire omits `asyncio`, misses `importlib.import_module("socket")` /
  `__import__`, and misses f-string/`urlunsplit`-built hosts. CONFIRMED (evasions demonstrated).
- **R-60** `frontend/src/api/client.ts:48-61`: the main data layer never sends `X-Workspace-Id`; a multi-workspace analyst gets 403 on every
  screen, or silently reads `ws-default`. CONFIRMED.
- **R-61** `frontend/src/api/client.ts:54-61, 1047`, `state/scope.tsx:15`: `?scope=` is spliced unencoded into API paths, so a deep link such
  as `?scope=111111111111%2Fnotify%3F&copilot=1` turns the copilot POST into `POST /accounts/…/notify` (or `/org/vulndb/refresh`,
  `/validate`) under the victim's cookie. CONFIRMED path construction.
- **R-62** `frontend/src/routes/Overview.tsx:110-124, 144, 168-172`: an unscanned account card shows an em-dash with a perfect-score green
  border and is dropped from the grade distribution. CONFIRMED.
- **R-63** `frontend/src/routes/Reports.tsx:27-31`: Findings CSV is formula-injectable from an EC2 `Name` tag. CONFIRMED data path.
- **R-64** [audit H3] `engine/aws_pr_remediation.py:432, 436`: `disable_public_access` hard-coded to RDS; an RS-02/OSR-04 fix can patch an unrelated RDS block.
- **R-65** [audit M3] `hub/cnapp_authn_api.py:148-157`: `GET /auth/users` lists every account on the instance to any workspace admin.
- **R-66** [audit M5] `frontend/src/lib/iacscan.ts:255`: an unparseable (YAML CloudFormation) template passes the console gate.
- **R-67** [audit M6] `engine/aws_ueba.py:281`: without `split_epoch` the window is compared to itself; UEBA cannot fire on the hosted path.
- **R-68** [audit M7] `engine/aws_shadowai.py:136`: substring match suppresses `reproduction-bot` under a declared owner `prod`.
- **R-69** [audit M8] `engine/aws_sidescan.py:2001`: Amazon Linux has no OSV feed and no caveat; the default EC2 distro reads clean.
- **R-70** [audit L2, rated MEDIUM] `engine/aws_nhi.py:322-337`: NHI-04/05 score `Effect: Deny` statements, and `"sts:ExternalId" in str(cond)`
  treats a non-enforcing `Null` test as a guard.

## 5. LOW

- **R-71** `engine/gcp_checks_logging.py:420-433`: LOG-02 credits a sink whose exclusions drop the audit logs as "exports all logs".
- **R-72** `engine/gcp_checks_iam.py:801-820`: API-key IP restriction `0.0.0.0/1 + 128.0.0.0/1` passes GCP-IAM-12.
- **R-73** `engine/gcp_checks_data.py:1194-1197`: one CMEK replica of several passes GCP-SEC-03.
- **R-74** `engine/gcp_checks_storage.py:250`: `publicAccessPrevention: inherited` FAILed even where ORG-06 shows the constraint enforced.
- **R-75** `engine/gcp_graph.py:1518-1526`: ranked paths/chokes come from a capped and budgeted enumeration; `stats` never requested, no caveat.
- **R-76** `engine/gcp_reads.py:232`: `re.match` with `$` accepts a trailing newline (`"123\n"`); use `re.fullmatch`; query values double-encoded.
- **R-77** `hub/cnapp_service.py:3180-3190`: `GET /org/incidents` iterates AWS accounts only; GCP/Azure/K8s incidents never appear in the org SOC view.
- **R-78** `engine/k8s_source.py:234-264`: `api_server_problem` lets `localhost.` and full-width digits reach loopback; octal/short forms pass
  the check (glibc parses them). CA pin remains the barrier.
- **R-79** `engine/cnapp_join.py:79-100`: audience conditioning pooled per service account, not per (pod, identity).
- **R-80** `engine/aws_live_scanner.py:8524, 6936` (+34 "No … found" INFOs): a deleted resource's finding stays open forever (false-open).
- **R-81** `hub/cnapp_registry.py:62-63, 267-268`: documented 24 h backoff cap is unreachable (16 h).
- **R-82** `hub/cnapp_api.py:2088`: `/openapi.json`, `/docs`, `/redoc` are anonymous.
- **R-83** `hub/cnapp_mcp.py:169`, `engine/aws_runtime_rules.py:36`: no IPv6 redaction; IMDS-theft rule keys on IPv4 only. [audit L1/L8]
- **R-84** `engine/aws_ingest.py:725`: unbounded recursion over nested CycloneDX components → RecursionError → 500 from the ingest tier.
- **R-85** `frontend/src/lib/cap.test.ts:155, 168`: the no-silent-cap ratchet misses identifier limits and is file-granular
  (`GlobalSearch.tsx` truncates to 24 with no note).
- **R-86** `frontend/src/lib/useFetch.ts:194-205`: `data` not cleared on dependency change; `DriftCard` ignores `error` and shows the previous
  scope's trend after a failed fetch. PLAUSIBLE.
- **R-87** `engine/aws_effperm.py:119-127, 141-153`: a conditioned Deny beside an unconditional Allow contributes nothing (KEEP, not CONDITIONED).
- **R-88** `engine/cnapp_exposure.py:98-108`: `allows={}` and a second `ports` gate are silently ignored (contract gap; current providers dodge it).
- **R-89** `.github/actions/overwatch-image-scan/entrypoint.sh:28`: Trivy installed by piping `install.sh` from the `main` branch of a
  third-party repo into `sh` (unpinned script; inputs themselves are passed safely via `env`).
- **R-90..R-94** [audit L4, L5, L7, L9, L3/L6] console Top Risks collapse onto one `internet` blob and the "exposed → data" tile reads 0;
  CDR map omits `runtime_signal` validation; malware hash over the 20 MB sample only; two wording/documentation items.

---

## 6. The unmerged audit branch (`origin/fix/audit-criticals-2026-10-25`)

Replayed by checking the branch's 23 changed test files out over a throwaway worktree of `main` and running them:
**27 failed, 1049 passed**; 24 of the failures are regressions for 19 findings, 3 are measurement artefacts
(the branch re-pinned the `aws_correlate` hash to its own copy; two suite-ratchet floors). With code reading for the
vitest-only and untested items: **26 of 27 findings are open; only C3 was fixed on `main`** (Phase −1, then Platform slice 1).

Cherry-pick map: `cccbc92` conflicts in `hub/cnapp_service.py` (the C3 hunk — take main's) and `tests/test_suite_ratchet.py`;
`01a06a9` and `96c095a` apply cleanly after their predecessors; `2afb699` conflicts in `hub/cnapp_mcp.py` (keep both the IPv6 and
the multi-cloud patterns). Drop the branch's `engine/aws_correlate.py` change and the `CORRELATE_SHA256` re-pin. Expect
`tests/test_aws_golden_parity.py` to need a deliberate `--update` (H1 changes the scorecard shape; H2/H5 change reads and messages);
the branch predates the golden harness.

## 7. Examined and found sound (abridged)

- Hub: 197 routes walked; 124 cross-tenant `{id}` probes → 404 without naming the other workspace; 0 role-gate violations across 70
  mutations; `X-Workspace-Id` spoof → 403; secrets never returned; estate cache keyed per workspace; connector-rule IDOR closed;
  session cookie HttpOnly + SameSite=Lax; role resolved per request.
- Worker/store: atomic claim on SQLite, lease thread vs shared connection, `scope_jobs.finish_scan` guard, waiver semantics, region
  partitioning, dialect translation, migration idempotency, digest idempotency.
- Engines: `cnapp_access.decide` invariants, AWS gate chain, `cnapp_estate` component handling, `aws_riskscore.score`, `aws_kra`,
  `aws_sla`, `aws_trend`, `aws_guardrail.decide`, `aws_ownership`, `aws_ingest_credexp`.
- GCP: `decide_ports` sweep, role-capability table spot checks, public grants only via `GcpAnyUser`, VPC-SC as condition, inventory
  paging/blind-scope handling, identity assertion fail-closed, read allowlist and error classification, CDR cloud/source binding.
- Azure/K8s: NSG per-interface/per-family evaluation, `_role_grants`, `_maybe_reach`, public-data gates, Entra group expansion,
  authority/endpoint pinning, ARM read allowlist, K8s tri-state reads, CA pin and identity assertion, RBAC wildcard handling.
- Egress: `*.amazonaws.com` suffix check, Ed25519 KATs, `cnapp_secrets`, `cnapp_onboarding`, connector secret scrubbing, SARIF/VEX parsers
  (no file I/O), GitHub Actions pass inputs through `env` and use `--proto '=https' --max-redirs 0`.
- Console: executive HTML escaping, the one `dangerouslySetInnerHTML` (server-built SVG), Login, consent return, deep-link codecs,
  copilot rendering, React Flow labels, scope grammar parity, live/sample mode separation.

## 8. Not covered

Live cloud behaviour everywhere (no sandbox project/tenant/cluster; the GCP and Azure live validators have not run);
Postgres under contention (`FOR UPDATE SKIP LOCKED`, pooled transaction isolation); the 1M-node estate budget; glibc `inet_aton`
semantics for the octal forms (Windows host); the console unit suite in Docker (static reading only); MCP fuzzing; CSP/CORS of
the production server; remaining AWS engine checks beyond the ones named (hunted in earlier rounds).

## 9. Suggested order of work

1. Port the audit branch (R-01, R-02, R-07, R-10, R-17, R-18, R-23, R-24, R-25 and the rest), then R-03 and R-08 alongside it:
   these are the platform-security items.
2. Wire "not evaluated" through the three counters (R-04, R-15, R-17) with one shared exclusion set from the coverage ledger.
3. Fix Deny scoping (R-05, R-10, R-42) and extend the differential generators to emit `resources`, `NotAction` and negated operators.
4. GCP graph: R-06, R-11..R-14, R-19, then the MEDIUM firewall items; plant each new shape in `tests/_synthetic_gcp.py`.
5. Kubernetes/Azure: R-20..R-22, R-26, R-32, R-33; plant each in `tests/_synthetic_azure.py` / `tests/_fake_k8s.py`.
6. Worker: R-30, R-31 (guarded terminal writes; partial unique index).
7. Console: R-36..R-39, R-60, R-61.
