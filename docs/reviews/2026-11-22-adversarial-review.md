# Adversarial and quality review, 2026-11-22

Reviewed: `feat/accuknox-parity` at `f8c7154` (the same tree as `main` at `ae7b7b5`).

Six read-only reviewers, one surface each. Every finding below was reproduced by its
reviewer (executed against the code unless marked *read only*) and then checked again
against the code before anything was changed. Nothing here is taken from memory of how a
cloud provider behaves: where a fix would have needed a provider fact the repository does
not hold, the finding is left **open** and says so.

Status: **fixed** (in the commit that adds this file, with a regression test), **partly
fixed**, or **open** (not changed; the reason is given).

54 findings: 52 fixed, 2 partly fixed, 0 open. (On 2026-11-29 the console findings C-7, C-8, C-9,
C-12, C-15, C-18 and C-22, the hub findings A-4, A-8 and I-6, the Google Cloud finding K-5 and the
Kubernetes finding K-1 were closed, and K-4 was fixed everywhere except the two places its row
names; each row below says what was already fixed by then and what that pass changed. The
owner then decided A-3, A-6, K-3, K-7 and K-8, and each was fixed as its row says. On 2026-12-05
K-4 was fixed in the two places left. Nothing is left open; the two partly fixed rows are A-5
and I-5.)

## 1. Backend changes since the last review (`5faf3a5..f8c7154`)

| Id | Sev | Finding | Status |
|---|---|---|---|
| B-1 | HIGH | A waiver granted in one account excepted the same-keyed finding in every other account of the workspace, and paused its SLA clock. `scorecards()` and `application_findings()` pooled waivers into a set keyed on `finding_key` alone; the key is `check\|resource` and is identical across accounts for account-level resources. An open CRITICAL nobody had approved left the open count. | fixed: keyed on `(account, finding_key)` in the hub and in `aws_scorecard` |
| B-2 | MEDIUM | The card's `excepted` and the findings page's `excepted` were different counts (the card counts a resolved finding that still carries an exception; the page did not). | fixed: the page reports the card's figure as `excepted` and the still-open part as `excepted_open`. The card's definition is pinned by two existing tests and was left alone. |
| B-3 | LOW | `cnapp_report._found` said "and 2 more resources" when three remained, when the row shown was an account-level one. | fixed |

## 2. Authorization and tenant isolation (hub API)

| Id | Sev | Finding | Status |
|---|---|---|---|
| A-1 | HIGH | A non-AWS scope's findings were previewed against, and delivered through, `ws-default`'s connectors, signed with its secret. `_account_ws` resolved the workspace through the accounts table, where a scope uid has no row. | fixed |
| A-2 | HIGH | Every workspace's authored controls were applied to, and returned with, a non-AWS scope's findings (and an unbound AWS account's): another tenant's control text disclosed, and any tenant able to plant a CRITICAL-labelled row in everybody else's findings. | fixed |
| A-3 | MEDIUM | Workspace status `suspended` / `archived` is stored and enforced nowhere. | fixed (2026-11-29, by the owner's decision): `suspended` stays readable and refuses every write, scan and delivery; `archived` refuses everything except the platform administrator's workspace routes, which is how it is restored. Enforced where a request's workspace is resolved (`cnapp_api.enforce_workspace_status`, HTTP 423 with the reason), by the scheduler, the worker and every outbound delivery (`PlatformService.workspace_block`). A platform administrator is not exempt. A scan that was not run is a failed job or a `held` entry that says why. `tests/test_workspace_status.py` walks the route table. |
| A-4 | MEDIUM | The visibility scrub recognises only 12-digit AWS ids, so a restricted member reads hidden Azure/GCP/Kubernetes scope ids from connector rules and application ARNs. | fixed (2026-11-29): the scrub reads the workspace's scopes from the scope store and withholds a string naming a hidden one by scope uid or native id (`Visibility.names_hidden_scope`); it withholds everything when the store cannot be read. A connection's `trust_binding` values (a tenant id beside a subscription) are not scope records and are not matched. |
| A-5 | MEDIUM | A platform administrator with no workspace selected writes into `ws-default`; a report schedule could join one tenant's connector to another's account. | partly fixed: a schedule's connector and account must belong to the schedule's workspace. Connectors and accounts created with no workspace selected still bind to `ws-default`. |
| A-6 | MEDIUM | Onboarding binds an account id or scope uid to the first caller, with no proof of control and no release route. | fixed (2026-11-29, by the owner's decision; schema v60): onboarding makes a `pending` claim (`onboarding_claims`, `hub/cnapp_claims.py`) and only a claim the hub has validated keeps another workspace out. A second workspace gets its own claim and its own secret; the first to validate owns the id and the others end `refused` with the reason. A pending claim expires after `MONITORCLOUD_CLAIM_TTL_HOURS` (default 168). `POST /claims/{id}/release` gives a claim up; what was stored stays in the releasing workspace. For AWS accounts and every other cloud's root scope. Not done: an id that was validated and then released still cannot go to another workspace, because the hub has no complete purge of one id's stored history yet. |
| A-7 | LOW | A visibility restriction was accepted for a principal who is not a member, and then restricted nobody. | fixed |
| A-8 | LOW | Connector names are unique hub-wide, so a tenant can test for another tenant's connector name. | fixed (2026-11-29, schema v59): the name is unique inside the workspace (`connectors.workspace_id`, `ix_conn_ws_name`); the hub-wide `ix_conn_name` is dropped on both engines. No code looks a connector up by name. A rename onto a taken name is a 400 (it was an unhandled error). |

## 3. Untrusted input and outbound requests

| Id | Sev | Finding | Status |
|---|---|---|---|
| I-1 | HIGH | A tenant admin could name another tenant's stored secret as a connection's `credential_ref` (hub-minted names are predictable) and scan with that tenant's credential. | fixed: a caller-supplied ref may name neither a secret in the hub's own namespace nor one another workspace's connection uses |
| I-2 | HIGH | Creating an account whose name already held a role elsewhere, or a platform-admin row, handed the creator that role. | fixed |
| I-3 | MEDIUM-HIGH | An image layer of empty tar headers exhausted memory: `getmembers()` ran before the entry cap. | fixed |
| I-4 | MEDIUM | A quadratic regex over SARIF message text (20 s at 320 KB, GIL held). | fixed |
| I-5 | MEDIUM | A tenant-chosen endpoint's response was read without a bound (*read only*). | partly fixed: 1 MiB default. There is still no total deadline for a slow stream. |
| I-6 | MEDIUM | Request bodies are read and parsed before authentication, with no size cap. | fixed (2026-11-29): `hub/cnapp_body_limit.py`, an ASGI middleware outside every dependency. 413 before the body is read when `Content-Length` is over the route's limit, and at the limit for a chunked body. 1 MiB by default; twenty document and feed routes carry a larger limit taken from a bound the code already holds. |
| I-7 | MEDIUM | `must_change_password` was enforced only by the console. | fixed |
| I-8 | LOW | Sign-in took twice as long for an unknown user as for a known one. | fixed |
| I-9 | LOW | A deeply nested SARIF document raised `RecursionError`, answered as 503. | fixed: 400 |

## 4. False cleans and false findings in the Azure, Google Cloud and Kubernetes checks

| Id | Sev | Finding | Status |
|---|---|---|---|
| K-1 | HIGH | K8S-RBAC-01/02 and K8S-KIEM-01 trusted a binding as Kubernetes' own on its bootstrap label alone, so a user added to the built-in `cluster-admin` binding passed. | fixed (2026-11-29): the repository now holds that table, built from Kubernetes' own bootstrap policy at the release tags 1.26 to 1.37 (`engine/k8s_rbac_defaults.json`, sources in `tests/k8s_bootstrap_rbac/`). K8S-RBAC-01, K8S-RBAC-02, the K8S-RBAC grant checks and K8S-KIEM-01 exempt only the exact subject Kubernetes ships on the exact binding and role; the label is not read. `tests/test_k8s_rbac_defaults.py`. Not covered: a built-in role whose rules were changed. |
| K-2 | HIGH | Any namespace named `kube-*` was skipped by every pod, PSA and NetworkPolicy check. | fixed: only `kube-system`, `kube-public`, `kube-node-lease` |
| K-3 | HIGH | An operator-made binding that lets a `kube-system` ServiceAccount read Secrets passes K8S-RBAC-03. | fixed (2026-11-29), by the owner's decision: the grant is still not a FAIL, and it no longer passes in silence. K8S-RBAC-03 and K8S-RBAC-05 to -11 report it as a WARN row that names the binding, the role and the service account and says why it is not a FAIL (a component installed into a system namespace is expected to hold grants, and the scan cannot tell a component from an operator's grant). K8S-RBAC-02 does the same for a system namespace's service-account group. The row is marked `NOT EVALUATED`, so its control is neither failed nor passed, and no PASS row stands beside it. A grant Kubernetes ships stays exempt and silent (see K-1). `tests/test_k8s_checks.py`. Not covered: K8S-KIEM-01 and the IaC RBAC checks still skip these accounts without a row. |
| K-4 | HIGH | Any subject named `system:<anything>` is treated as a component, so `system:backdoor` holding cluster-admin passes K8S-RBAC-02. | partly fixed (2026-11-29): fixed for the generic Kubernetes checks, the identity graph and the IaC checks: no `system:` name is a component. A user or group is exempt only as a row of the table of what Kubernetes ships (see K-1). The EKS path's `KSPM-03` in the AWS scanner and the unused-binding check still skipped a `system:` name. Fixed there on 2026-12-05: `KSPM-03` judges what `k8s_rbac_defaults.operator_grants` leaves, as K8S-RBAC-02 does, and writes the NOT EVALUATED WARN of K-3 for a system namespace's service-account group. K8S-KIEM-05 reads the table, not the bootstrap label, and a built-in binding with a subject added is never PASS on the log's word, because the log credits the binding and not the subject. `k8s_core.is_system_subject`, the prefix rule, is deleted. `tests/test_phase3_kspm_kiem.py`, `tests/test_k8s_unused.py`. |
| K-5 | MEDIUM | Google Cloud "not stated" WARN rows carry no NOT EVALUATED marker, so their controls count as failed and their checks as evaluated. | fixed: every Google Cloud WARN row is marked `NOT EVALUATED` where the row is made (`gcp_checks._result`, through `cnapp_finding.not_established`), the marker Azure's rows carry and `aws_state.is_not_evaluated` reads. No row changed between WARN and FAIL. Oracle Cloud had the same gap and takes the same line. Google Cloud scorecards change: controls that only such rows name move from failed to not evaluated, and checks with only such rows leave the evaluated count. |
| K-6 | MEDIUM | AZ-AGW-02 raised (`min()` of nothing) on a gateway whose listeners name a profile the record does not list, aborting the scope's evaluation. | fixed |
| K-7 | MEDIUM | GCP-VM-02 cites CIS-GCP 4.2 for any service account with the cloud-platform scope; 4.2 concerns the default account. | fixed (2026-11-29), by the owner's decision: the breadth is kept and 4.2 is cited only for the Compute Engine default service account. A citation belongs to a check id, not to a row, so the check id is split. GCP-VM-02 is the default account with the scope and cites 4.2. The new GCP-VM-39 is any other account with the scope and cites no CIS recommendation. An account whose email the record does not state fails GCP-VM-39 and is WARN (not established) on GCP-VM-02. Findings on other accounts move from GCP-VM-02 to GCP-VM-39 on the next scan. The KICS query `bc280331` fires for any account and is no longer mapped to GCP-VM-02. `tests/test_review_k7_default_account_scope.py`. |
| K-8 | MEDIUM | GCP-IAM-02 fails on a Google-managed service agent holding Editor. | fixed (2026-11-29), by the owner's decision, for the one agent Google's documentation names: the Google APIs Service Agent, `PROJECT_NUMBER@cloudservices.gserviceaccount.com`, which "is automatically granted the project editor role on the project" (docs.cloud.google.com/compute/docs/access/service-accounts and the service-agent table at docs.cloud.google.com/iam/docs/service-agents, read 2026-11-29). `roles/editor` to exactly that address for the record's own project number, on the project's own policy, is INFO naming the agent and the default grant. The address is compared whole. Another project's agent, a look-alike, another role, the agent at a folder or organization and every other service agent are still FAIL. So are the Compute Engine and App Engine default service accounts, which are user-managed. A project record that does not state its number is WARN, never INFO. `tests/test_review_k8_google_apis_service_agent.py`. Not covered: an agent Google grants Editor that those two pages do not list. |
| K-9 | MEDIUM | GCP-NET-43 passed on a deny of one port, or of tagged instances only. | fixed |
| K-10 | LOW-MEDIUM | GCP-NET-05 recognised "every port" only as the literal `0-65535` / `1-65535`. | fixed for ranges that together cover every port. `1-65534` still passes as "limited to specific ports". |
| K-11 | LOW | GCP-NET-15 called a backend with no stated scheme internal; GCP-NET-14 printed an unread TLS floor as TLS_1_2. | fixed: WARN |
| K-12 | LOW | AZ-NET-01/03 passed "kept indefinitely" when `retentionPolicy` was not reported. | fixed: WARN |

## 5. The console

| Id | Sev | Finding | Status |
|---|---|---|---|
| C-1 | HIGH | Findings, the risk dashboards and the organization Overview said "clean across this scope" for an account or organization no scan had reached. | fixed: the text no longer claims clean; Overview names the unscanned accounts |
| C-2 | HIGH | Cloud Assets marked a resource "clean" whenever no finding was joined to it by display name (shortened past 26 characters). | fixed: joined by name, id and id tail; unmatched reads "no finding", never "clean" |
| C-3 | HIGH | In the organization view an account whose graph failed to load was dropped silently from Cloud Assets and Identity. | fixed |
| C-4 | HIGH | "Offboard" made no request: it hid the row in the browser while the hub kept scanning. | fixed: it says the hub has no such route |
| C-5 | HIGH | A failed scan-cadence change left the new cadence on screen. | fixed |
| C-6 | MEDIUM | Failed re-validate and re-scan were invisible; re-scan stamped "just now" before any scan ran. | fixed |
| C-7 | MEDIUM | Toxic Risks counts over the capped top ten, drops a failed cross-account read, and says "nothing toxic" for an unscanned organization. | fixed. The follow-up review (SC-1, SC-2) had fixed the unscanned organization, the dropped cross-account read and the cut cross-account list. Still true on 2026-11-29 and fixed then: the tiles printed lower bounds as plain counts (each now says "at least"), an empty list after a failed cross-account read said "no resource in this scope", and the organization list left out the other clouds' paths (`toxic.toxicCoverage`). |
| C-8 | MEDIUM | On-path markers read from the capped top-ten list. | fixed: External Exposure and AI Security read the full list. On 2026-11-29 Top Risks and the shared dashboard (`CategoryDashboard`) were moved to it too (`pathset.loadPaths`); a cut list reads "top 10 of 47", and Top Risks shows a failed path or CVE read with its reason instead of ranking without it (`toprisks.scoreCaveats`). |
| C-9 | MEDIUM | Registries showed "not scanned" and "clean" on the same image. | fixed. The green zero tiles for a connector with no scan were fixed on 2026-11-29: with no stored scan a tile reads "not scanned", and a zero is green only when every registry was scanned and every image read (`registries.registrySummary`). |
| C-10 | MEDIUM | A failed SBOM diff read "only one snapshot". | fixed |
| C-11 | MEDIUM | "Open pull request" printed "requested" when the request failed. | fixed |
| C-12 | MEDIUM | Remediation presents capped choke points as the count, and "Nothing to remediate" when nothing was scanned. | fixed (2026-11-29): the header reads "top 10 of 47 choke points" with the hub's own total, an unscanned scope says no scan has completed in place of both lists, and accounts with no scan are named (`remediationCoverage`). |
| C-13 | HIGH | A single feed's failed signature update showed "updated" in green. | fixed |
| C-14 | HIGH | A compliance framework with nothing assessed read "this framework passes". | fixed |
| C-15 | MEDIUM | On-path is keyed by check id alone, so in the organization view another account's path marks this account's resource. | fixed. The follow-up review (FD-1) had keyed a finding's path link by account. Still true on 2026-11-29 and fixed then, in the console alone (a path already carries its account and its nodes): a resource card was marked from the check id with the account dropped; it is now on a path only when a finding on it drives a path of its own account and it is one of that path's nodes (`lib/onpath`). Top Risks' path scores, the Pen Test Planner's on-path counts and the shared dashboard's markers were keyed by check id alone and are keyed by account too. |
| C-16 | MEDIUM | A driver written `CHECK:detail` was never matched on the asset and machine pages. | fixed |
| C-17 | MEDIUM | Application findings: the by-check panel and filter counts were over the cut list while the banner said otherwise. | fixed: labelled as of the listed rows |
| C-18 | MEDIUM | A data store whose encryption is unknown is shown "Unencrypted" (the hub sends `false` for unknown). | fixed (2026-11-29): the hub serves `encrypted` as `true`, `false` or `null` with `encrypted_reason`, and counts the `null` stores in `encryption_unknown`, never in `unencrypted`. The data inventory shows such a store as "Encryption not established" with the reason, on the card, in the drawer, in a tile and in a filter. |
| C-19 | MEDIUM | The compliance framework page's "Affected resources" omitted resources the entries count but do not list. | fixed |
| C-20 | MEDIUM | Links dropped `?scope=` and opened the organization's, or another account's, item. | fixed for the Compliance cards, the custom framework page and the dashboard drawer |
| C-21 | LOW | "first seen never", "resolved never", and dashes standing in for a figure. | fixed |
| C-22 | LOW | A failed saved question in Graph Explorer shows the whole graph under the question's chip; Overview hides its vulnerability card when the read fails; the Cloud Accounts tab is dropped on a scope switch. | fixed (2026-11-29), all three. A failed question shows its reason, no chip and no filter; a question that matched nothing draws nothing (an empty result used to mean "all"). The vulnerability card shows a failed read as failed. A scope switch keeps `tab` and `view` and still closes every panel (`deeplink.paramsForScope`). |

## What was checked and found sound

Role gates on every route; `X-Workspace-Id` spoofing; SCM run, ingest and webhook binding;
OIDC and JWS verification; session tokens, cookie flags, TOTP and recovery codes; every
string-built SQL site in `store/` and `hub/`; WQL; the CycloneDX and SPDX parsers; hub
logging (no secret reaches a log line); the Azure and Google Cloud gap handling (an unread
family is NOT EVALUATED, never PASS); the new `GET /scorecards/{app_id}/findings` route;
the vulnerability-signature refresh allow-list.

## Not covered

The AWS live scanner's 603 checks (reviewed on 2026-11-09 and 2026-11-20); the `/auth/*`
and SSO routes' authorization; `hub/cnapp_mcp.py`; the disk and filesystem side-scan
parsers; Postgres-specific behaviour; about twenty console screens the false-clean pass did
not reach (Vulnerabilities, Ciem, ImageAssurance, ThreatIntel, AttackSurface,
PatchManagement, Sensors, Admission, Aspm, Apis, CrossCloud, Settings, Roles).
