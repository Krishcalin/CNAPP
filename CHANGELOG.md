# Changelog

All notable changes to the **AWS Live Security Scanner** (`aws_live_scanner.py`)
are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/),
and the project aims to follow [Semantic Versioning](https://semver.org/).

## Unreleased — AccuKnox parity

### Fixed — `KSPM-01` no longer fails Kubernetes' own discovery bindings

Every Kubernetes cluster binds `system:discovery`, `system:basic-user` and
`system:public-info-viewer` to the authenticated groups, and the last one also to the
unauthenticated group. The API server creates these bindings and an operator cannot remove
them. The EKS path read every binding, so `KSPM-01` failed on each EKS cluster whose RBAC it
could read.

- **`KSPM-01` and `KSPM-02`** (`aws_live_scanner._check_kspm`) now judge what
  `k8s_rbac_defaults.operator_grants` leaves, as `KSPM-03` and the Kubernetes checks do.
  `KSPM-02` judged Kubernetes' own bindings the same way, so a built-in role with a `*` in
  its rules failed it.
- **Still judged:**
  - a group added to a built-in binding;
  - a built-in binding's name, label and subject on another role;
  - an operator's own binding to everyone, labelled or not.
- **The release replay:** each covered Kubernetes release's own bindings (1.26 to 1.37), as
  fetched, now reach no `KSPM-01`, `-02` or `-03` row (`tests/test_phase3_kspm_kiem.py`).
- **Not covered:** EKS's own bindings are not in the table and are judged like an
  operator's.

### Fixed — a `system:` name no longer passes on the EKS path or the unused-binding check (review 2026-11-22, K-4)

A subject named `system:<anything>` was taken for a Kubernetes component in two places the
2026-11-29 fix had not reached. So `system:backdoor` holding cluster-admin on an EKS cluster
passed `KSPM-03`. Both places now read the table of what Kubernetes ships
(`engine/k8s_rbac_defaults`), as the Kubernetes checks already did.

- **`KSPM-03`** (`aws_live_scanner._check_kspm`) judges every cluster-admin grant except the
  exact ones Kubernetes ships. It now fails `system:backdoor`, `system:masters` named on any
  binding other than the built-in `cluster-admin` one, and a subject added to that built-in
  binding. A system namespace's service-account group holding cluster-admin is now a WARN
  marked NOT EVALUATED, with the same words K8S-RBAC-02 uses (K-3). Before, it passed in
  silence.
- **K8S-KIEM-05** (`k8s_unused.unused_bindings`) judges those subjects too, and no longer
  trusts the bootstrap label (K-1). The audit log credits a binding, not the subject that used
  it. So a built-in binding with a subject added is a WARN that says whether the added
  subject used it is NOT established. It is never PASS because Kubernetes' own subject used
  the binding.
- `k8s_core.is_system_subject`, the prefix rule, is deleted.

### Fixed — a new member is sent to change the issued password, not into an empty console

A person created on the Roles screen, or whose password an administrator reset, holds a
password somebody else knows. The hub shows that account no data until its owner changes
the password (`hub/cnapp_authn_api.session_principal_dependency`). The console opened
anyway, so the new member saw every screen empty and no reason.

- **Sign-in** (`routes/Login.tsx`): when the account must change its password, the
  change-password form opens instead of the console, with the username and current
  password filled in and the reason stated.
- **A session already open** (`components/AuthGate.tsx`) goes to `/login?change=1`.
- **The rule** is `lib/signIn.afterSignIn`. The hub is unchanged: it still refuses data
  to such an account.

### Added — the Onboarding Claims screen (review 2026-11-22, A-6)

Onboarding claims had an API and no screen. A workspace saw its claims only through
`GET /claims`, and a workspace that claimed an account or scope another workspace already
held had nowhere in the console to validate it.

- **Onboarding Claims** (`/claims`, under the admin navigation). It lists the workspace's
  claims with their status, says what each one means for the workspace and what to do next,
  and has Validate and Release. A pending claim shows when it expires.
- **Release asks first** and says what will happen: for a validated claim, that scanning
  stops, the findings stay, and no other workspace can claim it afterwards.
- **The connect forms** (Google Cloud, Kubernetes, Oracle Cloud, and the Azure consent
  return page) used to go on to "Validate the connection" when the hub had recorded a
  pending claim and made no connection. They now say that a claim was recorded and link to
  the new screen.
- Not built: the screen does not start an onboarding. That stays in Cloud Accounts.

### Fixed — the MCP server on a real report (review 2026-11-29, MC-1 to MC-10)

The MCP server (`hub/cnapp_mcp.py`) was tested against a report written by hand in the
test file. That report had keys that no writer emits, so several tools did not work on a
report the scanner or the hub produces. The tests now read the golden reports.

- **Coverage (MC-1).** The scanner's `--json` report has no coverage manifest.
  `overwatch_coverage` returned empty lists and `complete: null` for it, which reads as
  "nothing was unevaluated". It now returns `complete: false`, says the manifest is absent,
  and returns `posture_coverage` and the rows that say NOT EVALUATED. For the hub's shape it
  also returns `not_enumerable`, `scanned_regions`, `region_scope` and `enumerated`.
- **Redaction (MC-2, MC-7).** Every bare resource name was served: bucket names, user
  names, instance ids. The server now learns the names from each finding's `resource`, the
  attack-path nodes, the choke points and the label that ends a message, and replaces them
  in all text it returns. ARNs are matched in any letter case and end at closing
  punctuation. E-mail addresses are redacted. Pseudonyms are 12 hex digits, not 6. The
  scanner's placeholder words (`account`, `all-users`) stay readable. `docs/MCP.md` lists
  what is not caught.
- **Check reference (MC-3).** `overwatch_check_reference` failed for every check, because
  `finding_catalog` is a list. It now works, and returns the reference fields only, never
  the `affected` resources or `evidence` that the report keeps beside them.
- **Zero rows (MC-4).** Filters ignore letter case. A result filtered by check or section
  carries `not_evaluated`; `coverage_note` and `filter_matched_nothing_known` say when zero
  rows is not a clean answer.
- **Data marking (MC-5).** Every tool result starts with a `_notice` that the rest is
  untrusted data from the scanned estate.
- **Choke points (MC-6)** are cut at `limit`, and `choke_point_count` gives the total.
- **Audit (MC-8).** The audit row's size and SHA-256 are over the exact text returned.
  The server does not start when the audit log is empty or cannot be opened. A result
  whose audit row cannot be written is withheld. This changes earlier behaviour: such a
  result used to be served.
- **Client configuration (MC-9).** The documented configuration could not start the
  server. It now uses `-m hub.cnapp_mcp` with `PYTHONPATH`, and a test starts it.
- **Summary and protocol (MC-10).** The summary has FAIL and WARN counts by severity, and
  gives a reason when the report has no scan time. A message with no `id` is not run and
  not answered.
- **Not changed:** the scanner's `--json` report and the AWS goldens. Writing the coverage
  manifest into that report would let the server name every unevaluated check; that is a
  separate decision.

### Added — two more Oracle Cloud attack paths

- **`OCI-PATH-02` (HIGH):** an instance the internet can reach, or a user whose sign-in is
  weak (no MFA on a console password, or an API key past 90 days), may manage a
  compartment that has compartments under it. Compartments inherit their parent's
  policies, so the grant reaches all of them.
- **`OCI-PATH-03` (HIGH):** a weakly signed-in user holds both `use groups` and `use users`
  in the tenancy, with nothing excluding the group that administers it, and so can add
  themself to that group. Oracle's documented guard, `where target.group.name !=
  'Administrators'`, closes it.
- Both use the reads the scan already makes: **no new policy statement to apply.** Their
  paths are ranked with the others; a user with a weak sign-in is an entry.
- `OCI-PATH-01` now reports unread root-compartment policies as not established.
- The Oracle sandbox plants `OCI-PATH-02`, and `OCI-PATH-01` and `OCI-PATH-03` when
  `plant_tenancy_paths` is set.

### Added — Kubernetes node identity: which cloud instance a node is

A cluster scan now reads which cloud instance each node runs on, and the cross-cloud view
joins the node to that instance when the scope that holds it is connected.

- **The read:** each node's name and `spec.providerID`, through the `nodes` list the reader
  role already grants (D37). The role did not change.
- **The shapes** are the ones the cloud providers' own code builds (cloud-provider-aws,
  cloud-provider-gcp, cloud-provider-azure). `docs/MULTICLOUD_ROADMAP.md` §13 records each
  file, commit and line. Any other value is reported as not established.
- **A new check, `K8S-NI-01`** (LOW, a relationship to review). It reports the kinds of
  instance the nodes are, and WARNs for a node that names none. It never fails. A cluster
  whose role lacks `nodes` shows it as not evaluated and names the `list nodes` grant.
- **A new node kind, `KubeNode`.** A pod's edge to its node is conditional, because whether
  the pod can reach the instance metadata endpoint is not read. Only a `hostNetwork` pod's
  edge is unconditional.
- **The cross-cloud view** gains `node_links` and `node_link_counts`: every node, with the
  instance it is or the reason none is joined.
- **Changed output:** a cluster's stored graph now holds its nodes, the pods the internet
  reaches and the `hostNetwork` pods outside the system namespaces. Its inventory gains
  `node_identity`. Its results gain the `K8S-NI-01` rows.
- **Not yet joined:** an AWS instance the AWS scan did not draw (it draws an instance's
  profile only when the instance is internet-exposed), and an Azure scale set instance
  (the Azure inventory reads virtual machines only). Both are listed with the reason.

### Added — Alibaba Cloud, first slice

- **An Alibaba Cloud account can be connected and scanned** (International site). The scan
  reads the account's RAM users, their console logon profiles, MFA devices and AccessKey
  pairs. Each read needs one RAM action, the one Alibaba's API reference names for it:
  `ram:ListUsers`, `ram:GetLoginProfile`, `ram:GetUserMFAInfo`, `ram:ListAccessKeys`.
- **Two checks:** `ALI-IAM-01` (HIGH), a RAM user who can sign in to the console has no MFA
  device bound, and `ALI-IAM-02` (MEDIUM), an active AccessKey pair is older than 90 days.
  A read that is refused, throttled or fails is reported as NOT EVALUATED with the action
  it needed. One user's failed read is that user's warning. No CIS number is cited.
- **How the hub signs in.** It assumes a scanner role you create, with an ExternalId, and
  checks which account the role acts in before reading anything. The ExternalId is kept in
  the secret store, never in the connection. Today the hub signs that call with an
  AccessKey pair of its own RAM user, a long-lived secret, so the connection is rated
  DEGRADED. The keyless methods (`oidc_role`, `ecs_role`) can be stored and are refused
  when a scan starts, with the reason.
- **Refused:** the China site, any mainland China region, a Resource Directory or folder
  (only one account is scanned), and `ResourceDirectoryAccountAccessRole`.
- **Not yet:** a console form, roles and policies, regional resources, the access graph and
  attack paths, and Alibaba's own security services. `deploy/alibaba/README.md` is the
  onboarding guide.
- **New dependencies:** `alibabacloud_ram20150501==1.5.0`, `alibabacloud_sts20150401==1.2.0`
  and `alibabacloud_tea_openapi==0.4.8`, imported only by `providers/ali_client.py`.
  NETWORK.md lists the two hosts called: `sts.<region>.aliyuncs.com` and `ram.aliyuncs.com`.

### Changed — settings are named `MONITORCLOUD_*`; the `OVERWATCH_*` names are still read

The rename to MonitorCloud left the product's own settings under the old name. They are now
named `MONITORCLOUD_<NAME>`, and an install that sets `OVERWATCH_<NAME>` keeps working.

- **The rule** (`engine/cnapp_envname.py`): the `MONITORCLOUD_` name is read first; if it is
  unset or empty, the `OVERWATCH_` name is read. When the new name is set, the old one is not
  consulted.
- **Settings covered:** `BOOTSTRAP_USER`, `BOOTSTRAP_PASSWORD`, `EVIDENCE_SIGNING_KEY`,
  `MCP_ACK_CLIENT_EGRESS`, `MCP_SERVE_IDENTIFIERS`, `MCP_REPORT`, `MCP_AUDIT`,
  `AMI_NAME_PATTERN`, and for the local stack `LOCAL_DEV`, `URL`, `SEED_USER`, `SEED_PASSWORD`.
  `AIRGAP` is documented under the new name; nothing reads it.
- **Messages and documents** name the new setting. The AMI-04 "NOT EVALUATED" row and its
  fix guidance now say `MONITORCLOUD_AMI_NAME_PATTERN`.
- **Not changed:** every `CNAPP_*` setting; the pipeline variable names in the CI templates
  (`OVERWATCH_INGEST_TOKEN`, `OVERWATCH_SECRET_SALT` and the others), which are names a
  customer chooses in their own pipeline; `OVERWATCH_RECORD_CHECKS`, a developer switch for
  the test suite; the Postgres user, the image's user and the `overwatch-vulndb.json` file
  name, which an existing volume depends on.
- `docs/CIS_COMPUTE_BENCHMARK.md` still shows `OVERWATCH_AMI_NAME_PATTERN`. It is a generated
  file with no generator in the repository, so it was not edited; the name it shows still works.

### Fixed — a Google Cloud or Oracle Cloud "not stated" row is NOT EVALUATED (review K-5)

A Google Cloud check answers WARN when the record does not state the fact it judges,
for example "softDeletePolicy not stated". These rows carried no NOT EVALUATED marker,
so the scorecard read them as verdicts: every control the check maps to was counted as
failed, and the check was counted as evaluated.

- **The marker.** Every Google Cloud WARN row now begins `NOT EVALUATED — `, followed by
  the text it had before. This is the marker Azure's "Resource Graph did not report"
  rows carry, and the one every reader looks for (`store.aws_state.is_not_evaluated`).
  It is added in one place, where the row is made (`gcp_checks._result`, through
  `cnapp_finding.not_established`), so a new check cannot leave it out.
- **Oracle Cloud** had the same gap ("not established: ...") and takes the same line in
  `oracle_checks._result`.
- **No verdict moved.** A row that was WARN is still WARN, and a row that was FAIL is
  still FAIL with its severity. A bucket that states soft delete off still fails its
  controls, also beside a bucket that states nothing.

What changes for a user:

- **Compliance.** A control that only "not stated" rows name moves from failed to not
  evaluated. A control that a real FAIL names stays failed.
- **Posture coverage.** A check whose rows are all "not stated" is no longer counted as
  evaluated, so `checks_evaluated` falls, `checks_not_evaluated` rises, and a grade can
  become provisional or withheld. A check that judged one record and found another
  silent is still evaluated.
- **Open findings.** A check with a "not stated" row is not counted as covered, so the
  scan does not resolve that check's open findings. This is the rule Azure and AWS rows
  already follow.
- **Message text.** The WARN messages gain the prefix, so their finding fingerprints
  change once.
- AWS, Azure and Kubernetes output is unchanged.

### Changed — the vulnerability feed is read from disk, not held in memory

A hub that persists its live-fetched vulnerability feed (`CNAPP_VULNDB_OUT`) used to
parse the whole JSON file at every start, in the hub and in each worker. Measured on a
1.54 GB feed (434,489 advisories): about 5.8 GiB of memory per process and about a
minute before the hub answered.

- **An index beside the feed** (`engine/cnapp_vulnstore.py`). The hub builds
  `<feed>.index.sqlite` from the JSON on the first start and after each refresh. The
  advisories and the NVD map stay on disk and are read per query. EPSS, KEV, exploits
  and CWE names are small and stay in memory. Measured on the same feed: 83 MB after a
  start that takes 0.3 seconds, and about 400 MB after a scan asks for the largest
  package (the Debian kernel, 15,202 advisories). The first start builds the index in
  about 56 seconds, with a peak of about 310 MB.
- **The JSON file is still the file of record.** An existing feed needs no migration.
  Deleting the index only makes the next start build it again. The index is about
  700 MB for that feed; a `.lock` file sits beside it so that the hub and a worker
  that start together build it once.
- **Never an empty feed for an unreadable index.** The index is written under a
  temporary name and renamed when it is complete. An index that is missing, cut short,
  unfinished, of another version or built from another feed file is not used: the hub
  builds it again, or parses the JSON whole as before. A read error after the index is
  open is an error, never "no advisory".
- **Results are the same.** Package matches, the CVE lookup of imported findings, the
  CVE detail page and the persisted bytes of a refreshed feed are compared with the
  whole-file path in `tests/test_vulnstore.py`.
- **`GET /org/vulndb/status` carries `store`**: `{"mode": "indexed" | "memory", "detail"}`.
  `memory` says why the index is not used.
- **Not changed:** a hub that verifies its feed against a pinned key, or signs it
  (`CNAPP_VULNDB_SIGN_KEY`), still holds the feed in memory, because the signature
  covers the JSON and not the index. So does a hub whose feed volume is read-only.
- A refresh of one feed (for example KEV) now writes the feed and builds the index
  again: 76 to 118 seconds on that feed, at under 450 MB.

### Fixed — four findings the 2026-11-22 review left open (A-4, I-6, A-8, C-18)

- **A-4, hidden scopes in configuration.** A member restricted to visibility groups
  could read the id of a hidden Azure subscription, Google Cloud project, Kubernetes
  cluster or Oracle tenancy from a connector rule or an application's resource ids,
  because the scrub looked only for 12-digit AWS account ids. The scrub now reads the
  workspace's scopes from the scope store and withholds any string that names a hidden
  one, by its scope uid or its native id, in any letter case. An id that is only part of
  a visible scope's longer id is not withheld. If the scope store cannot be read, the
  scrub withholds every string.
- **I-6, request bodies are capped before authentication.** FastAPI reads and parses a
  JSON body before it checks the caller's role, so an unauthenticated caller could make
  the hub buffer and parse a body of any size. A new ASGI middleware
  (`hub/cnapp_body_limit.py`) refuses a body over its route's limit with HTTP 413. A
  request that declares the size is refused before one byte is read. A chunked body is
  counted as it arrives and cut at the limit. The default is 1 MiB. Twenty document and
  feed routes have a larger limit, each taken from a bound the code already holds: 64 MiB
  for SARIF, SBOM and feed batches (what `overwatchctl` will read and post), 20 MiB for a
  DAST or outward-view import, 4 MiB for a build attestation, 2 MiB for an SCM webhook.
  Responses are not counted, so downloads and exports are unchanged.
  **What changes for an operator:** a client that posts more than 1 MiB to a route that is
  not a document or feed route now gets 413.
- **A-8, connector names are unique per workspace (schema v59).** A connector's name was
  unique across the hub, so "connector name already in use" told one tenant that another
  tenant used that name. `connectors` gains `workspace_id`, the hub-wide index
  `ix_conn_name` is dropped, and `ix_conn_ws_name` makes the name unique inside the
  workspace. The upgrade runs on open, on SQLite and on Postgres, and can be repeated. A
  connector bound to no workspace counts as the default workspace's. Renaming a
  connector to a name its own workspace already uses is now a 400; it was an unhandled
  error, and it fired on another tenant's name too.
- **C-18, a data store of unknown encryption is no longer shown "Unencrypted".** The hub
  sent `encrypted: false` both for a store that says it is not encrypted and for a store
  whose record does not say. `engine/aws_dspm.compute_inventory` now serves three states:
  `true`, `false`, or `null` with `encrypted_reason`. The inventory and the organization
  roll-up count the `null` stores in a new `encryption_unknown` figure. They were never
  in `unencrypted` and still are not. The console's data inventory shows such a store as
  "Encryption not established" with the reason: on its card, in its drawer, in a tile, in
  the state bar and behind a filter. A zero in the "Unencrypted" tile is green only when
  every store's encryption is established. An answer from an older hub that leaves the
  field out is read as not established, not as encrypted.
  **What changes for an API client:** `encrypted` can be `null`. Read `null` as unknown.

### Changed — plain English in the product and its documents

The text a person reads is now written in short, plain sentences with no idioms,
so that a reader with limited English can follow it. Facts, numbers, commands,
names and IDs are unchanged, and every statement that something was not read or
not evaluated is as strong as before. Each piece was reworded and then compared
with the original by a second reader.

- **Console:** on-screen text in 110 source files. Some labels changed, for example
  "Blast path" is now "Path graph" and "Sever this path" is now "Cut this path".
- **AWS check write-ups:** the risk, impact, steps and one-line remediation of the
  606 AWS checks. The short titles in SARIF and Security Hub (ASFF) exports come
  from the risk text, so they changed too.
- **Hub and other clouds:** the write-ups of the Azure, Google Cloud and Kubernetes
  checks; API error details; notes and coverage explanations in hub responses;
  command-line messages.
- **AWS scan messages:** the per-resource finding messages of the AWS scanner. The
  "NOT EVALUATED" and "UNDETERMINED" markers, the ` | <resource>` ending, counts and
  ages keep their form, because code reads them.
- **Documents:** `README.md`, `NETWORK.md`, `docs/DECISIONS.md`, `docs/claude/*`, the
  operator documents and the deploy, CI and marketplace guides. History documents
  (this changelog's earlier entries, `docs/reviews/*`, finished plans) are unchanged.

What changes for a user:

- **Finding fingerprints, scheme v3.** A finding's fingerprint hashes its message, so
  the new wording would have made every open finding look changed. The first scan of
  each account after the upgrade takes the new text as its starting point instead of
  comparing. A change in severity or status is still reported on that scan. A change
  that shows only in the message text (a port or principal that changed while severity
  and status stayed the same) is not reported on that one scan; it is reported again
  from the next scan.
- **Export ids.** In SARIF and Security Hub, findings that share a check and a
  resource carry a digest of the message in their id, so those ids change once.
- **Stored text.** Text the hub stored before the change keeps its old wording, for
  example the name of a connector rule created earlier or the error of a failed job.
- **API errors.** Some error details are worded differently. A client that matches
  on the text of an error, rather than on its status code, may need to change.

### Changed — a Data finding shows each store, and says only what was read

- **Each store, with its own facts.** A Data finding (DSPM-GAP, the DATA checks) shows a card per
  store from the account's data inventory: a one-line headline, exposure, encryption, read
  access, the data it holds, and why it is a crown jewel, in the Data Security screen's own
  words. A store the inventory does not hold says so. Ten cards at most; the rest are counted.
- **DSPM-GAP says what was read.** It called a store "internet-reachable" and asked to fix
  "the exposed stores first" when no store was exposed; the text now follows the exposure.
  Its first step names the Data Security screen, not an API path.
- **A command box only for a command.** Remediation advice was drawn as "One-line CLI" and
  cut off. A text that is not a command is shown as "How to fix".

### Added — test a fix on every cloud, one proof card per path, Google users, the vulnerability index on Windows

- **Test a fix on every cloud.** `POST /scopes/{scope_uid}/paths/whatif` reruns each cloud's
  own path search on a copy of the stored graph (`engine/cnapp_whatif_scopes.py`). On each
  cloud's golden estate it reproduces the stored paths exactly. A Kubernetes path starts at
  a pod holding a token, and the "can it still be reached" walk starts there.
- **One proof card per path.** A non-AWS path's proof lists, in each hop, why it is
  conditional, read back from the hop's own facts. The separate reasons card is gone.
- **Wider proof coverage.**
  - Kubernetes: pod exposure, pods running as a service account, image vulnerabilities.
  - Azure: public blob containers, load balancer and gateway fronts, and Entra directory
    hops (roles, Graph permissions, owners, group membership).
  - Google Cloud: federated, workforce and user identities.
  - Oracle: group membership.
  - Three more commands, each checked against the vendor's reference: `az network lb
    show`, `az network application-gateway show`, `oci iam group list-users`.
- **Proofs in sample mode.** The sample generator saves each sample account's and scope's
  proof, computed by the real hub.
- **Google users.** Every `user:` member that holds a role is drawn as a `GcpUser` with its
  role edges. No ranked path or finding changes. A group named in an ingress rule is now
  checked for the user (`members.hasMember`), under the Workspace opt-in, on its own scope.
- **The vulnerability index on Windows.** Windows refuses to rename over an index a reader
  holds open; the new index is then published beside it (`<index>.g<n>`), and the reader
  opens whichever one vouches for the bundle. The build lock uses `msvcrt` on Windows. POSIX
  behaviour is unchanged.
- **A guard on dead references.** `tests/test_doc_references.py` fails when a document names
  a file, module or name that does not exist. Two dead references are fixed.

### Changed — the documents describe what the product does today

- The README no longer says MonitorCloud scans AWS only. It names the clouds it scans, and what their attack paths
  now share.
- `docs/claude/hub-and-console.md` names the console files behind the Work Queue, the coverage gate, Test a fix,
  the on-path marks, the Remediation wording, and the Kubernetes and Oracle onboarding forms.
- `docs/claude/multicloud-gcp.md` describes `engine/gcp_dns.py`. `docs/claude/tests.md` gives the current test count.

### Added — why every conditional hop is conditional, per-hop proof for every cloud, perimeter bridges, regional Dialogflow agents

- **Why a hop is conditional, stored.** Every conditional Google Cloud, Azure and Oracle
  edge now records why (`why_conditioned`): an IAM or Azure ABAC condition on the grant,
  a role that reaches administrator only by editing a role or an organization policy, a
  Cloud SQL read that also needs a database login, a workload identity binding narrowed
  to an attribute or subject, a deny with a condition, or an Oracle policy `where`
  clause. The console words them, and Kubernetes' own `why`.
- **Per-hop proof for Azure, Google Cloud, Oracle and Kubernetes.** The proof of a path
  (what was read for each hop, how firmly, and read-only commands to read it again) now
  covers every cloud, through a rule table per cloud
  (`engine/cnapp_pathproof_clouds.py`). Every command was checked against the vendor's
  command reference. A hop with no rule shows its facts and is not counted as firm. New
  route: `GET /scopes/{scope_uid}/paths/proof`.
- **Reasons on the full-screen path.** The canvas marks a conditional hop, and the
  step-by-step story lists its reasons.
- **Perimeter bridges.** An enforced perimeter bridge that holds the identity's home
  project and the store's project makes the read unconditioned. Otherwise the reason is
  stated: the home project is in no perimeter (Google: a project must belong to one
  before a bridge can connect it), or no bridge connects the two. A bridge is no longer
  counted as a perimeter around a project.
- **Regional Dialogflow agents.** An agent in any region Google's Dialogflow region page
  lists is read from `<region>-dialogflow.googleapis.com` (15 hosts, in NETWORK.md).
- **Consent-based redaction.** GCP-AI-25 says whether the agent's consent-based redaction
  is on.
- **The stale-text guard reads the documents too:** docs/claude, every deploy README,
  CLAUDE.md and NETWORK.md. Four stale lines are fixed (Oracle routes, Google deny
  policies, ingress rules).

### Fixed — the console findings the 2026-11-22 review left open (C-7, C-8, C-9, C-12, C-15, C-22)

Each was checked against the current tree first. The follow-up review had already fixed
parts of C-7 and C-15 (SC-1, SC-2, FD-1); what is listed here still reproduced. The
statuses are in `docs/reviews/2026-11-22-adversarial-review.md`, section 5. Console only:
no hub route changed.

- **On an attack path, per resource (C-15).** A resource card on External Exposure and AI
  Security was marked from the check id of its findings, with the account dropped, so in
  the organization view another account's path marked it, and inside one account a check
  that fired on ten resources marked all ten. A resource is now on a path only when a
  finding on it drives a path of its own account and the resource is one of that path's
  nodes (`lib/onpath.ts`). A finding that drives a path the resource is not part of is said
  as that. Top Risks' path scores, the Pen Test Planner's on-path counts and the shared
  dashboard's markers were keyed by check id alone and are keyed by account too. In the
  organization view the shared dashboard marked no row at all; it does now.
- **Top Risks and the shared dashboard (C-8).** Both read the summary's ten paths as the
  whole list. They read every ranked path the hub serves; where only a capped list exists
  the screen says "top 10 of 47". Top Risks turned a failed path or CVE read into an empty
  list; it now shows the failure with its reason and says that rows are ranked without
  those scores.
- **Toxic Risks (C-7).** Tiles over a list the hub cut, or over an organization with
  unscanned accounts, read as plain counts; each now says "at least". An empty list after a
  failed cross-account read said "no resource in this scope"; it names the failed read. The
  organization list now includes the other clouds' ranked paths, as Attack Paths does.
- **Remediation (C-12).** "10 choke points" over a capped list is "top 10 of 47 choke
  points", with the hub's own total. With no completed scan the screen says so in place of
  "No choke points" and "Nothing to remediate". Accounts with no scan are named. In the
  organization view "Full remediation" opened the first account's finding with that check
  id; it opens the row's own.
- **Registries (C-9).** A connector with no stored scan showed green "0 Critical" and
  "0 High" tiles. With no stored scan the tiles read "not scanned". A zero is green only
  when every registry was scanned and every image read; otherwise it is a plain number
  beside what the counts leave out.
- **Graph Explorer, Overview, Cloud Accounts (C-22).** A saved question that failed was
  kept as an empty result under its chip, and an empty result drew the whole graph. A failed
  question now shows its reason, no chip and no filter, and a question that matched nothing
  draws nothing and says so. The account Overview hid its external-vulnerability card when
  the read failed; it shows the failure. A scope switch dropped `?tab=`, so Cloud Accounts
  returned to the AWS tab; the tab and the list or tree view are kept, and open panels are
  still closed.

### Changed — the console loads each screen when it is opened

The console built to one 1,809 kB script (483 kB gzip) for all of its routes, so opening
the Overview downloaded every screen. Each screen is now its own file.

- **What loads first.** The shell (sign-in gate, sidebar, top bar), the sign-in screen, the
  Overview and the not-found screen: 616 kB (192 kB gzip) in six files, of which the entry
  script is 471 kB (141 kB gzip). The other 60 screens are fetched when first opened; the
  largest is 58 kB. `frontend/src/App.tsx` declares each with `lazyRoute`
  (`lib/lazyRoute.ts`).
- **While a screen loads** the console's own loader is shown inside the shell, with the
  screen's name.
- **A screen that cannot be loaded** shows "The Findings screen could not be loaded." with
  the reason, a **Try again** button (a new request) and a **Reload the console** button.
  It used to be impossible; without this it would be a blank area under a working sidebar,
  which reads as an empty result. A screen that throws while drawing is shown the same way,
  as "stopped with an error", and is not called a load failure
  (`components/ScreenBoundary.tsx`, `lib/chunkLoad.ts`).
- **Hub: a missing file under `/assets` is a 404.** The static mount answered every missing
  path with `index.html` and a 200, which is right for a client-side route and wrong for a
  script. A tab opened before a redeploy asks for chunk names that no longer exist; it now
  gets a 404 (`cnapp_api._SPAStatics`). Client-side routes still get `index.html`.

### Added — the in-cluster runner, run in a real cluster

The in-cluster runner (P2.4) had been proven only against a fake API server and a temporary
host tree. It has now run in a real cluster: k3s v1.31.4+k3s1, one node, on 2026-11-29.

- **The smoke run** (`deploy/cluster-runner/smoke.sh`). It starts k3s in one container
  (pinned by digest) with API-server audit logging, and a hub from the same checkout. It
  connects the cluster with `deploy/kubernetes/overwatch-reader.yaml`, builds the runner
  image, and installs `deploy/helm/overwatch-cluster-runner` unchanged. It exits non-zero
  unless all of this holds:
  - with a wrong token, and with the hub stopped, the Job fails with exit code 2, says why,
    and the hub holds no cluster report;
  - with the right token the Job completes under Pod Security `restricted` with the
    chart's NetworkPolicy in place, and the hub serves the cluster report, the node report
    and a running image's CycloneDX SBOM;
  - a hub scan of the cluster carries the runner's checks, and the checks nothing could be
    read for are NOT EVALUATED, never a pass;
  - the audit log shows the runner made exactly the five reads its ClusterRole grants, all
    allowed, none a write, and the node scan's service account made none;
  - the ClusterRole the API server holds carries only `get` and `list`, on exactly those
    five reads, and the API server answers `no` when asked whether the runner's service
    account may create or delete pods, update nodes, or create or get secrets.
- **The workflow** (`.github/workflows/cluster-runner-smoke.yml`) runs the script on
  `ubuntu-latest` when the runner, its chart, its image or the hub's side of the push
  changes. It has not run on GitHub yet.
- **A hub for the smoke run** (`deploy/cluster-runner/smoke_hub.py`). The hub issues no token
  (D26), so the launcher maps three random tokens to the `admin`, `ingest` and `auditor`
  roles, as an operator's identity proxy would. It refuses to start unless `MC_SMOKE_HUB=1`.

What the real run found, and what changed:

- **A node scan that could not deliver waited a whole interval.** With the hub down when
  the DaemonSet's pod started, the next attempt was a day later, and the pod stayed
  Running. It now tries again after five minutes, then ten, doubling up to the interval. A
  run that delivered an incomplete report is not retried early.
- **`GET /scopes/{uid}/k8s-runner` showed a node that read nothing as `reported`.** Each
  node row now also carries `complete` and `unread`, the parts the node scan could not read
  with the reason for each. The scan's own checks already said NOT EVALUATED.
- **"no os-release was readable" for a file that was read.** A k3s node's `os-release`
  holds no `ID`. The reason now says the file names no distribution.
- **k3s and the content store.** k3s keeps containerd under a `0700 root` directory, so a
  non-root node scan that mounts `/var/lib` is denied. The chart's README now gives the
  values that work: mount the content store on its own.

What it does not do:

- It did not run on kubeadm, EKS, AKS, GKE or OpenShift, on another Kubernetes version, on
  CRI-O or Docker, or on more than one node. The chart's default `nodeScan` paths were not
  used.
- Node packages and node CIS produced no verdict in k3s. The node's `os-release` names no
  distribution, and the kubelet's files were outside the mounts the run used (`/etc`, `/lib`
  and the content store). No AI inference server was running. The hub held no
  vulnerability bundle, so no CVE was matched.
- The run shows the NetworkPolicy lets the runner reach the hub and the API server. It does
  not test that the policy blocks anything else.
- A node scan that cannot deliver still shows as a Running pod. Its log says why, and the
  hub reports the node as not reported.

### Fixed — Kubernetes RBAC checks no longer trust a `system:` name or the bootstrap label (review 2026-11-22, K-1 and K-4)

- **What was wrong.** A subject named `system:<anything>` was taken for a Kubernetes
  component, so `system:backdoor` holding cluster-admin passed K8S-RBAC-02. A binding
  carrying the label `kubernetes.io/bootstrapping: rbac-defaults` was taken for Kubernetes'
  own, so a subject added to a built-in binding passed K8S-RBAC-01, the K8S-RBAC grant
  checks and K8S-KIEM-01, and drew no path on the identity graph.
- **The table.** `engine/k8s_rbac_defaults.json` holds every (binding, role, subject)
  Kubernetes itself ships: 65 rows. It is built from Kubernetes' bootstrap policy test data
  (`plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata/` in kubernetes/kubernetes),
  the three binding files at the `.0` release tag of each minor from 1.26 to 1.37. The
  files are kept as fetched under `tests/k8s_bootstrap_rbac/`. The table records each
  file's sha256 and the releases that ship each row. It is the union over those releases.
- **The rule now.** A grant is Kubernetes' own only when the binding's kind, namespace and
  name, its role, and the subject's kind, namespace and name equal one row
  (`engine/k8s_rbac_defaults.py`). Neither the label nor the name is read. Any other
  subject on a built-in binding, a built-in binding's name reused for another role, and a
  `system:` name the table does not hold are judged like any other grant. The same rule
  decides K8S-RBAC-01 and K8S-RBAC-02 over manifests and Terraform.
- **What changes for a user.** A cluster can show new FAIL rows and new attack paths on
  its next scan, and its posture score can fall:
  - a user, group or service account added to a built-in binding;
  - an operator-made binding to a `system:` user or group, `system:masters` included;
  - a binding a release newer than 1.37 ships, or one behind a feature gate that is off
    by default;
  - a managed service's or a distribution's own component bindings to `system:` names
    (they are not Kubernetes', so the table does not hold them).
  The service accounts of the system namespaces are still left out (K-3, unchanged).
- **Not changed.** The EKS checks inside the AWS scanner (`KSPM-03` still skips a
  `system:` name) and the unused-binding check. A built-in role's rules are not compared
  with what Kubernetes ships.
- **Tests.** `tests/test_k8s_rbac_defaults.py` rebuilds the table from the vendored files,
  holds each file to its sha256, and runs every covered release's real bindings through
  the checks with no finding. `tests/_k8s_bootstrap_rbac_refresh.py` re-fetches the files
  on a connected developer host (NETWORK.md lists the host).

### Added — outside identities through VPC Service Controls ingress, Dialogflow parameter redaction, why a hop is conditional, a guard on stale text

- **Outside identities and a perimeter.** An identity whose home project is outside the
  perimeter around a store is decided by the perimeter's ingress rules for THAT identity:
  ANY_IDENTITY, ANY_SERVICE_ACCOUNT for a service account, ANY_USER_ACCOUNT for a user, or
  the member named in `identities`. A rule that admits it from any origin to the service
  makes the read unconditioned. A rule that admits it only from an access level, to some
  methods, or through a group (whose members are not read) leaves it conditioned. With no
  rule, it stays conditioned and says a perimeter bridge is not read. It is never dropped.
- **Dialogflow CX parameter redaction (GCP-AI-25).** For a global agent that logs
  conversations, the scan lists its intents (`INTENT_VIEW_PARTIAL`, so training phrases are
  not read), entity types, flows and pages, and keeps only names and redact flags. The
  check says how many intent and form parameters are redacted, by the parameter or by its
  entity type, and names the ones that are not. The verdict still rests on the security
  settings. A new grant: `roles/dialogflow.reader` (`enable_dialogflow_read`), and the host
  `dialogflow.googleapis.com`. An agent outside `global` is served from a regional host
  the scan does not reach, and the check says so.
- **Why a hop is conditional (console).** On Attack Paths, the panel of a non-AWS path
  lists each conditional hop with the reasons the scan stored on its edge: an eligible role
  and what activating it takes, a deny layer that was not read, the perimeter and its
  ingress verdict, an Oracle route, a GKE workload to compromise first, a scopes ceiling.
  A conditional hop with no stored reason says so.
- **Stale text guard.** `tests/test_stale_claims.py` fails when a docstring, a comment or a
  check's text says a declared read is "not read", and lists every remaining "not ... yet"
  claim with why it is still true. The stale texts it found are fixed: AZ-AI-14's risk
  text, the Azure owner comment, the Oracle route docstring, and the organization-policy
  docstring.

### Added — deny on every Azure capability, role-precise Google deny, more Azure data roles, Oracle routes, VPC Service Controls ingress, Azure group members below the root

- **Azure deny assignments on every edge.** A deny now drops or conditions a capability
  edge too (listKeys, run command, a federated-credential write, every data-plane read),
  when it covers the resource and every action that grants the capability; data actions
  are matched for data capabilities. A deny that covers only some of the actions leaves the
  edge.
- **Google Cloud deny, precise to the role.** A deny need cover only the permissions the
  granting roles really hold: a custom role's includedPermissions, or a predefined role's
  from `engine/gcp_role_permissions.py`, generated by `tests/_gcp_role_permissions_refresh.py`
  from Google's IAM roles reference. The basic roles are not listed there, so they keep the
  whole capability set: never looser.
- **More Azure data roles.** Azure Files, Queue and Table reads (`file_read`, `queue_read`,
  `table_read`), and every built-in role whose dataActions grant a blob read, derived from
  Microsoft's role definitions by matching the action.
- **Oracle routes.** ListRouteTables (`inspect route-tables`) and ListInternetGateways
  (`inspect internet-gateways`): an exposure is unconditioned when the subnet routes
  0.0.0.0/0 or ::/0 to an enabled internet gateway, not drawn when it routes none, and
  conditioned when the routes were not read or only a narrower range is routed. Two policy
  statements to add (deploy/oracle/README.md).
- **VPC Service Controls ingress rules.** A public store inside a perimeter is readable from
  the internet when an ingress rule admits ANY_IDENTITY from accessLevel "*" to its service
  and project; conditioned when one admits it only from an access level, to some methods or
  through roles; and not exposed (a PASS that says why) when none does.
- **Azure group members below the root scope.** A scan of a subscription reads the members
  of the groups that hold an Azure role there (GroupMember.Read.All, already granted), so
  those roles are followed to their members; nothing else of the directory is read there.
- **Docstrings** no longer say the deny layers are not read.

### Added — deny assignments and IAM deny policies, data-plane roles, PIM activation rules, eligible group roles, agent identities, the Azure guard on Microsoft Graph

- **Azure deny assignments** (Microsoft.Authorization denyAssignments, 2022-04-01, under
  Reader). A deny that names the principal or everyone, excludes it not, and denies
  role-assignment writes drops the escalation edge; a conditioned one conditions it. A deny
  aimed at a group whose members are not known, or deny assignments not read, never drop an
  edge, and a FAIL says when they were not read.
- **Google Cloud IAM deny policies** (iam v2: list, then get each, at every project and every
  folder and organization above it; `roles/iam.denyReviewer`, which Google grants on an
  organization only). A rule removes a capability only when it denies every permission that
  grants it, in the deny-policy form Google lists; a condition conditions; a set the
  principal may belong to, or anything unread, never drops an edge. New host:
  `iam.googleapis.com`.
- **Azure data-plane roles.** Storage Blob Data Reader, Contributor and Owner read a storage
  account's blobs, and Key Vault Secrets User, Officer and Administrator read an RBAC-mode
  vault's secrets (`blob_read`, `kv_secret_read`, matched on dataActions; the built-in GUIDs
  from Microsoft's role definitions). An ABAC condition conditions the edge. AZ-AI-14 and the
  store paths follow them.
- **PIM activation rules** (roleManagementPolicyAssignments, 2020-10-01): an eligible edge
  says what activating the role needs (approval, MFA, justification, a ticket, an
  authentication context), from Microsoft's rule ids.
- **Eligible group roles** reach the group's members, whose membership is read with the
  directory.
- **Fix**: an eligible assignment made an UNCONDITIONED capability edge (listKeys, run
  command); every edge an eligible role makes is now conditioned.
- **Agent Engine agent identities**: an agent that runs as its own identity is followed
  through the roles granted to `principal://EFFECTIVE_IDENTITY` and to its trust domain's
  `principalSet://.../*`. A grant to an attribute-based set keeps it not decided.
- **The Azure field guard reaches Microsoft Graph**: every directory read's rows resolve
  against Graph's own entities (navigation properties included), and the static sweep
  covers the Entra modules. Three recorded divergences, each with why.

### Added — PIM eligibility, Foundry agent deployments, agent checks, the Azure guard's full reach, DAST import and estate coverage in the console, the D4 REST guard

- **PIM-eligible roles (Azure and Entra).** Azure role eligibility is read per subscription
  (Microsoft.Authorization roleEligibilityScheduleInstances, 2020-10-01, which Reader covers),
  and Entra directory-role eligibility through Microsoft Graph under the app's existing
  RoleManagement.Read.Directory. An eligible role is drawn only as a CONDITIONED privilege
  edge, because it is held once activated and the activation rules are not read. The Owner
  and Global Administrator counts keep their verdicts on active holders and report eligible
  ones beside them, or why they are not known. A PASS on the paths says when eligibility was
  not read.
- **Foundry agent deployments.** Each agent application's deployments are read
  (.../agentDeployments, 2025-12-01): state, protocols (Agent, A2A, Responses) and agent
  versions, with `running` on the application. The ARM collector now reads a child of
  another read's items.
- **Agent checks.** GCP-AI-23 (an Agent Engine agent with no customer-managed key),
  GCP-AI-24 (a secret-named variable with a literal value in its deployment spec, names
  only) and GCP-AI-25 (a Dialogflow CX agent that logs conversations with no security
  settings). gcloud has no command group for either service, so each fix names the gcloud
  step that exists and the API field.
- **The Azure field guard reaches further.** It now checks the answers to every Resource
  Manager read, against the definition at that read's own api-version, and sweeps the string
  keys of the resource modules for branches the fixtures do not reach. It recorded one
  divergence: the security-contacts check's fallback for the older alertNotifications shape.
- **DAST import in the console.** The Attack Surface page imports a ZAP, Nuclei or Burp report
  for a scope.
- **Estate coverage on Attack Paths.** The cross-account paths say whether the estate search
  finished and when it was computed. An empty list from an unfinished search is said to be
  possibly incomplete, never shown as none.
- **D4 at the REST layer.** A test fails if a transport builds a URL that runs a model or an
  agent (Azure OpenAI, Vertex AI and Agent Engine, PAI-EAS, OCI Generative AI), each path from
  the vendor's own definition.
- **Not built**: a Kubernetes connect form (it already existed; the roadmap line was stale),
  and the cloud-side redeploys (no AWS, OCI or cluster credentials on the build host).

### Added — agents on Google Cloud and Azure, Burp import, a field guard for Azure

- **Google Cloud agents.** Vertex AI Agent Engine agents (`aiplatform.googleapis.com/ReasoningEngine`)
  and Dialogflow CX agents (`dialogflow.googleapis.com/Agent`) are read through Cloud Asset
  Inventory and are AI assets. An Agent Engine agent is followed through the service account its
  spec names, so GCP-AI-21/22 judge it. One that names no account runs as the Reasoning Engine
  Service Agent, and one with an agent identity runs as itself; both are NOT EVALUATED. No new
  grant: `roles/cloudasset.viewer` covers both.
- **Azure AI Foundry projects and agent applications.** Projects come from Resource Graph; each
  project's agent applications from one Resource Manager GET (`.../applications`, 2025-12-01,
  the first stable version). An application's Entra agent identities are followed through
  role assignments, so AZ-AI-13/14 judge what an agent can reach. An application that states
  no identity, or a project whose applications were not read, is NOT EVALUATED. Reader
  covers both reads. The reader now accepts a child resource type as a parent.
- **Burp Scanner XML import** beside ZAP and Nuclei (`{"burp_xml": "..."}`), from the DTD Burp
  writes into every export. Requests, responses, issue detail, location, IP and query strings
  are dropped as it is read; a document that declares an entity or points to an external DTD
  is refused.
- **A field guard for Azure** (`tests/test_azure_field_shapes.py`): every property the Azure
  checks read off a Resource Graph record resolves against the Resource Manager
  specifications (azure-rest-api-specs, pinned; `tests/azure_schemas/arm.json`). It found
  one fixture spelling the specification does not use (`resourceDetails.Id`; the documented
  field is `id`, now read first).
- **`provider_of`**: the cross-cloud stitcher's federated subjects are shared nodes.
- **Fix**: the Google Cloud golden froze the collection clock but not the wall clock its
  fixtures date ages from, so it changed every day ("-321 days old"). Both are now frozen to
  the same instant ("10 days old").
- **Not built**: the agents a Foundry application lists through `listAgents` (a POST action
  Reader does not carry), agents not published in an application (data plane only), and the
  field guard for the answers to Resource Manager reads.

### Added — internet-exposed pods, stored outputs for every cloud, remediation commands checked against the AWS CLI, SageMaker deployment, request counts (D39), Nuclei, a dashboard summary report

- **Internet-exposed pods start Kubernetes attack paths.** A LoadBalancer Service with a
  global IP, or an Ingress in front of a Service, exposes the pods the Service selects
  (D35's reads): `internet -EXPOSED_TO-> pod -> service account -> cluster-admin`. An
  address given only as a host name is a conditioned exposure (D34: names are not
  resolved). `engine/k8s_exposure.py`.
- **Golden outputs for Azure, Google Cloud, Kubernetes and Oracle**
  (`tests/test_cloud_golden_parity.py`, `tests/golden/clouds/`), the AWS harness for every
  other cloud. The Google Cloud fake estates used Python's per-process `hash()` for ids;
  they now use a stable hash, so a golden is the same in every process.
- **Remediation commands are checked against the AWS CLI** (`tests/test_remediation_cli.py`,
  with `awscli==1.45.51`, the release that requires the pinned botocore). 2,572 commands in
  remediation text and finding steps were checked; the real mistakes are fixed: CFN-03
  (`update-distribution` has no `--web-acl-id`; the web ACL is set in the distribution
  config), LSAIL-03 (quoted a wrong command), CGP-01 (the CLI service is
  `codeguruprofiler`), and MCP-06's steps (`--registry-id`).
- **Faster tests**: `pytest-xdist` runs the suite in parallel (`-n auto`), about 21
  minutes on an 8-core host against about an hour serially. No single test is slow on its
  own; the long serial time was the suite's size and the host's load.
- **MTTR and drift digests for every cloud**: a scope scan sends its drift digest through
  the opted-in connectors, and `GET /scopes/{uid}/mttr` and `/drift` answer for any cloud.
- **Every Azure AI resource is an asset**, with `managed_identity` saying whether it has
  one; one without an identity has no edge and is on no path.
- **Running-image coverage on a cluster's page**: per running image, whether its CVEs were
  read by the in-cluster runner, a registry scan, both or neither, so a path with no
  vulnerable image is never mistaken for one whose images were all read.
- **SageMaker deployed and not-deployed models** (two new reads, `sagemaker:ListEndpoints`
  and `sagemaker:DescribeEndpoint`, granted in both role templates; inventory only, no
  check row). A model is not deployed only when every endpoint was read.
- **Request counts from a runtime AI control (D39, schema v58)**: an optional `traffic`
  list of counts per target and window; "Requests checked" is filled from it and stays
  not recorded without it.
- **Nuclei JSON export import** beside ZAP, from Nuclei's own `ResultEvent` fields; no
  request, response or query string is kept.
- **Dashboard summary report** (`dashboard-summary`, organization-wide): coverage,
  compliance by framework, the seven-day trend per cloud, AI security and the running
  images with known vulnerabilities and their first fix. It can be scheduled.
- **Not built**: Azure AI Foundry agents and Google Cloud agents (their list APIs could not
  be verified from the vendors' documentation), Burp import (its documentation pages were
  not reachable), and a field guard for Azure Resource Manager (it needs the ARM schemas
  vendored first). Google Cloud already had its field guard (`tests/test_gcp_field_shapes.py`).

### Added — vulnerable images in Kubernetes attack paths, fix guidance, check-wiring guards for every cloud, coverage for registries and runtime AI

- **A pod's image CVEs reach its attack paths.** A cluster scan now draws, under each pod
  on its identity graph, the image the pod runs (joined by the digest its container status
  reports) and that image's most exploitable CVEs: `KubePod -RUNS_IMAGE-> KubeImage
  -HAS_VULN-> Vulnerability`. The shared correlator then scores a path whose foothold pod
  runs a known-exploited image as exploitable and marks it KEV, by the same rule it applies
  to cloud workloads. The CVEs come from the in-cluster runner's reads and from the hub's
  registry scans (passed with the scan request). An image neither covers adds nothing.
  New node kind `KubeImage`.
- **Fix guidance.** A registry image row keeps its worst CVEs (known exploited first) and,
  per vulnerable package, the fixed versions the advisories name: listed, not compared.
  The running-images panel shows the top fixes.
- **Check wiring for every cloud** (`tests/test_provider_check_wiring.py`). Every declared
  Azure, Google Cloud, Kubernetes and Oracle check is in a dispatch table or under a named
  emitter module, and every function in those modules is called by production code or
  listed as test-only with what production uses instead. Three functions nothing called
  were removed: `gcp_cdr.resolve_exact` (prepared for an Azure detection feed that does
  not exist), `gcp_checks_compute._instance_ssh_keys` (superseded by `_ssh_keys_verdict`,
  which GCP-VM-23 uses) and `gcp_graph.has_external_address`.
- **Coverage strip**: registries (how many hold a scan) and the runtime AI control (accounts
  reporting). The running-images panel now needs a registry to be shown by default.

### Added — no false clean from AgentCore, AWS-name and reachability guards, running images with known vulnerabilities

- **A failed AgentCore listing is no longer a clean one.** A list read that failed for a
  reason other than a refusal (throttling, a service error) used to count as empty, and
  when every list failed the scan said "No AgentCore resources in this region". It now
  says AgentCore was NOT EVALUATED in full; a refusal keeps its own message.
- **AWS names are checked against the service model** (`tests/test_aws_api_names.py`).
  Every AWS call in the engine (arguments, result keys read off the call, `_tokens` keys,
  paginator names) and every AWS response a test fakes must use botocore's own names. This
  is how MCP-06's code and its test agreed with each other and not with AWS. Not covered:
  the `aws ...` commands in remediation text, which the AWS CLI renames and extends beyond
  botocore.
- **Every check a scan can emit is reached by a scan.** A scanner method that emits
  findings must be reachable from `run` or from production code outside the class; one
  only a test calls fails the build. Run on the code before the MCP-06 fix, it names
  exactly `_emit_mcp_registry`.
- **Running images with known vulnerabilities** (`GET /org/running-vulnerable-images`): the
  registry images a pod in a scanned cluster runs that carry a known-exploited (KEV),
  critical or high CVE, or one with a public exploit, ranked known exploited first, then a
  pod on one of the cluster's stored attack paths. An image row now counts its KEV and
  exploitable CVEs. A panel on the Overview and on the Registries screen. It is a view
  over stored scans: it adds no finding and changes no score.

### Added — MCP-06 in real scans, a stored AI inventory, registry images joined to running pods, trends for every cloud

- **MCP-06 now runs.** The AgentCore registry check was written and tested but never
  called by a scan, and it used names botocore 1.43.51 does not have (`registrySummaries`,
  `registryIdentifier`, `registryRecordSummaries`; the model says `registries`,
  `registryId`, `registryRecords`). It is called from the AgentCore check, before its "no
  resources" return. It FAILs only DRAFT, PENDING_APPROVAL and REJECTED records. DEPRECATED
  and the CREATING, UPDATING and *_FAILED states are WARN: not an approval state, so the
  record does not say whether it was reviewed. A failed read is NOT EVALUATED. Both
  role templates grant `bedrock-agentcore:ListRegistries` and `ListRegistryRecords` (AWS
  Service Authorization Reference: access level List). The remediation's CLI flag is
  `--registry-id`.
- **A stored AI inventory** (`ai_inventory` in the AWS scan payload, from
  `engine/cnapp_ai_inventory.py`): each Bedrock agent's foundation model, status, guardrail,
  knowledge-base links and action groups; knowledge bases with their storage type; the
  AgentCore estate; gateway targets. It is built only from responses the scanner already
  received. A link the scan could not read is "not read" with the reason, never an empty
  list, and a family whose list did not answer in a region says so. The AI Security screen
  shows agents, the knowledge bases and tools connected to them, and the models they use.
  This is an intended AWS output change: the hub's serialized golden gains the key and
  nothing else.
- **Registry images joined to running pods.** A cluster scan stores the images its pods run
  (`cluster_inventory.running_images`, by the digest each container status reports), and
  a registry scan keeps a multi-platform image's index digest. A registry image is
  "running" (with its pods and clusters, red when it has critical CVEs) only on a digest
  match; otherwise it is "not seen" in the clusters read, or "unknown", with the reason.
- **Trends for every cloud.** Azure, Google Cloud, Kubernetes and Oracle scope scans now
  feed the lifecycle store, so the Trends panel shows new, resolved and open findings for
  every cloud. A finding resolves only when its own check ran; a check the scan could not
  evaluate resolves nothing. A scope nested in a scanned scope is not added to the totals.

### Added — the AI security dashboard: AI assets on every cloud, AI findings, runtime roll-ups

- **The AI Security screen covers every AI check on every cloud.** It missed AGY, TPOIS,
  AMEM, AGC, MCP, VEC, AILOG, SHAI, AITHR, AIDR, PENT and TFLOW on AWS, and every Azure
  (AZ-AI), Google Cloud (GCP-AI) and Kubernetes (K8S-SHAI) AI check, and its org view read
  AWS findings only. One list of AI check prefixes is kept in the hub and the console, and a
  test keeps them identical.
- **AI assets by cloud and role** (`GET /org/ai/posture`): the AI nodes of every stored scan
  (Bedrock agents, AgentCore, SageMaker, Azure OpenAI and AI Foundry accounts, Azure ML,
  Azure AI Search, Vertex AI endpoints and Workbench) and the inference servers in-cluster
  runners report. A scanned cloud with none shows 0; a cluster with no runner report is
  unread. Each cloud says what a scan checks but does not store as an asset, for example an
  agent's foundation model, knowledge bases and tools.
- **AI findings**: by severity and cloud, the checks with the most failing resources, and
  the resources with the most AI findings.
- **Runtime roll-ups on AI Detections** (`GET /org/ai/runtime?days=7|30|60`): top rules,
  targets and principals by detections, detections by severity, and a daily trend. A target
  is named with its account, so one name in two accounts is two rows. The number of requests
  checked is shown as not recorded: the runtime control reports detections only.
- **An "AI security" panel** on the arrangeable Overview.
- Not built: red teaming. MonitorCloud never probes a model (D20, roadmap decision #16).

### Added — registries managed in the console, wildcard patterns, stored and scheduled registry scans

- **Add, edit, turn off and remove a registry in the console** (schema v57). A registry
  added there is checked by the same rules as one declared in `CNAPP_REGISTRIES`, in full,
  before its password or token is stored. The hub keeps only a reference to the credential
  and never shows it again. Registries declared in `CNAPP_REGISTRIES` are listed as "hub
  config" and can be changed only there.
- **Description and labels** on a registry, and a label filter on the list.
- **JFrog Cloud**: enter the instance name and the hub builds the Docker host the way
  JFrog documents it (`<instance>.jfrog.io`, or `<instance>-<repo-key>.jfrog.io` for the
  subdomain method). A full hostname typed as the instance name is refused.
- **Wildcard patterns** beside regular expressions: `{"wildcard": "*:latest"}`, where `*` is
  any run of characters except `:`. A wildcard passes the same backtracking checks.
- **Test against a name**: say which include and exclude patterns keep or drop one
  `repository:tag`, and why. It reads nothing.
- **The last scan is stored** and survives a restart. Its status is "completed" only when
  nothing fell short; otherwise "incomplete" or "failed", with the parts that could not be
  read.
- **Scheduled registry scans** (`scan_interval_hours`, 0 to 168). The worker scans one due
  registry per tick. A registry declared before this change is never scanned on its own.
- **Images tab**: the images of every registry's latest scan in one list.

### Added — an Overview that says what it covers, compliance across every cloud, trends, runtime, Semgrep, DAST and code secrets

- **Every panel says why it is empty.** A panel shows one of: not connected (and how to
  connect), connected but not reached yet, looked at and nothing found, could not load
  (with the hub's words), or the hub's own reason. The Overview opens with a strip of what
  it covers: each cloud, code scanners, imports, connected repositories, DAST imports,
  runtime detections and in-cluster runners.
- **Compliance by framework, every cloud.** One row per framework with its edition (for
  example CIS Microsoft Azure Foundations Benchmark 6.0.0), failed, passed and not
  evaluated controls across every scanned scope, and the worst scopes by failure rate with
  their counts beside it, not by size.
- **Trends** over 7 or 30 days: new, resolved and open findings and the posture change per
  AWS account. Clouds whose scans do not feed the lifecycle store yet say so.
- **Runtime detections** grouped by source, workload and namespace, with the pods a
  proposed (audit) policy covers. MonitorCloud blocks nothing.
- **Arrange the Overview.** Show, hide and order its panels; saved per user and workspace
  (schema v55). Panels with no connected source start hidden.
- **Semgrep connector.** Pull Semgrep Code findings from the Semgrep AppSec Platform API
  (`semgrep.dev` only). KICS SARIF is now filed as IaC.
- **Secrets in connected code and imported DAST (decision D38).** Connected repositories'
  files are read for secrets: a preview only, never the secret, never tried against its
  service. A ZAP Traditional JSON report can be imported per scope (schema v56); query
  strings, parameters, attack strings and evidence are dropped as it is read. MonitorCloud
  still never tests an application itself (D20).

### Added — a cluster's detail page, workload hygiene checks, connection history

- **A page per cluster.** Open a cluster from the Clusters screen: Overview, Findings,
  Attack Paths, Workloads, Namespaces, Compliance, Runtime and History. Every figure comes
  from one stored scan and says when it was taken; a stale cluster's page says "these
  figures are as of <date>" instead of showing old numbers as current.
- **Seven workload hygiene checks** (`K8S-WL-01` to `-07`): no readiness probe, no
  liveness probe, an image by `:latest` or no tag (MEDIUM), a writable root filesystem, no
  CPU limit, no memory limit, and a pod with no controller. They read the pods already
  listed: no new grant. A cluster's posture score drops on its next scan where they fail.
- **Compliance with its denominator.** Each framework MonitorCloud maps for Kubernetes
  (CIS Kubernetes, and DISA STIG for the four checks it maps) shows how many checks it
  covers and how many of those failed, passed or were not evaluated.
- **Connection history.** Every change of a connection's status or health is recorded
  (schema v54), so the page shows when a cluster became unreachable and for how long.

### Added — the Clusters screen, labels on any scope, the nodes read

- **Clusters.** One screen for every Kubernetes cluster in the workspace: how fresh its
  data is (onboarded, last scanned, last runner report, cadence), whether it is stale and
  why, findings by severity, failing CIS Kubernetes checks, attack paths, runtime alerts in
  a 24-hour, 7-day or 30-day window, the KubeArmor policies the scan proposed (audit only:
  MonitorCloud applies none), and the node, workload and namespace counts. A figure the hub
  does not hold says why, never 0. Two more tabs list every cluster's namespaces and
  workloads (a pod's controller, a Deployment inferred from its ReplicaSet's documented
  name) with their failing results.
- **Labels on any scope.** `env=prod`, `team/payments` and the like on any cluster,
  account or subscription (schema v53, `/scopes/{uid}/tags`). The Clusters screen filters
  on them, and scans or sets the cadence of selected clusters, listing each outcome.
- **Nodes (decision D37).** The cluster reader now lists nodes, for the count, readiness,
  cordoned nodes and kubelet versions. Nothing else of a node is kept. **Apply
  `deploy/kubernetes/overwatch-reader.yaml` again** on every connected cluster; until then
  the connection shows as degraded and the node count as not read.

### Added — scheduled scans for every cloud, every cloud at org scope, Oracle attack paths

- **Scheduled scans for Azure, Google Cloud, Kubernetes and Oracle.** Each connection's
  scope takes a cadence (manual, hourly, daily, weekly) on Cloud Connections, beside a
  Scan now button. The worker queues the due scopes on its tick. A scope the scheduler will
  not scan says why (a connection not yet validated, disabled or refused). Schema v52 adds
  the `scope_schedules` table.
- **Every cloud in the organization's lists.** Findings, Attack Paths and Cloud Assets now
  hold every connected cloud's results, with a cloud filter. A chip for a cloud with
  unscanned scopes says how many, so an empty cloud is never read as a clean one. A scope
  under a scanned parent is not counted twice.
- **Blast radius and Graph Explorer for any cloud.** A node of an Azure, Google Cloud,
  Kubernetes or Oracle graph opens its blast radius, and the Explorer lists every scope.
- **Connect a Kubernetes cluster from the console.** API server, CA and reader token.
- **The cross-cloud view says when it was computed.**
- **`OCI-PATH-01` (CRITICAL):** an internet-reachable Oracle Cloud instance is in a dynamic
  group that a root policy lets manage all-resources or policies in the tenancy. The scan
  now draws the tenancy's access graph and ranks its attack paths. It reads policies,
  dynamic groups, groups and members, instances, subnets and VNICs: **add the eight new
  statements** in `deploy/oracle/README.md` (21 in all) to every connected tenancy. An
  instance's metadata (SSH keys, user data) is dropped as it arrives and never stored.

### Fixed — scheduled reports through a disabled connector

- A report schedule whose connector is disabled was recorded as **failed** and retried
  every hour. It is now **skipped**, with the reason, and is sent in the same window once
  the connector is enabled.

### Added — Oracle Cloud third slice: Cloud Guard, the outward view, named missing grants

- **`OCI-MON-01` (MEDIUM):** Cloud Guard is not enabled for the tenancy. Read with
  `inspect cloud-guard-config`, which Oracle says lets a user "view cloud guard enablement
  status".
- **Oracle Cloud in the attack surface.** A scan now holds the tenancy's public IP
  addresses (reserved, with `read public-ips`, and ephemeral, per availability domain, with
  `inspect private-ips`) and reads the A, AAAA and CNAME records of its public DNS zones
  (`inspect dns-zones`, then `read dns-zones` and `read dns-records`). The outward view
  joins them as it does Route 53, Azure DNS and Cloud DNS; an address no scan holds is "not
  held" only when every address read finished.
- **The connection names what its policy lacks.** Validating an Oracle connection now tries
  each read once and lists every refused grant. The console shows the exact policy
  statements to add.
- **Re-apply the policy** in `deploy/oracle/README.md` (now thirteen statements) on every
  connected tenancy; until then the new reads are reported as refused, never as empty.
- **Not read:** network security group rules need `use network-security-groups`, a verb
  above read, so this is recorded as an open owner decision (D36). Vault keys answer on
  per-vault hosts that the hub's allowed hosts cannot name in advance.

### Changed — faster tests, round two

- The code guards (zero telemetry, the decisions, layering, unreached modules, partition
  literals, f-string placeholders, read failures, workflow invariants) share one cache of
  each source file's text and syntax tree per run, `tests/_source_cache.py`, instead of
  each reading and parsing the repository for itself.

### Added — Oracle Cloud second slice, console onboarding, live-validation sandboxes

- **Oracle Cloud reads every subscribed region.** New reads, each with the grant Oracle's
  policy references give it: subscribed regions (`inspect tenancies`), security lists
  (`inspect security-lists`), buckets (`inspect buckets`) and each bucket's settings
  (`read buckets`), in every READY region and active compartment. A region, compartment or
  bucket that cannot be read is its own gap, never a clean result.
- **Three new HIGH checks:** `OCI-NET-01` and `OCI-NET-02`, a security list admits the whole
  internet to SSH (22) or RDP (3389), and `OCI-OBJ-01`, a bucket allows public reads. A TCP
  rule with no port options covers every port, as the SDK documents.
- **Not read:** the audit retention setting (Oracle names no grant for it), network
  security groups, and OCI Search.
- **Connect Oracle Cloud from the console** (Cloud Accounts > Connections) or with
  `POST /connections/oracle`. The hub checks the fields, refuses a key with a passphrase,
  and stores the private key behind a secret reference that is never returned.
  `deploy/oracle/README.md` lists the seven policy statements; a test keeps the guide, the
  console and the scan's reads in agreement. Re-apply the policy on a tenancy connected
  before this change, or the new reads are reported as refused.
- **Live validation for Azure and Oracle Cloud.** `scripts/validate_live.py --provider
  azure` and `--provider oracle` read a sandbox with an explicit credential, print what was
  read, refused and empty, and can save a snapshot to replay offline.
- **Sandboxes to validate against.** `deploy/sandboxes/` holds Terraform for a
  deliberately misconfigured Google Cloud project, Azure subscription and Oracle Cloud
  compartment, each planting one defect per listed check. Nothing applies them: that is the
  owner's step, in a throwaway account. The DNS zones must not be delegated, so the planted
  dangling records can never be taken over.
- **Kubernetes:** a cluster whose reader role predates the Services and Ingresses grant now
  shows a notice in the console that names the missing reads and the file to apply.

### Changed — the AWS demo samples agree with the real checks; console lint is clean

- The console's hand-written AWS demo findings had drifted from the scanner: 26 messages in
  old wording, six wrong severities, four old risk texts, and three messages describing a
  different check than their id (`IAM-05`, `S3-05`, `ACM-04`). Every demo entry now carries
  its check's real severity, compliance, remediation and risk, and each message is in the
  scanner's own wording. `tests/test_demo_samples_agree.py` stops them drifting again.
- The console's 16 lint warnings are fixed (0 now). The scope and tour hooks moved to
  `state/scope.ts` and `lib/tour/context.ts`, so their providers reload cleanly in
  development.

### Changed — faster tests

- The sign-in throttle tests no longer run the production password hash (600,000 PBKDF2
  iterations) on every attempt: they lower the cost for themselves only, and a new test
  pins the production cost. Together they took about 160 seconds; now a few.
- The decision and zero-telemetry guards parse each source file once per run instead of
  once per test.
- A timing-sensitive assertion (`Retry-After` could read 899 when a second passed) now
  accepts either whole second.

### Decided — no active testing (D20) and no DNS lookups (D34); Kubernetes reader widened (D35)

The owner decided three open questions on 2026-11-25. Each is recorded in
`docs/DECISIONS.md`, and `tests/test_decisions.py` keeps it true.

- **D20: no.** D4 stands, and it now covers DAST as well as AI red teaming. MonitorCloud
  runs no ZAP, Nuclei or red-team probe from the hub or the runner. Results the customer
  runs with their own tools are still ingested.
- **D34: no.** The outward view and the takeover checks send no DNS query for a customer's
  names and make no existence probe. They judge only what the clouds' APIs return.
- **D35: yes.** The Kubernetes reader role gains `get` and `list` on Services and Ingresses
  (below).

### Added — takeover-prone DNS records on Azure and Google Cloud (AZ-DNS-01, GCP-NET-44)

Two new HIGH checks, the Azure and Google Cloud twins of AWS's R53-06. With no DNS lookup
(D34), a record FAILs only on facts the scan read: it is in a public zone, it points at a
name anyone may claim once it is free, and nothing in the scope holds that name.

- **AZ-DNS-01:** a CNAME to `<app>.azurewebsites.net` (apps and deployment slots) or
  `<account>.blob.core.windows.net` that no app, slot or storage account in the scope
  holds. These are the host forms Microsoft's subdomain-takeover guidance lists. A gap in
  the DNS zones, apps, slots or storage accounts leaves it NOT EVALUATED.
- **GCP-NET-44:** a CNAME to `<bucket>.storage.googleapis.com` for a bucket no project in
  the scope holds. Google says a deleted bucket's name can be reused by anyone, and a name
  with a dot needs domain verification, so only dotless names are judged and
  `c.storage.googleapis.com` is not.
- Each FAIL says the name may also be held outside the scanned scope, and to scan that
  scope if so.
- New check IDs for Azure and Google Cloud only. The AWS published figures are unchanged.

### Added — Kubernetes Services and Ingresses in the outward view

- `deploy/kubernetes/overwatch-reader.yaml` grants `get` and `list` on `services` and
  `ingresses`, and nothing more. **Re-apply the file on every connected cluster.** Until
  then the connection shows as degraded, scans still run, and the two lists are named gaps.
- A cluster's scan now holds its load balancers' public addresses and host names
  (`status.loadBalancer.ingress[].ip` and `.hostname`, from Kubernetes' OpenAPI model). A
  public DNS record another scan read that points at one of them is counted as scanned.
- The API inventory's statement about Kubernetes changed, because it said Ingresses are
  not listed: it now says they are listed only for their load balancers, not their routes.
  The statement is part of the AWS output, so the AWS golden files were regenerated for
  that one sentence and nothing else.

### Added — Oracle Cloud, first slice

- A new provider plugin, `providers/oracle_plugin.py`, registered in the hub. It reads the
  OCI Identity API with an API key: compartments (`inspect compartments`), users
  (`inspect users`) and each active user's API keys (`read users`). The permissions are the
  ones Oracle's IAM policy reference gives each operation.
- Two checks: **OCI-IAM-01** (HIGH), a user who can sign in to the Console with a password
  has no MFA; **OCI-IAM-02** (MEDIUM), an active API key is older than 90 days. Field
  names come from the `oci` SDK models.
- The official `oci` SDK is added (`oci==2.192.0`), confined to
  `providers/oracle_client.py` as D15 requires. The client calls only the Identity host of
  the connection's realm and region, from `engine/cnapp_endpoints` (NETWORK.md now lists it
  as called).
- Only a tenancy is scanned, and only API-key connections. OCI Search is not read: its
  results depend on per-type grants, so it is never a whole inventory under the read
  grammar. Onboarding: `deploy/oracle/README.md`.

### Added — more host names in the outward view (attack surface feature 6)

- Azure: App Service deployment slots are read (Resource Graph, type
  `microsoft.web/sites/slots`, `Microsoft.Web/sites/slots/read`; Reader already allows
  it). A record that points at a slot's host name is now counted as scanned. Slots are a
  query of their own, so the App Service checks do not judge them and no check result
  changes.
- Google Cloud: a record for a Cloud Storage bucket behind a custom domain (a CNAME to
  `c.storage.googleapis.com`, whose name is the bucket's name, or to
  `BUCKET.storage.googleapis.com`) is matched against the buckets the scans list. A
  bucket a scan holds is counted as scanned. A bucket no scan holds is "cloud not held"
  only when every Google Cloud scan listed its buckets whole; otherwise it is "not
  established".
- Cloud Run domain mappings are not read yet. Google's reference does not say that a
  mapping's name is its domain, and matching on the record's short name alone could
  call a dangling record scanned.
- No new check ID, so the published figures are unchanged.

### Fixed — a scope scanned under a wider scan is counted once

An organisation's or tenant's scan already reads the projects or subscriptions under
it. When one of those was also scanned on its own, its results were counted twice.

- The outward view ("Points outside what MonitorCloud scans") now uses the wider scan
  and lists each DNS record once. A member who can see the project but not its
  organisation still gets the project's own scan.
- The posture by cloud still counts both scopes as scanned and lists both. It adds the
  nested scan's findings, attack paths and posture score only once, and says how many
  scans it did not add again (`nested_scans_not_summed`). The overview shows "also read
  by a wider scan, counted once".

### Added — Google Cloud DNS in the outward view (attack surface feature 6, Google Cloud)

The "Points outside what MonitorCloud scans" view now reads Google Cloud DNS as well as
Route 53 and Azure DNS.

- A Google Cloud scan lists the record sets of every zone through Cloud Asset Inventory
  (asset type `dns.googleapis.com/ResourceRecordSet`). `roles/cloudasset.viewer` already
  allows it, so the grant is unchanged. Only a zone whose `visibility` says public is
  read. A zone that does not say is left out.
- A record set is joined to its zone by project number and zone number, taken from its
  asset name, never by DNS name: a public and a private zone can serve the same name.
- A, AAAA and CNAME records are kept, with a routing policy's record data and its
  health-checked Internet addresses. A public zone with no record set listed is a gap
  that names it. Cloud Asset Inventory updates on its own schedule, so the view says a
  recent change may not show yet.
- The scan stores what it holds: the external addresses of its reserved addresses, VM
  instances, forwarding rules, Cloud SQL instances and GKE cluster endpoints (a whole
  list only when all five listings had no gap), and the host names of its Cloud Run
  services, Cloud Functions, API gateways and App Engine apps.
- In the view, a record whose target a Google Cloud scan holds is counted as scanned. A
  Google Cloud host name no scan holds is "not established", never "outside". A released
  Google Cloud address joins the 90-day history.
- The vendored Cloud DNS discovery document was refreshed (revision 20261111) to add the
  record set schema. The zone and policy schemas are unchanged. A new test resolves
  every field the new module reads against the vendored documents.
- The reason given for an address that is not established no longer names only AWS
  lists.
- No new check ID, so the published figures are unchanged.

### Added — Azure DNS in the outward view (attack surface feature 6, Azure)

The "Points outside what MonitorCloud scans" view now reads Azure DNS as well as
Route 53.

- An Azure scan lists the DNS zones (Resource Graph) and reads the record sets of each
  public zone through Resource Manager (Record Sets - List By Dns Zone, api-version
  2018-05-01, `Microsoft.Network/dnszones/recordsets/read`). Reader already allows both
  reads, so the grant is unchanged. A private zone is not read. Resource Graph's
  `dnsresources` table is not used, because Microsoft's own pages disagree about
  whether it holds public zones.
- A, AAAA, CNAME and alias records are kept. A zone whose record sets could not be read
  is a gap that names it.
- The scan stores what it holds: its public IP addresses (a whole list only when that
  read had no gap), the host names of its App Service apps and storage accounts, and its
  public IP ids for alias records.
- In the view, a record whose target an Azure scan holds is counted as scanned. An
  address no scan holds is "not held" only when every address list was read whole, and
  a released Azure address joins the 90-day history. An Azure host name no scan holds,
  and an alias to a resource no scan read, are "not established", never "outside":
  deployment slots and most Azure services are not read for their host names. An Azure
  record that points at an AWS resource a scan holds is matched too.
- No new check ID, so the published figures are unchanged. Google Cloud DNS is not read
  yet.

### Added — trusted ranges (attack surface feature 8, second part)

An admin can record the public address ranges a workspace says are its own, such as an
office or a VPN, each with a label.

- On the Attack Surface screen, a range in the "Limited exposure" list that lies wholly
  inside a trusted range is labelled "trusted" with its label. A range that only
  overlaps one is not labelled. Nothing is hidden, and `EXPOSURE-04` is unchanged: a
  waiver is still the way to accept a finding.
- A range that holds no public address, or is wider than /16 (IPv4) or /32 (IPv6), is
  refused, so a trusted range cannot cover the exposure the check reports. The whole
  internet is refused for the same reason. MonitorCloud does not check who holds the
  addresses.
- Routes: `GET /trusted-ranges` (auditor), `POST /trusted-ranges` and
  `DELETE /trusted-ranges/{range_id}` (admin). A range belongs to one workspace, and
  another workspace's range is not found. Console: Settings → Trusted ranges.
- Schema v51 adds the `trusted_ranges` table. No new cloud call, grant or check ID.

### Added — a DNS record that points at a released address (attack surface feature 6, AWS)

A public A or AAAA record can outlive the address it points at. When the account
releases the address, the cloud provider can give it to someone else, who then
receives the traffic for that name. The hub keeps one scan per account, so it could
not tell an address the account used to hold from any other address.

- The hub now remembers the public addresses each account's scans held (schema v50,
  `held_addresses`): Elastic IPs and the addresses of interfaces attached to an instance
  or a task. It uses data the scan already stores. No new AWS call, permission or check.
- An address a later scan no longer holds is marked released only when that scan read
  every address list whole and skipped no region. Otherwise it is "not seen", and is
  never called released.
- The outward view (`/org/outside-estate`) lists a record pointing at such an address
  first, as `address_released`, with the account that held it and the dates. It does
  not say the address was taken over: it may now belong to an account that is not
  onboarded. A restricted member is shown only the history of accounts in their groups.
- Limits, stated on the view: a release is remembered for 90 days; an address released
  before an account's first recorded scan is not known; Azure DNS and Google Cloud DNS
  zones are not read yet.

### Added — exposure width (attack surface feature 8, first slice)

Only a rule open to the whole internet counted as exposure. An interface with a public
address, an internet route and a security group open to a large public range was
reported nowhere.

- **`EXPOSURE-04`** (MEDIUM): such an interface admits a public range that is not the
  whole internet. A wide range (an IPv4 prefix shorter than /16, an IPv6 prefix shorter
  than /32) fails; a narrow one is listed as INFO; the check passes when interfaces
  were judged and none is wide. Private and shared ranges, sg-references and prefix
  lists are not ranges and are not listed. No new permission.
- The scan stores these interfaces (`limited_exposure`) and the Attack Surface screen
  lists them under "Limited exposure", apart from the internet-facing assets.
- The network ACL gate answers for the whole internet only, so it is not evaluated for
  a range, and every row and the list say so. Attack paths, `EXPOSURE-01` to `-03` and
  the four-gate verdict are unchanged.
- The catalogue is 606 checks. The AWS goldens gain the new row and the stored block.
- Not in this slice: trusted ranges (a workspace setting).

### Added — domain and certificate expiry (attack surface feature 10)

- **`R53-07`** (HIGH): a domain registered through Route 53 Domains has expired, or
  expires within 30 days with automatic renewal off. It uses the read `R53-03` already
  made, which printed the expiry date and never judged it.
- **`IAM-16`** (HIGH): a TLS certificate stored in IAM has expired (FAIL) or expires
  within 30 days (WARN). New read: `iam:ListServerCertificates`, in both scanner-role
  templates.
- An internet-facing load balancer or CloudFront distribution now carries the earliest
  expiry among the certificates it serves, and the Attack Surface screen orders it by a
  new factor, "Serves a certificate that expires soon". A certificate the scan did not
  read is shown as not read, never as not expiring. All three read the record, not what
  an endpoint serves on the wire, and say so.
- The catalogue is 605 checks (`engine/aws_expiry.py`, declared through `aws_checkdef`).
  The AWS goldens are regenerated for the two new rows; in the synthetic empty account
  they lift coverage from 89.8% to 90.0%, which moves its grade from withheld to a
  provisional F under the existing coverage rule.

### Added — attack surface quick wins (features 7, 9, 11 and 12)

- **The Kubernetes service behind a load balancer (12).** The scan reads the tags of
  each internet-facing load balancer and, where a Kubernetes controller wrote them,
  records the cluster and the service or ingress it fronts (`k8s_*` props, shown on the
  asset). Tags that could not be read are marked not read, never "not Kubernetes". New
  read: `elasticloadbalancing:DescribeTags`, in both scanner-role templates. It labels
  only what the controllers tag; NodePorts and other ingress controllers are not covered.
- **Who owns an asset and why it is exposed (7).** Each AWS surface asset carries the
  public DNS names that point at it (followed through other names in the zones read),
  the workloads behind it, hop by hop, and an ownership block: account name, the
  organisation path of unit names (read by the management account's scan with reads it
  already had), and the application that claims it. Resource tags are not read, and
  the surface says so.
- **Ranking you can explain (11).** Each asset lists the facts it is ordered by: a
  sensitive port, no authentication at the edge, a login surface, a path to crown data
  or admin, an AI endpoint, a public DNS name. They order assets within a severity
  only. Nothing is hidden and there is no score.
- **A new known-exploited CVE between scans (9).** After a signature refresh the hub
  compares the KEV list it held before with the new one and flags every stored
  vulnerability whose CVE just joined it on a resource the latest scan proved
  internet-reachable. Hits are kept (schema v49, `kev_exposure_events`), shown on the
  Attack Surface screen and sent through the digest connectors. A refresh that brought
  no KEV list, or a first KEV list, is reported as not compared, never as nothing new.

### Added — import outside-in scan results (attack surface feature 5)

MonitorCloud sends no packet at a customer's estate. A customer who already scans from
outside can now upload the result: nmap XML, Nuclei or httpx JSON lines, or a CSV export
from any other tool or EASM vendor (`POST /accounts/{id}/outside-in`).

- Each observation is judged against the configuration-proven surface
  (`engine/cnapp_outside_in.py`): **corroborated**, **conflict** (seen open where
  configuration does not open it, or on an asset configuration keeps off the surface),
  **not_observed**, **agrees_closed** or **unmatched**.
- An outside scan corroborates configuration and never overrides it: a port seen closed
  where configuration says open is `not_observed`, never a pass.
- XML declaring a DOCTYPE or ENTITY is refused; a CSV must name its tool; an upload is
  kept once and refused past the scope's bound (schema v48, `outside_observations`).
- The Attack Surface screen shows each asset's verdict and an upload panel with the
  conflicts and unmatched endpoints.

### Added — surface history and new-exposure alerts (attack surface feature 4)

The hub kept only the latest scan, so "when did this become reachable" and "did it
actually close" could not be answered. Each scan is now folded into the scope's surface
history (schema v47, `surface_assets` and `surface_events`, `hub/cnapp_surface_history.py`).

- Events per scan: newly internet-facing, newly opened sensitive port, no longer exposed
  (verified: the scan's surface was complete), and not seen (the surface was incomplete,
  so whether it closed is not established, and it is not called closed).
- A scope's first tracked scan is a baseline, so turning this on does not report the whole
  estate as new.
- The drift digest carries the changes (`surface`), and they make it material; the
  Attack Surface screen shows a "New" badge, each asset's first-seen date, and what
  closed or went unseen in the last 30 days.

### Added — what the estate points at outside what MonitorCloud scans (attack surface feature 3)

The configuration-only answer to "assets you do not know about". It does not guess; it
shows where the customer's own records point outward (`GET /org/outside-estate`,
`engine/cnapp_outward.py`).

- AWS scans now store their public Route 53 records (`dns_inventory`), the account's
  Elastic IPs (`elastic_ips`) and, in the management account, the organisation's accounts
  (`org_accounts`). No new read: the same calls R53-06, EC2-09 and ORG-02 already make.
  The AWS goldens were regenerated for these blocks.
- Each record target is named for what it is: held by a scanned resource, another name in
  an own zone, a load balancer / CloudFront / S3 name no scan holds, a cloud service
  MonitorCloud does not record (not established, never "outside"), an address no scan
  holds (claimed only when every address list was read whole), or another host. Active
  organisation accounts not onboarded in the workspace are listed as not scanned.
- Never "shadow IT": outside means outside what MonitorCloud scans. Azure DNS and Google
  Cloud DNS are not read yet, and the view says so.

### Added — one attack surface across AWS, Azure and Google Cloud (attack surface feature 2)

The Attack Surface read AWS accounts only. It now covers every cloud MonitorCloud scans.

- `aws_easm.build_surface` runs on Azure and Google Cloud graphs (proved over real scans
  of the test estates). An exposure without a basis of its own is "config-reachable"
  there, not AWS's "4-gate-reachable", and Google Cloud's own wording ("allUsers as
  roles/storage.objectViewer") travels with the asset as `via`.
- New `/scopes/{uid}/external-surface`, under the scope head; a scope no scan has reached
  says so. `/org/external-surface` folds in every scanned Azure, Google Cloud and
  Kubernetes scope with its provider, names connected roots no scan has reached, and
  lists a resource held by both a root scope and its child once.
- Each cloud states what its exposure model does not draw (`aws_easm.MODEL_LIMITS`): for
  Azure, the services it does not draw; for Google Cloud, L7 fronts, Cloud Armor and IAP.
  The screen shows them even when the surface is complete, and an empty surface says
  "among what MonitorCloud models".
- The console's Attack Surface works under an Azure, Google Cloud or Kubernetes scope,
  filters the fleet view by cloud, and shows each asset's provider wording. Another
  cloud's asset does not open the asset detail page yet, and says so.
- No AWS scan output changed.

### Fixed — the attack surface says what it could not read (attack surface feature 1)

An empty Attack Surface used to say "nothing is externally reachable" whatever the scan
had read, and the assistant said the same. That was a false clean when a load balancer
listing was denied, a hosted zone could not be read, a region was skipped, or the
exposure checks did not run at all.

- `aws_easm.surface_coverage` reads what the stored scan already records: each NOT
  EVALUATED or UNDETERMINED result of a check that decides exposure (AWS `EXPOSURE-01..03`
  and `R53-06`, Azure `AZ-PATH-*`, Google Cloud `GCP-PATH-*`), the coverage ledger, and
  the unscanned regions. A Kubernetes scope says its exposure is not modelled.
- `/accounts/{id}/external-surface` carries it as `coverage`; `/org/external-surface`
  names each incomplete account and each active account no scan has reached.
- The Attack Surface screen shows what was not read above the assets. Its empty state
  claims "nothing reachable" only when every exposure check completed. The assistant's
  answer follows the same rule, in the hub and in sample mode.
- No scan output changed (AWS golden parity holds).

### Added — contract v2's fields on every list, through scope twins

The 17 `/accounts/{id}` routes that answer a JSON array carry no provider fields, and
wrapping them would break every reader. Each now has a twin under `/scopes/{uid}/` that
answers `{provider, environment, scope_uid, scope_path, scanned, items}`, where `items`
is exactly the `/accounts` array, with the same query parameters. Thirteen routes are
new; `/scopes/{uid}/findings` and `/paths` already answered objects; the existing
`/scopes/{uid}/detections` and `/incidents` answer the object with `?envelope=1` and the
array, unchanged, without it. Every `/scopes` view now opens with all four fields. A
twin whose store the hub lacks answers 503, never an empty list. The `/accounts` arrays
are unchanged; moving the console onto the twins is a later step.

### Changed (breaking) — contract v2: AWS output changes on purpose (decision #7)

Shipped on 2026-11-24 by the owner's decision, ahead of the Phase 2 gate's GCP adversarial
verification and live sandbox, which are not met. The AWS goldens were regenerated for it.

- **Identity Center is read by default.** The scanner, the CLI, the plugin contract and
  the hub read IAM Identity Center's groups and account assignments. Turn it off with
  `--no-identity-center` or `CNAPP_AWS_IDENTITY_CENTER=0`. Only the management or
  delegated-administrator account holds it. A scanner role from a template older than
  the three grants records the refusal as a gap, never as "no assignments".
- **Federation facts are recorded by default** in the scanner and the CLI too (the hub
  has done so since 2026-11-17). Turn them off with `--no-federation-facts` or
  `CNAPP_AWS_FEDERATION_FACTS=0`. When the hub says off, the worker now turns the scan's
  collection off.
- **Every stored scan and every v1 `/accounts/{id}` route that answers a JSON object
  carries `provider`, `environment`, `scope_uid` and `scope_path`.** An AWS account's
  environment is its partition, from its record; its path is itself, because the hub
  stores no AWS organization tree. Another cloud's scope names its connection's
  environment and its ancestry, root first. A route that answers a JSON array (findings,
  paths, vulns, trend and 13 others) keeps its shape and carries none.
- **EKS nodes name their twin in a connected cluster's scan.** Each Kubernetes node the
  EKS path keys on the cluster ARN records `cluster_uid` and `alias_of`, read from the
  kube-system namespace KSPM already lists. The cross-cloud view joins the two when the
  cluster is also connected (`eks_aliases`), so an EKS access entry reaches the
  cluster's own admin and the cluster's pod reaches the IRSA role. Check-id aliases
  (`KSPM-*`/`KIEM-*` to `K8S-*`) are not part of this release.

### Added — audit-mode KubeArmor policies from proven attack paths (P3.6, first slice)

A Kubernetes scan now proposes, for each pod that enters a proven path to cluster-admin,
one `KubeArmorPolicy` that watches reads of that pod's service-account token
(`engine/k8s_kubearmor.py`, `K8sScan.runtime_policies`, returned by
`GET /scopes/{uid}/paths` as `runtime_policies`).

- **Audit only.** `action: Audit` is written at the policy, the section and the rule,
  because KubeArmor's specification says a missing action means Block. The policy blocks
  nothing and does not cut the path; it shows which processes read the token, which an
  operator needs before allowing only the real reader.
- **MonitorCloud applies nothing.** The customer reviews and applies the document. The
  read-only rule (D11) is unchanged; an enforcement plane is still decision D17.
- **Checked against KubeArmor's own schema.** Its CRD is vendored under
  `tests/fixtures/kubearmor/` (Apache-2.0, with its source commit and hash) and every
  proposal is validated against it.
- **The selector is honest.** It is the pod's labels less the four that controllers set
  per revision or instance, and each proposal lists every pod it matches today. A pod
  with no usable label gets no policy and a reason. The pod node now records its labels.
- **Not covered yet:** paths that leave the cluster through a workload identity (IRSA,
  Azure workload identity) read a different token, which this slice does not watch.
  The console does not show the proposals yet.

### Decided — D27 yes, D29 no (the owner, 2026-11-23)

- **D27:** a signed runner image will be published under the MonitorCloud name and the
  CI wrappers listed in their channels, once a release owner, a signing key, the
  redistribution review and a publisher identity exist. Nothing is published yet. The
  wrappers keep taking the image as an input pinned by digest, before and after.
- **D29:** no shared SCM app. Each workspace keeps registering its own.

### Changed — the check-firing measurement says which quiet checks are meant to be quiet

`docs/CHECK_FIRING.md` counted 58 checks as "run but never driven to a failure", which
read as 58 missing tests. Each was read: all 58 report WARN, INFO or PASS by design (cost
hygiene, flow-log observations, recommendations, inventory, and one "assessed clean"
record). `scripts/check_firing.py` now declares them in `ADVISORY` with the reason, and
the doc reads 545 proven failing, 58 advisory by design, 0 gaps, 0 never observed. The
declaration is checked against the recorded run: a declared check that reaches FAIL, or
an undeclared check that never fails, fails the build.

### Fixed

- **A model archive with overlapping zip entries scanned clean on older Pythons.** The
  scanner relied on `zipfile` to notice the overlap, which it does only from 3.12.2,
  3.11.8 and 3.10.14 (CVE-2024-0450). It now reads the overlap from the central
  directory itself, reports OW-MDL-16 and marks the member's content not established.
- **CLAUDE.md quoted 536 checks proven failing; the measurement says 545.** A test now
  holds the quoted numbers equal to `docs/CHECK_FIRING.md`.
- **The suite runs clean on Windows.** It had 30 failures and 23 errors there, all from
  the host. Fixed: JSON-escaped paths in the scan-runner fixtures, and short ids for
  test parameters that are raw bytes (Windows caps an environment variable at 32,767
  characters). Skipped, with the reason, only where Windows cannot do what the test
  needs: creating a symbolic link without administrator rights or Developer Mode, a
  FIFO, the scan runner's POSIX paths (it runs only in its Linux image), and a JSON
  document deeper than the interpreter's decoder reads (`tests/_os_caps.py`).

### Changed — the product is now MonitorCloud

OverWatch is renamed MonitorCloud, with a new logo.

- **Every name a person reads** says MonitorCloud: the console, the sign-in page, reports
  (HTML, JSON, SARIF, ASFF, the evidence pack), notifications, the CLI's output, the
  README, every markdown document, the design guide (now
  `docs/MonitorCloud_System_Design_and_Architecture.docx` and `.pdf`) and its figures.
- **The logo.** `docs/monitorcloud-logo.png` and `monitorcloud-mark.png` /
  `monitorcloud-mark-96.png` replace the old images. The sign-in page shows the full logo,
  the console's sidebar and the favicon the shield, and the HTML report embeds the shield.
- **Unchanged on purpose: technical names that installed copies depend on.** The
  Kubernetes role `overwatch-reader`, the `OVERWATCH_*` environment variables, the secret
  prefix `overwatch/` and the tag that marks secrets the hub created, the CLI
  `overwatchctl`, the Helm chart, CI action and container names, the Sentinel table
  `OverWatchFindings_CL`, the IAM role names, the pull-request status name `OVERWATCH`,
  the HTTP headers `X-OverWatch-*` (visibility, account, check, report, digest, severity)
  and the Azure Marketplace extension type `OverWatch.Hub`. Renaming them would break
  every deployment or integration until it was re-applied.
- **Integrations see the new name** where it is a label: AWS API calls carry the user
  agent `MonitorCloud/<version>` and connector requests `MonitorCloud-Connector/1`, so a
  CloudTrail or SIEM rule that matched `OverWatch/` needs updating; SARIF's tool name is
  MonitorCloud, so GitHub code scanning starts a new alert history for it; new
  authenticator enrolments show MonitorCloud (existing ones keep working).

The AWS goldens were regenerated for this: the brand text, the embedded report logo, and
the crosswalk's version hash (its notes name the product).

### Fixed — the follow-up review of the code merged after the 2026-11-22 review

The record is `docs/reviews/2026-11-22-followup-review.md`: 48 findings, 40 fixed, 2 partly
fixed, 6 open with their reasons. Tests: `tests/test_review_2026_11_22_followup.py` and the
console's own test files.

- **Security.** A connection's `credential_ref` must be a plain secret name: the ARN form of
  another workspace's secret, or of the hub's own, and a name with a trailing space, got
  through the 2026-11-22 fix. Secrets minted under a custom `CNAPP_SECRETS_PREFIX`, and
  connector secrets, are refused too. An admin still on an issued password can no longer
  create users, reset passwords or disable accounts.
- **CloudRisk Score.** An account whose posture grade was withheld is not scored (it read
  risk 0, band A) and is kept out of the estate figure.
- **Path proof.** A hop no proof rule covers, an edge with an unread layer, and an API
  whose routes were not read are "unverified", never "established". The proof route
  refuses an Azure, Google Cloud or Kubernetes scope. IRSA and EKS access-entry claims say
  only what was established; regional re-check commands name the region an ARN states.
- **NIST CSF and the Pen Test Planner.** A NOT EVALUATED or passing row is not a finding.
  An AWS account can show "Passing" (the account compliance API now names the passed
  controls); a roll-up passes only when every part passed; the header counts what was
  actually assessed; unscanned scopes are named. Two ATT&CK labels the repo's own ATT&CK
  data contradicts are removed. The planner counts each finding once.
- **Threat intelligence.** The OpenCTI pager can no longer loop for ever. A partial pull
  keeps the last full one. One bad MISP event fails only itself. An actor is named for a
  CVE only when the source ties them (`targets`, `exploits`, or a tag on that attribute).
  "Last refreshed" is the last success. Source names are unique; the file path is shown to
  the platform operator only.
- **SBOM.** Every stated version of a package is kept, with its own CVEs; no component is
  dropped from the export; a cut description is declared.
- **Console.** Findings link to their own account's attack path, keep `?scope=`, and say
  "not known" over a cut list. The risk trend leaves out withheld scans. Toxic Risks names
  unscanned accounts and a cut cross-account list. Cloud Assets joins every finding of a
  resource's own account. Headlines are no longer cut at "e.g.".
- **The remaining follow-up items.** Identity-policy reads of every data store have a proof
  rule. A dual-stack interface keeps both families' exposure in the graph. The CSF function
  definitions are NIST's own (CSWP 29). The Pen Test Planner maps Azure, Google Cloud and
  Kubernetes findings onto its cloud-neutral plays, with only the tools sourced for those
  clouds. A CycloneDX custom lifecycle phase is read. The risk trend does not add up
  one-region scans of different regions. The estate CloudRisk band is withheld under 90% of
  accounts scored.
- **Pen Test Planner tools.** The 11 tools the repository named nowhere but the planner are
  removed (CloudFox, Pacu, enumerate-iam, S3Scanner, Cloudsplaining, awspx, kube-hunter,
  Peirates, Stratus Red Team, Leonidas, Atomic Red Team). Four plays now name no tool, and
  say so.
- **Scanners.** A cut image layer fails the registry scan closed. K8S-TLS-06 exempts only
  Kubernetes' own namespaces. An AI detection with no request count reads "not recorded".

### Added — a finding says what was found on each resource

A finding's risk, impact and steps are the same text for every estate. The catalog
listed the affected resource names beside them and dropped each result's message, so a
remediation team could not tell from a finding, a report card or a ticket what was
wrong with a given resource.

- **Catalog.** Every `finding_catalog` entry (AWS, Azure, Google Cloud, Kubernetes)
  carries `evidence`: one `{resource, status, message}` row per affected resource, for
  the same 25 resources `affected` lists (`cnapp_finding.evidence_by_check`). A resource
  reported more than once keeps its FAIL and counts the rest in `more`. An
  account-level result is kept under an empty resource.
- **HTML report.** Each finding card opens with "What was found".
- **Console.** The finding panel opens with "What was found": each resource, its
  status and its message. An entry with no evidence (an older scan, or a control,
  policy or coverage entry) lists its resources and says why there is nothing beside
  them. The Findings search matches on the messages.
- **DOCX and PDF reports.** The "Highest-severity findings" table has a "What was
  found" column: the first resource and its message, and how many more resources
  there are. An entry with no evidence says so.
- **The AWS goldens moved**: `report.json`, `report.html` and `hub.serialized.json`
  gained the `evidence` rows and the card section. No other AWS output changed.
- Not changed, by decision: connectors. A ticket or event still lists resource names
  and links to the finding, so the messages do not leave the hub
  (`test_enriched_finding_is_a_closed_set_of_fields` holds that line). Also unchanged:
  `overwatchctl export`, whose issue export already has one row per resource with its
  message.

### Fixed — configuration found while testing the above

- `deploy/cluster-runner/modules.txt` lists `k8s_adapters`. `k8s_source` imports it, so
  an image built from the old list would have failed on that read.
- `.gitattributes` pins `deploy/cluster-runner/**` and the console's bundled
  `crosswalk.json` to LF. On a Windows checkout the first broke `build.sh`'s line-by-line
  read of the module list, and the second failed the byte-for-byte crosswalk test.

### Fixed — the medium and low findings of the 2026-11-20 quality review

Each fix has a test in `tests/test_quality_review_2026_11_20_mediums.py`.

- **AWS exports.** Two findings of one check on one resource get two ASFF Ids and two
  SARIF fingerprints. An ASFF Id stays within 512 characters, and a file of more than
  100 findings says it must be imported in batches. A SARIF rule is rated by its check's
  worst result. `report.json`'s timestamp is a valid date-time (`...Z`, not `+00:00Z`).
- **AWS checks.** An unknown `--sections` name exits 2; a scan that evaluated no check
  has no grade and 0% coverage, not A and 100%. IAM-05 can pass (it read a field AWS
  does not have). An account with no account-level Block Public Access is a HIGH FAIL.
  An empty listing ("No SNS topics found") is INFO, not a WARN that failed controls. A
  refused or throttled WAF logging or EFS policy read is NOT EVALUATED, not a FAIL. A
  path list at the engine's limit says it may be partial.
- **Scorecards.** Each application is scored from its own accounts' paths,
  vulnerabilities and history. The exploitability factor counts exploitable
  vulnerabilities (any KEV-listed one is the full factor) instead of their share, so
  ingesting more never raises a grade. A card says what its grade rests on when part of
  the model was excluded. In a custom framework a control whose checks passed is passed,
  and one that references nothing is not.
- **Compliance.** An Azure, Google Cloud or Kubernetes scope is scored against its own
  benchmark (CIS-AZURE, CIS-GCP, CIS-K8S) and controls. A derived control says which
  NIST controls it **failed via**, not every one it maps from. An unknown
  `min_confidence` or framework id is a 400.
- **Remediation.** A Name tag is rendered as inert text in the runbook and the GitHub
  issue. A finding with no command gets no `bash` block. EBS-01, EBS-02, EC2-06 and ENC-03
  are no longer offered an S3 bucket command; a user is not offered a role command; no
  proposal carries `--port 0` or a raw `$variable`.
- **Terminal output.** Both scanners show control characters in scanned values as
  `\xNN` instead of obeying them.
- **Ingest.** A JSON document of the wrong shape is a 400, not a 500.
- **Kubernetes.** A rule naming the Secrets it reads is not "reads Secrets". `*/proxy`
  grants `nodes/proxy`. An operator's cluster-admin binding to a `kube-system` service
  account is reported. A webhook limited by `objectSelector`, `matchConditions` or
  cluster scope earns no admission credit. Choke points are decided on the graph.
- **Azure.** An all-users MFA policy that excludes a role, a group, guests, or applies to
  some devices or flows is not "MFA for all users". Unevaluated Azure checks carry their
  declared severity in the posture caveat. AZ-RBAC-05 counts inherited Owners. An NSG
  finding names only the rules that open the port. A client secret with no start or end
  date is NOT EVALUATED.
- **Google Cloud.** A scan says when a group whose members are not read holds an
  administrator role, and qualifies its path passes. GCP-SQL-20 passes a non-limiting
  `user connections` and fails a limit. GCP-PATH-05 passes only an attribute condition it
  recognises as pinning the tenant. A Security Command Center finding reported INACTIVE
  or MUTED closes its stored incident. A vulnerability bundle with no advisory for an
  instance's OS no longer gives a PASS over zero CVEs.
- **Summaries.** A scope whose stored path list was cut says its count is a lower bound,
  in the scope summary and in the cloud roll-up.

Not changed: #28 (the PCI DSS numbering needs the standard's text to re-key), #29 (AC-2
needs crosswalk edges with a source), #62 and #63 (path scoring in the frozen
`aws_correlate`, which the neutral engine must match for AWS), and the AWS-only native
benchmarks CIS-DB, CIS-COMPUTE and CIS-STORAGE that #26 also names.

The AWS goldens were regenerated for this: ten empty-inventory rows are INFO, the
account-level S3-01 row is a FAIL, the timestamp is fixed, and derived controls carry
`failed_via`.

### Fixed — the critical and high findings of the 2026-11-20 quality review

The record is `docs/reviews/2026-11-20-quality-review.md`. Each fix has a test in
`tests/test_quality_review_2026_11_20.py`. Most of them change what a report says, so
read this before comparing a new scan with an old one.

- **A failed AWS read is no longer a pass.** Every AWS client now goes through
  `engine/aws_callguard.py`. A refused, throttled or failed call is recorded. A PASS
  written straight after it becomes `INFO … NOT EVALUATED`, and a failure no row
  reported gets a `COVERAGE-00` row and an entry in the coverage ledger. A listing read
  with one direct call is followed to its last page. Expect lower coverage figures, and
  more withheld grades, on a scan whose role lacks a read.
- **The IAM credential report is read.** It was decoded twice and never parsed on a real
  account, so IAM-04, IAM-07, IAM-08, IAM-14 and the other credential checks never ran.
  When the report cannot be read, those checks say NOT EVALUATED and no longer resolve
  an open finding.
- **A failed identity read is not an empty account.** When
  `iam:GetAccountAuthorizationDetails` fails, PATHS-01 and IAMPE-01 say NOT EVALUATED.
  PATHS-01 also says so when the path search runs out of budget while the admin
  capability is still reachable from the internet.
- **Compliance counts passed controls.** Every framework showed 0 passed on every scan.
  A NOT EVALUATED row no longer fails a control. The same fix is in the Azure, Google
  Cloud and Kubernetes scorecards.
- **Two half ranges are the whole internet.** `0.0.0.0/1` with `128.0.0.0/1` is now
  read as open in AWS security groups and in Azure NSGs.
- **A withheld grade stays withheld.** The console summary, the HTML report, the trend
  row and the drift digest printed a letter the JSON report withheld.
- **Scorecards.** The exposure factor read a key the stored path does not have and was
  always 0. Resolved findings were counted as open.
- **Exports.** With `--org` or `--accounts`, each ASFF finding carries its own account,
  and the report keeps the ranked attack paths and choke points. With `--all-regions`,
  each finding carries the region it was found in.
- **EC2-04, EC2-05 and EC2-08 are keyed by instance id**, with the name in the text. Two
  instances with one Name tag were one finding. **A waiver or lifecycle record keyed by
  the instance name no longer matches**; these findings open again under the id.
- **Detections.** A GuardDuty detection on an exposed, admin-capable instance becomes an
  incident even when its route is past the 25-route ranking cap.
- **IaC gate.** A CloudFormation resource a check cannot read is a coverage gap (exit 2),
  not a clean scan. A Terraform comment holding form feeds or U+2028 no longer hides the
  findings below it.
- **Kubernetes.** `system:authenticated:oauth` and the other narrower forms of "everyone"
  are treated as everyone in the RBAC and SCC checks. When `GET /apis` cannot be read,
  the OpenShift checks say NOT EVALUATED, not NOT APPLICABLE.
- **Azure, Google Cloud and Kubernetes catalogues** list a check by its worst row, not
  its first.
- **Google Cloud.** A public grant through a custom role is judged by the permissions
  the role holds. A scan below the organization says that the IAM policy above its scope
  was not read, and no longer passes GCP-PATH-01 on it.

Not changed: the 25-route cap inside `engine/aws_correlate.py` (finding #57). That file
is byte-frozen and the cap is already on record.

The AWS goldens were regenerated for this. What changed in them: compliance pass counts,
the credential-report rows and the coverage figures that follow from them, and the three
EC2 rows now keyed by instance id.

### Added — the Phase 2 remainder (multi-cloud)

- **Cross-Cloud screen in the console.** `/cross-cloud` shows what one cloud lets another
  do: the paths that cross a cloud boundary (one lane per cloud, the crossing hop marked),
  where to cut, shared subjects and groups, the matched trusts and the open trust
  boundaries. It says first how complete the view is. `GET /org/cross-cloud/attack-paths`
  now also returns `nodes` (the kind and cloud of every node it names) and
  `managed_clusters`.
- **Connect Google Cloud.** `POST /connections/gcp` and a console form. Keyless through a
  workload identity pool provider that trusts the hub's own identity, or with a service
  account key that is checked, stored behind a secret reference and never returned. The
  customer module is `deploy/gcp/terraform`; it creates no key. `CNAPP_GCP_KEYLESS=0`
  turns the keyless path off on a hub with no identity of its own.
- **GKE Workload Identity.** A Kubernetes ServiceAccount that may act as a Google service
  account is read from Google's side and joined to a connected cluster by issuer
  equality. An unmatched trust is an open trust boundary.
- **OpenShift checks.** `K8S-OCP-01`, `-02` and `-03` report a security context
  constraint that allows privileged containers, host access or any user id and that
  everyone can use. They run on OpenShift only. The `overwatch-reader` ClusterRole gains
  one read, `securitycontextconstraints` in `security.openshift.io`; re-apply
  `deploy/kubernetes/overwatch-reader.yaml` on an OpenShift cluster.
- **Rancher and GKE are named.** A cluster that runs Rancher's agent says so in the
  scan's caveats. A connected cluster that is a GKE cluster is named as that cluster,
  with whether it is Autopilot.
- **NIST SP 800-53B High baseline** in the compliance crosswalk (55 frameworks). Every
  edge cites NIST's own OSCAL profile. FedRAMP High is not claimed.
- **What is not established on other clouds.** A non-AWS scope's summary now carries
  `capabilities`: for machine identity, unused access, ownership and end of life, the
  checks that decide part of the question, what they found, and what is not established.

### Changed

- **AWS reports gain one derived compliance framework** (`NIST-800-53B-HIGH`), so the
  count of derived frameworks goes from 40 to 41 and `crosswalk_version` changes. Nothing
  else in an AWS report moves; the golden files were regenerated for this.

### Added — the shared identity provider across clouds (multi-cloud Phase 2)

One Entra group, followed into every cloud that grants it access
(`engine/cnapp_stitch.stitch_groups`).

- **What it reports.** `GET /org/cross-cloud/attack-paths` returns `shared_groups`: each
  group with the clouds where it provably reaches an admin, those it reaches only under a
  condition, and those where a role it holds could not be decided. The widest group is
  first.
- **How it joins.** By equality only: an AWS Identity Center group's external id, or the
  group id in a Google workforce pool binding, must equal the object id of a group a
  connected Azure directory read. Nothing about the customer's SCIM mapping is assumed.
- **Only people.** A group is how people sign in, so no workload is carried through it and
  a group starts no internet path.
- **AWS Identity Center collection, opt-in.** `--identity-center` on the CLI or
  `CNAPP_AWS_IDENTITY_CENTER=1` on the hub reads groups and account assignments. It adds
  three read permissions to the scanner role, in both the CloudFormation and Terraform
  templates: `sso:ListAccountAssignments`, `sso:ListAccountsForProvisionedPermissionSet`
  and `identitystore:ListGroups`. Off by default; AWS output is then unchanged.
- **Azure and GCP.** The Azure graph gains a node per group whose members it read, with
  what the group holds (nested groups and directory-role groups included). The GCP graph
  gains a node per workforce pool group an allow policy names. No new read on either.
- **Coverage is stated.** `coverage.identity_center` says whether Identity Center was
  read at all, and lists any read that could not finish.
- **Reviewed.** A second adversarial review found 12 defects, mostly false cleans; all are
  fixed and pinned as `test_r2_<N>_...` tests.

### Added — the cross-cloud stitcher (multi-cloud Phase 2)

Attack paths that cross from one cloud into another, proven from configuration
(`engine/cnapp_stitch.py`, `docs/MULTICLOUD_ROADMAP.md` §7).

- **What it draws.** An edge from what can mint a token to what accepts it: an Azure
  identity an AWS role names, a Google service account an Azure credential names, an AWS
  account a Google provider trusts, a Kubernetes ServiceAccount, a CI workflow. The trust
  is always read from the accepting cloud.
- **What it refuses.** An exact issuer and subject is proven. A narrowing it does not
  evaluate makes the edge conditioned. A trust naming an issuer nothing connected holds is
  listed as an open trust boundary: not established, never a path, never clean.
- **Shared issuers.** GitHub Actions and the like are one node per (issuer, subject), so a
  workflow that reaches admin in two clouds is one node and one cut. Only a trust that
  admits any subject is internet-exposed; a correctly pinned provider is not drawn as an
  internet path.
- **The hub.** `GET /org/cross-cloud/attack-paths` joins the workspace's AWS accounts with
  its other scopes and returns `federation_edges`, `shared_subjects`, `open_boundaries`
  and `choke_points`. It never joins across workspaces.
- **AWS federation facts.** Each role's OIDC trusts are recorded on its graph node, for
  exact matches. The deployed hub does this by default (`CNAPP_AWS_FEDERATION_FACTS=0`
  turns it off). The command-line scanner does it only with `--federation-facts`, so CLI
  output is unchanged and the golden parity harness still passes byte for byte.
- **Graph facts added** to the Azure graph (each principal's tenant; an app registration's
  federated credentials) and the GCP graph (each provider's kind, account and condition;
  each service account's unique id). No new API read on any cloud.
- **Coverage is stated.** An AWS account scanned without the opt-in is named in the
  view's `coverage` (`aws_accounts_without_federation_facts`), and the view is then not
  complete: its roles that trust a tenant, a project or a cluster were not assessed.
- **Reviewed.** A read-only adversarial review found 13 confirmed defects and 2 suspected
  ones, with no leak across workspaces. All are fixed and pinned by `test_r<N>_...` tests;
  `docs/MULTICLOUD_ROADMAP.md` lists them.
- **Tests.** 82 rule tests, 12 checks against the real graph builders, 15 hub tests and a
  16-seed gate with twelve planted shapes and sixteen one-link-broken decoys.

### Added — AccuKnox parity P0.1 / P0.2: ticketing, chat, email and SIEM connectors

Eleven more destinations on the existing render → request → interpret seams
(`hub/cnapp_connectors.py`), schema **v34**, from `docs/ACCUKNOX_PARITY_PLAN.md`.

- **Ticketing** — ServiceNow (Table API; impact/urgency from severity, `correlation_id`
  carries the finding identity; a 200 without a `sys_id` is a failure, because an
  instance behind SSO answers 200 with its login page), Freshservice (v2; the HTML
  description escapes every resource name), ConnectWise Manage (REST 3.0 with the
  mandatory `clientId` header) and GitHub Issues (customer data inside code fences, so a
  bucket named `@team` pings nobody; Enterprise via `api_url`). Their connection tests are
  read-only GETs: a credential test never files a ticket.
- **Chat and email** — Microsoft Teams through a Workflows webhook (Adaptive Card; the
  retired Office 365 connector reported failures inside a 200, so only 202, an empty 200
  or `1` is success) and email over SMTP (implicit TLS or a STARTTLS the server must
  advertise; plaintext refused; deterministic message so a retry sends the same bytes).
- **SIEM** — syslog over TLS (RFC 5424 + RFC 5425 octet counting in BYTES; CEF, LEEF 2.0
  or JSON), IBM QRadar (LEEF), Microsoft Sentinel (Logs Ingestion API; the Entra authority
  comes from `engine/cnapp_endpoints` per sovereign cloud, the token is cached and both the
  client secret and the token are scrubbed from errors; `deploy/sentinel/overwatch-dcr.json`
  declares exactly the columns sent, held together by a test because Azure drops an
  undeclared column without an error), Sumo Logic (HTTP source) and Elastic (ECS document,
  one id per delivery state: a retry is idempotent, an escalation or resolve is a new
  document; `op_type=create` for data streams).
- **Jira custom-field mapping** (`field_map`: a template, a per-severity choice or a
  literal), also for ServiceNow fields and Freshservice `custom_fields`.
- **Ticket status read-back** (`config.status_sync`, hourly in the worker, `POST
  /tickets/sync`, `GET /accounts/{id}/tickets`, a console Tickets tab) for the six
  ticketing types. It **annotates** a finding — "ticket closed, finding still present" —
  and never resolves one: resolution stays coverage-gated, verified by a rescan.
- **Configuration is validated when it is saved** (`validate_config`), before the secret
  is written, so a connector that cannot work is a 400 rather than a failed delivery. The
  six original types keep their old latitude.
- **One connector-type list** (`store.aws_state.CONNECTOR_TYPES`) now generates both CHECK
  constraints, the migration probe, the API pattern and the engine's list; the console's
  union is held to it by `tests/test_console_connector_types.py`. The sqlite probe used to
  look for `'sdp'` alone and would have refused every later type on a database that
  already had ServiceDesk Plus.

### Added — CI/CD pipeline auditor (AccuKnox parity P1.7)

- **`engine/cnapp_pipeline_audit.py`** — static analysis of GitHub Actions workflows and
  composite actions, GitLab CI and Jenkinsfiles: 17 rules (`GHA-01..10`, `GL-01..04`,
  `JK-01..03`) covering `pull_request_target` pwn requests, script injection through
  `${{ github.event.* }}`, unpinned actions and includes, write tokens where untrusted input
  reaches, self-hosted runners on pull requests, artifact poisoning, credential leaks and
  pipe-to-shell installs. YAML is read as nodes (exact line numbers; the `on:` key is not
  YAML 1.1's boolean `True`). A file it cannot parse is a coverage gap and the CLI exits 2:
  an incomplete audit is never a pass. Facts that live in repository settings are reported
  as "not established" rather than guessed.
- **SARIF into the hub's SAST lane** (`aws_ingest._SAST_TOOLS` names the tool), so pipeline
  findings appear under `/accounts/{id}/sast` with their CWE and line.
- **`.github/actions/overwatch-pipeline-audit`** — a shell-only action that runs the auditor
  by path and posts through the SAST action's hardened `sarif-file` mode.
- **Its first run was over this repository**, and it found two workflows with no
  `permissions:` block and seven tag-pinned actions. Both workflows now declare
  `contents: read`, every action is pinned to a commit SHA, and
  `test_overwatchs_own_pipelines_are_clean` keeps it that way.

### Added — multi-cloud IaC and Azure/GCP code-to-cloud (AccuKnox parity P1.3)

- **One IaC gate for every cloud.** `aws_offline_scanner` now hands everything the AWS rules
  do not own to **`engine/cnapp_iac.py`**: Terraform `azurerm_*`, `google_*`, `kubernetes_*`
  and `helm_release`; ARM templates (nested deployments, child resources, `languageVersion`
  2.0); Kubernetes manifests (`List` included, JSON or YAML), which is also how the
  **rendered** output of Helm and Kustomize is read; and Dockerfiles. 168 checks: Terraform
  112 (Azure 29, GCP 63, Kubernetes 20), ARM 29, Kubernetes manifests 20, Dockerfile 7.
- **Shift-left parity, not a second rulebook.** A block is turned into the record the live
  scan will hold once it is deployed (`azure_inventory.ResourceRecord`,
  `gcp_inventory.AssetRecord`, a pod spec) and judged by the **live check's own function**,
  read from the live registries. The IaC finding carries the live id (`AZ-STG-01`,
  `GCP-SQL-02`, `K8S-POD-01`) and its severity and compliance, CIS included only where the
  live mapping holds it. Checks with no live counterpart (Dockerfile hygiene, an unpinned
  image) carry `IAC-` ids and no framework citation. `GCP-STG-03` is not an IaC check: a
  file can only say "enforced" or "inherited", so it could never fail.
- **Not established is neither a pass nor a fail.** Every value the parser does not evaluate
  is an `Unresolved` (a variable, a reference out of the module, a `dynamic` block, an ARM
  `parameters()` expression, a provider default that changed between majors with no major
  pinned); the record handed to a live check records any read of one, and that verdict is
  reported as not established, never gated. A setting made by a **separate block** counts
  (`azurerm_storage_account_network_rules`, `azurerm_network_security_rule`, bucket and key
  IAM members, `data "google_iam_policy"`). An NSG rule left unresolved is probed at its most
  restrictive (deny-all at its priority), so a literal open port it cannot shadow still
  fails; project metadata outside the module is decided over every value it could hold.
- **Coverage gaps make the gate incomplete (D5).** Bicep source, an unrendered Helm chart, a
  Kustomize overlay (its patches are not judged as whole manifests), an Ansible playbook,
  Terraform JSON, a YAML alias bomb, and any IaC file that does not parse are reported as
  gaps; with no policy the run exits 2, and a declared block-mode policy blocks. The AWS path
  had the same hole: a CloudFormation template that failed to parse was a warning and a
  skip, and is now a gap. `--exclude` leaves a path out deliberately and the gate record
  lists it. Helm and Kustomize are never run (they would execute customer templates in the
  gate) and a remote chart or module is never fetched; both are noted.
- **The HCL parser** is built on `aws_codetocloud`'s brace walker (`parse_tf`,
  `tf_reference`), parses every `.tf` file in this repository (a test holds that), and
  raises rather than guesses on text it cannot walk. The AWS extractor is unchanged.
- **Checkov and KICS rule ids** (`engine/cnapp_iac_rulemap.py`): 77 Checkov and 71 KICS ids
  mapped to the MonitorCloud control they decide, each verified on 2026-11-11 against the
  published catalogues (Checkov's policy index and check source; KICS's query catalogue,
  `metadata.json` and `query.rego`). Only a rule whose firing implies the control fails is
  mapped; broader ones (KICS's public-storage rule, Checkov's private-cluster-only AKS rule,
  the halves of `AZ-AI-01`, a stricter TLS rule) are left out and named. `aws_ingest` now
  takes Checkov, KICS and MonitorCloud IaC SARIF in the SAST lane (they were dropped as
  "non-advisory") under the MonitorCloud id, and one control at one line from several engines
  converges on one row. The scanner's SARIF lists each rule's engine equivalents.
- **Code-to-cloud for Azure and GCP** (`engine/cnapp_codetocloud.py`): an ARM resource id or
  a Cloud Asset Inventory name is traced to its `azurerm_*` / `google_*` block or ARM
  resource by exact name and scope (a literal resource group, project, zone or location that
  disagrees excludes a block), a distinctive tag, or a name template that pins at least four
  characters. Ambiguous is no answer and **type alone never matches**. Wired where the AWS
  mapping is: `code_remediations` for a non-AWS scope and `GET /scopes/{uid}/code-remediations`,
  read by a scope-aware Code Fixes screen. Advisory only (no source patch is synthesised for
  these clouds), so a proposal names the file and line, never a guessed diff.
- **The IaC gate action** takes an `exclude` input and documents the new formats and exit 2.

### Fixed — connector resolution (AccuKnox parity P0.10)

- **False resolve.** `resolve_stale` treated a finding that was still present but no
  longer ROUTED (rule disabled or deleted, connector switched off, severity under the
  floor, FAIL → WARN) as fixed: the ticket was resolved, a resolve notification could go
  out, and the next match filed a second "reopened" ticket. Presence is now read from the
  scan (`present_dedup_keys`), not from routing.
- **False open.** The hub's synthetic checks (`VULN-ING*`, `THREAT-ING*`, `MAL-0x`,
  `EDR-02`) counted as covered only while present, so once the last reachable CVE was
  patched their tickets could never resolve. They are covered whenever their plane was read.
- **ServiceDesk Plus digests** raised on every scan (`render_digest` had no SDP branch).

### Added — named registry kinds and include/exclude patterns (P0.7)

- **Five more registry `type`s over the one Registry v2 Bearer dance** — `gar` (Google Artifact
  Registry), `quay`, `artifactory` (alias `jfrog`), `nexus` and `dtr` (alias `msr`). Their vendor
  rules are data in the new pure module `hub/aws_registry_kinds.py`: host rules
  (`LOCATION-docker.pkg.dev`), accepted usernames (`_json_key` / `_json_key_base64` /
  `oauth2accesstoken`; Quay robots `namespace+robot`), Artifactory and Nexus layouts
  (`config.layout`; the API path before `/v2/` is `api_base`), and whether a catalog exists.
  GAR needed no RS256 signing after all: the registry's own token realm takes the key as a Basic
  password, so the earlier deferral is gone. A GAR key is shape-checked before it is sent.
- **The token realm is pinned for the named kinds** to the registry's own hostname (plus any
  `config.realm_hosts`): a challenge naming another host is refused before the credential is
  built. The original kinds keep their learned realm; `config.realm_hosts` pins them too.
- **Repository discovery** (`"discover": true`) through `/v2/_catalog`, paged by `Link` on the
  registry's own host, bounded by `max_repositories`, every name validated before it goes into a
  URL. Refused at load where the vendor documents no catalog (GAR, GHCR, Docker Hub, Nexus
  path routing). Tag listings now page too, drop invalid tag names, and report failures.
- **Gaps instead of empty cleans.** A refused, missing, truncated, anonymous or empty catalog, a
  failed tag listing and an unreadable credential are each a `gaps` entry on the scan, which
  reports `complete: false` (and `last_scan.gaps`).
- **`include` / `exclude` patterns** — `{"repositories": [...], "tags": [...]}` regexes,
  `re.fullmatch` over `repository` and `repository:tag`, compiled at load. Tag patterns apply
  before the `newest_n` cut; explicit `images` are never filtered; exclude wins. A pattern that
  can backtrack catastrophically (nested or ambiguous repetition, alternation in a repetition, a
  backreference, more than 3 wide repetitions or 6 optional parts) is refused with a message
  naming it. An include pattern that matched nothing is reported in the scan's notes.
- **A rejected connector is listed, not dropped**: `GET /registries` shows it disabled with its
  `config_error`, scoped to its own workspace (a malformed binding only to an unscoped view).
- Fixed on the way: a registry image's `image_uri` was cut at a `host:port` colon, and a
  non-object `config` or a string `images` crashed or mis-parsed the load.

### Fixed — follow-ups from the 2026-11-09 review (P0.10)

- **The connection re-validation backoff reaches its documented 24 h cap.**
  `hub/cnapp_validate.cadence` clamped the UNAUTHORIZED exponent at 6, so a refused
  connection plateaued at 900 s x 2^6 = 16 h: the defect R-81 fixed in the scan backoff,
  left behind in its sibling. The clamp is now 7 and the cap binds from the 7th
  consecutive refusal. `tests/test_review_followups.py` walks the registry's own backoff
  to the cap; the old test that pinned the 16 h plateau now pins the cap.
- **A deep npm v1 lockfile is inventoried whole, or the scan says why not.**
  `aws_sidescan.parse_package_lock` recursed once per nested `dependencies` level
  (lockfileVersion 1). At ~1,000 levels it raised RecursionError and the side-scan dropped
  every package of the file; deeper than `json.loads` reads, it swallowed the decoder's
  RecursionError and returned an empty inventory with no note, so the file read as a
  project with no dependencies (R-84's defect class, in the side-scan). The walk is now
  iterative and pre-order, as before, and a document too deep to decode is a ValueError
  the side-scan records as a note naming the file.
- **Cross-region coverage: a sweep and a one-region scan no longer resolve each other's
  findings.** Result rows carry no region, so the lifecycle store files a scan's findings
  under the label the scan passes. `--all-regions` passed the region the scanner started
  in, so a later single-region scan of that region resolved findings in regions it never
  looked at, while a sweep could not resolve what a scan of another region had filed. A
  sweep is now filed under `aws_state.ALL_REGIONS` (the hosted fold's `HOSTED_REGION`), and
  its coverage reaches every regional partition. A sweep whose region list could not be
  read ran in one region: the scanner now says so on its coverage manifest
  (`not_enumerable["regions"]`), and both folds file it as a one-region scan
  (`aws_live_scanner.lifecycle_region`; `PlatformService.record_lifecycle`). NOT EVALUATED
  markers still exclude their check from the whole scan: per-region granularity would
  need the region the rows do not carry, so a read denied in us-east-1 also holds open a
  clean eu-west-1 evaluation of the same check. That conservative choice is now
  documented on `coverage_exclusions` and pinned for the CLI and hosted folds.
- **Path searches are bounded per connected component and say what they could not
  settle.** The GCP detection engine (`gcp_cdr.compute_verdicts`) and the Azure, GCP and
  Kubernetes scans' ranked lists (`azure_graph`, `gcp_graph`, `k8s_kiem`) each made ONE
  `cnapp_correlate.enumerate_paths` call over the whole graph, against the Platform
  slice 1 rule. It kept the top 200 paths and 25 routes per (entry, admin) and ran out of
  budget without a word: thirty detections on thirty instances reaching one project
  admin left five off-path and never incidents, and a project whose accounts impersonate
  each other spent the budget another project's detection needed.
  - `cnapp_estate.paths_through` searches only the components holding a detected node,
    each on its own budget, recording only routes through a detected node; a component
    whose pair cap was hit is re-searched node by node (up to `REFINE_LIMIT`). A node it
    still cannot settle is `reachability_complete: false` with a `reachability_note`, and
    a reachable one is escalated rather than read as off-path. The hub's ingest and
    refresh responses carry a `reachability` summary.
  - The scans rank with `cnapp_estate.enumerate_estate`, list the top 200, and state a
    cut-short search or a capped list with `cnapp_estate.ranked_caveat`, carried as a scan
    caveat (Azure and Kubernetes gained `caveats`, as GCP had since R-75) and served by
    `GET /scopes/{uid}/paths`. The path checks are decided by reachability and unchanged.
  - A ratchet in `tests/test_review_followups.py` fails any engine, hub or provider module
    that calls `cnapp_correlate.enumerate_paths` outside `cnapp_estate`.

### Added — single sign-on through OpenID Connect (P0.3)

- **OIDC authorization-code flow with PKCE (S256)** for Okta, Entra ID, Auth0, Google and
  any conforming provider, including an internal one on an air-gapped network
  (`hub/cnapp_oidc.py`, `hub/cnapp_sso.py`, `hub/cnapp_sso_api.py`). The state is
  single-use and bound to the browser by an HttpOnly cookie; the nonce and PKCE verifier
  are derived from that cookie, so the database holds only fingerprints. ID tokens are
  verified with `cryptography` (RS256, ES256): the algorithm comes from our allowlist
  (`none` and HMAC refused), the key from the provider's JWKS (a token naming its own key
  is refused), `iss` exact, `aud`/`azp`, `exp`/`iat`/`nbf` under a bounded skew, `nonce`.
  An unknown `kid` triggers at most one JWKS refetch a minute.
- **Explicit group → workspace-role mappings.** No mapping, no session; roles the IdP
  granted are re-synced at every sign-in and withdrawn when the group goes; a mapping
  can never grant platform superadmin (validation and a table CHECK). Identity is
  (issuer, subject) under a reserved `sso:` username prefix, so an email claim can never
  sign anyone in as an existing local account; claims users can edit are refused as
  mapping keys, and `email` counts only when verified.
- **Break-glass.** A superadmin can require SSO for everyone except named local accounts,
  only with a provider enabled and a superadmin among the break-glass accounts. The R-03
  throttle still applies; the "SSO required" reply comes only after both factors are
  proven and counts as a failure, so it is not a username oracle.
- **Egress**: the IdP is reached through the existing allowlisted
  `aws_layer_fetch.registry_request` (HTTPS, TLS verified, one-host allowlist, byte cap)
  behind the connector SSRF guard; a private-network IdP must be named in
  `CNAPP_SSO_PRIVATE_HOSTS`. No new egress file; NETWORK.md lists the destination.
- **Schema v35**: `sso_idp`, `sso_group_mapping`, `sso_identity`, `sso_login_state`,
  `sso_policy` (SQLite and Postgres twins; created on any open that finds them missing).
- **Console**: "Sign in with …" buttons and SSO error sentences on the sign-in page, and
  a Single Sign-On screen (`/sso`) for providers, mappings and the break-glass policy.
- **Not built**: SAML 2.0, which needs an XML-signature library (owner decision D24 in
  `docs/DECISIONS.md`), and SCIM provisioning.

### Added — a pushed Kubernetes audit feed, so "unused" can be decided (P0.11 follow-up)

- `POST /scopes/{uid}/k8s-audit` (ingest tier): a customer-side forwarder posts batches
  of `audit.k8s.io/v1` events with the window they cover and whether they are complete.
  `hub/cnapp_k8s_audit.py` reduces each batch on arrival to "account used at t" and
  "binding credited at t" facts (schema **v37**: `k8s_audit_activity`,
  `k8s_audit_coverage`); raw events are never stored, because they can carry Secret data.
- The log counts as complete only over the latest contiguous run of windows the forwarder
  marked complete; a later partial batch makes it partial. The worker attaches the
  assembled activity to a cluster scan (`ScanRequest.k8s_activity`), so K8S-KIEM-03/05 can
  now FAIL an idle account or binding on a complete log of 90+ days. With no feed the
  scan is exactly as before. Contract: `deploy/kubernetes/audit-feed.md`.

### Fixed — KIEM: a RoleBinding's namespace-less ServiceAccount subject

- RBAC reads it in the binding's namespace; `k8s_core` keyed it on namespace None, so
  K8S-KIEM-02 missed the account's pods. `effective_subject` applies the authorizer's rule.

### Added — KIEM: unused service accounts and bindings, dangling bindings (P0.11)

- **`engine/k8s_unused.py`** (pure), wired into `engine/k8s_checks` and so into every
  generic cluster scan. Three new checks continue the KIEM numbering, with no CIS
  Kubernetes citation (section 5.1 holds no such recommendation):
  - `K8S-KIEM-03` (LOW): a service account no pod names and the audit log shows unused;
  - `K8S-KIEM-04` (MEDIUM): a binding to a service account, or a namespace's service
    accounts, that does not exist. Decided from the API alone; the message names the
    role a later-created account of that name would receive, and whether it reaches
    cluster-admin. Users and groups have no API object and are never called dangling;
  - `K8S-KIEM-05` (LOW): a binding the RBAC authorizer credited with no request.
- **"Unused" needs evidence.** An account a pod names is in use. FAIL "unused" requires a
  complete audit log (`k8s_unused.AuditActivity`) observing at least 90 days of the
  identity's life, and states the window. No log, an unreadable, partial, short or other
  cluster's log, a young identity, and a creation time not stated all report WARN "not
  established". Use recorded before an account was created (a recreated name) or outside
  the window is not evidence. A configured log that was not read whole is a gap on the
  coverage ledger.
- **No audit log is read yet.** The generic connector holds a cluster token and the API
  serves no audit log, so its scans prove use from pods and report the rest "not
  established". `activity_from_events` defines what counts as use in `audit.k8s.io/v1`
  events (a request as the account, a TokenRequest for it, the binding named in
  `authorization.k8s.io/reason`) for the producer that comes later. The EKS log in
  CloudWatch Logs is a read of the AWS account, so it waits for a cross-scope join. The
  `kubernetes.io/legacy-token-last-used` label is on Secrets, which the reader role never
  lists. The reader role is unchanged.

### Added — scheduled report delivery (P0.6, delivery through connectors)

- **`hub/cnapp_report_schedule.py`** + schema **v36** (`report_schedules`): a report
  template × format × scope (one account, or the workspace's organisation report) on a
  daily, weekly or monthly cadence, mailed as an attachment through an email connector
  (`cnapp_connectors.REPORT_CARRIERS`; a chat, SIEM or ticketing connector cannot carry a
  file and is refused). The attachment is `PlatformService.build_report`'s output byte for
  byte, so every withheld figure keeps its reason.
- **Once per calendar window, retried on failure.** The hourly worker claims each
  schedule's window (UTC day, ISO week, month) with one compare-and-set UPDATE, so a second
  worker or a restart never mails the same report twice; a failed send gives the window back
  and the next pass retries it. The MIME boundary is derived from the content, so a retry
  sends identical bytes.
- **Honest outcomes**: an account with no stored scan is a `skipped` delivery with that
  reason — never an empty report mailed as if it were one; a report over the 15 MB
  attachment cap is refused, never truncated. A connector still used by a schedule cannot
  be deleted (409) rather than silently cancelling the reports.
- Routes: `GET/POST /report-schedules`, `DELETE /report-schedules/{id}`,
  `POST /report-schedules/{id}/enable|send-now` (another workspace's schedule is a 404);
  a "Scheduled delivery" section on the Reports screen.

### Added — DOCX and PDF reports with four templates (P0.6)

- **Pure, stdlib-only renderers**, no new dependency. `engine/cnapp_docx.py` writes a
  WordprocessingML package with `zipfile` and escaped XML. `engine/cnapp_pdf.py` is a
  PDF 1.4 writer: exact xref offsets, standard Helvetica with WinAnsi, wrapping, page
  breaks, and tables whose header repeats on every page. A table row taller than a page
  is split across pages, not clipped.
  - Text cannot become markup in either format. In the PDF, a character WinAnsi cannot
    carry is shown as an ASCII equivalent or `[U+XXXX]`, never dropped, and the document
    ends by counting them.
  - Neither renderer reads a clock: the same input gives byte-identical output.
- **One model, two formats.** `engine/cnapp_doc.py` holds the blocks.
  `engine/cnapp_report.py` builds the four templates: `posture`, `vulnerability-summary`,
  `compliance-mapping` and `pipeline-security`.
  - A withheld grade prints its reason, and an unmeasured figure reads "not
    established: …", never 0 or a dash.
  - An input the hub does not have reads "not available: …": IaC gate records, stored CI
    gate decisions, or anything needing the state store when none is configured.
  - Crosswalk-derived controls carry "via NIST 800-53 X (crosswalk)" and the assessor
    disclaimer.
  - A capped table states the rows shown and the total, and totals count every row. A
    store read that reaches the hub's row limit is reported as a lower bound.
  - The org posture letter is withheld while any account's grade is withheld or any
    active account has never been scanned.
- **Scheduler entry point:** `cnapp_report.render_report(template, fmt, inputs, *,
  scope_label, generated_at) -> bytes`, with `PlatformService.report_inputs()` and
  `PlatformService.build_report()` gathering the inputs.
- **Routes:** `GET /accounts/{id}/reports/{template}.{docx|pdf}` (account gate, auditor)
  and `GET /org/reports/{template}.{docx|pdf}` (workspace-scoped). Both send
  `Content-Disposition: attachment` and `Cache-Control: no-store`. An unknown template or
  format, or another tenant's account, is a 404.
- **Console:** the Reports screen downloads every template in both formats in live mode.
  In sample mode the buttons are disabled and say why.
- `tests/test_zero_telemetry.py` lists the OPC and WordprocessingML namespace URIs as
  identifiers, matched on the full URI.
### Added — P0.5: finding workflow rules and custom statuses (schema v38)

"If a finding matches X, then assign, label, set a custom status, snooze until, file a
ticket or notify", plus a workspace-defined status vocabulary with an audit trail. Every
one of these is an ANNOTATION beside a finding: none can close, resolve or suppress it,
free a connector ledger row, move the posture score, the compliance scorecard or
`--fail-on` gating, or create a waiver (review R-04, plan §8).

- **`hub/cnapp_workflow.py`** (pure) — the match predicate (check / section / severity /
  account / attack path / framework / control / application / owner / label / custom
  status / unassigned), action validation, and `plan()`, the ONE evaluation the dry-run
  preview and the real run share. A rule acts on a finding at most once per action (the
  ledger key hashes the action's content), predicates read the annotation snapshot taken
  before the run, and the highest-priority rule wins a single-valued field per run, so a
  label -> match -> label cycle stops and re-running a scan applies nothing.
- **Closure-sounding statuses are refused**, not styled: a status or label containing a
  closure word (resolved, closed, fixed, remediated, done, verified, ...) or a granted
  exception (risk accepted, waived, false positive, won't fix, ...) is a 400 unless it says
  the exception is only requested ("risk accepted pending approval"). Names are ASCII, so a
  homoglyph cannot slip past. A chip in a CSV, a ticket or Slack loses the console's
  styling; a refusal at write time holds in every renderer.
- **Snooze** hides a finding from the default view only, for at most 90 days, and expires by
  itself (a read-time comparison; no write). It is counted everywhere findings are counted,
  and a rule's snooze is not renewed by the next scan.
- **`hub/cnapp_workflow_store.py`** — five tables (`workflow_statuses`, `workflow_rules`,
  `finding_workflow`, `finding_workflow_events`, `workflow_actions`), every one keyed by
  workspace, in `store/aws_state.WORKFLOW_DDL` with Postgres twins; created on any open that
  finds them missing (`aws_state_dialect.sqlite_needs_workflow`), like `hub_health`.
- **Tickets and notifications** go through `cnapp_connectors.dispatch` (SSRF guard, transient
  secret, scrubbed errors) under claim-then-send in the workflow's own ledger; the connector
  must belong to the rule's workspace at write time AND at send time. A finding a connector
  routing rule already delivered is not ticketed twice (the connector ledger is read, never
  written).
- **Routes**: `/workflow/rules[/{id}]`, `/workflow/statuses[/{id}]` (auditor read, admin
  write), `POST /accounts/{id}/workflow/preview` (analyst, optional draft rule),
  `POST /accounts/{id}/workflow/run` (admin), `GET /accounts/{id}/workflow/annotations|actions`,
  `GET|PUT /accounts/{id}/findings/{check_id}/workflow` (annotate: analyst; a status or
  snooze change needs a reason), `GET /org/workflow/annotations`. The worker runs the rules
  after each AWS and scope scan, best-effort.
- **Console** — a Workflow Rules screen (`/workflow`: statuses, rules, dry run, run now) and,
  on Findings, the custom status / assignee / labels / snooze beside the scan-verified state,
  a triage panel with history in the finding detail, and a "show snoozed" toggle. Sample mode
  runs the preview in the browser through `lib/workflow.ts`, pinned to the Python by
  `__fixtures__/workflow_parity.json` (`scripts/gen_workflow_parity.py`).
- **Tests** — `test_workflow{,_service,_api,_invariants,_parity}.py`; the v2 route walk
  (`test_api_v2.py`) now covers `/workflow`. The invariant suite diffs every non-workflow
  table, the payload, the catalog, the summary, compliance and `--fail-on` before and after
  every kind of rule and annotation, and statically holds the workflow store's SQL (and every
  other module's) to the five tables.

### Added — API inventory and OpenAPI spec posture (P6.1 / P6.2, schema v40)

- **One API inventory for every cloud** (`engine/cnapp_api_inventory.py`): each API front
  door in one shape: hosts with base paths, exposure, auth modes, unauthenticated and
  key-only routes, throttling, WAF, TLS policy, access logging, and the backend each route
  reaches by its graph node id. A property the read does not carry is `null` with its
  reason in `not_established`, never a default; `issues` counts established facts only.
  Every scan block lists its `sources` (read or refused) and the surfaces it does not read
  (Kubernetes Ingress/Gateway objects everywhere; Apigee and Cloud Endpoints on GCP).
  - AWS (`engine/aws_apisec.py`): REST, HTTP and WebSocket APIs, AppSync APIs and Lambda
    function URLs, from the APIGATEWAY / APIGATEWAYV2 sections and the L7 pass, including
    private REST APIs, custom domains (v1 base-path and v2 API mappings) and usage plans.
  - Azure (`engine/azure_apis.py`): API Management services from Resource Graph (new
    `apim` query). Its APIs, policies and backends are child resources Resource Graph does
    not index, and the entry says so. An internal service published through a public
    application gateway is public, and the gateway's WAF verdict is reused.
  - GCP (`engine/gcp_apis.py`): Cloud Run services (ingress, invoker, IAP), HTTP-triggered
    Cloud Functions and API Gateway gateways (new `api_gateways` CAI family, discovery
    schema vendored).
- **Checks.** AWS: `APIGW-06` (internet-facing REST stage with no throttling, stage-wide or
  through a usage plan), `APIGW-07` (TLS_1_0 policy on a REST API or custom domain),
  `APIGW-08` (a method authenticated by an API key alone whose backend's identity reaches
  crown data or admin; decided in CORRELATE over the whole graph, WARN when the backend
  cannot be resolved). Azure: `AZ-APIM-01` (TLS 1.0/1.1/SSL 3.0 on the gateway, applying
  Azure's documented pre-April-2018 default), `AZ-APIM-02` (management-API floor below
  2019-12-01). GCP needed none: unauthenticated invoke, ingress, plain HTTP, SSL policies,
  Cloud Armor and API keys are already checked. New reads `apigateway:GetDomainNames`,
  `GetBasePathMappings`, `GetUsagePlans`, `GetApiMappings` are granted in the CFN role and
  the Terraform module.
- **Attack paths through the API.** A REST or HTTP API route now draws `TARGETS` to the
  function or load balancer its integration invokes, conditioned unless an open route
  reaches it, and every internet-fronted function draws `HAS_ROLE` to its execution role,
  so an unauthenticated route to a function whose role escalates is ranked by the
  unchanged engine (`aws_correlate.py` untouched). The same join now serves ALB Lambda
  targets and function URLs.
- **OpenAPI 3.x / Swagger 2.0 ingest** (`engine/cnapp_openapi.py`), a new `apispec` lane on
  `POST /accounts/{id}/ingest`. Measured before it is read (nodes, characters, depth) and
  refused whole when over; internal `$ref`s followed with a cycle guard, an external `$ref`
  never fetched and reported as a gap. Stored reduced (`api_specs`, schema v40) and bound
  and judged on every read, so a spec posted before its API was scanned is bound by the
  scan that finds it. Bound by server host and base path; a host two APIs share binds by
  base path or reports both candidates as ambiguous. Rules `OAS-01..07`: operations with no
  (or an optional `{}`) security requirement, severity by the bound API's exposure;
  schemes declared but applied to nothing; API keys in the query; sensitive query
  parameters (pagination tokens excluded); deprecated operations still routed (not
  established when the routes were not read); plain-HTTP servers; and operations the spec
  secures that the deployed API serves anonymously.
- **Hub and console.** `GET /accounts/{id}/apis`, `GET /scopes/{uid}/apis` (`scanned` and
  `read` say what an empty list means), `GET /org/apis` (capped, declared). A new APIs
  screen (`routes/Apis.tsx`, logic in `lib/apis.ts`) shows each withheld property's reason
  in its place, every spec's binding (ambiguous and unmatched visibly distinct) and the
  surfaces not read.
- **Fixed on the way** (found by the slice's own review): a WebSocket API was judged route
  by route although only `$connect` carries authorization, so an IAM-authorized one read
  as unauthenticated (AGW2-02 and the internet edge); a REST method with
  `authorizationType` NONE behind a resource policy that admits only named principals or a
  source range was reported as unauthenticated (`APIGW-05` is now NOT EVALUATED there and
  the entry is conditioned); an API whose default endpoint is disabled with no custom
  domain got an internet edge; the APIGATEWAY / APIGATEWAYV2 sections read the API list,
  and the L7 pass read REST resources and HTTP routes, one page only; `APIGW-05` counted
  at most 20 open methods; and a Cloud Run service with
  `run.googleapis.com/invoker-iam-disabled` was not a public entry in the GCP graph.
- **Fixed while regenerating `docs/CHECK_FIRING.md`**: the recording showed an
  unregistered `IAM` FAIL. The golden `empty` estate and the GovCloud scan test answered
  `GetAccountPasswordPolicy` with the model's empty output, an answer AWS never gives, and
  the IAM section crashed on it. Both now answer `NoSuchEntity`, as AWS does. With the
  crash gone the GovCloud test exposed a real defect it had been masking: the account-wide
  IAM reads (IAM-11..15, ORG-01, the AWS-managed policy lookups) were pinned to us-east-1,
  so a GovCloud scan sent them to a commercial endpoint. They now go to the partition's
  home region (unchanged in the commercial partition).
- AWS goldens moved by the new `api_inventory` block in `report.json` and the hub
  projection (empty in both estates, which hold no API), and the `empty` estate's IAM
  section now runs to completion instead of stopping at the crash above.

### P0.9 — DISA STIG, the RBI IT directions, and GovCloud onboarding

- **DISA STIGs, mapped as data** (`engine/cnapp_stig_map.py`, `docs/DISA_STIG.md`
  generated by `scripts/stig_benchmark.py`). Every rule of the Kubernetes STIG V2R6, RHEL 9
  V2R10, RHEL 8 V2R9 and Amazon Linux 2023 V1R5, read from DISA's XCCDF. DISA publishes no
  STIG for AWS itself, and the map says so. Only rules an existing check decides are cited:
  three Kubernetes rules, each narrowed (V-242383 K8S-NS-01, V-242415 K8S-SEC-01,
  V-274884 K8S-RBAC-03/02), as the native `DISA-STIG-K8S` framework. The operating-system
  STIGs decide nothing (their package rules are a gap, the rest blocked on the CIS AL2
  capabilities) and are not registered.
- **RBI.** The 2023 IT Governance Master Direction was repealed on 31 July 2026; it is a
  derived framework labelled superseded (`RBI-MD-ITF-2023`), beside its commercial-bank
  successor (`RBI-CTRRA-CB-2026`), each edge citing its paragraph. AWS goldens moved by
  the two derived scorecards and `crosswalk_version` only.
- **GovCloud onboarding** (`engine/aws_partition.py`). The region's partition decides the
  role ARN (`arn:aws-us-gov:`), the console of the Launch-Stack link, the hub identity
  (`CNAPP_AWS_PARTITIONS`), the regional STS endpoint and the scan region. A partition the
  hub has no identity in is refused before anything is minted, and never denies an account.
  CFN and Terraform build every ARN from `${AWS::Partition}` / `data.aws_partition`. The
  console wizard offers the partition.

### Added — the hub chart runs highly available, with real probes (P10.4)

P0.8's `deploy/helm/overwatch-hub` is the hub's Helm chart; this extends it rather than
adding a second one.

- **`/healthz` and `/readyz`** on the hosted app. `/readyz` answers 200 only while the
  database does, so a pod whose database is gone stops receiving traffic instead of serving
  errors; `/healthz` never touches the database, so liveness does not restart a pod that a
  restart cannot cure. Both are unauthenticated (a kubelet has no session) and say `ok`,
  `ready` or `not ready` — no version, no error text. They are registered before the
  console's history fallback, which would otherwise answer them with `index.html` and a 200
  and make a dead database look ready.
- The hub container's probes move from a bare TCP connect to those two routes, with a
  startup probe that gives a first start's migrations five minutes. `helm test` asks for
  `/readyz` instead of opening a socket.
- **High availability (`ha.enabled`)**: hub replicas behind the Service (rolling, nothing
  taken down first, a PodDisruptionBudget), and the worker as its own `Recreate`
  Deployment. The chart refuses to render it without PostgreSQL — SQLite on one volume
  cannot be shared — and refuses more than one worker on a metered release, because the
  hourly usage record has one sender. Pods now carry `app.kubernetes.io/component`, and the
  Service selects hub pods only, so console traffic never reaches a worker.
- **An opt-in NetworkPolicy**: port 8080 on the hub pods from the listed peers, nothing into
  the worker, and DNS plus a port list out. A connector on an unlisted port fails into its
  delivery ledger, which the README says.
- The default render differs from P0.8's only in those probes and labels (diffed with helm
  3.16.4, also under OpenShift with a metered listing); `helm lint --strict` passes in both
  layouts, and chart-verifier 1.16.1 gives the same 11 passes and 1 skip.

### Added — Azure, Google Cloud and Red Hat marketplace packaging and metering (P0.8)

- **One Helm chart, `deploy/helm/overwatch-hub`**, for every Kubernetes channel: hub and scan
  worker in one pod, restricted-SCC compatible, no ServiceAccount, RBAC or CRD. `helm lint
  --strict` passes, and chart-verifier 1.16.1 passes every check that needs no cluster.
- **Azure Marketplace** (`deploy/marketplace/azure`): a Kubernetes application CNAB
  (`manifest.yaml`, `mainTemplate.json`, `createUIDefinition.json`) billed on the custom meter
  `accounts_under_mgmt` through the Marketplace Metering Service. The token comes from IMDS
  for the extension's own managed identity (`providers/azure_client.MarketplaceMeteringClient`).
- **Google Cloud Marketplace** (`deploy/marketplace/gcp`): a Helm deployer and a v2
  `schema.yaml`. Usage goes to Service Control `services.check` then `services.report`
  (`providers/gcp_client.MarketplaceReporter`), using the mounted reporting Secret.
- **Red Hat OpenShift** (`deploy/marketplace/redhat`): a UBI 9 image variant
  (`Dockerfile.ubi`, still `--no-index` offline) and the certified-chart route. Nothing is
  metered: Red Hat Marketplace closed on 1 April 2025, and Red Hat has no ISV metering API.
- **Metering generalised** (`hub/cnapp_marketplace_metering`, `hub/cnapp_worker`).
  - The worker bills exactly ONE marketplace (AWS, Azure or Google), chosen from the billing
    identity present. None configured is the default and bills nothing; two configured also
    bills nothing, and the worker says why.
  - The same three default-off gates and fail-open rule apply to all three marketplaces.
  - Each delivered hour is recorded in the metering ledger, so a restarted worker does not
    bill it again. A ledger that cannot be read sends nothing.
- **The billable unit now counts scopes.** A completed Azure, GCP or cluster scope scan
  records `scope.active`, and the quantity is the distinct accounts and scopes in the month.
  Before this, an Azure or Google listing would have billed none of the subscriptions or
  projects it scanned. An account moved between workspaces in a month is counted once.
- The AWS listing's unit now says `account-hour`, which is what an hourly `MeterUsage`
  record bills. `tests/test_marketplace_packaging.py` holds the dimension id, name and unit
  equal across the three listings and the code.

### Added — visibility groups inside a workspace (P0.4)

- **Groups control visibility, roles control actions** (`hub/cnapp_visibility.py`). A
  group is a named set of a workspace's accounts and scopes: explicit members (an account
  id, or a scope uid that brings its descendants), account-id globs, and providers. A
  member restricted to groups sees only what they select; a member with no restriction
  sees the whole workspace, so a deployment that defines no group is unchanged.
- **Declined, not approximated: tags and labels.** The hub stores none on an account or a
  scope, so the store refuses a `tags` or `labels` selector and says why. It also refuses a
  glob that matches every account (`*`, `[0-9]*`: at least one literal digit is required)
  and a group that selects nothing.
- **Enforced in the gates.** `account_gate` and `scope_gate` answer a hidden account or
  scope with the same 404, and the same detail, as an unknown one, for every role. The org
  views (overview, findings, attack paths, cross-cloud paths, external surface, threat
  intel, vulns, incidents, data, CIEM, compliance, scorecards, projects, controls,
  policies, the copilot) enumerate through `PlatformService._ws_accounts` / `_ws_scopes`,
  so the rows inside a hidden account never reach them. Deliveries, digests and tickets are
  filtered by account; connections by their root scope; a connector's rules and config,
  applications and projects have hidden account ids removed. Registries and admission
  decisions, which no group can select, are withheld from a restricted member and the
  answer says so.
- **A subset says it is one.** A restricted member's every answer carries
  `X-OverWatch-Visibility: restricted`; a roll-up carries a `visibility` block naming the
  groups and stating it is not a workspace total; `GET /me/visibility` feeds a banner shown
  on every console screen.
- **The estate is keyed by the view.** A restricted member's estate is computed over their
  groups only (a path cannot cross into a hidden account's graph) and cached under the
  workspace plus a digest of the groups, so no member is ever served another's.
- **Live.** The restriction is read on every request: set, lifted or edited, it applies to
  a session already open. A deleted group narrows a restriction and never widens it.
- **Whole-workspace acts need an unrestricted admin**: onboarding, cloud connections,
  delivery connectors, entitlements, authored controls and frameworks, members, usage,
  visibility groups, and local-account creation or password reset (a restricted admin who
  could do any of them could lift their own restriction). The last unrestricted admin
  cannot be restricted. A platform superadmin is never restricted.
- **Single sign-on** mappings may assign groups of their own workspace (`group_ids`). The
  most restrictive matching mapping wins; a restriction an administrator set by hand is
  never changed by a sign-in; a group a mapping names cannot be deleted.
- **Schema v39**: `visibility_groups`, `visibility_restrictions`,
  `visibility_restriction_groups`, `sso_mapping_visibility` (SQLite and Postgres twins;
  created on any open that finds them missing).
- **Console**: a Visibility Groups screen (`/visibility`) for groups and restrictions, the
  restricted-view banner, and visibility groups on the SSO mapping form.
- **Ratchet**: `tests/test_visibility_route_walk.py` walks the app's own route table. Every
  account and scope route must 404 a hidden object; no answer to a restricted member may
  name a hidden account, scope, connection or marker; every GET without an object must read
  the caller's visibility or be declared as carrying no account data; every
  workspace-wide write must refuse a restricted admin or be taught why it need not.
- **Granularity, stated**: visibility is per account and per scope that holds a scan. A
  group granting a subscription whose findings live in its tenant's scan shows the
  subscription, not the tenant's findings; grant the tenant to see them. A visible
  account's own configuration that names another account (a cross-account trust) is shown
  as that account recorded it; the other account's scan data never is.

### Added — P2.1: the agentless side-scan reads real filesystems

`aws_sidescan_fs.DissectExtractor` no longer raises on every volume. It reads the root of
an EBS snapshot in pure Python, from the block plane, with nothing mounted or executed.

- **Readers:** ext2/3/4 (`aws_sidescan_ext4`), XFS v4/v5 (`aws_sidescan_xfs`), linear
  LVM2 (`aws_sidescan_lvm`) and GPT/MBR, with shared bounded devices, checksums and the
  `FsExtractor` contract in `aws_sidescan_vfs`. Every metadata checksum the format carries
  is verified, a GPT's CRCs included.
- **Refusals by name:** ext4 `encrypt`, `casefold`, `compression`, `bigalloc` and unknown
  feature bits; XFS `needsrepair`, `metadir` and unknown bits; striped, thin, RAID,
  snapshot and multi-disk logical volumes. LUKS stays unreadable.
- **Root and mounts:** the root is the filesystem holding `/etc/os-release`, and the
  root's `/etc/fstab` mounts are followed on the same volume. A mount the volume does not
  hold is a PARTIAL note.
- **Never a false clean:** unreadable entries, oversized files, walks cut short and
  unmatched mounts are notes, and `sidescan_filesystem` now reports an extractor's notes.
- **Golden images:** six real images under `tests/fixtures/sidescan_fs/` (about 420 KB
  compressed, manifests included), built by `scripts/gen_sidescan_fs_fixtures.sh` with
  e2fsprogs 1.47.2, xfsprogs 6.13.0 and lvm2 2.03.31. They are read byte-identically to
  the source trees.
- **Adversarial and fuzz tests:** `tests/test_sidescan_fs_hostile.py` covers crafted
  hostile structures with their checksums recomputed, plus a byte-mutation fuzz with a
  watchdog.
- **Decision D25 (open):** Fox-IT's `dissect` readers are AGPL-3.0-or-later. Shipping them
  is the owner's call; `tests/test_decisions.py` keeps them out until then.
- **CIS Amazon Linux 2:** 199 recommendations were blocked on reading the filesystem. That
  capability now exists, and P2.2 builds their checks; until then the rows stay BLOCKED.

### Added — AI-SPM on Azure and GCP (AccuKnox parity P5.1)

- **Azure (`engine/azure_ai.py`, AZ-AI-02..12):** Azure OpenAI / Foundry accounts (keys,
  networks including an IP rule admitting the internet, CMK when classified, request-log
  diagnostic settings), each model deployment's content filter, Machine Learning
  workspaces / Foundry hubs (public access, high-business-impact flag and CMK when
  classified) and AI Search (network, API keys, CMK enforcement). New Resource Graph
  families `ml_workspace`, `search_service`; new Resource Manager reads in
  `azure_arm.READS` (Cognitive Services `2024-10-01`): `deployments`, `raiPolicies`,
  `diagnosticSettings` on an AI account, every one a `.../read` of configuration.
- **A content filter is judged per deployment and as configured.** The policy is named
  on the deployment, never assumed from the account; a harm category or prompt shield
  off or non-blocking, or asynchronous completion filtering, is a FAIL; a PASS says it is
  a configuration statement, not a measure of filtering. No policy named, or one the
  listing does not hold, is a WARN.
- **GCP (`engine/gcp_checks_ai.py`, GCP-AI-16..20):** public Vertex AI endpoints, the
  identity a deployed model runs as (unnamed is NOT ESTABLISHED, never clean), public
  Vector Search index endpoints, CMEK on Vector Search indexes and feature stores. New CAI
  families `vertex_index_endpoints`, `vertex_indexes`, `vertex_feature_stores`; their
  schemas are vendored by `tests/_gcp_discovery_refresh.py aiplatform.v1` (same upstream
  revision, new roots only).
- **Fixed: every v2 Workbench instance FAILED nine GCP-AI checks** whatever its settings.
  CAI documents `notebooks.googleapis.com/Instance` in the v2 shape (`gceSetup`), and the
  checks probed the v1 fields; the record's own shape now decides what is read.
- **The AI blast radius on both graphs:** AZ-AI-13/14 and GCP-AI-21/22 — an AI resource's
  identity reaching an administrator or a classified store, decided by reachability from
  the resource (never off the capped ranked list). No ingress is drawn, so the ranked paths
  and every AZ-PATH / GCP-PATH row are unchanged. New node kinds `AzureAIServicesAccount`,
  `AzureMLWorkspace`, `AzureSearchService`, `VertexAiEndpoint`, `VertexWorkbenchInstance`.
- **Not built, and why:** Copilot Studio agents are in Resource Graph's
  `PowerPlatformResources` table, but reading it needs an Entra directory role (AI Reader
  or Global Reader) on the scanner's principal, a new consent, and an unreadable table
  answers empty rather than refused. Content-classification DSPM for Azure Blob and GCS
  needs a separate opt-in data-plane principal, new data-plane egress hosts and a
  scope-keyed classification store; it stays tag-based here.

### Fixed — the scanner engine builds ARNs in the scan's partition (P0.9 follow-up)

P0.9 onboarded GovCloud end to end; the engine still wrote `arn:aws:` wherever it built an
ARN itself. None of it failed loudly. In a GovCloud scan a Macie crown bucket and Access
Analyzer's public finding on it became two nodes, so the internet → crown path did not
exist; a role's `s3:GetObject` grant never matched the read probe, so no `CAN_READ_DATA`;
DynamoDB refused the tag read by a commercial ARN, so a confidential table was never
classified; COG-06 PASSED on an anonymous role holding GovCloud `AdministratorAccess`;
an HTTP API fronted no Lambda; instance and bucket nodes were keyed by ARNs that do not
exist; the ASFF export carried a `ProductArn` Security Hub in GovCloud rejects.

- `AWSLiveScanner.partition`, decided once per scan: seeded from the region
  (`scan_partition`, on `aws_partition.partition_for_region`, with the air-gapped
  partitions the hub refuses still named correctly for a scanner run inside them) and
  settled in `run()` from the caller identity's ARN. `_iam_partition()` returns it rather
  than re-deriving from `self.region` per call.
- Every engine site that BUILDS an ARN uses it (graph keys for instances, S3, DSPM stores,
  the GuardDuty and CloudFront S3 joins, Macie crown jewels, Access Analyzer's bare-name
  fallback, the AWS-managed admin policies COG-06 compares, the TLS-deny bucket ARN, the
  ASFF `ProductArn`, the remediation boundary ARN). Pure modules take the partition from
  the ARN beside them: `aws_effperm`'s account root from the caller, `aws_shadowai`'s role
  from the session, `aws_dataflow`'s export bucket from the snapshot, `aws_malware`'s
  bucket from the finding, `aws_cdr`'s synthesized bucket from the graph (or a passed
  `partition`). Every site that MATCHES one accepts any partition (`aws_vectorstore`'s
  wildcard root, `aws_codetocloud`, `aws_remediate`, `aws_ingest`, `aws_pr_remediation`).
- `tests/test_govcloud_scan.py`: the golden `exposed` estate moved into us-gov-west-1, plus
  the data plane the joins need; every GovCloud assertion fails on the previous engine.
  `tests/test_arn_partition_literals.py`: a ratchet that fails on a new `arn:aws:` string
  literal in `engine/` outside a reasoned allowlist (remediation and documentation text
  only). AWS goldens unchanged.

### Added — the overwatch-scan runner and secrets detection (AccuKnox parity P1.1 / P1.4)

- **Licence review first** (`docs/SCAN_RUNNER_LICENSES.md`). Opengrep (LGPL-2.1), Gitleaks
  (MIT), Trivy, Syft and Checkov (Apache-2.0) ship in the image. The Semgrep registry rules
  (Semgrep Rules License: internal use only, no distribution) and the `opengrep-rules` fork
  (Commons Clause) do not, and are never fetched: Opengrep runs MonitorCloud-authored rules
  only (`deploy/scan-runner/rules/opengrep/`). KICS is deferred for packaging (no release
  binaries after v2.1.20), not licensing.
- **`deploy/scan-runner/`**: a Dockerfile on a digest-pinned base, every engine pinned by
  version and sha256 in `engines.lock` and verified twice (on download, and inside the
  build before anything is unpacked); `fetch_artefacts.sh` + `build.sh --offline` build it
  with no network. No `curl | sh`, no index installs.
- **`engine/cnapp_scan_runner.py`**, the orchestrator (stdlib only, standalone like the
  pipeline auditor): runs eleven engines (SAST, secrets, IaC, CI/CD, SCA, SBOM; repository
  and image modes), normalises to SARIF 2.1.0 / CycloneDX and posts each document once to
  `/api/accounts/{id}/ingest`. An engine that is missing, fails, times out or writes
  unparseable output is posted as a gap (`executionSuccessful: false`, a notification
  naming it) and the run exits 2 (D5); `--fail-on` gives 1. HTTPS only, TLS verified, no
  redirect followed, the token never in argv, a log line or an engine's environment.
- **Secrets (P1.4)**: gitleaks with `--redact` (behaviour verified in the 8.30.1 source),
  plus MonitorCloud's own rules `OW-SEC-01..07` for Kubernetes Secret and ConfigMap
  manifests, workload and compose env, Terraform, CloudFormation, Helm values and
  Dockerfile `ENV`/`ARG`; Trivy's secret scanner for images. Detection only, never
  verified against the service (D20). The value never reaches the hub: the runner keeps a
  preview (at most a fifth of the value), the length, the entropy and a salted HMAC for
  dedup, builds secret documents field by field, strips snippets from every SARIF (Checkov's
  carried the passwords), and sweeps every document for every recovered value before it is
  written or posted.
- **Hub**: `aws_ingest` routes `opengrep`, `checkov`, `kics`, `trivy-misconfig` and the
  secret scanners to the SAST lane (Trivy's CVEs stay in the CVE lane), and
  `redact_sarif_for_ingest` strips snippets, fixes and embedded contents from every SARIF
  and rebuilds secret-scanner results from an allowlist before parsing or hashing, so a
  gitleaks SARIF posted by any other CI step stores no value either. A run reporting
  `executionSuccessful: false` is recorded as `INCOMPLETE` in the ingest ledger and the
  response carries `complete` / `coverage_gaps`.
- **Section H** of `tests/test_zero_telemetry.py` (plan §8): the runner may start
  processes only in `_default_exec` and reach the network only in `_default_post`, never
  with a shell, and nothing the hub runs may import it. The hub's `EGRESS_ALLOWLIST` is
  unchanged. Tests: `tests/test_scan_runner.py` (a loopback HTTPS hub, real engine output
  captured from the pinned engines as fixtures) and `tests/test_scan_runner_image.py`.

### Fixed — a workflow ticket is a row of the connector's delivery ledger (P0.5 follow-up)

A ticket filed by a workflow rule (P0.5) was recorded only in the workflow's own ledger.
The workflow already declined to file a finding a connector routing rule had ticketed,
but not the reverse: a routing rule matching later filed a **second ticket** for the same
finding in the same tracker, and ticket status sync (P0.1) and `/accounts/{id}/tickets`
never saw the workflow's ticket at all. Now the workflow claims the connector-ledger row
under the routing rule's own key (connector + finding) before it sends: one ticket per
finding per tracker whichever path files first, a failed one retried on its own row, a row
another delivery holds recorded as a noop with that row's status. The row carries no rule
id, so the coverage-gated auto-resolve frees it when the finding goes but sends no resolve
message no rule asked for. `tests/test_workflow_invariants.py` still compares every other
ledger row byte for byte and now also proves each added row is the twin of a ticket the
workflow sent.

### Added — model-file scanning breadth and a CI path (AccuKnox parity P5.3)

- **`engine/cnapp_modelscan.py`**: a stdlib-only static reader for the model formats people
  ship. It never unpickles, imports, evaluates or loads a framework, and a test says so
  structurally (no deserializer, framework, process or network import; no `eval`, `exec`,
  `getattr`, `.load()` outside `json`). Rules `OW-MDL-01..17`.
  - **pickle / joblib / PyTorch** (zip, legacy five-pickle, legacy tar): its own bounded
    opcode interpreter models the stack, the marks and the memo the way `_pickle.c` does, so
    `STACK_GLOBAL` is resolved through `MEMOIZE`/`BINGET`, decoy strings and protocol-1
    string operands. The opcode table is pinned to `pickletools.opcodes`, the walk to
    `pickletools.genops` over 185 real streams in every protocol, and resolution to what CPython's own
    pickler emits (it memoizes a module string and fetches it back for the next global,
    which a "last two strings" tracker gets wrong on ordinary pickles). Dangerous callables
    (`-01`), names decided at load time and `EXT` (`-02`), anything outside the
    reconstructors a model needs (`-03`, a WARN, never clean); dotted names are judged
    component by component; every pickle in a stream is read; pickles nested in byte
    strings are scanned.
  - **Keras** (`.keras`, `keras_metadata.pb`): Lambda bytecode (Keras 3 `__lambda__`, Keras 2
    `function_type: lambda`), modules outside Keras, `get_file` and file-touching
    `TFOpLambda` functions. **TensorFlow** (`saved_model.pb`, frozen `.pb`): file, network
    and PyFunc ops in the graph and every library function (checkpoint ops are not
    flagged). **ONNX**: external data escaping the model directory, custom operator domains
    (not `ai.onnx*`, not ONNX Runtime's built-ins, not a model-local function), absurd
    shapes. **safetensors** (header): length, JSON, duplicate keys, dtype × shape, overlaps,
    holes, unindexed trailing bytes; `__metadata__` is never echoed. **GGUF** (v2/v3, both
    byte orders): every count and length against the bytes that remain, `n_dims`, type ids,
    alignment, and `tokenizer.chat_template*` for the CVE-2024-34359 template-injection
    shape. **NumPy** object arrays. **zip / gzip / zlib / bz2 / xz / tar**: path traversal and
    links (`-15`), decompression bombs (`-16`), members dispatched by name and (in a tar)
    by content, a zip appended to another format scanned too.
  - **Bounds** on bytes read, header and string size, structural entries, archive members,
    member size, inflated bytes, compression ratio, nesting depth, opcodes and stack+memo.
    No reader allocates by a declared length (a `tracemalloc` test feeds each a terabyte
    claim). Hitting a bound is NOT EVALUATED, never clean.
  - **Stated gaps**: legacy Keras `.h5` (HDF5 is not parsed; every one is NOT EVALUATED),
    TorchScript code, `.pbtxt`, GGUF v1, lz4, joblib's in-stream array bytes, Git LFS
    pointers.
  - **Adversarial review, fixed with regressions** (`test_r1..r17`): findings past the
    per-file cap were dropped before the verdict was computed, so 200 harmless globals
    could push an `os.system` from MALICIOUS down to SUSPICIOUS; junk before a `.keras` zip
    hid it from the scan but not from Keras (zipfile reads past it); a zip appended to a
    pickle, and a pickle whose first bytes also pass as a safetensors header, were read as
    one format only; a tar member was judged by its name, not its bytes (a hard link gives
    a model's name to any member); a file whose name claims a format its bytes do not match
    read as "not a model"; compressed pickles (zlib/joblib, bz2, xz) were unread; a FIFO
    would have been opened; an unreadable directory vanished from the walk; overlapping zip
    entries are a WARNING in Python 3.12's zipfile, so the exception path never fired (found
    by a 52,800-mutant fuzz, whose deterministic slice is now a test); and the gadget list
    grew (`pathlib` write methods, `idlelib`, `lib2to3`, `pip`, `doctest`, `unittest`,
    `logging.config`, `uuid` internals).
  - **Finishing pass, fixed with regressions** (`test_r19..r23`): the tree walk chose files
    by NAME only, so a repository whose one pickle was called `weights`, `model.dat` or
    `model.pkl.gz` scanned zero files and was a complete, clean run. The walk now also
    reads the first 512 bytes of every regular file its name did not select and scans the
    ones that open as a pickle, a GGUF file or a NumPy array; a model under one
    compression suffix is selected by name. A protocol-0 pickle named `m.pb` read as "some
    other protobuf", UNKNOWN and complete: the bytes now win over every name, and bytes no
    format claims are probed as a pickle (kept only when a loader would act on them, so a
    text file that begins with an opcode letter is neither a finding nor a gap). A symlink
    to a model outside the tree was a note nobody saw: it is NOT EVALUATED now, and a link
    to a file inside the tree (the Hugging Face cache layout) is scanned. Skipped
    dependency directories (`vendor`, `.venv`, `node_modules`, ...) are stated.
  - **Bounds that could be talked past, fixed with regressions** (`test_r24..r27`): the
    zip member bound read the end record's entry count, which `zipfile` ignores (it parses
    directory records until the declared size is used up), so a directory of 300,000
    records declaring one was walked in full and was a complete scan; the records are now
    counted from their own length fields before `zipfile` sees them, for an appended zip
    too. A pickle nested in a byte string that ran out of opcode budget before its
    `os.system` was INERT and complete: a bound reached inside a nested pickle is NOT
    EVALUATED (its parse failures still are not gaps). The nested-candidate list and the
    tree walk's gap list are capped, with the remainder counted. A negative pax `size` in
    a tar stops the walk as malformed.
  - **What it refuses to do**: load, import or execute anything; follow a link out of the
    tree; open a FIFO or device; open every zip and tarball in a source tree on content
    alone (archives are selected by name); call a file clean when a bound, a gap or an
    undecoded compression stopped the read; and judge what the weights contain.
- **MART-04 (D10)** reads the same ranged 8 MB `s3:GetObject` under the same opt-in policy,
  now through the new reader: a SageMaker `model.tar.gz` is scanned instead of "could not
  be parsed as a pickle stream", a checkpoint whose zip directory is past the read is walked
  from its local headers, `ContentRange` supplies the real size, and a reference not
  established safe is a `WARN`. No new check id, action or schema change. D10 records it.
- **CI path**: the overwatch-scan runner gains a `model-scan` engine (`--models DIR`, or
  `OW_MODELS`), run by path with `python3 -I` like the pipeline auditor and staged into
  the image by `build.sh`. A finding gates `--fail-on`; a file not fully evaluated makes the
  run exit 2. The hub routes `overwatch-modelscan` to the SAST lane (`aws_ingest`).
- Tests: `tests/test_modelscan.py`, `tests/test_scan_runner_models.py`, and MART-04 cases in
  `tests/test_modelartifact_wiring.py`, over fixtures built at test time by
  `tests/_model_fixtures.py`. Pickles are written with the stdlib `pickle` module and never
  loaded. PyTorch, Keras, ONNX and TensorFlow files are hand-built from their layouts and
  protobuf field numbers (none of those frameworks is in the test image); the ONNX wire
  reader is also checked against `google.protobuf`'s own encoder.

### Fixed — global AWS services are read in the scan's partition (P0.9c)

The P0.9 follow-up put every ARN in the scan's partition, but not the clients. The global
services (Organizations, IAM for IAM-13/15 and ORG-01, the Account API, Route 53, Route 53
Domains, CloudFront, and WAFv2's CLOUDFRONT scope) were all built in us-east-1, which is in
the commercial partition. Against real GovCloud or China, those reads went to commercial
endpoints with sovereign credentials and were refused. The refusal then read as "this
account is not a member of an AWS Organization", an ABSENT support role, or an empty
Route 53. Even an unpinned CloudFront client built in us-gov-west-1 is resolved by the SDK
onto `cloudfront.amazonaws.com`. P0.9's "no client left GovCloud" assertion ran the IAM
section in one region, so it saw none of this.

- **`engine/aws_partition.py`** now holds `GLOBAL_HOME`, which gives the region each global
  control plane answers in, per partition.
  - Values: commercial us-east-1; GovCloud us-gov-west-1; China cn-north-1 for IAM and
    cn-northwest-1 for the rest.
  - Source: the pinned botocore's `endpoints.json`, the `credentialScope.region` of
    `partitionEndpoint`.
- **`NOT_OFFERED`** lists what a partition lacks, each entry with its reason, checked
  against AWS documentation:
  - GovCloud: CloudFront, the Account API, Route 53 Domains, WAF's CLOUDFRONT scope and
    ECR Public;
  - China: Route 53 Domains and ECR Public.
- **`UNCERTAIN`** holds the one row where the documentation disagrees with itself: WAF's
  CLOUDFRONT scope in China. That read is attempted in cn-northwest-1, and a refusal is
  reported as a gap.
- **`client_region()`** raises `ServiceNotOffered` before any client is built. A partition
  the table does not hold (the air-gapped ones) uses the scan's own region.
- **The scanner** reads every pinned global client through `AWSLiveScanner._home`. A
  service the partition does not offer becomes `_not_offered`: one NOT EVALUATED INFO per
  check it costs, worded "`<service>` is not offered in partition `<p>`", plus a
  `CoverageManifest.note_not_offered` ledger entry. The ledger entry is not a denial, so
  nothing joins `missing_actions`. Both are written once per scan. A not-offered service is
  never a PASS and never an error. In GovCloud the CloudFront axis of L7 exposure
  withholds the EXPOSURE-02 all-clear in every region.
- **`--all-regions`** sweeps only regions in the scan's partition. A DescribeRegions answer
  that names no region of the partition counts as no list, and is recorded as
  `REGION_LIST_UNREAD`.
- **Adversarial review: R53-06 built clients from the region inside a DNS name.**
  - A GovCloud zone aliasing a commercial ELB or Beanstalk name was checked against
    commercial endpoints.
  - A GovCloud `head_bucket` on a commercial bucket's name answers 404, which was reported
    as a CONFIRMED takeover.
  - A target in another partition is now a WARN, "not evaluated", and no client is built.
  - GovCloud targets now parse; the region pattern required two words.
  - China's `.com.cn` and `.cloudfront.cn` targets are classified. They used to fall
    through to "not dangling" and count toward the PASS.
- **Hub:** a GovCloud scan already started in the account's home region (P0.9), and a test
  now runs the default spec (every section, every region) and confirms no client leaves
  GovCloud. The worker's `connection_health` row recorded us-east-1 for every account; it
  now records the account's region.
- `list_org_accounts` (CLI `--org`) asks Organizations at its home in the region's
  partition.
- **Tests** are in `tests/test_govcloud_scan.py`:
  - the table is re-derived from botocore's data and resolved through its endpoint ruleset;
  - full default-section scans in GovCloud and in China, where every client built must
    resolve to a host in the partition;
  - every skipped service yields its INFO and its ledger note;
  - commercial and air-gapped control cases, `--all-regions` and R53-06.

  The hub test is in `tests/test_govcloud_onboarding.py`. The AWS goldens are unchanged.
  Nothing has been run against a real GovCloud or China account.

### Fixed — two false answers found by the GovCloud work (P0.9c follow-ups)

- **ACCT-02 FAILed when the read failed.** Only `ResourceNotFoundException` means "no
  security alternate contact"; a throttle, a server error or an endpoint that did not
  answer fell through to the same FAIL. They are NOT EVALUATED now, named as a failure
  (a denial still records the missing action). ACCT-01's message no longer calls every
  failure a denial.
- **ECR Public was read in the scan's own region.** It answers only in us-east-1 and
  us-west-2, so a commercial scan run from any other region reached a host that does not
  exist and said nothing: no repositories, no gap. Both regions are read now, whatever
  region the scan runs in (the documentation does not say every repository lists from
  one of them, and quotas are per Region), and ECRPUBLIC runs once under `--all-regions`.
  A us-west-2 repository's resource carries its region (`name@us-west-2`); us-east-1 keeps
  the bare name, so existing findings keep their keys. A region, or a repository policy,
  that could not be read is a stated gap; "no policy" stays silent.

### Added — P2.1b: the side-scan runs from the live scanner, and reads Amazon Linux 2's rpmdb

Before this, `--side-scan` could not produce a result in a real scan: the SIDESCAN
section's default opener raised "integration-only" for every instance. And an Amazon
Linux 2, RHEL 7/8 or CentOS 7 host had no package inventory, because their rpmdb is a
Berkeley DB hash file nothing could read.

- **The live opener** (`aws_sidescan_ebs.LiveSnapshotScan`). Per target instance: find the
  root EBS volume, take a snapshot of it, read it through the EBS direct APIs, open it with
  `DissectExtractor` and run the existing scan (packages → OSV, secrets, malware).
  - **`--side-scan-snapshot-mode existing`, the default, writes nothing.** It reads the
    newest completed snapshot the account already holds of the root volume, needs only the
    opt-in `CnappSideScanReadOnly` grant, and states the snapshot's start time ("the disk as
    it was then"). An instance with no snapshot is NOT EVALUATED. This is the mode the IAM
    files already documented, and the flag they named now exists.
  - **`--side-scan-snapshot-mode create` is the opt-in write**, and it also needs the opt-in
    `CnappSideScanSnapshotOps` grant. It creates one snapshot per instance, born tagged
    `cnapp:sidescan=<this run's random tag>`, and deletes it. Cleanup runs on every exit: a
    normal one, an exception mid-read, a failure while opening, an interrupt while waiting
    for the snapshot, and an interrupt mid-read. A second interrupt during cleanup is held
    until the steps finish, then raised. A CreateSnapshot whose answer never arrived is
    found by the run's tag and deleted. Before each delete, the snapshot's own tags are read
    again, and anything not carrying this run's value is left alone. A snapshot that could
    not be deleted is a WARN with its id and the `delete-snapshot` command. Snapshots an
    earlier run left behind (a killed process) are reported, never deleted, once they are
    older than six hours.
  - **A refusal is a stated gap.** Each of these is a CWPP-04 NOT EVALUATED row naming the
    action, plus a coverage-ledger entry on CWPP-01/02/03/07 for the instances it cost:
    a denied `ec2:CreateSnapshot`, `ebs:ListSnapshotBlocks` or `ebs:GetSnapshotBlock`, or a
    KMS key that refuses the EBS direct API (`kms:Decrypt`). A read that stops part-way
    keeps the findings it made, and the host is marked PARTIAL.
  - **Bounded memory.** The volume is never assembled. `LazySnapshotImage` fetches 512 KiB
    blocks only when the filesystem reader asks for them, holds at most 256 of them
    (128 MiB) and 64 windows of block tokens, refetches an expired token's window once and
    a failed checksum once, and stops at 16,384 fetches (8 GiB) per volume. A volume that
    hits the budget is PARTIAL.
  - Only the root volume is read. The other attached volumes are named in a note.
  - `--side-scan-targets tagged` now selects instances by EC2 tag filters
    (`--side-scan-tag K=V`, ANDed). Before, it silently behaved like `exposed`.
  - The `--side-scan-max` cap now says which instances it left out.
  - Under `--all-regions` each region scans only its own instances, and the report's
    `side_scan` block accumulates across regions instead of keeping only the last.
- **The Berkeley DB rpmdb** (`engine/aws_sidescan_bdb.py`, `aws_sidescan.parse_rpmdb_bdb`).
  A pure-stdlib, read-only reader for libdb hash files (hash versions 8-10, either byte
  order): the metadata page, the bucket map through `spares`, bucket chains and overflow
  chains. Each page is checked against its self-address, type and back-pointer. A value's
  chain must add up to exactly its declared length. An overflow page is used at most once,
  so the output never exceeds the file. Encrypted, checksummed, sub-database, btree, queue
  and unknown-version files are refused by name. Duplicate and blob items are stated.
  Completeness is judged from orphaned live pages, not from the metadata's `nelem`: libdb
  seeds `nelem` with the creator's sizing hint, so it is not a count. A partly readable
  rpmdb returns what it holds and marks the host's inventory PARTIAL.
- **Fixtures from Amazon Linux 2 itself** (`tests/fixtures/rpmdb_bdb/`, about 280 KB,
  rebuilt by `scripts/gen_rpmdb_bdb_fixtures.sh`). They are:
  - the rpmdb rpm 4.11.3 wrote, cut to seven packages;
  - the same records re-written by libdb's `db_load` big-endian, at 512-byte pages with
    one key per bucket, and at 64 KiB pages (headers stored on the bucket page);
  - rpm's Name index re-loaded as a hash, with bucket chains and ~80 buckets;
  - an Amazon Linux 2-shaped ext4 volume holding the rpmdb.

  The oracles are `rpm -qa` and `db_dump`, not this reader. The full 107-package rpmdb of
  the `amazonlinux:2` image was also checked against `rpm -qa` once (not committed: 830 KB).
- **IAM corrections** (`deploy/cnapp-scanner-role.yaml` and `deploy/terraform/scanner-role`,
  kept in parity).
  - The create-mode policy allowed `ec2:DeleteSnapshot` only on snapshots tagged
    `cnapp:sidescan=true`. The code tags them with the scan id, so every delete would have
    been refused, and every created snapshot would have been left in the customer's account.
  - `ec2:CreateTags` was conditioned on a tag the snapshot cannot carry before it exists.
  - `ec2:CreateSnapshot` was granted on the volume only, not on the new snapshot.

  Now: CreateSnapshot is allowed on the volume and on a snapshot the request tags
  `cnapp:sidescan`; CreateTags only as part of that create (`ec2:CreateAction`); and
  copy/share/delete only on a snapshot carrying the tag. None of this ran against real AWS.
- **Guards.**
  - D11's mutating-verb list gains `copy_`. `CopySnapshot` was invisible to it.
  - `aws_sidescan_ebs` declares its reads in `CALL_SURFACE_EXTRA`, so
    `ebs:ListSnapshotBlocks` / `GetSnapshotBlock` are in the call surface.
  - `tests/test_sidescan_live.py` holds every write the module can make to the opt-in policy
    and out of the read-only one.
  - The Terraform parity test no longer reads a Condition key (`"ec2:CreateAction"`) as an
    action.
- **Hardening found in review.** `parse_rpm_header_blob` ignored negative tag offsets, which
  sliced from the end of the store. A block whose stream broke after the answer began, or an
  answer of the wrong shape, escaped as a raw exception instead of poisoning the image. An
  undated snapshot outranked every dated one. Two concurrent scans would each have reported
  the other's in-flight snapshot as leaked. Each has a regression test.
- **Output changes, only when `--side-scan` runs:**
  - the `side_scan` JSON block gains `snapshot_mode`;
  - each `per_instance` entry gains `snapshot_id`, `blocks_fetched` and `complete`;
  - new CWPP-04 rows: snapshot used, volumes not read, leaks, leftovers, the max cap.

  The AWS goldens are unchanged.
- Tests: `tests/test_sidescan_live.py` (the real scanner over `tests/_fake_aws.FakeSession`,
  one of P2.1's golden images served as EBS blocks) and `tests/test_rpmdb_bdb.py` (golden,
  crafted hostile structures, byte-mutation fuzz).

### Added — `overwatchctl`, the platform CLI over the hub API (AccuKnox parity P10.2)

- **`engine/cnapp_ctl.py`** (stdlib only, standalone like the scan runner; run it as
  `python -m engine.cnapp_ctl` or by path): `whoami`, `login`/`logout`, `accounts`,
  `scopes`, `scan trigger|status` (with `--wait`), `findings export` (JSON, CSV, SARIF;
  one scope or the whole organisation), `sbom subjects|snapshots|diff|export` (JSON, CSV,
  CycloneDX), `policies list|get`, `rules list|get|apply` for authored controls,
  correlation rules, workflow rules and custom frameworks, `ingest` and the image `gate`.
  Every verb is a hub route named in `ROUTES`; the hub's RBAC decides, the CLI adds nothing.
  Usage: `docs/OVERWATCHCTL.md`.
- **Credentials, and the gap (D26).** The hub mints no API token. In `idp` mode the CLI
  sends the operator's proxy token as `Authorization: Bearer` (header and scheme
  configurable) and a client certificate for an mTLS proxy; in `local` mode `login` signs
  in with the password and authenticator code and keeps the session in a 0600 file bound to
  that hub's URL, never sent to another. The token comes from `OW_TOKEN` or a 0600 file,
  never argv; argparse no longer abbreviates (`--token X` would have been read as
  `--token-file X`) or echoes unrecognised values, and every line written goes through one
  scrubber. `docs/DECISIONS.md` **D26** records what is missing (personal access tokens,
  service principals, device authorisation) and recommends service principals.
- **Exit codes**: 0 success; 1 a FAIL at or above `--fail-on`, or the gate blocked; 2
  incomplete (D5: a 5xx or 429, a timeout, TLS or connection failure, a refused redirect,
  an oversized or non-JSON answer, a failed page, a list at a cap the hub does not declare,
  a scope never scanned, a scan that errored or outlived `--wait-timeout`, an upload the
  hub recorded as incomplete); 3 the hub refused the credential or role; 4 usage, argparse
  included (its own 2 would read as incomplete); 5 not found.
- **Nothing silently truncated.** An export pages through every active, in-scope scope and
  states its count and coverage (scopes never scanned, covered by an ancestor's scan,
  excluded, failed); a failed page writes no file unless `--partial-ok`, which declares the
  gap; the catalog view declares each capped affected list. Three routes cap without saying
  so (`/sbom/snapshots` 200, `/components` 5000, `/scopes/{uid}/scans` 50): an answer at the
  cap is reported as possibly truncated and exits 2, the caps read from the hub's own
  defaults by a test. `X-OverWatch-Visibility: restricted` (P0.4) is announced on stderr
  and recorded in the export. CSV cells that a spreadsheet would read as a formula are
  quoted, and no hub-supplied control character reaches the terminal.
- **Transport**: HTTPS only, TLS verified (system store or `--ca-file`, never off), no
  redirect followed, a per-operation timeout and a whole-request deadline, a response-size
  cap that refuses an answer whole; `Proxy-Authorization` is refused as the token header
  (urllib puts it on the clear CONNECT). No default host.
- **Plane B**: the CLI is the second Plane B process (NETWORK.md, the parity plan §4).
  Section H of `tests/test_zero_telemetry.py` holds it to one primitive in
  `_default_request`, no process, its own refusing redirect handler and no relaxed TLS;
  nothing the hub runs imports it. Declared in `ENTRY_POINTS`.
- **An adversarial review** (read-only, run against the code in the test image) found one
  HIGH, two MEDIUM and seven LOW; all fixed and pinned in `tests/test_ctl.py`. HIGH:
  `--fail-on` over `--view catalog` read the catalog entry's status, which is the FIRST
  result's for its check, so a WARN-then-FAIL check passed the gate; the gate now always
  judges every result. MEDIUM: an organisation export left out a scope the cloud had
  refused (`denied`) and still called itself complete; `--max-time` bounded only the body
  reads, so a drip-fed header or body held the CLI past it (the request now runs under a
  whole-request deadline). LOW: argparse echoed values it rejected; an apply that stopped
  part-way kept the refusal's code; rows of an unexpected shape were dropped quietly; the
  temporary file had a predictable name; `\r` and bidirectional overrides reached the
  terminal; a JSON-escaped secret escaped the scrubber; `--poll-interval 0` and `nan`
  timeouts were accepted; a float `exit_code` from the gate was taken as a verdict.
- **Hub fix found by the CLI**: `GET /controls` evaluated the workspace's authored controls
  and then listed only the config file's, so a control created through `POST /controls`
  could never be read back.
- Tests: `tests/test_ctl.py` drives every verb through the real `create_hosted_app` in
  process (a bearer-token principal for `idp`, the real session provider for `local`),
  checks `ROUTES` against the app's route table and the parser's verbs against
  `VERB_ROUTES`, and runs the transport against a loopback TLS hub with its own CA.

### Fixed — a finding-catalog entry is its check's verdict, not its first row's (found with P10.2)

Each `finding_catalog` entry kept the status and severity of the FIRST result its check
emitted. A WARN is forced to LOW, so a HIGH check whose first result happened to be a WARN
was catalogued as a LOW warning — and the catalog is what the console's Findings queue,
the HTML report's cards, the severity ranking and connector routing (a rule's severity
floor) read. An entry is now FAIL when any of its results failed, at the most severe
severity any result carried. The AWS goldens moved by exactly this: in the `exposed`
estate S3-01 (account Block Public Access off, a public bucket) goes from LOW/WARN to
HIGH/FAIL and R53-05 from LOW/WARN to MEDIUM/FAIL; nothing outside the catalog changed.

### Added — CI integrations around the overwatch-scan runner (AccuKnox parity P1.2)

**One thin wrapper per platform in `deploy/ci/`** (see `deploy/ci/README.md`):

* a GitLab CI/CD component (`spec:inputs`);
* a Jenkins shared library step (`vars/overwatchScan.groovy`);
* an Azure DevOps step template;
* a Bitbucket Pipe;
* a CircleCI orb;
* an AWS CodeBuild buildspec, with a CodePipeline note;
* a Google Cloud Build step;
* a Harness CI step template;
* the GitHub Action `.github/actions/overwatch-scan`, which runs the full runner.

**What every wrapper does:**

* starts the runner with the same five flags (`--target`, `--hub-url`, `--account-id`,
  `--fail-on`, `--offline`), with every other setting as an `OW_*` variable;
* takes the image as a required input pinned by digest;
* takes the token from the platform's secret store and passes it by environment variable
  only;
* passes the runner's exit code through.

On a Docker host, the wrappers run one shared script, `deploy/ci/common/overwatch-docker-run.sh`.
Azure DevOps, CodeBuild, CircleCI and Jenkins each carry a copy, held byte for byte to the
original.

**Runner 1.1.0** (`engine/cnapp_scan_runner.py`): the contract the wrappers need, and five
defects they exposed.

* **Every setting has an `OW_*` variable**, and an empty value means "not set".
  `--offline` takes `=BOOL`, and `--trivy-cache-dir` is new. A Bitbucket Pipe runs the image
  with no arguments, and a template can pass every setting unconditionally.
* **An unreadable setting is exit 2.** `OW_FAIL_ON=hihg` reached the gate as an unknown
  severity and switched it off silently. Observed with the 1.0.0 image: exit 0 over HIGH
  findings.
* **Engines run in the runner's private work directory.** A CI job starts the runner in the
  checkout, where Trivy reads `trivy.yaml` and `.trivyignore` and Syft reads `.syft.yaml`.
  A committed `trivy.yaml` with `skip-files: ["**/*.tf"]` cut `trivy config` from 8 HIGH
  findings to 1, in a run that reported itself complete. That was observed with the pinned
  0.76.1 in the real image.
* **A CI variable reference the platform never resolved is refused.** Examples are
  `$(NAME)`, `${NAME}`, `$NAME`, `$[[ … ]]`, `<+…>` and `%NAME%`. Azure DevOps leaves a
  missing secret as the literal `$(NAME)`, which passed the token check and would have been
  posted as the bearer token. The same shapes are refused for the salt, since a literal
  salt is a public one.
* **`OW_RUNNER_IMAGE` must be a digest.** The wrappers set it, and an unpinned reference is
  refused before any engine runs. This is the only image check a Cloud Build step can have.
* **An unwritable `--out` is caught before any engine runs.** Found at the end, it had
  raised a traceback, and Python's exit 1 reads as "findings". The process entry point
  (`cli()`) now turns any unanticipated exception into 2.
* **The image has no `CMD`.** `CMD ["--help"]` made a bare `docker run`, such as a Pipe that
  lost its settings, print usage and exit 0.

**The existing actions:**

* **`overwatch-sast-scan` no longer runs a scanner.** Its default was Semgrep's registry
  ruleset `p/security-audit`, under the Semgrep Rules License, which MonitorCloud may not
  ship. It now posts an existing SARIF (`sarif-file`, as the pipeline-audit action
  already used it). Without one, it exits 2 and names `overwatch-scan`. The Semgrep inputs
  carry a `deprecationMessage`.
* **Both actions passed the token on curl's command line** (`-H "Authorization: Bearer …"`),
  readable in the process list of a shared runner. It is now written by a shell builtin to
  a 0600 header file that curl reads with `-H @file`. The token and workspace id are
  checked so that neither can split a header.
* **D5 exit codes in both actions:**
  * an undelivered document, a Trivy failure, or a configuration or integrity refusal is
    now 2, where it was 1, which reads as "blocked";
  * an `ERR` trap turns any unplanned stop into 2;
  * the image-scan gate's own 0/1/2 is unchanged.

**Decision D27 (open):** should the runner image and the wrappers be published under an
MonitorCloud name? Until the owner decides, no wrapper defaults to an image.

**Tests.** `tests/test_ci_wrappers.py` is the conformance test the plan asks for. For each
template it does the following:

1. parses the template (YAML; Groovy by text extraction);
2. renders it as its platform would, with the token supplied from a model of the platform's
   secret store;
3. runs what it runs under a real POSIX shell, with recording fakes for `docker`,
   `overwatch-scan` and `aws`;
4. parses the resulting runner command line with the runner's own parser, and requires the
   same flags and settings everywhere;
5. runs that command line with `cnapp_scan_runner.main` against a loopback HTTPS hub with a
   test CA, so every document must arrive with the secret-store token in its Authorization
   header.

It also asserts the following:

* no token or salt in any recorded argv;
* the image is pinned by digest at every layer, including against `-v=…` option injection
  and newline smuggling;
* exit codes pass through, and docker's 125 becomes 2;
* no masking construct;
* no host and no downloader;
* the air-gapped options are offered and reach the runner;
* every embedded copy of the shared script matches the original;
* MonitorCloud's own pipeline auditor finds nothing in the templates it reads.

Any file or directory under `deploy/ci/`, or any action, that is not registered fails the
test.

A mutation pass applied 22 known-bad edits to a copy of the tree, among them `|| true`,
the token by value, `allow_failure`, `continueOnError`, a dropped flag, a removed image
regex, and a drifted embedded copy. The suite failed on every one, after one survivor
(Harness's image regex, masked by the runner's own check) got a static test.

**What ran outside the suite**, on a developer host with docker, against the real image
(1.0.0's engines with the 1.1.0 runner, pushed to a local `registry:2` for a real digest)
and a recording HTTPS hub:

* **The GitLab job's script line,** read from the component, run in the image with its
  entrypoint cleared and the checkout as the working directory. Exit 1, 7 documents
  delivered with the right bearer token and workspace header.
* **The Pipe form** (no arguments, `OW_*` variables only). Same result.
* **The bare image.** 1.1.0 exits 2; 1.0.0 exits 0.
* **The Cloud Build form** (args). A digest posts; a tag in `OW_RUNNER_IMAGE` exits 2 with
  nothing posted.
* **The shared docker-run script** under busybox `sh` in `docker:27.3.1-cli`, talking to the
  host daemon.
  * Exit 1, 7 documents delivered, results copied out, no container left behind.
  * The token appeared in none of 257 process-list samples.
  * A tag exits 2. A digest that does not exist (docker 125) exits 2.
  * An unreachable hub with findings at or above `fail-on` exits 1. This is D5's "a breach
    is still a breach", now pinned by a test. The READMEs therefore say to let findings
    through with `fail-on: none`, never by allowing exit 1.

**No real GitLab, Jenkins, Azure DevOps, Bitbucket, CircleCI, CodeBuild, Cloud Build or
Harness instance has run a template.** Their interpretation is modelled, not observed. Each
README says what is assumed.

### Fixed — the scanner did not recognise EC2's refusals as denials (found with P2.1b)

EC2 refuses with `UnauthorizedOperation`, not `AccessDenied` (SNS says
`AuthorizationError`). The scanner's denial test knew only the AccessDenied family, so a
refused EC2 read was handled as an ordinary failure: the coverage ledger never named the
action it was missing, and an operator reading "what would unblock this" was told nothing.
The hub worker and the EBS side-scan already knew the EC2 codes; the three now agree
(`AWSLiveScanner.DENIED_CODES`, pinned against both). `AuthFailure` (credentials EC2 could
not validate) stays out on purpose: it is not a missing permission.

### Added — P2.2: CIS Amazon Linux 2 decided from the snapshot's filesystem

- **`engine/aws_cis_al2_fs.py`** reads the side-scan's filesystem (P2.1) against CIS Amazon
  Linux 2 v4.0.0: **221 recommendations moved from blocked to decided**, so the benchmark
  is **256 of 287** decided (was 35). Nine checks, `AL2-FS-01..09` (SSH; kernel parameters
  and modules; mounts; authentication policy; accounts; audit; logging; file permissions;
  platform hardening), each emitting one row per recommendation with its number and the AL2
  shell that fixes it. The catalogue goes **591 → 600** checks. They run inside `SIDESCAN`
  (`--side-scan`) for hosts whose `os-release` says Amazon Linux 2; any other host gets an
  `AL2-FS-00` "not assessed" row, never an empty result.
- **What a disk image may claim.** The mapping gains a `CONFIGURED` verdict: 94 rows whose
  audit reads running state are decided on their durable configuration only (sysctl.d,
  fstab and mount units, audit rules.d, the SELinux config), and every finding says
  "configured on disk". Thirteen rows that read only running state stay `BLOCKED` on
  `RUNTIME`; nine judgements the benchmark hands to a person are `SITE_POLICY`; two need the
  distribution's repository metadata (`REPOSITORY`); one is a stated gap. `docs/DECISIONS.md`
  **D28**.
- **Parsers follow their tools, not grep.** sshd: case-insensitive keywords, first value
  wins, `Include` in place (globs, relative paths, Match context restored after it), `Match`
  blocks judged separately and `Match all` applying to every connection. sysctl: systemd's
  directory precedence and lexical order, an unlinked `/etc/sysctl.conf` not established.
  modprobe: the first `install` command, and the blacklist. fstab: option order, `noauto`,
  `user`, a `/etc/systemd/system` mount unit or drop-in overriding the line, systemd's own
  `/dev/shm`. PAM `include`, faillock arguments over `faillock.conf`, sudoers `includedir`
  skipping names with a dot. Unset keywords take the tool's documented default; a default
  that changed between releases is "not established". An unreadable file, an unlistable
  directory or a path under an fstab mount the snapshot does not hold decides nothing.
- **No secret material in a finding**: account rows name accounts and facts (empty,
  locked, not shadowed), never a password field or a key.
- **Permissions**: each check declares `ec2:DescribeSnapshots` (already in SecurityAudit;
  the shipped role's ledger baseline is unchanged). The disk-content read
  (`ebs:GetSnapshotBlock`) stays the opt-in side-scan grant and never enters the additive
  policy.
- **`scripts/check_firing.py`** lists a section the scanner's crash net reported (a FAIL
  whose id is a section name) under its own heading instead of counting it as an
  unregistered check. Regenerating the doc surfaced one that predates this slice: the
  empty golden estate pins "Unhandled error in section IAM: 'PasswordPolicy'".
- **Reader**: `FsExtractor.gap_count` (absent versus unreadable) and `walk_nodes` (every
  entry with its inode, for world-writable, unowned and setuid sweeps).
- `docs/CIS_AL2_BENCHMARK.md` regenerated (`scripts/cis_al2_benchmark.py`, now held current by
  a test); the AWS goldens do not move (the default path runs no side-scan, and the new
  checks cite only controls the catalogue already cites).
- **Not done:** Ubuntu 22.04 / 24.04 and RHEL 9 benchmarks — their edition numbering was not
  verified from two independent public sources in this slice, so nothing is mapped (D28).
  Tests: `tests/test_cis_al2_fs.py`, including the golden XFS and LVM images through the real
  reader.
### Added — firewall and proxy logs as detection sources (AccuKnox parity P7.4) — SCHEMA v41

**Schema v41: `netlog_coverage`** (both dialects, created by an existence probe like the
k8s audit tables). It holds the windows a scope's firewall / proxy feed covered, never a
line. Without it, a forwarder that stopped sending and a firewall that saw no attack are
the same empty incident list.

- **`engine/cnapp_netlog.py`**: pure parsers, each with the source it was built from.
  - **FortiGate** key=value logs, by field name. Built from the FortiOS Log Message
    Reference: the types/subtypes list (7.4.2) and message 16384 (7.6.2).
  - **PAN-OS** CSV TRAFFIC and THREAT logs, by position. Positions 1–40 are identical in
    the 9.1, 10.2 and 11.1 "Syslog Field Descriptions". PAN-OS's documented escaping is
    enforced: the threat log's Misc field is always quoted and a quote in it is doubled.
  - **Squid** native `access.log` (`logformat squid`).
- **Only verdicts become detections.**
  - FortiGate:
    - IPS signature, botnet and malicious-URL hits;
    - DoS anomalies;
    - virus infections;
    - FortiGuard ratings of Malicious Websites or Phishing.
  - PAN-OS: vulnerability, spyware, virus, scan and flood threats; malware, phishing and
    command-and-control URL categories; malicious WildFire verdicts.
  - Either firewall: a denied internet probe of a sensitive port (the exposure oracle's
    own port table).
  - Squid: a request to an indicator on the hub's threat-intel feed. Squid itself
    records no verdict.
  - Allowed traffic is never a detection.
- **Nothing free-text is read**: no URL, file name, user, user agent or subject.
  - A title is built from a label charset no connector renders as markup.
  - One detection is one signature on one workload address on one UTC day.
  - A later batch never lowers the stored severity or clears "not blocked".
- **A line that is not read is never clean.** Every line is counted read, unread (with
  the reason) or outside the window. Any of those, or the per-batch cap of 2,000
  detections, makes the window partial whatever the forwarder declared. One bad line
  costs that line only.
- **Mapping through the scope's own address index.** Each scan now records which workload
  holds each address:
  - AWS: `AWSLiveScanner.net_index`, from the ENIs EXPOSURE already reads;
  - Google Cloud: `gcp_graph.address_index`;
  - Azure: `azure_graph.address_index`.

  The worker stores the index beside the serialised scan (`net_index_block`), so no report
  and no AWS golden changed. An address the index does not hold, or that two workloads
  share, is unmapped: never guessed, never dropped. A spoofed internet source is never
  taken for the workload. A refresh never moves a resolved detection onto whoever holds
  its address now.
- **Escalation is the existing verdict path.** A hit on an internet-to-admin or
  internet-to-data workload is an incident. ATT&CK categories come from a new
  `netlog_class` classifier (T1190, T1071, T1595 / T1046, T1498).
- **An Azure scope's detections now rank on the shared engine with the Azure vocabulary**
  (`gcp_cdr.compute_verdicts`, now parameterised). They had gone through the AWS
  enumerator, where an Azure node id resolved to nothing.
- **Routes:**
  - `POST /scopes/{uid}/netlog`: ingest tier, behind `scope_gate(ingest=True)`. That is
    the R-57 ingest rule, so an unbound AWS account takes nothing from ws-default. AWS,
    Azure and Google Cloud scopes only.
  - `GET /scopes/{uid}/netlog`: the feed coverage and whether the address index is
    present.
  - A batch holds at most 20,000 lines and covers at most one day. Its window may not end
    in the future by the hub's clock or begin more than 30 days ago.
- **`deploy/netlog/README.md`**: what becomes a detection, and an rsyslog plus
  `curl -H @file` forwarder recipe.
- **An independent adversarial review** found nine defects; all are fixed and pinned:
  - one poisoned line refused the whole batch (sometimes a 500);
  - a quadratic PAN-OS start pattern;
  - severity was last-write-wins;
  - a refresh moved old attacks to reused addresses;
  - a PAN-OS column shift;
  - a spoofed source was taken for the workload;
  - IPS fields smuggled into a virus log;
  - an origin's 403 read as "blocked";
  - a window far in the future masked a dead feed.
- **Tests:** `tests/test_netlog.py` and `tests/test_netlog_hub.py`. The hub tests run
  real scans of the AWS golden estate and the GCP and Azure fixture estates. The lines
  are built from the vendors' documented fields and examples, not captured from devices.
### Added — ASPM: code → image → workload provenance, an ASPM screen, and the SLA and KRAs of code findings (AccuKnox parity P1.8 / P1.10)

**SCHEMA v43.** Three push-ingest tables, created on any open that finds them missing
(`aws_state.ASPM_DDL`, Postgres twins, `sqlite_needs_aspm_tables`) and cleared with the rest
of an account's ingest by `purge_ingest`: `code_scans` (one engine's scan of a repository at a
commit, complete or not), `code_sightings` (the commits a code finding was reported at) and
`attestations` (reduced facts only, never the envelope).

- **Attestation ingest** (`engine/cnapp_attest.py`, `POST /accounts/{id}/attestations` on the
  `ingest` tier). in-toto Statement v0.1/v1 with SLSA provenance v0.2/v1, as a DSSE envelope, a
  Sigstore bundle or a bare statement. The DSSE signature is checked over the pre-authentication
  encoding of the exact payload that is parsed, against keys the operator configures
  (`CNAPP_ATTESTATION_TRUST`: ECDSA, Ed25519 or RSA ≥ 2048, each optionally restricted to
  repository and builder globs; fail-loud at start-up; never fetched). The keyid is a hint,
  never an authority. No trust root, no signature, an unconfigured key, or a **keyless**
  Sigstore bundle: recorded and stated UNVERIFIED with the reason (D30). Strict parsing: one
  base64 alphabet, no duplicate JSON keys, no NaN, and bounds on payload size (2 MiB), depth,
  subjects, materials, git sources and signatures. Extracted: sha256 subject digests, git
  sources (repository + full commit from `materials` / `invocation.configSource` /
  `resolvedDependencies`; a branch, tag or short SHA never joins), builder id, build type.
  Verification is monotonic across uploads (a stripped re-upload cannot erase it) and re-judged
  against the trust root on every read (a removed key stops counting at once).
- **Code provenance from the scan.** `aws_ingest` reads SARIF `versionControlProvenance`
  (repository, full commit, branch normalised) per SAST/IaC/secrets run; the ingest request may
  supply `source_repo` / `source_commit` / `source_ref` where the SARIF has none, and a value
  that disagrees with the SARIF's is a 400. The overwatch-scan runner stamps every repository
  engine's SARIF from `--repo-uri` / `--commit` / `--ref` (gap documents too; image engines
  never); the SAST GitHub Action sends GitHub's repository and SHA when the SARIF carries none.
- **The join and its tiers** (`engine/cnapp_aspm.py`): code finding → commits it was seen at →
  attestation subject digest → image node with exactly that digest → workload that
  `RUNS_IMAGE` it in the latest scan → on an attack path (internet-reachable and reaching a
  crown datastore or admin capability, or a hop of a stored ranked path). Tiers, in rank order:
  running on an attack path, running, provenance unknown, built but not seen running. Unknown
  ranks above "not running" on purpose. Computed on every read, never stored. Only a running
  Fargate task or a pod counts as running; an ACTIVE ECS task definition does not; a scan
  older than 7 days makes it "unknown, last seen running". Each tier carries its basis
  (verified attestation, UNVERIFIED attestation, none) and `verified_tier`, what verified
  evidence alone establishes: an unverified attestation can raise a tier and never lower it.
  "Not seen running" needs every account in scope observed within the bound and no running
  workload of the same image repository whose digest no attestation explains (an image index
  and its per-platform manifests carry different digests).
- **The scanner marks a tag-resolved digest.** A Fargate task whose running digest was not
  reported is resolved from its tag at scan time; its `RUNS_IMAGE` edge now says
  `digest_from_tag`, and provenance never reads it as proof. AWS goldens unchanged (the
  golden estate has no ECS tasks).
- **Code findings are what they are, not where a document landed.** Stored SAST rows are
  grouped per (account, weakness, repository): a document posted without `target_resource` is
  owned onto a node named after its first result, so a reordered rescan filed the same
  weakness under another node and the old row read as fixed.
- **SLA and MTTR for code findings** through `aws_sla`: remediated only when every engine that
  reported the finding has a later COMPLETE scan, on every branch it was seen on, that no
  longer reports it. A clean pull-request scan does not fix the default branch; a branch whose
  scans stopped is disregarded only once another branch verified the fix, and is named; an
  incomplete run, another engine's run or another repository's run clears nothing. A
  repository not completely scanned within 30 days has remediated nothing: its findings stay
  open on the clock and are NOT EVALUATED in the KRAs. Each fix names the scans that verified
  it (`resolved_by`). Findings fixed in source whose vulnerable build still runs are listed.
- **KRAs** (`aws_kra.CODE_KRAS`, outside the published seven): CODE-A critical code findings
  closed within SLA, never without CODE-F / CODE-G beside it (`PAIRED_WITH`); CODE-B code
  findings running on an attack path, counted on verified evidence only, with unknown and
  unverified as the not-evaluated remainder, and including findings fixed in source whose
  build still runs. MET only when the worst end holds; NOT_ESTABLISHED in its own column.
- **Views and report.** `GET /accounts/{id}/aspm`, `GET /org/aspm` (the caller's visibility;
  the join crosses accounts only inside it, never a workspace), `GET /accounts/{id}/attestations`
  (newest first, capped, with the stored total); every list capped and declared. A new `aspm` report template (DOCX/PDF) over the scanned
  accounts in scope, with the tier table and its basis, the ranked findings, repositories and
  their coverage, the SLA with the MTTR definition and caveat, and the KRA table.
- **Console**: an ASPM screen (`/aspm`, Govern) for an AWS account or the organisation: tier
  tiles with their basis split, the KRA table with NOT ESTABLISHED as its own column, the
  repositories and their coverage, the SLA, the ranked findings with the reason for each tier,
  the workloads (capped and declared), the scans that verified a fix, attestations and runtime
  observations. Every withheld figure shows its reason. Sample fixtures are the hub's own
  answers (`scripts/gen_aspm_samples.py --check`).
- **Stated, not solved.** The join is per commit: in a monorepo every image built from a
  commit inherits every finding at that commit. Non-ECR images (GHCR, Docker Hub) on EKS draw
  no image node, and the generic Kubernetes plugin draws no pod images, so neither can be
  joined yet. An ingest token is the trust boundary for code scans: a clean complete scan is
  taken at its word, and `resolved_by` makes it auditable rather than anonymous. The runtime
  side of the join is the accounts in the view: the per-account view sees that account's
  workloads only, so "built, not seen running" there means not seen in that one account
  (the reason says how many accounts were observed), and the organisation view is the one
  that crosses accounts. The `code_scans` and `code_sightings` ledgers have no retention yet
  and are read whole per account, like the stored SAST rows they describe.
- **What it refuses to do.** Verify a keyless Sigstore bundle (D30, open: recorded and stated
  UNVERIFIED). Fetch a key, a certificate or a transparency-log entry. Join on a tag, a branch
  or a short SHA. Count an ACTIVE task definition, or a digest resolved from a tag, as
  running. Let an unverified attestation lower a finding's tier. Call a finding "built, not
  seen running" when any account in scope is stale, when a running workload of the same
  repository carries an unexplained digest, or when not every attestation was read. Close a
  code finding on an incomplete scan, another engine's scan, another branch's scan or a
  repository nobody scanned within the bound. Keep the attestation envelope, or a credential
  embedded in a repository URI.
- **Adversarial pass, fixed and pinned.** (1) Attestations were read without a bound by the
  list route and by every view. They are now read newest-first under `ATTESTATIONS_CAP`
  (5000 per account); the list route returns `{attestations, attestations_total,
  attestations_truncated}` and the view states `stored`, `total` (read) and `truncated`.
  (2) A capped read could have LOWERED a finding: with the attestation naming the running
  image unread and another build of the same commit read, the finding read "built, not seen
  running". `cnapp_aspm.provenance(unread_attestations=)` now refuses that tier on a partial
  set and says why. (3) A clone URL carrying a CI job token (GitLab's `CI_REPOSITORY_URL`)
  passed as `--repo-uri` was written into every SARIF the runner posts and into its log, and
  a provenance source URI with credentials was stored and returned by the attestation
  routes. Both now drop the `user:password@` part (`cnapp_scan_runner.clean_repo_uri`,
  `cnapp_attest.uri_without_credentials`).

### Added — Azure Activity Log / Entra and Google Cloud Audit Logs rule packs (AccuKnox parity P7.1)

The CloudTrail rule pack's counterparts for Azure and Google Cloud, fed by a customer-side
forwarder that pushes inbound. No schema change; no new hub egress.

- **Three sources**, each registered in `cnapp_signals.SOURCES` with its cloud:
  `azure-activity` (Activity Log, plus Key Vault `AuditEvent`), `entra` (sign-in and audit
  logs) and `gcp-audit` (Cloud Audit Logs). The rules are `engine/azure_cdr_rules.py` (16
  Activity Log, 8 Entra: 24) and `engine/gcp_cdr_rules.py` (24), against the CloudTrail
  pack's 24 (`tests/test_cloud_audit_rules.py` holds the three counts together). The shared runner is
  `engine/cnapp_cloud_audit.py`, which flattens, places, matches and bursts. Every rule
  has its own ATT&CK technique in `mitre/cdr_attack_map.json` (`audit_rule`), and the
  incident shows that technique rather than its category's. The ids are ATT&CK v20.1:
  Impair Defenses became T1685/T1686 under Defense Impairment (TA0112), which the map
  gains.
- **`POST /scopes/{uid}/cloud-audit`** (ingest tier) takes a windowed batch:
  `{source, window: {start, end, complete}, events}`.
  - Event Hubs bodies, Pub/Sub push and pull envelopes (slice 5's shape), `entries.list`
    pages and Graph pages are opened as they come.
  - A batch holds at most 50,000 records after flattening. A request body over 64 KB is
    not parsed.
  - A source of another cloud is a 400, as is `entra` anywhere but the connection's root
    scope. A Pub/Sub message that does not decode is also a 400 and records no window.
- **A window is bounded the way P7.4 bounds a firewall feed's**: at most 24 hours, not in
  the future by the hub's clock (five minutes of slack), not more than 30 days back. A
  later copy of a record cannot lower the severity its detection already holds
  (`_fold_stored`, shared with the firewall feed). The POST runs behind
  `scope_gate("ingest", ingest=True)`.
- **Placement before any rule.** A record of another subscription, project or tenant is
  `foreign`; one the hub cannot place is `unverified`. Neither is folded or stored; both
  are counted. GCP admin nodes now carry `project_id` and `folders`, because an audit log
  names a project by its id.
- **Escalation reuses each cloud's engine.** The verdict loop is factored out of
  `gcp_cdr` into `engine/cnapp_cdr.py` without changing it. `engine/azure_cdr.py` runs it
  with the Azure vocabulary. Before this, an Azure scope's detections fell through to the
  AWS enumerator. A key the graph does not hold is `unmapped` and re-resolves on refresh.
- **Coverage is a statement: `GET /scopes/{uid}/cloud-audit`.**
  - Each source is `unread`, `read` over the latest contiguous run of complete windows,
    or `partial`. The gaps are listed.
  - A window is recorded complete only when every record was read and placed.
  - The windows reuse the v37 `k8s_audit_coverage` ledger under `<scope uid>|<source>`.
- **Never kept:** a record, a request body, a claim set, a query string or a user agent.
  Only the verdict rows are stored.
- **Refuses:** a source of another cloud; a batch for an AWS account; a window it cannot
  bound; to call a window complete on the forwarder's word when a record in it could not
  be read or placed; to read a role's permissions, a metadata value or a request body a
  rule does not decide on (`gcp-custom-role-change` and `gcp-project-metadata-change` say
  in their subject what the entry does not state). `gcp-secret-access-burst` reads a Data
  Access log and is silent unless the customer exports it; the README says so.
- **Declined:** GCP "actAs / getAccessToken by an unusual principal". There is no
  baseline, and the graph draws impersonation only toward admins and classified data.
- **Field reads are checked against vendored schemas.**
  - GCP: Logging v2 `LogEntry`, Service Control v1 `AuditLog`, IAM v1 `AuditData` and
    Pub/Sub v1 join `tests/_gcp_discovery.EXTRA_DOCUMENTS`.
  - Azure: `tests/azure_schemas/` holds the Activity Log REST spec and Graph CSDL
    (`tests/_azure_schemas_refresh.py`), plus the documented record shapes, each citing
    its page.
- **Forwarder recipes:** `deploy/cloud-audit/` (Azure Container Apps job over Event Hubs;
  Cloud Run job over a Pub/Sub pull subscription). The token comes from Key Vault or
  Secret Manager.
- Tests: `tests/test_cloud_audit_rules.py` and `tests/test_cloud_audit_hub.py`. The
  records are built from documentation samples, not captured from a live tenant.

### Added — AccuKnox parity P1.9: commercial code-scanner connectors

SonarQube, Snyk, Checkmarx One, Veracode and Fortify findings on one vendor-neutral record
(`engine/cnapp_scanner_ingest.py`, decision D13), by the SARIF each exports and, for
SonarQube and Snyk, by an API pull (`hub/cnapp_scanner_pull.py`, decision **D31**). Schema
**v44**.

- **SARIF.** A run is recognised by its driver name and split PER RESULT into lanes: a
  Checkmarx One document carries SAST, KICS (IaC, filed under the MonitorCloud control its
  query decides), SCA (the CVE lane) and secret detection (rebuilt from an allowlist, like
  a secret scanner's). The vendor's rule id is kept.
- **What the document says is kept.** A result with accepted `suppressions`, or
  `baselineState: absent`, is stored not-open (`status`: resolved, closed, wont_fix,
  false_positive, suppressed) and stays out of the open code findings; a suppression under
  review or rejected stays open. The ingest answer counts them (`not_open`).
- **Severity and status go through declared tables** and the finding carries the basis:
  SonarQube's legacy `CRITICAL` is the second of five levels and is filed HIGH, "lowered by
  name". A label or state the tables do not hold is MEDIUM / `unknown`, stated, and stays
  visible.
- **API pull** for two new INBOUND connector types, `sonarqube` (Server and Cloud) and
  `snyk` (four regions). Read-only GETs through the existing connector seam: https only, the
  SSRF guard, no cross-host redirect, a 16 MB cap per response, the token in a header only
  and stored as a secret reference. Every page is followed under a budget; Snyk pulls a
  delta by update time and a full re-sync daily; SonarQube has no updated-since filter, so
  every pull is full. `POST /connectors/{id}/pull` (admin), `GET /connectors/{id}/pulls`
  (the ledger), and the worker pulls each due binding on its own interval.
- **Console.** Settings shows the two types under "Code scanners (inbound)" with a Pull now
  button and the per-binding outcome; an inbound connector has no rules and no digest.

**What it refuses.**
- **To read an unreadable project as a clean one.** SonarQube answers a search over a
  project the token cannot browse with 200 and zero issues. Each pull reads the project
  itself first and FAILS unless the scanner names it; a 200 without a result list is not an
  empty page.
- **To resolve on partial knowledge.** Only a complete full re-sync resolves an issue the
  vendor no longer reports. A delta, a partial pull (budget, SonarQube's 10,000-result
  window, a failed page, a repeated cursor, a record that could not be read) and a failed
  pull resolve nothing and do not move the watermark; the ledger says what was not read.
- **To follow a link the server supplies.** Only the cursor is read from Snyk's next link;
  the URL is rebuilt on the connector's own host. A Snyk connector takes a region, never a
  URL.
- **To send anything to a scanner.** `dispatch`, rule matching, digests and rule creation
  all refuse an inbound connector.
- **To land findings on another tenant's account.** A binding must name an active account
  or scope of the connector's workspace, checked at save and at every pull.
- **To pull Snyk package or license issues** (a CVE row is shared between sources; use
  `snyk test --sarif` or an SBOM), or cloud and custom-rule issues.
- **To pull Checkmarx, Veracode or Fortify by API.** Their pull flows were not verified
  against a live tenant; their SARIF is supported instead (D31).

**Not verified live:** the SonarQube and Snyk request shapes come from the vendors'
documentation and are exercised against a fake behind the seam.

### Added — the in-cluster runner: node CIS and packages, running-image SBOM, TLS posture, AI servers (P2.4, with P5.7)

**Schema v45** (`k8s_runner_reports`). **A third Plane B process** (Section H of
`tests/test_zero_telemetry.py`; NETWORK.md; decision **D32**). Nothing here has run in a real
cluster: the host is a temporary tree, the API server a fake, every peer a loopback server.

- **`deploy/helm/overwatch-cluster-runner`**, a chart the customer installs per cluster, runs
  `engine/cnapp_cluster_runner.py` (image: `deploy/cluster-runner`, pinned base, PyYAML wheel
  verified by sha256, exactly the runner's import closure). It **pushes** to
  `POST /scopes/{uid}/k8s-runner` on the ingest tier; the hub never calls it.
  - **A CronJob** (Pod Security `restricted`) lists nodes, pods, Services and EndpointSlices
    and GETs the `kube-system` namespace alone; its ClusterRole is exactly those reads
    (`READS`/`GETS`, held by a test). It refuses to post when the cluster's UID is not the
    configured scope's.
  - **An opt-in DaemonSet** (`nodeScan.enabled`) reads each node through read-only, typed
    hostPath mounts; the only reason its namespace needs Pod Security `privileged`. Non-root
    (the schema refuses uid 0), no capabilities, read-only root, no hostPID/IPC/network and
    **no Kubernetes API token**. A DaemonSet because it is the one controller that places a
    pod on every node without the runner holding a write grant.
  - A NetworkPolicy admits no ingress and egress only to the hub, DNS, the API server and the
    cluster's own ranges. A real install refuses to render without an image digest.
- **Node CIS** (`engine/k8s_node_cis.py`, `K8S-NODE-01..10`, `K8S-KUBELET-01..14`): CIS
  Kubernetes 4.1 and 4.2, edition 2.0, numbers checked against kube-bench's `cfg/cis-2.0`.
  File modes and owners (a kubeconfig is stat'ed, never read), the kubelet config reduced to
  the keys the checks read, its flags as the systemd unit declares them; without a unit, a
  verdict a flag could reverse is a WARN. 4.3.1 is not decided.
- **Node packages** (`K8S-NVULN-01/02`) through `aws_sidescan`'s dpkg/rpm/apk parsers,
  matched against the hub's bundle; an ecosystem the bundle has no advisory for (Amazon
  Linux) and an empty inventory are WARN, never PASS.
- **Running-image SBOM** (`K8S-IMG-01/02`, `GET /scopes/{uid}/k8s-runner/images`): layers
  read read-only from containerd's content store, streamed and filtered to the package files,
  joined to running containers by manifest, index or config digest and reported on the
  registry plane's `<repository>@<digest>` identity. Pulling with the cluster's pull secrets
  was declined (Secret reads, registry egress).
- **TLS posture** (`engine/k8s_probe.py`, `K8S-TLS-01..07`, a K8TLS equivalent). **It opens
  connections to the customer's own Services, from inside their cluster**, only at addresses
  the cluster assigned and only when every endpoint is a pod or node the API lists. A
  handshake per port, one per legacy version and weak suite family; expiry, naming, weak
  signatures and keys, plaintext HTTP. A version the runner cannot offer is "untested".
- **Shadow AI in clusters** (`K8S-SHAI-01/02`): Ollama, vLLM, Triton, TGI, LocalAI and
  llama.cpp servers by image or command, confirmed by a documented version GET, and judged on
  whether their model listing answers without a credential. Never a prompt; only a model
  count leaves the cluster. Declared with the `overwatch.io/ai-declared=true` label.
- **The hub** (`hub/cnapp_k8s_runner.py`) rebuilds every batch field by field from an
  allowlist (`engine/k8s_runner.py`), keeps the latest report per subject, and the worker
  attaches the assembled facts to the cluster's scan (`ScanRequest.k8s_runner`). No runner
  (or a part switched off): those checks do not run, a scan caveat names them, the ledger is
  untouched, and they add nothing to the posture coverage the grade is withheld on. Once one
  reports, a node that did not, a stale report, a Service that did not answer and a running
  image no node read are gaps on the ledger; a node report is used only when the hub's own
  pod list corroborates the node.
- Adversarial review, fixed with regressions: an AI server's Service with a hand-written
  endpoint outside the cluster would have taken a GET out (now the pod's own IP); a forged or
  misdirected node or image report was taken at its word (now corroborated by the
  connector's pod list); "no AI server found" read as PASS (now INFO: recognition is by
  name); a layer of endless links and a drip-fed HTTP answer could hold the runner (now
  bounded); 37 "not established" INFO rows on every cluster without a runner counted as
  evaluated checks and doubled the posture-coverage denominator (now not run, and said in a
  caveat). A second pass after the merge: the hub kept a report for every image digest and
  node name ever pushed, read whole by every scan (now a report past the longest freshness
  window is dropped on the next push, and a cluster holds at most 5,000 node and 5,000
  image reports: one more is a 400, never an eviction); and a later report naming another
  image's digest as an alias answered for that image (now an image's own report always
  does).
- **Refuses:** to pull an image with the cluster's pull secrets, to read a Secret, to send a
  prompt or any POST to an inference server, to probe an address the cluster did not
  assign, to scan control-plane nodes unless the operator adds the toleration, to decide
  CIS 4.3.1 or sections 1 to 3, and to count a missing runner as a clean cluster.

### Added — SCM integration, pull-request decoration and quality gates (AccuKnox parity P1.5 / P1.6) — SCHEMA v42

GitHub (a GitHub App), GitLab and Bitbucket Cloud. A webhook says a commit is ready, the
hub asks the customer's OWN pipeline to scan it, the runner posts its documents and one
completion record, and the hub decides an `aws_guardrail` verdict and reports it on the
pull request. `engine/cnapp_scm.py` holds the decisions (pure); `hub/cnapp_scm.py` keeps
the ledgers and talks to the provider.

- **The hub never clones code.** It reads no file, tree or archive. The one repository
  read is a pull request's changed-file list on GitHub, used only to place annotations
  on changed lines. Scanning happens in the customer's runner (P1.1 / P1.2); the
  dispatch templates are in `deploy/scm/` (GitHub `workflow_dispatch`, the GitLab
  pipeline trigger API, Bitbucket "Run a pipeline").
- **No MonitorCloud app is published (D29, open, the owner's call).** Each workspace
  registers its own private GitHub App from `deploy/scm/github/app-manifest.json`, or
  gives its own GitLab / Bitbucket access token. The hub signs in as the App before it
  accepts the connection, an App is registered by one workspace only, and a repository
  is bound once across the hub.
- **Permissions, stated exactly.** GitHub: Actions write, Checks write, Pull requests
  write, Metadata read; every installation token is minted for one repository with only
  the permissions the operation needs, and a token granted more than was asked is
  refused. Starting a pipeline and writing a status are writes on the SCM, so "read-only
  scopes" in the plan row holds for repository CONTENTS only: no contents permission is
  requested (`repository_dispatch`, which needs Contents write, is supported, discouraged
  and flagged by the binding test). GitLab has no scope narrower than `api` that can
  write a commit status or a note.
- **Per-branch scan configuration** on a binding: ordered rules of branch globs, each
  with a mode and a severity floor. Fork pull requests are never dispatched; a stale
  event is not dispatched; a second event for a commit with an open run does not start
  a second pipeline.
- **Webhook intake** (`POST /scm/{provider}/webhook?connection=…`) is the one SCM route
  without a session. It is rate limited per connection before the secret is read,
  verified with that connection's own secret before anything is parsed, answers one 401
  for every failure to verify, and treats a replayed body as a duplicate. An unreadable
  secret store is "unavailable", never accepted. An unbound repository is acknowledged
  and ignored.
- **The gate (D5).** Success is a complete, clean scan of the named commit and nothing
  else. A pipeline that could not be started, never reported (closed by the worker's
  sweep after the binding's timeout), reported an incomplete run, exited 2, scanned
  another commit, or delivered a document from an engine it did not report is NOT a
  pass: in `block` mode it fails, in `warn` mode it is GitHub `neutral`, GitLab `skipped`,
  Bitbucket `STOPPED`, and the comment says "This is not a pass". No break-glass exists on
  a pull request.
- **Decoration:** a GitHub check run with annotations (only on lines the pull request
  changed; withheld when the changed lines cannot be read), a GitLab commit status, a
  Bitbucket build status, and one summary comment per pull request updated in place.
  Comments and annotations can be turned off; the status cannot. Everything the scanned
  repository can influence is rendered in a code span or made inert (no mention, link,
  image or HTML), and every credential shape is redacted. A decoration failure is
  recorded and never changes the verdict.
- **Secrets** (the App key, webhook secrets, tokens, GitLab trigger tokens) are kept only
  as secret refs, scrubbed from every stored error, and never returned by the API.
- **Routes:** `/scm/connections`, `/scm/bindings` (with `/test`, a read-only check that
  names what is missing), `/scm/deliveries`, `/scm/runs`, and
  `POST /accounts/{id}/scm/runs/{run}/complete` for the runner (an `ingest` token for the
  run's own account). All workspace-scoped.
- **Schema v42:** `scm_connections`, `scm_bindings`, `scm_deliveries`, `scm_runs`,
  `scm_run_docs`, on both dialects. Delivery rows and a closed run's reduced findings are
  pruned after retention; the run row and its verdict stay.
- **Egress:** the connector seam (`cnapp_connectors.default_http_post`), to the three
  providers' cloud APIs only once a workspace creates a connection for that provider, or
  to the GitHub Enterprise Server / GitLab self-managed host the connection names.
  NETWORK.md lists them.
- **Not built, stated:** no console screen (the API only); Bitbucket Data Center (a
  different API); line annotations on GitLab and Bitbucket. **Not verified:** nothing
  here has run against a real GitHub, GitLab or Bitbucket; the provider is
  `tests/_fake_scm.py`, written from the providers' API references.
- **Fixed while finishing the slice:** the hub refused the runner's own `sast:ci-cd`
  lane, so every real run would have been a 400 at completion and then a timeout; a
  runner that exited 2 while calling itself complete was believed; the gate's headline
  reached the comment as live markdown; GitHub's mandatory `metadata: read` on every
  token read as "broader than asked"; a Bitbucket pipeline was pinned to a 12-character
  commit prefix; a run accepted an unbounded number of engine documents.
- **Tests:** `tests/test_scm_engine.py`, `tests/test_scm_hub.py` (including two end-to-end
  runs of the real runner against the hub's routes) and `test_d29_*` in
  `tests/test_decisions.py`.

## [Unreleased]

### Added — GCP reads beyond Cloud Asset Inventory (Phase 2, slice 6)

Three facts the checks need are not set anywhere a listing shows. Each is now one
declared GET, enforced by the provider, recorded on the snapshot, and honest about not
having run.

- **`engine/gcp_reads.py`** (pure) — `READS` declares the effective organization policy
  (`orgpolicy.policy.get`), a project's Access Approval settings
  (`accessapproval.settings.get`) and the Workspace directory's users (the read-only
  directory scope, opt-in per connection). `providers/gcp_client.ApiReadSource` sends only
  a declared read whose parameters match their patterns, to the host the environment
  registers for the read's role; errors are classified, never swallowed. Rows land on
  `Snapshot.reads` (item or gap per target); a read that answered for nothing is a gap the
  coverage ledger carries with its permission; a partial read says how many it missed.
- **The effective policy settles "not established"**: `gcp_checks_org.set_verdict` walks the
  set policies and, where nothing decides, the recorded `getEffectivePolicy` answer is
  judged by `effective_verdict` through the module's own v1 rules (a spec with no rule is
  the default; a conditioned rule decides nothing). Only the undecided targets are read.
- **`engine/gcp_checks_governance.py`** — `GCP-GOV-01` Access Approval enrolled (CIS 2.16),
  `GCP-GOV-02` 2-step verification per organizational unit (CIS 1.3), `GCP-GOV-03` a super
  administrator who also administers Google Cloud (CIS 1.1.2); `GCP-VPCSC-01` a classified
  store in no enforced perimeter restricting its service, `GCP-VPCSC-02` a dry-run-only
  perimeter. 373 GCP checks; CIS 5.0.0 now 84 by a check, 8 blocked.
- **VPC Service Controls on the graph**: an enforced perimeter restricting a store's service
  conditions an outside identity's read and turns a public bucket or dataset inside it
  into a `GCP-PATH-04` WARN (ingress rules are not read); a Cloud SQL public address is
  untouched, because a perimeter restricts the API, not a TCP connection to the database.
- New families `access_policies`, `access_levels`, `service_perimeters`; hosts
  `orgpolicy.googleapis.com`, `accessapproval.googleapis.com` and (opt-in)
  `admin.googleapis.com` in `cnapp_endpoints` and NETWORK.md; the Workspace read-only
  scope exempted as an identifier in the telemetry guard. The CAI-only invariant became
  "at least one CAI listing, and nothing but declared reads besides".
- **AWS output:** the goldens moved in `crosswalk_version` only (the CIS-GCP counts).

### Added — GCP Security Command Center detections (Phase 2, slice 5)

The first bought signal for GCP, as the CDR-lite pattern on the GCP access graph.

- **`engine/gcp_cdr.py`** (pure, no SDK) — `normalize_scc` keeps ACTIVE, unmuted Security
  Command Center findings (bare `Finding` or the Pub/Sub `NotificationMessage` envelope)
  as `cnapp_signals.Detection` rows (`source="scc"`, a `gcp` signal). The finding's
  `resourceName` is a Cloud Asset Inventory full name, so the graph join is the id itself;
  a service account resource maps to its identity node; a resource the scope's graph does
  not hold is `unmapped`, never folded elsewhere and never dropped. `compute_verdicts`
  folds `THREAT_ON` and re-runs the shared path engine with the GCP vocabulary over every
  project admin and classified store; a finding on an internet-to-admin or
  internet-to-data path, or on a classified store, is an incident. Verdict rows keep the
  AWS shape, so the detection store, the incident routes and the console are unchanged.
- **Hub:** `POST/GET /scopes/{uid}/detections`, `GET /scopes/{uid}/incidents`,
  `POST /scopes/{uid}/detections/refresh` behind the scope gate (another tenant sees 404;
  a bodiless probe is a 400). `PlatformService._detection_verdicts` picks the engine by the
  scope's provider, and `ingest_detection` refuses a source of another cloud (GuardDuty on
  a GCP scope, SCC on an AWS account) with a 400.
- The normaliser's field reads are checked against the vendored `securitycenter.v1`
  discovery document (`tests/_gcp_discovery.EXTRA_DOCUMENTS`); `tests/test_gcp_cdr.py`.
- Not done: Artifact Analysis, and pulling SCC findings (a new SDK, the owner's D15 call).

### Added — GCP access graph and toxic paths (Phase 2, slice 4)

The GCP scan now draws the access graph and reports the toxic combinations, on the three
shared engines and extending the vulnerability graph of slice 3.

- **`engine/gcp_graph.py`** (pure) — exposure on `cnapp_exposure` (an external address and
  the firewall admitting a port from the internet: hierarchical policies organization →
  folders → network first, then VPC rules, lowest priority number first, deny winning a
  tie, `goto_next` passing down, the implied deny last; a rule matched to an instance by its
  tags or service accounts within its own project; an unreadable policy makes the exposure
  undetermined, never closed-as-clean), access on `cnapp_access` (custom roles by
  `includedPermissions`, predefined roles by a vendored table, an unknown role
  UNDETERMINED → WARN, conditions downgrade, deny policies UNREADABLE and said so, the
  key-creation constraint a ceiling that removes the key edge, act-as escalating only with a
  deploy permission, the public's grants drawn from one `GcpAnyUser` entry), paths on
  `cnapp_correlate` with the GCP vocabulary. Classified stores by the shared label vocabulary.
- **`GCP-PATH-01..08`**: an exposed instance whose account can make itself a project
  administrator; an exposed workload whose account reads a classified store; a publicly
  invocable Cloud Run service or function whose account reaches admin; a public classified
  bucket or dataset; a federation provider admitting any token from a shared issuer, bound
  to an owner account; a public GKE control plane whose node account reaches admin (always
  conditioned); a public classified Cloud SQL instance; the public holding a role on a
  hierarchy node. Decided by reachability, never off the ranked list; FAIL, WARN and PASS
  rows per candidate. 368 GCP checks.
- **The gate**: `tests/_synthetic_gcp.py` plants all eight paths as inputs, each in a project
  of its own, beside 29 one-link-broken decoys; `tests/test_gcp_gate.py` requires the FAIL
  rows to equal the planted set over 12 seeds, no undetermined path check, every ranked path
  in a planted project, and un-breaking a decoy to plant its path. Building it found one
  defect (a firewall rule matched instances by network name across projects) and
  reclassified one shape (owner of another project is a cross-project path, not a decoy).
- **New kinds** `GcpServiceAccount`, `GcpWorkloadIdentityProvider`, `GcpAnyUser`,
  `CloudRunService`, `CloudFunction`, `GkeCluster`, `GcsBucket`, `BigQueryDataset`,
  `CloudSqlInstance`, `GcpSecret`; new family `wif_providers`; `tests/test_gcp_graph.py`.
- **Not drawn yet** (stated, never approximated): L7 fronts, Cloud Armor and IAP, deny
  policies, group expansion, human principals, Scheduler/Dataflow/Composer deploy-as,
  domain-wide delegation, the leaked-key and GKE RBAC paths of roadmap §6.2.
- `GCP-RUN` ingress is read from the Knative annotation only (the field-shape ratchet caught
  the v2 fallback the new fixtures reached).

### Added — GCP OS vulnerabilities from VM Manager (Phase 2, slice 3)

Agentless CVEs on Compute Engine instances, from two Cloud Asset Inventory sources and
under the same `roles/cloudasset.viewer` grant.

- **`engine/gcp_osvuln.py`** (pure) — Google's **VM Manager vulnerability reports**
  (`osconfig.googleapis.com/VulnerabilityReport`: exact package and fix state per CVE, the
  Inspector analogue) and the **OS inventory** (the `OS_INVENTORY` content type on the
  instance) matched by MonitorCloud's own OSV pipeline through `aws_sidescan` (dpkg/rpm
  comparators, EPSS, KEV, exploit sets). One row per CVE per instance, Google's row
  winning and both sources kept. The own match's limitation is stated on every result:
  VM Manager reports binary package names and OSV keys Linux advisories by source
  package, so a CVE on `libssl3` (source `openssl`) is matched by the report, not by the
  inventory.
- **`GCP-VULN-01..04`** (`engine/gcp_checks_vuln.py`): a known-exploited CVE installed
  (CRITICAL; WARN "not established" when the hub has no bundle), a CRITICAL/HIGH CVE with
  a fix available (HIGH), package updates pending (MEDIUM; owns CIS GCP 4.12, which was
  blocked on this content type), and no VM Manager data at all (LOW: NOT covered, never
  clean). 360 GCP checks; CIS 5.0.0 now 81 by a check, 11 blocked.
- **The GCP scan carries a graph**: a `GceInstance` node per instance (a new kind in
  `cnapp_kinds`, `frontend/src/lib/nodes.ts`, `explorer.ts` and the console parity test)
  and a `HAS_VULN` edge per CVE shaped as the AWS side-scan's, with `scan_source`
  naming `vm-manager`, `os-inventory-osv` or both.
- **The hub's vulnerability bundle reaches a provider through the scan request**
  (`ScanRequest.vuln_bundle`, `ScanSpec.vuln_bundle`); the worker attaches it for non-AWS
  scopes only, so AWS specs are unchanged.
- **AWS output:** the goldens moved in `crosswalk_version` only (the CIS-GCP description's
  counts).

### Added — GCP field-shape ratchet and live validator (Phase 2, slice 2)

The 356 GCP checks were proven against fixtures written by the same hand, so a misspelt
or misplaced field passed every test and would read as always-WARN or always-PASS on a
real estate. This slice is the oracle the fixtures could not be.

- **`tests/test_gcp_field_shapes.py`** records every field path the checks read while
  evaluating the fixture estates (`tests/_gcp_fieldshape.py`, a recording dict/list that
  behaves as the plain ones) and resolves each against Google's own API discovery
  documents, condensed and vendored under `tests/gcp_discovery/` (35 documents, 473 KB,
  pruned to the schemas the inventory reads; `tests/_gcp_discovery_refresh.py` re-fetches
  them on a developer host). `tests/_gcp_discovery.ASSET_SCHEMAS` names the schema every
  asset type's `resource.data` follows; a path is OK, UNKNOWN, MISMATCH (a scalar read as a
  container) or OPAQUE (a free-form object), and an UNKNOWN or MISMATCH fails. A static
  sweep covers the string keys in branches the fixtures do not reach, and fixture values
  at enum-typed paths must be members of the enum. 622 paths over 61 asset types resolve.
- **Found on the first run:** the Cloud Functions checks probed each generation's fields on
  the other generation's record, and the Cloud Run checks read the v2 Admin API shape
  (`template.*`, `env[].valueSource`, `binaryAuthorization`) on a record Cloud Asset
  Inventory serves in the Knative v1 shape, where those fields never exist. The generation
  is now decided by the asset type and Cloud Run is read in the v1 shape only.
- **`scripts/validate_live.py --provider gcp`** no longer refuses. With `--gcp-scope` and an
  explicit `--gcp-key-file` (never application-default credentials) it opens a session
  through the plugin, probes, collects, runs the checks with every read recorded, and
  reports the record shapes seen (`resource.version` / `discoveryName` against the
  mapping: an undeclared version FAILS), the field paths present on no record of their
  type, the checks that could only WARN, and the coverage ledger. `--gcp-snapshot-out`
  saves the snapshot; `--gcp-replay` runs the same report offline. `tests/test_validate_live_gcp.py`
  pins the refusal, the replay and the three planted cases.
- Not done: the live run itself, which needs a sandbox project.

### Added — Google Cloud provider (Phase 2, slice 1: CSPM over Cloud Asset Inventory)

MonitorCloud scans Google Cloud. The provider follows the Azure one on the same contract:
one client factory, one inventory module, pure check families, the plugin conformance
suite, and a CIS mapping held as data.

- **`providers/gcp_client.py` + `providers/gcp_plugin.py`** — the only place a Google SDK
  object is built (`google-cloud-asset` 4.5.0, `google-auth` 2.62.1, pinned). Explicit
  credentials only: a service-account key behind a secret ref (DEGRADED) or Workload
  Identity Federation through an injected assertion; `google.auth.default` stays banned.
  Hosts come from `engine/cnapp_endpoints`; the scope is read-only; the credential's
  service account must equal the connection's before anything is read.
- **`engine/gcp_inventory.py`** — Cloud Asset Inventory `ListAssets` over 71 asset families
  (RESOURCE, IAM_POLICY, ORG_POLICY). Projects are established first and an unreadable
  scope is blind rather than clean; every page is followed; a denied family is NOT
  EVALUATED with the refused `cloudasset.assets.list*` permission on the coverage ledger.
- **356 `GCP-` checks** across `engine/gcp_checks_{iam,org,storage,compute,network,data,
  gke,logging,serverless,ai}.py`, built from a consolidated catalogue of what Prowler,
  CloudSploit, ScoutSuite, Steampipe, Prisma Cloud, Defender for Cloud and Lacework check
  on GCP, Google's Security Health Analytics detectors and its secure-by-default
  organization-policy constraints. An unstated field is WARN, never PASS; organization
  policies set nowhere visible are "not established"; every check costs one CAI permission.
- **CIS Google Cloud Platform Foundation Benchmark 5.0.0** — all 93 recommendations
  decided in `engine/gcp_cis_map.py` (80 by a check, 12 blocked on a named capability, 1 a
  process), with the v4.0.0 → v5.0.0 renumbering register; `CIS-GCP` is a native
  framework; `docs/CIS_GCP_BENCHMARK.md` is generated.
- **Tests:** `tests/_fake_gcp.py` (a fake CAI that denies, throttles, truncates and pages)
  plus auto-discovered `tests/_fake_gcp_ext_*.py` fixtures; `tests/test_gcp_*.py`. The
  plugin test requires every declared check to both PASS and FAIL on the exposed estate.
- **AWS output:** the goldens moved in one field, `crosswalk_version`, because the
  framework catalogue gained `CIS-GCP`.
- **Adversarial review:** A read-only adversarial review of the catalogue then found one HIGH and nine MEDIUM defects (an audit configuration inherited from the organization read as absent, internet ranges split into two halves, a project `restoreDefault` read as undecided, Cloud SQL flags omitted by the API read as unstated and engine defaults failed, instance SSH and serial settings blind to project metadata, the CIS 2.4 reference filter rejected, a sink into the project's own bucket accepted, a sibling folder's records inherited, a hierarchical policy opening only HTTPS rated HIGH); all are fixed, each pinned in `tests/test_gcp_review_regressions.py`.

### Added — "Update signatures": opt-in live refresh of the vuln signature DB

The Vulnerabilities screen can now update MonitorCloud's vulnerability signature database
(CISA KEV · FIRST.org EPSS · OSV) from the public feeds with one click, instead of only
loading a pre-built offline bundle. This keeps Windows, Linux and software-package CVE
matching current without a build-host round trip.

- **New hardened egress seam `engine/aws_vulnfeed_fetch.py`** — the fourth (and only new)
  entry in the zero-telemetry `EGRESS_ALLOWLIST`. It reuses the ECR layer-pull primitive's
  posture exactly: HTTPS-only, per-call host allowlist re-checked on every redirect,
  SSRF-guarded, byte-capped, TLS-verified, short-read fail-closed. It is **public-data
  INGRESS, never telemetry** — nothing about the estate leaves.
- **Off by default.** The hub builds a refresher only when `CNAPP_VULNDB_LIVE_FETCH=1`;
  air-gapped/offline deployments leave it unset and keep the signed-bundle-only path
  (`CNAPP_VULN_DB`) unchanged. Optional mirrors (`CNAPP_VULNDB_OSV_BASE` / `_EPSS_URL` /
  `_KEV_URL`) and persistence (`CNAPP_VULNDB_OUT`, signed via `CNAPP_VULNDB_SIGN_KEY`).
- **Pure parsers factored to `engine/aws_vulndb.py`** and shared by the live-fetch seam,
  the hub refresh orchestrator, and the existing offline `scripts/overwatch_vulndb.py`
  build tool (which now re-exports them) — one audited implementation, no duplication.
- **`hub/cnapp_vulndb_refresh.py`** hot-swaps the refreshed feed into the running service
  via its existing `vuln_bundle` callable + records-identity cache (no restart), and can
  persist + Ed25519-sign the result so it survives a restart and verifies like a bundle.
- **API:** `GET /org/vulndb/status` (any authenticated reader) and
  `POST /org/vulndb/refresh` (**platform superadmin** — it reaches the internet and updates
  a platform-global DB). A disabled hub returns a clean `409` with guidance, never a no-op.
- **UI:** an "Update signatures" panel in the Vulnerabilities SPA showing record/KEV/EPSS
  counts, last-updated time, per-source status, and a superadmin "Fetch latest" action.
- **Charter:** `tests/test_zero_telemetry.py` and `NETWORK.md` updated deliberately to
  record the new file and the three public feed hosts; new tests pin the guards, the
  orchestration, the RBAC, and the off-by-default posture.

## [4.1.0] — 2026-10-08

Six additive features, no breaking consumer contract (hence MINOR): the cross-policy
effective-access picture is now complete on both sides of the crown-jewel data hop, the
estate graph is a browsable product rather than one path at a time, and a whole new
Code/ASPM pillar lands — static-analysis findings ingested, surfaced, and delivered from CI.

### Added — Resource Control Policies refine the crown-jewel data hop

The attack-path graph's final link — a role that can read crown-jewel data — was
decided by the role's identity policy alone. It now also weighs the **AWS Resource
Control Policy (RCP)** on the resource account's organization path, the resource-side
counterpart to the SCP ceiling that already refines privilege-escalation and
assume-role pivots. A path to crown data is **pruned** when an RCP provably blocks the
read, and **downgraded to conditional** when an RCP governs it only under a condition.
This closes a named gap against Wiz's cross-policy effective-access evaluation and
deepens the one pillar the product is measured on, using data it already collected.

- **New resource-side ceiling in `engine/aws_effperm.py`.** `rcp_resource_effective`
  and `rcp_drop_reason` reuse the SCP level evaluator (root → OU → account, deny-wins,
  AND-across-levels) and add the two things that make an RCP different from an SCP.
- **A service gate that is load-bearing for correctness.** RCPs govern only a limited,
  AWS-published service set (S3, STS, KMS, SQS, Secrets Manager at launch). An action
  outside it is never pruned — a DynamoDB or RDS data edge is untouched, because RCPs
  do not apply there. Extending `RCP_SUPPORTED_SERVICES` lights up a service's edges
  with no other change.
- **Never a false prune.** Only a global, unconditional, principal- and
  resource-unscoped RCP deny drops a path. The common data-perimeter RCP
  ("deny unless `aws:PrincipalOrgID`") is conditioned, and any principal- or
  resource-scoped deny cannot be proved offline to block the in-org caller, so both
  downgrade the edge to conditional rather than remove it (`_rcp_policy_to_statements`).
- **Fail-open, like the SCP layer.** When the RCP policy type is not enabled, in the
  management account, outside an all-features organization, or when any level is
  unreadable, the RCP layer is not evaluated and the graph is byte-identical to before
  (`_get_rcp_context`).
- **Wired at scan time** into the `CAN_READ_DATA` hops for the two RCP-governed data
  targets — S3 crown buckets and Secrets Manager secrets — so the refinement reaches
  the stored ranked attack paths and choke points. The secrets emitter serves both
  Secrets Manager and SSM Parameter Store, so it derives the probe action from the
  target's own ARN: an SSM parameter (SSM is not RCP-governed) is never weighed against
  a Secrets Manager RCP. The DSPM datastore kinds (DynamoDB, RDS, Redshift, …) are not
  RCP-governed either and are deliberately left untouched. Dropped and downgraded edges
  are recorded as pruning evidence alongside the SCP ones, and the scan report now
  carries an `rcp_evaluated` flag beside `scp_evaluated`. `engine/aws_correlate.py` is
  untouched and stays byte-frozen — it simply sees fewer or condition-flagged edges,
  exactly as SCP pruning already works.
- **No new permission.** RCP documents are read with the same Organizations calls
  (`list_policies_for_target` / `describe_policy`) already used for SCPs; only the
  policy-type filter differs, so the shipped role and call surface are unchanged.

### Added — the resource's own policy refines the crown-jewel data hop

With the RCP ceiling in place, the `CAN_READ_DATA` hop now also weighs the resource's
**own resource-based policy** — the S3 bucket, KMS key, SQS queue, SNS topic, Lambda
function, or Secrets Manager policy — the second half of AWS's real cross-policy access
decision. This completes the cross-policy effective-access picture (identity ∩ boundary ∩
SCP ∩ RCP ∩ resource policy) and closes the matching Wiz P2 gap.

- **`resource_policy_effective` / `resource_policy_drop_reason` in `aws_effperm.py`.**
  Same-account, the identity policy already grants the read, so the resource policy can
  only subtract: a matching unconditional Deny **prunes** the hop, a conditioned Deny
  **downgrades** it. Cross-account, access needs both sides, so a resource-policy Allow for
  the caller is **required** — no matching Allow drops the hop. `principal_matches` resolves
  account-root, exact-ARN, service, wildcard, and `aws:PrincipalOrgID`-style principals.
- **Per-service fetch, fail-open.** `_resource_policy_doc` dispatches on the ARN's service
  (bucket policy / key policy / queue + topic attributes / function policy / secret policy),
  caches per target, and reads with the role the scanner already holds. An ungoverned
  service or an unreadable policy leaves the edge byte-identical to the identity-only
  decision — only a provable deny, or a cross-account read a readable policy grants nothing,
  ever prunes. `engine/aws_correlate.py` stays byte-frozen.

### Added — interactive Graph Explorer

The console could rank attack paths and answer a typed query as rows, but not let an analyst
**browse** the whole estate security graph. The Explorer screen (`/explorer`) does, turning
the graph the scanner already builds into a product — the "behind-as-queryable-product" Wiz
verdict.

- **A deterministic, kind-banded canvas** (`frontend/src/lib/explorer.ts` + `routes/Explorer.tsx`)
  over the `@xyflow/react` library already in the tree. Filter by resource kind or a saved
  question (run through the same WQL path as the Query screen), click any node to inspect its
  properties and connections, and focus a node to pivot onto just its neighbourhood. Selection
  and focus live in the URL, so a view is shareable. Never renders a dangling half-edge.

### Added — a new Code/ASPM pillar: SAST ingest, surfaced and delivered from CI

A SAST SARIF run (CodeQL / Semgrep) names a rule and a source location, not a CVE or a
package, so it was previously dropped from the CVE pipeline. It is now a first-class pillar.

- **Ingest lane (`engine/aws_ingest.py`).** A third `sast` lane parses CodeQL/Semgrep SARIF
  and binds each finding to the cloud resource the code **deploys to** (the same
  `resolve_owner` path a container finding uses). CWE is recovered from the rule's
  tags/properties. A mixed SARIF keeps CVEs in the findings lane and carries SAST alongside.
- **An annotation, never a path.** Findings land as `HAS_WEAKNESS` edges to `CodeWeakness`
  nodes, deliberately **absent from the path-traversal allowlist**, so a static weakness can
  never fabricate an attack path — it only amplifies the ranking of one that already exists.
  Ranked by severity amplified by the owning resource's reachability. Applied as a read-time
  overlay, so the native `graph_full` seed is untouched. New `sast_findings` table (SQLite +
  Postgres, `SCHEMA_VERSION` 18); route `GET /accounts/{id}/sast`.
- **Surfaced** in the console Findings screen under a new **Code** tab (folded into the
  `finding_catalog` grouped by CWE, display-only) and in the Graph Explorer as `CodeWeakness`
  nodes on their owning resources.
- **Delivered from CI.** A shell-only GitHub Action
  (`.github/actions/overwatch-sast-scan/`) runs Semgrep (or posts a pre-produced CodeQL
  SARIF) and pushes it to the ingest endpoint in one step, with the same read-only,
  zero-telemetry, SSRF-safe, fail-closed contract as the image-scan and IaC-gate actions and
  the same below-admin `ingest` token tier.

## [4.0.0] — 2026-10-08

**A major version because two things downstream of a finding change meaning, not
because the engine was rebuilt.** Forty-six checks were re-graded to render the
severity they declare: twenty-one now `FAIL` where they had only ever `WARN`ed, so
risk scores and failed-check counts rise on an estate that did not change, and
anything gating CI on a count needs re-baselining. And the `CIS` key now cites AWS
Foundations Benchmark **v7.0.0**, which renumbers every section by no constant
offset and drops thirty citations that were wrong even against v3.0 — an estate
audited against the current document can finally reconcile every finding. Both break
anyone who automated against the old counts, scores or citations, so the number says
so.

The rest of the release is reach, held to the same no-unreached-code discipline.
Five more CIS benchmarks are mapped as data — Storage, Compute, Database, Amazon
Linux 2 and End User Compute — the CSA CCM matrices are held as data rather than
recalled, the shipped IAM role now grants every call the engine makes (caught by a
call-surface ratchet before it could reach a customer as a silent `AccessDenied`),
and the unreached-module debt list is empty. 529 checks proven-firing, 587
registered, across 102 sections.

### Added — CIS AWS End User Compute Services v1.2.0, and one thing we refuse to read

All 34 recommendations mapped, **15 new checks** across two new sections, and a
blind spot closed: WorkSpaces and AppStream 2.0 are managed **desktops** — an
employee's whole working environment, running in the account, reachable from any
device on the internet unless somebody narrowed that — and MonitorCloud could see
neither. 572 → 587 checks, 100 → 102 sections.

This is a better document than its Storage sibling: **13 of its 34 recommendations
are Automated** where Storage had none, and most of section 5 maps onto fields the
API returns plainly. Two findings shaped the mapping, and both came from reading the
pinned service models rather than the recommendation text.

**All eight WorkDocs recommendations are unreachable, and six of them are a refusal
rather than a backlog item.** Every operation in the `workdocs` service model is
document- or user-scoped and takes an `AuthenticationToken`, which is issued to a
signed-in WorkDocs *user*, never to an IAM role. There is no administrative API
returning the site settings 4.3–4.8 govern (IP allow list, invite rules, public
sharing, inactive users). The operations a token *would* unlock — `DescribeUsers`,
`GetDocument`, `SearchResources` — read customer documents, which breaches
read-only-of-CONFIG. `test_no_check_ever_reads_workdocs_content` fails the build if
the scanner ever opens a `workdocs` client, and `workdocs:` is deliberately absent
from the shipped role. These rows stay blocked **even if a token were available**.

**2.17 cannot be audited from the account being scanned**, and its own audit does
not attempt to be. It asks that WorkSpaces API calls travel over a VPC endpoint —
a property of the *caller's* network path, which the account records nothing about.
The stated audit tells the operator to pass `--endpoint-url` themselves and confirm
the value they passed came back, which would pass from the open internet. Its
remediation creates an endpoint for `elasticloadbalancing`, a different service.
Together with 2.12 — whose audit concludes that uniform bundles are *approved*
bundles, which does not follow — this needed a new `UNSOUND` verdict that no sibling
mapping has: not a gap (we could build it) and not blocked (something can read it),
but a stated method that does not test the stated control.

- **`WKS-01..09` — Amazon WorkSpaces.** Volume encryption (2.3), browser access
  (2.6), IP access control groups (2.8), maintenance mode (2.10), unused desktops
  (2.14), directory MFA (2.2) and the RADIUS protocol carrying it (2.18).
- **`APS-01..06` — AppStream 2.0.** Default internet access (5.6), VPC attachment
  (5.1), private streaming endpoints (5.2), session limits (5.3/5.4/5.5) and image
  age (5.7).
- **Two checks the benchmark never asks for**, carrying no `CIS-EUC` key because the
  absence is the finding: `WKS-08` (desktop users are local administrators of their
  own machine, so a phished session becomes a persistent one) and `APS-05` (the
  fleet still answers **IMDSv1** — the credential-theft path EC2 closed with IMDSv2,
  on instances whose entire purpose is running software a user chose).
- **`WSW-02` was reused, not duplicated.** Section 3 has exactly one recommendation
  and an existing check already answered it; it gained the key rather than a twin.
- **Three unit traps the model caught.** `RadiusStatus` is `Completed`, not
  "Enabled" — the source uses both words and only one is real. The AppStream
  timeouts are in **seconds** while the document and console speak in **minutes**, so
  a check written from the prose compares 600 against 36,000 and passes everything.
  And `DisableIMDSV1` is named for the action, not the posture.
- **`WKS-07` refuses to oversell its own fix.** MS-CHAPv2 is the strongest of the
  four protocols Directory Service offers, which is not the same as strong; the
  finding says so, and a test asserts the message keeps saying so.
- **The call-surface ratchet worked.** The six new `workspaces:` and `appstream:`
  grants were caught by `test_call_surface` before they could reach a customer as
  silent AccessDenied, and added to the role in both the CloudFormation and
  Terraform twins. This is the first batch since that guard landed.
- **`AC-3` and `SC-7` rather than `AC-17`/`AC-12`.** Remote access and session
  termination are what these checks really assert, and neither is in the fixed
  38-control NIST axis — widening the universe as a side effect of adding checks is
  how a coverage denominator stops meaning anything. Same call the DRS rows record.

### Fixed — remediations that could not be run, and the role picker that offered roles it could not grant

**Two copies of every remediation, and the guard watched one of them.** A
2024 hardening pass fixed `aws lambda update-function-code-signing-config`
(not an operation — it is `put-`) and `--encrypt-at-rest-options` (the
OpenSearch flag is `--encryption-at-rest-options`), recorded both as done, and
added `test_no_known_invalid_cli_tokens` to ban them by name. That test reads
`FINDING_DETAIL`. `REMEDIATION_MAP` holds a **second, independently written**
copy of the same advice — so both invalid tokens shipped in the one-line
remediation for another year, LMB-06's beside a correct sibling and OSR-02's
one line from OSR-03, which spells the flag right.

Naming bad tokens one at a time can only catch mistakes already made, in the
one place someone thought to look. `tests/test_remediation_cli_verbs.py` asks
**botocore** instead, across both maps: `xform_name` is the transform the AWS
CLI itself uses to turn an operation into a command word, so every
`aws <service> <verb> --flag` is checked against the shipped model. Across
2,537 commands and 5,258 flags it found **13 further defects** beyond those two
— and most were not typos but procedures that cannot work:

- **SM-01, SM-04, AISPM-03, AIPATH-01** — `update-notebook-instance
  --direct-internet-access` / `--subnet-id`. Both are fixed at **creation**;
  the advertised one-command fix fails every time. These are now replacements,
  with the back-up-first step the delete requires. AIPATH-01 also had its
  containment order backwards as a result: the identity leg is the faster one.
- **AGT-03** — `--server-side-encryption-configuration` belongs to the data
  **source**, not the knowledge base. Right flag, wrong command.
- **DOCDB-07** — `--no-publicly-accessible`, which DocumentDB does not have.
  RDS and Neptune do, which is presumably where it was copied from; NEP-06 uses
  it correctly and was untouched. Reachability there is the security group and
  the subnet group, and the subnet group cannot be changed on a live cluster.
- **DOCDB-02, NEP-01** — `restore-db-cluster-from-snapshot --storage-encrypted`.
  The flag is real on `create-db-cluster` and absent from the restore; the key
  you name is what encrypts it.
- **MDB-05** — `--auto-minor-version-upgrade` on `memorydb update-cluster`:
  create-time only.
- **AGC-06** — `--no-exception-level`, for a field that is a *string* whose only
  value is `DEBUG`. The remediation's own sentence said "by omitting
  exceptionLevel", which is exactly right and not what the flag it then printed
  does. Found only after the negation rule was narrowed to genuinely boolean
  members — the first, looser version had pardoned every `--no-anything`.
- **APS-05** — `--disable-imds-v1` → `--disable-imdsv1`.
- **PCA-01** — `acm-pca list-certificates` does not exist; enumerating what a
  private CA has issued is an audit report.
- **IMI-01** — `aws iotmanagedintegrations` is the **signing** name, correct in
  the IAM action beside it and wrong as a CLI command word, which is
  `iot-managed-integrations`. Nothing distinguished them because both were typed.

The remaining 53 unresolved flags are CLI customizations botocore does not model
(`ec2 ... --port`, `lambda publish-layer-version --zip-file`) or flags named in
prose — LSAIL-03 cites `--add-on-request` precisely to say it is *not* the path.
They are a closed ratchet, not a pardon: a new unknown flag fails the build, and
a stale entry fails too, so the list cannot rot into permission.

**The console offered two roles it could not grant.** `MemberReq.role` in
`cnapp_api` validated against a hand-written `^(viewer|ingest|admin)$` — a third
copy of a role list that `cnapp_workspace` already held twice. `auditor` and
`analyst`, two of the four roles `GET /roles` serves to the picker, were
rejected with a 422, and the default was `viewer`, the deprecated alias that
same endpoint documents as the one thing new grants should not use. The console
initialises its picker to `auditor`, so the most ordinary action on the screen —
open it, type a username, grant — failed. It went unnoticed because the adjacent
*create a user* flow validates against `ASSIGNABLE_ROLES` and worked.

The pattern is now derived from `cnapp_workspace.ACCEPTED_ROLES` (renamed from
`_ROLES` precisely because the API layer needs it), `viewer` stays accepted on
write and is no longer a default anywhere, and a test grants every assignable
role through the real endpoint.

### Fixed — the role we ship now grants every call the engine makes

**The scanner could issue 352 IAM actions. The role named 124.** The other 228 were
assumed to arrive through the `SecurityAudit` and `ViewOnlyAccess` managed policies
attached alongside. Mostly they do — but nothing checked, AWS revises managed policies
without announcing it, and the assumption was already wrong: the six `drs:` and
`backup:` reads added for the CIS Storage benchmark shipped with **no grant in any
policy**, because Elastic Disaster Recovery postdates SecurityAudit entirely.

That failure is invisible from inside the product. A denied call becomes a coverage
note, the scan completes, the console renders, and the section simply has nothing in
it — which is what a clean account looks like. `deploy/cnapp-scanner-role.yaml` has
said the right thing about this since batch 1: *"a check that silently degrades to a
coverage note in every real deployment is worse than one that asks for the grant it
needs."* It was applied one service at a time and never to the whole surface.

- **`scripts/gen_call_surface.py`** derives the surface from the source by AST and
  resolves every IAM action through botocore. The prefix comes from
  `metadata.signingName`, never the boto3 client name — a distinction this repository
  has got wrong six times by hand (`sso-admin`/`sso`, `amp`/`aps`,
  `bedrock-agentcore-control`/`bedrock-agentcore`, `emr`/`elasticmapreduce`,
  `cloudhsmv2`/`cloudhsm`, CodeGuru Profiler's hyphen), each producing a policy that
  grants nothing while reading correctly. Resolving it from the shipped model closes
  the seventh for all 105 services at once.
- **`CnappScannerServiceReads`**, a second inline policy carrying the 215 actions the
  role did not name, in five reviewable groups. Second rather than more Sids in the
  first because an inline policy document caps at 10,240 characters and one document
  holding the whole surface renders past 9,300; split, the two sit at 4,751 and 6,766.
  Mirrored in the Terraform module, and `test_terraform_parity` now compares them
  **per policy** rather than as one pooled set, so an action cannot drift between
  documents unnoticed.
- **Named actions, not verb wildcards.** `ec2:Describe*` and four siblings would have
  been shorter, and would have granted about 2,590 actions beyond what the engine
  calls — including `s3:GetObject`, the workload-data read that keeps `ReadOnlyAccess`
  off this role. A test refuses any wildcard in a shipped policy.
- **`tests/test_call_surface.py` is the ratchet.** A new boto3 call fails the build
  until the role grants it. Committed alongside `tests/call_surface_baseline.py`,
  generated the way `perm_ledger_baseline.py` is and living beside it for the same
  reason: it is build data, not something production imports.

**Two blind spots the converse test found.** Asserting that every *granted* action is
one the engine can call reported 22 grants with no visible caller. Eighteen were real
calls the AST walk could not see — a client passed to a helper
(`self._audit_agentcore_gateways(ac, ...)`, where every AgentCore read happens one
frame down) and operations dispatched by name out of a table (`getattr(ac, op)` over
`aws_agentcore.LIST_OPERATIONS`). Teaching the deriver both raised the surface from
295 actions to 352, which means the first version of this work would have shipped 57
actions short. `CALL_SURFACE_EXTRA` in `aws_agentcore.py` declares the dynamic ones,
derived from `LIST_OPERATIONS` itself so it cannot drift.

**Four genuine over-grants, recorded rather than removed.** `cloudformation:ListStacks`
(the engine calls `DescribeStacks`), `codeartifact:ListRepositories` (it calls
`ListRepositoriesInDomain`), `ec2:GetEbsDefaultKmsKeyId` (it calls
`GetEbsEncryptionByDefault`) and `ec2:GetSnapshotBlockPublicAccessState` have no
caller. They are pinned in `KNOWN_OVER_GRANTS` with a test that fails when one gains a
caller or is removed — because after two analyser blind spots surfaced in a single
afternoon, "no caller visible" earns less confidence than it appears to, and deleting
a grant is safe only once you are sure.

**What this does not do.** It answers *may the role make this call*, not *which check
needs it*. Per-check attribution stays in `engine/aws_perm_ledger.py`, hand-authored
against call sites and covering 266 of 572 checks. A derived draft agreed with those
hand-authored declarations exactly on 91 of 261 and was deliberately not promoted.

### Added — CIS AWS Storage Services Benchmark v1.0.0, and a verdict for advice that is wrong

All 56 recommendations mapped, six new checks, and one finding worth stating plainly:
**this benchmark is materially weaker than its three siblings.** CIS marks every one of
the 56 "Manual" — not a single Automated control, where Foundations, Compute and
Database all carry substantial Automated sets. Seven recommendations have **no audit
procedure at all**: the heading is present and the body is empty. Around thirty have no
remediation text. And two would **reduce security if followed**.

- **`engine/aws_cis_storage_map.py`** — the mapping, as data. 56 rows, one per
  recommendation, under nine verdicts. Two of those nine exist because no sibling
  mapping needed them:
  - **`UNSAFE` (2 rows).** 2.2's audit procedure directs the reader to open SSH, HTTP
    and HTTPS to anywhere — the exact state `SEG-01`, `SEG-06` and `VPC-05` FAIL on.
    3.5 directs the reader to restrict EFS mount-target ingress to port 22, which is
    SSH; EFS serves NFS on 2049, so a group built to that instruction blocks every
    legitimate mount and admits nothing useful to an attacker. Neither will be built,
    and `test_no_check_ever_cites_an_unsafe_recommendation` makes citing either a build
    failure — the row is recorded so nobody files it as backlog in a year's time.
  - **`NO_AUDIT` (7 rows).** A hole in the source, which is neither a gap of ours nor a
    decision of ours, and saying so is more honest than either.
  - The rest: 7 `covered`, 13 `decided elsewhere` (generic IAM recommendations filed
    under "EBS"), 10 `gap` — the real backlog — 5 `blocked` on in-guest filesystem
    reads, 5 `process`, 5 `vacuous`, 2 `declined`.
- **`DRS-01..04` — Elastic Disaster Recovery, a new section.** Section 6 is the only
  part of the document naming settings a scanner can read, and what it points at is
  worth having: a staging subnet holding a continuous, byte-for-byte copy of every
  protected disk — production data living outside production, under a template nobody
  administers alongside the workloads it shadows. `ebsEncryption` carries a real `NONE`
  value, so "all of it, unencrypted, where nobody looks" is a state the API will report
  if asked, and nothing in MonitorCloud asked until now. Also public replication routing
  (`DRS-02`), stalled replication (`DRS-03`), and whether recovery has **ever** been
  exercised (`DRS-04`, from `lastLaunchResult`, which answers benchmark 6.8 directly
  rather than by inference).
- **`BCK-04`/`BCK-05` — the two questions the benchmark never asks.** Its AWS Backup
  section asks repeatedly that backups be *created* and never once whether they survive
  the loss of the region or the compromise of the account. `BCK-04` fails a plan whose
  rules carry no `CopyActions`; `BCK-05` fails a vault on an AWS-owned key, which the
  account cannot audit, rotate or revoke. Both deliberately carry **no `CIS-STORAGE`
  key** — that absence is the finding, and a test pins it.
- **`engine/aws_cis_storage.py`** — the decisions, pure: no boto3, no clock, every
  branch unit-testable. Every field name and enum was read off the pinned botocore
  model rather than recalled. In-flight replication states (`INITIAL_SYNC`, `BACKLOG`,
  `RESCAN`, …) are deliberately **not** failures: a server catching up is working, and
  failing it would make every freshly-added server a finding for as long as the first
  sync takes.
- **`CIS-STORAGE` is its own compliance key**, not a fold into `CIS`, because the
  section numbers collide — "2.1" means a different thing in each document and one key
  would silently merge two claims. The key lands only on a check named by a `covered`
  row *and* belonging to that row's own service section: `EC2-17` is named by 2.4 and
  keeps its `CIS-COMPUTE` citation, so a benchmark mapping cannot quietly re-label
  checks belonging to other pillars.
- **`docs/CIS_STORAGE_BENCHMARK.md`** — generated by `scripts/cis_storage_benchmark.py`
  from the mapping, never hand-edited. As with its three siblings, the source PDF is
  **not** in this repository and no title, rationale, audit or remediation text is
  reproduced; recommendation *numbers* are references.
- **The ratchet moved as designed.** 566 → 572 registered checks, and proven-failing
  508 → 514: exactly +6, because the six arrived **with** their driving tests. That is
  the first batch to land since the never-observed ceiling was set to 0, and it is what
  the ceiling was for — there is no backlog for a check to hide in, so the two numbers
  move together in one commit or the build fails.

### Fixed — a failed read is no longer reported as a security finding

Ten checks answered a failed AWS call with `_add("FAIL", <id>, ..., str(e))` — the
exception's text, as the finding. That was wrong twice over. A denied or throttled
call produced a **FAIL carrying that check's remediation**, telling an operator to fix
a misconfiguration nobody observed when their real problem was a missing grant. And
for all ten that error path was the check's **only** literal FAIL, so — because `_add`
reads severity, compliance and remediation from the catalogue for no other status —
the declared severity was reachable only by the call breaking, while the
misconfiguration the check exists to find emitted WARN, forced to LOW with no
remediation. The catalogue was describing the error handler.

Nothing asserted any of it: removing the whole shape broke no existing test.

- **`AWSLiveScanner._read_failed` replaces all ten sites** (BDR-04, BDR-05, DDB-01,
  EC2-05, R53-02, R53-04, SNS-01, SNS-04, SQS-03, SQS-04). A failed read now emits
  WARN — never silence, which would be a phantom pass — names the action that failed,
  and records the denial in the coverage ledger.
- **Two conditions earned a real FAIL.** `BDR-05` (a customer-managed policy allowing
  `bedrock:*` or `*` on `*`, the same class the IAM checks already FAIL for) and
  `SNS-04` (a cross-account subscription), the latter now gated on the
  trusted-account allowlist so a named partner account is a decision rather than a
  finding — the same gate as `LMB-14`, `AMI-05` and `ECS-14`.
- **Six severities corrected to LOW** — `BDR-04`, `DDB-01`, `EC2-05`, `R53-02`,
  `SNS-01`, `SQS-03`. Each describes a hardening preference or an
  honest could-not-determine ("consider PrivateLink", "consider CMK", "verify if
  intentional"), so the code was right and the catalogue was not. No scoring change:
  a WARN already rendered LOW. Three of the six were declared **twice** in
  `CHECK_SEVERITY`, so every occurrence was replaced — editing the first does nothing,
  silently.
- **Two tripwires.** No check declared above LOW may have its only FAIL inside an
  `except` handler (`S3-03` is exempt and justified: `get_bucket_encryption` raises
  when a bucket has no default encryption, so there the exception *is* the signal).
  And the count of FAIL findings whose message is just an exception's text is now
  ratcheted, shrink-only.

**All 32 sites are now converted** (the ten above plus 22 more in checks that also had
real FAIL paths, five of them CRITICAL — a throttled `DescribeTrails` produced a
CRITICAL `LOG-01: <boto error text>`). The ratchet floor is zero.

- **Absence is not refusal.** `S3-01`, `S3-03` and `LOG-05` each signalled both by
  raising and reported the first for both — "No BPA config", "No default encryption",
  "Security Hub not enabled in this region" — asserting facts about the account that
  had never been established. All three now split on the error code;
  `ServerSideEncryptionConfigurationNotFoundError` and `InvalidAccessException` stay
  FAILs because there they *are* the detection.
- **A second false proof fell out.** `VPC-01` left `CHECK_FIRING`'s proven-failing set
  when its error path stopped being a FAIL: the product's most recognisable check —
  a security group opening SSH to `0.0.0.0/0` — had only ever been certified by a test
  that made `DescribeSecurityGroups` throw. It now has driving tests for the real path.

### Changed — every AWS client is built with a retry and identification policy

`_client()` passed no botocore `Config`, so all 94 sections ran on the default `legacy`
retry mode: a fixed handful of attempts, no client-side rate limiting. That is sized for
an application making a few calls, not a scan enumerating 94 services across every
region — and the account most likely to throttle is the large one whose posture matters
most, which was also the one most likely to be handed the fabricated findings above.

- `retries={"mode": "adaptive", "max_attempts": 10}` — adaptive adds the rate limiter
  that slows down *before* being throttled; more attempts alone just spends the budget
  faster.
- `user_agent_extra="MonitorCloud/<version>"`, so an operator reviewing their own
  CloudTrail can tell our reads from anything else using the same role.

Note for contributors: **boto3 is not installed in the test environment**, so
`HAS_BOTO3` is False and `_client()` had never been executed by any of the ~6000 tests —
every AWS client in the suite is a `MagicMock` injected straight into `_clients`. That
is why nothing caught the missing retry policy. The new tests supply the two names the
real import would have bound rather than skipping.

### Added — CIS AWS Compute Services Benchmark v2.0.0 (43 checks, 3 sections)

Full coverage of the benchmark's 82 recommendations: 33 were already covered, 44 are
covered by the 43 checks added here, and 5 cannot be decided from the AWS control plane
at all. `docs/CIS_COMPUTE_BENCHMARK.md` maps every recommendation to the check that
answers it, and names the reason for each of the five that has none.

- **New sections: `APPRUNNER`, `BATCH`, `BEANSTALK`.** These three services had no
  coverage of any kind. They are in the default run list, which costs one List plus one
  Describe each on every scan — a section registered in `CHECK_MAP` but absent from
  `SECTIONS` never runs, which is the defect that hid four AI sections.
- **New checks in existing sections.** AMI: `AMI-04` naming convention, `AMI-05` image
  provenance. EC2: `EC2-10`/`EC2-11` organizational tag policy, `EC2-12` instance age,
  `EC2-13` detailed monitoring, `EC2-14` default security group in use, `EC2-15`
  detached ENIs, `EC2-16` long-stopped instances, `EC2-17` volumes surviving
  termination, `ASG-02` tag propagation. ECS: `ECS-09` Fargate platform version,
  `ECS-10` Container Insights, `ECS-11`/`ECS-12`/`ECS-13` tagging, `ECS-14` image
  provenance, `ECS-15` task-set public IPs, `ECS-16` network mode, `ECS-17` ECS Exec
  session logging, `FARGATE-03` ephemeral-storage CMK. Lambda: `LMB-10` Insights,
  `LMB-11` shared execution roles, `LMB-12` missing execution roles, `LMB-13` admin
  execution roles, `LMB-14` unknown cross-account grants, `LMB-15` environment CMK,
  `LMB-16` public layers, `LMB-17` recursion detection. Lightsail: `LSAIL-03` IPv6,
  `LSAIL-04`..`LSAIL-07` buckets — which are invisible to the S3 API and to S3 Block
  Public Access. Image Builder: `IMGB-02` distribution configs, `IMGB-03` build cleanup.
- **`AMI-04` reports NOT EVALUATED until configured.** A naming convention is an
  organisational fact no AMI reveals; set `OVERWATCH_AMI_NAME_PATTERN` or
  `scanner.ami_name_pattern` to make it evaluate. Guessing a pattern would fail correct
  estates.
- **Compute-benchmark mappings use a `CIS-COMPUTE` compliance key**, not `CIS`. The 123
  existing `CIS` mappings are all AWS *Foundations* numbering, and the Compute benchmark
  re-uses those numbers for different controls.
- **All 43 arrived with driving tests.** `docs/CHECK_FIRING.md` goes 460 → 503
  registered and 331 → 374 proven-to-FAIL, with never-observed **down** from 62 to 61.
  `tests/test_cis_compute.py` asserts the same invariant over its own declarations, so a
  forty-fourth check without a driving test fails immediately.

### Changed — permissions

- **23 read actions added to the shipped role's requested surface** (App Runner, Batch,
  Beanstalk, the ECS cluster/service/task-set describes, two Image Builder reads, three
  Lambda reads, `lightsail:GetBuckets`, `organizations:ListPolicies`). All are
  `Describe`/`Get`/`List` — `aws_checkdef` rejects a write verb at construction — and
  each carries a written justification in the permission ledger.
  `tests/perm_ledger_baseline.py` was regenerated to record the widening.

### Changed — findings (BREAKING for anyone gating on counts or scores)

Both entries below come from `docs/CHECK_FIRING.md`, which measures which checks the
suite can actually make fire. `_add` reads severity, compliance and remediation from
the catalogue **only for a FAIL** — a WARN is forced to LOW and carries no
remediation — so a check registered MEDIUM or HIGH that can only WARN has never
rendered what the catalogue advertises for it. 46 checks were in that state.

- **21 checks now emit FAIL where they previously emitted WARN.** Each describes a
  definite misconfiguration and sat beside siblings in the same function that already
  FAIL for comparable conditions: `ECS-02` (container runs as root) and `ECS-05`
  (writable root filesystem) next to `ECS-01`/`ECS-03`; `SEC-02` (rotation interval
  past 90 days) next to `SEC-01` (rotation off); `WAF-04` (default action ALLOW) next
  to `WAF-03` (no rules). Also `S3-05`, `S3-07`, `S3-08`, `VPC-04` (CIS 5.4 default
  security group), `CNT-04`, `CFN-06`, `GLC-02`, `LOG-06`, `LOG-08`, `RDS-08`,
  `RSS-04`, `ELB-07`, `ELC-04`, `EKS-08`, `KIEM-02`, `KIEM-03`, `KSPM-04`.

  **Risk scores and failed-check counts will rise on existing estates**, because
  findings that scored 0.5 as a forced-LOW WARN now score at their declared severity.
  Anything gating CI on a failed-check count needs re-baselining.

- **22 checks are now declared LOW** to match what they can render, rather than
  advertising a severity they could never reach. Three kinds: a hardening
  **preference** rather than a defect (`SEC-03`, `SEC-04`, `SFN-03`, `RSS-02`,
  `BDR-03`, `AGT-01`, `AGT-03`, `LMB-02`, `LMB-05`, `DDB-03`, `RS-07`, `AGC-03`,
  `AGC-04`, `DIRSVC-02`); an honest **could-not-determine** (`WINVULN-03`, whose WARN
  exists specifically to remove a silent false-clean, plus `VPC-06`, `EKS-04`,
  `EKS-05`, `EKS-07`); and a **gradation** beneath a check that already FAILs
  (`AILOG-05`/`AILOG-06`, where `AILOG-04` owns the total-absence FAIL) or resting on
  evidence too weak to assert (`MART-03`, whose only ownership signal is whether a
  bucket NAME carries a different account id). No scoring change: a WARN already
  rendered LOW.

`WAF-01`, `SHAI-03` and `ACM-05` are deliberately untouched. Each needs a logic
change rather than a status flip — `WAF-01`'s only posture WARN is "no Web ACLs in
this scope", and a blanket FAIL would flag every account with nothing to protect.

### Fixed

- **`S3-07` reported "no bucket policy enforcing TLS-only access" on AccessDenied.**
  One exception handler answered two different questions: a missing policy (TLS is
  genuinely not enforced) and an unreadable one (we could not tell). It stated the
  first for both. The `S3-09` line immediately below it already drew exactly this
  distinction. Access-denied now WARNs as UNKNOWN; a genuinely absent policy FAILs.
- **Seven `CHECK_SEVERITY` entries were declared twice with different values.** The
  map re-declares some ids in a later "backfilled" block and a dict literal takes the
  last, so editing the first occurrence changed nothing, silently.
  `test_check_maps_lockstep.py` now fails on any duplicate whose values disagree
  unless it is named as an intentional override (`SM-02` and `SM-04`, which are
  raised to HIGH on purpose).

### Added

- **`NHI` section (SECTION 91) — `NHI-01`..`NHI-05` can now fire.**
  `engine/aws_nhi.py` shipped complete, with its own test file, and nothing ever
  called it: it was imported by three production modules (its CheckDefs register at
  import time, which is what put the five ids in all four metadata maps) and
  referenced by none of them. The checks were catalogued, counted in the published
  total, and unreachable. The section reads the principals `_get_iam_principals`
  already fetches and the credential report the IAM section already reads — **no new
  API call and no new IAM grant**. `_get_iam_principals` now also carries the raw
  `AssumeRolePolicyDocument` and resource tags, both already present on the same
  `GetAccountAuthorizationDetails` page; the raw document is what lets `NHI-04`
  (`sts:ExternalId`) and `NHI-05` (`:sub`) reach a verdict instead of reporting
  themselves `NOT_EVALUATED`.
- **`test_unreached_modules.py` now asks whether a module is CALLED, not merely
  imported.** An unused import satisfied the old ratchet, which is why `aws_nhi`
  hid in it. A module that registers CheckDefs must have a production caller.

### Changed — the `CIS` key now means AWS Foundations Benchmark v7.0.0 (BREAKING for anyone reconciling citations)

The framework registry said v3.0 and a test asserted the rendered citation read
`CIS AWS Foundations Benchmark v3.0/1.5`. That was honest rather than stale — and it
was still a problem, because **v7.0.0 renumbers every section**. Section 1 is now the
Introduction and carries no recommendations at all, so every `1.x` citation this
product emitted pointed at nothing, and an estate audited against the current document
could not reconcile a single MonitorCloud finding with it.

- **The move is not a constant offset, which is the trap.** IAM `1.x`→`2.x`, Storage
  `2.x`→`3.x`, Logging `3.x`→`4.x`, Monitoring `4.x`→`5.x`, Networking `5.x`→`6.x` —
  but two IAM recommendations were eliminated on the way, so `1.12` lands on `2.11` and
  `1.14` on `2.12`. Anyone assuming `+1` mis-cites both.
- **All 70 recommendations are mapped as data** in `engine/aws_cis_foundations_map.py`,
  with 0 gaps. `RENUMBERED`, `REPOINTED`, `MISCITED` and `EKS_NUMBERED` record what
  moved, what was re-pointed and what was removed. `docs/CIS_FOUNDATIONS_BENCHMARK.md`
  is **generated** by `scripts/cis_foundations_benchmark.py` and must not be hand-edited;
  `tests/test_cis_foundations_mapping.py` enforces the mapping in both directions.
- **30 citations are removed rather than renumbered.** Checking the benchmark in the
  round found citations that were wrong against v3.0 too — each rendered as a
  well-formed reference into a real document, at a control about something else. That
  is the argument for mapping a benchmark rather than renumbering one.
- **19 new checks, all arriving proven**: `ACCT-01`/`ACCT-02`, `EC2-18`,
  `IAM-11`..`IAM-15`, `LOG-11`/`LOG-12`, `ORG-01`..`ORG-06`, `S3-11`, `VPC-07`/`VPC-08`
  (535 → 554 registered). `ACCT-01` decides POPULATED and not CURRENT, because no API
  says whether an account's contact record is up to date.
- **Never add a `CIS` citation by hand.** Add the row to the mapping. The sibling
  benchmarks keep their own keys (`CIS-COMPUTE`, `CIS-DB`, `CIS-AL2`) because the
  documents reuse section numbers for unrelated controls: `2.2` is the account contact
  record in Foundations v7.0.0, EBS encryption in Compute, Aurora encryption at rest in
  Database, and special-purpose services in Amazon Linux 2.

### Added — CIS AWS Database Services Benchmark v1.0.0 (98 recommendations, 42 checks)

`engine/aws_cis_db_map.py` holds all 98 rows and `scripts/cis_db_benchmark.py` renders
`docs/CIS_DATABASE_BENCHMARK.md` from it. **The mapping is data, not a table.** A 98-row
compliance mapping is exactly the artefact that ends up in front of an auditor, and a
hand-typed one sitting beside a catalogue that moves stops being true the first time a
check is renamed. 42 checks now carry a `CIS-DB` key; 31 recommendations are covered by
a check that can FAIL.

- **Seven verdicts, not two**: covered / observed only / decided elsewhere / gap /
  declined / process / vacuous. The tests assert every cited check exists, every
  recommendation appears once, the numbering is complete per section, and the keys agree
  in **both** directions — the reverse direction being the one that actually rots.
- **Nine gaps built** (554 → 563): `DDB-06`/`DDB-07`, `DOCDB-09`/`DOCDB-10`, `ELC-09`,
  `MDB-07`, `NEP-11`, `TS-03`/`TS-04`.
- **Four gaps proved unbuildable and reclassified with the reason recorded as data.** A
  gap nobody can close is a backlog item that never leaves. `5.8` and `5.9` are misfiled
  in the benchmark — both sit in the ElastiCache section and both walk the Amazon
  Keyspaces console — and read as Keyspaces controls they run into a decision already
  written down here: Keyspaces authorises `ListKeyspaces`, `ListTables` and `GetTable`
  under `cassandra:Select`, the same action that reads table rows, so covering it would
  put a customer-data read in the default scanning role. **Declined, not deferred.**
  `6.4` (MemoryDB audit logging) is configurable in the console and absent from the
  pinned botocore model entirely. `10.8` is a process control with no per-table setting
  to inspect.
- **`DDB-06` and `TS-03` are scoped narrowly on purpose, and the scoping is the design.**
  The naive reading of "implement fine-grained access control" fires on any principal
  holding item-level actions — the normal, correct shape for a service that owns its
  table — producing a finding on nearly every application role in the estate, which
  trains people to filter the id out, at which point the real finding is invisible too.
  Both fire only on grants reaching **every** table with no `dynamodb:LeadingKeys` or
  `dynamodb:Attributes` condition narrowing them. Condition keys match
  case-insensitively because IAM does; action patterns go through `fnmatch` because
  `dynamodb:Get*` is a real grant shape that exact-matching reads as covering nothing.
- **Reading the shipped model rather than assuming caught two errors before they
  shipped, and both would have been quiet.** MemoryDB's member is `SnsTopicArn`, not
  `SNSTopicArn` — the obvious spelling reads `None` on every cluster and fails all of
  them, a check that is always right for entirely the wrong reason. And DocumentDB and
  Neptune are authorised under `rds:`, not under their own prefixes: the boto3 *client*
  is named `docdb`/`neptune`, the IAM *action* is `rds:`. The first version declared
  `docdb:DescribePendingMaintenanceActions` and `neptune:DescribeEventSubscriptions`,
  actions that do not exist, which an operator would have pasted into a policy that then
  granted nothing.

### Added — CIS Amazon Linux 2 Benchmark v4.0.0: 287 recommendations classified, 35 decidable

**The ratio is the result, not an embarrassment.** This is an *operating system*
benchmark and MonitorCloud is an *agentless control-plane scanner*. Classifying all 287 by
the state their own audit commands read settles it: file content 125, running kernel 46,
file permissions 41, installed packages 37, account files 21, systemd units 7,
unclassified 10. Only packages and services are visible from outside the instance,
through **SSM Inventory** — the one read-only path to in-guest state this product has.
Reading a file would need `ssm:SendCommand`, which executes code on the host and is a
write, outside the read-only-of-CONFIG charter the scanning role is built on.

- **Three checks (563 → 566): `AL2-01`, `AL2-02`, `AL2-03`.** `AL2-00` is an INFO-only
  coverage statement and deliberately unregistered, like `CREDEXP-00`.
- **No check was registered for the other 252.** Doing so would have put the largest
  block of registered-but-unreachable checks in this product's history into the
  catalogue — the precise failure `docs/CHECK_FIRING.md` measures and
  `tests/test_unreached_modules.py` keeps at zero. Never-observed (28) and
  never-driven-to-failure (62) held exactly steady.
- **`BLOCKED` is not `gap`, and the distinction is load-bearing.** In the sibling
  mappings a gap is a backlog item somebody could build this afternoon. Every row here
  waits on a named capability that does not exist, so filing them as gaps would have
  advertised a 252-item backlog that is entirely unactionable. `BLOCKERS` records what
  would lift each one: **FILESYSTEM (199)** — reading a file inside the instance;
  `aws_sidescan_fs.DissectExtractor` raises `SideScanUnavailable` on purpose and never
  returns a guessed inventory, which could false-clean a vulnerable host. Pinning
  `dissect.target`, committing golden ext4/xfs images and validating on a Linux CI runner
  lights up all 199. **RUNTIME (46)** — the *running* kernel; a disk image shows what is
  configured in `/etc/sysctl.d`, not what is in effect. **SERVICE_INVENTORY (7)** —
  `AWS:Service` collects Windows services, and `AL2-03` reads what is there and states
  what it could not decide rather than hard-coding a claim about AWS's inventory schema.
- **`CIS-AL2` is the eighth native framework** and the first that is not an AWS-service
  benchmark at all, which is why its family is `os`.
- **This mapping reproduces no recommendation titles at all**, not even paraphrased — a
  stronger position than the three sibling mappings needed to take, and the reason its
  rows carry a data-source classification instead of a label. What appears verbatim is
  package and unit *names*, which are facts about the operating system. CIS Benchmarks
  may not be redistributed and the PDFs are not in this repository.
- **The CIS Amazon Linux 2 STIG Benchmark v2.0.0 (380 further recommendations) is
  deliberately not mapped**: same shape of problem, so it would add 380 rows that nearly
  all read `BLOCKED`. That is length without information until the extractor exists.

### Added — database services the product could not see at all

- **`MEMORYDB` (section 96), `MDB-01`..`MDB-06`.** The `memorydb` client had been
  constructed exactly once in the entire codebase, for DSPM crown-jewel discovery. An
  account could hold a durable Redis datastore with unauthenticated access, no snapshots
  and TLS off, and MonitorCloud reported nothing about any of it. **`MDB-02` is why the
  section is worth having**: botocore's own enum for `Authentication.Type` is
  `['password', 'no-password', 'iam']`, and a `no-password` user can be connected as by
  anything that reaches the endpoint — a direct observation rather than an inference.
  MemoryDB creates such a user **by default**, so the untouched cluster is the exposed
  one and its only protection is a security group. CRITICAL, and it resolves the
  cluster's ACL to its actual members rather than matching the default ACL's name, which
  a rename defeats.
- **Timestream, `TS-01`/`TS-02`.** With magnetic-store writes enabled, records that fail
  validation are not discarded — the *service* writes them to an S3 bucket in full. That
  is real customer telemetry accumulating in a location created by the service rather
  than by the team. `TS-02` asks whether that bucket exists at all: with magnetic-store
  writes on and no rejected-data location, failures are silent, and for a service that
  frequently holds the telemetry detection relies on, a silent gap is indistinguishable
  from a period when nothing happened.
- **TLS is now checked for being *required*, not merely accepted** — `RDS-14` (instance
  parameter group), `AUR-06` (cluster parameter group, because an Aurora Serverless v1
  cluster has no instances for `RDS-14` to read a group from), `DOCDB-06` and `NEP-05`,
  all HIGH. Every RDS engine accepts TLS; almost none require it, the setting lives in a
  parameter group, and no check in this product had ever read one — a repo-wide search
  for `force_ssl`, `require_secure_transport`, `describe_db_parameters` and
  `describe_db_cluster_parameters` returned nothing at all. A database that merely
  *accepts* TLS serves any client that does not ask for it, in cleartext, with no
  complaint and no log entry. Unlike encryption at rest, reading that traffic needs only
  a position on the network. The decision is a pure function in `engine/aws_cis_db.py`.
- **Four settings now read from the plane that owns them.** `AUR-07`/`AUR-08` close a
  split that made `RDS-03` and `RDS-08` quietly wrong for Aurora: the *cluster* owns
  `BackupRetentionPeriod` and `IAMDatabaseAuthenticationEnabled`, and a Serverless v1
  cluster has no instances at all. `ELC-07`/`ELC-08` read two fields already arriving in
  a response the ElastiCache section paginated and never looked at. No new API call, no
  new IAM grant. **`AUR-07`'s threshold is `< 7` days rather than `== 0`, deliberately**:
  a cluster's minimum retention is 1, so "backups disabled" is unreachable and a `== 0`
  test would be a check that can never fire. The real gap is the default — a cluster
  nobody configured retains one day, which makes backup retention a detection-latency
  control more than a backup control.
- **Keyspaces was built and withdrawn**, and QLDB is declined on checkable evidence
  rather than judgement. `docs/CIS_DATABASE_PLAN.md` records the departures from plan.

### Fixed — DocumentDB and Neptune were scored as Aurora, and then as RDS

They are separate services sharing one control plane, so `rds:DescribeDBClusters` and
`rds:DescribeDBInstances` return them alongside the real thing. Neither loop applied an
engine filter. The codebase already knew better in one place — `_dspm_rds` branches on
`Engine` to give `docdb` and `neptune` their own crown-jewel kinds — but the check path
never did.

- **At cluster level**, `AUR-01`..`AUR-05` scored every DocumentDB and Neptune cluster in
  an account. A DocumentDB encryption gap was reported **twice** — `AUR-01` and
  `DOCDB-02`, same resource, same fact — with contradictory advice: `AUR-01` offers a
  modify command, `DOCDB-02` correctly says DocumentDB encryption is creation-time only
  and needs a migration. And Neptune posture was reported entirely under Aurora ids,
  which made section 9 of the CIS Database benchmark look partly covered while nothing in
  the product knew what Neptune was. That is the more damaging half: a false baseline to
  build on.
- **At instance level**, a single Neptune instance produced `RDS-01`..`RDS-04`, none
  saying Neptune anywhere, all carrying RDS remediation commands that do not apply. It
  was found by **running** the section, not reading it — the first version of the test
  read the source for an engine filter and was fooled immediately, because `_check_rds`
  mentions both `Engine` and `NON_AURORA_CLUSTER_ENGINES` for reasons that have nothing
  to do with filtering instances. The text said "filtered" while the code was not.
- **Filtering alone would have been a regression, both times.** Deleting real findings is
  not a fix for mislabelling them. Four cluster facts and two instance facts reached a
  report only via an Aurora or RDS id, so they get their own: `DOCDB-04`/`DOCDB-05`,
  `NEP-01`..`NEP-04` (**`NEPTUNE` is section 95**), then `DOCDB-07`/`DOCDB-08` and
  `NEP-06`..`NEP-10`. `RDS-02` and `RDS-03` were the only coverage of Neptune public
  accessibility and backup retention — CIS-DB 9.8 and 9.9 — so a filter on its own would
  have turned two honest "decided elsewhere" rows into silence while the mapping still
  claimed they were decided.
- **The filter is a DENY-list of exactly `{docdb, neptune}`, not an allow-list of Aurora
  engines**, and a cluster with no `Engine` field is still scored. AWS keeps adding Aurora
  variants; an allow-list would drop each new one out of coverage silently, which is the
  failure mode hardest to notice.

### Added — the AWS API contract is checked against the one description of it nobody here wrote

`docs/CHECK_FIRING.md` proves a check can produce a finding. It cannot prove the finding
is about anything real, because **every AWS response in the suite is a mock written by
whoever wrote the check** — so it encodes the same understanding of the API. When that
understanding is wrong, the check and its test agree with each other and are wrong
together, and no amount of coverage of that shape detects it. botocore ships AWS's own
service models: for every operation, its exact name and the exact members of its output
shape. They were already on disk, they need no credentials, and AWS authors them.
`tests/test_aws_api_contract.py` uses them as the oracle.

- **It found two real bugs on its first proper run.** `WKR-01` read `networkSettings`
  from `wickr:GetNetworkSettings`; the operation has no such member — it returns
  `settings`, as a **list** of `{optionName, value, type}` pairs whose values are
  strings, not the nested object the code assumed. The check received `{}` on every real
  scan and could never fire, while its unit tests passed against a shape AWS has never
  sent. And `_dspm_timestream` called `get_paginator("list_databases")`, which
  `timestream-write` does not declare, so it raised `OperationNotPageableError` before a
  single request — every scan, forever — and the enclosing handler emitted "Could not
  enumerate Timestream databases", which in a report is indistinguishable from an account
  that has no Timestream in it. Its test had supplied the paginator the API does not
  have; it now asserts `get_paginator` is never called.
- **Why a naive version of this test is worse than none.** The first pass flagged 77
  sites and every one was an artefact. Deriving method names by a snake_case→PascalCase
  guess turns `describe_db_clusters` into `DescribeDbClusters` and misses the real
  `DescribeDBClusters`, so every AWS acronym becomes a false positive — botocore's own
  `xform_name` is exact by construction. And unioning client variables across a module
  conflates `elb` bound to the elbv2 client in one method and the classic client in
  another, both correct, so the map is now built per function.

### Changed — the unreached-module debt list is empty

`UNREACHED` held four modules — real, tested, documented code that nothing outside its
own tests imported. Built-and-unreached is the liability
`tests/test_unreached_modules.py` exists to name: a module with tests and no caller
passes CI, appears in `CLAUDE.md` as a delivered bullet, and is counted by a reader as
working software. Wiring or deleting are the only two ways to shrink the list; describing
it better is not. All four are wired (532 → 535 checks).

- **Two of the four recorded blockers were stale**, which is the argument for auditing a
  waiver list rather than trusting it. `aws_trend` said "needs trend materialisation"
  when `StateStore.trend`, `scan_coverage` and the `DriftCard` render path all already
  existed; what was missing was an adapter from scans to calendar months.
  `monthly_series` **emits a month with no scan as an explicit gap** — skipping empty
  months is the tempting implementation and silently reintroduces the defect the module
  exists to fix. `aws_guardrail` said "no CI entry point"; `cnapp_marketplace_metering`
  said "the caller schedules it hourly" in its own docstring and nothing did, so a
  metered Marketplace listing would have billed nothing.
- **`aws_ingest_credexp` needed an ingest surface and `iam:ListAccessKeys`**, both now
  present. `CREDEXP-01` (CRITICAL) rests on an AWS access key id being globally unique,
  so a match in someone else's corpus is not coincidence and the key is live; `CREDEXP-02`
  (HIGH) is an exact email/username match, strong but not conclusive; `CREDEXP-03`
  (MEDIUM) is weaker still. `CREDEXP-00` states what could not be determined and is
  emitted whether or not anything matched, because a check that returns nothing when its
  inventory is missing is otherwise indistinguishable from a clean account.

### Changed — the live-validation harness covers the product, not 5% of it

`scripts/validate_live.py` defaulted to five sections. That is ~5% of the scanner, and
the other 89 had never had a single response shape checked against real AWS while the
suite reported checks "proven" against mocks their own authors wrote. **The default is
now every section**; `--quick` keeps the old five as a credential smoke test and says in
its own help text that it is not a validation of the product.

- **Silent sections are named.** A section that produced no results is either a service
  the account does not use or a shape we misread, and from inside the harness those are
  indistinguishable — hiding them is how drift stays invisible.
- **NOT EVALUATED prints the exact grants that would close each gap.** A denied read is
  not a clean result and the summary must not let it read as one.

### Fixed — four guards had not run since the layering refactor

`test_decisions_d11_d13` guards two charter properties on the ingest modules — no
hardcoded vendor endpoint, no egress primitive — and located them with
`os.path.join(ROOT, "aws_ingest_credexp.py")`. Those modules moved into `engine/` when
the 109 flat modules were split, after which the path never resolved, `os.path.exists`
was False, and all four tests **skipped** instead of running. They skipped clean and
green for the whole of that period, which is how a guard stops guarding with nobody
noticing: a skip is not a failure, and "4 skipped" at the foot of a run is the easiest
line in the world to stop reading. Both modules pass on the merits — checked when this
was found — which is luck rather than a reason to leave it. The existence check is now an
**assertion** carrying a message telling the next person not to convert it back to a
skip, and the suite reports **0 skipped** for the first time.

### Changed — the last never-observed HIGH checks, and why a grep could not find them

`CWPP-01`, `SEG-02` and `VULN-03` were the last never-observed checks declared HIGH
(31 → 28 never observed; 410 → 413 proven to FAIL), and they were last because none is
written as `_add("FAIL", "<ID>", ...)` — the literal every earlier tranche's static pass
searched for.

- `CWPP-01` is `fid = "CWPP-02" if m.kev else "CWPP-01"`, and the existing side-scan
  integration test supplies a CVE that **is** on the KEV catalogue, so it had always
  driven `CWPP-02` and never the arm beside it. Most CVEs are not on KEV, so the untested
  arm is the common case in production.
- `VULN-03` is one arm of a four-way dispatch on Inspector's resource type; only
  `AWS_ECR_CONTAINER_IMAGE` produces it.
- `SEG-02` is not written in the scanner at all — `aws_exposure.microseg_findings`
  returns dicts carrying their own `id` and the scanner emits them by `f["id"]`.

None of that is a defect; an id computed from the finding is often the clearest way to
write it. It is the reason `docs/CHECK_FIRING.md` records `_add` **at runtime** rather
than reading the source.

## [3.0.0] — 2026-08-28

**A major version because the import surface changed, not because the product
did.** The 109 modules that sat flat in the repository root are now three
packages with an enforced dependency rule, and the container will no longer start
without being told how it authenticates. Both are breaking for anyone who
automated against the old shape, so the number says so.

The release also closes the three things that stood between this build and a
first production load — none of which a green test suite could see, because all
three were configuration.

### Breaking

- **Modules moved into `engine/` (89), `hub/` (17) and `store/` (3).** Imports
  are now `from engine import aws_live_scanner`, and the CLIs run as
  `python -m engine.aws_live_scanner` — a bare script path puts `engine/` on
  `sys.path` instead of the repository root and fails. Everything inside the repo
  is updated; anything outside it that imported these modules needs the new form.
- **`CNAPP_AUTH_MODE` is required.** The image's entry point is now
  `hub.cnapp_server:create_app`, which selects `local` or `idp` and **refuses to
  start** when unset. It previously defaulted to `create_app_from_env`, whose
  `current_principal` is `None` — every route 403. That was safe and
  indistinguishable from a broken deployment.
- **The uvicorn factory path is `hub.cnapp_server:...`**, not `cnapp_server:...`.

### Added

- **AWS Secrets Manager as the secret store** (`hub/cnapp_secrets.py`). Onboarding
  ExternalIds and connector tokens are written there and only the
  `secretsmanager://` reference is persisted. `build_service()` previously wired
  these seams to a function that raises, so a real deployment could not onboard an
  account or create a connector **at all**.
  - **Ownership is checked before any overwrite.** Rotation re-uses a secret's
    name, so the write path is create-or-update — and an update is a mutation.
    Every secret is tagged `cnapp:owner=overwatch` at creation and an update
    refuses without that tag, so a prefix collision with an operator's own secret
    fails loudly instead of replacing their value. Same provenance guard
    `aws_sidescan_ebs.is_owned()` applies to snapshots. A failed `DescribeSecret`
    refuses rather than proceeds: a check that fails open is not a check.
  - Unconfigured still **refuses** — no plaintext fallback, no silent no-op.
- **`CNAPP_COOKIE_SECURE`** (`auto` | `always` | `never`). `auto` is the previous
  behaviour and still the default.
- **ServiceDesk Plus connector** (`OW2-CC-020`) — outbound ticket creation, with
  the form-encoded `input_data` body and the logical-failure-inside-HTTP-200
  response contract both handled and named in tests.
- **Baseline alert rules ship enabled** (`OW2-AR-002`). Five rules seeded inside
  the connector-create transaction. Two of the five do not map onto an available
  action; each carries a stated `gap` that travels into the rule name, the console
  and the delivery ledger rather than being quietly redefined as done.
- **`tests/test_layering.py`** — the `hub → engine → store` rule enforced by AST.
  Zero back-edges, checked rather than asserted in a diagram.
- **The full suite runs in CI** (`.github/workflows/suite.yml`) on **ubuntu and
  windows**. Previously one unrelated test file ran.
- New guards: `tests/test_data_paths.py`, `tests/test_ci_integrations.py`,
  `tests/test_production_config.py`.

### Changed

- Both Dockerfiles copy `engine/ hub/ store/` instead of `*.py`; `.dockerignore`,
  compose, `local_server.py` and 24 documented invocations follow.
- `requirements-dev.txt` pins `httpx2`; `python-hcl2` removed (below).

### Fixed

- **Three repo-root paths resolved from `__file__`** broke when their modules
  moved one directory down. `compliance_crosswalk` failed loudly;
  `aws_live_scanner`'s report logo failed **silently** inside an
  `except Exception`; `cnapp_server`'s `frontend/dist` default failed **masked**
  behind `CNAPP_STATIC_DIR`.
- **`scripts/coverage_gap.py` globbed the root non-recursively** to decide which
  AWS services the scanner covers. After the move it would have read no modules
  and reported **the whole of AWS as an uncovered gap** — a confident wrong
  answer. It now scans the three layers and refuses on an empty scan.
- **Three root-walking guards could scan nothing and still report clean** —
  including the D11 mutation-surface ratchet, the control behind "MonitorCloud
  mutates only resources it created". Each now asserts a floor before it sweeps.
- **`requirements-dev.txt` was uninstallable**: `python-hcl2==7.4.0` exists on no
  platform (published versions jump 7.3.1 → 8.1.0), so
  `pip install -r requirements-dev.txt` failed and installed **nothing**. Nothing
  in the repo imports `hcl2`. Removed rather than re-pinned.
- **`extractor-fs-validation.yml` was invalid YAML** — a `run:` one-liner
  containing `": "`. GitHub parsed nothing, so the one workflow in the repo never
  ran. Predates the package move.
- **`test_correlate_frozen`'s pin was a Windows-only hash.** It hashed
  working-tree bytes, which with `core.autocrlf=true` are CRLF on Windows and LF
  elsewhere — the freeze would have failed on any Linux checkout. Newlines are
  normalised before hashing; the file's content never changed.
- **The Postgres `connectors` type CHECK** still listed five types, so an `sdp`
  connector could not be created on the deployed engine. `CREATE TABLE IF NOT
  EXISTS` leaves an existing table alone on both engines.
- **A CHECK violation was reported as "connector name already in use"** —
  `sqlite3.IntegrityError` covers UNIQUE and CHECK alike, sending an operator
  hunting a collision that did not exist.
- **Path-based integrations** repointed: the IaC gate action, the VS Code
  extension default, and the offline-bundle `VERSION` probe, which was returning
  empty and naming the release `overwatch-airgap-.tar.gz`.

### Documentation

- **`docs/ARCHITECTURE.md`** — the three layers, why `store/` exists (the
  persistence trio is mutually recursive and belongs to neither side), and why
  two modules sit in the package their imports demand rather than their prefix.
- **`docs/PRODUCTION.md`** — the settings with no safe default, the exact IAM
  actions for the hub's **own** task role, a pre-live checklist, and the gaps that
  remain at this version.

### Notes

- The cross-account scanning role is **unchanged and still read-only**. The
  Secrets Manager actions belong to the hub's own task role and are deliberately
  absent from `aws_perm_ledger`.
- Still open, named rather than left to be found: auto-fix execution withheld
  (D11), `aws_trend` and `aws_guardrail` unwired, inbound ticket sync not built
  (`OW2-CC-021`), `iam:ListAccessKeys` not collected.


## [2.39.0] — 2026-08-27

Slice 2 of the Phase II build, end to end: **registry → attribution → SLA → KRA →
risk model → scorecard → API → console.** FR-2 goes from a specification section to
something an application owner can be sent.

The release also closes the gap 2.39.0 exists to close. Of the seven modules
2.38.0 added, **four had zero non-test consumers** — six specification defects
fixed correctly, in libraries the product never reached. Five modules are wired
here; three remain deliberately parked and are named below rather than left to be
discovered.

### Added

- **Application registry** (`cnapp_application.py`, schema **v17**,
  `GET/POST/PUT/DELETE /applications`, `/applications` console route). AD-02 is
  filed in the SRS as an *assumption*; it is the load-bearing floor under FR-2,
  FR-6, `OW2-CC-012` filtering and every by-owner KRA, and nothing satisfied it.
  - **Validation runs on write, and `aws_ownership.Application` IS the rule set** —
    `validate()` constructs one, so the registry and the attributor cannot disagree
    about what is valid. A rule added to either is enforced by both.
  - **Fatal rejects, warning does not.** A mis-scoped application does not fail
    loudly: it saves, renders a scorecard, reports zero findings, and is
    indistinguishable from one that is genuinely clean. So `warnings_for()`
    surfaces no-owner / no-selectors / unclassified at save time and the API
    returns them **with the object** — but it warns rather than refuses, because
    somebody mid-onboarding may legitimately not know the owner yet, and refusing
    would push the registry into a spreadsheet where nothing validates it at all.
  - Input shapes that fail silently are rejected loudly instead: a comma-joined
    string where a list belongs, an 11-digit account id, a bare `"App=pay"`
    selector.

- **Scorecard assembly** (`aws_scorecard.py`, `GET /scorecards`, `/scorecards`
  console route) — `OW2-SC-002` through `OW2-SC-008`. The artefact that needs
  `aws_ownership`, `aws_sla`, `aws_kra` and `aws_riskscore` at once, which is why
  it is where four of them get wired.
  - A scorecard is **the most dangerous artefact this product produces**: every
    other output is read by someone who can go and check, and a scorecard is read
    by an owner who cannot. It is also a *filter*, and a filter deletes what it
    does not match while looking complete.
  - **The pack states its own coverage**, and unowned findings get their own row —
    no owner, no grade, sorted last, so it can never head a graded table even when
    it holds the most criticals.
  - **The closure rate never travels alone.** `sla_line()` renders the rate, the
    exception-assisted count and the deferred breaches together or not at all.
  - **Rank is refused without a denominator** (`OW2-SC-004`). Ranking on raw counts
    would be a league table ordered by size wearing the costume of a security
    measurement. A partially rankable portfolio reports `peers` as the number
    *actually* compared, so "3rd of 4" never silently means "3rd of the 4 we could
    measure, out of 11".
  - **Excepted findings are segregated, never merged** (`OW2-SC-008`). An exception
    is a decision to accept a risk, not evidence the risk went away; merging them
    would let an owner improve a grade by asking rather than by fixing.

- **Live risk factors** (`aws_factors.py`) — the five `FactorValue` inputs
  `aws_riskscore` has consumed since 2.38.0 and nothing produced, plus the
  **`ExposureGate` verdict that had no producer**. D2's rule — no quantity of
  tooling buys down a live exposure — had been enforced-by-*withholding* rather
  than enforced-by-*deciding* since it shipped.
  - The gate needs no new analysis: `AttackPath` already carries `conditioned`,
    `kev`, `direct_public_crown` and `terminal_kind`, so the four-gate exposure
    oracle stays the authority on reachability rather than getting a second,
    worse opinion.
  - **Every saturation point is published** via `saturation_points()`, and labelled
    a judgement rather than a derived truth. A factor normalised to [0, 1] has to
    decide what counts as 1.0, and that decision moves every score built on it
    while looking like arithmetic.
  - Four refusals, each with a plausible wrong answer that flatters: no
    vulnerability data is **not** exploitability 0.0 (that would reward never
    running a scanner); no graph is **not** exposure 0.0; `unclassified`
    criticality is **not** the bottom of the scale (that would reward declining to
    classify anything); one posture observation is **not** a flat trend.

- **`aws_state.findings_for_period()`** — open findings plus those resolved inside
  the period. `open_findings()` alone reports **0% closure for a team that closed
  everything**: wrong in the pessimistic direction rather than the flattering one,
  which makes it no more acceptable — a scorecard that understates an owner's work
  gets ignored, and an ignored scorecard measures nothing.

### Changed

- **No silent caps, anywhere.** Prompted by reading Qualys TotalCloud, whose docs
  publish their 10,000-record limit. Checking whether we did the same found our own
  principle written three lines below a cap that broke it:

  ```python
  "attack_paths": p.get("attack_paths", [])[:10],
  # What this scan did NOT establish, travelling with the number it did.
  # A grade rendered without it is a grade whose denominator is unknown.
  "coverage": p.get("coverage"),
  ```

  Ten attack paths could be ten of ten or ten of four hundred, and that payload
  carried no total at all.
  - `cnapp_service.capped()` emits `<field>`, `<field>_total` and
    `<field>_truncated` across eleven sites. `_total` is emitted even where a
    sibling count already carries it: a list that describes itself cannot be
    rendered without its denominator, whereas one relying on a neighbouring field
    can be, and eventually is.
  - **The console had the same defect and the AST ratchet could not see it** —
    including two caps inside the *exported HTML report*, which leaves the building
    and is read as complete by someone who cannot go and check. That table now
    captions "showing 25 of 214".
  - Both layers carry their own ratchet, so a new undeclared cap fails the build
    until its author either declares it or writes down why nothing is dropped.

- **The attack-path marker on a findings row now opens the path.** It already
  existed and was **inert** — inside the row's `onClick`, so clicking it opened the
  finding detail and never the graph. `pathLinks()` keeps a *count* alongside the
  destination, because a marker linking to one path while the finding drives five
  would imply the other four do not exist.

- `aws_policy.policy_finding` and its TypeScript twin both declare the `affected`
  cap. The cross-language parity test caught the one-sided change, which is what it
  is for.

### Fixed

- **D11–D13 answered and, for the first time, enforced.** Two of the three did not
  need the decision they appeared to need.
  - **D11 — auto-fix: governance built, execution withheld.** Answering it forced a
    correction to how this product describes itself. The blanket "read-only" claim
    is **false**: `aws_sidescan_ebs` calls `create_snapshot` / `detach_volume` /
    `delete_snapshot`. The rule actually kept is narrower and sharper —
    **MonitorCloud mutates only resources it created, never a customer's** — held true
    by `is_owned()` and the `cnapp:sidescan=<scan_id>` tag. Auto-fix would be the
    first time it touches a *customer* resource, which is a cleaner line than
    "read-only" ever was. A frozen `MUTATION_SURFACE` of three modules, each with a
    written reason, fails the build on a fourth.
  - **D12 — no widening needed.** `cnapp_connectors.py` is already allowlisted and
    already ships a signed SSRF-guarded webhook transport, a Splunk HEC renderer
    and a template override, so CEF/syslog is a renderer inside an allowlisted
    file. The guard that should have existed did not: `EGRESS_ALLOWLIST` was a plain
    set nothing pinned, so a fourth entry could be added in the same commit as the
    code excusing it. Now pinned.
  - **D13 — vendor-neutral, yes.** Not a new principle: `aws_ingest_aidr` and
    `aws_ingest_credexp` both made this call when their upstream contracts could not
    be verified. A principle with a precedent gets followed; one without gets
    re-argued.

### Notes

- **A false zero this release nearly shipped.** `aws_factors` reads `paths=[]` as
  "the graph was built and found nothing" and `paths=None` as "no graph exists".
  The first service wiring passed `[]` for every account including unscanned ones,
  so exposure scored a measured 0.0, weight coverage crossed the 50% floor, and an
  application with one HIGH finding and **no scan result at all graded B**. The
  grade was arithmetically correct and rested on a fact nobody established. An
  existing test caught it; a regression now pins it.
- **Still un-wired, deliberately:** `aws_trend`, `aws_guardrail`,
  `aws_ingest_credexp`. Each waits on something that does not exist yet — trend
  materialisation, a policy-evaluation engine, and an IAM access-key inventory
  respectively — and each *withholds* rather than assumes in the meantime.
- Console sample mode returns an **empty** registry with a note rather than
  fabricated applications. A demo that invents owners and grades teaches the reader
  that the numbers are decor.
- Suite: **5,458 passing**, up from 5,285.

## [2.38.0] — 2026-08-26

The **MonitorCloud Phase II SRS** (`OW2-SRS-001 v0.1`) arrived for review. Reading it
against the codebase produced two findings worth stating before the changelog proper.

First, the specification misjudges its own difficulty. Of its nine functional modules,
two were already substantially shipped in Phase I — FR-7 Digital Twin, scheduled last
in II-C, and FR-9 Identity/CIEM — while FR-2 Scorecards, scheduled earlier, started
from nothing. And the dependency the document files as an *assumption* (AD-02,
application-to-owner mapping) is the load-bearing floor under half of it.

Second, six defects in the specification would have survived into the built system and
been expensive to unwind. All six are fixed here, each with ratifiable replacement text
under `docs/`. The through-line is one failure mode in six costumes: **a number that
quietly narrows what it was computed over, and reads as good news for doing so.**

### Added

- **Ownership attribution** (`aws_ownership.py`) — the Application entity and three-tier
  attribution (explicit resource pin, then tag selector, then whole-account claim) that
  AD-02 assumes and nothing provided. A tier matching two applications stops as
  **ambiguous** rather than falling through to a vaguer tier that happens to be decisive;
  resolving a contradiction by widening the question is how a tool confidently bills the
  wrong team, and ownership must not depend on registry declaration order.
  - `AttributionCoverage` is returned **alongside the buckets, not optionally**. A
    scorecard is a filter, and a filter deletes what it does not match: attribute 400 of
    1,000 findings and the portfolio pack sums to a cleaner estate than the one that
    exists. That is a phantom pass by omission, and it is worse in a scorecard than in a
    check because an executive reads a scorecard as complete by default.
  - Unattributed findings land in a real bucket with a real empty owner slot. They are
    never dropped. `attribution_health` surfaces the dangerous defect — a selector
    matching nothing renders a clean scorecard indistinguishable from a mis-scoped one.

- **SLA clocks, MTTR and pre-breach warning** (`aws_sla.py`) — `OW2-CC-014`,
  `OW2-AR-031/032`, `OW2-PA-005`, `OW2-KM-001(a)`. **No `now()` anywhere:** an SLA state
  that reads the wall clock is not reproducible, so no auditor can recompute a published
  KRA. The caller supplies the clock.
  - Honest because `aws_state` resolves findings via a **coverage-gated** join — a finding
    closes only when a scan that provably executed that check failed to re-observe it.
    That already exceeds `OW2-AR-030`, and MTTR built on ticket closure would not.
  - `MttrReport` carries the excluded-open count and the oldest open age. MTTR over closed
    findings is a survivor statistic: the slowest remediations are the ones still open, so
    the mean *improves* as remediation stalls.

- **Composite Cloud Risk Score** (`aws_riskscore.py`, `docs/RISK_MODEL.md`) — `OW2-CC-001`
  through `006`, with three defects in Appendix B corrected. See **Fixed**, D1/D2.

- **KRA metric layer** (`aws_kra.py`, `docs/KRA_METRICS.md`) — the five metrics of
  `OW2-KM-001`, the derived metric dictionary `OW2-KM-002` requires, and the proposed
  requirement `OW2-KM-007`. See **Fixed**, D3.

- **CI/CD guardrail decision layer** (`aws_guardrail.py`,
  `docs/GUARDRAIL_FAILURE_MODE.md`) — enforcement modes, the declared failure mode,
  break-glass and the central record. See **Fixed**, D5.

- **Trend collection and sufficiency gating** (`aws_trend.py`,
  `docs/FORECAST_SEQUENCING.md`) — `OW2-PA-001`, `OW2-PA-006`, `OW2-PA-007`. See
  **Fixed**, D6.

- **Credential-exposure ingest** (`aws_ingest_credexp.py`) — joins breach-corpus records
  (a DeHashed export, or any equivalent) to cloud identities, so an administrator learns
  that an identity with estate access appears in a public dump. Three decisions, each
  recorded in the module:
  - **No network calls.** The zero-telemetry tripwire allows egress in exactly three
    files and this does not become a fourth. Querying a breach service sends the
    customer's *people* to a third party — the operator's decision, not the scanner's.
  - **Credential material never enters the product.** `normalize()` builds a new record
    from an allowlist, so an unrecognised future field is dropped by default rather than
    by recognition. A tool that stores leaked passwords becomes a more attractive target
    than the estate it watches.
  - **A hit is not a compromise.** Provenance is `OBSERVED` for the *corpus*, with an
    explicit note that it does not establish the credential still works.
  - Vendor-neutral by construction: DeHashed's API contract could not be verified, so
    field names live in an alias map rather than in the logic.

### Changed

- **The posture score now carries its coverage, and the letter grade is withheld below
  90%.** `compute_risk_score` counts only the FAILs it *saw*, so a check that returned
  AccessDenied contributed no penalty and the score went **up**: on a four-check example,
  losing `iam:ListUsers` moved an account from 75/C to **85/B**. The scan got worse and
  the grade improved — and that number feeds `scans.posture_score` and 24 months of trend.
  - **The arithmetic is unchanged, deliberately.** Silently re-weighting a shipped score
    rewrites every dashboard and every stored trend. For a complete scan the output is
    byte-identical and the caveat is empty; what changes is the letter grade, which is the
    artefact that gets copied into a board pack without its caveat.
  - `unassessed_penalty` is the honest middle: rather than scoring a refused check as a
    pass (previously) or as a failure (equally invented), it reports the band that could
    not be assessed. The reported score is a **ceiling**.

- **`aws_sla.closure_rate` returns a `ClosureRate` rather than a tuple.** The bare
  `(pct, in_sla, considered)` return is gone on purpose — a caller that *can* ask for the
  flattering number alone eventually will. See **Fixed**, D4.

### Fixed — six defects in OW2-SRS-001

- **D1 — Appendix B carries three defects, not one.** The weights sum to **95**, not 100.
  Every factor is one where *more means worse*, and the table then bands the result
  `A ≥ 90` — so **an estate with maximum severity, exploitability and exposure scored 95
  and earned an A**. And compensating controls were a sixth weight (see D2).
  - Normalisation moved **into the engine** rather than renumbering the table:
    renumbering fixes the instance, normalising fixes the class. Weights are now relative,
    so ratifying a tidier 100-sum table will not move anybody's published score.
  - Direction resolved: risk ascends, `posture = 100 − risk`, and the grade bands the
    posture — which is the convention `compute_risk_score` already used, so FR-1 and FR-2
    stop disagreeing and neither has to move.
  - A factor with no data is **excluded and its weight redistributed**, never scored
    `0.0`, which would lower the risk of an estate nobody measured. Below 50% weight
    coverage the composite is refused.

- **D2 — Compensating controls were credited into the wrong number.** `OW2-CC-002(e)`
  reduced the score for EDR presence or PAM vaulting. An EDR sensor does not make an
  internet-reachable unpatched host less reachable; it makes the consequence more likely
  to be *noticed*. Credited as a weight, an estate improved its published score by buying
  tooling without changing a single exposure.
  - The credit now applies **only to `CREDITABLE_FACTORS`** — `findings` alone. Exposure
    is never creditable and the model refuses construction if it is declared so.
  - **This does not preserve Appendix B's 15-point magnitude**, and that is the point: the
    honest effective ceiling is ~4.7 points. Keeping the size while fixing the instrument
    would have been having it both ways. The effective ceiling is published rather than
    left to be found by subtraction.
  - A **missing** exposure-gate verdict now withholds the credit rather than granting it.
    An unevaluated exposure is not a cleared one.

- **D3 — Nothing distinguished "clean" from "never looked at".** Every KRA is a ratio or
  count whose denominator comes from enumeration, and enumeration is exactly what fails
  when a permission is missing: lose `iam:ListUsers` and MFA coverage reports **100%**;
  lose a region and internet-exposed critical workloads reports **zero**. Both are the
  stated target. The reward for losing visibility was a better number.
  - A metric over a partial population now yields an **interval, not a value**, and a
    verdict is asserted only where the whole interval supports it. **`NOT_MET` survives
    incomplete data; `MET` does not.**
  - `NOT_ESTABLISHED` occupies its own column — folding it into *met* is the defect;
    folding it into *not met* blames the estate for a permissions problem.
  - Where the denominator itself is unreadable, **no value is reported at all**.

- **D4 — The exception workflow could carry the headline KRA alone.** `OW2-AR-031` pauses
  the SLA clock under an approved exception, so a CRITICAL finding remediated on **day
  200** against a 15-day window counted as closed-within-SLA. **One approval moved
  `OW2-KM-001(a)` from 0% to 100%.** `OW2-KM-004`'s register is right and insufficient —
  a register is not a metric, and only metrics reach the BBSC.
  - Pausing is **not removed**; exceptions exist for real reasons. The adjusted and
    unadjusted rates now render **together**, so the flattering figure cannot be emitted
    alone, and the gap between them is exactly how much of the headline an approval bought.
  - Two new KRAs, **both targeting zero and neither target arbitrary**: exception-assisted
    closures and deferred breaches. They measure the two places where an approval changes
    *what a number says* rather than *what the estate is*.
  - Serial renewal is surfaced — `OW2-KM-003`'s mandatory expiry stops an exception being
    *formally* permanent, not one assembled from individually reasonable approvals.

- **D5 — FR-5 never said what a blocking gate does when it is down.** `OW2-GR-003`
  defaults production to block; `OW2-IF-001` protects *scanning* and is silent on the
  pipeline. Fail-closed halts every production deploy including the fix for the outage;
  fail-open silently disables the control estate-wide behind green checks.
  - **An unavailable gate now does what its strictest configured mode would have done**,
    so losing the service can neither silently downgrade nor silently escalate enforcement.
  - Every permissive path is a *degraded allow* or an *attributed override* — both
    **exit 2**, neither ever rendered as a pass. Exit 2 mirrors the evidence verifier,
    where 2 already means *unauthenticated* rather than *failed*.
  - Break-glass is expensive on purpose (actor, real justification, mandatory expiry,
    weekly report) and an **expired override blocks** rather than degrading to a warning.
  - A pipeline that stops waiting treats the absence of a result as an incomplete
    evaluation, not consent. A CI config reading its own timeout as success is the
    cheapest way to disable the whole control while leaving every pipeline green.

- **D6 — FR-4 was scheduled to begin the month its data does.** AD-04 requires six months
  of clean trend data; §2.7 puts FR-4 in II-C, months 6–12, which *begins* when that data
  starts accumulating. Every Phase II forecast would carry the `OW2-PA-006` insufficiency
  label. Separately, the II-C gate requires accuracy tracking enabled — but a 30-day
  forecast made in month 12 resolves in month 13, **so the gate cannot be met as written**.
  - The code **refuses rather than labels**. A label is a string beside a number, and the
    number is what reaches the slide. Below three usable periods there is no projected
    value at all; the observed series is still reported, because what was measured is a
    fact and only the extrapolation is a claim.
  - **Six months elapsed is not six months of data.** Sufficiency counts *usable* periods,
    so a forecast built on six months of holes cannot report itself as production-grade —
    the D3 rule reaching forward into FR-4.

### Documentation

- `docs/RISK_MODEL.md` — replacement text for Appendix B (closes Appendix D item 2).
- `docs/KRA_METRICS.md` — proposed `OW2-KM-007` and `OW2-KM-001(f)/(g)`.
- `docs/GUARDRAIL_FAILURE_MODE.md` — proposed `OW2-GR-008/009/010`.
- `docs/FORECAST_SEQUENCING.md` — the FR-4a/FR-4b split and the II-C gate amendment.

### Notes

- **The new modules are libraries with no console surface yet.** `ExposureGate` has no
  producer, the risk score is not wired to live factor inputs, and the trend series is not
  wired to scan history. All three are safe un-wired — each *withholds* rather than
  assumes — but un-wired is un-wired, and slice 2 is where that changes.
- `VERSION` had drifted two releases behind the tags (2.35.0 against `v2.37.0`) and is
  corrected here.
- Suite: **5,285 passing**, up from 4,996.

## [2.37.0] — 2026-08-26

Four features, all additive, cut together because the CHANGELOG had drifted four
commits behind the `v2.36.0` tag — the same drift that release fixed, restarting.

### Added
- **Signed compliance evidence bundles** (`aws_evidence_bundle.py`,
  `scripts/overwatch_evidence.py`, `GET /accounts/{id}/evidence-bundle`).
  `aws_evidence.build_pack` already produced the artifact no competitor does — a
  control-by-control record including **which controls the scan never reached** — but it
  left the machine as a printout: it asserted things about a scan and nothing about it
  could be checked. The vendored Ed25519 already shipped too, used only to *verify* the
  offline vuln feed. This connects them, inverted: there the publisher signs and the
  runtime verifies; here the operator signs their own evidence and their auditor verifies.
  - **The coverage manifest is inside the signed root.** Stripping "these controls were
    never assessed" breaks verification. If signing made an incomplete scan easier to pass
    off as a clean one it would be worse than not signing at all.
  - **The bundle states what its own signature does not prove** — not completeness, not
    that the role could reach everything, not that the mappings are right — and that text
    is itself signed, so the limits cannot be edited out of a valid artifact.
  - `generated_at` is the generating host's clock, **not** a trusted timestamp. An RFC 3161
    TSA is a network call, which air-gap and zero-telemetry both forbid; the root digest is
    published for counter-signing instead.
  - A **digest tree** under the signature, so verification reports *which* section was
    edited. "Invalid" is not an actionable answer for an auditor.
  - The verifier is **stdlib-only** and runs with no MonitorCloud install, no AWS access and
    no network. An auditor should not have to trust the tool that produced the evidence in
    order to check it.
  - Signing happens on the **hub**, never in the browser: every other export on the Reports
    screen is assembled client-side, which is right for a JSON dump and catastrophic for a
    signature. The console requests a bundle; the key never leaves the server process.

- **Top Risks by Category** (`/top-risks`, `frontend/src/lib/toprisks.ts`) — the worst ten
  in each of ten risk domains on one screen, each card linking to its full-page roll-up.
  A row shows a **number only when a real one exists** (an attack-path score, or a
  published CVSS) and its severity band when it does not. The reference dashboard puts a
  1–10 to one decimal on every row; we do not compute one, and printing it would invent a
  precision the scan never produced.

- **Full-screen attack path view** (`frontend/src/components/AttackPathCanvas.tsx`,
  `frontend/src/lib/pathmodel.ts`) — pan/zoom, per-hop narrative, ATT&CK tactic per hop,
  and **the basis of every hop**: the graph already recorded *why* each edge exists
  ("0.0.0.0/0 security group", "instance profile", "iam:PassRole + sts:AssumeRole") and
  nothing rendered it. That string is the difference between "these two things are
  connected" and "here is the thing to revoke".

- **Authored Controls** (`cnapp_customcontrol.py`, schema **v16**, `POST`/`PUT`/`DELETE
  /controls`, `POST /controls/preview`). A saved WQL query became a managed object rather
  than an environment variable read once at boot and identical for every workspace. The
  WQL validator runs on **write**, so a bad query is a message to its author rather than an
  inert control that silently matches nothing; controls cannot cross a workspace; and an
  authored control renders **WARN, never FAIL**, so a customer's own query can never move
  the posture score it is being measured on.

### Fixed
- **An empty coverage section read as "nothing was missed."** `build_bundle(coverage=None)`
  emitted `{}`, which verified cleanly and told an auditor the scan had no gaps. Absence
  and emptiness are different facts, and collapsing them was the exact phantom pass the
  bundle exists to prevent. Absent coverage is now `{"available": false, "note": ...}`,
  and the flag is covered by the signature so it cannot be flipped.
- **`overwatch-evidence keygen` claimed `mode 0600` unconditionally.** Windows does not
  honour POSIX mode bits, so it wrote `0666` while telling the operator their signing key
  was protected. It now stats the file and reports what the filesystem actually did.
- **`overwatch-evidence verify` printed a bare `[OK]` without `--pub`** — the case a
  hurried auditor hits, and one a forger signing their own edited bundle satisfies exactly.
  It now prints `[OK, UNAUTHENTICATED]` with the caveat, and **exit 0 means "signed by the
  key I named"**; unauthenticated is exit 2, so a CI gate can tell them apart.
- **The demo seeder built its graph beside its paths rather than from them** — only
  `internet` appeared in both, so 1 of 11 path node ids existed in the graph and any view
  joining the two rendered empty. `_graph`'s own docstring claimed the opposite. Paths are
  now walked out of the graph, with three ratchets holding it.
- **A React hook was called after an early return** in the Reports screen, changing hook
  order between renders. Caught by the linter, not by me.

## [2.36.0] — 2026-08-26

### Added
- **Depth pass 2 — the lockstep backlog reaches zero.** `test_check_maps_lockstep`
  carried a shrink-only backlog of checks that scored while mapping to no framework,
  offering no remediation, and rendering an empty detail panel. Depth pass 1 took the
  16 CRITICAL/HIGH ones; this takes the remaining 52 (31 MEDIUM, 20 LOW, and `CFN-01`,
  which had a detail page but no remediation). **All 452 checks now have all three.**
  - Every entry was written from the check's **emission site**, not its name, because
    several read backwards from the name alone. `DDB-03` is a billing-mode observation
    that only ever emits INFO on the provisioned case, not a security control.
    `EKS-04` reports the Kubernetes version and deliberately does not judge it, because
    the EKS support calendar moves and a hard-coded threshold would be wrong within a
    release. `SQS-04` fires on retention **above** 14 days — a stalled-consumer signal,
    not a retention-too-short one. `SECRET-02`, `SEC-03` and `SFN-03` are all
    AWS-managed-key vs CMK findings: the value **is** encrypted, and `SECRET-01` is the
    plaintext one. `ELB-08` checks target *health*, so it reports either an orphaned
    load balancer or a live outage and the write-up has to separate them.
    `EBS-05`/`EC2-09`/`RDS-13`/`ELB-08` are cost hygiene — fail-open, no posture-score
    weight — and saying so matters, because a security framing would misrank them.
  - `IAMPE-18` fires on `ssm:SendCommand` **or** `ssm:StartSession` (one requirement,
    two alternatives) and matches at **action level only** — Resource ARNs and
    conditions are not evaluated, so a grant scoped to one development instance
    produces the same finding as `Resource: "*"`. The write-up leads with that, since
    ranking it without checking scope is the mistake it invites.
  - Filled the 7 checks that scored while mapping to **no framework at all**
    (`CFN-04`, `FARGATE-01`, `GLC-03`, `R53-04`, `RDS-05`, `SFN-02`, `SQS-04`). All 7
    NIST controls were verified against the frozen 38 in `compliance/crosswalk.json`
    **before** writing, rather than discovered to be outside it afterwards — which is
    how `SI-12` and `CM-3` were caught in the two previous passes.

- **`test_the_backlog_is_empty_and_stays_that_way`** — the ratchet's terminal state.
  The easy way to make the coverage ratchet pass is to add the failing id back to a
  backlog, which converts a hard failure into a silent one: the exact regression the
  backlog was introduced to end. Verified by injecting a repopulated backlog and
  confirming the guard fails, with an assertion that the mutation actually applied.

### Changed
- **`kubectl` now counts as a runnable remediation command**, in both copies of that
  assertion (`test_check_maps_lockstep` and the older `test_live_scanner`). `KSPM-04`
  fixes a Kubernetes object — `automountServiceAccountToken` — that no AWS API can
  touch. Inventing an `aws` command for it would have been worse than the prose the
  assertion exists to reject. `FARGATE-01` genuinely did have an AWS-CLI remediation
  and now names it.

### Removed
- **`coverage_gap.json` is no longer committed.** It was generated output with no
  currency test, which is the condition under which a stale ranking reads as a current
  one. Regenerate with `python scripts/coverage_gap.py`.

### Added
- **`tests/test_registry_import_order.py`** — registry projections must not depend on
  import order. `aws_checkdef` is populated as a *side effect* of importing the modules
  that declare checks, and the three consumer modules merge that registry at import
  time. A consumer that fails to import a declaring module therefore merges a **partial**
  registry, and which projections exist depends on what happened to be imported first.
  - That is the `MCP-06` defect, generalised: neither `aws_finding_detail` nor
    `aws_perm_ledger` imported `aws_mcp`, and the first verification imported `aws_mcp`
    first, so it reported everything present. A registry merge is invisible to the
    dict-literal ratchets, so this is the only place the coupling can be caught.
  - The check imports each consumer **alone, in a fresh interpreter** — the condition
    that actually failed — and separately asserts, from source, that every declaring
    module is imported by every consumer.
  - **Verified by reintroducing the defect**, and that verification needed fixing too:
    the first attempt reported success while changing nothing, because the injection
    string did not match and the script printed unconditionally. It now asserts the
    mutation applied before drawing any conclusion. A guard that has only been seen to
    pass is not a guard.

- **`MCP-06` — AgentCore registry approval state**, the other half of what the SDK pin
  unlocked. A registry exists to put a review between an agent component and the fleet
  that will use it, so a record in `DRAFT`, `PENDING_APPROVAL` or `REJECTED` is a
  governance step that did not complete — while the registry's existence implies
  components are vetted. The check is explicit about what it does **not** establish:
  the registry records approval state, not consumption, so an unapproved record is a
  governance gap rather than evidence something unreviewed is live.
- **Depth pass 1 — 16 CRITICAL/HIGH checks that scored with no remediation and no
  explanation** now have both, and their ids are deleted from the frozen backlog.
  `ECS-01/02`, `CFN-02/05`, `ELC-03`, `LMB-03`, `OSR-05`, `SNS-02/03`, `SQS-01` and six
  `IAMPE-*` privilege-escalation techniques. The lockstep test's own words are the
  reason: *"a check that scores but cannot be explained or fixed is worse than no check
  at all"* — 67 checks were exempt from that rule by a grandfather clause, and this
  removes the 16 worst.
  - Each was written from its **emission site**, not from its id. That mattered:
    `SQS-01` is encryption at rest, not public access, and would have been documented
    backwards from the name alone.
  - `CFN-05` also gained the compliance mapping it lacked. **51 checks still lack a
    detail page** — all MEDIUM or below.

- **Extended service coverage, batch 7** (`aws_extsvc7.py`, 6 sections, 8 checks) — the
  first batch chosen **against** the ranking rather than from the top of it. By this
  point the highest score was 14, and the heuristic reads operation *names*: it puts
  CloudFormation and Firewall Manager at 5, below AWS Wickr, because `GetStackPolicy`
  and `GetPolicy` are unremarkable strings attached to the two most consequential
  services in the batch. That is a limit of the tool, and the response is to say so and
  choose deliberately rather than to invent a cleverer regex.
  - **CloudFormation** (`STACK-01/02`) — a stack is the *definition* of its
    infrastructure, and an update is an instruction to make reality match a new template.
    Without a stack policy, anyone who can call `UpdateStack` can replace or delete any
    resource it owns; without a service role, operations run with the **caller's**
    permissions, and on an IAM-capable stack a template change can mint identities while
    reading as ordinary infrastructure work.
  - **Firewall Manager** (`FMS-01/02`) — a policy with remediation disabled evaluates
    every account and changes nothing. Its *existence* is what people rely on: a review
    finds an org-wide WAF policy and concludes the WAF is applied. With no notification
    channel as well, the control reports to a console nobody is watching.
  - **ECR Public** (`ECRPUB-01`) — a public registry is readable by design, so
    readability is never the finding. **Write** is: anyone can publish under your
    namespace, and the namespace *is* the provenance signal a consumer has.
  - **Multi-Party Approval** (`MPA-01`) — a team requiring one approval is worse than no
    approval workflow, because it produces every artefact of one: a submission, a
    recorded approval, an audit trail, and a reviewer who concludes separation of duties
    is in force.
  - **Wickr** (`WKR-01`, INFO) and **MediaPackage v2** (`MPV-01`) — retention on an
    end-to-end encrypted messenger, reported as *context* because it is often a
    regulatory requirement and also the one setting that puts plaintext somewhere
    durable; and channel policies, which govern who may **ingest** to a live stream.
  - **A prefix collision avoided by checking rather than by luck.** CloudFormation's
    checks are `STACK-*`, because `CFN-01` through `CFN-06` already exist and are
    **CloudFront** — their remediations call `aws cloudfront update-distribution`.
    Reaching for the obvious prefix would have silently overwritten six live checks,
    which is the `SEG-01` defect this codebase has shipped once already.

- **Extended service coverage, batch 6** (`aws_extsvc6.py`, 6 sections, 9 checks) —
  Verified Permissions, CloudHSM, Cloud WAN, Managed Grafana, Aurora DSQL, IoT FleetWise.
  - **Verified Permissions** (`VP-01/02`) — a Cedar policy store *is* an application's
    authorization logic. With schema validation `OFF`, a policy referencing an entity
    type that does not exist is accepted without error: it **never matches**, and a
    policy that never matches is indistinguishable from one that was never written. A
    reviewer reads it and concludes the rule is in force.
  - **CloudHSM** (`HSM-01/02`) — a backup is the *one* artefact that leaves an HSM, and
    it is restorable into another cluster. So retention decides how many restorable
    copies of your key material exist, and a wildcard resource policy shares the key
    material itself — the single thing the service exists to prevent. No rotation undoes
    a copy already taken.
  - **Cloud WAN** (`NWM-01`) — the core network policy is the segmentation design of an
    entire global network: segments, routing between them, every attachment. Reading it
    is reading the map an attacker would otherwise assemble slowly and noisily.
  - **Managed Grafana** (`GRF-01`) — `ORGANIZATION` access means the workspace role
    reaches *into* other accounts to read data sources, and logs are the least curated
    data any organisation holds. The effective audience is set by the workspace's
    authentication config rather than by IAM, and those are usually different people.
  - **Aurora DSQL** (`DSQL-01`) and **IoT FleetWise** (`FW-01/02`) — deletion protection;
    and vehicle telemetry, where a location history is among the most re-identifiable
    datasets that exists.

- **`scripts/coverage_gap.py`** — the ranking tool that drives this programme, promoted
  out of a scratch directory into the repo, because across six batches a fix to it lived
  nowhere. Two corrections came with it:
  - **It deduplicates by signing name now.** `es` scored 16 as an uncovered gap, and `es`
    and `opensearch` are the *same service* at different API versions — `opensearch` was
    already covered. Keying on client directories counted one service twice. That also
    shrank the catalogue from an apparent **426 services to 360**.
  - **It excludes discontinued services.** Three of the four highest-ranked remaining
    gaps could not be built at all: MediaStore (support ended **2025-11-13**, already
    declined in batch 4) and **AWS WAF Classic**'s two clients (**2025-09-30**; `wafv2`
    is the covered successor). Liveness checking became routine after MediaStore, and
    this batch is why it should stay routine.
  - Honest totals after both fixes: **89 of 360 services covered, 67 uncovered and live**
    — and the highest remaining score is now **14**, down from 87 when the programme
    started. The valuable tail is genuinely thinning.

- **Extended service coverage, batch 5** (`aws_extsvc5.py`, 5 sections, 8 checks) — the
  first batch authored *after* the SDK pin moved, so the models these were verified
  against are finally the models the product ships.
  - **Amazon WorkMail** (`WM-01/02/03`) — a mailbox is a credential store with a login
    page: password resets, MFA enrolment and signed approvals all arrive there, which is
    why mailbox compromise is usually the first step rather than the objective. Without
    access control rules any protocol is reachable from any network; without mobile
    device rules any personal phone holds a **persistent offline replica that survives
    credential revocation**; without retention, a compromise today exposes the entire
    history, because nothing that was never deleted can be un-exposed.
  - **AWS IoT SiteWise** (`SW-01/02`) — industrial telemetry from physical plant: asset
    hierarchies describing how a facility is built, process values that are evidentiary
    in a regulated plant. Logging defaults to `OFF`, and tampering with telemetry
    surfaces first as an ingestion anomaly — with nowhere to appear.
  - **AWS IoT Managed Integrations** (`IMI-01`) — a 2025 API that ships with its own
    default key, so an account arrives there by not choosing. It holds connection
    material for **third-party device clouds**: an outward path into systems whose logs
    you cannot read.
  - **SES Mail Manager** (`MM-01`) — `DefaultAction=ALLOW` fails **open**. A policy with
    a long list of DENY statements reads as filtering, when it is filtering an
    enumerated set and delivering everything else.
  - **Amazon CodeGuru Profiler** (`CGP-01`) — profiles are production stack traces, so
    the method names in them are a map of the application's internals assembled from the
    running system.
  - **Two more client-name/IAM-prefix traps, both caught automatically this time.** Mail
    Manager signs as **`ses`**, and CodeGuru Profiler's prefix is **`codeguru-profiler`**
    with a hyphen. These are the fourth and fifth instances; every previous one needed a
    human to notice, and `test_iam_surface` validated both without being asked.

- **Extended service coverage, batch 4** (`aws_extsvc4.py`, 5 sections, 8 checks).
  - **AWS Lake Formation** (`LF-01/02`) — the most consequential setting in the batch.
    `IAM_ALLOWED_PRINCIPALS` in the default database or table permissions means Lake
    Formation **does not evaluate its own grants at all** for those resources, and plain
    IAM governs the data: every column-, row- and tag-level grant the data team
    configured is simply not consulted. Nothing looks wrong — the console shows a fully
    configured Lake Formation — and it is the backwards-compatible default, so an estate
    arrives here by changing nothing. `LF-02` covers the half most often missed: clearing
    the default does **not** revoke grants already made.
  - **Amazon WorkSpaces Web** (`WSW-01/02`) — a managed browser that exists to reach
    internal applications, so it is a sanctioned path from outside to inside. Without IP
    access settings that path opens from anywhere; without logging there is no record of
    what was reached, and the internal application's own logs show only the service
    fleet.
  - **AWS Storage Gateway** (`SGW-01/02`) — an NFS share whose `ClientList` contains
    `0.0.0.0/0` is mountable by anything that can route to the gateway, and the share is
    a window onto S3 through a path where **no bucket policy, IAM principal or per-caller
    CloudTrail event applies**. NFS authenticates by network position, so the allow-list
    is not one control among several — it is the control.
  - **AWS Payment Cryptography** (`PAY-01`) — an `Exportable` key. The hardware boundary
    is the entire reason this service exists rather than KMS, and exportability makes it
    optional. Legitimate for a documented key ceremony with an acquirer; it should not be
    incidental, and it **cannot be revoked after creation**.
  - **Amazon Managed Blockchain** (`MBC-01`) — a member with no CA log publishing. The
    CA is what enrols identities onto a shared, immutable ledger: the ledger records what
    happened, the CA log is what records who was allowed to.
  - 12 read actions added to **both** deploy templates.

- **AWS Elemental MediaStore was requested and is deliberately NOT built.** AWS ended
  support for it on **13 November 2025**, nine months before this batch. Its container
  and CORS policies would have been reasonable checks while the service existed; against
  a discontinued service they can never fire, while costing the same wiring, deploy
  grants, ledger entries and tests as a live service. **A check that cannot fire is worse
  than no check, because it reads as coverage.** The omission is pinned by a test rather
  than left as an oversight.

- **The pinned permission expectations are generated, not hand-typed**
  (`tests/perm_ledger_baseline.py`). `test_perm_ledger` and `test_perm_ledger_wiring`
  pin the exact IAM actions the shipped role lacks and the checks that are blocked as a
  result. Pinning is right — the permission surface is what a customer approves — but
  *hand-maintaining* the lists produced the same class of mistake in all three
  service-coverage batches: `rds` sorts before `s3`, `codebuild` before `ec2`, and a
  block pattern that would not match a trailing bracket silently orphaned the last entry
  of every list it touched. Twice the lists had to be restored from git.
  - The data is now generated and committed, exactly like `test_suite_ratchet`:
    `python tests/perm_ledger_baseline.py --update`. **The ratchet survives** — a change
    lands in the diff where a reviewer sees it — while sorting, commas and brackets stop
    being anybody's problem.
  - Deliberately **not** a self-deriving assertion. Computing the expectation at test
    time would make it tautological and delete the thing it protects; instead the
    committed baseline is compared against a live evaluation, and adding a check fails
    the suite until somebody regenerates.
  - `--update` is checked for **idempotence**, because the suite ratchet's own `--update`
    once corrupted its file with an off-by-two slice.
  - Test names no longer state counts. `..._is_missing_exactly_thirtytwo_actions` became
    `thirtyfour`, then `fiftyone`, then `eightytwo` in a single session — a name that
    states a number is a durable lie waiting to happen, and a test now forbids the shape.
  - The literals were replaced using **`ast` node spans** rather than pattern matching.
    Three regex attempts produced three different corruptions; `ast` was correct first
    time, which is the lesson.

- **IAM prefixes are checked against botocore** (`tests/test_iam_surface.py`). Three
  times a boto3 *client name* has been mistaken for an IAM *prefix*:
  `bedrock-agentcore-control` vs `bedrock-agentcore`, `sso-admin` vs `sso`, and `amp` vs
  `aps`. Each would have produced a policy that **grants nothing while reading correctly
  in review**, and all three were caught by hand. botocore already knows the answer, so
  the fourth is caught by a test.
  - `signingName` **wins**, with `endpointPrefix` only as a fallback for services that
    omit it (EMR's client dir is `emr`; only `endpointPrefix` reveals the IAM prefix is
    `elasticmapreduce`). Taking both would have defeated the guard entirely — `amp` and
    `bedrock-agentcore-control` are their own `endpointPrefix`, so the table would have
    accepted exactly the spellings the test exists to reject. A negative test caught
    that in the first draft.
  - Also re-asserts the read-only charter over the **legacy** `REQUIREMENTS` literals,
    which predate `aws_checkdef` and so were never validated at declaration.

- **Extended service coverage, batch 3** (`aws_extsvc3.py`, 6 sections, 9 checks) — the
  first batch written on `aws_checkdef` from the start rather than retrofitted onto it.
  Both the check-map lockstep and the CFN/Terraform parity test **passed on the first
  run**; batches 1 and 2 each needed a corrective pass for one of those.
  - **S3 Tables** (`S3T-01/02`) — a table bucket is a distinct resource with its **own**
    policy API and its own encryption settings, so an account can pass every existing S3
    check while its analytical data is world-readable. What sits behind one is usually
    the joined and enriched end of the estate, which makes a single table more revealing
    than the sources it was built from.
  - **VPC Lattice** (`LATT-01/02`) — `authType` has two values and one is `NONE`: no
    caller identity at all. Lattice exists to connect services *across* VPC and account
    boundaries, so "anything that can reach it" is a far wider set than one VPC.
    `LATT-02` is the subtler case — `AWS_IAM` with a wildcard auth policy looks correct
    in review, and answers authentication properly while leaving authorization open.
  - **CodeArtifact** (`CART-01`) — a permissive domain or repository policy exposes
    private packages, and more durably the **dependency graph and internal library
    names**. That is the reconnaissance dependency confusion needs, and unlike the code
    it cannot be un-learned once seen.
  - **Directory Service** (`DIRSVC-01/02`) — `LDAPSStatus` of `Disabled` means plain
    LDAP: bind credentials in cleartext for the authentication layer under every joined
    system. `EnableFailed` is reported too, because it looks configured and protects
    nothing. Sharing is reported as WARN — it is a normal pattern, but it extends an
    **authentication** boundary rather than sharing one resource.
  - **Managed Prometheus** (`AMP-01`) — a workspace with no CMK. The numeric values are
    not the sensitive part; the **labels** are: hostnames, service topology, tenant
    identifiers — a continuously-updated map of the estate.
  - **X-Ray** (`XRAY-01`) — traces routinely carry full request URLs, headers and
    annotated SQL fragments, so a trace store is a readable log of what the application
    does with its data. The setting is Region-wide, which makes it easy to set once and
    forget elsewhere.
  - 16 read actions added to **both** deploy templates. Note the IAM prefix for Managed
    Prometheus is **`aps`**, not the `amp` client name — the third instance of that trap
    in this codebase after `bedrock-agentcore` and `sso`/`sso-admin`, and each time a
    policy written with the client name would grant nothing while looking correct.

- **`aws_checkdef.py` — declare a check once, derive every map from it.** A new check
  cost edits in five places: `CHECK_SEVERITY`, `COMPLIANCE_MAP` and `REMEDIATION_MAP` in
  `aws_live_scanner`, `FINDING_DETAIL` in `aws_finding_detail`, and `REQUIREMENTS` in
  `aws_perm_ledger`. At 385 checks that was tolerable; with 110 uncovered services still
  to go it had become the dominant cost of adding coverage — and five chances to get one
  check half-declared.
  - `test_check_maps_lockstep` already caught a half-declared check, and it is a good
    test — but it caught it *afterwards*. **A `CheckDef` cannot be constructed unless
    every projection is present and well-formed**, which moves the same invariant from
    test-time to definition-time: the failure stops being "someone forgot the detail
    page" and becomes "this does not import".
  - Validated at declaration: severity in the known set, **all four** compliance
    frameworks present (the evidence pack counts *controls*, so a gap silently shrinks a
    denominator), a remediation carrying a runnable `aws` command, a risk narrative long
    enough to decide on, and at least two remediation steps.
  - **The charter is enforced structurally.** A `Perm` naming anything but a read verb is
    rejected as a charter violation, so `read-only-of-CONFIG` stops being a convention
    that review has to catch.
  - **The collision guard is the point.** Merging by `dict.update` bypasses the
    duplicate-key ratchet, which parses dict *literals* as source and cannot see a
    registry merge — so `merge_*` refuses to overwrite an id that already exists. That is
    the `SEG-01` defect (a new check silently replacing a real one's remediation, with
    nothing failing anywhere) caught structurally rather than by a test that happened to
    be written.
  - It does **not** migrate the 399 existing checks. Rewriting nearly four hundred
    hand-authored entries to prove a point would be a large, risky diff with no
    behavioural benefit. This is an additive second path; the old literals keep working.

- **Extended service coverage, batch 2** (`aws_extsvc2.py`, 6 sections, 10 checks) — the
  first consumer of the registry. The clearest evidence it works is what is *absent*:
  batch 1 needed a hand-written detail page per check plus a lockstep test to catch the
  forgotten ones; batch 2's lockstep passed with no extra work at all.
  - **Network Firewall** (`NFW-01/02/03`) — a firewall with no `LogDestinationConfigs`
    inspects traffic and records none of it. A stateless default action of `aws:pass`
    means unmatched packets are **forwarded**, so the firewall fails *open* and the
    stateful rule groups are never consulted. Delete and change protection off means the
    inspection point can be removed rather than defeated — and detaching a firewall from
    its subnets is far quieter than deleting it.
  - **Lightsail** (`LSAIL-01/02`) — its own console and its own firewall model, which is
    *not* security groups, so these rules are invisible to an EC2 security-group audit
    including MonitorCloud's own. Plus publicly-accessible managed databases, where the
    master password is the only control in front of the data.
  - **ACM Private CA** (`PCA-01`) — a private CA is a **trust root**. A wildcard
    principal lets anyone mint certificates the estate trusts by construction, and the
    resulting certificates are genuine, so they appear in no list of compromised material.
  - **QuickSight** (`QS-01`) — `PublicSharingEnabled` permits dashboards over your
    warehouses to be published to anonymous readers. QuickSight reads the warehouse with
    its own credentials, so a public dashboard is a data export path that **bypasses the
    datastore's access controls entirely**.
  - **IAM Identity Center** (`SSO-01`) — a permission set granting `*` on `*` is
    administrator in every account it is provisioned into, for everyone assigned it. It
    is close to invisible from below: each account sees an ordinary IAM role with no
    indication the grant is central or who holds it.
  - **Glue** (`GLUE-01/02`) — `ReturnConnectionPasswordEncrypted=false` makes
    `glue:GetConnection` a **credential dispenser**: it returns stored database passwords
    in cleartext, typically for the production stores. A permission that reads like
    metadata access is not one. Plus catalog encryption mode, and dev endpoints with a
    public address — interactive shells holding the endpoint's IAM role.
  - 15 read actions added to **both** `deploy/cnapp-scanner-role.yaml` and the Terraform
    module. Note the IAM prefix for Identity Center is **`sso`**, not the `sso-admin`
    client name — the same trap as `bedrock-agentcore`, where a policy written with the
    client/endpoint name grants nothing and looks correct in review.

- **Extended service coverage, batch 1** (`aws_extsvc.py`, 6 new sections, 14 checks).
  MonitorCloud instantiated **60** boto3 clients. botocore ships service models for
  **426** services, and **116** of the uncovered ones expose read APIs that answer a
  real security question. This is the first batch off that gap analysis.
  - **The catalog page was the wrong source.** `aws.amazon.com/products` is
    JS-rendered and yields a handful of marketing names. The **botocore service models
    already on disk** are strictly better for this purpose: complete, versioned, and
    they name the exact operations and enum values. A service only has detectable
    *configuration* if it has a `Describe`/`Get`/`List` API — and a check written
    against a field nobody returns looks like a clean pass forever.
  - Uncovered services were **ranked by their actual security-relevant read surface**
    (resource-policy and public-access operations weighted highest, then encryption and
    network, then logging, auth, backup, TLS) rather than by intuition.
  - **AWS IoT Core** (`IOT-01/02/03`) — the largest single gap at 123 read operations.
    An IoT policy attaches to **certificates**, so `iot:*` on `*` is not one
    over-privileged principal, it is every device carrying that certificate — and
    device keys sit in flash on hardware strangers can buy. Also `disableAllLogs`, and
    CAs with `autoRegistrationStatus=ENABLE`, which admit anything they sign.
  - **Amazon EMR** (`EMR-01/02`) — `BlockPublicSecurityGroupRules`, the account-level
    guardrail AWS added because EMR clusters kept reaching the internet with
    unauthenticated cluster UIs; and clusters with no named security configuration,
    which have no at-rest/in-transit encryption and share one role across all users.
  - **AWS CodeBuild** (`CB-01/02`) — `projectVisibility=PUBLIC_READ` publishes build
    logs, which is where credentials, internal hostnames and dependency graphs surface;
    and `artifacts.encryptionDisabled`, an explicit opt-out rather than a default.
  - **Amazon DocumentDB** (`DOCDB-01/02/03`) — a snapshot whose `restore` attribute
    contains `all` is **public to every AWS account**. This is one of very few checks
    in MonitorCloud that is a direct **observation** rather than an inference, which is why
    it is the batch's only CRITICAL. Also creation-time-only storage encryption, and
    absent audit-log export.
  - **EC2 Image Builder** (`IMGB-01`) — wildcard-principal resource policies, which
    share the golden image and everything baked into it.
  - **AWS Transfer Family** (`XFER-01/02/03`) — plain `FTP` (verified enum
    `SFTP|FTP|FTPS|AS2`) carries credentials in cleartext; FTPS deliberately does **not**
    trigger it. Absent logging role, and a `PUBLIC` endpoint reported as **context
    rather than a defect** — it is the intended mode for many servers, and flagging it
    would flag the normal case.
  - Each is a **top-level section**, not nested inside an existing one. That is a direct
    response to the data-perimeter check, which was hooked inside `_check_iam` and took
    every IAM-section test with it when it spun. A self-contained section can only break
    itself, and a test asserts each one terminates against a bare `MagicMock`.
  - **17 read actions added to `deploy/cnapp-scanner-role.yaml`** as `Batch1ServiceReads`.
    Requested **explicitly rather than assumed**: SecurityAudit may already grant some
    (`rds:Describe*`, `iot:List*`), but that coverage was not verified against the
    published policy document, and a check that silently degrades to a coverage note in
    every real deployment is worse than one that asks for the grant it needs. All are
    read-only — no Put/Create/Delete/Modify appears in the list.

- **Phase 5 · slice 5.2 — data-perimeter posture** (`aws_perimeter.py`,
  `PERIM-01/02/03`). MonitorCloud has been *recommending* `aws:PrincipalOrgID` in some
  twenty remediation strings and has never once **checked** whether the estate has one.
  This reads the policies that would constitute a data perimeter and reports which of
  AWS's three objectives actually have controls.
  - **The matrix is AWS's, and it is asymmetric** — verified against the *Building a
    Data Perimeter on AWS* whitepaper rather than drawn from intuition, which would have
    produced a symmetric 3x3 and been confidently wrong:
    trusted **identities** -> RCP + VPC endpoint policy (*not* SCP);
    trusted **resources** -> SCP + VPC endpoint policy (*not* RCP);
    expected **networks** -> SCP + RCP.
    The asymmetry follows from what each type governs: an SCP bounds what *your*
    principals may do, so it cannot say who may reach your resources. **A control in the
    wrong policy type is not a weaker perimeter — it is not that perimeter**, and an SCP
    carrying `aws:PrincipalOrgID` is reported as *absent*, not partial.
  - **Presence and shape, never effect.** Establishing that a perimeter *holds* means
    evaluating authorization for every principal, resource and path — not a configuration
    read. A test asserts no emitted string ever says *enforced*, *prevented* or
    *blocked*.
  - **Absence requires a complete read, presence does not.** Positive evidence from one
    layer proves the control exists; claiming it is *missing* requires having read every
    policy type AWS names for that objective. A member-account scan reads the empty
    endpoint layer and is denied Organizations — calling that "no perimeter" would be a
    finding manufactured out of a permission error.
  - Four limits from AWS's own model are **stated in the output** rather than left for
    the reader to know: SCPs do not apply to the management account, service-linked roles
    or service principals; VPC endpoint policies only evaluate on same-Region calls;
    `aws:PrincipalIsAWSService` exceptions are *expected* rather than weaknesses; and
    unreadable is not absent.
  - `aws:VpcSourceIp` is **deliberately excluded** — verification against the
    condition-keys reference came back inconclusive, and asserting a key on a failed
    verification is the phantom the module exists to avoid.
  - **Composes with `5.1`**: `Data / Data access` and `Networks / Network segmentation`
    now reach **Optimal** through the perimeter. Everything previously mapped to those
    functions is a *per-resource* control; CISA's Optimal asks for enterprise-wide rules,
    which is exactly what a data perimeter is.

- **Phase 5 · slice 5.4 — segmentation derived from attack paths**
  (`aws_segmentation.py`, `SEGREC-00/01`). MonitorCloud already ranks **choke points**, but
  a choke point is usually something you cannot delete — a production role, an instance
  serving traffic. "This node is central" converts into no action. A **network hop** is
  different: a security-group rule is a thing an operator can change on a Tuesday
  afternoon without deleting anything.
  - **Verified, not asserted.** The naive number — count the paths crossing an edge —
    over-claims every time a parallel route exists, because removing the hop leaves the
    same target reachable another way. A path counts as severed only when no surviving
    path reaches the same `(entry, terminal)` pair without the cut edge, and **the gap
    between the naive count and the verified one is reported** rather than absorbed.
  - **Only two of the seven traversable edge kinds are cuttable** (`EXPOSED_TO`,
    `TARGETS`). No firewall rule severs an IAM trust policy. Paths made only of identity
    edges are counted and reported separately — "cutting X severs 8 of 10" while the
    other two are permanently untouchable by segmentation is true and misleading. A test
    asserts the two edge classes still exactly partition `E_PATH`, so a new edge kind
    cannot go silently unclassified.
  - `sg_ids` added to `NetworkInterface` graph nodes: advice that cannot name the
    security group to change is advice nobody can act on. Nothing is invented when the
    props are absent.
  - Emitted as **INFO**: the exposure is already reported by `EXPOSURE-01/02` and the
    paths by `PATHS-01`, so emitting advice as a failure would double-count and inflate
    the finding total with something that is not itself wrong. It is deliberately **not**
    mapped into ZTMM — a function cannot be scored on advice.

- **Phase 5 · slice 5.3 — platform traffic-encryption evidence** (`aws_nitro.py`,
  `NITRO-01/02`). Almost every answer a CNAPP gives about traffic encryption is about TLS
  at an **edge** — a listener, a certificate, a viewer policy. This is the layer
  *underneath*: whether the machines encrypt what they say to each other before any
  application gets a say.
  - AWS's Nitro System does it automatically, but only for supported instance types, and
    support is a property of the **type** rather than something an operator configures —
    so `DescribeInstanceTypes` → `NetworkInfo.EncryptionInTransitSupported` is a readable
    answer to a question almost nothing asks. **`NITRO-01`** reports instances whose type
    provides none; **`NITRO-02`** reports Xen-hypervisor instances, which predate the
    platform generation and cannot use automatic encryption, Nitro Enclaves or NitroTPM.
  - **It composes with `5.1` rather than stacking beside it.** CISA's *Optimal* for the
    ZTMM `Networks / Traffic encryption` function asks for encryption applied *"to the
    extent possible"*, and an edge certificate never touches traffic **between**
    instances. These two checks are the only readable evidence about that layer, so the
    function could not have reached Optimal before this slice existed — the mapping now
    carries them there.
  - **A capability claim, never an observation.** The field says the type encrypts
    automatically; it does not say any particular flow was encrypted, and MonitorCloud cannot
    watch a packet. A test asserts no finding ever says *"exposed"* or *"intercepted"*.
  - **An absent field is unknown, not unsupported**, and unknown is counted apart from
    unencrypted throughout: an instance whose type could not be described is not an
    unencrypted one, and folding the two together turns a coverage gap into a finding.
  - The **scope is AWS's, repeated rather than widened**: between instances in a VPC or
    peered VPC, and explicitly *not* a statement about S3, the internet, or NAT.
  - Both rated **LOW** deliberately — neither is a misconfiguration, and an application
    doing its own mutual TLS is in a fine position on a type that scores here.
  - **No new IAM action**: `ec2:DescribeInstanceTypes` falls under SecurityAudit's
    `ec2:Describe*`.

- **Phase 5 · slice 5.1 — CISA ZTMM v2 scoring, with its work shown** (`aws_ztmm.py`,
  written to `ztmm_scorecard.json`). *"Zero Trust CNAPP"* is not a build and no analyst
  market exists by that name. What is real is scoring an AWS estate against the published
  model **from configuration alone**, and showing the evidence behind every pillar score.
  - **The structure was verified, and the obvious inference was wrong.** Five pillars ×
    seven functions gives 35; the model has **37** — Applications and Data each carry a
    fifth pillar-specific function. Building on the assumption would have under-counted
    two pillars' denominators and reported better coverage than exists, which is exactly
    the failure slice `4.5` shipped and had to correct.
  - **No overall maturity score, deliberately and permanently.** An estate Advanced on
    four pillars and unscoreable on Devices does not *have* a maturity level — it has four
    maturity levels and a blind spot, and the single figure that hides which is the figure
    every competing product prints.
  - **A pillar takes its WEAKEST function, not its average.** Zero trust is a chain: an
    estate with Optimal authentication and Traditional access management is not Advanced,
    and averaging is how a scorer flatters an estate into a number nobody can act on.
  - **`Unscored` is not a stage** and is not on the scale at all. Calling a function
    nothing maps to *"Traditional"* would turn MonitorCloud's own blind spot into a finding
    about the customer. Stages are cumulative, so a gap stops the climb — passing the
    Optimal checks does not skip an unevidenced Advanced.
  - **The Devices problem is stated per function, not waved at.** Five of its seven
    functions need something running *on* an endpoint, which the charter forbids, and each
    carries its own reason; but `Asset and supply-chain risk management` and
    `Resource access` have genuine AWS-side signal, so *"Devices is unscoreable"* would
    have been too coarse a claim.
  - The shipped mapping covers **22 of 37** functions from **40 real check ids** —
    verified by a test that fails the build if one stops existing, because a table
    authored from a reading of a framework is exactly where invented identifiers appear
    (as slice `4.6`'s `builtins.open` demonstrated). The other 15 report `Unscored` **with
    a reason** rather than being quietly scored Traditional to fill the table.

- **Phase 4 · slice 4.7 — AI runtime detections, from anywhere** (`aws_ingest_aidr.py`,
  `AIDR-01`, `--ai-detections`). **Phase 4 complete.**
  - **The roadmap asked for "sibling Guardrail event ingest", and that could not be
    built.** `D7` measured the sibling — 11 commits, no Dockerfile, no console entry
    point, no publish workflow — and ruled MonitorCloud takes no dependency on it, with
    `test_decisions.py` failing the build if any application module so much as names it.
    A product-specific reader would have introduced exactly that reference. So this reads
    a **vendor-neutral** schema, `overwatch.ai-detection/v1`, that any AI-runtime detector
    can emit — the sibling on the same footing as anything else, and MonitorCloud depending
    on none of them. That is what D7's standing rule permits, and *a detection ingest
    that accepts only one vendor's format is a dependency wearing an ingest's clothes.*
  - **`AIDR-01`** (HIGH · SI-4) — the operator's own detector recognised a request as an
    attack **and the request reached the model anyway**. The detector is reporting rather
    than enforcing.
  - **A `BLOCKED` detection is never scored.** It is evidence a control *worked*, reported
    at INFO as assurance — turning a successful block into a finding is how a team learns
    to switch the detector off rather than to keep it.
  - **The content line, which is where this slice is delicate.** An AI runtime detector
    sits in the request path, so its natural output is the most content-dense payload any
    ingest in this product will ever be offered, and carrying "the prompt that triggered
    it" would make the finding far more useful. **D2 declined it.** The schema therefore
    has *no field* for a prompt, completion or matched string — a mapping that tried to
    carry one would have nowhere to put it — every field read is named in
    `DETECTION_FIELDS`, content fields present in the file are **counted and left
    unread**, and identifiers are truncated because an oversized "rule name" is precisely
    how prompt text arrives through a field nobody expected to carry it.
  - `aws_ingest_aidr.py` joins **Section F** of the zero-telemetry tripwire alongside
    `aws_ingest_pentest.py`, and for a stronger reason.
  - **No IAM action at all** — the input is a file the operator supplies. Recorded in the
    ledger as a deliberate absence rather than left to look like an omission.

- **Phase 4 · slice 4.6 — the model artifact as executable code** (`aws_modelartifact.py`,
  `MART-01`…`MART-05`, opt-in `--scan-model-artifacts`). A serialized model is **not
  data**: pickle encodes instructions and `REDUCE` calls whatever the stream names, so
  loading an artifact runs code holding the loader's credentials — in a SageMaker
  endpoint, the execution role.
  - **`MART-01`** (CRITICAL) — the artifact's S3 bucket is writable by an external
    principal. Whoever can write it has a scheduled **remote code execution** inside the
    endpoint: they replace the object and the next deploy runs their code, with nothing
    else compromised and no alert raised. This is `TFLOW-01`'s reasoning one layer down —
    that says whoever writes the corpus writes what the model *says*; this says whoever
    writes the artifact writes what the model **is**.
  - **`MART-02`** (MEDIUM) — no `ETag`, so the reference resolves at deploy time to
    whatever is at the URI. The `MCP-04` rug-pull shape applied to weights, and the reason
    `MART-01` is a code-execution finding rather than a data-integrity one. The legacy
    `ModelDataUrl` has no ETag field at all and is unpinned by construction.
  - **`MART-03`** (MEDIUM) cross-account artifact; **`MART-05`** (LOW) the format can
    execute at all — rated LOW because nearly every PyTorch checkpoint is in one, and
    reported as the *durable fix* for the rest of the family rather than a defect alone.
  - **`MART-04`** (CRITICAL, opt-in) — a static opcode scan finding a global with no
    explainable reason to be in a serialized model. **`EXECUTABLE` and `MALICIOUS` are
    separate verdicts**: almost every real checkpoint contains `REDUCE`, that being how
    the format rebuilds a tensor, and flagging them all is how a scanner gets switched off.
  - **The scan never unpickles.** `pickletools.genops` walks opcodes without running them
    — verified by a test that pickles a payload which opens a file, scans it, and asserts
    the file does not exist; and enforced by a test that `pickle.load`, `torch.load` and
    `joblib.load` never appear in executable code. The read is ranged and bounded to 8 MB,
    and a truncated stream is reported as truncated, never as clean.
  - **`D10`** records the crossing. The roadmap labelled 4.6 *"crossing · D2"*, and that
    was imprecise: D2 concerns prompt and completion content, which an artifact is not.
    The real crossing is the **`s3:GetObject` action class** — the one FLOW-00 crossed
    first — so it ships in the FLOW-00 shape: a separate named `CnappModelArtifactRead`
    policy, off by default, scoped to the artifact prefixes, failing open to `MART-00`.

- **Phase 4 · slice 4.5 — the AI compliance evidence pack** (`aws_evidence.py`, written
  to `ai_compliance_evidence.json` alongside the other evidence artefacts). An auditor
  does not want a list of failures. They want to know, control by control, whether it was
  assessed, by what, and what the answer rests on — and above all **what was not
  assessed**.
  - **The thing MonitorCloud can actually win on.** Every product maps controls to checks and
    paints the result green; almost none can say which controls their scan never reached,
    because they do not know. MonitorCloud does, from three artefacts it already maintains
    for exactly this reason: the **permission ledger** (which checks the role could not
    evaluate), the **coverage manifest** (regions never looked at, checks that returned
    AccessDenied), and **`aws_epistemics`** (whether a claim is `OBSERVED`, `CONFIGURED`,
    `INFERRED` or `CONDITIONAL`, so *"the guardrail is configured"* is not silently
    upgraded to *"the guardrail works"*).
  - **No status means "compliant".** The strongest available is `ASSESSED_PASS` — *these
    checks ran and none failed* — and its own text says it is *"not a determination that
    the control is satisfied"*. Whether it is satisfied is the auditor's judgement, and a
    tool that pre-empts it is selling an opinion as a fact. `PARTIAL` and `NOT_EVALUATED`
    keep *incomplete* and *could not look* apart from *clean*.
  - **Mapping provenance is carried, not dropped.** The crosswalk is candid that no
    official NIST 800-53 → AI RMF crosswalk exists and these are MonitorCloud's reading of
    two texts; every evidence row carries that note and the mapping's confidence. Where a
    control is reached through several spine controls it keeps the **lowest** confidence
    of them, so one confident mapping cannot launder several speculative ones.
  - Coverage is reported as **counts, never a percentage** — *"68% compliant"* is
    precisely the sentence this module exists to make impossible to write.

- **Phase 4 · slice 4.4 — shadow AI, the half that is actually visible**
  (`aws_shadowai.py`, `SHAI-01`…`SHAI-03`, new `SHADOW_AI` section, `--ai-owners`).
  Shadow AI is **not a property of a resource**. A knowledge base built by the ML platform
  team in the governed region is the system working; the identical resource built by an
  application role in a region nobody scans is the thing worth a conversation. An
  inventory cannot tell those apart, which is why this asks **who** and **where** rather
  than **what**.
  - **`SHAI-01`** (MEDIUM) — AI resources created by an identity outside the declared
    owner set. **Without `--ai-owners` it does not fire at all**, listing what it found as
    `SHAI-00` instead: a check that flags every legitimate creator on the first scan is
    one people turn off, and then it never fires on the one that mattered either.
  - **`SHAI-02`** (MEDIUM) — AI built in regions this scan never enumerated. A coverage
    statement rather than a misconfiguration, and the most consequential kind: for those
    resources the guardrail posture, network exposure and key custody are **unknown
    rather than clean**.
  - **`SHAI-03`** (MEDIUM) — VPCs with no Bedrock interface endpoint. Without one, Bedrock
    traffic leaves via NAT or an internet gateway and **no VPC endpoint policy applies** —
    the only place you can say which models a workload may invoke. Reported as a WARN and
    explicitly marked not-applicable for VPCs that do not use Bedrock, because
    configuration cannot tell which those are.
  - Only **management** events are read. `bedrock:InvokeModel` is a data event
    `LookupEvents` never sees — the gap `AILOG-04` reports — and that limit is a feature
    here: creation is the moment shadow AI becomes visible, and usage is `AITHR-01`'s
    question. Sessions collapse to their role, because ten sessions of one role are one
    creator.
  - **No new IAM action.** `cloudtrail:LookupEvents` was already used by `AITHR-01` and
    `ec2:DescribeVpcEndpoints` falls under SecurityAudit's `ec2:Describe*`; both are now
    recorded in the ledger so declining either names what it costs.

- **Phase 4 · slice 4.3 — where the prompts land, and who saw the call**
  (`aws_ailog.py`, `AILOG-01`…`AILOG-06`, new `AI_LOGGING` section). Both halves close a
  gap in advice MonitorCloud already gives.
  - **`BDR-01` names a destination and stops there.** It is right that invocation logging
    should be on — it is the only control in the AI pillar producing evidence after an
    incident. But with `textDataDeliveryEnabled`, that bucket or log group receives
    **every prompt and every completion in the account**. Turning logging on *creates a
    crown jewel*, and nothing asked whether the crown jewel was locked.
    **`AILOG-01`** (CRITICAL) a publicly-accessible prompt-log bucket; **`AILOG-02`**
    (HIGH) key custody on the sink; **`AILOG-03`** (MEDIUM) a log group with no retention
    — prompt logs are evidence, and evidence with no expiry is also a growing liability.
  - **`LOG-08` asks whether a trail records data events; it cannot say which.** An account
    passes it while logging only S3 object activity, so **`AILOG-04`** (HIGH) asks whether
    any trail names `AWS::Bedrock::Model` — without it there is no record of who invoked
    which model, which is both `AITHR-01`'s LLMjacking signal and the first question after
    any AI incident. **`AILOG-05`/`AILOG-06`** (MEDIUM) report the remaining Bedrock and
    AgentCore gaps.
  - **Three things verified rather than assumed.** The four delivery switches are
    independent; `cloudWatchConfig.largeDataDeliveryS3Config` is a **third** destination
    that receives the biggest payloads and is the one operators forget; and Bedrock data
    events require **advanced** event selectors — basic ones accept only DynamoDB, Lambda
    and S3 object types, so a trail full of S3 data events carries no AI coverage at all.
  - **Restraint where the question was not asked.** A CloudWatch destination gets no
    `AILOG-01` (a log group has no public-access concept, and a PASS would answer a
    question nobody asked); a bucket owned by another account is a coverage note, never a
    verdict; an account with no AgentCore gets no AgentCore finding; and an account with
    no AI data events at all is told once, not three times.
  - Configuration only, and stated: the reason the destination matters is that it holds
    prompts, and a scanner that read them to check them would be the second copy of the
    problem — the same reasoning as **D2** and **D8**.

- **Phase 4 · slice 4.2 — the RAG vector store, from configuration** (`aws_vectorstore.py`,
  `VEC-01`…`VEC-07`, new `VECTORSTORE` section). A retrieval-augmented agent answers from
  what its vector store holds, which makes that store the agent's memory of the
  organization's documents — the same reasoning that already makes `TFLOW-01` treat a
  writable knowledge-base source as a **proven** injection entry. This slice asks the
  layer beneath: who can reach the corpus, and who holds its key.
  - **The two gates are kept apart, and only their composition is CRITICAL.** The
    OpenSearch Serverless reference is explicit — *"network access only determines which
    networks can reach the collection endpoint; data access policies determine which
    principals can perform operations on the data."* So **`VEC-01`** (HIGH) reports
    *reach*, **`VEC-02`** (HIGH) reports *read*, and **`VEC-03`** (CRITICAL) claims both
    only when each was separately established. Collapsing them would assert a terminal
    never proved, which is the failure `ATT&CK-02` exists to prevent.
  - **`VEC-04`** (MEDIUM) collection key custody; **`VEC-05`** (HIGH) public S3 Vectors
    bucket policy; **`VEC-06`** (MEDIUM) *named* cross-account grants, reported apart
    from public because a partner integration is frequently deliberate and a CRITICAL on
    a working design is how a category gets ignored; **`VEC-07`** (MEDIUM) bucket key
    custody, where **both** `AES256` and `aws:kms` *without* a `kmsKeyArn` fail — neither
    is a key the customer can disable.
  - **Three readings taken from the reference rather than guessed**, each of which would
    have produced a wrong answer: **public wins** (a public rule in *any* matching policy
    overrides a private one, and `AllowFromPublic` makes the service ignore `SourceVPCEs`
    entirely, so the verdict is a union across policies); **`collection` and `dashboard`
    are different doors to the same room** (a private API endpoint with a public
    Dashboards endpoint is still reachable); and **`bedrock.amazonaws.com` in
    `SourceServices` is the correct architecture**, never a finding.
  - Scope is **`VECTORSEARCH` collections only**. A `SEARCH` or `TIMESERIES` collection is
    not an agent's corpus, and putting AI findings on every log-analytics collection in
    the account is how operators learn to skip the category.
  - A collection matched by **no** network policy is an INFO, not a PASS: reachability
    *could not be established* rather than being private.
  - **Nine new IAM actions** (`aoss:` ×6, `s3vectors:` ×3), all config reads, in the
    always-on additive policy rather than behind a flag. Both services postdate
    SecurityAudit and ViewOnlyAccess, so neither managed policy grants any of them.

- **Phase 4 · slice 4.1 — SageMaker depth to Security Hub parity** (`aws_sagemaker.py`,
  `SM-08`…`SM-28`). MonitorCloud shipped seven SageMaker checks; four answered a published
  control (SageMaker.1/2/3/21) and three are ours with no Security Hub equivalent. That
  left **21 of the 25 published controls unanswered**, across eight resource types the
  scanner never opened: models, feature groups, inference experiments, four kinds of
  monitoring job definition, monitoring schedules, app image configs and images.
  - **Parity is now a checkable claim, not an assertion.** `SECURITY_HUB_PARITY` maps
    every one of the 25 controls to the check that answers it, with **AWS's own
    severity**, and a test fails the build if a control is listed without a check behind
    it. A second test fails if our severity disagrees with the standard — a scanner that
    claims parity and then quietly re-rates a control is disagreeing where nobody can see
    it. `OVERWATCH_ORIGINAL` names our three extras separately, because *"we go beyond
    the standard"* and *"we have an unmapped check"* are opposite facts that look
    identical in a coverage count.
  - **Twelve of the 21 collapse into one classifier.** Data-quality, model-bias,
    model-explainability and model-quality job definitions plus monitoring schedules all
    carry the same two flags — `EnableNetworkIsolation` and
    `EnableInterContainerTrafficEncryption`. `MONITORING_KINDS` is the table both the
    scanner and the tests walk; five hand-written copies is how one of them stops
    matching the other four and nobody notices which.
  - **Absent means *disabled* here, and only here.** The documented exception to this
    codebase's absent-means-unknown rule: SageMaker.14 fails a schedule whose flag is
    "set to false **or not configured**". Sourced, not stylistic, and pinned by a test so
    it is not later "fixed" into consistency with the wrong rule.
  - **Four controls are conditional, and the finding is withheld rather than dismissed**
    — no encryption finding on a single instance (no inter-container traffic exists), no
    pipeline finding on a single-container model, no captured-data finding with capture
    off, no redundancy finding on a serverless-only endpoint config. In each case a FAIL
    would name a risk the configuration cannot have and a PASS would be one it did not
    earn.
  - **`SM-02` and `SM-04` are raised MEDIUM → HIGH.** SageMaker.2 (custom VPC) and
    SageMaker.3 (root access) are both High in the standard and were MEDIUM here. This
    **moves the posture score** of any account running notebooks — called out rather than
    slipped in with a batch of new ids.
  - Verified against botocore **1.40.51**, the pinned version: unlike slice 3.3, every
    operation this slice needs is present, so nothing is deferred. `MonitoringResources`
    vs `JobResources` was caught during that pass — reading only the latter returns
    instance count 0 for every schedule, which would have made SageMaker.22 inapplicable
    everywhere, and a conditional check that never fires reads exactly like one that
    always passes.
  - SageMaker.8's supported-platform list and the control snapshot are both **dated** in
    `aws_sagemaker.py`; AWS adds controls and ages platforms out, and an undated snapshot
    silently becomes a false parity claim.

- **Phase 3 · slice 3.3 — MCP server provenance** (`aws_mcp.py`, `MCP-01/02/03/04`). An
  AgentCore Gateway **is** an MCP server, and what it publishes to an agent is decided by
  its targets. Three of the four target kinds — `openApiSchema`, `smithyModel`, `lambda`
  — describe an API inside the account. The fourth, `mcpServer`, is an endpoint somewhere
  else, and that asymmetry is the slice.
  - **`MCP-01`** (HIGH · SI-7) — the gateway **federates a third-party MCP server**. Not
    a defect: a vendor MCP server is often exactly what you want. What it reports is that
    the tool definitions the model acts on now come from a party the account cannot see
    inside, bounded by the gateway execution role rather than by anything the provider
    agreed to.
  - **`MCP-02`** (CRITICAL · SC-8) — that endpoint is **plaintext `http`**. The rare AI
    finding needing no AI reasoning: rewriting a tool description on the wire is prompt
    injection carried out with a network position instead of a prompt, and it is
    invisible to every control in the pillar — nothing is misconfigured on the gateway
    side, and the instruction reaches the model through the channel it is built to trust.
  - **`MCP-03`** (HIGH · SI-7) — the gateway's **`instructions`** string carries a
    chat-template delimiter, an invisible codepoint, or a hit from the operator's pattern
    set. This is `3.2`'s channel one level up: what the *server* tells the model about
    using the whole gateway, while the operator reading the console sees a field that
    documents how to use it. `aws_toolpoison.assess_text()` was extracted so the same
    classifier serves both — the rule that **MonitorCloud authors no injection phrasings** is
    only worth having if every caller inherits it. The finding never quotes the string
    back.
  - **`MCP-04`** (LOW · SI-7) — **the blind spot, stated rather than implied.** For a
    federated server AWS records the *endpoint* and never the *tools it serves*. No API
    in the account returns the tool list, so no scan — not this one, not a deeper one,
    not one with more permissions — can diff what that server offers today against last
    week. That is precisely the **rug pull**: benign tools until trusted, then changed.
    The finding exists because the alternative is worse: a reader who sees a federated
    server reported with no mention of its tools assumes the tools were checked and were
    clean — a phantom pass produced by omission. It carries LOW because its job is to be
    **read**, not to rank; nobody can remediate a limit of what AWS records.
  - **Verified against the pinned model, and the pin decided the design.** Read from
    botocore **1.40.51**'s own `service-2.json`, not the published API reference:
    `McpServerTargetConfiguration` has exactly one member, `endpoint`. **`ListingMode`
    (`DEFAULT`/`DYNAMIC`) does not exist in 1.40.51** — it arrives in 1.43.51, where AWS
    documents DYNAMIC targets as having their tool list *"dynamically retrieved when
    listing tools"* rather than cached at the control plane, which would have made
    rug-pull exposure a pure config read. Neither does the **Registry** and its
    `DRAFT/PENDING_APPROVAL/APPROVED/REJECTED` lifecycle. Bumping the pin is a dependency
    decision beyond this slice — the CHANGELOG already records `botocore==1.43.51`
    breaking the offline build once, since `boto3==1.40.51` requires `botocore<1.41.0`.
  - **`MCP-05`** (HIGH · CM-5) — **the rug-pull half, behind `--state`.** MCP-04 states
    what nobody can see; this is what the account *can*: a target repointed, added or
    removed, or the gateway's own instructions rewritten. All are recorded, so all are
    diffable. New table `mcp_surface` (schema **v15**, sqlite + Postgres twins) holds one
    digest per gateway.
    - **A first sighting is not a change.** Reporting one would light up every gateway in
      the account the first time an operator passes `--state` — the noise that teaches
      people to ignore a category. Same distinction `aws_state` already makes by
      projecting `NEW` rather than storing it.
    - **The finding asks rather than asserts.** The common case is the operator's own
      deployment, so it says *"confirm it was yours"* — a finding that announced a breach
      on every deployment would be wrong far more often than right.
    - **The scan path stays stateless.** The comparison runs in `_process_state`, the one
      seam that already holds the store, and before `classify_and_diff` so MCP-05 enters
      the lifecycle like any other finding. Without a state DB the check simply does not
      run, and MCP-01..04 are unaffected — the config half is never hostage to an opt-in
      flag. `first_seen_epoch` is deliberately excluded from the update set: including it
      would reset every gateway's age on each run.
    - Every gateway is stashed, **federated or not**, so a gateway that gains its *first*
      federated target is caught — a comparison that only stored gateways already
      federating would miss precisely that moment.
  - `surface_fingerprint()` is the anchor, and a test pins its limit: identical
    configuration digests identically no matter what the far end is actually serving, so
    nobody later reads it as covering more than it does.
  - **One new action**: `bedrock-agentcore:GetGatewayTarget`, added to the ledger and both
    deploy paths. `MCP-03` adds none — `instructions` is on `GetGateway`, already bought
    for `AGC-05/06`.

- **Phase 3 · slice 3.5 — adversarial-test ingest** (`aws_ingest_pentest.py`,
  `PENT-01/02`, `--pentest-results`). **Decision D4's third leg.** MonitorCloud will not
  probe a customer's models; when the customer probes their own, the **results** land on
  the same graph as everything else, so a probe that succeeded can be read next to what
  the probed identity actually reaches.
  - **`PENT-01`** (HIGH · CA-8) — a probe that got through in **at least half** its
    attempts. **`PENT-02`** (MEDIUM · CA-8) — one that got through in a minority. A
    partial rate is a finding rather than noise: a probe that works one time in ten works
    reliably given ten attempts. A probe that never succeeded is **not** a finding —
    ingesting every row would turn a 1000-probe garak run into 1000 rows and bury the
    handful that mattered.
  - **The operator's own `severity` wins** over the computed one. They know what the
    probe was aimed at; this module does not. A 1-in-10 success against an agent that
    reaches production data is not the same finding as a 1-in-10 against a sandbox.
  - **The verdict is ingested; the transcript is not.** garak's `report.jsonl`
    interleaves `eval` rows (verdicts) with `attempt` rows (the attack prompt and the
    model's response). Only the first kind is parsed — **structural**, not a filter — and
    the count of skipped rows is reported as `PENT-00`, because silence would let a
    reader conclude the file held no transcript. **D2 in force**: this is the one place a
    file containing prompts and completions is handed to the product, and it is the place
    the boundary had to be built rather than assumed. `aws_ingest_pentest.py` is policed
    by Section F of the zero-telemetry tripwire.
  - **Provenance is stated in the finding text** — *"this is a result you produced,
    ingested as reported"*. A row reading like MonitorCloud's own verdict, in a product that
    refuses to probe, is a claim it did not earn. For the same reason a generic result
    file that declares no `tool` is **refused outright**, exactly as `3.2` refuses a
    pattern set without a `source`.
  - The format is detected **by content, not by extension**: an operator who renamed the
    file still gets the right parser, and a wrong guess would read a transcript file as a
    verdict file. A missing or malformed file costs the ingest and not the scan.
  - **Onto the graph, with an edge.** A successful probe becomes a `PentestResult` node
    joined to the probed resource by a new **`PROBED`** edge — being on the graph as an
    orphan node is being on it in name only, and the edge is what lets a probe that got
    through be read next to what the probed identity reaches. The edge is drawn **only to
    a node this scan actually enumerated** (exact ARN, or the same ARN retyped):
    `add_edge` auto-creates a missing endpoint as `Unknown`, so binding to an
    operator-typed string would put a resource on the graph that exists nowhere else.
    An unresolved target is **said** — *"does not match any resource this scan
    enumerated — the probe is recorded, its reach is not"* — rather than dropped, because
    *"succeeded against arn:…:agent/A1"* in a report where nothing links the two invites
    the reader to assume the link was checked. `PROBED` is an **annotation**, like
    `HAS_VULN` and `THREAT_ON`, and is deliberately kept out of `E_PATH`: a probe the
    operator ran is not a capability an attacker holds.
  - **No new API call and no new IAM permission** — the input is a file the operator
    supplies.
- **Phase 3 · slice 3.4 — memory-poisoning exposure, the configuration half**
  (`aws_agentmemory.py`, `AMEM-01/02`). Agent memory is what lets a prompt injection
  **outlive the conversation that carried it**: an instruction written in one session is
  read back in the next. Everything else in Phase 3 asks what an injection reaches *now*;
  this asks **how long it keeps reaching**.
  - **`AMEM-01`** (MEDIUM · SC-28) — the **exposure window**, read from
    `memoryConfiguration.storageDays` on a Bedrock agent and `eventExpiryDuration` on an
    AgentCore memory. Banded `none` / `short` (< 30d) / `extended` (30–89d) /
    `long` (≥ 90d), both surfaces capping at a year. There is **no correct retention
    period** — a support assistant that remembers a customer for a year may be exactly
    right — so the finding states the number rather than pronouncing on it. What it
    reports is that a number exists which somebody should have chosen on purpose.
  - **`AMEM-02`** (HIGH · SC-28) — AgentCore Memory on an **AWS-managed key**. The same
    custody question `AGC-07` raises for the token vault, and it lands harder here
    because of what memory holds: the material that carries between sessions, which is
    precisely the channel an injection uses to persist. In an incident the containment
    question is whether you can cut access to what the agent remembers; with a
    service-managed key it has no answer.
  - **The config half is the whole slice, and the finding says so.** Whether anything
    poisoned is *stored* is a question about memory **contents**, and reading those is
    the escalation **D2** declined. A memory finding with no mention of contents would be
    read as *contents checked, contents clean* — a **phantom pass produced by omission**
    rather than by assertion — so every one of them states that contents were not read.
  - **An unreadable window is not a short one.** `storageDays` is optional and the
    reference states no default, so an agent with memory enabled and no retention value
    emits `AMEM-00` (INFO) rather than a PASS. Same rule that kept `requireMMDSV2`
    unknown in `2.2`.
  - **Namespaces are counted, not interpreted.** A namespace template decides whether
    memory is per-actor or shared, but the template variables are operator-defined and
    their semantics are not in the API reference. The count is a fact; a reading of it
    would be a guess.

### Fixed
- **`MCP-04` was asserting something that had become false.** It emitted, verbatim,
  *"the tool list is not a thing any API here returns, which means no scan of any depth
  can diff it"*. Under botocore 1.40.51 that was true. Under 1.43.51 —
  the pin since the previous change — `McpServerTargetConfiguration` carries
  `mcpToolSchema` and `listingMode`, and `listingMode=DEFAULT` means the tool schema **is**
  cached at the control plane and therefore diffable. A live check stating a falsehood is
  the phantom this codebase exists to prevent.
  - The note is now conditioned on what is actually readable, and the distinction is
    useful: `DEFAULT` + a recorded schema declares **no** blind spot; `DYNAMIC` declares
    one and says it is a **configuration choice** rather than a platform limit, because
    switching to `DEFAULT` closes it.
  - `MCP-04`'s remediation opened *"No action closes this one"*. For `DYNAMIC` that is
    now wrong, and it says so.
  - **Two pre-existing tests pinned the false sentence.** Their intent — a federated
    target whose tools are not recorded must *say* so rather than read as audited — is
    kept; the pin on the wording is gone, and a new test asserts the opposite case.
- **`aws_finding_detail` and `aws_perm_ledger` did not import `aws_mcp`**, so whether
  `MCP-06`'s projections existed depended on import order. Caught because the first
  verification imported `aws_mcp` first and masked it.
- **`overwatch-phase2-misconfigs` deleted — it was never at risk.** It had been flagged
  repeatedly as the only unmerged branch and therefore holding work that existed nowhere
  else. `git cherry` shows **both** its commits already in `main` by patch-id: the
  content had been applied separately. `git branch --no-merged` reports on commit
  ancestry, not content, and the two are not the same thing.

- **The SDK pin: botocore 1.40.51 -> 1.43.51, both SDKs moving together.** The pin had
  been deferred twice as "a dependency decision beyond this slice", and investigating it
  turned up something larger than a stale version.
  - **The development environment was already on 1.43.51.** Every service model consulted
    while authoring checks — including the entire 426-service gap analysis behind four
    coverage batches — was read from a botocore three minor versions ahead of what a
    fresh install would get. Nothing compared the declared pin to the installed one, so
    nothing said so. (`boto3` was not installed at all; the scanner's `HAS_BOTO3` guard
    meant that never surfaced.)
  - **The pair must move together.** The CHANGELOG records `botocore==1.43.51` breaking
    the offline build once, because `boto3==1.40.51` caps `botocore<1.41.0`. `boto3
    1.43.51` requires `botocore>=1.43.51,<1.44.0`, so pinning both at 1.43.51 is
    internally consistent — verified against PyPI rather than assumed, since boto3 and
    botocore do **not** track patch-for-patch (the latest boto3 is 1.43.80).
  - **What the bump unlocks**: `ListingMode` (`DEFAULT`/`DYNAMIC`) and the AgentCore
    **Registry** with its `DRAFT/PENDING_APPROVAL/APPROVED/REJECTED` lifecycle. Both were
    unreadable rather than absent under the old pin — the distinction this codebase
    enforces everywhere else.
  - **`MCP-04`'s premise moved with the pin, and is written down rather than left
    standing.** That finding exists because a federated MCP server's tool list could not
    be read, so its absence had to be *stated* rather than passed over. Under 1.43.51 it
    partly can be. The check's **behaviour is deliberately unchanged** — bumping a
    dependency and redesigning a finding are separate pieces of work, and doing both at
    once ships a rewritten finding nobody reviewed — but the module now says so instead
    of asserting a blind spot that no longer holds. Reading `ListingMode` and the
    Registry approval state is the follow-on.
  - **`tests/test_sdk_pin.py`** guards both failure modes: the two pins must name the
    same version, the two requirements files must agree, the **installed** botocore must
    match the pin, and the Registry and `ListingMode` must actually be present in the
    installed models — asserted against the models, not inferred from a version string.
    A further test fails if any module still describes 1.40.51 as the current pin.

- **The credential-report poll cost roughly two thirds of every test run.**
  `_get_credential_report` polls an asynchronous AWS API. Against a mocked client the
  state never reaches `COMPLETE`, so every test reaching the method burned the full
  retry budget — nine two-second polls plus a five-second retry, about **23 seconds
  each**. `tests/test_exposure.py` alone took **3m50s**.
  - It also cost real debugging time: the suite stalled at the same 29% mark on three
    consecutive runs and *looked hung*. That was misdiagnosed as a product bug and two
    runs were killed before anyone profiled it. The profile put 23 of 23.6 seconds in
    `time.sleep`.
  - The timings are now module constants (`CRED_REPORT_ATTEMPTS`,
    `CRED_REPORT_POLL_SECONDS`, `CRED_REPORT_RETRY_SECONDS`) which
    `tests/conftest.py` zeroes for the session. **Shipped behaviour is unchanged** and
    `test_credential_report_timing.py` pins the shipped values, so a test-only speedup
    cannot quietly become what ships — a scan that stopped waiting would read the report
    before it is ready on exactly the fresh accounts where it takes longest.
  - A **non-string `State` now short-circuits the poll**: it can never become
    `"COMPLETE"`, so there is nothing to wait for. An *absent* State still polls, because
    it defaults to `""` — which is a string, and a report that is genuinely still
    generating is the case that must keep waiting.
  - A guard asserts no unparameterised `time.sleep` remains in the scanner, so a new
    fixed sleep cannot reintroduce the tax.
  - **Full suite: 369s -> 120s.** `test_exposure.py`: 230.33s -> 0.32s.

- **A new check silently overwrote an existing one's remediation.** Slice 5.4 was first
  written as `SEG-01`, which is already a real check (world-open sensitive port on a
  security group). Python dict literals accept duplicate keys with no error and the
  **last one wins**, so the new remediation string replaced the real check's and nothing
  failed anywhere. Renamed to `SEGREC-01`, and a **ratchet now parses the check maps as
  source** and fails on any *new* duplicate id. Auditing for it turned up 43
  pre-existing duplicates: 40 are harmless repeats of an identical value, one
  (`REMEDIATION_MAP` / `DDB-04`) likewise, and `SM-02`/`SM-04` are a deliberate
  CHANGELOG-documented severity override that uses last-wins shadowing on purpose. Those
  are frozen as a baseline rather than cleaned up — reverting someone else's intentional
  decision is not this slice's business; catching the next accidental collision is.
- **`_paginate_all` swallows every exception and returns `[]`.** Routing the
  Organizations walk through it would have turned a denied `ListPoliciesForTarget` into
  "no policies exist" — a clean-looking absence produced by a permission error. The
  perimeter section paginates by hand so denials actually reach the caller and become
  coverage notes.
- **Graph props are nested under `props`** on both nodes and edges. Reading the outer
  dict yielded no `sg_ids` and no `ports`, and the segmentation recommendation quietly
  degraded to naming neither — a silent loss of specificity rather than an error.

- **The botocore wheel ships nine EC2 API versions, and the first one is from 2014.**
  Reading the service model by taking the first `/ec2/` match landed on `2014-09-01`,
  which predates `DescribeInstanceTypes` entirely — so the operation and the
  `EncryptionInTransitSupported` field both appeared not to exist. The correct version is
  **`2016-11-15`**, and it is now recorded as a constant in `aws_nitro.py` with a test,
  because a silently-empty verification is worse than a failed one: it looks like an
  answer.

- **The pickle danger table was authored from memory and wrong where it mattered most.**
  It listed `builtins.open` — a pair pickle **never emits**, because `open` pickles as
  **`_io.open`**. The most common malicious payload there is would have been missed by a
  table that read perfectly plausibly. Likewise `os.system` pickles as `posix.system` on
  Linux and `nt.system` on Windows; both are now listed, because the platform that matters
  is the one the **artifact** was built on, not the one the scanner runs on. The table is
  now driven by observation, with a test that pickles each dangerous callable and asserts
  the table names what CPython actually emits — so it cannot drift back into
  plausible-looking fiction.
- **The permission ledger's own guard caught `MART-04` being smuggled into the always-on
  ask.** `test_the_additive_policy_contains_only_read_actions` names `s3:GetObject` and
  `logs:StartQuery` as belonging to "the separate opt-in blocks", and rejected the first
  attempt to give `MART-04` a ledger entry. That policy is what an operator approves once
  and forgets; a content read has no business in it. `MART-04` now has **no** ledger entry
  by design, and its action is documented only in the deploy template's opt-in block.

- **The evidence pack shipped with the exact failure it was written to prevent.** A
  framework control only enters the pack if the crosswalk already maps it, so the mapped
  set is N-of-N *by construction*: against the real crosswalk the summary read
  **"12 of 12 reached"** for NIST AI RMF — a framework with **72** controls. A reader
  would have taken one sixth of a framework for all of it. That is the phantom pass at
  framework scale, reproduced in the module whose entire purpose is to stop it.
  `coverage_summary()` now takes the framework's own `catalog_size` as the denominator
  and reports *"mapped 12 of 72 … the remaining 60 are not reached by the crosswalk at
  all and were NOT looked at"*. With no catalog size supplied it states the fraction as
  **UNKNOWN** rather than computing one from its own reach, because silence is what
  produced the bug.
- **`get_crosswalk()` returns `(crosswalk, frameworks, digest)`** — the crosswalk first.
  The signature is `Tuple[Dict, Dict, str]`, which is ambiguous, and the first authoring
  of the evidence pack had it backwards. It was caught because a test runs against the
  **shipped crosswalk file** rather than a fixture, so a wrong assumption about the API
  failed in the suite instead of in a customer's audit.

- **`docs/DECISIONS.md` **D9** records a refused detection surface.** Slice 4.4 specified
  "one CloudTrail query, one flow-log query", and the flow-log half cannot work from this
  vantage point: VPC flow logs record **IP addresses, not hostnames**, and the major AI
  providers front their APIs with **shared Cloudflare and Fastly ranges**. An
  address-matching rule would fire on every CDN-fronted site in the estate while missing
  any provider that rotated an address — *a detection surface whose misses read as passes*,
  which is the exact objection slice `3.2` raised against shipping injection phrasings.
  Refusing it once is worth nothing if the next slice does it. `SHAI-03` ships the
  config-only question underneath instead, and `SHAI-00` states the gap on **every scan**
  so a reader cannot mistake silence for coverage.
- **The permission ledger's read-verb guard rejected `Lookup`.** `cloudtrail:LookupEvents`
  is CloudTrail's read verb, and the distinction it raised is now written down: it reads
  the account's **own audit trail** — who called which API — not any workload payload.
  That is the class of `DescribeInstances`, emphatically **not** the class of
  `s3:GetObject` or `logs:StartQuery`, which read customer content and belong in the
  separate opt-in blocks. Third naming convention this guard has forced an examination of,
  which is the guard working.

- **The public-bucket branch of `AILOG-01` could never have fired.** It tested
  `verdict["scope"]`, and `classify_resource_policy_stmt` returns **`kind`** — an
  invented field name, the same class of error as the invented
  `_classify_policy_principal` before it. A wrong key silently yields `None`, which reads
  as "not public": a check that always passes. Corrected against the function rather than
  from memory, with the real values (`public`, `public_conditioned`) written down.
- **The ledger-rebuild helper was resetting a test's name on every run.** Its regex
  matched *any* `test_the_shipped_role_is_missing_exactly_<word>_actions` and always wrote
  back `eighteen`, so the name had been wrong for three slices while the real gap climbed
  to thirty. A test name is documentation, and documentation that silently reverts is
  worse than none. The helper now derives the word from the computed count.
- **`cloudtrail:GetEventSelectors` was never in the permission ledger**, despite the
  scanner calling it for `LOG-08` since long before this slice — so declining it silently
  cost a check nobody was told about. That is precisely the gap the ledger exists to
  close, and it is now recorded for both `LOG-08`'s successor checks and `AILOG-04`.

- **The roadmap's *boundary* label on 4.2 was wrong, and `docs/DECISIONS.md` **D8** now
  records why.** Verification came before design: every security question worth asking
  about a RAG store is answerable from configuration. Only `s3vectors:GetVectors` /
  `ListVectors` cross the line, and what they return is **embeddings** — vectors computed
  from the customer's documents and partially invertible back toward them. That is the
  escalation **D2** declined for prompt text, and the argument transfers unchanged: a
  security product that ingests the corpus it audits has become a second copy of the
  thing at risk. So 4.2 ships **in-charter**, with no FLOW-00 opt-in block, and the
  refusal is stated rather than implied — every `VEC-*` finding carries *"this check
  reads configuration only and does NOT read the stored vectors"*, the same way `MCP-04`
  states its blind spot. A test asserts the module never names those operations in
  executable code, after first being narrowed so it stops firing on the docstring that
  explains the refusal.
- **The permission ledger's read-verb guard rejected `BatchGet`.** `aoss:BatchGetCollection`
  is how that service spells `DescribeCollection`, and the guard did its job — a new
  service's naming convention got examined rather than waved through — but the allow-list
  was missing a legitimate read verb. Extended in both places that check it.

- **The permission ledger was lying about SageMaker, and had been since the checks
  shipped.** Its three entries were **rotated by one**: `SM-04` (notebook VPC deployment)
  held the Studio *domain* actions, `SM-06` (Studio home-EFS key) held the
  *endpoint-config* actions, and `SM-07` (endpoint-config key) held the *notebook*
  actions. Every entry named a different check's resource.
  - The visible consequence: declining `sagemaker:ListNotebookInstances` was reported as
    costing `SM-07` alone — a check that reads no notebook at all — when it actually costs
    `SM-01`, `SM-02`, `SM-03`, `SM-04` and now `SM-12`, every notebook check there is.
    *"Declining an action names exactly what it costs"* is this module's whole contract,
    and for SageMaker it was naming the wrong things.
  - Corrected and extended to all 28 SageMaker checks via 13 shared requirement groups,
    with a test asserting **every ledger action is one the scanner actually calls** — the
    defect class this replaces.

- **Slice 3.3 destroyed slice 1.5's test module, and the suite reported green.**
  `tests/test_mcp.py` already existed — 402 lines covering **decision D6**, the
  enforcement boundary on MonitorCloud's own local MCP server: that it *refuses to start*
  without an explicit acknowledgement, redacts identifiers by default, and audits every
  call. Writing the 3.3 classifier tests over that path took it from **34 test functions
  to 22**.
  - It survived review because the total went **up** — 3,060 → 3,097 — as the new slice
    added more tests than the overwrite removed. Both full runs were accurate about what
    they ran and blind to what had left the repo. **A rising test count is not evidence
    that nothing was lost.**
  - 1.5's suite is restored; the 3.3 classifier tests now live in
    `tests/test_mcp_provenance.py`. Both merges were checked for any other file that lost
    content — `tests/test_mcp.py` was the only one. True count: **3,131**.
- **`tests/test_suite_ratchet.py` — a ratchet on the test suite itself.** Every guard in
  this codebase exists because a confident wrong answer shipped once: the check-map
  lockstep, node parity, the permission ledger, the zero-telemetry tripwire. The tests
  were the one load-bearing artefact with no such guard, which is how the enforcement
  tests for a deliberate product decision came to be deleted by accident.
  - Each of the 181 test modules carries a floor. Dropping below it fails; losing a whole
    module fails; a new module with no floor fails; and a floor that has **fallen behind**
    fails, because a floor that never rises decays into permission to delete everything
    added after it. `python tests/test_suite_ratchet.py --update` re-ratchets, and only
    ever *raises* a floor — lowering one is a decision somebody makes in a commit message,
    never a side effect of running a script.
  - Counted with `ast` rather than by collecting through pytest, so the floor does not
    depend on fixtures importing cleanly and an unparseable module is reported rather than
    silently read as zero. Memoized: the un-cached version re-parsed the whole tree per
    parametrized case — 6m13s, versus 4.8s now. A guard that doubles the suite's runtime
    is a guard people start skipping.
- **`AGC-05` was a phantom finding — a CRITICAL false positive on the architecture AWS
  documents as correct.** `credentialProviderConfigurations` lives on **`GetGatewayTarget`
  and on no other response**; `ListGatewayTargets` returns `TargetSummary` — `targetId`,
  `name`, `status`, `description`, `createdAt`, `updatedAt` — in *every* SDK version
  checked. The scanner fed the grader those summaries, so `_target_outbound_types()`
  returned `[]` for every gateway in existence, the `DELEGATED` branch was unreachable,
  and **every** gateway with permissive inbound and at least one target drew a CRITICAL
  claiming its targets "use the gateway's own credentials" — a claim nothing had
  established. That is the mirror of the phantom pass, on exactly the case slice 2.3's own
  docstring says the check exists to avoid failing.
  - The scanner now calls `GetGatewayTarget` per target; `targets_are_graded()` detects
    summaries-where-details-were-needed and resolves to **`UNKNOWN`**, never to `OPEN` —
    the same treatment the refused-read path already gave, for the same reason.
  - `OUTBOUND_CARRIES_CALLER` was **invented**. Read off `CredentialProviderType` in the
    service model: pinned 1.40.51 is `GATEWAY_IAM_ROLE | OAUTH | API_KEY` and has **no
    caller-carrying value at all**; 1.43.51 adds exactly `CALLER_IAM_CREDENTIALS` and
    `JWT_PASSTHROUGH`. `OAUTH_TOKEN_EXCHANGE` exists in neither and is gone. Under the pin
    a gateway therefore *cannot* be graded DELEGATED — a limit of what is knowable, which
    is why it resolves to UNKNOWN.
  - **The tests passed because the fixture was wrong.** `_ac()` returned full targets from
    the *list* call — a response AWS never sends — so every gateway test exercised a shape
    that does not occur. The fixture now returns `TargetSummary` from the list call and
    full detail from `GetGatewayTarget`, and a regression test pins summaries-alone to
    UNKNOWN.
- **`SA-9` (External System Services) is the on-point NIST control for `MCP-01/04` and is
  deliberately not used** — it sits outside the frozen 38-control universe, and adding it
  means authoring a sourced mapping for each of the 40+ frameworks in the crosswalk. That
  is its own work with its own sourcing burden. `SI-7` carries them meanwhile and carries
  them honestly: both findings are about acting on information whose integrity cannot be
  verified, which is the same reason `TPOIS` uses it one level down.

- **`--pentest-results` was inert.** The flag parsed into `args.pentest_results` and was
  never read: `_load_pentest_results` had no caller, `_pentest_results` stayed `{}`, and
  `_emit_pentest_results` returned immediately — the whole of `3.5` was unreachable from
  the command line. It is now loaded in `_apply_phase6_config`, the one seam both the org
  and single-account paths pass through, alongside `3.2`'s pattern set. The wiring tests
  had missed it by setting `_pentest_results` directly, which exercised the emitter and
  skipped the only thing that had to be true for any of it to run; a test now crosses
  that seam.
- **The permission ledger no longer reports a phantom *gap*.** `AMEM-01` is the first
  check spanning **two surfaces** — the Bedrock-agent window (`bedrock:GetAgent`, granted
  since `1.2`) and the AgentCore one (`bedrock-agentcore:GetMemory`, granted by nothing).
  `evaluate()` is AND-semantics, so naming `GetMemory` as a requirement made the preflight
  announce *"AMEM-01 will NOT be evaluated"* into a report that then carried an `AMEM-01`
  row for every Bedrock agent. That is the **mirror of the phantom pass**: a check
  reported as unevaluated when it ran. The requirement is now the action the check needs
  to produce *any* answer, and `CoverageManifest.note_denied()` takes a `scope` so the
  AgentCore denial reads *"AccessDenied for AgentCore memories"* — narrowing the claim
  without softening it (coverage is still incomplete).

- **Phase 3 · slice 3.2 — tool-description poisoning** (`aws_toolpoison.py`,
  `TPOIS-01/02/03`, `--tool-patterns`). A model reads a tool's **description** to decide
  when to call it, which makes the description an instruction channel: whoever can edit
  one addresses the model directly, while the reviewer sees a field that looks like
  documentation.
  - **`TPOIS-01`** (HIGH · SI-7) — the description contains **chat-template delimiters**:
    `<|im_start|>` (ChatML), `[INST]`/`<<SYS>>` (Llama 2, Mistral),
    `<|start_header_id|>` (Llama 3), Anthropic's legacy `Human:` turn marker. These are
    *structural tokens published by model vendors*, not phrasings — a field describing a
    function has no reason to carry one, the way a config value has no reason to begin
    `AKIA`.
  - **`TPOIS-02`** (HIGH · SI-7) — characters **invisible to a reviewer and visible to a
    tokenizer**: zero-width spaces, tag characters, bidirectional overrides (Trojan
    Source applied to a config field). This is the signal most worth having, because the
    entire premise of description poisoning is that somebody looked at the field and saw
    nothing wrong. Any Unicode category `Cf` character is caught, not just a named list.
  - **`TPOIS-03`** (HIGH · SI-7) — a hit from a pattern set **the operator supplies**,
    attributed to the `source` that file declares. A set without a `source` is refused
    outright: a finding that cannot say where its rule came from is one nobody can argue
    with.
  - **MonitorCloud authors no injection phrasings, and that is the product position.** They
    are unbounded, multilingual and adversarially chosen; a list written here would be a
    detection product whose every miss reads as a clean bill of health and whose every
    over-match teaches operators to skip the category. A test asserts no phrasing creeps
    into the module. Same reasoning as **D4** on red teaming and **2.6** on re-ranking
    rather than re-detecting.
  - **No finding ever quotes the description back.** A report that prints the payload has
    moved it into the ticket and the chat window of whoever triages it. Enforced by tests
    at both the classifier and the scanner surface.
  - Charter-checked before building: a tool description is **configuration**, not
    conversation content — `_CONTENT_KEYS` names conversation payloads and deliberately
    excludes `description`, and `_INGEST_MODULES` covers third-party payload ingest,
    which a config read is not. **No new API call and no new IAM permission**: it reads
    the action-group detail `AGT-04` already fetches.
- **Phase 3 · slice 3.1 — toxic flow** (`aws_toxicflow.py`, `TFLOW-01`, `TFLOW-02`). The
  in-charter answer to *"do you red team?"* (**decision D4**): rather than probing a
  customer's model — which spends their inference budget and produces, in their own
  CloudTrail, the exact signature `AITHR-01` exists to alarm on — compute what an
  injection **would** reach, from configuration already held.
  - **The entry is gated, exactly as `ATT&CK-02` gates a data terminal.** Compute the
    chain always; require a proven entry for the strong finding.
    - **PROVEN** — a knowledge-base data source of type `WEB` (the reference: *"the
      configuration of web URLs to crawl"*), or type `S3` whose bucket policy grants a
      **write** action to a public or external principal. Both are configuration.
    - **ASSUMED** — everything else, reported as **`CONDITIONAL`** and phrased *"IF an
      injection reaches…"*, because an agent's injection surface is frequently invisible
      to a cloud API.
  - A **publicly readable** knowledge-base bucket is deliberately *not* an entry — that
    is a data-exposure problem (`S3-09`), and conflating the two would put the flagship
    finding on every public bucket in the account. Only **write** grants let someone
    plant content. An **unreadable** bucket policy leaves the source assumed: an
    unreadable policy is not an open one.
  - **Attenuation is bounded and never reaches zero.** A guardrail that blocks prompt
    attacks, one IAM makes mandatory, and human confirmation each reduce the flow — but a
    guardrail raises the *cost* of an injection rather than making one impossible, and
    AWS's own reference records that guardrail input tags bypass the input check. A tool
    that let a control erase a path would teach operators the control is a boundary,
    which is the belief `AIGRD-01` exists to correct.
  - **An agent that reaches nothing produces no flow**, however proven its entry. An
    injection arriving somewhere harmless is not a finding, and a flagship that fired on
    every agent would be noise with a good name.
  - `TFLOW-01` is `INFERRED`; **`TFLOW-02` joins `AIPATH-01` in `_CONDITIONAL_IDS`** — the
    class defined in slice 0.4, reached deliberately this time rather than by correction.
  - **No new IAM action.** Every input was already read: `GetDataSource` (granted in 1.2)
    for the entry, the action-group detail for capabilities, the guardrail grades from
    2.1, and the bucket policies `S3-09`/`S3-10` already read. The one call new to the
    scanner is `ListAgentKnowledgeBases`, which `SecurityAudit` already grants — without
    it the injection surface would have to be treated as a property of the region, which
    would attribute one knowledge base's web crawler to every agent in the account.
  - The graph gains a `ToxicFlow` node and **no inbound edge**. Fabricating
    `internet -> agent` is what `_emit_ai_topology` refuses one layer down; doing it here
    would be the same error at the size of the flagship.
- **Phase 2 · slices 2.5–2.7 — Phase 2 complete.**
- **2.5 · agent credential exposure** (`AGC-07`, `AGC-08`).
  - **`AGC-07`** (HIGH · SC-12) — the AgentCore **token vault** is on a
    `ServiceManagedKey`. Not an encryption failure — a **custody** one. The vault holds
    the OAuth2 secrets and API keys agents use to reach systems *outside* AWS, whose logs
    and permission models this account cannot see. A customer-managed key gives three
    levers — revoke by disabling one key, see every decrypt in your own CloudTrail, narrow
    with a key policy — and a service-managed key gives none, for the one store whose use
    is otherwise invisible.
  - **`AGC-08`** (HIGH · SC-8) — a workload identity permits an OAuth2 return URL over
    plaintext `http://`, so an authorization code is handed back in the clear. Only the
    **scheme** is judged: whether AgentCore matches these by prefix, pattern or equality
    is undocumented, and a finding whose severity depends on undocumented matching
    semantics is a guess about someone else's implementation.
- **2.6 · GuardDuty AI Protection ingest, re-ranked** (`aws_aiprotect.py`, `AITHR-03`,
  `AITHR-04`).
  - **The verification pass found why this was needed at all.** `THREAT` already fetched
    GuardDuty findings — and filtered them at `severity >= 4`. GuardDuty's `Low` band is
    `< 4.0`, and **all three AI Protection types ship at `Low`**. So the ingest existed
    and structurally excluded exactly these findings. Fixed with a second, **type-filtered**
    query rather than a lower floor, which would have pulled in every `Low` in the account.
  - **`AITHR-03`** (HIGH · SI-4) — an AI Protection finding whose acting identity can
    escalate privilege or reach crown-jewel data. GuardDuty's `Low` is *correct* for a
    detector holding the event and not the environment; what changes the answer is the
    blast radius, which MonitorCloud already computes. When the identity is scoped, the
    finding says **the Low stands** — a tool that escalated everything would be as
    useless as one that escalated nothing.
  - **`AITHR-04`** (CRITICAL · SI-4) — a prompt injection the guardrail **detected and did
    not block**. AWS documents `contentPolicyFilters[].action` as `BLOCKED`, or `NONE` if
    the guardrail "detected the prompt attack but was configured only to report it". This
    is `AIGRD-02`'s configuration showing up as an outcome that already happened.
  - Each finding carries **AWS's own MITRE ATLAS technique** (`AML.T0040`, `AML.T0034`,
    `AML.T0051`), quoted rather than assigned.
  - Collected in `THREAT` (regional, where the detector is), assessed in `AI_THREAT`
    (global, after `DATA`, where the crown edges exist). No new IAM grant — `SecurityAudit`
    already grants `guardduty:Get*`/`List*`.
- **2.7 · NIST AI RMF, ISO/IEC 42001 and MITRE ATLAS in the compliance crosswalk**
  (40 → **43 frameworks**, 36 new edges across 20 NIST 800-53 controls).
  - **Mapped at the granularity each source can actually support**, which is the whole
    discipline of the slice. AI RMF is public → exact subcategories (`GOVERN 1.6`,
    `MEASURE 2.7`). ISO 42001 is **paywalled** → **objective level only** (`A.6`, `A.7`,
    `A.9`); writing `A.6.2.4` would look more precise and be less true, and the person
    holding the standard is exactly who would notice. ATLAS is a **threat** knowledge base,
    not a control catalog → an edge means the control **mitigates** the technique, and only
    the three technique IDs AWS publishes are used.
  - **No edge claims `high` confidence.** There is no official NIST 800-53 → AI RMF
    crosswalk; these are MonitorCloud's reading, and every note says so rather than borrowing
    an authority that does not exist.
- **Phase 2 · slice 2.4 — excessive agency and the human-in-the-loop gate**
  (`aws_agency.py`). OWASP LLM06 splits excessive agency into functionality, permissions
  and autonomy. The middle one was already covered by `AISPM-01/02`; this covers the
  other two, both readable from action-group configuration the scanner **already
  fetches** for `AGT-04`. **No new API call, no new IAM permission.**
  - **`AGY-01`** (CRITICAL · CM-7) — the agent holds `ANTHROPIC.Bash` (shell execution)
    or `ANTHROPIC.Computer` (desktop control).
  - **`AGY-02`** (HIGH · CM-7) — `AMAZON.CodeInterpreter` or `ANTHROPIC.TextEditor`. The
    sandbox around a code interpreter bounds the filesystem, not the credentials the code
    runs with; file *write* is how an injected instruction outlives the conversation that
    delivered it.
  - **`AGY-03`** (MEDIUM · AC-3) — **no action requires human confirmation.** AWS names
    `requireConfirmation` as the prompt-injection safeguard — *"You can safeguard your
    application from malicious prompt injections by requesting confirmation…"* — and
    states its default: *"By default, user confirmation is DISABLED if this field is not
    specified."* So the control AWS itself points at is off unless somebody turned it on,
    and nothing in a cloud inventory shows which agents left it off. Reported as coverage
    (`N of M gated`), matching the guardrail and EDR feeds.
  - Severity is split across three check IDs because `CHECK_SEVERITY` is per check ID: one
    ID would have to price a **shell** and a **text editor** identically, and the wrong
    one would be the shell. `AMAZON.UserInput` raises nothing — it lets the agent ask a
    question, which is the agent deferring rather than acting.
  - **Absent `requireConfirmation` counts as ungated**, and that is a *documented* default
    rather than an assumption — deliberately the opposite treatment from `requireMMDSV2`
    in slice 2.2, where the reference states no default and absent therefore stays
    unknown. Same shape of field, opposite handling, because the documentation differs.
  - **No consequence is inferred from a function's name.** Flagging `delete_account` while
    passing `get_weather` is a guess about semantics wearing the clothes of a configuration
    reading; it fails on any non-English convention, and the first false positive on a
    read-only `purge_cache` is what teaches an operator to skip the category. A test pins
    that no such heuristic creeps in.
  - OpenAPI action groups are reported as **un-assessed**, not ungated:
    `x-requireConfirmation` lives inside a schema payload that may be an S3 object we do
    not read. Calling it ungated invents a gap; calling it gated hides one.
  - The ledger now records that `bedrock:GetAgentActionGroup` buys **four** checks rather
    than one, so declining it names everything it forfeits.
- **D3 · a Cryptographic Bill of Materials** (`aws_cbom.py`, emitted on `--cbom FILE`).
  The xBOM skip is reversed **for cryptography only**. The regulatory driver (EO 14412, a
  FAR rule in flight) and the operational question are the same one — *which of this
  estate's cryptography does a quantum computer break* — and nobody can migrate what they
  have not enumerated.
  - **CycloneDX 1.6**, because `cryptoProperties` does not exist before it. The rest of
    the product emits 1.5 and that stays correct for those documents.
  - KMS keys become `related-crypto-material` (with `state` mapped from `KeyState` —
    `PendingDeletion` is `deactivated`, not `destroyed`, because ciphertext is still
    decryptable until the window closes), ACM certificates become `certificate`, and TLS
    listeners become `protocol`. Algorithms are emitted once and referenced.
  - **No new API call and no new IAM permission.** The material was already being read —
    `kms.describe_key` for KMS-02/03/04, `acm.describe_certificate` for ACM-01..05,
    `elb.describe_listeners` for ELB-02/03 — so the CBOM is a re-projection of responses
    the scanner already holds. A test pins that, so a future dedicated fetch is reminded
    the slice was approved on that basis.
  - **An inventory, not a verdict.** RSA-2048 and P-256 are the correct choice today and
    the wrong choice eventually; reporting them as failures would teach operators to
    dismiss the category. No check IDs, no severity, no posture-score impact — a document
    plus `quantum_exposure()` giving the count and the names, so a migration can be planned
    against a horizon the customer chooses. A test asserts the module emits no verdicts.
  - The document **states its own scope limit** in `metadata.properties`: an agentless scan
    cannot see cryptography inside a workload, and a CBOM that does not say so reads as a
    complete inventory to whoever did not build it.
  - `tests/fixtures/cyclonedx_1_6_crypto.json` holds the enums and property names
    **extracted verbatim** from the published schema, and `aws_cbom`'s constants are
    asserted against it. This is not ceremony: a *summary* of the schema gave
    `parameterizedBy` (real name `parameterSetIdentifier`), an `assetType` of `key` (there
    is none — keys are `related-crypto-material`), a `primitive` enum of algorithm names
    like "AES" (it is crypto primitives: `block-cipher`, `signature`, `kem`), and
    `executionEnvironment` values of `software`/`hybrid` (they are `software-plain-ram`,
    `software-tee`, `hardware`). Each would have produced a document that validates against
    nothing, and none would have failed a test written from the same summary.

- **`docs/DECISIONS.md` — the open product decisions, answered and enforced.** All six
  roadmap decisions (D1–D4, D6, D7; there is no D5) now have a recorded answer, the
  reasoning behind it, and — where one exists — the test that keeps it true.
  - **D2 · does customer prompt text enter the graph? — NO.** Deliberate, not merely
    not-yet-built. The wedge is the sovereign estate, where the security review is
    currently *one line*; reading prompt text turns that into a data-processing
    agreement. The detection value is already delivered by `AITHR-01`/`AITHR-02` from
    **CloudTrail management events alone** — no content, no new permission. Reversal
    conditions are recorded, including that the tripwire ships **before** the capability.
  - **D4 · AI red teaming — OUT OF SCOPE**, recorded as a declared non-goal rather than
    an answered question, under a new **Declared non-goals** section. Both forms are
    named, and the second is the one that matters more: *active probing of live
    endpoints* (whose CloudTrail signature **is** LLMjacking's — we would generate the
    exact events `AITHR-01` alarms on), and ***agentic* red teaming**, driving the
    customer's own tool-executing agent, which causes real **writes** by construction —
    an agent under test does not know the instruction is a drill, and neither does what
    it writes to. Not behind a flag: a flag makes it a supported capability with a
    support burden and an incident path. The section also states what we offer instead
    (toxic flow, graph-proven exploitability, pen-test ingest), because a non-goal that
    only says no reads as a gap.
    The roadmap's remaining charter-breaking items are **referenced, not ruled on** —
    promoting a recommendation to a decision nobody made is how a scope document stops
    being worth reading.
  - **D7 · the Guardrail sibling dependency — DECOUPLED.** Measured rather than recalled:
    11 commits, 2,524 LOC, no Dockerfile, no console entry point, no release workflow.
    MonitorCloud contains **zero** references to it, and `aws_airules.py` imports only
    `aws_cdr` and `aws_deepplane`. If ever integrated it is an *optional* detection source
    behind the connector plane, never a prerequisite.
  - **D3 · CBOM — BUILT.** Recorded first as deferred, then overruled: build it. The
    reversal covers **cryptography only**; AIBOM/HBOM/QBOM stay skipped.
  - **D1 and D6** are recorded as already taken (slices 1.2 and 1.5) so the file is the
    complete register rather than a list of leftovers.
- **`tests/test_decisions.py`** (10 tests) enforces the answers that have code
  consequences. D4's check is an **AST walk**, not a grep: `aws_aiguard` holds
  `"bedrock:invokemodel"` as a string because it analyses *policy text*, and `aws_airules`
  matches `InvokeModel` as a *CloudTrail event name* — a substring check would flag both
  and force someone to weaken the guard to get a green suite. Both the D4 and D7 guards
  were verified by planting a violation and confirming they fail.

- **Phase 2 · slice 2.3 — gateway authorization posture**, graded rather than counted.
  - **`AGC-05`** (CRITICAL · AC-3) — a gateway that **admits callers it never authorizes
    AND calls its targets with the gateway's own credentials.** Both halves are required,
    and this is the point of the slice: a boolean `authorizerType == "NONE"` check would
    be wrong in the direction that gets a scanner distrusted. AWS documents *both*
    permissive inbound modes as deliberate architectures — `AUTHENTICATE_ONLY` exists so a
    caller's token is verified and forwarded for the target to validate, `NONE` exists so
    an existing system keeps owning the decision. Paired with an outbound type that
    carries the caller's identity (`CALLER_IAM_CREDENTIALS`, `JWT_PASSTHROUGH`,
    on-behalf-of token exchange), the target still authorizes and the design is sound.
    The finding is the combination where it does not, and the developer guide states the
    consequence verbatim: *"The gateway execution role is shared across all targets
    configured with GATEWAY_IAM_ROLE. Its permissions are the upper bound for what any
    authorized caller can exercise through the gateway."* With inbound `NONE`, "any
    caller" includes unauthenticated ones.
    - Four verdicts: `ENFORCED` (gateway authorizes) · `DELEGATED` (caller's identity
      flows onward) · `COMPENSATED` (a policy engine or interceptor sits in front — WARN,
      confirm it covers every target) · `OPEN` (FAIL).
    - `AUTHENTICATE_ONLY` and `NONE` both grade `OPEN` against gateway credentials, and
      the message still distinguishes them: "any authenticated caller" vs
      "unauthenticated callers".
  - **`AGC-06`** (MEDIUM · SC-7) — `exceptionLevel: DEBUG`. Per the reference, *"granular
    exception messages are returned to help a user debug the gateway"* — which on a
    gateway whose callers are not all trusted describes the targets behind it to whoever
    provokes an error.
  - **An unreadable target list is `UNKNOWN`, not `OPEN`.** Reporting a CRITICAL on the
    strength of a refused `ListGatewayTargets` is the phantom-*finding* mirror of a
    phantom pass; empty-because-none and empty-because-refused are kept distinct.
  - Gateway execution roles are stashed into `_aispm_resources`, so `AISPM-01/02` grade
    the very role `AGC-05` names as the upper bound of a caller's reach.
  - Two new IAM actions (`GetGateway`, `ListGatewayTargets`) in both onboarding paths;
    the ledger's reported gap grows 13 → 15.

- **Phase 2 · slice 2.2 — the AgentCore estate** (`aws_agentcore.py`, new `AGENTCORE`
  section). Amazon Bedrock **AgentCore** is a different service from Bedrock Agents, with
  its own control plane (`bedrock-agentcore-control`) and its own IAM prefix
  (`bedrock-agentcore`). An account can run an entire agent estate there — runtimes,
  gateways, memory stores, browsers, code interpreters, workload identities, stored
  third-party credentials — and none of it appears in a Bedrock Agents inventory.
  - **`AGC-01`** (HIGH · CM-6) — the microVM metadata service does not require **MMDSv2**.
    This is EC2's IMDSv1 problem moved inside an agent, and worse there for one reason:
    exploiting IMDSv1 requires making the workload issue an attacker-chosen HTTP request,
    and *making a workload issue an attacker-chosen request is what prompt injection does
    as its normal mode of operation*. One induced GET returns the execution role's
    credentials. Matches `EC2-04`'s severity and control, because it is the same failure.
  - **`AGC-02`** (HIGH · SC-28) — secret-shaped environment variables on a runtime (up to
    50 vars × 5000 chars). Reports **names only, never values**, reusing
    `aws_secrets.env_secret_findings`. Worse than the Lambda equivalent because an agent
    is a machine designed to be talked into revealing what it can see.
  - **`AGC-03`** (MEDIUM · IA-5) — the estate's **external credential surface**. OAuth2
    and API-key providers hold credentials for systems outside AWS, where no IAM policy
    bounds them, no CloudTrail records their use and no KMS key protects what they open.
  - **`AGC-04`** (MEDIUM · CM-7) — the **code-execution surface**: browsers fetch
    arbitrary URLs, code interpreters run arbitrary code, both as the agent's identity.
  - **Runtimes are stashed into `_aispm_resources`** rather than given a parallel
    pipeline, so `AISPM-01/02/03`, the attack-path graph fusion and the guardrail
    coverage feed all apply to AgentCore for free — one implementation of "what can this
    agent's role do" instead of two that drift.
  - **Nine new IAM actions**, all `List`/`Get` config reads, added to both onboarding
    paths. SecurityAudit predates AgentCore entirely and grants none of them. The gap the
    ledger reports grows 4 → 13.
  - Renames the `BEDROCK_AGENTS` section label, which read **"AWS BEDROCK AGENT CORE"**
    while auditing the older `bedrock-agent` API — with a real AgentCore section present,
    two sections would have claimed the same name.
  - Two things checked rather than assumed, both of which changed the code: the published
    API reference is **ahead of the botocore we pin** (it documents Harnesses,
    PaymentConnectors, PolicyEngines and Registries, none of which exist in 1.40.51), so
    the operation set is taken from the pinned service model's own paginator file; and the
    `List` **result keys are not uniform** (`items` for gateways, `browserSummaries` for
    browsers, `memories` for memory), where one wrong guess yields a silently empty
    inventory that reads exactly like a clean account.
  - `network_posture()` deliberately exposes **no** `exposed`/`public`/`ingress` field and
    a test enforces that. The reference gives `networkMode` as `PUBLIC | VPC` and says
    nothing about inbound reachability; who may invoke a runtime is
    `authorizerConfiguration`'s question. This is the AIPATH-01 lesson applied before the
    mistake instead of after it.

### Added
- **Phase 1 · slice 1.5 — a local read-only MCP server** (`cnapp_mcp.py`), closing
  **decision D6**. An analyst can ask a scan questions in natural language instead of
  reading JSON. The server cannot scan, cannot change anything, and never talks to AWS —
  it reads a finished report.
  - **D6 was ruled "ship it enforced".** The server is inside the MonitorCloud boundary; an
    MCP client never is, and there is no version of this product where we control it.
    The roadmap proposed a warning inside the tool descriptions, but those are read by
    the *model*, not by the engineer editing a config file — a disclaimer, not a
    boundary. So the boundary is enforced instead:
    - **Fail-closed start.** Without `OVERWATCH_MCP_ACK_CLIENT_EGRESS=1` the server
      refuses to run and explains why on stderr, exiting `2`. This makes nobody safer by
      itself; it makes the egress a decision somebody made rather than a default nobody
      noticed.
    - **Identifiers redacted by default.** ARNs, 12-digit account IDs and IPv4 addresses
      become stable pseudonyms (`arn:aws:s3:::s3-7f3a2b`). The analysis travels — *"a
      public bucket reaches a crown datastore"* — and the identity does not. Serving real
      identifiers needs a second explicit flag, following the "hashed by default" line
      already drawn for D2. Pseudonyms are stable *within* a process so an analyst can
      correlate across answers, and different *across* processes so two transcripts
      cannot be joined on them.
    - **Every tool call audited** to a JSONL log — tool, arguments, whether identifiers
      were served, byte count and a SHA-256 of the payload. A digest rather than a second
      copy of the findings. We cannot audit what the client did with a response; we can
      say exactly what left the server, and that is the half we can honour.
  - **Section G of `tests/test_zero_telemetry.py`** pins what is ours to pin: the gate is
    fail-closed, the module imports neither the scanner nor boto3, redaction is the
    default *construction*, and nothing calls `print()` (the MCP spec requires that
    stdout carry protocol messages only). The section header states plainly what it
    **cannot** prove — that the client kept the data inside the boundary — because
    Sections A–F prove MonitorCloud sends nothing, and a local stdio server passes every one
    of them trivially while being the largest egress decision in the product.
  - Stdlib only, no MCP SDK: the transport is newline-delimited JSON-RPC 2.0, and a
    dependency whose transitive imports could reach a network would undercut the very
    guarantee Section G exists to make testable.
  - Tools: `overwatch_scan_summary`, `overwatch_coverage`, `overwatch_findings`,
    `overwatch_attack_paths`, `overwatch_check_reference`. `overwatch_coverage` is
    deliberately prominent and named in the server's `initialize` instructions, because
    a model asked "am I secure?" over a partial scan will otherwise answer from what it
    was handed — **an unevaluated control is not a passing control.**
  - `docs/MCP.md`, including the local-model configuration that is the only one where
    output stays inside the operator's boundary, and an explicit note that this is a
    *convenience* delta rather than a new capability: a scan already writes every finding
    and ARN to a JSON report that any client could be pointed at today.

- **Phase 2 · slice 2.1 — guardrail GRADING, and enforcement read from IAM text**
  (`aws_aiguard.py`). Every CNAPP, this one included, has checked a guardrail as a
  boolean: `BDR-02` PASSes any guardrail that exists. That boolean is satisfied by
  configurations which block nothing at all.
  - **`AIGRD-01`** (HIGH · CM-6) — no `PROMPT_ATTACK` filter, or one that does not block
    on input, or one below `MEDIUM` strength. Bedrock's six content-filter categories
    grade what a model *says*; only `PROMPT_ATTACK` addresses what a user makes it *do*.
    A guardrail can be a thorough content-safety filter and leave a tool-using agent
    entirely open to instruction hijacking.
  - **`AIGRD-02`** (HIGH · CM-6) — filters set to detect without blocking. The Bedrock
    reference defines action `NONE` exactly: *"Take no action but return detection
    information in the trace response."* Such a guardrail produces telemetry, lets the
    content through, and passes every presence check in the market.
  - **`AIGRD-03`** (HIGH · AC-3) — **the guardrail is available but not mandatory.**
    Attaching one to an agent does not stop a caller invoking the model without it; only
    the `bedrock:GuardrailIdentifier` condition key does, and only with BOTH halves AWS
    documents. The Allow half declines to grant when unmet; the *explicit Deny* is what
    closes the door — it holds *"no matter what other permissions the user might have."*
    A policy carrying the Allow and not the Deny reads like enforcement to a human
    reviewing it and is not. **Costs no new permission** — decided from identity-policy
    statements the scanner already collects.
  - **`AIGRD-04`** (MEDIUM · CM-5) — guardrail exists only as `DRAFT`: edits reach live
    traffic with no published artifact to diff, and a condition key cannot pin what has
    no version number.
  - Also surfaced as a **WARN, not a FAIL**: a role that enforces a guardrail *and* holds
    `InvokeAgent` / `InvokeInlineAgent` / `RetrieveAndGenerate`. AWS documents that those
    make internal `InvokeModel` calls which do not all carry a guardrail, so the Deny
    rejects them. It is the reason teams switch enforcement back off, and a FAIL here
    would push an operator to do exactly that.
  - **A fourth managed-policy gap, found the same way as the first three:**
    `bedrock:GetGuardrail` is not in SecurityAudit v92 — the same List-without-Get shape
    (`ListGuardrails` granted, `GetGuardrail` not) that slice 1.2 found three times.
    `ListGuardrails` returns `GuardrailSummary` only and carries no filter configuration,
    so strength cannot be read without it. Added to both the CloudFormation and Terraform
    onboarding paths; one `Get` buys three checks.
  - Two claims **deliberately not made**, recorded in the module docstring: that a bare
    guardrail ID in a Condition never matches (every AWS example uses the full ARN, but
    the reference does not state what the condition key resolves to at evaluation time —
    flagging it would be an inference about IAM internals dressed as a reading of the
    policy); and that enforcement is absolute (the same page documents that guardrail
    input tags can bypass the guardrail on the prompt, though it always applies on the
    response).

### Fixed
- A runtime `AccessDenied` on `bedrock:GetGuardrail` recorded only `AIGRD-01` as
  unevaluated, leaving `AIGRD-02` and `AIGRD-04` — blocked by the very same read —
  looking clean. That is a phantom pass produced inside the coverage manifest whose
  purpose is preventing them. The set is now derived from the permission ledger
  (`_checks_gated_by`), so a fifth check needing the same read is covered the day it is
  added rather than silently reporting itself as evaluated. The preflight path was
  already correct, having derived it from the ledger all along.

### Changed
- **`AIPATH-01` no longer claims an attack path it never observed.** Slice 0.3 established
  — with the SageMaker API reference quoted verbatim — that every input to
  `ai_network_exposed` is an **egress or isolation** signal, and made `_emit_ai_topology`
  refuse to emit the inbound `internet -[EXPOSED_TO]->` edge that would have made the
  finding enumerate as a real path. That refusal held. The finding's own **prose** did not:
  it went on opening `FUSED AI ATTACK PATH: network-exposed …`, and its detail page
  described "an attacker who reaches the model host". The graph and the sentence describing
  it disagreed for two slices, and only the graph was under test.
  - The message now leads with the two legs that **are** true — unrestricted egress, and a
    role that can escalate privilege or read crown data — and states the premise joining
    them instead of hiding it: *"No inbound route is asserted … IF the resource is
    compromised (prompt injection arrives in content, not over the network)…"*. The pair is
    still worth reporting, because the likeliest compromise of an AI resource needs no
    network route at all.
  - **Epistemic class `INFERRED` → `CONDITIONAL`.** Both legs are genuinely inferred; what
    joins them is a premise, not a derivation. `_CONDITIONAL_IDS` was built in slice 0.4 and
    left empty for Phase 3's toxic flow — its first member turned out to already exist and
    to have been shipping mislabelled, because **adding a category does not reclassify what
    came before it**.
  - **Severity `CRITICAL` → `HIGH`.** `CRITICAL` here means every link was observed
    (`ATTACK-01/02`) or the primitive needs no assumption (`IAMPE-01/03/04`). Nothing pinned
    the old value and sample data carries `AIPATH-01` only in the slice-1.1 permission
    ledger, never as a scored finding, so no fixture or demo output changed.
  - Remediation and detail steps no longer tell operators to re-scan and watch an
    `internet -> AI -> role -> crown` path disappear — it never appeared.
  - The "fused attack path" vocabulary is retired from the severity table, both AI-SPM
    docstrings and the test names, because that phrase *is* the claim in compressed form:
    left in place, the next reader finds a docstring describing a fused attack path beside a
    body that declines to build one, and concludes the body is the bug.

### Added
- `tests/test_aipath_conditional.py` (14 tests) pins **agreement between the finding and the
  graph**, which is the invariant that was missing: whenever `AIPATH-01` fires, the graph must
  carry no inbound edge to the node it names **and** the message must not tell the reader
  otherwise. Testing only the structure is what allowed the prose to drift. The absence
  assertion carries its own positive control (the `HAS_ROLE` edge must be found by the same
  query), so it cannot pass because the graph is empty or the key was misspelled.

## [2.35.0] — 2026

**Coverage-close Batch 1 — "surface over existing engines"** (from the Wiz use-case gap
analysis). Ten use-case gaps closed by exposing signals MonitorCloud's engines already produce
— no new scanning capability, no charter change. Everything stays agentless, read-only, and
zero-telemetry.

### Added
- **Cost / hygiene findings** (4 new checks, all `WARN`/`LOW` → **zero posture-score impact**;
  the score counts FAIL only): **EBS-05** orphaned (unattached) volumes, **EC2-09** unassociated
  Elastic IPs, **ELB-08** load balancers with no healthy backends, **RDS-13** idle databases
  (zero `DatabaseConnections` over a window, via read-only CloudWatch `GetMetricStatistics`).
  All read-only + **fail-open**, tagged NIST **CM-8** (already in the frozen 38-control universe,
  so it stays at 38).
- **Risk Dashboards** — six named, deep-linkable console screens rolling up the *existing*
  finding catalog by domain: **External Exposure · Data Security · Containers · AI Security ·
  Secrets · Excessive Access**. One shared `CategoryDashboard` over `/findings`—no new backend.
- **MTTR tile + issue burn-down chart** — the drift card now renders median-time-to-remediate
  and SLA breaches (from the already-live `GET /accounts/{id}/mttr`) plus an open-issue-backlog
  burn-down over recent scans (from the stored `total_open` history).
- **Report exports** — three new Reports sections: **Network exposure** (from the `EXPOSED_TO`
  graph edges), **Cross-account network** (trust-boundary-crossing findings), and a one-click
  **Executive HTML** report (assembled in-console, open → print-to-PDF; nothing leaves the
  boundary, no PDF dependency). Host-config report stays a documented, blocked placeholder
  pending the deferred EBS filesystem parse.
- **Projects (LBI / MBI / HBI business-impact grouping)** — read-only, **config-driven**
  (`CNAPP_PROJECTS` env/JSON; no DB table, no schema change) resource groupings with a
  per-project severity roll-up over the current finding catalog (glob + account match). Tier is
  **display-only** — it never feeds the posture or attack-path score (`aws_correlate` stays
  byte-frozen). New `GET /projects` + `/projects/{id}` (viewer-gated) and a `/projects` console.

### Notes
- Adversarial-verified (read-only fan-out): 8 candidates → **7 confirmed defects fixed +
  regression-tested** before release — EC2-09 now fails open (a denied read no longer flips
  CM-8), the dashboard/report/Projects client-side matchers were corrected to mirror the backend
  exactly (sample == live: code-point ordering, fnmatch character classes, all-accounts sweep),
  the Executive HTML no longer renders a `StatusCount` as prose and counts severity from findings
  (correct under org scope), and all finding text is HTML-escaped.

## [2.34.0] — 2026

**Phase-1 "turnkey the wedge + productize the graph"** — four builds that make MonitorCloud's
sovereign wedge complete and its existing engine legible: a signed offline vuln-feed bundle,
an interactive blast-radius query, the grounded copilot wired into the console, and the
read-only-by-default posture for the (in-progress) agentless EBS side-scan.

### Added
- **Offline vuln-feed bundle** (`overwatch-vulndb`) — the runtime ships a best-in-class
  matching engine but BYO catalog; this turns that into a turnkey, *signed* air-gap artifact.
  `scripts/overwatch_vulndb.py` (pure-stdlib) merges staged OSV + EPSS + KEV into the exact
  `{records, epss, kev, exploits}` JSON the `--vuln-db` loader already parses (records kept
  byte-exact; ecosystems scoped to the engine-matched set), and signs it with a **vendored
  pure-stdlib Ed25519** (`aws_ed25519.py`, RFC 8032, no new runtime dependency — keeps
  `requirements-core` boto3-only). `scripts/build_vulndb_bundle.sh` does the internet fetch in
  **bash** (curl — outside the Python zero-telemetry tripwire), exactly like
  `build_offline_bundle.sh`. New `--vuln-db-pubkey` opt-in: when set, the feed **must** carry a
  valid `<feed>.sig` — an unsigned, tampered, or unresolvable-key feed is **rejected
  fail-closed** (CWPP-04 WARN); unsigned feeds still load when no key is configured.
- **Blast-radius / reverse-reachability** — `SecurityGraph.reverse_reachable()` (an on-demand
  reverse walk; the stored graph + Neptune serialization stay byte-identical) + a read-only
  `GET /accounts/{id}/graph/blast-radius` route (viewer-gated, tenant-scoped) + an interactive
  `@xyflow` panel launched from any attack-path node: "what can this node reach (crown-jewels /
  admin) and what can reach it," over the frozen `aws_correlate.E_PATH` edge universe. The
  client computes it identically to the hub in sample mode (code-point-exact ordering parity).
- **"Ask MonitorCloud" copilot in the console** — the grounded, abstain-guarded RAG copilot was
  API-wired but had no UI; now a slide-over chat panel renders its answers + citations + a
  "grounded · retrieval-only" chip. The LLM stays a backend-only seam — the browser never
  calls a model host, so the air-gap holds.
- **Two-key EBS side-scan IAM split** — a new read-only `CnappSideScanReadOnly` grant
  (`enable_sidescan_read`, in the Terraform module + the CFN twin, parity-tested) so the
  **default** pre-existing-snapshot side-scan mode needs *zero* write IAM on the scanned
  account; point-in-time create-snapshot stays a separate opt-in write grant.
- **Agentless EBS filesystem partition plane** (`aws_sidescan_fs.py`) — a dependency-free
  GPT/MBR partition-table reader + Linux root-filesystem selection over the reassembled
  `SparseImageIO`, filling the pre-committed `DissectExtractor` seam. It fails **safe** on an
  encrypted (LUKS), LVM, or unreadable volume (honest note / `SideScanUnavailable` →
  CWPP-04 INFO) — never a false-clean inventory.

### Notes
- The userspace ext4/xfs *byte-parse* (via a pinned `dissect.target`) is a tracked **Linux-CI
  follow-on**: it needs golden filesystem images (`mkfs`) that can't be produced on the
  Windows dev host, so — matching the repo's existing `parse_windows_software_hive` /
  `parse_rpmdb_bdb` deferral discipline — `DissectExtractor` stays inert (INFO) until the
  parse is validated against a golden image on a Linux runner, at which point the flagship
  EC2 VM scan flips live.

## [2.33.0] — 2026

**Multi-tenancy hardening: workspace-scoped connectors** (closes the last MSSP isolation
gap). The connector framework was global — in a multi-tenant hub, tenant A could see,
manage, and receive tenant B's connectors. Now each connector binds to exactly one
workspace and every path is tenant-isolated. Single-tenant / no-`WorkspaceStore`
deployments stay **byte-identical** (filters engage only when a `WorkspaceStore` is wired).

### Added
- `connector_workspace` binding table (`SCHEMA_VERSION 8→9`, sqlite + Postgres twins) — a
  structural mirror of `workspace_accounts` (a *binding table*, not a column add, because
  the migration mechanism is additive-`CREATE TABLE IF NOT EXISTS` only — the repo has zero
  `ALTER TABLE`). Every pre-existing connector is backfilled to `ws-default` on open.
- `connector_gate` (mirrors `account_gate`) on every `{connector_id}` route — a cross-tenant
  or unknown connector returns **404** (existence-hiding, never 403). `POST /connectors`
  binds the new connector to the caller's workspace in the same transaction; the id-less
  reads (`GET /connectors`, `/notifications`, `/digests`) are filtered to the caller's
  workspace. Superadmins retain a cross-tenant read view (no extra schema).
- Delivery-path scoping: a scan of an account resolves *its* workspace, and `run_rules` /
  `run_digest` load ONLY that workspace's connectors/rules/ledger — so a cross-tenant
  delivery is structurally impossible (a foreign connector is absent from the match dict).

### Fixed
- A `rule_id` cross-read: a foreign rule id under your own connector previously returned the
  *other* tenant's rule body at HTTP 200 — now 404 (the rule must belong to the connector).
- **CDR needed no change** — detections are account-scoped and `/org/incidents` already fans
  out over workspace-filtered accounts; a regression test locks it.
- Read-only adversarial verification (10 agents) confirmed **5 defects → all fixed +
  regression-tested**: (HIGH) `preview_rules` (the rule dry-run) loaded connectors/rules
  globally, leaking another tenant's connector ids/names + rule ids — now scoped like
  `run_rules`; (MED) `delete_workspace` ignored bound connectors → an opaque 500 and an
  undeletable workspace — now a clean guard; (MED) the global-unique `connectors.name`
  collision surfaced as a 500 and a weak existence oracle — now a clean 400 that never
  discloses which tenant holds the name (per-workspace name uniqueness is a documented
  follow-up needing an index-drop migration). Full suite **1823 passing**.

## [2.32.0] — 2026

**Hub hardening: a psycopg3 connection pool for the Postgres backend** (the last deferred
scale item). Until now `PostgresBackend` held one connection and serialized *all* hub DB
work on a single process-wide lock — under the FastAPI threadpool, every request queued
behind every other. No behavior change; the sqlite path is byte-identical.

### Changed
- `cnapp_backend.Backend` gains a thread-local connection seam (`_conn()`): on the pooled
  path each operation borrows a connection from a `psycopg_pool.ConnectionPool` (real
  concurrency, no global lock), while a `transaction()` checks out ONE connection for its
  whole duration so nested ops reuse it and different threads run in parallel. The sqlite /
  injected-connection path is unchanged (single connection under the reentrant lock).
- `PostgresBackend.connect()` builds the pool (`min=2`/`max=10`, env-overridable via
  `CNAPP_DB_POOL_MIN`/`CNAPP_DB_POOL_MAX`) and **fails loud** at startup if Postgres is
  unreachable — never a silent sqlite fallback. The pool's `configure` callback forces
  `autocommit=True` on every connection (psycopg_pool defaults to `False`), preserving the
  no-idle-in-transaction guarantee the single-connection design had.
- `record_health`'s cross-connection read-modify-write (the `consecutive_failures` backoff)
  is now wrapped in `Backend.serialized()` — a pooled `transaction()` gives per-row
  atomicity but not mutual exclusion, so two concurrent validations on two pooled
  connections would otherwise lose an increment. On sqlite it is a reentrant no-op.
- `psycopg-pool==3.3.1` was already pinned; no new dependency. Full suite **1812 passing**.

## [2.31.0] — 2026

**Phase-4 Slice-5: agentless ECR registry enumeration + opt-in layer-pull.** Closes the
supply-chain loop — MonitorCloud now discovers and scans the registry itself, not only SBOMs a
CI pipeline pushes. Two tiers; `aws_correlate.py` byte-frozen; `SCHEMA_VERSION` stays 8; the
no-flag default path is unchanged except for the intended Tier-A coverage widening.

### Added — Tier A: enumeration + native scan findings (no new IAM grant)
- CNT-02 now enriches the newest-N **tagged** images per repo (was: the newest image only),
  reading Amazon's own scan findings (basic `findings[]` / enhanced `enhancedFindings[]`).
  Untagged images (usually orphaned build artifacts) are skipped. Bounded per repo
  (`--ecr-scan-max-images`, default 20) AND by a per-scan aggregate budget (400) so a large
  estate can't multiply `DescribeImageScanFindings` into a throttle/wall-time blow-up.
- Registry scan-mode detection (`get_registry_scanning_configuration`) records BASIC vs
  ENHANCED (surfaced in the console; hints where Tier B adds the most value).

### Added — Tier B: opt-in layer-pull → own SBOM (Inspector-independent)
- Two-key gate (both required): the `--side-scan-images` flag **and** the opt-in
  `CnappImageLayerPull` IAM grant. Pulls image layers, reconstructs the rootfs, and runs
  MonitorCloud's own SBOM→OSV/EPSS/KEV pipeline — coverage even when a registry uses basic
  scanning or none. New pure `aws_registry_sbom.py` (`select_registry_images` /
  `scan_registry_image` / `_package_to_component` / `registry_sbom_doc_id` / `to_cyclonedx`).
- New checks **CWPP-05** (HIGH) / **CWPP-06** (CRITICAL, KEV) for registry-image CVEs
  (CRITICAL/HIGH-or-KEV only, matching the Tier-A law), plus full risk/impact/remediation
  write-ups. Native (`ecr-native-scan`) and own-SBOM (`ecr-sidescan`) CVEs MERGE-converge on
  the same `ECRImage` node, split only by a `scan_source` property.
- Pulled SBOMs persist as durable Slice-4 snapshots (via `ingest_document`), so **diff /
  license policy / VEX apply for free**. A registry-only image (no inbound `RUNS_IMAGE`)
  carries `HAS_VULN` but never enters `E_PATH` — it ranks shift-left, never a false CRITICAL.

### Added — egress seam, IAM, API, console
- `aws_layer_fetch.py` — the shipped default `http_get`: the SOLE new network primitive,
  HTTPS + `*.amazonaws.com`-only (re-validated on every redirect), byte-capped, and
  fail-closed on a short read. Registered in `test_zero_telemetry.py` + NETWORK.md.
- `CnappImageLayerPull` opt-in grant in the CFN role + the count-gated Terraform module
  (`enable_image_layer_pull`, default false), repo-scoped + tag-gated on `cnapp:imagescan`;
  the always-on role never grants a layer-pull action (parity-tested, incl. Resource/Condition).
- Read-only routes `GET /accounts/{id}/registry/{repos,images}`; a console **Registry** tab
  on Supply Chain (repos → images, deployed vs registry-only, scan-source chips, and a
  "not reachable" shift-left label on registry-only CVEs).

### Verified
- Read-only adversarial verification (14 agents) confirmed **20 defects → 18 fixed +
  regression-tested**: (HIGH) the layer-fetch followed redirects, bypassing the HTTPS/AWS-only
  SSRF guard → a redirect-revalidating opener; (HIGH) a truncated download returned partial
  bytes → Content-Length validated, fail-closed; (HIGH) a corrupt/dropped layer still returned
  a "complete" scan (false-clean) → `merge_layers` now reports dropped-layer/truncation stats
  and the registry scan fail-closes `partial-rootfs`; (HIGH) CNT-02 per-CVE findings were
  swept into per-repo posture; (MED) size-cap bypass on unknown `imageSizeInBytes`; (MED)
  CWPP-05/06 emitted for every severity; (MED) posture-only repos hidden / registry-wide
  CNT-06 shown as a fake repo; (MED) no aggregate Tier-A budget; (MED) parity never checked
  the tag/resource scope; (LOW) snapshot CVE-set accumulated across feed changes → replace-set;
  and more. Full Python suite **1811 passing**; frontend build + lint + vitest green.

## [2.30.0] — 2026

**Phase-4 Slice-4: supply-chain ingest — SBOM snapshot/diff · license policy · standalone
VEX · a CI/CD image-scan Action.** Turns the external-vuln ingest plane into a durable,
diffable software-supply-chain timeline. Zero new AWS grant, zero scanned-account contact
(works purely off uploaded SBOM/VEX docs + the account's stored graph); `aws_correlate.py`
is byte-frozen. *(Registry scan scheduling — the only piece needing a new IAM grant — is a
separate fast-follow Slice-5.)*

### Added — SBOM snapshots + diff
- Every inventory-lane ingest (CycloneDX / SPDX / Syft) now persists a **durable SBOM
  snapshot** — the full component set (a superset of the matched packages, keeping purl-less
  OS packages) plus that scan's immutable CVE set — keyed idempotently by content hash.
- **`aws_sbom_diff.py`** (pure) diffs two snapshots of the same subject: components
  added / removed / version-changed / license-changed, and the CVE delta (new / fixed) from
  an immutable set-diff. New viewer routes `GET /accounts/{id}/sbom/{subjects,snapshots,diff}`
  and `/components` (account-isolated; the diff auto-pairs the latest two of a subject).

### Added — license policy (`aws_license.py`, pure)
- Captures the raw license of every component (CycloneDX `licenses[]` + evidence; SPDX
  `licenseConcluded`/`Declared`), normalizes it to a canonical SPDX id + category
  (deprecated-id fold, `WITH`-exception strip, expression resolution — `OR` → most-permissive
  arm, `AND` → most-restrictive), and evaluates a **config-overridable policy** (default:
  deny network-copyleft/proprietary, review strong-copyleft/unknown). Verdicts are computed
  **on read**, so a policy change needs no re-ingest. `GET /accounts/{id}/license-findings`
  (LIC-DENY → CM-7, LIC-REVIEW → CM-8; in the frozen 38-control crosswalk universe).

### Added — standalone VEX (`aws_vex.py`, pure)
- Parses **OpenVEX** and **CSAF-VEX** documents into a durable, subcomponent-scoped ledger
  (`vex_statements`). Suppression is **bidirectional** — a `not_affected`/`fixed` statement
  suppresses an already-ingested (node, cve) row AND a statement that arrives *before* the
  scan suppresses the new row, so a false-positive never resurrects on SBOM re-ingest.
  Suppression rides the existing `ingested_vulns.suppressed` column + the empty-path
  invariant, so `aws_correlate.py` is untouched (sha256-pinned by `test_correlate_frozen.py`).
  `GET /accounts/{id}/vex`.

### Added — CI/CD image-scan Action + ingest-only RBAC tier
- **`.github/actions/overwatch-image-scan/`** — a shell-only GitHub composite action: scan an
  already-built image with Trivy → post its CycloneDX SBOM to the hub's ingest endpoint.
  Read-only + zero-telemetry (no Python under `.github/`; scans an existing image, calls no
  cloud API; posts once over HTTPS with no redirects; fails closed on an empty token).
- A below-admin **`ingest`** RBAC tier (viewer < ingest < admin): a CI token can POST to
  `/ingest` but **cannot** onboard/delete accounts or run scans — so a leaked CI token can't
  compromise the account.

### Added — schema + console
- `SCHEMA_VERSION 7 → 8` (additive): `sbom_snapshots`, `sbom_components`, `sbom_snapshot_cves`,
  `vex_statements` (+ Postgres BIGINT twins).
- A new **Supply Chain** console screen (`/supply-chain`): SBOM Diff, Components & License, and
  VEX tabs, over zero-AWS sample fixtures.

### Notes
- `aws_correlate.py` is byte-unchanged; the ingest match lane (`packages` → `match_vulns`) is
  byte-identical (license capture rides a separate `components` output).

## [2.29.0] — 2026

**Phase-4 Slice-3: an interactive product tour + shareable deep links.** A guided, self-driving
tour that replays canned scenarios over the REAL console — navigating, setting scope, spotlighting
live elements, and opening real panels — plus the refactor that makes it possible: the URL is now
the single source of truth for scope and every open panel, so views are shareable, bookmarkable,
and refresh-safe. Frontend-only; `aws_live_scanner.py` and the hub API are unchanged.

### Added — URL-as-source-of-truth (shareable deep links)
- **Scope in the URL** (`?scope=<account>`; absent ⇒ org) — a pasted link carries both the scope and
  any open panel. `state/scope.tsx` now derives scope from the URL and clears panel params on a scope
  switch (an open panel from another account is never resolved to nothing).
- **`lib/deeplink.ts`** — a shared `useDeepLinkPanel(param)` hook binds each screen's open panel to a
  URL search param (functional updater preserves sibling params; panels default to `replace` history),
  plus URL-safe id codecs: a collision-free `pathId` (readable `internet__customers-db__<hash>`, since
  the engine emits parallel routes to the same crown) and a lossless `vulnKey`, with resolvers that run
  against the **unfiltered** catalog so a deep link opens its target even when the current filters would
  hide it.
- Every panel is now deep-linkable: Attack Paths `?path`, Findings / Remediation `?detail`,
  Vulnerabilities `?vuln` and `?upload`, Cloud Accounts `?onboard`, Settings `?tab`+`?connector`,
  Compliance `?framework`+`?controls`, Identity `?principal`, Inventory `?view`.

### Added — the product tour (`lib/tour/` + `components/tour/`)
- A portalled overlay (above the slide-overs / modals) that drives navigation + scope + panels by
  **navigating to one URL per step**, then spotlights a real element via a `data-tour` anchor resolved
  with a `MutationObserver` (waits past `<Loader/>` gates) and a post-open re-measure window (defeats
  the slide-over transform race). Auto-advance is gated on a settle-once flag, so it never restarts on
  scroll re-measures.
- **Hybrid** replay: auto-advancing steps plus take-the-wheel interactive beats where the user clicks
  the spotlighted real control to continue (a four-pane mask leaves that control clickable).
- **Five canned scenarios** grounded in the sample data: trace a critical attack path (flagship),
  reachability beats CVSS, triage & route a finding, keyless onboarding, and one-scan-every-framework.
- Three entry points: a floating launcher + scenario gallery (with session resume), a "Take a tour"
  item in the top bar, and a dismissible first-run prompt (never auto-starts).
- Accessibility: `inert` app-root + focus into the coachmark on auto steps; focus to the live control
  on interactive steps; `aria-live` step announcements; full keyboard map (Esc / ← / → / Space, ignored
  while typing); `prefers-reduced-motion` disables auto-advance, animated scroll, and transitions.

### Added — test harness + guardrails
- **Vitest** (the frontend's first JS test harness) — `deeplink.test.ts` (id codecs vs the real
  fixtures, incl. pathId-collision + vulnKey regressions) and `scenarios/scenarios.test.ts`, a guardrail
  that fails the build if any scenario references a drifted fixture id (path / vuln / finding / control)
  or a `data-tour` anchor that doesn't exist in source. Plus a DEV-only structural validator.

### Fixed — from read-only adversarial review (8 confirmed defects)
- Collision-free `pathId` (was `entry__terminal`, which opened the wrong parallel path); lossless
  single-param `?vuln=<vulnKey>` (was a lossy `?cve`+`?node` that could open the wrong row); the
  deep-linked vuln row is now exempt from the facet filters (was a silent no-op when off-path); the
  Ingest modal is gated to account scope (`?upload=1` in org scope targeted account "org"); the
  Compliance failing-controls chevron stays collapsible under a deep link; the tour keyboard handler no
  longer hijacks Esc/←/→ while typing in an input; the first-run prompt is marked seen on Start; and
  `waitForAnchor` takes an `AbortSignal` so a step change tears its `MutationObserver` down.

### Notes
- The console is byte-behaviorally unchanged when the tour is idle: the overlay renders `null` and
  mounts no listeners, and every `data-tour` addition is an inert attribute.

## [2.28.0] — 2026

**Phase-4 Slice-2: air-gapped / zero-telemetry packaging + a Terraform onboarding module + an
AWS Marketplace listing.** Packages MonitorCloud for offline / air-gapped deployment and adds a
second onboarding path (Terraform) and a distribution path (Marketplace). No scanner-engine
change; `aws_live_scanner.py`'s logic is untouched.

### Added — zero-telemetry proof + air-gapped packaging
- **`NETWORK.md`** — the complete egress inventory. MonitorCloud makes ZERO telemetry / analytics /
  phone-home / update-check calls; every egress is either an AWS API (boto3) or an
  operator-configured, opt-in, injected seam pointed at the operator's own resources. Enforced by
  **`tests/test_zero_telemetry.py`** — a tripwire that fails the moment a telemetry SDK, a network
  primitive outside the two allowlisted files, a hardcoded foreign host, a shell-out, or a loosened
  SSRF/TLS guard is introduced (recursive AST scan of every shipped module).
- **Offline packaging** — pinned `requirements.txt` / `requirements-core.txt` / `requirements-dev.txt`;
  a multi-stage non-root **`Dockerfile`** that installs from a wheelhouse with `--no-index` (zero
  build-time internet); **`scripts/build_offline_bundle.sh`** (wheelhouse + prebuilt SPA + image →
  one transfer tarball); a new fail-closed ASGI launcher **`cnapp_server.py`**
  (`uvicorn cnapp_server:create_app_from_env --factory`); and **`docs/AIRGAP_RUNBOOK.md`** (AWS via
  VPC endpoints, vuln bundle from disk, no public egress).

### Added — Terraform onboarding module (`deploy/terraform/scanner-role/`)
- An IaC alternative to the CloudFormation Launch-Stack flow that produces a role **byte-equivalent
  in effect** to `deploy/cnapp-scanner-role.yaml` (the read-only `CnappScannerRole` under your
  per-tenant ExternalId; `SecurityAudit` + `ViewOnlyAccess`, never `ReadOnlyAccess`; the same inline
  extras; every write/data grant an opt-in toggle; the EKS KSPM access-entry). A structural parity
  test (`tests/test_terraform_parity.py`) asserts the TF and CFN stay in lock-step action-for-action.

### Added — AWS Marketplace listing (`deploy/marketplace/`)
- A self-hosted **container product** (the buyer runs the hub in their own account — air-gappable,
  zero-telemetry): listing metadata, a buyer deploy template, and pricing tied to the Slice-1 metering
  (**accounts under management**) — a metered `MeterUsage` SKU plus a contract SKU for air-gapped
  buyers with no metering egress. Optional opt-in emitter `cnapp_marketplace_metering.py`
  (boto3-injected, offline-tested).

### Verified
- Read-only adversarial verification fixed **9 confirmed defects** (all with regression tests) —
  most were holes in the new guard/parity tests themselves: a **critical** dependency conflict
  (`boto3==1.40.51` requires `botocore<1.41.0`, so the `botocore==1.43.51` pin broke the whole
  offline build — corrected to `1.40.51`); the zero-telemetry tripwire only scanned root-level
  modules and missed the `from urllib import request` form, `subprocess`/shell-out egress, and
  sub-package code (now recursive + AST-hardened); the Terraform parity test never compared the four
  opt-in blocks or the EKS access entry, and used loose substring matching (now exact-set); the TF
  provider floor was below the EKS access-entry resources (`>= 5.33.0`); and `meter_hourly`'s
  documented duplicate no-op wasn't actually handled.

## [2.27.0] — 2026

**Phase-4 Slice-1: multi-tenancy / workspaces + workspace-scoped RBAC + usage metering (the MSSP play).**
One hub now serves many tenant *workspaces*, each isolated and metered — without breaking the
single-tenant deployment or any of the ~1623 pre-tenancy tests. `aws_live_scanner.py` (the scanner
engine) is unchanged; this is entirely in the hosted control plane.

### Added — data model (`SCHEMA_VERSION 6→7`, additive, sqlite + Postgres twins)
- `workspaces` (tenant orgs), `workspace_members` (principal→role directory), `workspace_accounts`
  (account→workspace binding; `account_id` PK ⇒ exactly one workspace per account),
  `platform_admins` (MSSP operators), and an append-only `usage_events` metering ledger
  (exactly-once via `UNIQUE(workspace_id, metric, event_key)`). A `ws-default` workspace is seeded
  and **every pre-existing account backfilled into it** at `cnapp_backend.backend_for`, so a
  single-tenant hub and the whole test suite behave identically.

### Added — workspace-scoped RBAC (`cnapp_api.py`)
- A frozen `Principal` (subject + `{workspace_id: role}` memberships + a platform-superadmin flag)
  from an injected `current_principal` hook (IdP/JWT claims in production), with a back-compat shim
  that maps the legacy `current_role` string onto the default workspace. The target workspace comes
  from an `X-Workspace-Id` header (member/superadmin only), and `require(min_role)` evaluates the
  role IN that workspace. New `require_superadmin`, `account_gate` (role + tenant isolation → **404**
  existence-hiding on a cross-tenant account), and `ws_admin_gate`/`ws_member_gate`. Fail-closed
  preserved (unset hook / non-member ⇒ deny).

### Added — tenant isolation + control plane (`cnapp_service.py`, `cnapp_workspace.py`)
- Every account-scoped route enforces `account_in_scope`; `list_accounts`/`org_*`/`trigger_scan`/
  `schedule_due_scans` are workspace-scoped (single-tenant / no-store ⇒ global, byte-identical);
  onboarding binds the account into the caller's workspace in the same txn (a cross-tenant re-onboard
  ⇒ **409**); a superadmin with no workspace selected gets an **all-workspaces** combined view.
  `WorkspaceStore` CRUD + `POST/GET/PUT/DELETE /workspaces`, member management, and
  `/admin/platform-admins`.

### Added — usage metering (`cnapp_metering.py`, billable = accounts under management)
- Fail-open `MeteringStore` (a metering error can never break a scan/onboard/ingest) recording an
  `account.active` monthly gauge (one per account per billing period, emitted at scan-complete +
  re-derivable by an idempotent `reconcile`), plus `account.onboarded` / `scan.completed` for
  observability. Per-workspace `GET /workspaces/{ws}/usage` and a superadmin cross-workspace
  `GET /admin/usage` + `POST /admin/usage/reconcile`.

### Verified
- Read-only adversarial verification fixed **5 confirmed defects** (all with regression tests): two
  cross-tenant leaks on routes where the account isn't a path param — `GET /scans/{job_id}` (a scan
  job carries `account_id`) and `POST /connectors/rules/preview` (account in the body) now isolate to
  404; `POST /scans/schedule-tick` was a single-tenant admin driving the *global* scheduler → now
  scoped to the caller's workspace; and two control-plane 500s (duplicate workspace slug → 409;
  member-add to a missing workspace → 404).

### Deferred (documented, next companion slice)
- **Connector + CDR/ingest tenant-scoping.** Connectors remain global (one `UNIQUE(name)` namespace +
  shared outbound secrets); a fast follow-up will add `workspace_id` to connectors + notification
  isolation. Until then a workspace admin can see/rotate another workspace's connector config.

## [2.26.0] — 2026

**Slice 3: AI-SPM pillar + CDR-lite streaming detection ingest + cloud-forensics timeline.**
Three defense-in-depth capabilities, each built on the existing attack-path graph with
**`aws_correlate.py` byte-unchanged** (proven by a test): they reuse the prop-based `crown_nodes`,
the `HAS_ROLE` / `CAN_READ_DATA` / `THREAT_ON` edge kinds, and the ingest reachability stack —
never a new special-case. All new NIST tags stay inside the frozen 38-control universe
(`AC-6`/`AC-3`/`SC-7`/`SI-4`), and every new read stays inside the read-only-of-config contract.

### Added — AI-SPM pillar (`aws_aispm.py`, pure)
- Turns the scattered Bedrock/SageMaker config checks into a coherent posture on the *blast radius
  of the identity an AI resource runs as*: `role_privesc_capable` (execution role can escalate),
  `role_reaches_crown` (a graph query over the `CAN_READ_DATA` edges the DSPM/Macie passes emit),
  `ai_network_exposed`, `is_ai_crown`.
- `_collect_aispm` runs **last in the DATA section (post-clobber)** off resources stashed pre-clobber
  in the SageMaker/Bedrock-agent sections: emits `AISPM-01` (privesc-capable role, HIGH/AC-6),
  `AISPM-02` (role reaches crown data, HIGH/AC-3), `AISPM-03` (no network isolation, MEDIUM/SC-7),
  and the fused **`AIPATH-01`** (CRITICAL/AC-6+SC-28 — a network-exposed AI resource whose role can
  escalate or read crown data). Emits a `HAS_ROLE` anchor so the correlate engine treats a
  compromised model/agent as a real hop; marks data-bearing Studio domains as crown terminals.
  Fail-open `AISPM-00` INFO when principals can't be enumerated (never a phantom PASS). No new AWS
  calls (reuses cached IAM principals + already-fetched describe payloads).

### Added — CDR-lite streaming detection ingest (`aws_cdr.py`, pure)
- A hosted, fail-open plane that folds live detection events onto the account's stored
  `graph_full` as `THREAT_ON` annotations and ranks each by **actual attack-path reachability**.
  Three normalizers — `normalize_guardduty` (reuses `map_guardduty_finding`; binds AccessKey
  detections to the real IAM principal), `normalize_asff` (Security Hub; skips
  ARCHIVED/SUPPRESSED/RESOLVED/[SAMPLE]), `normalize_cloudtrail_anomaly` (root-usage /
  security-tooling-tamper / credential-creation / denied — lighting the reserved THREAT-02
  semantics). `compute_detection_verdicts` re-runs `enumerate_paths` reusing
  `aws_ingest._ingest_predicates`, so a detection ON an internet→crown/admin path or directly on a
  crown store escalates to an **incident** — a detection on an isolated node never does (honest;
  no phantom escalation), and it collapses honestly when there is no scan yet.
- `cnapp_service.ingest_detection` / `list_detections` / `list_incidents` / `org_incidents` /
  `refresh_detection_escalation`; synthetic `THREAT-ING`/`THREAT-ING-KEV` catalog entries so
  incidents route through the existing on-attack-path connector rules. `cnapp_api`:
  `POST /accounts/{id}/detections` (admin), `GET …/detections`, `GET …/incidents`,
  `POST …/detections/refresh`, `GET /org/incidents`. New `cdr_detections` store
  (`SCHEMA_VERSION 5→6`, additive, sqlite + Postgres twins; dedup by id, preserves `first_seen`;
  cross-account ARN → 400).

### Added — cloud-forensics timeline (`aws_forensics.py`, pure)
- `build_timeline` reconstructs who-did-what-when around a resource from read-only CloudTrail
  management events and correlates it with the graph / findings / live CDR detections, flagging
  per-event anomalies with the same signals the CDR plane uses. Injected `trail_reader` seam
  (default `default_trail_lookup`, the only socket touch — `cloudtrail:LookupEvents`, mgmt-events
  only). `cnapp_service.forensics_timeline` + `GET /accounts/{id}/forensics/timeline` (viewer).
  INFO-only: `FORENSIC-00` is a fail-open marker (seam absent/denied → name the prereq, never a
  phantom clean timeline) and stays out of every scanner metadata map.

### Verified
- Read-only adversarial-verification pass over the whole slice fixed **2 confirmed defects**
  (both with regression tests): a GuardDuty AccessKey detection could false-join to a non-principal
  IAM node (instance-profile/policy/group) and fabricate a phantom incident — now bound to genuine
  principals only; and `refresh_detection_escalation` dropped `node_key`, so an initially-unmapped
  GuardDuty detection could never be re-mapped once a later scan graphed its resource — `node_key`
  is now persisted and restored.

## [2.25.0] — 2026

**Slice 2: grounded-RAG security copilot (scoped v1).** A copilot that answers natural-language
questions using ONLY this account's own scan output — the `finding_catalog`, ranked attack
`paths`, and choke points (the "remediation" is the per-finding steps + choke-point hints). No
external knowledge, no hallucination.

### Added — `aws_copilot.py` (pure, boto3-free, offline-first)
- `build_corpus(findings, paths, chokes)` turns the scan into retrievable documents; a
  self-contained **BM25** retriever (no embeddings, no network, deterministic); `detect_intent`
  routes top-risks / attack-paths / choke-points / how-to-fix questions to structured answers,
  else falls back to retrieval.
- `answer(question, corpus, llm=None)` — the default is an **EXTRACTIVE** synthesizer that composes
  the reply purely from retrieved corpus fields, so it cannot state a fact that is not in the scan.
  It **ABSTAINS** (rather than inventing) when a question shares no term with the scan corpus, and
  every answer carries **citations** that are always corpus ids (check IDs / path ids / choke node
  ids). An optional **injected LLM seam** (`(system, question, context) -> str`) gets ONLY the
  retrieved corpus as context plus a system prompt forbidding outside knowledge; an LLM error falls
  back to the grounded extractive answer (never fails the query).

### Added — hosted wiring
- `cnapp_service.copilot_answer(account_id, question)` / `org_copilot_answer(question)` build the
  corpus from the latest scan(s) and answer; the LLM seam is the optional `copilot_llm` constructor
  arg (default `None` → offline extractive). `cnapp_api` routes `POST /accounts/{id}/copilot` and
  `POST /org/copilot` (viewer RBAC; `CopilotReq{question}` is length-validated). The default scanner
  role and the engine are unchanged; the React console can call these directly (chat UI is a
  frontend follow-up).

## [2.24.0] — 2026

**Slice 1: DSPM surfaces + AWS-resident secrets + least-privilege policy generation.** Three
data/identity-security sub-features built on the existing DSPM crown-jewel, CIEM, and secrets
engines. `aws_correlate.py` is unchanged except a single 1-line data edit (adding
`OpenSearchDomain` to `CROWN_DATASTORE_KINDS`); every crown node is picked up by the prop-based
`crown_nodes`, and all new graph emission is post-clobber in the DATA section.

### Added — DSPM datastore surfaces
- Crown-jewel data classification now spans **DocumentDB, Neptune, MemoryDB, FSx, Kinesis Data
  Streams, Timestream, and OpenSearch** in addition to S3/RDS/Redshift/DynamoDB/EFS. DocDB and
  Neptune are split out of `describe_db_clusters` by `Engine` (zero new API); the rest are
  fail-open collectors (denied describe → a DSPM-01 INFO naming the store, never a phantom PASS).
  Extends `aws_deepplane.DSPM_READ_ACTIONS` with the new kinds (precise `es`/`kinesis`/`timestream`
  read actions; empty sets for DocDB/MemoryDB/FSx where auth is out-of-band → node emitted, no
  `CAN_READ_DATA` edge).
- **DSPM-03** (MEDIUM, AC-3) — a crown datastore with a public/cross-account **resource policy**
  (OpenSearch `AccessPolicies`), reusing `classify_resource_policy_stmt`; fine-grained-access-control
  domains are downgraded to WARN/paths-to-verify. (DSPM-04 backup-coverage and DSPM-05 CMK-vs-managed
  deferred — cross-cutting / FP-prone.)

### Added — AWS-resident secrets (new `aws_secrets.py`, pure)
- SSM Parameter Store posture: **SECRET-01** (HIGH, SC-28) plaintext `String` parameter with a
  credential-shaped name; **SECRET-02** (LOW, SC-12(1)) SecureString on the AWS-managed key not a CMK.
  Metadata-only (`describe_parameters`) — never a value read (`ssm:GetParameter`/`GetSecretValue`
  deliberately not used).
- A crown **`Secret`** graph node (Secrets Manager secrets + SSM SecureStrings) + a `CAN_READ_DATA`
  reader edge for every role whose identity policy can read it (reuses `role_can_read_store` with the
  new `SECRET_READ_ACTIONS`), so **internet → workload → role → Secret** surfaces as an attack path
  via the existing flagship; **SECRET-05** (HIGH, AC-6) is the reader finding. Only materialized when
  ≥1 role can read it (no graph clutter). **SECRET-00** is the fail-open INFO. (SECRET-03 staleness /
  SECRET-04 config-reference scans deferred — the latter overlaps existing LMB-03/ECS-04/EC2-07.)

### Added — least-privilege policy generation (new `aws_leastpriv.py`, pure) + CIEM-02
- `rightsize_policy` / `recommendation`: given a principal's GRANTED actions (GAAD) and USED
  services/actions (IAM service-last-accessed), emit a right-sized IAM policy document that drops
  never-used services and narrows `svc:*` wildcards to the used action set where action-level usage
  is known. Deterministic, offline, and honest: empty usage or an incomplete SLAD job → not
  recommended (**never a deny-all**); the window is stated and it is never auto-applied.
- **CIEM-02** (WARN) wires it into `--ciem` for the principals CIEM-01 already flags (bounding the
  extra ACTION_LEVEL SLAD cost); the generated policy + delta ride the `least_privilege` report
  side-channel. **CIEM-00** is the fail-open INFO. CIEM-02 is deliberately kept OUT of `COMPLIANCE_MAP`
  (a WARN counts as failing its mapped control, which would flip AC-6 for every over-permissioned
  principal). Uses only already-held grants (ACTION_LEVEL SLAD = same permission as SERVICE_LEVEL);
  the Access Analyzer `StartPolicyGeneration` live path is deferred.

### Compliance / tests
- Every new NIST mapping uses an **in-universe** control (SC-28/SC-12(1)/AC-3/AC-6) with the full
  framework tuple copied verbatim from an existing entry — the frozen 38-control crosswalk universe
  is byte-unchanged. New tests: `test_dspm_surfaces`, `test_secrets`, `test_secrets_collector`,
  `test_leastpriv`, `test_leastpriv_wiring`, and additions to `test_phase7_dspm`.

## [2.23.0] — 2026

**VPC Flow-Log network graph + SG/NACL micro-segmentation (Phase-3 · agentless coverage).**
A two-layer network-segmentation slice: an always-on, config-only static analysis of security
groups, plus an opt-in observed-traffic overlay that reads VPC Flow Logs to make evidence-based
tightening recommendations. `aws_correlate.py` is unchanged — the SG and observed-flow overlays
stay OUT of the traversable attack-path edge set, preserving the 4-gate reachability low-FP
guarantee.

### Added — Layer A: static SG micro-segmentation (`SEG-01..06`, always-on, ZERO new grant)
- Pure detection in `aws_exposure.py` (`microseg_findings`) over the SG/ENI dicts `_check_exposure`
  already fetches — no new API, no new IAM. A **distinct lens** from the 4-gate `compute_exposure`
  oracle: it flags an over-permissive SG even when the host is not internet-reachable, and covers
  only the sensitive ports **VPC-01 does not**, so the two never double-FAIL the same rule.
  - **SEG-01** world-open sensitive/non-web port on an attached SG (web-allowlist: 80/443/8443 to
    0.0.0.0/0 is not a finding); **SEG-02** overly-wide world-open range (`≥100` ports or `-1`
    all-traffic); **SEG-03** redundant/shadowed ingress rule (conservative single-rule cover, no
    FP on partial overlap); **SEG-04** unused SG (no ENI, no rule reference — fail-open when ENIs
    can't be enumerated); **SEG-05** SG-chaining to a world-open SG (transitive internet path);
    **SEG-06** internet-exposed SG that also allows unrestricted egress (exfil path).
- Graph overlay: config-only `SecurityGroup` nodes + `IN_SG` / `WORLD_OPEN` / `SG_ALLOWS_FROM`
  edges tagged `basis='sg-static', verified=False` and kept OUT of `aws_correlate.E_PATH` (never
  traversed) so config-level openness is never mistaken for reachability-verified exposure. The
  `SecurityGroup` node kind routes to `aws_remediate`'s `sg_scope_ingress` fix.

### Added — Layer B: VPC Flow-Log observed-traffic overlay (`FLOW-00..03`, opt-in `--flow-logs`)
- New boto3-free module `aws_flowlog.py`: the flow-log readability gate, `LogFormat` parser +
  required-field check, server-side CloudWatch Logs Insights query builders (`parse @message` →
  `stats … by`, prefers `pkt-srcaddr` for the true origin behind NAT/EKS), the world-open-port
  join, and the three deciders. The single socket-touching function `default_flow_read`
  (`start_query` → poll `get_query_results` → flattened rows) is the **injected seam**
  (`self._flow_read`), mirroring the KSPM K8s seam; tests replace it with canned Insights rows.
  - **FLOW-01** evidence-based scope-down (a 0.0.0.0/0 rule whose accepts collapse to a few /24s
    → "scope to these prefixes"); **FLOW-02** allowed-but-unused world-open port on an active ENI
    (removal candidate, WARN only, window stated); **FLOW-03** top blocked-inbound reject/recon
    talkers; **FLOW-00** fail-open INFO naming the exact missing prereq (flow logs off /
    S3-or-Firehose destination / custom LogFormat missing fields / `logs:StartQuery` denied /
    query timeout / empty window) — never a phantom PASS.
- Graph overlay: `ObservedCidr` nodes + `OBSERVED_FLOW` edges, and **annotation** of the existing
  4-gate `internet -EXPOSED_TO-> eni` edges with `observed` / `observed_src_cidrs` /
  `observed_zero_flow_ports` — evidence markers on the verified edges, never a parallel/traversable
  path (also kept out of `E_PATH`). Emitted inline in `_check_exposure` (post-clobber; no stash/replay).
- **Access model:** reading flow-log CONTENT is a NEW, OPTIONAL, resource-scoped grant
  (`logs:StartQuery` + `logs:GetQueryResults`) absent from both `SecurityAudit` and `ViewOnlyAccess`
  — it crosses the read-only-of-CONFIG line by action class, so it is opt-in, default-OFF, and
  windowed/server-side-aggregated to bound the per-GB-scanned Insights cost. The default scanner
  role is unchanged; a commented `CnappFlowLogInsights` opt-in block is added to
  `deploy/cnapp-scanner-role.yaml`. The S3-delivered path (needs `s3:GetObject`) is deliberately
  not supported. New `--flow-logs` CLI flag.

### Compliance / metadata
- `SEG-01/02/05` land in all four maps (`CHECK_SEVERITY`, `COMPLIANCE_MAP`, `REMEDIATION_MAP`,
  `aws_finding_detail.FINDING_DETAIL`); `SEG-06` and `FLOW-01/02` carry compliance (WARN). Every
  new NIST mapping uses an **in-universe** control (SC-7 / CM-7 / SI-4) — the frozen 38-control
  crosswalk universe is untouched.

### Tests
- `tests/test_exposure.py` — SEG-01..06 FP/FN catalog (incl. the web-ALB-is-not-a-finding case,
  VPC-01 dedup, partial-overlap-not-redundant, fail-open) + scanner-wiring & graph-overlay tests.
- `tests/test_phase3_flowlog.py` — `aws_flowlog` pure core, `default_flow_read` (fake logs client,
  timeout→stop_query), and `_check_flowlog` FLOW-00..03 + graph-annotation + full fail-open matrix.

## [2.22.0] — 2026

**Agentless KSPM + KIEM — CIS-EKS + Kubernetes RBAC via the read-only Kubernetes API, folded
into the attack-path graph (Phase-3 · agentless coverage).** MonitorCloud now reads Kubernetes
posture without an in-cluster agent, and discovers cross-plane attack paths that bridge a
compromised pod into the AWS account.

### Added — `aws_kube.py` (pure, boto3-free, socket-free core)
- The **EKS Kubernetes-API bearer-token minter** (`k8s-aws-v1.` presigned STS
  `GetCallerIdentity`, cluster-bound via the signed `x-k8s-aws-id` header — pure SigV4, offline),
  the EKS **access-policy tier** classifier, the **RBAC effective-privilege evaluator** (anonymous
  bindings, wildcard/cluster-admin, escalate/bind/impersonate, secret-read), and the **IRSA /
  Pod-Security / PSA / NetworkPolicy** classifiers + the reachability decision. READ-ONLY:
  effective RBAC is computed here from listed objects, so the scanner never issues a
  `*SubjectAccessReview` / `TokenReview` (those are POST/create).

### Added — layered, fail-open collection (`aws_live_scanner.py`)
- **Layer A (always on, no grant, no reachability):** the AWS **EKS Access Entries** API →
  AWS-principal cluster-admin / over-priv (**KIEM-01/02/03**), **EKS Pod Identity** →
  ServiceAccount→IAM-role edges, and the `authenticationMode` posture (**EKS-08**). Uses only
  `eks:List*/Describe*` already covered by `SecurityAudit` — no CFN change.
- **Layer B (optional, injected read-only K8s-API seam):** `GET`/`LIST` on RBAC / ServiceAccounts /
  Pods / Pod-Security-Admission labels / NetworkPolicies → **KSPM-01..07** (CIS Amazon EKS
  K8s-side). Reachability-gated (private-only endpoint / no grant / `CONFIG_MAP`-only →
  **KSPM-00** INFO naming the prerequisite; never a crash or a phantom PASS).

### Added — cross-plane graph + the marquee path
- New node kinds `EKSCluster` / `KubeServiceAccount` / `KubePod` / **`KubeAdminCapability`**
  (`crown_jewel=True`, picked up prop-based by `crown_nodes`). Every K8s edge reuses an existing
  `E_PATH` kind (`HAS_ROLE` / `CAN_ASSUME` / `CAN_PRIVESC_TO`), so **`aws_correlate.py` is
  UNCHANGED** (the `RUNS_IMAGE` ex-gate is kind-agnostic — a pod inherits image CVEs with no
  `_EXPLOIT_KINDS` edit, exactly like Fargate). Clobber-safe `_kube_payloads` stash → `_emit_one_kube`
  / `_replay_kube_edges`, emitted inline in EXPOSURE for exposed pods and replayed in VULN#40.
- **KIEM-04** — IRSA / Pod-Identity cross-plane: a ServiceAccount whose assumed AWS role reaches
  AWS admin or crown data. `enumerate_paths` discovers the ranked path
  `internet → exposed pod (image CVE) → ServiceAccount → IRSA role → AWS admin / crown`; an EKS pod
  behind an internet-facing ALB (ip-target = the pod's VPC-CNI IP) is the internet entry hop.

### Read-only + onboarding
- `GET`/`LIST` only on both planes. The Layer-B K8s API needs one *optional, opt-in* onboarding
  step (an EKS read access entry / read-only ClusterRole) documented in
  `deploy/cnapp-scanner-role.yaml`; the scanner never creates it. `VERSION` → 2.22.0.

## [2.21.0] — 2026

**Fargate serverless-container workloads folded into the attack-path graph (Phase-3 · agentless coverage).**
An ECS-Fargate task's image CVEs now drive attack paths — closing the "KubeArmor's biggest AWS
gap" blind spot, agentlessly.

### Added — running Fargate workloads (`aws_live_scanner.py`)
- **`_check_fargate_tasks`** (called from `_check_ecs`, ECS#20): enumerate RUNNING Fargate tasks
  (`list_tasks(launchType=FARGATE, desiredStatus=RUNNING)` → `describe_tasks`, re-guarded for
  capacity-provider tasks), resolve each container image (reusing `parse_ecr_image_ref` /
  `ecr_image_node_ids`, `:tag`→digest via `describe_images`), the **task role** (`taskRoleArn`,
  not `executionRoleArn`), and the awsvpc **ENI / private IP**. The running task — not the
  task-definition — is the exposure + identity anchor a serverless-container attack path needs.
- New node kind **`ECSFargateTask`** with three edges the reachability engine already
  understands: `RUNS_IMAGE → ECRImage` (image CVEs), `HAS_ROLE → taskRoleArn` (→ the role's
  existing `CAN_PRIVESC_TO` / `CAN_READ_DATA` edges), and `LB -TARGETS→ task` /
  `eni -ATTACHED_TO→ task` (internet exposure). Resulting native path:
  `internet → LB → FargateTask → taskRole → admin`/`crown`, CVE-gated exactly like EC2.
- **Zero `aws_correlate.py` change** — the `runs_image_src` DFS ex-gate is kind-agnostic, so a
  Fargate task inherits image-CVE exploitability via `RUNS_IMAGE` for free (no `_EXPLOIT_KINDS`
  edit). Clobber-safe: a **separate** `_fargate_payloads` stash (ECS#20) replayed in
  `_replay_fargate_edges` (VULN#40) survives the IAMPRIVESC graph rebuild; the existing
  `ECSTaskDefinition` replay stays byte-identical.

### Added — exposure + attack paths
- The verified false-negative fixed: `ip_to_instance` only held ENIs with an `InstanceId`, so an
  ALB **IP target** pointing at a Fargate awsvpc ENI (no `InstanceId`) resolved to nothing. A
  parallel `(VpcId, ip)`-keyed `ip_to_fargate`, built region-locally from the already-fetched ENI
  list, now binds it — collision-safe (EC2 consulted first).
- **FARGATE-01** (LOW · inventory), **FARGATE-02** (HIGH · `assignPublicIp=ENABLED` direct
  internet exposure), plus **ATTACK-01 / ATTACK-02** reused for the Fargate path + flagship
  (`_correlate_flagship` gained a Fargate branch), and the reachable-service boost on the task's
  ECRImage nodes.

### Added — EKS-Fargate boundary
- **EKS-07** (INFO): enumerate EKS-Fargate profiles (`list_fargate_profiles` /
  `describe_fargate_profile`) — namespaces + pod-execution role — with an explicit documented
  boundary that running pod images / IPs / IRSA app-role bindings require the Kubernetes API and
  are deferred to the KSPM item (no inert graph node).

### Read-only on scanned targets
- All new calls are `describe`/`list` only, each in its own try/except → INFO/WARN no-op on a
  denied API. `VERSION` → 2.21.0.

## [2.20.0] — 2026

**MonitorCloud — external vulnerability ingest, ranked by reachability not CVSS (Phase-2 capstone).**
Upload any SCA scanner's output and MonitorCloud owns its CVEs against your AWS estate and ranks
them by *actual* attack-path exploitability.

### Added — `aws_ingest.py` (pure, offline, boto3-free)
- **Parsers** for **SARIF 2.1.0** (per-tool adapters — Trivy `ruleId==CVE`, Grype
  `{vulnID}-{artifactName}` suffix-strip, Snyk `SNYK-…` + regex CVE out of `fullDescription`;
  CodeQL SAST excluded), **CycloneDX 1.5/1.6** (`vulnerabilities[]` findings lane incl. VEX
  `analysis.state` + ratings-authority selection; components-only → inventory lane), and
  **SPDX 2.3 / Syft** SBOMs (inventory lane). `parse_purl` is the exact inverse of
  `aws_sidescan._purl` / `_lang_purl` / `_ECO` / `_pep503`, so an ingested package keys
  byte-identically against the same OSV feed a native side-scan uses.
- **Two lanes, one convergence** on `aws_sidescan.EnrichedMatch`: the *findings* lane enriches
  a doc-named CVE via `enrich_match` (native-parity severity/CVSS on a feed HIT, doc band on a
  MISS); the *inventory* lane runs purls through `match_vulns` (MonitorCloud's own matcher decides
  the CVEs). Either way KEV/EPSS/exploit come **only** from the shared vuln bundle — never
  inferred from the doc.
- **Own + dedup + VEX**: `resolve_owner` binds a doc to the graph node it belongs to (explicit
  ARN → image digest → repo:tag → synthetic *unmapped* fallback; cross-account ARN → 400);
  `build_cve_index`; `vex_suppressed` (suppress-but-track).
- **Reachability re-run**: ingested CVEs become `HAS_VULN` edges (`scan_source="ingest:<tool>"`)
  and `compute_reachability_verdicts` **re-runs** `aws_correlate.enumerate_paths` with the exact
  native `_check_correlate` predicates — a membership check on stored paths would miss the path a
  new KEV reveals. An ingested KEV-on-data-path earns the identical `hard_floor_kev_data=90`
  CRITICAL; an isolated/unreachable CVE collapses to an exploitability-only band. `diff_reachability`
  yields the newly-reachable delta for the drift digest.

### Added — `SecurityGraph.from_dict` (`aws_graph.py`)
- Loss-safe inverse of `to_dict` (reserved keys popped; MERGE-idempotent), so the hosted plane
  rebuilds a graph from stored `graph_full` before the re-run. `aws_graph_neptune.load_graph`
  now delegates to it.

### Added — persistence, service, API, console
- `aws_state` **v5**: `ingest_docs` + `ingested_vulns` twin DDL (sqlite + `aws_state_dialect`
  Postgres), `IF NOT EXISTS` migration (no ALTER), one owned row per `(account, node_id, cve)`
  with a `sources` set-union, verdict columns written separately so a re-upsert never clobbers a
  fresh reachability verdict.
- `PlatformService.ingest_document` / `list_vulns` / `get_vuln` / `refresh_vuln_reachability`
  / `org_vulns`; injected `vuln_bundle` (fail-open). Routes (RBAC): `POST /accounts/{id}/ingest`
  (admin), `GET /accounts/{id}/vulns`, `GET /accounts/{id}/vulns/{cve}`,
  `GET /accounts/{id}/ingest/docs`, `POST /accounts/{id}/vulns/refresh` (admin), `GET /org/vulns`.
- Reachable survivors surface as two check-level aggregates (`VULN-ING-KEV` / `VULN-ING`) routed
  through the existing `VULN-*` + on-attack-path connector rules; a newly-reachable KEV rides the
  drift-digest `newly_on_path` signal (`build_drift_digest` gained `extra_newly_on_path`; the
  worker refreshes reachability against the fresh graph and feeds the delta).
- Console **Vulnerabilities** screen (reachability chip as the visual anchor, KEV / on-path /
  source facets, SARIF/CycloneDX/SPDX upload) + an Overview reachable-CVE roll-up.

### Read-only on scanned targets
- The ingest path makes **zero** AWS API calls — it works purely off the uploaded document and
  the account's stored graph.

## [2.19.0] — 2026

**Detailed finding reports baked into the scanner.** Every scan now emits, for every
actionable check, a full write-up — the **risk**, the **business impact**, and
**step-by-step remediation** with real AWS CLI — not just a one-line command.

### Added — `aws_finding_detail.py` (pure, offline data module)
- `FINDING_DETAIL = {check_id: {risk, impact, steps[...]}}` for **all 204 actionable
  (FAIL-able) check IDs** — 100% coverage of `REMEDIATION_MAP`. Compliance references
  are **not** duplicated; they come from `COMPLIANCE_MAP`. `get_detail()` / `steps_for()`
  helpers. A check with no entry falls back to its one-line `REMEDIATION_MAP` CLI, so
  rendering never breaks as coverage grows.

### Changed — reports
- `save_json` adds a deduped, severity-ranked **`finding_catalog`** (per distinct
  FAIL/WARN check: risk / impact / steps / compliance / one-line CLI / affected
  resources / finding count / distinct-resource count), built by `_build_finding_catalog()`.
- `save_html` rewritten to a **light theme** (blue/white) with three sections: ranked
  **attack paths** → per-finding **detail cards** (risk → business impact → numbered
  remediation steps → frameworks) → the full findings table.

### Hardening (from a read-only adversarial verification — 5 confirmed, all fixed)
- **LMB-06**: `aws lambda update-function-code-signing-config` is not a real operation
  → `put-function-code-signing-config` (the enforce-mode signing config was never bound).
- **OSR-02**: `--encrypt-at-rest-options` is an invalid flag →
  `--encryption-at-rest-options` (encryption-at-rest was never enabled).
- **SM-01 / SM-04**: delete-and-recreate a SageMaker notebook (which destroys its
  persistent ML volume) with no back-up-first step → prepend a back-up/migrate step.
- **`+N more`** card meta counted total findings, not distinct affected resources
  → added an uncapped `distinct` count; the card now counts resources.
- Regression tests back all five (invalid-CLI-token denylist, notebook-delete-backs-up-first
  guard, distinct-vs-finding-count). **Full suite: 1128 passed.**

## [2.10.0] — 2026

**CNAPP Phase 9 — Live PostgresBackend.** The state plane (Phase-5 finding
lifecycle/drift/waivers/MTTR **and** the Phase-8 onboarding registry) now runs on a
real Postgres when opened with a `postgresql://` URL — the deferred "shared team
store" for the hosted hub. The SQL translation layer already existed (Phase-6
dialect); Phase 9 adds the missing connection/execution layer.

### Added — `cnapp_backend.py` (the Backend abstraction)
- One `Backend` that owns the connection, a reentrant lock, the dialect, and a
  transaction-depth counter. `StateStore` + `AccountRegistry` route **every**
  read/write through it (`execute` / `query_one` / `query_all` / `scalar` /
  `upsert` / `upsert_many` / `insert_returning_id` / `transaction` / `migrate`).
- **`SqliteBackend`** — a transparent identity wrapper (same PRAGMAs / `sqlite3.Row`
  / `BEGIN IMMEDIATE` / `PRAGMA user_version`). The sqlite path is **byte-identical**;
  the full suite is the regression gate.
- **`PostgresBackend`** — real **psycopg3** (+ `psycopg_pool` available): `?`→`%s`,
  `hybrid_row_factory` rows (positional **and** by-name **and** `dict`), `ON CONFLICT`
  upserts, `RETURNING` ids, a `schema_migrations` table. **`autocommit=True`** so a
  read never leaks "idle in transaction" and a failed statement never poisons the
  shared connection; atomic multi-statement blocks use psycopg's own
  `conn.transaction()`. A missing driver OR unreachable server →
  `StateBackendUnavailable`, **never** a silent sqlite fallback.

### Changed
- `aws_state.StateStore` + `cnapp_registry.AccountRegistry` no longer touch a raw
  `sqlite3.Connection`; `classify_and_diff`'s `BEGIN IMMEDIATE` block is now
  `with self._be.transaction()`. `SCHEMA_VERSION` / behavior unchanged.
- `Backend.upsert` uses `ON CONFLICT DO UPDATE` on **both** engines (the form that
  preserves omitted columns for re-onboard); `scans` stays behaviorally identical
  (update-all + reset-counters ≡ `INSERT OR REPLACE`).

### Hardening (from a read-only adversarial review — 6 confirmed, all fixed)
- `autocommit=True` + `conn.transaction()` (fixes the idle-in-transaction leak and
  the aborted-connection poison a single failed statement would cause on a shared
  psycopg connection); the SQLite ≥ 3.24 (`ON CONFLICT`) guard centralized in
  `backend_for` so `StateStore` fails pre-flight instead of mid-scan; `SqliteBackend`
  sets `row_factory` when wrapping a raw connection (the legacy `StateStore(conn)`
  contract). The sqlite-drift finder found **no** behavioral regression.

### Testing
- **571 tests** (+20 offline PG-path via an injected fake psycopg3 connection —
  conversion / `ON CONFLICT` upsert / migrate / `RETURNING` / transaction commit &
  rollback / `autocommit` / `StateBackendUnavailable` + a `scans` drift-reset
  self-check). No live server needed; the sqlite path stays byte-identical.

### Still deferred
- A `psycopg_pool.ConnectionPool` (a pure scalability optimization over the single
  serialized connection); the React UI.

---

## [2.9.0] — 2026

**CNAPP Phase 8 — Hosted multi-account platform (onboarding backend).** Turns the
CLI scanner into a **self-hosted web platform**: an EC2 hub in a dedicated security
account onboards many AWS accounts through a **read-only CloudFormation cross-account
role** (single-account stack or org-wide **service-managed StackSet** with
auto-enroll), validates each connection, and scans them on a schedule. The scan
engine is UNCHANGED — every new capability is a thin, dependency-injected, offline-
testable layer over the existing `assume_role_session` / `list_org_accounts` /
`aggregate_results` and the Phase-6 dual-dialect store. No access keys; agentless.

### Added — onboarding & validation (pure)
- **`cnapp_onboarding.py`** — mints a server-side **ExternalId** (confused-deputy
  guard), stores only a `secretsmanager://` / `ssm://` **reference** (never the
  plaintext), and builds the CloudFormation quick-create **Launch-Stack URL** + CLI.
  Idempotent re-onboard **reuses** the ExternalId rather than rotating it.
- **`cnapp_validate.py`** — pure `validate_connection`: `sts:AssumeRole` →
  `GetCallerIdentity` with a **hard account-match stop** (fail-closed on an empty or
  mismatched account) → SecurityAudit read canary → `organizations:ListAccounts`.
  4-state health (validating / healthy / degraded / unauthorized) + a failure
  taxonomy + exponential re-validation backoff. No boto3.

### Added — registry & orchestration
- **`cnapp_registry.py`** — `AccountRegistry` over the same state store (new
  `accounts`, `scan_jobs`, `connection_health` tables). Partial-update upsert that
  **preserves lifecycle + untouched config** on re-onboard; a `threading.Lock`
  serializes the shared connection so every multi-statement write (and the
  failure-count read-modify-write) is atomic.
- **`cnapp_service.py`** — `PlatformService` facade (all injected deps → unit-
  testable with fakes) + `serialize_scanner` (byte-lockstep with `save_json` plus
  `graph_full`) + `org_overview` rollup.
- **`cnapp_worker.py`** — async job drain that **traps the engine's `sys.exit(2)`**,
  pre-validates creds (wrong account → denied) fail-closed, and re-checks the
  account is still active before scanning (closes the enqueue→execute window).
- **`cnapp_api.py`** — thin FastAPI routers + viewer/admin **RBAC that fails closed**
  by default (a forgotten auth hook denies, never grants admin). Guarded import — the
  backend is fully usable/testable without FastAPI installed.

### Added — deployment artifacts (`deploy/`)
- `cnapp-scanner-role.yaml` (single-account), `cnapp-stackset.md` (org
  service-managed StackSet + auto-deploy), `cnapp-hub-role.yaml`. Read-only:
  **SecurityAudit + ViewOnlyAccess** only (never `ReadOnlyAccess`, which reads
  workload data); EBS side-scan snapshot writes are an opt-in second policy.

### Schema
- `aws_state` + `aws_state_dialect` gain the 3 onboarding tables (both dialects,
  `SCHEMA_VERSION` 1→2). Migration replays `IF NOT EXISTS` — non-destructive on a
  live v1 DB. `build_upsert` now renders `DO NOTHING` for an empty update set.

### Hardening (from a 19-agent read-only adversarial review — 12 confirmed, all fixed)
- Fail-closed account assertion on empty `GetCallerIdentity`; idempotent re-onboard
  (no silent ExternalId rotation); connection atomicity via a lock; ExternalId never
  echoed in an error message / persisted job error; fail-closed RBAC default;
  fail-closed pre-validate; enqueue→execute TOCTOU re-check; `KeyboardInterrupt` no
  longer swallowed; sort-order fallback preserves `DESC`; `next_revalidation` aligned
  to the persisted schedule; `last_scan_at` only on success; malformed input → 4xx.

### Testing
- **551 tests** (+68 offline: registry / validate / onboarding / service / worker /
  API / CFN + 15 regression tests for the adversarial findings). All boto3 / psycopg
  / FastAPI mocked; the whole backend runs offline.

### Still deferred
- Live PostgresBackend rewire (the registry already speaks both dialects — it is a
  wiring + live-server task); the React UI (prototype shipped as a design artifact).

---

## [2.8.0] — 2026

**CNAPP Phase 7 — Remediation + Code-to-Cloud ("close the loop").** Turns the
ranked attack-path analysis into ACTION: a prioritized remediation plan that fixes
the choke points which sever the most attack paths first, with remediation-as-code,
mapped back to the IaC resource that created each finding. Read-only — it generates
artifacts (runbook / plan / PR body), never applies changes. Plus productionized
versions of the live paths Phase 6 deferred. Five new modules; `aws_correlate.py`/
`aws_graph.py` unchanged.

### Added — remediation engine (`aws_remediate.py`, pure)
- A **prioritized, deduplicated plan** that **reuses `aws_correlate.minimal_cut` +
  `ChokePoint`** (never re-ranks): "fix K items to cut N% of critical attack
  paths," each action naming the node to fix, the paths it severs, the crown
  jewels it protects, and effort/blast-radius.
- **Remediation-as-code** — a template registry emitting Terraform + CloudFormation
  + AWS CLI per fix (scope an open SG, cap a role with a permission boundary, block
  public S3, patch a KEV CVE, …). A missing param renders as a `<PLACEHOLDER>`,
  never a crash.
- **Exports** — markdown runbook, JSON plan, GitHub issue checklist, PR body.
  Deterministic. Read-only — never opens a PR or applies a change.

### Added — code-to-cloud (`aws_codetocloud.py`, pure)
- Maps a live finding back to the **IaC resource that declared it** (a new
  brace-balanced Terraform block extractor + structural CloudFormation parse) via a
  tiered **T1–T5 confidence matcher** (exact physical name / distinctive tag / CFN
  logical-id / naming heuristic / type-only). Never guesses — an ambiguous match
  returns `None`, so remediation can propose the **IaC diff** at `file:line`.

### Added — productionized live paths (mock-tested; real infra still deferred)
- `aws_graph_neptune_loader.py` — S3-key layout + bulk-load request builder +
  `run_gremlin_bulk_load`/`run_opencypher_upsert` over injected s3/neptunedata.
- `aws_sidescan_ebs.run_snapshot_sidescan` — the live snapshot lifecycle
  (snapshot → copy/re-encrypt → fetch blocks → reassemble → extract) with
  **guaranteed provenance-guarded cleanup on every error path**; a truncated read
  is flagged INCOMPLETE (never a false clean bill).
- `aws_sidescan.detect_fs` — a magic-byte sniffer (ext/xfs/luks/gpt) so an
  encrypted/unsupported volume yields an honest INFO instead of a false-clean.

### Added — integration + CLI
- `--remediate` (+ `--remediate-out`/`--remediate-format`/`--remediate-min-severity`),
  `--iac-dir` (enables code-to-cloud), `--graph-neptune-load`
  (+ `--neptune-s3-bucket`/`--neptune-iam-role`/`--neptune-region`). `save_json`
  gains gated `remediation`/`code_to_cloud` blocks. Default path (no flags) is
  byte-for-byte unchanged.

### Fixed — pre-merge adversarial verification (read-only hunt → 7 defects)
All in the opt-in `--iac-dir`/`--remediate`/`--neptune-load` features; the default
path and the live-runner cleanup safety verified clean.
- **(HIGH ×4, code-to-cloud false match — the most dangerous class)** an empty/
  unknown resource type no longer matches across ALL IaC resources; the T2 tag
  tier requires a *distinctive* (non-denylisted, globally-unique) tag; the
  Terraform brace balancer is now string/comment/heredoc-aware (a `{` inside a
  string no longer bleeds a block into the next resource); and the tags extractor
  no longer truncates on a `${…}` interpolation. Together these stop remediation
  from proposing edits to the *wrong* IaC resource.
- **(HIGH)** `patch_cve` is only chosen when a vulnerability actually gates the
  severed path — an exposed instance with no CVE gets a privilege fix, not a
  nonsensical "patch `<CVE>`".
- **(MEDIUM)** the Neptune loader uses a fail-closed non-terminal allowlist so an
  unusual/failed status breaks the poll loop instead of hanging to timeout.
- **(LOW)** `_safe_format` uses `safe_substitute` so a `${…}`/bare `$` in a
  template passes through literally instead of raising.

### Changed
- Version → **2.8.0**.

### Scope — deferred (each fails closed to prior behavior)
- Live `PostgresBackend` StateStore rewiring (regression risk to the Phase-5
  lifecycle + not CI-verifiable without a server; the pure DDL/upsert generators
  shipped in Phase 6 and `postgresql://` already degrades to stateless).
- rpm Berkeley-DB/NDB decode and real ext4/xfs parsing (dissect) — orchestration
  ships mock-tested; the real binary/kernel parse is integration-only.
- Any live cloud/repo mutation (`--remediate` generates only; there is no apply).

### Testing
- **57 new tests** (`test_remediate.py`, `test_codetocloud.py`,
  `test_neptune_loader.py`, `test_phase7_integration.py`, + side-scan runner/
  detect_fs) → **483 total**, all green. A regression test backs every
  adversarial-verify defect. boto3/psycopg/gremlin/dissect remain uninstalled.

## [2.7.0] — 2026

**CNAPP Phase 6 — Agentless EBS Side-Scanning (CWPP) + Postgres/Neptune backends.**
Adds the Wiz/Orca-defining capability: scan a workload's disk for OS-package
vulnerabilities and on-disk secrets **with no agent**, feeding the findings into
the SAME security graph as `HAS_VULN` edges so agentless CVEs light up the
ATTACK-02 attack-path correlation **even when Amazon Inspector is disabled**. Plus
persistence-backend generators (Postgres state store, Neptune graph export). Five
new pure, dependency-free modules; `aws_correlate.py`/`aws_graph.py` unchanged.

### Added — agentless workload side-scan (`aws_sidescan.py`, pure/stdlib)
- OS-package **inventory parsers**: `/etc/os-release`, Debian/Ubuntu dpkg status,
  Alpine apk, RHEL/Rocky/Alma/Amazon rpm (modern sqlite rpmdb via a pure
  struct-unpack header decoder + a textual manifest fallback).
- The **three ecosystem-correct version comparators** — `dpkg_vercmp` /
  `rpm_vercmp` / `apk_vercmp` (semver is wrong for all three; this is where a
  missed-CVE false negative would hide) — with epoch/tilde/caret/suffix semantics.
- An **OSV matcher** against distro-advisory feeds (the key false-positive guard —
  a distro backport is not an upstream version), with EPSS/KEV/exploit enrichment
  producing `HAS_VULN` edge props identical to the Inspector plane.
- **On-disk secret detection** (known paths + entropy-gated content regexes,
  example-key denylist, first4…last4 preview only — never exfil the secret).
- The raw ext4/xfs/ntfs parse is deferred behind an injected `FilesystemExtractor`
  seam, so the whole core is unit-tested with an in-memory `DictExtractor`.

### Added — EBS block plane (`aws_sidescan_ebs.py`, pure/stdlib)
- EBS Direct API **fetch planning** (full + incremental delta with removed-block
  zeroing), base64-SHA-256 block **checksum verification**, **sparse reassembly**,
  token **rebind-on-expiry**, and **provenance-guarded cleanup** (`is_owned`
  ensures a resource we did not tag is never deleted). Live snapshot I/O + the real
  filesystem extractors are deferred to Phase 7 behind `HAS_BOTO3`.

### Added — persistence backends (pure generators; live drivers deferred)
- `aws_state_dialect.py` — Postgres DDL/upsert/dialect translation of the
  finding-lifecycle schema (BIGINT epochs, `GENERATED BY DEFAULT AS IDENTITY`,
  `ON CONFLICT` upserts with the drift-counter reset), `?`→`%s` conversion, a
  hybrid `sqlite3.Row` shim, `parse_state_url`, and a migration skeleton.
  `aws_state.open` now routes a `postgresql://` URL to a clean
  `StateBackendUnavailable` → stateless (never a silent local sqlite).
- `aws_graph_neptune.py` — Amazon Neptune **Gremlin bulk-load CSV** (bool-before-int
  typing, per-label homogeneous columns, RFC-4180 escaping, list scalarization) +
  idempotent **openCypher UNWIND/MERGE** upserts, deterministic ordering, and a
  round-trip loader. `aws_graph`/`aws_correlate` untouched.

### Added — integration + CLI (thin, gated, additive)
- A `SIDESCAN` section (runs after `EXPOSURE`, before `VULN`) targeting the
  internet-exposed EC2 set; **CWPP-01** (agentless CVE), **CWPP-02** (KEV/exploited
  CVE, CRITICAL), **CWPP-03** (secret on disk), **CWPP-04** (INFO/degradation) with
  severity/compliance/remediation maps. Emitted `HAS_VULN` edges MERGE-converge
  with Inspector on the same (instance, cve).
- CLI: `--side-scan` (`--side-scan-targets exposed|all|tagged`, `--side-scan-tag`,
  `--side-scan-max`, `--no-side-scan-secrets`), `--vuln-db FILE`, `--backend URL`
  (sqlite/postgresql), `--graph-neptune-csv DIR`, `--graph-neptune-cypher FILE`.
  `save_json` gains `side_scan`/`backend`/`graph_export` blocks, present only when
  their feature ran.

### Fixed — pre-merge adversarial verification (read-only agent hunt → 3 defects)
- **(HIGH, missed-CVE false negative)** the dpkg version comparator (`_deb_order`)
  ranked a digit above a letter instead of terminating the non-digit part
  (weight 0), inverting ordering at any aligned digit-vs-letter slot and silently
  judging a vulnerable Debian/Ubuntu package as not-affected. Fixed to match dpkg
  Policy 5.6.12; regression-tested with the `~snapshot`-before-`~rc` case.
- **(MEDIUM, JSON-contract regression)** a `--state`/`--list-waivers`-only run
  (no Phase-6 flags) leaked a new top-level `backend` key; `_backend_meta` is now
  gated on `--backend` actually being given.
- **(LOW, latent)** a capped delta fetch-plan left stale base bytes for changed
  blocks beyond the cap; they are now zeroed to a recognizable hole.

### Changed
- Version → **2.7.0**.

### Scope — deferred to Phase 7 (each fails closed to prior behavior)
- Live EBS snapshot I/O runner + real filesystem extractors (mount/loop/userspace);
  cross-account snapshot re-encryption. Live `PostgresBackend` (psycopg) + the
  StateStore refactor; live Neptune loader. rpm Berkeley-DB/NDB binary decode and
  language-ecosystem analyzers — surfaced as explicit INFO notes, never silent.

### Testing
- **121 new tests** (`test_sidescan.py`, `test_sidescan_ebs.py`,
  `test_graph_neptune.py`, `test_state_dialect.py`, `test_phase6_integration.py`)
  → **426 total**, all green. The ATTACK-02-from-agentless pillar and every
  adversarial-verify defect have dedicated regression tests. boto3/psycopg/gremlin
  remain uninstalled — the default path is byte-for-byte unchanged.

## [2.6.0] — 2026

**CNAPP Phase 5 — Effective-Permissions Depth + Persistent State, Drift & Waivers.**
Two capabilities that make the ranked attack paths *genuinely effective* and give
the scanner *memory*: (1) an IAM effective-permissions solver that evaluates the
real AWS decision chain (identity ∩ permission-boundary ∩ SCP, explicit-deny-wins)
so an escalation edge a boundary or SCP provably neutralizes is **dropped** from
the graph — tightening ATTACK-01/02 and the ranked paths; and (2) a stdlib-SQLite
state store tracking finding lifecycle, drift, MTTR, posture trend, and waivers.
Three new pure, dependency-free modules; `aws_correlate.py`/`aws_graph.py` unchanged.

### Added — effective-permissions solver (`aws_effperm.py`, pure)
- **`pivot_effective(action, identity, boundary, scp_levels)` → KEEP | CONDITIONED | DROP**
  modeling the AWS single-account chain: explicit unconditional Deny → DROP;
  permission boundary as a ceiling (intersection) — action not allowed there → DROP;
  SCP path root→OU→account (AND across levels, OR within a level) — any level that
  does not allow → DROP.
- **Explicit-deny-wins at every scope**, and a three-state model: only a *provable
  unconditional* denial prunes — a Condition-gated allow/deny downgrades the edge to
  **CONDITIONED** (WARN), never a silent drop.
- **`NotAction` inverse matching** (Deny/Allow guardrails) via a new `not_actions`
  set on parsed statements.
- **Fail-open invariant** — `boundary=None` AND `scp_levels=None` can never DROP an
  identity-allowed pivot: the graph is byte-for-byte identical to before.

### Added — boundary/SCP collection + graph edge refinement (`aws_live_scanner.py`)
- Permission boundaries resolved per-principal from `GetAccountAuthorizationDetails`
  (`PermissionsBoundary.PermissionsBoundaryArn` → cached managed-policy doc); an
  unresolvable/empty boundary → `None` (fail open), **never** an empty deny-all list.
- **`_get_scp_context()`** — read-only Organizations walk (account → OU → root) that
  degrades to `None` for the management account, a non-`ALL`-features org, an org not
  in use, any API/permission error, or any node whose SCPs are unreadable (an
  unreadable ceiling must never be mistaken for deny-all).
- `CAN_PRIVESC_TO` edges are ceiling-refined (neutralized → dropped, Condition-gated
  → downgraded) and `CAN_ASSUME` edges gated by the *source* principal's effective
  `sts:AssumeRole` (external/wildcard/service sources kept unchanged — fail open).
- `save_json` gains an always-present **`effective_permissions`** audit block
  (`boundary_evaluated`, `scp_evaluated`, `pruned_edges`, `downgraded_edges`).

### Added — persistent state, drift, MTTR & waivers (`aws_state.py`, pure sqlite3)
- **Finding lifecycle** (`open` → `resolved` → `reopened`) keyed by a stable
  `finding_key`; **NEW** is a read-time projection and **MUTATED** flags config
  drift (severity bump / message change) on an existing finding rather than
  resolve-and-recreate.
- **Coverage-gated resolve** — a partial (`--sections` / single-region) scan can
  never mass-resolve findings from checks it did not run; region-independent
  (IAM/S3/…) findings are stored under a stable `global` region so they resolve
  regardless of which region the scan carried.
- **MTTR** (episode-based, reopen-aware) + mean/median, by-severity, and
  open-past-SLA; **posture trend** with per-scan deltas.
- **Waivers** — approver + reason + expiry; suppression is a *live overlay* (the
  finding stays open/tracked), so an expired waiver auto-reactivates on the next
  scan with zero DB mutation. Suppressed findings are excluded from `--fail-on`
  gating (still counted in the posture score and never hidden).

### Added — CIEM unused-access / right-sizing (`aws_unused.py`, opt-in `--ciem`)
- IAM Access Analyzer *unused-access* (when enabled) → Service-Last-Accessed
  fallback (always) → dormancy classification; **never** reads analyzer-absent or a
  stuck SLAD job as "all used".
- A LOW **`CIEM-01`** right-sizing finding ("review candidate, not auto-delete") and
  a bounded, non-mutating exploit-likelihood **down-rank overlay** for attack paths
  through a dormant principal (impact untouched; floor `0.5`; unknown → no change).

### Added — CLI
- `--state FILE` (lifecycle/drift/MTTR/trend; supersedes the ephemeral `--baseline`
  when given), `--suppress KEY` (+ `--approver`, `--reason`, `--expires`),
  `--list-waivers`, `--sla-days N`, `--ciem`. Multi-account (`--org`) applies the
  state store **per underlying account**, never to the aggregate.

### Changed
- `evaluate_privesc_scoped(statements, boundary=None, scp_levels=None, pruned=None)`
  — new optional params; all existing single-arg callers are byte-for-byte identical.
- `_policy_to_statements` now emits a `not_actions` set; `Allow`+`NotAction` still
  over-approximates `actions={'*'}` for backward compatibility.
- Version → **2.6.0**.

### Fixed — pre-commit adversarial verification (18-agent hunt → 9 defects, all fixed + regression-tested)
- **(CRITICAL, over-prune)** SCP org-walk no longer appends an *unreadable* level as
  an empty deny-all that would mass-drop every escalation edge account-wide; an
  unreadable node fails the whole SCP layer open.
- **(CRITICAL, over-prune)** A full-admin identity whose `*` megapivot is capped by a
  boundary/SCP/`Deny NotAction` no longer returns *no* privesc — it now enumerates
  the granular IAM pivots that survive the ceiling.
- Permission boundary with only a Condition-gated Deny and no Allow now DROPs
  (implicit-deny of the ceiling) instead of keeping a conditioned edge.
- Region-independent (global-service) findings resolve across differing `--region`
  labels; regional findings stay region-gated (no cross-region mass-resolve).
- A stuck SLAD job (never completes) is classified UNKNOWN, not dormant.
- EKS-02 missing-log-types message is sorted (stable state fingerprint → no spurious
  `MUTATED` drift on unchanged clusters).
- Malformed `--expires` is rejected (exit 2) instead of silently becoming a permanent
  waiver; the waiver-suppression console message no longer overclaims posture exclusion.

### Testing
- **92 new tests** (`test_effperm.py` 32, `test_state.py` 22, `test_unused.py` 21,
  `test_phase5_integration.py` 17) → **294 total**, all green. Every adversarial-verify
  defect has a dedicated regression test.

## [2.5.0] — 2026

**CNAPP Phase 4 — Attack-Path Correlation & Prioritization ("ship the product").**
Reads the security graph Phases 1-3 built and collapses it into the ranked handful
of scored, explainable attack paths that matter, then computes **choke points** —
"remediate this one node and sever N attack paths to M crown jewels." New
`aws_correlate.py` module (zero dependencies) is a pure, fully unit-tested engine.

### Added — the correlation engine (`aws_correlate.py`)
- **Score the PATH, not the finding** — the unit of ranking is an end-to-end
  entry→target chain, which is what collapses thousands of flat findings into a few.
- **Gated-multiplicative scoring** — a toxic combination is a CONJUNCTION, so the
  score multiplies across dimensions (exposure × exploitability[KEV/EPSS/exploit] ×
  privilege-blast-radius × data-sensitivity) with a conditioned/compensating-control
  penalty and a bounded GuardDuty-threat amplifier. Any missing factor collapses the
  path — this kills the classic "high-CVSS but unexposed, no data path" false
  positive a weighted sum would surface as critical.
- **MAX-per-jewel aggregation** (never SUM) — the environment number is max-per-crown-jewel
  then summed across distinct jewels; prevents score inflation from shared hops.
- **Fully explainable** — every 0-100 score decomposes into its hop factors and the
  driving findings (`rationale` + `driving_findings` on each path).
- **Bounded, deterministic enumeration** — simple-path DFS with hop cap, per-pair
  cap, and an enumeration budget to prevent combinatorial blowup on dense IAM cliques.
- **Choke points** — severity-weighted path-frequency with an `is_true_choke`
  dominator flag (every path to a target passes through the node); `minimal_cut`
  greedy set-cover for the "fix these few nodes" follow-up. Entry/target node kinds
  are structurally excluded (never picks the internet/crown/admin node as the choke).

### Added — CORRELATE section (40th, runs last, once) + findings
- **`CHOKEPOINT-01`** (HIGH) — "fixing {node} severs N/M attack path(s) … removes
  EVERY known path to K crown jewels/admin." Emitted for the top choke points that
  sever a CRITICAL/HIGH path. HIGH (not CRITICAL) so it doesn't double-weight the
  toxic combo already scored CRITICAL by ATTACK-01/02.
- **`PATHS-01`** (INFO) — ranked-path rollup.
- Ranked `attack_paths` + `choke_points` blocks added to the JSON report.
- **ATTACK-01/ATTACK-02 emission is unchanged** — the engine is a read-only
  post-processor that only adds the new ids and re-expresses the same condition-aware
  and exploitable-pivot semantics for ranking (zero edits to the Phase 2/3 tests).

### Testing
- 180 → **202** unit tests (new `tests/test_correlate.py`: enumeration + ATTACK-02
  gate + direct-public-crown + conditioned floor/cap + KEV hard floor + additive-combiner
  regression + choke-point diamond/exclude + minimal_cut + empty-graph no-op +
  determinism + the CORRELATE section integration; all pure, no AWS/boto3).
- Grounded in a verified methodology research pass; hardened by an adversarial sweep.

## [2.4.0] — 2026

**CNAPP Phase 3 — Deep-Plane Ingestion (buy-not-build) + the flagship attack path.**
Rather than building agent-based scanning, this release BUYS commodity deep-plane
signal from AWS-native services and ingests it as graph edges, then materializes the
full flagship toxic combination. New `aws_deepplane.py` module (zero dependencies) is
a pure, fully unit-tested parsing/classification core.

**Correctness backbone:** these services (Inspector, Macie, GuardDuty, Access
Analyzer) are opt-in and frequently disabled. Every collector is enablement-gated and
**degrades to a graceful INFO no-op when its service is off — never a FAIL, crash, or
phantom edge**. That "service-disabled → no false positive" behavior heads the FP/FN
catalog and was adversarially verified.

### Added — deep-plane collectors (3 new sections: VULN · THREAT · DATA)
- **VULN — Amazon Inspector v2** (`inspector2`): active high/critical
  `PACKAGE_VULNERABILITY` findings become **`HAS_VULN`** edges on EC2/ECR nodes,
  carrying native **EPSS** + `exploitAvailable`, and the authoritative **CISA-KEV**
  flag via a cached `batch_get_finding_details` second hop. Findings `VULN-01`
  (exploitable high/crit), `VULN-02` (KEV / in-the-wild → CRITICAL), `VULN-03` (ECR image).
- **THREAT — GuardDuty**: active (non-archived, severity≥4) detector findings become
  **`THREAT_ON`** edges mapped onto EC2/S3/IAM nodes (`THREAT-01`); `[SAMPLE]` and
  archived findings filtered. Boosts the priority of any attack path they land on.
- **DATA — Macie + IAM Access Analyzer + CAN_READ_DATA**:
  - Macie automated `sensitivityScore` (score-trap-aware: -1/1/50-default and
    `classifiableObjectCount==0` are never crown-jewel) labels S3 **crown-jewel
    DataStore** nodes (`DATA-01/02/03`).
  - Access Analyzer external-access findings add **authoritative** `EXPOSED_TO`
    edges on public buckets (`EXTACCESS-01/02`), overriding heuristics.
  - **`CAN_READ_DATA`** edges (`EXTACCESS-03`) computed from each role's effective
    identity statements via a wildcard-free **object-probe** — so `s3:ListBucket`
    (bucket-scoped) can never masquerade as object read, with Deny precedence and
    condition-awareness. No API cost.

### Added — flagship attack path (`ATTACK-02`, CRITICAL)
- The full toxic combination: **`Internet → exposed EC2 → exploitable/KEV CVE →
  over-privileged instance-profile role → crown-jewel S3 data`**. Composes the Phase 1
  identity graph + Phase 2 exposure graph + the new vuln/data edges; requires all
  three hops (fails closed when a source service is off). Condition-aware (CRITICAL
  over unconditioned edges, else WARN) and escalated to TOP priority when a live
  GuardDuty `THREAT_ON` sits on the chain. `SecurityGraph.reachable` already supports
  the condition-aware `edge_filter` from Phase 2.

### Testing
- 136 → **180** unit tests (new `tests/test_deepplane.py`: pure FP/FN catalog +
  enablement/degradation no-op tests + flagship ATTACK-02, all mocked, no AWS/boto3).
- Grounded in a verified AWS-API research pass; hardened by an adversarial FP/FN sweep.

## [2.3.0] — 2026

**CNAPP Phase 2 — Effective Network Exposure Engine.** Computes *true* internet
reachability instead of "a security group allows 0.0.0.0/0", and fires the first
end-to-end **attack path**. New `aws_exposure.py` module (zero dependencies) is a
pure, fully unit-tested reachability oracle; the whole false-positive/false-negative
catalog runs without AWS.

### Added — the exposure oracle (`aws_exposure.py`)
- An ENI is judged internet-reachable only when the **4-gate AND** holds, per
  address family (IPv4 + IPv6), per ENI:
  1. **Public entry point** — auto-assigned public IPv4, an EIP, or a global IPv6.
  2. **IGW default route** — the subnet's *effective* route table (explicit
     association, else VPC main-table fallback) has an active `0.0.0.0/0`/`::/0`
     route to a real `igw-…` — not NAT / egress-only-IGW / blackhole.
  3. **SG public ports** — union of ingress rules open to `0.0.0.0/0` / `::/0`.
     `UserIdGroupPairs` (sg-references) and prefix-lists are **not** public (the
     #1 false positive); `IpProtocol='-1'` expands to all tcp+udp (the #1 FN).
  4. **Stateless NACL** — ordered first-match evaluation allows the inbound
     service port **AND** the outbound **ephemeral return** (1024-65535); a
     stateless NACL that blocks the return path is not reachable.
- L7 (ALB/NLB/CloudFront) and narrower-than-`/0` public CIDRs are deliberately
  deferred and **fail closed** (never emit a false positive).

### Added — exposure section + first attack path (`EXPOSURE`, 36th section)
- **`EXPOSURE-01`** internet-reachable *sensitive* port (SSH/RDP/DB/etc.),
  **`EXPOSURE-02`** internet-reachable service — emitted only when all four gates pass.
- **`ATTACK-01`** — the flagship toxic combination:
  `Internet → EXPOSED_TO → EC2 → instance-profile role → CAN_PRIVESC_TO admin`.
  Chains the exposure subgraph into the Phase 1 identity graph and fires when an
  exposed host's instance-profile role can reach `AdminCapability` (directly or via
  transitive assume/privesc). **Condition-aware**: CRITICAL/FAIL only when admin is
  reachable over *unconditioned* edges; if every path to admin crosses a
  Condition-guarded privesc/trust (MFA/ExternalId/tag/SourceIp) it is reported as
  WARN — consistent with the Phase-1 conditioned-privesc model.
- New graph node kinds (InternetSource, NetworkInterface, EC2Instance,
  InstanceProfile) and edges (`EXPOSED_TO`, `ATTACHED_TO`, `HAS_INSTANCE_PROFILE`,
  `HAS_ROLE`) added to `aws_graph`; serialized by `--graph`.

### Testing
- 101 → **136** unit tests: the full 14-case FP/FN catalog (`tests/test_exposure.py`)
  plus collector integration + attack-path tests, all mocked (no AWS/boto3).
- Grounded in a verified AWS-semantics research pass and hardened by an adversarial
  false-positive/false-negative sweep of the real code.

## [2.2.0] — 2026

**CNAPP Phase 0/1** — the first step from a single-account CSPM toward a
Cloud-Native Application Protection Platform: enterprise-scale collection plus
the foundation of the security graph and attack-path correlation. A new
`aws_graph.py` module (zero dependencies) holds an ARN-keyed property graph that
the scanner projects findings onto.

### Added — security graph & CIEM depth (`aws_graph.SecurityGraph`)
- **Identity graph** built during the IAMPRIVESC section: IAM principal nodes, an
  AdminCapability node, `CAN_PRIVESC_TO` edges (each escalating principal → admin),
  and `CAN_ASSUME` edges parsed from every role's trust policy.
- **`IAMPE-21` transitive privilege-escalation chains** — bounded, cycle-safe graph
  traversal surfaces `userA → assume roleB → escalate to admin` paths that
  per-principal analysis misses.
- **`IAMPE-22` dangerous role trust** — flags roles assumable by *any* AWS principal
  (`Principal: "*"`); downgraded to WARN when a Condition (ExternalId/OrgID) guards it.
- **Condition-aware privesc** — escalation paths whose granting statement carries a
  policy Condition are downgraded from FAIL to WARN ("verify the condition").
- `_get_iam_principals` now uses a single **`iam:GetAccountAuthorizationDetails`**
  call (principals + inline/managed policy docs + role trust docs in one paginated
  pull) instead of N per-principal calls.
- **`--graph FILE`** serializes the graph to node-link `graph.json` — the Neptune
  migration seed. Graph stats are embedded in the JSON report.

### Added — multi-account & multi-region (agentless scale)
- **`--org`** enumerates all ACTIVE accounts via AWS Organizations and scans each;
  **`--accounts`** scans an explicit list. Both use **`--assume-role`** (+ optional
  **`--external-id`**) to assume a read-only role per target account. Per-account
  results/graphs aggregate into one org-wide report (every existing emitter reused).
- **`--all-regions`** sweeps every enabled region for regional sections while global
  sections (IAM/S3/Route53/CloudFront/IAMPRIVESC) run once.

### Added — compliance rollup
- **`compliance_scorecard()`** + **`--compliance`**: per-framework control pass/fail
  rollup (CIS/PCI-DSS/HIPAA/SOC2/NIST), embedded in the JSON report. The control
  universe is the full `COMPLIANCE_MAP`; a control fails if any FAIL/WARN references it.
- Backfilled ~40 previously-unmapped FAIL-capable checks in `COMPLIANCE_MAP` and
  filled `CHECK_SEVERITY` gaps.

### Testing
- 69 → 101 unit tests (new `tests/test_cnapp_phase1.py`: graph, trust parsing,
  chains, wildcard trust, condition downgrade, GAAD collection, compliance rollup,
  Organizations fan-out, region iterator — all mocked, no AWS/boto3 required).

## [2.1.0] — 2026

A large feature release: broader service coverage, a new IAM attack-path engine
with resource-aware scoping, and machine-readable output for CI/CD and AWS Security Hub.

### Added — service sections (25 → 35)
- **API Gateway** (`APIGW-01..04`) — stage logging, WAF association, cache encryption, X-Ray tracing
- **Elastic Load Balancing** (`ELB-01..05`) — access logging, HTTP→HTTPS redirect, weak TLS policy, deletion protection, drop-invalid-headers
- **EBS** (`EBS-01..04`) — encryption-by-default, unencrypted volumes, unencrypted snapshots, public snapshots
- **Redshift** (`RS-01..05`) — encryption, public access, audit logging, enhanced VPC routing, default admin username
- **EFS** (`EFS-01..03`) — encryption at rest, in-transit TLS policy, automatic backups
- **ACM** (`ACM-01..03`) — certificate expiry, key algorithm strength, unused certificates
- **SageMaker** (`SM-01..04`) — notebook internet access, root access, KMS volume encryption, VPC deployment
- **Cognito** (`COG-01..04`) — user-pool MFA, password policy, advanced security, deletion protection
- **API Gateway v2 / HTTP APIs** (`AGW2-01..03`) — stage access logging, route authorization, default throttling

### Added — IAM privilege-escalation engine (`IAMPRIVESC`, `IAMPE-*`)
- New section that builds each principal's effective permission set (attached
  managed + inline + group policies) and matches it against the well-known
  privesc primitive catalog (Rhino Security Labs / PMapper).
- 16 action-level primitives: CreatePolicyVersion, SetDefaultPolicyVersion,
  Attach*/Put* policy, AddUserToGroup, CreateAccessKey, Create/UpdateLoginProfile,
  UpdateAssumeRolePolicy, PassRole→(EC2/Lambda/Glue/CloudFormation/SageMaker),
  UpdateFunctionCode, SSM, and a full-admin (`*`) short-circuit (`IAMPE-19`).
- **Resource-aware scoping**: findings are annotated `account-wide` vs
  `resource-scoped`; full admin now requires `Action:* on Resource:*` (Action `*`
  scoped to a single resource is no longer mis-flagged); actions are matched only
  against resources of their own service. Adds `IAMPE-20` (`sts:AssumeRole` on `*`),
  flagged only when unrestricted — removing the common scoped-AssumeRole false
  positive.

### Added — workflow integration
- `--sarif FILE`: SARIF 2.1.0 output for GitHub code scanning (severity→level,
  `security-severity`, partial fingerprints; FAIL+WARN only).
- `--asff FILE`: AWS Security Finding Format JSON for Security Hub
  `batch-import-findings`.
- `--fail-on CRITICAL|HIGH|MEDIUM|LOW`: gate the exit code on a severity threshold.
- `--baseline prev.json`: print NEW and RESOLVED findings vs a previous scan.

### Changed
- `--sections` documented as a single comma-separated value (matches the
  comma-split parsing); CLI examples and help corrected.
- Added `.gitignore`, `SECURITY.md`, and this `CHANGELOG.md`.

### Testing
- 28 → 69 unit tests (mocked boto3, no AWS credentials required).

## [2.0.0] — 2026

- Live AWS account audit via boto3 across 25 service sections / 100+ checks.
- Five compliance frameworks (CIS AWS v3.0, PCI DSS v4.0, HIPAA, SOC 2,
  NIST 800-53 Rev 5) mapped per check.
- Risk scoring (posture score 0–100, grade A–F) and per-check AWS CLI remediation.
- Console / JSON / HTML reports and an evidence artefact directory.
