# Multi-cloud: Google Cloud

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

- **Phase 2, GCP slice 1 (CSPM):** done and merged.
  The Google Cloud provider, built the way the Azure one was and on the same contract.
  - **Transport (D15):** `providers/gcp_client.py` is the only place a Google SDK object is
    built. It uses `google-cloud-asset` and `google-auth`, both pinned. Credentials are
    explicit. They are either a service-account key behind a secret ref, which is
    DEGRADED, or Workload Identity Federation through an injected assertion.
    `google.auth.default` stays banned. The Asset API, STS and IAM Credentials hosts come
    from `engine/cnapp_endpoints`, and the credential asks for the read-only scope.
    `open_session` asserts the credential's service account equals the connection's
    before anything is read.
  - **Inventory:** `engine/gcp_inventory.py` reads Cloud Asset Inventory `ListAssets` for 71
    families (RESOURCE, IAM_POLICY and ORG_POLICY content) under an organization, folder
    or project.
    - The project listing comes first. A scope that shows no project cannot be read at
      all, and every family is a gap. The reason is that CAI answers an unreadable parent
      with nothing, not with an error.
    - Every page is followed.
    - A denied family is NOT EVALUATED, with the `cloudasset.assets.list*` permission on
      the ledger.
    - `collected_at` is stamped so age checks replay the same way.
  - **Checks:** 356 `GCP-` checks across ten family modules (`engine/gcp_checks_*.py`),
    joined by `engine/gcp_checks.py`: IAM 36, organization policy 52, storage 14, compute
    38, network 43, data (Cloud SQL, BigQuery, KMS, Secret Manager, Pub/Sub, Artifact
    Registry, Memorystore, Dataproc, Spanner, Bigtable, Filestore, Composer) 80, GKE 33,
    logging and monitoring 23, serverless 22, AI 15.
    - They are built from a catalogue of what Prowler, CloudSploit, ScoutSuite, Steampipe,
      Prisma Cloud, Defender for Cloud and Lacework check on GCP, Google's Security Health
      Analytics detectors and the secure-by-default constraints.
    - A record check returns PASS, FAIL or WARN. **WARN means the record does not state
      the fact** and is never an invented PASS. `gcp_checks._result` marks every WARN
      row `NOT EVALUATED — ` (`cnapp_finding.not_established`), so it fails no control
      and does not count its check as evaluated. Write the message without the marker.
    - A project check judges a project from several families (a metric AND its alert, an
      audit config, an inherited org policy).
    - Every check reads one CAI permission, so the onboarding grant is
      `roles/cloudasset.viewer` and nothing else.
  - **Organization policies are judged on the policies SET, not the effective policy:**
    - enforced at the project or nearest ancestor is PASS;
    - explicitly not enforced is FAIL;
    - set nowhere visible is WARN "not established", because Google's default depends on
      the organization's age.

    `getEffectivePolicy` is a later read.
  - **To add a GCP check:**
    1. Call `G.define(...)` in its family module. `engine/gcp_common.py` holds the
       compliance tuples. The id continues the family's numbering. The remediation is a
       `gcloud` command. The risk text says how the defect is exploited.
    2. Add the check function to the module's `CHECKS` or `PROJECT_CHECKS`.
    3. Add a configured and a misconfigured fixture row in `tests/_fake_gcp.py` or a
       `tests/_fake_gcp_ext_*.py` module (auto-discovered).

    `tests/test_gcp_plugin.py` requires every declared check to both PASS and FAIL
    somewhere in the exposed estate. Never write a URL literal in engine code, because the
    zero-telemetry guard reads it as an egress host.
  - **CIS Google Cloud Platform Foundation Benchmark 5.0.0** is mapped as data in
    `engine/gcp_cis_map.py`. All 93 recommendations are decided: 80 by a check, 12 blocked
    on a named capability, 1 a process. `CIS-GCP` is a native framework, and
    `docs/CIS_GCP_BENCHMARK.md` is GENERATED (`python scripts/cis_gcp_benchmark.py`). The
    edition is 5.0.0 because two public mirrors (Prowler's `cis_5.0_gcp.json` and Tenable's
    v5.0.0 audit files) agree on every number. `RENUMBERED` holds the v4.0.0 -> v5.0.0
    moves. A check's `CIS-GCP` key comes from `gcp_cis_map.homes()` through
    `gcp_common.define`, never a literal.
  - **Adversarial review:** A read-only adversarial review of the catalogue then found one HIGH and nine MEDIUM defects. All are fixed, and each is pinned in `tests/test_gcp_review_regressions.py`. The defects were:
    - an audit configuration inherited from the organization was read as absent;
    - internet ranges split into two halves;
    - a project `restoreDefault` was read as undecided;
    - Cloud SQL flags omitted by the API were read as unstated, and engine defaults were failed;
    - instance SSH and serial settings did not see project metadata;
    - the CIS 2.4 reference filter was rejected;
    - a sink into the project's own bucket was accepted;
    - a sibling folder's records were inherited;
    - a hierarchical policy opening only HTTPS was rated HIGH.
  - **The AWS goldens moved by one field:** `crosswalk_version`, the digest of
    `compliance/crosswalk.json`, because the framework catalogue gained `CIS-GCP`.
  - **Not yet:**
    - the GCP access graph and toxic paths (the research is done; `gcp_effperm` on
      `cnapp_access` and exposure on `cnapp_exposure` are the next slice);
    - the `getEffectivePolicy` read;
    - the ACCESS_POLICY (VPC Service Controls) content type (OS_INVENTORY was added in
      slice 3);
    - Access Transparency / Access Approval (not in CAI);
    - the Workspace Admin SDK (MFA, super-admin);
    - the REST WIF broker and the GCP onboarding console page;
    - the live run itself (the validator is built; it needs a sandbox project).
- **Phase 2, GCP slice 2 (field shapes and the live validator):** done.
  - **Every field a GCP check reads must be a field Google's API declares.**
    `tests/test_gcp_field_shapes.py` records every path the checks read over the fixture
    estates (`tests/_gcp_fieldshape.py`). It resolves each path against the condensed
    discovery documents vendored in `tests/gcp_discovery/` (`tests/_gcp_discovery.py`). It
    is the GCP twin of `tests/test_aws_api_contract.py`. It exists because the same author
    wrote both the fixtures and the checks. On its first run it found two defects: the
    Cloud Functions checks read the other generation's fields, and the Cloud Run checks
    read the v2 Admin API shape on a Knative v1 record.
  - **To read a new field:** nothing, if the schema declares it. An UNKNOWN or MISMATCH
    fails. `KNOWN_DIVERGENCES` takes a path CAI is known to serve differently, with a
    reason. An entry that is no longer needed fails.
  - **To add an asset type:** name its `(api, version, schema)` in
    `tests/_gcp_discovery.ASSET_SCHEMAS` and run `python tests/_gcp_discovery_refresh.py`
    on a connected machine. This is the only fetch (NETWORK.md's Dev-host row). Where
    CAI's version is uncertain, list the candidates. The live validator confirms from
    `resource.version`.
  - **Shapes are per asset type.** A 1st-gen function is `CloudFunction` in the v1 shape.
    A 2nd-gen one is `Function` under `serviceConfig`. A Cloud Run service is the Knative
    v1 Service (`spec.template.spec`, `env[].valueFrom`, settings as annotations). Never
    read one shape on the other's record.
  - **`scripts/validate_live.py --provider gcp`** runs with `--gcp-scope` and an explicit
    `--gcp-key-file`, or offline with `--gcp-replay <snapshot>`. It reports the record
    shapes seen (an undeclared `resource.version` FAILS), the field paths present on no
    record of their type, the WARN-only checks and the coverage ledger. The live run
    waits for a sandbox project. `tests/test_validate_live_gcp.py` pins everything else.
- **Phase 2, GCP slice 3 (OS vulnerabilities from VM Manager):** done. Agentless CVEs on
  Compute Engine instances from two Cloud Asset Inventory sources, under the same
  `roles/cloudasset.viewer` grant (`cloudasset.assets.listOSInventories` is in it).
  - **`engine/gcp_osvuln.py`** (pure) reads two sources.
    - Google's **vulnerability reports** (`osconfig.googleapis.com/VulnerabilityReport`).
      They are the equivalent of Inspector and state the exact package and fix state.
    - The **OS inventory** (the `OS_INVENTORY` content type on the instance), matched by
      MonitorCloud's own OSV pipeline (`aws_sidescan`: dpkg/rpm comparators, EPSS, KEV,
      exploit sets).
    - There is one row per CVE per instance. Google's row wins, and both sources are kept.
    - **Stated limitation:** VM Manager reports binary package names, and OSV keys Linux
      advisories by source package. So MonitorCloud's own match misses a CVE on a binary
      named differently from its source (`libssl3` from `openssl`). The report has no such
      gap. The note is carried as a scan caveat.
  - **`engine/gcp_checks_vuln.py`** holds four checks:
    - `GCP-VULN-01` (CRITICAL, a KEV CVE installed; WARN "not established" with no bundle);
    - `-02` (HIGH, CRITICAL/HIGH with a fix available);
    - `-03` (MEDIUM, updates pending; owns CIS GCP 4.12, unblocked);
    - `-04` (LOW, no VM Manager data at all: NOT covered, never clean).

    They are project checks over `instances`, `instance_os_inventory` and
    `vulnerability_reports`, joined by the instance's numeric id or name. 360 GCP checks;
    CIS 5.0.0 is 81 by a check, 11 blocked.
  - **The scan now has a graph.** There is a `GceInstance` node per instance (new kind in
    `cnapp_kinds`, `nodes.ts`, `explorer.ts`, console parity) and a `HAS_VULN` edge per
    CVE. The edge is shaped exactly as the AWS side-scan's (`aws_sidescan.to_has_vuln_edges`,
    `scan_source` = `vm-manager`, `os-inventory-osv` or both). So the shared path engine
    scores them unchanged when the access graph joins (next slice).
  - **The bundle reaches the plugin through the request**, in `ScanRequest.vuln_bundle` and
    `ScanSpec.vuln_bundle`. `cnapp_worker.run_scan_job` attaches the hub's bundle for a
    non-AWS scope only, so every AWS spec is byte-identical. `tests/_fake_gcp_ext_vuln.py`
    holds the fixtures and the harness bundle (one OSV record, one KEV CVE).
  - **The AWS goldens moved by one field again** (`crosswalk_version`). The CIS-GCP
    description now says 81 by a check and 11 blocked.
- **Phase 2, GCP slice 4 (the access graph and the toxic paths):** done. `engine/gcp_graph.py`
  is built on the three shared engines and extends the vulnerability graph.
  `GCP-PATH-01..08` are evaluated by the graph, not per record (`gcp_checks` merges
  `gcp_graph.DEFS` after the per-record validation). 368 GCP checks.
  - **Exposure** (`cnapp_exposure`): an external address AND the firewall admitting a port
    from an internet-covering range, judged per interface and per address family (R-46).
    - Hierarchical policies are read first: the organization, then each folder down the
      chain. Then come the network's policies and VPC rules, in the network's
      `networkFirewallPolicyEnforcementOrder`. VPC rules come first unless it says
      `BEFORE_CLASSIC_FIREWALL`. If the scan does not have the order, the result is
      undetermined where the two disagree (R-45).
    - The lowest priority number wins. Deny wins a tie. `goto_next` passes down. If
      nothing matches, the result is the implied deny (`decide`).
    - A rule is matched by its tags or service accounts and by its network's project AND
      name, never the name alone. A `targetSecureTags` rule is undetermined, because tag
      bindings are not in CAI.
    - A policy whose rules are not stated makes the exposure undetermined. That is a WARN
      on every path through the instance, never a PASS.
    - Public serverless is a public invoker AND open ingress. A public control plane is
      one with no authorized networks or 0.0.0.0/0.
  - **Identity** (`cnapp_access`): capabilities per role come from `includedPermissions` for
    custom roles (`PERMISSION_CAPS`) and from `PREDEFINED_CAPS` for predefined ones.
    - **A predefined role absent from the table is UNDETERMINED.** The path through it is
      a WARN naming the role, never a PASS and never an invented FAIL. Add the role to the
      table with its capabilities (or `_NONE`). Do not make a guess wider.
    - A binding covers a project when its node is the project or an ancestor. A condition
      downgrades the edge.
    - IAM deny policies are read (`gcp_reads` `deny_policies`, see below). Where they
      could not be read, the decision carries that layer as UNREADABLE (the messages say
      so).
    - `iam.disableServiceAccountKeyCreation` enforced on the project or its nearest
      ancestor removes the key-creation edge. It is a ceiling that provably removes it.
    - Act-as escalates only with a deploy permission. Editor assumes every account in the
      project.
    - **A grant to `allUsers` / `allAuthenticatedUsers` belongs to the public only.** It is
      drawn from the `GcpAnyUser` entry and never added to every identity. Otherwise no
      workload's own roles could be judged.
  - **Data**: classification is by the shared label vocabulary
    (`aws_deepplane.is_crown_jewel_by_tags` over labels).
    - Three things are direct terminals: a public bucket, a public dataset and a Cloud SQL
      address authorizing the internet.
    - A bucket is public by binding or ACL, unless public access prevention is enforced on
      the bucket, or, for `inherited`, by the organization policy GCP-ORG-06 reads. Not
      established is a WARN (R-48).
    - `CAN_READ_DATA` edges go to classified stores only.
  - **Rows**:
    - #1, #3, #6 are decided by reachability per exposed workload: FAIL per admin reached,
      PASS when its account reaches none, WARN when undetermined.
    - #2 is per classified store reached, plus a PASS per exposed workload whose account
      reads none.
    - #4, #7 are per public store.
    - #5 is per provider.
    - #8 is per hierarchy node that carries IAM. An inherited binding is reported on the
      node that holds it.

    Every FAIL/WARN/PASS is a row, so the conformance suite's PASS-and-FAIL rule holds for
    path checks too.
  - **The gate** (`tests/test_gcp_gate.py` over `tests/_synthetic_gcp.py`): all eight paths
    are planted as INPUTS, each in a project of its own, beside 29 decoys with one link
    broken. The gate requires four things:
    - the FAIL rows equal the planted set exactly over 12 seeds;
    - no path check is undetermined;
    - every ranked path ends in a planted project;
    - repairing the broken link of a decoy plants its path.

    The gate reclassified one shape while being built: an account that is owner of ANOTHER
    project is a cross-project path, not a decoy.
  - **Not drawn yet.** These are stated, not approximated:
    - L7 fronts (a backend service's members are not in CAI, so a load balancer never
      exposes an instance here);
    - Cloud Armor and IAP;
    - IAM deny policies;
    - group membership (a group holding a role is not expanded);
    - human principals (no internet entry);
    - Cloud Scheduler / Dataflow / Composer deploy-as;
    - domain-wide delegation;
    - §6.2's leaked-key and GKE RBAC paths.
  - New kinds: `GcpServiceAccount`, `GcpWorkloadIdentityProvider`, `GcpAnyUser`, `CloudRunService`,
    `CloudFunction`, `GkeCluster`, `GcsBucket`, `BigQueryDataset`, `CloudSqlInstance`,
    `GcpSecret` in `cnapp_kinds`, `nodes.ts`, `explorer.ts` and the console parity list. New
    family `wif_providers` (`iam.googleapis.com/WorkloadIdentityPoolProvider`).
- **Phase 2, GCP slice 5 (Security Command Center detections, the first bought signal):** done.
  `engine/gcp_cdr.py` and the `/scopes/{uid}/detections|incidents` routes.
  - **PUSH-only, no SDK.** The operator exports Security Command Center findings to Pub/Sub
    (the standard continuous export) and posts them as bare `Finding` objects or
    `NotificationMessage` envelopes with `source="scc"`. Nothing here calls Google.
    `cnapp_signals.SOURCES["scc"] = "gcp"`.
  - **The join is the id.** A finding's `resourceName` is a Cloud Asset Inventory full name,
    which is how the GCP graph keys its nodes. A service account resource maps to its
    identity node. A resource the scope's graph does not hold is `unmapped`. It is never
    attached to another scope's node and never dropped. Only ACTIVE and unmuted findings
    are taken.
  - **Escalation with the GCP vocabulary.** `compute_verdicts` folds `THREAT_ON` (the AWS
    plane's edge, never a hop) and re-runs `cnapp_correlate` over every project admin and
    classified store. The verdict rows are shaped as `aws_cdr`'s, so the detection store,
    the incident routes and the console read them unchanged. `PlatformService._detection_verdicts`
    picks the engine by the scope's provider (`cnapp_ref.provider_of_scope`).
  - **A source belongs to a cloud.** `ingest_detection` refuses GuardDuty on a GCP scope and
    SCC on an AWS account with a 400. It does not store them as unmapped rows.
  - **The normaliser's reads are checked against the vendored `securitycenter.v1` document**
    (`_gcp_discovery.EXTRA_DOCUMENTS`). This is the same reference the inventory checks are
    checked against.
  - Not done: Artifact Analysis (no CAI type; an SDK read later) and a pull of SCC findings.
    The pull needs `google-cloud-securitycenter`, a D15 amendment that is the owner's
    decision.
- **Phase 2, GCP slice 6 (the reads beyond Cloud Asset Inventory):** done. `engine/gcp_reads.py`,
  `engine/gcp_checks_governance.py`, `providers/gcp_client.ApiReadSource`. 373 GCP checks;
  CIS 5.0.0 is 84 by a check (78 covered, 6 narrowed), 8 blocked, 1 process.
  - **The declaration is the allowlist.** `gcp_reads.READS` names three GETs:
    - the effective organization policy (`orgpolicy.googleapis.com`, `orgpolicy.policy.get`);
    - a project's Access Approval settings (`accessapproval.googleapis.com`,
      `accessapproval.settings.get`);
    - the Workspace directory's users (`admin.googleapis.com`, the read-only directory
      scope).

    `ApiReadSource` (google-auth's `AuthorizedSession`) sends a read only when its name is
    declared and every parameter matches its pattern. A project is digits. A constraint is
    one the organization-policy checks judge. A customer is `my_customer` or a `C…` id.
    The read goes to the host the environment registers for the read's role, never to a
    literal. 401/403 → `ReadDenied` naming the permission, 429/5xx → retried then
    `ReadThrottled`, 400/404 → `ReadUnavailable`. **To add a read:** declare it in `READS`,
    script it in `tests/_fake_gcp_ext_reads.FakeReads`, vendor its schema
    (`_gcp_discovery.EXTRA_DOCUMENTS`).
  - **Recorded on the snapshot** (`Snapshot.reads`, `Snapshot.partial`): one row per target,
    item or gap. A read that answered for nothing is a gap, and the coverage ledger
    carries it with its permission. A partial read says how many targets it missed. A read
    that did not run (no source on the session, the live validator today) leaves its
    checks WARN, saying what would make it run.
  - **The effective organization policy settles "not established".**
    `gcp_checks_org.verdict_from_set_policies` is the set-policy walk. It is not named
    `set_*`, because the D11 mutation guard reads that prefix as a write. Where the walk
    decides nothing, the check reads the recorded `getEffectivePolicy` row and judges it
    through `effective_verdict`. Each unconditioned v2 rule becomes a v1 policy. A spec
    with no rule is the constraint's default. A rule under a condition decides nothing.
    Only the "not established" targets are read.
  - **The Workspace directory is opt-in per connection**: `trust_binding.workspace_customer_id`
    and `workspace_admin_subject` on a service-account key connection. This is domain-wide
    delegation. Federation cannot delegate, and there the opt-in is ignored.
    - `GCP-GOV-02` judges 2-step verification per organizational unit (CIS 1.3).
    - `GCP-GOV-03` judges a super administrator who also holds a Cloud administrative role
      (CIS 1.1.2).
    - `GCP-GOV-01` judges Access Approval enrollment (CIS 2.16).
    - 1.1.1, 1.4 and 2.2 stay blocked, because the directory API does not state them.
      2.15 Access Transparency has no API.
  - **VPC Service Controls** as inventory (`access_policies`, `access_levels`,
    `service_perimeters`): `GCP-VPCSC-01` is a classified store in no enforced perimeter
    restricting its service. `GCP-VPCSC-02` is a dry-run-only perimeter. The graph counts
    a perimeter as a CONDITION:
    - an outside identity's read of a store inside one is conditioned;
    - a public bucket or dataset inside one is decided by the perimeter's ingress rules
      (see "Role-precise deny and VPC Service Controls ingress" below): `GCP-PATH-04`
      FAILs when a rule admits anyone from any origin, WARNs when one admits it only in
      part, and PASSes, saying why, when none does;
    - a Cloud SQL public address is not changed, because a perimeter restricts the API,
      not a TCP connection to the database.
  - The CAI-only invariant became: every check reads at least one CAI listing, and any
    other permission is one `gcp_reads.READS` declares (`tests/test_gcp_checks.py`).
    `tests/test_gcp_reads.py`, `tests/test_gcp_governance.py`; NETWORK.md regenerated.

## From the Phase 2 remainder

- **Phase 2 remainder:** done in part, on branch `feat/phase2-remainder`. It has five
  slices. The roadmap's progress block says what each still leaves out.

  - **GCP onboarding:** `POST /connections/gcp`, `deploy/gcp/terraform`,
    `hub/cnapp_federation.GcpAssertions` (one AWS-signed token supplier per pool provider).
    The provider's allowed audience is stated in the module and equals
    `gcp_token_audience`. **A new read in `gcp_reads.READS` needs a role in the module's
    `read_roles`** (`tests/test_gcp_onboarding.py`). The console form uses the same patterns
    as the hub, and a vitest keeps the two the same.
  - **GKE Workload Identity:** `gcp_graph.parse_gke_member` / `gke_issuer`, `gke_trusts` on
    the service account's node, `BASIS_GKE` in the stitcher. The join is an EQUALITY of
    issuers. Never add the pod-audience condition to a GKE edge. Never expand a
    `principalSet` of the pool, because it is a boundary.
  - **Takeover-prone records (2026-11-25):** `GCP-NET-44` (HIGH), a project check in
    `gcp_checks_network` over `dns_zones`, `dns_record_sets` and `buckets`. A public CNAME
    to `<bucket>.storage.googleapis.com` with a dotless bucket no project in the scope holds
    FAILs. Google: a deleted bucket's name can be reused by anyone, and a dotted name needs
    domain verification, so dotted names and `c.storage.googleapis.com` are not judged. No
    DNS lookup (D34). 384 GCP checks (`engine/gcp_checks.DEFS`, 2026-11-29).
  - **The cloud-platform scope is two checks (review K-7, decided 2026-11-29):**
    - `GCP-VM-02` is the Compute Engine default service account with the scope. It cites
      CIS GCP 4.2, which names that account.
    - `GCP-VM-39` is any other service account with the scope. It cites no CIS number.
    - A CIS citation belongs to a check id (`gcp_cis_map.homes()`), never to a row. So a
      check that is wider than its recommendation is split. Do not cite and explain.
    - The default account is recognised by `gcp_common.is_compute_default_service_account`,
      the suffix `is_default_service_account` already reads. The App Engine default
      account is `GCP-VM-39`'s.
    - An account with the scope and no stated email FAILs `GCP-VM-39` and is WARN on
      `GCP-VM-02`.
    - Terraform decides both. KICS `bc280331` fires for any account, so it is no longer
      mapped (`cnapp_iac_rulemap`). 385 GCP checks.
  - **Google's default Editor grant is INFO on `GCP-IAM-02` (review K-8, decided 2026-11-29):**
    - The grant: `roles/editor` to `<project number>@cloudservices.gserviceaccount.com`,
      the Google APIs Service Agent, on that project's own policy. Google's pages say it
      is granted by default (`gcp_checks_iam.GOOGLE_APIS_AGENT_SOURCE`). It is the only
      agent in Google's service-agent table with `roles/editor`.
    - The address is compared WHOLE against the record's own project number
      (`google_apis_service_agent`). Never match a suffix or a pattern.
    - Still FAIL: another project's agent, a look-alike address, the agent with another
      role, the agent at a folder or organization, every other service agent, and the
      Compute Engine and App Engine default service accounts (they are user-managed).
    - A project record with no project number is WARN, never INFO.
    - A record whose only privileged service account is that agent emits INFO and no
      PASS, so its controls are not counted as passed by that record.
    - To add another agent, read Google's page for it first and record the page and the
      quoted text. An agent no page was read for stays a FAIL.


## Agents (2026-11-29)

- **What is read.** Two Cloud Asset Inventory families, both under `roles/cloudasset.viewer`:
  - `vertex_agent_engines`: `aiplatform.googleapis.com/ReasoningEngine`, Vertex AI Agent Engine;
  - `dialogflow_agents`: `dialogflow.googleapis.com/Agent`. The asset-types page lists it under
    the Dialogflow CX API, so the record follows CX v3 `Agent`.
- **The graph.** `gcp_graph` draws `VertexAgentEngine` and `DialogflowAgent` nodes.
  - An Agent Engine agent with `spec.serviceAccount` has a `HAS_ROLE` edge to that account.
  - With no account, it runs as the Reasoning Engine Service Agent: not decided.
  - With `identityType` `AGENT_IDENTITY`, it runs as its own agent identity: not read.
  - Dialogflow agents are assets only; no identity is claimed.
- **The checks.** Agent Engine is in `_AI_KINDS`, so GCP-AI-21/22 judge each agent, and both
  rest on the `vertex_agent_engines` family.
- **The schemas** are vendored in `tests/gcp_discovery/` (`aiplatform.v1`, `dialogflow.v3`).
- **The agents' own checks** (`gcp_checks_ai`):
  - **GCP-AI-23:** no `encryptionSpec.kmsKeyName`.
  - **GCP-AI-24:** a secret-named `spec.deploymentSpec.env` variable with a literal value
    (`gcp_checks_serverless.secret_env_names`, names only). `secretEnv` is the fix.
  - **GCP-AI-25:** a CX agent with Cloud Logging or interaction logging on and no
    `securitySettings`. The message also counts the redacted intent and form parameters
    (see "Dialogflow parameter redaction" below).
  - gcloud has no command group for Agent Engine or Dialogflow CX, so each fix names the gcloud
    step that exists (`kms keys create`, `secrets create`, `logging buckets update`) and the
    API field.


## IAM deny policies and agent identities (2026-11-29)

- **Deny policies.** `gcp_reads` declares `deny_policies` (list) and `deny_policy` (get, since
  the listing omits the rules). They run at every project and every folder and organization
  above it (`deny_attachments`).
  - `gcp_graph.deny_outcome` decides the deny layer of the edges built from IAM bindings. A
    rule must deny every permission that grants the capability (`_DENY_NAMES`, Google's
    deny-policy form) to the principal (`_deny_principals`) or to everyone, with no
    exception covering it.
  - Edges the deny layer is not decided for keep it unreadable.
  - `deny_note` replaces the old "not read yet" text.
  - The grant is `roles/iam.denyReviewer`, on an organization root only.
- **Agent identities.** `agent_identity` draws an Agent Engine agent's own identity
  (`GcpAgentIdentity`) with the holdings of `principal://EFFECTIVE_IDENTITY` and of
  `principalSet://<trust domain>/*`. A grant to an attribute-based set keeps the agent not
  decided.


## Role-precise deny and VPC Service Controls ingress (2026-11-29)

- **Role-precise deny.** `caps_of` records the roles that grant each capability
  (`cap_roles`). `_deny_sets` then takes what those roles hold, from a custom role's
  includedPermissions or `engine/gcp_role_permissions.ROLE_PERMISSIONS` (generated by
  `tests/_gcp_role_permissions_refresh.py`). An unknown role falls back to every permission of
  the capability.
- **Ingress.** `gcp_checks_governance.perimeter_ingress` and `gcp_graph`'s `ingress_verdict`
  read the enforced perimeter's ingressPolicies:
  - **open:** ANY_IDENTITY from accessLevel "*" to the service (or "*") with method "*",
    and to the project, an ancestor or "*". The edge is unconditioned.
  - **conditioned:** the same from an access level, to some methods, or through roles.
  - **closed:** no such rule. There is no internet edge, and GCP-PATH-04 is a PASS that says
    why.


## Outside identities through ingress, and Dialogflow parameter redaction (2026-11-29)

- **Outside identities.** `gcp_graph`'s `ingress_verdict(perim, project, service, member)`
  decides a rule for one IAM v1 member: ANY_IDENTITY, the member in `identities`,
  ANY_SERVICE_ACCOUNT for `serviceAccount:` and ANY_USER_ACCOUNT for `user:`. A `group:` in
  `identities` gives "cond", because its members are not read. `read_edge` uses it when the
  identity's home project is outside the store's perimeter:
  - "open" makes the read unconditioned;
  - "cond" and "closed" leave it conditioned, unless a perimeter bridge connects the two
    projects (see "Perimeter bridges" below). "Closed" adds why no bridge applies.

  The edge carries `perimeter` and `ingress` (the why). A conditioned public edge carries
  `ingress` too.
- **Dialogflow parameter redaction.** `gcp_reads` declares `dialogflow_intents`,
  `dialogflow_entity_types`, `dialogflow_flows` and `dialogflow_pages` (Dialogflow CX v3
  list methods, `dialogflow.<kind>.list`, all in `roles/dialogflow.reader`):
  - `collect_dialogflow` reads only agents that log (`gcp_checks_ai.cx_logging_on`), in
    `global` or a region of `cnapp_endpoints.DIALOGFLOW_REGIONS` (see below);
  - it keeps only names and redact flags (`_slim`);
  - `gcp_checks_ai.bind` gives GCP-AI-25 the snapshot's reads.

  A parameter is redacted when its own `redact` is true, or when its developer entity type
  has `redact` true. Google: "the parameter content is subject to redaction if either
  parameter level redaction or entity type level redaction is enabled". A system entity
  type (`projects/-/...`) has no flag of its own. The vendored discovery document holds the
  four list responses (`tests/_gcp_discovery.EXTRA_DOCUMENTS`).


## Public DNS records (attack surface feature 6)

`engine/gcp_dns.py` is the twin of `engine/azure_dns`. It lists the A, AAAA and CNAME records of every public
Cloud DNS zone (families `dns_zones` and `dns_record_sets`, from Cloud Asset Inventory), and the public addresses and
host names the scan holds. `engine/cnapp_outward` joins them across every scan.

## Perimeter bridges, regional Dialogflow agents, why a hop is conditional (2026-11-29)

- **Perimeter bridges.** `gcp_checks_governance.bridges_by_project` maps a project to the
  enforced bridges (`PERIMETER_TYPE_BRIDGE`) that hold it. `perimeters_by_project` no
  longer counts a bridge, which restricts nothing. In `read_edge`, a bridge that holds
  both projects makes the read unconditioned (`bridge` on the edge). Google's rules:
  - a project must belong to a service perimeter before a bridge can connect it;
  - bridges are bidirectional;
  - a project in one perimeter cannot indirectly reach a project in another.

  Otherwise `bridge_note` says why no bridge applies.
- **Regional Dialogflow agents.** `ApiRead.regional` names the parameter that picks a
  regional host. `ApiReadSource.host_for` sends `location=X` to `X-dialogflow`, and
  `global` to `dialogflow`. The host must still be registered.
- **Consent-based redaction.** `_cx_consent` states
  `loggingSettings.enableConsentBasedRedaction` beside the verdict.
- **Why conditioned.** `add_cap_edge(..., why=)` stores the reasons as `why_conditioned`
  when the edge ends up conditioned. A conditional deny (DENIES_COND) adds its own.


## Google users and groups in ingress rules (2026-11-29)

- **Users.** `gcp_graph` draws a `GcpUser` node (`user_node`) for every `user:` member that
  holds a role, with that member's role edges. A person's sign-in is not an entry, so no
  ranked path starts at a user and the path checks are unchanged. A user's read from
  outside a perimeter gets no bridge note, because a person has no home project.
- **Groups in ingress rules.** `gcp_reads.group_member_targets` pairs every group an
  enforced ingress rule names with every bound user. `workspace_group_member`
  (`members.hasMember`, direct or nested) answers each pair, under the Workspace opt-in, on a
  credential of its own (`gcp_client.workspace_groups_source`,
  `admin.directory.group.member.readonly`). In `ingress_verdict`:
  - a group that holds the user admits her as if she were named;
  - groups that do not hold her are skipped;
  - a membership not read, or a service account (`hasMember` covers users only), stays
    conditioned with why.
- A refused token (`google.auth.exceptions.RefreshError`) is a `ReadDenied` in
  `ApiReadSource._fetch`, never an unhandled error.
