# Multi-cloud: Azure

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

- **Phase 1** is built in slices. The roadmap's Phase 1 table lists them.

  - **Azure slice 1:** done and merged.
    - `providers/azure_client.py` is the only place an Azure SDK object is built. Credentials are
      explicit. The cloud is passed explicitly, never taken from the ambient `AZURE_CLOUD`. The
      authority is pinned with MSAL instance discovery off. The endpoint is checked against
      `cnapp_endpoints`.
    - `engine/azure_inventory.py` collects a Resource Graph snapshot, with every gap named.
    - `engine/azure_checks.py` holds 15 `AZ-` checks.
  - **To add an Azure check:** declare a `CheckDef(provider="azure")` in `engine/azure_checks.DEFS`,
    add its evaluator to `CHECKS`, and add its query to `azure_inventory.QUERIES` if it reads a new
    family. The fake in `tests/_fake_azure.py` and the conformance harness in
    `tests/test_azure_plugin.py` run it.
  - **Azure slice 2:** done and merged.
    - Schema v28 adds `scope_jobs`, and `heartbeat_at` on every scan job.
    - `POST /scopes/{uid}/scans` queues a scan. The worker runs it through the plugin's
      `open_session`, which asserts the token's tenant, and stores the result per scope.
    - Jobs are leased. `cnapp_worker._lease` renews them, and `cnapp_registry.reap_stale` fails
      one whose lease has run out. So a dead worker no longer leaves an account stuck.
  - **No test may reach the network.** `tests/conftest.py` refuses every non-loopback lookup and
    connection. Use the fakes. Never use a real credential.
  - **Azure slice 4:** done and merged. It reads Entra ID through Microsoft Graph.
    - `providers/azure_client.GraphSource` uses azure-core's pipeline, not msgraph-sdk. See the D15
      note.
    - `engine/azure_directory.py` is the collector.
    - `engine/azure_entra.py` holds nine `AZ-ENT-` checks.
    - The directory is read on a connection's root scope only.
  - **Azure slice 5:** done, on branch `feat/phase1-azure-5`. `engine/azure_graph.py` builds the access
    graph. Exposure is on `cnapp_exposure`, access is on `cnapp_access`, and paths are on
    `cnapp_correlate` with the Azure vocabulary. It reports toxic path #1 as `AZ-PATH-01`. New Azure
    node kinds must also go in `tests/test_console_node_parity.KNOWN_KINDS` and
    `frontend/src/lib/nodes.ts`.
  - **Azure slice 3:** done offline, on branch `feat/phase1-azure-3` (built on slice 5).
    - Admin consent is bound by a single-use `state` (`hub/cnapp_consent.py`, schema v29).
    - The keyless AWS-signed assertion is in `hub/cnapp_federation.py`.
    - The route is `POST /connections/{id}/validate`.
    - The customer IaC is in `deploy/azure`.
    - `tests/test_azure_iac.py` derives the modules' Graph permissions from
      `engine/azure_directory.QUERIES`. A new Graph query that needs a new permission must be granted
      in both Terraform modules.

  - **Azure onboarding console page:** done, on branch `feat/phase1-azure-onboarding-console`.
    - The files are `routes/CloudConnections.tsx` (`/connections`), `routes/AzureConsentReturn.tsx`
      (`/onboarding/azure`, the consent redirect target) and `api/connections.ts`.
      `api/connections.ts` has no sample fallback and sends `X-Workspace-Id` on every call.
    - Its logic is in `lib/azureOnboarding.ts` (vitest).
    - The console's own ratchets apply: `lib/cap.test.ts` refuses a literal `.slice(0, N)` that is not
      declared.
    - There is no Node on the host. Run `npm ci && npm test && npm run lint && npm run build` in a
      `node:22-alpine` container over a copy of `frontend/`.

  - **Azure paths, resource plane:** done, on branch `feat/phase1-azure-paths`.
    - `engine/azure_graph.py` adds AZ-PATH-02 (listKeys -> shared-key storage), -04 (vaults/write ->
      access-policy vault) and -07 (run-command -> a privileged second VM). Each starts from an
      internet-exposed VM's identity.
    - A role's capability is `_role_grants` over the definition, or a built-in table (Owner/Contributor
      grant all, Reader none). Otherwise it is UNDETERMINED, which gives a WARN.
    - #2/#4 are reachability findings. They are data terminals the engine will not score without a
      CVE. #1/#7 go through the engine.
    - New kinds: AzureStorageAccount / AzureKeyVault (marked as most sensitive data by a prop).
    - Tests: `tests/test_azure_paths_resource.py`.
  - **Azure paths, identity plane:** done, on branch `feat/phase1-azure-entra-paths`.
    - AZ-PATH-03 is a service principal with an escalating Graph permission -> Global Admin ->
      elevated access. The service principal is controlled through an exposed workload, a long-lived
      secret or a non-admin owner.
    - AZ-PATH-06 is a federated credential admitting `pull_request` or a claims-matching expression,
      on an identity that reaches Owner.
    - Both exist only where the directory is read (root scope).
    - `engine/azure_directory.py` adds the service-principal listing and per-object reads (app
      federated credentials, owners).
    - Tests: `tests/test_azure_paths_identity.py`.
  - **Azure path #8, public data:** done, on branch `feat/phase1-azure-exposure`.
    - `engine/azure_public_data.py` decides whether a blob container serves anonymous reads, from three gates on `cnapp_exposure`. It reports `AZ-STG-06` (HIGH) for any public container, and `AZ-PATH-08` (CRITICAL) when the account carries a classification tag.
    - `AzureBlobContainer` is a direct public terminal, scored by the engine like a public S3 bucket.
    - Containers are listed per account through Resource Manager by `providers/azure_client.BlobContainerSource`, on azure-core with no new package, and only where no account gate is already closed.
    - The Foundry form of #8 is `AZ-AI-01`, a posture check, because a keyed endpoint is not anonymous. The SQL form is not built yet.
    - Tests: `tests/test_azure_public_data.py`.
  - **Azure GA gate, items 1 and 3:** done, on branch `feat/phase1-azure-gate`.
    - `tests/_synthetic_azure.py` plants all eight paths as INPUTS, each in a subscription of its own, beside decoys that each have one link broken. `tests/test_azure_gate.py` requires the FAIL rows to equal the planted set exactly over 16 seeds.
    - **#1 and #7 are decided by reachability** (`azure_graph._admin_routes`). They are never read from the ranked path list, because that list is capped and once dropped real findings.
    - **A VM whose exposure is undetermined** (`maybe`, `_maybe_reach`) is a WARN on every path its identity would make, never only on #1.
    - **NSG rules are judged per interface** (`nsg_evaluate`: destination, ASGs, address family).
    - The regressions from the defect hunt are in `tests/test_azure_hunt.py`. The items it left open are in the roadmap for the owner.
  - **Azure groups and public fronts:** done, on branch `feat/phase1-azure-groups`. These are two of the items the defect hunt left open.
    - `GroupMember.Read.All` is a new consent, and it is the owner's decision. It reads the transitive members of every group that holds an Azure role or a tenant-wide privileged directory role. Paths and Entra checks follow the role to those members.
    - A public load balancer or application gateway is a node of its own (`AzureLoadBalancer`, `AzureApplicationGateway`). Its forwarded ports are judged through the backend's NSGs. Under Virtual Network Manager security admin rules the verdict is undetermined. Tests: `tests/test_azure_groups.py`, `tests/test_azure_fronts.py`.
  - **Azure CIS Foundations:** done (built on the groups branch). Every recommendation of CIS Microsoft Azure Foundations **6.0.0** is decided in `engine/azure_cis_map.py`. There are 91 checks in `engine/azure_cis.py`. `CIS-AZURE` is a native framework.
    - **The edition is 6.0.0** because 7.0.0's numbering is not public. Three public sources agree on 6.0.0's 127. Cite no CIS number the mapping does not hold. Never cite one from the Compute, Database or Storage Services benchmarks, because they have no public list.
    - A check's `CIS-AZURE` key comes from `azure_cis_map.homes()`, never a literal. `tests/test_azure_cis_map.py` keeps the map, the checks and `docs/CIS_AZURE_BENCHMARK.md` (GENERATED: `python scripts/cis_azure_benchmark.py`) in agreement.
    - **Settings Resource Graph does not index are read through `engine/azure_arm.READS`.** It is the allowlist `providers/azure_client.ArmReadSource` enforces. To add one: declare the read (suffix, an api-version read from azure-rest-api-specs, the `.../read` action), script it in `tests/_fake_azure.FakeArm`, and name it in the check's `needs`. A read that never ran is a gap, never an empty answer.
    - The User Access Administrator id was wrong (`...4fb4-a5c3-7773c4a72abd`) in the access graph and two fixtures. It is Microsoft's `18d7d88d-d35e-4fb5-a5c3-7773c20a72d9` now.
    - An adversarial review's 9 defects and 6 smaller ones are fixed and pinned at the end of `tests/test_azure_cis.py`. NSG rules are judged per address family. An alert narrowed by any other condition does not count.
  - **Takeover-prone records (2026-11-25):** `AZ-DNS-01` (HIGH) in `engine/azure_dns.py`,
    run by `azure_checks.evaluate` beside the CIS and AI checks. A public CNAME to
    `<app>.azurewebsites.net` (apps and deployment slots) or `<account>.blob.core.windows.net`
    that no resource in the scope holds FAILs, the host forms Microsoft's subdomain-takeover
    page lists. Needs `dns_zones`, `webapp`, `webapp_slots` and `storage` read whole; no DNS
    lookup (D34).


## Foundry projects and agent applications (2026-11-29)

- **Projects.** The Resource Graph query `ai_project` reads
  `microsoft.cognitiveservices/accounts/projects` (the `resources` table indexes it). A project
  is an AI asset (`AzureAIFoundryProject`) whose managed identity AZ-AI-13/14 follow.
- **Agent applications.** The ARM read `ai_agent_applications` is `GET <project>/applications`
  at 2025-12-01, the first stable Microsoft.CognitiveServices version with it. Its action is
  `.../projects/applications/read`, which Reader carries.
  - Each application is an `AzureAgentApplication` node.
  - It has a `HAS_ROLE` edge to each identity it states with a principal id
    (`agentIdentityBlueprint`, `defaultInstanceIdentity`). The identity is an
    `EntraAgentIdentity`, or an `AzureManagedIdentity` when its kind is `Managed`.
  - AZ-AI-13/14 judge it by reachability.
  - An application with no principal is NOT EVALUATED. So is a project whose applications
    were not read or failed (its row is under `<project>/applications`).
- **Not read.** `listAgents` is a POST action Reader does not carry. Agents not published in an
  application are data plane only.
- **The reader.** `providers/azure_client._parent_is` accepts a child resource type: the
  namespace and every type segment.
- **The field guard.** `tests/test_azure_field_shapes.py` resolves every property the checks
  read off a Resource Graph record against the Resource Manager specifications, vendored by
  `tests/_azure_arm_refresh.py` into `tests/azure_schemas/arm.json` at a pinned commit.
  `tests/_azure_arm_schemas.ROOTS` names each type's file and definition. `NO_SPEC` gives the
  reason for each type no REST specification defines. The answers to Resource Manager reads
  are not covered yet.


## PIM eligibility and agent deployments (2026-11-29)

- **Azure role eligibility.** The ARM read `rbac_eligibility` is one GET per subscription:
  `.../providers/Microsoft.Authorization/roleEligibilityScheduleInstances` at 2020-10-01.
  Resource Graph does not index eligibility.
  - `azure_graph._eligible_assignments` makes each instance a record of type
    `ELIGIBLE_TYPE`, with Resource Manager's own properties.
  - `_privesc_edges` treats one like an ABAC condition, so its edge is conditioned.
  - `_group_qualifier` says, on a PASS, when eligibility was not read.
- **Entra eligibility.** The Graph query `role_eligibility` reads
  `/roleManagement/directory/roleEligibilityScheduleInstances` under
  `RoleManagement.Read.Directory`. `azure_entra._ga_count` reports eligible Global
  Administrators beside the active count. Its verdict stays on active holders.
- **The Owner count.** AZ-RBAC-05 (`azure_cis._eligible_owners`) reports eligible Owners
  beside the active ones, or why they are not known.
- **Agent deployments.** The ARM read `ai_agent_deployments` runs under each agent
  application. `ArmRead.parent_kind` names the type of a parent that is another read's
  items. The application node carries `deployments` and `running`, or `deployments_why`.
- **The field guard's reach.**
  - `tests/_azure_arm_schemas.ARM_ROOTS` gives each Resource Manager read its definition at
    its own api-version.
  - `SOURCE_ROOTS` covers the blob container listing.
  - The static sweep reads the resource modules' literal keys, against every vendored Azure
    schema.


## Deny assignments, data-plane roles, activation rules (2026-11-29)

- **Deny assignments.** The ARM read `deny_assignments` runs per subscription.
  `azure_graph._deny_outcome` decides the deny layer of each `CAN_PRIVESC_TO` edge:
  - **DENIES:** an unconditioned deny that names the principal, or everyone (an empty GUID of
    type SystemDefined), excludes it not, covers the subscription, and denies
    `roleAssignments/write`;
  - **DENIES_COND:** a conditioned one;
  - **UNREADABLE:** a deny aimed at a group, or deny assignments not read.

  `_deny_note` says on a FAIL when they were not read.
- **Data-plane roles.** The capabilities `blob_read` (any storage account) and
  `kv_secret_read` (RBAC-mode vaults) are matched on dataActions (`_role_grants_data`). The
  built-in GUIDs stand in when a definition is not in the snapshot. An ABAC condition, or
  eligibility, conditions the edge.
- **Activation rules.** The ARM read `rbac_activation_rules` per subscription.
  `_activation` puts `eligible_roles` and `activation` (approval, MFA, justification, ticket,
  authentication context) on an eligible edge.
- **Eligible group roles.** `_expand_groups` follows eligible group assignments too, and the
  plugin passes their group ids to the directory read.


## Deny on every edge, more data roles, members below the root (2026-11-29)

- **Deny on every edge.** `_capability_edges` decides each capability edge through the
  role-assignment and deny-assignment layers, the way `_privesc_edges` does.
  `_deny_outcome(..., actions, target=, data=)` requires every action that grants the
  capability to be denied, at a scope that covers the target resource.
- **Data roles.** `file_read`, `queue_read` and `table_read` join `blob_read` and
  `kv_secret_read`. The built-in GUIDs were derived from Microsoft's role definitions by
  matching each data action.
- **Members below the root.** `AzureSession.member_source` (a Graph source below the root
  scope) and `azure_directory.collect_group_members` read only the members of the groups
  that hold a role. `analyze(..., memberships=)` uses them only in `_expand_groups`.
