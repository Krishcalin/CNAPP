# Multi-cloud: Azure

Moved out of `CLAUDE.md` word for word. `CLAUDE.md` holds the rules every task needs.

- **Phase 1** is built in slices; the roadmap's Phase 1 table lists them.

  - **Azure slice 1:** done and merged. `providers/azure_client.py` is the only
    place an Azure SDK object is built: explicit credentials, the cloud passed explicitly (never the
    ambient `AZURE_CLOUD`), the authority pinned with MSAL instance discovery off, and the endpoint
    checked against `cnapp_endpoints`. `engine/azure_inventory.py` collects a Resource Graph snapshot,
    with every gap named. `engine/azure_checks.py` holds 15 `AZ-` checks.
  - **To add an Azure check:** declare a `CheckDef(provider="azure")` in `engine/azure_checks.DEFS`,
    add its evaluator to `CHECKS`, and add its query to `azure_inventory.QUERIES` if it reads a new
    family. The fake in `tests/_fake_azure.py` and the conformance harness in
    `tests/test_azure_plugin.py` exercise it.
  - **Azure slice 2:** done and merged. Schema v28: `scope_jobs`, and
    `heartbeat_at` on every scan job. `POST /scopes/{uid}/scans` queues a scan; the worker runs it
    through the plugin's `open_session` (which asserts the token's tenant) and stores the result per
    scope. Jobs are leased: `cnapp_worker._lease` renews them, and `cnapp_registry.reap_stale` fails
    a lapsed one, so a dead worker no longer strands an account.
  - **No test may reach the network.** `tests/conftest.py` refuses every non-loopback lookup and
    connection. Use the fakes; never a real credential.
  - **Azure slice 4:** done and merged. Entra ID through
    Microsoft Graph: `providers/azure_client.GraphSource` (azure-core's pipeline, not msgraph-sdk; see
    the D15 note), `engine/azure_directory.py` (the collector) and `engine/azure_entra.py` (nine
    `AZ-ENT-` checks). The directory is read on a connection's root scope only.
  - **Azure slice 5:** done, on branch `feat/phase1-azure-5`. `engine/azure_graph.py` builds the access
    graph (exposure on `cnapp_exposure`, access on `cnapp_access`, paths on `cnapp_correlate` with the Azure
    vocabulary) and reports toxic path #1 as `AZ-PATH-01`. New Azure node kinds must also go in
    `tests/test_console_node_parity.KNOWN_KINDS` and `frontend/src/lib/nodes.ts`.
  - **Azure slice 3:** done offline, on branch `feat/phase1-azure-3` (built on slice 5). Admin consent bound
    by a single-use `state` (`hub/cnapp_consent.py`, schema v29), the keyless AWS-signed assertion
    (`hub/cnapp_federation.py`), `POST /connections/{id}/validate`, and the customer IaC in `deploy/azure`.
    `tests/test_azure_iac.py` derives the modules' Graph permissions from `engine/azure_directory.QUERIES`:
    a new Graph query that needs a new permission must be granted in both Terraform modules.

  - **Azure onboarding console page:** done, on branch `feat/phase1-azure-onboarding-console`.
    `routes/CloudConnections.tsx` (`/connections`), `routes/AzureConsentReturn.tsx` (`/onboarding/azure`,
    the consent redirect target) and `api/connections.ts`, which has no sample fallback and sends
    `X-Workspace-Id` on every call. Its logic is in `lib/azureOnboarding.ts` (vitest). The console's own
    ratchets apply: `lib/cap.test.ts` refuses a literal `.slice(0, N)` that is not declared.
    There is no Node on the host: run `npm ci && npm test && npm run lint && npm run build` in a
    `node:22-alpine` container over a copy of `frontend/`.

  - **Azure paths, resource plane:** done, on branch `feat/phase1-azure-paths`. `engine/azure_graph.py`
    adds AZ-PATH-02 (listKeys -> shared-key storage), -04 (vaults/write -> access-policy vault) and -07
    (run-command -> a privileged second VM), each from an internet-exposed VM's identity. A role's
    capability is `_role_grants` over the definition, or a built-in table (Owner/Contributor grant all,
    Reader none) else UNDETERMINED -> WARN. #2/#4 are reachability findings (data terminals the engine
    will not score without a CVE); #1/#7 go through the engine. New kinds AzureStorageAccount /
    AzureKeyVault (crown by prop). Tests: `tests/test_azure_paths_resource.py`.
  - **Azure paths, identity plane:** done, on branch `feat/phase1-azure-entra-paths`.
    AZ-PATH-03 (a service principal with an escalating Graph permission -> Global Admin ->
    elevated access, controlled through an exposed workload, a long-lived secret or a
    non-admin owner) and AZ-PATH-06 (a federated credential admitting `pull_request` or a
    claims-matching expression, on an identity that reaches Owner). Only where the directory
    is read (root scope). `engine/azure_directory.py` adds the service-principal listing and
    per-object reads (app federated credentials, owners). Tests:
    `tests/test_azure_paths_identity.py`.
  - **Azure path #8, public data:** done, on branch `feat/phase1-azure-exposure`.
    - `engine/azure_public_data.py` decides whether a blob container serves anonymous reads, from three gates on `cnapp_exposure`. It reports `AZ-STG-06` (HIGH) for any public container, and `AZ-PATH-08` (CRITICAL) when the account carries a classification tag.
    - `AzureBlobContainer` is a direct public terminal, scored by the engine like a public S3 bucket.
    - Containers are listed per account through Resource Manager by `providers/azure_client.BlobContainerSource`, on azure-core with no new package, and only where no account gate is already closed.
    - The Foundry form of #8 is `AZ-AI-01`, a posture check, because a keyed endpoint is not anonymous. The SQL form is not built yet.
    - Tests: `tests/test_azure_public_data.py`.
  - **Azure GA gate, items 1 and 3:** done, on branch `feat/phase1-azure-gate`.
    - `tests/_synthetic_azure.py` plants all eight paths as INPUTS, each in a subscription of its own, beside one-link-broken decoys. `tests/test_azure_gate.py` requires the FAIL rows to equal the planted set exactly over 16 seeds.
    - **#1 and #7 are decided by reachability** (`azure_graph._admin_routes`), never read off the ranked path list: that list is capped and once dropped real findings.
    - **A VM whose exposure is undetermined** (`maybe`, `_maybe_reach`) is a WARN on every path its identity would make, never only on #1.
    - **NSG rules are judged per interface** (`nsg_evaluate`: destination, ASGs, address family).
    - The hunt's regressions are in `tests/test_azure_hunt.py`; its residuals are in the roadmap for the owner.
  - **Azure groups and public fronts:** done, on branch `feat/phase1-azure-groups`. Two of the hunt's residuals.
    - `GroupMember.Read.All` (a new consent, the owner's call) reads the transitive members of every group that holds an Azure role or a tenant-wide privileged directory role; paths and Entra checks follow the role to them.
    - A public load balancer or application gateway is a node of its own (`AzureLoadBalancer`, `AzureApplicationGateway`), its forwarded ports judged through the backend's NSGs. Under Virtual Network Manager security admin rules the verdict is undetermined. Tests: `tests/test_azure_groups.py`, `tests/test_azure_fronts.py`.
  - **Azure CIS Foundations:** done (built on the groups branch). Every recommendation of CIS Microsoft Azure Foundations **6.0.0** decided in `engine/azure_cis_map.py`; 91 checks in `engine/azure_cis.py`; `CIS-AZURE` is a native framework.
    - **The edition is 6.0.0** because 7.0.0's numbering is not public; three public sources agree on 6.0.0's 127. Cite no CIS number the mapping does not hold, and never one from the Compute, Database or Storage Services benchmarks (no public list).
    - A check's `CIS-AZURE` key comes from `azure_cis_map.homes()`, never a literal. `tests/test_azure_cis_map.py` holds the map, the checks and `docs/CIS_AZURE_BENCHMARK.md` (GENERATED: `python scripts/cis_azure_benchmark.py`) together.
    - **Settings Resource Graph does not index are read through `engine/azure_arm.READS`.** It is the allowlist `providers/azure_client.ArmReadSource` enforces. To add one: declare the read (suffix, an api-version read from azure-rest-api-specs, the `.../read` action), script it in `tests/_fake_azure.FakeArm`, and name it in the check's `needs`. A read that never ran is a gap, never an empty answer.
    - The User Access Administrator id was wrong (`...4fb4-a5c3-7773c4a72abd`) in the access graph and two fixtures; it is Microsoft's `18d7d88d-d35e-4fb5-a5c3-7773c20a72d9` now.
    - An adversarial review's 9 defects and 6 smaller ones are fixed and pinned at the end of `tests/test_azure_cis.py`. NSG rules are judged per address family; an alert narrowed by any other condition does not count.
