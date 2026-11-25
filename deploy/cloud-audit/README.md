# Feeding Azure and Google Cloud audit logs to MonitorCloud

MonitorCloud reads CloudTrail through its own read-only role. Azure and Google Cloud give
their control-plane audit logs only through a streaming export. So here the customer runs a
small forwarder that **pushes** the records to the hub. The hub then does three things:

- it runs the cloud's detection rule pack over the records;
- it adds each detection to the scope's attack-path graph with that cloud's own engine;
- it keeps the verdict rows.

**It never stores a record**, because a record can carry a request body, a token's claim set
or a user agent.

Traffic is outbound from your cloud and **inbound to your own hub**. The hub makes no new
outbound call. Zero telemetry still holds (`NETWORK.md`).

| Cloud | Source | Export | Forwarder | Scope to post to |
|---|---|---|---|---|
| Azure | `azure-activity` | Diagnostic Settings → Event Hubs (Activity Log, Key Vault `AuditEvent`) | [`azure/forwarder.py`](azure/forwarder.py), a Container Apps job; [`azure/setup.sh`](azure/setup.sh) | the subscription's scope, or the connection's root scope |
| Azure | `entra` | Diagnostic Settings (tenant) → Event Hubs (`SignInLogs`, `NonInteractiveUserSignInLogs`, `AuditLogs`) | the same forwarder | the connection's **root** scope only (the one whose scan reads the directory) |
| Google Cloud | `gcp-audit` | Log Router sink → Pub/Sub topic → **pull** subscription | [`gcp/forward.sh`](gcp/forward.sh), a Cloud Run job; [`gcp/setup.sh`](gcp/setup.sh) | the organization, folder or project scope |

Both forwarders are **reference recipes**. MonitorCloud's tests check the contract they post
to. The tests do not check a run against a live Event Hubs namespace or Pub/Sub subscription.

## The contract

```http
POST /api/scopes/<scope uid>/cloud-audit
Authorization: Bearer <an ingest-tier token, read from Key Vault / Secret Manager>
Content-Type: application/json

{
  "source": "azure-activity" | "entra" | "gcp-audit",
  "window": {"start": 1793000000, "end": 1793000330, "complete": true},
  "events": [ ... ]
}
```

- **The token is a secret.** Both recipes read it from the cloud's secret store at run time
  (`secretref:` on Container Apps, `--set-secrets` on Cloud Run). The setup scripts take
  it on stdin. It is never in a file, an image or a command line.
- **`events`** may hold the records as the export wrote them. The accepted forms are:
  - an Event Hubs message body `{"records": [...]}`;
  - a Pub/Sub push body `{"message": {"data": <base64>}, "subscription"}`. Security Command
    Center findings already arrive in this envelope (`engine/gcp_cdr`);
  - a pull `ReceivedMessage`;
  - a Logging `entries.list` page;
  - a Graph list page `{"value": [...]}`;
  - bare records.

  If one Pub/Sub message does not decode, the hub refuses the whole batch (400). So nothing
  is acknowledged and Pub/Sub delivers it again.
- **At most 50,000 records per batch**, counted after the wrappers are opened. A request
  body over 64 KB inside a record is not parsed (the rule that needed it says so).
- **A window is at most 24 hours, ends no later than the hub's clock plus five minutes, and
  begins no more than 30 days back.** Anything else is a 400 that records nothing. So one
  batch cannot declare years of coverage, and a wrong forwarder clock is seen at once.
- **A re-sent record never lowers its detection.** A detection is one record and one rule.
  If a later copy states a less severe fact, the detection keeps the severity already stored.
- **Ingest tier.** An `ingest` token can post. `auditor` can read the coverage. Another
  workspace gets 404.
- **The source must belong to the scope's cloud.** `gcp-audit` on an Azure scope, or
  `entra` on a scope that is not the connection's root, is a 400 that says where to post.

## The window, and why a gap is never "no detections"

`window` is the time span the batch **declares it covers**. `complete: true` is your
forwarder's statement that every record delivered in that span is in the batch. Both recipes
declare the delivery span since the previous run, plus 30 s of overlap, which the hub merges. They
say `complete` only when they read the subscription, or every Event Hubs partition, to the
end. A run that hit its record limit says `complete: false`. An **empty batch is a sign that
the forwarder is running**. Post it. If you do not, a window with no records is read as a gap.

The hub records the window as complete only if it could also read and place every record.
One malformed record, or one record it could not place against the scope, makes the window
partial.

`GET /api/scopes/<scope uid>/cloud-audit` states, per source:

- `unread`: no batch was ever pushed. Nothing is established, and an empty detection list
  means the hub has not looked.
- `read` over `[start, end]`: the latest contiguous run of complete windows. Outside it,
  and in every listed `gaps` entry, nothing was read.
- `partial`: a window not declared complete (or not readable) after the last complete run.
  A detection the feed holds is still valid. If there is no detection, that proves nothing.

The view reads the 5,000 most recent windows per source and says how many older ones it
left out. Coverage is per feed, not per rule. The ingest response counts, per rule, the
records it recognised but could not judge. These are `undetermined`. One example is a
role-assignment write whose export carries no request body.

## Placement: another scope's record is never folded

Before any rule runs, every record is placed against the scope it was posted to:

- **Activity Log**: by the subscription in its `resourceId`. On a subscription scope, another
  subscription is `foreign`. Under a tenant or management group, a subscription the last
  scan did not draw is `unverified` (it may be new). A tenant-level record has no
  subscription, for example `elevateAccess`. It belongs to the root scope, and it is
  `unverified` when the record names another tenant.
- **Entra**: by the record's `tenantId` against the connection's tenant. A Graph object that
  states no tenant is accepted because the batch says so, and is counted (`unstated_home`).
- **Cloud Audit Logs**: by the project, folder or organization in `logName`, against the
  projects (by id and number) and folders the scope's last scan drew. A project scope that
  has never been scanned can place nothing. Scan it first.

`foreign` and `unverified` records are counted in the response. They are never added to the
graph and never stored.

## The rules

Every rule is mapped to ATT&CK in `mitre/cdr_attack_map.json` (`audit_rule`). The ids and
names are the ones attack.mitre.org serves under ATT&CK v20.1. In that version, Impair
Defenses (T1562) has become Disable or Modify Tools (T1685) and Disable or Modify System
Firewall (T1686) under the Defense Impairment tactic (TA0112). Only successful operations
fire, except the denied bursts.

### Azure Activity Log (`azure-activity`)

| Rule | Fires on | Technique | Fields read |
|---|---|---|---|
| `az-role-owner` | `Microsoft.Authorization/roleAssignments/write` of Owner or User Access Administrator; Critical at subscription or wider | T1098.003 | request/response body `properties.roleDefinitionId`, `properties.principalId` |
| `az-elevate-access` | `Microsoft.Authorization/elevateAccess/action` | T1098.003 | operation, `tenantId` / tenant claim |
| `az-kv-access-policy` | `Microsoft.KeyVault/vaults/accessPolicies/write` (not `.../remove`) | T1098.003 | body `properties.accessPolicies[].objectId` |
| `az-kv-secret-burst` | 5+ **distinct** secrets read (`SecretGet`, `SecretBackup`) by one caller in a batch | T1555.006 | Key Vault `AuditEvent`: `operationName`, `identity.claim`, `properties.id` |
| `az-storage-listkeys` | `Microsoft.Storage/storageAccounts/listKeys/action` | T1555.006 (by analogy; ATT&CK names no technique for listKeys) | operation |
| `az-nsg-open` | security rule write: Allow, Inbound, source `*` / `Internet` / a /0 | T1686.001 | body `properties.access`, `direction`, `sourceAddressPrefix(es)`, `destinationPortRange(s)` |
| `az-nsg-write-open` | a whole-NSG write carrying such a rule (Medium: it may restate one) | T1686.001 | body `properties.securityRules` |
| `az-vm-run-command` | `virtualMachines/runCommand/action`, `runCommands/write` (and scale-set instances) | T1651 | operation |
| `az-vm-script-extension` | extension of a script type (CustomScript, RunCommand handlers) | T1651 | body `properties.type`, else the extension's name |
| `az-vm-access-extension` | VMAccessForLinux / VMAccessAgent (credential reset) | T1098 | body `properties.type`, else the name |
| `az-diag-delete` | `Microsoft.Insights/diagnosticSettings/delete`, `logProfiles/delete`, `microsoft.aadiam/diagnosticSettings/delete` | T1685.002 | operation |
| `az-defender-downgrade` | `Microsoft.Security/pricings/write` to `Free` | T1685 | body `properties.pricingTier` |
| `az-lock-delete` | `Microsoft.Authorization/locks/delete` | T1685 | operation |
| `az-mi-federated-credential` | `userAssignedIdentities/federatedIdentityCredentials/write` | T1098.001 | operation |
| `az-resource-destruction` | storage account, key vault, SQL server/database, Cosmos DB, PostgreSQL/MySQL flexible server delete | T1485 | operation |
| `az-denied-burst` | 5+ distinct forbidden operations by one caller | T1580 | `subStatus.value` / `resultSignature` / `properties.statusCode` |

Fields common to every rule: REST shape `operationName.value`, `status.value`, `resourceId`,
`claims` (object id, UPN, tenant), `eventDataId`, `eventTimestamp`,
`httpRequest.clientIpAddress`; resource-log shape `operationName`, `resultType`,
`resultSignature`, `resourceId`, `identity.claims`, `callerIpAddress`, `time`,
`properties.eventCategory`.

Sources:
- [Azure Monitor activity log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema)
  (REST shape, and "Schema from storage account and event hubs").
- `EventData` in [azure-rest-api-specs `activityLogs_API.json`](https://github.com/Azure/azure-rest-api-specs/blob/f05d9ee6113a6536cc39c374608c8daf007b1d38/specification/monitor/resource-manager/Microsoft.Insights/Insights/stable/2015-04-01/activityLogs_API.json).
- [Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging).
- Request bodies:
  [role assignments](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/create),
  [security rules](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/security-rules/create-or-update),
  [network security groups](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/network-security-groups/create-or-update),
  [pricings](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/update),
  [VM extensions](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machine-extensions/create-or-update),
  [vault access policy](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/update-access-policy).
- Operation names:
  [Azure RBAC permissions](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/compute)
  (compute, networking, storage, security, identity, monitor and databases pages).

**Never read as the role granted:** `identity.authorization.evidence`. It names the role that
authorised the caller. If the hub read it as the role granted, every write that an Owner
makes would be reported as an Owner assignment.

### Microsoft Entra (`entra`)

| Rule | Fires on | Technique | Fields read |
|---|---|---|---|
| `entra-app-federated-credential` | "Update application" whose `FederatedIdentityCredentials` gained a value | T1098.001 | `activityDisplayName`, `targetResources[].modifiedProperties[]` |
| `entra-sp-credential` | "Add service principal credentials"; "Update application – Certificates and secrets management" that **added** a `KeyIdentifier` (a removal does not fire) | T1098.001 | `modifiedProperties` `KeyDescription` |
| `entra-consent-high-privilege` | "Consent to application" naming a high-privilege Graph permission (Critical for one that can make its holder Global Administrator) | T1528 | `ConsentAction.Permissions` |
| `entra-app-role-high-privilege` | "Add app role assignment to service principal" of such a permission | T1098.003 | `AppRole.Value`, `ServicePrincipal.ObjectID` |
| `entra-privileged-role` | "Add (eligible / scoped) member to role" of Global or Privileged Role Administrator; never a PIM activation | T1098.003 | `Role.TemplateId`, `Role.DisplayName` |
| `entra-admin-no-mfa-signin` | a successful interactive sign-in by an administrator the last scan found with **no MFA method registered** (AZ-ENT-09), unless the sign-in itself used MFA | T1078.004 | `userId`, `status.errorCode`, `isInteractive`, `authenticationRequirement` (beta / export) |
| `entra-risky-signin` | a successful sign-in with risk high / medium, or risk state atRisk / confirmedCompromised (not `hidden`: no Entra ID P2) | T1078.004 | `riskLevelDuringSignIn`, `riskState` |
| `entra-password-spray` | 10+ distinct accounts failing with 50126 from one address in a batch | T1110.003 | `ipAddress`, `userPrincipalName`, `status.errorCode` |

Sources: Microsoft Graph [`signIn`](https://learn.microsoft.com/en-us/graph/api/resources/signin)
and [`directoryAudit`](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit)
(v1.0 and beta, from the [`$metadata`](https://graph.microsoft.com/v1.0/$metadata) CSDL),
the [SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs),
the [activity log schemas](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-activity-log-schemas)
and [audit log activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities).
Elastic's Azure integration fixtures hold the same resource-log wrapper (`category`,
`tenantId`, `resultType`, `properties`).

### Google Cloud Audit Logs (`gcp-audit`)

| Rule | Fires on | Technique | Fields read |
|---|---|---|---|
| `gcp-admin-role-grant` | a policy delta ADDing `roles/owner`, organization or security admin (Critical), or `roles/editor` (Medium) | T1098.003 | `serviceData.policyDelta.bindingDeltas[]` |
| `gcp-public-grant` | an ADD to `allUsers` / `allAuthenticatedUsers` outside Cloud Storage | T1098.003 | the same |
| `gcp-bucket-public` | `storage.setIamPermissions` ADDing either | T1530 | the same |
| `gcp-sa-key-created` | `google.iam.admin.v1.CreateServiceAccountKey` | T1098.001 | `request.name` (the account's email), `resourceName` |
| `gcp-sink-deleted` / `gcp-sink-updated` | `ConfigServiceV2.DeleteSink` / `UpdateSink` (High when it disables the sink) | T1685.002 | `request.sink.disabled` |
| `gcp-log-exclusion` | `ConfigServiceV2.CreateExclusion` / `UpdateExclusion` | T1685.002 | method |
| `gcp-audit-config-removed` | a policy delta REMOVing an audit config (Data Access logging) | T1685.002 | `policyDelta.auditConfigDeltas[]` |
| `gcp-firewall-open` | `v1/beta.compute.firewalls.insert/patch/update`: INGRESS, enabled, `0.0.0.0/0` or `::/0`, something allowed | T1686.001 | `request.direction`, `disabled`, `sourceRanges`, `allowed[]`, `denied` |
| `gcp-org-policy-relaxed` | Org Policy v2 Create/UpdatePolicy or v1 SetOrgPolicy relaxing a constraint (High for one the posture checks judge); removing a judged one | T1685 | `request.policy.spec.rules[].enforce/allowAll`, `booleanPolicy.enforced`, `listPolicy.allValues` |
| `gcp-perimeter-change` | VPC Service Controls perimeter update / replace / commit, or a deletion (High) | T1686.001 | method |
| `gcp-kms-destroy` | `DestroyCryptoKeyVersion` | T1485 | method, `resourceName` |
| `gcp-resource-destruction` | `storage.buckets.delete`, `cloudsql.instances.delete` | T1485 | method |
| `gcp-sa-impersonation-grant` | a policy delta on a service account ADDing token creator, service account user, workload identity user, OpenID token creator, key admin or service account admin (a public member is `gcp-public-grant`'s) | T1098.003 | `resourceName`, `policyDelta.bindingDeltas[]` |
| `gcp-wif-provider-change` | `WorkloadIdentityPools.Create/Update/UndeleteWorkloadIdentityPoolProvider` | T1098.001 | method, `resourceName` |
| `gcp-scc-tamper` | Security Command Center `DeleteNotificationConfig` / `DeleteBigQueryExport` (High), `CreateMuteConfig` / `UpdateMuteConfig` / `BulkMuteFindings` | T1685 | method |
| `gcp-api-key-created` | `ApiKeys.CreateKey` | T1098.001 | method |
| `gcp-log-bucket-deleted` | `ConfigServiceV2.DeleteBucket` | T1685.002 | method |
| `gcp-secret-access-burst` | 5+ DISTINCT secrets read (`AccessSecretVersion`) by one principal in one batch. This is a Data Access log, so the rule sees nothing unless you enable and export `DATA_READ` for Secret Manager | T1555.006 | method, `resourceName` |
| `gcp-custom-role-change` | `google.iam.admin.v1.CreateRole` / `UpdateRole` / `UndeleteRole` (the permissions are not read; the scan judges the role) | T1098.003 | method, `resourceName` |
| `gcp-sa-created` | `google.iam.admin.v1.CreateServiceAccount` (Medium: context for a key or a grant that follows) | T1136.003 | method |
| `gcp-sql-export` | `cloudsql.instances.export` | T1537 | method, `resourceName` |
| `gcp-project-metadata-change` | `compute.projects.setCommonInstanceMetadata` (project-wide SSH keys and startup scripts; the entry does not say which key) | T1098 | method |
| `gcp-denied-burst` | 5+ distinct PERMISSION_DENIED (code 7) calls by one principal | T1580 | `status.code` |

Fields common to every rule: `LogEntry.logName`, `insertId`, `timestamp`,
`resource.labels.project_id`; `AuditLog.serviceName`, `methodName`, `resourceName`,
`authenticationInfo.principalEmail`, `requestMetadata.callerIp`, `status.code`.
MonitorCloud's tests check each field against Google's discovery documents (Logging v2
`LogEntry`, Service Control v1 `AuditLog`, IAM v1 `AuditData`, Compute v1 `Firewall`, Org
Policy v2, Resource Manager v1 `OrgPolicy`). Copies of these documents are kept under
`tests/gcp_discovery/`. Google's samples:
[understanding audit logs](https://cloud.google.com/logging/docs/audit/understanding-audit-logs),
[service account audit examples](https://cloud.google.com/iam/docs/audit-logging/examples-service-accounts),
[Compute Engine audit logging](https://cloud.google.com/compute/docs/logging/audit-logging).

**Declined:** "`actAs` / `getAccessToken` by an unusual principal". "Unusual" needs a baseline
of who normally impersonates whom. The hub keeps no record history. The IAM graph draws
impersonation only where it leads to an admin or a classified store. So "absent from the
graph" would mean "unknown to MonitorCloud", not unusual. These calls are also Data Access
logs, which are off by default.

## How a detection becomes an incident

The hub joins a detection to the scope's graph by the id each cloud uses as the key of its
nodes:

- for Azure, the ARM resource id (lowercased) or `ow:azure:principal:<object id>`;
- for Google Cloud, the Cloud Asset Inventory full name or `ow:gcp:sa:<email>`.

It prefers the resource acted on, then the principal acted for, then the actor. A key the
graph does not hold is `unmapped`. The detection is kept under that key, and
`POST /scopes/<uid>/detections/refresh` resolves it again once a scan draws it. A detection
on an internet-to-admin or internet-to-classified-data path, or on a classified store, is an
incident. The same engine and vocabulary that decide the scope's own attack paths decide
this.
