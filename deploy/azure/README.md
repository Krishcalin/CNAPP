# Connecting an Azure tenant to MonitorCloud

MonitorCloud reads an Azure tenant as a multi-tenant Entra app, one app registration per cloud
(Public, US Government, China). It reads Azure Resource Manager, mostly through Resource
Graph, and the directory through Microsoft Graph, and it never writes to either.

## For a customer: three steps

1. **Consent.** In the console, open *Cloud Connections*, choose *Connect Azure tenant* and open the consent link as a Global
   Administrator (or a Privileged Role Administrator). Microsoft lists the read-only Graph
   permissions below and, on approval, sends you back to the console. That return trip
   carries a single-use code the hub issued to your workspace; it is the only thing that
   binds your tenant to your workspace, and it expires after 15 minutes.
2. **Grant Reader.** Consent cannot grant Azure roles. Grant the MonitorCloud service principal
   Reader at the Tenant Root Group, so every subscription is in scope, including ones created
   later. Use either module here:
   - [`terraform/`](terraform/): Reader at a management group, plus the same Graph
     permissions as code (for tenants that manage consent as code). It adopts the service
     principal consent created, or creates it.
   - [`bicep/overwatch-reader.bicep`](bicep/overwatch-reader.bicep): Reader only, deployed
     at a management group with `az deployment mg create`.
3. **Validate.** *Validate* on the connection opens a session, checks that the token was
   issued for your tenant, and lists the subscriptions it can see. No subscriptions means
   step 2 is missing or was granted below the subscriptions you expected.

### What is granted

| Where | Grant | Why |
|---|---|---|
| Microsoft Graph | `Policy.Read.All` | Security defaults, the authorization policy, Conditional Access |
| Microsoft Graph | `RoleManagement.Read.Directory` | Who holds directory roles |
| Microsoft Graph | `Application.Read.All` | App registrations, their secrets' ages, and what each app may do in Graph |
| Microsoft Graph | `AuditLog.Read.All` | The MFA registration report |
| Microsoft Graph | `GroupMember.Read.All` | The members of groups that hold an Azure role or Global / Privileged Role Administrator, so a role held through a group is followed to the identities in it |
| Azure RBAC | Reader | Resource Graph: subscriptions, resources, role assignments, policy assignments and Defender's system-update assessments. Resource Manager directly, for what Resource Graph does not hold: each user-assigned managed identity's federated credentials; the blob containers of a storage account that does not disallow anonymous access (each container's name and access level, never its contents); and, for the CIS Azure Foundations checks, each subscription's activity-log diagnostic settings, Defender plans, security contacts and settings, server vulnerability-assessment setting and resource locks, each vault's and Databricks workspace's diagnostic settings, each vault's key and secret metadata (names, enabled state and expiry; never a value, which Resource Manager does not return), each storage account's blob and file service properties, and the tenant's subscription transfer policy. Every one is a GET declared in `engine/azure_arm.READS`, which is also the allowlist the reader enforces |
| Azure RBAC (opt-in) | Security Reader | Defender for Cloud assessments; off, because nothing reads them yet |

Every Graph permission is an application permission ending in `.Read.*`. The list is the
Graph queries in [`engine/azure_directory.py`](../../engine/azure_directory.py), and
`tests/test_azure_iac.py` fails when the two drift apart. No module grants a role that can
write a resource or an assignment.

## For whoever runs the hub

[`hub-app/`](hub-app/) is the app registration itself, applied once per cloud in the hub
operator's tenant. Its permission list is what every customer's consent grants.

The hub needs:

| Variable | Meaning |
|---|---|
| `CNAPP_AZURE_CLIENT_ID_PUBLIC`, `_USGOV`, `_CHINA` | The app registration's client id in each cloud you serve. A cloud without one cannot be onboarded. |
| `CNAPP_AZURE_CONSENT_REDIRECT_URI` | The console page Microsoft returns the administrator to, `https://<console>/onboarding/azure`; the same value as the app registration's redirect URI. |
| `CNAPP_AZURE_CREDENTIAL` | Unset (the default) for keyless sign-in, or `certificate`. |
| `CNAPP_AZURE_CERT_REF` | With `certificate`: the secret reference holding the PEM. |

**Keyless (the default).** A hub in AWS signs in with no secret. AWS STS signs a JWT for the
hub's IAM role (`GetWebIdentityToken`, audience `api://AzureADTokenExchange`), and the app's
federated identity credential trusts that issuer and subject. The account needs AWS IAM
outbound identity federation turned on, and the hub's role needs
`sts:GetWebIdentityToken`.

**Not yet verified.** MonitorCloud has not been run against a real tenant. That Entra accepts
the AWS-signed token, and the exact issuer and subject the federated credential must name,
are open (docs/MULTICLOUD_ROADMAP.md §13), which is why `hub-app/` takes both as inputs. A
certificate is the fallback until they are confirmed.
