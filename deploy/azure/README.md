# Connecting an Azure tenant to MonitorCloud

MonitorCloud reads an Azure tenant as a multi-tenant Entra app. There is one app registration
per cloud (Public, US Government, China). It reads Azure Resource Manager, mostly through
Resource Graph. It reads the directory through Microsoft Graph. It never writes to either.

## For a customer: three steps

1. **Consent.** In the console, open *Cloud Connections*, choose *Connect Azure tenant* and open the consent link as a Global
   Administrator (or a Privileged Role Administrator). Microsoft lists the read-only Graph
   permissions below. When you approve, Microsoft sends you back to the console. That return
   carries a single-use code that the hub issued to your workspace. The code is the only
   thing that links your tenant to your workspace. It expires after 15 minutes.
2. **Grant Reader.** Consent cannot grant Azure roles. Grant the MonitorCloud service principal
   Reader at the Tenant Root Group. Then every subscription is in scope, including ones
   created later. Use either module here:
   - [`terraform/`](terraform/): Reader at a management group, plus the same Graph
     permissions as code (for tenants that manage consent as code). It adopts the service
     principal that consent created, or it creates one.
   - [`bicep/overwatch-reader.bicep`](bicep/overwatch-reader.bicep): Reader only, deployed
     at a management group with `az deployment mg create`.
3. **Validate.** *Validate* on the connection opens a session, checks that the token was
   issued for your tenant, and lists the subscriptions it can see. If it lists no
   subscriptions, step 2 is missing, or Reader was granted below the subscriptions you
   expected.

### What is granted

| Where | Grant | Why |
|---|---|---|
| Microsoft Graph | `Policy.Read.All` | Security defaults, the authorization policy, Conditional Access |
| Microsoft Graph | `RoleManagement.Read.Directory` | Who holds directory roles, active and PIM-eligible |
| Microsoft Graph | `Application.Read.All` | App registrations, their secrets' ages, and what each app may do in Graph |
| Microsoft Graph | `AuditLog.Read.All` | The MFA registration report |
| Microsoft Graph | `GroupMember.Read.All` | The members of groups that hold an Azure role or Global / Privileged Role Administrator, so a role held through a group is followed to the identities in it |
| Azure RBAC | Reader | Resource Graph: subscriptions, resources, role assignments, policy assignments and Defender's system-update assessments. Resource Manager directly, for what Resource Graph does not hold: each user-assigned managed identity's federated credentials; the blob containers of a storage account that does not disallow anonymous access (each container's name and access level, never its contents); and, for the CIS Azure Foundations checks, each subscription's activity-log diagnostic settings, Defender plans, security contacts and settings, server vulnerability-assessment setting and resource locks, each vault's and Databricks workspace's diagnostic settings, each vault's key and secret metadata (names, enabled state and expiry; never a value, which Resource Manager does not return), each storage account's blob and file service properties, and the tenant's subscription transfer policy; and, for the attack surface, each public DNS zone's record sets. Every one is a GET declared in `engine/azure_arm.READS`, which is also the allowlist the reader enforces |
| Azure RBAC (opt-in) | Security Reader | Defender for Cloud assessments. Off, because nothing reads them yet |

Every Graph permission is an application permission ending in `.Read.*`. The list is the
Graph queries in [`engine/azure_directory.py`](../../engine/azure_directory.py).
`tests/test_azure_iac.py` fails when the two are different. No module grants a role that can
write a resource or an assignment.

## For whoever runs the hub

[`hub-app/`](hub-app/) is the app registration itself. Apply it once per cloud in the hub
operator's tenant. Its permission list is what every customer's consent grants.

The hub needs:

| Variable | Meaning |
|---|---|
| `CNAPP_AZURE_CLIENT_ID_PUBLIC`, `_USGOV`, `_CHINA` | The app registration's client id in each cloud you serve. A cloud without one cannot be onboarded. |
| `CNAPP_AZURE_CONSENT_REDIRECT_URI` | The console page that Microsoft sends the administrator back to, `https://<console>/onboarding/azure`. It is the same value as the app registration's redirect URI. |
| `CNAPP_AZURE_CREDENTIAL` | Unset (the default) for keyless sign-in, or `certificate`. |
| `CNAPP_AZURE_CERT_REF` | With `certificate`: the secret reference holding the PEM. |

**Keyless (the default).** A hub in AWS signs in with no secret. AWS STS signs a JWT for the
hub's IAM role (`GetWebIdentityToken`, audience `api://AzureADTokenExchange`). The app's
federated identity credential trusts that issuer and subject. The account needs AWS IAM
outbound identity federation turned on. The hub's role needs `sts:GetWebIdentityToken`.

**Not yet verified.** MonitorCloud has not been run against a real tenant. Two things are
open (docs/MULTICLOUD_ROADMAP.md §13): that Entra accepts the AWS-signed token, and the exact
issuer and subject the federated credential must name. For that reason `hub-app/` takes both
as inputs. Until they are confirmed, a certificate is the alternative to use.
