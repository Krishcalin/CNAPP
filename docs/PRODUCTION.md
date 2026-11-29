# Production rollout

This page lists what a first production load of the MonitorCloud hub requires. It
also says why each item must be set and has no default. Everything here is
configuration. The code is safe as shipped. For a hub that is not configured,
"safe" means **refusing**, not guessing.

## The three settings with no safe default

| Setting | Value | Without it |
|---|---|---|
| `CNAPP_AUTH_MODE` | `local` or `idp` | **the process refuses to start** |
| `CNAPP_SECRETS_BACKEND` | `aws-secrets-manager` | onboarding and every connector refuse |
| `CNAPP_COOKIE_SECURE` | `always` behind a TLS proxy | the session cookie is sent **without `Secure`** |

In the past, each of these failed without any warning. Before `CNAPP_AUTH_MODE`,
the image served **403 on every route**. That was correct, but it looked the same
as a broken deployment.

## Authentication

```
CNAPP_AUTH_MODE=local
MONITORCLOUD_BOOTSTRAP_USER=<first admin>
MONITORCLOUD_BOOTSTRAP_PASSWORD=<strong, from your secret store>
```
nThe pre-rename names `OVERWATCH_BOOTSTRAP_USER` and `OVERWATCH_BOOTSTRAP_PASSWORD` are still
read. When both are set, the `MONITORCLOUD_` name wins.

`local` uses the built-in provider: pbkdf2 password hashing, server-side
sessions, optional TOTP, workspace RBAC. A request with no sign-in gets an empty
principal, and an empty principal is denied everything. This mode does not allow
more. It is a way to get a session.

The bootstrap credential is applied **once, against an empty user table**, and is
never printed. It does nothing on a database that already has users. So it cannot
be used to reset a forgotten password. To do that, use
`/auth/users/{username}/password` as an existing admin.

For an IdP in front of the hub, set `CNAPP_AUTH_MODE=idp` and supply your own
`current_principal` through `create_app_from_env`.

### Single sign-on (OpenID Connect)

`local` mode also serves single sign-on through your own identity provider: Okta,
Microsoft Entra ID, Auth0, Google, or an internal one such as Keycloak or ADFS. It does
nothing until a platform superadmin configures it under **Single Sign-On** in the console
(`/api/admin/sso/*`):

1. Register the hub at the IdP as a confidential web client. The redirect URI is
   `https://<hub>/api/auth/sso/<id>/callback`. The flow is authorization-code with PKCE.
2. Add the provider: its **issuer**, the client id and the client secret. For Entra ID
   the issuer is the tenant-specific `https://login.microsoftonline.com/<tenant-id>/v2.0`,
   never `/common`. The secret goes to `CNAPP_SECRETS_BACKEND`. Only its reference is
   stored, and the API never returns it.
3. **Map** groups to workspace roles. A claim value grants one role in one workspace.
   The claim can be `groups` from Okta or Entra, `roles` for Entra app roles, your
   namespaced claim from Auth0, or `hd` or a verified `email` for Google. A person who
   matches no mapping gets no session at all. No mapping can grant platform superadmin.
   Only a superadmin can grant it, and only explicitly.
4. **Test**, then **enable**.

For an IdP on a private network, you must approve its host name:

```
CNAPP_SSO_PRIVATE_HOSTS=keycloak.corp.internal
```

Without it the hub refuses any IdP host that resolves to a private address. Loopback,
link-local and metadata addresses are always refused (NETWORK.md).

**Break-glass.** Once SSO works, a superadmin can require it for everyone except named
local accounts (`PUT /api/admin/sso/policy`). These named accounts are the break-glass
accounts. The hub refuses this unless a provider is enabled and at least one break-glass
account is a platform superadmin. This way an IdP outage cannot stop everybody from
signing in. Turning it on ends every other password session. Break-glass accounts keep
their password, their second factor and the sign-in throttle (R-03).

**SAML 2.0 is not available** yet. It needs an XML-signature library, and adding one is
the owner's decision (docs/DECISIONS.md, D24). For an IdP that supports only SAML,
Keycloak or Dex on the customer's side can translate it to OIDC.

## Secrets — AWS Secrets Manager

```
CNAPP_SECRETS_BACKEND=aws-secrets-manager
CNAPP_SECRETS_PREFIX=overwatch/            # optional, this is the default
CNAPP_SECRETS_KMS_KEY_ID=<cmk>             # optional; omit for the AWS-managed key
CNAPP_SECRETS_REGION=<region>              # optional; falls back to AWS_REGION
```

Onboarding ExternalIds and connector API tokens are written here. **Only the
`secretsmanager://` reference is stored in the hub database**, never the value.

The hub's **own task role** needs these permissions, limited to the prefix (for
example `overwatch/*`):

```
secretsmanager:CreateSecret      a new ExternalId or connector token
secretsmanager:PutSecretValue    rotation
secretsmanager:GetSecretValue    resolve at scan / delivery time
secretsmanager:DescribeSecret    the ownership check before any overwrite
secretsmanager:TagResource       provenance stamp at creation
kms:Encrypt, kms:Decrypt, kms:GenerateDataKey   only with a customer-managed key
```

This is **not** the cross-account scanning role. That one stays read-only, and
nothing here belongs in `aws_perm_ledger`.

**Ownership is enforced.** Every secret is tagged `cnapp:owner=overwatch` at
creation. An update is refused unless the existing secret carries that tag. So if
the prefix collides with one of your own secrets, the write fails with a clear
error and does not overwrite your secret. If `DescribeSecret` fails, the write is
refused and does not go ahead. An ownership check that allows the write when the
check itself fails is not a check.

## Azure onboarding

```
CNAPP_AZURE_CLIENT_ID_PUBLIC=<client id>        # one per cloud served; _USGOV, _CHINA
CNAPP_AZURE_CONSENT_REDIRECT_URI=https://<console>/onboarding/azure
CNAPP_AZURE_CREDENTIAL=certificate              # optional; unset means keyless
CNAPP_AZURE_CERT_REF=secretsmanager://...       # with certificate only
```

A cloud with no client id cannot be onboarded. Keyless sign-in needs AWS IAM outbound
identity federation turned on for the hub's account and `sts:GetWebIdentityToken` on
the hub's task role. This is not yet verified against a real tenant. See
[`deploy/azure/README.md`](../deploy/azure/README.md) for the app registration and what
a customer grants.

## The cross-cloud view and AWS

`GET /org/cross-cloud/attack-paths` joins a workspace's AWS accounts with its Azure, Google
Cloud and Kubernetes scopes. It reads each cloud's federation trusts from the accepting
side. For AWS, the hub records the exact subjects each role's trust policy names. This is
on by default. To turn it off:

```
CNAPP_AWS_FEDERATION_FACTS=0
```

While it is on, every AWS scan the hub runs adds a `federated_trusts` prop to each role's
graph node (issuer, subjects, patterns). It makes no extra AWS call: the trust policies
are already collected. It changes no finding, score or report. The command-line scanner
records it too; pass `--no-federation-facts` to leave it out. With it off:

- The view still shows the trusts that IAMPE-23 flags (a public issuer such as GitHub with
  an open or wildcarded subject). Such a path is marked conditioned whenever the trust
  carries any condition, because the scan did not record which.
- It cannot match a role to one exact Azure or Google identity.
- The view lists the account under `coverage.aws_accounts_without_federation_facts` and
  reports `coverage.complete` as false. That is deliberate: those roles were not assessed.

An account scanned by an older hub, or while this was off, is matched after its next scan.

### Following an identity-provider group into AWS

The hub reads IAM Identity Center by default, so you can see which Entra groups hold
access in AWS through it. To turn it off:

```
CNAPP_AWS_IDENTITY_CENTER=0
```

The groups are read from the account that holds Identity Center: the organization's
management account, or the account you delegated its administration to. Connect and scan
that account. Other accounts have no Identity Center instance and add nothing. The
command-line scanner reads it too; pass `--no-identity-center` to skip it. The read needs
three permissions that the current scanner role template grants and an older deployment
may not:

- `sso:ListAccountAssignments`
- `sso:ListAccountsForProvisionedPermissionSet`
- `identitystore:ListGroups`

Update the role from `deploy/cnapp-scanner-role.yaml` or the Terraform module first. If a
read is refused, the view lists it under `coverage.identity_center.gaps` and reports
itself incomplete. If you turn this off, the view says Identity Center was not read; it
does not claim that no group is shared.

A group is matched to an Entra group only when the id AWS stores for it equals the Entra
group's object id. That is Microsoft's default provisioning mapping. If you changed the
mapping, the group is listed as an open boundary, not matched.

## TLS and the session cookie

Set **`CNAPP_COOKIE_SECURE=always`** whenever TLS terminates before the app.

The default (`auto`) marks the cookie `Secure` only when the request arrived over
HTTPS. This keeps a local `http://127.0.0.1` stack working. Behind a
TLS-terminating proxy, the app sees the plain-http connection from the proxy. So
`auto` leaves out `Secure`, and nothing reports it. Uvicorn accepts
`X-Forwarded-Proto` only from `forwarded_allow_ips`, which **defaults to
`127.0.0.1`**. A proxy in another container or a load balancer is never
`127.0.0.1`.

You have two options. The first is to set `CNAPP_COOKIE_SECURE=always`. This is
recommended, because it states directly what is true for the deployment. The
second is to set `FORWARDED_ALLOW_IPS` to the proxy's address so that `auto` can
detect HTTPS. The first option does not depend on setting the second one
correctly.

## Database

```
CNAPP_DB_URL=postgresql://user:pass@host:5432/overwatch
```

Schema creation and migration run at startup. Take a backup before the first start
on an existing database, because migrations change constraints in place.

## Workspaces: suspending, archiving, and who owns an account

**Status.** A platform administrator sets a workspace's status with
`PUT /api/workspaces/{id}` (`{"status": "suspended"}`, `"archived"` or `"active"`).

- `suspended`: the workspace can still be read. Every change, every scan (scheduled or on
  demand) and every delivery is refused or not started.
- `archived`: nothing in it can be read or changed.
- The refusal is HTTP 423 and says which of the two it is. A platform administrator is
  refused too, and restores the workspace by setting it `active` again.

**Onboarding claims.** Naming an account id or a tenant at onboarding does not make it
yours. The claim is pending until the connection validates, and only a validated claim
keeps another workspace from claiming the same id.

```
MONITORCLOUD_CLAIM_TTL_HOURS=168      # optional; this is the default (seven days)
```

- A pending claim that is not validated in that time expires. Onboard again to renew it.
- A workspace administrator can release a claim with `POST /api/claims/{id}/release`.
  Scanning stops. What was scanned stays in that workspace.
- An id that one workspace validated and then released cannot yet be claimed by a
  different workspace. Its stored history would have to be deleted first, and this
  version has no command for that.

**Upgrading.** The first start after upgrading writes a claim for every account and
connection already onboarded. One the hub has reached (an active account, a finished
scan) is validated. One that was only ever named becomes a pending claim with a fresh
expiry: its workspace validates it as usual, or onboards again if it expires first.

## Before you call it live

- [ ] `docker logs` shows `Application startup complete`, and not a `CNAPP_AUTH_MODE` refusal
- [ ] `GET /` serves the console; `GET /api/auth/me` returns 401 unauthenticated
- [ ] Sign in as the bootstrap admin, then **change that password**
- [ ] Confirm the session cookie carries `Secure` and `HttpOnly` in browser devtools
- [ ] Onboard one account from start to finish. This is the only real test of the secret store
- [ ] Confirm a `secretsmanager://` ref appears in the DB and **no plaintext**

## Known gaps at this version

These gaps are deliberate. They are named here so that nobody has to discover them:

- **Auto-fix execution is withheld** (decision D11). The governance is built. No
  execution role is deployed. MonitorCloud changes only resources it created.
- ~~**`aws_trend` and `aws_guardrail` are not wired** into the pipeline.~~ **Closed.**
  `aws_trend` backs `GET /accounts/{id}/forecast`. `aws_guardrail` decides the IaC
  gate's exit code (`aws_offline_scanner --policy`). There it replaced an
  `except PolicyError: continue` that gave no warning and let a policy that could
  not be parsed exit 0.
- **Inbound ticket sync is not built** (`OW2-CC-021`). ServiceDesk Plus ticket
  creation is outbound only. If a ticket is closed while the finding still exists,
  the ticket does not reopen. `OW2-AR-030` says the finding takes priority.
- ~~**`iam:ListAccessKeys` is not collected**, so no live access-key inventory exists.~~
  **Closed, as one decision and not two. This entry said it had to be done that
  way.** `iam:ListAccessKeys` is now collected. See the permission ledger, where it
  is the only new action in the tranche. *And* `aws_ingest_credexp` has a caller:
  `--cred-exposures` on the scanner, which emits `CREDEXP-00..03` in the IAM
  section. Either half alone would have given nothing: a grant that nothing uses,
  or an ingest whose best join cannot run.

  Two facts about the grant. First, `ListAccessKeys` returns key IDs, owner, status
  and creation date, and **not** secret access keys. A secret access key is returned
  exactly once, at creation, and no API returns it afterwards. So the grant stays
  inside read-only-of-CONFIG. Second, it is **not** the credential report that
  `NHI-02` reads. That report carries key age and rotation dates but no key IDs at
  all, so it could never have answered this question.

  Where a scan cannot read the keys, `CREDEXP-01` does not fire. `CREDEXP-00`
  states the gap in the module's own words: *"no live key inventory was supplied … it
  is not a finding that the keys are unused"*.
