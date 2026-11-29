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

Three rules to know before you change a provider that people already use:

- **One provider entry for each issuer.** The hub refuses a second entry with an issuer
  that another entry already has. To grant more roles to the same people, add mappings to
  the existing entry. If your hub already has two entries with one issuer, both keep
  working. When you disable one of them, the hub withdraws the roles it granted, and you
  cannot enable it again while the other is enabled.
- **Deleting a mapping signs people out.** The hub withdraws every role that provider
  granted in the mapping's workspace and ends those people's sessions. When they sign in
  again, they get the roles that the remaining mappings give them. Roles that an
  administrator granted by hand are not changed.
- **A new superadmin must change the issued password first.** Until then, that account
  cannot open the Single Sign-On settings or set up an authenticator.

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
their password, their second factor and the sign-in throttle (R-03). Only a platform
superadmin can reset the password of a break-glass account, disable it or create it. A
workspace admin cannot, even when the account is a member of their workspace.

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

## The sign-in throttle behind a proxy

Set **`CNAPP_AUTH_SOURCE_HEADER`** whenever a proxy or load balancer stands in front of
the app. Name the header that proxy writes the client address into, for example
`X-Forwarded-For`.

The hub limits failed sign-ins for each account and for each client address. By
default, the client address is the address of the network connection. Behind a proxy,
that is the proxy's address for every request, so all clients share one limit:

- 50 failed password sign-ins in 15 minutes, from anyone, lock password sign-in for
  **everyone** for 15 minutes. Nobody needs an account to do this.
- 100 single sign-on attempts started and not finished, from anyone, make single
  sign-on answer "too many sign-ins are in progress" for everyone until the attempts
  expire, which takes 10 minutes.

With the header set, each client has its own limit.

| Setting | Value | Meaning |
|---|---|---|
| `CNAPP_AUTH_SOURCE_HEADER` | a header name; unset by default | The header your proxy writes the client address into. |
| `CNAPP_AUTH_SOURCE_TRUSTED_HOPS` | `1` to `16`; default `1` | How many of your own proxies add a value to that header before the request reaches the hub. |

The hub reads the header from the right. A proxy adds the address it saw to the end of
the header, after anything the client sent. So the last value was written by your proxy,
and the values before it may be the client's own text. With one proxy, the hub uses the
last value. With two proxies in a row, for example a CDN and then a load balancer, set
`CNAPP_AUTH_SOURCE_TRUSTED_HOPS=2`. The hub then uses the second value from the end,
which is the client that the CDN saw.

Three things to check:

- The proxy must add to the header or replace it on every request. If the proxy passes
  the client's header through unchanged, the client chooses its own address and the
  limit for each address does not hold.
- Do not set the hop count higher than the number of proxies you run. The extra values
  it would count are the client's.
- If the header has fewer values than the hop count, or the hop count is not a number
  from 1 to 16, the hub ignores the header and uses the connection's address. This is
  the shared limit described above. It is never a value the client chose.

The limit for each account does not depend on any of this. Five failed sign-ins lock an
account for 15 minutes, and longer each time it happens again, up to 4 hours.

## Database

```
CNAPP_DB_URL=postgresql://user:pass@host:5432/overwatch
```

Schema creation and migration run at startup. Take a backup before the first start
on an existing database, because migrations change constraints in place.

Each process (the hub, the scan worker) keeps its own pool of connections:

| Setting | Default | Meaning |
|---|---|---|
| `CNAPP_DB_POOL_MIN` | `2` | Connections kept open. |
| `CNAPP_DB_POOL_MAX` | `10` | The most connections one process opens. |
| `CNAPP_DB_POOL_TIMEOUT` | `30` | Seconds a statement waits for a free connection before it fails. |

A connection is tested before it is used, so a database restart or a failover does
not fail the statements that follow it. If the server cannot be reached at startup
the process stops after 3 seconds; that limit is separate from `CNAPP_DB_POOL_TIMEOUT`.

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
- [ ] Behind a proxy: `CNAPP_AUTH_SOURCE_HEADER` names the header the proxy writes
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
