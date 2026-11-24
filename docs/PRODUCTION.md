# Production rollout

What a first production load of the MonitorCloud hub requires, and why each item is
required rather than defaulted. Everything here is configuration: the code ships
safe, and "safe" for an unconfigured hub means **refusing**, not guessing.

## The three settings with no safe default

| Setting | Value | Without it |
|---|---|---|
| `CNAPP_AUTH_MODE` | `local` or `idp` | **the process refuses to start** |
| `CNAPP_SECRETS_BACKEND` | `aws-secrets-manager` | onboarding and every connector refuse |
| `CNAPP_COOKIE_SECURE` | `always` behind a TLS proxy | the session cookie ships **without `Secure`** |

Each of these used to fail quietly. `CNAPP_AUTH_MODE` replaces an image that
served **403 on every route** — correct, and indistinguishable from a broken
deployment.

## Authentication

```
CNAPP_AUTH_MODE=local
OVERWATCH_BOOTSTRAP_USER=<first admin>
OVERWATCH_BOOTSTRAP_PASSWORD=<strong, from your secret store>
```

`local` uses the built-in provider: pbkdf2 password hashing, server-side
sessions, optional TOTP, workspace RBAC. Unauthenticated requests resolve to an
empty principal, which is deny-all — this is not a permissive mode, it is a way
to obtain a session.

The bootstrap credential is applied **once, against an empty user table**, and is
never printed. It does nothing on a database that already has users, so it cannot
be used to reset a forgotten password — use `/auth/users/{username}/password` as
an existing admin.

For an IdP in front of the hub, set `CNAPP_AUTH_MODE=idp` and inject your own
`current_principal` via `create_app_from_env`.

### Single sign-on (OpenID Connect)

`local` mode also serves single sign-on through your own identity provider: Okta,
Microsoft Entra ID, Auth0, Google, or an internal one such as Keycloak or ADFS. It is
inert until a platform superadmin configures it under **Single Sign-On** in the console
(`/api/admin/sso/*`):

1. Register the hub at the IdP as a confidential web client, redirect URI
   `https://<hub>/api/auth/sso/<id>/callback`, authorization-code flow with PKCE.
2. Add the provider: its **issuer** (Entra ID: the tenant-specific
   `https://login.microsoftonline.com/<tenant-id>/v2.0`, never `/common`), the client id
   and client secret. The secret goes to `CNAPP_SECRETS_BACKEND`; only its reference is
   stored, and the API never returns it.
3. **Map** groups to workspace roles: a claim value (`groups` from Okta or Entra, `roles`
   for Entra app roles, your namespaced claim from Auth0, `hd` or a verified `email` for
   Google) grants one role in one workspace. A person matching no mapping gets no
   session at all. No mapping can grant platform superadmin; that stays a superadmin's
   explicit grant.
4. **Test**, then **enable**.

An IdP on a private network must be vouched for by host name:

```
CNAPP_SSO_PRIVATE_HOSTS=keycloak.corp.internal
```

Without it the hub refuses any IdP host that resolves to a private address. Loopback,
link-local and metadata addresses are refused regardless (NETWORK.md).

**Break-glass.** Once SSO works, a superadmin can require it for everyone except named
local accounts (`PUT /api/admin/sso/policy`). The hub refuses unless a provider is
enabled and at least one break-glass account is a platform superadmin, so an IdP outage
cannot lock everybody out. Turning it on ends every other password session; break-glass
accounts keep their password, their second factor and the sign-in throttle (R-03).

**SAML 2.0 is not available** yet: it needs an XML-signature library, which is the
owner's decision (docs/DECISIONS.md, D24). A SAML-only IdP can be brokered to OIDC by
Keycloak or Dex on the customer's side.

## Secrets — AWS Secrets Manager

```
CNAPP_SECRETS_BACKEND=aws-secrets-manager
CNAPP_SECRETS_PREFIX=overwatch/            # optional, this is the default
CNAPP_SECRETS_KMS_KEY_ID=<cmk>             # optional; omit for the AWS-managed key
CNAPP_SECRETS_REGION=<region>              # optional; falls back to AWS_REGION
```

Onboarding ExternalIds and connector API tokens are written here; **only the
`secretsmanager://` reference is stored in the hub database**, never the value.

The hub's **own task role** needs, scoped to the prefix (e.g. `overwatch/*`):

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
creation, and an update refuses unless the existing secret carries that tag — so
a prefix collision with one of your own secrets fails loudly instead of
overwriting it. If `DescribeSecret` fails, the write refuses rather than
proceeding: an ownership check that fails open is not a check.

## Azure onboarding

```
CNAPP_AZURE_CLIENT_ID_PUBLIC=<client id>        # one per cloud served; _USGOV, _CHINA
CNAPP_AZURE_CONSENT_REDIRECT_URI=https://<console>/onboarding/azure
CNAPP_AZURE_CREDENTIAL=certificate              # optional; unset means keyless
CNAPP_AZURE_CERT_REF=secretsmanager://...       # with certificate only
```

A cloud with no client id cannot be onboarded. Keyless sign-in needs AWS IAM outbound
identity federation turned on for the hub's account and `sts:GetWebIdentityToken` on
the hub's task role. Not yet verified against a real tenant; see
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
HTTPS, which keeps a local `http://127.0.0.1` stack working. Behind a
TLS-terminating proxy the app sees the proxy's plain-http hop, so `auto` omits
`Secure` — and nothing reports it. Uvicorn honours `X-Forwarded-Proto` only from
`forwarded_allow_ips`, which **defaults to `127.0.0.1`**; a proxy in another
container or a load balancer is never `127.0.0.1`.

Either set `CNAPP_COOKIE_SECURE=always` (recommended — it states the deployment's
own truth), or set `FORWARDED_ALLOW_IPS` to the proxy's address so `auto` can
work it out. The first does not depend on getting the second right.

## Database

```
CNAPP_DB_URL=postgresql://user:pass@host:5432/overwatch
```

Schema creation and migration run at startup. Take a backup before first start on
an existing database: migrations include in-place constraint changes.

## Before you call it live

- [ ] `docker logs` shows `Application startup complete` — not a `CNAPP_AUTH_MODE` refusal
- [ ] `GET /` serves the console; `GET /api/auth/me` returns 401 unauthenticated
- [ ] Sign in as the bootstrap admin, then **change that password**
- [ ] Confirm the session cookie carries `Secure` and `HttpOnly` in browser devtools
- [ ] Onboard one account end to end — this is the only real test of the secret store
- [ ] Confirm a `secretsmanager://` ref appears in the DB and **no plaintext**

## Known gaps at this version

Deliberate, and named rather than left to be discovered:

- **Auto-fix execution is withheld** (decision D11). The governance is built; no
  execution role is deployed. MonitorCloud mutates only resources it created.
- ~~**`aws_trend` and `aws_guardrail` are not wired** into the pipeline.~~ **Closed.**
  `aws_trend` backs `GET /accounts/{id}/forecast`; `aws_guardrail` decides the IaC
  gate's exit code (`aws_offline_scanner --policy`), where it replaced a silent
  `except PolicyError: continue` that let an unparseable policy exit 0.
- **Inbound ticket sync is not built** (`OW2-CC-021`). ServiceDesk Plus ticket
  creation is outbound only; a ticket closed while the finding persists does not
  reopen — `OW2-AR-030` says the finding wins.
- ~~**`iam:ListAccessKeys` is not collected**, so no live access-key inventory exists.~~
  **Closed, as one decision rather than two — which is how this entry said it had to
  be done.** `iam:ListAccessKeys` is now collected (see the permission ledger, where
  it is the only new action in the tranche) *and* `aws_ingest_credexp` has a caller:
  `--cred-exposures` on the scanner, emitting `CREDEXP-00..03` in the IAM section.
  Either half alone would have bought nothing — a grant with no consumer, or an
  ingest whose best join cannot run.

  Two properties worth knowing about the grant: `ListAccessKeys` returns key IDs,
  owner, status and creation date and **not** secret access keys (those are returned
  exactly once, at creation, by no API afterwards), so it stays inside
  read-only-of-CONFIG. And it is **not** the credential report `NHI-02` reads — that
  report carries key age and rotation dates but no key IDs at all, so it could never
  have answered this question.

  Where a scan cannot read the keys, `CREDEXP-01` does not fire and `CREDEXP-00`
  states the gap in the module's own words: *"no live key inventory was supplied … it
  is not a finding that the keys are unused"*.
