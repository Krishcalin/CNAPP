# Connecting Google Cloud to MonitorCloud

MonitorCloud reads Google Cloud as one service account that holds read-only roles. It reads
through Cloud Asset Inventory and three other declared reads, and it never writes.

## Three steps

1. **Create the scanner account.** Apply [`terraform/`](terraform/) in the project that
   should hold the account. It creates the service account, a workload identity pool with
   one provider, and the read-only role bindings on the organization, folder or project
   you connect. It creates no key.
2. **Connect.** In the console, open *Cloud Connections*, choose *Connect Google Cloud*,
   and enter the module's outputs: `service_account_email` and `audience`, with the
   organization, folder or project you granted.
3. **Validate.** *Validate* opens a session as the scanner account and lists the projects
   it can see. If it lists no project, the role bindings are missing, or they were made
   below the projects you expected.

## Keyless, and what the trust is

The hub presents its own identity token to your workload identity pool provider. Google
exchanges it for a short-lived token for the scanner account. Nothing is stored anywhere.

The provider trusts exactly three things. The module sets all three:

| What | Value | Where it comes from |
|---|---|---|
| Issuer | `hub_token_issuer` | The issuer of your hub's identity token. For a hub in AWS: your hub account's outbound identity federation issuer |
| Subject | `hub_token_subject` | The hub's own identity, as its token states it. An attribute condition accepts this subject and no other |
| Audience | `https:` + the provider's resource name | Set by the module. The hub creates its token for this provider only |

`hub_token_issuer` and `hub_token_subject` are inputs. Read them from a token that was
issued to your hub. This module does not derive them.

A hub that has no identity of its own (for example one not running in AWS) cannot connect
keyless. The console says so. Set `CNAPP_GCP_KEYLESS=0` on such a hub.

## With a key (accepted, not recommended)

Create a key for the scanner account yourself and paste it into the form. The hub checks
that the key belongs to the account you named, stores it behind a secret reference, and
never returns it. The connection is marked as using a long-lived secret. Rotate the key.

A key connection can also turn on the Google Workspace directory read (2-step
verification and super administrators). It is off unless you choose it. It needs
domain-wide delegation for the scanner account, the Workspace customer id, and an
administrator for the account to act as. Authorise these scopes for the scanner account's
client id in the Admin console (Security > API controls > Domain-wide delegation):

- `https://www.googleapis.com/auth/admin.directory.user.readonly`: the users read;
- `https://www.googleapis.com/auth/admin.directory.group.member.readonly`: whether a user
  is a member of a group a VPC Service Controls ingress rule names (`members.hasMember`).
  It is requested on its own token, so leaving it out stops only that check. Each ingress
  decision it would settle then stays conditioned and says the membership was not read.

## What is granted

| Role | On | Why |
|---|---|---|
| `roles/cloudasset.viewer` | the root you connect | Cloud Asset Inventory: resources (including, for the attack surface, each Cloud DNS zone's record sets), IAM policies, organization policies, OS inventory |
| `roles/orgpolicy.policyViewer` | the root you connect | The effective organization policy (`orgpolicy.policy.get`). Off with `enable_org_policy_read = false` |
| `roles/accessapproval.viewer` | the root you connect | Access Approval settings (`accessapproval.settings.get`). Off with `enable_access_approval_read = false` |
| `roles/iam.denyReviewer` | the organization, when that is the root | IAM deny policies (`iam.denypolicies.list`, `iam.denypolicies.get`). Google grants it on an organization only, so a folder or project root leaves them unread, and every path says so. Off with `enable_deny_policy_read = false` |
| `roles/dialogflow.reader` | the root you connect | A Dialogflow CX agent's intents, entity types, flows and pages (`dialogflow.intents.list`, `dialogflow.entityTypes.list`, `dialogflow.flows.list`, `dialogflow.pages.list`), read only for an agent that logs conversations, for which parameters are redacted. A global agent is read from `dialogflow.googleapis.com`, a regional one from `<region>-dialogflow.googleapis.com` (the regions Google's Dialogflow region page lists). Training phrases are not read. The role also carries `dialogflow.agents.export`, which the scanner never sends. Off with `enable_dialogflow_read = false` |
| `roles/iam.workloadIdentityUser` | the scanner account only | Lets the hub's one subject act as the scanner account |

Every read role after Cloud Asset Inventory answers a read declared in
[`engine/gcp_reads.py`](../../engine/gcp_reads.py). `tests/test_gcp_onboarding.py` fails
when a declared read has no role here. If you turn a read off, the checks that need it
report "not evaluated". They do not pass.

## Not verified against a live organization

This module and the hub's keyless path are tested offline. Two things need a real hub and
a real organization to confirm. They are listed in section 13 of
`docs/MULTICLOUD_ROADMAP.md`: that Google accepts the hub's AWS-signed token, and the
exact issuer and subject that token carries.
