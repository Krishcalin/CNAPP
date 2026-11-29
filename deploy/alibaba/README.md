# Connecting an Alibaba Cloud account to MonitorCloud

This is the first slice of Alibaba Cloud support. MonitorCloud reads the RAM users of one
Alibaba Cloud account on the **International site** and runs two checks:

| Check | Severity | What it finds |
|---|---|---|
| `ALI-IAM-01` | HIGH | A RAM user who can sign in to the console has no MFA device bound |
| `ALI-IAM-02` | MEDIUM | An active AccessKey pair is older than 90 days |

Not read yet: the account's own root identity, RAM roles and policies, every regional
resource, Resource Directory (a directory or folder cannot be scanned, only one account),
ActionTrail, Security Center and Cloud Config. There is no access graph and there are no
attack paths for Alibaba Cloud in this release.

**The China site is not supported.** A China-site connection can be stored and every scan
of it is refused with that reason. No mainland China region is called either: choose an
STS region outside mainland China (`cn-hongkong` is accepted).

## How the hub signs in

MonitorCloud reads your account only as a **scanner role** you create. It takes that role
with `sts:AssumeRole` and an **ExternalId**, and before it reads anything it asks STS which
account the role acts in and stops if that is not the account you connected.

What signs the `AssumeRole` call is the hub's own identity:

| `auth_method` | What it is | Status |
|---|---|---|
| `access_key` | An AccessKey pair of a RAM user in the hub operator's own account | Works. It is a long-lived shared secret, so the connection is rated **DEGRADED** |
| `oidc_role` | The hub's OIDC token exchanged for a role in the hub operator's account (`AssumeRoleWithOIDC`) | Refused in this release: the hub has no token source for it yet |
| `ecs_role` | The instance role of a hub running on ECS | Refused in this release |

The roadmap's design is keyless (`oidc_role` or `ecs_role`). Until one of those works, the
only usable method is the AccessKey pair, and the hub rates the connection DEGRADED for as
long as it is used.

The hub's RAM user needs one permission, `sts:AssumeRole` on your scanner role, and
nothing else.

## 1. Create the scanner role

Create a RAM role in the account to be scanned whose trusted entity is the hub operator's
Alibaba Cloud account, and require the ExternalId in its trust policy:

```json
{
  "Statement": [
    {
      "Action": "sts:AssumeRole",
      "Effect": "Allow",
      "Principal": {
        "RAM": [
          "acs:ram::<HUB_ACCOUNT_ID>:root"
        ]
      },
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "<EXTERNAL_ID>"
        }
      }
    }
  ],
  "Version": "1"
}
```

Do not connect `ResourceDirectoryAccountAccessRole`. MonitorCloud refuses it: the scanner
has its own read-only role.

## 2. Attach the scanner policy

The role needs exactly the four RAM actions the scan reads with. Alibaba's API reference
names each operation's action.

| Read | RAM operation | RAM action |
|---|---|---|
| RAM users | `ListUsers` | `ram:ListUsers` |
| Each user's console logon profile | `GetLoginProfile` | `ram:GetLoginProfile` |
| The MFA device of each user who can sign in | `GetUserMFAInfo` | `ram:GetUserMFAInfo` |
| Each user's AccessKey pairs (id, status, creation time; never the secret) | `ListAccessKeys` | `ram:ListAccessKeys` |

<!-- scanner-policy -->
```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ram:ListUsers",
        "ram:GetLoginProfile",
        "ram:GetUserMFAInfo",
        "ram:ListAccessKeys"
      ],
      "Resource": ["*"]
    }
  ]
}
```

A read the role is refused is reported as NOT EVALUATED with the action it needed. It is
never reported as a pass.

## 3. Store the two secrets

In the hub's secret backend:

- **The ExternalId**, as a JSON object that names the account it belongs to:
  `{"account_id": "<ACCOUNT_ID>", "external_id": "<EXTERNAL_ID>"}`. The hub refuses to
  present an ExternalId stored for any other account. Use a long random value (STS accepts
  2 to 1,224 characters of letters, digits and `_+=,.@:/-`).
- **The hub's AccessKey pair**, as
  `{"access_key_id": "<ID>", "access_key_secret": "<SECRET>"}`.

## 4. Create the connection

There is no console form for Alibaba Cloud yet. Create the connection through the API:

```
POST /connections
{
  "provider": "alibaba",
  "environment": "international",
  "root_scope_kind": "account",
  "root_scope_native_id": "<ACCOUNT_ID>",
  "auth_method": "access_key",
  "credential_ref": "<reference to the AccessKey secret>",
  "trust_binding": {
    "role_arn": "acs:ram::<ACCOUNT_ID>:role/<SCANNER_ROLE_NAME>",
    "sts_region": "ap-southeast-1",
    "external_id_ref": "<reference to the ExternalId secret>"
  }
}
```

The ExternalId itself is never put in `trust_binding`, which is stored unencrypted: only
the reference to its secret is.

Then `POST /connections/<connection id>/validate` tries each read once and names any RAM
action the role is missing.

## Hosts the hub calls

`sts.<sts_region>.aliyuncs.com` (to assume the scanner role) and `ram.aliyuncs.com`.
NETWORK.md lists them.
