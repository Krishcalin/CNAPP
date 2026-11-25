# Connecting an Oracle Cloud (OCI) tenancy to MonitorCloud

This is the first Oracle Cloud slice. MonitorCloud reads the tenancy's Identity API with an
API key and runs two checks:

| Check | Severity | What it finds |
|---|---|---|
| `OCI-IAM-01` | HIGH | An active user who can sign in to the Console with a password has no MFA |
| `OCI-IAM-02` | MEDIUM | An active API signing key is older than 90 days |

It reads nothing else yet: no networks, no buckets, no OCI Search. A later slice adds them.

## What it reads, and the grant each read needs

The permissions are the ones Oracle's IAM policy reference gives each operation.

| Read | OCI operation | Permission | Policy verb |
|---|---|---|---|
| Compartments (the whole tree) | `ListCompartments` | `COMPARTMENT_INSPECT` | `inspect compartments` |
| Users | `ListUsers` | `USER_INSPECT` | `inspect users` |
| Each active user's API keys | `ListApiKeys` | `USER_READ` | `read users` |

Every read is a list. MonitorCloud never creates, changes or deletes anything in the tenancy.

## Three steps

1. **Create a user and a group for MonitorCloud**, and put the user in the group. Then add a
   policy in the root compartment:

   ```text
   Allow group monitorcloud-readers to inspect compartments in tenancy
   Allow group monitorcloud-readers to inspect users in tenancy
   Allow group monitorcloud-readers to read users in tenancy
   ```

   If the group is not in the Default identity domain, write it as
   `<domain name>/monitorcloud-readers`. Oracle: the subject "is prefixed by the name of
   the identity domain unless the default identity domain is used".

2. **Give the user an API signing key.** Generate a key pair, upload the public key to the
   user, and note the key's fingerprint. Store the private key (PEM) in the hub's secret
   store, so the connection holds only a reference to it.

3. **Create the connection** (`POST /connections`):

   | Field | Value |
   |---|---|
   | `provider` | `oracle` |
   | `environment` | the realm: `oc1` (commercial), `oc2` or `oc3` (US Government), `oc4` (UK Government) |
   | `root_scope_kind` | `tenancy` |
   | `root_scope_native_id` | the tenancy OCID |
   | `auth_method` | `api_key` |
   | `credential_ref` | the secret reference of the private key |
   | `trust_binding` | `{"user_ocid": "...", "fingerprint": "aa:bb:...", "region": "us-ashburn-1"}` |

   The hub calls only the Identity host of the connection's realm and home region,
   `identity.<region>.oci.<realm domain>` (NETWORK.md). An API key signs each request, so
   no token host is reached.

## What a scan says when it cannot read

- A refused read (OCI answers 401, 403 or 404 `NotAuthorizedOrNotFound`) leaves its checks
  NOT EVALUATED and names the missing grant. It is never reported as "no users".
- One user's keys that could not be read are a WARN on that user, and the scan says how
  many users' keys it missed.
- A federated user signs in at their identity provider, so their MFA is not judged here.
- Instance-principal and cross-tenancy connections are stored by the hub but not scanned
  yet: they need a hub running in OCI.
