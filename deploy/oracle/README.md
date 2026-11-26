# Connecting an Oracle Cloud (OCI) tenancy to MonitorCloud

MonitorCloud reads an Oracle Cloud tenancy with an API key: the Identity API in the home
region, and the Networking and Object Storage APIs in every subscribed region. It runs five
checks:

| Check | Severity | What it finds |
|---|---|---|
| `OCI-IAM-01` | HIGH | An active user who can sign in to the Console with a password has no MFA |
| `OCI-IAM-02` | MEDIUM | An active API signing key is older than 90 days |
| `OCI-NET-01` | HIGH | A security list admits the whole internet to TCP 22 (SSH) |
| `OCI-NET-02` | HIGH | A security list admits the whole internet to TCP 3389 (RDP) |
| `OCI-OBJ-01` | HIGH | An Object Storage bucket allows public reads |
| `OCI-MON-01` | MEDIUM | Cloud Guard is not enabled for the tenancy |

It also reads the tenancy's public IP addresses and the records of its public DNS zones, so
the attack surface's outward view covers Oracle Cloud as it covers the other clouds.

Not read, and why:

- **Network security group rules.** Listing them needs `use network-security-groups`, a
  verb above read. MonitorCloud asks for `inspect` and `read` only, so this waits for an
  owner decision. Until then a port opened only by a network security group is not seen.
- **The audit retention setting.** Oracle's Audit policy reference names its permission
  but no grant for it, so it is left out rather than guessed.
- **Vault keys.** Each vault answers on its own management host, which the hub's list of
  allowed hosts cannot name in advance.
- **OCI Search.**

## What it reads, and the grant each read needs

The permissions are the ones Oracle's IAM policy reference gives each operation.

| Read | OCI operation | Permission | Policy verb |
|---|---|---|---|
| Compartments (the whole tree) | `ListCompartments` | `COMPARTMENT_INSPECT` | `inspect compartments` |
| Users | `ListUsers` | `USER_INSPECT` | `inspect users` |
| Each active user's API keys | `ListApiKeys` | `USER_READ` | `read users` |
| Subscribed regions | `ListRegionSubscriptions` | `TENANCY_INSPECT` | `inspect tenancies` |
| Security lists, per region and compartment | `ListSecurityLists` | `SECURITY_LIST_READ` | `inspect security-lists` |
| Buckets, per region and compartment | `ListBuckets` | `BUCKET_INSPECT` | `inspect buckets` |
| Each bucket's settings | `GetBucket` | `BUCKET_READ` | `read buckets` |
| Cloud Guard's configuration | `GetCloudGuard` | `CG_CONFIG_INSPECT` | `inspect cloud-guard-config` |
| Availability domains, per region | `ListAvailabilityDomains` | `COMPARTMENT_INSPECT` | `inspect compartments` |
| Reserved public IPs, per region and compartment | `ListPublicIps` | `PUBLIC_IP_READ` | `read public-ips` |
| Ephemeral public IPs, per availability domain and compartment | `ListPublicIps` | `PRIVATE_IP_READ` | `inspect private-ips` |
| Public DNS zones, per compartment | `ListZones` | `DNS_ZONE_INSPECT` | `inspect dns-zones` |
| Each public zone's records | `GetZoneRecords` | `DNS_ZONE_READ` and `DNS_RECORD_READ` | `read dns-zones` and `read dns-records` |

The Object Storage namespace is read with `GetNamespace`, which needs no permission.
`read buckets` returns a bucket's settings, never its objects.

Every read is a list. MonitorCloud never creates, changes or deletes anything in the tenancy.

## Three steps

1. **Create a user and a group for MonitorCloud**, and put the user in the group. Then add a
   policy in the root compartment:

   ```text
   Allow group monitorcloud-readers to inspect compartments in tenancy
   Allow group monitorcloud-readers to inspect users in tenancy
   Allow group monitorcloud-readers to read users in tenancy
   Allow group monitorcloud-readers to inspect tenancies in tenancy
   Allow group monitorcloud-readers to inspect security-lists in tenancy
   Allow group monitorcloud-readers to inspect buckets in tenancy
   Allow group monitorcloud-readers to read buckets in tenancy
   Allow group monitorcloud-readers to inspect cloud-guard-config in tenancy
   Allow group monitorcloud-readers to read public-ips in tenancy
   Allow group monitorcloud-readers to inspect private-ips in tenancy
   Allow group monitorcloud-readers to inspect dns-zones in tenancy
   Allow group monitorcloud-readers to read dns-zones in tenancy
   Allow group monitorcloud-readers to read dns-records in tenancy
   ```

   If the group is not in the Default identity domain, write it as
   `<domain name>/monitorcloud-readers`. Oracle: the subject "is prefixed by the name of
   the identity domain unless the default identity domain is used".

2. **Give the user an API signing key.** Generate a key pair without a passphrase, upload
   the public key to the user, and note the key's fingerprint.

3. **Create the connection**: in the console, Cloud Accounts > Connections > Connect
   Oracle Cloud, or `POST /connections/oracle` with these fields:

   | Field | Value |
   |---|---|
   | `tenancy_ocid` | the tenancy OCID |
   | `user_ocid` | the user's OCID |
   | `fingerprint` | the API key's fingerprint (`aa:bb:...`) |
   | `region` | the home region, for example `us-ashburn-1` |
   | `environment` | the realm: `oc1` (commercial), `oc2` or `oc3` (US Government), `oc4` (UK Government) |
   | `private_key_pem` | the private key; the hub stores it behind a secret reference and never returns it |
   | `display_name` | optional |

   Then validate the connection: the hub lists the compartments the key can see.

   The hub calls the Identity host of the connection's realm and home region,
   `identity.<region>.oci.<realm domain>`, and in each subscribed region the Networking
   (`iaas.<region>.<realm domain>`) and Object Storage (`objectstorage.<region>.<realm
   domain>`) hosts (NETWORK.md). An API key signs each request, so
   no token host is reached.

## What a scan says when it cannot read

- A refused read (OCI answers 401, 403 or 404 `NotAuthorizedOrNotFound`) leaves its checks
  NOT EVALUATED and names the missing grant. It is never reported as "no users".
- One user's keys that could not be read are a WARN on that user, and the scan says how
  many users' keys it missed.
- A federated user signs in at their identity provider, so their MFA is not judged here.
- Instance-principal and cross-tenancy connections are stored by the hub but not scanned
  yet: they need a hub running in OCI.
