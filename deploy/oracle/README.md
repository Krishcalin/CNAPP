# Connecting an Oracle Cloud (OCI) tenancy to MonitorCloud

MonitorCloud reads an Oracle Cloud tenancy with an API key: the Identity API in the home
region, and the Networking, Compute and Object Storage APIs in every subscribed region. It
runs nine checks:

| Check | Severity | What it finds |
|---|---|---|
| `OCI-IAM-01` | HIGH | An active user who can sign in to the Console with a password has no MFA |
| `OCI-IAM-02` | MEDIUM | An active API signing key is older than 90 days |
| `OCI-NET-01` | HIGH | A security list admits the whole internet to TCP 22 (SSH) |
| `OCI-NET-02` | HIGH | A security list admits the whole internet to TCP 3389 (RDP) |
| `OCI-OBJ-01` | HIGH | An Object Storage bucket allows public reads |
| `OCI-MON-01` | MEDIUM | Cloud Guard is not enabled for the tenancy |
| `OCI-PATH-01` | CRITICAL | An instance the internet can reach is in a dynamic group that can administer the tenancy |
| `OCI-PATH-02` | HIGH | An instance the internet can reach, or a user whose sign-in is weak, may manage a compartment that has compartments under it, which inherit the grant |
| `OCI-PATH-03` | HIGH | A user whose sign-in is weak may change group membership with nothing excluding the group that administers the tenancy, and so can add themself to it |

It also reads the tenancy's public IP addresses and the records of its public DNS zones, so
the attack surface's outward view covers Oracle Cloud as it covers the other clouds.

It draws the tenancy's access graph: which instances the internet reaches (a public IP on a
VNIC whose subnet's security lists admit 0.0.0.0/0), which dynamic groups each instance is
in (their matching rules), and which groups and dynamic groups a root-compartment policy
lets `manage all-resources` or `manage policies` in tenancy. `OCI-PATH-01` is decided on
that graph, and its attack paths and choke points are ranked like the other clouds'. The
subnet's route table is read too (`inspect route-tables`, `inspect internet-gateways`). An
exposed hop has no condition when the subnet routes 0.0.0.0/0 or ::/0 to an enabled internet
gateway. It is not drawn when the subnet routes none. It carries a condition when the routes
could not be read or only a narrower range is routed.

The same graph decides two more paths, from the same reads (no new statement to apply):

- `OCI-PATH-02`. A policy that lets a group or dynamic group `manage all-resources` or
  `manage policies` in a compartment also holds in every compartment under it (Oracle:
  "Compartments inherit any policies from their parent compartment"). It fails when the
  holder is easy to become: an instance the internet reaches, or a user whose sign-in is
  weak, meaning `OCI-IAM-01` or `OCI-IAM-02` fails for them.
- `OCI-PATH-03`. Adding a user to a group takes both `use groups` and `use users`
  (Oracle's IAM policy reference). A weakly signed-in user who holds both in the tenancy
  can add themself to the group that administers it, unless both statements carry the
  condition Oracle documents: `where target.group.name != 'Administrators'`. A `where`
  clause MonitorCloud cannot decide marks the hop as carrying a condition.

`read instances` lets the key read an instance's metadata, which can hold SSH keys and
cloud-init user data. MonitorCloud drops `metadata` and `extended_metadata` as each list
arrives and never stores them.

Not read, and why:

- **Network security group rules.** Listing them needs `use network-security-groups`, a
  verb above read. MonitorCloud asks for `inspect` and `read` only, so this waits for an
  owner decision. Until then a port opened only by a network security group is not seen,
  and an instance whose security lists admit nothing but which has network security groups
  is reported by `OCI-PATH-01` as not established, never as closed.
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
| Policies, in the tenancy and each compartment | `ListPolicies` | `POLICY_READ` | `inspect policies` |
| Dynamic groups and their matching rules | `ListDynamicGroups` | `DYNAMIC_GROUP_INSPECT` | `inspect dynamic-groups` |
| Groups | `ListGroups` | `GROUP_INSPECT` | `inspect groups` |
| Each group's members | `ListUserGroupMemberships` | `GROUP_INSPECT` and `USER_INSPECT` | `inspect groups` and `inspect users` |
| Instances, per region and compartment | `ListInstances` | `INSTANCE_READ` | `read instances` |
| Subnets, per region and compartment | `ListSubnets` | `SUBNET_READ` | `inspect subnets` |
| Route tables, per region and compartment | `ListRouteTables` | `ROUTE_TABLE_READ` | `inspect route-tables` |
| Internet gateways, per region and compartment | `ListInternetGateways` | `INTERNET_GATEWAY_READ` | `inspect internet-gateways` |
| VNIC attachments, per region and compartment | `ListVnicAttachments` | `VNIC_ATTACHMENT_READ` and `INSTANCE_INSPECT` | `inspect vnic-attachments` and `inspect instances` |
| Each attached VNIC | `GetVnic` | `VNIC_READ` | `inspect vnics` |

The Object Storage namespace is read with `GetNamespace`, which needs no permission.
`read buckets` returns a bucket's settings, never its objects. Oracle says the operation to
list policies "includes the contents of the policies themselves", so `inspect policies`
reads the statements.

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
   Allow group monitorcloud-readers to inspect policies in tenancy
   Allow group monitorcloud-readers to inspect dynamic-groups in tenancy
   Allow group monitorcloud-readers to inspect groups in tenancy
   Allow group monitorcloud-readers to read instances in tenancy
   Allow group monitorcloud-readers to inspect instances in tenancy
   Allow group monitorcloud-readers to inspect subnets in tenancy
   Allow group monitorcloud-readers to inspect route-tables in tenancy
   Allow group monitorcloud-readers to inspect internet-gateways in tenancy
   Allow group monitorcloud-readers to inspect vnic-attachments in tenancy
   Allow group monitorcloud-readers to inspect vnics in tenancy
   ```

   A tenancy connected before the access graph needs the last eight statements added. Until
   then the new reads are reported as refused and `OCI-PATH-01` as not evaluated.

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
   `identity.<region>.oci.<realm domain>`, and in each subscribed region the Networking and
   Compute (both `iaas.<region>.<realm domain>`) and Object Storage (`objectstorage.<region>.<realm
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
