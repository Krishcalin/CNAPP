# Multi-cloud: Oracle Cloud (OCI)

- **First slice (2026-11-25).** The Identity API, through an API key.
  - **Reads** (`engine/oracle_inventory.READS`): `compartments` (ListCompartments, the
    whole subtree, `inspect compartments`), `users` (ListUsers, `inspect users`) and
    `api_keys` (ListApiKeys per active user, `read users`). The permissions are the ones
    Oracle's IAM policy reference gives each operation. A refused, throttled or failed read
    is a gap; one user's failed key read is that user's WARN and a `partial` entry; more
    than `MAX_USERS` active users makes the key read a gap.
  - **Checks** (`engine/oracle_checks.py`): `OCI-IAM-01` (a console-password user without
    MFA, HIGH) and `OCI-IAM-02` (an active API key older than 90 days, MEDIUM). Field names
    are the `oci` SDK models (2.192.0), read from the installed package, not from memory.
    A federated user's MFA is not judged (INFO). An unstated field is a WARN.
  - **Only a tenancy is scanned.** `oracle_inventory.tenancy_of` refuses a compartment
    scope: users and API keys live at the tenancy.
  - **The SDK is confined** (D15) to `providers/oracle_client.py`, imported by
    `providers/oracle_plugin.open_session` only, so tests that inject
    `tests/_fake_oracle.FakeIdentity` never import it. The client takes the Identity host
    from `engine/cnapp_endpoints` (`directory` role) with a checked region and passes it
    explicitly, so the SDK resolves no region itself. OCI answers a missing grant with 401,
    403 or 404 `NotAuthorizedOrNotFound`; all three are `ReadDenied`.
  - **Auth:** `api_key` only. The trust binding holds `user_ocid`, `fingerprint` and
    `region`; the PEM private key is behind `credential_ref`. `instance_principal` and
    `cross_tenancy` are stored but refused at session time with the reason.
  - **Not in this slice:** OCI Search (its results depend on per-type grants, so it is
    never a whole inventory under the read grammar, which refuses `all-resources`), the
    networking, storage and compute reads, the policy-statement parser, CIS OCI mapping,
    the access graph, console onboarding. Onboarding is `deploy/oracle/README.md`.
  - **Tests:** `tests/test_oracle.py`.
- **Second slice (2026-11-25).** Regional reads and console onboarding.
  - **Reads:** `regions` (ListRegionSubscriptions, `inspect tenancies`), then in each READY
    region and each active compartment (the root included) `security_lists`
    (ListSecurityLists, `inspect security-lists`) and `buckets` (ListBuckets, `inspect
    buckets`), then `bucket_details` (GetBucket per bucket, `read buckets`). GetNamespace
    needs no permission. `oracle_inventory._per_target` makes one row per target; a failed
    target is its own gap; more than `MAX_TARGETS` pairs is a gap. Unlisted compartments
    leave the root compartment the only one read, recorded in `partial`.
  - **Checks:** `OCI-NET-01` / `OCI-NET-02` (HIGH): a security list admits `0.0.0.0/0` or
    `::/0` to TCP 22 / 3389. `protocol` "all", or "6" with no `tcp_options` or no
    destination range, is every port (the SDK's TcpOptions: "If you specify TCP as the
    protocol but omit this object, then all destination ports are allowed"); a
    SERVICE_CIDR_BLOCK source is not the internet. `OCI-OBJ-01` (HIGH): a bucket's
    `public_access_type` is `ObjectRead` or `ObjectReadWithoutList`.
  - **Not read, and why:** network security groups (next slice); the audit retention
    setting (Oracle names its permission, AUDIT_CONFIGURATION, but no verb and resource
    type grant it, so no check could name its grant); OCI Search.
  - **Endpoints:** the Networking (`iaas.{region}.<domain>`) and Object Storage
    (`objectstorage.{region}.<domain>`) hosts are in `cnapp_endpoints` (`inventory` role),
    as the SDK's own endpoint templates give them. `oracle_client.endpoint(env, region,
    service)` picks the host; one SDK client per service and region.
  - **Onboarding:** `POST /connections/oracle` (`hub/cnapp_service.connect_oracle`) checks
    the fields with `oracle_inventory.connection_problem` (one definition for the hub and
    the client), refuses an encrypted key, and stores the key behind a secret reference.
    The console's form is `frontend/src/components/OracleOnboarding.tsx`.
    `tests/test_oracle.py` keeps the console's and the guide's policy statements equal to
    `READS`.
  - **Live validation:** `scripts/validate_live.py --provider oracle` (explicit API key) and
    `--oci-replay`; the sandbox is `deploy/sandboxes/oracle`.
- **Third slice (2026-11-25).** Cloud Guard, the outward view, the grant-naming probe.
  - **Reads:** `cloud_guard` (GetCloudGuard, `inspect cloud-guard-config`, home region);
    `availability_domains` (`inspect compartments`); `public_ips_regional` (ListPublicIps
    scope REGION, `read public-ips`) and `public_ips_ad` (scope AVAILABILITY_DOMAIN,
    `inspect private-ips`, which ephemeral IPs need); `dns_zones` (ListZones scope GLOBAL,
    `inspect dns-zones`) and `dns_records` (GetZoneRecords, `read dns-records` and `read
    dns-zones`: a `Read` names extra grants in `also`, and `grants` is all of them).
  - **Check:** `OCI-MON-01` (MEDIUM), Cloud Guard's status is DISABLED.
  - **Outward view:** `OracleScan.held_public` (the public IPs; whole only when every
    address read had no gap and nothing partial) and `OracleScan.dns_inventory` (the public
    zones' A, AAAA and CNAME records). The hub reads Oracle scopes in `outside_estate` and
    records their address history.
  - **Probe:** each read is tried once in the home region and root compartment; a refusal
    adds the read's grants to "the key cannot <grants>; apply the policy in
    deploy/oracle/README.md", which `frontend/src/lib/clusterReader.missingOracleGrants`
    parses for the console's notice. Reads that need an object first (`read buckets`,
    `read dns-records`, `read dns-zones`) are named as not probed.
  - **Not read:** network security group rules need `use network-security-groups`, above
    the read grammar (D36, open); Vault keys answer on per-vault hosts the endpoint
    registry cannot pin.
- **Fourth slice (2026-11-26).** The access graph and `OCI-PATH-01`.
  - **Reads:** `policies` (ListPolicies in the tenancy and each compartment, `inspect
    policies`, which "includes the contents of the policies themselves");
    `dynamic_groups` (`inspect dynamic-groups`); `groups` (`inspect groups`) and
    `group_memberships` (ListUserGroupMemberships one group at a time, because the SDK
    says a user or group filter is required; `inspect groups` and `inspect users`);
    `instances` (ListInstances, INSTANCE_READ, `read instances`); `subnets` (`inspect
    subnets`); `vnic_attachments` (`inspect vnic-attachments` and `inspect instances`)
    and `vnics` (GetVnic per attached VNIC, `inspect vnics`). Compute answers on the
    `iaas.` host, so no new host. The client drops an instance's `metadata` and
    `extended_metadata` (SSH keys, cloud-init user data) before anything is kept.
  - **Graph** (`engine/oracle_graph.py`): internet -EXPOSED_TO-> `OracleVnic`
    -ATTACHED_TO-> `OracleInstance` -HAS_ROLE-> `OracleDynamicGroup` -CAN_PRIVESC_TO->
    `AdminCapability`; `OracleUser` -HAS_ROLE-> `OracleGroup` -CAN_PRIVESC_TO-> admin.
    Exposure is a public IP plus a security list rule from 0.0.0.0/0 or ::/0, decided by
    the subnet's routes (`internet_route`, see "Routes to an internet gateway" below);
    NSG-only VNICs are undetermined (D36). Dynamic
    group rules: `any|all {...}` over `instance.id`, `instance.compartment.id` and
    `tag.<ns>.<key>.value`; anything else is undetermined. Administration is a
    root-compartment `manage all-resources|policies in tenancy`; a `where` clause
    conditions the hop; `any-group`/`any-user` cover every identity. The grammar is
    Oracle's Policy Syntax page; an unreadable root statement makes "no route" NOT
    ESTABLISHED.
  - **Check:** `OCI-PATH-01` (CRITICAL). Ranked paths and choke points come from
    `cnapp_estate`/`cnapp_correlate` with the Oracle vocabulary. A gap in any path input
    leaves the check NOT EVALUATED and the paths unranked, with a caveat.
  - **Policy:** 21 statements now (`deploy/oracle/README.md`, the console's snippet).
  - **Not yet:** the roadmap's other Oracle paths (#2-#6: parent-compartment grants,
    PARs, OKE, `use groups`, Functions); a vulnerability source for
    instances (the KEV step of path #1); the sandbox does not plant `OCI-PATH-01`.


## Routes to an internet gateway (2026-11-29)

`route_tables` (ListRouteTables, `inspect route-tables`) and `internet_gateways`
(ListInternetGateways, `inspect internet-gateways`) are read per region and compartment.
`oracle_graph`'s `internet_route` decides a public VNIC's exposure:
- **Unconditioned:** a 0.0.0.0/0 or ::/0 rule to an enabled gateway.
- **None:** no route to an enabled gateway.
- **Conditioned, with why:** the routes were not read, or only a narrower range is routed.
