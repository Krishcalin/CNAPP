# Multi-cloud: Oracle Cloud (OCI)

- **First slice (2026-11-25).** The Identity API only, through an API key.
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
