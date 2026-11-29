# Multi-cloud: Alibaba Cloud

- **First slice (2026-11-29).** RAM's user APIs, through an assumed scanner role.
  International site only (roadmap Phase 4, A0).
  - **Module names are `ali_*`**, the prefix D15 gives Alibaba's SDK importers and
    `tests/test_layering.py` gives the provider: `providers/ali_plugin.py`,
    `providers/ali_client.py`, `engine/ali_inventory.py`, `engine/ali_checks.py`. The
    scope prefix is `ali.` and check ids start `ALI-`.
  - **Reads** (`engine/ali_inventory.READS`, RAM API version 2015-05-01): `users`
    (ListUsers, paged to the end, `ram:ListUsers`), `login_profiles` (GetLoginProfile per
    user, `ram:GetLoginProfile`), `mfa_devices` (GetUserMFAInfo per user who has a logon
    profile, `ram:GetUserMFAInfo`) and `access_keys` (ListAccessKeys per user,
    `ram:ListAccessKeys`). Each action is the `ramActions` entry of that operation's
    `api.json` on api.alibabacloud.com (read 2026-11-29).
    - RAM answers `EntityNotExist.User.LoginProfile` and `EntityNotExist.User.MFADevice`
      for a user who has none. The source returns `None` for those: a stated absence.
    - A refused, throttled or failed read is a gap. One user's failed read is that user's
      WARN and a `partial` entry. More than `MAX_USERS` (2000) users makes the per-user
      reads a gap. An answer that lacks its list is a failed read, never an empty one.
  - **Checks** (`engine/ali_checks.py`): `ALI-IAM-01` (a RAM user with a console logon
    profile and no MFA device bound, HIGH) and `ALI-IAM-02` (an `Active` AccessKey pair
    older than 90 days by `CreateDate`, MEDIUM). Field names are the SDK models'
    (`alibabacloud_ram20150501` 1.5.0), read from the installed package.
    - A profile with `MFABindRequired` and no device still FAILs: until a device is bound
      the password alone signs in.
    - An unstated `Status` or `CreateDate` is a WARN. An `Inactive` key is not judged.
    - No CIS Alibaba Cloud number is cited: the benchmark mapping was not read.
    - Remediation is `aliyun ram <ApiName> --<Param> <value>`, the form the aliyun CLI's
      README gives, with the parameters RAM's API reference names.
  - **Only an account is scanned.** `ali_inventory.account_of` refuses a Resource
    Directory (`ali.rd.*`) or a folder: the fan-out over member accounts is not built.
  - **Auth.** Every session is the customer's scanner role, taken with `sts:AssumeRole`
    and an ExternalId, and `GetCallerIdentity` must report the connection's account
    before anything is read.
    - The trust binding holds `role_arn` (in the scanned account), `sts_region` and
      `external_id_ref`. The ExternalId is never in the trust binding. Its secret is a JSON
      object `{"account_id", "external_id"}`, and one minted for another account is
      refused before anything is sent to STS.
    - `access_key`: the hub's own RAM user's AccessKey pair behind `credential_ref`
      (`{"access_key_id", "access_key_secret"}`) signs the AssumeRole call. The hub rates
      it DEGRADED (a long-lived shared secret). It is the one method that works today.
    - `oidc_role`: `AssumeRoleWithOIDC` into the hub's own role, then the same AssumeRole.
      The plugin takes the token from an `assertion` callable. The hub passes none, so the
      method is refused with the reason: whether Alibaba Cloud accepts the hub's AWS-signed
      token is open (roadmap §13).
    - `ecs_role` is stored and refused at session time.
    - `ResourceDirectoryAccountAccessRole`, and a role in any other account, are refused.
  - **China.** The `china` environment is refused when a session opens
    (`ali_inventory.environment_problem`), and so is a mainland China STS region
    (`region_problem`; `cn-hongkong` is accepted). The plugin's `refused_environments`
    keeps NETWORK.md from listing the China row as called.
  - **The SDK is confined** (D15) to `providers/ali_client.py`, imported inside
    `ali_plugin.open_session` only. Tests inject `tests/_fake_alibaba.FakeRam` and never
    import it. The test image need not have it: the two client tests skip without it.
    - Pins: `alibabacloud_ram20150501==1.5.0`, `alibabacloud_sts20150401==1.2.0`,
      `alibabacloud_tea_openapi==0.4.8`.
    - The client passes each host from `engine/cnapp_endpoints` and pins
      `endpoint_suffix`. Left unset, `alibabacloud_tea_openapi` reads
      `ALIBABA_CLOUD_ENDPOINT_SUFFIX` from the environment and rewrites the host.
    - `providers/` code may not call `str.startswith`: the D11 ratchet reads any method
      starting `start` as a mutating SDK call.
    - `darabonba` and `Tea` arrive with the SDK and are not in D15's package map. The
      client imports neither.
  - **Endpoints:** `sts.{region}.aliyuncs.com` (token role) and `ram.aliyuncs.com`
    (directory role), as the SDK's `regional` and `central` endpoint rules give them.
  - **Onboarding** is `deploy/alibaba/README.md`: the trust policy, the four-action
    scanner policy (a test keeps it equal to `READS`), the two secrets, and
    `POST /connections`. There is no console form and no `POST /connections/alibaba` yet.
  - **Not in this slice:** the account's root identity, RAM roles and policies, groups,
    Resource Directory, every regional resource, the access graph and attack paths,
    effective permissions, Security Center, ActionTrail, Cloud Config, the residency
    guard, ACK, a hub-minted ExternalId, a working keyless method, live validation
    (`scripts/validate_live.py` refuses `--provider alibaba`), a session longer than one
    STS token's life.
  - **Tests:** `tests/test_alibaba.py`; the golden is
    `tests/golden/clouds/alibaba.serialized.json` (no graph: `GRAPHLESS` in
    `tests/test_cloud_golden_parity.py`).
