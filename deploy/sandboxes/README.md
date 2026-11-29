# Live-validation sandboxes

Each folder is Terraform for a small, deliberately misconfigured estate. Apply it in a
throwaway account, subscription, project or compartment **you own**, run
`scripts/validate_live.py` against it, then destroy it. Nothing here is applied by
MonitorCloud or by its tests: the test suite never reaches the network.

The point is the one the roadmap gives (§14): every check was written against fixtures by
the same hand that wrote the check, so only a real estate shows whether the checks read the
real shapes. A sandbox plants one defect per check below, so each of those checks should
FAIL. A check that comes back WARN or NOT EVALUATED instead is the finding.

## Before you apply

- **Use a throwaway scope.** The resources are insecure on purpose: SSH and RDP open to the
  internet, public storage, a console user without MFA.
- **Do not delegate the DNS zones.** The Azure and Google Cloud sandboxes plant a CNAME to a
  name nobody holds, to make the takeover checks fail. Give the zone a name whose parent
  domain has **no NS records pointing at it**. The record is then never resolvable on the
  internet, so nobody can take it over, while MonitorCloud still reads it through the
  cloud's API.
- **Oracle Cloud: two paths reach the whole tenancy.** `OCI-PATH-01` and `OCI-PATH-03` end
  at tenancy administration, so their policy is attached to the root compartment and
  cannot be confined to the throwaway compartment. They are planted only with
  `-var plant_tenancy_paths=true` (and `instance_shape`, `instance_image_ocid`). With it,
  an instance with a public IP and SSH open to the internet may manage the tenancy until
  you destroy the sandbox. Set it only in a tenancy that is itself disposable, and
  destroy straight after the run. The instance is given no SSH key, and the sandbox user
  is given no password and no API key.
- **Some resources cost money while they exist** (the Azure free App Service tier and the
  storage are small; the DNS zones are billed per month). Destroy the sandbox when done.

## What each sandbox should make fail

| Sandbox | Check | Planted defect |
|---|---|---|
| `gcp` | `GCP-STG-01` | a bucket whose IAM policy grants `allUsers` |
| `gcp` | `GCP-NET-03` | a firewall rule admitting `0.0.0.0/0` to TCP 22 |
| `gcp` | `GCP-NET-44` | a CNAME to `<bucket>.storage.googleapis.com` for a bucket nobody holds |
| `azure` | `AZ-NSG-01` | a network security group admitting `*` to TCP 22 |
| `azure` | `AZ-STG-06` | a blob container with anonymous `blob` access |
| `azure` | `AZ-APP-01` | an App Service app with `https_only = false` |
| `azure` | `AZ-DNS-01` | a CNAME to an `azurewebsites.net` name nobody holds |
| `oracle` | `OCI-NET-01` | a security list admitting `0.0.0.0/0` to TCP 22 |
| `oracle` | `OCI-NET-02` | a security list admitting `0.0.0.0/0` to TCP 3389 |
| `oracle` | `OCI-OBJ-01` | a bucket with `ObjectRead` public access |
| `oracle` | `OCI-IAM-01` | a user who may use a console password and has no MFA |
| `oracle` | `OCI-PATH-02` | that user's group may `manage all-resources` in a compartment with a compartment under it |
| `oracle` | `OCI-PATH-01` | only with `plant_tenancy_paths = true`: an instance with a public IP behind the open security list, in a dynamic group that may `manage all-resources in tenancy` |
| `oracle` | `OCI-PATH-03` | only with `plant_tenancy_paths = true`: that user's group may `use groups` and `use users` in the tenancy with no guard on Administrators |

`tests/test_sandboxes.py` keeps this table true: every check it names is a registered check
of that provider.

## Run

```sh
cd deploy/sandboxes/gcp      # or azure, oracle
terraform init
terraform apply              # it asks for the variables in main.tf
```

Then, from the repository root, with an explicit credential for the scanner identity (never
an ambient one):

```sh
python scripts/validate_live.py --provider gcp --gcp-scope gcp.project.<number> \
    --gcp-key-file scanner-key.json --gcp-snapshot-out gcp.json
python scripts/validate_live.py --provider azure --azure-scope azure.sub.<id> \
    --azure-tenant <tenant id> --azure-client-id <app id> --azure-cert-file scanner.pem \
    --azure-snapshot-out azure.json
python scripts/validate_live.py --provider oracle --oci-tenancy <tenancy OCID> \
    --oci-user <scanner user OCID> --oci-fingerprint <fingerprint> --oci-region us-ashburn-1 \
    --oci-key-file scanner.pem --oci-snapshot-out oracle.json
```

The scanner identity is the read-only one each provider's onboarding guide creates
(`deploy/gcp`, `deploy/azure`, `deploy/oracle`), not the administrator Terraform used. A
saved snapshot (`--*-snapshot-out`) contains your configuration and no secret; replay it
offline with `--*-replay`.

```sh
terraform destroy
```

## Still open after a run

`OCI-PATH-03` finds the group that administers the tenancy from the policies the scan
lists. Oracle documents a built-in policy for the Administrators group; whether
ListPolicies returns it has not been seen in a real tenancy. If it does not, the check
comes back NOT EVALUATED with "built-in" in its message, and that is the finding.
The Oracle sandbox's attack-path Terraform was checked against the provider's 6.21.0
documents, not applied.

Cloud Run domain mappings are not read yet because Google's reference does not say that a
mapping's name is its domain. A Google Cloud sandbox run with a domain mapping would settle
it.
