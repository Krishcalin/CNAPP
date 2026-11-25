# Terraform: `CnappScannerRole` onboarding module

This is the IaC alternative to the CloudFormation Launch-Stack flow
([`deploy/cnapp-scanner-role.yaml`](../../cnapp-scanner-role.yaml)). `terraform apply`
creates a role **byte-equivalent in effect** to the CFN. It is the read-only cross-account
`CnappScannerRole`. Only the CNAPP hub role can assume it, and only with your per-tenant
`sts:ExternalId`. A structural parity test (`tests/test_terraform_parity.py`) asserts that
the two stay the same.

## Usage

```hcl
module "cnapp_scanner_role" {
  source       = "github.com/Krishcalin/AWS-Security-Scanner//deploy/terraform/scanner-role"
  external_id  = var.cnapp_external_id            # from the onboarding screen (>= 16 chars)
  hub_role_arn = "arn:aws:iam::<HUB_ACCT>:role/CnappHubRole"

  # optional read-only extensions (default off); enable only what you use:
  # enable_dspm_surfaces = true
  # enable_cdr_forensics = true
  # enable_flowlog_insights = true
  # flow_log_group_arns    = ["arn:aws:logs:us-east-1:<ACCT>:log-group:/vpc/flowlogs:*"]
  # enable_eks_kspm        = true
  # eks_cluster_names      = ["prod-cluster"]
  # enable_sidescan        = true                 # WRITES (snapshot lifecycle), tag-scoped
}

output "cnapp_role_arn" { value = module.cnapp_scanner_role.role_arn }
```

### AWS GovCloud (US) and China

The module reads the partition it is applied in (`data "aws_partition" "current"`) and
builds every ARN from it. So the same code applies in `aws-us-gov` and `aws-cn`. Pass the
hub's role **in that partition**, for example
`arn:aws-us-gov:iam::<HUB_ACCT>:role/CnappHubRole`. This is needed because IAM cannot trust
a principal across partitions. A precondition refuses a hub role from another partition at
`terraform plan`. The hub must also have an identity in that partition
(`CNAPP_AWS_PARTITIONS`, see `hub/cnapp_server.py`).

## Notes

- **IAM is global.** Apply in exactly **one region per account**. A second region fails
  with an error on the duplicate global role. The CFN's `CAPABILITY_NAMED_IAM` caveat is
  the same.
- **Never `ReadOnlyAccess`.** Only `SecurityAudit` + `ViewOnlyAccess` are attached. This is
  the same narrower list/describe access as the CFN. `ReadOnlyAccess` would grant workload
  DATA reads, so it is excluded on purpose.
- **Org-wide onboarding.** For a whole AWS Organization, run this module from a
  StackSet-equivalent (`for_each` over accounts with per-account provider aliases, or an
  `aws_cloudformation_stack_set` wrapping [`deploy/cnapp-stackset.md`](../../cnapp-stackset.md)).
- **Air-gap.** Fill the provider mirror in advance (see `versions.tf`) so that
  `terraform init` needs no registry.
- **Partition.** Every ARN is built from the partition the module is applied in, as the
  CFN does with `${AWS::Partition}`. See "AWS GovCloud (US) and China" above.
