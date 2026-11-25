# Org-wide onboarding — CloudFormation StackSet (auto-enroll)

Onboard a whole AWS Organization in one step. A **service-managed StackSet** deploys
`CnappScannerRole` (from [`cnapp-scanner-role.yaml`](./cnapp-scanner-role.yaml)) to
every current member account. **AutoDeployment** enrolls every *future* account
that joins a targeted OU. You do not need to do anything for each account.

This is the organization version of the single-account Launch-Stack flow. It
matches how Wiz/Orca "connect organization" works.

## Prerequisites (management account, once)

Service-managed StackSets require Organizations trusted access. To run the
StackSet from the CNAPP hub (and not from the management account), you must also
register the hub as a **delegated administrator**:

```bash
# 1. Enable trusted access for StackSets across the org
aws organizations enable-aws-service-access \
  --service-principal stacksets.cloudformation.amazonaws.com

# 2. Delegate StackSet administration to the CNAPP hub account
aws organizations register-delegated-administrator \
  --service-principal member.org.stacksets.cloudformation.amazonaws.com \
  --account-id HUB_ACCOUNT_ID
```

## Create the StackSet (from the hub / delegated admin)

```bash
aws cloudformation create-stack-set \
  --stack-set-name CnappScannerRole \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --call-as DELEGATED_ADMIN \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=HubRoleArn,ParameterValue=arn:aws:iam::HUB_ACCOUNT_ID:role/CnappHubRole \
               ParameterKey=ExternalId,ParameterValue=EXTERNAL_ID \
  --template-body file://cnapp-scanner-role.yaml
```

**GovCloud (US) / China organisations.** An organisation is in one partition, so its
StackSet is created there. Use the hub's role **in that partition**
(`arn:aws-us-gov:iam::HUB_ACCOUNT_ID:role/CnappHubRole` for GovCloud) and `--region
us-gov-west-1`. The template builds every ARN from `${AWS::Partition}`, so it is the same
file. The hub needs an identity in that partition (`CNAPP_AWS_PARTITIONS`).

Then create stack instances against the OU(s). Use the org **root** instead if every
new account, in any part of the org, must onboard:

```bash
aws cloudformation create-stack-instances \
  --stack-set-name CnappScannerRole \
  --call-as DELEGATED_ADMIN \
  --deployment-targets OrganizationalUnitIds=ou-xxxx-xxxxxxxx \
  --regions us-east-1              # IAM is global -> exactly ONE region
```

## Notes / gotchas

- **One region only.** `CnappScannerRole` is a global IAM resource. If you target
  a second region, it fails with an error on the duplicate role.
- **AutoDeployment scope.** New accounts auto-enroll **only** when they enter a
  *targeted* OU. Target the org root to include new accounts in any part of the org.
- **`RetainStacksOnAccountRemoval=false`.** When an account leaves the org, its
  scanner role is removed with it. No trust to the hub is left behind.
- **The hub then discovers accounts** via `organizations:ListAccounts`
  (`aws_live_scanner.list_org_accounts`). It scans each account by assuming
  `CnappScannerRole` with that account's ExternalId. There is one scan job per
  account, so each job stays well under the 1-hour STS session TTL.
- **One ExternalId for the org, or one per account?** For an org StackSet a single
  ExternalId is applied to every account (it is a StackSet parameter). Per-account
  ExternalIds require per-account stack instances with parameter overrides. Choose
  that only if your threat model needs to revoke one account without issuing a new
  ExternalId for the whole org. In both cases the hub secret store holds the value
  per account.
