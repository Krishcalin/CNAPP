# Marketplace listings — MonitorCloud

MonitorCloud is sold **self-hosted** in every channel. The buyer runs the hub in their own
account, subscription, project or cluster, and the vendor never hosts customer data. For
this reason it can run air-gapped and with zero telemetry (see
[`../../NETWORK.md`](../../NETWORK.md)).

| Channel | Folder | Packaging | Billing |
|---|---|---|---|
| **AWS Marketplace** | this folder (`listing.yaml`, `hub-deploy.yaml`) | container product, hub on EC2 via CloudFormation | `MeterUsage`, dimension `accounts_under_mgmt`, or the contract SKU |
| **Azure Marketplace** | [`azure/`](azure/README.md) | Kubernetes application (CNAB, AKS cluster extension) | Metering Service custom meter `accounts_under_mgmt` |
| **Google Cloud Marketplace** | [`gcp/`](gcp/README.md) | Kubernetes app (Helm deployer, GKE) | Service Control usage metric `accounts_under_mgmt` |
| **Red Hat OpenShift** | [`redhat/`](redhat/README.md) | certified UBI image + certified Helm chart | **none metered**: Red Hat Marketplace closed on 1 April 2025; the vendor's own contract |

The three Kubernetes channels install the same chart, [`../helm/overwatch-hub`](../helm/overwatch-hub/README.md).

## One billing unit everywhere

The billable unit is an **account or scope under management, per hour**. That is an AWS
account, an Azure subscription, a Google Cloud project or a cluster that the hub scanned in
the current month. The quantity is the count of those, distinct across every workspace. It
is reported once an hour, so each hour bills that many account-hours. The dimension id is
the same string in every listing and in the code: `accounts_under_mgmt`
(`hub/cnapp_marketplace_metering.DIMENSION`). `tests/test_marketplace_packaging.py` fails if
any of them becomes different.

## What the metering does and does not do

- **Off by default, exactly one marketplace.** The worker sends usage only when one
  marketplace's billing identity is present: an AWS product code, the Azure extension's
  injected plan id + resource id + identity, or a Google service name + reporting Secret.
  If none is present, nothing is sent. That is the default, and it is the case for every
  air-gapped, contract, private-offer or OpenShift install. If two are present, nothing is
  sent either, and the worker logs why. The chart also refuses to render that configuration.
- **Three gates, fail-open.** The billing identity, an injected client factory and a metering
  store must all be present (`hub/cnapp_worker.meter_marketplace_usage`). A failed usage call
  is logged and retried on the next tick within the hour. It never stops a scan.
- **No double billing across restarts.** Each delivered hour is recorded in the metering
  ledger and not sent again. Each marketplace also refuses a second record for the same
  hour (AWS `DuplicateRequestException`, Azure HTTP 409 `Duplicate`, Google a deterministic
  `operationId`). If the ledger cannot be read, the hour is not sent.
- **No backfill.** If the worker was down for an hour, that hour is not billed afterwards.
- **One hub, one purchase.** Every workspace's accounts bill to the one plan the hub was
  bought under. Nothing a tenant configures reaches a usage record.
- **Only a count.** A usage record carries the marketplace's own identifiers, the
  hour, the dimension and a number. No finding, resource name or estate detail is ever sent.

---

## AWS Marketplace — container product

The buyer runs the hub in their **own** dedicated security account/VPC. MonitorCloud assumes
a read-only role in each onboarded spoke.

| File | Purpose |
|------|---------|
| `listing.yaml` | Listing metadata (title, categories, highlights, pricing dimensions) for the Marketplace Management Portal. |
| `hub-deploy.yaml` | The CloudFormation the buyer launches to run the hub (EC2 + `CnappHubInstanceProfile` + KMS-encrypted state + egress-restricted SG). |
| (repo) `deploy/cnapp-hub-role.yaml` | The hub role. Deploy it first. |
| (repo) `deploy/cnapp-scanner-role.yaml` / `deploy/terraform/scanner-role/` | Onboarding for each spoke (CFN or Terraform, the role is identical). |

### Buyer flow

1. **Subscribe** in AWS Marketplace, then pull the hub container image.
2. **Deploy the hub role** (`deploy/cnapp-hub-role.yaml`) in the security account.
3. **Deploy the hub** (`hub-deploy.yaml`) into a private subnet. **Connect real auth + a
   secret store before exposing it.** The image is delivered fail-closed: every route
   returns 403 until `current_principal` (IdP/JWT) and a Secrets-Manager/SSM resolver are
   injected.
4. **Onboard spokes** via CFN or Terraform (both create the same `CnappScannerRole` under
   your per-tenant ExternalId).
5. **Usage goes to billing.** See pricing below.

### Pricing (tied to the backend metering)

The billable unit is **accounts and scopes under management**. The backend already emits it
(the `account.active` and `scope.active` monthly gauges). Two dimensions map to that
same unit, so the ledger (`cnapp_metering.usage_rollup_all`) is the authoritative source for
any reconciliation:

- **Metered (`accounts_under_mgmt`, usage).** The running hub reports hourly via
  `cnapp_marketplace_metering.meter_hourly` → `marketplacemetering:MeterUsage`. **Opt-in**
  (`CNAPP_MARKETPLACE_PRODUCT_CODE`). It needs a `marketplacemetering` VPC endpoint. Default
  off.
- **Annual committed (`annual_committed_accounts`, contract / private offer).** A fixed
  annual commitment sized by declared account count, with **no metering egress**. This is
  the SKU for **air-gapped** buyers who cannot (or will not) reach the metering endpoint. It
  is also the billing model of the Red Hat channel.

> **Not in this slice:** live Marketplace product registration (a product code + entitlement
> checks via `aws-marketplace:` APIs). The emitter is ready to be connected. Connect it once
> the listing is provisioned.
