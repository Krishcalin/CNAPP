# Azure Marketplace — MonitorCloud as a Kubernetes application

This is an **Azure Container offer** with a **Kubernetes application** plan. The buyer deploys
the MonitorCloud hub into their own AKS cluster as a cluster extension, from the Marketplace.
The vendor hosts nothing and receives nothing except the hourly usage count below.

## What this listing does

- Installs `deploy/helm/overwatch-hub` (hub + scan worker, one pod, one state volume) as an
  AKS cluster extension, into a new or an existing cluster (`mainTemplate.json`,
  `createUIDefinition.json`).
- Bills **one custom meter, `accounts_under_mgmt`**. Every hour, the worker sends one
  Marketplace Metering Service usage event. Its quantity is the number of distinct accounts
  and scopes (AWS accounts, Azure subscriptions, Google Cloud projects, clusters) the hub
  scanned this month.
- Authenticates that event with a token for the **extension's own managed identity**. The
  token comes from the node's Instance Metadata Service, and the request names the client id
  the extension injects (`global.azure.identity.clientId`). That is the only authentication
  Microsoft documents for Kubernetes-application metering.

## What it does not do

- It sends nothing else: no telemetry, no findings, no estate data. The usage event carries
  the plan id, the extension's resource id, the meter id, the hour and a count.
- It does not bill on **Azure Government** or **Azure China**. Microsoft states that metered
  billing through the Metering Service "isn't yet supported on the Azure Government Cloud",
  and Kubernetes applications are offered in commercial regions only.
- It does not support **Azure Arc-enabled** clusters, because Microsoft does not support
  custom meters there yet.
- It does not stop scanning when a usage event fails. A failure is logged and retried on the
  next worker tick within the hour. Billing never stops the product.

## How the hub knows it is an Azure Marketplace deployment

The cluster extension replaces three chart values at deployment time:
`global.azure.identity.clientId`, `global.azure.marketplace.planId` and
`global.azure.extension.resourceId`. In the chart, each one holds Microsoft's `DONOTMODIFY`
placeholder. The chart passes them to the worker as `CNAPP_MARKETPLACE_AZURE_*`, and the hub
bills only when all three are real (`hub/cnapp_marketplace_metering.settings_from_env`).
Outside Azure Marketplace they stay placeholders and nothing is billed. If another
marketplace's billing values are also present, the chart refuses to render and the hub
refuses to bill.

## No double billing

- Microsoft accepts one event per resource, dimension and hour. A second one gets HTTP 409
  with `acceptedMessage.status = "Duplicate"`. The hub records that as "nothing to do".
- The hub also records each delivered hour in its metering ledger, so a restarted worker
  does not resend that hour. If the ledger cannot be read, the hour is not sent.
- One pod, one worker: the chart runs exactly one replica.

## Building the CNAB

Microsoft's `container-package-app` (CPA) tool builds and pushes the bundle. The chart is not
duplicated in this repository, so build from a staging directory:

```bash
STAGE=$(mktemp -d)
cp deploy/marketplace/azure/{manifest.yaml,mainTemplate.json,createUIDefinition.json} "$STAGE"/
cp -r deploy/helm/overwatch-hub "$STAGE"/overwatch-hub
# In "$STAGE"/overwatch-hub/values.yaml set global.azure.images.hub.registry to your ACR
# (CPA requires every image to be referenced from global.azure.images), and in
# "$STAGE"/manifest.yaml set registryServer to the same ACR.
# Then, inside Microsoft's CPA container (image name and run flags: Microsoft's
# "Prepare Azure Kubernetes technical assets" page), with "$STAGE" mounted:
#   az login && az acr login -n <acr>
#   cpa verify && cpa buildbundle
```

Then, in Partner Center: create the Azure Container offer, add a Kubernetes application plan,
set the cluster extension type `OverWatch.Hub`, and define the custom meter with dimension id
**`accounts_under_mgmt`** on every plan.

## Requirements checked against Microsoft's documentation (2026-11)

| Requirement | Where |
|---|---|
| `manifest.yaml` fields, `extensionRegistrationParameters.defaultScope` and `namespace` | Azure container technical assets (Kubernetes) |
| `clusterArmTemplate` spelling | the official samples (the docs table writes `clusterARMTemplate`) |
| ARM template: only `managedClusters` and `KubernetesConfiguration/extensions`; the `plan` block from `DONOTMODIFY` variables | technical assets + sample `k8s-offer-azure-vote` |
| `createUIDefinition`: schema, handler, version `0.1.2-preview`, `resourceGroup.allowExisting: true` | sample + packaging troubleshooting |
| Images from `global.azure.images.<name>.{registry,image,tag}` | technical assets |
| Custom meters: `global.azure.identity.clientId`, `global.azure.marketplace.planId`, `global.azure.extension.resourceId` | technical assets + sample `k8s-offer-azure-vote-custom-meters` |
| Token: IMDS with the identity's `client_id`, resource `20e940b3-4c77-4b0b-9a53-9e16a1b010a7` | Marketplace metering service authentication |
| `POST https://marketplaceapi.microsoft.com/api/usageEvent?api-version=2018-08-31`, body `resourceUri`/`quantity`/`dimension`/`effectiveStartTime`/`planId`, 409 `Duplicate` | Container metered billing + Metering Service APIs |

Not confirmed from Microsoft's documentation:

- which ARM parameters `cpa verify` requires beyond the sample's;
- the `global.azure.images` key for a digest (no sample uses one);
- the exact form of the injected resource id.

The values here follow the official samples.
