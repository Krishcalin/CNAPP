# Google Cloud Marketplace — MonitorCloud as a Kubernetes app

This is a **Kubernetes app** listing. The buyer deploys the MonitorCloud hub into their own GKE
cluster from the Marketplace, through a Helm deployer image. The vendor hosts nothing and
receives nothing except the hourly usage report below.

## What this listing does

- Deploys `deploy/helm/overwatch-hub` (hub + scan worker, one pod, one state volume) with the
  deployer built from `Dockerfile.deployer` and `schema.yaml`. It registers the chart as an
  `app.k8s.io/v1beta1` Application (rendered only where that CRD exists).
- Bills **one usage metric, `accounts_under_mgmt`**. Every hour the worker calls Service
  Control `services.check` and then `services.report` for the hour that has just ended. The
  value is the number of distinct accounts and scopes (AWS accounts, Azure subscriptions,
  Google Cloud projects, clusters) the hub scanned this month. So the hour bills that many
  account-hours.
- Authenticates as the reporting service account Marketplace provisions. Its key arrives in
  the **reporting Secret** (`REPORTING_SECRET` in `schema.yaml`). The chart mounts that
  Secret into the worker container only. The key is decoded when the reporter is built and
  kept only inside the credential. The reporter refuses a key whose token endpoint is not
  Google's.

## What it does not do

- It sends nothing else: no telemetry, no findings, no estate data. A report carries the
  consumer id from the reporting Secret, the hour, the metric name and a count.
- It does not run Google's `ubbagent` sidecar. The hub reports through Service Control
  directly, from the worker, under the same three-gate, off-by-default rule as the AWS and
  Azure listings. Nothing is reported unless the reporting Secret and the service name are
  both present.
- It does not stop the app when a report fails. Google recommends that a Kubernetes app
  stop itself if its usage reports fail at startup. MonitorCloud does not, because billing
  must never stop scanning. A failure is logged and retried on the next worker tick within
  the hour. (This also keeps `mpdev verify` working: its fake reporting Secret fails
  authentication with Service Control by design.)
- It reports no usage for an hour the worker was down. Each report covers the hour that has
  just ended, and nothing is backfilled.

## No double billing

- The `operationId` is a UUIDv5 of (service, consumer, metric, hour), so a retry of the same
  hour carries the same id. Google's Operation reference recommends this "for deduplication",
  and Google's own billing agent depends on Service Control de-duplicating identical
  operations. But Google's documentation does not itself state that `services.report`
  de-duplicates by `operationId`. So the hub does not depend on it alone.
- The hub records each delivered hour in its metering ledger and does not report an hour the
  ledger holds. So a restarted worker skips the hour. If the ledger cannot be read, the hour
  is not sent.
- One pod, one worker: the chart runs exactly one replica.

## Building the deployer

```bash
STAGE=$(mktemp -d)
cp deploy/marketplace/gcp/{schema.yaml,Dockerfile.deployer} "$STAGE"/
cp -r deploy/helm/overwatch-hub "$STAGE"/chart
# In "$STAGE"/chart/values.yaml set, from Producer Portal:
#   marketplace.gcp.serviceName   (Technical integration: the Service Control service name)
#   marketplace.gcp.partnerId / productId / partnerName   (the listing's identifiers)
docker build -f "$STAGE"/Dockerfile.deployer \
  --build-arg REGISTRY=gcr.io/<project>/overwatch --build-arg TAG=4.1.0 \
  -t gcr.io/<project>/overwatch/deployer:4.1.0 "$STAGE"
```

Every image in the listing (the hub image and the deployer) must carry the manifest
annotation `com.googleapis.cloudmarketplace.product.service.name=services/<service name>`.
Google requires it for new or updated GKE app deployments since 20 January 2025. With
BuildKit: `docker buildx build --annotation "manifest:com.googleapis.cloudmarketplace.product.service.name=services/<service name>" ...`.

Then run `mpdev verify --deployer=gcr.io/<project>/overwatch/deployer:4.1.0`. In Producer
Portal, define the usage metric with id **`accounts_under_mgmt`** (integer, per hour). The
metric name the hub sends is `<service name>/accounts_under_mgmt`. This is the form Google's
billing agent (`ubbagent`) builds. Confirm it against the Technical integration page.

## Requirements checked against Google's documentation (2026-11)

| Requirement | Where |
|---|---|
| `schemaVersion: v2`, `applicationApiVersion`, `publishedVersion` (semver, = deployer tag), `publishedVersionMetadata.releaseNote`, `images` with `REPO_WITH_REGISTRY` / `TAG` property types, `NAME` / `NAMESPACE` / `DEPLOYER_IMAGE` / `REPORTING_SECRET` | marketplace-k8s-app-tools `docs/schema.md`, `config_helper.py`, the `wordpress` example |
| Helm deployer `FROM gcr.io/cloud-marketplace-tools/k8s/deployer_helm/onbuild` | `docs/building-deployer-helm.md` |
| Application resource, `deploy-info` annotation, no ServiceAccount or RBAC in the chart | `docs/building-deployer-helm.md`, `docs/schema.md` |
| Reporting Secret keys `consumer-id`, `entitlement-id`, `reporting-key` (base64 key JSON) | `docs/billing-integration.md` |
| `POST https://servicecontrol.googleapis.com/v1/services/{serviceName}:report`, Operation fields, scope `.../auth/servicecontrol` | Service Control reference |
| `services.check` before `services.report` | Marketplace usage-reporting guide (SaaS); `ubbagent` does the same for Kubernetes apps |
| Custom metric, delta per hour, integer | Kubernetes app pricing page |
| Image manifest annotation | Marketplace container-image annotation migration notice |

Not confirmed from Google's documentation:

- that `services.report` de-duplicates a repeated `operationId` (only `ubbagent`'s source
  says so);
- whether Kubernetes apps must send the `cloudmarketplace.googleapis.com/*` user labels
  (documented as recommended for SaaS);
- any regional or sovereign Service Control host (none is documented, so none is used).
