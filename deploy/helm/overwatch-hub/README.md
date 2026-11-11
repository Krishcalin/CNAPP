# overwatch-hub Helm chart

The OverWatch hub — the self-hosted control plane of an agentless, read-only CNAPP — in one
pod: the API and console (`hub`) and the scan worker (`worker`), sharing one state volume.
The vendor hosts nothing; every scan runs from this pod against the accounts, subscriptions,
projects and clusters you connect.

The same chart is the payload of every Kubernetes channel:

| Channel | Packaging | Billing |
|---|---|---|
| Azure Marketplace (AKS) | `deploy/marketplace/azure` (CNAB) | Azure custom meter `accounts_under_mgmt` |
| Google Cloud Marketplace (GKE) | `deploy/marketplace/gcp` (deployer) | Google usage metric `accounts_under_mgmt` |
| Red Hat OpenShift | `deploy/marketplace/redhat` (certified chart + UBI image) | the vendor's own contract; nothing is metered |
| Anything else | `helm install` | none, unless you set `marketplace.aws.productCode` for a metered AWS listing on EKS |

## Install

```bash
helm install overwatch deploy/helm/overwatch-hub \
  --namespace overwatch --create-namespace \
  --set image.repository=<your-registry>/overwatch/hub --set image.tag=4.1.0 \
  --set auth.mode=local
```

## Values

| Value | Default | Meaning |
|---|---|---|
| `image.repository` / `image.tag` / `image.digest` | `overwatch/hub` / `4.1.0` / empty | The hub image. A digest wins over the tag. |
| `serviceAccountName` | empty | An existing ServiceAccount (e.g. IRSA on EKS for a metered AWS listing). The chart never creates one. |
| `global.azure.images.hub.*` | registry empty | Azure Marketplace only: the image as the CNAB requires it. Ignored while `registry` is empty. |
| `auth.mode` | `local` | `local` or `idp`. The hub refuses to start without one. |
| `db.url` / `db.existingSecret` | empty | Empty = SQLite on the volume. A `postgresql://` URL (preferably from a Secret) for HA. |
| `secretsBackend` | empty | Where onboarding and connector secrets go. Empty = the hub refuses to store one. |
| `persistence.*` | 10Gi RWO | The state volume. |
| `worker.enabled` / `worker.interval` | `true` / `300` | The scan worker and its tick, in seconds. |
| `marketplace.aws.productCode` | empty | A metered AWS Marketplace listing on EKS. |
| `marketplace.gcp.*` | empty | Google Cloud Marketplace: the reporting Secret name, service name and listing ids. |
| `global.azure.identity.clientId`, `global.azure.marketplace.planId`, `global.azure.extension.resourceId` | `DONOTMODIFY` | Azure Marketplace: replaced by the cluster extension at deployment time. |

**Exactly one marketplace or none.** The chart fails to render when two marketplaces'
billing values are set, and the hub refuses to bill if two reach it. With none set — the
default — the worker sends no usage anywhere.

## Security posture

- Non-root, `allowPrivilegeEscalation: false`, every capability dropped, read-only root
  filesystem, `RuntimeDefault` seccomp: OpenShift's `restricted-v2` SCC and the Kubernetes
  "restricted" Pod Security Standard.
- On OpenShift (`openshift.adaptSecurityContext: auto`) the chart sets no `runAsUser` or
  `fsGroup`, so the SCC assigns them from the namespace's range.
- No ServiceAccount, Role or ClusterRole, and no service-account token mounted: the hub reads
  no Kubernetes API of the cluster it runs in.
- No CRDs. The Google Cloud `Application` resource is rendered only where its CRD already
  exists.
- `helm test` opens a TCP connection to the hub's service, using the hub image itself.
