# overwatch-hub Helm chart

This chart installs the MonitorCloud hub. The hub is the self-hosted control plane of an
agentless, read-only CNAPP. By default it is one pod. The pod holds the API and console
(`hub`) and the scan worker (`worker`), and they share one state volume. With PostgreSQL it
can run highly available instead (see Layouts). The vendor hosts nothing. Every scan runs
from this pod against the accounts, subscriptions, projects and clusters you connect.

Every Kubernetes channel delivers the same chart:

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
| `image.repository` / `image.tag` / `image.digest` | `overwatch/hub` / `4.1.0` / empty | The hub image. If a digest is set, it is used and the tag is ignored. |
| `serviceAccountName` | empty | An existing ServiceAccount (e.g. IRSA on EKS for a metered AWS listing). The chart never creates one. |
| `global.azure.images.hub.*` | registry empty | Azure Marketplace only: the image as the CNAB requires it. Ignored while `registry` is empty. |
| `auth.mode` | `local` | `local` or `idp`. The hub refuses to start without one. |
| `db.url` / `db.existingSecret` | empty | Empty = SQLite on the volume. A `postgresql://` URL (preferably from a Secret) for HA. |
| `secretsBackend` | empty | Where onboarding and connector secrets go. Empty = the hub refuses to store one. |
| `persistence.*` | 10Gi RWO | The state volume. |
| `worker.enabled` / `worker.interval` | `true` / `300` | The scan worker and the time between its runs, in seconds. |
| `ha.enabled` / `ha.replicas` / `ha.workerReplicas` / `ha.minAvailable` | `false` / `2` / `1` / `1` | High availability (below). Needs PostgreSQL. |
| `networkPolicy.enabled` / `.ingressFrom` / `.egressPorts` | `false` / any source / `443 5432 465 587 6514` | An opt-in NetworkPolicy (below). |
| `marketplace.aws.productCode` | empty | A metered AWS Marketplace listing on EKS. |
| `marketplace.gcp.*` | empty | Google Cloud Marketplace: the reporting Secret name, service name and listing ids. |
| `global.azure.identity.clientId`, `global.azure.marketplace.planId`, `global.azure.extension.resourceId` | `DONOTMODIFY` | Azure Marketplace: replaced by the cluster extension at deployment time. |

**Exactly one marketplace or none.** The chart fails to render when two marketplaces'
billing values are set. The hub refuses to bill if two reach it. With none set, which is the
default, the worker sends no usage anywhere.

## Layouts

**One pod (the default).** The hub and the worker run as two containers of one pod over one
state volume. The database is SQLite unless `db.*` names PostgreSQL. One replica, `Recreate`
on upgrade.

**High availability (`ha.enabled=true`).** `ha.replicas` hub pods run behind the Service.
Updates are rolling with no pod taken down first, and there is a PodDisruptionBudget of
`ha.minAvailable`. The worker runs as its own Deployment of `ha.workerReplicas`.

This layout needs PostgreSQL, through `db.existingSecret` (preferred) or `db.url`. The chart
refuses to render without it, because SQLite on one volume cannot be shared between pods.
The chart creates no volume claim in this mode.

It works because nothing that must be shared is kept in a process:

- Sessions, the sign-in throttle, single-sign-on state and the scan queue are all in the
  database.
- Workers claim each scan job atomically (`FOR UPDATE SKIP LOCKED`) and hold it under a
  lease.
- Migrations take a Postgres advisory lock, so replicas that start together do not run
  migrations at the same time.

A metered release keeps one worker, because the hourly usage record has exactly one sender.
The chart refuses `ha.workerReplicas` above 1 when a marketplace is configured. The worker
Deployment uses `Recreate`, so an upgrade never runs two workers at the same time.

```bash
helm install overwatch deploy/helm/overwatch-hub -n overwatch --create-namespace \
  --set auth.mode=idp --set secretsBackend=aws-secrets-manager \
  --set ha.enabled=true --set db.existingSecret=overwatch-db --set db.existingSecretKey=url
```

**Probes.** `/healthz` answers while the process answers. It is used for liveness, and for a
startup probe that gives the migrations of a first start up to five minutes. `/readyz`
answers 200 only while the database answers. It is used for readiness and for `helm test`.
Neither needs a session, because a kubelet has none. So both say `ok` / `ready` /
`not ready` and nothing else: no version, no error text.

**NetworkPolicy (`networkPolicy.enabled=true`).** Inbound: port 8080 on the hub pods only,
from the peers in `networkPolicy.ingressFrom` (for example your ingress controller's
namespace). With none listed, any source may reach that one port. The worker accepts no
connection. Outbound: DNS plus `networkPolicy.egressPorts`. The defaults cover HTTPS (cloud
and identity-provider APIs, most connectors), PostgreSQL, SMTP submission and syslog over
TLS. A connector on another port needs that port added. Examples are Splunk HEC on 8088,
Elasticsearch on 9200, and an on-premises tracker. Until the port is added, the connector's
deliveries fail. The failure is recorded in that connector's delivery ledger. It is not
lost. Every destination the hub can reach is listed in `NETWORK.md`.

## Security posture

- Non-root, `allowPrivilegeEscalation: false`, every capability dropped, read-only root
  filesystem, `RuntimeDefault` seccomp. This is OpenShift's `restricted-v2` SCC and the
  Kubernetes "restricted" Pod Security Standard.
- On OpenShift (`openshift.adaptSecurityContext: auto`) the chart sets no `runAsUser` or
  `fsGroup`, so the SCC assigns them from the namespace's range.
- No ServiceAccount, Role or ClusterRole, and no service-account token mounted: the hub reads
  no Kubernetes API of the cluster it runs in.
- No CRDs. The Google Cloud `Application` resource is rendered only where its CRD already
  exists.
- `helm test` asks the hub's service for `/readyz` and passes only on a 200, using the hub
  image itself.
