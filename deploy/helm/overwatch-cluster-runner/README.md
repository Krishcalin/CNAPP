# overwatch-cluster-runner — the in-cluster runner

The hub's Kubernetes connector reads a cluster through its API server
([`deploy/kubernetes`](../../kubernetes/README.md)). The API does not show some things:
a node's files and packages, what is inside a running image, how an in-cluster Service
uses TLS, and which pods are AI inference servers. This chart installs a runner **inside
your cluster**. The runner reads those things and **pushes** reduced facts to your own hub:

```
POST <hub.url>/api/scopes/<hub.scopeUid>/k8s-runner      (an ingest-tier token)
```

The hub never calls the runner, and the runner accepts no connection (its NetworkPolicy has
no ingress rule). To see what the hub holds: `GET /api/scopes/<uid>/k8s-runner`. To see the
running-image SBOMs: `GET /api/scopes/<uid>/k8s-runner/images[?digest=sha256:...]` (CycloneDX).

**Nothing in this chart has run in a real cluster yet.** It renders with `helm lint
--strict` and `helm template`. The runner is tested against a temporary host tree, a
fake API server and loopback TLS/HTTP servers (`tests/test_cluster_runner.py`). Validate it
in a non-production cluster first.

## Two parts, two privilege levels

| | Cluster runner | Node scan |
|---|---|---|
| Kind | CronJob (`schedule`) | DaemonSet, **opt-in** (`nodeScan.enabled`) |
| Why that kind | one run per schedule; nothing per node | it is the only controller that puts exactly one pod on every node, including nodes added later, without the runner holding a write grant (a CronJob that starts per-node pods would need `create pods`) |
| Pod Security | `restricted` | `privileged`, **only** because hostPath volumes need that level; nothing else privileged is used |
| User | 65532, non-root | `nodeScan.runAsUser` (default 65532; the schema refuses 0) |
| Capabilities | none (`drop: [ALL]`) | none (`drop: [ALL]`) |
| Privilege escalation / root filesystem | off / read-only | off / read-only |
| hostPID, hostIPC, hostNetwork | no | no |
| Kubernetes API token | its own, for the reads below | **none** (`automountServiceAccountToken: false`, no binding) |
| Host access | none | read-only hostPath: `nodeScan.hostDirs` (type `Directory`) and `nodeScan.hostFiles` (type `File`) |
| Network | DNS, the hub, the API server, the pod and Service ranges | DNS, the hub |

### The cluster runner's RBAC — exactly its reads

| API group | Resource | Verb |
|---|---|---|
| core | nodes, pods, services | list |
| `discovery.k8s.io` | endpointslices | list |
| core | namespaces, `resourceNames: [kube-system]` | get |

Never Secrets, never `nodes/proxy`, never a write. `tests/test_cluster_runner.py` fails if the
role and `engine/cnapp_cluster_runner.READS`/`GETS` are different. The runner reads the
`kube-system` namespace's UID and **refuses to post** if it is not the cluster that
`hub.scopeUid` names.

### The node scan's ask, exactly

Pod Security admits hostPath volumes only at the `privileged` level. So the namespace the
DaemonSet runs in must carry `pod-security.kubernetes.io/enforce=privileged`. Give it a
namespace of its own (`nodeScan.namespace`, `nodeScan.createNamespace: true`) so that level
covers nothing else. The cluster runner stays in a `restricted` namespace. The token Secret
(and the CA ConfigMap, if any) must exist in that namespace too.

The mounts are **typed** (`Directory`, `File`). If a path is missing on a node, that node's
pod stops. The container runtime does not create the path on the host. The hub then reports
that node as "has not reported". The defaults are kubeadm's:

* directories `/etc`, `/lib`, `/usr/lib`, `/var/lib`, read as user 65532. That is **what an
  unprivileged local user of the node can read** there: `/etc/os-release`, the package
  database, the kubelet's unit and the CA bundle, the modes and owners of the kubeconfig and
  PKI files (stat'ed, never read), and containerd's content store. It is not every pod's
  Secrets (`/var/lib/kubelet` is `0750 root`), not container filesystems
  (`/var/lib/containerd/...snapshotter...` is `0700`), not `/etc/shadow`. **This depends on
  the node's own file permissions**, as the upstream kubelet and containerd create them. It
  has not been checked on a live node of every distribution. Where a distribution makes the
  content store or a kubelet file unreadable to an unprivileged user, that read is reported
  as a gap (`permission denied`), never as clean;
* single files `/var/lib/kubelet/config.yaml` and `/var/lib/kubelet/kubeadm-flags.env`. They
  are under the directory that an unprivileged user cannot enter. On another distribution,
  set `nodeScan.hostFiles` to where yours keeps them (EKS: `/etc/kubernetes/kubelet/config.json`
  is under `/etc` already; GKE: add `/home/kubernetes` to `hostDirs`; k3s: the content store
  path below).

Control-plane nodes are not scanned. The DaemonSet carries no toleration by default, because
on those nodes `/etc/kubernetes` holds the cluster CA key and `admin.conf`. If you add a
toleration, be aware of that.

## What each collection reads, reports, and does not cover

**Node packages** (`K8S-NVULN-01/02`). The runner reads the node's own dpkg, rpm (sqlite) or
apk database. The hub matches it against its vulnerability bundle. Not covered, and reported
as not covered: Amazon Linux 2's Berkeley-DB rpmdb, Bottlerocket and Container-Optimized OS
(no package manager the runner reads), Amazon Linux advisories (not in OSV), and language
packages installed on the host.

**Node CIS** (`K8S-NODE-01..10`, `K8S-KUBELET-01..14`: CIS Kubernetes 4.1 and 4.2, edition 2.0).
The runner reads three things:

- file modes and owners;
- the kubelet config file, reduced to the keys the checks read;
- the kubelet's flags **as its systemd unit and environment files declare them**.

The running process's command line is not read. That needs hostPID, which is not asked for.
So a kubelet started another way (k3s's embedded kubelet, another supervisor) shows its
config file only. Every verdict that a flag could reverse is then a WARN that says so. 4.3.1
(kube-proxy) is not decided, because kube-proxy is configured by a ConfigMap, not a node file.

**Running-image SBOM** (`K8S-IMG-01/02`). This is option (a) of the plan. The images' layers
are read **read-only from containerd's content store** on the node. While they stream, they
are filtered to the files the package parsers read. They are then reduced to a package list
per manifest digest. The hub joins a running container to that list by the pod's `imageID`
(`<repository>@sha256:...`, the registry plane's image identity). The `imageID` matches the
manifest, the index that points at it, or its config digest. Not covered, and reported as
not covered: CRI-O and Docker runtimes (other store layouts), layers containerd discarded
after unpacking (`discard_unpacked_layers`), zstd layers, images over
`nodeScan.maxImageBytes`, and a container whose `imageID` carries no digest. Option (b),
pulling by digest with the cluster's pull secrets, is declined, because it needs Secret reads
and egress to registries.

**TLS posture** (`K8S-TLS-01..07`, a K8TLS equivalent). **This opens connections to your own
Services, from inside your cluster.** It makes one TLS handshake per Service port at its
ClusterIP (for a headless Service: at one ready pod). It also makes one per legacy version
(TLS 1.0, 1.1) and one per weak suite family (3DES, RC4, static RSA, CBC-SHA1). Only Services
whose every endpoint is a pod or node of this cluster are probed. ExternalName Services,
external IPs, load balancers, loopback, link-local and metadata addresses are refused before
any packet is sent. The probe completes the handshake and closes. It sends no application
data. It reports expiry, the issuer, whether the certificate names the Service, legacy
versions and weak suites accepted, a weak signature or short key, and plaintext HTTP. A
version the runner's own TLS library cannot offer is "untested", never "refused". Not probed:
UDP ports, and node ports.

**AI inference servers** (`K8S-SHAI-01/02`, shadow AI in clusters). The servers are Ollama,
vLLM, NVIDIA Triton, Hugging Face TGI, LocalAI and llama.cpp. A server is recognised by image
or command. It is confirmed by one GET of a documented version or health path. It is checked
for a credential by one GET of the model listing (Ollama `/api/tags`, OpenAI-compatible
`/v1/models`, Triton `/v2`, TGI `/info`). **Never a prompt.** Only the number of models
leaves the cluster, never their names. An undeclared server fails `K8S-SHAI-01`. Declare one
with the label `overwatch.io/ai-declared=true` on its pod or namespace. A server that
answered the listing without a credential, from the runner's namespace, fails `K8S-SHAI-02`.
A server under an unrecognised image is not found, and the check says "none recognised",
never "none".

## Install

```sh
deploy/cluster-runner/build.sh registry.example.internal/overwatch/cluster-runner:1.0.0
docker push registry.example.internal/overwatch/cluster-runner:1.0.0   # note the digest

kubectl create namespace overwatch
kubectl create secret generic overwatch-ingest -n overwatch --from-file=token=./ingest.token

helm install ow deploy/helm/overwatch-cluster-runner -n overwatch \
  --set hub.url=https://overwatch.example.internal \
  --set hub.scopeUid=k8s.cluster.$(kubectl get ns kube-system -o jsonpath='{.metadata.uid}') \
  --set hub.tokenSecret.name=overwatch-ingest \
  --set image.repository=registry.example.internal/overwatch/cluster-runner \
  --set image.digest=sha256:<digest> \
  --set networkPolicy.hubCIDRs={10.20.0.10/32} \
  --set networkPolicy.apiServerCIDRs={10.0.0.5/32} \
  --set networkPolicy.clusterCIDRs={10.244.0.0/16,10.96.0.0/12}
```

Add `--set nodeScan.enabled=true,nodeScan.namespace=overwatch-node,nodeScan.createNamespace=true`
(and the token Secret in `overwatch-node`) for the node scan. Nothing is deployed until
`hub.url` is set. A real install refuses to render without an image digest, the scope, the
token Secret or the NetworkPolicy ranges.

## What the hub does with it

Each batch is rebuilt field by field from an allowlist before it is stored
(`engine/k8s_runner.reduce_batch`). No file content, certificate, response body or model name
is kept. Reports are current for three of the runner's own intervals. Then the cluster's
next scan reports under the checks above. A node that did not report, a Service that did
not answer and a running image no node read are **gaps on the scan's coverage ledger**, never
clean. A node report is used only when the hub's own pod list (the connector's read) shows a
pod on that node at that address. So a token that can push cannot also confirm what it
pushed.
