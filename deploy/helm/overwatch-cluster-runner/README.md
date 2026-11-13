# overwatch-cluster-runner — the in-cluster runner

The hub's Kubernetes connector reads a cluster through its API server
([`deploy/kubernetes`](../../kubernetes/README.md)). Some things the API does not show:
a node's files and packages, what is inside a running image, how an in-cluster Service
speaks TLS, and which pods are AI inference servers. This chart installs a runner **inside
your cluster** that reads them and **pushes** reduced facts to your own hub:

```
POST <hub.url>/api/scopes/<hub.scopeUid>/k8s-runner      (an ingest-tier token)
```

The hub never calls the runner, and the runner accepts no connection (its NetworkPolicy has
no ingress rule). What the hub holds: `GET /api/scopes/<uid>/k8s-runner`; the running-image
SBOMs: `GET /api/scopes/<uid>/k8s-runner/images[?digest=sha256:...]` (CycloneDX).

**Nothing in this chart has run in a real cluster yet.** It renders with `helm lint
--strict` and `helm template`, and the runner is tested against a temporary host tree, a
fake API server and loopback TLS/HTTP servers (`tests/test_cluster_runner.py`). Validate it
in a non-production cluster first.

## Two parts, two privilege levels

| | Cluster runner | Node scan |
|---|---|---|
| Kind | CronJob (`schedule`) | DaemonSet, **opt-in** (`nodeScan.enabled`) |
| Why that kind | one run per schedule; nothing per node | the one controller that puts exactly one pod on every node, including nodes added later, without the runner holding a write grant (a CronJob spawning per-node pods would need `create pods`) |
| Pod Security | `restricted` | `privileged`, **only** because hostPath volumes are; nothing else privileged is used |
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
role and `engine/cnapp_cluster_runner.READS`/`GETS` drift apart. It reads the `kube-system`
namespace's UID and **refuses to post** if it is not the cluster `hub.scopeUid` names.

### The node scan's ask, exactly

hostPath volumes are admitted by Pod Security only at the `privileged` level, so the
namespace the DaemonSet runs in must carry `pod-security.kubernetes.io/enforce=privileged`.
Give it a namespace of its own (`nodeScan.namespace`, `nodeScan.createNamespace: true`) so
that level covers nothing else; the cluster runner stays in a `restricted` namespace. The
token Secret (and the CA ConfigMap, if any) must exist in that namespace too.

The mounts are **typed** (`Directory`, `File`): a path missing on a node stops that node's
pod rather than letting the container runtime create it on the host, and the hub then
reports that node as "has not reported". The defaults are kubeadm's:

* directories `/etc`, `/lib`, `/usr/lib`, `/var/lib`, read as user 65532. That is **what an
  unprivileged local user of the node can read** there: `/etc/os-release`, the package
  database, the kubelet's unit and the CA bundle, the modes and owners of the kubeconfig and
  PKI files (stat'ed, never read), and containerd's content store. It is not every pod's
  Secrets (`/var/lib/kubelet` is `0750 root`), not container filesystems
  (`/var/lib/containerd/...snapshotter...` is `0700`), not `/etc/shadow`. **This rests on the
  node's own file permissions**, as the upstream kubelet and containerd create them; it has
  not been checked on a live node of every distribution. Where a distribution makes the
  content store or a kubelet file unreadable to an unprivileged user, that read is reported
  as a gap (`permission denied`), never as clean;
* single files `/var/lib/kubelet/config.yaml` and `/var/lib/kubelet/kubeadm-flags.env`, which
  sit under the directory an unprivileged user cannot traverse. On another distribution set
  `nodeScan.hostFiles` to where yours keeps them (EKS: `/etc/kubernetes/kubelet/config.json`
  is under `/etc` already; GKE: add `/home/kubernetes` to `hostDirs`; k3s: the content store
  path below).

Control-plane nodes are not scanned: the DaemonSet carries no toleration by default, because
there `/etc/kubernetes` holds the cluster CA key and `admin.conf`. Add one knowing that.

## What each collection reads, reports, and does not cover

**Node packages** (`K8S-NVULN-01/02`). The node's own dpkg, rpm (sqlite) or apk database,
matched by the hub against its vulnerability bundle. Not covered, and reported as such: Amazon
Linux 2's Berkeley-DB rpmdb, Bottlerocket and Container-Optimized OS (no package manager the
runner reads), Amazon Linux advisories (not in OSV), and language packages installed on the
host.

**Node CIS** (`K8S-NODE-01..10`, `K8S-KUBELET-01..14`: CIS Kubernetes 4.1 and 4.2, edition 2.0).
File modes and owners; the kubelet config file reduced to the keys the checks read; the
kubelet's flags **as its systemd unit and environment files declare them**. The running
process's command line is not read (that needs hostPID, which is not asked for), so a kubelet
started another way (k3s's embedded kubelet, another supervisor) shows its config file only,
and every verdict a flag could reverse is then a WARN that says so. 4.3.1 (kube-proxy) is not
decided: kube-proxy is configured by a ConfigMap, not a node file.

**Running-image SBOM** (`K8S-IMG-01/02`). Option (a) of the plan: the images' layers are read
**read-only from containerd's content store** on the node, filtered while streaming to the
files the package parsers read, and reduced to a package list per manifest digest. The hub
joins a running container to it by the pod's `imageID` (`<repository>@sha256:...`, the
registry plane's image identity), which matches the manifest, the index that points at it, or
its config digest. Not covered, and reported as such: CRI-O and Docker runtimes (other store
layouts), layers containerd discarded after unpacking (`discard_unpacked_layers`), zstd
layers, images over `nodeScan.maxImageBytes`, and a container whose `imageID` carries no
digest. Option (b), pulling by digest with the cluster's pull secrets, is declined: it needs
Secret reads and egress to registries.

**TLS posture** (`K8S-TLS-01..07`, a K8TLS equivalent). **This opens connections to your own
Services, from inside your cluster**: one TLS handshake per Service port at its ClusterIP (a
headless Service's: one ready pod), plus one per legacy version (TLS 1.0, 1.1) and weak suite
family (3DES, RC4, static RSA, CBC-SHA1). Only Services whose every endpoint is a pod or node
of this cluster are probed; ExternalName Services, external IPs, load balancers, loopback,
link-local and metadata addresses are refused before any packet. The probe completes the
handshake and closes: no application data. It reports expiry, the issuer, whether the
certificate names the Service, legacy versions and weak suites accepted, a weak signature or
short key, and plaintext HTTP. A version the runner's own TLS library cannot offer is
"untested", never "refused". Not probed: UDP ports, and node ports.

**AI inference servers** (`K8S-SHAI-01/02`, shadow AI in clusters). Ollama, vLLM, NVIDIA
Triton, Hugging Face TGI, LocalAI and llama.cpp servers, recognised by image or command,
confirmed by one GET of a documented version or health path, and checked for a credential by
one GET of the model listing (Ollama `/api/tags`, OpenAI-compatible `/v1/models`, Triton `/v2`,
TGI `/info`). **Never a prompt.** Only the number of models leaves the cluster, never their
names. An undeclared server fails `K8S-SHAI-01`; declare one with the label
`overwatch.io/ai-declared=true` on its pod or namespace. One that answered the listing without
a credential, from the runner's namespace, fails `K8S-SHAI-02`. A server under an unrecognised
image is not found, and the check says "none recognised", never "none".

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
`hub.url` is set, and a real install refuses to render without an image digest, the scope, the
token Secret or the NetworkPolicy ranges.

## What the hub does with it

Each batch is rebuilt field by field from an allowlist before it is stored
(`engine/k8s_runner.reduce_batch`): no file content, certificate, response body or model name
survives it. Reports are current for three of the runner's own intervals. Then the cluster's
next scan reports, under the checks above, and a node that did not report, a Service that did
not answer and a running image no node read are **gaps on the scan's coverage ledger**, never
clean. A node report is used only when the hub's own pod list (the connector's read) shows a
pod on that node at that address, so a token that can push cannot also vouch for what it
pushed.
