# Connecting a Kubernetes cluster to MonitorCloud

MonitorCloud reads a cluster through its own API server, with a token for a read-only service
account. It needs no agent, never reads a Secret, and never reaches a node.

## Three steps

1. **Grant read access.** Apply [`overwatch-reader.yaml`](overwatch-reader.yaml). It creates
   the `overwatch` namespace, an `overwatch-reader` service account, and a ClusterRole with
   `get` and `list` on exactly what a scan reads:

   | API group | Resources |
   |---|---|
   | core | namespaces, pods, serviceaccounts, services, nodes |
   | `networking.k8s.io` | networkpolicies, ingresses |
   | `rbac.authorization.k8s.io` | clusterroles, clusterrolebindings, roles, rolebindings |
   | `admissionregistration.k8s.io` | validatingwebhookconfigurations |

   Never Secrets, because listing them returns their values. Never `nodes/proxy`, because
   it reaches the kubelet. `tests/test_k8s_plugin.py` fails if the role and the reads are
   different.

   Services and Ingresses are read only for their load balancers' addresses and host
   names, so the attack surface can match a public DNS record to the cluster (D35). A
   role applied before they were added lacks them: apply the file again. Until then the
   connection shows as degraded, scans still run, and the two lists are named gaps.

   Nodes are read for two things (D37). The Clusters screen shows the count, how many are
   Ready or cordoned, and their kubelet versions. Node identity (`K8S-NI-01`) reads each
   node's name and `spec.providerID`, which names the cloud instance the node runs on.
   Nothing else of a node is kept. A role applied before this lacks `nodes`: apply the
   file again. Until then the node count is shown as not read, and `K8S-NI-01` is not
   evaluated and names the `list nodes` grant.

2. **Create a token.**

   ```sh
   kubectl apply -f overwatch-reader.yaml
   kubectl create token overwatch-reader -n overwatch --duration=720h
   ```

   The API server may limit the duration (`--service-account-max-token-expiration`). A token
   is a long-lived shared secret. For that reason MonitorCloud rates the connection DEGRADED
   until a keyless method is available for the cluster. To rotate the token, create a new
   one and connect again.

3. **Connect.** `POST /api/connections/kubernetes` with the API server address, the cluster
   CA and the token:

   ```json
   {"api_server": "https://10.0.0.5:6443",
    "ca_data": "<certificate-authority-data from your kubeconfig, or the PEM>",
    "token": "<the token>",
    "display_name": "prod-east"}
   ```

   The hub reaches the API server once and identifies the cluster by its `kube-system`
   namespace UID (`k8s.cluster.<uid>`). The UID stays the same when the cluster is renamed.
   The hub stores the token and CA behind a secret reference and never returns them. The
   connection pins the CA by its SHA-256. Every scan checks that the cluster still answers
   with the same UID. Then *Validate* on Cloud Connections checks every read a scan makes.

## What the hub will not connect to

The address must be `https`, with no credentials, query or fragment in it. A path prefix is
allowed, for a proxy that serves clusters under a prefix. Loopback, link-local and cloud
metadata addresses are refused in every encoding. A private address is accepted, because
on-premises clusters have them. TLS is verified against the cluster's own CA only. Redirects
are refused, because the request carries the token.

## What is checked

The checks cover RBAC, service accounts, Pod Security, admission control, network policy,
Secrets in environment variables, and the default namespace (`engine/k8s_checks.py`). Each
check cites the CIS Kubernetes Benchmark recommendation it decides, edition 2.0
(`engine/k8s_cis.py`).

Some subjects need a process inside the cluster:

- recommendations about files and flags on the nodes;
- the packages in a node's filesystem and in a running image's filesystem;
- the TLS posture of in-cluster Services;
- the AI inference servers running in the cluster.

That process is the in-cluster runner,
[`deploy/helm/overwatch-cluster-runner`](../helm/overwatch-cluster-runner/README.md).
It is a separate install. It has its own read-only role, which is just as exact. This reader
role does not change.
