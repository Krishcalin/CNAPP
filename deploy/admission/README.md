# MonitorCloud K8s admission webhook (opt-in, in-cluster component)

MonitorCloud is **agentless by default**. This is the opt-in, in-cluster component for teams
that want KSPM enforced **at admission time**. It is a `ValidatingWebhookConfiguration`. It
stops a workload *before it runs* if the workload is privileged, uses host namespaces, has
too many capabilities, or comes from an untrusted registry. Without it, such a workload is
only reported after it runs. It changes nothing for a cluster that does not install it, and
the workspace entitlement is off by default.

## How it stays within the charter

The decisions are made by the hub's pure `aws_admission` engine (no cluster calls). The only
in-cluster piece is a small webhook pod that the API server calls over mTLS. The pod forwards
the `AdmissionReview` to the hub (`POST /api/clusters/<cluster>/admission/review`) and
returns the hub's verdict to the API server. The hub **only receives** the review object and
records the decision. It makes no outbound call, so zero-telemetry holds.

## Turn it on (opt-in, off by default)

```
PUT /api/workspaces/<workspace>/entitlements/admission-webhook   {"enabled": true}
```

Until then the hub returns **403** for any review, and the webhook's `failurePolicy`
decides what the cluster does (see below).

## Policy

The default policy **denies** the settings that clearly let a workload escape to the node:
privileged containers, `hostPID`/`hostNetwork`/`hostIPC`, `hostPath` mounts, dangerous added
capabilities (`SYS_ADMIN`, `NET_ADMIN`, `BPF`, …), and images from a registry outside the
allow-list. It **warns** on the weaker signals: `:latest`/unpinned images, no resource
limits, not `runAsNonRoot`, writable root filesystem, an auto-mounted service-account token.

`mode` controls enforcement, so you can introduce it safely:
- `enforce`: denials block admission.
- `warn`: denials are returned as warnings. The workload is admitted (good for a trial).
- `dryrun`: audit only. Everything is admitted and recorded.

Every deny/warn is recorded in the hub and shown on the **Admission Control** console.

## Deploy

- `webhook-configuration.yaml`: the `ValidatingWebhookConfiguration` the API server reads.
  `failurePolicy: Ignore` is the safe default, because a hub/webhook outage then never
  blocks all pods. Change it to `Fail` for strict enforcement when you trust the policy.
  With `Fail`, a pod is refused when the webhook cannot answer.
- `webhook-deployment.yaml`: the in-cluster forwarder Deployment + Service + its hub URL
  and an ingest-scoped token (as a Secret). The image is a separate signed artifact.

Set `OW_HUB_URL`, the ingest token Secret, the `caBundle` (the webhook's serving cert CA),
and the `<cluster>` id. Air-gapped installs add the webhook image to the offline bundle.
