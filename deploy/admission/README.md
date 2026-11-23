# MonitorCloud K8s admission webhook (opt-in, in-cluster component)

MonitorCloud is **agentless by default**. This is the opt-in, in-cluster component for teams
that want KSPM enforced **at admission time** — a `ValidatingWebhookConfiguration` that
stops a privileged, host-namespaced, over-capable, or untrusted-registry workload *before
it runs*, instead of flagging it after the fact. It changes nothing for a cluster that
doesn't install it, and the workspace entitlement is off by default.

## How it stays within the charter

The decision brain is the hub's pure `aws_admission` engine (no cluster calls). The only
in-cluster piece is a thin webhook pod that the API server calls over mTLS; it forwards the
`AdmissionReview` to the hub (`POST /api/clusters/<cluster>/admission/review`) and returns
the hub's verdict to the API server. The hub **only receives** the review object and
records the decision — no outbound call, so zero-telemetry holds.

## Turn it on (opt-in, off by default)

```
PUT /api/workspaces/<workspace>/entitlements/admission-webhook   {"enabled": true}
```

Until then the hub returns **403** for any review, and the webhook's `failurePolicy`
decides what the cluster does (see below).

## Policy

The default policy **denies** the clear node-escape primitives — privileged containers,
`hostPID`/`hostNetwork`/`hostIPC`, `hostPath` mounts, dangerous added capabilities
(`SYS_ADMIN`, `NET_ADMIN`, `BPF`, …), and images from a registry outside the allow-list —
and **warns** on the softer signals (`:latest`/unpinned images, no resource limits, not
`runAsNonRoot`, writable root filesystem, an auto-mounted service-account token).

`mode` controls enforcement, so you can roll it out safely:
- `enforce` — denials block admission.
- `warn` — denials are returned as warnings; the workload is admitted (good for a trial).
- `dryrun` — audit only; everything is admitted and recorded.

Every deny/warn is recorded in the hub and shown on the **Admission Control** console.

## Deploy

- `webhook-configuration.yaml` — the `ValidatingWebhookConfiguration` the API server reads.
  `failurePolicy: Ignore` is the safe default (a hub/webhook outage never blocks all pods);
  switch to `Fail` for strict, fail-closed enforcement once you trust the policy.
- `webhook-deployment.yaml` — the in-cluster forwarder Deployment + Service + its hub URL
  and an ingest-scoped token (as a Secret). The image is a separate signed artifact.

Set `OW_HUB_URL`, the ingest token Secret, the `caBundle` (the webhook's serving cert CA),
and the `<cluster>` id. Air-gapped installs add the webhook image to the offline bundle.
