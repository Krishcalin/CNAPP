# MonitorCloud deep-content DSPM sampler (opt-in)

MonitorCloud's DSPM is **agentless by default**. It classifies a datastore from its tags and
its Amazon Macie sensitivity score. That is metadata only, never a data read. This is the
separate, opt-in **deep-content** layer for teams that want confirmation from the bytes
themselves. A scoped sampler reads a bounded sample of object content and classifies it (PII /
PCI / PHI / FINANCIAL / SECRET). So a bucket is **confirmed** to hold cardholder data, and is
not only tagged "sensitive". It does **not** change the default product. Unless a workspace
admin enables the entitlement, nothing here runs and no classification is accepted.

## Charter: reading content, kept honest

Reading object bytes goes beyond the product's read-only charter. So the sampler is built to
keep that exception as small and as visible as possible:

- **A separate, scoped role.** The sampler assumes `CnappDspmSamplerRole`
  (`cnapp-dspm-sampler-role.yaml`). It is the only role that can `s3:GetObject`, and only on
  buckets you tagged in scope. It is never the read-only scanner role, so the scanner role
  keeps its guarantee that it reads no data.
- **Classify locally, push results only.** The sampler reads bytes, classifies them **in the
  job**, and discards them. It pushes only the **classification** to your own hub: data
  classes, per-class counts, and a **redacted** example (last 4 / masked). Raw object content
  never leaves the job. The hub also redacts every example again at the ingest boundary
  before storing it. So even a sampler with a bug cannot store a raw value.
- **Still zero-telemetry.** The push is **inbound** to **your own** hub. The hub only
  receives and makes no outbound call. Your data classifications never leave your boundary.

## Turning it on (opt-in, off by default)

A workspace admin enables the SKU, once, per workspace:

```
PUT /api/workspaces/<workspace>/entitlements/deep-dspm   {"enabled": true}
```

Until then every `dspm/content` push returns **403**. The gate is fail-closed.

## Scoping which stores are sampled

Reading content bytes should be a deliberate choice for each store, not a rule for all
stores. The role is conditioned on a tag (`dspm:sample=true` by default, override via the
role's `SampledBucketTagKey`). **Only the stores you tag in scope are ever listed or read.**
Everything else stays metadata-only.

## Push contract

The sampler authenticates as a workspace member at the machine `ingest` tier (the same tier
the CI image-scan Action and the runtime sensor use). On each run it pushes:

`POST /api/accounts/<account>/dspm/content`

```json
{"classifications": [
  {"resource": "arn:aws:s3:::customers", "node_id": "arn:aws:s3:::customers",
   "data_types": ["PII", "PCI"], "confidence": "high", "sampled": 200,
   "hits": [{"data_class": "us-ssn", "data_type": "PII", "count": 9, "example": "*****6789"},
            {"data_class": "credit-card", "data_type": "PCI", "count": 3, "example": "************1111"}]}
]}
```

`resource` (and optional `node_id`) is matched to its datastore in the graph. That datastore
is one of the stores that hold the most sensitive data. The Data Security screen then does
three things:

- it shows that store as **content-verified**;
- it adds the confirmed data classes to the store's tag/Macie classification;
- it removes the store from the classification-gap list.

Each re-run overwrites the store's classification. The classification ages in the same way
as the sensor fleet.

## Deploying the sampler

The sampler is delivered as a separate signed image/artifact. This directory holds only the
deploy wrappers and the role:

- `cnapp-dspm-sampler-role.yaml`: the scoped, tag-conditioned content-read role (CFN).
- `sampler-cronjob.yaml`: an EKS CronJob (IRSA-bound to the sampler role) that samples
  every night with bounded per-store / per-object limits, then pushes to the hub.

Both are templates. Set `OW_HUB_URL`, the ingest token + ExternalId Secret, `OW_ACCOUNT`, and
the sampler role ARN. Air-gapped installs add the sampler image to
`scripts/build_offline_bundle.sh`'s tarball.
