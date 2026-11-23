# MonitorCloud deep-content DSPM sampler (opt-in)

MonitorCloud's DSPM is **agentless by default**: it classifies a datastore from its tags and
its Amazon Macie sensitivity score — metadata only, never a data read. This is the separate,
opt-in **deep-content** layer for teams that want byte-level confirmation: a scoped sampler
reads a bounded sample of object content and classifies it (PII / PCI / PHI / FINANCIAL /
SECRET), so a bucket is **confirmed** to hold cardholder data rather than merely tagged
"sensitive". It does **not** change the default product: unless a workspace admin enables the
entitlement, nothing here runs and no classification is accepted.

## Charter: reading content, kept honest

Reading object bytes crosses the product's read-only charter, so the sampler is built to keep
the crossing as small and as loud as possible:

- **A separate, scoped role.** The sampler assumes `CnappDspmSamplerRole`
  (`cnapp-dspm-sampler-role.yaml`) — the only role that can `s3:GetObject`, and only on
  buckets you tagged in scope. It is never the read-only scanner role, which keeps its
  no-data-read guarantee intact.
- **Classify locally, push results only.** The sampler reads bytes, classifies them **in the
  job**, and discards them. It pushes only the **classification** — data classes, per-class
  counts, and a **redacted** example (last 4 / masked) — to your own hub. Raw object content
  never leaves the job, and the hub re-redacts every example at the ingest boundary before
  storing it, so a buggy sampler still cannot land a raw value.
- **Still zero-telemetry.** The push is **inbound** to **your own** hub; the hub only
  receives and makes no outbound call. Your data classifications never leave your boundary.

## Turning it on (opt-in, off by default)

A workspace admin enables the SKU, once, per workspace:

```
PUT /api/workspaces/<workspace>/entitlements/deep-dspm   {"enabled": true}
```

Until then every `dspm/content` push returns **403** — the gate is fail-closed.

## Scoping which stores are sampled

Byte-level content reads should be deliberate, not blanket. The role is conditioned on a tag
(`dspm:sample=true` by default, override via the role's `SampledBucketTagKey`): **only the
stores you tag in scope are ever listed or read.** Everything else stays metadata-only.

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

`resource` (and optional `node_id`) is matched to the crown-jewel datastore in the graph: the
Data Security screen then shows that store as **content-verified**, unions the confirmed data
classes onto its tag/Macie classification, and drops it out of the classification-gap list.
Each re-run overwrites the store's classification and ages it like the sensor fleet.

## Deploying the sampler

The sampler ships as a separate signed image/artifact; this directory carries only the
deploy wrappers and the role:

- `cnapp-dspm-sampler-role.yaml` — the scoped, tag-conditioned content-read role (CFN).
- `sampler-cronjob.yaml` — an EKS CronJob (IRSA-bound to the sampler role) that samples
  nightly with bounded per-store / per-object limits, then pushes to the hub.

Both are templates: set `OW_HUB_URL`, the ingest token + ExternalId Secret, `OW_ACCOUNT`, and
the sampler role ARN. Air-gapped installs add the sampler image to
`scripts/build_offline_bundle.sh`'s tarball.
