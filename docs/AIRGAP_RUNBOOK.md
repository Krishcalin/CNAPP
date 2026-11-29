# Air-gapped deployment runbook

MonitorCloud runs fully **air-gapped**: no public-internet egress, no telemetry, and no
package fetch at build time or at run time. This runbook starts at a connected build host.
It ends with a sealed hub that scans your accounts over AWS VPC endpoints.

See [`NETWORK.md`](../NETWORK.md) for the complete egress inventory. The zero-telemetry
guarantee is enforced by `tests/test_zero_telemetry.py`.

## What crosses the air-gap

Exactly one file, produced on a **connected** build host:

```bash
scripts/build_offline_bundle.sh            # -> overwatch-airgap-<version>.tar.gz
```

It contains: the Docker image (`docker save`), the pinned wheelhouse, the prebuilt SPA
(`frontend/dist`), the deploy artifacts (`deploy/`, Terraform + CFN), and this runbook.
Nothing in the bundle needs the internet on the sealed side.

## The signed vulnerability feed (optional, recommended)

MonitorCloud's CVE-matching engine is the best in its class, but it ships **without a
catalog**. You bring the feed yourself, so no catalog goes out of date inside a build. Build
a **signed** feed on the connected host and carry it across the air-gap. The sealed hub
verifies it with only a public key.

```bash
# Once, on the connected host: generate a signing keypair. Keep the .key OFFLINE.
python scripts/overwatch_vulndb.py keygen --out-prefix overwatch-vulndb-key

# Fetch (curl, bash) + assemble (pure-stdlib) + sign, in one step:
scripts/build_vulndb_bundle.sh overwatch-vulndb-key.key vulndb-out
#   -> vulndb-out/overwatch-vulndb.json  + .json.sig  + .json.manifest.json
```

Carry `overwatch-vulndb.json` + `overwatch-vulndb.json.sig` (and pin the `.pub` in the image).
On the sealed side, run the scanner with the feed **and** the public key, so that a feed
that was changed or is not signed is **rejected fail-closed**:

```bash
python -m engine.aws_live_scanner ... --side-scan \
    --vuln-db /feeds/overwatch-vulndb.json \
    --vuln-db-pubkey overwatch-vulndb-key.pub
```

The fetch is `curl` in bash, on the *connected* host only. The runtime never connects out.
It loads a local file and verifies the detached Ed25519 signature entirely inside the
boundary. Omit `--vuln-db-pubkey` to load an unsigned feed (kept for backward
compatibility). A signed and verified feed is the recommended setup.

## On the air-gapped hub

1. **Load the image**

   ```bash
   tar xzf overwatch-airgap-<version>.tar.gz
   docker load -i overwatch-airgap-<version>-image.tar
   ```

2. **Provision AWS VPC endpoints** (Interface, in the hub's private subnet) so the hub
   reaches AWS with no internet: `sts`, `ec2`, `iam` (global: use the `iam` interface
   endpoint or an egress-controlled NAT to the IAM global endpoint), `s3` (Gateway),
   `logs`, `secretsmanager`, `ssm`, `cloudtrail`, `guardduty`, `securityhub`,
   `access-analyzer`, `eks`, `config`, and `kms`. Add `marketplacemetering` **only** if
   you use the metered Marketplace SKU. The air-gap SKU is contract-based and has no
   metering egress; see `deploy/marketplace/`. An air-gapped hub sets **no** marketplace
   value at all (no `CNAPP_MARKETPLACE*` variable, no Azure/Google billing values in the
   chart). So neither the Azure Marketplace nor the Google Cloud Marketplace metering host
   is ever reached. `deploy/marketplace/README.md` lists what each metered listing sends.

3. **Mount the vuln bundle** read-only. This is optional. The hub reads `CNAPP_VULN_DB`
   at start (`hub/cnapp_vulndb_refresh.offline_bundle_from_env`): the JSON that
   `scripts/overwatch_vulndb.py` builds. With `CNAPP_VULNDB_PUBKEY` set it loads only if
   `<path>.sig` verifies, and a file that does not load is no bundle, with the reason on
   the Vulnerability Signatures screen. Without a bundle the hub holds no signature and
   matches no CVE: the Signatures screen says so, and every registry scan records it as a
   gap instead of a clean result. The file is not read when `CNAPP_VULNDB_LIVE_FETCH` is on:

   ```
   -v /secure/vuln/osv-epss-kev.json:/data/vuln/osv-epss-kev.json:ro
   -e CNAPP_VULN_DB=/data/vuln/osv-epss-kev.json
   ```

4. **Run the hub.** The example shows a single node with sqlite. For HA, set
   `CNAPP_DB_URL` to a Postgres inside the VPC. **Connect real auth and a secret store
   before you expose it.** The image ships fail-closed (every route 403). It refuses
   onboarding until `current_principal` and a Secrets-Manager/SSM resolver are injected
   (see `cnapp_server.py`).

   ```bash
   docker run -d --name overwatch-hub \
     -p 8080:8080 \
     -v overwatch-data:/data \
     -e CNAPP_DB_URL=sqlite:////data/overwatch.db \
     -e CNAPP_HUB_ROLE_ARN=arn:aws:iam::<HUB_ACCT>:role/CnappHubRole \
     -e CNAPP_CFN_TEMPLATE_URL=https://<your-internal-s3-vpce>/cnapp-scanner-role.yaml \
     -e MONITORCLOUD_AIRGAP=1 \
     overwatch-hub:<version>
   ```

5. **Onboard spokes** with Terraform (`deploy/terraform/scanner-role/`) or the CFN role
   (`deploy/cnapp-scanner-role.yaml`). Both produce the identical read-only
   `CnappScannerRole` (SecurityAudit + ViewOnlyAccess under your ExternalId). In an
   air-gap, fill the Terraform provider mirror in advance
   (`terraform providers mirror ./tf-mirror`) so that `terraform init` needs no registry.

## Verify (no `curl` needed)

```bash
# SQLite >= 3.24 (ON CONFLICT floor the backend pre-flights)
docker run --rm overwatch-hub:<version> python -c "import sqlite3; print(sqlite3.sqlite_version); assert sqlite3.sqlite_version_info >= (3,24,0)"
# app imports + wires with no network
docker run --rm -e CNAPP_DB_URL=:memory: overwatch-hub:<version> python -c "import cnapp_server; cnapp_server.build_service(); print('ok')"
# zero-telemetry tripwire (if you shipped the tests)
docker run --rm overwatch-hub:<version> python -m pytest tests/test_zero_telemetry.py -q  || true
```

## The sealed posture (enforced by defaults, not a code branch)

- AWS reached **only** via VPC endpoints.
- Every optional egress seam (connectors, copilot LLM, K8s, image/Lambda fetch) is left at
  its safe default (`enabled=0` / `None`), so nothing connects out.
- The vuln bundle is a local file. It is never fetched.
- Dependencies come from the wheelhouse (`--no-index`). The SPA comes from the prebuilt
  dist.

`MONITORCLOUD_AIRGAP=1` is a flag for documentation and assertion only. The scan logic has no
`if AIRGAPPED` branch, and this is deliberate. Air-gap is a deployment mode of the same
code.
