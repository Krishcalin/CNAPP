# MonitorCloud Scan: GitHub Action

Runs the full overwatch-scan runner (`deploy/scan-runner`) over the checkout, and optionally
over an image. The runner holds Opengrep with MonitorCloud-authored rules, Gitleaks and
MonitorCloud's own secret rules, Trivy, Syft, Checkov and the pipeline auditor. It posts the
normalised SARIF and CycloneDX to your hub. It runs
[`deploy/ci/common/overwatch-docker-run.sh`](../../../deploy/ci/common/overwatch-docker-run.sh)
on the job host, so it needs a Linux runner with Docker. The GitHub-hosted `ubuntu-*`
runners have Docker.

```yaml
jobs:
  overwatch:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<full commit sha>
      - uses: <org>/<overwatch-repo>/.github/actions/overwatch-scan@<full commit sha>
        with:
          runner-image: ${{ vars.OVERWATCH_RUNNER_IMAGE }}   # registry/overwatch-scan@sha256:<64 hex>
          hub-url: ${{ vars.OVERWATCH_HUB_URL }}
          account-id: "123456789012"
          token: ${{ secrets.OVERWATCH_INGEST_TOKEN }}
          secret-salt: ${{ secrets.OVERWATCH_SECRET_SALT }}
          target-resource: arn:aws:lambda:eu-west-1:123456789012:function:orders
          fail-on: HIGH
```

* **The image must be pinned by digest.** A tag is refused before docker runs, with exit 2.
* **The token** is an `ingest`-tier token from `secrets`. The step's environment holds it.
  `docker run -e OW_TOKEN` passes the name only, so the token is on no command line.
* **Exit codes pass through:**
  * `0` complete;
  * `1` findings at or above `fail-on`;
  * `2` incomplete, never a pass.

  To let the job pass when there are findings, set `fail-on: none`. Do not add
  `continue-on-error: true`, because it would also accept `2`. Do not accept `1` either. A
  run that found something and also failed to deliver exits 1, because D5 puts a breach
  first.
* **Offline:** use `offline: "true"` with `trivy-cache-dir`, or use `trivy-db-repository`
  for your mirror. `trivy-cache-dir` is a Trivy database that you copied in. It must be
  writable by uid 10001.
* **Images:** `image-archive` scans a `docker save` tarball, which must be readable by
  uid 10001. `image` would be pulled from inside the container without this job's
  `docker login`.
* **Results:** `out: overwatch-results` copies every normalised document and
  `summary.json` back out of the container, for `actions/upload-artifact`.

All inputs are in [`action.yml`](action.yml). This action replaces the scanner mode of
`overwatch-sast-scan`. That mode used Semgrep's registry rules by default.
`overwatch-sast-scan` no longer runs a scanner.
