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

* **The image must be pinned by digest.** A tag is refused before docker runs, exit 2.
* **The token** is an `ingest`-tier token from `secrets`. The step's environment holds it,
  and `docker run -e OW_TOKEN` passes the name only, so the token is on no command line.
* **Exit codes pass through:**
  * `0` complete;
  * `1` findings at or above `fail-on`;
  * `2` incomplete, never a pass.

  To let findings through, set `fail-on: none`. Do not add `continue-on-error: true`: it
  would tolerate `2` as well. Do not tolerate `1` either: a run that found something and
  also failed to deliver exits 1, because D5 gives a breach precedence.
* **Offline:** `offline: "true"` with `trivy-cache-dir` (a Trivy database copied in; it
  must be writable by uid 10001), or `trivy-db-repository` for your mirror.
* **Images:** `image-archive` scans a `docker save` tarball, which must be readable by
  uid 10001. `image` would be pulled from inside the container without this job's
  `docker login`.
* **Results:** `out: overwatch-results` copies every normalised document and
  `summary.json` back out of the container, for `actions/upload-artifact`.

All inputs are in [`action.yml`](action.yml). This action supersedes the scanner mode of
`overwatch-sast-scan`, which defaulted to Semgrep's registry rules and no longer runs a
scanner.
