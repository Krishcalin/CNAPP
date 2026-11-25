# MonitorCloud scan: GitLab CI/CD component

[`templates/overwatch-scan.yml`](templates/overwatch-scan.yml) is a CI/CD component (a
`spec:inputs` header, then one job). The job runs inside the overwatch-scan image, with its
entrypoint cleared, and calls the runner directly.

## Use it

As a component, from a component project that holds this directory's `templates/` at its
root:

```yaml
include:
  - component: $CI_SERVER_FQDN/<group>/overwatch-ci/overwatch-scan@<version>
    inputs:
      runner-image: registry.example.internal/overwatch-scan@sha256:<64 hex>
      hub-url: https://overwatch.example.internal
      account-id: "123456789012"
      target-resource: arn:aws:lambda:eu-west-1:123456789012:function:orders
      fail-on: HIGH
```

Or directly from a checkout of the MonitorCloud repository, pinned to a commit:

```yaml
include:
  - project: <group>/overwatch
    ref: <40-character commit sha>
    file: deploy/ci/gitlab/templates/overwatch-scan.yml
    inputs:
      runner-image: registry.example.internal/overwatch-scan@sha256:<64 hex>
      hub-url: https://overwatch.example.internal
      account-id: "123456789012"
```

## The secret

The token is **not** an input, because inputs are visible in the merged pipeline
configuration. Define a CI/CD variable named `OW_TOKEN`, masked and protected, in the
project or group settings. Add `OW_SECRET_SALT` the same way to keep secret fingerprints
stable across runs. The job inherits both. The runner reads them and removes them before
any engine starts.

## What it guarantees

* `runner-image` must match `name@sha256:<64 hex>`. GitLab refuses anything else when it
  creates the pipeline. The job also sets `OW_RUNNER_IMAGE`, and the runner refuses an
  unpinned reference.
* `hub-url` (`https://` only) and `account-id` (12 digits) are required. With no hub, a job
  would write its artifacts, post nothing, and pass. `fail-on` is one of the listed options.
* Every input reaches the script as a job variable that the shell expands. It is never
  inserted into the script text.
* **No `allow_failure`.** The job fails with the runner's exit code:
  * `1` findings at or above `fail-on`;
  * `2` incomplete, never a pass.

  To let findings through, set `fail-on: none`. Do not use `allow_failure: exit_codes: [1]`.
  A run that found something and also failed to deliver exits 1 (D5: a breach comes
  first), so allowing 1 would pass it. See `../README.md`.
* Offline: `offline: true` with `trivy-cache-dir`, or `trivy-db-repository`.
  `image-archive` scans a tarball without a pull.

## Assumed, not observed

No GitLab instance has run this file. The test suite models input interpolation and the
job's environment, then runs the job's script in a POSIX shell. The job's script also ran in
the real runner image (see the CHANGELOG entry for P1.2). The following were not observed on
GitLab itself:

* that the Docker executor runs the job as the image's user (uid 10001) and leaves the
  checkout writable for `out`;
* that a quoted `"$[[ inputs.x ]]"` with an empty input yields an empty variable.
