# MonitorCloud scan: CircleCI orb

[`orb.yml`](orb.yml) is an orb in packed form. It provides:

* a `scan` command;
* a `scan` job, which checks out and then runs the command;
* a `machine` executor.

The command runs the shared docker-run script, embedded byte for byte. It needs a local
Docker daemon, which the `machine` executor has. Remote Docker (`setup_remote_docker`)
cannot mount the checkout.

```yaml
version: 2.1
orbs:
  overwatch: <your-namespace>/overwatch-scan@1.0.0   # or paste orb.yml in as an inline orb
workflows:
  scan:
    jobs:
      - overwatch/scan:
          context: overwatch            # holds OVERWATCH_INGEST_TOKEN
          runner-image: registry.example.internal/overwatch-scan@sha256:<64 hex>
          hub-url: https://overwatch.example.internal
          account-id: "123456789012"
          fail-on: HIGH
```

## The secret

The token is never a parameter value. `token-variable` (an `env_var_name` parameter,
default `OVERWATCH_INGEST_TOKEN`) names an environment variable set in a context or in the
project settings. The command reads it by bash indirection inside the step, so its value
never enters the config and never goes on a command line. The container receives it by
name. `salt-variable` names the dedup salt's variable the same way.

## What it guarantees

* `runner-image` must be pinned by digest. A tag is refused before docker runs, exit 2.
* Every parameter reaches the script through the step's `environment:`, never through the
  command text.
* The step fails with the runner's exit code:
  * `1` findings at or above `fail-on`;
  * `2` incomplete, never a pass.
* Offline: `offline: true` with `trivy-cache-dir`, or `trivy-db-repository`.
  `image-archive` scans a tarball without a pull.

The machine image defaults to the dated `ubuntu-2204:2024.01.1`. Choose a current dated
image, not an alias that changes over time.

## Assumed, not observed

No CircleCI project has run this orb. `circleci orb validate` was not run, because it needs
the CircleCI API. The test suite models parameter substitution and runs the command under
`bash -eo pipefail`, which is CircleCI's default shell. Not observed: how empty and boolean
parameters render inside `environment:`.

Publishing the orb under a MonitorCloud namespace is approved (decision D27). It waits
for that namespace to exist.
