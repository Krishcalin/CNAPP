# MonitorCloud scan: Azure DevOps step template

[`overwatch-scan.yml`](overwatch-scan.yml) is a step template. It runs the shared docker-run
script, embedded byte for byte, in a `bash` step. The agent needs a docker CLI and daemon.
The Microsoft-hosted `ubuntu-*` agents have both.

```yaml
resources:
  repositories:
    - repository: overwatch
      type: git                      # or github, with an endpoint
      name: <project>/overwatch
      ref: <commit sha>              # pin it

variables:
  - group: overwatch                 # holds OVERWATCH_INGEST_TOKEN as a SECRET variable

steps:
  - checkout: self
  - template: deploy/ci/azure-devops/overwatch-scan.yml@overwatch
    parameters:
      runnerImage: registry.example.internal/overwatch-scan@sha256:<64 hex>
      hubUrl: https://overwatch.example.internal
      accountId: '123456789012'
      tokenVariable: OVERWATCH_INGEST_TOKEN
      saltVariable: OVERWATCH_SECRET_SALT    # optional
      failOn: HIGH
```

## The secret

`tokenVariable` names a **secret** pipeline variable, or a variable group linked to Key
Vault. Azure DevOps never exports a secret variable to a script on its own. The template
maps the one you name into the step's `env:` as `OW_TOKEN`, and the script passes it to
the container by name.

If the variable does not exist, Azure DevOps leaves the literal text
`$(OVERWATCH_INGEST_TOKEN)` in its place. The runner refuses that shape (exit 2, "an
unresolved CI variable reference") rather than posting it as a token.

## What it guarantees

* `runnerImage` must be pinned by digest. A tag is refused before docker runs, exit 2.
* Every parameter reaches the script through `env:`, never through the script text.
* **No `continueOnError`.** The step fails with the runner's exit code:
  * `1` findings at or above `failOn`;
  * `2` incomplete, never a pass.
* Offline: `offline: true` with `trivyCacheDir`, or `trivyDbRepository`. `imageArchive`
  scans a tarball without a pull.

## Why a YAML template and not a Marketplace task

A `task.json` task needs a Node or PowerShell handler, and a publisher on the Visual Studio
Marketplace. Publishing under a MonitorCloud name is approved (decision D27) and waits on a
Marketplace publisher identity. The
template needs neither, and runs the same script as every other host-docker wrapper.

## Assumed, not observed

No Azure DevOps organisation has run this file. The test suite models the following, and
none of it was observed on Azure DevOps:

* `${{ parameters }}` expansion;
* the conditional `env:` entry;
* boolean parameters rendering as `True`/`False`;
* `$(macro)` substitution, which leaves an unknown name in place.
