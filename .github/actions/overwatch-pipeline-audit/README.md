# MonitorCloud Pipeline Audit

Audits a repository's CI/CD configuration. That covers GitHub Actions workflows and composite
actions, GitLab CI, and Jenkinsfiles. It looks for the weaknesses that let an attacker use a
pipeline to reach production. The engine is `engine/cnapp_pipeline_audit.py`. This action runs
it by file path from its own checkout of the MonitorCloud repository.

```yaml
permissions:
  contents: read
jobs:
  pipeline-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>  # v4
        with: { persist-credentials: false }
      - uses: <your-overwatch-fork>/.github/actions/overwatch-pipeline-audit@<sha>
        with:
          fail-on: HIGH
          # optional: post the SARIF to your hub's SAST lane
          hub-url: ${{ vars.OVERWATCH_HUB_URL }}
          account-id: "123456789012"
          token: ${{ secrets.OVERWATCH_INGEST_TOKEN }}
```

## Rules

| Id | Severity | What it finds |
|---|---|---|
| GHA-01 | CRITICAL | `pull_request_target` that checks out the pull request's head |
| GHA-02 | HIGH | an untrusted `${{ github.event.* }}` value expanded inside a script |
| GHA-03 | MEDIUM (LOW for GitHub-owned) | an action or reusable workflow not pinned to a commit SHA |
| GHA-04 | HIGH | `write-all`, or write scopes where untrusted input reaches the token |
| GHA-05 | MEDIUM | no `permissions:` anywhere. The token's scope is not established |
| GHA-06 | HIGH | a self-hosted runner on a pull-request trigger |
| GHA-07 | HIGH | `workflow_run` downloading the triggering run's artifacts |
| GHA-08 | HIGH | `ACTIONS_ALLOW_UNSECURE_COMMANDS` switched on |
| GHA-09 | MEDIUM | a remote script piped into a shell |
| GHA-10 | MEDIUM | checkout credentials uploaded with the workspace |
| GL-01 | MEDIUM | a remote include without `integrity`, a project include not pinned to a SHA |
| GL-02 | LOW (MEDIUM for `:latest`) | a job image without a digest |
| GL-03 | MEDIUM | a remote script piped into a shell |
| GL-04 | HIGH | `CI_DEBUG_TRACE` switched on |
| JK-01 | HIGH | Groovy interpolation of a credential or untrusted value into `sh`/`bat` |
| JK-02 | MEDIUM | `@Library` without a version |
| JK-03 | MEDIUM | a remote script piped into a shell |

## What the exit code means

- `0` means nothing is at or above `fail-on`.
- `1` means a finding is at or above it.
- `2` means the audit was **incomplete**: a pipeline file could not be parsed.

An incomplete audit fails the step whatever `fail-on` says, because an evaluation that did
not finish is not a pass.

## What it does not do

It reads the checkout and nothing else. It does not call the GitHub API. Some facts are in
repository settings and not in files: the default token permissions, whether fork pull
requests need approval, and branch protection. These facts are reported as
**not established**. They are not guessed. Posting to a hub is optional. It goes through the
SAST action's posting code: HTTPS only, no redirects, and the token is never echoed.
