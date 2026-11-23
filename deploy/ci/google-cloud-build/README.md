# MonitorCloud scan: Google Cloud Build

[`cloudbuild.yaml`](cloudbuild.yaml) is one step that runs **in** the overwatch-scan image.
The image's entrypoint is the runner, so the step's `args` is the runner's command line,
with no shell in between.

```sh
gcloud builds submit --config deploy/ci/google-cloud-build/cloudbuild.yaml \
  --substitutions=_OW_RUNNER_IMAGE=REGION-docker.pkg.dev/PROJECT/REPO/overwatch-scan@sha256:<64 hex>,_OW_HUB_URL=https://overwatch.example.internal,_OW_ACCOUNT=123456789012,_OW_FAIL_ON=HIGH
```

Or copy the step into your own `cloudbuild.yaml`, together with its `availableSecrets`
entry.

## The secret

Create a Secret Manager secret, `overwatch-ingest-token` by default (`_OW_TOKEN_SECRET`),
and grant the build's service account `roles/secretmanager.secretAccessor` on it. Cloud
Build puts it in the step's environment through `secretEnv`. It is never in `args` or in a
substitution.

To keep secret fingerprints stable across runs, add a second `secretManager` entry with
`env: OW_SECRET_SALT` and list it under `secretEnv`.

## The digest

`_OW_RUNNER_IMAGE` must be pinned by digest. Cloud Build cannot check a substitution before
it pulls the step's image, so the step passes the same value as `OW_RUNNER_IMAGE`. The
runner refuses a reference that is not a digest before any engine runs: exit 2, nothing
scanned or posted. With `substitutionOption: MUST_MATCH`, an empty `_OW_RUNNER_IMAGE` fails
the build outright.

## Exit codes

The build fails with the runner's exit code:

* `1` findings at or above `_OW_FAIL_ON`;
* `2` incomplete, never a pass.

There is no `allowFailure` and no `allowExitCodes`.

Offline: `_OW_OFFLINE=true` with `_OW_TRIVY_CACHE_DIR`, or `_OW_TRIVY_DB_REPOSITORY`.
`_OW_IMAGE_ARCHIVE` scans a tarball without a pull.

## Assumed, not observed

No Cloud Build run has used this file. The following were not observed:

* that Cloud Build runs the step as the image's user (uid 10001);
* that `/workspace` is readable by it;
* that `out`, if you set it, is writable by it.

The test suite substitutes the variables, hands the resulting `args` and environment to the
runner's parser, and runs it.
