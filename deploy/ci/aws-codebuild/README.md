# MonitorCloud scan: AWS CodeBuild and CodePipeline

[`buildspec.yml`](buildspec.yml) runs the shared docker-run script, embedded byte for byte,
in the build phase. The project's environment needs **privileged mode**, because the
runner is started with `docker run`.

## Set it up

1. Push the runner image you built to ECR, or to any registry the build can reach.
2. Create a Secrets Manager secret `overwatch/ingest-token` holding the ingest token. Grant
   the CodeBuild service role `secretsmanager:GetSecretValue` on it. If the image is in
   ECR, also grant `ecr:GetAuthorizationToken` and pull access.
3. Set `OW_RUNNER_IMAGE`, `OW_HUB_URL` and `OW_ACCOUNT` as project environment variables,
   or in the buildspec. `OW_RUNNER_IMAGE` is the image pinned by digest,
   `<account>.dkr.ecr.<region>.amazonaws.com/overwatch-scan@sha256:<64 hex>`. A tag is
   refused before docker runs, exit 2.

The `pre_build` phase logs in to ECR when the runner image is in ECR. The password goes
to `docker login` on stdin. That pull is the only network act the buildspec adds. Every
other network act is the runner's.

## The secret

`env.secrets-manager` maps the secret to `OW_TOKEN`. CodeBuild exports it to the build and
masks it in the log, and the script passes it to the container by name. To keep secret
fingerprints stable across runs, add `OW_SECRET_SALT` the same way, from a secret that
exists. A missing secret fails the build before it starts.

## Exit codes

The build fails with the runner's exit code:

* `1` findings at or above `OW_FAIL_ON`;
* `2` incomplete, never a pass.

Nothing sets `on-failure: CONTINUE`. The script runs in a subshell, so its `exit` ends the
command and not CodeBuild's shell.

## CodePipeline

Add a **Build** action that uses a CodeBuild project with this buildspec, after the source
stage. If the runner exits non-zero, the action fails and the stage stops. CodePipeline has
no setting that turns a failed action into a pass. Do not build something that acts like
one, for example an approval step that runs in every case.

Offline: `OW_OFFLINE=true` with `OW_TRIVY_CACHE_DIR`, or `OW_TRIVY_DB_REPOSITORY`.
`OW_IMAGE_ARCHIVE` scans a tarball without a pull.

## Assumed, not observed

No CodeBuild project has run this buildspec. The test suite does the following:

* reads the variables and the `secrets-manager` mapping;
* runs the build command under bash with the variables set;
* runs `pre_build` with a fake `aws` and `docker`, to show the password goes on stdin.
