# MonitorCloud scan: Bitbucket Pipe

The Pipe is the overwatch-scan image itself. Bitbucket runs a Pipe's entrypoint with no
arguments and with the Pipe's variables as its environment. The runner reads every setting
from `OW_*` variables, so there is no wrapper script between the two. The image has no
default command. A Pipe with nothing configured exits 2 ("nothing to scan"). It does not
print usage and pass.

[`pipe.yml`](pipe.yml) declares the variables. [`bitbucket-pipelines.yml`](bitbucket-pipelines.yml)
is the step a repository adds:

```yaml
- pipe: docker://registry.example.internal/overwatch-scan@sha256:<64 hex>
  variables:
    OW_TARGET: $BITBUCKET_CLONE_DIR
    OW_HUB_URL: https://overwatch.example.internal
    OW_ACCOUNT: "123456789012"
    OW_TOKEN: $OVERWATCH_INGEST_TOKEN
    OW_SECRET_SALT: $OVERWATCH_SECRET_SALT
    OW_FAIL_ON: HIGH
```

**The image must be overwatch-scan 1.1.0 or later.** Images built before 1.1.0 carried
`CMD ["--help"]`, so a Pipe that runs one with no arguments prints usage and exits 0. The
step shows as passed, but it scanned nothing. Rebuild the image from this commit before you
use it as a Pipe. Check with `docker run --rm <image> --version`.

## The secret

`OVERWATCH_INGEST_TOKEN` is a **secured** repository, workspace or deployment variable.
Bitbucket masks it in the log and gives it to the Pipe as an environment variable. It is
never on a command line. If the variable is missing and arrives as the literal
`$OVERWATCH_INGEST_TOKEN`, the runner refuses it (exit 2) and does not post it.

## The digest

Pin the Pipe by digest: `docker://<registry>/overwatch-scan@sha256:<64 hex>`. The all-zero
digest in `pipe.yml` and the example is a placeholder that matches no image, so it fails
the pull until you replace it. Bitbucket does not expand variables in `pipe:`, so the pin
must be written in that line.

## Exit codes

The step fails with the runner's exit code:

* `1` findings at or above `OW_FAIL_ON`;
* `2` incomplete, never a pass.

An unreadable `OW_FAIL_ON` or `OW_OFFLINE` (a typo) is exit 2. The runner never replaces it
with a default without any warning.

Offline: `OW_OFFLINE: "true"` with `OW_TRIVY_CACHE_DIR`, or `OW_TRIVY_DB_REPOSITORY`.
`OW_IMAGE_ARCHIVE` scans a tarball without a pull.

## Assumed, not observed

No Bitbucket Pipelines run has used this Pipe. The following are documented Pipe behaviour
that was not observed here:

* that `pipe: docker://…@sha256:` is accepted;
* that variables reach the container as its environment;
* that the entrypoint runs with no arguments.

The test suite runs the runner with exactly that environment and no arguments.
