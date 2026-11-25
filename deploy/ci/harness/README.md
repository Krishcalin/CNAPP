# MonitorCloud scan: Harness CI step template

[`overwatch-scan-step.yaml`](overwatch-scan-step.yaml) is a step template. It is a **Run**
step **in** the overwatch-scan image. The step calls the runner with the same five flags as
every other wrapper. Import it into your account, organisation or project template library,
then add it to a CI stage.

## Runtime inputs

| Input | Rule |
|---|---|
| `connectorRef` | the registry connector for your runner image |
| `image` | `.regex(^[A-Za-z0-9][^\s@]*@sha256:[0-9a-f]{64}$)`: the image, pinned by digest |
| `OW_RUNNER_IMAGE` | the same value; the runner refuses one that is not a digest |
| `OW_HUB_URL` | `https://` only; empty writes results to `OW_OUT` without posting |
| `OW_ACCOUNT` | 12 digits, or empty without a hub |
| `OW_FAIL_ON` | CRITICAL, HIGH, MEDIUM, LOW or none |
| `OW_OFFLINE` | false or true |

The optional settings are template fields set to empty values:

* `OW_WORKSPACE` and `OW_TARGET_RESOURCE`;
* `OW_HUB_CA_FILE`;
* `OW_TRIVY_DB_REPOSITORY` and `OW_TRIVY_CACHE_DIR`;
* `OW_IMAGE` and `OW_IMAGE_ARCHIVE`;
* `OW_ENGINES` and `OW_SKIP_ENGINES`;
* `OW_OPENGREP_RULES`;
* `OW_OUT`.

Set them in your own version of the template. An empty value means "not set" to the runner.

## The secret

Create a Harness secret (text) with the identifier `overwatch_ingest_token`. To keep it at
account or organisation scope, change the expression to `account.` or `org.`.
`<+secrets.getValue()>` puts its value into the step's environment, and Harness masks it in
the log. It is never on the command line.

To keep secret fingerprints stable across runs, add `OW_SECRET_SALT` the same way, from a
secret that exists.

## Exit codes

The step fails with the runner's exit code:

* `1` findings at or above `OW_FAIL_ON`;
* `2` incomplete, never a pass.

The template sets no `failureStrategies`. If you add one in your stage, never let it
ignore exit code 2.

## Assumed, not observed

No Harness account has run this template. Two parts of it are Harness's documented
runtime-input syntax, and neither was observed:

* `<+input>.regex()` and `.allowedValues()`;
* that a Run step's `envVariables` accept empty values.

The test suite models the inputs, then runs the step's command in a POSIX shell with that
environment.
