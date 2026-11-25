# CI integrations for the overwatch-scan runner

There is one small wrapper for each CI platform. Every wrapper uses the same runner image
([`deploy/scan-runner`](../scan-runner/README.md)). Each wrapper starts the image with the
same command line, gives it the ingest token from the platform's own secret store, and
returns the runner's exit code unchanged. No wrapper adds a step of its own. The engines,
the normalising, the redaction and the posting all belong to the runner, and they are the
same on every platform.

| Platform | Wrapper | How the runner starts |
|---|---|---|
| GitHub Actions | [`.github/actions/overwatch-scan`](../../.github/actions/overwatch-scan/README.md) | `docker run` on the job host |
| GitLab CI/CD | [`gitlab/templates/overwatch-scan.yml`](gitlab/README.md), a CI/CD component | the job runs in the image |
| Jenkins | [`jenkins/vars/overwatchScan.groovy`](jenkins/README.md), a shared library step | `docker run` on the agent |
| Azure DevOps | [`azure-devops/overwatch-scan.yml`](azure-devops/README.md), a step template | `docker run` on the agent |
| Bitbucket Pipelines | [`bitbucket/pipe.yml`](bitbucket/README.md), a Pipe | the Pipe is the image |
| CircleCI | [`circleci/orb.yml`](circleci/README.md), an orb | `docker run` on a machine executor |
| AWS CodeBuild / CodePipeline | [`aws-codebuild/buildspec.yml`](aws-codebuild/README.md) | `docker run` (privileged mode) |
| Google Cloud Build | [`google-cloud-build/cloudbuild.yaml`](google-cloud-build/README.md), a step | the step runs in the image |
| Harness CI | [`harness/overwatch-scan-step.yaml`](harness/README.md), a step template | a Run step in the image |

Where a wrapper runs `docker run` on a host, it runs
[`common/overwatch-docker-run.sh`](common/overwatch-docker-run.sh). Azure DevOps, CodeBuild
and CircleCI carry a copy inside their template, and Jenkins carries one as a library
resource. `tests/test_ci_wrappers.py` checks that every copy is the same as that file, byte
for byte.

**The wrappers need overwatch-scan 1.1.0 or later.** 1.1.0 added the following:

* `--offline=BOOL`;
* `--trivy-cache-dir`;
* the `OW_*` variable for every setting;
* the `OW_RUNNER_IMAGE` check;
* the refusal of unresolved token references.

It also removed the image's `CMD ["--help"]`.

An older image refuses `--offline=false` (exit 2). So every wrapper that passes flags fails
with an older image, and does not pass. A Bitbucket Pipe passes no flags, so with an old
image it would print usage and pass. Rebuild the image before you use it as a Pipe.

## The contract every wrapper keeps

**The image is pinned by digest.** MonitorCloud publishes no image yet. Decision D27 approves
a signed one once a release owner, a signing key and a redistribution review exist. The
wrappers will still take it by digest. Until then, you build
the runner (`deploy/scan-runner/build.sh`), push it to your registry and give every wrapper
`registry/overwatch-scan@sha256:<64 hex>`. A tag, `:latest` or a short digest is refused at
one of three points:

* by the platform, where it can validate an input (GitLab's input `regex`, Harness's
  `.regex()`, the Jenkins step's own check);
* by the shared docker-run script, before docker is called;
* by the runner itself, through `OW_RUNNER_IMAGE`, before any engine starts.

**The token comes from the platform's secret store and never reaches a command line.**

* A masked CI/CD variable on GitLab.
* A Secret text credential on Jenkins.
* A secret variable on Azure DevOps.
* A secured variable on Bitbucket.
* A context variable on CircleCI.
* Secrets Manager on CodeBuild.
* Secret Manager on Cloud Build.
* `<+secrets.getValue()>` on Harness.
* `secrets.*` on GitHub.

It reaches the runner as `OW_TOKEN` in its environment. `docker run -e OW_TOKEN` passes
the name, and docker copies the value from its own environment. The runner removes it
before any engine starts. Sometimes the platform does not resolve a reference. For example,
Azure DevOps leaves a missing variable as the literal `$(NAME)`. The runner refuses such a
reference by its shape and does not post it.

**The exit code is the runner's** (D5, `docs/GUARDRAIL_FAILURE_MODE.md`):

| exit | meaning |
|---|---|
| `0` | every engine completed, every document was delivered, nothing at or above `fail-on` |
| `1` | a finding at or above `fail-on`, **even if the run was also incomplete** |
| `2` | INCOMPLETE: an engine gap, an undelivered document, or a configuration error. Never a pass. |

No wrapper sets `allow_failure`, `continueOnError`, `|| true`, `catchError`,
`failureStrategies` or anything like them. On a docker host, docker's own failures (125, 126,
127, a killed container) become 2.

**To let findings through, set `fail-on` to `none`. Do not allow exit `1`.** D5 puts a
breach before incompleteness ("an incomplete evaluation that found a breach is still
a breach"). So a run that found something AND failed to deliver exits 1, not 2. That run was
observed: the hub was unreachable and the findings were at or above `fail-on`. A pipeline
that allows exit 1 lets that run pass. With `fail-on: none`, the step fails on an incomplete
run (2) and on nothing else.

**Settings, the same on every platform.** The runner reads each setting from a flag or from
the `OW_*` variable in the table in `deploy/scan-runner/README.md`, and an empty value means
"not set".

* Every wrapper that can pass a command line passes the same five flags: `--target`,
  `--hub-url`, `--account-id`, `--fail-on` and `--offline`.
* Everything else goes through `OW_*` variables.
* The Bitbucket Pipe passes the same five as variables, because Bitbucket runs a Pipe's
  entrypoint with no arguments.
* Every input reaches the shell through the environment. It is never inserted into script
  text.

**Offline and air-gapped.** Every wrapper offers:

* `offline`: no engine fetches anything;
* `trivy-cache-dir`: a Trivy database you copied in from a connected host;
* `trivy-db-repository`: your mirror;
* `image-archive`: a `docker save` tarball, so nothing is pulled from a registry;
* `opengrep-rules`: your own rules, run as well as MonitorCloud's.

The runner image comes from your own registry.

## Network

A wrapper adds no egress. The runner's own network use is one POST per document to your
hub. Its engines may also fetch two things: Trivy's database, unless you go offline, and the
image you name with `image`. NETWORK.md, *Plane B*, lists both. The CI platform itself pulls
the runner image from your registry. CodeBuild logs in to ECR for that pull, with the
password on stdin. `tests/test_ci_wrappers.py` fails on any URL in a wrapper other than a
documentation placeholder, and on any downloader.

## Things to know

* **The runner runs as uid 10001** (the image's user), or as root where a platform forces
  it. Under an arbitrary uid the engines cannot read the image's home directory, and the run
  reports exit 2. That result is true, but it is not a scan. Uid 10001 must be able to read
  the files you give the runner: the checkout, a hub CA, an image archive, your rules. It
  must also be able to write to a Trivy cache.
* **Engines run in the runner's private work directory**, never in the checkout. Trivy and
  Syft read `trivy.yaml`, `.trivyignore` and `.syft.yaml` from their working directory. If
  the engines ran in the checkout, a committed `trivy.yaml` could turn the repository's own
  findings off. With the pinned Trivy 0.76.1 started in the checkout, it did.
* **`image` pulls from inside the container** on docker hosts, without the job's
  `docker login`. For an image the job just built, `docker save` it and pass `image-archive`.

## What has and has not been run

`tests/test_ci_wrappers.py` handles every template the same way:

* it parses the template and renders it the way its platform would;
* it runs what the template runs, under a real POSIX shell, with recording fakes for
  `docker`, `overwatch-scan` and `aws`;
* it parses the resulting runner command line with the runner's own parser;
* it runs that command line against a loopback HTTPS hub.

What ran outside the test suite, with docker on a developer host, is in the CHANGELOG
entry for P1.2.

**No real GitLab, Jenkins, Azure DevOps, Bitbucket, CircleCI, CodeBuild, Cloud Build or
Harness instance has run these templates.** The parts each platform interprets are modelled,
not observed: input interpolation, secret mapping, how empty values and booleans render, and
the user a container runs as. Each platform's README says what is assumed.
