# overwatch-scan — the Plane B scan runner

This is a container that **you** run, in CI or on a schedule, over source and images you
already hold. It runs pinned open-source engines. It converts what they report to SARIF 2.1.0
and CycloneDX. It posts each document once, inbound, to your own MonitorCloud hub
(`POST /api/accounts/{id}/ingest`, the below-admin `ingest` RBAC tier). The hub links every
finding to the resource the code deploys to and ranks it by that resource's reachability.

The hub gains no egress. The runner calls the hub, and the hub never calls the runner.
Nothing the hub runs imports the runner (Section H of `tests/test_zero_telemetry.py`).

| Engine | Pinned | Finds | Posted as | Hub lane |
|---|---|---|---|---|
| `gitleaks` | 8.30.1 | secrets in source (default ruleset, `--redact`) | SARIF `gitleaks` | SAST |
| `overwatch-secrets` | in-process | secrets in Kubernetes Secret/ConfigMap manifests, workload and compose env, Terraform, CloudFormation, Helm values, Dockerfile `ENV`/`ARG` (OW-SEC-01..07) | SARIF `overwatch-secrets` | SAST |
| `opengrep` | 1.33.0 | code weaknesses, **MonitorCloud-authored rules only** | SARIF `opengrep` | SAST |
| `trivy-config` | 0.76.1 | IaC misconfiguration | SARIF `trivy-misconfig` | SAST |
| `checkov` | 3.3.30 | IaC misconfiguration breadth | SARIF `checkov` | SAST |
| `pipeline-audit` | this repo | CI/CD configuration (P1.7, `engine/cnapp_pipeline_audit.py`) | SARIF `overwatch-pipeline-audit` | SAST |
| `trivy-fs` | 0.76.1 | dependency CVEs in the source tree | CycloneDX `trivy` | CVE |
| `syft` | 1.55.0 | SBOM of the source tree | CycloneDX `syft` | inventory (SBOM snapshot + MonitorCloud's own CVE match) |
| `trivy-image` | 0.76.1 | image CVEs | CycloneDX `trivy` | CVE |
| `trivy-image-secrets` | 0.76.1 | secrets in the image's files (Trivy masks them) | SARIF `trivy-secret` | SAST |
| `syft-image` | 1.55.0 | image SBOM | CycloneDX `syft` | inventory |
| `model-scan` | this repo | model files that run code on load: pickle, PyTorch, joblib, Keras, TensorFlow SavedModel, ONNX, safetensors, GGUF, NumPy, and their zip/tar.gz archives (P5.3, `engine/cnapp_modelscan.py`; only with `--models DIR`) | SARIF `overwatch-modelscan` | SAST |

For the licences, and for the decision to use MonitorCloud-authored SAST rules and not the
Semgrep or `opengrep-rules` sets, see
[`docs/SCAN_RUNNER_LICENSES.md`](../../docs/SCAN_RUNNER_LICENSES.md).

## Run it

```sh
docker run --rm \
  -v "$PWD:/src:ro" \
  -e OW_TOKEN -e OW_SECRET_SALT \
  registry.example.internal/overwatch-scan@sha256:<64 hex> \
    --target /src \
    --hub-url https://overwatch.example.internal \
    --account-id 123456789012 \
    --target-resource arn:aws:lambda:eu-west-1:123456789012:function:orders
```

To run it from a CI platform, use one of the wrappers in
[`deploy/ci`](../ci/README.md): GitHub Actions, GitLab, Jenkins, Azure DevOps, Bitbucket,
CircleCI, CodeBuild/CodePipeline, Cloud Build and Harness.

Add `--image registry/app:1.4.2` to scan an image as well. Trivy and Syft pull it with the
CI's registry credentials. Or add `--image-archive app.tar`, a `docker save` tarball, which
needs no pull. `--out DIR` also writes every converted document and a `summary.json` for
your CI artifacts. With `--out` and no `--hub-url`, nothing is posted.

Every setting a CI wrapper passes has an environment variable as well as a flag. So a
platform that can only set variables (a Bitbucket Pipe runs the image with no arguments)
can configure the same run. If both are set, the flag is used. **An empty value means "not
set"**, so a template may pass every setting in every case. A value the runner cannot read
is a configuration error, exit 2. The runner never uses a default without telling you. If
`OW_FAIL_ON=hihg` switched the gate off, the run would look like a pass.

| Setting | Flag | Environment |
|---|---|---|
| ingest token | `--token-file F` | `OW_TOKEN`, never on the command line, because argv is visible to every process on the host. A CI variable reference the platform did not resolve (`$(NAME)`, `${NAME}`, `$NAME`, `$[[ … ]]`, `<+…>`) is refused, not posted. |
| dedup salt for secret fingerprints | `--secret-salt-file F` | `OW_SECRET_SALT`. Keep it stable per workspace; without it, fingerprints dedup within one run only. |
| what to scan | `--target DIR`, `--image REF`, `--image-archive TAR` | `OW_TARGET`, `OW_IMAGE`, `OW_IMAGE_ARCHIVE`. Set an image or an archive, not both. |
| hub, account, workspace | `--hub-url`, `--account-id`, `--workspace-id` | `OW_HUB_URL`, `OW_ACCOUNT`, `OW_WORKSPACE` |
| the resource the code deploys to | `--target-resource` | `OW_TARGET_RESOURCE` |
| a hub behind a private CA | `--hub-ca-file PEM` | `OW_HUB_CA_FILE`. Verification is never switched off. |
| gate | `--fail-on CRITICAL\|HIGH\|MEDIUM\|LOW\|none` | `OW_FAIL_ON` |
| no engine fetches anything | `--offline[=true\|false]` | `OW_OFFLINE`. Trivy then uses the database already in its cache. |
| Trivy's database: a mirror, or a copy you brought in | `--trivy-db-repository`, `--trivy-cache-dir DIR` | `OW_TRIVY_DB_REPOSITORY`, `OW_TRIVY_CACHE_DIR` |
| your own SAST rules | `--opengrep-rules PATH` (repeatable) | `OW_OPENGREP_RULES`, colon-separated |
| a subset | `--engines a,b` / `--skip-engines a,b` | `OW_ENGINES`, `OW_SKIP_ENGINES` |
| scan model files too | `--models DIR` (an artefact directory, a single model file, or the `--target` path again) | `OW_MODELS` |
| local copies for CI artifacts | `--out DIR` | `OW_OUT`. Checked before any engine runs. |
| MonitorCloud's rules | `--rules-dir` | `OW_RULES_DIR`, which the image sets |
| the image this run was started from | | `OW_RUNNER_IMAGE`. Set by the CI wrappers; a reference that is not pinned by digest is refused before any engine runs. |
| the code `--target` is (P1.8) | `--repo-uri URL --commit SHA [--ref BRANCH]` | `OW_REPO_URI`, `OW_COMMIT`, `OW_REF` |
| the SCM run that started this pipeline (1.2.0) | `--scm-run scmr-<32 hex>` | `OW_SCM_RUN`, passed by the hub's dispatch ([`deploy/scm/`](../scm/README.md)). Each document then names the run and its engine, and a completion record is posted after the last one; a completion the hub does not take makes the run incomplete (exit 2). Needs `--hub-url`. |
| the commit the pipeline checked out | `--scm-sha SHA` | `OW_SCM_SHA`. The hub calls a run a pass only when this is the commit the webhook named; without it the run is incomplete. |

`--repo-uri` and `--commit` are written into every repository engine's SARIF as
`versionControlProvenance`. `--commit` must be the full 40- or 64-character id. A branch or a
short SHA is a configuration error. The hub then records which commit each finding was seen
at. It links the finding through your build attestations to the image digest that is running.
It verifies a fix by a later complete scan. Pass `--ref` every time, or never. Remediation is
judged per branch, so a clean scan of a pull request does not fix the default branch. In
GitHub Actions:
`--repo-uri "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" --commit "$GITHUB_SHA"`.

Engines run in the runner's private work directory, not in the directory it was started in.
A CI job starts it in the checkout. Trivy reads `trivy.yaml` and `.trivyignore` from its
working directory, and Syft reads `.syft.yaml`. A committed `trivy.yaml` with
`skip-files: ["**/*.tf"]` turned a tree with seven HIGH IaC findings into a complete, clean
`trivy config` run. That was observed with the pinned 0.76.1 inside this image.

The image has **no default command**. Run it with no arguments and nothing configured, and
it exits 2 ("nothing to scan"). It does not print usage and exit 0.

## Exit codes (D5: incomplete is never a pass)

* `0` every engine completed, every document was delivered, nothing at or above `--fail-on`;
* `1` a finding at or above `--fail-on`;
* `2` **incomplete**: an engine was missing, failed, timed out or wrote output that did not
  parse; a document was not delivered (refused, rejected, a redirect, TLS failure); or the
  configuration was wrong. An engine that did not complete is posted as a SARIF document for
  that tool with `executionSuccessful: false` and a notification naming it, and the hub
  records the upload as `INCOMPLETE` in its ingest ledger. Zero results from an engine that
  failed is never a clean scan.

## Posting

- HTTPS only. An `http://` hub is refused before any engine runs.
- TLS is verified against the system store or `--hub-ca-file`.
- No redirect is followed, because a redirect could send the bearer token to another place.
- The token is in the `Authorization` header and nowhere else: not in argv, not in a log
  line, not in an engine's environment. The runner removes `OW_TOKEN` and `OW_SECRET_SALT`
  before starting any engine.

## Secrets: what is covered, and what is not

**The value never reaches the hub.** Gitleaks runs with `--redact`. This was verified against
the 8.30.1 source: the value is replaced by `REDACTED` in the report's `Secret` and `Match`
and in every log line. The runner reads the matched span again from the file it already
holds. It accepts the span only if it reproduces gitleaks' redacted match and its reported
entropy. It keeps four things: a preview (at most a fifth of the value, never more than four
characters at either end), the length, the entropy, and an HMAC-SHA256 under your salt for
dedup. Secret documents are built field by field from those four things. Every other SARIF
document loses its snippets and engine fingerprints, because Checkov's snippets carry the
same passwords that gitleaks finds. Before anything is written or posted, every document is
searched for every value the run recovered. The hub then applies its own defence
(`aws_ingest.redact_sarif_for_ingest`). So a gitleaks SARIF posted by some other CI step is
stripped the same way.

**Detection only.** No secret is ever tested against its service. That is an active call,
and it stays off unless decision D20 says otherwise.

Covered:
* **repositories** (the working tree given as `--target`): gitleaks' default rules, plus
  MonitorCloud's rules for the places where a generic regex finds nothing or gives the wrong
  label;
* **Kubernetes ConfigMaps and Secrets, and workload `env`**, as manifests in the repository
  (and Helm values, compose files);
* **IaC**: Terraform (`*.tf`, `*.tfvars`, variable defaults), CloudFormation (YAML and JSON,
  including a `NoEcho` parameter's `Default`), Dockerfile `ENV`/`ARG`;
* **container images**: every file in the image, through Trivy's secret scanner. Trivy masks
  the value itself, so an image finding has a location and a length but no preview, and its
  fingerprint is salted over the location.

Not covered. This is stated here so that it is not only implied:
* **git history.** The runner scans the checkout. A secret deleted in a later commit is not
  seen. `gitleaks git` over a full clone is the tool for that.
* **ConfigMaps in a live cluster.** The runner reads manifests, not the API server. (The hub's
  Kubernetes connector does not read ConfigMap data, on purpose.)
* **Rendered Helm templates.** A template that does not parse as YAML is read by the line
  rules only, and the document says so in a notification.
* **Repository-controlled suppressions.** A `.gitleaks.toml` in the scanned tree is ignored,
  because the runner pins its own configuration. But inline `gitleaks:allow` comments,
  `.semgrepignore`, Checkov skip comments and `.checkov.yaml` in the scanned tree are obeyed
  by their engines.
* **Values gitleaks reports that cannot be re-read** (the file changed, or a decoded value):
  posted with no preview, never guessed.

## Model files: what is covered, and what is not

`--models DIR` runs `model-scan` (`engine/cnapp_modelscan.py`, AccuKnox parity P5.3) over a
model or artefact directory. It is the same static reader the hub uses for SageMaker
artifacts (`MART-04`, decision D10). **It never loads a model**: no `pickle.load`, no
framework, no `eval`. Its pickle reader is its own bounded opcode interpreter, checked
against CPython's `pickletools`. Every limit it reaches (bytes read, header and string sizes,
archive members, inflated bytes and compression ratio, nesting depth, opcodes) is reported as
**NOT EVALUATED** and makes the run exit 2. It is never a clean pass.

| Format | Found | Stated as not evaluated |
|---|---|---|
| pickle, joblib (`.pkl` `.pickle` `.joblib`) | dangerous callables (`OW-MDL-01`), names decided at load time (`-02`), globals outside the known-safe reconstructors (`-03`, a warning), through memo tricks, decoys, dotted names, every pickle in the stream and pickles nested in byte strings | the bytes joblib writes inside the stream after its first array |
| PyTorch (`.pt` `.pth` `.bin` `.ckpt`) | the same, in every `*.pkl` of the zip, the legacy five-pickle form and the legacy tar | TorchScript `code/` |
| Keras (`.keras`, `keras_metadata.pb`) | Lambda bytecode (`-04`), code outside Keras (`-05`), dangerous functions and Keras gadgets such as `get_file` (`-06`) | **legacy `.h5`**: HDF5 is not parsed; the config is searched for as text, so a finding is real but a clean result is never claimed |
| TensorFlow (`saved_model.pb`, frozen `.pb`) | file, network (`-07`) and Python-callback (`-08`) ops in the graph and every function | `.pbtxt` |
| ONNX (`.onnx`) | external data outside the model directory (`-09`), custom operator domains (`-10`), absurd shapes (`-11`) | — |
| safetensors | header length, JSON, dtype × shape, overlaps, holes and trailing bytes (`-12`) | — |
| GGUF | template injection in `tokenizer.chat_template` (`-13`, pattern-based), malformed counts and lengths (`-14`) | GGUF v1 |
| NumPy (`.npy` `.npz`) | the pickle inside an object array | — |
| zip, tar, tar.gz | paths escaping the extraction directory (`-15`), decompression bombs (`-16`) | — |

A model in a format that can execute on load but carries nothing malicious is reported once
as `OW-MDL-17` (LOW), so `--fail-on LOW` can require safetensors. A Git LFS pointer is NOT
EVALUATED: run `git lfs pull` first.

Files are chosen by name and by content. A file whose name gives no information (`weights`,
`model.txt`) is scanned when its first bytes open as a pickle, a GGUF file or a NumPy
array. Archives are chosen by name only. A symbolic link to a file inside the directory is
scanned. A link that leaves the directory is never followed. Under a model's name it is NOT
EVALUATED (exit 2). Under any other name it is a note. `vendor`, `.venv`, `node_modules` and
similar directories are not walked. The scanner's own output and JSON report name each one
it skipped.

## Network

The runner's own egress is one POST per document to your hub. The engines' egress is
their own. The runner switches off every call to an engine's publisher that it knows of: Trivy's
version check and telemetry, Trivy's check-bundle update and its Maven lookups
(`--offline-scan`), Syft's update check, Checkov's PyPI update check and its platform
download, Opengrep's version check. Two things remain. One is Trivy's vulnerability database
download (from its upstream, or `--trivy-db-repository` for your mirror; none with
`--offline`). The other, with `--image`, is the registry pull. See NETWORK.md, *Plane B*.

## Build it

Every engine is pinned by version **and** sha256 in [`engines.lock`](engines.lock). It is
verified when it is downloaded, and again inside the build before anything is unpacked or
made executable. The base image is pinned by digest. Nothing is ever piped into a shell.

```sh
deploy/scan-runner/fetch_artefacts.sh --save-base   # connected host: download + verify
deploy/scan-runner/build.sh overwatch-scan:1.1.0    # or, with no network at all:
docker load -i deploy/scan-runner/artefacts/base-image.tar
deploy/scan-runner/build.sh --offline overwatch-scan:1.1.0
```

linux/amd64 only for now: Checkov publishes no linux/arm64 binary.
