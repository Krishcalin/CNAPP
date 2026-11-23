# overwatch-scan: engine and rule licences

The licence review the parity plan requires before P1.1 is built (§9: *"OSS rule licensing
in ASPM (Semgrep rules) — licence review before P1.1; permissive or own rules only"*).
Reviewed 2026-11-11 against each project's own repository: the `LICENSE` file at the pinned
release tag, and for rules, the licence of the repository the rules come from.
`tests/test_scan_runner_image.py` fails when an engine in `deploy/scan-runner/engines.lock`
has no row here.

## The question

May this component, and the rules it runs, be **distributed inside the `overwatch-scan`
image**, which ships as part of a GPL-3.0 product that is sold, and be run by customers?

Two facts frame every answer:

* **The image is an aggregate.** Each engine is a separate program that the orchestrator
  starts as a process and reads a report from. Nothing links against an engine, so each
  keeps its own licence (GPL-3.0 §5, "aggregate"), and the obligations are per component:
  ship its licence text, and for LGPL/GPL code, its source or a written offer.
* **Rules are what an engine is *for*, and they ship separately from it.** An engine under
  a permissive licence can be run with rules that may not be distributed or sold. The rule
  licence is reviewed on its own.

## The table

| Component | Pinned | Role in the runner | Code licence | Rules / data it runs | Rules licence | In the image | Obligations met by |
|---|---|---|---|---|---|---|---|
| **Opengrep** | 1.33.0 | SAST | LGPL-2.1 | MonitorCloud-authored rules only (`deploy/scan-runner/rules/opengrep/`) | GPL-3.0 (this repository) | **Yes** | LGPL-2.1 text at `/usr/share/doc/overwatch-scan/licenses/opengrep-LICENSE`; the binary is the Opengrep project's unmodified release build, and its source is tag `v1.33.0` of `opengrep/opengrep` (written offer below) |
| Semgrep registry rules (`semgrep/semgrep-rules`) | — | — | — | — | **Semgrep Rules License v1.0**: "You may use the rules only for your own internal business purposes." "This license does not allow you to distribute the rules, or to make them available to others as a service." | **No** | Never shipped, fetched or referenced: the runner passes Opengrep local rule paths only, never `--config auto` or a `p/…` registry config. Until P1.2 the `overwatch-sast-scan` GitHub Action defaulted to `--config p/security-audit`. It no longer runs a scanner at all (`tests/test_sast_action_contract.py`); the CI wrappers in `deploy/ci/` run this runner. |
| `opengrep/opengrep-rules` | — | — | — | — | LGPL-2.1 **plus the Commons Clause**: the licence "does not grant to you, the right to Sell the Software" | **No** | Same as above. The Commons Clause forbids selling a product whose value derives substantially from the rules, which is what a security product does with them |
| **Gitleaks** | 8.30.1 | Secrets in source | MIT | Gitleaks' default ruleset, embedded in the binary (`config/gitleaks.toml` upstream) | MIT | **Yes** | MIT text shipped |
| **Trivy** | 0.76.1 | Dependency CVEs, image CVEs, image secrets, IaC misconfiguration | Apache-2.0 | The misconfiguration checks embedded in the binary (`aquasecurity/trivy-checks`); the runner passes `--skip-check-update`, so the newer bundle is never fetched | MIT | **Yes** | Apache-2.0 text shipped |
| Trivy vulnerability database (`trivy-db`) | — | Data for CVE matching | Apache-2.0 (the code that builds it) | Advisories aggregated from NVD, GitHub Advisories (CC-BY-4.0) and distribution trackers, each on its own terms | mixed | **No** | Fetched by the customer's Trivy at scan time (or mirrored by them, `--trivy-db-repository`), never redistributed by MonitorCloud. If the offline kit ever bundles it, those source terms are reviewed first |
| **Syft** | 1.55.0 | SBOM | Apache-2.0 | none | — | **Yes** | Apache-2.0 text shipped |
| **Checkov** | 3.3.30 | IaC misconfiguration breadth | Apache-2.0 | Its built-in policies (in the same repository) | Apache-2.0 | **Yes** | Apache-2.0 text shipped. The release binary is a PyInstaller bundle of Checkov and its Python dependencies; those are permissive (MIT, BSD, Apache-2.0) or file-level copyleft (MPL-2.0: `certifi`, parts of `tqdm`), all compatible with distribution beside GPL-3.0 code. Re-read `setup.py`'s `install_requires` at every bump |
| KICS | 2.2.1 (latest) | (IaC breadth, alternative to Checkov) | Apache-2.0 | Its queries | Apache-2.0 | **No — deferred** | Not a licence problem. KICS stopped publishing release binaries after v2.1.20 (March 2026); every later release ships only as a container image, which this runner's one-file-one-sha256 scheme cannot take without pulling and trusting a second image. Checkov covers the same breadth, Trivy's misconfiguration scanner most of the rest, and the hub's SAST lane already accepts KICS SARIF from a customer's own KICS step |
| **PyYAML** | 6.0.3 | YAML for the pipeline auditor and MonitorCloud's own secret rules | MIT | — | — | **Yes** | MIT text shipped |
| Base image `python:3.12-slim-trixie` | digest `5e2bdb1b…4fa5b` | Python runtime | PSF-2.0 and Debian's packages (GPL, LGPL, BSD, MIT …) | — | — | **Yes** | Debian's per-package copyright files stay in `/usr/share/doc` |
| MonitorCloud: `cnapp_scan_runner.py`, `cnapp_pipeline_audit.py`, `cnapp_modelscan.py`, the rules | this repository | Orchestrator, pipeline auditor, model-file scanner (P5.3: stdlib only, no model framework or format library), rules | GPL-3.0 | — | — | **Yes** | `LICENSE` at `/usr/share/doc/overwatch-scan/LICENSE` |

## The decision

1. **Opengrep is in, with MonitorCloud-authored rules only.** Neither the Semgrep registry
   rules nor the `opengrep-rules` fork may be shipped, fetched at scan time, or referenced.
   The runner gives Opengrep local rule files and nothing else. A customer may add their
   own rules with `--opengrep-rules`; those are theirs, under their licence, and never
   leave their CI.
2. **Gitleaks, Trivy, Syft and Checkov are in**, each with the licence text in the image.
3. **KICS is out for now**, for packaging rather than licensing. Revisit if its project
   publishes checksummed release artefacts again.
4. **The Trivy vulnerability database is not distributed.** The customer's runner fetches
   it from its upstream or the customer's mirror, or uses one already in its cache
   (`--offline`).
5. **Version policy.** A release is pinned only once it is at least 14 days old, so that a
   compromised release has had time to be caught; every artefact is pinned by version and
   sha256 in `deploy/scan-runner/engines.lock` and verified twice (on download, and again
   inside the build before anything is unpacked).

## Written offer for LGPL-2.1 code

The `overwatch-scan` image contains the Opengrep 1.33.0 release binary
(`opengrep_manylinux_x86`), unmodified, which is licensed under the GNU Lesser General Public
License v2.1. Its complete corresponding source is tag `v1.33.0` of the `opengrep/opengrep`
repository. For three years from the date you received the image, MonitorCloud will provide a
copy of that source on request, on a medium customarily used for software interchange, for
no more than the cost of performing the distribution.

## Re-reviewing

At every engine bump: read the `LICENSE` at the new tag, read the licence of every rule
source the engine is configured to use, update this table, and update `engines.lock`. A new
engine, or a new rule source, gets a row here before it gets a line in `engines.lock`.
