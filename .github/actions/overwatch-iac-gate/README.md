# MonitorCloud IaC Gate

A **shift-left PR gate** for infrastructure-as-code. It runs MonitorCloud's offline IaC SAST
(`aws_offline_scanner.py`) on your Terraform / CloudFormation, **fails the build** when findings
exceed a severity threshold (or a policy-as-code rule fires), and posts **inline SARIF
annotations** on the offending lines in the PR diff.

**Formats.** Terraform for AWS (`aws_*`), Azure (`azurerm_*`), GCP (`google_*`) and Kubernetes
(`kubernetes_*`); CloudFormation; ARM templates; Kubernetes manifests, including the
**rendered** output of Helm and Kustomize; Dockerfiles. An Azure, GCP or Kubernetes finding
carries the **same check id** the live MonitorCloud scan reports for that resource once it is
deployed (`AZ-STG-01`, `GCP-SQL-02`, `K8S-POD-01`), decided by the live check's own function.
A check the file cannot decide (a variable, a reference into another module) is reported as
**not established** and never gates. IaC that is recognised and **not** evaluated — Bicep source
(compile it to ARM), an unrendered Helm chart (`helm template`), a Kustomize overlay
(`kustomize build`), an Ansible playbook, a file that does not parse — is a **coverage gap**: the
run exits `2` (unverified), never `0`. Exclude a path deliberately with `exclude:`.

**Charter-clean by construction:** pure local static analysis — no cloud API, **no MonitorCloud
hub, no token, zero telemetry**. This is the *opposite* of [`overwatch-image-scan`](../overwatch-image-scan)
(which ingests an SBOM to the hub); the gate egresses nothing. Findings reach the PR only through
GitHub's own code-scanning upload.

## Usage

```yaml
name: iac-gate
on: [pull_request]
permissions:
  contents: read
  security-events: write        # required for the SARIF annotations
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4          # your IaC repo
      - uses: actions/checkout@v4          # the MonitorCloud scanner
        with:
          repository: Krishcalin/AWS-Security-Scanner
          path: .overwatch
      - uses: ./.overwatch/.github/actions/overwatch-iac-gate
        with:
          path: infra/
          fail-on: HIGH                    # CRITICAL | HIGH | MEDIUM | LOW  (default HIGH)
          policy: infra/policies.json      # optional policy-as-code gate
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | File or directory of IaC to scan. |
| `exclude` | `""` | Comma-separated globs (relative to `path`) to leave out deliberately; listed in the gate record. |
| `fail-on` | `HIGH` | Fail the build when any finding is at this severity **or above**. |
| `policy` | `""` | Optional path to a policy-as-code JSON file (a policy or a list). The build also fails when any policy **fires**. Findings-level clauses only — there is no cloud graph offline. |
| `sarif-file` | `overwatch-iac.sarif` | Where the SARIF report is written. |
| `upload-sarif` | `true` | Upload SARIF to GitHub code-scanning for inline PR annotations. |

## Exit codes (also usable as a bare CLI)

`python3 aws_offline_scanner.py <path> --fail-on HIGH --sarif out.sarif [--policy p.json]`

| Code | Meaning |
|---|---|
| `0` | Clean — no finding at/above the threshold and no policy fired. |
| `1` | Gate failure — a finding breached `--fail-on`, or a policy fired. |
| `2` | Not verified: a usage / environment error (bad path, unreadable policy), or the scan proceeded without a completed evaluation (a coverage gap, nothing parsed, an audit-mode policy that did not evaluate). Never a pass. |

Because the IaC findings carry a **real `file:line`**, the SARIF annotations land on the exact
offending Terraform / CFN line in the PR — not a file-level note.
