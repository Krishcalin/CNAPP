# MonitorCloud IaC Gate

A **shift-left PR gate** for infrastructure-as-code. It runs MonitorCloud's offline IaC SAST
(`aws_offline_scanner.py`) on your Terraform / CloudFormation. It **fails the build** when
findings exceed a severity threshold, or when a policy-as-code rule fires. It posts **inline
SARIF annotations** on the lines in the PR diff that have the problem.

**Formats.**

- Terraform for AWS (`aws_*`), Azure (`azurerm_*`), GCP (`google_*`) and Kubernetes
  (`kubernetes_*`).
- CloudFormation.
- ARM templates.
- Kubernetes manifests, including the **rendered** output of Helm and Kustomize.
- Dockerfiles.

An Azure, GCP or Kubernetes finding carries the **same check id** that the live MonitorCloud
scan reports for that resource after it is deployed (`AZ-STG-01`, `GCP-SQL-02`, `K8S-POD-01`).
The live check's own function decides it. A check that the file cannot decide (a variable, a
reference into another module) is reported as **not established** and never gates.

Some IaC is recognised and **not** evaluated: Bicep source (compile it to ARM), an unrendered
Helm chart (`helm template`), a Kustomize overlay (`kustomize build`), an Ansible playbook, and
a file that does not parse. This is a **coverage gap**. The run exits `2` (unverified), never
`0`. To leave a path out on purpose, use `exclude:`.

**Follows the charter by design:** it is pure local static analysis. It uses no cloud API, **no
MonitorCloud hub, no token, zero telemetry**. This is the *opposite* of
[`overwatch-image-scan`](../overwatch-image-scan), which sends an SBOM to the hub. The gate
sends nothing out. Findings reach the PR only through GitHub's own code-scanning upload.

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
| `exclude` | `""` | Comma-separated globs (relative to `path`) to leave out on purpose. They are listed in the gate record. |
| `fail-on` | `HIGH` | Fail the build when any finding is at this severity **or above**. |
| `policy` | `""` | Optional path to a policy-as-code JSON file (a policy or a list). The build also fails when any policy **fires**. Findings-level clauses only, because there is no cloud graph offline. |
| `sarif-file` | `overwatch-iac.sarif` | Where the SARIF report is written. |
| `upload-sarif` | `true` | Upload SARIF to GitHub code-scanning for inline PR annotations. |

## Exit codes (also usable as a bare CLI)

`python3 aws_offline_scanner.py <path> --fail-on HIGH --sarif out.sarif [--policy p.json]`

| Code | Meaning |
|---|---|
| `0` | Clean. No finding at or above the threshold, and no policy fired. |
| `1` | Gate failure. A finding reached or passed `--fail-on`, or a policy fired. |
| `2` | Not verified: a usage / environment error (bad path, unreadable policy), or the scan ran without a completed evaluation (a coverage gap, nothing parsed, an audit-mode policy that did not evaluate). Never a pass. |

The IaC findings carry a **real `file:line`**. So the SARIF annotations appear in the PR on the
exact Terraform / CFN line that has the problem. They are not a file-level note.
