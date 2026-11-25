# MonitorCloud IDE plugin — spec + reference stub

A **shift-left VS Code extension**. It runs MonitorCloud's offline IaC scanner on the file you
are editing and shows findings **inline as diagnostics**. It serves, inside the editor, exactly
the user who has "no AWS credentials, only code to review". It is pure local static analysis:
no hub, no token, no network.

> **Status: reference stub, not a published extension.** `vscode/` is a minimal implementation
> that runs. It settles the design and the finding→diagnostic contract below. A finished extension
> published on the marketplace (CloudFormation line anchoring, on-type scanning, its own vsce
> release process) is a separate deliverable and is **deferred**. See *Deferred* below.

## Design (Design A — shift-left, local)

The extension is a small TypeScript client over the offline scanner, which is already approved.
It never opens a socket. Its only I/O is starting the scanner. It follows the same rule as
`.github/actions/`: it is a separate non-Python part that stays outside MonitorCloud's Python
network surface.

```
save a .tf file
   └─ spawn: python3 aws_offline_scanner.py <file> --json <tmp>
        └─ read the JSON report
             └─ map each finding → a vscode.Diagnostic on its file:line
```

## Finding → Diagnostic contract

The offline scanner's JSON finding (`aws_offline_scanner.py` `save_json`):

```jsonc
{ "id", "name", "severity", "file", "line", "code", "description", "recommendation", "cwe", "cve" }
```

maps to a `vscode.Diagnostic`:

| Finding field | Diagnostic |
|---|---|
| `severity` CRITICAL/HIGH | `DiagnosticSeverity.Error` |
| `severity` MEDIUM | `DiagnosticSeverity.Warning` |
| `severity` LOW/INFO | `DiagnosticSeverity.Information` |
| `line` (1-indexed) | `Range(line-1, 0 … eol)` |
| `id` | `Diagnostic.code` (e.g. `AWS-S3-TF-001`) |
| `name` + `description` | `Diagnostic.message` |
| `recommendation` | `relatedInformation` / hover |
| — | `Diagnostic.source = "MonitorCloud IaC"` |

**Terraform-first.** Terraform findings carry a real 1-indexed line, so their inline diagnostics
are exact. **CloudFormation** structural findings have `line: null` and anchor to a resource,
not a source line. The stub shows those at line 1 (file-level). Full CFN line anchoring is
deferred.

## Running the reference stub

```bash
cd ide/vscode
npm install
npm run compile      # tsc -> out/extension.js
# then press F5 in VS Code to launch an Extension Development Host, open a .tf file, and save.
```

Set `overwatch.scannerPath` (default `aws_offline_scanner.py` on PATH / the repo root) and
`overwatch.python` (default `python3`) in settings.

## Deferred (named, not built here)

- A **published marketplace extension** (vsce packaging, icon, tests, CI release process).
- **CloudFormation line anchoring** (structural findings → source lines).
- **On-type / incremental** scanning (the stub scans on save only).
- A **hub-viewer** mode (querying `GET /accounts/{id}/findings`). It is deferred because it
  repeats the web console with less value, and it is the only design that uses the network.
