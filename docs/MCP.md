# MonitorCloud MCP server

This is a local, read-only MCP server that reads a **finished** MonitorCloud scan report.
An analyst can ask questions in natural language and does not have to read a JSON report.
Examples: *"what should I fix first?"*, *"is this account ready for a SOC 2
walkthrough?"*

It cannot scan, cannot change anything, and never connects to AWS.

---

## Read this before you enable it

**The server is inside the MonitorCloud boundary. Your MCP client is not.**

MonitorCloud is sold with a zero-telemetry guarantee. CI enforces it with
`tests/test_zero_telemetry.py`: every network egress in the product is either an AWS API
call or an outbound connection you explicitly configured. That guarantee is about **our**
code. It stays true while this server runs. The server itself opens no sockets and imports
no network primitive.

The guarantee does not cover what happens next, and it cannot. Your MCP client can be
Claude Code, Cursor, Claude Desktop, or anything else. It takes what this server returns
and sends it to the model it is configured with. If that model is hosted, your findings
leave your environment. We cannot see that step, cannot log it, and cannot prevent it.

So this server enforces the boundary and does not only describe it:

| | |
|---|---|
| **The server refuses to start** without `MONITORCLOUD_MCP_ACK_CLIENT_EGRESS=1` | the egress becomes a decision somebody made, not a default nobody noticed |
| **Identifiers are redacted by default** | the analysis leaves the server; resource names, ARNs, account IDs and IP addresses do not. Free text is redacted on a best-effort basis: see [Redaction](#redaction) for what is not caught |
| **Every tool call is written to an audit log** | we can't audit what your client did, but we can tell you exactly what left the server. The server does not start without its log, and a result whose audit row cannot be written is withheld |

### What this actually changes

To be honest about how large the change is: this is **not a new capability**. A scan
already writes a complete JSON report to disk, with every finding, ARN, account ID and
attack path. You could give that file to any tool today. An MCP server adds convenience,
and it puts MonitorCloud's name on that route.

The change is smaller than it first looks. But it is a real change, because people follow
defaults. One line in a config file is not the same act as pasting a security report into
a chat window on purpose. The gate exists so that enabling the server stays a deliberate
act.

---

## Running it

```bash
# 1. Produce a report
python -m engine.aws_live_scanner --json reports/scan.json

# 2. Acknowledge the client boundary, then run the server
export MONITORCLOUD_MCP_ACK_CLIENT_EGRESS=1
python -m hub.cnapp_mcp --report reports/scan.json
```

Without the acknowledgement the server prints its reasoning to stderr and exits `2`. It
also exits `2` when the audit log cannot be opened for append.

Two kinds of report can be read:

- **The scanner's own report** (`--json`, above). It has no coverage manifest: it counts
  the checks that were not evaluated (`posture_coverage`) and does not list them. The
  server reports such a scan as **not complete**, and says why.
- **The hub's stored projection of a scan.** It carries the coverage manifest: which
  checks, reads and regions were not evaluated, and the reason for each. It has no scan
  time, and the summary says so.

### Client configuration

The server is a module of the MonitorCloud checkout, so it is started with `-m` and the
checkout is put on `PYTHONPATH`. Starting `hub/cnapp_mcp.py` as a file does not work: it
fails on its first import.

```json
{
  "mcpServers": {
    "overwatch": {
      "command": "python",
      "args": ["-m", "hub.cnapp_mcp", "--report", "/path/to/reports/scan.json"],
      "env": {
        "MONITORCLOUD_MCP_ACK_CLIENT_EGRESS": "1",
        "PYTHONPATH": "/path/to/monitorcloud"
      }
    }
  }
}
```

`/path/to/monitorcloud` is the directory that holds `hub/` and `engine/`. Use an absolute
path for the report. `tests/test_mcp.py` starts the server from this exact block.

### Options

| Variable | Default | Meaning |
|---|---|---|
| `MONITORCLOUD_MCP_ACK_CLIENT_EGRESS` | *(unset)* | `1` to start at all. |
| `MONITORCLOUD_MCP_SERVE_IDENTIFIERS` | *(unset)* | `1` to serve real names, ARNs, account IDs and IPs. |
| `MONITORCLOUD_MCP_REPORT` | *(unset)* | Report path, if you do not want to pass `--report`. |
| `MONITORCLOUD_MCP_AUDIT` | `evidence/mcp_audit.jsonl` | Where the per-call audit log is written (also `--audit`). |

The default audit path is relative. It is resolved against the directory your client
starts the server in, which is often not the checkout. The server prints the full path to
stderr when it starts. Set an absolute path if you want the log in a known place.

The pre-rename names (`OVERWATCH_MCP_...`) are still read. When both are set, the
`MONITORCLOUD_` name wins, so an old `1` cannot reopen a gate closed under the new name.

---

## Redaction

Redaction is on by default. It works in two passes.

**1. Names, taken from the report's structure.** Some fields hold a name by construction.
The server reads them when it starts and replaces every one of them:

- the `resource` of every finding is replaced whole;
- every node of every attack path and choke point, and both ends of every edge;
- the label that ends a finding's message after ` | ` (for Azure, Google Cloud and Oracle
  rows this label is the only place the display name appears);
- the names inside those values: the last `/` or `:` segment (`role/app-role`,
  `storageAccounts/leakystore`), an Azure resource group, the ids in a Google Cloud
  resource name.

Each name learned this way is then replaced **wherever it appears as a word in any text
the server returns**, in any letter case, including inside a host name
(`my-bucket.s3.amazonaws.com`).

**2. Patterns.** AWS ARNs (in any letter case), 12-digit account IDs, IPv4 and IPv6
addresses and e-mail addresses are replaced wherever they appear. So are the other clouds'
identifiers, each redacted whole: Azure resource IDs (`/subscriptions/…`) and Entra/Azure
GUIDs, GCP full resource names (`//….googleapis.com/…`) and service-account emails, Oracle
OCIDs, and Alibaba `acs:` ARNs and 16-digit account UIDs.

```
resource: golden-public-data
message:  Bucket golden-public-data in account 123456789012 is public (203.0.113.7)
                              ↓
resource: res-7f3a2b9c01de
message:  Bucket res-7f3a2b9c01de in account acct-4e91c0d2a7b3 is public (ip-8b21df00c4e9)
```

An ARN keeps its service: `arn:aws:s3:::prod-customer-pii` becomes
`arn:aws:s3:::s3-5c0e…`. A path node keeps its shape: `capability:admin:123456789012`
becomes `capability:admin:acct-4e91…`.

The finding is kept. The identity is not. Pseudonyms are **stable within one server
process**, so you can say "that same bucket again" across several answers. They are
**different across processes**, so two transcripts cannot be joined on them. This matters
because those transcripts are stored somewhere we do not control.

To map a pseudonym back to a real resource, read your own report. That lookup happens on
your machine, in your terminal, and nowhere else.

### What redaction does not catch

Redaction of free text is best effort. These stay readable:

- **A name that appears only inside message text.** If a name is never a finding's
  `resource`, a path node or a message label, and is not in one of the pattern forms
  above, the server has no way to know it is a name. A tag value is the usual example.
- **Region names** (`us-east-1`).
- **The scanner's own placeholder words.** A finding about the whole account has
  `account`, `root`, `all-users` or the section name as its `resource`. These are
  MonitorCloud's words, so they are left readable. The cost: a resource of yours whose
  whole name is one of these words is also left readable. The list is
  `SCANNER_PLACEHOLDERS` in `hub/cnapp_mcp.py`, and a test fails if a word on it is not a
  literal in the scanner.
- **A name of one or two characters** inside a longer value.
- Check IDs, section names, severities and statuses. They are not identifiers.

Redaction also has a cost you should expect. A resource whose name is an ordinary word
(`public`, `data`, `default`) makes that word unreadable in every message, because the
server cannot tell the name from the word.

If any of this is not acceptable for your estate, use a local model (below).

`overwatch_check_reference` is not redacted. It returns only MonitorCloud's own reference
fields for a check: section, severity, risk, impact, steps, remediation command and
compliance mapping. The report keeps the affected resources and their evidence beside that
text; this tool never returns them.

### Text from your estate is data, not instructions

Resource names, messages, labels and tags are copied from the scanned estate. Whoever can
name a resource or set a tag there can write that text, and it can be written to read like
an instruction to a model. The server marks it: every tool result starts with a `_notice`
field that says the rest is untrusted data, and the `initialize` instructions and each
tool description say the same. This is a marking. It does not stop a model from being
misled, so review any action a model proposes from these results.

---

## Running against a local model

**This is the only configuration where the server's output stays inside your boundary.**
Use it on sovereign, air-gapped or regulated estates.

Connect an MCP-capable client to a locally-hosted model: Ollama, llama.cpp, LM Studio, or
any OpenAI-compatible endpoint on `localhost`. Then configure the MonitorCloud server as
above. Nothing leaves the host.

Confirm two things before you treat it as air-gapped. People have made both mistakes:

1. **The client matters, not the model.** A client that uses a local model may still send
   telemetry, crash reports or completion logs elsewhere. Check its settings, not only its
   model configuration.
2. **Verify. Do not assume.** Watch the host's egress while you run a few queries. If you
   cannot observe it, do not claim it.

With a local model it is reasonable to set `MONITORCLOUD_MCP_SERVE_IDENTIFIERS=1`, because
the identifiers do not leave the host. The flag exists for this case.

---

## Tools

| Tool | Returns |
|---|---|
| `overwatch_scan_summary` | Posture score and grade, row counts by status, FAIL and WARN counts by severity, whether coverage is complete, and the scan time when the report records it. |
| `overwatch_coverage` | **What the scan could not read**: checks not evaluated and the reason, reads that could not be listed, regions scanned and not scanned, and the exact IAM action missing for each blocked check. |
| `overwatch_findings` | Findings, filterable by severity, status, section or check ID, in any letter case. |
| `overwatch_attack_paths` | Correlated attack paths and choke points. Both lists are cut at `limit`; `count` and `choke_point_count` say how many exist. |
| `overwatch_check_reference` | Risk, impact and remediation for one check ID. No customer data. A report holds reference text only for checks that produced a finding in it. |

`overwatch_coverage` is given a prominent place on purpose. The server's `initialize`
instructions tell the model to call it before it describes anything as clean, because **an
unevaluated control is not a passing control**. Without this, a language model that is
asked "am I secure?" about a partial scan answers from what it was given.

### When zero findings is not a clean answer

- `overwatch_coverage` returns `complete: false` unless the report has a coverage manifest
  that says the scan was complete **and** nothing else in the report contradicts it. A
  report with no manifest is never complete. `coverage_manifest` says which case applies.
- `overwatch_findings` filtered by check ID or section returns a `not_evaluated` field: the
  matching checks that did not run, with the reason. A count of 0 beside an entry there
  means "not checked".
- When the report does not name every check that did not run, the result carries a
  `coverage_note` that says so.
- When a filter value occurs nowhere in the report, the result carries
  `filter_matched_nothing_known: true`. The value may be misspelled.

### Prompts

`triage_worst_first`, `explain_a_check`, `audit_readiness`. Each one is written to check
coverage before it draws a conclusion.

---

## What is and isn't guaranteed

**Tested** (`tests/test_mcp.py`, and Section G of `tests/test_zero_telemetry.py`):

- the server cannot start without the acknowledgement
- it imports no network primitive, and never imports the scanner or boto3
- redaction is the default construction, and covers dict keys as well as values
- no `resource`, path node or message label of the golden reports (AWS in both report
  shapes, Azure, Google Cloud, Kubernetes, Oracle) is served when redaction is on
- a report with no coverage manifest is reported as not complete
- nothing but MCP messages reaches stdout, and a message with no `id` is never answered
- every tool call that returns a result is audited. The audit row stores the size and the
  SHA-256 of the exact text returned, not a second copy of your findings
- the server does not start when the audit log cannot be opened, and a result whose audit
  row cannot be written is withheld
- the client configuration above starts the server

**Not audited:** `initialize`, `tools/list`, `prompts/list` and `prompts/get`. They return
no report data. The one result that leaves without a row is the message that says the
audit log could not be written; it carries nothing from the report.

**Not guaranteed, and not testable by us:** that your client kept the data inside your
boundary. That is the step the gate makes you acknowledge. It is also the reason the
local-model setup is documented above.
