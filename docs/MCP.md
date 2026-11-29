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
| **Identifiers are redacted by default** | the analysis leaves the server; the ARNs do not |
| **Every tool call is written to an audit log** | we can't audit what your client did, but we can tell you exactly what left the server |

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

Without the acknowledgement the server prints its reasoning to stderr and exits `2`.

### Client configuration

```json
{
  "mcpServers": {
    "overwatch": {
      "command": "python",
      "args": ["/path/to/cnapp_mcp.py", "--report", "/path/to/reports/scan.json"],
      "env": { "MONITORCLOUD_MCP_ACK_CLIENT_EGRESS": "1" }
    }
  }
}
```

### Options

| Variable | Default | Meaning |
|---|---|---|
| `MONITORCLOUD_MCP_ACK_CLIENT_EGRESS` | *(unset)* | `1` to start at all. |
| `MONITORCLOUD_MCP_SERVE_IDENTIFIERS` | *(unset)* | `1` to serve real ARNs, account IDs and IPs. |
| `MONITORCLOUD_MCP_REPORT` | *(unset)* | Report path, if you do not want to pass `--report`. |
| `MONITORCLOUD_MCP_AUDIT` | `evidence/mcp_audit.jsonl` | Where the per-call audit log is written. |
nThe pre-rename names (`OVERWATCH_MCP_...`) are still read. When both are set, the
`MONITORCLOUD_` name wins, so an old `1` cannot reopen a gate closed under the new name.

---

## Redaction

By default, ARNs, 12-digit account IDs and IPv4 addresses are replaced with stable
pseudonyms. So are the other clouds' identifiers, each redacted whole: Azure resource IDs
(`/subscriptions/…`) and Entra/Azure GUIDs, GCP full resource names
(`//….googleapis.com/…`) and service-account emails, Oracle OCIDs, and Alibaba `acs:` ARNs
and 16-digit account UIDs:

```
Bucket arn:aws:s3:::prod-customer-pii in account 123456789012 is public (203.0.113.7)
                              ↓
Bucket arn:aws:s3:::s3-7f3a2b in account acct-4e91c0 is public (ip-8b21df)
```

The finding is kept. The identity is not. Pseudonyms are **stable within one server
process**, so you can say "that same bucket again" across several answers. They are
**different across processes**, so two transcripts cannot be joined on them. This matters
because those transcripts are stored somewhere we do not control.

To map a pseudonym back to a real resource, read your own report. That lookup happens on
your machine, in your terminal, and nowhere else.

`overwatch_check_reference` is never redacted. It returns MonitorCloud's own risk and
remediation text. That text contains no customer data, and redaction would damage its
example ARNs.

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
| `overwatch_scan_summary` | Posture score and grade, counts by severity, scan time. |
| `overwatch_coverage` | **What the scan could not read**: refused checks and the exact IAM action missing for each. |
| `overwatch_findings` | Findings, filterable by severity, status, section or check ID. |
| `overwatch_attack_paths` | Correlated attack paths and choke points. |
| `overwatch_check_reference` | Risk, impact and remediation for one check ID. No customer data. |

`overwatch_coverage` is given a prominent place on purpose. The server's `initialize`
instructions tell the model to call it before it describes anything as clean, because **an
unevaluated control is not a passing control**. Without this, a language model that is
asked "am I secure?" about a partial scan answers from what it was given.

### Prompts

`triage_worst_first`, `explain_a_check`, `audit_readiness`. Each one is written to check
coverage before it draws a conclusion.

---

## What is and isn't guaranteed

**Tested** (`tests/test_mcp.py`, and Section G of `tests/test_zero_telemetry.py`):

- the server cannot start without the acknowledgement
- it imports no network primitive, and never imports the scanner or boto3
- redaction is the default construction, and covers dict keys as well as values
- nothing but MCP messages reaches stdout
- every tool call is audited, and the audit stores a digest, not a second copy of your
  findings

**Not guaranteed, and not testable by us:** that your client kept the data inside your
boundary. That is the step the gate makes you acknowledge. It is also the reason the
local-model setup is documented above.
