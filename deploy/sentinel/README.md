# MonitorCloud → Microsoft Sentinel

The Sentinel connector sends each finding (and each drift digest) to the Azure Monitor
**Logs Ingestion API**. That API writes it to a custom table in the Log Analytics workspace
that Sentinel runs on. MonitorCloud contacts nothing here until you create and enable a
`sentinel` connector.

## 1. Deploy the table, endpoint and rule

`overwatch-dcr.json` is an ARM template that creates:

| Resource | Purpose |
|---|---|
| `OverWatchFindings_CL` | the custom table the records are written to |
| a data collection endpoint | the HTTPS host MonitorCloud posts to |
| a data collection rule | declares the `Custom-OverWatchFindings` stream and routes it to the table |
| a role assignment | **Monitoring Metrics Publisher** for MonitorCloud's app registration, on this rule only |

```bash
az deployment group create -g <resource-group> \
  --template-file deploy/sentinel/overwatch-dcr.json \
  --parameters workspaceName=<sentinel-workspace> principalObjectId=<sp-object-id>
```

The outputs are the three values the connector needs: `dce_endpoint`,
`dcr_immutable_id` and `stream_name`.

**Do not edit the stream's columns.** They must equal
`hub/cnapp_connectors.SENTINEL_STREAM_COLUMNS`. `tests/test_connectors_siem.py` checks that
the two are equal. Azure drops a column the stream does not declare **without returning an
error**. So a rule edited by hand produces records with missing fields, without any warning.

## 2. Create the connector

| Field | Value |
|---|---|
| `environment` | `public` (default), `usgov` or `china`. It selects the Entra authority and the ingestion scope (D16) |
| `tenant_id` | the Entra tenant (GUID) |
| `client_id` | the app registration's application id (GUID) |
| `dce_endpoint` | the template's `dce_endpoint` output |
| `dcr_immutable_id` | the template's `dcr_immutable_id` output (`dcr-` + 32 hex) |
| `stream_name` | `Custom-OverWatchFindings` |
| secret | the app registration's **client secret** (stored only as a `secretsmanager://` / `ssm://` reference) |

MonitorCloud exchanges the client secret for an access token (client-credentials grant),
caches the token until a minute before it expires, and posts the records. The secret and
the token are removed from every error MonitorCloud records.

## What lands in the table

There is one row per delivery. `EventType` is `overwatch.finding`,
`overwatch.finding.resolved` or `overwatch.drift_digest`. `EventId` is stable per finding and
destination, so a query can join a finding's trigger and resolve rows.
