# Feeding a cluster's audit log to MonitorCloud

`K8S-KIEM-03` (unused service account) and `K8S-KIEM-05` (binding never used) decide from
the API server's audit log. The Kubernetes API does not serve that log, and the
`overwatch-reader` token cannot read it. Without a feed, both checks prove use from
running pods only. They report everything else as **not established**. They never say an
identity is unused when they have no evidence.

To give them evidence, run a forwarder you control that POSTs batches to the hub. The
forwarder can be a log shipper over the audit log file, an audit webhook backend, or a
CronJob:

```http
POST /api/scopes/k8s.cluster.<cluster-uid>/k8s-audit
Authorization: Bearer <an ingest-tier token>
Content-Type: application/json

{
  "window": {"start": 1793000000, "end": 1793003600, "complete": true},
  "events": [ { "apiVersion": "audit.k8s.io/v1", "kind": "Event", ... }, ... ]
}
```

- **`window`** is the span the batch covers, in epoch seconds.
- **`complete: true`** is your forwarder's statement that every request the API server
  served in that window is in `events`. Set it only when that is true. If one event is
  missing, an account that is in use could be reported as unused. The checks name the
  forwarder as the source of the claim. They treat the log as complete only over the latest
  **contiguous** run of complete windows. A later batch not marked complete makes the
  whole log partial.
- **At most 50,000 events per batch.** Split anything larger.

**What the hub keeps.** The hub keeps only two kinds of fact from the request:
- "service account `<ns>/<name>` was used at *t*";
- "binding `<kind>/<ns>/<name>` was credited with allowing a request at *t*".

The hub also keeps each batch's window. Raw events are never stored, because at the
`RequestResponse` audit level they can carry a Secret's data.

`GET /api/scopes/<uid>/k8s-audit` shows what the hub holds: the window, whether it is
complete, and how many identities it has seen used.

A service account gets a FAIL as unused only on a complete log that covers at least 90 days
of the account's life. Until a feed has run that long, the check stays at WARN.
