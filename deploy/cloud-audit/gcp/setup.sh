#!/usr/bin/env bash
# One-time setup for the Cloud Audit Logs feed (Google Cloud) — reference recipe, P7.1.
# Run by an organization admin in the customer's environment. Creates:
#   * a Pub/Sub topic and a PULL subscription in a project you choose for the forwarder;
#   * an aggregated organization-level Log Router sink publishing Admin Activity audit
#     logs (and, if you enable them, Data Access logs) to the topic;
#   * the publisher grant for the sink's writer identity;
#   * the ingest token as a Secret Manager secret (read from stdin, never an argument).
# Then deploy forward.sh as a Cloud Run job on a 5-minute Cloud Scheduler trigger.
set -euo pipefail
: "${ORG_ID:?organization number}" "${PROJECT:?forwarder project id}"
TOPIC=overwatch-audit SUB=overwatch-audit SINK=overwatch-audit

gcloud pubsub topics create "$TOPIC" --project="$PROJECT"
# a pull subscription: Pub/Sub push cannot add the batch window the hub needs, and it
# authenticates with a Google-signed token the hub would have to fetch Google's keys to
# verify (new hub egress). The forwarder pulls instead. 600 s covers a 40-page run.
gcloud pubsub subscriptions create "$SUB" --project="$PROJECT" --topic="$TOPIC" \
  --ack-deadline=600 --message-retention-duration=7d

gcloud logging sinks create "$SINK" "pubsub.googleapis.com/projects/$PROJECT/topics/$TOPIC" \
  --organization="$ORG_ID" --include-children \
  --log-filter='logName:"cloudaudit.googleapis.com%2Factivity" OR logName:"cloudaudit.googleapis.com%2Fdata_access" OR logName:"cloudaudit.googleapis.com%2Fpolicy"'
WRITER=$(gcloud logging sinks describe "$SINK" --organization="$ORG_ID" --format='value(writerIdentity)')
gcloud pubsub topics add-iam-policy-binding "$TOPIC" --project="$PROJECT" \
  --member="$WRITER" --role=roles/pubsub.publisher

echo "paste the MonitorCloud ingest-tier token, then Ctrl-D:" >&2
gcloud secrets create overwatch-ingest-token --project="$PROJECT" --data-file=-
