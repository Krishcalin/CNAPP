#!/usr/bin/env bash
# MonitorCloud Cloud Audit Logs forwarder (Google Cloud) — reference recipe, P7.1.
#
# Runs on the CUSTOMER's side as a Cloud Run job on a Cloud Scheduler cron (every 5 min).
# It drains the Pub/Sub subscription a Log Router sink feeds, posts the messages to the
# MonitorCloud hub in windowed batches, and acknowledges them only after the hub answers 200.
# Traffic is outbound from your project and INBOUND to your own hub; the hub calls nothing.
#
# The ingest token is read from Secret Manager, mounted as an environment variable by the
# job (`--set-secrets=OW_INGEST_TOKEN=overwatch-ingest-token:latest`). It is never written
# in this file, a job definition, or a command line.
#
# Required environment:
#   OW_HUB_URL         https://overwatch.example.internal   (your hub)
#   OW_SCOPE_UID       gcp.org.<number> | gcp.folder.<number> | gcp.project.<number>
#   OW_SUBSCRIPTION    projects/<p>/subscriptions/overwatch-audit
#   OW_INGEST_TOKEN    from Secret Manager (see above)
#   OW_PERIOD          the schedule period in seconds (default 300)
set -euo pipefail
: "${OW_HUB_URL:?}" "${OW_SCOPE_UID:?}" "${OW_SUBSCRIPTION:?}" "${OW_INGEST_TOKEN:?}"
PERIOD="${OW_PERIOD:-300}"
MAX=1000                       # messages per pull; the hub takes up to 50,000 per batch
SLACK=30                       # overlap with the previous run's window (the hub merges it)

now=$(date +%s)
start=$((now - PERIOD - SLACK))
batch=$(mktemp); acks=$(mktemp); trap 'rm -f "$batch" "$acks"' EXIT
echo '[]' > "$batch"; : > "$acks"
drained=true
for _ in $(seq 1 40); do       # at most 40,000 messages per run; the rest wait for the next
  page=$(gcloud pubsub subscriptions pull "$OW_SUBSCRIPTION" --limit="$MAX" --format=json)
  n=$(jq 'length' <<<"$page")
  [ "$n" -eq 0 ] && { drained=true; break; }
  drained=false
  # each element is {ackId, message: {data, messageId, ...}}: the same Pub/Sub envelope
  # Security Command Center findings arrive in (engine/gcp_cdr), posted as it came
  jq -s '.[0] + [.[1][] | {message: .message}]' "$batch" <(echo "$page") > "$batch.tmp"
  mv "$batch.tmp" "$batch"
  jq -r '.[].ackId' <<<"$page" >> "$acks"
done

# complete=true only when the subscription was drained: then every record delivered in
# [start, now] is in this batch. A run that stopped at its page limit says so.
body=$(jq -n --arg src gcp-audit --argjson s "$start" --argjson e "$now" \
          --argjson c "$drained" --slurpfile ev "$batch" \
          '{source: $src, window: {start: $s, end: $e, complete: $c}, events: $ev[0]}')
code=$(curl -sS -o /dev/stderr -w '%{http_code}' -X POST \
         -H "Authorization: Bearer ${OW_INGEST_TOKEN}" -H 'Content-Type: application/json' \
         --data-binary @- "${OW_HUB_URL}/api/scopes/${OW_SCOPE_UID}/cloud-audit" <<<"$body")
if [ "$code" != "200" ]; then
  echo "hub answered $code; nothing acknowledged, Pub/Sub will redeliver" >&2
  exit 1
fi
if [ -s "$acks" ]; then
  # acknowledge in chunks (a command line has a length limit)
  xargs -n 500 sh -c 'gcloud pubsub subscriptions ack "$0" --ack-ids="$(echo "$@" | tr " " ",")"' \
    "$OW_SUBSCRIPTION" < "$acks"
fi
