#!/usr/bin/env python3
"""MonitorCloud Azure audit-log forwarder — reference recipe (AccuKnox parity P7.1).

CUSTOMER-SIDE code. It runs in your subscription as an Azure Container Apps job on a
5-minute cron, drains one Event Hubs consumer group that Diagnostic Settings feed (the
subscription Activity Log, Key Vault ``AuditEvent``, and the tenant's Entra
``SignInLogs`` / ``NonInteractiveUserSignInLogs`` / ``AuditLogs``), posts the records to
your MonitorCloud hub in windowed batches, and advances the Event Hubs checkpoint only after
the hub answers 200. Traffic is outbound from your subscription and INBOUND to your own
hub; the hub calls nothing.

The ingest-tier token comes from Key Vault through a Container Apps secret reference
(``OW_INGEST_TOKEN=secretref:overwatch-ingest-token``; see setup.sh). It is never written in
code, an image, or a command line.

Each Event Hubs message body is ``{"records": [...]}`` and is posted as it arrived: the hub
opens it. Records are routed by their resource-log ``category``: the Entra categories to
the ``entra`` source, everything else to ``azure-activity``. Both go to the connection's
ROOT scope (the tenant), which takes every subscription its scan drew.

THE WINDOW. A run vouches for the delivery span [now - period - slack, now]: every record
Event Hubs delivered to this consumer group in it is in the batch WHEN the run drained
every partition (``complete: true``). A run that hit its record limit, or a partition that
did not go quiet before the deadline, posts ``complete: false``. A run that did not happen
leaves a gap the hub reports. Reference recipe: not run against a live Event Hubs
namespace by MonitorCloud's tests.

Requires: azure-eventhub, azure-eventhub-checkpointstoreblob, azure-identity.
"""
import json
import os
import sys
import threading
import time
import urllib.request

from azure.eventhub import EventHubConsumerClient
from azure.eventhub.extensions.checkpointstoreblob import BlobCheckpointStore
from azure.identity import ManagedIdentityCredential

HUB = os.environ["OW_HUB_URL"].rstrip("/")
SCOPE = os.environ["OW_SCOPE_UID"]                 # azure.tenant.<tenant id>
TOKEN = os.environ["OW_INGEST_TOKEN"]              # secretref, never a literal
PERIOD = int(os.environ.get("OW_PERIOD", "300"))
SLACK = 30
MAX_RECORDS = 40_000                               # the hub takes up to 50,000 per batch
DEADLINE = 120                                     # seconds a run may spend draining
ENTRA = {"signinlogs", "noninteractiveusersigninlogs", "serviceprincipalsigninlogs",
         "managedidentitysigninlogs", "auditlogs"}


def _source(record) -> str:
    return "entra" if str(record.get("category", "")).lower() in ENTRA else "azure-activity"


def post(source, events, start, end, complete):
    body = json.dumps({"source": source, "events": events,
                       "window": {"start": start, "end": end, "complete": complete}}).encode()
    req = urllib.request.Request(f"{HUB}/api/scopes/{SCOPE}/cloud-audit", data=body,
                                 method="POST", headers={"Authorization": f"Bearer {TOKEN}",
                                                         "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        if resp.status != 200:
            raise RuntimeError(f"hub answered {resp.status}")


def main() -> int:
    cred = ManagedIdentityCredential(client_id=os.environ.get("AZURE_CLIENT_ID"))
    store = BlobCheckpointStore(os.environ["OW_CHECKPOINT_ACCOUNT_URL"],
                                os.environ["OW_CHECKPOINT_CONTAINER"], credential=cred)
    client = EventHubConsumerClient(
        fully_qualified_namespace=os.environ["OW_EVENTHUB_NAMESPACE"],
        eventhub_name=os.environ["OW_EVENTHUB_NAME"],
        consumer_group=os.environ.get("OW_CONSUMER_GROUP", "overwatch"),
        credential=cred, checkpoint_store=store)
    partitions = set(client.get_partition_ids())
    quiet, last, batches = set(), {}, {"azure-activity": [], "entra": []}
    count = [0]
    lock = threading.Lock()

    def on_batch(ctx, events):
        with lock:
            if not events:
                quiet.add(ctx.partition_id)          # max_wait_time passed with nothing
                return
            quiet.discard(ctx.partition_id)
            for ev in events:
                body = ev.body_as_json()
                for rec in body.get("records", [body]) if isinstance(body, dict) else []:
                    batches[_source(rec)].append(rec)
                    count[0] += 1
            last[ctx.partition_id] = (ctx, events[-1])

    end = int(time.time())
    worker = threading.Thread(target=client.receive_batch, daemon=True,
                              kwargs={"on_event_batch": on_batch, "max_batch_size": 500,
                                      "max_wait_time": 10})
    worker.start()
    t0 = time.time()
    while time.time() - t0 < DEADLINE:
        with lock:
            if quiet >= partitions or count[0] >= MAX_RECORDS:
                break
        time.sleep(1)
    client.close()
    worker.join(timeout=30)
    complete = quiet >= partitions and count[0] < MAX_RECORDS
    start = end - PERIOD - SLACK
    try:
        for source, records in batches.items():
            post(source, records, start, end, complete)    # an empty batch is a heartbeat
    except Exception as e:                                  # nothing checkpointed: redelivered
        print(f"forwarding failed: {e}", file=sys.stderr)
        return 1
    for ctx, event in last.values():
        ctx.update_checkpoint(event)
    return 0


if __name__ == "__main__":
    sys.exit(main())
