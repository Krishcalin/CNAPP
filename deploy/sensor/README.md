# MonitorCloud owned eBPF runtime sensor (opt-in SKU)

MonitorCloud is **agentless by default**. This is the separate, opt-in agent SKU for teams
that want kernel-level runtime detail (process exec, syscall, network telemetry) that an
agentless scan cannot see. It does **not** change the default product. Unless a workspace
admin enables the entitlement, nothing here runs and no enrollment is accepted.

## Charter: why this is still zero-telemetry

The sensor pushes **inbound** to **your own** MonitorCloud hub over HTTPS. The hub only
*receives*. It makes no outbound call to MonitorCloud or anyone else. So the zero-telemetry
invariant holds: your runtime telemetry never leaves your boundary, exactly as with the
agentless scanner. The sensor is MonitorCloud's own eBPF program. It is different from the
third-party-EDR ingest lane (`/edr/ingest`), which correlates a sensor you already run.

## Turning it on (opt-in, off by default)

A workspace admin enables the SKU, once, per workspace:

```
PUT /api/workspaces/<workspace>/entitlements/owned-sensor   {"enabled": true}
```

Until then every `enroll` / `telemetry` call returns **403**. The gate refuses by default.

## Enrollment + telemetry contract

The sensor authenticates as a workspace member at the machine `ingest` tier (the same tier
the CI image-scan Action uses). It then:

1. **Enrolls** once per host:
   `POST /api/accounts/<account>/sensor/enroll`
   `{sensor_id?, hostname, instance_id|resource_arn|pod_name+pod_namespace, platform, version, token}`
   The hub hashes `token` to a fingerprint and **never stores the token itself**. Identity
   (instance / host / pod) links the sensor's detections to the same graph workload node.

2. **Pushes** on an interval (heartbeat + detections):
   `POST /api/accounts/<account>/sensor/telemetry`
   `{sensors: [{sensor_id, hostname, instance_id, status}], detections: [<runtime event>]}`
   A heartbeat within the freshness window (24h) keeps the sensor "healthy". A sensor that
   stops reporting is removed from the live fleet when its last heartbeat is too old.
   Detections go into the shared CDR incident pipeline (reachability-ranked, ATT&CK-mapped,
   with a containment runbook) exactly like GuardDuty, CrowdStrike or Falco. Their source is
   `owned-sensor`.

Runtime event shape (MonitorCloud's own):

```json
{"id": "...", "type": "process_exec|net_connect|file_write|detection",
 "title": "...", "severity": "CRITICAL|HIGH|MEDIUM|...",
 "instance_id": "i-...", "technique": "T1059", "tactic": "execution",
 "process": {"name": "sh", "pid": 42, "cmdline": "..."},
 "connection": {"raddr": "1.2.3.4", "rport": 4444}, "path": "/tmp/x"}
```

Only `Medium`+ detections go into the pipeline. This limit stops a flood of low-severity
events, and it matches the EDR lane.

## Deploying the sensor binary

The kernel eBPF program is delivered as a separate signed image/artifact. This directory
holds only the deploy wrappers and the enrollment contract above:

- `daemonset.yaml`: EKS DaemonSet (privileged + hostPID for eBPF). It reads the hub URL and
  an ingest-scoped token from a Secret, enrolls, then pushes on an interval.
- `systemd/overwatch-sensor.service`: the EC2 / standalone-host unit.

Both are templates. Set `OW_HUB_URL`, the ingest token Secret, and `OW_ACCOUNT`. Air-gapped
installs add the sensor image to `scripts/build_offline_bundle.sh`'s tarball.
