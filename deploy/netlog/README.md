# Forwarding firewall and proxy logs to MonitorCloud

Your FortiGate, PAN-OS firewall or Squid proxy already detects threats. MonitorCloud can
rank those detections against its attack-path graph. An IPS hit, a botnet or
command-and-control verdict, a malware block, or a denied internet probe of a sensitive port
becomes a **detection**. If the detection maps to a workload that is on an internet-to-admin
or internet-to-data path, it is an **incident**. A GuardDuty or Security Command Center
finding is handled in exactly the same way.

**What this is not.** It is not a SIEM:
- Allowed traffic becomes nothing.
- No log line is ever stored. The hub reduces each line in memory to a few named fields
  (addresses, a port, the vendor's signature id and name, a category, an action). Then it
  discards the line.
- URLs, file names, user names, user agents and e-mail subjects are never read.

**The direction is outbound from you.** A forwarder you run posts batches over HTTPS to
the hub. The hub opens no connection to your network, and nothing new is added to its
egress (see `NETWORK.md`).

## What the hub accepts

```http
POST /api/scopes/<scope>/netlog
Authorization: Bearer <an ingest-tier token>
Content-Type: application/json

{
  "format": "fortigate",            // fortigate | panos | squid
  "feed":   "edge-fw-1",            // your label for this forwarder, [A-Za-z0-9._-]{1,64}
  "window": {"start": 1793000000, "end": 1793000300, "complete": true},
  "lines":  ["<189>date=2026-10-26 time=07:33:20 devid=\"FG100F...\" type=\"utm\" ...", ...]
}
```

### `<scope>`

`<scope>` is the cloud scope whose network the device protects:
- an AWS account id (`123456789012`), which must be onboarded, active and in your
  workspace;
- an Azure subscription (`azure.sub.<id>`);
- a Google Cloud project or organization (`gcp.project.<number>`, `gcp.org.<id>`).

A Kubernetes cluster scope is refused.

Detections map onto the graph through the addresses **that scope's last scan** recorded:
- for AWS, every ENI's private, public and IPv6 addresses → its instance or Fargate task;
- for Azure, each NIC's private address and its public IP → its VM, else the NIC;
- for Google Cloud, each instance's internal and external addresses.

Three cases come out unmapped and are kept as unmapped detections:
- an address that scan does not hold;
- an address two workloads share (a private range two VPCs reuse);
- any address, until the scope has been scanned once since this release.

An unmapped detection is never placed on a guessed node, never dropped, and never an
incident.

### `window`

`window` is the span the batch covers, in epoch seconds:
- at most one day;
- not in the future by the hub's clock;
- beginning no more than 30 days ago.

**`complete: true`** is your forwarder's statement that every security-relevant line in
that window is in `lines`. Set it only when that is true. Over UDP syslog it usually is
not. The hub also marks the window partial, whatever you declare, when any of these happens:
- a line could not be read;
- a line's own time fell outside the window;
- the batch exceeded the 2,000-detection cap.

### Limits

- **At most 20,000 lines per batch**, and 8,192 characters per line. Split anything
  larger. If the hub cannot read a line, only that line is lost, and it is counted.
- **An ingest-tier token.** It can post detections and documents, and cannot onboard,
  scan or change configuration.

### What becomes a detection

| Source | Becomes a detection | Becomes nothing |
|---|---|---|
| FortiGate `type=utm` | `ips` signature, botnet and malicious-URL hits (not informational ones); `anomaly`; `virus` infections; `webfilter` FortiGuard ratings of *Malicious Websites* or *Phishing* | every other category block (policy, not a threat), app control, DLP, e-mail filter, DNS filter (not read yet) |
| FortiGate `type=traffic` | `action=deny` from an internet address to a sensitive port (SSH, RDP, SMB, databases, …) | allowed traffic, internal denies, denies to other ports |
| PAN-OS THREAT | `vulnerability`, `spyware`, `virus` / `wildfire-virus` / `ml-virus`, `scan`, `flood` (not informational); `url` with category `malware`, `phishing` or `command-and-control`; `wildfire` with verdict malware or phishing | `file`, `data`, `packet`, other URL categories, benign / grayware verdicts |
| PAN-OS TRAFFIC | a deny or drop from an internet address to a sensitive port | allowed sessions |
| Squid `access.log` | a request whose host or address is on the hub's threat-intel indicator feed | everything else: Squid records no verdict of its own |

`GET /api/scopes/<scope>/netlog` answers three questions:
- how far each feed reaches: the latest contiguous run of complete windows, and any gap
  after it;
- how many lines were read, unread and turned into detections;
- whether the scope's latest scan carries the address index.

**An empty incident list with no feed is not evidence of anything.** This view exists to
show that.

## A recipe: rsyslog plus a small uploader

The recipe has two parts:
- rsyslog receives syslog, keeps the security-relevant lines, and writes them into
  ten-minute files;
- a cron job posts each finished file as one batch.

It needs only `rsyslog` (8.x, with the `$year-utc` family of time properties), `jq` and
`curl` (7.55 or later, for `-H @file`). GNU `date` and `split` are assumed.

**Tested only in pieces.** This was built against the vendors' documented formats,
not a running device. Check the firewall-side settings against your own release.

### 1. Point the devices at the forwarder, over TCP

Use TCP (or TLS), not UDP, so the transport does not drop lines without any warning.

**FortiGate (FortiOS 7.x CLI):**

```
config log syslogd setting
    set status enable
    set server "<forwarder address>"
    set mode reliable
    set port 5514
    set format default
end
config log syslogd filter
    set severity information
    set forward-traffic enable
    set anomaly enable
end
```

**PAN-OS:**
1. Under **Device › Server Profiles › Syslog**, add the forwarder: transport TCP or SSL,
   port 5515, format BSD.
2. Under **Objects › Log Forwarding**, create a profile that forwards:
   - **Threat** logs (all);
   - **Traffic** logs with the filter `(action neq allow)`.
3. Attach the profile to your security rules.

**Squid:** no change. rsyslog reads `access.log` itself (below).

### 2. rsyslog: one listener per format, filtered, bucketed in UTC

`/etc/rsyslog.d/40-overwatch-netlog.conf`:

```
module(load="imtcp")
module(load="imfile")

# the line exactly as the device sent it; the hub strips the syslog header itself
template(name="ow_raw" type="string" string="%rawmsg%\n")
# ten-minute UTC buckets: <dir>/<format>/YYYYMMDDTHHm.log, m = the tens digit of the minute
template(name="ow_fgt" type="list") {
  constant(value="/var/spool/overwatch-netlog/fortigate/")
  property(name="$year-utc") property(name="$month-utc") property(name="$day-utc")
  constant(value="T") property(name="$hour-utc") property(name="$minute-utc" position.from="1" position.to="1")
  constant(value=".log") }
template(name="ow_pan" type="list") {
  constant(value="/var/spool/overwatch-netlog/panos/")
  property(name="$year-utc") property(name="$month-utc") property(name="$day-utc")
  constant(value="T") property(name="$hour-utc") property(name="$minute-utc" position.from="1" position.to="1")
  constant(value=".log") }
template(name="ow_squid" type="list") {
  constant(value="/var/spool/overwatch-netlog/squid/")
  property(name="$year-utc") property(name="$month-utc") property(name="$day-utc")
  constant(value="T") property(name="$hour-utc") property(name="$minute-utc" position.from="1" position.to="1")
  constant(value=".log") }

ruleset(name="fortigate") {
  if ($rawmsg contains 'type="utm"') or
     ($rawmsg contains 'type="traffic"' and $rawmsg contains 'action="deny"') then {
    action(type="omfile" dynaFile="ow_fgt" template="ow_raw" dirCreateMode="0700" fileCreateMode="0600")
  }
  stop
}
ruleset(name="panos") {
  if ($rawmsg contains ',THREAT,') or
     ($rawmsg contains ',TRAFFIC,' and ($rawmsg contains ',deny,' or $rawmsg contains ',drop,')) then {
    action(type="omfile" dynaFile="ow_pan" template="ow_raw" dirCreateMode="0700" fileCreateMode="0600")
  }
  stop
}
ruleset(name="squid") {
  action(type="omfile" dynaFile="ow_squid" template="ow_raw" dirCreateMode="0700" fileCreateMode="0600")
  stop
}

input(type="imtcp" port="5514" ruleset="fortigate")
input(type="imtcp" port="5515" ruleset="panos")
input(type="imfile" File="/var/log/squid/access.log" Tag="squid" ruleset="squid")
```

**Buckets are ten minutes of reception time, in UTC.** The file name keeps the tens digit
of the minute. The uploader reads the window back from the name. A line written at the
end of one bucket and received in the next is still inside the five minutes of clock
difference that the hub allows.

**The filters only reduce volume.** They are not trusted. The hub classifies every line
again, and counts what it skips by reason.

### 3. The uploader: the token from a file, one batch per finished bucket

Keep the token in a file only root can read:
- path: `/etc/overwatch/ingest.header`;
- mode: 0400;
- one line: `Authorization: Bearer <token>`.

`curl -H @file` reads the header from that file, so the token is never on a command line,
in the environment or in a log.

`/usr/local/sbin/overwatch-netlog-push` (run every minute from cron or a systemd timer):

```sh
#!/bin/sh
# Post every finished ten-minute bucket to the hub; keep it on any failure but a 400.
set -eu
HUB="https://overwatch.example.internal"      # your hub, HTTPS only
SCOPE="123456789012"                          # the scope the devices protect
FEED="$(hostname -s)"
SPOOL=/var/spool/overwatch-netlog
HEADER=/etc/overwatch/ingest.header
COMPLETE=true                                 # false if any device sends over UDP
now=$(date -u +%s)
for fmt in fortigate panos squid; do
  for f in "$SPOOL/$fmt"/*.log; do
    [ -e "$f" ] || continue
    b=$(basename "$f" .log)                   # YYYYMMDDTHHm  (m = tens of minutes)
    start=$(date -u -d "$(echo "$b" | sed -E 's/^(....)(..)(..)T(..)(.)$/\1-\2-\3 \4:\50:00/')" +%s)
    end=$((start + 599))
    [ "$now" -gt $((end + 60)) ] || continue  # the bucket may still be written
    lines=$(wc -l < "$f")
    complete=$COMPLETE
    [ "$lines" -le 20000 ] || complete=false  # split below; a chunk is not the window
    split -l 20000 -d "$f" "$f.part."
    for p in "$f".part.*; do
      body=$(jq -R -s --arg fmt "$fmt" --arg feed "$FEED" --argjson s "$start" \
               --argjson e "$end" --argjson c "$complete" \
               '{format:$fmt, feed:$feed, window:{start:$s, end:$e, complete:$c},
                 lines:(split("\n") | map(select(length > 0)))}' "$p")
      code=$(printf '%s' "$body" | curl -sS --proto '=https' --max-redirs 0 \
               -o "$p.response" -w '%{http_code}' -H @"$HEADER" \
               -H 'Content-Type: application/json' --data-binary @- \
               "$HUB/api/scopes/$SCOPE/netlog") || code=000
      case "$code" in
        200) rm -f "$p" "$p.response" ;;
        400) mkdir -p "$SPOOL/rejected"; mv "$p" "$p.response" "$SPOOL/rejected/" ;;
        *)   rm -f "$f".part.*; exit 1 ;;     # keep the bucket; the next run retries
      esac
    done
    rm -f "$f"
  done
done
```

**Read the 200 response.** It says how many lines were:
- read, and unread (by reason);
- skipped as not security-relevant (by reason);
- outside the window;
- turned into detections, and how many of those mapped and became incidents.

`window.complete: false` with `why_partial` means the hub could not confirm the whole
window, whatever was declared.

**Retries are safe.** A detection's id is the device, the signature, the workload address
and the UTC day. Posting the same lines twice updates one row. It never adds a second row,
and never lowers a severity already recorded.
