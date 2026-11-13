#!/usr/bin/env python3
"""aws_dataflow.py — DSPM data-MOVEMENT lineage: turn the CONFIGURED data-movement of an
AWS estate into ``DATA_FLOWS_TO`` edges between datastores, so a DSPM screen shows sensitive
data MOVING between stores and accounts, not just who can read it in place.

Four agentless, read-only config sources — the movement an attacker (or a mistake) uses to
get data OUT of its guarded home:

  * **S3 replication** (``get_bucket_replication``): a crown bucket replicating to another
    bucket, often cross-region or CROSS-ACCOUNT (``Destination.Account``).
  * **Kinesis Data Firehose** (``describe_delivery_stream``): a Kinesis stream whose records
    Firehose lands in an S3 bucket / Redshift cluster.
  * **RDS/Aurora S3 export** (``describe_export_tasks``): a snapshot or cluster exported to an
    S3 bucket (the classic "snapshot to a bucket then share the bucket" exfil shape).
  * **DynamoDB Streams -> Lambda** (``list_event_source_mappings``): a table streaming its
    item-level changes into a function.

PURE: describe-response dicts in, flow records out. No I/O, no boto3, no graph mutation — the
scanner section calls these and adds the edges. A flow record is
``{src, src_kind, dst, dst_kind, via, dst_account}``; ``dst_account`` is the destination's
account id when the config states it (else None), and the caller decides cross-account by
comparing it to the source's account.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

_ARN_ACCT = re.compile(r"^arn:[^:]*:[^:]*:[^:]*:(\d{12}):")


def account_of(arn: str) -> Optional[str]:
    m = _ARN_ACCT.match(arn or "")
    return m.group(1) if m else None


def _flow(src, src_kind, dst, dst_kind, via, dst_account=None) -> dict:
    return {"src": src, "src_kind": src_kind, "dst": dst, "dst_kind": dst_kind,
            "via": via, "dst_account": dst_account}


# ── S3 replication ────────────────────────────────────────────────────────────
def s3_replication_flows(src_bucket_arn: str, replication_config: Optional[dict]) -> List[dict]:
    """``ReplicationConfiguration.Rules[].Destination.{Bucket, Account}`` → flows. A disabled
    rule is skipped. ``Destination.Account`` (set for cross-account replication) becomes the
    flow's ``dst_account``; S3 ARNs carry no account, so that field is the only cross-account
    signal S3 replication gives."""
    out: List[dict] = []
    rc = replication_config or {}
    for rule in (rc.get("Rules") or []):
        if not isinstance(rule, dict) or str(rule.get("Status") or "").lower() == "disabled":
            continue
        dest = rule.get("Destination") or {}
        dst_bucket = dest.get("Bucket")                       # already an ARN: arn:aws:s3:::name
        if not dst_bucket:
            continue
        out.append(_flow(src_bucket_arn, "S3Bucket", dst_bucket, "S3Bucket",
                         "s3-replication", dst_account=dest.get("Account")))
    return out


# ── Kinesis Data Firehose ───────────────────────────────────────────────────────
def _firehose_dest(dd: dict) -> Optional[tuple]:
    """(dst_arn, dst_kind) for one Firehose destination description, or None."""
    for key, kind, arn_key in (
        ("ExtendedS3DestinationDescription", "S3Bucket", "BucketARN"),
        ("S3DestinationDescription", "S3Bucket", "BucketARN"),
        ("RedshiftDestinationDescription", "RedshiftCluster", "ClusterJDBCURL"),
        ("AmazonopensearchserviceDestinationDescription", "OpenSearchDomain", "DomainARN"),
        ("ElasticsearchDestinationDescription", "OpenSearchDomain", "DomainARN"),
    ):
        d = dd.get(key)
        if isinstance(d, dict) and d.get(arn_key):
            return d[arn_key], kind
    return None


def firehose_flows(delivery_stream_description: Optional[dict]) -> List[dict]:
    """A Firehose with a KINESIS source → its destination store(s): the stream's data landing
    in a bucket / warehouse. Direct-PUT Firehoses (no upstream store) are skipped — there is no
    source datastore to anchor the lineage to."""
    dd = delivery_stream_description or {}
    src = ((dd.get("Source") or {}).get("KinesisStreamSourceDescription") or {}).get("KinesisStreamARN")
    if not src:
        return []
    out: List[dict] = []
    for dest in (dd.get("Destinations") or []):
        if not isinstance(dest, dict):
            continue
        hit = _firehose_dest(dest)
        if hit:
            dst, kind = hit
            out.append(_flow(src, "KinesisStream", dst, kind, "firehose"))
    return out


# ── RDS / Aurora S3 export ──────────────────────────────────────────────────────
def rds_export_flows(export_tasks: Optional[List[dict]]) -> List[dict]:
    """``describe_export_tasks`` → each COMPLETE/IN-PROGRESS export of a snapshot/cluster to an
    S3 bucket. The classic 'snapshot → bucket → share the bucket' exfil shape."""
    out: List[dict] = []
    for t in export_tasks or []:
        if not isinstance(t, dict):
            continue
        if str(t.get("Status") or "").upper() in ("FAILED", "CANCELED", "CANCELLED"):
            continue
        src = t.get("SourceArn")
        bucket = t.get("S3Bucket")
        if not src or not bucket:
            continue
        src_kind = "RDSCluster" if ":cluster" in src or ":cluster-snapshot:" in src else "RDSInstance"
        # The export lands in the snapshot's own partition: its SourceArn names it.
        seg = str(src).split(":", 2)
        part = seg[1] if len(seg) == 3 and seg[0] == "arn" and seg[1] else "aws"
        out.append(_flow(src, src_kind, f"arn:{part}:s3:::{bucket}", "S3Bucket", "rds-export"))
    return out


# ── DynamoDB Streams → Lambda ─────────────────────────────────────────────────────
def dynamodb_stream_flows(event_source_mappings: Optional[List[dict]]) -> List[dict]:
    """``list_event_source_mappings`` → a DynamoDB table streaming item changes into a Lambda.
    The table ARN is the stream ARN with its ``/stream/<ts>`` suffix stripped."""
    out: List[dict] = []
    for m in event_source_mappings or []:
        if not isinstance(m, dict):
            continue
        esa = m.get("EventSourceArn") or ""
        fn = m.get("FunctionArn")
        if "/stream/" not in esa or ":table/" not in esa or not fn:
            continue
        table = esa.split("/stream/", 1)[0]                   # arn:...:table/<name>
        out.append(_flow(table, "DynamoDBTable", fn, "LambdaFunction", "dynamodb-stream"))
    return out


def _tail(nid: str) -> str:
    return (nid or "").split("/")[-1].split(":")[-1] or nid


def movement_flows(graph) -> dict:
    """Read-time lineage view over the stored graph's ``DATA_FLOWS_TO`` edges: each flow with
    its source/destination labels, how it moves (``via``), whether it crosses an account
    boundary, and whether the SOURCE is a sensitive (crown) store. Sensitive cross-account
    flows rank first. Pure; reuses aws_correlate.crown_nodes."""
    from engine import aws_correlate
    crowns = aws_correlate.crown_nodes(graph)
    flows: List[dict] = []
    for e in graph.edges("DATA_FLOWS_TO"):
        src, dst = e["src"], e["dst"]
        props = e.get("props") or {}
        sprops = (graph.node(src) or {}).get("props") or {}
        sensitive = src in crowns
        flows.append({
            "src": src, "src_label": sprops.get("name") or _tail(src),
            "src_kind": (graph.node(src) or {}).get("kind", "Unknown"),
            "dst": dst, "dst_label": _tail(dst),
            "dst_kind": (graph.node(dst) or {}).get("kind", "Unknown"),
            "via": props.get("via"), "cross_account": bool(props.get("cross_account")),
            "dst_account": props.get("dst_account"), "sensitive": sensitive,
        })
    flows.sort(key=lambda f: (not (f["sensitive"] and f["cross_account"]),
                              not f["sensitive"], not f["cross_account"], f["src"]))
    return {
        "flows": flows,
        "totals": {
            "flows": len(flows),
            "sensitive_flows": sum(1 for f in flows if f["sensitive"]),
            "cross_account_flows": sum(1 for f in flows if f["cross_account"]),
            "sensitive_cross_account": sum(1 for f in flows if f["sensitive"] and f["cross_account"]),
            "by_via": _count_by(flows, "via"),
        },
    }


def _count_by(items: List[dict], key: str) -> dict:
    out: Dict[str, int] = {}
    for it in items:
        k = it.get(key) or "unknown"
        out[k] = out.get(k, 0) + 1
    return out


def is_cross_account(flow: dict, scan_account: Optional[str]) -> bool:
    """A flow crosses an account boundary when the destination's account is known and differs
    from the source's (or the scan's) account. S3 replication states it explicitly; otherwise
    compare the ARN account segments."""
    src_acct = account_of(flow.get("src") or "") or scan_account
    dst_acct = flow.get("dst_account") or account_of(flow.get("dst") or "")
    return bool(dst_acct and src_acct and dst_acct != src_acct)
