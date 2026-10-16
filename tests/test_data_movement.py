"""DSPM data-MOVEMENT lineage: the pure config parsers (engine/aws_dataflow), the read-time
movement view, and the scanner's _check_data_movement section.

Pins the depth: configured data movement (S3 replication / Firehose / RDS export / DynamoDB
streams) becomes DATA_FLOWS_TO edges, and a SENSITIVE source moving data cross-account or to
a public destination is a DATAFLOW-01 finding. Offline (fake clients / crafted graphs)."""
import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_dataflow as DF
from engine.aws_graph import SecurityGraph

ACCT = "111111111111"
FOREIGN = "999999999999"


# ── pure parsers ────────────────────────────────────────────────────────────────
def test_s3_replication_cross_account_flow():
    rc = {"Rules": [{"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::dest", "Account": FOREIGN}}]}
    flows = DF.s3_replication_flows("arn:aws:s3:::crown", rc)
    assert len(flows) == 1
    f = flows[0]
    assert f["src"] == "arn:aws:s3:::crown" and f["dst"] == "arn:aws:s3:::dest"
    assert f["via"] == "s3-replication" and f["dst_account"] == FOREIGN
    assert DF.is_cross_account(f, ACCT) is True


def test_s3_replication_disabled_rule_skipped():
    rc = {"Rules": [{"Status": "Disabled", "Destination": {"Bucket": "arn:aws:s3:::dest"}}]}
    assert DF.s3_replication_flows("arn:aws:s3:::crown", rc) == []


def test_firehose_kinesis_to_s3_flow():
    desc = {"Source": {"KinesisStreamSourceDescription": {"KinesisStreamARN": f"arn:aws:kinesis:us-east-1:{ACCT}:stream/s"}},
            "Destinations": [{"ExtendedS3DestinationDescription": {"BucketARN": "arn:aws:s3:::lake"}}]}
    flows = DF.firehose_flows(desc)
    assert flows[0]["src_kind"] == "KinesisStream" and flows[0]["dst"] == "arn:aws:s3:::lake"
    assert flows[0]["via"] == "firehose"


def test_firehose_direct_put_has_no_source_store():
    assert DF.firehose_flows({"Destinations": [{"S3DestinationDescription": {"BucketARN": "arn:aws:s3:::x"}}]}) == []


def test_rds_export_flow():
    tasks = [{"Status": "COMPLETE", "SourceArn": f"arn:aws:rds:us-east-1:{ACCT}:snapshot:prod", "S3Bucket": "exports"}]
    f = DF.rds_export_flows(tasks)[0]
    assert f["dst"] == "arn:aws:s3:::exports" and f["via"] == "rds-export" and f["src_kind"] == "RDSInstance"


def test_rds_export_failed_skipped():
    assert DF.rds_export_flows([{"Status": "FAILED", "SourceArn": "a", "S3Bucket": "b"}]) == []


def test_dynamodb_stream_to_lambda_flow():
    esms = [{"EventSourceArn": f"arn:aws:dynamodb:us-east-1:{ACCT}:table/orders/stream/2026",
             "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCT}:function:proc"}]
    f = DF.dynamodb_stream_flows(esms)[0]
    assert f["src"] == f"arn:aws:dynamodb:us-east-1:{ACCT}:table/orders"
    assert f["dst_kind"] == "LambdaFunction" and f["via"] == "dynamodb-stream"


def test_dynamodb_non_stream_esm_ignored():
    esms = [{"EventSourceArn": f"arn:aws:sqs:us-east-1:{ACCT}:queue", "FunctionArn": "arn:...:function:p"}]
    assert DF.dynamodb_stream_flows(esms) == []


def test_is_cross_account_same_account_false():
    f = {"src": f"arn:aws:rds:us-east-1:{ACCT}:snapshot:p", "dst": "arn:aws:s3:::b", "dst_account": None}
    assert DF.is_cross_account(f, ACCT) is False


# ── read-time movement view ───────────────────────────────────────────────────────
def test_movement_flows_marks_sensitive_and_cross_account():
    g = SecurityGraph()
    crown = "arn:aws:s3:::crown"
    g.add_node(crown, "S3Bucket", crown_jewel=True, name="crown")
    g.add_node("arn:aws:s3:::dest", "S3Bucket", external=True)
    g.add_edge(crown, "arn:aws:s3:::dest", "DATA_FLOWS_TO", via="s3-replication",
               cross_account=True, dst_account=FOREIGN)
    out = DF.movement_flows(g)
    assert out["totals"]["flows"] == 1 and out["totals"]["sensitive_cross_account"] == 1
    assert out["flows"][0]["sensitive"] and out["flows"][0]["cross_account"]
    assert out["totals"]["by_via"] == {"s3-replication": 1}


# ── scanner section (fake clients) ─────────────────────────────────────────────────
def _pager(key, items):
    p = MagicMock()
    p.paginate.return_value = [{key: items}]
    return p


def _scanner():
    from test_live_scanner import make_scanner
    s = make_scanner(sections=["DATA_MOVEMENT"])
    s.account = ACCT
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    s.graph = g
    return s, g


def _wire_empty(s):
    fh = MagicMock(); fh.list_delivery_streams.return_value = {"DeliveryStreamNames": []}
    rds = MagicMock(); rds.get_paginator.return_value = _pager("ExportTasks", [])
    lmb = MagicMock(); lmb.get_paginator.return_value = _pager("EventSourceMappings", [])
    s._clients["firehose:us-east-1"] = fh
    s._clients["rds:us-east-1"] = rds
    s._clients["lambda:us-east-1"] = lmb


def _status(s, cid):
    return {r.status for r in s.results if r.check_id == cid}


def test_section_sensitive_cross_account_replication_is_a_finding():
    s, g = _scanner()
    g.add_node("arn:aws:s3:::crown", "S3Bucket", crown_jewel=True, name="crown")
    s3 = MagicMock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "crown"}]}
    s3.get_bucket_replication.return_value = {"ReplicationConfiguration": {
        "Rules": [{"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::dest", "Account": FOREIGN}}]}}
    s._clients["s3:us-east-1"] = s3
    _wire_empty(s)
    s._check_data_movement()
    assert any(e["kind"] == "DATA_FLOWS_TO" for e in g.out_edges("arn:aws:s3:::crown"))
    edge = next(e for e in g.out_edges("arn:aws:s3:::crown") if e["kind"] == "DATA_FLOWS_TO")
    assert edge["props"]["cross_account"] is True
    assert "FAIL" in _status(s, "DATAFLOW-01")


def test_section_non_sensitive_same_account_is_info_not_fail():
    s, g = _scanner()
    # bucket is NOT crown and the replication is same-account -> INFO, no FAIL
    s3 = MagicMock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "plain"}]}
    s3.get_bucket_replication.return_value = {"ReplicationConfiguration": {
        "Rules": [{"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::dest2"}}]}}
    s._clients["s3:us-east-1"] = s3
    _wire_empty(s)
    s._check_data_movement()
    assert "FAIL" not in _status(s, "DATAFLOW-01")
    assert "INFO" in _status(s, "DATAFLOW-01")


# ── service wiring ──────────────────────────────────────────────────────────────────
def test_service_data_movement():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "x",
                          secret_reader=lambda r: "x", clock=lambda: 1)
    g = SecurityGraph()
    g.add_node("arn:aws:s3:::crown", "S3Bucket", crown_jewel=True, name="crown")
    g.add_node("arn:aws:s3:::dest", "S3Bucket", external=True)
    g.add_edge("arn:aws:s3:::crown", "arn:aws:s3:::dest", "DATA_FLOWS_TO", via="s3-replication",
               cross_account=True, dst_account=FOREIGN)
    reg.upsert_account(ACCT, now_epoch=1); reg.set_onboarding_status(ACCT, "active", 1)
    try:
        reg.bind_account(ACCT, "ws-default", 1)
    except Exception:
        pass
    svc.results.put(ACCT, {"account": ACCT, "graph_full": g.to_dict(), "finding_catalog": []})
    mv = svc.data_movement(ACCT)
    assert mv["totals"]["sensitive_cross_account"] == 1
    assert svc.data_movement("222222222222") is None
    org = svc.org_data_movement()
    assert org["totals"]["cross_account_flows"] == 1 and org["flows"][0]["account"] == ACCT
