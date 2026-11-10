"""UEBA-lite: baseline normal behaviour, flag the deviation, and normalize into the CDR
detection spine. The discipline that matters: an under-profiled principal is NOT flagged
for ordinary activity (no baseline = no false anomaly), only for a sensitive action from a
public IP; and a deviation is deduped per (principal, type, value) so one burst is one row.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ueba as ueba

ROLE = "arn:aws:iam::111111111111:role/app"


def _ct(name, *, region="us-east-1", svc="ec2.amazonaws.com", ip="203.0.113.5",
        hour=14, err=None, principal=ROLE):
    return {"userIdentity": {"type": "AssumedRole", "arn": principal},
            "eventName": name, "eventSource": svc, "awsRegion": region,
            "sourceIPAddress": ip, "eventTime": f"2026-01-10T{hour:02d}:30:00Z",
            "errorCode": err}


def _baseline():
    return [_ct(f"Describe{i}") for i in range(6)]   # 6 normal events → trusted baseline


# ── baseline + detection ─────────────────────────────────────────────────────
def test_baseline_profiles_the_principal():
    b = ueba.build_principal_baseline(_baseline())
    assert ROLE in b
    assert b[ROLE]["regions"] == {"us-east-1"}
    assert "203.0.113.5" in b[ROLE]["source_ips"]
    assert b[ROLE]["count"] == 6


def test_new_region_and_service_and_ip():
    base = ueba.build_principal_baseline(_baseline())
    recent = [
        _ct("RunInstances", region="eu-west-1"),
        _ct("CreateUser", svc="iam.amazonaws.com"),
        _ct("GetObject", svc="s3.amazonaws.com", ip="198.51.100.9"),
    ]
    a = ueba.detect_cloudtrail_anomalies(recent, base)
    types = {x.anomaly_type for x in a}
    assert "new-region" in types and "new-service" in types and "new-source-ip" in types


def test_analyze_without_split_epoch_still_detects_deviations():
    """M6: on the default API path (no split_epoch) analyze() once compared the window
    against ITSELF, so deviations could never fire — a silent all-clear. It must derive a
    split from the window's own event times (baseline = earlier events)."""
    base = [_ct(f"Describe{i}", hour=10) for i in range(6)]      # earlier, normal
    recent = [_ct("RunInstances", region="eu-west-1", hour=16),  # later, deviant
              _ct("CreateUser", svc="iam.amazonaws.com", hour=16),
              _ct("GetObject", svc="s3.amazonaws.com", ip="198.51.100.9", hour=16)]
    types = {a.anomaly_type for a in ueba.analyze(base + recent, [], split_epoch=None)}
    assert {"new-region", "new-service", "new-source-ip"} <= types


def test_off_hours():
    base = ueba.build_principal_baseline(_baseline())
    a = ueba.detect_cloudtrail_anomalies([_ct("DescribeX", hour=3)], base)
    assert any(x.anomaly_type == "off-hours" for x in a)


def test_access_denied_spike():
    base = ueba.build_principal_baseline(_baseline())
    recent = [_ct(f"Sensitive{i}", err="AccessDenied") for i in range(6)]
    a = ueba.detect_cloudtrail_anomalies(recent, base)
    spike = [x for x in a if x.anomaly_type == "access-denied-spike"]
    assert spike and spike[0].band == "High" and spike[0].evidence["denied_count"] == 6


def test_under_profiled_principal_not_flagged_for_ordinary_activity():
    # a principal with no/little baseline doing a benign Describe is NOT an anomaly
    a = ueba.detect_cloudtrail_anomalies([_ct("DescribeInstances", principal="arn:aws:iam::1:role/new")], {})
    assert a == []


def test_under_profiled_principal_flagged_for_sensitive_action_from_public_ip():
    a = ueba.detect_cloudtrail_anomalies(
        [_ct("CreateAccessKey", svc="iam.amazonaws.com", ip="198.51.100.9", principal="arn:aws:iam::1:role/new")], {})
    assert any(x.anomaly_type == "new-principal" for x in a)


def test_private_source_ip_is_never_a_new_ip_anomaly():
    base = ueba.build_principal_baseline(_baseline())
    a = ueba.detect_cloudtrail_anomalies([_ct("DescribeX", ip="10.0.3.4")], base)
    assert not any(x.anomaly_type == "new-source-ip" for x in a)


def test_dedup_one_burst_one_anomaly():
    base = ueba.build_principal_baseline(_baseline())
    recent = [_ct("RunInstances", region="eu-west-1") for _ in range(5)]  # same new region x5
    a = [x for x in ueba.detect_cloudtrail_anomalies(recent, base) if x.anomaly_type == "new-region"]
    assert len(a) == 1


# ── flow-log anomalies ───────────────────────────────────────────────────────
def _flow(iid, dst, port, action="ACCEPT"):
    return {"interface_id": iid, "srcaddr": "10.0.1.5", "dstaddr": dst,
            "dstport": port, "action": action, "start": 1760000000}


def test_flow_new_peer():
    base = ueba.build_flow_baseline([_flow("eni-1", "203.0.113.9", 443)])
    a = ueba.detect_flow_anomalies([_flow("eni-1", "198.51.100.200", 4444)], base)
    assert any(x.anomaly_type == "new-peer" and x.node_key == "eni-1" for x in a)


def test_flow_fanout():
    base = ueba.build_flow_baseline([])
    recent = [_flow("eni-1", f"198.51.100.{i}", 4444) for i in range(1, 25)]
    a = ueba.detect_flow_anomalies(recent, base)
    assert any(x.anomaly_type == "fan-out" for x in a)


# ── normalize into the detection spine ───────────────────────────────────────
def test_normalize_to_detection():
    base = ueba.build_principal_baseline(_baseline())
    a = ueba.detect_cloudtrail_anomalies([_ct("RunInstances", region="eu-west-1")], base)[0]
    d = ueba.normalize(a)
    assert d.source == "ueba" and d.type == "ueba:new-region"
    assert d.node_kind == "IAMPrincipal" and d.resource_arn == ROLE
    assert d.evidence["ueba"] is True


def test_ueba_detection_maps_to_attack():
    from engine import aws_cdr_incident as ci
    assert ci.classify_detection(type_="ueba:new-region", source="ueba") == "discovery"
    assert ci.classify_detection(type_="ueba:new-peer", source="ueba") == "command-and-control"
    assert ci.classify_detection(type_="ueba:new-source-ip", source="ueba") == "initial-access"
    assert ci.attack_for("discovery")       # the category resolves to techniques


def test_analyze_splits_baseline_from_recent():
    older = [_ct("Describe", region="us-east-1") | {"eventTime": "2026-01-01T14:00:00Z"} for _ in range(6)]
    newer = [_ct("RunInstances", region="eu-west-1") | {"eventTime": "2026-02-01T14:00:00Z"}]
    import calendar, time
    split = calendar.timegm(time.strptime("2026-01-15T00:00:00", "%Y-%m-%dT%H:%M:%S"))
    a = ueba.analyze(older + newer, [], split_epoch=split)
    assert any(x.anomaly_type == "new-region" for x in a)
