"""The CloudTrail control-plane DETECTION RULE PACK (engine/aws_cdr_rules) and its
ATT&CK wiring.

Pins: each technique rule fires on a representative event and stays precise (an admin
attach fires, a benign one does not), the per-principal burst rules trip at threshold,
every new signal resolves to the right ATT&CK category via the shared map, and the
service routes the ``cloudtrail`` source through the rule pack. Pure/offline."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_cdr_rules as R
from engine import aws_cdr_incident as ci

ACTOR = "arn:aws:iam::123456789012:user/eve"


def _ev(name, **kw):
    ev = {"eventName": name, "eventID": kw.pop("eid", f"e-{name}"),
          "userIdentity": kw.pop("ui", {"type": "IAMUser", "arn": ACTOR}),
          "eventTime": "2026-10-16T00:00:00Z", "awsRegion": "us-east-1"}
    ev.update(kw)
    return ev


def _signals(dets):
    return {d.type for d in dets}


# ── single-event technique rules ─────────────────────────────────────────────────
def test_admin_attach_fires_and_is_precise():
    hit = R.run([_ev("AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})])
    assert "cloudtrail:iam-privesc" in _signals(hit)
    benign = R.run([_ev("AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})])
    assert "cloudtrail:iam-privesc" not in _signals(benign)   # non-admin attach must not fire that rule


def test_persistence_rules():
    assert "cloudtrail:iam-persistence" in _signals(R.run([_ev("CreateAccessKey")]))
    assert "cloudtrail:iam-persistence" in _signals(R.run([_ev("CreateLoginProfile")]))
    assert "cloudtrail:trust-policy-backdoor" in _signals(R.run([_ev("UpdateAssumeRolePolicy")]))


def test_defense_evasion_rules():
    assert "cloudtrail:logging-tamper" in _signals(R.run([_ev("StopLogging")]))
    assert "cloudtrail:logging-tamper" in _signals(R.run([_ev("DeleteFlowLogs")]))
    assert "cloudtrail:guardduty-tamper" in _signals(R.run([_ev("DeleteDetector")]))


def test_credential_access_rules():
    assert "cloudtrail:secrets-access" in _signals(R.run([_ev("GetSecretValue")]))
    assert "cloudtrail:secrets-access" in _signals(R.run([_ev("GetPasswordData")]))


def test_exfiltration_rules():
    share = R.run([_ev("ModifySnapshotAttribute", requestParameters={"createVolumePermission": {"add": [{"group": "all"}]}})])
    assert "cloudtrail:snapshot-exfil" in _signals(share)
    pub = R.run([_ev("PutBucketPolicy", requestParameters={"bucketPolicy": {"Statement": [{"Principal": "*"}]}})])
    assert "cloudtrail:s3-public-exposure" in _signals(pub)
    block_off = R.run([_ev("DeletePublicAccessBlock")])
    assert "cloudtrail:s3-public-exposure" in _signals(block_off)


def test_impact_rules():
    assert "cloudtrail:kms-impact" in _signals(R.run([_ev("ScheduleKeyDeletion")]))
    assert "cloudtrail:resource-destruction" in _signals(R.run([_ev("DeleteDBInstance")]))


def test_initial_access_console_no_mfa():
    noMfa = _ev("ConsoleLogin", additionalEventData={"MFAUsed": "No"},
                responseElements={"ConsoleLogin": "Success"})
    assert "cloudtrail:console-no-mfa" in _signals(R.run([noMfa]))
    withMfa = _ev("ConsoleLogin", additionalEventData={"MFAUsed": "Yes"},
                  responseElements={"ConsoleLogin": "Success"})
    assert "cloudtrail:console-no-mfa" not in _signals(R.run([withMfa]))


def test_root_and_denied_baseline():
    root = R.run([_ev("RunInstances", ui={"type": "Root", "arn": "arn:aws:iam::123456789012:root"})])
    assert "cloudtrail:root-usage" in _signals(root)
    denied = R.run([_ev("GetObject", errorCode="AccessDenied")])
    assert "cloudtrail:unauthorized-denied" in _signals(denied)


def test_detection_binds_to_acting_principal():
    d = R.run([_ev("CreateAccessKey")])[0]
    assert d.node_kind == "IAMPrincipal" and d.resource_arn == ACTOR
    assert d.evidence["rule_id"] == "iam-access-key" and d.evidence["event_name"] == "CreateAccessKey"


# ── windowed aggregate (per-principal burst) rules ───────────────────────────────
def test_secrets_burst_fires_at_threshold():
    evs = [_ev("GetSecretValue", eid=f"s{i}") for i in range(5)]
    sigs = _signals(R.run(evs))
    assert "cloudtrail:secrets-access" in sigs
    agg = [d for d in R.run(evs) if d.evidence.get("rule_id") == "secrets-burst"]
    assert agg and agg[0].evidence["event_count"] == 5


def test_denied_burst_and_discovery_burst():
    denied = [_ev("DescribeInstances", eid=f"d{i}", errorCode="AccessDenied") for i in range(5)]
    assert "cloudtrail:access-denied-burst" in _signals(R.run(denied))
    recon = [_ev(f"Describe{i}", eid=f"r{i}") for i in range(20)]
    assert "cloudtrail:discovery-burst" in _signals(R.run(recon))


def test_bursts_are_per_principal():
    # 3 each from two principals -> neither reaches the 5 threshold
    a = [_ev("GetSecretValue", eid=f"a{i}", ui={"type": "IAMUser", "arn": "arn:aws:iam::1:user/a"}) for i in range(3)]
    b = [_ev("GetSecretValue", eid=f"b{i}", ui={"type": "IAMUser", "arn": "arn:aws:iam::1:user/b"}) for i in range(3)]
    agg = [d for d in R.run(a + b) if d.evidence.get("rule_id") == "secrets-burst"]
    assert agg == []


def test_malformed_events_are_skipped():
    assert R.run([None, 5, {"eventName": "CreateAccessKey", "userIdentity": {"arn": ACTOR, "type": "IAMUser"}}])


# ── every signal the pack emits resolves to an ATT&CK category ───────────────────
def test_every_rule_signal_is_mapped():
    m = ci.load_map()
    signals = {r.signal for r in R.RULES} | {a.signal for a in R.AGGREGATE_RULES}
    for s in signals:
        assert s in m["cloudtrail_signal"], f"signal {s!r} missing from cloudtrail_signal map"
        cat = ci.classify_detection(type_=f"cloudtrail:{s}", source="cloudtrail")
        assert cat in m["categories"] and cat != "uncategorized", f"{s} -> {cat}"


def test_privesc_signal_classifies_to_privilege_escalation():
    assert ci.classify_detection(type_="cloudtrail:iam-privesc", source="cloudtrail") == "privilege-escalation"
    assert ci.classify_detection(type_="cloudtrail:snapshot-exfil", source="cloudtrail") == "exfiltration"


# ── service routes the cloudtrail source through the rule pack ───────────────────
def test_service_cloudtrail_uses_rule_pack():
    # a minimal state service: assert the cloudtrail source is routed through the rule pack
    # (two events -> two precise detections, stored + typed), not the single-event anomaly path.
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from store import aws_state
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "x",
                          secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
                          clock=lambda: 1)
    # account matches the acting principal's ARN (123456789012) so the cross-account guard passes
    out = svc.ingest_detection("123456789012", source="cloudtrail", events=[
        _ev("AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
        _ev("StopLogging", eid="e2")])
    assert out["normalized"] == 2
    stored = svc.list_detections("123456789012")
    assert {d["type"] for d in stored} == {"cloudtrail:iam-privesc", "cloudtrail:logging-tamper"}
