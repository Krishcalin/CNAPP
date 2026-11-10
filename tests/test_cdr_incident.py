"""aws_cdr_incident — detection -> ATT&CK classification, incident timeline, and the
advise-only containment runbook. The runbook must never carry anything that mutates
the cloud on its own; these pin that it is text plus optional copy-paste CLI, keyed
correctly by category and resource kind.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_cdr_incident as ci


def test_map_loads_and_validates():
    m = ci.load_map()
    assert m["categories"] and m["techniques"] and m["tactics"]


def test_runtime_signal_mappings_are_validated(tmp_path):
    """L7: a runtime_signal pointing at an undefined category must be rejected like the
    other classifiers. It was omitted from the fail-loud validation, so a bad runtime
    mapping would silently degrade owned-sensor detections to uncategorized."""
    import json
    bad = {"tactics": [{"id": "TA0001"}],
           "techniques": {"T1": {"tactics": ["TA0001"]}},
           "categories": {"c1": {"techniques": ["T1"]}},
           "runtime_signal": {"sig": "NO_SUCH_CATEGORY"}}
    p = tmp_path / "bad_map.json"
    p.write_text(json.dumps(bad), encoding="utf-8")
    try:
        ci.load_map(path=str(p))
        assert False, "load_map should have rejected the bad runtime_signal mapping"
    except ci.CdrMapError:
        pass


# ── classification ───────────────────────────────────────────────────────────
def test_classify_guardduty_threatpurpose():
    assert ci.classify_detection(type_="CryptoCurrency:EC2/BitcoinTool.B!DNS", source="guardduty") == "cryptomining"
    assert ci.classify_detection(type_="Exfiltration:S3/ObjectRead.Unusual", source="guardduty") == "exfiltration"
    assert ci.classify_detection(type_="UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration", source="guardduty") == "credential-access"


def test_classify_cloudtrail_signal_precedence():
    # tamper outranks root-usage when both signals are present
    cat = ci.classify_detection(type_="cloudtrail:root-usage,security-tooling-tamper", source="cloudtrail")
    assert cat == "defense-evasion"
    assert ci.classify_detection(source="cloudtrail", signals=["credential-creation"]) == "persistence"


def test_classify_title_keyword_and_source_default():
    assert ci.classify_detection(source="ocsf", title="Ransomware note dropped on host") == "impact"
    assert ci.classify_detection(source="falco") == "execution"       # source default
    assert ci.classify_detection(source="clamav") == "malware"


def test_classify_unknown_is_never_dropped():
    assert ci.classify_detection(type_="", source="mystery") == "uncategorized"


def test_attack_for_returns_techniques():
    rows = ci.attack_for("cryptomining")
    ids = [r["technique_id"] for r in rows]
    assert "T1496" in ids
    assert all(r["tactic_id"] and r["technique_name"] for r in rows)
    assert ci.attack_for("uncategorized") == []


# ── timeline ─────────────────────────────────────────────────────────────────
def test_timeline_parses_path_and_orders_activity():
    inc = {"title": "x", "source": "guardduty", "first_seen": "2026-01-02T00:00:00Z",
           "node_id": "arn:aws:ec2:us-east-1:111111111111:instance/i-abc",
           "driving_path": "internet -> eni-1 -> arn:aws:ec2:us-east-1:111111111111:instance/i-abc -> role/app -> bucket",
           "reachable_from_internet": True, "reaches_crown": True}
    events = [
        {"eventID": "b", "eventTime": "2026-01-02T03:00:00Z", "eventName": "StopLogging"},
        {"eventID": "a", "eventTime": "2026-01-02T01:00:00Z", "eventName": "RunInstances"},
    ]
    tl = ci.build_incident_timeline(inc, trail_events=events,
                                    catalog=[{"check_id": "EC2-11", "affected": ["i-abc"]}])
    assert [p["label"] for p in tl["path"]] == ["internet", "eni-1", "i-abc", "app", "bucket"]
    assert tl["detection"]["node_label"] == "i-abc"
    assert [r["event_name"] for r in tl["activity"]] == ["RunInstances", "StopLogging"]  # time-sorted
    assert tl["findings"] == ["EC2-11"]
    assert tl["from_internet"] and tl["reaches_crown"]


def test_timeline_is_complete_without_cloudtrail():
    inc = {"title": "x", "source": "guardduty", "node_id": "arn:aws:s3:::data",
           "driving_path": "internet -> arn:aws:s3:::data"}
    tl = ci.build_incident_timeline(inc)
    assert tl["activity"] == []
    assert tl["path"] and tl["detection"]["title"] == "x"


# ── containment runbook ──────────────────────────────────────────────────────
def test_runbook_has_three_phases_in_order():
    rb = ci.containment_runbook({"source": "guardduty", "type": "CryptoCurrency:EC2/X",
                                 "node_id": "arn:aws:ec2:us-east-1:1:instance/i-xyz", "node_kind": "EC2Instance"})
    assert [p["phase"] for p in rb["phases"]] == ["Contain", "Eradicate", "Recover"]


def test_runbook_is_kind_aware_and_interpolates_the_resource():
    rb = ci.containment_runbook({"source": "guardduty", "type": "UnauthorizedAccess:IAMUser/X",
                                 "node_id": "arn:aws:iam::1:role/app", "node_kind": "IAMRole"})
    contain = rb["phases"][0]["steps"]
    assert any("Freeze" in s["action"] for s in contain)
    assert any("app" in (s["cli"] or "") for s in contain)         # tail interpolated into CLI

    s3 = ci.containment_runbook({"source": "guardduty", "type": "Discovery:S3/X",
                                 "node_id": "arn:aws:s3:::crown", "node_kind": "S3Bucket"})
    assert any("Block public access" in s["action"] for s in s3["phases"][0]["steps"])


def test_runbook_adds_category_specific_eradication():
    rb = ci.containment_runbook({"source": "guardduty", "type": "CryptoCurrency:EC2/X",
                                 "node_id": "arn:aws:ec2:us-east-1:1:instance/i-xyz", "node_kind": "EC2Instance"})
    eradicate = rb["phases"][1]["steps"]
    assert any("persistence" in s["detail"].lower() for s in eradicate)   # the cryptomining extra


def test_runbook_is_advice_only():
    rb = ci.containment_runbook({"source": "guardduty", "type": "Impact:EC2/X",
                                 "node_id": "arn:aws:ec2:us-east-1:1:instance/i-xyz", "node_kind": "EC2Instance"})
    assert "executes nothing" in rb["note"].lower() or "read-only" in rb["note"].lower()


# ── full enrichment ──────────────────────────────────────────────────────────
def test_enrich_incident_shape():
    inc = {"id": "d1", "source": "guardduty", "type": "Exfiltration:S3/ObjectRead.Unusual",
           "title": "Unusual S3 read", "node_id": "arn:aws:s3:::crown", "node_kind": "S3Bucket",
           "priority_band": "CRITICAL", "driving_path": "internet -> arn:aws:s3:::crown",
           "first_seen": "2026-01-01T00:00:00Z"}
    e = ci.enrich_incident(inc)
    assert e["category"] == "exfiltration"
    assert e["category_label"]
    assert any(a["technique_id"] == "T1537" for a in e["attack"])
    assert e["timeline"]["detection"]["title"] == "Unusual S3 read"
    assert [p["phase"] for p in e["containment"]["phases"]] == ["Contain", "Eradicate", "Recover"]


def test_attach_attack_labels_list_rows_cheaply():
    rows = ci.attach_attack([{"id": "a", "source": "falco", "type": "", "title": "miner running"},
                             {"id": "b", "source": "guardduty", "type": "Persistence:IAMUser/X", "title": ""}])
    assert rows[0]["category"] == "cryptomining"      # title keyword beats source default
    assert rows[1]["category"] == "persistence"
    assert "timeline" not in rows[0] and "attack" in rows[0]
