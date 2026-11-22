"""Why a resource is a crown jewel, and what it holds: on the node, from what was read.

A path "to crown-jewel data" was only as good as the mark on the last node, and the mark
did not say where it came from: Macie's score, the owner's tag, or the scanner's own rule
for a secret all wrote ``crown_jewel=True`` and nothing else. The scan now records the
basis, and for a Macie bucket reads the classification findings that name its contents.

The tests pin the ways that could claim more than was read:

  * a policy finding, or one the customer archived, counted as evidence of contents
  * a bucket with no finding given data types
  * a denied findings read leaving the node silent about it
  * a filter sent to ListFindings whose field names are not in the service model
  * a call that is not a read, or a grant missing from either role template
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_deepplane, aws_graph  # noqa: E402
from engine import aws_live_scanner as als  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _finding(bucket, cats=(), types=(), *, category="CLASSIFICATION", archived=False, custom=0):
    return {"category": category, "archived": archived,
            "resourcesAffected": {"s3Bucket": {"name": bucket}},
            "classificationDetails": {"result": {
                "sensitiveData": [{"category": c, "totalCount": 3,
                                   "detections": [{"type": t, "count": 1} for t in types]} for c in cats],
                "customDataIdentifiers": {"totalCount": custom}}}}


# ── the pure fold ───────────────────────────────────────────────────────────

def test_the_categories_a_buckets_findings_report_in_macies_order():
    got = aws_deepplane.macie_data_types([
        _finding("pay", ["CREDENTIALS"], ["AWS_CREDENTIALS"]),
        _finding("pay", ["FINANCIAL_INFORMATION"], ["CREDIT_CARD_NUMBER"]),
        _finding("hr", ["PERSONAL_INFORMATION"], ["NAME", "ADDRESS"]),
    ])
    assert got["pay"] == {"categories": ["FINANCIAL_INFORMATION", "CREDENTIALS"],
                          "types": ["AWS_CREDENTIALS", "CREDIT_CARD_NUMBER"],
                          "types_total": 2, "findings": 2}
    assert got["hr"]["categories"] == ["PERSONAL_INFORMATION"]


def test_a_policy_finding_and_an_archived_one_say_nothing_about_contents():
    got = aws_deepplane.macie_data_types([
        _finding("a", ["CREDENTIALS"], category="POLICY"),
        _finding("b", ["CREDENTIALS"], archived=True),
        {"category": "CLASSIFICATION", "archived": False},          # names no bucket
    ])
    assert got == {}


def test_a_custom_identifier_is_reported_as_one():
    got = aws_deepplane.macie_data_types([_finding("c", custom=4)])
    assert got["c"]["categories"] == ["CUSTOM_IDENTIFIER"]


def test_the_detection_types_are_capped_and_the_total_is_kept():
    many = [f"TYPE_{i:02d}" for i in range(30)]
    got = aws_deepplane.macie_data_types([_finding("d", ["PERSONAL_INFORMATION"], many)])["d"]
    assert len(got["types"]) == aws_deepplane.MACIE_TYPES_KEPT and got["types_total"] == 30


def test_the_category_names_are_the_service_models_own():
    botocore = pytest.importorskip("botocore.session")
    m = botocore.get_session().get_service_model("macie2")
    f = m.operation_model("GetFindings").output_shape.members["findings"].member
    sd = f.members["classificationDetails"].members["result"].members["sensitiveData"].member
    assert tuple(sd.members["category"].enum) == aws_deepplane.MACIE_DATA_CATEGORIES
    assert "CLASSIFICATION" in f.members["category"].enum
    # every field the fold reads is a member of the modelled finding
    assert {"archived", "category", "resourcesAffected", "classificationDetails"} <= set(f.members)
    assert "name" in f.members["resourcesAffected"].members["s3Bucket"].members
    assert m.operation_model("GetFindings").input_shape.required_members == ["findingIds"]


# ── the scanner ─────────────────────────────────────────────────────────────

class _Mac:
    def __init__(self, buckets, findings=None, deny=False, pages=None):
        self.buckets, self.findings, self.deny = buckets, findings or [], deny
        self.pages = pages
        self.calls = []

    def get_macie_session(self):
        return {"status": "ENABLED"}

    def get_paginator(self, name):
        mac = self

        class P:
            def paginate(self, **kw):
                mac.calls.append((name, kw))
                if name == "describe_buckets":
                    return [{"buckets": mac.buckets}]
                if mac.deny:
                    raise RuntimeError("AccessDeniedException")
                if mac.pages is not None:
                    return mac.pages
                return [{"findingIds": [str(i) for i in range(len(mac.findings))]}] if mac.findings else []
        return P()

    def get_findings(self, findingIds):
        self.calls.append(("get_findings", {"n": len(findingIds)}))
        return {"findings": [self.findings[int(i)] for i in findingIds if int(i) < len(self.findings)]}


def _scan(mac):
    s = als.AWSLiveScanner.__new__(als.AWSLiveScanner)
    s.partition, s.region = "aws", "us-east-1"
    s._client = lambda name, **kw: mac
    s.results = []
    s._add = lambda status, cid, section, res, msg: s.results.append((status, cid, res, msg))
    g = aws_graph.SecurityGraph()
    crown = s._collect_macie(g)
    return s, g, crown


SCORED = {"bucketName": "pay", "sensitivityScore": 90, "classifiableObjectCount": 10}
DEFAULT = {"bucketName": "hr", "sensitivityScore": 50, "classifiableObjectCount": 10}


def _props(g, bucket):
    return (g.node(f"arn:aws:s3:::{bucket}") or {}).get("props", {})


def test_a_scored_bucket_carries_its_basis_and_what_its_findings_report():
    mac = _Mac([SCORED], [_finding("pay", ["FINANCIAL_INFORMATION"], ["CREDIT_CARD_NUMBER"])])
    s, g, crown = _scan(mac)
    p = _props(g, "pay")
    assert crown == {"arn:aws:s3:::pay"}
    assert p["crown_basis"] == "macie" and p["macie_findings"] == "read"
    assert p["data_categories"] == ["FINANCIAL_INFORMATION"] and p["classification_findings"] == 1
    assert any("Macie reports financial information" in m for _s, c, _r, m in s.results if c == "DATA-01")


def test_a_finding_qualifies_a_bucket_whose_score_is_still_the_default():
    _s, g, crown = _scan(_Mac([DEFAULT], [_finding("hr", ["PERSONAL_INFORMATION"])]))
    assert crown == {"arn:aws:s3:::hr"} and _props(g, "hr")["data_categories"] == ["PERSONAL_INFORMATION"]
    # and without one it is not a crown jewel: the default score is "not yet analysed"
    assert _scan(_Mac([DEFAULT]))[2] == set()


def test_a_scored_bucket_with_no_finding_is_given_no_data_types():
    _s, g, _c = _scan(_Mac([SCORED]))
    p = _props(g, "pay")
    assert p["crown_basis"] == "macie" and p["macie_findings"] == "read"
    assert "data_categories" not in p and "data_types" not in p


def test_a_denied_findings_read_is_said_on_the_node_and_as_not_evaluated():
    s, g, crown = _scan(_Mac([SCORED], deny=True))
    assert crown == {"arn:aws:s3:::pay"}                       # the score still stands
    assert _props(g, "pay")["macie_findings"] == "not_read"
    info = [m for st, c, _r, m in s.results if st == "INFO" and c == "DATA-01"]
    assert info and "NOT EVALUATED" in info[0] and "macie2:ListFindings" in info[0]


def test_a_read_cut_at_the_cap_is_partial_and_says_lower_bound():
    cap = als.AWSLiveScanner._MACIE_FINDING_CAP
    findings = [_finding("pay", ["CREDENTIALS"])] * cap
    pages = [{"findingIds": [str(i) for i in range(cap)], "nextToken": "more"}]
    s, g, _c = _scan(_Mac([SCORED], findings, pages=pages))
    assert _props(g, "pay")["macie_findings"] == "partial"
    assert any("lower bound" in m for _s, _c2, _r, m in s.results)


def test_no_filter_is_sent_and_every_call_is_a_read():
    mac = _Mac([SCORED], [_finding("pay", ["CREDENTIALS"])])
    _scan(mac)
    assert ("list_findings", {}) in mac.calls, "a findingCriteria was sent"
    assert {c[0] for c in mac.calls} == {"describe_buckets", "list_findings", "get_findings"}


def test_get_findings_is_called_fifty_ids_at_a_time():
    mac = _Mac([SCORED], [_finding("pay", ["CREDENTIALS"])] * 120)
    _scan(mac)
    assert [c[1]["n"] for c in mac.calls if c[0] == "get_findings"] == [50, 50, 20]


# ── the other bases, and the grants ─────────────────────────────────────────

def test_every_crown_jewel_the_scanner_marks_records_its_basis():
    import re
    src = open(os.path.join(ROOT, "engine", "aws_live_scanner.py"), encoding="utf-8").read().split("\n")
    for i, line in enumerate(src):
        if "crown_jewel=True" not in line or line.lstrip().startswith(("#", '"', "crown_jewel=True so")):
            continue
        if "g.add_node" not in " ".join(src[max(0, i - 3):i + 1]):
            continue
        stmt = " ".join(src[i - 1:i + 8])
        if "KubeAdminCapability" in stmt:
            continue                     # a synthetic capability, which the proof says outright
        assert re.search(r"crown_basis=", stmt), f"line {i + 1} marks a crown jewel with no basis"


def test_both_role_templates_grant_the_two_new_reads():
    for rel in ("deploy/cnapp-scanner-role.yaml", "deploy/terraform/scanner-role/main.tf"):
        text = open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8").read()
        for action in ("macie2:ListFindings", "macie2:GetFindings"):
            assert action in text, f"{rel} lacks {action}"
