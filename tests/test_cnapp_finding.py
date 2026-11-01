"""F7 of docs/MULTICLOUD_ROADMAP.md — the provider-neutral finding (engine/cnapp_finding.py).

v1 is EXACTLY the per-result row the hub always stored (serialize_scanner builds it via
v1_row, and the golden harness pins the bytes); v2 adds provider / scope / location and
appears only where a reader asks for it.
"""
import json
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_finding as F

_RESULT = types.SimpleNamespace(status="FAIL", check_id="S3-01", section="S3",
                                resource="arn:aws:s3:::b", message="public | b",
                                severity="HIGH", compliance={"NIST": "AC-3"},
                                remediation_cmd="aws s3api put-public-access-block ...")
#: The row serialize_scanner built by hand before F7 — the contract, verbatim.
_LEGACY = {"status": "FAIL", "check_id": "S3-01", "section": "S3",
           "resource": "arn:aws:s3:::b", "message": "public | b", "severity": "HIGH",
           "compliance": {"NIST": "AC-3"},
           "remediation_cmd": "aws s3api put-public-access-block ..."}


def test_v1_row_is_the_legacy_row_byte_for_byte():
    assert json.dumps(F.v1_row(_RESULT)) == json.dumps(_LEGACY), "key order is the contract"
    assert tuple(F.v1_row(_RESULT)) == F.V1_KEYS


def test_v1_row_keeps_the_old_defaults_and_never_validates():
    """serialize_scanner calls this for every scan, test doubles and half-failed scans
    included — it must accept what it always accepted."""
    bare = types.SimpleNamespace(status="ODD", check_id="X-1", section="", resource="",
                                 message="", severity="")
    row = F.v1_row(bare)
    assert row["compliance"] == {} and row["remediation_cmd"] == "" and row["status"] == "ODD"


def test_a_finding_serialises_v1_identically_and_v2_with_the_new_fields():
    f = F.from_scan_result(_RESULT, provider="aws", scope_uid="123456789012")
    assert json.dumps(f.v1()) == json.dumps(_LEGACY)
    v2 = f.v2()
    assert list(v2)[:len(F.V1_KEYS)] == list(F.V1_KEYS)
    assert (v2["provider"], v2["scope_uid"], v2["location"]) == ("aws", "123456789012", None)


def test_from_v1_round_trips_a_stored_row():
    f = F.from_v1(_LEGACY, provider="aws", scope_uid="123456789012")
    assert f.v1() == _LEGACY


@pytest.mark.parametrize("kw", [
    {"provider": "nimbus", "scope_uid": "123456789012"},
    {"provider": "aws", "scope_uid": "1"},
    {"provider": "aws", "scope_uid": "gcp.project.42"},
    {"provider": "gcp", "scope_uid": "123456789012"},
])
def test_a_finding_refuses_a_scope_that_is_not_its_providers(kw):
    with pytest.raises(ValueError):
        F.from_scan_result(_RESULT, **kw)


def test_a_finding_refuses_an_unknown_status():
    bad = types.SimpleNamespace(**{**vars(_RESULT), "status": "ERROR"})
    with pytest.raises(ValueError):
        F.from_scan_result(bad, provider="aws", scope_uid="123456789012")


def test_a_non_aws_finding_carries_its_location():
    f = F.Finding(provider="gcp", scope_uid="gcp.project.42", check_id="GCP-FW-01",
                  section="GCP_NETWORK", resource="//compute.googleapis.com/projects/42/x",
                  status="FAIL", message="0.0.0.0/0:22", severity="HIGH",
                  location="us-central1")
    assert f.v2()["location"] == "us-central1" and f.v2()["provider"] == "gcp"
