"""The data inventory says what it read, not only what it found.

``encrypted`` and ``public`` are booleans, so a store whose node carries neither property
came out ``encrypted: false, public: false``: "not encrypted" for a store nobody asked, and
"not public" for one nobody checked. The console told users such a store "reports that it
is not encrypted at rest". The inventory now says whether each was recorded, and carries
the basis of the crown-jewel mark.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_dspm, aws_graph  # noqa: E402


def _inv(**nodes):
    g = aws_graph.SecurityGraph()
    for nid, props in nodes.items():
        g.add_node(nid.replace("_", ":"), props.pop("kind", "S3Bucket"), crown_jewel=True, **props)
    return {s["label"]: s for s in aws_dspm.compute_inventory(g)["stores"]}, aws_dspm.compute_inventory(g)


def test_a_store_with_no_record_is_not_known_unencrypted_and_not_known_private():
    stores, inv = _inv(bare={"name": "bare"})
    s = stores["bare"]
    assert s["encryption_known"] is False and s["public_known"] is False
    # C-18 (2026-11-29): an unrecorded encryption is served as None with its reason, never
    # as False. ``public`` stays a boolean, qualified by ``public_known``.
    assert s["encrypted"] is None and s["encrypted_reason"] and s["public"] is False
    assert inv["unencrypted"] == 0


def test_a_recorded_value_is_known_either_way():
    stores, inv = _inv(off={"name": "off", "encrypted": False, "public": False},
                       on={"name": "on", "encrypted": True, "public": True})
    assert stores["off"]["encryption_known"] is True and stores["off"]["encrypted"] is False
    assert stores["off"]["public_known"] is True
    assert stores["on"]["encryption_known"] is True and stores["on"]["public"] is True
    assert inv["unencrypted"] == 1


def test_a_secret_is_known_encrypted_without_a_property():
    stores, _ = _inv(sec={"name": "sec", "kind": "Secret", "secret": True})
    assert stores["sec"]["encryption_known"] is True and stores["sec"]["encrypted"] is True


def test_the_basis_of_the_mark_and_what_macie_reports_ride_along():
    stores, _ = _inv(
        mac={"name": "mac", "sensitivity": 92, "crown_basis": "macie", "macie_findings": "read",
             "data_categories": ["FINANCIAL_INFORMATION"]},
        tag={"name": "tag", "sensitivity": "confidential", "crown_basis": "tag",
             "crown_tag": "DataClassification=confidential"},
        old={"name": "old"})
    assert stores["mac"]["crown_basis"] == "macie" and stores["mac"]["sensitivity_score"] == 92
    assert stores["mac"]["data_categories"] == ["FINANCIAL_INFORMATION"]
    assert stores["mac"]["macie_findings"] == "read"
    assert stores["tag"]["crown_tag"] == "DataClassification=confidential"
    assert stores["tag"]["sensitivity_score"] is None          # a tag value is not a score
    # a scan from before the basis was recorded says nothing, rather than a guess
    assert stores["old"]["crown_basis"] is None and stores["old"]["data_categories"] == []
