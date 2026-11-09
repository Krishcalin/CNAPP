"""engine/gcp_checks_storage — the bucket checks beyond the first tranche: ACLs, lifecycle,
soft delete, self-logging, website configuration, labels and public write."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import gcp_checks as C, gcp_inventory as I                   # noqa: E402


def _verdict(cid, row):
    family = C.CHECKS[cid][0]
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={family: [row]}, projects=[F.PROJECT],
                      collected_at=F.COLLECTED_AT)
    return C.CHECKS[cid][1](I.normalize(snap)[family][0])[0]


CASES = [
    ("GCP-STG-08", F.bucket("b", ubla=False), F.bucket("b", ubla=False, acl_public=True),
     F.asset("storage.googleapis.com/Bucket", "//storage.googleapis.com/b", {"name": "b"})),
    ("GCP-STG-09", F.bucket("b"), F.bucket("b", lifecycle=False), None),
    ("GCP-STG-10", F.bucket("b"), F.bucket("b", soft_delete_seconds=0), F.bucket("b", soft_delete_seconds=None)),
    ("GCP-STG-11", F.bucket("b"), F.bucket("b", log_bucket="b"), None),
    ("GCP-STG-12", F.bucket("b"), F.bucket("b", website=True), None),
    ("GCP-STG-13", F.bucket("b"), F.bucket("b", labels={}), None),
    ("GCP-STG-14", F.bucket_iam("b", ("roles/storage.objectViewer", "allUsers")),
     F.bucket_iam("b", ("roles/storage.objectCreator", "allUsers")),
     F.asset("storage.googleapis.com/Bucket", "//storage.googleapis.com/b", iam={})),
]


@pytest.mark.parametrize("cid,good,bad,unstated", CASES, ids=[c[0] for c in CASES])
def test_each_bucket_check_on_a_configured_a_misconfigured_and_an_unstated_bucket(cid, good, bad, unstated):
    assert _verdict(cid, good) == "PASS", cid
    assert _verdict(cid, bad) == "FAIL", cid
    if unstated is not None:
        assert _verdict(cid, unstated) in ("WARN", "FAIL"), cid


def test_uniform_access_makes_acls_moot_and_an_unversioned_bucket_needs_no_lifecycle():
    assert _verdict("GCP-STG-08", F.bucket("b")) == "PASS"             # UBLA on, no acl stated
    assert _verdict("GCP-STG-09", F.bucket("b", versioning=False, lifecycle=False)) == "PASS"


def test_public_read_and_public_write_are_distinct_findings():
    row = F.bucket_iam("b", ("roles/storage.objectViewer", "allUsers"))
    assert (_verdict("GCP-STG-01", row), _verdict("GCP-STG-14", row)) == ("FAIL", "PASS")
    row = F.bucket_iam("b", ("roles/storage.objectAdmin", "allAuthenticatedUsers"))
    assert (_verdict("GCP-STG-01", row), _verdict("GCP-STG-14", row)) == ("FAIL", "FAIL")
