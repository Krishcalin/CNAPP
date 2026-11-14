"""Unit tests for aws_pr_remediation — closed-loop code-to-cloud remediation.

Exercises the pure patcher (a control -> a real unified diff against the matched
Terraform block) and plan() (finding + IaC source -> PR proposal with provenance,
diff and PR envelope), including the honest fallbacks: no IaC connected, no match,
CloudFormation advisory, and a non-code-fixable control.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_pr_remediation as prr


TF_MAIN = '''resource "aws_s3_bucket" "data" {
  bucket = "acme-data"
}

resource "aws_db_instance" "primary" {
  identifier          = "acme-db"
  publicly_accessible = true
  engine              = "postgres"
}

resource "aws_security_group" "web" {
  name = "web-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "app" {
  name               = "app-role"
  assume_role_policy = "{}"
}
'''

IAC = {"main.tf": TF_MAIN}


def test_index_from_files_rejects_absolute_and_traversal_keys(tmp_path):
    """C1 regression: caller-supplied IaC keys must never write outside the temp dir.

    An absolute key (``C:/x`` / ``/etc/x``) or a ``../`` key once escaped the
    tempfile.TemporaryDirectory via os.path.join, giving an authenticated
    arbitrary file write on the hub. The write site must drop any key that
    resolves outside its temp dir while still indexing legitimate files.
    """
    sentinel = tmp_path / "escaped.tf"
    files = {
        str(sentinel): 'resource "aws_s3_bucket" "evil" {}',       # absolute -> dropped
        "../escaped2.tf": 'resource "aws_s3_bucket" "evil2" {}',   # traversal -> dropped
        "infra/main.tf": TF_MAIN,                                  # legit -> still indexed
    }
    idx = prr._index_from_files(files)
    assert not sentinel.exists(), "absolute key escaped the temp dir (arbitrary file write)"
    assert not (tmp_path / "escaped2.tf").exists()
    assert any("main.tf" in r.file for r in idx.resources), "legit file should still index"


def test_index_from_files_drops_keys_that_resolve_to_the_temp_dir_itself():
    """Review R-02 follow-up: a key of "" or "." resolves to the temp dir itself, which
    is a directory. Writing it raised and took the whole remediation plan down with
    it; it must be dropped like any other key that is not a file under the dir."""
    idx = prr._index_from_files({"": "x", ".": "y", "./": "z", "infra/main.tf": TF_MAIN})
    assert any("main.tf" in r.file for r in idx.resources)


def finding(check_id, affected, severity="HIGH", **extra):
    return {"check_id": check_id, "section": extra.get("section", "Exposure"),
            "severity": severity, "status": "FAIL", "affected": affected,
            "risk": extra.get("risk", "A risk sentence."),
            "steps": extra.get("steps", ["Do the thing."]),
            "remediation_cmd": extra.get("remediation_cmd", "")}


# ── pure patcher ──────────────────────────────────────────────────────────────
def test_patch_rds_public_flips_attribute():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_db_instance", "primary", "disable_public_access")
    assert p["applied"] is True
    assert "-  publicly_accessible = true" in p["diff"]
    assert "+  publicly_accessible = false" in p["diff"]


def test_patch_iam_boundary_inserts_attribute():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_iam_role", "app", "iam_boundary")
    assert p["applied"] is True
    assert "permissions_boundary" in p["diff"]
    assert p["diff"].count("\n+") >= 1


def test_patch_sg_scopes_open_cidr():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_security_group", "web", "sg_scope_ingress")
    assert p["applied"] is True
    assert "0.0.0.0/0" in p["diff"]          # removed line shows the old CIDR
    assert "10.0.0.0/8" in p["diff"]


def test_patch_s3_block_public_appends_companion():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_s3_bucket", "data", "s3_block_public")
    assert p["applied"] is True
    assert "aws_s3_bucket_public_access_block" in p["diff"]
    assert "restrict_public_buckets = true" in p["diff"]


def test_patch_s3_encryption_appends_sse():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_s3_bucket", "data", "encrypt_at_rest")
    assert p["applied"] is True
    assert "aws_s3_bucket_server_side_encryption_configuration" in p["diff"]


def test_patch_ebs_encryption_inserts_attribute():
    tf = 'resource "aws_ebs_volume" "v" {\n  availability_zone = "us-east-1a"\n  size = 10\n}\n'
    p = prr.synthesize_patch(tf, "ebs.tf", "terraform", "aws_ebs_volume", "v", "encrypt_at_rest")
    assert p["applied"] is True
    assert "encrypted = true" in p["diff"]


def test_patch_cloudformation_is_advisory():
    p = prr.synthesize_patch("{}", "stack.json", "cloudformation",
                             "AWS::S3::Bucket", "Data", "s3_block_public")
    assert p["applied"] is False
    assert "advisory" in p["reason"].lower()


def test_patch_unknown_control_is_advisory():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_db_instance", "primary", "patch_cve")
    assert p["applied"] is False
    assert "no safe automatic source edit" in p["reason"]


def test_redshift_public_access_finding_is_not_patched_onto_an_rds_block():
    """H3 regression: RS-02 (Redshift) and OSR-04 (OpenSearch) share the
    disable_public_access fix key with RDS-02, but only RDS has a CANON mapping.
    They must resolve to an advisory (no match), never a deliverable diff against
    the unrelated aws_db_instance block — which would edit the wrong resource and
    mark the real exposure resolved."""
    prov = {"repo": "r", "ref": "main"}
    # RDS-02 still produces a real fix against the RDS block (legit path intact)
    rds = prr.plan([finding("RDS-02", ["acme-db"])], IAC, prov, account="123456789012")
    rds_props = [p for p in rds["proposals"] if p["check_id"] == "RDS-02"]
    assert rds_props and rds_props[0]["deliverable"] is True

    # RS-02 (Redshift) must NOT be force-matched onto the RDS block
    rs = prr.plan([finding("RS-02", ["my-redshift-cluster-xyz"])], IAC, prov,
                  account="123456789012")
    rs_props = [p for p in rs["proposals"] if p["check_id"] == "RS-02"]
    assert rs_props, "RS-02 should still be listed as a finding"
    assert all(not p["deliverable"] for p in rs_props), "no deliverable diff for Redshift"
    assert all(p["provenance"] is None for p in rs_props), "must match no RDS resource"


def test_patch_block_not_found():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_db_instance", "does_not_exist", "disable_public_access")
    assert p["applied"] is False
    assert "could not locate" in p["reason"]


def test_patch_is_a_valid_unified_diff():
    p = prr.synthesize_patch(TF_MAIN, "main.tf", "terraform",
                             "aws_db_instance", "primary", "disable_public_access")
    assert p["diff"].startswith("--- a/main.tf")
    assert "+++ b/main.tf" in p["diff"]
    assert "@@" in p["diff"]


# ── plan() ──────────────────────────────────────────────────────────────────────
def test_plan_without_iac_lists_findings_as_not_deliverable():
    cat = [finding("S3-01", ["acme-data"]), finding("RDS-02", ["acme-db"])]
    out = prr.plan(cat, {}, {"repo": "acme/infra"}, account="111122223333")
    assert out["iac_connected"] is False
    assert out["counts"]["findings"] == 2
    assert out["counts"]["deliverable"] == 0
    assert all(not p["deliverable"] for p in out["proposals"])
    assert all("no IaC source" in p["reason"] for p in out["proposals"])


def test_plan_with_iac_produces_deliverable_pr():
    cat = [finding("S3-01", ["acme-data"], severity="CRITICAL")]
    out = prr.plan(cat, IAC, {"repo": "acme/infra", "ref": "main"}, account="111122223333")
    assert out["counts"]["deliverable"] == 1
    pr = out["proposals"][0]
    assert pr["deliverable"] is True
    assert pr["provenance"]["file"] == "main.tf"
    assert pr["provenance"]["confidence"] == "high"
    assert pr["provenance"]["repo"] == "acme/infra"
    assert pr["patch"]["applied"] is True and "aws_s3_bucket_public_access_block" in pr["patch"]["diff"]
    assert pr["pr"]["branch"].startswith("overwatch/fix-s3-01-")
    assert pr["pr"]["base"] == "main"
    assert "overwatch" in pr["pr"]["labels"]
    assert "```diff" in pr["pr"]["body"]


def test_plan_matches_each_control_type():
    cat = [finding("S3-01", ["acme-data"]), finding("RDS-02", ["acme-db"]),
           finding("EXPOSURE-01", ["web-sg"]), finding("IAMPE-07", ["app-role"])]
    out = prr.plan(cat, IAC, {"repo": "acme/infra"}, account="111122223333")
    by_check = {p["check_id"]: p for p in out["proposals"]}
    assert set(by_check) == {"S3-01", "RDS-02", "EXPOSURE-01", "IAMPE-07"}
    assert all(by_check[c]["deliverable"] for c in by_check), \
        {c: by_check[c]["reason"] for c in by_check}
    assert out["counts"]["deliverable"] == 4


def test_plan_skips_non_applyable_checks():
    cat = [finding("FOO-99", ["x"]), finding("T1046", ["y"]), finding("S3-01", ["acme-data"])]
    out = prr.plan(cat, IAC, {"repo": "acme/infra"}, account="111122223333")
    assert {p["check_id"] for p in out["proposals"]} == {"S3-01"}


def test_plan_unmatched_resource_is_advisory():
    # two buckets in code so the type-only (T5) tier can't single-match, and the
    # name matches neither -> a genuine no-match, surfaced honestly.
    two_buckets = {"main.tf":
                   'resource "aws_s3_bucket" "data" {\n  bucket = "acme-data"\n}\n\n'
                   'resource "aws_s3_bucket" "logs" {\n  bucket = "acme-logs"\n}\n'}
    cat = [finding("S3-01", ["ghost-bucket-xyz"])]
    out = prr.plan(cat, two_buckets, {"repo": "acme/infra"}, account="111122223333")
    p = out["proposals"][0]
    assert p["deliverable"] is False
    assert p["provenance"] is None
    assert "could not be matched" in p["reason"]
    assert out["counts"]["unmatched"] == 1


def test_plan_empty_catalog_is_safe():
    out = prr.plan([], IAC, {"repo": "acme/infra"}, account="111122223333")
    assert out["proposals"] == []
    assert out["counts"]["findings"] == 0


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
