"""The IaC gate over a mixed repository (P1.3): aws_offline_scanner run BY PATH, as the
GitHub Action runs it, over AWS, Azure, GCP, Kubernetes and Dockerfile IaC at once.

What it pins:
  * one command, one SARIF, one exit code across every format;
  * a recognised IaC file that was NOT evaluated (Bicep source, an unrendered chart, a file
    that does not parse) makes the evaluation incomplete -- exit 2 with no policy, a block
    when a block-mode policy was declared -- never a pass (D5); ``--exclude`` is the
    deliberate, recorded way to leave a path out;
  * a check that is not established is reported and never gated, and never appears as a
    SARIF result (a consumer that ingests results would file it as a finding).
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _iac_fixtures as F                                                  # noqa: E402
from _layout import module_path                                           # noqa: E402

_SCANNER = module_path("aws_offline_scanner.py")
CLEAN_TF = 'resource "aws_sns_topic" "t" {\n  name = "t"\n}\n'


def _repo(tmp_path, files):
    d = tmp_path / "repo"
    for rel, text in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return d


def _run(d, *args):
    r = subprocess.run([sys.executable, _SCANNER, str(d), *args], capture_output=True,
                       text=True)
    return r.returncode, r.stdout, r.stderr


def _pol(tmp_path, obj):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(obj))
    return str(p)


def test_a_mixed_repository_is_one_scan_one_sarif_one_exit_code(tmp_path):
    d = _repo(tmp_path, {"aws/main.tf": CLEAN_TF,
                         "azure/main.tf": F.AZ_TF_BAD, "gcp/main.tf": F.GCP_TF_BAD,
                         "k8s/app.yaml": F.K8S_BAD, "app/Dockerfile": F.DOCKER_BAD,
                         "arm/azuredeploy.json": F.ARM_BAD})
    sarif, js = tmp_path / "o.sarif", tmp_path / "o.json"
    rc, out, err = _run(d, "--sarif", str(sarif), "--json", str(js))
    assert rc == 1, err
    doc = json.loads(sarif.read_text())
    rules = {r["id"]: r for r in doc["runs"][0]["rules"]} if "rules" in doc["runs"][0] else \
        {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    for cid in ("AZ-STG-01", "GCP-SQL-02", "K8S-POD-01", "IAC-DKR-04"):
        assert cid in rules, cid
    ow = rules["AZ-STG-01"]["properties"]["overwatch"]
    assert ow["shifts_left_of"] == "AZ-STG-01" and "format" not in ow
    assert "CKV_AZURE_190" in ow["equivalents"]["checkov"]
    assert ow["compliance"]["CIS-AZURE"]
    report = json.loads(js.read_text())
    assert report["files_scanned"] == 6 and report["coverage_gaps"] == []
    row = next(f for f in report["findings"] if f["id"] == "GCP-SQL-02")
    assert row["resource"] == "google_sql_database_instance.pg" and row["format"] == "terraform"
    aws = [f for f in report["findings"] if f["id"].startswith("AWS-")]
    assert all("resource" not in f and "format" not in f for f in aws), \
        "an AWS rule's JSON row is unchanged"


def test_a_clean_mixed_repository_passes(tmp_path):
    d = _repo(tmp_path, {"aws/main.tf": CLEAN_TF, "azure/main.tf": F.AZ_TF_GOOD,
                         "gcp/main.tf": F.GCP_TF_GOOD, "k8s/app.yaml": F.K8S_GOOD,
                         "app/Dockerfile": F.DOCKER_GOOD, "arm/azuredeploy.json": F.ARM_GOOD})
    rc, _out, err = _run(d, "--fail-on", "LOW")
    assert rc == 0, err


def test_an_unevaluated_iac_file_is_not_a_pass(tmp_path):
    d = _repo(tmp_path, {"main.tf": CLEAN_TF, "infra/main.bicep": "resource x 'y' = {}\n"})
    rec = tmp_path / "gate.json"
    rc, out, err = _run(d, "--gate-record", str(rec))
    assert rc == 2
    assert "recognised and NOT evaluated" in err and "ALLOWED WITHOUT EVALUATION" in err
    assert "[gap]" in out and "main.bicep" in out
    record = json.loads(rec.read_text())
    assert record["outcome"] == "partial" and record["verified"] is False
    assert [g["format"] for g in record["coverage_gaps"]] == ["bicep"]


def test_a_gap_under_a_block_mode_policy_blocks(tmp_path):
    d = _repo(tmp_path, {"main.tf": CLEAN_TF, "chart/Chart.yaml": "name: c\nversion: 1\n",
                         "chart/templates/a.yaml": "kind: {{ .Values.k }}\n"})
    never = _pol(tmp_path, {"id": "P-NEVER", "match": {"finding": {"check_id_glob": "ZZZ-*"}}})
    rc, _out, err = _run(d, "--policy", never)
    assert rc == 1 and "P-NEVER" in err


def test_a_gap_under_an_audit_mode_policy_is_degraded_not_passed(tmp_path):
    d = _repo(tmp_path, {"main.tf": CLEAN_TF, "infra/main.bicep": "x\n"})
    audit = _pol(tmp_path, {"id": "P-A", "enforcement": "audit",
                            "match": {"finding": {"check_id_glob": "ZZZ-*"}}})
    assert _run(d, "--policy", audit)[0] == 2


def test_exclude_is_the_deliberate_recorded_way_to_leave_a_path_out(tmp_path):
    d = _repo(tmp_path, {"main.tf": CLEAN_TF, "infra/main.bicep": "x\n",
                         "vendor/chart/Chart.yaml": "name: c\n"})
    rec = tmp_path / "gate.json"
    rc, _out, err = _run(d, "--exclude", "*.bicep", "--exclude", "vendor",
                         "--gate-record", str(rec))
    assert rc == 0, err
    record = json.loads(rec.read_text())
    assert record["excluded"]["patterns"] == ["*.bicep", "vendor"]
    assert sorted(os.path.basename(f) for f in record["excluded"]["files"]) == \
        ["Chart.yaml", "main.bicep"]


def test_a_severity_breach_blocks_even_beside_a_gap(tmp_path):
    d = _repo(tmp_path, {"k8s/app.yaml": F.K8S_BAD, "infra/main.bicep": "x\n"})
    assert _run(d, "--fail-on", "HIGH")[0] == 1


def test_an_unparseable_cloudformation_template_is_a_gap_not_a_skip(tmp_path):
    """The AWS path's own D5 hole: a template that did not parse was a warning and a skip,
    so a typo in a template exited 0 over a file nobody inspected."""
    d = _repo(tmp_path, {"main.tf": CLEAN_TF,
                         "stack.yaml": "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n"
                                       "  B:\n    Type: AWS::S3::Bucket\n   Properties: [\n"})
    rc, out, _err = _run(d)
    assert rc == 2 and "stack.yaml (cloudformation)" in out


def test_not_established_is_reported_never_gated_never_a_sarif_result(tmp_path):
    tf = ('resource "azurerm_storage_account" "a" {\n  name = "a"\n'
          '  min_tls_version = var.tls\n  shared_access_key_enabled = false\n'
          '  allow_nested_items_to_be_public = false\n  public_network_access_enabled = false\n'
          '  blob_properties {\n    versioning_enabled = true\n'
          '    delete_retention_policy {\n      days = 7\n    }\n'
          '    container_delete_retention_policy {\n      days = 7\n    }\n  }\n}\n')
    d = _repo(tmp_path, {"main.tf": tf})
    sarif, js = tmp_path / "o.sarif", tmp_path / "o.json"
    rc, _out, err = _run(d, "--sarif", str(sarif), "--json", str(js), "--fail-on", "LOW")
    assert rc == 0, err
    report = json.loads(js.read_text())
    assert {o["id"] for o in report["not_established"]} >= {"AZ-STG-03"}
    assert not any(f["id"] == "AZ-STG-03" for f in report["findings"])
    run = json.loads(sarif.read_text())["runs"][0]
    assert not any(r["ruleId"] == "AZ-STG-03" for r in run["results"])
    assert any(o["id"] == "AZ-STG-03" for o in run["properties"]["notEstablished"])


def test_sarif_carries_gaps_as_tool_notifications(tmp_path):
    d = _repo(tmp_path, {"main.tf": CLEAN_TF, "infra/main.bicep": "x\n"})
    sarif = tmp_path / "o.sarif"
    _run(d, "--sarif", str(sarif))
    inv = json.loads(sarif.read_text())["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert "bicep" in inv["toolExecutionNotifications"][0]["message"]["text"]


def test_an_aws_only_repository_is_unchanged(tmp_path):
    """No new key in an AWS-only SARIF: no gap, nothing open, no invocations block."""
    d = _repo(tmp_path, {"main.tf": 'resource "aws_s3_bucket" "b" {\n'
                                    '  acl = "public-read-write"\n}\n'})
    sarif = tmp_path / "o.sarif"
    rc, _out, _err = _run(d, "--sarif", str(sarif))
    run = json.loads(sarif.read_text())["runs"][0]
    assert rc == 1 and "invocations" not in run and "properties" not in run
    assert all("overwatch" not in r["properties"] for r in run["tool"]["driver"]["rules"])
