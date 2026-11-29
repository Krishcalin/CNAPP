"""Estate-wide SBOM DETECTION coverage: the pure rollup, the service join, the API, and the
worker's persistence of detected workload SBOMs.

Pins the honest-coverage contract: inspectable workloads (EC2/Lambda/containers) that have a
detected SBOM are 'covered'/'partial', inspectable ones without are 'none', and fully-managed
services (RDS/S3/...) are reported as explicit 'managed' GAPS rather than given a fake SBOM.
Offline; snapshots seeded directly, no scan or network."""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_sbom_coverage as COV


def _snap(subject, tool, comps, epoch=100, sid=None):
    return {"snapshot_id": sid or f"{subject}:{epoch}", "subject_key": subject,
            "node_id": subject, "source_tool": tool, "component_count": comps,
            "ingested_epoch": epoch}


# ── A. the pure rollup ─────────────────────────────────────────────────────────
def test_source_service_mapping():
    assert COV.source_service("ebs-sidescan") == "EC2"
    assert COV.source_service("lambda-sidescan") == "Lambda"
    assert COV.source_service("ecr-sidescan") == "Containers"
    assert COV.source_service("trivy") == "Ingested"
    assert COV.source_service(None) == "Ingested"


def test_covered_when_every_instance_has_an_sbom():
    est = COV.build_estate({"EC2Instance": 2},
                           [_snap("i-1", "ebs-sidescan", 40), _snap("i-2", "ebs-sidescan", 50)])
    ec2 = [s for s in est["services"] if s["service"] == "EC2"][0]
    assert ec2["status"] == "covered" and ec2["resources"] == 2 and ec2["with_sbom"] == 2
    assert ec2["components"] == 90
    assert est["totals"]["coverage_pct"] == 100


def test_partial_when_some_instances_lack_an_sbom():
    est = COV.build_estate({"EC2Instance": 3}, [_snap("i-1", "ebs-sidescan", 10)])
    ec2 = [s for s in est["services"] if s["service"] == "EC2"][0]
    assert ec2["status"] == "partial" and ec2["with_sbom"] == 1 and ec2["resources"] == 3


def test_none_when_inspectable_but_no_sbom_yet():
    # instances exist (side-scan not enabled) -> an honest 'none', not absent
    est = COV.build_estate({"EC2Instance": 5}, [])
    ec2 = [s for s in est["services"] if s["service"] == "EC2"][0]
    assert ec2["status"] == "none" and ec2["with_sbom"] == 0


def test_managed_services_are_explicit_gaps_never_fabricated():
    est = COV.build_estate({"RDSInstance": 2, "S3Bucket": 9, "DynamoDBTable": 1}, [])
    svcs = {s["service"]: s for s in est["services"]}
    assert svcs["RDS"]["status"] == "managed" and svcs["RDS"]["resources"] == 2
    assert svcs["RDS"]["with_sbom"] == 0 and svcs["RDS"]["components"] == 0
    assert {g["service"] for g in est["managed_gaps"]} == {"RDS", "S3", "DynamoDB"}
    assert est["totals"]["managed_resources"] == 12


def test_ingested_uploads_bucketed_separately():
    est = COV.build_estate({}, [_snap("pkg:npm/app", "trivy", 7)])
    ing = [s for s in est["services"] if s["category"] == "ingested"][0]
    assert ing["with_sbom"] == 1 and ing["components"] == 7 and ing["resources"] == ""


def test_latest_snapshot_per_subject_wins():
    est = COV.build_estate({"EC2Instance": 1},
                           [_snap("i-1", "ebs-sidescan", 10, epoch=1, sid="a"),
                            _snap("i-1", "ebs-sidescan", 99, epoch=2, sid="b")])
    ec2 = [s for s in est["services"] if s["service"] == "EC2"][0]
    assert ec2["with_sbom"] == 1 and ec2["components"] == 99     # the newer snapshot


def test_infra_and_identity_kinds_are_ignored():
    est = COV.build_estate({"IAMRole": 5, "SecurityGroup": 3, "EC2Instance": 1},
                           [_snap("i-1", "ebs-sidescan", 2)])
    assert {s["service"] for s in est["services"]} == {"EC2"}    # no IAM/SG rows


def test_merge_node_kinds_sums_across_accounts():
    merged = COV.merge_node_kinds([{"EC2Instance": 2}, {"EC2Instance": 3, "S3Bucket": 1}])
    assert merged == {"EC2Instance": 5, "S3Bucket": 1}


# ── B. service join (account + org) ──────────────────────────────────────────────
def _svc_with_state():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from store import aws_state
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), clock=lambda: 1)
    return svc, reg


def _seed_account(svc, reg, acct, node_kinds, snaps, ws="ws-default"):
    reg.upsert_account(acct, now_epoch=1)
    reg.set_onboarding_status(acct, "active", 1)
    try:
        reg.bind_account(acct, ws, 1)
    except Exception:
        pass
    svc.results.put(acct, {"account": acct, "graph": {"node_kinds": node_kinds},
                           "finding_catalog": []})
    for s in snaps:
        svc.state.record_sbom_snapshot({
            "snapshot_id": s["snapshot_id"], "account": acct, "node_id": s["node_id"],
            "subject_key": s["subject_key"], "source_format": "cyclonedx",
            "source_tool": s["source_tool"], "component_count": s["component_count"],
            "ingested_epoch": s["ingested_epoch"]})


def test_service_estate_joins_graph_and_snapshots():
    svc, reg = _svc_with_state()
    _seed_account(svc, reg, "111111111111", {"EC2Instance": 2, "RDSInstance": 1},
                  [_snap("i-1", "ebs-sidescan", 12)])
    est = svc.sbom_estate("111111111111")
    svcs = {s["service"]: s for s in est["services"]}
    assert svcs["EC2"]["status"] == "partial" and svcs["EC2"]["with_sbom"] == 1
    assert svcs["RDS"]["status"] == "managed"


def test_org_estate_merges_accounts():
    svc, reg = _svc_with_state()
    _seed_account(svc, reg, "111111111111", {"EC2Instance": 1}, [_snap("i-1", "ebs-sidescan", 5)])
    _seed_account(svc, reg, "222222222222", {"LambdaFunction": 1}, [_snap("fn-1", "lambda-sidescan", 8)])
    est = svc.org_sbom_estate()
    svcs = {s["service"]: s for s in est["services"]}
    assert svcs["EC2"]["with_sbom"] == 1 and svcs["Lambda"]["with_sbom"] == 1
    assert est["totals"]["sbom_subjects"] == 2


# ── C. worker persists DETECTED workload SBOMs (mirrors the registry path) ───────
def test_worker_persists_sidescan_sboms():
    from hub import cnapp_worker
    calls = []

    class FakeSvc:
        state = object()
        def ingest_document(self, account_id, *, doc, source_tool, target_resource):
            calls.append((account_id, source_tool, target_resource, doc))
            return {"finding_count": 0}

    sc = types.SimpleNamespace(
        registry_sboms=[],
        sidescan_sboms=[
            {"node_id": "arn:aws:ec2:...:i-1", "source": "ebs-sidescan", "doc": {"bomFormat": "CycloneDX"}},
            {"node_id": "arn:aws:lambda:...:fn", "source": "lambda-sidescan", "doc": {"bomFormat": "CycloneDX"}}])
    cnapp_worker._persist_sidescan_sboms(FakeSvc(), "111111111111", sc)
    assert [c[1] for c in calls] == ["ebs-sidescan", "lambda-sidescan"]
    assert [c[2] for c in calls] == ["arn:aws:ec2:...:i-1", "arn:aws:lambda:...:fn"]


# ── D. API ───────────────────────────────────────────────────────────────────────
def test_api_estate_routes():
    from hub import cnapp_api
    if not cnapp_api._HAVE_FASTAPI:
        pytest.skip("fastapi not installed")
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    svc, reg = _svc_with_state()
    _seed_account(svc, reg, "111111111111", {"EC2Instance": 1, "S3Bucket": 2},
                  [_snap("i-1", "ebs-sidescan", 3)])
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: Principal(
        subject="root", is_superadmin=True)))
    r = c.get("/accounts/111111111111/sbom/estate")
    assert r.status_code == 200
    svcs = {s["service"]: s for s in r.json()["services"]}
    assert svcs["EC2"]["with_sbom"] == 1 and svcs["S3"]["status"] == "managed"
    assert c.get("/org/sbom/estate").status_code == 200


# ── review 2026-11-29, CB-16: the org figure names the accounts it could not include ──
def test_org_estate_names_the_accounts_with_no_stored_scan():
    svc, reg = _svc_with_state()
    _seed_account(svc, reg, "111111111111", {"EC2Instance": 1}, [_snap("i-1", "ebs-sidescan", 5)])
    for acct in ("222222222222", "333333333333"):         # active, never scanned
        reg.upsert_account(acct, now_epoch=1)
        reg.set_onboarding_status(acct, "active", 1)
    est = svc.org_sbom_estate()
    assert est["accounts_total"] == 3
    assert est["accounts_without_scan"] == ["222222222222", "333333333333"]
    assert est["accounts_without_scan_total"] == 2
    assert est["accounts_without_scan_truncated"] is False
    assert est["totals"]["workloads_total"] == 1          # the sum is over the scanned one


def test_org_estate_with_every_account_scanned_names_none():
    svc, reg = _svc_with_state()
    _seed_account(svc, reg, "111111111111", {"EC2Instance": 1}, [])
    est = svc.org_sbom_estate()
    assert est["accounts_total"] == 1 and est["accounts_without_scan"] == []
    assert est["accounts_without_scan_total"] == 0
