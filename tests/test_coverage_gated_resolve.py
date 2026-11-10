"""Review finding R-04 (2026-11-09): the coverage-gated resolve counted any row carrying a
check id as coverage, so a scan that could NOT evaluate a check still "covered" it and
resolved every open finding of that check it did not re-observe. Three engine paths fed
it: the denial helpers emit the denied check's OWN id ("NOT EVALUATED", as INFO or WARN),
`run()` records a section that raised as `FAIL <SECTION>` after the section had already
emitted rows for part of its resources, and the coverage ledger's `not_evaluated` was
never consulted. The connector ledger's auto-resolve used the same coverage set and
closed the ticket.

These drive the hub's own `record_lifecycle` (HOSTED_REGION='all', GLOBAL_SECTIONS) over a
real SQLite StateStore, exactly as `cnapp_worker.run_scan_job` does.
"""
import os
import sys
import tempfile
from unittest.mock import MagicMock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService       # noqa: E402
from store import aws_state                                              # noqa: E402
from store.cnapp_backend import backend_for                              # noqa: E402

ACCT = "210987654321"


def row(status, cid, section, resource, msg="m", sev="HIGH"):
    return {"status": status, "check_id": cid, "section": section, "resource": resource,
            "message": msg,
            "severity": sev if status == "FAIL" else ("LOW" if status == "WARN" else "")}


@pytest.fixture()
def hub():
    path = os.path.join(tempfile.mkdtemp(), "state.db")
    be = backend_for(path, check_same_thread=False)
    st = aws_state.StateStore(be)
    clk = {"t": 1_700_000_000}

    def clock():
        clk["t"] += 3600
        return clk["t"]
    svc = PlatformService(
        registry=AccountRegistry(be), results=InMemoryResultStore(),
        hub_role_arn="arn:aws:iam::1:role/h", cfn_template_url="https://h/x.yaml",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        clock=clock, state=st)

    def fold(scan_id, results, not_evaluated=None):
        payload = {"posture_score": 50.0, "results": results}
        if not_evaluated is not None:
            payload["coverage"] = {"complete": not not_evaluated,
                                   "not_evaluated": dict(not_evaluated)}
        return svc.record_lifecycle(ACCT, payload, scan_id=scan_id, scan_epoch=svc.clock())
    return svc, st, fold


def _open_keys(st):
    return {f["finding_key"] for f in st.open_findings(ACCT)}


def test_a_section_that_aborted_part_way_resolves_nothing_it_did_not_reach(hub):
    svc, st, fold = hub
    fold("scan-1", [row("FAIL", "EC2-12", "EC2", f"i-{n:03d}") for n in range(20)])
    partial = [row("FAIL", "EC2-12", "EC2", f"i-{n:03d}") for n in range(5)]
    partial.append(row("FAIL", "EC2", "EC2", "EC2",
                       "Unhandled error in section EC2 (eu-west-1): ReadTimeoutError"))
    drift = fold("scan-2", partial)
    assert drift["resolved"] == []
    assert len(_open_keys(st)) == 20
    assert "EC2|EC2" not in _open_keys(st), "an engine error is not a finding"


def test_a_denied_check_resolves_nothing(hub):
    svc, st, fold = hub
    fold("s1", [row("FAIL", "ORG-01", "ORGANIZATIONS", "root-credentials"),
                row("FAIL", "IAM-12", "IAM", "user/alice")])
    drift = fold("s2", [
        row("INFO", "ORG-01", "ORGANIZATIONS", "root-credentials",
            "NOT EVALUATED — AccessDenied organizations:DescribeOrganization"),
        row("INFO", "IAM-12", "IAM", "-",
            "NOT EVALUATED — iam:ListAttachedUserPolicies denied")])
    assert drift["resolved"] == []
    assert _open_keys(st) == {"ORG-01|root-credentials", "IAM-12|user/alice"}


def test_a_read_failure_warn_neither_resolves_nor_rewrites_the_real_finding(hub):
    """`_read_failed` emits WARN <check> '<check> NOT EVALUATED - ...'. It used to open a
    junk finding and, under the same key, silently rewrite a HIGH FAIL into a LOW WARN."""
    svc, st, fold = hub
    fold("u1", [row("FAIL", "EC2-12", "EC2", "i-aaa"),
                row("FAIL", "IAM-05", "IAM", "password-policy", "weak policy")])
    drift = fold("u2", [
        row("WARN", "EC2-12", "EC2", "coverage",
            "EC2-12 NOT EVALUATED — ec2:DescribeInstances failed (Throttling). "
            "Not assessed, not clean"),
        row("WARN", "IAM-05", "IAM", "password-policy",
            "IAM-05 NOT EVALUATED — iam:GetAccountPasswordPolicy failed (x). "
            "Not assessed, not clean")])
    assert drift["resolved"] == [] and drift["mutated"] == [] and drift["new"] == []
    open_rows = {f["finding_key"]: f for f in st.open_findings(ACCT)}
    assert set(open_rows) == {"EC2-12|i-aaa", "IAM-05|password-policy"}
    assert open_rows["IAM-05|password-policy"]["severity"] == "HIGH"
    assert open_rows["IAM-05|password-policy"]["result_status"] == "FAIL"


def test_the_coverage_ledger_alone_withholds_a_check(hub):
    """A check the ledger lists as not evaluated is not covered, whatever rows it has."""
    svc, st, fold = hub
    fold("l1", [row("FAIL", "S3-11", "S3", "bucket-a")])
    drift = fold("l2", [row("INFO", "S3-11", "S3", "account", "No buckets found")],
                 not_evaluated={"S3-11": "AccessDenied — missing s3:ListAllMyBuckets"})
    assert drift["resolved"] == [] and _open_keys(st) == {"S3-11|bucket-a"}


def test_control_a_finding_that_was_really_fixed_still_resolves(hub):
    """Non-vacuity: a check that ran and no longer reports the resource resolves it,
    even beside another check that could not be evaluated."""
    svc, st, fold = hub
    fold("c1", [row("FAIL", "S3-01", "S3", "bucket-a"), row("FAIL", "IAM-12", "IAM", "u")])
    drift = fold("c2", [row("PASS", "S3-01", "S3", "bucket-a"),
                        row("INFO", "IAM-12", "IAM", "-", "NOT EVALUATED — denied")])
    assert drift["resolved"] == ["S3-01|bucket-a"]
    assert _open_keys(st) == {"IAM-12|u"}


def test_the_connector_ledger_does_not_close_a_ticket_for_a_check_it_could_not_evaluate(hub):
    svc, st, fold = hub
    svc.results.put(ACCT, {"results": [
        row("INFO", "IAM-12", "IAM", "-", "NOT EVALUATED — iam:ListUsers denied"),
        row("PASS", "S3-01", "S3", "bucket-a")], "finding_catalog": [], "attack_paths": []})
    findings, coverage = svc._enriched_findings(ACCT)
    assert (ACCT, "IAM-12") not in coverage
    assert (ACCT, "S3-01") in coverage
    rule = MagicMock(notify_on_resolve=True)
    open_rows = [cc.LedgerRow(connector_id="c1", dedup_key=f"k-{cid}", account=ACCT,
                              check_id=cid, rule_id=1, state="open", kind="finding",
                              fingerprint="f", first_notified_epoch=1, last_notified_epoch=1,
                              notify_count=1, status="sent")
                 for cid in ("IAM-12", "S3-01")]
    actions, freed = cc.resolve_stale(open_rows, set(), coverage, {1: rule}, now_epoch=2)
    assert freed == ["k-S3-01"], "only the check that ran may close its ticket"


def test_the_predicate_recognises_the_engines_own_marker_rows():
    """Guard the coupling: the store keys on the engine's wording, so drive the real
    helpers and the real run() abort path and check every row they produce."""
    from engine import aws_live_scanner as A
    from engine.aws_perm_ledger import CoverageManifest
    sc = A.AWSLiveScanner.__new__(A.AWSLiveScanner)
    sc.results, sc._coverage, sc.verbose = [], CoverageManifest(), False
    sc._org_not_evaluated("ORG-01", "root-credentials", "organizations is denied",
                          "organizations:DescribeOrganization")
    err = Exception("An error occurred (AccessDenied) when calling X")
    err.response = {"Error": {"Code": "AccessDenied"}}
    sc._read_failed("EC2-04", "EC2", "ec2", "ec2:DescribeInstances", err)
    assert len(sc.results) == 2
    assert all(aws_state.is_not_evaluated(r) for r in sc.results)
    assert aws_state.coverage_exclusions(sc.results, sc._coverage.not_evaluated) \
        >= {"ORG-01", "EC2-04"}
    abort = A.Result("FAIL", "EC2", "EC2", "EC2", "Unhandled error in section EC2: boom")
    assert aws_state.is_section_abort(abort) and aws_state.is_not_evaluated(abort)


def test_the_run_loop_still_writes_the_abort_row_the_store_recognises():
    """The other half of the coupling: `run()` must keep emitting FAIL <SECTION> with the
    prefix the store keys on when a section raises."""
    from engine import aws_live_scanner as A
    sc = A.AWSLiveScanner.__new__(A.AWSLiveScanner)
    src = open(A.__file__, encoding="utf-8").read()
    assert 'f"Unhandled error in section {section}"' in src
    assert aws_state.SECTION_ABORT_PREFIX == "Unhandled error in section"
    del sc
