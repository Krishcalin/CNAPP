"""Review 2026-11-22, K-5: a Google Cloud "not stated" WARN row is NOT EVALUATED.

A GCP record check answers WARN when the record does not state the fact it judges
("softDeletePolicy not stated"). Those rows carried no NOT EVALUATED marker, so the
scorecard read them as verdicts:

  * every control the check maps to was counted FAILED, though nothing was found failing;
  * the check was counted as evaluated, so coverage said nothing was missed.

Azure marks the same rows ("NOT EVALUATED — Resource Graph did not report ...") and every
reader keys on those words (``store.aws_state.is_not_evaluated``). Google Cloud and Oracle
Cloud now do the same, in the one place their rows are made. Which rows are WARN and which
are FAIL is unchanged: a bucket that states soft delete off still fails.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import aws_live_scanner as als                               # noqa: E402
from engine import cnapp_finding, gcp_checks, gcp_inventory              # noqa: E402
from store import aws_state                                              # noqa: E402

CID = "GCP-STG-10"                       # soft delete: WARN when softDeletePolicy is absent


def _scan(*buckets):
    snap = gcp_inventory.collect(F.FakeAssets({"buckets": list(buckets)}), F.SCOPE,
                                 clock=lambda: F.COLLECTED_AT)
    return gcp_checks.evaluate(snap)


def _rows(scan, cid=CID):
    return [r for r in scan.results if r.check_id == cid]


def _evaluated(scan):
    evaluated, missing = als._posture_evidence(
        scan.results, dict(scan._coverage.not_evaluated))
    return evaluated, {k: v for k, v in missing.items() if k not in evaluated}


def _card(scan):
    return als.compliance_payload(scan.results, provider="gcp")["compliance_scorecard"]


def _controls_of(cid):
    return {(f, c) for f, c in gcp_checks.DEFS[cid].compliance.items() if c}


def _failed(card):
    return {(f, c) for f, block in card.items() for c in block["failed_controls"]}


def _named_by_a_real_fail(scan):
    return {(f, c) for r in scan.results if r.status == "FAIL"
            for f, c in (r.compliance or {}).items() if c}


# ── the row ──────────────────────────────────────────────────────────────────

def test_a_not_stated_row_is_still_a_warn_and_now_says_not_evaluated():
    rows = _rows(_scan(F.bucket("silent", soft_delete_seconds=None)))
    assert [r.status for r in rows] == ["WARN"], "the verdict itself must not move"
    assert rows[0].message.startswith("NOT EVALUATED — softDeletePolicy not stated")
    assert aws_state.is_not_evaluated(rows[0])


def test_a_stated_failure_is_still_a_fail_and_carries_no_marker():
    rows = _rows(_scan(F.bucket("off", soft_delete_seconds=0)))
    assert [r.status for r in rows] == ["FAIL"]
    assert not aws_state.is_not_evaluated(rows[0])
    assert rows[0].severity == gcp_checks.DEFS[CID].severity


# ── the check: evaluated or not ──────────────────────────────────────────────

def test_a_check_with_only_not_stated_rows_is_not_counted_as_evaluated():
    scan = _scan(F.bucket("silent", soft_delete_seconds=None))
    evaluated, missing = _evaluated(scan)
    assert CID not in evaluated
    assert "not stated" in missing[CID], "the gap carries the row's own reason"


def test_a_check_that_really_failed_is_counted_as_evaluated():
    evaluated, missing = _evaluated(_scan(F.bucket("off", soft_delete_seconds=0)))
    assert CID in evaluated and CID not in missing


def test_one_silent_record_does_not_unevaluate_a_check_that_judged_another():
    scan = _scan(F.bucket("silent", soft_delete_seconds=None), F.bucket("kept"))
    assert sorted(r.status for r in _rows(scan)) == ["PASS", "WARN"]
    evaluated, missing = _evaluated(scan)
    assert CID in evaluated and CID not in missing


def test_the_silent_scope_reports_fewer_evaluated_checks_than_the_stated_one():
    from hub.cnapp_service import serialize_scanner
    silent = serialize_scanner(_scan(F.bucket("b", soft_delete_seconds=None)))["posture_coverage"]
    stated = serialize_scanner(_scan(F.bucket("b")))["posture_coverage"]
    assert silent["checks_evaluated"] == stated["checks_evaluated"] - 1
    assert silent["checks_not_evaluated"] == stated["checks_not_evaluated"] + 1


# ── the control: failed or not ───────────────────────────────────────────────

def test_a_not_stated_row_fails_no_control():
    scan = _scan(F.bucket("silent", soft_delete_seconds=None))
    real = _named_by_a_real_fail(scan)
    only_warned = _controls_of(CID) - real
    assert only_warned, "the fixture must leave this check a control no real FAIL names"
    failed = _failed(_card(scan))
    assert not (only_warned & failed), sorted(only_warned & failed)
    assert failed <= real, f"a control failed that no FAIL row names: {sorted(failed - real)}"


def test_a_control_only_not_stated_rows_name_is_not_evaluated_rather_than_passed():
    scan = _exposed_gcp()
    card = _card(scan)
    judged = {(f, c) for r in scan.results
              if r.status in ("PASS", "FAIL") and not aws_state.is_not_evaluated(r)
              for f, c in (r.compliance or {}).items() if c}
    warned = {(f, c) for r in scan.results if r.status == "WARN"
              for f, c in (r.compliance or {}).items() if c}
    silent = {(f, c) for f, c in warned - judged if f in card}
    assert silent, "the estate must hold a control that only not-stated rows name"
    for framework, control in sorted(silent):
        assert control in card[framework]["not_evaluated_controls"], (framework, control)
        assert control not in card[framework]["failed_controls"], (framework, control)


def test_a_real_fail_still_fails_its_controls():
    scan = _scan(F.bucket("off", soft_delete_seconds=0))
    failed = _failed(_card(scan))
    assert _controls_of(CID) and _controls_of(CID) <= failed


def test_a_real_fail_beside_a_silent_record_still_fails_the_control():
    scan = _scan(F.bucket("silent", soft_delete_seconds=None), F.bucket("off", soft_delete_seconds=0))
    assert _controls_of(CID) <= _failed(_card(scan))
    assert CID in _evaluated(scan)[0]


# ── every Google Cloud and Oracle Cloud row ──────────────────────────────────

def _exposed_gcp():
    import time
    from unittest import mock
    with mock.patch.object(time, "time", return_value=F.COLLECTED_AT):
        snap = gcp_inventory.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE,
                                     clock=lambda: F.COLLECTED_AT)
        return gcp_checks.evaluate(snap)


def _exposed_oracle():
    import _fake_oracle as O
    from engine import oracle_checks, oracle_inventory
    return oracle_checks.evaluate(
        oracle_inventory.collect(O.FakeIdentity(), O.SCOPE, clock=lambda: O.COLLECTED_AT))


def test_every_gcp_warn_row_is_marked_and_no_fail_row_is():
    results = _exposed_gcp().results
    warns = [r for r in results if r.status == "WARN"]
    assert warns, "the exposed estate must produce WARN rows for this to mean anything"
    assert [r.message for r in warns if not aws_state.is_not_evaluated(r)] == []
    assert [r.message for r in results
            if r.status in ("PASS", "FAIL")
            and r.message.startswith(cnapp_finding.NOT_EVALUATED_PREFIX)] == [],         "only a WARN row is given the marker"


def test_the_exposed_gcp_estate_fails_only_controls_a_fail_row_names():
    scan = _exposed_gcp()
    assert _failed(_card(scan)) == _named_by_a_real_fail(scan)


def test_every_oracle_warn_row_is_marked_and_no_fail_row_is():
    results = _exposed_oracle().results
    warns = [r for r in results if r.status == "WARN"]
    assert warns
    assert [r.message for r in warns if not aws_state.is_not_evaluated(r)] == []
    assert [r.message for r in results
            if r.status in ("PASS", "FAIL")
            and r.message.startswith(cnapp_finding.NOT_EVALUATED_PREFIX)] == [],         "only a WARN row is given the marker"


# ── the helper ───────────────────────────────────────────────────────────────

def test_the_marker_is_the_one_the_store_reads_and_is_never_doubled():
    marked = cnapp_finding.not_established("retentionDays not stated")
    assert marked == "NOT EVALUATED — retentionDays not stated"
    assert marked.startswith(aws_state.NOT_EVALUATED_MARK)
    assert cnapp_finding.not_established(marked) == marked
    already = "OS vulnerabilities NOT evaluated: no VM Manager OS inventory"
    assert cnapp_finding.not_established(already) == already
