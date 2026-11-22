"""Per-application scorecards, and the four ways one lies.

WHY THE HONESTY TESTS OUTNUMBER THE ARITHMETIC ONES
----------------------------------------------------
A scorecard is the most dangerous artefact this product produces. Every other
output is read by someone who can go and check; a scorecard is read by an
application owner who cannot, and a portfolio pack by a CISO who will not. It is
also a FILTER, and a filter deletes what it does not match while looking complete.

Four rules from elsewhere in the codebase converge here, and each has a test that
would fail if a well-meaning refactor "simplified" it:

  1. the pack states its coverage, and unowned findings get a visible row
  2. the closure rate never renders without the approvals that produced it (D4)
  3. rank is withheld without an asset count, rather than computed on raw counts
  4. no prior month means no trend, never "0% change"

Each of those, done the easy way, produces a scorecard that is more flattering and
less true.
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_kra  # noqa: E402
from engine import aws_ownership as O  # noqa: E402
from engine import aws_riskscore as R  # noqa: E402
from engine import aws_scorecard as SC  # noqa: E402
from engine import aws_sla as S  # noqa: E402

DAY = S.DAY
T0 = 1_700_000_000
NOW = T0 + 90 * DAY


def app(app_id, **kw):
    kw.setdefault("name", app_id.title())
    kw.setdefault("owner", "team-" + app_id)
    kw.setdefault("criticality", "high")
    return O.Application(app_id=app_id, **kw)


def f(key, sev="HIGH", account="111111111111", resolved=None, first=T0):
    return {"finding_key": key, "severity": sev, "account": account,
            "resource": "arn:" + key, "first_seen_epoch": first,
            "resolved_epoch": resolved,
            "status": "resolved" if resolved else "open"}


def factors(v=0.3):
    return [R.FactorValue(k, v, "test") for k in R.FACTOR_KEYS]


PAY = app("pay", accounts=("111111111111",), portfolio="digital")
ANA = app("ana", accounts=("222222222222",), portfolio="digital")


# ── 1. the pack states its coverage, and unowned findings are visible ───────

def test_unowned_findings_get_a_row_rather_than_vanishing():
    findings = [f("a"), f("b"), f("orphan", account="999999999999")]
    pack = SC.build(findings, [PAY], now_epoch=NOW)
    un = pack.unattributed
    assert un is not None, "unowned findings must not be filtered out of the pack"
    assert un.findings_total == 1
    assert un.owner == "", "the unowned row has no owner -- that IS the finding"
    assert un.grade is None


def test_the_pack_headline_states_the_shortfall():
    findings = [f("a")] + [f("orphan%d" % i, account="999999999999") for i in range(3)]
    pack = SC.build(findings, [PAY], now_epoch=NOW)
    h = pack.headline()
    assert "25.0%" in h
    assert "exclude" in h
    assert "no owner to send a scorecard to" in h


def test_a_complete_pack_says_so_without_a_scare():
    pack = SC.build([f("a"), f("b")], [PAY], now_epoch=NOW)
    assert pack.unattributed is None
    assert "All 2 findings attributed" in pack.headline()


def test_applications_excludes_the_unowned_row():
    pack = SC.build([f("a"), f("orphan", account="999999999999")], [PAY],
                    now_epoch=NOW)
    assert len(pack.applications) == 1
    assert len(pack.scorecards) == 2


def test_the_unowned_row_sorts_last_and_cannot_head_the_table():
    findings = [f("a", "HIGH")] + [f("o%d" % i, "CRITICAL", account="9" * 12)
                                   for i in range(5)]
    pack = SC.build(findings, [PAY], now_epoch=NOW)
    assert pack.scorecards[-1].is_unattributed, (
        "unowned has the most criticals here; it still must not head a graded table")


# ── 2. the closure rate never renders alone (defect D4) ────────────────────

def test_the_sla_line_carries_the_approvals_that_produced_it():
    # One CRITICAL closed on day 200 against a 15-day SLA, saved by an exception.
    findings = [f("c1", "CRITICAL", resolved=T0 + 200 * DAY)]
    pack = SC.build(findings, [PAY], now_epoch=T0 + 300 * DAY,
                    exception_windows={"c1": [(T0 + 5 * DAY, T0 + 195 * DAY)]})
    line = pack.by_id("pay").sla_line()
    assert "100.0%" in line
    assert "only because an approved exception paused the clock" in line
    assert "Unadjusted, the rate is 0.0%" in line


def test_an_honest_closure_reports_no_exception_assistance():
    findings = [f("c1", "CRITICAL", resolved=T0 + 3 * DAY)]
    pack = SC.build(findings, [PAY], now_epoch=T0 + 300 * DAY)
    line = pack.by_id("pay").sla_line()
    assert "100.0%" in line
    assert "exception" not in line


def test_no_critical_findings_says_so_rather_than_reporting_zero_percent():
    pack = SC.build([f("h1", "HIGH")], [PAY], now_epoch=NOW)
    assert "No CRITICAL findings" in pack.by_id("pay").sla_line()


# ── 3. rank is withheld without a denominator (OW2-SC-004) ─────────────────

def test_rank_is_withheld_when_the_asset_count_is_unknown():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW)
    card = pack.by_id("pay")
    assert card.rank is None
    assert card.per_100_assets is None
    assert "by size, not by security" in card.rank_withheld


def test_rank_is_computed_when_assets_are_known_and_normalised_per_100():
    findings = [f("a", "CRITICAL"), f("b", "CRITICAL"),
                f("c", "CRITICAL", account="222222222222")]
    pack = SC.build(findings, [PAY, ANA], now_epoch=NOW,
                    assets_by_app={"pay": 1000, "ana": 10})
    pay, ana = pack.by_id("pay"), pack.by_id("ana")
    # pay: 2 criticals over 1000 assets. ana: 1 critical over 10.
    assert pay.per_100_assets < ana.per_100_assets
    assert pay.rank == 1 and ana.rank == 2, (
        "the larger estate must not be penalised for being larger")
    assert pay.peers == ana.peers == 2


def test_a_partially_rankable_portfolio_reports_who_was_actually_compared():
    """'3rd of 4' must never silently mean '3rd of the 4 we could measure'."""
    findings = [f("a"), f("c", account="222222222222")]
    pack = SC.build(findings, [PAY, ANA], now_epoch=NOW,
                    assets_by_app={"pay": 100})            # ana unknown
    pay, ana = pack.by_id("pay"), pack.by_id("ana")
    assert pay.rank == 1 and pay.peers == 1, "only one application was rankable"
    assert ana.rank is None and ana.peers == 1
    assert ana.rank_withheld


def test_ranking_is_per_portfolio_not_global():
    other = app("ops", accounts=("333333333333",), portfolio="platform")
    findings = [f("a"), f("c", account="222222222222"),
                f("d", account="333333333333")]
    pack = SC.build(findings, [PAY, ANA, other], now_epoch=NOW,
                    assets_by_app={"pay": 100, "ana": 100, "ops": 100})
    assert pack.by_id("ops").rank == 1, "a lone application leads its own portfolio"
    assert pack.by_id("ops").peers == 1


# ── 4. absent history is not a flat trend ──────────────────────────────────

def test_no_prior_month_means_no_trend_not_zero_change():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW, factors_by_app={"pay": factors()})
    card = pack.by_id("pay")
    assert card.trend is None
    assert any("first scorecard" in c for c in card.caveats())


def test_a_prior_month_produces_a_direction():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW,
                    factors_by_app={"pay": factors(0.3)},
                    previous_posture={"pay": 50.0})
    t = pack.by_id("pay").trend
    assert t is not None
    assert t.direction in ("improved", "worsened", "unchanged")
    assert "month-on-month" in t.render()


def test_an_unchanged_month_is_reported_as_unchanged():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW,
                    factors_by_app={"pay": factors(0.3)})
    posture = pack.by_id("pay").posture
    again = SC.build([f("a")], [PAY], now_epoch=NOW,
                     factors_by_app={"pay": factors(0.3)},
                     previous_posture={"pay": float(posture)})
    assert again.by_id("pay").trend.render() == "unchanged month-on-month"


# ── the grade comes from the published model, or is withheld ───────────────

def test_the_grade_comes_from_the_risk_model_not_from_finding_counts():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW,
                    factors_by_app={"pay": factors(0.0)})
    card = pack.by_id("pay")
    assert card.posture == 100 and card.grade == "A"


def test_no_factors_means_no_grade_and_says_why():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW)
    card = pack.by_id("pay")
    assert card.grade is None
    assert "published model" in card.grade_withheld
    assert card.grade_withheld in card.caveats()


def test_a_refused_composite_withholds_the_grade_rather_than_guessing():
    thin = [R.FactorValue(R.FINDINGS, 1.0, "only one factor")]
    pack = SC.build([f("a")], [PAY], now_epoch=NOW, factors_by_app={"pay": thin})
    card = pack.by_id("pay")
    assert card.grade is None and card.posture is None
    assert "not a composite" in card.grade_withheld


# ── exceptions are segregated, never hidden (OW2-SC-008) ───────────────────

def test_excepted_findings_are_counted_apart_from_the_open_totals():
    findings = [f("a", "CRITICAL"), f("b", "CRITICAL")]
    pack = SC.build(findings, [PAY], now_epoch=NOW, excepted_keys={"b"})
    card = pack.by_id("pay")
    assert card.open_critical == 1, "the excepted one is not in the open count"
    assert card.excepted == 1
    assert card.findings_total == 2, "and it is not dropped either"


def test_the_excepted_count_is_explained_in_the_caveats():
    pack = SC.build([f("a"), f("b")], [PAY], now_epoch=NOW, excepted_keys={"b"})
    assert any("counted separately" in c for c in pack.by_id("pay").caveats())


def test_an_exception_cannot_improve_the_open_counts_invisibly():
    plain = SC.build([f("a", "CRITICAL")], [PAY], now_epoch=NOW).by_id("pay")
    with_exc = SC.build([f("a", "CRITICAL")], [PAY], now_epoch=NOW,
                        excepted_keys={"a"}).by_id("pay")
    assert plain.open_critical == 1 and with_exc.open_critical == 0
    assert with_exc.excepted == 1, "the drop must be accounted for, not silent"


# ── R-16: segregated from the open totals, never from the SLA clock ─────────

def test_r16_an_excepted_breach_is_a_deferred_breach_on_the_scorecard():
    """One CRITICAL first seen 200 days ago (15-day SLA), under a waiver approved on
    day 1 that has not expired -- the hub passes the waiver as BOTH the excepted key
    and the exception window. The scorecard dropped excepted findings before the SLA
    clock ran, so the closure rate had nothing to consider and KRA-G read zero."""
    now = T0 + 200 * DAY
    findings = [f("k1", "CRITICAL", first=T0)]
    pack = SC.build(findings, [PAY], now_epoch=now,
                    exception_windows={"k1": [(T0 + 1 * DAY, now + 30 * DAY)]},
                    excepted_keys={"k1"})
    card = pack.by_id("pay")
    assert card.open_critical == 0 and card.excepted == 1, "still segregated"
    assert card.closure.considered == 1, "but still on the clock"
    assert card.closure.deferred_breaches == 1
    assert "held off the books by a live exception" in card.sla_line()
    assert "No CRITICAL findings" not in card.sla_line()
    kra_g = aws_kra.closure_kras(card.closure)[2]
    assert kra_g.definition.id == "KRA-G" and kra_g.value == 1.0
    assert kra_g.verdict == aws_kra.NOT_MET
    assert card.to_dict()["sla"]["deferred_breaches"] == 1


def test_r16_an_excepted_closure_saved_by_the_pause_is_exception_assisted():
    """KRA-F's half of the same defect: a CRITICAL closed on day 200 inside an approved
    exception, with the waiver passed as an excepted key too."""
    findings = [f("c1", "CRITICAL", resolved=T0 + 200 * DAY)]
    card = SC.build(findings, [PAY], now_epoch=T0 + 300 * DAY,
                    exception_windows={"c1": [(T0 + 5 * DAY, T0 + 195 * DAY)]},
                    excepted_keys={"c1"}).by_id("pay")
    assert card.excepted == 1
    assert card.closure.considered == 1 and card.closure.exception_assisted == 1
    assert "Unadjusted, the rate is 0.0%" in card.sla_line()


def test_r16_the_clock_matches_aws_sla_whether_or_not_a_finding_is_excepted():
    """Segregation is a presentation of the open totals; it must not move a number
    aws_sla computes from the same findings and windows."""
    now = T0 + 200 * DAY
    findings = [f("k1", "CRITICAL", first=T0), f("k2", "CRITICAL", first=T0 + 190 * DAY),
                f("k3", "CRITICAL", resolved=T0 + 10 * DAY)]
    windows = {"k1": [(T0 + 1 * DAY, now + 30 * DAY)]}
    direct = S.closure_rate(
        [S.evaluate(x, now, S.SlaPolicy(), windows.get(x["finding_key"], ()))
         for x in findings], "CRITICAL")
    assert direct.considered == 3 and direct.deferred_breaches == 1, "a non-vacuous rate"
    for excepted in (set(), {"k1"}, {"k1", "k2", "k3"}):
        card = SC.build(findings, [PAY], now_epoch=now, exception_windows=windows,
                        excepted_keys=excepted).by_id("pay")
        assert card.closure == direct, excepted


def test_r16_the_caveat_says_excepted_findings_stay_on_the_clock():
    card = SC.build([f("a"), f("b")], [PAY], now_epoch=NOW,
                    excepted_keys={"b"}).by_id("pay")
    assert any("still count in the closure rate" in c for c in card.caveats())


# ── declared truncation on the finding list ────────────────────────────────

def test_the_finding_list_declares_its_own_cap():
    findings = [f("k%02d" % i, "HIGH") for i in range(25)]
    card = SC.build(findings, [PAY], now_epoch=NOW).by_id("pay")
    assert len(card.top_findings) == SC.TOP_FINDINGS
    assert card.top_findings_total == 25
    assert card.top_findings_truncated
    assert any("Showing 10 of 25" in c for c in card.caveats())


def test_a_short_list_is_not_reported_as_truncated():
    card = SC.build([f("a")], [PAY], now_epoch=NOW).by_id("pay")
    assert not card.top_findings_truncated
    assert not any("Showing" in c for c in card.caveats())


def test_critical_findings_lead_the_list():
    findings = [f("z", "HIGH"), f("a", "CRITICAL")]
    card = SC.build(findings, [PAY], now_epoch=NOW).by_id("pay")
    assert card.top_findings[0] == "a"


# ── KRA metrics ride along, with their own honesty ─────────────────────────

def test_exposure_with_an_unreadable_region_is_not_established():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW,
                    exposure_by_app={"pay": (0, 3)})
    m = pack.by_id("pay").exposure
    assert m.verdict == aws_kra.NOT_ESTABLISHED
    assert m.value == 0.0


def test_full_mfa_over_a_partial_user_list_is_not_established():
    pack = SC.build([f("a")], [PAY], now_epoch=NOW,
                    mfa_by_app={"pay": (40, 40, 10)})
    m = pack.by_id("pay").mfa
    assert m.value == 100.0
    assert m.verdict == aws_kra.NOT_ESTABLISHED


def test_absent_kra_inputs_produce_no_metric_rather_than_a_zero():
    card = SC.build([f("a")], [PAY], now_epoch=NOW).by_id("pay")
    assert card.exposure is None and card.mfa is None
    assert card.to_dict()["kras"] == []


# ── reproducibility and export ─────────────────────────────────────────────

def test_a_pack_is_a_pure_function_of_its_inputs():
    args = dict(now_epoch=NOW, factors_by_app={"pay": factors()},
                assets_by_app={"pay": 100})
    a = SC.build([f("a")], [PAY], **args)
    b = SC.build([f("a")], [PAY], **args)
    assert a.to_dict() == b.to_dict(), (
        "an owner disputing a grade must be able to have it recomputed")


def test_the_export_carries_coverage_beside_the_scorecards():
    d = SC.build([f("a"), f("o", account="9" * 12)], [PAY], now_epoch=NOW).to_dict()
    assert d["coverage"]["pct"] == 50.0
    assert d["coverage"]["complete"] is False
    assert d["headline"]
    assert len(d["scorecards"]) == 2


def test_every_scorecard_exports_its_caveats():
    d = SC.build([f("a")], [PAY], now_epoch=NOW).to_dict()
    assert d["scorecards"][0]["caveats"], (
        "no grade, no rank and no trend here -- all three must be stated")


def test_an_empty_estate_does_not_claim_completeness():
    pack = SC.build([], [PAY], now_epoch=NOW)
    assert pack.coverage.total == 0
    assert not pack.coverage.complete
    assert pack.applications == ()


# ── an exception belongs to one account (adversarial review 2026-11-22) ──────

def test_an_exception_in_one_account_does_not_except_the_same_key_in_another():
    """`PERIM-01|only-trusted-identities` is the same key in every account. A waiver
    approved in 111 (PAY's account) must not take the open CRITICAL of 222 (ANA's) out
    of ANA's open count."""
    both = [f("k", "CRITICAL", account="111111111111"),
            f("k", "CRITICAL", account="222222222222")]
    pack = SC.build(both, [PAY, ANA], now_epoch=NOW,
                    excepted_keys={("111111111111", "k")})
    pay, ana = pack.by_id("pay"), pack.by_id("ana")
    assert (pay.open_critical, pay.excepted) == (0, 1), "PAY's is excepted"
    assert (ana.open_critical, ana.excepted) == (1, 0), "ANA's is open: nobody approved it"
    assert ana.top_findings == ("k",)


def test_an_exception_window_in_one_account_does_not_pause_another_accounts_clock():
    now = T0 + 200 * DAY
    both = [f("k", "CRITICAL", account="111111111111"),
            f("k", "CRITICAL", account="222222222222")]
    pack = SC.build(both, [PAY, ANA], now_epoch=now,
                    exception_windows={("111111111111", "k"): [(T0 + 1 * DAY, now + 30 * DAY)]})
    assert pack.by_id("pay").closure.deferred_breaches == 1
    assert pack.by_id("ana").closure.deferred_breaches == 0, \
        "222 has no exception: its breach is a plain breach, not a deferred one"


def test_a_bare_key_still_excepts_for_a_caller_with_one_accounts_findings():
    card = SC.build([f("k", "CRITICAL")], [PAY], now_epoch=NOW,
                    excepted_keys={"k"}).by_id("pay")
    assert card.open_critical == 0 and card.excepted == 1
