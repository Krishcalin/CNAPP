"""GET /scorecards — FR-2 reaching the console, and what it honestly cannot say yet.

WHAT THIS CLOSES
----------------
aws_scorecard assembled a portfolio pack from four modules and nothing called it.
This is the route, and it is deliberately the last of the four wirings rather than
the first: a scorecard is only worth serving once attribution, SLA and the
exception segregation underneath it are real.

WHAT IT CANNOT SAY YET, AND WHY THAT IS THE POINT
--------------------------------------------------
Three inputs are genuinely absent today, and the pack withholds each with a stated
reason rather than defaulting it:

  * no risk factors per application  -> every grade is WITHHELD
  * no asset counts per application  -> peer rank is WITHHELD (OW2-SC-004)
  * no prior period                  -> no trend, not "0% change"

`test_the_pack_withholds_what_it_cannot_measure` pins all three. A future commit
that wires live factors should turn grades ON and that test should be updated
deliberately; what must never happen is a grade appearing because someone defaulted
a missing factor to zero.

WHAT IS REAL
------------
Attribution and its coverage, open counts, the closure rate with its D4 exception
pairing, and OW2-SC-008 segregation driven by live waivers — one approval both
excepts the finding and pauses its clock, which is the same decision having both
of its effects.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_api
from hub.cnapp_api import Principal

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI,
                                reason="fastapi not installed")

from store import aws_state  # noqa: E402
from hub import cnapp_application  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402

SUPER = Principal(subject="root", is_superadmin=True)
DAY = 86_400
T0 = 1_700_000_000
NOW = T0 + 90 * DAY
ACCT = "111111111111"
WS = "ws-a"


def _svc(with_registry=True, with_state=True):
    reg = AccountRegistry.open(":memory:")
    st = aws_state.StateStore(reg._be) if with_state else None
    return PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x", state=st,
        workspaces=WorkspaceStore(reg._be),
        applications=(cnapp_application.ApplicationStore(reg._be)
                      if with_registry else None),
        clock=lambda: NOW)


def _client(svc):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: SUPER))


def _hdr():
    return {"X-Workspace-Id": WS}


def _seed(svc, findings):
    """Put an active account and some findings in front of the assembler."""
    c = _client(svc)
    c.post("/workspaces", json={"workspace_id": WS, "name": WS})
    svc.registry.upsert_account(ACCT, now_epoch=T0)
    svc.registry.set_onboarding_status(ACCT, "active", T0)
    # No bare try/except here: the first draft swallowed a failing bind and every
    # test then asserted against an empty pack for the wrong reason.
    svc.registry.bind_account(ACCT, WS, T0)
    be = svc.state._be
    for f in findings:
        be.execute(
            "INSERT INTO findings(account, finding_key, region, check_id, section, "
            "resource, message, severity, result_status, status, first_seen_epoch, "
            "first_seen_iso, last_seen_epoch, last_seen_iso, resolved_epoch, "
            "last_scan_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ACCT, f["k"], "global", f.get("check", "IAM-01"), "IAM",
             f.get("resource", "arn:" + f["k"]), "m", f["sev"], "FAIL",
             f.get("status", "open"), f.get("first", T0), "i",
             f.get("first", T0), "i", f.get("resolved"), "s1"))
    return c


def _app(c, **kw):
    body = {"name": "Payments", "owner": "team-pay", "criticality": "high",
            "accounts": [ACCT], **kw}
    r = c.post("/applications", json=body, headers=_hdr())
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ── the route serves a pack ─────────────────────────────────────────────────

def test_the_pack_attributes_findings_to_an_application():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "CRITICAL"}, {"k": "b", "sev": "HIGH"}])
    _app(c)
    d = c.get("/scorecards", headers=_hdr()).json()
    card = [s for s in d["scorecards"] if s["name"] == "Payments"][0]
    assert card["open_critical"] == 1 and card["open_high"] == 1
    assert card["owner"] == "team-pay"


def test_the_pack_states_its_coverage_beside_the_scorecards():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    _app(c)
    d = c.get("/scorecards", headers=_hdr()).json()
    assert d["coverage"]["pct"] == 100.0
    assert d["headline"]


def test_findings_no_application_claims_get_an_unowned_row():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    # An application that matches nothing in this account.
    c.post("/applications", json={"name": "Other", "owner": "t",
                                  "criticality": "high",
                                  "accounts": ["222222222222"]}, headers=_hdr())
    d = c.get("/scorecards", headers=_hdr()).json()
    unowned = [s for s in d["scorecards"] if s["app_id"] == "__unattributed__"]
    assert unowned and unowned[0]["findings_total"] == 1
    assert unowned[0]["owner"] == ""
    assert d["coverage"]["complete"] is False


# ── what it honestly cannot say yet ────────────────────────────────────────

def test_the_pack_withholds_what_it_cannot_measure():
    """Live factors are wired now, so the REASON changed and the answer did not.

    An account with findings and a declared criticality but no graph, no ingested
    vulnerabilities and no posture history has 47% of the model measured -- below
    the 50% floor -- so the composite is refused rather than published. Updated
    deliberately when factors were wired, which is what the previous version of
    this test asked for.
    """
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    _app(c)
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["name"] == "Payments"][0]

    assert card["grade"] is None and card["posture"] is None
    assert "not a composite" in card["grade_withheld"]
    assert "47%" in card["grade_withheld"], "findings + criticality only"

    assert card["rank"] is None
    assert "by size, not by security" in card["rank_withheld"]

    assert card["trend"] is None
    assert any("first scorecard" in c_ for c_ in card["caveats"])


def test_an_unscanned_account_does_not_score_exposure_as_a_measured_zero():
    """The false zero this wiring nearly shipped.

    aws_factors reads `paths=[]` as "the graph was built and found nothing" and
    `paths=None` as "no graph exists". Passing [] for an account that was never
    scanned scored exposure a measured 0.0, which pushed weight coverage over the
    floor and produced a grade of B built on a fact nobody established.
    """
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    _app(c)
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["name"] == "Payments"][0]
    assert card["grade"] is None, (
        "no scan result means no graph means exposure is unmeasured, not zero")


# ── OW2-SC-008: a live waiver segregates AND pauses ────────────────────────

def test_a_waiver_segregates_the_finding_without_hiding_it():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "CRITICAL"}, {"k": "b", "sev": "CRITICAL"}])
    _app(c)
    svc.state._be.execute(
        "INSERT INTO waivers(match_type, finding_key, account, region, approver, "
        "reason, created_epoch, expires_epoch, revoked) "
        "VALUES('exact', 'b', ?, '*', 'ciso', 'vendor patch pending', ?, ?, 0)",
        (ACCT, T0, NOW + 30 * DAY))

    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["name"] == "Payments"][0]
    assert card["open_critical"] == 1, "the excepted one leaves the open count"
    assert card["excepted"] == 1, "and is reported in its own field"
    assert card["findings_total"] == 2, "and is not dropped"
    assert any("counted separately" in x for x in card["caveats"])


def test_a_revoked_waiver_does_not_except_anything():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "CRITICAL"}])
    _app(c)
    svc.state._be.execute(
        "INSERT INTO waivers(match_type, finding_key, account, region, approver, "
        "reason, created_epoch, expires_epoch, revoked) "
        "VALUES('exact', 'a', ?, '*', 'ciso', 'r', ?, ?, 1)",
        (ACCT, T0, NOW + 30 * DAY))
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["name"] == "Payments"][0]
    assert card["excepted"] == 0 and card["open_critical"] == 1


# ── the closure rate needs closed findings, and gets them ──────────────────

def test_a_closed_finding_is_counted_so_the_rate_is_not_a_false_zero():
    """open_findings alone would report 0% closure for a team that closed
    everything -- wrong in the pessimistic direction, and equally wrong."""
    svc = _svc()
    c = _seed(svc, [{"k": "c1", "sev": "CRITICAL", "status": "resolved",
                     "resolved": T0 + 3 * DAY}])
    _app(c)
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["name"] == "Payments"][0]
    assert card["sla"]["considered"] == 1
    assert card["sla"]["pct"] == 100.0


def test_the_sla_line_never_reports_a_rate_without_its_approvals():
    svc = _svc()
    c = _seed(svc, [{"k": "c1", "sev": "CRITICAL", "status": "resolved",
                     "resolved": T0 + 200 * DAY}])
    _app(c)
    svc.state._be.execute(
        "INSERT INTO waivers(match_type, finding_key, account, region, approver, "
        "reason, created_epoch, expires_epoch, revoked) "
        "VALUES('exact', 'c1', ?, '*', 'ciso', 'vendor patch pending', ?, ?, 0)",
        (ACCT, T0 + 5 * DAY, NOW + 365 * DAY))
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["name"] == "Payments"][0]
    # The waiver both excepts it and pauses its clock: one approval, both effects.
    # This used to accept `considered == 0` as an alternative, which was R-16 itself:
    # the excepted finding never reached the clock, so the line had nothing to pair.
    assert card["excepted"] == 1
    assert card["sla"]["considered"] == 1 and card["sla"]["exception_assisted"] == 1
    assert "only because an approved exception paused the clock" in card["sla_line"]


def test_r16_a_waived_open_breach_reaches_the_scorecard_as_a_deferred_breach():
    """The hub feeds one active waiver as both the excepted key and the exception
    window. A CRITICAL open for 200 days under a waiver approved the day after it was
    found is a breach held off the books; the scorecard reported 'No CRITICAL findings
    with an SLA policy in scope'."""
    svc = _svc()
    c = _seed(svc, [{"k": "w1", "sev": "CRITICAL", "first": NOW - 200 * DAY}])
    _app(c)
    svc.state._be.execute(
        "INSERT INTO waivers(match_type, finding_key, account, region, approver, "
        "reason, created_epoch, expires_epoch, revoked) "
        "VALUES('exact', 'w1', ?, '*', 'ciso', 'vendor patch pending', ?, ?, 0)",
        (ACCT, NOW - 199 * DAY, NOW + 30 * DAY))
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["name"] == "Payments"][0]
    assert card["open_critical"] == 0 and card["excepted"] == 1, "segregated"
    assert card["sla"]["considered"] == 1, "and still on the clock"
    assert card["sla"]["deferred_breaches"] == 1
    assert "held off the books by a live exception" in card["sla_line"]


def test_findings_for_period_returns_open_plus_resolved_since():
    svc = _svc()
    _seed(svc, [{"k": "open1", "sev": "HIGH"},
                {"k": "old", "sev": "HIGH", "status": "resolved",
                 "resolved": T0 + 1 * DAY},
                {"k": "recent", "sev": "HIGH", "status": "resolved",
                 "resolved": T0 + 80 * DAY}])
    keys = {r["finding_key"] for r in
            svc.state.findings_for_period(ACCT, since_epoch=T0 + 30 * DAY)}
    assert keys == {"open1", "recent"}, "the old closure is outside the window"
    allk = {r["finding_key"] for r in svc.state.findings_for_period(ACCT)}
    assert allk == {"open1", "old", "recent"}


# ── RBAC and availability ──────────────────────────────────────────────────

def test_a_viewer_can_read_a_scorecard():
    """An owner reading their own grade should not need write access."""
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    _app(c)
    viewer = Principal(subject="v", memberships={WS: "viewer"})
    vc = TestClient(cnapp_api.create_app(svc, current_principal=lambda: viewer))
    assert vc.get("/scorecards", headers=_hdr()).status_code == 200


def test_the_route_501s_without_the_registry_rather_than_returning_an_empty_pack():
    """An empty pack and an absent feature look identical to a console. They must
    not."""
    svc = _svc(with_registry=False)
    c = _client(svc)
    c.post("/workspaces", json={"workspace_id": WS, "name": WS})
    r = c.get("/scorecards", headers=_hdr())
    assert r.status_code == 501
    assert "application registry" in r.text


def test_the_pack_is_reproducible():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    _app(c)
    a = c.get("/scorecards", headers=_hdr()).json()
    b = c.get("/scorecards", headers=_hdr()).json()
    assert a == b


# ── the findings behind a card ───────────────────────────────────────────────

def test_an_applications_findings_are_the_ones_its_card_counts():
    """A card that says two open findings opens a list of exactly those two."""
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "CRITICAL"}, {"k": "b", "sev": "HIGH"},
                    {"k": "c", "sev": "LOW", "status": "resolved", "resolved": T0 + DAY}])
    app_id = _app(c)
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["app_id"] == app_id][0]
    d = c.get(f"/scorecards/{app_id}/findings", headers=_hdr()).json()
    assert d["app"]["name"] == "Payments" and d["app"]["owner"] == "team-pay"
    assert (card["open_critical"], card["open_high"]) == (1, 1)
    assert d["counts"] == {"total": 3, "open": 2, "excepted": 0, "excepted_open": 0,
                           "resolved": 1, "open_by_severity": {"CRITICAL": 1, "HIGH": 1}}
    # open first, worst first; the resolved one is still listed, last
    assert [(f["key"], f["open"]) for f in d["findings"]] == [
        (f"{ACCT}|a", True), (f"{ACCT}|b", True), (f"{ACCT}|c", False)]
    assert d["findings_total"] == 3 and d["findings_truncated"] is False


def test_each_finding_says_why_it_belongs_to_the_application():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    d = c.get(f"/scorecards/{_app(c)}/findings", headers=_hdr()).json()
    f = d["findings"][0]
    assert f["rule"] == "account" and f["basis"]
    assert (f["account"], f["check_id"], f["resource"], f["message"]) == (ACCT, "IAM-01", "arn:a", "m")
    assert d["by_rule"] == {"account": 1}


def test_a_checks_write_up_is_sent_once_and_is_the_products_own():
    from engine import aws_finding_detail
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}, {"k": "b", "sev": "HIGH"}])
    d = c.get(f"/scorecards/{_app(c)}/findings", headers=_hdr()).json()
    assert list(d["checks"]) == ["IAM-01"]
    assert d["checks"]["IAM-01"]["risk"] == aws_finding_detail.get_detail("IAM-01")["risk"]
    assert d["checks"]["IAM-01"]["steps"] and d["checks"]["IAM-01"]["compliance"]


def test_the_unattributed_bucket_lists_what_no_application_claims():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "CRITICAL"}])
    d = c.get("/scorecards/__unattributed__/findings", headers=_hdr()).json()
    assert d["app"]["name"] is None and d["counts"]["total"] == 1
    assert d["findings"][0]["rule"] == "none"


def test_an_unknown_application_is_404_not_an_empty_list():
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    assert c.get("/scorecards/app-nope/findings", headers=_hdr()).status_code == 404


def test_another_workspaces_application_is_not_found_here():
    """An application id is only an application in its own workspace."""
    svc = _svc()
    c = _seed(svc, [{"k": "a", "sev": "HIGH"}])
    app_id = _app(c)
    c.post("/workspaces", json={"workspace_id": "ws-b", "name": "ws-b"})
    assert c.get(f"/scorecards/{app_id}/findings",
                 headers={"X-Workspace-Id": "ws-b"}).status_code == 404


def test_findings_without_a_registry_are_501_like_the_pack():
    svc = _svc(with_registry=False)
    assert _client(svc).get("/scorecards/app-x/findings", headers=_hdr()).status_code == 501


# ── a waiver is one account's (adversarial review 2026-11-22) ────────────────

ACCT_B = "222222222222"
SAME_KEY = "PERIM-01|only-trusted-identities"


def _two_accounts_one_key(svc):
    """Two accounts in the workspace, each with the same-keyed open CRITICAL, one
    application per account, and a waiver approved in the FIRST account only."""
    c = _seed(svc, [{"k": SAME_KEY, "sev": "CRITICAL", "resource": "only-trusted-identities"}])
    svc.registry.upsert_account(ACCT_B, now_epoch=T0)
    svc.registry.set_onboarding_status(ACCT_B, "active", T0)
    svc.registry.bind_account(ACCT_B, WS, T0)
    svc.state._be.execute(
        "INSERT INTO findings(account, finding_key, region, check_id, section, "
        "resource, message, severity, result_status, status, first_seen_epoch, "
        "first_seen_iso, last_seen_epoch, last_seen_iso, resolved_epoch, "
        "last_scan_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ACCT_B, SAME_KEY, "global", "PERIM-01", "IAM", "only-trusted-identities", "m",
         "CRITICAL", "FAIL", "open", T0, "i", T0, "i", None, "s1"))
    a = _app(c, name="AppA", accounts=[ACCT])
    b = _app(c, name="AppB", accounts=[ACCT_B])
    svc.state._be.execute(
        "INSERT INTO waivers(match_type, finding_key, account, region, approver, "
        "reason, created_epoch, expires_epoch, revoked) "
        "VALUES('exact', ?, ?, '*', 'ciso', 'accepted for A', ?, ?, 0)",
        (SAME_KEY, ACCT, T0, NOW + 30 * DAY))
    return c, a, b


def test_a_waiver_in_one_account_does_not_except_the_same_key_in_another():
    svc = _svc()
    c, a, b = _two_accounts_one_key(svc)
    cards = {s["app_id"]: s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]}
    assert (cards[a]["open_critical"], cards[a]["excepted"]) == (0, 1), "A's is excepted"
    assert (cards[b]["open_critical"], cards[b]["excepted"]) == (1, 0), \
        "B's is open: nobody approved an exception for it"
    assert cards[b]["sla"]["deferred_breaches"] == 0, "and B's clock is not paused"
    page = c.get(f"/scorecards/{b}/findings", headers=_hdr()).json()
    assert page["counts"]["open"] == 1 and page["counts"]["excepted"] == 0
    assert [(f["open"], f["excepted"]) for f in page["findings"]] == [(True, False)]
    page_a = c.get(f"/scorecards/{a}/findings", headers=_hdr()).json()
    assert page_a["counts"]["open"] == 0 and page_a["counts"]["excepted"] == 1
    assert page_a["counts"]["excepted_open"] == 1


def test_the_card_and_its_findings_page_agree_on_excepted():
    """One resolved finding with a still-active waiver, one open finding. The card says
    one excepted (the exception's effect on the clock is in its closure rate); the page
    behind it said none."""
    svc = _svc()
    c = _seed(svc, [{"k": "done", "sev": "CRITICAL", "status": "resolved", "resolved": T0 + DAY},
                    {"k": "open", "sev": "HIGH"}])
    app_id = _app(c)
    svc.state._be.execute(
        "INSERT INTO waivers(match_type, finding_key, account, region, approver, "
        "reason, created_epoch, expires_epoch, revoked) "
        "VALUES('exact', 'done', ?, '*', 'ciso', 'r', ?, ?, 0)", (ACCT, T0, NOW + 30 * DAY))
    card = [s for s in c.get("/scorecards", headers=_hdr()).json()["scorecards"]
            if s["app_id"] == app_id][0]
    page = c.get(f"/scorecards/{app_id}/findings", headers=_hdr()).json()
    assert card["excepted"] == page["counts"]["excepted"] == 1
    assert page["counts"]["excepted_open"] == 0, "none of the open ones is set aside"
    assert card["open_high"] == page["counts"]["open_by_severity"]["HIGH"] == 1
