"""GET /org/cloudrisk: the CloudRisk Score, the composite risk model over the estate.

WHAT THIS IS
------------
`aws_riskscore` (docs/RISK_MODEL.md) graded applications and nothing else. The Overview
asked for one number for the whole estate, and the honest way to give one is to hand the
SAME model the estate's inputs, not to write a second score beside it. So the route does
no arithmetic of its own, and `test_the_estate_score_is_the_engines_own` pins that.

THE WAYS IT COULD LIE, EACH PINNED BELOW
----------------------------------------
  * an estate nobody scanned scoring 0 (the best possible risk)
  * a stored scan the lifecycle store never recorded reading as "no open findings"
  * no vulnerability data reading as "nothing exploitable"
  * an unscanned account dropped from the list, so the estate looks fully covered
  * criticality, which only an application declares, defaulted to the bottom of the scale
  * another workspace's accounts moving this one's score
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_api
from hub.cnapp_api import Principal

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI,
                                reason="fastapi not installed")

from engine import aws_factors, aws_riskscore  # noqa: E402
from store import aws_state  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402

SUPER = Principal(subject="root", is_superadmin=True)
T0 = 1_700_000_000
NOW = T0 + 86_400
A1, A2, A3 = "111111111111", "222222222222", "333333333333"
WS, OTHER = "ws-a", "ws-b"

PATH_LIVE = {"entry": "internet", "terminal": "bucket", "terminal_kind": "data",
             "nodes": ["internet", "i-1", "bucket"], "conditioned": False, "kev": False,
             "direct_public_crown": False, "score": 80, "severity": "CRITICAL",
             "factors": {"exposure": 0.9}}
PATH_KEV = {**PATH_LIVE, "kev": True}
PATH_IF = {**PATH_LIVE, "conditioned": True, "factors": {"exposure": 1.0}}


def _svc(with_state=True):
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be) if with_state else None,
        workspaces=WorkspaceStore(reg._be), clock=lambda: NOW)
    _client(svc)                       # creates the two workspaces an account binds to
    return svc


def _client(svc, principal=SUPER):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))
    for ws in (WS, OTHER):
        c.post("/workspaces", json={"workspace_id": ws, "name": ws})
    return c


def _account(svc, acct, ws=WS):
    svc.registry.upsert_account(acct, now_epoch=T0)
    svc.registry.set_onboarding_status(acct, "active", T0)
    svc.registry.bind_account(acct, ws, T0)


def _scan(svc, acct, *, findings=(), paths=(), graph=True, scores=(70.0,), lifecycle=True):
    """A stored scan: the payload the hub serves, and (unless ``lifecycle`` is False) the
    scan rows and open findings the lifecycle store keeps for it."""
    svc.results.put(acct, {"account": acct, "region": "us-east-1", "posture_score": scores[-1],
                           "graph": {"nodes": 3, "edges": 2} if graph else None,
                           "attack_paths": list(paths), "finding_catalog": []})
    if not lifecycle:
        return
    for i, score in enumerate(scores):
        svc.state.record_scan(acct, f"{acct}-s{i}", aws_state.make_scan_ts(T0 + i * 3600),
                              score, {})
    for i, sev in enumerate(findings):
        svc.state._be.execute(
            "INSERT INTO findings(account, finding_key, region, check_id, section, "
            "resource, message, severity, result_status, status, first_seen_epoch, "
            "first_seen_iso, last_seen_epoch, last_seen_iso, resolved_epoch, "
            "last_scan_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (acct, f"k{i}", "global", "IAM-01", "IAM", f"arn:r{i}", "m", sev, "FAIL",
             "open", T0, "i", T0, "i", None, f"{acct}-s0"))


def _vuln(svc, acct, cve, *, kev=False, epss=0.01):
    svc.state.upsert_ingested_vuln({
        "account": acct, "node_id": "i-1", "cve": cve, "kev": kev, "epss": epss,
        "severity": "HIGH", "last_seen_epoch": T0, "sources": ["sbom"]})


def _get(svc, ws=WS):
    r = _client(svc).get("/org/cloudrisk", headers={"X-Workspace-Id": ws})
    assert r.status_code == 200, r.text
    return r.json()


def _factor(d, key):
    return [f for f in d["factors"] if f["key"] == key][0]


# ── nothing measured is not a low risk ──────────────────────────────────────

def test_an_estate_with_no_account_is_refused_not_scored_zero():
    d = _get(_svc())
    assert d["score"]["refused"] and d["score"]["risk"] is None
    assert d["accounts"] == [] and d["coverage"]["accounts_active"] == 0
    assert "no completed scan" in _factor(d, "findings")["reason"]
    assert d["signals"] == {"open_findings": None, "vulnerabilities": None,
                            "attack_paths": None}


def test_an_unscanned_account_is_listed_and_counted_never_scored():
    svc = _svc()
    _account(svc, A1)
    d = _get(svc)
    assert d["score"]["risk"] is None
    assert d["coverage"]["accounts_without_scan"] == 1
    assert d["accounts"] == [{"account": A1, "scanned": False, "risk": None, "grade": None,
                              "refused": True, "weight_coverage_pct": None,
                              "reason": "No completed scan."}]


def test_a_scan_the_lifecycle_store_never_recorded_has_no_findings_factor():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, lifecycle=False)
    d = _get(svc)
    f = _factor(d, "findings")
    assert not f["available"] and f["value"] is None
    assert "unknown rather than zero" in f["reason"]
    # exposure alone is 21% of the model: below the floor, so no number is published
    assert d["score"]["refused"] and d["score"]["risk"] is None
    assert d["signals"]["open_findings"] is None
    assert d["coverage"]["accounts_with_findings"] == 0


def test_a_hub_with_no_state_store_refuses_rather_than_scores():
    svc = _svc(with_state=False)
    _account(svc, A1)
    svc.results.put(A1, {"account": A1, "graph": {"nodes": 1}, "attack_paths": []})
    d = _get(svc)
    assert d["score"]["refused"] and not _factor(d, "findings")["available"]


def test_no_vulnerability_data_excludes_exploitability_rather_than_scoring_it_zero():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["HIGH"])
    d = _get(svc)
    f = _factor(d, "exploitability")
    assert not f["available"] and "not the same as nothing being exploitable" in f["reason"]
    assert d["signals"]["vulnerabilities"] is None
    assert "exploitability" in [e["factor"] for e in d["score"]["excluded"]]


def test_criticality_is_never_assumed_for_an_estate_or_an_account():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["HIGH"])
    d = _get(svc)
    f = _factor(d, "criticality")
    assert not f["available"] and "declared per application" in f["reason"]
    assert d["score"]["weight_coverage_pct"] < 100


# ── what it does score ──────────────────────────────────────────────────────

def test_the_estate_score_is_the_engines_own():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["CRITICAL", "HIGH"], paths=[PATH_LIVE], scores=(90.0, 80.0))
    _vuln(svc, A1, "CVE-2024-0001", kev=True, epss=0.9)
    d = _get(svc)
    findings = [{"severity": "CRITICAL"}, {"severity": "HIGH"}]
    trend = [{"ts_epoch": 1, "posture_score": 90.0}, {"ts_epoch": 2, "posture_score": 80.0}]
    want = aws_riskscore.score([
        aws_factors.findings_factor(findings),
        aws_factors.exploitability_factor([{"kev": True, "epss": 0.9}]),
        aws_factors.exposure_factor([PATH_LIVE]),
        aws_riskscore.FactorValue(aws_riskscore.CRITICALITY, None, reason="x"),
        aws_factors.hygiene_factor(trend)], scope="estate")
    assert d["score"]["risk"] == want.risk and d["score"]["grade"] == want.grade
    assert d["score"]["model_version"] == aws_riskscore.RiskModel().version
    assert _factor(d, "findings")["value"] == 0.13
    assert _factor(d, "exploitability")["value"] == 1.0
    assert _factor(d, "exposure")["value"] == 0.9
    assert _factor(d, "hygiene")["value"] == 0.5
    assert round(sum(f["points"] for f in d["factors"] if f["points"] is not None), 1) \
        == round(d["score"]["raw_risk"], 1)


def test_the_signals_count_what_the_factors_weighed():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["CRITICAL", "CRITICAL", "LOW"], paths=[PATH_LIVE, PATH_IF])
    _vuln(svc, A1, "CVE-2024-0001", kev=True)
    _vuln(svc, A1, "CVE-2024-0002", epss=0.7)
    _vuln(svc, A1, "CVE-2024-0003", epss=0.1)
    s = _get(svc)["signals"]
    assert s["open_findings"] == {"CRITICAL": 2, "HIGH": 0, "MEDIUM": 0, "LOW": 1}
    assert s["vulnerabilities"] == {"known": 3, "kev_listed": 1, "exploitable": 2,
                                    "epss_exploitable_at": 0.5, "lower_bound": False}
    assert s["attack_paths"] == {"stored": 2, "unconditioned": 1, "lower_bound": False}


def test_a_conditioned_path_does_not_carry_the_exposure_factor():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["LOW"], paths=[PATH_IF])
    assert _factor(_get(svc), "exposure")["value"] == 0.0


def test_a_kev_path_to_data_trips_the_gate_and_says_why():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["LOW"], paths=[PATH_KEV])
    g = _get(svc)["exposure_gate"]
    assert g["tripped"] and "KEV-listed" in g["reason"]


def test_a_cut_path_list_is_declared_a_lower_bound():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["LOW"], paths=[PATH_LIVE])
    svc.results.get_latest(A1)["caveats"] = ["The ranked attack paths may be partial."]
    assert _get(svc)["signals"]["attack_paths"]["lower_bound"] is True


# ── per account, and across workspaces ──────────────────────────────────────

def test_accounts_are_scored_one_by_one_the_riskiest_first():
    svc = _svc()
    for a in (A1, A2, A3):
        _account(svc, a)
    _scan(svc, A1, findings=["LOW"])
    _scan(svc, A2, findings=["CRITICAL"] * 10, paths=[PATH_LIVE])
    d = _get(svc)
    assert [r["account"] for r in d["accounts"]] == [A2, A1, A3]
    assert d["accounts"][0]["risk"] > d["accounts"][1]["risk"]
    assert d["accounts"][0]["top_factor"]["factor"] == "findings"
    assert d["accounts"][2]["scanned"] is False
    c = d["coverage"]
    assert (c["accounts_active"], c["accounts_scanned"], c["accounts_scored"],
            c["accounts_without_scan"]) == (3, 2, 2, 1)
    assert c["accounts_in_worst_band"] == sum(
        1 for r in d["accounts"] if r["grade"] == d["worst_band"])
    assert d["accounts_total"] == 3 and d["accounts_truncated"] is False


def test_another_workspaces_account_does_not_move_this_score():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["LOW"])
    before = _get(svc)
    _account(svc, A2, ws=OTHER)
    _scan(svc, A2, findings=["CRITICAL"] * 20, paths=[PATH_KEV])
    after = _get(svc)
    assert after["score"] == before["score"] and after["accounts"] == before["accounts"]
    assert [r["account"] for r in _get(svc, OTHER)["accounts"]] == [A2]


def test_an_auditor_may_read_it_and_a_non_member_may_not():
    svc = _svc()
    _account(svc, A1)
    _scan(svc, A1, findings=["LOW"])
    hdr = {"X-Workspace-Id": WS}
    auditor = Principal(subject="al", memberships={WS: "auditor"})
    assert _client(svc, auditor).get("/org/cloudrisk", headers=hdr).status_code == 200
    stranger = Principal(subject="st", memberships={OTHER: "admin"})
    assert _client(svc, stranger).get("/org/cloudrisk", headers=hdr).status_code in (403, 404)


# ── the published model travels with the number ─────────────────────────────

def test_the_bands_are_the_models_and_cover_the_scale_once():
    d = _get(_svc())
    model = aws_riskscore.RiskModel()
    assert [b["grade"] for b in d["bands"]] == [g for g, _ in model.bands]
    assert d["bands"][0]["risk_from"] == 0 and d["bands"][-1]["risk_to"] == 100
    for lo, hi in zip(d["bands"], d["bands"][1:]):
        assert hi["risk_from"] == lo["risk_to"] + 1
    for risk in range(0, 101):
        band = [b["grade"] for b in d["bands"] if b["risk_from"] <= risk <= b["risk_to"]]
        assert band == [model.band(100.0 - risk)], risk
    assert d["worst_band"] == model.bands[-1][0]


def test_the_methodology_and_its_saturation_points_are_served():
    m = _get(_svc())["methodology"]
    assert m["model_version"] == aws_riskscore.RiskModel().version
    assert m["saturation"] == aws_factors.saturation_points()
    assert [f["key"] for f in m["factors"]] == list(aws_riskscore.FACTOR_KEYS)
