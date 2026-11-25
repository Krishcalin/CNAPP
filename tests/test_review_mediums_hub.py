"""Regressions for four MEDIUM findings of the 2026-11-09 adversarial review
(docs/reviews/2026-11-09-adversarial-review.md) in the hub, the worker and the store.

R-54  a hub-side sts:AssumeRole regression denied every account it touched, for good;
      ``health_due`` had no caller, so nothing ever looked at a denied account again.
R-55  the MUTATED fingerprint hashed the message, and messages carry ages, so an
      unchanged finding was "config drift" on every scan.
R-56  list routes took an unbounded, unvalidated ``limit``; ``?limit=-5`` returned all rows.
R-57  an ingest token could seed CVE rows against an account nobody had onboarded yet;
      they surfaced as findings in whichever workspace onboarded it.
"""
import hashlib
import os
import sqlite3
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.aws_graph import SecurityGraph
from hub import cnapp_api, cnapp_worker
from hub import cnapp_connectors as cc
from hub.cnapp_api import Principal
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from hub.cnapp_workspace import WorkspaceStore
from store import aws_state, aws_state_dialect, cnapp_backend

HUB = "arn:aws:iam::555000111222:role/CnappHubRole"
A, B, C = "111111111111", "222222222222", "333333333333"


# ═══════════════════════════════════════════════════════════════════════════════
# R-54 · a refusal the hub caused is not the customer's
# ═══════════════════════════════════════════════════════════════════════════════

class _Session:
    def __init__(self, acct):
        self.acct = acct

    def client(self, service, **k):
        acct = self.acct

        class C:
            def get_caller_identity(self):
                return {"Account": acct}
        return C()


def _refusal(code="AccessDenied"):
    e = RuntimeError("User: %s is not authorized to perform: sts:AssumeRole" % HUB)
    e.response = {"Error": {"Code": code, "Message": "not authorized"}}
    return e


def _runner(session, spec):
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    return types.SimpleNamespace(account=session.acct, region="us-east-1", graph=g,
                                 attack_paths=[], choke_points=[], results=[],
                                 _build_finding_catalog=lambda: [])


class _Clock:
    def __init__(self, t=1_000_000):
        self.t = t

    def __call__(self):
        self.t += 1
        return self.t


def _worker_svc(refuse):
    """A hub whose session factory refuses every account in ``refuse`` (a set, which a
    test may change later: the customer, or the hub, fixing its policy)."""
    reg = AccountRegistry.open(":memory:")
    clock = _Clock()

    def factory(aid):
        if aid in refuse:
            raise _refusal()
        return _Session(aid)
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn=HUB,
                          cfn_template_url="https://h/x.yaml",
                          secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "e",
                          session_factory=factory, scan_runner=_runner, clock=clock)
    for aid in (A, B, C):
        reg.upsert_account(aid, now_epoch=1)
        reg.set_onboarding_status(aid, "active", 1)
    return svc, reg, clock


def _status(reg, aid):
    return reg.get_account(aid)["onboarding_status"]


def test_r54_a_refusal_of_every_account_in_a_tick_denies_none():
    """THE DEFECT. The hub's own identity policy loses sts:AssumeRole: AWS answers
    AccessDenied for every account, byte-identical to a customer revoking the trust,
    and every account was set 'denied', which drops it from every future scan."""
    svc, reg, _ = _worker_svc(refuse={A, B, C})
    svc.trigger_scan([A, B, C])

    out = cnapp_worker.scheduler_tick(svc)

    assert [j["status"] for j in out["ran"]] == ["error"] * 3          # the jobs fail
    assert {_status(reg, a) for a in (A, B, C)} == {"active"}, (
        "a refusal that hit every account was blamed on the customers")
    assert out["refusals"]["hub_fault"] is True and out["refusals"]["denied"] == []
    (hub,) = reg.hub_health(cnapp_worker.HUB_ASSUME_ROLE)
    assert hub["status"] == "failing" and "hub" in hub["detail"]
    # still schedulable, so a later tick tries again
    assert svc.trigger_scan([A, B, C])


def test_r54_a_refusal_confirmed_by_a_second_account_denies_only_that_account():
    """The negative control: when another account's session is built and verified in
    the same drain, the hub's own side works and the refusal is the account's."""
    svc, reg, _ = _worker_svc(refuse={A})
    svc.trigger_scan([A, B])

    out = cnapp_worker.scheduler_tick(svc)

    assert _status(reg, A) == "denied" and _status(reg, B) == "active"
    assert out["refusals"] == {"hub_fault": False, "refused": [A], "denied": [A],
                               "control": B, "probed": []}
    assert reg.hub_health(cnapp_worker.HUB_ASSUME_ROLE)[0]["status"] == "ok"


def test_r54_a_lone_refusal_is_checked_against_a_probe_of_another_account():
    """Accounts fall due at different times, so a tick often scans one account. Its
    refusal is then checked by assuming one other active account's role."""
    svc, reg, _ = _worker_svc(refuse={A})
    svc.trigger_scan([A])
    out = cnapp_worker.scheduler_tick(svc)
    assert _status(reg, A) == "denied"
    assert out["refusals"]["probed"][0]["outcome"] == "ok"


def test_r54_a_lone_refusal_whose_probe_is_refused_too_denies_nothing():
    svc, reg, _ = _worker_svc(refuse={A, B, C})
    svc.trigger_scan([A])
    out = cnapp_worker.scheduler_tick(svc)
    assert _status(reg, A) == "active"
    assert out["refusals"]["hub_fault"] is True
    assert [p["outcome"] for p in out["refusals"]["probed"]] == ["refused", "refused"]


def test_r54_a_single_account_hub_never_denies_on_a_refusal():
    """No second account, so no control: the refusal is retried on the failed-scan
    backoff in the open, never turned into a permanent denial."""
    svc, reg, _ = _worker_svc(refuse={A})
    reg.set_onboarding_status(B, "disabled", 1)
    reg.set_onboarding_status(C, "disabled", 1)
    jid = svc.trigger_scan([A])[0]
    term = cnapp_worker.run_scan_job(svc, reg.get_scan_job(jid))     # run alone, too
    assert term["status"] == "error" and "assume role" in term["error"]
    assert _status(reg, A) == "active"


def test_r54_a_wrong_account_session_still_denies_at_once():
    """A session that lands in ANOTHER account proves the hub's assume worked, so it
    needs no control."""
    svc, reg, _ = _worker_svc(refuse=set())
    svc.session_factory = lambda aid: _Session("999999999999")
    svc.trigger_scan([A])
    cnapp_worker.scheduler_tick(svc)
    assert _status(reg, A) == "denied"


def test_r54_health_due_brings_a_denied_account_back_on_the_backoff():
    """``health_due`` had no caller, so a denial was permanent. The tick now re-validates
    a denied account when its connection is due, and only then."""
    refuse = {A}
    svc, reg, clock = _worker_svc(refuse=refuse)
    svc.trigger_scan([A, B])
    cnapp_worker.scheduler_tick(svc)
    assert _status(reg, A) == "denied"
    (row,) = [r for r in reg.health_due(10 ** 12) if r["account"] == A]
    assert row["health"] == "unauthorized" and row["consecutive_failures"] == 1

    refuse.clear()                                   # the customer fixes the trust policy
    out = cnapp_worker.scheduler_tick(svc)           # not due yet: left alone
    assert out["revalidated"]["restored"] == [] and _status(reg, A) == "denied"

    clock.t = row["next_due_epoch"] + 1
    out = cnapp_worker.scheduler_tick(svc)
    assert out["revalidated"]["restored"] == [A]
    assert _status(reg, A) == "active"
    assert reg.get_account(A)["health"] == "healthy"
    assert svc.trigger_scan([A]), "the restored account cannot be scanned"


def test_r54_a_still_refused_account_backs_off_further():
    svc, reg, clock = _worker_svc(refuse={A})
    svc.trigger_scan([A, B])
    cnapp_worker.scheduler_tick(svc)
    first = [r for r in reg.health_due(10 ** 12) if r["account"] == A][0]
    clock.t = first["next_due_epoch"] + 1
    out = cnapp_worker.scheduler_tick(svc)
    assert out["revalidated"]["still_denied"] == [A]
    second = [r for r in reg.health_due(10 ** 12) if r["account"] == A][0]
    assert second["consecutive_failures"] == 2
    assert second["next_due_epoch"] - clock.t > first["next_due_epoch"] - first[
        "last_validated_epoch"]


def test_r54_an_account_denied_before_v33_is_revalidated():
    """Accounts already wrongly denied by an earlier hub fault have no connection row.
    They are retried once, and come back if the hub can reach them now."""
    svc, reg, _ = _worker_svc(refuse=set())
    reg.set_onboarding_status(C, "denied", 1)
    assert reg.denied_without_health() == [C]
    out = cnapp_worker.scheduler_tick(svc)
    assert out["revalidated"]["restored"] == [C] and _status(reg, C) == "active"


def test_r54_hub_health_clears_when_the_hub_works_again():
    refuse = {A, B, C}
    svc, reg, _ = _worker_svc(refuse=refuse)
    svc.trigger_scan([A, B, C])
    cnapp_worker.scheduler_tick(svc)
    assert reg.hub_health(cnapp_worker.HUB_ASSUME_ROLE)[0]["status"] == "failing"
    refuse.clear()
    reg._be.execute("DELETE FROM scan_jobs")          # past the failed-scan backoff
    svc.trigger_scan([A])
    cnapp_worker.scheduler_tick(svc)
    hub = reg.hub_health(cnapp_worker.HUB_ASSUME_ROLE)[0]
    assert hub["status"] == "ok" and hub["consecutive_failures"] == 0


def test_r54_a_drain_only_worker_reports_a_hub_fault_and_never_revalidates():
    svc, reg, _ = _worker_svc(refuse={A, B, C})
    reg.set_onboarding_status(C, "denied", 1)
    svc.trigger_scan([A, B])
    ledger = cnapp_worker.Refusals()
    cnapp_worker.drain_once(svc, refusals=ledger)
    assert ledger.settled["hub_fault"] is True
    assert _status(reg, C) == "denied"                # revalidation is the scheduler's job


def test_r54_hub_health_is_created_on_an_existing_database(tmp_path):
    """Additive, and guarded by the table's existence rather than the version stamp: a
    database stamped v33 by another branch's migration still gets the table."""
    path = str(tmp_path / "hub.db")
    be = cnapp_backend.backend_for(path)
    be.raw.execute("DROP TABLE hub_health")
    be.raw.commit()
    be.close()
    con = sqlite3.connect(path)
    assert con.execute("PRAGMA user_version").fetchone()[0] == aws_state.SCHEMA_VERSION
    con.close()
    be2 = cnapp_backend.backend_for(path)
    assert not aws_state_dialect.sqlite_needs_hub_health(be2.raw)
    be2.close()
    pg = " ".join(aws_state_dialect.PostgresDialect().ddl())
    assert "CREATE TABLE IF NOT EXISTS hub_health" in pg


# ═══════════════════════════════════════════════════════════════════════════════
# R-55 · MUTATED fingerprints what the finding is, not its prose
# ═══════════════════════════════════════════════════════════════════════════════

class _R:
    def __init__(self, message, severity="HIGH", status="FAIL", check="EC2-12",
                 resource="i-1"):
        self.status, self.check_id, self.section = status, check, "EC2"
        self.resource, self.message, self.severity = resource, message, severity


def _fold(st, sid, epoch, *results):
    ts = aws_state.make_scan_ts(epoch)
    st.record_scan("acct", sid, ts, 50.0, {}, region="all")
    d = st.classify_and_diff("acct", sid, ts, list(results), region="all")
    st.record_posture("acct", sid, d)
    return d


def _state():
    return aws_state.StateStore(cnapp_backend.backend_for(":memory:"))


@pytest.mark.parametrize("make", [
    lambda n: f"instance has run {n} days without a stop | i-1",                  # the repro
    lambda n: f"AKIAEXAMPLE is {n} days old — rotate immediately",                # IAM-06
    lambda n: f"AMI ~{n} days old — baked base OS likely unpatched | ami-1",      # AMI
    lambda n: (f"Instance i-1 (web) has been stopped for {n} days (by stop time), past "
               f"the 90-day mark"),                                              # EC2-16
    lambda n: f"Console password unused {n}d (>45) — disable it | bob",          # IAM
    lambda n: f"Root account used within 30 days (password last used={n % 30}d)",  # IAM-07
    lambda n: f"Secret 's' not accessed in {n} days",                            # SEC
    lambda n: f"Certificate expires in {n}d | example.com",                      # ACM
    lambda n: f"{n} package update(s) available and not installed",              # GCP-VULN-03
    lambda n: f"last used 2026-01-{n % 28 + 1:02d}T10:00:00Z",                   # a timestamp
])
def test_r55_an_unchanged_finding_whose_message_moves_with_the_clock_is_not_drift(make):
    st = _state()
    _fold(st, "s1", 1_700_000_000, _R(make(91)))
    d2 = _fold(st, "s2", 1_700_086_400, _R(make(92)))
    d3 = _fold(st, "s3", 1_700_172_800, _R(make(93)))
    assert d2["mutated"] == [] and d3["mutated"] == []
    digest = cc.build_drift_digest(account="acct", scan_id="s3", scan_epoch=1_700_172_800,
                                   drift=d3, trend=st.trend("acct"), mttr={},
                                   catalog_by_check={}, onpath=set(), window_id="s3")
    assert digest["material_change"] is False, (
        "a digest set to only_on_material_change would fire on every scan")


@pytest.mark.parametrize("before,after", [
    (_R("SG sg-1 allows 0.0.0.0/0 on port 22"), _R("SG sg-1 allows 0.0.0.0/0 on port 3389")),
    (_R("SG sg-1 allows 10.0.0.0/8"), _R("SG sg-1 allows 0.0.0.0/0")),
    (_R("policy grants s3:GetObject"), _R("policy grants s3:*")),
    (_R("same text", severity="MEDIUM"), _R("same text", severity="HIGH")),
    (_R("same text", status="WARN"), _R("same text", status="FAIL")),
    (_R("runtime python3.8 on fn"), _R("runtime python3.7 on fn")),
])
def test_r55_real_drift_is_still_mutated(before, after):
    st = _state()
    _fold(st, "s1", 1_700_000_000, before)
    assert _fold(st, "s2", 1_700_086_400, after)["mutated"] == ["EC2-12|i-1"]


def test_r55_a_v1_fingerprint_is_rebaselined_not_reported_as_drift():
    """A store written before the fix holds sha1(severity||message). The first scan
    after the upgrade must not report every open finding as MUTATED."""
    st = _state()
    msg = "SG sg-1 allows 0.0.0.0/0 on port 22"
    _fold(st, "s1", 1_700_000_000, _R(msg))
    v1 = hashlib.sha1(f"HIGH||{msg}".encode()).hexdigest()
    st._be.execute("UPDATE findings SET fingerprint=?", (v1,))

    assert _fold(st, "s2", 1_700_086_400, _R(msg))["mutated"] == []
    stored = st._be.query_one("SELECT fingerprint FROM findings")["fingerprint"]
    assert stored.startswith(aws_state.FINGERPRINT_VERSION + ":")
    # and real drift is reported again from the scan after
    assert _fold(st, "s3", 1_700_172_800, _R(msg, severity="CRITICAL"))["mutated"] == [
        "EC2-12|i-1"]


@pytest.mark.parametrize("old_scheme", ["v1", "v2"])
def test_a_rebaseline_still_reports_a_severity_or_status_change(old_scheme):
    """A fingerprint from an older scheme is not compared, because the message it hashed
    may be worded differently now. The severity and status are stored beside it, so a
    change in either is still reported on the re-baselining scan; a reworded message
    alone is not."""
    for after, mutated in ((_R("reworded text"), []),
                           (_R("reworded text", severity="CRITICAL"), ["EC2-12|i-1"]),
                           (_R("reworded text", status="WARN"), ["EC2-12|i-1"])):
        st = _state()
        _fold(st, "s1", 1_700_000_000, _R("SG sg-1 allows 0.0.0.0/0 on port 22"))
        st._be.execute("UPDATE findings SET fingerprint=?",
                       ("v2:" + "0" * 40 if old_scheme == "v2" else "0" * 40,))
        assert _fold(st, "s2", 1_700_086_400, after)["mutated"] == mutated


def test_r55_the_normaliser_keeps_identifying_numbers():
    text = ("CVE-2021-44228 on i-0abc in us-east-1d, port 22, 10.0.0.0/8, "
            "account 123456789012, TLS 1.2")
    assert aws_state.normalize_message(text) == text


# ═══════════════════════════════════════════════════════════════════════════════
# R-56 / R-57 · the API
# ═══════════════════════════════════════════════════════════════════════════════

needs_fastapi = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")


def _client(svc, principal):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))


def _member(ws, role="admin"):
    return Principal(subject="u@x", memberships={ws: role})


def _tenant_svc():
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    results = InMemoryResultStore()
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws, id_gen=lambda: "ext-fixed", clock=lambda: 5000)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    reg.upsert_account(A, now_epoch=1)
    reg.set_onboarding_status(A, "active", 1)
    reg.bind_account(A, "ws-a", now_epoch=1)
    results.put(A, {"account": A, "graph_full": {"nodes": [], "edges": []},
                    "finding_catalog": [], "attack_paths": [], "results": []})
    return svc


def _sarif(cve="CVE-2096-0001"):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Trivy", "rules": [{
            "id": cve, "properties": {"security-severity": "9.8"}}]}},
        "results": [{"ruleId": cve, "level": "error",
                     "message": {"text": "Package: openssl\nInstalled Version: 1.0"}}]}]}


def _detections(svc, account, n):
    for i in range(n):
        svc.state.upsert_cdr_detection(account, {
            "id": f"d-{i}", "source": "guardduty", "severity": 5.0,
            "incident": True, "priority_score": i}, 5000)


LIMIT_ROUTES = [
    f"/accounts/{A}/detections", f"/accounts/{A}/incidents", f"/accounts/{A}/vulns",
    f"/accounts/{A}/ingest/docs", "/org/incidents", "/org/vulns",
    f"/accounts/{A}/forensics/timeline?resource=arn:aws:s3:::b",
]


@needs_fastapi
@pytest.mark.parametrize("route", LIMIT_ROUTES)
@pytest.mark.parametrize("bad", ["-5", "0", "-1", "abc", "1.5"])
def test_r56_a_nonsense_limit_is_422(route, bad):
    c = _client(_tenant_svc(), _member("ws-a"))
    sep = "&" if "?" in route else "?"
    r = c.get(f"{route}{sep}limit={bad}", headers={"X-Workspace-Id": "ws-a"})
    assert r.status_code == 422, (route, bad, r.status_code)


@needs_fastapi
def test_r56_a_negative_limit_no_longer_returns_every_row():
    svc = _tenant_svc()
    _detections(svc, A, 5)
    c = _client(svc, _member("ws-a"))
    h = {"X-Workspace-Id": "ws-a"}
    assert c.get(f"/accounts/{A}/detections?limit=-5", headers=h).status_code == 422
    assert len(c.get(f"/accounts/{A}/detections?limit=2", headers=h).json()) == 2


@needs_fastapi
def test_r56_a_huge_limit_is_clamped_to_the_declared_maximum(monkeypatch):
    svc = _tenant_svc()
    seen = {}
    monkeypatch.setattr(svc, "list_detections",
                        lambda acct, **kw: seen.setdefault("limit", kw["limit"]) and [])
    c = _client(svc, _member("ws-a"))
    r = c.get(f"/accounts/{A}/detections?limit=1000000000", headers={"X-Workspace-Id": "ws-a"})
    assert r.status_code == 200 and seen["limit"] == cnapp_api.LIST_LIMIT_MAX


@needs_fastapi
def test_r56_every_limit_parameter_on_the_api_is_bounded():
    """Walk the route table: no route may take a bare ``limit``."""
    app = cnapp_api.create_app(_tenant_svc(), current_principal=lambda: _member("ws-a"))
    unbounded = []
    for route in app.routes:
        for p in getattr(getattr(route, "dependant", None), "query_params", []):
            if p.name in ("limit", "offset"):
                ge = [m.ge for m in getattr(p.field_info, "metadata", []) if hasattr(m, "ge")]
                if not ge or ge[0] < 1:
                    unbounded.append(route.path)
    assert not unbounded, unbounded


@needs_fastapi
def test_r57_ingest_against_an_account_nobody_onboarded_is_404():
    """THE DEFECT. ws-default's ingest tier wrote CVEs for 777777777777, an id no
    workspace had onboarded; when ws-b onboarded it, the CVE was served as its own."""
    svc = _tenant_svc()
    c = _client(svc, _member("ws-default", role="ingest"))
    h = {"X-Workspace-Id": "ws-default"}
    r = c.post("/accounts/777777777777/ingest", json={"doc": _sarif()}, headers=h)
    assert r.status_code == 404 and "ws-" not in r.text
    assert svc.state.list_ingested_vulns("777777777777") == []
    for route, body in (("detections", {"events": {}, "source": "guardduty"}),
                        ("malware/ingest", {"source": "guardduty", "events": []}),
                        ("edr/ingest", {"vendor": "crowdstrike"}),
                        ("ingest/gate", {"doc": _sarif()})):
        resp = c.post(f"/accounts/777777777777/{route}", json=body, headers=h)
        assert resp.status_code in (403, 404), (route, resp.status_code)


@needs_fastapi
def test_r57_ingest_requires_the_account_bound_to_the_callers_workspace_and_active():
    svc = _tenant_svc()
    h = {"X-Workspace-Id": "ws-b"}
    cb = _client(svc, _member("ws-b", role="ingest"))
    assert cb.post(f"/accounts/{A}/ingest", json={"doc": _sarif()},
                   headers=h).status_code == 404                 # another tenant's account
    ca = _client(svc, _member("ws-a", role="ingest"))
    ha = {"X-Workspace-Id": "ws-a"}
    assert ca.post(f"/accounts/{A}/ingest", json={"doc": _sarif()},
                   headers=ha).status_code == 200                # its own, active
    svc.registry.set_onboarding_status(A, "pending", 2)
    assert ca.post(f"/accounts/{A}/ingest", json={"doc": _sarif()},
                   headers=ha).status_code == 404                # not active


@needs_fastapi
def test_r57_rows_planted_before_an_account_was_bound_never_surface():
    """Rows written before the fix (or by any other path) against an id no workspace
    owned are dropped when it is first bound, so the new owner never reads them."""
    svc = _tenant_svc()
    victim = "777777777777"
    svc.state.upsert_ingest_doc(victim, "doc-1", "sarif", "trivy", None, "n", 1,
                                "ingested", None, 4000)
    svc.state.upsert_ingested_vuln({
        "account": victim, "node_id": "n", "cve": "CVE-2096-0001", "node_kind": "Unknown",
        "severity": "CRITICAL", "kev": True, "sources": ["ingest:trivy"],
        "suppressed": False, "mapping_status": "unmapped", "last_seen_epoch": 4000,
        "doc_id": "doc-1"})
    _detections(svc, victim, 2)

    cb = _client(svc, _member("ws-b"))
    h = {"X-Workspace-Id": "ws-b"}
    assert cb.post("/accounts", json={"account_id": victim}, headers=h).status_code == 201
    svc.registry.set_onboarding_status(victim, "active", 5000)

    assert cb.get(f"/accounts/{victim}/vulns", headers=h).json() == []
    assert cb.get(f"/accounts/{victim}/detections", headers=h).json() == []
    assert cb.get(f"/accounts/{victim}/ingest/docs", headers=h).json() == []


@needs_fastapi
def test_r57_reonboarding_keeps_the_tenants_own_rows():
    svc = _tenant_svc()
    ca = _client(svc, _member("ws-a", role="admin"))
    h = {"X-Workspace-Id": "ws-a"}
    assert ca.post(f"/accounts/{A}/ingest", json={"doc": _sarif()}, headers=h).status_code == 200
    svc.registry.upsert_account(A, now_epoch=2, external_id_ref="ssm://x")
    assert ca.post("/accounts", json={"account_id": A}, headers=h).status_code == 201
    assert [r["cve"] for r in ca.get(f"/accounts/{A}/vulns", headers=h).json()] == [
        "CVE-2096-0001"]


def test_r57_a_single_tenant_hub_is_unchanged():
    """No WorkspaceStore: one tenant, nobody for a pre-seeded row to surface to."""
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                          secret_reader=lambda r: "x", clock=lambda: 1)
    assert svc.account_accepts_ingest("777777777777", workspace_id="ws-default")
