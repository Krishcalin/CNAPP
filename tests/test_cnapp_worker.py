"""Offline tests for cnapp_worker.run_scan_job — the async scan executor. Covers
the happy path, the engine sys.exit(2) trap (must NOT kill the worker), and the
pre-validation guard that denies a wrong-account/revoked role before scanning."""
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.aws_graph import SecurityGraph
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from hub.cnapp_worker import drain_once, run_scan_job

ACCT = "210987654321"
HUB = "arn:aws:iam::555000111222:role/CnappHubRole"


class FakeSession:
    def __init__(self, acct, reports=None):
        self.acct = acct
        self._reports = reports if reports is not None else acct
    def client(self, service, **k):
        rep = self._reports
        class C:
            def get_caller_identity(self):
                return {"Account": rep}
        return C()


def _result(status, cid, sev):
    return types.SimpleNamespace(status=status, check_id=cid, section="S3", resource="b",
                                 message="m | b", severity=sev, compliance={}, remediation_cmd="")


def _runner(session, spec):
    g = SecurityGraph(); g.add_node("internet", "InternetSource")
    return types.SimpleNamespace(account=session.acct, region="us-east-1", graph=g,
                                 attack_paths=[], choke_points=[],
                                 results=[_result("FAIL", "S3-01", "HIGH"),
                                          _result("FAIL", "S3-03", "MEDIUM"),
                                          _result("PASS", "S3-02", "")],
                                 # the real AWSLiveScanner always has this; serialize_scanner
                                 # projects it into the payload's finding_catalog.
                                 _build_finding_catalog=lambda: [])


def _svc(**over):
    reg = AccountRegistry.open(":memory:")
    clk = {"t": 0}
    def clock():
        clk["t"] += 100
        return clk["t"]
    kw = dict(registry=reg, results=InMemoryResultStore(), hub_role_arn=HUB,
              cfn_template_url="https://h/x.yaml", secret_writer=lambda a, v: "ssm://x",
              secret_reader=lambda r: "ext", session_factory=lambda aid: FakeSession(aid),
              assume_role_fn=lambda *a: {}, client_factory=None, scan_runner=_runner,
              clock=clock)
    kw.update(over)
    return PlatformService(**kw), reg


def _active(reg, aid):
    reg.upsert_account(aid, now_epoch=1)
    reg.set_onboarding_status(aid, "active", 1)


def test_happy_path_done_and_persists():
    svc, reg = _svc()
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    term = run_scan_job(svc, reg.get_scan_job(jid))
    assert term["status"] == "done" and term["findings_count"] == 2      # two FAILs
    assert reg.get_account(ACCT)["last_scan_at"] is not None
    assert svc.results.get_latest(ACCT)["account"] == ACCT


def test_systemexit_trap_does_not_kill_worker():
    def exiting(session, spec):
        raise SystemExit(2)
    svc, reg = _svc(scan_runner=exiting)
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    term = run_scan_job(svc, reg.get_scan_job(jid))     # must return, not exit
    assert term["status"] == "error" and "engine exit 2" in term["error"]


def test_prevalidate_wrong_account_denies_before_scan():
    ran = {"scanned": False}
    def runner(session, spec):
        ran["scanned"] = True
        return _runner(session, spec)
    svc, reg = _svc(session_factory=lambda aid: FakeSession(aid, reports="000000000000"),
                    scan_runner=runner)
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    term = run_scan_job(svc, reg.get_scan_job(jid))
    assert term["status"] == "error"
    assert ran["scanned"] is False                       # engine never invoked
    assert reg.get_account(ACCT)["onboarding_status"] == "denied"


def _client_error(code):
    """A botocore-shaped ClientError. The worker reads the code out of
    `response["Error"]["Code"]`, so a RuntimeError whose MESSAGE happens to contain
    "AccessDenied" is not a refusal — which is exactly what this test used to
    assert, and is why a network blip could deny an account."""
    e = RuntimeError("%s: not authorized to perform sts:AssumeRole" % code)
    e.response = {"Error": {"Code": code, "Message": "denied"}}
    return e


def test_assume_role_refusal_denies():
    """A refusal denies once a second account proves the hub's own identity works
    (review R-54: alone, the same AccessDenied could be the hub's policy)."""
    def refused(aid):
        if aid == ACCT:
            raise _client_error("AccessDenied")
        return FakeSession(aid)
    svc, reg = _svc(session_factory=refused)
    _active(reg, ACCT)
    _active(reg, "111111111111")                          # the control
    jid = svc.trigger_scan([ACCT])[0]
    term = run_scan_job(svc, reg.get_scan_job(jid))
    assert term["status"] == "error" and "assume role" in term["error"]
    assert reg.get_account(ACCT)["onboarding_status"] == "denied"


def test_a_transient_assume_role_failure_does_not_deny():
    """THE DEFECT THIS REPLACES. Every exception out of session_factory used to set
    the account to 'denied', and a denied account leaves trigger_scan's ACTIVE set
    permanently — so one throttle or DNS blip silently stopped scanning an estate
    until somebody re-onboarded it."""
    def throttled(aid):
        raise _client_error("ThrottlingException")
    svc, reg = _svc(session_factory=throttled)
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    term = run_scan_job(svc, reg.get_scan_job(jid))
    assert term["status"] == "error"
    assert reg.get_account(ACCT)["onboarding_status"] == "active"
    assert svc.trigger_scan([ACCT]), "the account can no longer be scheduled"


def test_drain_once_runs_all_queued():
    svc, reg = _svc()
    for aid in ("111111111111", "222222222222"):
        _active(reg, aid)
    svc.trigger_scan(all=True)
    done = drain_once(svc)
    assert len(done) == 2 and all(j["status"] == "done" for j in done)


# ── F11: a drain that overlaps another never scans a job twice ──────────────────
def _old_drain_once(svc, *, spec=None, limit=100):
    """The list-then-run drain this replaced, kept to prove the scenario below is real."""
    return [run_scan_job(svc, j, spec=spec) for j in svc.pending_jobs()[:limit]]


# The old drain used to scan the second account TWICE here; that was this test's proof that
# the scenario is real. Since R-30, run_scan_job itself moves a job to running only out of
# 'queued', so the old drain's stale snapshot of the second job is refused and it scans
# once too. ``attempts`` keeps the proof: the old drain still TRIED that job a second time.
@pytest.mark.parametrize("drain, scans_of_the_second, attempts",
                         [(drain_once, 1, 1), (_old_drain_once, 1, 2)])
def test_a_second_drain_mid_scan_never_rescans_a_job(drain, scans_of_the_second, attempts):
    """A cron tick fires while the previous drain is still scanning its first job. The
    old drain had already listed every queued job, so it scanned the second account
    again after the overlapping drain had; a claimed job is gone from the queue."""
    scans, inner = [], {"ran": False}

    def runner(session, spec):
        scans.append(session.acct)
        if not inner["ran"]:
            inner["ran"] = True
            drain(svc)                              # the overlapping worker
        return _runner(session, spec)
    svc, reg = _svc(scan_runner=runner)
    for aid in ("111111111111", "222222222222"):
        _active(reg, aid)
    svc.trigger_scan(all=True)
    outer = drain(svc)
    assert sorted(set(scans)) == ["111111111111", "222222222222"]
    assert max(scans.count(a) for a in set(scans)) == scans_of_the_second
    assert len(outer) == attempts and all(j["status"] == "done" for j in outer)
    assert reg.list_scan_jobs(status="queued") == []


# ── regression: pre-validate fails CLOSED on empty observed account ───────────
def test_prevalidate_empty_observed_fails_closed():
    ran = {"scanned": False}
    def runner(session, spec):
        ran["scanned"] = True
        return _runner(session, spec)
    svc, reg = _svc(session_factory=lambda aid: FakeSession(aid, reports=""),  # STS returns no acct
                    scan_runner=runner)
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    term = run_scan_job(svc, reg.get_scan_job(jid))
    assert term["status"] == "error" and ran["scanned"] is False
    assert reg.get_account(ACCT)["onboarding_status"] == "denied"


# ── regression: account disabled after enqueue is skipped (TOCTOU) ───────────
def test_disabled_after_enqueue_is_skipped_not_scanned():
    ran = {"scanned": False}
    def runner(session, spec):
        ran["scanned"] = True
        return _runner(session, spec)
    svc, reg = _svc(scan_runner=runner)
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    reg.set_onboarding_status(ACCT, "disabled", 5)          # disabled between enqueue + run
    term = run_scan_job(svc, reg.get_scan_job(jid))
    assert term["status"] == "error" and "no longer active" in term["error"]
    assert ran["scanned"] is False
    assert reg.get_account(ACCT)["onboarding_status"] == "disabled"   # NOT flipped to denied


# ── regression: KeyboardInterrupt is NOT swallowed into a failed job ─────────
def test_keyboardinterrupt_propagates():
    def interrupt(session, spec):
        raise KeyboardInterrupt
    svc, reg = _svc(scan_runner=interrupt)
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    with pytest.raises(KeyboardInterrupt):
        run_scan_job(svc, reg.get_scan_job(jid))


# ── R-30 (2026-11-09 review): a worker that lost its job writes nothing ──────────
def _side_effect_spies(svc):
    """Route every write a finished scan makes outside the job row into ``calls``."""
    calls = []
    svc.state = object()                  # enter the lifecycle branch
    svc.connectors = object()             # enter the notification branch
    svc.record_lifecycle = lambda *a, **k: calls.append("lifecycle") or {}
    svc.refresh_vuln_reachability = lambda *a, **k: calls.append("reachability") or {}
    svc.notify_account = lambda *a, **k: calls.append("notify")
    svc.notify_digest = lambda *a, **k: calls.append("digest")
    return calls


def test_r30_a_reaped_job_is_not_finished_by_its_late_worker():
    """The review's repro: the reaper fails J1, its worker wakes and runs the normal tail.
    It used to flip J1 back to done, stamp last_scan_at and store its payload as latest."""
    from hub.cnapp_registry import LEASE_SECONDS
    svc, reg = _svc()
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    job = reg.claim_next_job(1000)
    assert reg.reap_stale_jobs(1000 + LEASE_SECONDS + 1) == [jid]
    calls = _side_effect_spies(svc)
    term = run_scan_job(svc, job)                         # the late worker finishes
    assert term["status"] == "error" and "stopped renewing its lease" in term["error"]
    assert reg.get_account(ACCT)["last_scan_at"] is None
    assert svc.results.get_latest(ACCT) is None
    assert calls == []
    # control: the same spies DO fire for a job the worker still holds
    other = "111111111111"
    _active(reg, other)
    svc.trigger_scan([other])
    term = run_scan_job(svc, reg.claim_next_job(2000))
    assert term["status"] == "done" and term["account_id"] == other
    assert {"lifecycle", "notify"} <= set(calls)


def test_r30_a_job_reaped_while_it_scans_stores_nothing_and_the_account_scans_again():
    def runner(session, spec):
        reg.reap_stale_jobs(10 ** 9)                      # another worker's tick reaps it
        return _runner(session, spec)
    svc, reg = _svc(scan_runner=runner)
    _active(reg, ACCT)
    svc.trigger_scan([ACCT])
    (term,) = drain_once(svc)
    assert term["status"] == "error" and "stopped renewing its lease" in term["error"]
    assert svc.results.get_latest(ACCT) is None
    assert reg.get_account(ACCT)["last_scan_at"] is None
    svc.scan_runner = _runner
    jid2 = svc.trigger_scan([ACCT])[0]
    assert jid2 != term["job_id"]
    (term2,) = drain_once(svc)
    assert term2["status"] == "done" and svc.results.get_latest(ACCT) is not None


def test_r30_a_lost_job_is_never_restarted_by_a_direct_run():
    """``run_scan_job`` on a stale queued snapshot of a job that already ended (or that
    another worker claimed) must not move it back to running."""
    svc, reg = _svc()
    _active(reg, ACCT)
    jid = svc.trigger_scan([ACCT])[0]
    stale = reg.get_scan_job(jid)                         # status 'queued'
    claimed = reg.claim_next_job(1000)
    assert claimed["job_id"] == jid
    calls = _side_effect_spies(svc)
    term = run_scan_job(svc, stale)
    assert term["status"] == "running" and svc.results.get_latest(ACCT) is None and calls == []


def test_r30_the_lease_flags_a_lost_job_and_stops_renewing():
    import threading
    from hub.cnapp_worker import _lease
    answers, beats = [True, False], []

    def beat():
        beats.append(1)
        return answers.pop(0) if answers else True
    with _lease(beat, every=0.01) as lost:
        assert lost.wait(5), "a renewal that found the job gone was swallowed"
        threading.Event().wait(0.1)
    assert len(beats) == 2, "it kept renewing a job it no longer holds"

    def broken():
        raise RuntimeError("database unreachable")
    with _lease(broken, every=0.01) as lost:
        assert not lost.wait(0.1), "a renewal that RAISED says nothing about the job"


# ── R-31 (2026-11-09 review): one outstanding scan per account ───────────────────
def test_r31_two_scan_requests_for_one_account_share_one_job():
    """The review's SQLite repro: two queued jobs for one account, both claimed, the
    engine run twice."""
    scans = []

    def runner(session, spec):
        scans.append(session.acct)
        return _runner(session, spec)
    svc, reg = _svc(scan_runner=runner)
    _active(reg, ACCT)
    first, second = svc.trigger_scan([ACCT]), svc.trigger_scan([ACCT, ACCT])
    assert first == second and len(first) == 1
    assert len(reg.list_scan_jobs(account_id=ACCT, status="queued")) == 1
    ran = drain_once(svc)
    assert [j["status"] for j in ran] == ["done"] and scans == [ACCT]


def test_r31_a_stale_due_read_cannot_queue_a_second_job():
    """Two schedulers (every --interval worker is one) both read the account as due; on a
    pooled Postgres neither sees the other's uncommitted job. The second must not queue."""
    svc, reg = _svc()
    reg.upsert_account(ACCT, now_epoch=1, scan_schedule="hourly")
    reg.set_onboarding_status(ACCT, "active", 1)
    stale = reg.scans_due(10 ** 6)                         # tick B reads "due" ...
    assert [a["account_id"] for a in stale] == [ACCT]
    assert len(svc.schedule_due_scans()) == 1              # ... tick A queues it ...
    reg.scans_due = lambda now, **kw: stale                # ... and B acts on its stale read
    assert svc.schedule_due_scans() == []
    assert len(reg.list_scan_jobs(account_id=ACCT, status="queued")) == 1
    # a manual "scan now" while it is outstanding joins the same job
    assert svc.trigger_scan([ACCT]) == [reg.list_scan_jobs(account_id=ACCT)[0]["job_id"]]
