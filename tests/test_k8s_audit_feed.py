"""A Kubernetes audit feed pushed to the hub (follow-up to AccuKnox parity P0.11).

P0.11's unused-identity checks (K8S-KIEM-03/05) could only ever say "not established"
in production, because no audit log reached the hub. A customer-side forwarder now
POSTs audit.k8s.io/v1 events; what is pinned here:

* raw events are reduced on arrival and NEVER stored (they can carry Secret data);
* completeness is the forwarder's word, honoured only over a contiguous run of windows
  it marked complete — a later partial batch makes the whole log partial;
* no feed leaves the scan exactly as it was;
* the worker hands the assembled activity to the plugin, and an idle account then FAILs.
"""
import calendar
import json
import os
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_source as S, k8s_unused as U                      # noqa: E402
from engine.cnapp_provider import ScanRequest                           # noqa: E402
from hub import cnapp_k8s_audit as A                                    # noqa: E402

DAY = 86400


def _t(iso):
    return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))


END = _t("2026-11-10T00:00:00Z")
START = END - 120 * DAY
OLD = "2025-01-01T00:00:00Z"
SCOPE = S.cluster_scope_uid(F.UID)
SA_ID = f"k8s:{F.UID}:app:ServiceAccount:"
SECRET_VALUE = "c3VwZXItc2VjcmV0LWRhdGFiYXNlLXBhc3N3b3Jk"


def _events():
    used = F.audit_event("2026-11-09T00:00:00Z", user="system:serviceaccount:app:app")
    leak = F.audit_event("2026-11-08T00:00:00Z", user="system:serviceaccount:app:app",
                         verb="create", resource="secrets", namespace="app", name="db")
    # an audit backend at RequestResponse level writes the object itself
    leak["requestObject"] = {"kind": "Secret", "data": {"password": SECRET_VALUE}}
    return [used, leak]


# ── pure ─────────────────────────────────────────────────────────────────────

def test_a_batch_is_validated_before_anything_is_kept():
    with pytest.raises(A.AuditBatchError, match="list"):
        A.reduce_batch(F.UID, {"items": []}, start=START, end=END, complete=True)
    with pytest.raises(A.AuditBatchError, match="start <= end"):
        A.reduce_batch(F.UID, [], start=END, end=START, complete=True)
    with pytest.raises(A.AuditBatchError, match="at most"):
        A.reduce_batch(F.UID, [{}] * (A.MAX_EVENTS_PER_BATCH + 1), start=START, end=END,
                       complete=True)


def test_completeness_holds_only_over_a_contiguous_run_of_complete_windows():
    seg = A.Segment
    assert A.latest_complete_run([seg(0, 100, True), seg(130, 200, True)]) == (0, 200)
    assert A.latest_complete_run([seg(0, 100, True), seg(500, 600, True)]) == (500, 600)
    assert A.latest_complete_run([seg(0, 100, True), seg(100, 150, False),
                                  seg(150, 300, True)]) == (150, 300)
    assert A.latest_complete_run([seg(0, 100, False)]) is None


def test_assembly_is_unread_without_a_feed_read_over_a_run_and_partial_after_a_hole():
    assert A.assemble(F.UID, [], {}, {}).state == U.AUDIT_UNREAD
    read = A.assemble(F.UID, [A.Segment(START, END, True)], {("app", "x"): END - DAY}, {})
    assert (read.state, read.start, read.end) == (U.AUDIT_READ, START, END)
    assert "forwarder" in read.source
    hole = A.assemble(F.UID, [A.Segment(START, END - DAY, True),
                              A.Segment(END - DAY, END, False)], {}, {})
    assert hole.state == U.AUDIT_PARTIAL and "hole" in hole.reason
    none = A.assemble(F.UID, [A.Segment(START, END, False)], {}, {})
    assert none.state == U.AUDIT_PARTIAL and "no batch was marked complete" in none.reason


# ── the hub keeps facts, never events ────────────────────────────────────────

def _svc():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    return PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                           cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                           secret_reader=lambda r: "x", clock=lambda: END)


def test_ingest_reduces_and_never_stores_an_event():
    svc = _svc()
    out = svc.ingest_k8s_audit(SCOPE, events=_events(), start=START, end=END, complete=True)
    assert out["service_accounts"] == 1 and out["complete"] is True
    dump = json.dumps([dict(r) for t in ("k8s_audit_activity", "k8s_audit_coverage")
                       for r in svc.registry._be.query_all(f"SELECT * FROM {t}")])
    assert SECRET_VALUE not in dump and "requestObject" not in dump and "password" not in dump
    cov = svc.k8s_audit_coverage(SCOPE)
    assert cov["state"] == U.AUDIT_READ and cov["service_accounts_seen"] == 1


def test_a_later_use_wins_and_an_earlier_one_never_overwrites_it():
    svc = _svc()
    late = [F.audit_event("2026-11-09T00:00:00Z", user="system:serviceaccount:app:app")]
    early = [F.audit_event("2026-08-01T00:00:00Z", user="system:serviceaccount:app:app")]
    svc.ingest_k8s_audit(SCOPE, events=late, start=START, end=END, complete=True)
    svc.ingest_k8s_audit(SCOPE, events=early, start=START, end=END, complete=True)
    a = svc.k8s_audit_activity(SCOPE)
    assert a.service_accounts[("app", "app")] == _t("2026-11-09T00:00:00Z")


def test_audit_activity_is_for_cluster_scopes_only():
    with pytest.raises(ValueError, match="Kubernetes"):
        _svc().ingest_k8s_audit("azure.tenant.0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55",
                                events=[], start=START, end=END, complete=True)


# ── the scan reads it ────────────────────────────────────────────────────────

def _session():
    from providers import k8s_plugin as P
    t = F.FakeApiServer(F.merge(F.exposed_cluster(), {
        "serviceaccounts": [F.sa("idle", "app", created=OLD)]}))
    conn = {"provider": "kubernetes", "root_scope_uid": SCOPE,
            "trust_binding": {"api_server": F.API, "ca_sha256": S.ca_fingerprint(F.CA)}}
    return P, P.open_session(conn, lambda ref: json.dumps({"token": F.TOKEN, "ca_pem": F.CA}),
                             transport=t)


def _kiem03(sc, name):
    return [r.status for r in sc.results
            if r.check_id == "K8S-KIEM-03" and r.resource == SA_ID + name]


def test_a_complete_pushed_log_lets_the_scan_call_an_idle_account_unused():
    P, s = _session()
    activity = A.assemble(F.UID, [A.Segment(START, END, True)], {}, {})
    sc = P.PROVIDER.scan(s, ScanRequest(scope_uid=SCOPE, k8s_activity=activity))
    assert _kiem03(sc, "idle") == ["FAIL"]


def test_no_feed_leaves_the_scan_exactly_as_it_was():
    P, s = _session()
    unread = A.assemble(F.UID, [], {}, {})
    sc = P.PROVIDER.scan(s, ScanRequest(scope_uid=SCOPE, k8s_activity=unread))
    assert _kiem03(sc, "idle") == ["WARN"]
    assert sc._coverage.complete, "no feed is not a gap: nothing was attempted"


def test_the_worker_attaches_the_hubs_activity_to_a_cluster_scan():
    from hub import cnapp_worker
    P, session = _session()

    class Store:
        def get_scope(self, uid):
            return {"scope_uid": uid, "connection_id": "c1"}

        def connection_for_scan(self, cid):
            return {"connection_id": cid, "status": "active"}

        def set_connection_health(self, *a, **k):
            pass

        def finish_scan(self, job_id, status, **k):
            return {"job_id": job_id, "status": status, **k}

        def heartbeat_scan(self, job_id, now):
            return True

        def get_scan(self, job_id):
            return {"job_id": job_id, "status": "error"}

    class Results(dict):
        def put(self, key, payload):
            self[key] = payload

        def get_latest(self, key):
            return self.get(key)

    class Svc:
        scopes = Store()
        results = Results()
        clock = staticmethod(lambda: float(END))

        def scope_session_factory(self, plugin, conn, scope_uid):
            return session

        def k8s_audit_activity(self, uid):
            return A.assemble(F.UID, [A.Segment(START, END, True)], {}, {})

    svc = Svc()
    out = cnapp_worker.run_scope_job(svc, {"job_id": "j1", "scope_uid": SCOPE})
    assert out["status"] == "done", out
    rows = [r for r in svc.results[SCOPE]["results"]
            if r["check_id"] == "K8S-KIEM-03" and r["resource"] == SA_ID + "idle"]
    assert [r["status"] for r in rows] == ["FAIL"]


def test_the_coverage_read_of_a_non_cluster_scope_is_not_applicable_not_an_error():
    assert _svc().k8s_audit_coverage("111111111111")["state"] == "not_applicable"
