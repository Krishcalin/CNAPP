"""engine/k8s_unused — unused service accounts and bindings, and dangling bindings
(AccuKnox parity plan, P0.11).

What these pin:
  * a binding that names a service account (or a namespace's service accounts) that does
    not exist is found from the API alone, says what a later-created account of that name
    would receive, and never fires on users and groups, which have no API object;
  * an account a pod names is in use whatever any log says;
  * "unused" is a FAIL only on a COMPLETE audit log that observed at least UNUSED_DAYS of
    the identity's life, and the message states the window. No log, an unreadable, partial,
    short or other cluster's log, a young identity or one whose creation time is not stated
    is WARN "not established", never "unused";
  * a configured log that could not be read reaches the coverage ledger; no log at all
    does not (nothing was attempted), exactly as the OpenID issuer;
  * audit events are evidence only inside their window: a request made as the account, a
    token issued for it, and the binding the RBAC authorizer credited;
  * the checks are wired: the plugin's scan emits them, and a refused read leaves them NOT
    EVALUATED rather than "unused".
"""
import calendar
import os
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_checks as K, k8s_source as S, k8s_unused as U      # noqa: E402
from engine.k8s_source import ClusterInfo, Collection                    # noqa: E402

CLUSTER = ClusterInfo(uid=F.UID, version="v1.30.4", distro="generic")
DAY = 86400


def _t(iso: str) -> int:
    return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ"))


END = _t("2026-11-10T00:00:00Z")
START = END - 120 * DAY                   # a 120-day log: longer than UNUSED_DAYS
OLD = "2025-01-01T00:00:00Z"              # long before the log starts
SA_ID = f"k8s:{F.UID}:app:ServiceAccount:"


def _col(**objects) -> Collection:
    base = {"clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
            "serviceaccounts": [], "pods": [], "namespaces": [F.ns("app")]}
    base.update(objects)
    return Collection(items=base)


def _log(state=U.AUDIT_READ, start=START, end=END, uid=F.UID, sas=None, bindings=None,
         **kw):
    return U.AuditActivity(cluster_uid=uid, state=state, start=start, end=end,
                           source="the test audit log", service_accounts=sas or {},
                           bindings=bindings or {}, **kw)


def _status(rows):
    return [r[0] for r in rows]


# ── dangling bindings: decidable from the API alone ─────────────────────────
def test_a_binding_to_an_absent_service_account_is_found_and_says_what_it_would_give():
    sc = K.evaluate(S.collect(F.FakeApiServer(F.exposed_cluster())), CLUSTER)
    rows = [r for r in sc.results if r.check_id == "K8S-KIEM-04"]
    (row,) = [r for r in rows if r.status == "FAIL"]
    assert row.resource == f"k8s:{F.UID}:_:ClusterRoleBinding:ci-full"
    assert "ServiceAccount app/ci" in row.message and "does not exist" in row.message
    assert "cluster-admin" in row.message and "cluster-wide" in row.message
    assert row.severity == "MEDIUM"


def test_a_binding_whose_accounts_all_exist_is_not_dangling():
    rows = U.dangling_bindings(_col(
        serviceaccounts=[F.sa("ci", "app")],
        clusterrolebindings=[F.crb("ci", "view", F.svc_account("ci", "app"))]), F.UID)
    assert _status(rows) == ["PASS"]


def test_a_rolebinding_account_with_no_namespace_is_read_in_the_bindings_namespace():
    """RBAC reads a ServiceAccount subject with no namespace in a RoleBinding as the
    binding's own namespace, so the existence check must too."""
    subject = {"kind": "ServiceAccount", "name": "ci"}
    present = _col(serviceaccounts=[F.sa("ci", "app")],
                   rolebindings=[F.rb("ci", "app", "edit", subject, kind="ClusterRole")])
    assert _status(U.dangling_bindings(present, F.UID)) == ["PASS"]
    absent = _col(serviceaccounts=[F.sa("ci", "other")],
                  rolebindings=[F.rb("ci", "app", "edit", subject, kind="ClusterRole")])
    (row,) = U.dangling_bindings(absent, F.UID)
    assert row[0] == "FAIL" and row[1] == f"k8s:{F.UID}:app:RoleBinding:ci"
    assert "ServiceAccount app/ci" in row[2] and "in namespace app" in row[2]


def test_an_account_named_as_a_user_is_an_account():
    rows = U.dangling_bindings(_col(clusterrolebindings=[
        F.crb("x", "view", F.user("system:serviceaccount:app:gone"))]), F.UID)
    assert _status(rows) == ["FAIL"] and "ServiceAccount app/gone" in rows[0][2]


def test_a_namespace_group_for_a_namespace_that_does_not_exist_is_dangling():
    gone = _col(clusterrolebindings=[F.crb("x", "view", F.group("system:serviceaccounts:gone"))])
    (row,) = U.dangling_bindings(gone, F.UID)
    assert row[0] == "FAIL" and "namespace gone" in row[2]
    here = _col(clusterrolebindings=[F.crb("x", "view", F.group("system:serviceaccounts:app"))])
    assert _status(U.dangling_bindings(here, F.UID)) == ["PASS"]


def test_an_absent_namespace_is_named_with_its_absent_account():
    (row,) = U.dangling_bindings(_col(clusterrolebindings=[
        F.crb("x", "view", F.svc_account("ci", "gone"))]), F.UID)
    assert "ServiceAccount gone/ci" in row[2] and "namespace does not exist" in row[2]


def test_users_and_groups_have_no_api_object_so_they_are_never_dangling():
    rows = U.dangling_bindings(_col(clusterrolebindings=[
        F.crb("x", "cluster-admin", F.user("alice"), F.group("ops"))]), F.UID)
    assert _status(rows) == ["INFO"]


def test_kubernetes_own_bindings_and_system_accounts_are_never_dangling():
    rows = U.dangling_bindings(_col(clusterrolebindings=[
        F.crb("builtin", "view", F.svc_account("gone", "app"), builtin=True),
        F.crb("addon", "view", F.svc_account("gone-addon", "kube-system"))]), F.UID)
    assert _status(rows) == ["INFO"]


@pytest.mark.parametrize("rule, says", [
    (F.rule([""], ["pods"], ["create"]), "can reach cluster-admin (create pods"),
    (F.rule(["*"], ["*"], ["*"]), "which is cluster-admin"),
    (F.rule([""], ["configmaps"], ["get"]), None),
])
def test_what_the_role_grants_rates_the_dangling_binding(rule, says):
    (row,) = U.dangling_bindings(_col(
        clusterroles=[F.cluster_role("r", rule)],
        clusterrolebindings=[F.crb("x", "r", F.svc_account("gone", "app"))]), F.UID)
    assert row[0] == "FAIL"
    if says:
        assert says in row[2]
    else:
        assert "cluster-admin" not in row[2]


def test_a_role_that_does_not_exist_either_is_said():
    (row,) = U.dangling_bindings(_col(clusterrolebindings=[
        F.crb("x", "nowhere", F.svc_account("gone", "app"))]), F.UID)
    assert "ClusterRole nowhere, which does not exist either" in row[2]


# ── unused service accounts ─────────────────────────────────────────────────
def _sas(*names, created=OLD):
    return [F.sa(n, "app", created=created) for n in names]


def test_an_account_a_pod_names_is_in_use_whatever_the_log_says():
    pod = F.pod("job-1", "app", sa="worker")
    pod["status"] = {"phase": "Succeeded"}            # a finished Job's pod still names it
    rows = U.unused_service_accounts(_col(serviceaccounts=_sas("worker"), pods=[pod]),
                                     F.UID, _log())
    assert rows == [("PASS", SA_ID + "worker",
                     "ServiceAccount app/worker is in use: pod job-1 runs as it")]


def test_with_no_audit_log_an_account_no_pod_names_is_not_established():
    (row,) = U.unused_service_accounts(_col(serviceaccounts=_sas("orphan")), F.UID, None)
    assert row[0] == "WARN" and row[1] == SA_ID + "orphan"
    assert "NOT established" in row[2] and "no pod runs as it" in row[2]
    assert "audit log" in row[2] and f"{U.UNUSED_DAYS} days" in row[2]


def test_default_and_system_namespace_accounts_are_not_judged():
    rows = U.unused_service_accounts(_col(serviceaccounts=[
        F.sa("default", "app", created=OLD), F.sa("coredns", "kube-system", created=OLD)]),
        F.UID, _log())
    assert _status(rows) == ["INFO"]


def test_a_complete_log_long_enough_with_no_use_is_unused_and_states_its_window():
    (row,) = U.unused_service_accounts(_col(serviceaccounts=_sas("orphan")), F.UID, _log())
    assert row[0] == "FAIL" and "is unused" in row[2]
    assert "2026-07-13T00:00:00Z" in row[2] and "2026-11-10T00:00:00Z" in row[2]
    assert "120 days" in row[2] and "the test audit log" in row[2]


def test_an_account_the_log_saw_is_in_use():
    seen = END - 5 * DAY
    (row,) = U.unused_service_accounts(_col(serviceaccounts=_sas("api")), F.UID,
                                       _log(sas={("app", "api"): seen}))
    assert row[0] == "PASS" and "2026-11-05T00:00:00Z" in row[2]


def test_a_partial_log_proves_use_but_never_disuse():
    rows = U.unused_service_accounts(_col(serviceaccounts=_sas("api", "orphan")), F.UID,
                                     _log(U.AUDIT_PARTIAL, sas={("app", "api"): END},
                                          reason="the query hit its row limit"))
    by = {r[1]: r for r in rows}
    assert by[SA_ID + "api"][0] == "PASS"
    assert by[SA_ID + "orphan"][0] == "WARN" and "row limit" in by[SA_ID + "orphan"][2]


def test_an_unreadable_log_is_never_no_activity():
    (row,) = U.unused_service_accounts(_col(serviceaccounts=_sas("orphan")), F.UID,
                                       _log(U.AUDIT_UNREAD, reason="was denied (403)",
                                            denied="logs:StartQuery"))
    assert row[0] == "WARN" and "was denied (403)" in row[2]


def test_a_log_shorter_than_the_threshold_cannot_call_anything_unused():
    (row,) = U.unused_service_accounts(_col(serviceaccounts=_sas("orphan")), F.UID,
                                       _log(start=END - 30 * DAY))
    assert row[0] == "WARN" and "30 days" in row[2] and f"{U.UNUSED_DAYS} are needed" in row[2]


def test_an_account_younger_than_the_threshold_is_not_established():
    (row,) = U.unused_service_accounts(
        _col(serviceaccounts=_sas("fresh", created="2026-10-31T00:00:00Z")), F.UID, _log())
    assert row[0] == "WARN" and "10 days" in row[2] and "created 2026-10-31" in row[2]


def test_an_account_created_inside_the_window_is_judged_from_its_creation():
    (row,) = U.unused_service_accounts(
        _col(serviceaccounts=_sas("mid", created="2026-08-01T00:00:00Z")), F.UID, _log())
    assert row[0] == "FAIL" and "2026-08-01T00:00:00Z" in row[2] and "101 days" in row[2]


def test_an_account_created_after_the_log_ended_is_not_established():
    (row,) = U.unused_service_accounts(
        _col(serviceaccounts=_sas("later", created="2026-11-20T00:00:00Z")), F.UID, _log())
    assert row[0] == "WARN"


def test_an_account_with_no_stated_creation_time_is_not_established():
    (row,) = U.unused_service_accounts(_col(serviceaccounts=[F.sa("x", "app")]), F.UID, _log())
    assert row[0] == "WARN" and "creation time" in row[2]


def test_a_recreated_account_does_not_inherit_its_predecessors_use():
    """Use is keyed by name, so an account deleted and recreated under its old name has its
    predecessor's requests in the log. They are not its own: judged from its creation, it
    is unused."""
    (row,) = U.unused_service_accounts(
        _col(serviceaccounts=_sas("reborn", created="2026-08-01T00:00:00Z")), F.UID,
        _log(sas={("app", "reborn"): _t("2026-07-20T00:00:00Z")}))
    assert row[0] == "FAIL" and "since it was created" in row[2]


def test_use_recorded_outside_the_window_is_not_evidence():
    (row,) = U.unused_service_accounts(_col(serviceaccounts=_sas("old")), F.UID,
                                       _log(sas={("app", "old"): START - DAY}))
    assert row[0] == "FAIL"
    b = _bindings()
    (unused, *_rest) = U.unused_bindings(
        _col(clusterrolebindings=b["clusterrolebindings"]), F.UID,
        _log(bindings={("ClusterRoleBinding", None, "ops-view"): END + DAY}))
    assert unused[0] == "FAIL"


@pytest.mark.parametrize("log, says", [
    (lambda: _log(uid=F.OTHER_UID, sas={("app", "orphan"): END}), "another cluster"),
    (lambda: _log(start=END, end=END), "empty"),
    (lambda: _log(state="bogus"), "state"),
], ids=["other-cluster", "empty-window", "unknown-state"])
def test_an_unusable_log_proves_nothing_either_way(log, says):
    (row,) = U.unused_service_accounts(_col(serviceaccounts=_sas("orphan")), F.UID, log())
    assert row[0] == "WARN" and says in row[2]


# ── unused bindings ─────────────────────────────────────────────────────────
def _bindings():
    return {"clusterrolebindings": [F.crb("ops-view", "view", F.user("alice"), created=OLD)],
            "rolebindings": [F.rb("deploy", "app", "edit", F.user("bob"), kind="ClusterRole",
                                  created=OLD)]}


def test_with_no_audit_log_binding_use_is_one_not_established_row():
    (row,) = U.unused_bindings(_col(**_bindings()), F.UID, None)
    assert row[0] == "WARN" and "NOT established" in row[2] and "2 operator bindings" in row[2]
    assert row[1] == f"k8s:{F.UID}:_:Cluster:{F.UID}"


def test_a_binding_credited_by_the_authorizer_is_used_and_one_never_credited_is_unused():
    log = _log(bindings={("RoleBinding", "app", "deploy"): END - DAY})
    by = {r[1]: r for r in U.unused_bindings(_col(**_bindings()), F.UID, log)}
    used = by[f"k8s:{F.UID}:app:RoleBinding:deploy"]
    unused = by[f"k8s:{F.UID}:_:ClusterRoleBinding:ops-view"]
    assert used[0] == "PASS" and "2026-11-09T00:00:00Z" in used[2]
    assert unused[0] == "FAIL" and "120 days" in unused[2] and "2026-07-13" in unused[2]


def test_a_partial_log_never_calls_a_binding_unused():
    rows = U.unused_bindings(_col(**_bindings()), F.UID, _log(U.AUDIT_PARTIAL))
    assert set(_status(rows)) == {"WARN"}


def test_a_binding_younger_than_the_threshold_is_not_established():
    b = _bindings()
    b["clusterrolebindings"] = [F.crb("new", "view", F.user("alice"),
                                      created="2026-10-01T00:00:00Z")]
    b["rolebindings"] = []
    (row,) = U.unused_bindings(_col(**b), F.UID, _log())
    assert row[0] == "WARN" and "40 days" in row[2]


def test_bindings_kubernetes_or_its_components_hold_are_not_judged():
    rows = U.unused_bindings(_col(clusterrolebindings=[
        F.crb("cluster-admin", "cluster-admin", F.group("system:masters"), builtin=True),
        F.crb("cni", "view", F.svc_account("cni", "kube-system"), created=OLD),
        F.crb("ksys", "view", F.group("system:serviceaccounts:kube-system"), created=OLD)]),
        F.UID, _log())
    assert _status(rows) == ["INFO"]


_CRB = f"k8s:{F.UID}:_:ClusterRoleBinding:"


@pytest.mark.parametrize("subject", [F.user("system:backdoor"), F.group("system:masters"),
                                     F.user("system:kube-scheduler")],
                         ids=["backdoor", "masters-on-another-binding", "a-real-component-name"])
def test_k4_a_system_name_is_judged_not_taken_for_a_component(subject):
    # Adversarial review 2026-11-22, K-4: the check skipped any `system:` name.
    (row,) = U.unused_bindings(_col(clusterrolebindings=[
        F.crb("backdoor", "cluster-admin", subject, created=OLD)]), F.UID, _log())
    assert row[0] == "FAIL" and row[1] == _CRB + "backdoor"


def test_k1_the_label_does_not_make_a_binding_kubernetes_own():
    (row,) = U.unused_bindings(_col(clusterrolebindings=[
        F.crb("builtin", "view", F.user("alice"), builtin=True, created=OLD)]), F.UID, _log())
    assert row[0] == "FAIL" and row[1] == _CRB + "builtin"


def test_a_subject_added_to_a_builtin_binding_is_not_passed_on_its_own_subjects_use():
    # The log credits the binding, not the subject: system:masters' requests are no
    # evidence that eve used it.
    added = F.crb("cluster-admin", "cluster-admin", F.group("system:masters"),
                  F.user("eve"), builtin=True, created=OLD)
    log = _log(bindings={("ClusterRoleBinding", None, "cluster-admin"): END - DAY})
    (row,) = U.unused_bindings(_col(clusterrolebindings=[added]), F.UID, log)
    assert row[0] == "WARN" and row[1] == _CRB + "cluster-admin"
    assert "NOT established" in row[2] and "User/eve" in row[2]
    assert "Group/system:masters" in row[2]
    # Never credited at all: nobody used it, eve included.
    (row,) = U.unused_bindings(_col(clusterrolebindings=[added]), F.UID, _log())
    assert row[0] == "FAIL"


# ── what counts as use in an audit log ──────────────────────────────────────
def _iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S.123456Z", time.gmtime(epoch))


def test_audit_events_are_evidence_of_use_only_inside_their_window():
    at, before = _iso(END - DAY), _iso(START - DAY)
    events = [
        F.audit_event(at, user="system:serviceaccount:app:caller"),
        F.audit_event(at, user="system:node:ip-10-0-0-1", verb="create",
                      resource="serviceaccounts", subresource="token", namespace="app",
                      name="mounted", code=201),
        F.audit_event(at, user="system:node:ip-10-0-0-1", verb="create",
                      resource="serviceaccounts", subresource="token", namespace="app",
                      name="refused", code=403),
        F.audit_event(at, user="alice", impersonated="system:serviceaccount:app:worn"),
        F.audit_event(at, allowed_by='ClusterRoleBinding "ops-view"'),
        F.audit_event(at, allowed_by='RoleBinding "deploy/app"'),
        F.audit_event(before, user="system:serviceaccount:app:long-ago"),
        F.audit_event("not a time", user="system:serviceaccount:app:garbled"),
        "not an event",
    ]
    a = U.activity_from_events(F.UID, events, start=START, end=END, complete=True,
                               source="the test feed")
    assert a.state == U.AUDIT_READ and a.source == "the test feed"
    assert set(a.service_accounts) == {("app", "caller"), ("app", "mounted"), ("app", "worn")}
    assert a.service_accounts[("app", "caller")] == END - DAY
    assert set(a.bindings) == {("ClusterRoleBinding", None, "ops-view"),
                               ("RoleBinding", "app", "deploy")}
    partial = U.activity_from_events(F.UID, events, start=START, end=END, complete=False,
                                     source="x", reason="one page failed")
    assert partial.state == U.AUDIT_PARTIAL and partial.reason == "one page failed"


# ── wired into the scan ─────────────────────────────────────────────────────
NEW = ("K8S-KIEM-03", "K8S-KIEM-04", "K8S-KIEM-05")


def test_the_cluster_scan_emits_every_new_check_and_never_calls_anything_unused_unread():
    """The generic connector reads no audit log, so its scan proves use (a pod) or says
    "not established"; dangling bindings it decides outright."""
    from providers import k8s_plugin as P
    from engine.cnapp_provider import ScanRequest
    import json
    t = F.FakeApiServer(F.exposed_cluster())
    conn = {"provider": "kubernetes", "root_scope_uid": S.cluster_scope_uid(F.UID),
            "trust_binding": {"api_server": F.API, "ca_sha256": S.ca_fingerprint(F.CA)}}
    s = P.open_session(conn, lambda ref: json.dumps({"token": F.TOKEN, "ca_pem": F.CA}),
                       transport=t)
    sc = P.PROVIDER.scan(s, ScanRequest(scope_uid=S.cluster_scope_uid(F.UID)))
    rows = {cid: {(r.status, r.resource) for r in sc.results if r.check_id == cid}
            for cid in NEW}
    assert rows["K8S-KIEM-03"] == {("PASS", SA_ID + "app"), ("WARN", SA_ID + "legacy-ci")}
    assert ("FAIL", f"k8s:{F.UID}:_:ClusterRoleBinding:ci-full") in rows["K8S-KIEM-04"]
    assert {st for st, _r in rows["K8S-KIEM-05"]} == {"WARN"}
    assert sc._coverage.complete, "no log was configured, so nothing was attempted"


def test_evaluate_takes_the_audit_activity_and_decides_with_it():
    col = S.collect(F.FakeApiServer(F.merge(F.exposed_cluster(), {
        "serviceaccounts": [F.sa("idle", "app", created=OLD)]})))
    sc = K.evaluate(col, CLUSTER, activity=_log())
    (row,) = [r for r in sc.results if r.check_id == "K8S-KIEM-03" and SA_ID + "idle" == r.resource]
    assert row.status == "FAIL" and row.severity == "LOW"
    assert sc._coverage.complete


@pytest.mark.parametrize("log, ledger", [
    (lambda: _log(U.AUDIT_UNREAD, reason="was denied (403)", denied="logs:StartQuery"),
     "missing logs:StartQuery"),
    (lambda: _log(U.AUDIT_UNREAD, reason="failed (timeout)"), "failed (timeout)"),
    (lambda: _log(U.AUDIT_PARTIAL, reason="the query hit its row limit"), "row limit"),
    (lambda: _log(uid=F.OTHER_UID), "another cluster"),
], ids=["denied", "failed", "partial", "other-cluster"])
def test_a_configured_log_that_was_not_fully_read_reaches_the_ledger(log, ledger):
    sc = K.evaluate(S.collect(F.FakeApiServer(F.exposed_cluster())), CLUSTER, activity=log())
    for cid in ("K8S-KIEM-03", "K8S-KIEM-05"):
        assert ledger in sc._coverage.not_evaluated[cid], cid
    assert "K8S-KIEM-04" not in sc._coverage.not_evaluated, "dangling needs no log"
    assert not sc._coverage.complete


@pytest.mark.parametrize("refused, checks", [
    ("pods", ("K8S-KIEM-03",)),
    ("serviceaccounts", ("K8S-KIEM-03", "K8S-KIEM-04")),
    ("namespaces", ("K8S-KIEM-04",)),
    ("rolebindings", ("K8S-KIEM-04", "K8S-KIEM-05")),
])
def test_a_refused_read_is_not_evaluated_never_unused_or_dangling(refused, checks):
    sc = K.evaluate(S.collect(F.FakeApiServer(F.exposed_cluster(), deny=[refused])), CLUSTER,
                    activity=_log())
    for cid in checks:
        (row,) = [r for r in sc.results if r.check_id == cid]
        assert row.status == "INFO" and row.message.startswith("NOT EVALUATED"), cid


def test_the_new_checks_cite_no_cis_number_the_catalogue_does_not_hold():
    """CIS Kubernetes 2.0 section 5.1 has no recommendation on unused or dangling
    identities, so these carry the four frameworks alone."""
    for cid in NEW:
        assert "CIS-K8S" not in K.DEFS[cid].compliance, cid
        assert K.DEFS[cid].section == "K8S-KIEM"
