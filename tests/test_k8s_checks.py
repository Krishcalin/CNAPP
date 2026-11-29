"""Phase 1, Kubernetes slice 2: the posture checks for any cluster (engine/k8s_checks.py)
and their CIS Kubernetes crosswalk (engine/k8s_cis.py).

Each check is shown finding what it is for, in a cluster that also holds everything a
fresh API server creates for itself, and not finding Kubernetes' own components. Then the
guarantees: a read that did not complete is NOT EVALUATED and reaches the coverage ledger;
nothing to look at is INFO, never PASS; and every CIS citation is one the catalogue holds.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import aws_checkdef, k8s_checks as K, k8s_cis, k8s_source as S  # noqa: E402


def _scan(objects=None, **server):
    t = F.FakeApiServer(F.exposed_cluster() if objects is None else objects, **server)
    col = S.collect(t)
    return K.evaluate(col, S.ClusterInfo(F.UID, "v1.30.4", "generic")), t


def _rows(sc, cid, status=None):
    return [(r.status, r.resource, r.message) for r in sc.results
            if r.check_id == cid and (status is None or r.status == status)]


def _failed(sc, cid):
    return {r for _s, r, _m in _rows(sc, cid, "FAIL")}


def _pod(name, ns="app"):
    return f"k8s:{F.UID}:{ns}:Pod:{name}"


# ── RBAC ─────────────────────────────────────────────────────────────────────
def test_a_role_bound_to_anonymous_is_found_and_the_builtin_discovery_binding_is_not():
    sc, _ = _scan()
    assert _failed(sc, "K8S-RBAC-01") == {f"k8s:{F.UID}:_:ClusterRoleBinding:anon-read"}


def test_cluster_admin_held_by_an_operator_subject_is_found_but_not_system_masters():
    sc, _ = _scan()
    assert _failed(sc, "K8S-RBAC-02") == {f"k8s:{F.UID}:_:ClusterRoleBinding:ops-admin",
                                          f"k8s:{F.UID}:_:ClusterRoleBinding:ci-full"}


@pytest.mark.parametrize("cid, binding", [
    ("K8S-RBAC-03", "ClusterRoleBinding:secrets-bob"),
    ("K8S-RBAC-04", None),
    ("K8S-RBAC-05", "RoleBinding:deployer"),
    ("K8S-RBAC-06", "ClusterRoleBinding:esc-dave"),
    ("K8S-RBAC-08", "ClusterRoleBinding:proxy-carol"),
])
def test_each_rbac_primitive_finds_its_holder(cid, binding):
    sc, _ = _scan()
    hits = _failed(sc, cid)
    if cid == "K8S-RBAC-04":
        assert hits == {f"k8s:{F.UID}:_:ClusterRole:wild", f"k8s:{F.UID}:_:ClusterRole:full"}
    else:
        ns = "app" if binding.startswith("RoleBinding") else "_"
        assert hits == {f"k8s:{F.UID}:{ns}:{binding}"}


def test_an_administrator_is_reported_as_one_not_once_per_primitive():
    """ops and ci hold cluster-admin-shaped roles; K8S-RBAC-02 reports them, and the
    narrower primitives do not repeat them."""
    sc, _ = _scan()
    for cid in ("K8S-RBAC-03", "K8S-RBAC-05", "K8S-RBAC-06", "K8S-RBAC-07", "K8S-RBAC-08",
                "K8S-RBAC-09", "K8S-RBAC-10", "K8S-RBAC-11"):
        assert not any("ops-admin" in r or "ci-full" in r for r in _failed(sc, cid)), cid


def test_a_controller_granted_create_pods_by_kubernetes_is_not_a_finding():
    sc, _ = _scan(F.builtins())
    for cid in K.CHECKS:
        if cid.startswith("K8S-RBAC-"):
            assert _rows(sc, cid, "FAIL") == [], (cid, _rows(sc, cid, "FAIL"))
            assert _rows(sc, cid, "PASS"), cid


def _cni():
    return F.merge(F.builtins(), {
        "clusterroles": [F.cluster_role("cni", F.rule([""], ["pods"], ["create"]),
                                        F.rule([""], ["secrets"], ["get"]))],
        "clusterrolebindings": [F.crb("cni", "cni",
                                      F.svc_account("cni-agent", "kube-system"))]})


def test_a_component_installed_into_kube_system_is_reported_but_not_failed():
    """A CNI or operator installed by Helm runs as a kube-system service account under a
    binding Kubernetes did not create. It is not a FAIL: a component is expected to hold
    grants, and the API does not say which account is one.

    It used to pass in silence, and this test pinned that. The owner decided otherwise on
    2026-11-29 (adversarial review 2026-11-22, K-3): the grant is a WARN row that names the
    binding, the role and the account and says why it is not a FAIL. No PASS stands beside
    it. The ``mallory`` half is as it was: a user on the same binding fails.

    The binding used to name the user ``system:kube-scheduler`` as well. A ``system:`` user
    on a binding Kubernetes does not ship is no longer a component (K-4;
    tests/test_k8s_rbac_defaults.py), so it is not planted here."""
    objects = _cni()
    sc, _ = _scan(objects)
    for cid, can in (("K8S-RBAC-03", "read Secrets"), ("K8S-RBAC-05", "create pods")):
        assert _rows(sc, cid, "FAIL") == [], cid
        assert _rows(sc, cid, "PASS") == [], f"{cid}: a grant nobody judged is not a pass"
        ((_s, resource, msg),) = _rows(sc, cid, "WARN")
        assert resource == f"k8s:{F.UID}:_:ClusterRoleBinding:cni"
        assert "ServiceAccount/kube-system/cni-agent" in msg and can in msg
        assert "through cni (cni, cluster)" in msg
        assert "not reported as a failure" in msg and "cannot tell a component" in msg
    objects["clusterrolebindings"][-1]["subjects"].append(F.user("mallory"))
    sc, _ = _scan(objects)
    assert len(_rows(sc, "K8S-RBAC-05", "FAIL")) == 1
    assert "User/mallory" in _rows(sc, "K8S-RBAC-05", "FAIL")[0][2]
    assert len(_rows(sc, "K8S-RBAC-05", "WARN")) == 1, "the account's row stays beside it"


def test_the_kube_system_row_is_no_failed_control_and_no_passed_one():
    """The row is marked NOT EVALUATED, the words every reader takes for "no verdict". An
    unmarked WARN is counted as a failed control; a PASS as a passed one. Neither is what
    was decided."""
    from engine import aws_live_scanner as als
    from store import aws_state
    sc, _ = _scan(_cni())
    (row,) = [r for r in sc.results if r.check_id == "K8S-RBAC-03"]
    assert row.status == "WARN" and row.message.startswith("NOT EVALUATED — ")
    assert aws_state.is_not_evaluated(row)
    cis = row.compliance["CIS-K8S"]
    card = als.compliance_payload(sc.results, provider="kubernetes")["compliance_scorecard"]
    assert cis not in card["CIS-K8S"]["failed_controls"]
    assert cis in card["CIS-K8S"]["not_evaluated_controls"]
    evaluated, _missing = als._posture_evidence(sc.results, dict(sc._coverage.not_evaluated))
    assert "K8S-RBAC-03" not in evaluated, "a check that judged nothing else evaluated nothing"
    assert "K8S-RBAC-03" in {e["check_id"] for e in sc._build_finding_catalog()}, \
        "and the row is in the finding catalogue, where an operator reads it"


def test_a_failure_beside_the_kube_system_row_still_fails_the_control():
    from engine import aws_live_scanner as als
    objects = _cni()
    objects["clusterrolebindings"][-1]["subjects"].append(F.user("mallory"))
    sc, _ = _scan(objects)
    card = als.compliance_payload(sc.results, provider="kubernetes")["compliance_scorecard"]
    assert K.DEFS["K8S-RBAC-03"].compliance["CIS-K8S"] in card["CIS-K8S"]["failed_controls"]
    evaluated, _missing = als._posture_evidence(sc.results, dict(sc._coverage.not_evaluated))
    assert "K8S-RBAC-03" in evaluated


def test_a_grant_kubernetes_ships_to_a_kube_system_account_stays_silent():
    """replicaset-controller may create pods because Kubernetes says so. That is a row of
    the table of what Kubernetes ships, and it is still no row of any kind here."""
    sc, _ = _scan(F.builtins())
    for cid in K.CHECKS:
        if cid.startswith("K8S-RBAC-"):
            assert _rows(sc, cid, "WARN") == [], (cid, _rows(sc, cid, "WARN"))


@pytest.mark.parametrize("subject, label", [
    (F.user("system:serviceaccount:kube-system:cni-agent"),
     "User/system:serviceaccount:kube-system:cni-agent"),
    (F.group("system:serviceaccounts:kube-system"), "Group/system:serviceaccounts:kube-system"),
    (F.svc_account("lease-holder", "kube-node-lease"),
     "ServiceAccount/kube-node-lease/lease-holder"),
])
def test_every_form_of_the_system_account_exemption_is_said(subject, label):
    """The exemption covers an account named as a user, a system namespace's whole group
    and the other two system namespaces. Each is a WARN, as the account itself is."""
    objects = F.merge(F.builtins(), {
        "clusterroles": [F.cluster_role("reader", F.rule([""], ["secrets"], ["list"]))],
        "clusterrolebindings": [F.crb("reader", "reader", subject)]})
    sc, _ = _scan(objects)
    assert _rows(sc, "K8S-RBAC-03", "FAIL") == [] and _rows(sc, "K8S-RBAC-03", "PASS") == []
    ((_s, _r, msg),) = _rows(sc, "K8S-RBAC-03", "WARN")
    assert label in msg and "through reader (reader, cluster)" in msg


def test_a_look_alike_namespace_is_still_a_failure():
    objects = F.merge(F.builtins(), {
        "clusterroles": [F.cluster_role("reader", F.rule([""], ["secrets"], ["list"]))],
        "clusterrolebindings": [F.crb("reader", "reader",
                                      F.svc_account("cni-agent", "kube-system-tools"))]})
    sc, _ = _scan(objects)
    assert len(_rows(sc, "K8S-RBAC-03", "FAIL")) == 1 and _rows(sc, "K8S-RBAC-03", "WARN") == []


def test_the_exemption_is_said_by_every_grant_check_that_uses_it():
    """One kube-system account holding every primitive the grant checks look for: each of
    them answers WARN, K8S-RBAC-06 through both of its halves."""
    everything = (
        F.rule([""], ["secrets"], ["get"]), F.rule([""], ["pods"], ["create"]),
        F.rule(["rbac.authorization.k8s.io"], ["clusterroles"], ["bind"]),
        F.rule([""], ["users"], ["impersonate"]),
        F.rule([""], ["persistentvolumes"], ["create"]),
        F.rule([""], ["nodes/proxy"], ["get"]),
        F.rule(["certificates.k8s.io"], ["certificatesigningrequests/approval"], ["update"]),
        F.rule(["admissionregistration.k8s.io"], ["validatingwebhookconfigurations"],
               ["delete"]),
        F.rule([""], ["serviceaccounts/token"], ["create"]))
    objects = F.merge(F.builtins(), {
        "clusterroles": [F.cluster_role("operator", *everything)],
        "clusterrolebindings": [F.crb("operator", "operator",
                                      F.svc_account("operator", "kube-system"))]})
    sc, _ = _scan(objects)
    grant_checks = ["K8S-RBAC-03"] + [f"K8S-RBAC-{n:02d}" for n in range(5, 12)]
    for cid in grant_checks:
        assert _rows(sc, cid, "FAIL") == [] and _rows(sc, cid, "PASS") == [], cid
        assert _rows(sc, cid, "WARN"), cid
    assert len(_rows(sc, "K8S-RBAC-06", "WARN")) == 2


def test_a_kube_system_group_made_cluster_admin_is_said_once_by_the_admin_check():
    """K8S-RBAC-02 leaves a system namespace's service-account GROUP unfailed (an account
    there is failed: quality review 2026-11-20, #51). That is the same exemption, so it
    is the same row; the narrower checks do not repeat an administrator."""
    objects = F.merge(F.builtins(), {"clusterrolebindings": [
        F.crb("kube-system-admins", "cluster-admin",
              F.group("system:serviceaccounts:kube-system")),
        F.crb("tiller", "cluster-admin", F.svc_account("tiller", "kube-system"))]})
    sc, _ = _scan(objects)
    assert _failed(sc, "K8S-RBAC-02") == {f"k8s:{F.UID}:_:ClusterRoleBinding:tiller"}
    ((_s, resource, msg),) = _rows(sc, "K8S-RBAC-02", "WARN")
    assert resource == f"k8s:{F.UID}:_:ClusterRoleBinding:kube-system-admins"
    assert msg.startswith("NOT EVALUATED — ") and "cluster-wide administration" in msg
    assert _rows(sc, "K8S-RBAC-03", "WARN") == [] and _rows(sc, "K8S-RBAC-03", "FAIL") == []


def test_a_namespaced_clusterrole_binding_grants_in_that_namespace_only():
    objects = F.merge(F.builtins(), {
        "clusterroles": [F.cluster_role("pod-maker", F.rule([""], ["pods"], ["create"]))],
        "rolebindings": [F.rb("make", "team", "pod-maker", F.user("fay"), kind="ClusterRole")]})
    sc, _ = _scan(objects)
    (msg,) = [m for _s, _r, m in _rows(sc, "K8S-RBAC-05", "FAIL")]
    assert "namespace:team" in msg


@pytest.mark.parametrize("rule, granted", [
    (F.rule([""], ["nodes/proxy"], ["get"]), True),
    (F.rule([""], ["nodes/*"], ["get"]), True),
    (F.rule([""], ["*"], ["get"]), True),
    (F.rule(["*"], ["nodes/proxy"], ["*"]), True),
    (F.rule([""], ["nodes"], ["get"]), False),
    (F.rule(["apps"], ["nodes/proxy"], ["get"]), False),
])
def test_the_rule_evaluator_matches_subresources_and_wildcards(rule, granted):
    from engine import k8s_core
    assert k8s_core.rule_grants(rule, {"get"}, "", "nodes/proxy") is granted


# ── service accounts ─────────────────────────────────────────────────────────
def test_a_default_service_account_that_mounts_its_token_is_found():
    sc, _ = _scan()
    assert _failed(sc, "K8S-SA-01") == {f"k8s:{F.UID}:app:ServiceAccount:default"}
    assert (f"k8s:{F.UID}:locked:ServiceAccount:default"
            in {r for s, r, _m in _rows(sc, "K8S-SA-01", "PASS")})


def test_a_pod_running_as_the_default_service_account_is_found():
    sc, _ = _scan()
    assert _failed(sc, "K8S-SA-02") == {_pod("default-sa")}


# ── pod security ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize("cid, pods", [
    ("K8S-POD-01", {"priv"}),
    ("K8S-POD-02", {"hostnet"}),
    ("K8S-POD-04", {"hostnet"}),
    ("K8S-POD-05", {"priv"}),
    ("K8S-POD-08", {"priv"}),
    ("K8S-POD-10", {"hostnet"}),
])
def test_each_pod_primitive_finds_the_pod_that_allows_it(cid, pods):
    sc, _ = _scan()
    assert _failed(sc, cid) == {_pod(p) for p in pods}


def test_a_container_that_does_not_drop_net_raw_keeps_it():
    """Runtimes grant NET_RAW by default, so not dropping it is keeping it."""
    sc, _ = _scan()
    kept = {_pod(p) for p in ("priv", "hostnet", "envsecret", "default-sa")}
    assert _failed(sc, "K8S-POD-07") == kept | {_pod("in-default", "default")}
    assert _pod("good", "locked") not in _failed(sc, "K8S-POD-07")


def test_the_control_planes_own_privileged_pod_is_excluded():
    sc, _ = _scan()
    for cid in K.CHECKS:
        assert not any(":kube-system:" in r for r in _failed(sc, cid)), cid


def test_a_hardened_pod_passes_every_pod_check():
    objects = F.merge(F.builtins(), {"namespaces": [F.ns("app")], "pods": [F.hardened("ok")]})
    sc, _ = _scan(objects)
    for cid in K.CHECKS:
        if cid.startswith("K8S-POD-"):
            assert _rows(sc, cid, "FAIL") == [], cid
            assert _rows(sc, cid, "PASS"), cid


def test_the_finding_names_what_it_found():
    sc, _ = _scan()
    (msg,) = [m for _s, _r, m in _rows(sc, "K8S-POD-08", "FAIL")]
    assert "SYS_ADMIN" in msg
    (msg,) = [m for _s, _r, m in _rows(sc, "K8S-POD-10", "FAIL")]
    assert "/" in msg


def test_a_cluster_with_no_workloads_is_info_not_pass():
    """Nothing to look at is INFO. The namespace checks still judge the default namespace,
    which a fresh cluster has, with no NetworkPolicy and no admission control."""
    sc, _ = _scan(F.builtins())
    for cid in ("K8S-POD-01", "K8S-POD-12", "K8S-SA-02", "K8S-SEC-01"):
        assert [s for s, _r, _m in _rows(sc, cid)] == ["INFO"], cid
    assert [s for s, _r, _m in _rows(sc, "K8S-NET-01")] == ["FAIL"]
    no_ns = F.merge({k: v for k, v in F.builtins().items() if k != "namespaces"},
                    {"namespaces": [F.ns("kube-system")]})
    sc, _ = _scan(no_ns)
    for cid in ("K8S-NET-01", "K8S-NET-02", "K8S-ADM-01", "K8S-PSA-01"):
        assert [s for s, _r, _m in _rows(sc, cid)] == ["INFO"], cid


# ── admission, network, secrets, namespaces ──────────────────────────────────
def test_namespace_admission_is_judged_and_a_fail_open_webhook_earns_nothing():
    sc, _ = _scan()
    by_ns = {r.rsplit(":", 1)[1]: s for s, r, _m in _rows(sc, "K8S-PSA-01")}
    assert by_ns == {"app": "WARN", "web": "FAIL", "locked": "PASS", "default": "WARN"}


def test_a_fail_closed_webhook_that_selects_a_namespace_enforces_it():
    objects = F.merge(F.builtins(), {
        "namespaces": [F.ns("app", team="a"), F.ns("other", team="b")],
        "validatingwebhookconfigurations": [F.webhook_config(
            "kyverno", selector={"matchLabels": {"team": "a"}})]})
    sc, _ = _scan(objects)
    by_ns = {r.rsplit(":", 1)[1]: s for s, r, _m in _rows(sc, "K8S-PSA-01")}
    assert by_ns["app"] == "PASS" and by_ns["other"] == "WARN"
    assert [s for s, _r, _m in _rows(sc, "K8S-ADM-01")] == ["PASS"]


def test_no_visible_admission_control_is_a_warning_not_a_failure():
    objects = F.merge(F.builtins(), {"namespaces": [F.ns("app")]})
    sc, _ = _scan(objects)
    ((status, _r, msg),) = _rows(sc, "K8S-ADM-01")
    assert status == "WARN" and "would not be visible" in msg


def test_network_policy_presence_and_default_deny_are_separate_claims():
    sc, _ = _scan()
    net1 = {r.rsplit(":", 1)[1]: s for s, r, _m in _rows(sc, "K8S-NET-01")}
    net2 = {r.rsplit(":", 1)[1]: s for s, r, _m in _rows(sc, "K8S-NET-02")}
    assert net1 == {"app": "FAIL", "web": "PASS", "locked": "PASS", "default": "FAIL"}
    assert net2 == {"app": "FAIL", "web": "FAIL", "locked": "PASS", "default": "FAIL"}


def test_secrets_in_the_environment_and_workloads_in_default_are_found():
    sc, _ = _scan()
    assert _failed(sc, "K8S-SEC-01") == {_pod("envsecret")}
    assert "db-password" in _rows(sc, "K8S-SEC-01", "FAIL")[0][2]
    assert _failed(sc, "K8S-NS-01") == {_pod("in-default", "default")}


# ── never false-clean ────────────────────────────────────────────────────────
def test_a_refused_read_is_not_evaluated_and_names_the_grant():
    sc, _ = _scan(deny=["pods"])
    for cid in K.CHECKS:
        if "pods" in K.READS[cid]:
            ((status, _r, msg),) = _rows(sc, cid)
            assert status == "INFO" and msg.startswith("NOT EVALUATED"), cid
            assert sc._coverage.not_evaluated[cid] == "AccessDenied — missing list pods"
    assert "list pods" in sc._coverage.missing_actions
    assert not sc._coverage.complete


def test_a_failed_read_is_not_evaluated_and_says_why():
    sc, _ = _scan(unavailable=["networkpolicies"])
    ((status, _r, msg),) = _rows(sc, "K8S-NET-01")
    assert status == "INFO" and "failed (timeout)" in msg
    assert "networkpolicies" in sc._coverage.not_evaluated["K8S-NET-01"]


def test_with_every_read_refused_nothing_passes():
    sc, _ = _scan(deny_all=True)
    assert not [r for r in sc.results if r.status == "PASS"]
    # a check for another distribution is refused and says so; every other is a gap
    assert all(r.message.startswith(("NOT EVALUATED", "NOT APPLICABLE")) for r in sc.results)
    assert {r.check_id for r in sc.results if r.message.startswith("NOT APPLICABLE")}         == set(K.DISTRO_ONLY)


def test_an_empty_rbac_read_is_not_a_cluster_with_no_grants():
    objects = F.merge({k: v for k, v in F.builtins().items() if k != "clusterroles"},
                      {"clusterroles": []})
    sc, _ = _scan(objects)
    for cid in K.CHECKS:
        if cid.startswith("K8S-RBAC-"):
            assert [s for s, _r, _m in _rows(sc, cid)] == ["INFO"], cid


def test_every_page_is_read():
    whole, _ = _scan()
    paged, t = _scan(page_size=1)
    assert t.split >= 5
    assert {(r.check_id, r.resource, r.status) for r in whole.results} == \
        {(r.check_id, r.resource, r.status) for r in paged.results}


# ── the declarations ─────────────────────────────────────────────────────────
def test_every_check_is_registered_for_kubernetes_with_a_runnable_fix():
    regs = aws_checkdef.for_provider("kubernetes")
    assert set(K.DEFS) == set(K.CHECKS) == set(K.READS) <= set(regs)
    for d in K.DEFS.values():
        assert d.remediation.startswith("kubectl "), d.id


def test_every_check_asks_only_for_the_reads_it_makes():
    for cid, d in K.DEFS.items():
        assert {p.action for p in d.permissions} == \
            {f"list {S.resource(n).resource}" for n in K.READS[cid]}, cid
        assert not any("secret" in p.action for p in d.permissions), cid


# ── the CIS crosswalk ────────────────────────────────────────────────────────
def test_the_catalogue_is_the_131_recommendations_of_edition_2_0():
    recs = k8s_cis.recommendations()
    assert len(recs) == len(set(recs)) == 131
    assert sum(1 for r in recs if r.startswith("5.")) == 34
    assert recs[:2] == ["1.1.1", "1.1.2"] and "2.7" in recs and "2.8" not in recs
    assert recs[-1] == "5.6.4" and k8s_cis.VERSION == "2.0"


def test_every_citation_is_in_the_catalogue_and_decidable_through_the_api():
    cited = {d.compliance.get("CIS-K8S") for d in K.DEFS.values()} - {None}
    assert cited and cited <= set(k8s_cis.recommendations())
    assert all(k8s_cis.where(c) == "api" for c in cited)


def test_every_api_decidable_recommendation_has_a_check():
    cited = {d.compliance.get("CIS-K8S") for d in K.DEFS.values()}
    assert set(k8s_cis.api_decidable()) <= cited
    assert len(k8s_cis.api_decidable()) == 28


def test_what_the_api_cannot_decide_says_why_and_is_only_section_5():
    assert set(k8s_cis.NOT_FROM_API) <= set(k8s_cis.recommendations())
    assert all(n.startswith("5.") and len(why) > 40 for n, why in k8s_cis.NOT_FROM_API.items())
    assert {k8s_cis.where(n) for n in k8s_cis.recommendations() if not n.startswith("5.")} \
        == {"node"}
