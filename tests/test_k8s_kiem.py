"""engine/k8s_kiem — who inside a cluster can become cluster-admin (Kubernetes slice 3).

What these pin:
  * each escalation primitive is found, at cluster scope unconditionally and at namespace
    scope as CONDITIONED;
  * a subject that already holds cluster-admin is K8S-RBAC-02's finding, not KIEM-01's, but
    still carries the graph edge (so a pod running as it has a path);
  * Kubernetes' own components and its reconciled bindings are never escalation edges;
  * a pod running as an escalating account is reported, and the graph carries
    pod -> ServiceAccount -> cluster-admin so the path engine can walk it;
  * a workload-identity annotation is a HINT carried on the node for the join, never an
    edge on its own, and it travels with the cluster's issuer and the exact subject;
  * an incomplete RBAC read builds no graph and leaves the checks NOT EVALUATED.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_checks as K, k8s_kiem as KIEM                     # noqa: E402
from engine.k8s_source import ClusterInfo, Collection                    # noqa: E402

ISSUER = "https://oidc.example.invalid/cluster"
CLUSTER = ClusterInfo(uid=F.UID, version="v1.30.4", distro="generic")
ADMIN = f"ow:k8s:cluster-admin:{F.UID}"


def _col(**objects) -> Collection:
    base = {"clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
            "serviceaccounts": [], "pods": []}
    base.update(objects)
    return Collection(items=base)


def _analyze(issuer=ISSUER, **objects):
    return KIEM.analyze(_col(**objects), CLUSTER, issuer)


# ── the escalation primitives ────────────────────────────────────────────────
PRIMITIVES = [
    ("bind or escalate roles", F.rule(["rbac.authorization.k8s.io"], ["clusterroles"],
                                      ["escalate"])),
    ("impersonate identities", F.rule([""], ["users"], ["impersonate"])),
    ("create pods as any service account", F.rule([""], ["pods"], ["create"])),
    ("run commands in pods", F.rule([""], ["pods/exec"], ["create"])),
    ("inject ephemeral containers", F.rule([""], ["pods/ephemeralcontainers"], ["patch"])),
    ("read Secrets", F.rule([""], ["secrets"], ["list"])),
    ("mint service-account tokens", F.rule([""], ["serviceaccounts/token"], ["create"])),
    ("reach the kubelet API", F.rule([""], ["nodes/proxy"], ["get"])),
    ("approve certificate requests",
     F.rule(["certificates.k8s.io"], ["certificatesigningrequests/approval"], ["update"])),
    ("change admission webhooks",
     F.rule(["admissionregistration.k8s.io"], ["validatingwebhookconfigurations"], ["create"])),
    ("create host-mounting PersistentVolumes", F.rule([""], ["persistentvolumes"], ["create"])),
    # Review 2026-11-09, R-20: "create pods" was the only workload route planted here, so
    # every route to a pod that is not called that passed. The conditioned one (create
    # Secrets) is pinned in tests/test_k8s_azure_review_regressions.py.
] + [(label, r) for _subject, r, label in F.WORKLOAD_ROUTES
     if label != "create service-account token Secrets"]


@pytest.mark.parametrize("label, rule", PRIMITIVES, ids=[p[0] for p in PRIMITIVES])
def test_every_escalation_primitive_reaches_cluster_admin(label, rule):
    a = _analyze(clusterroles=[F.cluster_role("risky", rule)],
                 clusterrolebindings=[F.crb("granted", "risky", F.user("mallory"))])
    (row,) = a.rows["subject"]
    assert row[0] == "FAIL" and label in row[2] and "cluster-wide" in row[2]
    (edge,) = a.graph.edges("CAN_PRIVESC_TO")
    assert edge["dst"] == ADMIN and edge["props"]["conditioned"] is False
    assert label in edge["props"]["primitives"]


def test_a_primitive_held_in_one_namespace_only_is_conditioned():
    a = _analyze(roles=[F.role("deployer", "app", F.rule([""], ["pods"], ["create"]))],
                 rolebindings=[F.rb("deployer", "app", "deployer", F.user("erin"))])
    (row,) = a.rows["subject"]
    assert "within a namespace" in row[2]
    (edge,) = a.graph.edges("CAN_PRIVESC_TO")
    assert edge["props"]["conditioned"] is True


def test_a_cluster_admin_is_not_kiems_finding_but_still_carries_the_edge():
    """K8S-RBAC-02 reports the binding; KIEM reports the NON-obvious escalators. The edge
    exists either way, so a pod running as the account still has a path."""
    a = _analyze(clusterroles=[F.cluster_role("cluster-admin",
                                              F.rule(["*"], ["*"], ["*"]))],
                 clusterrolebindings=[F.crb("ops", "cluster-admin",
                                            F.svc_account("ci", "app"))])
    assert a.rows["subject"] == [("PASS", f"k8s:{F.UID}:_:Cluster:{F.UID}",
                                  "No operator-granted subject can escalate to cluster-admin")]
    (edge,) = a.graph.edges("CAN_PRIVESC_TO")
    assert "cluster-admin" in edge["props"]["primitives"]


def test_kubernetes_own_components_and_reconciled_bindings_are_never_escalations():
    """Kubernetes' own grant is the exact subject on the exact binding and role it ships
    (``k8s_rbac_defaults``), and a system namespace's account. This test used to plant a
    labelled binding to ``someone`` and an operator's binding to a ``system:`` user as
    Kubernetes' own: both were the false clean of adversarial review 2026-11-22 (K-1,
    K-4) and are now pinned as findings in tests/test_k8s_rbac_defaults.py."""
    a = _analyze(
        clusterroles=[
            F.cluster_role("system:kube-controller-manager",
                           F.rule([""], ["secrets"], ["list"]), builtin=True),
            F.cluster_role("secret-reader", F.rule([""], ["secrets"], ["list"]))],
        clusterrolebindings=[
            F.crb("system:kube-controller-manager", "system:kube-controller-manager",
                  F.user("system:kube-controller-manager"), builtin=True),
            F.crb("kube-system-sa", "secret-reader", F.svc_account("coredns", "kube-system")),
        ])
    assert a.rows["subject"][0][0] == "PASS"
    assert a.graph.edges("CAN_PRIVESC_TO") == []


def test_the_all_authenticated_group_is_an_escalation_not_a_system_subject():
    a = _analyze(clusterroles=[F.cluster_role("pods", F.rule([""], ["pods"], ["create"]))],
                 clusterrolebindings=[F.crb("everyone", "pods",
                                            F.group("system:authenticated"))])
    (row,) = a.rows["subject"]
    assert row[0] == "FAIL" and "system:authenticated" in row[2]
    assert row[1] == f"k8s:{F.UID}:_:Group:system:authenticated"


# ── the workloads that carry the reach ──────────────────────────────────────
def test_a_pod_running_as_an_escalating_account_is_reported_and_walkable():
    a = _analyze(
        clusterroles=[F.cluster_role("secret-reader", F.rule([""], ["secrets"], ["list"]))],
        clusterrolebindings=[F.crb("reader", "secret-reader", F.svc_account("reader", "app"))],
        serviceaccounts=[F.sa("reader", "app")],
        pods=[F.pod("api", "app", sa="reader"), F.pod("other", "app", sa="plain")])
    (row,) = [r for r in a.rows["pod"] if r[0] == "FAIL"]
    assert "api" in row[1] and "runs as service account reader" in row[2]
    assert [e["kind"] for e in a.graph.out_edges(row[1])] == ["HAS_ROLE"]
    (path,) = a.paths
    assert path.nodes[0] == row[1] and path.terminal == ADMIN
    assert path.terminal_kind == "admin" and path.severity in ("CRITICAL", "HIGH")


def test_a_pod_in_a_system_namespace_is_not_a_workload_finding():
    a = _analyze(
        clusterroles=[F.cluster_role("secret-reader", F.rule([""], ["secrets"], ["list"]))],
        clusterrolebindings=[F.crb("reader", "secret-reader", F.svc_account("reader", "app"))],
        pods=[F.pod("sys", "kube-system", sa="reader")])
    assert [r[0] for r in a.rows["pod"]] == ["INFO"]
    assert a.graph.nodes("KubePod") == []


def test_a_cluster_with_no_workloads_says_so_rather_than_passing():
    a = _analyze()
    assert [r[0] for r in a.rows["pod"]] == ["INFO"]


# ── workload identity: a hint for the join, never an edge here ───────────────
def test_a_workload_identity_annotation_travels_with_the_issuer_and_the_subject():
    a = _analyze(serviceaccounts=[F.sa("wi", "app", wi_client_id="client-xyz"),
                                  F.sa("plain", "app")],
                 pods=[F.pod("wi-pod", "app", sa="wi")])
    (row,) = [r for r in a.rows["wi"] if r[0] == "INFO"]
    assert "client-xyz" in row[2] and "when the Azure tenant is connected" in row[2]
    (node,) = [n for n in a.graph.nodes("KubeServiceAccount")
               if n["props"].get("azure_client_id")]
    assert node["props"]["wi_subject"] == "system:serviceaccount:app:wi"
    assert node["props"]["cluster_issuer"] == ISSUER
    # the annotation alone grants nothing in the cluster, so no escalation edge
    assert a.graph.edges("CAN_PRIVESC_TO") == []
    # but the pod is joined to it, so the cross-cloud path has its first hop
    assert [e["dst"] for e in a.graph.edges("HAS_ROLE")] == [node["id"]]


def test_an_unread_issuer_leaves_the_subject_unmatchable_rather_than_guessed():
    a = _analyze(issuer=None, serviceaccounts=[F.sa("wi", "app", wi_client_id="c")])
    (node,) = [n for n in a.graph.nodes("KubeServiceAccount")]
    assert node["props"]["azure_client_id"] == "c"
    assert node["props"].get("cluster_issuer") is None


def test_a_cluster_with_no_federated_service_account_passes():
    a = _analyze(serviceaccounts=[F.sa("plain", "app")])
    assert [r[0] for r in a.rows["wi"]] == ["PASS"]


# ── never false-clean ────────────────────────────────────────────────────────
@pytest.mark.parametrize("missing", ["clusterroles", "clusterrolebindings", "roles",
                                     "rolebindings"])
def test_an_incomplete_rbac_read_builds_no_graph(missing):
    col = _col(clusterroles=[F.cluster_role("x", F.rule([""], ["secrets"], ["list"]))])
    del col.items[missing]
    col.not_evaluated[missing] = "was denied (403)"
    a = KIEM.analyze(col, CLUSTER, ISSUER)
    assert a.graph is None and a.paths == [] and a.rows == {"subject": [], "pod": [], "wi": []}


@pytest.mark.parametrize("cid", ["K8S-KIEM-01", "K8S-KIEM-02", "K8S-WI-01"])
def test_a_refused_read_leaves_each_kiem_check_not_evaluated(cid):
    col = Collection(items={}, not_evaluated={n: "was denied (403)" for n in K.READS[cid]},
                     denied={n: f"list {n}" for n in K.READS[cid]})
    sc = K.evaluate(col, CLUSTER)
    (row,) = [r for r in sc.results if r.check_id == cid]
    assert row.status == "INFO" and "NOT EVALUATED" in row.message
    assert "AccessDenied" in sc._coverage.not_evaluated[cid]
    assert not sc._coverage.complete


def test_an_empty_rbac_read_is_not_a_cluster_with_no_escalation():
    sc = K.evaluate(Collection(items={n: [] for n in
                                      ("clusterroles", "clusterrolebindings", "roles",
                                       "rolebindings", "pods", "serviceaccounts",
                                       "namespaces", "networkpolicies",
                                       "validatingwebhookconfigurations")}), CLUSTER)
    for cid in ("K8S-KIEM-01", "K8S-KIEM-02"):
        (row,) = [r for r in sc.results if r.check_id == cid]
        assert row.status == "INFO" and "no working API server" in row.message


# ── the scan carries the graph ───────────────────────────────────────────────
def test_the_cluster_scan_carries_the_identity_graph_and_its_paths():
    from hub.cnapp_service import serialize_scanner
    from engine import k8s_source as S
    t = F.FakeApiServer(F.exposed_cluster(), issuer=ISSUER)
    col = S.collect(t)
    sc = K.evaluate(col, CLUSTER, issuer=S.oidc_issuer(t))
    out = serialize_scanner(sc)
    assert out["graph"]["nodes"] > 0 and out["graph_full"]["nodes"]
    assert any(r["check_id"] == "K8S-KIEM-01" and r["status"] == "FAIL"
               for r in out["results"])
    admin = [n for n in out["graph_full"]["nodes"] if n["kind"] == "KubeAdminCapability"]
    assert admin and admin[0]["issuer"] == ISSUER


# ── a pod carries an account's reach only if it holds the account's token ─────
def _escalating(**pod_kw):
    return _analyze(
        clusterroles=[F.cluster_role("secret-reader", F.rule([""], ["secrets"], ["list"]))],
        clusterrolebindings=[F.crb("reader", "secret-reader", F.svc_account("reader", "app"))],
        serviceaccounts=[F.sa("reader", "app", automount=pod_kw.pop("sa_automount", None))],
        pods=[F.pod("api", "app", sa="reader", **pod_kw)])


@pytest.mark.parametrize("pod_kw", [
    {"automount": False},                         # the pod opts out
    {"sa_automount": False},                      # the account opts out, the pod is silent
], ids=["pod-opts-out", "account-opts-out"])
def test_a_pod_that_holds_no_token_carries_none_of_the_accounts_reach(pod_kw):
    """Code execution in such a pod has no API identity to use; reporting it would be a
    false positive, and the spec proves the token is absent."""
    a = _escalating(**pod_kw)
    assert [r[0] for r in a.rows["pod"]] == ["PASS"]
    assert a.graph.nodes("KubePod") == [] and a.paths == []


def test_the_pods_own_automount_overrides_its_accounts():
    a = _escalating(automount=True, sa_automount=False)
    assert [r[0] for r in a.rows["pod"]] == ["FAIL"]


def test_a_projected_api_token_is_a_token_even_with_automount_off():
    a = _escalating(automount=False, volumes=[F.projected_token(audience=None)])
    assert [r[0] for r in a.rows["pod"]] == ["FAIL"]
    (edge,) = a.graph.edges("HAS_ROLE")
    assert edge["props"]["api_token"] is True


def test_an_exchange_only_token_reaches_the_cloud_but_not_the_api():
    """The webhook-injected token's audience is api://AzureADTokenExchange, which the API
    server does not accept: the pod keeps its cloud reach (for the join) but has no
    in-cluster reach, so it is neither a KIEM-02 finding nor an in-cluster path source."""
    a = _escalating(automount=False, volumes=[F.projected_token()])
    assert [r[0] for r in a.rows["pod"]] == ["PASS"]
    (edge,) = a.graph.edges("HAS_ROLE")
    assert edge["props"]["api_token"] is False
    assert edge["props"]["exchange_audiences"] == [F.WI_AUDIENCE]
    assert a.paths == []


def test_the_default_pod_holds_an_api_token_and_no_exchange_token():
    a = _escalating()
    (edge,) = a.graph.edges("HAS_ROLE")
    assert edge["props"]["api_token"] is True and edge["props"]["exchange_audiences"] == []


def test_a_rolebinding_service_account_without_a_namespace_is_the_bindings_own():
    """RBAC reads a RoleBinding's ServiceAccount subject that omits ``namespace`` in the
    binding's namespace. Keyed on namespace None, the account's pods looked unprivileged
    and K8S-KIEM-02 missed them (found beside P0.11)."""
    a = _analyze(
        roles=[F.role("pod-maker", "app", F.rule([""], ["pods"], ["create"]))],
        rolebindings=[F.rb("make", "app", "pod-maker",
                           {"kind": "ServiceAccount", "name": "deployer"})],
        serviceaccounts=[F.sa("deployer", "app")],
        pods=[F.pod("ci", "app", sa="deployer")])
    flagged = [r for r in a.rows["pod"] if r[0] in ("FAIL", "WARN")]
    assert flagged and "runs as service account deployer" in flagged[0][2]
    from engine import k8s_core
    granted = k8s_core.subjects_granted([], [], [F.role("pod-maker", "app",
                                                        F.rule([""], ["pods"], ["create"]))],
                                        [F.rb("make", "app", "pod-maker",
                                              {"kind": "ServiceAccount", "name": "deployer"})],
                                        {"create"}, "", "pods")
    assert granted[0]["subject"]["namespace"] == "app"
    # a ClusterRoleBinding must name the namespace: nothing is defaulted there
    assert k8s_core.effective_subject({"kind": "ServiceAccount", "name": "x"}, None,
                                      True) == {"kind": "ServiceAccount", "name": "x"}
