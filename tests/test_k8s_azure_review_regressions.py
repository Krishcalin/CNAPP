"""Regressions for the Kubernetes and Azure HIGH findings of the 2026-11-09 adversarial
review (docs/reviews/2026-11-09-adversarial-review.md, "Azure and Kubernetes").

Each was a false clean, and each reproduced over the repo's own fakes because the fixtures
held inputs only in the shape the code already read:

  * R-20  writing a workload controller, updating a running pod, and writing Secrets were
          not escalation primitives, so a subject holding one was a clean cluster;
  * R-21  ``system:serviceaccounts`` (every pod's identity) and ``system:nodes`` were
          skipped as Kubernetes components, so cluster-admin bound to them passed;
  * R-22  workload identity in a ``kube-*`` namespace was skipped, so the cross-cloud join
          had nothing to match and K8S-WI-01 passed;
  * R-26  an unreadable OpenID discovery document removed the cross-cloud path, and the
          coverage said complete;
  * R-32  an inbound NAT rule bound to a backend pool (API 2021-08-01) was no way in;
  * R-33  a load-balancer frontend from a public IP prefix was read as private.

The shapes are planted where every consumer sees them as well: tests/_fake_k8s.py
(``WORKLOAD_ROUTES``, ``population_grants``, ``issuer_status``), tests/_fake_azure.py
(``load_balancer(pool_nats=...)`` and prefix frontends) and the Azure GA gate's estate
(tests/_synthetic_azure.py: #1 behind both load-balancer forms, #5 in kube-system).
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as A                                                  # noqa: E402
import _fake_k8s as F                                                    # noqa: E402
from engine import azure_graph as G, azure_inventory as I                # noqa: E402
from engine import cnapp_join as J, k8s_checks as K, k8s_core            # noqa: E402
from engine import k8s_kiem as KIEM, k8s_source as S                     # noqa: E402

ISSUER = "https://oidc.example.invalid/cluster"
UAA = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
CLUSTER = S.ClusterInfo(uid=F.UID, version="v1.30.4", distro="generic")
ADMIN = f"ow:k8s:cluster-admin:{F.UID}"
CLUSTER_SCOPE = S.cluster_scope_uid(F.UID)


def _scan(objects, **server):
    t = F.FakeApiServer(objects, issuer=server.pop("issuer", ISSUER), **server)
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))


def _rows(sc, cid, status=None):
    return [(r.status, r.resource, r.message) for r in sc.results
            if r.check_id == cid and (status is None or r.status == status)]


def _sa_node(ns, name):
    return f"k8s:{F.UID}:{ns}:ServiceAccount:{name}"


def _pod_node(ns, name):
    return f"k8s:{F.UID}:{ns}:Pod:{name}"


# ── R-20: the routes to a pod that are not called "create pods" ──────────────
@pytest.mark.parametrize("subject, rule, label", F.WORKLOAD_ROUTES,
                         ids=[s for s, _r, _l in F.WORKLOAD_ROUTES])
def test_r20_each_workload_route_is_an_escalation(subject, rule, label):
    sc = _scan(F.merge(F.builtins(), {
        "clusterroles": [F.cluster_role("route", rule)],
        "clusterrolebindings": [F.crb("route", "route", F.user(subject))]}))
    (row,) = _rows(sc, "K8S-KIEM-01", "FAIL")
    assert subject in row[2] and label in row[2] and "cluster-wide" in row[2]
    (edge,) = [e for e in sc.graph.edges("CAN_PRIVESC_TO")
               if e["src"] == f"k8s:{F.UID}:_:User:{subject}"]
    assert edge["dst"] == ADMIN and label in edge["props"]["primitives"]
    conditioned = label == "create service-account token Secrets"
    assert edge["props"]["conditioned"] is conditioned
    if conditioned:
        assert "read back" in edge["props"]["condition"] and "one step remains" in row[2]


@pytest.mark.parametrize("subject", ["deployer-eve", "sts-ivy", "jobs-hal", "rc-jan",
                                     "pod-editor-frank"])
def test_r20_a_workload_route_is_also_k8s_rbac_05(subject):
    """CIS 5.1.4's "create pods" by another name: the controller creates the pod its
    writer chose, and an update swaps a running pod's image."""
    sc = _scan(F.merge(F.builtins(), F.workload_routes()))
    hits = {r for _s, r, _m in _rows(sc, "K8S-RBAC-05", "FAIL")}
    assert f"k8s:{F.UID}:_:ClusterRoleBinding:route-{subject}" in hits


def test_r20_the_secret_routes_are_not_k8s_rbac_05():
    sc = _scan(F.merge(F.builtins(), F.workload_routes()))
    hits = {r for _s, r, _m in _rows(sc, "K8S-RBAC-05", "FAIL")}
    assert not any("secret" in h for h in hits)


def test_r20_a_pod_running_as_a_deployer_account_takes_the_cluster():
    """The account can write a Deployment whose pods run as kube-system's admin account:
    code execution in the pod is that, one apply away."""
    sc = _scan(F.merge(F.builtins(), {
        "namespaces": [F.ns("app")],
        "clusterroles": [F.cluster_role("deployer",
                                        F.rule(["apps"], ["deployments"], ["create"]))],
        "clusterrolebindings": [F.crb("ci-deploys", "deployer", F.svc_account("ci", "app"))],
        "serviceaccounts": [F.sa("ci", "app")],
        "pods": [F.pod("ci-runner", "app", sa="ci")]}))
    (row,) = _rows(sc, "K8S-KIEM-02", "FAIL")
    assert row[1] == _pod_node("app", "ci-runner")
    (path,) = sc.attack_paths
    assert path.nodes == (_pod_node("app", "ci-runner"), _sa_node("app", "ci"), ADMIN)
    assert not path.conditioned


def test_r20_a_workload_route_held_in_one_namespace_is_conditioned():
    sc = _scan(F.merge(F.builtins(), {"namespaces": [F.ns("team")]},
                       F.workload_routes(namespace="team")))
    rows = _rows(sc, "K8S-KIEM-01", "FAIL")
    assert len(rows) == len(F.WORKLOAD_ROUTES)
    assert all("within a namespace" in m for _s, _r, m in rows)
    assert all(e["props"]["conditioned"] for e in sc.graph.edges("CAN_PRIVESC_TO"))


# ── R-21: the system: groups that are populations, not components ────────────
def test_r21_cluster_admin_for_every_service_account_is_found():
    sc = _scan(F.merge(F.builtins(), F.population_grants()))
    assert {r for _s, r, _m in _rows(sc, "K8S-RBAC-02", "FAIL")} == {
        f"k8s:{F.UID}:_:ClusterRoleBinding:everyone-admin",
        f"k8s:{F.UID}:_:ClusterRoleBinding:nodes-admin"}
    # admin (create pods, read Secrets) to every account in app is an escalation
    (row,) = _rows(sc, "K8S-KIEM-01", "FAIL")
    assert row[1] == f"k8s:{F.UID}:_:Group:system:serviceaccounts:app"
    assert "Group/system:serviceaccounts:app" in {
        m.split(" can ")[0] for _s, _r, m in _rows(sc, "K8S-RBAC-03", "FAIL")}


def test_r21_every_pod_carries_what_its_accounts_group_holds():
    sc = _scan(F.merge(F.builtins(), F.population_grants()))
    (row,) = _rows(sc, "K8S-KIEM-02", "FAIL")
    assert row[1] == _pod_node("app", "web-0")
    assert "holds cluster-admin" in row[2] and "system:serviceaccounts" in row[2]
    (edge,) = sc.graph.out_edges(_sa_node("app", "web"), {"CAN_PRIVESC_TO"})
    assert edge["props"]["conditioned"] is False
    assert "system:serviceaccounts" in edge["props"]["through"]
    assert any(p.nodes == (_pod_node("app", "web-0"), _sa_node("app", "web"), ADMIN)
               for p in sc.attack_paths)


def test_r21_a_service_account_named_as_a_user_is_that_account():
    sc = _scan(F.merge(F.builtins(), {
        "namespaces": [F.ns("app")], "serviceaccounts": [F.sa("web", "app")],
        "pods": [F.pod("web-0", "app", sa="web")],
        "clusterrolebindings": [F.crb("web-admin", "cluster-admin",
                                      F.user("system:serviceaccount:app:web"))]}))
    assert _rows(sc, "K8S-RBAC-02", "FAIL")
    (row,) = _rows(sc, "K8S-KIEM-02", "FAIL")
    assert row[1] == _pod_node("app", "web-0")


@pytest.mark.parametrize("subject, system", [
    ({"kind": "Group", "name": "system:serviceaccounts"}, False),
    ({"kind": "Group", "name": "system:serviceaccounts:app"}, False),
    ({"kind": "Group", "name": "system:nodes"}, False),
    ({"kind": "Group", "name": "system:bootstrappers:kubeadm:default-node-token"}, False),
    ({"kind": "User", "name": "system:serviceaccount:app:web"}, False),
    ({"kind": "Group", "name": "system:authenticated"}, False),
    # A name alone is no component (review 2026-11-22, K-4): Kubernetes' own users and
    # groups are exempt only where it ships them, by the table in k8s_rbac_defaults.
    ({"kind": "Group", "name": "system:masters"}, False),
    ({"kind": "User", "name": "system:kube-scheduler"}, False),
    ({"kind": "User", "name": "system:kube-controller-manager"}, False),
    ({"kind": "User", "name": "system:backdoor"}, False),
    # a system namespace's accounts stay components (K-3 is the owner's decision)
    ({"kind": "Group", "name": "system:serviceaccounts:kube-system"}, True),
    ({"kind": "User", "name": "system:serviceaccount:kube-system:coredns"}, True),
    ({"kind": "ServiceAccount", "namespace": "kube-system", "name": "coredns"}, True),
])
def test_r21_which_system_names_are_components(subject, system):
    assert k8s_core.is_system_account(subject) is system


def test_r21_the_builtin_service_account_discovery_binding_is_still_not_a_finding():
    """Kubernetes binds system:service-account-issuer-discovery to system:serviceaccounts
    itself (rbac-defaults); a population group in a reconciled binding is no finding."""
    objects = F.builtins()
    objects["clusterroles"].append(F.cluster_role(
        "system:service-account-issuer-discovery",
        {"nonResourceURLs": [S.ISSUER_PATH], "verbs": ["get"]}, builtin=True))
    objects["clusterrolebindings"].append(F.crb(
        "system:service-account-issuer-discovery", "system:service-account-issuer-discovery",
        F.group("system:serviceaccounts"), builtin=True))
    sc = _scan(objects)
    for cid in K.CHECKS:
        if cid.startswith(("K8S-RBAC-", "K8S-KIEM-")):
            assert _rows(sc, cid, "FAIL") == [], cid


# ── R-22: workload identity in a kube-* namespace ────────────────────────────
def _keda(ns):
    return F.merge(F.builtins(), {
        "namespaces": [F.ns("app")],
        "serviceaccounts": [F.sa("keda-operator", ns, wi_client_id="client-keda")],
        "pods": [F.pod("keda-operator-7d9", ns, sa="keda-operator",
                       volumes=[F.projected_token()])]})


def _azure(subject, issuer=ISSUER):
    e = A.exposed_estate()
    e["managed_identity"] = [A.managed_identity("mi-keda", principal="pid-keda")]
    e["role_assignments"] = list(e["role_assignments"]) + [
        A.role_assignment("pid-keda", UAA, name="keda-uaa")]
    snap = I.collect(A.FakeResourceGraph(e), A.SCOPE)
    I.collect_federated_credentials(
        A.FakeFederatedCredentials({"mi-keda": [A.fic("k8s", issuer, subject)]}), snap)
    return G.analyze(snap).graph.to_dict()


@pytest.mark.parametrize("ns", ["kube-system", "kube-addons"])
def test_r22_a_kube_system_workload_identity_is_reported_and_joined(ns):
    sc = _scan(_keda(ns))
    (row,) = _rows(sc, "K8S-WI-01")
    assert row[0] == "INFO" and row[1] == _sa_node(ns, "keda-operator")
    res = J.analyze({CLUSTER_SCOPE: sc.graph.to_dict(),
                     A.SCOPE: _azure(f"system:serviceaccount:{ns}:keda-operator")})
    (edge,) = res.wi_edges
    assert edge.service_account == _sa_node(ns, "keda-operator") and not edge.conditioned
    (path,) = res.paths
    assert path.nodes[:3] == (_pod_node(ns, "keda-operator-7d9"),
                              _sa_node(ns, "keda-operator"), "ow:azure:principal:pid-keda")
    assert not path.conditioned


def test_r22_a_kube_system_pod_is_still_no_in_cluster_workload_finding():
    """The cloud identity is followed; the in-cluster reach of the control plane's own
    accounts is still not the operator's finding."""
    sc = _scan(_keda("kube-system"))
    assert [r[0] for r in _rows(sc, "K8S-KIEM-02")] == ["INFO"]
    assert sc.attack_paths == ()


# ── R-26: the cluster's OpenID issuer is read, unread or absent ──────────────
@pytest.mark.parametrize("response, state, denied", [
    (S.Response(200, {"issuer": ISSUER}), "read", None),
    (S.Response(403), "unread", S.ISSUER_GRANT),
    (S.Response(401), "unread", S.ISSUER_GRANT),
    (S.Response(429), "unread", None),
    (S.Response(0, None, "timeout"), "unread", None),
    (S.Response(503), "unread", None),
    (S.Response(404), "absent", None),
    (S.Response(200, {}), "absent", None),
])
def test_r26_the_issuer_read_is_tri_state(response, state, denied):
    iss = S.read_issuer(lambda path, params: response)
    assert (iss.state, iss.denied) == (state, denied)
    assert (iss.issuer == ISSUER) is (state == "read")


def _wi_cluster():
    return F.merge(F.builtins(), {
        "namespaces": [F.ns("app")],
        "serviceaccounts": [F.sa("wi", "app", wi_client_id="client-mi")],
        "pods": [F.pod("wi-pod", "app", sa="wi", volumes=[F.projected_token()])]})


def test_r26_a_refused_issuer_is_a_coverage_gap_naming_the_grant():
    sc = _scan(_wi_cluster(), issuer_status=403)
    assert not sc._coverage.complete
    assert "K8S-WI-01" in sc._coverage.not_evaluated
    assert S.ISSUER_GRANT in sc._coverage.missing_actions
    (admin,) = sc.graph.nodes("KubeAdminCapability")
    assert admin["props"]["issuer_state"] == "unread"
    (row,) = _rows(sc, "K8S-WI-01")
    assert "denied (403)" in row[2] and "CONDITIONED" in row[2]


def test_r26_a_document_the_server_does_not_serve_is_not_a_gap():
    sc = _scan(_wi_cluster(), issuer=None)
    assert sc._coverage.complete
    (node,) = [n for n in sc.graph.nodes("KubeServiceAccount")]
    assert node["props"]["issuer_state"] == "absent"


@pytest.mark.parametrize("server", [{"issuer_status": 403}, {"issuer": None}],
                         ids=["refused", "absent"])
def test_r26_an_unread_issuer_joins_the_exact_subject_conditioned(server):
    sc = _scan(_wi_cluster(), **server)
    res = J.analyze({CLUSTER_SCOPE: sc.graph.to_dict(),
                     A.SCOPE: _azure("system:serviceaccount:app:wi")})
    (edge,) = res.wi_edges
    assert edge.conditioned and edge.issuer == ISSUER
    (e,) = res.graph.out_edges(_sa_node("app", "wi"), {"CAN_ASSUME"})
    assert e["props"]["conditioned"] is True and "not established" in e["props"]["condition"]
    (path,) = res.paths
    assert path.conditioned


def test_r26_an_unread_issuer_still_needs_the_exact_subject():
    sc = _scan(_wi_cluster(), issuer_status=403)
    res = J.analyze({CLUSTER_SCOPE: sc.graph.to_dict(),
                     A.SCOPE: _azure("system:serviceaccount:app:someone-else")})
    assert res.wi_edges == [] and res.paths == []


def test_r26_a_credential_for_another_connected_clusters_issuer_is_not_this_clusters():
    """Two clusters: one whose issuer was read and is the credential's, one whose issuer
    was refused. Both run app/wi. The trust is the first cluster's, and only it is joined."""
    read = _scan(_wi_cluster())
    other = F.FakeApiServer(_wi_cluster(), uid=F.OTHER_UID, issuer_status=403)
    refused = K.evaluate(S.collect(other), S.discover(other), issuer=S.read_issuer(other))
    res = J.analyze({CLUSTER_SCOPE: read.graph.to_dict(),
                     S.cluster_scope_uid(F.OTHER_UID): refused.graph.to_dict(),
                     A.SCOPE: _azure("system:serviceaccount:app:wi")})
    (edge,) = res.wi_edges
    assert edge.service_account == _sa_node("app", "wi") and not edge.conditioned


def test_r26_a_read_issuer_that_differs_still_draws_nothing():
    sc = _scan(_wi_cluster(), issuer="https://oidc.other.invalid/cluster")
    res = J.analyze({CLUSTER_SCOPE: sc.graph.to_dict(),
                     A.SCOPE: _azure("system:serviceaccount:app:wi")})
    assert res.wi_edges == [] and res.paths == []


def test_r26_the_plugin_reads_the_issuer_state():
    import json
    from engine.cnapp_provider import ScanRequest
    from providers import k8s_plugin as P
    t = F.FakeApiServer(_wi_cluster(), issuer_status=403)
    conn = {"provider": "kubernetes", "root_scope_uid": CLUSTER_SCOPE,
            "auth_method": "registered_token", "credential_ref": "secretsmanager://ow/k8s-x",
            "trust_binding": {"api_server": F.API, "ca_sha256": S.ca_fingerprint(F.CA)}}
    s = P.open_session(conn, lambda ref: json.dumps({"token": F.TOKEN, "ca_pem": F.CA}),
                       transport=t)
    sc = P.PROVIDER.scan(s, ScanRequest(scope_uid=CLUSTER_SCOPE))
    assert not sc._coverage.complete and S.ISSUER_GRANT in sc._coverage.missing_actions


# ── R-32, R-33: the load-balancer forms that were read as no way in ──────────
def _nsg_rule(port="22"):
    r = A.rule("ssh", port=port)
    r["properties"]["priority"] = 100
    return r


def _estate(lb, *, port="22", pool="pool"):
    e = A.exposed_estate()
    e["vm"] = [A.vm("vm-web", nics=["nic-web"], principal="pid-web")]
    e["nic"] = [A._row(A.NIC_T, "nic-web", properties={
        "ipConfigurations": [{"name": "ipconfig1", "properties": {
            "subnet": {"id": A.subnet_id("vnet-app", "web")}, "privateIPAddress": "10.0.1.4",
            "loadBalancerBackendAddressPools": [
                {"id": A.lb_id("lb-web", "backendAddressPools", pool)}]}}],
        "virtualMachine": {"id": A.rid(A.VM_T, "vm-web")},
        "networkSecurityGroup": {"id": A.rid(A.NSG_T, "nsg-x")}})]
    e["nsg"] = list(e["nsg"]) + [A.nsg("nsg-x", _nsg_rule(port))]
    e["role_assignments"] = [A.role_assignment("pid-web", A.OWNER, name="a0")]
    e["load_balancer"] = [lb]
    e["public_ip"] = list(e["public_ip"]) + [A.public_ip("pip-lb", "Standard")]
    return e


def _path01(estate):
    a = G.analyze(I.collect(A.FakeResourceGraph(estate), A.SCOPE))
    return [(r[0], r[3]) for r in a.rows if r[1] == "AZ-PATH-01"]


NAT_V2 = [("ssh-nat", "fe", "pool", "Tcp", 50000, 50099, 22)]


def test_r32_a_nat_rule_bound_to_the_backend_pool_is_a_way_in():
    (row,) = _path01(_estate(A.load_balancer("lb-web", pool_nats=NAT_V2)))
    assert row[0] == "FAIL" and "tcp/22 through load balancer lb-web" in row[1]


def test_r32_a_pool_nat_rule_still_needs_the_nsg_to_admit_the_backend_port():
    (row,) = _path01(_estate(A.load_balancer("lb-web", pool_nats=NAT_V2), port="3389"))
    assert row[0] == "PASS"


def test_r32_a_pool_nat_rule_for_another_pool_is_not_this_interfaces():
    lb = A.load_balancer("lb-web", pools=("pool", "spare"),
                         pool_nats=[("ssh-nat", "fe", "spare", "Tcp", 50000, 50099, 22)])
    assert [s for s, _m in _path01(_estate(lb))] == ["PASS"]


def test_r32_a_pool_nat_rule_on_a_private_frontend_is_no_way_in():
    lb = A.load_balancer("lb-web", frontends={"fe": None}, pool_nats=NAT_V2)
    assert [s for s, _m in _path01(_estate(lb))] == ["PASS"]


def test_r33_a_frontend_from_a_public_ip_prefix_is_public():
    lb = A.load_balancer("lb-web", frontends={"fe": ("prefix", "pfx")},
                         rules=[("fe", "pool", "Tcp", 22, 22)])
    (row,) = _path01(_estate(lb))
    assert row[0] == "FAIL" and "through load balancer lb-web" in row[1]


def test_r33_a_prefix_frontend_carries_a_pool_nat_rule_too():
    lb = A.load_balancer("lb-web", frontends={"fe": ("prefix", "pfx")}, pool_nats=NAT_V2)
    assert [s for s, _m in _path01(_estate(lb))] == ["FAIL"]


def test_r33_a_frontend_that_reports_no_address_is_undetermined_not_private():
    lb = A.load_balancer("lb-web", frontends={"fe": ("unreported",)},
                         rules=[("fe", "pool", "Tcp", 22, 22)])
    (row,) = _path01(_estate(lb))
    assert row[0] == "WARN" and "load-balancer-frontend" in row[1]
