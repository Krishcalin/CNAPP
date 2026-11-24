"""Contract v2: EKS-built Kubernetes nodes name their twin in a connected cluster's scan.

The AWS scanner keys the Kubernetes nodes it builds through EKS on the cluster's ARN
(``k8s:sa:<arn>:<ns>:<name>``, ``capability:k8s-admin:<arn>``). A connected cluster's own
scan keys the same objects on the cluster's kube-system namespace UID
(``k8s:<uid>:<ns>:ServiceAccount:<name>``, ``ow:k8s:cluster-admin:<uid>``). Held here:

* the EKS path reads that UID from the namespaces KSPM already lists (no new read) and
  records ``cluster_uid`` and ``alias_of`` on each node, as props only;
* without the UID nothing is recorded, and nothing is guessed;
* the cross-cloud view moves every edge of an EKS node onto its twin when the union holds
  the twin with the same kind, so an EKS access entry reaches the cluster's own admin and
  the cluster's pod reaches the IRSA role; a twin the union lacks changes nothing.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import aws_graph, cnapp_stitch, k8s_checks, k8s_source       # noqa: E402
from engine import aws_live_scanner as A                                 # noqa: E402
import test_phase3_kspm_kiem as P                                        # noqa: E402

UID = F.UID
IRSA_ROLE = f"arn:aws:iam::{P.OWN}:role/app-irsa"
DEV = f"arn:aws:iam::{P.OWN}:user/dev"
ADMIN_CAP = f"capability:k8s-admin:{P.CLUSTER_ARN}"
SA_LEGACY = f"k8s:sa:{P.CLUSTER_ARN}:prod:app"
SA_TWIN = f"k8s:{UID}:prod:ServiceAccount:app"
POD_TWIN = f"k8s:{UID}:prod:Pod:api-0"
ADMIN_TWIN = f"ow:k8s:cluster-admin:{UID}"


def _kube_system(uid=UID.upper()):
    return {"metadata": {"name": "kube-system", "uid": uid, "labels": {}}}


def _payloads():
    return [
        {"kind": "principal_admin", "principal": DEV, "admin_cap": ADMIN_CAP,
         "cluster_arn": P.CLUSTER_ARN, "conditioned": False},
        {"kind": "sa_role", "sa_node": SA_LEGACY, "cluster_arn": P.CLUSTER_ARN,
         "namespace": "prod", "sa_name": "app", "role_arn": IRSA_ROLE, "basis": "irsa"},
    ]


def _aws_graph(uid=UID):
    g = aws_graph.SecurityGraph()
    g.add_node(DEV, "IAMUser", name="dev", account=P.OWN)
    g.add_node(IRSA_ROLE, "IAMRole", name="app-irsa", account=P.OWN)
    for pl in _payloads():
        A.AWSLiveScanner._emit_one_kube(g, pl, uid)
    return g


def _cluster_graph():
    # the cluster scan graphs a subject that holds a grant; app reads Secrets in prod
    objs = F.merge(F.builtins(), {
        "namespaces": [F.ns("prod")], "serviceaccounts": [F.sa("app", "prod")],
        "roles": [F.role("reader", "prod", F.rule([""], ["secrets"], ["get", "list"]))],
        "rolebindings": [F.rb("app-reads", "prod", "reader", F.svc_account("app", "prod"))],
        "pods": [F.pod("api-0", "prod", sa="app")]})
    t = F.FakeApiServer(objs, issuer="https://oidc.example.invalid/c")
    sc = k8s_checks.evaluate(k8s_source.collect(t), k8s_source.discover(t),
                             issuer=k8s_source.read_issuer(t))
    return sc.account, sc.graph


# ── the scanner records the twin ─────────────────────────────────────────────────
def test_kspm_reads_the_cluster_uid_from_the_namespaces_it_already_lists():
    s = P._scanner()
    P._run_kspm(s, namespaces=[P._ns("prod"), _kube_system()])
    assert s._eks_cluster_uids == {P.CLUSTER_ARN: UID}        # lowercased, as discover() does


def test_each_eks_node_names_its_twin_as_props_only():
    g = _aws_graph()
    assert g.node(ADMIN_CAP)["props"]["alias_of"] == ADMIN_TWIN
    assert g.node(SA_LEGACY)["props"]["alias_of"] == SA_TWIN
    assert g.node(SA_LEGACY)["props"]["cluster_uid"] == UID
    # no twin node and no new edge in the account's own graph
    assert g.node(ADMIN_TWIN) is None and g.node(SA_TWIN) is None
    assert {e["kind"] for e in g.edges()} == {"CAN_PRIVESC_TO", "CAN_ASSUME"}


def test_the_pod_twin_uses_the_pod_name():
    pl = {"kind": "pod_sa", "pod_node": f"k8s:pod:{P.CLUSTER_ARN}:prod:api-0",
          "pod_name": "api-0", "sa_node": SA_LEGACY, "sa_name": "app", "namespace": "prod",
          "cluster_arn": P.CLUSTER_ARN}
    twins = {nid: twin for nid, _k, twin in A.AWSLiveScanner._kube_twins(pl, UID)}
    assert twins == {pl["pod_node"]: POD_TWIN, SA_LEGACY: SA_TWIN}


def test_without_the_uid_nothing_is_recorded():
    g = _aws_graph(uid=None)
    assert "alias_of" not in g.node(ADMIN_CAP)["props"]
    assert "cluster_uid" not in g.node(SA_LEGACY)["props"]


def test_a_cluster_without_a_kube_system_uid_records_none():
    s = P._scanner()
    P._run_kspm(s, namespaces=[P._ns("prod"), P._ns("kube-system")])
    assert s._eks_cluster_uids == {}


def test_the_replay_passes_the_uid():
    s = P._scanner()
    s._kube_payloads = _payloads()
    s._eks_cluster_uids = {P.CLUSTER_ARN: UID}
    s._replay_kube_edges()
    assert s.graph.node(SA_LEGACY)["props"]["alias_of"] == SA_TWIN


# ── the cross-cloud view joins them ──────────────────────────────────────────────
def test_the_union_moves_each_edge_onto_the_twin():
    scope, kg = _cluster_graph()
    res = cnapp_stitch.analyze({P.OWN: _aws_graph().to_dict()}, {scope: kg.to_dict()})
    g = res.graph
    edges = {(e["src"], e["dst"], e["kind"]) for e in g.edges()}
    assert (DEV, ADMIN_TWIN, "CAN_PRIVESC_TO") in edges
    assert (SA_TWIN, IRSA_ROLE, "CAN_ASSUME") in edges
    assert (POD_TWIN, SA_TWIN, "HAS_ROLE") in edges          # the cluster's own edge
    assert not any(ADMIN_CAP in (s, d) or SA_LEGACY in (s, d) for s, d, _ in edges)
    assert g.node(SA_LEGACY)["props"]["aliased_to"] == SA_TWIN
    assert sorted((r["eks_node"], r["node"]) for r in res.aliases) == sorted(
        [(ADMIN_CAP, ADMIN_TWIN), (SA_LEGACY, SA_TWIN)])


def test_a_twin_the_union_lacks_changes_nothing():
    res = cnapp_stitch.analyze({P.OWN: _aws_graph().to_dict()}, {})
    edges = {(e["src"], e["dst"], e["kind"]) for e in res.graph.edges()}
    assert (SA_LEGACY, IRSA_ROLE, "CAN_ASSUME") in edges
    assert res.aliases == []


def test_a_twin_of_another_kind_is_not_joined():
    g = _aws_graph()
    g.add_node(SA_TWIN, "KubePod")                 # same id, different kind: not the same
    assert cnapp_stitch.merge_aliases(g) == []
    assert any(e["src"] == SA_LEGACY for e in g.edges())


def test_the_ids_are_the_cluster_scans_own():
    from engine import k8s_kiem
    assert k8s_kiem._obj_id(UID, "Pod", "prod", "api-0") == POD_TWIN
    assert k8s_kiem._admin_id(UID) == ADMIN_TWIN
    assert k8s_source.node_id(UID, "Cluster", None, UID) == f"k8s:{UID}:_:Cluster:{UID}"
