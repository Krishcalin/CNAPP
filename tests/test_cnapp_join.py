"""engine/cnapp_join — the cross-scope workload-identity join (Kubernetes slice 3).

A cluster and the Azure subscription its workloads federate into are separate scopes, each
with its own stored graph. These pin the one edge neither scan can draw alone, and the
cross-cloud path it completes (Azure toxic path #5, the workload-identity variant):

    pod -> ServiceAccount -> managed identity -> Owner of a subscription

What they pin:
  * the edge is drawn ONLY when the cloud-side federated credential matches the service
    account's own issuer and subject — the pod's annotation is never the evidence;
  * a mismatched issuer or a mismatched subject draws nothing, and an unread issuer
    draws the exact subject's edge CONDITIONED;
  * single-scope paths are not returned (each scope's own screen has them);
  * the union is deterministic and leaves the stored graphs unmodified.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as A                                                   # noqa: E402
import _fake_k8s as F                                                     # noqa: E402
from engine import azure_graph, cnapp_join as J, k8s_kiem                 # noqa: E402
from engine import azure_inventory as I, k8s_source as S                  # noqa: E402

ISSUER = "https://oidc.example.invalid/cluster"
SUBJECT = "system:serviceaccount:app:wi"
CLUSTER_SCOPE = f"k8s.cluster.{F.UID}"
SUB_ADMIN = f"ow:azure:admin:azure.sub.{A.SUB}"
SA_NODE = f"k8s:{F.UID}:app:ServiceAccount:wi"
MI_NODE = "ow:azure:principal:pid-wi"


def _cluster_graph(*, issuer=ISSUER, sa_name="wi", client_id="client-xyz", injected=True,
                   uid=F.UID):
    objects = {"clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
               "serviceaccounts": [F.sa(sa_name, "app", wi_client_id=client_id)],
               "pods": [F.pod("wi-pod", "app", sa=sa_name,
                              volumes=[F.projected_token()] if injected else [])]}
    a = k8s_kiem.analyze(S.Collection(items=objects),
                         S.ClusterInfo(uid=uid, version="v1.30", distro="generic"), issuer)
    return a.graph.to_dict()


def _azure_graph(*, fics=None, roles=(A.OWNER,), fic_source_deny=()):
    estate = {"vm": [], "nic": [], "public_ip": [], "nsg": [], "vnet": [],
              "role_assignments": [A.role_assignment("pid-wi", r) for r in roles],
              "role_definitions": [],
              "managed_identity": [A.managed_identity("mi-app", principal="pid-wi",
                                                      client_id="client-xyz")]}
    snap = I.collect(A.FakeResourceGraph(estate), A.SCOPE)
    src = A.FakeFederatedCredentials(
        {"mi-app": fics if fics is not None else [A.fic("k8s", ISSUER, SUBJECT)]},
        deny=fic_source_deny)
    I.collect_federated_credentials(src, snap)
    return azure_graph.analyze(snap).graph.to_dict()


def _graphs(**over):
    g = {CLUSTER_SCOPE: _cluster_graph(), A.SCOPE: _azure_graph()}
    g.update(over)
    return g


# ── the stitched edge ────────────────────────────────────────────────────────
def test_a_matching_federated_credential_joins_the_service_account_to_the_identity():
    res = J.analyze(_graphs())
    (edge,) = res.wi_edges
    assert (edge.service_account, edge.managed_identity) == (SA_NODE, MI_NODE)
    assert (edge.issuer, edge.subject, edge.fic_name) == (ISSUER, SUBJECT, "k8s")
    (e,) = res.graph.out_edges(SA_NODE, {"CAN_ASSUME"})
    assert e["dst"] == MI_NODE and e["props"]["conditioned"] is False
    assert e["props"]["basis"] == "azure-workload-identity"


def test_the_cross_cloud_path_runs_from_the_pod_to_the_subscriptions_owner():
    res = J.analyze(_graphs())
    (path,) = res.paths
    assert path.nodes == (f"k8s:{F.UID}:app:Pod:wi-pod", SA_NODE, MI_NODE, SUB_ADMIN)
    assert path.terminal_kind == "admin" and not path.conditioned
    assert path.severity in ("CRITICAL", "HIGH")
    assert res.scopes == sorted([CLUSTER_SCOPE, A.SCOPE])


@pytest.mark.parametrize("cluster_kwargs", [
    {"issuer": "https://oidc.other.invalid/cluster"},   # another cluster's issuer
    {"sa_name": "other"},                               # a different service account
])
def test_a_trust_that_does_not_match_draws_nothing(cluster_kwargs):
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(**cluster_kwargs),
                     A.SCOPE: _azure_graph()})
    assert res.wi_edges == [] and res.paths == []


def test_an_unread_issuer_joins_the_exact_subject_as_a_conditioned_edge():
    """This was a parameter of the test above ("the issuer could not be read" -> nothing),
    which pinned the false-clean review 2026-11-09 reported as R-26: the cloud states the
    trust for this exact subject, and only whether this cluster is the issuer it names is
    unknown. So the edge is drawn, conditioned, and says why."""
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(issuer=None), A.SCOPE: _azure_graph()})
    (edge,) = res.wi_edges
    assert edge.conditioned and "issuer" in edge.condition
    (path,) = res.paths
    assert path.conditioned


# ── review 2026-11-09, R-53: two clusters claiming one issuer ────────────────
# Which cluster IS an issuer is the cluster's own claim (its discovery document), and any
# cluster can be configured with another's --service-account-issuer. The cloud accepts the
# signing keys of one of them, so neither claim is evidence on its own.
OTHER_SCOPE = f"k8s.cluster.{F.OTHER_UID}"
OTHER_SA = f"k8s:{F.OTHER_UID}:app:ServiceAccount:wi"


def test_r53_two_clusters_claiming_one_issuer_are_both_joined_conditioned():
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(),
                     OTHER_SCOPE: _cluster_graph(uid=F.OTHER_UID, issuer=ISSUER.upper()),
                     A.SCOPE: _azure_graph()})
    assert sorted(e.service_account for e in res.wi_edges) == sorted([SA_NODE, OTHER_SA]), \
        "neither edge is dropped"
    for edge in res.wi_edges:
        assert edge.conditioned
        assert "2 connected clusters" in edge.condition and ISSUER in edge.condition.lower()
        assert F.UID in edge.condition and F.OTHER_UID in edge.condition
        (e,) = res.graph.out_edges(edge.service_account, {"CAN_ASSUME"})
        assert e["props"]["conditioned"] is True and e["props"]["condition"] == edge.condition
    assert len(res.paths) == 2 and all(p.conditioned for p in res.paths)


def test_r53_an_issuer_exactly_one_cluster_holds_stays_unconditioned():
    """A second connected cluster with its own issuer contests nothing."""
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(),
                     OTHER_SCOPE: _cluster_graph(uid=F.OTHER_UID,
                                                 issuer="https://oidc.other.invalid/cluster"),
                     A.SCOPE: _azure_graph()})
    (edge,) = res.wi_edges
    assert edge.service_account == SA_NODE and not edge.conditioned
    (path,) = res.paths
    assert not path.conditioned


def test_an_annotation_is_never_the_evidence():
    """The pod and its service account claim the identity's client id; with no federated
    credential on the Azure side there is no edge and no path."""
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(), A.SCOPE: _azure_graph(fics=[])})
    assert res.wi_edges == [] and res.paths == []


def test_a_credential_for_an_audience_the_pod_does_not_present_is_a_conditioned_path():
    """Entra accepts whatever audience the credential lists, and the pod spec chooses its
    projected token's: the trust is real, but this pod would have to project another
    audience, so its path is conditioned rather than absent."""
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(),
                     A.SCOPE: _azure_graph(fics=[A.fic("web", ISSUER, SUBJECT,
                                                       audiences=["api://other"])])})
    (edge,) = res.wi_edges
    assert edge.managed_identity == MI_NODE
    (path,) = res.paths
    assert path.conditioned


def test_an_identity_whose_credentials_were_refused_draws_nothing():
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(),
                     A.SCOPE: _azure_graph(fic_source_deny=["mi-app"])})
    assert res.wi_edges == [] and res.paths == []


def test_an_identity_that_reaches_no_admin_is_joined_but_completes_no_path():
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(),
                     A.SCOPE: _azure_graph(roles=(A.READER,))})
    assert len(res.wi_edges) == 1, "the trust is real and is drawn"
    assert res.paths == [], "but Reader reaches no subscription admin"


# ── what the join does not do ────────────────────────────────────────────────
def test_a_single_scope_path_is_not_reported_as_cross_cloud():
    """The cluster alone has pod -> SA -> cluster-admin; that is its own scope's finding."""
    objects = {"clusterroles": [F.cluster_role("sr", F.rule([""], ["secrets"], ["list"]))],
               "clusterrolebindings": [F.crb("r", "sr", F.svc_account("wi", "app"))],
               "roles": [], "rolebindings": [],
               "serviceaccounts": [F.sa("wi", "app")],
               "pods": [F.pod("wi-pod", "app", sa="wi")]}
    a = k8s_kiem.analyze(S.Collection(items=objects),
                         S.ClusterInfo(uid=F.UID, version="v1.30", distro="generic"), ISSUER)
    assert a.paths, "the cluster's own scan found the in-cluster path"
    res = J.analyze({CLUSTER_SCOPE: a.graph.to_dict(), A.SCOPE: _azure_graph(fics=[])})
    assert res.paths == []


def test_the_union_is_deterministic_and_leaves_the_stored_graphs_untouched():
    import copy
    graphs = _graphs()
    before = copy.deepcopy(graphs)
    a, b = J.analyze(graphs), J.analyze(graphs)
    assert graphs == before, "the stored graph dicts are not mutated"
    assert [p.nodes for p in a.paths] == [p.nodes for p in b.paths]
    assert a.graph.to_dict() == b.graph.to_dict()


def test_one_scope_alone_is_not_a_cross_cloud_picture():
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph()})
    assert res.paths == [] and res.wi_edges == []


def test_the_internet_node_merges_rather_than_duplicating():
    g = J.union_scope_graphs(_graphs())
    assert len([n for n in g.nodes() if n["id"] == "internet"]) == 1


# ── the pod must hold a token the trust accepts ──────────────────────────────
def test_a_pod_without_the_exchange_token_has_only_a_conditioned_path():
    """Its default token's audience is the API server's, which the federated credential
    does not accept, so the pod cannot exchange it; the trust is real, but the path from
    THIS foothold needs a further step (a pod that does project the token)."""
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(injected=False),
                     A.SCOPE: _azure_graph()})
    assert len(res.wi_edges) == 1
    (path,) = res.paths
    assert path.conditioned is True
    (e,) = res.graph.out_edges(f"k8s:{F.UID}:app:Pod:wi-pod", {"HAS_ROLE"})
    assert e["props"]["conditioned"] is True
    assert "api://AzureADTokenExchange" in e["props"]["condition"]


def test_a_pod_with_the_exchange_token_has_an_unconditioned_path():
    res = J.analyze(_graphs())
    (path,) = res.paths
    assert path.conditioned is False


def test_a_token_for_another_audience_does_not_compose_with_the_trust():
    """The pod projects api://AzureADTokenExchange; the credential accepts only the AKS
    identity-binding audience. Both are token-exchange audiences, but not the same one."""
    res = J.analyze({CLUSTER_SCOPE: _cluster_graph(injected=True),
                     A.SCOPE: _azure_graph(fics=[A.fic("k8s", ISSUER, SUBJECT,
                                                       audiences=["api://AKSIdentityBinding"])])})
    (path,) = res.paths
    assert path.conditioned is True


# ── review 2026-11-09, R-79: the audience is a property of (pod, identity) ─────
# Whether a pod's token can be exchanged for an identity depends on the pod (which
# audiences it projects) AND on that identity's credential (which audiences it accepts).
# Pooling the accepted audiences per service account let a pod projecting one credential's
# audience reach another identity, whose credential accepts only a different one, as proven.
CUSTOM = "api://my-custom-audience"
STD_MI, CUSTOM_MI = "ow:azure:principal:pid-std", "ow:azure:principal:pid-custom"


def _pod_graph(pods, issuer=ISSUER):
    objects = {"clusterroles": [], "clusterrolebindings": [], "roles": [], "rolebindings": [],
               "serviceaccounts": [F.sa("wi", "app")],
               "pods": [F.pod(name, "app", sa="wi",
                              volumes=[F.projected_token(audience=a, name=f"t{i}")
                                       for i, a in enumerate(auds)])
                        for name, auds in pods]}
    a = k8s_kiem.analyze(S.Collection(items=objects),
                         S.ClusterInfo(uid=F.UID, version="v1.30", distro="generic"), issuer)
    return a.graph.to_dict()


def _two_identities(std_role=A.OWNER, custom_role=A.OWNER):
    estate = {"vm": [], "nic": [], "public_ip": [], "nsg": [], "vnet": [],
              "role_assignments": [A.role_assignment("pid-std", std_role, name="std"),
                                   A.role_assignment("pid-custom", custom_role, name="custom")],
              "role_definitions": [],
              "managed_identity": [A.managed_identity("mi-std", principal="pid-std"),
                                   A.managed_identity("mi-custom", principal="pid-custom")]}
    snap = I.collect(A.FakeResourceGraph(estate), A.SCOPE)
    I.collect_federated_credentials(A.FakeFederatedCredentials({
        "mi-std": [A.fic("k8s", ISSUER, SUBJECT)],
        "mi-custom": [A.fic("k8s", ISSUER, SUBJECT, audiences=(CUSTOM,))]}), snap)
    return azure_graph.analyze(snap).graph.to_dict()


def _verdicts(res):
    """{(pod, identity): conditioned} over every reported path, unconditioned winning."""
    out = {}
    for p in res.paths:
        mi = next(n for n in p.nodes if n in (STD_MI, CUSTOM_MI))
        key = (p.nodes[0].rsplit(":", 1)[-1], mi)
        out[key] = out.get(key, True) and p.conditioned
    return out


def test_r79_a_pod_projecting_one_audience_does_not_reach_the_other_identity_as_proven():
    """The reviewer's case: the pod projects the standard exchange audience; the identity
    that reaches the admin accepts only a custom one."""
    res = J.analyze({CLUSTER_SCOPE: _pod_graph([("wi-pod", [F.WI_AUDIENCE])]),
                     A.SCOPE: _two_identities(std_role=A.READER)})
    (path,) = res.paths
    assert CUSTOM_MI in path.nodes and path.conditioned, "its token cannot be exchanged there"
    (e,) = [e for e in res.graph.out_edges(SA_NODE, {"CAN_ASSUME"}) if e["dst"] == CUSTOM_MI]
    assert e["props"]["conditioned"] is True and CUSTOM in e["props"]["condition"]
    (std,) = [e for e in res.graph.out_edges(SA_NODE, {"CAN_ASSUME"}) if e["dst"] == STD_MI]
    assert std["props"]["conditioned"] is False, "the identity it CAN reach stays proven"
    (has_role,) = res.graph.out_edges(f"k8s:{F.UID}:app:Pod:wi-pod", {"HAS_ROLE"})
    assert has_role["props"]["conditioned"] is False
    by_mi = {e.managed_identity: e for e in res.wi_edges}
    assert by_mi[CUSTOM_MI].conditioned and CUSTOM in by_mi[CUSTOM_MI].condition
    assert not by_mi[STD_MI].conditioned


def test_r79_two_pods_with_crossed_audiences_each_reach_only_their_own_identity():
    """No per-account or per-identity flag can say this: pod-a can use the standard
    credential and not the custom one, pod-b the reverse."""
    res = J.analyze({CLUSTER_SCOPE: _pod_graph([("pod-a", [F.WI_AUDIENCE]),
                                                ("pod-b", [CUSTOM])]),
                     A.SCOPE: _two_identities()})
    assert _verdicts(res) == {("pod-a", STD_MI): False, ("pod-a", CUSTOM_MI): True,
                              ("pod-b", STD_MI): True, ("pod-b", CUSTOM_MI): False}


def test_r79_a_pod_projecting_both_audiences_reaches_both_identities():
    res = J.analyze({CLUSTER_SCOPE: _pod_graph([("both", [F.WI_AUDIENCE, CUSTOM]),
                                                ("none", [None])]),
                     A.SCOPE: _two_identities()})
    assert _verdicts(res) == {("both", STD_MI): False, ("both", CUSTOM_MI): False,
                              ("none", STD_MI): True, ("none", CUSTOM_MI): True}


def test_r79_the_audience_condition_keeps_the_issuer_condition():
    """An unread issuer (R-26) and an audience the pod does not project are two reasons;
    the edge says both rather than the later one overwriting the first."""
    res = J.analyze({CLUSTER_SCOPE: _pod_graph([("wi-pod", [F.WI_AUDIENCE])], issuer=None),
                     A.SCOPE: _two_identities(std_role=A.READER)})
    (e,) = [e for e in res.graph.out_edges(SA_NODE, {"CAN_ASSUME"}) if e["dst"] == CUSTOM_MI]
    assert "issuer" in e["props"]["condition"] and CUSTOM in e["props"]["condition"]


def test_the_join_does_not_alter_the_clusters_stored_graph():
    graphs = {CLUSTER_SCOPE: _cluster_graph(injected=False), A.SCOPE: _azure_graph()}
    stored = [e for e in graphs[CLUSTER_SCOPE]["edges"] if e["kind"] == "HAS_ROLE"]
    J.analyze(graphs)
    assert [e for e in graphs[CLUSTER_SCOPE]["edges"] if e["kind"] == "HAS_ROLE"] == stored
    assert all(e.get("conditioned") is False for e in stored)
