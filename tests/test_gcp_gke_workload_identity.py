"""GKE Workload Identity (Phase 2, the rest of the GCP access graph; roadmap section 6.2,
path #4's cloud half): a Kubernetes ServiceAccount that may act as a Google service
account.

The trust is read from Google's side (decision #6): the binding on the service account.
What these pin:

  * both member forms that name ONE ServiceAccount are read; a set of the pool's
    identities is reported, never expanded and never dropped;
  * a binding admits its namespace and name in EVERY cluster of the pool's project, so the
    trust is stated once per cluster the inventory holds;
  * in Google Cloud the cluster reaches the account only CONDITIONED (a pod must run as
    that ServiceAccount first);
  * across clouds the join is an EQUALITY of the issuer a connected cluster states with
    the one Google's cluster record gives: matched is an edge, unmatched is an open trust
    boundary, and a role that confers no impersonation is no trust at all.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import cnapp_stitch as X                                     # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402

GSA = "deployer@acme-prod.iam.gserviceaccount.com"
POOL = f"{F.PROJECT_ID}.svc.id.goog"
LEGACY = f"serviceAccount:{POOL}[app/web]"
PRINCIPAL = (f"principal://iam.googleapis.com/projects/{F.PROJECT}/locations/global/"
             f"workloadIdentityPools/{POOL}/subject/ns/app/sa/web")
SUBJECT = "system:serviceaccount:app:web"
WI_USER = "roles/iam.workloadIdentityUser"
ISSUER = f"container.googleapis.com/v1/projects/{F.PROJECT_ID}/locations/us-central1/clusters/prod"


def _build(*, member=LEGACY, role=WI_USER, condition=None, clusters=("prod",), pool=POOL,
           owner=True):
    sa_iam = F.service_account_iam(GSA, (role, member))
    if condition:
        sa_iam["iamPolicy"]["bindings"][0]["condition"] = {"expression": condition}
    estate = {
        "projects": [F.project()],
        "service_accounts": [F.service_account(GSA)],
        "service_account_iam": [sa_iam],
        "gke_clusters": [F.gke_cluster(c, workload_pool=pool) for c in clusters],
        "resource_manager_iam": [F.project_iam(
            ("roles/owner" if owner else "roles/viewer", f"serviceAccount:{GSA}"))],
    }
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    return GG.build(snap, I.normalize(snap))


def _trusts(b):
    return (b.graph.node(GG.sa_node(GSA)) or {})["props"].get("gke_trusts") or []


# ── the member forms ─────────────────────────────────────────────────────────
@pytest.mark.parametrize("member", [LEGACY, PRINCIPAL])
def test_both_forms_that_name_one_service_account_are_read(member):
    assert GG.parse_gke_member(member) == (POOL, "app", "web")
    (t,) = _trusts(_build(member=member))
    assert t == {"pool": POOL, "role": WI_USER, "issuer": ISSUER, "subject": SUBJECT,
                 "cluster": "prod"}


@pytest.mark.parametrize("member", [
    f"principalSet://iam.googleapis.com/projects/{F.PROJECT}/locations/global/"
    f"workloadIdentityPools/{POOL}/namespace/app",
    f"principalSet://iam.googleapis.com/projects/{F.PROJECT}/locations/global/"
    f"workloadIdentityPools/{POOL}/*",
])
def test_a_set_of_the_pools_identities_is_reported_not_expanded_and_not_dropped(member):
    assert GG.parse_gke_member(member) == (POOL, "", "")
    b = _build(member=member)
    (t,) = _trusts(b)
    assert t["issuer"] == "" and "not expanded" in t["unsupported"]
    # no in-cloud edge is invented for a set nobody enumerated
    assert not [e for e in b.graph.edges("HAS_ROLE") if "workload identity" in str(e["props"].get("via"))]


@pytest.mark.parametrize("member", [
    f"serviceAccount:{GSA}", "user:someone@acme.example", "allUsers",
    "serviceAccount:acme-prod.svc.id.goog",                 # no [namespace/name]
    f"principal://iam.googleapis.com/projects/{F.PROJECT}/locations/global/"
    f"workloadIdentityPools/github/subject/repo:acme/app",  # a customer pool, not GKE's
])
def test_any_other_member_is_not_a_gke_member(member):
    assert GG.parse_gke_member(member) is None


# ── what the GCP graph states ────────────────────────────────────────────────
def test_the_cluster_reaches_the_account_only_conditioned():
    b = _build()
    cluster = next(n["id"] for n in b.graph.nodes(GG.K_GKE))
    (e,) = [e for e in b.graph.out_edges(cluster, {"HAS_ROLE"})
            if e["dst"] == GG.sa_node(GSA)]
    assert e["props"]["conditioned"] is True and "app/web" in e["props"]["via"]
    assert "compromised or created" in e["props"]["reason"]


def test_the_cluster_node_states_its_pool_and_issuer():
    b = _build()
    (n,) = b.graph.nodes(GG.K_GKE)
    assert n["props"]["workload_pool"] == POOL and n["props"]["oidc_issuer"] == ISSUER


def test_one_binding_admits_the_service_account_in_every_cluster_of_the_pool():
    ts = _trusts(_build(clusters=("prod", "staging")))
    assert sorted(t["cluster"] for t in ts) == ["prod", "staging"]
    assert len({t["issuer"] for t in ts}) == 2 and {t["subject"] for t in ts} == {SUBJECT}


def test_a_pool_with_no_cluster_in_the_inventory_is_said_not_assumed_empty():
    b = _build(clusters=())
    (t,) = _trusts(b)
    assert t["issuer"] == "" and t["subject"] == SUBJECT
    assert "no cluster of workload pool" in t["unsupported"]


def test_a_cluster_of_another_pool_is_not_matched():
    b = _build(pool="other-project.svc.id.goog")
    (t,) = _trusts(b)
    assert "no cluster of workload pool" in t["unsupported"]


def test_a_role_that_confers_no_impersonation_is_no_trust():
    assert _trusts(_build(role="roles/iam.serviceAccountViewer")) == []


def test_an_undecided_role_and_a_condition_are_carried_not_dropped():
    (t,) = _trusts(_build(role="roles/some.futureRole"))
    assert "not decided" in t["unevaluated"]
    (t,) = _trusts(_build(condition="request.time < timestamp('2030-01-01T00:00:00Z')"))
    assert "IAM condition" in t["unevaluated"]


def test_no_gke_binding_leaves_the_account_node_as_it_was():
    b = _build(member=f"serviceAccount:{GSA}")
    assert "gke_trusts" not in (b.graph.node(GG.sa_node(GSA)) or {})["props"]


# ── across clouds: the stitcher ──────────────────────────────────────────────
K8S_SA = "k8s:uid-1:app:ServiceAccount:web"
POD = "k8s:uid-1:app:Pod:web-1"


def _cluster_graph(issuer="https://" + ISSUER, *, sa="web"):
    g = SecurityGraph()
    g.add_node("k8s:uid-1:admin", "KubeAdminCapability", issuer=issuer, cluster_uid="uid-1")
    node = f"k8s:uid-1:app:ServiceAccount:{sa}"
    g.add_node(node, "KubeServiceAccount", cluster_issuer=issuer,
               wi_subject=f"system:serviceaccount:app:{sa}")
    g.add_node(POD, "KubePod")
    g.add_edge(POD, node, "HAS_ROLE", conditioned=False)
    return g.to_dict()


def _analyze(build, cluster=None):
    scopes = {F.SCOPE: build.graph.to_dict()}
    if cluster is not None:
        scopes["k8s.cluster.uid-1"] = cluster
    return X.analyze({}, scopes)


def _edge(res, src, dst):
    return next((e for e in res.edges if (e.source, e.target) == (src, dst)), None)


def test_a_connected_cluster_whose_issuer_is_the_gke_clusters_is_joined_and_proven():
    res = _analyze(_build(), _cluster_graph())
    e = _edge(res, K8S_SA, GG.sa_node(GSA))
    assert e is not None and e.basis == X.BASIS_GKE and e.conditioned is False
    assert e.subject == SUBJECT and res.boundaries == []
    # the pod reaches the project's admin through it: the cross-cloud path
    assert any(p.nodes[0] == POD and p.nodes[-1] == GG.admin_node(F.PROJECT)
               and not p.conditioned for p in res.paths), [p.nodes for p in res.paths]


def test_the_pods_audience_is_not_a_condition_on_a_gke_edge():
    """GKE exchanges the token itself; a workload chooses no audience. The same cluster's
    ServiceAccount into a customer's own pool provider stays conditioned on it."""
    res = _analyze(_build(), _cluster_graph())
    assert "audience" not in (_edge(res, K8S_SA, GG.sa_node(GSA)).condition or "")


def test_a_binding_condition_makes_the_edge_conditioned():
    res = _analyze(_build(condition="true"), _cluster_graph())
    e = _edge(res, K8S_SA, GG.sa_node(GSA))
    assert e.conditioned and "IAM condition" in e.condition
    assert all(p.conditioned for p in res.paths if p.nodes[0] == POD)


def test_a_cluster_with_another_issuer_is_not_joined_and_the_trust_is_an_open_boundary():
    res = _analyze(_build(), _cluster_graph("https://oidc.example.invalid/self-managed"))
    assert _edge(res, K8S_SA, GG.sa_node(GSA)) is None
    (bd,) = res.boundaries
    assert bd.target == GG.sa_node(GSA) and bd.basis == X.BASIS_GKE and bd.subject == SUBJECT
    assert not [p for p in res.paths if p.nodes[0] == POD]


def test_the_right_cluster_without_that_service_account_is_a_boundary_not_an_edge():
    res = _analyze(_build(), _cluster_graph(sa="other"))
    assert res.edges == [] or all(e.target != GG.sa_node(GSA) for e in res.edges)
    (bd,) = res.boundaries
    assert "has this subject" in bd.reason


def test_no_connected_cluster_at_all_is_an_open_boundary():
    b = _build()
    # two scopes are needed for a picture: a second, empty GCP graph stands in
    res = X.analyze({}, {F.SCOPE: b.graph.to_dict(), "gcp.project.1": SecurityGraph().to_dict()})
    (bd,) = res.boundaries
    assert bd.basis == X.BASIS_GKE and "no connected scope holds" in bd.reason


def test_an_unexpanded_set_and_a_pool_with_no_cluster_are_boundaries_that_say_why():
    wide = (f"principalSet://iam.googleapis.com/projects/{F.PROJECT}/locations/global/"
            f"workloadIdentityPools/{POOL}/*")
    res = _analyze(_build(member=wide), _cluster_graph())
    (bd,) = res.boundaries
    assert "not expanded" in bd.reason and res.edges == []
    res = _analyze(_build(clusters=()), _cluster_graph())
    (bd,) = res.boundaries
    assert "no cluster of workload pool" in bd.reason and bd.subject == SUBJECT


def test_the_issuer_is_compared_never_called():
    """It is an identifier. The zero-telemetry guard reads a URL literal in engine code as
    an egress host, so the form carries no scheme."""
    b = _build()
    (n,) = b.graph.nodes(GG.K_GKE)
    assert "://" not in n["props"]["oidc_issuer"]
    assert X.issuer_key("https://" + ISSUER + "/") == ISSUER


# ── naming the cluster: the GKE adapter's cloud half ─────────────────────────
def test_a_connected_cluster_is_named_as_the_gke_cluster_it_is():
    res = _analyze(_build(), _cluster_graph())
    (row,) = res.clusters
    assert row["cluster_uid"] == "uid-1" and row["provider"] == "gcp" and row["kind"] == "GkeCluster"
    assert row["name"] == "prod" and row["workload_pool"] == POOL and row["autopilot"] is False
    assert "equals" in row["basis"]


def test_autopilot_is_the_clouds_statement():
    estate = {"projects": [F.project()], "gke_clusters": [F.gke_cluster("prod", autopilot=True)]}
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    b = GG.build(snap, I.normalize(snap))
    (n,) = b.graph.nodes(GG.K_GKE)
    assert n["props"]["autopilot"] is True
    (row,) = _analyze(b, _cluster_graph()).clusters
    assert row["autopilot"] is True


def test_a_cluster_with_another_issuer_is_not_named_and_not_called_self_managed():
    res = _analyze(_build(), _cluster_graph("https://oidc.example.invalid/self-managed"))
    assert res.clusters == []


def test_a_cluster_that_states_no_issuer_is_not_named():
    g = SecurityGraph()
    g.add_node("k8s:uid-1:admin", "KubeAdminCapability", cluster_uid="uid-1")
    assert _analyze(_build(), g.to_dict()).clusters == []
