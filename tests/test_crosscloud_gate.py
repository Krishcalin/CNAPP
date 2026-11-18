"""The cross-cloud gate (Phase 2 of docs/MULTICLOUD_ROADMAP.md): every planted cross-cloud
path is found, and nothing else.

``tests/_synthetic_crosscloud.py`` builds a workspace of AWS accounts, Azure subscriptions,
Google Cloud projects and Kubernetes clusters in the shapes the scans store. No graph in it
holds a cross-cloud edge. Twelve shapes of path are planted, each on nodes of its own with
exactly one route, beside sixteen decoys with one link broken. Over many seeds:

  * the paths the stitcher returns are EXACTLY the planted node sequences, each with the
    conditioned flag it was planted with (a path nobody planted is an invented one; a
    planted one missing is a false clean);
  * the trusts it could not match are EXACTLY the decoys' open boundaries: an unmatched
    trust is said, never dropped and never a path;
  * "GitHub OIDC -> AWS + GCP admin" (the roadmap's gate path) is one shared node that
    reaches admin in both clouds, and it is the top choke point.

The roadmap's second gate path, "Entra group -> admin in three clouds", needs the AWS
Identity Center assignments and the SCIM group join, which is the next slice.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _synthetic_crosscloud as S                                         # noqa: E402
from engine import cnapp_kinds, cnapp_stitch as X                         # noqa: E402

SEEDS = range(16)


@pytest.fixture(scope="module", params=SEEDS, ids=lambda s: f"seed{s}")
def run(request):
    estate = S.build(request.param)
    return estate, estate.analyze()


def test_every_planted_path_is_found_and_nothing_else(run):
    estate, res = run
    found = {tuple(p.nodes): p.conditioned for p in res.paths}
    missing = sorted(set(estate.planted) - set(found))
    invented = sorted(set(found) - set(estate.planted))
    assert not missing, f"planted paths not found: {missing[:3]}"
    assert not invented, f"paths nobody planted: {invented[:3]}"
    assert found == estate.planted, "a path's conditioned flag differs from what was planted"
    assert res.coverage["complete"], "the search finished: the answer is the whole answer"


def test_every_unmatched_trust_is_an_open_boundary_and_nothing_else(run):
    estate, res = run
    assert {b.target for b in res.boundaries} == estate.boundaries
    assert all(b.reason for b in res.boundaries)
    on_a_path = {n for p in res.paths for n in p.nodes}
    # a boundary is not a path: no decoy trust target is on any returned path
    assert not ({b.target for b in res.boundaries} & on_a_path)


def test_every_shape_is_exercised(run):
    estate, _res = run
    assert set(S.PLANTED_SHAPES) <= set(estate.shapes)
    assert set(S.DECOY_SHAPES) <= set(estate.shapes)
    assert set(S.BOUNDARY_DECOYS) <= set(S.DECOY_SHAPES)


def test_no_scope_graph_holds_a_cross_cloud_edge_before_the_stitch(run):
    """The ground truth is the stitcher's to find: nothing was pre-drawn."""
    estate, _res = run
    for scope, gd in {**estate.aws, **estate.scopes}.items():
        kinds = {n["id"]: n["kind"] for n in gd["nodes"]}
        for e in gd["edges"]:
            provs = {cnapp_kinds.kind_info(kinds.get(e[k])).provider
                     for k in ("source", "target")} - {"shared"}
            assert len(provs) <= 1, (scope, e)


def test_github_oidc_reaches_admin_in_aws_and_gcp_through_one_node(run):
    """The Phase 2 gate path, with its choke point named."""
    estate, res = run
    node = X.subject_node(S.GITHUB, X.ANY)
    (row,) = [r for r in res.subjects if r["node"] == node]
    assert row["internet_exposed"] and row["public_issuer"]
    assert row["providers"] == ["aws", "gcp"]
    reached = row["reaches_admin"]
    assert any(a.startswith("capability:admin:") for a in reached)
    assert any(a.startswith("ow:gcp:admin:") for a in reached)
    through = [p for p in res.paths if node in p.nodes]
    assert len(through) >= 5
    assert any(not p.conditioned for p in through), "the recorded open trust is proven"
    top = res.chokes[0]
    assert top.node_id == node and top.paths_severed == len(through)
    assert "Pin every trust" in top.remediation_hint


def test_the_stitched_edges_name_their_evidence(run):
    """Every edge says which trust drew it: the basis, the issuer and the subject."""
    _estate, res = run
    assert res.edges
    for e in res.edges:
        assert e.basis in (X.BASIS_AWS, X.BASIS_AZURE, X.BASIS_GCP, X.BASIS_SCIM,
                           X.BASIS_ASSIGNMENT, X.BASIS_WORKFORCE, X.BASIS_GKE)
        assert e.issuer and e.subject
        assert bool(e.condition) == e.conditioned


def test_a_decoy_with_its_link_repaired_plants_its_path():
    """The decoys are one link from a path: connecting the "unconnected" AWS account makes
    its provider's chain appear, so the decoy is not silent for some other reason."""
    estate = S.build(3)
    before = estate.analyze()
    (prov,) = [b.target for b in before.boundaries
               if "is not connected" in b.reason and b.basis == X.BASIS_GCP]
    from engine.aws_graph import SecurityGraph
    g = SecurityGraph()
    role = f"arn:aws:iam::{S.A_NOBODY}:role/app"
    inst = f"arn:aws:ec2:us-east-1:{S.A_NOBODY}:instance/i-1"
    g.add_node(role, "IAMRole", name="app", account=S.A_NOBODY)
    g.add_node(inst, "EC2Instance")
    g.add_edge("internet", inst, "EXPOSED_TO", conditioned=False)
    g.add_edge(inst, role, "HAS_ROLE")
    estate.aws[S.A_NOBODY] = g.to_dict()
    after = estate.analyze()
    new = {tuple(p.nodes) for p in after.paths} - {tuple(p.nodes) for p in before.paths}
    assert len(new) == 1
    (path,) = new
    assert path[:3] == ("internet", inst, role) and prov in path
    assert prov not in {b.target for b in after.boundaries}


def test_entra_group_reaches_admin_in_three_clouds_and_starts_no_path(run):
    """The Phase 2 gate's second path. A group is how people sign in, and nothing exposes
    a person, so it is a row with its reach, cloud by cloud, never an internet path. Each
    planted group reaches exactly the clouds it was planted in; the decoys (a wrong id,
    another permission set's role, an unconnected account) reach no further."""
    estate, res = run
    found = {r["node"]: tuple(r["providers"]) for r in res.groups}
    assert found == estate.groups
    three = [r for r in res.groups if r["providers"] == ["aws", "azure", "gcp"]]
    assert len(three) == 1 and res.groups[0] == three[0], "the widest group is listed first"
    assert len(three[0]["reaches_admin"]) == 3 and three[0]["members_read"]
    on_paths = {n for p in res.paths for n in p.nodes}
    assert not (set(found) & on_paths)
    assert not any(n.startswith(("identitystore:", "ow:gcp:workforce:")) for n in on_paths)
