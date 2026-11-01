"""F15 of docs/MULTICLOUD_ROADMAP.md — the synthetic estate (tests/_synthetic_estate.py)
run through the provider-neutral correlation engine.

The roadmap's gate: every planted path is found and nothing unplanted is, and the
choke-point cut is checked against brute force. The cut check found that the frozen
engine's greedy cut is not always the smallest; that is pinned below as a strict xfail,
so the day it is fixed this file says so.
"""
import itertools
import os
import random
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import _synthetic_estate as E                                            # noqa: E402
import test_cnapp_correlate as TC                                        # noqa: E402
from engine import aws_deepplane                                         # noqa: E402
from engine import cnapp_correlate as C                                  # noqa: E402

SEEDS = range(40)


def _paths(est, vocab=E.MIXED):
    return C.enumerate_paths(est.graph, {E.INTERNET}, set(est.admins),
                             C.crown_nodes(est.graph), E.unconditioned,
                             aws_deepplane.is_exploitable, lambda n: False, vocab=vocab)


def _kind_of(g):
    return lambda n: (g.node(n) or {}).get("kind")


def _cuttable_hot_sets(paths, kind_of, vocab=C.AWS):
    """What minimal_cut must hit: the CRITICAL/HIGH paths that have an eligible node."""
    sets = [frozenset(n for n in p.nodes[1:-1] if kind_of(n) not in vocab.exclude_kinds)
            for p in paths if p.severity in ("CRITICAL", "HIGH")]
    return [s for s in sets if s]


def _optimum(sets):
    """Brute force: the size of the smallest node set that hits every set.

    Exhaustive per connected component (paths that share no node are cut
    independently, so the minimum is the sum of each component's minimum), which is
    what keeps an estate of many disjoint chains from being C(40, 8) combinations."""
    comps = []
    for s in sets:
        joined = [c for c in comps if c["nodes"] & s]
        merged = {"nodes": set(s), "sets": [s]}
        for c in joined:
            merged["nodes"] |= c["nodes"]
            merged["sets"] += c["sets"]
            comps.remove(c)
        comps.append(merged)
    total = 0
    for c in comps:
        cands = sorted(c["nodes"])
        total += next(k for k in range(1, len(c["sets"]) + 1)
                      if any(all(t & set(combo) for t in c["sets"])
                             for combo in itertools.combinations(cands, k)))
    return total


def _random_estate_graph(seed):
    """test_cnapp_correlate's random graph, with one to three accounts."""
    return TC._random_graph(random.Random(seed), accounts=random.Random(seed).choice([1, 2, 3]))


# ── every planted path, and nothing else ─────────────────────────────────────
@pytest.mark.parametrize("seed", SEEDS)
def test_the_engine_finds_exactly_the_planted_paths(seed):
    est = E.generate(seed)
    paths = _paths(est)
    found = [tuple(p.nodes) for p in paths]
    assert len(found) == len(set(found)), "a path was reported twice"
    missed, invented = est.planted - set(found), set(found) - est.planted
    assert not missed, f"seed {seed}: planted but not found: {sorted(missed)}"
    assert not invented, f"seed {seed}: found but never planted: {sorted(invented)}"
    assert {tuple(p.nodes) for p in paths if p.conditioned} == est.conditioned


def test_every_shape_and_decoy_is_generated():
    seen = set()
    for seed in SEEDS:
        seen |= set(E.generate(seed).shapes)
    assert seen == set(E.PLANTED_SHAPES) | {"decoy:" + d for d in E.DECOY_SHAPES}


def test_cutting_a_planted_paths_own_first_hop_loses_exactly_that_path():
    """The other direction of 'found': each planted path depends on its own edges, so the
    engine is not reporting it from somewhere else. The first hop is the one no other
    path shares (a funnel's later hops are shared by design)."""
    est = E.generate(7, planted=7, decoys=0)
    assert set(est.shapes) == set(E.PLANTED_SHAPES)
    for path in sorted(est.planted):
        src, dst = path[0], path[1]          # the first hop is the one no other path shares
        g = est.graph
        kept = [e for e in g.edges() if not (e["src"] == src and e["dst"] == dst)]
        g2 = type(g)()
        for n in g.nodes():
            g2.add_node(n["id"], n["kind"], **(n.get("props") or {}))
        for e in kept:
            g2.add_edge(e["src"], e["dst"], e["kind"], **e["props"])
        est2 = E.Estate(graph=g2, admins=est.admins, planted=est.planted - {path})
        assert {tuple(p.nodes) for p in _paths(est2)} == est2.planted, path


def test_the_cross_cloud_path_needs_a_vocabulary_that_knows_both_clouds():
    est = E.generate(3)
    gcp = {p for p in est.planted if p[-1].startswith("//storage.googleapis.com/")}
    assert gcp, "the estate planted no cross-cloud path"
    aws_only = {tuple(p.nodes) for p in _paths(est, vocab=C.AWS)}
    assert gcp <= {tuple(p.nodes) for p in _paths(est)}
    assert gcp <= aws_only, "the hop itself is generic: CAN_ASSUME then CAN_READ_DATA"


# ── choke points, against brute-force reachability ───────────────────────────
@pytest.mark.parametrize("seed", SEEDS)
def test_every_funnel_is_a_true_choke_point(seed):
    est = E.generate(seed)
    paths = _paths(est)
    g = est.graph
    chokes = {c.node_id: c for c in C.choke_points(
        paths, _kind_of(g), vocab=E.MIXED,
        dominates=lambda n, t: not E.reachable_without(g, n, t, E.MIXED.path_edges))}
    assert est.funnels, "this seed planted no funnel"
    for role, (k, store) in est.funnels.items():
        c = chokes[role]
        assert c.paths_severed == k == sum(role in p.nodes for p in paths)
        assert store in c.targets_fully_blocked and c.is_true_choke


# ── the cut, against brute force ─────────────────────────────────────────────
@pytest.mark.parametrize("seed", SEEDS)
def test_the_cut_of_a_planted_estate_is_the_smallest(seed):
    est = E.generate(seed)
    paths, kind_of = _paths(est), _kind_of(est.graph)
    sets = _cuttable_hot_sets(paths, kind_of, E.MIXED)
    cut = C.minimal_cut(paths, kind_of, vocab=E.MIXED)
    assert all(s & set(cut) for s in sets), "the cut leaves a CRITICAL/HIGH path open"
    assert len(cut) == _optimum(sets)


@pytest.mark.parametrize("seed", range(400))
def test_the_cut_of_a_random_graph_is_valid_and_never_below_the_optimum(seed):
    g = _random_estate_graph(seed)
    paths = TC._run_neutral(g, {n["id"] for n in g.nodes("AdminCapability")})
    kind_of = _kind_of(g)
    sets = _cuttable_hot_sets(paths, kind_of)
    cut = C.minimal_cut(paths, kind_of)
    assert all(s & set(cut) for s in sets)
    assert len(cut) >= _optimum(sets)


@pytest.mark.xfail(strict=True, reason="minimal_cut is the frozen engine's greedy set "
                   "cover, not a minimum. Here it takes three nodes where two suffice. "
                   "When the cut is made exact, this starts passing and must be updated.")
def test_the_cut_is_the_smallest_even_where_greedy_is_not():
    g = _random_estate_graph(2290)
    paths = TC._run_neutral(g, {n["id"] for n in g.nodes("AdminCapability")})
    sets = _cuttable_hot_sets(paths, _kind_of(g))
    assert len(C.minimal_cut(paths, _kind_of(g))) == _optimum(sets) == 2
