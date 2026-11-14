"""engine/cnapp_estate — attack paths over a whole estate, one component at a time.

What these pin:
  * EQUIVALENCE: where no search budget runs out, the per-component result is exactly the
    whole-graph result (every path, with its score, severity, reach and condition flag),
    across seeds of the synthetic estate;
  * NEVER FALSE-CLEAN: a component whose own search still runs out of budget is reported,
    by size and budget, and the result says it is incomplete;
  * the shared ``internet`` hub is cut out before components are formed (else it joins
    everything) and put back into each component it enters;
  * what scoring reads beyond the path — a workload's vulnerabilities, and an image's
    behind RUNS_IMAGE — survives the split, so a path scores as it would whole;
  * the result is deterministic whatever order the components fall in;
  * at estate scale the whole-graph search silently drops paths and this does not.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _synthetic_estate as SE                                           # noqa: E402
from engine import aws_deepplane, cnapp_correlate as C, cnapp_estate as E  # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402

KEY = lambda p: (p.nodes, p.conditioned, p.score, p.severity, p.reach,     # noqa: E731
                 p.exploitability, p.kev, p.terminal_kind)


def _whole(est, **kw):
    stats = {}
    paths = C.enumerate_paths(est.graph, {"internet"}, set(est.admins),
                              set(C.crown_nodes(est.graph)), SE.unconditioned,
                              aws_deepplane.is_exploitable, lambda n: False,
                              vocab=SE.MIXED, top_n=10 ** 9, stats=stats, **kw)
    return paths, stats


def _estate(est, **kw):
    return E.enumerate_estate(est.graph, {"internet"}, est.admins,
                              C.crown_nodes(est.graph), SE.unconditioned,
                              aws_deepplane.is_exploitable, lambda n: False,
                              vocab=SE.MIXED, **kw)


# ── equivalence ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("seed", range(40))
def test_per_component_equals_the_whole_graph_where_no_budget_runs_out(seed):
    est = SE.generate(seed, accounts=4, planted=12, decoys=12)
    whole, stats = _whole(est)
    assert not stats["step_budget_exhausted"] and not stats["path_budget_exhausted"]
    res = _estate(est)
    assert sorted(map(KEY, res.paths)) == sorted(map(KEY, whole))
    assert res.complete and res.truncated == []


@pytest.mark.parametrize("seed", range(10))
def test_the_planted_paths_are_found_and_nothing_else(seed):
    est = SE.generate(seed, accounts=4, planted=14, decoys=14)
    res = _estate(est)
    found = {p.nodes for p in res.paths}
    assert found == set(est.planted)
    assert {p.nodes for p in res.paths if p.conditioned} == set(est.conditioned)


@pytest.mark.parametrize("seed", range(10))
def test_every_planted_funnel_is_a_true_choke_point(seed):
    est = SE.generate(seed, accounts=4, planted=14, decoys=14)
    res = _estate(est, with_chokes=True)
    true_chokes = {c.node_id for c in res.chokes if c.is_true_choke}
    assert set(est.funnels) <= true_chokes
    assert all(c.total_paths == len(res.paths) for c in res.chokes), \
        "a choke point's denominator is the estate's, not its component's"


def test_keep_selects_paths_by_their_node_sequence():
    est = SE.generate(3, accounts=4, planted=14, decoys=14)
    admins_only = _estate(est, keep=lambda nodes: nodes[-1] in est.admins)
    assert admins_only.paths and all(p.terminal_kind == "admin" for p in admins_only.paths)
    assert len(admins_only.paths) < len(_estate(est).paths)


def test_paths_a_view_does_not_keep_cannot_use_up_the_per_pair_cap():
    """30 single-account paths and 1 cross-account path all end at one admin. With the
    filter applied after the search, the 30 used up PER_PAIR_CAP (25) for that
    (internet, admin) pair, and the one path the view wanted was never kept.

    The cross-account path is one hop LONGER than the local ones, so it ranks below
    them: since R-09 a full pair keeps its highest-ranked routes rather than the first
    ones met, and a path that outranked the locals would now survive the cap without
    ``keep``, which would no longer show what ``keep`` is for."""
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    admin = "capability:admin:222222222222"
    g.add_node(admin, "AdminCapability")
    for i in range(30):
        eni, ec2 = f"local-eni-{i:02d}", f"local-i-{i:02d}"
        role = f"arn:aws:iam::222222222222:role/local-{i:02d}"
        g.add_node(eni, "NetworkInterface")
        g.add_node(ec2, "EC2Instance")
        g.add_node(role, "IAMRole")
        g.add_edge("internet", eni, "EXPOSED_TO", conditioned=False)
        g.add_edge(eni, ec2, "ATTACHED_TO", conditioned=False)
        g.add_edge(ec2, role, "HAS_ROLE", conditioned=False)
        g.add_edge(role, admin, "CAN_PRIVESC_TO", conditioned=False)
    far = "arn:aws:iam::111111111111:role/zz-foreign"
    hop = "arn:aws:iam::222222222222:role/zz-hop"
    g.add_node("zz-eni", "NetworkInterface")
    g.add_node("zz-i", "EC2Instance")
    g.add_node(hop, "IAMRole")
    g.add_node(far, "IAMRole")
    g.add_edge("internet", "zz-eni", "EXPOSED_TO", conditioned=False)
    g.add_edge("zz-eni", "zz-i", "ATTACHED_TO", conditioned=False)
    g.add_edge("zz-i", hop, "HAS_ROLE", conditioned=False)
    g.add_edge(hop, far, "CAN_ASSUME", conditioned=False)
    g.add_edge(far, admin, "CAN_PRIVESC_TO", conditioned=False)

    def foreign(nodes):
        return any(":111111111111:" in n for n in nodes)
    args = ({"internet"}, {admin}, set(), SE.unconditioned, aws_deepplane.is_exploitable,
            lambda n: False)
    after = [p for p in C.enumerate_paths(g, *args, top_n=10 ** 9) if foreign(p.nodes)]
    assert after == [], "filtering after the search loses it to the cap"
    res = E.enumerate_estate(g, *args, keep=foreign)
    assert [p.nodes[-2] for p in res.paths] == [far]
    assert res.complete, "with the filter inside, the pair never overflowed"


# ── R-09: a pair that hit its route cap is not a complete view ──────────────
def _r09_estate(detours):
    """One exposed workload whose role escalates straight to admin (unconditioned), and
    ``detours`` MFA-gated assume-role detours to the same admin. The walk meets every
    detour first, since CAN_ASSUME sorts before CAN_PRIVESC_TO."""
    g = SecurityGraph()
    acct = "111111111111"
    role, admin = f"arn:aws:iam::{acct}:role/app", f"capability:admin:{acct}"
    g.add_node("internet", "InternetSource")
    g.add_node("eni-1", "NetworkInterface")
    g.add_node("i-1", "EC2Instance")
    g.add_node("ip-1", "InstanceProfile")
    g.add_node(role, "IAMRole", account=acct)
    g.add_node(admin, "AdminCapability", account=acct)
    g.add_edge("internet", "eni-1", "EXPOSED_TO")
    g.add_edge("eni-1", "i-1", "ATTACHED_TO")
    g.add_edge("i-1", "ip-1", "HAS_INSTANCE_PROFILE")
    g.add_edge("ip-1", role, "HAS_ROLE")
    g.add_edge(role, admin, "CAN_PRIVESC_TO", conditioned=False)
    for i in range(detours):
        r = f"arn:aws:iam::{acct}:role/detour-{i:02d}"
        g.add_node(r, "IAMRole", account=acct)
        g.add_edge(role, r, "CAN_ASSUME", has_condition=True)
        g.add_edge(r, admin, "CAN_PRIVESC_TO", conditioned=False)
    return g, admin, role


def test_r09_a_capped_pair_keeps_its_top_path_and_the_view_says_it_is_incomplete():
    g, admin, role = _r09_estate(30)
    res = E.enumerate_estate(g, {"internet"}, {admin}, set(), SE.unconditioned,
                             aws_deepplane.is_exploitable, lambda n: False, vocab=C.AWS)
    top = res.paths[0]
    assert (top.score, top.severity, top.conditioned) == (80, "CRITICAL", False)
    assert top.nodes[-2:] == (role, admin)
    assert not res.complete, "routes were dropped at the cap; the view must say so"
    (t,) = res.truncated
    assert "1 entry/terminal pair(s) had more than 25 routes" in t.reason
    cov = res.coverage()
    assert cov["complete"] is False and cov["capped_pairs"] == 1
    assert cov["truncated_components"] == 1


def test_r09_a_pair_at_exactly_the_cap_leaves_the_view_complete():
    g, admin, _role = _r09_estate(C.PER_PAIR_CAP - 1)
    res = E.enumerate_estate(g, {"internet"}, {admin}, set(), SE.unconditioned,
                             aws_deepplane.is_exploitable, lambda n: False, vocab=C.AWS)
    assert len(res.paths) == C.PER_PAIR_CAP
    assert res.complete and res.coverage()["capped_pairs"] == 0


def test_r09_a_budget_and_a_capped_pair_in_one_component_are_both_named(monkeypatch):
    """With the path budget equal to the cap, the pair fills as the budget runs out, and
    the direct escalation, met later in the same loop, finds the pair full."""
    g, admin, _role = _r09_estate(30)
    monkeypatch.setattr(C, "ENUM_BUDGET", C.PER_PAIR_CAP)
    res = E.enumerate_estate(g, {"internet"}, {admin}, set(), SE.unconditioned,
                             aws_deepplane.is_exploitable, lambda n: False, vocab=C.AWS)
    (t,) = res.truncated
    assert "the path budget ran out" in t.reason
    assert "pair(s) had more than" in t.reason
    assert res.coverage()["truncated_components"] == 1, "one component, one entry"


# ── never false-clean ────────────────────────────────────────────────────────
def test_a_component_that_runs_out_of_budget_is_reported_not_hidden(monkeypatch):
    est = SE.generate(5, accounts=4, planted=14, decoys=14)
    monkeypatch.setattr(C, "STEP_BUDGET", 3)
    res = _estate(est)
    assert not res.complete and res.truncated
    t = res.truncated[0]
    assert t.size > 0 and "step budget" in t.reason
    cov = res.coverage()
    assert cov["complete"] is False and cov["truncated_components"] == len(res.truncated)
    assert cov["largest_truncated"] == max(x.size for x in res.truncated)


def test_the_path_budget_is_reported_too(monkeypatch):
    est = SE.generate(5, accounts=4, planted=14, decoys=14)
    monkeypatch.setattr(C, "ENUM_BUDGET", 1)
    res = _estate(est)
    assert any("path budget" in t.reason for t in res.truncated)


def test_the_engine_says_when_its_own_budget_ran_out(monkeypatch):
    est = SE.generate(5, accounts=4, planted=14, decoys=14)
    _, ok = _whole(est)
    assert ok["step_budget_exhausted"] is False and ok["materialised"] > 0
    monkeypatch.setattr(C, "STEP_BUDGET", 3)
    _, cut = _whole(est)
    assert cut["step_budget_exhausted"] is True


def test_asking_for_stats_changes_nothing_about_the_result():
    est = SE.generate(9, accounts=4, planted=12, decoys=12)
    plain = C.enumerate_paths(est.graph, {"internet"}, set(est.admins),
                              set(C.crown_nodes(est.graph)), SE.unconditioned,
                              aws_deepplane.is_exploitable, lambda n: False, vocab=SE.MIXED)
    with_stats, _ = _whole(est)
    assert [KEY(p) for p in plain] == [KEY(p) for p in C.rank(with_stats)[:C.TOP_N]]


# ── the hub, and what scoring reads ─────────────────────────────────────────
def test_the_internet_hub_does_not_join_the_estate_into_one_component():
    est = SE.generate(2, accounts=4, planted=12, decoys=12)
    comps = E.components(est.graph, SE.MIXED.path_edges)
    assert len(comps) > 10
    assert all("internet" not in c for c in comps)
    assert sorted(n for c in comps for n in c) == sorted(
        n["id"] for n in est.graph.nodes() if n["id"] != "internet")


def _image_estate():
    """internet -> ENI -> instance -RUNS_IMAGE-> image -HAS_VULN(KEV)-> CVE, and the
    instance reads a crown bucket. The data path counts only because the image is
    exploitable, and the image is not on the path (RUNS_IMAGE is an annotation)."""
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("eni", "NetworkInterface")
    g.add_node("i-1", "EC2Instance")
    g.add_node("img", "ECRImage")
    g.add_node("crown", "S3Bucket", crown_jewel=True)
    g.add_edge("internet", "eni", "EXPOSED_TO", conditioned=False)
    g.add_edge("eni", "i-1", "ATTACHED_TO", conditioned=False)
    g.add_edge("i-1", "img", "RUNS_IMAGE")
    g.add_edge("img", "CVE-2024-1", "HAS_VULN", kev=True, cve="CVE-2024-1")
    g.add_edge("i-1", "crown", "CAN_READ_DATA", conditioned=False)
    return g


def test_an_images_vulnerability_behind_runs_image_still_scores_the_path():
    g = _image_estate()
    args = ({"internet"}, set(), {"crown"}, SE.unconditioned, aws_deepplane.is_exploitable,
            lambda n: False)
    whole = C.enumerate_paths(g, *args, vocab=C.AWS)
    res = E.enumerate_estate(g, *args, vocab=C.AWS)
    assert [KEY(p) for p in res.paths] == [KEY(p) for p in whole]
    (p,) = res.paths
    assert p.kev and p.vuln_pivot


def test_a_component_no_source_reaches_or_with_no_terminal_is_not_searched():
    g = _image_estate()
    # a terminal no source reaches
    g.add_node("lonely-role", "IAMRole")
    g.add_node("lonely-admin", "AdminCapability")
    g.add_edge("lonely-role", "lonely-admin", "CAN_PRIVESC_TO", conditioned=False)
    # a source's reach with no terminal in it
    g.add_node("eni-2", "NetworkInterface")
    g.add_node("i-2", "EC2Instance")
    g.add_edge("internet", "eni-2", "EXPOSED_TO", conditioned=False)
    g.add_edge("eni-2", "i-2", "ATTACHED_TO", conditioned=False)
    res = E.enumerate_estate(g, {"internet"}, {"lonely-admin"}, {"crown"},
                             SE.unconditioned, aws_deepplane.is_exploitable,
                             lambda n: False, vocab=C.AWS)
    # five: the workload chain, the lonely pair, the exposed dead end, and the image and
    # its CVE, which sit on no path edge and so are components of their own
    assert res.components == 5
    assert res.searched == 1 and len(res.paths) == 1


def test_a_source_inside_a_component_needs_no_hub():
    """A cluster pod is a source of its own, not reached from the internet."""
    g = SecurityGraph()
    g.add_node("pod", "KubePod")
    g.add_node("sa", "KubeServiceAccount")
    g.add_node("admin", "AdminCapability")
    g.add_edge("pod", "sa", "HAS_ROLE", conditioned=False)
    g.add_edge("sa", "admin", "CAN_PRIVESC_TO", conditioned=False)
    res = E.enumerate_estate(g, {"pod"}, {"admin"}, set(), SE.unconditioned,
                             aws_deepplane.is_exploitable, lambda n: False,
                             vocab=C.vocabulary(("kubernetes",)))
    assert [p.nodes for p in res.paths] == [("pod", "sa", "admin")]


# ── determinism ──────────────────────────────────────────────────────────────
def test_the_result_does_not_depend_on_the_order_the_graph_was_built_in():
    est = SE.generate(11, accounts=4, planted=14, decoys=14)
    d = est.graph.to_dict()
    flipped = SecurityGraph.from_dict({"nodes": list(reversed(d["nodes"])),
                                       "edges": list(reversed(d["edges"]))})
    a = _estate(est)
    est.graph = flipped
    b = _estate(est)
    assert [KEY(p) for p in a.paths] == [KEY(p) for p in b.paths]


def test_ties_are_broken_by_the_node_sequence():
    est = SE.generate(1, accounts=4, planted=14, decoys=14)
    res = _estate(est)
    keys = [(-p.score, -p.impact, len(p.edges), p.terminal, p.nodes) for p in res.paths]
    assert keys == sorted(keys)


def test_tied_paths_come_out_in_node_order_whatever_order_they_arrive_in():
    """Partitions are merged by concatenation (the cross-cloud view), so the order paths
    arrive in is not under the engine's control; the rank key alone would keep it."""
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("admin", "AdminCapability")
    for x in ("a", "b", "c"):
        g.add_node(f"eni-{x}", "NetworkInterface")
        g.add_node(f"role-{x}", "IAMRole")
        g.add_edge("internet", f"eni-{x}", "EXPOSED_TO", conditioned=False)
        g.add_edge(f"eni-{x}", f"role-{x}", "ATTACHED_TO", conditioned=False)
        g.add_edge(f"role-{x}", "admin", "CAN_PRIVESC_TO", conditioned=False)
    paths = C.enumerate_paths(g, {"internet"}, {"admin"}, set(), SE.unconditioned,
                              aws_deepplane.is_exploitable, lambda n: False)
    assert len({(p.score, p.impact, len(p.edges), p.terminal) for p in paths}) == 1, \
        "the three are a tie on the rank key"
    ordered = [p.nodes for p in E.total_order(reversed(paths))]
    assert ordered == sorted(p.nodes for p in paths)


# ── scale: what the whole-graph search loses ─────────────────────────────────
def test_a_budget_one_estate_wide_search_exhausts_each_component_does_not(monkeypatch):
    """The at-scale failure, reproduced small: the step budget is cut so that ONE search
    over the estate runs out (as 250,000 steps do at ~220k nodes: 6,841 of 25,564
    planted paths, silently), while each component's own search fits in it. The
    measured numbers at ~220k and ~1M nodes are in the roadmap (Platform slice)."""
    est = SE.generate(7, accounts=250, planted=2000, decoys=2000)
    planted = set(est.planted)
    monkeypatch.setattr(C, "STEP_BUDGET", 5000)
    whole, stats = _whole(est)
    assert stats["step_budget_exhausted"], "the estate-wide search must run out here"
    lost = planted - {p.nodes for p in whole}
    assert lost, "and lose planted paths without its return value saying so"
    res = _estate(est)
    assert res.complete, "no component needed more than the budget"
    assert {p.nodes for p in res.paths} == planted


def test_the_hubs_edges_are_read_once_not_once_per_component(monkeypatch):
    """The 1M-node run first took 53 minutes: each component re-scanned the internet
    node's whole edge list (one edge per exposed workload in the estate) to find the few
    entering it. They are bucketed once now; this keeps them that way."""
    est = SE.generate(4, accounts=40, planted=400, decoys=400)
    calls = []
    real = SecurityGraph.out_edges

    def counting(self, node_id, kinds=None):
        if node_id == "internet" and self is est.graph:     # the estate's, not a subgraph's
            calls.append(kinds)
        return real(self, node_id, kinds)
    monkeypatch.setattr(SecurityGraph, "out_edges", counting)
    res = _estate(est)
    assert res.searched > 50
    assert len(calls) == 1, f"the estate's internet edges were read {len(calls)} times"
