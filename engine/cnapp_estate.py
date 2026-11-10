#!/usr/bin/env python3
"""cnapp_estate.py — attack paths over a whole estate, one connected component at a time
(the Platform slice of docs/MULTICLOUD_ROADMAP.md; §4.8 "enumerate paths per connected
component").

WHY. ``cnapp_correlate.enumerate_paths`` walks the graph depth-first from its sources under
two budgets — 250,000 edge expansions and 4,000 materialised paths per call — and when a
budget runs out it simply stops, returning fewer paths than exist with nothing in its
return value to say so. One call over an estate trips it: every exposed workload hangs off
the one shared ``internet`` node, so the walk is one search over everything. Measured on
the synthetic estate (``tests/_synthetic_estate``): at ~220k nodes one call took 58.6 s and
found 6,841 of 25,564 planted paths, silently; per component it took 4.2 s and found all
of them; at ~1M nodes per component found all 115,908 in 53 s.

HOW. Paths never cross between components of the path-edge graph, so each component is
searched on its own, with the whole budget to itself. The shared entry hubs (``internet``)
are taken OUT before the components are cut — otherwise the internet node would join
everything into one component again — and put back into each component's subgraph with
the hub's edges into that component. A component is searched only if a source reaches it
and it holds a terminal. The annotation edges scoring reads (``HAS_VULN``, an image's own
``HAS_VULN`` behind ``RUNS_IMAGE``) are copied into the subgraph with their targets, so a
path scores exactly as it would in the whole graph.

NEVER FALSE-CLEAN. A component whose own search still ran out of budget is reported in
``truncated`` (by its size and which budget), and ``complete`` is False; the caller says so.
So is a component where some (entry, terminal) pair had more routes than the engine's
``PER_PAIR_CAP`` keeps (review R-09): the engine keeps that pair's highest-ranked routes,
so the top path survives, but the alternatives it dropped are routes a choke-point count
never saw, and a view missing them is not complete. A cap on how many paths are RETURNED
is separate and declared (``total``).

DETERMINISTIC. Components are visited in a fixed order and the result is sorted by a total
order (the engine's rank key, then the node sequence), so the same estate gives the same
answer however its components fall.

THE OTHER CALLERS. Every graph engine searches through here, never with one
``enumerate_paths`` call over its whole graph: the Azure, GCP and Kubernetes scans rank
their paths with ``enumerate_estate`` and state what the list could not cover with
``ranked_caveat``; a detection engine asks ``paths_through`` for the paths through the
nodes its detections fired on, and is told which of those nodes the bounded search
could not settle.

Pure: the graph engines only, no I/O.
"""
from __future__ import annotations

import dataclasses
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Set

from engine import cnapp_correlate as C
from engine.aws_graph import SecurityGraph

#: Entry nodes every scope's graph shares. They are taken out before the components are
#: cut and put back into each one, or they would join every exposed workload into one.
HUBS: FrozenSet[str] = frozenset({"internet"})
#: The annotation edges path scoring reads beyond the path itself (cnapp_correlate's
#: ``_iter_vuln_edges``): a workload's vulnerabilities, and an image's behind RUNS_IMAGE.
_ANNOTATION_FOLLOW = {"RUNS_IMAGE"}
_ALL = 10 ** 9


@dataclass(frozen=True)
class Truncation:
    component: str             # the component's first node id, as a stable label
    size: int                  # its node count
    reason: str                # which budget ran out, or that a pair hit its route cap


@dataclass
class EstatePaths:
    paths: List[C.AttackPath]  # every path found that ``keep`` admits, in total order
    components: int            # components of the path-edge graph
    searched: int              # of them, those a source reaches that hold a terminal
    truncated: List[Truncation] = field(default_factory=list)
    chokes: List[C.ChokePoint] = field(default_factory=list)
    capped_pairs: int = 0      # (entry, terminal) pairs that had more routes than kept

    @property
    def complete(self) -> bool:
        return not self.truncated

    def coverage(self) -> dict:
        """What the search could not finish, for the response: never read a truncated
        result as the whole picture."""
        return {"complete": self.complete, "components": self.components,
                "searched": self.searched, "truncated_components": len(self.truncated),
                "largest_truncated": max((t.size for t in self.truncated), default=0),
                "capped_pairs": self.capped_pairs,
                "truncated": [dataclasses.asdict(t) for t in self.truncated[:20]]}


def total_order(paths: Iterable[C.AttackPath]) -> List[C.AttackPath]:
    """``cnapp_correlate.rank``'s order, with the node sequence as the final key: rank
    alone breaks ties by input order, which here would depend on component order."""
    return sorted(paths, key=lambda p: (-p.score, -p.impact, len(p.edges), p.terminal,
                                        p.nodes))


def components(g: SecurityGraph, path_edges: Iterable[str],
               hubs: FrozenSet[str] = HUBS) -> List[List[str]]:
    """The weakly connected components of the path-edge graph with ``hubs`` taken out,
    each as a sorted list of node ids, in order of their first id. Every non-hub node is
    in exactly one (a node on no path edge is a component of its own)."""
    kinds = set(path_edges)
    parent: Dict[str, str] = {}

    def find(x: str) -> str:
        root = x
        while parent.get(root, root) != root:
            root = parent[root]
        while parent.get(x, x) != root:            # path compression
            parent[x], x = root, parent[x]
        return root

    for e in g.edges():
        if e["kind"] not in kinds or e["src"] in hubs or e["dst"] in hubs:
            continue
        a, b = find(e["src"]), find(e["dst"])
        if a != b:
            parent[max(a, b)] = min(a, b)
    groups: Dict[str, List[str]] = {}
    for n in g.nodes():
        if n["id"] not in hubs:
            groups.setdefault(find(n["id"]), []).append(n["id"])
    return sorted((sorted(v) for v in groups.values()), key=lambda ids: ids[0])


def _copy_node(dst: SecurityGraph, src: SecurityGraph, nid: str) -> None:
    n = src.node(nid)
    if n is not None and dst.node(nid) is None:
        dst.add_node(nid, n["kind"], **n["props"])


def subgraph(g: SecurityGraph, ids: Set[str], hubs: FrozenSet[str] = HUBS,
             hub_edges: Optional[List[dict]] = None) -> SecurityGraph:
    """One component as a graph of its own: its nodes and every edge out of them, the
    hubs with their edges INTO it, and the annotation targets scoring reads.
    ``hub_edges`` are the hubs' edges into this component when the caller has bucketed
    them already: scanning a hub's whole edge list per component is quadratic, since the
    internet node has an edge to every exposed workload in the estate."""
    sg = SecurityGraph()
    for h in sorted(hubs):
        _copy_node(sg, g, h)
    for nid in sorted(ids):
        _copy_node(sg, g, nid)
    for nid in sorted(ids):
        for e in g.out_edges(nid):
            _copy_node(sg, g, e["dst"])
            sg.add_edge(e["src"], e["dst"], e["kind"], **e["props"])
            if e["kind"] in _ANNOTATION_FOLLOW and e["dst"] not in ids:
                for v in g.out_edges(e["dst"], {"HAS_VULN"}):
                    _copy_node(sg, g, v["dst"])
                    sg.add_edge(v["src"], v["dst"], v["kind"], **v["props"])
    if hub_edges is None:
        hub_edges = [e for h in sorted(hubs) for e in g.out_edges(h) if e["dst"] in ids]
    for e in hub_edges:
        sg.add_edge(e["src"], e["dst"], e["kind"], **e["props"])
    return sg


def _dominator_check(sg: SecurityGraph, sources: Set[str], path_edges: FrozenSet[str]):
    def dominates(node: str, terminal: str) -> bool:
        """True when every route from every source to ``terminal`` passes ``node``."""
        for s in sources:
            if s == node:
                continue
            seen, todo = {s}, deque([s])
            while todo:
                cur = todo.popleft()
                for e in sg.out_edges(cur, path_edges):
                    d = e["dst"]
                    if d == node or d in seen:
                        continue
                    if d == terminal:
                        return False
                    seen.add(d)
                    todo.append(d)
        return True
    return dominates


def enumerate_estate(g: SecurityGraph, sources: Iterable[str], admin_ids: Iterable[str],
                     crown_ids: Iterable[str],
                     is_unconditioned: Callable[[dict], bool],
                     is_exploitable: Callable[[dict], bool],
                     node_has_threat: Callable[[str], bool],
                     vocab: C.Vocabulary = C.AWS, *, hubs: FrozenSet[str] = HUBS,
                     keep: Optional[Callable[[tuple], bool]] = None,
                     with_chokes: bool = False) -> EstatePaths:
    """``cnapp_correlate.enumerate_paths`` over ``g``, one component at a time. Returns
    every path whose node sequence ``keep`` admits (all of them when it is None), in
    total order, with the components whose own search was cut short. ``keep`` is applied
    INSIDE the search, before a path is recorded, so the paths a view does not want
    cannot use up the per-pair cap the ones it does want need. ``with_chokes`` adds the
    choke points of the kept paths, each component's dominance checked inside it."""
    plan = _plan(g, sources, admin_ids, crown_ids, vocab, hubs)
    kept: List[C.AttackPath] = []
    chokes: List[C.ChokePoint] = []
    truncated: List[Truncation] = []
    searched = capped_pairs = 0
    for i, ids in enumerate(plan.comps):
        entries = plan.entries.get(i)
        if not entries or i not in plan.with_terminal:
            continue
        searched += 1
        idset = set(ids)
        sg = subgraph(g, idset, hubs, plan.hub_in.get(i, []))
        stats: dict = {}
        mine = C.enumerate_paths(sg, entries, plan.admins & idset, plan.crowns & idset,
                                 is_unconditioned, is_exploitable, node_has_threat,
                                 vocab=vocab, top_n=_ALL, stats=stats, keep=keep)
        reasons = _budget_reasons(stats)
        if stats.get("pair_cap_hit"):
            capped_pairs += stats["capped_pairs"]
            reasons.append(f"{stats['capped_pairs']} entry/terminal pair(s) had more than "
                           f"{C.PER_PAIR_CAP} routes; the highest-scoring were kept")
        if reasons:
            truncated.append(Truncation(component=ids[0], size=len(ids),
                                        reason="; ".join(reasons)))
        kept += mine
        if with_chokes and mine:
            kind_of = lambda n, sg=sg: (sg.node(n) or {}).get("kind")   # noqa: E731
            chokes += C.choke_points(
                C.rank(mine), kind_of, vocab=vocab,
                dominates=_dominator_check(sg, entries, vocab.path_edges))
    kept = total_order(kept)
    if with_chokes:
        chokes = [dataclasses.replace(c, total_paths=len(kept)) for c in chokes]
        chokes.sort(key=lambda c: (c.weighted_score, len(c.targets_fully_blocked),
                                   c.paths_severed, c.node_id), reverse=True)
    return EstatePaths(paths=kept, components=len(plan.comps), searched=searched,
                       truncated=truncated, chokes=chokes, capped_pairs=capped_pairs)


@dataclass
class _Plan:
    """What every component's search needs, bucketed once (``_plan``)."""
    comps: List[List[str]]
    member: Dict[str, int]                  # node -> its component's index
    hub_in: Dict[int, List[dict]]           # the hubs' edges into each component
    entries: Dict[int, Set[str]]            # each component's sources, hubs included
    with_terminal: Set[int]                 # the components holding a terminal
    admins: Set[str]
    crowns: Set[str]


def _plan(g: SecurityGraph, sources: Iterable[str], admin_ids: Iterable[str],
          crown_ids: Iterable[str], vocab: C.Vocabulary, hubs: FrozenSet[str]) -> _Plan:
    # The sets are passed through as given: where a node is both, enumerate_paths' own
    # rule decides (the crown label wins), exactly as a whole-graph call would.
    sources, admins, crowns = set(sources), set(admin_ids), set(crown_ids)
    hub_sources = {h for h in hubs if h in sources and g.node(h) is not None}
    comps = components(g, vocab.path_edges, hubs)
    # Everything a component needs is bucketed ONCE, by component, so the loop over them
    # costs what the components cost and not (components x estate).
    member: Dict[str, int] = {n: i for i, ids in enumerate(comps) for n in ids}
    hub_in: Dict[int, List[dict]] = {}
    entries: Dict[int, Set[str]] = {}
    for h in sorted(hubs):
        if g.node(h) is None:
            continue
        for e in g.out_edges(h):
            i = member.get(e["dst"])
            if i is None:
                continue
            hub_in.setdefault(i, []).append(e)
            if h in hub_sources and e["kind"] in vocab.path_edges:
                entries.setdefault(i, set()).add(h)
    for s in sources:
        if s in member:
            entries.setdefault(member[s], set()).add(s)
    with_terminal = {member[t] for t in admins | crowns if t in member}
    return _Plan(comps, member, hub_in, entries, with_terminal, admins, crowns)


def _budget_reasons(stats: dict) -> List[str]:
    return [f"the {budget} budget ran out" for budget in ("step", "path")
            if stats.get(f"{budget}_budget_exhausted")]


# ── the paths through given nodes (a detection's reachability) ────────────────
#: How many nodes ``paths_through`` re-searches one at a time after a shared search
#: hit the per-pair cap. A re-search walks what the shared search walked, which did not
#: run out of budget, so each costs at most what that one did.
REFINE_LIMIT = 64


@dataclass
class Through:
    """``paths_through``'s answer: the paths through each node asked about, and the nodes
    the bounded search could not settle (node -> why). A node in neither has no path."""
    paths: Dict[str, List[C.AttackPath]] = field(default_factory=dict)
    unsettled: Dict[str, str] = field(default_factory=dict)
    searched: int = 0          # components searched (only those holding an asked-for node)

    @property
    def complete(self) -> bool:
        return not self.unsettled


def paths_through(g: SecurityGraph, sources: Iterable[str], admin_ids: Iterable[str],
                  crown_ids: Iterable[str], through: Iterable[str],
                  is_unconditioned: Callable[[dict], bool],
                  is_exploitable: Callable[[dict], bool],
                  node_has_threat: Callable[[str], bool],
                  vocab: C.Vocabulary = C.AWS, *, hubs: FrozenSet[str] = HUBS,
                  refine_limit: Optional[int] = None) -> Through:
    """The attack paths that pass through each node of ``through``: what a detection's
    escalation asks (is the node it fired on on an internet-to-admin or -data path, and
    what is the best such path).

    BOUNDED, the way ``enumerate_estate`` is: only the components holding an asked-for
    node are searched, each on its own budget, and ``keep`` records only routes through
    an asked-for node, so the routes nobody asked about cannot fill the caps first.
    Before, the detection engines made one whole-graph call that returned the top 200
    paths; a detection on any other path's node read as "not on a path".

    HONEST where it is still cut short:
      * a component whose search ran out of budget leaves its asked-for nodes
        ``unsettled`` (those it found keep their paths, which may not be their best);
      * a pair whose routes outnumbered ``PER_PAIR_CAP`` keeps its highest-ranked, so
        one node's routes can crowd out another's: each node of that component is
        searched again on its own, the ones found on no path first, up to
        ``refine_limit``; past it they are ``unsettled`` too."""
    limit = REFINE_LIMIT if refine_limit is None else refine_limit
    plan = _plan(g, sources, admin_ids, crown_ids, vocab, hubs)
    wanted: Dict[int, Set[str]] = {}
    for n in sorted(set(through)):
        i = plan.member.get(n)
        if i is not None:
            wanted.setdefault(i, set()).add(n)
    out = Through()
    refined = 0
    for i in sorted(wanted):
        entries = plan.entries.get(i)
        if not entries or i not in plan.with_terminal:
            continue                # no source or no terminal: no route crosses it
        out.searched += 1
        ids = plan.comps[i]
        idset = set(ids)
        sg = subgraph(g, idset, hubs, plan.hub_in.get(i, []))

        def search(nodes: Set[str], sg=sg, entries=entries, idset=idset):
            stats: dict = {}
            found = C.enumerate_paths(
                sg, entries, plan.admins & idset, plan.crowns & idset, is_unconditioned,
                is_exploitable, node_has_threat, vocab=vocab, top_n=_ALL, stats=stats,
                keep=lambda seq: not nodes.isdisjoint(seq))
            return total_order(found), stats

        want = wanted[i]
        found, stats = search(want)
        mine: Dict[str, List[C.AttackPath]] = {}
        for p in found:
            for n in want.intersection(p.nodes):
                mine.setdefault(n, []).append(p)
        out.paths.update(mine)
        budget = _budget_reasons(stats)
        if budget:
            why = (f"the path search over its connected component ({len(ids)} nodes) was "
                   f"cut short: {'; '.join(budget)}")
            for n in want:
                out.unsettled[n] = why
            continue
        if not stats.get("pair_cap_hit"):
            continue                # every route through every asked-for node was kept
        for n in sorted(want, key=lambda x: (x in mine, x)):   # the unfound first
            if refined >= limit:
                out.unsettled[n] = (
                    f"{stats['capped_pairs']} entry/terminal pair(s) in its connected "
                    f"component had more than {C.PER_PAIR_CAP} routes, and it was not "
                    f"searched on its own (the limit is {limit} such searches)")
                continue
            refined += 1
            alone, st = search({n})
            out.paths.pop(n, None)
            if alone:
                out.paths[n] = alone
            budget = _budget_reasons(st)
            if budget:
                out.unsettled[n] = (f"its own path search ({len(ids)} nodes) was cut "
                                    f"short: {'; '.join(budget)}")
    return out


# ── the caveat a scan's ranked list owes ──────────────────────────────────────
def ranked_caveat(results: Iterable[EstatePaths], listed: int,
                  decided_by: str = "") -> Optional[str]:
    """What a scan's ranked attack paths and choke points could not cover, as one scan
    caveat, or None when they are whole: the components whose search was cut short, the
    pairs that kept only their highest-ranked routes, and a list capped at ``listed``.
    ``decided_by`` says what the cut does NOT touch (the path checks, decided by
    reachability). A list that reads as complete when it is not is the defect this
    module exists to prevent; the scan engines' own lists are no exception."""
    results = list(results)
    found = sum(len(r.paths) for r in results)
    cut = [t for r in results for t in r.truncated]
    searched = sum(r.searched for r in results)
    reasons = []
    for budget in ("step", "path"):
        hit = [t for t in cut if f"the {budget} budget ran out" in t.reason]
        if hit:
            reasons.append(f"the {budget} budget ran out in {len(hit)} of {searched} "
                           f"connected component(s) searched (the largest of "
                           f"{max(t.size for t in hit)} nodes)")
    capped = sum(r.capped_pairs for r in results)
    if capped:
        reasons.append(f"{capped} entry/terminal pair(s) had more than {C.PER_PAIR_CAP} "
                       f"routes and only the highest-ranked were kept")
    if found > listed:
        reasons.append(f"{found} paths were found and the {listed} highest-ranked are "
                       f"listed")
    if not reasons:
        return None
    return ("The ranked attack paths and the choke points are partial: "
            + "; ".join(reasons) + ". More paths exist than are listed, and a choke "
            "point's count covers only the paths listed"
            + (f"; {decided_by}" if decided_by else "") + ".")
