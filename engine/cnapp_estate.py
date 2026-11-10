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
    # The sets are passed through as given: where a node is both, enumerate_paths' own
    # rule decides (the crown label wins), exactly as a whole-graph call would.
    sources, admins, crowns = set(sources), set(admin_ids), set(crown_ids)
    hub_sources = {h for h in hubs if h in sources and g.node(h) is not None}
    comps = components(g, vocab.path_edges, hubs)
    # Everything a component needs is bucketed ONCE, by component, so the loop below
    # costs what the components cost and not (components x estate).
    member: Dict[str, int] = {n: i for i, ids in enumerate(comps) for n in ids}
    hub_in: Dict[int, List[dict]] = {}
    entered: Dict[int, Set[str]] = {}
    for h in sorted(hubs):
        if g.node(h) is None:
            continue
        for e in g.out_edges(h):
            i = member.get(e["dst"])
            if i is None:
                continue
            hub_in.setdefault(i, []).append(e)
            if h in hub_sources and e["kind"] in vocab.path_edges:
                entered.setdefault(i, set()).add(h)
    own_by: Dict[int, Set[str]] = {}
    for s in sources:
        if s in member:
            own_by.setdefault(member[s], set()).add(s)
    with_terminal = {member[t] for t in admins | crowns if t in member}
    kept: List[C.AttackPath] = []
    chokes: List[C.ChokePoint] = []
    truncated: List[Truncation] = []
    searched = capped_pairs = 0
    for i, ids in enumerate(comps):
        own, via_hub = own_by.get(i, set()), entered.get(i, set())
        if not (own or via_hub) or i not in with_terminal:
            continue
        searched += 1
        idset = set(ids)
        sg = subgraph(g, idset, hubs, hub_in.get(i, []))
        stats: dict = {}
        mine = C.enumerate_paths(sg, own | via_hub, admins & idset, crowns & idset,
                                 is_unconditioned, is_exploitable, node_has_threat,
                                 vocab=vocab, top_n=_ALL, stats=stats, keep=keep)
        reasons = [f"the {budget} budget ran out" for budget in ("step", "path")
                   if stats.get(f"{budget}_budget_exhausted")]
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
                dominates=_dominator_check(sg, own | via_hub, vocab.path_edges))
    kept = total_order(kept)
    if with_chokes:
        chokes = [dataclasses.replace(c, total_paths=len(kept)) for c in chokes]
        chokes.sort(key=lambda c: (c.weighted_score, len(c.targets_fully_blocked),
                                   c.paths_severed, c.node_id), reverse=True)
    return EstatePaths(paths=kept, components=len(comps), searched=searched,
                       truncated=truncated, chokes=chokes, capped_pairs=capped_pairs)
