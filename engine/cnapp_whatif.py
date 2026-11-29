"""cnapp_whatif — what a proposed fix would sever, worked out on the stored graph.

A ranked path names its choke points, and a choke point says "fix one node, sever N paths".
That figure is read off the paths the scan listed. It does not answer the question an
engineer has before making a change: if THIS hop were gone, which paths end, which survive,
and can the crown jewel still be reached some other way?

This answers it by doing the thing: take the scan's stored graph, apply the change to a
copy, run the same path search the scan ran, and compare. Nothing is rescanned and nothing
in the customer's cloud is touched. The change is a model of a fix, not a fix.

Three things it is careful about:

  * A change that names an edge or node the graph does not hold is refused. Applying
    nothing and reporting "no path severed" would read as "this fix does not help".
  * The path search keeps a bounded number of routes per entry and terminal. Removing a
    hop can therefore SURFACE a route the bound had hidden. Those are reported as
    ``surfaced``, never folded into "surviving", so "severed" is not overstated.
  * Whether a terminal is still reachable at all is answered by an unbounded reachability
    walk over the path edge kinds, separately from the bounded search. A terminal with no
    listed path left but still reachable is said to be so.

It also checks its own footing: the search is run on the UNCHANGED graph first, and if that
does not reproduce the paths the scan stored, the result says so and compares against what
it recomputed.

Pure: no I/O, no SDK, no clock. The caller passes the path search (``evaluate``) and the
reachability edge kinds, because those belong to the provider's correlation engine.
"""
from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

#: The most changes one simulation takes. A "fix" of dozens of edges is a redesign, and its
#: result would not be attributable to any one of them.
MAX_CHANGES = 10

REMOVE_EDGE = "remove_edge"
REMOVE_NODE = "remove_node"
OPS = (REMOVE_EDGE, REMOVE_NODE)


class ChangeError(ValueError):
    """A change this module will not apply; the message says why."""


def _key(path: dict) -> Tuple[str, ...]:
    return tuple(path.get("nodes") or ())


def _brief(path: dict) -> dict:
    return {"entry": path.get("entry"), "terminal": path.get("terminal"),
            "terminal_kind": path.get("terminal_kind"), "nodes": list(path.get("nodes") or []),
            "score": path.get("score"), "severity": path.get("severity")}


def validate(changes: Sequence[dict], graph: dict) -> List[dict]:
    """The changes, normalised, each checked against what the graph holds."""
    if not changes:
        raise ChangeError("no change was given")
    if len(changes) > MAX_CHANGES:
        raise ChangeError(f"at most {MAX_CHANGES} changes can be simulated together")
    nodes = {n.get("id") for n in graph.get("nodes", [])}
    edges = {(e.get("source"), e.get("target"), e.get("kind")) for e in graph.get("edges", [])}
    out = []
    for c in changes:
        op = c.get("op")
        if op == REMOVE_EDGE:
            trip = (c.get("source"), c.get("target"), c.get("kind"))
            if not all(isinstance(x, str) and x for x in trip):
                raise ChangeError("remove_edge needs source, target and kind")
            if trip not in edges:
                raise ChangeError(f"the stored graph holds no {trip[2]} edge from {trip[0]} "
                                  f"to {trip[1]}")
            out.append({"op": op, "source": trip[0], "target": trip[1], "kind": trip[2]})
        elif op == REMOVE_NODE:
            node = c.get("node")
            if not isinstance(node, str) or not node:
                raise ChangeError("remove_node needs node")
            if node not in nodes:
                raise ChangeError(f"the stored graph holds no node {node}")
            out.append({"op": op, "node": node})
        else:
            raise ChangeError(f"unknown change {op!r}; expected one of {', '.join(OPS)}")
    return out


def apply(graph: dict, changes: Sequence[dict]) -> dict:
    """A copy of ``graph`` with the changes applied. The input is not modified."""
    gone_nodes = {c["node"] for c in changes if c["op"] == REMOVE_NODE}
    gone_edges = {(c["source"], c["target"], c["kind"]) for c in changes if c["op"] == REMOVE_EDGE}
    return {
        "nodes": [dict(n) for n in graph.get("nodes", []) if n.get("id") not in gone_nodes],
        "edges": [dict(e) for e in graph.get("edges", [])
                  if (e.get("source"), e.get("target"), e.get("kind")) not in gone_edges
                  and e.get("source") not in gone_nodes and e.get("target") not in gone_nodes],
    }


def reachable(graph: dict, start, kinds: Iterable[str]) -> set:
    """Every node reachable from ``start`` (one node id, or several) over edges of
    ``kinds``. Unbounded."""
    kinds = set(kinds)
    out: Dict[str, List[str]] = {}
    for e in graph.get("edges", []):
        if e.get("kind") in kinds:
            out.setdefault(e.get("source"), []).append(e.get("target"))
    starts = [start] if isinstance(start, str) else list(start)
    seen, stack = set(starts), list(starts)
    while stack:
        for nxt in out.get(stack.pop(), ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def _describe(c: dict) -> str:
    if c["op"] == REMOVE_NODE:
        return f"remove {c['node']} and every edge that touches it"
    return f"remove the {c['kind']} edge from {c['source']} to {c['target']}"


def simulate(graph: Optional[dict], stored_paths: Sequence[dict], changes: Sequence[dict], *,
             evaluate: Callable[[dict], List[dict]], path_kinds: Iterable[str],
             entry: str = "internet", entries: Optional[Sequence[str]] = None) -> dict:
    """What ``changes`` would do to the ranked paths of ``graph``.

    ``evaluate`` is the scan's own path search over a node-link graph; ``path_kinds`` the
    edge kinds a path may walk. ``entries`` are where the provider's paths start when that
    is more than ``entry`` (a Kubernetes path starts at a pod holding a token); the
    reachability walk starts from all of them."""
    starts = list(entries) if entries else [entry]
    where = entry if starts == [entry] else "any of its starting points"
    if graph is None:
        raise ChangeError("this scan stored no graph, so a change cannot be simulated")
    norm = validate(changes, graph)
    before = evaluate(graph)
    after = evaluate(apply(graph, norm))
    b_keys = {_key(p): p for p in before}
    a_keys = {_key(p): p for p in after}
    stored_keys = {_key(p) for p in stored_paths or []}

    severed = [_brief(p) for k, p in b_keys.items() if k not in a_keys]
    surviving = [_brief(p) for k, p in b_keys.items() if k in a_keys]
    surfaced = [_brief(p) for k, p in a_keys.items() if k not in b_keys]

    after_graph = apply(graph, norm)
    reach_before = reachable(graph, starts, path_kinds)
    reach_after = reachable(after_graph, starts, path_kinds)
    terminals = []
    for t in sorted({p.get("terminal") for p in before if p.get("terminal")}):
        n_before = sum(1 for p in before if p.get("terminal") == t)
        n_after = sum(1 for p in after if p.get("terminal") == t)
        terminals.append({
            "terminal": t,
            "terminal_kind": next((p.get("terminal_kind") for p in before if p.get("terminal") == t), None),
            "paths_before": n_before, "paths_after": n_after,
            # over the path edge kinds, with no bound: the only thing here that can say
            # a terminal is cut off rather than merely absent from a capped list
            "reachable_before": t in reach_before, "reachable_after": t in reach_after,
        })
    cut_off = [t for t in terminals if t["reachable_before"] and not t["reachable_after"]]

    matches = set(b_keys) == stored_keys
    n_b = len(before)
    if n_b == 0:
        verdict = "The scan's graph has no ranked path, so there is nothing for a change to sever."
    elif not severed:
        verdict = (f"This change severs none of the {n_b} ranked path{'' if n_b == 1 else 's'}.")
    else:
        verdict = (f"This change severs {len(severed)} of {n_b} ranked "
                   f"path{'' if n_b == 1 else 's'}.")
        if cut_off:
            verdict += (f" {len(cut_off)} of {len(terminals)} "
                        f"target{'' if len(terminals) == 1 else 's'} can no longer be reached "
                        f"from {where} at all.")
        elif surviving or surfaced:
            verdict += " Every target it touches can still be reached another way."
    if surfaced:
        verdict += (f" {len(surfaced)} route{'' if len(surfaced) == 1 else 's'} the scan's "
                    f"list did not show {'appears' if len(surfaced) == 1 else 'appear'} once "
                    f"the removed one is gone.")

    return {
        "changes": [{**c, "description": _describe(c)} for c in norm],
        "baseline": {
            "stored_paths": len(stored_keys), "recomputed_paths": n_b,
            "matches_stored": matches,
            "note": None if matches else (
                "Running the path search on the unchanged stored graph did not reproduce the "
                "paths the scan stored, so the comparison is against what was recomputed."),
        },
        "after": {"paths": len(after)},
        "severed": severed, "surviving": surviving, "surfaced": surfaced,
        "terminals": terminals,
        "verdict": verdict,
        "caveats": [
            "This is a model of a fix on the scan's stored graph. Nothing was changed, and "
            "the real change may differ from removing exactly this hop.",
            "The path search keeps a bounded number of routes for each entry and target, so "
            "a route can appear after a change that the scan's list did not show before.",
        ],
    }
