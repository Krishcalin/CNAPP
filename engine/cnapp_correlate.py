#!/usr/bin/env python3
"""cnapp_correlate.py — the attack-path engine with its vocabulary passed in (F8 of
docs/MULTICLOUD_ROADMAP.md).

``aws_correlate`` is SHA-pinned (tests/test_correlate_frozen.py) and stays the AWS
reference: every per-account AWS scan keeps calling it, byte for byte. This module is a
copy of its enumeration and choke-point logic with two things lifted out:

  * **the vocabulary** — which edges are hops, which kinds are data stores, exploit
    carriers, images, never-a-choke — comes from a ``Vocabulary`` built from
    ``cnapp_kinds``, so a GCS bucket or an Artifact Registry image is scored like its AWS
    twin instead of silently losing its CVE and public-crown terms;
  * **a SET of admin terminals** — one per scope — instead of exactly one, which is what
    an estate graph has (every onboarded account brings its own ``AdminCapability``).

Scoring is NOT copied: ``AttackPath``, ``ChokePoint``, ``WEIGHTS``, the hop / budget caps
and ``rank`` are imported from ``aws_correlate`` itself, so the two engines cannot drift
on what a path is worth. tests/test_cnapp_correlate.py runs both on the golden graphs and
on randomised graphs and requires identical results for ``vocabulary(("aws",))`` wherever
the frozen engine's per-pair cap was not reached.

ONE DELIBERATE DIFFERENCE: WHICH ROUTES A FULL PAIR KEEPS (review R-09). Both engines keep
at most ``PER_PAIR_CAP`` routes per (entry, terminal). The frozen engine keeps the FIRST
ones its depth-first walk meets, and out-edges are walked in (kind, dst) order, so
``CAN_ASSUME`` detours are met before a direct ``CAN_PRIVESC_TO``: 25 conditioned detours
filled the cap and the one unconditioned escalation — the path that scores 80 CRITICAL —
was never recorded, leaving 24 LOW at the top. This engine keeps the HIGHEST-RANKED
routes per pair instead (``rank``'s key, ties to the one met first), so a cap can only
ever drop a pair's weaker alternatives. Below the cap the two are identical. A pair that
overflowed is reported in ``stats`` (``pair_cap_hit`` / ``capped_pairs``) either way,
because the dropped alternatives still matter to a choke-point count.
``aws_correlate`` is frozen and keeps the defect for the per-account AWS scan.

Pure/stdlib, like the original: the graph predicates are injected.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple

from engine import aws_correlate as _ref
from engine import cnapp_kinds

AttackPath = _ref.AttackPath
ChokePoint = _ref.ChokePoint
WEIGHTS = _ref.WEIGHTS
MAX_HOPS = _ref.MAX_HOPS
TOP_N = _ref.TOP_N
PER_PAIR_CAP = _ref.PER_PAIR_CAP
ENUM_BUDGET = _ref.ENUM_BUDGET
STEP_BUDGET = _ref.STEP_BUDGET
rank = _ref.rank
summarize = _ref.summarize
crown_nodes = _ref.crown_nodes
Edge = Tuple[str, str, str]


@dataclass(frozen=True)
class Vocabulary:
    providers: Tuple[str, ...]
    edge_roles: Mapping[str, str]          # traversable edge kind -> role
    public_crown_kinds: FrozenSet[str]
    object_store_kinds: FrozenSet[str]
    exploit_kinds: FrozenSet[str]
    image_kinds: FrozenSet[str]
    exclude_kinds: FrozenSet[str]
    remediation_hints: Mapping[str, str]

    @property
    def path_edges(self) -> FrozenSet[str]:
        return frozenset(self.edge_roles)


def vocabulary(providers: Iterable[str]) -> Vocabulary:
    p = tuple(sorted(set(providers)))
    return Vocabulary(
        providers=p, edge_roles=dict(cnapp_kinds.EDGE_ROLES),
        public_crown_kinds=cnapp_kinds.public_crown_kinds(p),
        object_store_kinds=cnapp_kinds.object_store_kinds(p),
        exploit_kinds=cnapp_kinds.exploit_kinds(p),
        image_kinds=cnapp_kinds.image_kinds(p),
        exclude_kinds=cnapp_kinds.exclude_kinds(p),
        remediation_hints=dict(cnapp_kinds.remediation_hints(p)))


#: The AWS vocabulary — for an AWS graph, identical to aws_correlate's constants.
AWS = vocabulary(("aws",))


# ─── helpers (aws_correlate's, with the vocabulary passed in) ─────────────────
def _iter_vuln_edges(node_id, nd, g, vocab: Vocabulary):
    if nd.get("kind") in vocab.exploit_kinds:
        yield from g.out_edges(node_id, {"HAS_VULN"})
    for ri in g.out_edges(node_id, {"RUNS_IMAGE"}):
        img = g.node(ri["dst"])
        if img and img.get("kind") in vocab.image_kinds:
            yield from g.out_edges(ri["dst"], {"HAS_VULN"})


def _edge_te(edge, is_unconditioned, g, vocab: Vocabulary) -> Tuple[float, str]:
    role = vocab.edge_roles.get(edge["kind"])
    uncond = is_unconditioned(edge)
    if role == "structural":
        return WEIGHTS["te_structural"], "structural"
    if role == "exposure":
        dst = g.node(edge["dst"])
        if dst and dst.get("kind") in vocab.object_store_kinds:
            label = cnapp_kinds.kind_info(dst.get("kind")).label or dst.get("kind")
            return WEIGHTS["te_exposed_s3_auth"], f"authoritative internet->{label}"
        return WEIGHTS["te_exposed_eni"], "internet-reachable ENI"
    if role == "front":
        return WEIGHTS["te_structural"], "load-balancer target"
    if role == "assume":
        return (WEIGHTS["te_can_assume"], "assume-role") if uncond \
            else (WEIGHTS["te_can_assume_cond"], "conditioned assume-role")
    if role == "privesc":
        return (WEIGHTS["te_can_privesc"], "privilege escalation") if uncond \
            else (WEIGHTS["te_can_privesc_cond"], "conditioned privesc")
    if role == "read":
        return (WEIGHTS["te_can_read_data"], "data read") if uncond \
            else (WEIGHTS["te_can_read_data_cond"], "conditioned data read")
    return WEIGHTS["te_structural"], edge["kind"]


def _path_exploitability(nodes, g, vocab: Vocabulary):
    best_x, best_cve, kev, best_is_kev = 0.0, None, False, False
    for n in nodes:
        nd = g.node(n)
        if not nd:
            continue
        for e in _iter_vuln_edges(n, nd, g, vocab):
            p = e["props"]
            is_kev = bool(p.get("kev"))
            if is_kev:
                x = WEIGHTS["X_kev"]; kev = True
            elif str(p.get("exploit_available", "")).upper() == "YES":
                x = WEIGHTS["X_exploit"]
            else:
                epss = p.get("epss")
                if isinstance(epss, (int, float)):
                    x = WEIGHTS["X_epss_base"] + WEIGHTS["X_epss_scale"] * float(epss)
                else:
                    x = WEIGHTS["X_epss_missing"]
            if p.get("reachable_service"):
                x = min(WEIGHTS["X_kev"], x * WEIGHTS["X_reachable_boost"])
            if x > best_x or (is_kev and not best_is_kev and x >= best_x):
                best_x, best_cve, best_is_kev = x, p.get("cve"), is_kev
    return best_x, best_cve, kev


def is_direct_public_crown(edges: List[Edge], g, vocab: Vocabulary = AWS) -> bool:
    if not edges:
        return False
    src, dst, kind = edges[0]
    if vocab.edge_roles.get(kind) != "exposure":
        return False
    nd = g.node(dst)
    return bool(nd and nd.get("kind") in vocab.public_crown_kinds)


def _make_path(entry, terminal, terminal_kind, nodes, edges, hop_factors, conditioned,
               active_threat, direct_public_crown, g, vocab: Vocabulary) -> AttackPath:
    reach = 1.0
    for _, te, _ in hop_factors:
        reach *= te
    exposure = WEIGHTS["E_computed"]
    if edges:
        e0 = g.node(edges[0][1])
        if e0 and e0.get("kind") in vocab.public_crown_kinds:
            exposure = WEIGHTS["E_auth"]
    X, driving_cve, kev = _path_exploitability(nodes, g, vocab)
    driving = []
    if direct_public_crown:
        X = max(X, 1.0)
        driving.append("EXTACCESS-01")
    elif X <= 0.0:
        X = 1.0 if terminal_kind == "admin" else WEIGHTS["X_none"]
    if driving_cve:
        driving.append(("VULN-02" if kev else "VULN-01") + f":{driving_cve}")
    privilege = WEIGHTS["P_admin"] if terminal_kind == "admin" else WEIGHTS["P_data"]
    if terminal_kind == "admin":
        impact = WEIGHTS["I_admin"]
        driving.append("ATTACK-01")
    else:
        tnode = g.node(terminal) or {}
        public = bool((tnode.get("props") or {}).get("public"))
        impact = WEIGHTS["I_crown_public"] if public else WEIGHTS["I_crown_private"]
        driving.append("ATTACK-02")
    boost = (WEIGHTS["T_kev"] if kev else 1.0) * (WEIGHTS["T_threat"] if active_threat else 1.0)
    if active_threat:
        driving.append("THREAT-01")
    risk_raw = exposure * X * max(privilege, impact) * reach * boost
    score = max(0, min(100, round(100 * min(1.0, risk_raw))))
    hard_floor = False
    if not conditioned and terminal_kind in ("admin", "data"):
        score = max(score, WEIGHTS["floor_unconditioned"])
    if conditioned:
        score = min(score, WEIGHTS["cap_conditioned"])
    if terminal_kind == "data" and kev and not conditioned:
        score = max(score, WEIGHTS["hard_floor_kev_data"])
        hard_floor = True
    severity = "CRITICAL" if hard_floor else _ref._severity(score)
    cond_note = " [capped: condition-guarded hop]" if conditioned else ""
    rationale = (f"score {score} = exposure {exposure:.2f} x exploit {X:.2f} x "
                 f"impact {max(privilege, impact):.2f} x reach {reach:.2f} x boost {boost:.2f}"
                 f"{cond_note}")
    return AttackPath(
        entry=entry, terminal=terminal, terminal_kind=terminal_kind,
        nodes=tuple(nodes), edges=tuple(edges), hop_factors=tuple(hop_factors),
        conditioned=conditioned, vuln_pivot=bool(driving_cve), kev=kev,
        active_threat=active_threat, direct_public_crown=direct_public_crown,
        exposure=exposure, exploitability=round(X, 3), privilege=privilege,
        impact=impact, reach=reach, boost=boost, score=score, severity=severity,
        hard_floor_applied=hard_floor, driving_findings=tuple(dict.fromkeys(driving)),
        rationale=rationale)


# ─── enumeration ─────────────────────────────────────────────────────────────
def enumerate_paths(g, sources, admin_ids, crown_ids,
                    is_unconditioned: Callable[[dict], bool],
                    is_exploitable: Callable[[dict], bool],
                    node_has_threat: Callable[[str], bool],
                    vocab: Vocabulary = AWS,
                    max_hops: int = MAX_HOPS, top_n: int = TOP_N,
                    stats: Optional[dict] = None,
                    keep: Optional[Callable[[Tuple[str, ...]], bool]] = None
                    ) -> List[AttackPath]:
    """aws_correlate.enumerate_paths with a SET of admin terminals and a vocabulary.

    The DFS visits the graph in the same order whatever the targets are — targets only
    decide what is RECORDED — so one call over N admin terminals finds what N single-
    terminal calls found, in one traversal. The one difference is the shared
    ``ENUM_BUDGET`` on materialised paths, which N separate calls each had to
    themselves; it trips only on graphs far denser than real estates.

    A pair that has more routes than ``PER_PAIR_CAP`` keeps its highest-ranked ones
    (``rank``'s order, ties going to the route met first), never merely the first ones
    met: the walk's edge order is not a ranking, and keeping the first 25 dropped the
    one unconditioned escalation behind 25 conditioned detours (review R-09).

    ``stats``, when given, is filled with what the call cost and whether a budget cut
    it short (``step_budget_exhausted`` / ``path_budget_exhausted``), and whether any
    pair had more routes than the cap keeps (``pair_cap_hit``, ``capped_pairs``). A
    cut-short call returns fewer paths than exist and cannot say so in its return
    value, so a caller that must never read a truncated result as complete
    (``engine/cnapp_estate``) asks. It changes nothing about what is returned.

    ``keep``, when given, is asked about each path's node sequence BEFORE it is recorded,
    so a view that wants only some paths (the estate's cross-account ones) does not let
    the others use up ``PER_PAIR_CAP`` or ``ENUM_BUDGET`` first. None records every path,
    exactly as before."""
    targets: Dict[str, str] = {}
    for a in sorted(a for a in (admin_ids or ()) if a):
        targets[a] = "admin"
    for c in crown_ids:
        targets[c] = "data"
    if not targets or not sources:
        if stats is not None:
            stats.update(steps=0, materialised=0, step_budget_exhausted=False,
                         path_budget_exhausted=False, pair_cap_hit=False, capped_pairs=0)
        return []
    path_edges = vocab.path_edges
    # Per (entry, terminal): the recorded routes as [rank key, order met, path]. The
    # rank key is ``rank``'s with the terminal left out (it is the pair's own), so a
    # full pair can tell whether a new route outranks its weakest one.
    pairs: Dict[Tuple[str, str], List[list]] = defaultdict(list)
    recorded = [0]                 # routes held across all pairs (ENUM_BUDGET counts these)
    met = [0]                      # a sequence number per recorded route, in walk order
    capped: set = set()            # pairs that met more routes than PER_PAIR_CAP keeps
    budget = [STEP_BUDGET]
    runs_image_src = {e["src"] for e in g.edges("RUNS_IMAGE")}
    sorted_out: Dict[str, list] = {}
    npath: List[str] = []
    epath: List[Edge] = []
    hf: List[Tuple[str, float, str]] = []
    visited: set = set()

    def souts(node):
        s = sorted_out.get(node)
        if s is None:
            s = sorted(g.out_edges(node, path_edges), key=lambda x: (x["kind"], x["dst"]))
            sorted_out[node] = s
        return s

    def record(k, entry, nxt, kind, cond2, threat2, dpc):
        held = pairs[k]
        full = len(held) >= PER_PAIR_CAP
        if full:
            capped.add(k)
            # The weakest held route: the worst rank key, and among equals the one met
            # last, which is the one a stable ``rank`` puts last.
            weakest = max(range(len(held)), key=lambda i: (held[i][0], held[i][1]))
            if cond2 and held[weakest][0][0] < -WEIGHTS["cap_conditioned"]:
                return  # a conditioned route scores at most the cap: it cannot outrank
        p = _make_path(entry, nxt, kind, list(npath), list(epath), list(hf),
                       cond2, threat2, dpc, g, vocab)
        key = _pair_key(p)
        if not full:
            held.append([key, met[0], p])
            recorded[0] += 1
        elif key < held[weakest][0]:
            held[weakest] = [key, met[0], p]
        met[0] += 1

    def dfs(node, entry, cond, exp, threat):
        if budget[0] < 0 or len(epath) >= max_hops or recorded[0] >= ENUM_BUDGET:
            return
        for e in souts(node):
            budget[0] -= 1
            if budget[0] < 0:
                return
            nxt = e["dst"]
            if nxt in visited:
                continue
            te, reason = _edge_te(e, is_unconditioned, g, vocab)
            cond2 = cond or (not is_unconditioned(e))
            nd = g.node(nxt)
            ex = exp
            if not ex and nd:
                if nd.get("kind") in vocab.exploit_kinds:
                    ex = any(is_exploitable(v["props"]) for v in g.out_edges(nxt, {"HAS_VULN"}))
                if not ex and nxt in runs_image_src:
                    ex = any(is_exploitable(v["props"])
                             for ri in g.out_edges(nxt, {"RUNS_IMAGE"})
                             for v in g.out_edges(ri["dst"], {"HAS_VULN"}))
            threat2 = threat or node_has_threat(nxt)
            visited.add(nxt)
            npath.append(nxt)
            epath.append((e["src"], nxt, e["kind"]))
            hf.append((e["kind"], te, reason))
            if nxt in targets:
                kind = targets[nxt]
                dpc = is_direct_public_crown(epath, g, vocab)
                if (kind == "admin" or ex or dpc) and (keep is None or keep(tuple(npath))):
                    record((entry, nxt), entry, nxt, kind, cond2, threat2, dpc)
            dfs(nxt, entry, cond2, ex, threat2)
            visited.discard(nxt)
            npath.pop()
            epath.pop()
            hf.pop()

    for s in sorted(sources):
        if not g.node(s):
            continue
        visited.clear(); visited.add(s)
        npath.clear(); npath.append(s)
        epath.clear(); hf.clear()
        dfs(s, s, False, False, node_has_threat(s))
    if stats is not None:
        stats.update(steps=STEP_BUDGET - max(budget[0], 0), materialised=recorded[0],
                     step_budget_exhausted=budget[0] < 0,
                     path_budget_exhausted=recorded[0] >= ENUM_BUDGET,
                     pair_cap_hit=bool(capped), capped_pairs=len(capped))
    # In the order the walk met them, so ``rank`` (a stable sort) breaks its ties exactly
    # as it would over the frozen engine's append order.
    paths = [p for _key, _met, p in sorted((h for held in pairs.values() for h in held),
                                           key=lambda h: h[1])]
    return rank(paths)[:top_n]


def _pair_key(p: AttackPath) -> Tuple[int, float, int]:
    """``rank``'s sort key without the terminal, which every route of a pair shares."""
    return (-p.score, -p.impact, len(p.edges))


# ─── choke points ────────────────────────────────────────────────────────────
_DEFAULT_HINT = "Remediate this node to sever the attack paths that traverse it."


def remediation_by_kind(node_kind: Optional[str], vocab: Vocabulary = AWS) -> str:
    return vocab.remediation_hints.get(node_kind or "", _DEFAULT_HINT)


def choke_points(ranked_paths: List[AttackPath], node_kind: Callable[[str], Optional[str]],
                 label_of: Callable[[str], str] = None, vocab: Vocabulary = AWS,
                 dominates: Callable[[str, str], bool] = None) -> List[ChokePoint]:
    """aws_correlate.choke_points, with the excluded kinds and remediation hints taken
    from the vocabulary."""
    total = len(ranked_paths)
    cover: Dict[str, List[AttackPath]] = defaultdict(list)
    for p in ranked_paths:
        for n in set(p.nodes[1:-1]):
            if node_kind(n) not in vocab.exclude_kinds:
                cover[n].append(p)
    by_term: Dict[str, List[AttackPath]] = defaultdict(list)
    for p in ranked_paths:
        by_term[p.terminal].append(p)
    out: List[ChokePoint] = []
    for n, paths in cover.items():
        severed = len(paths)
        if severed == 1 and not any(pp.severity in ("CRITICAL", "HIGH") for pp in paths):
            continue
        weighted = sum(pp.score for pp in paths)
        cand_terms = {pp.terminal for pp in paths}
        if dominates is not None:
            fully = tuple(sorted(t for t in cand_terms if dominates(n, t)))
        else:
            fully = tuple(sorted(
                t for t, ps in by_term.items()
                if ps and all(n in set(pp.nodes[1:-1]) for pp in ps)))
        out.append(ChokePoint(
            node_id=n, node_kind=node_kind(n),
            label=(label_of(n) if label_of else n),
            paths_severed=severed, total_paths=total, weighted_score=float(weighted),
            targets_fully_blocked=fully, is_true_choke=bool(fully),
            severed_terminals=tuple(sorted({pp.terminal for pp in paths})),
            remediation_hint=remediation_by_kind(node_kind(n), vocab)))
    out.sort(key=lambda c: (c.weighted_score, len(c.targets_fully_blocked),
                            c.paths_severed, c.node_id), reverse=True)
    return out


def minimal_cut(ranked_paths: List[AttackPath], node_kind: Callable[[str], Optional[str]],
                vocab: Vocabulary = AWS) -> List[str]:
    remaining = [p for p in ranked_paths if p.severity in ("CRITICAL", "HIGH")]
    chosen: List[str] = []
    while remaining:
        counts: Dict[str, int] = defaultdict(int)
        for p in remaining:
            for n in set(p.nodes[1:-1]):
                if node_kind(n) not in vocab.exclude_kinds:
                    counts[n] += 1
        if not counts:
            break
        best = max(sorted(counts), key=lambda n: counts[n])
        chosen.append(best)
        remaining = [p for p in remaining if best not in set(p.nodes[1:-1])]
    return chosen
