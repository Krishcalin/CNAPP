#!/usr/bin/env python3
"""aws_reachability.py — code-reachability: does the VULNERABLE code actually run?

Resource reachability (is the host internet-reachable / on an attack path) already
ranks the vuln lanes. This adds the second axis the leaders use to cut ~90%+ of vuln
noise: whether the vulnerable *code* is on an invoked path, not merely present. A CVE
in an imported-but-never-called function is far lower risk than one the app actually
reaches.

Two in-charter sources, both already flowing through the ingest plane — MonitorCloud runs
no analyzer of its own, it consumes the proofs the SAST/SCA tools already compute:

  * **SARIF code flows (SAST).** A CodeQL/Semgrep result that carries a ``codeFlows``
    entry is a PROVEN data-flow from an input source to the vulnerable sink — the code
    is reachable. Absence of a flow is UNKNOWN (many rules emit none), never a false
    "unreachable".
  * **Call-graph reachability (SCA).** Given an ingested call graph (functions + call
    edges) with the app's entry points and the vulnerable symbols per advisory,
    ``callgraph_reachability`` BFS-walks from the entry points and reports, per advisory,
    whether a vulnerable symbol is reached, by what shortest call path, at what depth.

PURE: dicts/lists in, dicts out. No I/O, no graph mutation.
"""
from __future__ import annotations

from collections import deque
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


# ── call-graph reachability (SCA lane) ───────────────────────────────────────
def callgraph_reachability(entrypoints: Iterable[str],
                           edges: Iterable[Sequence[str]],
                           vulnerable: Dict[str, Sequence[str]]) -> Dict[str, dict]:
    """BFS a call graph from the app's entry points and decide, per advisory key,
    whether any of its vulnerable symbols is reachable.

    ``entrypoints`` — symbol ids the app actually invokes (main, handlers, routes…).
    ``edges``       — (caller, callee) call edges.
    ``vulnerable``  — {advisory_key: [vulnerable_symbol, …]} (key = CVE / package id).

    Returns {advisory_key: {code_reachable: bool, call_path: [symbol…], distance: int|None}}.
    A key is reachable if ANY of its symbols is reached; call_path is the shortest entry→
    symbol path and distance its hop count. A key whose symbols are never reached is
    code_reachable=False (PROVEN not invoked) — distinct from absence of data (unknown)."""
    adj: Dict[str, List[str]] = {}
    for e in edges:
        if not e or len(e) < 2:
            continue
        adj.setdefault(e[0], []).append(e[1])

    dist: Dict[str, int] = {}
    pred: Dict[str, Optional[str]] = {}
    dq: deque = deque()
    for ep in entrypoints:
        if ep not in dist:
            dist[ep] = 0
            pred[ep] = None
            dq.append(ep)
    while dq:
        u = dq.popleft()
        for v in adj.get(u, ()):
            if v not in dist:
                dist[v] = dist[u] + 1
                pred[v] = u
                dq.append(v)

    def _path(sym: str) -> List[str]:
        out: List[str] = []
        cur: Optional[str] = sym
        seen = set()
        while cur is not None and cur not in seen:
            seen.add(cur)
            out.append(cur)
            cur = pred.get(cur)
        return list(reversed(out))

    verdicts: Dict[str, dict] = {}
    for key, syms in (vulnerable or {}).items():
        reached = [(s, dist[s]) for s in (syms or []) if s in dist]
        if reached:
            sym, d = min(reached, key=lambda t: t[1])
            verdicts[key] = {"code_reachable": True, "call_path": _path(sym), "distance": d}
        else:
            verdicts[key] = {"code_reachable": False, "call_path": [], "distance": None}
    return verdicts


# ── SARIF code flows (SAST lane) ─────────────────────────────────────────────
def sarif_code_flow(result: dict) -> List[dict]:
    """Flatten a SARIF result's codeFlows into ordered {file, line, message} steps — the
    tool's proven source→sink data-flow. [] when the result carries no flow."""
    steps: List[dict] = []
    for cf in (result.get("codeFlows") or []):
        for tf in (cf.get("threadFlows") or []):
            for loc in (tf.get("locations") or []):
                location = (loc.get("location") or {})
                phys = (location.get("physicalLocation") or {})
                art = (phys.get("artifactLocation") or {})
                reg = (phys.get("region") or {})
                steps.append({
                    "file": art.get("uri") or "",
                    "line": reg.get("startLine"),
                    "message": ((location.get("message") or {}).get("text") or "")[:200],
                })
    return steps


def is_dataflow_reachable(result: dict) -> Optional[bool]:
    """A SARIF result with a non-empty code flow PROVES an invoked path from an input
    source to the sink → True (reachable). No flow → None (UNKNOWN — many rules emit
    none; never treat absence as 'not reachable')."""
    for cf in (result.get("codeFlows") or []):
        for tf in (cf.get("threadFlows") or []):
            if tf.get("locations"):
                return True
    return None


def code_reach_multiplier(code_reachable: Optional[bool]) -> float:
    """The rank multiplier for a code-reachability verdict, shared by the SAST and SCA
    scorers so both lanes weigh 'invoked code' identically: a proven-reachable weakness is
    amplified, a proven-unreachable one is demoted below the reachable band (the noise cut),
    and unknown is neutral."""
    if code_reachable is True:
        return 1.3
    if code_reachable is False:
        return 0.5
    return 1.0


# ── code-to-cloud fusion (the two reachability axes as ONE first-class verdict) ──
# MonitorCloud computes two reachability axes separately: RESOURCE reachability (is the host
# internet-reachable / on an internet->crown attack path) and CODE reachability (is the
# vulnerable code actually invoked). The leaders' headline cut is the FUSION: an internet-
# reachable resource running PROVEN-invoked vulnerable code is the real emergency; proven-
# uninvoked code is demoted no matter how exposed the host. This stamps that fused chain
# verdict onto a row so the graph story is explicit, not implied by a blended score.
_C2C = {
    5: ("proven-code-to-cloud", "Internet → exploitable code (proven invoked)"),
    4: ("internet-to-crown", "Internet → crown-jewel resource (code reachability unknown)"),
    3: ("reachable-resource", "Reachable resource (code reachability unknown)"),
    2: ("crown-adjacent", "Reaches crown data, resource not internet-reachable"),
    1: ("code-not-invoked", "Vulnerable code proven NOT invoked (demoted)"),
    0: ("not-reachable", "Resource not reachable"),
}


def code_to_cloud_verdict(*, code_reachable: Optional[bool], on_attack_path: bool,
                          reachable_from_internet: bool, reaches_crown: bool) -> dict:
    """Fuse the resource + code reachability axes into one tiered chain verdict.

    ``rank`` 0..5 (higher = more urgent). ``code`` is 'invoked' | 'not-invoked' | 'unknown'.
    ``chain`` is the proven hops for the UI ('internet' / 'resource' / 'code'). A proven-
    uninvoked weakness is demoted to rank 1 REGARDLESS of host exposure (the noise cut);
    unknown code reachability never fabricates reachability, it stays at the resource tier."""
    reachable = bool(on_attack_path or reachable_from_internet)
    if code_reachable is False:
        rank, code = 1, "not-invoked"
    elif reachable and code_reachable is True:
        rank, code = 5, "invoked"
    elif reachable_from_internet and reaches_crown:
        rank, code = 4, "unknown"
    elif reachable:
        rank, code = 3, "unknown"
    elif reaches_crown:
        rank, code = 2, "unknown"
    else:
        rank, code = 0, "unknown"
    tier, label = _C2C[rank]
    chain: List[str] = []
    if reachable_from_internet:
        chain.append("internet")
    if reachable or reaches_crown:
        chain.append("resource")
    if code_reachable is True:
        chain.append("code")
    return {"rank": rank, "tier": tier, "label": label, "code": code,
            "reachable": reachable, "chain": chain}


def stamp_code_to_cloud(row: dict) -> dict:
    """Non-mutating overlay (mirrors aws_threatintel.enrich_vuln): stamp a ``code_to_cloud``
    block onto a vuln/SAST row from its already-computed reachability fields. SCA/CVE rows
    carry no ``code_reachable`` (no SARIF flow), so it reads as unknown there — honest, never
    guessed."""
    cr = row.get("code_reachable")
    return {**row, "code_to_cloud": code_to_cloud_verdict(
        code_reachable=(None if cr is None else bool(cr)),
        on_attack_path=bool(row.get("on_attack_path")),
        reachable_from_internet=bool(row.get("reachable_from_internet")),
        reaches_crown=bool(row.get("reaches_crown")))}
