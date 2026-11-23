#!/usr/bin/env python3
"""aws_mitre.py — align MonitorCloud findings to the MITRE ATT&CK and D3FEND frameworks.

WHY THIS WORKS WITHOUT HAND-MAPPING 500 CHECKS
Every MonitorCloud finding already carries a NIST SP 800-53 control (the compliance *spine*).
ATT&CK and D3FEND both publish NIST 800-53 crosswalks, so a finding's existing control is
all we need: its control yields the ATT&CK technique(s) it leaves exposed and the D3FEND
countermeasure(s) it leaves as a gap. The two bundled maps (``mitre/attack_map.json`` and
``mitre/d3fend_map.json``) are curated to the ~28 controls the findings actually use and
are extensible via an overlay — adding coverage is data, never code.

SEMANTICS
A finding is a FAILING/WARN control. So:
  * ATT&CK (offence lens) — a failing control marks its technique(s) EXPOSED (un-mitigated).
  * D3FEND (defence lens) — a failing control marks its countermeasure(s) a GAP (absent).
Both lenses read the SAME findings; they differ only in what they name.

PURE: ``(findings, maps) -> rollup dict``. No I/O beyond loading the bundled JSON once, no
boto, no graph mutation. The rollup carries a matrix (tactic -> techniques) AND a node-link
graph (tactic -> technique -> finding) so the console can draw either.
"""
from __future__ import annotations

import json
import os
import re
from typing import Dict, List, Optional, Tuple

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ATTACK_PATH = os.path.join(_ROOT, "mitre", "attack_map.json")
_D3FEND_PATH = os.path.join(_ROOT, "mitre", "d3fend_map.json")

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "": 0}
_ENHANCEMENT = re.compile(r"\s*\(\d+\)\s*$")       # AC-6(1) -> AC-6


class MitreMapError(ValueError):
    """A malformed or internally-inconsistent MITRE map (fail loud at load time)."""


def base_control(control: str) -> str:
    """Normalize a NIST control to its base id so a finding tagged with an enhancement
    (``RA-5(2)``, ``AC-6(1)``) resolves against the base-control map."""
    return _ENHANCEMENT.sub("", (control or "").strip())


# ── map loading + validation ─────────────────────────────────────────────────
def _read(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_attack_map(path: Optional[str] = None, *, overlay: Optional[dict] = None) -> dict:
    m = _read(path or _ATTACK_PATH)
    if overlay:
        m = _merge(m, overlay, "nist_to_technique")
    _validate(m, link_key="nist_to_technique", tech_key="techniques",
              id_field="techniques", kind="attack")
    return m


def load_d3fend_map(path: Optional[str] = None, *, overlay: Optional[dict] = None) -> dict:
    m = _read(path or _D3FEND_PATH)
    if overlay:
        m = _merge(m, overlay, "nist_to_d3fend")
    _validate(m, link_key="nist_to_d3fend", tech_key="techniques",
              id_field="techniques", kind="d3fend")
    return m


def _merge(base: dict, overlay: dict, link_key: str) -> dict:
    out = json.loads(json.dumps(base))                 # deep copy; never mutate the bundled map
    for k in ("techniques",):
        out.setdefault(k, {}).update(overlay.get(k, {}))
    out.setdefault(link_key, {}).update(overlay.get(link_key, {}))
    return out


def _validate(m: dict, *, link_key: str, tech_key: str, id_field: str, kind: str) -> None:
    """Fail loud if a link references a technique or tactic the map does not define — a
    dangling id would silently drop a finding from the matrix."""
    techs = m.get(tech_key) or {}
    tactic_ids = {t["id"] for t in m.get("tactics", [])}
    if not techs or not tactic_ids:
        raise MitreMapError(f"{kind} map: empty techniques or tactics")
    for tid, t in techs.items():
        tac = t.get("tactics") if kind == "attack" else [t.get("tactic")]
        for ta in tac or []:
            if ta not in tactic_ids:
                raise MitreMapError(f"{kind} technique {tid} references unknown tactic {ta}")
    for ctrl, link in (m.get(link_key) or {}).items():
        for tid in link.get(id_field, []):
            if tid not in techs:
                raise MitreMapError(f"{kind} control {ctrl} references unknown technique {tid}")


# ── the rollup ───────────────────────────────────────────────────────────────
def _is_open(f: dict) -> bool:
    """A finding counts toward exposure/gap when it is an open FAIL or WARN."""
    return (f.get("status") or "").upper() in ("FAIL", "WARN")


def _worst(a: str, b: str) -> str:
    return a if _SEV_RANK.get(a, 0) >= _SEV_RANK.get(b, 0) else b


def _rollup(findings: List[dict], m: dict, *, link_key: str,
            tactic_of) -> dict:
    """Shared engine for both lenses. ``tactic_of(tech_id) -> [tactic_id]`` resolves a
    technique's tactic(s). Returns the matrix + node-link graph + per-technique detail."""
    techs = m["techniques"]
    link = m.get(link_key) or {}

    # technique_id -> aggregation
    agg: Dict[str, dict] = {}
    for f in findings:
        if not _is_open(f):
            continue
        ctrl = base_control((f.get("compliance") or {}).get("NIST", ""))
        if not ctrl or ctrl not in link:
            continue
        sev = (f.get("severity") or "").upper()
        cid = f.get("check_id") or ""
        conf = link[ctrl].get("confidence", "medium")
        for tid in link[ctrl].get(id_field_for(link_key), []):
            a = agg.setdefault(tid, {"id": tid, "name": techs.get(tid, {}).get("name", tid),
                                     "findings": [], "severity": "", "controls": set(),
                                     "confidence": conf})
            if cid and cid not in [x["check_id"] for x in a["findings"]]:
                a["findings"].append({"check_id": cid, "severity": sev,
                                      "section": f.get("section", ""), "control": ctrl})
            a["severity"] = _worst(a["severity"], sev)
            a["controls"].add(ctrl)
            a["confidence"] = _max_conf(a["confidence"], conf)

    # tactic -> [technique rows], and the matrix columns in declared order
    tactics = m["tactics"]
    by_tactic: Dict[str, List[dict]] = {t["id"]: [] for t in tactics}
    for tid, a in agg.items():
        a["controls"] = sorted(a["controls"])
        a["count"] = len(a["findings"])
        a["findings"].sort(key=lambda x: (-_SEV_RANK.get(x["severity"], 0), x["check_id"]))
        for ta in tactic_of(tid):
            if ta in by_tactic:
                by_tactic[ta].append(a)
    for ta in by_tactic:
        by_tactic[ta].sort(key=lambda a: (-_SEV_RANK.get(a["severity"], 0), a["id"]))

    matrix = [{"tactic": t, "techniques": by_tactic[t["id"]]} for t in tactics]
    graph = _graph(tactics, agg, tactic_of)
    covered = sum(1 for a in agg.values())
    return {
        "techniques": sorted(agg.values(), key=lambda a: (-_SEV_RANK.get(a["severity"], 0), a["id"])),
        "matrix": matrix,
        "graph": graph,
        "stats": {"techniques_hit": covered, "tactics_hit": sum(1 for t in by_tactic.values() if t),
                  "findings_aligned": sum(a["count"] for a in agg.values())},
    }


def id_field_for(link_key: str) -> str:
    return "techniques"


def _max_conf(a: str, b: str) -> str:
    order = {"high": 3, "medium": 2, "low": 1}
    return a if order.get(a, 0) >= order.get(b, 0) else b


def _graph(tactics: List[dict], agg: Dict[str, dict], tactic_of) -> dict:
    """A 3-layer node-link graph: tactic -> technique -> finding. Deterministic order.
    Only tactics/techniques that have at least one aligned finding appear."""
    nodes: List[dict] = []
    edges: List[dict] = []
    seen_tactic = set()
    for a in sorted(agg.values(), key=lambda a: a["id"]):
        tid = a["id"]
        nodes.append({"id": f"tech:{tid}", "kind": "technique", "label": a["name"],
                      "tech_id": tid, "severity": a["severity"], "count": a["count"]})
        for ta in tactic_of(tid):
            name = next((t["name"] for t in tactics if t["id"] == ta), ta)
            if ta not in seen_tactic:
                seen_tactic.add(ta)
                nodes.append({"id": f"tactic:{ta}", "kind": "tactic", "label": name, "tactic_id": ta})
            edges.append({"source": f"tactic:{ta}", "target": f"tech:{tid}", "kind": "CONTAINS"})
        for fnd in a["findings"]:
            fid = f"finding:{fnd['check_id']}"
            if not any(n["id"] == fid for n in nodes):
                nodes.append({"id": fid, "kind": "finding", "label": fnd["check_id"],
                              "severity": fnd["severity"], "section": fnd["section"]})
            edges.append({"source": f"tech:{tid}", "target": fid, "kind": "EVIDENCED_BY"})
    return {"nodes": nodes, "edges": edges}


def attack_rollup(findings: List[dict], *, map_: Optional[dict] = None) -> dict:
    m = map_ or load_attack_map()
    return _rollup(findings, m, link_key="nist_to_technique",
                   tactic_of=lambda tid: m["techniques"].get(tid, {}).get("tactics", []))


def d3fend_rollup(findings: List[dict], *, map_: Optional[dict] = None) -> dict:
    m = map_ or load_d3fend_map()
    return _rollup(findings, m, link_key="nist_to_d3fend",
                   tactic_of=lambda tid: [m["techniques"].get(tid, {}).get("tactic")]
                   if m["techniques"].get(tid, {}).get("tactic") else [])
