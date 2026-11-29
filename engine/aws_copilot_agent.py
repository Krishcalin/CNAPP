"""Agentic copilot — plan, call the platform's read-only tools, answer from live data.

The existing copilot (``aws_copilot``) is single-shot grounded RAG over the scan's text
corpus. This upgrades it into an AGENT: a deterministic planner routes a question to
MonitorCloud's own read-only capabilities — attack paths, blast radius, external attack
surface (EASM), image assurance, threat intel, vulnerabilities, findings, posture —
CALLS them, and composes a grounded answer that cites the LIVE results, not just
retrieved prose. When no tool fits, it falls back to ``aws_copilot.answer`` so every
question the RAG copilot handled still works.

Pure and stdlib-only (``re`` only — the zero-telemetry tripwire passes). The engine
never imports the hub or boto3: the hub injects a ``tools`` dict of bound, read-only
callables (each already scoped to the account or org), the planner decides WHICH to
call with WHAT args, and the composer renders the result. The LLM seam is the SAME
optional ``aws_copilot`` one (off by default) — it only phrases the RAG fallback and
never invents tool data. Deterministic: the same question plans the same calls.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional

from engine import aws_copilot

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# ── planner: question → ordered tool calls (first specific match wins) ─────────
_RE_BLAST = re.compile(r"\b(blast radius|what can .* reach|reachable from|what reaches)\b")
_RE_SURFACE = re.compile(r"\b(internet[- ]facing|externally exposed|external (attack )?surface|"
                         r"exposure|exposed to the internet|public(ly)?[- ]facing|easm|"
                         r"front door|attack surface)\b")
_RE_IMAGE = re.compile(r"\b(image assurance|image gate|which images|would the gate|"
                       r"container image|image.*(block|gate|fail|pass)|registry image)\b")
# No trailing \b on the group — these match PREFIXES (exploit→exploiting, cve→cves,
# vulnerabilit→vulnerability), the same style aws_copilot._RE_SUMMARY uses.
_RE_THREAT = re.compile(r"(threat actor|threat intel|who('?s| is)? exploit|actively exploit|"
                        r"ransomware|campaign|\bapt\d*|adversary|nation.?state|\bioc\b|"
                        r"indicator of compromise)")
_RE_PATHS = re.compile(r"\b(attack[- ]?path|toxic (combo|combination)|path to "
                       r"(admin|crown)|kill chain)")
_RE_VULNS = re.compile(r"\b(vulnerabilit|cve|kev|exploit|unpatched|patch)")
_RE_SUMMARY = re.compile(r"\b(posture|overall (score|grade|risk)|how (bad|exposed)|"
                         r"security (score|grade)|how (secure|are we doing))\b")
_RE_FINDINGS = re.compile(r"\b(top (risk|finding)|biggest (risk|finding)|worst (finding|risk)|"
                          r"what('?s| is) wrong|open finding|what should i fix)")

_NODE_PATTERNS = [
    re.compile(r"arn:aws[0-9a-z-]*:[^\s'\"]+"),
    re.compile(r"\bi-[0-9a-f]{8,17}\b"),
    re.compile(r"\beni-[0-9a-f]{8,17}\b"),
    re.compile(r"['\"]([^'\"]{3,})['\"]"),
]


def _extract_node(question: str) -> Optional[str]:
    for rx in _NODE_PATTERNS:
        m = rx.search(question or "")
        if m:
            return m.group(1) if m.groups() else m.group(0)
    return None


def _vuln_filters(q: str) -> dict:
    f: dict = {"limit": 10}
    if re.search(r"\bkev\b", q):
        f["kev"] = True
    if re.search(r"\b(reachable|on (a |an )?(attack )?path|exploitable)\b", q):
        f["on_path"] = True
    if re.search(r"\bcritical\b", q):
        f["min_band"] = "CRITICAL"
    elif re.search(r"\bhigh\b", q):
        f["min_band"] = "HIGH"
    return f


def plan(question: str, *, available: Optional[set] = None) -> List[dict]:
    """Deterministically route a question to 0..1 read-only tool calls. ``available``
    is the set of tool names the caller can actually run (account vs org); a planned
    tool not in it is dropped so the agent falls back to RAG rather than erroring."""
    q = (question or "").lower()
    calls: List[dict] = []
    if _RE_BLAST.search(q):
        node = _extract_node(question)
        if node:
            calls.append({"tool": "blast_radius", "args": {"node": node},
                          "reason": "a reachability question naming a resource"})
    if not calls and _RE_SURFACE.search(q):
        calls.append({"tool": "external_surface", "args": {},
                      "reason": "an internet-exposure / attack-surface question"})
    elif not calls and _RE_IMAGE.search(q):
        calls.append({"tool": "image_assurance", "args": {},
                      "reason": "a container-image / gate question"})
    elif not calls and _RE_THREAT.search(q):
        calls.append({"tool": "threat_intel", "args": {},
                      "reason": "a threat-actor / exploitation question"})
    elif not calls and _RE_PATHS.search(q):
        calls.append({"tool": "attack_paths", "args": {},
                      "reason": "an attack-path / toxic-combination question"})
    elif not calls and _RE_VULNS.search(q):
        calls.append({"tool": "vulns", "args": _vuln_filters(q),
                      "reason": "a vulnerability question"})
    elif not calls and _RE_SUMMARY.search(q):
        calls.append({"tool": "summary", "args": {},
                      "reason": "a posture / score question"})
    elif not calls and _RE_FINDINGS.search(q):
        calls.append({"tool": "findings", "args": {},
                      "reason": "a top-findings question"})
    if available is not None:
        calls = [c for c in calls if c["tool"] in available]
    return calls


# ── composers: one per tool, (result) -> (answer_text, citations) ──────────────
def _top(seq, n):
    return list(seq or [])[:n]


def _empty_surface_text(cov) -> str:
    """An empty surface says what it covered. "Nothing is reachable" is claimed only when
    every exposure check completed; otherwise it says what was not read (rule 2)."""
    cov = cov if isinstance(cov, dict) else {}
    if cov.get("complete") is True and cov.get("limits"):
        return ("No internet-facing assets were found among what MonitorCloud models: every "
                "exposure check completed. Not modelled: "
                + " ".join(str(x) for x in cov["limits"]))
    if cov.get("complete") is True:
        return ("No internet-facing assets were found: every exposure check completed "
                "and none found an asset reachable from the internet.")
    gaps = _surface_gaps(cov)
    if not gaps:
        return ("No internet-facing assets were found in the latest scan; whether every "
                "exposure check completed is not stated.")
    return ("No internet-facing assets were found among what was read, but the surface is "
            "incomplete: " + "; ".join(gaps) + ".")


def _surface_gaps(cov: dict) -> list:
    """What an incomplete surface did not see, one phrase each."""
    gaps = []
    if cov.get("exposure_read") is False and "incomplete_accounts" not in cov:
        gaps.append("the exposure checks did not run")
    if cov.get("not_read_total"):
        gaps.append(f"{cov['not_read_total']} exposure read(s) failed")
    if cov.get("unscanned_regions"):
        gaps.append(f"{len(cov['unscanned_regions'])} region(s) were not scanned")
    if cov.get("incomplete_accounts"):
        gaps.append(f"{len(cov['incomplete_accounts'])} account(s) were read incompletely")
    if cov.get("unscanned_accounts"):
        gaps.append(f"{len(cov['unscanned_accounts'])} account(s) have not been scanned")
    gaps += [str(n).rstrip(".") for n in cov.get("notes") or []]
    return gaps


def _c_external_surface(r: dict):
    c = r.get("counts") or {}
    assets = r.get("assets") or []
    if not assets:
        return _empty_surface_text(r.get("coverage")), []
    validated = [a for a in assets if a.get("validated_exploit_path")]
    lines = [f"**{c.get('total', len(assets))} internet-facing asset(s)**; "
             f"{c.get('validated_paths', len(validated))} anchor a validated exploit path "
             f"to a crown jewel or admin."]
    for a in _top(validated or assets, 5):
        tag = " [validated path]" if a.get("validated_exploit_path") else ""
        reach = (" → reaches admin" if a.get("paths", {}).get("reaches_admin")
                 else " → reaches crown data" if a.get("paths", {}).get("reaches_crown") else "")
        lines.append(f"- **{a.get('label') or a.get('id')}** ({a.get('kind')}, "
                     f"{a.get('exposure', {}).get('basis')}){tag}{reach}")
    cov = r.get("coverage")
    if isinstance(cov, dict) and cov.get("complete") is False:
        gaps = _surface_gaps(cov) or ["what was not read is not stated"]
        lines.append("_This surface is incomplete, so there may be more: "
                     + "; ".join(gaps) + "._")
    return "\n".join(lines), [a.get("id") for a in _top(validated or assets, 5)]


def _c_image_assurance(r: dict):
    c = r.get("counts") or {}
    # ``evaluated: false`` is an image the gate was never given: neither blocked nor passing.
    blocked = [i for i in (r.get("images") or [])
               if i.get("evaluated") is not False and not i.get("passed")]
    lines = [f"**{c.get('total', 0)} image(s)**; {c.get('failed', len(blocked))} blocked by the "
             f"assurance gate, {c.get('passed', 0)} passing."]
    if c.get("not_evaluated"):
        lines.append(f"_{c['not_evaluated']} image(s) were not evaluated: no SBOM or scanner "
                     "document has been ingested for them, so the gate has no verdict._")
    for i in _top(blocked, 5):
        first = (i.get("violations") or ["policy violation"])[0]
        lines.append(f"- **{i.get('repository') or i.get('image')}** — {first}")
    return "\n".join(lines), [i.get("node_id") or i.get("image") for i in _top(blocked, 5)]


def _c_threat_intel(r: dict):
    c = r.get("counts") or {}
    s = r.get("summary") or {}
    cves = r.get("cves") or []
    # ``ioc_matches`` is None when no stored scan carried a resource graph to match
    # indicators against: that is "not evaluated", never zero matches.
    ioc = c.get("ioc_matches", 0)
    ioc_text = ("IOC matching was not evaluated (no resource graph)" if ioc is None
                else f"{ioc} IOC match(es)")
    lines = [f"**{c.get('enriched', 0)} CVE(s)** in scope carry threat intel; "
             f"{c.get('actively_exploited', 0)} are actively exploited; "
             f"{ioc_text}."]
    actors = ", ".join(a["name"] for a in _top(s.get("top_actors"), 4))
    rw = ", ".join(x["name"] for x in _top(s.get("top_ransomware"), 4))
    if actors:
        lines.append(f"Top actors: {actors}.")
    if rw:
        lines.append(f"Ransomware: {rw}.")
    for v in _top(cves, 4):
        ti = v.get("threat_intel") or {}
        flag = " [actively exploited]" if v.get("ti_actively_exploited") else ""
        lines.append(f"- **{v.get('cve')}** ({ti.get('name') or '?'}){flag}")
    return "\n".join(lines), [v.get("cve") for v in _top(cves, 5)]


def _c_vulns(r):
    rows = r if isinstance(r, list) else (r or {}).get("rows") or []
    if not rows:
        return "No ingested vulnerabilities match in scope.", []
    lines = [f"Top {min(len(rows), 10)} vulnerability(ies) by priority:"]
    for v in _top(rows, 10):
        flags = "".join([" [KEV]" if v.get("kev") else "",
                         " [actively exploited]" if v.get("ti_actively_exploited") else "",
                         " [on a path]" if v.get("on_attack_path") else ""])
        lines.append(f"- **{v.get('cve')}** ({v.get('priority_band') or v.get('severity')}) "
                     f"in {v.get('package') or '?'}{flags}")
    return "\n".join(lines), [v.get("cve") for v in _top(rows, 10)]


def _c_attack_paths(r):
    paths = r if isinstance(r, list) else (r or {}).get("paths") or []
    if not paths:
        return ("No end-to-end attack paths were found (nothing chained internet → "
                "workload → privilege → crown-jewel/admin).", [])
    ps = sorted(paths, key=lambda p: -(p.get("score") or 0))
    lines = [f"**{len(paths)} attack path(s)** ranked by score:"]
    cites = []
    for i, p in enumerate(_top(ps, 5)):
        flags = "".join([" [KEV]" if p.get("kev") else "",
                         " [active threat]" if p.get("active_threat") else "",
                         " [conditioned]" if p.get("conditioned") else ""])
        term = p.get("terminal_kind") or "target"
        lines.append(f"- score {p.get('score')} → {term}{flags}: {p.get('rationale') or ''}".rstrip())
        cites.append(f"path:{i + 1}")
    return "\n".join(lines), cites


def _c_blast_radius(r: dict):
    if not r or not r.get("exists"):
        return (f"No node matching that resource is in this account's graph "
                f"(looked for '{(r or {}).get('label') or '?'}').", [])
    c = r.get("counts") or {}
    label = r.get("label") or r.get("node")
    lines = [f"**{label}** ({r.get('kind')}): reaches {c.get('crowns', 0)} crown jewel(s) and "
             f"{c.get('admins', 0)} admin capability(ies); reached by {c.get('sources', 0)} "
             f"source(s). Internet-reachable: {'yes' if r.get('internet_reachable') else 'no'}."]
    for row in _top(r.get("reaches"), 4):
        t = f" [{row.get('terminal')}]" if row.get("terminal") else ""
        lines.append(f"- reaches **{row.get('label') or row.get('id')}**{t}")
    cites = [r.get("node")] + [row.get("id") for row in _top(r.get("reaches"), 4)]
    return "\n".join(lines), [c for c in cites if c]


def _c_summary(r: dict):
    sev = r.get("severity_counts") or {}
    paths = r.get("attack_paths") or []
    grade = r.get("posture_grade")
    return (f"Posture **{r.get('posture_score', '?')}/100**"
            f"{f' (grade {grade})' if grade else ''}: "
            f"{sev.get('CRITICAL', 0)} critical, {sev.get('HIGH', 0)} high, "
            f"{sev.get('MEDIUM', 0)} medium finding(s); {len(paths)} ranked attack path(s).",
            [])


def _c_findings(r):
    rows = r if isinstance(r, list) else (r or {}).get("findings") or []
    fail = [d for d in rows if d.get("status") in ("FAIL", "WARN")]
    fail.sort(key=lambda d: (-_SEV_RANK.get(d.get("severity", ""), 0),
                             -(d.get("count") or 0), d.get("check_id") or ""))
    if not fail:
        # Nothing to speak to — defer to the RAG answerer, which abstains honestly on an
        # empty scan rather than this tool asserting "no findings" into the void.
        return "", []
    lines = [f"Top {min(len(fail), 8)} open finding(s):"]
    for d in _top(fail, 8):
        risk = (d.get("risk") or "").split(". ")[0]
        lines.append(f"- **{d.get('check_id')}** ({d.get('severity')}): {risk or d.get('section')}")
    return "\n".join(lines), [d.get("check_id") for d in _top(fail, 8)]


_COMPOSERS: Dict[str, Callable] = {
    "external_surface": _c_external_surface, "image_assurance": _c_image_assurance,
    "threat_intel": _c_threat_intel, "vulns": _c_vulns, "attack_paths": _c_attack_paths,
    "blast_radius": _c_blast_radius, "summary": _c_summary, "findings": _c_findings,
}
_TOOL_LABEL = {
    "external_surface": "external attack surface", "image_assurance": "image assurance",
    "threat_intel": "threat intel", "vulns": "vulnerabilities", "attack_paths": "attack paths",
    "blast_radius": "blast radius", "summary": "posture summary", "findings": "findings",
}


def answer(question: str, *, tools: Dict[str, Callable], corpus: Optional[List[dict]] = None,
           llm: Optional[Callable] = None, top_k: int = 5) -> dict:
    """Plan → call the injected read-only ``tools`` → compose a grounded answer. Falls
    back to ``aws_copilot.answer`` (RAG, optionally LLM-phrased) when no tool fits or a
    tool yields nothing. Returns the copilot answer dict plus ``tool_calls``."""
    calls = plan(question, available=set(tools or {}))
    parts: List[str] = []
    cites: List[str] = []
    trace: List[dict] = []
    for c in calls:
        fn = tools.get(c["tool"])
        if fn is None:
            continue
        try:
            res = fn(**c.get("args", {}))
        except Exception:
            res = None
        if res is None:
            continue
        text, cc = _COMPOSERS[c["tool"]](res)
        if not text:
            continue
        parts.append(text)
        cites.extend([x for x in cc if x])
        trace.append({"tool": c["tool"], "label": _TOOL_LABEL.get(c["tool"], c["tool"]),
                      "args": c.get("args", {}), "reason": c.get("reason", ""),
                      "summary": text.split("\n", 1)[0]})
    if parts:
        return {"answer": "\n\n".join(parts),
                "citations": list(dict.fromkeys(cites)),
                "retrieved": [], "abstained": False, "mode": "agentic",
                "intent": trace[0]["tool"] if trace else "agentic",
                "tool_calls": trace}
    out = aws_copilot.answer(question, corpus or [], llm=llm, top_k=top_k)
    out["tool_calls"] = []
    return out
