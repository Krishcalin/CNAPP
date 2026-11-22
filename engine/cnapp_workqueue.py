"""cnapp_workqueue — one ordered list of what to fix first.

An estate's open findings are spread over a findings list ordered by severity, a path list
ordered by score, an SLA report and an ownership pack. Each is right about its own
dimension, and none says which of two hundred open findings a team should open on Monday.

This puts every open finding in one order. The order is lexicographic, not a weighted
score: a new blended number would be a second risk model, and the product already
publishes one (docs/RISK_MODEL.md). Each tier is a fact the hub already holds:

  1. it drives a ranked attack path                 highest path score first
  2. a known-exploited vulnerability is recorded on the same resource
  3. its SLA clock                                  breached, then approaching, then the rest;
                                                    a finding under an approved exception last
  4. severity
  5. oldest first

A path outranks everything because a path score is the product's whole-risk number: it
already accounts for exposure, exploitability, privilege and impact together.

Every row says why it sits where it does, in the same order, so the list can be argued
with. A signal that could not be established for a row is carried as such and never
counted as the reassuring value: no path list for an account is ``path: null`` with the
reason, not "not on a path".

Pure: no I/O, no SDK, no clock (``now_epoch`` is passed in).
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Sequence

DAY = 86_400
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

#: SLA states in the order the queue takes them. A paused clock is an approved exception:
#: it stays on the list, at the back of its tier, and says so.
SLA_ORDER = ("breached", "approaching", "within", "no-policy", "paused")

ORDER_EXPLAINED = [
    "Findings that drive a ranked attack path come first, highest path score first.",
    "Then findings on a resource that carries a known-exploited vulnerability.",
    "Then by SLA: past its window, then approaching it, then the rest. A finding under an "
    "approved exception is last in its tier.",
    "Then by severity, and the oldest first.",
]


def path_index(paths: Optional[Sequence[dict]]) -> Optional[Dict[str, dict]]:
    """check_id -> the best ranked path it drives. ``None`` in gives ``None`` out: no path
    list is not the same as a list with no path in it."""
    if paths is None:
        return None
    out: Dict[str, dict] = {}
    count: Dict[str, int] = {}
    for p in paths:
        # a path naming a check twice (VULN-02:CVE-a, VULN-02:CVE-b) is still one path
        for cid in sorted({str(d).split(":", 1)[0] for d in p.get("driving_findings") or []}):
            count[cid] = count.get(cid, 0) + 1
            cur = out.get(cid)
            if cur is None or (p.get("score") or 0) > cur["score"]:
                out[cid] = {"score": p.get("score") or 0, "severity": p.get("severity"),
                            "terminal": p.get("terminal"), "terminal_kind": p.get("terminal_kind"),
                            "kev": bool(p.get("kev"))}
    for cid, n in count.items():
        out[cid]["paths"] = n
    return out


def _sev_rank(sev: str) -> int:
    s = (sev or "").upper()
    return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _sla_rank(state: Optional[str]) -> int:
    return SLA_ORDER.index(state) if state in SLA_ORDER else SLA_ORDER.index("no-policy")


def _days(seconds: Optional[int]) -> Optional[int]:
    return None if seconds is None else int(abs(seconds) // DAY)


def _why(item: dict, now_epoch: int) -> List[str]:
    out: List[str] = []
    path = item.get("path")
    if path:
        out.append(f"Drives {path['paths']} ranked attack path{'' if path['paths'] == 1 else 's'}; "
                   f"the highest scores {int(round(path['score']))}.")
    exploited = item.get("exploited") or 0
    if exploited:
        out.append(f"{exploited} known-exploited vulnerabilit{'y is' if exploited == 1 else 'ies are'} "
                   f"recorded on this resource.")
    sla = item.get("sla") or {}
    state = sla.get("state")
    if state == "breached":
        d = _days(sla.get("remaining_seconds"))
        out.append(f"Past its SLA window{'' if d is None else f' by {d} day' + ('' if d == 1 else 's')}.")
    elif state == "approaching":
        d = _days(sla.get("remaining_seconds"))
        out.append(f"Approaching its SLA window{'' if d is None else f': {d} day' + ('' if d == 1 else 's') + ' left'}.")
    elif state == "paused":
        out.append("Its SLA clock is paused by an approved exception.")
    age = max(0, now_epoch - int(item.get("first_seen_epoch") or now_epoch)) // DAY
    out.append(f"{(item.get('severity') or 'unrated').capitalize()} severity, open {age} day{'' if age == 1 else 's'}.")
    return out


def rank(items: Iterable[dict], now_epoch: int) -> List[dict]:
    """``items`` in queue order, each with its ``rank`` (from 1), ``tier`` and ``why``."""
    def key(it: dict):
        path = it.get("path")
        return (
            0 if path else 1,
            -(path["score"] if path else 0),
            0 if (it.get("exploited") or 0) else 1,
            _sla_rank((it.get("sla") or {}).get("state")),
            _sev_rank(it.get("severity") or ""),
            int(it.get("first_seen_epoch") or 0),
            str(it.get("account") or ""), str(it.get("finding_key") or ""),
        )

    out = []
    for i, it in enumerate(sorted(items, key=key), 1):
        tier = ("path" if it.get("path") else "exploited" if (it.get("exploited") or 0)
                else "sla" if (it.get("sla") or {}).get("state") in ("breached", "approaching")
                else "severity")
        out.append({**it, "rank": i, "tier": tier, "why": _why(it, now_epoch)})
    return out


def summarize(rows: Sequence[dict]) -> dict:
    """Counts over the whole queue, including the rows a capped list will not carry."""
    def n(pred) -> int:
        return sum(1 for r in rows if pred(r))
    sla = lambda r: (r.get("sla") or {}).get("state")  # noqa: E731
    by_sev = {s: n(lambda r, s=s: (r.get("severity") or "").upper() == s) for s in SEVERITY_ORDER}
    return {
        "total": len(rows),
        "on_path": n(lambda r: bool(r.get("path"))),
        # rows whose account has no path list: their place is decided without the first tier
        "path_not_established": n(lambda r: r.get("path") is None and r.get("path_why")),
        "exploited": n(lambda r: bool(r.get("exploited"))),
        "breached": n(lambda r: sla(r) == "breached"),
        "approaching": n(lambda r: sla(r) == "approaching"),
        "paused": n(lambda r: sla(r) == "paused"),
        "unowned": n(lambda r: not (r.get("owner") or {}).get("app_id")),
        "by_severity": {k: v for k, v in by_sev.items() if v},
    }
