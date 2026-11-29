"""cnapp_coverage_gate — what a scan's headline figures rest on.

A posture score, a grade, a compliance rate and a path count all read the same on screen
whether the scan behind them examined everything or a fraction. The scan already records
what it withheld (the coverage manifest) and the risk model already says whether the grade
survives it (``posture_coverage``: provisional, or withheld). This module turns those two
stored records into one verdict per scope, so every screen that quotes a figure can say
what the figure is over, and an organization roll-up can say how many of its accounts'
figures are qualified.

It decides nothing new. Each state is one the stored records already hold:

  not_scanned   no stored scan
  no_record     a scan with no coverage manifest: how much it examined is unknown
  withheld      the risk model refused the grade for this coverage
  provisional   the risk model marked the grade provisional
  partial       the manifest says something was withheld, and the grade stands
  complete      the manifest says nothing was withheld

No threshold lives here: provisional and withheld are ``aws_riskscore``'s own decisions.
Regions are stated only as far as the record states them. A manifest lists the regions it
did not examine only when the scan worked that out, so an empty list is reported as "not
recorded", never as "none", unless the record carries a ``region_scope`` that says so.

Pure: no I/O, no SDK, no clock.
"""
from __future__ import annotations

from collections import Counter
from typing import Dict, Iterable, List, Optional

NOT_SCANNED = "not_scanned"
NO_RECORD = "no_record"
WITHHELD = "withheld"
PROVISIONAL = "provisional"
PARTIAL = "partial"
COMPLETE = "complete"

#: Least assured first.
STATES = (NOT_SCANNED, NO_RECORD, WITHHELD, PROVISIONAL, PARTIAL, COMPLETE)

STATE_MEANING = {
    NOT_SCANNED: "No completed scan. The account is in no figure.",
    NO_RECORD: "The scan carries no coverage record, so how much it examined is unknown.",
    WITHHELD: "So much was not evaluated that the risk model withheld the grade.",
    PROVISIONAL: "Enough was not evaluated that the risk model marks the grade provisional.",
    PARTIAL: "Something was not evaluated. The grade stands, with that caveat.",
    COMPLETE: "Every check ran and nothing was withheld.",
}

#: How many distinct reasons a verdict lists; the count of the rest rides beside them.
REASONS_SHOWN = 3


def _plural(n: int, one: str, many: Optional[str] = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _regions(cov: dict) -> dict:
    examined = list(cov.get("scanned_regions") or [])
    unexamined = list(cov.get("unscanned_regions") or [])
    scope = cov.get("region_scope")
    listing_unread = "regions" in (cov.get("not_enumerable") or {})
    # the record establishes the rest of the regions only when it lists some, or says
    # outright which kind of scan this was
    established = bool(unexamined) or scope in ("all", "single")
    if listing_unread:
        statement = ("The region list could not be read, so the scan ran where it started "
                     "and which other regions exist is not known.")
        established = False
    elif unexamined:
        statement = (f"{_plural(len(examined), 'region')} examined, "
                     f"{len(unexamined)} not examined.")
    elif scope == "all":
        statement = f"Every enabled region was examined ({len(examined)})."
    elif scope == "single":
        statement = (f"{_plural(len(examined), 'region')} examined. The scan was of that "
                     f"region only and did not list the others.")
    elif examined:
        statement = (f"{_plural(len(examined), 'region')} examined. The record does not "
                     f"say whether other regions exist.")
    else:
        statement = "The record names no region."
    return {"examined": examined, "unexamined": unexamined, "scope": scope,
            "established": established, "statement": statement}


def _reasons(not_evaluated: Dict[str, str]) -> dict:
    by = Counter(str(v) for v in (not_evaluated or {}).values())
    ranked = sorted(by.items(), key=lambda kv: (-kv[1], kv[0]))
    return {"shown": [{"reason": r, "checks": n} for r, n in ranked[:REASONS_SHOWN]],
            "total": len(ranked), "truncated": len(ranked) > REASONS_SHOWN}


def verdict(payload: Optional[dict]) -> dict:
    """The coverage verdict of one stored scan (``None`` for a scope with none)."""
    if not payload:
        return {"state": NOT_SCANNED, "qualified": False,
                "headline": STATE_MEANING[NOT_SCANNED], "checks": None, "regions": None,
                "grade": None, "caveat": None, "reasons": None, "missing_actions": 0}
    cov = payload.get("coverage")
    pc = payload.get("posture_coverage") or {}
    grade = {"letter": payload.get("posture_grade"),
             "provisional": bool(pc.get("posture_grade_provisional")),
             "withheld": bool(pc.get("posture_grade_withheld"))}
    if not isinstance(cov, dict):
        return {"state": NO_RECORD, "qualified": False,
                "headline": STATE_MEANING[NO_RECORD], "checks": None, "regions": None,
                "grade": grade, "caveat": pc.get("caveat") or None, "reasons": None,
                "missing_actions": 0}
    not_eval = cov.get("not_evaluated") or {}
    n_not = pc.get("checks_not_evaluated")
    n_eval = pc.get("checks_evaluated")
    checks = {
        "evaluated": n_eval,
        # the manifest's own count where the risk model recorded none
        "not_evaluated": n_not if n_not is not None else len(not_eval),
        "coverage_pct": pc.get("coverage_pct"),
        "worst_case_score": pc.get("worst_case_score") if pc else None,
    }
    regions = _regions(cov)
    if grade["withheld"]:
        state = WITHHELD
    elif grade["provisional"]:
        state = PROVISIONAL
    elif cov.get("complete") is True:
        state = COMPLETE
    else:
        state = PARTIAL
    if state == COMPLETE:
        headline = STATE_MEANING[COMPLETE]
    else:
        n = checks["not_evaluated"] or 0
        total = (n_eval or 0) + n
        bits = []
        if n:
            bits.append(f"{n} of {total} checks were not evaluated." if n_eval is not None
                        else f"{_plural(n, 'check')} {'was' if n == 1 else 'were'} not evaluated.")
        if regions["unexamined"]:
            bits.append(f"{_plural(len(regions['unexamined']), 'region')} "
                        f"{'was' if len(regions['unexamined']) == 1 else 'were'} not examined.")
        if cov.get("not_enumerable"):
            bits.append(f"{_plural(len(cov['not_enumerable']), 'resource type')} could not be listed.")
        if state == WITHHELD:
            bits.append("The grade is withheld.")
        elif state == PROVISIONAL:
            bits.append("The grade is provisional.")
        headline = " ".join(bits) or STATE_MEANING[state]
    return {"state": state, "qualified": state == COMPLETE, "headline": headline,
            "checks": checks, "regions": regions, "grade": grade,
            "caveat": pc.get("caveat") or None, "reasons": _reasons(not_eval),
            "missing_actions": len(cov.get("missing_actions") or [])}


def rollup(verdicts: Iterable[dict]) -> dict:
    """How many scopes' figures are qualified, and one sentence saying so."""
    vs = list(verdicts)
    counts = {s: sum(1 for v in vs if v.get("state") == s) for s in STATES}
    scanned = len(vs) - counts[NOT_SCANNED]
    caveated = counts[WITHHELD] + counts[PROVISIONAL] + counts[PARTIAL]
    if not vs:
        headline = "No account is connected."
    elif scanned == 0:
        headline = "No account has a completed scan, so there is no figure to qualify."
    else:
        bits = [f"The figures draw on {_plural(scanned, 'scanned account')}."]
        if counts[COMPLETE] == scanned:
            bits.append("Every one of those scans withheld nothing.")
        else:
            if caveated:
                parts = [p for p in (
                    f"{counts[WITHHELD]} with the grade withheld" if counts[WITHHELD] else "",
                    f"{counts[PROVISIONAL]} with a provisional grade" if counts[PROVISIONAL] else "",
                    f"{counts[PARTIAL]} with checks not evaluated" if counts[PARTIAL] else "") if p]
                bits.append(f"{caveated} of them rest on a scan that did not see everything: "
                            + ", ".join(parts) + ".")
            if counts[NO_RECORD]:
                bits.append(f"{counts[NO_RECORD]} carry no coverage record, so what they "
                            f"examined is unknown.")
        if counts[NOT_SCANNED]:
            bits.append(f"{_plural(counts[NOT_SCANNED], 'account')} "
                        f"{'has' if counts[NOT_SCANNED] == 1 else 'have'} never been scanned "
                        f"and {'is' if counts[NOT_SCANNED] == 1 else 'are'} in no figure.")
        headline = " ".join(bits)
    return {"total": len(vs), "scanned": scanned, "qualified": counts[COMPLETE],
            "caveated": caveated, "counts": counts, "headline": headline}
