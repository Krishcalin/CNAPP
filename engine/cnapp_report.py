#!/usr/bin/env python3
"""cnapp_report.py — report templates and the one call that renders them (P0.6).

    render_report(template, fmt, inputs, *, scope_label, generated_at) -> bytes

is the whole public surface a scheduler needs: pure, deterministic, no clock, no I/O.
The hub gathers ``inputs`` (``PlatformService.report_inputs``) from the same service
methods its JSON routes serve; this module decides what the report SAYS; ``cnapp_docx``
and ``cnapp_pdf`` decide only how it looks. Both formats render the SAME
``cnapp_doc.Document``, built once by ``build_document``, so a DOCX and a PDF of one
report cannot disagree about a number, a withheld grade or a cap.

TEMPLATES

    posture                 score and grade WITH the coverage that qualifies them,
                            what the scan did not evaluate, attack paths, choke points,
                            the highest-severity findings; per account at org scope,
                            plus the application scorecards
    vulnerability-summary   the reachability-ranked CVE inventory and the scan's own
                            vulnerability checks
    compliance-mapping      the five directly tested frameworks, then the
                            crosswalk-derived ones with their NIST 800-53 provenance
    pipeline-security       gate verdicts (IaC, image assurance, CI), SBOM coverage,
                            licence policy, VEX, pipeline-ingested documents and SAST
    aspm                    code findings traced commit -> attestation -> image digest ->
                            running workload, ranked by provenance tier; attestations and
                            the trust root; repositories and their scan coverage; the
                            remediation SLA, MTTR and the code KRAs (P1.8 / P1.10)
    dashboard-summary       the organization dashboard on paper, every cloud: what each
                            data source covers, compliance by framework, the last seven
                            days' trend per cloud, AI security and the running images
                            with known vulnerabilities and their fixes (org scope only)

THE RULES EVERY TEMPLATE KEEPS (the product's, not this module's)

  * A figure the hub could not establish is printed as ``not established: <reason>``
    or ``not available: <reason>``, never as 0, never as a dash, never left out.
    A dash reads as zero, and a missing row reads as nothing to see.
  * The grade is withheld below the coverage floor (``aws_riskscore``), and the
    report says why in place of the letter.
  * An input that does not exist yet (IaC gate records, stored CI gate decisions) is
    stated as not available, with the reason, rather than invented.
  * A capped table says it is capped: the rows shown, the total, and the ordering.
    Totals are always computed over every row, never over the rows shown.

INPUTS (a plain, JSON-able dict; every key optional unless the template needs it)

    scope            "account" | "org"
    unavailable      {input key: reason} for every input the hub could not supply;
                     a key named here is rendered as "not available: <reason>"
    truncated_reads  {input key: [account, ...]} where the hub's read stopped at
                     ``read_limit`` rows; the section then states its figures are
                     lower bounds
    read_limit       the row limit those reads ran under
    scanned          the accounts with a completed scan; at org scope an empty list
                     replaces the whole body with a "nothing to state" notice
    accounts_without_scan
                     active accounts the report does NOT describe; named in it
    posture:         summary (account) | overview + accounts[{account, summary}] +
                     org_grade (org); catalog; scorecards (org)
    vulnerability:   vulns, catalog
    compliance:      compliance {native, derived, crosswalk_version}, frameworks
    pipeline:        image_assurance, ingest_docs, sast, sbom_estate, sbom_subjects,
                     license_findings, vex
    aspm:            aspm (``PlatformService._aspm_view``: tiers, findings + findings_total,
                     repos, sla, kra, runtime, attestations, trust)

Pure: stdlib only (plus the engine's own riskscore floor), no I/O, no clock.
"""
from __future__ import annotations

import datetime
import re
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from engine import aws_riskscore, cnapp_doc, cnapp_docx, cnapp_pdf
from engine.cnapp_doc import Bullets, Heading, Paragraph

TEMPLATES: Dict[str, str] = {
    "posture": "Posture report",
    "vulnerability-summary": "Vulnerability summary",
    "compliance-mapping": "Compliance mapping",
    "pipeline-security": "Pipeline security",
    "aspm": "Application security (ASPM)",
    "dashboard-summary": "Dashboard summary",
}
FORMATS: Dict[str, str] = {"docx": cnapp_docx.MEDIA_TYPE, "pdf": cnapp_pdf.MEDIA_TYPE}
#: Templates that describe the organization as a whole and have no account form.
ORG_ONLY = frozenset({"dashboard-summary"})

#: The grade floor, as the engine states it. A report never invents its own.
COVERAGE_FLOOR_PCT = int(round(aws_riskscore.POSTURE_COVERAGE_FLOOR * 100))

#: Row caps per table. Every cap is DECLARED in the document when it bites.
ROWS_FINDINGS = 50
ROWS_NOT_EVALUATED = 100
ROWS_VULNS = 200
ROWS_CHECKS = 100
ROWS_DERIVED_FAILED = 400
ROWS_DEFAULT = 200

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

#: The scan's own vulnerability checks (the CVE planes and the end-of-life signals).
VULN_CHECK_PREFIXES = ("VULN-", "CWPP-", "WINVULN-", "WINEOL-", "EOL-", "FARGATE-",
                       "GCP-VULN-")
VULN_SECTIONS = ("VULN", "SIDESCAN", "WINVULN")


class ReportError(ValueError):
    """An unknown template or format: the caller's mistake, never a partial report."""


# ── small formatting helpers ─────────────────────────────────────────────────

def not_available(reason: str) -> str:
    return "not available: " + reason.rstrip(".")


def not_established(reason: str) -> str:
    return "not established: " + reason.rstrip(".")


def _plural(n: int, one: str, many: str = "") -> str:
    return "%d %s" % (n, one if n == 1 else (many or one + "s"))


def _pct(x) -> str:
    return "%.1f%%" % float(x)


def _num(x) -> str:
    if isinstance(x, bool):
        return "yes" if x else "no"
    if isinstance(x, float):
        return ("%.1f" % x)
    return str(x)


def _when(epoch) -> str:
    """An epoch as UTC text. A missing epoch is said to be missing, not 1970."""
    try:
        e = int(epoch)
    except (TypeError, ValueError):
        return "not recorded"
    if e <= 0:
        return "not recorded"
    return datetime.datetime.fromtimestamp(e, datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")


def _label(node_id) -> str:
    """A graph node id shortened the way the engine labels it."""
    s = str(node_id or "")
    return s.split("/")[-1].split(":::")[-1] or s


def _yesno(v) -> str:
    if v is None:
        return "not stated"
    return "yes" if v else "no"


def _sev_key(e: Mapping) -> Tuple:
    return (_SEV_RANK.get(str(e.get("severity") or "").upper(), 9),
            str(e.get("check_id") or ""), str(e.get("account") or ""))


def _capped(rows: Sequence, limit: int, noun: str, order: str) -> Tuple[List, List]:
    """(rows to render, blocks that declare the cap). Nothing is declared when the
    whole list fits, because then nothing was dropped."""
    rows = list(rows)
    if len(rows) <= limit:
        return rows, []
    return rows[:limit], [Paragraph(
        "Showing the first %d of %d %s, %s. Every total in this report counts all %d."
        % (limit, len(rows), noun, order, len(rows)), tone="note")]


def _cell(c) -> str:
    """A table cell. A value the source did not state is written as such: a blank cell
    reads as "nothing here", which is a claim the source never made."""
    s = "" if c is None else str(c)
    return s if s.strip() else "not stated"


def _table(columns, rows, widths=None) -> cnapp_doc.Table:
    return cnapp_doc.table(columns, [[_cell(c) for c in r] for r in rows], widths)


def _joined(*parts) -> str:
    return " ".join(str(p) for p in parts if p is not None and str(p).strip())


def _priority(band, score) -> str:
    return _joined(band or "not ranked", score)


def _unavailable(inputs: Mapping, key: str) -> Optional[str]:
    return (inputs.get("unavailable") or {}).get(key)


def _truncated(inputs: Mapping, key: str) -> List[str]:
    """The accounts whose read of ``key`` stopped at the hub's row limit."""
    return sorted(str(a) for a in ((inputs.get("truncated_reads") or {}).get(key) or ()))


def _read_note(inputs: Mapping, key: str, noun: str) -> List:
    hit = _truncated(inputs, key)
    if not hit:
        return []
    return [Paragraph("The hub's read of %s stopped at its %d-row limit for %s, so every "
                      "figure in this section is a lower bound: there are at least this many."
                      % (noun, int(inputs.get("read_limit") or 0), ", ".join(hit)),
                      tone="note")]


# ── posture: the three honest states ─────────────────────────────────────────

def posture_view(summary: Optional[Mapping]) -> dict:
    """What a posture figure may say: ``graded``, ``withheld`` or ``unscored``.

    The same three states, and the same reasons, as the console's posture panel
    (frontend/src/lib/posture.ts), so a report never says less than the screen."""
    s = summary or {}
    score = s.get("posture_score")
    if score is None:
        return {"state": "unscored", "score": None, "grade": None,
                "reason": "this scan carries no posture score, so there is nothing to grade",
                "note": None}
    pc = s.get("posture_coverage") or None
    grade = s.get("posture_grade")
    # The qualification outranks a letter that travels beside it: a payload that carries
    # both a grade and "withheld" (an older or hand-assembled one) is withheld.
    if not grade or (pc and pc.get("posture_grade_withheld")):
        if pc:
            n = int(pc.get("checks_not_evaluated") or 0)
            reason = ("%s of checks were evaluated (%s not evaluated), below the %d%% "
                      "floor for a letter grade. The score counts only what was observed"
                      % (_pct(pc.get("coverage_pct") or 0), _plural(n, "check"),
                         COVERAGE_FLOOR_PCT))
        else:
            n = len(((s.get("coverage") or {}).get("not_evaluated")) or {})
            reason = ("%s could not be evaluated. The score counts only what was observed"
                      % _plural(n, "check") if n else
                      "the hub withheld the grade and did not record its reason. "
                      "The score counts only what was observed")
        return {"state": "withheld", "score": float(score), "grade": None,
                "reason": reason, "note": None}
    note = None
    if pc and pc.get("posture_grade_provisional"):
        note = ("Provisional: %s not evaluated (%s coverage)."
                % (_plural(int(pc.get("checks_not_evaluated") or 0), "check"),
                   _pct(pc.get("coverage_pct") or 0)))
    elif not pc:
        note = ("This scan did not record its check coverage, so this grade is not "
                "qualified by it.")
    return {"state": "graded", "score": float(score), "grade": str(grade),
            "reason": None, "note": note}


def _score_cell(v: dict) -> str:
    if v["state"] == "unscored":
        return not_established(v["reason"])
    return "%.1f / 100" % v["score"]


def _grade_cell(v: dict) -> str:
    if v["state"] == "graded":
        return v["grade"] + (" (provisional)" if v["note"] and v["note"].startswith(
            "Provisional") else "")
    if v["state"] == "withheld":
        return "withheld: " + v["reason"].rstrip(".")
    return not_established(v["reason"])


def _coverage_cell(summary: Mapping) -> str:
    pc = (summary or {}).get("posture_coverage")
    if not pc:
        return not_available("this scan did not record its check coverage")
    ev, ne = int(pc.get("checks_evaluated") or 0), int(pc.get("checks_not_evaluated") or 0)
    return "%s (%d evaluated, %d not evaluated)" % (_pct(pc.get("coverage_pct") or 0), ev, ne)


def _account_posture(summary: Mapping) -> List:
    v = posture_view(summary)
    pc = (summary or {}).get("posture_coverage") or {}
    rows = [("Posture score", _score_cell(v)), ("Grade", _grade_cell(v)),
            ("Check coverage", _coverage_cell(summary))]
    if v["state"] != "unscored" and pc and float(pc.get("unassessed_penalty") or 0) > 0:
        bound = " at worst" if pc.get("unassessed_penalty_is_lower_bound") else ""
        rows.append(("Score interval",
                     "between %.1f%s and %.1f: the score is a ceiling, because the checks "
                     "that were not evaluated could only lower it"
                     % (float(pc.get("worst_case_score") or 0), bound, v["score"])))
    out: List = [_table(("Measure", "Value"), rows, (1, 3))]
    if v["state"] == "withheld":
        out.append(Paragraph("Grade withheld. " + v["reason"] + ".", tone="withheld"))
    elif v["state"] == "unscored":
        out.append(Paragraph("No posture score: " + v["reason"] + ".", tone="withheld"))
    elif v["note"]:
        out.append(Paragraph(v["note"], tone="note"))
    if pc.get("caveat"):
        out.append(Paragraph("What the scan could not see: " + str(pc["caveat"]), tone="note"))
    return out


def _org_posture(inputs: Mapping) -> List:
    ov = inputs.get("overview") or {}
    accounts = list(inputs.get("accounts") or [])
    views = [(a.get("account"), posture_view(a.get("summary"))) for a in accounts]
    scanned = int(ov.get("accounts_scanned") or 0)
    score = ov.get("org_posture_score")
    scored = [v for _a, v in views if v["state"] != "unscored"]
    unscanned = sorted(str(a) for a in (inputs.get("accounts_without_scan") or ()))
    rows = [("Accounts with a completed scan", str(scanned)),
            ("Active accounts with no completed scan",
             ("%d: %s" % (len(unscanned), ", ".join(unscanned))) if unscanned else "0")]
    out: List = []
    if score is None or not scanned or not scored:
        reason = (ov.get("org_posture_reason") or
                  ("no account has a completed scan" if not scanned else
                   "none of the scanned accounts carries a posture score"))
        rows += [("Organisation score", not_established(reason)),
                 ("Organisation grade", not_established(reason))]
        out.append(_table(("Measure", "Value"), rows, (1, 3)))
        out.append(Paragraph("No organisation posture: " + reason + ".", tone="withheld"))
        return out
    rows.append(("Organisation score", "%.1f / 100 (mean of %s that carry a score)"
                 % (float(score), _plural(len(scored), "account"))))
    unqualified = [a for a, v in views if v["state"] != "graded"]
    if unqualified or unscanned:
        bits = []
        if unqualified:
            bits.append("%d of %s %s no qualified grade (withheld or unscored)"
                        % (len(unqualified), _plural(len(views), "scanned account"),
                           "has" if len(unqualified) == 1 else "have"))
        if unscanned:
            bits.append("%s %s never completed a scan"
                        % (_plural(len(unscanned), "active account"),
                           "has" if len(unscanned) == 1 else "have"))
        reason = ("%s, so a letter for the organisation would claim more than its scans "
                  "established" % " and ".join(bits))
        rows.append(("Organisation grade", "withheld: " + reason))
        out.append(_table(("Measure", "Value"), rows, (1, 3)))
        out.append(Paragraph("Organisation grade withheld: " + reason + ".", tone="withheld"))
    else:
        rows.append(("Organisation grade", str(inputs.get("org_grade") or
                                               not_established("no grade was computed"))))
        out.append(_table(("Measure", "Value"), rows, (1, 3)))
    return out


def _results_section(summaries: Sequence[Mapping], catalog: Sequence[Mapping]) -> List:
    counts = {"PASS": 0, "FAIL": 0, "WARN": 0, "INFO": 0}
    seen = False
    for s in summaries:
        if s and s.get("summary") is not None:
            seen = True
            for k in counts:
                counts[k] += int((s.get("summary") or {}).get(k) or 0)
    out: List = [Heading("Results", 1)]
    if not seen:
        # No scan, no counts: a severity table of zeros here would read as a clean estate.
        out.append(Paragraph(not_available("no scan summary was recorded for this scope"),
                             tone="withheld"))
        return out
    out.append(_table(("Status", "Results"), [(k, str(v)) for k, v in counts.items()], (1, 1)))
    sev = {s: 0 for s in SEVERITIES}
    for e in catalog:
        k = str(e.get("severity") or "").upper()
        if k in sev and str(e.get("status") or "FAIL") in ("FAIL", "WARN"):
            sev[k] += 1
    out.append(Paragraph("Distinct failing or warning checks by severity (each check is "
                         "counted once, however many resources it affects):"))
    out.append(_table(("Severity", "Checks"), [(k, str(v)) for k, v in sev.items()], (1, 1)))
    return out


def _coverage_section(accounts: Sequence[Tuple[str, Mapping]], org: bool) -> List:
    out: List = [Heading("What the scan did not evaluate", 1),
                 Paragraph("A check that could not run is not a check that passed. These are "
                           "the reads the scan was refused or skipped, as the scan recorded "
                           "them.", tone="note")]
    if org:
        rows = []
        for acct, s in accounts:
            cov = (s or {}).get("coverage")
            if not cov:
                rows.append((acct, not_available("no coverage manifest recorded"),
                             "not available", "not available"))
                continue
            rows.append((acct, str(len(cov.get("not_evaluated") or {})),
                         str(len(cov.get("unscanned_regions") or [])),
                         str(len(cov.get("missing_actions") or []))))
        if not rows:
            out.append(Paragraph(not_available("no account has a completed scan"),
                                 tone="withheld"))
            return out
        out.append(_table(("Account", "Checks not evaluated", "Regions not scanned",
                           "Permissions missing"), rows, (2, 2, 1.4, 1.4)))
        return out
    _acct, s = accounts[0] if accounts else ("", {})
    cov = (s or {}).get("coverage")
    if not cov:
        out.append(Paragraph(not_available(
            "this scan did not record a coverage manifest. An absent manifest is not a "
            "clean one: it means this report cannot say what was missed"), tone="withheld"))
        return out
    ne = cov.get("not_evaluated") or {}
    out.append(_table(("Measure", "Value"), [
        ("Regions scanned", ", ".join(cov.get("scanned_regions") or []) or "none recorded"),
        ("Regions not scanned", ", ".join(cov.get("unscanned_regions") or []) or "none"),
        ("Checks not evaluated", str(len(ne))),
        ("Permissions the scan was missing",
         ", ".join(cov.get("missing_actions") or []) or "none recorded"),
    ], (1, 3)))
    if ne:
        rows, note = _capped(sorted(ne.items()), ROWS_NOT_EVALUATED,
                             "checks not evaluated", "ordered by check id")
        out.append(_table(("Check", "Why it was not evaluated"), rows, (1, 4)))
        out.extend(note)
    return out


def _path_text(p: Mapping) -> str:
    nodes = p.get("nodes") or [p.get("entry"), p.get("terminal")]
    return " -> ".join(_label(n) for n in nodes if n)


def _paths_section(paths: Sequence[Mapping], total: Optional[int], org: bool) -> List:
    out: List = [Heading("Attack paths", 1)]
    paths = list(paths or [])
    total = len(paths) if total is None else int(total)
    if not paths:
        out.append(Paragraph("No ranked attack path was found in the latest scan%s." %
                             ("s" if org else "")))
        return out
    cols = (("Account",) if org else ()) + ("Severity", "Score", "Path", "Ends at")
    rows = [((str(p.get("account") or ""),) if org else ()) +
            (str(p.get("severity") or ""), str(p.get("score") if p.get("score") is not None
                                               else not_established("unscored")),
             _path_text(p), str(p.get("terminal_kind") or "")) for p in paths]
    out.append(_table(cols, rows, ((1.6,) if org else ()) + (1, 0.7, 5, 0.9)))
    if total > len(paths):
        out.append(Paragraph("Showing the %d highest-ranked of %d attack paths; the hub "
                             "serves the top %d. The full list is on the Attack Paths screen."
                             % (len(paths), total, len(paths)), tone="note"))
    return out


def _chokes_section(chokes: Sequence[Mapping], total: Optional[int], org: bool) -> List:
    out: List = [Heading("Choke points", 1)]
    chokes = list(chokes or [])
    total = len(chokes) if total is None else int(total)
    if not chokes:
        out.append(Paragraph("No choke point: no ranked path, or no node every path shares."))
        return out
    cols = (("Account",) if org else ()) + ("Node", "Kind", "Paths severed", "Fix")
    rows = [((str(c.get("account") or ""),) if org else ()) +
            (str(c.get("label") or _label(c.get("node_id"))), str(c.get("node_kind") or ""),
             ("%s of %s" % (c["paths_severed"], c["total_paths"])
              if c.get("paths_severed") is not None and c.get("total_paths") is not None
              else "not stated"),
             str(c.get("remediation_hint") or "")) for c in chokes]
    out.append(_table(cols, rows, ((1.6,) if org else ()) + (2, 1.3, 1, 3)))
    if total > len(chokes):
        out.append(Paragraph("Showing the %d highest-weighted of %d choke points."
                             % (len(chokes), total), tone="note"))
    return out


def _found(e: Mapping) -> str:
    """What the scan found, for a findings row: the first affected resource and its own
    message, and how many more resources there are. The remediation is the same text
    for every estate; this is what tells a reader what is wrong in theirs. An entry
    with no evidence (a scan stored before the catalog carried it, or a control, policy
    or coverage entry) says so in place of the text."""
    rows = [x for x in (e.get("evidence") or []) if isinstance(x, Mapping) and x.get("message")]
    if not rows:
        return not_established("not recorded for this entry")
    first = rows[0]
    text = _joined((_label(first.get("resource")) + ":") if first.get("resource") else None,
                   first.get("message"))
    # `distinct` counts NAMED resources. The row shown may be an account-level one (no
    # resource), which is not one of them: subtracting it anyway said "and 2 more" when
    # three resources remained (adversarial review 2026-11-22).
    shown = 1 if first.get("resource") else 0
    n = e.get("distinct")
    more = ((int(n) - shown) if isinstance(n, int) and not isinstance(n, bool)
            else sum(1 for x in rows if x.get("resource")) - shown)
    return text + ((" (and %s)" % _plural(more, "more resource")) if more > 0 else "")


def _findings_section(catalog: Sequence[Mapping], org: bool) -> List:
    out: List = [Heading("Highest-severity findings", 1)]
    hits = sorted((e for e in catalog
                   if str(e.get("severity") or "").upper() in ("CRITICAL", "HIGH")
                   and str(e.get("status") or "FAIL") in ("FAIL", "WARN")), key=_sev_key)
    if not hits:
        out.append(Paragraph("No CRITICAL or HIGH check failed or warned in the latest scan%s."
                             % ("s" if org else "")))
        return out
    rows, note = _capped(hits, ROWS_FINDINGS, "CRITICAL and HIGH findings",
                         "ordered by severity, then check id")
    cols = (("Account",) if org else ()) + ("Check", "Severity", "Section", "Resources",
                                            "What was found", "Remediation")
    body = []
    for e in rows:
        n = e.get("distinct", e.get("count"))
        body.append(((str(e.get("account") or ""),) if org else ()) + (
            str(e.get("check_id") or ""), str(e.get("severity") or ""),
            str(e.get("section") or ""), str(n) if n is not None else not_established("not counted"),
            _found(e), str(e.get("remediation_cmd") or "")))
    out.append(_table(cols, body, ((1.4,) if org else ()) + (1.1, 1, 1.1, 0.8, 2.4, 2.4)))
    out.extend(note)
    return out


def _scorecards_section(inputs: Mapping) -> List:
    out: List = [Heading("Application scorecards", 1)]
    why = _unavailable(inputs, "scorecards")
    pack = inputs.get("scorecards")
    if why or not pack:
        out.append(Paragraph(not_available(why or "the hub returned no scorecard pack"),
                             tone="withheld"))
        return out
    cov = pack.get("coverage") or {}
    if cov.get("headline"):
        out.append(Paragraph(str(cov["headline"]), tone="note"))
    cards = list(pack.get("scorecards") or [])
    if not cards:
        out.append(Paragraph("No application is registered in this workspace, so there is "
                             "nothing to score."))
        return out
    rows = []
    for c in cards:
        posture = c.get("posture")
        withheld = c.get("grade_withheld")
        rows.append((str(c.get("name") or c.get("app_id") or ""), str(c.get("owner") or ""),
                     ("%.1f" % float(posture)) if posture is not None
                     else not_established(withheld or "no composite score"),
                     str(c.get("grade")) if c.get("grade") else
                     ("withheld: " + str(withheld or "no grade was computed")),
                     c.get("open_critical"), c.get("open_high")))   # None -> "not stated"
    out.append(_table(("Application", "Owner", "Posture", "Grade", "Open critical",
                       "Open high"), rows, (1.6, 1.2, 1.6, 2, 0.8, 0.8)))
    return out


def _posture(inputs: Mapping) -> List:
    org = inputs.get("scope") == "org"
    catalog = list(inputs.get("catalog") or [])
    blocks: List = [Heading("Posture score", 1)]
    if org:
        blocks += _org_posture(inputs)
        accts = list(inputs.get("accounts") or [])
        blocks.append(Heading("Accounts", 2))
        if accts:
            # The overview counts critical paths over each scan's FULL path list; a
            # summary carries only the top ten, so counting there would undercount.
            full = {str(x.get("account")): x.get("critical_paths")
                    for x in ((inputs.get("overview") or {}).get("accounts") or [])}
            rows = []
            for a in accts:
                s = a.get("summary") or {}
                v = posture_view(s)
                crit = full.get(str(a.get("account")))
                if crit is None:
                    shown = sum(1 for p in (s.get("attack_paths") or [])
                                if p.get("severity") == "CRITICAL")
                    crit = ("at least %d (the summary carries the top %d of %s paths)"
                            % (shown, len(s.get("attack_paths") or []),
                               s.get("attack_paths_total"))
                            if s.get("attack_paths_truncated") else shown)
                rows.append((str(a.get("account") or ""), _score_cell(v), _grade_cell(v),
                             _coverage_cell(s), crit))
            blocks.append(_table(("Account", "Score", "Grade", "Coverage", "Critical paths"),
                                 rows, (1.4, 1.4, 2.6, 2, 0.8)))
        else:
            blocks.append(Paragraph(not_available("no account in this workspace has a "
                                                  "completed scan"), tone="withheld"))
        summaries = [a.get("summary") or {} for a in accts]
        ov = inputs.get("overview") or {}
        blocks += _results_section(summaries, catalog)
        blocks += _coverage_section([(a.get("account"), a.get("summary")) for a in accts], True)
        blocks += _paths_section(ov.get("top_attack_paths") or [],
                                 ov.get("top_attack_paths_total"), True)
        blocks += _chokes_section(ov.get("top_choke_points") or [],
                                  ov.get("top_choke_points_total"), True)
        blocks += _findings_section(catalog, True)
        blocks += _scorecards_section(inputs)
        return blocks
    s = inputs.get("summary") or {}
    blocks += _account_posture(s)
    blocks += _results_section([s], catalog)
    blocks += _coverage_section([(s.get("account"), s)], False)
    blocks += _paths_section(s.get("attack_paths") or [], s.get("attack_paths_total"), False)
    blocks += _chokes_section(s.get("choke_points") or [], s.get("choke_points_total"), False)
    blocks += _findings_section(catalog, False)
    blocks.append(Heading("Application scorecards", 1))
    blocks.append(Paragraph("Application scorecards span accounts, so they are in the "
                            "organisation posture report.", tone="note"))
    return blocks


# ── vulnerability summary ────────────────────────────────────────────────────

def _is_vuln_check(e: Mapping) -> bool:
    cid = str(e.get("check_id") or "")
    return cid.startswith(VULN_CHECK_PREFIXES) or str(e.get("section") or "") in VULN_SECTIONS


def _vulnerability(inputs: Mapping) -> List:
    org = inputs.get("scope") == "org"
    blocks: List = [Heading("CVE inventory", 1),
                    Paragraph("Each row is one CVE on one resource, from the hub's own matching "
                              "(side-scan, registry, pipeline SBOMs) and the scan's native "
                              "sources, ranked by whether an attacker can reach it on an "
                              "attack path rather than by CVSS alone.", tone="note")]
    why = _unavailable(inputs, "vulns")
    vulns = list(inputs.get("vulns") or [])
    if why:
        blocks.append(Paragraph(not_available(why), tone="withheld"))
    else:
        n = len(vulns)
        total = ("at least %d" % n) if _truncated(inputs, "vulns") else str(n)
        epss_stated = sum(1 for v in vulns if v.get("epss") is not None)
        blocks.append(_table(("Measure", "Value"), [
            ("CVE findings (resource x CVE)", total),
            ("Distinct CVEs", str(len({v.get("cve") for v in vulns}))),
            ("Known exploited (CISA KEV)", str(sum(1 for v in vulns if v.get("kev")))),
            ("On a ranked attack path", str(sum(1 for v in vulns if v.get("on_attack_path")))),
            ("Reachable from the internet",
             str(sum(1 for v in vulns if v.get("reachable_from_internet")))),
            ("Suppressed by a VEX statement", str(sum(1 for v in vulns if v.get("suppressed")))),
            ("With an EPSS score", "%d of %d (a missing score is not counted as zero)"
             % (epss_stated, n)),
        ], (1.4, 3)))
        blocks.extend(_read_note(inputs, "vulns", "CVE findings"))
        if not vulns:
            blocks.append(Paragraph(
                "No CVE has been matched or ingested for this scope. That means no SBOM, "
                "side-scan or native vulnerability source has reported one, not that the "
                "workloads are free of vulnerabilities.", tone="note"))
        else:
            bands = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            brow = []
            for b in bands:
                rows_b = [v for v in vulns if str(v.get("priority_band") or "").upper() == b]
                brow.append((b, str(len(rows_b)), str(sum(1 for v in rows_b if v.get("kev")))))
            unbanded = [v for v in vulns
                        if str(v.get("priority_band") or "").upper() not in bands]
            if unbanded:
                brow.append(("not ranked", str(len(unbanded)),
                             str(sum(1 for v in unbanded if v.get("kev")))))
            blocks.append(Heading("By priority band", 2))
            blocks.append(_table(("Priority band", "Findings", "Of which KEV"), brow, (1, 1, 1)))
            ranked = sorted(vulns, key=lambda v: (-(v.get("priority_score") or 0),
                                                  str(v.get("cve") or ""),
                                                  str(v.get("node_id") or ""),
                                                  str(v.get("account") or "")))
            rows, note = _capped(ranked, ROWS_VULNS, "CVE findings",
                                 "ranked by priority score")
            blocks.append(Heading("Highest-priority vulnerabilities", 2))
            cols = (("Account",) if org else ()) + (
                "CVE", "Priority", "Severity", "KEV", "EPSS", "On path", "Package",
                "Fixed in", "Resource")
            body = []
            for v in rows:
                epss = v.get("epss")
                body.append(((str(v.get("account") or ""),) if org else ()) + (
                    str(v.get("cve") or ""),
                    _priority(v.get("priority_band"), v.get("priority_score")),
                    str(v.get("severity") or "not stated"),
                    _yesno(v.get("kev")),
                    ("%.3f" % float(epss)) if epss is not None else "not stated",
                    _yesno(v.get("on_attack_path")),
                    _joined(v.get("package"), v.get("installed_version")),
                    str(v.get("fixed_version") or "no fix stated"),
                    _label(v.get("node_id"))))
            blocks.append(_table(cols, body, ((1.3,) if org else ()) + (
                1.7, 1.1, 1, 0.5, 0.6, 0.6, 1.7, 0.9, 1.7)))
            blocks.extend(note)

    blocks.append(Heading("Vulnerability checks from the scan", 1))
    checks = sorted((e for e in (inputs.get("catalog") or []) if _is_vuln_check(e)
                     and str(e.get("status") or "FAIL") in ("FAIL", "WARN")), key=_sev_key)
    if not checks:
        blocks.append(Paragraph(
            "No vulnerability check failed or warned in the latest scan. A vulnerability "
            "engine that was disabled or denied is recorded in the scan's coverage manifest "
            "(see the posture report), not here."))
    else:
        rows, note = _capped(checks, ROWS_CHECKS, "vulnerability checks",
                             "ordered by severity, then check id")
        cols = (("Account",) if org else ()) + ("Check", "Severity", "Section", "Resources",
                                                "Examples")
        body = []
        for e in rows:
            aff = list(e.get("affected") or [])
            n = e.get("distinct", e.get("count"))
            shown = aff[:3]
            more = max(len(aff), int(n or 0)) - len(shown)
            ex = ", ".join(_label(a) for a in shown) + ((" and %d more" % more) if more > 0 else "")
            body.append(((str(e.get("account") or ""),) if org else ()) + (
                str(e.get("check_id") or ""), str(e.get("severity") or ""),
                str(e.get("section") or ""),
                str(n) if n is not None else not_established("not counted"), ex))
        blocks.append(_table(cols, body, ((1.3,) if org else ()) + (1.1, 1, 1, 1, 3.5)))
        blocks.extend(note)
    return blocks


# ── compliance mapping ───────────────────────────────────────────────────────

def _pass_rate(card: Mapping) -> str:
    passed = int(card.get("controls_passed") or 0)
    failed = int(card.get("controls_failed") or 0)
    if passed + failed == 0:
        return not_established("no control was assessed")
    return _pct(card.get("pass_rate") if card.get("pass_rate") is not None
                else 100.0 * passed / (passed + failed))


def _card_row(name: str, c: Mapping) -> Tuple[str, ...]:
    return (name, str(int(c.get("controls_total") or 0)), str(int(c.get("controls_passed") or 0)),
            str(int(c.get("controls_failed") or 0)),
            str(int(c.get("controls_not_evaluated") or 0)), _pass_rate(c))


DISCLAIMER = ("Crosswalk-derived results are informational — confirm with your assessor. "
              "MonitorCloud tests the five frameworks above directly. Every other framework is "
              "derived: each derived control is satisfied via NIST 800-53 <control> "
              "(crosswalk), inferred from the NIST SP 800-53 Rev 5 control each check carries "
              "through published crosswalks, and it fails when any contributing NIST control "
              "failed. The confidence of each mapping is stated beside it.")


def _compliance(inputs: Mapping) -> List:
    org = inputs.get("scope") == "org"
    why = _unavailable(inputs, "compliance")
    comp = inputs.get("compliance") or {}
    names = {}
    for f in inputs.get("frameworks") or []:
        if f.get("id"):
            names[f["id"]] = ("%s %s" % (f.get("name") or f["id"], f.get("version") or "")).strip()
    blocks: List = []
    if org:
        blocks.append(Paragraph("Organisation figures are portfolio totals: each account's "
                                "controls are summed, not de-duplicated across accounts.",
                                tone="note"))
    if why:
        blocks.append(Paragraph(not_available(why), tone="withheld"))
        return blocks
    native = comp.get("native") or {}
    blocks.append(Heading("Directly tested frameworks", 1))
    blocks.append(Paragraph("A control FAILS when any failing or warning check references it. "
                            "It is NOT EVALUATED when no check referencing it ran to a verdict "
                            "(a refused read, or a check that did not run). Not evaluated is "
                            "not a pass, so the pass rate is passed divided by assessed."))
    if not native:
        blocks.append(Paragraph(not_available("the latest scan carries no compliance "
                                              "scorecard"), tone="withheld"))
    else:
        rows = [_card_row(names.get(k, k), native[k]) for k in sorted(native)]
        blocks.append(_table(("Framework", "Controls", "Passed", "Failed", "Not evaluated",
                              "Pass rate"), rows, (2.2, 1, 1, 1, 1.1, 1.8)))
        frows = []
        for k in sorted(native):
            c = native[k]
            frows.append((names.get(k, k), ", ".join(c.get("failed_controls") or []) or "none",
                          ", ".join(c.get("not_evaluated_controls") or []) or "none"))
        blocks.append(Heading("Failed and unevaluated controls", 2))
        blocks.append(_table(("Framework", "Failed controls", "Not evaluated controls"),
                             frows, (1.4, 3, 3)))

    derived = comp.get("derived") or {}
    blocks.append(Heading("Crosswalk-derived frameworks", 1))
    blocks.append(Paragraph(DISCLAIMER, tone="disclaimer"))
    if not derived:
        blocks.append(Paragraph(not_available(
            "no framework was derived: the crosswalk reference data did not load on this "
            "hub, or no derived framework was requested. The directly tested frameworks "
            "above are unaffected"), tone="withheld"))
    else:
        rows = []
        for k in sorted(derived, key=lambda x: (names.get(x, x).lower(), x)):
            c = derived[k]
            mix = c.get("confidence_mix") or {}
            rows.append(_card_row(names.get(k, k), c) + (
                "high %d / medium %d / low %d" % (int(mix.get("high") or 0),
                                                  int(mix.get("medium") or 0),
                                                  int(mix.get("low") or 0)),))
        blocks.append(_table(("Framework", "Controls", "Passed", "Failed", "Not evaluated",
                              "Pass rate", "Mapping confidence"), rows,
                             (2, 1, 1, 1, 1.1, 1.5, 1.7)))
        failed: List[Tuple[str, str, str, str]] = []
        for k in sorted(derived, key=lambda x: (names.get(x, x).lower(), x)):
            prov = derived[k].get("control_provenance") or {}
            for ctrl in derived[k].get("failed_controls") or []:
                p = prov.get(ctrl) or {}
                via = list(p.get("via_nist") or [])
                failed_via = p.get("failed_via")
                if failed_via:
                    how = "failed via NIST 800-53 %s (crosswalk)" % ", ".join(failed_via)
                elif via:
                    # a result stored before failed_via existed: the mapping is known,
                    # which of its controls failed is not
                    how = ("mapped from NIST 800-53 %s (crosswalk); which of them failed "
                           "was not recorded with this result" % ", ".join(via))
                else:
                    how = not_available("the mapping's provenance was not "
                                        "carried with this result")
                failed.append((names.get(k, k), str(ctrl), how,
                               str(p.get("confidence") or "not stated")))
        blocks.append(Heading("Failed derived controls and their provenance", 2))
        if failed:
            rows, note = _capped(failed, ROWS_DERIVED_FAILED, "failed derived controls",
                                 "ordered by framework, then control")
            blocks.append(_table(("Framework", "Control", "Provenance", "Confidence"), rows,
                                 (2, 1.4, 3, 1.2)))
            blocks.extend(note)
        else:
            blocks.append(Paragraph("No derived control failed."))
    version = comp.get("crosswalk_version")
    blocks.append(Paragraph("Crosswalk version: %s." % (version if version else not_available(
        "the hub did not report the crosswalk digest")), tone="note"))
    return blocks


# ── pipeline security ────────────────────────────────────────────────────────

IAC_GATE_REASON = ("the IaC gate (aws_offline_scanner --policy) runs inside the customer's "
                   "pipeline and writes its gate record there (--gate-record); the hub does "
                   "not receive gate records")
CI_GATE_REASON = ("each image-gate decision (POST /accounts/{id}/ingest/gate) is returned to "
                  "the pipeline that asked for it and is not stored by the hub, so past "
                  "decisions cannot be listed")


def _image_gate(inputs: Mapping, org: bool) -> List:
    out: List = [Heading("Image-assurance gate", 2)]
    why = _unavailable(inputs, "image_assurance")
    ia = inputs.get("image_assurance")
    if why or ia is None:
        out.append(Paragraph(not_available(why or "the hub returned no image-assurance view"),
                             tone="withheld"))
        return out
    pol = ia.get("policy") or {}
    if pol:
        out.append(Paragraph("Gate policy: " + "; ".join(
            "%s = %s" % (k, _num(pol[k]) if not isinstance(pol[k], dict) else
                         ", ".join("%s: %s" % (e, m) for e, m in sorted(pol[k].items())))
            for k in sorted(pol)) + ".", tone="note"))
    images = list(ia.get("images") or [])
    if not images:
        out.append(Paragraph("No registry image was found in the latest scan%s."
                             % ("s" if org else "")))
        return out
    passed = failed = unknown = 0
    rows = []
    for im in sorted(images, key=lambda i: (bool(i.get("passed")), str(i.get("account") or ""),
                                            str(i.get("image") or ""))):
        scanned = bool(im.get("scan_sources"))
        if im.get("evaluated") is False:
            # the hub says the gate was never given this image (no ingested document)
            unknown += 1
            verdict = not_established(str(im.get("reason") or "the gate did not evaluate "
                                          "this image").rstrip("."))
        elif not scanned and im.get("evaluated") is not True:
            unknown += 1
            verdict = not_established("no scanner has reported CVE data for this image")
        elif im.get("passed"):
            passed += 1
            verdict = "pass"
        else:
            failed += 1
            verdict = ("fail: " + "; ".join(str(x) for x in im["violations"])
                       if im.get("violations")
                       else "fail: the gate recorded no violation detail")
        rows.append(((str(im.get("account") or ""),) if org else ()) + (
            str(im.get("image") or im.get("repository") or ""),
            "deployed" if im.get("deployed") else "registry only", verdict))
    out.append(_table(("Measure", "Images"), [
        ("Pass", str(passed)), ("Fail", str(failed)),
        ("Not established (no CVE data)", str(unknown))], (2, 1)))
    rows, note = _capped(rows, ROWS_DEFAULT, "images", "failing images first")
    out.append(_table((("Account",) if org else ()) + ("Image", "Where", "Verdict"), rows,
                      ((1.3,) if org else ()) + (3, 1, 3)))
    out.extend(note)
    return out


def _sbom_section(inputs: Mapping) -> List:
    out: List = [Heading("SBOM coverage", 2)]
    why = _unavailable(inputs, "sbom_estate")
    est = inputs.get("sbom_estate")
    if why or est is None:
        out.append(Paragraph(not_available(why or "the hub returned no SBOM coverage"),
                             tone="withheld"))
    else:
        t = est.get("totals") or {}
        pct = t.get("coverage_pct")
        out.append(_table(("Measure", "Value"), [
            ("Workloads with an SBOM", "%s of %s" % (t.get("workloads_with_sbom", 0),
                                                     t.get("workloads_total", 0))),
            ("Workload SBOM coverage", _pct(pct) if pct is not None else
             not_established("no inspectable workload in this scope")),
            ("SBOM subjects", str(t.get("sbom_subjects", 0))),
            ("Components", str(t.get("components", 0))),
            ("Managed-service resources (no SBOM possible)", str(t.get("managed_resources", 0))),
        ], (2, 2)))
        svcs = list(est.get("services") or [])
        if svcs:
            out.append(_table(("Service", "Category", "Resources", "With SBOM", "Components",
                               "Status"),
                              [(str(s.get("service")), str(s.get("category")),
                                str(s.get("resources")) if s.get("resources") != "" else "n/a",
                                str(s.get("with_sbom")), str(s.get("components")),
                                str(s.get("status"))) for s in svcs],
                              (1.6, 1, 0.9, 0.9, 1, 0.9)))
    out.append(Heading("SBOM subjects", 2))
    why = _unavailable(inputs, "sbom_subjects")
    subs = inputs.get("sbom_subjects")
    if why or subs is None:
        out.append(Paragraph(not_available(why or "the hub returned no SBOM subjects"),
                             tone="withheld"))
    elif not subs:
        out.append(Paragraph("No SBOM has been ingested or produced for this scope."))
    else:
        rows, note = _capped(sorted(subs, key=lambda s: (-(s.get("latest_epoch") or 0),
                                                         str(s.get("subject_key") or ""))),
                             ROWS_DEFAULT, "SBOM subjects", "newest first")
        out.append(_table(("Subject", "Snapshots", "Latest snapshot"),
                          [(str(s.get("subject_key") or ""), str(s.get("snapshots") or 0),
                            _when(s.get("latest_epoch"))) for s in rows], (4, 1, 1.6)))
        out.extend(note)
    return out


def _license_section(inputs: Mapping, org: bool) -> List:
    out: List = [Heading("Licence policy", 2)]
    why = _unavailable(inputs, "license_findings")
    lic = inputs.get("license_findings")
    if why or lic is None:
        out.append(Paragraph(not_available(why or "the hub returned no licence verdicts"),
                             tone="withheld"))
        return out
    deny = [x for x in lic if x.get("verdict") == "deny"]
    review = [x for x in lic if x.get("verdict") == "review"]
    out.append(_table(("Verdict", "Components"), [("deny", str(len(deny))),
                                                  ("review", str(len(review)))], (1, 1)))
    if not lic:
        out.append(Paragraph("No component in the latest SBOMs violates or needs review under "
                             "the licence policy. Components with no SBOM are not covered: "
                             "see SBOM coverage."))
        return out
    ordered = sorted(lic, key=lambda x: (x.get("verdict") != "deny", str(x.get("account") or ""),
                                         str(x.get("name") or ""), str(x.get("version") or "")))
    rows, note = _capped(ordered, ROWS_DEFAULT, "licence verdicts", "denials first")
    out.append(_table((("Account",) if org else ()) + ("Component", "Version", "Licence",
                                                       "Category", "Verdict"),
                      [((str(x.get("account") or ""),) if org else ()) + (
                          str(x.get("name") or ""), str(x.get("version") or ""),
                          str(x.get("license_spdx") or ""), str(x.get("license_category") or ""),
                          str(x.get("verdict") or "")) for x in rows],
                      ((1.3,) if org else ()) + (2, 1, 1.6, 1.4, 0.8)))
    out.extend(note)
    return out


def _vex_section(inputs: Mapping, org: bool) -> List:
    out: List = [Heading("VEX statements", 2)]
    why = _unavailable(inputs, "vex")
    vex = inputs.get("vex")
    if why or vex is None:
        out.append(Paragraph(not_available(why or "the hub returned no VEX statements"),
                             tone="withheld"))
        return out
    if not vex:
        out.append(Paragraph("No VEX statement has been ingested for this scope."))
        return out
    by: Dict[str, int] = {}
    for v in vex:
        by[str(v.get("status") or "not stated")] = by.get(str(v.get("status") or "not stated"), 0) + 1
    out.append(_table(("Status", "Statements"), sorted(by.items()), (1, 1)))
    ordered = sorted(vex, key=lambda v: (str(v.get("account") or ""), str(v.get("cve") or ""),
                                         str(v.get("node_id") or "")))
    rows, note = _capped(ordered, ROWS_DEFAULT, "VEX statements", "ordered by CVE")
    out.append(_table((("Account",) if org else ()) + ("CVE", "Status", "Justification",
                                                       "Resource"),
                      [((str(v.get("account") or ""),) if org else ()) + (
                          str(v.get("cve") or ""), str(v.get("status") or ""),
                          str(v.get("justification") or "not stated"),
                          _label(v.get("node_id"))) for v in rows],
                      ((1.3,) if org else ()) + (1.3, 1.2, 2.2, 2)))
    out.extend(note)
    return out


def _ingest_section(inputs: Mapping, org: bool) -> List:
    out: List = [Heading("Documents ingested from pipelines", 2)]
    why = _unavailable(inputs, "ingest_docs")
    docs = inputs.get("ingest_docs")
    if why or docs is None:
        out.append(Paragraph(not_available(why or "the hub returned no ingest history"),
                             tone="withheld"))
        return out
    if not docs:
        out.append(Paragraph("No SARIF, CycloneDX or SPDX document has been posted to the hub "
                             "for this scope."))
        return out
    ordered = sorted(docs, key=lambda d: (-(d.get("ingested_epoch") or 0),
                                          str(d.get("doc_id") or "")))
    rows, note = _capped(ordered, ROWS_DEFAULT, "ingested documents", "newest first")
    out.append(_table((("Account",) if org else ()) + ("Format", "Tool", "Target", "Findings",
                                                       "Status", "Ingested"),
                      [((str(d.get("account") or ""),) if org else ()) + (
                          str(d.get("source_format") or ""), str(d.get("source_tool") or "not stated"),
                          _label(d.get("resolved_node") or d.get("target_resource")) or "unmapped",
                          str(d.get("finding_count") or 0), str(d.get("status") or ""),
                          _when(d.get("ingested_epoch"))) for d in rows],
                      ((1.3,) if org else ()) + (0.9, 1, 2.2, 0.7, 0.9, 1.4)))
    out.extend(note)
    out.extend(_read_note(inputs, "ingest_docs", "ingested documents"))
    return out


def _sast_section(inputs: Mapping, org: bool) -> List:
    out: List = [Heading("Code findings (SAST)", 2)]
    why = _unavailable(inputs, "sast")
    sast = inputs.get("sast")
    if why or sast is None:
        out.append(Paragraph(not_available(why or "the hub returned no SAST findings"),
                             tone="withheld"))
        return out
    if not sast:
        out.append(Paragraph("No SAST result has been ingested for this scope. That is not a "
                             "clean result: no pipeline has posted one."))
        return out
    by: Dict[str, int] = {}
    for f in sast:
        k = str(f.get("priority_band") or "not ranked")
        by[k] = by.get(k, 0) + 1
    out.append(_table(("Priority band", "Findings"), sorted(by.items()), (1, 1)))
    out.extend(_read_note(inputs, "sast", "SAST findings"))
    ordered = sorted(sast, key=lambda f: (-(f.get("priority_score") or 0),
                                          str(f.get("rule_id") or ""), str(f.get("location") or "")))
    rows, note = _capped(ordered, ROWS_DEFAULT, "SAST findings", "ranked by priority score")
    out.append(_table((("Account",) if org else ()) + ("Rule", "CWE", "Severity", "Priority",
                                                       "Location", "On path"),
                      [((str(f.get("account") or ""),) if org else ()) + (
                          str(f.get("rule_id") or ""), str(f.get("cwe") or "not stated"),
                          str(f.get("severity") or "not stated"),
                          _priority(f.get("priority_band"), f.get("priority_score")),
                          "%s%s" % (f.get("location") or "",
                                    (":%s" % f["start_line"]) if f.get("start_line") else ""),
                          _yesno(f.get("on_attack_path"))) for f in rows],
                      ((1.3,) if org else ()) + (1.6, 0.8, 0.8, 0.9, 2.4, 0.6)))
    out.extend(note)
    return out


def _pipeline(inputs: Mapping) -> List:
    org = inputs.get("scope") == "org"
    blocks: List = [Heading("Pipeline gates", 1),
                    Heading("IaC gate (pre-deploy)", 2),
                    Paragraph(not_available(_unavailable(inputs, "iac_gate") or IAC_GATE_REASON),
                              tone="withheld")]
    blocks += _image_gate(inputs, org)
    blocks += [Heading("CI gate decisions", 2),
               Paragraph(not_available(_unavailable(inputs, "ci_gate_decisions")
                                       or CI_GATE_REASON), tone="withheld")]
    blocks.append(Heading("Supply chain", 1))
    blocks += _sbom_section(inputs)
    blocks += _license_section(inputs, org)
    blocks += _vex_section(inputs, org)
    blocks.append(Heading("Pipeline scan results", 1))
    blocks += _ingest_section(inputs, org)
    blocks += _sast_section(inputs, org)
    return blocks


# ── ASPM: code to runtime (P1.8 / P1.10) ─────────────────────────────────────

ASPM_TIER_MEANING = (
    "Each code finding is traced from the commit a pipeline scanned, through a build "
    "attestation naming that commit, to an image digest, to the workloads the latest scan "
    "saw running it. Running on an attack path ranks first, then running, then provenance "
    "unknown, then built but not seen running. Unknown ranks above not running on purpose: "
    "a finding nobody could place may be running.")


def _basis(f: Mapping) -> str:
    v = f.get("verified")
    if v is None:
        return "no attestation joined"
    return "verified attestation" if v else "UNVERIFIED attestation"


def _aspm_tiers(a: Mapping) -> List:
    out: List = [Heading("Provenance tiers (open findings)", 2),
                 Paragraph(ASPM_TIER_MEANING, tone="note")]
    b = a.get("bounds") or {}
    out.append(Paragraph(
        "A workload counts as running only when the scan that saw it completed within %s "
        "days; a repository's remediation is verified only by a complete scan within %s "
        "days." % (b.get("runtime_max_age_days", "the configured"),
                   b.get("stream_max_age_days", "the configured")), tone="note"))
    out.append(_table(("Tier", "Open findings", "Verified", "Unverified",
                       "No attestation joined"),
                      [(t.get("label"), str(t.get("open", 0)), str(t.get("verified", 0)),
                        str(t.get("unverified", 0)), str(t.get("no_attestation", 0)))
                       for t in a.get("tiers") or []], (2.2, 1, 1, 1, 1.4)))
    j = a.get("joins") or {}
    if j.get("statement"):
        out.append(Paragraph(j["statement"], tone="note"))
    fbr = a.get("fixed_but_running_total") or 0
    if fbr:
        out.append(Paragraph(
            "%s resolved in source still traces to a build a workload is running: the "
            "fix has not reached production." % _plural(fbr, "finding"), tone="withheld"))
    at = a.get("attestations") or {}
    out.append(Heading("Attestations", 2))
    trust = a.get("trust") or {}
    if not trust.get("configured"):
        out.append(Paragraph(not_available(
            "no attestation trust root is configured on this hub, so no attestation can be "
            "verified and every join below rests on unverified claims"), tone="withheld"))
    else:
        out.append(Paragraph("Trusted keys (configuration, never fetched): %s. Keyless "
                             "Sigstore bundles are not verified by this hub."
                             % ", ".join(str(k.get("name")) for k in trust.get("keys") or []),
                             tone="note"))
    if at.get("truncated"):
        out.append(Paragraph(str(at.get("statement") or "Not every recorded attestation "
                                 "was read."), tone="withheld"))
    out.append(_table(("Measure", "Attestations"), [
        ("Recorded", str(at.get("stored", at.get("total", 0)))),
        ("Read by this report", str(at.get("total", 0))),
        ("Verified (of those read)", str(at.get("verified", 0))),
        ("Unverified (of those read)", str(at.get("unverified", 0)))], (2, 1)))
    reasons = list(at.get("unverified_reasons") or [])
    if reasons:
        out.append(_table(("Why unverified", "Attestations"),
                          [(r.get("reason"), str(r.get("count"))) for r in reasons], (4, 1)))
    return out


def _open_days(f: Mapping) -> str:
    if f.get("status") == "resolved":
        return "resolved"
    return _num(f["age_days"]) if f.get("age_days") is not None else ""


def _aspm_findings(a: Mapping, org: bool) -> List:
    out: List = [Heading("Code findings, ranked", 2)]
    rows = list(a.get("findings") or [])
    total = int(a.get("findings_total") or len(rows))
    if not total:
        out.append(Paragraph("No SAST, IaC or secrets result has been ingested for this "
                             "scope. That is not a clean result: no pipeline has posted one."))
        return out
    shown = rows[:ROWS_DEFAULT]
    if len(shown) < total:
        out.append(Paragraph(
            "Showing the first %d of %d code findings, %s. Every total in this report "
            "counts all %d." % (len(shown), total, a.get("ordering") or "ranked", total),
            tone="note"))
    out.append(_table((("Account",) if org else ()) + (
        "Rank", "Rule", "Severity", "Tier", "Basis", "Repository", "Open (days)", "SLA"),
        [((str(f.get("account") or ""),) if org else ()) + (
            str(f.get("rank")), str(f.get("rule_id") or ""), str(f.get("severity") or ""),
            str(f.get("tier_label") or ""), _basis(f),
            ", ".join(f.get("repos") or []) or "not recorded",
            _open_days(f), str((f.get("sla") or {}).get("state") or "")) for f in shown],
        ((1.2,) if org else ()) + (0.5, 1.6, 0.8, 1.3, 1.2, 1.8, 0.7, 0.9)))
    return out


def _aspm_repos(a: Mapping) -> List:
    out: List = [Heading("Repositories", 2)]
    repos = list(a.get("repos") or [])
    if not repos:
        out.append(Paragraph("No repository has been named by an ingested scan."))
        return out
    rows, note = _capped(repos, ROWS_DEFAULT, "repositories", "alphabetically")
    out.append(_table(("Repository", "Open", "Critical", "High", "Oldest open (days)",
                       "Last complete scan", "Coverage"),
                      [(r.get("repo"), str(r.get("open", 0)),
                        str((r.get("by_severity") or {}).get("CRITICAL", 0)),
                        str((r.get("by_severity") or {}).get("HIGH", 0)),
                        _num(r["oldest_open_days"]) if r.get("oldest_open_days") is not None
                        else "no open finding",
                        _when(r.get("last_complete_scan_epoch")),
                        "current" if r.get("fresh") else (r.get("stale_reason") or "stale"))
                       for r in rows], (2.2, 0.6, 0.7, 0.6, 1, 1.4, 2.4)))
    out.extend(note)
    return out


def _aspm_sla(a: Mapping) -> List:
    s = a.get("sla") or {}
    out: List = [Heading("Remediation SLA", 2)]
    if s.get("rule"):
        out.append(Paragraph(s["rule"], tone="note"))
    pol = s.get("policy_days") or {}
    out.append(_table(("Severity", "SLA (days)"),
                      [(k, str(pol[k])) for k in SEVERITIES if k in pol], (1, 1)))
    out.append(_table(("Clock", "Findings"), sorted(
        (k, str(v)) for k, v in (s.get("by_state") or {}).items()), (1.5, 1)))
    if s.get("not_verified"):
        out.append(Paragraph(
            "%s cannot be verified either way (no repository recorded, or a repository not "
            "rescanned within the bound). They stay open on the clock and are not evaluated "
            "in the KRAs below." % _plural(int(s["not_verified"]), "finding"),
            tone="withheld"))
    m = s.get("mttr") or {}
    out.append(Heading("Mean time to remediate", 3))
    if m.get("definition"):
        out.append(Paragraph(m["definition"], tone="note"))
    bands = list(m.get("bands") or [])
    if bands:
        out.append(_table(("Severity", "Mean (days)", "Median (days)", "Closed", "Open",
                           "Breached", "Oldest open (days)"),
                          [(b.get("severity"),
                            _num(b["mean_days"]) if b.get("mean_days") is not None
                            else not_established("nothing closed"),
                            _num(b["median_days"]) if b.get("median_days") is not None
                            else not_established("nothing closed"),
                            str(b.get("closed", 0)), str(b.get("open", 0)),
                            str(b.get("breached", 0)),
                            _num(b["oldest_open_days"]) if b.get("oldest_open_days")
                            is not None else "none open") for b in bands],
                          (0.9, 1.1, 1.1, 0.6, 0.6, 0.7, 1.1)))
    if m.get("caveat"):
        out.append(Paragraph(m["caveat"], tone="note"))
    cl = s.get("closure") or {}
    if cl.get("headline"):
        out.append(Paragraph(cl["headline"]))
    return out


def _aspm_kra(a: Mapping) -> List:
    k = a.get("kra") or {}
    out: List = [Heading("Key risk indicators", 2)]
    if k.get("summary"):
        out.append(Paragraph(k["summary"]))
    rows = []
    for m in k.get("metrics") or []:
        v = m.get("verdict")
        value = (not_established(m.get("reason") or "no value")
                 if m.get("value") is None else
                 ("%.1f%%" % m["value"] if m.get("unit") == "percent" else _num(m["value"])))
        # NOT_ESTABLISHED has a column of its own: folding it into "met" is the defect
        # aws_kra exists to prevent, folding it into "not met" blames the estate for a gap.
        rows.append((m.get("label"), value,
                     "yes" if v == "MET" else "no",
                     "yes" if v == "NOT_MET" else "no",
                     (m.get("reason") or "yes") if v == "NOT_ESTABLISHED" else "no",
                     (m.get("population") or {}).get("described") or ""))
    if rows:
        out.append(_table(("Metric", "Value", "Met", "Not met", "Not established",
                           "Population"), rows, (1.8, 1.2, 0.5, 0.6, 2, 2)))
    for m in k.get("metrics") or []:
        if m.get("headline"):
            out.append(Paragraph(m["headline"], tone="note"))
    return out


def _aspm_runtime(a: Mapping, org: bool) -> List:
    out: List = [Heading("Runtime observations", 2)]
    rt = list(a.get("runtime") or [])
    if not rt:
        out.append(Paragraph(not_available("no account in scope"), tone="withheld"))
        return out
    out.append(_table(("Account", "Scan completed", "Current", "Images seen",
                       "Why not current"),
                      [(r.get("account"), _when(r.get("observed_epoch")),
                        "yes" if r.get("fresh") else "no", str(r.get("images", 0)),
                        r.get("reason") or ("not applicable: current" if r.get("fresh")
                                            else "")) for r in rt],
                      (1.3, 1.4, 0.6, 0.8, 3)))
    return out


def _aspm(inputs: Mapping) -> List:
    org = inputs.get("scope") == "org"
    why = _unavailable(inputs, "aspm")
    a = inputs.get("aspm")
    if why or a is None:
        return [Heading("Code to runtime", 1),
                Paragraph(not_available(why or "the hub returned no ASPM view"),
                          tone="withheld")]
    blocks: List = [Heading("Code to runtime", 1)]
    blocks += _aspm_tiers(a)
    blocks += _aspm_findings(a, org)
    blocks += _aspm_repos(a)
    blocks.append(Heading("Remediation and indicators", 1))
    blocks += _aspm_sla(a)
    blocks += _aspm_kra(a)
    blocks += _aspm_runtime(a, org)
    return blocks


# ── dashboard summary ────────────────────────────────────────────────────────
_SOURCE_LABELS = {"code-scanners": "Code scanners", "imports": "SARIF / SBOM imports",
                  "repositories": "Connected repositories", "dast": "DAST imports",
                  "runtime": "Runtime detections", "runners": "In-cluster runners",
                  "registries": "Container registries", "ai-runtime": "Runtime AI control"}
ROWS_DASHBOARD = 30


def _source_state(s: Mapping) -> str:
    if s.get("why"):
        return not_available(str(s["why"]))
    if not s.get("connected"):
        return "not connected"
    src = str(s.get("source") or "")
    if src.startswith("cloud:"):
        return "%s of %s scanned" % (s.get("covered", s.get("scanned", 0)),
                                     _plural(int(s.get("count") or 0), "scope"))
    if src == "registries":
        return "%s of %s scanned" % (s.get("scanned", 0), s.get("count", 0))
    return "%s connected" % s.get("count")


def _dashboard(inputs: Mapping) -> List:
    out: List = []
    why = _unavailable(inputs, "coverage")
    cov = inputs.get("coverage") or {}
    out += [Heading("What this report covers", 1)]
    if why:
        out.append(Paragraph(not_available(why), tone="withheld"))
    else:
        out.append(_table(("Source", "State"), [
            (_SOURCE_LABELS.get(s.get("source"), str(s.get("source") or "").replace(
                "cloud:", "Cloud: ")), _source_state(s)) for s in cov.get("sources") or ()],
            (2, 3)))

    out.append(Heading("Compliance by framework", 1))
    fws = list((inputs.get("compliance_frameworks") or {}).get("frameworks") or ())
    if not fws:
        out.append(Paragraph(not_established("no scanned scope carries a framework scorecard"),
                             tone="withheld"))
    else:
        shown, note = _capped(fws, ROWS_DASHBOARD, "frameworks", "worst failure rate first")
        out.append(_table(("Framework", "Edition", "Failed", "Passed", "Not evaluated",
                           "Failure rate"),
                          [(f.get("name"), f.get("version") or "not stated", f.get("failed"),
                            f.get("passed"), f.get("not_evaluated"),
                            _pct(f["rate"]) if f.get("rate") is not None else
                            not_established("no control was evaluated")) for f in shown]))
        out += note

    out.append(Heading("Trend, last seven days", 1))
    tr = inputs.get("trends") or {}
    by: Dict[str, Dict[str, int]] = {}
    for a in tr.get("accounts") or ():
        r = by.setdefault(str(a.get("provider")), {"scopes": 0, "scanned": 0, "new": 0,
                                                   "resolved": 0, "open": 0})
        r["scopes"] += 1
        w = a.get("window")
        if w:
            r["scanned"] += 1
            if not a.get("nested"):
                for k in ("new", "resolved", "open"):
                    r[k] += int(w.get(k) or 0)
    if not by:
        out.append(Paragraph(not_established("no scope is connected"), tone="withheld"))
    else:
        out.append(_table(("Cloud", "Scanned in the period", "New", "Resolved", "Open now"),
                          [(p, "%d of %d" % (r["scanned"], r["scopes"]), r["new"],
                            r["resolved"], r["open"]) for p, r in sorted(by.items())]))
        out.append(Paragraph("A scope with no scan in the period adds nothing to the counts: "
                             "it is a scope this period says nothing about, not one with no "
                             "change.", tone="note"))

    out.append(Heading("AI security", 1))
    ai = inputs.get("ai_posture") or {}
    assets = (ai.get("assets") or {}).get("by_provider") or {}
    if assets:
        out.append(_table(("Cloud", "AI assets"),
                          [(p, v.get("total")) for p, v in sorted(assets.items())]))
    else:
        out.append(Paragraph(not_established("no scanned scope holds an AI asset record"),
                             tone="withheld"))
    sev = (ai.get("findings") or {}).get("by_severity") or {}
    if sev:
        out.append(Paragraph("AI findings: " + ", ".join(
            "%s %s" % (k.lower(), sev.get(k, 0)) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW",
                                                          "INFO")) + "."))
    rt = inputs.get("ai_runtime") or {}
    if rt:
        req = (_num(rt["requests"]) if rt.get("requests") is not None
               else not_available(str(rt.get("requests_why") or "not sent")))
        out.append(_table(("Runtime AI control, last 30 days", "Value"), [
            ("Detections", rt.get("detections")), ("Blocked", rt.get("blocked")),
            ("Reached the model", rt.get("reached_model")), ("Requests checked", req)], (2, 3)))

    out.append(Heading("Running images with known vulnerabilities", 1))
    why = _unavailable(inputs, "running_images")
    ri = inputs.get("running_images") or {}
    if why:
        out.append(Paragraph(not_available(why), tone="withheld"))
    elif not ri.get("registries_scanned"):
        out.append(Paragraph(not_established("no registry holds a stored scan"),
                             tone="withheld"))
    elif not ri.get("images"):
        out.append(Paragraph("No image a scanned cluster runs carries a known vulnerability, "
                             "among the registries scanned."))
    else:
        rows = list(ri.get("images") or ())
        shown, note = _capped(rows, ROWS_DASHBOARD, "images",
                              "known exploited first, then on an attack path")

        def fix(r):
            f = (r.get("fixes") or [None])[0]
            if r.get("fixes") is None:
                return not_available("fixes were not kept for this scan")
            if not f:
                return "not stated"
            return ("%s %s -> %s" % (f.get("package"), f.get("installed"),
                                     " or ".join(f.get("fixed_versions") or ()))
                    if f.get("fixed_versions") else
                    "%s %s: no advisory names a fix" % (f.get("package"), f.get("installed")))
        out.append(_table(("Image", "Registry", "Known exploited", "Critical", "High",
                           "Pods", "First fix"),
                          [("%s:%s" % (r.get("repository"), r.get("tag")), r.get("registry"),
                            r.get("kev"), r.get("critical"), r.get("high"), r.get("pods"),
                            fix(r)) for r in shown]))
        out += note
    if ri.get("running_unknown"):
        out.append(Paragraph("%s not counted: %s." % (
            _plural(int(ri["running_unknown"]), "registry image"), ri.get("why_unknown")),
            tone="note"))
    return out


_BUILDERS: Dict[str, Callable[[Mapping], List]] = {
    "posture": _posture,
    "vulnerability-summary": _vulnerability,
    "compliance-mapping": _compliance,
    "pipeline-security": _pipeline,
    "aspm": _aspm,
    "dashboard-summary": _dashboard,
}


# ── the public surface ───────────────────────────────────────────────────────

def check(template: str, fmt: str) -> None:
    """Raise ``ReportError`` for an unknown template or format."""
    if template not in TEMPLATES:
        raise ReportError("unknown report template %r (one of %s)"
                          % (template, ", ".join(TEMPLATES)))
    if fmt not in FORMATS:
        raise ReportError("unknown report format %r (one of %s)" % (fmt, ", ".join(FORMATS)))


def build_document(template: str, inputs: Mapping, *, scope_label: str,
                   generated_at: str) -> cnapp_doc.Document:
    """The report's content, built once and shared by both formats."""
    if template not in TEMPLATES:
        raise ReportError("unknown report template %r" % (template,))
    title = TEMPLATES[template]
    head = [
        _table(("Report", "Value"), [
            ("Scope", scope_label),
            ("Generated", generated_at or "not recorded"),
            ("Source", "the latest stored scan of %s on this MonitorCloud hub" %
             ("each account in scope" if inputs.get("scope") == "org" else "this account")),
        ], (1, 3)),
        Paragraph("A figure this report could not establish is written with its reason in "
                  "place of the number. It is never shown as zero or as a dash, because "
                  "either would read as a measurement.", tone="note"),
    ]
    unscanned = sorted(str(a) for a in (inputs.get("accounts_without_scan") or ()))
    org = inputs.get("scope") == "org"
    if org and "scanned" in inputs and not inputs["scanned"]:
        # Every section below would otherwise say "no path found", "no image found": true
        # of nothing that was looked at, and read as a clean estate.
        body = [Heading("No completed scan", 1), Paragraph(not_available(
            "no active account in this scope has a completed scan, so this report has "
            "nothing it can state. A report built over an unscanned estate would read as a "
            "clean one"), tone="withheld")]
        if unscanned:
            body += [Paragraph("Active accounts waiting for a first scan:"),
                     Bullets(tuple(unscanned))]
    else:
        body = []
        if org and unscanned and template != "posture":   # posture tabulates them itself
            body.append(Paragraph(
                "Not covered by this report: %s with no completed scan (%s). Nothing in it "
                "describes %s." % (_plural(len(unscanned), "active account"),
                                   ", ".join(unscanned),
                                   "it" if len(unscanned) == 1 else "them"), tone="withheld"))
        body += _BUILDERS[template](inputs)
    footer = "MonitorCloud %s | generated %s" % (title.lower(), generated_at or "not recorded")
    return cnapp_doc.Document(title=title, blocks=tuple(head + body), footer=footer)


def render_document(doc: cnapp_doc.Document, fmt: str, *, generated_at: str = "") -> bytes:
    if fmt == "docx":
        return cnapp_docx.render(doc)
    if fmt == "pdf":
        return cnapp_pdf.render(doc, created=generated_at)
    raise ReportError("unknown report format %r" % (fmt,))


def render_report(template: str, fmt: str, inputs: Mapping, *, scope_label: str,
                  generated_at: str) -> bytes:
    """THE call a scheduler makes: pure, deterministic, no clock, no I/O.

    ``inputs`` is ``PlatformService.report_inputs(...)``'s return value; ``generated_at``
    is the report's timestamp (``YYYY-MM-DDTHH:MM:SSZ``), supplied by the caller so the
    same inputs always produce the same bytes."""
    check(template, fmt)
    doc = build_document(template, inputs, scope_label=scope_label, generated_at=generated_at)
    return render_document(doc, fmt, generated_at=generated_at)


_SLUG = re.compile(r"[^A-Za-z0-9._-]+")


def filename(template: str, fmt: str, *, scope_slug: str, generated_at: str) -> str:
    """``overwatch-<scope>-<template>-<YYYYMMDD>.<fmt>``: ASCII only, so it is safe in a
    Content-Disposition header without further quoting rules."""
    check(template, fmt)
    day = re.sub(r"[^0-9]", "", str(generated_at or ""))[:8] or "undated"
    scope = _SLUG.sub("-", str(scope_slug or "scope")).strip("-.") or "scope"
    return "overwatch-%s-%s-%s.%s" % (scope, template, day, fmt)
