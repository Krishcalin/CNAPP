#!/usr/bin/env python3
"""cnapp_scanner_ingest.py — commercial code-scanner findings on one vendor-neutral record
(AccuKnox parity plan P1.9; decision D13).

Two ways in, one record out:

* **SARIF a vendor exported.** ``aws_ingest.parse_sarif`` asks :func:`sarif_profile` which
  vendor wrote a run, :func:`sarif_lane` which lane each result belongs to (SAST, IaC,
  secret, SCA), and :func:`sarif_disposition` what the document says about whether the
  result is still open. The vendor's rule id is kept as the rule id.
* **An API pull** (SonarQube Web API, Snyk REST API). ``hub/cnapp_scanner_pull`` fetches
  the pages through the connector egress seam and hands each record to :func:`normalize`,
  which returns a :class:`ScannerIssue`.

D13. Vendor field names live in ``ALIASES`` and the tables below, never in the logic: the
logic reads a record through :func:`pick` with a NEUTRAL name, so a vendor renaming a field
costs an alias, not a rewrite. This module names no host and makes no network call
(``tests/test_decisions_d11_d13.py`` pins both).

Severity. Every vendor label goes through a DECLARED table (``SEVERITY_TABLES``) and the
record carries the basis it was mapped on, so a band that is not the vendor's own word
says so on the finding: SonarQube's legacy ``CRITICAL`` is the second of five levels and
is filed as HIGH, and the row reads "lowered by name".

Status. Every vendor state goes through ``STATUS_TABLES`` onto ``STATUSES``. Resolved,
closed, won't-fix, false-positive and suppressed are not open and are never counted as
open. A state the tables do not know is ``unknown`` with the raw label kept, and it stays
VISIBLE: hiding what MonitorCloud cannot classify would be a false clean.

Pure: dict in, dataclass out. No I/O, no clock.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlsplit

# ── vocabulary ──────────────────────────────────────────────────────────────
#: Lanes a code-scanner result can land in. ``sast``, ``iac`` and ``secret`` all persist
#: through the SAST store (a rule at a file and line); ``sca`` is the CVE lane.
LANES = ("sast", "iac", "secret", "sca")
#: The vendor-neutral status of an issue.
STATUSES = ("open", "resolved", "closed", "wont_fix", "false_positive", "suppressed",
            "unknown")
#: Statuses that are NOT open. ``unknown`` is deliberately absent (see the module doc).
NOT_OPEN = frozenset({"resolved", "closed", "wont_fix", "false_positive", "suppressed"})
#: The vendors this module knows, by the name findings carry as their source.
VENDORS = ("sonarqube", "snyk", "checkmarx", "veracode", "fortify", "semgrep")
#: Vendors read only through their API pull, never recognised from a SARIF driver name:
#: Semgrep documents no SARIF driver name, so its SARIF imports as an unnamed tool.
PULL_ONLY_VENDORS = ("semgrep",)


def is_open(status: str) -> bool:
    return (status or "open") not in NOT_OPEN


# ── severity: declared tables, the basis travels with the finding ───────────
_RAISED = "raised: MonitorCloud has no band below LOW"
#: table -> vendor label -> (MonitorCloud band, note). An empty note means the vendor's word
#: and MonitorCloud's coincide. Labels are matched case-insensitively.
SEVERITY_TABLES: Dict[str, Dict[str, Tuple[str, str]]] = {
    # SonarQube 10.2+ software-quality impact severities (BLOCKER and INFO since 10.8).
    "sonarqube.impact": {
        "BLOCKER": ("CRITICAL", ""), "HIGH": ("HIGH", ""), "MEDIUM": ("MEDIUM", ""),
        "LOW": ("LOW", ""), "INFO": ("LOW", _RAISED)},
    # SonarQube's legacy five-level severity. Positional, so two NAMES move.
    "sonarqube.severity": {
        "BLOCKER": ("CRITICAL", "positional: the first of SonarQube's five levels"),
        "CRITICAL": ("HIGH", "lowered by name: SonarQube's CRITICAL is the second of "
                             "its five levels"),
        "MAJOR": ("MEDIUM", "positional: the third of five levels"),
        "MINOR": ("LOW", "positional: the fourth of five levels"),
        "INFO": ("LOW", _RAISED)},
    # A security hotspot's review priority: code to REVIEW, not a confirmed vulnerability.
    "sonarqube.hotspot": {
        "HIGH": ("HIGH", "review priority of a security hotspot, not a confirmed "
                         "vulnerability"),
        "MEDIUM": ("MEDIUM", "review priority of a security hotspot"),
        "LOW": ("LOW", "review priority of a security hotspot")},
    # Snyk REST ``effective_severity_level``.
    "snyk": {
        "critical": ("CRITICAL", ""), "high": ("HIGH", ""), "medium": ("MEDIUM", ""),
        "low": ("LOW", ""), "info": ("LOW", _RAISED)},
    # SARIF 2.1.0 result.level, the fallback when a run states no numeric severity.
    # Semgrep AppSec Platform's finding ``severity`` (its OpenAPI: low, medium, high,
    # critical; "Low is equivalent to INFO, Medium to WARNING, and High to ERROR").
    "semgrep": {
        "critical": ("CRITICAL", ""), "high": ("HIGH", ""), "medium": ("MEDIUM", ""),
        "low": ("LOW", "")},
    "sarif.level": {
        "error": ("HIGH", "SARIF has no level above 'error': a tool's CRITICAL also "
                          "arrives as 'error'"),
        "warning": ("MEDIUM", ""), "note": ("LOW", ""), "none": ("LOW", _RAISED)},
}


def map_severity(table: str, label) -> Tuple[str, str]:
    """``(band, basis)`` for a vendor label through a declared table. A label the table does
    not hold is MEDIUM and the basis says it was not in the table: never a silent guess."""
    rows = SEVERITY_TABLES[table]
    raw = "" if label is None else str(label).strip()
    hit = rows.get(raw) or rows.get(raw.upper()) or rows.get(raw.lower())
    if hit is None:
        return "MEDIUM", (f"{table} {raw!r} is not in the declared table: MEDIUM, "
                          f"stated rather than guessed")
    band, note = hit
    basis = f"{table} {raw!r} -> {band}"
    return band, (f"{basis} ({note})" if note else basis)


# ── status: declared tables ─────────────────────────────────────────────────
#: table -> vendor state -> neutral status. ``None`` means "read the resolution".
STATUS_TABLES: Dict[str, Dict[str, Optional[str]]] = {
    # SonarQube 10.4+ ``issueStatus``.
    "sonarqube.issueStatus": {
        "OPEN": "open", "CONFIRMED": "open", "ACCEPTED": "wont_fix",
        "FALSE_POSITIVE": "false_positive", "FIXED": "resolved"},
    # SonarQube's legacy ``status`` (issues) and the hotspot ``status``.
    "sonarqube.status": {
        "OPEN": "open", "CONFIRMED": "open", "REOPENED": "open", "TO_REVIEW": "open",
        "RESOLVED": None, "CLOSED": None, "REVIEWED": None},
    # ``resolution`` once a SonarQube issue or hotspot is resolved / reviewed.
    "sonarqube.resolution": {
        "FIXED": "resolved", "WONTFIX": "wont_fix", "FALSE-POSITIVE": "false_positive",
        "REMOVED": "closed",
        # hotspots: SAFE = reviewed and not a risk; ACKNOWLEDGED = a real risk, still to fix
        "SAFE": "false_positive", "ACKNOWLEDGED": "open"},
    # Snyk REST ``status``; ``ignored`` is read beside it.
    "snyk.status": {"open": "open", "resolved": "resolved"},
    # Semgrep's finding ``status`` (open, fixed, ignored, reviewing, fixing,
    # provisionally_ignored). ``ignored`` is decided by its ``triage_reason`` below.
    "semgrep.status": {"open": "open", "reviewing": "open", "fixing": "open",
                       "fixed": "resolved", "provisionally_ignored": "suppressed",
                       "ignored": None},
    "semgrep.triage_reason": {"false_positive": "false_positive",
                              "acceptable_risk": "wont_fix", "duplicate": "closed",
                              "no_time": "suppressed", "no_triage_reason": "suppressed"},
    # The category a Snyk Code SARIF suppression carries (code-client-go sarif types).
    "sarif.suppression_category": {
        "wont-fix": "wont_fix", "not-vulnerable": "false_positive",
        "temporary-ignore": "suppressed"},
}


def _status_from(table: str, raw) -> Optional[str]:
    rows = STATUS_TABLES[table]
    key = "" if raw is None else str(raw).strip()
    for k in (key, key.upper(), key.lower()):
        if k in rows:
            return rows[k] if rows[k] is not None else ""
    return None


# ── aliases: every vendor field name lives here, nowhere else ───────────────
#: record kind -> neutral name -> candidate paths (dotted). The first path present wins.
ALIASES: Dict[str, Dict[str, Tuple[str, ...]]] = {
    # SonarQube Web API api/issues/search: one element of ``issues[]``.
    "sonarqube.issue": {
        "key": ("key",), "rule": ("rule",), "message": ("message",),
        "component": ("component",), "project": ("project",),
        "line": ("line", "textRange.startLine"),
        "impacts": ("impacts",), "impact_quality": ("softwareQuality",),
        "impact_severity": ("severity",), "severity": ("severity",),
        "issue_status": ("issueStatus",), "status": ("status",),
        "resolution": ("resolution",), "updated": ("updateDate",)},
    # SonarQube Web API api/hotspots/search: one element of ``hotspots[]``.
    "sonarqube.hotspot": {
        "key": ("key",), "rule": ("ruleKey",), "message": ("message",),
        "component": ("component",), "project": ("project",),
        "line": ("line", "textRange.startLine"),
        "probability": ("vulnerabilityProbability",), "status": ("status",),
        "resolution": ("resolution",), "updated": ("updateDate",),
        "category": ("securityCategory",)},
    # A SonarQube search response (issues or hotspots).
    "sonarqube.page": {
        "issues": ("issues",), "hotspots": ("hotspots",),
        "total": ("paging.total", "total"), "page": ("paging.pageIndex", "p"),
        "components": ("components",), "component_key": ("key",),
        "component_path": ("path",)},
    # SonarQube Web API api/components/show: the project the token can browse.
    "sonarqube.component": {"key": ("component.key",)},
    # Snyk REST GET /orgs/{org_id}/projects/{project_id} (JSON:API).
    "snyk.project": {"key": ("data.id",)},
    # Snyk REST GET /orgs/{org_id}/issues: one element of ``data[]`` (JSON:API).
    "snyk.issue": {
        "id": ("id",), "title": ("attributes.title",), "kind": ("attributes.type",),
        "severity": ("attributes.effective_severity_level",),
        "status": ("attributes.status",), "ignored": ("attributes.ignored",),
        "updated": ("attributes.updated_at",),
        "resolution": ("attributes.resolution.type",),
        "problems": ("attributes.problems",), "problem_id": ("id",),
        "problem_kind": ("type",), "classes": ("attributes.classes",),
        "class_id": ("id",), "class_source": ("source",),
        "coordinates": ("attributes.coordinates",),
        "representations": ("representations",),
        "file": ("sourceLocation.file",),
        "start_line": ("sourceLocation.region.start.line",),
        "resource_path": ("resourcePath",),
        "scan_item": ("relationships.scan_item.data.id",)},
    # A Snyk REST list response.
    "snyk.page": {"items": ("data",), "next": ("links.next.href", "links.next"),
                  "cursor_param": ("starting_after",)},
    # A SARIF 2.1.0 suppression object (spec §3.34) and Snyk Code's category on it.
    # Semgrep AppSec Platform (GET /api/v1/deployments/{slug}/findings, its OpenAPI
    # SastFinding, FindingRule, FindingLocation and FindingRepository schemas).
    "semgrep.finding": {
        "id": ("id",), "rule": ("rule.name", "rule_name"),
        "message": ("rule.message", "rule_message"), "severity": ("severity",),
        "status": ("status",), "triage_reason": ("triage_reason",),
        "file": ("location.file_path",), "line": ("location.line",),
        "cwe": ("rule.cwe_names",), "repo": ("repository.name",),
        "updated": ("state_updated_at", "relevant_since", "created_at")},
    # The list's findings: a flat ``findings`` array, or ``sastFindings.findings`` as the
    # OpenAPI's ListFindingsResponse writes it. Nothing else is read as a page.
    "semgrep.page": {"items": ("findings", "sastFindings.findings")},
    "semgrep.project": {"key": ("project.name",)},
    "sarif.suppression": {"status": ("status",), "kind": ("kind",),
                          "category": ("properties.category",)},
    # Checkmarx One's SARIF: the engine is the third tag on a rule (ast-cli findProperties).
    "checkmarx.rule": {"tags": ("properties.tags",)},
}

#: The value a vendor field holds that the logic compares against, kept beside the
#: aliases for the same reason: these are vendor words, not MonitorCloud's.
VENDOR_VALUES: Dict[str, Dict[str, str]] = {
    "sonarqube": {"security_quality": "SECURITY"},
    "snyk": {"rule_problem": "rule", "cwe_source": "CWE"},
}


def pick(rec, kind: str, name: str, default=None):
    """The first present value of neutral ``name`` on ``rec`` under ``ALIASES[kind]``."""
    for path in ALIASES[kind][name]:
        cur = rec
        ok = True
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and cur is not None:
            return cur
    return default


def _as_list(v) -> list:
    return v if isinstance(v, list) else []


def _line(v) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int) and v > 0:
        return v
    return None


def parse_epoch(ts) -> Optional[int]:
    """An ISO-8601 timestamp (``2013-05-13T17:55:39+0200`` or ``...Z``) as epoch seconds."""
    if not isinstance(ts, str) or not ts.strip():
        return None
    s = ts.strip().replace("Z", "+00:00")
    if re.search(r"[+-]\d{4}$", s):
        s = s[:-2] + ":" + s[-2:]
    try:
        return int(datetime.fromisoformat(s).timestamp())
    except ValueError:
        return None


# ── the record ──────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class ScannerIssue:
    """One vendor issue on the neutral record. Every field is MonitorCloud's."""
    vendor: str                 # sonarqube | snyk
    kind: str                   # the ALIASES kind it was read from
    issue_key: str              # the vendor's own id for the issue (stable across lines)
    lane: str                   # sast | iac | secret
    rule_id: str                # the vendor's rule id, preserved
    rule_name: str
    message: str
    location: str               # file path within the project
    start_line: Optional[int]
    cwe: Optional[str]
    vendor_severity: str        # the vendor's label, verbatim
    severity: str               # MonitorCloud band
    severity_basis: str         # how the band was reached
    vendor_status: str          # the vendor's state, verbatim
    status: str                 # one of STATUSES
    updated_epoch: Optional[int]
    project: str = ""

    @property
    def is_open(self) -> bool:
        return is_open(self.status)


_CWE_RE = re.compile(r"CWE[-_ ]?(\d{1,5})", re.IGNORECASE)

#: SonarQube's rule repository (the part of the rule key before ``:``) -> lane. A
#: repository not listed is SAST (a code rule).
LANE_TABLES: Dict[str, Dict[str, str]] = {
    "sonarqube.repository": {
        "terraform": "iac", "cloudformation": "iac", "kubernetes": "iac", "docker": "iac",
        "azureresourcemanager": "iac", "ansible": "iac", "secrets": "secret"},
    # Snyk REST ``type``. package_vulnerability / license are SCA: the PULL declines them
    # (see hub/cnapp_scanner_pull); cloud and custom are not code findings at all.
    "snyk.kind": {
        "code": "sast", "config": "iac", "secrets": "secret",
        "package_vulnerability": "sca", "license": "sca"},
    # Checkmarx One SARIF engine tag (ast-cli: tags = ["security", "checkmarx", <type>]).
    "checkmarx.engine": {
        "sast": "sast", "kics": "iac", "sca": "sca", "containers": "sca",
        "sscs-secret-detection": "secret", "sscs-scorecard": "sast"},
}


def _sonar_status(rec, kind: str) -> Tuple[str, str]:
    """(status, raw) for a SonarQube issue or hotspot. ``issueStatus`` (10.4+) first."""
    raw_is = pick(rec, kind, "issue_status") if "issue_status" in ALIASES[kind] else None
    if raw_is:
        st = _status_from("sonarqube.issueStatus", raw_is)
        return (st or "unknown"), str(raw_is)
    raw_st = pick(rec, kind, "status")
    raw_res = pick(rec, kind, "resolution")
    label = "/".join(str(x) for x in (raw_st, raw_res) if x)
    st = _status_from("sonarqube.status", raw_st)
    if st is None:
        return "unknown", label
    if st:
        return st, label
    # RESOLVED / CLOSED / REVIEWED: the resolution decides
    by_res = _status_from("sonarqube.resolution", raw_res)
    if by_res:
        return by_res, label
    if str(raw_st or "").upper() == "CLOSED":
        return "closed", label
    return "unknown", label


def _sonar_path(rec, kind: str, project: str, components: Dict[str, str]) -> str:
    comp = str(pick(rec, kind, "component") or "")
    if comp in components:
        return components[comp]
    proj = str(pick(rec, kind, "project") or project or "")
    if proj and comp.startswith(proj + ":"):
        return comp[len(proj) + 1:]
    return comp


def _sonar_issue(rec: dict, project: str, components: Dict[str, str]):
    kind = "sonarqube.issue"
    key = pick(rec, kind, "key")
    rule = pick(rec, kind, "rule")
    if not key or not rule:
        return None, "sonarqube issue without a key or rule"
    # Severity: the SECURITY impact (10.2+), else the highest impact, else the legacy field.
    impacts = [i for i in _as_list(pick(rec, kind, "impacts")) if isinstance(i, dict)]
    sec = VENDOR_VALUES["sonarqube"]["security_quality"]
    chosen = None
    for imp in impacts:
        if str(pick(imp, kind, "impact_quality") or "").upper() == sec:
            chosen = pick(imp, kind, "impact_severity")
            break
    order = ("BLOCKER", "HIGH", "MEDIUM", "LOW", "INFO")
    if chosen is None and impacts:
        labels = [str(pick(i, kind, "impact_severity") or "").upper() for i in impacts]
        known = [x for x in order if x in labels]
        chosen = known[0] if known else (labels[0] if labels else None)
    if chosen is not None:
        band, basis = map_severity("sonarqube.impact", chosen)
        vsev = str(chosen)
    else:
        legacy = pick(rec, kind, "severity")
        band, basis = map_severity("sonarqube.severity", legacy)
        vsev = "" if legacy is None else str(legacy)
    status, raw = _sonar_status(rec, kind)
    repo = str(rule).split(":", 1)[0].lower()
    msg = str(pick(rec, kind, "message") or "")
    return ScannerIssue(
        vendor="sonarqube", kind=kind, issue_key=str(key),
        lane=LANE_TABLES["sonarqube.repository"].get(repo, "sast"), rule_id=str(rule),
        rule_name=str(rule), message=msg[:500],
        location=_sonar_path(rec, kind, project, components),
        start_line=_line(pick(rec, kind, "line")), cwe=_cwe_of(msg),
        vendor_severity=vsev, severity=band, severity_basis=basis, vendor_status=raw,
        status=status, updated_epoch=parse_epoch(pick(rec, kind, "updated")),
        project=project), ""


def _sonar_hotspot(rec: dict, project: str, components: Dict[str, str]):
    kind = "sonarqube.hotspot"
    key = pick(rec, kind, "key")
    rule = pick(rec, kind, "rule")
    if not key or not rule:
        return None, "sonarqube hotspot without a key or rule"
    prob = pick(rec, kind, "probability")
    band, basis = map_severity("sonarqube.hotspot", prob)
    status, raw = _sonar_status(rec, kind)
    cat = pick(rec, kind, "category")
    msg = str(pick(rec, kind, "message") or "")
    repo = str(rule).split(":", 1)[0].lower()
    return ScannerIssue(
        vendor="sonarqube", kind=kind, issue_key=str(key),
        lane=LANE_TABLES["sonarqube.repository"].get(repo, "sast"), rule_id=str(rule),
        rule_name=(f"Security hotspot to review ({cat}): {rule}" if cat
                   else f"Security hotspot to review: {rule}")[:200],
        message=msg[:500], location=_sonar_path(rec, kind, project, components),
        start_line=_line(pick(rec, kind, "line")), cwe=_cwe_of(msg),
        vendor_severity="" if prob is None else str(prob), severity=band,
        severity_basis=basis, vendor_status=raw, status=status,
        updated_epoch=parse_epoch(pick(rec, kind, "updated")), project=project), ""


def _snyk_issue(rec: dict, project: str, components: Dict[str, str]):
    kind = "snyk.issue"
    iid = pick(rec, kind, "id")
    ikind = str(pick(rec, kind, "kind") or "")
    if not iid:
        return None, "snyk issue without an id"
    lane = LANE_TABLES["snyk.kind"].get(ikind)
    if lane is None:
        return None, f"snyk issue type {ikind!r} is not a code finding; not imported"
    if lane == "sca":
        return None, (f"snyk {ikind} issues are not pulled: a CVE row is shared by every "
                      "source that reports it, so one connector cannot resolve it")
    rule = ""
    for p in _as_list(pick(rec, kind, "problems")):
        if isinstance(p, dict) and pick(p, kind, "problem_kind") == \
                VENDOR_VALUES["snyk"]["rule_problem"]:
            rule = str(pick(p, kind, "problem_id") or "")
            break
    if not rule:
        probs = [p for p in _as_list(pick(rec, kind, "problems")) if isinstance(p, dict)]
        rule = str(pick(probs[0], kind, "problem_id") or "") if probs else ""
    title = str(pick(rec, kind, "title") or "")
    rule = rule or title or str(iid)
    cwe = None
    for c in _as_list(pick(rec, kind, "classes")):
        if isinstance(c, dict) and str(pick(c, kind, "class_source") or "").upper() == \
                VENDOR_VALUES["snyk"]["cwe_source"]:
            cwe = _cwe_of(str(pick(c, kind, "class_id") or ""))
            if cwe:
                break
    location, line = "", None
    for coord in _as_list(pick(rec, kind, "coordinates")):
        for rep in _as_list(pick(coord, kind, "representations") if isinstance(coord, dict)
                            else None):
            if not isinstance(rep, dict):
                continue
            f = pick(rep, kind, "file")
            if f and not location:
                location = str(f)
                line = _line(pick(rep, kind, "start_line"))
            rp = pick(rep, kind, "resource_path")
            if rp and not location:
                location = str(rp)
        if location:
            break
    sev = pick(rec, kind, "severity")
    band, basis = map_severity("snyk", sev)
    raw_status = pick(rec, kind, "status")
    ignored = pick(rec, kind, "ignored") is True
    st = _status_from("snyk.status", raw_status)
    status = st or "unknown"
    if status == "open" and ignored:
        status = "suppressed"
    res = pick(rec, kind, "resolution")
    vstat = str(raw_status or "") + (" (ignored)" if ignored else "") + \
        (f" ({res})" if res else "")
    return ScannerIssue(
        vendor="snyk", kind=kind, issue_key=str(iid), lane=lane, rule_id=rule[:200],
        rule_name=(title or rule)[:200], message=(title or rule)[:500], location=location,
        start_line=line, cwe=cwe, vendor_severity="" if sev is None else str(sev),
        severity=band, severity_basis=basis, vendor_status=vstat.strip(), status=status,
        updated_epoch=parse_epoch(pick(rec, kind, "updated")), project=project), ""


def _semgrep_finding(rec: dict, project: str, components: Dict[str, str]):
    kind = "semgrep.finding"
    fid = pick(rec, kind, "id")
    if fid is None or str(fid) == "":
        return None, "semgrep finding without an id"
    rule = str(pick(rec, kind, "rule") or "")
    if not rule:
        return None, f"semgrep finding {fid} names no rule"
    cwe = None
    for c in _as_list(pick(rec, kind, "cwe")):
        cwe = _cwe_of(str(c))
        if cwe:
            break
    sev = pick(rec, kind, "severity")
    band, basis = map_severity("semgrep", sev)
    raw = pick(rec, kind, "status")
    st = _status_from("semgrep.status", raw)
    reason = pick(rec, kind, "triage_reason")
    if st == "":                                       # ignored: decided by its reason
        st = _status_from("semgrep.triage_reason", reason) or "suppressed"
    status = st or "unknown"
    vstat = str(raw or "") + (f" ({reason})" if reason else "")
    msg = str(pick(rec, kind, "message") or rule)
    return ScannerIssue(
        vendor="semgrep", kind=kind, issue_key=str(fid), lane="sast", rule_id=rule[:200],
        rule_name=rule[:200], message=msg[:500], location=str(pick(rec, kind, "file") or ""),
        start_line=_line(pick(rec, kind, "line")), cwe=cwe,
        vendor_severity="" if sev is None else str(sev), severity=band,
        severity_basis=basis, vendor_status=vstat.strip(), status=status,
        updated_epoch=parse_epoch(pick(rec, kind, "updated")), project=project), ""


_NORMALIZERS = {"sonarqube.issue": _sonar_issue, "sonarqube.hotspot": _sonar_hotspot,
                "snyk.issue": _snyk_issue, "semgrep.finding": _semgrep_finding}


def normalize(kind: str, rec, *, project: str = "",
              components: Optional[Dict[str, str]] = None
              ) -> Tuple[Optional[ScannerIssue], str]:
    """``(issue, note)``. A record that cannot be read becomes ``(None, reason)``: never a
    crash and never a fabricated finding."""
    if not isinstance(rec, dict):
        return None, f"{kind}: a record that is not an object"
    try:
        return _NORMALIZERS[kind](rec, project, components or {})
    except (TypeError, ValueError, AttributeError) as e:
        return None, f"{kind}: unreadable record ({type(e).__name__})"


def _cwe_of(text: str) -> Optional[str]:
    m = _CWE_RE.search(text or "")
    return f"CWE-{int(m.group(1))}" if m else None


# ── pages ───────────────────────────────────────────────────────────────────
def sonar_page(payload, *, hotspots: bool = False):
    """``(items, total, page_index, components)`` of a SonarQube search response. ``total``
    and ``page_index`` are None when the response does not state them."""
    k = "sonarqube.page"
    items = [x for x in _as_list(pick(payload, k, "hotspots" if hotspots else "issues"))
             if isinstance(x, dict)] if isinstance(payload, dict) else []
    total = pick(payload, k, "total") if isinstance(payload, dict) else None
    page = pick(payload, k, "page") if isinstance(payload, dict) else None
    comps: Dict[str, str] = {}
    for c in _as_list(pick(payload, k, "components") if isinstance(payload, dict) else None):
        if isinstance(c, dict):
            ck, cp = pick(c, k, "component_key"), pick(c, k, "component_path")
            if ck and cp:
                comps[str(ck)] = str(cp)
    total = total if isinstance(total, int) and not isinstance(total, bool) else None
    page = page if isinstance(page, int) and not isinstance(page, bool) else None
    return items, total, page, comps


def is_result_page(payload, kind: str, name: str) -> bool:
    """True when ``payload`` is an object that carries the LIST a search returns under
    neutral ``name``. A 200 without it (an error object, a proxy's page, ``{}``) is not an
    empty result, and reading it as one would be a false clean."""
    return isinstance(payload, dict) and isinstance(pick(payload, kind, name), list)


def snyk_page(payload):
    """``(items, has_next, cursor)`` of a Snyk REST list response. The cursor is read OUT of
    the server's next link, so the caller rebuilds the URL on its own host: a server-supplied
    link is never followed as given. ``has_next`` with no cursor is a link MonitorCloud cannot
    follow, which the caller reports as a partial pull."""
    k = "snyk.page"
    if not isinstance(payload, dict):
        return [], False, None
    items = [x for x in _as_list(pick(payload, k, "items")) if isinstance(x, dict)]
    nxt = pick(payload, k, "next")
    if not isinstance(nxt, str) or not nxt.strip():
        return items, False, None
    q = parse_qs(urlsplit(nxt).query)
    vals = q.get(ALIASES[k]["cursor_param"][0]) or []
    cursor = vals[0] if vals and vals[0] else None
    return items, True, cursor


# ── SARIF: which vendor wrote the run, which lane each result is in ─────────
@dataclass(frozen=True)
class SarifProfile:
    vendor: str
    product: str
    lane: str        # the product's lane; "" = decided per result
    driver: str      # the driver name as written


#: (match, needles, vendor, product, lane). Matched on the lower-cased driver name. The
#: needles are the documented driver names (ast-cli ``SarifName`` "Checkmarx One"; the
#: Veracode converter "Veracode Static Analysis Pipeline Scan" / "... Policy Scan"; Snyk's
#: "SnykCode", "Snyk IaC", "Snyk Open Source", "Snyk Container") or, where the name could
#: not be confirmed (Fortify fcli, SonarQube converters), the vendor word.
SARIF_PRODUCTS: Tuple[Tuple[str, Tuple[str, ...], str, str, str], ...] = (
    ("prefix", ("snykcode", "snyk code"), "snyk", "snyk-code", "sast"),
    ("prefix", ("snyk iac", "snyk infrastructure as code"), "snyk", "snyk-iac", "iac"),
    ("prefix", ("snyk open source", "snyk container"), "snyk", "snyk-sca", "sca"),
    ("contains", ("checkmarx",), "checkmarx", "checkmarx-one", ""),
    # KICS's own SARIF: "name": "KICS", "fullName": "Keeping Infrastructure as Code
    # Secure" (docs.kics.io, Results). An exact name, so nothing else is taken for it.
    ("exact", ("kics",), "checkmarx", "kics", "iac"),
    ("contains", ("veracode",), "veracode", "veracode-static", "sast"),
    ("contains", ("fortify",), "fortify", "fortify-sast", "sast"),
    ("contains", ("sonar",), "sonarqube", "sonarqube", ""),
)


def sarif_profile(driver_name: str) -> Optional[SarifProfile]:
    name = (driver_name or "").strip().lower()
    if not name:
        return None
    for how, needles, vendor, product, lane in SARIF_PRODUCTS:
        if (how == "prefix" and name.startswith(needles)) or \
                (how == "exact" and name in needles) or \
                (how == "contains" and any(n in name for n in needles)):
            return SarifProfile(vendor, product, lane, driver_name)
    return None


_CX_SUFFIX = re.compile(r"\(([a-z][a-z0-9\-]*)\)\s*$")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                   re.IGNORECASE)
_ADVISORY = re.compile(r"CVE-\d{4}-\d{3,7}|GHSA-|SNYK-[A-Z]", re.IGNORECASE)


def checkmarx_engine(res: dict, rule: dict) -> str:
    """The Checkmarx One engine a result came from: the rule's engine tag, else the
    ``(<type>)`` suffix ast-cli writes on every rule id."""
    tags = [str(t).lower() for t in _as_list(pick(rule or {}, "checkmarx.rule", "tags"))]
    for t in tags:
        if t in LANE_TABLES["checkmarx.engine"]:
            return t
    m = _CX_SUFFIX.search(str(res.get("ruleId") or (rule or {}).get("id") or ""))
    return m.group(1) if m else ""


def sarif_lane(profile: SarifProfile, res: dict, rule: dict) -> str:
    """The lane of one result in a vendor's run."""
    if profile.lane:
        return profile.lane
    rid = str(res.get("ruleId") or (rule or {}).get("id") or "")
    if profile.vendor == "checkmarx":
        lane = LANE_TABLES["checkmarx.engine"].get(checkmarx_engine(res, rule))
        if lane:
            return lane
        return "sca" if _ADVISORY.search(rid) else "sast"
    if profile.vendor == "sonarqube":
        return LANE_TABLES["sonarqube.repository"].get(rid.split(":", 1)[0].lower(), "sast")
    return "sast"


def kics_query_id(profile: Optional[SarifProfile], res: dict, rule: dict) -> str:
    """For a Checkmarx One IaC result, the KICS query id its rule id carries (ast-cli writes
    ``<name> - <queryID> (kics)``), so ``cnapp_iac_rulemap`` can file it under the MonitorCloud
    control it decides. "" when there is none."""
    if not profile or profile.vendor != "checkmarx":
        return ""
    if checkmarx_engine(res, rule) != "kics":
        return ""
    m = _UUID.search(str(res.get("ruleId") or (rule or {}).get("id") or ""))
    return m.group(0).lower() if m else ""


#: SARIF 2.1.0 §3.27.24 ``baselineState``.
BASELINE_STATES = ("new", "unchanged", "updated", "absent")


def sarif_disposition(res: dict) -> Tuple[str, str]:
    """``(status, vendor_status)`` of one SARIF result, read from what the document says.

    * ``baselineState: absent`` — in the baseline, gone from this run: ``resolved``.
    * ``suppressions`` (§3.27.23) — non-empty and none ``underReview`` or ``rejected``
      (an absent status counts as accepted, as GitHub and GitLab read it): not open. Snyk
      Code's category refines it (wont-fix, not-vulnerable, temporary-ignore).
    * a suppression under review or rejected is NOT a suppression: the result stays open.
    * ``new`` / ``unchanged`` / ``updated`` stay open: SARIF defines them as present in
      this run, and a tool that accepts a baseline says so with a suppression.
    """
    base = res.get("baselineState")
    if base == "absent":
        return "resolved", "SARIF baselineState 'absent' (in the baseline, not in this run)"
    sups = res.get("suppressions")
    if isinstance(sups, list) and sups:
        k = "sarif.suppression"
        objs = [s for s in sups if isinstance(s, dict)]
        states = [str(pick(s, k, "status") or "accepted") for s in objs]
        if objs and len(objs) == len(sups) and all(st == "accepted" for st in states):
            kinds = sorted({str(pick(s, k, "kind") or "") for s in objs} - {""})
            cats = [str(pick(s, k, "category") or "") for s in objs]
            status = "suppressed"
            for c in cats:
                mapped = _status_from("sarif.suppression_category", c)
                if mapped:
                    status = mapped
                    break
            label = "SARIF suppression"
            detail = ", ".join(kinds + [c for c in cats if c])
            return status, (f"{label} ({detail})" if detail else label)
        pending = sorted({st for st in states if st != "accepted"})
        return "open", ("SARIF suppression not accepted (" + ", ".join(pending) + ")")
    if base in BASELINE_STATES:
        return "open", f"SARIF baselineState {base!r}"
    return "open", ""


def suppression_facts(res: dict) -> Dict:
    """The disposition facts of a result rebuilt from an allowlist: what a secret scanner's
    redacted result keeps (a justification is free text, and free text is where a matched
    value can hide, so it is dropped)."""
    out: Dict = {}
    base = res.get("baselineState")
    if base in BASELINE_STATES:
        out["baselineState"] = base
    sups = res.get("suppressions")
    if isinstance(sups, list):
        keep = []
        for s in sups:
            if not isinstance(s, dict):
                continue
            one: Dict = {}
            if s.get("kind") in ("inSource", "external"):
                one["kind"] = s["kind"]
            if s.get("status") in ("accepted", "underReview", "rejected"):
                one["status"] = s["status"]
            cat = pick(s, "sarif.suppression", "category")
            if isinstance(cat, str) and cat in STATUS_TABLES["sarif.suppression_category"]:
                one["properties"] = {"category": cat}
            keep.append(one)
        if keep:
            out["suppressions"] = keep
    return out


def summarize(issues: Iterable[ScannerIssue]) -> Dict[str, int]:
    """Counts by status, for a pull's ledger row."""
    out: Dict[str, int] = {}
    for i in issues:
        out[i.status] = out.get(i.status, 0) + 1
    return out


def lanes_of(issues: Sequence[ScannerIssue]) -> List[str]:
    return sorted({i.lane for i in issues})
