#!/usr/bin/env python3
"""cnapp_scanner_pull.py — pull code-scanner findings from SonarQube and Snyk
(AccuKnox parity plan P1.9).

An inbound connector (``sonarqube`` / ``snyk`` in ``cnapp_connectors.INBOUND_TYPES``) reads
the operator's own scanner through the connector egress seam (``http_post``: https only,
the SSRF guard, no cross-host redirect, a byte cap per response) and returns vendor-neutral
:class:`engine.cnapp_scanner_ingest.ScannerIssue` records. The service persists them in the
SAST store (``hub/cnapp_service.PlatformService.pull_scanner_connectors``).

What a pull promises, and what it refuses to pretend:

* **Every page, under a budget.** A pull follows pages until the vendor says there are no
  more, and stops at ``MAX_PAGES`` / ``MAX_ITEMS``. Stopping early is a PARTIAL pull with
  the reason written down (``PullResult.gap``), never a silent stop: SonarQube serves at
  most the first 10,000 results of one search, and a project with more is reported as
  "read 10,000 of 12,345", not as complete.
* **A project the token cannot see is a FAILED pull, never an empty one.** SonarQube
  answers a search over a project key it does not know, or one the token may not browse,
  with 200 and zero issues; so does Snyk for a project id outside the org. Each pull
  therefore reads the project itself first (``api/components/show``, ``GET
  /orgs/{org}/projects/{id}``) and stops, failed, unless the scanner names that project.
* **A 200 that is not a result page is not a clean page.** A response without the list
  the endpoint returns (``issues`` / ``hotspots`` / ``data``) stops the pull.
* **A cursor that repeats ends the pull**, partial: a server that hands back the cursor it
  was given would otherwise be followed until the budget.
* **The server's next link is never followed as given.** Only its cursor is read, and the
  next URL is rebuilt on the connector's own origin, so a response cannot redirect the
  token to another host.
* **Coverage-gated resolution.** Only a COMPLETE FULL pull may resolve an issue the vendor
  no longer reports (the service does it). A delta, a partial or a failed pull never
  resolves anything.
* **Delta where the vendor supports it.** Snyk's issues endpoint takes ``updated_after``;
  SonarQube's ``api/issues/search`` has no updated-since filter (``createdAfter`` only, which
  would miss a status change), so every SonarQube pull is a full one, said so in the ledger.

Pure apart from the injected ``http_post``: no clock, no store, no secret store.
"""
from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from engine import cnapp_scanner_ingest as SI
from hub import cnapp_connectors as cc

#: Hard per-binding budgets for one pull. A config may not raise them.
MAX_PAGES = 200
MAX_ITEMS = 10_000
#: The largest response page read (connector seam ``max_bytes``).
MAX_PAGE_BYTES = 16 * 1024 * 1024
#: SonarQube's search window and page size (org.sonar.server.es.SearchOptions:
#: MAX_RETURNABLE_RESULTS = 10_000, MAX_PAGE_SIZE = 500; "Can return only the first %s
#: results"). Hotspots page at 100, the action's own default.
SONAR_WINDOW = 10_000
SONAR_PAGE_SIZE = 500
SONAR_HOTSPOT_PAGE_SIZE = 100
#: Snyk REST ``limit``: 10..100, a multiple of 10 (the spec's Limit parameter).
SNYK_PAGE_SIZE = 100
#: A delta pull asks for what changed since the last complete pull's START, less this
#: much, so an issue updated while that pull was running is read again rather than lost.
DELTA_SKEW_SECONDS = 300
REQUEST_TIMEOUT = 20.0
#: Notes kept per pull (a record that could not be read). The count beyond it is stated.
MAX_NOTES = 50


@dataclass
class PullResult:
    """One binding's pull. ``complete`` is the coverage gate."""
    mode: str                                   # full | delta
    issues: List[SI.ScannerIssue] = field(default_factory=list)
    complete: bool = False
    gap: str = ""                               # what was NOT read, when not complete
    failed: bool = False                        # nothing usable was read
    pages: int = 0
    notes: List[str] = field(default_factory=list)
    unread_records: int = 0                     # records on a page that became no issue

    def note(self, text: str) -> None:
        """A record that was on a page and did not become an issue. Counted always, kept
        up to MAX_NOTES: a pull of ten thousand unreadable records must say so without
        holding ten thousand strings."""
        self.unread_records += 1
        if len(self.notes) < MAX_NOTES:
            self.notes.append(text)


def binding_project(connector: cc.Connector, binding: dict) -> str:
    """The ledger key of a binding: the vendor project (and the SonarQube branch)."""
    if connector.type == "sonarqube":
        b = binding.get("branch")
        return f"{binding.get('project')}@{b}" if b else str(binding.get("project"))
    if connector.type == "semgrep":
        return str(binding.get("project"))
    return str(binding.get("project_id"))


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _url(base: str, path: str, params: List[Tuple[str, str]]) -> str:
    return f"{base}{path}?{urllib.parse.urlencode(params)}"


class _Stop(Exception):
    """A page could not be read; ``failed`` when it was the first."""


def _get(http_post, url: str, headers: Dict[str, str], secret: Optional[str]) -> dict:
    """One GET through the connector seam. Any failure is a _Stop whose text is scrubbed of
    the secret; the URL is never part of it (it carries no secret, but a short, fixed
    message is all an operator needs and all a log should hold)."""
    try:
        resp = http_post(url, method="GET", headers=headers, json_body=None, data=None,
                         timeout=REQUEST_TIMEOUT, max_bytes=MAX_PAGE_BYTES)
    except Exception as e:                              # noqa: BLE001 — the seam's refusals
        raise _Stop(cc._scrub(f"{type(e).__name__}: {e}", secret) or "request failed")
    if resp.status_code in (401, 403):
        raise _Stop(f"HTTP {resp.status_code}: the scanner refused the credential")
    if resp.status_code == 404:
        raise _Stop("HTTP 404: the project or organization was not found")
    if resp.status_code == 429:
        raise _Stop("HTTP 429: rate limited by the scanner")
    if resp.status_code != 200:
        body = cc._scrub((resp.text or "").strip()[:200], secret) or ""
        raise _Stop(f"HTTP {resp.status_code}" + (f": {body}" if body else ""))
    try:
        return json.loads(resp.text or "")
    except ValueError:
        raise _Stop("the scanner answered with something that is not JSON")


def _project_visible(connector, binding, *, http_post, secret) -> str:
    """Empty when the scanner itself names the bound project to this token; else why not.

    This is the false-clean guard of the whole pull. A search over a project the token
    cannot see is answered with an empty page, which would be a COMPLETE pull of zero
    issues: every finding previously imported for the binding would be resolved, and the
    account would read clean because a token lost a permission or a key was mistyped."""
    cfg = connector.config or {}
    base = cc.scanner_base_url(connector)
    headers = cc.scanner_headers(connector, secret)
    if connector.type == "sonarqube":
        project = str(binding.get("project"))
        params = [("component", project)]
        if binding.get("branch"):
            params.append(("branch", str(binding["branch"])))
        if cfg.get("organization"):
            params.append(("organization", str(cfg["organization"])))
        url = _url(base, "/api/components/show", params)
        kind, what = "sonarqube.component", "SonarQube"
    elif connector.type == "semgrep":
        project = str(binding.get("project"))
        slug = urllib.parse.quote(str(cfg.get("deployment_slug") or ""), safe="")
        url = _url(base, f"/api/v1/deployments/{slug}/projects/"
                         f"{urllib.parse.quote(project, safe='')}", [])
        kind, what = "semgrep.project", "Semgrep"
    else:
        project = str(binding.get("project_id"))
        org = urllib.parse.quote(str(cfg.get("org_id") or ""), safe="")
        pid = urllib.parse.quote(project, safe="")
        url = _url(base, f"/rest/orgs/{org}/projects/{pid}",
                   [("version", cc.snyk_api_version(connector))])
        kind, what = "snyk.project", "Snyk"
    try:
        payload = _get(http_post, url, headers, secret)
    except _Stop as e:
        return f"project check: {e}"
    named = SI.pick(payload, kind, "key") if isinstance(payload, dict) else None
    if not isinstance(named, str) or named != project:
        return (f"project check: {what} did not name the bound project in its answer, so "
                "an empty result could not be told from an unreadable project")
    return ""


# ── SonarQube ───────────────────────────────────────────────────────────────
def _sonar_series(connector, binding, *, hotspots: bool, http_post, secret, out: PullResult,
                  budget: List[int]) -> Tuple[bool, str]:
    """Read every page of one SonarQube search. ``(complete, gap)``."""
    cfg = connector.config or {}
    base = cc.scanner_base_url(connector)
    headers = cc.scanner_headers(connector, secret)
    project = str(binding.get("project"))
    ps = SONAR_HOTSPOT_PAGE_SIZE if hotspots else SONAR_PAGE_SIZE
    kind = "sonarqube.hotspot" if hotspots else "sonarqube.issue"
    what = "hotspots" if hotspots else "issues"
    read, total, p = 0, None, 0
    while True:
        p += 1
        if budget[0] <= 0:
            return False, f"page budget ({MAX_PAGES}) reached reading {what}: read {read}" + \
                (f" of {total}" if total is not None else "")
        if p * ps > SONAR_WINDOW:            # SonarQube refuses p * ps past its window
            return False, (f"SonarQube returns at most the first {SONAR_WINDOW} results of one "
                           f"search: read {read}" + (f" of {total}" if total is not None
                                                     else "") + f" {what}")
        if hotspots:
            params = [("project", project), ("p", str(p)), ("ps", str(ps))]
        else:
            # `componentKeys` (the documented deprecated key of `components` since 10.2,
            # accepted by 9.9 LTA, 10.x and SonarQube Cloud); VULNERABILITY = the security
            # issues (code smells and bugs are not security findings); oldest first, so an
            # issue created mid-pull lands on a later page rather than shifting this one.
            params = [("componentKeys", project), ("types", "VULNERABILITY"),
                      ("s", "CREATION_DATE"), ("asc", "true"), ("p", str(p)), ("ps", str(ps))]
        if binding.get("branch"):
            params.append(("branch", str(binding["branch"])))
        if cfg.get("organization"):
            params.append(("organization", str(cfg["organization"])))
        path = "/api/hotspots/search" if hotspots else "/api/issues/search"
        try:
            payload = _get(http_post, _url(base, path, params), headers, secret)
        except _Stop as e:
            if out.pages == 0:
                out.failed = True
            return False, f"{what} page {p}: {e}"
        budget[0] -= 1
        out.pages += 1
        if not SI.is_result_page(payload, "sonarqube.page", what):
            return False, (f"{what} page {p}: SonarQube answered 200 without {what!r}; "
                           "not read as an empty page")
        items, page_total, page_index, comps = SI.sonar_page(payload, hotspots=hotspots)
        if page_index is not None and page_index != p:
            return False, (f"{what}: asked for page {p} and SonarQube answered page "
                           f"{page_index}; stopped rather than read a page twice")
        if page_total is not None:
            total = page_total
        for rec in items:
            if len(out.issues) >= MAX_ITEMS:
                return False, (f"item budget ({MAX_ITEMS}) reached reading {what}: read "
                               f"{read}" + (f" of {total}" if total is not None else ""))
            issue, note = SI.normalize(kind, rec, project=project, components=comps)
            read += 1
            if issue is None:
                out.note(note)
                continue
            out.issues.append(issue)
        if not items:
            if total is not None and read < total:
                return False, (f"{what}: SonarQube stopped returning results at {read} of "
                               f"{total}")
            return True, ""
        if total is not None and read >= total:
            return True, ""
        if total is None and len(items) < ps:
            return True, ""


def pull_sonarqube(connector, binding, *, http_post, secret) -> PullResult:
    """Every SonarQube pull is FULL: ``api/issues/search`` has no updated-since filter."""
    out = PullResult(mode="full")
    refusal = _project_visible(connector, binding, http_post=http_post, secret=secret)
    if refusal:
        out.failed, out.gap = True, refusal
        return out
    budget = [MAX_PAGES]
    ok, gap = _sonar_series(connector, binding, hotspots=False, http_post=http_post,
                            secret=secret, out=out, budget=budget)
    gaps = [gap] if gap else []
    if (connector.config or {}).get("hotspots") and not out.failed:
        ok2, gap2 = _sonar_series(connector, binding, hotspots=True, http_post=http_post,
                                  secret=secret, out=out, budget=budget)
        ok = ok and ok2
        if gap2:
            gaps.append(gap2)
    out.complete = ok and not out.failed
    out.gap = "; ".join(gaps)
    return out


# ── Snyk ────────────────────────────────────────────────────────────────────
def pull_snyk(connector, binding, *, http_post, secret, mode: str,
              since_epoch: Optional[int] = None) -> PullResult:
    """Every page of ``GET /rest/orgs/{org_id}/issues`` for one project, one series per
    selected issue type (the ``type`` filter takes one value). ``mode == "delta"`` adds
    ``updated_after``."""
    cfg = connector.config or {}
    out = PullResult(mode=mode)
    base = cc.scanner_base_url(connector)
    headers = cc.scanner_headers(connector, secret)
    org = urllib.parse.quote(str(cfg.get("org_id") or ""), safe="")
    path = f"/rest/orgs/{org}/issues"
    project = str(binding.get("project_id"))
    types = [t for t in (cfg.get("types") or ["code", "config"]) if t in cc.SNYK_PULL_TYPES]
    refusal = _project_visible(connector, binding, http_post=http_post, secret=secret)
    if refusal or not types:
        out.failed = True
        out.gap = refusal or "no issue type this connector may pull is configured"
        return out
    pages_left = MAX_PAGES
    gaps: List[str] = []
    complete = True
    for itype in types:
        cursor: Optional[str] = None
        seen_cursors = set()
        while True:
            if pages_left <= 0:
                complete = False
                gaps.append(f"page budget ({MAX_PAGES}) reached reading {itype} issues")
                break
            params = [("version", cc.snyk_api_version(connector)),
                      ("limit", str(SNYK_PAGE_SIZE)), ("scan_item.id", project),
                      ("scan_item.type", "project"), ("type", itype)]
            if mode == "delta" and since_epoch is not None:
                params.append(("updated_after", _iso(since_epoch)))
            if cursor:
                params.append(("starting_after", cursor))
            try:
                payload = _get(http_post, _url(base, path, params), headers, secret)
            except _Stop as e:
                complete = False
                gaps.append(f"{itype} issues page {out.pages + 1}: {e}")
                if out.pages == 0:
                    out.failed = True
                break
            pages_left -= 1
            out.pages += 1
            if not SI.is_result_page(payload, "snyk.page", "items"):
                complete = False
                gaps.append(f"{itype} issues page {out.pages}: Snyk answered 200 without a "
                            "data list; not read as an empty page")
                break
            items, has_next, nxt = SI.snyk_page(payload)
            over = False
            for rec in items:
                if len(out.issues) >= MAX_ITEMS:
                    over = True
                    break
                issue, note = SI.normalize("snyk.issue", rec, project=project)
                if issue is None:
                    out.note(note)
                    continue
                out.issues.append(issue)
            if over:
                complete = False
                gaps.append(f"item budget ({MAX_ITEMS}) reached reading {itype} issues")
                break
            if not has_next:
                break
            if not nxt:
                complete = False
                gaps.append(f"{itype} issues: the next link carries no cursor MonitorCloud can "
                            "follow; stopped")
                break
            if nxt in seen_cursors or nxt == cursor:
                complete = False
                gaps.append(f"{itype} issues: Snyk returned a cursor it had already given; "
                            "stopped rather than loop")
                break
            seen_cursors.add(nxt)
            cursor = nxt
        if out.failed:
            break
    out.complete = complete and not out.failed
    out.gap = "; ".join(gaps)
    return out


#: Semgrep's findings page size: its OpenAPI allows 100..3000.
SEMGREP_PAGE_SIZE = 500


def pull_semgrep(connector, binding, *, http_post, secret) -> PullResult:
    """Every page of ``GET /api/v1/deployments/{slug}/findings?issue_type=sast&repos=<project>``
    (pages numbered from 0). Always a full pull: ``since`` filters on when a finding was
    detected, not when its status changed, so a delta would miss a fix."""
    cfg = connector.config or {}
    out = PullResult(mode="full")
    base = cc.scanner_base_url(connector)
    headers = cc.scanner_headers(connector, secret)
    slug = urllib.parse.quote(str(cfg.get("deployment_slug") or ""), safe="")
    project = str(binding.get("project"))
    refusal = _project_visible(connector, binding, http_post=http_post, secret=secret)
    if refusal:
        out.failed, out.gap = True, refusal
        return out
    gaps: List[str] = []
    complete = True
    page = 0
    while True:
        if page >= MAX_PAGES:
            complete = False
            gaps.append(f"page budget ({MAX_PAGES}) reached")
            break
        params = [("issue_type", "sast"), ("repos", project), ("page", str(page)),
                  ("page_size", str(SEMGREP_PAGE_SIZE))]
        try:
            payload = _get(http_post, _url(base, f"/api/v1/deployments/{slug}/findings",
                                           params), headers, secret)
        except _Stop as e:
            complete = False
            gaps.append(f"findings page {page}: {e}")
            if out.pages == 0:
                out.failed = True
            break
        out.pages += 1
        items = SI.pick(payload, "semgrep.page", "items") if isinstance(payload, dict) else None
        if not isinstance(items, list):
            complete = False
            gaps.append(f"findings page {page}: Semgrep answered 200 without a findings "
                        "list; not read as an empty page")
            break
        over = False
        for rec in items:
            if len(out.issues) >= MAX_ITEMS:
                over = True
                break
            issue, note = SI.normalize("semgrep.finding", rec, project=project)
            if issue is None:
                out.note(note)
                continue
            out.issues.append(issue)
        if over:
            complete = False
            gaps.append(f"item budget ({MAX_ITEMS}) reached")
            break
        if len(items) < SEMGREP_PAGE_SIZE:
            break
        page += 1
    out.complete = complete and not out.failed
    out.gap = "; ".join(gaps)
    return out


def pull_binding(connector, binding, *, http_post, secret, mode: str,
                 since_epoch: Optional[int] = None) -> PullResult:
    if connector.type == "sonarqube":
        out = pull_sonarqube(connector, binding, http_post=http_post, secret=secret)
    elif connector.type == "snyk":
        out = pull_snyk(connector, binding, http_post=http_post, secret=secret, mode=mode,
                        since_epoch=since_epoch)
    elif connector.type == "semgrep":
        out = pull_semgrep(connector, binding, http_post=http_post, secret=secret)
    else:
        raise ValueError(f"{connector.type!r} is not an inbound scanner connector")
    if out.complete and out.unread_records:
        # Every page arrived, but a record on one of them could not be read. The issue it
        # carried may be one already imported, so this pull may not resolve anything.
        out.complete = False
        out.gap = (f"{out.unread_records} record(s) on the pages read could not be read as "
                   "issues" + (f": {out.notes[0]}" if out.notes else ""))
    return out


def supports_delta(connector) -> bool:
    return connector.type == "snyk"


def pull_mode(connector, state: Optional[dict], *, now_epoch: int,
              force_full: bool = False) -> Tuple[str, Optional[int]]:
    """``(mode, since_epoch)``: full when the vendor has no delta, when asked, when there
    has never been a complete full pull or a watermark, or when the last full re-sync is
    older than ``full_sync_hours`` (default 24); a delta from the watermark otherwise."""
    if not supports_delta(connector) or force_full or not state:
        return "full", None
    wm, last_full = state.get("watermark_epoch"), state.get("last_full_epoch")
    hours = int((connector.config or {}).get("full_sync_hours") or 24)
    if wm is None or last_full is None or now_epoch - int(last_full) >= hours * 3600:
        return "full", None
    return "delta", max(0, int(wm) - DELTA_SKEW_SECONDS)


def is_due(connector, state: Optional[dict], *, now_epoch: int) -> bool:
    """A binding is due once ``pull_interval_minutes`` (default 60) have passed since its
    last attempt, so the worker may call this every tick without hammering the vendor."""
    if not state or state.get("last_attempt_epoch") is None:
        return True
    minutes = int((connector.config or {}).get("pull_interval_minutes") or 60)
    return now_epoch - int(state["last_attempt_epoch"]) >= minutes * 60
