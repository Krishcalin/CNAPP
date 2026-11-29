#!/usr/bin/env python3
"""
cnapp_connectors.py — outbound notification/ticketing connector framework for the
hosted CNAPP (Phase-2 workflow plane).

Routes findings from a scan to the OPERATOR'S OWN tools — Jira, Slack, PagerDuty,
Splunk HEC, or a generic signed webhook — under a rule engine (severity floor /
section / check glob / account glob / on-attack-path / framework). It is the
"do something about it" layer on top of the read-only scanner.

READ-ONLY ON TARGETS PRESERVED
------------------------------
A connector makes **no** AWS call against any scanned account — no
``sts:AssumeRole`` into a spoke, no mutation of a customer resource. The only
outbound is HTTP to the operator's own endpoints. The new risk surface is purely
outbound HTTP + operator secrets, contained by the invariants below.

Security invariants (load-bearing)
----------------------------------
* **Secret as a ref only** — the operator credential (Jira token, Slack bot
  token / webhook URL, PagerDuty routing key, Splunk HEC token, webhook signing
  secret) arrives ONCE on create/rotate, is handed to the injected
  ``secret_writer`` and only the returned ``secretsmanager://`` / ``ssm://`` ref
  is persisted (validated, mirroring ``cnapp_onboarding``). It is resolved to
  plaintext only transiently inside :func:`dispatch`, immediately before the send,
  and is NEVER written to the ledger (errors are scrubbed) or returned over the API
  (:func:`ConnectorStore._mask_connector` pops it → ``secret_configured`` bool).
* **Admin-only, explicit-enable, safe by default** — connectors default
  ``enabled=0``; :func:`dispatch` is a hard no-op unless enabled. A disabled rule
  OR an absent/disabled connector yields ZERO actions.
* **Injected seams, offline-testable pure core** — the renderers, request builder,
  response interpreter, and the whole rules engine perform NO I/O, NO ``now()``,
  NO http. ``http_post`` + ``secret_reader`` + an injected ``now_epoch`` clock are
  the only seams (mirroring ``assume_role_fn`` / ``client_factory`` /
  ``secret_writer``). Tests pass a fake ``http_post`` and never touch a socket.
* **Idempotent delivery** — ``UNIQUE(connector_id, dedup_key)`` + claim-then-send
  means a re-run / retry / concurrent worker never double-sends.
* **Webhook SSRF guard + byte-stable signing** — webhook URLs are https-only and
  the IMDS address is always blocked; the envelope is serialized ONCE and those
  exact bytes are both HMAC-signed and posted.

AccuKnox parity P0.1 / P0.2 (v34)
---------------------------------
Eleven more destinations, on the same render → request → interpret seams:

* ticketing — ServiceNow (Table API), Freshservice (v2), ConnectWise Manage (REST 3.0),
  GitHub Issues; plus Microsoft Teams (Workflows webhook, Adaptive Card) and email;
* SIEM — syslog over TLS (RFC 5424 + RFC 5425 framing, CEF / LEEF / JSON), QRadar
  (LEEF over the same transport), Microsoft Sentinel (Logs Ingestion API), Sumo Logic
  (HTTP source) and Elastic (document index API).

Two of them are not HTTP. Email (SMTP) and syslog get their own injected seams,
``smtp_send`` and ``syslog_send``, beside ``http_post``; both refuse plaintext (implicit
TLS or a STARTTLS the server must advertise) and judge the host with the same SSRF guard.
Every endpoint is the operator's own and comes from configuration or the secret; the only
fixed hosts are GitHub's public API default and the Entra token authority, which comes
from ``engine.cnapp_endpoints`` per sovereign environment (D16), never a literal.

Ticket STATUS can be read back (``sync_ticket_status``) for the six ticketing types. It
annotates a finding — "ticket closed, finding still present" — and never resolves one:
resolution stays coverage-gated, verified by a rescan (review R-04's doctrine).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import urllib.parse
import string
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from store.aws_state import finding_key
from store.aws_state import CONNECTOR_TYPES
from store.aws_state import _glob as _glob            # fnmatchcase; NEVER pushed into SQL
from hub.cnapp_onboarding import _RESOLVABLE_SCHEMES, SecretReader, SecretWriter

# Local copies of the two tiny aws_remediate primitives so this module stays a
# leaf (importing aws_remediate would drag the whole scanner/correlate graph in,
# defeating "offline-testable"). Kept identical in value on purpose.
_SEV_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "": 0}
#: The one list (store.aws_state.CONNECTOR_TYPES); the CHECK constraints derive from it too.
_CONNECTOR_TYPES = CONNECTOR_TYPES
_AFFECTED_CAP = 20              # truncate affected[] in a message body → "and K more"

#: Connector types that create a ticket or a record someone works. These are the types
#: whose ticket status can be read back (``sync_ticket_status``).
_TICKETING = ("sdp", "jira", "servicenow", "freshservice", "connectwise", "github")
#: Chat destinations: a message, not a record.
_CHAT = ("slack", "teams")
#: Security-analytics destinations: an event, not a message anyone reads one at a time.
_SIEM = ("splunk", "syslog", "qradar", "sentinel", "sumologic", "elastic")
#: Types delivered over SMTP and over a syslog TLS stream rather than HTTP.
_SMTP_TYPES = ("email",)
_SYSLOG_TYPES = ("syslog", "qradar")
#: P1.9: INBOUND connectors. They READ findings from the operator's own code scanner and
#: deliver nothing, so every outbound path refuses them: ``match_finding`` never routes a
#: finding to one, ``dispatch`` refuses to send, a digest never opts one in, and the
#: service will not attach a rule to one. The pull itself is hub/cnapp_scanner_pull.
INBOUND_TYPES = ("sonarqube", "snyk", "semgrep")
#: Semgrep AppSec Platform's API host (its OpenAPI's example URLs are
#: https://semgrep.dev/api/v1/...). Fixed: a Semgrep token is only ever sent to Semgrep.
SEMGREP_API_HOST = "semgrep.dev"
_SEMGREP_SLUG = re.compile(r"^[A-Za-z0-9_.\-]{1,200}$")
_SEMGREP_PROJECT = re.compile(r"^[A-Za-z0-9_.:/\-]{1,400}$")
#: Snyk's regional REST API hosts, from docs.snyk.io "Regional hosting and data
#: residency". SNYK-GOV-01 is absent on purpose: Snyk documents its web login there, not
#: its API host, and a host this product guessed would be a host it phones.
SNYK_API_HOSTS = {"us-01": "api.snyk.io", "us-02": "api.us.snyk.io",
                  "eu-01": "api.eu.snyk.io", "au-01": "api.au.snyk.io"}
#: The Snyk REST API version requested unless a connector pins one: Snyk serves the newest
#: version released on or before the requested date (the spec's own default, 2025-11-05).
SNYK_API_VERSION = "2025-11-05"
#: SonarQube Cloud's Web API, used when a sonarqube connector says ``edition: cloud`` and
#: names no base_url. A self-hosted SonarQube Server is the operator's own URL, judged by
#: the SSRF guard exactly like a Jira site.
SONARCLOUD_URL = "https://sonarcloud.io"
#: The kinds of Snyk issue a pull may import (Snyk REST ``type``). Package and license
#: issues are SCA: their CVE row is shared by every source that reports the same CVE on
#: the same resource, so one connector could not resolve it without resolving it for the
#: others. They reach MonitorCloud through ``snyk test --sarif`` or an SBOM instead.
SNYK_PULL_TYPES = ("code", "config", "secrets")
_SNYK_REFUSED_TYPES = {
    "package_vulnerability": "SCA: upload `snyk test --sarif` or `snyk sbom` instead",
    "license": "SCA: upload `snyk test --sarif` or `snyk sbom` instead",
    "cloud": "a cloud-resource finding, not a code finding (MonitorCloud scans the cloud itself)",
    "custom": "a custom rule result whose meaning MonitorCloud cannot read",
}


class _SafeMap:
    """string.Template mapping: a missing/None key renders ``<KEY>`` so a
    message-template override never raises mid-scan (mirrors aws_remediate)."""

    def __init__(self, d: Dict):
        self._d = d or {}

    def __getitem__(self, k):
        v = self._d.get(k)
        return v if v is not None else "<" + str(k).upper() + ">"


def _safe_format(tmpl: Optional[str], params: Dict) -> str:
    if not tmpl:
        return ""
    return string.Template(tmpl).safe_substitute(_SafeMap(params))


def _sev_ge(sev: str, floor: str) -> bool:
    return _SEV_ORDER.get(sev or "", 0) >= _SEV_ORDER.get(floor or "", 0)


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).isoformat().replace("+00:00", "Z")


# ═══════════════════════════════════════════════════════════════════════════════
#  Models (frozen dataclasses — pure data)
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class HttpResp:
    """The tiny injected-seam return value — exactly what interpret_response needs."""
    status_code: int
    text: str = ""


@dataclass(frozen=True)
class HttpRequest:
    """A fully-built outbound request (auth header already injected from the
    transient secret). Webhook uses ``raw_body`` (the signed bytes); others use
    ``json_body``."""
    method: str
    url: str
    headers: Dict[str, str]
    json_body: Optional[dict] = None
    raw_body: Optional[bytes] = None
    timeout: float = 8.0


@dataclass(frozen=True)
class EnrichedFinding:
    """The rule unit = a finding_catalog entry + its account + the injected
    on_attack_path bool (the 3rd input alongside the entry + account)."""
    check_id: str
    section: str
    severity: str
    status: str
    compliance: Dict[str, str]
    remediation_cmd: str
    risk: str
    impact: str
    steps: List[str]
    affected: List[str]
    count: int
    distinct: int
    account: str
    on_attack_path: bool = False


@dataclass(frozen=True)
class Connector:
    connector_id: str
    type: str
    name: str
    enabled: bool
    config: Dict            # NON-secret settings only
    secret_ref: Optional[str] = None
    created_by: Optional[str] = None
    last_test_at: Optional[int] = None
    last_test_status: Optional[str] = None
    last_test_detail: Optional[str] = None
    created_at: int = 0
    updated_at: int = 0


@dataclass(frozen=True)
class ConnectorRule:
    id: int
    connector_id: str
    name: str = ""
    enabled: bool = True
    priority: int = 100
    min_severity: str = "HIGH"
    severities: List[str] = field(default_factory=list)
    sections: List[str] = field(default_factory=list)
    check_globs: List[str] = field(default_factory=list)
    not_check_globs: List[str] = field(default_factory=list)
    account_globs: List[str] = field(default_factory=list)
    on_attack_path: Optional[bool] = None
    statuses: List[str] = field(default_factory=lambda: ["FAIL"])
    frameworks: List[str] = field(default_factory=list)
    controls: List[str] = field(default_factory=list)
    min_count: int = 0
    min_distinct: int = 0
    dedup_mode: str = "notify_once"       # notify_once | renotify
    throttle_seconds: int = 0
    renotify_on_escalation: bool = True
    notify_on_resolve: bool = False
    stop_on_match: bool = False
    connector_ids: List[str] = field(default_factory=list)   # =[connector_id]+extra
    tags: List[str] = field(default_factory=list)
    message_template: Optional[str] = None
    severity_override: Optional[str] = None
    created_by: str = ""
    created_at: int = 0
    updated_at: int = 0


@dataclass(frozen=True)
class ConnectorAction:
    """One unit of intended outbound work; collapsed per (connector_id, dedup_key)."""
    connector_id: str
    rule_id: int
    account: str
    check_id: str
    identity: str
    dedup_key: str
    fingerprint: str
    severity: str
    kind: str = "new"           # new|retry|reopened|escalated|reminder|resolved
    event_id: str = ""
    finding: Optional[EnrichedFinding] = None
    template: Optional[str] = None


@dataclass(frozen=True)
class DispatchResult:
    ok: bool
    http_status: int = 0
    external_ref: Optional[str] = None
    error: Optional[str] = None       # SCRUBBED of any secret
    detail: str = ""


@dataclass(frozen=True)
class LedgerRow:
    connector_id: str
    dedup_key: str
    account: str
    check_id: str
    rule_id: int
    state: str
    kind: str
    fingerprint: str
    first_notified_epoch: Optional[int]
    last_notified_epoch: Optional[int]
    notify_count: int
    status: str = "pending"
    id: Optional[int] = None
    finding_key: Optional[str] = None
    external_ref: Optional[str] = None


@dataclass(frozen=True)
class LedgerUpsert:
    """The delta plan()/resolve_stale return for the impure runner to persist."""
    action: ConnectorAction
    is_new: bool
    state: str
    kind: str
    fingerprint: str
    notify_epoch: int
    notify_count: int


@dataclass(frozen=True)
class RunResult:
    sent: int = 0
    suppressed: int = 0
    resolved: int = 0
    failed: int = 0
    digested: int = 0
    actions: List[ConnectorAction] = field(default_factory=list)
    results: List[DispatchResult] = field(default_factory=list)


# Injected seam contracts
HttpPost = Callable[..., HttpResp]     # http_post(url, *, headers, json_body=, data=, timeout=)
Clock = Callable[[], int]


# ═══════════════════════════════════════════════════════════════════════════════
#  Adapter: finding_catalog entry -> EnrichedFinding
# ═══════════════════════════════════════════════════════════════════════════════
def to_finding(entry: Dict, account: str, on_attack_path: bool) -> EnrichedFinding:
    """PURE. The enriched rule unit = a finding_catalog entry (verbatim) + account
    + the injected on_attack_path bool."""
    return EnrichedFinding(
        check_id=str(entry.get("check_id", "")),
        section=str(entry.get("section", "")),
        severity=str(entry.get("severity", "")),
        status=str(entry.get("status", "")),
        compliance=dict(entry.get("compliance", {}) or {}),
        remediation_cmd=str(entry.get("remediation_cmd", "") or ""),
        risk=str(entry.get("risk", "") or ""),
        impact=str(entry.get("impact", "") or ""),
        steps=list(entry.get("steps", []) or []),
        affected=list(entry.get("affected", []) or []),
        count=int(entry.get("count", 0) or 0),
        distinct=int(entry.get("distinct", 0) or 0),
        account=str(account),
        on_attack_path=bool(on_attack_path),
    )


# ═══════════════════════════════════════════════════════════════════════════════
#  Pure renderers — build the operator-tool payload (no secret, no now(), no http)
# ═══════════════════════════════════════════════════════════════════════════════
def _title(f: EnrichedFinding) -> str:
    """A one-line human title from the finding's risk (first sentence) or check id."""
    risk = (f.risk or "").strip()
    if risk:
        m = risk.split(". ")[0].strip().rstrip(".")
        if m:
            return m[:160]
    return f.check_id


def _tmpl_params(f: EnrichedFinding) -> Dict:
    return {"check_id": f.check_id, "section": f.section, "severity": f.severity,
            "account": f.account, "risk": f.risk, "impact": f.impact,
            "status": f.status, "count": f.count, "distinct": f.distinct,
            "title": _title(f)}


def _affected_lines(f: EnrichedFinding) -> Tuple[List[str], int]:
    shown = list(f.affected[:_AFFECTED_CAP])
    more = max(0, f.distinct - len(shown))
    return shown, more


def _finding_link(f: EnrichedFinding, hub_base: str) -> str:
    return (f"{hub_base.rstrip('/')}/findings/{f.check_id}?account={f.account}"
            if hub_base else "")


def _plain_lines(f: EnrichedFinding, hub_base: str = "") -> List[str]:
    """The plain-text ticket body ServiceDesk Plus has always carried, shared now by
    ServiceNow, ConnectWise and email so the four cannot drift apart."""
    shown, more = _affected_lines(f)
    lines: List[str] = []
    if f.risk:
        lines += ["RISK", f.risk, ""]
    if f.impact:
        lines += ["BUSINESS IMPACT", f.impact, ""]
    if f.steps:
        lines.append("REMEDIATION")
        lines += ["%d. %s" % (i, s) for i, s in enumerate(f.steps[:20], 1)]
        lines.append("")
    if f.remediation_cmd:
        lines += ["COMMAND", f.remediation_cmd[:1500], ""]
    lines.append("AFFECTED (%d distinct)" % f.distinct)
    lines += list(shown)
    if more:
        lines.append("... and %d more" % more)
    lines += ["", "Account: %s" % f.account, "Check: %s" % f.check_id,
              "Section: %s" % f.section,
              "On attack path: %s" % ("yes" if f.on_attack_path else "no")]
    if f.compliance:
        lines.append("Compliance: %s" % ", ".join(
            "%s %s" % (k, v) for k, v in sorted(f.compliance.items())))
    if hub_base:
        lines += ["", "Open in MonitorCloud: %s" % _finding_link(f, hub_base)]
    return lines


_JIRA_PRIORITY = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium",
                  "LOW": "Low", "INFO": "Lowest"}


def _adf_text(t: str) -> dict:
    return {"type": "paragraph", "content": [{"type": "text", "text": (t or "")[:1500]}]}


def _adf_heading(t: str) -> dict:
    return {"type": "heading", "attrs": {"level": 3},
            "content": [{"type": "text", "text": t}]}


def _jira_label(s: str) -> str:
    """Jira labels cannot contain spaces — collapse to a single token."""
    return "".join(ch if ch.isalnum() or ch in "-_.:" else "-" for ch in str(s)).strip("-")


def render_jira(connector: Connector, f: EnrichedFinding, *, template: str = None,
                fingerprint: str = "") -> dict:
    """PURE. Jira Cloud v3 create-issue body. description MUST be an ADF object
    (a plain string → 400). priority is best-effort (may be locked by the project
    scheme; the sender retries without it on that error)."""
    cfg = connector.config or {}
    project = ({"id": cfg["project_id"]} if cfg.get("project_id")
               else {"key": cfg.get("project_key", "SEC")})
    issuetype = ({"id": cfg["issue_type_id"]} if cfg.get("issue_type_id")
                 else {"name": cfg.get("issue_type", "Task")})
    shown, more = _affected_lines(f)
    content: List[dict] = []
    if f.risk:
        content += [_adf_heading("Risk"), _adf_text(f.risk)]
    if f.impact:
        content += [_adf_heading("Business impact"), _adf_text(f.impact)]
    if f.steps:
        content.append(_adf_heading("Remediation"))
        content.append({"type": "orderedList", "content": [
            {"type": "listItem", "content": [_adf_text(s)]} for s in f.steps[:20]]})
    if f.remediation_cmd:
        content.append({"type": "codeBlock", "attrs": {},
                        "content": [{"type": "text", "text": f.remediation_cmd[:1500]}]})
    if shown:
        content.append(_adf_heading(f"Affected resources ({f.distinct})"))
        items = [{"type": "listItem", "content": [_adf_text(r)]} for r in shown]
        if more:
            items.append({"type": "listItem", "content": [_adf_text(f"…and {more} more")]})
        content.append({"type": "bulletList", "content": items})
    if not content:
        content = [_adf_text(_title(f))]

    labels = ["overwatch", f"sev-{(f.severity or '').lower()}", f"acct-{_jira_label(f.account)}"]
    if f.on_attack_path:
        labels.append("attack-path")
    for fw, ctrl in (f.compliance or {}).items():
        labels.append(_jira_label(f"{fw}-{ctrl}"))
    if fingerprint:
        labels.append(f"owfp-{fingerprint[:12]}")

    sev = connector_severity(connector, f, template_override=None)
    summary = _safe_format(template, _tmpl_params(f)) if template else \
        f"[MonitorCloud] {f.check_id} · {_title(f)} (acct {f.account})"
    body = {"fields": {
        "project": project, "issuetype": issuetype,
        "summary": summary[:255],
        "description": {"type": "doc", "version": 1, "content": content},
        "labels": labels[:40],
    }}
    prio = _JIRA_PRIORITY.get(sev)
    if prio and cfg.get("set_priority", True):
        body["fields"]["priority"] = {"name": prio}
    # P0.1: custom-field mapping (customfield_NNNNN → a template, a per-severity value,
    # or a literal such as {"value": "High"} for a select list).
    if cfg.get("field_map"):
        _apply_field_map(body["fields"], cfg["field_map"], f, protected=_JIRA_PROTECTED)
    return body


_SLACK_EMOJI = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}


def _slack_field(label: str, value: str) -> dict:
    return {"type": "mrkdwn", "text": f"*{label}:*\n{(value or '—')[:1900]}"}


def render_slack(connector: Connector, f: EnrichedFinding, *, template: str = None,
                 hub_base: str = "") -> dict:
    """PURE. Block Kit body + a top-level ``text`` fallback (ALWAYS). Header is
    plain_text ≤150 chars; a section's fields ≤10, each ≤2000; section text ≤3000."""
    cfg = connector.config or {}
    emoji = _SLACK_EMOJI.get(f.severity, "⚪")
    header = f"{emoji} {f.severity} · {f.check_id}"[:150]
    shown, more = _affected_lines(f)
    aff = f"{f.distinct} resource(s)" + (f", +{more} more" if more else "")
    fields = [
        _slack_field("Section", f.section),
        _slack_field("Account", f.account),
        _slack_field("Status", f.status),
        _slack_field("On attack path", "Yes" if f.on_attack_path else "No"),
        _slack_field("Affected", aff),
    ]
    if f.compliance:
        fields.append(_slack_field("Compliance",
                                   " · ".join(f"{k} {v}" for k, v in list(f.compliance.items())[:6])))
    blocks: List[dict] = [
        {"type": "header", "text": {"type": "plain_text", "emoji": True, "text": header}},
        {"type": "section", "fields": fields[:10]},
    ]
    if f.risk:
        blocks.append({"type": "section",
                       "text": {"type": "mrkdwn", "text": f"*Risk:* {f.risk[:2900]}"}})
    if hub_base:
        url = f"{hub_base.rstrip('/')}/findings/{f.check_id}?account={f.account}"
        blocks.append({"type": "actions", "elements": [
            {"type": "button", "style": "primary",
             "text": {"type": "plain_text", "text": "View in MonitorCloud"}, "url": url}]})
    fallback = (_safe_format(template, _tmpl_params(f)) if template
                else f"{f.severity} · {f.check_id} · account {f.account}")
    body: Dict = {"text": fallback[:3000], "blocks": blocks}
    if (cfg.get("mode", "webhook") == "chat") and cfg.get("channel"):
        body["channel"] = cfg["channel"]     # chat.postMessage only; omit for webhook
    return body


_PD_SEVERITY = {"CRITICAL": "critical", "HIGH": "error", "MEDIUM": "warning",
                "LOW": "info", "INFO": "info"}


def render_pagerduty(connector: Connector, f: EnrichedFinding, *,
                     event_action: str = "trigger", template: str = None,
                     hub_base: str = "") -> dict:
    """PURE. Events API v2 enqueue body WITHOUT routing_key (injected at send).
    payload.severity is a strict lowercase enum via the map."""
    sev = connector_severity(connector, f, template_override=None)
    dedup = f"overwatch:{f.account}:{f.check_id}"
    if event_action in ("resolve", "acknowledge"):
        return {"event_action": event_action, "dedup_key": dedup}
    shown, more = _affected_lines(f)
    summary = (_safe_format(template, _tmpl_params(f)) if template
               else f"[{sev}] {f.check_id} {f.section}: {_title(f)} ({f.count} affected)")
    body = {
        "event_action": "trigger",
        "dedup_key": dedup,
        "client": "MonitorCloud CNAPP",
        "payload": {
            "summary": summary[:1024],
            "source": f"aws:{f.account}",
            "severity": _PD_SEVERITY.get(sev, "warning"),
            "component": f.section,
            "class": f.check_id,
            "group": "attack-path" if f.on_attack_path else f.account,
            "custom_details": {
                "check_id": f.check_id, "section": f.section, "status": f.status,
                "severity": f.severity, "count": f.count, "distinct": f.distinct,
                "on_attack_path": f.on_attack_path, "compliance": f.compliance,
                "remediation_cmd": f.remediation_cmd, "risk": f.risk, "impact": f.impact,
                "steps": f.steps[:20], "affected": shown,
                "affected_more": more,
            },
        },
    }
    if hub_base:
        link = f"{hub_base.rstrip('/')}/findings/{f.check_id}?account={f.account}"
        body["client_url"] = link
        body["links"] = [{"href": link, "text": "View finding in MonitorCloud"}]
    return body


_SPLUNK_SEV_NUM = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def render_splunk(connector: Connector, f: EnrichedFinding, *, template: str = None) -> dict:
    """PURE. HEC /services/collector/event envelope. No token (injected at send).
    ``time`` is OMITTED so HEC uses receipt time (avoids the ms-vs-seconds trap)."""
    cfg = connector.config or {}
    shown, more = _affected_lines(f)
    event = {
        "check_id": f.check_id, "section": f.section, "severity": f.severity,
        "severity_num": _SPLUNK_SEV_NUM.get(f.severity, 0), "status": f.status,
        "account_id": f.account, "on_attack_path": f.on_attack_path,
        "count": f.count, "distinct": f.distinct, "affected": shown, "affected_more": more,
        "compliance": f.compliance, "risk": f.risk, "impact": f.impact,
        "remediation_cmd": f.remediation_cmd, "steps": f.steps[:20],
    }
    envelope = {
        "host": "overwatch", "source": "overwatch-cnapp",
        "sourcetype": cfg.get("sourcetype", "overwatch:finding"),
        "event": event,
        # index-time fields MUST be flat scalars/strings (compliance dict stays in event)
        "fields": {"check_id": f.check_id, "severity": f.severity,
                   "account_id": f.account, "on_attack_path": str(f.on_attack_path).lower()},
    }
    if cfg.get("index"):
        envelope["index"] = cfg["index"]
    return envelope



# ── ManageEngine ServiceDesk Plus (OW2-CC-020) ───────────────────────────────
# SDP is the first connector that is NOT JSON on the wire. The v3 API takes a
# FORM-ENCODED body whose single `input_data` field carries the JSON, and it
# reports a logical failure INSIDE an HTTP 200 via response_status.status_code.
# Both facts need SDP-specific handling; getting either wrong yields a connector
# that returns 200 and creates nothing, which is exactly the failure D13 warns
# about when a vendor contract is taken on trust.
#
# On-premise and Cloud differ in auth and base path, and CON-01 (data residency,
# self-hosted) means the on-premise shape is the default here. `deployment` is an
# explicit config key rather than something inferred from the URL, because
# guessing wrong fails at delivery time rather than at configuration time.

_SDP_OK = 2000                    # v3 success; anything else is a logical failure

#: Mirrors aws_sla.DEFAULT_SLA_DAYS (OW2-AR-031). A severity absent here gets NO
#: due date rather than an invented one.
_SDP_SLA_DAYS = {"CRITICAL": 15, "HIGH": 30, "MEDIUM": 60, "LOW": 90}

_SDP_PRIORITY = {"CRITICAL": "High", "HIGH": "High", "MEDIUM": "Medium",
                 "LOW": "Low", "INFO": "Low"}


def render_sdp(connector: Connector, f: EnrichedFinding, *,
               template: str = None, hub_base: str = "",
               now_epoch: int = 0) -> dict:
    """PURE. The ``{"request": {...}}`` object SDP v3 expects inside `input_data`.

    Carries the OW2-CC-022 payload: check id, severity, affected resources,
    remediation guidance, an SLA due date and a deep link back to the finding.

    The description is PLAIN TEXT. SDP renders HTML only when the instance is
    configured for it, and a ticket full of unrendered markup is worse than one
    that is plain.
    """
    cfg = connector.config or {}
    sev = (f.severity or "").upper()
    lines = _plain_lines(f, hub_base)

    subject = (_safe_format(template, _tmpl_params(f)) if template
               else "[%s] %s - %s (%s)" % (sev or "FINDING", f.check_id,
                                           f.section, f.account))

    request: Dict[str, object] = {
        "subject": subject[:250],
        "description": "\n".join(lines),
        "priority": {"name": cfg.get("priority") or _SDP_PRIORITY.get(sev, "Medium")},
    }
    # Instance-specific lookups: only sent when the operator configured them, so
    # a default SDP install is not rejected for naming a group it does not have.
    for field, key in (("group", "group"), ("category", "category"),
                       ("subcategory", "subcategory"), ("requester", "requester"),
                       ("technician", "technician"), ("template", "sdp_template")):
        val = cfg.get(key)
        if val:
            request[field] = {"name": val}

    days = _SDP_SLA_DAYS.get(sev)
    if days is not None and now_epoch:
        # SDP wants epoch MILLISECONDS, as a string.
        request["due_by_time"] = {"value": str((int(now_epoch) + days * 86400) * 1000)}
    return {"request": request}


def render_webhook(connector: Connector, f: EnrichedFinding, *, event_id: str,
                   now_epoch: int, hub_base: str = "", type_override: str = None) -> bytes:
    """PURE + byte-stable. The MonitorCloud event envelope, serialized ONCE to minified
    sorted UTF-8 bytes — the EXACT bytes that get signed AND sent. ``event_id`` /
    ``now_epoch`` are INPUTS (never uuid()/now() inside) so a retry is idempotent
    for the receiver and golden output is deterministic."""
    link = (f"{hub_base.rstrip('/')}/findings/{f.check_id}?account={f.account}"
            if hub_base else "")
    entry = {
        "check_id": f.check_id, "section": f.section, "severity": f.severity,
        "status": f.status, "compliance": f.compliance,
        "remediation_cmd": f.remediation_cmd, "risk": f.risk, "impact": f.impact,
        "steps": f.steps, "affected": f.affected[:_AFFECTED_CAP],
        "count": f.count, "distinct": f.distinct,
    }
    envelope = {
        "specversion": "overwatch/v1",
        "id": event_id,
        "type": type_override or "overwatch.finding",
        "timestamp": _iso(now_epoch),
        "ts_epoch": int(now_epoch),
        "source": "overwatch",
        "account": f.account,
        "on_attack_path": f.on_attack_path,
        "severity": f.severity,
        "severity_rank": _SEV_ORDER.get(f.severity, 0),
        "link": link,
        "data": entry,
    }
    return json.dumps(envelope, separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False).encode("utf-8")


# ═══════════════════════════════════════════════════════════════════════════════
#  AccuKnox parity P0.1 / P0.2 — configuration validation
# ═══════════════════════════════════════════════════════════════════════════════
class ConnectorConfigError(ValueError):
    """A connector configuration that cannot work. Raised when the operator SAVES it,
    so a missing base URL is a 400 on create rather than a delivery that fails at 3am
    and is noticed a week later."""


_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_FIELD_ID = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")
_EMAIL = re.compile(r"^[^@\s,;<>\"()\[\]\\]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?"
                    r"\.[A-Za-z]{2,63}$")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                       r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_SN_TABLE = re.compile(r"^[a-z][a-z0-9_]{0,79}$")
_GH_REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_GH_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_ES_INDEX = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")
_DCR_ID = re.compile(r"^dcr-[0-9a-f]{32}$")
_SENTINEL_STREAM = re.compile(r"^Custom-[A-Za-z0-9_]{1,200}$")
_CW_PATH = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,99}$")
_SYSLOG_HOSTNAME = re.compile(r"^[!-~]{1,255}$")      # RFC 5424 HOSTNAME: PRINTUSASCII
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
#: A SonarQube project / organization key: letters, digits, '-', '_', '.', ':'.
_SONAR_KEY = re.compile(r"^[A-Za-z0-9_.:\-]{1,400}$")
_SONAR_BRANCH = re.compile(r"^[A-Za-z0-9_./\-]{1,255}$")
_SNYK_VERSION = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_AWS_ACCOUNT = re.compile(r"^\d{12}$")
#: How many (project -> account) bindings one inbound connector may carry.
MAX_SCANNER_BINDINGS = 50

#: Keys MonitorCloud writes itself; a field map that overwrote them would break the ticket
#: (project, issue type) or its de-duplication (ServiceNow's correlation id).
_JIRA_PROTECTED = ("project", "issuetype", "summary", "description")
_SN_PROTECTED = ("short_description", "description", "correlation_id",
                 "correlation_display", "impact", "urgency")


def _https_url(cfg: Dict, key: str, problems: List[str], *, required: bool = True) -> None:
    v = cfg.get(key)
    if v in (None, ""):
        if required:
            problems.append(f"{key} is required")
        return
    if not isinstance(v, str):
        problems.append(f"{key} must be a string")
        return
    p = urllib.parse.urlsplit(v)
    if p.scheme != "https" or not p.hostname:
        problems.append(f"{key} must be an https:// URL (plaintext endpoints are refused)")
        return
    if p.username or p.password:
        problems.append(f"{key} must not carry credentials; they belong in the secret")
    if p.query or p.fragment:
        problems.append(f"{key} must not carry a query string or fragment")


def _str_opt(cfg: Dict, key: str, problems: List[str], *, maxlen: int = 255,
             required: bool = False, pattern=None, what: str = "") -> None:
    v = cfg.get(key)
    if v in (None, ""):
        if required:
            problems.append(f"{key} is required")
        return
    if not isinstance(v, str) or len(v) > maxlen or "\r" in v or "\n" in v:
        problems.append(f"{key} must be a single-line string of at most {maxlen} characters")
        return
    if pattern is not None and not pattern.match(v):
        problems.append(f"{key} is not a valid {what or key}")


def _port(cfg: Dict, key: str, problems: List[str]) -> None:
    v = cfg.get(key)
    if v is None:
        return
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 65535:
        problems.append(f"{key} must be a port number between 1 and 65535")


def _check_field_map(fm, problems: List[str], *, protected: Sequence[str] = ()) -> None:
    """``field_map`` = {field_id: value}. A string value is a template over the finding
    (``${severity}``, ``${check_id}``, ``${account}``, …); ``{"by_severity": {...}}`` picks
    a value per severity and omits the field for a severity it does not name; anything
    else (a number, an object such as ``{"value": "High"}`` for a select list) is sent as
    given."""
    if fm is None:
        return
    if not isinstance(fm, dict):
        problems.append("field_map must be an object of field id -> value")
        return
    if len(fm) > 50:
        problems.append("field_map holds at most 50 fields")
    for k, v in fm.items():
        if not isinstance(k, str) or not _FIELD_ID.match(k):
            problems.append(f"field_map key {k!r} is not a field id")
            continue
        if k in protected:
            problems.append(f"field_map may not set {k!r}: MonitorCloud writes that field itself")
        if isinstance(v, dict) and "by_severity" in v:
            bs = v.get("by_severity")
            if set(v) != {"by_severity"}:
                problems.append(f"field_map[{k!r}] mixes by_severity with other keys")
            if (not isinstance(bs, dict) or not bs
                    or any(s not in _SEVERITIES for s in bs)):
                problems.append(f"field_map[{k!r}].by_severity must map one or more of "
                                f"{', '.join(_SEVERITIES)} to a value")
    try:
        if len(json.dumps(fm)) > 8000:
            problems.append("field_map is too large (at most 8,000 characters of JSON)")
    except (TypeError, ValueError):
        problems.append("field_map must be plain JSON")


def _str_list(cfg: Dict, key: str, problems: List[str], *, maxn: int, item_pattern=None,
              item_max: int = 255, required: bool = False, what: str = "") -> None:
    v = cfg.get(key)
    if v in (None, "", []):
        if required:
            problems.append(f"{key} is required")
        return
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        problems.append(f"{key} must be a list of strings")
        return
    if len(v) > maxn:
        problems.append(f"{key} holds at most {maxn} entries")
    for x in v:
        if (len(x) > item_max or "\r" in x or "\n" in x
                or (item_pattern is not None and not item_pattern.match(x))):
            problems.append(f"{key} entry {x[:80]!r} is not a valid {what or 'value'}")


def _scanner_bindings(cfg: Dict, problems: List[str], *, project_key: str,
                      project_pattern, extra: Sequence[str] = ()) -> None:
    """``bindings``: which vendor project lands on which MonitorCloud account or scope. Each
    names exactly one account (a 12-digit AWS account or a scope uid); the service checks
    at save and again at every pull that it belongs to the connector's workspace."""
    from engine import cnapp_ref
    b = cfg.get("bindings")
    if not isinstance(b, list) or not b:
        problems.append(f"bindings is required: a list of {{{project_key}, account}} that "
                        "says which project's findings land on which account")
        return
    if len(b) > MAX_SCANNER_BINDINGS:
        problems.append(f"bindings holds at most {MAX_SCANNER_BINDINGS} entries")
    seen = set()
    allowed = {project_key, "account", "target_resource", *extra}
    for i, x in enumerate(b):
        if not isinstance(x, dict):
            problems.append(f"bindings[{i}] must be an object")
            continue
        unknown = sorted(set(x) - allowed)
        if unknown:
            problems.append(f"bindings[{i}] has unknown key(s) {unknown}")
        proj, acct = x.get(project_key), x.get("account")
        if not isinstance(proj, str) or not project_pattern.match(proj):
            problems.append(f"bindings[{i}].{project_key} is not a valid project id")
        if not isinstance(acct, str) or not (_AWS_ACCOUNT.match(acct)
                                             or cnapp_ref.is_scope_uid(acct)):
            problems.append(f"bindings[{i}].account must be a 12-digit AWS account or a "
                            "scope uid")
        tr = x.get("target_resource")
        if tr is not None and (not isinstance(tr, str) or not tr or len(tr) > 2048
                               or "\n" in tr or "\r" in tr):
            problems.append(f"bindings[{i}].target_resource must be a single-line resource "
                            "id (an ARN or an image reference)")
        br = x.get("branch")
        if "branch" in extra and br is not None and (not isinstance(br, str)
                                                     or not _SONAR_BRANCH.match(br)):
            problems.append(f"bindings[{i}].branch is not a valid branch name")
        key = (proj, acct)
        if key in seen:
            problems.append(f"bindings[{i}] repeats {project_key} {proj!r} -> {acct!r}")
        seen.add(key)


def _int_range(cfg: Dict, key: str, lo: int, hi: int, problems: List[str]) -> None:
    v = cfg.get(key)
    if v is None:
        return
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        problems.append(f"{key} must be an integer between {lo} and {hi}")


def _validate_inbound(t: str, cfg: Dict, p: List[str]) -> None:
    for k in ("digest", "field_map", "template"):
        if k in cfg:
            p.append(f"{k} does not apply to an inbound connector: it reads findings from "
                     "the scanner and delivers nothing")
    _int_range(cfg, "pull_interval_minutes", 15, 1440, p)
    if t == "sonarqube":
        edition = cfg.get("edition", "server")
        if edition not in ("server", "cloud"):
            p.append("edition must be 'server' (self-hosted SonarQube Server) or 'cloud' "
                     "(SonarQube Cloud)")
        _https_url(cfg, "base_url", p, required=(edition == "server"))
        _str_opt(cfg, "organization", p, maxlen=400, required=(edition == "cloud"),
                 pattern=_SONAR_KEY, what="SonarQube organization key")
        if cfg.get("auth", "bearer") not in ("bearer", "basic"):
            p.append("auth must be 'bearer' (Authorization: Bearer <token>, SonarQube 10+ and "
                     "Cloud) or 'basic' (the token as the login, older servers)")
        if "hotspots" in cfg and not isinstance(cfg["hotspots"], bool):
            p.append("hotspots must be true or false")
        _scanner_bindings(cfg, p, project_key="project", project_pattern=_SONAR_KEY,
                          extra=("branch",))
    elif t == "semgrep":
        _str_opt(cfg, "deployment_slug", p, required=True, pattern=_SEMGREP_SLUG,
                 what="Semgrep deployment slug")
        _scanner_bindings(cfg, p, project_key="project", project_pattern=_SEMGREP_PROJECT)
    else:                                                   # snyk
        if cfg.get("region", "us-01") not in SNYK_API_HOSTS:
            p.append("region must be one of %s" % ", ".join(SNYK_API_HOSTS))
        _str_opt(cfg, "org_id", p, required=True, pattern=_GUID, what="Snyk org id (UUID)")
        _str_opt(cfg, "api_version", p, pattern=_SNYK_VERSION,
                 what="Snyk REST API version (YYYY-MM-DD)")
        if cfg.get("auth", "token") not in ("token", "bearer"):
            p.append("auth must be 'token' (a Snyk API token) or 'bearer' (an OAuth access "
                     "token)")
        types = cfg.get("types")
        if types is not None:
            if not isinstance(types, list) or not types or not all(
                    isinstance(x, str) for x in types):
                p.append("types must be a non-empty list of Snyk issue types")
            else:
                for x in types:
                    if x in _SNYK_REFUSED_TYPES:
                        p.append(f"types may not include {x!r}: {_SNYK_REFUSED_TYPES[x]}")
                    elif x not in SNYK_PULL_TYPES:
                        p.append(f"types entry {x!r} is not one of "
                                 f"{', '.join(SNYK_PULL_TYPES)}")
        _int_range(cfg, "full_sync_hours", 1, 168, p)
        _scanner_bindings(cfg, p, project_key="project_id", project_pattern=_GUID)


def validate_config(connector_type: str, config: Optional[Dict]) -> None:
    """PURE. Raise :class:`ConnectorConfigError` listing EVERY problem with a connector
    configuration, or return None.

    The six original types keep their old latitude (an empty config saves, and fails on
    delivery) so that nothing configured before this existed is refused on its next
    edit; the only rule added for them is the Jira ``field_map``. Every new type is
    validated in full."""
    t = (connector_type or "").lower()
    cfg = config or {}
    if not isinstance(cfg, dict):
        raise ConnectorConfigError("config must be an object")
    p: List[str] = []
    if "status_sync" in cfg and not isinstance(cfg["status_sync"], bool):
        p.append("status_sync must be true or false")
    if cfg.get("status_sync") and t not in _TICKETING:
        p.append(f"status_sync applies to ticketing connectors ({', '.join(_TICKETING)}), "
                 f"not {t}")
    if t == "jira":
        _check_field_map(cfg.get("field_map"), p, protected=_JIRA_PROTECTED)
    elif t == "servicenow":
        _https_url(cfg, "instance_url", p)
        _str_opt(cfg, "table", p, maxlen=80, pattern=_SN_TABLE, what="ServiceNow table name")
        auth = cfg.get("auth", "basic")
        if auth not in ("basic", "oauth"):
            p.append("auth must be 'basic' (username + password secret) or 'oauth' "
                     "(a bearer-token secret)")
        if auth == "basic":
            _str_opt(cfg, "username", p, required=True)
        for k in ("assignment_group", "caller_id", "category", "subcategory"):
            _str_opt(cfg, k, p)
        _check_field_map(cfg.get("field_map"), p, protected=_SN_PROTECTED)
    elif t == "freshservice":
        _https_url(cfg, "base_url", p)
        _str_opt(cfg, "requester_email", p, required=True, pattern=_EMAIL,
                 what="email address (Freshservice requires a requester)")
        if cfg.get("group_id") is not None and (isinstance(cfg["group_id"], bool)
                                                or not isinstance(cfg["group_id"], int)):
            p.append("group_id must be an integer")
        _str_opt(cfg, "category", p)
        _check_field_map(cfg.get("field_map"), p)
    elif t == "connectwise":
        _https_url(cfg, "site_url", p)
        api_path = cfg.get("api_path")
        if api_path is not None and (not isinstance(api_path, str) or ".." in api_path
                                     or not _CW_PATH.match(api_path)):
            p.append("api_path must be a relative path such as v4_6_release/apis/3.0")
        for k in ("company_id", "public_key", "board", "company_identifier"):
            _str_opt(cfg, k, p, required=True)
        _str_opt(cfg, "client_id", p, required=True, pattern=_GUID,
                 what="ConnectWise clientId (a GUID from the developer portal)")
        pm = cfg.get("priority_map")
        if pm is not None and (not isinstance(pm, dict)
                               or any(k not in _SEVERITIES or not isinstance(v, str)
                                      for k, v in pm.items())):
            p.append("priority_map must map severities to ConnectWise priority names")
    elif t == "github":
        _https_url(cfg, "api_url", p, required=False)
        _str_opt(cfg, "repo", p, required=True, pattern=_GH_REPO, what="owner/repository")
        _str_list(cfg, "labels", p, maxn=20, item_max=50, what="label")
        _str_list(cfg, "assignees", p, maxn=10, item_pattern=_GH_LOGIN, what="GitHub login")
    elif t == "teams":
        pass                                      # the secret IS the Workflows webhook URL
    elif t == "email":
        _str_opt(cfg, "smtp_host", p, required=True, pattern=_HOSTNAME, what="host name")
        _port(cfg, "smtp_port", p)
        sec = cfg.get("security", "starttls")
        if sec not in ("starttls", "tls"):
            p.append("security must be 'starttls' or 'tls'; plaintext SMTP is refused")
        _str_opt(cfg, "from_addr", p, required=True, pattern=_EMAIL, what="email address")
        _str_list(cfg, "to", p, maxn=50, item_pattern=_EMAIL, required=True,
                  what="email address")
        _str_opt(cfg, "username", p)
    elif t in _SYSLOG_TYPES:
        _str_opt(cfg, "host", p, required=True, pattern=_HOSTNAME, what="host name")
        _port(cfg, "port", p)
        fmt = cfg.get("format", "leef" if t == "qradar" else "cef")
        if t == "qradar" and fmt != "leef":
            p.append("a QRadar connector sends LEEF; use a syslog connector for CEF or JSON")
        elif fmt not in ("cef", "leef", "json"):
            p.append("format must be 'cef', 'leef' or 'json'")
        if cfg.get("tls") is False:
            p.append("syslog is sent over TLS only (RFC 5425); plaintext syslog is refused")
        fac = cfg.get("facility")
        if fac is not None and (isinstance(fac, bool) or not isinstance(fac, int)
                                or not 0 <= fac <= 23):
            p.append("facility must be an integer between 0 and 23")
        _str_opt(cfg, "hostname", p, pattern=_SYSLOG_HOSTNAME,
                 what="syslog HOSTNAME (printable ASCII, no spaces)")
        ca = cfg.get("ca_pem")
        if ca is not None and (not isinstance(ca, str) or len(ca) > 65536
                               or "-----BEGIN CERTIFICATE-----" not in ca):
            p.append("ca_pem must be a PEM certificate bundle")
    elif t == "sentinel":
        from engine import cnapp_endpoints
        env = cfg.get("environment", "public")
        if env not in cnapp_endpoints.names("azure"):
            p.append("environment must be one of %s"
                     % ", ".join(cnapp_endpoints.names("azure")))
        _str_opt(cfg, "tenant_id", p, required=True, pattern=_GUID, what="tenant id (GUID)")
        _str_opt(cfg, "client_id", p, required=True, pattern=_GUID,
                 what="application (client) id (GUID)")
        _https_url(cfg, "dce_endpoint", p)
        _str_opt(cfg, "dcr_immutable_id", p, required=True, pattern=_DCR_ID,
                 what="data collection rule immutable id (dcr-<32 hex>)")
        _str_opt(cfg, "stream_name", p, required=True, pattern=_SENTINEL_STREAM,
                 what="custom stream name (Custom-<name>)")
    elif t == "sumologic":
        _str_opt(cfg, "category", p, maxlen=1024)
        _str_opt(cfg, "source_name", p)
    elif t == "elastic":
        _https_url(cfg, "base_url", p)
        _str_opt(cfg, "index", p, pattern=_ES_INDEX,
                 what="index or data stream name (lower case)")
        if cfg.get("op_type", "index") not in ("index", "create"):
            p.append("op_type must be 'index' (an index or alias) or 'create' (a data stream)")
    elif t in INBOUND_TYPES:
        _validate_inbound(t, cfg, p)
    if p:
        raise ConnectorConfigError("; ".join(p))


#: P0.1/P0.2 types that cannot deliver anything without their secret: it is the endpoint
#: itself (Teams, Sumo Logic) or the only credential (the rest). Email and syslog are not
#: here: an internal relay may take mail without AUTH, and syslog authenticates the
#: SERVER with TLS. The six original types keep their old latitude.
_SECRET_REQUIRED = ("servicenow", "freshservice", "connectwise", "github", "teams",
                    "sentinel", "sumologic", "elastic", *INBOUND_TYPES)


def requires_secret(connector_type: str) -> bool:
    return (connector_type or "").lower() in _SECRET_REQUIRED


# ── field-map application (pure) ─────────────────────────────────────────────
_OMIT = object()


def _field_value(v, f: EnrichedFinding):
    if isinstance(v, str):
        return _safe_format(v, _tmpl_params(f))
    if isinstance(v, dict) and set(v) == {"by_severity"} and isinstance(v["by_severity"], dict):
        return v["by_severity"].get((f.severity or "").upper(), _OMIT)
    return v


def _apply_field_map(target: Dict, field_map, f: EnrichedFinding, *,
                     protected: Sequence[str] = ()) -> None:
    """Write the operator's field map into a payload. Protected keys are skipped here
    as well as refused at validation, because a Jira connector saved before the
    validation existed can still hold one."""
    if not isinstance(field_map, dict):
        return
    for k, v in field_map.items():
        if k in protected or not isinstance(k, str) or not _FIELD_ID.match(k):
            continue
        val = _field_value(v, f)
        if val is not _OMIT:
            target[k] = val


def _event_kind(event_action: str) -> str:
    return "overwatch.finding.resolved" if event_action == "resolve" else "overwatch.finding"


def _one_line(s: str) -> str:
    return " ".join(str(s or "").split())


# ── ServiceNow (Table API) ───────────────────────────────────────────────────
#: impact/urgency (1 high .. 3 low); ServiceNow's priority lookup turns the pair into
#: P1 (1,1) · P2 (1,2) · P3 (2,2) · P4 (2,3) · P5 (3,3).
_SN_IMPACT_URGENCY = {"CRITICAL": ("1", "1"), "HIGH": ("1", "2"), "MEDIUM": ("2", "2"),
                      "LOW": ("2", "3"), "INFO": ("3", "3")}
_SN_DESCRIPTION_CAP = 4000        # incident.description's default max_length


def _sn_table(cfg: Dict) -> str:
    t = cfg.get("table") or "incident"
    return t if _SN_TABLE.match(t) else "incident"


def render_servicenow(connector: Connector, f: EnrichedFinding, *, template: str = None,
                      hub_base: str = "") -> dict:
    """PURE. A Table API record. ``correlation_id`` carries the finding identity, so a
    ServiceNow operator can de-duplicate on it the way MonitorCloud's ledger does."""
    cfg = connector.config or {}
    sev = connector_severity(connector, f)
    impact, urgency = _SN_IMPACT_URGENCY.get(sev, ("3", "3"))
    short = (_safe_format(template, _tmpl_params(f)) if template
             else f"[MonitorCloud] {sev} {f.check_id} · {_title(f)} (acct {f.account})")
    desc = "\n".join(_plain_lines(f, hub_base))
    if len(desc) > _SN_DESCRIPTION_CAP:
        note = "\n... (truncated; the full finding is in MonitorCloud)"
        desc = desc[:_SN_DESCRIPTION_CAP - len(note)] + note
    body: Dict[str, object] = {
        "short_description": _one_line(short)[:160],
        "description": desc,
        "impact": impact, "urgency": urgency,
        "correlation_id": f"overwatch:{f.account}:{f.check_id}"[:100],
        "correlation_display": "MonitorCloud",
    }
    for key in ("assignment_group", "caller_id", "category", "subcategory"):
        if cfg.get(key):
            body[key] = str(cfg[key])
    _apply_field_map(body, cfg.get("field_map"), f, protected=_SN_PROTECTED)
    return body


# ── Freshservice (API v2) ────────────────────────────────────────────────────
_FS_PRIORITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 1}   # 4 = Urgent
_FS_STATUS_OPEN = 2


def _html_body(f: EnrichedFinding, hub_base: str = "") -> str:
    """Freshservice renders the description as HTML, so every value is escaped: a
    resource name is customer data and must not become markup in an agent's browser."""
    e = html.escape
    shown, more = _affected_lines(f)
    out: List[str] = []
    if f.risk:
        out.append(f"<h3>Risk</h3><p>{e(f.risk)}</p>")
    if f.impact:
        out.append(f"<h3>Business impact</h3><p>{e(f.impact)}</p>")
    if f.steps:
        out.append("<h3>Remediation</h3><ol>" +
                   "".join(f"<li>{e(s)}</li>" for s in f.steps[:20]) + "</ol>")
    if f.remediation_cmd:
        out.append(f"<pre>{e(f.remediation_cmd[:1500])}</pre>")
    items = "".join(f"<li>{e(r)}</li>" for r in shown)
    if more:
        items += f"<li>... and {more} more</li>"
    out.append(f"<h3>Affected ({f.distinct} distinct)</h3><ul>{items}</ul>")
    facts = [("Account", f.account), ("Check", f.check_id), ("Section", f.section),
             ("On attack path", "yes" if f.on_attack_path else "no")]
    if f.compliance:
        facts.append(("Compliance", ", ".join(f"{k} {v}" for k, v in sorted(f.compliance.items()))))
    out.append("<p>" + "<br>".join(f"<b>{e(k)}:</b> {e(v)}" for k, v in facts) + "</p>")
    link = _finding_link(f, hub_base)
    if link:
        out.append(f'<p><a href="{e(link, quote=True)}">Open in MonitorCloud</a></p>')
    return "".join(out)


def _tag(s: str) -> str:
    return _jira_label(s)[:32]


def render_freshservice(connector: Connector, f: EnrichedFinding, *, template: str = None,
                        hub_base: str = "") -> dict:
    """PURE. A v2 ticket. Freshservice requires a requester, a status and a priority."""
    cfg = connector.config or {}
    sev = connector_severity(connector, f)
    subject = (_safe_format(template, _tmpl_params(f)) if template
               else f"[MonitorCloud] {sev} {f.check_id} · {_title(f)} (acct {f.account})")
    tags = ["overwatch", _tag(f"sev-{sev.lower()}"), _tag(f"acct-{f.account}")]
    if f.on_attack_path:
        tags.append("attack-path")
    body: Dict[str, object] = {
        "subject": _one_line(subject)[:255],
        "description": _html_body(f, hub_base),
        "email": cfg.get("requester_email", ""),
        "priority": _FS_PRIORITY.get(sev, 2),
        "status": _FS_STATUS_OPEN,
        "tags": tags,
    }
    if cfg.get("group_id") is not None:
        body["group_id"] = int(cfg["group_id"])
    if cfg.get("category"):
        body["category"] = str(cfg["category"])
    custom: Dict[str, object] = {}
    _apply_field_map(custom, cfg.get("field_map"), f)
    if custom:
        body["custom_fields"] = custom
    return body


# ── ConnectWise Manage / PSA (REST 3.0) ──────────────────────────────────────
_CW_DEFAULT_PATH = "v4_6_release/apis/3.0"


def _cw_base(cfg: Dict) -> str:
    path = (cfg.get("api_path") or _CW_DEFAULT_PATH).strip("/")
    return f"{(cfg.get('site_url') or '').rstrip('/')}/{path}"


def render_connectwise(connector: Connector, f: EnrichedFinding, *, template: str = None,
                       hub_base: str = "") -> dict:
    """PURE. A service ticket. ``summary`` is limited to 100 characters by ConnectWise.
    Priority names are per-instance, so a priority is sent only when the operator mapped
    one; an unmapped severity leaves the board's default rather than inventing a name."""
    cfg = connector.config or {}
    sev = connector_severity(connector, f)
    summary = (_safe_format(template, _tmpl_params(f)) if template
               else f"[MonitorCloud] {sev} {f.check_id} acct {f.account}")
    body: Dict[str, object] = {
        "summary": _one_line(summary)[:100],
        "initialDescription": "\n".join(_plain_lines(f, hub_base)),
        "board": {"name": cfg.get("board", "")},
        "company": {"identifier": cfg.get("company_identifier", "")},
    }
    pname = (cfg.get("priority_map") or {}).get(sev)
    if pname:
        body["priority"] = {"name": pname}
    return body


# ── GitHub Issues ────────────────────────────────────────────────────────────
_GH_DEFAULT_API = "https://api.github.com"


def _gh_api(cfg: Dict) -> str:
    return (cfg.get("api_url") or _GH_DEFAULT_API).rstrip("/")


def _md_fence(text: str, lang: str = "") -> str:
    """A fenced block that the text cannot close early: the fence is one backtick longer
    than the longest backtick run inside it."""
    runs = [len(m) for m in re.findall(r"`+", text or "")]
    fence = "`" * max(3, (max(runs) + 1) if runs else 3)
    return f"{fence}{lang}\n{text}\n{fence}"


def render_github(connector: Connector, f: EnrichedFinding, *, template: str = None,
                  hub_base: str = "") -> dict:
    """PURE. An issue. Resource names and the account are customer data and go inside a
    code fence, where GitHub renders no @mention and no link: a bucket called
    ``@security-team`` must not page anyone."""
    cfg = connector.config or {}
    sev = connector_severity(connector, f)
    title = (_safe_format(template, _tmpl_params(f)) if template
             else f"[MonitorCloud] {sev} {f.check_id}: {_title(f)}")
    shown, more = _affected_lines(f)
    parts: List[str] = [f"<!-- overwatch:{f.check_id} -->",
                        f"**Severity:** {sev} · **Section:** {f.section} · "
                        f"**On attack path:** {'yes' if f.on_attack_path else 'no'}"]
    parts.append("**Account**\n" + _md_fence(f.account))
    if f.risk:
        parts.append(f"### Risk\n{f.risk}")
    if f.impact:
        parts.append(f"### Business impact\n{f.impact}")
    if f.steps:
        parts.append("### Remediation\n" + "\n".join(
            f"{i}. {s}" for i, s in enumerate(f.steps[:20], 1)))
    if f.remediation_cmd:
        parts.append(_md_fence(f.remediation_cmd[:1500], "bash"))
    aff = "\n".join(shown) + (f"\n... and {more} more" if more else "")
    parts.append(f"### Affected ({f.distinct} distinct)\n" + _md_fence(aff))
    if f.compliance:
        parts.append("**Compliance:** " + ", ".join(
            f"{k} {v}" for k, v in sorted(f.compliance.items())))
    link = _finding_link(f, hub_base)
    if link:
        parts.append(f"[Open in MonitorCloud]({link})")
    labels = ["overwatch", f"severity:{sev.lower()}"]
    if f.on_attack_path:
        labels.append("attack-path")
    labels += [str(x) for x in (cfg.get("labels") or []) if x not in labels]
    body: Dict[str, object] = {"title": _one_line(title)[:256],
                               "body": "\n\n".join(parts)[:60000], "labels": labels[:20]}
    if cfg.get("assignees"):
        body["assignees"] = list(cfg["assignees"])[:10]
    return body


# ── Microsoft Teams (Workflows webhook + Adaptive Card) ──────────────────────
def _teams_message(card_body: List[dict], actions: List[dict]) -> dict:
    card: Dict[str, object] = {"type": "AdaptiveCard", "version": "1.4", "body": card_body,
                               "msteams": {"width": "Full"}}
    if actions:
        card["actions"] = actions
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "contentUrl": None, "content": card}]}


def render_teams(connector: Connector, f: EnrichedFinding, *, template: str = None,
                 hub_base: str = "") -> dict:
    """PURE. The message shape a Teams Workflows "post to a channel when a webhook
    request is received" flow accepts. (The Office 365 connector webhooks this replaces
    are retired by Microsoft; their MessageCard format is not sent.)"""
    emoji = _SLACK_EMOJI.get(f.severity, "⚪")
    shown, more = _affected_lines(f)
    head = (_safe_format(template, _tmpl_params(f)) if template
            else f"{emoji} {f.severity} · {f.check_id}")
    facts = [{"title": "Section", "value": f.section or "—"},
             {"title": "Account", "value": f.account},
             {"title": "Status", "value": f.status},
             {"title": "On attack path", "value": "Yes" if f.on_attack_path else "No"},
             {"title": "Affected", "value": f"{f.distinct} resource(s)" +
              (f", +{more} more" if more else "")}]
    if f.compliance:
        facts.append({"title": "Compliance", "value": " · ".join(
            f"{k} {v}" for k, v in list(f.compliance.items())[:6])})
    body: List[dict] = [
        {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True,
         "text": _one_line(head)[:300]},
        {"type": "FactSet", "facts": facts}]
    if f.risk:
        body.append({"type": "TextBlock", "wrap": True, "text": f"Risk: {f.risk[:2000]}"})
    link = _finding_link(f, hub_base)
    actions = ([{"type": "Action.OpenUrl", "title": "View in MonitorCloud", "url": link}]
               if link else [])
    return _teams_message(body, actions)


# ── Email (SMTP; the message is built here, the seam only carries it) ────────
def _email_to(cfg: Dict) -> List[str]:
    to = cfg.get("to") or []
    return [to] if isinstance(to, str) else [str(x) for x in to]


def _build_email(cfg: Dict, *, subject: str, lines: List[str], event_id: str,
                 now_epoch: int, headers: Dict[str, str],
                 attachment: Optional[Tuple[str, str, bytes]] = None) -> bytes:
    """PURE + deterministic: the Date and Message-ID come from the inputs, never the
    clock or the host name, so a retry re-sends the same message. ``attachment`` is
    ``(filename, media_type, content)``; its MIME boundary is derived from the content
    rather than drawn at random, for the same reason."""
    from email.message import EmailMessage
    from email.policy import SMTP as _SMTP_POLICY
    from email.utils import formatdate
    msg = EmailMessage(policy=_SMTP_POLICY)
    msg["Subject"] = _one_line(subject)[:200]
    msg["From"] = cfg.get("from_addr", "")
    msg["To"] = ", ".join(_email_to(cfg))
    msg["Date"] = formatdate(int(now_epoch), usegmt=True)
    domain = (cfg.get("from_addr", "") or "overwatch.invalid").rsplit("@", 1)[-1]
    local = re.sub(r"[^A-Za-z0-9._-]", "", event_id or "ow") or "ow"
    msg["Message-ID"] = f"<{local}.{int(now_epoch)}@{domain}>"
    msg["Auto-Submitted"] = "auto-generated"          # RFC 3834: no auto-replies to this
    for k, v in headers.items():
        msg[k] = _one_line(v)[:200]
    msg.set_content("\n".join(lines) + "\n")
    if attachment is not None:
        fname, media_type, content = attachment
        maintype, _, subtype = (media_type or "application/octet-stream").partition("/")
        msg.add_attachment(bytes(content), maintype=maintype,
                           subtype=subtype or "octet-stream",
                           filename=re.sub(r"[^A-Za-z0-9._-]", "_", fname or "report")[:120])
        # base64 and quoted-printable bodies cannot contain "=_", so this cannot collide.
        msg.set_boundary("=_ow_" + hashlib.sha256(bytes(content)).hexdigest()[:32])
    return msg.as_bytes()


# ═══════════════════════════════════════════════════════════════════════════════
#  Report delivery (AccuKnox parity P0.6) — a rendered report as an attachment
# ═══════════════════════════════════════════════════════════════════════════════
#: Destinations that can carry a report FILE. A chat message, a SIEM event or a ticket
#: field cannot, so a schedule may only name one of these; the API refuses the rest
#: rather than sending a link nobody can open or a truncated blob.
REPORT_CARRIERS = ("email",)
#: Most relays reject messages over 10–25 MB, and base64 adds a third. A report larger
#: than this is refused with the reason, never truncated.
REPORT_ATTACHMENT_CAP = 15_000_000


def render_report_email(connector: Connector, report: Dict, *, scope_label: str,
                        template: str, event_id: str, now_epoch: int) -> bytes:
    """PURE. One email carrying one rendered report (``PlatformService.build_report``'s
    ``{content, media_type, filename, generated_at}``)."""
    cfg = connector.config or {}
    lines = [f"The scheduled MonitorCloud {template} report for {scope_label} is attached "
             f"({report.get('filename')}, generated {report.get('generated_at')}).", "",
             "Every figure in it states what it was computed over. A withheld figure "
             "shows its reason."]
    return _build_email(cfg, subject=f"[MonitorCloud] {template} report — {scope_label}",
                        lines=lines, event_id=event_id, now_epoch=now_epoch,
                        headers={"X-OverWatch-Report": template},
                        attachment=(str(report.get("filename") or "report"),
                                    str(report.get("media_type") or ""),
                                    bytes(report.get("content") or b"")))


def deliver_report(connector: Connector, report: Dict, *, secret_reader: SecretReader,
                   smtp_send: Optional[SmtpSend], now_epoch: int, event_id: str,
                   scope_label: str, template: str) -> DispatchResult:
    """Impure boundary: send one report through a carrier connector. Safe by default
    (a disabled connector sends nothing) and scrubbed like every other delivery."""
    if not connector.enabled:
        return DispatchResult(False, 0, error="connector disabled", detail="skipped")
    if connector.type not in REPORT_CARRIERS:
        return DispatchResult(False, 0, error=f"a {connector.type} connector cannot carry a "
                                              f"report file; use an email connector")
    size = len(report.get("content") or b"")
    if size > REPORT_ATTACHMENT_CAP:
        return DispatchResult(False, 0, error=f"the report is {size} bytes, over the "
                                              f"{REPORT_ATTACHMENT_CAP}-byte attachment limit. "
                                              f"Narrow its scope or download it instead")
    secret = None
    try:
        payload = render_report_email(connector, report, scope_label=scope_label,
                                      template=template, event_id=event_id,
                                      now_epoch=now_epoch)
        secret = _resolve_secret(connector, secret_reader)
        res = _deliver_non_http(connector, payload, secret, smtp_send=smtp_send,
                                syslog_send=None)
        return replace(res, error=_scrub(res.error, secret), detail=_scrub(res.detail, secret) or "")
    except Exception as e:                              # noqa: BLE001
        return DispatchResult(False, 0, error=_scrub(f"{type(e).__name__}: {e}", secret),
                              detail="report delivery error")


def render_email(connector: Connector, f: EnrichedFinding, *, event_id: str, now_epoch: int,
                 template: str = None, hub_base: str = "", event_action: str = "trigger"
                 ) -> bytes:
    """PURE. The RFC 5322 message, CRLF line endings, ready for SMTP DATA."""
    cfg = connector.config or {}
    sev = connector_severity(connector, f)
    if event_action == "resolve":
        subject = f"[MonitorCloud] RESOLVED {f.check_id} (acct {f.account})"
        lines = [f"{f.check_id} is no longer present in the latest scan of account "
                 f"{f.account}.", "",
                 "MonitorCloud closes a finding only when a rescan that covered the check no "
                 "longer sees it."]
        link = _finding_link(f, hub_base)
        if link:
            lines += ["", f"Open in MonitorCloud: {link}"]
    else:
        subject = (_safe_format(template, _tmpl_params(f)) if template
                   else f"[MonitorCloud] {sev} {f.check_id} · {_title(f)} (acct {f.account})")
        lines = _plain_lines(f, hub_base)
    return _build_email(cfg, subject=subject, lines=lines, event_id=event_id,
                        now_epoch=now_epoch,
                        headers={"X-OverWatch-Check": f.check_id,
                                 "X-OverWatch-Account": f.account,
                                 "X-OverWatch-Severity": sev})


# ── syslog over TLS: RFC 5424 header, RFC 5425 octet-counted frame ───────────
_SYSLOG_SEV = {"CRITICAL": 2, "HIGH": 3, "MEDIUM": 4, "LOW": 5, "INFO": 6}
_SIEM_SEV10 = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3, "INFO": 1}
_SYSLOG_DEFAULT_PORT = 6514           # RFC 5425
_SYSLOG_DEFAULT_FACILITY = 13         # log audit
_EVENT_VERSION = "1"                  # the overwatch/v1 event schema, not the product version
_SIEM_TEXT_CAP = 1023


def _cef_header(s) -> str:
    return str(s).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_value(s) -> str:
    return (str(s).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", "\\r").replace("\n", "\\n"))


def _leef_value(s) -> str:
    """LEEF has no escape for its delimiter, so a tab or line break inside a value is
    replaced rather than escaped; it would otherwise split the attribute."""
    return re.sub(r"[\t\r\n]+", " ", str(s))


def _finding_attrs(f: EnrichedFinding, *, event_id: str, now_epoch: int,
                   event_action: str, hub_base: str) -> List[Tuple[str, str]]:
    shown, more = _affected_lines(f)
    aff = ", ".join(shown) + (f" (+{more} more)" if more else "")
    comp = "; ".join(f"{k} {v}" for k, v in sorted((f.compliance or {}).items()))
    return [("account", f.account), ("check", f.check_id), ("section", f.section),
            ("status", f.status), ("action", event_action), ("event_id", event_id),
            ("on_path", "true" if f.on_attack_path else "false"),
            ("count", str(f.count)), ("distinct", str(f.distinct)),
            ("compliance", comp[:_SIEM_TEXT_CAP]), ("affected", aff[:_SIEM_TEXT_CAP]),
            ("link", _finding_link(f, hub_base)), ("msg", (f.risk or "")[:_SIEM_TEXT_CAP]),
            ("rt", str(int(now_epoch) * 1000))]


def cef_event(f: EnrichedFinding, *, event_id: str, now_epoch: int,
              event_action: str = "trigger", hub_base: str = "") -> str:
    """PURE. ArcSight CEF:0. Header fields escape ``\\`` and ``|``; extension values
    escape ``\\`` and ``=`` and encode line breaks, per the CEF specification."""
    sev = (f.severity or "INFO").upper()
    a = dict(_finding_attrs(f, event_id=event_id, now_epoch=now_epoch,
                            event_action=event_action, hub_base=hub_base))
    name = f"Resolved: {f.check_id}" if event_action == "resolve" else _title(f)
    ext = [("rt", a["rt"]), ("externalId", a["event_id"]), ("act", a["action"]),
           ("cat", a["section"]), ("cs1Label", "accountId"), ("cs1", a["account"]),
           ("cs2Label", "status"), ("cs2", a["status"]),
           ("cs3Label", "compliance"), ("cs3", a["compliance"]),
           ("cs4Label", "onAttackPath"), ("cs4", a["on_path"]),
           ("cs5Label", "affected"), ("cs5", a["affected"]),
           ("cs6Label", "link"), ("cs6", a["link"]),
           ("cn1Label", "distinctResources"), ("cn1", a["distinct"]),
           ("cnt", a["count"]), ("msg", a["msg"])]
    ext = [(k, v) for k, v in ext if v != ""]
    head = "|".join(_cef_header(x) for x in (
        "CEF:0", "MonitorCloud", "CNAPP", _EVENT_VERSION, f.check_id, name[:512],
        _SIEM_SEV10.get(sev, 1)))
    return head + "|" + " ".join(f"{k}={_cef_value(v)}" for k, v in ext)


def leef_event(f: EnrichedFinding, *, event_id: str, now_epoch: int,
               event_action: str = "trigger", hub_base: str = "") -> str:
    """PURE. IBM LEEF 2.0, tab-delimited (declared as ``x09`` in the header). ``devTime``
    is epoch milliseconds, which QRadar reads when no ``devTimeFormat`` is given."""
    sev = (f.severity or "INFO").upper()
    a = dict(_finding_attrs(f, event_id=event_id, now_epoch=now_epoch,
                            event_action=event_action, hub_base=hub_base))
    attrs = [("devTime", a["rt"]), ("sev", str(_SIEM_SEV10.get(sev, 1))),
             ("cat", a["section"]), ("eventAction", a["action"]),
             ("externalId", a["event_id"]), ("accountId", a["account"]),
             ("checkId", a["check"]), ("status", a["status"]),
             ("onAttackPath", a["on_path"]), ("count", a["count"]),
             ("distinctResources", a["distinct"]), ("compliance", a["compliance"]),
             ("affected", a["affected"]), ("link", a["link"]), ("msg", a["msg"])]
    attrs = [(k, v) for k, v in attrs if v != ""]
    event_id_field = re.sub(r"[^A-Za-z0-9._:-]", "_", f.check_id or "finding")
    head = f"LEEF:2.0|MonitorCloud|CNAPP|{_EVENT_VERSION}|{event_id_field}|x09|"
    return head + "\t".join(f"{k}={_leef_value(v)}" for k, v in attrs)


def syslog_frame(connector: Connector, msg: str, *, severity: str, now_epoch: int,
                 msgid: str = "finding") -> bytes:
    """PURE. ``<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG`` (RFC 5424), framed
    with RFC 5425 octet counting (``LEN SP MSG``) — the exact bytes that go on the wire."""
    cfg = connector.config or {}
    fac = cfg.get("facility", _SYSLOG_DEFAULT_FACILITY)
    pri = int(fac) * 8 + _SYSLOG_SEV.get((severity or "INFO").upper(), 6)
    host = cfg.get("hostname") or "overwatch"
    line = f"<{pri}>1 {_iso(now_epoch)} {host} overwatch - {msgid} - {msg}"
    raw = line.encode("utf-8")
    return f"{len(raw)} ".encode("ascii") + raw


def _syslog_format(connector: Connector) -> str:
    cfg = connector.config or {}
    return "leef" if connector.type == "qradar" else cfg.get("format", "cef")


def render_syslog(connector: Connector, f: EnrichedFinding, *, event_id: str, now_epoch: int,
                  event_action: str = "trigger", hub_base: str = "") -> bytes:
    fmt = _syslog_format(connector)
    if fmt == "leef":
        msg = leef_event(f, event_id=event_id, now_epoch=now_epoch,
                         event_action=event_action, hub_base=hub_base)
    elif fmt == "json":
        msg = render_webhook(connector, f, event_id=event_id, now_epoch=now_epoch,
                             hub_base=hub_base,
                             type_override=_event_kind(event_action)).decode("utf-8")
    else:
        msg = cef_event(f, event_id=event_id, now_epoch=now_epoch,
                        event_action=event_action, hub_base=hub_base)
    return syslog_frame(connector, msg, severity=f.severity, now_epoch=now_epoch,
                        msgid="finding-resolved" if event_action == "resolve" else "finding")


# ── Microsoft Sentinel (Azure Monitor Logs Ingestion API) ────────────────────
#: The custom stream every MonitorCloud record matches. The data collection rule the
#: operator deploys must declare exactly these columns (deploy/sentinel ships one, and
#: a test holds the two together); a record with a column the stream lacks is dropped
#: by Azure without an error, which is the quietest way for this connector to break.
SENTINEL_STREAM_COLUMNS: Tuple[Tuple[str, str], ...] = (
    ("TimeGenerated", "datetime"), ("EventType", "string"), ("EventId", "string"),
    ("Account", "string"), ("CheckId", "string"), ("Section", "string"),
    ("Severity", "string"), ("Status", "string"), ("OnAttackPath", "boolean"),
    ("Count", "int"), ("DistinctResources", "int"), ("Title", "string"),
    ("Risk", "string"), ("Impact", "string"), ("Remediation", "string"),
    ("Compliance", "dynamic"), ("Affected", "dynamic"), ("AffectedMore", "int"),
    ("Link", "string"), ("Details", "dynamic"),
)
_SENTINEL_API_VERSION = "2023-01-01"
#: The Logs Ingestion API's OAuth scope per sovereign cloud. Scopes are IDENTIFIERS
#: sent in the token request body, never connected to (tests/test_zero_telemetry
#: _SCOPE_IDENTIFIERS). The token AUTHORITY comes from engine.cnapp_endpoints.
_SENTINEL_SCOPES = {
    "public": "https://monitor.azure.com//.default",
    "usgov": "https://monitor.azure.us//.default",
    "china": "https://monitor.azure.cn//.default",
}


def _sentinel_record(*, now_epoch: int, event_type: str, event_id: str, account: str,
                     **cols) -> dict:
    rec = {"TimeGenerated": _iso(now_epoch), "EventType": event_type, "EventId": event_id,
           "Account": account, "CheckId": "", "Section": "", "Severity": "", "Status": "",
           "OnAttackPath": False, "Count": 0, "DistinctResources": 0, "Title": "",
           "Risk": "", "Impact": "", "Remediation": "", "Compliance": {}, "Affected": [],
           "AffectedMore": 0, "Link": "", "Details": {}}
    rec.update(cols)
    return rec


def render_sentinel(connector: Connector, f: EnrichedFinding, *, event_id: str,
                    now_epoch: int, event_action: str = "trigger", hub_base: str = ""
                    ) -> bytes:
    """PURE. The JSON ARRAY the Logs Ingestion API takes, serialized once."""
    shown, more = _affected_lines(f)
    rec = _sentinel_record(
        now_epoch=now_epoch, event_type=_event_kind(event_action), event_id=event_id,
        account=f.account, CheckId=f.check_id, Section=f.section, Severity=f.severity,
        Status=f.status, OnAttackPath=bool(f.on_attack_path), Count=int(f.count),
        DistinctResources=int(f.distinct), Title=_title(f), Risk=f.risk, Impact=f.impact,
        Remediation=f.remediation_cmd, Compliance=dict(f.compliance or {}),
        Affected=shown, AffectedMore=more, Link=_finding_link(f, hub_base))
    return json.dumps([rec], separators=(",", ":"), sort_keys=True,
                      ensure_ascii=False).encode("utf-8")


# ── Sumo Logic (HTTP Logs source) ────────────────────────────────────────────
def render_sumologic(connector: Connector, f: EnrichedFinding, *, event_id: str,
                     now_epoch: int, event_action: str = "trigger", hub_base: str = ""
                     ) -> bytes:
    """PURE. The same overwatch/v1 envelope the webhook sends, unsigned: the source's
    URL is the credential."""
    return render_webhook(connector, f, event_id=event_id, now_epoch=now_epoch,
                          hub_base=hub_base, type_override=_event_kind(event_action))


# ── Elastic (document API) ───────────────────────────────────────────────────
_ES_DEFAULT_INDEX = "overwatch-findings"


def _es_doc_id(event_id: str, fingerprint: str, event_action: str) -> str:
    """One document per delivery STATE: a retry of the same delivery writes the same id
    (idempotent), an escalation (new fingerprint) or a resolve writes a new one."""
    return f"{event_id or 'ow'}:{(fingerprint or 'na')[:12]}:{event_action}"


def render_elastic(connector: Connector, f: EnrichedFinding, *, event_id: str,
                   now_epoch: int, event_action: str = "trigger", fingerprint: str = "",
                   hub_base: str = "") -> dict:
    """PURE. An ECS-shaped document; ``event.id`` is the document id."""
    shown, more = _affected_lines(f)
    sev = (f.severity or "INFO").upper()
    return {
        "@timestamp": _iso(now_epoch),
        "message": f"{sev} {f.check_id}: {_title(f)}",
        "event": {"kind": "state", "category": ["configuration"], "type": ["info"],
                  "action": event_action, "id": _es_doc_id(event_id, fingerprint, event_action),
                  "dataset": _event_kind(event_action), "severity": _SEV_ORDER.get(sev, 0)},
        "rule": {"id": f.check_id, "name": _title(f), "category": f.section},
        "cloud": {"account": {"id": f.account}},
        "observer": {"vendor": "MonitorCloud", "product": "CNAPP"},
        "overwatch": {"check_id": f.check_id, "section": f.section, "severity": f.severity,
                      "status": f.status, "on_attack_path": bool(f.on_attack_path),
                      "count": f.count, "distinct": f.distinct, "affected": shown,
                      "affected_more": more, "compliance": dict(f.compliance or {}),
                      "risk": f.risk, "impact": f.impact,
                      "remediation_cmd": f.remediation_cmd, "steps": f.steps[:20],
                      "link": _finding_link(f, hub_base)},
    }


RENDERERS = {"jira": render_jira, "slack": render_slack, "pagerduty": render_pagerduty,
             "sdp": render_sdp,
             "splunk": render_splunk, "webhook": render_webhook,
             "servicenow": render_servicenow, "freshservice": render_freshservice,
             "connectwise": render_connectwise, "github": render_github,
             "teams": render_teams, "email": render_email,
             "syslog": render_syslog, "qradar": render_syslog,
             "sentinel": render_sentinel, "sumologic": render_sumologic,
             "elastic": render_elastic}


def connector_severity(connector: Connector, f: EnrichedFinding, *,
                       template_override=None) -> str:
    """The effective severity for priority mapping (rule severity_override wins,
    else the finding's own). Kept a function so the value is one source of truth."""
    return (template_override or f.severity or "").upper() or "INFO"


def render(connector: Connector, f: EnrichedFinding, *, template: str = None,
           event_id: str = "", now_epoch: int = 0, event_action: str = "trigger",
           fingerprint: str = "", hub_base: str = "") -> Union[dict, bytes]:
    """Dispatch on connector.type. Returns a dict for API-JSON connectors, bytes
    for the webhook (the signed envelope)."""
    t = connector.type
    if t == "jira":
        return render_jira(connector, f, template=template, fingerprint=fingerprint)
    if t == "slack":
        return render_slack(connector, f, template=template, hub_base=hub_base)
    if t == "pagerduty":
        return render_pagerduty(connector, f, event_action=event_action,
                                template=template, hub_base=hub_base)
    if t == "splunk":
        return render_splunk(connector, f, template=template)
    if t == "sdp":
        return render_sdp(connector, f, template=template, hub_base=hub_base,
                          now_epoch=now_epoch)
    if t == "webhook":
        return render_webhook(connector, f, event_id=event_id, now_epoch=now_epoch,
                              hub_base=hub_base)
    if t == "servicenow":
        return render_servicenow(connector, f, template=template, hub_base=hub_base)
    if t == "freshservice":
        return render_freshservice(connector, f, template=template, hub_base=hub_base)
    if t == "connectwise":
        return render_connectwise(connector, f, template=template, hub_base=hub_base)
    if t == "github":
        return render_github(connector, f, template=template, hub_base=hub_base)
    if t == "teams":
        return render_teams(connector, f, template=template, hub_base=hub_base)
    if t == "email":
        return render_email(connector, f, event_id=event_id, now_epoch=now_epoch,
                            template=template, hub_base=hub_base, event_action=event_action)
    if t in _SYSLOG_TYPES:
        return render_syslog(connector, f, event_id=event_id, now_epoch=now_epoch,
                             event_action=event_action, hub_base=hub_base)
    if t == "sentinel":
        return render_sentinel(connector, f, event_id=event_id, now_epoch=now_epoch,
                               event_action=event_action, hub_base=hub_base)
    if t == "sumologic":
        return render_sumologic(connector, f, event_id=event_id, now_epoch=now_epoch,
                                event_action=event_action, hub_base=hub_base)
    if t == "elastic":
        return render_elastic(connector, f, event_id=event_id, now_epoch=now_epoch,
                              event_action=event_action, fingerprint=fingerprint,
                              hub_base=hub_base)
    raise ValueError(f"unknown connector type {t!r}")


# ═══════════════════════════════════════════════════════════════════════════════
#  Request assembly (pure given the already-resolved secret) + response decode
# ═══════════════════════════════════════════════════════════════════════════════
_JSON_HDR = {"Content-Type": "application/json", "Accept": "application/json"}


def _sdp_url(cfg: Dict) -> str:
    """The v3 create-request endpoint.

    Cloud nests the portal in the path (`/app/<portal>/api/v3/requests`);
    on-premise does not. An operator who sets `base_url` to the full endpoint
    already gets it used verbatim, because instances behind a reverse proxy do
    not always match either shape.
    """
    base = (cfg.get("base_url") or "").rstrip("/")
    if base.endswith("/requests"):
        return base
    if (cfg.get("deployment") or "onprem") == "cloud":
        portal = cfg.get("portal") or "itdesk"
        return f"{base}/app/{portal}/api/v3/requests"
    return f"{base}/api/v3/requests"


def _pd_host(cfg: Dict) -> str:
    return ("https://events.eu.pagerduty.com/v2/enqueue"
            if (cfg.get("region", "us") == "eu")
            else "https://events.pagerduty.com/v2/enqueue")


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")


def _sn_auth(cfg: Dict, secret: Optional[str]) -> str:
    if cfg.get("auth") == "oauth":
        return f"Bearer {secret or ''}"
    return _basic(cfg.get("username", ""), secret or "")


def _cw_headers(cfg: Dict, secret: Optional[str]) -> Dict[str, str]:
    """ConnectWise authenticates ``<companyId>+<publicKey>:<privateKey>`` and refuses a
    request without the integrator ``clientId`` header (required since 2019)."""
    return {**_JSON_HDR,
            "Authorization": _basic(f"{cfg.get('company_id', '')}+{cfg.get('public_key', '')}",
                                    secret or ""),
            "clientId": cfg.get("client_id", "")}


def _gh_headers(secret: Optional[str]) -> Dict[str, str]:
    return {"Accept": "application/vnd.github+json", "Content-Type": "application/json",
            "Authorization": f"Bearer {secret or ''}", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "MonitorCloud-Connector/1"}


def _sentinel_ingest_url(cfg: Dict) -> str:
    dce = (cfg.get("dce_endpoint") or "").rstrip("/")
    return (f"{dce}/dataCollectionRules/{cfg.get('dcr_immutable_id', '')}/streams/"
            f"{cfg.get('stream_name', '')}?api-version={_SENTINEL_API_VERSION}")


def sentinel_token_request(cfg: Dict, client_secret: Optional[str]) -> HttpRequest:
    """PURE. The Entra client-credentials token request. The authority host comes from
    ``engine.cnapp_endpoints`` for the connection's sovereign environment, so a US
    Government workspace is never sent to the commercial authority (D16)."""
    from engine import cnapp_endpoints
    env_name = cfg.get("environment") or "public"
    host = cnapp_endpoints.get("azure", env_name).token[0]
    body = urllib.parse.urlencode({
        "client_id": cfg.get("client_id", ""), "client_secret": client_secret or "",
        "scope": _SENTINEL_SCOPES.get(env_name, _SENTINEL_SCOPES["public"]),
        "grant_type": "client_credentials"}).encode("utf-8")
    return HttpRequest("POST", f"https://{host}/{cfg.get('tenant_id', '')}/oauth2/v2.0/token",
                       {"Content-Type": "application/x-www-form-urlencoded",
                        "Accept": "application/json"}, raw_body=body)


class ConnectorAuthError(RuntimeError):
    """The destination refused the credential before any finding was sent."""


#: (connector, tenant, client, environment, sha256(secret)) -> (access token, expiry epoch).
#: Bounded; a rotated secret hashes differently and so never reuses an old token.
_TOKEN_CACHE: Dict[Tuple[str, ...], Tuple[str, int]] = {}
_TOKEN_CACHE_MAX = 256


def _sentinel_token(connector: Connector, client_secret: Optional[str], http_post: HttpPost,
                    now_epoch: int) -> str:
    cfg = connector.config or {}
    key = (connector.connector_id, str(cfg.get("tenant_id", "")), str(cfg.get("client_id", "")),
           str(cfg.get("environment") or "public"),
           hashlib.sha256((client_secret or "").encode("utf-8")).hexdigest())
    hit = _TOKEN_CACHE.get(key)
    if hit and hit[1] > int(now_epoch) + 60:
        return hit[0]
    req = sentinel_token_request(cfg, client_secret)
    resp = http_post(req.url, headers=req.headers, json_body=None, data=req.raw_body,
                     timeout=req.timeout)
    j = _try_json(resp.text) or {}
    token = j.get("access_token")
    if resp.status_code != 200 or not token:
        raise ConnectorAuthError(
            "Entra token request failed: HTTP %d %s %s" % (
                resp.status_code, j.get("error") or "",
                str(j.get("error_description") or "")[:300]))
    ttl = int(j.get("expires_in") or 0)
    if ttl > 120:
        if len(_TOKEN_CACHE) >= _TOKEN_CACHE_MAX:
            try:                      # another worker thread may have emptied it meanwhile
                _TOKEN_CACHE.pop(next(iter(_TOKEN_CACHE)), None)
            except (StopIteration, RuntimeError):
                pass
        _TOKEN_CACHE[key] = (token, int(now_epoch) + ttl)
    return token


def request_for(connector: Connector, payload: Union[dict, bytes], secret: Optional[str],
                *, event_id: str = "", now_epoch: int = 0) -> HttpRequest:
    """PURE given the resolved secret. Assemble method/url/headers/body per type,
    building the auth header HERE from the transient secret (never logged)."""
    t, cfg = connector.type, (connector.config or {})
    if t == "jira":
        site = cfg.get("site", "").rstrip("/")
        email = cfg.get("email", "")
        token = secret or ""
        basic = base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
        return HttpRequest("POST", f"{site}/rest/api/3/issue",
                           {**_JSON_HDR, "Authorization": f"Basic {basic}"},
                           json_body=payload)
    if t == "slack":
        if cfg.get("mode", "webhook") == "chat":
            return HttpRequest("POST", "https://slack.com/api/chat.postMessage",
                               {**_JSON_HDR, "Authorization": f"Bearer {secret or ''}"},
                               json_body=payload)
        # webhook mode: the secret IS the full hooks.slack.com URL
        return HttpRequest("POST", secret or "", dict(_JSON_HDR), json_body=payload)
    if t == "pagerduty":
        body = dict(payload) if isinstance(payload, dict) else {}
        body["routing_key"] = secret or ""     # auth lives in the BODY, not a header
        return HttpRequest("POST", _pd_host(cfg), {"Content-Type": "application/json"},
                           json_body=body)
    if t == "splunk":
        scheme = cfg.get("scheme", "https")
        host = cfg.get("host", "")
        port = cfg.get("port", 8088)
        url = f"{scheme}://{host}:{port}/services/collector/event"
        return HttpRequest("POST", url,
                           {"Content-Type": "application/json",
                            "Authorization": f"Splunk {secret or ''}"},
                           json_body=payload)
    if t == "sdp":
        # SDP v3 is form-encoded: the whole JSON goes in ONE field named
        # input_data. Sending it as a JSON body returns 200 and creates nothing,
        # which is the quietest possible way for this connector to be broken.
        body = urllib.parse.urlencode(
            {"input_data": json.dumps(payload, separators=(",", ":"))}
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            # Without the vendor Accept header SDP may answer with an older
            # schema, so it is not optional.
            "Accept": "application/vnd.manageengine.sdp.v3+json",
        }
        if (cfg.get("deployment") or "onprem") == "cloud":
            # Cloud: OAuth bearer issued by Zoho Accounts.
            headers["Authorization"] = f"Zoho-oauthtoken {secret or ''}"
        else:
            # On-premise: a static technician authtoken in its own header. This
            # is the default because CON-01 puts this deployment self-hosted.
            headers["authtoken"] = secret or ""
        return HttpRequest("POST", _sdp_url(cfg), headers, raw_body=body)
    if t == "webhook":
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "MonitorCloud-Connector/1"}
        if secret:
            ts = str(int(now_epoch))
            wid = event_id or hashlib.sha1(raw).hexdigest()[:24]
            key = secret.encode("utf-8")
            signed_content = f"{wid}.{ts}.".encode("utf-8") + raw
            sig = base64.b64encode(hmac.new(key, signed_content, hashlib.sha256).digest()).decode()
            gh = hmac.new(key, raw, hashlib.sha256).hexdigest()
            headers.update({"webhook-id": wid, "webhook-timestamp": ts,
                            "webhook-signature": f"v1,{sig}",
                            "X-Hub-Signature-256": f"sha256={gh}"})
        return HttpRequest("POST", cfg.get("url", ""), headers, raw_body=raw)
    if t == "servicenow":
        url = f"{(cfg.get('instance_url') or '').rstrip('/')}/api/now/table/{_sn_table(cfg)}"
        return HttpRequest("POST", url, {**_JSON_HDR, "Authorization": _sn_auth(cfg, secret)},
                           json_body=payload)
    if t == "freshservice":
        # Freshservice takes the API key as the basic-auth USER with any password.
        return HttpRequest("POST", f"{(cfg.get('base_url') or '').rstrip('/')}/api/v2/tickets",
                           {**_JSON_HDR, "Authorization": _basic(secret or "", "X")},
                           json_body=payload)
    if t == "connectwise":
        return HttpRequest("POST", f"{_cw_base(cfg)}/service/tickets",
                           _cw_headers(cfg, secret), json_body=payload)
    if t == "github":
        return HttpRequest("POST", f"{_gh_api(cfg)}/repos/{cfg.get('repo', '')}/issues",
                           _gh_headers(secret), json_body=payload)
    if t == "teams":
        # The secret IS the Workflows webhook URL (it carries its own signature).
        return HttpRequest("POST", secret or "", dict(_JSON_HDR), json_body=payload)
    if t == "sentinel":
        # ``secret`` here is the ACCESS TOKEN: dispatch exchanged the client secret for
        # it (sentinel_token_request) before calling this.
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return HttpRequest("POST", _sentinel_ingest_url(cfg),
                           {"Content-Type": "application/json",
                            "Authorization": f"Bearer {secret or ''}"}, raw_body=raw)
    if t == "sumologic":
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json",
                   "X-Sumo-Category": _one_line(cfg.get("category") or "security/overwatch"),
                   "X-Sumo-Name": _one_line(cfg.get("source_name") or "overwatch"),
                   "X-Sumo-Host": "overwatch"}
        return HttpRequest("POST", secret or "", headers, raw_body=raw)   # the URL is the secret
    if t == "elastic":
        op = "_create" if cfg.get("op_type") == "create" else "_doc"
        doc_id = urllib.parse.quote(str(((payload or {}).get("event") or {}).get("id", "")),
                                    safe="")
        index = cfg.get("index") or _ES_DEFAULT_INDEX
        url = f"{(cfg.get('base_url') or '').rstrip('/')}/{index}/{op}/{doc_id}"
        return HttpRequest("PUT", url, {**_JSON_HDR, "Authorization": f"ApiKey {secret or ''}"},
                           json_body=payload)
    raise ValueError(f"unknown connector type {t!r}")


def _try_json(text: str) -> Optional[dict]:
    try:
        v = json.loads(text or "")
        return v if isinstance(v, dict) else None
    except (ValueError, TypeError):
        return None


def interpret_response(connector: Connector, resp: HttpResp) -> DispatchResult:
    """PURE per-type success/error decode."""
    t, cfg = connector.type, (connector.config or {})
    sc, text = resp.status_code, resp.text or ""
    if t == "jira":
        if sc == 201:
            j = _try_json(text) or {}
            key = j.get("key")
            ref = key
            site = cfg.get("site", "").rstrip("/")
            detail = f"{site}/browse/{key}" if (site and key) else (key or "created")
            return DispatchResult(True, sc, external_ref=ref, detail=detail)
        j = _try_json(text) or {}
        msgs = j.get("errorMessages") or list((j.get("errors") or {}).values())
        return DispatchResult(False, sc, error="; ".join(str(m) for m in msgs) or f"HTTP {sc}")
    if t == "slack":
        if cfg.get("mode", "webhook") == "chat":
            j = _try_json(text) or {}
            if sc == 200 and j.get("ok") is True:
                return DispatchResult(True, sc, external_ref=f"{j.get('channel')}:{j.get('ts')}")
            return DispatchResult(False, sc, error=str(j.get("error") or f"HTTP {sc}"))
        # webhook: real HTTP status + literal 'ok' body
        if sc == 200 and text.strip() == "ok":
            return DispatchResult(True, sc, detail="ok")
        return DispatchResult(False, sc, error=(text.strip() or f"HTTP {sc}"))
    if t == "sdp":
        # A logical failure arrives INSIDE an HTTP 200: response_status.status_code
        # is 2000 on success and something else otherwise. Trusting the HTTP status
        # alone would record every rejected ticket as delivered.
        j = _try_json(text) or {}
        st = j.get("response_status") or {}
        if isinstance(st, list):                      # some builds wrap it in a list
            st = st[0] if st else {}
        code = st.get("status_code")
        if sc in (200, 201) and code == _SDP_OK:
            req = j.get("request") or {}
            rid = str(req.get("id") or "")
            base = (cfg.get("base_url") or "").rstrip("/")
            detail = (f"{base}/WorkOrder.do?woMode=viewWO&woID={rid}"
                      if (base and rid) else (rid or "created"))
            return DispatchResult(True, sc, external_ref=rid or None, detail=detail)
        msgs = []
        for m in (st.get("messages") or []):
            if isinstance(m, dict):
                msgs.append(str(m.get("message") or m.get("field") or m))
            else:
                msgs.append(str(m))
        err = "; ".join(msgs) or st.get("status") or f"HTTP {sc}"
        if code is not None:
            err = f"SDP {code}: {err}"
        return DispatchResult(False, sc, error=err)
    if t == "pagerduty":
        j = _try_json(text) or {}
        if sc == 202 and j.get("status") == "success":
            return DispatchResult(True, sc, external_ref=j.get("dedup_key"))
        errs = j.get("errors") or []
        return DispatchResult(False, sc, error="; ".join(str(e) for e in errs) or
                              str(j.get("message") or f"HTTP {sc}"))
    if t == "splunk":
        j = _try_json(text) or {}
        if sc == 200 and j.get("code") == 0:
            return DispatchResult(True, sc, detail="Success")
        return DispatchResult(False, sc, error=str(j.get("text") or f"HTTP {sc}") +
                              (f" (code {j.get('code')})" if j.get("code") is not None else ""))
    if t == "webhook":
        if 200 <= sc < 300:
            return DispatchResult(True, sc, detail="delivered")
        return DispatchResult(False, sc, error=(text.strip()[:200] or f"HTTP {sc}"))
    if t == "servicenow":
        j = _try_json(text) or {}
        r = j.get("result") if isinstance(j.get("result"), dict) else {}
        if sc in (200, 201) and r.get("sys_id"):
            sys_id, number = str(r["sys_id"]), str(r.get("number") or r["sys_id"])
            base = (cfg.get("instance_url") or "").rstrip("/")
            url = (f"{base}/nav_to.do?uri=" +
                   urllib.parse.quote(f"{_sn_table(cfg)}.do?sys_id={sys_id}", safe="")
                   if base else "")
            return DispatchResult(True, sc, external_ref=sys_id,
                                  detail=f"{number} {url}".strip())
        e = j.get("error") if isinstance(j.get("error"), dict) else {}
        msg = "; ".join(str(x) for x in (e.get("message"), e.get("detail")) if x)
        return DispatchResult(False, sc, error=msg or f"HTTP {sc}")
    if t == "freshservice":
        j = _try_json(text) or {}
        tk = j.get("ticket") if isinstance(j.get("ticket"), dict) else {}
        if sc == 201 and tk.get("id") is not None:
            tid = str(tk["id"])
            base = (cfg.get("base_url") or "").rstrip("/")
            return DispatchResult(True, sc, external_ref=tid,
                                  detail=f"{base}/helpdesk/tickets/{tid}" if base else tid)
        errs = [f"{x.get('field', '')}: {x.get('message', '')}".strip(": ")
                for x in (j.get("errors") or []) if isinstance(x, dict)]
        msg = "; ".join([str(j.get("description") or j.get("message") or "")] + errs).strip("; ")
        return DispatchResult(False, sc, error=msg or f"HTTP {sc}")
    if t == "connectwise":
        j = _try_json(text) or {}
        if sc in (200, 201) and j.get("id") is not None:
            return DispatchResult(True, sc, external_ref=str(j["id"]),
                                  detail=f"ticket #{j['id']}")
        errs = [str(x.get("message") or x.get("code") or "")
                for x in (j.get("errors") or []) if isinstance(x, dict)]
        msg = "; ".join([str(j.get("message") or j.get("code") or "")] + errs).strip("; ")
        return DispatchResult(False, sc, error=msg or f"HTTP {sc}")
    if t == "github":
        j = _try_json(text) or {}
        if sc == 201 and j.get("number") is not None:
            return DispatchResult(True, sc, external_ref=str(j["number"]),
                                  detail=str(j.get("html_url") or f"#{j['number']}"))
        if sc == 410:
            return DispatchResult(False, sc, error="issues are disabled on this repository")
        errs = [str(x.get("message") or x.get("code") or "")
                for x in (j.get("errors") or []) if isinstance(x, dict)]
        msg = "; ".join([str(j.get("message") or "")] + errs).strip("; ")
        return DispatchResult(False, sc, error=msg or f"HTTP {sc}")
    if t == "teams":
        # A Workflows webhook answers 202 Accepted. The retired Office 365 connector
        # answered 200 "1", and reported some failures INSIDE a 200 as text -- so a
        # 200 counts only with an empty body or that literal "1".
        body = text.strip()
        if sc == 202 or (sc == 200 and body in ("", "1")):
            return DispatchResult(True, sc, detail="accepted by the Teams workflow")
        return DispatchResult(False, sc, error=body[:200] or f"HTTP {sc}")
    if t == "sentinel":
        if sc in (200, 204):
            return DispatchResult(True, sc, detail="accepted by the Logs Ingestion API")
        j = _try_json(text) or {}
        e = j.get("error") if isinstance(j.get("error"), dict) else {}
        msg = ": ".join(str(x) for x in (e.get("code"), e.get("message")) if x)
        return DispatchResult(False, sc, error=msg or text.strip()[:200] or f"HTTP {sc}")
    if t == "sumologic":
        if 200 <= sc < 300:
            return DispatchResult(True, sc, detail="accepted by the Sumo Logic source")
        return DispatchResult(False, sc, error=text.strip()[:200] or f"HTTP {sc}")
    if t == "elastic":
        j = _try_json(text) or {}
        if sc in (200, 201) and j.get("result") in ("created", "updated"):
            return DispatchResult(True, sc, external_ref=j.get("_id"), detail=j["result"])
        if sc == 409 and "version_conflict_engine_exception" in text:
            # op_type=create on a document id already written: the delivery landed
            # before (the retry case), which is exactly what the deterministic id is for.
            return DispatchResult(True, sc, detail="already indexed (idempotent create)")
        e = j.get("error") if isinstance(j.get("error"), dict) else {}
        msg = ": ".join(str(x) for x in (e.get("type"), e.get("reason")) if x)
        return DispatchResult(False, sc, error=msg or text.strip()[:200] or f"HTTP {sc}")
    return DispatchResult(False, sc, error=f"unknown connector type {connector.type!r}")


# ═══════════════════════════════════════════════════════════════════════════════
#  Injected outbound seam + secret helpers
# ═══════════════════════════════════════════════════════════════════════════════
def store_secret(connector_id: str, plaintext: str, *, secret_writer: SecretWriter) -> str:
    """Write path mirroring init_onboarding's ExternalId flow: hand the one-time
    plaintext to the injected secret_writer, validate the returned ref against
    ``_RESOLVABLE_SCHEMES`` (else raise), return ONLY the ref. Plaintext is never
    persisted/logged/returned."""
    if not plaintext:
        raise ValueError("empty secret")
    # A connector credential is always a long token/URL. Rejecting sub-8-char
    # values keeps a pathologically short secret from ever being persisted (and so
    # from slipping past _scrub, which would otherwise have to over-redact common
    # short substrings out of every error string).
    if len(plaintext) < 8:
        raise ValueError("secret too short. Connector credentials are long tokens (min 8 chars)")
    ref = secret_writer(connector_id, plaintext)
    if not ref or not str(ref).startswith(_RESOLVABLE_SCHEMES):
        raise ValueError(
            f"secret_writer must return a resolvable {_RESOLVABLE_SCHEMES} reference")
    return ref


def _scrub(text: Optional[str], *secrets: Optional[str]) -> Optional[str]:
    """Remove ANY resolved secret substring from a string before it is persisted /
    surfaced. Load-bearing: an operator tool can echo the token in a 4xx body. No
    length gate — a redacted (even over-redacted) message always beats a leaked
    credential; store_secret already guarantees secrets are long."""
    if text is None:
        return None
    out = str(text)
    for s in secrets:
        if s:
            out = out.replace(s, "***")
    return out


#: Operator opt-in: host names a connector may reach although they resolve to a PRIVATE
#: address -- a Jira or ServiceDesk Plus inside the corporate network. Comma-separated,
#: exact host names. Without it every private destination is refused, which is right for
#: a hub serving several tenants and would silently break a single-tenant hub whose
#: ticketing system is internal. It never opens loopback, link-local (where the cloud
#: metadata services live), multicast, unspecified or a metadata name.
PRIVATE_HOSTS_ENV = "CNAPP_CONNECTOR_PRIVATE_HOSTS"
_METADATA_HOSTS = ("metadata.google.internal", "metadata.goog", "metadata", "localhost")
_AWS_IMDS_V6 = "fd00:ec2::254"


def _private_hosts() -> set:
    import os
    raw = os.environ.get(PRIVATE_HOSTS_ENV, "")
    return {h.strip().lower().rstrip(".") for h in raw.split(",") if h.strip()}


def _embedded_v4(ip) -> list:
    """The IPv4 addresses an IPv6 address delivers to (mapped, 6to4, Teredo, NAT64 and
    IPv4-compatible), as aws_layer_fetch judges them."""
    import ipaddress
    if ip.version != 6:
        return []
    out = [v for v in (ip.ipv4_mapped, ip.sixtofour, *(ip.teredo or ())) if v is not None]
    if ip in ipaddress.IPv6Network("64:ff9b::/96") or int(ip) >> 32 == 0:
        out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def _never_reachable(ip) -> bool:
    """Never a connector destination, whatever the operator vouches for."""
    from engine import aws_layer_fetch
    if (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast
            or str(ip) in (aws_layer_fetch.ALIBABA_IMDS, _AWS_IMDS_V6)):
        return True
    return any(_never_reachable(v4) for v4 in _embedded_v4(ip))


def _is_blocked_host(host: str) -> bool:
    """Block SSRF to internal targets (review R-58).

    The guard used to refuse only the literal IMDS address and ``169.254.*``, so
    ``fd00:ec2::254``, ``::ffff:169.254.169.254``, ``100.100.100.200`` (Alibaba's metadata
    service), RFC1918 and loopback all reached the socket. Now:

      * the host is judged by the same rule as the registry egress seam
        (``aws_layer_fetch.is_ssrf_target`` / ``ip_refused``): anything not globally
        routable, in any literal encoding, with IPv4 carried inside IPv6 unwrapped;
      * a DNS name is RESOLVED and every address it resolves to is judged, so a public
        name pointing at a private address is caught too;
      * a host listed in ``CNAPP_CONNECTOR_PRIVATE_HOSTS`` may resolve to a private
        address, but never to a loopback, link-local or metadata one.

    A name that does not resolve is not blocked: the request itself fails and nothing
    leaks. (A name resolved here and again by urllib can in principle answer differently;
    that DNS-rebinding window is not closed by this guard.)"""
    import ipaddress
    import socket
    from engine import aws_layer_fetch
    raw = (host or "").strip()
    h = raw.strip("[]").lower().rstrip(".")
    if not h or h in _METADATA_HOSTS or h.endswith(".localhost"):
        return True
    vouched = h in _private_hosts()
    if not vouched and aws_layer_fetch.is_ssrf_target(raw):
        return True
    candidates = set()
    try:
        candidates.add(ipaddress.ip_address(h))          # a literal IPv4/IPv6
    except ValueError:
        try:
            infos = socket.getaddrinfo(h, None)
        except Exception:
            return False      # cannot resolve: the request itself will fail — nothing to leak
        for info in infos:
            try:
                candidates.add(ipaddress.ip_address(str(info[4][0]).split("%")[0]))
            except ValueError:
                return True   # an address we cannot judge is never a destination
    for ip in candidates:
        if _never_reachable(ip):
            return True
        if not vouched and aws_layer_fetch.ip_refused(ip):
            return True
    return False


def default_http_post(url: str, *, headers: Dict[str, str], json_body: dict = None,
                      data: bytes = None, timeout: float = 8.0, method: str = "POST",
                      max_bytes: Optional[int] = None) -> HttpResp:
    """Production impl over urllib (no new dep). Enforces the webhook/any SSRF
    guard (https-only, blocks the IMDS address, no cross-host 3xx follow). ``method``
    defaults to POST (every real send); the harmless Jira connectivity test needs a
    GET (/myself), so the seam carries the verb. Imported lazily; never touched by
    offline tests.

    ``max_bytes`` (P1.9): a response larger than this raises rather than being read
    whole. The inbound scanner pull passes it, because its responses are the vendor's
    pages and a page that never ends must not be held in memory."""
    import urllib.request
    import urllib.error
    from urllib.parse import urlparse

    p = urlparse(url)
    if p.scheme != "https":
        raise ValueError("connector endpoints must be https")
    if _is_blocked_host(p.hostname or ""):
        raise ValueError("blocked endpoint host (internal, link-local or instance metadata; "
                         f"an internal ticketing host can be allowed via {PRIVATE_HOSTS_ENV})")

    body = data if data is not None else (
        json.dumps(json_body).encode("utf-8") if json_body is not None else None)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)

    _DEFAULT_MAX_BODY = 1 << 20      # 1 MiB: read when the caller names no cap
    class _NoCrossHost(urllib.request.HTTPRedirectHandler):
        # never follow a 3xx to another host — that would leak the signed body+sig
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            np = urlparse(newurl)
            if np.scheme != "https" or _is_blocked_host(np.hostname or ""):
                return None
            if (np.hostname or "").lower() != (urlparse(req.full_url).hostname or "").lower():
                return None
            return super().redirect_request(req, fp, code, msg, hdrs, newurl)

    opener = urllib.request.build_opener(_NoCrossHost())
    try:
        with opener.open(req, timeout=timeout) as r:
            if max_bytes is not None:
                body = r.read(int(max_bytes) + 1)
                if len(body) > int(max_bytes):
                    raise ValueError(f"response larger than {int(max_bytes)} bytes; refused")
                return HttpResp(r.status, body.decode("utf-8", "replace"))
            # No caller's cap is still a cap. The endpoint is a tenant's choice, and an
            # endless or multi-gigabyte body was buffered whole (adversarial review
            # 2026-11-22). What the hub reads from a delivery is a status and a short
            # acknowledgement; the rest is dropped, not refused, so a chatty endpoint
            # still counts as delivered.
            return HttpResp(r.status, r.read(_DEFAULT_MAX_BODY).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:        # 4xx/5xx carry a useful body
        try:
            txt = e.read(int(max_bytes) if max_bytes is not None
                         else _DEFAULT_MAX_BODY).decode("utf-8", "replace")
        except Exception:
            txt = ""
        return HttpResp(e.code, txt)


#: smtp_send(*, host, port, security, username, password, from_addr, to_addrs, message,
#:           timeout) -> {refused_address: reason}; raises on a transport failure.
SmtpSend = Callable[..., Dict[str, str]]
#: syslog_send(*, host, port, frames, ca_pem, timeout) -> bytes written; raises on failure.
SyslogSend = Callable[..., int]


def _tls_context(ca_pem: Optional[str] = None):
    """A verifying TLS client context (hostname + chain); an operator CA bundle replaces
    the system store for an internal collector, it never disables verification."""
    import ssl
    ctx = ssl.create_default_context(cadata=ca_pem) if ca_pem else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def default_smtp_send(*, host: str, port: int, security: str, username: Optional[str],
                      password: Optional[str], from_addr: str, to_addrs: List[str],
                      message: bytes, timeout: float = 10.0) -> Dict[str, str]:
    """Production SMTP seam. TLS is mandatory: ``tls`` is implicit TLS (465) and
    ``starttls`` upgrades the session and FAILS if the server does not advertise
    STARTTLS (smtplib raises), so a stripped STARTTLS never degrades to plaintext. The
    credential is sent only after the upgrade. The host is judged by the connector
    SSRF guard first. Never touched by offline tests."""
    import smtplib
    if security not in ("tls", "starttls"):
        raise ValueError("plaintext SMTP is refused")
    if _is_blocked_host(host):
        raise ValueError("blocked SMTP host (internal, link-local or instance metadata; "
                         f"an internal relay can be allowed via {PRIVATE_HOSTS_ENV})")
    ctx = _tls_context()
    if security == "tls":
        client = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx)
    else:
        client = smtplib.SMTP(host, port, timeout=timeout)
    try:
        if security == "starttls":
            client.ehlo()
            client.starttls(context=ctx)
            client.ehlo()
        if username:
            client.login(username, password or "")
        refused = client.sendmail(from_addr, to_addrs, message)
        return {str(k): str(v) for k, v in (refused or {}).items()}
    finally:
        try:
            client.quit()
        except Exception:                              # noqa: BLE001
            pass


def default_syslog_send(*, host: str, port: int, frames: List[bytes],
                        ca_pem: Optional[str] = None, timeout: float = 8.0) -> int:
    """Production syslog-over-TLS seam (RFC 5425). The frames are written to a verified
    TLS stream; syslog has no application-level acknowledgement, so success means the
    collector's TCP stack took the bytes, and the caller reports exactly that."""
    import socket
    if _is_blocked_host(host):
        raise ValueError("blocked syslog host (internal, link-local or instance metadata; "
                         f"an internal collector can be allowed via {PRIVATE_HOSTS_ENV})")
    ctx = _tls_context(ca_pem)
    sent = 0
    with socket.create_connection((host, int(port)), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            for frame in frames:
                tls.sendall(frame)
                sent += len(frame)
    return sent


def _resolve_secret(connector: Connector, secret_reader: SecretReader) -> Optional[str]:
    if not connector.secret_ref:
        return None
    return secret_reader(connector.secret_ref)


def _deliver_non_http(connector: Connector, payload: bytes, secret: Optional[str], *,
                      smtp_send: Optional[SmtpSend], syslog_send: Optional[SyslogSend]
                      ) -> DispatchResult:
    """Hand an already-rendered email or syslog frame to its transport seam."""
    cfg = connector.config or {}
    if connector.type in _SMTP_TYPES:
        if smtp_send is None:
            return DispatchResult(False, 0, error="no SMTP transport is wired on this hub",
                                  detail="skipped")
        security = cfg.get("security", "starttls")
        port = int(cfg.get("smtp_port") or (465 if security == "tls" else 587))
        to = _email_to(cfg)
        refused = smtp_send(host=cfg.get("smtp_host", ""), port=port, security=security,
                            username=cfg.get("username") or None, password=secret,
                            from_addr=cfg.get("from_addr", ""), to_addrs=to,
                            message=payload, timeout=10.0)
        if refused:
            return DispatchResult(False, 0, error="recipient(s) refused: " + "; ".join(
                f"{k} ({v})" for k, v in sorted(refused.items())))
        return DispatchResult(True, 0, detail=f"accepted by {cfg.get('smtp_host')} for "
                                              f"{len(to)} recipient(s)")
    if syslog_send is None:
        return DispatchResult(False, 0, error="no syslog transport is wired on this hub",
                              detail="skipped")
    host, port = cfg.get("host", ""), int(cfg.get("port") or _SYSLOG_DEFAULT_PORT)
    n = syslog_send(host=host, port=port, frames=[payload], ca_pem=cfg.get("ca_pem"),
                    timeout=8.0)
    return DispatchResult(True, 0, detail=f"{n} bytes written to {host}:{port} over TLS "
                                          f"(syslog has no application-level acknowledgement)")


def _send(connector: Connector, payload, secret: Optional[str], *, http_post: HttpPost,
          smtp_send: Optional[SmtpSend], syslog_send: Optional[SyslogSend],
          event_id: str, now_epoch: int) -> Tuple[DispatchResult, Optional[str]]:
    """One delivery through the right seam. Returns the result and any SECOND credential
    that was resolved on the way (Sentinel's access token), so the caller scrubs it too."""
    if connector.type in _SMTP_TYPES or connector.type in _SYSLOG_TYPES:
        return _deliver_non_http(connector, payload, secret, smtp_send=smtp_send,
                                 syslog_send=syslog_send), None
    token = None
    cred = secret
    if connector.type == "sentinel":
        token = _sentinel_token(connector, secret, http_post, now_epoch)
        cred = token
    req = request_for(connector, payload, cred, event_id=event_id, now_epoch=now_epoch)
    kw = {} if req.method == "POST" else {"method": req.method}
    resp = http_post(req.url, headers=req.headers, json_body=req.json_body,
                     data=req.raw_body, timeout=req.timeout, **kw)
    return interpret_response(connector, resp), token


def dispatch(connector: Connector, f: EnrichedFinding, *, http_post: HttpPost,
             secret_reader: SecretReader, now_epoch: int, event_id: str = "",
             event_action: str = "trigger", template: str = None, fingerprint: str = "",
             hub_base: str = "", smtp_send: Optional[SmtpSend] = None,
             syslog_send: Optional[SyslogSend] = None) -> DispatchResult:
    """Impure boundary, fully injected. SAFE-BY-DEFAULT gate: a no-op unless the
    connector is enabled. render → resolve secret transiently → request_for →
    http_post EXACTLY once → interpret_response (email and syslog go through their own
    seams instead of http_post). The secret lives only in the local frame; only
    http_status/external_ref/scrubbed-error are returned."""
    if not connector.enabled:
        return DispatchResult(False, 0, error="connector disabled", detail="skipped")
    if connector.type in INBOUND_TYPES:
        # A code scanner is a SOURCE: sending a finding to it would hand estate data to a
        # system that was only ever trusted to be read.
        return DispatchResult(False, 0, error="an inbound connector delivers nothing",
                              detail="skipped")
    secret = token = None
    try:
        payload = render(connector, f, template=template, event_id=event_id,
                         now_epoch=now_epoch, event_action=event_action,
                         fingerprint=fingerprint, hub_base=hub_base)
        secret = _resolve_secret(connector, secret_reader)
        res, token = _send(connector, payload, secret, http_post=http_post,
                           smtp_send=smtp_send, syslog_send=syslog_send,
                           event_id=event_id, now_epoch=now_epoch)
        # Jira priority may be locked by the project scheme → retry once without it.
        if (connector.type == "jira" and not res.ok and _looks_like_priority_error(res.error)
                and isinstance(payload, dict)):
            payload["fields"].pop("priority", None)
            req = request_for(connector, payload, secret, event_id=event_id, now_epoch=now_epoch)
            resp = http_post(req.url, headers=req.headers, json_body=req.json_body,
                             data=req.raw_body, timeout=req.timeout)
            res = interpret_response(connector, resp)
        return replace(res, error=_scrub(res.error, secret, token),
                       detail=_scrub(res.detail, secret, token) or "")
    except Exception as e:                              # noqa: BLE001
        return DispatchResult(False, 0, error=_scrub(f"{type(e).__name__}: {e}", secret, token),
                              detail="dispatch error")


def _looks_like_priority_error(err: Optional[str]) -> bool:
    e = (err or "").lower()
    return "priority" in e and ("cannot be set" in e or "not on the appropriate screen" in e
                                or "unknown" in e)


def _probe_request(connector: Connector, secret: Optional[str]) -> Optional[HttpRequest]:
    """PURE. The read-only request that proves a ticketing connector's credential and
    reachability WITHOUT filing a ticket. None for types whose test sends a real
    (clearly labelled) test event instead."""
    t, cfg = connector.type, (connector.config or {})
    if t == "servicenow":
        url = (f"{(cfg.get('instance_url') or '').rstrip('/')}/api/now/table/{_sn_table(cfg)}"
               "?sysparm_limit=1&sysparm_fields=sys_id")
        return HttpRequest("GET", url, {"Accept": "application/json",
                                        "Authorization": _sn_auth(cfg, secret)})
    if t == "freshservice":
        return HttpRequest("GET", f"{(cfg.get('base_url') or '').rstrip('/')}/api/v2/tickets"
                                  "?per_page=1",
                           {"Accept": "application/json",
                            "Authorization": _basic(secret or "", "X")})
    if t == "connectwise":
        return HttpRequest("GET", f"{_cw_base(cfg)}/system/info", _cw_headers(cfg, secret))
    if t == "github":
        return HttpRequest("GET", f"{_gh_api(cfg)}/repos/{cfg.get('repo', '')}",
                           _gh_headers(secret))
    if t == "sonarqube":           # api/authentication/validate: {"valid": true|false}
        return HttpRequest("GET", f"{scanner_base_url(connector)}/api/authentication/validate",
                           scanner_headers(connector, secret))
    if t == "semgrep":             # GET /api/v1/deployments: the deployment the token reads
        return HttpRequest("GET", f"{scanner_base_url(connector)}/api/v1/deployments",
                           scanner_headers(connector, secret))
    if t == "snyk":                # GET /orgs/{org_id}: the token can see the org it pulls
        org = urllib.parse.quote(str(cfg.get("org_id") or ""), safe="")
        return HttpRequest("GET", f"{scanner_base_url(connector)}/rest/orgs/{org}?version="
                                  f"{snyk_api_version(connector)}",
                           scanner_headers(connector, secret))
    return None


# ── P1.9 inbound code-scanner connectors: base URL and credentials (pure) ─────
def scanner_base_url(connector: Connector) -> str:
    """The scanner's API origin. SonarQube: the operator's base_url (SonarQube Cloud's when
    edition is cloud and none is given). Snyk: the region's API host, never a URL the
    operator types, so a Snyk token can only ever be sent to Snyk."""
    cfg = connector.config or {}
    if connector.type == "sonarqube":
        base = cfg.get("base_url") or (SONARCLOUD_URL if cfg.get("edition") == "cloud" else "")
        return str(base).rstrip("/")
    if connector.type == "snyk":
        return "https://" + SNYK_API_HOSTS.get(cfg.get("region") or "us-01", "")
    if connector.type == "semgrep":
        return "https://" + SEMGREP_API_HOST
    raise ValueError(f"{connector.type!r} is not an inbound scanner connector")


def snyk_api_version(connector: Connector) -> str:
    return str((connector.config or {}).get("api_version") or SNYK_API_VERSION)


def scanner_headers(connector: Connector, secret: Optional[str]) -> Dict[str, str]:
    """The read request's headers. The token travels in a header only, never in a URL, so
    no URL this module logs or returns can carry it."""
    cfg = connector.config or {}
    if connector.type == "sonarqube":
        if cfg.get("auth") == "basic":           # the token as the login, empty password
            return {"Accept": "application/json", "Authorization": _basic(secret or "", "")}
        return {"Accept": "application/json", "Authorization": f"Bearer {secret or ''}"}
    if connector.type == "snyk":
        scheme = "Bearer" if cfg.get("auth") == "bearer" else "token"
        return {"Accept": "application/vnd.api+json",
                "Authorization": f"{scheme} {secret or ''}"}
    if connector.type == "semgrep":            # SemgrepWebToken: "Authorization: Bearer <token>"
        return {"Accept": "application/json", "Authorization": f"Bearer {secret or ''}"}
    raise ValueError(f"{connector.type!r} is not an inbound scanner connector")


def _interpret_probe(connector: Connector, resp: HttpResp) -> DispatchResult:
    t, cfg = connector.type, (connector.config or {})
    j = _try_json(resp.text) or {}
    if resp.status_code != 200:
        return DispatchResult(False, resp.status_code,
                              error=(resp.text or "").strip()[:200] or f"HTTP {resp.status_code}")
    if t == "sonarqube":
        if j.get("valid") is True:
            return DispatchResult(True, 200, detail="authenticated; SonarQube accepted the token")
        return DispatchResult(False, 200, error="SonarQube did not accept the token "
                                                "(api/authentication/validate said valid=false)")
    if t == "semgrep":
        slugs = [str(d.get("slug")) for d in (j.get("deployments") or [])
                 if isinstance(d, dict)]
        want = str(cfg.get("deployment_slug") or "")
        if want in slugs:
            return DispatchResult(True, 200, detail=f"authenticated; Semgrep deployment "
                                                    f"{want} readable")
        return DispatchResult(False, 200, error=f"the token does not read deployment "
                                                f"{want!r} (it reads: "
                                                f"{', '.join(slugs) or 'none'})")
    if t == "snyk":
        name = ((j.get("data") or {}).get("attributes") or {}).get("name") \
            if isinstance(j.get("data"), dict) else None
        return DispatchResult(True, 200, detail=f"authenticated; Snyk org "
                                                f"{name or cfg.get('org_id')} readable")
    if t == "servicenow":
        return DispatchResult(True, 200, detail=f"authenticated; can read table {_sn_table(cfg)}")
    if t == "freshservice":
        return DispatchResult(True, 200, detail="authenticated; can read tickets")
    if t == "connectwise":
        return DispatchResult(True, 200, detail=f"authenticated; ConnectWise "
                                                f"{j.get('version', 'version unknown')}")
    if t == "github":
        if j.get("has_issues") is False:
            return DispatchResult(False, 200, error="issues are disabled on this repository")
        return DispatchResult(True, 200, detail=f"repository {j.get('full_name', '?')} readable; "
                                                f"permission to open issues is confirmed by the "
                                                f"first delivery")
    return DispatchResult(True, 200, detail="ok")


def test_ping(connector: Connector, *, http_post: HttpPost, secret_reader: SecretReader,
              now_epoch: int, smtp_send: Optional[SmtpSend] = None,
              syslog_send: Optional[SyslogSend] = None) -> DispatchResult:
    """The one harmless 'test'. Exactly one logical round-trip through the connector's
    seam; contacts only the operator tool, zero scanned AWS accounts. Requires the
    connector to be enabled (safe-by-default)."""
    if not connector.enabled:
        return DispatchResult(False, 0, error="enable the connector before testing",
                              detail="disabled")
    t, cfg = connector.type, (connector.config or {})
    secret = None
    try:
        secret = _resolve_secret(connector, secret_reader)
        probe = _probe_request(connector, secret)
        if probe is not None:          # GET only: a credential test must not file a ticket
            resp = http_post(probe.url, method="GET", headers=probe.headers, json_body=None,
                             data=None, timeout=probe.timeout)
            res = _interpret_probe(connector, resp)
            return replace(res, error=_scrub(res.error, secret),
                           detail=_scrub(res.detail, secret) or "")
        if t == "jira":       # GET /myself — creates nothing, proves creds + reachability
            site = cfg.get("site", "").rstrip("/")
            basic = base64.b64encode(f"{cfg.get('email','')}:{secret or ''}".encode()).decode("ascii")
            resp = http_post(f"{site}/rest/api/3/myself", method="GET",
                             headers={**_JSON_HDR, "Authorization": f"Basic {basic}"},
                             json_body=None, data=None, timeout=8.0)
            j = _try_json(resp.text) or {}
            if resp.status_code == 200 and j.get("accountId"):
                return DispatchResult(True, 200, external_ref=j.get("accountId"),
                                      detail=f"authenticated as {j.get('displayName','?')}")
            return DispatchResult(False, resp.status_code,
                                  error=_scrub(resp.text[:200] or f"HTTP {resp.status_code}", secret))
        # everything else: a synthetic INFO finding through the real render path
        f = _test_finding(connector)
        if t == "pagerduty":
            # trigger then immediately resolve so no incident lingers
            trg = dispatch(connector, f, http_post=http_post, secret_reader=secret_reader,
                           now_epoch=now_epoch, event_action="trigger")
            _payload = {"event_action": "resolve", "dedup_key": f"overwatch:{f.account}:{f.check_id}",
                        "routing_key": secret or ""}
            http_post(_pd_host(cfg), headers={"Content-Type": "application/json"},
                      json_body=_payload, data=None, timeout=8.0)
            return trg
        return dispatch(connector, f, http_post=http_post, secret_reader=secret_reader,
                        now_epoch=now_epoch, smtp_send=smtp_send, syslog_send=syslog_send)
    except Exception as e:                              # noqa: BLE001
        return DispatchResult(False, 0, error=_scrub(f"{type(e).__name__}: {e}", secret),
                              detail="test error")


def _test_finding(connector: Connector) -> EnrichedFinding:
    return EnrichedFinding(
        check_id="OVERWATCH-TEST", section="TEST", severity="INFO", status="INFO",
        compliance={}, remediation_cmd="", risk="MonitorCloud connector test — please ignore.",
        impact="", steps=[], affected=[], count=0, distinct=0,
        account="connectivity-test", on_attack_path=False)


# ═══════════════════════════════════════════════════════════════════════════════
#  Rules engine (PURE)
# ═══════════════════════════════════════════════════════════════════════════════
def finding_identity(f: EnrichedFinding) -> str:
    """PURE. identity = 'account|check_id' — the finding_catalog is ALREADY deduped
    per (check, account), so this is the natural, stable per-finding-per-account key."""
    return f"{f.account}|{f.check_id}"


def dedup_key(connector_id: str, identity: str) -> str:
    """PURE. Stable across scans, PER destination — keyed on (connector_id, identity)
    ONLY, NOT the rule. dedup is about "this finding to this destination"; if it
    embedded rule_id, a change of which overlapping rule wins would re-key the same
    finding and spuriously re-send + false-resolve it. rule_id is recorded on the
    ledger row for audit, never in the idempotency key."""
    return hashlib.sha1(f"{connector_id}|{identity}".encode("utf-8")).hexdigest()


def fingerprint(f: EnrichedFinding) -> str:
    """PURE. sha1 over MATERIAL mutable attrs only — severity|status|on_attack_path
    (NOT count/distinct which churn). A change = material escalation."""
    raw = f"{f.severity}|{f.status}|{int(bool(f.on_attack_path))}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _event_id(connector_id: str, identity: str) -> str:
    return "ow_evt_" + hashlib.sha1(f"{connector_id}|{identity}".encode()).hexdigest()[:16]


# ═══════════════════════════════════════════════════════════════════════════════
#  OW2-AR-002 baseline rules
#
#  The SRS says five rules "shall ship enabled (configurable thereafter)". They
#  did not exist, which meant a connector -- including the ServiceDesk Plus one --
#  fired nothing until an operator hand-authored a rule for it. A ticketing
#  integration that files no tickets is the quietest kind of not-working.
#
#  WHAT THESE RULES HONESTLY DO
#  ----------------------------
#  Three of the five map cleanly onto what the connector plane can do today.
#  TWO DO NOT, and are shipped as tickets with that stated rather than silently
#  redefined:
#
#    (b) "raise a change record for patching" -- MonitorCloud has no change-record
#        action. This files a TICKET tagged as a patch change request; linking it
#        to a real ServiceDesk Plus change object is OW2-AR-012 and is not built.
#    (e) "initiate an IAM review workflow" -- there is no workflow engine. This
#        files a TICKET routed for IAM review; the accept/remediate/except
#        outcome capture OW2-ID-004 asks for is not built.
#
#  Calling either of those "done" would be the kind of quiet redefinition this
#  codebase spends most of its effort refusing, so each carries a `gap` string
#  that travels into the seeded rule's name and out through the API.
#
#  ON RULE (d)'s FIVE MINUTES
#  --------------------------
#  "root account usage detected -> immediate CISO alert (<=5 minutes)" is a
#  DELIVERY-LATENCY requirement, not a rule predicate. This rule matches the
#  finding; whether the alert lands inside five minutes depends on scan cadence
#  (OW2-PER-002 permits a 24-hour cycle), which is review defect D-also-worth-a-
#  line and is recorded on the rule rather than assumed away.
# ═══════════════════════════════════════════════════════════════════════════════

# _TICKETING / _CHAT / _SIEM are defined at the top of the module. Each rule names the
# destinations it suits; a new ticketing type gets the same five rules Jira does.

BASELINE_RULES: Tuple[Dict, ...] = (
    {
        "key": "ar002-a-public-s3",
        "srs": "OW2-AR-002(a)",
        "name": "Public S3 bucket detected",
        "spec": {"check_globs": ["S3-01", "S3-09"], "min_severity": "HIGH",
                 "priority": 10},
        "suits": _TICKETING,
        "gap": "",
    },
    {
        "key": "ar002-b-critical-vuln-ec2",
        "srs": "OW2-AR-002(b)",
        "name": "Critical vulnerability on a workload (patch change request)",
        "spec": {"check_globs": ["VULN-*", "CWPP-*", "WINVULN-*"],
                 "min_severity": "CRITICAL", "priority": 10},
        "suits": _TICKETING,
        "gap": ("files a ticket, not a native change record. MonitorCloud has no "
                "change-record action (OW2-AR-012 is not built)"),
    },
    {
        "key": "ar002-c-user-without-mfa",
        "srs": "OW2-AR-002(c)",
        "name": "Console user without MFA",
        "spec": {"check_globs": ["IAM-04"], "min_severity": "MEDIUM",
                 "priority": 40},
        "suits": _TICKETING + _CHAT,
        "gap": "",
    },
    {
        "key": "ar002-d-root-usage",
        "srs": "OW2-AR-002(d)",
        "name": "Root account used (CISO alert)",
        "spec": {"check_globs": ["IAM-07"], "min_severity": "LOW",
                 "priority": 1},
        "suits": _TICKETING + _CHAT + ("pagerduty", "email") + _SIEM,
        "gap": ("the rule matches. The <=5-minute alert window depends on how often "
                "scans run, and OW2-PER-002 permits that to be 24 hours"),
    },
    {
        "key": "ar002-e-excessive-privilege",
        "srs": "OW2-AR-002(e)",
        "name": "Excessive IAM privilege (IAM review)",
        "spec": {"check_globs": ["IAMPE-*"], "min_severity": "HIGH",
                 "priority": 20},
        "suits": _TICKETING,
        "gap": ("files a ticket routed for review, not a workflow. The "
                "accept/remediate/except capture in OW2-ID-004 is not built"),
    },
)


def baseline_rules_for(connector_type: str) -> List[Dict]:
    """The AR-002 rules that suit this connector type.

    A PagerDuty connector does not get the public-bucket rule: paging on-call for
    a misconfiguration nobody can act on at 3am is how an integration gets muted,
    and a muted integration reports zero and means nothing.
    """
    t = (connector_type or "").lower()
    return [dict(r) for r in BASELINE_RULES if t in r["suits"]]


def baseline_rule_spec(rule: Dict, *, created_by: str = "baseline") -> Dict:
    """The `upsert_rule` spec for one baseline rule.

    The gap, where there is one, is appended to the NAME so it appears in the
    console rule list and in the delivery ledger -- not only in this file.
    """
    name = rule["name"]
    if rule.get("gap"):
        name = "%s [%s]" % (name, rule["gap"])
    return {**rule["spec"], "name": "%s - %s" % (rule["srs"], name),
            "enabled": True, "created_by": created_by}


def rule_matches(rule: ConnectorRule, f: EnrichedFinding) -> bool:
    """PURE. AND across condition groups, OR within a list. An unspecified group is
    a wildcard. not_check_globs is a VETO. on_attack_path is tri-state (None=any)."""
    if f.status not in (rule.statuses or ["FAIL"]):
        return False
    # severities is an EXPLICIT allowlist and is authoritative when set — it must
    # override the min_severity floor (which defaults to 'HIGH'), else a rule
    # authored for LOW/MEDIUM alerts alone silently matches nothing.
    if rule.severities:
        if f.severity not in rule.severities:
            return False
    elif rule.min_severity and not _sev_ge(f.severity, rule.min_severity):
        return False
    if rule.sections and f.section not in rule.sections:
        return False
    if rule.check_globs and not any(_glob(g, f.check_id) for g in rule.check_globs):
        return False
    if rule.not_check_globs and any(_glob(g, f.check_id) for g in rule.not_check_globs):
        return False
    if rule.account_globs and not any(_glob(g, f.account) for g in rule.account_globs):
        return False
    if rule.on_attack_path is not None and bool(f.on_attack_path) != rule.on_attack_path:
        return False
    if rule.frameworks and not any(fw in (f.compliance or {}) for fw in rule.frameworks):
        return False
    if rule.controls:
        vals = [str(v) for v in (f.compliance or {}).values()]
        if not any(_glob(c, v) for c in rule.controls for v in vals):
            return False
    if rule.min_count and f.count < rule.min_count:
        return False
    if rule.min_distinct and f.distinct < rule.min_distinct:
        return False
    return True


def match_finding(rules: Sequence[ConnectorRule], f: EnrichedFinding,
                  connectors: Dict[str, Connector]) -> List[ConnectorAction]:
    """THE pure core. Evaluate enabled rules by (priority, rule_id); each match fans
    out to each connector_id that EXISTS and is enabled. Collapses per
    (connector_id, dedup_key) so two rules to the same destination for the same
    finding send ONCE (highest-priority body wins). stop_on_match halts lower rules."""
    ordered = sorted((r for r in rules if r.enabled), key=lambda r: (r.priority, r.id))
    # Collapse per (connector_id, identity): two rules routing the SAME finding to
    # the SAME destination send ONCE (the dedup_key namespaces rule_id for the
    # ledger, so we collapse on identity — the finding — not on the rule-scoped key).
    collapsed: Dict[Tuple[str, str], ConnectorAction] = {}
    fp = fingerprint(f)
    sev = (f.severity or "").upper()
    for rule in ordered:
        if not rule_matches(rule, f):
            continue
        targets = rule.connector_ids or [rule.connector_id]
        for cid in targets:
            c = connectors.get(cid)
            if not c or not c.enabled or c.type in INBOUND_TYPES:
                continue                    # hard gate — absent/disabled/inbound ⇒ no action
            identity = finding_identity(f)
            dk = dedup_key(cid, identity)
            key = (cid, identity)
            if key in collapsed:
                continue                    # highest-priority rule already claimed it
            collapsed[key] = ConnectorAction(
                connector_id=cid, rule_id=rule.id, account=f.account, check_id=f.check_id,
                identity=identity, dedup_key=dk, fingerprint=fp,
                severity=rule.severity_override or sev, kind="new",
                event_id=_event_id(cid, identity), finding=f,
                template=rule.message_template)
        if rule.stop_on_match:
            break
    return list(collapsed.values())


# ═══════════════════════════════════════════════════════════════════════════════
#  Dedup / throttle state machine (PURE, injected clock)
# ═══════════════════════════════════════════════════════════════════════════════
def plan(actions: Sequence[ConnectorAction], ledger: Dict[str, LedgerRow], *,
         now_epoch: int, rules_by_id: Dict[int, ConnectorRule] = None
         ) -> Tuple[List[ConnectorAction], List[LedgerUpsert]]:
    """PURE. Per action keyed by dedup_key against the prior ledger snapshot:
      (1) no open row               → NEW send
      (2) prior resolved            → REOPENED send (state=open)
      (3) open + fingerprint worse  → ESCALATED send (if renotify_on_escalation)
      (4) open + renotify + window  → REMINDER send
      (5) else                      → SUPPRESSED (no send, window untouched)
    Returns (send_actions, ledger_upserts). Re-running an unchanged scan → 0 sends."""
    rules_by_id = rules_by_id or {}
    sends: List[ConnectorAction] = []
    upserts: List[LedgerUpsert] = []
    for a in actions:
        rule = rules_by_id.get(a.rule_id)
        renotify = bool(rule and rule.dedup_mode == "renotify")
        esc = bool(rule.renotify_on_escalation) if rule else True
        throttle = int(rule.throttle_seconds) if rule else 0
        row = ledger.get(a.dedup_key)
        if row is None or row.id is None:
            kind = "new"
        elif row.state == "resolved":
            kind = "reopened"
        elif row.status in ("failed", "pending"):
            kind = "retry"                  # a prior delivery never landed — re-send
        elif esc and row.fingerprint and row.fingerprint != a.fingerprint:
            kind = "escalated"
        elif renotify and (int(now_epoch) - int(row.last_notified_epoch or 0)) >= throttle:
            kind = "reminder"
        else:
            continue                        # SUPPRESSED (delivered + unchanged)
        first = (row.first_notified_epoch if (row and row.first_notified_epoch) else now_epoch)
        cnt = (int(row.notify_count) + 1) if row else 1
        sends.append(replace(a, kind=kind))
        upserts.append(LedgerUpsert(action=replace(a, kind=kind),
                                    is_new=(row is None or row.id is None),
                                    state="open", kind=kind, fingerprint=a.fingerprint,
                                    notify_epoch=int(now_epoch), notify_count=cnt))
        # keep the in-memory snapshot coherent if the same key appears twice
        ledger[a.dedup_key] = LedgerRow(
            connector_id=a.connector_id, dedup_key=a.dedup_key, account=a.account,
            check_id=a.check_id, rule_id=a.rule_id, state="open", kind=kind,
            fingerprint=a.fingerprint, first_notified_epoch=first,
            last_notified_epoch=int(now_epoch), notify_count=cnt, id=(row.id if row else -1))
    return sends, upserts


def resolve_stale(open_rows: Sequence[LedgerRow], present_dedup_keys: set,
                  scan_coverage: set, rules_by_id: Dict[int, ConnectorRule], *,
                  now_epoch: int) -> Tuple[List[ConnectorAction], List[str]]:
    """PURE coverage-gated auto-resolve. For each OPEN ledger row whose
    (account, check_id) was COVERED this scan but whose finding is NOT present →
    mark resolved (returns its dedup_key to free); if the rule has notify_on_resolve,
    emit a RESOLVED action. Coverage-gating stops a partial scan from mass-closing."""
    actions: List[ConnectorAction] = []
    freed: List[str] = []
    for row in open_rows:
        if row.state != "open":
            continue
        if (row.account, row.check_id) not in scan_coverage:
            continue                        # not inspected → leave it open
        if row.dedup_key in present_dedup_keys:
            continue                        # still failing → leave it open
        freed.append(row.dedup_key)
        rule = rules_by_id.get(row.rule_id)
        if rule and rule.notify_on_resolve:
            actions.append(ConnectorAction(
                connector_id=row.connector_id, rule_id=row.rule_id, account=row.account,
                check_id=row.check_id, identity=f"{row.account}|{row.check_id}",
                dedup_key=row.dedup_key, fingerprint=row.fingerprint or "",
                severity="INFO", kind="resolved", event_id=_event_id(
                    row.connector_id, f"{row.account}|{row.check_id}"),
                finding=None))
    return actions, freed


# NOTE: a per-connector rate-cap that folds an overflow of NEW findings into ONE
# digest message is intentionally DEFERRED. A partial/lossy digest is worse than
# none (it silently drops findings), and cross-scan flooding is already prevented
# by notify_once idempotency — only a first scan surfacing hundreds of NEW findings
# would fan out, which is honest. A future digest must carry EVERY folded finding
# into a real per-type summary card, not a single mislabeled one.


# ═══════════════════════════════════════════════════════════════════════════════
#  Persistence — ConnectorStore over a cnapp_backend.Backend
# ═══════════════════════════════════════════════════════════════════════════════
CONNECTOR_COLS = ["connector_id", "type", "name", "enabled", "config_json", "secret_ref",
                  "created_by", "last_test_at", "last_test_status", "last_test_detail",
                  "created_at", "updated_at", "workspace_id"]

RULE_COLS = ["connector_id", "name", "enabled", "priority", "min_severity", "check_glob",
             "section", "account_glob", "on_attack_path", "status_filter",
             "dedup_window_sec", "options_json", "created_by", "created_at", "updated_at"]

NOTIFY_COLS = ["connector_id", "dedup_key", "rule_id", "account", "check_id", "finding_key",
               "state", "kind", "fingerprint", "first_notified_epoch", "last_notified_epoch",
               "notify_count", "status", "attempts", "http_status", "error", "external_ref",
               "created_at", "sent_at"]

DIGEST_COLS = ["connector_id", "digest_key", "account", "scan_id", "window_id", "new_count",
               "resolved_count", "reopened_count", "posture_delta", "material", "status",
               "attempts", "http_status", "error", "external_ref", "created_at", "sent_at"]

# rich list-valued predicates live in options_json (queryable ones are first-class columns)
_RULE_OPTION_KEYS = ["severities", "sections", "check_globs", "not_check_globs",
                     "account_globs", "frameworks", "controls", "min_count", "min_distinct",
                     "dedup_mode", "throttle_seconds", "renotify_on_escalation",
                     "notify_on_resolve", "stop_on_match", "connector_ids", "tags",
                     "message_template", "severity_override"]


class ConnectorStore:
    """Dual-dialect persistence for connectors / rules / the notification ledger,
    over a `cnapp_backend` Backend — structured exactly like AccountRegistry."""

    def __init__(self, backend):
        self._be = backend
        self._c = backend.raw

    @classmethod
    def open(cls, url: str = ":memory:") -> "ConnectorStore":
        from store import cnapp_backend
        return cls(cnapp_backend.backend_for(url, check_same_thread=False))

    def close(self) -> None:
        self._be.close()

    # ── connectors ────────────────────────────────────────────────────────────
    def upsert_connector(self, connector_id: str, *, now_epoch: int, type: str = None,
                         name: str = None, config: dict = None, secret_ref: str = None,
                         enabled: bool = None, created_by: str = None,
                         workspace_id: str = None) -> None:
        """Insert or partial-update. On conflict ONLY supplied fields update (plus
        updated_at); secret_ref is rewritten ONLY when explicitly supplied (rotate).
        created_at/created_by/last_test_* are preserved by omission.

        ``workspace_id`` is written on INSERT only (schema v59): the workspace whose
        connector names this one must not repeat. It is never updated here, because a
        connector never changes workspace. ``WorkspaceStore.bind_connector`` sets it for
        a caller that inserts first and binds after. None counts as the default
        workspace, where the hub binds every unbound connector."""
        provided: Dict[str, object] = {}
        if type is not None:
            if type not in _CONNECTOR_TYPES:
                raise ValueError(f"invalid connector type {type!r}")
            provided["type"] = type
        if name is not None:
            provided["name"] = name
        if config is not None:
            provided["config_json"] = json.dumps(config)
        if secret_ref is not None:
            provided["secret_ref"] = secret_ref
        if enabled is not None:
            provided["enabled"] = 1 if enabled else 0
        if created_by is not None:
            provided["created_by"] = created_by
        insert = {
            "connector_id": connector_id,
            "type": provided.get("type", "webhook"),
            "name": provided.get("name", connector_id),
            "enabled": provided.get("enabled", 0),
            "config_json": provided.get("config_json", "{}"),
            "secret_ref": provided.get("secret_ref"),
            "created_by": provided.get("created_by"),
            "last_test_at": None, "last_test_status": None, "last_test_detail": None,
            "created_at": int(now_epoch), "updated_at": int(now_epoch),
            "workspace_id": workspace_id,
        }
        update_cols = list(provided.keys()) + ["updated_at"]
        self._be.upsert("connectors", CONNECTOR_COLS, ["connector_id"], update_cols,
                        [insert[c] for c in CONNECTOR_COLS])

    def set_enabled(self, connector_id: str, enabled: bool, now_epoch: int) -> None:
        self._be.execute("UPDATE connectors SET enabled=?, updated_at=? WHERE connector_id=?",
                         (1 if enabled else 0, int(now_epoch), connector_id))

    def rotate_secret(self, connector_id: str, secret_ref: str, now_epoch: int) -> None:
        self._be.execute("UPDATE connectors SET secret_ref=?, updated_at=? WHERE connector_id=?",
                         (secret_ref, int(now_epoch), connector_id))

    def record_test(self, connector_id: str, status: str, detail: str, now_epoch: int) -> None:
        self._be.execute(
            "UPDATE connectors SET last_test_at=?, last_test_status=?, last_test_detail=?, "
            "updated_at=? WHERE connector_id=?",
            (int(now_epoch), status, (detail or "")[:500], int(now_epoch), connector_id))

    def get_connector(self, connector_id: str) -> Optional[Connector]:
        return _hydrate_connector(self._be.query_one(
            "SELECT * FROM connectors WHERE connector_id=?", (connector_id,)))

    # workspace-scoping filter (multi-tenancy): restrict to a workspace's connector set.
    # workspace_id=None (single-tenant / no WorkspaceStore wired) => no filter, global behavior.
    _WS_FILTER = "connector_id IN (SELECT connector_id FROM connector_workspace WHERE workspace_id=?)"

    def list_connectors(self, *, workspace_id: str = None) -> List[Connector]:
        sql, params = "SELECT * FROM connectors", []
        if workspace_id is not None:
            sql += f" WHERE {self._WS_FILTER}"
            params.append(workspace_id)
        sql += " ORDER BY name, connector_id"
        return [_hydrate_connector(r) for r in self._be.query_all(sql, params)]

    def delete_connector(self, connector_id: str) -> None:
        # Atomic all-or-nothing. notification_log has a NOT-NULL FK to connectors with
        # NO cascade, so its rows MUST be cleared first or (with PRAGMA foreign_keys=ON)
        # the connector delete raises FOREIGN KEY constraint failed and half-deletes.
        with self._be.transaction():
            # The service refuses to delete a connector a report schedule still uses; this
            # is the backstop that keeps the foreign key from stranding a half-delete.
            self._be.execute("DELETE FROM report_schedules WHERE connector_id=?", (connector_id,))
            self._be.execute("DELETE FROM ticket_status WHERE connector_id=?", (connector_id,))
            self._be.execute("DELETE FROM scanner_pulls WHERE connector_id=?", (connector_id,))
            self._be.execute("DELETE FROM digest_log WHERE connector_id=?", (connector_id,))
            self._be.execute("DELETE FROM notification_log WHERE connector_id=?", (connector_id,))
            self._be.execute("DELETE FROM connector_rules WHERE connector_id=?", (connector_id,))
            self._be.execute("DELETE FROM connectors WHERE connector_id=?", (connector_id,))

    # ── rules ─────────────────────────────────────────────────────────────────
    def upsert_rule(self, connector_id: str, *, now_epoch: int, rule_id: int = None,
                    spec: dict = None) -> int:
        """Create (rule_id=None) or replace a rule. ``spec`` carries the full rule
        shape; queryable predicates go to columns, the rich list-valued ones to
        options_json. Returns the rule id."""
        spec = spec or {}
        options = {k: spec[k] for k in _RULE_OPTION_KEYS if k in spec}
        cols = {
            "connector_id": connector_id,
            "name": spec.get("name", ""),
            "enabled": 1 if spec.get("enabled", True) else 0,
            "priority": int(spec.get("priority", 100)),
            "min_severity": spec.get("min_severity", "HIGH"),
            "check_glob": spec.get("check_glob"),
            "section": spec.get("section"),
            "account_glob": spec.get("account_glob", "*"),
            "on_attack_path": (None if spec.get("on_attack_path") is None
                               else (1 if spec.get("on_attack_path") else 0)),
            "status_filter": ",".join(spec["statuses"]) if spec.get("statuses") else
                             spec.get("status_filter", "FAIL"),
            "dedup_window_sec": spec.get("dedup_window_sec"),
            "options_json": json.dumps(options),
            "created_by": spec.get("created_by", ""),
            "updated_at": int(now_epoch),
        }
        if rule_id is None:
            vals = [cols["connector_id"], cols["name"], cols["enabled"], cols["priority"],
                    cols["min_severity"], cols["check_glob"], cols["section"],
                    cols["account_glob"], cols["on_attack_path"], cols["status_filter"],
                    cols["dedup_window_sec"], cols["options_json"], cols["created_by"],
                    int(now_epoch), int(now_epoch)]
            ph = ",".join(["?"] * len(RULE_COLS))
            return self._be.insert_returning_id(
                f"INSERT INTO connector_rules({','.join(RULE_COLS)}) VALUES({ph})", vals)
        sets = ("name=?, enabled=?, priority=?, min_severity=?, check_glob=?, section=?, "
                "account_glob=?, on_attack_path=?, status_filter=?, dedup_window_sec=?, "
                "options_json=?, updated_at=?")
        self._be.execute(
            f"UPDATE connector_rules SET {sets} WHERE id=? AND connector_id=?",
            (cols["name"], cols["enabled"], cols["priority"], cols["min_severity"],
             cols["check_glob"], cols["section"], cols["account_glob"], cols["on_attack_path"],
             cols["status_filter"], cols["dedup_window_sec"], cols["options_json"],
             int(now_epoch), rule_id, connector_id))
        return rule_id

    def get_rule(self, rule_id: int) -> Optional[ConnectorRule]:
        return _hydrate_rule(self._be.query_one(
            "SELECT * FROM connector_rules WHERE id=?", (rule_id,)))

    def list_rules(self, connector_id: str = None, *, enabled_only: bool = False,
                   workspace_id: str = None) -> List[ConnectorRule]:
        sql, params = "SELECT * FROM connector_rules", []
        clauses = []
        if connector_id:
            clauses.append("connector_id=?"); params.append(connector_id)
        if enabled_only:
            clauses.append("enabled=1")
        if workspace_id is not None:
            clauses.append(self._WS_FILTER); params.append(workspace_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY priority, id"
        return [_hydrate_rule(r) for r in self._be.query_all(sql, params)]

    def delete_rule(self, connector_id: str, rule_id: int) -> None:
        self._be.execute("DELETE FROM connector_rules WHERE id=? AND connector_id=?",
                         (rule_id, connector_id))

    # ── notification ledger ─────────────────────────────────────────────────────
    def claim_notification(self, up: LedgerUpsert, *, now_epoch: int,
                           finding_key_str: str = None) -> Optional[int]:
        """Claim-then-send. INSERT a fresh ledger row; the UNIQUE(connector_id,
        dedup_key) index makes a concurrent/duplicate claim fail → return None (skip).
        A returned id means we WON the claim and must dispatch exactly once."""
        a = up.action
        vals = [a.connector_id, a.dedup_key, a.rule_id, a.account, a.check_id,
                finding_key_str, up.state, up.kind, up.fingerprint, up.notify_epoch,
                up.notify_epoch, up.notify_count, "pending", 0, None, None, None,
                int(now_epoch), None]
        ph = ",".join(["?"] * len(NOTIFY_COLS))
        try:
            return self._be.insert_returning_id(
                f"INSERT INTO notification_log({','.join(NOTIFY_COLS)}) VALUES({ph})", vals)
        except Exception as e:                          # noqa: BLE001
            if _is_unique_violation(e):
                return None
            raise

    def bump_notification(self, up: LedgerUpsert) -> Optional[int]:
        """Update an EXISTING open row for a reopen/escalate/reminder — returns the
        row id, or None if it vanished (treat like a fresh claim upstream)."""
        a = up.action
        row = self._be.query_one(
            "SELECT id FROM notification_log WHERE connector_id=? AND dedup_key=?",
            (a.connector_id, a.dedup_key))
        if not row:
            return None
        rid = row["id"]
        self._be.execute(
            "UPDATE notification_log SET state=?, kind=?, fingerprint=?, "
            "last_notified_epoch=?, notify_count=?, status='pending' WHERE id=?",
            (up.state, up.kind, up.fingerprint, up.notify_epoch, up.notify_count, rid))
        return rid

    def take_failed_notification(self, connector_id: str, dedup_key: str) -> Optional[int]:
        """Take over a FAILED ledger row for a retry (compare-and-set to ``pending``), or
        None when the row is not failed: sent, pending or skipped rows are never re-sent
        by this path. Used by a workflow ticket retrying its own failed delivery."""
        row = self._be.query_one(
            "SELECT id FROM notification_log WHERE connector_id=? AND dedup_key=? "
            "AND status='failed'", (connector_id, dedup_key))
        if not row:
            return None
        took = self._be.execute(
            "UPDATE notification_log SET status='pending' WHERE id=? AND status='failed'",
            (row["id"],))
        return int(row["id"]) if took.rowcount == 1 else None

    def notification(self, connector_id: str, dedup_key: str) -> Optional[dict]:
        row = self._be.query_one(
            "SELECT id, status, external_ref, rule_id FROM notification_log "
            "WHERE connector_id=? AND dedup_key=?", (connector_id, dedup_key))
        return dict(row) if row else None

    def mark_sent(self, notif_id: int, res: DispatchResult, now_epoch: int) -> None:
        self._be.execute(
            "UPDATE notification_log SET status='sent', http_status=?, external_ref=?, "
            "error=NULL, attempts=attempts+1, sent_at=? WHERE id=?",
            (res.http_status, res.external_ref, int(now_epoch), notif_id))

    def mark_failed(self, notif_id: int, res: DispatchResult, now_epoch: int) -> None:
        self._be.execute(
            "UPDATE notification_log SET status='failed', http_status=?, error=?, "
            "attempts=attempts+1 WHERE id=?",
            (res.http_status, (res.error or "")[:500], notif_id))

    def resolve_ledger(self, connector_id: str, dedup_key: str, now_epoch: int) -> None:
        self._be.execute(
            "UPDATE notification_log SET state='resolved' WHERE connector_id=? AND dedup_key=?",
            (connector_id, dedup_key))

    def open_rows(self, connector_id: str = None, *, workspace_id: str = None) -> List[LedgerRow]:
        sql = "SELECT * FROM notification_log WHERE state='open'"
        params: List = []
        if connector_id:
            sql += " AND connector_id=?"; params.append(connector_id)
        if workspace_id is not None:
            sql += f" AND {self._WS_FILTER}"; params.append(workspace_id)
        return [_hydrate_ledger(r) for r in self._be.query_all(sql, params)]

    def ledger_snapshot(self, connector_ids: Sequence[str]) -> Dict[str, LedgerRow]:
        """The prior ledger (open AND resolved) for the given connectors, keyed by
        dedup_key — plan()'s input."""
        out: Dict[str, LedgerRow] = {}
        for cid in set(connector_ids):
            for r in self._be.query_all(
                    "SELECT * FROM notification_log WHERE connector_id=?", (cid,)):
                out[r["dedup_key"]] = _hydrate_ledger(r)
        return out

    def list_deliveries(self, connector_id: str = None, *, account: str = None,
                        status: str = None, workspace_id: str = None) -> List[dict]:
        sql, params, clauses = "SELECT * FROM notification_log", [], []
        if connector_id:
            clauses.append("connector_id=?"); params.append(connector_id)
        if account:
            clauses.append("account=?"); params.append(account)
        if status:
            clauses.append("status=?"); params.append(status)
        if workspace_id is not None:
            clauses.append(self._WS_FILTER); params.append(workspace_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, id DESC"
        return [dict(r) for r in self._be.query_all(sql, params)]

    # ── drift-digest ledger (separate from the per-finding notification_log) ────
    def claim_digest(self, connector_id: str, digest: dict, digest_key: str, *,
                     now_epoch: int) -> Optional[int]:
        """Claim-then-send for a per-window digest. INSERT a fresh digest_log row; the
        UNIQUE(connector_id, digest_key) index makes a duplicate window fail → None
        (idempotent skip). A returned id means we WON the claim and must dispatch once."""
        counts = digest.get("counts", {})
        vals = [connector_id, digest_key, digest.get("account", ""), digest.get("scan_id", ""),
                digest.get("window_id", ""), int(counts.get("new", 0)),
                int(counts.get("resolved", 0)), int(counts.get("reopened", 0)),
                digest.get("posture_delta"), 1 if digest.get("material_change") else 0,
                "pending", 0, None, None, None, int(now_epoch), None]
        ph = ",".join(["?"] * len(DIGEST_COLS))
        try:
            return self._be.insert_returning_id(
                f"INSERT INTO digest_log({','.join(DIGEST_COLS)}) VALUES({ph})", vals)
        except Exception as e:                          # noqa: BLE001
            if not _is_unique_violation(e):
                raise
            # window already claimed — RETRY it iff the prior attempt never landed
            # (failed/pending), so one transient error doesn't drop the digest forever
            # (at-least-once, mirroring plan()'s failed→retry). A 'sent' row → None (skip).
            row = self._be.query_one(
                "SELECT id, status FROM digest_log WHERE connector_id=? AND digest_key=?",
                (connector_id, digest_key))
            if row and row["status"] in ("failed", "pending"):
                return row["id"]
            return None

    def mark_digest_sent(self, digest_id: int, res: DispatchResult, now_epoch: int) -> None:
        self._be.execute(
            "UPDATE digest_log SET status='sent', http_status=?, external_ref=?, error=NULL, "
            "attempts=attempts+1, sent_at=? WHERE id=?",
            (res.http_status, res.external_ref, int(now_epoch), digest_id))

    def mark_digest_failed(self, digest_id: int, res: DispatchResult, now_epoch: int) -> None:
        self._be.execute(
            "UPDATE digest_log SET status='failed', http_status=?, error=?, "
            "attempts=attempts+1 WHERE id=?",
            (res.http_status, (res.error or "")[:500], digest_id))

    def list_digests(self, connector_id: str = None, *, account: str = None,
                     status: str = None, workspace_id: str = None) -> List[dict]:
        sql, params, clauses = "SELECT * FROM digest_log", [], []
        if connector_id:
            clauses.append("connector_id=?"); params.append(connector_id)
        if account:
            clauses.append("account=?"); params.append(account)
        if status:
            clauses.append("status=?"); params.append(status)
        if workspace_id is not None:
            clauses.append(self._WS_FILTER); params.append(workspace_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, id DESC"
        return [dict(r) for r in self._be.query_all(sql, params)]

    # ── ticket status read-back (P0.1) — an annotation, never a resolution ─────
    def tickets_to_sync(self, connector_id: str, *, limit: int) -> List[dict]:
        """Delivered tickets of one connector, least recently synced first (never-synced
        first of all), so a capped run still reaches every ticket over successive runs."""
        rows = self._be.query_all(
            "SELECT n.connector_id, n.dedup_key, n.external_ref, n.account, n.check_id, "
            "t.synced_at AS synced_at FROM notification_log n LEFT JOIN ticket_status t "
            "ON t.connector_id = n.connector_id AND t.dedup_key = n.dedup_key "
            "WHERE n.connector_id=? AND n.status='sent' AND n.external_ref IS NOT NULL "
            "AND n.external_ref <> ''", (connector_id,))
        out = [dict(r) for r in rows]
        out.sort(key=lambda r: (r.get("synced_at") is not None, r.get("synced_at") or 0,
                                r.get("dedup_key")))
        return out[:max(0, int(limit))]

    def record_ticket_status(self, row: dict, status: "TicketStatus", now_epoch: int) -> None:
        """Upsert what the tracker said. A failed read keeps the last KNOWN state and
        records the error beside it, so a tracker outage never reads as a state change."""
        prev = self._be.query_one(
            "SELECT state, raw_status FROM ticket_status WHERE connector_id=? AND dedup_key=?",
            (row["connector_id"], row["dedup_key"]))
        if status.error is not None and prev is not None:
            state, raw = prev["state"], prev["raw_status"]
        else:
            state, raw = status.state, status.raw
        cols = ["connector_id", "dedup_key", "external_ref", "account", "check_id", "state",
                "raw_status", "synced_at", "error"]
        vals = [row["connector_id"], row["dedup_key"], str(row["external_ref"]),
                row.get("account") or "", row.get("check_id"), state, (raw or "")[:200],
                int(now_epoch), (status.error or None) and str(status.error)[:300]]
        self._be.upsert("ticket_status", cols, ["connector_id", "dedup_key"],
                        ["external_ref", "account", "check_id", "state", "raw_status",
                         "synced_at", "error"], vals)

    def list_ticket_status(self, *, account: str = None, connector_id: str = None,
                           workspace_id: str = None) -> List[dict]:
        sql, params, clauses = "SELECT * FROM ticket_status", [], []
        if account:
            clauses.append("account=?"); params.append(account)
        if connector_id:
            clauses.append("connector_id=?"); params.append(connector_id)
        if workspace_id is not None:
            clauses.append(self._WS_FILTER); params.append(workspace_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY account, check_id, connector_id"
        return [dict(r) for r in self._be.query_all(sql, params)]

    # ── P1.9: the inbound pull ledger (scanner_pulls) ─────────────────────────
    _PULL_COLS = ["connector_id", "account", "project", "last_attempt_epoch", "last_mode",
                  "last_status", "gap", "watermark_epoch", "last_full_epoch", "pages",
                  "items", "counts_json"]

    def pull_state(self, connector_id: str, account: str, project: str) -> Optional[dict]:
        row = self._be.query_one(
            "SELECT * FROM scanner_pulls WHERE connector_id=? AND account=? AND project=?",
            (connector_id, account, project))
        return self._pull_row(row) if row else None

    def record_pull(self, connector_id: str, account: str, project: str, *,
                    now_epoch: int, mode: str, status: str, gap: Optional[str],
                    pages: int, items: int, counts: Dict[str, int],
                    watermark_epoch: Optional[int] = None,
                    full_epoch: Optional[int] = None) -> None:
        """Record one pull. The watermark and the last full re-sync are only ever MOVED
        forward by a complete pull (the caller passes them then); a partial or failed one
        keeps the previous values, so the next delta re-reads what this one missed."""
        prev = self.pull_state(connector_id, account, project) or {}
        wm = watermark_epoch if watermark_epoch is not None else prev.get("watermark_epoch")
        fe = full_epoch if full_epoch is not None else prev.get("last_full_epoch")
        vals = (connector_id, account, project, int(now_epoch), mode, status,
                (gap or None) and str(gap)[:1000], wm, fe, int(pages), int(items),
                json.dumps(counts or {}, sort_keys=True))
        self._be.upsert("scanner_pulls", self._PULL_COLS,
                        ["connector_id", "account", "project"], self._PULL_COLS[3:], vals)

    def list_pulls(self, connector_id: str = None, *, account: str = None,
                   workspace_id: str = None) -> List[dict]:
        sql, params, clauses = "SELECT * FROM scanner_pulls", [], []
        if connector_id:
            clauses.append("connector_id=?"); params.append(connector_id)
        if account:
            clauses.append("account=?"); params.append(account)
        if workspace_id is not None:
            clauses.append(self._WS_FILTER); params.append(workspace_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY connector_id, account, project"
        return [self._pull_row(r) for r in self._be.query_all(sql, params)]

    @staticmethod
    def _pull_row(row) -> dict:
        d = dict(row)
        try:
            d["counts"] = json.loads(d.pop("counts_json", None) or "{}")
        except (TypeError, ValueError):
            d["counts"] = {}
        return d

    @staticmethod
    def _mask_connector(c: Connector) -> dict:
        """The ONLY shape any GET/LIST route returns — secret_ref popped →
        secret_configured bool. There is no read path for the plaintext."""
        return {
            "connector_id": c.connector_id, "type": c.type, "name": c.name,
            "enabled": c.enabled, "config": c.config,
            "secret_configured": bool(c.secret_ref),
            "created_by": c.created_by, "last_test_at": c.last_test_at,
            "last_test_status": c.last_test_status, "last_test_detail": c.last_test_detail,
            "created_at": c.created_at, "updated_at": c.updated_at,
        }


# ── hydration helpers ─────────────────────────────────────────────────────────
def _hydrate_connector(row) -> Optional[Connector]:
    if row is None:
        return None
    d = dict(row)
    try:
        config = json.loads(d.get("config_json") or "{}")
    except (ValueError, TypeError):
        config = {}
    return Connector(
        connector_id=d["connector_id"], type=d["type"], name=d["name"],
        enabled=bool(d["enabled"]), config=config, secret_ref=d.get("secret_ref"),
        created_by=d.get("created_by"), last_test_at=d.get("last_test_at"),
        last_test_status=d.get("last_test_status"), last_test_detail=d.get("last_test_detail"),
        created_at=d.get("created_at", 0), updated_at=d.get("updated_at", 0))


def _hydrate_rule(row) -> Optional[ConnectorRule]:
    if row is None:
        return None
    d = dict(row)
    try:
        opts = json.loads(d.get("options_json") or "{}")
    except (ValueError, TypeError):
        opts = {}
    statuses = [s for s in (d.get("status_filter") or "FAIL").split(",") if s]
    oap = d.get("on_attack_path")
    connector_ids = opts.get("connector_ids") or [d["connector_id"]]
    if d["connector_id"] not in connector_ids:
        connector_ids = [d["connector_id"]] + [c for c in connector_ids if c != d["connector_id"]]
    return ConnectorRule(
        id=d["id"], connector_id=d["connector_id"], name=d.get("name") or "",
        enabled=bool(d["enabled"]), priority=int(d.get("priority", 100)),
        min_severity=d.get("min_severity", "HIGH"),
        severities=list(opts.get("severities", [])), sections=list(opts.get("sections", [])),
        check_globs=(list(opts["check_globs"]) if opts.get("check_globs")
                     else ([d["check_glob"]] if d.get("check_glob") else [])),
        not_check_globs=list(opts.get("not_check_globs", [])),
        account_globs=(list(opts["account_globs"]) if opts.get("account_globs")
                       else ([d["account_glob"]] if d.get("account_glob") and d["account_glob"] != "*" else [])),
        on_attack_path=(None if oap is None else bool(oap)),
        statuses=statuses or ["FAIL"], frameworks=list(opts.get("frameworks", [])),
        controls=list(opts.get("controls", [])), min_count=int(opts.get("min_count", 0)),
        min_distinct=int(opts.get("min_distinct", 0)),
        dedup_mode=opts.get("dedup_mode", "notify_once"),
        throttle_seconds=int(opts.get("throttle_seconds", d.get("dedup_window_sec") or 0)),
        renotify_on_escalation=bool(opts.get("renotify_on_escalation", True)),
        notify_on_resolve=bool(opts.get("notify_on_resolve", False)),
        stop_on_match=bool(opts.get("stop_on_match", False)),
        connector_ids=connector_ids, tags=list(opts.get("tags", [])),
        message_template=opts.get("message_template"),
        severity_override=opts.get("severity_override"),
        created_by=d.get("created_by") or "", created_at=d.get("created_at", 0),
        updated_at=d.get("updated_at", 0))


def _hydrate_ledger(row) -> LedgerRow:
    d = dict(row)
    return LedgerRow(
        id=d.get("id"), connector_id=d["connector_id"], dedup_key=d["dedup_key"],
        account=d["account"], check_id=d.get("check_id") or "", rule_id=d.get("rule_id") or 0,
        state=d.get("state", "open"), kind=d.get("kind") or "", fingerprint=d.get("fingerprint") or "",
        first_notified_epoch=d.get("first_notified_epoch"),
        last_notified_epoch=d.get("last_notified_epoch"),
        notify_count=int(d.get("notify_count", 0)), status=d.get("status", "pending"),
        finding_key=d.get("finding_key"), external_ref=d.get("external_ref"))


def _is_unique_violation(e: Exception) -> bool:
    """True only for a UNIQUE collision.

    sqlite3.IntegrityError covers UNIQUE and CHECK alike, and the old test
    matched on "integrity" in the class name -- so a rejected connector TYPE was
    reported to the operator as "connector name already in use". They would then
    go looking for a name collision that does not exist. A CHECK failure is a
    different fault and must not be laundered into this one.
    """
    name = type(e).__name__.lower()
    msg = str(e).lower()
    if "check constraint" in msg or "violates check" in msg:
        return False
    return ("unique" in name or "integrity" in name or "unique" in msg
            or "duplicate key" in msg)


# ═══════════════════════════════════════════════════════════════════════════════
#  Orchestrator — run_rules (impure, admin-only, all seams injected)
# ═══════════════════════════════════════════════════════════════════════════════
def present_dedup_keys(connector_ids: Sequence[str],
                       findings: Sequence[EnrichedFinding]) -> set:
    """PURE. The ledger keys of every finding PRESENT in this scan, for every connector.

    ``resolve_stale`` frees a ledger row whose key is absent from this set. It used to be
    built from the rule engine's ACTIONS, so a finding that was still there but no longer
    routed -- its rule disabled or deleted, its connector switched off, its severity now
    under the rule's floor, its status FAIL -> WARN -- read as fixed. The ticket was marked
    resolved (with a "resolved" notification where the rule asked for one), and the next
    time the finding matched, a second "reopened" ticket was filed for a defect nobody had
    touched. Presence is a fact about the scan, not about routing."""
    idents = {finding_identity(f) for f in findings}
    return {dedup_key(cid, ident) for cid in set(connector_ids) for ident in idents}


def run_rules(store: ConnectorStore, findings: Sequence[EnrichedFinding],
              scan_coverage: set, *, http_post: HttpPost, secret_reader: SecretReader,
              now_epoch: int, hub_base: str = "", workspace_id: str = None,
              smtp_send: Optional[SmtpSend] = None,
              syslog_send: Optional[SyslogSend] = None) -> RunResult:
    """Impure orchestrator (called by the worker after results.put, or a manual
    /notify). Load enabled rules + connectors; match across findings; plan against
    the ledger snapshot; then per send-action: claim/bump → dispatch →
    mark_sent/mark_failed; finally coverage-gated resolve_stale. Delivery counts out.

    ``workspace_id`` (multi-tenancy): when set, ONLY the connectors/rules/ledger of that
    workspace are loaded, so a scan of one tenant's account never fires another tenant's
    connectors. None (single-tenant / no WorkspaceStore) => global, byte-identical."""
    connectors = {c.connector_id: c for c in store.list_connectors(workspace_id=workspace_id)}
    rules = store.list_rules(enabled_only=True, workspace_id=workspace_id)
    rules_by_id = {r.id: r for r in rules}

    # 1. match every finding → collapsed actions
    actions: List[ConnectorAction] = []
    for f in findings:
        actions.extend(match_finding(rules, f, connectors))

    involved = {a.connector_id for a in actions} | {c for c in connectors}
    snapshot = store.ledger_snapshot(list(involved))
    open_rows = store.open_rows(workspace_id=workspace_id)
    present = present_dedup_keys(set(connectors) | {r.connector_id for r in open_rows},
                                 findings)

    send_actions, upserts = plan(actions, snapshot, now_epoch=now_epoch, rules_by_id=rules_by_id)
    ups_by_key = {u.action.dedup_key: u for u in upserts}

    sent = suppressed = failed = digested = resolved = 0
    results: List[DispatchResult] = []
    for a in send_actions:
        c = connectors.get(a.connector_id)
        if not c or not a.finding:
            continue
        up = ups_by_key.get(a.dedup_key)
        if up is None:
            continue
        fkey = finding_key(a.check_id, a.finding.affected[0] if a.finding.affected else "")
        if up.is_new:
            nid = store.claim_notification(up, now_epoch=now_epoch, finding_key_str=fkey)
        else:
            nid = store.bump_notification(up)
            if nid is None:
                nid = store.claim_notification(up, now_epoch=now_epoch, finding_key_str=fkey)
        if nid is None:
            suppressed += 1                 # lost the claim race — already delivered
            continue
        res = dispatch(c, a.finding, http_post=http_post, secret_reader=secret_reader,
                       now_epoch=now_epoch, event_id=a.event_id, template=a.template,
                       fingerprint=a.fingerprint, hub_base=hub_base,
                       smtp_send=smtp_send, syslog_send=syslog_send)
        results.append(res)
        if res.ok:
            store.mark_sent(nid, res, now_epoch); sent += 1
        else:
            store.mark_failed(nid, res, now_epoch); failed += 1

    # 2. coverage-gated auto-resolve (scoped to the workspace's connectors). Rows the
    #    sends above just claimed are open and their findings present, so reading the
    #    open set before the sends loses nothing.
    res_actions, freed = resolve_stale(open_rows, present, scan_coverage, rules_by_id,
                                       now_epoch=now_epoch)
    for dk in freed:
        row = next((r for r in open_rows if r.dedup_key == dk), None)
        if row:
            store.resolve_ledger(row.connector_id, dk, now_epoch)
    for a in res_actions:
        c = connectors.get(a.connector_id)
        if not c or not c.enabled:
            continue
        rf = _resolve_finding(a)
        res = dispatch(c, rf, http_post=http_post, secret_reader=secret_reader,
                       now_epoch=now_epoch, event_id=a.event_id, event_action="resolve",
                       hub_base=hub_base, smtp_send=smtp_send, syslog_send=syslog_send)
        results.append(res)
        if res.ok:
            resolved += 1

    return RunResult(sent=sent, suppressed=suppressed, resolved=resolved, failed=failed,
                     digested=digested, actions=send_actions + res_actions, results=results)


def _resolve_finding(a: ConnectorAction) -> EnrichedFinding:
    """A minimal finding for a resolve dispatch (PagerDuty resolve / Jira close)."""
    return EnrichedFinding(
        check_id=a.check_id, section="", severity="INFO", status="INFO", compliance={},
        remediation_cmd="", risk="", impact="", steps=[], affected=[], count=0, distinct=0,
        account=a.account, on_attack_path=False)


# ═══════════════════════════════════════════════════════════════════════════════
#  Drift digests — ONE summary per (account, window) delivered through the connectors
#  (a sibling path to the per-finding run_rules; own ledger digest_log; own dedup key).
# ═══════════════════════════════════════════════════════════════════════════════
_DIGEST_SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "": 5}


def digest_window(frequency: str, scan_id: str, scan_epoch: int) -> str:
    """PURE. The idempotency window: per_scan (default) → the unique scan_id; daily →
    a UTC day bucket (folds several same-day scans into one digest)."""
    if frequency == "daily":
        return "d:" + datetime.fromtimestamp(int(scan_epoch), tz=timezone.utc).strftime("%Y%m%d")
    return scan_id


def digest_dedup_key(connector_id: str, account: str, window_id: str) -> str:
    """PURE. Stable per (connector, account, window). Disjoint namespace from the
    per-finding dedup_key (a sha1 hex), and lives in a separate table."""
    return f"digest:{connector_id}:{account}:{window_id}"


def compliance_delta(prev: Optional[dict], cur: Optional[dict]) -> Optional[list]:
    """PURE. Per-framework pass_rate change + newly-failed controls between two native
    compliance scorecards. None when either side is missing (first scan / restart)."""
    if not prev or not cur:
        return None
    out = []
    for fw, c in cur.items():
        p = prev.get(fw)
        if not p:
            continue
        d = round(float(c.get("pass_rate", 0)) - float(p.get("pass_rate", 0)), 1)
        newly = sorted(set(c.get("failed_controls", [])) - set(p.get("failed_controls", [])))
        if d != 0 or newly:
            out.append({"framework": fw, "pass_rate_delta": d, "newly_failed_controls": newly})
    return out or None


def _digest_findings(keys: Sequence[str], catalog_by_check: dict, onpath: set) -> List[dict]:
    """finding-keys (check_id|resource) → deduped-by-check entries with severity + on-path."""
    seen, out = set(), []
    for fk in keys:
        cid = fk.split("|", 1)[0]
        if cid in seen:
            continue
        seen.add(cid)
        e = catalog_by_check.get(cid, {})
        out.append({"check_id": cid, "severity": e.get("severity", ""),
                    "resource": fk.split("|", 1)[1] if "|" in fk else "",
                    "on_attack_path": cid in onpath})
    # severity first; on-attack-path wins ties so the CTEM signal is favored in the top cut
    return sorted(out, key=lambda x: (_DIGEST_SEV.get(x["severity"], 5), 0 if x["on_attack_path"] else 1))


def build_drift_digest(*, account: str, scan_id: str, scan_epoch: int, drift: dict,
                       trend: list, mttr: dict, catalog_by_check: dict, onpath: set,
                       compliance_delta: Optional[list] = None, window_id: str,
                       extra_newly_on_path: Sequence[dict] = (),
                       surface_changes: Optional[dict] = None,
                       top: int = 10, hub_base: str = "") -> dict:
    """PURE. Assemble the drift digest from already-computed inputs (the classify_and_diff
    drift dict, trend, mttr, the finding catalog, the on-attack-path set). ``counts``
    carry EVERY folded change (lossless len()); only the displayed lists truncate.
    ``material_change`` is derived from the PERSISTED drift so it survives a restart.

    ``extra_newly_on_path`` carries out-of-band on-attack-path signals that are NOT in
    classify_and_diff's finding lifecycle — the ingest plane's newly-REACHABLE CVEs
    (each ``{check_id, severity, on_attack_path:True}``). They merge into ``newly`` before
    truncation (so they can surface in ``newly_on_path``) and force ``material_change``.

    ``surface_changes`` is what the scan changed on the internet-facing surface (attack
    surface feature 4, ``SurfaceHistory.events``). A newly internet-facing asset, a newly
    opened sensitive port or a verified close forces ``material_change``; an asset merely
    not seen (an incomplete surface) is listed but does not."""
    cur = trend[-1] if trend else {}
    counts = {
        "new": len(drift.get("new", [])), "resolved": len(drift.get("resolved", [])),
        "reopened": len(drift.get("reopened", [])), "mutated": len(drift.get("mutated", [])),
        "still_open": drift.get("still_open", 0), "suppressed": drift.get("suppressed_count", 0),
    }
    posture_delta = drift.get("posture_delta")
    sev_delta = {}
    if len(trend) >= 2:
        prev = trend[-2]
        for k in ("crit", "high", "med", "low"):
            sev_delta[k] = int(cur.get(k, 0)) - int(prev.get(k, 0))
    material = (any(counts[k] for k in ("new", "resolved", "reopened", "mutated"))
                or (posture_delta not in (None, 0, 0.0)) or bool(compliance_delta)
                or bool(extra_newly_on_path)
                or any((surface_changes or {}).get(k) for k in (
                    "newly_internet_facing", "newly_opened_sensitive_port",
                    "no_longer_exposed")))
    newly = _digest_findings(drift.get("new", []), catalog_by_check, onpath)
    if extra_newly_on_path:
        extra = [{"check_id": x.get("check_id", ""), "severity": x.get("severity", ""),
                  "resource": x.get("resource", ""),
                  "on_attack_path": bool(x.get("on_attack_path", True))}
                 for x in extra_newly_on_path]
        newly = sorted(newly + extra,
                       key=lambda x: (_DIGEST_SEV.get(x.get("severity", ""), 5),
                                      0 if x.get("on_attack_path") else 1))
    resolved_wins = _digest_findings(drift.get("resolved", []), catalog_by_check, onpath)
    reopened = _digest_findings(drift.get("reopened", []), catalog_by_check, onpath)
    mean_s = mttr.get("mean_seconds")
    parts = [f"+{counts['new']} new", f"-{counts['resolved']} resolved"]
    if counts["reopened"]:
        parts.append(f"{counts['reopened']} reopened")
    if posture_delta:
        parts.append(f"posture {'▼' if posture_delta < 0 else '▲'}{abs(posture_delta)}")
    sc = surface_changes or {}
    if sc.get("newly_internet_facing"):
        parts.append(f"+{len(sc['newly_internet_facing'])} internet-facing")
    if sc.get("newly_opened_sensitive_port"):
        parts.append(f"{len(sc['newly_opened_sensitive_port'])} newly open sensitive port(s)")
    if sc.get("no_longer_exposed"):
        parts.append(f"-{len(sc['no_longer_exposed'])} no longer exposed")
    return {
        "account": account, "scan_id": scan_id, "ts_epoch": int(scan_epoch),
        "ts_iso": _iso(scan_epoch), "window_id": window_id,
        "posture_score": cur.get("posture_score"), "posture_grade": cur.get("grade"),
        "posture_delta": posture_delta, "counts": counts, "sev_delta": sev_delta,
        "material_change": material,
        # newly_on_path is derived from the SAME truncated list, so it is always a
        # strict subset of newly_exposed (the on-path tie-break keeps them in the cut).
        "newly_exposed": newly[:top], "newly_on_path": [x for x in newly[:top] if x["on_attack_path"]],
        "resolved_wins": resolved_wins[:top], "reopened": reopened[:top],
        "sla": {"open_over_sla": mttr.get("open_over_sla"), "sla_days": mttr.get("sla_days")},
        "mttr_days_mean": round(mean_s / 86400, 1) if mean_s else None,
        "compliance_delta": compliance_delta,
        # the internet-facing surface's own changes (feature 4); counts are lossless,
        # the lists are cut at ``top``
        **({"surface": {
            "counts": {k: len(surface_changes.get(k) or []) for k in (
                "newly_internet_facing", "newly_opened_sensitive_port", "no_longer_exposed",
                "not_seen")},
            **{k: list(surface_changes.get(k) or [])[:top] for k in (
                "newly_internet_facing", "newly_opened_sensitive_port", "no_longer_exposed",
                "not_seen")}}} if surface_changes else {}),
        "headline": f"Drift · acct {account} · " + " · ".join(parts),
        "link": f"{hub_base.rstrip('/')}/accounts/{account}" if hub_base else "",
    }


# ── per-type digest renderers (pure) ────────────────────────────────────────────
def _digest_posture_str(digest: dict) -> str:
    d = digest.get("posture_delta")
    grade = digest.get("posture_grade")
    shown = ("grade withheld: too little of the estate was evaluated"
             if grade in (None, "", "withheld") else str(grade))
    return (f"{digest.get('posture_score', '?')} ({shown})" + (f" Δ{d}" if d else ""))


def render_slack_digest(connector: Connector, digest: dict, *, hub_base: str = "") -> dict:
    cfg = connector.config or {}
    d = digest.get("posture_delta") or 0
    emoji = "🔻" if d < 0 else "🔺" if d > 0 else "🔎"
    c = digest["counts"]
    fields = [_slack_field("New", str(c["new"])), _slack_field("Resolved", str(c["resolved"])),
              _slack_field("Reopened", str(c["reopened"])), _slack_field("Posture", _digest_posture_str(digest))]
    if digest["sla"].get("open_over_sla") is not None:
        fields.append(_slack_field("Over SLA", str(digest["sla"]["open_over_sla"])))
    blocks: List[dict] = [
        {"type": "header", "text": {"type": "plain_text", "emoji": True,
                                    "text": f"{emoji} Drift · acct {digest['account']}"[:150]}},
        {"type": "section", "fields": fields[:10]}]
    if digest["newly_on_path"]:
        txt = "\n".join(f"• {x['check_id']} ({x['severity']})" for x in digest["newly_on_path"][:5])
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"*Newly exposed on attack path:*\n{txt[:2900]}"}})
    if digest.get("link"):
        blocks.append({"type": "actions", "elements": [
            {"type": "button", "style": "primary", "text": {"type": "plain_text", "text": "View in MonitorCloud"}, "url": digest["link"]}]})
    body: Dict = {"text": digest.get("headline", "drift digest")[:3000], "blocks": blocks}
    if (cfg.get("mode", "webhook") == "chat") and cfg.get("channel"):
        body["channel"] = cfg["channel"]
    return body


def render_jira_digest(connector: Connector, digest: dict) -> dict:
    cfg = connector.config or {}
    project = ({"id": cfg["project_id"]} if cfg.get("project_id") else {"key": cfg.get("project_key", "SEC")})
    issuetype = ({"id": cfg["issue_type_id"]} if cfg.get("issue_type_id") else {"name": cfg.get("issue_type", "Task")})
    c = digest["counts"]
    content = [_adf_text(digest.get("headline", "")),
               _adf_heading("Change since last scan"),
               _adf_text(f"New {c['new']} · Resolved {c['resolved']} · Reopened {c['reopened']} · "
                         f"Mutated {c['mutated']} · Still open {c['still_open']} · Posture {_digest_posture_str(digest)}")]
    if digest["newly_on_path"]:
        content.append(_adf_heading("Newly exposed on an attack path"))
        content.append({"type": "bulletList", "content": [
            {"type": "listItem", "content": [_adf_text(f"{x['check_id']} ({x['severity']})")]}
            for x in digest["newly_on_path"][:15]]})
    return {"fields": {"project": project, "issuetype": issuetype,
                       "summary": digest.get("headline", "MonitorCloud drift digest")[:255],
                       "description": {"type": "doc", "version": 1, "content": content},
                       "labels": ["overwatch", "drift-digest", f"owdigest-{digest['scan_id']}"[:255]]}}


def render_pagerduty_digest(connector: Connector, digest: dict, *, hub_base: str = "") -> dict:
    d = digest.get("posture_delta") or 0
    sev = "error" if d < -10 else "warning" if d < 0 else "info"
    body = {
        "event_action": "trigger",
        "dedup_key": f"overwatch:digest:{digest['account']}:{digest['window_id']}",
        "client": "MonitorCloud CNAPP",
        "payload": {"summary": digest.get("headline", "MonitorCloud drift digest")[:1024],
                    "source": f"aws:{digest['account']}", "severity": sev, "component": "drift-digest",
                    "custom_details": {"counts": digest["counts"], "posture_delta": d,
                                       "newly_on_path": digest["newly_on_path"], "sla": digest["sla"]}},
    }
    if digest.get("link"):
        body["client_url"] = digest["link"]
        body["links"] = [{"href": digest["link"], "text": "View in MonitorCloud"}]
    return body


def render_splunk_digest(connector: Connector, digest: dict) -> dict:
    cfg = connector.config or {}
    envelope = {"host": "overwatch", "source": "overwatch-cnapp",
                "sourcetype": cfg.get("digest_sourcetype", "overwatch:drift"), "event": digest,
                "fields": {"account_id": digest["account"], "material": str(digest["material_change"]).lower(),
                           "new": str(digest["counts"]["new"])}}
    if cfg.get("index"):
        envelope["index"] = cfg["index"]
    return envelope


def render_webhook_digest(connector: Connector, digest: dict, *, event_id: str,
                          now_epoch: int) -> bytes:
    envelope = {"specversion": "overwatch/v1", "id": event_id, "type": "overwatch.drift_digest",
                "timestamp": _iso(now_epoch), "ts_epoch": int(now_epoch), "source": "overwatch",
                "account": digest["account"], "data": digest}
    return json.dumps(envelope, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _digest_lines(digest: dict) -> List[str]:
    """The plain-text digest body every ticketing and email destination shares."""
    c = digest.get("counts") or {}
    lines = [digest.get("headline", "MonitorCloud drift digest"), "",
             f"New {c.get('new', 0)} · Resolved {c.get('resolved', 0)} · Reopened "
             f"{c.get('reopened', 0)} · Mutated {c.get('mutated', 0)} · Still open "
             f"{c.get('still_open', 0)}",
             f"Posture {_digest_posture_str(digest)}"]
    for title, key in (("NEWLY EXPOSED ON AN ATTACK PATH", "newly_on_path"),
                       ("NEW", "newly_exposed"), ("RESOLVED", "resolved_wins"),
                       ("REOPENED", "reopened")):
        rows = digest.get(key) or []
        if rows:
            lines += ["", title] + [f"- {x.get('check_id', '')} ({x.get('severity', '')})"
                                    for x in rows[:15]]
    sla = digest.get("sla") or {}
    if sla.get("open_over_sla") is not None:
        lines += ["", f"Open past SLA: {sla['open_over_sla']}"]
    if digest.get("mttr_days_mean") is not None:
        lines.append(f"Mean time to remediate: {digest['mttr_days_mean']} days")
    for d in (digest.get("compliance_delta") or [])[:10]:
        lines.append(f"Compliance {d.get('framework')}: "
                     f"{float(d.get('pass_rate_delta') or 0):+} pass rate"
                     + (f", newly failing {', '.join(d.get('newly_failed_controls')[:8])}"
                        if d.get("newly_failed_controls") else ""))
    if digest.get("link"):
        lines += ["", f"Open in MonitorCloud: {digest['link']}"]
    return lines


def _digest_severity(digest: dict) -> str:
    d = digest.get("posture_delta") or 0
    return "HIGH" if d < -10 else "MEDIUM" if d < 0 else "INFO"


def _digest_siem_event(connector: Connector, digest: dict, *, event_id: str,
                       now_epoch: int) -> str:
    """One CEF / LEEF / JSON event for a digest, in the connector's syslog format."""
    c = digest.get("counts") or {}
    sev = _digest_severity(digest)
    fmt = _syslog_format(connector)
    if fmt == "json":
        return render_webhook_digest(connector, digest, event_id=event_id,
                                     now_epoch=now_epoch).decode("utf-8")
    nums = [("newFindings", c.get("new", 0)), ("resolvedFindings", c.get("resolved", 0)),
            ("reopenedFindings", c.get("reopened", 0)),
            ("postureDelta", digest.get("posture_delta") if digest.get("posture_delta")
             is not None else "")]
    if fmt == "leef":
        attrs = [("devTime", str(int(now_epoch) * 1000)), ("sev", str(_SIEM_SEV10[sev])),
                 ("cat", "drift-digest"), ("externalId", event_id),
                 ("accountId", digest.get("account", ""))] + [(k, str(v)) for k, v in nums]
        attrs.append(("msg", digest.get("headline", "")[:_SIEM_TEXT_CAP]))
        return ("LEEF:2.0|MonitorCloud|CNAPP|%s|DRIFT-DIGEST|x09|" % _EVENT_VERSION
                + "\t".join(f"{k}={_leef_value(v)}" for k, v in attrs if v != ""))
    ext = [("rt", str(int(now_epoch) * 1000)), ("externalId", event_id), ("cat", "drift-digest"),
           ("cs1Label", "accountId"), ("cs1", digest.get("account", "")),
           ("cn1Label", "newFindings"), ("cn1", c.get("new", 0)),
           ("cn2Label", "resolvedFindings"), ("cn2", c.get("resolved", 0)),
           ("cn3Label", "reopenedFindings"), ("cn3", c.get("reopened", 0)),
           ("msg", digest.get("headline", "")[:_SIEM_TEXT_CAP])]
    if digest.get("posture_delta") is not None:
        ext += [("cfp1Label", "postureDelta"), ("cfp1", digest["posture_delta"])]
    head = "|".join(_cef_header(x) for x in ("CEF:0", "MonitorCloud", "CNAPP", _EVENT_VERSION,
                                            "DRIFT-DIGEST", digest.get("headline", "")[:512],
                                            _SIEM_SEV10[sev]))
    return head + "|" + " ".join(f"{k}={_cef_value(v)}" for k, v in ext if v != "")


def render_digest(connector: Connector, digest: dict, *, event_id: str = "", now_epoch: int = 0,
                  hub_base: str = "") -> Union[dict, bytes]:
    t, cfg = connector.type, (connector.config or {})
    headline = digest.get("headline", "MonitorCloud drift digest")
    if t == "slack":
        return render_slack_digest(connector, digest, hub_base=hub_base)
    if t == "jira":
        return render_jira_digest(connector, digest)
    if t == "pagerduty":
        return render_pagerduty_digest(connector, digest, hub_base=hub_base)
    if t == "splunk":
        return render_splunk_digest(connector, digest)
    if t == "webhook":
        return render_webhook_digest(connector, digest, event_id=event_id, now_epoch=now_epoch)
    if t == "sdp":
        # Was missing: a ServiceDesk Plus connector that opted into digests raised here
        # on every scan and logged a failed delivery each time.
        req: Dict[str, object] = {"subject": _one_line(headline)[:250],
                                  "description": "\n".join(_digest_lines(digest)),
                                  "priority": {"name": cfg.get("priority") or "Low"}}
        for fld, key in (("group", "group"), ("category", "category"),
                         ("requester", "requester"), ("technician", "technician")):
            if cfg.get(key):
                req[fld] = {"name": cfg[key]}
        return {"request": req}
    if t == "servicenow":
        body: Dict[str, object] = {
            "short_description": _one_line(headline)[:160],
            "description": "\n".join(_digest_lines(digest))[:_SN_DESCRIPTION_CAP],
            "impact": "3", "urgency": "3", "correlation_display": "MonitorCloud",
            "correlation_id": f"overwatch:digest:{digest.get('account')}:"
                              f"{digest.get('window_id')}"[:100]}
        for key in ("assignment_group", "caller_id", "category", "subcategory"):
            if cfg.get(key):
                body[key] = str(cfg[key])
        return body
    if t == "freshservice":
        body = {"subject": _one_line(headline)[:255],
                "description": "<pre>" + html.escape("\n".join(_digest_lines(digest))) + "</pre>",
                "email": cfg.get("requester_email", ""), "priority": 1,
                "status": _FS_STATUS_OPEN, "tags": ["overwatch", "drift-digest"]}
        if cfg.get("group_id") is not None:
            body["group_id"] = int(cfg["group_id"])
        return body
    if t == "connectwise":
        return {"summary": _one_line(headline)[:100],
                "initialDescription": "\n".join(_digest_lines(digest)),
                "board": {"name": cfg.get("board", "")},
                "company": {"identifier": cfg.get("company_identifier", "")}}
    if t == "github":
        return {"title": _one_line(headline)[:256],
                "body": _md_fence("\n".join(_digest_lines(digest))),
                "labels": ["overwatch", "drift-digest"]}
    if t == "teams":
        c = digest.get("counts") or {}
        facts = [{"title": k, "value": str(v)} for k, v in (
            ("New", c.get("new", 0)), ("Resolved", c.get("resolved", 0)),
            ("Reopened", c.get("reopened", 0)), ("Posture", _digest_posture_str(digest)))]
        blocks: List[dict] = [{"type": "TextBlock", "size": "Medium", "weight": "Bolder",
                               "wrap": True, "text": _one_line(headline)[:300]},
                              {"type": "FactSet", "facts": facts}]
        onpath = digest.get("newly_on_path") or []
        if onpath:
            blocks.append({"type": "TextBlock", "wrap": True, "text": "Newly exposed on an "
                           "attack path: " + ", ".join(x.get("check_id", "") for x in onpath[:8])})
        actions = ([{"type": "Action.OpenUrl", "title": "View in MonitorCloud",
                     "url": digest["link"]}] if digest.get("link") else [])
        return _teams_message(blocks, actions)
    if t == "email":
        return _build_email(cfg, subject=f"[MonitorCloud] {headline}", lines=_digest_lines(digest),
                            event_id=event_id, now_epoch=now_epoch,
                            headers={"X-OverWatch-Account": str(digest.get("account", "")),
                                     "X-OverWatch-Digest": str(digest.get("window_id", ""))})
    if t in _SYSLOG_TYPES:
        return syslog_frame(connector, _digest_siem_event(connector, digest, event_id=event_id,
                                                          now_epoch=now_epoch),
                            severity=_digest_severity(digest), now_epoch=now_epoch,
                            msgid="digest")
    if t == "sentinel":
        rec = _sentinel_record(now_epoch=now_epoch, event_type="overwatch.drift_digest",
                               event_id=event_id, account=str(digest.get("account", "")),
                               Title=headline, Severity=_digest_severity(digest),
                               Link=digest.get("link", ""), Details=digest)
        return json.dumps([rec], separators=(",", ":"), sort_keys=True,
                          ensure_ascii=False).encode("utf-8")
    if t == "sumologic":
        return render_webhook_digest(connector, digest, event_id=event_id, now_epoch=now_epoch)
    if t == "elastic":
        return {"@timestamp": _iso(now_epoch), "message": headline,
                "event": {"kind": "state", "category": ["configuration"], "type": ["info"],
                          "action": "digest", "id": event_id or "ow_dig",
                          "dataset": "overwatch.drift_digest"},
                "cloud": {"account": {"id": digest.get("account", "")}},
                "observer": {"vendor": "MonitorCloud", "product": "CNAPP"},
                "overwatch": digest}
    raise ValueError(f"unknown connector type {t!r}")


def dispatch_digest(connector: Connector, digest: dict, *, http_post: HttpPost,
                    secret_reader: SecretReader, now_epoch: int, event_id: str = "",
                    hub_base: str = "", smtp_send: Optional[SmtpSend] = None,
                    syslog_send: Optional[SyslogSend] = None) -> DispatchResult:
    """Impure boundary — reuses request_for / interpret_response / _resolve_secret /
    _scrub unchanged (they are per-type + payload-shape-agnostic), so the SSRF guard,
    byte-stable webhook signing, and secret-scrubbing all carry over."""
    if not connector.enabled:
        return DispatchResult(False, 0, error="connector disabled", detail="skipped")
    secret = token = None
    try:
        payload = render_digest(connector, digest, event_id=event_id, now_epoch=now_epoch, hub_base=hub_base)
        secret = _resolve_secret(connector, secret_reader)
        res, token = _send(connector, payload, secret, http_post=http_post,
                           smtp_send=smtp_send, syslog_send=syslog_send,
                           event_id=event_id, now_epoch=now_epoch)
        return replace(res, error=_scrub(res.error, secret, token),
                       detail=_scrub(res.detail, secret, token) or "")
    except Exception as e:                              # noqa: BLE001
        return DispatchResult(False, 0, error=_scrub(f"{type(e).__name__}: {e}", secret, token),
                              detail="digest dispatch error")


def _digest_opt_in(c: Connector, account: str) -> bool:
    if c.type in INBOUND_TYPES:
        return False
    d = (c.config or {}).get("digest") or {}
    if not d.get("enabled"):
        return False
    globs = d.get("account_globs")
    return True if not globs else any(_glob(g, account) for g in globs)


def run_digest(store: ConnectorStore, digest: dict, *, http_post: HttpPost,
               secret_reader: SecretReader, now_epoch: int, hub_base: str = "",
               workspace_id: str = None, smtp_send: Optional[SmtpSend] = None,
               syslog_send: Optional[SyslogSend] = None) -> RunResult:
    """Impure orchestrator (sibling to run_rules). For each enabled connector that
    opts into digests (config.digest.enabled): apply the material/min_new gates, then
    claim-then-send exactly once per (connector, account, window). ``workspace_id`` scopes
    the connector set to one tenant (None => global)."""
    conns = [c for c in store.list_connectors(workspace_id=workspace_id)
             if c.enabled and _digest_opt_in(c, digest["account"])]
    digested = failed = 0
    results: List[DispatchResult] = []
    for c in conns:
        d = (c.config or {}).get("digest") or {}
        if d.get("only_on_material_change", True) and not digest["material_change"]:
            continue
        if digest["counts"]["new"] < int(d.get("min_new", 0)):
            continue
        dk = digest_dedup_key(c.connector_id, digest["account"], digest["window_id"])
        nid = store.claim_digest(c.connector_id, digest, dk, now_epoch=now_epoch)
        if nid is None:
            continue                                    # window already sent → idempotent skip
        eid = "ow_dig_" + hashlib.sha1(dk.encode()).hexdigest()[:16]
        res = dispatch_digest(c, digest, http_post=http_post, secret_reader=secret_reader,
                              now_epoch=now_epoch, event_id=eid, hub_base=hub_base,
                              smtp_send=smtp_send, syslog_send=syslog_send)
        results.append(res)
        if res.ok:
            store.mark_digest_sent(nid, res, now_epoch); digested += 1
        else:
            store.mark_digest_failed(nid, res, now_epoch); failed += 1
    return RunResult(digested=digested, failed=failed, results=results)


# ═══════════════════════════════════════════════════════════════════════════════
#  Ticket status read-back (AccuKnox parity P0.1) — "bidirectional" done honestly
#
#  MonitorCloud READS the state of the tickets it filed, on the connector egress it
#  already has. What it does with the answer is deliberately small: it records it
#  (ticket_status) so the console can show a ticket next to its finding and flag a
#  disagreement. It never resolves a finding, never frees the ledger row and never
#  writes to the lifecycle store: a ticket closed as "won't fix" or closed by a bulk
#  clean-up says nothing about whether the misconfiguration is still there, and only
#  a rescan can say that (review R-04).
# ═══════════════════════════════════════════════════════════════════════════════
TICKET_STATES = ("open", "in_progress", "resolved", "closed", "unknown")


@dataclass(frozen=True)
class TicketStatus:
    state: str                         # one of TICKET_STATES
    raw: str = ""                      # the tracker's own status label, for display
    error: Optional[str] = None        # set when the read itself failed


def status_request(connector: Connector, external_ref: str,
                   secret: Optional[str]) -> HttpRequest:
    """PURE. The read-only GET for one ticket's status."""
    t, cfg = connector.type, (connector.config or {})
    ref = urllib.parse.quote(str(external_ref), safe="")
    if t == "jira":
        site = cfg.get("site", "").rstrip("/")
        return HttpRequest("GET", f"{site}/rest/api/3/issue/{ref}?fields=status,resolution",
                           {"Accept": "application/json",
                            "Authorization": _basic(cfg.get("email", ""), secret or "")})
    if t == "sdp":
        headers = {"Accept": "application/vnd.manageengine.sdp.v3+json"}
        if (cfg.get("deployment") or "onprem") == "cloud":
            headers["Authorization"] = f"Zoho-oauthtoken {secret or ''}"
        else:
            headers["authtoken"] = secret or ""
        return HttpRequest("GET", f"{_sdp_url(cfg)}/{ref}", headers)
    if t == "servicenow":
        url = (f"{(cfg.get('instance_url') or '').rstrip('/')}/api/now/table/{_sn_table(cfg)}/"
               f"{ref}?sysparm_fields=state,number&sysparm_display_value=all")
        return HttpRequest("GET", url, {"Accept": "application/json",
                                        "Authorization": _sn_auth(cfg, secret)})
    if t == "freshservice":
        return HttpRequest("GET", f"{(cfg.get('base_url') or '').rstrip('/')}/api/v2/tickets/{ref}",
                           {"Accept": "application/json",
                            "Authorization": _basic(secret or "", "X")})
    if t == "connectwise":
        return HttpRequest("GET", f"{_cw_base(cfg)}/service/tickets/{ref}",
                           _cw_headers(cfg, secret))
    if t == "github":
        return HttpRequest("GET", f"{_gh_api(cfg)}/repos/{cfg.get('repo', '')}/issues/{ref}",
                           _gh_headers(secret))
    raise ValueError(f"{t!r} connectors do not file tickets; there is no status to read")


#: ServiceNow incident.state values (the out-of-box choice list).
_SN_INCIDENT_STATE = {"1": "open", "2": "in_progress", "3": "in_progress",
                      "6": "resolved", "7": "closed", "8": "closed"}
#: Display labels, for tables whose numeric states differ (Security Incident Response,
#: custom tables). A label not listed is "unknown" with the label kept, never a guess.
_LABEL_STATE = {
    "new": "open", "open": "open", "draft": "open",
    "in progress": "in_progress", "work in progress": "in_progress", "on hold": "in_progress",
    "onhold": "in_progress", "pending": "in_progress", "analysis": "in_progress",
    "contain": "in_progress", "eradicate": "in_progress", "recover": "in_progress",
    "review": "in_progress", "assigned": "in_progress",
    "resolved": "resolved", "completed": "resolved",
    "closed": "closed", "canceled": "closed", "cancelled": "closed",
    "closed complete": "closed", "closed incomplete": "closed", "closed skipped": "closed",
}
_FS_STATUS = {2: "open", 3: "in_progress", 4: "resolved", 5: "closed"}


def interpret_status(connector: Connector, resp: HttpResp) -> TicketStatus:
    """PURE. Map the tracker's answer onto TICKET_STATES. A status the map does not know
    is ``unknown`` with the raw label kept: inventing "open" or "closed" for a workflow
    state MonitorCloud has never seen would be the guess this module refuses elsewhere."""
    t = connector.type
    sc = resp.status_code
    if sc == 404:
        return TicketStatus("unknown", "", error="ticket not found (deleted, moved, or no "
                                                 "longer visible to the connector's account)")
    if sc != 200:
        return TicketStatus("unknown", "", error=(resp.text or "").strip()[:200] or f"HTTP {sc}")
    j = _try_json(resp.text) or {}
    if t == "jira":
        fields = j.get("fields") or {}
        st = fields.get("status") or {}
        cat = ((st.get("statusCategory") or {}).get("key") or "").lower()
        raw = str(st.get("name") or "")
        if cat == "new":
            return TicketStatus("open", raw)
        if cat == "indeterminate":
            return TicketStatus("in_progress", raw)
        if cat == "done":
            return TicketStatus("resolved" if fields.get("resolution") else "closed", raw)
        return TicketStatus("unknown", raw)
    if t == "sdp":
        rs = j.get("response_status") or {}
        if isinstance(rs, list):
            rs = rs[0] if rs else {}
        if rs.get("status_code") not in (None, _SDP_OK):
            return TicketStatus("unknown", "", error=f"SDP {rs.get('status_code')}")
        raw = str(((j.get("request") or {}).get("status") or {}).get("name") or "")
        return TicketStatus(_LABEL_STATE.get(raw.strip().lower(), "unknown"), raw)
    if t == "servicenow":
        r = j.get("result") if isinstance(j.get("result"), dict) else {}
        st = r.get("state")
        value = str((st.get("value") if isinstance(st, dict) else st) or "")
        label = str(st.get("display_value") if isinstance(st, dict) else "") or value
        if _sn_table(connector.config or {}) == "incident" and value in _SN_INCIDENT_STATE:
            return TicketStatus(_SN_INCIDENT_STATE[value], label)
        return TicketStatus(_LABEL_STATE.get(label.strip().lower(), "unknown"), label)
    if t == "freshservice":
        tk = j.get("ticket") if isinstance(j.get("ticket"), dict) else {}
        code = tk.get("status")
        return TicketStatus(_FS_STATUS.get(code, "unknown"), str(code if code is not None else ""))
    if t == "connectwise":
        raw = str((j.get("status") or {}).get("name") or "")
        if j.get("closedFlag") is True:
            return TicketStatus("closed", raw)
        low = raw.lower().lstrip(">").strip()
        if _LABEL_STATE.get(low) in ("open", "in_progress"):
            return TicketStatus(_LABEL_STATE[low], raw)
        # Not closed (ConnectWise says so explicitly) and in a board status MonitorCloud
        # does not recognise: open is the one claim the data supports.
        return TicketStatus("open", raw)
    if t == "github":
        state = str(j.get("state") or "")
        reason = str(j.get("state_reason") or "")
        if state == "open":
            return TicketStatus("open", "open")
        if state == "closed":
            return TicketStatus("resolved" if reason == "completed" else "closed",
                                f"closed ({reason})" if reason else "closed")
        return TicketStatus("unknown", state)
    return TicketStatus("unknown", "", error=f"{t!r} has no ticket status")


def sync_ticket_status(store: ConnectorStore, *, http_post: HttpPost,
                       secret_reader: SecretReader, now_epoch: int,
                       workspace_id: str = None, limit: int = 200,
                       held=None) -> dict:
    """Impure orchestrator. For each ENABLED ticketing connector that opted in with
    ``config.status_sync``, read back up to ``limit`` tickets in total (least recently
    synced first) and record what the tracker says. Read-only toward the tracker; it
    writes ticket_status and nothing else. Returns counts per outcome.

    ``held(connector)`` answers why a connector's workspace takes no calls (it is
    suspended or archived), or None. A held connector is counted, never called."""
    out = {"connectors": 0, "synced": 0, "errors": 0, "held": 0}
    budget = max(0, int(limit))
    for c in store.list_connectors(workspace_id=workspace_id):
        if budget <= 0:
            break
        if not c.enabled or c.type not in _TICKETING or not (c.config or {}).get("status_sync"):
            continue
        if held is not None and held(c):
            out["held"] += 1
            continue
        out["connectors"] += 1
        rows = store.tickets_to_sync(c.connector_id, limit=budget)
        budget -= len(rows)
        secret = None
        try:
            secret = _resolve_secret(c, secret_reader)
        except Exception as e:                          # noqa: BLE001
            for row in rows:
                out["errors"] += 1
                store.record_ticket_status(row, TicketStatus(
                    "unknown", error=f"secret unavailable: {type(e).__name__}"), now_epoch)
            continue
        for row in rows:
            try:
                req = status_request(c, row["external_ref"], secret)
                resp = http_post(req.url, method="GET", headers=req.headers, json_body=None,
                                 data=None, timeout=req.timeout)
                st = interpret_status(c, resp)
            except Exception as e:                      # noqa: BLE001
                st = TicketStatus("unknown", error=f"{type(e).__name__}: {e}")
            if st.error:
                st = replace(st, error=_scrub(st.error, secret))
                out["errors"] += 1
            else:
                out["synced"] += 1
            store.record_ticket_status(row, st, now_epoch)
    return out


def ticket_discrepancy(ticket_state: str, finding_present: Optional[bool]) -> Optional[str]:
    """PURE. The disagreement worth showing, or None.

    * ``ticket_closed_finding_open`` -- the tracker says done, the latest scan still sees
      the finding. The common, useful case: closed as won't-fix, closed by a bulk
      clean-up, or fixed in one place and not another.
    * ``finding_resolved_ticket_open`` -- a rescan no longer sees it and the ticket is
      still open: somebody can close it.

    ``finding_present`` is None when no scan established it either way (no stored scan,
    or the check was not evaluated). That is never a disagreement: "the scan resolved the
    finding" needs a scan that looked (rule 2; review 2026-11-29, CB-3)."""
    if finding_present is None:
        return None
    if ticket_state in ("resolved", "closed") and finding_present:
        return "ticket_closed_finding_open"
    if ticket_state in ("open", "in_progress") and not finding_present:
        return "finding_resolved_ticket_open"
    return None


def finding_presence(check_id: Optional[str], payload: Optional[dict]):
    """PURE. Whether the latest scan holds a check's finding: ``(present, reason)``.

    True when the check is in the scan's finding catalog (a FAIL or a WARN). False only
    when the scan evaluated the check and it passed: a PASS result and no NOT EVALUATED
    one. Otherwise None, with the reason in words: an absent finding is evidence of a fix
    only if something looked."""
    if not payload:
        return None, "no scan of this account is stored"
    if not check_id:
        return None, "the ticket names no check"
    if any(e.get("check_id") == check_id for e in payload.get("finding_catalog") or []):
        return True, ""
    mine = [r for r in payload.get("results") or [] if r.get("check_id") == check_id]
    if any(str(r.get("message") or "").startswith("NOT EVALUATED") for r in mine):
        return None, "the latest scan could not evaluate this check"
    if any(r.get("status") == "PASS" for r in mine):
        return False, ""
    return None, "the latest scan holds no PASS, FAIL or WARN result for this check"
