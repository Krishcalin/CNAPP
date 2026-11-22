"""cnapp_threatfeed_fetch — pull threat intelligence from MISP feeds and an OpenCTI platform.

OPT-IN AND OPERATOR-CONFIGURED. Nothing here runs unless the hub was started with
``CNAPP_THREATINTEL_LIVE_FETCH=1`` and given at least one source, and no host is written in
this file: every URL is the operator's (docs/DECISIONS.md, D33). The hub asks; it sends
nothing about the estate. A MISP feed is fetched with plain GETs. OpenCTI is asked two fixed
GraphQL queries (below) that name no account, resource or finding.

This module opens no socket itself. It is handed ``http_get`` and ``http_post_json`` (the
hardened primitives in ``aws_vulnfeed_fetch``: https only, a per-call host allowlist that is
re-checked on every redirect, byte-capped, timed out) and tests hand it fakes.

EVERYTHING IS BOUNDED, AND EVERY BOUND IS REPORTED. A feed can list thousands of events and
a platform can hold millions of indicators, so each source reads the newest N and says
"N of M" in its result. A source that fails does not fail the others: its result carries
the reason, and the refresh keeps what the other sources returned.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional
from urllib.parse import urlsplit

from engine import cnapp_threatfeed as tf

MAX_MANIFEST_BYTES = 64 * 1024 * 1024       # a public feed's manifest runs to megabytes
MAX_EVENT_BYTES = 32 * 1024 * 1024
MAX_GRAPHQL_BYTES = 32 * 1024 * 1024
DEFAULT_MISP_MAX_EVENTS = 50
DEFAULT_OPENCTI_MAX_RELATIONSHIPS = 2000
DEFAULT_OPENCTI_MAX_INDICATORS = 5000
OPENCTI_PAGE = 200
#: How many newest reports a refresh keeps for the screen (titles and counts, no indicators).
MAX_REPORTS = 200

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# The two questions asked of OpenCTI. Field and argument names are the schema's own
# (cnapp_threatfeed's docstring lists where each was read).
Q_RELATIONSHIPS = """
query OverWatchVulnerabilityContext($first: Int, $after: ID) {
  stixCoreRelationships(first: $first, after: $after, toTypes: ["Vulnerability"]) {
    pageInfo { hasNextPage endCursor globalCount }
    edges { node {
      relationship_type
      from { __typename
        ... on IntrusionSet { name }
        ... on ThreatActorGroup { name }
        ... on Campaign { name }
        ... on Malware { name malware_types }
      }
      to { __typename ... on Vulnerability { name x_opencti_cisa_kev } }
    } }
  }
}
""".strip()

Q_INDICATORS = """
query OverWatchIndicators($first: Int, $after: ID) {
  indicators(first: $first, after: $after) {
    pageInfo { hasNextPage endCursor globalCount }
    edges { node { name pattern pattern_type revoked x_opencti_detection } }
  }
}
""".strip()


@dataclass(frozen=True)
class MispFeed:
    """A MISP-format feed directory: ``<url>/manifest.json`` and ``<url>/<uuid>.json``."""
    name: str
    url: str
    max_events: int = DEFAULT_MISP_MAX_EVENTS

    @property
    def kind(self) -> str:
        return "misp-feed"


@dataclass(frozen=True)
class OpenCti:
    """An OpenCTI platform: ``<url>/graphql``, authorised by an API token."""
    name: str
    url: str
    token: str = field(repr=False, default="")       # never printed, logged or returned
    max_relationships: int = DEFAULT_OPENCTI_MAX_RELATIONSHIPS
    max_indicators: int = DEFAULT_OPENCTI_MAX_INDICATORS

    @property
    def kind(self) -> str:
        return "opencti"


def host_of(url: str) -> str:
    return (urlsplit(str(url or "")).hostname or "").lower()


def _result(src, **kw) -> dict:
    """One source's outcome. It names the host, never the full URL's query and never a token."""
    return {"name": src.name, "kind": src.kind, "host": host_of(src.url), "ok": True,
            "detail": "", "cves": 0, "indicators": 0, **kw}


# ── MISP feed ─────────────────────────────────────────────────────────────────────────
def fetch_misp_feed(src: MispFeed, builder: tf.FeedBuilder, reports: List[dict], *,
                    http_get: Callable[..., bytes], timeout: float) -> dict:
    base = src.url.rstrip("/")
    allowed = {host_of(base)}
    out = _result(src, events_total=0, events_read=0, events_failed=0, skipped={})
    try:
        manifest = json.loads(http_get(f"{base}/manifest.json", allowed_hosts=allowed,
                                       max_bytes=MAX_MANIFEST_BYTES, timeout=timeout))
    except Exception as e:                            # noqa: BLE001 - recorded, not raised
        return {**out, "ok": False, "detail": f"the manifest could not be read: {_reason(e)}"}
    try:
        events = tf.misp_manifest_events(manifest)
    except Exception as e:                            # noqa: BLE001 - recorded, not raised
        # A manifest of the wrong shape is the source's failure, said as such; it used
        # to raise out of the pull (review 2026-11-22 follow-up, TF-3).
        return {**out, "ok": False, "detail": f"the manifest could not be read: {_reason(e)}"}
    out["events_total"] = len(events)
    if not events:
        return {**out, "ok": False, "detail": "the manifest lists no events"}
    before = builder.counts()
    skipped: Dict[str, int] = {}
    for meta in events[:max(0, int(src.max_events))]:
        # the uuid becomes a path segment: only a uuid is ever put there
        if not _UUID.match(meta["uuid"]):
            out["events_failed"] += 1
            continue
        try:
            doc = json.loads(http_get(f"{base}/{meta['uuid']}.json", allowed_hosts=allowed,
                                      max_bytes=MAX_EVENT_BYTES, timeout=timeout))
        except Exception:                             # noqa: BLE001 - one event, counted
            out["events_failed"] += 1
            continue
        try:
            intel = tf.misp_event_intel(doc)
        except Exception:                             # noqa: BLE001 - one event, counted
            # One event of the wrong shape (a Tag that is not a list, a timestamp too
            # large for an integer) failed the whole source and discarded every good
            # event beside it (review 2026-11-22 follow-up, TF-3).
            intel = None
        if intel is None:
            out["events_failed"] += 1
            continue
        out["events_read"] += 1
        builder.misp_event(intel, src.name)
        for reason, n in intel["skipped"].items():
            skipped[reason] = skipped.get(reason, 0) + n
        reports.append({
            "source": src.name, "kind": src.kind, "title": intel["info"], "date": intel["date"],
            "timestamp": intel["timestamp"], "org": intel["org"],
            "threat_level_id": intel["threat_level_id"],
            "actors": intel["actors"], "ransomware": intel["ransomware"], "cves": intel["cves"],
            "indicator_count": len(intel["domains"]) + len(intel["cidrs"]) + len(intel["hashes"]),
        })
    after = builder.counts()
    out["cves"] = after["cves"] - before["cves"]
    out["indicators"] = sum(after[k] - before[k] for k in ("domains", "cidrs", "hashes"))
    out["skipped"] = skipped
    read, total = out["events_read"], out["events_total"]
    # "most recently updated": a manifest's timestamp is when the event last changed
    out["detail"] = (f"the {read} most recently updated of {total} events" if total > read
                     else f"all {read} events")
    if out["events_failed"]:
        out["detail"] += f"; {out['events_failed']} could not be read"
        out["partial"] = True          # the refresher keeps the last full pull (TF-2)
    if read == 0:
        out["ok"] = False
        out["detail"] = f"none of the {total} events listed could be read"
    return out


# ── OpenCTI ───────────────────────────────────────────────────────────────────────────
def _graphql(src: OpenCti, query: str, variables: dict, *, http_post_json, timeout: float) -> dict:
    """One GraphQL call. Raises with the platform's own error text (never the token)."""
    url = src.url.rstrip("/") + "/graphql"
    raw = http_post_json(url, {"query": query, "variables": variables},
                         allowed_hosts={host_of(url)}, max_bytes=MAX_GRAPHQL_BYTES,
                         timeout=timeout, headers={"Authorization": "Bearer " + src.token})
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("the answer is not a GraphQL response")
    if doc.get("errors"):
        first = doc["errors"][0] if isinstance(doc["errors"], list) and doc["errors"] else {}
        raise ValueError(str((first or {}).get("message") or "the platform answered with an error")[:300])
    data = doc.get("data")
    if not isinstance(data, dict):
        raise ValueError("the answer carries no data")
    return data


def _pages(src: OpenCti, query: str, root: str, limit: int, *, http_post_json, timeout: float):
    """Nodes of a paged connection, up to ``limit``. Yields ``(node, total)`` where total is
    the platform's own ``globalCount`` (None when it did not give one)."""
    after = None
    seen = 0
    cursors = set()
    # Every page is counted against a budget: enough pages for ``limit`` nodes, and two
    # more. A page of null nodes with hasNextPage set made this loop for ever, and the
    # refresh that ran it never finished (review 2026-11-22 follow-up, TF-1).
    budget = -(-max(limit, 1) // OPENCTI_PAGE) + 2
    pages = 0
    while seen < limit:
        pages += 1
        if pages > budget:
            raise ValueError(f"the platform kept answering with more pages after {budget}; "
                             f"stopped after {seen} nodes")
        data = _graphql(src, query, {"first": min(OPENCTI_PAGE, limit - seen), "after": after},
                        http_post_json=http_post_json, timeout=timeout)
        conn = data.get(root) or {}
        info = conn.get("pageInfo") or {}
        total = info.get("globalCount") if isinstance(info.get("globalCount"), int) else None
        edges = conn.get("edges") or []
        got = 0
        for e in edges:
            node = (e or {}).get("node") if isinstance(e, dict) else None
            if node is not None:
                seen += 1
                got += 1
                yield node, total
                if seen >= limit:
                    return
        if not info.get("hasNextPage") or not info.get("endCursor") or not edges:
            return
        cursor = info["endCursor"]
        if got == 0 or cursor in cursors:
            raise ValueError("the platform's pager returned a page with no new node, or "
                             "repeated a cursor; stopped after %d nodes" % seen)
        cursors.add(cursor)
        after = cursor


def fetch_opencti(src: OpenCti, builder: tf.FeedBuilder, *, http_post_json: Callable[..., bytes],
                  timeout: float) -> dict:
    out = _result(src, relationships_read=0, relationships_total=None,
                  indicators_read=0, indicators_total=None, unparsed_patterns=0)
    if not src.token:
        return {**out, "ok": False, "detail": "no API token is configured for this platform"}
    before = builder.counts()
    problems: List[str] = []
    try:
        for node, total in _pages(src, Q_RELATIONSHIPS, "stixCoreRelationships",
                                  src.max_relationships, http_post_json=http_post_json,
                                  timeout=timeout):
            out["relationships_read"] += 1
            out["relationships_total"] = total
            rel = tf.opencti_relationship_intel(node)
            if rel is not None:
                builder.opencti_relationship(rel, src.name)
    except Exception as e:                            # noqa: BLE001 - recorded per source
        problems.append(f"vulnerability context: {_reason(e)}")
    try:
        for node, total in _pages(src, Q_INDICATORS, "indicators", src.max_indicators,
                                  http_post_json=http_post_json, timeout=timeout):
            out["indicators_read"] += 1
            out["indicators_total"] = total
            if not tf.opencti_indicator_live(node):
                continue
            if str(node.get("pattern_type") or "").lower() != "stix":
                out["unparsed_patterns"] += 1         # sigma, yara, snort: not an identifier
                continue
            got = tf.stix_pattern_indicators(node.get("pattern"))
            if not (got["domains"] or got["cidrs"] or got["hashes"]):
                out["unparsed_patterns"] += 1
                continue
            builder.indicators(src.name, **got)
    except Exception as e:                            # noqa: BLE001
        problems.append(f"indicators: {_reason(e)}")
    after = builder.counts()
    out["cves"] = after["cves"] - before["cves"]
    out["indicators"] = sum(after[k] - before[k] for k in ("domains", "cidrs", "hashes"))
    parts = [_of(out["relationships_read"], out["relationships_total"], "vulnerability relationship"),
             _of(out["indicators_read"], out["indicators_total"], "indicator")]
    out["detail"] = "; ".join(parts + problems)
    out["ok"] = len(problems) < 2 and (out["relationships_read"] + out["indicators_read"] > 0
                                       or not problems)
    if problems and out["ok"]:
        out["partial"] = True
    return out


def _of(read: int, total: Optional[int], what: str) -> str:
    if total is not None and total > read:
        return f"the first {read} of {total} {what}s"
    return f"{read} {what}{'' if read == 1 else 's'}"


def _reason(e: Exception) -> str:
    """An error as a short sentence for the status. A fetch error names the URL it tried,
    which is the operator's own configuration; a token is never part of any message here
    (it travels only in a header)."""
    return (str(e) or type(e).__name__)[:300]


# ── the whole refresh ─────────────────────────────────────────────────────────────────
def fetch_all(sources, *, http_get: Callable[..., bytes], http_post_json: Callable[..., bytes],
              timeout: float = 60.0) -> dict:
    """Read every configured source into one raw feed.

    Returns ``{"feed", "counts", "sources", "reports", "reports_total"}``. ``feed`` is in the
    shape ``aws_threatintel.normalize_feed`` reads; ``sources`` has one result per source,
    in the order given; ``reports`` is the newest ``MAX_REPORTS`` report titles."""
    builder = tf.FeedBuilder()
    reports: List[dict] = []
    results = []
    for src in sources:
        if isinstance(src, MispFeed):
            results.append(fetch_misp_feed(src, builder, reports, http_get=http_get,
                                           timeout=timeout))
        elif isinstance(src, OpenCti):
            results.append(fetch_opencti(src, builder, http_post_json=http_post_json,
                                         timeout=timeout))
    reports.sort(key=lambda r: (-int(r.get("timestamp") or 0), r.get("title") or ""))
    return {"feed": builder.feed(), "counts": builder.counts(), "sources": results,
            "reports": reports[:MAX_REPORTS], "reports_total": len(reports)}
