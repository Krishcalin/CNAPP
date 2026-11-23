#!/usr/bin/env python3
"""aws_siem_correlate.py — SIEM-style correlation over the detection store (opt-in lane).

MonitorCloud's CDR spine escalates each detection on its own: one row per detection, ranked by
the attack-path it sits on. What a SOC also wants is the SIEM move — turn several events into
one OFFENSE: "two different detectors fired on the same workload within an hour" is a case
even when no single detection is an incident. That cross-source, time-windowed, entity-keyed
correlation did not exist, and this module is its pure engine.

A correlation rule is a MATCHER over detection facets + a time WINDOW + a grouping KEY (the
entity) + thresholds (min_count, min_distinct_sources). ``evaluate`` folds a rule over the
account's stored detections and returns correlated CASES. It is a read-time pass over rows
``aws_state.list_cdr_detections`` already returns — it ingests nothing, calls no AWS, and
never touches the byte-frozen attack-path enumerator. Cases SURFACE; they never move the
FAIL-only posture score.

The matcher is a closed, typed DSL (no regex beyond fnmatch globs, no eval, no free-text
path) — the same discipline as aws_policy / aws_wql. ``parse_match`` is the write-time
security boundary. Pure / stdlib (fnmatch only).
"""
from __future__ import annotations

import fnmatch
from typing import Dict, Iterable, List, Optional

#: Detection-row fields a rule may match on (from aws_state.list_cdr_detections).
STRING_FIELDS = ("source", "type", "band", "node_kind", "mapping_status", "priority_band")
BOOL_FIELDS = ("on_attack_path", "reaches_crown", "hits_crown", "reachable_from_internet")
STRING_OPS = ("eq", "neq", "in", "glob")
BOOL_OPS = ("is_true", "is_false")
#: Entity keys a rule may group detections by (the thing a case is "about").
GROUP_KEYS = ("node_key", "node_id", "account", "source")

MAX_CLAUSES = 32
MAX_IN_VALUES = 64


class MatchError(ValueError):
    """A rejected correlation matcher. Carries a message meant for the rule author."""


def parse_match(match: Optional[dict]) -> dict:
    """Validate + normalize a matcher at WRITE time. Returns ``{op, clauses:[...]}``; raises
    MatchError on any unknown field/op/shape, so a malformed rule is a 400 at authoring time
    rather than a rule that silently matches everything (or nothing) forever."""
    m = match if isinstance(match, dict) else {}
    op = (m.get("op") or "and")
    if op not in ("and", "or"):
        raise MatchError("match.op must be 'and' or 'or'")
    raw = m.get("clauses")
    if not isinstance(raw, list) or not raw:
        raise MatchError("match.clauses must be a non-empty list")
    if len(raw) > MAX_CLAUSES:
        raise MatchError(f"match.clauses exceeds {MAX_CLAUSES} entries")
    clauses: List[dict] = []
    for c in raw:
        if not isinstance(c, dict):
            raise MatchError("each clause must be an object")
        field = c.get("field")
        cop = c.get("op")
        if field in BOOL_FIELDS:
            if cop not in BOOL_OPS:
                raise MatchError(f"op for {field!r} must be one of {', '.join(BOOL_OPS)}")
            clauses.append({"field": field, "op": cop})
        elif field in STRING_FIELDS:
            if cop not in STRING_OPS:
                raise MatchError(f"op for {field!r} must be one of {', '.join(STRING_OPS)}")
            if cop == "in":
                vals = c.get("value")
                if not isinstance(vals, list) or not vals:
                    raise MatchError(f"{field!r} 'in' needs a non-empty list value")
                if len(vals) > MAX_IN_VALUES:
                    raise MatchError(f"{field!r} 'in' list exceeds {MAX_IN_VALUES} values")
                clauses.append({"field": field, "op": "in",
                                "value": [str(v)[:200] for v in vals]})
            else:
                val = c.get("value")
                if not isinstance(val, str) or not val:
                    raise MatchError(f"{field!r} {cop!r} needs a string value")
                clauses.append({"field": field, "op": cop, "value": val[:200]})
        else:
            raise MatchError(f"unknown match field {field!r}; allowed: "
                             f"{', '.join(STRING_FIELDS + BOOL_FIELDS)}")
    return {"op": op, "clauses": clauses}


def _clause_hit(det: dict, c: dict) -> bool:
    field = c["field"]
    if field in BOOL_FIELDS:
        v = bool(det.get(field))
        return v if c["op"] == "is_true" else not v
    raw = det.get(field)
    sval = "" if raw is None else str(raw)
    op = c["op"]
    if op == "eq":
        return sval == c["value"]
    if op == "neq":
        return sval != c["value"]
    if op == "in":
        return sval in c["value"]
    if op == "glob":
        return fnmatch.fnmatchcase(sval, c["value"])
    return False


def matches(det: dict, match: dict) -> bool:
    """True when a detection row satisfies a (parsed) matcher."""
    clauses = match.get("clauses") or []
    if not clauses:
        return False
    hits = (_clause_hit(det, c) for c in clauses)
    return all(hits) if match.get("op") == "and" else any(hits)


def _epoch(det: dict) -> int:
    return int(det.get("last_seen_epoch") or det.get("first_seen_epoch") or 0)


def _distinct_sources(cluster: List[dict]) -> List[str]:
    """The distinct non-empty detection sources in a cluster. The gate and the reported
    case MUST use this same definition — counting an empty/None source toward
    min_distinct_sources would raise a false 'multi-source' case on a single real source."""
    return sorted({str(d.get("source")) for d in cluster if d.get("source")})


def _case(rule: dict, entity, cluster: List[dict]) -> dict:
    epochs = [_epoch(d) for d in cluster]
    sources = _distinct_sources(cluster)
    return {
        "rule_id": rule.get("id"),
        "rule_name": rule.get("name"),
        "severity": rule.get("severity"),
        "group_by": rule.get("group_by"),
        "entity": entity,
        "node_kind": next((d.get("node_kind") for d in cluster if d.get("node_kind")), None),
        "detection_count": len(cluster),
        "distinct_sources": sources,
        "sources_count": len(sources),
        "first_epoch": min(epochs) if epochs else 0,
        "last_epoch": max(epochs) if epochs else 0,
        "span_seconds": (max(epochs) - min(epochs)) if epochs else 0,
        "detections": [{"id": d.get("detection_id") or d.get("id"), "source": d.get("source"),
                        "type": d.get("type"), "title": d.get("title"), "band": d.get("band"),
                        "last_seen_epoch": _epoch(d)} for d in cluster[:200]],
    }


def evaluate(rule: dict, detections: Iterable[dict]) -> List[dict]:
    """Fold one correlation rule over an account's detections -> correlated cases.

    A case is a cluster of >= min_count matching detections on the same ``group_by`` entity,
    all falling within ``window_seconds`` of each other, spanning >= min_distinct_sources
    distinct sources. Deterministic: detections are sorted by epoch and clustered greedily
    (a satisfied cluster is emitted and consumed, so cases never overlap). Disabled rules
    yield nothing."""
    if not rule or not rule.get("enabled", True):
        return []
    match = rule.get("match") or {}
    gkey = rule.get("group_by") or "node_key"
    window = int(rule.get("window_seconds") or 0)
    min_count = max(1, int(rule.get("min_count") or 1))
    min_sources = max(1, int(rule.get("min_distinct_sources") or 1))

    groups: Dict[object, List[dict]] = {}
    for d in detections or ():
        if not matches(d, match):
            continue
        key = d.get(gkey)
        if key is None:
            continue
        groups.setdefault(key, []).append(d)

    cases: List[dict] = []
    for entity, dets in groups.items():
        dets.sort(key=_epoch)
        i = 0
        n = len(dets)
        while i < n:
            t0 = _epoch(dets[i])
            cluster = [d for d in dets[i:] if _epoch(d) - t0 <= window]
            if (len(cluster) >= min_count
                    and len(_distinct_sources(cluster)) >= min_sources):
                cases.append(_case(rule, entity, cluster))
                i += len(cluster)                 # consume the cluster — cases never overlap
            else:
                i += 1
    # hottest first: more sources, then more detections, then most-recent — with a stable
    # (entity, rule_id) tiebreak so the order never depends on input/dict iteration order.
    cases.sort(key=lambda c: (-c["sources_count"], -c["detection_count"], -c["last_epoch"],
                              str(c.get("entity")), str(c.get("rule_id"))))
    return cases
