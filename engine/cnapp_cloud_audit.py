"""cnapp_cloud_audit.py — what the pushed cloud audit-log rule packs share (AccuKnox parity
P7.1): the Azure Activity Log and Entra packs (``azure_cdr_rules``) and the Google Cloud
Audit Logs pack (``gcp_cdr_rules``), each the counterpart of the CloudTrail pack
(``aws_cdr_rules``) for its cloud.

A customer-side forwarder pushes batches of audit records to the hub, each batch stating
the window of event time it covers (``hub/cnapp_audit_feed``). Each pack turns a batch
into ``cnapp_signals.Detection`` rows through ``run``, which holds the parts that do not
depend on the cloud:

* **Bounded.** ``run`` refuses a batch over ``MAX_EVENTS_PER_BATCH`` records after the
  provider's wrappers are flattened (an Event Hubs message carries many records), so one
  request cannot hold the hub's memory.
* **Scoped.** Every record is placed against the scope the batch was posted to before any
  rule sees it. A record of another subscription, project or tenant is ``foreign`` and a
  record whose home the hub cannot place is ``unverified``: neither is folded, both are
  counted, so a forwarder pointed at the wrong scope shows up in the response instead of
  as detections on someone else's graph.
* **Honest about what an event does not say.** A rule that recognises its operation but
  finds the deciding fact missing (no request body, a role it cannot read) raises
  ``Undetermined``; ``run`` counts it per rule. It is never a detection and never a quiet
  pass.
* **Never sunk by one row.** A malformed record is counted and skipped.

What a detection carries is decided by the provider module, which builds it field by field
(``tests/test_zero_telemetry.py`` F2): identifiers and structure, never a request body, a
token claim set, a query string or a user agent. Raw records are never kept; the hub
stores the verdict rows only.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

#: A batch larger than this, after wrappers are flattened, is refused: the forwarder
#: splits it. The same bound the Kubernetes audit feed uses.
MAX_EVENTS_PER_BATCH = 50_000
#: Severity -> band, the bands every detection source uses.
BANDS = ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.0, "Low"))

IN, FOREIGN, UNVERIFIED = "in", "foreign", "unverified"
#: Accepted on the batch's word: the record states no home to check (a Graph
#: ``directoryAudit`` names no tenant). Counted, so the response says how many.
IN_UNSTATED = "in-unstated"


class BatchTooLarge(ValueError):
    """More records than MAX_EVENTS_PER_BATCH once wrappers are flattened."""


class MalformedEnvelope(ValueError):
    """A delivery wrapper (an Event Hubs message, a Pub/Sub message) that does not decode.
    Raised, never swallowed: acknowledging it would lose the records inside."""


class Undetermined(Exception):
    """The event is the operation a rule watches, but it does not state the fact the rule
    decides on. Counted per rule, never a detection, never a pass."""


def band_of(severity: float) -> str:
    return next(b for floor, b in BANDS if severity >= floor)


@dataclass(frozen=True)
class Hit:
    """A rule's answer for one event.

    ``targets`` are graph keys, the best join first (the resource acted on, the principal
    acted for, the actor). ``subject`` names what the rule decided on (a role, a port range,
    a permission): an identifier, never content. ``severity`` overrides the rule's own where
    the event makes it worse or milder."""
    targets: Tuple[str, ...] = ()
    subject: str = ""
    severity: Optional[float] = None


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: float
    #: The schema field paths ``match`` reads; the provider module cites each, and its
    #: tests resolve each against a vendored schema.
    reads: Tuple[str, ...]
    match: Callable[[Any], Optional[Hit]]


@dataclass(frozen=True)
class Burst:
    """A windowed rule: one detection per ``group`` (a principal, a source address) whose
    events in one batch carry at least ``threshold`` DISTINCT ``member`` values. Counting
    distinct values (secrets read, users tried) rather than events is what keeps one
    application re-reading its one secret from looking like harvesting."""
    id: str
    title: str
    severity: float
    threshold: int
    reads: Tuple[str, ...]
    group: Callable[[Any], Optional[str]]
    member: Callable[[Any], Optional[str]]
    targets: Callable[[Any], Tuple[str, ...]]


@dataclass
class Stats:
    records: int = 0               # after wrappers were flattened
    malformed: int = 0             # not a record of this source's schema
    other_feed: int = 0            # a well-formed record this source does not read
    foreign: int = 0               # placed outside the scope the batch was posted to
    unverified: int = 0            # a home the hub could not place against the scope
    unstated: int = 0              # accepted with no home stated (IN_UNSTATED)
    outside_window: int = 0        # event time outside the batch's declared window
    evaluated: int = 0             # in scope, put to the rules
    rule_errors: int = 0
    undetermined: Dict[str, int] = field(default_factory=dict)
    foreign_homes: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"records": self.records, "malformed": self.malformed,
                "other_feed": self.other_feed, "foreign": self.foreign,
                "unverified": self.unverified, "unstated_home": self.unstated,
                "outside_window": self.outside_window,
                "evaluated": self.evaluated, "rule_errors": self.rule_errors,
                "undetermined": dict(sorted(self.undetermined.items())),
                "foreign_homes": dict(sorted(self.foreign_homes.items()))}


@dataclass
class Batch:
    detections: List[Any]
    stats: Stats


_ISO = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?"
                  r"(Z|[+-]\d\d:?\d\d)?$")


def epoch(ts) -> Optional[int]:
    """Epoch seconds of an RFC 3339 timestamp (any number of fractional digits, a ``Z`` or
    an offset, as Azure and Google write them), or None."""
    m = _ISO.match(str(ts or "").strip())
    if not m:
        return None
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    try:
        t = datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc)
    except ValueError:
        return None
    tz = m.group(8)
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        hh, mm = int(tz[1:3]), int(tz[-2:])
        t -= sign * timedelta(hours=hh, minutes=mm)
    return int(t.timestamp())


#: A record's own id is used as the detection key only up to this length; a longer one
#: (the forwarder's JSON is not trusted to be sane) is hashed.
MAX_KEY = 128


def stable_key(stated, *parts) -> str:
    """A detection key for a record: its own id when it states a sane one, else a digest
    of the fields that identify it, so a re-delivered record keeps its detection."""
    s = str(stated or "").strip().lower()
    if s and len(s) <= MAX_KEY:
        return s
    return hashlib.sha1(json.dumps([str(p) for p in (s, *parts)]).encode()).hexdigest()[:24]


def pick(targets: Sequence[str], known: Callable[[str], bool]) -> Optional[str]:
    """The first target the scope's graph holds; else the first one named at all (the
    detection is then unmapped under that key, and re-resolves when a scan draws it)."""
    named = [t for t in targets if t]
    return next((t for t in named if known(t)), named[0] if named else None)


def run(events, *, flatten: Callable[[Any], Iterable[Any]], view: Callable[[Any], Any],
        place: Callable[[Any], Tuple[str, str]], rules: Sequence[Rule],
        bursts: Sequence[Burst], emit: Callable[..., Any],
        window: Tuple[int, int]) -> Batch:
    """Run a pack over one pushed batch.

    * ``flatten(raw)`` yields the records a delivery wrapper carries (or the raw record);
      it raises MalformedEnvelope for a wrapper that does not decode.
    * ``view(record)`` parses a record (ValueError: malformed; None: a record of another
      feed). The view has ``key`` (stable per record) and ``time`` (epoch seconds or None).
    * ``place(view)`` -> (IN | FOREIGN | UNVERIFIED, the record's home as text).
    * ``emit(view, *, key, rule_id, title, severity, subject, targets, count)`` builds
      the detection; it lives in the provider module, which names the source.
    """
    raw = events if isinstance(events, (list, tuple)) else [events]
    records: List[Any] = []
    for item in raw:
        for rec in flatten(item):
            records.append(rec)
            if len(records) > MAX_EVENTS_PER_BATCH:
                raise BatchTooLarge(f"a batch holds at most {MAX_EVENTS_PER_BATCH} records "
                                    f"once its wrappers are opened; split it")
    stats = Stats(records=len(records))
    start, end = window
    out: List[Any] = []
    kept: List[Any] = []
    for rec in records:
        try:
            v = view(rec)
        except (ValueError, TypeError, AttributeError):
            stats.malformed += 1
            continue
        if v is None:
            stats.other_feed += 1
            continue
        where, home = place(v)
        if where == FOREIGN:
            stats.foreign += 1
            stats.foreign_homes[home] = stats.foreign_homes.get(home, 0) + 1
            continue
        if where == IN_UNSTATED:
            stats.unstated += 1
        elif where != IN:
            stats.unverified += 1
            continue
        if v.time is not None and not (start <= v.time <= end):
            stats.outside_window += 1
        stats.evaluated += 1
        kept.append(v)
        for rule in rules:
            try:
                hit = rule.match(v)
            except Undetermined:
                stats.undetermined[rule.id] = stats.undetermined.get(rule.id, 0) + 1
                continue
            except Exception:                        # noqa: BLE001 — one row never sinks it
                stats.rule_errors += 1
                continue
            if hit is None:
                continue
            sev = rule.severity if hit.severity is None else hit.severity
            out.append(emit(v, key=f"{v.key}:{rule.id}", rule_id=rule.id, title=rule.title,
                            severity=sev, subject=hit.subject, targets=hit.targets,
                            count=None))

    for b in bursts:
        groups: Dict[str, Tuple[Any, set]] = {}
        for v in kept:
            try:
                g, m = b.group(v), b.member(v)
            except Exception:                        # noqa: BLE001
                stats.rule_errors += 1
                continue
            if not g or not m:
                continue
            anchor, members = groups.setdefault(g, (v, set()))
            members.add(m)
        for g, (anchor, members) in sorted(groups.items()):
            if len(members) >= b.threshold:
                out.append(emit(anchor, key=f"burst:{b.id}:{g}:{start}", rule_id=b.id,
                                title=f"{b.title} ({len(members)} in one batch)",
                                severity=b.severity, subject="", targets=b.targets(anchor),
                                count=len(members)))
    return Batch(out, stats)
