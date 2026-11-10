#!/usr/bin/env python3
"""cnapp_exposure.py — the provider-neutral internet-exposure gate contract (F10 of
docs/MULTICLOUD_ROADMAP.md).

"Is this reachable from the internet?" has the same shape in every cloud: a conjunction
of GATES, every one of which must let the traffic through.

  * AWS: public entry point AND an internet-gateway default route AND a security group
    opening the port AND a stateless NACL allowing it in plus the return traffic out.
  * Azure: public IP / LB rule / Front Door AND the NSG on the subnet AND the NSG on the
    NIC AND no UDR forcing traffic to an appliance.
  * GCP: an external IP or forwarding rule AND the hierarchical firewall policies AND the
    VPC firewall rules AND a default-internet-gateway route.

The industry's #1 false positive is calling something exposed because ONE gate is open
("the security group allows 0.0.0.0/0"). So the verdict is computed here, once, from
every gate a provider reports, and each provider's job is only to evaluate its own gates
honestly.

THE RULES (``evaluate`` enforces them)
--------------------------------------
1. **Reachable only if every gate is OPEN.** The first ``CLOSED`` gate is named as the
   blocker.
2. **Unknown fails CLOSED — but says so.** A gate the provider could not decide (an
   unresolved prefix list, an unmodelled firewall feature) never makes something
   exposed: no false positive. It is listed in ``undetermined`` so the caller can report
   "not evaluated" rather than a silent "not exposed".
3. **Ports narrow, gate by gate, and every port-carrying gate counts.** The first gate
   that carries ``ports`` sets the candidate ``(proto, lo, hi)`` ranges. Every OTHER
   port-carrying gate, wherever it stands in the chain, keeps only the parts of each
   candidate it admits: an ``allows`` gate (proto -> allowed intervals) by its intervals,
   a second ``ports`` gate by its ranges (they intersect). A protocol a gate does not
   mention (ICMP through a TCP/UDP ACL) is dropped. Each candidate range is narrowed on
   its own and never merged with another, so the resulting ranges are exactly the ones
   the entry gate opened, cut down. A chain whose only port-carrying gates are filters
   has no gate opening a narrower set than "every port", so the first filter's
   intervals are the candidates (review 2026-11-09, R-88: a filter standing before the
   opening gate, a filter with no opening gate, and a second opening gate were all
   skipped, so ``allows={}`` — "the filter admits nothing" — could leave a chain
   reachable).
4. **Nothing left, nothing exposed.** If the narrowing leaves no port, the result is not
   reachable, and the gate that emptied it is the blocker. ``allows={}`` admits nothing.
5. **A gate shape the evaluator does not understand is refused**, at construction
   (``ValueError``), never skipped: ``ports`` is a sequence of ``(proto, lo, hi)`` with a
   string protocol and integer bounds; ``allows`` maps a string protocol to a sequence of
   ``(lo, hi)`` integer pairs.

A gate with neither ``ports`` nor ``allows`` is a pure open/closed gate (an entry point, a
route). A chain with no port-carrying gate at all (a public bucket, a PaaS endpoint) is
reachable as a resource, with ``ports=None``.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

OPEN = "open"
CLOSED = "closed"
UNKNOWN = "unknown"
OUTCOMES = (OPEN, CLOSED, UNKNOWN)

Port = Tuple[str, int, int]          # (proto, lo, hi), inclusive


@dataclass(frozen=True)
class Gate:
    name: str
    outcome: str
    ports: Optional[Tuple[Port, ...]] = None                       # sets the candidates
    allows: Optional[Mapping[str, Sequence[Tuple[int, int]]]] = None  # narrows them
    detail: str = ""

    def __post_init__(self):
        if self.outcome not in OUTCOMES:
            raise ValueError(f"gate {self.name}: outcome {self.outcome!r} not in {OUTCOMES}")
        if self.ports is not None and self.allows is not None:
            raise ValueError(f"gate {self.name}: a gate either opens ports or narrows them")
        problem = _shape_problem(self.ports, self.allows)
        if problem:
            raise ValueError(f"gate {self.name}: {problem}")


def _bound(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _seq(v) -> bool:
    return isinstance(v, Sequence) and not isinstance(v, (str, bytes))


def _shape_problem(ports, allows) -> Optional[str]:
    """Why ``evaluate`` could not read this gate's ports, or None (rule 5)."""
    if ports is not None:
        if not _seq(ports):
            return f"ports must be a sequence of (proto, lo, hi), not {type(ports).__name__}"
        for p in ports:
            if not (_seq(p) and len(p) == 3 and isinstance(p[0], str)
                    and _bound(p[1]) and _bound(p[2])):
                return f"ports entry {p!r} is not (proto, lo, hi)"
    if allows is not None:
        if not isinstance(allows, Mapping):
            return f"allows must map a protocol to intervals, not {type(allows).__name__}"
        for proto, spans in allows.items():
            if not isinstance(proto, str):
                return f"allows protocol {proto!r} is not a string"
            if spans is None:
                continue
            if not (_seq(spans) or isinstance(spans, (set, frozenset))):
                return f"allows[{proto!r}] is not a collection of (lo, hi) intervals"
            for s in spans:
                if not (_seq(s) and len(s) == 2 and _bound(s[0]) and _bound(s[1])):
                    return f"allows[{proto!r}] interval {s!r} is not (lo, hi)"
    return None


@dataclass(frozen=True)
class ExposureVerdict:
    reachable: bool
    ports: Optional[Tuple[Port, ...]]       # None = reachable as a resource, no port model
    blocking_gate: Optional[str]
    undetermined: Tuple[str, ...] = field(default_factory=tuple)


def _narrow(candidates: List[Port], allows: Mapping[str, Sequence[Tuple[int, int]]]
            ) -> List[Port]:
    out: List[Port] = []
    for proto, lo, hi in candidates:
        for a, b in sorted(allows.get(proto) or ()):
            i_lo, i_hi = max(lo, a), min(hi, b)
            if i_lo <= i_hi:
                out.append((proto, i_lo, i_hi))
    return out


def _as_allows(ports: Sequence[Port]) -> Dict[str, List[Tuple[int, int]]]:
    """A second opening gate's ranges as a filter, so it intersects the first."""
    out: Dict[str, List[Tuple[int, int]]] = {}
    for proto, lo, hi in ports:
        out.setdefault(proto, []).append((lo, hi))
    return out


def _from_allows(allows: Mapping[str, Sequence[Tuple[int, int]]]) -> List[Port]:
    """A filter's intervals as candidates, for a chain with no opening gate."""
    return [(proto, a, b) for proto in sorted(allows) for a, b in sorted(allows[proto] or ())]


def evaluate(gates: Iterable[Gate]) -> ExposureVerdict:
    gates = list(gates)
    unknown = tuple(g.name for g in gates if g.outcome == UNKNOWN)
    for g in gates:
        if g.outcome == CLOSED:
            return ExposureVerdict(False, None, g.name, unknown)
    if unknown:
        return ExposureVerdict(False, None, None, unknown)
    carrying = [i for i, g in enumerate(gates) if g.ports is not None or g.allows is not None]
    if not carrying:
        return ExposureVerdict(True, None, None)
    first = next((i for i in carrying if gates[i].ports is not None), carrying[0])
    opener = gates[first]
    candidates = (list(opener.ports) if opener.ports is not None
                  else _from_allows(opener.allows))
    if not candidates:
        return ExposureVerdict(False, (), opener.name)
    for i in carrying:
        if i == first:
            continue
        g = gates[i]
        candidates = _narrow(candidates, g.allows if g.allows is not None
                             else _as_allows(g.ports))
        if not candidates:
            return ExposureVerdict(False, (), g.name)
    return ExposureVerdict(True, tuple(candidates), None)


@dataclass(frozen=True)
class ExposureCase:
    """One entry of a provider's false-positive / false-negative catalogue, in a shared
    format: what the provider's gates say, and what the verdict must be. ``kind`` names
    the class of mistake the case pins (a ``false_positive`` case must come out NOT
    reachable; a ``false_negative`` case must come out reachable)."""
    case_id: str
    kind: str                                  # false_positive | false_negative | control
    title: str
    gates: Tuple[Gate, ...]
    reachable: bool
    ports: Optional[Tuple[Port, ...]] = None   # checked when given
    blocking_gate: Optional[str] = None        # checked when given

    def check(self) -> Optional[str]:
        """None if ``evaluate`` agrees with the case, else what went wrong."""
        v = evaluate(self.gates)
        if v.reachable != self.reachable:
            return f"{self.case_id}: reachable={v.reachable}, expected {self.reachable}"
        if self.ports is not None and v.ports != self.ports:
            return f"{self.case_id}: ports {v.ports}, expected {self.ports}"
        if self.blocking_gate is not None and v.blocking_gate != self.blocking_gate:
            return f"{self.case_id}: blocked by {v.blocking_gate}, expected {self.blocking_gate}"
        return None
