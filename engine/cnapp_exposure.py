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
3. **Ports narrow, gate by gate.** The first gate that carries ``ports`` sets the
   candidate ``(proto, lo, hi)`` ranges. Every later gate carrying ``allows`` (proto ->
   allowed intervals) keeps only the parts of each candidate it allows, so a
   protocol a filter does not mention (ICMP through a TCP/UDP ACL) is dropped. Each
   candidate range is narrowed on its own and never merged with another, so the
   resulting ranges are exactly the ones the entry gate opened, cut down.
4. **Nothing left, nothing exposed.** If the narrowing leaves no port, the result is not
   reachable, and the gate that emptied it is the blocker.

A gate with neither ``ports`` nor ``allows`` is a pure open/closed gate (an entry point, a
route). A chain with no port-carrying gate at all (a public bucket, a PaaS endpoint) is
reachable as a resource, with ``ports=None``.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple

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


def evaluate(gates: Iterable[Gate]) -> ExposureVerdict:
    gates = list(gates)
    unknown = tuple(g.name for g in gates if g.outcome == UNKNOWN)
    for g in gates:
        if g.outcome == CLOSED:
            return ExposureVerdict(False, None, g.name, unknown)
    if unknown:
        return ExposureVerdict(False, None, None, unknown)
    candidates: Optional[List[Port]] = None
    for g in gates:
        if g.ports is not None and candidates is None:
            candidates = list(g.ports)
            if not candidates:
                return ExposureVerdict(False, (), g.name)
        elif g.allows is not None and candidates is not None:
            candidates = _narrow(candidates, g.allows)
            if not candidates:
                return ExposureVerdict(False, (), g.name)
    return ExposureVerdict(True, None if candidates is None else tuple(candidates), None)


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
