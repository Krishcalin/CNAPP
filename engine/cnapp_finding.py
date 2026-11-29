#!/usr/bin/env python3
"""cnapp_finding.py — the provider-neutral finding (F7 of docs/MULTICLOUD_ROADMAP.md).

The AWS scanner's ``Result`` has no provider, scope or location: it never needed one,
because there was one cloud and one account per scan. Every other provider's findings
will need all three, and the hub has to carry both kinds without the AWS output moving.

So a ``Finding`` has two serialisations:

  * ``v1()`` — EXACTLY the per-result dict ``cnapp_service.serialize_scanner`` has always
    emitted (same keys, same order, same defaults), defined once in ``v1_row``. The hub
    builds its ``results`` list through ``v1_row``, so an AWS payload is byte-identical;
    tests/test_aws_golden_parity.py pins that.
  * ``v2()`` — v1 plus ``provider``, ``scope_uid`` and ``location``. It appears only where
    a reader has asked for it: the ``/scopes/{scope_uid}/findings`` route, and non-AWS
    payloads once a provider produces them. A v1 consumer never sees a field it does
    not expect.

``location`` is the region / zone / location the finding sits in where the provider
knows it. The AWS scanner records none per result (a regional section's resource string
carries it, when anything does), so an AWS finding's location is None rather than a
guess.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Mapping, Optional

from engine import cnapp_ref

STATUSES = ("PASS", "FAIL", "WARN", "INFO")

#: The v1 row, defined ONCE. Key order is part of the contract: the hub's payload is
#: JSON, and a reordered dict is a different byte string.
V1_KEYS = ("status", "check_id", "section", "resource", "message", "severity",
           "compliance", "remediation_cmd")


def v1_row(result: Any) -> Dict[str, Any]:
    """The legacy per-result row for a scanner ``Result`` (or anything shaped like one).

    Deliberately NOT validated: serialize_scanner calls this for every result of every
    scan, including scans whose account is not a well-formed scope uid (a test double,
    a scan whose identity call failed). Refusing those would change what the hub stores
    today; the v1 row has never checked them and does not start now."""
    return {"status": result.status, "check_id": result.check_id,
            "section": result.section, "resource": result.resource,
            "message": result.message, "severity": result.severity,
            "compliance": getattr(result, "compliance", {}),
            "remediation_cmd": getattr(result, "remediation_cmd", "")}


#: The words every reader of a row looks for to tell "this was not evaluated" from a
#: verdict (``store.aws_state.is_not_evaluated``, matched in any letter case). The store
#: owns the reading; this is the one place a provider's rows are given the words.
NOT_EVALUATED_PREFIX = "NOT EVALUATED — "


def not_established(message: str) -> str:
    """The message of a WARN row whose record does not state the fact, marked NOT
    EVALUATED the way Azure's ``_unstated`` rows are.

    For Google Cloud and Oracle Cloud a WARN never means "slightly failing": it means the
    record, or a read behind it, did not state what the check judges. Without the marker
    the scorecard read such a row as a verdict: its controls counted as FAILED and its
    check as evaluated, so a scope whose records were silent looked both worse (failed
    controls nobody found failing) and better covered (no gap) than it was (review K-5).
    A message that already says so is returned as it is."""
    text = str(message)
    if "not evaluated" in text.lower():
        return text
    return NOT_EVALUATED_PREFIX + text


#: How many resources a catalog entry carries evidence for. The same bound as the
#: entry's ``affected`` list, so the two cannot disagree about what is shown.
EVIDENCE_CAP = 25


def evidence_by_check(results: Any, cap: int = EVIDENCE_CAP) -> Dict[str, list]:
    """What the scan found on each resource, per check: the catalog's ``evidence``.

    A catalog entry says why a check matters and how to fix it, which is the same text
    for every estate. What a remediation team needs beside it is what THIS scan saw on
    THIS resource (the open port, the policy statement, the missing setting), and that
    is each result's ``message``. The catalog used to keep only the resource names.

    One row per resource, in the order the scan reported them, for the first ``cap``
    resources: ``{"resource", "status", "message"}``. A resource the scan reported more
    than once keeps its FAIL over its WARN, and ``more`` counts the rows not shown, so a
    second message is counted rather than silently dropped. The entry's ``distinct``
    still says how many resources there are in all. A result with no resource is kept
    under ``""``: an account-level finding has a message too."""
    out: Dict[str, list] = {}
    index: Dict[str, Dict[str, dict]] = {}
    for r in results:
        if r.status not in ("FAIL", "WARN"):
            continue
        rows = out.setdefault(r.check_id, [])
        at = index.setdefault(r.check_id, {})
        resource = r.resource or ""
        row = at.get(resource)
        if row is None:
            if len(rows) >= cap:
                continue
            row = at[resource] = {"resource": resource, "status": r.status,
                                  "message": r.message or ""}
            rows.append(row)
            continue
        if r.status == "FAIL" and row["status"] != "FAIL":
            row["status"], row["message"] = "FAIL", r.message or ""
        row["more"] = row.get("more", 0) + 1
    return out


@dataclass(frozen=True)
class Finding:
    provider: str
    scope_uid: str
    check_id: str
    section: str
    resource: str
    status: str
    message: str
    severity: str = ""
    compliance: Mapping[str, Any] = field(default_factory=dict)
    remediation_cmd: str = ""
    location: Optional[str] = None

    def __post_init__(self):
        if self.provider not in cnapp_ref.PROVIDERS:
            raise ValueError(f"provider {self.provider!r} is not one of {cnapp_ref.PROVIDERS}")
        if cnapp_ref.provider_of_scope(self.scope_uid) != self.provider:
            raise ValueError(f"scope {self.scope_uid!r} does not belong to {self.provider}")
        if self.status not in STATUSES:
            raise ValueError(f"{self.check_id}: status {self.status!r} not in {STATUSES}")

    def v1(self) -> Dict[str, Any]:
        """The legacy per-result row — the same keys, in the same order, as ``v1_row``."""
        return v1_row(self)

    def v2(self) -> Dict[str, Any]:
        return {**self.v1(), "provider": self.provider, "scope_uid": self.scope_uid,
                "location": self.location}


def from_scan_result(result: Any, *, provider: str, scope_uid: str,
                     location: Optional[str] = None) -> Finding:
    """Lift a scanner ``Result`` (or any object with its attributes) into a Finding.
    ``compliance`` and ``remediation_cmd`` default exactly as serialize_scanner always
    defaulted them, which is what keeps ``v1()`` byte-identical."""
    return Finding(provider=provider, scope_uid=scope_uid, check_id=result.check_id,
                   section=result.section, resource=result.resource, status=result.status,
                   message=result.message, severity=result.severity,
                   compliance=getattr(result, "compliance", {}),
                   remediation_cmd=getattr(result, "remediation_cmd", ""),
                   location=location)


def from_v1(row: Mapping[str, Any], *, provider: str, scope_uid: str,
            location: Optional[str] = None) -> Finding:
    """Re-lift a stored v1 row (a persisted scan payload's ``results`` entry)."""
    return Finding(provider=provider, scope_uid=scope_uid, check_id=row["check_id"],
                   section=row.get("section", ""), resource=row.get("resource", ""),
                   status=row["status"], message=row.get("message", ""),
                   severity=row.get("severity", ""), compliance=row.get("compliance") or {},
                   remediation_cmd=row.get("remediation_cmd", ""), location=location)
