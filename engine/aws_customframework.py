#!/usr/bin/env python3
"""aws_customframework.py — evaluate a user-authored custom compliance framework.

MonitorCloud ships 10 native + 38 crosswalk-derived frameworks, all frozen by ratchet tests
(`COMPLIANCE_MAP`, `crosswalk.json`, the 38-control NIST universe). This is the OTHER
thing a customer wants: to express THEIR OWN framework — "ACME Baseline v1", control
AC-1 = 'no public buckets', control AC-2 = 'all data encrypted' — as a named set of
controls, each pointed at the MonitorCloud checks (and/or their own saved WQL Controls) that
satisfy it, and get a pass/fail scorecard in their own language.

A custom framework is a NEW, per-workspace, read-time artifact. It never enters
`COMPLIANCE_MAP` or `crosswalk.json`, never adds a NIST control, and never moves a native
or derived framework number — so none of the frozen compliance figures shift. This module
is the pure evaluator: it folds a framework's control refs against the set of check ids
that are currently FAILING in an account, and returns a scorecard shaped like the native
`ComplianceFramework` so the existing console card renders it unchanged.

Pure / stdlib. No network, no boto3, no I/O.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Set

from engine import aws_controls

#: A saved custom Control surfaces as a finding whose check_id is CONTROL-<id>, so a
#: framework control that references a custom control resolves to that same id.
_CONTROL_PREFIX = aws_controls.CONTROL_PREFIX


def effective_check_ids(control: dict) -> List[str]:
    """The flat set of finding check_ids a framework control is satisfied-or-failed by:
    the native ``check_ids`` it names, plus ``CONTROL-<id>`` for each saved custom control
    in ``control_ids``."""
    ids: List[str] = [str(x) for x in (control.get("check_ids") or [])]
    ids += [_CONTROL_PREFIX + str(x) for x in (control.get("control_ids") or [])]
    # dedupe, preserve order
    seen: Set[str] = set()
    out: List[str] = []
    for i in ids:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def evaluate(framework: dict, failing_check_ids: Iterable[str], *,
             evaluated_check_ids: Optional[Iterable[str]] = None) -> dict:
    """Score one framework against the account's FAILING check ids (findings with
    status FAIL or WARN). A control FAILS if ANY referenced check id is failing.

    ``evaluated_check_ids`` (the check ids actually ASSESSED — status PASS/FAIL/WARN)
    makes scoring coverage-aware: a mapped control whose check ids were NONE of them
    assessed is NOT_EVALUATED (its checks did not fire) rather than silently passed,
    and NOT_EVALUATED is excluded from ``pass_rate``. When it is omitted the old
    behaviour is preserved (every mapped-non-failing control counts as passed), so
    existing callers are unchanged. A control that references nothing is ``unmapped``:
    counted in ``unmapped_controls``, never in ``controls_passed`` or ``pass_rate``. Returns the native ``ComplianceFramework`` shape plus a
    ``custom`` marker and a richer ``failed_detail`` for the builder screen."""
    failing = set(failing_check_ids or ())
    evaluated = set(evaluated_check_ids) if evaluated_check_ids is not None else None
    controls = framework.get("controls") or []
    failed_detail: List[dict] = []
    not_evaluated: List[str] = []
    unmapped = 0
    npass = 0
    for c in controls:
        eff = effective_check_ids(c)
        if not eff:
            # References nothing, so nothing was tested: reported as unmapped and kept
            # out of the pass count. Counted as passed, the empty controls were the
            # whole pass rate (quality review 2026-11-20, #27).
            unmapped += 1
            continue
        hits = [cid for cid in eff if cid in failing]
        if hits:
            failed_detail.append({"id": c.get("id"), "title": c.get("title") or c.get("id"),
                                  "failing": hits})
        elif evaluated is not None and not any(cid in evaluated for cid in eff):
            not_evaluated.append(c.get("id"))        # its checks did not fire -> not a pass
        else:
            npass += 1
    total = len(controls)
    nfail = len(failed_detail)
    assessed = npass + nfail
    return {
        "framework_id": framework.get("id"),
        "name": framework.get("name"),
        "version": framework.get("version") or "",
        "controls_total": total,
        "controls_passed": npass,
        "controls_failed": nfail,
        "controls_not_evaluated": len(not_evaluated),
        "pass_rate": round(100.0 * npass / assessed, 1) if assessed else None,
        "failed_controls": [f["id"] for f in failed_detail],   # native-shape (string ids)
        "failed_detail": failed_detail,                        # {id,title,failing[]} for the UI
        "not_evaluated_controls": not_evaluated,
        "unmapped_controls": unmapped,
        "custom": True,
    }


def warnings(framework: dict, known_check_ids: Iterable[str],
             known_control_ids: Iterable[str]) -> List[str]:
    """Non-fatal authoring problems, surfaced WITH the saved framework (the Applications
    pattern): a control that references a check id MonitorCloud does not emit, or a custom
    control id that does not exist in this workspace, will silently never fail — so say so
    at save time rather than letting the author infer it from a suspiciously clean grade."""
    checks = set(known_check_ids or ())
    controls = set(known_control_ids or ())
    out: List[str] = []
    for c in framework.get("controls") or []:
        cid = c.get("id") or c.get("title") or "?"
        unknown_checks = [x for x in (c.get("check_ids") or []) if x not in checks]
        unknown_controls = [x for x in (c.get("control_ids") or []) if x not in controls]
        if not effective_check_ids(c):
            out.append(f"control {cid!r} references no checks or controls — it can never fail")
            continue
        if unknown_checks:
            out.append(f"control {cid!r} references unknown check id(s): {', '.join(map(str, unknown_checks))}")
        if unknown_controls:
            out.append(f"control {cid!r} references unknown custom control id(s): "
                       f"{', '.join(map(str, unknown_controls))}")
    return out
