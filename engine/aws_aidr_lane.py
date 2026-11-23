#!/usr/bin/env python3
"""aws_aidr_lane.py — the MonitorCloud side of AI-runtime detection verdicts (opt-in).

MonitorCloud does NOT inspect prompts. An inline LLM gateway that terminates and can mutate
live model traffic is a DECLINED non-goal here (docs/DECISIONS.md D2; the skip list in
docs/AI_CNAPP_ROADMAP.md) — it is the sibling product's job, and prompt text never enters
MonitorCloud (test_zero_telemetry.py Section F fences it). What MonitorCloud DOES is be the
control plane that CONSUMES an AI-runtime detector's verdicts: a vendor-neutral,
content-blind push of BLOCKED/FLAGGED/ALLOWED decisions it records and rolls up, so a team
sees — in the CNAPP, next to everything else — whether their runtime AI control is holding
and what it is seeing, without a single prompt leaving their boundary.

This module is the pure projection + roll-up over that ingest. It reuses
``aws_ingest_aidr`` (the ``overwatch.ai-detection/v1`` verdict schema, which reads only
``DETECTION_FIELDS`` and refuses every content field by construction). It names no vendor.
Pure / stdlib — no network, no boto3.
"""
from __future__ import annotations

import hashlib
from typing import Dict, List, Optional

from engine import aws_ingest_aidr

#: The detection source id (for the console + any downstream mapping). Vendor-neutral.
AIDR_SOURCE = "ai-runtime-detection"

_SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "": 0}


def detection_id(d: dict) -> str:
    """A stable per-detection key so a re-push of a rolling window updates in place rather
    than duplicating. The emitter's own id when it gives one, else a deterministic hash of
    the content-blind identity (detector/rule/category/target/first_seen)."""
    rid = (d.get("id") or "").strip()
    if rid:
        return rid[:120]
    basis = "|".join(str(d.get(k) or "") for k in ("detector", "rule", "category", "target", "first_seen"))
    return "h:" + hashlib.sha1(basis.encode("utf-8")).hexdigest()[:16]


def project(detection: dict) -> dict:
    """One parsed aidr detection -> the content-blind ledger-row fields. Carries the
    verdict + what-it-is-evidence-of (``rate``), never a prompt or a matched string."""
    g = aws_ingest_aidr.rate(detection)
    return {
        "detection_id": detection_id(detection),
        "detector": detection.get("detector") or "",
        "rule": detection.get("rule") or "",
        "verdict": detection.get("verdict") or "",
        "severity": detection.get("severity") or g.get("severity") or "",
        "category": detection.get("category") or "",
        "target": detection.get("target") or "",
        "principal": detection.get("principal") or "",
        "reached_model": 1 if g.get("reached_the_model") else 0,
        "control_held": 1 if g.get("control_held") else 0,
        "count": int(detection.get("count") or 0),     # 0: not recorded (SC-5)
        "first_seen": detection.get("first_seen") or "",
        "last_seen": detection.get("last_seen") or "",
    }


def summarize(rows: List[dict]) -> dict:
    """Console roll-up over the stored verdict ledger: totals, the verdict split, the
    top categories, the headline 'reached the model' count (the findings — an attack the
    control saw but let through), and the block-rate (assurance the control is holding).

    ``reached`` counts distinct detections whose verdict was FLAGGED/ALLOWED; ``blocked``
    counts BLOCKED. block_rate is blocked / (blocked + reached) — None when nothing yet."""
    by_verdict: Dict[str, int] = {"BLOCKED": 0, "FLAGGED": 0, "ALLOWED": 0}
    by_category: Dict[str, int] = {}
    reached = blocked = 0
    worst = "INFO"
    for r in rows or []:
        v = r.get("verdict")
        if v in by_verdict:
            by_verdict[v] += 1
        cat = r.get("category") or "uncategorized"
        by_category[cat] = by_category.get(cat, 0) + 1
        if r.get("reached_model"):
            reached += 1
            if _SEV_ORDER.get((r.get("severity") or "").upper(), 0) > _SEV_ORDER.get(worst, 0):
                worst = (r.get("severity") or "INFO").upper()
        if r.get("control_held"):
            blocked += 1
    denom = blocked + reached
    return {
        "total": len(rows or []),
        "by_verdict": by_verdict,
        "by_category": dict(sorted(by_category.items(), key=lambda kv: -kv[1])),
        "reached_model": reached,
        "blocked": blocked,
        "block_rate": round(100.0 * blocked / denom, 1) if denom else None,
        "worst_reached_severity": worst if reached else None,
    }
