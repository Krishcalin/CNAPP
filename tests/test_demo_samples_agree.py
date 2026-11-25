"""The console's hand-written AWS demo findings agree with the real check catalog.

``frontend/public/sample/org_findings.json`` and the per-account findings and issues files
are written by hand (the scope samples are generated; these are not). They drifted: six
severities, four risk texts and three messages described another check than their id.
Held here: every demo entry of a real AWS check carries that check's severity, compliance,
remediation and risk exactly as the scanner declares them.
"""
from __future__ import annotations

import glob
import json
import os

from engine import aws_finding_detail as FD
from engine.aws_live_scanner import CHECK_SEVERITY, COMPLIANCE_MAP, REMEDIATION_MAP

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "frontend", "public", "sample")
FILES = [os.path.join(SAMPLE, "org_findings.json")] + sorted(
    f for f in glob.glob(os.path.join(SAMPLE, "account_*_findings.json"))
    + glob.glob(os.path.join(SAMPLE, "account_*_issues.json")) if "_edr_" not in f)


def _entries():
    for f in FILES:
        for e in json.load(open(f, encoding="utf-8")):
            if isinstance(e, dict) and e.get("check_id") in CHECK_SEVERITY:
                yield os.path.basename(f), e


def test_there_are_demo_entries_to_check():
    assert len(FILES) == 7 and sum(1 for _ in _entries()) >= 50


def test_every_demo_entry_carries_its_checks_catalog():
    bad = []
    for name, e in _entries():
        cid = e["check_id"]
        if e.get("status") == "FAIL" and e.get("severity") != CHECK_SEVERITY[cid]:
            bad.append((name, cid, "severity"))
        if "compliance" in e and e["compliance"] != COMPLIANCE_MAP[cid]:
            bad.append((name, cid, "compliance"))
        if "remediation_cmd" in e and e["remediation_cmd"] != REMEDIATION_MAP[cid]:
            bad.append((name, cid, "remediation"))
        if "risk" in e and e["risk"] != FD.FINDING_DETAIL[cid]["risk"]:
            bad.append((name, cid, "risk"))
    assert bad == [], bad
