#!/usr/bin/env python3
"""Which checks does the suite actually make fire, and at what status?

Two steps, deliberately:

    OVERWATCH_RECORD_CHECKS=fired.json python -m pytest tests/ -q
    python scripts/check_firing.py --from fired.json

WHY NOT ONE STEP. The first draft ran pytest itself via ``subprocess`` and
``tests/test_zero_telemetry.py`` refused it: `scripts/` is deliberately inside the
tripwire's scan ("so a telemetry call cannot hide in a subpackage"), and the egress
allowlist holds exactly three genuine operator-opt-in seams. Adding a developer tool
to that list to make a build pass would cost the control its meaning, so the tool
lost the dependency instead. No script in this repo imports ``subprocess``, and that
stays true.

WHY THIS IS NOT A STATIC ANALYSIS, which is the whole reason it exists. "Which checks
can produce a finding" reads like a question you answer by grepping for ``_add``, and
it is not. A check id reaches ``_add`` as a literal, a bare variable (``fid``), a
subscript (``f["id"]``) or a conditional, and every one of the scanner's 90 sections
uses at least one non-literal form. Three successive greps gave three confident and
different wrong answers -- 76, then 48, then 42 checks "that can never FAIL" -- before
the fourth showed the honest number was 0, because nothing is provable that way.

So the truth comes from running it. ``tests/conftest.py`` wraps
``AWSLiveScanner._add`` -- the single point where every finding in the product is
constructed -- and records every ``(check_id, status)`` the suite emits.

WHAT THE OUTPUT MEANS, and the distinction that carries the value:

  * PROVEN FAILING -- some test drives this check to an actual FAIL. It works.
  * RUNS BUT NEVER FAILS -- it emits, but no test has made it report a problem. Not
    automatically a defect (a check may legitimately only warn), but ``_add`` reads
    severity, compliance and remediation from the maps **only for a FAIL**: a WARN is
    forced to LOW and carries no remediation, an INFO carries neither. So a check
    registered CRITICAL that only ever WARNs never renders what the catalogue
    advertises for it. Since 2026-11-23 this bucket holds only checks NOT declared in
    ``ADVISORY``, so every entry in it is a gap to close.
  * ADVISORY BY DESIGN -- it emits, never fails, and is declared in ``ADVISORY`` with
    the reason it should not (cost hygiene, a flow-log observation, a recommendation,
    inventory). The declaration is checked against the recording, not trusted.
  * NEVER OBSERVED -- no test made it emit anything. THREAT-02 is the known case:
    registered in all four maps, given a full remediation write-up, counted in the
    published total, and emitted by no code path anywhere.

The sibling SAP product has had this for a while (``docs/CHECK_FIRING.md``, "819 of
819 proven"). MonitorCloud had no equivalent, which is exactly why THREAT-02 went
unnoticed.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

OUT = os.path.join(ROOT, "docs", "CHECK_FIRING.md")

# ── Checks that report WARN/INFO/PASS BY DESIGN ──────────────────────────────────
# "Runs but never fails" mixed two things: a check whose FAIL no test reaches (a gap)
# and a check that is not meant to fail at all. This list DECLARES the second kind,
# with the reason. It is a statement of intent, not a proof -- reading the source
# cannot prove a check has no FAIL path (see the docstring above) -- so the recording
# holds it to account both ways: a declared check observed at FAIL is reported under
# its own heading, and a never-failing check that is NOT declared stays a gap.
# tests/test_check_firing.py holds both at zero.
#
# Each kind's reason is taken from the scanner itself: the comment above the cost and
# flow ids in CHECK_SEVERITY, each check's own message, and for DIRSVC-02 its catalogue
# note ("a fact to verify, not a defect the scanner can call").
ADVISORY_KINDS = {
    "cost": "flags waste, not risk: emitted as WARN so it never moves the posture "
            "score, which counts FAIL only",
    "traffic": "an observation from opt-in VPC flow logs, WARN/INFO only by design",
    "advice": "a hardening recommendation or a fact for the owner to verify (an "
              "AWS-managed key, tracing off, a resource shared or public by intent); "
              "the scanner cannot call it a defect",
    "inventory": "states what exists, or what could not be established (NOT EVALUATED "
                 "and UNDETERMINED are never a pass)",
    "pair": "the clean half of a pair: the failure is reported under another id",
}
ADVISORY = {
    **dict.fromkeys(("EBS-05", "EC2-09", "ELB-08", "RDS-13"), "cost"),
    **dict.fromkeys(("FLOW-01", "FLOW-02"), "traffic"),
    "WINVULN-04": "pair",                     # WINVULN-01/02 carry the Windows failures
    **dict.fromkeys(("EKS-04", "EKS-07", "FARGATE-01", "MCP-04", "SEGREC-01",
                     "WINVULN-03", "WKR-01", "XFER-03"), "inventory"),
    **dict.fromkeys((
        "ACM-03", "ACM-05", "AGC-03", "AGC-04", "AGT-01", "AGT-03", "AGW2-03",
        "AILOG-05", "AILOG-06", "APIGW-04", "BDR-03", "BDR-04", "CNT-05", "COG-04",
        "DDB-01", "DDB-03", "DIRSVC-02", "EC2-05", "EFS-03", "EKS-05", "ELB-04",
        "GLC-03", "LMB-02", "LMB-05", "MART-03", "R53-02", "R53-04", "RDS-05", "RS-05",
        "RS-07", "RSS-02", "SEC-03", "SEC-04", "SECRET-02", "SEG-06", "SFN-02",
        "SFN-03", "SHAI-03", "SNS-01", "SQS-03", "SQS-04", "VPC-06", "WAF-01"),
        "advice"),
}

HEADER = """# Check firing reference

<!-- GENERATED FILE - DO NOT EDIT BY HAND.
     Produced by scripts/check_firing.py from a real suite run:
       OVERWATCH_RECORD_CHECKS=fired.json python -m pytest tests/ -q
       python scripts/check_firing.py --from fired.json -->

Every registered check, and whether the test suite has ever made it emit a finding.
Derived by recording `AWSLiveScanner._add` across the whole suite, because the
question cannot be answered by reading the source - a check id reaches `_add` as a
literal, a variable, a subscript or a conditional, and all 90 sections use at least
one non-literal form.

`_add` reads severity, compliance and remediation from the catalogue **only for a
FAIL**. A WARN is forced to severity LOW and carries no remediation, and an INFO
carries neither - so a check that never fails never renders what the catalogue
advertises for it.

"""


def build(observed) -> str:
    from engine.aws_live_scanner import CHECK_SEVERITY, SECTION_LABELS

    status_of = {}
    for cid, st in observed:
        status_of.setdefault(cid, set()).add(st)

    registered = sorted(CHECK_SEVERITY)
    failing, advisory, soft, unseen = [], [], [], []
    for cid in registered:
        st = status_of.get(cid)
        if not st:
            unseen.append(cid)
        elif "FAIL" in st:
            failing.append(cid)
        elif cid in ADVISORY:
            advisory.append((cid, ADVISORY[cid], CHECK_SEVERITY[cid], "/".join(sorted(st))))
        else:
            soft.append((cid, CHECK_SEVERITY[cid], "/".join(sorted(st))))
    # A declared-advisory check the suite drives to FAIL contradicts its declaration;
    # one the catalogue no longer holds is a stale entry. Both are listed, never dropped.
    contradicted = sorted(c for c in ADVISORY if "FAIL" in status_of.get(c, ()))
    stale = sorted(c for c in ADVISORY if c not in CHECK_SEVERITY)

    # Emitted but absent from CHECK_SEVERITY: such a finding renders with the default
    # severity and no remediation, because `_add` looks both up by check id.
    unregistered = sorted(c for c in status_of if c not in CHECK_SEVERITY)
    # `AWSLiveScanner.run`'s crash net reports a section that RAISED as a FAIL whose id
    # is the section's own name (tests/test_read_failure_is_not_a_finding.py,
    # CRASH_NET_IS_NOT_A_READ_FAILURE). That is not a check missing from the catalogue,
    # it is the scanner failing where a test reached it, so it gets its own heading
    # rather than being counted as an unregistered check id or left out.
    crashed = sorted(c for c in unregistered if c in SECTION_LABELS)
    unregistered = [c for c in unregistered if c not in SECTION_LABELS]

    out = [HEADER]
    out.append("**%d registered checks.** %d are proven to FAIL in the suite; %d are "
               "advisory by design and report only WARN/INFO/PASS; %d run but have never "
               "been driven to a failure; %d were never observed at all.\n"
               % (len(registered), len(failing), len(advisory), len(soft), len(unseen)))

    out.append("\n## Never observed\n")
    if unseen:
        out.append("No test makes these emit anything. Each is registered in all four "
                   "metadata maps and counted in the catalogue total.\n")
        for cid in unseen:
            out.append("- `%s` (declared %s)" % (cid, CHECK_SEVERITY[cid]))
    else:
        out.append("None - every registered check emits something somewhere.")

    out.append("\n\n## Runs, but never fails\n")
    if soft:
        out.append("These emit only WARN/INFO/PASS in the suite and are not declared "
                   "advisory. Each is a gap: either a test should drive it to a FAIL, or "
                   "it belongs in `ADVISORY` in scripts/check_firing.py with its reason. "
                   "Where the declared severity is above LOW, that severity has never "
                   "been rendered.\n")
        out.append("| Check | Declared | Observed |")
        out.append("|---|---|---|")
        for cid, sev, st in soft:
            out.append("| `%s` | %s | %s |" % (cid, sev, st))
    else:
        out.append("None - every check that runs has been driven to a failure "
                   "somewhere in the suite, or is declared advisory below.")

    out.append("\n\n## Advisory by design\n")
    out.append("These report only WARN/INFO/PASS, and are meant to: `ADVISORY` in "
               "scripts/check_firing.py declares each one and why. The declaration is "
               "intent, not proof, so the recording checks it: a declared check the "
               "suite drives to FAIL is listed under the next heading. A WARN renders at "
               "LOW with its compliance mapping and no remediation.\n")
    for kind, why in ADVISORY_KINDS.items():
        rows = [a for a in advisory if a[1] == kind]
        if not rows:
            continue
        out.append("\n**%s** - %s (%d)\n" % (kind, why, len(rows)))
        out.append("| Check | Declared | Observed |")
        out.append("|---|---|---|")
        for cid, _k, sev, st in rows:
            out.append("| `%s` | %s | %s |" % (cid, sev, st))

    out.append("\n\n## Declared advisory, yet failing or not registered\n")
    if contradicted or stale:
        out.append("Each line contradicts `ADVISORY`; correct the declaration:\n")
        for cid in contradicted:
            out.append("- `%s` is declared advisory and the suite drives it to FAIL" % cid)
        for cid in stale:
            out.append("- `%s` is declared advisory and is not a registered check" % cid)
    else:
        out.append("None - every declared check is registered and never reaches FAIL.")

    if unregistered:
        # The sharp case is an unregistered id that reaches FAIL: `_add` looks up BOTH
        # severity and remediation by check id, so such a finding renders at the
        # default MEDIUM with no remediation at all. Stated explicitly rather than
        # left for a reader to work out, so a test can assert on it.
        failing_unreg = sorted(c for c in unregistered if "FAIL" in status_of[c])
        out.append("\n\n## Emitted but not registered\n")
        out.append("A finding whose id the catalogue does not know renders with the "
                   "default severity and no remediation.\n")
        out.append("**Reaching FAIL: %s**\n"
                   % (", ".join("`%s`" % c for c in failing_unreg)
                      if failing_unreg else "none - all are INFO/WARN/PASS markers"))
        for cid in unregistered:
            out.append("- `%s` (%s)" % (cid, "/".join(sorted(status_of[cid]))))

    out.append("\n\n## Sections that raised in the suite\n")
    if crashed:
        out.append("The scanner's crash net reports a section that raised an unhandled "
                   "exception as a FAIL whose id is the section name. Each line is a "
                   "scanner defect some test reached, not a check:\n")
        for cid in crashed:
            out.append("- `%s` (%s)" % (cid, "/".join(sorted(status_of[cid]))))
    else:
        out.append("None - no section raised anywhere in the suite.")

    out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Regenerate docs/CHECK_FIRING.md.")
    p.add_argument("--from", dest="src", required=True,
                   help="a recording written by OVERWATCH_RECORD_CHECKS")
    p.add_argument("--print", action="store_true", help="stdout instead of the doc")
    args = p.parse_args(argv)

    if not os.path.exists(args.src):
        raise SystemExit(
            "no recording at %s. Produce one with:\n"
            "  OVERWATCH_RECORD_CHECKS=%s python -m pytest tests/ -q" % (args.src,
                                                                        args.src))
    observed = json.load(io.open(args.src, encoding="utf-8"))
    text = build(observed)
    if args.print:
        print(text)
        return 0
    io.open(OUT, "w", encoding="utf-8", newline="").write(text)
    print("wrote %s (%d observations)" % (os.path.relpath(OUT, ROOT), len(observed)))
    return 0


if __name__ == "__main__":                            # pragma: no cover
    raise SystemExit(main())
