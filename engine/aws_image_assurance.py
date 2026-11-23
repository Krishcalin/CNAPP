"""Image-assurance CI gate — the pass/fail verdict a container image must earn to ship.

The shift-left decision MonitorCloud did not yet make. The scan and the ingest already
happen: the ``overwatch-image-scan`` GitHub Action runs Trivy, POSTs the CycloneDX
SBOM to ``/accounts/{id}/ingest``, and ``cnapp_service.ingest_document`` parses it,
binds it to the image's ``ECRImage`` graph node, enriches every CVE from MonitorCloud's
own bundled KEV/EPSS/exploit feed, applies VEX suppression and the license policy,
and re-runs attack-path reachability. What was missing is the *gate*: turning those
findings into a policy verdict the CI pipeline can exit on.

This module only DECIDES. It is pure and stdlib-only. ``evaluate`` turns an image's
ingested CVE rows (and, at gate time, its SBOM's denied licenses) into
``aws_guardrail.Violation`` objects against a small, closed policy, and ``gate``
hands them to the byte-frozen ``aws_guardrail.decide`` for the enforcement-mode /
break-glass / exit-code contract the IaC gate already ships (exit 0 = pass, 1 =
blocked, 2 = unverified). No new scanner check, no new AWS call, no schema change.

"Validated" vs "assured": the attack-path engine proves an internet→crown path;
this gate decides whether an image is fit to deploy. A pre-deploy image is usually a
registry-only node with no inbound ``RUNS_IMAGE`` edge, so ``block_reachable`` rarely
fires for it — the gate then leans on KEV / severity / fix-availability, which is the
right behaviour for shift-left.
"""
from __future__ import annotations

from typing import List, Optional, Sequence

from engine import aws_guardrail

#: The single policy id this gate declares to aws_guardrail.decide.
GATE_POLICY_ID = "image-assurance"

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "UNKNOWN": 0}

#: The shipped default gate. Strict-but-shift-left: block known-exploited and
#: reachable bugs and anything at or above HIGH, honour VEX, enforce as a hard block.
DEFAULT_POLICY = {
    "fail_on": "HIGH",            # min CVE severity that violates
    "block_kev": True,            # any KEV CVE blocks regardless of severity
    "block_reachable": True,      # a CVE on an attack path / internet-reachable blocks
    "require_fix": False,         # when True, only a CVE WITH a fixed version blocks
    "block_license_deny": True,   # a denied license (gate time only) blocks
    "ignore_suppressed": True,    # VEX not_affected / fixed do not count
    "enforcement": "block",       # block | warn | audit, or {env: mode}
}


def _sev(v) -> int:
    return _SEV_RANK.get((v or "").upper(), 0) if isinstance(v, str) else 0


def normalize_policy(policy: Optional[dict]) -> dict:
    """Merge a caller policy over the default, rejecting unknown keys and bad values.

    A closed shape on purpose: an unknown key in a gate policy is far more likely a
    typo that silently disables enforcement than a feature, so it is an error."""
    p = dict(DEFAULT_POLICY)
    if policy:
        if not isinstance(policy, dict):
            raise ValueError("image-assurance policy must be an object")
        unknown = sorted(set(policy) - set(DEFAULT_POLICY))
        if unknown:
            raise ValueError("unknown image-assurance policy key(s): %s" % unknown)
        p.update(policy)
    if not isinstance(p["fail_on"], str) or p["fail_on"].upper() not in _SEV_RANK:
        raise ValueError("fail_on must be a severity (%s), got %r"
                         % (", ".join(_SEV_RANK), p["fail_on"]))
    enf = p["enforcement"]
    modes = enf.values() if isinstance(enf, dict) else [enf]
    bad = [m for m in modes if m not in aws_guardrail.MODES]
    if bad:
        raise ValueError("enforcement mode(s) %r not in %s" % (bad, aws_guardrail.MODES))
    for k in ("block_kev", "block_reachable", "require_fix", "block_license_deny",
              "ignore_suppressed"):
        p[k] = bool(p[k])
    return p


def evaluate(policy: dict, *, image_ref: str, vulns: Sequence[dict],
             license_denies: Sequence[dict] = ()) -> List[aws_guardrail.Violation]:
    """Which of this image's findings violate the (already-normalized) policy.

    ``vulns`` are ``store.list_ingested_vulns`` rows (cve, severity, kev,
    suppressed, on_attack_path, reachable_from_internet, fixed_version, package).
    ``license_denies`` are ``list_license_findings`` rows with verdict == deny."""
    floor = _sev(policy["fail_on"])
    out: List[aws_guardrail.Violation] = []
    for v in vulns or []:
        if policy["ignore_suppressed"] and v.get("suppressed"):
            continue
        has_fix = bool(v.get("fixed_version"))
        # require_fix gates the severity/reachable triggers on a fix existing, so the
        # gate does not block a deploy for a bug the author cannot yet fix. KEV is the
        # deliberate exception: a known-exploited vuln blocks whether or not a fix
        # has shipped, because it is being used in the wild right now.
        fixable_ok = has_fix or not policy["require_fix"]
        reasons = []
        if policy["block_kev"] and v.get("kev"):
            reasons.append("KEV")
        if fixable_ok and _sev(v.get("severity")) >= floor:
            reasons.append("%s >= %s" % ((v.get("severity") or "?"), policy["fail_on"]))
        if (policy["block_reachable"] and fixable_ok
                and (v.get("on_attack_path") or v.get("reachable_from_internet"))):
            reasons.append("reachable")
        if not reasons:
            continue
        fx = ("fix %s" % v.get("fixed_version")) if has_fix else "no fix available"
        out.append(aws_guardrail.Violation(
            GATE_POLICY_ID, image_ref,
            "%s in %s (%s; %s)" % (v.get("cve") or "?", v.get("package") or "?",
                                   ", ".join(reasons), fx)))
    if policy["block_license_deny"]:
        for lf in license_denies or []:
            out.append(aws_guardrail.Violation(
                GATE_POLICY_ID, image_ref,
                "denied license %s in %s" % (lf.get("license_spdx") or "?",
                                             lf.get("name") or "?")))
    return out


def _policy_object(policy: dict) -> aws_guardrail.Policy:
    enf = policy["enforcement"]
    if isinstance(enf, dict):
        return aws_guardrail.Policy(GATE_POLICY_ID, "Image assurance gate",
                                    modes=enf, default_mode=aws_guardrail.BLOCK,
                                    severity=policy["fail_on"].upper())
    return aws_guardrail.Policy(GATE_POLICY_ID, "Image assurance gate",
                                default_mode=enf, severity=policy["fail_on"].upper())


def gate(policy: Optional[dict], env: str, *, image_ref: str, vulns: Sequence[dict],
         license_denies: Sequence[dict] = (),
         break_glass: Optional["aws_guardrail.BreakGlass"] = None,
         now_epoch: int = 0) -> aws_guardrail.Verdict:
    """The CI verdict: evaluate the image, then run the guardrail decision (mode,
    break-glass, exit code). The returned Verdict's ``exit_code`` is what the CI
    shell exits with (0 pass / 1 blocked / 2 unverified)."""
    p = normalize_policy(policy)
    violations = evaluate(p, image_ref=image_ref, vulns=vulns, license_denies=license_denies)
    ev = aws_guardrail.Evaluation(
        outcome=aws_guardrail.EVALUATED, violations=tuple(violations),
        evaluated_policy_ids=(GATE_POLICY_ID,))
    return aws_guardrail.decide(ev, [_policy_object(p)], env,
                                now_epoch=now_epoch, break_glass=break_glass)


def summarize(policy: dict, *, image_ref: str, vulns: Sequence[dict],
              license_denies: Sequence[dict] = ()) -> dict:
    """A per-image pass/fail for the Image Assurance screen: the same evaluation as
    the CI gate, without the enforcement-env / break-glass / exit-code machinery."""
    violations = evaluate(policy, image_ref=image_ref, vulns=vulns,
                          license_denies=license_denies)
    return {
        "image": image_ref,
        "passed": not violations,
        "violation_count": len(violations),
        "violations": [v.detail for v in violations],
    }
