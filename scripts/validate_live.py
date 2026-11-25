#!/usr/bin/env python3
"""Live-account validation harness for aws_live_scanner and the GCP provider.

The unit tests use hand-mocked responses, so they cannot catch drift between our parsing
and the *real* API response shapes (e.g. IAM policy documents arriving as URL-encoded
strings vs dicts, paginator keys, etc.).

This harness runs a SAFE, READ-ONLY subset of the scanner against a real account and
reports whether the response shapes parsed cleanly. It makes only describe/get/list
calls (SecurityAudit policy) — it never mutates anything.

Usage:
    pip install -r requirements.txt
    python scripts/validate_live.py [--region eu-west-1]   # ALL sections (the point)
    python scripts/validate_live.py --quick                # credential smoke test only
    python scripts/validate_live.py --sections IAMPRIVESC,EBS,ACM
    python scripts/validate_live.py --provider azure --azure-scope azure.sub.<id> \
        --azure-tenant <tenant id> --azure-client-id <app id> --azure-cert-file cert.pem \
        [--azure-snapshot-out snap.json]
    python scripts/validate_live.py --provider azure --azure-replay snap.json   # offline
    python scripts/validate_live.py --provider oracle --oci-tenancy ocid1.tenancy... \
        --oci-user ocid1.user... --oci-fingerprint aa:bb:... --oci-region us-ashburn-1 \
        --oci-key-file key.pem [--oci-snapshot-out snap.json]
    python scripts/validate_live.py --provider oracle --oci-replay snap.json    # offline

    python scripts/validate_live.py --provider gcp --gcp-scope gcp.project.123456789012 \
        --gcp-key-file sa.json [--gcp-snapshot-out snap.json]
    python scripts/validate_live.py --provider gcp --gcp-replay snap.json   # offline, no credential

``--provider`` picks the plugin to validate, from the hub's own registry
(``cnapp_service.provider_registry``). Live validation exists for AWS, GCP, Azure and
Oracle Cloud. A provider with no plugin, and one whose plugin has no live validation yet, is
refused with exit code 2 rather than validated with the AWS engine, which would report an
empty, clean account. The deliberately vulnerable sandboxes to run it against are in
``deploy/sandboxes/``.

THE AZURE AND ORACLE PATHS read with an explicit credential (a certificate or client secret
file; an API key file), never an ambient chain, and print the same report: what each read
returned, what was refused (with the grant), what was empty, the verdicts, and the checks
that could only say WARN. ``--*-snapshot-out`` saves the collected snapshot and
``--*-replay`` runs the report over it offline. An Azure replay holds the resource reads
only, so the Entra checks do not run on it.

WHAT TO LOOK AT IN THE OUTPUT. `[FAIL]` lines are unambiguous — a section raised. The
three `[NOTE]` blocks are the ones that need somebody who knows the account:

  * SILENT SECTIONS. A section that produced nothing is either a service this account
    does not use or a shape we misread, and those are indistinguishable from here.
  * NOT EVALUATED. Refused reads, with the exact grant that would close each one. This
    is not a clean result and must not be read as one.
  * FAILED READS. Throttling or permissions during the scan.

THE GCP PATH asks a different question, because every GCP check was written against
fixtures by the same hand that wrote the check. It reads the estate through Cloud Asset
Inventory with an EXPLICIT service-account key (never application-default credentials),
runs the checks with every field read recorded (``tests/_gcp_fieldshape.py``), and reports:

  * RECORD SHAPES. The API version and schema name each record says it follows
    (``resource.version`` / ``resource.discoveryName``), against the mapping the offline
    ratchet resolves field reads with (``tests/_gcp_discovery.ASSET_SCHEMAS``). A version
    the mapping does not list FAILS the validation: the checks were written for another
    shape.
  * UNCONFIRMED FIELD READS. Paths the checks read that were present on NO record of
    their type. On an estate that has the resource, that is what a misread field looks
    like from outside; on one that never sets the field, it is nothing. A human decides.
  * WARN-ONLY CHECKS. A check that could only say "not stated" on this estate.
  * the coverage ledger, as for AWS.

``--gcp-snapshot-out`` saves the collected snapshot (the operator's own configuration,
no secret) so the same report can be re-run offline with ``--gcp-replay`` and the
fixtures compared against real records.

Exit code 0 = validation passed, 1 = a section raised, parsing looked wrong, or a GCP
record follows an API version the checks were not written for; 2 = refused.
"""
import argparse
import json
import os
import sys
import traceback
from typing import Dict, List, Optional, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.aws_live_scanner import (  # noqa: E402
    AWSLiveScanner, HAS_BOTO3, SECTIONS, evaluate_privesc_scoped, VERSION,
)
from engine import cnapp_ref  # noqa: E402
from engine.cnapp_provider import UnknownProvider  # noqa: E402

#: The providers this harness can validate against a live account.
LIVE_VALIDATION = ("aws", "gcp", "azure", "oracle")

#: THE DEFAULT IS NOW EVERY SECTION, and the change is the point of this harness.
#: It used to be five, which is ~5% of the product: the other 89 sections had never
#: had a single response shape checked against real AWS, while the suite reported
#: 400+ checks "proven" against mocks that the check authors wrote themselves.
#: `tests/test_aws_api_contract.py` closed the cheap half of that offline (operation
#: names and top-level response members, against botocore's models) and found two real
#: bugs doing it. This is the half that needs an account: fields that only appear on
#: real resources, pagination under load, and throttling.
#:
#: `--quick` keeps the old five for a fast credential smoke test.
QUICK_SECTIONS = ["IAMPRIVESC", "IAM", "EBS", "ACM", "ELB"]
DEFAULT_SECTIONS = list(SECTIONS)

#: A GCP check whose every verdict on the estate was WARN: how many to print.
_WARN_ONLY_SHOWN = 25
_UNCONFIRMED_SHOWN = 60


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Live validation harness for aws_live_scanner")
    ap.add_argument("--provider", default="aws", choices=cnapp_ref.PROVIDERS,
                    help="the provider plugin to validate (default: aws)")
    ap.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "eu-west-1"))
    ap.add_argument("--sections", default=None,
                    help="Comma-separated sections to validate (default: all %d)"
                         % len(DEFAULT_SECTIONS))
    ap.add_argument("--quick", action="store_true",
                    help="Only the five highest-signal sections (%s) — a credential "
                         "smoke test, NOT a validation of the product"
                         % ", ".join(QUICK_SECTIONS))
    gcp = ap.add_argument_group("gcp", "--provider gcp")
    gcp.add_argument("--gcp-scope", default=None,
                     help="the scope to read: gcp.org.<number>, gcp.folder.<number> or "
                          "gcp.project.<number>")
    gcp.add_argument("--gcp-key-file", default=None,
                     help="a service-account key JSON file (explicit; this harness never "
                          "uses application-default credentials)")
    gcp.add_argument("--gcp-environment", default="public")
    gcp.add_argument("--gcp-snapshot-out", default=None,
                     help="save the collected snapshot here for --gcp-replay")
    gcp.add_argument("--gcp-replay", default=None,
                     help="run the shape report over a saved snapshot, offline")
    az = ap.add_argument_group("azure", "--provider azure")
    az.add_argument("--azure-scope", default=None,
                    help="the scope to read: azure.sub.<id>, azure.mg.<id> or azure.tenant.<id>")
    az.add_argument("--azure-tenant", default=None, help="the tenant id the app belongs to")
    az.add_argument("--azure-client-id", default=None, help="the app registration's client id")
    az.add_argument("--azure-cert-file", default=None,
                    help="a PEM certificate with its private key (explicit; never a chain)")
    az.add_argument("--azure-secret-file", default=None,
                    help="or a file holding a client secret (DEGRADED)")
    az.add_argument("--azure-environment", default="public")
    az.add_argument("--azure-snapshot-out", default=None)
    az.add_argument("--azure-replay", default=None)
    oc = ap.add_argument_group("oracle", "--provider oracle")
    oc.add_argument("--oci-tenancy", default=None, help="the tenancy OCID")
    oc.add_argument("--oci-user", default=None, help="the user OCID the API key belongs to")
    oc.add_argument("--oci-fingerprint", default=None)
    oc.add_argument("--oci-region", default=None, help="the home region")
    oc.add_argument("--oci-key-file", default=None, help="the API key's PEM file (explicit)")
    oc.add_argument("--oci-realm", default="oc1")
    oc.add_argument("--oci-snapshot-out", default=None)
    oc.add_argument("--oci-replay", default=None)
    args = ap.parse_args(argv)
    from hub import cnapp_service
    try:
        cnapp_service.provider_registry().get(args.provider)
    except UnknownProvider as e:
        print(f"[FAIL] {e}. There is nothing to validate against a live {args.provider} "
              f"account until its plugin ships.")
        return 2
    if args.provider not in LIVE_VALIDATION:
        print(f"[FAIL] the {args.provider} plugin has no live validation yet; it needs an "
              f"owned, deliberately vulnerable {args.provider} sandbox "
              f"(docs/MULTICLOUD_ROADMAP.md §14).")
        return 2
    if args.provider == "gcp":
        return validate_gcp(args)
    if args.provider == "azure":
        return validate_azure(args)
    if args.provider == "oracle":
        return validate_oracle(args)
    return validate_aws(args)


# ── AWS ──────────────────────────────────────────────────────────────────────────────
def validate_aws(args) -> int:
    if args.sections is None:
        args.sections = ",".join(QUICK_SECTIONS if args.quick else DEFAULT_SECTIONS)

    if not HAS_BOTO3:
        print("[FAIL] boto3 is not installed — run: pip install boto3")
        return 1

    import boto3
    from botocore.exceptions import NoCredentialsError, ClientError

    print(f"AWS live-scanner validation harness (scanner v{VERSION})")
    print(f"Provider: {args.provider} | Region: {args.region}")

    # 1) Identity / credentials
    try:
        ident = boto3.client("sts", region_name=args.region).get_caller_identity()
        print(f"[ OK ] Authenticated as {ident['Arn']} (account {ident['Account']})")
    except (NoCredentialsError, ClientError) as e:
        print(f"[FAIL] Could not authenticate: {e}")
        return 1

    sections = [s.strip().upper() for s in args.sections.split(",") if s.strip()]
    scanner = AWSLiveScanner(region=args.region, verbose=False, sections=sections)
    scanner.account = ident["Account"]

    ok = True

    # 2) IAM principal collection + policy-document parsing (the key shape check)
    if "IAMPRIVESC" in sections:
        try:
            principals = scanner._get_iam_principals()
            n_stmts = sum(len(p["statements"]) for p in principals)
            n_findings = sum(len(evaluate_privesc_scoped(p["statements"]))
                             for p in principals)
            empty_parses = sum(
                1 for p in principals
                if not p["statements"] and (p["allow"] or p["deny"])
            )
            print(f"[ OK ] IAM principals enumerated: {len(principals)} "
                  f"({n_stmts} statements parsed)")
            print(f"[ OK ] Privesc findings (resource-aware): {n_findings}")
            if empty_parses:
                print(f"[WARN] {empty_parses} principal(s) had actions but no parsed "
                      f"statements — possible policy-doc shape drift")
                ok = False
        except Exception:
            print("[FAIL] IAM principal collection raised:")
            traceback.print_exc()
            ok = False

    # 3) Run the requested sections via the scanner's real orchestration.
    #    run() wraps each section in try/except and records an "Unhandled error in
    #    section ..." result on failure, so shape drift surfaces as such a result.
    try:
        scanner.run()
    except SystemExit:
        # run() calls sys.exit(2) only on auth/boto3 failure, already handled above
        pass
    except Exception:
        print("[FAIL] scanner.run() raised:")
        traceback.print_exc()
        return 1

    unhandled = [r for r in scanner.results
                 if r.message.startswith("Unhandled error in section")]
    by_section = {}
    for r in scanner.results:
        by_section.setdefault(r.section, 0)
        by_section[r.section] += 1
    silent = []
    for section in sections:
        produced = by_section.get(section, 0)
        errs = [r for r in unhandled if r.section == section]
        if errs:
            print(f"[FAIL] {section}: {errs[0].message}")
            ok = False
        elif produced == 0:
            silent.append(section)
        else:
            print(f"[ OK ] {section}: {produced} results, no unhandled exception")

    # ── the three things a FIRST real scan has to report ────────────────────
    # 1. Silence. A section that produced nothing is either a service this account
    #    does not use, or a section whose response shape we misread — and those look
    #    identical from here. Naming them is what makes the difference checkable by a
    #    human who knows the account; hiding them is how drift stays invisible.
    if silent:
        print(f"\n[NOTE] {len(silent)} section(s) produced no results at all. Each is "
              f"either a service this account does not use, or a shape we misread —\n"
              f"       these look the same from here, so check them against what you "
              f"know is deployed:")
        for name in silent:
            print(f"       - {name}")

    # 2. What could not be evaluated, and the grant that would fix it. A denied read is
    #    not a clean result, and the ledger already records which action was refused.
    cov = getattr(scanner, "_coverage", None)
    not_evaluated = dict(getattr(cov, "not_evaluated", {}) or {})
    missing_actions = sorted(set(getattr(cov, "missing_actions", []) or []))
    if not_evaluated:
        print(f"\n[NOTE] {len(not_evaluated)} check(s) NOT EVALUATED — refused, not "
              f"clean. Grant these to close the gap:")
        for action in missing_actions:
            print(f"       - {action}")

    # 3. Findings that say outright that a read failed. `_read_failed` writes these,
    #    and on a real account they are the throttling and permission signal.
    unread = [r for r in scanner.results
              if r.status == "WARN" and "NOT EVALUATED" in (r.message or "")]
    if unread:
        print(f"\n[NOTE] {len(unread)} read(s) failed during the scan "
              f"(throttling or permissions). Sample:")
        for r in unread[:5]:
            print(f"       - {r.check_id}: {r.message[:110]}")

    print(f"\nSections run: {len(sections)}  |  results: {len(scanner.results)}  |  "
          f"silent: {len(silent)}  |  not evaluated: {len(not_evaluated)}")
    print("VALIDATION", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


# ── GCP ──────────────────────────────────────────────────────────────────────────────
def _gcp_tools():
    """The recorder and the discovery mapping live beside the tests that use them."""
    tests_dir = os.path.join(ROOT, "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import _gcp_discovery as disc        # noqa: E402
    import _gcp_fieldshape as shapes     # noqa: E402
    return disc, shapes


def validate_gcp(args) -> int:
    from engine import gcp_checks, gcp_inventory
    disc, shapes = _gcp_tools()
    env = args.gcp_environment
    print(f"GCP provider validation harness (platform v{VERSION})")

    if args.gcp_replay:
        with open(args.gcp_replay, encoding="utf-8") as fh:
            snap = gcp_inventory.Snapshot.from_dict(json.load(fh))
        print(f"Provider: gcp | replaying {args.gcp_replay} (scope {snap.scope_uid}, "
              f"{sum(len(r) for r in snap.rows.values())} records, offline)")
    else:
        if not (args.gcp_scope and args.gcp_key_file):
            print("[FAIL] --provider gcp needs --gcp-scope and --gcp-key-file (an explicit "
                  "service-account key; this harness never uses application-default "
                  "credentials), or --gcp-replay <snapshot.json> to run offline.")
            return 2
        try:
            ref = cnapp_ref.parse_scope_uid(args.gcp_scope)
        except ValueError as e:
            print(f"[FAIL] --gcp-scope: {e}")
            return 2
        if ref.provider != "gcp":
            print(f"[FAIL] --gcp-scope names a {ref.provider} scope, not a GCP one")
            return 2
        try:
            with open(args.gcp_key_file, encoding="utf-8") as fh:
                key = fh.read()
            email = str(json.loads(key).get("client_email") or "")
        except (OSError, ValueError) as e:
            print(f"[FAIL] --gcp-key-file: {e}")
            return 2
        try:
            from providers import gcp_plugin
        except ImportError as e:
            print(f"[FAIL] the Google SDK is not installed ({e}) — run: pip install -r requirements.txt")
            return 1
        connection = {"environment": env, "auth_method": "service_account_key",
                      "credential_ref": "literal://validate-live",
                      "trust_binding": {"service_account_email": email},
                      "root_scope_uid": args.gcp_scope}
        try:
            session = gcp_plugin.open_session(connection, lambda _ref: key)
            print(f"[ OK ] Credential acts as {session.service_account_email}")
            probe = gcp_plugin.PROVIDER.probe(session)
            tag = "[ OK ]" if probe.get("healthy") else "[WARN]"
            print(f"{tag} Probe: {probe.get('detail')}")
        except Exception as e:
            print(f"[FAIL] Could not open a session: {type(e).__name__}: {e}")
            return 1
        print(f"Provider: gcp | Scope: {args.gcp_scope} | Environment: {env}")
        try:
            snap = gcp_inventory.collect(session.assets, args.gcp_scope)
        except Exception:
            print("[FAIL] collection raised:")
            traceback.print_exc()
            return 1
        if args.gcp_snapshot_out:
            with open(args.gcp_snapshot_out, "w", encoding="utf-8") as fh:
                json.dump(snap.to_dict(), fh, indent=1, sort_keys=True)
            print(f"[ OK ] snapshot saved to {args.gcp_snapshot_out} "
                  f"(re-run offline with --gcp-replay)")

    ledger = shapes.Ledger()
    try:
        with shapes.recording(ledger):
            scan = gcp_checks.evaluate(snap, environment=env)
    except Exception:
        print("[FAIL] the checks raised:")
        traceback.print_exc()
        return 1

    ok, lines = gcp_shape_report(snap, scan, ledger, disc, shapes)
    print("\n".join(lines))
    print("VALIDATION", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


def gcp_shape_report(snap, scan, ledger, disc, shapes) -> Tuple[bool, List[str]]:
    """The report the GCP path prints. Pure over its inputs, so the test suite runs it
    over a fixture snapshot and a planted one."""
    from engine import gcp_inventory
    ok = True
    out: List[str] = []

    # 1. collection
    n_records = sum(len(r) for r in snap.rows.values())
    collected = [f for f in snap.rows if f not in snap.gaps]
    out.append(f"[ OK ] {len(collected)} of {len(gcp_inventory.FAMILIES)} families collected, "
               f"{n_records} records, {snap.calls} API calls")
    if snap.gaps:
        out.append(f"\n[NOTE] {len(snap.gaps)} family(ies) NOT EVALUATED — refused or "
                   f"incomplete, not clean:")
        for fam, why in sorted(snap.gaps.items()):
            perm = snap.denied.get(fam)
            out.append(f"       - {fam}: {why}" + (f" (grant {perm})" if perm else ""))
    silent = [f for f in collected if not snap.rows.get(f)]
    if silent:
        out.append(f"\n[NOTE] {len(silent)} family(ies) collected with no record at all. Each is "
                   f"either a service this estate does not use, or a scope or asset type "
                   f"we misread — these look the same from here:")
        for f in silent:
            out.append(f"       - {f} ({', '.join(gcp_inventory.FAMILIES[f].asset_types)})")
    for c in snap.caveats:
        out.append(f"[WARN] {c}")

    # 2. record shapes: the version and schema each record says it follows
    tally: Dict[Tuple[str, str, str], int] = {}
    unversioned = 0
    for rows in snap.rows.values():
        for row in rows:
            res = row.get("resource")
            if not isinstance(res, dict):
                continue
            ver = str(res.get("version") or "")
            name = str(res.get("discoveryName") or "")
            if not ver and not name:
                unversioned += 1
                continue
            key = (str(row.get("assetType") or ""), ver, name)
            tally[key] = tally.get(key, 0) + 1
    if tally:
        out.append(f"\n[ OK ] record shapes seen ({len(tally)} asset type/version pairs):")
    for (at, ver, name), n in sorted(tally.items()):
        cands = disc.ASSET_SCHEMAS.get(at)
        if not cands:
            out.append(f"[FAIL] {at}: {n} record(s), no discovery schema declared for this type")
            ok = False
            continue
        versions = [v for _, v, _ in cands]
        names = [s for _, _, s in cands]
        if ver and ver not in versions:
            out.append(f"[FAIL] {at}: {n} record(s) follow API version {ver} ({name}); the checks "
                       f"resolve against {', '.join(versions)} — a different shape")
            ok = False
        elif name and name not in names:
            out.append(f"[WARN] {at}: {n} record(s) say schema {name} at {ver}; the mapping names "
                       f"{', '.join(names)}")
        elif ver and ver != versions[0]:
            out.append(f"[NOTE] {at}: {n} record(s) at {ver} — the mapping lists it as an "
                       f"alternative; make it the first candidate")
        else:
            out.append(f"       {at}: {n} record(s) at {ver or '?'} {name}")
    if unversioned:
        out.append(f"[NOTE] {unversioned} record(s) carried no resource.version — a fixture or a "
                   f"hand-built snapshot, not Cloud Asset Inventory output")

    # 3. unconfirmed field reads
    never = []
    for (at, root, path), n in sorted(ledger.never_present().items()):
        if root == "data" and not ledger.records.get(at):
            continue
        if path and path[-1] == "[]":
            continue  # the element read is recorded on its parent path
        never.append((at, shapes.fmt(root, path), n, ledger.records.get(at, 0)))
    if never:
        out.append(f"\n[NOTE] {len(never)} field path(s) the checks read were present on NO "
                   f"record of their type. On an estate that sets the field this is a misread "
                   f"shape; on one that never sets it, nothing. Someone who knows the estate "
                   f"decides:")
        for at, path, n, recs in never[:_UNCONFIRMED_SHOWN]:
            out.append(f"       - {at.split('/')[-1]}: {path}  (read {n}x over {recs} record(s))")
        if len(never) > _UNCONFIRMED_SHOWN:
            out.append(f"       … and {len(never) - _UNCONFIRMED_SHOWN} more")
    else:
        out.append("\n[ OK ] every field path the checks read was present on at least one record")

    # 4. verdicts
    by_status: Dict[str, int] = {}
    per_check: Dict[str, Dict[str, int]] = {}
    sample: Dict[str, str] = {}
    for r in scan.results:
        by_status[r.status] = by_status.get(r.status, 0) + 1
        per_check.setdefault(r.check_id, {}).setdefault(r.status, 0)
        per_check[r.check_id][r.status] += 1
        sample.setdefault(r.check_id, r.message)
    out.append("\n[ OK ] verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(by_status.items())))
    warn_only = sorted((cid, c["WARN"]) for cid, c in per_check.items()
                       if set(c) == {"WARN"})
    if warn_only:
        out.append(f"\n[NOTE] {len(warn_only)} check(s) could only say WARN on this estate (the "
                   f"record does not state the fact). Either the estate never sets the field "
                   f"or the check reads it from the wrong place:")
        for cid, n in warn_only[:_WARN_ONLY_SHOWN]:
            out.append(f"       - {cid} ({n}x): {sample[cid][:100]}")
        if len(warn_only) > _WARN_ONLY_SHOWN:
            out.append(f"       … and {len(warn_only) - _WARN_ONLY_SHOWN} more")

    # 5. the coverage ledger
    cov = scan._coverage
    not_evaluated = dict(getattr(cov, "not_evaluated", {}) or {})
    missing = sorted(set(getattr(cov, "missing_actions", []) or []))
    if not_evaluated or missing:
        out.append(f"\n[NOTE] {len(not_evaluated)} check(s) NOT EVALUATED — refused, not clean. "
                   f"Grant these to close the gap:")
        for action in missing:
            out.append(f"       - {action}")

    out.append(f"\nFamilies: {len(collected)} collected, {len(snap.gaps)} gaps, {len(silent)} "
               f"silent  |  records: {n_records}  |  results: {len(scan.results)}  |  "
               f"unconfirmed reads: {len(never)}  |  WARN-only checks: {len(warn_only)}")
    return ok, out


# ── Azure and Oracle Cloud ──────────────────────────────────────────────────────────
def provider_report(provider: str, snap, scan, reads) -> Tuple[bool, List[str]]:
    """The report the Azure and Oracle paths print, over a snapshot and its scan. Pure over
    its inputs, so the test suite runs it over fixtures. ``reads`` names every read the
    provider declares, so one that never ran is listed too."""
    ok = True
    out: List[str] = []
    rows = dict(snap.rows)
    rows.update(getattr(snap, "arm", {}) or {})
    gaps = dict(snap.gaps)
    collected = [r for r in reads if r in rows and r not in gaps]
    never = [r for r in reads if r not in rows and r not in gaps]
    out.append(f"[ OK ] {provider}: {len(collected)} of {len(reads)} reads collected, "
               f"{getattr(snap, 'calls', 0)} API calls")
    if gaps:
        out.append(f"\n[NOTE] {len(gaps)} read(s) NOT EVALUATED — refused or incomplete, "
                   f"not clean:")
        for name, why in sorted(gaps.items()):
            perm = snap.denied.get(name)
            out.append(f"       - {name}: {why}" + (f" (grant {perm})" if perm else ""))
    for name, why in sorted((getattr(snap, "partial", {}) or {}).items()):
        out.append(f"[WARN] {name}: {why}")
    if never:
        out.append(f"\n[NOTE] {len(never)} read(s) never ran (no source for them in this run):")
        out += [f"       - {r}" for r in never]
    silent = [r for r in collected if not rows.get(r)]
    if silent:
        out.append(f"\n[NOTE] {len(silent)} read(s) returned nothing. Each is either a service "
                   f"this estate does not use, or a shape we misread — these look the same "
                   f"from here:")
        out += [f"       - {r}" for r in silent]
    for c in getattr(snap, "caveats", []) or []:
        out.append(f"[WARN] {c}")
    by_status: Dict[str, int] = {}
    per_check: Dict[str, Dict[str, int]] = {}
    sample: Dict[str, str] = {}
    for r in scan.results:
        by_status[r.status] = by_status.get(r.status, 0) + 1
        per_check.setdefault(r.check_id, {}).setdefault(r.status, 0)
        per_check[r.check_id][r.status] += 1
        sample.setdefault(r.check_id, r.message)
    out.append("\n[ OK ] verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(by_status.items())))
    warn_only = sorted((cid, c["WARN"]) for cid, c in per_check.items() if set(c) == {"WARN"})
    if warn_only:
        out.append(f"\n[NOTE] {len(warn_only)} check(s) could only say WARN on this estate (the "
                   f"record does not state the fact). Either the estate never sets the field "
                   f"or the check reads it from the wrong place:")
        for cid, n in warn_only[:_WARN_ONLY_SHOWN]:
            out.append(f"       - {cid} ({n}x): {sample[cid][:100]}")
    cov = scan._coverage
    missing = sorted(set(getattr(cov, "missing_actions", []) or []))
    if missing:
        out.append(f"\n[NOTE] grant these to close the gaps:")
        out += [f"       - {a}" for a in missing]
    if not scan.results:
        out.append("[FAIL] the scan produced no result at all")
        ok = False
    out.append(f"\nReads: {len(collected)} collected, {len(gaps)} gaps, {len(silent)} silent, "
               f"{len(never)} never ran  |  results: {len(scan.results)}  |  WARN-only "
               f"checks: {len(warn_only)}")
    return ok, out


def _read_text(path: str, what: str) -> Optional[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError as e:
        print(f"[FAIL] {what}: {e}")
        return None


def validate_azure(args) -> int:
    from engine import azure_arm, azure_checks, azure_inventory
    from engine.cnapp_provider import ScanRequest
    reads = list(azure_inventory.QUERIES) + list(azure_arm.READS)
    if args.azure_replay:
        text = _read_text(args.azure_replay, "--azure-replay")
        if text is None:
            return 1
        snap = azure_inventory.Snapshot.from_dict(json.loads(text))
        print(f"Provider: azure | replaying {args.azure_replay} (scope {snap.scope_uid}, "
              f"no credential, the Entra checks do not run)")
        scan = azure_checks.evaluate(snap, environment=args.azure_environment)
    else:
        secret_file = args.azure_cert_file or args.azure_secret_file
        if not (args.azure_scope and args.azure_tenant and args.azure_client_id and secret_file):
            print("[FAIL] --provider azure needs --azure-scope, --azure-tenant, "
                  "--azure-client-id and --azure-cert-file (or --azure-secret-file), or "
                  "--azure-replay <snapshot.json> to run offline.")
            return 2
        secret = _read_text(secret_file, "the credential file")
        if secret is None:
            return 1
        from providers import azure_plugin
        connection = {"provider": "azure", "environment": args.azure_environment,
                      "root_scope_uid": args.azure_scope,
                      "auth_method": "certificate" if args.azure_cert_file else "client_secret",
                      "credential_ref": "file://validate-live",
                      "trust_binding": {"tenant_id": args.azure_tenant,
                                        "client_id": args.azure_client_id}}
        try:
            session = azure_plugin.open_session(connection, lambda _ref: secret)
            probe = azure_plugin.PROVIDER.probe(session)
            print(f"[{' OK ' if probe.get('healthy') else 'WARN'}] Probe: {probe.get('detail')}")
            scan = azure_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=args.azure_scope))
        except Exception:
            print("[FAIL] the Azure session or scan raised:")
            traceback.print_exc()
            return 1
        snap = scan.snapshot
        print(f"Provider: azure | Scope: {args.azure_scope} | Environment: {args.azure_environment}")
        if args.azure_snapshot_out:
            with open(args.azure_snapshot_out, "w", encoding="utf-8") as fh:
                json.dump(snap.to_dict(), fh, indent=1, sort_keys=True)
            print(f"[ OK ] snapshot saved to {args.azure_snapshot_out} (re-run offline with "
                  f"--azure-replay)")
    ok, lines = provider_report("azure", snap, scan, reads)
    print("\n".join(lines))
    print("VALIDATION", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


def validate_oracle(args) -> int:
    from engine import oracle_checks, oracle_inventory
    from engine.cnapp_provider import ScanRequest
    reads = list(oracle_inventory.READS)
    if args.oci_replay:
        text = _read_text(args.oci_replay, "--oci-replay")
        if text is None:
            return 1
        snap = oracle_inventory.Snapshot.from_dict(json.loads(text))
        print(f"Provider: oracle | replaying {args.oci_replay} (scope {snap.scope_uid}, "
              f"no credential)")
        scan = oracle_checks.evaluate(snap, environment=args.oci_realm)
    else:
        if not (args.oci_tenancy and args.oci_user and args.oci_fingerprint and args.oci_region
                and args.oci_key_file):
            print("[FAIL] --provider oracle needs --oci-tenancy, --oci-user, --oci-fingerprint, "
                  "--oci-region and --oci-key-file, or --oci-replay <snapshot.json> to run "
                  "offline.")
            return 2
        key = _read_text(args.oci_key_file, "--oci-key-file")
        if key is None:
            return 1
        problem = oracle_inventory.connection_problem(
            args.oci_tenancy, args.oci_user, args.oci_fingerprint.lower(), args.oci_region, key)
        if problem:
            print(f"[FAIL] {problem}")
            return 2
        from providers import oracle_plugin
        scope = cnapp_ref.scope_uid("oracle", "tenancy", args.oci_tenancy)
        connection = {"provider": "oracle", "environment": args.oci_realm,
                      "root_scope_uid": scope, "auth_method": "api_key",
                      "credential_ref": "file://validate-live",
                      "trust_binding": {"user_ocid": args.oci_user,
                                        "fingerprint": args.oci_fingerprint.lower(),
                                        "region": args.oci_region}}
        try:
            session = oracle_plugin.open_session(connection, lambda _ref: key)
            probe = oracle_plugin.PROVIDER.probe(session)
            print(f"[{' OK ' if probe.get('healthy') else 'WARN'}] Probe: {probe.get('detail')}")
            scan = oracle_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=scope))
        except Exception:
            print("[FAIL] the Oracle session or scan raised:")
            traceback.print_exc()
            return 1
        snap = scan.snapshot
        print(f"Provider: oracle | Scope: {scope} | Realm: {args.oci_realm}")
        if args.oci_snapshot_out:
            with open(args.oci_snapshot_out, "w", encoding="utf-8") as fh:
                json.dump(snap.to_dict(), fh, indent=1, sort_keys=True)
            print(f"[ OK ] snapshot saved to {args.oci_snapshot_out} (re-run offline with "
                  f"--oci-replay)")
    ok, lines = provider_report("oracle", snap, scan, reads)
    print("\n".join(lines))
    print("VALIDATION", "PASSED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
