#!/usr/bin/env python3
"""gen_aspm_samples.py — the SAMPLE-mode fixtures for the ASPM screen (P1.8 / P1.10), from
the REAL hub.

Like gen_data_samples.py, this drives an in-memory PlatformService over the sample account
graphs, so the sample console shows exactly what a live hub would serve for this estate
(SAMPLE == LIVE by construction). Everything goes in through the hub's own ingest paths:
SARIF documents through ``ingest_document`` and build attestations through
``ingest_attestation``, verified against a trust root configured here with ONE sample key.

THE ONE OVERLAY, STATED: the sample graphs carry no running task with a full image digest
(their only RUNS_IMAGE edge is a synthetic EC2 edge with a short digest, which can never
join). So account 123456789012 gets one running Fargate task, behind the existing
prod-api ALB and assuming the existing prod-app-server role, running the payments-api
image by digest. Without it the join would have nothing to find. Nothing else is added.

The story the fixtures tell (every tier, both kinds of evidence, both SLA outcomes):

  * github.com/acme/payments-api, scanned at two commits. The older build (verified) is
    the image the task RUNS, on a path to the customers database: its SQL injection is
    ``running on an attack path``. A weak-hash finding was fixed at the newer commit,
    verified by a clean, complete scan, and the image built before the fix is still
    running: "fixed in source, still running".
  * github.com/acme/checkout-web (account 234567890123): a committed secret; the build's
    only attestation is an UNSIGNED statement, so the finding stays ``unknown`` rather
    than being lowered by a claim nobody signed.
  * github.com/acme/infra: IaC findings from a scan 45 days old and never repeated, so
    their remediation is not evaluated and CODE-A is NOT ESTABLISHED.
  * one CodeQL result posted with no repository at all: provenance unknown.
  * account 345678901234 has no code finding, and its fixture says so.

Writes, under frontend/public/sample/:
  aspm_<account>.json    GET /accounts/{id}/aspm
  aspm_org.json          GET /org/aspm

    python scripts/gen_aspm_samples.py            # regenerate
    python scripts/gen_aspm_samples.py --check    # exit 1 if the committed files differ

tests/test_aspm_samples.py runs the check.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from typing import Dict

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from cryptography.hazmat.primitives import serialization                # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519           # noqa: E402

from engine import cnapp_attest                                          # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService       # noqa: E402
from store import aws_state                                              # noqa: E402

SAMPLE_DIR = os.path.join(_REPO, "frontend", "public", "sample")
NOW = 1_700_000_000
DAY = 86_400
PAY, WEB, IDLE = "123456789012", "234567890123", "345678901234"
C_OLD, C_NEW = "4b1f0c9e" * 5, "9d2a7e31" * 5
C_WEB, C_INFRA = "c0ffee12" * 5, "5eed5eed" * 5
D_RUNNING = "sha256:" + "7c3e9a1f" * 8
D_NEW = "sha256:" + "a1b2c3d4" * 8
D_WEB = "sha256:" + "0f1e2d3c" * 8
TASK = f"arn:aws:ecs:us-east-1:{PAY}:task/prod/4f1c2b7e9d0a"
IMAGE = f"{PAY}.dkr.ecr.us-east-1.amazonaws.com/payments-api@{D_RUNNING}"
ALB = f"lb/arn:aws:elasticloadbalancing:us-east-1:{PAY}:loadbalancer/app/prod-api-alb/6d0e12"
ROLE = f"arn:aws:iam::{PAY}:role/prod-app-server-role"
BUILDER = ("https://github.com/slsa-framework/slsa-github-generator/.github/workflows/"
           "generator_container_slsa3.yml@refs/tags/v2.0.0")
#: A fixed seed, so the sample key, its fingerprint and every signature are the same on
#: every run. It signs sample documents and nothing else.
SAMPLE_KEY = ed25519.Ed25519PrivateKey.from_private_bytes(b"overwatch-aspm-sample-key-000000")


def _read(name: str):
    with open(os.path.join(SAMPLE_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def _pem() -> str:
    return SAMPLE_KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _graph(acct: str) -> dict:
    g = _read(f"account_{acct}_graph.json")
    if acct != PAY:
        return g
    sg = SecurityGraph.from_dict(g)                     # the one stated overlay
    sg.add_node(TASK, "ECSFargateTask", cluster="prod", family="payments-api",
                launch_type="FARGATE")
    sg.add_node(IMAGE, "ECRImage", repository="payments-api", digest=D_RUNNING)
    sg.add_edge(TASK, IMAGE, "RUNS_IMAGE", container="api", scan_source="ecs-fargate")
    sg.add_edge(ALB, TASK, "TARGETS", port=443)
    sg.add_edge(TASK, ROLE, "HAS_ROLE", role_type="task")
    return sg.to_dict()


def _sarif(tool: str, results, *, repo=None, commit=None, branch="main", complete=True):
    rules = {}
    out = []
    for rid, sev, cwe, path, line, msg in results:
        rules[rid] = {"id": rid, "name": msg, "properties": {
            "tags": [f"external/cwe/cwe-{cwe}"] if cwe else [], "security-severity": sev}}
        out.append({"ruleId": rid, "level": "error", "message": {"text": msg},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": path},
                                                        "region": {"startLine": line}}}]})
    run = {"tool": {"driver": {"name": tool, "rules": list(rules.values())}}, "results": out}
    if repo:
        run["versionControlProvenance"] = [{"repositoryUri": repo, "revisionId": commit,
                                            "branch": branch}]
    if not complete:
        run["invocations"] = [{"executionSuccessful": False}]
    return {"version": "2.1.0", "runs": [run]}


def _statement(repo_uri: str, commit: str, digest: str, name: str) -> dict:
    return {"_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": name, "digest": {"sha256": digest.split(":", 1)[1]}}],
            "predicate": {"buildDefinition": {
                "buildType": "https://github.com/slsa-framework/slsa-github-generator/container@v1",
                "externalParameters": {"workflow": {"repository": repo_uri.replace("git+", "").split("@")[0],
                                                    "ref": "refs/heads/main",
                                                    "path": ".github/workflows/release.yml"}},
                "resolvedDependencies": [{"uri": repo_uri, "digest": {"gitCommit": commit}}]},
                "runDetails": {"builder": {"id": BUILDER}}}}


def _signed(statement: dict) -> dict:
    payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    sig = SAMPLE_KEY.sign(cnapp_attest.pae(cnapp_attest.PAYLOAD_TYPE, payload))
    return {"payloadType": cnapp_attest.PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": "acme-ci", "sig": base64.b64encode(sig).decode()}]}


SQLI = ("payments.sqli", "9.8", "089", "src/payments/ledger.py", 88,
        "SQL query built from request parameters")
XSS = ("payments.xss", "7.5", "079", "src/payments/templates/receipt.py", 31,
       "Untrusted input rendered without escaping")
WEAK = ("payments.weak-hash", "5.0", "328", "src/payments/tokens.py", 12,
        "MD5 used to derive a token")
SECRET = ("generic-api-key", "8.5", "798", "deploy/values.yaml", 7,
          "Hard-coded API key in deployment values")
IAC = [("CKV_AWS_20", "7.0", "", "s3.tf", 4, "S3 bucket allows public read"),
       ("CKV_AWS_24", "8.0", "", "sg.tf", 11, "Security group open to 0.0.0.0/0 on 22")]
CODEQL = ("py/path-injection", "7.5", "022", "tools/export.py", 40,
          "Path built from user input")


def build() -> Dict[str, object]:
    clock = [NOW - 40 * DAY]
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    trust = cnapp_attest.TrustRoot.from_config({"keys": [{
        "name": "acme-ci (sample key)", "keyid": "acme-ci", "public_key_pem": _pem(),
        "repos": ["github.com/acme/*"], "builders": ["https://github.com/slsa-framework/*"]}]})
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        vuln_bundle={"records": [], "epss": {}, "kev": set(), "exploits": set()},
        attestation_trust=trust, clock=lambda: clock[0])
    for acct in (PAY, WEB, IDLE):
        p = {"account": acct, "results": [], "finding_catalog": [],
             "graph_full": _graph(acct)}
        try:
            p["attack_paths"] = _read(f"account_{acct}_paths.json")
        except FileNotFoundError:
            p["attack_paths"] = []
        results.put(acct, p)
        reg.upsert_account(acct, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
        reg.set_onboarding_status(acct, "active", 1000)
        reg.record_scan_job(acct, f"job-{acct}", "done", now_epoch=NOW - DAY,
                            finished_at=NOW - DAY)

    pay = "https://github.com/acme/payments-api"
    pay_git = "git+https://github.com/acme/payments-api@refs/heads/main"
    # 45 days ago: the infra repository, never scanned again
    clock[0] = NOW - 45 * DAY
    svc.ingest_document(PAY, doc=_sarif("Checkov", IAC, repo="https://github.com/acme/infra",
                                        commit=C_INFRA))
    # 20 days ago: payments-api at the older commit, built and attested (verified)
    clock[0] = NOW - 20 * DAY
    svc.ingest_document(PAY, doc=_sarif("Opengrep", [SQLI, XSS, WEAK], repo=pay,
                                        commit=C_OLD))
    svc.ingest_attestation(PAY, doc=_signed(_statement(pay_git, C_OLD, D_RUNNING,
                                                       "payments-api")))
    # 12 days ago: a CodeQL upload that names no repository
    clock[0] = NOW - 12 * DAY
    svc.ingest_document(PAY, doc=_sarif("CodeQL", [CODEQL]))
    # 5 days ago: checkout-web, with an UNSIGNED provenance statement
    clock[0] = NOW - 5 * DAY
    svc.ingest_document(WEB, doc=_sarif("gitleaks", [SECRET],
                                        repo="https://github.com/acme/checkout-web",
                                        commit=C_WEB))
    svc.ingest_attestation(WEB, doc=_statement(
        "git+https://github.com/acme/checkout-web@refs/heads/main", C_WEB, D_WEB,
        "checkout-web"))
    # 2 days ago: payments-api at the newer commit; the weak hash is gone, the build is
    # attested, and nothing runs it yet
    clock[0] = NOW - 2 * DAY
    svc.ingest_document(PAY, doc=_sarif("Opengrep", [SQLI, XSS], repo=pay, commit=C_NEW))
    svc.ingest_attestation(PAY, doc=_signed(_statement(pay_git, C_NEW, D_NEW,
                                                       "payments-api")))
    clock[0] = NOW
    out: Dict[str, object] = {}
    for acct in (PAY, WEB, IDLE):
        out[f"aspm_{acct}.json"] = svc.aspm(acct)
    out["aspm_org.json"] = svc.org_aspm()
    return out


def _dump(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def check(fixtures: Dict[str, object]) -> list:
    stale = []
    for name, obj in fixtures.items():
        path = os.path.join(SAMPLE_DIR, name)
        try:
            with open(path, encoding="utf-8") as f:
                if json.load(f) != json.loads(_dump(obj)):
                    stale.append(name)
        except (FileNotFoundError, ValueError):
            stale.append(name)
    return stale


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    fixtures = build()
    if "--check" in argv:
        stale = check(fixtures)
        if stale:
            print("stale ASPM sample fixtures (run python scripts/gen_aspm_samples.py):")
            for n in stale:
                print("  " + n)
            return 1
        print(f"{len(fixtures)} ASPM fixtures are current")
        return 0
    for name, obj in fixtures.items():
        with open(os.path.join(SAMPLE_DIR, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(_dump(obj))
        print(f"wrote {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
