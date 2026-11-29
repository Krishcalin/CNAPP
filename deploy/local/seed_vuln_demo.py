#!/usr/bin/env python3
"""Seed the LOCAL stack with vulnerable workloads whose CVEs come from the signature
database, not from this file.

    docker compose -f deploy/local/docker-compose.yml run --rm seed-vulns

WHAT IS SYNTHETIC AND WHAT IS NOT
---------------------------------
Synthetic: one AWS account (888888888888) holding EC2 instances, Lambda functions and an
EKS cluster's pods, images and worker node, and the software each one runs: a package
inventory (name and version) per workload, written below.

Not synthetic: every vulnerability. This file names no CVE, no severity, no EPSS score
and no KEV flag. Each inventory is uploaded to the running hub as a CycloneDX SBOM with
no `vulnerabilities` array, and the hub matches its packages against the signature
database it holds (OSV records, FIRST EPSS, CISA KEV: Vulnerabilities > Signatures). So
what the screens show is whatever that database says about these versions today, and it
changes when the signatures are updated and this is run again.

If the hub holds no signatures the seeder stops and says so. It never writes a
vulnerability of its own to stand in for a match that did not happen.

HOW
---
1. In this process: register the account and store a scan payload for it (the graph of
   the workloads, the paths over it, and two findings the graph itself shows).
2. Through the app's API, as the bootstrap administrator: one inventory per workload,
   each aimed at the resource that runs it. The API is used rather than this process
   because the running app is the one that holds the signature database.
3. In this process again: the matched vulnerabilities that are known-exploited or
   CRITICAL/HIGH are written into the stored graph as HAS_VULN edges and the attack
   paths are worked out again, so Attack Paths and the Graph Explorer agree with the
   Vulnerabilities screen.

DEV ONLY. Idempotent: a re-run upserts the same account, documents and rows. Remove it
by offboarding the account, or by recreating the overwatch-pgdata volume.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, "/app")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from engine import aws_correlate, aws_deepplane, aws_finding_detail, aws_ingest  # noqa: E402
from engine.aws_graph import SecurityGraph  # noqa: E402

ACCT = "888888888888"
ALIAS = "workloads (synthetic vulnerable EC2, Lambda, EKS)"
WORKSPACE = "ws-default"
REGION = "us-east-1"
#: The producer recorded on every row this seeds (`ingest:<TOOL>`), so a seeded row is
#: never mistaken for a scanner's.
TOOL = "overwatch-demo-inventory"

# ── the estate ───────────────────────────────────────────────────────────────
INTERNET = "internet"
CROWN = "arn:aws:s3:::orders-archive-demo"
CLUSTER = f"arn:aws:eks:{REGION}:{ACCT}:cluster/demo-eks"

EC2_WEB = f"arn:aws:ec2:{REGION}:{ACCT}:instance/i-0web01demo"
EC2_BATCH = f"arn:aws:ec2:{REGION}:{ACCT}:instance/i-0batch01demo"
EC2_EKS_NODE = f"arn:aws:ec2:{REGION}:{ACCT}:instance/i-0eksnode01demo"
FN_PUBLIC = f"arn:aws:lambda:{REGION}:{ACCT}:function:checkout-webhook"
FN_INTERNAL = f"arn:aws:lambda:{REGION}:{ACCT}:function:report-builder"
POD_PAYMENTS = f"k8s:pod:{CLUSTER}:payments:payments-api-7d9f6c5b8-x2k4q"
POD_INGRESS = f"k8s:pod:{CLUSTER}:platform:edge-proxy-5c8d7f9b6-m7n2p"


def _image(repo: str) -> Tuple[str, str]:
    """An image reference by digest. The digest is a hash of the repository name: stable
    across runs, and plainly not the digest of any real image."""
    digest = "sha256:" + hashlib.sha256(f"overwatch-demo:{repo}".encode()).hexdigest()
    return f"{ACCT}.dkr.ecr.{REGION}.amazonaws.com/{repo}@{digest}", digest


IMG_PAYMENTS, DIG_PAYMENTS = _image("payments-api")
IMG_INGRESS, DIG_INGRESS = _image("edge-proxy")


def build_graph() -> SecurityGraph:
    g = SecurityGraph()
    g.add_node(INTERNET, "InternetSource")
    g.add_node(CROWN, "S3Bucket", crown_jewel=True, name="orders-archive-demo")

    def role(name: str, reads_crown: bool) -> str:
        arn = f"arn:aws:iam::{ACCT}:role/{name}"
        g.add_node(arn, "IAMRole", name=name)
        if reads_crown:
            g.add_edge(arn, CROWN, "CAN_READ_DATA", conditioned=False)
        return arn

    def instance(arn: str, name: str, role_name: str, reads_crown: bool, *, exposed: Optional[str]) -> None:
        iid = arn.rsplit("/", 1)[-1]
        g.add_node(arn, "EC2Instance", instance_id=iid, name=name)
        prof = f"arn:aws:iam::{ACCT}:instance-profile/{role_name}"
        g.add_node(prof, "InstanceProfile")
        g.add_edge(arn, prof, "HAS_INSTANCE_PROFILE")
        g.add_edge(prof, role(role_name, reads_crown), "HAS_ROLE")
        if exposed:
            eni = f"arn:aws:ec2:{REGION}:{ACCT}:network-interface/eni-{iid[2:]}"
            g.add_node(eni, "NetworkInterface")
            g.add_edge(INTERNET, eni, "EXPOSED_TO", ports=exposed)
            g.add_edge(eni, arn, "ATTACHED_TO")

    # EC2: an internet-facing web host that can read the crown bucket, an internal batch
    # host, and the EKS worker node (internal).
    instance(EC2_WEB, "web-frontend", "web-app", True, exposed="tcp/443")
    instance(EC2_BATCH, "batch-worker", "batch-jobs", False, exposed=None)
    instance(EC2_EKS_NODE, "eks-node-1", "eks-node", False, exposed=None)

    # Lambda: one behind a public function URL with no auth, one invoked only internally.
    g.add_node(FN_PUBLIC, "LambdaFunction", function_arn=FN_PUBLIC, name="checkout-webhook",
               runtime="nodejs18.x")
    g.add_edge(INTERNET, FN_PUBLIC, "EXPOSED_TO", basis="l7-lambda-url", conditioned=False)
    g.add_edge(FN_PUBLIC, role("checkout-webhook-exec", True), "HAS_ROLE",
               basis="lambda-execution-role")
    g.add_node(FN_INTERNAL, "LambdaFunction", function_arn=FN_INTERNAL, name="report-builder",
               runtime="python3.9")
    g.add_edge(FN_INTERNAL, role("report-builder-exec", False), "HAS_ROLE",
               basis="lambda-execution-role")

    # EKS: a pod behind an internet-facing load balancer whose service account assumes a
    # role that reads the crown bucket, and an internal pod. Each runs one image; the
    # image owns its vulnerabilities and the pod inherits them (RUNS_IMAGE).
    lb = (f"lb/arn:aws:elasticloadbalancing:{REGION}:{ACCT}:loadbalancer/app/"
          "payments-alb/50dc6c495c0c9188")
    g.add_node(lb, "LoadBalancer", name="payments-alb", scheme="internet-facing")
    g.add_edge(INTERNET, lb, "EXPOSED_TO", basis="l7-elbv2", conditioned=False)

    def pod(node: str, image: str, digest: str, repo: str, irsa: Optional[str]) -> None:
        _, _, rest = node.partition(f"{CLUSTER}:")
        ns, pname = rest.split(":", 1)
        g.add_node(node, "KubePod", cluster_arn=CLUSTER, namespace=ns, name=pname)
        sa = f"k8s:sa:{CLUSTER}:{ns}:{repo}"
        g.add_node(sa, "KubeServiceAccount", cluster_arn=CLUSTER, namespace=ns, name=repo)
        g.add_edge(node, sa, "HAS_ROLE", role_type="k8s-sa")
        if irsa:
            g.add_edge(sa, role(irsa, True), "CAN_ASSUME", basis="irsa", conditioned=False)
        g.add_node(image, "ECRImage", repository=repo, image_uri=image, digest=digest)
        g.add_edge(node, image, "RUNS_IMAGE", container=repo, scan_source="eks-pod")

    pod(POD_PAYMENTS, IMG_PAYMENTS, DIG_PAYMENTS, "payments-api", "payments-api-irsa")
    g.add_edge(lb, POD_PAYMENTS, "TARGETS", basis="l7-elbv2-ip-kube", target_type="ip")
    pod(POD_INGRESS, IMG_INGRESS, DIG_INGRESS, "edge-proxy", None)
    return g


# ── what each workload runs ──────────────────────────────────────────────────
# Package URLs only: a name and a version. Whether a version is vulnerable is the
# signature database's answer, not this file's.
_DEB11 = "?distro=debian-11"
_RHEL7 = "?distro=rhel-7"
_ALPINE = "?distro=alpine-3.14"

#: (label, the resource the inventory is aimed at, the subject's name, its packages)
WORKLOADS: List[Tuple[str, str, str, List[str]]] = [
    ("EC2 web-frontend (Debian 11, a Java service)", EC2_WEB, "web-frontend", [
        f"pkg:deb/debian/openssl@1.1.1k-1{_DEB11}",
        f"pkg:deb/debian/sudo@1.9.5p2-3{_DEB11}",
        f"pkg:deb/debian/glibc@2.31-13{_DEB11}",
        f"pkg:deb/debian/curl@7.74.0-1.3{_DEB11}",
        f"pkg:deb/debian/openssh@8.4p1-5{_DEB11}",
        f"pkg:deb/debian/policykit-1@0.105-31{_DEB11}",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "pkg:maven/org.apache.struts/struts2-core@2.5.16",
    ]),
    ("EC2 batch-worker (RHEL 7, Python jobs)", EC2_BATCH, "batch-worker", [
        f"pkg:rpm/redhat/sudo@1.8.23-10.el7{_RHEL7}",
        "pkg:pypi/pyyaml@5.3",
        "pkg:pypi/urllib3@1.26.4",
        "pkg:pypi/cryptography@3.2",
    ]),
    ("EKS worker node eks-node-1 (kubelet and container runtime)", EC2_EKS_NODE, "eks-node-1", [
        "pkg:golang/k8s.io/kubernetes@1.20.0",
        "pkg:golang/github.com/containerd/containerd@1.4.3",
        "pkg:golang/github.com/opencontainers/runc@1.0.0-rc92",
    ]),
    ("Lambda checkout-webhook (Node.js)", FN_PUBLIC, "checkout-webhook", [
        "pkg:npm/lodash@4.17.15",
        "pkg:npm/axios@0.21.0",
        "pkg:npm/jsonwebtoken@8.5.1",
        "pkg:npm/minimist@1.2.0",
        "pkg:npm/express@4.16.0",
    ]),
    ("Lambda report-builder (Python)", FN_INTERNAL, "report-builder", [
        "pkg:pypi/requests@2.25.0",
        "pkg:pypi/jinja2@2.11.2",
        "pkg:pypi/pyyaml@5.3",
    ]),
    ("EKS image payments-api (Alpine 3.14, a Spring service)", IMG_PAYMENTS, "payments-api", [
        f"pkg:apk/alpine/openssl@1.1.1k-r0{_ALPINE}",
        f"pkg:apk/alpine/busybox@1.33.1-r3{_ALPINE}",
        f"pkg:apk/alpine/zlib@1.2.11-r3{_ALPINE}",
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "pkg:maven/org.springframework/spring-webmvc@5.3.17",
        "pkg:maven/org.apache.commons/commons-text@1.9",
    ]),
    ("EKS image edge-proxy (Alpine 3.14, a Go proxy)", IMG_INGRESS, "edge-proxy", [
        f"pkg:apk/alpine/apk-tools@2.12.5-r0{_ALPINE}",
        "pkg:golang/golang.org/x/net@0.0.0-20210226172049-e18ecbb05110",
        "pkg:golang/golang.org/x/crypto@0.0.0-20200622213623-75b288015ac9",
        "pkg:golang/github.com/gin-gonic/gin@1.6.3",
    ]),
]


def inventory(subject: str, purls: List[str]) -> dict:
    """A CycloneDX SBOM with components and NO `vulnerabilities` array: an inventory, which
    the hub matches itself. (With the array it would be a scanner's findings, and the hub
    would take the scanner's word for them.)"""
    serial = hashlib.sha256(f"overwatch-demo-inventory:{subject}".encode()).hexdigest()
    comps = []
    for purl in purls:
        coord = purl.split("?", 1)[0]
        name, _, version = coord.rpartition("@")
        comps.append({"type": "library", "name": name.rsplit("/", 1)[-1], "version": version,
                      "purl": purl, "bom-ref": purl})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{serial[:8]}-{serial[8:12]}-4{serial[13:16]}-8{serial[17:20]}-{serial[20:32]}",
        "metadata": {"component": {"type": "application", "name": subject, "version": "demo"},
                     "tools": [{"vendor": "MonitorCloud demo seeder", "name": TOOL, "version": "1"}]},
        "components": comps,
    }


# ── the scan payload ─────────────────────────────────────────────────────────
def _paths(g: SecurityGraph) -> list:
    admin = next((n["id"] for n in g.nodes("AdminCapability")), None)
    crown = aws_correlate.crown_nodes(g)
    threatened = {e["dst"] for e in g.edges("THREAT_ON")}
    return aws_correlate.enumerate_paths(
        g, {INTERNET}, admin, crown,
        lambda e: not e["props"].get("conditioned") and not e["props"].get("has_condition"),
        aws_deepplane.is_exploitable, lambda nid: nid in threatened)


def _catalog() -> list:
    """Two findings the graph above shows, written from the product's own maps (the same
    ones the scanner's catalog is built from), so the text is the product's and not a
    paraphrase of it."""
    from engine.aws_live_scanner import CHECK_SEVERITY, COMPLIANCE_MAP, REMEDIATION_MAP
    out = []
    for cid, section, resource in (("EXPOSURE-01", "EXPOSURE", EC2_WEB.rsplit("/", 1)[-1]),
                                   ("EKS-01", "EKS", "demo-eks")):
        d = aws_finding_detail.get_detail(cid) or {}
        out.append({
            "check_id": cid, "section": section, "severity": CHECK_SEVERITY[cid], "status": "FAIL",
            "compliance": COMPLIANCE_MAP.get(cid, {}), "remediation_cmd": REMEDIATION_MAP.get(cid, ""),
            "risk": d.get("risk", ""), "impact": d.get("impact", ""), "steps": list(d.get("steps", [])),
            "affected": [resource], "affected_total": 1, "affected_truncated": False,
            "count": 1, "distinct": 1, "account": ACCT,
        })
    return out


def payload(g: SecurityGraph) -> dict:
    cat = _catalog()
    return {
        "account": ACCT, "scan_id": f"demo-{ACCT}",
        "graph_full": g.to_dict(),
        "attack_paths": [p.to_dict() for p in _paths(g)],
        "choke_points": [],
        "finding_catalog": cat,
        "results": [{"check_id": e["check_id"], "severity": e["severity"], "status": "FAIL"} for e in cat],
    }


# ── the app's API ────────────────────────────────────────────────────────────
class Api:
    def __init__(self, base: str):
        self.base = base.rstrip("/") + "/api"
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method: str, path: str, body: Optional[dict] = None):
        req = urllib.request.Request(
            self.base + path, method=method,
            data=None if body is None else json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Workspace-Id": WORKSPACE})
        try:
            with self.opener.open(req, timeout=300) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path} -> {e.code} {e.read().decode('utf-8', 'replace')[:400]}") from None
        return json.loads(raw) if raw else None


def _exploitable_or_severe(row: dict) -> bool:
    """The rows written into the stored graph: known-exploited, or CRITICAL/HIGH. The
    Vulnerabilities screen lists every match; the graph holds the ones that can drive a
    path or are worth a node, as the scanner's own image checks do."""
    return bool(row.get("kev")) or str(row.get("severity") or "").upper() in ("CRITICAL", "HIGH")


def main() -> int:
    os.environ.setdefault("CNAPP_DB_URL",
                          "postgresql://overwatch:overwatch-local-only@127.0.0.1:5432/overwatch")
    base = (os.environ.get("MONITORCLOUD_URL") or os.environ.get("OVERWATCH_URL") or "http://127.0.0.1:8080")
    api = Api(base)
    api.call("POST", "/auth/login", {
        "username": (os.environ.get("MONITORCLOUD_SEED_USER") or os.environ.get("OVERWATCH_SEED_USER") or "admin"),
        "password": (os.environ.get("MONITORCLOUD_SEED_PASSWORD") or os.environ.get("OVERWATCH_SEED_PASSWORD") or "overwatch-local-admin")})

    # No signatures, no seed: a match that did not happen is not replaced by a made-up one.
    status = api.call("GET", "/org/vulndb/status") or {}
    if not status.get("has_signatures") or not status.get("record_count"):
        print("The hub holds no vulnerability signatures, so nothing here would match.\n"
              "Update them first (Vulnerabilities > Signatures > Update, or\n"
              "POST /api/org/vulndb/refresh as a platform administrator), then run this again.")
        return 1
    print(f"signature database: {status.get('record_count')} OSV records, "
          f"{status.get('epss_count')} EPSS scores, {status.get('kev_count')} KEV entries")

    from hub.cnapp_server import build_service
    svc = build_service()
    now = int(time.time())
    reg = svc.registry
    reg.upsert_account(ACCT, now_epoch=now, alias=ALIAS,
                       role_arn=f"arn:aws:iam::{ACCT}:role/CnappScannerRole",
                       external_id_ref="demo", enabled_regions=[REGION])
    reg.set_onboarding_status(ACCT, "active", now)
    reg.set_health(ACCT, "healthy", "synthetic estate (seed_vuln_demo)", now)
    reg.bind_account(ACCT, WORKSPACE, now)
    svc.results.put(ACCT, payload(build_graph()))
    print(f"account {ACCT}: {len(WORKLOADS)} workloads stored")

    failed = 0
    for label, target, subject, purls in WORKLOADS:
        try:
            out = api.call("POST", f"/accounts/{ACCT}/ingest", {
                "doc": inventory(subject, purls), "source_tool": TOOL, "target_resource": target}) or {}
            print(f"  {label}: {len(purls)} packages -> {out.get('finding_count')} matched "
                  f"({out.get('mapping_status')} to {out.get('node_kind')})")
        except RuntimeError as e:
            failed += 1
            print(f"  {label}: NOT INGESTED: {e}")

    # Fold the matched, exploitable-or-severe rows into the stored graph and work the
    # attack paths out again, so the graph screens agree with the Vulnerabilities screen.
    rows = [r for r in svc.state.account_ingested_rows(ACCT) if not r.get("suppressed")]
    g = build_graph()
    in_graph = 0
    for r in rows:
        if not _exploitable_or_severe(r):
            continue
        o = svc._row_to_owned(r)
        in_graph += aws_ingest.emit_ingested_edges(
            g, o["node_id"], o["node_kind"], [o["match"]], o["doc_id"], TOOL)
    p = payload(g)
    svc.results.put(ACCT, p)
    svc._recompute_account_verdicts(ACCT, p["graph_full"])

    rows = svc.state.account_ingested_rows(ACCT)
    by_kind: Dict[str, int] = {}
    for r in rows:
        by_kind[r.get("node_kind") or "Unknown"] = by_kind.get(r.get("node_kind") or "Unknown", 0) + 1
    print(f"vulnerabilities owned: {len(rows)} "
          f"({', '.join(f'{k} {n}' for k, n in sorted(by_kind.items()))}); "
          f"{sum(1 for r in rows if r.get('kev'))} known-exploited; "
          f"{in_graph} written into the graph; {len(p['attack_paths'])} attack path(s)")
    if not rows:
        print("Nothing matched. The signature database may not cover these ecosystems; "
              "see the per-workload lines above.")
        return 1
    print(f"open the console at /vulnerabilities?scope={ACCT}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
