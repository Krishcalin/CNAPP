"""aws_sbom_coverage — the estate-wide "SBOM detection" rollup.

PURE module (no I/O, no network). It answers one question for the Supply Chain screen's
Detected/Estate tab: across every AWS resource MonitorCloud sees in an account (or the org),
which ones has it built a software bill of materials for, and which ones CANNOT have one?

The honest-coverage boundary is the whole point. MonitorCloud can detect a real SBOM only where
it can read the software: EC2/EBS instances, Lambda artifacts, and container images (ECR /
in-cluster) via its agentless side-scan. A fully-managed service — S3, RDS, DynamoDB, KMS —
runs no inventoryable software, so it is reported as an explicit GAP ("no SBOM — fully
managed"), never given a fabricated one. This mirrors the Windows CWPP rule that a host which
cannot be read is UNDETERMINED, not phantom-clean.

Inputs are things the hub already has: the stored scan graph's ``node_kinds`` (kind -> count)
and the persisted SBOM snapshot rows (each carrying ``source_tool`` + ``component_count`` +
``node_id`` + ``subject_key``). No new scan, no new query shape.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional

# ── node-kind taxonomy (real kinds from the graph; see test_console_node_parity) ──
# A WORKLOAD kind can carry an inspectable SBOM; its graph node maps to a service lane.
WORKLOAD_SERVICE: Dict[str, str] = {
    "EC2Instance": "EC2",
    "LambdaFunction": "Lambda",
    "ECRImage": "Containers",
    "ECRRepository": "Containers",
    "ECSTaskDefinition": "Containers",
    "ECSFargateTask": "Containers",
    "KubePod": "Containers",
}

# A MANAGED kind runs no inventoryable software — it is a coverage GAP by nature, grouped by
# the AWS service it belongs to so the screen reads "RDS: 4 resources, no SBOM (managed)".
MANAGED_SERVICE: Dict[str, str] = {
    "S3Bucket": "S3",
    "RDSInstance": "RDS", "RDSCluster": "RDS",
    "DynamoDBTable": "DynamoDB",
    "RedshiftCluster": "Redshift",
    "OpenSearchDomain": "OpenSearch",
    "MemoryDBCluster": "MemoryDB",
    "TimestreamTable": "Timestream",
    "KinesisStream": "Kinesis",
    "EFSFileSystem": "EFS", "FSxFileSystem": "FSx",
    "SageMakerDomain": "SageMaker", "SageMakerNotebook": "SageMaker",
    "KMSKey": "KMS",
    "SecretsManagerSecret": "Secrets Manager", "Secret": "Secrets Manager",
    "ApiGateway": "API Gateway",
    "CloudFrontDistribution": "CloudFront",
    "LoadBalancer": "Elastic Load Balancing",
}

# source_tool on a persisted snapshot -> the service lane that produced it.
_SOURCE_SERVICE: Dict[str, str] = {
    "ebs-sidescan": "EC2",
    "lambda-sidescan": "Lambda",
    "ecr-sidescan": "Containers",
}

# Order workload services render in (stable, most-common first).
_WORKLOAD_ORDER = ["EC2", "Lambda", "Containers"]


def source_service(source_tool: Optional[str]) -> str:
    """The service lane a snapshot belongs to. A detected side-scan tool maps to its
    workload service; anything else (an uploaded CycloneDX/SPDX) is 'Ingested'."""
    return _SOURCE_SERVICE.get((source_tool or "").strip(), "Ingested")


def _latest_per_subject(snapshots: Iterable[dict]) -> List[dict]:
    """Reduce raw snapshot rows to the LATEST per subject_key (max ingested_epoch, tie-break
    on snapshot_id) — one SBOM per workload, matching how the components view resolves."""
    best: Dict[str, dict] = {}
    for s in snapshots or []:
        key = s.get("subject_key") or s.get("node_id") or s.get("snapshot_id") or ""
        cur = best.get(key)
        if cur is None:
            best[key] = s
            continue
        se, ce = s.get("ingested_epoch") or 0, cur.get("ingested_epoch") or 0
        if (se, str(s.get("snapshot_id") or "")) > (ce, str(cur.get("snapshot_id") or "")):
            best[key] = s
    return list(best.values())


def build_estate(node_kinds: Optional[Dict[str, int]],
                 snapshots: Optional[Iterable[dict]]) -> dict:
    """Join the resource inventory (node_kinds) with the detected SBOMs (snapshots) into a
    per-service coverage rollup + honest managed-service gaps + totals.

    Each service row: ``category`` ('workload'|'managed'|'ingested'), ``resources`` (how many
    such resources exist, from node_kinds — '' for ingested), ``with_sbom`` (subjects that have
    a detected SBOM), ``components`` (deduped component total), and a ``status``:
      covered  — every inspectable resource of this service has an SBOM
      partial  — some do (e.g. side-scan covered a subset, or is not enabled for all)
      none     — inspectable resources exist but no SBOM yet (side-scan not run/enabled)
      managed  — fully-managed service, no SBOM possible (an honest gap)
      ingested — uploaded SBOMs not tied to a scanned workload kind
    """
    kinds = {k: int(v or 0) for k, v in (node_kinds or {}).items()}
    latest = _latest_per_subject(snapshots)

    # detected SBOMs grouped by workload service lane
    det: Dict[str, dict] = {}
    ingested = {"subjects": 0, "components": 0}
    for s in latest:
        svc = source_service(s.get("source_tool") or s.get("source"))
        comps = int(s.get("component_count") or 0)
        if svc == "Ingested":
            ingested["subjects"] += 1
            ingested["components"] += comps
            continue
        d = det.setdefault(svc, {"subjects": 0, "components": 0})
        d["subjects"] += 1
        d["components"] += comps

    # resource counts per workload service (from node_kinds)
    workload_resources: Dict[str, int] = {}
    for kind, svc in WORKLOAD_SERVICE.items():
        if kinds.get(kind):
            workload_resources[svc] = workload_resources.get(svc, 0) + kinds[kind]

    services: List[dict] = []
    seen_workload = set()
    for svc in _WORKLOAD_ORDER + sorted(set(det) - set(_WORKLOAD_ORDER)):
        if svc in seen_workload:
            continue
        seen_workload.add(svc)
        res = workload_resources.get(svc, 0)
        with_sbom = det.get(svc, {}).get("subjects", 0)
        comps = det.get(svc, {}).get("components", 0)
        if res == 0 and with_sbom == 0:
            continue                                  # service absent from this estate
        if with_sbom == 0:
            status = "none"
        elif res and with_sbom >= res:
            status = "covered"
        else:
            status = "partial"                        # includes res==0 but SBOMs exist (subset)
        services.append({"service": svc, "category": "workload",
                         "resources": res, "with_sbom": with_sbom,
                         "components": comps, "status": status})

    # managed-service gaps (resources exist, no SBOM possible)
    managed: Dict[str, int] = {}
    for kind, svc in MANAGED_SERVICE.items():
        if kinds.get(kind):
            managed[svc] = managed.get(svc, 0) + kinds[kind]
    managed_gaps: List[dict] = []
    for svc in sorted(managed):
        row = {"service": svc, "category": "managed", "resources": managed[svc],
               "with_sbom": 0, "components": 0, "status": "managed"}
        services.append(row)
        managed_gaps.append({"service": svc, "resources": managed[svc]})

    if ingested["subjects"]:
        services.append({"service": "Ingested (uploaded)", "category": "ingested",
                         "resources": "", "with_sbom": ingested["subjects"],
                         "components": ingested["components"], "status": "ingested"})

    workloads_total = sum(workload_resources.values())
    workloads_with_sbom = sum(d["subjects"] for d in det.values())
    totals = {
        "sbom_subjects": len(latest),
        "components": sum(int(s.get("component_count") or 0) for s in latest),
        "workloads_total": workloads_total,
        "workloads_with_sbom": workloads_with_sbom,
        "managed_resources": sum(managed.values()),
        "coverage_pct": (round(100.0 * workloads_with_sbom / workloads_total)
                         if workloads_total else None),
    }
    return {"services": services, "managed_gaps": managed_gaps, "totals": totals}


def merge_node_kinds(dicts: Iterable[Optional[Dict[str, int]]]) -> Dict[str, int]:
    """Sum several accounts' node_kinds into one org-wide map (for the org estate view)."""
    out: Dict[str, int] = {}
    for d in dicts:
        for k, v in (d or {}).items():
            out[k] = out.get(k, 0) + int(v or 0)
    return out
