"""The Google Cloud checks: what the GCP provider reports, and the shape the hub reads.

The families (``engine/gcp_checks_*.py``) each declare their checks and the functions that
judge them. This module joins them into one registry, runs them over a snapshot and produces
a ``GcpScan`` shaped like the Azure one, so ``hub/cnapp_service.serialize_scanner`` and the
v1 row project it unchanged.

Two kinds of check:

* a **record check** judges one asset: ``CHECKS[cid] = (family, fn)``, ``fn(record) ->
  (status, message)``;
* a **project check** judges a project as a whole from several families (a log metric AND
  the alert on it, an audit configuration, a contact of a category): ``PROJECT_CHECKS[cid]
  = (families, fn)``, ``fn(project, inv, snap) -> [(status, resource, message)]``, where
  ``inv`` holds the records of exactly the declared families in that project.

A check whose family has a gap is NOT EVALUATED, and the coverage ledger names the refused
permission where there is one. A family that is empty is INFO, never PASS.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Tuple

from engine import aws_checkdef as D
from engine import aws_perm_ledger, cnapp_finding, gcp_apis, gcp_dns
from engine import (gcp_checks_ai, gcp_checks_compute, gcp_checks_data, gcp_checks_gke,
                    gcp_checks_governance, gcp_checks_iam, gcp_checks_logging, gcp_checks_network,
                    gcp_checks_org, gcp_checks_serverless, gcp_checks_storage, gcp_checks_vuln,
                    gcp_graph)
from engine.gcp_inventory import FAMILIES, AssetRecord, Snapshot, by_project, normalize

RecordCheck = Callable[[AssetRecord], Tuple[str, str]]
ProjectCheck = Callable[[str, Dict[str, List[AssetRecord]], Snapshot],
                        List[Tuple[str, str, str]]]

DEFS: Dict[str, D.CheckDef] = {}
CHECKS: Dict[str, Tuple[str, RecordCheck]] = {}
PROJECT_CHECKS: Dict[str, Tuple[Tuple[str, ...], ProjectCheck]] = {}

_MODULES = (gcp_checks_iam, gcp_checks_storage, gcp_checks_compute, gcp_checks_network,
            gcp_checks_data, gcp_checks_gke, gcp_checks_logging, gcp_checks_serverless,
            gcp_checks_org, gcp_checks_ai, gcp_checks_vuln, gcp_checks_governance)
for _mod in _MODULES:
    _defs, _checks, _project = _mod.register()
    for _cid in _defs:
        if _cid in DEFS:
            raise ValueError(f"{_cid} is declared by two GCP families")
    DEFS.update(_defs)
    CHECKS.update(_checks)
    PROJECT_CHECKS.update(_project)

for _cid, (_fam, _fn) in CHECKS.items():
    if _fam not in FAMILIES:
        raise ValueError(f"{_cid} reads an unknown family {_fam!r}")
    if _cid not in DEFS:
        raise ValueError(f"{_cid} has a check function and no declaration")
for _cid, (_fams, _fn) in PROJECT_CHECKS.items():
    for _fam in _fams:
        if _fam not in FAMILIES:
            raise ValueError(f"{_cid} reads an unknown family {_fam!r}")
    if _cid not in DEFS:
        raise ValueError(f"{_cid} has a project check and no declaration")
for _cid in DEFS:
    if _cid not in CHECKS and _cid not in PROJECT_CHECKS:
        raise ValueError(f"{_cid} is declared and never evaluated")
# The path checks are evaluated by the access graph (gcp_graph.analyze), not per record.
for _cid in gcp_graph.DEFS:
    if _cid in DEFS:
        raise ValueError(f"{_cid} is declared by a family and by the access graph")
DEFS.update(gcp_graph.DEFS)
# Into the shared registry, so for_provider("gcp"), the generated maps and the evidence
# pack see them. Once, here, because the family modules are joined only by this module.
D.register(*DEFS.values())


@dataclass
class GcpResult:
    """Shaped like the AWS scanner's ``Result``."""
    status: str
    check_id: str
    section: str
    resource: str
    message: str
    severity: str = ""
    compliance: Mapping = field(default_factory=dict)
    remediation_cmd: str = ""


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class GcpScan:
    """A run GCP scan, in the shape ``hub/cnapp_service.serialize_scanner`` reads.
    ``account`` is the scope uid. ``graph`` carries the Compute Engine instances with their
    VM Manager CVEs (``engine/gcp_osvuln``); the access graph and the attack paths join it
    in a later slice."""
    account: str
    region: str
    results: List[GcpResult]
    _coverage: aws_perm_ledger.CoverageManifest
    snapshot: Snapshot
    graph: object = None
    attack_paths: Tuple = ()
    choke_points: Tuple = ()
    #: The API inventory (engine/gcp_apis, parity plan P6.1).
    api_inventory: object = None

    @property
    def caveats(self) -> List[str]:
        return list(self.snapshot.caveats) if self.snapshot is not None else []

    @property
    def net_index(self) -> Optional[Dict[str, List[List[str]]]]:
        """Address -> workload nodes, for firewall and proxy log ingest (P7.4,
        engine/cnapp_netlog). The hub stores it beside the scan, never in a report."""
        if self.snapshot is None:
            return None
        return gcp_graph.address_index(normalize(self.snapshot))

    @property
    def net_index_gaps(self) -> List[str]:
        """The families the index is built from that could not be read."""
        if self.snapshot is None:
            return []
        return [f for f in ("instances",) if f in self.snapshot.gaps]

    @property
    def dns_inventory(self) -> Optional[dict]:
        """The public Cloud DNS records the scan read (engine/gcp_dns, attack surface
        feature 6), in the shape of an AWS scan's Route 53 inventory."""
        if self.snapshot is None:
            return None
        return gcp_dns.inventory(self.snapshot)

    @property
    def held_public(self) -> Optional[dict]:
        """The public addresses and host names the scan holds, and whether the address
        list was read whole (engine/gcp_dns)."""
        if self.snapshot is None:
            return None
        return gcp_dns.held_public(self.snapshot)

    def _build_finding_catalog(self) -> List[dict]:
        seen: Dict[str, dict] = {}
        for r in self.results:
            if r.status not in ("FAIL", "WARN"):
                continue
            e = seen.get(r.check_id)
            if e is None:
                d = DEFS[r.check_id]
                e = seen[r.check_id] = {
                    "check_id": r.check_id, "section": r.section, "severity": r.severity,
                    "status": r.status, "compliance": dict(d.compliance),
                    "remediation_cmd": d.remediation, **d.as_detail(),
                    "affected": [], "count": 0, "distinct": 0}
            e["count"] += 1
            # A FAIL outranks a WARN, and the entry carries the check's WORST row. Taking
            # the first row's listed a CRITICAL failure as a LOW warning whenever a WARN
            # row came first (quality review 2026-11-20).
            if (r.status == "FAIL" and e["status"] != "FAIL") or (
                    r.status == e["status"]
                    and _SEV_ORDER.get(r.severity, 4) < _SEV_ORDER.get(e["severity"], 4)):
                e["status"], e["severity"] = r.status, r.severity
            if r.resource not in e["affected"]:
                e["distinct"] += 1
                if len(e["affected"]) < 25:
                    e["affected"].append(r.resource)
        evidence = cnapp_finding.evidence_by_check(self.results)
        for cid, e in seen.items():
            e["evidence"] = evidence.get(cid, [])
        return sorted(seen.values(),
                      key=lambda x: (_SEV_ORDER.get(x["severity"], 4), x["check_id"]))


def _result(status: str, cid: str, resource: str, message: str) -> GcpResult:
    d = DEFS[cid]
    if status == "FAIL":
        return GcpResult(status, cid, d.section, resource, message, d.severity,
                         dict(d.compliance), d.remediation)
    if status == "WARN":
        return GcpResult(status, cid, d.section, resource,
                         cnapp_finding.not_established(message), "LOW", dict(d.compliance))
    # A PASS row carries the check's controls too: a control is counted as passed
    # only from a row that names it, so without them no control of this provider
    # could ever pass (quality review 2026-11-20).
    return GcpResult(status, cid, d.section, resource, message, "",
                     dict(d.compliance) if status == "PASS" else {})


def _under(rec: AssetRecord, chain) -> bool:
    """Is a hierarchy record set ON one of these ancestors (``organizations/N``,
    ``folders/N``)? The node a record is set on is the first of its own CAI ancestors
    (its immediate container), or the node its name ends with. A sibling folder under
    the same organization shares an ancestor with the project and still does not cover
    it, which is why only the record's OWN node is compared."""
    nodes = set(chain)
    if rec.ancestors:
        return rec.ancestors[0] in nodes
    return any(rec.id.endswith("/" + a) for a in nodes)


def _not_evaluated(cov, snap: Snapshot, cid: str, families: Tuple[str, ...]) -> str:
    """The reason a check cannot run, recorded on the ledger; '' when it can."""
    for fam in families:
        if fam in snap.gaps:
            action = snap.denied.get(fam)
            if action:
                cov.note_denied(cid, action)
            else:
                cov.not_evaluated[cid] = snap.gaps[fam]
            return snap.gaps[fam]
    return ""


def evaluate(snap: Snapshot, *, environment: str = "public", vuln_feed=None) -> GcpScan:
    """Every record check over its family and every project check over each visible
    project. A check whose family has a gap is NOT EVALUATED. ``vuln_feed`` is the hub's
    vulnerability bundle as ``gcp_osvuln.feed_from_bundle`` indexes it (None: no own OSV
    match, and the known-exploited verdict is "not established")."""
    inv = normalize(snap)
    gcp_checks_vuln.configure(vuln_feed)
    for mod in _MODULES:
        if hasattr(mod, "bind"):
            mod.bind(snap)
    cov = aws_perm_ledger.CoverageManifest(
        enumerated=sorted(f for f in snap.rows if f not in snap.gaps),
        not_enumerable={f: snap.denied.get(f, why) for f, why in sorted(snap.gaps.items())})
    results: List[GcpResult] = []
    for cid, (family, check) in CHECKS.items():
        why = _not_evaluated(cov, snap, cid, (family,))
        if why:
            results.append(_result("INFO", cid, snap.scope_uid, f"NOT EVALUATED — {why}"))
            continue
        records = inv.get(family, [])
        if not records:
            results.append(_result("INFO", cid, snap.scope_uid,
                                   f"No {FAMILIES[family].noun} in scope"))
            continue
        for rec in records:
            status, message = check(rec)
            results.append(_result(status, cid, rec.id, f"{message} | {rec.name}"))
    grouped = {fam: by_project(inv.get(fam, [])) for fam in FAMILIES}
    for cid, (families, check) in PROJECT_CHECKS.items():
        why = _not_evaluated(cov, snap, cid, families)
        if why:
            results.append(_result("INFO", cid, snap.scope_uid, f"NOT EVALUATED — {why}"))
            continue
        if not snap.projects:
            results.append(_result("INFO", cid, snap.scope_uid, "No projects in scope"))
            continue
        for project in snap.projects:
            per = {fam: grouped[fam].get(project, []) for fam in families}
            # Hierarchy records (an organization's or folder's policy, sink or contact)
            # carry no project; a project check sees the ones on ITS OWN ancestor chain
            # as the inherited layer, never a sibling folder's.
            chain = snap.ancestors.get(project, [])
            per["_hierarchy"] = [r for fam in families for r in inv.get(fam, [])
                                 if not r.project and _under(r, chain)]
            for status, resource, message in check(project, per, snap):
                results.append(_result(status, cid, resource, message))
    # The instances and their CVEs (gcp_checks_vuln), extended into the access graph with
    # the exposure, identity and data edges and the path checks (gcp_graph). What the
    # assessment could not do travels as a caveat.
    graph = gcp_checks_vuln.build_graph(snap)
    for note in gcp_checks_vuln.notes(snap):
        if note not in snap.caveats:
            snap.caveats.append(note)
    analysis = gcp_graph.analyze(snap, inv, graph)
    for note in analysis.caveats:
        if note not in snap.caveats:
            snap.caveats.append(note)
    for cid, why in analysis.not_evaluated.items():
        if cid in analysis.denied:
            cov.note_denied(cid, analysis.denied[cid])
        else:
            cov.not_evaluated[cid] = why
    results += [_result(status, cid, resource, message)
                for status, cid, resource, message in analysis.rows]
    return GcpScan(account=snap.scope_uid, region="global", results=results,
                   _coverage=cov, snapshot=snap, graph=analysis.graph,
                   attack_paths=tuple(analysis.paths), choke_points=tuple(analysis.chokes),
                   api_inventory=gcp_apis.inventory(snap, inv))
