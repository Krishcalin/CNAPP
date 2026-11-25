"""GCP checks: OS vulnerabilities on Compute Engine instances (GCP-VULN-01..04).

Project checks over three families joined per instance (``engine/gcp_osvuln``): the
instances, VM Manager's OS inventory for each, and VM Manager's vulnerability report for
each. The verdicts are three-state like every GCP check: an instance that reports neither
inventory nor report is WARN on the vulnerability checks and FAIL on the coverage check,
never PASS, because an uninventoried host is indistinguishable from a clean one.

The known-exploited verdict (GCP-VULN-01) needs the hub's vulnerability bundle (CISA KEV);
without one it is WARN "not established" on any instance that carries a CVE at all.

This module also builds the scan's graph: a ``GceInstance`` node per assessed instance
and a ``HAS_VULN`` edge per CVE, shaped as the AWS side-scan's, so the shared path engine
scores them unchanged when the GCP access graph joins them (a later slice).
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from engine import aws_graph
from engine import gcp_common as G
from engine import gcp_osvuln as V
from engine.gcp_inventory import AssetRecord, Snapshot

SECTION = "GCP-VULN"
FAMILIES_READ = ("instances", "instance_os_inventory", "vulnerability_reports")

_FEED: Dict[str, Optional[V.VulnFeed]] = {"value": None}
#: project number -> its instances' assessments, filled once per evaluate (bind clears it).
_ASSESSED: Dict[str, List[V.InstanceVulns]] = {}

_PATCH = ("gcloud compute os-config patch-jobs execute "
          "--instance-filter-names=zones/<ZONE>/instances/<VM> --reboot-config=default")
_ENABLE = ("gcloud compute project-info add-metadata --metadata=enable-osconfig=TRUE "
           "--project=<PROJECT>")

_D = [
    G.define("GCP-VULN-01", SECTION, "CRITICAL", G.PATCHING, _PATCH,
             "A package installed on the instance has a CVE that CISA lists as exploited "
             "in real attacks (the Known Exploited Vulnerabilities catalogue). This is not a "
             "theoretical weakness. An exploit exists, it is in use, and the instance runs the "
             "affected version now. Where the instance also reaches the internet or holds a "
             "privileged service account, the CVE is the first step of a path to the project. "
             "The attack-path engine scores it as that once the GCP access "
             "graph joins this node.",
             "Compromise of the instance by an exploit that is already in use.",
             ("Patch the affected package to the fixed version named by VM Manager (or the "
              "distribution's advisory): gcloud compute os-config patch-jobs execute "
              "--instance-filter-names=zones/<ZONE>/instances/<VM>.",
              "Where no fix exists yet, isolate the instance: remove its external IP and "
              "narrow the firewall rules that reach it until the vendor releases one.",
              "Schedule recurring patch deployments so the exposure ends without a person: "
              "gcloud compute os-config patch-deployments create <NAME> --file=<SCHEDULE>."),
             "vulnerability_reports", "list VM Manager vulnerability reports"),
    G.define("GCP-VULN-02", SECTION, "HIGH", G.PATCHING, _PATCH,
             "A package installed on the instance has a CRITICAL or HIGH CVE for which a "
             "fixed version is already available, from VM Manager's own report or from the "
             "distribution's advisory matched against the installed inventory. The exposure "
             "remains only because nobody has acted: the fix exists and the instance does not "
             "have it. Unpatched known vulnerabilities on reachable hosts are still the most "
             "common first access in Google's and Mandiant's incident data.",
             "Exploitation of a weakness the vendor has already fixed.",
             ("Apply the available update: gcloud compute os-config patch-jobs execute "
              "--instance-filter-names=zones/<ZONE>/instances/<VM>.",
              "Put the instance under a patch deployment so the next fix is installed on schedule: "
              "gcloud compute os-config patch-deployments create <NAME> --file=<SCHEDULE>."),
             "vulnerability_reports", "list VM Manager vulnerability reports"),
    G.define("GCP-VULN-03", SECTION, "MEDIUM", G.PATCHING, _PATCH,
             "VM Manager's OS inventory lists packages with an update available that is not "
             "installed. The instance is behind its distribution. CIS Google Cloud Platform "
             "Foundation Benchmark 4.12 asks that the latest operating system updates be "
             "installed on Compute Engine instances. The inventory does not separate "
             "security updates from the rest, so every pending package is counted. An "
             "instance that is up to date shows none.",
             "Known weaknesses stay open for as long as the update is not installed.",
             ("Install the pending updates: gcloud compute os-config patch-jobs execute "
              "--instance-filter-names=zones/<ZONE>/instances/<VM>.",
              "Automate it: gcloud compute os-config patch-deployments create <NAME> "
              "--file=<SCHEDULE>, with a maintenance window the workload tolerates."),
             "instance_os_inventory", "list VM Manager OS inventories"),
    G.define("GCP-VULN-04", SECTION, "LOW", G.INVENTORY, _ENABLE,
             "The instance reports neither an OS inventory nor a vulnerability report to VM "
             "Manager, so no agentless source can say which packages it runs or which CVEs "
             "it has. Every OS-vulnerability check on it is NOT EVALUATED. A host that "
             "nobody can inventory looks the same as a clean one in any report that "
             "does not say so. VM Manager needs the OS Config agent on the VM and the "
             "enable-osconfig metadata on the project or instance.",
             "No visibility: vulnerabilities on this instance are unknown, not absent.",
             ("Enable VM Manager for the project: gcloud compute project-info add-metadata "
              "--metadata=enable-osconfig=TRUE,enable-guest-attributes=TRUE.",
              "Install or update the OS Config agent on the instance (it is included in Google-provided "
              "images; on custom images follow the VM Manager agent install guide).",
              "Confirm the instance appears: gcloud compute os-config inventories describe <VM> "
              "--zone=<ZONE>."),
             "instance_os_inventory", "list VM Manager OS inventories"),
]
DEFS = {d.id: d for d in _D}


def configure(feed: Optional[V.VulnFeed]) -> None:
    """Called by ``gcp_checks.evaluate`` with the hub's bundle (or None) before any check."""
    _FEED["value"] = feed


def bind(snap: Snapshot) -> None:
    """Called by ``gcp_checks.evaluate`` before any check runs."""
    _ASSESSED.clear()


def _assessments(project: str, inv) -> List[V.InstanceVulns]:
    if project in _ASSESSED:
        return _ASSESSED[project]
    instances: List[AssetRecord] = inv.get("instances", [])
    joined = V.join(instances, inv.get("instance_os_inventory", []),
                    inv.get("vulnerability_reports", []))
    by_id = {r.id: r for r in instances}
    out = [V.assess(by_id[iid], inven, rep, _FEED["value"])
           for iid, (inven, rep) in joined.items()]
    _ASSESSED[project] = out
    return out


def _cves(ms, limit: int = 5) -> str:
    names = [m.cve for m in ms]
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


_NOT_COVERED = ("OS vulnerabilities NOT evaluated: no VM Manager OS inventory and no "
                "vulnerability report (OS Config agent absent or VM Manager off)")
_NO_CVE_SOURCE = ("installed-package CVEs not established: VM Manager reports an OS inventory "
                  "but no vulnerability report, and the own OSV match did not run (no OSV "
                  "records in the hub's vulnerability bundle, or an OS it cannot match)")


def _kev(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    out = []
    for a in _assessments(project, inv):
        if not a.covered:
            out.append(("WARN", a.instance_id, _NOT_COVERED))
            continue
        if not a.cves_established:
            out.append(("WARN", a.instance_id, _NO_CVE_SOURCE))
            continue
        kev = a.kev()
        if kev:
            out.append(("FAIL", a.instance_id,
                        f"{len(kev)} known-exploited CVE(s) installed: {_cves(kev)} "
                        f"[{'; '.join(sorted({s for m in kev for s in a.sources.get(m.cve, ())}))}]"))
        elif a.matches and (_FEED["value"] is None or not _FEED["value"].kev):
            why = ("no vulnerability bundle configured on the hub" if _FEED["value"] is None
                   else "the hub's vulnerability bundle carries no KEV catalogue")
            out.append(("WARN", a.instance_id,
                        f"{len(a.matches)} CVE(s) installed; exploited-in-the-wild status not "
                        f"established ({why})"))
        else:
            out.append(("PASS", a.instance_id,
                        f"no known-exploited CVE among {len(a.matches)} installed-package CVE(s)"))
    return out


def _fixable(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    out = []
    for a in _assessments(project, inv):
        if not a.covered:
            out.append(("WARN", a.instance_id, _NOT_COVERED))
            continue
        if not a.cves_established:
            out.append(("WARN", a.instance_id, _NO_CVE_SOURCE))
            continue
        fix = a.fixable_high()
        if fix:
            out.append(("FAIL", a.instance_id,
                        f"{len(fix)} CRITICAL/HIGH CVE(s) with a fix available: {_cves(fix)}"))
        else:
            out.append(("PASS", a.instance_id,
                        f"no CRITICAL/HIGH CVE with a fix available ({len(a.matches)} CVE(s) known)"))
    return out


def _updates(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    out = []
    for a in _assessments(project, inv):
        if not a.has_inventory:
            out.append(("WARN", a.instance_id,
                        "OS inventory not reported by VM Manager; pending updates not established"))
        elif a.available_updates:
            out.append(("FAIL", a.instance_id,
                        f"{a.available_updates} package update(s) available and not installed"))
        else:
            out.append(("PASS", a.instance_id, "no package update pending"))
    return out


def _coverage(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    out = []
    for a in _assessments(project, inv):
        if not a.covered:
            out.append(("FAIL", a.instance_id, _NOT_COVERED))
        else:
            out.append(("PASS", a.instance_id,
                        f"VM Manager reports: OS inventory {'yes' if a.has_inventory else 'no'}, "
                        f"vulnerability report {'yes' if a.has_report else 'no'}"))
    return out


CHECKS: Dict[str, tuple] = {}
PROJECT_CHECKS = {
    "GCP-VULN-01": (FAMILIES_READ, _kev),
    "GCP-VULN-02": (FAMILIES_READ, _fixable),
    "GCP-VULN-03": (FAMILIES_READ, _updates),
    "GCP-VULN-04": (FAMILIES_READ, _coverage),
}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS


def build_graph(snap: Snapshot) -> Optional[aws_graph.SecurityGraph]:
    """The instances assessed in this evaluate, with their CVEs, as a graph. None when no
    instance was assessed (no project, or the instance family NOT EVALUATED)."""
    assessments = [a for rows in _ASSESSED.values() for a in rows]
    if not assessments:
        return None
    graph = aws_graph.SecurityGraph()
    V.project(graph, assessments)
    return graph


def notes(snap: Snapshot) -> List[str]:
    """What the assessment could not do, deduplicated, for the scan's caveats."""
    seen: List[str] = []
    for rows in _ASSESSED.values():
        for a in rows:
            for n in a.notes:
                if n not in seen:
                    seen.append(n)
    return seen
