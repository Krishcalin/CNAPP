"""Fixture rows for the OS-vulnerability slice (engine/gcp_osvuln, GCP-VULN-01..04):
VM Manager OS inventories (the OS_INVENTORY content type on an instance) and VM Manager
vulnerability reports, plus the instances they describe. ``HARDENED`` covers every
instance the hardened estate already has (an inventory with nothing pending and an empty
report), so no hardened instance is a blind spot; ``EXPOSED`` adds an instance with a
known-exploited CVE, pending updates and an OSV-matchable package, one with an inventory
but no vulnerability report, and one with no VM Manager data at all. Loaded by
``_fake_gcp._extensions``.

``BUNDLE`` is the vulnerability bundle the plugin harness scans with: one OSV record and
a KEV set, so the known-exploited and own-match paths are exercised offline.
"""
from __future__ import annotations

import copy
import os
import sys
from typing import Dict, List, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_netcompute as NC                                    # noqa: E402

ZONE = "us-central1-a"
LEGACY_ID = "7777777777777777777"          # the numeric id a report names an instance by
KEV_CVE = "CVE-2024-0001"                  # in BUNDLE's KEV set
OSV_CVE = "CVE-2024-0002"                  # BUNDLE's one OSV record (Debian:12 openssl)
PATCHED = "3.0.11-1~deb12u3"
VULNERABLE = "3.0.9-1"


def os_inventory(instance: str, *, short_name: str = "debian", version: str = "12",
                 installed: Sequence[Tuple[str, str, str]] = (("openssl", PATCHED, "amd64"),),
                 available: int = 0, kind: str = "aptPackage", asset_name: str = "") -> dict:
    """An OS_INVENTORY row for ``instance`` (google.cloud.osconfig.v1.Inventory). The row's
    asset name is the instance's own CAI name (``asset_name`` when the instance is not in
    this module's zone), which is what joins it to the instance."""
    items: Dict[str, dict] = {}
    for name, ver, arch in installed:
        iid = f"installedPackage:{name}"
        items[iid] = {"id": iid, "type": "INSTALLED_PACKAGE", "originType": "INVENTORY_REPORT",
                      "createTime": "2025-12-30T00:00:00Z", "updateTime": "2025-12-31T00:00:00Z",
                      "installedPackage": {kind: {"packageName": name, "version": ver,
                                                  "architecture": arch}}}
    for i in range(available):
        iid = f"availablePackage:pending-{i}"
        items[iid] = {"id": iid, "type": "AVAILABLE_PACKAGE", "originType": "INVENTORY_REPORT",
                      "availablePackage": {kind: {"packageName": f"pending-{i}", "version": "1",
                                                  "architecture": "amd64"}}}
    inv = {"name": f"projects/{F.PROJECT_ID}/locations/{ZONE}/instances/{instance}/inventory",
           "osInfo": {"shortName": short_name, "version": version, "hostname": instance,
                      "architecture": "x86_64", "longName": f"{short_name} {version}",
                      "kernelVersion": "#1 SMP", "kernelRelease": "6.1.0", "osconfigAgentVersion": "20251201"},
           "items": items, "updateTime": "2025-12-31T00:00:00Z"}
    return F.asset("compute.googleapis.com/Instance",
                   asset_name or f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/{ZONE}/instances/{instance}",
                   os_inventory=inv, location=ZONE)


def vulnerability_report(instance_key: str, cves: Sequence[Tuple[str, str, float, str, bool]] = ()) -> dict:
    """A VulnerabilityReport row naming the instance by ``instance_key`` (its numeric id or
    name). ``cves`` are (cve, severity, cvssV3 base, package, fix available)."""
    vulns = []
    for cve, sev, cvss, pkg, fixed in cves:
        item = {"installedInventoryItemId": f"installedPackage:{pkg}"}
        if fixed:
            item.update({"availableInventoryItemId": f"availablePackage:{pkg}", "upstreamFix": PATCHED})
        vulns.append({"details": {"cve": cve, "severity": sev, "cvssV3": {"baseScore": cvss},
                                  "description": f"{cve} in {pkg}",
                                  "references": [{"url": f"https://nvd.nist.gov/vuln/detail/{cve}", "source": "NVD"}]},
                      "items": [item], "installedInventoryItemIds": [item["installedInventoryItemId"]],
                      "createTime": "2025-12-30T00:00:00Z", "updateTime": "2025-12-31T00:00:00Z"})
    data = {"name": f"projects/{F.PROJECT_ID}/locations/{ZONE}/instances/{instance_key}/vulnerabilityReport",
            "vulnerabilities": vulns, "updateTime": "2025-12-31T00:00:00Z"}
    if vulns:
        data["highestUpgradableCveSeverity"] = max((v[1] for v in cves),
                                                   key=lambda s: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(s))
    return F.asset("osconfig.googleapis.com/VulnerabilityReport",
                   f"//osconfig.googleapis.com/projects/{F.PROJECT_ID}/locations/{ZONE}/instances/{instance_key}/vulnerabilityReport",
                   data, location=ZONE)


def instance_with_id(name: str, instance_id: str, **kw) -> dict:
    a = F.instance(name, **kw)
    a["resource"]["data"]["id"] = instance_id
    return a


#: The vulnerability bundle the harness scans with (the shape cnapp_service._vuln_bundle
#: returns): one Debian 12 openssl advisory fixed at PATCHED, and one CVE in CISA's KEV.
BUNDLE = {
    "records": [{
        "id": "DSA-9999-1", "aliases": [OSV_CVE], "summary": "openssl - security update",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "Debian:12", "name": "openssl",
                                  "purl": "pkg:deb/debian/openssl"},
                      "ranges": [{"type": "ECOSYSTEM",
                                  "events": [{"introduced": "0"}, {"fixed": PATCHED}]}]}],
    }],
    "epss": {KEV_CVE: 0.93, OSV_CVE: 0.12},
    "kev": {KEV_CVE},
    "exploits": {KEV_CVE},
}


def _hardened_instances() -> List[Tuple[str, str]]:
    """(CAI asset name, instance name) of every instance the hardened estate carries, from
    the core fixture and the extension that adds instances."""
    rows = list(F._hardened_core()["instances"])
    more = NC.HARDENED.get("instances") or []
    rows += list(more() if callable(more) else more)
    return [(a["name"], a["resource"]["data"]["name"]) for a in rows]


def _hardened() -> Dict[str, List[dict]]:
    pairs = _hardened_instances()
    return {
        "instance_os_inventory": [os_inventory(n, asset_name=aid) for aid, n in pairs],
        "vulnerability_reports": [vulnerability_report(n) for _aid, n in pairs],
    }


def _exposed() -> Dict[str, List[dict]]:
    return {
        "instances": [instance_with_id("legacy-1", LEGACY_ID), F.instance("ghost-1"),
                      F.instance("inv-only-1")],
        # legacy-1: Google's report names it by numeric id and carries a KEV CVE with a fix;
        # its inventory runs the OSV-affected openssl and has updates pending.
        "instance_os_inventory": [os_inventory("legacy-1", installed=(("openssl", VULNERABLE, "amd64"),
                                                                       ("curl", "7.88.1-10", "amd64")),
                                               available=3),
                                  # inv-only-1 (R-19): an inventory and NO report, the common
                                  # shape where VM Manager's vulnerability reporting is off.
                                  # Only the own OSV match can state its CVEs; with no bundle,
                                  # nothing can, and "0 CVEs" must not read as clean.
                                  os_inventory("inv-only-1", installed=(("openssl", VULNERABLE, "amd64"),))],
        "vulnerability_reports": [vulnerability_report(LEGACY_ID, [(KEV_CVE, "CRITICAL", 9.8, "openssl", True),
                                                                   ("CVE-2023-0099", "MEDIUM", 5.3, "curl", False)])],
        # ghost-1 has neither: NOT covered, never clean.
    }


def _per_family(build) -> Dict[str, object]:
    return {fam: (lambda fam=fam: copy.deepcopy(build()[fam])) for fam in build()}


HARDENED = _per_family(_hardened)
EXPOSED = _per_family(_exposed)
