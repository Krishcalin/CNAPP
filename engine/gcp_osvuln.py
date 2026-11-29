"""OS vulnerabilities on Compute Engine instances, agentless, from two Cloud Asset Inventory
sources (docs/MULTICLOUD_ROADMAP.md §6.2, the OS Config "bought signal" and the own match).

1. **VM Manager vulnerability reports** (``osconfig.googleapis.com/VulnerabilityReport``,
   RESOURCE content): Google's own CVE verdict per instance, with the installed item and
   the fix state. The analogue of Amazon Inspector on AWS: exact, and nothing for
   MonitorCloud to compute.
2. **VM Manager OS inventory** (the ``OS_INVENTORY`` content type on
   ``compute.googleapis.com/Instance``): the installed packages, matched by MonitorCloud's own
   OSV pipeline (``aws_sidescan``: ecosystem-correct dpkg/rpm comparators, EPSS, KEV,
   exploit sets) so a CVE lights up even where the report lags or VM Manager's
   vulnerability scanning is off.

   **Known limitation, stated on every result:** VM Manager reports BINARY package names
   and OSV keys Debian, Ubuntu and Red Hat advisories by SOURCE package. A CVE on a binary
   whose source has another name (``libssl3`` from ``openssl``, ``libc6`` from ``glibc``)
   is not matched by the own pipeline; the report side has no such gap. The two sources
   are merged per instance and a CVE carries every source that found it.

Both need the OS Config agent on the VM and VM Manager enabled on the project. An
instance with neither inventory nor report is reported as NOT covered, never as clean.

Pure: no SDK, no I/O. The checks (``engine/gcp_checks_vuln``) and the plugin call it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import AbstractSet, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from engine import aws_sidescan as S
from engine.gcp_inventory import AssetRecord

#: The node kind a Compute Engine instance takes on the graph (engine/cnapp_kinds).
INSTANCE_KIND = "GceInstance"
#: Edge provenance, queryable on HAS_VULN.scan_source.
SOURCE_REPORT = "vm-manager"
SOURCE_OSV = "os-inventory-osv"

_SEVERITY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW",
             "MINIMAL": "LOW"}
#: VM Manager's shortName -> the /etc/os-release ID aws_sidescan's ecosystem table knows.
_SHORT_NAMES = {"sles-sap": "sles", "redhat": "rhel", "rocky": "rocky", "almalinux": "almalinux"}
_UNMATCHED = {"cosPackage": "Container-Optimized OS packages (no OSV ecosystem)",
              "googetPackage": "GooGet packages (Windows; no OSV ecosystem)",
              "wuaPackage": "Windows updates (patch state, not CVE-mapped here)",
              "qfePackage": "Windows hotfixes (patch state, not CVE-mapped here)",
              "windowsApplication": "Windows applications (no OSV ecosystem)"}
_LIMITATION = ("own OSV match is by binary package name; OSV keys Linux advisories by source "
               "package, so a CVE on a binary named differently from its source is not matched "
               "here (the VM Manager report has no such gap)")


# ── the feed ─────────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class VulnFeed:
    """The hub's vulnerability bundle, indexed. ``osv`` is None when the bundle carries no
    OSV records (enrichment only: KEV, EPSS and exploit sets still apply to the report)."""
    osv: Optional[S.OSVFeed]
    epss: Mapping[str, float]
    kev: AbstractSet[str]
    exploits: AbstractSet[str]
    nvd: Mapping[str, dict] = field(default_factory=dict)


def feed_from_bundle(bundle) -> Optional[VulnFeed]:
    """``cnapp_service._vuln_bundle()``'s dict (or the raw signed bundle) -> a feed; None
    for no bundle at all. A hub with no bundle configured answers an all-empty dict, which
    is no bundle too: read as one, it would let an empty KEV set claim "no known-exploited
    CVE" for every CVE a report names."""
    if not bundle:
        return None
    if callable(bundle):
        bundle = bundle()
    if not bundle or not any(bundle.get(k) for k in ("records", "osv", "kev", "epss", "exploits", "nvd")):
        return None
    records = bundle.get("records") or bundle.get("osv") or []
    # Records and an NVD map read from the hub's on-disk index (engine/cnapp_vulnstore) are
    # read-only views. They are used as they are: copying one reads all of it into memory.
    nvd = bundle.get("nvd") or {}
    if not getattr(records, "stored", False):
        records = list(records)
    return VulnFeed(osv=S.OSVFeed.from_records(records) if records else None,
                    epss=dict(bundle.get("epss") or {}),
                    kev=frozenset(bundle.get("kev") or ()),
                    exploits=frozenset(bundle.get("exploits") or ()),
                    nvd=nvd if getattr(nvd, "stored", False) else dict(nvd))


# ── the OS inventory ─────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class ParsedInventory:
    os: Optional[S.OSRelease]
    short_name: str
    version: str
    packages: Tuple[S.Package, ...]
    available_updates: int
    notes: Tuple[str, ...]

    @property
    def matchable(self) -> bool:
        return bool(self.os and self.os.ecosystem and self.packages)


def _os_release(info: Mapping) -> Tuple[Optional[S.OSRelease], str, str]:
    short = str(info.get("shortName") or "").lower()
    version = str(info.get("version") or "")
    if not short:
        return None, "", version
    osid = _SHORT_NAMES.get(short, short)
    # SLES reports "15-SP5": the major is what the OSV ecosystem names.
    vid = version.split("-")[0] if osid == "sles" else version
    text = f"ID={osid}\nVERSION_ID={vid}\n".encode()
    return S.parse_os_release(text), short, version


def _items(inv: Mapping) -> Iterable[Mapping]:
    items = inv.get("items")
    if isinstance(items, Mapping):
        return [v for v in items.values() if isinstance(v, Mapping)]
    if isinstance(items, (list, tuple)):
        return [v for v in items if isinstance(v, Mapping)]
    return []


def parse_os_inventory(inv: Mapping) -> ParsedInventory:
    """CAI's ``osInventory`` (google.cloud.osconfig.v1.Inventory) -> the packages the OSV
    pipeline can match, the count of updates not yet installed, and what was left out."""
    osr, short, version = _os_release(inv.get("osInfo") or {})
    pkgmgr = osr.pkgmgr if osr else ""
    distro = osr.id if osr else short
    eco = osr.ecosystem if osr else ""
    packages: List[S.Package] = []
    available = 0
    skipped: Dict[str, int] = {}
    for item in _items(inv):
        kind = str(item.get("type") or "")
        if kind == "AVAILABLE_PACKAGE":
            available += 1
            continue
        if kind != "INSTALLED_PACKAGE":
            continue
        sw = item.get("installedPackage") or {}
        pkg: Optional[Mapping] = None
        origin = ""
        if "aptPackage" in sw:
            pkg, origin = sw.get("aptPackage"), "dpkg"
        elif "yumPackage" in sw:
            pkg, origin = sw.get("yumPackage"), "rpm"
        elif "zypperPackage" in sw:
            pkg, origin = sw.get("zypperPackage"), "rpm"
        else:
            for key in _UNMATCHED:
                if key in sw:
                    skipped[key] = skipped.get(key, 0) + 1
            continue
        if not isinstance(pkg, Mapping):
            continue
        name = str(pkg.get("packageName") or "")
        ver = str(pkg.get("version") or "")
        arch = str(pkg.get("architecture") or "")
        if not name or not ver:
            continue
        if pkgmgr and origin != pkgmgr:
            # the OS says dpkg and the item is an rpm (or the reverse): keep the item's
            # own comparator, which is what decides a version range correctly
            pass
        packages.append(S.Package(
            name=name, version=ver, arch=arch, source="", source_version="",
            ecosystem=eco, purl=S.to_purl(origin, distro or origin, name, ver, arch),
            origin=origin))
    notes: List[str] = []
    if not short:
        notes.append("OS inventory names no operating system")
    elif not eco and packages:
        notes.append(f"{short} {version} has no OSV ecosystem mapping; its packages are not matched")
    for key, n in sorted(skipped.items()):
        notes.append(f"{n} {_UNMATCHED[key]} not matched")
    if packages and eco:
        notes.append(_LIMITATION)
    return ParsedInventory(os=osr, short_name=short, version=version, packages=tuple(packages),
                           available_updates=available, notes=tuple(notes))


def match_inventory(parsed: ParsedInventory, feed: Optional[VulnFeed]) -> List[S.EnrichedMatch]:
    """MonitorCloud's own OSV match over the inventory. Nothing without a feed with records."""
    if feed is None or feed.osv is None or not parsed.matchable:
        return []
    return S.match_vulns(list(parsed.packages), feed.osv, feed.epss, feed.kev, feed.exploits,
                         nvd=feed.nvd)


# ── the vulnerability report ─────────────────────────────────────────────────────────
def _band(cvss: Optional[float]) -> str:
    if cvss is None:
        return ""
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def _package_label(item_id: str) -> str:
    """An inventory item id (``installedPackage:openssl``) -> the package it names."""
    s = str(item_id or "")
    for prefix in ("installedPackage:", "availablePackage:"):
        if s.startswith(prefix):
            return s[len(prefix):]
    return s


def parse_vulnerability_report(data: Mapping, feed: Optional[VulnFeed]) -> Tuple[List[S.EnrichedMatch], List[str]]:
    """A ``VulnerabilityReport`` resource -> Google's CVEs on the instance, enriched with
    the bundle's KEV / EPSS / exploit sets where a feed is given. Returns (matches, notes):
    an entry with no CVE id is counted in the notes, never invented."""
    out: List[S.EnrichedMatch] = []
    notes: List[str] = []
    unidentified = 0
    seen = set()
    for v in data.get("vulnerabilities") or []:
        if not isinstance(v, Mapping):
            continue
        d = v.get("details") or {}
        cve = str(d.get("cve") or "").strip()
        if not cve:
            unidentified += 1
            continue
        cvss = (d.get("cvssV3") or {}).get("baseScore")
        cvss_f = float(cvss) if isinstance(cvss, (int, float)) else None
        severity = _SEVERITY.get(str(d.get("severity") or "").upper()) or _band(cvss_f) or "MEDIUM"
        items = [i for i in (v.get("items") or []) if isinstance(i, Mapping)]
        installed = [i.get("installedInventoryItemId") for i in items if i.get("installedInventoryItemId")]
        if not installed:
            installed = list(v.get("installedInventoryItemIds") or [])
        fix = None
        for i in items:
            if i.get("upstreamFix"):
                fix = str(i["upstreamFix"])
                break
        if fix is None and (any(i.get("availableInventoryItemId") or i.get("fixedCpeUri") for i in items)
                            or v.get("availableInventoryItemIds")):
            fix = "available"
        package = _package_label(installed[0]) if installed else ""
        key = (cve, package)
        if key in seen:
            continue
        seen.add(key)
        out.append(S.EnrichedMatch(
            cve=cve, osv_id="", package=package, installed_version="", fixed_version=fix,
            severity=severity, cvss_base=cvss_f,
            epss=(float(feed.epss[cve]) if feed and isinstance(feed.epss.get(cve), (int, float)) else None),
            kev=bool(feed and cve in feed.kev),
            exploit_available="YES" if feed and cve in feed.exploits else None,
            ecosystem=SOURCE_REPORT))
    if unidentified:
        notes.append(f"{unidentified} report entries carry no CVE id and are not counted")
    return out, notes


# ── the join and the merge ───────────────────────────────────────────────────────────
def instance_key_of_report(report_id: str) -> str:
    """The instance a report names: the ``instances/<X>`` segment of
    ``//osconfig.googleapis.com/projects/P/locations/Z/instances/X/vulnerabilityReport``
    (X is the numeric instance id, or a name)."""
    parts = str(report_id or "").split("/")
    for i, p in enumerate(parts[:-1]):
        if p == "instances":
            return parts[i + 1]
    return ""


def join(instances: Sequence[AssetRecord], inventories: Sequence[AssetRecord],
         reports: Sequence[AssetRecord]) -> Dict[str, Tuple[Optional[AssetRecord], Optional[AssetRecord]]]:
    """instance CAI id -> (its OS inventory record, its vulnerability report record). An
    inventory shares the instance's CAI name; a report names the instance by numeric id
    or name, in the same project."""
    inv_by_id = {r.id: r for r in inventories if r.os_inventory}
    rep_by_key: Dict[Tuple[str, str], AssetRecord] = {}
    for r in reports:
        rep_by_key[(r.project, instance_key_of_report(r.id))] = r
    out: Dict[str, Tuple[Optional[AssetRecord], Optional[AssetRecord]]] = {}
    for inst in instances:
        num = str(inst.data.get("id") or "")
        rep = rep_by_key.get((inst.project, num)) if num else None
        if rep is None:
            rep = rep_by_key.get((inst.project, inst.name))
        out[inst.id] = (inv_by_id.get(inst.id), rep)
    return out


@dataclass
class InstanceVulns:
    """One instance's OS-vulnerability state, from whichever sources it has."""
    instance_id: str
    name: str
    project: str
    has_inventory: bool
    has_report: bool
    available_updates: int
    matches: List[S.EnrichedMatch]
    sources: Dict[str, Tuple[str, ...]]      # cve -> the sources that found it
    notes: List[str]
    own_matched: bool = False                # the own OSV match over the inventory RAN

    @property
    def covered(self) -> bool:
        return self.has_inventory or self.has_report

    @property
    def cves_established(self) -> bool:
        """Whether any source that can STATE a CVE ran: Google's vulnerability report, or
        the own OSV match (an inventory alone, with no bundle, names packages, not CVEs).
        Without one, "0 CVEs" means nothing looked, never that none are installed."""
        return self.has_report or self.own_matched

    def by_cve(self) -> Dict[str, S.EnrichedMatch]:
        return {m.cve: m for m in self.matches}

    def kev(self) -> List[S.EnrichedMatch]:
        return [m for m in self.matches if m.kev]

    def fixable_high(self) -> List[S.EnrichedMatch]:
        return [m for m in self.matches
                if m.severity in ("CRITICAL", "HIGH") and m.fixed_version]


def _merge(report: Sequence[S.EnrichedMatch], own: Sequence[S.EnrichedMatch]
           ) -> Tuple[List[S.EnrichedMatch], Dict[str, Tuple[str, ...]]]:
    """One row per CVE. Google's report wins the row (exact package and fix state); a CVE
    the own match also found carries both sources; KEV / exploit flags are OR-ed so an
    enrichment either side has is kept."""
    rows: Dict[str, S.EnrichedMatch] = {}
    sources: Dict[str, List[str]] = {}
    for m in report:
        if m.cve not in rows:
            rows[m.cve] = m
            sources[m.cve] = [SOURCE_REPORT]
    for m in own:
        if m.cve in rows:
            r = rows[m.cve]
            rows[m.cve] = S.EnrichedMatch(
                cve=r.cve, osv_id=r.osv_id or m.osv_id, package=r.package or m.package,
                installed_version=r.installed_version or m.installed_version,
                fixed_version=r.fixed_version or m.fixed_version, severity=r.severity,
                cvss_base=r.cvss_base if r.cvss_base is not None else m.cvss_base,
                epss=r.epss if r.epss is not None else m.epss, kev=r.kev or m.kev,
                exploit_available=r.exploit_available or m.exploit_available,
                ecosystem=r.ecosystem)
            if SOURCE_OSV not in sources[m.cve]:
                sources[m.cve].append(SOURCE_OSV)
        else:
            rows[m.cve] = m
            sources[m.cve] = [SOURCE_OSV]
    order = sorted(rows, key=lambda c: (_rank(rows[c]), c))
    return [rows[c] for c in order], {c: tuple(sources[c]) for c in order}


_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _rank(m: S.EnrichedMatch) -> Tuple[int, int, float]:
    return (0 if m.kev else 1, _SEV_RANK.get(m.severity, 4), -(m.epss or 0.0))


def assess(instance: AssetRecord, inventory: Optional[AssetRecord],
           report: Optional[AssetRecord], feed: Optional[VulnFeed]) -> InstanceVulns:
    """Everything the checks and the graph need for one instance."""
    notes: List[str] = []
    own: List[S.EnrichedMatch] = []
    available = 0
    own_matched = False
    has_inventory = bool(inventory and inventory.os_inventory)
    if has_inventory:
        parsed = parse_os_inventory(inventory.os_inventory)
        available = parsed.available_updates
        notes.extend(parsed.notes)
        if feed is None or feed.osv is None:
            if parsed.matchable:
                notes.append("no vulnerability bundle: own OSV match not run")
        else:
            own = match_inventory(parsed, feed)
            eco = parsed.os.ecosystem if parsed.os else ""
            has_eco = getattr(feed.osv, "has_ecosystem", None)
            if parsed.matchable and callable(has_eco) and not has_eco(eco):
                # A bundle with no advisory for this OS matches nothing, and that is not
                # "0 CVEs": the checks passed instances the bundle could not judge
                # (quality review 2026-11-20, #79).
                notes.append(f"installed-package CVEs not established: the vulnerability "
                             f"bundle carries no advisories for {eco}")
            else:
                own_matched = parsed.matchable
    rep: List[S.EnrichedMatch] = []
    has_report = report is not None and isinstance(report.data, Mapping) and bool(report.data)
    if has_report:
        rep, rnotes = parse_vulnerability_report(report.data, feed)
        notes.extend(rnotes)
    if not has_inventory and not has_report:
        notes.append("no VM Manager OS inventory and no vulnerability report: OS vulnerabilities "
                     "NOT evaluated (install the OS Config agent and enable VM Manager)")
    matches, sources = _merge(rep, own)
    return InstanceVulns(instance_id=instance.id, name=instance.name, project=instance.project,
                         has_inventory=has_inventory, has_report=has_report,
                         available_updates=available, matches=matches, sources=sources,
                         notes=notes, own_matched=own_matched)


# ── the graph ────────────────────────────────────────────────────────────────────────
def project(graph, assessments: Iterable[InstanceVulns], snapshot_id: str = "") -> int:
    """Every assessed instance as a GceInstance node, every CVE as a Vulnerability node
    and a HAS_VULN edge shaped exactly as the AWS side-scan's (aws_sidescan.to_has_vuln_edges),
    so the shared path engine scores it unchanged. Returns the edges added."""
    n = 0
    for a in assessments:
        graph.add_node(a.instance_id, "GceInstance", name=a.name, project=a.project,
                       os_inventory=a.has_inventory, vulnerability_report=a.has_report,
                       available_updates=a.available_updates)
        for m in a.matches:
            source = "+".join(a.sources.get(m.cve, (SOURCE_REPORT,)))
            for e in S.to_has_vuln_edges(a.instance_id, [m], snapshot_id, scan_source=source):
                graph.add_node(e.cve, "Vulnerability", severity=e.props["severity"],
                               epss=e.props["epss"], kev=e.props["kev"],
                               exploit_available=e.props["exploit_available"],
                               fix_available=e.props["fix_available"])
                graph.add_edge(a.instance_id, e.cve, "HAS_VULN", **e.props)
                n += 1
    return n
