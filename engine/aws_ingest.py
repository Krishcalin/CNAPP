#!/usr/bin/env python3
"""aws_ingest.py — ingest external scanner output (SARIF / CycloneDX / SPDX),
normalize onto MonitorCloud's own vulnerability model, dedup + own, and rank by
ACTUAL attack-path reachability rather than raw CVSS.

Design (grounded in the ingest-reachability spec):

  * **Two lanes, one convergence point** (``aws_sidescan.EnrichedMatch``):
      - FINDINGS lane — the doc already names CVEs (SARIF from Trivy/Grype/Snyk,
        CycloneDX with a ``vulnerabilities[]`` array). Parse → ``IngestedFinding``
        → (B3) enrich against MonitorCloud's OWN OSV/EPSS/KEV bundle.
      - INVENTORY lane — the doc carries only components/purls (SPDX 2.3, Syft,
        CycloneDX with no ``vulnerabilities[]``). Parse purls → ``Package`` →
        (B3) ``match_vulns`` — MonitorCloud's own matcher decides the CVEs.

  * **This module (B2) is PURE**: ``dict -> ParsedDoc`` (findings-or-packages +
    subject locator + producing tool). No enrichment, no graph, no I/O. Every
    parser fails soft: a malformed row becomes a ``note``, never a crash or a
    fabricated finding.

  * Every extraction helper is the exact inverse of an ``aws_sidescan`` builder
    (``_purl``/``_lang_purl``/``_ECO``/``_pep503``) so an ingested package keys
    byte-identically against the same OSV feed a native side-scan uses.

A SAST SARIF run (CodeQL / Semgrep) names a ``ruleId`` and a source location, not
a CVE or a package, so it never belonged in the CVE FINDINGS lane. It is NOT dropped:
it is routed to a third **SAST lane** (``ParsedDoc.lane == "sast"``) whose findings
bind to the cloud resource the code is DEPLOYED to (the same ``resolve_owner`` path a
container finding uses), so a code-level weakness lands on the attack-path graph as an
annotation on the real estate node rather than as a free-floating report row.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote

from engine import aws_reachability
from engine import cnapp_attest
from engine import cnapp_iac_rulemap
from engine import cnapp_openapi
from engine import cnapp_scanner_ingest

from engine.aws_sidescan import (
    Package, EnrichedMatch, _ECO, _pep503, _lang_pkg, _OSV_ECO, prefer_cve, _band,
    _cvss3_base_from_vector, enrich_match, emit_node_vuln_edges,
)
from engine.aws_vex import VexStatement, parse_vex, sniff_vex

# ── identity dataclasses ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class IngestedFinding:
    """One raw external finding, pre-attribution / pre-enrichment (FINDINGS lane)."""
    cve: str                                # normalized identity (CVE, else GHSA/SNYK id)
    osv_id: str                             # the doc's own id (SNYK-.../GHSA-.../CVE-...)
    source_tool: str                        # trivy | grype | snyk | ...
    source_format: str                      # sarif | cyclonedx
    package: str
    installed_version: str
    fixed_version: Optional[str]
    purl: Optional[str]
    ecosystem: str                          # best-effort; display/enrich hint only
    severity: str                           # doc-supplied band (fallback only)
    cvss_base: Optional[float]              # doc-supplied score (fallback only)
    vex_state: Optional[str] = None         # CycloneDX analysis.state, else None
    raw_locator: str = ""                   # image ref / lockfile path
    doc_id: str = ""
    # P1.9: what the document says about the result (SARIF suppressions / baselineState).
    # A status in cnapp_scanner_ingest.NOT_OPEN is persisted suppressed, never open.
    status: str = "open"
    vendor_status: str = ""

    @property
    def suppressed(self) -> bool:
        return not cnapp_scanner_ingest.is_open(self.status)


@dataclass(frozen=True)
class SastFinding:
    """One raw static-analysis (SAST) result, pre-attribution (SAST lane).

    A SAST result identifies a weakness in SOURCE CODE (CodeQL/Semgrep), keyed by a
    rule id and a file location, with no CVE and no package. It carries a CWE when the
    tool supplies one, which is how it maps to a weakness class rather than a specific
    advisory."""
    rule_id: str                            # the query/rule id (e.g. py/sql-injection)
    rule_name: str                          # human rule name, else the id
    message: str                            # the finding message (truncated)
    severity: str                           # normalized band CRITICAL/HIGH/MEDIUM/LOW
    cvss_base: Optional[float]              # security-severity if the tool gave one
    location: str                           # file path (artifactLocation uri)
    start_line: Optional[int]               # 1-based start line, when present
    cwe: Optional[str]                      # "CWE-89" when derivable, else None
    source_tool: str                        # codeql | semgrep | <driver name>
    source_format: str = "sarif"
    doc_id: str = ""
    # code reachability (aws_reachability): True = the tool proved an invoked data-flow
    # (SARIF codeFlows) to the sink; None = unknown (no flow emitted). Never False here —
    # a proven-not-reachable verdict only comes from the SCA call-graph lane.
    code_reachable: Optional[bool] = None
    # IaC results (P1.3): the MonitorCloud control a result decides, whichever engine found
    # it. Set, it keys the weakness id on the control instead of the tool, so the same
    # misconfiguration at the same line from Checkov, KICS and MonitorCloud is ONE row (its
    # ``sources`` name every engine), not three.
    iac_control: str = ""
    # Code provenance (P1.8): the repository and commit the scan ran over, from the run's
    # SARIF versionControlProvenance (or the ingest request). Canonical repo, full commit
    # id or "", never part of the weakness id: the same weakness at the next commit is the
    # same finding, seen again.
    repo: str = ""
    commit: str = ""
    ref: str = ""
    # P1.9 (commercial scanners): the lane the result belongs to (sast | iac | secret), the
    # vendor that wrote it, what the document or the vendor says about it, and how its band
    # was reached. A status in cnapp_scanner_ingest.NOT_OPEN is persisted suppressed.
    lane: str = "sast"
    vendor: str = ""
    status: str = "open"
    vendor_status: str = ""
    vendor_severity: str = ""
    severity_basis: str = ""

    @property
    def suppressed(self) -> bool:
        return not cnapp_scanner_ingest.is_open(self.status)


@dataclass(frozen=True)
class VulnInventory:
    """An owned, enriched, reachability-ranked inventory row (built in B3/B5)."""
    account: str
    node_id: str
    node_kind: str
    cve: str
    package: str
    installed_version: str
    fixed_version: Optional[str]
    severity: str
    cvss_base: Optional[float]
    epss: Optional[float]
    kev: bool
    exploit_available: Optional[str]
    sources: Tuple[str, ...]                # {"inspector","sidescan","ingest:trivy",...}
    suppressed: bool                        # VEX not_affected / false_positive
    reachable_from_internet: bool
    on_attack_path: bool
    reaches_crown: bool
    terminal_kinds: Tuple[str, ...]
    priority_score: int
    priority_band: str
    driving_path: Optional[str]
    mapping_status: str                     # resolved | unmapped
    first_ingested_epoch: int
    last_seen_epoch: int
    doc_id: str


from engine import cnapp_cyclonedx  # noqa: E402


@dataclass(frozen=True)
class Component:
    """One SBOM component for the durable snapshot (superset of ``packages`` — keeps
    purl-less rows the match lane drops). Carries the RAW license string; normalization
    to an SPDX id + category happens on persistence (via ``aws_license``)."""
    name: str
    version: str
    purl: Optional[str]
    purl_identity: str                      # purl minus version, canonicalized; or name@ecosystem
    ecosystem: str
    origin: str
    license_raw: Optional[str]
    #: What a CycloneDX component states beyond the fields above (its type, supplier,
    #: hashes, CPE, scope, licenses as written): ``cnapp_cyclonedx.component_detail``.
    #: None for a component from a source that states none of it.
    detail: Optional[dict] = field(default=None, compare=False, hash=False)


@dataclass
class ParsedDoc:
    """The pure output of a parser: exactly one lane is populated."""
    lane: str                               # "findings" | "inventory" | "vex" | "sast" | "apispec"
    findings: List[IngestedFinding] = field(default_factory=list)
    packages: List[Package] = field(default_factory=list)
    components: List[Component] = field(default_factory=list)   # full SBOM set (inventory lane)
    #: inventory lane, CycloneDX only: what the document states about itself
    #: (``cnapp_cyclonedx.document_meta``). None when the format states none of it.
    sbom_meta: Optional[dict] = None
    vex_statements: List[VexStatement] = field(default_factory=list)   # vex lane
    sast: List[SastFinding] = field(default_factory=list)       # SAST lane (CodeQL/Semgrep)
    subject_locator: Optional[str] = None   # image ref / bom subject / repo uri
    source_tool: str = ""
    source_format: str = ""                 # sarif | cyclonedx | spdx | openvex | csaf | openapi | swagger
    #: apispec lane (parity plan P6.2): the parsed OpenAPI / Swagger document
    #: (``engine.cnapp_openapi.Spec``), size-checked and reference-resolved.
    api_spec: Optional[object] = None
    notes: List[str] = field(default_factory=list)
    # A SARIF run that says it did not finish (invocations[].executionSuccessful false):
    # what it did not evaluate. Non-empty means the document's results are NOT a clean
    # verdict for what it was pointed at (the overwatch-scan runner posts exactly this in
    # place of an engine that failed or timed out).
    coverage_gaps: List[str] = field(default_factory=list)
    # One entry per SAST-lane run (P1.8): {tool, complete, repo, commit, ref, results}. A
    # run is a scan of a repository by one engine; a clean run is how a fix is verified.
    code_runs: List[dict] = field(default_factory=list)


# ── purl-identity + subject-key (SBOM diff axes) ──────────────────────────────
def canonical_purl_identity(purl: str) -> str:
    """A version-independent, canonical purl key: drop ``@version``, lowercase the
    ``type``, sort qualifiers, keep the subpath — so two builds of the same component
    (or qualifier/order jitter) map to ONE identity and never spawn spurious diffs."""
    body = (purl or "").strip()
    if not body.lower().startswith("pkg:"):
        return body
    subpath = ""
    if "#" in body:
        body, subpath = body.split("#", 1)
    quals = ""
    if "?" in body:
        body, quals = body.split("?", 1)
    if "@" in body:
        body = body.rsplit("@", 1)[0]                    # drop version (only '@' is the version sep)
    rest = body[4:]                                      # after 'pkg:'
    typ, _, tail = rest.partition("/")
    body = "pkg:" + typ.lower() + ("/" + tail if tail else "")
    if quals:
        quals = "&".join(sorted(q for q in quals.split("&") if q))
    return body + (("?" + quals) if quals else "") + (("#" + subpath) if subpath else "")


def purl_identity(purl: Optional[str], name: str = "", ecosystem: str = "") -> str:
    """Stable component identity for diffing. A purl-less component (common OS pkg /
    name-only SPDX) gets a synthetic ``name@ecosystem`` — never an empty key."""
    if purl:
        return canonical_purl_identity(purl)
    return f"{name}@{ecosystem}" if ecosystem else (name or "unknown")


def subject_key(node_id: str, node_kind: str = "") -> str:
    """The diff axis: for a container image, strip ``:tag``/``@digest`` down to the
    repository so the SAME image over time is one diffable subject; else node identity."""
    nid = node_id or ""
    if node_kind == "ECRImage" or ".dkr.ecr." in nid:
        base = nid.split("@", 1)[0]                       # drop @digest
        slash = base.rfind("/")
        head, tail = (base[:slash + 1], base[slash + 1:]) if slash >= 0 else ("", base)
        if ":" in tail:
            tail = tail.split(":", 1)[0]                  # drop :tag (registry :port stays in head)
        return head + tail
    return nid


# ── shared regexes / helpers ─────────────────────────────────────────────────
CVE_RE = re.compile(r"CVE-\d{4}-\d{3,7}", re.IGNORECASE)
ADVISORY_RE = re.compile(
    r"(?:GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}"
    r"|ALAS\d*-\d{4}-\d+|DLA-\d+-\d+|DSA-\d+-\d+|RUSTSEC-\d{4}-\d+)",
    re.IGNORECASE,
)
_LEVEL_BAND = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}
# purl distro-qualifier id -> _ECO key (Trivy/Grype name divergence from os-release ID)
_DISTRO_ALIAS = {"amazon": "amzn", "amazonlinux": "amzn", "oracle": "rhel",
                 "ol": "rhel", "opensuse": "opensuse-leap"}
# purl `type` -> language origin understood by aws_sidescan (_lang_pkg / cmp_for)
_LANG_TYPE = {"npm": "npm", "pypi": "pypi", "golang": "go", "gem": "gem",
              "cargo": "cargo", "maven": "maven"}


def _text(node) -> str:
    """Read a SARIF multiformatMessageString / message ({text|markdown} or str)."""
    if isinstance(node, str):
        return node
    if isinstance(node, dict):
        return node.get("text") or node.get("markdown") or ""
    return ""


def doc_content_id(content) -> str:
    """Stable content hash → the ``ingest_docs`` primary key (re-upload = no-op)."""
    if isinstance(content, (bytes, bytearray)):
        raw = bytes(content)
    elif isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raw = json.dumps(content, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


# ── format sniff + dispatch ──────────────────────────────────────────────────
def sniff_format(doc: dict) -> Optional[str]:
    if not isinstance(doc, dict):
        return None
    # VEX first — an OpenVEX/CSAF doc must not be mis-laned into the CVE pipeline.
    vex_fmt = sniff_vex(doc)
    if vex_fmt:
        return vex_fmt                                    # "openvex" | "csaf"
    if doc.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if "spdxVersion" in doc:
        return "spdx"
    if "runs" in doc and (doc.get("version") == "2.1.0"
                          or "sarif" in str(doc.get("$schema", "")).lower()):
        return "sarif"
    # An API description, not a vulnerability report: its own lane (parity plan P6.2).
    api = cnapp_openapi.sniff(doc)
    if api:
        return api                                        # "openapi" | "swagger"
    return None


def parse_document(doc: dict, doc_id: str = "") -> ParsedDoc:
    """Sniff + route. Raises ValueError on an unrecognizable document (and on an
    OpenAPI spec over a size bound: ``cnapp_openapi.SpecError`` is a ValueError)."""
    fmt = sniff_format(doc)
    if fmt == "sarif":
        return parse_sarif(doc, doc_id)
    if fmt == "cyclonedx":
        return parse_cyclonedx(doc, doc_id)
    if fmt == "spdx":
        return parse_spdx(doc, doc_id)
    if fmt in ("openvex", "csaf"):
        _fmt, stmts = parse_vex(doc)
        return ParsedDoc(lane="vex", vex_statements=stmts, source_format=fmt,
                         source_tool=fmt, subject_locator=None)
    if fmt in ("openapi", "swagger"):
        spec = cnapp_openapi.parse(doc)
        return ParsedDoc(lane="apispec", api_spec=spec, source_format=fmt,
                         source_tool=fmt, subject_locator=None, notes=list(spec.gaps))
    raise ValueError("unrecognized document: expected SARIF 2.1.0, CycloneDX, SPDX, "
                     "OpenVEX, CSAF-VEX, OpenAPI 3.x or Swagger 2.0")


# ── purl -> Package (inverse of _purl / _lang_purl) ──────────────────────────
def _eco_from_distro(distro: str) -> str:
    """`?distro=ubuntu-22.04` -> `Ubuntu:22.04` (inverse of parse_os_release's _ECO).

    Resolves the distro id by LONGEST known-key prefix, not a first-hyphen split, so a
    multi-token id whose own name contains a hyphen (``opensuse-leap-15.5``) maps to
    ``openSUSE:Leap:15.5`` and keys byte-identically against the native side-scan."""
    if not distro:
        return ""
    d = distro.lower()
    did, vid = None, ""
    for k in sorted(set(_ECO) | set(_DISTRO_ALIAS), key=len, reverse=True):
        if d == k:
            did = k
            break
        if d.startswith(k + "-"):
            did, vid = k, d[len(k) + 1:]
            break
    if did is None:
        did, _, vid = d.partition("-")
    did = _DISTRO_ALIAS.get(did, did)
    tmpl, _ = _ECO.get(did, ("", ""))
    if not tmpl:
        return ""
    vmaj = vid.split(".")[0] if vid else ""
    vmm = ".".join(vid.split(".")[:2]) if vid else ""
    return tmpl.format(v=vid, vmaj=vmaj, vmm=vmm)


def parse_purl(purl: str) -> Optional[Package]:
    """Reconstruct a ``Package`` from a Package-URL. Returns None if not a purl
    or if no name is present. Low-fidelity OS purls (no ``?distro=``) come back
    with ``ecosystem == ""`` so the caller can flag them, never fabricated."""
    if not purl or not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0]                     # drop subpath
    coord, _, qual_str = body.partition("?")
    quals: Dict[str, str] = {}
    for kv in qual_str.split("&"):
        if "=" in kv:
            k, _, v = kv.partition("=")
            quals[k.strip().lower()] = unquote(v)
    if "@" in coord:                                     # version is never before the last @
        coord, _, version = coord.rpartition("@")
        version = unquote(version)
    else:
        version = ""                                     # version-less purl (valid; no OSV range match)
    parts = [p for p in coord.split("/") if p != ""]
    if len(parts) < 2:
        return None
    typ = parts[0].lower()
    namespace = "/".join(parts[1:-1])
    name = unquote(parts[-1])
    ns = unquote(namespace)
    if not name:
        return None

    # ── language ecosystems ──
    if typ in _LANG_TYPE:
        origin = _LANG_TYPE[typ]
        if origin == "npm":
            full = f"{ns}/{name}" if ns else name          # %40scope -> @scope
            return _lang_pkg("npm", full, version)
        if origin == "pypi":
            return _lang_pkg("pypi", _pep503(name), version)
        if origin == "go":
            full = f"{ns}/{name}" if ns else name
            return _lang_pkg("go", full, version.lstrip("v") if version[:1] == "v" else version)
        if origin == "maven":
            return _lang_pkg("maven", f"{ns}:{name}" if ns else name, version)
        # gem / cargo
        return _lang_pkg(origin, name, version)

    # ── OS package ecosystems ──
    origin = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}.get(typ)
    if origin:
        eco = _eco_from_distro(quals.get("distro", ""))
        arch = quals.get("arch", "")
        epoch = quals.get("epoch")
        if origin == "rpm" and epoch and ":" not in version:
            version = f"{epoch}:{version}"
        return Package(name=name.lower(), version=version, arch=arch, source="",
                       source_version=version, ecosystem=eco, purl=purl, origin=origin)

    # ── unknown type: best-effort, low fidelity (ecosystem unknown) ──
    return Package(name=name, version=version, arch=quals.get("arch", ""), source="",
                   source_version=version, ecosystem="", purl=purl, origin=typ)


def _eco_hint(purl: Optional[str]) -> str:
    if not purl:
        return ""
    pkg = parse_purl(purl)
    return pkg.ecosystem if pkg else ""


# ── SARIF 2.1.0 (FINDINGS lane) ──────────────────────────────────────────────
def _sarif_rule_for(res: dict, rules: List[dict], rule_by_id: Dict[str, dict]) -> dict:
    rid = res.get("ruleId")
    if rid is not None and rid in rule_by_id:
        return rule_by_id[rid]
    idx = res.get("ruleIndex")
    if isinstance(idx, int) and 0 <= idx < len(rules):
        return rules[idx]
    return {}


def _sarif_locator(res: dict) -> Optional[str]:
    for loc in res.get("locations", []) or []:
        uri = (((loc.get("physicalLocation") or {}).get("artifactLocation") or {})
               .get("uri"))
        if uri:
            return uri
    return None


def _sarif_severity(res: dict, rule: dict) -> Tuple[str, Optional[float]]:
    band, cvss, _label, _basis = _sarif_severity_basis(res, rule)
    return band, cvss


def _sarif_severity_basis(res: dict, rule: dict
                          ) -> Tuple[str, Optional[float], str, str]:
    """``(band, cvss, vendor_label, basis)``: the band, the score it came from, the
    document's own severity word or number, and HOW the band was reached (P1.9: the mapping
    travels with the finding). Order: a numeric score (security-severity / CVSS) through
    the CVSS bands, then a severity word in the rule's tags, then the result's ``level``
    through the declared ``sarif.level`` table; no level is SARIF's default, ``warning``."""
    props = (rule or {}).get("properties") or {}
    cvss: Optional[float] = None
    key = ""
    ss = props.get("security-severity")
    if ss not in (None, "", "undefined", "null"):
        try:
            cvss = float(ss)
            key = "security-severity"
        except (TypeError, ValueError):
            cvss = None
    if cvss is None:
        for k in ("cvssv3_baseScore", "cvssV3_baseScore", "cvssv40_baseScore"):
            v = props.get(k)
            if v is not None:
                try:
                    cvss = float(v)
                    key = k
                    break
                except (TypeError, ValueError):
                    pass
    if cvss is not None:
        band = _band(cvss)                                # numeric wins (spec R6)
        return band, cvss, f"{cvss:g}", (f"{key} {cvss:g} -> {band} (CVSS bands: >=9 "
                                          f"CRITICAL, >=7 HIGH, >=4 MEDIUM, else LOW)")
    tags = [str(t).upper() for t in (props.get("tags") or [])]
    for t in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if t in tags:
            return t, None, t, f"rule tag {t!r} -> {t}"
    level = str(res.get("level", "") or "").lower()
    if level in _LEVEL_BAND:
        band, basis = cnapp_scanner_ingest.map_severity("sarif.level", level)
        return band, None, level, basis
    band, basis = cnapp_scanner_ingest.map_severity("sarif.level", "warning")
    return band, None, "", ("no level stated: SARIF's default 'warning' -> " + band
                            if band == "MEDIUM" else basis)


def _regex1(pattern: str, *texts: str) -> Optional[str]:
    for t in texts:
        m = re.search(pattern, t or "", re.IGNORECASE)
        if m:
            return m.group(1).strip()
    return None


def _sarif_pkg_generic(res: dict, rule: dict) -> Tuple[str, str, Optional[str]]:
    """Trivy/Grype: package name + installed + fixed live only in free text."""
    msg = _text(res.get("message"))
    help_txt = _text((rule or {}).get("help"))
    full = _text((rule or {}).get("fullDescription"))
    blob = "\n".join((msg, help_txt, full))
    name = _regex1(r"Package:\s*([^\s,]+)", blob)
    installed = _regex1(r"Installed Version:\s*([^\s,]+)", blob)
    fixed = _regex1(r"Fixed Version:\s*([^\s,]+)", blob)
    # Grype message shape: "A <sev> vulnerability in <type> package: <name>, version <ver> ..."
    # Bounded on both ends: `[^,]+` rescanned to the end of the text from every
    # "package:" with no comma after it, so a 320 KB message took 20 s with the GIL held
    # (adversarial review 2026-11-22). The shape being matched is one short line.
    gm = re.search(r"package:\s*([^,\n]{1,200}),\s*version\s+(\S{1,200})", msg[:8192],
                   re.IGNORECASE)
    if gm:
        name = name or gm.group(1).strip()
        installed = installed or gm.group(2).strip()
    return (name or ""), (installed or ""), fixed


def _grype_vulnid(res: dict, rule: dict, pkg_name: str) -> str:
    """Grype ruleId == '{vulnID}-{artifactName}'. Recover vulnID by stripping the
    KNOWN package suffix (pkg names contain hyphens — never split on first '-')."""
    rid = res.get("ruleId") or (rule or {}).get("id") or ""
    if pkg_name and rid.endswith("-" + pkg_name):
        return rid[: -(len(pkg_name) + 1)]
    m = CVE_RE.search(rid) or ADVISORY_RE.search(rid)
    return m.group(0).upper() if m else rid


def _sarif_adapter(tool: str, res: dict, rule: dict, doc_id: str,
                   notes: List[str]) -> List[IngestedFinding]:
    rid = res.get("ruleId") or (rule or {}).get("id") or ""
    band, cvss = _sarif_severity(res, rule)
    locator = _sarif_locator(res) or ""
    # P1.9: a suppressed (or baseline-absent) result is imported as such, never as open.
    status, vstat = cnapp_scanner_ingest.sarif_disposition(res)

    if tool.startswith("snyk"):
        name, installed, fixed = "", "", None
        short = _text((rule or {}).get("shortDescription"))
        full = _text((rule or {}).get("fullDescription"))
        m = re.search(r"in\s+([^\s]+?)@([^\s)]+)", full)
        if m:
            name, installed = m.group(1), m.group(2)
        if not name:
            name = _regex1(r"in\s+([A-Za-z0-9_.\-/@]+)\s*$", short) or ""
        cves = list(dict.fromkeys(c.upper() for c in CVE_RE.findall(full + " " +
                    _text((rule or {}).get("help")))))
        out = []
        for cve in (cves or [rid]):                       # keep SNYK id if no CVE
            out.append(IngestedFinding(
                cve=cve, osv_id=rid, source_tool="snyk", source_format="sarif",
                package=name, installed_version=installed, fixed_version=fixed,
                purl=None, ecosystem="", severity=band, cvss_base=cvss,
                raw_locator=locator, doc_id=doc_id, status=status, vendor_status=vstat))
        return out

    # Trivy / Grype / generic
    name, installed, fixed = _sarif_pkg_generic(res, rule)
    if tool.startswith("grype"):
        vulnid = _grype_vulnid(res, rule, name)
    else:                                                 # trivy + unknown
        vulnid = re.sub(r"^\[[A-Z]+\]\s*", "", rid).strip()   # strip old "[SEV] "
    m = CVE_RE.search(vulnid)
    cve = m.group(0).upper() if m else vulnid.upper()
    if not (CVE_RE.match(cve) or ADVISORY_RE.match(cve)):
        # No advisory identity recoverable (e.g. a CodeQL query id) → skip, note once.
        notes.append(f"sarif: skipped non-advisory result ruleId={rid!r}")
        return []
    return [IngestedFinding(
        cve=cve, osv_id=vulnid, source_tool=(tool or "sarif"), source_format="sarif",
        package=name, installed_version=installed, fixed_version=fixed,
        purl=None, ecosystem="", severity=band, cvss_base=cvss,
        raw_locator=locator, doc_id=doc_id, status=status, vendor_status=vstat)]


# ── SARIF 2.1.0 (SAST lane — CodeQL / Semgrep) ───────────────────────────────
# A SAST tool reports a source-code weakness, not an advisory. Recognized by driver
# name; any tool whose results carry neither a CVE nor a package is treated as SAST.
#: Secret scanners. Their results are static-analysis results (a rule, a file, a line) and
#: land in the SAST lane, but their output is the one place a credential can arrive in a
#: document, so :func:`redact_sarif_for_ingest` rebuilds each of their results from an
#: allowlist before anything reads it. ``trivy-secret`` is the overwatch-scan runner's name
#: for Trivy's secret scanner; plain ``trivy`` stays the CVE tool it always was.
_SECRET_TOOLS = ("gitleaks", "overwatch-secrets", "trivy-secret", "trufflehog",
                 "detect-secrets", "ggshield")
_SAST_TOOLS = ("codeql", "semgrep", "bandit", "gosec", "brakeman", "sonar",
               # engine/cnapp_pipeline_audit (P1.7): CI/CD configuration weaknesses, keyed by
               # rule id and file:line like any other static-analysis result.
               "overwatch-pipeline-audit",
                # the overwatch-scan runner (P1.1): Opengrep SAST, and IaC misconfiguration
                # from Checkov, KICS and Trivy's config scanner (renamed `trivy-misconfig` by
                # the runner, because plain `trivy` is the CVE lane's); and MonitorCloud's own
                # IaC scanner (P1.3). Their results are file:line weaknesses with no CVE,
                # which the findings lane used to drop as "non-advisory".
                "opengrep", "checkov", "kics", "trivy-misconfig", "overwatch iac",
                # engine/cnapp_modelscan (P5.3): model files that execute code on load,
                # keyed by rule id and file like any other static-analysis result.
                "overwatch-modelscan") + _SECRET_TOOLS
#: The engines whose rule ids engine/cnapp_iac_rulemap translates to MonitorCloud check ids.
_IAC_ENGINES = ("checkov", "kics")
_CWE_RE = re.compile(r"CWE[-_ ]?(\d{1,5})", re.IGNORECASE)


def _is_sast_tool(tool: str) -> bool:
    t = (tool or "").lower()
    return any(t.startswith(s) or s in t for s in _SAST_TOOLS)


def is_secret_tool(tool: str) -> bool:
    t = (tool or "").lower()
    return any(t.startswith(s) or s in t for s in _SECRET_TOOLS)


# ── what a SARIF document may bring into the product (P1.4) ──────────────────
#: Keys whose value is the SCANNED CONTENT rather than a finding about it: a snippet of
#: the matched source, the region around it, a proposed fix's replacement text, an
#: embedded file. The hub reads none of them, so they are dropped from every SARIF
#: result, whatever the tool: Checkov's snippet of a ConfigMap carries the password in
#: it, and the hub has no business holding customer source in the first place.
_CONTENT_KEYS = frozenset({"snippet", "contextRegion", "fixes", "attachments"})
#: A secret preview is at most four visible characters each side of an ellipsis
#: (``cnapp_scan_runner.secret_preview``); anything longer is not a preview.
_PREVIEW_RE = re.compile(r"^[^\s…]{0,4}…[^\s…]{0,4}$")


def _drop_content(obj):
    if isinstance(obj, dict):
        return {k: _drop_content(v) for k, v in obj.items() if k not in _CONTENT_KEYS}
    if isinstance(obj, list):
        return [_drop_content(v) for v in obj]
    return obj


def _safe_preview(secret_props) -> dict:
    """The only secret facts kept: a preview that has the preview's shape and shows at most
    a fifth of the stated length, the length, the entropy, and whether the runner recovered
    the value. Anything else under ``properties.secret`` is dropped."""
    if not isinstance(secret_props, dict):
        return {}
    out: dict = {}
    length = secret_props.get("length")
    if isinstance(length, int) and not isinstance(length, bool) and 0 < length < 100000:
        out["length"] = length
    ent = secret_props.get("entropy")
    if isinstance(ent, (int, float)) and not isinstance(ent, bool) and 0 <= ent <= 32:
        out["entropy"] = round(float(ent), 2)
    prev = secret_props.get("preview")
    if isinstance(prev, str) and _PREVIEW_RE.match(prev):
        visible = len(prev) - 1
        if visible == 0 or (isinstance(length, int) and visible * 5 <= length):
            out["preview"] = prev
    if isinstance(secret_props.get("recovered"), bool):
        out["recovered"] = secret_props["recovered"]
    return out


def _secret_result(res: dict, rule_name: str) -> dict:
    """A secret scanner's result rebuilt field by field. Its message is MonitorCloud's, not
    the tool's: a tool's message can quote the match (some do), so none is kept."""
    locs = []
    for loc in res.get("locations") or []:
        pl = (loc or {}).get("physicalLocation") or {} if isinstance(loc, dict) else {}
        uri = (pl.get("artifactLocation") or {}).get("uri")
        if not uri:
            continue
        region = pl.get("region") or {}
        reg = {k: region[k] for k in ("startLine", "endLine")
               if isinstance(region.get(k), int) and not isinstance(region.get(k), bool)}
        locs.append({"physicalLocation": {"artifactLocation": {"uri": str(uri)[:1000]},
                                          **({"region": reg} if reg else {})}})
    props = res.get("properties") or {}
    props = props if isinstance(props, dict) else {}
    secret = _safe_preview(props.get("secret"))
    where = ""
    if locs:
        pl = locs[0]["physicalLocation"]
        where = f" in {pl['artifactLocation']['uri']}"
        if (pl.get("region") or {}).get("startLine"):
            where += f":{pl['region']['startLine']}"
    bits = [f"{rule_name or res.get('ruleId') or 'secret'}: a credential was detected{where}"]
    if secret.get("preview"):
        bits.append(f"value {secret['preview']}")
    if secret.get("length"):
        bits.append(f"{secret['length']} characters")
    out: dict = {"ruleId": str(res.get("ruleId") or "")[:200],
                 "message": {"text": "; ".join(bits) + ". Rotate it."},
                 "locations": locs}
    if isinstance(res.get("ruleIndex"), int):
        out["ruleIndex"] = res["ruleIndex"]
    if res.get("level") in _LEVEL_BAND:
        out["level"] = res["level"]
    pfp = res.get("partialFingerprints")
    fps = {k: v for k, v in (pfp.items() if isinstance(pfp, dict) else ())
           if isinstance(k, str) and k.startswith("overwatch") and isinstance(v, str)
           and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", v)}
    if fps:
        out["partialFingerprints"] = fps
    keep = {k: props[k] for k in ("severity", "security-severity")
            if isinstance(props.get(k), (str, int, float))}
    if secret:
        keep["secret"] = secret
    if keep:
        out["properties"] = keep
    # P1.9: whether the result is still open survives the rebuild (a suppressed secret must
    # not come back open), as facts from an allowlist: a suppression's justification is free
    # text, and free text is where a matched value can hide, so it is not kept.
    out.update(cnapp_scanner_ingest.suppression_facts(res))
    return out


def redact_sarif_for_ingest(doc):
    """The hub's own defence, applied to every SARIF document before it is parsed, hashed
    or stored, so it holds even when a runner (or a third-party CI step posting gitleaks'
    SARIF directly) forgot to redact:

      * every result, from every tool, loses its snippets, context regions, fixes and
        attachments, and every run loses embedded artifact contents;
      * a secret scanner's results are rebuilt from an allowlist (rule, level, file and
        lines, MonitorCloud's salted fingerprint, a preview that has the preview's shape) with
        a MonitorCloud message, so no tool-supplied text about a secret survives.

    Pure and idempotent; returns a new document and leaves non-SARIF input untouched."""
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        return doc
    out = dict(doc)
    runs = []
    for run in doc["runs"]:
        if not isinstance(run, dict):
            runs.append(run)
            continue
        r = dict(run)
        if isinstance(r.get("artifacts"), list):
            r["artifacts"] = [{k: v for k, v in a.items() if k != "contents"}
                              if isinstance(a, dict) else a for a in r["artifacts"]]
        driver = ((r.get("tool") or {}).get("driver")) or {}
        driver = driver if isinstance(driver, dict) else {}
        tool = str(driver.get("name") or "")
        results = [x for x in (r.get("results") or []) if isinstance(x, dict)] \
            if isinstance(r.get("results"), list) else []
        names = {}
        rules = [x for x in (driver.get("rules") or []) if isinstance(x, dict)] \
            if isinstance(driver.get("rules"), list) else []
        by_id: Dict[str, dict] = {}
        for rule in rules:
            if rule.get("id") is not None:
                names[rule["id"]] = (_text(rule.get("name"))
                                     or _text(rule.get("shortDescription")))
                by_id.setdefault(rule["id"], rule)
        profile = cnapp_scanner_ingest.sarif_profile(tool)
        if is_secret_tool(tool):
            r["results"] = [_secret_result(x, names.get(x.get("ruleId"), "")) for x in results]
        elif profile is not None:
            # P1.9: a commercial scanner's run mixes engines (Checkmarx One carries its
            # secret detection beside SAST and SCA; SonarQube files secrets under its own
            # rule repository), so a SECRET-lane result is rebuilt from the allowlist like a
            # secret scanner's, whatever the run's name says.
            r["results"] = [
                _secret_result(x, names.get(x.get("ruleId"), ""))
                if cnapp_scanner_ingest.sarif_lane(
                    profile, x, _sarif_rule_for(x, rules, by_id)) == "secret"
                else _drop_content(x) for x in results]
        else:
            r["results"] = [_drop_content(x) for x in results]
        runs.append(r)
    out["runs"] = runs
    return out


def coverage_gap_summary(gaps: List[str], limit: int = 1000) -> Optional[str]:
    """The ingest ledger's text for a document that did not finish, or None. Bounded for
    the column, and a bound that drops anything SAYS so: the count of gaps leads the text,
    so a shortened summary cannot read as the whole of it."""
    if not gaps:
        return None
    text = f"INCOMPLETE ({len(gaps)} run(s) did not complete): " + " | ".join(gaps)
    if len(text) <= limit:
        return text
    marker = " … (truncated; the response's coverage_gaps has all of it)"
    return text[:max(0, limit - len(marker))].rstrip() + marker


def _sarif_coverage_gaps(run: dict, tool: str) -> List[str]:
    gaps: List[str] = []
    for inv in run.get("invocations") or []:
        if isinstance(inv, dict) and inv.get("executionSuccessful") is False:
            notes = [_text((n or {}).get("message"))[:300]
                     for n in (inv.get("toolExecutionNotifications") or [])
                     if isinstance(n, dict)]
            notes = [x for x in notes if x]
            gaps.append(f"{tool or 'sarif'}: the run did not complete"
                        + (f" ({'; '.join(notes[:5])})" if notes else ""))
    return gaps


def normalize_ref(ref: Optional[str]) -> str:
    """A branch name in one spelling: ``refs/heads/main`` (CodeQL's SARIF) and ``main``
    (``--ref main``) are the same branch, and the SLA judges a fix per branch, so the two
    must compare equal. Other refs (``refs/pull/7/merge``) are kept whole. Bounded."""
    s = str(ref or "").strip()
    if s.startswith("refs/heads/"):
        s = s[len("refs/heads/"):]
    return s[:200]


def _sarif_vcs(run: dict, tool: str, notes: List[str]) -> dict:
    """The repository a run scanned, from ``run.versionControlProvenance``:
    ``{repo, commit, ref}`` (canonical repo, full commit id or "", branch). A run that
    names two different repositories is ambiguous and records none, with a note: guessing
    one would attach a finding to code it may not be in."""
    none = {"repo": "", "commit": "", "ref": ""}
    vcp = run.get("versionControlProvenance")
    if not isinstance(vcp, list) or not vcp:
        return none
    found = []
    for v in vcp:
        if not isinstance(v, dict):
            continue
        repo = cnapp_attest.canonical_repo(v.get("repositoryUri"))
        if repo:
            found.append((repo, cnapp_attest.normalize_commit(v.get("revisionId")) or "",
                          normalize_ref(_text(v.get("branch"))), v.get("revisionId")))
    if len({f[0] for f in found}) > 1:
        notes.append(f"sarif: {tool or 'a run'} names {len({f[0] for f in found})} "
                     "repositories in versionControlProvenance; none was recorded")
        return none
    if not found:
        return none
    repo, commit, ref, raw = found[0]
    if not commit and raw:
        notes.append(f"sarif: {tool or 'a run'} names revision {str(raw)[:40]!r}, which is "
                     "not a full commit id; the scan is recorded without one")
    return {"repo": repo, "commit": commit, "ref": ref}


def apply_vcs_override(parsed: "ParsedDoc", repo: Optional[str], commit: Optional[str],
                       ref: Optional[str] = None) -> "ParsedDoc":
    """Fill a SAST run's repository and commit from the ingest request when its SARIF did
    not carry them. A request that DISAGREES with what the SARIF says raises ValueError
    (the API's 400): two answers to "which code is this" leave the finding unplaceable,
    and silently preferring either would be a guess."""
    if not (repo or commit or ref):
        return parsed
    crepo = cnapp_attest.canonical_repo(repo) if repo else ""
    if repo and not crepo:
        raise ValueError("source_repo does not name a repository")
    ccommit = (cnapp_attest.normalize_commit(commit) or "") if commit else ""
    if commit and not ccommit:
        raise ValueError("source_commit must be a full commit id (40 or 64 hex characters); "
                         "a branch, a tag or a short SHA names something that moves")
    if ccommit and not crepo and not any(r["repo"] for r in parsed.code_runs):
        raise ValueError("source_commit needs source_repo: a commit id alone names no code")
    cref = normalize_ref(str(ref or ""))
    for run in parsed.code_runs:
        if run["repo"] and crepo and run["repo"] != crepo:
            raise ValueError(f"source_repo names {crepo} but the SARIF's "
                             f"versionControlProvenance names {run['repo']}")
        if run["commit"] and ccommit and run["commit"] != ccommit:
            raise ValueError("source_commit disagrees with the SARIF's "
                             "versionControlProvenance revisionId")
    for run in parsed.code_runs:
        run["repo"] = run["repo"] or crepo
        run["commit"] = run["commit"] or ccommit
        run["ref"] = run["ref"] or cref
    parsed.sast = [replace(sf, repo=sf.repo or crepo, commit=sf.commit or ccommit,
                           ref=sf.ref or cref) for sf in parsed.sast]
    return parsed


def _sast_cwe(res: dict, rule: dict) -> Optional[str]:
    """Recover a CWE id from the rule's tags/properties or the result text.
    CodeQL puts ``external/cwe/cwe-089`` in rule.properties.tags; Semgrep puts
    ``cwe`` in result/rule properties. Free-text ``CWE-89`` is the last resort."""
    props = (rule or {}).get("properties") or {}
    for tag in (props.get("tags") or []):
        m = _CWE_RE.search(str(tag))
        if m:
            return f"CWE-{int(m.group(1))}"
    for key in ("cwe", "cwe_id"):
        v = props.get(key)
        for item in (v if isinstance(v, list) else [v]):
            m = _CWE_RE.search(str(item or ""))
            if m:
                return f"CWE-{int(m.group(1))}"
    rprops = res.get("properties") or {}
    for key in ("cwe", "cwe_id"):
        m = _CWE_RE.search(str(rprops.get(key) or ""))
        if m:
            return f"CWE-{int(m.group(1))}"
    blob = "\n".join((_text(res.get("message")), _text((rule or {}).get("shortDescription")),
                      _text((rule or {}).get("fullDescription"))))
    m = _CWE_RE.search(blob)
    return f"CWE-{int(m.group(1))}" if m else None


def _sast_startline(res: dict) -> Optional[int]:
    for loc in res.get("locations", []) or []:
        region = ((loc.get("physicalLocation") or {}).get("region")) or {}
        sl = region.get("startLine")
        # A SARIF line number is 1-based, and the column it is stored in is a 32-bit
        # INTEGER: SQLite takes any integer and PostgreSQL refuses one past 2**31 - 1,
        # which failed the whole upload (review PG-8). Anything else is "no line stated".
        if isinstance(sl, int) and not isinstance(sl, bool) and 0 < sl < 2 ** 31:
            return sl
    return None


def _sast_adapter(tool: str, res: dict, rule: dict, doc_id: str, *,
                  lane: str = "sast", vendor: str = "") -> Optional[SastFinding]:
    rid = res.get("ruleId") or (rule or {}).get("id") or ""
    rname = (_text((rule or {}).get("name"))
             or _text((rule or {}).get("shortDescription")) or rid)
    band, cvss, vlabel, basis = _sarif_severity_basis(res, rule)
    status, vstat = cnapp_scanner_ingest.sarif_disposition(res)
    msg = _text(res.get("message")) or rname
    return SastFinding(
        rule_id=str(rid), rule_name=rname[:200], message=msg[:500],
        severity=band, cvss_base=cvss, location=(_sarif_locator(res) or ""),
        start_line=_sast_startline(res), cwe=_sast_cwe(res, rule),
        source_tool=(tool or "sast"), source_format="sarif", doc_id=doc_id,
        code_reachable=aws_reachability.is_dataflow_reachable(res),
        lane=lane, vendor=vendor, status=status, vendor_status=vstat,
        vendor_severity=vlabel, severity_basis=basis)


def _iac_rows(tool: str, sf: SastFinding, kics_query: str = "") -> List[SastFinding]:
    """An IaC engine's result under the MonitorCloud control it decides.

    A Checkov or KICS rule that ``cnapp_iac_rulemap`` maps is filed under the MonitorCloud
    id (one row per control it decides; the engine's id stays in the rule name). An
    unmapped rule keeps the engine's id: it is never guessed onto a control. MonitorCloud's
    own IaC scanner already reports control ids.

    ``kics_query`` (P1.9): Checkmarx One runs KICS as its IaC engine and writes the KICS
    query id into its own rule id, so its IaC results go through the same table, keyed on
    the query id; the Checkmarx rule id stays in the rule name."""
    t = (tool or "").lower()
    if kics_query:
        controls = cnapp_iac_rulemap.overwatch_ids("kics", kics_query)
        if controls:
            return [replace(sf, rule_id=c, iac_control=c, lane="iac",
                            rule_name=f"{sf.rule_name} ({tool} {sf.rule_id})"[:200])
                    for c in controls]
        return [sf]
    engine = next((e for e in _IAC_ENGINES if e in t), None)
    if engine is not None:
        controls = cnapp_iac_rulemap.overwatch_ids(engine, sf.rule_id)
        if not controls:
            return [replace(sf, lane="iac")]
        return [replace(sf, rule_id=c, iac_control=c, lane="iac",
                        rule_name=f"{sf.rule_name} ({engine} {sf.rule_id})"[:200])
                for c in controls]
    if t.startswith("overwatch iac"):
        return [replace(sf, iac_control=sf.rule_id, lane="iac")]
    return [sf]


def _result_lane(profile, tool: str, res: dict, rule: dict) -> str:
    """The lane of one SARIF result: a commercial scanner's run decides it per result
    (cnapp_scanner_ingest), any other run by its tool, as before."""
    if profile is not None:
        return cnapp_scanner_ingest.sarif_lane(profile, res, rule)
    return "sast" if _is_sast_tool(tool) else "sca"


def parse_sarif(doc: dict, doc_id: str = "") -> ParsedDoc:
    findings: List[IngestedFinding] = []
    sast: List[SastFinding] = []
    notes: List[str] = []
    gaps: List[str] = []
    code_runs: List[dict] = []
    subject: Optional[str] = None
    tools: List[str] = []
    sast_tools: List[str] = []
    # Idempotent; the service has already applied it before hashing, and a direct caller
    # gets the same guarantee: no secret or snippet text reaches a parsed row.
    doc = redact_sarif_for_ingest(doc)
    for run in doc.get("runs", []) or []:
        if not isinstance(run, dict):
            notes.append("sarif: skipped malformed run (not an object)")
            continue
        driver = ((run.get("tool") or {}).get("driver")) or {}
        tool = (driver.get("name") or "").lower()
        tools.append(tool)
        run_gaps = _sarif_coverage_gaps(run, tool)
        gaps.extend(run_gaps)
        rules = driver.get("rules") or []
        rule_by_id: Dict[str, dict] = {}
        for r in rules:
            if isinstance(r, dict) and r.get("id") is not None:
                rule_by_id.setdefault(r["id"], r)
        profile = cnapp_scanner_ingest.sarif_profile(tool)
        is_sast = _is_sast_tool(tool) or (profile is not None and profile.lane != "sca")
        vcs = {"repo": "", "commit": "", "ref": ""}
        code_run: dict = {}
        if is_sast:
            sast_tools.append(tool)
            vcs = _sarif_vcs(run, tool, notes)
            # a run is one engine's scan of one repository; a clean, complete one is how a
            # fix is verified, so it is recorded even with no results (P1.10)
            code_run = {"tool": tool or "sast", "complete": not run_gaps, "results": 0, **vcs}
            code_runs.append(code_run)
        for res in run.get("results", []) or []:
            if not isinstance(res, dict):
                notes.append("sarif: skipped malformed result (not an object)")
                continue
            rule = _sarif_rule_for(res, rules, rule_by_id)
            loc = _sarif_locator(res)
            if subject is None and loc:
                subject = loc
            try:
                lane = _result_lane(profile, tool, res, rule)
                if lane == "sca":
                    findings.extend(_sarif_adapter(tool, res, rule, doc_id, notes))
                else:
                    sf = _sast_adapter(tool, res, rule, doc_id, lane=lane,
                                       vendor=(profile.vendor if profile else ""))
                    if sf:
                        rows = [replace(x, **vcs) for x in _iac_rows(
                            tool, sf, cnapp_scanner_ingest.kics_query_id(profile, res, rule))]
                        sast.extend(rows)
                        if code_run:
                            code_run["results"] += len(rows)
            except Exception as e:                        # never let one bad row kill the doc
                notes.append(f"sarif: skipped malformed result: {e}")

    # Lane selection: a doc that produced ONLY SAST results is a SAST doc. A doc that
    # produced CVE findings (possibly alongside SAST) stays in the findings lane, with
    # any SAST results carried on the side so the hub can persist both from one upload.
    if sast and not findings:
        return ParsedDoc(lane="sast", sast=sast, subject_locator=subject,
                         source_tool=(sast_tools[0] if sast_tools else "sast"),
                         source_format="sarif", notes=notes, coverage_gaps=gaps,
                         code_runs=code_runs)
    # A SAST tool's run with no results (a clean scan, or the runner's gap document for
    # an engine that did not finish) still names its lane.
    lane = "sast" if (not findings and tools and all(t in sast_tools for t in tools)) \
        else "findings"
    return ParsedDoc(lane=lane, findings=findings, sast=sast,
                     subject_locator=subject,
                     source_tool=(tools[0] if tools else "sarif"),
                     source_format="sarif", notes=notes, coverage_gaps=gaps,
                     code_runs=code_runs)


# ── CycloneDX 1.5/1.6 ────────────────────────────────────────────────────────
#: How deep ``components[]`` may nest (review R-84). Real SBOMs nest assemblies a few
#: levels; the walk below is iterative, so this is a declared validation limit rather
#: than a stack guard. Deeper is a ValueError naming the limit, which the ingest routes
#: answer with a 400. Before, the walk recursed once per level, and a ~2000-deep SBOM
#: posted by an ingest-tier token raised RecursionError out of ``parse_document``.
MAX_COMPONENT_DEPTH = 100

_END = object()


def _cdx_walk(components):
    """Yield EVERY component dict (top-level + nested), regardless of bom-ref — the full
    SBOM set for the snapshot. (``_cdx_index`` is bom-ref-keyed and drops ref-less rows.)

    Pre-order, as the recursive walk was, over an explicit stack of iterators."""
    if not isinstance(components, list):
        return
    stack = [iter(components)]
    while stack:
        c = next(stack[-1], _END)
        if c is _END:
            stack.pop()
            continue
        if not isinstance(c, dict):
            continue                                      # soft-fail on a malformed row
        yield c
        kids = c.get("components")
        if isinstance(kids, list) and kids:
            if len(stack) >= MAX_COMPONENT_DEPTH:
                raise ValueError(
                    f"CycloneDX components nest deeper than {MAX_COMPONENT_DEPTH} levels "
                    f"(the ingest limit, aws_ingest.MAX_COMPONENT_DEPTH)")
            stack.append(iter(kids))


def _cdx_index(components: List[dict]) -> Dict[str, dict]:
    idx: Dict[str, dict] = {}
    for c in _cdx_walk(components):
        ref = c.get("bom-ref")
        if ref:
            idx.setdefault(ref, c)
    return idx


def _cdx_tool(meta: dict) -> str:
    tools = meta.get("tools")
    if isinstance(tools, dict):                           # 1.5+: {components:[...]}
        comps = tools.get("components") or []
        if comps:
            return (comps[0].get("name") or "").lower()
    if isinstance(tools, list) and tools:                 # 1.4: [{name:...}]
        return (tools[0].get("name") or "").lower()
    return "cyclonedx"


def _cdx_cvss(v: dict) -> Tuple[Optional[str], Optional[float]]:
    ratings = v.get("ratings") or []

    def rank(r: dict) -> int:
        src = ((r.get("source") or {}).get("name") or "").lower()
        method = (r.get("method") or "").upper().replace(":", "").replace(".", "")
        s = 0
        if "nvd" in src:
            s += 4
        if method in ("CVSSV31", "CVSSV3"):
            s += 2
        elif method.startswith("CVSS"):
            s += 1
        return s

    for r in sorted(ratings, key=rank, reverse=True):
        score = r.get("score")
        cvss: Optional[float] = None
        if isinstance(score, (int, float)):
            cvss = float(score)
        else:
            vec = r.get("vector")
            cvss = _cvss3_base_from_vector(str(vec)) if vec else None
        sev = (r.get("severity") or "").upper()
        if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            return sev, cvss
        if cvss is not None:
            return _band(cvss), cvss
    return None, None


def _cdx_fixed(v: dict, comp: dict) -> Optional[str]:
    for aff in v.get("affects", []) or []:
        for ver in aff.get("versions", []) or []:
            if ver.get("status") == "unaffected":
                rng = ver.get("range") or ver.get("version")
                if rng:
                    return str(rng)
    for p in (comp.get("properties") or []):
        if p.get("name") == "aquasecurity:trivy:FixedVersion" and p.get("value"):
            return str(p["value"])
    return v.get("recommendation") or None


def _cdx_component_fields(comp: dict) -> Tuple[str, str, Optional[str]]:
    name = comp.get("name") or ""
    version = comp.get("version") or ""
    purl = comp.get("purl")
    return name, version, purl


def _cdx_license(comp: dict) -> Optional[str]:
    """The raw license string of a CycloneDX component: an SPDX expression, an id, or
    a name — from ``licenses[]`` and ``evidence.licenses`` (1.5+). Multiple concrete
    licenses join as an AND expression (the strictest reading; normalization decides)."""
    ids: List[str] = []
    sources = list(comp.get("licenses") or [])
    sources += list((comp.get("evidence") or {}).get("licenses") or [])
    for lic in sources:
        if not isinstance(lic, dict):
            continue
        if lic.get("expression"):
            ids.append(str(lic["expression"]))
            continue
        node = lic.get("license") or {}
        val = node.get("id") or node.get("name")
        if val:
            ids.append(str(val))
    ids = [i for i in dict.fromkeys(ids) if i]           # de-dup, order-preserving
    if not ids:
        return None
    if len(ids) == 1:
        return ids[0]
    # AND-join, but PARENTHESIZE any arm that is itself a compound expression, so SPDX
    # precedence (AND binds tighter than OR) can't flip "MIT OR Apache-2.0" AND "GPL" into
    # a most-permissive read that silently drops the mandatory GPL obligation.
    return " AND ".join(f"({i})" if (" OR " in i or " AND " in i) else i for i in ids)


def _component_of(name: str, version: str, purl: Optional[str], license_raw: Optional[str],
                  detail: Optional[dict] = None) -> Component:
    pkg = parse_purl(purl) if purl else None
    eco = pkg.ecosystem if pkg else ""
    origin = pkg.origin if pkg else ""
    return Component(name=name, version=version, purl=purl,
                     purl_identity=purl_identity(purl, name, eco),
                     ecosystem=eco, origin=origin, license_raw=license_raw, detail=detail)


def _cdx_components(components_iter) -> List[Component]:
    """The FULL CycloneDX component set (superset of ``packages`` — keeps purl-less rows)."""
    out: List[Component] = []
    for c in components_iter:
        if not isinstance(c, dict):
            continue
        name, version, purl = _cdx_component_fields(c)
        if not name and not purl:
            continue
        out.append(_component_of(name, version, purl, _cdx_license(c),
                                 cnapp_cyclonedx.component_detail(c) or None))
    return out


def _cdx_vuln(v: dict, idx: Dict[str, dict], doc_id: str, tool: str,
              notes: List[str]) -> List[IngestedFinding]:
    vid = v.get("id") or ""
    refs = [r.get("id") for r in (v.get("references") or []) if r.get("id")]
    cve = prefer_cve({"id": vid, "aliases": refs})
    band, cvss = _cdx_cvss(v)
    vex = ((v.get("analysis") or {}).get("state")) or None
    affects = v.get("affects") or []
    out: List[IngestedFinding] = []
    targets = affects or [{"ref": None}]
    for aff in targets:
        ref = aff.get("ref")
        comp = idx.get(ref, {}) if ref else {}
        name, version, purl = _cdx_component_fields(comp)
        if not name and ref and not comp:
            name = str(ref)                               # opaque ref we couldn't resolve
        out.append(IngestedFinding(
            cve=cve, osv_id=vid, source_tool=tool, source_format="cyclonedx",
            package=name, installed_version=version,
            fixed_version=_cdx_fixed(v, comp),
            purl=purl, ecosystem=_eco_hint(purl),
            severity=(band or _band(cvss)), cvss_base=cvss, vex_state=vex,
            raw_locator=(purl or str(ref or "")), doc_id=doc_id))
    return out


def _components_to_packages(components, notes: List[str]) -> List[Package]:
    out: List[Package] = []
    for c in components:
        if not isinstance(c, dict):
            continue
        purl = c.get("purl")
        if not purl:
            continue
        pkg = parse_purl(purl)
        if pkg is None:
            notes.append(f"inventory: unparseable purl {purl!r}")
            continue
        if pkg.origin in ("dpkg", "rpm", "apk") and not pkg.ecosystem:
            notes.append(f"inventory: low-fidelity-match (no ?distro=) for {purl!r}")
        out.append(pkg)
    return out


def parse_cyclonedx(doc: dict, doc_id: str = "") -> ParsedDoc:
    notes: List[str] = []
    components = doc.get("components") or []
    idx = _cdx_index(components)
    meta = doc.get("metadata") or {}
    subject = ((meta.get("component") or {}).get("purl")
               or (meta.get("component") or {}).get("bom-ref"))
    tool = _cdx_tool(meta)
    vulns = doc.get("vulnerabilities")
    # PRESENT vulnerabilities[] (even empty) = a vuln report → findings lane. An empty
    # list is a scanner's explicit CLEAN verdict and must NOT fall through to the
    # inventory lane (which would re-derive CVEs and overrule that verdict).
    if isinstance(vulns, list):
        findings: List[IngestedFinding] = []
        for v in vulns:
            try:
                if isinstance(v, dict):
                    findings.extend(_cdx_vuln(v, idx, doc_id, tool, notes))
            except Exception as e:
                notes.append(f"cyclonedx: skipped malformed vulnerability: {e}")
        return ParsedDoc(lane="findings", findings=findings, subject_locator=subject,
                         source_tool=tool, source_format="cyclonedx", notes=notes)
    packages = _components_to_packages(idx.values(), notes)          # match lane — UNCHANGED
    components = _cdx_components(_cdx_walk(components))               # full set incl. ref-less rows
    return ParsedDoc(lane="inventory", packages=packages, components=components,
                     sbom_meta=cnapp_cyclonedx.document_meta(doc) or None,
                     subject_locator=subject, source_tool=tool, source_format="cyclonedx", notes=notes)


# ── SPDX 2.3 (INVENTORY lane only — SPDX has no native vuln) ─────────────────
def _spdx_purl(p: dict) -> Optional[str]:
    for ref in p.get("externalRefs") or []:
        cat = str(ref.get("referenceCategory", "")).upper().replace("_", "-")
        if cat == "PACKAGE-MANAGER" and ref.get("referenceType") == "purl":
            return ref.get("referenceLocator")
    return None


def _spdx_tool(creators) -> str:
    for c in creators or []:
        s = str(c)
        if s.lower().startswith("tool:"):
            tool = s.split(":", 1)[1].strip().lower()
            return tool.split("-")[0] or tool
    return "spdx"


def _spdx_license(p: dict) -> Optional[str]:
    """Prefer licenseConcluded over licenseDeclared; NOASSERTION/NONE → None."""
    for key in ("licenseConcluded", "licenseDeclared"):
        v = p.get(key)
        if v and str(v) not in ("NOASSERTION", "NONE", ""):
            return str(v)
    return None


def _spdx_components(doc: dict, described: set) -> List[Component]:
    """The FULL SPDX package set (superset of the match lane — keeps purl-less rows)."""
    out: List[Component] = []
    for p in doc.get("packages") or []:
        if not isinstance(p, dict) or p.get("SPDXID") in described:
            continue
        name = p.get("name") or ""
        purl = _spdx_purl(p)
        ver = p.get("versionInfo")
        version = "" if (not ver or ver == "NOASSERTION") else str(ver)
        if not name and not purl:
            continue
        out.append(_component_of(name, version, purl, _spdx_license(p)))
    return out


def _spdx_subject(doc: dict) -> Optional[str]:
    described = list(doc.get("documentDescribes") or [])
    if not described:
        for rel in doc.get("relationships") or []:
            if rel.get("relationshipType") == "DESCRIBES":
                described.append(rel.get("relatedSpdxElement"))
    if not described:
        return None
    by_id = {p.get("SPDXID"): p for p in doc.get("packages") or [] if isinstance(p, dict)}
    root = by_id.get(described[0])
    return _spdx_purl(root) if root else None


def parse_spdx(doc: dict, doc_id: str = "") -> ParsedDoc:
    notes: List[str] = []
    creators = (doc.get("creationInfo") or {}).get("creators") or []
    tool = _spdx_tool(creators)
    # The DESCRIBES root is the scan SUBJECT (an image / app), not a matchable
    # component — skip it even when it carries an oci/generic purl.
    described = set(doc.get("documentDescribes") or [])
    for rel in doc.get("relationships") or []:
        if rel.get("relationshipType") == "DESCRIBES":
            described.add(rel.get("relatedSpdxElement"))
    packages: List[Package] = []
    for p in doc.get("packages") or []:
        if not isinstance(p, dict):
            continue                                      # soft-fail on a malformed package row
        if p.get("SPDXID") in described:
            continue
        purl = _spdx_purl(p)
        ver = p.get("versionInfo")
        if not purl and (not ver or ver == "NOASSERTION"):
            continue                                      # unversioned / describe-only node
        if not purl:
            notes.append(f"spdx: package {p.get('name')!r} has no purl — skipped")
            continue
        pkg = parse_purl(purl)
        if pkg is None:
            notes.append(f"spdx: unparseable purl {purl!r}")
            continue
        # prefer the explicit versionInfo (carries rpm epoch the purl may omit)
        if ver and ver != "NOASSERTION" and ver != pkg.version and ":" in ver:
            pkg = replace(pkg, version=ver, source_version=ver)
        if pkg.origin in ("dpkg", "rpm", "apk") and not pkg.ecosystem:
            notes.append(f"spdx: low-fidelity-match (no ?distro=) for {purl!r}")
        packages.append(pkg)
    subject = _spdx_subject(doc)
    components = _spdx_components(doc, described)                     # full snapshot set (+ license)
    return ParsedDoc(lane="inventory", packages=packages, components=components,
                     subject_locator=subject, source_tool=tool, source_format="spdx", notes=notes)


# ═════════════════════════════════════════════════════════════════════════════
# B3 — NORMALIZE / ENRICH / OWN
#   FINDINGS lane enriches against MonitorCloud's OWN {osv, epss, kev, exploits}
#   bundle so an ingested CVE gets byte-identical KEV/EPSS to a native match, and
#   (on a CVE the feed knows) native-parity severity/CVSS — never the doc's word.
# ═════════════════════════════════════════════════════════════════════════════

# CycloneDX analysis.state values that SUPPRESS-but-TRACK (owner VEX outranks a
# scanner "exploitable"; the row is retained + counted, never a silent hole).
VEX_SUPPRESS = frozenset({"not_affected", "false_positive",
                          "resolved", "resolved_with_pedigree"})


def vex_suppressed(state: Optional[str]) -> bool:
    return bool(state) and state.lower().strip() in VEX_SUPPRESS


def build_cve_index(records: List[dict]) -> Dict[str, dict]:
    """Index the bundle's raw OSV records by CVE identity: ``{prefer_cve(rec): rec}``
    unioned with ``{alias: rec}`` so a finding keyed by any CVE/GHSA alias resolves
    to the authoritative record. First writer wins (stable). No change to OSVFeed
    (which is (eco,name)/purl-indexed, not CVE-indexed)."""
    # Records held in the hub's on-disk index (engine/cnapp_vulnstore) answer this table
    # themselves, with the same first-writer-wins rule, instead of a pass over every record.
    stored = getattr(records, "cve_index", None)
    if callable(stored):
        return stored()
    idx: Dict[str, dict] = {}
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        cve = prefer_cve(rec)
        if cve:
            idx.setdefault(cve, rec)
        for a in [rec.get("id")] + list(rec.get("aliases", []) or []):
            if a:
                idx.setdefault(str(a).upper(), rec)
    return idx


def _finding_package(f: IngestedFinding) -> Package:
    """A minimal Package carrying only the fields enrich_match reads
    (name/version/ecosystem); origin/arch/source are irrelevant to enrichment."""
    return Package(name=f.package, version=f.installed_version, arch="", source="",
                   source_version=f.installed_version, ecosystem=f.ecosystem or "",
                   purl=f.purl or "", origin="")


def enrich_finding(f: IngestedFinding, cve_index: Dict[str, dict],
                   epss, kev, exploits) -> EnrichedMatch:
    """FINDINGS lane → EnrichedMatch, reusing aws_sidescan.enrich_match UNCHANGED.
    cve_index HIT → native-parity severity/CVSS from the OSV record. MISS →
    synthesize a rec from the doc's band/score (display fallback only). Either way
    KEV/EPSS/exploit come solely from the shared bundle (single-source)."""
    pkg = _finding_package(f)
    rec = cve_index.get(f.cve) or cve_index.get(f.osv_id.upper() if f.osv_id else "")
    if rec is None:
        sev_list = ([{"score": f.cvss_base}] if f.cvss_base is not None else [])
        rec = {"id": f.osv_id or f.cve, "aliases": [f.cve],
               "database_specific": {"severity": f.severity},
               "severity": sev_list}
    return enrich_match(rec, pkg, f.fixed_version, epss, kev, exploits)


# ── ownership resolver (pure; nothing silently dropped) ──────────────────────
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}", re.IGNORECASE)
_ARN_ACCT_RE = re.compile(r"^arn:[^:]*:[^:]*:[^:]*:([0-9]{12}):")


def _digest_of(s: Optional[str]) -> Optional[str]:
    m = _DIGEST_RE.search(s or "")
    return m.group(0).lower() if m else None


def _kind_from_arn(arn: str) -> str:
    if ":ec2:" in arn and ":instance/" in arn:
        return "EC2Instance"
    if ":lambda:" in arn and ":function:" in arn:
        return "LambdaFunction"
    if ":ecr:" in arn and ":repository/" in arn:
        return "ECRImage"
    if _S3_ARN.match(arn):               # any partition: arn:aws-us-gov:s3::: is a bucket too
        return "S3Bucket"
    return "Unknown"


_S3_ARN = re.compile(r"^arn:[a-z0-9-]+:s3:")


def _image_repo_tag(s: Optional[str]) -> Optional[dict]:
    """Parse an image ref into {repo, tag}, preserving the FULL namespaced repo path
    (an ECR repositoryName may contain slashes, e.g. ``team/api``) — only the registry
    host and the tag are stripped, so it matches the native ECRImage node's
    ``repository`` prop for a namespaced repo."""
    if not s:
        return None
    s = re.sub(r"\s*\(.*\)\s*$", "", s).strip()          # strip Trivy " (debian 12)"
    if s.startswith("pkg:oci/"):
        body = s[len("pkg:oci/"):].split("?")[0].split("@")[0]
        return {"repo": body, "tag": None}
    body = s.split("@")[0]
    if "/" in body:                                      # drop a leading registry host
        head, rest = body.split("/", 1)
        if "." in head or ":" in head or head == "localhost":
            body = rest
    repo, tag = body, None
    last = body.rsplit("/", 1)[-1]
    if ":" in last:
        repo, tag = body.rsplit(":", 1)
    return {"repo": repo, "tag": tag}


def resolve_owner(graph, account: str, target_resource: Optional[str] = None,
                  subject_locator: Optional[str] = None) -> Tuple[str, str, str]:
    """Resolve an ingested doc to the graph node that OWNS its findings, returning
    ``(node_id, node_kind, mapping_status)``. Order: explicit target_resource, then
    the doc's subject locator. Image refs bind by immutable DIGEST first, then
    repo:tag. Unresolvable → a synthetic unmapped ECRImage node (flagged, never
    dropped — invariant I6). Raises ValueError on a cross-account ARN target."""
    candidates = [c for c in (target_resource, subject_locator) if c]

    # 1. explicit / subject ARN — exact graph node, else infer kind from the ARN.
    for c in candidates:
        if c.startswith("arn:"):
            m = _ARN_ACCT_RE.match(c)
            if m and account and m.group(1) != account:
                raise ValueError(f"cross-account target ARN {c} != account {account}")
            nd = graph.node(c)
            if nd:
                return c, nd["kind"], "resolved"
            return c, _kind_from_arn(c), "resolved"

    # 2. image by DIGEST (immutable) — join whatever node id the native scan built.
    for c in candidates:
        dig = _digest_of(c)
        if dig:
            for n in graph.nodes("ECRImage"):
                props = n.get("props") or {}
                if dig in n["id"].lower() or str(props.get("digest", "")).lower() == dig:
                    return n["id"], "ECRImage", "resolved"

    # 3. image by repo:tag.
    for c in candidates:
        ref = _image_repo_tag(c)
        if ref and ref.get("repo"):
            for n in graph.nodes("ECRImage"):
                props = n.get("props") or {}
                if props.get("repository") == ref["repo"] and (
                        not ref.get("tag") or f":{ref['tag']}" in n["id"]):
                    return n["id"], "ECRImage", "resolved"

    # 4. fallback: synthetic unmapped node (exploitability retained, no reach earned).
    key = _digest_of(" ".join(candidates)) or (candidates[0] if candidates else "unknown")
    return f"ingest:image:{key}", "ECRImage", "unmapped"


def emit_ingested_edges(graph, node_id: str, node_kind: str,
                        matches: List[EnrichedMatch], doc_id: str, tool: str) -> int:
    """Attach owned matches as HAS_VULN edges tagged ``ingest:<tool>`` provenance.
    MERGE-idempotent against native edges (aws_graph MERGE on (node, cve))."""
    return emit_node_vuln_edges(graph, node_id, node_kind, matches,
                                snapshot_id=f"ingest:{doc_id}",
                                scan_source=f"ingest:{tool}")


# ── SAST lane: own + emit ─────────────────────────────────────────────────────
_SAST_BAND_SCORE = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 40, "LOW": 15}


def sast_weakness_id(f: "SastFinding") -> str:
    """Stable, idempotent id for a code-weakness annotation node. Keyed by tool + rule
    + location + line so re-ingesting the same scan converges rather than duplicates,
    and two findings of the same rule at different lines stay distinct.

    An IaC result that names a MonitorCloud control (``iac_control``) is keyed on the control
    rather than the tool, so two engines reporting one control at one line converge."""
    control = getattr(f, "iac_control", "")
    if control:
        raw = "|".join(("iac", control, f.location, str(f.start_line or "")))
        return f"sast:iac:{control}:{_short_hash(raw)}"
    raw = "|".join((f.source_tool, f.rule_id, f.location, str(f.start_line or "")))
    return f"sast:{f.source_tool}:{f.rule_id}:{_short_hash(raw)}"


def pulled_weakness_id(issue, origin: str) -> str:
    """The weakness id of an issue PULLED from a scanner's API (P1.9). Keyed on the
    vendor's own issue key within its origin (connector and project) rather than on file
    and line, so an issue that moves lines when code above it changes stays one row and
    keeps its history, and a full re-sync can tell "no longer reported" from "moved"."""
    raw = "|".join(("pull", origin, str(issue.issue_key)))
    return f"sast:{issue.vendor}:{issue.rule_id}:{_short_hash(raw)}"


def _short_hash(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:12]


def sast_priority(f: "SastFinding", *, on_attack_path: bool, reaches_crown: bool,
                  reachable_from_internet: bool, code_reachable: Optional[bool] = None) -> int:
    """Rank a SAST finding on TWO reachability axes: the owning resource's reachability
    (is the host attacker-reachable) AND code reachability (did the tool prove the
    vulnerable code is actually invoked — ``code_reachable``). CVSS alone is noise; a
    weakness on a reachable node whose vulnerable path the app actually runs is what
    matters, and a proven-unreachable one is demoted below the band. Deterministic,
    0..100."""
    base = _SAST_BAND_SCORE.get((f.severity or "").upper(), 20)
    if f.cvss_base is not None:
        base = max(base, min(90, int(f.cvss_base * 9)))
    mult = 1.0
    if on_attack_path:
        mult += 0.4
    if reaches_crown:
        mult += 0.3
    if reachable_from_internet:
        mult += 0.2
    mult *= aws_reachability.code_reach_multiplier(code_reachable)
    return max(0, min(100, int(round(base * mult))))


def apply_sast_overlay(graph, rows: List[dict]) -> int:
    """READ-TIME overlay: materialize persisted SAST rows as ``CodeWeakness`` nodes +
    ``HAS_WEAKNESS`` edges on an already-rehydrated graph, WITHOUT mutating the stored
    ``graph_full`` (the pristine native seed). Mirrors aws_dspm.apply_dspm / aws_edr.
    Each row is ``StateStore._sast_row`` output. Returns the edge count. Suppressed rows
    and rows whose owning node is absent from the graph are skipped."""
    n = 0
    for r in rows:
        if r.get("suppressed"):
            continue
        node_id = r.get("node_id")
        if not node_id or graph.node(node_id) is None:
            continue
        wid = r.get("weakness_id") or ""
        cr = r.get("code_reachable")
        graph.add_node(wid, "CodeWeakness", rule_id=r.get("rule_id") or "",
                       rule_name=r.get("rule_name") or "", severity=r.get("severity") or "",
                       cwe=(r.get("cwe") or ""), location=r.get("location") or "",
                       start_line=int(r.get("start_line") or 0),
                       source_tool=r.get("source_tool") or "",
                       on_attack_path=bool(r.get("on_attack_path")),
                       code_reachable=(None if cr is None else bool(cr)),
                       priority_band=(r.get("priority_band") or ""))
        graph.add_edge(node_id, wid, "HAS_WEAKNESS", severity=r.get("severity") or "",
                       cwe=(r.get("cwe") or ""), rule_id=r.get("rule_id") or "",
                       scan_source=f"ingest:{r.get('source_tool') or ''}")
        n += 1
    return n


# ═════════════════════════════════════════════════════════════════════════════
# B5 — REACHABILITY RE-RUN (rank by ACTUAL attack-path reachability, not CVSS)
#   Rebuild the graph from stored graph_full, emit the ingested HAS_VULN edges,
#   then RE-RUN the native enumerate_paths with the same pure predicates. A
#   membership check on the STORED paths would structurally miss the path an
#   ingested KEV newly reveals — so we re-run and reuse the whole scoring stack.
# ═════════════════════════════════════════════════════════════════════════════
from engine.aws_graph import SecurityGraph                        # noqa: E402  (kept near use)
from engine import aws_correlate                                       # noqa: E402
from engine import aws_deepplane                                       # noqa: E402


def _exploitability_only_score(m: EnrichedMatch) -> int:
    """A CVE that reaches NO attack path is ranked by intrinsic exploitability
    ONLY, capped well below the reachability bands so an isolated high-CVSS CVE
    ranks among the noise (THE thesis: reachability outranks CVSS)."""
    if m.kev:
        return 45                                          # MEDIUM — notable but not reachable
    if str(m.exploit_available or "").upper() == "YES":
        return 40
    if isinstance(m.epss, (int, float)) and m.epss >= aws_deepplane.EPSS_HIGH:
        return 35
    c = m.cvss_base or 0.0
    return 30 if c >= 9 else 25 if c >= 7 else 15 if c >= 4 else 8


def _ingest_predicates(g):
    admin_id = next((n["id"] for n in g.nodes("AdminCapability")), None)
    crown_ids = aws_correlate.crown_nodes(g)
    threatened = {e["dst"] for e in g.edges("THREAT_ON")}
    is_uncond = (lambda e: not e["props"].get("conditioned")
                 and not e["props"].get("has_condition"))
    return admin_id, crown_ids, is_uncond, (lambda nid: nid in threatened)


def compute_reachability_verdicts(graph_dict: Optional[dict], owned: List[dict]
                                  ) -> Tuple[Dict[Tuple[str, str], dict], "SecurityGraph"]:
    """Rebuild ``graph_dict`` → emit each non-suppressed owned match as a HAS_VULN
    edge → re-run ``enumerate_paths`` → per-(node,cve) reachability verdict.

    ``owned`` items: ``{"node_id","node_kind","match":EnrichedMatch,"suppressed":bool,
    "tool":str,"doc_id":str}``. Returns ``({(node_id,cve): verdict}, graph)``. When
    the graph has no ``internet`` node (no scan yet), verdicts collapse to an
    exploitability-only band (reachability unknown, surfaced honestly)."""
    g = SecurityGraph.from_dict(graph_dict or {})
    for o in owned:
        if not o.get("suppressed"):
            emit_ingested_edges(g, o["node_id"], o["node_kind"], [o["match"]],
                                o.get("doc_id", ""), o.get("tool", ""))

    paths: List = []
    reach_internet: set = set()
    if g.node("internet") is not None:
        admin_id, crown_ids, is_uncond, node_has_threat = _ingest_predicates(g)
        paths = aws_correlate.enumerate_paths(
            g, {"internet"}, admin_id, crown_ids, is_uncond,
            aws_deepplane.is_exploitable, node_has_threat)
        reach_internet = set(g.reachable("internet", aws_correlate.E_PATH,
                                         max_hops=64).keys())

    from collections import defaultdict
    node_paths: Dict[str, list] = defaultdict(list)
    for p in paths:
        for nid in p.nodes:
            node_paths[nid].append(p)
    # Reverse RUNS_IMAGE: an ECRImage is never itself a path hop, but the workload
    # that RUNS_IMAGE it inherits the image's HAS_VULN exploit signal (mirrors
    # aws_correlate._iter_vuln_edges). So a CVE owned BY an image is on-path iff any
    # workload running that image is on-path.
    img_runners: Dict[str, list] = defaultdict(list)
    for e in g.edges("RUNS_IMAGE"):
        img_runners[e["dst"]].append(e["src"])

    verdicts: Dict[Tuple[str, str], dict] = {}
    for o in owned:
        m = o["match"]
        key = (o["node_id"], m.cve)
        if key in verdicts:
            continue
        # A VEX-suppressed CVE emitted no edge and must never earn reachability —
        # it is retained + counted but ranked off-path (invariant I11), even when a
        # non-suppressed sibling CVE (or an admin path) puts its owning node on a path.
        if o.get("suppressed"):
            ps: list = []
        else:
            attribution = [o["node_id"]] + img_runners.get(o["node_id"], [])
            seen_p, ps = set(), []
            for n in attribution:
                for p in node_paths.get(n, []):
                    if id(p) not in seen_p:
                        seen_p.add(id(p))
                        ps.append(p)
        term_kinds = sorted({p.terminal_kind for p in ps})
        if ps:
            best = max(ps, key=lambda p: p.score)
            score = int(best.score)
            driving = " -> ".join(best.nodes)
        else:
            score = _exploitability_only_score(m)
            driving = None
        verdicts[key] = {
            "on_attack_path": bool(ps),
            "reaches_crown": "data" in term_kinds,
            "terminal_kinds": term_kinds,
            "reachable_from_internet": o["node_id"] in reach_internet,
            "priority_score": score,
            "priority_band": aws_correlate._severity(score),
            "driving_path": driving,
            "suppressed": bool(o.get("suppressed")),
        }
    return verdicts, g


def compute_sast_verdicts(graph_dict: Optional[dict], owned_sast: List[dict]
                          ) -> Dict[Tuple[str, str], dict]:
    """Rank owned SAST findings by severity amplified by the OWNING NODE's reachability.

    ``owned_sast`` items: ``{"node_id","weakness_id","finding":SastFinding}``. A SAST
    weakness is a graph ANNOTATION (HAS_WEAKNESS, never in E_PATH), so it adds no edge
    and invents no path. Unlike a CVE it carries no CVSS-vs-exploit question; the weakness
    IS the exploit on the node it sits on. So reachability is read as plain graph
    REACHABILITY (not enumerate_paths, which needs a pre-existing exploit edge to traverse
    a workload): a node is internet-reachable if it sits downstream of ``internet`` over
    E_PATH edges, and reaches crown if a crown datastore sits downstream of IT.
    ``on_attack_path`` means both — the weakness would complete an internet-to-crown chain.
    Returns ``{(node_id, weakness_id): verdict}``."""
    g = SecurityGraph.from_dict(graph_dict or {})
    reach_internet: set = set()
    crown_ids: set = set()
    if g.node("internet") is not None:
        reach_internet = set(g.reachable("internet", aws_correlate.E_PATH, max_hops=64).keys())
    for n in g.nodes():
        props = n.get("props") or {}
        if n["kind"] in aws_correlate.CROWN_DATASTORE_KINDS or props.get("crown_jewel"):
            crown_ids.add(n["id"])

    # An ECRImage is never a path hop; the workload that RUNS_IMAGE it carries the
    # signal. So a weakness owned BY an image inherits the reachability of any runner.
    from collections import defaultdict
    img_runners: Dict[str, list] = defaultdict(list)
    for e in g.edges("RUNS_IMAGE"):
        img_runners[e["dst"]].append(e["src"])

    # Memoize forward "reaches a crown datastore" per node (bounded BFS over E_PATH).
    crown_cache: Dict[str, bool] = {}

    def _reaches_crown(nid: str) -> bool:
        if nid not in crown_cache:
            fwd = g.reachable(nid, aws_correlate.E_PATH, max_hops=64)
            crown_cache[nid] = any(c in fwd for c in crown_ids)
        return crown_cache[nid]

    out: Dict[Tuple[str, str], dict] = {}
    for o in owned_sast:
        f = o["finding"]
        attribution = [o["node_id"]] + img_runners.get(o["node_id"], [])
        from_internet = any(n in reach_internet for n in attribution)
        reaches_crown = any(_reaches_crown(n) for n in attribution)
        on_path = from_internet and reaches_crown
        score = sast_priority(f, on_attack_path=on_path, reaches_crown=reaches_crown,
                              reachable_from_internet=from_internet,
                              code_reachable=f.code_reachable)
        out[(o["node_id"], o["weakness_id"])] = {
            "on_attack_path": on_path,
            "reaches_crown": reaches_crown,
            "reachable_from_internet": from_internet,
            "priority_score": score,
            "priority_band": aws_correlate._severity(score),
        }
    return out


def diff_reachability(old_rows: List[dict], verdicts: Dict[Tuple[str, str], dict]
                      ) -> Tuple[List[dict], List[dict]]:
    """Compare a prior verdict snapshot to the fresh one → the per-CVE deltas that
    drive the drift digest's ``newly_on_path`` signal (a newly-REACHABLE KEV) and
    its inverse. ``old_rows`` are stored ``ingested_vulns`` dicts."""
    old = {(r["node_id"], r["cve"]): r for r in old_rows}
    became_reachable, became_unreachable = [], []
    for (node, cve), v in verdicts.items():
        # A suppressed CVE is never a reachability signal (I11) — compute_reachability_verdicts
        # already forces it off-path, but guard here too so a stale prior row can't leak it.
        if v.get("suppressed") or old.get((node, cve), {}).get("suppressed"):
            continue
        was = bool(old.get((node, cve), {}).get("on_attack_path"))
        now = bool(v.get("on_attack_path"))
        item = {"node_id": node, "cve": cve, **v}
        if now and not was:
            became_reachable.append(item)
        elif was and not now:
            became_unreachable.append(item)
    return became_reachable, became_unreachable
