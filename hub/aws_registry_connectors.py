#!/usr/bin/env python3
"""aws_registry_connectors.py — operator-declared NON-AWS registry connectors (Batch 6 · R2).

A registry connector tells MonitorCloud *which* non-AWS OCI registry to pull from and *where its
pull credential lives* — never the credential itself. It resolves a connector's ``secret_ref``
(``secretsmanager://`` / ``ssm://``, the SAME scheme cnapp_connectors/cnapp_onboarding use) to a
transient plaintext and shapes it into the ``creds`` dict ``aws_registry_oci`` consumes. That's the
whole job: NO network primitive lives here (the pull's egress stays in ``aws_layer_fetch``), so this
module is a pure, offline-testable leaf.

One deliberate finding from scoping: GHCR, Docker Hub, Harbor, AND Azure ACR — in BOTH ACR's admin
and service-principal modes (``docker login <registry> -u <sp-client-id> -p <sp-secret>`` works
verbatim) — all authenticate through the SAME standard Docker Registry v2 Bearer-realm dance already
implemented in ``aws_registry_oci.obtain_bearer``. So there is NO per-registry network auth adapter
to write; the only registry-specific knowledge is the well-known API host for the friendly types
(``ghcr.io`` / ``registry-1.docker.io``) and how the operator's credential maps to Basic vs a
supplied Bearer.

P0.7 extends the same finding to Google Artifact Registry, Quay, JFrog Artifactory, Sonatype Nexus
and Mirantis MSR/DTR: each is the same dance, and what differs — host rules, accepted usernames,
where ``/v2/`` and the catalog live, whether a catalog exists at all, where the token realm may be —
is data in ``aws_registry_kinds``. A connector may also DISCOVER repositories through
``/v2/_catalog`` and filter discovered repositories and enumerated tags with include/exclude
patterns. Every way enumeration can fall short (a refused, missing, truncated or empty catalog, a
tag listing that failed, a credential that could not be read) is recorded as a GAP beside the
results, so a scan that saw nothing is never presented as a registry with nothing in it.

CHARTER: read-only (a pull never mutates the registry), config-driven (no hardcoded FOREIGN egress
host — the friendly-type default hosts are passed IN as the per-call allowlist, they are not an
egress primitive), secret-as-a-ref-only (plaintext resolved transiently at pull time, never
persisted/returned — :func:`mask_connector` drops the ref to a ``secret_configured`` bool).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from engine import aws_registry_oci as OCI
from hub import aws_registry_kinds as K
from hub.cnapp_onboarding import _RESOLVABLE_SCHEMES, SecretReader

REGISTRY_TYPES = K.KINDS
# Friendly-type → well-known Registry v2 API host (ghcr / dockerhub / quay). The other kinds are
# operator-hosted or regional, so the host is REQUIRED in config. These are allowlist inputs, never
# an egress literal — the sole egress file (aws_layer_fetch) has no foreign host.
_DEFAULT_HOSTS = {k: p.default_host for k, p in K.PROFILES.items() if p.default_host}
_AUTH_MODES = ("anonymous", "basic", "token")
MAX_REPOSITORIES_CAP = 1000


class RegistryConnectorError(Exception):
    """A registry-connector config is malformed — raised at the CONFIG boundary (parse), never
    mid-pull, so a bad connector is rejected on load rather than silently pulling with no/bad auth."""


@dataclass(frozen=True)
class RegistryConnector:
    """A declared non-AWS registry. ``images`` are explicit refs to scan now (repo[:tag|@digest]);
    ``repositories`` are repos to ENUMERATE (R3). ``secret_ref`` is a resolvable ref, never a
    secret. ``username`` is non-secret (a Docker ID / GitHub user / robot name / SP client-id)."""
    connector_id: str
    type: str                                    # one of REGISTRY_TYPES
    host: str
    name: str = ""
    enabled: bool = False                        # safe-by-default: disabled connectors never pull
    auth: str = "anonymous"                      # anonymous | basic | token
    username: Optional[str] = None               # non-secret Basic username (None for token/anon)
    secret_ref: Optional[str] = None             # secretsmanager:// | ssm:// (never plaintext)
    images: List[str] = field(default_factory=list)
    repositories: List[str] = field(default_factory=list)
    newest_n: int = 5                            # per-repo enumeration bound (R3)
    max_image_bytes: Optional[int] = None
    insecure_skip_scan: bool = False             # reserved; never loosens TLS
    config: Dict = field(default_factory=dict)   # non-secret extras
    # The ONE workspace this registry belongs to (review R-28). It is operator config, so the
    # binding is a field of the entry, not a table: None is a legacy, pre-tenancy entry and the
    # hub treats it as ws-default, exactly as an unbound account or delivery connector. Only a
    # member of that workspace (or a platform superadmin) may list it, read its images or
    # trigger its pull.
    workspace_id: Optional[str] = None
    # ── P0.7 ──
    discover: bool = False                       # enumerate repositories through /v2/_catalog
    max_repositories: int = 100                  # discovery bound; reaching it is a recorded gap
    layout: str = ""                             # artifactory / nexus access method
    api_base: str = ""                           # path before /v2/ for tags, manifests, blobs
    catalog_base: str = ""                       # path before /v2/_catalog
    repo_prefix: str = ""                        # configured repos carry it; catalog names get it
    realm_hosts: Optional[Tuple[str, ...]] = None  # where a token realm may be (None: learned)
    patterns: K.RepoPatterns = field(default_factory=K.RepoPatterns)
    # v57: how often the worker scans it, in hours; 0 is "only when someone asks". A
    # hub-config entry that does not say is 0, so a registry declared before this setting
    # existed is never pulled on its own.
    scan_interval_hours: int = 0


#: The longest scan interval (a week).
MAX_SCAN_INTERVAL_HOURS = 168


def default_host(type_: str) -> str:
    return _DEFAULT_HOSTS.get(K.canonical(type_), "")


def _str_list(d: Dict, key: str) -> List[str]:
    v = d.get(key)
    if v is None:
        return []
    if not isinstance(v, list):
        raise RegistryConnectorError(f"{key} must be a list")
    return [str(x) for x in v if str(x).strip()]


def parse_connector(d: Dict) -> RegistryConnector:
    """CONFIG-boundary parse+validate. Raises RegistryConnectorError on anything malformed so a bad
    connector never reaches a pull. Fills the well-known host for ghcr/dockerhub/quay; requires an
    explicit host for the others; requires a ``secret_ref`` when auth is basic/token; applies the
    kind's rules (``aws_registry_kinds``) and compiles the include/exclude patterns."""
    try:
        return _parse_connector(d)
    except K.KindConfigError as e:
        raise RegistryConnectorError(str(e)) from None


def _parse_connector(d: Dict) -> RegistryConnector:
    if not isinstance(d, dict):
        raise RegistryConnectorError("connector must be an object")
    cid = str(d.get("connector_id") or d.get("id") or "").strip()
    if not cid:
        raise RegistryConnectorError("connector_id is required")
    rtype = K.canonical(d.get("type") or "generic")
    if rtype not in REGISTRY_TYPES:
        raise RegistryConnectorError(f"unknown registry type {rtype!r} (one of {REGISTRY_TYPES})")
    prof = K.PROFILES[rtype]
    host = str(d.get("host") or prof.default_host or "").strip().lower()
    if not host:
        raise RegistryConnectorError(f"host is required for type {rtype!r}")
    if "://" in host or "/" in host:
        raise RegistryConnectorError("host must be a bare registry host[:port], no scheme/path")
    K.check_host(prof, host)
    auth = str(d.get("auth") or ("basic" if (d.get("secret_ref") and d.get("username"))
                                 else ("token" if d.get("secret_ref") else "anonymous"))).lower()
    if auth not in _AUTH_MODES:
        raise RegistryConnectorError(f"unknown auth mode {auth!r} (one of {_AUTH_MODES})")
    secret_ref = d.get("secret_ref")
    if secret_ref is not None:
        secret_ref = str(secret_ref)
        if not secret_ref.startswith(_RESOLVABLE_SCHEMES):
            raise RegistryConnectorError(
                f"secret_ref must be a resolvable {_RESOLVABLE_SCHEMES} reference")
    if auth in ("basic", "token") and not secret_ref:
        raise RegistryConnectorError(f"auth {auth!r} requires a secret_ref")
    username = d.get("username")
    if auth == "basic" and not username:
        raise RegistryConnectorError("basic auth requires a username")
    K.check_auth(prof, auth, username)
    config = d.get("config")
    if config is None:
        config = {}
    if not isinstance(config, dict):
        raise RegistryConnectorError("config must be an object")
    layout = K.resolve_layout(prof, config)
    realm_hosts = K.realm_hosts_for(prof, host, config)
    images = _str_list(d, "images")
    repositories = _str_list(d, "repositories")
    for repo in repositories:
        K.check_repository(prof, layout, repo, "repositories entry")
    for img in images:
        img_host, img_repo, _ = OCI.parse_ref(_qualify(host, img))
        if img_host == host:                     # an off-host ref is refused at scan time instead
            K.check_repository(prof, layout, img_repo, "images entry")
    try:
        newest_n = max(1, int(d.get("newest_n", 5)))
    except (TypeError, ValueError):
        raise RegistryConnectorError("newest_n must be an integer")
    mib = d.get("max_image_bytes")
    if mib is not None:
        try:
            mib = int(mib)
        except (TypeError, ValueError):
            raise RegistryConnectorError("max_image_bytes must be an integer")
    discover = d.get("discover", False)
    if not isinstance(discover, bool):
        raise RegistryConnectorError("discover must be true or false")
    if discover:
        why = K.discovery_refusal(prof, layout)
        if why:
            raise RegistryConnectorError(f"discover is not available for {prof.label}: {why}")
    try:
        max_repos = int(d.get("max_repositories", 100))
    except (TypeError, ValueError):
        raise RegistryConnectorError("max_repositories must be an integer")
    if not 1 <= max_repos <= MAX_REPOSITORIES_CAP:
        raise RegistryConnectorError(f"max_repositories must be 1..{MAX_REPOSITORIES_CAP}")
    patterns = K.compile_patterns(d)
    if patterns.filters_repositories() and not discover:
        raise RegistryConnectorError(
            "include/exclude.repositories filter DISCOVERED repositories — set discover: true "
            "(configured repositories are scanned as listed)")
    if patterns.filters_tags() and not (discover or repositories):
        raise RegistryConnectorError(
            "include/exclude.tags filter enumerated tags, and there is nothing to enumerate — "
            "set discover or repositories (explicit images are never filtered)")
    for repo in repositories:
        hit = patterns.excluding_repository(repo)
        if hit is not None:
            raise RegistryConnectorError(
                f"repositories entry {repo!r} is excluded by exclude.repositories pattern "
                f"{hit} — remove one or the other")
    every = d.get("scan_interval_hours", 0)
    if isinstance(every, bool) or not isinstance(every, int) \
            or not 0 <= every <= MAX_SCAN_INTERVAL_HOURS:
        raise RegistryConnectorError(f"scan_interval_hours must be 0 (only when asked) or "
                                     f"1..{MAX_SCAN_INTERVAL_HOURS}")
    ws = d.get("workspace_id")
    if ws is not None:
        if not isinstance(ws, str) or not ws.strip():
            # A malformed binding is refused, never widened to "everyone": the entry is dropped.
            raise RegistryConnectorError("workspace_id must be a non-empty string")
        ws = ws.strip()
    return RegistryConnector(
        connector_id=cid, type=rtype, host=host, name=str(d.get("name") or cid),
        enabled=bool(d.get("enabled", False)), auth=auth,
        username=(str(username) if username is not None else None),
        secret_ref=secret_ref, images=images, repositories=repositories,
        newest_n=newest_n, max_image_bytes=mib,
        insecure_skip_scan=bool(d.get("insecure_skip_scan", False)),
        config=dict(config), workspace_id=ws,
        discover=discover, max_repositories=max_repos, layout=layout.name,
        api_base=layout.api_base, catalog_base=layout.catalog_base,
        repo_prefix=layout.repo_prefix, realm_hosts=realm_hosts, patterns=patterns,
        scan_interval_hours=every)


def _rejection(index: int, entry, error: str) -> Dict:
    """What a dropped entry can safely say about itself: enough to show the operator WHICH
    connector is not scanning and WHY, and the workspace binding that decides who may see that."""
    e = entry if isinstance(entry, dict) else {}
    ws = e.get("workspace_id")
    binding_ok = ws is None or (isinstance(ws, str) and bool(ws.strip()))
    return {"index": index,
            "connector_id": str(e.get("connector_id") or e.get("id") or "").strip()[:128],
            "type": str(e.get("type") or "")[:64], "host": str(e.get("host") or "")[:255],
            "workspace_id": (ws.strip() if binding_ok and ws is not None else None),
            "binding_ok": binding_ok, "error": error}


def load_connectors(raw, *, rejected: Optional[List[Dict]] = None) -> List[RegistryConnector]:
    """Parse a list (or ``{"registries": [...]}``) of connector dicts, skipping malformed ones
    fail-SAFE (a bad entry is dropped, not fatal — mirrors _load_controls/_load_policies). A
    dropped entry never pulls; when ``rejected`` is given, each drop is appended to it with its
    config error, so the service can show the operator why a connector is not scanning."""
    if isinstance(raw, dict):
        raw = raw.get("registries") or raw.get("connectors") or []
    out: List[RegistryConnector] = []
    seen: set = set()
    for i, entry in enumerate(raw or []):
        try:
            rc = parse_connector(entry)
        except (RegistryConnectorError, TypeError, ValueError) as e:
            if rejected is not None:
                rejected.append(_rejection(i, entry, str(e)))
            continue
        if rc.connector_id in seen:
            if rejected is not None:
                rejected.append(_rejection(i, entry, f"duplicate connector_id "
                                                     f"{rc.connector_id!r}: the first definition is used"))
            continue
        seen.add(rc.connector_id)
        out.append(rc)
    return out


def _qualify(host: str, image: str) -> str:
    img = (image or "").strip()
    if img.startswith(host + "/"):
        return img
    path = img.split("@", 1)[0]                   # drop a digest before host detection
    if "/" in path:
        first = path.split("/", 1)[0]
        if "." in first or ":" in first or first == "localhost":
            return img                           # already registry-qualified (host in the first segment)
    return f"{host}/{img}"


def qualify_ref(rc: RegistryConnector, image: str) -> str:
    """Host-qualify an image ref so ``aws_registry_oci.parse_ref`` resolves it to THIS registry (a
    bare ``team/app:1.0`` — or a single-segment ``backend:prod`` — would otherwise be read as Docker
    Hub, sending THIS connector's credential to a third party). Idempotent if already qualified.

    The tag/digest MUST be stripped before host detection: a registry host is the first path segment
    ONLY when there is a ``/`` and that segment looks like a host (``.``/``:``/``localhost``). A
    single-segment ``backend:prod`` has a tag colon, NOT a ``host:port`` colon — it is NOT qualified."""
    return _qualify(rc.host, image)


def image_refs(rc: RegistryConnector) -> List[str]:
    """The explicit, host-qualified image refs this connector scans directly (R1/R2)."""
    return [qualify_ref(rc, i) for i in rc.images]


def resolve_creds(rc: RegistryConnector, *, secret_reader: SecretReader) -> Optional[dict]:
    """Shape the connector's credential into the ``creds`` dict ``aws_registry_oci`` consumes,
    resolving the ``secret_ref`` TRANSIENTLY via the injected reader (plaintext never persisted).
      * anonymous → None (public pull)
      * basic     → {"username": <non-secret>, "password": <resolved secret>}
      * token     → {"bearer": <resolved secret>}   (a pre-minted registry Bearer/PAT-as-token)
    Raises RegistryConnectorError if a required secret is missing/empty, or (GAR) is not the shape
    its username promises (fail-closed — never a silent anonymous fallthrough that could pull the
    wrong/no image, and never a wrong secret sent to the registry)."""
    if rc.auth == "anonymous":
        return None
    if not rc.secret_ref:
        raise RegistryConnectorError(f"{rc.connector_id}: auth {rc.auth!r} requires a secret_ref")
    secret = secret_reader(rc.secret_ref)
    if not secret:
        raise RegistryConnectorError(f"{rc.connector_id}: secret_ref resolved empty")
    if rc.auth == "token":
        return {"bearer": str(secret)}
    if not rc.username:
        raise RegistryConnectorError(f"{rc.connector_id}: basic auth requires a username")
    try:
        K.check_secret(K.profile(rc.type), rc.username, str(secret))
    except K.KindConfigError as e:
        raise RegistryConnectorError(f"{rc.connector_id}: {e}") from None
    return {"username": rc.username, "password": str(secret)}


def _severity_counts(res) -> Dict[str, int]:
    """CRITICAL/HIGH/total CVE counts from a SideScanResult (or zeros if the scan was not ok),
    and how many are known exploited (``EnrichedMatch.kev``, from the CISA KEV catalog in the
    vulnerability bundle) or have a public exploit (``exploit_available == "YES"``)."""
    crit = high = total = kev = exploit = 0
    for m in (getattr(res, "vulns", None) or []):
        total += 1
        s = (getattr(m, "severity", "") or "").upper()
        if s == "CRITICAL":
            crit += 1
        elif s == "HIGH":
            high += 1
        kev += int(getattr(m, "kev", False) is True)
        exploit += int(getattr(m, "exploit_available", None) == "YES")
    return {"vuln_count": total, "critical": crit, "high": high, "kev": kev,
            "exploit_available": exploit}


#: The most vulnerabilities and fix rows an image row keeps; past either it says it was cut.
TOP_VULNS = 20
TOP_FIXES = 20
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def vuln_record(m) -> Dict:
    """One ``aws_sidescan.EnrichedMatch`` as an image row keeps it: the CVE, its severity,
    whether it is known exploited or has a public exploit, its EPSS, and the package's
    installed and fixed versions as the advisory states them."""
    return {"id": getattr(m, "cve", None) or getattr(m, "osv_id", None),
            "severity": (getattr(m, "severity", "") or "").upper() or None,
            "kev": getattr(m, "kev", False) is True,
            "exploit_available": getattr(m, "exploit_available", None),
            "epss": getattr(m, "epss", None),
            "package": getattr(m, "package", None),
            "installed": getattr(m, "installed_version", None),
            "fixed": getattr(m, "fixed_version", None)}


def _vuln_rank(v: Dict):
    return (not v["kev"], v["exploit_available"] != "YES",
            _SEV_RANK.get(v["severity"] or "", 9), -(v["epss"] or 0.0), str(v["id"]))


def top_vulns(res) -> Dict:
    """The image's vulnerabilities, known exploited first, then a public exploit, then
    severity and EPSS; cut at ``TOP_VULNS`` with the cut declared."""
    rows = sorted((vuln_record(m) for m in (getattr(res, "vulns", None) or [])), key=_vuln_rank)
    return {"top_vulns": rows[:TOP_VULNS], "top_vulns_total": len(rows),
            "top_vulns_truncated": len(rows) > TOP_VULNS}


def fix_guidance(res) -> Dict:
    """Per vulnerable package: the installed version, every fixed version the advisories
    name (versions are listed, not compared: which one fixes all of them is the package's
    own versioning, not decided here), and how many of its CVEs are critical, high or known
    exploited. A package with a CVE no advisory gives a fix for says so (``unfixed``)."""
    pk: Dict[tuple, Dict] = {}
    for m in (getattr(res, "vulns", None) or []):
        v = vuln_record(m)
        key = (v["package"], v["installed"])
        r = pk.setdefault(key, {"package": v["package"], "installed": v["installed"],
                                "fixed_versions": set(), "cves": 0, "critical": 0, "high": 0,
                                "kev": 0, "unfixed": 0})
        r["cves"] += 1
        r["critical"] += int(v["severity"] == "CRITICAL")
        r["high"] += int(v["severity"] == "HIGH")
        r["kev"] += int(v["kev"])
        if v["fixed"]:
            r["fixed_versions"].add(v["fixed"])
        else:
            r["unfixed"] += 1
    rows = [{**r, "fixed_versions": sorted(r["fixed_versions"])} for r in pk.values()]
    rows.sort(key=lambda r: (-r["kev"], -r["critical"], -r["high"], -r["cves"], str(r["package"])))
    return {"fixes": rows[:TOP_FIXES], "fixes_total": len(rows),
            "fixes_truncated": len(rows) > TOP_FIXES}


def _image_uri(node_id: str) -> str:
    """The image's repository URI from its node id: the digest after ``@``, or a tag after the
    LAST segment's colon, is dropped — a ``host:port`` colon is part of the URI."""
    if "@" in node_id:
        return node_id.split("@", 1)[0]
    head, _, last = node_id.rpartition("/")
    if head and ":" in last:
        return f"{head}/{last.rsplit(':', 1)[0]}"
    return node_id


def registry_image_view(rc: RegistryConnector, ref: str, result,
                        index_digest: Optional[str] = None) -> Dict:
    """Shape one pulled OCI image (a ``aws_registry_sbom.RegistryImageResult``) into the SAME
    image-row dict the ECR ``list_registry_images`` returns, so ``SupplyChain.tsx`` renders it with
    zero UI change. ``deployed`` is always False (a non-AWS registry image has no in-account
    RUNS_IMAGE edge — it is registry-only by definition); ``scan_source`` is ``oci-sidescan:<type>``
    so the provenance chip reads honestly. CVE counts come straight off the SideScanResult."""
    scanned = getattr(result, "result", None)
    counts = _severity_counts(scanned)
    return {
        "connector_id": rc.connector_id, "registry_type": rc.type, "host": rc.host,
        "node_id": result.node_id, "repository": _repo_of(ref, rc.host),
        "image_uri": _image_uri(result.node_id),
        "digest": result.digest, "tags": list(result.tags),
        # the manifest list this image was resolved from, when it was one: a running
        # container's imageID usually names that digest, not the platform image's
        "index_digest": index_digest,
        "ok": result.ok, "note": result.note,
        "deployed": False, "scan_sources": [f"oci-sidescan:{rc.type}"] if result.ok else [],
        "components": len(result.components),
        "subject_key": (result.doc_id or result.node_id),
        **counts,
        # what to do about it: the worst CVEs, and per package the fixed versions
        **(top_vulns(scanned) if result.ok else {}),
        **(fix_guidance(scanned) if result.ok else {}),
    }


def _repo_of(ref: str, host: str) -> str:
    """The bare repository path of a host-qualified ref (strip host + tag/digest)."""
    body = ref[len(host) + 1:] if ref.startswith(host + "/") else ref
    for sep in ("@", ":"):
        if sep in body.rsplit("/", 1)[-1]:
            body = body.rsplit(sep, 1)[0]
    return body


def _gap(gaps: List[Dict], rc: RegistryConnector, stage: str, target: str, reason: str) -> None:
    gaps.append({"connector_id": rc.connector_id, "stage": stage, "target": target,
                 "reason": reason})


def scan_connector(rc: RegistryConnector, *, request, blob_get, secret_reader: SecretReader,
                   feed, epss, kev, exploits=frozenset(),
                   notes: Optional[List[str]] = None, gaps: Optional[List[Dict]] = None,
                   stats: Optional[Dict] = None,
                   index_digests: Optional[Dict[str, str]] = None) -> List:
    """Impure BOUNDARY (all egress via the injected ``request`` / ``blob_get`` seams from
    ``aws_layer_fetch``; the credential via the injected ``secret_reader``). Resolve creds
    transiently, enumerate targets — explicit ``images``, the ``repositories`` listed, and (with
    ``discover``) the catalog's repositories kept by the repository patterns — take each
    repository's tags kept by the tag patterns, newest ``newest_n`` first, and pull+scan each image
    through ``aws_registry_oci.scan_oci_image`` (which reuses the shared rootfs/OSV engine).
    Returns a list of ``(ref, RegistryImageResult)``.

    ``gaps`` receives one ``{connector_id, stage, target, reason}`` per place enumeration fell
    short (stage ``credential`` / ``catalog`` / ``tags``); ``stats`` receives the enumeration
    counts and the include patterns that matched nothing.

    SAFE-BY-DEFAULT: a disabled connector scans nothing. Never raises — a creds/enumeration/pull
    failure is a note + a gap or an ``ok=False`` result, never a partial or a crash mid-sweep."""
    n = notes if notes is not None else []
    g = gaps if gaps is not None else []
    st = stats if stats is not None else {}
    if not rc.enabled:
        return []
    try:
        creds = resolve_creds(rc, secret_reader=secret_reader)
    except RegistryConnectorError as e:
        n.append(f"{rc.connector_id}: credential unavailable — {e}")
        _gap(g, rc, "credential", "", "the credential could not be resolved, so nothing was "
                                      "enumerated or pulled")
        return []
    except Exception:                                # a secret-store failure must never 500 the caller
        n.append(f"{rc.connector_id}: credential resolution failed (secret store error)")
        _gap(g, rc, "credential", "", "the secret store could not be read, so nothing was "
                                      "enumerated or pulled")
        return []

    prof = K.profile(rc.type)
    tally = K.PatternTally(rc.patterns)
    realm = set(rc.realm_hosts) if rc.realm_hosts is not None else None
    counts = {"repositories_discovered": 0, "repositories_filtered": 0, "tags_listed": 0,
              "tags_invalid": 0, "tags_filtered": 0}
    targets: List[str] = list(image_refs(rc))
    repos: List[str] = list(rc.repositories)

    if rc.discover:
        cat = OCI.enumerate_catalog(rc.host, creds, request=request, api_base=rc.catalog_base,
                                    scope=prof.catalog_scope, realm_hosts=realm,
                                    max_repositories=rc.max_repositories)
        if cat.gap:
            reason = cat.gap
            if cat.status in (401, 403) and prof.catalog_denied_hint:
                reason += f" — {prof.catalog_denied_hint}"
            _gap(g, rc, "catalog", "", reason)
            n.append(f"{rc.connector_id}: catalog incomplete — {reason}")
        counts["repositories_discovered"] = len(cat.items)
        for name in cat.items:
            full = rc.repo_prefix + name
            if not OCI.valid_repository(full):
                continue
            if not tally.keep_repository(full):
                counts["repositories_filtered"] += 1
            elif full not in repos:
                repos.append(full)
        if cat.items and counts["repositories_filtered"] == len(cat.items):
            n.append(f"{rc.connector_id}: the repository patterns kept none of the "
                     f"{len(cat.items)} discovered repositories")

    for repo in repos:
        try:
            bearer = OCI.obtain_bearer(rc.host, repo, creds, request=request, api_base=rc.api_base,
                                       realm_hosts=realm)
        except Exception as e:
            n.append(f"{rc.connector_id}: auth for {repo} failed — {e}")
            _gap(g, rc, "tags", repo, f"tags not listed: authentication failed ({e})")
            continue
        listing = OCI.list_tags_checked(rc.host, repo, bearer, request=request,
                                        api_base=rc.api_base,
                                        keep=lambda t, r=repo: tally.keep_tag(r, t))
        counts["tags_listed"] += listing.seen
        counts["tags_invalid"] += listing.invalid
        counts["tags_filtered"] += listing.filtered
        if listing.gap:
            _gap(g, rc, "tags", repo, listing.gap)
            n.append(f"{rc.connector_id}: tags of {repo} incomplete — {listing.gap}")
        elif not listing.items:
            n.append(f"{rc.connector_id}: no tags enumerated for {repo}"
                     + (f" ({listing.seen} listed, {listing.filtered} filtered out by patterns, "
                        f"{listing.invalid} invalid)" if listing.seen else " (the repository has no tags)"))
        targets += [f"{rc.host}/{repo}:{t}" for t in listing.items[:rc.newest_n]]

    unmatched = tally.unmatched()
    for u in unmatched:
        n.append(f"{rc.connector_id}: {u} matched none of the names it was tested against — "
                 f"patterns must match the WHOLE repository (or repository:tag); write .* for a "
                 f"substring")
    st.update(counts)
    st["unmatched_include"] = unmatched

    seen: set = set()
    out: List = []
    for ref in targets:
        if ref in seen:
            continue
        seen.add(ref)
        # HOST-CONSISTENCY GUARD (charter: the credential + the per-call allowlist must be the CONFIG
        # host). If a ref resolves to any host other than rc.host — a mis-qualification, or a
        # dotless/odd host string — REFUSE it rather than pull, so the connector's secret can never
        # travel to a third-party registry (e.g. a bare "backend:prod" mis-parsing to Docker Hub).
        parsed_host, _, _ = OCI.parse_ref(ref)
        if parsed_host != rc.host:
            n.append(f"{rc.connector_id}: refusing {ref} — resolves to {parsed_host!r}, "
                     f"not the connector host {rc.host!r}")
            continue
        res = OCI.scan_oci_image(ref, creds, request=request, blob_get=blob_get, feed=feed,
                                 epss=epss, kev=kev, exploits=exploits,
                                 max_image_bytes=rc.max_image_bytes, notes=n,
                                 api_base=rc.api_base, realm_hosts=realm,
                                 index_digests=index_digests)
        out.append((ref, res))
    return out


def mask_connector(rc: RegistryConnector) -> Dict:
    """API-safe view: the ``secret_ref`` is DROPPED to a ``secret_configured`` bool (never expose
    even the ref over the API), mirroring cnapp_connectors._mask_connector. The layout, discovery
    setting, realm pin and pattern sources are configuration, not secrets, and are shown."""
    return {
        "connector_id": rc.connector_id, "type": rc.type, "host": rc.host, "name": rc.name,
        "enabled": rc.enabled, "auth": rc.auth, "username": rc.username,
        "secret_configured": bool(rc.secret_ref),
        "images": list(rc.images), "repositories": list(rc.repositories),
        "newest_n": rc.newest_n, "max_image_bytes": rc.max_image_bytes,
        "discover": rc.discover, "max_repositories": rc.max_repositories,
        "layout": rc.layout, "api_base": rc.api_base,
        "realm_hosts": list(rc.realm_hosts) if rc.realm_hosts is not None else None,
        "patterns": rc.patterns.source(),
        "config": {k: v for k, v in rc.config.items() if k in ("layout", "repo_key",
                                                                 "repo_name", "realm_hosts")},
        "scan_interval_hours": rc.scan_interval_hours,
    }


def mask_rejection(r: Dict) -> Dict:
    """A connector the configuration rejected, shaped like :func:`mask_connector` (disabled, no
    images) with its ``config_error``, so the console lists it as not scanning and the API says
    why. Carries no secret: the entry's ``secret_ref`` is never read into it."""
    cid = r["connector_id"] or f"(entry {r['index']})"
    return {
        "connector_id": cid, "type": r["type"], "host": r["host"], "name": cid,
        "enabled": False, "auth": "", "username": None, "secret_configured": False,
        "images": [], "repositories": [], "newest_n": 0, "max_image_bytes": None,
        "config_error": r["error"],
    }
