#!/usr/bin/env python3
"""
aws_sidescan.py — Agentless workload side-scan core (CNAPP Phase 6, CWPP).

The Wiz/Orca-defining capability, as a PURE, dependency-free core: given a
read-only view of a workload's filesystem (a FilesystemExtractor — in production
backed by an EBS snapshot, in tests by an in-memory dict), inventory its OS
packages, match them against a vulnerability feed, and scan for on-disk secrets —
with NO agent on the instance. The resulting CVEs are emitted as `HAS_VULN` graph
edges shaped EXACTLY like Amazon Inspector's, so agentless findings feed the SAME
attack-path correlation (ATTACK-02) even when Inspector is not enabled.

Design invariants
-----------------
* **Pure** — stdlib only (no boto3, no DB driver, no kernel/mount). Every function
  is unit-testable with a hand-built ``DictExtractor`` + hand-built OSV/EPSS/KEV
  records. Raw block parsing is NOT faked — it lives behind the injected
  :class:`FilesystemExtractor` seam; the production impl is
  ``aws_sidescan_fs.DissectExtractor`` (ext4/XFS/LVM over the EBS block plane).
* **Fail-open** — a missing os-release / unreadable package DB / absent feed
  degrades to an empty result with a ``notes`` entry: NEVER a crash, NEVER a
  phantom finding, NEVER a false-clean PASS on a host we could not read.
* **Read-only & non-exfil** — secrets are reported by kind/path with only a
  first4…last4 preview; the scanner must never become a secret-exfil vector.
* **Feeds the graph unchanged** — the emitted edge props match
  ``aws_live_scanner._check_vuln`` (cve/severity/epss/kev/exploit_available/
  fix_available/finding_arn) so ``aws_correlate.is_exploitable`` works unchanged
  and MERGE-converges with any Inspector edge on the same (instance, cve).

Ecosystem-correct version comparison (dpkg/rpm/apk) is where correctness lives —
semver is WRONG for all three. See dpkg_vercmp / rpm_vercmp / apk_vercmp.
"""

from __future__ import annotations

import io
import json
import math
import re
import struct
import tarfile
from dataclasses import dataclass, field
from typing import (AbstractSet, Callable, Dict, Iterator, List, Mapping,
                    Optional, Protocol, Tuple)

from engine import aws_sidescan_bdb

EPSS_HIGH = 0.5   # mirror aws_deepplane.EPSS_HIGH (FIRST.org probability 0..1)


# ── filesystem seam (the deferral boundary) ──────────────────────────────────
@dataclass(frozen=True)
class FileStat:
    size: int
    mode: int
    mtime: int
    is_symlink: bool


class FilesystemExtractor(Protocol):
    """Read-only view of an extracted workload filesystem. The production impl is the
    userspace reader over an EBS snapshot (``aws_sidescan_vfs.FsExtractor``, opened by
    ``aws_sidescan_fs.DissectExtractor``); :class:`DictExtractor` is the pure test impl.
    An extractor MAY expose ``notes`` (a list of str): what it could not read. The
    side-scan reports them, so a partial read never looks like a clean one."""
    def read_file(self, path: str) -> Optional[bytes]: ...
    def exists(self, path: str) -> bool: ...
    def walk(self, root: str, max_files: int) -> Iterator[str]: ...
    def stat(self, path: str) -> Optional[FileStat]: ...


class DictExtractor:
    """Pure, in-memory FilesystemExtractor over ``{path: bytes}`` — the ships-now
    test double so the whole core is exercisable without a real disk."""

    def __init__(self, files: Mapping[str, bytes]):
        self._f = dict(files)

    def read_file(self, path: str) -> Optional[bytes]:
        return self._f.get(path)

    def exists(self, path: str) -> bool:
        return path in self._f

    def walk(self, root: str, max_files: int) -> Iterator[str]:
        n = 0
        for p in sorted(self._f):
            if p.startswith(root):
                yield p
                n += 1
                if n >= max_files:
                    return

    def stat(self, path: str) -> Optional[FileStat]:
        b = self._f.get(path)
        if b is None:
            return None
        return FileStat(size=len(b), mode=0o600, mtime=0, is_symlink=False)


# ── OCI/Docker image-layer overlay (container-image side-scan = CWPP-05) ───────
def _norm_tar_path(name: str) -> Optional[str]:
    """Normalize a tar member name to a relative path; None if it escapes ('..')."""
    parts: List[str] = []
    for seg in (name or "").replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            return None                       # tar-slip guard
        parts.append(seg)
    return "/".join(parts)


# Where the OS inventory is read from (parse_os_release's two paths and every path
# collect_inventory opens). A layer member at one of these that the overlay could not keep
# is not "no packages": merge_layers names it in ``stats["skipped_package_db"]``.
OS_INVENTORY_PATHS = (
    "/etc/os-release", "/usr/lib/os-release",
    "/var/lib/dpkg/status", "/lib/apk/db/installed",
    "/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/Packages.manifest", "/var/lib/rpm/.manifest", "/var/lib/rpm/Packages",
)
_SKIP = "\x00skip"          # merged-map marker: a member the overlay saw and could not keep
_SKIP_EXAMPLES = 5


def merge_layers(layers: List[bytes], *, max_file_bytes: int = 10_000_000,
                 max_total_bytes: int = 1_000_000_000, max_entries: int = 500_000,
                 notes: Optional[List[str]] = None,
                 stats: Optional[dict] = None) -> Dict[str, bytes]:
    """Overlay OCI/Docker image layers (each a gzip/tar changeset, BOTTOM-TO-TOP)
    into a merged absolute-path -> content map, honoring whiteouts. PURE and
    fail-open: an unreadable layer/member becomes a note, never a crash. Feeds
    ImageLayerExtractor so the UNCHANGED sidescan pipeline runs on the image.

    ``stats`` (optional, mutated): records ``dropped_layers`` (whole layers that failed
    to open — a corrupt blob) and ``truncated`` (the entry cap was hit) so a caller that
    needs a COMPLETE rootfs (the registry side-scan) can fail-closed rather than scan a
    partial filesystem. Callers that tolerate a partial rootfs simply omit ``stats``.

    A member the overlay saw but could not keep is never dropped without a word. It is
    counted in ``stats`` by reason -- ``skipped_oversize`` (over ``max_file_bytes``),
    ``skipped_total_cap`` (past ``max_total_bytes``), ``unresolved_links`` (a hard link
    whose source is in no layer so far, or a directory symlink chain on the way to a
    package database that does not end), ``skipped_unreadable`` (the member raised) -- and
    each reason is one entry in ``notes``. A skipped member hides the lower layers' file
    at the same path, as the real one would have. ``stats["skipped_package_db"]`` lists
    the :data:`OS_INVENTORY_PATHS` among them: an image whose package database was skipped
    has an UNREAD inventory, not an empty one."""
    def _drop(key):
        if stats is not None:
            stats[key] = stats.get(key, 0) + 1 if key == "dropped_layers" else True
    # merged values are bytes (a real file) OR ("\x00sym", target) (a symlink), so that
    # symlinks participate in per-layer overlay: an upper real file / whiteout at the
    # same path overrides the lower symlink (fixed vs an end-of-merge unconditional bake).
    merged: Dict = {}
    total = 0
    entries = 0
    for blob in layers:
        if entries >= max_entries:
            _drop("truncated")
            break
        try:
            tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:*")
        except Exception as e:
            if notes is not None:
                notes.append(f"image layer unreadable: {e}")
            _drop("dropped_layers")
            continue
        files_this: Dict[str, bytes] = {}
        layer_files: Dict[str, bytes] = {}    # for in-layer hardlink resolution
        opaque: List[str] = []
        whiteout: List[str] = []
        def _members(tar):
            # One header at a time. `getmembers()` built a TarInfo for every header in
            # the layer before the entry cap below was looked at, so a 3 MB layer of
            # 1.2 million empty headers cost 450 MiB (adversarial review 2026-11-22).
            while True:
                try:
                    one = tar.next()
                except Exception as e:
                    # The layer ends early (a cut or corrupt blob). The files read so far
                    # are kept, but the layer is incomplete, and the scan must not read a
                    # missing package database as no packages: it is counted with the
                    # dropped layers, which fail the scan closed (review 2026-11-22
                    # follow-up, RF-4).
                    if notes is not None:
                        notes.append(f"image layer cut short: {e}")
                    _drop("dropped_layers")
                    return
                if one is None:
                    return
                yield one
        for m in _members(tf):
            entries += 1
            if entries > max_entries:
                _drop("truncated")
                break
            try:
                name = m.name
                base = name.rsplit("/", 1)[-1]
                dirn = name[:len(name) - len(base)].rstrip("/")
                if base == ".wh..wh..opq":
                    d = _norm_tar_path(dirn)
                    if d is not None:
                        opaque.append(d)
                    continue
                if base.startswith(".wh.") and len(base) > 4:
                    tgt = _norm_tar_path((dirn + "/" + base[4:]) if dirn else base[4:])
                    if tgt is not None:
                        whiteout.append(tgt)
                    continue
                rel = _norm_tar_path(name)
                if rel is None or m.isdir() or m.ischr() or m.isblk() or m.isfifo():
                    continue
                if m.issym():
                    files_this[rel] = ("\x00sym", m.linkname)   # symlink marker (per-layer)
                    continue
                if m.islnk():
                    src = _norm_tar_path(m.linkname)
                    if src in layer_files:
                        files_this[rel] = layer_files[src]
                        continue
                    # The source may be a file of a lower layer; anything else (absent,
                    # later in this layer, itself skipped) is an unresolved link.
                    low = merged.get("/" + src) if src is not None else None
                    if src in files_this:
                        low = files_this[src]
                    if isinstance(low, bytes) or (isinstance(low, tuple) and low[0] == _SKIP):
                        files_this[rel] = low
                    else:
                        files_this[rel] = (_SKIP, "unresolved_links")
                    continue
                if m.isfile():
                    if (m.size or 0) > max_file_bytes:
                        files_this[rel] = (_SKIP, "skipped_oversize")
                        continue
                    if total > max_total_bytes:
                        files_this[rel] = (_SKIP, "skipped_total_cap")
                        continue
                    f = tf.extractfile(m)
                    if f is None:
                        files_this[rel] = (_SKIP, "skipped_unreadable")
                        continue
                    data = f.read(max_file_bytes + 1)
                    if len(data) > max_file_bytes:
                        files_this[rel] = (_SKIP, "skipped_oversize")
                        continue
                    files_this[rel] = data
                    layer_files[rel] = data
                    total += len(data)
            except Exception:
                # A member that raises part-way (a damaged header field, a short read).
                bad = _norm_tar_path(getattr(m, "name", "") or "")
                if bad:
                    files_this[bad] = (_SKIP, "skipped_unreadable")
                continue
        # whiteouts hit LOWER layers only: delete from `merged` BEFORE folding this layer.
        # One pass over the lower tree, however many whiteouts the layer holds: a scan of
        # the whole map per whiteout was quadratic in a layer of nothing but whiteouts.
        if "" in opaque:
            merged.clear()                       # root opaque clears the whole lower tree
        gone = {"/" + d for d in opaque if d != ""} | {"/" + t for t in whiteout}
        if gone and merged:
            def _hidden(k: str) -> bool:
                if k in gone:
                    return True
                i = k.rfind("/")
                while i > 0:
                    if k[:i] in gone:
                        return True
                    i = k.rfind("/", 0, i)
                return False
            for k in [k for k in merged if _hidden(k)]:
                del merged[k]
        merged.update({"/" + rel: v for rel, v in files_this.items()})
        try:
            tf.close()
        except Exception:
            pass
    def _resolve_target(linkpath: str, target: str) -> str:
        if target.startswith("/"):
            return "/" + "/".join(s for s in target.split("/") if s and s != ".")
        parts = [s for s in linkpath.rsplit("/", 1)[0].strip("/").split("/") if s]
        for seg in target.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(seg)
        return "/" + "/".join(parts)

    # Resolve surviving symlink markers by following the chain (bounded, deterministic
    # regardless of tar member order): bake real-file bytes into the link path; drop
    # unresolved / cyclic. A symlink whited-out or overwritten by a real file in an
    # upper layer never reaches here (it participated in per-layer overlay above).
    dirlinks: Dict[str, str] = {}                # symlinks that did not end at a file
    for linkpath, val in list(merged.items()):
        if not (isinstance(val, tuple) and val[0] == "\x00sym"):
            continue
        cur, cur_val, seen, baked = linkpath, val, set(), None
        for _ in range(8):
            if cur in seen:
                break                            # symlink cycle
            seen.add(cur)
            nxt = _resolve_target(cur, cur_val[1])
            tv = merged.get(nxt)
            if isinstance(tv, bytes) or (isinstance(tv, tuple) and tv[0] == _SKIP):
                baked = tv                       # a link to a skipped file is skipped too
                break
            if isinstance(tv, tuple) and tv[0] == "\x00sym":
                cur, cur_val = nxt, tv
                continue
            break                                # dead end
        if baked is not None:
            merged[linkpath] = baked
        else:
            dirlinks[linkpath] = val[1]
            del merged[linkpath]

    # A package database reached through a directory symlink (/var/lib/rpm ->
    # ../../usr/lib/sysimage/rpm, a merged-/usr /lib -> usr/lib) is stored in the tar under
    # its real directory only, so the path the parsers open is absent from the map. Follow
    # the directory links for those paths; a chain that does not end is an unresolved link.
    def _through_dirlinks(path: str):
        cur = path
        for _ in range(8):
            v = merged.get(cur)
            if v is not None:
                return v
            parts = [s for s in cur.split("/") if s]
            for i in range(1, len(parts)):
                anc = "/" + "/".join(parts[:i])
                if anc in dirlinks:
                    base = _resolve_target(anc, dirlinks[anc]).rstrip("/")
                    cur = base + "/" + "/".join(parts[i:])
                    break
            else:
                return None                      # no link on the way: the file is absent
        return (_SKIP, "unresolved_links")

    if dirlinks:
        for want in OS_INVENTORY_PATHS:
            if want not in merged:
                got = _through_dirlinks(want)
                if got is not None:
                    merged[want] = got

    # What is still a skip marker was skipped in the image's FINAL filesystem (an upper
    # layer's real file or whiteout at the same path has already replaced the rest).
    counts: Dict[str, int] = {}
    examples: Dict[str, List[str]] = {}
    lost_db: List[str] = []
    for path in [k for k, v in merged.items() if isinstance(v, tuple) and v[0] == _SKIP]:
        reason = merged.pop(path)[1]
        counts[reason] = counts.get(reason, 0) + 1
        if len(examples.setdefault(reason, [])) < _SKIP_EXAMPLES:
            examples[reason].append(path)
        if path in OS_INVENTORY_PATHS:
            lost_db.append(path)
    why = {"skipped_oversize": f"larger than the {max_file_bytes}-byte per-file cap",
           "skipped_total_cap": f"past the {max_total_bytes}-byte cap on the whole image",
           "unresolved_links": "a link whose target is in no layer",
           "skipped_unreadable": "not readable in the layer"}
    for reason in sorted(counts):
        if stats is not None:
            stats[reason] = stats.get(reason, 0) + counts[reason]
        if notes is not None:
            shown = ", ".join(sorted(examples[reason]))
            more = counts[reason] - len(examples[reason])
            notes.append(f"{counts[reason]} image file(s) not read ({why.get(reason, reason)}): "
                         f"{shown}{f' and {more} more' if more > 0 else ''} — their content "
                         "was not scanned")
    if lost_db and stats is not None:
        stats["skipped_package_db"] = sorted(lost_db)
    return merged


class ImageLayerExtractor(DictExtractor):
    """FilesystemExtractor over a merged OCI/Docker image (layers bottom-to-top).
    Subclasses DictExtractor so read_file/exists/walk/stat are the already-validated
    pure implementations — an image scans byte-identically to the test double."""

    def __init__(self, layers: List[bytes], *, notes: Optional[List[str]] = None,
                 stats: Optional[dict] = None, **caps):
        # `stats` (if given) is populated by merge_layers with dropped_layers/truncated so a
        # caller needing a complete rootfs can fail-closed. self.stats is always present.
        self.stats: dict = stats if stats is not None else {}
        super().__init__(merge_layers(layers, notes=notes, stats=self.stats, **caps))


# ── data shapes ──────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class OSRelease:
    id: str
    version_id: str
    version_codename: str
    id_like: str
    ecosystem: str          # OSV ecosystem, e.g. "Ubuntu:22.04", "Debian:12"
    pkgmgr: str             # dpkg | rpm | apk


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    arch: str
    source: str
    source_version: str
    ecosystem: str
    purl: str
    origin: str             # dpkg | rpm | apk (which comparator applies)


@dataclass(frozen=True)
class RpmHeader:
    name: str
    version: str
    release: str
    epoch: Optional[int]
    arch: str
    sourcerpm: str


@dataclass(frozen=True)
class EVR:
    epoch: int
    version: str
    release: str


@dataclass(frozen=True)
class EnrichedMatch:
    cve: str
    osv_id: str
    package: str
    installed_version: str
    fixed_version: Optional[str]
    severity: str
    cvss_base: Optional[float]
    epss: Optional[float]
    kev: bool
    exploit_available: Optional[str]   # "YES" or None (never a bool, never "NO")
    ecosystem: str


@dataclass(frozen=True)
class VulnEdge:
    node_arn: str
    cve: str
    props: Dict


@dataclass(frozen=True)
class SecretFinding:
    kind: str
    path: str
    line: int
    match_preview: str
    entropy: float
    severity: str


@dataclass(frozen=True)
class MalwareFinding:
    path: str
    rule: str            # the signature / YARA rule that matched
    kind: str            # webshell | miner | reverse-shell | elf-dropzone | known-bad-hash | yara | eicar-test
    severity: str        # CRITICAL | HIGH | MEDIUM | LOW
    sha256: str
    evidence: str        # short, non-sensitive note on what matched
    is_test: bool = False  # EICAR / test signatures — detected but never escalated to an incident


@dataclass
class SideScanResult:
    os: Optional[OSRelease]
    packages: List[Package]
    vulns: List[EnrichedMatch]
    secrets: List[SecretFinding]
    malware: List[MalwareFinding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


class Unsupported(Exception):
    """A package-DB container we can parse the location of but not the format (SUSE's
    rpm NDB, an encrypted or checksummed Berkeley DB). Surfaced as an INFO note, never a
    crash."""


# ── OS release + ecosystem resolution ────────────────────────────────────────
# (distro id, version-id prefix match) -> (OSV ecosystem template, pkgmgr)
_ECO = {
    "ubuntu": ("Ubuntu:{v}", "dpkg"),
    "debian": ("Debian:{vmaj}", "dpkg"),
    "alpine": ("Alpine:v{vmm}", "apk"),
    "rhel": ("Red Hat:{vmaj}", "rpm"),
    "redhat": ("Red Hat:{vmaj}", "rpm"),
    "centos": ("CentOS:{vmaj}", "rpm"),
    "rocky": ("Rocky Linux:{vmaj}", "rpm"),
    "almalinux": ("AlmaLinux:{vmaj}", "rpm"),
    "amzn": ("Amazon Linux:{vmaj}", "rpm"),
    "fedora": ("Fedora:{vmaj}", "rpm"),
    "opensuse-leap": ("openSUSE:Leap:{v}", "rpm"),
    "sles": ("SUSE Linux Enterprise:{vmaj}", "rpm"),
}


def _shell_unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def parse_os_release(data: bytes) -> Optional[OSRelease]:
    """Parse /etc/os-release (shell KEY=VALUE). Returns None if no ID is found."""
    if not data:
        return None
    kv: Dict[str, str] = {}
    for raw in data.decode("utf-8", "replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        kv[k.strip()] = _shell_unquote(v)
    did = kv.get("ID", "").lower()
    if not did:
        return None
    vid = kv.get("VERSION_ID", "")
    vmaj = vid.split(".")[0] if vid else ""
    vmm = ".".join(vid.split(".")[:2]) if vid else ""
    tmpl, pkgmgr = _ECO.get(did, ("", ""))
    eco = tmpl.format(v=vid, vmaj=vmaj, vmm=vmm) if tmpl else ""
    if not pkgmgr:
        # Unknown distro: guess pkgmgr from id_like so inventory still runs.
        like = kv.get("ID_LIKE", "").lower()
        if "debian" in like:
            pkgmgr = "dpkg"
        elif any(x in like for x in ("rhel", "fedora", "suse")):
            pkgmgr = "rpm"
        elif "alpine" in like:
            pkgmgr = "apk"
    return OSRelease(id=did, version_id=vid,
                     version_codename=kv.get("VERSION_CODENAME", ""),
                     id_like=kv.get("ID_LIKE", ""), ecosystem=eco, pkgmgr=pkgmgr)


# ── package inventory parsers ─────────────────────────────────────────────────
def _purl(pkgmgr: str, distro_id: str, name: str, version: str, arch: str) -> str:
    typ = {"dpkg": "deb", "rpm": "rpm", "apk": "apk"}.get(pkgmgr, pkgmgr)
    ns = {"deb": "debian", "rpm": distro_id, "apk": "alpine"}.get(typ, distro_id)
    q = f"?arch={arch}" if arch else ""
    return f"pkg:{typ}/{ns}/{name}@{version}{q}"


def to_purl(pkg_mgr, distro_id, name, version, arch, epoch=None, distro_ver=None) -> str:
    v = f"{epoch}:{version}" if epoch else version
    return _purl(pkg_mgr, distro_id, name, v, arch)


def parse_dpkg_status(data: bytes, os: OSRelease) -> List[Package]:
    """Parse Debian/Ubuntu /var/lib/dpkg/status (RFC822 stanzas). Keeps only
    'install ok installed' packages (dropping deinstall/config-files avoids the
    purged-package false positive)."""
    if not data:
        return []
    out: List[Package] = []
    for stanza in re.split(rb"\n\s*\n", data):
        if not stanza.strip():
            continue
        fields: Dict[str, str] = {}
        key = None
        for line in stanza.decode("utf-8", "replace").splitlines():
            if line[:1] in (" ", "\t"):
                continue  # continuation (e.g. multi-line Description)
            if ":" in line:
                key, _, val = line.partition(":")
                fields[key.strip()] = val.strip()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields.get("Package", "")
        if not name:
            continue
        version = fields.get("Version", "")
        arch = fields.get("Architecture", "")
        source = name
        source_version = version
        src = fields.get("Source", "")
        if src:
            m = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?$", src)
            if m:
                source = m.group(1)
                source_version = m.group(2) or version
        out.append(Package(name=name, version=version, arch=arch, source=source,
                           source_version=source_version, ecosystem=os.ecosystem,
                           purl=_purl("dpkg", os.id, name, version, arch),
                           origin="dpkg"))
    return out


def parse_apk_installed(data: bytes, os: OSRelease) -> List[Package]:
    """Parse Alpine /lib/apk/db/installed (single-letter keys, blank-line sep)."""
    if not data:
        return []
    out: List[Package] = []
    for stanza in re.split(rb"\n\s*\n", data):
        if not stanza.strip():
            continue
        f: Dict[str, str] = {}
        for line in stanza.decode("utf-8", "replace").splitlines():
            if len(line) >= 2 and line[1] == ":":
                f[line[0]] = line[2:]
        name = f.get("P", "")
        if not name:
            continue
        version = f.get("V", "")
        arch = f.get("A", "")
        origin_pkg = f.get("o", name)   # source package
        out.append(Package(name=name, version=version, arch=arch, source=origin_pkg,
                           source_version=version, ecosystem=os.ecosystem,
                           purl=_purl("apk", os.id, name, version, arch),
                           origin="apk"))
    return out


def parse_rpm_manifest(text: bytes, os: OSRelease) -> List[Package]:
    """Parse a textual rpm manifest (one pkg per line, tab-separated
    name\\tepoch\\tversion\\trelease\\tarch\\tsourcerpm — the `rpm -qa --qf` dump
    format), the portable fallback when the binary rpmdb cannot be decoded."""
    if not text:
        return []
    out: List[Package] = []
    for line in text.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        cols = line.split("\t")
        if len(cols) < 4:
            continue
        name, epoch, ver, rel = cols[0], cols[1], cols[2], cols[3]
        arch = cols[4] if len(cols) > 4 else ""
        srcrpm = cols[5] if len(cols) > 5 else ""
        epoch = epoch if epoch and epoch not in ("(none)", "0") else ""
        evr = (f"{epoch}:" if epoch else "") + f"{ver}-{rel}"
        source = _srcrpm_name(srcrpm) or name
        out.append(Package(name=name, version=evr, arch=arch, source=source,
                           source_version=evr, ecosystem=os.ecosystem,
                           purl=_purl("rpm", os.id, name, evr, arch),
                           origin="rpm"))
    return out


def _srcrpm_name(srcrpm: str) -> str:
    """foo-1.2-3.el9.src.rpm -> foo (strip -version-release.src.rpm)."""
    if not srcrpm:
        return ""
    s = re.sub(r"\.src\.rpm$", "", srcrpm)
    # strip trailing -version-release
    return re.sub(r"-[^-]+-[^-]+$", "", s)


# RPM header tags
_RPMTAG = {1000: "name", 1001: "version", 1002: "release", 1003: "epoch",
           1022: "arch", 1044: "sourcerpm"}
_RPM_MAGIC = b"\x8e\xad\xe8\x01"


def parse_rpm_header_blob(blob: bytes) -> Optional[RpmHeader]:
    """Parse a single RPM header blob (pure struct.unpack) into the 6 tags we
    need. Returns None on a malformed/short blob."""
    if not blob or len(blob) < 16:
        return None
    off = 0
    if blob[:4] == _RPM_MAGIC:
        off = 8   # 4-byte magic+version, 4-byte reserved
    if len(blob) < off + 8:
        return None
    nindex, hsize = struct.unpack(">II", blob[off:off + 8])
    off += 8
    idx_end = off + nindex * 16
    if idx_end + hsize > len(blob) or nindex > 100000:
        return None
    store = blob[idx_end:idx_end + hsize]
    vals: Dict[str, object] = {}
    for i in range(nindex):
        tag, typ, offset, count = struct.unpack(">IIii", blob[off + i * 16:off + i * 16 + 16])
        name = _RPMTAG.get(tag)
        if name is None:
            continue
        # A header arrives from a customer's disk, so an offset is data, not a promise: a
        # negative one would slice from the END of the store (Python's semantics, not
        # rpm's) and read a value from somewhere else entirely.
        if offset < 0 or offset >= len(store):
            continue
        if typ == 4:    # INT32
            if offset + 4 <= len(store):
                vals[name] = struct.unpack(">I", store[offset:offset + 4])[0]
        elif typ in (6, 8, 9):   # STRING / STRING_ARRAY / I18NSTRING
            end = store.find(b"\x00", offset)
            if end >= 0:
                vals[name] = store[offset:end].decode("utf-8", "replace")
    if "name" not in vals:
        return None
    return RpmHeader(name=str(vals.get("name", "")), version=str(vals.get("version", "")),
                     release=str(vals.get("release", "")),
                     epoch=vals.get("epoch") if isinstance(vals.get("epoch"), int) else None,
                     arch=str(vals.get("arch", "")), sourcerpm=str(vals.get("sourcerpm", "")))


# The sqlite rpmdb is a file from a customer's disk or image, and sqlite runs whatever its
# schema says: a ``Packages`` that is a view over an endless query never returns, and one
# that yields a large blob per row exhausts memory. The read is therefore bounded three
# ways, and every bound that trips is an Unsupported (a stated gap), never a hang.
_RPMDB_SQLITE_PROGRESS_EVERY = 1000        # virtual-machine instructions per callback
_RPMDB_SQLITE_MAX_CALLBACKS = 20_000       # so 20 million instructions for the whole read
_RPMDB_SQLITE_MAX_ROWS = 200_000           # no host installs this many packages
_RPMDB_SQLITE_SLACK_BYTES = 1_000_000      # header bytes may not exceed the file by more


def parse_rpmdb_sqlite(db_bytes: bytes, os: OSRelease,
                       notes: Optional[List[str]] = None) -> List[Package]:
    """Parse a modern (RPM 4.16+) sqlite rpmdb: SELECT the Packages blobs and
    decode each header. Raises :class:`Unsupported` for a file that is not sqlite (a
    Berkeley DB rpmdb is read by :func:`parse_rpmdb_bdb` from its own path), and for one
    sqlite cannot read within the bounds above: a corrupt file, a ``Packages`` that is not
    an ordinary table, a query that runs past its step budget, more rows or more header
    bytes than the file could hold. Rows that are not rpm headers are counted into
    ``notes`` as a PARTIAL inventory, as the Berkeley DB reader does."""
    if db_bytes[:16] != b"SQLite format 3\x00":
        raise Unsupported("rpmdb is not sqlite (Berkeley-DB/NDB container)")
    import os as _os
    import sqlite3
    import tempfile
    from pathlib import Path
    max_bytes = len(db_bytes) + _RPMDB_SQLITE_SLACK_BYTES
    blobs: List[bytes] = []
    undecodable = 0
    fd, tmp = tempfile.mkstemp(suffix=".sqlite")
    try:
        with _os.fdopen(fd, "wb") as fh:
            fh.write(db_bytes)
        conn = None
        try:
            # Read-only and immutable: nothing is written beside the copy, and a database
            # left in WAL mode opens without its -wal and -shm files.
            conn = sqlite3.connect(Path(tmp).as_uri() +
                                   "?mode=ro&immutable=1", uri=True)
            calls = [0]

            def _budget() -> int:
                calls[0] += 1
                return 1 if calls[0] > _RPMDB_SQLITE_MAX_CALLBACKS else 0   # non-zero aborts

            conn.set_progress_handler(_budget, _RPMDB_SQLITE_PROGRESS_EVERY)
            kinds = conn.execute("SELECT type, sql FROM sqlite_master WHERE name = 'Packages'"
                                 ).fetchmany(4)
            if len(kinds) != 1 or kinds[0][0] != "table" or \
                    str(kinds[0][1] or "").lstrip().upper().startswith("CREATE VIRTUAL"):
                raise Unsupported("rpmdb.sqlite holds no ordinary table named Packages")
            # length() does not materialise a value, so an oversized one is refused before
            # sqlite builds it.
            cur = conn.execute("SELECT typeof(blob), length(blob), CASE WHEN typeof(blob) = "
                               "'blob' AND length(blob) <= ? THEN blob END FROM Packages",
                               (max_bytes,))
            rows = total = 0
            for typ, size, blob in cur:
                rows += 1
                if rows > _RPMDB_SQLITE_MAX_ROWS:
                    raise Unsupported(f"rpmdb.sqlite holds more than {_RPMDB_SQLITE_MAX_ROWS} "
                                      "rows")
                if typ != "blob" or blob is None:
                    if typ == "blob":
                        raise Unsupported("rpmdb.sqlite holds a header larger than the file")
                    undecodable += 1
                    continue
                total += int(size or 0)
                if total > max_bytes:
                    raise Unsupported("rpmdb.sqlite yields more header bytes than the file "
                                      "holds")
                blobs.append(bytes(blob))
        except (sqlite3.Error, sqlite3.Warning, MemoryError, OverflowError) as e:
            raise Unsupported(f"rpmdb.sqlite not readable ({type(e).__name__}: "
                              f"{str(e)[:120]})")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
    finally:
        try:
            _os.unlink(tmp)
        except OSError:
            pass
    out: List[Package] = []
    for blob in blobs:
        h = parse_rpm_header_blob(blob)
        if h is None:
            undecodable += 1
            continue
        if h.name in ("gpg-pubkey",):
            continue
        out.append(_rpm_package(h, os))
    if undecodable and notes is not None:
        notes.append(f"rpmdb (sqlite): {undecodable} row(s) are not rpm headers -- the OS "
                     "package inventory of this host is PARTIAL")
    return out


def _rpm_package(h: RpmHeader, os: OSRelease) -> Package:
    epoch = f"{h.epoch}:" if h.epoch else ""
    evr = f"{epoch}{h.version}-{h.release}"
    source = _srcrpm_name(h.sourcerpm) or h.name
    return Package(name=h.name, version=evr, arch=h.arch, source=source,
                   source_version=evr, ecosystem=os.ecosystem,
                   purl=_purl("rpm", os.id, h.name, evr, h.arch), origin="rpm")


def detect_fs(read_fn: Callable[[int, int], bytes]) -> str:
    """Sniff the filesystem/container type from magic bytes so an encrypted or
    unsupported volume yields an honest 'unsupported' (→ INFO note) instead of a
    false-clean empty inventory. ``read_fn(offset, length)`` reads raw bytes.
    Returns 'ext' | 'xfs' | 'luks' | 'gpt' | 'unknown'."""
    try:
        if read_fn(0, 6) == b"LUKS\xba\xbe":
            return "luks"
        if read_fn(0, 4) == b"XFSB":
            return "xfs"
        if read_fn(0x438, 2) == b"\x53\xef":          # ext2/3/4 superblock magic 0xEF53 (LE)
            return "ext"
        if read_fn(512, 8) == b"EFI PART":            # GPT header at LBA1
            return "gpt"
    except Exception:
        return "unknown"
    return "unknown"


# ── rpm Berkeley DB (Amazon Linux 2, RHEL/CentOS/Oracle Linux 7 and 8) ────────
def parse_rpmdb_bdb(db: bytes, os: OSRelease,
                    notes: Optional[List[str]] = None) -> List[Package]:
    """Decode a legacy Berkeley DB rpmdb: ``/var/lib/rpm/Packages`` as rpm 4.0-4.15 writes
    it (Amazon Linux 2, RHEL/CentOS/Oracle Linux 7 and 8). The hash file is walked by
    :mod:`aws_sidescan_bdb` (metadata page, bucket chains, overflow chains, either byte
    order); each value is an rpm header blob, decoded exactly as the sqlite rpmdb's are.

    Raises :class:`Unsupported` when the file cannot be opened at all (not a hash database,
    encrypted, checksummed, a version this reader is not checked against): the caller says
    the OS inventory was skipped. Anything smaller -- a bucket, an overflow chain or a
    header that fails a check, or a page of records no bucket chain reaches -- is appended to
    ``notes`` as PARTIAL, and the packages that WERE read are returned: never a smaller
    clean inventory."""
    try:
        res = aws_sidescan_bdb.read_hash_db(db)
    except aws_sidescan_bdb.BdbError as e:
        raise Unsupported(f"rpmdb Berkeley DB not readable: {e}")
    out: List[Package] = []
    undecodable = 0
    for key, blob in res.records:
        # rpm's record 0 holds the next package instance number, not a header
        if len(key) == 4 and not key.strip(b"\x00") and len(blob) == 4:
            continue
        h = parse_rpm_header_blob(blob)
        if h is None:
            undecodable += 1
            continue
        if h.name == "gpg-pubkey":
            continue
        out.append(_rpm_package(h, os))
    if notes is not None:
        partial = list(res.notes)
        if undecodable:
            partial.append(f"{undecodable} record(s) are not rpm headers")
        for n in partial:
            notes.append(f"rpmdb (Berkeley DB, /var/lib/rpm/Packages): {n} -- the OS package "
                         "inventory of this host is PARTIAL")
    return out


def parse_windows_software_hive(hive_bytes: bytes) -> List[str]:
    """Windows registry SOFTWARE-hive OS/software inventory — FAIL-OPEN STUB (Phase 8).

    The regf (registry-hive) value-walker is DEFERRED: it is ~200-280 pure LOC but has no
    offline-validatable real-data path yet (no NTFS reader sits on the EBS block plane, so
    there is no captured hive to hold it to), and synthetic-only
    validation risks a fixture that merely confirms a mis-read. Until a golden captured hive
    is committed and the walker validated against it, this stub only checks the ``regf``
    base-block magic and returns honest NOTES — NEVER a guessed inventory (which could
    false-clean a vulnerable host) and NEVER raises. Windows OS-vuln coverage ships via the
    agentless WINVULN section (SSM patch compliance), which needs no filesystem read.

    Follow-on validation gate: ``reg save HKLM\\SOFTWARE\\...\\Uninstall <tiny>.hiv`` a
    throwaway subtree, commit it as a golden fixture, then assert the walker's output against
    its known contents before enabling it.
    """
    if not hive_bytes or hive_bytes[:4] != b"regf":
        return ["SOFTWARE hive absent/unreadable — Windows OS inventory skipped"]
    return ["Windows host detected (SOFTWARE registry hive present) — registry-hive OS "
            "inventory deferred; OS-vuln coverage via the agentless WINVULN (SSM) section"]


def collect_inventory(ext: FilesystemExtractor, os: OSRelease,
                      notes: Optional[List[str]] = None) -> List[Package]:
    """Dispatch to the right parser by pkgmgr. rpm tries the sqlite rpmdb, then a
    textual manifest, then the Berkeley DB rpmdb. Raises Unsupported only for an rpmdb
    container that cannot be opened at all; a partly readable Berkeley DB rpmdb returns
    what it holds and says what it does not in ``notes``."""
    if os.pkgmgr == "dpkg":
        data = ext.read_file("/var/lib/dpkg/status")
        return parse_dpkg_status(data, os) if data else []
    if os.pkgmgr == "apk":
        data = ext.read_file("/lib/apk/db/installed")
        return parse_apk_installed(data, os) if data else []
    if os.pkgmgr == "rpm":
        for p in ("/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite"):
            db = ext.read_file(p)
            if db:
                return parse_rpmdb_sqlite(db, os, notes)   # may raise Unsupported
        for p in ("/var/lib/rpm/Packages.manifest", "/var/lib/rpm/.manifest"):
            man = ext.read_file(p)
            if man:
                return parse_rpm_manifest(man, os)
        db = ext.read_file("/var/lib/rpm/Packages")
        if db:
            return parse_rpmdb_bdb(db, os, notes)   # may raise Unsupported
        return []
    return []


# ── version comparators (ecosystem-correct; semver is WRONG for all three) ────
def _deb_order(c: str) -> int:
    if c == "":
        return 0
    if c.isdigit():
        return 0          # a digit terminates the non-digit part (dpkg Policy 5.6.12);
                          # weight 0 sorts it BELOW letters and ABOVE '~'
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256    # non-alpha, non-digit sorts after letters


def _deb_verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _deb_order(a[i]) if i < la else 0
            bc = _deb_order(b[j]) if j < lb else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and a[i].isdigit() and j < lb and b[j].isdigit():
            if first_diff == 0:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def _split_deb(v: str) -> Tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, _, v = v.partition(":")
        try:
            epoch = int(e)
        except ValueError:
            epoch = 0
    if "-" in v:
        upstream, _, revision = v.rpartition("-")
    else:
        upstream, revision = v, ""
    return epoch, upstream, revision


def dpkg_vercmp(a: str, b: str) -> int:
    ea, ua, ra = _split_deb(a)
    eb, ub, rb = _split_deb(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _deb_verrevcmp(ua, ub)
    if c:
        return c
    return _deb_verrevcmp(ra, rb)


def _rpm_segcmp(a: str, b: str) -> int:
    """rpmvercmp on a single label (version or release)."""
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not (a[i].isalnum() or a[i] in "~^"):
            i += 1
        while j < lb and not (b[j].isalnum() or b[j] in "~^"):
            j += 1
        # tilde: pre-release, lowest
        at = i < la and a[i] == "~"
        bt = j < lb and b[j] == "~"
        if at or bt:
            if not at:
                return 1
            if not bt:
                return -1
            i += 1
            j += 1
            continue
        # caret: post-release
        ac = i < la and a[i] == "^"
        bc = j < lb and b[j] == "^"
        if ac or bc:
            if i >= la:
                return -1
            if j >= lb:
                return 1
            if not ac:
                return 1
            if not bc:
                return -1
            i += 1
            j += 1
            continue
        if i >= la or j >= lb:
            break
        si, sj = i, j
        if a[i].isdigit():
            while i < la and a[i].isdigit():
                i += 1
            sa, isnum = a[si:i], True
        else:
            while i < la and a[i].isalpha():
                i += 1
            sa, isnum = a[si:i], False
        if b[j].isdigit():
            while j < lb and b[j].isdigit():
                j += 1
            sb = b[sj:j]
            if not isnum:
                return -1   # numeric segment outranks alpha
        else:
            while j < lb and b[j].isalpha():
                j += 1
            sb = b[sj:j]
            if isnum:
                return 1
        if isnum:
            sa = sa.lstrip("0") or "0"
            sb = sb.lstrip("0") or "0"
            if len(sa) != len(sb):
                return -1 if len(sa) < len(sb) else 1
        if sa != sb:
            return -1 if sa < sb else 1
    if i >= la and j >= lb:
        return 0
    return 1 if i < la else -1


def rpm_vercmp(a_evr: EVR, b_evr: EVR) -> int:
    if a_evr.epoch != b_evr.epoch:
        return -1 if a_evr.epoch < b_evr.epoch else 1
    c = _rpm_segcmp(a_evr.version, b_evr.version)
    if c:
        return c
    return _rpm_segcmp(a_evr.release, b_evr.release)


def _to_evr(v: str) -> EVR:
    epoch = 0
    if ":" in v:
        e, _, v = v.partition(":")
        try:
            epoch = int(e)
        except ValueError:
            epoch = 0
    if "-" in v:
        ver, _, rel = v.rpartition("-")
    else:
        ver, rel = v, ""
    return EVR(epoch, ver, rel)


def rpm_vercmp_str(a: str, b: str) -> int:
    return rpm_vercmp(_to_evr(a), _to_evr(b))


_APK_SUFFIX = {"alpha": 0, "beta": 1, "pre": 2, "rc": 3, "": 4,
               "cvs": 5, "svn": 6, "git": 7, "p": 9}


def _apk_parse(v: str):
    rev = 0
    m = re.search(r"-r(\d+)$", v)
    if m:
        rev = int(m.group(1))
        v = v[:m.start()]
    suffix_w, suffix_n = _APK_SUFFIX[""], 0
    ms = re.search(r"_(alpha|beta|pre|rc|cvs|svn|git|p)(\d*)", v)
    if ms:
        suffix_w = _APK_SUFFIX[ms.group(1)]
        suffix_n = int(ms.group(2)) if ms.group(2) else 0
        v = v[:ms.start()]
    letter = ""
    ml = re.match(r"^([0-9.]*)([a-z]?)$", v)
    if ml:
        numpart, letter = ml.group(1), ml.group(2)
    else:
        numpart = v
    # The version is text from a package database. A segment that is not a number
    # ("2abc") compares by its leading digits; int() on it raised out of the whole match.
    nums = []
    for x in numpart.split("."):
        if x != "":
            lead = re.match(r"[0-9]+", x)
            nums.append(int(lead.group(0)) if lead else 0)
    return nums, letter, suffix_w, suffix_n, rev


def apk_vercmp(a: str, b: str) -> int:
    na, la, swa, sna, ra = _apk_parse(a)
    nb, lb, swb, snb, rb = _apk_parse(b)
    for x, y in zip(na, nb):
        if x != y:
            return -1 if x < y else 1
    if len(na) != len(nb):
        # trailing non-zero segment makes the longer version greater
        tail = na[len(nb):] if len(na) > len(nb) else nb[len(na):]
        if any(t != 0 for t in tail):
            return 1 if len(na) > len(nb) else -1
    if la != lb:
        return -1 if la < lb else 1
    if swa != swb:
        return -1 if swa < swb else 1
    if sna != snb:
        return -1 if sna < snb else 1
    if ra != rb:
        return -1 if ra < rb else 1
    return 0


# ── language-ecosystem version comparators ───────────────────────────────────
# semver (npm/Go/crates.io), PEP 440 (PyPI), Gem::Version (RubyGems). Each returns
# strictly -1/0/1 as version_affected requires. dpkg/rpm/apk are WRONG for these
# (prerelease/epoch/post/local ordering differs).
def _semver_parse(v: str):
    v = (v or "").strip()
    if v[:1] in ("v", "V", "="):
        v = v[1:]
    v = v.split("+", 1)[0]                     # SemVer §10: build metadata ignored
    core, _, pre = v.partition("-")
    nums = []
    for part in core.split("."):
        try:
            nums.append(int(part))
        except ValueError:
            nums.append(0)
    return (nums or [0]), pre


def _semver_pre_cmp(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return 1                              # release > prerelease
    if not b:
        return -1
    ai, bi = a.split("."), b.split(".")
    for x, y in zip(ai, bi):
        # ASCII digits only: str.isdigit() is also true of "\u00b2", which int() refuses
        xd, yd = x.isascii() and x.isdigit(), y.isascii() and y.isdigit()
        if xd and yd:
            c = (int(x) > int(y)) - (int(x) < int(y))
        elif xd:
            c = -1                            # numeric identifier < alphanumeric
        elif yd:
            c = 1
        else:
            c = (x > y) - (x < y)
        if c:
            return c
    return (len(ai) > len(bi)) - (len(ai) < len(bi))   # longer prerelease set wins


def semver_vercmp(a: str, b: str) -> int:
    an, ap = _semver_parse(a)
    bn, bp = _semver_parse(b)
    n = max(len(an), len(bn))                  # compare ALL core parts (pad shorter)
    an = an + [0] * (n - len(an))
    bn = bn + [0] * (n - len(bn))
    if an != bn:
        return (an > bn) - (an < bn)
    return _semver_pre_cmp(ap, bp)


def _gem_canonical(v: str):
    segs = [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[A-Za-z]+", v or "")]
    first_str = next((i for i, s in enumerate(segs) if isinstance(s, str)), len(segs))
    num_part, str_part = segs[:first_str], segs[first_str:]
    while num_part and num_part[-1] == 0:
        num_part.pop()
    while str_part and str_part[-1] == 0:
        str_part.pop()
    return num_part + str_part


def gem_vercmp(a: str, b: str) -> int:
    L, R = _gem_canonical(a), _gem_canonical(b)
    for i in range(max(len(L), len(R))):
        lhs = L[i] if i < len(L) else 0
        rhs = R[i] if i < len(R) else 0
        if lhs == rhs:
            continue
        l_str, r_str = isinstance(lhs, str), isinstance(rhs, str)
        if l_str and not r_str:
            return -1                         # string segment < numeric (prerelease low)
        if r_str and not l_str:
            return 1
        return -1 if lhs < rhs else 1
    return 0


class _InfType:
    def __init__(self, sign): self._s = sign
    def __repr__(self): return "Inf" if self._s > 0 else "-Inf"
    def __eq__(self, o): return isinstance(o, _InfType) and o._s == self._s
    def __hash__(self): return hash(("_Inf", self._s))
    def __lt__(self, o): return self._s < 0 and not (self == o)
    def __le__(self, o): return self._s < 0 or self == o
    def __gt__(self, o): return self._s > 0 and not (self == o)
    def __ge__(self, o): return self._s > 0 or self == o


_POS_INF, _NEG_INF = _InfType(1), _InfType(-1)
_PEP440_RE = re.compile(r"""
    ^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?P<pre>[-_.]?(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)[-_.]?(?P<pre_n>\d+)?)?
    (?P<post>(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n>\d+)?))?
    (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$
""", re.VERBOSE | re.IGNORECASE)


def _pep440_key(v: str):
    m = _PEP440_RE.match(v or "")
    if not m:
        return None
    epoch = int(m.group("epoch") or 0)
    rel = [int(x) for x in m.group("release").split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    release = tuple(rel)
    pre = None
    if m.group("pre_l"):
        l = m.group("pre_l").lower()
        l = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(l, l)
        pre = (l, int(m.group("pre_n") or 0))
    post = None
    if m.group("post_n1") is not None:
        post = int(m.group("post_n1"))
    elif m.group("post_l"):
        post = int(m.group("post_n") or 0)
    dev = int(m.group("dev_n") or 0) if m.group("dev") else None
    local = m.group("local")
    _pre = _NEG_INF if (pre is None and post is None and dev is not None) else (
        _POS_INF if pre is None else pre)
    _post = _NEG_INF if post is None else post
    _dev = _POS_INF if dev is None else dev
    _local = _NEG_INF if local is None else tuple(
        (int(p), "") if p.isdigit() else (_NEG_INF, p.lower())      # PEP 440 lowercases local
        for p in re.split(r"[-_.]", local))
    return (epoch, release, _pre, _post, _dev, _local)


def pep440_vercmp(a: str, b: str) -> int:
    ka, kb = _pep440_key(a), _pep440_key(b)
    if ka is None or kb is None:            # non-PEP440 (e.g. a URL/git ref) -> string fallback
        return (a > b) - (a < b)
    return (ka > kb) - (ka < kb)


def cmp_for(origin: str) -> Callable[[str, str], int]:
    if origin == "dpkg":
        return dpkg_vercmp
    if origin == "rpm":
        return rpm_vercmp_str
    if origin == "apk":
        return apk_vercmp
    if origin in ("npm", "go", "golang", "cargo", "crates.io"):
        return semver_vercmp
    if origin == "pypi":
        return pep440_vercmp
    if origin in ("gem", "rubygems"):
        return gem_vercmp
    return dpkg_vercmp


# ── ecosystem canonicalisation (OSV feed strings vs os-release strings) ──────
# OSV publishes OS ecosystems with suffixes/variants that the os-release parser
# does not emit: the feed's "Ubuntu:22.04:LTS" / "Ubuntu:Pro:18.04:LTS" vs our
# "Ubuntu:22.04"; "Red Hat:rhel_eus:9.2::appstream" vs our "Red Hat:9";
# "openSUSE:Leap 15.4" vs our "openSUSE:Leap:15.4". Matching on byte-exact equality
# therefore returned ZERO OS CVEs for Ubuntu / RHEL / SUSE (Debian / Alpine / Rocky
# / Alma are suffix-free and happened to match). Canonicalise BOTH sides to
# "<family>:<release>" so they match on distro + release while staying distinct
# ACROSS releases; language ecosystems (no release) reduce to their family.
_ECO_FAMILY_ALIAS = {
    "redhat": "red hat",
    "suse linux enterprise": "suse",
    "sles": "suse",
}
# families whose OSV release is major-scoped (the CPE/stream form carries a minor
# that the os-release major must still match): collapse the release to its major.
_ECO_MAJOR_ONLY = {"red hat", "rocky linux", "almalinux", "centos",
                   "amazon linux", "fedora", "suse"}


def _eco_key(eco: str) -> str:
    """Canonical ecosystem key, applied identically to the installed package and
    the OSV record so byte-level feed variants still match. See the note above:
    exact-equality was a systemic OS-CVE false-negative (Ubuntu / RHEL / SUSE)."""
    if not eco:
        return ""
    fam, sep, rest = str(eco).strip().partition(":")
    fam = _ECO_FAMILY_ALIAS.get(fam.strip().lower(), fam.strip().lower())
    if not sep:
        return fam                                  # language ecosystem, no release
    m = re.search(r"\d+(?:\.\d+)*", rest)
    if not m:
        return fam
    ver = m.group(0)
    if fam in _ECO_MAJOR_ONLY:
        ver = ver.split(".")[0]
    return f"{fam}:{ver}"


def _name_key(eco: str, name: str) -> str:
    """Canonical package-name key for matching. PyPI is matched with PEP 503
    normalisation (collapse runs of '.', '_', '-' and lowercase): the lockfile
    parsers already normalise INSTALLED names this way, but OSV record names keep
    the dotted form, so 'zope.interface' (feed) never matched 'zope-interface'
    (installed). Every other ecosystem keeps its name lowercased-but-verbatim."""
    if _eco_key(eco) == "pypi":
        return _pep503(name)
    return (name or "").lower()


# ── OSV feed + affected-range evaluation ─────────────────────────────────────
class OSVFeed:
    """Index of OSV records by (ecosystem, name) and by purl."""

    def __init__(self):
        self._by_name: Dict[Tuple[str, str], List[dict]] = {}
        self._by_purl: Dict[str, List[dict]] = {}

    @classmethod
    def from_records(cls, records: List[dict]) -> "OSVFeed":
        # Records held in the hub's on-disk index (engine/cnapp_vulnstore) answer their own
        # feed: the same records in the same order, read per query instead of all at once.
        stored = getattr(records, "osv_feed", None)
        if callable(stored):
            return stored()
        feed = cls()
        for rec in records or []:
            if rec.get("withdrawn"):
                continue
            for aff in rec.get("affected", []):
                pkg = aff.get("package", {})
                eco = pkg.get("ecosystem", "")
                name = pkg.get("name", "")
                if eco and name:
                    feed._by_name.setdefault((_eco_key(eco), _name_key(eco, name)), []).append(rec)
                purl = pkg.get("purl")
                if purl:
                    feed._by_purl.setdefault(purl, []).append(rec)
        return feed

    def has_ecosystem(self, ecosystem: str) -> bool:
        """Does the feed hold any advisory for ``ecosystem``? A match against a feed with
        none for the OS finds nothing, and that nothing is not "no CVEs"."""
        key = _eco_key(ecosystem)
        if not key:
            return False
        if not hasattr(self, "_ecos"):
            self._ecos = {e for e, _n in self._by_name}
        return key in self._ecos

    def query(self, ecosystem: str, name: str, purl: Optional[str] = None) -> List[dict]:
        out: List[dict] = []
        seen = set()
        for rec in self._by_name.get((_eco_key(ecosystem), _name_key(ecosystem, name)), []):
            if id(rec) not in seen:
                seen.add(id(rec))
                out.append(rec)
        if purl:
            for rec in self._by_purl.get(purl, []):
                if id(rec) not in seen:
                    seen.add(id(rec))
                    out.append(rec)
        return out


def version_affected(installed: str, events: List[dict], cmp) -> Tuple[bool, Optional[str]]:
    """Evaluate an OSV ECOSYSTEM range. Returns (affected, applicable_fixed).
    "0" is negative infinity (from-the-beginning). Assumes events are OSV-ordered
    (introduced before its fixed/last_affected)."""
    affected = False
    applicable_fixed = None
    for ev in events:
        if "introduced" in ev:
            v = ev["introduced"]
            if v == "0" or cmp(installed, v) >= 0:
                affected = True
        elif "fixed" in ev:
            v = ev["fixed"]
            if cmp(installed, v) >= 0:
                affected = False
                applicable_fixed = None
            elif affected and applicable_fixed is None:
                applicable_fixed = v
        elif "last_affected" in ev:
            if cmp(installed, ev["last_affected"]) > 0:
                affected = False
    return affected, applicable_fixed


def prefer_cve(rec: dict) -> str:
    ids = [rec.get("id", "")] + list(rec.get("aliases", []))
    for i in ids:
        if str(i).upper().startswith("CVE-"):
            return str(i).upper()
    return str(rec.get("id", "")).upper()


def _cvss3_base_from_vector(vector: str) -> Optional[float]:
    """Compute the CVSS v3.0/3.1 base score from a vector string
    (e.g. 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'). Returns None for
    non-v3 vectors (v2/v4) or malformed input — the caller then falls back to
    the database-specific severity band."""
    if not vector or not vector.upper().startswith("CVSS:3"):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        scope_changed = m["S"] == "C"
        pr_key = m["PR"]
        pr = ({"N": 0.85, "L": 0.68, "H": 0.5} if scope_changed
              else {"N": 0.85, "L": 0.62, "H": 0.27})[pr_key]
        imp = {"H": 0.56, "L": 0.22, "N": 0.0}
        c, i, a = imp[m["C"]], imp[m["I"]], imp[m["A"]]
    except (KeyError, ValueError):
        return None

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (1.08 * (impact + exploitability) if scope_changed
           else impact + exploitability)
    return _cvss_roundup(min(raw, 10.0))


def _cvss_roundup(x: float) -> float:
    """CVSS v3.1 roundup — round up to one decimal, avoiding binary-float drift."""
    n = int(round(x * 100000))
    if n % 10000 == 0:
        return n / 100000.0
    return (math.floor(n / 10000) + 1) / 10.0


def _cvss_base(rec: dict) -> Optional[float]:
    for s in rec.get("severity", []):
        score = s.get("score")
        try:
            return float(score)
        except (TypeError, ValueError):
            # score is a CVSS vector string — compute the v3 base score from it
            vec = _cvss3_base_from_vector(str(score))
            if vec is not None:
                return vec
            continue
    return None


def _band(cvss: Optional[float]) -> str:
    if cvss is None:
        return "MEDIUM"
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def _severity(rec: dict) -> str:
    ds = (rec.get("database_specific") or {}).get("severity")
    if ds:
        return str(ds).upper()
    for aff in rec.get("affected", []):
        s = (aff.get("database_specific") or {}).get("severity")
        if s:
            return str(s).upper()
    return _band(_cvss_base(rec))


def enrich_match(rec: dict, pkg: Package, fixed: Optional[str],
                 epss: Mapping[str, float], kev: AbstractSet[str],
                 exploits: AbstractSet[str],
                 nvd: Optional[Mapping[str, dict]] = None) -> EnrichedMatch:
    cve = prefer_cve(rec)
    ep = epss.get(cve)
    # CVSS base: the OSV record's own vector/score first; if it carries none, fall back to the
    # NVD enrichment feed (CVE API 2.0 baseScore). The severity band follows the score used, so
    # an NVD-only CVSS no longer shows as the default MEDIUM.
    base = _cvss_base(rec)
    severity = _severity(rec)
    if base is None and nvd:
        info = nvd.get(cve) or {}
        nb = info.get("cvss_base")
        if isinstance(nb, (int, float)):
            base = float(nb)
            if not (rec.get("database_specific") or {}).get("severity"):
                severity = _band(base)
    return EnrichedMatch(
        cve=cve, osv_id=str(rec.get("id", "")), package=pkg.name,
        installed_version=pkg.version, fixed_version=fixed,
        severity=severity, cvss_base=base,
        epss=float(ep) if isinstance(ep, (int, float)) else None,
        kev=cve in kev,
        exploit_available="YES" if cve in exploits else None,
        ecosystem=pkg.ecosystem)


def match_vulns(inv: List[Package], feed: OSVFeed, epss_feed: Mapping[str, float],
                kev_set: AbstractSet[str], exploit_set: AbstractSet[str] = frozenset(),
                instance_id: str = "",
                nvd: Optional[Mapping[str, dict]] = None,
                notes: Optional[List[str]] = None) -> List[EnrichedMatch]:
    """Match a package inventory against an OSV feed with ecosystem-correct
    version comparison. Dedups (cve, binary-name) to kill source-vs-binary
    double-counting. ``nvd`` (optional) is the NVD enrichment map used to fill a
    CVSS base score the OSV record lacks.

    A version is text from a package database or a lockfile, and a comparator can refuse
    it (a number of several thousand digits is one int() will not parse). With ``notes``
    given, such a package is not compared, the rest of the inventory still is, and one note
    says how many packages were NOT CVE-matched. Without ``notes`` the exception is raised
    as before, because nothing would carry the gap."""
    out: List[EnrichedMatch] = []
    seen: set = set()
    uncompared: List[str] = []
    for pkg in inv:
        cmp = cmp_for(pkg.origin)
        recs = feed.query(pkg.ecosystem, pkg.name, pkg.purl)
        if pkg.source and pkg.source != pkg.name:
            recs = recs + feed.query(pkg.ecosystem, pkg.source)
        for rec in recs:
            try:
                affected, fixed = _record_affects(rec, pkg, cmp)
            except Exception as e:
                if notes is None:
                    raise
                uncompared.append(f"{pkg.name} {str(pkg.version)[:40]} "
                                  f"({type(e).__name__})")
                break                         # this package is not compared at all
            if not affected:
                continue
            cve = prefer_cve(rec)
            key = (cve, pkg.name)
            if key in seen:
                continue
            seen.add(key)
            out.append(enrich_match(rec, pkg, fixed, epss_feed, kev_set, exploit_set, nvd))
    if uncompared and notes is not None:
        more = len(uncompared) - 3
        notes.append(f"{len(uncompared)} package version(s) could not be compared with the "
                     f"vulnerability feed: {'; '.join(uncompared[:3])}"
                     f"{f' and {more} more' if more > 0 else ''} — those packages were NOT "
                     "CVE-matched")
    return out


def _record_affects(rec: dict, pkg: Package, cmp) -> Tuple[bool, Optional[str]]:
    """Does this OSV record affect this package? Requires an ecosystem+name match
    on one of the record's `affected` entries, then evaluates ECOSYSTEM ranges or
    the explicit `versions` list."""
    for aff in rec.get("affected", []):
        p = aff.get("package", {})
        # An entry or a package with no ecosystem never matches: canonicalising
        # both to "" must not turn "unknown" into "the same".
        eco = _eco_key(p.get("ecosystem"))
        if not eco or eco != _eco_key(pkg.ecosystem):
            continue
        aname = _name_key(pkg.ecosystem, p.get("name"))
        if aname not in (_name_key(pkg.ecosystem, pkg.name),
                         _name_key(pkg.ecosystem, pkg.source)):
            continue
        for rng in aff.get("ranges", []):
            rtype = rng.get("type")
            # SEMVER ranges (npm/Go/crates.io) ALWAYS use the semver comparator,
            # regardless of origin; ECOSYSTEM ranges use the origin's comparator.
            if rtype == "SEMVER":
                rcmp = semver_vercmp
            elif rtype == "ECOSYSTEM":
                rcmp = cmp
            else:
                continue                      # GIT ranges are not version-evaluable here
            ok, fixed = version_affected(pkg.version, rng.get("events", []), rcmp)
            if ok:
                return True, fixed
        vlist = aff.get("versions") or []
        if pkg.version in vlist:
            return True, None
        # EVR-stripping fallback is rpm/dpkg-only: a language prerelease like
        # '1.2.3-beta' must NOT collapse to '1.2.3' and false-match versions:['1.2.3'].
        if pkg.origin in ("rpm", "dpkg") and _to_evr(pkg.version).version in vlist:
            return True, None
    return False, None


# ── language dependency lockfile parsers (app-dependency CVE = CWPP-06) ───────
# Each yields the existing Package dataclass; the OSV pipeline (match_vulns/OSVFeed/
# version_affected) is reused UNCHANGED. source=name suppresses match_vulns' Linux
# binary-vs-source second query; arch="". ecosystem is the byte-exact OSV string.
_OSV_ECO = {"npm": "npm", "pypi": "PyPI", "go": "Go", "gem": "RubyGems",
            "cargo": "crates.io", "maven": "Maven"}


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name or "").lower()


def _lang_purl(origin: str, name: str, version: str) -> str:
    if origin == "npm":
        nm = ("%40" + name[1:]) if name.startswith("@") else name
        return f"pkg:npm/{nm}@{version}"
    if origin == "pypi":
        return f"pkg:pypi/{name}@{version}"
    if origin == "go":
        return f"pkg:golang/{name}@v{version}"
    if origin == "gem":
        return f"pkg:gem/{name}@{version}"
    if origin == "cargo":
        return f"pkg:cargo/{name}@{version}"
    if origin == "maven":
        gid, _, aid = name.partition(":")
        return f"pkg:maven/{gid}/{aid}@{version}"
    return f"pkg:{origin}/{name}@{version}"


def _lang_pkg(origin: str, name: str, version: str) -> Package:
    return Package(name=name, version=version, arch="", source=name,
                   source_version=version, ecosystem=_OSV_ECO[origin],
                   purl=_lang_purl(origin, name, version), origin=origin)


def _asdict_text(data) -> str:
    return data.decode("utf-8", "replace") if isinstance(data, (bytes, bytearray)) else (data or "")


def _json_manifest(data, what: str):
    """Decode a JSON manifest or raise a ValueError naming it.

    These parsers used to turn ANY decode failure into an empty inventory, so a
    truncated, corrupt or too-deeply-nested lockfile read as a project with no
    dependencies: the false clean this module refuses elsewhere. The ValueError reaches
    ``collect_app_packages``, which records it against the file."""
    try:
        return json.loads(_asdict_text(data))
    except RecursionError:
        raise ValueError(f"{what} nests deeper than the JSON decoder reads; none of its "
                         f"packages were inventoried") from None
    except (ValueError, TypeError, UnicodeDecodeError) as e:
        raise ValueError(f"{what} is not valid JSON ({type(e).__name__}); none of its "
                         f"packages were inventoried") from None


def parse_package_lock(data) -> List[Package]:
    """npm package-lock.json / npm-shrinkwrap.json (lockfileVersion 1 vs 2/3).

    lockfileVersion 1 nests ``dependencies`` once per node_modules level. The walk is
    iterative over an explicit stack, so a decodable document is inventoried WHOLE at
    any depth: it is already in memory, bounded by the side-scan's per-file byte cap,
    and the walk is linear in it. Before, it recursed once per level, and a deep
    lockfile raised RecursionError, which the side-scan caught and turned into "every
    package of this file dropped".

    A document nested deeper than ``json.loads`` itself can read is a ValueError saying
    so, which ``collect_app_packages`` records as a scan note. It used to be swallowed
    into an empty list, so the file read as a project with no dependencies. Text that
    is not JSON at all still yields nothing, as before."""
    out: List[Package] = []
    d = _json_manifest(data, "package-lock.json")
    seen = set()

    def add(name, ver):
        if name and ver and isinstance(ver, str) and (name, ver) not in seen:
            seen.add((name, ver))
            out.append(_lang_pkg("npm", name, ver))

    lfv = d.get("lockfileVersion", 1)
    if lfv >= 2 and isinstance(d.get("packages"), dict):
        for path, meta in d["packages"].items():
            if not path or not isinstance(meta, dict) or meta.get("link"):
                continue                      # "" is the root project; link=workspace symlink
            # workspace members are keyed by on-disk path (no node_modules/) — use meta name
            name = (path.rsplit("node_modules/", 1)[-1] if "node_modules/" in path
                    else meta.get("name"))
            add(name, meta.get("version"))
    else:
        # Pre-order, as the recursive walk was, over an explicit stack of iterators.
        deps = d.get("dependencies")
        stack = [iter(deps.items())] if isinstance(deps, dict) else []
        while stack:
            item = next(stack[-1], None)
            if item is None:
                stack.pop()
                continue
            name, node = item
            if isinstance(node, dict):
                add(name, node.get("version"))
                kids = node.get("dependencies")
                if isinstance(kids, dict) and kids:
                    stack.append(iter(kids.items()))
    return out


def parse_yarn_lock(data) -> List[Package]:
    """Yarn v1 classic (custom text) + Yarn Berry v2+ (YAML-ish). The resolved
    exact version is the `version "x"` / `version: x` line; descriptors hold ranges."""
    text = _asdict_text(data)
    out: List[Package] = []
    seen = set()
    descriptors: List[str] = []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] not in (" ", "\t"):                 # block header (descriptor keys)
            hdr = raw.rstrip(":").strip()
            if "@" not in hdr:                        # Berry structural key (__metadata:) — skip
                descriptors = []
                continue
            descriptors = [d.strip().strip('"') for d in hdr.split(",")]
            continue
        m = re.match(r'\s*version:?\s+"?([^"\s]+)"?\s*$', raw)
        if not m or not descriptors:
            continue
        ver = m.group(1)
        for desc in descriptors:
            # Berry protocol: name@npm:range / name@workspace:... — keep only npm/plain
            if "@npm:" in desc:
                name = desc.split("@npm:", 1)[0]
            elif re.search(r"@(workspace|file|link|portal|patch|exec):", desc):
                continue
            else:
                name = desc.rsplit("@", 1)[0]
            name = name.strip()
            if name and (name, ver) not in seen:
                seen.add((name, ver))
                out.append(_lang_pkg("npm", name, ver))
        descriptors = []
    return out


def parse_pipfile_lock(data) -> List[Package]:
    """Pipenv Pipfile.lock (JSON; default + develop, versions stored as '==X')."""
    out: List[Package] = []
    d = _json_manifest(data, "Pipfile.lock")
    if not isinstance(d, dict):
        raise ValueError("Pipfile.lock is not a JSON object; none of its packages were "
                         "inventoried")
    seen = set()
    for group in ("default", "develop"):
        for name, meta in (d.get(group) or {}).items():
            ver = meta.get("version") if isinstance(meta, dict) else None
            if not ver or not isinstance(ver, str):
                continue                      # VCS/editable entries have no version
            v = ver[2:] if ver.startswith("==") else ver
            nm = _pep503(name)
            if (nm, v) not in seen:
                seen.add((nm, v))
                out.append(_lang_pkg("pypi", nm, v))
    return out


def parse_poetry_lock(data) -> List[Package]:
    """Poetry poetry.lock (TOML [[package]]). Minimal stdlib-only regex reader
    (3.10-compatible, no tomllib). Skips git/directory/file/url sources."""
    text = _asdict_text(data)
    out: List[Package] = []
    seen = set()

    def _close(blk: Optional[dict]) -> None:
        if not blk or "name" not in blk or "version" not in blk or blk.get("skip"):
            return
        name, v = _pep503(blk["name"]), blk["version"]
        if (name, v) not in seen:
            seen.add((name, v))
            out.append(_lang_pkg("pypi", name, v))

    # One pass, one anchored match per line. The earlier reader searched each block three
    # times with a multi-line pattern whose leading whitespace could span lines, which is
    # quadratic in a run of blank lines (review finding SS-4).
    blk: Optional[dict] = None
    for line in text.split("\n"):
        body = line.strip()
        if body == "[[package]]" and line.startswith("[[package]]"):
            _close(blk)
            blk = {}
            continue
        if blk is None or not body:
            continue
        m = _POETRY_FIELD.match(body)
        if not m:
            continue
        key, val = m.group(1), m.group(2)
        if key == "type":
            if val in ("git", "directory", "file", "url"):
                blk["skip"] = True            # non-PyPI source
        else:
            blk.setdefault(key, val)          # the first one in the block, as before
    _close(blk)
    return out


_POETRY_FIELD = re.compile(r'(name|version|type)\s*=\s*"([^"]+)"')


def _toml_packages(text: str):
    """Yield {key: str-val} for each [[package]] block, stopping at the first
    sub-table line. Enough for poetry.lock/Cargo.lock top-level string fields."""
    for blk in re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]:
        fields: Dict[str, str] = {}
        for line in blk.splitlines():
            if line.startswith("["):
                break
            m = re.match(r'\s*([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"', line)
            if m:
                fields.setdefault(m.group(1), m.group(2))
        if fields:
            yield fields


def parse_cargo_lock(data) -> List[Package]:
    """Rust Cargo.lock (TOML [[package]]). Only real crates.io registry releases."""
    out: List[Package] = []
    seen = set()
    for f in _toml_packages(_asdict_text(data)):
        name, ver, src = f.get("name"), f.get("version"), f.get("source", "")
        if not name or not ver or not src.startswith("registry+"):
            continue                          # workspace crate / git+ / path+ -> skip
        if (name, ver) not in seen:
            seen.add((name, ver))
            out.append(_lang_pkg("cargo", name, ver))
    return out


def parse_go_mod(data) -> List[Package]:
    """Go go.mod require directives (MVS-selected versions; go.sum is NOT used —
    it over-reports). Honors single-line AND factored-block replace/exclude, and
    version-qualified replaces; strips the leading 'v'."""
    text = _asdict_text(data)
    lines = text.splitlines()
    out: List[Package] = []
    seen = set()
    # replaces keyed by (path, lhs_version_or_None); value None = local-path replace
    replaces: Dict[Tuple[str, Optional[str]], Optional[Tuple[str, Optional[str]]]] = {}
    excludes = set()

    def record_replace(entry: str):
        m = re.match(r'^(\S+)(?:\s+(\S+))?\s+=>\s+(\S+)(?:\s+(\S+))?\s*$',
                     entry.split("//", 1)[0].strip())
        if not m:
            return
        old, oldv, new, newv = m.group(1), m.group(2), m.group(3), m.group(4)
        replaces[(old, oldv)] = None if new.startswith((".", "/")) else (new, newv)

    def record_exclude(entry: str):
        p = entry.split("//", 1)[0].split()
        if len(p) >= 2:
            excludes.add((p[0], p[1]))

    # pass 1 — collect replace/exclude (single-line + factored block)
    block = None
    for line in lines:
        s = line.strip()
        if block == "replace":
            if s == ")":
                block = None
            elif s:
                record_replace(s)
            continue
        if block == "exclude":
            if s == ")":
                block = None
            elif s:
                record_exclude(s)
            continue
        if s.startswith("replace ("):
            block = "replace"
        elif s.startswith("exclude ("):
            block = "exclude"
        elif s.startswith("replace "):
            record_replace(s[8:])
        elif s.startswith("exclude "):
            record_exclude(s[8:])

    def add(path, ver):
        if (path, ver) in excludes:
            return
        r_key = (path, ver) if (path, ver) in replaces else (
            (path, None) if (path, None) in replaces else None)
        if r_key is not None:
            r = replaces[r_key]
            if r is None or r[1] is None:
                return                        # replaced by a local path -> not a release
            path, ver = r[0], r[1]
        v = ver[1:] if ver[:1] == "v" else ver
        if path and v and (path, v) not in seen:
            seen.add((path, v))
            out.append(_lang_pkg("go", path, v))

    # pass 2 — requires
    in_block = False
    for line in lines:
        s = line.strip()
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block:
            if s == ")":
                in_block = False
                continue
            if s and not s.startswith("//"):
                parts = s.split()
                if len(parts) >= 2:
                    add(parts[0], parts[1])
        elif s.startswith("require "):
            parts = s[8:].split()
            if len(parts) >= 2:
                add(parts[0], parts[1])
    return out


def parse_gemfile_lock(data) -> List[Package]:
    """Ruby Gemfile.lock — the GEM section's specs: block (4-space-indented resolved
    versions in parens). Strips a platform suffix (nokogiri (1.15.0-x86_64-linux))."""
    text = _asdict_text(data)
    out: List[Package] = []
    seen = set()
    section = None
    in_specs = False
    for line in text.splitlines():
        if line and not line[0].isspace():
            section = line.strip()
            in_specs = False
            continue
        if section == "GEM" and line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs:
            m = re.match(r'^    ([A-Za-z0-9._-]+) \(([^)]+)\)\s*$', line)
            if m:
                name = m.group(1)
                ver = m.group(2).split("-", 1)[0]      # drop platform suffix
                if (name, ver) not in seen:
                    seen.add((name, ver))
                    out.append(_lang_pkg("gem", name, ver))
    return out


def parse_requirements(data) -> List[Package]:
    """pip requirements.txt — best-effort: only single '==' / '===' exact pins
    (a manifest, not a lockfile; ranges and transitive deps are not captured)."""
    text = _asdict_text(data)
    out: List[Package] = []
    seen = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0]                   # drop env marker
        # drop pip-compile/pip-freeze --hash options and a trailing '\' continuation
        # (a hash-pinned exact pin is still an exact pin — must not be silently dropped)
        line = re.split(r'\s+(?:--hash|\\)', line, 1)[0].strip()
        m = re.match(r'^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s,;]+)\s*$', line)
        if not m or "*" in m.group(2):                # wildcard pin is a range
            continue
        nm, ver = _pep503(m.group(1)), m.group(2)
        if (nm, ver) not in seen:
            seen.add((nm, ver))
            out.append(_lang_pkg("pypi", nm, ver))
    return out


# Installed-package metadata (no lockfile needed) — container/Lambda artifacts often
# ship the INSTALLED tree (node_modules, site-packages, gems) with no lockfile.
def parse_node_package_json(data) -> List[Package]:
    """An INSTALLED node_modules/<pkg>/package.json -> [Package] (npm). Only valid
    under node_modules/ (there the version is the exact resolved release)."""
    d = _json_manifest(data, "package.json")
    if not isinstance(d, dict):
        return []
    name, ver = d.get("name"), d.get("version")
    if not name or not isinstance(ver, str) or not ver:
        return []
    return [_lang_pkg("npm", name, ver)]


def parse_python_metadata(data) -> List[Package]:
    """An installed *.dist-info/METADATA or *.egg-info/PKG-INFO (RFC822 headers) ->
    [Package] (PyPI)."""
    name = ver = None
    for line in _asdict_text(data).splitlines():
        if not line:
            break                             # a truly-empty line ends the header block
        if line[:1] in (" ", "\t"):
            continue                          # folded continuation line (may be blank-ish)
        if line.startswith("Name:") and name is None:
            name = line[5:].strip()
        elif line.startswith("Version:") and ver is None:
            ver = line[8:].strip()
    if not name or not ver:
        return []
    return [_lang_pkg("pypi", _pep503(name), ver)]


def parse_gemspec_name(path: str) -> List[Package]:
    """An installed specifications/<name>-<version>[-platform].gemspec -> [Package]
    (RubyGems), taken from the filename (the gemspec body is executable Ruby)."""
    base = path.rsplit("/", 1)[-1]
    if not base.endswith(".gemspec"):
        return []
    # <name>-<version>[-<platform>]; name may itself contain '-<digit>' segments, so the
    # version is the LAST dash-then-digit token (greedy name), platform stripped.
    m = re.match(r'^(.+)-(\d[\d.]*(?:\.[A-Za-z][\w.]*)?)(?:-[A-Za-z][\w.]*(?:-[\w.]+)*)?$',
                 base[:-len(".gemspec")])
    if not m:
        return []
    return [_lang_pkg("gem", m.group(1), m.group(2))]


_LOCKFILE_PARSERS = {
    "package-lock.json":   parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock":           parse_yarn_lock,
    "Pipfile.lock":        parse_pipfile_lock,
    "poetry.lock":         parse_poetry_lock,
    "Cargo.lock":          parse_cargo_lock,
    "go.mod":              parse_go_mod,
    "Gemfile.lock":        parse_gemfile_lock,
    "requirements.txt":    parse_requirements,
}


def collect_app_packages(ext: FilesystemExtractor,
                         roots=("/app", "/srv", "/opt", "/var/task", "/home", "/var/www",
                                "/usr/src", "/usr/local/src", "/usr/local/lib", "/usr/lib",
                                "/usr/lib64", "/usr/local/bundle", "/workspace", "/code", "/root"),
                         max_files: int = 200000, max_file_bytes: int = 5_000_000,
                         notes: Optional[List[str]] = None) -> List[Package]:
    """Walk the extracted filesystem for language dependency lockfiles AND installed-
    package metadata (node_modules/*/package.json, *.dist-info/METADATA, *.egg-info/
    PKG-INFO, gems specifications/*.gemspec) and return a de-duplicated Package
    inventory (fed to the unchanged OSV matcher = CWPP-06). Installed metadata gives
    recall on container/Lambda artifacts that ship no lockfile. Fail-open."""
    out: List[Package] = []
    seen = set()
    failures = [0]

    def _emit(pkgs):
        for p in pkgs:
            key = (p.origin, p.name, p.version)
            if key not in seen:
                seen.add(key)
                out.append(p)

    def _note(msg: str) -> None:
        # Every unread manifest is COUNTED; only the first _MANIFEST_NOTE_CAP are spelled
        # out, and the remainder is stated, so a tree of broken vendored package.json files
        # cannot flood the scan notes or hide behind a cap.
        failures[0] += 1
        if notes is not None and failures[0] <= _MANIFEST_NOTE_CAP:
            notes.append(msg)

    for root in roots:
        try:
            walked = 0
            for path in ext.walk(root, max_files):
                walked += 1
                base = path.rsplit("/", 1)[-1]
                parser = _LOCKFILE_PARSERS.get(base)
                if parser is not None:
                    fn = parser
                elif base == "package.json" and "node_modules/" in path:
                    # only an npm PACKAGE ROOT: <name>/package.json or @scope/<name>/
                    # package.json — NOT a test fixture / vendored copy deeper in the tree
                    tail = path.rsplit("node_modules/", 1)[-1].split("/")
                    if not (len(tail) == 2 or (len(tail) == 3 and tail[0].startswith("@"))):
                        continue
                    fn = parse_node_package_json
                elif (base == "METADATA" and ".dist-info/" in path) or \
                     (base == "PKG-INFO" and ".egg-info/" in path):
                    fn = parse_python_metadata
                elif base.endswith(".gemspec") and "specifications/" in path:
                    _emit(parse_gemspec_name(path))          # from filename, no read
                    continue
                else:
                    continue
                data = ext.read_file(path)
                if not data:
                    continue
                if len(data) > max_file_bytes:
                    # Skipped files used to vanish without a word, so a monorepo's large
                    # lockfile read as "no dependencies" (AccuKnox parity P0.10 follow-up).
                    _note(f"manifest {path} not read: {len(data)} bytes exceeds the "
                          f"{max_file_bytes}-byte cap; its packages are not inventoried")
                    continue
                try:
                    _emit(fn(data))
                except Exception as e:
                    _note(f"manifest parse failed for {path}: {e}")
            if walked >= max_files and notes is not None:
                notes.append(f"app-package walk truncated at max_files={max_files} under "
                             f"{root} — inventory may be incomplete")
        except Exception as e:
            # The walk of this root stopped on an error. The manifests it had not reached
            # are unread, which is not the same as there being none.
            if notes is not None:
                notes.append(f"app-package walk of {root} stopped on an error "
                             f"({type(e).__name__}: {str(e)[:120]}) — manifests under {root} "
                             "are PARTIALLY inventoried")
            continue
    if notes is not None and failures[0] > _MANIFEST_NOTE_CAP:
        notes.append(f"... and {failures[0] - _MANIFEST_NOTE_CAP} more manifest(s) not read "
                     f"({failures[0]} in all); the inventory is incomplete")
    return out


_MANIFEST_NOTE_CAP = 50


# ── SBOM export (CycloneDX 1.5 + SPDX 2.3) ───────────────────────────────────
# Pure + deterministic: timestamps/serial/namespace are passed in (never generated
# here), so identical inventory -> byte-identical SBOM (testable, reproducible).
def _sbom_components(packages: List[Package]) -> List[Package]:
    seen, out = set(), []
    for p in packages:
        key = p.purl or (p.origin, p.name, p.version)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def sbom_cyclonedx(packages: List[Package], *, created: Optional[str] = None,
                   component_name: str = "scanned-workload",
                   serial: Optional[str] = None) -> dict:
    """CycloneDX 1.5 SBOM document (dict; caller json.dumps). Each Package -> a
    library component with name/version/purl and a purl bom-ref."""
    comps = _sbom_components(packages)
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "container", "name": component_name}},
        "components": [
            {"type": "library",
             "bom-ref": p.purl or f"{p.origin}:{p.name}@{p.version}",
             "name": p.name, "version": p.version,
             **({"purl": p.purl} if p.purl else {})}
            for p in comps
        ],
    }
    if serial:
        doc["serialNumber"] = serial
    if created:
        doc["metadata"]["timestamp"] = created
    return doc


def sbom_spdx(packages: List[Package], *, created: Optional[str] = None,
              name: str = "scanned-workload",
              namespace: str = "https://overwatch.local/sbom/scanned-workload") -> dict:
    """SPDX 2.3 SBOM document (dict; caller json.dumps). Each Package -> an SPDX
    package with versionInfo + a PACKAGE-MANAGER purl externalRef."""
    comps = _sbom_components(packages)
    pkgs = []
    for i, p in enumerate(comps):
        entry = {
            "SPDXID": f"SPDXRef-Package-{i}",
            "name": p.name,
            "versionInfo": p.version,
            "downloadLocation": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        if p.purl:
            entry["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": p.purl}]
        pkgs.append(entry)
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": namespace,
        "creationInfo": {"creators": ["Tool: MonitorCloud-sidescan"]},
        "packages": pkgs,
    }
    if created:
        doc["creationInfo"]["created"] = created
    return doc


# ── secrets ───────────────────────────────────────────────────────────────────
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_SECRET_PATHS = [
    ("ssh-private-key", re.compile(r"/\.ssh/id_[^/]*$")),
    ("ssh-private-key", re.compile(r"/etc/ssh/ssh_host_.*_key$")),
    ("aws-credentials", re.compile(r"/\.aws/credentials$")),
    ("kubeconfig", re.compile(r"/\.kube/config$")),
    ("kubeconfig", re.compile(r"/etc/kubernetes/admin\.conf$")),
    ("dotenv", re.compile(r"/\.env$")),
    ("netrc", re.compile(r"/\.netrc$")),
    ("pgpass", re.compile(r"/\.pgpass$")),
    ("docker-config", re.compile(r"/\.docker/config\.json$")),
]

_SECRET_CONTENT = [
    # NOT entropy-gated: AKIA/ASIA + 16 base32 is a deterministic, near-zero-FP
    # prefix format whose max Shannon entropy (log2(20)=4.32) sits at the 4.0 gate,
    # so gating would drop the majority of real key IDs. _SECRET_DENY covers examples.
    ("aws-access-key", re.compile(rb"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), False),
    ("private-key", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), False),
    ("github-pat", re.compile(rb"\bghp_[0-9A-Za-z]{36}\b"), False),
    ("slack-token", re.compile(rb"\bxox[baprs]-[0-9A-Za-z-]{10,}"), False),
    ("jwt", re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"), True),
    ("gcp-service-account", re.compile(rb'"type"\s*:\s*"service_account"'), False),
]

_SECRET_DENY = {"AKIAIOSFODNN7EXAMPLE", "changeme", "EXAMPLE"}


def _preview(m: bytes) -> str:
    s = m.decode("utf-8", "replace")
    if len(s) <= 10:
        return s[:2] + "…"
    return s[:4] + "…" + s[-4:]


def scan_secrets(ext: FilesystemExtractor, roots=("/home", "/root", "/etc", "/var/www", "/opt", "/srv"),
                 max_files: int = 20000, max_file_bytes: int = 1_000_000,
                 entropy_min: float = 4.0,
                 notes: Optional[List[str]] = None) -> List[SecretFinding]:
    """Scan the extracted filesystem for on-disk secrets: known sensitive paths +
    content regexes (entropy-gated for the noisy ones). Only a first4…last4
    preview is retained — never the secret itself. ``max_files`` is one budget across
    all ``roots``; when it runs out with files left, ``notes`` says where the scan
    stopped and which roots it never reached."""
    out: List[SecretFinding] = []
    scanned = 0
    seen_paths: set = set()
    # (a) known sensitive paths
    for ri, root in enumerate(roots):
        capped = False
        # One more than the budget that is left: a path past it is how the cap is seen.
        for path in ext.walk(root, max_files - scanned + 1):
            if scanned >= max_files:
                capped = True
                break
            for kind, rx in _SECRET_PATHS:
                if rx.search(path) and not path.endswith(".pub"):
                    out.append(SecretFinding(kind=kind, path=path, line=0,
                                             match_preview="(file present)", entropy=0.0,
                                             severity="HIGH"))
                    seen_paths.add(path)
            # (b) content scan
            data = ext.read_file(path)
            scanned += 1
            if not data or len(data) > max_file_bytes:
                continue
            for kind, rx, entropy_gated in _SECRET_CONTENT:
                for m in rx.finditer(data):
                    tok = m.group(0)
                    tok_s = tok.decode("utf-8", "replace")
                    if any(d in tok_s for d in _SECRET_DENY):
                        continue
                    if entropy_gated and shannon_entropy(tok_s) < entropy_min:
                        continue
                    line = data[:m.start()].count(b"\n") + 1
                    out.append(SecretFinding(kind=kind, path=path, line=line,
                                             match_preview=_preview(tok),
                                             entropy=round(shannon_entropy(tok_s), 2),
                                             severity="HIGH"))
        if capped:
            if notes is not None:
                notes.append(file_cap_note("secret scan", max_files, root, roots[ri + 1:]))
            break
    return out


def file_cap_note(what: str, max_files: int, root: str, unreached) -> str:
    """The note a scan leaves when its file budget ran out with files still unread."""
    rest = ", ".join(unreached)
    return (f"{what} stopped at its {max_files}-file budget under {root} — the rest of "
            f"{root}{f' and all of {rest}' if rest else ''} was NOT scanned")


def scan_text_secrets(data, source: str = "", entropy_min: float = 4.0) -> List[SecretFinding]:
    """Scan an in-memory blob (e.g. EC2 user-data, a config string) for embedded
    secrets using the same content regexes as scan_secrets. Only a first4…last4
    preview is retained — never the secret itself."""
    out: List[SecretFinding] = []
    if not data:
        return out
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    for kind, rx, entropy_gated in _SECRET_CONTENT:
        for m in rx.finditer(data):
            tok = m.group(0)
            tok_s = tok.decode("utf-8", "replace")
            if any(d in tok_s for d in _SECRET_DENY):
                continue
            if entropy_gated and shannon_entropy(tok_s) < entropy_min:
                continue
            line = data[:m.start()].count(b"\n") + 1
            out.append(SecretFinding(kind=kind, path=source, line=line,
                                     match_preview=_preview(tok),
                                     entropy=round(shannon_entropy(tok_s), 2),
                                     severity="HIGH"))
    return out


# ── graph emit (HAS_VULN edges, 1:1 with Inspector) ──────────────────────────
def to_has_vuln_edges(instance_arn: str, matches: List[EnrichedMatch],
                      snapshot_id: str = "", scan_source: str = "side-scan") -> List[VulnEdge]:
    """Convert enriched matches to graph-ready HAS_VULN edges whose props match
    aws_live_scanner._check_vuln exactly (so aws_correlate is unchanged), plus a
    few harmless side-scan extras (fixed_version/package/installed_version/source).

    ``scan_source`` labels edge provenance ("side-scan" by default; the external
    ingest lane passes "ingest:<tool>" so an owned CVE's origin is queryable
    without widening the frozen EnrichedMatch)."""
    out: List[VulnEdge] = []
    for m in matches:
        props = {
            "cve": m.cve, "severity": m.severity, "epss": m.epss, "kev": m.kev,
            "exploit_available": m.exploit_available,
            "fix_available": "YES" if m.fixed_version else "NO",
            "finding_arn": f"{scan_source}:{snapshot_id}:{m.cve}",
            "fixed_version": m.fixed_version, "package": m.package,
            # NB: prop key must NOT be "source"/"target"/"id"/"kind" — those
            # collide with the node-link edge-endpoint keys in graph.to_dict().
            "installed_version": m.installed_version, "scan_source": scan_source,
        }
        out.append(VulnEdge(node_arn=instance_arn, cve=m.cve, props=props))
    return out


def emit_node_vuln_edges(graph, node_id: str, node_kind: str,
                         matches: List[EnrichedMatch], snapshot_id: str = "",
                         scan_source: str = "side-scan", **node_props) -> int:
    """Emit HAS_VULN edges from an arbitrary-kind node (ECRImage / LambdaFunction /
    EC2Instance) to Vulnerability nodes. MERGE-idempotent, so it converges byte-for-byte
    with the Inspector paths that build the same node ids (CWPP-05 / LMB-07 / VULN-*).

    ``scan_source`` is threaded to ``to_has_vuln_edges`` for ingest provenance."""
    graph.add_node(node_id, node_kind, **node_props)
    n = 0
    for e in to_has_vuln_edges(node_id, matches, snapshot_id, scan_source):
        graph.add_node(e.cve, "Vulnerability", severity=e.props["severity"],
                       epss=e.props["epss"], kev=e.props["kev"],
                       exploit_available=e.props["exploit_available"],
                       fix_available=e.props["fix_available"])
        graph.add_edge(node_id, e.cve, "HAS_VULN", **e.props)
        n += 1
    return n


def emit_vuln_edges(graph, instance_arn: str, instance_id: str,
                    matches: List[EnrichedMatch], snapshot_id: str = "") -> int:
    """Mutate the SecurityGraph directly (MERGE-idempotent, converges with
    Inspector). Returns the number of HAS_VULN edges added. The instance node
    kind MUST be EC2Instance or aws_correlate._path_exploitability skips it."""
    graph.add_node(instance_arn, "EC2Instance", instance_id=instance_id)
    n = 0
    for e in to_has_vuln_edges(instance_arn, matches, snapshot_id):
        graph.add_node(e.cve, "Vulnerability", severity=e.props["severity"],
                       epss=e.props["epss"], kev=e.props["kev"],
                       exploit_available=e.props["exploit_available"],
                       fix_available=e.props["fix_available"])
        graph.add_edge(instance_arn, e.cve, "HAS_VULN", **e.props)
        n += 1
    return n


# ── orchestrator ──────────────────────────────────────────────────────────────
def sidescan_filesystem(ext: FilesystemExtractor, feed: Optional[OSVFeed],
                        epss: Mapping[str, float], kev: AbstractSet[str],
                        exploits: AbstractSet[str] = frozenset(), *,
                        instance_id: str = "", do_secrets: bool = True,
                        do_malware: bool = True) -> SideScanResult:
    """End-to-end pure side-scan of an extracted filesystem. Fail-open at every
    step: each degradation is a `notes` entry, never a crash or phantom finding."""
    notes: List[str] = []
    osr = None
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        data = ext.read_file(p)
        if data:
            osr = parse_os_release(data)
            break

    # OS package inventory (best-effort; may be empty for a scratch/app-only image)
    packages: List[Package] = []
    inventory_failed = False                 # an Unsupported database has its own note
    if osr is None:
        # Windows host? Probe the registry SOFTWARE hive so a Windows host is NOT silently
        # reported as "os-release skipped" (a misleading false-clean). The regf walker is
        # DEFERRED (parse_windows_software_hive); Windows OS-vuln coverage ships agentlessly
        # via the WINVULN (SSM patch-compliance) section, not the side-scan.
        sw = None
        for wp in ("/Windows/System32/config/SOFTWARE",   # leading-slash convention (real extractor)
                   "/windows/system32/config/SOFTWARE",
                   "Windows/System32/config/SOFTWARE",
                   "windows/system32/config/SOFTWARE"):
            sw = ext.read_file(wp)
            if sw is not None:
                break
        if sw is not None:
            notes.extend(parse_windows_software_hive(sw))
        else:
            notes.append("no /etc/os-release readable — OS package inventory skipped")
    elif not osr.pkgmgr:
        notes.append(f"unknown distro '{osr.id}' — OS package inventory skipped")
    elif not osr.ecosystem:
        notes.append(f"no OSV ecosystem for '{osr.id}:{osr.version_id}' — OS packages unmatched")
        try:
            packages = collect_inventory(ext, osr, notes)
        except Unsupported as e:
            notes.append(f"package DB not decodable ({e}) — OS inventory skipped for this host")
            inventory_failed = True
    elif osr.id == "amzn":
        # Amazon Linux advisories are ALAS, NOT published to OSV, so there is no feed to
        # match against. Inventory the host anyway, but say so explicitly — otherwise an
        # AL2/AL2023 host (the default EC2 distro) reads as clean when it was never checked.
        notes.append(f"no OS-vulnerability feed for Amazon Linux {osr.version_id} "
                     f"(ALAS is not in OSV) — OS packages inventoried but not CVE-matched")
        try:
            packages = collect_inventory(ext, osr, notes)
        except Unsupported as e:
            notes.append(f"package DB not decodable ({e}) — OS inventory skipped for this host")
            inventory_failed = True
    else:
        try:
            packages = collect_inventory(ext, osr, notes)
        except Unsupported as e:
            notes.append(f"package DB not decodable ({e}) — OS inventory skipped for this host")
            inventory_failed = True

    if osr is not None and osr.pkgmgr and not packages and not inventory_failed:
        # A known distribution with no package read: the database is not where the parsers
        # look (a distroless layout, a path behind a link), was not readable, or is empty.
        # None of those is a host with nothing installed.
        notes.append(f"'{osr.id}' is a {osr.pkgmgr} distribution, but no {osr.pkgmgr} package "
                     "database was read (absent from where the parsers look, unreadable, or "
                     "listing nothing installed) — the OS package inventory is EMPTY and no "
                     "OS CVE was matched; this is not a clean result")

    # language app-dependency inventory (independent of OS detection = CWPP-06)
    packages = packages + collect_app_packages(ext, notes=notes)

    vulns: List[EnrichedMatch] = []
    if feed is None:
        notes.append("no vulnerability feed (--vuln-db) — CVE match skipped; inventory only")
    elif packages:
        vulns = match_vulns(packages, feed, epss, kev, exploits, instance_id=instance_id,
                            notes=notes)
    secrets = scan_secrets(ext, notes=notes) if do_secrets else []
    malware: List["MalwareFinding"] = []
    if do_malware:
        from engine import aws_sidescan_malware         # near use; avoids an import cycle
        malware = aws_sidescan_malware.scan_malware(ext, notes=notes)
    # An extractor that reads a real disk (aws_sidescan_vfs.FsExtractor) records what it
    # could NOT see: unreadable entries, files over its read cap, walks cut short, fstab
    # mounts the volume does not hold. Those are part of the result — a partial inventory
    # must say it is partial, or it reads as a smaller clean one.
    ext_notes = getattr(ext, "notes", None)
    if isinstance(ext_notes, (list, tuple)):
        for n in ext_notes:
            if isinstance(n, str) and n not in notes:
                notes.append(n)
    return SideScanResult(os=osr, packages=packages, vulns=vulns, secrets=secrets,
                          malware=malware, notes=notes)
