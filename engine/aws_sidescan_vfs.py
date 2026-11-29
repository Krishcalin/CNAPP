#!/usr/bin/env python3
"""aws_sidescan_vfs.py — the plumbing under the userspace filesystem readers of the
agentless side-scan (CWPP).

The ext4, xfs and LVM readers (:mod:`aws_sidescan_ext4`, :mod:`aws_sidescan_xfs`,
:mod:`aws_sidescan_lvm`) read a snapshot's bytes directly, in pure Python, with nothing
mounted and nothing executed. This module holds what they share:

* **bounded block devices** (:class:`BlockDev` and its views). A read returns exactly the
  bytes asked for or raises; a read outside the device — the partition, the logical
  volume, the image — is refused, so a corrupt pointer can never make a reader return
  bytes from somewhere else on the disk.
* **checksums**: CRC-32C (ext4 ``metadata_csum``, every xfs v5 structure), CRC-16
  (ext4 ``gdt_csum``) and LVM2's CRC.
* **the refusal types**. :class:`FsUnsupported` is a feature this code does not implement
  (it is named, and the volume is refused rather than guessed at); :class:`FsCorrupt` is a
  structure that failed its magic, checksum, owner or bounds check. Both are
  :class:`aws_sidescan_ebs.SideScanUnavailable`, so the scanner's existing fail-open turns
  either into a CWPP-04 "NOT EVALUATED" row, never a clean host.
* :class:`FsExtractor` — the :class:`aws_sidescan.FilesystemExtractor` the side-scan
  pipeline consumes (``read_file`` / ``exists`` / ``walk`` / ``stat``), over one root
  filesystem plus the filesystems its ``/etc/fstab`` mounts from the same volume. Path
  resolution is confined to the image: ``..`` stops at the root, an absolute symlink
  restarts at the image root (never the scanner's), and symlink chains are bounded the
  way the kernel bounds them (40). Files above a byte cap are not read. A walk that stops
  early — the caller's ``max_files``, the entry budget, the depth limit — says so in
  :attr:`FsExtractor.notes`, and so does every entry that could not be read: an
  incomplete inventory is reported as incomplete, never as a smaller clean one.

Pure stdlib. No network, no subprocess, no mount, no write.
"""
from __future__ import annotations

import stat as _stat
import struct
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

from engine.aws_sidescan import FileStat
from engine.aws_sidescan_ebs import SideScanUnavailable


class FsUnsupported(SideScanUnavailable):
    """The volume uses an on-disk feature this reader does not implement. Refused by name,
    never read approximately."""


class FsCorrupt(SideScanUnavailable):
    """A structure failed validation: magic, checksum, owner, self-address or bounds."""


# ── checksums ────────────────────────────────────────────────────────────────
def _table(poly: int) -> Tuple[int, ...]:
    out = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        out.append(c)
    return tuple(out)


_T32C = _table(0x82F63B78)          # Castagnoli, reflected
_T16 = _table(0xA001)               # CRC-16/ARC, reflected (ext4 gdt_csum)


def _slice8_tables(t0: Tuple[int, ...]) -> List[Tuple[int, ...]]:
    tables = [t0]
    for _ in range(7):
        prev = tables[-1]
        tables.append(tuple((prev[i] >> 8) ^ t0[prev[i] & 0xFF] for i in range(256)))
    return tables


_S8 = _slice8_tables(_T32C)


def crc32c_raw(crc: int, data) -> int:
    """CRC-32C update with no pre/post inversion (the Linux ``crc32c(seed, ...)`` form that
    ext4's ``ext4_chksum`` uses). The standard CRC-32C of ``d`` is
    ``crc32c_raw(0xFFFFFFFF, d) ^ 0xFFFFFFFF``. Slicing-by-8 over the aligned body."""
    mv = memoryview(data).cast("B") if not isinstance(data, (bytes, bytearray)) else data
    n = len(mv)
    t0, t1, t2, t3, t4, t5, t6, t7 = _S8
    i = 0
    end8 = n - (n % 8)
    if end8:
        words = struct.unpack_from("<%dI" % (end8 // 4), mv, 0)
        for k in range(0, len(words), 2):
            lo = crc ^ words[k]
            hi = words[k + 1]
            crc = (t7[lo & 0xFF] ^ t6[(lo >> 8) & 0xFF] ^ t5[(lo >> 16) & 0xFF] ^ t4[lo >> 24]
                   ^ t3[hi & 0xFF] ^ t2[(hi >> 8) & 0xFF] ^ t1[(hi >> 16) & 0xFF] ^ t0[hi >> 24])
        i = end8
    for j in range(i, n):
        crc = t0[(crc ^ mv[j]) & 0xFF] ^ (crc >> 8)
    return crc


def crc32c(data) -> int:
    """Standard CRC-32C (iSCSI): what xfs stores, little-endian, in every v5 structure."""
    return crc32c_raw(0xFFFFFFFF, data) ^ 0xFFFFFFFF


def crc16(crc: int, data) -> int:
    for b in data:
        crc = _T16[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


def lvm_crc(data, initial: int = 0xF597A6CF) -> int:
    """LVM2's ``calc_crc``: the reflected IEEE CRC-32 update with LVM's seed and no
    inversions, computed through zlib."""
    return zlib.crc32(data, initial ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


# ── bounded block devices ────────────────────────────────────────────────────
class BlockDev:
    """A bounded, read-only byte source. :meth:`read` returns exactly ``n`` bytes or raises
    :class:`FsCorrupt`; nothing is ever zero-padded into "data"."""

    size: int = 0

    def read(self, off: int, n: int) -> bytes:              # pragma: no cover - abstract
        raise NotImplementedError

    def _check(self, off: int, n: int) -> None:
        if off < 0 or n < 0 or off + n > self.size:
            raise FsCorrupt(f"read of {n} bytes at offset {off} is outside the "
                            f"{self.size}-byte device")

    def view(self, base: int, size: int) -> "BlockDev":
        return SliceDev(self, base, size)

    def as_file(self) -> "DevFile":
        return DevFile(self)


class DevFile:
    """A read-only, seekable file view of a :class:`BlockDev` (what the partition-table
    reader consumes). Reads past the end are short, as a file's are."""

    def __init__(self, dev: BlockDev):
        self._dev, self._pos = dev, 0

    def seek(self, pos: int, whence: int = 0) -> int:
        base = {0: 0, 1: self._pos, 2: self._dev.size}[whence]
        self._pos = max(0, base + int(pos))
        return self._pos

    def tell(self) -> int:
        return self._pos

    def read(self, n: int = -1) -> bytes:
        left = max(0, self._dev.size - self._pos)
        n = left if n is None or n < 0 else min(int(n), left)
        data = self._dev.read(self._pos, n) if n else b""
        self._pos += len(data)
        return data


class IODev(BlockDev):
    """A seekable file-like (``SparseImageIO``, ``BytesIO``, an open file)."""

    def __init__(self, fh, size: Optional[int] = None):
        self._fh = fh
        if size is None:
            size = getattr(fh, "size", None)
        if size is None:
            img = getattr(fh, "_img", None)
            size = getattr(img, "volume_size", None)
        if size is None:
            cur = fh.tell()
            size = fh.seek(0, 2)
            fh.seek(cur)
        self.size = int(size)

    def read(self, off: int, n: int) -> bytes:
        self._check(off, n)
        self._fh.seek(off)
        out = bytearray()
        while len(out) < n:
            chunk = self._fh.read(n - len(out))
            if not chunk:
                break
            out += chunk
        if len(out) != n:
            raise FsCorrupt(f"short read at offset {off}: {len(out)} of {n} bytes")
        return bytes(out)


class ImageDev(BlockDev):
    """An ``aws_sidescan_ebs.SparseImage`` read directly (no seek round-trip)."""

    def __init__(self, image):
        self._img = image
        self.size = int(image.volume_size)

    def read(self, off: int, n: int) -> bytes:
        self._check(off, n)
        data = self._img.read(off, n)
        if len(data) != n:
            raise FsCorrupt(f"short read at offset {off}")
        return data


class SliceDev(BlockDev):
    """A window ``[base, base+size)`` of another device: a partition, an LVM data area."""

    def __init__(self, parent: BlockDev, base: int, size: int):
        if base < 0 or size < 0 or base + size > parent.size:
            raise FsCorrupt(f"window {base}+{size} lies outside its {parent.size}-byte device")
        self._p, self._base, self.size = parent, int(base), int(size)

    def read(self, off: int, n: int) -> bytes:
        self._check(off, n)
        return self._p.read(self._base + off, n)


class MappedDev(BlockDev):
    """A device stitched from extents of other devices — a linear LVM logical volume.
    ``segments`` is ``[(start, length, dev, dev_offset)]`` covering ``[0, size)`` exactly."""

    def __init__(self, segments: List[Tuple[int, int, BlockDev, int]]):
        segs = sorted(segments, key=lambda s: s[0])
        pos = 0
        for start, length, dev, doff in segs:
            if start != pos or length <= 0:
                raise FsCorrupt("logical volume segments leave a gap or overlap")
            if doff < 0 or doff + length > dev.size:
                raise FsCorrupt("logical volume segment lies outside its physical volume")
            pos += length
        self._segs, self.size = segs, pos

    def read(self, off: int, n: int) -> bytes:
        self._check(off, n)
        out = bytearray()
        for start, length, dev, doff in self._segs:
            if off >= start + length or off + n <= start:
                continue
            a = max(off, start)
            b = min(off + n, start + length)
            out += dev.read(doff + (a - start), b - a)
        if len(out) != n:
            raise FsCorrupt("logical volume read crossed a gap")
        return bytes(out)


def as_dev(obj) -> BlockDev:
    """The device for whatever the side-scan hands over: a ``SparseImage``, a seekable
    file-like, or an existing :class:`BlockDev`."""
    if isinstance(obj, BlockDev):
        return obj
    if hasattr(obj, "volume_size") and hasattr(obj, "read") and hasattr(obj, "put"):
        return ImageDev(obj)
    return IODev(obj)


class LRU(OrderedDict):
    """A tiny bounded cache."""

    def __init__(self, cap: int):
        super().__init__()
        self.cap = cap

    def get_or(self, key, fn):
        if key in self:
            self.move_to_end(key)
            return self[key]
        val = fn()
        self[key] = val
        if len(self) > self.cap:
            self.popitem(last=False)
        return val


# ── the inode-level contract each filesystem reader implements ───────────────
@dataclass(frozen=True)
class Node:
    ino: int
    mode: int          # full st_mode (type + permission bits)
    size: int
    mtime: int
    uid: int = 0
    gid: int = 0
    nlink: int = 1

    @property
    def is_dir(self) -> bool:
        return _stat.S_ISDIR(self.mode)

    @property
    def is_reg(self) -> bool:
        return _stat.S_ISREG(self.mode)

    @property
    def is_link(self) -> bool:
        return _stat.S_ISLNK(self.mode)


# An InodeFs (Ext4Fs, XfsFs) provides:
#   name: str; root_ino: int; uuid: str; label: str; notes: List[str]
#   node(ino) -> Node                          raises FsCorrupt / FsUnsupported
#   listdir(node) -> List[(name: bytes, ino)]  without "." and ".."
#   read(node, offset, length) -> bytes        exact bytes inside [0, node.size)
#   readlink(node) -> bytes


MAX_SYMLINKS = 40                    # the kernel's MAXSYMLINKS
MAX_LINK_LEN = 4095                  # PATH_MAX - 1
DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_WALK_ENTRIES = 2_000_000
DEFAULT_MAX_DEPTH = 256
#: A directory whose entries would exceed this is refused (a gap), not listed: about two
#: million names, which no root filesystem directory approaches, and which bounds what a
#: hostile directory can make the reader parse or hold.
MAX_DIR_BYTES = 64 * 1024 * 1024
#: Index / btree blocks a single file's block map may visit before it is refused.
MAX_MAP_BLOCKS = 65536
#: A file's block map is kept on its cached inode only up to this many extents. A reader
#: caches thousands of inodes and one map may hold a million extents, so a volume of files
#: fragmented on purpose would otherwise hold them all at once; a larger map is rebuilt
#: for each read instead.
MAP_CACHE_EXTENTS = 256
#: Directory names held in the listing cache, across all cached directories.
DIR_CACHE_NAMES = 1_000_000
_GAP_DETAIL = 12                     # how many unreadable entries are named individually


def _split(path: str) -> List[str]:
    return [c for c in path.split("/") if c and c != "."]


def _decode(name: bytes) -> Optional[str]:
    """A directory entry's name as text that is always UTF-8-encodable (it ends up in
    findings and reports, which are written strictly). A name that is not valid UTF-8 is
    shown with its bad bytes as ``\\xNN`` escapes; lookups use the same form, so it still
    resolves. A collision with a real name of that spelling is caught by the caller."""
    if not name or b"/" in name or b"\0" in name:
        return None
    try:
        return name.decode("utf-8")
    except UnicodeDecodeError:
        return name.decode("utf-8", "backslashreplace")


class _Guarded:
    """A filesystem reader as :class:`FsExtractor` calls it: every call either returns or
    raises a :class:`SideScanUnavailable`. The readers parse a customer's disk, and a bounds
    check one byte short (an IndexError, a struct.error) is the same thing as the corruption
    they do name: a structure that could not be read. It becomes :class:`FsCorrupt`, so the
    extractor records a gap instead of letting the exception end the scan of the host."""

    def __init__(self, fs):
        self._fs = fs

    def __getattr__(self, name):
        attr = getattr(self._fs, name)
        if not callable(attr):
            return attr

        def call(*args, **kwargs):
            try:
                return attr(*args, **kwargs)
            except SideScanUnavailable:
                raise
            except Exception as e:
                raise FsCorrupt(f"the {getattr(self._fs, 'name', 'filesystem')} reader could "
                                f"not parse this structure ({type(e).__name__}: "
                                f"{str(e)[:120]})") from None
        return call


class FsExtractor:
    """The side-scan's :class:`aws_sidescan.FilesystemExtractor` over one root filesystem
    and the filesystems mounted under it (``mounts``: canonical mount point -> fs)."""

    def __init__(self, root_fs, *, mounts: Optional[Dict[str, object]] = None,
                 max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
                 max_walk_entries: int = DEFAULT_MAX_WALK_ENTRIES,
                 max_depth: int = DEFAULT_MAX_DEPTH,
                 notes: Optional[List[str]] = None,
                 partial: Optional[List[str]] = None):
        self._fss: List[object] = [_Guarded(root_fs)]
        self._mounts: Dict[str, int] = {}
        for mp, fs in sorted((mounts or {}).items()):
            self._fss.append(_Guarded(fs))
            self._mounts["/" + "/".join(_split(mp))] = len(self._fss) - 1
        self.max_file_bytes = int(max_file_bytes)
        self.max_walk_entries = int(max_walk_entries)
        self.max_depth = int(max_depth)
        self._pre_notes: List[str] = list(notes or [])
        self._gaps: List[str] = []
        self._gap_count = 0
        self._overcap: List[str] = []
        self._truncated: List[str] = list(partial or [])   # stated gaps: incomplete
        self._dirs: OrderedDict = OrderedDict()
        self._dir_names = 0
        self.last_walk_truncated = False

    # ── reporting ─────────────────────────────────────────────────────────────
    def _gap(self, what: str, err: Exception) -> None:
        self._gap_count += 1
        msg = f"{what} ({err})"
        if len(self._gaps) < _GAP_DETAIL and msg not in self._gaps:
            self._gaps.append(msg)

    def _trunc(self, msg: str) -> None:
        if msg not in self._truncated:
            self._truncated.append(msg)

    @property
    def complete(self) -> bool:
        """False once anything could not be read or a walk stopped early."""
        return not (self._gap_count or self._overcap or self._truncated)

    @property
    def gap_count(self) -> int:
        """How many entries have failed to read so far. ``read_file`` answers None both for
        a file that is not there and for one that could not be read; a caller that must
        tell those apart (a host benchmark: an absent file follows the tool's default, an
        unreadable one decides nothing) compares this across the call."""
        return self._gap_count

    @property
    def notes(self) -> List[str]:
        out: List[str] = list(self._pre_notes)
        for fs in self._fss:
            for n in getattr(fs, "notes", []) or []:
                if n not in out:
                    out.append(n)
        out.extend(self._truncated)
        if self._overcap:
            ex = ", ".join(self._overcap[:3])
            out.append(f"{len(self._overcap)} file(s) larger than the {self.max_file_bytes}-byte "
                       f"read cap were not read (e.g. {ex}) — their contents are NOT scanned")
        if self._gap_count:
            out.append(f"{self._gap_count} filesystem entr{'y' if self._gap_count == 1 else 'ies'} "
                       f"could not be read — the side-scan of this volume is PARTIAL: "
                       + "; ".join(self._gaps))
        return out

    # ── directories + resolution ─────────────────────────────────────────────
    def _listing(self, fsi: int, node: Node) -> Dict[str, int]:
        def load():
            out: Dict[str, int] = {}
            bad = 0
            for name, ino in self._fss[fsi].listdir(node):
                s = _decode(name)
                if s is None or s in (".", ".."):
                    bad += s is None
                    continue
                if s in out:                     # a duplicate name: corrupt, or ambiguous
                    bad += 1
                    continue
                out[s] = ino
            if bad:
                raise FsCorrupt(f"{bad} directory entr{'y' if bad == 1 else 'ies'} with an "
                                "invalid or duplicate name")
            return out
        key = (fsi, node.ino)
        if key in self._dirs:
            self._dirs.move_to_end(key)
            return self._dirs[key]
        listing = load()
        self._dirs[key] = listing
        self._dir_names += len(listing)
        while self._dir_names > DIR_CACHE_NAMES and len(self._dirs) > 1:
            _k, old = self._dirs.popitem(last=False)
            self._dir_names -= len(old)
        return listing

    def _mount_at(self, canon: List[str]) -> Optional[int]:
        if not self._mounts:
            return None
        return self._mounts.get("/" + "/".join(canon))

    def _resolve(self, path: str, follow: bool) -> Optional[Tuple[int, Node]]:
        hit = self._resolve_full(path, follow)
        return (hit[0], hit[1]) if hit else None

    def _resolve_full(self, path: str, follow: bool):
        """``(fs index, node, canonical components)`` for ``path`` inside the image, or None
        (no such entry, not a directory, symlink loop). Raises FsCorrupt for an unreadable
        structure. ``..`` never climbs above the image root and an absolute symlink target
        restarts at the image root, so no path resolves outside the image."""
        root = self._fss[0]
        stack: List[Tuple[int, Node]] = [(0, root.node(root.root_ino))]
        canon: List[str] = []
        pending = _split(path)
        links = 0
        while pending:
            comp = pending.pop(0)
            if comp == "..":
                if canon:
                    canon.pop()
                    stack.pop()
                continue
            fsi, cur = stack[-1]
            if not cur.is_dir:
                return None
            ino = self._listing(fsi, cur).get(comp)
            if ino is None:
                return None
            child = self._fss[fsi].node(ino)
            if child.is_link and (pending or follow):
                links += 1
                if links > MAX_SYMLINKS:
                    return None
                target = self._fss[fsi].readlink(child)
                if target.startswith(b"/"):               # absolute: the IMAGE root
                    stack, canon = stack[:1], []
                # each component decoded exactly as a directory entry's name is, so a
                # link to a non-UTF-8 name resolves to the entry the listing shows
                pending = [_decode(c) or "" for c in target.split(b"/")
                           if c and c != b"."] + pending
                continue
            canon.append(comp)
            m = self._mount_at(canon) if child.is_dir else None
            if m is not None:
                mfs = self._fss[m]
                stack.append((m, mfs.node(mfs.root_ino)))
            else:
                stack.append((fsi, child))
        return stack[-1][0], stack[-1][1], canon

    # ── the FilesystemExtractor contract ─────────────────────────────────────
    def exists(self, path: str) -> bool:
        try:
            return self._resolve(path, True) is not None
        except SideScanUnavailable as e:
            self._gap(f"lookup of {path}", e)
            return False

    def read_file(self, path: str) -> Optional[bytes]:
        try:
            hit = self._resolve(path, True)
            if hit is None:
                return None
            fsi, node = hit
            if not node.is_reg:
                return None
            if node.size > self.max_file_bytes:
                if path not in self._overcap:
                    self._overcap.append(path)
                return None
            return self._fss[fsi].read(node, 0, node.size)
        except SideScanUnavailable as e:
            self._gap(f"read of {path}", e)
            return None

    def stat(self, path: str) -> Optional[FileStat]:
        """lstat semantics: a symlink is reported as one (``is_symlink``)."""
        try:
            hit = self._resolve(path, False)
        except SideScanUnavailable as e:
            self._gap(f"stat of {path}", e)
            return None
        if hit is None:
            return None
        node = hit[1]
        return FileStat(size=node.size, mode=node.mode, mtime=node.mtime,
                        is_symlink=node.is_link)

    def readlink(self, path: str) -> Optional[str]:
        """The target of the symlink at ``path`` (not followed), or None."""
        try:
            hit = self._resolve(path, False)
            if hit is None or not hit[1].is_link:
                return None
            raw = self._fss[hit[0]].readlink(hit[1])
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return raw.decode("utf-8", "backslashreplace")
        except SideScanUnavailable as e:
            self._gap(f"readlink of {path}", e)
            return None

    def node_info(self, path: str, follow: bool = False) -> Optional[Node]:
        """The full inode record (mode, owner, size, links) — what host-benchmark checks of
        file ownership and permissions read."""
        try:
            hit = self._resolve(path, follow)
        except SideScanUnavailable as e:
            self._gap(f"stat of {path}", e)
            return None
        return hit[1] if hit else None

    def read_range(self, path: str, offset: int, length: int) -> Optional[bytes]:
        """``length`` bytes of a regular file from ``offset`` (clipped to its size), without
        reading the rest — for a file larger than the read cap."""
        try:
            hit = self._resolve(path, True)
            if hit is None or not hit[1].is_reg:
                return None
            fsi, node = hit
            offset = max(0, min(int(offset), node.size))
            length = max(0, min(int(length), node.size - offset, self.max_file_bytes))
            return self._fss[fsi].read(node, offset, length)
        except SideScanUnavailable as e:
            self._gap(f"read of {path}", e)
            return None

    def listdir(self, path: str) -> Optional[List[str]]:
        try:
            hit = self._resolve(path, True)
            if hit is None or not hit[1].is_dir:
                return None
            return sorted(self._listing(*hit))
        except SideScanUnavailable as e:
            self._gap(f"listing of {path}", e)
            return None

    def walk(self, root: str, max_files: int) -> Iterator[str]:
        """Regular files under ``root`` (symlinks are not followed below ``root``; a
        symlinked ``root`` is). Deterministic order. Stopping early is always reported."""
        comps = _split(root)
        shown = "/" + "/".join(comps) if comps else "/"
        try:
            hit = self._resolve_full(shown, True)
        except SideScanUnavailable as e:
            self._gap(f"walk of {shown}", e)
            return
        if hit is None:
            return
        if hit[1].is_reg:
            if max_files > 0:
                yield shown
            return
        if not hit[1].is_dir:
            return
        stack = [(shown, hit[0], hit[1], 0, hit[2])]
        visited = {(hit[0], hit[1].ino)}
        files = entries = 0
        while stack:
            path, fsi, dnode, depth, canon = stack.pop()
            try:
                listing = sorted(self._listing(fsi, dnode).items())
            except SideScanUnavailable as e:
                self._gap(f"directory {path}", e)
                continue
            subdirs = []
            for name, ino in listing:
                entries += 1
                if entries > self.max_walk_entries:
                    self._trunc(f"walk of {shown} stopped at its {self.max_walk_entries}-entry "
                                f"budget — files under {shown} are PARTIALLY scanned")
                    return
                cpath = (path.rstrip("/") or "") + "/" + name
                try:
                    child = self._fss[fsi].node(ino)
                except SideScanUnavailable as e:
                    self._gap(f"inode of {cpath}", e)
                    continue
                if child.is_dir:
                    ccanon = canon + [name]
                    m = self._mount_at(ccanon)
                    cfsi, cnode = fsi, child
                    if m is not None:
                        try:
                            cnode = self._fss[m].node(self._fss[m].root_ino)
                            cfsi = m
                        except SideScanUnavailable as e:
                            self._gap(f"mounted filesystem at {cpath}", e)
                            continue
                    key = (cfsi, cnode.ino)
                    if key in visited:
                        self._gap(f"directory {cpath}", FsCorrupt("directory cycle"))
                        continue
                    if depth + 1 > self.max_depth:
                        self._trunc(f"walk of {shown} stopped at depth {self.max_depth} under "
                                    f"{path} — deeper files are NOT scanned")
                        continue
                    visited.add(key)
                    subdirs.append((cpath, cfsi, cnode, depth + 1, ccanon))
                elif child.is_reg:
                    if files >= max_files:
                        self._trunc(f"walk of {shown} truncated at max_files={max_files} — "
                                    f"files under {shown} are PARTIALLY scanned")
                        return
                    files += 1
                    yield cpath
            stack.extend(reversed(subdirs))

    def walk_nodes(self, root: str = "/",
                   max_entries: Optional[int] = None) -> Iterator[Tuple[str, Node]]:
        """Every entry under ``root`` — directories, regular files, symlinks, devices,
        fifos — with its inode record, ``root`` itself first. lstat semantics: a symlink
        is reported and never followed, so the walk cannot leave the image or loop. A
        directory that is a mount point is reported as the mounted filesystem's root,
        because that is the inode whose mode and owner govern it.

        For host-benchmark checks that judge modes and owners across a whole tree
        (world-writable entries, unowned files, setuid binaries), which ``walk`` cannot
        serve: it yields regular files only and drops the metadata. Stopping early is
        recorded the way ``walk`` records it (``complete`` turns False and ``notes`` say
        where), and ``last_walk_truncated`` says whether THIS walk stopped short."""
        self.last_walk_truncated = False
        budget = self.max_walk_entries if max_entries is None else int(max_entries)
        comps = _split(root)
        shown = "/" + "/".join(comps) if comps else "/"
        try:
            hit = self._resolve_full(shown, False)
        except SideScanUnavailable as e:
            self._gap(f"walk of {shown}", e)
            self.last_walk_truncated = True
            return
        if hit is None:
            return
        yield shown, hit[1]
        if not hit[1].is_dir:
            return
        stack = [(shown, hit[0], hit[1], 0, hit[2])]
        visited = {(hit[0], hit[1].ino)}
        entries = 0
        while stack:
            path, fsi, dnode, depth, canon = stack.pop()
            try:
                listing = sorted(self._listing(fsi, dnode).items())
            except SideScanUnavailable as e:
                self._gap(f"directory {path}", e)
                self.last_walk_truncated = True
                continue
            subdirs = []
            for name, ino in listing:
                entries += 1
                if entries > budget:
                    self._trunc(f"metadata walk of {shown} stopped at its {budget}-entry "
                                f"budget — entries under {shown} are PARTIALLY judged")
                    self.last_walk_truncated = True
                    return
                cpath = (path.rstrip("/") or "") + "/" + name
                try:
                    child = self._fss[fsi].node(ino)
                except SideScanUnavailable as e:
                    self._gap(f"inode of {cpath}", e)
                    self.last_walk_truncated = True
                    continue
                if child.is_dir:
                    ccanon = canon + [name]
                    m = self._mount_at(ccanon)
                    cfsi, cnode = fsi, child
                    if m is not None:
                        try:
                            cnode = self._fss[m].node(self._fss[m].root_ino)
                            cfsi = m
                        except SideScanUnavailable as e:
                            self._gap(f"mounted filesystem at {cpath}", e)
                            self.last_walk_truncated = True
                            continue
                    key = (cfsi, cnode.ino)
                    if key in visited:
                        self._gap(f"directory {cpath}", FsCorrupt("directory cycle"))
                        self.last_walk_truncated = True
                        continue
                    yield cpath, cnode
                    if depth + 1 > self.max_depth:
                        self._trunc(f"metadata walk of {shown} stopped at depth "
                                    f"{self.max_depth} under {path} — deeper entries are "
                                    f"NOT judged")
                        self.last_walk_truncated = True
                        continue
                    visited.add(key)
                    subdirs.append((cpath, cfsi, cnode, depth + 1, ccanon))
                else:
                    yield cpath, child
            stack.extend(reversed(subdirs))
