#!/usr/bin/env python3
"""aws_sidescan_fs.py — userspace filesystem extractor for the agentless EBS side-scan
(CNAPP P1, the "last mile" of the side-scan program).

Two layers:

1. **Partition plane (SHIPPED, pure, tested).** A dependency-free GPT/MBR partition-table
   reader + root-filesystem selector over the reassembled ``SparseImageIO`` bytes
   (:mod:`aws_sidescan_ebs`). It locates the Linux root partition and sniffs its filesystem
   via :func:`aws_sidescan.detect_fs`, so an encrypted (LUKS), LVM, or unsupported volume
   yields an HONEST note — never a false-clean empty inventory.

2. **DissectExtractor (the FilesystemExtractor adapter, WIRED).**
   The pre-committed seam ``aws_sidescan_ebs._LiveMountedSnapshots`` imports
   ``aws_sidescan_fs.DissectExtractor``. The userspace ext4/xfs parse rides Fox-IT's
   pure-Python ``dissect.extfs`` / ``dissect.xfs`` (air-gap-wheelhouse pinned): once the
   partition plane locates a readable root, ``_DissectFsExtractor`` opens that filesystem over
   an ``_OffsetIO`` view of the EBS bytes and exposes read_file/exists/walk/stat. Everything is
   FAIL-OPEN — dissect absent, LUKS/LVM, or any parse error raises :class:`SideScanUnavailable`
   (→ the scanner's honest CWPP-04 INFO/WARN), and an empty-root guard rejects a parse that
   cannot read its own root — so a hiccup NEVER becomes a false-clean inventory.

   Remaining validation gate (Linux CI): the one failure a fail-open cannot catch is a parse
   that succeeds but reads the WRONG files. There is no ``mkfs`` on the Windows dev host, so the
   byte-identical golden-image round-trip against a :class:`aws_sidescan.DictExtractor` double is
   left to a Linux CI runner (generate tiny golden ext4 + xfs images, pin+hash the dissect wheels,
   assert the adapter reads them identically). Run it before relying on the parse in production.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Optional

from engine.aws_sidescan import detect_fs, FileStat
from engine.aws_sidescan_ebs import SideScanUnavailable

SECTOR = 512
_ZERO_GUID = b"\x00" * 16

# on-disk (mixed-endian) type GUIDs we recognize for root selection / honest notes
_GUID_EFI = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")   # EFI System
_GUID_SWAP = bytes.fromhex("6dfd5706aba4c44384e50933c84b4f4f")  # Linux swap
_GUID_BIOS = bytes.fromhex("48616821496f6e6f744e656564454649") # BIOS boot
_GUID_LVM = bytes.fromhex("79d3d6e607f5c244a23c238f2a3df928")   # Linux LVM
_MBR_SWAP = "82"   # Linux swap
_MBR_LVM = "8e"    # Linux LVM
_MBR_EFI = "ef"    # EFI (FAT)


@dataclass(frozen=True)
class Partition:
    index: int
    start: int          # byte offset of the partition on the volume
    size: int           # size in bytes (0 if unknown)
    scheme: str         # 'gpt' | 'mbr'
    type_id: str        # GPT type-GUID hex (32 chars) | MBR type byte hex (2 chars)


@dataclass(frozen=True)
class RootProbe:
    offset: Optional[int]   # byte offset of the root filesystem (None if none readable)
    fstype: str             # 'ext' | 'xfs' | 'luks' | 'lvm' | 'unknown'
    scheme: str             # 'gpt' | 'mbr' | 'none'
    note: Optional[str]     # honest reason when offset is None (encrypted / lvm / not found)


def _read(io, offset: int, length: int) -> bytes:
    """Read ``length`` bytes at absolute ``offset`` from a seekable byte source."""
    io.seek(offset)
    data = io.read(length)
    return data if data is not None else b""


# ── partition-table reader (pure, dependency-free) ────────────────────────────
def read_partitions(io) -> List[Partition]:
    """Enumerate partitions from a GPT (preferred) or MBR table over ``io`` (a seekable
    read-only byte source — e.g. ``SparseImageIO``). Returns [] for a bare/partitionless
    volume. Tolerant: a short/holey read yields fewer partitions, never a crash."""
    try:
        if _read(io, SECTOR, 8) == b"EFI PART":
            return _read_gpt(io)
        mbr = _read(io, 0, SECTOR)
        if len(mbr) >= SECTOR and mbr[510:512] == b"\x55\xaa":
            return _read_mbr(mbr)
    except Exception:
        return []
    return []


def _read_gpt(io) -> List[Partition]:
    hdr = _read(io, SECTOR, 96)
    if len(hdr) < 96:
        return []
    part_lba = struct.unpack_from("<Q", hdr, 72)[0]
    num = min(struct.unpack_from("<I", hdr, 80)[0], 128)     # cap at the spec's typical 128
    esize = struct.unpack_from("<I", hdr, 84)[0] or 128
    if not (16 <= esize <= 4096) or part_lba == 0:
        return []
    out: List[Partition] = []
    for i in range(num):
        e = _read(io, part_lba * SECTOR + i * esize, esize)
        if len(e) < 128:
            break
        type_guid = e[0:16]
        if type_guid == _ZERO_GUID:
            continue
        first = struct.unpack_from("<Q", e, 32)[0]
        last = struct.unpack_from("<Q", e, 40)[0]
        if last < first:
            continue
        out.append(Partition(index=i, start=first * SECTOR, size=(last - first + 1) * SECTOR,
                             scheme="gpt", type_id=type_guid.hex()))
    return out


def _read_mbr(mbr: bytes) -> List[Partition]:
    out: List[Partition] = []
    for i in range(4):
        e = mbr[0x1BE + i * 16: 0x1BE + i * 16 + 16]
        if len(e) < 16:
            break
        ptype = e[4]
        if ptype == 0:
            continue
        start_lba = struct.unpack_from("<I", e, 8)[0]
        nsectors = struct.unpack_from("<I", e, 12)[0]
        if start_lba == 0:                       # 0 == the protective/boot sector, not a real part
            continue
        out.append(Partition(index=i, start=start_lba * SECTOR, size=nsectors * SECTOR,
                             scheme="mbr", type_id=f"{ptype:02x}"))
    return out


def _is_lvm(p: Partition) -> bool:
    return (p.scheme == "gpt" and bytes.fromhex(p.type_id) == _GUID_LVM) or \
           (p.scheme == "mbr" and p.type_id == _MBR_LVM)


def _is_skippable(p: Partition) -> bool:
    """EFI/swap/BIOS-boot partitions never hold a Linux root fs — skip so a tiny ESP
    is never mistaken for the root."""
    if p.scheme == "gpt":
        g = bytes.fromhex(p.type_id)
        return g in (_GUID_EFI, _GUID_SWAP, _GUID_BIOS)
    return p.type_id in (_MBR_SWAP, _MBR_EFI)


# ── root-filesystem selection ─────────────────────────────────────────────────
def probe_root(io) -> RootProbe:
    """Locate the root filesystem on a reassembled volume and sniff its type. Picks the
    LARGEST partition carrying an ext/xfs superblock; falls back to a bare (partitionless)
    ext/xfs volume. Returns an honest RootProbe with ``offset=None`` + a note for encrypted
    (LUKS), LVM, or unsupported volumes — the caller MUST surface that as INFO, never scan an
    empty rootfs as clean."""
    parts = read_partitions(io)
    if not parts:
        fs = detect_fs(lambda o, length: _read(io, o, length))
        if fs in ("ext", "xfs"):
            return RootProbe(offset=0, fstype=fs, scheme="none", note=None)
        if fs == "luks":
            return RootProbe(None, "luks", "none", "encrypted (LUKS) volume — cannot read without the key")
        return RootProbe(None, "unknown", "none",
                         "no partition table and no ext/xfs superblock at offset 0")

    candidates: List[tuple] = []
    saw_luks = saw_lvm = False
    for p in parts:
        if _is_skippable(p):
            continue
        if _is_lvm(p):
            saw_lvm = True
            continue
        fs = detect_fs(lambda o, length, _s=p.start: _read(io, _s + o, length))
        if fs in ("ext", "xfs"):
            candidates.append((p, fs))
        elif fs == "luks":
            saw_luks = True

    if candidates:
        p, fs = max(candidates, key=lambda t: t[0].size)
        return RootProbe(offset=p.start, fstype=fs, scheme=p.scheme, note=None)
    if saw_luks:
        return RootProbe(None, "luks", parts[0].scheme,
                         "encrypted (LUKS) volume — cannot read without the key")
    if saw_lvm:
        return RootProbe(None, "lvm", parts[0].scheme,
                         "LVM logical volume — userspace LVM resolution pending (dissect.volume)")
    return RootProbe(None, "unknown", parts[0].scheme,
                     "no directly-readable ext/xfs root partition found")


# ── the dissect-backed userspace ext4/xfs adapter ────────────────────────────
class _OffsetIO:
    """A seekable read-only view of ``io`` starting at ``base`` — so a filesystem reader
    sees the root partition as if it began at offset 0, without copying the volume."""

    def __init__(self, io, base: int):
        self._io, self._base, self._pos = io, int(base), 0

    def seek(self, pos: int, whence: int = 0) -> int:
        if whence == 0:
            self._pos = pos
        elif whence == 1:
            self._pos += pos
        else:                                        # SEEK_END needs the source's size
            size = getattr(self._io, "size", None)
            if size is None:
                raise OSError("SEEK_END unsupported on an unsized side-scan source")
            self._pos = (int(size) - self._base) + pos
        return self._pos

    def tell(self) -> int:
        return self._pos

    def read(self, n: int = -1) -> bytes:
        self._io.seek(self._base + self._pos)
        data = self._io.read() if (n is None or n < 0) else self._io.read(n)
        data = data or b""
        self._pos += len(data)
        return data

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True


def _open_dissect_fs(fstype: str, fh):
    """Open a dissect filesystem reader for ``fstype`` over ``fh``. Raises if the
    matching dissect package is not installed (→ caller fails open)."""
    if fstype == "ext":
        from dissect.extfs import ExtFS                       # noqa: F401
        return ExtFS(fh)
    if fstype == "xfs":
        from dissect.xfs import XFS                           # noqa: F401
        return XFS(fh)
    raise SideScanUnavailable(f"no dissect reader for filesystem type {fstype!r}")


class _DissectFsExtractor:
    """A :class:`aws_sidescan.FilesystemExtractor` backed by a dissect ext/xfs filesystem
    over the EBS bytes. Defensive against dissect's per-version entry API (is_dir as a
    method or property; iterdir/scandir yielding entries or names); every read fails soft
    to None/empty so a parse hiccup never crashes the scan."""

    def __init__(self, fs):
        self._fs = fs

    def _get(self, path: str):
        try:
            return self._fs.get(path)
        except Exception:
            return None

    @staticmethod
    def _is_dir(entry) -> bool:
        d = getattr(entry, "is_dir", None)
        try:
            return bool(d()) if callable(d) else bool(d)
        except Exception:
            return False

    def exists(self, path: str) -> bool:
        return self._get(path) is not None

    def read_file(self, path: str) -> Optional[bytes]:
        e = self._get(path)
        if e is None or self._is_dir(e):
            return None
        try:
            fh = e.open()
            try:
                return fh.read()
            finally:
                close = getattr(fh, "close", None)
                if callable(close):
                    close()
        except Exception:
            return None

    def stat(self, path: str) -> Optional[FileStat]:
        e = self._get(path)
        if e is None:
            return None
        try:
            st = e.stat()
            return FileStat(size=int(getattr(st, "st_size", 0) or 0),
                            mode=int(getattr(st, "st_mode", 0) or 0),
                            mtime=int(getattr(st, "st_mtime", 0) or 0),
                            is_symlink=bool(getattr(e, "is_symlink", lambda: False)()
                                            if callable(getattr(e, "is_symlink", None))
                                            else getattr(e, "is_symlink", False)))
        except Exception:
            return None

    def _children(self, cur: str, entry):
        base = "" if cur == "/" else cur.rstrip("/")
        for meth in ("iterdir", "scandir"):
            fn = getattr(entry, meth, None)
            if fn is None:
                continue
            try:
                for c in fn():
                    nm = c if isinstance(c, str) else getattr(c, "name", None)
                    if nm and nm not in (".", ".."):
                        yield base + "/" + nm
                return
            except Exception:
                continue

    def walk(self, root: str, max_files: int):
        root = "/" + root.strip("/") if root.strip("/") else "/"
        stack, count = [root], 0
        while stack and count < max_files:
            cur = stack.pop()
            entry = self._get(cur)
            if entry is None:
                continue
            if not self._is_dir(entry):
                count += 1
                yield cur
                continue
            stack.extend(self._children(cur, entry))


# ── the FilesystemExtractor adapter ──────────────────────────────────────────
class DissectExtractor:
    """Context manager over a reassembled ``SparseImage`` that yields a
    :class:`aws_sidescan.FilesystemExtractor` (read_file/exists/walk/stat) for the workload
    root filesystem — the pre-committed seam ``aws_sidescan_ebs`` binds as its extractor
    factory. ``__enter__`` locates the root partition, opens its ext/xfs filesystem via the
    dissect readers, and returns a live extractor. It is FAIL-OPEN at every step: a volume we
    cannot read (LUKS/LVM/unsupported), a missing dissect install, or any parse error raises
    :class:`SideScanUnavailable` with an honest reason, so the scanner degrades to a CWPP-04
    INFO/WARN rather than a false clean bill of health. See the module docstring for the
    remaining Linux-CI golden-image validation gate."""

    def __init__(self, image, *, notes: Optional[List[str]] = None):
        self._image = image                          # a SparseImage (or a seekable IO)
        self.notes: List[str] = notes if notes is not None else []
        self.probe: Optional[RootProbe] = None

    def _open_io(self):
        img = self._image
        return img.as_file() if hasattr(img, "as_file") else img

    def __enter__(self):
        probe = probe_root(self._open_io())
        self.probe = probe
        # Honest, never-false-clean outcomes for the volumes we cannot (yet) read.
        if probe.fstype == "luks":
            raise SideScanUnavailable("encrypted (LUKS) volume — cannot read without the key")
        if probe.fstype == "lvm":
            raise SideScanUnavailable(
                "LVM root — userspace LVM resolution via dissect.volume is deferred")
        if probe.offset is None:
            raise SideScanUnavailable(probe.note or "no readable root filesystem found")
        # A readable ext/xfs root WAS located. Parse it with the dissect filesystem readers
        # (pure-Python, air-gap-wheelhouse pinned). Everything here fails OPEN — any error
        # raises SideScanUnavailable, so a parse hiccup degrades to an honest INFO/WARN, NEVER
        # a false-clean inventory. The one residual risk a fail-open cannot catch — a parse
        # that succeeds but reads the WRONG files — is covered by the golden-image round-trip
        # test on a Linux CI runner (mkfs is unavailable on the dev host); see the module
        # docstring. The empty-root guard below catches the gross case.
        try:
            fh = _OffsetIO(self._open_io(), probe.offset)
            fs = _open_dissect_fs(probe.fstype, fh)
            extractor = _DissectFsExtractor(fs)
        except SideScanUnavailable:
            raise
        except ImportError:
            raise SideScanUnavailable(
                f"{probe.fstype} root located at offset {probe.offset}, but the dissect "
                "filesystem libraries (dissect.extfs / dissect.xfs) are not installed — add "
                "them to the offline wheelhouse to enable the userspace parse")
        except Exception as e:
            raise SideScanUnavailable(
                f"{probe.fstype} userspace parse via dissect failed ({e}) — side-scan unavailable")
        # never-false-clean guard: a filesystem that cannot even read its own root is treated
        # as unavailable, not as a clean host.
        if not extractor.exists("/") and extractor.read_file("/etc/os-release") is None:
            raise SideScanUnavailable(
                f"{probe.fstype} root parsed but unreadable — reporting unavailable rather than "
                "a false-clean inventory")
        return extractor

    def __exit__(self, *exc):
        return False
