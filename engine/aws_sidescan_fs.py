#!/usr/bin/env python3
"""aws_sidescan_fs.py — the userspace filesystem extractor of the agentless EBS side-scan
(CWPP): from a reassembled snapshot to the files on it, in pure Python, with nothing
mounted, nothing executed and nothing written.

Layers, bottom to top
---------------------
1. **Partition plane.** A dependency-free GPT/MBR reader (:func:`read_partitions`). EFI,
   swap and BIOS-boot partitions are skipped by type; a partitionless volume is read whole.
2. **Volume plane.** Each remaining partition is sniffed (:func:`aws_sidescan.detect_fs`).
   An LVM2 physical volume is resolved by :mod:`aws_sidescan_lvm` into its linear logical
   volumes; striped, thin, RAID, snapshot and multi-disk volumes are refused by name.
   LUKS stays unreadable without the key.
3. **Filesystem plane.** ext2/3/4 (:mod:`aws_sidescan_ext4`) and XFS v4/v5
   (:mod:`aws_sidescan_xfs`), each reading over a bounded device view so no pointer can
   reach past its partition or logical volume, each verifying the metadata checksums the
   format carries, each refusing — by name — a feature it does not implement.
4. **Extractor.** :class:`DissectExtractor` (the seam ``aws_sidescan_ebs`` binds) opens
   every candidate filesystem, takes as root the one that holds ``/etc/os-release``
   (largest wins a tie), mounts what the root's ``/etc/fstab`` names from the same volume
   (by UUID, LABEL, PARTUUID, ``/dev/mapper`` / ``/dev/<vg>/<lv>`` or a raw partition of
   the root's own disk), and returns a :class:`aws_sidescan_vfs.FsExtractor`.

Never a false clean
-------------------
Every way of not seeing something is said out loud. A volume with no readable root raises
:class:`SideScanUnavailable` (the scanner's CWPP-04 "NOT EVALUATED"). An empty root is
refused. An fstab mount this volume does not hold — ``/var`` on a second EBS volume, a
volume group spanning disks — is a PARTIAL note naming the mount point, because the
package database under it was not read. Unreadable entries, oversized files and walks cut
short are notes on the extractor, which ``aws_sidescan.sidescan_filesystem`` folds into
its result.

The class keeps its historical name, ``DissectExtractor``: the first design delegated
the parse to Fox-IT's dissect libraries, which are AGPL-3.0-or-later. Shipping them would
change the distribution terms of the hub, so the readers here are stdlib-only; the choice
of adding them is recorded as an open owner decision (docs/DECISIONS.md, D24).

Residuals, stated: the ext4 journal and the XFS log are not replayed (a crash-consistent
snapshot is read as of its last checkpoint); btrfs, ZFS, NTFS and FAT are not read; a
mount defined only by a systemd ``.mount`` unit is not followed.
"""
from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from engine.aws_sidescan import detect_fs
from engine.aws_sidescan_ebs import SideScanUnavailable
from engine.aws_sidescan_ext4 import Ext4Fs
from engine.aws_sidescan_lvm import logical_volumes, read_label
from engine.aws_sidescan_vfs import (DEFAULT_MAX_FILE_BYTES, BlockDev, FsCorrupt,
                                     FsExtractor, as_dev)
from engine.aws_sidescan_xfs import XfsFs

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
_MBR_EXTENDED = ("05", "0f", "85")    # extended partition: a chain of logical partitions
_GPT_MAX_ENTRIES = 1024               # the spec's minimum is 128; bounds a hostile header


@dataclass(frozen=True)
class Partition:
    index: int
    start: int          # byte offset of the partition on the volume
    size: int           # size in bytes (0 if unknown)
    scheme: str         # 'gpt' | 'mbr'
    type_id: str        # GPT type-GUID hex (32 chars) | MBR type byte hex (2 chars)
    uuid: str = ""      # GPT unique partition GUID, canonical lower-case form ('' for MBR)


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


def _guid_str(raw: bytes) -> str:
    """A GPT GUID (mixed-endian on disk) in its canonical text form."""
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    return f"{a:08x}-{b:04x}-{c:04x}-{raw[8:10].hex()}-{raw[10:16].hex()}"


# ── partition-table reader (pure, dependency-free) ────────────────────────────
def read_partitions(io, problems: Optional[List[str]] = None) -> List[Partition]:
    """Enumerate partitions from a GPT (preferred) or MBR table over ``io`` (a seekable
    read-only byte source — e.g. ``SparseImageIO``). Returns [] for a bare/partitionless
    volume. Tolerant: a short/holey read yields fewer partitions, never a crash. A GPT whose
    header or entry-array CRC-32 does not verify is not trusted (no partitions), and the
    reason is appended to ``problems``."""
    try:
        if _read(io, SECTOR, 8) == b"EFI PART":
            return _read_gpt(io, problems)
        mbr = _read(io, 0, SECTOR)
        if len(mbr) >= SECTOR and mbr[510:512] == b"\x55\xaa":
            return _read_mbr(mbr)
    except Exception:
        return []
    return []


def _read_gpt(io, problems: Optional[List[str]] = None) -> List[Partition]:
    hdr = _read(io, SECTOR, SECTOR)
    if len(hdr) < 96:
        return []
    part_lba = struct.unpack_from("<Q", hdr, 72)[0]
    num = struct.unpack_from("<I", hdr, 80)[0]
    esize = struct.unpack_from("<I", hdr, 84)[0] or 128
    if not (16 <= esize <= 4096) or part_lba == 0:
        return []
    hsize = struct.unpack_from("<I", hdr, 12)[0]
    zeroed = hdr[:16] + bytes(4) + hdr[20:hsize]
    if not (92 <= hsize <= SECTOR) or \
            zlib.crc32(zeroed) != struct.unpack_from("<I", hdr, 16)[0]:
        if problems is not None:
            problems.append("GPT header checksum mismatch — the partition table is not trusted")
        return []
    if num > _GPT_MAX_ENTRIES:
        if problems is not None:
            problems.append(f"GPT declares {num} partition entries (more than "
                            f"{_GPT_MAX_ENTRIES}) — the partition table is not read")
        return []
    full = num
    table = _read(io, part_lba * SECTOR, full * esize)
    if len(table) != full * esize or zlib.crc32(table) != struct.unpack_from("<I", hdr, 88)[0]:
        if problems is not None:
            problems.append("GPT partition-entry checksum mismatch — the partition table is "
                            "not trusted")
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
                             scheme="gpt", type_id=type_guid.hex(), uuid=_guid_str(e[16:32])))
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


# ── cheap root sniff (no filesystem parse) ───────────────────────────────────
def probe_root(io) -> RootProbe:
    """Locate the root filesystem on a reassembled volume and sniff its type, without
    parsing it. Picks the LARGEST partition carrying an ext/xfs superblock; falls back to
    a bare (partitionless) ext/xfs volume. Returns ``offset=None`` + a note for an
    encrypted (LUKS) volume, an LVM-only layout (resolved by :class:`DissectExtractor`,
    not here) or an unsupported one — the caller MUST surface that, never scan an empty
    rootfs as clean."""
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
                         "root is on an LVM physical volume — its logical volumes are "
                         "resolved by DissectExtractor, not by this sniff")
    return RootProbe(None, "unknown", parts[0].scheme,
                     "no directly-readable ext/xfs root partition found")


# ── candidate filesystems: partitions and logical volumes ───────────────────
@dataclass
class Candidate:
    where: str              # human description: "gpt partition 1", "LVM rhel/root"
    fstype: str             # 'ext' | 'xfs'
    dev: BlockDev
    size: int
    partuuid: str = ""
    partnum: int = 0        # 1-based partition number, 0 for a whole volume or an LV
    lv: str = ""            # "vg/lv" for a logical volume


def _sniff(dev: BlockDev) -> str:
    def rd(o, n):
        return dev.read(o, n) if o + n <= dev.size else b""
    return detect_fs(rd)


def locate_candidates(dev: BlockDev, io) -> Tuple[List[Candidate], List[str], set]:
    """Every ext/xfs filesystem on the volume (partitions and linear logical volumes),
    the problems — each a part of the volume that could not be read, so each makes the
    side-scan PARTIAL — and the kinds seen ('luks', 'lvm')."""
    notes: List[str] = []
    saw: set = set()
    parts = read_partitions(io, notes)
    units: List[Tuple[Optional[Partition], Optional[BlockDev]]] = []
    if parts:
        for p in parts:
            if _is_skippable(p):
                continue
            if p.scheme == "mbr" and p.type_id in _MBR_EXTENDED:
                notes.append(f"mbr partition {p.index + 1} is an extended partition; the "
                             "logical partitions inside it are not read")
                continue
            try:
                units.append((p, dev.view(p.start, p.size or (dev.size - p.start))))
            except SideScanUnavailable as e:
                notes.append(f"{p.scheme} partition {p.index + 1}: {e}")
    else:
        units.append((None, dev))
    cands: List[Candidate] = []
    for p, d in units:
        where = f"{p.scheme} partition {p.index + 1}" if p else "whole volume"
        try:
            label = read_label(d)
        except SideScanUnavailable as e:
            saw.add("lvm")
            notes.append(f"{where}: LVM physical-volume label unreadable ({e})")
            continue
        if label is not None or (p is not None and _is_lvm(p)):
            saw.add("lvm")
            if label is None:
                notes.append(f"{where}: LVM partition carries no physical-volume label")
                continue
            try:
                _, lvs = logical_volumes(d)
            except SideScanUnavailable as e:
                notes.append(f"{where}: LVM metadata unreadable ({e})")
                continue
            for lv in lvs:
                name = f"{lv.vg}/{lv.name}"
                if lv.dev is None:
                    notes.append(f"LVM logical volume {name} was not read: {lv.refused}")
                    continue
                fs = _sniff(lv.dev)
                if fs in ("ext", "xfs"):
                    cands.append(Candidate(f"LVM {name}", fs, lv.dev, lv.size, lv=name))
                elif fs == "luks":
                    saw.add("luks")
                    notes.append(f"LVM logical volume {name} is LUKS-encrypted")
            continue
        fs = _sniff(d)
        if fs in ("ext", "xfs"):
            cands.append(Candidate(where, fs, d, d.size, partuuid=p.uuid if p else "",
                                   partnum=p.index + 1 if p else 0))
        elif fs == "luks":
            saw.add("luks")
    return cands, notes, saw


# ── /etc/fstab: what the root mounts from the same volume ────────────────────
_SKIP_FSTYPES = {"swap", "none", "tmpfs", "proc", "sysfs", "devpts", "devtmpfs", "cgroup",
                 "cgroup2", "securityfs", "debugfs", "tracefs", "mqueue", "hugetlbfs",
                 "pstore", "bpf", "configfs", "efivarfs", "fusectl", "binfmt_misc",
                 "autofs", "rpc_pipefs", "nfsd"}
_NET_FSTYPES = {"nfs", "nfs4", "cifs", "smb3", "efs", "lustre", "glusterfs", "ceph",
                "9p", "sshfs", "fuse.sshfs", "s3fs", "fuse.s3fs"}
_RAW_DEV = re.compile(r"(/dev/(?:[a-z]+|nvme\d+n\d+|mmcblk\d+))(p?)(\d+)")


def parse_fstab(data: bytes) -> List[Tuple[str, str, str, str]]:
    out = []
    for raw in data.decode("utf-8", "replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        f = line.split()
        if len(f) < 2:
            continue
        spec, mp = f[0], f[1].replace("\\040", " ")
        fstype = f[2] if len(f) > 2 else "auto"
        opts = f[3] if len(f) > 3 else "defaults"
        out.append((spec, mp, fstype, opts))
    return out


def _mapper(name: str) -> Optional[str]:
    m = re.fullmatch(r"((?:[^-]|--)+)-((?:[^-]|--)+)", name)
    if not m:
        return None
    return m.group(1).replace("--", "-") + "/" + m.group(2).replace("--", "-")


def _match(spec: str, cands: List[Tuple[Candidate, object]], raw_base: Optional[str]):
    spec = spec.strip('"')
    for pre, kind in (("UUID=", "uuid"), ("/dev/disk/by-uuid/", "uuid"),
                      ("LABEL=", "label"), ("/dev/disk/by-label/", "label"),
                      ("PARTUUID=", "partuuid"), ("/dev/disk/by-partuuid/", "partuuid")):
        if spec.startswith(pre):
            want = spec[len(pre):].strip('"')
            for c, fs in cands:
                if kind == "uuid" and getattr(fs, "uuid", "").lower() == want.lower():
                    return c, fs
                if kind == "label" and want and getattr(fs, "label", "") == want:
                    return c, fs
                if kind == "partuuid" and c.partuuid and c.partuuid == want.lower():
                    return c, fs
            return None
    lv = None
    if spec.startswith("/dev/mapper/"):
        lv = _mapper(spec[len("/dev/mapper/"):])
    else:
        m = re.fullmatch(r"/dev/([^/]+)/([^/]+)", spec)
        if m and m.group(1) not in ("disk", "mapper"):
            lv = f"{m.group(1)}/{m.group(2)}"
    if lv:
        for c, fs in cands:
            if c.lv == lv:
                return c, fs
        return None
    m = _RAW_DEV.fullmatch(spec)
    if m and raw_base and m.group(1) == raw_base:
        for c, fs in cands:
            if c.partnum == int(m.group(3)):
                return c, fs
    return None


def plan_mounts(root: Candidate, fstab: Optional[bytes], opened: List[Tuple[Candidate, object]]):
    """``({mount point: fs}, notes, partial notes)`` from the root's fstab."""
    mounts: Dict[str, object] = {}
    notes: List[str] = []
    partial: List[str] = []
    if not fstab:
        return mounts, notes, partial
    entries = parse_fstab(fstab)
    raw_base = None
    for spec, mp, _fstype, _o in entries:
        if mp == "/":
            m = _RAW_DEV.fullmatch(spec.strip('"'))
            raw_base = m.group(1) if m else None
    others = [(c, fs) for c, fs in opened if c is not root]
    for spec, mp, fstype, opts in entries:
        if not mp.startswith("/") or mp == "/":
            continue
        if fstype in _SKIP_FSTYPES or "bind" in opts.split(","):
            continue
        if fstype in _NET_FSTYPES or fstype.startswith("fuse"):
            notes.append(f"/etc/fstab mounts {mp} over the network ({fstype}); it is not part "
                         "of this volume and was not scanned")
            continue
        hit = _match(spec, others, raw_base)
        if hit is not None:
            mounts[mp] = hit[1]
            continue
        if fstype in ("vfat", "msdos", "fat", "exfat", "ntfs", "iso9660", "udf"):
            notes.append(f"/etc/fstab mounts {mp} ({fstype}), a filesystem the side-scan does "
                         "not read")
            continue
        partial.append(f"/etc/fstab mounts {mp} from {spec}, which is not on this volume or "
                       f"could not be read — nothing under {mp} was scanned, so the side-scan "
                       "of this host is PARTIAL")
    return mounts, notes, partial


def _open_fs(c: Candidate):
    return Ext4Fs(c.dev) if c.fstype == "ext" else XfsFs(c.dev)


# ── the FilesystemExtractor seam ─────────────────────────────────────────────
class DissectExtractor:
    """Context manager over a reassembled ``SparseImage`` (or any seekable byte source)
    that yields an :class:`aws_sidescan_vfs.FsExtractor` for the workload's root
    filesystem — the seam ``aws_sidescan_ebs`` binds as its extractor factory. Raises
    :class:`SideScanUnavailable`, with the reason, when no root can be read."""

    def __init__(self, image, *, notes: Optional[List[str]] = None,
                 max_file_bytes: int = DEFAULT_MAX_FILE_BYTES):
        self._image = image                          # a SparseImage (or a seekable IO)
        self.notes: List[str] = notes if notes is not None else []
        self.probe: Optional[RootProbe] = None
        self.root: Optional[Candidate] = None
        self.max_file_bytes = max_file_bytes

    def _open_io(self):
        img = self._image
        return img.as_file() if hasattr(img, "as_file") else img

    def __enter__(self) -> FsExtractor:
        self.probe = probe_root(self._open_io())
        try:
            dev = as_dev(self._image)
            cands, notes, saw = locate_candidates(dev, self._open_io())
        except SideScanUnavailable:
            raise
        except Exception as e:                       # a source that will not even seek
            raise SideScanUnavailable(f"volume unreadable ({e})")
        self.notes.extend(notes)
        partial: List[str] = list(notes)
        opened: List[Tuple[Candidate, object]] = []
        scored = []
        for c in cands:
            try:
                fs = _open_fs(c)
                probe = FsExtractor(fs)
                names = probe.listdir("/")
                if names is None:
                    raise FsCorrupt("root directory unreadable")
                has_osr = probe.exists("/etc/os-release") or probe.exists("/usr/lib/os-release")
                opened.append((c, fs))
                scored.append((has_osr, c.size, c, fs, names))
            except SideScanUnavailable as e:
                msg = f"{c.where} ({c.fstype}) could not be read: {e}"
                self.notes.append(msg)
                partial.append(msg)
        if not scored:
            if "luks" in saw:
                raise SideScanUnavailable("encrypted (LUKS) volume — cannot read without the key")
            detail = "; ".join(self.notes)
            if "lvm" in saw:
                raise SideScanUnavailable("LVM volume with no readable root filesystem"
                                          + (f" ({detail})" if detail else ""))
            raise SideScanUnavailable((self.probe.note if self.probe and self.probe.note else
                                       "no readable ext/xfs root filesystem found")
                                      + (f" ({detail})" if detail else ""))
        has_osr, _size, root, root_fs, names = max(scored, key=lambda t: (t[0], t[1]))
        self.root = root
        if not [n for n in names if n != "lost+found"]:
            raise SideScanUnavailable(f"{root.where}: the root directory is empty — "
                                      "refusing to report an empty inventory as a clean host")
        if not has_osr:
            msg = (f"no filesystem on this volume holds /etc/os-release; {root.where} was "
                   "read as the root — the host could not be identified")
            self.notes.append(msg)
            partial.append(msg)
        fstab = FsExtractor(root_fs).read_file("/etc/fstab")
        mounts, mnotes, mpartial = plan_mounts(root, fstab, opened)
        self.notes.extend(mnotes + mpartial)
        partial.extend(mpartial)
        return FsExtractor(root_fs, mounts=mounts, max_file_bytes=self.max_file_bytes,
                           notes=mnotes, partial=partial)

    def __exit__(self, *exc):
        return False
