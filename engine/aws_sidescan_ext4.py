#!/usr/bin/env python3
"""aws_sidescan_ext4.py — a read-only, pure-stdlib ext2/ext3/ext4 reader for the agentless
side-scan (CWPP).

What it reads
-------------
* the superblock, with the 64-bit and ``meta_bg`` group-descriptor layouts;
* group descriptors and the inode table (128-byte and larger inodes);
* file data through **extent trees** of any depth (unwritten extents read as zeros),
  through the **legacy indirect block map** (ext2/ext3: single, double, triple), and
  **inline data** (``inline_data``: ``i_block`` plus the ``system.data`` xattr);
* directories: linear blocks and **htree** directories, whose leaf blocks are read
  linearly (the index blocks are recognised and skipped, never parsed as entries);
  inline directories;
* fast (in-inode) and slow (block) symlinks; sparse files and holes.

What it verifies
----------------
With ``metadata_csum`` every structure it reads is checked against its CRC-32C before it
is believed: the superblock, each group descriptor, each inode, each extent-tree block,
each directory leaf block and each htree index block. Without it, ``gdt_csum`` group
descriptors are checked with CRC-16 and everything else is bounds-validated only, and a
note says so. Every block number is checked against the filesystem size, every extent
tree level must be exactly one below its parent (so a cyclic tree cannot recurse), and
every directory entry must lie inside its block.

What it refuses (FsUnsupported, naming the feature — never a guessed read)
-------------------------------------------------------------------------
INCOMPAT ``compression``, ``journal_dev`` (an external journal, not a filesystem),
``dirdata``, ``encrypt``, ``casefold`` and any bit it does not know; RO_COMPAT
``bigalloc``, ``snapshot`` and any bit it does not know.

The journal is not replayed. A snapshot of a mounted filesystem is crash-consistent: a
transaction committed to the journal but not yet checkpointed is not seen, so the reader
sees the filesystem as of its last checkpoint. ``needs_recovery`` is reported as a note.
"""
from __future__ import annotations

import stat as _stat
import struct
from typing import List, Optional, Tuple

from engine.aws_sidescan_vfs import (LRU, MAP_CACHE_EXTENTS, MAX_DIR_BYTES, MAX_MAP_BLOCKS,
                                     BlockDev, FsCorrupt, FsUnsupported, Node, crc16,
                                     crc32c_raw)

EXT_MAGIC = 0xEF53

# feature bits
COMPAT_SPARSE_SUPER2 = 0x200
INCOMPAT_COMPRESSION = 0x1
INCOMPAT_FILETYPE = 0x2
INCOMPAT_RECOVER = 0x4
INCOMPAT_JOURNAL_DEV = 0x8
INCOMPAT_META_BG = 0x10
INCOMPAT_EXTENTS = 0x40
INCOMPAT_64BIT = 0x80
INCOMPAT_MMP = 0x100
INCOMPAT_FLEX_BG = 0x200
INCOMPAT_EA_INODE = 0x400
INCOMPAT_DIRDATA = 0x1000
INCOMPAT_CSUM_SEED = 0x2000
INCOMPAT_LARGEDIR = 0x4000
INCOMPAT_INLINE_DATA = 0x8000
INCOMPAT_ENCRYPT = 0x10000
INCOMPAT_CASEFOLD = 0x20000

RO_SPARSE_SUPER = 0x1
RO_GDT_CSUM = 0x10
RO_HAS_SNAPSHOT = 0x80
RO_BIGALLOC = 0x200
RO_METADATA_CSUM = 0x400

_INCOMPAT_NAMES = {INCOMPAT_COMPRESSION: "compression", INCOMPAT_JOURNAL_DEV: "journal_dev",
                   INCOMPAT_DIRDATA: "dirdata", INCOMPAT_ENCRYPT: "encrypt",
                   INCOMPAT_CASEFOLD: "casefold"}
_INCOMPAT_OK = (INCOMPAT_FILETYPE | INCOMPAT_RECOVER | INCOMPAT_META_BG | INCOMPAT_EXTENTS
                | INCOMPAT_64BIT | INCOMPAT_MMP | INCOMPAT_FLEX_BG | INCOMPAT_EA_INODE
                | INCOMPAT_CSUM_SEED | INCOMPAT_LARGEDIR | INCOMPAT_INLINE_DATA)
_RO_NAMES = {RO_BIGALLOC: "bigalloc", RO_HAS_SNAPSHOT: "snapshot"}
#  sparse_super, large_file, btree_dir, huge_file, gdt_csum, dir_nlink, extra_isize,
#  quota, metadata_csum, replica, readonly, project, shared_blocks, verity, orphan_present
_RO_OK = (0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40 | 0x100 | 0x400 | 0x800 | 0x1000
          | 0x2000 | 0x4000 | 0x8000 | 0x10000)

# inode flags
FL_COMPR = 0x4
FL_INDEX = 0x1000
FL_ENCRYPT = 0x800
FL_EXTENTS = 0x80000
FL_INLINE_DATA = 0x10000000
FL_CASEFOLD = 0x40000000

BG_INODE_UNINIT = 0x1
EXT_HDR_MAGIC = 0xF30A
EXT_MAX_DEPTH = 5
MAX_EXTENTS = 1_000_000          # per file: far above any real file, bounds a hostile one
DIRENT_TAIL_FT = 0xDE


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _le32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


class _Ino:
    """A parsed on-disk inode (internal)."""
    __slots__ = ("ino", "raw", "mode", "size", "flags", "gen", "node", "seed", "map")

    def __init__(self, ino, raw, mode, size, flags, gen, node, seed):
        self.ino, self.raw, self.mode, self.size = ino, raw, mode, size
        self.flags, self.gen, self.node, self.seed = flags, gen, node, seed
        self.map = None


class Ext4Fs:
    """One ext2/3/4 filesystem over a bounded :class:`BlockDev` (offset 0 = the
    filesystem's first byte)."""

    name = "ext4"
    root_ino = 2

    def __init__(self, dev: BlockDev):
        self.dev = dev
        self.notes: List[str] = []
        sb = dev.read(1024, 1024)
        if _u16(sb, 0x38) != EXT_MAGIC:
            raise FsCorrupt("no ext2/3/4 superblock magic")
        self.sb = sb
        log_bs = _u32(sb, 0x18)
        if log_bs > 6:
            raise FsCorrupt(f"implausible block size (log {log_bs})")
        bs = self.bs = 1024 << log_bs
        rev = _u32(sb, 0x4C)
        if rev == 0:
            self.inode_size, compat, incompat, ro = 128, 0, 0, 0
        else:
            self.inode_size = _u16(sb, 0x58)
            compat, incompat, ro = _u32(sb, 0x5C), _u32(sb, 0x60), _u32(sb, 0x64)
        self.compat, self.incompat, self.ro = compat, incompat, ro
        isz = self.inode_size
        if isz < 128 or isz > bs or isz & (isz - 1):
            raise FsCorrupt(f"implausible inode size {isz}")
        for bit, nm in _INCOMPAT_NAMES.items():
            if incompat & bit:
                raise FsUnsupported(f"ext4 feature '{nm}' is not implemented by the side-scan "
                                    "reader — volume refused rather than mis-read")
        unknown = incompat & ~_INCOMPAT_OK
        if unknown:
            raise FsUnsupported(f"ext4 has unknown INCOMPAT feature bits {unknown:#x} — refused")
        for bit, nm in _RO_NAMES.items():
            if ro & bit:
                raise FsUnsupported(f"ext4 feature '{nm}' is not implemented by the side-scan "
                                    "reader — volume refused rather than mis-read")
        unknown = ro & ~_RO_OK
        if unknown:
            raise FsUnsupported(f"ext4 has unknown RO_COMPAT feature bits {unknown:#x} — refused")

        self.csum = bool(ro & RO_METADATA_CSUM)
        self.gdt_csum = bool(ro & RO_GDT_CSUM) and not self.csum
        if self.csum:
            if sb[0x175] != 1:
                raise FsUnsupported(f"ext4 checksum type {sb[0x175]} is not crc32c")
            if crc32c_raw(0xFFFFFFFF, sb[:0x3FC]) != _u32(sb, 0x3FC):
                raise FsCorrupt("ext4 superblock checksum mismatch")
            self.seed = _u32(sb, 0x270) if incompat & INCOMPAT_CSUM_SEED \
                else crc32c_raw(0xFFFFFFFF, sb[0x68:0x78])
        else:
            self.seed = 0
            self.notes.append("ext filesystem has no metadata checksums (pre-metadata_csum "
                              "format): structures were bounds-checked only")
        self.uuid_raw = bytes(sb[0x68:0x78])
        u = self.uuid_raw.hex()
        self.uuid = f"{u[:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:]}"
        self.label = bytes(sb[0x78:0x88]).split(b"\0")[0].decode("utf-8", "replace")
        if incompat & INCOMPAT_RECOVER:
            self.notes.append("ext4 journal needs recovery (snapshot of a mounted filesystem) "
                              "and was not replayed: files reflect the last checkpoint")
        if _u16(sb, 0x3A) & 0x2:
            self.notes.append("ext4 superblock records filesystem errors")

        self.blocks = _u32(sb, 0x04) | ((_u32(sb, 0x150) << 32) if incompat & INCOMPAT_64BIT else 0)
        self.first_data_block = _u32(sb, 0x14)
        if self.first_data_block != (1 if bs == 1024 else 0):
            raise FsCorrupt(f"first data block {self.first_data_block} is wrong for {bs}-byte blocks")
        self.bpg, self.ipg = _u32(sb, 0x20), _u32(sb, 0x28)
        if not (8 <= self.bpg <= 8 * bs) or not (1 <= self.ipg <= 8 * bs):
            raise FsCorrupt("implausible blocks/inodes per group")
        if self.blocks <= self.first_data_block:
            raise FsCorrupt("implausible block count")
        self.groups = -(-(self.blocks - self.first_data_block) // self.bpg)
        self.inodes_count = _u32(sb, 0x00)
        if self.inodes_count == 0 or self.inodes_count > self.groups * self.ipg:
            raise FsCorrupt("inode count does not fit the group layout")
        if self.blocks * bs > dev.size:
            raise FsCorrupt(f"filesystem ({self.blocks * bs} bytes) extends past the end of "
                            f"its {dev.size}-byte device")
        if incompat & INCOMPAT_64BIT:
            ds = _u16(sb, 0xFE)
            if ds < 64 or ds > 1024 or ds & (ds - 1):
                raise FsCorrupt(f"implausible group descriptor size {ds}")
            self.desc_size = ds
        else:
            self.desc_size = 32
        self.dpb = bs // self.desc_size
        self.first_meta_bg = _u32(sb, 0x104)
        if incompat & INCOMPAT_META_BG and self.first_meta_bg > -(-self.groups // self.dpb):
            raise FsCorrupt("first_meta_bg lies beyond the descriptor table")
        self.backup_bgs = (_u32(sb, 0x24C), _u32(sb, 0x250))
        self._blocks = LRU(2048)
        self._inodes = LRU(8192)
        self._gds = {}
        self.ext_blocks_read = 0          # instrumentation: extent-tree blocks visited

    # ── raw blocks ───────────────────────────────────────────────────────────
    def _block(self, b: int) -> bytes:
        if not (0 <= b < self.blocks):
            raise FsCorrupt(f"block {b} is outside the {self.blocks}-block filesystem")
        return self._blocks.get_or(b, lambda: self.dev.read(b * self.bs, self.bs))

    def _content(self, off: int, n: int) -> bytes:
        """File-content bytes (a separate seam so tests can tell data reads from metadata)."""
        return self.dev.read(off, n)

    # ── group descriptors ────────────────────────────────────────────────────
    def _has_super(self, g: int) -> bool:
        if g == 0:
            return True
        if self.compat & COMPAT_SPARSE_SUPER2:
            return g in self.backup_bgs
        if g <= 1 or not self.ro & RO_SPARSE_SUPER:
            return True
        if not g & 1:
            return False
        for base in (3, 5, 7):
            n = base
            while n < g:
                n *= base
            if n == g:
                return True
        return False

    def _gdt_block(self, i: int) -> int:
        fdb = self.first_data_block
        if not self.incompat & INCOMPAT_META_BG or i < self.first_meta_bg:
            return fdb + 1 + i
        g = self.dpb * i
        return fdb + g * self.bpg + (1 if self._has_super(g) else 0)

    def _gd(self, g: int):
        if g in self._gds:
            return self._gds[g]
        if not (0 <= g < self.groups):
            raise FsCorrupt(f"group {g} out of range")
        blk = self._block(self._gdt_block(g // self.dpb))
        off = (g % self.dpb) * self.desc_size
        raw = blk[off:off + self.desc_size]
        stored = _u16(raw, 0x1E)
        if self.csum:
            c = crc32c_raw(self.seed, _le32(g))
            c = crc32c_raw(c, raw[:0x1E] + b"\0\0" + raw[0x20:])
            if c & 0xFFFF != stored:
                raise FsCorrupt(f"group descriptor {g} checksum mismatch")
        elif self.gdt_csum:
            c = crc16(0xFFFF, self.uuid_raw)
            c = crc16(c, _le32(g))
            c = crc16(c, raw[:0x1E])
            if len(raw) > 0x20:
                c = crc16(c, raw[0x20:])
            if c != stored:
                raise FsCorrupt(f"group descriptor {g} checksum mismatch")
        big = self.desc_size >= 64
        itable = _u32(raw, 0x08) | ((_u32(raw, 0x28) << 32) if big else 0)
        flags = _u16(raw, 0x12)
        unused = _u16(raw, 0x1C) | ((_u16(raw, 0x32) << 16) if big else 0)
        itb = -(-self.ipg * self.inode_size // self.bs)
        if itable < self.first_data_block or itable + itb > self.blocks:
            raise FsCorrupt(f"group {g} inode table lies outside the filesystem")
        val = (itable, flags, unused)
        self._gds[g] = val
        return val

    # ── inodes ───────────────────────────────────────────────────────────────
    def _inode(self, ino: int) -> _Ino:
        return self._inodes.get_or(ino, lambda: self._load_inode(ino))

    def _load_inode(self, ino: int) -> _Ino:
        if not (1 <= ino <= self.inodes_count):
            raise FsCorrupt(f"inode {ino} out of range (1..{self.inodes_count})")
        g, idx = divmod(ino - 1, self.ipg)
        itable, flags, unused = self._gd(g)
        if self.csum or self.gdt_csum:
            if flags & BG_INODE_UNINIT:
                raise FsCorrupt(f"inode {ino} lies in an uninitialised inode table")
            if idx >= self.ipg - unused:
                raise FsCorrupt(f"inode {ino} lies in the unused tail of its inode table")
        byte = idx * self.inode_size
        blk = self._block(itable + byte // self.bs)
        raw = blk[byte % self.bs: byte % self.bs + self.inode_size]
        if len(raw) != self.inode_size:
            raise FsCorrupt(f"inode {ino} straddles a block")
        gen = _u32(raw, 0x64)
        extra = _u16(raw, 0x80) if self.inode_size > 128 else 0
        if self.inode_size > 128 and (extra > self.inode_size - 128 or extra % 4):
            raise FsCorrupt(f"inode {ino} has an implausible extra size {extra}")
        if self.csum:
            if not any(raw):
                raise FsCorrupt(f"inode {ino} is unused")
            has_hi = self.inode_size > 128 and extra >= 4
            body = bytearray(raw)
            body[0x7C:0x7E] = b"\0\0"
            if has_hi:
                body[0x82:0x84] = b"\0\0"
            c = crc32c_raw(self.seed, _le32(ino))
            c = crc32c_raw(c, _le32(gen))
            c = crc32c_raw(c, body)
            stored = _u16(raw, 0x7C) | ((_u16(raw, 0x82) << 16) if has_hi else 0)
            if (c if has_hi else c & 0xFFFF) != stored:
                raise FsCorrupt(f"inode {ino} checksum mismatch")
        mode = _u16(raw, 0x00)
        links = _u16(raw, 0x1A)
        if mode == 0 or links == 0:
            raise FsCorrupt(f"inode {ino} is free (mode {mode:o}, {links} links)")
        if _stat.S_IFMT(mode) not in (_stat.S_IFREG, _stat.S_IFDIR, _stat.S_IFLNK,
                                      _stat.S_IFCHR, _stat.S_IFBLK, _stat.S_IFIFO,
                                      _stat.S_IFSOCK):
            raise FsCorrupt(f"inode {ino} has an invalid file type {mode:o}")
        size = _u32(raw, 0x04)
        if _stat.S_ISREG(mode) or self.incompat & INCOMPAT_LARGEDIR:
            size |= _u32(raw, 0x6C) << 32
        flags_i = _u32(raw, 0x20)
        mtime = struct.unpack_from("<i", raw, 0x10)[0]
        uid = _u16(raw, 0x02) | (_u16(raw, 0x78) << 16)
        gid = _u16(raw, 0x18) | (_u16(raw, 0x7A) << 16)
        node = Node(ino=ino, mode=mode, size=size, mtime=mtime, uid=uid, gid=gid, nlink=links)
        seed = 0
        if self.csum:
            seed = crc32c_raw(crc32c_raw(self.seed, _le32(ino)), _le32(gen))
        return _Ino(ino, bytes(raw), mode, size, flags_i, gen, node, seed)

    def node(self, ino: int) -> Node:
        return self._inode(ino).node

    # ── block mapping ────────────────────────────────────────────────────────
    def _map(self, ii: _Ino) -> List[Tuple[int, int, int, bool]]:
        """Sorted ``[(logical block, count, physical block, unwritten)]`` of an inode."""
        if ii.map is not None:
            return ii.map
        if ii.flags & (FL_ENCRYPT | FL_COMPR):
            raise FsUnsupported(f"inode {ii.ino} is encrypted or compressed")
        if ii.flags & FL_EXTENTS:
            out: List[Tuple[int, int, int, bool]] = []
            self._extent_node(ii, ii.raw[0x28:0x64], None, True, out, set())
        else:
            out = self._indirect(ii)
        if len(out) <= MAP_CACHE_EXTENTS:
            ii.map = out
        return out

    def _extent_node(self, ii: _Ino, data: bytes, expect_depth: Optional[int], root: bool,
                     out: list, seen: set) -> None:
        magic, entries, emax, depth = struct.unpack_from("<HHHH", data, 0)
        if magic != EXT_HDR_MAGIC:
            raise FsCorrupt(f"inode {ii.ino}: bad extent header magic {magic:#x}")
        cap = 4 if root else (self.bs - 12) // 12
        if emax > cap or entries > emax or depth > EXT_MAX_DEPTH:
            raise FsCorrupt(f"inode {ii.ino}: implausible extent header "
                            f"({entries}/{emax} entries, depth {depth})")
        if expect_depth is not None and depth != expect_depth:
            raise FsCorrupt(f"inode {ii.ino}: extent tree level {depth} where {expect_depth} "
                            "was expected (cyclic or corrupt tree)")
        prev_end = out[-1][0] + out[-1][1] if out else 0
        for i in range(entries):
            off = 12 + 12 * i
            lblk = _u32(data, off)
            if depth == 0:
                ln = _u16(data, off + 4)
                pblk = (_u16(data, off + 6) << 32) | _u32(data, off + 8)
                unwritten = ln > 32768
                if unwritten:
                    ln -= 32768
                if ln == 0:
                    raise FsCorrupt(f"inode {ii.ino}: zero-length extent")
                if lblk < prev_end:
                    raise FsCorrupt(f"inode {ii.ino}: overlapping or unsorted extents")
                if pblk < self.first_data_block or pblk + ln > self.blocks:
                    raise FsCorrupt(f"inode {ii.ino}: extent points outside the filesystem")
                out.append((lblk, ln, pblk, unwritten))
                prev_end = lblk + ln
                if len(out) > MAX_EXTENTS:
                    raise FsCorrupt(f"inode {ii.ino}: more than {MAX_EXTENTS} extents")
            else:
                child = (_u16(data, off + 8) << 32) | _u32(data, off + 4)
                if i and lblk < _u32(data, off - 12):
                    raise FsCorrupt(f"inode {ii.ino}: unsorted extent index")
                if child in seen:
                    raise FsCorrupt(f"inode {ii.ino}: extent tree block {child} reached twice")
                seen.add(child)
                if len(seen) > MAX_MAP_BLOCKS:
                    raise FsCorrupt(f"inode {ii.ino}: extent tree visits more than "
                                    f"{MAX_MAP_BLOCKS} index blocks")
                blk = self._block(child)
                self.ext_blocks_read += 1
                if self.csum:
                    cmax = _u16(blk, 4)
                    tail = 12 + 12 * cmax
                    if tail + 4 > self.bs:
                        raise FsCorrupt(f"inode {ii.ino}: extent block has no room for its checksum")
                    if crc32c_raw(ii.seed, blk[:tail]) != _u32(blk, tail):
                        raise FsCorrupt(f"inode {ii.ino}: extent block {child} checksum mismatch")
                self._extent_node(ii, blk, depth - 1, False, out, seen)
                prev_end = out[-1][0] + out[-1][1] if out else 0

    def _indirect(self, ii: _Ino) -> List[Tuple[int, int, int, bool]]:
        bs = self.bs
        nblocks = -(-ii.size // bs)
        ptrs = bs // 4
        runs: List[List[int]] = []
        visited = [0]
        seen: set = set()

        def emit(lblk: int, pblk: int) -> None:
            if lblk >= nblocks:
                return
            if pblk >= self.blocks or pblk < self.first_data_block:
                raise FsCorrupt(f"inode {ii.ino}: block pointer {pblk} outside the filesystem")
            if runs and runs[-1][0] + runs[-1][1] == lblk and runs[-1][2] + runs[-1][1] == pblk:
                runs[-1][1] += 1
            else:
                runs.append([lblk, 1, pblk])
                if len(runs) > MAX_EXTENTS:
                    raise FsCorrupt(f"inode {ii.ino}: more than {MAX_EXTENTS} extents")

        def walk(pblk: int, level: int, base: int) -> None:
            if base >= nblocks:
                return
            # No two pointers of one file name the same pointer block; a map that does is
            # a loop or a block reused to multiply the walk, as in the extent tree.
            if pblk in seen:
                raise FsCorrupt(f"inode {ii.ino}: pointer block {pblk} reached twice")
            seen.add(pblk)
            visited[0] += 1
            if visited[0] > MAX_MAP_BLOCKS // 4:
                raise FsCorrupt(f"inode {ii.ino}: indirect block map visits more than "
                                f"{MAX_MAP_BLOCKS // 4} pointer blocks")
            vals = struct.unpack("<%dI" % ptrs, self._block(pblk))
            span = ptrs ** (level - 1)
            for k, p in enumerate(vals):
                if not p:
                    continue
                lb = base + k * span
                if lb >= nblocks:
                    break
                if level == 1:
                    emit(lb, p)
                else:
                    walk(p, level - 1, lb)

        direct = struct.unpack_from("<15I", ii.raw, 0x28)
        for i in range(12):
            if direct[i]:
                emit(i, direct[i])
        base = 12
        for level, p in ((1, direct[12]), (2, direct[13]), (3, direct[14])):
            if p:
                if p >= self.blocks:
                    raise FsCorrupt(f"inode {ii.ino}: indirect block {p} outside the filesystem")
                walk(p, level, base)
            base += ptrs ** level
        return [(a, b, c, False) for a, b, c in runs]

    # ── inline data ──────────────────────────────────────────────────────────
    def _inline(self, ii: _Ino) -> bytes:
        """``i_block`` followed by the ``system.data`` in-inode xattr value."""
        raw = ii.raw
        ea = b""
        if self.inode_size > 128:
            extra = _u16(raw, 0x80)
            start = 128 + extra
            if start + 4 <= self.inode_size and _u32(raw, start) == 0xEA020000:
                first = start + 4
                pos = first
                while pos + 16 <= self.inode_size:
                    nlen, nidx = raw[pos], raw[pos + 1]
                    voff, vinum, vsize = _u16(raw, pos + 2), _u32(raw, pos + 4), _u32(raw, pos + 8)
                    if nlen == 0 and nidx == 0 and voff == 0 and vinum == 0:
                        break
                    name = raw[pos + 16:pos + 16 + nlen]
                    if pos + 16 + nlen > self.inode_size:
                        raise FsCorrupt(f"inode {ii.ino}: xattr entry overruns the inode")
                    if nidx == 7 and name == b"data":
                        if vinum:
                            raise FsUnsupported(f"inode {ii.ino}: inline data stored in an EA inode")
                        if first + voff + vsize > self.inode_size:
                            raise FsCorrupt(f"inode {ii.ino}: inline data overruns the inode")
                        ea = raw[first + voff:first + voff + vsize]
                        break
                    pos += (16 + nlen + 3) & ~3
        return raw[0x28:0x64] + ea

    # ── data ─────────────────────────────────────────────────────────────────
    def read(self, node: Node, offset: int, length: int) -> bytes:
        ii = self._inode(node.ino)
        if offset < 0 or length < 0 or offset + length > ii.size:
            raise FsCorrupt(f"inode {ii.ino}: read outside the file")
        if length == 0:
            return b""
        if ii.flags & FL_INLINE_DATA:
            data = self._inline(ii)
            if ii.size > len(data):
                raise FsCorrupt(f"inode {ii.ino}: inline size {ii.size} exceeds its inline data")
            return data[offset:offset + length]
        return self._read_mapped(ii, offset, length)

    def _read_mapped(self, ii: _Ino, offset: int, length: int) -> bytes:
        bs = self.bs
        out = bytearray(length)
        end = offset + length
        for lblk, cnt, pblk, unwritten in self._map(ii):
            a = max(offset, lblk * bs)
            b = min(end, (lblk + cnt) * bs)
            if a >= b or unwritten:
                continue
            out[a - offset:b - offset] = self._content(pblk * bs + (a - lblk * bs), b - a)
        return bytes(out)

    def readlink(self, node: Node) -> bytes:
        ii = self._inode(node.ino)
        if not _stat.S_ISLNK(ii.mode):
            raise FsCorrupt(f"inode {ii.ino} is not a symlink")
        if ii.size == 0 or ii.size > 4095:
            raise FsCorrupt(f"inode {ii.ino}: implausible symlink length {ii.size}")
        if ii.flags & FL_INLINE_DATA:
            t = self._inline(ii)[:ii.size]
        elif ii.size < 60 and not ii.flags & FL_EXTENTS:
            t = ii.raw[0x28:0x28 + ii.size]
        else:
            t = self._read_mapped(ii, 0, ii.size)
        if len(t) != ii.size or b"\0" in t:
            raise FsCorrupt(f"inode {ii.ino}: malformed symlink target")
        return t

    # ── directories ──────────────────────────────────────────────────────────
    def _entries(self, ii: _Ino, blk: bytes, limit: int, out: list) -> None:
        pos = 0
        ftype = bool(self.incompat & INCOMPAT_FILETYPE)
        while pos < limit:
            if pos + 8 > limit:
                raise FsCorrupt(f"directory {ii.ino}: truncated entry")
            ino, rec_len = _u32(blk, pos), _u16(blk, pos + 4)
            name_len = blk[pos + 6] if ftype else _u16(blk, pos + 6)
            if self.bs == 65536 and rec_len in (0, 65535):
                rec_len = 65536
            elif self.bs == 65536:
                rec_len = (rec_len & 65532) | ((rec_len & 3) << 16)
            if rec_len < 8 or rec_len % 4 or pos + rec_len > limit or 8 + name_len > rec_len:
                raise FsCorrupt(f"directory {ii.ino}: entry at {pos} has a bad record length")
            if ino:
                if ino > self.inodes_count:
                    raise FsCorrupt(f"directory {ii.ino}: entry points at inode {ino} out of range")
                name = bytes(blk[pos + 8:pos + 8 + name_len])
                if name not in (b".", b".."):
                    out.append((name, ino))
            pos += rec_len

    def _dx_node(self, blk: bytes) -> Optional[int]:
        """The count/limit offset if ``blk`` is an htree index block, else None."""
        rec_len = _u16(blk, 4)
        if self.bs == 65536 and rec_len in (0, 65535):
            rec_len = 65536
        if _u32(blk, 0) == 0 and rec_len == self.bs and blk[6] == 0:
            return 8
        if rec_len == 12 and _u16(blk, 12 + 4) == self.bs - 12 and blk[12 + 6] == 2:
            if _u32(blk, 24) == 0 and blk[24 + 5] == 8:
                return 32
        return None

    def _dir_block(self, ii: _Ino, blk: bytes, out: list) -> None:
        bs = self.bs
        if self.csum:
            t = bs - 12
            if (_u32(blk, t) == 0 and _u16(blk, t + 4) == 12 and blk[t + 6] == 0
                    and blk[t + 7] == DIRENT_TAIL_FT):
                if crc32c_raw(ii.seed, blk[:t]) != _u32(blk, t + 8):
                    raise FsCorrupt(f"directory {ii.ino}: block checksum mismatch")
                self._entries(ii, blk, t, out)
                return
            co = self._dx_node(blk) if ii.flags & FL_INDEX else None
            if co is None:
                raise FsCorrupt(f"directory {ii.ino}: block without a checksum tail")
            limit, count = _u16(blk, co), _u16(blk, co + 2)
            if count > limit or co + limit * 8 + 8 > bs:
                raise FsCorrupt(f"directory {ii.ino}: implausible htree index block")
            tail = co + limit * 8
            c = crc32c_raw(ii.seed, blk[:co + count * 8])
            c = crc32c_raw(c, blk[tail:tail + 4] + b"\0\0\0\0")
            if c != _u32(blk, tail + 4):
                raise FsCorrupt(f"directory {ii.ino}: htree index block checksum mismatch")
            return                                # index blocks hold no names
        self._entries(ii, blk, bs, out)

    def listdir(self, node: Node) -> List[Tuple[bytes, int]]:
        ii = self._inode(node.ino)
        if not _stat.S_ISDIR(ii.mode):
            raise FsCorrupt(f"inode {ii.ino} is not a directory")
        out: List[Tuple[bytes, int]] = []
        if ii.flags & FL_INLINE_DATA:
            data = self._inline(ii)
            if ii.size > len(data) or ii.size < 4:
                raise FsCorrupt(f"directory {ii.ino}: implausible inline size")
            ib = data[:60][:max(4, min(ii.size, 60))]
            self._entries(ii, ib[4:], len(ib) - 4, out)
            if ii.size > 60:
                ea = data[60:ii.size]
                self._entries(ii, ea, len(ea), out)
            return out
        bs = self.bs
        if ii.size > MAX_DIR_BYTES:
            raise FsCorrupt(f"directory {ii.ino}: {ii.size} bytes is beyond the "
                            f"{MAX_DIR_BYTES}-byte listing cap")
        if ii.size % bs:
            raise FsCorrupt(f"directory {ii.ino}: size {ii.size} is not a whole number of blocks")
        nblocks = ii.size // bs
        covered = 0
        for lblk, cnt, pblk, unwritten in self._map(ii):
            for k in range(cnt):
                lb = lblk + k
                if lb >= nblocks:
                    break
                if unwritten:
                    raise FsCorrupt(f"directory {ii.ino}: unwritten directory block")
                self._dir_block(ii, self._block(pblk + k), out)
                covered += 1
        if covered != nblocks:
            raise FsCorrupt(f"directory {ii.ino}: {nblocks - covered} directory block(s) are holes")
        return out
