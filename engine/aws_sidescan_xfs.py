#!/usr/bin/env python3
"""aws_sidescan_xfs.py — a read-only, pure-stdlib XFS reader for the agentless side-scan
(CWPP). XFS is the root filesystem of Amazon Linux 2 and 2023 and of RHEL/CentOS 7+.

What it reads
-------------
* the superblock and each allocation group's AGF/AGI headers (checked when the AG is
  first touched);
* inodes by number (the AG / block / offset arithmetic of the inode number, no inode
  btree walk), v1/v2 (xfs v4) and v3 (xfs v5) inode cores, ``bigtime`` timestamps and
  ``nrext64`` extent counters;
* data forks in **local**, **extents** and **btree** formats (unwritten extents read as
  zeros);
* directories in **short-form**, **block**, **leaf** and **node** formats: the data blocks
  below the 32 GiB leaf offset are read for their entries; the leaf, node and free-index
  blocks hold only hashes and are not needed to list a directory;
* local and remote symlinks.

What it verifies
----------------
On v5 (CRC) filesystems every structure read is checked against its CRC-32C and its
self-describing header: the superblock, AGF and AGI (sequence number, length, uuid), each
inode (``di_ino`` must equal the inode number asked for, and the uuid must match), each
bmap btree block (level, owner inode, own disk address, uuid), each directory data block
(owner, own disk address, uuid) and each remote symlink block. v4 filesystems carry no
CRCs: structures are bounds- and magic-checked only, and a note says so. A btree level
must be exactly one below its parent, so a cyclic btree cannot recurse.

What it refuses (FsUnsupported, naming the feature)
---------------------------------------------------
Version 1-3 superblocks; a v4 filesystem without version-2 directories; INCOMPAT
``needsrepair``, ``metadir``, ``zoned`` and any unknown bit; any unknown RO_COMPAT bit; a
filesystem whose mkfs did not finish. Realtime files (their data is on another device)
are reported unreadable, file by file.

The log is not replayed: a snapshot of a mounted filesystem is read as of its last
checkpoint, and a note says so.
"""
from __future__ import annotations

import stat as _stat
import struct
from typing import List, Optional, Tuple

from engine.aws_sidescan_vfs import (LRU, MAP_CACHE_EXTENTS, MAX_DIR_BYTES, MAX_MAP_BLOCKS,
                                     BlockDev, FsCorrupt, FsUnsupported, Node, crc32c)

XFS_SB_MAGIC = b"XFSB"
DINODE_MAGIC = 0x494E
BMAP_MAGIC_V4, BMAP_MAGIC_V5 = 0x424D4150, 0x424D4133          # BMAP / BMA3
DIR_BLOCK = {0x58443242: False, 0x58444233: True}            # XD2B / XDB3: block form
DIR_DATA = {0x58443244: False, 0x58444433: True}             # XD2D / XDD3: data block
SYMLINK_MAGIC = 0x58534C4D                                   # XSLM

INCOMPAT_FTYPE, INCOMPAT_SPINODES, INCOMPAT_META_UUID = 0x1, 0x2, 0x4
INCOMPAT_BIGTIME, INCOMPAT_NEEDSREPAIR, INCOMPAT_NREXT64 = 0x8, 0x10, 0x20
INCOMPAT_EXCHRANGE, INCOMPAT_PARENT, INCOMPAT_METADIR, INCOMPAT_ZONED = 0x40, 0x80, 0x100, 0x200
_INCOMPAT_NAMES = {INCOMPAT_NEEDSREPAIR: "needsrepair", INCOMPAT_METADIR: "metadir",
                   INCOMPAT_ZONED: "zoned"}
_INCOMPAT_OK = (INCOMPAT_FTYPE | INCOMPAT_SPINODES | INCOMPAT_META_UUID | INCOMPAT_BIGTIME
                | INCOMPAT_NREXT64 | INCOMPAT_EXCHRANGE | INCOMPAT_PARENT)
_RO_OK = 0x1 | 0x2 | 0x4 | 0x8            # finobt, rmapbt, reflink, inobtcount

V4_DIRV2 = 0x2000
F2_FTYPE = 0x200

FMT_DEV, FMT_LOCAL, FMT_EXTENTS, FMT_BTREE = 0, 1, 2, 3
DIFLAG_REALTIME = 0x1
DIFLAG2_BIGTIME, DIFLAG2_NREXT64 = 0x8, 0x10
MAX_EXTENTS = 1_000_000
MAX_BTREE_LEVELS = 9
SYMLINK_MAXLEN = 1024
LEAF_OFFSET = 32 << 30                    # XFS_DIR2_LEAF_OFFSET, in bytes


def _b16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def _b32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def _b64(b, o):
    return struct.unpack_from(">Q", b, o)[0]


def _crc_ok(buf: bytes, off: int) -> bool:
    body = buf[:off] + b"\0\0\0\0" + buf[off + 4:]
    return crc32c(body) == struct.unpack_from("<I", buf, off)[0]


class _Ino:
    __slots__ = ("ino", "raw", "mode", "size", "fmt", "nextents", "fork", "flags", "node", "map")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)
        self.map = None


class XfsFs:
    """One XFS filesystem over a bounded :class:`BlockDev`."""

    name = "xfs"

    def __init__(self, dev: BlockDev):
        self.dev = dev
        self.notes: List[str] = []
        head = dev.read(0, 512)
        if head[:4] != XFS_SB_MAGIC:
            raise FsCorrupt("no XFS superblock magic")
        sectsize = _b16(head, 0x66)
        if sectsize < 512 or sectsize > 32768 or sectsize & (sectsize - 1):
            raise FsCorrupt(f"implausible XFS sector size {sectsize}")
        sb = dev.read(0, sectsize)
        self.sectsize = sectsize
        self.version = _b16(sb, 0x64) & 0xF
        versionnum = _b16(sb, 0x64)
        if self.version not in (4, 5):
            raise FsUnsupported(f"XFS superblock version {self.version} is not supported")
        self.v5 = self.version == 5
        bs = self.bs = _b32(sb, 0x04)
        if bs < 512 or bs > 65536 or bs & (bs - 1) or (1 << sb[0x78]) != bs:
            raise FsCorrupt(f"implausible XFS block size {bs}")
        self.dblocks = _b64(sb, 0x08)
        self.rblocks = _b64(sb, 0x10)
        self.uuid_raw = bytes(sb[0x20:0x30])
        self.rootino = _b64(sb, 0x38)
        self.agblocks, self.agcount = _b32(sb, 0x54), _b32(sb, 0x58)
        self.inodesize = _b16(sb, 0x68)
        self.inopblock = _b16(sb, 0x6A)
        self.inodelog, self.inopblog, self.agblklog = sb[0x7A], sb[0x7B], sb[0x7C]
        self.dirblklog = sb[0xC0]
        features2 = _b32(sb, 0xC8)
        if sb[0x7E]:
            raise FsUnsupported("XFS superblock says mkfs never finished (sb_inprogress)")
        isz = self.inodesize
        if isz < 256 or isz > 2048 or (1 << self.inodelog) != isz:
            raise FsCorrupt(f"implausible XFS inode size {isz}")
        if self.inopblock * isz != bs or (1 << self.inopblog) != self.inopblock:
            raise FsCorrupt("XFS inodes-per-block does not match the block and inode sizes")
        if not (1 <= self.agcount <= 1_000_000) or self.agblocks < 16:
            raise FsCorrupt("implausible XFS allocation-group geometry")
        if (1 << self.agblklog) < self.agblocks or (1 << (self.agblklog - 1)) >= self.agblocks:
            raise FsCorrupt("XFS agblklog does not match agblocks")
        if not ((self.agcount - 1) * self.agblocks < self.dblocks <= self.agcount * self.agblocks):
            raise FsCorrupt("XFS block count does not match its allocation groups")
        if self.dblocks * bs > dev.size:
            raise FsCorrupt(f"filesystem ({self.dblocks * bs} bytes) extends past the end of "
                            f"its {dev.size}-byte device")
        if (bs << self.dirblklog) > 65536:
            raise FsCorrupt("implausible XFS directory block size")
        self.dirblksize = bs << self.dirblklog
        self.incompat = 0
        if self.v5:
            if not _crc_ok(sb, 0xE0):
                raise FsCorrupt("XFS superblock checksum mismatch")
            ro, incompat = _b32(sb, 0xD4), _b32(sb, 0xD8)
            for bit, nm in _INCOMPAT_NAMES.items():
                if incompat & bit:
                    raise FsUnsupported(f"XFS feature '{nm}' is not implemented by the side-scan "
                                        "reader — volume refused rather than mis-read")
            if incompat & ~_INCOMPAT_OK:
                raise FsUnsupported(f"XFS has unknown INCOMPAT feature bits "
                                    f"{incompat & ~_INCOMPAT_OK:#x} — refused")
            if ro & ~_RO_OK:
                raise FsUnsupported(f"XFS has unknown RO_COMPAT feature bits {ro & ~_RO_OK:#x} "
                                    "— refused")
            self.incompat = incompat
            self.meta_uuid = bytes(sb[0xF8:0x108]) if incompat & INCOMPAT_META_UUID \
                else self.uuid_raw
            self.ftype = True
        else:
            if not versionnum & V4_DIRV2:
                raise FsUnsupported("XFS v4 filesystem with version-1 directories")
            self.meta_uuid = self.uuid_raw
            self.ftype = bool(features2 & F2_FTYPE)
            self.notes.append("XFS v4 filesystem (no metadata CRCs): structures were bounds- "
                              "and magic-checked only")
        if self.rblocks:
            self.notes.append("XFS has a realtime section: files stored on it cannot be read "
                              "from this volume")
        self.notes.append("XFS log was not replayed: a snapshot of a mounted filesystem is "
                          "read as of its last checkpoint")
        u = self.uuid_raw.hex()
        self.uuid = f"{u[:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:]}"
        self.label = bytes(sb[0x6C:0x78]).split(b"\0")[0].decode("utf-8", "replace")
        self.root_ino = self.rootino
        self._agok = {}
        self._blocks = LRU(2048)
        self._inodes = LRU(8192)
        self.core = 176 if self.v5 else 100
        self.node(self.rootino)                  # the root must be a readable inode

    # ── geometry ─────────────────────────────────────────────────────────────
    def _fsb(self, fsb: int, count: int = 1) -> int:
        """Linear block index of filesystem block ``fsb`` (AG-encoded), checked."""
        agno, agbno = fsb >> self.agblklog, fsb & ((1 << self.agblklog) - 1)
        if agno >= self.agcount or agbno + count > self.agblocks:
            raise FsCorrupt(f"filesystem block {fsb:#x} lies outside its allocation group")
        lin = agno * self.agblocks + agbno
        if lin + count > self.dblocks:
            raise FsCorrupt(f"filesystem block {fsb:#x} lies past the end of the filesystem")
        self._check_ag(agno)
        return lin

    def _check_ag(self, agno: int) -> None:
        if agno in self._agok:
            return
        base = agno * self.agblocks * self.bs
        length = min(self.agblocks, self.dblocks - agno * self.agblocks)
        agf = self.dev.read(base + self.sectsize, self.sectsize)
        agi = self.dev.read(base + 2 * self.sectsize, self.sectsize)
        for name, hdr, magic, crc_off, uuid_off in (("AGF", agf, b"XAGF", 216, 64),
                                                    ("AGI", agi, b"XAGI", 312, 296)):
            if hdr[:4] != magic or _b32(hdr, 4) != 1 or _b32(hdr, 8) != agno \
                    or _b32(hdr, 12) != length:
                raise FsCorrupt(f"XFS allocation group {agno}: bad {name} header")
            if self.v5:
                if hdr[uuid_off:uuid_off + 16] != self.meta_uuid:
                    raise FsCorrupt(f"XFS allocation group {agno}: {name} uuid mismatch")
                if not _crc_ok(hdr, crc_off):
                    raise FsCorrupt(f"XFS allocation group {agno}: {name} checksum mismatch")
        self._agok[agno] = True

    def _block(self, lin: int) -> bytes:
        return self._blocks.get_or(lin, lambda: self.dev.read(lin * self.bs, self.bs))

    def _content(self, off: int, n: int) -> bytes:
        return self.dev.read(off, n)

    def _daddr(self, lin: int) -> int:
        return lin * (self.bs // 512)

    # ── inodes ───────────────────────────────────────────────────────────────
    def _inode(self, ino: int) -> _Ino:
        return self._inodes.get_or(ino, lambda: self._load(ino))

    def _load(self, ino: int) -> _Ino:
        shift = self.agblklog + self.inopblog
        agno = ino >> shift
        agbno = (ino >> self.inopblog) & ((1 << self.agblklog) - 1)
        slot = ino & ((1 << self.inopblog) - 1)
        if ino <= 0 or agno >= self.agcount or agbno >= self.agblocks:
            raise FsCorrupt(f"inode {ino} is outside the filesystem")
        lin = agno * self.agblocks + agbno
        if lin >= self.dblocks:
            raise FsCorrupt(f"inode {ino} is past the end of the filesystem")
        self._check_ag(agno)
        blk = self._block(lin)
        raw = blk[slot * self.inodesize:(slot + 1) * self.inodesize]
        if _b16(raw, 0) != DINODE_MAGIC:
            raise FsCorrupt(f"inode {ino}: bad magic")
        ver = raw[4]
        if self.v5:
            if ver != 3:
                raise FsCorrupt(f"inode {ino}: version {ver} on a v5 filesystem")
            if not _crc_ok(raw, 0x64):
                raise FsCorrupt(f"inode {ino} checksum mismatch")
            if _b64(raw, 0x98) != ino:
                raise FsCorrupt(f"inode {ino}: records itself as inode {_b64(raw, 0x98)}")
            if raw[0xA0:0xB0] != self.meta_uuid:
                raise FsCorrupt(f"inode {ino}: uuid mismatch")
        elif ver not in (1, 2):
            raise FsCorrupt(f"inode {ino}: version {ver} on a v4 filesystem")
        mode = _b16(raw, 2)
        fmt = raw[5]
        nlink = _b32(raw, 0x10) if ver > 1 else _b16(raw, 6)
        if mode == 0 or nlink == 0:
            raise FsCorrupt(f"inode {ino} is free")
        if _stat.S_IFMT(mode) not in (_stat.S_IFREG, _stat.S_IFDIR, _stat.S_IFLNK,
                                      _stat.S_IFCHR, _stat.S_IFBLK, _stat.S_IFIFO,
                                      _stat.S_IFSOCK):
            raise FsCorrupt(f"inode {ino}: invalid file type {mode:o}")
        size = struct.unpack_from(">q", raw, 0x38)[0]
        if size < 0:
            raise FsCorrupt(f"inode {ino}: negative size")
        flags = _b16(raw, 0x5A)
        flags2 = _b64(raw, 0x78) if ver == 3 else 0
        if ver == 3 and flags2 & DIFLAG2_BIGTIME:
            mtime = _b64(raw, 0x28) // 1_000_000_000 - (1 << 31)
        else:
            mtime = struct.unpack_from(">i", raw, 0x28)[0]
        if ver == 3 and self.incompat & INCOMPAT_NREXT64 and flags2 & DIFLAG2_NREXT64:
            nextents = _b64(raw, 0x18)
        else:
            nextents = _b32(raw, 0x4C)
        forkoff = raw[0x52]
        lit = self.inodesize - self.core
        fsize = forkoff * 8 if forkoff else lit
        if fsize > lit:
            raise FsCorrupt(f"inode {ino}: attribute fork offset beyond the inode")
        fork = raw[self.core:self.core + fsize]
        node = Node(ino=ino, mode=mode, size=size, mtime=mtime, uid=_b32(raw, 8),
                    gid=_b32(raw, 0xC), nlink=nlink)
        return _Ino(ino=ino, raw=raw, mode=mode, size=size, fmt=fmt, nextents=nextents,
                    fork=fork, flags=flags, node=node)

    def node(self, ino: int) -> Node:
        return self._inode(ino).node

    # ── block mapping ────────────────────────────────────────────────────────
    def _recs(self, ii: _Ino, buf: bytes, off: int, n: int, out: list) -> None:
        prev_end = out[-1][0] + out[-1][1] if out else 0
        for i in range(n):
            l0, l1 = struct.unpack_from(">QQ", buf, off + 16 * i)
            unwritten = bool(l0 >> 63)
            startoff = (l0 & ((1 << 63) - 1)) >> 9
            startblock = ((l0 & 0x1FF) << 43) | (l1 >> 21)
            count = l1 & ((1 << 21) - 1)
            if count == 0:
                raise FsCorrupt(f"inode {ii.ino}: zero-length extent")
            if startoff < prev_end:
                raise FsCorrupt(f"inode {ii.ino}: overlapping or unsorted extents")
            lin = self._fsb(startblock, count)
            out.append((startoff, count, lin, unwritten))
            prev_end = startoff + count
            if len(out) > MAX_EXTENTS:
                raise FsCorrupt(f"inode {ii.ino}: more than {MAX_EXTENTS} extents")

    def _map(self, ii: _Ino) -> List[Tuple[int, int, int, bool]]:
        if ii.map is not None:
            return ii.map
        out: List[Tuple[int, int, int, bool]] = []
        if ii.fmt == FMT_EXTENTS:
            if ii.nextents * 16 > len(ii.fork):
                raise FsCorrupt(f"inode {ii.ino}: {ii.nextents} extents do not fit its fork")
            self._recs(ii, ii.fork, 0, ii.nextents, out)
        elif ii.fmt == FMT_BTREE:
            fork = ii.fork
            level, numrecs = _b16(fork, 0), _b16(fork, 2)
            maxrecs = (len(fork) - 4) // 16
            if not (1 <= level <= MAX_BTREE_LEVELS) or not (1 <= numrecs <= maxrecs):
                raise FsCorrupt(f"inode {ii.ino}: implausible bmap btree root")
            ptrs = [_b64(fork, 4 + maxrecs * 8 + 8 * i) for i in range(numrecs)]
            seen: set = set()
            for p in ptrs:
                self._bmbt(ii, p, level - 1, out, seen)
        else:
            raise FsCorrupt(f"inode {ii.ino}: data fork format {ii.fmt} has no block map")
        if len(out) != ii.nextents:
            raise FsCorrupt(f"inode {ii.ino}: found {len(out)} extents, inode records "
                            f"{ii.nextents}")
        if len(out) <= MAP_CACHE_EXTENTS:
            ii.map = out
        return out

    def _bmbt(self, ii: _Ino, fsb: int, level: int, out: list, seen: set) -> None:
        if fsb in seen:
            raise FsCorrupt(f"inode {ii.ino}: bmap btree block reached twice")
        seen.add(fsb)
        if len(seen) > MAX_MAP_BLOCKS:
            raise FsCorrupt(f"inode {ii.ino}: bmap btree visits more than {MAX_MAP_BLOCKS} "
                            "blocks")
        lin = self._fsb(fsb)
        blk = self._block(lin)
        magic = _b32(blk, 0)
        if self.v5:
            if magic != BMAP_MAGIC_V5:
                raise FsCorrupt(f"inode {ii.ino}: bad bmap btree block magic {magic:#x}")
            if not _crc_ok(blk, 64):
                raise FsCorrupt(f"inode {ii.ino}: bmap btree block checksum mismatch")
            if _b64(blk, 24) != self._daddr(lin) or blk[40:56] != self.meta_uuid \
                    or _b64(blk, 56) != ii.ino:
                raise FsCorrupt(f"inode {ii.ino}: bmap btree block belongs elsewhere")
            hdr = 72
        else:
            if magic != BMAP_MAGIC_V4:
                raise FsCorrupt(f"inode {ii.ino}: bad bmap btree block magic {magic:#x}")
            hdr = 24
        if _b16(blk, 4) != level:
            raise FsCorrupt(f"inode {ii.ino}: bmap btree level {_b16(blk, 4)} where {level} "
                            "was expected (cyclic or corrupt tree)")
        numrecs = _b16(blk, 6)
        maxrecs = (self.bs - hdr) // 16
        if not (1 <= numrecs <= maxrecs):
            raise FsCorrupt(f"inode {ii.ino}: implausible bmap btree record count")
        if level == 0:
            self._recs(ii, blk, hdr, numrecs, out)
            return
        for i in range(numrecs):
            self._bmbt(ii, _b64(blk, hdr + maxrecs * 8 + 8 * i), level - 1, out, seen)

    # ── data ─────────────────────────────────────────────────────────────────
    def read(self, node: Node, offset: int, length: int) -> bytes:
        ii = self._inode(node.ino)
        if offset < 0 or length < 0 or offset + length > ii.size:
            raise FsCorrupt(f"inode {ii.ino}: read outside the file")
        if length == 0:
            return b""
        if ii.flags & DIFLAG_REALTIME:
            raise FsUnsupported(f"inode {ii.ino}: data is on the realtime device")
        if ii.fmt == FMT_LOCAL:
            if ii.size > len(ii.fork):
                raise FsCorrupt(f"inode {ii.ino}: local data larger than its fork")
            return ii.fork[offset:offset + length]
        bs = self.bs
        out = bytearray(length)
        end = offset + length
        for startoff, count, lin, unwritten in self._map(ii):
            a = max(offset, startoff * bs)
            b = min(end, (startoff + count) * bs)
            if a >= b or unwritten:
                continue
            out[a - offset:b - offset] = self._content(lin * bs + (a - startoff * bs), b - a)
        return bytes(out)

    def readlink(self, node: Node) -> bytes:
        ii = self._inode(node.ino)
        if not _stat.S_ISLNK(ii.mode):
            raise FsCorrupt(f"inode {ii.ino} is not a symlink")
        if ii.size == 0 or ii.size > SYMLINK_MAXLEN:
            raise FsCorrupt(f"inode {ii.ino}: implausible symlink length {ii.size}")
        if ii.fmt == FMT_LOCAL:
            t = ii.fork[:ii.size]
        elif ii.fmt == FMT_EXTENTS:
            t = bytearray()
            for startoff, count, lin, unwritten in self._map(ii):
                for k in range(count):
                    if len(t) >= ii.size:
                        break
                    blk = self._block(lin + k)
                    if self.v5:
                        if _b32(blk, 0) != SYMLINK_MAGIC or not _crc_ok(blk, 12) \
                                or blk[16:32] != self.meta_uuid or _b64(blk, 32) != ii.ino \
                                or _b64(blk, 40) != self._daddr(lin + k) \
                                or _b32(blk, 4) != len(t):
                            raise FsCorrupt(f"inode {ii.ino}: bad remote symlink block")
                        nbytes = _b32(blk, 8)
                        if nbytes > self.bs - 56:
                            raise FsCorrupt(f"inode {ii.ino}: bad remote symlink length")
                        t += blk[56:56 + nbytes]
                    else:
                        t += blk[:ii.size - len(t)]
            t = bytes(t[:ii.size])
        else:
            raise FsCorrupt(f"inode {ii.ino}: symlink with data fork format {ii.fmt}")
        if len(t) != ii.size or b"\0" in t:
            raise FsCorrupt(f"inode {ii.ino}: malformed symlink target")
        return t

    # ── directories ──────────────────────────────────────────────────────────
    def _check_ino(self, dino: int, ino: int) -> int:
        if ino <= 0 or (ino >> (self.agblklog + self.inopblog)) >= self.agcount:
            raise FsCorrupt(f"directory {dino}: entry points at inode {ino} outside the filesystem")
        return ino

    def _shortform(self, ii: _Ino) -> List[Tuple[bytes, int]]:
        d = ii.fork
        if ii.size > len(d) or ii.size < 6:
            raise FsCorrupt(f"directory {ii.ino}: short-form size {ii.size} does not fit")
        d = d[:ii.size]
        count, i8 = d[0], d[1]
        isz = 8 if i8 else 4
        pos = 2 + isz
        out = []
        for _ in range(count):
            if pos + 3 > len(d):
                raise FsCorrupt(f"directory {ii.ino}: short-form entry overruns the directory")
            nl = d[pos]
            name = bytes(d[pos + 3:pos + 3 + nl])
            pos += 3 + nl + (1 if self.ftype else 0)
            if nl == 0 or pos + isz > len(d):
                raise FsCorrupt(f"directory {ii.ino}: malformed short-form entry")
            ino = int.from_bytes(d[pos:pos + isz], "big")
            pos += isz
            out.append((name, self._check_ino(ii.ino, ino)))
        if pos != len(d):
            raise FsCorrupt(f"directory {ii.ino}: short-form directory has trailing bytes")
        return out

    def _data_block(self, ii: _Ino, buf: bytes, daddr: int, out: list) -> None:
        magic = _b32(buf, 0)
        if magic in DIR_BLOCK:
            v5, block_form = DIR_BLOCK[magic], True
        elif magic in DIR_DATA:
            v5, block_form = DIR_DATA[magic], False
        else:
            raise FsCorrupt(f"directory {ii.ino}: bad data block magic {magic:#x}")
        if v5 != self.v5:
            raise FsCorrupt(f"directory {ii.ino}: data block of the wrong format version")
        size = len(buf)
        if self.v5:
            if not _crc_ok(buf, 4):
                raise FsCorrupt(f"directory {ii.ino}: data block checksum mismatch")
            if _b64(buf, 8) != daddr or buf[24:40] != self.meta_uuid or _b64(buf, 40) != ii.ino:
                raise FsCorrupt(f"directory {ii.ino}: data block belongs elsewhere")
            pos = 64
        else:
            pos = 16
        end = size
        if block_form:
            count = _b32(buf, size - 8)
            if count * 8 + 8 > size - pos:
                raise FsCorrupt(f"directory {ii.ino}: implausible block-form leaf count")
            end = size - 8 - count * 8
        while pos < end:
            if pos + 8 > end:
                raise FsCorrupt(f"directory {ii.ino}: truncated entry")
            if _b16(buf, pos) == 0xFFFF:                       # unused region
                ln = _b16(buf, pos + 2)
                if ln < 8 or ln % 8 or pos + ln > end or _b16(buf, pos + ln - 2) != pos:
                    raise FsCorrupt(f"directory {ii.ino}: malformed free region")
                pos += ln
                continue
            if pos + 9 > end:
                # An entry head is nine bytes (inode number, name length). Eight bytes left
                # hold a free region but not an entry: reading the length would run off the
                # block (review finding SS-3).
                raise FsCorrupt(f"directory {ii.ino}: truncated entry at {pos}")
            ino = _b64(buf, pos)
            nl = buf[pos + 8]
            ent = (8 + 1 + nl + (1 if self.ftype else 0) + 2 + 7) & ~7
            if nl == 0 or pos + ent > end or _b16(buf, pos + ent - 2) != pos:
                raise FsCorrupt(f"directory {ii.ino}: malformed entry at {pos}")
            name = bytes(buf[pos + 9:pos + 9 + nl])
            if name not in (b".", b".."):
                out.append((name, self._check_ino(ii.ino, ino)))
            pos += ent

    def listdir(self, node: Node) -> List[Tuple[bytes, int]]:
        ii = self._inode(node.ino)
        if not _stat.S_ISDIR(ii.mode):
            raise FsCorrupt(f"inode {ii.ino} is not a directory")
        if ii.fmt == FMT_LOCAL:
            return self._shortform(ii)
        fsbs = 1 << self.dirblklog
        leaf_fsb = LEAF_OFFSET // self.bs
        blocks = {}
        for startoff, count, lin, unwritten in self._map(ii):
            for k in range(count):
                lb = startoff + k
                if lb >= leaf_fsb:
                    break
                if unwritten:
                    raise FsCorrupt(f"directory {ii.ino}: unwritten directory block")
                blocks[lb] = lin + k
                if len(blocks) * self.bs > MAX_DIR_BYTES:
                    raise FsCorrupt(f"directory {ii.ino}: data blocks beyond the "
                                    f"{MAX_DIR_BYTES}-byte listing cap")
        out: List[Tuple[bytes, int]] = []
        for db in sorted({lb // fsbs for lb in blocks}):
            parts = []
            for k in range(fsbs):
                lin = blocks.get(db * fsbs + k)
                if lin is None:
                    raise FsCorrupt(f"directory {ii.ino}: directory block {db} is partly a hole")
                parts.append(self._block(lin))
            self._data_block(ii, b"".join(parts), self._daddr(blocks[db * fsbs]), out)
        return out
