"""Adversarial review of the userspace filesystem readers, as tests.

Two halves.

CRAFTED. Each hostile structure is planted in a real golden image AND its checksum is
recomputed, so what is tested is the structural guard behind the checksum, not the
checksum: a cyclic extent tree, a btree level that loops, an inode number out of range, a
directory record length past its block, a 2^60-byte file, a bmap btree block with a bad
magic, unsupported features, LVM layouts that must be refused. Each must refuse cleanly
(SideScanUnavailable, or a stated gap that makes the extractor incomplete), terminate, and
never read outside the image.

FUZZ. Bytes of the golden images are mutated and the whole image is re-read: every file,
every listing, the full walk. On images whose metadata is checksummed, mutations land in
the bytes the reader actually read as METADATA, and the reader must return either the
right answer or a stated gap — never different bytes for a file, never a "complete"
extractor that disagrees with the tree. On every image, mutations anywhere (including file
content and the unchecksummed v4/ext3 metadata) must never raise anything but
SideScanUnavailable, never escape the image and never hang (a watchdog bounds each read).

OW_FUZZ_N scales the number of mutations per image (default small: this runs in the
suite); OW_FUZZ_SEED changes the seed.
"""
import functools
import hashlib
import os
import random
import re
import signal
import struct
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_sidescan_fs_golden as G                                    # noqa: E402
from engine import aws_sidescan_ext4 as e4                             # noqa: E402
from engine import aws_sidescan_xfs as xf                               # noqa: E402
from engine.aws_sidescan_ebs import SideScanUnavailable                 # noqa: E402
from engine.aws_sidescan_fs import DissectExtractor                     # noqa: E402
from engine.aws_sidescan_vfs import (BlockDev, FsExtractor, crc32c, crc32c_raw,  # noqa: E402
                                     lvm_crc)


class BufDev(BlockDev):
    """A bounded device over bytes, with an optional overlay of mutated bytes and a log of
    every read (``kind`` is 'content' while a reader is fetching file data)."""

    def __init__(self, raw, patches=None, log=None):
        self.raw, self.p, self.log, self.size = raw, patches or {}, log, len(raw)

    def read(self, off, n):
        self._check(off, n)
        if self.log is not None:
            self.log.append((off, n, _STATE["kind"]))
        b = self.raw[off:off + n]
        if self.p:
            hit = [(o, v) for o, v in self.p.items() if off <= o < off + n]
            if hit:
                b = bytearray(b)
                for o, v in hit:
                    b[o - off] = v
                b = bytes(b)
        return b


_STATE = {"kind": "meta"}


def _tagged(fn):
    def wrapper(self, off, n):
        prev, _STATE["kind"] = _STATE["kind"], "content"
        try:
            return fn(self, off, n)
        finally:
            _STATE["kind"] = prev
    return wrapper


@pytest.fixture(autouse=True)
def _label_content_reads(monkeypatch):
    monkeypatch.setattr(e4.Ext4Fs, "_content", _tagged(e4.Ext4Fs._content))
    monkeypatch.setattr(xf.XfsFs, "_content", _tagged(xf.XfsFs._content))


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def raw(image):
    return G.raw_image(image)


def open_dev(dev):
    return DissectExtractor(dev).__enter__()


# ── a full observation of an image, checked against its manifest ─────────────
class Watchdog:
    def __init__(self, seconds):
        self.s = seconds

    def __enter__(self):
        if hasattr(signal, "setitimer"):
            def boom(*_a):
                raise TimeoutError(f"reader did not finish within {self.s}s")
            self.old = signal.signal(signal.SIGALRM, boom)
            signal.setitimer(signal.ITIMER_REAL, self.s)
        self.t0 = time.monotonic()
        return self

    def __exit__(self, *exc):
        if hasattr(signal, "setitimer"):
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self.old)
        return False


def observe_and_check(image, dev, strict):
    """Open and read the whole image. Returns a short verdict string; raises
    AssertionError on a wrong answer (strict) or a foreign exception (always)."""
    exp = G.expected(image)
    with Watchdog(60):
        try:
            ext = open_dev(dev)
        except SideScanUnavailable:
            return "refused"
        deviation = False
        for path, rec in exp.items():
            t = rec["type"]
            if t == "file" and "segments" not in rec:
                data = ext.read_file(path)
                if data is None:
                    deviation = True
                elif _sha(data) != rec["sha256"]:
                    if strict:
                        raise AssertionError(f"{image}: WRONG BYTES returned for {path}")
                    deviation = True
            elif t == "symlink":
                tgt = ext.readlink(path)
                if tgt != rec["target"]:
                    if strict and tgt is not None:
                        raise AssertionError(f"{image}: WRONG symlink target for {path}: {tgt!r}")
                    deviation = True
            elif t == "dir":
                names = ext.listdir(path)
                want = sorted(p.rsplit("/", 1)[1] for p in exp if p.rsplit("/", 1)[0] == path)
                if names is None or sorted(n for n in names if n != "lost+found") != want:
                    deviation = True
        walked = sorted(ext.walk("/", 10 ** 6))
        want_walk = sorted(p for p, r in exp.items() if r["type"] == "file")
        if walked != want_walk:
            if strict and ext.complete:
                extra = sorted(set(walked) - set(want_walk))[:5]
                raise AssertionError(f"{image}: complete walk disagrees with the tree "
                                     f"(extra {extra})")
            deviation = True
        if strict and deviation and ext.complete:
            raise AssertionError(f"{image}: a deviation from the tree with complete=True "
                                 f"and notes {ext.notes}")
        return "partial" if deviation else "exact"


@functools.lru_cache(maxsize=None)
def regions(image):
    """(metadata intervals, content intervals) the reader touches on a clean full read."""
    log = []
    dev = BufDev(raw(image), log=log)
    observe_and_check(image, dev, strict=True)
    meta, content = set(), set()
    for off, n, kind in log:
        (content if kind == "content" else meta).add((off, n))
    return sorted(meta), sorted(content)


def _pick(rng, intervals):
    total = sum(n for _o, n in intervals)
    k = rng.randrange(total)
    for off, n in intervals:
        if k < n:
            return off + k
        k -= n
    raise AssertionError("unreachable")


def _mutations(rng, base, intervals, count):
    for _ in range(count):
        at = _pick(rng, intervals) if intervals else rng.randrange(len(base))
        patch = {}
        for j in range(rng.choice((1, 1, 1, 2, 4))):
            o = min(len(base) - 1, at + rng.randrange(8) * (j > 0))
            patch[o] = base[o] ^ rng.randrange(1, 256)
        yield patch


N = int(os.environ.get("OW_FUZZ_N", "8"))
SEED = int(os.environ.get("OW_FUZZ_SEED", "20261111"))
#: images whose every metadata structure carries a checksum the readers verify
CHECKSUMMED = ("debian-ext4", "alpine-inline", "amzn-gpt", "rhel-lvm")


@pytest.mark.parametrize("image", CHECKSUMMED)
def test_fuzz_metadata_right_answer_or_stated_gap(image):
    base = raw(image)
    meta, content = regions(image)
    # bytes read both ways are data (an inline file lives in its inode): keep metadata-only
    content_set = set(content)
    meta = [iv for iv in meta if iv not in content_set]
    rng = random.Random(f"{SEED}:{image}:meta")
    verdicts = {}
    for patch in _mutations(rng, base, meta, max(4, N * 2)):
        v = observe_and_check(image, BufDev(base, patch), strict=True)
        verdicts[v] = verdicts.get(v, 0) + 1
    assert sum(verdicts.values()) >= 4


@pytest.mark.parametrize("image", sorted(G.IMAGES))
def test_fuzz_anywhere_never_crashes_escapes_or_hangs(image):
    base = raw(image)
    meta, content = regions(image)
    rng = random.Random(f"{SEED}:{image}:any")
    pools = [meta, content, []]
    for k in range(max(3, N)):
        pool = pools[k % 3]
        patch = next(_mutations(rng, base, pool, 1))
        observe_and_check(image, BufDev(base, patch), strict=False)


# ── crafted: ext4 ────────────────────────────────────────────────────────────
class Ext4Craft:
    """Edit a bare ext4 image in place and recompute the checksums an attacker would."""

    def __init__(self, image="debian-ext4"):
        self.buf = bytearray(raw(image))
        self.image = image
        self.fs = e4.Ext4Fs(BufDev(bytes(self.buf)))
        self.ext = FsExtractor(self.fs)

    def ino(self, path):
        return self.ext._resolve(path, False)[1].ino

    def inode_off(self, ino):
        g, idx = divmod(ino - 1, self.fs.ipg)
        return self.fs._gd(g)[0] * self.fs.bs + idx * self.fs.inode_size

    def seed(self, ino):
        return self.fs._inode(ino).seed

    def fix_inode(self, ino):
        off, fs = self.inode_off(ino), self.fs
        raw_i = bytearray(self.buf[off:off + fs.inode_size])
        raw_i[0x7C:0x7E] = b"\0\0"
        raw_i[0x82:0x84] = b"\0\0"
        gen = struct.unpack_from("<I", raw_i, 0x64)[0]
        c = crc32c_raw(crc32c_raw(crc32c_raw(fs.seed, struct.pack("<I", ino)),
                                  struct.pack("<I", gen)), raw_i)
        struct.pack_into("<H", self.buf, off + 0x7C, c & 0xFFFF)
        struct.pack_into("<H", self.buf, off + 0x82, c >> 16)

    def fix_extent_block(self, blk, ino):
        bs, off = self.fs.bs, blk * self.fs.bs
        emax = struct.unpack_from("<H", self.buf, off + 4)[0]
        tail = 12 + 12 * emax
        struct.pack_into("<I", self.buf, off + tail,
                         crc32c_raw(self.seed(ino), bytes(self.buf[off:off + tail])))
        assert tail + 4 <= bs

    def fix_dir_block(self, blk, ino):
        bs, off = self.fs.bs, blk * self.fs.bs
        struct.pack_into("<I", self.buf, off + bs - 4,
                         crc32c_raw(self.seed(ino), bytes(self.buf[off:off + bs - 12])))

    def fix_sb(self):
        struct.pack_into("<I", self.buf, 1024 + 0x3FC,
                         crc32c_raw(0xFFFFFFFF, bytes(self.buf[1024:1024 + 0x3FC])))

    def dev(self):
        return BufDev(bytes(self.buf))


def _gap_note(ext, *words):
    return any(all(w in n for w in words) for n in ext.notes)


def test_ext4_cyclic_extent_tree_is_refused_and_terminates():
    c = Ext4Craft()
    ino = c.ino("/var/lib/frag.bin")
    raw_i = c.fs._inode(ino).raw
    assert struct.unpack_from("<H", raw_i, 0x28 + 6)[0] == 2           # depth 2
    a = struct.unpack_from("<I", raw_i, 0x28 + 12 + 4)[0]               # first index block
    struct.pack_into("<I", c.buf, a * c.fs.bs + 12 + 4, a)              # A's child := A
    c.fix_extent_block(a, ino)
    with Watchdog(10):
        ext = open_dev(c.dev())
        assert ext.read_file("/var/lib/frag.bin") is None
        assert ext.read_file("/etc/os-release").startswith(b"PRETTY_NAME")
    assert not ext.complete and _gap_note(ext, "frag.bin", "reached twice")


def test_ext4_extent_level_mismatch_is_refused():
    c = Ext4Craft()
    ino = c.ino("/var/lib/frag.bin")
    raw_i = c.fs._inode(ino).raw
    a = struct.unpack_from("<I", raw_i, 0x28 + 12 + 4)[0]
    leaf = struct.unpack_from("<I", c.buf, a * c.fs.bs + 12 + 4)[0]       # a depth-0 block
    struct.pack_into("<I", c.buf, c.inode_off(ino) + 0x28 + 12 + 4, leaf)  # root -> leaf
    c.fix_inode(ino)
    with Watchdog(10):
        ext = open_dev(c.dev())
        assert ext.read_file("/var/lib/frag.bin") is None
    assert _gap_note(ext, "level 0 where 1 was expected")


def test_ext4_extent_reached_twice_is_refused():
    c = Ext4Craft()
    ino = c.ino("/var/lib/frag.bin")
    raw_i = c.fs._inode(ino).raw
    a = struct.unpack_from("<I", raw_i, 0x28 + 12 + 4)[0]
    off = a * c.fs.bs
    first_child = struct.unpack_from("<I", c.buf, off + 12 + 4)[0]
    struct.pack_into("<I", c.buf, off + 24 + 4, first_child)            # 2nd entry := 1st
    c.fix_extent_block(a, ino)
    ext = open_dev(c.dev())
    assert ext.read_file("/var/lib/frag.bin") is None and not ext.complete


def test_ext4_extent_past_the_filesystem_is_refused():
    c = Ext4Craft()
    ino = c.ino("/usr/bin/exact4k")
    off = c.inode_off(ino)
    struct.pack_into("<I", c.buf, off + 0x28 + 12 + 8, c.fs.blocks - 1)  # ee_start_lo
    struct.pack_into("<H", c.buf, off + 0x28 + 12 + 4, 10)               # ee_len
    c.fix_inode(ino)
    ext = open_dev(c.dev())
    assert ext.read_file("/usr/bin/exact4k") is None
    assert _gap_note(ext, "outside the filesystem")


def _etc_block(c):
    ino = c.ino("/etc")
    (lblk, cnt, pblk, _u), = c.fs._map(c.fs._inode(ino))
    assert cnt == 1
    return ino, pblk


@pytest.mark.parametrize("rec_len", [0, 4, 6, 4096 + 100, 65535])
def test_ext4_dirent_record_length_past_its_block(rec_len):
    c = Ext4Craft()
    ino, blk = _etc_block(c)
    struct.pack_into("<H", c.buf, blk * c.fs.bs + 4, rec_len)          # "." record
    c.fix_dir_block(blk, ino)
    with Watchdog(10):
        ext = open_dev(c.dev())
        assert ext.listdir("/etc") is None
        assert ext.read_file("/etc/os-release") is None
    assert not ext.complete and _gap_note(ext, "record length")


def test_ext4_inode_number_out_of_range():
    c = Ext4Craft()
    ino, blk = _etc_block(c)
    off = blk * c.fs.bs
    pos = struct.unpack_from("<H", c.buf, off + 4)[0]                   # skip "."
    pos += struct.unpack_from("<H", c.buf, off + pos + 4)[0]            # skip ".."
    struct.pack_into("<I", c.buf, off + pos, 0x7FFFFFFF)
    c.fix_dir_block(blk, ino)
    ext = open_dev(c.dev())
    assert ext.listdir("/etc") is None and not ext.complete
    assert _gap_note(ext, "out of range")


def test_ext4_two_to_the_sixty_byte_file_is_never_allocated():
    c = Ext4Craft()
    ino = c.ino("/usr/bin/exact4k")
    struct.pack_into("<I", c.buf, c.inode_off(ino) + 0x6C, 1 << 28)    # size = 2^60 + 4096
    c.fix_inode(ino)
    with Watchdog(5):
        ext = open_dev(c.dev())
        assert ext.stat("/usr/bin/exact4k").size == (1 << 60) + 4096
        assert ext.read_file("/usr/bin/exact4k") is None
        assert ext.read_range("/usr/bin/exact4k", 1 << 59, 64) == b"\0" * 64
        assert ext.read_range("/usr/bin/exact4k", 0, 16) == G.T._pattern("exact", 16)
    assert _gap_note(ext, "read cap", "exact4k")


@pytest.mark.parametrize("field,bit,name", [
    (0x60, e4.INCOMPAT_ENCRYPT, "encrypt"), (0x60, e4.INCOMPAT_CASEFOLD, "casefold"),
    (0x60, e4.INCOMPAT_COMPRESSION, "compression"), (0x60, e4.INCOMPAT_DIRDATA, "dirdata"),
    (0x60, 0x80000000, "unknown INCOMPAT"), (0x64, e4.RO_BIGALLOC, "bigalloc"),
    (0x64, 0x40000000, "unknown RO_COMPAT")])
def test_ext4_unimplemented_features_are_refused_by_name(field, bit, name):
    c = Ext4Craft()
    v = struct.unpack_from("<I", c.buf, 1024 + field)[0]
    struct.pack_into("<I", c.buf, 1024 + field, v | bit)
    c.fix_sb()
    with pytest.raises(SideScanUnavailable, match=name):
        open_dev(c.dev())


def test_ext4_unchecksummed_superblock_edit_is_refused():
    c = Ext4Craft()
    c.buf[1024 + 0x20] ^= 1                                             # blocks per group
    with pytest.raises(SideScanUnavailable, match="checksum"):
        open_dev(c.dev())


def test_ext4_symlink_escape_resolves_inside_the_image():
    ext = open_dev(BufDev(raw("debian-ext4")))
    assert ext.readlink("/srv/evil-abs") == "/../../../etc/shadow"
    assert ext.read_file("/srv/evil-abs") == ext.read_file("/etc/shadow")


# ── crafted: xfs ─────────────────────────────────────────────────────────────
class XfsCraft:
    """Edit the xfs root partition of amzn-gpt in place, re-CRCing what was edited."""

    BASE = 2048 * 512

    def __init__(self):
        self.buf = bytearray(raw("amzn-gpt"))
        self.fs = xf.XfsFs(BufDev(bytes(self.buf)).view(self.BASE, 131072 * 512))
        self.ext = FsExtractor(self.fs)

    def ino(self, path):
        return self.ext._resolve(path, False)[1].ino

    def inode_off(self, ino):
        fs = self.fs
        agno = ino >> (fs.agblklog + fs.inopblog)
        agbno = (ino >> fs.inopblog) & ((1 << fs.agblklog) - 1)
        slot = ino & ((1 << fs.inopblog) - 1)
        return self.BASE + (agno * fs.agblocks + agbno) * fs.bs + slot * fs.inodesize

    def fix(self, off, length, crc_off):
        body = bytes(self.buf[off:off + crc_off]) + b"\0\0\0\0" + \
            bytes(self.buf[off + crc_off + 4:off + length])
        struct.pack_into("<I", self.buf, off + crc_off, crc32c(body))

    def fix_inode(self, ino):
        self.fix(self.inode_off(ino), self.fs.inodesize, 0x64)

    def dev(self):
        return BufDev(bytes(self.buf))


def _btree_leaf(c):
    ino = c.ino("/var/lib/frag.bin")
    ii = c.fs._inode(ino)
    assert ii.fmt == xf.FMT_BTREE
    fork = ii.fork
    maxrecs = (len(fork) - 4) // 16
    fsb = struct.unpack_from(">Q", fork, 4 + maxrecs * 8)[0]
    return ino, c.BASE + c.fs._fsb(fsb) * c.fs.bs


def test_xfs_btree_block_with_bad_magic_is_refused():
    c = XfsCraft()
    ino, off = _btree_leaf(c)
    c.buf[off:off + 4] = b"XXXX"
    c.fix(off, c.fs.bs, 64)
    ext = open_dev(c.dev())
    assert ext.read_file("/var/lib/frag.bin") is None and not ext.complete
    assert _gap_note(ext, "magic")
    assert ext.read_file("/etc/os-release").startswith(b"NAME=\"Amazon")


def test_xfs_btree_level_loop_is_refused():
    c = XfsCraft()
    ino, off = _btree_leaf(c)
    struct.pack_into(">H", c.buf, off + 4, 1)                          # leaf claims level 1
    c.fix(off, c.fs.bs, 64)
    with Watchdog(10):
        ext = open_dev(c.dev())
        assert ext.read_file("/var/lib/frag.bin") is None
    assert _gap_note(ext, "level 1 where 0")


def test_xfs_shortform_entry_with_out_of_range_inode():
    c = XfsCraft()
    ino = c.ino("/etc/sf")
    off = c.inode_off(ino) + c.fs.core
    count, i8 = c.buf[off], c.buf[off + 1]
    isz = 8 if i8 else 4
    pos = off + 2 + isz
    nl = c.buf[pos]
    ipos = pos + 3 + nl + 1
    c.buf[ipos:ipos + isz] = b"\xff" * isz
    c.fix_inode(ino)
    ext = open_dev(c.dev())
    assert ext.listdir("/etc/sf") is None and not ext.complete


def test_xfs_inode_that_claims_another_number_is_refused():
    c = XfsCraft()
    ino = c.ino("/etc/passwd")
    struct.pack_into(">Q", c.buf, c.inode_off(ino) + 0x98, ino + 1)
    c.fix_inode(ino)
    ext = open_dev(c.dev())
    assert ext.read_file("/etc/passwd") is None
    assert _gap_note(ext, "records itself") and not ext.complete


@pytest.mark.parametrize("bit,name", [(xf.INCOMPAT_NEEDSREPAIR, "needsrepair"),
                                      (xf.INCOMPAT_METADIR, "metadir"),
                                      (0x40000000, "unknown INCOMPAT")])
def test_xfs_unimplemented_features_are_refused_by_name(bit, name):
    c = XfsCraft()
    off = c.BASE
    v = struct.unpack_from(">I", c.buf, off + 0xD8)[0]
    struct.pack_into(">I", c.buf, off + 0xD8, v | bit)
    c.fix(off, c.fs.sectsize, 0xE0)
    d = DissectExtractor(c.dev())
    ext = d.__enter__()                       # the /boot ext4 is still there ...
    assert any(name in n for n in d.notes)    # ... but the xfs root is refused, by name
    assert not ext.complete and ext.read_file("/etc/os-release") is None


# ── crafted: LVM ─────────────────────────────────────────────────────────────
P2 = 67584 * 512


def _lvm_rewrite(fn):
    buf = bytearray(raw("rhel-lvm"))
    for sector in range(4):
        s = P2 + sector * 512
        if buf[s:s + 8] == b"LABELONE":
            break
    off_xl = struct.unpack_from("<I", buf, s + 20)[0]
    h = s + off_xl
    pos = h + 40
    while struct.unpack_from("<QQ", buf, pos) != (0, 0):
        pos += 16
    mda_off, mda_size = struct.unpack_from("<QQ", buf, pos + 16)
    hdr = P2 + mda_off
    roff, rsize = struct.unpack_from("<QQ", buf, hdr + 40)
    text = bytes(buf[hdr + roff:hdr + roff + rsize]).rstrip(b"\0").decode()
    new = fn(text).encode() + b"\0"
    assert roff + len(new) <= mda_size
    buf[hdr + roff:hdr + roff + max(rsize, len(new))] = new.ljust(max(rsize, len(new)), b"\0")
    struct.pack_into("<QQI", buf, hdr + 40, roff, len(new), lvm_crc(new))
    struct.pack_into("<I", buf, hdr, lvm_crc(bytes(buf[hdr + 4:hdr + 512])))
    dev = BufDev(bytes(buf))
    dev.text_at = hdr + roff                    # the CURRENT copy (older ones precede it)
    return dev


def _root_segment1(text, old, new):
    i = text.index("root {")
    j = text.index("segment1 {", i)
    k = text.index(old, j)
    return text[:k] + new + text[k + len(old):]


@pytest.mark.parametrize("edit,reason", [
    (lambda t: _root_segment1(t, 'type = "striped"', 'type = "thin"'), "segment type 'thin'"),
    (lambda t: _root_segment1(t, 'type = "striped"', 'type = "raid1"'), "segment type 'raid1'"),
    (lambda t: _root_segment1(t, 'type = "striped"', 'type = "snapshot"'), "segment type 'snapshot'"),
    (lambda t: _root_segment1(t, "stripe_count = 1", "stripe_count = 2"), "striped across 2"),
    (lambda t: _root_segment1(t, '"pv0", 0', '"pv1", 0'), "not on this disk"),
    (lambda t: _root_segment1(t, '"pv0", 0', '"pv0", 9999'), "outside the physical volume"),
])
def test_lvm_layouts_that_are_refused(edit, reason):
    d = DissectExtractor(_lvm_rewrite(edit))
    ext = d.__enter__()                                  # home / boot remain readable ...
    assert any("rhel/root" in n and reason in n for n in d.notes), d.notes
    assert not ext.complete                              # ... but the scan is PARTIAL
    assert ext.read_file("/etc/os-release") is None


def test_lvm_metadata_nesting_bomb_is_refused():
    dev = _lvm_rewrite(lambda t: t + "\nx " + "{ y " * 60 + "}" * 60 + "\n")
    d = DissectExtractor(dev)
    ext = d.__enter__()
    assert any("nests too deeply" in n for n in d.notes) and not ext.complete


def test_lvm_metadata_with_a_bad_crc_is_refused():
    dev = _lvm_rewrite(lambda t: t)
    buf = bytearray(dev.raw)
    i = buf.index(b"rhel {", dev.text_at)
    buf[i + 1] ^= 0x20                                   # edit text without re-CRCing it
    d = DissectExtractor(BufDev(bytes(buf)))
    ext = d.__enter__()
    assert any("checksum mismatch" in n for n in d.notes) and not ext.complete


# ── crafted: partitions ─────────────────────────────────────────────────────
def test_gpt_entry_pointing_past_the_disk_is_a_stated_gap():
    buf = bytearray(raw("amzn-gpt"))
    import zlib
    e = 2 * 512                                          # entry 0 (root) at LBA 2
    struct.pack_into("<Q", buf, e + 40, (len(buf) // 512) + 10_000)   # last LBA past the end
    num, esize = struct.unpack_from("<II", buf, 512 + 80)
    struct.pack_into("<I", buf, 512 + 88, zlib.crc32(bytes(buf[e:e + num * esize])))
    struct.pack_into("<I", buf, 512 + 16, 0)
    struct.pack_into("<I", buf, 512 + 16, zlib.crc32(bytes(buf[512:512 + 92])))
    d = DissectExtractor(BufDev(bytes(buf)))
    ext = d.__enter__()
    assert any("gpt partition 1" in n for n in d.notes) and not ext.complete


def test_regions_are_recorded():
    meta, content = regions("debian-ext4")
    assert meta and content
    assert all(re.match(r"^\d+$", str(o)) for o, _n in meta[:5])


# ── resource bounds a hostile image could otherwise stretch ──────────────────
def test_ext4_directory_beyond_the_listing_cap_is_refused():
    c = Ext4Craft()
    ino = c.ino("/usr/share/many")
    struct.pack_into("<I", c.buf, c.inode_off(ino) + 0x04, 128 * 1024 * 1024)
    c.fix_inode(ino)
    ext = open_dev(c.dev())
    assert ext.listdir("/usr/share/many") is None and not ext.complete
    assert _gap_note(ext, "listing cap")


def test_block_map_budgets(monkeypatch):
    monkeypatch.setattr(e4, "MAX_MAP_BLOCKS", 4)
    monkeypatch.setattr(xf, "MAX_MAP_BLOCKS", 2)
    ext = open_dev(BufDev(raw("debian-ext4")))
    assert ext.read_file("/var/lib/frag.bin") is None
    assert _gap_note(ext, "more than 4 index blocks")
    ext = open_dev(BufDev(raw("ubuntu-ext3")))
    assert ext.read_range("/var/lib/indirect.bin", 70 * 1024 * 1024, 16) is None
    assert _gap_note(ext, "pointer blocks")
    ext = open_dev(BufDev(raw("amzn-gpt")))
    assert ext.read_file("/var/lib/frag.bin") is None
    assert _gap_note(ext, "more than 2 blocks")


def test_listing_cache_eviction_keeps_answers_right(monkeypatch):
    from engine import aws_sidescan_vfs as vfs
    monkeypatch.setattr(vfs, "DIR_CACHE_NAMES", 10)
    ext = open_dev(BufDev(raw("amzn-gpt")))
    want = sorted(p for p, r in G.expected("amzn-gpt").items() if r["type"] == "file")
    assert sorted(ext.walk("/", 10 ** 6)) == want
    assert ext._dir_names <= 10 or len(ext._dirs) == 1


# ── SS-3: an entry head cut one byte short, and any other reader exception ────
def _xfs_data_block_dir(c):
    """A directory of the image held in data-block (XDD3) form: (path, byte offset)."""
    for path, node in c.ext.walk_nodes("/"):
        if node.is_dir:
            ii = c.fs._inode(node.ino)
            if ii.fmt != xf.FMT_LOCAL:
                off = c.BASE + c.fs._map(ii)[0][2] * c.fs.bs
                if bytes(c.buf[off:off + 4]) == b"XDD3":
                    return path, off
    raise AssertionError("the image holds no data-block directory")


def test_xfs_entry_head_cut_off_by_the_block_end_is_a_stated_gap():
    """One free region up to eight bytes before the block's end, then eight bytes of an
    entry head: the name length would be read past the block (it was an IndexError)."""
    c = XfsCraft()
    path, off = _xfs_data_block_dir(c)
    size = c.fs.dirblksize
    ln = size - 64 - 8
    struct.pack_into(">HH", c.buf, off + 64, 0xFFFF, ln)
    struct.pack_into(">H", c.buf, off + 64 + ln - 2, 64)
    struct.pack_into(">Q", c.buf, off + size - 8, c.fs.rootino)
    c.fix(off, size, 4)
    ext = open_dev(c.dev())
    assert ext.listdir(path) is None and not ext.complete
    assert _gap_note(ext, "truncated entry")
    assert ext.exists(path + "/x") is False
    list(ext.walk("/", 10 ** 6))                       # the walk goes on past the directory
    from engine import aws_sidescan as ss
    ss.scan_secrets(ext, roots=(path,))                # and no caller sees an exception
    assert ext.gap_count >= 3


class _BrokenReader:
    """An InodeFs whose directory parser has a bug the corruption checks do not cover."""
    name, root_ino, uuid, label, notes = "testfs", 2, "", "", []

    def node(self, ino):
        from engine.aws_sidescan_vfs import Node
        return Node(ino=ino, mode=0o040755, size=0, mtime=0)

    def listdir(self, node):
        return b"\x00"[5]                              # IndexError

    def read(self, node, offset, length):
        raise struct.error("unpack requires a buffer of 8 bytes")

    def readlink(self, node):
        raise ValueError("bad link")


def test_any_reader_exception_becomes_a_gap_not_the_end_of_the_scan():
    from engine import aws_sidescan as ss
    ext = FsExtractor(_BrokenReader())
    assert ext.listdir("/") is None
    assert ext.exists("/etc/passwd") is False
    assert ext.read_file("/etc/os-release") is None
    assert list(ext.walk("/", 100)) == []
    assert not ext.complete and ext.gap_count >= 4
    assert _gap_note(ext, "PARTIAL", "testfs reader could not parse", "IndexError")
    res = ss.sidescan_filesystem(ext, None, {}, set())
    assert any("PARTIAL" in n for n in res.notes)


def test_a_reader_failure_that_is_already_a_side_scan_error_is_passed_through():
    from engine.aws_sidescan_vfs import _Guarded

    class Denied(SideScanUnavailable):
        pass

    class R(_BrokenReader):
        def listdir(self, node):
            raise Denied("ebs:ListSnapshotBlocks denied")

    with pytest.raises(Denied):
        _Guarded(R()).listdir(None)
    assert _Guarded(R()).root_ino == 2


def test_an_app_package_walk_that_stops_on_an_error_is_noted():
    from engine import aws_sidescan as ss

    class Ext(ss.DictExtractor):
        def walk(self, root, max_files):
            if root == "/opt":
                raise RuntimeError("boom")
            return super().walk(root, max_files)

    notes = []
    pkgs = ss.collect_app_packages(
        Ext({"/app/requirements.txt": b"requests==2.19.0\n"}), notes=notes)
    assert [p.name for p in pkgs] == ["requests"]
    assert len(notes) == 1 and "walk of /opt stopped on an error" in notes[0]
    assert "RuntimeError" in notes[0] and "PARTIALLY" in notes[0]


# ── block maps: a pointer block reused, and how much map an inode may keep ────
def test_ext_indirect_pointer_block_reached_twice_is_refused():
    """The extent tree refuses a block reached twice; the indirect walk did not, so one
    pointer block named by two slots multiplied the walk."""
    c = Ext4Craft("ubuntu-ext3")
    ino = c.ino("/var/lib/indirect.bin")
    off = c.inode_off(ino) + 0x28
    single, double = struct.unpack_from("<2I", c.buf, off + 12 * 4)
    shared = single or double
    assert shared, "the image's indirect file has neither a single nor a double indirect block"
    struct.pack_into("<2I", c.buf, off + 12 * 4, shared, shared)
    ext = open_dev(c.dev())
    assert ext.read_range("/var/lib/indirect.bin", 70 * 1024 * 1024, 16) is None
    assert _gap_note(ext, "reached twice")


@pytest.mark.parametrize("image", ["debian-ext4", "ubuntu-ext3", "amzn-gpt"])
def test_a_block_map_too_large_to_keep_is_rebuilt_and_reads_the_same(image, monkeypatch):
    want_ext = open_dev(BufDev(raw(image)))
    files = sorted(want_ext.walk("/", 10 ** 6))
    want = {p: _sha(want_ext.read_file(p) or b"") for p in files}
    monkeypatch.setattr(e4, "MAP_CACHE_EXTENTS", 0)
    monkeypatch.setattr(xf, "MAP_CACHE_EXTENTS", 0)
    ext = open_dev(BufDev(raw(image)))
    assert {p: _sha(ext.read_file(p) or b"") for p in sorted(ext.walk("/", 10 ** 6))} == want
    assert ext.complete == want_ext.complete
    for fs in ext._fss:
        cached = getattr(fs, "_inodes", {})
        assert all(getattr(ii, "map", None) in (None, []) for ii in cached.values())
