"""The FilesystemExtractor contract of the userspace readers (aws_sidescan_vfs.FsExtractor),
driven over a tiny in-memory filesystem so each safety property is tested in isolation from
the ext4/xfs parsers (those are held to real images in test_sidescan_fs_golden.py):

* path resolution never leaves the image (``..`` stops at the root, an absolute symlink
  restarts at the IMAGE root), and symlink chains are bounded;
* a walk terminates on a directory cycle, honours its budgets and SAYS when it stopped;
* an unreadable entry, an over-cap file or an unmatched mount makes the extractor
  incomplete and is named in its notes — an incomplete inventory never reads as clean.
"""
import io
import os
import stat
import sys
import zlib

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_sidescan as ss
from engine.aws_sidescan import FileStat
from engine.aws_sidescan_ebs import SideScanUnavailable
from engine.aws_sidescan_fs import DissectExtractor
from engine.aws_sidescan_vfs import (FsCorrupt, FsExtractor, Node, crc16, crc32c,
                                     crc32c_raw, lvm_crc)

DIR, REG, LNK = stat.S_IFDIR | 0o755, stat.S_IFREG | 0o644, stat.S_IFLNK | 0o777


class MemFs:
    """ino -> (mode, payload): payload is bytes (file), {name: ino} (dir), str (symlink),
    or an Exception to raise when the inode is read."""
    name = "mem"
    uuid = ""
    label = ""

    def __init__(self, inodes, root=1):
        self.t = inodes
        self.root_ino = root
        self.notes = []

    def node(self, ino):
        if ino not in self.t:
            raise FsCorrupt(f"inode {ino} out of range")
        mode, payload = self.t[ino]
        if isinstance(payload, Exception):
            raise payload
        size = len(payload) if isinstance(payload, (bytes, str)) else 0
        return Node(ino=ino, mode=mode, size=size, mtime=1, uid=7, gid=8)

    def listdir(self, node):
        payload = self.t[node.ino][1]
        if isinstance(payload, Exception):
            raise payload
        return [(n if isinstance(n, bytes) else n.encode(), i) for n, i in payload.items()]

    def read(self, node, off, n):
        return self.t[node.ino][1][off:off + n]

    def readlink(self, node):
        target = self.t[node.ino][1]
        return target if isinstance(target, bytes) else target.encode()


def tree():
    return MemFs({
        1: (DIR, {"etc": 2, "srv": 3, "var": 9, "big": 12}),
        2: (DIR, {"shadow": 4, "os-release": 5}),
        3: (DIR, {"up": 6, "abs": 7, "loop-a": 10, "loop-b": 11, "www": 13}),
        4: (REG, b"root:*:\n"),
        5: (REG, b"ID=debian\n"),
        6: (LNK, "../../../../etc/shadow"),
        7: (LNK, "/../../etc/shadow"),
        9: (DIR, {"current": 14}),
        10: (LNK, "loop-b"),
        11: (LNK, "loop-a"),
        12: (REG, b"x" * 5000),
        13: (DIR, {"index.html": 15}),
        14: (LNK, "/srv/www"),
        15: (REG, b"<html/>"),
    })


# ── resolution stays inside the image ────────────────────────────────────────
def test_dotdot_and_absolute_targets_stay_in_the_image():
    ext = FsExtractor(tree())
    assert ext.read_file("/srv/up") == b"root:*:\n"
    assert ext.read_file("/srv/abs") == b"root:*:\n"
    assert ext.read_file("/../../../etc/shadow") == b"root:*:\n"
    assert ext.read_file("etc/os-release") == b"ID=debian\n"           # relative = from root
    assert ext.read_file("/var/current/index.html") == b"<html/>"
    # ``..`` is taken physically, as the kernel does: /var/current is /srv/www, so its
    # parent is /srv, and /srv/etc does not exist
    assert ext.read_file("/var/current/../etc/shadow") is None
    assert ext.read_file("/var/current/../up") == b"root:*:\n"


def test_symlink_loops_and_chains_are_bounded():
    ext = FsExtractor(tree())
    assert ext.read_file("/srv/loop-a") is None and not ext.exists("/srv/loop-b")
    chain = {1: (DIR, {**{f"l{i}": 100 + i for i in range(45)}, "end": 99}), 99: (REG, b"ok")}
    for i in range(45):
        chain[100 + i] = (LNK, f"l{i + 1}" if i < 44 else "end")
    ext = FsExtractor(MemFs(chain))
    assert ext.read_file("/l5") == b"ok"                     # 40 hops: allowed (MAXSYMLINKS)
    assert ext.read_file("/l4") is None                      # 41 hops: refused


def test_stat_is_lstat_and_dirs_are_not_files():
    ext = FsExtractor(tree())
    st = ext.stat("/srv/up")
    assert isinstance(st, FileStat) and st.is_symlink
    assert ext.readlink("/srv/up") == "../../../../etc/shadow"
    assert ext.read_file("/etc") is None and ext.exists("/etc")
    assert ext.node_info("/etc/shadow").uid == 7


# ── walks terminate, honour budgets and say so ───────────────────────────────
def test_walk_does_not_follow_symlinks_below_root_but_follows_root():
    ext = FsExtractor(tree())
    assert sorted(ext.walk("/", 100)) == ["/big", "/etc/os-release", "/etc/shadow",
                                          "/srv/www/index.html"]
    assert list(ext.walk("/var/current", 100)) == ["/var/current/index.html"]
    assert list(ext.walk("/nope", 100)) == []
    assert ext.complete


def test_directory_cycle_terminates_and_is_reported():
    fs = MemFs({1: (DIR, {"a": 2}), 2: (DIR, {"b": 3, "f": 4}), 3: (DIR, {"back": 2}),
                4: (REG, b"1")})
    ext = FsExtractor(fs)
    assert list(ext.walk("/", 100)) == ["/a/f"]
    assert not ext.complete and any("directory cycle" in n for n in ext.notes)


def test_walk_limits_are_reported():
    files = {1: (DIR, {f"f{i}": 10 + i for i in range(20)})}
    files.update({10 + i: (REG, b"x") for i in range(20)})
    fs = MemFs(files)
    ext = FsExtractor(fs)
    assert len(list(ext.walk("/", 7))) == 7
    assert any("max_files=7" in n for n in ext.notes)
    ext = FsExtractor(fs)
    assert len(list(ext.walk("/", 20))) == 20 and ext.complete     # exactly enough: no note
    ext = FsExtractor(fs, max_walk_entries=5)
    list(ext.walk("/", 100))
    assert any("5-entry budget" in n for n in ext.notes)


def test_unreadable_entries_are_partial_not_clean():
    fs = MemFs({1: (DIR, {"ok": 2, "bad": 3, "baddir": 4}), 2: (REG, b"fine"),
                3: (REG, FsCorrupt("inode 3 checksum mismatch")),
                4: (DIR, FsCorrupt("directory block checksum mismatch"))})
    ext = FsExtractor(fs)
    assert list(ext.walk("/", 100)) == ["/ok"]
    assert ext.read_file("/bad") is None
    assert not ext.complete
    note = [n for n in ext.notes if "PARTIAL" in n]
    assert note and "checksum mismatch" in note[0]


def test_invalid_names_poison_the_listing_not_the_scan():
    fs = MemFs({1: (DIR, {"etc": 2}), 2: (DIR, {b"a/b": 3, "ok": 3}), 3: (REG, b"1")})
    ext = FsExtractor(fs)
    assert ext.read_file("/etc/ok") is None and not ext.complete


def test_read_cap():
    ext = FsExtractor(tree(), max_file_bytes=1000)
    assert ext.read_file("/big") is None
    assert ext.read_range("/big", 10, 20) == b"x" * 20
    assert any("read cap" in n and "/big" in n for n in ext.notes) and not ext.complete


# ── mounts ───────────────────────────────────────────────────────────────────
def test_mounts_shadow_and_dotdot_returns_to_the_parent_fs():
    home = MemFs({1: (DIR, {"bob": 2}), 2: (DIR, {"k": 3}), 3: (REG, b"bob-key")})
    root = MemFs({1: (DIR, {"home": 2, "etc": 4}), 2: (DIR, {"alice": 3}), 3: (REG, b"hidden"),
                  4: (DIR, {"x": 5}), 5: (REG, b"etc-x")})
    ext = FsExtractor(root, mounts={"/home": home})
    assert ext.read_file("/home/bob/k") == b"bob-key"
    assert ext.read_file("/home/alice") is None                  # shadowed by the mount
    assert ext.read_file("/home/bob/../../etc/x") == b"etc-x"
    assert sorted(ext.walk("/", 10)) == ["/etc/x", "/home/bob/k"]


def test_partial_notes_make_the_extractor_incomplete():
    ext = FsExtractor(tree(), partial=["/etc/fstab mounts /var from X — PARTIAL"])
    assert not ext.complete and "/etc/fstab mounts /var from X — PARTIAL" in ext.notes


def test_sidescan_reports_the_extractor_notes():
    ext = FsExtractor(tree(), max_file_bytes=1000)
    ext.read_file("/big")
    res = ss.sidescan_filesystem(ext, None, {}, set(), do_malware=False)
    assert any("read cap" in n for n in res.notes)
    # a plain DictExtractor (no notes attribute) is unaffected
    res = ss.sidescan_filesystem(ss.DictExtractor({}), None, {}, set(), do_malware=False)
    assert all("read cap" not in n for n in res.notes)


# ── checksum primitives against published check values ───────────────────────
def test_checksum_check_values():
    assert crc32c(b"123456789") == 0xE3069283                     # CRC-32C/ISCSI
    assert crc32c_raw(0xFFFFFFFF, b"123456789") == 0xE3069283 ^ 0xFFFFFFFF
    assert crc32c(b"") == 0 and crc32c(b"a" * 1000) == crc32c(bytearray(b"a" * 1000))
    for n in range(0, 40):                                       # slicing-by-8 tail handling
        data = bytes(range(n))
        slow = 0xFFFFFFFF
        for b in data:
            slow = crc32c_raw(slow, bytes([b]))
        assert crc32c_raw(0xFFFFFFFF, data) == slow
    assert crc16(0, b"123456789") == 0xBB3D                       # CRC-16/ARC
    assert lvm_crc(b"123456789", 0xFFFFFFFF) ^ 0xFFFFFFFF == zlib.crc32(b"123456789")


# ── never-false-clean: an unreadable volume raises, not an empty inventory ────
def test_unreadable_volume_raises_rather_than_false_clean():
    blank = io.BytesIO(b"\x00" * 8192)              # no partition table, no ext/xfs superblock
    with pytest.raises(SideScanUnavailable):
        with DissectExtractor(blank):
            pass


def test_non_utf8_names_resolve_and_are_report_safe():
    fs = MemFs({1: (DIR, {b"caf\xe9.txt": 2, b"ok": 3}), 2: (REG, b"latin-1 name"),
                3: (REG, b"x")})
    ext = FsExtractor(fs)
    paths = sorted(ext.walk("/", 10))
    assert paths == ["/caf" + "\\" + "xe9.txt", "/ok"]    # the bad byte, escaped
    for p in paths:
        p.encode("utf-8")                       # reports are written strictly
        assert ext.read_file(p) is not None
    # a symlink whose target is that non-UTF-8 name resolves to the same entry
    fs.t[1][1][b"link"] = 4
    fs.t[4] = (LNK, b"caf\xe9.txt")
    ext = FsExtractor(fs)
    assert ext.read_file("/link") == b"latin-1 name"
    assert ext.readlink("/link") == paths[0][1:]


def test_duplicate_names_make_the_directory_unreadable_not_ambiguous():
    # b"caf\xe9" (Latin-1) is shown as the 7-character text caf\xe9; a real entry with
    # exactly that spelling would make the two indistinguishable, so the listing is refused
    escaped = "caf" + "\\" + "xe9"
    fs = MemFs({1: (DIR, {"d": 2}), 2: (DIR, {b"caf\xe9": 3, escaped: 4}),
                3: (REG, b"a"), 4: (REG, b"b")})
    ext = FsExtractor(fs)
    assert ext.listdir("/d") is None and not ext.complete
    assert any("duplicate" in n for n in ext.notes)
