"""The userspace filesystem readers against REAL filesystems.

The images in tests/fixtures/sidescan_fs/ were written by the real tools (mkfs.ext4 -d,
mkfs.xfs -p, LVM2, sfdisk; see scripts/gen_sidescan_fs_fixtures.sh) from the trees in
tests/_sidescan_fs_tree.py, and each tree's manifest records what was on disk when the
tool read it. These tests hold the reader to three things:

* it reads every entry exactly as the tool wrote it (type, permission bits, owner,
  size, sha256, symlink target, sparse data segments);
* the side-scan pipeline sees the same packages, secrets and malware through the reader
  as through a DictExtractor built from the same tree;
* each fixture exercises the on-disk form it claims to (htree, depth-2 extent tree,
  inline data, meta_bg, indirect blocks, the four xfs directory forms, a btree data
  fork, a two-segment logical volume), so a regenerated image cannot quietly stop
  testing the hard case.

OW_SIDESCAN_FS_FIXTURES points the suite at freshly generated images (the Linux CI job
does this, so the reader is also checked against whatever mkfs that runner ships).
"""
import functools
import hashlib
import json
import lzma
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _sidescan_fs_tree as T                                           # noqa: E402
from engine import aws_sidescan as ss                                   # noqa: E402
from engine import aws_sidescan_ext4 as e4                              # noqa: E402
from engine import aws_sidescan_xfs as xf                               # noqa: E402
from engine.aws_sidescan_ebs import SideScanUnavailable, SparseImage    # noqa: E402
from engine.aws_sidescan_fs import DissectExtractor                     # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.environ.get("OW_SIDESCAN_FS_FIXTURES") or os.path.join(ROOT, "tests", "fixtures",
                                                                  "sidescan_fs")

#: image -> [(mount point, tree variant)], root first
IMAGES = {
    "debian-ext4": [("/", "debian-ext4")],
    "alpine-inline": [("/", "alpine-inline")],
    "ubuntu-ext3": [("/", "ubuntu-ext3")],
    "debian-xfs4": [("/", "debian-xfs4")],
    "amzn-gpt": [("/", "amzn-xfs"), ("/boot", "amzn-boot")],
    "rhel-lvm": [("/", "rhel-root"), ("/boot", "rhel-boot"), ("/home", "rhel-home")],
}


#: Trees written through an mkfs.xfs protofile. Its mode field is setuid/setgid plus three
#: octal digits, so it cannot express the sticky bit: mkfs.xfs writes /tmp as 0777 (checked
#: with xfs_db), and that is what the reader must report.
PROTOFILE_TREES = {"amzn-xfs", "debian-xfs4"}


@functools.lru_cache(maxsize=None)
def raw_image(name: str) -> bytes:
    with lzma.open(os.path.join(FIX, name + ".img.xz")) as fh:
        return fh.read()


def sparse_image(name: str) -> SparseImage:
    """The image as the EBS block plane holds it: 512 KiB blocks, all-zero blocks absent."""
    raw = raw_image(name)
    img = SparseImage(1)
    bs = img.block_size
    for i in range(0, len(raw), bs):
        blk = raw[i:i + bs]
        if blk.count(0) != len(blk):
            img.put(i // bs, blk)
    img.volume_size = len(raw)
    return img


@functools.lru_cache(maxsize=None)
def manifest(variant: str) -> dict:
    with lzma.open(os.path.join(FIX, variant + ".manifest.json.xz")) as fh:
        return json.loads(fh.read())["entries"]


def expected(image: str) -> dict:
    """The composite view of an image: its root tree plus each fstab mount."""
    out = {}
    for mp, variant in IMAGES[image]:
        prefix = "" if mp == "/" else mp
        if prefix:                                      # a mount shadows what lies beneath
            out = {p: r for p, r in out.items() if not p.startswith(prefix + "/")}
        for path, rec in manifest(variant).items():
            rec = dict(rec)
            if variant in PROTOFILE_TREES:
                rec["mode"] &= ~stat.S_ISVTX
            out[prefix + path] = rec
    return out


def opened(image: str):
    return DissectExtractor(sparse_image(image)).__enter__()


@functools.lru_cache(maxsize=None)
def ext_for(image: str):
    return opened(image)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ── 1. every entry, exactly as the tool wrote it ─────────────────────────────
@pytest.mark.parametrize("image", sorted(IMAGES))
def test_reads_every_entry_as_written(image):
    ext = opened(image)
    mounts = {mp for mp, _v in IMAGES[image] if mp != "/"}
    problems = []
    for path, rec in sorted(expected(image).items()):
        st = ext.stat(path)
        if st is None:
            problems.append(f"{path}: missing")
            continue
        if path not in mounts and stat.S_IMODE(st.mode) != rec["mode"]:
            problems.append(f"{path}: mode {oct(stat.S_IMODE(st.mode))} != {oct(rec['mode'])}")
        info = ext.node_info(path)
        if path not in mounts and (info.uid, info.gid) != (rec["uid"], rec["gid"]):
            problems.append(f"{path}: owner {info.uid}:{info.gid} != {rec['uid']}:{rec['gid']}")
        t = rec["type"]
        if t == "dir":
            if not stat.S_ISDIR(st.mode):
                problems.append(f"{path}: not a directory")
                continue
            want = sorted(p.rsplit("/", 1)[1] for p in expected(image)
                          if p.rsplit("/", 1)[0] == path)
            got = sorted(n for n in ext.listdir(path) if n != "lost+found")
            if got != want:
                problems.append(f"{path}: listing differs ({len(got)} vs {len(want)})")
        elif t == "symlink":
            if not st.is_symlink or ext.readlink(path) != rec["target"]:
                problems.append(f"{path}: symlink target {ext.readlink(path)!r} != {rec['target']!r}")
        elif t == "fifo":
            if not stat.S_ISFIFO(st.mode) or ext.read_file(path) is not None:
                problems.append(f"{path}: fifo misread")
        elif t == "file":
            if st.size != rec["size"]:
                problems.append(f"{path}: size {st.size} != {rec['size']}")
            if "segments" in rec:
                for off, ln, digest in rec["segments"]:
                    if _sha(ext.read_range(path, off, ln) or b"") != digest:
                        problems.append(f"{path}: data segment at {off} differs")
            else:
                data = ext.read_file(path)
                if data is None or _sha(data) != rec["sha256"]:
                    problems.append(f"{path}: content differs")
    assert not problems, "\n".join(problems[:40])
    assert ext._gap_count == 0, ext.notes                  # nothing unreadable along the way


@pytest.mark.parametrize("image", sorted(IMAGES))
def test_walk_finds_exactly_the_regular_files(image):
    ext = opened(image)
    want = sorted(p for p, r in expected(image).items() if r["type"] == "file")
    assert sorted(ext.walk("/", 10 ** 7)) == want


def test_sparse_terabyte_file_is_capped_not_allocated():
    ext = opened("debian-ext4")
    path = "/var/lib/sparse-1tib.img"
    assert ext.stat(path).size == T.TIB
    assert ext.read_file(path) is None                        # over the cap: never allocated
    assert any("read cap" in n and path in n for n in ext.notes)
    assert not ext.complete
    assert ext.read_range(path, T.TIB // 4, 4096) == b"\0" * 4096        # a hole
    assert ext.read_range(path, T.TIB - 4096, 4096) == T._pattern("tail", 4096)


# ── 2. the side-scan pipeline sees the same host either way ──────────────────
def _dict_view(image: str, ext) -> dict:
    files = {}
    for mp, variant in IMAGES[image]:
        prefix = "" if mp == "/" else mp
        if prefix:
            files = {p: d for p, d in files.items() if not p.startswith(prefix + "/")}
        for path, data in T.regular_files(T.variant(variant)).items():
            files[prefix + path] = data
    for path, rec in expected(image).items():         # the real rpmdbs: verified, then shared
        if path.endswith("rpmdb.sqlite"):
            data = ext.read_file(path)
            assert _sha(data) == rec["sha256"]
            files[path] = data
    return files


@pytest.mark.parametrize("image", sorted(IMAGES))
def test_bytes_match_a_dict_extractor_of_the_same_tree(image):
    ext = opened(image)
    view = _dict_view(image, ext)
    for path, data in view.items():
        assert ext.read_file(path) == data, path


@pytest.mark.parametrize("image", sorted(IMAGES))
def test_sidescan_pipeline_parity(image):
    ext = opened(image)
    dct = ss.DictExtractor(_dict_view(image, ext))
    a = ss.sidescan_filesystem(ext, None, {}, set())
    b = ss.sidescan_filesystem(dct, None, {}, set())
    assert a.os == b.os
    assert sorted((p.name, p.version, p.origin) for p in a.packages) == \
        sorted((p.name, p.version, p.origin) for p in b.packages)
    assert sorted((s.kind, s.path, s.line) for s in a.secrets) == \
        sorted((s.kind, s.path, s.line) for s in b.secrets)
    assert sorted((m.path, m.rule) for m in a.malware) == sorted((m.path, m.rule) for m in b.malware)


def test_the_inventories_are_real():
    """Not just parity: each distro's package database is actually decoded."""
    want = {"debian-ext4": ("openssl", "3.0.11-1~deb12u2"), "ubuntu-ext3": ("bash", "5.2.15-2+b2"),
            "alpine-inline": ("musl", "1.2.4-r2"), "debian-xfs4": ("zlib1g", "1:1.2.13.dfsg-1"),
            "amzn-gpt": ("openssl-libs", "1:3.0.8-1.amzn2023.0.12"),
            "rhel-lvm": ("openssl-libs", "1:3.0.7-27.el9")}
    for image, (name, version) in want.items():
        res = ss.sidescan_filesystem(opened(image), None, {}, set())
        assert (name, version) in {(p.name, p.version) for p in res.packages}, image
        assert "removed-thing" not in {p.name for p in res.packages}
        kinds = {s.kind for s in res.secrets}
        # rhel-lvm mounts its home LV over /home, hiding alice's key on the root LV
        want_kinds = {"aws-access-key"} if image == "rhel-lvm" else {"aws-access-key", "private-key"}
        assert want_kinds <= kinds, (image, kinds)
        assert any(m.rule == "php-webshell-obfuscated-eval" for m in res.malware), image


def test_rhel_secrets_on_the_mounted_home_are_found():
    res = ss.sidescan_filesystem(opened("rhel-lvm"), None, {}, set())
    assert any(s.path == "/home/bob/.aws/credentials" for s in res.secrets)
    # what the home LV hides is not reported: the scan sees the host as the host sees itself
    assert not any(s.path.startswith("/home/alice/") for s in res.secrets)


# ── 3. symlinks resolve inside the image, or not at all ──────────────────────
@pytest.mark.parametrize("image", sorted(IMAGES))
def test_symlink_traps(image):
    ext = opened(image)
    shadow = ext.read_file("/etc/shadow")
    assert shadow and shadow.startswith(b"root:*:")
    # ../../ and /../../ escapes land on the IMAGE's /etc/shadow, never the scanner's
    assert ext.read_file("/srv/evil-rel") == shadow
    assert ext.read_file("/srv/evil-abs") == shadow
    assert ext.read_file("/../../../../etc/shadow") == shadow
    assert ext.read_file("/srv/loop-a") is None and not ext.exists("/srv/loop-b")
    assert ext.read_file("/srv/dangling") is None and ext.stat("/srv/dangling").is_symlink
    assert ext.read_file("/var/www/current/index.html") == b"<html>fixture</html>\n"
    assert ext.read_file("/etc") is None and ext.read_file("/tmp/a.fifo") is None
    assert list(ext.walk("/var/www/current", 10)) == ["/var/www/current/index.html"]


def test_relative_symlink_to_the_rpmdb_directory():
    ext = opened("amzn-gpt")                       # /var/lib/rpm -> ../../usr/lib/sysimage/rpm
    assert ext.read_file("/var/lib/rpm/rpmdb.sqlite")[:16] == b"SQLite format 3\x00"


# ── 4. mounts, partial results and notes ─────────────────────────────────────
def test_fstab_mounts_and_partial_note():
    ext = opened("rhel-lvm")
    assert ext.read_file("/boot/vmlinuz-5.14.0") == T._pattern("rhel-kernel", 12000)
    assert ext.read_file("/home/bob/notes.txt") == T._pattern("bob", 3000)
    assert ext.read_file("/home/../etc/os-release").startswith(b"NAME=\"Red Hat")
    assert not ext.complete
    assert any("/data" in n and "PARTIAL" in n for n in ext.notes)
    ext2 = opened("amzn-gpt")                       # /boot by UUID, tmpfs skipped
    assert ext2.read_file("/boot/grub2/grub.cfg") == b"set default=0\n"
    assert not any("PARTIAL" in n for n in ext2.notes)


def test_root_is_chosen_by_os_release_not_size():
    # amzn-gpt: /boot (80 MiB ext4) is larger than the 64 MiB xfs root; rhel-lvm: home
    # (48 MiB) is larger than root (40 MiB).
    for image, fstype in (("amzn-gpt", "xfs"), ("rhel-lvm", "ext")):
        d = DissectExtractor(sparse_image(image))
        ext = d.__enter__()
        assert d.root.fstype == fstype
        assert ext.read_file("/etc/os-release")


def test_walk_truncation_is_reported():
    ext = opened("debian-ext4")
    got = list(ext.walk("/usr/share/many", 5))
    assert len(got) == 5
    assert any("truncated at max_files=5" in n for n in ext.notes)
    assert not ext.complete


def test_walk_entry_budget_and_depth_are_reported():
    ext = opened("debian-ext4")
    ext.max_walk_entries = 50
    list(ext.walk("/", 10 ** 6))
    assert any("50-entry budget" in n for n in ext.notes)
    ext = opened("debian-ext4")
    ext.max_depth = 4
    files = list(ext.walk("/opt/deep", 10 ** 6))
    assert files == []
    assert any("stopped at depth 4" in n for n in ext.notes)


# ── 5. each fixture exercises what it claims ─────────────────────────────────
def _fs_and_ino(ext, path):
    hit = ext._resolve(path, False)
    return ext._fss[hit[0]], hit[1].ino


def test_fixture_forms_ext4():
    ext = opened("debian-ext4")
    fs, ino = _fs_and_ino(ext, "/usr/share/many")
    assert fs.csum and fs._inode(ino).flags & e4.FL_INDEX              # htree + metadata_csum
    fs, ino = _fs_and_ino(ext, "/var/lib/frag.bin")
    raw = fs._inode(ino).raw
    assert fs._inode(ino).flags & e4.FL_EXTENTS and int.from_bytes(raw[0x2E:0x30], "little") == 2
    assert fs.groups > 1 and fs.bs == 4096 and fs.inode_size == 256
    fs, ino = _fs_and_ino(ext, "/usr/bin/slowlink")
    assert fs._inode(ino).size >= 60                                    # a slow symlink
    alp = opened("alpine-inline")
    fs, ino = _fs_and_ino(alp, "/etc/hundred")
    assert fs._inode(ino).flags & e4.FL_INLINE_DATA and fs._inode(ino).size > 60
    fs, ino = _fs_and_ino(alp, "/etc/tiny")
    assert fs._inode(ino).flags & e4.FL_INLINE_DATA                     # inline directory
    assert fs.incompat & e4.INCOMPAT_META_BG and fs.groups // fs.dpb >= 1
    assert max(alp._resolve(p, False)[1].ino for p in alp.walk("/usr/spread", 999)) \
        > fs.dpb * fs.ipg                                               # past meta-group 0
    e3 = opened("ubuntu-ext3")
    fs, ino = _fs_and_ino(e3, "/var/lib/indirect.bin")
    assert not fs.csum and not fs._inode(ino).flags & e4.FL_EXTENTS
    assert struct_ptr(fs._inode(ino).raw, 14)                           # triple indirect used


def struct_ptr(raw, i):
    return int.from_bytes(raw[0x28 + 4 * i:0x2C + 4 * i], "little")


def test_fixture_forms_xfs():
    ext = opened("amzn-gpt")
    forms = {}
    for d in ("/etc/sf", "/etc/blk", "/usr/share/leaf", "/usr/share/node"):
        fs, ino = _fs_and_ino(ext, d)
        ii = fs._inode(ino)
        leaf = xf.LEAF_OFFSET // fs.bs
        offs = [s for s, _c, _l, _u in fs._map(ii)] if ii.fmt != xf.FMT_LOCAL else []
        forms[d] = (ii.fmt, sum(1 for o in offs if o < leaf), any(o >= leaf for o in offs),
                    any(o >= 2 * leaf for o in offs))
    assert forms["/etc/sf"][0] == xf.FMT_LOCAL                                   # short-form
    assert forms["/etc/blk"][1:] == (1, False, False)                           # block
    assert forms["/usr/share/leaf"][2] and not forms["/usr/share/leaf"][3]     # leaf
    assert forms["/usr/share/node"][3]                                         # node (free index)
    fs, ino = _fs_and_ino(ext, "/var/lib/frag.bin")
    assert fs.v5 and fs._inode(ino).fmt == xf.FMT_BTREE
    fs, ino = _fs_and_ino(ext, "/usr/remote-link")
    assert fs._inode(ino).fmt == xf.FMT_EXTENTS                                 # remote symlink
    v4 = opened("debian-xfs4")
    fs, ino = _fs_and_ino(v4, "/usr/share/node4")
    assert not fs.v5 and fs.ftype


def test_fixture_forms_lvm():
    d = DissectExtractor(sparse_image("rhel-lvm"))
    d.__enter__()
    assert d.root.lv == "rhel/root" and len(d.root.dev._segs) == 2
    seg_file = open(os.path.join(FIX, "rhel-lvm.segments.txt"), encoding="utf-8").read()
    assert "root:20:20" in seg_file.replace(" ", "")


# ── 6. the spec is the tree the images were built from ───────────────────────
@pytest.mark.parametrize("variant", T.VARIANTS)
def test_spec_matches_committed_manifest(variant):
    man = manifest(variant)
    entries = T.variant(variant)
    files = T.regular_files(entries)
    paths = set()
    for e in entries:
        parts = e.path.split("/")
        paths.update("/".join(parts[:i]) for i in range(2, len(parts)))   # implied parents
        paths.add(e.path)
        rec = man.get(e.path)
        assert rec is not None, e.path
        if e.kind == "file" and not e.path.endswith("rpmdb.sqlite"):
            assert rec["sha256"] == _sha(files[e.path]), e.path
        if e.kind == "symlink":
            assert rec["target"] == e.target
        if e.kind == "sparse":
            assert rec["size"] == e.size
            if "segments" in rec:
                assert [(o, len(d), _sha(d)) for o, d in e.segments] == \
                    [tuple(s) for s in rec["segments"]], e.path
            else:
                buf = bytearray(e.size)
                for o, d in e.segments:
                    buf[o:o + len(d)] = d
                assert rec["sha256"] == _sha(bytes(buf)), e.path
    assert set(man) == paths


def test_fixtures_stay_small():
    total = sum(os.path.getsize(os.path.join(FIX, f)) for f in os.listdir(FIX))
    assert total < 1_000_000, total


def test_unreadable_image_raises_not_clean():
    img = SparseImage(1)
    img.put(0, b"\0" * 4096)
    with pytest.raises(SideScanUnavailable):
        DissectExtractor(img).__enter__()


# ── 7. end to end over the EBS block plane ───────────────────────────────────
def test_end_to_end_through_the_ebs_block_plane():
    """The real orchestration: snapshot -> EBS Direct API blocks (SHA-256 checked) ->
    SparseImage -> DissectExtractor -> sidescan_filesystem, then provenance-guarded cleanup.
    Only written blocks are served, as the Direct API does."""
    from engine import aws_sidescan_ebs as eb
    from test_sidescan_ebs import FakeEBS, FakeEC2
    raw = raw_image("amzn-gpt")
    bs = eb.BLOCK_SIZE
    blocks = {i // bs: raw[i:i + bs] for i in range(0, len(raw), bs)
              if raw[i:i + bs].count(0) != len(raw[i:i + bs])}
    ec2 = FakeEC2()
    res = eb.run_snapshot_sidescan(
        ec2, FakeEBS(blocks, vol_gib=1), "i-amzn", scan_id="s-golden",
        sidescan_fn=lambda ext: ss.sidescan_filesystem(ext, None, {}, set()),
        extractor_factory=DissectExtractor, sleeper=lambda _s: None)
    assert res.error is None, res.notes
    r = res.sidescan
    assert r.os.id == "amzn" and r.os.version_id == "2023"
    assert ("openssl-libs", "1:3.0.8-1.amzn2023.0.12") in {(p.name, p.version) for p in r.packages}
    assert {"aws-access-key", "private-key"} <= {s.kind for s in r.secrets}
    assert any(m.rule == "php-webshell-obfuscated-eval" for m in r.malware)
    assert any("not CVE-matched" in n for n in r.notes)          # ALAS honesty note survives
    assert ("delete_snapshot", "snap-created") in ec2.calls      # cleanup unchanged
