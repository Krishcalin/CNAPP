"""The Berkeley DB rpmdb reader (engine/aws_sidescan_bdb.py) against REAL databases.

The fixtures in tests/fixtures/rpmdb_bdb/ come from Amazon Linux 2 itself (see
scripts/gen_rpmdb_bdb_fixtures.sh): the rpmdb rpm 4.11.3 wrote, the same records re-written
by libdb's own ``db_load`` big-endian and at 512-byte and 64 KiB pages, rpm's Name index
re-loaded as a hash with long bucket chains and with ~80 buckets, and an Amazon Linux
2-shaped ext4 volume holding the rpmdb. The oracles are what ``rpm -qa`` and ``db_dump``
printed for them, never this reader's own output.

Three halves:

* GOLDEN. Every variant yields exactly rpm's listing (or db_dump's records), complete, with
  no note; and each fixture still exercises the structure it claims to (overflow chains,
  on-page values, several doublings of the bucket table, bucket chains), so a regenerated
  fixture cannot quietly stop testing the hard case.
* CRAFTED. Hostile structures planted in a real database: overflow and bucket cycles,
  pointers outside the file, a shared overflow chain, huge declared lengths and counts, item
  offsets outside their slot, a truncated file, an orphaned bucket, the refused features.
  Each must terminate, keep every record it can still read, and STATE the one it cannot —
  never return a smaller inventory as a complete one.
* FUZZ. Bytes of the real databases are mutated at random; the reader must raise nothing but
  BdbError, never return more bytes than the file holds, and finish promptly.
"""
import functools
import lzma
import os
import random
import struct
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import aws_sidescan as ss                                   # noqa: E402
from engine import aws_sidescan_bdb as B                                # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures", "rpmdb_bdb")

PACKAGES = {               # variant -> (byte order, page size)
    "al2-min-le4096": ("little", 4096),
    "al2-min-be4096": ("big", 4096),
    "al2-min-be512ff1": ("big", 512),
    "al2-min-le65536": ("little", 65536),
}
NAME_DBS = {"name-le512ff100": ("little", 512), "name-be512ff1": ("big", 512)}


@functools.lru_cache(maxsize=None)
def raw(name: str) -> bytes:
    ext = ".Packages.xz" if name.startswith("al2-") else ".db.xz"
    with lzma.open(os.path.join(FIX, name + ext)) as fh:
        return fh.read()


@functools.lru_cache(maxsize=None)
def al2() -> ss.OSRelease:
    with open(os.path.join(FIX, "al2.os-release"), "rb") as fh:
        return ss.parse_os_release(fh.read())


def expected():
    """rpm -qa's own listing: (name, epoch-version-release, arch, source package)."""
    out = set()
    with open(os.path.join(FIX, "al2-min.expected.tsv"), encoding="utf-8") as fh:
        for line in fh.read().splitlines():
            name, epoch, ver, rel, arch, srpm = line.split("\t")
            if name == "gpg-pubkey":
                continue
            evr = (f"{epoch}:" if epoch != "-" else "") + f"{ver}-{rel}"
            out.add((name, evr, arch, ss._srcrpm_name(srpm)))
    return out


def got(pkgs):
    return {(p.name, p.version, p.arch, p.source) for p in pkgs}


# ═════════════════════════════════════════════════════════════════════════════
# GOLDEN
# ═════════════════════════════════════════════════════════════════════════════
def test_the_expected_listing_is_what_it_should_be():
    """Pinned so a regenerated fixture that lost its epochs or its noarch package fails
    here, loudly, rather than making every golden test vacuous."""
    exp = expected()
    assert len(exp) == 6
    assert ("openssl-libs", "1:1.0.2k-24.amzn2.0.23", "x86_64", "openssl") in exp
    assert any(arch == "noarch" for _n, _v, arch, _s in exp)
    with open(os.path.join(FIX, "al2-min.expected.tsv"), encoding="utf-8") as fh:
        assert "gpg-pubkey\t" in fh.read()                 # present, and must be skipped


@pytest.mark.parametrize("variant", sorted(PACKAGES))
def test_every_variant_reads_exactly_what_rpm_listed(variant):
    notes = []
    pkgs = ss.parse_rpmdb_bdb(raw(variant), al2(), notes)
    assert got(pkgs) == expected()
    assert notes == []
    assert all(p.ecosystem == "Amazon Linux:2" and p.origin == "rpm" for p in pkgs)
    assert all(p.purl.startswith("pkg:rpm/amzn/") for p in pkgs)


@pytest.mark.parametrize("variant", sorted(PACKAGES) + sorted(NAME_DBS))
def test_byte_order_and_page_size_are_read_from_the_file(variant):
    order, page = {**PACKAGES, **NAME_DBS}[variant]
    res = B.read_hash_db(raw(variant))
    assert (res.byteorder, res.pagesize, res.version) == (order, page, 9)
    assert res.complete and res.notes == []


@pytest.mark.parametrize("variant", sorted(NAME_DBS))
def test_every_record_matches_db_dump(variant):
    """libdb's own db_dump is the oracle: every key and value, byte for byte."""
    with open(os.path.join(FIX, "name.records.txt"), encoding="utf-8") as fh:
        want = sorted(fh.read().splitlines())
    res = B.read_hash_db(raw(variant))
    have = sorted(f" {k.hex()}\t {v.hex()}" for k, v in res.records)
    assert have == want
    assert len(want) == 107


def _structure(name):
    """(bucket count, bucket pages with a successor, values on the page, values off it)."""
    r = B._Reader(raw(name), max_value_bytes=B.DEFAULT_MAX_VALUE_BYTES)
    chained = onpage = offpage = 0
    for bucket in range(r.max_bucket + 1):
        pgno = r.bucket_page(bucket)
        while pgno:
            _own, _back, nxt, entries, _hf, _t = r.header(pgno)
            chained += bool(nxt)
            for i in range(1, entries, 2):
                off = r._u16(pgno, B.SIZEOF_PAGE + 2 * i)
                kind = r.db[pgno * r.pagesize + off]
                onpage += kind == B.H_KEYDATA
                offpage += kind == B.H_OFFPAGE
            pgno = nxt
    return r.max_bucket + 1, chained, onpage, offpage


def test_the_fixtures_exercise_what_they_claim():
    # as rpm wrote it: every header is an overflow chain (only record 0 sits on the page)
    assert _structure("al2-min-le4096")[2:] == (1, 7)
    # 64 KiB pages: the small headers are stored on the bucket page itself
    buckets, _c, onpage, offpage = _structure("al2-min-le65536")
    assert onpage >= 4 and offpage >= 1
    # one key per bucket: the bucket map crosses at least four doublings of the spares table
    assert _structure("al2-min-be512ff1")[0] >= 8
    assert _structure("name-be512ff1")[0] >= 64
    # a high fill factor on small pages: buckets continue onto further pages
    assert _structure("name-le512ff100")[1] >= 1


def test_the_full_amazon_linux_2_volume_inventories_through_the_side_scan():
    """End to end on a real ext4 volume: DissectExtractor -> sidescan_filesystem ->
    collect_inventory -> the Berkeley DB rpmdb. Before this slice the same volume produced
    'package DB not decodable' and no packages."""
    from engine.aws_sidescan_ebs import SparseImage
    from engine.aws_sidescan_fs import DissectExtractor
    with lzma.open(os.path.join(FIX, "amzn2-ext4.img.xz")) as fh:
        img_bytes = fh.read()
    img = SparseImage(1)
    for i in range(0, len(img_bytes), img.block_size):
        blk = img_bytes[i:i + img.block_size]
        if blk.count(0) != len(blk):
            img.put(i // img.block_size, blk)
    img.volume_size = len(img_bytes)
    with DissectExtractor(img) as ext:
        res = ss.sidescan_filesystem(ext, None, {}, set())
    assert res.os.id == "amzn" and res.os.version_id == "2"
    assert got(res.packages) == expected()
    assert not any("not decodable" in n or "PARTIAL" in n for n in res.notes), res.notes
    assert any("ALAS" in n for n in res.notes)            # the no-feed honesty note stays


def test_collect_inventory_prefers_sqlite_and_falls_back_to_berkeley_db():
    db = raw("al2-min-le4096")
    ext = ss.DictExtractor({"/var/lib/rpm/Packages": db})
    notes = []
    assert got(ss.collect_inventory(ext, al2(), notes)) == expected() and notes == []


# ═════════════════════════════════════════════════════════════════════════════
# CRAFTED
# ═════════════════════════════════════════════════════════════════════════════
class Db:
    """A mutable copy of a fixture plus the reader's view of where things are."""

    def __init__(self, name):
        self.b = bytearray(raw(name))
        self.r = B._Reader(bytes(self.b), max_value_bytes=B.DEFAULT_MAX_VALUE_BYTES)
        self.e, self.ps = self.r.e, self.r.pagesize

    def put32(self, page, off, val):
        struct.pack_into(self.e + "I", self.b, page * self.ps + off, val)

    def put16(self, page, off, val):
        struct.pack_into(self.e + "H", self.b, page * self.ps + off, val)

    def bucket_pages(self):
        return [self.r.bucket_page(b) for b in range(self.r.max_bucket + 1)]

    def offpage_items(self):
        """[(bucket page, item index, first overflow page, tlen)] for every off-page value."""
        out = []
        for pg in self.bucket_pages():
            entries = self.r.header(pg)[3]
            for i in range(1, entries, 2):
                off = self.r._u16(pg, B.SIZEOF_PAGE + 2 * i)
                base = pg * self.ps + off
                if self.b[base] == B.H_OFFPAGE:
                    first, tlen = struct.unpack_from(self.e + "II", self.b, base + 4)
                    out.append((pg, i, first, tlen, base))
        return out

    def victim(self):
        """The largest off-page value: bash's header, a real package (gpg-pubkey's is
        skipped by the inventory anyway, so corrupting it would prove nothing)."""
        return max(self.offpage_items(), key=lambda t: t[3])

    def chain(self, first):
        pages, pg = [], first
        while pg:
            pages.append(pg)
            pg = self.r.header(pg)[2]
        return pages

    def read(self):
        return B.read_hash_db(bytes(self.b))

    def packages(self):
        notes = []
        return got(ss.parse_rpmdb_bdb(bytes(self.b), al2(), notes)), notes


def _lost_one(pkgs, notes):
    exp = expected()
    assert pkgs < exp and len(exp - pkgs) == 1, (pkgs, notes)
    assert notes and all("PARTIAL" in n for n in notes)


def test_an_overflow_cycle_is_stated_and_the_rest_are_read():
    d = Db("al2-min-le4096")
    _pg, _i, first, _tlen, _ = max(d.offpage_items(), key=lambda t: t[3])
    chain = d.chain(first)
    assert len(chain) >= 3
    d.put32(chain[2], 16, chain[0])                    # page 3 of the chain -> page 1
    pkgs, notes = d.packages()
    _lost_one(pkgs, notes)
    assert any("reached twice" in n or "not the overflow page" in n for n in notes)


def test_an_overflow_pointer_outside_the_file_is_stated():
    d = Db("al2-min-be4096")
    _pg, _i, first, _tlen, _ = d.victim()
    d.put32(first, 16, 0xFFFFFFF0)
    pkgs, notes = d.packages()
    _lost_one(pkgs, notes)
    assert any("outside the file" in n for n in notes)


def test_a_huge_declared_length_is_refused_without_reading_it():
    d = Db("al2-min-le4096")
    for tlen in (0xFFFFFFFF, B.DEFAULT_MAX_VALUE_BYTES + 1):
        d = Db("al2-min-le4096")
        base = d.victim()[4]
        struct.pack_into(d.e + "I", d.b, base + 8, tlen)
        pkgs, notes = d.packages()
        _lost_one(pkgs, notes)


def test_a_length_one_byte_off_is_refused():
    """The chain must add up to EXACTLY the declared length: one byte short or long is a
    corrupt value, never a header parsed from a truncated or padded blob."""
    for delta in (-1, 1):
        d = Db("al2-min-be512ff1")
        _pg, _i, _first, tlen, base = d.victim()
        struct.pack_into(d.e + "I", d.b, base + 8, tlen + delta)
        pkgs, notes = d.packages()
        _lost_one(pkgs, notes)
        assert any("not the" in n and "declares" in n for n in notes)


def test_two_values_sharing_one_overflow_chain_reads_it_once():
    d = Db("al2-min-le4096")
    items = d.offpage_items()
    (_p0, _i0, first0, tlen0, _b0), (_p1, _i1, _f1, _t1, base1) = items[0], items[1]
    struct.pack_into(d.e + "II", d.b, base1 + 4, first0, tlen0)
    res = d.read()
    total = sum(len(k) + len(v) for k, v in res.records)
    assert total <= len(d.b)                            # no amplification
    assert not res.complete
    assert any("reached twice" in n for n in res.notes)


def test_a_bucket_chain_cycle_terminates():
    d = Db("name-le512ff100")
    chained = [pg for pg in d.bucket_pages() if d.r.header(pg)[2]]
    assert chained
    nxt = d.r.header(chained[0])[2]
    d.put32(nxt, 16, chained[0])                        # successor points back to the head
    t0 = time.monotonic()
    res = d.read()
    assert time.monotonic() - t0 < 5
    assert not res.complete
    assert any("revisits" in n for n in res.notes)


def test_a_bucket_page_with_a_wrong_back_pointer_is_stated():
    d = Db("name-le512ff100")
    chained = [pg for pg in d.bucket_pages() if d.r.header(pg)[2]]
    nxt = d.r.header(chained[0])[2]
    d.put32(nxt, 12, 0)                                 # prev_pgno no longer the head
    res = d.read()
    assert not res.complete
    assert any("predecessor" in n for n in res.notes)
    # the untrusted page's records are not returned, and the loss is the stated one
    assert len(res.records) < 107


def test_a_spares_entry_outside_the_file_is_stated():
    d = Db("al2-min-be512ff1")
    d.put32(0, 96 + 4 * 2, 0x7FFFFFF0)                  # buckets 2..3 map nowhere
    pkgs, notes = d.packages()
    assert pkgs < expected()
    assert any("outside the file" in n for n in notes)
    assert any("no bucket chain reaches" in n for n in notes)


def test_a_bucket_remapped_onto_another_bucket_leaves_an_orphan():
    """spares pointing bucket 1 at bucket 0's page: the walk would see bucket 0 twice and
    bucket 1 never. The revisit is stated, and bucket 1's page is reported as data nobody
    reached — the count is not allowed to come out short and quiet."""
    d = Db("al2-min-le4096")
    d.put32(0, 96 + 4 * 1, 0)                           # bucket 1 -> page 1 (bucket 0's)
    pkgs, notes = d.packages()
    assert pkgs < expected()
    assert any("revisits" in n for n in notes)
    assert any("no bucket chain reaches" in n for n in notes)


@pytest.mark.parametrize("entries", [3, 0xFFFF])
def test_an_impossible_item_count_is_stated(entries):
    d = Db("al2-min-le4096")
    d.put16(d.bucket_pages()[0], 20, entries)
    res = d.read()
    assert not res.complete
    assert any("cannot hold" in n for n in res.notes)


def test_an_item_offset_outside_its_slot_is_stated():
    d = Db("al2-min-le4096")
    pg = d.bucket_pages()[0]
    d.put16(pg, B.SIZEOF_PAGE, d.ps + 100)              # item 0 starts past the page
    res = d.read()
    assert not res.complete
    assert any("outside its slot" in n for n in res.notes)


def test_unknown_and_unsupported_item_types_are_stated_not_guessed():
    for kind, word in ((B.H_DUPLICATE, "duplicate"), (B.H_BLOB, "blob"), (99, "unknown")):
        d = Db("al2-min-le4096")
        base = d.victim()[4]
        d.b[base] = kind
        pkgs, notes = d.packages()
        _lost_one(pkgs, notes)
        assert any(word in n for n in notes)


def test_a_truncated_file_keeps_what_it_holds_and_says_so():
    full = raw("al2-min-le4096")
    for cut in (len(full) // 2, len(full) - 4096):
        notes = []
        pkgs = got(ss.parse_rpmdb_bdb(full[:cut], al2(), notes))
        assert pkgs < expected()
        assert any("ends" in n and "before the last page" in n for n in notes)


@pytest.mark.parametrize("mutate,word", [
    (lambda d: d.__setitem__(24, 1), "encrypted"),
    (lambda d: d.__setitem__(26, B.DBMETA_CHKSUM), "checksums"),
    (lambda d: struct.pack_into("<I", d, 48, B.DB_HASH_SUBDB), "several databases"),
    (lambda d: struct.pack_into("<I", d, 16, 7), "version 7"),
    (lambda d: struct.pack_into("<I", d, 12, B.BTREE_MAGIC), "btree"),
])
def test_refused_features_are_named(mutate, word):
    d = bytearray(raw("al2-min-le4096"))
    mutate(d)
    with pytest.raises(B.BdbUnsupported, match=word):
        B.read_hash_db(bytes(d))
    with pytest.raises(ss.Unsupported, match=word):
        ss.parse_rpmdb_bdb(bytes(d), al2())


@pytest.mark.parametrize("mutate,word", [
    (lambda d: struct.pack_into("<I", d, 20, 3000), "power of two"),
    (lambda d: struct.pack_into("<I", d, 72, 0x7FFFFFFF), "max_bucket"),
    (lambda d: d.__setitem__(25, 5), "not a hash metadata page"),
    (lambda d: struct.pack_into("<I", d, 8, 9), "address itself"),
    (lambda d: struct.pack_into("<I", d, 12, 0), "no Berkeley DB hash magic"),
])
def test_corrupt_metadata_refuses_the_file(mutate, word):
    d = bytearray(raw("al2-min-le4096"))
    mutate(d)
    with pytest.raises(B.BdbError, match=word):
        B.read_hash_db(bytes(d))


def test_too_short_and_garbage_raise_unsupported_through_the_inventory():
    for blob in (b"", b"\x00bdb", b"\x00\x06\x15\x61" * 64, os.urandom(4096)):
        with pytest.raises(ss.Unsupported):
            ss.parse_rpmdb_bdb(blob, al2())
    ext = ss.DictExtractor({"/etc/os-release": b'ID="amzn"\nVERSION_ID="2"\n',
                            "/var/lib/rpm/Packages": b"\x00bdb"})
    res = ss.sidescan_filesystem(ext, None, {}, set())
    assert res.packages == []
    assert any("not decodable" in n for n in res.notes)


def test_a_header_with_negative_offsets_reads_nothing_from_the_end_of_its_store():
    """Regression: parse_rpm_header_blob sliced store[offset:] with offset < 0, which in
    Python reads from the END of the store — a name taken from the wrong field — and an
    INT32 at a negative offset raised struct.error out of the inventory."""
    def header(entries, store):
        idx = b"".join(struct.pack(">IIii", *e) for e in entries)
        return struct.pack(">II", len(entries), len(store)) + idx + store
    store = b"evil\x00name\x00"
    assert ss.parse_rpm_header_blob(header([(1000, 6, -5, 1)], store)) is None
    h = ss.parse_rpm_header_blob(header([(1000, 6, 5, 1), (1003, 4, -2, 1)], store))
    assert h is not None and h.name == "name" and h.epoch is None


def test_a_record_that_is_not_an_rpm_header_is_stated():
    d = Db("al2-min-le65536")
    # corrupt one ON-PAGE header's index count so it no longer parses
    r = d.r
    for pg in d.bucket_pages():
        entries = r.header(pg)[3]
        for i in range(1, entries, 2):
            off = r._u16(pg, B.SIZEOF_PAGE + 2 * i)
            base = pg * d.ps + off
            if d.b[base] == B.H_KEYDATA and r._u16(pg, B.SIZEOF_PAGE + 2 * (i - 1)) - off > 64:
                struct.pack_into(">I", d.b, base + 1, 0x7FFFFFFF)
                pkgs, notes = d.packages()
                _lost_one(pkgs, notes)
                assert any("not rpm headers" in n for n in notes)
                return
    pytest.fail("no on-page header in the 64 KiB fixture")


# ═════════════════════════════════════════════════════════════════════════════
# FUZZ
# ═════════════════════════════════════════════════════════════════════════════
FUZZ_N = int(os.environ.get("OW_FUZZ_N", "150"))
FUZZ_SEED = int(os.environ.get("OW_FUZZ_SEED", "20261111"))


@pytest.mark.parametrize("variant", ["al2-min-le4096", "al2-min-be512ff1", "name-le512ff100"])
def test_fuzz_never_raises_anything_but_bdb_error(variant):
    base = raw(variant)
    rng = random.Random(f"{FUZZ_SEED}:{variant}")
    ps = PACKAGES.get(variant, NAME_DBS.get(variant))[1]
    npages = len(base) // ps
    t0 = time.monotonic()
    for _ in range(FUZZ_N):
        d = bytearray(base)
        for _m in range(rng.choice((1, 1, 2, 8))):
            page = rng.randrange(npages)
            # half the mutations land in page headers / index arrays, where the walker lives
            off = rng.randrange(64) if rng.random() < 0.5 else rng.randrange(ps)
            d[page * ps + off] = rng.randrange(256)
        try:
            res = B.read_hash_db(bytes(d))
        except B.BdbError:
            continue
        assert sum(len(k) + len(v) for k, v in res.records) <= len(d)
        if variant.startswith("al2-"):
            try:
                ss.parse_rpmdb_bdb(bytes(d), al2(), [])
            except ss.Unsupported:
                pass
    assert time.monotonic() - t0 < 120
