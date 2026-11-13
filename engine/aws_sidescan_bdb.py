#!/usr/bin/env python3
"""aws_sidescan_bdb.py — a read-only reader for Berkeley DB hash files, so the agentless
side-scan (CWPP) can inventory a host whose rpm database is the legacy one.

WHY IT EXISTS
-------------
rpm keeps its package database as ``/var/lib/rpm/Packages``. From rpm 4.16 that is SQLite,
which :func:`aws_sidescan.parse_rpmdb_sqlite` reads. Before it, and on every host still
running rpm 4.11-4.14 — Amazon Linux 2 (the default EC2 Linux until 2023), RHEL 7 and
CentOS 7, Oracle Linux 7 — it is a Berkeley DB **hash** file. Without a reader for it those
hosts had no package inventory at all, which the scan stated as a gap.

WHAT IT READS
-------------
Exactly the on-disk structures of a libdb hash database (db 4.x-6.x, hash versions 8-10),
in either byte order:

* the **metadata page** (page 0): magic, version, page size, the last page, ``max_bucket``,
  the key count and the ``spares`` table that maps a bucket number to its page;
* the **bucket pages** (``P_HASH`` / ``P_HASH_UNSORTED``), each followed along its
  ``next_pgno`` chain, holding key/data item pairs;
* **overflow pages** (``P_OVERFLOW``), the chains a value larger than a quarter page is
  stored in (every rpm header is one).

Every page read is checked against its own self-address and type, every chain against
cycles and the page each step came from, every item against the page it sits on. A value is
returned only if its whole chain was read and its length is the length its item declared.

WHAT IT DOES NOT DO
-------------------
It writes nothing, executes nothing, needs no libdb and no environment files, and never
replays a log: a snapshot taken mid-transaction is read as the pages say. It refuses, by
name, an encrypted or checksummed database, a file holding sub-databases, a btree or queue
database, and a hash version it has not been checked against. Duplicate-key and external
("blob") items are counted and stated, never guessed at. Every record it could not read is
a note, and :attr:`HashRecords.complete` is False whenever one exists — a partial inventory
says it is partial.

HOW IT KNOWS IT SAW EVERYTHING
------------------------------
Not from the metadata's ``nelem``. libdb seeds that field with the creator's ``h_nelem``
sizing hint and then adds every insert to it, so a database created with a hint declares
more records than it holds (the fixtures re-written by ``db_load`` declare 16 and hold 8).
Instead, after the bucket walk every page of the file is classified: libdb marks a freed
page ``P_INVALID``, so a hash page holding items that no bucket chain reached, or the head
of an overflow chain that no item reached, is data the walk missed — and is stated.

Pure stdlib (``struct``). No network, no subprocess, no write.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

HASH_MAGIC = 0x061561
BTREE_MAGIC = 0x053162
QUEUE_MAGIC = 0x042253
HEAP_MAGIC = 0x074582
_OTHER_MAGIC = {BTREE_MAGIC: "btree", QUEUE_MAGIC: "queue", HEAP_MAGIC: "heap"}

#: Hash versions whose page layout this reader implements: 8 (db 4.0-4.5, unsorted pages),
#: 9 (db 4.6-5.3, sorted pages; rpm 4.11's libdb 5.3) and 10 (db 6.x, adds external blobs).
SUPPORTED_VERSIONS = (8, 9, 10)

# page types (dbinc/db_page.h)
P_INVALID = 0
P_HASH_UNSORTED = 2
P_OVERFLOW = 7
P_HASHMETA = 8
P_HASH = 13
_HASH_PAGES = (P_HASH_UNSORTED, P_HASH)

# hash item types
H_KEYDATA = 1
H_DUPLICATE = 2
H_OFFPAGE = 3
H_OFFDUP = 4
H_BLOB = 5

SIZEOF_PAGE = 26            # lsn(8) pgno(4) prev(4) next(4) entries(2) hf_offset(2) level type
HOFFPAGE_SIZE = 12          # type(1) unused(3) pgno(4) tlen(4)
NCACHED = 32                # entries in the spares table
DBMETA_CHKSUM = 0x01        # metaflags: pages carry a checksum (and a different layout)
DB_HASH_SUBDB = 0x02        # hash meta flags: the file holds several databases

#: A value larger than this is not assembled (it is stated instead). The largest rpm header
#: in a stock distribution is the ``filesystem`` package's, about 1 MiB.
DEFAULT_MAX_VALUE_BYTES = 64 * 1024 * 1024
#: How many individual problems a result names; the rest are counted.
_NOTE_DETAIL = 12


class BdbError(ValueError):
    """The file is not a Berkeley DB hash database this reader can open, or its metadata
    failed validation. Nothing is returned for it."""


class BdbUnsupported(BdbError):
    """A Berkeley DB feature this reader does not implement (encryption, checksums,
    sub-databases, another access method or version). Refused by name."""


@dataclass
class HashRecords:
    """What a hash database yielded, and what it did not."""
    records: List[Tuple[bytes, bytes]]
    byteorder: str                      # 'little' | 'big'
    pagesize: int
    version: int
    problems: List[str] = field(default_factory=list)
    problem_count: int = 0

    @property
    def complete(self) -> bool:
        return not self.problem_count

    @property
    def notes(self) -> List[str]:
        out: List[str] = []
        if self.problem_count:
            shown = "; ".join(self.problems)
            more = self.problem_count - len(self.problems)
            out.append(f"{self.problem_count} Berkeley DB structure(s) could not be read"
                       + (f" ({more} more not named)" if more > 0 else "")
                       + f": {shown}")
        return out


def db_log2(num: int) -> int:
    """libdb's ``__db_log2``: the smallest i with 2**i >= num (0 for num <= 1)."""
    i, limit = 0, 1
    while limit < num:
        limit <<= 1
        i += 1
    return i


class _Reader:
    def __init__(self, db: bytes, *, max_value_bytes: int):
        self.db = db
        self.max_value_bytes = int(max_value_bytes)
        if len(db) < 512:
            raise BdbError(f"{len(db)} bytes is too short for a Berkeley DB metadata page")
        le = struct.unpack_from("<I", db, 12)[0]
        be = struct.unpack_from(">I", db, 12)[0]
        if le == HASH_MAGIC:
            self.e = "<"
        elif be == HASH_MAGIC:
            self.e = ">"
        else:
            for magic in (le, be):
                if magic in _OTHER_MAGIC:
                    raise BdbUnsupported(f"a Berkeley DB {_OTHER_MAGIC[magic]} database, not "
                                         "a hash database (this reader opens hash files only)")
            raise BdbError("no Berkeley DB hash magic at offset 12")
        self.byteorder = "little" if self.e == "<" else "big"
        self.pagesize = 0                    # page 0's fields are read before it is known
        u32 = self._u32
        self.version = u32(0, 16)
        if self.version not in SUPPORTED_VERSIONS:
            raise BdbUnsupported(f"Berkeley DB hash version {self.version} (this reader is "
                                 f"checked against versions {SUPPORTED_VERSIONS})")
        self.pagesize = u32(0, 20)
        if self.pagesize < 512 or self.pagesize > 65536 or \
                self.pagesize & (self.pagesize - 1):
            raise BdbError(f"page size {self.pagesize} is not a power of two in 512..65536")
        encrypt_alg, ptype, metaflags = db[24], db[25], db[26]
        if ptype != P_HASHMETA:
            raise BdbError(f"page 0 is type {ptype}, not a hash metadata page")
        if encrypt_alg:
            raise BdbUnsupported("the database is encrypted")
        if metaflags & DBMETA_CHKSUM:
            raise BdbUnsupported("the database's pages carry checksums (a page layout this "
                                 "reader does not implement)")
        if u32(0, 8) != 0:
            raise BdbError("the metadata page does not address itself as page 0")
        self.npages = len(db) // self.pagesize
        last = u32(0, 32)
        if last >= self.npages:
            # a file shorter than its metadata says: the tail is missing, not zero
            self.short = last + 1 - self.npages
        else:
            self.short = 0
        if u32(0, 48) & DB_HASH_SUBDB:
            raise BdbUnsupported("the file holds several databases (sub-databases)")
        self.max_bucket = u32(0, 72)
        self.spares = list(struct.unpack_from(self.e + "32I", db, 96))
        if self.max_bucket >= self.npages:
            raise BdbError(f"max_bucket {self.max_bucket} is beyond the file's "
                           f"{self.npages} pages")
        self.problems: List[str] = []
        self.problem_count = 0
        self.ov_seen: Set[int] = set()
        self.hash_seen: Set[int] = set()

    # ── primitives ───────────────────────────────────────────────────────────
    def _u32(self, page: int, off: int) -> int:
        return struct.unpack_from(self.e + "I", self.db, page * self.pagesize + off)[0]

    def _u16(self, page: int, off: int) -> int:
        return struct.unpack_from(self.e + "H", self.db, page * self.pagesize + off)[0]

    def problem(self, msg: str) -> None:
        self.problem_count += 1
        if len(self.problems) < _NOTE_DETAIL and msg not in self.problems:
            self.problems.append(msg)

    def header(self, pgno: int) -> Tuple[int, int, int, int, int, int]:
        """(self-pgno, prev, next, entries, hf_offset, type) of page ``pgno``."""
        base = pgno * self.pagesize
        own, prev, nxt = struct.unpack_from(self.e + "III", self.db, base + 8)
        entries, hf = struct.unpack_from(self.e + "HH", self.db, base + 20)
        return own, prev, nxt, entries, hf, self.db[base + 25]

    def in_file(self, pgno: int) -> bool:
        return 0 < pgno < self.npages

    # ── the bucket walk ──────────────────────────────────────────────────────
    def bucket_page(self, bucket: int) -> int:
        doubling = db_log2(bucket + 1)
        if doubling >= NCACHED:                 # unreachable while max_bucket < npages
            return 0
        return bucket + self.spares[doubling]

    def walk(self) -> List[Tuple[bytes, bytes]]:
        out: List[Tuple[bytes, bytes]] = []
        if self.short:
            self.problem(f"the file ends {self.short} page(s) before the last page its "
                         "metadata names")
        for bucket in range(self.max_bucket + 1):
            pgno = self.bucket_page(bucket)
            if not self.in_file(pgno):          # page 0 is the metadata, never a bucket
                self.problem(f"bucket {bucket} maps to page {pgno}, outside the file")
                continue
            prev = 0
            while pgno:
                if not self.in_file(pgno):
                    self.problem(f"bucket {bucket} points at page {pgno}, outside the file")
                    break
                if pgno in self.hash_seen:
                    self.problem(f"bucket {bucket} revisits page {pgno} (a cycle, or a page "
                                 "shared by two buckets)")
                    break
                self.hash_seen.add(pgno)
                own, back, nxt, entries, _hf, ptype = self.header(pgno)
                if ptype not in _HASH_PAGES or own != pgno:
                    self.problem(f"bucket {bucket}: page {pgno} is not a hash page "
                                 f"addressing itself (type {ptype}, self {own})")
                    break
                if back != prev:
                    self.problem(f"bucket {bucket}: page {pgno} names page {back} as its "
                                 f"predecessor, not {prev}")
                    break
                out.extend(self.page_items(pgno, entries))
                prev, pgno = pgno, nxt
        self.orphans()
        return out

    def orphans(self) -> None:
        """Pages holding data that neither the bucket walk nor any item reached. libdb
        frees a page as P_INVALID, so a live-looking one here is something the walk missed.
        (An EMPTY hash page beyond the walk is normal: libdb initialises the last page of
        each doubling of the table before any bucket uses it.)"""
        for pgno in range(1, self.npages):
            if pgno in self.hash_seen or pgno in self.ov_seen:
                continue
            own, back, _nxt, entries, _hf, ptype = self.header(pgno)
            if own != pgno:
                continue
            if ptype in _HASH_PAGES and entries:
                self.problem(f"page {pgno} holds {entries // 2} record(s) that no bucket "
                             "chain reaches")
            elif ptype == P_OVERFLOW and back == 0:
                self.problem(f"overflow page {pgno} starts a value that no record reaches")

    def page_items(self, pgno: int, entries: int) -> List[Tuple[bytes, bytes]]:
        ps = self.pagesize
        base = pgno * ps
        index_end = SIZEOF_PAGE + 2 * entries
        if entries % 2 or index_end > ps:
            self.problem(f"page {pgno} declares {entries} items, which a hash page cannot "
                         "hold in pairs")
            return []
        bounds: List[Tuple[int, int]] = []
        end = ps
        for i in range(entries):
            start = self._u16(pgno, SIZEOF_PAGE + 2 * i)
            if not (index_end <= start < end):
                self.problem(f"page {pgno} item {i} lies outside its slot "
                             f"(offset {start}, slot {index_end}..{end})")
                return []
            bounds.append((start, end))
            end = start
        out: List[Tuple[bytes, bytes]] = []
        for i in range(0, entries, 2):
            key = self.item(pgno, base, bounds[i], f"page {pgno} key {i // 2}")
            val = self.item(pgno, base, bounds[i + 1], f"page {pgno} value {i // 2}")
            if key is not None and val is not None:
                out.append((key, val))
        return out

    def item(self, pgno: int, base: int, span: Tuple[int, int], what: str) -> Optional[bytes]:
        start, end = span
        kind = self.db[base + start]
        if kind == H_KEYDATA:
            return bytes(self.db[base + start + 1:base + end])
        if kind == H_OFFPAGE:
            if end - start < HOFFPAGE_SIZE:
                self.problem(f"{what}: an off-page reference shorter than {HOFFPAGE_SIZE} "
                             "bytes")
                return None
            first, tlen = struct.unpack_from(self.e + "II", self.db, base + start + 4)
            return self.overflow(first, tlen, what)
        if kind in (H_DUPLICATE, H_OFFDUP):
            self.problem(f"{what}: a duplicate-key set (not used by rpm, not read)")
            return None
        if kind == H_BLOB:
            self.problem(f"{what}: an external blob file (not part of this file, not read)")
            return None
        self.problem(f"{what}: unknown item type {kind}")
        return None

    def overflow(self, first: int, tlen: int, what: str) -> Optional[bytes]:
        if tlen > self.max_value_bytes:
            self.problem(f"{what}: a {tlen}-byte value, above the {self.max_value_bytes}-"
                         "byte read cap")
            return None
        if tlen > (self.npages - 1) * (self.pagesize - SIZEOF_PAGE):
            self.problem(f"{what}: declares {tlen} bytes, more than the file could hold")
            return None
        out = bytearray()
        pgno, prev = first, 0
        while len(out) < tlen:
            if not self.in_file(pgno):
                self.problem(f"{what}: overflow chain reaches page {pgno}, outside the file")
                return None
            if pgno in self.ov_seen:
                self.problem(f"{what}: overflow page {pgno} is reached twice (a cycle, or a "
                             "page shared by two values)")
                return None
            self.ov_seen.add(pgno)
            own, back, nxt, _entries, length, ptype = self.header(pgno)
            if ptype != P_OVERFLOW or own != pgno or back != prev:
                self.problem(f"{what}: page {pgno} is not the overflow page its chain "
                             f"expects (type {ptype}, self {own}, after {back} not {prev})")
                return None
            if length == 0 or length > self.pagesize - SIZEOF_PAGE:
                self.problem(f"{what}: overflow page {pgno} declares {length} bytes")
                return None
            base = pgno * self.pagesize + SIZEOF_PAGE
            out += self.db[base:base + length]
            if len(out) < tlen and not nxt:
                break
            prev, pgno = pgno, nxt
        if len(out) != tlen:
            self.problem(f"{what}: overflow chain holds {len(out)} bytes, not the {tlen} "
                         "its item declares")
            return None
        return bytes(out)


def read_hash_db(db: bytes, *, max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES) -> HashRecords:
    """Every key/value pair of a Berkeley DB hash database, in bucket order.

    Raises :class:`BdbError` (or :class:`BdbUnsupported`) when the file cannot be opened at
    all. Anything smaller — a bucket chain, an item, an overflow chain that fails a check —
    is skipped and stated in the result, never returned as data."""
    r = _Reader(bytes(db), max_value_bytes=max_value_bytes)
    records = r.walk()
    return HashRecords(records=records, byteorder=r.byteorder,
                       pagesize=r.pagesize, version=r.version, problems=r.problems,
                       problem_count=r.problem_count)


def is_hash_db(db: bytes) -> bool:
    """True when ``db`` starts with a Berkeley DB hash metadata page, in either order."""
    if len(db) < 16:
        return False
    return HASH_MAGIC in (struct.unpack_from("<I", db, 12)[0],
                          struct.unpack_from(">I", db, 12)[0])
