"""cnapp_vulnstore - the vulnerability signature bundle, indexed on disk and read on demand.

WHY. A live-fetched bundle (OSV advisories, NVD, EPSS, KEV, CWE) is about 1.5 GB of JSON.
Parsed whole it holds about 6 GB of Python objects in every process that warm-starts it (the
hub and each worker), and the parse takes about a minute before the process answers. Almost
all of that is the OSV records and the NVD map, and a scan reads a few hundred of them.

WHAT. ``load(json_path)`` answers the same bundle dict the whole-file parse answers, with two
values replaced by views over a SQLite index that sits beside the JSON file:

  * ``records``  -> ``StoredRecords``  (a read-only sequence of the OSV record dicts)
  * ``nvd``      -> ``StoredNvd``      (a read-only mapping, CVE id -> NVD entry)

Every other key (``epss``, ``kev``, ``exploits``, ``cwe``, anything else) is small and is held
in memory exactly as before. The three indexes the hub builds over the records are answered
by the index instead of by a pass over every record:

  * ``StoredRecords.osv_feed()``    is ``aws_sidescan.OSVFeed.from_records(records)``
  * ``StoredRecords.cve_index()``   is ``aws_ingest.build_cve_index(records)``
  * ``StoredRecords.alias_index()`` is ``cnapp_service._osv_by_cve``'s table

The JSON file stays the format of record. The index is derived from it, is bound to it by the
file's size, modification time and SHA-256, and is rebuilt when they no longer match.

NEVER A FALSE CLEAN (CLAUDE.md rule 2). An index that reads as empty when it is not would
make every workload read as "no vulnerabilities". So:

  * The index is written to a temporary name, marked complete in its last transaction,
    synced, and only then renamed into place. A half-written index never has the real name.
  * ``open_index`` refuses (returns None and the reason) an index that is missing, truncated,
    not marked complete, of another schema, or built from a different JSON file. The caller
    then rebuilds it, or parses the JSON whole as before. It never answers an empty bundle.
  * A bundle whose shape this index cannot answer identically (an ``osv`` key, a record that
    is not an object, a record the in-memory indexers would reject) raises ``Unsupported``
    and the caller parses the JSON whole, so its behaviour is the old behaviour.
  * A read error after the index is open (a damaged page) raises. It is never turned into
    "no record found".

Readers open the index read-only and immutable. A writer never changes an index in place: it
builds a new file and renames it over the old one, so a reader in another process keeps
reading the file it opened. Builders in several processes take one advisory file lock, so a
worker waits for the hub's build instead of repeating it.

Windows refuses to rename over a file a reader holds open (SQLite opens it without delete
sharing). There the new index is published beside the old one under a generation name,
``<index>.g<n>``, and ``open_index`` opens whichever candidate vouches for the bundle file.
A superseded file is deleted once no reader holds it. On POSIX the rename always succeeds,
so no generation file is ever written there. The build lock is ``fcntl.flock`` on POSIX and
``msvcrt.locking`` on Windows, on the same ``.lock`` file.

Pure data plumbing: standard library only, no network primitive, no subprocess.
"""
from __future__ import annotations

import codecs
import hashlib
import json
import os
import sqlite3
import threading
import time
import zlib
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterator, List, Optional, Tuple

from engine import aws_sidescan as S

try:                                    # advisory locks: fcntl on POSIX, msvcrt on Windows
    import fcntl
except ImportError:                     # pragma: no cover - Windows
    fcntl = None
try:
    import msvcrt
except ImportError:                     # pragma: no cover - POSIX
    msvcrt = None

#: Bumped whenever the tables or what they hold change. An index of another schema is rebuilt.
SCHEMA = 1
INDEX_SUFFIX = ".index.sqlite"

#: One JSON value larger than this many characters is not streamed (a guard against reading
#: a malformed file whole while looking for the end of a value).
_VALUE_LIMIT = 1 << 28
_CHUNK = 1 << 22
_BATCH = 500
#: Decoded records a store keeps, counted in characters of their JSON, so a package queried
#: by many images is parsed once. Decoded, a record takes several times its JSON.
_CACHE_CHARS = 16 << 20
#: One query's records are kept together, outside that budget, when they would fill more
#: than half of it (the Linux kernel of one distribution release is the case: thousands of
#: large advisories, asked for once per kernel package of a host). Only the latest such set
#: is kept, and it is dropped this many seconds after it was last used.
_LARGE_SET_SECONDS = 300.0

_MISSING = object()
_WS = " \t\n\r"


class Unsupported(Exception):
    """The bundle has a shape the index cannot answer exactly as the whole-file parse does.
    The caller parses the JSON whole instead."""


class StaleSource(Exception):
    """The JSON file changed while it was being indexed."""


def index_path(json_path: str) -> str:
    return json_path + INDEX_SUFFIX


_GENERATION = ".g"


def _generations(final: str) -> List[Tuple[int, str]]:
    """(n, path) of every ``<final>.g<n>`` beside ``final``, newest first."""
    folder, base = os.path.split(os.path.abspath(final))
    out = []
    try:
        names = os.listdir(folder)
    except OSError:
        return []
    for name in names:
        tail = name[len(base) + len(_GENERATION):] if name.startswith(base + _GENERATION) else ""
        if tail.isdigit():
            out.append((int(tail), os.path.join(folder, name)))
    return sorted(out, reverse=True)


def index_candidates(json_path: str) -> List[str]:
    """Every index file that may hold ``json_path``'s index, newest first: the Windows
    generations, then the index under its own name."""
    final = index_path(json_path)
    return [p for _n, p in _generations(final)] + [final]


def _prune(final: str, keep: str) -> None:
    """Delete every candidate but ``keep`` that no reader holds. On Windows a held file
    refuses the delete, and it is left for a later build to remove."""
    for p in [p for _n, p in _generations(final)] + [final]:
        if os.path.abspath(p) != os.path.abspath(keep):
            try:
                os.remove(p)
            except OSError:
                pass


def _dumps(obj) -> str:
    """The bundle's canonical JSON form (what the hub persists and hashes)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


# ── the keys the in-memory indexers derive from one record ───────────────────────────────
def _record_keys(rec: dict, eco_key=S._eco_key):
    """What the three in-memory indexers file one record under, computed with their own
    expressions so the index answers what they answer. Raises whatever they would raise."""
    names: List[Tuple[str, str]] = []
    purls: List[str] = []
    if not rec.get("withdrawn"):                       # OSVFeed.from_records
        for aff in rec.get("affected", []):
            pkg = aff.get("package", {})
            eco = pkg.get("ecosystem", "")
            name = pkg.get("name", "")
            if eco and name:
                names.append((eco_key(eco), S._name_key(eco, name)))
            purl = pkg.get("purl")
            if purl:
                if not isinstance(purl, str):
                    raise TypeError("a purl that is not a string")
                purls.append(purl)
    aliases: List[str] = []                            # cnapp_service._osv_by_cve
    for key in [rec.get("id")] + list(rec.get("aliases") or []):
        if isinstance(key, str) and key:
            aliases.append(key.upper())
    firsts: List[str] = []                             # aws_ingest.build_cve_index
    cve = S.prefer_cve(rec)
    if cve:
        firsts.append(cve)
    for a in [rec.get("id")] + list(rec.get("aliases", []) or []):
        if a:
            firsts.append(str(a).upper())
    return names, purls, aliases, firsts


# ── streaming reader: one top-level JSON object, one member of its big values at a time ──
class _Reader:
    """Decodes a JSON file a value at a time without holding the file. Hashes what it reads."""

    def __init__(self, fh):
        self._fh = fh
        self._dec = codecs.getincrementaldecoder("utf-8")("strict")
        self._json = json.JSONDecoder()
        self.buf = ""
        self.pos = 0
        self.eof = False
        self.sha = hashlib.sha256()
        self.size = 0

    def _fill(self, want: int = 0) -> bool:
        if self.eof:
            return False
        data = self._fh.read(want or _CHUNK)
        if data:
            self.sha.update(data)
            self.size += len(data)
            text = self._dec.decode(data)
        else:
            self.eof = True
            text = self._dec.decode(b"", final=True)
        if self.pos:
            self.buf = self.buf[self.pos:]
            self.pos = 0
        self.buf += text
        return True

    def peek(self) -> str:
        """Skip whitespace and answer the next character, or "" at the end of the file."""
        while True:
            buf, n, p = self.buf, len(self.buf), self.pos
            while p < n and buf[p] in _WS:
                p += 1
            self.pos = p
            if p < n:
                return buf[p]
            if not self._fill():
                return ""

    def take(self, ch: str) -> None:
        got = self.peek()
        if got != ch:
            raise ValueError(f"malformed bundle: expected {ch!r}, found {got!r}")
        self.pos += 1

    def value(self):
        """Decode the value that starts at the next non-space character: (object, its text).
        A value that touches the end of what is read so far is decoded again with more read,
        so a number or a string cut by a chunk boundary is never taken short."""
        self.peek()
        grow = _CHUNK
        while True:
            obj, end = _MISSING, 0
            try:
                obj, end = self._json.raw_decode(self.buf, self.pos)
            except json.JSONDecodeError:
                if self.eof:
                    raise
            else:
                if end >= len(self.buf) and not self.eof:
                    obj = _MISSING
            if obj is not _MISSING:
                text = self.buf[self.pos:end]
                self.pos = end
                return obj, text
            if len(self.buf) - self.pos > _VALUE_LIMIT:
                raise Unsupported("one value in the bundle is too large to stream")
            self._fill(grow)
            grow = min(grow * 2, 1 << 26)

    def members(self, close: str):
        """After the opening bracket: yield once per member, positioned at its start."""
        self.pos += 1
        if self.peek() == close:
            self.pos += 1
            return
        while True:
            if self.peek() in ("", ",", "]", "}"):
                raise ValueError("malformed bundle: a member is missing")
            yield
            c = self.peek()
            if c == ",":
                self.pos += 1
            elif c == close:
                self.pos += 1
                return
            else:
                raise ValueError(f"malformed bundle: expected ',' or {close!r}, found {c!r}")

    def key(self) -> str:
        if self.peek() != '"':
            raise ValueError("malformed bundle: an object key is not a string")
        k, _text = self.value()
        self.take(":")
        return k


def _walk(reader: _Reader, sink) -> None:
    """Feed one bundle file to ``sink``. Raises on anything ``json.loads`` would refuse, and
    ``Unsupported`` on a shape the index does not hold."""
    if reader.peek() != "{":
        raise Unsupported("the bundle is not a JSON object")
    for _ in reader.members("}"):
        key = reader.key()
        c = reader.peek()
        if key == "osv":
            raise Unsupported("the bundle names its records 'osv'")
        if key == "records":
            if c != "[":
                raise Unsupported("'records' is not a list")
            sink.begin_records()
            for _m in reader.members("]"):
                rec, text = reader.value()
                sink.record(rec, text)
        elif key == "nvd":
            if c != "{":
                raise Unsupported("'nvd' is not an object")
            sink.begin_nvd()
            for _m in reader.members("}"):
                cve = reader.key()
                obj, text = reader.value()
                sink.nvd(cve, obj, text)
        else:
            obj, _text = reader.value()
            sink.small(key, obj)
    if reader.peek() != "":
        raise ValueError("malformed bundle: data after the closing brace")


# ── the writer ───────────────────────────────────────────────────────────────────────────
_TABLES = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID",
    "CREATE TABLE small (key TEXT PRIMARY KEY, body TEXT NOT NULL) WITHOUT ROWID",
    "CREATE TABLE records (seq INTEGER PRIMARY KEY, body BLOB NOT NULL)",
    "CREATE TABLE by_name (eco TEXT NOT NULL, name TEXT NOT NULL, seq INTEGER NOT NULL, "
    "PRIMARY KEY (eco, name, seq)) WITHOUT ROWID",
    "CREATE TABLE by_purl (purl TEXT NOT NULL, seq INTEGER NOT NULL, "
    "PRIMARY KEY (purl, seq)) WITHOUT ROWID",
    "CREATE TABLE by_alias (key TEXT NOT NULL, seq INTEGER NOT NULL, pos INTEGER NOT NULL, "
    "PRIMARY KEY (key, seq, pos)) WITHOUT ROWID",
    "CREATE TABLE cve_first (key TEXT PRIMARY KEY, seq INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE TABLE nvd (seq INTEGER PRIMARY KEY, cve TEXT NOT NULL UNIQUE, body BLOB NOT NULL)",
)


def _pack(text: str) -> bytes:
    return zlib.compress(text.encode("utf-8"), 1)


def _text(body) -> str:
    """A stored body as the JSON text the bundle file held for the value."""
    return zlib.decompress(body).decode("utf-8")


def _unpack(body) -> Any:
    return json.loads(_text(body))


class _Writer:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, isolation_level=None)
        c = self.conn
        c.execute("PRAGMA journal_mode=OFF")
        c.execute("PRAGMA synchronous=OFF")
        c.execute("PRAGMA locking_mode=EXCLUSIVE")
        c.execute("PRAGMA cache_size=-65536")
        for ddl in _TABLES:
            c.execute(ddl)
        c.execute("BEGIN")
        self.order: List[str] = []
        self.smalls: Dict[str, Any] = {}
        self.nrec = 0
        self.nnvd_seq = 0
        self.ecos: set = set()
        self._eco_keys: Dict[Any, str] = {}
        self._rows: Dict[str, list] = {k: [] for k in
                                       ("records", "by_name", "by_purl", "by_alias",
                                        "cve_first", "nvd")}
        self._pending = 0
        # zlib releases the interpreter lock, so bodies are compressed beside the parse.
        self._pool = ThreadPoolExecutor(max_workers=max(1, min(4, os.cpu_count() or 1)))

    def _eco_key(self, eco) -> str:
        """``aws_sidescan._eco_key``, remembered: a feed names a few hundred ecosystems."""
        if type(eco) is not str:
            return S._eco_key(eco)
        try:
            return self._eco_keys[eco]
        except KeyError:
            key = self._eco_keys[eco] = S._eco_key(eco)
            return key

    def _seen(self, key: str) -> bool:
        if key in self.order:
            return True
        self.order.append(key)
        return False

    _SQL = {
        "records": "INSERT INTO records (seq, body) VALUES (?, ?)",
        "by_name": "INSERT OR IGNORE INTO by_name (eco, name, seq) VALUES (?, ?, ?)",
        "by_purl": "INSERT OR IGNORE INTO by_purl (purl, seq) VALUES (?, ?)",
        "by_alias": "INSERT INTO by_alias (key, seq, pos) VALUES (?, ?, ?)",
        "cve_first": "INSERT OR IGNORE INTO cve_first (key, seq) VALUES (?, ?)",
        # A repeated key keeps its first place and takes its last value, as a dict does.
        "nvd": "INSERT INTO nvd (seq, cve, body) VALUES (?, ?, ?) "
               "ON CONFLICT (cve) DO UPDATE SET body = excluded.body",
    }

    def _flush(self) -> None:
        for table in ("records", "nvd"):              # the body is the last column of each
            rows = self._rows[table]
            if rows:
                bodies = self._pool.map(_pack, [row[-1] for row in rows])
                rows[:] = [row[:-1] + (body,) for row, body in zip(rows, bodies)]
        for table, rows in self._rows.items():
            if rows:
                self.conn.executemany(self._SQL[table], rows)
                rows.clear()
        self._pending = 0

    # A top-level key given twice: json.loads keeps the last value, so the first is dropped.
    def begin_records(self) -> None:
        if self._seen("records"):
            self._flush()
            for t in ("records", "by_name", "by_purl", "by_alias", "cve_first"):
                self.conn.execute(f"DELETE FROM {t}")
            self.nrec = 0
            self.ecos = set()

    def begin_nvd(self) -> None:
        if self._seen("nvd"):
            self._flush()
            self.conn.execute("DELETE FROM nvd")
            self.nnvd_seq = 0

    def record(self, rec, text: str) -> None:
        if not isinstance(rec, dict):
            raise Unsupported("a record is not an object")
        try:
            names, purls, aliases, firsts = _record_keys(rec, self._eco_key)
        except Exception as e:                                    # noqa: BLE001
            raise Unsupported(f"a record the in-memory index would reject "
                              f"({type(e).__name__})") from e
        seq = self.nrec
        self.nrec += 1
        r = self._rows
        r["records"].append((seq, text))
        for eco, name in names:
            self.ecos.add(eco)
            r["by_name"].append((eco, name, seq))
        for purl in purls:
            r["by_purl"].append((purl, seq))
        for pos, key in enumerate(aliases):
            r["by_alias"].append((key, seq, pos))
        for key in firsts:
            r["cve_first"].append((key, seq))
        self._pending += 1
        if self._pending >= _BATCH:
            self._flush()

    def nvd(self, cve: str, obj, text: str) -> None:
        self._rows["nvd"].append((self.nnvd_seq, cve, text))
        self.nnvd_seq += 1
        self._pending += 1
        if self._pending >= _BATCH:
            self._flush()

    def small(self, key: str, obj) -> None:
        if key in ("records", "nvd"):                 # a repeat of another type was refused
            raise Unsupported(f"{key!r} is not held as a collection")
        self._seen(key)
        self.smalls[key] = obj

    def finish(self, meta: Dict[str, Any]) -> None:
        self._flush()
        c = self.conn
        for key, obj in self.smalls.items():
            c.execute("INSERT INTO small (key, body) VALUES (?, ?)", (key, json.dumps(obj)))
        nnvd = c.execute("SELECT count(*) FROM nvd").fetchone()[0] if "nvd" in self.order else 0
        full = {"schema": SCHEMA, "key_order": self.order, "record_count": self.nrec,
                "nvd_count": nnvd, "ecosystems": sorted(self.ecos), **meta,
                # Written last, in the one transaction that ends the build.
                "complete": 1}
        for key, value in full.items():
            c.execute("INSERT INTO meta (key, value) VALUES (?, ?)", (key, json.dumps(value)))
        c.execute("COMMIT")
        c.close()
        self._pool.shutdown()

    def abort(self) -> None:
        self._pool.shutdown()
        try:
            self.conn.close()
        except Exception:                                         # noqa: BLE001
            pass


def _fsync_path(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def build_index(json_path: str, canonical_sha256: Optional[str] = None) -> None:
    """Index ``json_path`` into ``index_path(json_path)``, atomically. The JSON is streamed:
    it is never held whole. Raises ``Unsupported``, ``StaleSource``, a JSON or an OS error;
    in every such case no index is left under the real name by this call.

    ``canonical_sha256`` is the digest of a bundle's canonical form (``canonical_chunks``).
    When the file has that digest, the file IS that form, so each value's text in it is its
    canonical text, and the index says so: writing the bundle out again then copies the
    stored text instead of decoding and encoding every record."""
    final = index_path(json_path)
    tmp = f"{final}.tmp-{os.getpid()}-{os.urandom(4).hex()}"
    writer = None
    try:
        with open(json_path, "rb") as fh:
            before = os.fstat(fh.fileno())
            writer = _Writer(tmp)
            reader = _Reader(fh)
            _walk(reader, writer)
            after = os.stat(json_path)
            if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns) \
                    or reader.size != before.st_size:
                raise StaleSource("the bundle changed while it was being indexed")
            sha256 = reader.sha.hexdigest()
            writer.finish({"source_size": before.st_size,
                           "source_mtime_ns": before.st_mtime_ns,
                           "source_sha256": sha256,
                           "canonical": int(bool(canonical_sha256)
                                            and sha256 == canonical_sha256)})
            writer = None
        _fsync_path(tmp)
        published = final
        try:
            os.replace(tmp, final)
        except PermissionError:
            if os.name != "nt":
                raise
            # A reader holds the old index open, and Windows will not rename over it:
            # publish under the next generation name instead.
            gens = _generations(final)
            published = f"{final}{_GENERATION}{(gens[0][0] + 1) if gens else 1}"
            os.replace(tmp, published)
        _prune(final, published)
        try:
            _fsync_path(os.path.dirname(os.path.abspath(final)))
        except OSError:
            pass
    finally:
        if writer is not None:
            writer.abort()
        try:
            os.remove(tmp)
        except OSError:
            pass


# ── the reader ───────────────────────────────────────────────────────────────────────────
class _Store:
    """One open index. One connection, serialised by a lock (the hub serves from a pool)."""

    def __init__(self, path: str, conn, meta: Dict[str, Any]):
        self.path = path
        self._conn = conn
        self._lock = threading.RLock()
        self.meta = meta
        self.record_count = int(meta["record_count"])
        self.nvd_count = int(meta["nvd_count"])
        self.ecosystems = frozenset(meta["ecosystems"])
        self.cache_chars = _CACHE_CHARS
        self._cache: "OrderedDict[int, Tuple[dict, int]]" = OrderedDict()
        self._cached = 0
        self._large: Dict[int, dict] = {}
        self._large_used = 0.0

    def rows(self, sql: str, args: tuple = ()) -> list:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def _read(self, seq: int) -> Tuple[dict, int]:
        row = self._conn.execute("SELECT body FROM records WHERE seq = ?", (seq,)).fetchone()
        if row is None:
            # The index says this record exists. Reading nothing is a damaged index, and
            # that is an error, never "no advisory".
            raise sqlite3.DatabaseError(f"vulnerability index: record {seq} is missing")
        text = _text(row[0])
        return json.loads(text), len(text)

    def _keep(self, seq: int, rec: dict, size: int) -> None:
        self._cache[seq] = (rec, size)
        self._cached += size
        while self._cached > self.cache_chars and len(self._cache) > 1:
            _seq, (_rec, dropped) = self._cache.popitem(last=False)
            self._cached -= dropped

    def records(self, seqs) -> List[dict]:
        """The records at ``seqs``, in that order."""
        seqs = list(seqs)
        with self._lock:
            now = time.monotonic()
            if self._large and now - self._large_used > _LARGE_SET_SECONDS:
                self._large = {}
            out: List[dict] = []
            fresh: List[Tuple[int, dict, int]] = []
            used_large = False
            read: Dict[int, dict] = {}        # a record asked for twice is one object
            for seq in seqs:
                hit = self._cache.get(seq)
                if hit is not None:
                    self._cache.move_to_end(seq)
                    out.append(hit[0])
                    continue
                rec = read.get(seq)
                if rec is None:
                    rec = self._large.get(seq)
                    if rec is not None:
                        used_large = True
                    else:
                        rec, size = self._read(seq)
                        read[seq] = rec
                        fresh.append((seq, rec, size))
                out.append(rec)
            if used_large:
                self._large_used = now
            if sum(size for _s, _r, size in fresh) > self.cache_chars // 2:
                self._large = dict(zip(seqs, out))
                self._large_used = now
            else:
                for seq, rec, size in fresh:
                    self._keep(seq, rec, size)
            return out

    def record(self, seq: int) -> dict:
        return self.records((seq,))[0]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _View:
    """What the views share: they are read-only, so a copy of one is the view itself."""
    #: Lets a caller tell a view from a list or dict it may copy.
    stored = True

    @property
    def canonical(self) -> bool:
        """Whether each stored body is the canonical text of its value."""
        return bool(self._store.meta.get("canonical"))

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


class StoredRecords(_View, Sequence):
    """The bundle's ``records`` list, read from the index."""

    def __init__(self, store: _Store):
        self._store = store

    def __len__(self) -> int:
        return self._store.record_count

    def __getitem__(self, i):
        n = len(self)
        if isinstance(i, slice):
            return [self._store.record(s) for s in range(*i.indices(n))]
        if i < 0:
            i += n
        if not 0 <= i < n:
            raise IndexError("record index out of range")
        return self._store.record(i)

    def iter_bodies(self) -> Iterator[bytes]:
        """Every record's stored body, in order, a batch at a time."""
        last, seen = -1, 0
        while True:
            rows = self._store.rows(
                "SELECT seq, body FROM records WHERE seq > ? ORDER BY seq LIMIT ?",
                (last, _BATCH))
            if not rows:
                break
            for seq, body in rows:
                yield body
            last = rows[-1][0]
            seen += len(rows)
        if seen != len(self):
            raise sqlite3.DatabaseError(
                f"vulnerability index: {seen} records read, {len(self)} expected")

    def __iter__(self) -> Iterator[dict]:
        for body in self.iter_bodies():
            yield _unpack(body)

    def __eq__(self, other):
        """Equal to a list, or another view, that holds the same records in order."""
        if other is self:
            return True
        if not isinstance(other, (list, StoredRecords)) or len(other) != len(self):
            return NotImplemented if not isinstance(other, (list, StoredRecords)) else False
        return all(a == b for a, b in zip(self, other))

    __hash__ = object.__hash__

    def __repr__(self) -> str:
        return f"<StoredRecords {len(self)} records in {self._store.path}>"

    # -- the three indexes the hub builds over a records list --
    def osv_feed(self) -> "StoredOSVFeed":
        return StoredOSVFeed(self._store)

    def cve_index(self) -> "_CveIndex":
        return _CveIndex(self._store)

    def alias_index(self) -> "_AliasIndex":
        return _AliasIndex(self._store)


class StoredOSVFeed(S.OSVFeed):
    """``OSVFeed.from_records`` over the index: the same records, in the same order."""

    def __init__(self, store: _Store):
        super().__init__()
        self._store = store

    def ecosystems(self) -> frozenset:
        """The canonical ecosystem keys the feed holds any advisory for."""
        return self._store.ecosystems

    def has_ecosystem(self, ecosystem: str) -> bool:
        key = S._eco_key(ecosystem)
        return bool(key) and key in self._store.ecosystems

    def query(self, ecosystem: str, name: str, purl: Optional[str] = None) -> List[dict]:
        seqs = [r[0] for r in self._store.rows(
            "SELECT seq FROM by_name WHERE eco = ? AND name = ? ORDER BY seq",
            (S._eco_key(ecosystem), S._name_key(ecosystem, name)))]
        if purl:
            seen = set(seqs)
            for (seq,) in self._store.rows(
                    "SELECT seq FROM by_purl WHERE purl = ? ORDER BY seq", (purl,)):
                if seq not in seen:
                    seen.add(seq)
                    seqs.append(seq)
        return self._store.records(seqs)


class _CveIndex(_View):
    """``aws_ingest.build_cve_index``: an id or alias -> the first record that names it."""

    def __init__(self, store: _Store):
        self._store = store

    def get(self, key, default=None):
        if not isinstance(key, str):
            return default
        rows = self._store.rows("SELECT seq FROM cve_first WHERE key = ?", (key,))
        return self._store.record(rows[0][0]) if rows else default

    def __contains__(self, key) -> bool:
        return self.get(key, _MISSING) is not _MISSING


class _AliasIndex(_View):
    """``cnapp_service._osv_by_cve``: an id or alias, upper-cased -> every record naming it."""

    def __init__(self, store: _Store):
        self._store = store

    def get(self, key, default=None):
        if not isinstance(key, str):
            return default
        rows = self._store.rows(
            "SELECT seq FROM by_alias WHERE key = ? ORDER BY seq, pos", (key,))
        return self._store.records(r[0] for r in rows) if rows else default


class StoredNvd(_View, Mapping):
    """The bundle's ``nvd`` map, read from the index."""

    def __init__(self, store: _Store):
        self._store = store

    def __len__(self) -> int:
        return self._store.nvd_count

    def __getitem__(self, key):
        if isinstance(key, str):
            rows = self._store.rows("SELECT body FROM nvd WHERE cve = ?", (key,))
            if rows:
                return _unpack(rows[0][0])
        raise KeyError(key)

    def __contains__(self, key) -> bool:
        return isinstance(key, str) and bool(
            self._store.rows("SELECT 1 FROM nvd WHERE cve = ?", (key,)))

    def _scan(self, order: str) -> Iterator[Tuple[str, bytes]]:
        """Every (key, stored body), by ``seq`` (the file's order) or by ``cve``."""
        seen, last = 0, None
        while True:
            where, args = ("", ()) if last is None else (f"WHERE {order} > ?", (last,))
            rows = self._store.rows(
                f"SELECT cve, body, {order} FROM nvd {where} ORDER BY {order} LIMIT ?",
                args + (_BATCH * 4,))
            if not rows:
                break
            for cve, body, _at in rows:
                yield cve, body
            last = rows[-1][2]
            seen += len(rows)
        if seen != len(self):
            raise sqlite3.DatabaseError(
                f"vulnerability index: {seen} NVD entries read, {len(self)} expected")

    def __iter__(self) -> Iterator[str]:
        for cve, _body in self._scan("seq"):
            yield cve

    def items(self):
        for cve, body in self._scan("seq"):
            yield cve, _unpack(body)

    def sorted_bodies(self) -> Iterator[Tuple[str, bytes]]:
        """(key, stored body) in key order: the order the canonical form writes them in."""
        return self._scan("cve")

    def __repr__(self) -> str:
        return f"<StoredNvd {len(self)} entries in {self._store.path}>"


class StoredBundle:
    """An open index: ``bundle`` is the dict the whole-file parse would have answered."""

    def __init__(self, store: _Store, bundle: dict):
        self._store = store
        self.bundle = bundle
        self.path = store.path
        self.source_sha256 = str(store.meta["source_sha256"])

    def close(self) -> None:
        self._store.close()


def _header_size(path: str) -> Optional[int]:
    """The size the SQLite header says the file has, or None when it is not a database."""
    with open(path, "rb") as fh:
        head = fh.read(100)
    if len(head) < 100 or head[:16] != b"SQLite format 3\x00":
        return None
    page = int.from_bytes(head[16:18], "big")
    page = 65536 if page == 1 else page
    return page * int.from_bytes(head[28:32], "big")


def open_index(json_path: str, expect_sha256: Optional[str] = None
               ) -> Tuple[Optional[StoredBundle], str]:
    """Open the index of ``json_path`` when it is whole and was built from that very file.
    Answers ``(bundle, "")`` or ``(None, reason)``. Never answers an index it cannot vouch
    for, and never raises for one: the caller rebuilds, or parses the JSON whole. Each
    candidate (``index_candidates``) is tried, newest first; the reason given is the one
    for the index under its own name."""
    why = ""
    for path in index_candidates(json_path):
        stored, reason = _open_one(json_path, path, expect_sha256)
        if stored is not None:
            return stored, ""
        why = reason
    return None, why


def _open_one(json_path: str, path: str, expect_sha256: Optional[str]
              ) -> Tuple[Optional[StoredBundle], str]:
    conn = None
    try:
        src = os.stat(json_path)
        if not os.path.exists(path):
            return None, "no index yet"
        if _header_size(path) != os.path.getsize(path):
            return None, "the index is truncated or is not a database"
        conn = sqlite3.connect("file:" + _uri_quote(path) + "?mode=ro&immutable=1", uri=True,
                               check_same_thread=False)
        meta = {k: json.loads(v) for k, v in conn.execute("SELECT key, value FROM meta")}
        if meta.get("complete") != 1:
            return None, "the index was not finished"
        if meta.get("schema") != SCHEMA:
            return None, "the index has another schema"
        if (meta.get("source_size"), meta.get("source_mtime_ns")) != \
                (src.st_size, src.st_mtime_ns):
            return None, "the index was built from another bundle file"
        if expect_sha256 and meta.get("source_sha256") != expect_sha256:
            return None, "the index was built from other bundle bytes"
        nrec, order = int(meta["record_count"]), list(meta["key_order"])
        top = conn.execute("SELECT max(seq) FROM records").fetchone()[0]
        if (top if top is not None else -1) != nrec - 1:
            return None, "the index does not hold the records it says it holds"
        if conn.execute("SELECT count(*) FROM nvd").fetchone()[0] != int(meta["nvd_count"]):
            return None, "the index does not hold the NVD entries it says it holds"
        smalls = {k: json.loads(v) for k, v in conn.execute("SELECT key, body FROM small")}
        store = _Store(path, conn, meta)
        bundle: dict = {}
        for key in order:
            if key == "records":
                bundle[key] = StoredRecords(store)
            elif key == "nvd":
                bundle[key] = StoredNvd(store)
            else:
                bundle[key] = smalls[key]
        conn = None
        return StoredBundle(store, bundle), ""
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as e:
        return None, f"the index could not be read ({type(e).__name__})"
    finally:
        if conn is not None:
            conn.close()


def _uri_quote(path: str) -> str:
    from urllib.parse import quote
    return quote(os.path.abspath(path).replace(os.sep, "/"))


class _BuildLock:
    """One builder at a time per bundle file, across processes. The lock is the kernel's, so
    a builder that dies releases it. Where there is no such lock, builders do not wait: each
    writes its own temporary file and the rename is atomic, so that is safe, only wasteful."""

    def __init__(self, json_path: str):
        self._path = index_path(json_path) + ".lock"
        self._fd = None

    def __enter__(self):
        if fcntl is None and msvcrt is None:
            return self
        try:
            self._fd = os.open(self._path, os.O_CREAT | os.O_RDWR, 0o644)
            if fcntl is not None:
                fcntl.flock(self._fd, fcntl.LOCK_EX)
            else:
                # LK_LOCK retries for about ten seconds and then raises; a build can take
                # longer, so wait until the holder is done (a process that dies releases it)
                while True:
                    try:
                        os.lseek(self._fd, 0, os.SEEK_SET)
                        msvcrt.locking(self._fd, msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        continue
        except OSError:
            if self._fd is not None:
                os.close(self._fd)
            self._fd = None
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self._fd, fcntl.LOCK_UN)
                else:
                    os.lseek(self._fd, 0, os.SEEK_SET)
                    msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(self._fd)
        return False


def load(json_path: str, expect_sha256: Optional[str] = None,
         canonical: bool = False) -> StoredBundle:
    """The bundle in ``json_path`` through its index, building the index first when there is
    none this file vouches for. Raises (``Unsupported``, an OS, JSON or SQLite error) when
    that cannot be done; the caller then parses the JSON whole. Never answers an empty
    bundle in place of one it could not read.

    ``expect_sha256`` refuses a file with other bytes. ``canonical`` says that digest is the
    digest of the bundle's canonical form (see ``build_index``)."""
    stored, _why = open_index(json_path, expect_sha256)
    if stored is not None:
        return stored
    with _BuildLock(json_path):
        stored, _why = open_index(json_path, expect_sha256)     # another process built it
        if stored is not None:
            return stored
        build_index(json_path, expect_sha256 if canonical else None)
    stored, why = open_index(json_path, expect_sha256)
    if stored is None:
        raise StaleSource(f"the index just built is not usable: {why}")
    return stored


# ── the canonical form, streamed ─────────────────────────────────────────────────────────
#: A list or dict at the top of a bundle with more members than this is written a batch at
#: a time instead of as one string.
_STREAM_OVER = 2000


def canonical_chunks(bundle: dict) -> Iterator[bytes]:
    """``json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`` as
    UTF-8, in pieces, byte for byte. Reads ``StoredRecords`` and ``StoredNvd`` from the index
    and writes a large in-memory list or dict a batch at a time, so persisting or hashing a
    bundle never needs a second copy of it in memory."""
    if not isinstance(bundle, dict) or not all(isinstance(k, str) for k in bundle):
        yield _dumps(bundle).encode("utf-8")
        return
    yield b"{"
    lead = ""
    for key in sorted(bundle):
        val = bundle[key]
        yield (lead + _dumps(key) + ":").encode("utf-8")
        lead = ","
        if isinstance(val, (StoredRecords, StoredNvd)):
            # Stored text is the canonical text only in an index that says so.
            text = _text if val.canonical else (lambda body: _dumps(_unpack(body)))
            if isinstance(val, StoredRecords):
                yield from _joined("[", "]", (text(b) for b in val.iter_bodies()))
            else:
                yield from _joined("{", "}", (_dumps(k) + ":" + text(b)
                                              for k, b in val.sorted_bodies()))
        elif type(val) is list and len(val) > _STREAM_OVER:
            yield from _joined("[", "]", (_dumps(v) for v in val))
        elif type(val) is dict and len(val) > _STREAM_OVER \
                and all(isinstance(k, str) for k in val):
            yield from _joined("{", "}", (_dumps(k) + ":" + _dumps(val[k])
                                          for k in sorted(val)))
        else:
            yield _dumps(val).encode("utf-8")
    yield b"}"


def _joined(opening: str, closing: str, parts) -> Iterator[bytes]:
    out, size, lead = [opening], 0, ""
    for part in parts:
        out.append(lead)
        out.append(part)
        lead = ","
        size += len(part)
        if size >= _CHUNK:
            yield "".join(out).encode("utf-8")
            out, size = [], 0
    out.append(closing)
    yield "".join(out).encode("utf-8")
