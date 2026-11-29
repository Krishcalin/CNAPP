"""The on-disk index of the vulnerability signature bundle (engine/cnapp_vulnstore) and the
refresher's use of it (hub/cnapp_vulndb_refresh).

What is pinned:

* DIFFERENTIAL. Over one fixture bundle, every answer the index gives is the answer the
  whole-file parse gives: the records, the NVD map, the OSV feed's queries, the CVE index, the
  alias table, a package match, and the canonical bytes the hub persists and hashes.
* NEVER A FALSE CLEAN (rule 2). A half-written, truncated, unfinished, stale or damaged index
  is refused and rebuilt, or the JSON is parsed whole. No such state reads as an empty bundle,
  and a record the index lost raises instead of answering "no advisory".
* UPGRADE. A hub that starts with only the JSON file builds the index once and reuses it.
* SHARED VOLUME. Readers in other threads and processes keep answering while a writer
  replaces the bundle and its index.

Pure and offline: files under tmp_path, an injected fetcher, no network.
"""
import copy
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import aws_ingest
from engine import aws_sidescan as S
from engine import aws_vulnfeed_fetch as VF
from engine import cnapp_vulnstore as V
from engine import gcp_osvuln
from engine import k8s_runner_checks
from hub import cnapp_vulndb_refresh as R


# ── the fixture ──────────────────────────────────────────────────────────────────────────
def _rec(rid, affected, aliases=None, **extra):
    rec = {"id": rid, "affected": affected, **extra}
    if aliases is not None:
        rec["aliases"] = aliases
    return rec


def _aff(eco, name, fixed="9.9", purl=None, versions=None, rtype="ECOSYSTEM"):
    pkg = {"ecosystem": eco, "name": name}
    if purl:
        pkg["purl"] = purl
    aff = {"package": pkg,
           "ranges": [{"type": rtype, "events": [{"introduced": "0"}, {"fixed": fixed}]}]}
    if versions is not None:
        aff["versions"] = versions
    return aff


def _bundle():
    records = [
        _rec("DSA-1", [_aff("Debian:12", "openssl", "3.0.11-1"),
                       _aff("Debian:11", "openssl", "1.1.1w-0")], ["CVE-2023-0001"],
             severity=[{"type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]),
        # the same package twice in one record (two ranges), and a second record for it
        _rec("DSA-2", [_aff("Debian:12", "openssl", "3.0.9-1"),
                       _aff("Debian:12", "openssl", "3.0.13-1")], ["CVE-2023-0002"]),
        # PEP 503: the feed keeps the dotted name, an installed package the dashed one
        _rec("PYSEC-1", [_aff("PyPI", "Zope.Interface", "5.0.0")], ["CVE-2023-0003", "GHSA-aaaa"]),
        # reachable by purl only for one query, by name for another
        _rec("GHSA-bbbb", [_aff("npm", "lodash", "4.17.21", purl="pkg:npm/lodash",
                                rtype="SEMVER")], ["CVE-2023-0004"]),
        _rec("GHSA-cccc", [_aff("npm", "other", "1.0.0", purl="pkg:npm/lodash",
                                rtype="SEMVER")], ["CVE-2023-0005"]),
        # withdrawn: held, hashed and persisted, but in no feed query
        _rec("DSA-3", [_aff("Debian:12", "openssl")], ["CVE-2023-0006"],
             withdrawn="2024-01-01T00:00:00Z"),
        # an alias shared with DSA-1 (first writer wins in the CVE index, both in the alias
        # table), and an alias repeated inside one record
        _rec("ALSA-1", [_aff("AlmaLinux:9", "openssl", "3.0.7-25.el9")],
             ["CVE-2023-0001", "cve-2023-0001", "ALSA-1"]),
        _rec("NOAFF-1", [], ["CVE-2023-0007"]),
        _rec("UNI-1", [_aff("Debian:12", "café", versions=["1.0", "1.1"])], None,
             details="naïve ☃ \U0001f600 text", database_specific={"score": 7.5,
                                                                              "n": 10 ** 20}),
        _rec("", [_aff("Go", "stdlib", "1.21.0", rtype="SEMVER")], ["GO-2023-1"]),
        {"id": "BARE-1"},
    ]
    return {
        "cwe": {"CWE-79": "Cross-site scripting", "CWE-89": "SQL injection"},
        "epss": {"CVE-2023-0001": 0.97, "CVE-2023-0002": 0.001, "CVE-2023-0004": 0.5},
        "exploits": ["CVE-2023-0002"],
        "format_version": 1,
        "kev": ["CVE-2023-0001", "CVE-2023-0004"],
        "nvd": {"CVE-2023-0002": {"cvss_base": 9.8, "cwe": ["CWE-79"], "description": "d2"},
                "CVE-2023-0001": {"cvss_base": 7.5, "cwe": [], "description": "café"},
                "CVE-2023-0007": {"cvss_base": None, "cwe": ["CWE-89"], "description": ""}},
        "records": records,
    }


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


#: The same bundle in two spellings: what the hub persists, and what an operator might hold
#: (indented, key order as given, non-ASCII text written raw).
FORMS = {
    "canonical": _canonical,
    "pretty": lambda b: json.dumps(b, indent=2, ensure_ascii=False).encode("utf-8"),
}


def _write(tmp_path, bundle=None, form="canonical", name="vulndb.json"):
    path = str(tmp_path / name)
    with open(path, "wb") as fh:
        fh.write(FORMS[form](_bundle() if bundle is None else bundle))
    return path


def _legacy(path):
    with open(path, "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


@pytest.fixture(params=sorted(FORMS))
def pair(request, tmp_path):
    """(what the whole-file parse answers, what the index answers, the file) for one form."""
    path = _write(tmp_path, form=request.param)
    stored = V.load(path)
    yield _legacy(path), stored.bundle, path
    stored.close()


QUERIES = [("Debian:12", "openssl", None), ("Debian:11", "openssl", None),
           ("debian:12", "OpenSSL", None), ("PyPI", "zope-interface", None),
           ("PyPI", "Zope.Interface", None), ("npm", "lodash", None),
           ("npm", "lodash", "pkg:npm/lodash"), ("npm", "absent", "pkg:npm/lodash"),
           ("AlmaLinux:9", "openssl", None), ("Go", "stdlib", None),
           ("Debian:12", "café", None), ("Debian:12", "absent", None),
           ("Alpine:v3.18", "openssl", None), ("", "openssl", None), ("npm", "", None)]


# ── differential: the index answers what the whole-file parse answers ────────────────────
def test_the_bundle_is_the_same_bundle(pair):
    legacy, stored, _path = pair
    assert list(stored) == list(legacy)                       # the keys, in the file's order
    for key in legacy:
        if key not in ("records", "nvd"):
            assert stored[key] == legacy[key] and type(stored[key]) is type(legacy[key])
    recs = stored["records"]
    assert isinstance(recs, V.StoredRecords) and len(recs) == len(legacy["records"])
    assert list(recs) == legacy["records"]
    assert recs == legacy["records"] and bool(recs)
    assert [recs[i] for i in range(len(recs))] == legacy["records"]
    assert recs[-1] == legacy["records"][-1] and recs[2:5] == legacy["records"][2:5]
    with pytest.raises(IndexError):
        recs[len(recs)]
    nvd = stored["nvd"]
    assert isinstance(nvd, V.StoredNvd) and len(nvd) == len(legacy["nvd"])
    assert list(nvd) == list(legacy["nvd"]) and dict(nvd.items()) == legacy["nvd"]
    assert nvd == legacy["nvd"]
    assert nvd.get("CVE-2023-0002") == legacy["nvd"]["CVE-2023-0002"]
    assert nvd.get("CVE-ABSENT") is None and "CVE-ABSENT" not in nvd and "CVE-2023-0001" in nvd
    with pytest.raises(KeyError):
        nvd["CVE-ABSENT"]


def test_the_osv_feed_answers_every_query_the_same(pair):
    legacy, stored, _path = pair
    want = S.OSVFeed.from_records(legacy["records"])
    got = S.OSVFeed.from_records(stored["records"])
    assert isinstance(got, V.StoredOSVFeed)
    hits = 0
    for eco, name, purl in QUERIES:
        assert got.query(eco, name, purl) == want.query(eco, name, purl), (eco, name, purl)
        hits += len(want.query(eco, name, purl))
    assert hits >= 10                                          # the comparison is not vacuous
    # the withdrawn advisory is in no answer, exactly as in memory
    assert all(r["id"] != "DSA-3" for r in got.query("Debian:12", "openssl"))
    for eco in ("Debian:12", "debian:11", "PyPI", "npm", "Go", "AlmaLinux:9", "Alpine:v3.18",
                "Maven", ""):
        assert got.has_ecosystem(eco) == want.has_ecosystem(eco), eco
    assert set(got.ecosystems()) == {e for e, _n in want._by_name}


def test_the_cve_index_and_the_alias_table_are_the_same(pair):
    legacy, stored, _path = pair
    want = aws_ingest.build_cve_index(legacy["records"])
    got = aws_ingest.build_cve_index(stored["records"])
    assert not isinstance(got, dict) and len(want) >= 12
    for key in list(want) + ["CVE-ABSENT", "", "cve-2023-0001"]:
        assert got.get(key) == want.get(key), key
    assert got.get("CVE-2023-0001")["id"] == "DSA-1"           # first writer wins

    from hub import cnapp_service
    table = cnapp_service.PlatformService._osv_by_cve
    want_t = table(types.SimpleNamespace(), {"records": legacy["records"]})
    got_t = table(types.SimpleNamespace(), {"records": stored["records"]})
    assert not isinstance(got_t, dict)
    for key in list(want_t) + ["CVE-ABSENT", ""]:
        assert got_t.get(key, []) == want_t.get(key, []), key
    assert [r["id"] for r in got_t.get("CVE-2023-0001")] == ["DSA-1", "ALSA-1", "ALSA-1"]
    twice = got_t.get("ALSA-1")
    assert len(twice) == 2 and twice[0] is twice[1]            # one object, as in memory


def _inventory():
    def pkg(name, version, eco, origin, source="", purl=""):
        return S.Package(name=name, version=version, arch="", source=source or name,
                         source_version=version, ecosystem=eco, purl=purl, origin=origin)
    return [pkg("libssl3", "3.0.9-1", "Debian:12", "dpkg", source="openssl"),
            pkg("openssl", "3.0.20-1", "Debian:12", "dpkg"),
            pkg("zope-interface", "4.0.0", "PyPI", "pypi"),
            pkg("lodash", "4.17.0", "npm", "npm", purl="pkg:npm/lodash"),
            pkg("café", "1.1", "Debian:12", "dpkg"),
            pkg("openssl", "3.0.1-1.el9", "AlmaLinux:9", "rpm"),
            pkg("absent", "1.0", "Debian:12", "dpkg")]


def test_a_package_match_is_the_same(pair):
    legacy, stored, _path = pair
    args = (legacy["epss"], set(legacy["kev"]), set(legacy["exploits"]))
    want = S.match_vulns(_inventory(), S.OSVFeed.from_records(legacy["records"]), *args,
                         nvd=legacy["nvd"])
    got = S.match_vulns(_inventory(), S.OSVFeed.from_records(stored["records"]), *args,
                        nvd=stored["nvd"])
    assert got == want and len(want) >= 5
    assert any(m.kev for m in want) and any(m.cvss_base == 9.8 for m in want)   # NVD fill


def test_the_provider_feed_is_the_same(pair):
    """The path a Google Cloud or Kubernetes scan takes: the bundle rides the request."""
    legacy, stored, _path = pair
    want, got = gcp_osvuln.feed_from_bundle(legacy), gcp_osvuln.feed_from_bundle(stored)
    assert isinstance(got.osv, V.StoredOSVFeed) and got.nvd is stored["nvd"]
    assert (got.epss, got.kev, got.exploits) == (want.epss, want.kev, want.exploits)
    assert dict(got.nvd.items()) == want.nvd
    covered = k8s_runner_checks._covered_ecosystems
    assert covered(got) == covered(want) and "debian:12" in covered(got)
    pkgs = _inventory()
    assert S.match_vulns(pkgs, got.osv, got.epss, got.kev, got.exploits, nvd=got.nvd) == \
        S.match_vulns(pkgs, want.osv, want.epss, want.kev, want.exploits, nvd=want.nvd)


@pytest.mark.parametrize("stream_over", [0, 10 ** 9])
def test_the_canonical_bytes_are_the_same(pair, monkeypatch, stream_over):
    """What the hub hashes and persists: json.dumps of the bundle, byte for byte, whether the
    records come from the index or from memory, a batch at a time or at once."""
    legacy, stored, _path = pair
    monkeypatch.setattr(V, "_STREAM_OVER", stream_over)
    want = _canonical(legacy)
    assert b"".join(V.canonical_chunks(stored)) == want
    assert b"".join(V.canonical_chunks(legacy)) == want
    mixed = dict(stored, kev=["CVE-9"], nvd=legacy["nvd"])    # a single-feed refresh
    assert b"".join(V.canonical_chunks(mixed)) == _canonical(dict(legacy, kev=["CVE-9"]))
    assert b"".join(V.canonical_chunks({})) == b"{}"


def test_only_a_file_with_the_canonical_digest_is_marked_canonical(tmp_path):
    for form, expect in (("canonical", True), ("pretty", False)):
        path = _write(tmp_path, form=form, name=form + ".json")
        digest = hashlib.sha256(_canonical(_bundle())).hexdigest()
        if expect:
            stored = V.load(path, expect_sha256=digest, canonical=True)
            assert stored.bundle["records"].canonical is True
        else:
            with pytest.raises(V.StaleSource):                 # other bytes are refused
                V.load(path, expect_sha256=digest, canonical=True)
            stored = V.load(path)
            assert stored.bundle["records"].canonical is False
        assert b"".join(V.canonical_chunks(stored.bundle)) == _canonical(_bundle())
        stored.close()


@pytest.mark.parametrize("chunk", [1, 7, 64, 1000])
def test_a_value_cut_by_a_read_boundary_is_never_taken_short(tmp_path, monkeypatch, chunk):
    """The file is read a few bytes at a time, so every number, string and multi-byte
    character is cut somewhere. The index must hold what the whole-file parse holds."""
    monkeypatch.setattr(V, "_CHUNK", chunk)
    for form in FORMS:
        path = _write(tmp_path, form=form, name=f"{form}-{chunk}.json")
        stored = V.load(path)
        legacy = _legacy(path)
        assert list(stored.bundle["records"]) == legacy["records"]
        assert dict(stored.bundle["nvd"].items()) == legacy["nvd"]
        assert stored.bundle["epss"] == legacy["epss"]
        assert stored.source_sha256 == hashlib.sha256(open(path, "rb").read()).hexdigest()
        stored.close()


def test_a_repeated_key_takes_its_last_value_as_json_loads_does(tmp_path):
    raw = (b'{"records":[{"id":"A"}],"nvd":{"X":1,"Y":2,"X":3},"kev":["K1"],'
           b'"records":[{"id":"B"},{"id":"C"}],"kev":["K2"]}')
    path = str(tmp_path / "dup.json")
    open(path, "wb").write(raw)
    legacy, stored = json.loads(raw), V.load(path).bundle
    assert list(stored) == list(legacy)
    assert list(stored["records"]) == legacy["records"] == [{"id": "B"}, {"id": "C"}]
    assert list(stored["nvd"].items()) == list(legacy["nvd"].items()) == [("X", 3), ("Y", 2)]
    assert stored["kev"] == ["K2"]
    assert stored["records"].osv_feed().query("Debian:12", "x") == []
    assert stored["records"].cve_index().get("A") is None


def test_a_view_is_not_copied(pair):
    _legacy_b, stored, _path = pair
    dup = copy.deepcopy(stored)
    assert dup["records"] is stored["records"] and dup["nvd"] is stored["nvd"]
    assert dup["epss"] == stored["epss"] and dup["epss"] is not stored["epss"]


# ── shapes the index does not hold: the caller parses the JSON whole ─────────────────────
@pytest.mark.parametrize("raw", [
    b'{"osv":[{"id":"A"}],"kev":[]}',                         # the alias key
    b'{"records":{"id":"A"}}',                                # records is not a list
    b'{"records":[{"id":"A"},7]}',                            # a record is not an object
    b'{"records":[{"id":"A","affected":[5]}]}',               # the in-memory index would raise
    b'{"records":[{"id":"A","aliases":5}]}',
    b'{"nvd":[1,2]}',
    b'[1,2,3]', b'"text"', b'null',
])
def test_an_unsupported_shape_is_refused_and_leaves_no_index(tmp_path, raw):
    path = str(tmp_path / "odd.json")
    open(path, "wb").write(raw)
    with pytest.raises(V.Unsupported):
        V.load(path)
    assert sorted(os.listdir(tmp_path)) == ["odd.json", "odd.json.index.sqlite.lock"]


@pytest.mark.parametrize("raw", [
    b'', b'{', b'{"records":[', b'{"records":[{"id":"A"},]}', b'{"records":[{"id":"A"}],}',
    b'{"records":[{"id":"A"}]} trailing', b'{"records":[{"id":"A"} {"id":"B"}]}',
    b'{"nvd":{"X":1,}}', b'{"nvd":{"X" 1}}', b'{"kev":[1,2', b'{"a":1 "b":2}', b'{1:2}',
    b'{"records":[{"id":"\xff"}]}', b'\xef\xbb\xbf{"records":[]}', b'{"a":tru}', b'{"a":01}',
])
def test_what_json_loads_refuses_is_refused(tmp_path, raw):
    with pytest.raises(Exception):
        json.loads(raw.decode("utf-8"))
    path = str(tmp_path / "bad.json")
    open(path, "wb").write(raw)
    with pytest.raises(Exception):
        V.load(path)
    assert not os.path.exists(V.index_path(path))
    assert not [n for n in os.listdir(tmp_path) if ".tmp-" in n]


# ── never a false clean: an index that cannot be vouched for is not read ─────────────────
def _built(tmp_path, **kw):
    path = _write(tmp_path, **kw)
    V.load(path).close()
    return path, V.index_path(path)


def _edit(index, *statements):
    conn = sqlite3.connect(index)
    for sql in statements:
        conn.execute(sql)
    conn.commit()
    conn.close()


def _refused(path, fragment):
    stored, why = V.open_index(path)
    assert stored is None and fragment in why, why


def test_a_truncated_index_is_refused_and_rebuilt(tmp_path):
    path, index = _built(tmp_path)
    whole = open(index, "rb").read()
    for cut in (0, 50, 100, 4096, len(whole) - 4096, len(whole) - 1):
        open(index, "wb").write(whole[:cut])
        _refused(path, "truncated or is not a database")
    open(index, "wb").write(b"not a database at all" * 500)
    _refused(path, "truncated or is not a database")
    stored = V.load(path)                                      # rebuilt from the JSON
    assert list(stored.bundle["records"]) == _bundle()["records"]
    stored.close()


def test_an_unfinished_index_is_refused(tmp_path):
    path, index = _built(tmp_path)
    _edit(index, "DELETE FROM meta WHERE key = 'complete'")
    _refused(path, "not finished")
    _edit(index, "DELETE FROM meta")
    _refused(path, "not finished")
    _edit(index, "DROP TABLE meta")
    _refused(path, "could not be read")


def test_an_index_of_another_schema_or_another_file_is_refused(tmp_path):
    path, index = _built(tmp_path)
    _edit(index, "UPDATE meta SET value = '999' WHERE key = 'schema'")
    _refused(path, "another schema")
    os.remove(index)
    V.load(path).close()
    smaller = dict(_bundle(), records=_bundle()["records"][:2])
    _write(tmp_path, bundle=smaller)                           # the operator replaced the JSON
    _refused(path, "another bundle file")
    stored = V.load(path)
    assert len(stored.bundle["records"]) == 2                  # never the old file's answers
    stored.close()
    _refused_sha = V.open_index(path, expect_sha256="0" * 64)
    assert _refused_sha[0] is None and "other bundle bytes" in _refused_sha[1]


def test_an_index_that_lost_rows_is_refused(tmp_path):
    path, index = _built(tmp_path)
    n = len(_bundle()["records"])
    _edit(index, f"DELETE FROM records WHERE seq >= {n - 3}")
    _refused(path, "does not hold the records")
    os.remove(index)
    V.load(path).close()
    _edit(index, "DELETE FROM records")                        # reads as empty: refused
    _refused(path, "does not hold the records")
    os.remove(index)
    V.load(path).close()
    _edit(index, "DELETE FROM nvd WHERE cve = 'CVE-2023-0001'")
    _refused(path, "does not hold the NVD entries")


def test_a_record_lost_after_opening_raises_and_is_never_no_advisory(tmp_path):
    """Damage the open check cannot see (a record gone from the middle): the query that
    needs it raises. It does not answer the advisories that are left."""
    path, index = _built(tmp_path)
    _edit(index, "DELETE FROM records WHERE seq = 1")          # DSA-2, a Debian:12 openssl one
    stored = V.load(path)
    feed = stored.bundle["records"].osv_feed()
    with pytest.raises(sqlite3.DatabaseError):
        feed.query("Debian:12", "openssl")
    with pytest.raises(sqlite3.DatabaseError):
        list(stored.bundle["records"])
    with pytest.raises(sqlite3.DatabaseError):
        b"".join(V.canonical_chunks(stored.bundle))
    stored.close()


def test_a_failed_build_leaves_no_index(tmp_path, monkeypatch):
    path = _write(tmp_path)

    def boom(self, meta):
        raise OSError("disk full")
    monkeypatch.setattr(V._Writer, "finish", boom)
    with pytest.raises(OSError):
        V.load(path)
    assert sorted(os.listdir(tmp_path)) == ["vulndb.json", "vulndb.json.index.sqlite.lock"]
    monkeypatch.undo()
    # a build that died without cleaning up: its temporary file is never read as the index
    stale = V.index_path(path) + ".tmp-1-deadbeef"
    open(stale, "wb").write(b"SQLite format 3\x00" + b"\x00" * 200)
    _refused(path, "no index yet")
    stored = V.load(path)
    assert len(stored.bundle["records"]) == len(_bundle()["records"])
    stored.close()


def test_a_bundle_replaced_during_the_build_is_not_indexed(tmp_path, monkeypatch):
    path = _write(tmp_path)
    monkeypatch.setattr(V._Writer, "begin_records", lambda self: os.utime(path, ns=(5, 5)))
    with pytest.raises(V.StaleSource):
        V.build_index(path)
    assert not os.path.exists(V.index_path(path))


# ── the refresher: warm start ────────────────────────────────────────────────────────────
def _status(r):
    st = r.status()
    st.pop("store")
    return st


def test_upgrade_from_json_builds_the_index_once(tmp_path):
    path = _write(tmp_path, form="pretty")                     # an operator's existing file
    assert not os.path.exists(V.index_path(path))
    r1 = R.VulnDbRefresher(out_path=path, fetcher=lambda *a, **k: None)
    assert r1.status()["store"] == {"mode": "indexed", "detail": V.index_path(path)}
    built = os.stat(V.index_path(path))
    assert open(path, "rb").read() == FORMS["pretty"](_bundle())      # the JSON is untouched
    r2 = R.VulnDbRefresher(out_path=path, fetcher=lambda *a, **k: None)
    again = os.stat(V.index_path(path))
    assert (again.st_ino, again.st_mtime_ns) == (built.st_ino, built.st_mtime_ns)
    assert r2.status() == r1.status() and r2.status()["has_signatures"] is True


@pytest.mark.parametrize("form", sorted(FORMS))
def test_the_warm_start_reports_what_the_whole_file_load_reports(tmp_path, monkeypatch, form):
    path = _write(tmp_path, form=form)
    indexed = R.VulnDbRefresher(out_path=path)

    def refuse(*a, **k):
        raise OSError("read-only volume")
    monkeypatch.setattr(V, "load", refuse)
    memory = R.VulnDbRefresher(out_path=path)
    assert memory.status()["store"]["mode"] == "memory"
    assert "read-only volume" in memory.status()["store"]["detail"]
    assert _status(indexed) == _status(memory)
    assert indexed.status()["record_count"] == len(_bundle()["records"])
    assert indexed.status()["feed_sha256"] == hashlib.sha256(open(path, "rb").read()).hexdigest()
    assert {f["key"]: f["record_count"] for f in indexed.status()["feeds"]} == \
        {"kev": 2, "epss": 3, "nvd": 3, "cwe": 2, "osv": len(_bundle()["records"])}
    assert isinstance(memory.bundle_callable()["records"], list)
    assert memory.bundle_callable()["records"] == indexed.bundle_callable()["records"]


@pytest.mark.parametrize("damage", ["truncate", "unfinish", "garbage", "lost-rows"])
def test_a_damaged_index_never_starts_the_hub_empty(tmp_path, monkeypatch, damage):
    """The rule-2 case: whatever is wrong with the index, the hub starts with the signatures
    the JSON holds. With the volume writable it rebuilds; with it read-only it parses the
    JSON whole. In neither case does it hold an empty bundle."""
    path, index = _built(tmp_path)
    whole = open(index, "rb").read()
    n = len(_bundle()["records"])

    def harm():
        if damage == "truncate":
            open(index, "wb").write(whole[:len(whole) // 2])
        elif damage == "garbage":
            open(index, "wb").write(os.urandom(8192))
        elif damage == "unfinish":
            open(index, "wb").write(whole)
            _edit(index, "DELETE FROM meta WHERE key = 'complete'")
        else:
            open(index, "wb").write(whole)
            _edit(index, "DELETE FROM records WHERE seq > 2")
    harm()
    rebuilt = R.VulnDbRefresher(out_path=path)
    assert rebuilt.status()["store"]["mode"] == "indexed"
    assert rebuilt.status()["record_count"] == n and rebuilt.status()["last_error"] is None
    assert list(rebuilt.bundle_callable()["records"]) == _bundle()["records"]

    harm()

    def cannot_build(*a, **k):
        raise OSError("read-only file system")
    monkeypatch.setattr(V, "build_index", cannot_build)
    whole_file = R.VulnDbRefresher(out_path=path)
    st = whole_file.status()
    assert st["store"]["mode"] == "memory" and "read-only file system" in st["store"]["detail"]
    assert st["has_signatures"] is True and st["record_count"] == n
    assert whole_file.bundle_callable() == _bundle()


@pytest.mark.parametrize("raw", [b'{"osv":[{"id":"A"}],"kev":["K"]}', b'{"records":[1,2]}'])
def test_a_shape_the_index_does_not_hold_loads_as_before(tmp_path, raw):
    path = str(tmp_path / "v.json")
    open(path, "wb").write(raw)
    r = R.VulnDbRefresher(out_path=path)
    assert r.bundle_callable() == json.loads(raw)
    assert r.status()["store"]["mode"] == "memory" and "Unsupported" in r.status()["store"]["detail"]
    assert r.status()["last_error"] is None
    assert not os.path.exists(V.index_path(path))


def test_a_feed_that_cannot_be_read_holds_no_signatures(tmp_path):
    """The state the hub already had for "no signatures held" is kept: nothing is held, the
    status says so and says why, and no index is left to be read as an empty bundle."""
    path = str(tmp_path / "v.json")
    open(path, "wb").write(b'{"records":[{"id":"A"},')         # a half-written feed
    r = R.VulnDbRefresher(out_path=path)
    st = r.status()
    assert r.bundle_callable() is None and st["has_signatures"] is False
    assert st["last_error"].startswith("could not load persisted feed:") and st["store"] is None
    assert st["record_count"] == 0 and not os.path.exists(V.index_path(path))
    open(path, "wb").write(b'[1,2]')                           # not a bundle
    r = R.VulnDbRefresher(out_path=path)
    assert r.bundle_callable() is None and r.status()["last_error"] is None
    assert gcp_osvuln.feed_from_bundle(r.bundle_callable) is None      # "no bundle", not clean


def test_a_hub_that_verifies_its_feed_does_not_use_the_index(tmp_path):
    """R-35: the signature covers the JSON bytes. A file derived from them is not signed, so
    a verifying hub keeps the feed it verified in memory and writes no index."""
    from engine import aws_ed25519
    seed = "11" * 32
    pub = aws_ed25519.publickey(bytes.fromhex(seed)).hex()
    path = _write(tmp_path)
    open(path + ".sig", "w").write(aws_ed25519.sign(bytes.fromhex(seed),
                                                    open(path, "rb").read()).hex())
    V.load(path).close()                                       # an index somebody left there
    _edit(V.index_path(path), "DELETE FROM by_name")           # ...and tampered with
    r = R.VulnDbRefresher(out_path=path, pubkey=pub)
    st = r.status()
    assert st["signed"] is True and st["store"]["mode"] == "memory"
    assert "pinned key" in st["store"]["detail"]
    assert isinstance(r.bundle_callable()["records"], list)
    feed = S.OSVFeed.from_records(r.bundle_callable()["records"])
    assert len(feed.query("Debian:12", "openssl")) == 2        # the verified feed, not the index
    signer = R.VulnDbRefresher(out_path=path, sign_key_hex=seed, fetcher=_fetcher())
    signer.refresh()
    assert signer.status()["signed"] is True and signer.status()["store"]["mode"] == "memory"
    assert isinstance(signer.bundle_callable()["records"], list)


# ── the refresher: refresh ───────────────────────────────────────────────────────────────
def _fetcher(kev=("CVE-2023-0004",)):
    """Honours ``only``; a full fetch returns the fixture bundle, a single-feed fetch returns
    that feed alone."""
    def fetch(sources=None, ecosystems=None, *, only=None, now=None):
        want = {f.lower() for f in only} if only else {"osv", "epss", "kev", "nvd", "cwe"}
        b = _bundle()
        feed = {"records": b["records"] if "osv" in want else [],
                "epss": b["epss"] if "epss" in want else {},
                "kev": sorted(kev) if "kev" in want else [], "exploits": [],
                "nvd": b["nvd"] if "nvd" in want else {},
                "cwe": b["cwe"] if "cwe" in want else {}}
        manifest = {"format_version": 1, "fetched_at_epoch": int((now or (lambda: 1))()),
                    "record_count": len(feed["records"]), "epss_count": len(feed["epss"]),
                    "kev_count": len(feed["kev"]), "nvd_count": len(feed["nvd"]),
                    "cwe_count": len(feed["cwe"]),
                    "sources": [{"name": n, "ok": True, "detail": "", "bytes": 1}
                                for n in sorted(want)],
                    "any_source_failed": False}
        return VF.FetchResult(feed=feed, manifest=manifest, sources=[])
    return fetch


def _expected(kev):
    b = _bundle()
    return {"records": b["records"], "epss": b["epss"], "kev": sorted(kev), "exploits": [],
            "nvd": b["nvd"], "cwe": b["cwe"]}


def test_a_refresh_persists_the_same_bytes_and_then_holds_the_feed_through_the_index(tmp_path):
    path = str(tmp_path / "v.json")
    r = R.VulnDbRefresher(out_path=path, fetcher=_fetcher(), clock=lambda: 100)
    memory = R.VulnDbRefresher(fetcher=_fetcher(), clock=lambda: 100)      # no persistence
    st, st_memory = r.refresh(), memory.refresh()
    want = _canonical(_expected(["CVE-2023-0004"]))
    assert open(path, "rb").read() == want
    assert st["feed_sha256"] == st_memory["feed_sha256"] == hashlib.sha256(want).hexdigest()
    assert st["store"] == {"mode": "indexed", "detail": V.index_path(path)}
    assert st_memory["store"]["mode"] == "memory"
    held = r.bundle_callable()
    assert isinstance(held["records"], V.StoredRecords) and held["records"].canonical
    assert list(held["records"]) == memory.bundle_callable()["records"]
    assert dict(held["nvd"].items()) == memory.bundle_callable()["nvd"]
    for key in ("record_count", "epss_count", "kev_count", "feeds", "fetched_at_epoch"):
        assert st[key] == st_memory[key], key

    # a single-feed refresh over the indexed feed: the records are written from the index
    assert r.refresh(only={"kev"})["store"]["mode"] == "indexed"
    r_kev = R.VulnDbRefresher(out_path=path, fetcher=_fetcher(kev=("CVE-2023-0001", "CVE-X")))
    st2 = r_kev.refresh(only={"kev"})
    want2 = _canonical(_expected(["CVE-2023-0001", "CVE-X"]))
    assert open(path, "rb").read() == want2
    assert st2["feed_sha256"] == hashlib.sha256(want2).hexdigest()
    assert st2["store"]["mode"] == "indexed" and st2["record_count"] == len(_bundle()["records"])
    assert r_kev.bundle_callable()["kev"] == ["CVE-2023-0001", "CVE-X"]
    assert list(r_kev.bundle_callable()["records"]) == _bundle()["records"]
    # the next start reads the same feed from the same index
    r3 = R.VulnDbRefresher(out_path=path)
    assert r3.status()["feed_sha256"] == st2["feed_sha256"]
    assert r3.bundle_callable()["records"].canonical is True


def test_a_refresh_whose_index_cannot_be_built_keeps_the_feed_in_memory(tmp_path, monkeypatch):
    path = str(tmp_path / "v.json")
    r = R.VulnDbRefresher(out_path=path, fetcher=_fetcher())

    def cannot(*a, **k):
        raise OSError("no space left on device")
    monkeypatch.setattr(V, "build_index", cannot)
    st = r.refresh()
    assert st["store"]["mode"] == "memory" and "no space left" in st["store"]["detail"]
    assert st["record_count"] == len(_bundle()["records"]) and st["last_error"] is None
    assert r.bundle_callable()["records"] == _bundle()["records"]
    assert open(path, "rb").read() == _canonical(_expected(["CVE-2023-0004"]))


def test_the_service_reads_a_refreshed_feed_through_the_index(tmp_path):
    from test_cnapp_service import _svc
    path = str(tmp_path / "v.json")
    r = R.VulnDbRefresher(out_path=path, fetcher=_fetcher())
    svc, _reg = _svc(vulndb_refresher=r)
    assert svc._vuln_bundle()["records"] == []
    svc.vulndb_refresh(triggered_by="alice")
    bundle = svc._vuln_bundle()
    assert isinstance(bundle["records"], V.StoredRecords)
    feed = svc._osv_feed(bundle)
    assert isinstance(feed, V.StoredOSVFeed) and svc._osv_feed(svc._vuln_bundle()) is feed
    assert [x["id"] for x in feed.query("Debian:12", "openssl")] == ["DSA-1", "DSA-2"]
    assert [x["id"] for x in svc._osv_by_cve(bundle).get("CVE-2023-0001")][0] == "DSA-1"
    assert bundle["kev"] == {"CVE-2023-0004"} and bundle["cwe"]["CWE-79"]
    svc.vulndb_refresh(triggered_by="alice", feed="kev")       # the index is replaced
    assert svc._osv_feed(svc._vuln_bundle()) is not feed
    assert len(svc._osv_feed(svc._vuln_bundle()).query("Debian:12", "openssl")) == 2


# ── a shared volume: readers while the writer replaces the bundle ────────────────────────
def test_readers_keep_answering_while_the_bundle_and_index_are_replaced(tmp_path):
    path = _write(tmp_path)
    old = V.load(path)
    feed = old.bundle["records"].osv_feed()
    want = S.OSVFeed.from_records(_bundle()["records"])
    errors, done, counts = [], threading.Event(), [0] * 6

    def reader(i):
        try:
            while not done.is_set():
                for eco, name, purl in QUERIES:
                    assert feed.query(eco, name, purl) == want.query(eco, name, purl)
                assert len(list(old.bundle["records"])) == len(_bundle()["records"])
                assert old.bundle["nvd"].get("CVE-2023-0002")["cvss_base"] == 9.8
                counts[i] += 1
        except Exception as e:                                # noqa: BLE001
            errors.append(repr(e))

    threads = [threading.Thread(target=reader, args=(i,)) for i in range(len(counts))]
    for t in threads:
        t.start()
    try:
        for n in range(1, 9):                                 # the writer: 8 replacements
            smaller = dict(_bundle(), records=_bundle()["records"][:n], kev=[f"CVE-{n}"])
            tmp = path + ".tmp"
            open(tmp, "wb").write(_canonical(smaller))
            os.replace(tmp, path)
            fresh = V.load(path)                              # rebuilds, renames over the old
            assert len(fresh.bundle["records"]) == n and fresh.bundle["kev"] == [f"CVE-{n}"]
            fresh.close()
    finally:
        done.set()
        for t in threads:
            t.join()
    assert errors == [] and all(c > 0 for c in counts)
    assert len(old.bundle["records"]) == len(_bundle()["records"])     # still the old file
    old.close()


_CHILD = """
import json, sys
sys.path.insert(0, sys.argv[1])
from engine import cnapp_vulnstore as V
stored = V.load(sys.argv[2])
feed = stored.bundle["records"].osv_feed()
print(json.dumps({"records": len(stored.bundle["records"]),
                  "openssl": [r["id"] for r in feed.query("Debian:12", "openssl")],
                  "sha": stored.source_sha256}))
"""


def test_processes_that_start_together_build_one_index_and_agree(tmp_path):
    """The hub and a worker start on one volume with no index yet (the upgrade)."""
    big = dict(_bundle())
    big["records"] = [dict(r, n=i) for i in range(300) for r in _bundle()["records"]]
    path = _write(tmp_path, bundle=big)
    procs = [subprocess.Popen([sys.executable, "-c", _CHILD, ROOT, path],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for _ in range(4)]
    outs = [p.communicate(timeout=120) for p in procs]
    assert [p.returncode for p in procs] == [0] * 4, [e for _o, e in outs]
    answers = [json.loads(o) for o, _e in outs]
    assert all(a == answers[0] for a in answers)
    assert answers[0]["records"] == len(big["records"])
    assert len(answers[0]["openssl"]) == 600
    assert answers[0]["sha"] == hashlib.sha256(open(path, "rb").read()).hexdigest()
    left = sorted(os.listdir(tmp_path))
    assert left == ["vulndb.json", "vulndb.json.index.sqlite", "vulndb.json.index.sqlite.lock"]


def test_a_large_result_is_kept_once_and_small_ones_stay_within_the_budget(tmp_path):
    path = _write(tmp_path)
    stored = V.load(path)
    store = stored._store
    feed = stored.bundle["records"].osv_feed()
    first = feed.query("Debian:12", "openssl")
    assert feed.query("Debian:12", "openssl")[0] is first[0]          # parsed once
    assert store._cached <= store.cache_chars and not store._large
    store.cache_chars = 64                                            # every result is "large"
    store._cache.clear()
    store._cached = 0
    big = feed.query("Debian:12", "openssl")
    assert set(store._large) == {0, 1} and feed.query("Debian:12", "openssl")[0] is big[0]
    feed.query("PyPI", "zope-interface")                              # replaces the kept set
    assert set(store._large) == {2}
    assert feed.query("Debian:12", "openssl") == first                # still the same answer
    stored.close()


# ── Windows: an index a reader holds open cannot be renamed over ─────────────────────────
def test_the_candidates_are_the_newest_generation_first_then_the_index(tmp_path):
    path = str(tmp_path / "v.json")
    final = V.index_path(path)
    for name in (final, final + ".g2", final + ".g10", final + ".gx", final + ".lock"):
        open(name, "wb").close()
    assert V.index_candidates(path) == [final + ".g10", final + ".g2", final]


def test_a_held_index_is_renamed_over_on_posix_and_published_beside_it_on_windows(tmp_path):
    path = _write(tmp_path)
    old = V.load(path)                                       # a reader holds the index open
    smaller = dict(_bundle(), records=_bundle()["records"][:1])
    tmp = path + ".tmp"
    open(tmp, "wb").write(_canonical(smaller))
    os.replace(tmp, path)
    fresh = V.load(path)
    assert len(fresh.bundle["records"]) == 1
    assert len(old.bundle["records"]) == len(_bundle()["records"])     # still its own file
    if os.name == "nt":
        assert fresh.path == V.index_path(path) + ".g1"
    else:
        assert fresh.path == V.index_path(path)
        assert not any(".g" in n.rsplit("sqlite", 1)[-1] for n in os.listdir(tmp_path))
    old.close()
    fresh.close()
    # the next build, with no reader left, prunes every superseded file
    open(tmp, "wb").write(_canonical(_bundle()))
    os.replace(tmp, path)
    again = V.load(path)
    names = sorted(n for n in os.listdir(tmp_path) if ".index.sqlite" in n and not n.endswith(".lock"))
    assert names == [os.path.basename(again.path)]
    again.close()
