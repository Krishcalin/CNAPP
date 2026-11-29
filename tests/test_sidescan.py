"""Unit tests for aws_sidescan — the pure agentless CWPP core.

Heaviest coverage on the three ecosystem-correct version comparators (semver is
wrong for all three — this is where correctness lives), then inventory parsers,
the OSV matcher + affected-range evaluation, secrets, and the HAS_VULN edge shape
(which must be 1:1 with aws_live_scanner._check_vuln so aws_correlate is unchanged).
"""
import os
import struct
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_sidescan as ss
from engine.aws_graph import SecurityGraph


# ── dpkg version comparison ──────────────────────────────────────────────────
@pytest.mark.parametrize("a,b,exp", [
    ("1.0", "1.0", 0),
    ("2.0", "1.0", 1),
    ("1.0", "2.0", -1),
    ("1.0-1", "1.0-2", -1),
    ("1.0-2", "1.0-1", 1),
    ("1.0~rc1", "1.0", -1),          # tilde is pre-release
    ("1.0", "1.0~rc1", 1),
    ("1.0~~", "1.0~", -1),
    ("1:1.0", "2.0", 1),             # epoch dominates
    ("1.0-1ubuntu1", "1.0-1", 1),    # revision suffix
    ("2.3.4-1", "2.3.4-1", 0),
    ("1.0.0", "1.0", 1),
    ("0:1.2-3", "1.2-3", 0),         # explicit epoch 0 == none
])
def test_dpkg_vercmp(a, b, exp):
    assert ss.dpkg_vercmp(a, b) == exp


# ── rpm version comparison ───────────────────────────────────────────────────
@pytest.mark.parametrize("a,b,exp", [
    ("1.0", "1.0", 0),
    ("1.0", "1.1", -1),
    ("1.1", "1.0", 1),
    ("1.0.1", "1.0", 1),
    ("1.0~beta", "1.0", -1),         # tilde pre-release
    ("1.0", "1.0^20240101", -1),     # caret post-release
    ("1.a", "1.1", -1),              # numeric segment outranks alpha
    ("1.0-1.el9", "1.0-2.el9", -1),  # release
    ("2.el9", "10.el9", -1),         # numeric release, longer wins
    ("1.01", "1.1", 0),              # leading zeros stripped
])
def test_rpm_vercmp_str(a, b, exp):
    assert ss.rpm_vercmp_str(a, b) == exp


def test_rpm_evr_epoch():
    assert ss.rpm_vercmp(ss.EVR(1, "1.0", "1"), ss.EVR(0, "2.0", "1")) == 1
    assert ss.rpm_vercmp(ss.EVR(0, "1.0", "1"), ss.EVR(0, "1.0", "1")) == 0


def test_rpm_backport_release_ordering():
    # openssl-1.0.2k-19.el7_9 vs -16.el7_9 -> the backported higher release is newer
    assert ss.rpm_vercmp_str("1.0.2k-19.el7_9", "1.0.2k-16.el7_9") == 1


# ── regression (adversarial rank 1, HIGH): a digit terminates the non-digit
# part in dpkg comparison (weight 0), sorting BELOW letters. Getting this wrong
# inverts ordering at any aligned digit-vs-letter slot and silently judges a
# vulnerable package as not-affected (missed CVE). ─────────────────────────────
@pytest.mark.parametrize("a,b,exp", [
    ("1", "a", -1),                        # digit(0) < letter -> "1" < "a"
    ("1.0.a", "1.0.1", 1),                 # letter(97) > digit-start(0)
    ("2.4.0~20240101", "2.4.0~rc1", -1),   # snapshot digits sort below rc letters
    ("1.1.1", "1.1.1a", -1),               # trailing letter is newer
    ("1.1.1n", "1.1.1", 1),
])
def test_dpkg_vercmp_digit_terminates_nondigit_part(a, b, exp):
    assert ss.dpkg_vercmp(a, b) == exp


def test_version_affected_snapshot_before_rc_is_vulnerable():
    # a git-snapshot pre-release ('~20240101') is BEFORE '~rc1', so an install at
    # the snapshot is still affected by a CVE fixed at ~rc1 — must not be a FN.
    ev = [{"introduced": "0"}, {"fixed": "2.4.0~rc1"}]
    assert ss.version_affected("2.4.0~20240101", ev, ss.dpkg_vercmp) == (True, "2.4.0~rc1")


def test_match_vulns_catches_snapshot_before_rc():
    osr = ss.parse_os_release(b"ID=debian\nVERSION_ID=12\n")
    pkg = ss.Package(name="foo", version="2.4.0~20240101", arch="amd64", source="foo",
                     source_version="2.4.0~20240101", ecosystem="Debian:12",
                     purl="pkg:deb/debian/foo@2.4.0~20240101", origin="dpkg")
    feed = ss.OSVFeed.from_records([_osv("CVE-2024-7777", "Debian:12", "foo", "0", "2.4.0~rc1")])
    matches = ss.match_vulns([pkg], feed, {}, set())
    assert [m.cve for m in matches] == ["CVE-2024-7777"]


# ── apk version comparison ───────────────────────────────────────────────────
@pytest.mark.parametrize("a,b,exp", [
    ("1.0", "1.0", 0),
    ("1.0", "1.0.1", -1),
    ("1.2.3-r0", "1.2.3-r1", -1),
    ("1.2.3-r2", "1.2.3-r1", 1),
    ("1.2.3_alpha1", "1.2.3", -1),   # pre-release suffix
    ("1.2.3_rc1", "1.2.3", -1),
    ("1.2.3", "1.2.3_p1", -1),       # _p is post-release
    ("1.2.3a", "1.2.3", 1),          # trailing letter
    ("1.2.3_alpha1", "1.2.3_beta1", -1),
])
def test_apk_vercmp(a, b, exp):
    assert ss.apk_vercmp(a, b) == exp


def test_cmp_for_dispatch():
    assert ss.cmp_for("dpkg") is ss.dpkg_vercmp
    assert ss.cmp_for("apk") is ss.apk_vercmp
    assert ss.cmp_for("rpm")("1.0", "1.1") == -1


# ── os-release + ecosystem ───────────────────────────────────────────────────
def test_os_release_ubuntu():
    data = b'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\n'
    osr = ss.parse_os_release(data)
    assert osr.id == "ubuntu" and osr.ecosystem == "Ubuntu:22.04" and osr.pkgmgr == "dpkg"


def test_os_release_debian_major_only():
    osr = ss.parse_os_release(b'ID=debian\nVERSION_ID="12"\n')
    assert osr.ecosystem == "Debian:12" and osr.pkgmgr == "dpkg"


def test_os_release_alpine():
    osr = ss.parse_os_release(b"ID=alpine\nVERSION_ID=3.19.1\n")
    assert osr.ecosystem == "Alpine:v3.19" and osr.pkgmgr == "apk"


def test_os_release_none_without_id():
    assert ss.parse_os_release(b"NAME=foo\n") is None


# ── inventory parsers ────────────────────────────────────────────────────────
DPKG = b"""Package: openssl
Status: install ok installed
Version: 3.0.2-0ubuntu1.10
Architecture: amd64
Source: openssl (3.0.2-0ubuntu1.10)

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0

Package: bash
Status: install ok installed
Version: 5.1-6ubuntu1
Architecture: amd64
"""


def test_parse_dpkg_status_keeps_only_installed():
    osr = ss.parse_os_release(b"ID=ubuntu\nVERSION_ID=22.04\n")
    pkgs = ss.parse_dpkg_status(DPKG, osr)
    names = {p.name for p in pkgs}
    assert names == {"openssl", "bash"}            # deinstalled dropped
    o = next(p for p in pkgs if p.name == "openssl")
    assert o.source == "openssl" and o.version == "3.0.2-0ubuntu1.10" and o.origin == "dpkg"


def test_parse_apk_installed():
    osr = ss.parse_os_release(b"ID=alpine\nVERSION_ID=3.19\n")
    data = b"P:musl\nV:1.2.4-r2\nA:x86_64\no:musl\n\nP:busybox\nV:1.36.1-r5\nA:x86_64\no:busybox\n"
    pkgs = ss.parse_apk_installed(data, osr)
    assert {p.name for p in pkgs} == {"musl", "busybox"}
    assert next(p for p in pkgs if p.name == "musl").version == "1.2.4-r2"


def test_parse_rpm_manifest():
    osr = ss.parse_os_release(b"ID=rocky\nVERSION_ID=9.3\n")
    text = b"openssl\t1\t3.0.7\t18.el9_2\tx86_64\topenssl-3.0.7-18.el9_2.src.rpm\n"
    pkgs = ss.parse_rpm_manifest(text, osr)
    assert len(pkgs) == 1
    assert pkgs[0].name == "openssl" and pkgs[0].version == "1:3.0.7-18.el9_2"
    assert pkgs[0].source == "openssl" and pkgs[0].origin == "rpm"


# ── rpm header blob (pure struct) ────────────────────────────────────────────
def _build_rpm_blob(tags):
    """tags: list of (tag, type, value). type 6=string, 4=int32."""
    store = b""
    index = b""
    for tag, typ, val in tags:
        offset = len(store)
        if typ == 6:
            store += val.encode() + b"\x00"
        elif typ == 4:
            store += struct.pack(">I", val)
        index += struct.pack(">IIii", tag, typ, offset, 1)
    hdr = struct.pack(">II", len(tags), len(store)) + index + store
    return ss._RPM_MAGIC + b"\x00\x00\x00\x00" + hdr


def test_parse_rpm_header_blob():
    blob = _build_rpm_blob([
        (1000, 6, "openssl"), (1001, 6, "3.0.7"), (1002, 6, "18.el9"),
        (1003, 4, 1), (1022, 6, "x86_64"), (1044, 6, "openssl-3.0.7-18.el9.src.rpm"),
    ])
    h = ss.parse_rpm_header_blob(blob)
    assert h.name == "openssl" and h.version == "3.0.7" and h.release == "18.el9"
    assert h.epoch == 1 and h.arch == "x86_64"


def test_parse_rpmdb_sqlite_rejects_bdb():
    osr = ss.parse_os_release(b"ID=centos\nVERSION_ID=7\n")
    with pytest.raises(ss.Unsupported):
        ss.parse_rpmdb_sqlite(b"\x00\x01\x02not-sqlite", osr)


# ── OSV matcher + affected ranges ────────────────────────────────────────────
def _osv(cve, eco, name, introduced, fixed, severity="HIGH"):
    return {
        "id": cve, "aliases": [cve],
        "affected": [{
            "package": {"ecosystem": eco, "name": name},
            "ranges": [{"type": "ECOSYSTEM",
                        "events": [{"introduced": introduced}, {"fixed": fixed}]}],
            "database_specific": {"severity": severity},
        }],
        "severity": [{"type": "CVSS_V3", "score": "7.5"}],
    }


def test_version_affected_basic():
    ev = [{"introduced": "0"}, {"fixed": "1.2.3-1"}]
    assert ss.version_affected("1.2.0-1", ev, ss.dpkg_vercmp) == (True, "1.2.3-1")
    assert ss.version_affected("1.2.3-1", ev, ss.dpkg_vercmp) == (False, None)
    assert ss.version_affected("1.3.0", ev, ss.dpkg_vercmp) == (False, None)


def test_match_vulns_affected():
    osr = ss.parse_os_release(b"ID=ubuntu\nVERSION_ID=22.04\n")
    inv = ss.parse_dpkg_status(DPKG, osr)
    feed = ss.OSVFeed.from_records([
        _osv("CVE-2024-0001", "Ubuntu:22.04", "openssl", "0", "3.0.2-0ubuntu1.15"),
    ])
    matches = ss.match_vulns(inv, feed, {"CVE-2024-0001": 0.9}, {"CVE-2024-0001"})
    assert len(matches) == 1
    m = matches[0]
    assert m.cve == "CVE-2024-0001" and m.package == "openssl"
    assert m.fixed_version == "3.0.2-0ubuntu1.15" and m.kev is True
    assert m.epss == 0.9 and m.severity == "HIGH"


def test_match_vulns_nvd_cvss_fallback():
    """An OSV record with no CVSS of its own takes a base score from the NVD enrichment feed,
    and the severity band follows it (an NVD-only CVSS is no longer shown as the default MEDIUM)."""
    rec = {"id": "CVE-2024-9999", "aliases": ["CVE-2024-9999"],
           "affected": [{"package": {"ecosystem": "Ubuntu:22.04", "name": "openssl"},
                         "ranges": [{"type": "ECOSYSTEM",
                                     "events": [{"introduced": "0"}, {"fixed": "9.9"}]}]}]}
    osr = ss.parse_os_release(b"ID=ubuntu\nVERSION_ID=22.04\n")
    inv = ss.parse_dpkg_status(DPKG, osr)
    feed = ss.OSVFeed.from_records([rec])
    plain = ss.match_vulns(inv, feed, {}, set())[0]
    assert plain.cvss_base is None and plain.severity == "MEDIUM"   # record carries no score
    nvd = {"CVE-2024-9999": {"cvss_base": 9.8, "cwe": ["CWE-89"], "description": "x"}}
    m = ss.match_vulns(inv, feed, {}, set(), nvd=nvd)[0]
    assert m.cvss_base == 9.8 and m.severity == "CRITICAL"          # filled from NVD


def test_match_vulns_not_affected_when_patched():
    osr = ss.parse_os_release(b"ID=ubuntu\nVERSION_ID=22.04\n")
    inv = ss.parse_dpkg_status(DPKG, osr)
    feed = ss.OSVFeed.from_records([
        _osv("CVE-2024-0002", "Ubuntu:22.04", "openssl", "0", "3.0.2-0ubuntu1.5"),
    ])
    # installed 3.0.2-0ubuntu1.10 >= fixed 3.0.2-0ubuntu1.5 -> not affected
    assert ss.match_vulns(inv, feed, {}, set()) == []


def test_match_vulns_matches_real_osv_ubuntu_ecosystem_string():
    """C4 regression: the real OSV feed publishes 'Ubuntu:22.04:LTS', but os-release
    yields 'Ubuntu:22.04'. Byte-exact matching returned ZERO CVEs for Ubuntu hosts
    (and RHEL/SUSE) while the suite stayed green because its own fixtures used the
    code's string on both sides. The canonical key must match the real feed string
    while keeping other releases distinct."""
    osr = ss.parse_os_release(b"ID=ubuntu\nVERSION_ID=22.04\n")
    inv = ss.parse_dpkg_status(DPKG, osr)
    feed = ss.OSVFeed.from_records([
        _osv("CVE-2024-0001", "Ubuntu:22.04:LTS", "openssl", "0", "3.0.2-0ubuntu1.15"),
    ])
    assert [m.cve for m in ss.match_vulns(inv, feed, {}, set())] == ["CVE-2024-0001"], \
        "real-world OSV 'Ubuntu:22.04:LTS' must match a 22.04 host"
    # a DIFFERENT release must NOT match (no cross-release false positive)
    other = ss.OSVFeed.from_records([
        _osv("CVE-2024-0003", "Ubuntu:20.04:LTS", "openssl", "0", "3.0.2-0ubuntu1.15"),
    ])
    assert ss.match_vulns(inv, other, {}, set()) == []


def test_eco_key_canonicalises_real_osv_variants():
    """Unit coverage for _eco_key across the feed's real OS-ecosystem forms."""
    k = ss._eco_key
    # same distro + release, different feed suffix/variant -> MATCH
    assert k("Ubuntu:22.04") == k("Ubuntu:22.04:LTS") == k("Ubuntu:Pro:22.04:LTS")
    assert k("Red Hat:9") == k("Red Hat:rhel_eus:9.2::appstream")
    assert k("openSUSE:Leap:15.4") == k("openSUSE:Leap 15.4")
    # different release -> DISTINCT (no cross-release false positive)
    assert k("Ubuntu:22.04") != k("Ubuntu:20.04:LTS")
    assert k("Red Hat:8") != k("Red Hat:rhel_eus:9.2::appstream")
    # suffix-free distros that already matched keep matching
    assert k("Debian:12") == k("Debian:12") and k("Alpine:v3.18") == k("Alpine:v3.18")
    # language ecosystems reduce to family, behaviour unchanged
    assert k("PyPI") == "pypi" and k("npm") == "npm" and k("crates.io") == "crates.io"


def test_an_affected_entry_with_no_ecosystem_never_matches():
    """Review R-07 follow-up: canonicalising both sides to "" must not turn an entry
    with no ecosystem into a match for a package with none (a name-only match)."""
    rec = _osv("CVE-2024-0009", "", "openssl", "0", "9.9.9")
    pkg = ss.Package(name="openssl", version="1.0.0", arch="amd64", source="openssl",
                     source_version="1.0.0", ecosystem="", purl="", origin="dpkg")
    assert ss._record_affects(rec, pkg, ss.dpkg_vercmp)[0] is False


def test_match_vulns_dedup_source_binary():
    osr = ss.parse_os_release(b"ID=ubuntu\nVERSION_ID=22.04\n")
    inv = ss.parse_dpkg_status(DPKG, osr)
    # a record that matches both the binary name and (hypothetically) source
    feed = ss.OSVFeed.from_records([
        _osv("CVE-2024-0003", "Ubuntu:22.04", "openssl", "0", "9.9.9"),
    ])
    matches = ss.match_vulns(inv, feed, {}, set())
    assert len([m for m in matches if m.cve == "CVE-2024-0003"]) == 1


# ── secrets ──────────────────────────────────────────────────────────────────
def test_scan_secrets_path_and_content():
    ext = ss.DictExtractor({
        "/root/.ssh/id_rsa": b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n",
        "/root/.ssh/id_rsa.pub": b"ssh-rsa AAAA...",
        "/home/app/.env": b"AWS_SECRET=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
        "/etc/app.conf": b"aws_key=AKIA1234567890ABCDEF\n",
    })
    findings = ss.scan_secrets(ext, roots=("/root", "/home", "/etc"))
    kinds = {f.kind for f in findings}
    assert "ssh-private-key" in kinds        # id_rsa flagged
    assert "private-key" in kinds            # BEGIN ... PRIVATE KEY content
    assert "aws-access-key" in kinds
    # .pub must NOT be flagged as a private key path
    assert not any(f.path.endswith(".pub") and f.kind == "ssh-private-key" for f in findings)
    # only a preview is stored, never the full secret
    ak = next(f for f in findings if f.kind == "aws-access-key")
    assert "…" in ak.match_preview and "1234567890" not in ak.match_preview


def test_scan_secrets_denylists_example_keys():
    ext = ss.DictExtractor({"/etc/x": b"AKIAIOSFODNN7EXAMPLE\n"})
    assert ss.scan_secrets(ext, roots=("/etc",)) == []


def test_shannon_entropy():
    assert ss.shannon_entropy("aaaa") == 0.0
    assert ss.shannon_entropy("abcd") == 2.0


# ── HAS_VULN edge shape (must feed aws_correlate unchanged) ───────────────────
def test_emit_vuln_edges_shape_matches_inspector():
    from engine import aws_deepplane
    g = SecurityGraph()
    m = ss.EnrichedMatch(cve="CVE-2024-0009", osv_id="CVE-2024-0009", package="openssl",
                         installed_version="3.0.2-0ubuntu1.10", fixed_version="3.0.2-0ubuntu1.15",
                         severity="CRITICAL", cvss_base=9.8, epss=0.94, kev=True,
                         exploit_available="YES", ecosystem="Ubuntu:22.04")
    n = ss.emit_vuln_edges(g, "arn:aws:ec2:eu-west-1:1:instance/i-1", "i-1", [m], "snap-1")
    assert n == 1
    edges = list(g.edges("HAS_VULN"))
    assert len(edges) == 1
    props = edges[0]["props"]
    for k in ("cve", "severity", "epss", "kev", "exploit_available", "fix_available", "finding_arn"):
        assert k in props
    # the vuln node must be exploitable per the injected predicate correlate uses
    vnode = g.node("CVE-2024-0009")["props"]
    assert aws_deepplane.is_exploitable(vnode) is True
    # instance node kind MUST be EC2Instance (or correlate skips it)
    assert g.node("arn:aws:ec2:eu-west-1:1:instance/i-1")["kind"] == "EC2Instance"


def test_emit_vuln_edges_merge_idempotent():
    g = SecurityGraph()
    m = ss.EnrichedMatch(cve="CVE-2024-0010", osv_id="x", package="p", installed_version="1",
                         fixed_version=None, severity="HIGH", cvss_base=7.0, epss=0.1,
                         kev=False, exploit_available=None, ecosystem="Ubuntu:22.04")
    ss.emit_vuln_edges(g, "arn:i-2", "i-2", [m])
    ss.emit_vuln_edges(g, "arn:i-2", "i-2", [m])       # re-scan converges
    assert len(list(g.edges("HAS_VULN"))) == 1


# ── end-to-end orchestrator + fail-open ──────────────────────────────────────
def test_sidescan_filesystem_end_to_end():
    ext = ss.DictExtractor({
        "/etc/os-release": b"ID=ubuntu\nVERSION_ID=22.04\n",
        "/var/lib/dpkg/status": DPKG,
        "/root/.aws/credentials": b"[default]\naws_secret_access_key=abc\n",
    })
    feed = ss.OSVFeed.from_records([
        _osv("CVE-2024-1000", "Ubuntu:22.04", "bash", "0", "5.9-0ubuntu1"),
    ])
    res = ss.sidescan_filesystem(ext, feed, {"CVE-2024-1000": 0.3}, set(), instance_id="i-9")
    assert res.os.id == "ubuntu"
    assert {p.name for p in res.packages} == {"openssl", "bash"}
    assert [m.cve for m in res.vulns] == ["CVE-2024-1000"]
    assert any(s.kind == "aws-credentials" for s in res.secrets)


def test_sidescan_failopen_no_osrelease():
    ext = ss.DictExtractor({"/some/file": b"data"})
    res = ss.sidescan_filesystem(ext, None, {}, set())
    assert res.os is None and res.packages == [] and res.vulns == []
    assert any("os-release" in n for n in res.notes)


def test_sidescan_failopen_no_feed():
    ext = ss.DictExtractor({"/etc/os-release": b"ID=ubuntu\nVERSION_ID=22.04\n",
                            "/var/lib/dpkg/status": DPKG})
    res = ss.sidescan_filesystem(ext, None, {}, set())
    assert len(res.packages) == 2 and res.vulns == []
    assert any("feed" in n for n in res.notes)


def test_sidescan_failopen_unsupported_rpmdb():
    ext = ss.DictExtractor({"/etc/os-release": b"ID=centos\nVERSION_ID=7\n",
                            "/var/lib/rpm/Packages": b"\x00bdb"})
    res = ss.sidescan_filesystem(ext, None, {}, set())
    assert res.packages == []
    assert any("not decodable" in n for n in res.notes)


def test_sidescan_amazon_linux_has_an_explicit_no_feed_note():
    """M8: Amazon Linux advisories live in ALAS, not OSV, so an AL host has no feed to
    match against. It must say so explicitly rather than read as clean — AL2/AL2023 is
    the default EC2 distro, so a silent pass there is the worst case."""
    ext = ss.DictExtractor({"/etc/os-release": b'ID="amzn"\nVERSION_ID="2023"\n'})
    res = ss.sidescan_filesystem(ext, ss.OSVFeed.from_records([]), {}, set())
    assert any("Amazon Linux" in n for n in res.notes)


# ── detect_fs magic-byte sniffer (avoids false-clean on encrypted/unknown fs) ─
def _reader(blob):
    return lambda off, length: blob[off:off + length]


def test_detect_fs_ext():
    img = bytearray(0x440)
    img[0x438:0x43a] = b"\x53\xef"
    assert ss.detect_fs(_reader(bytes(img))) == "ext"


def test_detect_fs_luks():
    assert ss.detect_fs(_reader(b"LUKS\xba\xbe" + b"\x00" * 100)) == "luks"


def test_detect_fs_xfs():
    assert ss.detect_fs(_reader(b"XFSB" + b"\x00" * 100)) == "xfs"


def test_detect_fs_unknown():
    assert ss.detect_fs(_reader(b"\x00" * 2048)) == "unknown"


def test_rpmdb_bdb_garbage_raises_unsupported():
    # The Berkeley DB reader is no longer deferred (tests/test_rpmdb_bdb.py holds it to
    # real Amazon Linux 2 databases); a file that is not one is still refused, by name.
    osr = ss.parse_os_release(b'ID="centos"\nVERSION_ID="7"\n')
    with pytest.raises(ss.Unsupported):
        ss.parse_rpmdb_bdb(b"\x00\x06\x15\x61rpmdb-bdb", osr)


# ── Phase 8: Windows SOFTWARE-hive detection (fail-open stub; no false-clean) ──
def test_parse_windows_software_hive_regf_magic_deferred_note():
    notes = ss.parse_windows_software_hive(b"regf" + b"\x00" * 200)
    assert len(notes) == 1 and "deferred" in notes[0].lower()
    assert "WINVULN" in notes[0]                       # points to the agentless path


def test_parse_windows_software_hive_non_regf_skipped():
    assert "skipped" in ss.parse_windows_software_hive(b"not a hive")[0].lower()
    assert "skipped" in ss.parse_windows_software_hive(b"")[0].lower()


def test_parse_windows_software_hive_never_guesses_inventory():
    # returns only NOTES (strings) — never a package list that could false-clean a host
    for blob in (b"regf" + b"\x00" * 50, b"junk", b""):
        out = ss.parse_windows_software_hive(blob)
        assert isinstance(out, list) and all(isinstance(n, str) for n in out)


def test_sidescan_windows_host_honest_note_not_osrelease_skipped():
    # leading-slash key, matching the real extractor convention (/etc/os-release etc.)
    ext = ss.DictExtractor({"/Windows/System32/config/SOFTWARE": b"regf" + b"\x00" * 300})
    res = ss.sidescan_filesystem(ext, None, {}, set(), instance_id="i-win", do_secrets=False)
    assert res.os is None                              # no Linux OSRelease
    joined = " ".join(res.notes).lower()
    assert "windows host detected" in joined           # honest Windows note
    assert "os package inventory skipped" not in joined  # the old false-clean note is gone


def test_sidescan_no_osrelease_no_hive_unchanged():
    ext = ss.DictExtractor({"/opt/app/x": b"data"})
    res = ss.sidescan_filesystem(ext, None, {}, set(), instance_id="i-x", do_secrets=False)
    joined = " ".join(res.notes).lower()
    assert "os package inventory skipped" in joined    # unchanged for a genuine non-OS image


# ── SS-1: the sqlite rpmdb is a file from a customer's disk; sqlite runs its schema ──
def _sqlite_bytes(script, rows=()):
    import sqlite3
    import tempfile
    d = tempfile.mkdtemp()
    p = os.path.join(d, "rpmdb.sqlite")
    c = sqlite3.connect(p)
    c.executescript(script)
    for r in rows:
        c.execute("INSERT INTO Packages (blob) VALUES (?)", (r,))
    c.commit()
    c.close()
    with open(p, "rb") as fh:
        return fh.read()


_RPM_TABLE = "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL);"
_RHEL9 = b'ID=rhel\nVERSION_ID="9"\n'


def _openssl_blob(name="openssl"):
    return _build_rpm_blob([(1000, 6, name), (1001, 6, "3.0.7"), (1002, 6, "18.el9"),
                            (1022, 6, "x86_64")])


def test_parse_rpmdb_sqlite_reads_an_ordinary_packages_table():
    osr = ss.parse_os_release(_RHEL9)
    db = _sqlite_bytes(_RPM_TABLE, [_openssl_blob(), _openssl_blob("gpg-pubkey")])
    notes = []
    pkgs = ss.parse_rpmdb_sqlite(db, osr, notes)
    assert [(p.name, p.version) for p in pkgs] == [("openssl", "3.0.7-18.el9")]
    assert notes == []


def test_parse_rpmdb_sqlite_reads_a_wal_mode_database_without_its_wal():
    osr = ss.parse_os_release(_RHEL9)
    db = _sqlite_bytes("PRAGMA journal_mode=WAL;" + _RPM_TABLE, [_openssl_blob()])
    assert [p.name for p in ss.parse_rpmdb_sqlite(db, osr)] == ["openssl"]


def test_parse_rpmdb_sqlite_refuses_a_packages_view_that_never_ends():
    """A view over an endless recursive query used to run forever inside fetchall()."""
    osr = ss.parse_os_release(_RHEL9)
    db = _sqlite_bytes("CREATE VIEW Packages AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL "
                       "SELECT x+1 FROM c) SELECT x AS blob FROM c WHERE x < 0;")
    with pytest.raises(ss.Unsupported, match="no ordinary table"):
        ss.parse_rpmdb_sqlite(db, osr)


def test_parse_rpmdb_sqlite_stops_at_its_step_budget(monkeypatch):
    osr = ss.parse_os_release(_RHEL9)
    db = _sqlite_bytes(_RPM_TABLE, [_openssl_blob()] * 50)
    monkeypatch.setattr(ss, "_RPMDB_SQLITE_PROGRESS_EVERY", 1)
    monkeypatch.setattr(ss, "_RPMDB_SQLITE_MAX_CALLBACKS", 5)
    with pytest.raises(ss.Unsupported, match="not readable"):
        ss.parse_rpmdb_sqlite(db, osr)


def test_parse_rpmdb_sqlite_stops_at_its_row_cap(monkeypatch):
    osr = ss.parse_os_release(_RHEL9)
    db = _sqlite_bytes(_RPM_TABLE, [_openssl_blob()] * 5)
    monkeypatch.setattr(ss, "_RPMDB_SQLITE_MAX_ROWS", 3)
    with pytest.raises(ss.Unsupported, match="more than 3 rows"):
        ss.parse_rpmdb_sqlite(db, osr)


def test_parse_rpmdb_sqlite_refuses_a_generated_blob_larger_than_the_file():
    """A generated column can yield a value the file never stored; it is refused by its
    length, before sqlite builds it."""
    osr = ss.parse_os_release(_RHEL9)
    db = _sqlite_bytes("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB GENERATED "
                       "ALWAYS AS (zeroblob(50000000)) VIRTUAL); "
                       "INSERT INTO Packages (hnum) VALUES (1);")
    with pytest.raises(ss.Unsupported, match="larger than the file"):
        ss.parse_rpmdb_sqlite(db, osr)


@pytest.mark.parametrize("script", [
    "CREATE TABLE Other (x);",                                    # no Packages at all
    "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, other);",   # no blob column
])
def test_parse_rpmdb_sqlite_wrong_schema_is_unsupported(script):
    osr = ss.parse_os_release(_RHEL9)
    with pytest.raises(ss.Unsupported):
        ss.parse_rpmdb_sqlite(_sqlite_bytes(script), osr)


def test_parse_rpmdb_sqlite_garbage_after_the_magic_is_unsupported():
    osr = ss.parse_os_release(_RHEL9)
    with pytest.raises(ss.Unsupported, match="not readable"):
        ss.parse_rpmdb_sqlite(b"SQLite format 3\x00" + b"\xff" * 4096, osr)


def test_parse_rpmdb_sqlite_counts_rows_that_are_not_headers():
    osr = ss.parse_os_release(_RHEL9)
    db = _sqlite_bytes("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob);",
                       [_openssl_blob(), "a string", b"\x00" * 40, None])
    notes = []
    pkgs = ss.parse_rpmdb_sqlite(db, osr, notes)
    assert [p.name for p in pkgs] == ["openssl"]
    assert len(notes) == 1 and "3 row(s) are not rpm headers" in notes[0] and "PARTIAL" in notes[0]


def test_sidescan_states_an_unreadable_sqlite_rpmdb_instead_of_raising():
    ext = ss.DictExtractor({"/etc/os-release": _RHEL9,
                            "/var/lib/rpm/rpmdb.sqlite": b"SQLite format 3\x00" + b"\xff" * 4096})
    res = ss.sidescan_filesystem(ext, None, {}, set())
    assert res.packages == []
    assert any("package DB not decodable" in n and "rpmdb.sqlite not readable" in n
               for n in res.notes)


# ── SS-4: the poetry.lock reader is one pass over the lines ──────────────────
def test_parse_poetry_lock_reads_a_file_that_is_mostly_blank_lines():
    """The reader used to search each block with a multi-line pattern, quadratic in a run of
    blank lines: this input took minutes. No timing is asserted; it has to parse."""
    lock = ('[[package]]\nname = "Requests"\n' + "\n" * 300_000 + 'version = "2.19.0"\n\n'
            '[[package]]\nname = "localdep"\nversion = "0.1"\n' + "   \n" * 100_000 +
            '[package.source]\ntype = "directory"\nurl = "../localdep"\n\n'
            '[[package]]\r\nname = "zope.interface"\r\nversion = "5.0"\r\n'
            '[package.dependencies]\nname = "not-the-name"\n\n[metadata]\nlock-version = "2.0"\n')
    pkgs = ss.parse_poetry_lock(lock.encode())
    assert [(p.name, p.version) for p in pkgs] == [("requests", "2.19.0"),
                                                   ("zope-interface", "5.0")]


def test_parse_poetry_lock_ignores_fields_outside_a_package_block():
    assert ss.parse_poetry_lock(b'name = "x"\nversion = "1"\n') == []
    assert ss.parse_poetry_lock(b' [[package]]\nname = "x"\nversion = "1"\n') == []
    assert ss.parse_poetry_lock(b'[[package]]\nname = "x"\n') == []


# ── a file budget that runs out says where it stopped ────────────────────────
def test_scan_secrets_says_where_its_file_budget_ran_out():
    ext = ss.DictExtractor({"/home/a/1": b"x", "/home/a/2": b"x", "/home/a/3": b"x",
                            "/root/.aws/credentials": b"[default]\n"})
    notes = []
    found = ss.scan_secrets(ext, max_files=2, notes=notes)
    assert found == []                                   # /root was never reached
    assert len(notes) == 1 and "secret scan stopped at its 2-file budget under /home" in notes[0]
    assert "/root" in notes[0] and "NOT scanned" in notes[0]


def test_scan_secrets_within_its_budget_leaves_no_note():
    ext = ss.DictExtractor({"/home/a/1": b"x", "/root/.aws/credentials": b"[default]\n"})
    notes = []
    assert [f.kind for f in ss.scan_secrets(ext, max_files=2, notes=notes)] == ["aws-credentials"]
    assert notes == []


# ── a version is package-supplied text; a comparator must not end the match ───
@pytest.mark.parametrize("a,b,exp", [("1.2abc", "1.3", -1), ("1.x.3", "1.0.2", 1),
                                     ("1.2-r1x", "1.2", 0)])
def test_apk_vercmp_does_not_raise_on_a_malformed_version(a, b, exp):
    assert ss.apk_vercmp(a, b) == exp


def test_semver_prerelease_with_a_non_ascii_digit_does_not_raise():
    assert ss.semver_vercmp("1.0.0-\u00b2", "1.0.0-1") == 1      # not a number: alphanumeric


def _raising_cmp(a, b):
    raise ValueError("Exceeds the limit (4300 digits) for integer string conversion")


def test_match_vulns_notes_a_version_it_cannot_compare_and_matches_the_rest(monkeypatch):
    real = ss.cmp_for
    monkeypatch.setattr(ss, "cmp_for", lambda origin: _raising_cmp if origin == "pypi" else real(origin))
    feed = ss.OSVFeed.from_records([
        _osv("CVE-2099-1", "PyPI", "requests", "0", "3.0"),
        _osv("CVE-2099-2", "Debian:12", "openssl", "0", "9.0")])
    osr = ss.parse_os_release(b'ID=debian\nVERSION_ID="12"\n')
    inv = [ss._lang_pkg("pypi", "requests", "2.19.0"),
           ss.Package("openssl", "3.0.1", "amd64", "openssl", "3.0.1", osr.ecosystem, "", "dpkg")]
    notes = []
    got = ss.match_vulns(inv, feed, {}, set(), notes=notes)
    assert [m.cve for m in got] == ["CVE-2099-2"]
    assert len(notes) == 1 and "1 package version(s) could not be compared" in notes[0]
    assert "requests 2.19.0 (ValueError)" in notes[0] and "NOT CVE-matched" in notes[0]
    with pytest.raises(ValueError):                      # no notes: nothing would carry the gap
        ss.match_vulns(inv, feed, {}, set())


def test_sidescan_filesystem_reports_an_uncomparable_version_as_a_note(monkeypatch):
    monkeypatch.setattr(ss, "cmp_for", lambda origin: _raising_cmp)
    ext = ss.DictExtractor({"/app/requirements.txt": b"requests==2.19.0\n"})
    feed = ss.OSVFeed.from_records([_osv("CVE-2099-1", "PyPI", "requests", "0", "3.0")])
    res = ss.sidescan_filesystem(ext, feed, {}, set())
    assert res.vulns == [] and any("could not be compared" in n for n in res.notes)
