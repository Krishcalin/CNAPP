"""aws_vulndb — the PURE, offline parsers that turn staged OSV / EPSS / CISA-KEV files into
the exact ``{records, epss, kev, exploits}`` feed the MonitorCloud matcher already consumes.

This module is DATA plumbing only: it reads local files/bytes and imports NO network
primitive and NO subprocess, so it passes the zero-telemetry tripwire
(``tests/test_zero_telemetry.py``) exactly as the ``scripts/overwatch_vulndb.py`` build tool
did before these functions lived here. It was extracted FROM that script so three callers can
share one audited implementation without duplicating it:

  * ``scripts/overwatch_vulndb.py`` — the offline build-host CLI (re-exports these names).
  * ``engine/aws_vulnfeed_fetch.py`` — the opt-in live-fetch seam (parses what it fetched).
  * the hub refresh orchestrator (``hub/cnapp_vulndb_refresh.py``).

The feed shape is byte-compatible with ``aws_live_scanner._do_load_vuln_db`` and
``cnapp_service._vuln_bundle`` — ``records`` are OSV dicts kept VERBATIM (the matcher needs a
byte-exact ``package.ecosystem``), ``epss`` is ``{cve: float}``, ``kev`` / ``exploits`` are
sorted CVE-id lists.
"""
from __future__ import annotations

import glob
import gzip
import json
import os

FORMAT_VERSION = 1

# The ecosystems the matching engine can actually hit (aws_sidescan OS-distro + language
# ecosystems). Anything else is dead weight the matcher never touches. Matched by the base
# before ':' (so "Debian:12", "Ubuntu:22.04", "Alpine:v3.18" all resolve to their distro).
DEFAULT_ECOSYSTEMS = {
    "debian", "ubuntu", "alpine", "red hat", "rocky linux", "almalinux",
    "amazon linux", "centos", "fedora", "opensuse", "suse",
    "npm", "pypi", "go", "rubygems", "crates.io", "maven",
}


def _eco_base(ecosystem: str) -> str:
    return (ecosystem or "").split(":", 1)[0].strip().lower()


def _open_maybe_gzip(path: str):
    with open(path, "rb") as fh:
        head = fh.read(2)
    if path.endswith(".gz") or head == b"\x1f\x8b":
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, "rt", encoding="utf-8")


# ── OSV loading (records passed through BYTE-EXACT; never rewrite ecosystem strings) ──
def _record_in_scope(rec: dict, ecosystems: set) -> bool:
    for aff in rec.get("affected", []) or []:
        if _eco_base((aff.get("package") or {}).get("ecosystem", "")) in ecosystems:
            return True
    return False


def _iter_osv_json(blob: str):
    """Yield OSV record dicts from a JSON blob that is either one record or a list."""
    data = json.loads(blob)
    if isinstance(data, list):
        yield from (r for r in data if isinstance(r, dict))
    elif isinstance(data, dict):
        yield data


def load_osv(path: str, ecosystems: set) -> list:
    """Load OSV records from a file or directory. Accepts individual .json records/lists and
    OSV bulk ``all.zip`` archives (each zip member a record). Drops withdrawn + out-of-scope
    records; keeps the rest verbatim (the matcher needs byte-exact package.ecosystem)."""
    records: list = []
    seen_ids: set = set()

    def _add(rec: dict):
        if not isinstance(rec, dict) or rec.get("withdrawn"):
            return
        if not _record_in_scope(rec, ecosystems):
            return
        rid = rec.get("id")
        if rid and rid in seen_ids:
            return
        if rid:
            seen_ids.add(rid)
        records.append(rec)

    files = []
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "**", "*.json"), recursive=True) +
                       glob.glob(os.path.join(path, "**", "*.zip"), recursive=True))
    else:
        files = [path]
    for f in files:
        if f.endswith(".zip"):
            import zipfile
            with zipfile.ZipFile(f) as z:
                for name in z.namelist():
                    if not name.endswith(".json"):
                        continue
                    try:
                        for rec in _iter_osv_json(z.read(name).decode("utf-8")):
                            _add(rec)
                    except Exception:
                        continue                     # a corrupt member is skipped, never fatal
        else:
            try:
                for rec in _iter_osv_json(open(f, encoding="utf-8").read()):
                    _add(rec)
            except Exception:
                continue
    return records


def load_epss(path: str) -> dict:
    """Parse a FIRST.org EPSS CSV (optionally gzip): comment lines start with '#', then a
    ``cve,epss,percentile`` header, then rows. Returns {cve: epss_float}."""
    out: dict = {}
    with _open_maybe_gzip(path) as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or line.lower().startswith("cve,"):
                continue
            parts = line.split(",")
            if len(parts) >= 2 and parts[0].upper().startswith("CVE-"):
                try:
                    out[parts[0].strip()] = float(parts[1])
                except ValueError:
                    continue
    return out


def load_kev(path: str) -> list:
    """CISA KEV catalog (JSON): {vulnerabilities: [{cveID, ...}]}. Returns [cveID]."""
    data = json.loads(open(path, encoding="utf-8").read())
    out, seen = [], set()
    for v in data.get("vulnerabilities", []) if isinstance(data, dict) else []:
        cid = (v or {}).get("cveID")
        if cid and cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


def load_exploits(path: str) -> list:
    """Operator-supplied exploit-available set: a JSON list, or newline/CSV CVE ids."""
    text = open(path, encoding="utf-8").read().strip()
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return [str(x) for x in data]
    except Exception:
        pass
    ids = []
    for tok in text.replace(",", "\n").splitlines():
        tok = tok.strip()
        if tok.upper().startswith("CVE-"):
            ids.append(tok)
    return ids


def load_nvd(path: str) -> dict:
    """Parse NVD CVE API 2.0 JSON page(s) - a file or a directory of ``nvd_*.json`` pages -
    into ``{cve_id: {"cvss_base": float|None, "cwe": [ids], "description": str}}``. Used to
    ENRICH matched CVEs (fill a missing CVSS base score, attach CWE ids + a description) that
    the OSV record alone does not carry. Unknown shapes are skipped, never fatal."""
    out: dict = {}
    files = []
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "**", "*.json"), recursive=True))
    elif path:
        files = [path]
    for f in files:
        try:
            data = json.loads(open(f, encoding="utf-8").read())
        except Exception:
            continue                                 # a corrupt page is skipped, never fatal
        for item in (data.get("vulnerabilities", []) if isinstance(data, dict) else []):
            cve = (item or {}).get("cve") or {}
            cid = str(cve.get("id", "")).upper()
            if not cid.startswith("CVE-"):
                continue
            # CVSS base: prefer v3.1, then v3.0, then v2 (whatever the record carries).
            base = None
            metrics = cve.get("metrics") or {}
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                for m in metrics.get(key, []) or []:
                    score = ((m or {}).get("cvssData") or {}).get("baseScore")
                    if isinstance(score, (int, float)):
                        base = float(score)
                        break
                if base is not None:
                    break
            # CWE ids from the weaknesses block (e.g. "CWE-79"); NVD-only / NVD-Other dropped.
            cwe_ids = []
            for w in cve.get("weaknesses", []) or []:
                for d in (w or {}).get("description", []) or []:
                    val = str((d or {}).get("value", ""))
                    if val.upper().startswith("CWE-") and val not in cwe_ids:
                        cwe_ids.append(val)
            desc = ""
            for d in cve.get("descriptions", []) or []:
                if (d or {}).get("lang") == "en":
                    desc = str(d.get("value", ""))
                    break
            out[cid] = {"cvss_base": base, "cwe": cwe_ids, "description": desc}
    return out


def load_cwe(path: str) -> dict:
    """Parse the MITRE CWE catalogue (the ``cwec_*.xml`` inside the published .xml.zip, or an
    extracted .xml) into ``{"CWE-79": "Improper Neutralization of ...", ...}`` - the weakness
    NAMES behind the CWE ids a finding carries. XML is parsed with external-entity resolution
    off (stdlib ElementTree ignores DTDs); a malformed catalogue yields ``{}``, never raises."""
    import xml.etree.ElementTree as ET

    def _parse_xml(text: str) -> dict:
        names: dict = {}
        try:
            root = ET.fromstring(text)
        except Exception:
            return names
        for el in root.iter():
            tag = el.tag.rsplit("}", 1)[-1]          # strip the CWE XML namespace
            if tag != "Weakness":
                continue
            cid = el.attrib.get("ID")
            name = el.attrib.get("Name")
            if cid and name:
                names[f"CWE-{cid}"] = name
        return names

    if not path or not os.path.exists(path):
        return {}
    if path.endswith(".zip"):
        import zipfile
        out: dict = {}
        try:
            with zipfile.ZipFile(path) as z:
                for member in z.namelist():
                    if member.endswith(".xml"):
                        out.update(_parse_xml(z.read(member).decode("utf-8", "replace")))
        except Exception:
            return out
        return out
    try:
        return _parse_xml(open(path, encoding="utf-8").read())
    except Exception:
        return {}


def assemble(records: list, epss: dict, kev: list, exploits: list,
             nvd: dict = None, cwe: dict = None) -> dict:
    return {"records": records, "epss": epss, "kev": sorted(set(kev)),
            "exploits": sorted(set(exploits)),
            # A map read from the on-disk index (engine/cnapp_vulnstore) is kept as it is:
            # copying it would read every entry into memory.
            "nvd": nvd if getattr(nvd, "stored", False) else dict(nvd or {}),
            "cwe": dict(cwe or {})}


# ── provenance: the ONE detached-signature check every feed loader uses ───────────────────
def resolve_pubkey(spec):
    """The Ed25519 feed-signing PUBLIC key named by ``spec``: a 64-char hex string, or a path
    to a ``.pub`` file holding one (the forms ``--vuln-db-pubkey`` and ``CNAPP_VULNDB_PUBKEY``
    take). None when it does not resolve, which every caller treats as "reject the feed",
    never as "verification off"."""
    if not spec:
        return None
    try:
        raw = spec.strip()
        if len(raw) == 64 and all(c in "0123456789abcdefABCDEF" for c in raw):
            return bytes.fromhex(raw)
        return bytes.fromhex(open(spec, encoding="utf-8").read().strip())
    except Exception:
        return None


def verify_detached(raw: bytes, sig_path: str, pubkey: bytes) -> bool:
    """True only when ``sig_path`` holds a hex Ed25519 signature of exactly ``raw`` under
    ``pubkey``. A missing, unreadable or malformed signature is False: fail-closed. Shared by
    the scanner's ``--vuln-db`` load and the hub's warm start of a persisted feed, so the two
    cannot drift apart."""
    from engine import aws_ed25519
    if not pubkey:
        return False
    try:
        sig = bytes.fromhex(open(sig_path, encoding="utf-8").read().strip())
    except Exception:
        sig = b""
    return aws_ed25519.verify(pubkey, raw, sig)
