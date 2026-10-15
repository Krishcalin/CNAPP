"""aws_vulndb — the PURE, offline parsers that turn staged OSV / EPSS / CISA-KEV files into
the exact ``{records, epss, kev, exploits}`` feed the OverWatch matcher already consumes.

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


def assemble(records: list, epss: dict, kev: list, exploits: list) -> dict:
    return {"records": records, "epss": epss, "kev": sorted(set(kev)),
            "exploits": sorted(set(exploits))}
