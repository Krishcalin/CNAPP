#!/usr/bin/env python3
"""overwatch-vulndb — assemble + sign an OFFLINE vulnerability feed bundle for the
air-gapped MonitorCloud runtime.

The runtime ships without a vuln catalog (it has a best-in-class MATCHING engine but BYO
feed). This build-host tool turns "BYO feed" into a turnkey, signed artifact: it merges
locally-STAGED OSV records + EPSS scores + CISA KEV into the exact ``{records, epss, kev,
exploits}`` JSON the scanner's ``--vuln-db`` loader and the hub already parse, and signs it
with a vendored Ed25519 detached signature so the runtime can verify provenance offline with
only a PUBLIC key.

ZERO-TELEMETRY BOUNDARY (important): this module reads ONLY local files — it imports no
network primitive and shells out to nothing, so it passes the repo's zero-telemetry tripwire
even though it lives under scripts/. The actual internet FETCH of OSV/EPSS/KEV is done by
``scripts/build_vulndb_bundle.sh`` (curl, in bash — outside the .py tripwire), exactly like
the existing ``build_offline_bundle.sh`` pip-download pattern. The air-gapped runtime NEVER
fetches; it only loads (and optionally verifies) a local signed bundle.

Subcommands:
  build   stage OSV/EPSS/KEV files -> merged feed JSON (+ a manifest)
  keygen  emit an Ed25519 keypair (private seed stays offline; ship only the .pub)
  sign    write a detached Ed25519 signature over a file
  verify  check a detached signature (exit 0 ok / 1 bad) — same check the runtime does
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine import aws_ed25519  # noqa: E402  (vendored, pure-stdlib)
# The pure OSV/EPSS/KEV parsers were extracted to engine/aws_vulndb.py so the live-fetch
# seam and the hub refresh orchestrator share this ONE audited implementation. Re-exported
# here (``ovd.load_osv`` etc.) so this CLI and its tests are unchanged.
from engine.aws_vulndb import (  # noqa: E402
    DEFAULT_ECOSYSTEMS, FORMAT_VERSION, assemble, load_epss, load_exploits, load_kev, load_osv,
)

__all__ = [
    "DEFAULT_ECOSYSTEMS", "FORMAT_VERSION", "assemble",
    "load_epss", "load_exploits", "load_kev", "load_osv", "main",
]


def _write_json(obj, path: str) -> bytes:
    """Write compact, key-sorted JSON (reproducible bytes) and return what was written."""
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    with open(path, "wb") as fh:
        fh.write(data)
    return data


# ── subcommands ───────────────────────────────────────────────────────────────
def cmd_build(a) -> int:
    ecosystems = ({e.strip().lower() for e in a.ecosystems.split(",") if e.strip()}
                  if a.ecosystems else DEFAULT_ECOSYSTEMS)
    records = load_osv(a.osv, ecosystems) if a.osv else []
    epss = load_epss(a.epss) if a.epss else {}
    kev = load_kev(a.kev) if a.kev else []
    exploits = load_exploits(a.exploits) if a.exploits else []
    feed = assemble(records, epss, kev, exploits)
    data = _write_json(feed, a.out)
    manifest = {
        "format_version": FORMAT_VERSION,
        "ecosystems": sorted(ecosystems),
        "record_count": len(records),
        "epss_count": len(epss),
        "kev_count": len(feed["kev"]),
        "exploit_count": len(feed["exploits"]),
        "feed_bytes": len(data),
        "feed_sha256": hashlib.sha256(data).hexdigest(),
    }
    _write_json(manifest, a.out + ".manifest.json")
    print(f"wrote {a.out} ({len(records)} records, {len(epss)} EPSS, {len(feed['kev'])} KEV, "
          f"{len(feed['exploits'])} exploits, {len(data)} bytes)")
    print(f"      sha256 {manifest['feed_sha256']}")
    if a.key:
        return _sign_file(a.key, a.out, a.out + ".sig")
    return 0


def cmd_keygen(a) -> int:
    seed = os.urandom(32)
    pub = aws_ed25519.publickey(seed)
    with open(a.out_prefix + ".key", "w", encoding="utf-8") as fh:
        fh.write(seed.hex() + "\n")
    with open(a.out_prefix + ".pub", "w", encoding="utf-8") as fh:
        fh.write(pub.hex() + "\n")
    try:
        os.chmod(a.out_prefix + ".key", 0o600)       # best-effort; no-op on Windows
    except Exception:
        pass
    print(f"private seed -> {a.out_prefix}.key  (KEEP OFFLINE — never ship this)")
    print(f"public key   -> {a.out_prefix}.pub  (pin this in the runtime image)")
    print(f"public key   = {pub.hex()}")
    return 0


def _read_hex(path: str) -> bytes:
    return bytes.fromhex(open(path, encoding="utf-8").read().strip())


def _sign_file(key_path: str, in_path: str, sig_path: str) -> int:
    seed = _read_hex(key_path)
    sig = aws_ed25519.sign(seed, open(in_path, "rb").read())
    with open(sig_path, "w", encoding="utf-8") as fh:
        fh.write(sig.hex() + "\n")
    print(f"signed {in_path} -> {sig_path}")
    return 0


def cmd_sign(a) -> int:
    return _sign_file(a.key, a.infile, a.sig or (a.infile + ".sig"))


def cmd_verify(a) -> int:
    pub = _read_hex(a.pub)
    sig = _read_hex(a.sig or (a.infile + ".sig"))
    ok = aws_ed25519.verify(pub, open(a.infile, "rb").read(), sig)
    print("OK: signature valid" if ok else "FAIL: signature invalid")
    return 0 if ok else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="overwatch-vulndb", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="assemble a signed offline feed from staged OSV/EPSS/KEV")
    b.add_argument("--osv", help="OSV file or directory (records/lists/*.zip bulk archives)")
    b.add_argument("--epss", help="FIRST.org EPSS CSV (optionally .gz)")
    b.add_argument("--kev", help="CISA KEV catalog JSON")
    b.add_argument("--exploits", help="optional exploit-available CVE list (json/txt)")
    b.add_argument("--ecosystems", help="comma list overriding the engine-matched default set")
    b.add_argument("--out", default="overwatch-vulndb.json", help="output feed JSON path")
    b.add_argument("--key", help="Ed25519 private seed (hex file) to also sign the feed")
    b.set_defaults(fn=cmd_build)

    k = sub.add_parser("keygen", help="generate an Ed25519 signing keypair")
    k.add_argument("--out-prefix", default="overwatch-vulndb-key", help="writes <prefix>.key + .pub")
    k.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("sign", help="write a detached Ed25519 signature over a file")
    s.add_argument("--key", required=True, help="Ed25519 private seed (hex file)")
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--sig", help="signature output path (default <in>.sig)")
    s.set_defaults(fn=cmd_sign)

    v = sub.add_parser("verify", help="verify a detached signature (same check as the runtime)")
    v.add_argument("--pub", required=True, help="Ed25519 public key (hex file)")
    v.add_argument("--in", dest="infile", required=True)
    v.add_argument("--sig", help="signature path (default <in>.sig)")
    v.set_defaults(fn=cmd_verify)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
