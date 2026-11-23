"""Threat-intel enrichment — the adversary context MonitorCloud did not have.

KEV/EPSS tell you a CVE is exploited and how likely; they do not tell you WHO exploits
it or in WHAT campaign. This module adds that dimension from a bundled, offline feed:
a CVE -> {threat actors, campaigns, ransomware families, actively-exploited} map, plus
IOC lists (malicious domains, CIDRs, file hashes). It enriches the estate's existing
findings — it does not rescan — so it is a pure read-time overlay, exactly like the
license-verdict overlay.

Charter-safe by construction: pure stdlib (json / ipaddress / hashlib — NO network
primitive, so the zero-telemetry tripwire passes), and the feed is DATA. A curated
default pack ships in-repo (``threat_intel_default.json``, public attribution only);
an operator may point at their own feed, optionally Ed25519-signed and fail-closed
verified exactly like ``--vuln-db`` (``scripts/overwatch_threatintel.py`` assembles +
signs it). This module calls no live threat-intel API, and never will: a hub that opts
into live sources (MISP feeds, OpenCTI; D33) has them fetched elsewhere
(``cnapp_threatfeed_fetch``) and handed to ``merge_feeds`` here as data.
"""
from __future__ import annotations

import ipaddress
import json
import os
from typing import Dict, List, Optional

_DEFAULT_PACK = os.path.join(os.path.dirname(__file__), "threat_intel_default.json")

#: What an entry of the shipped pack, and of an operator's own file, is attributed to.
CURATED_PACK = "MonitorCloud curated pack"
OPERATOR_FEED = "Operator feed"

#: An empty, well-formed feed — the fail-open value so enrichment never raises.
EMPTY_FEED: dict = {"cve": {}, "domains": set(), "cidrs": [], "hashes": set(),
                    "curated_through": None, "ioc_sources": {}}


def _norm_list(v) -> List[str]:
    return [str(x) for x in v] if isinstance(v, (list, tuple)) else []


def normalize_feed(raw: Optional[dict], source: Optional[str] = None) -> dict:
    """Validate + canonicalize a raw feed dict into the shape the lookups use.

    Defensive: anything malformed in a section degrades that section to empty rather
    than raising — a bad IOC line must never take down vuln enrichment.

    ``source`` names where this feed came from. An entry or an indicator that does not say
    who reported it is attributed to it, so that once feeds are merged (``merge_feeds``)
    every statement on the screen still says whose it is."""
    if not isinstance(raw, dict):
        return dict(EMPTY_FEED, domains=set(), hashes=set(), cidrs=[], cve={}, ioc_sources={})
    cve: Dict[str, dict] = {}
    for k, v in (raw.get("cve") or {}).items():
        if not isinstance(v, dict):
            continue
        cve[str(k).upper()] = {
            "name": v.get("name") or "",
            "actors": _norm_list(v.get("actors")),
            "campaigns": _norm_list(v.get("campaigns")),
            "ransomware": _norm_list(v.get("ransomware")),
            "actively_exploited": bool(v.get("actively_exploited")),
            # malware that is not ransomware, the report titles that mention the CVE (a
            # few, with the true count beside them) and who said any of this
            "malware": _norm_list(v.get("malware")),
            "reports": _norm_list(v.get("reports")),
            "reports_total": (v.get("reports_total") if isinstance(v.get("reports_total"), int)
                              else len(_norm_list(v.get("reports")))),
            "sources": _norm_list(v.get("sources")) or ([source] if source else []),
        }
    ioc = raw.get("ioc") or {}
    domains = {str(d).strip().lower().rstrip(".") for d in _norm_list(ioc.get("domains")) if str(d).strip()}
    hashes = {str(h).strip().lower() for h in _norm_list(ioc.get("hashes")) if str(h).strip()}
    cidrs = []
    for c in _norm_list(ioc.get("cidrs")):
        try:
            cidrs.append(ipaddress.ip_network(c.strip(), strict=False))
        except ValueError:
            continue
    who: Dict[str, List[str]] = {}
    given = raw.get("ioc_sources") if isinstance(raw.get("ioc_sources"), dict) else {}
    for value in list(domains) + list(hashes) + [str(c) for c in cidrs]:
        named = _norm_list(given.get(value))
        if named or source:
            who[value] = named or [source]
    return {"cve": cve, "domains": domains, "hashes": hashes, "cidrs": cidrs,
            "curated_through": raw.get("curated_through"), "ioc_sources": who}


def _union(a: List[str], b: List[str]) -> List[str]:
    return a + [x for x in b if x not in a]


def merge_feeds(base: dict, extra: Optional[dict]) -> dict:
    """Two NORMALIZED feeds as one: ``base`` (the curated pack or the operator's file) with
    ``extra`` (what the live sources hold) laid over it. Lists are united, base first;
    "actively exploited" is true if either says so; a name is the first one given. Neither
    feed is changed. ``curated_through`` stays the base's: it dates the pack, not the pull."""
    if not extra:
        return base
    cve = {k: dict(v) for k, v in (base.get("cve") or {}).items()}
    for k, e in (extra.get("cve") or {}).items():
        cur = cve.get(k)
        if cur is None:
            cve[k] = dict(e)
            continue
        for key in ("actors", "campaigns", "ransomware", "malware", "reports", "sources"):
            cur[key] = _union(list(cur.get(key) or []), list(e.get(key) or []))
        cur["name"] = cur.get("name") or e.get("name") or ""
        cur["actively_exploited"] = bool(cur.get("actively_exploited") or e.get("actively_exploited"))
        cur["reports_total"] = int(cur.get("reports_total") or 0) + int(e.get("reports_total") or 0)
    who = {k: list(v) for k, v in (base.get("ioc_sources") or {}).items()}
    for k, v in (extra.get("ioc_sources") or {}).items():
        who[k] = _union(who.get(k, []), list(v))
    seen = {str(c) for c in base.get("cidrs") or []}
    return {"cve": cve,
            "domains": set(base.get("domains") or ()) | set(extra.get("domains") or ()),
            "hashes": set(base.get("hashes") or ()) | set(extra.get("hashes") or ()),
            "cidrs": list(base.get("cidrs") or []) + [c for c in (extra.get("cidrs") or [])
                                                      if str(c) not in seen],
            "curated_through": base.get("curated_through"), "ioc_sources": who}


def ioc_sources(feed: dict, indicator: Optional[str]) -> List[str]:
    """Who reported an indicator; empty when the feed does not say."""
    return list((feed.get("ioc_sources") or {}).get(str(indicator or ""), []))


def load_feed(path: Optional[str] = None, pubkey: Optional[str] = None) -> dict:
    """Load + normalize the feed. ``path`` None → the bundled curated default pack.

    When ``pubkey`` is set, the feed MUST carry a valid Ed25519 detached signature at
    ``<path>.sig`` or it is REJECTED (fail-closed, empty feed) — the same opt-in
    provenance contract as ``--vuln-db``. A missing/unreadable default pack fails open
    to an empty feed; enrichment then simply adds nothing."""
    p = path or _DEFAULT_PACK
    try:
        with open(p, "rb") as fh:
            raw = fh.read()
    except OSError:
        return normalize_feed(None)
    if path and pubkey:
        from engine import aws_ed25519
        try:
            pub = bytes.fromhex(pubkey.strip()) if len(pubkey.strip()) == 64 \
                else bytes.fromhex(open(pubkey, encoding="utf-8").read().strip())
            sig = bytes.fromhex(open(p + ".sig", encoding="utf-8").read().strip())
        except Exception:
            return normalize_feed(None)                 # can't verify → reject
        if not aws_ed25519.verify(pub, raw, sig):
            return normalize_feed(None)                 # bad signature → reject
    try:
        return normalize_feed(json.loads(raw.decode("utf-8")),
                              source=(OPERATOR_FEED if path else CURATED_PACK))
    except (ValueError, UnicodeDecodeError):
        return normalize_feed(None)


# ── lookups ──────────────────────────────────────────────────────────────────
def cve_intel(feed: dict, cve: Optional[str]) -> Optional[dict]:
    """The threat context for a CVE, or None when the feed has nothing on it."""
    if not cve:
        return None
    return (feed.get("cve") or {}).get(str(cve).upper())


def match_hash(feed: dict, sha256: Optional[str]) -> bool:
    return bool(sha256) and str(sha256).strip().lower() in (feed.get("hashes") or set())


def match_domain(feed: dict, domain: Optional[str]) -> Optional[str]:
    """Return the matching IOC domain when ``domain`` is, or is a subdomain of, a
    flagged domain; else None."""
    if not domain:
        return None
    d = str(domain).strip().lower().rstrip(".")
    bad = feed.get("domains") or set()
    if d in bad:
        return d
    # the same answer as testing every flagged domain as a suffix, in a step per label: a
    # live feed carries tens of thousands of domains and this runs for every graph node
    labels = d.split(".")
    for i in range(1, len(labels)):
        parent = ".".join(labels[i:])
        if parent in bad:
            return parent
    return None


def match_cidr(feed: dict, cidr: Optional[str]) -> Optional[str]:
    """Return the flagged network when ``cidr`` (a CIDR or bare IP) overlaps any IOC
    network; else None."""
    if not cidr:
        return None
    try:
        net = ipaddress.ip_network(str(cidr).strip(), strict=False)
    except ValueError:
        return None
    for bad in feed.get("cidrs") or []:
        if net.version == bad.version and net.overlaps(bad):
            return str(bad)
    return None


# ── enrichment (read-time overlay) ─────────────────────────────────────────────
def enrich_vuln(feed: dict, row: dict) -> dict:
    """Stamp a ``threat_intel`` block onto a vuln row. Non-mutating; returns a new
    dict so the stored row is never touched. A CVE with no intel gets ``None`` and a
    false ``ti_actively_exploited`` — the absence is explicit, never guessed."""
    ti = cve_intel(feed, row.get("cve"))
    return {**row, "threat_intel": ti,
            "ti_actively_exploited": bool(ti and ti.get("actively_exploited"))}


def summarize(feed: dict, rows: List[dict]) -> dict:
    """Roll up the threat-intel picture over a set of vuln rows: how many carry intel,
    how many are actively exploited, and the most-named actors / ransomware /
    campaigns across the estate (for the screen's headline chips)."""
    enriched = exploited = 0
    actors: Dict[str, int] = {}
    ransomware: Dict[str, int] = {}
    campaigns: Dict[str, int] = {}
    seen_cves = set()
    for r in rows or []:
        ti = cve_intel(feed, r.get("cve"))
        if not ti:
            continue
        enriched += 1
        if ti.get("actively_exploited"):
            exploited += 1
        if r.get("cve") in seen_cves:
            continue                                    # count each CVE once for the chips
        seen_cves.add(r.get("cve"))
        for a in ti.get("actors", []):
            actors[a] = actors.get(a, 0) + 1
        for rw in ti.get("ransomware", []):
            ransomware[rw] = ransomware.get(rw, 0) + 1
        for c in ti.get("campaigns", []):
            campaigns[c] = campaigns.get(c, 0) + 1

    def _top(d):
        return [{"name": k, "count": v}
                for k, v in sorted(d.items(), key=lambda kv: (-kv[1], kv[0]))]
    return {"enriched": enriched, "actively_exploited": exploited,
            "top_actors": _top(actors), "top_ransomware": _top(ransomware),
            "top_campaigns": _top(campaigns), "curated_through": feed.get("curated_through")}
