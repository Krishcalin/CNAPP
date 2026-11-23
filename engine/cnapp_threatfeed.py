"""cnapp_threatfeed — turn what MISP and OpenCTI publish into MonitorCloud's threat-intel feed.

``aws_threatintel`` reads ONE shape: ``{"cve": {CVE: {...}}, "ioc": {"domains", "cidrs",
"hashes"}}``. It shipped with a curated pack and an operator's own file. This module adds
two more producers of that same shape, so the Threat Intel screen follows what the open
threat-sharing platforms hold today rather than what was curated at release:

  * a **MISP feed**: a directory with ``manifest.json`` and one ``<event uuid>.json`` per
    event, in the MISP core format (what a MISP instance publishes, and what the public
    feeds the MISP project lists are served as);
  * an **OpenCTI** platform, through its GraphQL API.

PURE. This file parses documents it is handed and imports no network primitive; the
fetching is ``engine/cnapp_threatfeed_fetch.py``.

WHERE EVERY FIELD NAME COMES FROM (nothing here is from memory; the links are in
docs/DECISIONS.md, D33, because engine code carries no URL)
----------------------------------------------------------------
MISP core format (the IETF draft published at misp-standard.org):
  an event document is ``{"Event": {...}}`` with ``uuid``, ``info``, ``date``,
  ``timestamp``, ``threat_level_id``, ``Orgc.name``, an ``Attribute`` array, an ``Object``
  array whose members carry their own ``Attribute`` array, a ``Tag`` array (``name``) and a
  ``Galaxy`` array whose ``GalaxyCluster`` members carry ``type``, ``value``, ``tag_name``.
  An attribute has ``type``, ``value``, ``to_ids`` and ``deleted``. A manifest is an object
  keyed by event uuid, each value carrying ``info``, ``date``, ``timestamp``, ``Orgc``,
  ``Tag``, ``threat_level_id``, ``analysis``.
MISP attribute types (the data models page of misp-project.org):
  ``vulnerability`` ("A reference to the vulnerability (examples: GCVE id, CVE id, GHSA
  id, etc)"), ``domain``, ``hostname``, ``ip-src``, ``ip-dst``, ``md5``, ``sha1``,
  ``sha256``, and composite types joined by a literal ``|`` (``filename|sha256``,
  ``domain|ip``, ``ip-dst|port``).
MISP galaxies (the galaxies directory of the MISP/misp-galaxy repository):
  the galaxy ``type`` strings ``threat-actor``, ``ransomware`` and ``mitre-intrusion-set``,
  and the tag form ``misp-galaxy:<type>="<value>"``.
OpenCTI GraphQL schema (the opencti-platform/opencti repository: ``opencti.graphql``,
``modules/vulnerability``, ``modules/indicator``):
  ``StixCoreRelationship`` has ``relationship_type`` and ``from`` / ``to``; ``Vulnerability``
  has ``name`` and ``x_opencti_cisa_kev``; ``Malware`` has ``name`` and ``malware_types``;
  ``Indicator`` has ``name``, ``pattern``, ``pattern_type``, ``revoked``,
  ``x_opencti_detection``.
STIX 2.1 (the OASIS standard):
  the pattern form ``[ file:hashes.'SHA-256' = '...' ]`` / ``[ file:hashes.MD5 = '...' ]``,
  the object types ``domain-name``, ``ipv4-addr``, ``ipv6-addr`` with a ``value`` property,
  and ``malware_types: ["ransomware"]``; the relationship types ``targets`` and
  ``exploits``, the two that say an adversary or malware acts on a vulnerability. Any other
  relationship to a vulnerability (``related-to``) says only that the two are linked.

WHAT IS DELIBERATELY NOT TAKEN
------------------------------
* A MISP indicator whose ``to_ids`` is false. The standard says ``to_ids`` "represents
  whether the attribute is meant to be actionable"; one that is not is context, and putting
  it on a blocklist would raise findings the feed's own author did not intend.
* URLs. A URL names a page, and the only thing MonitorCloud could match it on is its host: a
  malicious page on a shared host would flag every resource that names that host.
* "Actively exploited" from MISP. No MISP field says it. From OpenCTI it is taken from
  ``x_opencti_cisa_kev`` and nothing else.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Dict, Iterable, List, Mapping, Optional, Tuple

#: STIX 2.1 relationship types read as "acts on this vulnerability" (see the docstring)
_EXPLOITS = frozenset({"targets", "exploits"})

#: Galaxy types whose clusters name an adversary, and the one that names ransomware.
GALAXY_ACTOR_TYPES = frozenset({"threat-actor", "mitre-intrusion-set"})
GALAXY_RANSOMWARE_TYPES = frozenset({"ransomware"})

#: How many report titles a CVE keeps. The count beside them is the true one.
MAX_REPORTS_PER_CVE = 5

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_GALAXY_TAG = re.compile(r'^misp-galaxy:([a-z0-9-]+)="(.+)"$')
_HEX = {"md5": 32, "sha1": 40, "sha256": 64}
#: A hostname, loosely: labels of letters, digits and hyphens with at least one dot. Enough
#: to refuse a value that is not one before it lands in a blocklist.
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")

# STIX patterns: one comparison of an object path against a single-quoted literal. Only the
# object paths named in the module docstring are read; anything else is left unparsed.
_PAT_DOMAIN = re.compile(r"\bdomain-name:value\s*=\s*'([^']+)'")
_PAT_IP = re.compile(r"\bipv[46]-addr:value\s*=\s*'([^']+)'")
_PAT_HASH = re.compile(r"\bfile:hashes\.'?(MD5|SHA-1|SHA-256)'?\s*=\s*'([0-9a-fA-F]+)'")


def empty_feed() -> dict:
    """A raw feed with nothing in it, in the shape ``aws_threatintel.normalize_feed`` reads."""
    return {"cve": {}, "ioc": {"domains": [], "cidrs": [], "hashes": []}, "ioc_sources": {}}


# ── small validators: a value is used only if it is what its type says ────────────────
def _domain(value) -> Optional[str]:
    d = str(value or "").strip().lower().rstrip(".")
    return d if _DOMAIN.match(d) else None


def _ip(value) -> Optional[str]:
    """An address or a network, canonical; None for anything else (a ``1.2.3.4:80``, a
    hostname in an IP field)."""
    try:
        return str(ipaddress.ip_network(str(value or "").strip(), strict=False))
    except ValueError:
        return None


def _hash(value, kind: str) -> Optional[str]:
    h = str(value or "").strip().lower()
    return h if len(h) == _HEX.get(kind, -1) and all(c in "0123456789abcdef" for c in h) else None


def cves_in(text) -> List[str]:
    """Every CVE id in a string, upper-cased, in order, once each."""
    out: List[str] = []
    for m in _CVE.findall(str(text or "")):
        m = m.upper()
        if m not in out:
            out.append(m)
    return out


def _add(lst: List[str], value: Optional[str]) -> None:
    if value and value not in lst:
        lst.append(value)


# ── MISP ──────────────────────────────────────────────────────────────────────────────
def misp_manifest_events(manifest) -> List[dict]:
    """The events a MISP feed manifest lists, newest first by ``timestamp``.

    Each is ``{"uuid", "info", "date", "timestamp", "org", "threat_level_id"}``. A manifest
    that is not an object, and an entry that is not one, give nothing rather than raising:
    a feed is somebody else's file."""
    if not isinstance(manifest, Mapping):
        return []
    out = []
    for uuid, meta in manifest.items():
        if not isinstance(meta, Mapping):
            continue
        try:
            ts = int(meta.get("timestamp") or 0)
        except (TypeError, ValueError, OverflowError):
            ts = 0
        org = meta.get("Orgc") if isinstance(meta.get("Orgc"), Mapping) else {}
        out.append({"uuid": str(uuid), "info": str(meta.get("info") or ""),
                    "date": str(meta.get("date") or ""), "timestamp": ts,
                    "org": str(org.get("name") or ""),
                    "threat_level_id": str(meta.get("threat_level_id") or "")})
    out.sort(key=lambda e: (-e["timestamp"], e["uuid"]))
    return out


def _galaxy_names(tags, galaxies) -> Tuple[List[str], List[str]]:
    """(actors, ransomware) named by an event's or an attribute's galaxies and galaxy tags."""
    actors: List[str] = []
    ransomware: List[str] = []

    def take(gtype: str, value: str) -> None:
        value = str(value or "").strip()
        if not value:
            return
        if gtype in GALAXY_ACTOR_TYPES:
            _add(actors, value)
        elif gtype in GALAXY_RANSOMWARE_TYPES:
            _add(ransomware, value)

    for g in galaxies or []:
        if not isinstance(g, Mapping):
            continue
        for c in g.get("GalaxyCluster") or []:
            if isinstance(c, Mapping):
                take(str(c.get("type") or g.get("type") or ""), c.get("value"))
    for t in tags or []:
        name = t.get("name") if isinstance(t, Mapping) else None
        m = _GALAXY_TAG.match(str(name or ""))
        if m:
            take(m.group(1), m.group(2))
    return actors, ransomware


def _misp_attributes(event: Mapping) -> Iterable[Mapping]:
    """Every attribute of an event: its own, and those inside its objects. A deleted
    attribute is not one."""
    groups = [event.get("Attribute") or []]
    for obj in event.get("Object") or []:
        if isinstance(obj, Mapping) and not obj.get("deleted"):
            groups.append(obj.get("Attribute") or [])
    for attrs in groups:
        for a in attrs:
            if isinstance(a, Mapping) and not a.get("deleted"):
                yield a


def misp_event_intel(doc) -> Optional[dict]:
    """What one MISP event says, or None when ``doc`` is not an event.

    Returns ``{"uuid", "info", "date", "timestamp", "org", "threat_level_id", "actors",
    "ransomware", "cves", "domains", "cidrs", "hashes", "attributes", "indicators",
    "skipped"}``. ``attributes`` is how many the event carries, ``indicators`` how many
    became an indicator here, and ``skipped`` counts, by reason, the ones that did not."""
    if not isinstance(doc, Mapping):
        return None
    event = doc.get("Event") if isinstance(doc.get("Event"), Mapping) else doc
    if not isinstance(event, Mapping) or not event.get("uuid"):
        return None
    actors, ransomware = _galaxy_names(event.get("Tag"), event.get("Galaxy"))
    # What the EVENT is tagged with applies to every CVE in it. What one ATTRIBUTE is
    # tagged with names an adversary of that attribute only: hoisted to the event, it
    # named APT28 as exploiting a CVE when APT28 tagged only a C2 domain (review
    # 2026-11-22 follow-up, TF-4). The report still lists every adversary the event names.
    event_actors, event_ransomware = list(actors), list(ransomware)
    cve_tags: Dict[str, Dict[str, List[str]]] = {}
    cves: List[str] = []
    domains: List[str] = []
    cidrs: List[str] = []
    hashes: List[str] = []
    skipped: Dict[str, int] = {}
    n_attr = n_ind = 0

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for a in _misp_attributes(event):
        n_attr += 1
        atype = str(a.get("type") or "")
        value = str(a.get("value") or "")
        # an attribute's own galaxy tags name its adversary too
        more_actors, more_ransom = _galaxy_names(a.get("Tag"), a.get("Galaxy"))
        for x in more_actors:
            _add(actors, x)
        for x in more_ransom:
            _add(ransomware, x)
        if atype == "vulnerability":
            found = cves_in(value)
            if not found:
                skip("a vulnerability reference that is not a CVE id")
            for c in found:
                _add(cves, c)
                tags = cve_tags.setdefault(c, {"actors": [], "ransomware": []})
                for x in more_actors:
                    _add(tags["actors"], x)
                for x in more_ransom:
                    _add(tags["ransomware"], x)
            continue
        # a composite type is its parts, joined by a literal pipe in both type and value
        parts = list(zip(atype.split("|"), value.split("|"))) if "|" in atype else [(atype, value)]
        kinds = {t for t, _ in parts}
        if not kinds & {"domain", "hostname", "ip-src", "ip-dst", "ip", "md5", "sha1", "sha256"}:
            continue                                # not an indicator type MonitorCloud matches
        if a.get("to_ids") is not True:
            skip("not marked actionable (to_ids is false)")
            continue
        took = False
        for t, v in parts:
            if t in ("domain", "hostname"):
                got = _domain(v)
                target = domains
            elif t in ("ip-src", "ip-dst", "ip"):
                got = _ip(v)
                target = cidrs
            elif t in _HEX:
                got = _hash(v, t)
                target = hashes
            else:
                continue
            if got:
                _add(target, got)
                took = True
            else:
                skip(f"a {t} value that is not a {t}")
        if took:
            n_ind += 1

    org = event.get("Orgc") if isinstance(event.get("Orgc"), Mapping) else {}
    try:
        ts = int(event.get("timestamp") or 0)
    except (TypeError, ValueError, OverflowError):
        ts = 0
    return {"uuid": str(event.get("uuid")), "info": str(event.get("info") or ""),
            "date": str(event.get("date") or ""), "timestamp": ts,
            "org": str(org.get("name") or ""),
            "threat_level_id": str(event.get("threat_level_id") or ""),
            "actors": actors,
            "event_actors": event_actors, "event_ransomware": event_ransomware,
            "cve_tags": cve_tags, "ransomware": ransomware, "cves": cves,
            "domains": domains, "cidrs": cidrs, "hashes": hashes,
            "attributes": n_attr, "indicators": n_ind, "skipped": skipped}


# ── OpenCTI ───────────────────────────────────────────────────────────────────────────
#: GraphQL type names (``__typename``) of what an OpenCTI relationship can come FROM, and
#: which list of a CVE's intel each lands in. Malware is split on its own ``malware_types``.
_OPENCTI_ACTOR_TYPES = frozenset({"IntrusionSet", "ThreatActorGroup"})
_OPENCTI_CAMPAIGN_TYPES = frozenset({"Campaign"})


def opencti_relationship_intel(node) -> Optional[dict]:
    """One OpenCTI relationship whose target is a Vulnerability, as
    ``{"cve", "kind", "name", "relationship_type", "kev"}``; None when it is not one this
    feed reads (the target is not a CVE, or the source is not an adversary, a campaign or
    malware). ``kind`` is ``actor`` / ``campaign`` / ``ransomware`` / ``malware``."""
    if not isinstance(node, Mapping):
        return None
    to, frm = node.get("to"), node.get("from")
    if not isinstance(to, Mapping) or not isinstance(frm, Mapping):
        return None
    if to.get("__typename") != "Vulnerability":
        return None
    cve = cves_in(to.get("name"))
    name = str(frm.get("name") or "").strip()
    if not cve or not name:
        return None
    typename = frm.get("__typename")
    if typename in _OPENCTI_ACTOR_TYPES:
        kind = "actor"
    elif typename in _OPENCTI_CAMPAIGN_TYPES:
        kind = "campaign"
    elif typename == "Malware":
        types = [str(t).lower() for t in (frm.get("malware_types") or [])]
        kind = "ransomware" if "ransomware" in types else "malware"
    else:
        return None
    rtype = str(node.get("relationship_type") or "")
    if rtype and rtype not in _EXPLOITS:
        # "related-to" says only that the two are linked. Read as exploitation, an
        # intrusion set related to a CVE was shown exploiting it (TF-4).
        return None
    return {"cve": cve[0], "kind": kind, "name": name,
            "relationship_type": str(node.get("relationship_type") or ""),
            "kev": to.get("x_opencti_cisa_kev") is True}


def stix_pattern_indicators(pattern) -> dict:
    """The domains, addresses and file hashes a STIX pattern compares against.

    ``{"domains": [...], "cidrs": [...], "hashes": [...]}``. A pattern in another language,
    or one that names none of those object paths, gives three empty lists."""
    text = str(pattern or "")
    out = {"domains": [], "cidrs": [], "hashes": []}
    for v in _PAT_DOMAIN.findall(text):
        _add(out["domains"], _domain(v))
    for v in _PAT_IP.findall(text):
        _add(out["cidrs"], _ip(v))
    for algo, v in _PAT_HASH.findall(text):
        _add(out["hashes"], _hash(v, {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256"}[algo]))
    return out


def opencti_indicator_live(node) -> bool:
    """Is this indicator one to match on? Not when OpenCTI has revoked it, and not when it
    has switched its detection off (which it does when an indicator expires)."""
    return (isinstance(node, Mapping) and node.get("revoked") is not True
            and node.get("x_opencti_detection") is not False)


# ── assembling a feed ─────────────────────────────────────────────────────────────────
class FeedBuilder:
    """Accumulates what the sources say into one raw feed, remembering who said what."""

    def __init__(self) -> None:
        self._cve: Dict[str, dict] = {}
        self._ioc: Dict[str, List[str]] = {"domains": [], "cidrs": [], "hashes": []}
        self._ioc_sources: Dict[str, List[str]] = {}

    def _entry(self, cve: str) -> dict:
        return self._cve.setdefault(cve, {
            "name": "", "actors": [], "campaigns": [], "ransomware": [], "malware": [],
            "actively_exploited": False, "sources": [], "reports": [], "reports_total": 0})

    def cve(self, cve: str, source: str, *, actors=(), campaigns=(), ransomware=(),
            malware=(), actively_exploited: bool = False, report: str = "") -> None:
        e = self._entry(str(cve).upper())
        for dst, src in (("actors", actors), ("campaigns", campaigns),
                         ("ransomware", ransomware), ("malware", malware)):
            for x in src:
                _add(e[dst], str(x))
        e["actively_exploited"] = e["actively_exploited"] or bool(actively_exploited)
        _add(e["sources"], source)
        if report:
            if report not in e["reports"]:
                e["reports_total"] += 1
                if len(e["reports"]) < MAX_REPORTS_PER_CVE:
                    e["reports"].append(report)

    def indicators(self, source: str, *, domains=(), cidrs=(), hashes=()) -> int:
        n = 0
        for key, values in (("domains", domains), ("cidrs", cidrs), ("hashes", hashes)):
            for v in values:
                if v not in self._ioc[key]:
                    self._ioc[key].append(v)
                    n += 1
                _add(self._ioc_sources.setdefault(v, []), source)
        return n

    def misp_event(self, intel: Mapping, source: str) -> None:
        # The event's own tags, plus the tags on the attribute that names the CVE.
        # An intel dict from before cve_tags existed falls back to the event's list.
        ev_a = intel.get("event_actors", intel.get("actors")) or ()
        ev_r = intel.get("event_ransomware", intel.get("ransomware")) or ()
        per = intel.get("cve_tags") or {}
        for c in intel.get("cves") or []:
            own = per.get(c) or {}
            self.cve(c, source, actors=list(dict.fromkeys([*ev_a, *(own.get("actors") or ())])),
                     ransomware=list(dict.fromkeys([*ev_r, *(own.get("ransomware") or ())])),
                     report=intel.get("info") or "")
        self.indicators(source, domains=intel.get("domains") or (),
                        cidrs=intel.get("cidrs") or (), hashes=intel.get("hashes") or ())

    def opencti_relationship(self, rel: Mapping, source: str) -> None:
        key = {"actor": "actors", "campaign": "campaigns", "ransomware": "ransomware",
               "malware": "malware"}[rel["kind"]]
        self.cve(rel["cve"], source, actively_exploited=bool(rel.get("kev")),
                 **{key: [rel["name"]]})

    def counts(self) -> dict:
        actors = {a for e in self._cve.values() for a in e["actors"]}
        return {"cves": len(self._cve), "actors": len(actors),
                "domains": len(self._ioc["domains"]), "cidrs": len(self._ioc["cidrs"]),
                "hashes": len(self._ioc["hashes"])}

    def feed(self) -> dict:
        return {"cve": {k: dict(v) for k, v in sorted(self._cve.items())},
                "ioc": {k: list(v) for k, v in self._ioc.items()},
                "ioc_sources": {k: list(v) for k, v in self._ioc_sources.items()}}


def merge_raw(feeds: Iterable[Mapping]) -> dict:
    """Several raw feeds as one: every CVE's lists united in the order given, "actively
    exploited" true if any feed says so, every indicator once with all the sources that
    named it. Used to put each source's last good pull back together."""
    b = FeedBuilder()
    for feed in feeds:
        if not isinstance(feed, Mapping):
            continue
        for cve, e in (feed.get("cve") or {}).items():
            if not isinstance(e, Mapping):
                continue
            sources = [str(s) for s in (e.get("sources") or [])] or [""]
            for src in sources:
                b.cve(cve, src, actors=e.get("actors") or (), campaigns=e.get("campaigns") or (),
                      ransomware=e.get("ransomware") or (), malware=e.get("malware") or (),
                      actively_exploited=bool(e.get("actively_exploited")))
            entry = b._entry(str(cve).upper())
            for title in e.get("reports") or []:
                if title not in entry["reports"] and len(entry["reports"]) < MAX_REPORTS_PER_CVE:
                    entry["reports"].append(title)
            entry["reports_total"] += int(e.get("reports_total") or 0)
            entry["sources"] = [s for s in entry["sources"] if s]
            if e.get("name") and not entry["name"]:
                entry["name"] = str(e["name"])
        ioc = feed.get("ioc") or {}
        who = feed.get("ioc_sources") or {}
        for key in ("domains", "cidrs", "hashes"):
            for v in ioc.get(key) or []:
                for src in (who.get(v) or [""]):
                    b.indicators(src, **{key: [v]})
    out = b.feed()
    out["ioc_sources"] = {k: [s for s in v if s] for k, v in out["ioc_sources"].items()}
    return out
