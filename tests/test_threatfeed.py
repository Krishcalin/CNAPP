"""Live threat intelligence from MISP feeds and an OpenCTI platform (D33).

Four layers, each tested without a socket:

  engine/cnapp_threatfeed.py        what a MISP event and an OpenCTI answer are read as
  engine/cnapp_threatfeed_fetch.py  the pulls, over fake ``http_get`` / ``http_post_json``
  hub/cnapp_threatintel_refresh.py  the refresher: last good pull kept, bounds said
  hub API                           status for any reader, refresh for a platform admin

The MISP documents below are written to the MISP core format and the OpenCTI answers to its
GraphQL schema (the field names are the ones cnapp_threatfeed's docstring lists).
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_threatintel as TI  # noqa: E402
from engine import aws_vulnfeed_fetch as VF  # noqa: E402
from engine import cnapp_threatfeed as F  # noqa: E402
from engine import cnapp_threatfeed_fetch as X  # noqa: E402
from hub import cnapp_api  # noqa: E402
from hub import cnapp_threatintel_refresh as R  # noqa: E402
from hub.cnapp_api import Principal  # noqa: E402

U1 = "5a1b2c3d-0000-4000-8000-000000000001"
U2 = "5a1b2c3d-0000-4000-8000-000000000002"
SHA = "a" * 64


def attr(type_, value, to_ids=True, **kw):
    return {"uuid": "x", "type": type_, "category": "Network activity", "value": value,
            "to_ids": to_ids, "deleted": False, **kw}


def event(uuid=U1, info="Campaign exploiting Log4Shell", ts=1_700_000_100, attributes=(),
          objects=(), tags=(), galaxies=()):
    return {"Event": {"uuid": uuid, "info": info, "date": "2023-11-14", "timestamp": str(ts),
                      "threat_level_id": "1", "Orgc": {"name": "CIRCL", "uuid": "o"},
                      "Attribute": list(attributes), "Object": list(objects),
                      "Tag": list(tags), "Galaxy": list(galaxies)}}


EVENT = event(
    attributes=[
        attr("vulnerability", "CVE-2021-44228", to_ids=False),
        attr("domain", "Bad.Example.ORG"),
        attr("ip-dst", "198.51.100.7"),
        attr("sha256", SHA),
        attr("domain", "context-only.example.org", to_ids=False),
        attr("url", "https://shared-host.example.com/evil"),
        attr("domain|ip", "c2.example.net|203.0.113.9"),
        attr("ip-dst|port", "203.0.113.10|8443"),
        attr("filename|sha256", f"dropper.exe|{'b' * 64}"),
        attr("domain", "gone.example.org", deleted=True),
        attr("domain", "not a domain"),
        attr("vulnerability", "GHSA-jfh8-c2jp-5v3q"),
    ],
    objects=[{"name": "file", "Attribute": [attr("md5", "c" * 32)]}],
    tags=[{"name": "tlp:white"}, {"name": 'misp-galaxy:ransomware="Khonsari"'}],
    galaxies=[{"type": "threat-actor", "GalaxyCluster": [
        {"type": "threat-actor", "value": "Aquatic Panda",
         "tag_name": 'misp-galaxy:threat-actor="Aquatic Panda"'}]}])


# ── MISP: an event ───────────────────────────────────────────────────────────

def test_a_misp_event_gives_its_cves_actors_and_actionable_indicators():
    got = F.misp_event_intel(EVENT)
    assert got["cves"] == ["CVE-2021-44228"]
    assert got["actors"] == ["Aquatic Panda"] and got["ransomware"] == ["Khonsari"]
    assert got["domains"] == ["bad.example.org", "c2.example.net"]
    assert got["cidrs"] == ["198.51.100.7/32", "203.0.113.9/32", "203.0.113.10/32"]
    assert got["hashes"] == [SHA, "b" * 64, "c" * 32]
    assert got["info"] == "Campaign exploiting Log4Shell" and got["org"] == "CIRCL"


def test_an_indicator_not_marked_actionable_is_context_not_a_blocklist_entry():
    got = F.misp_event_intel(EVENT)
    assert "context-only.example.org" not in got["domains"]
    assert got["skipped"]["not marked actionable (to_ids is false)"] == 1


def test_a_url_is_never_turned_into_a_blocked_host():
    """A malicious page on a shared host would flag every resource naming that host."""
    got = F.misp_event_intel(EVENT)
    assert not any("shared-host" in d for d in got["domains"])


def test_a_deleted_attribute_and_a_value_that_is_not_its_type_are_not_indicators():
    got = F.misp_event_intel(EVENT)
    assert "gone.example.org" not in got["domains"]
    assert got["skipped"]["a domain value that is not a domain"] == 1
    assert got["skipped"]["a vulnerability reference that is not a CVE id"] == 1


def test_a_cve_is_read_whether_or_not_it_is_marked_actionable():
    assert F.misp_event_intel(event(attributes=[attr("vulnerability", "cve-2024-3400",
                                                     to_ids=False)]))["cves"] == ["CVE-2024-3400"]


def test_an_attributes_own_galaxy_tag_names_the_adversary_too():
    ev = event(attributes=[attr("domain", "x.example.org",
                                Tag=[{"name": 'misp-galaxy:mitre-intrusion-set="APT29 - G0016"'}])])
    assert F.misp_event_intel(ev)["actors"] == ["APT29 - G0016"]


def test_a_galaxy_of_another_type_names_nobody():
    ev = event(tags=[{"name": 'misp-galaxy:sector="Finance"'}, {"name": "tlp:amber"}])
    got = F.misp_event_intel(ev)
    assert got["actors"] == [] and got["ransomware"] == []


@pytest.mark.parametrize("doc", [None, [], "x", {}, {"Event": {}}, {"Event": "x"}])
def test_something_that_is_not_an_event_is_not_read_as_one(doc):
    assert F.misp_event_intel(doc) is None


def test_a_manifest_lists_its_events_newest_first():
    manifest = {U1: {"info": "old", "date": "2023-01-01", "timestamp": "100", "Orgc": {"name": "A"}},
                U2: {"info": "new", "date": "2024-01-01", "timestamp": "200", "Orgc": {"name": "B"}},
                "junk": "not an object"}
    got = F.misp_manifest_events(manifest)
    assert [(e["uuid"], e["info"], e["org"]) for e in got] == [(U2, "new", "B"), (U1, "old", "A")]
    assert F.misp_manifest_events(["not", "an", "object"]) == []


# ── OpenCTI ──────────────────────────────────────────────────────────────────

def rel(typename, name, cve="CVE-2021-44228", kev=False, rtype="targets", **more):
    return {"relationship_type": rtype,
            "from": {"__typename": typename, "name": name, **more},
            "to": {"__typename": "Vulnerability", "name": cve, "x_opencti_cisa_kev": kev}}


def test_an_opencti_relationship_names_who_goes_with_the_cve():
    assert F.opencti_relationship_intel(rel("IntrusionSet", "APT41")) == {
        "cve": "CVE-2021-44228", "kind": "actor", "name": "APT41",
        "relationship_type": "targets", "kev": False}
    assert F.opencti_relationship_intel(rel("ThreatActorGroup", "Hafnium"))["kind"] == "actor"
    assert F.opencti_relationship_intel(rel("Campaign", "Op X"))["kind"] == "campaign"


def test_malware_is_ransomware_only_when_opencti_types_it_so():
    assert F.opencti_relationship_intel(
        rel("Malware", "Conti", rtype="exploits", malware_types=["ransomware"]))["kind"] == "ransomware"
    assert F.opencti_relationship_intel(
        rel("Malware", "Cobalt Strike", malware_types=["backdoor"]))["kind"] == "malware"
    assert F.opencti_relationship_intel(rel("Malware", "Unknown"))["kind"] == "malware"


def test_actively_exploited_comes_only_from_opencti_s_kev_flag():
    assert F.opencti_relationship_intel(rel("IntrusionSet", "A", kev=True))["kev"] is True
    assert F.opencti_relationship_intel(rel("IntrusionSet", "A", kev=None))["kev"] is False


@pytest.mark.parametrize("node", [
    None, {}, rel("Tool", "nmap"), rel("IntrusionSet", ""), rel("IntrusionSet", "A", cve="not-a-cve"),
    {"from": {"__typename": "IntrusionSet", "name": "A"}, "to": {"__typename": "Malware", "name": "x"}},
])
def test_a_relationship_this_feed_does_not_read_is_left_out(node):
    assert F.opencti_relationship_intel(node) is None


def test_a_stix_pattern_gives_its_domain_address_and_hash():
    assert F.stix_pattern_indicators("[domain-name:value = 'Evil.Example.com']")["domains"] == ["evil.example.com"]
    assert F.stix_pattern_indicators("[ipv4-addr:value = '198.51.100.3']")["cidrs"] == ["198.51.100.3/32"]
    assert F.stix_pattern_indicators(f"[ file:hashes.'SHA-256' = '{SHA}' ]")["hashes"] == [SHA]
    assert F.stix_pattern_indicators(f"[ file:hashes.MD5 = '{'d' * 32}' ]")["hashes"] == ["d" * 32]


def test_a_pattern_naming_none_of_those_gives_nothing():
    for p in ("[url:value = 'https://shared.example.com/x']", "rule yara { }", None, ""):
        assert F.stix_pattern_indicators(p) == {"domains": [], "cidrs": [], "hashes": []}
    # a hash of the wrong length for its algorithm is not a hash
    assert F.stix_pattern_indicators("[file:hashes.MD5 = 'abc']")["hashes"] == []


def test_a_revoked_or_switched_off_indicator_is_not_matched_on():
    assert F.opencti_indicator_live({"revoked": False, "x_opencti_detection": True})
    assert F.opencti_indicator_live({})
    assert not F.opencti_indicator_live({"revoked": True})
    assert not F.opencti_indicator_live({"x_opencti_detection": False})


# ── assembling and merging ───────────────────────────────────────────────────

def test_the_builder_remembers_who_said_what_and_caps_report_titles():
    b = F.FeedBuilder()
    for i in range(7):
        b.cve("cve-2021-44228", "feed A", actors=["X"], report=f"report {i}")
    b.cve("CVE-2021-44228", "feed B", ransomware=["Conti"], actively_exploited=True)
    b.indicators("feed A", domains=["a.example.org"])
    b.indicators("feed B", domains=["a.example.org"], hashes=[SHA])
    feed = b.feed()
    e = feed["cve"]["CVE-2021-44228"]
    assert e["actors"] == ["X"] and e["ransomware"] == ["Conti"] and e["actively_exploited"] is True
    assert e["sources"] == ["feed A", "feed B"]
    assert len(e["reports"]) == F.MAX_REPORTS_PER_CVE and e["reports_total"] == 7
    assert feed["ioc"]["domains"] == ["a.example.org"]
    assert feed["ioc_sources"]["a.example.org"] == ["feed A", "feed B"]
    assert b.counts() == {"cves": 1, "actors": 1, "domains": 1, "cidrs": 0, "hashes": 1}


def test_a_live_feed_is_laid_over_the_pack_and_says_whose_each_statement_is():
    base = TI.normalize_feed({"cve": {"CVE-2021-44228": {
        "name": "Log4Shell", "actors": ["Hafnium"], "actively_exploited": True}},
        "ioc": {"domains": ["old.example.com"]}}, source=TI.CURATED_PACK)
    b = F.FeedBuilder()
    b.cve("CVE-2021-44228", "MISP X", actors=["Aquatic Panda", "Hafnium"], report="r")
    b.cve("CVE-2024-3400", "MISP X", actors=["UTA0218"])
    b.indicators("MISP X", domains=["new.example.org"], cidrs=["198.51.100.7/32"])
    merged = TI.merge_feeds(base, TI.normalize_feed(b.feed()))
    e = merged["cve"]["CVE-2021-44228"]
    assert e["name"] == "Log4Shell" and e["actors"] == ["Hafnium", "Aquatic Panda"]
    assert e["sources"] == [TI.CURATED_PACK, "MISP X"] and e["actively_exploited"] is True
    assert merged["cve"]["CVE-2024-3400"]["sources"] == ["MISP X"]
    assert merged["domains"] == {"old.example.com", "new.example.org"}
    assert TI.ioc_sources(merged, "new.example.org") == ["MISP X"]
    assert TI.ioc_sources(merged, "old.example.com") == [TI.CURATED_PACK]
    assert TI.match_cidr(merged, "198.51.100.7") == "198.51.100.7/32"
    # the pack itself is untouched, and no live feed leaves it as it was
    assert base["cve"]["CVE-2021-44228"]["actors"] == ["Hafnium"]
    assert TI.merge_feeds(base, None) is base


def test_per_source_pulls_merge_back_into_one_feed():
    a, b = F.FeedBuilder(), F.FeedBuilder()
    a.cve("CVE-2021-44228", "A", actors=["X"], report="one")
    a.indicators("A", domains=["a.example.org"])
    b.cve("CVE-2021-44228", "B", actors=["Y"], actively_exploited=True, report="two")
    merged = F.merge_raw([a.feed(), b.feed(), "junk"])
    e = merged["cve"]["CVE-2021-44228"]
    assert e["actors"] == ["X", "Y"] and e["sources"] == ["A", "B"]
    assert e["actively_exploited"] is True and e["reports_total"] == 2
    assert merged["ioc_sources"] == {"a.example.org": ["A"]}


def test_a_subdomain_of_a_flagged_domain_matches_and_a_lookalike_does_not():
    """Suffix matching is by whole labels, and stays one lookup per label however many
    domains the feed holds (a live feed carries tens of thousands)."""
    feed = TI.normalize_feed({"ioc": {"domains": ["evil.example.org"] +
                                      [f"d{i}.example.net" for i in range(20000)]}})
    assert TI.match_domain(feed, "evil.example.org") == "evil.example.org"
    assert TI.match_domain(feed, "a.b.Evil.Example.org.") == "evil.example.org"
    assert TI.match_domain(feed, "notevil.example.org") is None
    assert TI.match_domain(feed, "evil.example.org.attacker.test") is None
    assert TI.match_domain(feed, "example.org") is None
    assert TI.match_domain(feed, "d19999.example.net") == "d19999.example.net"


# ── the pulls, over fakes ────────────────────────────────────────────────────

class FakeFeed:
    """A MISP feed directory served from memory. Records every URL asked for."""

    def __init__(self, base, events, broken=()):
        self.base = base.rstrip("/")
        self.events = {e["Event"]["uuid"]: e for e in events}
        self.broken = set(broken)
        self.asked = []

    def get(self, url, *, allowed_hosts, max_bytes, timeout=None, headers=None):
        self.asked.append(url)
        assert allowed_hosts == {"feeds.example.org"}, "only the feed's own host is allowed"
        assert url.startswith(self.base + "/")
        name = url[len(self.base) + 1:]
        if name == "manifest.json":
            return json.dumps({u: {"info": e["Event"]["info"], "date": e["Event"]["date"],
                                   "timestamp": e["Event"]["timestamp"],
                                   "Orgc": e["Event"]["Orgc"]}
                               for u, e in self.events.items()}).encode()
        uuid = name[:-len(".json")]
        if uuid in self.broken:
            raise VF.LayerFetchError("feed fetch failed: 500")
        return json.dumps(self.events[uuid]).encode()


def test_a_misp_feed_pull_reads_the_newest_events_and_says_how_many_of_how_many():
    old = event(uuid=U1, info="old report", ts=100,
                attributes=[attr("domain", "old.example.org")])
    new = event(uuid=U2, info="new report", ts=200,
                attributes=[attr("vulnerability", "CVE-2024-3400"), attr("domain", "new.example.org")])
    feed = FakeFeed("https://feeds.example.org/osint", [old, new])
    src = X.MispFeed(name="Test feed", url="https://feeds.example.org/osint/", max_events=1)
    out = X.fetch_all([src], http_get=feed.get, http_post_json=None)
    r = out["sources"][0]
    assert r["ok"] and (r["events_read"], r["events_total"]) == (1, 2)
    assert r["detail"] == "the 1 most recently updated of 2 events"
    assert r["host"] == "feeds.example.org" and r["kind"] == "misp-feed"
    assert out["feed"]["ioc"]["domains"] == ["new.example.org"], "only the newest event was read"
    assert out["feed"]["cve"]["CVE-2024-3400"]["sources"] == ["Test feed"]
    assert [x["title"] for x in out["reports"]] == ["new report"]
    assert feed.asked == ["https://feeds.example.org/osint/manifest.json",
                          f"https://feeds.example.org/osint/{U2}.json"]


def test_an_event_that_cannot_be_read_is_counted_and_the_rest_are_kept():
    a = event(uuid=U1, ts=100, attributes=[attr("domain", "a.example.org")])
    b = event(uuid=U2, ts=200, attributes=[attr("domain", "b.example.org")])
    feed = FakeFeed("https://feeds.example.org/osint", [a, b], broken=[U2])
    out = X.fetch_all([X.MispFeed("F", "https://feeds.example.org/osint")],
                      http_get=feed.get, http_post_json=None)
    r = out["sources"][0]
    assert r["ok"] and r["events_read"] == 1 and r["events_failed"] == 1
    assert "1 could not be read" in r["detail"]
    assert out["feed"]["ioc"]["domains"] == ["a.example.org"]


def test_a_feed_whose_manifest_cannot_be_read_fails_with_the_reason():
    def get(url, **kw):
        raise VF.LayerFetchError("feed fetch failed: timed out")
    out = X.fetch_all([X.MispFeed("F", "https://feeds.example.org/osint")],
                      http_get=get, http_post_json=None)
    r = out["sources"][0]
    assert r["ok"] is False and "manifest could not be read" in r["detail"] and "timed out" in r["detail"]


def test_a_manifest_key_that_is_not_a_uuid_never_becomes_a_path():
    asked = []

    def get(url, **kw):
        asked.append(url)
        if url.endswith("manifest.json"):
            return json.dumps({"../../etc/passwd": {"info": "x", "timestamp": "9"},
                               U1: {"info": "ok", "timestamp": "1"}}).encode()
        return json.dumps(event(uuid=U1)).encode()
    out = X.fetch_all([X.MispFeed("F", "https://feeds.example.org/osint")],
                      http_get=get, http_post_json=None)
    assert not any("passwd" in u for u in asked)
    assert out["sources"][0]["events_failed"] == 1 and out["sources"][0]["events_read"] == 1


class FakeOpenCti:
    def __init__(self, relationships, indicators, fail=None):
        self.data = {"stixCoreRelationships": relationships, "indicators": indicators}
        self.fail = fail or {}
        self.calls = []

    def post(self, url, body, *, allowed_hosts, max_bytes, timeout=None, headers=None):
        self.calls.append({"url": url, "headers": dict(headers or {}), "variables": body["variables"]})
        assert url == "https://cti.example.org/graphql" and allowed_hosts == {"cti.example.org"}
        root = "stixCoreRelationships" if "stixCoreRelationships" in body["query"] else "indicators"
        if root in self.fail:
            return json.dumps({"errors": [{"message": self.fail[root]}]}).encode()
        nodes = self.data[root]
        start = int(body["variables"]["after"] or 0)
        first = body["variables"]["first"]
        page = nodes[start:start + first]
        end = start + len(page)
        return json.dumps({"data": {root: {
            "pageInfo": {"hasNextPage": end < len(nodes), "endCursor": str(end),
                         "globalCount": len(nodes)},
            "edges": [{"node": n} for n in page]}}}).encode()


def test_an_opencti_pull_reads_relationships_and_indicators_with_the_bearer_token():
    cti = FakeOpenCti(
        [rel("IntrusionSet", "APT41", kev=True), rel("Malware", "Conti", malware_types=["ransomware"])],
        [{"name": "i1", "pattern": "[domain-name:value = 'c2.example.org']", "pattern_type": "stix",
          "revoked": False, "x_opencti_detection": True},
         {"name": "i2", "pattern": "[domain-name:value = 'old.example.org']", "pattern_type": "stix",
          "revoked": True},
         {"name": "i3", "pattern": "title: x", "pattern_type": "sigma"}])
    src = X.OpenCti(name="Our OpenCTI", url="https://cti.example.org/", token="s3cret-token")
    out = X.fetch_all([src], http_get=None, http_post_json=cti.post)
    r = out["sources"][0]
    assert r["ok"] and r["relationships_read"] == 2 and r["indicators_read"] == 3
    assert r["unparsed_patterns"] == 1, "the sigma rule is not an identifier to match"
    e = out["feed"]["cve"]["CVE-2021-44228"]
    assert e["actors"] == ["APT41"] and e["ransomware"] == ["Conti"] and e["actively_exploited"] is True
    assert out["feed"]["ioc"]["domains"] == ["c2.example.org"], "the revoked indicator is left out"
    assert all(c["headers"]["Authorization"] == "Bearer s3cret-token" for c in cti.calls)
    assert "s3cret-token" not in json.dumps(out), "the token is in no result"
    assert "s3cret-token" not in repr(src)


def test_an_opencti_pull_stops_at_its_bound_and_says_so():
    cti = FakeOpenCti([rel("IntrusionSet", f"A{i}", cve=f"CVE-2024-{1000 + i}") for i in range(450)], [])
    src = X.OpenCti("C", "https://cti.example.org", token="t", max_relationships=300)
    r = X.fetch_all([src], http_get=None, http_post_json=cti.post)["sources"][0]
    assert r["relationships_read"] == 300 and r["relationships_total"] == 450
    assert "the first 300 of 450 vulnerability relationships" in r["detail"]


def test_one_failed_opencti_query_keeps_the_other_and_is_reported():
    cti = FakeOpenCti([rel("IntrusionSet", "APT41")], [], fail={"indicators": "You must be logged in to do this."})
    r = X.fetch_all([X.OpenCti("C", "https://cti.example.org", token="t")],
                    http_get=None, http_post_json=cti.post)["sources"][0]
    assert r["ok"] and r.get("partial") is True
    assert "indicators: You must be logged in to do this." in r["detail"]


def test_an_opencti_source_with_no_token_is_not_asked():
    cti = FakeOpenCti([], [])
    r = X.fetch_all([X.OpenCti("C", "https://cti.example.org")],
                    http_get=None, http_post_json=cti.post)["sources"][0]
    assert r["ok"] is False and "no API token" in r["detail"] and cti.calls == []


# ── the hardened POST ────────────────────────────────────────────────────────

def test_the_post_helper_refuses_http_and_a_host_that_is_not_allowed():
    with pytest.raises(VF.LayerFetchError, match="https"):
        VF.http_post_json("http://cti.example.org/graphql", {}, allowed_hosts={"cti.example.org"},
                          max_bytes=10)
    with pytest.raises(VF.LayerFetchError, match="not allowed"):
        VF.http_post_json("https://other.example.org/graphql", {},
                          allowed_hosts={"cti.example.org"}, max_bytes=10)


# ── the refresher ────────────────────────────────────────────────────────────

def _fetcher(state):
    """A fetch that answers from ``state[name]``: a raw-feed builder callable, or an error."""
    def fetch(sources, **kw):
        src = sources[0]
        got = state[src.name]
        if isinstance(got, Exception):
            raise got
        if got is None:
            return {"feed": F.empty_feed(), "reports": [],
                    "sources": [{"name": src.name, "kind": src.kind, "host": "h", "ok": False,
                                 "detail": "the manifest could not be read: timed out"}]}
        b = F.FeedBuilder()
        got(b, src.name)
        return {"feed": b.feed(), "reports": [{"source": src.name, "title": "t", "timestamp": 5}],
                "sources": [{"name": src.name, "kind": src.kind, "host": "h", "ok": True,
                             "detail": "all 1 events"}]}
    return fetch


A = X.MispFeed("Feed A", "https://a.example.org/f")
B = X.MispFeed("Feed B", "https://b.example.org/f")


def test_a_refresh_holds_each_sources_pull_and_merges_them():
    state = {"Feed A": lambda b, n: b.cve("CVE-2021-44228", n, actors=["X"]),
             "Feed B": lambda b, n: b.indicators(n, domains=["b.example.org"])}
    ref = R.ThreatIntelRefresher([A, B], fetcher=_fetcher(state), clock=lambda: 1000)
    assert ref.feed() is None and ref.status()["sources"][0]["provenance"] == "never fetched"
    st = ref.refresh(triggered_by="root")
    assert st["counts"] == {"cves": 1, "actors": 1, "domains": 1, "cidrs": 0, "hashes": 0}
    assert [(s["name"], s["provenance"], s["ok"]) for s in st["sources"]] == [
        ("Feed A", "live", True), ("Feed B", "live", True)]
    assert st["fetched_at_epoch"] == 1000 and st["triggered_by"] == "root"
    assert st["any_source_failed"] is False and st["reports_total"] == 2
    assert ref.feed()["cve"]["CVE-2021-44228"]["sources"] == ["Feed A"]


def test_a_source_that_fails_keeps_its_last_good_pull_and_is_marked_stale():
    state = {"Feed A": lambda b, n: b.cve("CVE-2021-44228", n, actors=["X"]),
             "Feed B": lambda b, n: b.indicators(n, domains=["b.example.org"])}
    ref = R.ThreatIntelRefresher([A, B], fetcher=_fetcher(state), clock=lambda: 1000)
    sha = ref.refresh()["feed_sha256"]
    state["Feed A"] = None                                    # the next pull of A fails
    st = ref.refresh()
    a = st["sources"][0]
    assert (a["provenance"], a["ok"]) == ("stale", False)
    assert "the last attempt failed" in a["detail"] and "timed out" in a["detail"]
    assert st["any_source_failed"] is True
    assert ref.feed()["cve"]["CVE-2021-44228"]["actors"] == ["X"], "the intelligence is not erased"
    assert st["feed_sha256"] == sha, "and the feed did not change"


def test_a_source_that_raises_is_a_failed_source_not_a_failed_refresh():
    state = {"Feed A": RuntimeError("boom"),
             "Feed B": lambda b, n: b.indicators(n, domains=["b.example.org"])}
    st = R.ThreatIntelRefresher([A, B], fetcher=_fetcher(state)).refresh()
    assert st["sources"][0]["ok"] is False and st["sources"][0]["provenance"] == "unavailable"
    assert "boom" in st["sources"][0]["detail"]
    assert st["counts"]["domains"] == 1


def test_a_source_that_has_never_answered_is_not_reported_as_fresh():
    st = R.ThreatIntelRefresher([A], fetcher=_fetcher({"Feed A": None})).refresh()
    s = st["sources"][0]
    assert s["provenance"] == "unavailable" and s["fetched_at_epoch"] is None and s["cves"] == 0


def test_the_pulls_survive_a_restart_and_say_they_are_persisted(tmp_path):
    out = str(tmp_path / "ti.json")
    state = {"Feed A": lambda b, n: b.cve("CVE-2021-44228", n, actors=["X"])}
    R.ThreatIntelRefresher([A], out_path=out, fetcher=_fetcher(state), clock=lambda: 77).refresh()
    again = R.ThreatIntelRefresher([A], out_path=out, fetcher=_fetcher(state))
    st = again.status()
    assert st["counts"]["cves"] == 1 and st["fetched_at_epoch"] == 77
    assert st["sources"][0]["provenance"] == "persisted"
    # a source the operator removed is dropped with its intelligence
    other = R.ThreatIntelRefresher([B], out_path=out, fetcher=_fetcher(state))
    assert other.feed() is None and other.status()["counts"]["cves"] == 0


def test_a_cache_that_is_not_this_hubs_is_ignored_and_said(tmp_path):
    out = tmp_path / "ti.json"
    out.write_text('{"format_version": 99}')
    ref = R.ThreatIntelRefresher([A], out_path=str(out), fetcher=_fetcher({}))
    assert ref.feed() is None and "could not be read" in ref.status()["last_error"]


def test_the_status_never_carries_a_token_or_a_full_url():
    src = X.OpenCti("C", "https://cti.example.org/base?x=1", token="s3cret")
    st = R.ThreatIntelRefresher([src], fetcher=_fetcher({"C": None})).refresh()
    blob = json.dumps(st)
    assert "s3cret" not in blob and "base?x=1" not in blob
    assert st["sources"][0]["host"] == "cti.example.org"


def test_from_env_is_off_without_the_flag_and_without_a_source():
    assert R.from_env({}) is None
    assert R.from_env({"CNAPP_THREATINTEL_LIVE_FETCH": "1"}) is None
    assert R.from_env({"CNAPP_THREATINTEL_MISP_FEEDS": "https://a.example.org/f"}) is None


def test_from_env_reads_named_feeds_and_refuses_plain_http():
    srcs = R.sources_from_env({
        "CNAPP_THREATINTEL_MISP_FEEDS": "CIRCL OSINT=https://a.example.org/f, https://b.example.org/g "
                                        "http://plain.example.org/h",
        "CNAPP_THREATINTEL_MISP_MAX_EVENTS": "7",
        "CNAPP_THREATINTEL_OPENCTI_URL": "https://cti.example.org",
        "CNAPP_THREATINTEL_OPENCTI_TOKEN": "tok"})
    assert [(s.name, s.kind) for s in srcs] == [
        ("CIRCL OSINT", "misp-feed"), ("MISP feed (b.example.org)", "misp-feed"), ("OpenCTI", "opencti")]
    assert srcs[0].max_events == 7 and srcs[2].token == "tok"
    ref = R.from_env({"CNAPP_THREATINTEL_LIVE_FETCH": "true",
                      "CNAPP_THREATINTEL_MISP_FEEDS": "https://a.example.org/f",
                      "CNAPP_THREATINTEL_REFRESH_MINUTES": "1"}, fetcher=_fetcher({}))
    assert ref.status()["auto_refresh_minutes"] == R.MIN_AUTO_MINUTES, "never faster than the floor"


# ── the API ──────────────────────────────────────────────────────────────────

pytestmark_api = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

SUPER = Principal(subject="root", is_superadmin=True)
AUDITOR = Principal(subject="viewer", memberships={"ws-default": "auditor"})
ADMIN = Principal(subject="adm", memberships={"ws-default": "admin"})


def _svc(refresher=None):
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    return PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                           cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                           secret_reader=lambda r: "x", workspaces=WorkspaceStore(reg._be),
                           clock=lambda: 1700000000, threatintel_refresher=refresher)


def _client(svc, principal=SUPER):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))


def _live():
    return R.ThreatIntelRefresher(
        [A], clock=lambda: 1700000000,
        fetcher=_fetcher({"Feed A": lambda b, n: (b.cve("CVE-2021-44228", n, actors=["Fresh Actor"]),
                                                   b.cve("CVE-2099-0001", n, actors=["New Actor"]))}))


@pytestmark_api
def test_the_status_is_dormant_and_still_names_the_pack_when_not_enabled():
    st = _client(_svc()).get("/org/threatintel/status").json()
    assert st["enabled"] is False and st["sources"] == []
    assert st["pack"]["name"] == TI.CURATED_PACK and st["pack"]["cves"] > 0
    assert st["total"]["cves"] == st["pack"]["cves"]


@pytestmark_api
def test_refresh_is_409_with_how_to_enable_it_when_no_source_is_configured():
    r = _client(_svc()).post("/org/threatintel/refresh")
    assert r.status_code == 409 and "CNAPP_THREATINTEL_LIVE_FETCH" in r.json()["detail"]


@pytestmark_api
def test_any_reader_sees_the_status_and_only_a_platform_admin_refreshes():
    svc = _svc(_live())
    assert _client(svc, AUDITOR).get("/org/threatintel/status").status_code == 200
    assert _client(svc, AUDITOR).post("/org/threatintel/refresh").status_code == 403
    assert _client(svc, ADMIN).post("/org/threatintel/refresh").status_code == 403
    assert _client(svc, SUPER).post("/org/threatintel/refresh").status_code == 200


@pytestmark_api
def test_a_refresh_changes_what_the_service_enriches_with_no_restart():
    svc = _svc(_live())
    before = TI.cve_intel(svc._threat_feed(), "CVE-2021-44228")
    assert "Fresh Actor" not in before["actors"] and before["sources"] == [TI.CURATED_PACK]
    assert TI.cve_intel(svc._threat_feed(), "CVE-2099-0001") is None
    st = _client(svc).post("/org/threatintel/refresh").json()
    assert st["counts"]["cves"] == 2 and st["total"]["cves"] == st["pack"]["cves"] + 1
    after = TI.cve_intel(svc._threat_feed(), "CVE-2021-44228")
    assert after["actors"][-1] == "Fresh Actor" and after["name"] == "Log4Shell"
    assert after["sources"] == [TI.CURATED_PACK, "Feed A"]
    assert TI.cve_intel(svc._threat_feed(), "CVE-2099-0001")["actors"] == ["New Actor"]
