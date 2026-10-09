#!/usr/bin/env python3
"""Threat-intel enrichment engine (engine/aws_threatintel.py).

Pure-engine tests: the bundled default pack loads, the lookups (CVE actor/campaign,
IOC hash/domain/CIDR), the read-time vuln overlay, the estate roll-up, and the opt-in
Ed25519 fail-closed verify for an operator-supplied feed. No AWS, no hub.
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_threatintel as ti
from engine import aws_ed25519

EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


class TestDefaultPack(unittest.TestCase):
    def setUp(self):
        self.feed = ti.load_feed()

    def test_default_pack_loads_log4shell(self):
        intel = ti.cve_intel(self.feed, "CVE-2021-44228")
        self.assertIsNotNone(intel)
        self.assertTrue(intel["actively_exploited"])
        self.assertTrue(intel["ransomware"])
        self.assertEqual(intel["name"], "Log4Shell")

    def test_cve_lookup_is_case_insensitive(self):
        self.assertIsNotNone(ti.cve_intel(self.feed, "cve-2021-44228"))

    def test_unknown_cve_is_none(self):
        self.assertIsNone(ti.cve_intel(self.feed, "CVE-2099-0000"))

    def test_curated_through_present(self):
        self.assertTrue(self.feed["curated_through"])


class TestLookups(unittest.TestCase):
    def setUp(self):
        self.feed = ti.normalize_feed({
            "cve": {"CVE-1": {"name": "x", "actors": ["APT-X"], "campaigns": ["c1"],
                              "ransomware": ["RW"], "actively_exploited": True}},
            "ioc": {"domains": ["bad.example.com"], "cidrs": ["198.51.100.0/24"],
                    "hashes": [EICAR]}})

    def test_match_hash(self):
        self.assertTrue(ti.match_hash(self.feed, EICAR.upper()))
        self.assertFalse(ti.match_hash(self.feed, "deadbeef"))

    def test_match_domain_exact_and_subdomain(self):
        self.assertEqual(ti.match_domain(self.feed, "bad.example.com"), "bad.example.com")
        self.assertEqual(ti.match_domain(self.feed, "sub.bad.example.com"), "bad.example.com")
        self.assertIsNone(ti.match_domain(self.feed, "good.example.com"))

    def test_match_cidr_overlap_and_version(self):
        self.assertEqual(ti.match_cidr(self.feed, "198.51.100.42"), "198.51.100.0/24")
        self.assertEqual(ti.match_cidr(self.feed, "198.51.100.0/25"), "198.51.100.0/24")
        self.assertIsNone(ti.match_cidr(self.feed, "10.0.0.0/8"))
        self.assertIsNone(ti.match_cidr(self.feed, "::1"))          # v6 vs v4 — no match
        self.assertIsNone(ti.match_cidr(self.feed, "not-an-ip"))


class TestNormalizeDefensive(unittest.TestCase):
    def test_malformed_sections_degrade_not_raise(self):
        feed = ti.normalize_feed({"cve": {"CVE-1": "oops"}, "ioc": {"cidrs": ["nope", "10.0.0.0/8"]}})
        self.assertEqual(feed["cve"], {})                           # bad cve entry dropped
        self.assertEqual(len(feed["cidrs"]), 1)                     # bad cidr dropped, good kept

    def test_none_is_empty_feed(self):
        feed = ti.normalize_feed(None)
        self.assertEqual(feed["cve"], {})
        self.assertEqual(feed["domains"], set())


class TestEnrich(unittest.TestCase):
    def setUp(self):
        self.feed = ti.load_feed()

    def test_enrich_stamps_intel_and_active_flag(self):
        out = ti.enrich_vuln(self.feed, {"cve": "CVE-2021-44228", "severity": "CRITICAL"})
        self.assertIsNotNone(out["threat_intel"])
        self.assertTrue(out["ti_actively_exploited"])
        self.assertEqual(out["severity"], "CRITICAL")               # original fields kept

    def test_enrich_unknown_cve_is_explicit_none(self):
        out = ti.enrich_vuln(self.feed, {"cve": "CVE-2099-0000"})
        self.assertIsNone(out["threat_intel"])
        self.assertFalse(out["ti_actively_exploited"])

    def test_enrich_does_not_mutate_input(self):
        row = {"cve": "CVE-2021-44228"}
        ti.enrich_vuln(self.feed, row)
        self.assertNotIn("threat_intel", row)

    def test_summarize_counts_and_tops(self):
        feed = ti.normalize_feed({"cve": {
            "CVE-1": {"actors": ["APT-X"], "ransomware": ["RW"], "actively_exploited": True},
            "CVE-2": {"actors": ["APT-X"], "ransomware": [], "actively_exploited": False}}})
        s = ti.summarize(feed, [{"cve": "CVE-1"}, {"cve": "CVE-2"}, {"cve": "CVE-9"}])
        self.assertEqual(s["enriched"], 2)
        self.assertEqual(s["actively_exploited"], 1)
        self.assertEqual(s["top_actors"][0], {"name": "APT-X", "count": 2})


class TestSignedFeed(unittest.TestCase):
    def _write(self, feed_dict, sign_with=None):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "ti.json")
        raw = json.dumps(feed_dict).encode()
        with open(p, "wb") as f:
            f.write(raw)
        if sign_with is not None:
            sig = aws_ed25519.sign(sign_with, raw)
            with open(p + ".sig", "w", encoding="utf-8") as f:
                f.write(sig.hex())
        return p

    def test_valid_signature_loads(self):
        seed = b"\x01" * 32
        pub = aws_ed25519.publickey(seed)
        p = self._write({"cve": {"CVE-7": {"actors": ["Z"]}}}, sign_with=seed)
        feed = ti.load_feed(p, pubkey=pub.hex())
        self.assertIsNotNone(ti.cve_intel(feed, "CVE-7"))

    def test_bad_signature_is_rejected_fail_closed(self):
        seed = b"\x01" * 32
        other = aws_ed25519.publickey(b"\x02" * 32)       # a DIFFERENT key
        p = self._write({"cve": {"CVE-7": {"actors": ["Z"]}}}, sign_with=seed)
        feed = ti.load_feed(p, pubkey=other.hex())        # verify fails → empty feed
        self.assertEqual(feed["cve"], {})

    def test_unsigned_loads_when_no_key(self):
        p = self._write({"cve": {"CVE-7": {"actors": ["Z"]}}})
        feed = ti.load_feed(p)                            # no pubkey → back-compat load
        self.assertIsNotNone(ti.cve_intel(feed, "CVE-7"))


# ── hub wiring (service-level; reuses the ingest-service harness) ─────────────
class TestThreatIntelService(unittest.TestCase):
    def _h(self):
        from test_ingest_service import _svc, _trivy_sarif, ACCT, INST
        return _svc, _trivy_sarif, ACCT, INST

    def test_list_vulns_stamps_threat_intel(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        svc.ingest_document(ACCT, doc=_trivy_sarif(), target_resource=INST)  # CVE-2021-44228
        row = svc.list_vulns(ACCT)[0]
        self.assertEqual(row["cve"], "CVE-2021-44228")
        self.assertIsNotNone(row["threat_intel"])
        self.assertTrue(row["ti_actively_exploited"])
        self.assertTrue(row["threat_intel"]["ransomware"])

    def test_threat_intel_screen(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        svc.ingest_document(ACCT, doc=_trivy_sarif(), target_resource=INST)
        view = svc.threat_intel(ACCT)
        self.assertGreaterEqual(view["counts"]["enriched"], 1)
        self.assertGreaterEqual(view["counts"]["actively_exploited"], 1)
        self.assertTrue(any(c["cve"] == "CVE-2021-44228" for c in view["cves"]))
        self.assertTrue(view["summary"]["top_ransomware"])

    def test_threat_intel_404_without_scan(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        self.assertIsNone(_svc().threat_intel("000000000000"))

    def test_ioc_hit_on_graph_domain(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        from engine.aws_graph import SecurityGraph
        svc = _svc()
        g = SecurityGraph()
        g.add_node("cf/dist1", "CloudFrontDistribution", DomainName="malicious-c2.example.com")
        svc.results.put(ACCT, {"account": ACCT, "graph_full": g.to_dict(),
                               "attack_paths": [], "finding_catalog": [], "results": []})
        r = svc.threat_intel(ACCT)
        self.assertEqual(r["counts"]["ioc_matches"], 1)
        self.assertEqual(r["ioc_hits"][0]["kind"], "domain")
        self.assertEqual(r["ioc_hits"][0]["indicator"], "malicious-c2.example.com")


if __name__ == "__main__":
    unittest.main()
