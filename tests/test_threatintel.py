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

    # ── a scan with no graph: indicators were not matched, which is not zero matches ──
    def test_scan_without_a_graph_says_ioc_matching_was_not_evaluated(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        svc.results.put(ACCT, {"account": ACCT, "graph_full": None,
                               "attack_paths": [], "finding_catalog": [], "results": []})
        r = svc.threat_intel(ACCT)
        self.assertIs(r["ioc_evaluated"], False)
        self.assertIsNone(r["counts"]["ioc_matches"])
        self.assertIsNone(r["summary"]["ioc_matches"])
        self.assertIn("no resource graph", r["ioc_reason"])
        self.assertEqual(r["ioc_hits"], [])

    def test_scan_with_a_graph_and_no_hit_is_a_stated_zero(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        r = _svc().threat_intel(ACCT)
        self.assertIs(r["ioc_evaluated"], True)
        self.assertEqual(r["counts"]["ioc_matches"], 0)
        self.assertNotIn("ioc_reason", r)

    def test_threat_intel_counts_every_row_and_declares_the_list_cut(self):
        """CA-4: the view was computed over the list route's first 2000 rows."""
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        svc.ingest_document(ACCT, doc=_trivy_sarif(), target_resource=INST)
        seen = {}
        real = svc.state.list_ingested_vulns

        def spy(account, **kw):
            seen.update(kw)
            return real(account, **kw)
        svc.state.list_ingested_vulns = spy
        r = svc.threat_intel(ACCT)
        self.assertEqual(seen["limit"], svc.VULN_VIEW_ALL)
        self.assertEqual(r["cves_total"], len(r["cves"]))
        self.assertIs(r["cves_truncated"], False)
        svc.THREAT_INTEL_CVES_CAP = 0
        cut = svc.threat_intel(ACCT)
        self.assertEqual(cut["cves"], [])
        self.assertIs(cut["cves_truncated"], True)
        self.assertGreaterEqual(cut["cves_total"], 1)
        self.assertGreaterEqual(cut["counts"]["enriched"], 1)   # counted before the cut

    def test_org_threat_intel_names_unscanned_and_graphless_accounts(self):
        """CA-6: the fleet roll-up declares what it does not cover."""
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        svc.ingest_document(ACCT, doc=_trivy_sarif(), target_resource=INST)
        for acct, payload in (("222222222222", None),
                              ("333333333333", {"account": "333333333333", "graph_full": None})):
            svc.registry.upsert_account(acct, now_epoch=1000)
            svc.registry.set_onboarding_status(acct, "active", 1000)
            if payload:
                svc.results.put(acct, payload)
        r = svc.org_threat_intel()
        self.assertEqual(r["accounts_without_scan"], ["222222222222"])
        self.assertEqual(r["accounts_without_scan_total"], 1)
        self.assertEqual(r["ioc_unread_accounts"], ["333333333333"])
        self.assertIs(r["ioc_evaluated"], True)             # one account was matched
        self.assertEqual(r["counts"]["ioc_matches"], 0)
        self.assertTrue(any(c["cve"] == "CVE-2021-44228" and c["account"] == ACCT
                            for c in r["cves"]))
        self.assertEqual(r["cves_total"], len(r["cves"]))

    def test_org_threat_intel_with_no_graph_anywhere_withholds_the_ioc_count(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        svc.results.put(ACCT, {"account": ACCT, "graph_full": None})
        r = svc.org_threat_intel()
        self.assertIs(r["ioc_evaluated"], False)
        self.assertIsNone(r["counts"]["ioc_matches"])
        self.assertIn("ioc_reason", r)

    def test_copilot_says_ioc_matching_was_not_evaluated_rather_than_none_or_zero(self):
        from engine import aws_copilot_agent
        text, _cites = aws_copilot_agent._c_threat_intel(
            {"counts": {"enriched": 0, "actively_exploited": 0, "ioc_matches": None},
             "summary": {}, "cves": []})
        self.assertIn("IOC matching was not evaluated", text)
        self.assertNotIn("None IOC", text)
        self.assertNotIn("0 IOC match", text)
        text, _cites = aws_copilot_agent._c_threat_intel(
            {"counts": {"enriched": 0, "actively_exploited": 0, "ioc_matches": 0},
             "summary": {}, "cves": []})
        self.assertIn("0 IOC match(es).", text)


if __name__ == "__main__":
    unittest.main()
