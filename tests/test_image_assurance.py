#!/usr/bin/env python3
"""Image-assurance CI gate engine (engine/aws_image_assurance.py).

Pure-engine tests: the policy evaluation (which findings violate) and the guardrail
decision it hands off to (action + exit code + per-env mode). No AWS, no hub.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_image_assurance as ia
from engine import aws_guardrail


def _v(cve, severity="HIGH", *, kev=False, fixed="1.2.3", suppressed=False,
       on_path=False, reachable=False, package="openssl"):
    return {"cve": cve, "severity": severity, "kev": kev, "fixed_version": fixed,
            "suppressed": suppressed, "on_attack_path": on_path,
            "reachable_from_internet": reachable, "package": package}


IMG = "123456789012.dkr.ecr.us-east-1.amazonaws.com/app@sha256:abc"


class TestNormalizePolicy(unittest.TestCase):
    def test_defaults(self):
        p = ia.normalize_policy(None)
        self.assertEqual(p["fail_on"], "HIGH")
        self.assertTrue(p["block_kev"] and p["ignore_suppressed"])
        self.assertEqual(p["enforcement"], "block")

    def test_unknown_key_rejected(self):
        with self.assertRaises(ValueError):
            ia.normalize_policy({"fail_onn": "LOW"})

    def test_bad_fail_on_rejected(self):
        with self.assertRaises(ValueError):
            ia.normalize_policy({"fail_on": "SEVERE"})

    def test_bad_enforcement_rejected(self):
        with self.assertRaises(ValueError):
            ia.normalize_policy({"enforcement": "nuke"})

    def test_per_env_enforcement_ok(self):
        p = ia.normalize_policy({"enforcement": {"production": "block", "dev": "warn"}})
        self.assertEqual(p["enforcement"]["dev"], "warn")


class TestEvaluate(unittest.TestCase):
    def _eval(self, vulns, policy=None, **kw):
        return ia.evaluate(ia.normalize_policy(policy), image_ref=IMG, vulns=vulns, **kw)

    def test_high_with_fix_violates(self):
        self.assertEqual(len(self._eval([_v("CVE-1", "HIGH")])), 1)

    def test_medium_below_threshold_passes(self):
        self.assertEqual(self._eval([_v("CVE-1", "MEDIUM")]), [])

    def test_kev_medium_blocks_regardless_of_severity(self):
        out = self._eval([_v("CVE-1", "MEDIUM", kev=True)])
        self.assertEqual(len(out), 1)
        self.assertIn("KEV", out[0].detail)

    def test_suppressed_is_ignored(self):
        self.assertEqual(self._eval([_v("CVE-1", "CRITICAL", suppressed=True)]), [])

    def test_require_fix_spares_unfixable_but_not_kev(self):
        pol = {"require_fix": True}
        # a HIGH with no fix available → not a violation under require_fix
        self.assertEqual(self._eval([_v("CVE-1", "HIGH", fixed=None)], pol), [])
        # but a KEV with no fix still blocks
        self.assertEqual(len(self._eval([_v("CVE-2", "HIGH", fixed=None, kev=True)], pol)), 1)

    def test_reachable_medium_blocks_when_enabled(self):
        out = self._eval([_v("CVE-1", "MEDIUM", on_path=True)])
        self.assertEqual(len(out), 1)
        self.assertIn("reachable", out[0].detail)

    def test_reachable_off_does_not_block_a_sub_threshold_cve(self):
        self.assertEqual(self._eval([_v("CVE-1", "MEDIUM", on_path=True)],
                                    {"block_reachable": False}), [])

    def test_license_deny_blocks(self):
        out = self._eval([], license_denies=[{"license_spdx": "GPL-3.0-only", "name": "foo"}])
        self.assertEqual(len(out), 1)
        self.assertIn("GPL-3.0-only", out[0].detail)

    def test_license_deny_off(self):
        out = self._eval([], {"block_license_deny": False},
                         license_denies=[{"license_spdx": "GPL-3.0-only", "name": "foo"}])
        self.assertEqual(out, [])


class TestGate(unittest.TestCase):
    def test_clean_image_passes_exit_0(self):
        vd = ia.gate(None, "production", image_ref=IMG, vulns=[_v("CVE-1", "LOW")])
        self.assertEqual(vd.action, aws_guardrail.ALLOW)
        self.assertEqual(vd.exit_code, 0)
        self.assertTrue(vd.verified)

    def test_dirty_image_blocks_exit_1(self):
        vd = ia.gate(None, "production", image_ref=IMG, vulns=[_v("CVE-1", "CRITICAL", kev=True)])
        self.assertEqual(vd.action, aws_guardrail.BLOCK_ACTION)
        self.assertEqual(vd.exit_code, 1)
        self.assertTrue(vd.violations)

    def test_warn_mode_allows_with_warnings_exit_0(self):
        vd = ia.gate({"enforcement": "warn"}, "production", image_ref=IMG,
                     vulns=[_v("CVE-1", "CRITICAL")])
        self.assertEqual(vd.action, aws_guardrail.WARN_ACTION)
        self.assertEqual(vd.exit_code, 0)

    def test_per_env_mode_blocks_prod_warns_dev(self):
        pol = {"enforcement": {"production": "block", "dev": "warn"}}
        dirty = [_v("CVE-1", "HIGH")]
        self.assertEqual(ia.gate(pol, "production", image_ref=IMG, vulns=dirty).exit_code, 1)
        self.assertEqual(ia.gate(pol, "dev", image_ref=IMG, vulns=dirty).exit_code, 0)

    def test_audit_record_is_jsonable(self):
        import json
        rec = ia.gate(None, "production", image_ref=IMG,
                      vulns=[_v("CVE-1", "HIGH")]).audit_record()
        json.loads(json.dumps(rec))
        self.assertEqual(rec["exit_code"], 1)
        self.assertEqual(rec["environment"], "production")


class TestSummarize(unittest.TestCase):
    def test_passed_and_failed_shape(self):
        p = ia.normalize_policy(None)
        ok = ia.summarize(p, image_ref=IMG, vulns=[_v("CVE-1", "LOW")])
        self.assertTrue(ok["passed"] and ok["violation_count"] == 0)
        bad = ia.summarize(p, image_ref=IMG, vulns=[_v("CVE-1", "CRITICAL")])
        self.assertFalse(bad["passed"])
        self.assertEqual(len(bad["violations"]), 1)


# ── hub wiring (service-level; reuses the ingest-service harness) ─────────────
class TestGateImageService(unittest.TestCase):
    def _h(self):
        from test_ingest_service import _svc, _trivy_sarif, ACCT, INST
        return _svc, _trivy_sarif, ACCT, INST

    def test_gate_image_blocks_a_kev(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        out = _svc().gate_image(ACCT, doc=_trivy_sarif(), target_resource=INST)
        self.assertEqual(out["exit_code"], 1)
        self.assertEqual(out["verdict"]["action"], "block")
        self.assertTrue(out["verdict"]["violations"])
        self.assertEqual(out["ingest"]["resolved_node"], INST)

    def test_gate_image_warn_mode_allows_exit_0(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        out = _svc().gate_image(ACCT, doc=_trivy_sarif(), target_resource=INST,
                                policy={"enforcement": "warn"})
        self.assertEqual(out["exit_code"], 0)
        self.assertEqual(out["verdict"]["action"], "warn")

    def test_image_assurance_screen_fails_vulnerable_image(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        from engine.aws_graph import SecurityGraph
        svc = _svc()
        img = "123456789012.dkr.ecr.us-east-1.amazonaws.com/app@sha256:deadbeef"
        g = SecurityGraph()
        g.add_node(img, "ECRImage", repository="app", image_uri=img, digest="sha256:deadbeef")
        svc.results.put(ACCT, {"account": ACCT, "graph_full": g.to_dict(),
                               "attack_paths": [], "finding_catalog": [], "results": []})
        svc.state.upsert_ingested_vuln({
            "account": ACCT, "node_id": img, "cve": "CVE-2099-1", "node_kind": "ECRImage",
            "package": "openssl", "installed_version": "1.0", "fixed_version": "1.1",
            "severity": "CRITICAL", "cvss_base": 9.8, "kev": True,
            "sources": ["ingest:trivy"], "suppressed": False,
            "last_seen_epoch": 5000, "doc_id": "d1"})
        r = svc.image_assurance(ACCT)
        self.assertEqual(r["counts"]["total"], 1)
        self.assertFalse(r["images"][0]["passed"])
        self.assertTrue(r["images"][0]["evaluated"])
        self.assertEqual(r["counts"]["failed"], 1)
        self.assertEqual(r["counts"]["not_evaluated"], 0)

    # ── CA-2: an image the gate was never given is not a pass ────────────────────
    REG = "123456789012.dkr.ecr.us-east-1.amazonaws.com/"

    def _images(self, svc, ACCT, *digests, native=None):
        """Store a scan whose graph holds one ECRImage per digest. ``native`` maps a
        digest to the severities the registry scan reported on it (HAS_VULN edges)."""
        from engine.aws_graph import SecurityGraph
        g = SecurityGraph()
        ids = {}
        for d in digests:
            nid = "%sapp-%s@sha256:%s" % (self.REG, d, d)
            ids[d] = nid
            g.add_node(nid, "ECRImage", repository="app-" + d, image_uri=nid,
                       digest="sha256:" + d)
            for k, sev in enumerate((native or {}).get(d, [])):
                g.add_edge(nid, "cve:CVE-2099-%s-%d" % (d, k), "HAS_VULN",
                           severity=sev, scan_source="ecr-native-scan")
        svc.results.put(ACCT, {"account": ACCT, "graph_full": g.to_dict(),
                               "attack_paths": [], "finding_catalog": [], "results": []})
        return ids

    def test_image_with_no_ingested_document_is_not_evaluated(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        self._images(svc, ACCT, "aa")
        r = svc.image_assurance(ACCT)
        row = r["images"][0]
        self.assertIs(row["evaluated"], False)
        self.assertIsNone(row["passed"])
        self.assertIn("nothing to evaluate", row["reason"])
        self.assertIn("not a pass", row["reason"])
        self.assertEqual(r["counts"], {"total": 1, "passed": 0, "failed": 0,
                                       "not_evaluated": 1})

    def test_registry_scan_criticals_are_not_a_gate_pass(self):
        """The reviewer's case: 3 critical and 2 high from the registry's own scan,
        no ingested document. The gate never read them; it must not say Pass."""
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        self._images(svc, ACCT, "bb", native={"bb": ["CRITICAL"] * 3 + ["HIGH"] * 2})
        r = svc.image_assurance(ACCT)
        row = r["images"][0]
        self.assertEqual((row["critical"], row["high"], row["vuln_count"]), (3, 2, 5))
        self.assertIs(row["evaluated"], False)
        self.assertIsNone(row["passed"])
        self.assertIn("5 CVEs on it (3 critical, 2 high) from ecr-native-scan", row["reason"])
        self.assertEqual(r["counts"]["passed"], 0)
        self.assertEqual(r["counts"]["not_evaluated"], 1)

    def test_ingested_document_with_no_cve_is_an_evaluated_pass(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        ids = self._images(svc, ACCT, "cc")
        svc.state.upsert_ingest_doc(ACCT, "doc-cc", "sarif", "trivy", ids["cc"], ids["cc"],
                                    0, "ingested", None, 5000)
        r = svc.image_assurance(ACCT)
        row = r["images"][0]
        self.assertIs(row["evaluated"], True)
        self.assertIs(row["passed"], True)
        self.assertIs(row["license_evaluated"], False)     # a SARIF carries no SBOM
        self.assertEqual(r["counts"], {"total": 1, "passed": 1, "failed": 0,
                                       "not_evaluated": 0})

    def _sbom(self, svc, ACCT, node, snapshot_id, spdx, category, epoch=5000):
        from engine import aws_ingest
        svc.state.record_sbom_snapshot({
            "snapshot_id": snapshot_id, "account": ACCT, "node_id": node,
            "subject_key": aws_ingest.subject_key(node, "ECRImage"),
            "source_format": "cyclonedx", "source_tool": "syft", "component_count": 1,
            "ingested_epoch": epoch})
        svc.state.insert_sbom_components(snapshot_id, [{
            "purl_identity": "pkg:npm/some-tool", "name": "some-tool", "version": "2.0.0",
            "license_raw": spdx, "license_spdx": spdx, "license_category": category}])

    def test_denied_license_in_the_images_own_sbom_blocks_it_and_no_other_image(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        from engine import aws_license
        svc = _svc()
        ids = self._images(svc, ACCT, "dd", "ee")
        spdx, cat = "AGPL-3.0-only", "network_copyleft"
        self.assertEqual(aws_license.evaluate_license(spdx, cat, svc.license_policy), "deny")
        self._sbom(svc, ACCT, ids["dd"], "snap-dd", spdx, cat)
        self._sbom(svc, ACCT, ids["ee"], "snap-ee", "MIT", "permissive")
        rows = {x["node_id"]: x for x in svc.image_assurance(ACCT)["images"]}
        dd, ee = rows[ids["dd"]], rows[ids["ee"]]
        self.assertTrue(dd["evaluated"] and dd["license_evaluated"])
        self.assertIs(dd["passed"], False)
        self.assertEqual(dd["violations"], ["denied license AGPL-3.0-only in some-tool"])
        self.assertTrue(ee["evaluated"] and ee["license_evaluated"])
        self.assertIs(ee["passed"], True)
        # the policy switch still governs the rule
        off = svc.image_assurance(ACCT, policy={"block_license_deny": False})
        self.assertTrue(all(x["passed"] for x in off["images"]))

    def test_org_image_assurance_counts_three_states_and_names_unscanned_accounts(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        svc = _svc()
        ids = self._images(svc, ACCT, "ff", "gg")
        svc.state.upsert_ingest_doc(ACCT, "doc-ff", "sarif", "trivy", ids["ff"], ids["ff"],
                                    0, "ingested", None, 5000)
        svc.registry.upsert_account("999999999999", now_epoch=1000)
        svc.registry.set_onboarding_status("999999999999", "active", 1000)
        r = svc.org_image_assurance()
        self.assertEqual(r["counts"], {"total": 2, "passed": 1, "failed": 0,
                                       "not_evaluated": 1})
        self.assertEqual(r["accounts_without_scan"], ["999999999999"])
        self.assertEqual(r["accounts_without_scan_total"], 1)
        self.assertIs(r["accounts_without_scan_truncated"], False)

    def test_copilot_does_not_list_an_unevaluated_image_as_blocked(self):
        from engine import aws_copilot_agent
        text, cites = aws_copilot_agent._c_image_assurance({
            "counts": {"total": 2, "passed": 0, "failed": 1, "not_evaluated": 1},
            "images": [
                {"image": "a", "repository": "a", "evaluated": False, "passed": None,
                 "violations": [], "node_id": "na"},
                {"image": "b", "repository": "b", "evaluated": True, "passed": False,
                 "violations": ["CVE-1 KEV"], "node_id": "nb"}]})
        self.assertEqual(cites, ["nb"])
        self.assertIn("1 image(s) were not evaluated", text)
        self.assertNotIn("**a**", text)

    def test_image_assurance_404_without_scan(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        self.assertIsNone(_svc().image_assurance("000000000000"))


if __name__ == "__main__":
    unittest.main()
