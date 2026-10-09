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
        self.assertEqual(r["counts"]["failed"], 1)

    def test_image_assurance_404_without_scan(self):
        _svc, _trivy_sarif, ACCT, INST = self._h()
        self.assertIsNone(_svc().image_assurance("000000000000"))


if __name__ == "__main__":
    unittest.main()
