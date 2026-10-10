#!/usr/bin/env python3
"""Deep-content DSPM (opt-in scoped sampler; P2 #4a).

Pure engine: the content classifier (PII/PCI-via-Luhn/SECRET + redaction), the defensive
``sanitize_push`` (the hub never stores raw content), and ``overlay_inventory`` (content-
confirmed classes merge onto the tag/Macie inventory and drop out of the gap list). Store:
the ``dspm_content`` ledger round-trip. Hub + API: the opt-in gate (403 until enabled),
ingest sanitizes + stores, and the overlay surfaces through ``data_inventory``.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_dspm_content as dc

ACCT = "111122223333"
PII = "arn:aws:s3:::customers"
PCI = "arn:aws:rds:us-east-1:1:db/payments"
UNK = "arn:aws:s3:::logs"

# a VALID test card (Luhn-passing) — a widely published Visa test number, not a real PAN
GOOD_CARD = "4111111111111111"
BAD_CARD = "4111111111111112"          # fails Luhn


# ── classify_content ────────────────────────────────────────────────────────────
class TestClassify(unittest.TestCase):
    def test_pii_classes(self):
        r = dc.classify_content([{"path": "a.csv",
                                  "text": "name,ssn,email\nJo,123-45-6789,jo@acme.com\n"}])
        self.assertEqual(r["sampled"], 1)
        self.assertIn("PII", r["data_types"])
        classes = {h["data_class"] for h in r["hits"]}
        self.assertTrue({"us-ssn", "email"} <= classes)

    def test_credit_card_requires_luhn(self):
        good = dc.classify_content([{"text": f"card: {GOOD_CARD}"}])
        self.assertIn("PCI", good["data_types"])
        bad = dc.classify_content([{"text": f"card: {BAD_CARD}"}])
        self.assertNotIn("PCI", bad["data_types"])   # Luhn-invalid -> not a card

    def test_secret_classes(self):
        r = dc.classify_content([{"text": "AKIAIOSFODNN7EXAMPLE and\n"
                                          "-----BEGIN RSA PRIVATE KEY-----"}])
        self.assertIn("SECRET", r["data_types"])

    def test_examples_are_redacted(self):
        r = dc.classify_content([{"text": "ssn 123-45-6789 mail jo@acme.com"}])
        ex = {h["data_class"]: h["example"] for h in r["hits"]}
        self.assertNotIn("123-45-6789", ex["us-ssn"])   # raw value never surfaces
        self.assertTrue(ex["us-ssn"].endswith("6789"))  # keeps last 4 only
        # email is masked on BOTH sides — the raw domain must not survive (anti-smuggle),
        # but it still reads as an email ending in the real TLD.
        self.assertTrue(ex["email"].startswith("j") and ex["email"].endswith(".com"))
        self.assertNotIn("acme", ex["email"])

    def test_empty_and_confidence(self):
        self.assertEqual(dc.classify_content([])["confidence"], "none")
        self.assertEqual(dc.classify_content([{"text": "nothing sensitive here"}])["confidence"],
                         "none")
        many = dc.classify_content([{"text": "\n".join("jo@acme.com" for _ in range(12))}])
        self.assertEqual(many["confidence"], "high")

    def test_data_types_in_severity_order(self):
        r = dc.classify_content([{"text": f"{GOOD_CARD} jo@acme.com AKIAIOSFODNN7EXAMPLE"}])
        self.assertEqual(r["data_types"], ["PCI", "PII", "SECRET"])


# ── sanitize_push: the hub trusts nothing ────────────────────────────────────────
class TestSanitize(unittest.TestCase):
    def test_requires_resource(self):
        self.assertIsNone(dc.sanitize_push({"data_types": ["PII"]}))
        self.assertIsNone(dc.sanitize_push("not a dict"))

    def test_hostile_sampler_cannot_smuggle_content(self):
        # A buggy/hostile sampler must not be able to carry raw text through the hub's
        # re-redaction via the email-shaped example, the data_class, or the resource key.
        clean = dc.sanitize_push({
            "resource": "arn:x" + "A" * 4000, "node_id": "n" + "B" * 4000,
            "hits": [{"data_class": "C" * 4000, "data_type": "PII", "count": 1,
                      "example": "x@PATIENT JANE DOE HIV POSITIVE 1990"}]})
        self.assertLessEqual(len(clean["resource"]), 512)
        self.assertLessEqual(len(clean["node_id"]), 512)
        self.assertLessEqual(len(clean["hits"][0]["data_class"]), 40)
        self.assertNotIn("PATIENT", clean["hits"][0]["example"])
        self.assertNotIn("JANE", clean["hits"][0]["example"])

    def test_filters_unknown_types_and_rederacts(self):
        clean = dc.sanitize_push({
            "resource": PII, "node_id": PII, "confidence": "high", "sampled": 3,
            "data_types": ["PII", "BOGUS"],
            "hits": [{"data_class": "us-ssn", "data_type": "PII", "count": 2,
                      "example": "123-45-6789"},         # raw value a buggy sampler leaked
                     {"data_class": "x", "data_type": "NOPE", "count": "bad"}]})
        self.assertEqual(clean["data_types"], ["PII"])   # BOGUS dropped
        ssn = clean["hits"][0]
        self.assertNotIn("123-45-6789", ssn["example"])  # re-redacted at the boundary
        self.assertEqual(clean["hits"][1]["data_type"], None)  # NOPE -> None
        self.assertEqual(clean["hits"][1]["count"], 0)   # non-int coerced

    def test_accepts_nested_classification(self):
        clean = dc.sanitize_push({"resource": PCI,
                                  "classification": {"data_types": ["PCI"], "confidence": "medium",
                                                     "sampled": 1, "hits": []}})
        self.assertEqual(clean["data_types"], ["PCI"])
        self.assertEqual(clean["confidence"], "medium")

    def test_confidence_defaults_to_none(self):
        self.assertEqual(dc.sanitize_push({"resource": "x"})["confidence"], "none")


# ── overlay_inventory ─────────────────────────────────────────────────────────────
def _inventory():
    # mirrors aws_dspm.compute_inventory output shape; UNK ("logs") is a classification gap
    return {"total": 3, "exposed": 1, "unencrypted": 1,
            "by_type": {"PII": 1, "PCI": 1}, "by_tier": {},
            "stores": [
                {"node_id": PII, "label": "customers", "data_types": ["PII"], "classifier": "tag"},
                {"node_id": PCI, "label": "payments", "data_types": ["PCI"], "classifier": "tag"},
                {"node_id": UNK, "label": "logs", "data_types": [], "classifier": "unclassified"}],
            "classification_gaps": [{"node_id": UNK, "label": "logs", "data_types": []}]}


class TestOverlay(unittest.TestCase):
    def test_confirms_gap_and_flips_classifier(self):
        rows = [{"node_id": UNK, "resource": UNK, "data_types": ["PII"], "confidence": "high",
                 "sampled": 50, "hits": [{"data_class": "us-ssn", "data_type": "PII", "count": 9,
                                          "example": "*****6789"}]}]
        out = dc.overlay_inventory(_inventory(), rows)
        logs = next(s for s in out["stores"] if s["node_id"] == UNK)
        self.assertEqual(logs["data_types"], ["PII"])
        self.assertEqual(logs["classifier"], "content-sample")
        self.assertTrue(logs["content_confirmed"])
        self.assertEqual(logs["content"]["sampled"], 50)
        self.assertEqual(out["classification_gaps"], [])      # no longer a gap
        self.assertEqual(out["by_type"]["PII"], 2)            # recomputed
        self.assertEqual(out["content_sampled"], 1)

    def test_merges_types_on_already_typed_store(self):
        rows = [{"node_id": PII, "data_types": ["PCI"], "confidence": "medium", "sampled": 5,
                 "hits": []}]
        out = dc.overlay_inventory(_inventory(), rows)
        cust = next(s for s in out["stores"] if s["node_id"] == PII)
        self.assertEqual(cust["data_types"], ["PCI", "PII"])  # union, severity order

    def test_no_rows_is_identity(self):
        inv = _inventory()
        out = dc.overlay_inventory(inv, [])
        self.assertEqual([g["node_id"] for g in out["classification_gaps"]],
                         [g["node_id"] for g in inv["classification_gaps"]])
        self.assertEqual(out["by_type"], inv["by_type"])
        self.assertEqual(out["content_sampled"], 0)


# ── store: the dspm_content ledger ────────────────────────────────────────────────
class TestStore(unittest.TestCase):
    def _state(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        reg = AccountRegistry.open(":memory:")
        return aws_state.StateStore(reg._be)

    def test_upsert_list_roundtrip_and_first_seen_min(self):
        st = self._state()
        st.upsert_dspm_content(ACCT, UNK, {"node_id": UNK, "data_types": ["PII"],
                                           "confidence": "high", "sampled": 10,
                                           "hits": [{"data_class": "us-ssn", "count": 3}]}, 2000)
        st.upsert_dspm_content(ACCT, PCI, {"node_id": PCI, "data_types": ["PCI"],
                                           "confidence": "medium", "sampled": 4, "hits": []}, 3000)
        rows = st.list_dspm_content(ACCT)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["resource"], PCI)            # newest-sample first
        logs = next(r for r in rows if r["resource"] == UNK)
        self.assertEqual(logs["data_types"], ["PII"])         # JSON decoded back to a list
        self.assertEqual(logs["hits"][0]["data_class"], "us-ssn")
        # a re-sample keeps first_seen MIN, bumps last_seen
        st.upsert_dspm_content(ACCT, UNK, {"node_id": UNK, "data_types": ["PII", "PCI"],
                                           "confidence": "high", "sampled": 20, "hits": []}, 5000)
        logs = next(r for r in st.list_dspm_content(ACCT) if r["resource"] == UNK)
        self.assertEqual(logs["first_seen_epoch"], 2000)
        self.assertEqual(logs["last_seen_epoch"], 5000)
        self.assertEqual(logs["data_types"], ["PII", "PCI"])


# ── hub + API: opt-in gate, ingest, overlay surfaced ──────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False


@unittest.skipUnless(_HAVE_FASTAPI, "fastapi not installed")
class TestApi(unittest.TestCase):
    T0 = 1_700_000_000
    WS = "ws-a"

    def _svc(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from hub.cnapp_workspace import WorkspaceStore
        reg = AccountRegistry.open(":memory:")
        self.reg = reg
        return PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
            secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
            state=aws_state.StateStore(reg._be), workspaces=WorkspaceStore(reg._be),
            applications=None, clock=lambda: self.T0)

    def _client(self, svc):
        from hub.cnapp_api import Principal
        TestClient = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient
        sup = Principal(subject="root", is_superadmin=True)
        return TestClient(cnapp_api.create_app(svc, current_principal=lambda: sup))

    def _hdr(self):
        return {"X-Workspace-Id": self.WS}

    def _onboard(self, svc, c):
        # create the workspace (FK target) first, then an active account bound to it
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        svc.registry.upsert_account(ACCT, now_epoch=self.T0)
        svc.registry.set_onboarding_status(ACCT, "active", self.T0)
        svc.registry.bind_account(ACCT, self.WS, self.T0)

    def _graph_with_gap(self):
        from engine.aws_graph import SecurityGraph
        g = SecurityGraph()
        g.add_node("internet", "InternetSource")
        g.add_node(UNK, "S3Bucket", name="logs", crown_jewel=True, sensitivity=68, encrypted=True)
        return g

    def _enable(self, c):
        return c.put(f"/workspaces/{self.WS}/entitlements/deep-dspm",
                     json={"enabled": True}, headers=self._hdr())

    def _push(self, c):
        return c.post(f"/accounts/{ACCT}/dspm/content", headers=self._hdr(),
                      json={"classifications": [
                          {"resource": UNK, "node_id": UNK, "data_types": ["PII"],
                           "confidence": "high", "sampled": 40,
                           "hits": [{"data_class": "us-ssn", "data_type": "PII", "count": 9,
                                     "example": "123-45-6789"}]}]})

    def test_ingest_403_until_enabled(self):
        svc = self._svc(); c = self._client(svc); self._onboard(svc, c)
        r = self._push(c)
        self.assertEqual(r.status_code, 403)

    def test_ingest_sanitizes_and_overlays_inventory(self):
        svc = self._svc(); c = self._client(svc); self._onboard(svc, c)
        svc.results.put(ACCT, {"graph_full": self._graph_with_gap().to_dict()})
        self.assertEqual(self._enable(c).status_code, 200)
        r = self._push(c)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["classified"], 1)
        # stored row is sanitized — the raw SSN never lands in the hub
        rows = c.get(f"/accounts/{ACCT}/dspm/content", headers=self._hdr()).json()["content"]
        self.assertEqual(len(rows), 1)
        self.assertNotIn("123-45-6789", str(rows[0]["hits"]))
        # the inventory now shows the once-gap store as content-confirmed PII
        inv = c.get(f"/accounts/{ACCT}/data/inventory", headers=self._hdr()).json()
        logs = next(s for s in inv["stores"] if s["node_id"] == UNK)
        self.assertEqual(logs["classifier"], "content-sample")
        self.assertEqual(logs["data_types"], ["PII"])
        self.assertEqual(inv["classification_gaps"], [])
        self.assertEqual(inv["content_sampled"], 1)


if __name__ == "__main__":
    unittest.main()
