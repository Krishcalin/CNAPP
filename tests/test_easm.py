#!/usr/bin/env python3
"""EASM — external attack surface + validated exploit paths (engine aws_easm.py).

Three layers, mirroring how the feature is wired:
  * the pure join engine on hand-built graphs + ranked paths (no AWS, no boto3),
  * the scanner firing of EASM-01 inside _check_correlate (drives the firing
    ratchet so the new check is never "observed never"),
  * the hub read plane (GET /accounts/{id}/external-surface + /org/external-surface),
    recomputed on demand from the stored graph + paths.

"Validated" means config-proven end to end (the 4-gate reachability oracle +
enumerate_paths' exploitability gate), not actively exploited — the tool is
agentless and read-only. The distinction a conditioned path makes (reachable but
guarded) is pinned explicitly: it is NOT a validated anchor and does NOT fire
EASM-01.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.aws_graph import SecurityGraph
from engine import aws_easm
from test_correlate import flagship_graph, enum, ACCT, ADMIN, BUCKET  # noqa: E402

ENI = "eni-i-1"   # flagship_graph's internet-facing NetworkInterface (edges[0] dst)


def _paths(g, **kw):
    return [p.to_dict() for p in enum(g, **kw)]


def _find(surface, asset_id):
    for a in surface["assets"]:
        if a["id"] == asset_id:
            return a
    return None


# ── pure join engine ────────────────────────────────────────────────────────
class TestSensitiveParse(unittest.TestCase):
    def test_parses_ports_and_ranges(self):
        self.assertEqual(aws_easm._sensitive_services("tcp/22, tcp/443, tcp/3306-3310"),
                         ["MySQL", "SSH"])

    def test_non_sensitive_is_empty(self):
        self.assertEqual(aws_easm._sensitive_services("tcp/80, tcp/443"), [])

    def test_defensive_on_garbage_and_none(self):
        self.assertEqual(aws_easm._sensitive_services(None), [])
        self.assertEqual(aws_easm._sensitive_services(""), [])
        self.assertEqual(aws_easm._sensitive_services("garbage/noport"), [])


class TestBuildSurface(unittest.TestCase):
    def test_validated_admin_and_data_anchor(self):
        g = flagship_graph()                 # admin + data crown, KEV vuln host
        surf = aws_easm.build_surface(g, _paths(g))
        a = _find(surf, ENI)
        self.assertIsNotNone(a)
        self.assertTrue(a["validated_exploit_path"])
        self.assertEqual(a["reachability"], "unconditional")
        self.assertEqual(a["paths"]["count"], 2)             # admin + data
        self.assertTrue(a["paths"]["reaches_admin"])
        self.assertTrue(a["paths"]["reaches_crown"])
        self.assertTrue(a["paths"]["kev"])
        self.assertEqual(a["severity"], "CRITICAL")
        self.assertEqual(a["kind"], "NetworkInterface")
        self.assertIn("SSH", a["exposure"]["sensitive_services"])

    def test_conditioned_path_is_reachable_but_not_validated(self):
        # the only path to admin is condition-guarded -> reachable, NOT a validated
        # anchor; the EXPOSED_TO entry edge itself carries no condition.
        g = flagship_graph(privesc_cond=True, with_data=False)
        surf = aws_easm.build_surface(g, _paths(g))
        a = _find(surf, ENI)
        self.assertIsNotNone(a)
        self.assertEqual(a["paths"]["count"], 1)
        self.assertFalse(a["validated_exploit_path"])
        self.assertEqual(a["reachability"], "unconditional")

    def test_exposed_with_no_path_sensitive_is_high(self):
        g = SecurityGraph()
        g.add_node("internet", "InternetSource")
        g.add_node(ENI, "NetworkInterface")
        g.add_edge("internet", ENI, "EXPOSED_TO", family="ipv4", ports="tcp/3389")
        surf = aws_easm.build_surface(g, [])
        a = _find(surf, ENI)
        self.assertFalse(a["validated_exploit_path"])
        self.assertEqual(a["severity"], "HIGH")              # RDP exposed
        self.assertEqual(a["exposure"]["sensitive_services"], ["RDP"])

    def test_exposed_with_no_path_nonsensitive_is_medium(self):
        g = SecurityGraph()
        g.add_node("internet", "InternetSource")
        g.add_node(ENI, "NetworkInterface")
        g.add_edge("internet", ENI, "EXPOSED_TO", family="ipv4", ports="tcp/443")
        a = _find(aws_easm.build_surface(g, []), ENI)
        self.assertEqual(a["severity"], "MEDIUM")

    def test_dangling_dns_takeover_is_surface_context_high(self):
        g = SecurityGraph()
        g.add_node("internet", "InternetSource")
        rec = "route53/record/orphan.example.com"
        g.add_node(rec, "Route53Record", name="orphan.example.com")
        g.add_edge("internet", rec, "CAN_TAKEOVER", basis="dangling-dns")
        a = _find(aws_easm.build_surface(g, []), rec)
        self.assertIsNotNone(a)
        self.assertEqual(a["exposure"]["edge_kind"], "CAN_TAKEOVER")
        self.assertFalse(a["validated_exploit_path"])        # not a traversed path hop
        self.assertEqual(a["severity"], "HIGH")

    def test_no_internet_node_is_empty_surface(self):
        g = SecurityGraph()
        g.add_node(f"arn:aws:iam::{ACCT}:role/x", "IAMRole", name="x")
        surf = aws_easm.build_surface(g, [])
        self.assertEqual(surf["assets"], [])
        self.assertEqual(surf["counts"]["total"], 0)

    def test_counts_aggregate(self):
        g = flagship_graph()
        surf = aws_easm.build_surface(g, _paths(g))
        c = surf["counts"]
        self.assertEqual(c["total"], 1)
        self.assertEqual(c["validated_paths"], 1)
        self.assertEqual(c["reaches_admin"], 1)
        self.assertEqual(c["reaches_crown"], 1)
        self.assertEqual(c["sensitive_ports"], 1)            # SSH exposed
        self.assertEqual(c["by_kind"].get("NetworkInterface"), 1)

    def test_roundtrip_through_graph_dict(self):
        # the service rehydrates graph_full via from_dict before building the surface
        g = flagship_graph(with_data=False)
        g2 = SecurityGraph.from_dict(g.to_dict())
        surf = aws_easm.build_surface(g2, _paths(g, crown=()))
        self.assertTrue(_find(surf, ENI)["validated_exploit_path"])

    def test_validated_anchors_helper(self):
        g = flagship_graph(with_data=False)
        surf = aws_easm.build_surface(g, _paths(g, crown=()))
        anchors = aws_easm.validated_anchors(surf)
        self.assertEqual([a["id"] for a in anchors], [ENI])


# ── scanner firing of EASM-01 ────────────────────────────────────────────────
class TestEasm01Firing(unittest.TestCase):
    def _scanner(self, g):
        from engine.aws_live_scanner import AWSLiveScanner
        with patch("engine.aws_live_scanner.HAS_BOTO3", True):
            sc = AWSLiveScanner(region="us-east-1", sections=["CORRELATE"])
        sc.account = ACCT
        sc._iam_principals = []
        sc.graph = g
        return sc

    def _fail_ids(self, g):
        sc = self._scanner(g)
        with patch("builtins.print"):
            sc._check_correlate()
        return {r.check_id for r in sc.results if r.status == "FAIL"}

    def test_fires_on_validated_admin_path(self):
        self.assertIn("EASM-01", self._fail_ids(flagship_graph(with_data=False)))

    def test_silent_when_only_conditioned(self):
        ids = self._fail_ids(flagship_graph(privesc_cond=True, with_data=False))
        self.assertNotIn("EASM-01", ids)

    def test_silent_without_internet(self):
        g = SecurityGraph()
        g.add_node(f"arn:aws:iam::{ACCT}:role/x", "IAMRole", name="x")
        self.assertNotIn("EASM-01", self._fail_ids(g))


# ── hub read plane ───────────────────────────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False


@unittest.skipUnless(_HAVE_FASTAPI, "fastapi not installed")
class TestExternalSurfaceApi(unittest.TestCase):
    T0 = 1_700_000_000
    WS = "ws-a"
    A1 = "111111111111"
    A2 = "222222222222"

    def _svc(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from hub.cnapp_workspace import WorkspaceStore
        reg = AccountRegistry.open(":memory:")
        return PlatformService(
            registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
            cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
            secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
            workspaces=WorkspaceStore(reg._be), applications=None,
            clock=lambda: self.T0)

    def _client(self, svc):
        from hub.cnapp_api import Principal
        TestClient = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient
        sup = Principal(subject="root", is_superadmin=True)
        return TestClient(cnapp_api.create_app(svc, current_principal=lambda: sup))

    def _account(self, svc, c, acct, payload_extra=None):
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        svc.registry.upsert_account(acct, now_epoch=self.T0)
        svc.registry.set_onboarding_status(acct, "active", self.T0)
        svc.registry.bind_account(acct, self.WS, self.T0)
        payload = {"account": acct, "scan_id": f"s-{acct}", "finding_catalog": []}
        if payload_extra:
            payload.update(payload_extra)
        svc.results.put(acct, payload)

    def _surface_payload(self, acct):
        g = flagship_graph(with_data=False)
        return {"graph_full": g.to_dict(), "attack_paths": _paths(g, crown=())}

    def test_account_surface_round_trips(self):
        svc = self._svc()
        c = self._client(svc)
        self._account(svc, c, self.A1, self._surface_payload(self.A1))
        r = c.get(f"/accounts/{self.A1}/external-surface", headers={"X-Workspace-Id": self.WS})
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual(d["counts"]["validated_paths"], 1)
        self.assertEqual([a["id"] for a in d["assets"] if a["validated_exploit_path"]], [ENI])

    def test_no_scan_is_404(self):
        svc = self._svc()
        c = self._client(svc)
        svc.registry.upsert_account(self.A1, now_epoch=self.T0)
        svc.registry.set_onboarding_status(self.A1, "active", self.T0)
        r = c.get(f"/accounts/{self.A1}/external-surface", headers={"X-Workspace-Id": self.WS})
        self.assertEqual(r.status_code, 404)

    def test_scan_without_graph_is_empty_not_404(self):
        svc = self._svc()
        c = self._client(svc)
        self._account(svc, c, self.A1)                        # payload, no graph_full
        r = c.get(f"/accounts/{self.A1}/external-surface", headers={"X-Workspace-Id": self.WS})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["assets"], [])

    def test_org_surface_merges_and_tags_account(self):
        svc = self._svc()
        c = self._client(svc)
        self._account(svc, c, self.A1, self._surface_payload(self.A1))
        self._account(svc, c, self.A2, self._surface_payload(self.A2))
        r = c.get("/org/external-surface", headers={"X-Workspace-Id": self.WS})
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual(d["counts"]["validated_paths"], 2)
        self.assertEqual({a["account"] for a in d["assets"]}, {self.A1, self.A2})


if __name__ == "__main__":
    unittest.main()
