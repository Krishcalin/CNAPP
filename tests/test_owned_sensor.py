#!/usr/bin/env python3
"""Owned eBPF runtime sensor SKU (engine/aws_sensor.py + store + hub + API).

Four layers: the pure normalizer/health engine, the owned_sensors store round-trip, the
service entitlement gate + enroll/telemetry, and the API routes (opt-in SKU: enroll is
403 until a workspace admin enables the entitlement, 200 after).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_sensor
from engine import aws_cdr


# ── engine ────────────────────────────────────────────────────────────────────
class TestEngine(unittest.TestCase):
    def test_normalize_runtime_event(self):
        d = aws_sensor.normalize_owned_sensor({
            "id": "ev1", "type": "process_exec", "title": "suspicious exec",
            "severity": "HIGH", "instance_id": "i-abc", "technique": "T1059",
            "process": {"name": "sh", "pid": 42, "cmdline": "sh -c curl|bash"}})
        self.assertIsInstance(d, aws_cdr.NormalizedDetection)
        self.assertEqual(d.source, "owned-sensor")
        self.assertEqual(d.node_kind, "EC2Instance")
        self.assertEqual(d.evidence["process"]["pid"], 42)   # telemetry rides in evidence
        self.assertEqual(d.evidence["technique"], "T1059")

    def test_sub_threshold_and_closed_and_sample_drop(self):
        self.assertIsNone(aws_sensor.normalize_owned_sensor({"title": "x", "severity": "LOW"}))
        self.assertIsNone(aws_sensor.normalize_owned_sensor({"title": "x", "severity": "HIGH",
                                                             "status": "resolved"}))
        self.assertIsNone(aws_sensor.normalize_owned_sensor({"title": "[SAMPLE] exec", "severity": "HIGH"}))
        self.assertIsNone(aws_sensor.normalize_owned_sensor({}))

    def test_token_fingerprint_is_a_hash_not_the_token(self):
        fp = aws_sensor.token_fingerprint("super-secret-token")
        self.assertEqual(len(fp), 64)
        self.assertNotIn("secret", fp)
        self.assertEqual(aws_sensor.token_fingerprint(None), "")

    def test_enrollment_fields_binds_node_and_hashes_token(self):
        f = aws_sensor.enrollment_fields(
            {"instance_id": "i-xyz", "platform": "linux-ebpf", "token": "t"},
            workspace_id="ws-a", epoch=1000)
        self.assertEqual(f["workspace_id"], "ws-a")
        self.assertTrue(f["node_key"])
        self.assertEqual(len(f["token_fingerprint"]), 64)
        self.assertEqual(f["platform"], "linux-ebpf")

    def test_sensor_health(self):
        now = 1_000_000                                       # well beyond the 24h fresh window
        self.assertEqual(aws_sensor.sensor_health({"last_seen_epoch": now}, now_epoch=now), "healthy")
        self.assertEqual(aws_sensor.sensor_health({"last_seen_epoch": 0}, now_epoch=now), "stale")
        self.assertEqual(aws_sensor.sensor_health({"last_seen_epoch": now, "status": "offline"},
                                                  now_epoch=now), "unhealthy")

    def test_summarize_and_decorate(self):
        now = 1_000_000
        rows = [{"last_seen_epoch": now, "platform": "linux-ebpf"},
                {"last_seen_epoch": 0, "platform": "kubernetes"}]
        s = aws_sensor.summarize(rows, now_epoch=now)
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["by_health"]["healthy"], 1)
        self.assertEqual(s["by_health"]["stale"], 1)
        dec = aws_sensor.decorate(rows, now_epoch=now)
        self.assertEqual(dec[0]["health"], "healthy")        # newest first
        self.assertIn("last_seen_ago_seconds", dec[0])


# ── store ─────────────────────────────────────────────────────────────────────
class TestStore(unittest.TestCase):
    def _state(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        reg = AccountRegistry.open(":memory:")
        return aws_state.StateStore(reg._be)

    def test_upsert_and_list_fresh(self):
        st = self._state()
        st.upsert_owned_sensor("111111111111", "s1",
                               {"hostname": "h1", "platform": "linux-ebpf", "status": "active",
                                "enrolled_epoch": 1000}, 1000)
        st.upsert_owned_sensor("111111111111", "s1",
                               {"hostname": "h1", "platform": "linux-ebpf", "status": "active"}, 2000)
        rows = st.list_owned_sensors("111111111111")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["first_seen_epoch"], 1000)  # MIN kept
        self.assertEqual(rows[0]["last_seen_epoch"], 2000)   # bumped
        self.assertEqual(st.list_owned_sensors("111111111111", fresh_since_epoch=1500)[0]["sensor_id"], "s1")
        st.upsert_owned_sensor("111111111111", "s2", {"status": "active"}, 500)
        self.assertEqual(len(st.list_owned_sensors("111111111111", fresh_since_epoch=1500)), 1)  # s2 aged out


# ── hub + API (opt-in SKU gate) ────────────────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False


@unittest.skipUnless(_HAVE_FASTAPI, "fastapi not installed")
class TestApi(unittest.TestCase):
    T0 = 1_700_000_000
    WS = "ws-a"
    A1 = "111111111111"

    def _svc(self):
        from store import aws_state
        from hub.cnapp_registry import AccountRegistry
        from hub.cnapp_service import InMemoryResultStore, PlatformService
        from hub.cnapp_workspace import WorkspaceStore
        reg = AccountRegistry.open(":memory:")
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

    def _account(self, svc, c):
        c.post("/workspaces", json={"workspace_id": self.WS, "name": self.WS})
        svc.registry.upsert_account(self.A1, now_epoch=self.T0)
        svc.registry.set_onboarding_status(self.A1, "active", self.T0)
        svc.registry.bind_account(self.A1, self.WS, self.T0)

    def _hdr(self):
        return {"X-Workspace-Id": self.WS}

    def test_enroll_is_403_until_sku_enabled(self):
        svc = self._svc(); c = self._client(svc); self._account(svc, c)
        r = c.post(f"/accounts/{self.A1}/sensor/enroll", json={"hostname": "h1", "instance_id": "i-1"},
                   headers=self._hdr())
        self.assertEqual(r.status_code, 403)                 # opt-in SKU off by default
        # enable the SKU, then enroll succeeds
        e = c.put(f"/workspaces/{self.WS}/entitlements/owned-sensor", json={"enabled": True},
                  headers=self._hdr())
        self.assertEqual(e.status_code, 200, e.text)
        self.assertTrue(e.json()["owned_sensor_enabled"])
        r2 = c.post(f"/accounts/{self.A1}/sensor/enroll",
                    json={"sensor_id": "s1", "hostname": "h1", "instance_id": "i-1", "token": "tok"},
                    headers=self._hdr())
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertEqual(r2.json()["sensor_id"], "s1")
        self.assertEqual(len(r2.json()["token_fingerprint"]), 64)

    def test_telemetry_and_list(self):
        svc = self._svc(); c = self._client(svc); self._account(svc, c)
        c.put(f"/workspaces/{self.WS}/entitlements/owned-sensor", json={"enabled": True}, headers=self._hdr())
        r = c.post(f"/accounts/{self.A1}/sensor/telemetry", headers=self._hdr(), json={
            "sensors": [{"sensor_id": "s1", "hostname": "h1", "instance_id": "i-1", "status": "active"}],
            "detections": [{"id": "d1", "type": "process_exec", "title": "curl|bash",
                            "severity": "HIGH", "instance_id": "i-1", "technique": "T1059"}]})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["sensors_upserted"], 1)
        self.assertEqual(r.json()["detections"]["normalized"], 1)
        g = c.get(f"/accounts/{self.A1}/sensors", headers=self._hdr())
        self.assertEqual(g.status_code, 200)
        self.assertEqual(g.json()["summary"]["total"], 1)
        self.assertEqual(g.json()["sensors"][0]["health"], "healthy")

    def test_telemetry_403_without_sku(self):
        svc = self._svc(); c = self._client(svc); self._account(svc, c)
        r = c.post(f"/accounts/{self.A1}/sensor/telemetry", headers=self._hdr(),
                   json={"sensors": [{"sensor_id": "s1"}]})
        self.assertEqual(r.status_code, 403)


if __name__ == "__main__":
    unittest.main()
