"""Registries managed in the console, wildcard patterns, the pattern test, stored scans and
scheduled registry scans (schema v57, hub/cnapp_registries.py).

What must hold:

* A console registry is validated by the same parse_connector as CNAPP_REGISTRIES, in full,
  BEFORE its credential is written; only the credential's reference is kept, and no response
  carries the credential.
* A hub-config registry cannot be changed from the console (409), and a request cannot set
  secret_ref, workspace_id or connector_id.
* JFrog Cloud hosts follow JFrog's documented formats, and a hostname typed as an instance
  name is refused (never ``company.example.com.jfrog.io``).
* A wildcard is a regular expression that passed the same checks; ``*`` never crosses ':'.
* The last scan is stored and survives a restart; it is "completed" only when nothing fell
  short.
* A hub-config registry is never scanned on a schedule unless it asks for one.
* Another workspace's registry is a 404 for every route.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import aws_registry_kinds as K                                  # noqa: E402
from hub import cnapp_registries as RA                                   # noqa: E402
from hub import cnapp_worker                                             # noqa: E402
from store import aws_state                                              # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService       # noqa: E402
from test_registry_connector_service import _Reg, SIGNATURES             # noqa: E402

PASSWORD = "s3cret-Registry-Pass"
HUB_CONN = {"connector_id": "hub-harbor", "type": "harbor", "host": "harbor.corp",
            "enabled": True, "images": ["team/api:1.0"]}


class _Hub:
    def __init__(self, connectors=(), *, reg=None, clock=None):
        self.reg = reg or AccountRegistry.open(":memory:")
        self.written = []
        self.now = [5000]
        fake = _Reg()

        def writer(name, value):
            self.written.append((name, value))
            return f"ssm://{name}"

        self.svc = PlatformService(
            registry=self.reg, results=InMemoryResultStore(), hub_role_arn="a",
            cfn_template_url="b", secret_writer=writer, secret_reader=lambda ref: "tok",
            connectors=cc.ConnectorStore(self.reg._be), state=aws_state.StateStore(self.reg._be),
            registry_connectors=list(connectors), registry_request=fake.request,
            vuln_bundle=SIGNATURES,
            registry_blob_get=fake.blob_get, clock=clock or (lambda: self.now[0]))

    def client(self, role="admin"):
        from hub import cnapp_api
        TestClient = pytest.importorskip("fastapi.testclient").TestClient
        return TestClient(cnapp_api.create_app(self.svc, current_role=lambda: role))


def _jfrog(**over):
    body = {"name": "JFrog Registry", "type": "artifactory", "auth": "basic",
            "username": "admin", "secret": PASSWORD, "enabled": True,
            "jfrog_cloud": {"instance": "acme"},
            "config": {"layout": "repository_path", "repo_key": "docker-local"},
            "repositories": ["docker-local/app"], "description": "To check JFrog results",
            "labels": ["containerscan"],
            "include": {"tags": [{"wildcard": "*:latest"}, {"wildcard": "*:*"}]}}
    body.update(over)
    return body


# ── wildcards and the pattern test ───────────────────────────────────────────
def test_a_wildcard_is_a_checked_regex_and_star_never_crosses_a_colon():
    _, rx = K.compile_pattern({"wildcard": "*:latest"}, "include.tags[0]")
    assert rx.fullmatch("team/app:latest") and not rx.fullmatch("team/app:v1")
    _, rx = K.compile_pattern({"wildcard": "team/*"}, "include.repositories[0]")
    assert rx.fullmatch("team/a/b") and not rx.fullmatch("other/a")
    _, rx = K.compile_pattern({"wildcard": "a.b?"}, "x")
    assert rx.fullmatch("a.bc") and not rx.fullmatch("axbc")          # '.' is literal
    assert K.wildcard_regex("**:*") == "[^:]*:[^:]*"
    for bad in ({"wildcard": "*a*b*c*d"}, {"wildcard": ""}, {"glob": "x"},
                {"wildcard": "a", "regex": "b"}):
        with pytest.raises(K.KindConfigError):
            K.compile_pattern(bad, "x")
    p = K.compile_patterns({"include": {"tags": [".*-rc", {"wildcard": "*:latest"}]}})
    assert p.source()["include"]["tags"] == [".*-rc", {"wildcard": "*:latest"}]


def test_explain_names_the_patterns_that_decided():
    p = K.compile_patterns({"include": {"tags": [{"wildcard": "*:latest"},
                                                 {"wildcard": "*:*"}]},
                            "exclude": {"tags": [".*-beta"]}})
    out = K.explain(p, "myrepo/app:v2.0-beta")
    assert (out["repository"], out["tag"], out["kept"]) == ("myrepo/app", "v2.0-beta", False)
    t = out["tag_level"]
    assert t["include_matched"] == [{"kind": "wildcard", "pattern": "*:*"}]
    assert t["exclude_matched"] == [{"kind": "regex", "pattern": ".*-beta"}]
    assert "exclude wins" in t["why"]
    assert K.explain(p, "myrepo/app:latest")["kept"] is True
    assert K.explain(p, "myrepo/app")["tag_level"] is None
    assert out["repository_level"]["applies"] is False
    with pytest.raises(K.KindConfigError):
        K.explain(p, "myrepo/app@sha256:abc")


def test_the_pattern_test_route_reads_nothing_and_refuses_a_bad_pattern():
    hub = _Hub()
    c = hub.client("auditor")
    r = c.post("/registries/patterns/test", json={
        "name": "team/app:v1", "include": {"tags": [{"wildcard": "*:latest"}]}})
    assert r.status_code == 200 and r.json()["kept"] is False
    bad = c.post("/registries/patterns/test", json={
        "name": "team/app:v1", "include": {"tags": ["(a+)+"]}})
    assert bad.status_code == 400 and "nested repetition" in bad.json()["detail"]


# ── JFrog Cloud and the status rule ──────────────────────────────────────────
def test_jfrog_cloud_hosts_follow_the_documented_formats():
    assert RA.jfrog_cloud_host("acme") == "acme.jfrog.io"
    assert RA.jfrog_cloud_host("acme", layout="host", repo_key="docker-local") == \
        "acme-docker-local.jfrog.io"
    for bad in ("jfrog.accuknox.com", "", "-acme"):
        with pytest.raises(RA.RegistryAdminError):
            RA.jfrog_cloud_host(bad)
    with pytest.raises(RA.RegistryAdminError):
        RA.jfrog_cloud_host("acme", layout="api")


def test_completed_only_when_nothing_fell_short():
    ok = {"ok": True}
    assert RA.scan_status({"images": [ok], "gaps": []}) == "completed"
    assert RA.scan_status({"images": [], "gaps": []}) == "completed"
    assert RA.scan_status({"images": [ok], "gaps": [{"stage": "tags"}]}) == "incomplete"
    assert RA.scan_status({"images": [ok, {"ok": False}], "gaps": []}) == "incomplete"
    assert RA.scan_status({"images": [], "gaps": [{"stage": "credential"}]}) == "failed"
    assert RA.scan_status({"images": [{"ok": False}], "gaps": []}) == "failed"
    assert RA.is_due(None, 24, 0) and not RA.is_due(None, 0, 0)
    assert not RA.is_due(1000, 1, 1000 + 3599) and RA.is_due(1000, 1, 1000 + 3600)


# ── managing a registry ──────────────────────────────────────────────────────
def test_add_edit_disable_and_delete_and_the_credential_is_only_a_reference():
    hub = _Hub([HUB_CONN])
    c = hub.client()
    r = c.post("/registries", json=_jfrog())
    assert r.status_code == 200, r.text
    row = r.json()
    cid = row["connector_id"]
    assert RA.CONNECTOR_ID.match(cid) and row["source"] == "console"
    assert (row["host"], row["type"], row["labels"]) == ("acme.jfrog.io", "artifactory",
                                                         ["containerscan"])
    assert row["jfrog_cloud"] == {"instance": "acme"} and row["secret_configured"] is True
    assert row["scan_interval_hours"] == 24
    assert hub.written == [(f"registry-{cid}", PASSWORD)]
    stored = hub.svc.registry_admin.connection(cid)
    assert stored["secret_ref"] == f"ssm://registry-{cid}"
    assert PASSWORD not in json.dumps(stored["definition"])
    listed = c.get("/registries").json()
    assert PASSWORD not in json.dumps(listed)
    assert {x["connector_id"]: x["source"] for x in listed} == {"hub-harbor": "hub-config",
                                                               cid: "console"}
    assert [x["connector_id"] for x in c.get("/registries",
                                             params={"label": "containerscan"}).json()] == [cid]

    off = c.put(f"/registries/{cid}", json={"enabled": False})
    assert off.status_code == 200 and off.json()["enabled"] is False
    assert off.json()["secret_configured"] is True and len(hub.written) == 1   # kept
    assert off.json()["description"] == "To check JFrog results"

    gone = c.delete(f"/registries/{cid}")
    assert gone.status_code == 200 and "secret store" in gone.json()["credential"]
    assert [x["connector_id"] for x in c.get("/registries").json()] == ["hub-harbor"]
    assert c.put(f"/registries/{cid}", json={"enabled": True}).status_code == 404


def test_nothing_is_written_for_a_request_that_is_refused():
    hub = _Hub([HUB_CONN])
    c = hub.client()
    for body in (_jfrog(jfrog_cloud={"instance": "jfrog.accuknox.com"}),
                 _jfrog(include={"tags": ["(a+)+"]}),
                 _jfrog(secret="short"),
                 _jfrog(secret=None),
                 _jfrog(secret_ref="ssm://someone-elses"),
                 _jfrog(workspace_id="ws-b"),
                 _jfrog(auth="anonymous"),
                 _jfrog(scan_interval_hours=999),
                 _jfrog(labels=["has space"])):
        r = c.post("/registries", json=body)
        assert r.status_code == 400, (body, r.text)
    assert hub.svc.registry_admin.connections() == []
    assert hub.written == []


def test_a_hub_config_registry_is_read_only_in_the_console():
    hub = _Hub([HUB_CONN])
    c = hub.client()
    assert c.put("/registries/hub-harbor", json={"enabled": False}).status_code == 409
    assert c.delete("/registries/hub-harbor").status_code == 409
    assert c.post("/registries", json=_jfrog(), headers={}).status_code == 200
    assert hub.client("auditor").post("/registries", json=_jfrog()).status_code == 403


def test_hub_config_registries_keep_working_and_never_scan_on_their_own():
    hub = _Hub([HUB_CONN])
    (rc,) = hub.svc._all_registries()[0]
    assert rc.scan_interval_hours == 0
    assert hub.svc.scan_due_registries(limit=5) == []


# ── stored scans and scheduled scans ─────────────────────────────────────────
def test_the_last_scan_is_stored_and_survives_a_restart():
    hub = _Hub()
    c = hub.client()
    cid = c.post("/registries", json={"name": "Harbor", "type": "harbor",
                                      "host": "harbor.corp", "enabled": True,
                                      "images": ["team/api:1.0"]}).json()["connector_id"]
    s = c.post(f"/registries/{cid}/scan").json()
    assert s["status"] == "completed" and len(s["images"]) == 1
    again = _Hub(reg=hub.reg)                       # a new process over the same database
    (row,) = again.svc.list_registry_connectors()
    assert row["last_scan"]["status"] == "completed" and row["last_scan"]["images"] == 1
    assert row["last_scan"]["trigger"] == "manual"
    assert len(again.svc.list_registry_connector_images(cid)) == 1


def test_a_due_registry_is_scanned_on_schedule_one_per_tick():
    hub = _Hub([HUB_CONN, {**HUB_CONN, "connector_id": "hub-hourly",
                           "scan_interval_hours": 1}])
    c = hub.client()
    cid = c.post("/registries", json={"name": "Daily", "type": "harbor", "host": "h.corp",
                                      "enabled": True, "images": ["a/b:1"]}).json()["connector_id"]
    out = cnapp_worker.scan_registries(hub.svc)
    assert len(out["scanned"]) == 1
    out2 = cnapp_worker.scan_registries(hub.svc)
    assert {out["scanned"][0]["connector_id"], out2["scanned"][0]["connector_id"]} == \
        {cid, "hub-hourly"}
    assert cnapp_worker.scan_registries(hub.svc)["scanned"] == []
    hub.now[0] += 3600
    (again,) = cnapp_worker.scan_registries(hub.svc)["scanned"]
    assert again["connector_id"] == "hub-hourly"
    assert hub.svc.registry_admin.scan("hub-hourly")["trigger"] == "scheduled"
    assert hub.svc.registry_admin.scan("hub-harbor") is None         # interval 0: never


def test_another_workspaces_registry_is_a_404_everywhere():
    from test_tenancy_global_config import _client, _hub
    svc = _hub()
    a, b = _client(svc, "ws-a"), _client(svc, "ws-b")
    r = a.post("/registries", json={"name": "A", "type": "harbor", "host": "h.a",
                                    "enabled": True, "images": ["a/b:1"],
                                    "labels": ["team-a"]})
    assert r.status_code == 200, r.text
    cid = r.json()["connector_id"]
    assert svc.registry_admin.connection(cid)["workspace_id"] == "ws-a"
    assert cid not in [x["connector_id"] for x in b.get("/registries").json()]
    assert b.put(f"/registries/{cid}", json={"enabled": False}).status_code == 404
    assert b.delete(f"/registries/{cid}").status_code == 404
    assert b.post(f"/registries/{cid}/scan").status_code == 404
    assert cid in [x["connector_id"] for x in a.get("/registries").json()]
