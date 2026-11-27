"""Review 2026-11-09, R-27..R-29: the three hub surfaces that were global configuration
in a multi-tenant hub.

* R-27 Projects (CNAPP_PROJECTS) were one list for the whole hub: every tenant read every
  other tenant's project names, tiers and literal account ids.
* R-28 Registry connectors (CNAPP_REGISTRIES) were one list too: every tenant listed every
  registry host and image, and any tenant admin could trigger a live pull of another
  tenant's registry. An unknown id answered 200, so ids could be probed.
* R-29 ``POST /clusters/{cluster}/admission/review`` takes a free-text cluster. A cluster id
  is the label the in-cluster webhook was deployed with (deploy/admission: ``cluster_id``),
  not a registered object, so the ledger is NAMESPACED: a decision is keyed by
  (workspace_id, cluster), never by the name alone.

Both config surfaces now carry a ``workspace_id`` per entry. An entry without one is the
default workspace's, exactly as an unbound account or delivery connector is, so a
single-tenant hub (everything in ws-default) behaves as before.

THE ROUTE WALK at the end discovers its routes from the app, as tests/test_api_v2.py does,
so a new route under one of these prefixes fails until it is taught how a tenant is kept
out of it.
"""
import os
import re
import sys
from urllib.parse import urlparse

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from store import aws_state                                                 # noqa: E402
from store import aws_state_dialect as dia                                  # noqa: E402
from store import cnapp_backend                                             # noqa: E402
from hub import aws_registry_connectors as RC                               # noqa: E402
from hub import cnapp_api                                                   # noqa: E402
from hub.cnapp_registry import AccountRegistry                              # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService          # noqa: E402
from hub.cnapp_workspace import WorkspaceStore                              # noqa: E402
from test_registry_connector_service import _Reg                            # noqa: E402

api = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

A, B = "111111111111", "222222222222"
BETA_HOST = "harbor.beta.example"

PROJECTS = [
    {"id": "proj-acme", "name": "Acme Payments", "tier": "HBI", "workspace_id": "ws-a",
     "match": {"accounts": [A]}},
    {"id": "proj-beta", "name": "Beta Ledger", "tier": "HBI", "workspace_id": "ws-b",
     "match": {"accounts": [B]}},
    # an operator typo: bound to ws-a, but names ws-b's account as well
    {"id": "proj-typo", "name": "Acme Typo", "tier": "MBI", "workspace_id": "ws-a",
     "match": {"accounts": [A, B]}},
    # a pre-tenancy entry with no binding: the default workspace's
    {"id": "proj-legacy", "name": "Legacy Shared", "tier": "LBI",
     "match": {"resource_globs": ["*"]}},
]

REGISTRIES = [
    {"connector_id": "reg-acme", "type": "harbor", "host": "harbor.acme.example",
     "enabled": True, "images": ["acme/app:1"], "workspace_id": "ws-a"},
    {"connector_id": "reg-beta", "type": "harbor", "host": BETA_HOST,
     "enabled": True, "images": ["beta/app:1"], "workspace_id": "ws-b"},
    {"connector_id": "reg-legacy", "type": "harbor", "host": "harbor.legacy.example",
     "enabled": True, "images": ["legacy/app:1"]},
]


def _hub(*, tenancy=True):
    """Two tenants, each with an AWS account, a project and a registry, plus an unbound
    project and registry. The registry seams are fakes that record every host they are
    asked to reach, so a test can prove a refused scan never pulled anything."""
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be) if tenancy else None
    if ws is not None:
        ws.create_workspace("ws-a", name="Acme", now_epoch=1)
        ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    results = InMemoryResultStore()
    for acct, w in ((A, "ws-a"), (B, "ws-b")):
        reg.upsert_account(acct, now_epoch=1, role_arn="r", external_id_ref="ssm://x")
        reg.set_onboarding_status(acct, "active", 1)
        if ws is not None:
            reg.bind_account(acct, w, now_epoch=1)
        results.put(acct, {"account": acct, "attack_paths": [], "results": [],
                           "finding_catalog": [{"check_id": "S3-01", "severity": "HIGH",
                                                "section": "S3",
                                                "affected": [f"bucket-{acct}"]}]})
    fake, pulls = _Reg(), []

    def request(url, **kw):
        pulls.append(urlparse(url).hostname)
        return fake.request(url, **kw)

    def blob_get(url, **kw):
        pulls.append(urlparse(url).hostname)
        return fake.blob_get(url, **kw)

    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "tok",
        state=aws_state.StateStore(reg._be), workspaces=ws,
        projects=PROJECTS, registry_connectors=REGISTRIES,
        registry_request=request, registry_blob_get=blob_get, clock=lambda: 5000)
    svc.pulls = pulls
    if ws is not None:
        for w in ("ws-a", "ws-b"):
            svc.set_admission_webhook_entitlement(w, True)
    return svc


def _client(svc, ws_id, role="admin"):
    from hub.cnapp_api import Principal
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": ws_id})
    return c


def _superadmin(svc):
    from hub.cnapp_api import Principal
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    p = Principal(subject="root", is_superadmin=True)
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))


def _single_tenant(svc, role="admin"):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_role=lambda: role))


def _review(name="bad"):
    return {"review": {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                       "request": {"uid": "u1", "object": {
                           "kind": "Pod", "metadata": {"name": name, "namespace": "prod"},
                           "spec": {"containers": [{"name": "c", "image": "x",
                                                    "securityContext": {"privileged": True}}]}}}}}


# ── R-27 · projects ──────────────────────────────────────────────────────────
@api
def test_r27_a_tenant_lists_only_its_own_projects():
    svc = _hub()
    a = _client(svc, "ws-a", "auditor").get("/projects")
    assert a.status_code == 200
    assert {p["id"] for p in a.json()} == {"proj-acme", "proj-typo"}
    for leak in ("proj-beta", "Beta Ledger", B, "proj-legacy"):
        assert leak not in a.text, f"ws-a can see {leak}"
    b = _client(svc, "ws-b", "auditor").get("/projects")
    assert {p["id"] for p in b.json()} == {"proj-beta"}
    assert "Acme" not in b.text and A not in b.text


@api
def test_r27_another_tenants_project_is_the_same_404_as_an_unknown_one():
    svc = _hub()
    a = _client(svc, "ws-a", "auditor")
    foreign, unknown = a.get("/projects/proj-beta"), a.get("/projects/no-such-project")
    assert foreign.status_code == unknown.status_code == 404
    assert foreign.json() == unknown.json()                 # nothing tells them apart
    assert "Beta" not in foreign.text
    own = _client(svc, "ws-b", "auditor").get("/projects/proj-beta")
    assert own.status_code == 200 and own.json()["finding_count"] == 1


@api
def test_r27_a_project_naming_another_tenants_account_does_not_disclose_it():
    svc = _hub()
    r = _client(svc, "ws-a", "auditor").get("/projects/proj-typo")
    assert r.status_code == 200
    assert r.json()["match"]["accounts"] == [A]
    assert B not in r.text
    assert all(f["account"] == A for f in r.json()["findings"])


@api
def test_r27_an_unbound_project_belongs_to_the_default_workspace():
    svc = _hub()
    d = _client(svc, "ws-default", "auditor")
    assert [p["id"] for p in d.get("/projects").json()] == ["proj-legacy"]
    assert d.get("/projects/proj-legacy").status_code == 200
    assert _client(svc, "ws-a", "auditor").get("/projects/proj-legacy").status_code == 404


@api
def test_r27_superadmin_and_single_tenant_hub_see_every_project():
    every = {p["id"] for p in PROJECTS}
    assert {p["id"] for p in _superadmin(_hub()).get("/projects").json()} == every
    one = _single_tenant(_hub(tenancy=False), role="viewer")
    assert {p["id"] for p in one.get("/projects").json()} == every
    # with no tenants there is no other tenant to hide an account from: unchanged
    assert one.get("/projects/proj-typo").json()["match"]["accounts"] == [A, B]


# ── R-28 · registry connectors ──────────────────────────────────────────────
def test_r28_a_registry_carries_its_workspace_and_a_bad_binding_drops_it():
    got = {rc.connector_id: rc.workspace_id for rc in RC.load_connectors(REGISTRIES)}
    assert got == {"reg-acme": "ws-a", "reg-beta": "ws-b", "reg-legacy": None}
    bad = [{"connector_id": "x", "type": "ghcr", "workspace_id": ""},
           {"connector_id": "y", "type": "ghcr", "workspace_id": 7}]
    assert RC.load_connectors(bad) == []                    # refused, never widened to all


@api
def test_r28_a_tenant_lists_only_its_own_registries():
    svc = _hub()
    a = _client(svc, "ws-a", "auditor").get("/registries")
    assert [r["connector_id"] for r in a.json()] == ["reg-acme"]
    for leak in ("reg-beta", BETA_HOST, "beta/app", "reg-legacy"):
        assert leak not in a.text, f"ws-a can see {leak}"
    b = _client(svc, "ws-b", "auditor").get("/registries")
    assert [r["connector_id"] for r in b.json()] == ["reg-beta"]


@api
def test_r28_another_tenants_registry_is_a_404_and_is_never_pulled():
    svc = _hub()
    a = _client(svc, "ws-a")                                 # an ADMIN of ws-a
    foreign = a.post("/registries/reg-beta/scan")
    unknown = a.post("/registries/no-such-registry/scan")
    assert foreign.status_code == unknown.status_code == 404
    assert foreign.json() == unknown.json()
    assert svc.pulls == [], "a refused scan reached a registry"
    own = _client(svc, "ws-b").post("/registries/reg-beta/scan")
    assert own.status_code == 200 and len(own.json()["images"]) == 1
    assert set(svc.pulls) == {BETA_HOST}


@api
def test_r28_another_tenants_scan_results_are_not_listed():
    svc = _hub()
    b = _client(svc, "ws-b")
    assert b.post("/registries/reg-beta/scan").status_code == 200
    assert BETA_HOST in b.get("/registries/images").text
    a = _client(svc, "ws-a", "auditor")
    assert a.get("/registries/images").json() == []
    assert a.get("/registries/images", params={"connector_id": "reg-beta"}).json() == []
    assert BETA_HOST not in a.get("/registries").text


@api
def test_r28_an_unbound_registry_belongs_to_the_default_workspace():
    svc = _hub()
    assert [r["connector_id"] for r in
            _client(svc, "ws-default", "auditor").get("/registries").json()] == ["reg-legacy"]
    assert _client(svc, "ws-a").post("/registries/reg-legacy/scan").status_code == 404
    assert _client(svc, "ws-default").post("/registries/reg-legacy/scan").status_code == 200


@api
def test_r28_superadmin_and_single_tenant_hub_see_every_registry():
    every = {r["connector_id"] for r in REGISTRIES}
    assert {r["connector_id"] for r in _superadmin(_hub()).get("/registries").json()} == every
    svc = _hub(tenancy=False)
    one = _single_tenant(svc)
    assert {r["connector_id"] for r in one.get("/registries").json()} == every
    assert one.post("/registries/reg-beta/scan").status_code == 200
    assert one.post("/registries/no-such-registry/scan").status_code == 404


# ── R-29 · the admission ledger is namespaced by workspace ───────────────────
@api
def test_r29_admission_verdicts_are_namespaced_by_workspace():
    svc = _hub()
    b, a = _client(svc, "ws-b", "ingest"), _client(svc, "ws-a", "ingest")
    assert b.post("/clusters/beta-cluster/admission/review", json=_review("b-pod")).status_code == 200
    # ws-a names ws-b's cluster: the verdict is ws-a's own, in ws-a's namespace
    assert a.post("/clusters/beta-cluster/admission/review", json=_review("a-pod")).status_code == 200

    mine = _client(svc, "ws-b", "auditor").get("/admission/decisions",
                                               params={"cluster": "beta-cluster"}).json()
    assert [(d["workspace_id"], d["name"]) for d in mine["decisions"]] == [("ws-b", "b-pod")]
    assert mine["summary"]["total"] == 1 and mine["clusters"] == ["beta-cluster"]
    theirs = _client(svc, "ws-a", "auditor").get("/admission/decisions").json()
    assert [(d["workspace_id"], d["name"]) for d in theirs["decisions"]] == [("ws-a", "a-pod")]

    # the platform view spans workspaces, so the two "beta-cluster"s stay two clusters
    allws = _superadmin(svc).get("/admission/decisions").json()
    assert allws["clusters"] == ["ws-a/beta-cluster", "ws-b/beta-cluster"]
    assert allws["summary"]["total"] == 2
    one = _superadmin(svc).get("/admission/decisions", headers={"X-Workspace-Id": "ws-b"}).json()
    assert one["clusters"] == ["beta-cluster"] and one["summary"]["total"] == 1


@api
def test_r29_a_review_with_no_workspace_records_nothing():
    svc = _hub()
    r = _superadmin(svc).post("/clusters/beta-cluster/admission/review", json=_review())
    assert r.status_code == 403
    assert svc.state.list_admission_decisions() == []


def test_r29_the_store_never_writes_an_unnamespaced_decision():
    st = aws_state.StateStore(AccountRegistry.open(":memory:")._be)
    st.record_admission_decision({"cluster": "c1", "decision": "deny", "reasons": []}, 1000)
    st.record_admission_decision({"workspace_id": "ws-a", "cluster": "c1", "decision": "deny",
                                  "reasons": []}, 1001)
    rows = st.list_admission_decisions()
    assert [r["workspace_id"] for r in rows] == ["ws-a", "ws-default"]
    assert [r["workspace_id"] for r in st.list_admission_decisions(
        cluster="c1", workspace_id="ws-a")] == ["ws-a"]


def test_r29_v32_backfills_legacy_rows_and_keys_the_ledger_by_workspace():
    assert aws_state.SCHEMA_VERSION >= 32
    be = cnapp_backend.backend_for(":memory:")
    be.execute("INSERT INTO admission_decisions(workspace_id, cluster, decision, reasons_json, "
               "decided_epoch) VALUES(NULL, 'legacy', 'deny', '[]', 1)")
    cnapp_backend._seed_default_workspace(be)              # runs on every open
    rows = [dict(r) for r in be.query_all("SELECT workspace_id FROM admission_decisions")]
    assert rows == [{"workspace_id": "ws-default"}]
    idx = {dict(r)["name"] for r in be.query_all(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='admission_decisions'")}
    assert "ix_admission_ws_cluster" in idx
    pg = "\n".join(dia.POSTGRES_DDL)
    assert re.search(r"ix_admission_ws_cluster\s+ON admission_decisions\(workspace_id, cluster",
                     pg), "the Postgres twin of the v32 index is missing"


# ── the route walk ───────────────────────────────────────────────────────────
#: Every route under these prefixes is walked. A new one fails until it is taught.
CONFIG_PREFIXES = ("/projects", "/registries", "/clusters", "/admission")


def _config_routes(app):
    out = set()
    for r in app.routes:
        path = getattr(r, "path", "")
        if path.startswith(CONFIG_PREFIXES):
            out |= {(m, path) for m in (getattr(r, "methods", ()) or ()) if m != "HEAD"}
    return sorted(out)


def _fill(path, values):
    names = re.findall(r"{(\w+)}", path)
    unknown = [n for n in names if n not in values]
    assert not unknown, f"{path}: teach the isolation test a value for {unknown}"
    paths = [path]
    for n in names:
        paths = [p.replace("{%s}" % n, v) for p in paths for v in values[n]]
    return paths


def _console_registry_stays_in_its_workspace(svc, owner, other):
    """A registry added in the console (v57) belongs to the workspace that added it: the
    other tenant cannot list, edit, delete or scan it, and the pattern test reads nothing,
    so both tenants get the same answer and neither sees the other's registry."""
    r = owner.post("/registries", json={"name": "Beta console", "type": "harbor",
                                        "host": BETA_HOST, "enabled": True,
                                        "images": ["beta/app:2"]})
    assert r.status_code == 200, r.text
    cid = r.json()["connector_id"]
    assert cid not in other.get("/registries").text
    pulls = len(svc.pulls)
    assert other.put(f"/registries/{cid}", json={"enabled": False}).status_code == 404
    assert other.delete(f"/registries/{cid}").status_code == 404
    assert other.post(f"/registries/{cid}/scan").status_code == 404
    assert len(svc.pulls) == pulls, "a refused call reached out"
    body = {"name": "beta/app:2", "include": {"tags": [{"wildcard": "*:2"}]}}
    mine, theirs = (c.post("/registries/patterns/test", json=body) for c in (owner, other))
    assert mine.status_code == theirs.status_code == 200 and mine.json() == theirs.json()
    assert cid not in theirs.text and BETA_HOST not in theirs.text
    assert owner.put(f"/registries/{cid}", json={"enabled": False}).json()["enabled"] is False
    assert owner.delete(f"/registries/{cid}").status_code == 200


def _review_lands_in_the_callers_namespace(svc, owner, other):
    """The review route takes a free-text cluster, so the other tenant CAN post under the
    owner's cluster name; what it cannot do is reach the owner's ledger."""
    before = owner.get("/admission/decisions").json()
    r = other.post("/clusters/beta-only-cluster/admission/review", json=_review("intruder"))
    assert r.status_code == 200
    after = owner.get("/admission/decisions").json()
    assert after == before, "another tenant's verdict reached the owner's ledger"
    assert "intruder" not in owner.get("/admission/decisions",
                                       params={"cluster": "beta-only-cluster"}).text


@api
def test_every_global_config_route_is_isolated_between_tenants():
    svc = _hub()
    owner, other = _client(svc, "ws-b"), _client(svc, "ws-a")
    # the owner's objects on every surface: a project, a scanned registry, a verdict
    assert owner.post("/registries/reg-beta/scan").status_code == 200
    assert owner.post("/clusters/beta-only-cluster/admission/review",
                      json=_review("b-pod")).status_code == 200
    owned = {"project_id": ["proj-beta"], "connector_id": ["reg-beta"],
             "cluster": ["beta-only-cluster"]}
    markers = ["proj-beta", "Beta Ledger", B, "reg-beta", BETA_HOST, "beta-only-cluster"]
    taught = {("POST", "/clusters/{cluster}/admission/review"):
              _review_lands_in_the_callers_namespace,
              ("POST", "/registries"): _console_registry_stays_in_its_workspace,
              ("POST", "/registries/patterns/test"): _console_registry_stays_in_its_workspace,
              ("PUT", "/registries/{connector_id}"): _console_registry_stays_in_its_workspace,
              ("DELETE", "/registries/{connector_id}"): _console_registry_stays_in_its_workspace}
    routes = _config_routes(owner.app)
    assert ("GET", "/projects/{project_id}") in routes, "the route walk found nothing"
    proved = set()
    for method, path in routes:
        if (method, path) in taught:
            continue                     # proved last: a taught write may add rows of its own
        elif method == "GET" and "{" in path:
            for p in _fill(path, owned):
                assert owner.get(p).status_code == 200, f"{p}: the owner cannot read it"
                r = other.get(p)
                assert r.status_code == 404, f"{p}: another tenant got {r.status_code}"
        elif method == "GET":
            assert any(m in owner.get(path).text for m in markers), \
                f"{path}: the owner's own rows are missing, so this check proves nothing"
            leaked = [m for m in markers if m in other.get(path).text]
            assert not leaked, f"{path}: another tenant can see {leaked}"
        elif method == "POST" and "{" in path:
            for p in _fill(path, owned):
                pulls = len(svc.pulls)
                r = other.post(p)
                assert r.status_code == 404, f"POST {p}: another tenant got {r.status_code}"
                assert len(svc.pulls) == pulls, f"POST {p}: a refused call reached out"
                assert owner.post(p).status_code == 200, f"POST {p}: the owner was refused"
        else:
            pytest.fail(f"{method} {path} is new: teach this test how a tenant is kept out")
    for route, proof in taught.items():
        assert route in routes, f"{route} is taught but no longer registered"
        proof(svc, owner, other)
        proved.add(route)
    assert proved == set(taught), "a taught route was not exercised"
