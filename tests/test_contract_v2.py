"""Contract v2 (docs/MULTICLOUD_ROADMAP.md, decision #7): the release in which AWS output
changes on purpose.

What is held here:

* every v1 ``/accounts/{account_id}`` GET that answers a JSON object carries
  ``provider``, ``environment``, ``scope_uid`` and ``scope_path``, with the hub's own
  values for the scope (``PlatformService.scope_fields``), for an AWS account and for
  another cloud's scope read through the same routes;
* no route already answers one of those four names with another meaning (the API keeps a
  route's own value, so a clash would be silent without this walk);
* an array answer and a non-JSON answer keep their exact shape;
* an AWS account's environment is its partition, read from its record, and its path is
  itself: the hub stores no AWS organization tree, so none is inferred;
* the scanner, the command line, the plugin contract and the hub all default Identity
  Center and federation facts ON, and each has its off switch.
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient                               # noqa: E402

import _fake_gcp as F                                                    # noqa: E402
from hub import cnapp_api, cnapp_scopes                                  # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_api import Principal                                      # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import (DEFAULT_WORKSPACE, InMemoryResultStore,   # noqa: E402
                               PlatformService)
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state                                              # noqa: E402

ACCOUNT = "123456789012"
FIELDS = ("provider", "environment", "scope_uid", "scope_path")
GOLDEN = os.path.join(HERE, "golden", "exposed", "hub.serialized.json")


@pytest.fixture(scope="module")
def hub():
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="owns both", now_epoch=1)
    ws.create_workspace(DEFAULT_WORKSPACE, name="default", now_epoch=1)
    # a GovCloud account, so the partition is read from the record, not defaulted
    reg.upsert_account(ACCOUNT, now_epoch=1, alias="gov",
                       role_arn=f"arn:aws-us-gov:iam::{ACCOUNT}:role/MonitorCloudScanner",
                       enabled_regions=["us-gov-west-1"])
    reg.bind_account(ACCOUNT, "ws-a", 1)
    results = InMemoryResultStore()
    with open(GOLDEN, encoding="utf-8") as fh:
        payload = json.load(fh)
    results.put(ACCOUNT, payload)
    results.put(F.ORG_SCOPE, {**copy.deepcopy(payload), "account": F.ORG_SCOPE})
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws,
        scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1000),
        clock=lambda: 5000)
    from hub.cnapp_workflow_store import WorkflowStore
    svc.workflow = WorkflowStore(reg._be, now=lambda: 5000)
    svc.scopes.create_connection("ws-a", {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": F.ORG, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})
    p = Principal(subject="admin@ws-a", memberships={"ws-a": "admin"})
    client = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    client.headers.update({"X-Workspace-Id": "ws-a"})
    return svc, client


def _get_routes(app):
    return sorted({r.path for r in app.routes
                   if getattr(r, "path", "").startswith("/accounts/{account_id}")
                   and "GET" in (getattr(r, "methods", None) or ())})


def _fill(path, uid):
    return re.sub(r"\{[^}]+\}", "x", path.replace("{account_id}", uid, 1))


def _walk(client, uid):
    objects, arrays, other = {}, [], []
    for path in _get_routes(client.app):
        r = client.get(_fill(path, uid))
        if r.status_code != 200:
            continue
        if (r.headers.get("content-type") or "").split(";")[0] != "application/json":
            other.append(path)
            continue
        body = r.json()
        if isinstance(body, dict):
            objects[path] = body
        else:
            arrays.append(path)
    return objects, arrays, other


def test_an_aws_accounts_fields_come_from_its_record(hub):
    svc, _ = hub
    assert svc.scope_fields(ACCOUNT) == {
        "provider": "aws", "environment": "aws-us-gov", "scope_uid": ACCOUNT,
        "scope_path": [ACCOUNT]}


def test_another_clouds_scope_names_its_connection_environment(hub):
    svc, _ = hub
    f = svc.scope_fields(F.ORG_SCOPE)
    assert f["provider"] == "gcp" and f["environment"] == "public"
    assert f["scope_uid"] == F.ORG_SCOPE and f["scope_path"][-1] == F.ORG_SCOPE


@pytest.mark.parametrize("uid", [ACCOUNT, F.ORG_SCOPE], ids=["aws", "gcp"])
def test_every_json_object_route_carries_the_four_fields(hub, uid):
    svc, client = hub
    objects, arrays, other = _walk(client, uid)
    assert len(objects) > 25, "the walk reached suspiciously few routes"
    want = svc.scope_fields(uid)
    missing = {p: [k for k in FIELDS if k not in body] for p, body in objects.items()
               if any(k not in body for k in FIELDS)}
    assert missing == {}
    clashes = {p: {k: body[k] for k in FIELDS if body[k] != want[k]}
               for p, body in objects.items() if any(body[k] != want[k] for k in FIELDS)}
    assert clashes == {}, f"routes that answer a contract field with another meaning: {clashes}"


def test_an_array_or_a_document_keeps_its_shape(hub):
    """The fields go only on JSON objects. An array answer is not wrapped, and a
    non-JSON answer (a report file, a stream) is passed through untouched."""
    _, client = hub
    _, arrays, other = _walk(client, ACCOUNT)
    for path in arrays:
        assert isinstance(client.get(_fill(path, ACCOUNT)).json(), list), path
    for path in other:
        r = client.get(_fill(path, ACCOUNT))
        assert not r.text.lstrip().startswith('{"provider"'), path


def test_an_error_is_not_stamped(hub):
    _, client = hub
    r = client.get(f"/accounts/{ACCOUNT}/vulns/CVE-0000-00000")
    if r.status_code != 200:
        assert "scope_path" not in r.text


def test_the_worker_stores_the_fields_with_the_scan(hub):
    from hub import cnapp_worker
    svc, _ = hub
    assert cnapp_worker._scope_fields(svc, ACCOUNT) == svc.scope_fields(ACCOUNT)

    class _Bare:
        pass
    assert cnapp_worker._scope_fields(_Bare(), ACCOUNT) == {}


# ── the collection defaults ──────────────────────────────────────────────────────
def test_the_scanner_and_the_plugin_contract_default_both_on():
    from engine import aws_live_scanner as als, cnapp_provider
    sc = als.AWSLiveScanner(region="us-east-1")
    assert sc.federation_facts is True and sc.identity_center is True
    req = cnapp_provider.ScanRequest(scope_uid=ACCOUNT)
    assert req.federation_facts is True and req.identity_center is True
    from hub.cnapp_service import ScanSpec
    assert ScanSpec().federation_facts is True and ScanSpec().identity_center is True


@pytest.mark.parametrize("argv,facts,ic", [
    ([], True, True),
    (["--no-federation-facts"], False, True),
    (["--no-identity-center"], True, False),
    (["--federation-facts", "--identity-center"], True, True),
])
def test_the_command_line_defaults_on_and_turns_off(argv, facts, ic, monkeypatch):
    from engine import aws_live_scanner as als
    import argparse
    seen = {}
    real = argparse.ArgumentParser.parse_args

    def spy(self, args=None, namespace=None):
        ns = real(self, args, namespace)
        seen.update(vars(ns))
        raise SystemExit(0)
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", spy)
    monkeypatch.setattr(sys, "argv", ["aws_live_scanner.py"] + argv)
    with pytest.raises(SystemExit):
        als.main()
    assert seen["federation_facts"] is facts and seen["identity_center"] is ic


@pytest.mark.parametrize("raw,on", [(None, True), ("", True), ("1", True), ("0", False),
                                    ("off", False), ("false", False)])
def test_the_hub_switch_is_on_unless_set_off(raw, on):
    from hub import cnapp_server
    assert cnapp_server.identity_center_enabled(raw) is on
    assert cnapp_server.federation_facts_enabled(raw) is on


@pytest.mark.parametrize("facts,ic", [(True, True), (False, True), (True, False),
                                      (False, False)])
def test_the_worker_follows_the_hubs_switches(facts, ic):
    """The operator's off switch wins over the spec's default; on leaves it on."""
    from types import SimpleNamespace
    from hub import cnapp_worker
    from hub.cnapp_service import ScanSpec
    svc = SimpleNamespace(aws_federation_facts=facts, aws_identity_center=ic)
    spec = cnapp_worker._collection_switches(svc, ScanSpec())
    assert (spec.federation_facts, spec.identity_center) == (facts, ic)
    # a service that predates the switches leaves the defaults on
    spec = cnapp_worker._collection_switches(SimpleNamespace(), ScanSpec())
    assert spec.federation_facts and spec.identity_center


# ── the scope twins of the array routes (option C) ──────────────────────────────
#: the /accounts/{account_id} routes that answer an array, and so carry no fields; each
#: has a /scopes/{scope_uid} twin that answers the object (detections and incidents
#: through ?envelope=1, because their scope routes already answered the array)
ARRAY_VIEWS = ("components", "ingest/docs", "issues", "license-findings", "registry/images",
               "registry/repos", "sast", "sbom/snapshots", "sbom/subjects", "trend", "vex",
               "vulns", "workflow/actions")
ENVELOPED = ("detections", "incidents")


def test_the_twins_cover_every_array_route_the_walk_finds(hub):
    """A new /accounts array route without a twin fails here, so the gap cannot reopen
    quietly. findings and paths already had object twins."""
    _, client = hub
    _, arrays, _ = _walk(client, ACCOUNT)
    covered = {f"/accounts/{{account_id}}/{v}" for v in ARRAY_VIEWS + ENVELOPED
               + ("findings", "paths")}
    assert set(arrays) <= covered, sorted(set(arrays) - covered)


@pytest.mark.parametrize("uid", [ACCOUNT, F.ORG_SCOPE], ids=["aws", "gcp"])
@pytest.mark.parametrize("view", ARRAY_VIEWS)
def test_each_twin_is_its_account_route_inside_the_object(hub, uid, view):
    svc, client = hub
    v1 = client.get(f"/accounts/{uid}/{view}")
    v2 = client.get(f"/scopes/{uid}/{view}")
    assert v1.status_code == 200 and v2.status_code == 200, (v1.text, v2.text)
    body = v2.json()
    assert body["items"] == v1.json()
    assert {k: body[k] for k in FIELDS} == svc.scope_fields(uid)
    assert body["scanned"] is True
    assert list(body) == [*FIELDS, "scanned", "items"]


@pytest.mark.parametrize("view", ENVELOPED)
def test_detections_and_incidents_keep_the_array_unless_asked(hub, view):
    svc, client = hub
    plain = client.get(f"/scopes/{F.ORG_SCOPE}/{view}")
    wrapped = client.get(f"/scopes/{F.ORG_SCOPE}/{view}?envelope=1")
    assert isinstance(plain.json(), list)
    body = wrapped.json()
    assert body["items"] == plain.json()
    assert {k: body[k] for k in FIELDS} == svc.scope_fields(F.ORG_SCOPE)


def test_the_scope_views_open_with_the_four_fields(hub):
    svc, client = hub
    for view in ("summary", "findings", "paths", "graph", "catalog"):
        body = client.get(f"/scopes/{F.ORG_SCOPE}/{view}").json()
        assert {k: body[k] for k in FIELDS} == svc.scope_fields(F.ORG_SCOPE), view


def test_an_unscanned_scope_says_so_and_is_not_an_empty_clean_list(hub):
    svc, _ = hub
    body = svc.scope_items("999999999999", [])
    assert body["scanned"] is False and body["items"] == []


def test_a_twin_whose_store_is_missing_is_a_503_not_an_empty_list(hub, monkeypatch):
    svc, client = hub
    monkeypatch.setattr(svc, "state", None)
    # sast needs the store; vulns reads "nothing ingested yet" without one, as v1 does
    r = client.get(f"/scopes/{ACCOUNT}/sast")
    assert r.status_code == 503 and "state store" in r.text
    assert client.get(f"/scopes/{ACCOUNT}/vulns").json()["items"] == []
