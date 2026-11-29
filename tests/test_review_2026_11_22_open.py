"""Regression tests for the findings the 2026-11-22 adversarial review left open and a
later slice closed (docs/reviews/2026-11-22-adversarial-review.md): A-4, A-8, I-6, C-18.

Each test fails on the tree the review read. Where a fix narrows what a restricted or
foreign caller reads, a twin proves the entitled caller still reads it.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

pytest.importorskip("fastapi")

from hub import cnapp_visibility as V                                    # noqa: E402
from test_visibility_route_walk import (A_HID, A_VIS, S_HID, S_VIS,      # noqa: E402
                                        SUB_HID, SUB_VIS, WS, Hub)

# ── A-4: the visibility scrub knows the workspace's hidden non-AWS scopes ────
GCP_VIS, GCP_HID = "gcp.project.pay-app-eu", "gcp.project.pay-app"
K8S_HID_UID = "5f0c1a3e-9d2b-4c77-8e15-0123456789ab"
OCID_HID = "ocid1.tenancy.oc1..aaaaaaaexampleuniqueid"
RULES = "conn-a4"


def _vis(scopes, members):
    group = V.compile_group({"group_id": "vg-000000000001", "workspace_id": WS, "name": "g",
                             "members": members})
    return V.Visibility(WS, "alice", (group,), scopes=scopes)


def test_a4_a_hidden_scope_is_recognised_by_uid_and_by_native_id():
    pairs = [(S_VIS, SUB_VIS), (S_HID, SUB_HID),
             (f"k8s.cluster.{K8S_HID_UID}", K8S_HID_UID),
             (f"oracle.tenancy.{OCID_HID}", OCID_HID)]
    v = _vis(lambda: pairs, [A_VIS, S_VIS])
    for text in (S_HID, SUB_HID, SUB_HID.upper(),
                 f"/subscriptions/{SUB_HID}/resourceGroups/rg/providers/x/y",
                 f"cluster {K8S_HID_UID} is unreachable", f"k8s.cluster.{K8S_HID_UID}",
                 OCID_HID, f"oracle.tenancy.{OCID_HID}"):
        assert v.names_hidden_scope(text), text
        assert v.names_hidden_account(text), text
    for text in (S_VIS, f"/subscriptions/{SUB_VIS}/resourceGroups/rg", "no scope here", "",
                 SUB_HID[:-1], f"x{SUB_HID}"):
        assert not v.names_hidden_scope(text), text
    out = v.scrub({"account_glob": S_HID, "account_globs": [S_VIS, S_HID, SUB_HID.upper()],
                   "note": f"see {SUB_HID}", "n": 1})
    assert out == {"account_glob": "", "account_globs": [S_VIS], "note": "", "n": 1}


def test_a4_a_hidden_id_inside_a_visible_scopes_longer_id_is_not_a_mention():
    """``pay-app`` is hidden and ``pay-app-eu`` is visible: naming the visible project
    must not be scrubbed, and naming the hidden one still is."""
    pairs = [(GCP_VIS, "pay-app-eu"), (GCP_HID, "pay-app")]
    v = _vis(lambda: pairs, [GCP_VIS])
    assert not v.names_hidden_scope("projects/pay-app-eu/zones/europe-west1-b")
    assert not v.names_hidden_scope(GCP_VIS)
    assert v.names_hidden_scope("projects/pay-app/zones/us-central1-a")
    assert v.names_hidden_scope(GCP_HID)
    assert v.names_hidden_scope("projects/pay-app-eu and projects/pay-app")
    assert not v.names_hidden_scope("projects/pay-application")


def test_a4_an_unreadable_scope_store_fails_closed():
    def broken():
        raise RuntimeError("store down")
    v = _vis(broken, [A_VIS])
    assert v.names_hidden_scope("anything at all")
    assert v.scrub({"globs": ["a", "b"], "note": "x"}) == {"globs": [], "note": ""}


def test_a4_the_scopes_are_read_once_and_only_when_a_scrub_needs_them():
    calls = []

    def scopes():
        calls.append(1)
        return [(S_HID, SUB_HID)]
    v = _vis(scopes, [A_VIS])
    assert v.sees(A_VIS) and not calls
    assert v.names_hidden_scope(SUB_HID) and v.names_hidden_scope(S_HID)
    assert len(calls) == 1


@pytest.fixture(scope="module")
def hub():
    h = Hub()
    store = h.svc.connectors
    store.upsert_connector(RULES, now_epoch=1, type="webhook", name="a4-hook",
                           config={"url": "https://hooks.example.test/a4"},
                           secret_ref="secretsmanager://a4", enabled=True)
    h.svc.workspaces.bind_connector(RULES, WS, 1)
    store.upsert_rule(RULES, now_epoch=1, spec={
        "name": "non-aws", "account_glob": S_HID,
        "account_globs": [S_VIS, S_HID, SUB_HID.upper()]})
    h.svc.applications.create(WS, {
        "name": "Ledger", "owner": "owner@corp.example", "criticality": "high",
        "accounts": [A_VIS],
        "resource_arns": [
            f"/subscriptions/{SUB_VIS}/resourceGroups/rg/providers/Microsoft.Sql/servers/v",
            f"/subscriptions/{SUB_HID.upper()}/resourceGroups/rg/providers/"
            "Microsoft.Sql/servers/h"]})
    return h


def _names_hidden_sub(text: str) -> bool:
    return SUB_HID in text.lower()


@pytest.mark.parametrize("url", [f"/connectors/{RULES}/rules", "/applications"])
def test_a4_a_restricted_member_reads_no_hidden_scope_id(hub, url):
    """The review's reproduction: connector rules and application resource ids named a
    hidden Azure subscription and were served whole, because the scrub looked only for
    12 digits."""
    r = hub.client("alice", "auditor").get(url)
    assert r.status_code == 200, r.text
    assert not _names_hidden_sub(r.text), url
    assert SUB_VIS in r.text, "the visible subscription is still named"
    assert A_HID not in r.text


@pytest.mark.parametrize("url", [f"/connectors/{RULES}/rules", "/applications"])
def test_a4_an_unrestricted_member_still_reads_it(hub, url):
    r = hub.client("root", "auditor").get(url)
    assert r.status_code == 200, r.text
    assert _names_hidden_sub(r.text), url


def test_a4_the_hub_hands_the_scrub_the_stores_own_native_ids(hub):
    vis = hub.svc.visibility_for("alice", WS)
    hidden, seen = vis._scope_ids()
    assert set(hidden) == {S_HID, SUB_HID} and set(seen) == {S_VIS, SUB_VIS}
    assert hub.svc.visibility_for("root", WS) is None
