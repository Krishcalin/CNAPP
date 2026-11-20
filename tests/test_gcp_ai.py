"""AI-SPM depth on GCP (AccuKnox parity P5.1): Workbench instances in the v2 API's shape,
Vertex AI endpoints' exposure and identity, Vector Search and the feature stores
(``engine/gcp_checks_ai`` GCP-AI-01..20), and the AI blast radius on the access graph
(``engine/gcp_graph`` GCP-AI-21/22).

The rules the slice was written against, each pinned:

  * one asset type, two shapes: a v2 Workbench instance is read through ``gceSetup``, never
    probed for the v1 fields, which FAILED every modern instance whatever its settings;
  * a property absent from the record is never read as compliant: a deployed model that
    names no service account is NOT ESTABLISHED, and so is an index endpoint stating
    neither a public nor a private endpoint;
  * the AI identity's reach is decided by reachability, with no cap, and no ingress is
    claimed, so the ranked internet paths and the GCP-PATH rows do not change;
  * Vector Search is read as configuration: every message says the vectors were not read.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_ai as XA                                            # noqa: E402
from engine import gcp_checks as C                                       # noqa: E402
from engine import gcp_checks_ai as AI                                   # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

OWNER_SA = "owner-sa@acme-prod.iam.gserviceaccount.com"


def _verdict(cid, row):
    fam, fn = C.CHECKS[cid]
    return fn(I._record(row))


# ── Workbench: the record's own shape decides what is read ───────────────────
_WB = ("GCP-AI-01", "GCP-AI-02", "GCP-AI-03", "GCP-AI-04", "GCP-AI-05", "GCP-AI-08",
       "GCP-AI-09", "GCP-AI-13", "GCP-AI-14")


@pytest.mark.parametrize("cid", _WB)
def test_a_hardened_v2_workbench_instance_passes_and_an_open_one_fails(cid):
    """Before the shape was read, every one of these FAILED the hardened v2 instance: its
    settings are under gceSetup, and the v1 fields the checks probed are not there."""
    assert _verdict(cid, XA.workbench_v2("wb", hardened=True))[0] == "PASS"
    assert _verdict(cid, XA.workbench_v2("wb", hardened=False, sa=None))[0] == "FAIL"


def test_the_v1_shape_is_still_read_as_v1():
    assert _verdict("GCP-AI-01", F.notebook("nb", no_public_ip=True))[0] == "PASS"
    assert _verdict("GCP-AI-01", F.notebook("nb", no_public_ip=False))[0] == "FAIL"
    assert _verdict("GCP-AI-05", F.notebook("nb", sa=F.DEFAULT_SA))[0] == "FAIL"


@pytest.mark.parametrize("gce, want", [
    ({"disablePublicIp": True}, "PASS"),
    ({"disablePublicIp": False}, "FAIL"),
    ({}, "FAIL"),                                   # the API documents a public address
])
def test_a_v2_public_address(gce, want):
    row = XA.workbench_v2("wb")
    row["resource"]["data"]["gceSetup"] = dict(gce, machineType="e2-standard-4")
    assert _verdict("GCP-AI-01", row)[0] == want


def test_a_v2_service_account_that_is_the_default_or_absent_fails():
    assert _verdict("GCP-AI-05", XA.workbench_v2("wb", sa=F.DEFAULT_SA))[0] == "FAIL"
    assert _verdict("GCP-AI-05", XA.workbench_v2("wb", sa=None))[0] == "FAIL"
    assert _verdict("GCP-AI-05", XA.workbench_v2("wb", sa=XA.NOTEBOOK_SA))[0] == "PASS"


def test_a_v2_data_disk_on_google_keys_fails_cmek():
    row = XA.workbench_v2("wb")
    row["resource"]["data"]["gceSetup"]["dataDisks"].append({"diskEncryption": "GMEK"})
    status, msg = _verdict("GCP-AI-04", row)
    assert status == "FAIL" and "1 data disk" in msg


def test_a_v2_access_mode_is_not_stated_never_passed():
    """A Workbench instance's owners are input-only: who may open it is not in the record."""
    status, msg = _verdict("GCP-AI-10", XA.workbench_v2("wb"))
    assert status == "WARN" and "input-only" in msg


# ── Vertex AI endpoints ──────────────────────────────────────────────────────
@pytest.mark.parametrize("ep, want", [
    (XA.endpoint("e", private="peering"), "PASS"),
    (XA.endpoint("e", private="psc"), "PASS"),
    (XA.endpoint("e"), "FAIL"),
    (XA.endpoint("e", dedicated=True), "FAIL"),
])
def test_an_endpoint_on_the_public_endpoint(ep, want):
    assert _verdict("GCP-AI-16", ep)[0] == want


def test_the_deprecated_private_service_connect_flag_counts():
    ep = XA.endpoint("e")
    ep["resource"]["data"]["enablePrivateServiceConnect"] = True
    assert _verdict("GCP-AI-16", ep)[0] == "PASS"


@pytest.mark.parametrize("models, want", [
    ((), "PASS"),
    ((("m", XA.MODEL_SA),), "PASS"),
    ((("m", F.DEFAULT_SA),), "FAIL"),
    ((("m", None),), "WARN"),                        # a Google-managed agent: not decided
    ((("a", XA.MODEL_SA), ("b", None)), "WARN"),
    ((("a", None), ("b", F.DEFAULT_SA)), "FAIL"),
])
def test_a_deployed_models_identity(models, want):
    assert _verdict("GCP-AI-17", XA.endpoint("e", models=models))[0] == want


# ── Vector Search and the feature stores ─────────────────────────────────────
@pytest.mark.parametrize("ix, want", [
    (XA.index_endpoint("i", public=True), "FAIL"),
    (XA.index_endpoint("i", public=False), "PASS"),
    (XA.index_endpoint("i", public=False, network=False), "PASS"),
    (XA.index_endpoint("i", public=None, network=True), "PASS"),
    (XA.index_endpoint("i", public=None, network=False), "WARN"),
])
def test_a_vector_search_index_endpoint(ix, want):
    status, msg = _verdict("GCP-AI-18", ix)
    assert status == want and AI.VECTORS_NOT_READ in msg


def test_vector_search_indexes_and_feature_stores_need_a_customer_key():
    assert _verdict("GCP-AI-20", XA.index("x"))[0] == "PASS"
    status, msg = _verdict("GCP-AI-20", XA.index("x", kms=None))
    assert status == "FAIL" and AI.VECTORS_NOT_READ in msg
    for online in (False, True):
        assert _verdict("GCP-AI-19", XA.feature_store("f", online=online))[0] == "PASS"
        assert _verdict("GCP-AI-19", XA.feature_store("f", online=online, kms=None))[0] == "FAIL"


# ── the AI blast radius on the graph ─────────────────────────────────────────
def _analysis(rows: dict, scope=None, **assets_kw):
    estate = {"projects": [F.project()]}
    estate.update(rows)
    snap = I.collect(F.FakeAssets(estate, **assets_kw), scope or F.SCOPE,
                     clock=lambda: F.COLLECTED_AT)
    return GG.analyze(snap, I.normalize(snap))


def _ai(a):
    return {(c, res.rsplit("/", 1)[-1], st) for st, c, res, _m in a.rows
            if c in ("GCP-AI-21", "GCP-AI-22")}


def _owner_estate(*endpoints):
    return {"resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{OWNER_SA}"))],
            "service_accounts": [F.service_account(OWNER_SA)],
            "buckets": [F.bucket("pii", labels={"data_classification": "confidential"}),
                        F.bucket("plain")],
            "vertex_endpoints": list(endpoints)}


def test_an_owner_account_is_admin_and_reads_the_classified_bucket():
    a = _analysis(_owner_estate(XA.endpoint("agent", private="psc", models=(("m", OWNER_SA),))))
    assert _ai(a) == {("GCP-AI-21", "agent", "FAIL"), ("GCP-AI-22", "agent", "FAIL")}
    (data,) = [r for r in a.rows if r[1] == "GCP-AI-22"]
    assert "pii" in data[3] and "plain" not in data[3]


def test_an_unnamed_account_is_not_established_never_clean():
    a = _analysis(_owner_estate(XA.endpoint("agent", models=(("m", None),))))
    assert _ai(a) == {("GCP-AI-21", "agent", "WARN"), ("GCP-AI-22", "agent", "WARN")}


def test_an_endpoint_with_nothing_deployed_says_so():
    a = _analysis(_owner_estate(XA.endpoint("empty")))
    assert _ai(a) == {("GCP-AI-21", "empty", "PASS"), ("GCP-AI-22", "empty", "PASS")}
    assert all("no model deployed" in r[3] for r in a.rows if r[1].startswith("GCP-AI-2"))


def test_a_role_the_table_does_not_decide_is_a_warn():
    rows = _owner_estate(XA.endpoint("agent", models=(("m", XA.MODEL_SA),)))
    rows["resource_manager_iam"] = [F.project_iam(
        ("roles/owner", f"serviceAccount:{OWNER_SA}"),
        ("roles/aiplatform.serviceAgentUndecided", f"serviceAccount:{XA.MODEL_SA}"))]
    assert _ai(_analysis(rows)) == {("GCP-AI-21", "agent", "WARN"),
                                    ("GCP-AI-22", "agent", "WARN")}


def test_a_workbench_instance_with_no_account_runs_as_the_default_one():
    rows = _owner_estate()
    rows["resource_manager_iam"] = [F.project_iam(
        ("roles/owner", f"serviceAccount:{F.DEFAULT_SA}"))]
    rows["notebook_instances"] = [XA.workbench_v2("wb", sa=None), XA.workbench_v2("wb-ok")]
    # At the organization: below it, the policy above the scope is unread and "reaches no
    # admin" is a WARN, not a PASS (quality review 2026-11-20, #72).
    got = _ai(_analysis(rows, scope=F.ORG_SCOPE))
    assert ("GCP-AI-21", "wb", "FAIL") in got and ("GCP-AI-21", "wb-ok", "PASS") in got


def test_reach_is_decided_by_reachability_with_no_cap():
    eps = [XA.endpoint(f"agent-{i}", models=(("m", OWNER_SA),)) for i in range(40)]
    a = _analysis(_owner_estate(*eps))
    assert len({r for c, r, st in _ai(a) if c == "GCP-AI-21" and st == "FAIL"}) == 40


def test_no_ingress_is_claimed_so_the_paths_do_not_change():
    base = F.exposed_estate()
    without = dict(base, vertex_endpoints=[], notebook_instances=[])
    s1 = I.collect(F.FakeAssets(base), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    s0 = I.collect(F.FakeAssets(without), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    a1, a0 = GG.analyze(s1, I.normalize(s1)), GG.analyze(s0, I.normalize(s0))
    assert [p.nodes for p in a1.paths] == [p.nodes for p in a0.paths]
    assert {r for r in a1.rows if r[1].startswith("GCP-PATH-")} == \
        {r for r in a0.rows if r[1].startswith("GCP-PATH-")}
    ai_nodes = {n["id"] for k in GG._AI_KINDS for n in a1.graph.nodes(k)}
    assert ai_nodes and not set(a1.graph.reachable("internet", GG.VOCAB.path_edges,
                                                   max_hops=64)) & ai_nodes


def test_the_blast_radius_rests_on_its_own_reads_not_on_exposure():
    rows = _owner_estate(XA.endpoint("agent", models=(("m", OWNER_SA),)))
    assert _ai(_analysis(rows, deny={"firewalls"})) == _ai(_analysis(rows))
    a = _analysis(rows, deny={"resource_manager_iam"})
    got = [r for r in a.rows if r[1] in ("GCP-AI-21", "GCP-AI-22")]
    assert {r[0] for r in got} == {"INFO"} and all("NOT EVALUATED" in r[3] for r in got)
    assert a.denied["GCP-AI-21"] == "cloudasset.assets.listIamPolicy"


def test_every_new_check_fails_and_passes_in_the_exposed_estate():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    seen = {}
    for r in C.evaluate(snap).results:
        seen.setdefault(r.check_id, set()).add(r.status)
    for cid in [f"GCP-AI-{n}" for n in range(16, 23)]:
        assert {"PASS", "FAIL"} <= seen[cid], (cid, seen[cid])
