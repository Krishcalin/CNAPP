"""engine/gcp_inventory — the Cloud Asset Inventory collector: every page followed, denied
is a gap and never an empty family, the visible projects decide blindness, snapshots
replay."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import gcp_checks, gcp_inventory as I                        # noqa: E402


def test_every_page_is_followed():
    estate = F.hardened_estate()
    estate["firewalls"] = [F.firewall(f"fw-{i}") for i in range(7)]
    src = F.FakeAssets(estate, page_size=2)
    snap = I.collect(src, F.SCOPE)
    assert len(snap.rows["firewalls"]) == 7
    assert "firewalls" not in snap.gaps
    assert src.split >= 1


@pytest.mark.parametrize("mode,says", [
    ({"deny": {"buckets"}}, "refused"),
    ({"throttle": {"buckets"}}, "throttled"),
    ({"truncate": {"buckets"}}, "truncated"),
])
def test_an_incomplete_family_is_a_gap_and_costs_only_itself(mode, says):
    snap = I.collect(F.FakeAssets(F.hardened_estate(), **mode), F.SCOPE)
    assert "buckets" in snap.gaps and says in snap.gaps["buckets"]
    assert "instances" not in snap.gaps
    if "deny" in mode:
        assert snap.denied["buckets"] == "cloudasset.assets.listResource"


def test_a_denied_iam_listing_names_the_iam_permission():
    snap = I.collect(F.FakeAssets(F.hardened_estate(), deny={"bucket_iam"}), F.SCOPE)
    assert snap.denied["bucket_iam"] == "cloudasset.assets.listIamPolicy"


def test_a_listing_still_paging_at_the_limit_is_cut_off_and_says_so():
    estate = F.hardened_estate()
    estate["firewalls"] = [F.firewall(f"fw-{i}") for i in range(5)]
    snap = I.collect(F.FakeAssets(estate, page_size=1), F.SCOPE, max_pages=2)
    assert "still paging" in snap.gaps["firewalls"]
    assert len(snap.rows["firewalls"]) == 2


def test_a_project_the_identity_cannot_see_makes_everything_incomplete():
    snap = I.collect(F.FakeAssets({"projects": []}), F.SCOPE)
    assert snap.projects == []
    assert all(fam in snap.gaps for fam in I.FAMILIES)
    assert "not visible" in snap.gaps["buckets"]


def test_a_refused_project_listing_makes_everything_incomplete():
    snap = I.collect(F.FakeAssets(F.hardened_estate(), deny={"projects"}), F.SCOPE)
    assert snap.denied["projects"] == "cloudasset.assets.listResource"
    assert all(fam in snap.gaps for fam in I.FAMILIES)


def test_an_organization_scan_states_what_it_covers():
    snap = I.collect(F.FakeAssets(F.hardened_estate()), F.ORG_SCOPE)
    assert snap.caveats and "1 project(s)" in snap.caveats[0]
    snap = I.collect(F.FakeAssets({"projects": []}), F.ORG_SCOPE)
    assert "no project is visible" in snap.gaps["projects"]


def test_a_non_gcp_scope_is_refused():
    with pytest.raises(ValueError):
        I.collect(F.FakeAssets({}), "azure.sub.00000000-0000-0000-0000-000000000000")
    with pytest.raises(ValueError):
        I.parent_of("123456789012")


def test_parents_follow_the_scope_kind():
    assert I.parent_of("gcp.org.1") == "organizations/1"
    assert I.parent_of("gcp.folder.2") == "folders/2"
    assert I.parent_of("gcp.project.acme-prod") == "projects/acme-prod"


def test_a_snapshot_round_trips_and_replays_to_the_same_scan():
    snap = I.collect(F.FakeAssets(F.exposed_estate(), deny={"kms_keys"}), F.SCOPE,
                     clock=lambda: F.COLLECTED_AT)
    again = I.Snapshot.from_dict(json.loads(json.dumps(snap.to_dict())))
    a = [(r.check_id, r.resource, r.status) for r in gcp_checks.evaluate(snap).results]
    b = [(r.check_id, r.resource, r.status) for r in gcp_checks.evaluate(again).results]
    assert a == b and again.collected_at == F.COLLECTED_AT


def test_records_carry_their_project_and_scope():
    snap = I.collect(F.FakeAssets(F.hardened_estate()), F.SCOPE)
    inv = I.normalize(snap)
    b = inv["buckets"][0]
    assert b.project == F.PROJECT and b.scope_uid == F.SCOPE and b.name == "acme-data"
    assert b.data["name"] == "acme-data" and b.iam == {}
    bi = inv["bucket_iam"][0]
    assert bi.iam["bindings"] and bi.data == {}
    org = [r for r in inv["org_policies"] if not r.project]
    assert org and org[0].scope_uid == F.ORG_SCOPE and org[0].org_policy


def test_every_family_names_an_asset_type_and_a_content_type_cai_has():
    for fam in I.FAMILIES.values():
        assert fam.asset_types and all("googleapis.com/" in t for t in fam.asset_types), fam.name
        assert fam.content_type in I.ACTIONS, fam.name
        assert fam.action.startswith("cloudasset.assets.list")


def test_every_check_reads_a_declared_family():
    for cid, (fam, _fn) in gcp_checks.CHECKS.items():
        assert fam in I.FAMILIES, (cid, fam)
    for cid, (fams, _fn) in gcp_checks.PROJECT_CHECKS.items():
        assert all(f in I.FAMILIES for f in fams), (cid, fams)
