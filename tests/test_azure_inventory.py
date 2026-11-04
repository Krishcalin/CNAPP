"""engine/azure_inventory — Resource Graph collection (Phase 1, Azure A).

What is pinned: every page is followed; every way an answer can be incomplete is recorded
as a gap naming its cause (and, for a refusal, the grant that would close it) and costs
only the queries it touched; a subscription the identity cannot see makes the whole scan
incomplete; and a snapshot survives a JSON round trip, so a recorded one replays offline.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
from engine import azure_checks, azure_inventory as I                    # noqa: E402


def test_every_page_is_followed():
    estate = F.exposed_estate()
    one, paged = F.FakeResourceGraph(estate), F.FakeResourceGraph(estate, page_size=1)
    a, b = I.collect(one, F.SCOPE), I.collect(paged, F.SCOPE)
    assert a.rows == b.rows and not a.gaps and not b.gaps
    assert b.calls > a.calls and paged.split == sum(1 for q in I.QUERIES if estate.get(q))


@pytest.mark.parametrize("mode, says", [
    ({"deny": {"storage"}}, "refused"),
    ({"throttle": {"storage"}}, "throttled"),
    ({"truncate": {"storage"}}, "truncated"),
])
def test_an_incomplete_query_is_a_gap_and_costs_only_itself(mode, says):
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate(), **mode), F.SCOPE)
    assert set(snap.gaps) == {"storage"} and says in snap.gaps["storage"]
    assert ("storage" in snap.denied) == ("deny" in mode)
    assert snap.rows["nsg"], "the other queries still ran"


def test_a_listing_still_paging_at_the_limit_is_cut_off_and_says_so():
    estate = F.exposed_estate()
    snap = I.collect(F.FakeResourceGraph(estate, page_size=1), F.SCOPE, max_pages=1)
    assert set(snap.gaps) == {q for q in I.QUERIES if estate.get(q)}
    assert all("still paging after 1 pages" in g for g in snap.gaps.values())


def test_a_subscription_the_identity_cannot_see_makes_everything_incomplete():
    """Resource Graph returns nothing, not an error, for a subscription it cannot read."""
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate(), subscriptions=()), F.SCOPE)
    # The visibility read is a gap too, so nothing scoped to "every subscription" runs.
    assert set(snap.gaps) == set(I.QUERIES) | {"subscriptions"}
    assert all("not visible to this identity" in g for g in snap.gaps.values())
    assert all(rows == [] for rows in snap.rows.values())


def test_a_refused_subscription_listing_makes_everything_incomplete():
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate(), deny={"subscriptions"}),
                     F.SCOPE)
    assert set(snap.gaps) == set(I.QUERIES) | {"subscriptions"}
    assert "subscriptions" in snap.denied


def test_a_management_group_scan_states_what_it_covers():
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate()), "azure.mg.contoso-prod")
    assert not snap.gaps and "1 subscription(s) this identity can see" in snap.caveats[0]


def test_a_non_azure_scope_is_refused():
    with pytest.raises(ValueError):
        I.collect(F.FakeResourceGraph(), "123456789012")


def test_a_snapshot_round_trips_and_replays_to_the_same_scan():
    snap = I.collect(F.FakeResourceGraph(F.exposed_estate(), deny={"aks"}), F.SCOPE)
    again = I.Snapshot.from_dict(json.loads(json.dumps(snap.to_dict())))
    rows = lambda s: [(r.status, r.check_id, r.resource, r.message)
                      for r in azure_checks.evaluate(s).results]
    assert again.to_dict() == snap.to_dict() and rows(again) == rows(snap)


def test_every_query_asks_for_the_columns_the_checks_read():
    for q in I.QUERIES.values():
        assert q.kql.startswith(f"{q.table} | where type in~ (")
        assert "properties" in q.kql and q.kql.endswith("order by id asc")
        if q.table == "resources":
            assert "sku" in q.kql and "identity" in q.kql
    assert {q.table for q in I.QUERIES.values()} == {"resources", "authorizationresources",
                                                     "networkresources", "policyresources",
                                                     "securityresources"}


# ── federated identity credentials, read per identity through ARM (K8s slice 3) ──
def _mi_snapshot(**mi):
    estate = {"managed_identity": [F.managed_identity("mi-app", principal="pid-wi", **mi)]}
    return I.collect(F.FakeResourceGraph(estate), F.SCOPE)


def test_each_identitys_federated_credentials_are_read_and_recorded():
    snap = _mi_snapshot()
    src = F.FakeFederatedCredentials({"mi-app": [F.fic("k8s", "https://iss", "system:x")]})
    I.collect_federated_credentials(src, snap)
    assert src.calls == [(F.SUB, "rg-app", "mi-app")]
    (rec,) = snap.federated_credentials
    assert (rec["principal_id"], rec["client_id"]) == ("pid-wi", "client-mi-app")
    assert rec["name"] == "mi-app" and rec["resource_group"] == "rg-app"
    assert rec["fics"][0]["subject"] == "system:x" and "gap" not in rec
    assert "federated_credentials" not in snap.gaps


@pytest.mark.parametrize("mode, says, denied", [
    ({"deny": ["mi-app"]}, "could not be read", True),
    ({"throttle": ["mi-app"]}, "throttled", False),
])
def test_an_identity_whose_credentials_are_refused_is_a_gap_not_an_empty_trust(
        mode, says, denied):
    snap = _mi_snapshot()
    I.collect_federated_credentials(F.FakeFederatedCredentials({}, **mode), snap)
    (rec,) = snap.federated_credentials
    assert says in rec["gap"] and rec["fics"] == []
    assert "federated_credentials" in snap.gaps
    assert ("federated_credentials" in snap.denied) is denied
    if denied:
        assert snap.denied["federated_credentials"] == I.FIC_ACTION


def test_nothing_is_read_when_the_identity_listing_itself_had_a_gap():
    snap = I.collect(F.FakeResourceGraph({}, deny={"managed_identity"}), F.SCOPE)
    src = F.FakeFederatedCredentials({})
    I.collect_federated_credentials(src, snap)
    assert src.calls == [] and snap.federated_credentials == []


def test_the_federated_credentials_survive_a_snapshot_round_trip():
    snap = _mi_snapshot()
    I.collect_federated_credentials(
        F.FakeFederatedCredentials({"mi-app": [F.fic("k8s", "https://iss", "system:x")]}), snap)
    again = I.Snapshot.from_dict(json.loads(json.dumps(snap.to_dict())))
    assert again.federated_credentials == snap.federated_credentials
