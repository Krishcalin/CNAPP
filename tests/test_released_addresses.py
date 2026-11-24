"""A DNS record that points at an address the account released (attack surface feature 6,
AWS part).

Held here:

* ``cnapp_outward.public_addresses`` keeps the public addresses a stored scan holds and
  says whether that list is whole (index untruncated, no region unread or skipped, the
  Elastic IPs read); a private or reserved address is left out;
* ``SurfaceHistory.update_addresses`` marks an address a scan no longer holds
  ``released`` only when the scan read the list whole, otherwise ``not_seen``; an
  address held again is ``held`` again; a released row is dropped after 90 days;
* the outward view classes a record ``address_released`` only when no scan holds the
  address now AND the history says a scanned account held it, and names that account;
* the hub records the history after a scan and reads only the visible accounts' rows.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import cnapp_outward as W                                      # noqa: E402
from hub.cnapp_surface_history import ADDRESS_RETENTION_SECONDS            # noqa: E402
from test_outside_estate import _payload, _rec, _svc                      # noqa: E402

A1, A2 = "111111111111", "222222222222"
EIP, PUB = "52.1.2.3", "54.9.8.7"


def test_only_public_addresses_are_kept_and_the_list_says_when_it_is_whole():
    p = _payload([], addresses=[PUB, "10.0.0.5", "100.64.0.9"], eips=[EIP, "not-an-ip"])
    assert W.public_addresses(p) == ({EIP, PUB}, True)
    for broken in ({**p, "net_index": {**p["net_index"], "addresses_truncated": True}},
                   {**p, "net_index": {**p["net_index"], "gaps": ["eu-west-1"]}},
                   {**p, "elastic_ips": {"read": False, "addresses": [EIP], "gaps": ["x"]}},
                   {**p, "coverage": {"unscanned_regions": ["ap-south-1"]}},
                   {k: v for k, v in p.items() if k != "net_index"},
                   {k: v for k, v in p.items() if k != "elastic_ips"}):
        assert W.public_addresses(broken)[1] is False


# ── the history ────────────────────────────────────────────────────────────────────
def _state(h, uid=A1):
    return {r["address"]: r["state"] for r in h._be.query_all(
        "SELECT address, state FROM held_addresses WHERE scope_uid=?", (uid,))}


def test_an_address_is_released_only_by_a_scan_that_read_the_list_whole():
    h = _svc().surface_history
    assert h.update_addresses(A1, at=100, addresses=[EIP, PUB], complete=True) == {
        "held": 2, "new": 2, "released": 0, "not_seen": 0}
    assert h.released_addresses([A1]) == {}
    # a scan that did not read the list whole: not seen, never released
    out = h.update_addresses(A1, at=200, addresses=[PUB], complete=False)
    assert out["not_seen"] == 1 and out["released"] == 0
    assert _state(h) == {EIP: "not_seen", PUB: "held"} and h.released_addresses([A1]) == {}
    # the next whole scan still lacks it: released, last seen at the scan that held it
    assert h.update_addresses(A1, at=300, addresses=[PUB], complete=True)["released"] == 1
    assert h.released_addresses([A1]) == {
        EIP: {"account": A1, "last_seen": 100, "released_at": 300}}
    # a later incomplete scan does not take the release back
    h.update_addresses(A1, at=400, addresses=[PUB], complete=False)
    assert _state(h)[EIP] == "released"


def test_an_address_held_again_is_held_again():
    h = _svc().surface_history
    h.update_addresses(A1, at=100, addresses=[EIP], complete=True)
    h.update_addresses(A1, at=200, addresses=[], complete=True)
    h.update_addresses(A1, at=300, addresses=[EIP], complete=True)
    assert _state(h) == {EIP: "held"} and h.released_addresses([A1]) == {}


def test_a_released_address_is_remembered_for_ninety_days():
    h = _svc().surface_history
    h.update_addresses(A1, at=100, addresses=[EIP], complete=True)
    h.update_addresses(A1, at=200, addresses=[], complete=True)
    h.update_addresses(A1, at=200 + ADDRESS_RETENTION_SECONDS, addresses=[], complete=True)
    assert EIP in h.released_addresses([A1])
    h.update_addresses(A1, at=201 + ADDRESS_RETENTION_SECONDS, addresses=[], complete=True)
    assert h.released_addresses([A1]) == {} and _state(h) == {}


def test_the_account_that_held_it_last_is_named_and_others_are_not_read():
    h = _svc().surface_history
    for uid, at in ((A1, 100), (A2, 150)):
        h.update_addresses(uid, at=at, addresses=[EIP], complete=True)
        h.update_addresses(uid, at=at + 100, addresses=[], complete=True)
    assert h.released_addresses([A1, A2])[EIP]["account"] == A2
    assert h.released_addresses([A1])[EIP]["account"] == A1
    assert h.released_addresses([]) == {}


# ── the view ───────────────────────────────────────────────────────────────────────
WAS = {EIP: {"account": A2, "last_seen": 100, "released_at": 300}}


def test_a_record_at_a_released_address_is_listed_first_and_names_the_account():
    p = _payload([_rec("old.example.com", EIP, rtype="A"),
                  _rec("b.example.com", "d999.cloudfront.net"),
                  _rec("c.example.com", "8.8.8.8", rtype="A")])
    v = W.view({A1: p}, [A1], WAS)
    assert [(r["name"], r["class"]) for r in v["records"]] == [
        ("old.example.com", "address_released"), ("b.example.com", "cloud_not_held"),
        ("c.example.com", "address_not_held")]
    row = v["records"][0]
    assert (row["last_held_by"], row["last_held_at"], row["released_at"]) == (A2, 100, 300)
    assert f"account {A2} held this address" in row["why"]
    assert "last_held_by" not in v["records"][2]
    assert v["counts"]["address_released"] == 1 and v["counts"]["address_not_held"] == 1
    assert any("90 days" in x for x in v["coverage"]["limits"])


def test_a_released_address_is_not_claimed_when_a_scan_holds_it_or_a_list_was_not_whole():
    rec = [_rec("old.example.com", EIP, rtype="A")]
    # another scanned account holds it now
    v = W.view({A1: _payload(rec), A2: _payload([], eips=[EIP])}, [A1, A2], WAS)
    assert v["records"] == [] and v["counts"] == {"scanned": 1}
    # an address list was not read whole: not established, whatever the history says
    p = _payload(rec)
    p["elastic_ips"]["read"] = False
    assert W.view({A1: p}, [A1], WAS)["records"][0]["class"] == "address_not_established"
    # no history given: the class is never used and its limits are not stated
    v = W.view({A1: _payload(rec)}, [A1])
    assert v["records"][0]["class"] == "address_not_held"
    assert not any("90 days" in x for x in v["coverage"]["limits"])


# ── the hub ────────────────────────────────────────────────────────────────────────
def test_the_hub_records_addresses_after_a_scan_and_flags_the_record():
    svc = _svc()
    rec = [_rec("old.example.com", EIP, rtype="A")]
    svc.results.put(A2, _payload([], eips=[EIP]))
    svc.results.put(A1, _payload(rec))
    svc.record_surface_history(A2, scan_id="s1")
    assert svc.outside_estate()["records"] == []
    # the next scan of 222 no longer holds the address
    svc.results.put(A2, _payload([]))
    svc.record_surface_history(A2, scan_id="s2")
    row = svc.outside_estate()["records"][0]
    assert row["class"] == "address_released" and row["last_held_by"] == A2


def test_a_restricted_member_is_not_shown_a_hidden_accounts_history():
    class Vis:
        def keep(self, rows, key="account_id"):
            return [r for r in rows if r.get(key) == A1]

        def sees(self, uid):
            return uid == A1
    svc = _svc()
    svc.results.put(A1, _payload([_rec("old.example.com", EIP, rtype="A")]))
    svc.surface_history.update_addresses(A2, at=1, addresses=[EIP], complete=True)
    svc.surface_history.update_addresses(A2, at=2, addresses=[], complete=True)
    assert svc.outside_estate(visible=Vis())["records"][0]["class"] == "address_not_held"
    assert svc.outside_estate()["records"][0]["class"] == "address_released"


def test_a_scope_with_no_stored_scan_records_nothing():
    svc = _svc()
    assert svc.record_address_history(A1) is None
    assert _state(svc.surface_history) == {}
