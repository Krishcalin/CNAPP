"""DSPM sharing exposure: who can read the sensitive data across account + public
boundaries, and the cross-account data-access flows (engine/aws_dspm_sharing).

Pins the depth signal: a crown store read only by same-account principals is contained; a
foreign-account reader is a cross-account data-access flow (data leaving the trust boundary);
an AnyPrincipal / public store is open exposure. Pure read-time over the graph. Offline."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.aws_graph import SecurityGraph
from engine import aws_dspm_sharing as SH

ACCT = "111111111111"
FOREIGN = "999999999999"
BUCKET = f"arn:aws:s3:::crown-{ACCT}"          # S3 ARNs omit the account; store_acct falls back


def _store_arn(acct, name="pii-db"):
    return f"arn:aws:dynamodb:us-east-1:{acct}:table/{name}"


def _principal(acct, name="role"):
    return f"arn:aws:iam::{acct}:role/{name}"


def _graph(readers, *, public=False, store=None, store_acct=ACCT):
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    s = store or _store_arn(store_acct)
    g.add_node(s, "DynamoDBTable", crown_jewel=True, name="pii-db", sensitivity="pii", public=public)
    for r in readers:
        kind = "AnyPrincipal" if r in ("AnyPrincipal", "principal:*") else "IAMRole"
        g.add_node(r, kind, external=(kind == "AnyPrincipal"))
        g.add_edge(r, s, "CAN_READ_DATA", basis="identity-policy")
    return g, s


def test_same_account_reader_is_contained():
    g, s = _graph([_principal(ACCT)])
    out = SH.sharing_exposure(g, account=ACCT)
    st = out["stores"][0]
    assert st["reader_scopes"]["same-account"] == 1
    assert not st["shared_cross_account"] and not st["shared_public"]
    assert out["totals"]["cross_account_flows"] == 0


def test_foreign_account_reader_is_cross_account_flow():
    g, s = _graph([_principal(FOREIGN)])
    out = SH.sharing_exposure(g, account=ACCT)
    st = out["stores"][0]
    assert st["shared_cross_account"] and st["foreign_accounts"] == [FOREIGN]
    assert out["totals"]["cross_account_flows"] == 1
    assert out["flows"][0]["from_account"] == FOREIGN and out["flows"][0]["store"] == s


def test_anyprincipal_reader_is_public():
    g, s = _graph(["AnyPrincipal"])
    out = SH.sharing_exposure(g, account=ACCT)
    assert out["stores"][0]["shared_public"]
    assert out["totals"]["shared_public"] == 1


def test_public_store_prop_is_public_even_without_anyprincipal_edge():
    g, s = _graph([_principal(ACCT)], public=True)
    assert SH.sharing_exposure(g, account=ACCT)["stores"][0]["shared_public"]


def test_mixed_readers_counted_by_scope():
    g, s = _graph([_principal(ACCT), _principal(FOREIGN), _principal("222222222222"), "AnyPrincipal"])
    st = SH.sharing_exposure(g, account=ACCT)["stores"][0]
    assert st["reader_scopes"]["same-account"] == 1
    assert st["reader_scopes"]["cross-account"] == 2
    assert st["reader_scopes"]["public"] == 1
    assert set(st["foreign_accounts"]) == {FOREIGN, "222222222222"}


def test_exposure_rank_orders_public_over_cross_over_reachable():
    g, s = _graph([_principal(FOREIGN)], public=True)
    st = SH.sharing_exposure(g, account=ACCT)["stores"][0]
    assert st["exposure_rank"] >= 5                 # public(3) + cross-account(2)


def test_non_crown_store_is_ignored():
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node(_store_arn(ACCT), "DynamoDBTable", name="plain")   # no crown_jewel
    g.add_edge(_principal(FOREIGN), _store_arn(ACCT), "CAN_READ_DATA")
    assert SH.sharing_exposure(g, account=ACCT)["stores"] == []


def test_account_of_parses_arn():
    assert SH.account_of(_principal(FOREIGN)) == FOREIGN
    assert SH.account_of("AnyPrincipal") is None


# ── service + org wiring ──────────────────────────────────────────────────────────
def _svc_with_graph(graph, acct):
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "x",
                          secret_reader=lambda r: "x", clock=lambda: 1)
    reg.upsert_account(acct, now_epoch=1)
    reg.set_onboarding_status(acct, "active", 1)
    try:
        reg.bind_account(acct, "ws-default", 1)
    except Exception:
        pass
    svc.results.put(acct, {"account": acct, "graph_full": graph.to_dict(), "finding_catalog": []})
    return svc


def test_service_data_sharing():
    g, _ = _graph([_principal(FOREIGN), "AnyPrincipal"])
    svc = _svc_with_graph(g, ACCT)
    sh = svc.data_sharing(ACCT)
    assert sh["totals"]["shared_cross_account"] == 1 and sh["totals"]["shared_public"] == 1
    assert svc.data_sharing("222222222222") is None     # no scan -> None (404)


def test_service_org_data_sharing_tags_accounts():
    g, _ = _graph([_principal(FOREIGN)])
    svc = _svc_with_graph(g, ACCT)
    org = svc.org_data_sharing()
    assert org["totals"]["cross_account_flows"] == 1
    assert org["stores"][0]["account"] == ACCT
    assert org["flows"][0]["account"] == ACCT
