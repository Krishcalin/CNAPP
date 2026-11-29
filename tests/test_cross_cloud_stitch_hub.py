"""Phase 2, the cross-cloud stitcher, through the hub (docs/MULTICLOUD_ROADMAP.md §7).

``GET /org/cross-cloud/attack-paths`` used to join a workspace's non-AWS scopes only. It now
joins its AWS accounts too, and stitches every federation trust the accepting cloud states
(``engine/cnapp_stitch``). End to end here: a Kubernetes cluster and an Azure subscription
are scanned through their own plugins over fakes, and AWS accounts are stored as the AWS
scan stores them. Then one path runs through three planes:

    pod -> ServiceAccount -> Azure managed identity -> AWS role -> the account's admin

What is pinned:
  * the AWS account joins the view, and the trust its role states is the evidence;
  * NEVER ACROSS WORKSPACES: another tenant's account is never read, named or joined,
    whether the caller names a workspace or not;
  * a trust naming an issuer nothing connected holds is listed as an open boundary;
  * one scope alone is not a cross-cloud picture, and two of any kind are;
  * an estate materialised by the older view is recomputed, not served.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _fake_azure as A                                                  # noqa: E402
import test_cross_cloud_paths as H                                       # noqa: E402
from engine import cnapp_stitch as X                                     # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402

ACCT_A, ACCT_B = "111122223333", "444455556666"
GITHUB = "token.actions.githubusercontent.com"
OTHER_TENANT = "11111111-2222-4333-8444-555555555555"


def _role(account, name="deploy"):
    return f"arn:aws:iam::{account}:role/{name}"


def _aws_graph(account, facts):
    g = SecurityGraph()
    cap = f"capability:admin:{account}"
    g.add_node(cap, "AdminCapability", account=account)
    g.add_node(_role(account), "IAMRole", name="deploy", account=account,
               federated_trusts=facts)
    g.add_edge(_role(account), cap, "CAN_PRIVESC_TO", conditioned=False, rules=["IAMPE-19"])
    return g.to_dict()


def _trusts_entra(subject="pid-mi", tenant=H.TENANT):
    return [{"issuer": f"entra:{tenant}", "subjects": [subject], "patterns": [],
             "other_conditions": []}]


_ANY_GITHUB = [{"issuer": GITHUB, "subjects": [], "patterns": [], "other_conditions": []}]


def _add_account(svc, account, workspace, facts):
    svc.registry.upsert_account(account, now_epoch=1000, role_arn="r",
                                external_id_ref="ssm://x")
    svc.registry.set_onboarding_status(account, "active", 1000)
    svc.registry.bind_account(account, workspace, 1000)
    svc.results.put(account, {"account": account, "graph_full": _aws_graph(account, facts),
                              "attack_paths": [], "finding_catalog": [], "results": []})


def _estate(*, aws=(), scan=True):
    svc, client = H._hub()
    if scan:
        H._connect_cluster(client)
        H._connect_azure(client)
        H._scan_both(svc, client)
    for account, workspace, facts in aws:
        _add_account(svc, account, workspace, facts)
    return svc, client


# ── three planes, one path ───────────────────────────────────────────────────
def test_a_pod_reaches_an_aws_accounts_admin_through_an_azure_identity():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    out = H._paths(client)
    assert out["accounts"] == [ACCT_A] and out["note"] == ""
    assert out["scopes"] == sorted([H.CLUSTER_SCOPE, A.SCOPE])
    (edge,) = out["federation_edges"]
    assert (edge["source"], edge["target"]) == (H.MI_NODE, _role(ACCT_A))
    assert edge["conditioned"] is False and edge["basis"] == X.BASIS_AWS
    assert edge["issuer"] == f"entra:{H.TENANT}" and edge["subject"] == "pid-mi"
    assert out["open_boundaries"] == [] and out["federation_edges_truncated"] is False
    paths = {tuple(p["nodes"]) for p in out["paths"]}
    assert (H.POD_NODE, H.SA_NODE, H.MI_NODE, _role(ACCT_A),
            f"capability:admin:{ACCT_A}") in paths
    # the path it always found is still there
    assert (H.POD_NODE, H.SA_NODE, H.MI_NODE, H.SUB_ADMIN) in paths
    assert out["choke_points"], "the cut is named"


def test_the_kubernetes_to_azure_edge_is_still_reported_where_it_always_was():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    (wi,) = H._paths(client)["workload_identity_edges"]
    assert (wi["service_account"], wi["managed_identity"]) == (H.SA_NODE, H.MI_NODE)


def test_a_subject_nothing_scanned_holds_is_an_open_boundary_not_a_path():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra("someone-else"))])
    out = H._paths(client)
    assert out["federation_edges"] == []
    (b,) = out["open_boundaries"]
    assert b["target"] == _role(ACCT_A) and "has this subject" in b["reason"]
    assert not any(_role(ACCT_A) in p["nodes"] for p in out["paths"])


def test_a_trust_of_a_tenant_nobody_connected_is_an_open_boundary():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra(tenant=OTHER_TENANT))])
    (b,) = H._paths(client)["open_boundaries"]
    assert b["issuer"] == f"entra:{OTHER_TENANT}" and "not established" in b["reason"]


# ── never across workspaces ──────────────────────────────────────────────────
def test_another_tenants_account_is_never_joined_or_named():
    """ws-b's role trusts the very identity ws-a scanned. It is another tenant's: the join
    must not read it, and ws-a's answer must not name it."""
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra()),
                               (ACCT_B, "ws-b", _trusts_entra())])
    out = H._paths(client, "ws-a")
    assert out["accounts"] == [ACCT_A]
    assert ACCT_B not in str(out)


def test_an_unscoped_call_still_joins_each_tenant_on_its_own():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra()),
                               (ACCT_B, "ws-b", _trusts_entra())])
    out = svc.cross_cloud_attack_paths()
    assert out["accounts"] == [ACCT_A, ACCT_B]
    # ws-b holds one account and nothing else: nothing to join it to, so no edge into it
    assert [e["target"] for e in out["federation_edges"]] == [_role(ACCT_A)]
    assert not any(_role(ACCT_B) in p["nodes"] for p in out["paths"])


def test_the_other_tenant_sees_only_its_own_estate():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra()),
                               (ACCT_B, "ws-b", _ANY_GITHUB)])
    out = H._paths(client, "ws-b")
    assert out["accounts"] == [ACCT_B] and out["scopes"] == []
    assert out["paths"] == [] and "at least two scanned scopes" in out["note"]
    assert H.MI_NODE not in str(out) and ACCT_A not in str(out)


# ── what counts as a picture ─────────────────────────────────────────────────
def test_two_aws_accounts_alone_are_a_picture_and_a_shared_issuer_is_its_entry():
    svc, client = _estate(scan=False, aws=[(ACCT_A, "ws-a", _ANY_GITHUB),
                                           (ACCT_B, "ws-a", _ANY_GITHUB)])
    out = H._paths(client)
    node = X.subject_node(GITHUB, X.ANY)
    assert {tuple(p["nodes"]) for p in out["paths"]} == {
        ("internet", node, _role(a), f"capability:admin:{a}") for a in (ACCT_A, ACCT_B)}
    (subject,) = out["shared_subjects"]
    assert subject["internet_exposed"] and len(subject["reaches_admin"]) == 2
    top = out["choke_points"][0]
    assert top["node_id"] == node and top["node_kind"] == "FederatedSubject"
    assert top["paths_severed"] == 2 and "Pin every trust" in top["remediation_hint"]


def test_one_account_and_one_scope_are_a_picture():
    svc, client = H._hub()
    H._connect_azure(client)
    a = client("ws-a")
    assert a.post(f"/scopes/{A.SCOPE}/scans").status_code == 202
    from hub import cnapp_worker
    while cnapp_worker.drain_once(svc):
        pass
    _add_account(svc, ACCT_A, "ws-a", _trusts_entra())
    out = H._paths(client)
    assert out["note"] == "" and [e["target"] for e in out["federation_edges"]] \
        == [_role(ACCT_A)]


def test_one_account_alone_is_not_a_picture():
    svc, client = _estate(scan=False, aws=[(ACCT_A, "ws-a", _ANY_GITHUB)])
    out = H._paths(client)
    assert out["paths"] == [] and "at least two scanned scopes" in out["note"]
    assert out["federation_edges"] == [] and out["open_boundaries"] == []


# ── the materialised estate ──────────────────────────────────────────────────
def test_an_estate_from_the_older_view_is_recomputed_not_served():
    """The view's version is part of the fingerprint: after an upgrade, an estate the old
    view stored (no federation edges, no accounts) must not be what a request gets."""
    from hub import cnapp_estate as ES, cnapp_service
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    aws, parts = svc._estate_inputs("ws-a")
    keys = aws + [u for part in parts.values() for u in part]
    old_fp = ES.fingerprint(svc.results.graph_versions(keys))
    stale = {"aws": {"accounts": [], "paths": [], "cross_account_hops": [], "note": ""},
             "cross_cloud": {"scopes": [], "workload_identity_edges": [], "paths": [],
                             "note": "stale"},
             "computed_at": 1, "fingerprint": old_fp}
    svc.estate_store.put(svc._estate_key("ws-a", None), old_fp, 1, stale)
    out = svc.cross_cloud_attack_paths(workspace_id="ws-a")
    assert out["note"] == "" and out["accounts"] == [ACCT_A]
    assert cnapp_service.ESTATE_VIEW >= 2


# ── the adversarial review of 2026-11-17: the hub findings ───────────────────
def test_r9_an_account_scanned_without_the_facts_makes_the_view_incomplete_and_is_named():
    """Without --federation-facts a role that trusts the scanned identity draws nothing.
    That is "not assessed": the view must not call itself complete, and must say which
    accounts."""
    svc, client = _estate(aws=[(ACCT_A, "ws-a", None)])
    out = H._paths(client)
    assert out["federation_edges"] == []
    assert out["coverage"]["aws_accounts_without_federation_facts"] == [ACCT_A]
    assert out["coverage"]["complete"] is False


def test_r9_an_account_scanned_with_the_facts_is_not_named():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    cov = H._paths(client)["coverage"]
    assert cov["aws_accounts_without_federation_facts"] == [] and cov["complete"] is True


def test_r10_a_hub_with_no_workspace_store_joins_every_scope_and_drops_none():
    """One tenant: scopes bound to different workspaces before the store went away are
    one estate. The partitions were built by a comprehension keyed on the one tenant, so
    the last overwrote the rest and a scope vanished from the answer."""
    from hub import cnapp_worker
    svc, client = H._hub()
    H._connect_cluster(client, "ws-a")
    H._connect_azure(client, "ws-b")
    assert client("ws-a").post(f"/scopes/{H.CLUSTER_SCOPE}/scans").status_code == 202
    assert client("ws-b").post(f"/scopes/{A.SCOPE}/scans").status_code == 202
    while cnapp_worker.drain_once(svc):
        pass
    # each tenant alone has one scope: no picture, and neither names the other's
    assert "at least two scanned scopes" in H._paths(client, "ws-a")["note"]
    svc.workspaces = None
    out = svc.cross_cloud_attack_paths()
    assert out["scopes"] == sorted([H.CLUSTER_SCOPE, A.SCOPE]) and out["note"] == ""
    assert (H.POD_NODE, H.SA_NODE, H.MI_NODE, H.SUB_ADMIN) in \
        {tuple(p["nodes"]) for p in out["paths"]}


def test_r15_a_changed_workspace_binding_recomputes_the_estate():
    """The join depends on which tenant each input belongs to, not only on the graphs:
    the binding is part of the fingerprint."""
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    calls = []
    real = svc._cross_cloud_view

    def counted(*a, **kw):
        calls.append(1)
        return real(*a, **kw)
    svc._cross_cloud_view = counted
    svc.cross_cloud_attack_paths()
    svc.cross_cloud_attack_paths()
    assert len(calls) == 1, "unchanged inputs are served warm"
    svc._account_tenant = lambda account: "elsewhere"
    out = svc.cross_cloud_attack_paths()
    assert len(calls) == 2
    # and the account, now another tenant's, is no longer joined to this one's scopes
    assert out["federation_edges"] == []


# ── cross-cloud slice 2: the shared identity provider, through the hub ───────
def test_the_view_lists_a_group_with_what_it_reaches():
    """The hub serves the groups beside the paths: an Identity Center group whose external
    id is a group the Azure scan read."""
    svc, client = _estate(scan=False)
    gid = "5a3c1d2e-0000-4000-8000-00000000aaaa"
    az = SecurityGraph()
    az.add_node("ow:azure:admin:azure.sub.s", "AdminCapability", scope="azure.sub.s")
    az.add_node(f"ow:azure:group:{gid}", "EntraGroup", principal_id=gid, tenant_id=H.TENANT,
                members_read=True, member_count=2, user_count=2)
    az.add_edge(f"ow:azure:group:{gid}", "ow:azure:admin:azure.sub.s", "CAN_PRIVESC_TO",
                conditioned=False)
    aws = SecurityGraph.from_dict(_aws_graph(ACCT_A, []))
    role = f"arn:aws:iam::{ACCT_A}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0a1b2c3d4e5f6a7b"
    aws.add_node(role, "IAMRole", name="AWSReservedSSO_Admin_0a1b2c3d4e5f6a7b",
                 account=ACCT_A, federated_trusts=[])
    aws.add_edge(role, f"capability:admin:{ACCT_A}", "CAN_PRIVESC_TO", conditioned=False)
    aws.add_node(f"identitystore:d-1:group:g-1@{ACCT_A}", "IdentityCenterGroup",
                 name="cloud-admins", group_key="d-1:g-1",
                 account=ACCT_A, external_ids=[gid], assignments_read=True,
                 assignments=[{"account": ACCT_A, "permission_set": "Admin"}])
    aws.add_node(f"identitystore:d-1@{ACCT_A}", "IdentityCenterInstance",
                 identity_store="d-1", account=ACCT_A, groups_read=True,
                 assignments_read=True, gaps=[])
    out = svc._cross_cloud_view({"ws-a": {"azure.sub.s": az.to_dict()}},
                                {"ws-a": {ACCT_A: aws.to_dict()}})
    (row,) = out["shared_groups"]
    assert row["group_id"] == gid and row["providers"] == ["aws", "azure"]
    assert out["shared_groups_total"] == 1 and out["paths"] == []
    assert {e["basis"] for e in out["federation_edges"]} == {
        X.BASIS_SCIM, X.BASIS_ASSIGNMENT}
    ic = out["coverage"]["identity_center"]
    assert ic["read"] is True and ic["gaps"] == [] and ic["note"] == ""


def test_r2_4_the_view_says_when_identity_center_was_never_read():
    """ "No shared group" and "nobody looked" must not read alike. Not read is stated, and
    does not by itself make the view incomplete (it is opt-in); a read that was started
    and could not finish does."""
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    cov = H._paths(client)["coverage"]
    assert cov["identity_center"]["read"] is False
    assert "CNAPP_AWS_IDENTITY_CENTER" in cov["identity_center"]["note"]
    assert cov["complete"] is True
    aws = SecurityGraph.from_dict(_aws_graph(ACCT_A, _trusts_entra()))
    aws.add_node(f"identitystore:d-1@{ACCT_A}", "IdentityCenterInstance",
                 identity_store="d-1", account=ACCT_A, groups_read=False,
                 assignments_read=False, gaps=["Identity Center groups were not read: "
                                               "access was denied (identitystore:ListGroups)"])
    svc.results.put(ACCT_A, {"account": ACCT_A, "graph_full": aws.to_dict(),
                             "attack_paths": [], "finding_catalog": [], "results": []})
    cov = H._paths(client)["coverage"]
    assert cov["complete"] is False and cov["identity_center"]["gaps"]


def test_the_empty_view_carries_the_groups_key():
    svc, client = _estate(scan=False, aws=[(ACCT_A, "ws-a", _ANY_GITHUB)])
    assert H._paths(client)["shared_groups"] == []


# ── the console's Cross-Cloud screen (view 3) ────────────────────────────────
def test_the_view_states_the_kind_and_cloud_of_every_node_it_names():
    """The console draws one lane per cloud. The cloud of a hop is the hub's answer, read
    from the union the path was found in, so a screen never sorts a node by the spelling
    of its id."""
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    out = H._paths(client)
    assert out["paths"], out
    nodes = out["nodes"]
    for p in out["paths"]:
        assert set(p["nodes"]) <= set(nodes), set(p["nodes"]) - set(nodes)
        provs = {nodes[n]["provider"] for n in p["nodes"]}
        assert len(provs - {"shared"}) > 1, provs
    for e in out["federation_edges"]:
        assert e["source"] in nodes and e["target"] in nodes
    for c in out["choke_points"]:
        assert nodes[c["node_id"]]["kind"] == c["node_kind"]
    # an admin terminal's kind is shared across clouds: its cloud is still stated
    admins = [n for n, row in nodes.items() if row["kind"] == "AdminCapability"]
    assert admins and all(nodes[a]["provider"] != "shared" for a in admins)
    from hub import cnapp_service as _svc
    assert _svc.ESTATE_VIEW >= 3


def test_the_empty_view_carries_the_nodes_key():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", None)], scan=False)
    out = H._paths(client)
    assert out["nodes"] == {}


# ── review 2026-11-29, CB-5: connected and never scanned is not "joined" ─────
def _connect_unscanned(svc, account, workspace="ws-a"):
    svc.registry.upsert_account(account, now_epoch=1000, role_arn="r",
                                external_id_ref="ssm://x")
    svc.registry.set_onboarding_status(account, "active", 1000)
    svc.registry.bind_account(account, workspace, 1000)


def test_a_connected_account_with_no_scan_makes_the_view_incomplete_and_is_named():
    svc, client = _estate(aws=[(ACCT_A, "ws-a", _trusts_entra())])
    whole = H._paths(client)
    assert whole["coverage"]["complete"] is True and whole["scopes_without_scan"] == []
    _connect_unscanned(svc, ACCT_B)                       # connected, never scanned
    out = H._paths(client)
    assert out["scopes_without_scan"] == [ACCT_B]
    assert out["scopes_without_scan_total"] == 1 and out["scopes_without_scan_truncated"] is False
    assert out["coverage"]["complete"] is False
    assert ACCT_B not in out["accounts"]                  # it was not joined, and is not listed as joined
    # scanning it makes the view whole again
    _add_account(svc, ACCT_B, "ws-a", _trusts_entra())
    out = H._paths(client)
    assert out["scopes_without_scan"] == [] and out["coverage"]["complete"] is True


def test_the_view_that_cannot_be_built_still_names_the_unscanned_scopes():
    svc, client = _estate(scan=False, aws=[(ACCT_A, "ws-a", _ANY_GITHUB)])
    _connect_unscanned(svc, ACCT_B)
    out = H._paths(client)
    assert "at least two scanned scopes" in out["note"]
    assert out["scopes_without_scan"] == [ACCT_B]


def test_the_estate_view_version_covers_the_unscanned_scopes():
    from hub import cnapp_service
    assert cnapp_service.ESTATE_VIEW >= 6
