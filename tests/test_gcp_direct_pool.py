"""Review finding R-06 (2026-11-09): a workload identity pool bound DIRECTLY.

Google's "direct resource access" federation grants a role to the pool's principals
themselves (``principalSet://iam.googleapis.com/projects/N/locations/global/
workloadIdentityPools/POOL/*``), with no service account between. The access graph used to
draw an identity only for ``serviceAccount:`` members, so a GitHub provider with no attribute
condition whose pool was project owner reported GCP-PATH-05 PASS, GCP-PATH-08 PASS and no
ranked path: any repository on github.com was the project's administrator, and the scan
said so nowhere.

Pinned here: the pool member is an identity (``GcpFederatedPrincipal``) whose holdings feed
the same capability edges a service account's do; each provider of the pool reaches it,
unconditioned only when the provider admits anyone AND the member is the whole pool; a
narrowing (attribute, group, subject) or an IAM condition downgrades and never drops; an
undecided role is a WARN, never a PASS.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

WHOLE = f"principalSet://iam.googleapis.com/{XG.POOL}/*"
REPO = f"principalSet://iam.googleapis.com/{XG.POOL}/attribute.repository/acme/app"
GROUP = f"principalSet://iam.googleapis.com/{XG.POOL}/group/deployers"
SUBJECT = f"principal://iam.googleapis.com/{XG.POOL}/subject/repo:acme/app:ref:refs/heads/main"
ADMIN = GG.admin_node(F.PROJECT)


def _analyze(rows: dict):
    estate = {"projects": [F.project()], "service_accounts": []}
    estate.update(rows)
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    return GG.analyze(snap, I.normalize(snap))


def _rows(an, cid):
    return [(st, res, msg) for st, c, res, msg in an.rows if c == cid]


def _edge(an, src, dst, kind):
    hits = [e for e in an.graph.edges(kind) if e["src"] == src and e["dst"] == dst]
    assert len(hits) == 1, (src, dst, kind, hits)
    return hits[0]["props"]


def _conditioned_binding(role: str, member: str) -> dict:
    a = F.project_iam((role, member))
    a["iamPolicy"]["bindings"][0]["condition"] = {
        "title": "weekdays", "expression": "request.time.getDayOfWeek('Europe/London') < 5"}
    return a


# ── the finding itself ────────────────────────────────────────────────────────────────
def test_a_pool_that_is_project_owner_through_an_open_github_provider_is_path_5():
    prov = XG.wif_provider("github-any")
    an = _analyze({"wif_providers": [prov],
                   "resource_manager_iam": [F.project_iam(("roles/owner", WHOLE))]})
    rows = _rows(an, "GCP-PATH-05")
    assert [st for st, _r, _m in rows] == ["FAIL"], rows
    st, res, msg = rows[0]
    assert res == prov["name"]
    assert "bound directly" in msg and WHOLE in msg and "roles/owner" in msg
    assert f"gcp.project.{F.PROJECT}" in msg and "(a hop on the path carries a condition)" not in msg
    fed = GG.federated_node(WHOLE)
    assert (an.graph.node(fed) or {}).get("kind") == "GcpFederatedPrincipal"
    assert _edge(an, prov["name"], fed, "CAN_ASSUME").get("conditioned") is False
    assert _edge(an, fed, ADMIN, "CAN_PRIVESC_TO").get("conditioned") is False
    ranked = [p for p in an.paths if p.terminal == ADMIN and fed in p.nodes]
    assert ranked and not any(p.conditioned for p in ranked)
    assert {p.severity for p in ranked} == {"CRITICAL"}


def test_the_public_member_check_is_not_where_the_pool_is_reported():
    an = _analyze({"wif_providers": [XG.wif_provider("github-any")],
                   "resource_manager_iam": [F.project_iam(("roles/owner", WHOLE))]})
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-08")] == ["PASS"]


def test_an_owner_binding_at_the_organization_reaches_every_project_beneath():
    prov = XG.wif_provider("github-any")
    an = _analyze({"wif_providers": [prov], "resource_manager_iam": [F.org_iam(("roles/owner", WHOLE))]})
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-05")] == ["FAIL"]
    assert f"organizations/{F.ORG}" in _rows(an, "GCP-PATH-05")[0][2]


# ── narrowing and conditions downgrade, never drop ──────────────────────────────────────
def test_an_attribute_narrowed_principal_set_is_drawn_and_conditioned():
    prov = XG.wif_provider("github-any")
    an = _analyze({"wif_providers": [prov], "resource_manager_iam": [F.project_iam(("roles/owner", REPO))]})
    fed = GG.federated_node(REPO)
    edge = _edge(an, prov["name"], fed, "CAN_ASSUME")
    assert edge["conditioned"] is True and edge["narrowed_by"] == "attribute.repository/acme/app"
    rows = _rows(an, "GCP-PATH-05")
    assert [st for st, _r, _m in rows] == ["FAIL"]
    assert "(a hop on the path carries a condition)" in rows[0][2]
    assert all(p.conditioned for p in an.paths if fed in p.nodes)


def test_group_and_subject_members_are_drawn_conditioned():
    prov = XG.wif_provider("github-any")
    an = _analyze({"wif_providers": [prov],
                   "resource_manager_iam": [F.project_iam(("roles/owner", GROUP, SUBJECT))]})
    for member in (GROUP, SUBJECT):
        assert _edge(an, prov["name"], GG.federated_node(member), "CAN_ASSUME")["conditioned"] is True


def test_an_iam_condition_on_the_direct_binding_downgrades_the_admin_edge():
    prov = XG.wif_provider("github-any")
    an = _analyze({"wif_providers": [prov],
                   "resource_manager_iam": [_conditioned_binding("roles/owner", WHOLE)]})
    fed = GG.federated_node(WHOLE)
    assert _edge(an, fed, ADMIN, "CAN_PRIVESC_TO")["conditioned"] is True
    rows = _rows(an, "GCP-PATH-05")
    assert [st for st, _r, _m in rows] == ["FAIL"] and "carries a condition" in rows[0][2]


def test_a_provider_pinned_to_one_repository_is_not_an_entry_but_its_edge_is_kept():
    prov = XG.wif_provider("github-pinned", condition="assertion.repository == 'acme/app'")
    an = _analyze({"wif_providers": [prov], "resource_manager_iam": [F.project_iam(("roles/owner", WHOLE))]})
    fed = GG.federated_node(WHOLE)
    assert _edge(an, prov["name"], fed, "CAN_ASSUME")["conditioned"] is True
    rows = _rows(an, "GCP-PATH-05")
    assert [st for st, _r, _m in rows] == ["PASS"] and "attribute condition" in rows[0][2]
    assert not [p for p in an.paths if fed in p.nodes]


# ── what the pool's own bindings reach ──────────────────────────────────────────────────
def test_a_pool_with_a_data_role_reads_the_classified_store():
    prov = XG.wif_provider("github-any")
    bucket = XG.classified_bucket("pii-exports")
    an = _analyze({"wif_providers": [prov], "buckets": [bucket],
                   "resource_manager_iam": [F.project_iam(("roles/storage.objectViewer", WHOLE))]})
    fed = GG.federated_node(WHOLE)
    store = bucket["name"]
    assert _edge(an, fed, store, "CAN_READ_DATA")["conditioned"] is False
    rows = [r for r in _rows(an, "GCP-PATH-02") if r[1] == store]
    assert [st for st, _r, _m in rows] == ["FAIL"] and "workload identity pool member" in rows[0][2]


def test_a_pool_bound_on_the_bucket_itself_reads_it():
    prov = XG.wif_provider("github-any")
    bucket = XG.classified_bucket("pii-exports")
    an = _analyze({"wif_providers": [prov], "buckets": [bucket],
                   "bucket_iam": [F.bucket_iam("pii-exports", ("roles/storage.objectViewer", WHOLE))]})
    assert _edge(an, GG.federated_node(WHOLE), bucket["name"], "CAN_READ_DATA")["conditioned"] is False


def test_an_undecided_role_on_the_pool_is_not_evaluated_never_a_pass():
    prov = XG.wif_provider("github-any")
    an = _analyze({"wif_providers": [prov],
                   "resource_manager_iam": [F.project_iam(("roles/someservice.unmapped", WHOLE))]})
    rows = _rows(an, "GCP-PATH-05")
    assert [st for st, _r, _m in rows] == ["WARN"], rows
    assert "NOT EVALUATED" in rows[0][2] and "roles/someservice.unmapped" in rows[0][2]


def test_a_pool_member_with_no_provider_in_the_snapshot_is_drawn_with_no_way_in():
    an = _analyze({"resource_manager_iam": [F.project_iam(("roles/owner", WHOLE))]})
    fed = GG.federated_node(WHOLE)
    assert (an.graph.node(fed) or {}).get("kind") == "GcpFederatedPrincipal"
    assert _edge(an, fed, ADMIN, "CAN_PRIVESC_TO")
    assert [e for e in an.graph.edges("CAN_ASSUME") if e["dst"] == fed] == []
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-05")] == ["INFO"]


def test_a_member_naming_the_pool_project_by_id_joins_a_provider_named_by_number():
    prov = XG.wif_provider("github-any")
    by_id = WHOLE.replace(f"projects/{F.PROJECT}/", f"projects/{F.PROJECT_ID}/")
    an = _analyze({"wif_providers": [prov], "resource_manager_iam": [F.project_iam(("roles/owner", by_id))]})
    assert _edge(an, prov["name"], GG.federated_node(by_id), "CAN_ASSUME")["conditioned"] is False
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-05")] == ["FAIL"]


# ── what is NOT drawn as a pool member ──────────────────────────────────────────────────
def test_a_pool_bound_only_on_a_service_account_stays_the_provider_to_account_edge():
    prov = XG.wif_provider("github-any")
    an = _analyze({"wif_providers": [prov],
                   "service_accounts": [F.service_account(XG.CI_SA)],
                   "service_account_iam": [F.service_account_iam(XG.CI_SA, ("roles/iam.workloadIdentityUser", WHOLE))],
                   "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{XG.CI_SA}"))]})
    assert an.graph.node(GG.federated_node(WHOLE)) is None
    assert _edge(an, prov["name"], GG.sa_node(XG.CI_SA), "CAN_ASSUME")
    rows = _rows(an, "GCP-PATH-05")
    assert [st for st, _r, _m in rows] == ["FAIL"] and "a service account bound to its pool" in rows[0][2]


def test_workforce_pool_members_and_other_members_are_not_pool_members():
    assert GG.parse_pool_member("principalSet://iam.googleapis.com/locations/global/workforcePools/staff/*") is None
    assert GG.parse_pool_member("serviceAccount:x@p.iam.gserviceaccount.com") is None
    assert GG.parse_pool_member(f"principal://iam.googleapis.com/{XG.POOL}/attribute.x/y") is None
    assert GG.parse_pool_member(WHOLE) == (XG.POOL, "*")
    assert GG.parse_pool_member(REPO) == (XG.POOL, "attribute.repository/acme/app")
    assert GG.parse_pool_member(SUBJECT)[1].startswith("subject/")
