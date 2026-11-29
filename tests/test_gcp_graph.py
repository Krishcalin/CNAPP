"""The GCP access graph and the toxic paths (engine/gcp_graph, GCP-PATH-01..08).

Exposure through the firewall (hierarchical policies, then VPC rules, lowest priority
first, deny winning a tie, implied deny), identity through role capabilities (custom roles
by permission, predefined roles by table, unknown roles undetermined), classified data by
the shared label vocabulary, and the path checks decided by reachability with FAIL, WARN
and PASS kept apart. Every planted path in the exposed estate is found; every near-miss
passes; the hardened estate draws nothing.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
from engine import cnapp_exposure as X                                   # noqa: E402
from engine import gcp_checks as C                                       # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

ORG_NODE = f"organizations/{F.ORG}"
PROJ_NODE = f"projects/{F.PROJECT}"
CHAIN = [PROJ_NODE, ORG_NODE]
INTERNET = ("0.0.0.0/0",)


def _snap(rows: dict, scope=F.SCOPE) -> I.Snapshot:
    estate = {"projects": [F.project()]}
    estate.update(rows)
    return I.collect(F.FakeAssets(estate), scope, clock=lambda: F.COLLECTED_AT)


def _rec(row: dict) -> I.AssetRecord:
    return I._record(row)


def _build(rows: dict):
    snap = _snap(rows)
    return snap, GG.build(snap, I.normalize(snap))


def _rows(scan_or_analysis, cid):
    if hasattr(scan_or_analysis, "results"):
        return [(r.status, r.resource, r.message) for r in scan_or_analysis.results if r.check_id == cid]
    return [(st, res, msg) for st, c, res, msg in scan_or_analysis.rows if c == cid]


def _edges(g, kind):
    return {(e["src"], e["dst"]): e["props"] for e in g.edges(kind)}


# ── ports and firewall layers ────────────────────────────────────────────────────────
def test_l4_reads_protocols_ports_and_ranges_and_all_means_both_protocols_everywhere():
    assert GG._l4([{"IPProtocol": "tcp", "ports": ["22", "8000-8100"]}]) == {"tcp": [(22, 22), (8000, 8100)]}
    assert GG._l4([{"IPProtocol": "udp"}]) == {"udp": [(0, 65535)]}
    assert GG._l4([{"IPProtocol": "all"}]) == {"tcp": [(0, 65535)], "udp": [(0, 65535)]}
    assert GG._l4([{"ipProtocol": "icmp"}]) == {}
    assert GG._l4([{"IPProtocol": "6", "ports": ["443"]}]) == {"tcp": [(443, 443)]}


def test_decide_ports_lowest_priority_wins_deny_wins_a_tie_and_goto_next_passes():
    allow_all = {"tcp": [(0, 65535)]}
    deny_22 = {"tcp": [(22, 22)]}
    # a deny at a lower number than the allow closes 22 and leaves the rest
    assert GG.decide_ports([[(900, "deny", deny_22), (1000, "allow", allow_all)]]) == \
        {"tcp": [(0, 21), (23, 65535)]}
    # the same priority: deny wins
    assert GG.decide_ports([[(1000, "allow", deny_22), (1000, "deny", deny_22)]]) == {}
    # a higher-numbered deny loses to the allow
    assert GG.decide_ports([[(1000, "allow", deny_22), (2000, "deny", deny_22)]]) == {"tcp": [(22, 22)]}
    # an upper layer's goto_next hands the decision down; its deny does not
    assert GG.decide_ports([[(1, "goto_next", {"tcp": [(0, 65535)], "udp": [(0, 65535)]})],
                            [(1000, "allow", deny_22)]]) == {"tcp": [(22, 22)]}
    assert GG.decide_ports([[(1, "deny", deny_22)], [(1000, "allow", deny_22)]]) == {}
    # nothing matching anywhere is the implied deny
    assert GG.decide_ports([[]]) == {}


def test_vpc_layer_keeps_only_internet_ingress_rules_that_target_the_instance():
    inst = _rec(XG.tagged_instance("i", sa=XG.WEB_SA, tags=("web",)))
    rows = [
        F.firewall("web-443", sources=INTERNET, allowed=({"IPProtocol": "tcp", "ports": ["443"]},)),
        F.firewall("internal", sources=("10.0.0.0/8",), allowed=({"IPProtocol": "tcp", "ports": ["22"]},)),
        F.firewall("off", sources=INTERNET, allowed=({"IPProtocol": "tcp", "ports": ["22"]},), disabled=True),
        F.firewall("egress", direction="EGRESS", allowed=({"IPProtocol": "all"},)),
        F.firewall("other-net", sources=INTERNET, allowed=({"IPProtocol": "all"},), network="other"),
    ]
    tagged = F.firewall("db-only", sources=INTERNET, allowed=({"IPProtocol": "tcp", "ports": ["3306"]},))
    tagged["resource"]["data"]["targetTags"] = ["db"]
    by_sa = F.firewall("sa-only", sources=INTERNET, allowed=({"IPProtocol": "tcp", "ports": ["8443"]},))
    by_sa["resource"]["data"]["targetServiceAccounts"] = [XG.WEB_SA]
    split = F.firewall("split", sources=("0.0.0.0/1", "128.0.0.0/1"),
                       allowed=({"IPProtocol": "tcp", "ports": ["8080"]},))
    layer = GG.vpc_layer([_rec(r) for r in rows + [tagged, by_sa, split]], inst)
    opened = GG.decide_ports([layer])
    assert opened == {"tcp": [(443, 443), (8080, 8080), (8443, 8443)]}


def test_policy_layers_run_organization_then_folders_then_the_network_and_name_unreadable_ones():
    inst = _rec(XG.tagged_instance("i", sa=XG.WEB_SA))
    org_pol = F.asset("compute.googleapis.com/FirewallPolicy", "//compute.googleapis.com/locations/global/firewallPolicies/org",
                      {"name": "1", "shortName": "org", "associations": [{"attachmentTarget": ORG_NODE}],
                       "rules": [{"priority": 10, "action": "deny", "direction": "INGRESS",
                                  "match": {"srcIpRanges": ["0.0.0.0/0"],
                                            "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22"]}]}}]},
                      project="", location="global")
    folder_pol = F.asset("compute.googleapis.com/FirewallPolicy", "//compute.googleapis.com/locations/global/firewallPolicies/fold",
                         {"name": "2", "shortName": "fold", "associations": [{"attachmentTarget": "folders/55"}],
                          "rules": [{"priority": 5, "action": "allow", "direction": "INGRESS",
                                     "match": {"srcIpRanges": ["0.0.0.0/0"],
                                               "layer4Configs": [{"ipProtocol": "tcp", "ports": ["22", "443"]}]}}]},
                         project="", location="global")
    net_pol = F.asset("compute.googleapis.com/FirewallPolicy", f"//compute.googleapis.com/projects/{F.PROJECT_ID}/global/firewallPolicies/net",
                      {"name": "3", "shortName": "net",
                       "associations": [{"attachmentTarget": f"projects/{F.PROJECT_ID}/global/networks/prod"}]},
                      location="global")
    chain = [PROJ_NODE, "folders/55", ORG_NODE]
    layers, unreadable = GG.policy_layers([_rec(folder_pol), _rec(org_pol), _rec(net_pol)], inst, chain)
    assert unreadable == ["net"], "a policy whose rules are not stated is named, not skipped"
    assert [[a for _p, a, _ in layer] for layer in layers] == [["deny"], ["allow"]], "organization first"
    # the organization's deny on 22 beats the folder's allow on 22 and 443
    assert GG.decide_ports(layers) == {"tcp": [(443, 443)]}
    # a folder that is not on the project's chain does not apply
    layers2, _ = GG.policy_layers([_rec(folder_pol)], inst, CHAIN)
    assert layers2 == []


def test_exposure_needs_an_external_address_and_an_admitting_firewall_and_is_undetermined_on_an_unreadable_policy():
    fw = [_rec(F.firewall("web", sources=INTERNET, allowed=({"IPProtocol": "tcp", "ports": ["443"]},)))]
    private = _rec(XG.tagged_instance("p", sa=XG.WEB_SA, public_ip=False))
    public = _rec(XG.tagged_instance("q", sa=XG.WEB_SA))
    assert GG.exposure(private, fw, [], CHAIN).reachable is False
    assert GG.exposure(private, fw, [], CHAIN).blocking_gate == "external-address"
    v = GG.exposure(public, fw, [], CHAIN)
    assert v.reachable and v.ports == (("tcp", 443, 443),)
    assert GG.exposure(public, [], [], CHAIN).blocking_gate == "firewall"
    unreadable = _rec(F.asset("compute.googleapis.com/FirewallPolicy", "//compute.googleapis.com/locations/global/firewallPolicies/x",
                              {"name": "9", "shortName": "x", "associations": [{"attachmentTarget": ORG_NODE}]},
                              project="", location="global"))
    u = GG.exposure(public, fw, [unreadable], CHAIN)
    assert u.reachable is False and u.undetermined == ("firewall-policy",)


# ── capabilities ─────────────────────────────────────────────────────────────────────
def test_role_caps_decides_predefined_roles_by_table_custom_roles_by_permission_and_nothing_else():
    customs = {f"projects/{F.PROJECT_ID}/roles/escalator": _rec(F.custom_role(
        "escalator", "iam.serviceAccounts.getAccessToken", "storage.objects.get", "logging.logEntries.list")),
        f"projects/{F.PROJECT_ID}/roles/gone": _rec(F.custom_role("gone", "resourcemanager.projects.setIamPolicy", deleted=True))}
    assert GG.ADMIN in GG.role_caps("roles/owner", customs)
    assert GG.role_caps("roles/editor", customs) >= {GG.KEY, GG.ACT_AS, GG.DEPLOY}
    assert GG.ADMIN not in GG.role_caps("roles/editor", customs)
    assert GG.role_caps("roles/viewer", customs) == {GG.READ_OBJECTS, GG.READ_BQ}
    assert GG.role_caps("roles/browser", customs) == frozenset()
    assert GG.role_caps("roles/some.futureRole", customs) is None, "an unknown predefined role is undetermined"
    assert GG.role_caps(f"projects/{F.PROJECT_ID}/roles/escalator", customs) == {GG.IMPERSONATE, GG.READ_OBJECTS}
    assert GG.role_caps(f"projects/{F.PROJECT_ID}/roles/gone", customs) == frozenset()
    assert GG.role_caps(f"projects/{F.PROJECT_ID}/roles/unknown", customs) is None


def test_key_creation_constraint_is_read_from_the_nearest_node_that_sets_it():
    snap = _snap({"org_policies": [F.org_policy_asset("iam.disableServiceAccountKeyCreation", enforced=True, node="org"),
                                   F.org_policy_asset("iam.disableServiceAccountKeyCreation", enforced=False)]})
    recs = I.normalize(snap)["org_policies"]
    assert GG.key_creation_blocked(snap, recs, F.PROJECT) is False, "the project's own policy is nearest"
    snap2 = _snap({"org_policies": [F.org_policy_asset("iam.disableServiceAccountKeyCreation", enforced=True, node="org")]})
    assert GG.key_creation_blocked(snap2, I.normalize(snap2)["org_policies"], F.PROJECT) is True
    snap3 = _snap({"org_policies": [F.org_policy_asset("compute.vmExternalIpAccess", all_values="DENY")]})
    assert GG.key_creation_blocked(snap3, I.normalize(snap3)["org_policies"], F.PROJECT) is None


# ── public stores and federation ─────────────────────────────────────────────────────
def test_bucket_public_is_closed_by_public_access_prevention_and_open_by_binding_or_acl():
    pub = XG.classified_bucket("b")
    iam = _rec(F.bucket_iam("b", ("roles/storage.objectViewer", "allUsers")))
    assert GG.bucket_public(_rec(pub), iam) == "allUsers as roles/storage.objectViewer"
    enforced = XG.classified_bucket("b")
    enforced["resource"]["data"]["iamConfiguration"]["publicAccessPrevention"] = "enforced"
    assert GG.bucket_public(_rec(enforced), iam) is None
    acl = XG.classified_bucket("b")
    acl["resource"]["data"]["acl"] = [{"entity": "allAuthenticatedUsers", "role": "READER"}]
    assert GG.bucket_public(_rec(acl), None) == "ACL allAuthenticatedUsers as READER"
    writer_only = _rec(F.bucket_iam("b", ("roles/storage.objectCreator", "allUsers")))
    assert GG.bucket_public(_rec(pub), writer_only) is None


def test_dataset_and_sql_public_read_the_access_entries_and_the_authorized_networks():
    ds = _rec(F.bq_dataset("d", access=({"role": "READER", "specialGroup": "allAuthenticatedUsers"},)))
    assert GG.dataset_public(ds) == "allAuthenticatedUsers as READER"
    assert GG.dataset_public(_rec(F.bq_dataset("d"))) is None
    assert GG.dataset_public(_rec(F.bq_dataset("d", access=({"role": "READER", "iamMember": "allUsers"},)))) == "allUsers as READER"
    assert GG.sql_public(_rec(XG.classified_sql("s"))) == "0.0.0.0/0"
    assert GG.sql_public(_rec(F.sql_instance("s", public_ip=True, authorized=("203.0.113.0/24",)))) is None
    assert GG.sql_public(_rec(F.sql_instance("s", public_ip=False, authorized=("0.0.0.0/0",)))) is None


def test_wif_provider_admits_anyone_only_when_a_shared_issuer_has_no_attribute_condition():
    assert GG.wif_admits_anyone(_rec(XG.wif_provider("a")))[0].startswith("trusts the shared issuer")
    assert GG.wif_admits_anyone(_rec(XG.wif_provider("b", condition="assertion.repository_owner=='acme'")))[0] is None
    assert GG.wif_admits_anyone(_rec(XG.wif_provider("c", issuer="https://oidc.corp.example")))[1].startswith("a private issuer")
    assert GG.wif_admits_anyone(_rec(XG.wif_provider("d", state="DELETED")))[1] == "the provider is not active"
    aws = XG.wif_provider("e", issuer="")
    aws["resource"]["data"].pop("oidc")
    aws["resource"]["data"]["aws"] = {"accountId": "123456789012"}
    assert GG.wif_admits_anyone(_rec(aws))[1] == "an AWS account provider admits one account"


# ── the graph ────────────────────────────────────────────────────────────────────────
def test_an_instance_identity_edge_is_conditioned_by_its_access_scopes_and_a_cluster_always_is():
    snap, b = _build({
        "instances": [F.instance("limited", sa=XG.WEB_SA, scopes=("https://www.googleapis.com/auth/logging.write",)),
                      XG.tagged_instance("full", sa=XG.WEB_SA)],
        "gke_clusters": [F.gke_cluster("c", node_sa=XG.WEB_SA)],
        "service_accounts": [F.service_account(XG.WEB_SA)]})
    has_role = _edges(b.graph, "HAS_ROLE")
    limited = next(p for (s, _d), p in has_role.items() if s.endswith("/limited"))
    full = next(p for (s, _d), p in has_role.items() if s.endswith("/full"))
    cluster = next(p for (s, _d), p in has_role.items() if "/clusters/" in s)
    assert limited["conditioned"] is True and limited["scopes_ceiling"] is True
    assert full["conditioned"] is False
    assert cluster["conditioned"] is True and "compromised" in cluster["reason"]


def test_owner_reaches_admin_editor_assumes_every_account_and_act_as_alone_does_not():
    snap, b = _build({
        "service_accounts": [F.service_account(XG.ADMIN_SA), F.service_account(XG.WEB_SA),
                             F.service_account(XG.CI_SA)],
        "resource_manager_iam": [F.project_iam(
            ("roles/owner", f"serviceAccount:{XG.ADMIN_SA}"),
            ("roles/editor", f"serviceAccount:{XG.WEB_SA}"),
            ("roles/iam.serviceAccountUser", f"serviceAccount:{XG.CI_SA}"))]})
    g = b.graph
    admin = GG.admin_node(F.PROJECT)
    privesc = _edges(g, "CAN_PRIVESC_TO")
    assert (GG.sa_node(XG.ADMIN_SA), admin) in privesc and privesc[(GG.sa_node(XG.ADMIN_SA), admin)]["conditioned"] is False
    assert privesc[(GG.sa_node(XG.ADMIN_SA), admin)]["unreadable"] == ["deny-policies"]
    assume = _edges(g, "CAN_ASSUME")
    # editor: key creation and act-as + deploy reach every other account in the project
    assert (GG.sa_node(XG.WEB_SA), GG.sa_node(XG.ADMIN_SA)) in assume
    assert (GG.sa_node(XG.WEB_SA), GG.sa_node(XG.CI_SA)) in assume
    # act-as alone is not an escalation
    assert not any(s == GG.sa_node(XG.CI_SA) for s, _d in assume)
    # and the editor therefore reaches the admin through the owner account
    reach = g.reachable(GG.sa_node(XG.WEB_SA), GG.VOCAB.path_edges, max_hops=8)
    assert admin in reach


def test_the_key_creation_constraint_removes_the_key_edge_and_a_token_creator_binding_adds_one():
    snap, b = _build({
        "service_accounts": [F.service_account(XG.ADMIN_SA), F.service_account(XG.WEB_SA)],
        "resource_manager_iam": [F.project_iam(("roles/iam.serviceAccountKeyAdmin", f"serviceAccount:{XG.WEB_SA}"))],
        "org_policies": [F.org_policy_asset("iam.disableServiceAccountKeyCreation", enforced=True)],
        "service_account_iam": [F.service_account_iam(
            XG.ADMIN_SA, ("roles/iam.serviceAccountTokenCreator", f"serviceAccount:{XG.CI_SA}"))]})
    assume = _edges(b.graph, "CAN_ASSUME")
    assert (GG.sa_node(XG.WEB_SA), GG.sa_node(XG.ADMIN_SA)) not in assume, "the constraint is a ceiling"
    assert (GG.sa_node(XG.CI_SA), GG.sa_node(XG.ADMIN_SA)) in assume
    assert assume[(GG.sa_node(XG.CI_SA), GG.sa_node(XG.ADMIN_SA))]["capability"] == GG.IMPERSONATE


def test_a_condition_on_a_binding_downgrades_the_edge_and_an_unknown_role_is_recorded():
    policy = F.project_iam(("roles/owner", f"serviceAccount:{XG.ADMIN_SA}"),
                           ("roles/some.futureRole", f"serviceAccount:{XG.WEB_SA}"))
    policy["iamPolicy"]["bindings"][0]["condition"] = {"expression": "request.time < timestamp('2027-01-01T00:00:00Z')"}
    snap, b = _build({"service_accounts": [F.service_account(XG.ADMIN_SA), F.service_account(XG.WEB_SA)],
                      "resource_manager_iam": [policy]})
    privesc = _edges(b.graph, "CAN_PRIVESC_TO")
    assert privesc[(GG.sa_node(XG.ADMIN_SA), GG.admin_node(F.PROJECT))]["conditioned"] is True
    assert "roles/some.futureRole" in b.unknown[GG.sa_node(XG.WEB_SA)]


def test_classified_stores_are_crowns_by_label_and_read_edges_go_only_to_them():
    snap, b = _build({
        "service_accounts": [F.service_account(XG.WEB_SA)],
        "resource_manager_iam": [F.project_iam(("roles/viewer", f"serviceAccount:{XG.WEB_SA}"))],
        "buckets": [XG.classified_bucket("pii"), F.bucket("plain")],
        "secrets": [XG.classified_secret("key")]})
    g = b.graph
    pii = f"//storage.googleapis.com/pii"
    assert pii in b.crowns and f"//storage.googleapis.com/plain" not in b.crowns
    assert (g.node(pii)["props"]["crown_jewel"], g.node(pii)["props"]["sensitivity"]) == (True, "confidential")
    reads = _edges(g, "CAN_READ_DATA")
    assert (GG.sa_node(XG.WEB_SA), pii) in reads
    assert not any(d.endswith("/plain") for _s, d in reads)
    assert not any(d.endswith("/secrets/key") for _s, d in reads), "viewer does not access secret versions"


def test_the_public_as_a_principal_is_an_entry_reached_from_the_internet():
    snap, b = _build({"resource_manager_iam": [F.org_iam(("roles/viewer", "allUsers"))],
                      "buckets": [XG.classified_bucket("pii")]})
    g = b.graph
    assert g.node(GG.ANYONE)["kind"] == "GcpAnyUser"
    assert (GG.INTERNET, GG.ANYONE) in _edges(g, "EXPOSED_TO")
    assert (GG.ANYONE, "//storage.googleapis.com/pii") in _edges(g, "CAN_READ_DATA")


# ── the estates ──────────────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def exposed():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap)


@pytest.fixture(scope="module")
def hardened():
    snap = I.collect(F.FakeAssets(F.hardened_estate()), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap)


def _by_resource(scan, cid):
    return {res.rsplit("/", 1)[-1]: st for st, res, _m in _rows(scan, cid)}


def test_every_planted_path_fails_and_every_near_miss_passes_in_the_exposed_estate(exposed):
    p1 = _by_resource(exposed, "GCP-PATH-01")
    assert p1["bastion-1"] == "FAIL" and p1["web-public-1"] == "PASS"
    p3 = _by_resource(exposed, "GCP-PATH-03")
    assert p3["public-admin"] == "FAIL" and p3["public-web"] == "PASS"
    p6 = _by_resource(exposed, "GCP-PATH-06")
    assert p6["public-cp"] == "FAIL" and p6["public-cp-ok"] == "PASS"
    p2 = _by_resource(exposed, "GCP-PATH-02")
    # acme-pii is read by bastion-1's owner; dev-pii-key is read by the default compute account,
    # which the base estate binds to editor on the ORGANIZATION and attaches to an exposed
    # instance; web-public-1's log-writer-only account reads none of them
    assert p2["acme-pii"] == "FAIL" and p2["dev-pii-key"] == "FAIL" and p2["web-public-1"] == "PASS"
    p4 = _by_resource(exposed, "GCP-PATH-04")
    # acme-leak sits in acme-dev, which explicitly does not enforce public access prevention;
    # acme-public's public ACL is in acme-prod, whose organization policy enforces it, so it
    # grants nothing and is no public store at all (R-48: it was a PASS row only because the
    # constraint was ignored); dev-open, public beside acme-leak but unlabelled, is the near-miss
    assert p4["acme-leak"] == "FAIL" and "acme-public" not in p4 and p4["dev-open"] == "PASS"
    p5 = _by_resource(exposed, "GCP-PATH-05")
    assert p5["github-any"] == "FAIL" and p5["github-pinned"] == "PASS"
    p7 = _by_resource(exposed, "GCP-PATH-07")
    assert p7["pii-db"] == "FAIL" and p7["open-db"] == "PASS"
    p8 = _by_resource(exposed, "GCP-PATH-08")
    assert p8[F.ORG] == "FAIL" and p8[F.PROJECT] == "PASS"


def test_a_classified_store_readable_by_anyone_says_so(exposed):
    msg = next(m for _s, r, m in _rows(exposed, "GCP-PATH-02") if r.endswith("/dev-pii"))
    assert "can be read by anyone" in msg and "allUsers" in msg


def test_the_cluster_path_always_carries_its_condition_and_the_deny_layer_is_named(exposed):
    msgs = [m for st, r, m in _rows(exposed, "GCP-PATH-06") if st == "FAIL"]
    assert msgs and all("carries a condition" in m for m in msgs)
    assert all("IAM deny policies were not read" in m for st, _r, m in _rows(exposed, "GCP-PATH-01") if st == "FAIL")


def test_the_hardened_estate_draws_no_path_and_states_what_it_has_none_of(hardened):
    for cid in ("GCP-PATH-01", "GCP-PATH-03", "GCP-PATH-04", "GCP-PATH-06", "GCP-PATH-07", "GCP-PATH-08"):
        assert {st for st, _r, _m in _rows(hardened, cid)} == {"PASS"}, cid
    assert _rows(hardened, "GCP-PATH-02")[0][0] == "INFO"
    assert _rows(hardened, "GCP-PATH-05")[0][0] == "INFO"
    assert hardened.attack_paths == () and hardened.choke_points == ()


def test_the_engine_ranks_paths_from_the_internet_and_from_the_federation_entry(exposed):
    paths = exposed.attack_paths
    assert paths and all(p.nodes[0] in ("internet",) or "/providers/" in p.nodes[0] for p in paths)
    entries = {p.nodes[0].rsplit("/", 1)[-1] for p in paths}
    assert "internet" in entries and "github-any" in entries
    admin_paths = [p for p in paths if p.terminal.startswith("ow:gcp:admin:")]
    data_paths = [p for p in paths if p.terminal.startswith("//storage.googleapis.com/")]
    assert admin_paths and data_paths, "both admin and classified-data terminals are ranked"
    assert exposed.choke_points and all(c.label for c in exposed.choke_points)
    assert not any(c.node_kind in ("InternetSource", "AdminCapability", "GcsBucket") for c in exposed.choke_points)


def test_the_vulnerability_graph_is_extended_not_replaced(exposed):
    kinds = {e["kind"] for e in exposed.graph.edges()}
    assert {"HAS_VULN", "EXPOSED_TO", "HAS_ROLE", "CAN_PRIVESC_TO", "CAN_ASSUME", "CAN_READ_DATA"} <= kinds
    legacy = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/us-central1-a/instances/legacy-1"
    assert exposed.graph.node(legacy)["kind"] == "GceInstance"
    assert exposed.graph.has_out_edge(legacy, "HAS_VULN")


def test_a_gap_in_a_path_input_is_not_evaluated_and_names_the_permission():
    snap = I.collect(F.FakeAssets(F.exposed_estate(), deny={"firewalls"}), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    scan = C.evaluate(snap)
    rows = _rows(scan, "GCP-PATH-01")
    assert len(rows) == 1 and rows[0][0] == "INFO" and "NOT EVALUATED" in rows[0][2] and "firewalls" in rows[0][2]
    assert "GCP-PATH-01" in scan._coverage.not_evaluated
    assert "cloudasset.assets.listResource" in scan._coverage.missing_actions
    # a check whose inputs were all read still runs
    assert any(st == "FAIL" for st, _r, _m in _rows(scan, "GCP-PATH-08"))


def test_an_instance_whose_exposure_is_undetermined_is_a_warning_on_the_admin_path():
    unreadable = F.asset("compute.googleapis.com/FirewallPolicy", "//compute.googleapis.com/locations/global/firewallPolicies/org",
                         {"name": "7", "shortName": "org", "associations": [{"attachmentTarget": ORG_NODE}]},
                         project="", location="global")
    snap = _snap({"instances": [XG.tagged_instance("bastion", sa=XG.ADMIN_SA)],
                  "firewalls": [F.firewall("web", sources=INTERNET, allowed=({"IPProtocol": "tcp", "ports": ["22"]},))],
                  "firewall_policies": [unreadable],
                  "service_accounts": [F.service_account(XG.ADMIN_SA)],
                  "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{XG.ADMIN_SA}"))]})
    an = GG.analyze(snap, I.normalize(snap))
    rows = _rows(an, "GCP-PATH-01")
    assert len(rows) == 1 and rows[0][0] == "WARN" and "could not be determined" in rows[0][2]
    assert an.paths == [], "an undetermined exposure draws no edge, so the engine ranks nothing"


def test_a_check_declaration_exists_for_every_path_and_is_registered_with_the_provider():
    from engine import aws_checkdef as D
    # and the AI blast radius (P5.1), which the graph decides as it decides the paths
    ids = {f"GCP-PATH-0{n}" for n in range(1, 9)} | {"GCP-AI-21", "GCP-AI-22"}
    assert set(GG.DEFS) == ids and ids <= set(C.DEFS)
    assert ids <= set(D.for_provider("gcp"))
    for d in GG.DEFS.values():
        assert "gcloud " in d.remediation and len(d.steps) >= 2
        assert any(p.action.startswith("cloudasset.assets.list") for p in d.permissions)
