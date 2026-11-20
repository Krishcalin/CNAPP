"""Review findings R-11..R-14 (2026-11-09): four shapes the GCP access graph could not see,
each pinned at the unit level here and planted, beside a one-link-broken decoy, in the GCP
gate (tests/_synthetic_gcp.py).

  R-11  a service account's IAM record named by its UNIQUE ID (one of the two name forms
        Cloud Asset Inventory documents) joins its account through the listing's
        ``uniqueId``; an id nothing listed carries is undetermined, never a phantom.
  R-12  the legacy Cloud Build agent is derived from the project number: a Google-managed
        agent is never in the account listing.
  R-13  firewall priority 0 is the highest precedence, not the default 1000.
  R-14  a dataset's own ``access[]`` list and a bucket's ACLs grant reads too.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

INTERNET = ("0.0.0.0/0",)
CHAIN = [f"projects/{F.PROJECT}", f"organizations/{F.ORG}"]
ADMIN = GG.admin_node(F.PROJECT)
VM = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/{XG.ZONE}/instances/vm"
UID = "105123456789012345678"


def _analyze(rows: dict):
    estate = {"projects": [F.project()], "service_accounts": []}
    estate.update(rows)
    # Scanned at the ORGANIZATION: a project-scoped scan cannot read the IAM policy above
    # it, and every "reaches no admin" is then not established (quality review 2026-11-20).
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    return GG.analyze(snap, I.normalize(snap))


def _rows(an, cid, resource=None):
    return [(st, res, msg) for st, c, res, msg in an.rows
            if c == cid and (resource is None or res == resource)]


def _exposed_vm(sa: str) -> dict:
    """An instance with an external address, admitted on 443 by an internet rule, as ``sa``."""
    return {"instances": [XG.tagged_instance("vm", sa=sa)],
            "firewalls": [F.firewall("allow-web", sources=INTERNET,
                                     allowed=({"IPProtocol": "tcp", "ports": ["443"]},))]}


def _with(*parts: dict) -> dict:
    out: dict = {}
    for p in parts:
        for k, v in p.items():
            out.setdefault(k, []).extend(v)
    return out


# ── R-11 ───────────────────────────────────────────────────────────────────────────────
def _impersonation(uid_listed: bool) -> dict:
    admin = F.service_account(XG.ADMIN_SA, unique_id=UID if uid_listed else "1")
    return _with(_exposed_vm(XG.WEB_SA), {
        "service_accounts": [admin, F.service_account(XG.WEB_SA)],
        "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{XG.ADMIN_SA}"),
                                               ("roles/logging.logWriter", f"serviceAccount:{XG.WEB_SA}"))],
        "service_account_iam": [F.service_account_iam(
            XG.ADMIN_SA, ("roles/iam.serviceAccountTokenCreator", f"serviceAccount:{XG.WEB_SA}"),
            unique_id=UID)]})


def test_r11_an_iam_record_named_by_unique_id_joins_its_account():
    an = _analyze(_impersonation(uid_listed=True))
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-01", VM)] == ["FAIL"], _rows(an, "GCP-PATH-01")
    edges = [e for e in an.graph.edges("CAN_ASSUME") if e["src"] == GG.sa_node(XG.WEB_SA)]
    assert [e["dst"] for e in edges] == [GG.sa_node(XG.ADMIN_SA)]
    assert an.graph.node(GG.sa_node(UID)) is None, "no phantom account named by the id"


def test_r11_an_id_no_listed_account_carries_is_undetermined_never_a_pass():
    an = _analyze(_impersonation(uid_listed=False))
    rows = _rows(an, "GCP-PATH-01", VM)
    assert [st for st, _r, _m in rows] == ["WARN"], rows
    assert UID in rows[0][2] and "not established" in rows[0][2]
    nd = an.graph.node(GG.sa_node(UID))
    assert nd["kind"] == "GcpServiceAccount" and nd["props"]["unique_id"] == UID


def test_r11_a_pool_binding_on_an_id_named_record_is_path_5():
    prov = XG.wif_provider("github-any")
    rows = {"wif_providers": [prov],
            "service_accounts": [F.service_account(XG.CI_SA, unique_id=UID)],
            "resource_manager_iam": [F.project_iam(("roles/owner", f"serviceAccount:{XG.CI_SA}"))],
            "service_account_iam": [F.service_account_iam(
                XG.CI_SA, ("roles/iam.workloadIdentityUser", f"principalSet://iam.googleapis.com/{XG.POOL}/*"),
                unique_id=UID)]}
    an = _analyze(rows)
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-05", prov["name"])] == ["FAIL"]
    rows["service_accounts"] = []                     # the id is now carried by nothing listed
    an = _analyze(rows)
    st = [st for st, _r, _m in _rows(an, "GCP-PATH-05", prov["name"])]
    assert st == ["WARN"], _rows(an, "GCP-PATH-05")


# ── R-12 ───────────────────────────────────────────────────────────────────────────────
def test_r12_the_cloud_build_agent_is_derived_from_the_project_number():
    agent = f"{F.PROJECT}@cloudbuild.gserviceaccount.com"
    rows = _with(_exposed_vm(XG.WEB_SA), {
        "service_accounts": [F.service_account(XG.WEB_SA)],      # the agent is never listed
        "resource_manager_iam": [F.project_iam(("roles/cloudbuild.builds.editor", f"serviceAccount:{XG.WEB_SA}"),
                                               ("roles/owner", f"serviceAccount:{agent}"))]})
    an = _analyze(rows)
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-01", VM)] == ["FAIL"], _rows(an, "GCP-PATH-01")
    edge = [e for e in an.graph.edges("CAN_ASSUME")
            if e["src"] == GG.sa_node(XG.WEB_SA) and e["dst"] == GG.sa_node(agent)]
    assert edge and edge[0]["props"]["capability"] == GG.BUILD
    assert an.graph.node(GG.sa_node(agent))["props"].get("google_managed") is True
    # the project-ID form does not exist and is never drawn
    assert an.graph.node(GG.sa_node(f"{F.PROJECT_ID}@cloudbuild.gserviceaccount.com")) is None
    # the agent holding only its default role reaches nothing
    rows["resource_manager_iam"] = [F.project_iam(
        ("roles/cloudbuild.builds.editor", f"serviceAccount:{XG.WEB_SA}"),
        ("roles/cloudbuild.builds.builder", f"serviceAccount:{agent}"))]
    assert [st for st, _r, _m in _rows(_analyze(rows), "GCP-PATH-01", VM)] == ["PASS"]


# ── R-13 ───────────────────────────────────────────────────────────────────────────────
def _rule(name: str, priority: int, *, deny: bool = False) -> I.AssetRecord:
    a = F.firewall(name, sources=INTERNET, allowed=() if deny else ({"IPProtocol": "tcp", "ports": ["443"]},))
    d = a["resource"]["data"]
    d["priority"] = priority
    if deny:
        d.pop("allowed", None)
        d["denied"] = [{"IPProtocol": "tcp", "ports": ["443"]}]
    return I._record(a)


def test_r13_vpc_priority_0_is_the_highest_precedence_both_ways():
    inst = I._record(XG.tagged_instance("vm", sa=XG.ADMIN_SA))
    v = GG.exposure(inst, [_rule("allow0", 0), _rule("deny500", 500, deny=True)], [], CHAIN)
    assert v.reachable, v
    assert [(p, a) for p, a, _ in GG.vpc_layer([_rule("allow0", 0), _rule("deny500", 500, deny=True)], inst)] \
        == [(0, "allow"), (500, "deny")]
    v = GG.exposure(inst, [_rule("deny0", 0, deny=True), _rule("allow999", 999)], [], CHAIN)
    assert not v.reachable and not v.undetermined, v
    # an absent priority is still the API's default, 1000
    a = F.firewall("nop", sources=INTERNET)
    a["resource"]["data"].pop("priority")
    assert GG.vpc_layer([I._record(a)], I._record(XG.tagged_instance("vm", sa=XG.ADMIN_SA)))[0][0] == 1000


def test_r13_policy_rule_priority_0_is_the_highest_precedence():
    inst = I._record(XG.tagged_instance("vm", sa=XG.ADMIN_SA))
    match = {"srcIpRanges": ["0.0.0.0/0"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]}
    pol = F.asset("compute.googleapis.com/FirewallPolicy",
                  "//compute.googleapis.com/locations/global/firewallPolicies/org",
                  {"name": "7", "shortName": "org", "associations": [{"attachmentTarget": f"organizations/{F.ORG}"}],
                   "rules": [{"priority": 0, "action": "deny", "direction": "INGRESS", "match": match},
                             {"priority": 500, "action": "allow", "direction": "INGRESS", "match": match}]},
                  project="", location="global")
    layers, unreadable = GG.policy_layers([I._record(pol)], inst, CHAIN)
    assert not unreadable and [(p, a) for p, a, _ in layers[0]] == [(0, "deny"), (500, "allow")]
    assert not GG.decide_ports(layers).get("tcp")


# ── R-14 ───────────────────────────────────────────────────────────────────────────────
def _reader_estate(store_rows: dict) -> dict:
    return _with(_exposed_vm(XG.WEB_SA), {
        "service_accounts": [F.service_account(XG.WEB_SA)],
        "resource_manager_iam": [F.project_iam(("roles/logging.logWriter", f"serviceAccount:{XG.WEB_SA}"))]},
        store_rows)


def _classified_dataset(access) -> dict:
    ds = F.bq_dataset("pii", access=access)
    ds["resource"]["data"]["labels"] = dict(XG.CLASSIFIED)
    return ds


def test_r14_a_dataset_access_entry_is_a_read_grant():
    ds = _classified_dataset([{"role": "READER", "userByEmail": XG.WEB_SA},
                              {"role": "OWNER", "userByEmail": "owner@acme.com"}])
    an = _analyze(_reader_estate({"bq_datasets": [ds]}))
    rows = _rows(an, "GCP-PATH-02", ds["name"])
    assert [st for st, _r, _m in rows] == ["FAIL"], _rows(an, "GCP-PATH-02")
    assert any(e["src"] == GG.sa_node(XG.WEB_SA) and e["dst"] == ds["name"]
               for e in an.graph.edges("CAN_READ_DATA"))
    # an IAM role named in the entry, and a condition that downgrades it
    ds2 = _classified_dataset([{"role": "roles/bigquery.dataViewer", "iamMember": f"serviceAccount:{XG.WEB_SA}",
                                "condition": {"expression": "request.time < timestamp('2031-01-01T00:00:00Z')"}}])
    an = _analyze(_reader_estate({"bq_datasets": [ds2]}))
    st, _r, msg = _rows(an, "GCP-PATH-02", ds2["name"])[0]
    assert st == "FAIL" and "condition" in msg
    # an entry naming another account reads nothing for the workload
    ds3 = _classified_dataset([{"role": "READER", "userByEmail": XG.ADMIN_SA}])
    an = _analyze(_reader_estate({"bq_datasets": [ds3]}))
    assert [st for st, _r, _m in _rows(an, "GCP-PATH-02", ds3["name"])] == ["PASS"]


def _acl_bucket(entries, *, uniform=False, key="acl") -> dict:
    b = XG.classified_bucket("pii-bkt")
    d = b["resource"]["data"]
    d["iamConfiguration"]["uniformBucketLevelAccess"] = {"enabled": uniform}
    d[key] = list(entries)
    return b


def test_r14_bucket_acl_and_default_object_acl_entries_are_read_grants():
    for key in ("acl", "defaultObjectAcl"):
        b = _acl_bucket([{"entity": f"user-{XG.WEB_SA}", "role": "READER"}], key=key)
        an = _analyze(_reader_estate({"buckets": [b]}))
        assert [st for st, _r, _m in _rows(an, "GCP-PATH-02", b["name"])] == ["FAIL"], (key, _rows(an, "GCP-PATH-02"))
    # an entity naming the account by its Google id carries the email in ``email``
    b = _acl_bucket([{"entity": "user-00b4903a97d1", "email": XG.WEB_SA, "role": "READER"}])
    assert [st for st, _r, _m in _rows(_analyze(_reader_estate({"buckets": [b]})), "GCP-PATH-02", b["name"])] == ["FAIL"]
    # uniform bucket-level access: ACLs grant nothing
    b = _acl_bucket([{"entity": f"user-{XG.WEB_SA}", "role": "READER"}], uniform=True)
    assert [st for st, _r, _m in _rows(_analyze(_reader_estate({"buckets": [b]})), "GCP-PATH-02", b["name"])] == ["PASS"]
    # a project convenience entity is the project's roles, never a separate grant
    b = _acl_bucket([{"entity": f"project-viewers-{F.PROJECT}", "role": "READER"}])
    assert [st for st, _r, _m in _rows(_analyze(_reader_estate({"buckets": [b]})), "GCP-PATH-02", b["name"])] == ["PASS"]
